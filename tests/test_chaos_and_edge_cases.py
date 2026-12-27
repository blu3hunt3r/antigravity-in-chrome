"""Phase 4 integration & chaos tests covering previously zero-coverage runtime paths.

Covers:
1. browser_batch + approval & denial audit/telemetry recording
2. DOM-guarded needs_approval two-phase retry (approve + deny telemetry)
3. Multi-window tab_state_sync isolation (unfocused window cannot hijack active_tab_id)
4. Extension WS disconnect mid-tool & mid-approval fail-fast + approvals_cleared broadcast
5. 4409 supersede cleanup (fails fast orphaned tools on old socket without breaking new socket)
6. Approval timeout broadcasting approval_resolved(decision="timeout") to prevent stuck badges
7. Concurrent chat_send lock & malformed voice_transcribe WebSocket resilience
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
import websockets

from hub.config import HubConfig
from hub.protocol import PolicyUpdateMsg
from hub.security import compute_hmac_proof, compute_server_hmac_proof
from hub.server import HubState, create_app
from hub.tool_dispatcher import request_user_approval
from tests._helpers import ControlSigningSocket, control_auth_fields, free_port, wait_until

pytestmark = pytest.mark.integration

VALID_EXT_ID = "abcdefghijklmnopabcdefghijklmnop"
VALID_ORIGIN = f"chrome-extension://{VALID_EXT_ID}"


@asynccontextmanager
async def _running_hub(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    approval_timeout_seconds: float = 10.0,
) -> AsyncIterator[tuple[HubConfig, HubState, str]]:
    port = free_port()
    cfg = HubConfig(
        host="127.0.0.1",
        port=port,
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        allowed_extension_ids=(VALID_EXT_ID,),
        allow_unpacked_extension_origin=False,
        max_actions_per_minute=40,
        approval_timeout_seconds=approval_timeout_seconds,
        agy_binary="nonexistent-test-agy-binary",
    )
    monkeypatch.setenv("AGY_CHROME_CONFIG_DIR", str(cfg.config_dir))
    monkeypatch.setenv("AGY_CHROME_RUNTIME_DIR", str(cfg.runtime_dir))
    monkeypatch.setenv("AGY_CHROME_SOCKET", str(cfg.socket_path))

    app, state = create_app(cfg)
    server = uvicorn.Server(uvicorn.Config(app, host=cfg.host, port=cfg.port, log_level="warning"))
    task = asyncio.create_task(server.serve())
    await wait_until(lambda: server.started, timeout=5.0, desc="uvicorn server start")
    try:
        yield cfg, state, f"ws://{cfg.host}:{cfg.port}/ws/extension"
    finally:
        server.should_exit = True
        await task


async def _connect_authed_ws(
    ws_url: str,
    token: str,
    *,
    client_id: str = "bg:chaos-1",
    client_nonce: str = "aa11bb22cc33dd44ee55ff6677889900",
) -> Any:
    ws = await websockets.connect(ws_url, origin=VALID_ORIGIN)
    ch = json.loads(await ws.recv())
    assert ch["type"] == "auth_challenge"
    proof = compute_hmac_proof(token, ch["nonce"], client_id)
    await ws.send(
        json.dumps(
            {
                "type": "auth_response",
                "nonce": ch["nonce"],
                "client_nonce": client_nonce,
                "client_id": client_id,
                "proof": proof,
                # Mock extensions prove/claim the in-memory control key like the real worker does
                # (ignored by the Hub for non-"bg:" clients such as "sp:watcher").
                **control_auth_fields(ch["nonce"], client_nonce, client_id),
            }
        )
    )
    auth_ok = json.loads(await ws.recv())
    assert auth_ok["type"] == "auth_ok"
    assert auth_ok["server_proof"] == compute_server_hmac_proof(token, ch["nonce"], client_nonce, client_id)
    # Drain initial policy_state and history_updated frames
    p_msg = json.loads(await ws.recv())
    assert p_msg["type"] == "policy_state"
    h_msg = json.loads(await ws.recv())
    assert h_msg["type"] == "history_updated"
    return ControlSigningSocket(ws)


def _describe_target_reply(msg: dict[str, Any], name: str, binding_hash: str = "0123456789abcdef") -> str:
    """Fake extension answer to the Hub's pre-approval read of the exact target element (H1)."""
    return json.dumps(
        {
            "type": "tool_result",
            "request_id": msg["request_id"],
            "ok": True,
            "result": {
                "targets": [
                    {
                        "ref": msg["args"]["args"].get("ref_id") or "focused element",
                        "role": "button",
                        "tag": "button",
                        "name": name,
                        "text": name,
                        "binding_hash": binding_hash,
                    }
                ],
                "url": "https://example.com/app",
            },
            "current_url": "https://example.com/app",
        }
    )


async def test_browser_batch_with_approval_and_denial_halts_cleanly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _running_hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        state.apply_policy_update(PolicyUpdateMsg(mode="strict"))
        ws = await _connect_authed_ws(ws_url, cfg.load_token(), client_id="bg:batch")
        try:
            await ws.send(
                json.dumps(
                    {
                        "type": "tab_state_sync",
                        "full_replace": True,
                        "active_tab_id": 1,
                        "tabs": {"1": "https://example.com/app"},
                    }
                )
            )
            await wait_until(lambda: state._active_tab_id == 1, desc="tab_state_sync")

            click_args: list[dict[str, Any]] = []

            async def _ext_driver(decision: str, seen_tools: list[str]) -> None:
                while True:
                    raw = await ws.recv()
                    msg = json.loads(raw)
                    mtype = msg.get("type")
                    if mtype == "tool_invoke" and msg["tool"] == "__internal_describe_target":
                        # H1: the Hub reads the exact target element before it asks the user.
                        seen_tools.append(msg["tool"])
                        await ws.send(_describe_target_reply(msg, "Save"))
                    elif mtype == "tool_invoke":
                        seen_tools.append(msg["tool"])
                        if msg["tool"] == "browser_click_ref":
                            click_args.append(msg["args"])
                        await ws.send(
                            json.dumps(
                                {
                                    "type": "tool_result",
                                    "request_id": msg["request_id"],
                                    "ok": True,
                                    "result": {"snapshot": "[e1] button 'Save'", "clicked": True},
                                    "current_url": "https://example.com/app",
                                }
                            )
                        )
                    elif mtype == "approval_request":
                        await ws.send(
                            json.dumps(
                                {
                                    "type": "approval_decision",
                                    "approval_id": msg["approval_id"],
                                    "decision": decision,
                                    "host": msg.get("host"),
                                }
                            )
                        )

            # Case A: approve mutating step inside browser_batch
            seen_a: list[str] = []
            driver_a = asyncio.create_task(_ext_driver("approve_once", seen_a))
            try:
                res_a = await asyncio.wait_for(
                    state.invoke_browser_tool(
                        "browser_batch",
                        {
                            "tab_id": 1,
                            "return_snapshot": False,
                            "actions": [
                                {"tool": "browser_read_page", "args": {}},
                                {"tool": "browser_click_ref", "args": {"ref_id": "e1"}},
                            ],
                        },
                    ),
                    timeout=5.0,
                )
            finally:
                driver_a.cancel()
                await asyncio.gather(driver_a, return_exceptions=True)
            assert res_a["ok"] is True
            assert res_a["result"]["steps_completed"] == 2
            # The target is read from the page BEFORE the user is asked, and the approved click is
            # bound to that exact element's hash (H1). Previously the Hub asked blind.
            assert seen_a == ["browser_read_page", "__internal_describe_target", "browser_click_ref"]
            assert click_args[-1]["_expected_binding_hash"] == "0123456789abcdef"

            # Case B: deny mutating step inside browser_batch -> halts cleanly & records audit/telemetry
            audit_before = len(state._audit_ring)
            seen_b: list[str] = []
            driver_b = asyncio.create_task(_ext_driver("deny", seen_b))
            try:
                res_b = await asyncio.wait_for(
                    state.invoke_browser_tool(
                        "browser_batch",
                        {
                            "tab_id": 1,
                            "return_snapshot": False,
                            "actions": [
                                {"tool": "browser_read_page", "args": {}},
                                {"tool": "browser_click_ref", "args": {"ref_id": "e1"}},
                            ],
                        },
                    ),
                    timeout=5.0,
                )
            finally:
                driver_b.cancel()
                await asyncio.gather(driver_b, return_exceptions=True)
            assert res_b["ok"] is False
            assert len(state._audit_ring) > audit_before
            assert any(
                e["decision"] in ("denied_by_user", "deny") and e["tool"] == "browser_click_ref"
                for e in state._audit_ring
            )
        finally:
            await ws.close()


async def test_dom_guarded_needs_approval_two_phase_retry_and_denial_telemetry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _running_hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        state.apply_policy_update(PolicyUpdateMsg(mode="autonomous"))
        ws = await _connect_authed_ws(ws_url, cfg.load_token(), client_id="bg:domguard")
        try:
            await ws.send(
                json.dumps(
                    {
                        "type": "tab_state_sync",
                        "full_replace": True,
                        "active_tab_id": 5,
                        "tabs": {"5": "https://example.com/settings"},
                    }
                )
            )
            await wait_until(lambda: state._active_tab_id == 5, desc="tab_state_sync")

            # Case A: Extension catches risky real DOM label ("Delete Account"), Hub prompts, user approves -> retry succeeds
            approved_flags: list[bool] = []
            approval_payloads: list[dict[str, Any]] = []
            approved_args: list[dict[str, Any]] = []

            async def _driver_approve() -> None:
                while True:
                    msg = json.loads(await ws.recv())
                    if msg["type"] == "tool_invoke" and msg["tool"] == "__internal_describe_target":
                        await ws.send(_describe_target_reply(msg, "Delete Account Forever", "fedcba9876543210"))
                    elif msg["type"] == "tool_invoke":
                        is_approved = bool(msg.get("approved_by_user"))
                        if is_approved:
                            approved_args.append(msg["args"])
                        approved_flags.append(is_approved)
                        if not is_approved:
                            await ws.send(
                                json.dumps(
                                    {
                                        "type": "tool_result",
                                        "request_id": msg["request_id"],
                                        "ok": False,
                                        "needs_approval": True,
                                        "resolved_label": "Delete Account Forever",
                                        "error": "High-risk page element requires approval",
                                        "current_url": "https://example.com/settings",
                                    }
                                )
                            )
                        else:
                            await ws.send(
                                json.dumps(
                                    {
                                        "type": "tool_result",
                                        "request_id": msg["request_id"],
                                        "ok": True,
                                        "result": {"clicked": True},
                                        "current_url": "https://example.com/settings",
                                    }
                                )
                            )
                    elif msg["type"] == "approval_request":
                        approval_payloads.append(msg)
                        await ws.send(
                            json.dumps(
                                {
                                    "type": "approval_decision",
                                    "approval_id": msg["approval_id"],
                                    "decision": "approve_once",
                                    "host": msg.get("host"),
                                }
                            )
                        )

            t_approve = asyncio.create_task(_driver_approve())
            try:
                out_ok = await asyncio.wait_for(
                    state.invoke_browser_tool(
                        "browser_click_ref", {"tab_id": 5, "ref_id": "e9", "ref_label": "Continue"}
                    ),
                    timeout=5.0,
                )
            finally:
                t_approve.cancel()
                await asyncio.gather(t_approve, return_exceptions=True)
            assert out_ok["ok"] is True
            assert approved_flags == [False, True]
            assert any("Delete Account Forever" in json.dumps(p) for p in approval_payloads)
            # H1: the card carries facts read from the page, and the retry is bound to that element.
            assert approval_payloads[-1]["targets"][0]["name"] == "Delete Account Forever"
            assert approved_args[-1]["_expected_binding_hash"] == "fedcba9876543210"

            # Case B: User denies DOM-guarded approval -> returns ok=False and records telemetry + audit
            issues_before = len(state.telemetry.get_diagnostics_snapshot()["recent_issues"])

            async def _driver_deny() -> None:
                while True:
                    msg = json.loads(await ws.recv())
                    if msg["type"] == "tool_invoke" and msg["tool"] == "__internal_describe_target":
                        await ws.send(_describe_target_reply(msg, "Wire $10,000"))
                    elif msg["type"] == "tool_invoke":
                        await ws.send(
                            json.dumps(
                                {
                                    "type": "tool_result",
                                    "request_id": msg["request_id"],
                                    "ok": False,
                                    "needs_approval": True,
                                    "resolved_label": "Wire $10,000",
                                    "error": "High-risk page element requires approval",
                                    "current_url": "https://example.com/settings",
                                }
                            )
                        )
                    elif msg["type"] == "approval_request":
                        await ws.send(
                            json.dumps(
                                {
                                    "type": "approval_decision",
                                    "approval_id": msg["approval_id"],
                                    "decision": "deny",
                                    "host": msg.get("host"),
                                }
                            )
                        )

            t_deny = asyncio.create_task(_driver_deny())
            try:
                out_denied = await asyncio.wait_for(
                    state.invoke_browser_tool(
                        "browser_click_ref", {"tab_id": 5, "ref_id": "e9", "ref_label": "Next"}
                    ),
                    timeout=5.0,
                )
            finally:
                t_deny.cancel()
                await asyncio.gather(t_deny, return_exceptions=True)
            assert out_denied["ok"] is False
            recent_issues = state.telemetry.get_diagnostics_snapshot()["recent_issues"]
            assert len(recent_issues) > issues_before
            assert any(i["category"] == "USER_DENIED" for i in recent_issues)
        finally:
            await ws.close()


async def test_multi_window_tab_state_sync_preserves_focused_active_tab(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _running_hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        state.apply_policy_update(PolicyUpdateMsg(mode="autonomous"))
        ws = await _connect_authed_ws(ws_url, cfg.load_token(), client_id="bg:multiwin")
        try:
            # Focused Window 1 updates active_tab_id=10
            await ws.send(
                json.dumps(
                    {
                        "type": "tab_state_sync",
                        "full_replace": True,
                        "active_tab_id": 10,
                        "tabs": {"10": "https://safe.example.com/home"},
                    }
                )
            )
            await wait_until(lambda: state._active_tab_id == 10, desc="window 1 active tab")

            # Unfocused Window 2 updates its tab URL WITHOUT active_tab_id -> must NOT clobber active_tab_id=10
            await ws.send(
                json.dumps(
                    {
                        "type": "tab_state_sync",
                        "tabs": {"20": "https://1password.com/vault"},
                    }
                )
            )
            await wait_until(lambda: state._tab_urls.get(20) == "https://1password.com/vault", desc="window 2 tab url")
            assert state._active_tab_id == 10

            # Explicit call targeting Window 2's denied tab is blocked immediately
            blocked = await state.invoke_browser_tool("browser_read_page", {"tab_id": 20})
            assert blocked["ok"] is False
            assert "denied" in blocked["error"].lower() or "blocked" in blocked["error"].lower()
        finally:
            await ws.close()


async def test_extension_disconnect_mid_tool_and_mid_approval_fails_fast_and_clears_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _running_hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        state.apply_policy_update(PolicyUpdateMsg(mode="strict"))
        token = cfg.load_token()
        bg_ws = await _connect_authed_ws(ws_url, token, client_id="bg:drop")
        sp_ws = await _connect_authed_ws(ws_url, token, client_id="sp:watcher", client_nonce="11223344556677889900aabbccddeeff")
        try:
            await bg_ws.send(
                json.dumps(
                    {
                        "type": "tab_state_sync",
                        "full_replace": True,
                        "active_tab_id": 3,
                        "tabs": {"3": "https://example.com/work"},
                    }
                )
            )
            await wait_until(lambda: state._active_tab_id == 3, desc="tab sync")

            # The extension answers the Hub's pre-approval target read (H1) and nothing else,
            # so read_page stays in flight while the click waits for the user.
            async def _answer_describe_only() -> None:
                while True:
                    msg = json.loads(await bg_ws.recv())
                    if msg.get("type") == "tool_invoke" and msg["tool"] == "__internal_describe_target":
                        await bg_ws.send(_describe_target_reply(msg, "Save"))

            describe_task = asyncio.create_task(_answer_describe_only())

            # Launch an in-flight read tool AND a pending approval simultaneously
            tool_task = asyncio.create_task(state.invoke_browser_tool("browser_read_page", {"tab_id": 3}))
            approval_task = asyncio.create_task(
                state.invoke_browser_tool("browser_click_ref", {"tab_id": 3, "ref_id": "e1"})
            )
            await wait_until(
                lambda: len(state._pending_tools) == 1 and len(state._pending_approvals) == 1,
                timeout=3.0,
                desc="tool and approval in flight",
            )

            # Abruptly drop extension WebSocket -> BOTH must fail fast immediately!
            await bg_ws.close()
            await asyncio.gather(describe_task, return_exceptions=True)
            tool_res, approval_res = await asyncio.wait_for(
                asyncio.gather(tool_task, approval_task), timeout=2.0
            )
            assert tool_res["ok"] is False
            assert approval_res["ok"] is False
            assert len(state._pending_tools) == 0
            assert len(state._pending_approvals) == 0
            assert state._approval_payloads == {}

            # P1-3: Unprivileged `sp:watcher` (`role="client"`) must NOT receive sensitive approval broadcasts
            saw_cleared = False
            try:
                raw = await asyncio.wait_for(sp_ws.recv(), timeout=0.25)
                if json.loads(raw).get("type") == "approvals_cleared":
                    saw_cleared = True
            except asyncio.TimeoutError:
                pass
            assert saw_cleared is False

            # /health must immediately report extension_connected: false
            async with httpx.AsyncClient() as client:
                r = await client.get(f"http://{cfg.host}:{cfg.port}/health")
                assert r.status_code == 200
                assert r.json()["extension_connected"] is False
        finally:
            await sp_ws.close()


async def test_4409_supersede_fails_fast_old_tools_without_breaking_new_socket(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _running_hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        state.apply_policy_update(PolicyUpdateMsg(mode="autonomous"))
        token = cfg.load_token()
        bg1 = await _connect_authed_ws(ws_url, token, client_id="bg:first")
        bg2 = None
        try:
            await bg1.send(
                json.dumps(
                    {
                        "type": "tab_state_sync",
                        "full_replace": True,
                        "active_tab_id": 7,
                        "tabs": {"7": "https://example.com/"},
                    }
                )
            )
            await wait_until(lambda: state._active_tab_id == 7, desc="bg1 tab sync")

            # Start an unanswered tool call on bg1
            old_tool = asyncio.create_task(state.invoke_browser_tool("browser_read_page", {"tab_id": 7}))
            await wait_until(lambda: len(state._pending_tools) == 1, desc="bg1 tool pending")

            # Connect bg2 -> supersedes bg1 with close code 4409
            bg2 = await _connect_authed_ws(
                ws_url, token, client_id="bg:second", client_nonce="ffeeddccbbaa99887766554433221100"
            )
            old_res = await asyncio.wait_for(old_tool, timeout=2.0)
            assert old_res["ok"] is False

            # Confirm bg1 observed 4409 close
            with pytest.raises(websockets.exceptions.ConnectionClosed) as exc_info:
                for _ in range(3):
                    await asyncio.wait_for(bg1.recv(), timeout=2.0)
            assert exc_info.value.rcvd.code == 4409

            # Verify new tool calls now route cleanly over bg2 after tab sync!
            await bg2.send(
                json.dumps(
                    {
                        "type": "tab_state_sync",
                        "full_replace": True,
                        "active_tab_id": 7,
                        "tabs": {"7": "https://example.com/"},
                    }
                )
            )
            await wait_until(lambda: state._active_tab_id == 7, desc="bg2 tab sync")

            async def _reply_on_bg2() -> None:
                while True:
                    m = json.loads(await asyncio.wait_for(bg2.recv(), timeout=3.0))
                    if m["type"] == "tool_invoke":
                        await bg2.send(
                            json.dumps(
                                {
                                    "type": "tool_result",
                                    "request_id": m["request_id"],
                                    "ok": True,
                                    "result": {"snapshot": "[e1] link 'OK'"},
                                    "current_url": "https://example.com/",
                                }
                            )
                        )
                        return

            t2 = asyncio.create_task(_reply_on_bg2())
            new_res = await asyncio.wait_for(
                state.invoke_browser_tool("browser_read_page", {"tab_id": 7}), timeout=4.0
            )
            await t2
            assert new_res["ok"] is True
        finally:
            await bg1.close()
            if bg2 is not None:
                await bg2.close()


async def test_approval_timeout_broadcasts_approval_resolved_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _running_hub(tmp_path, monkeypatch, approval_timeout_seconds=0.15) as (cfg, state, ws_url):
        ws = await _connect_authed_ws(ws_url, cfg.load_token(), client_id="bg:timeout")
        try:
            approved, decision = await request_user_approval(
                state,
                tool="browser_click_ref",
                args={"ref_id": "e1"},
                host="example.com",
                reason="Test timeout",
                risk_level="high",
            )
            assert approved is False
            assert decision == "approval_timeout"
            assert len(state._pending_approvals) == 0

            frames = []
            for _ in range(2):
                frames.append(json.loads(await asyncio.wait_for(ws.recv(), timeout=2.0)))
            types = [f["type"] for f in frames]
            assert "approval_request" in types
            resolved = next(f for f in frames if f["type"] == "approval_resolved")
            assert resolved["reason"] == "approval_timeout"
        finally:
            await ws.close()


async def test_concurrent_chat_send_lock_and_ws_voice_error_resilience(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _running_hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        ws = await _connect_authed_ws(ws_url, cfg.load_token(), client_id="bg:voice-chat")
        try:
            # Malformed/empty voice_transcribe over WS returns structured error without breaking WS
            await ws.send(
                json.dumps(
                    {
                        "type": "voice_transcribe",
                        "request_id": "v_bad_1",
                        "audio_base64": "!!!not-valid-base64!!!",
                        "mime_type": "audio/webm",
                        "partial": False,
                    }
                )
            )
            v_reply = json.loads(await asyncio.wait_for(ws.recv(), timeout=4.0))
            assert v_reply["type"] == "voice_transcript"
            assert v_reply["request_id"] == "v_bad_1"
            assert v_reply["ok"] is False

            # Concurrent chat_send requests serialize cleanly via state._chat_send_lock
            await asyncio.gather(
                ws.send(json.dumps({"type": "chat_send", "prompt": "First prompt", "new_conversation": True})),
                ws.send(json.dumps({"type": "chat_send", "prompt": "Second prompt", "new_conversation": True})),
            )
            # Socket must remain healthy and respond to ping -> pong
            await ws.send(json.dumps({"type": "ping"}))
            saw_pong = False
            for _ in range(20):
                m = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
                if m.get("type") == "pong":
                    saw_pong = True
                    break
            assert saw_pong is True
        finally:
            await ws.close()
