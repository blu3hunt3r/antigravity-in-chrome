"""Regression tests for the in-memory control key and the WebSocket handler hardening.

H2  Approvals, mode changes and resume need a Side Panel signature made with a key that only
    lives in memory; the "bg:" prefix and hub_token alone grant no control power.
M9  Bad-origin floods cannot use up the real extension's connection budget.
M12 emergency_stop latches: every new tool call is refused until a signed resume.
L6  Handler errors are logged with client id and role; binary frames do not drop the socket.
C8  auth_ok carries the Hub's live pending approvals so a restarted worker can re-sync.
"""

from __future__ import annotations

import ast
import asyncio
import json
import logging
import secrets
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
import uvicorn
import websockets

from hub.config import HubConfig
from hub.mcp_server import HubIpcClient
from hub.protocol import PolicyUpdateMsg
from hub.security import (
    ControlKeyAuthority,
    SlidingWindowRateLimiter,
    build_control_envelope,
    compute_control_proof,
    compute_control_signature,
    compute_hmac_proof,
)
from hub.server import HubState, create_app
from tests._helpers import free_port, wait_until

pytestmark = pytest.mark.integration

EXT_ID = "abcdefghijklmnopabcdefghijklmnop"
OTHER_EXT_ID = "ponmlkjihgfedcbaponmlkjihgfedcba"
ORIGIN = f"chrome-extension://{EXT_ID}"
PAGE_URL = "https://example.com/"
ROOT = Path(__file__).resolve().parent.parent


@asynccontextmanager
async def _hub(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    pinned: bool = True,
    approval_timeout_seconds: float = 8.0,
    before_start: Callable[[HubConfig], None] | None = None,
) -> AsyncIterator[tuple[HubConfig, HubState, str]]:
    cfg = HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        allowed_extension_ids=(EXT_ID,) if pinned else (),
        allow_unpacked_extension_origin=not pinned,
        approval_timeout_seconds=approval_timeout_seconds,
        agy_binary="nonexistent-test-agy-binary",
    )
    monkeypatch.setenv("AGY_CHROME_CONFIG_DIR", str(cfg.config_dir))
    monkeypatch.setenv("AGY_CHROME_RUNTIME_DIR", str(cfg.runtime_dir))
    monkeypatch.setenv("AGY_CHROME_SOCKET", str(cfg.socket_path))
    if before_start is not None:
        before_start(cfg)
    app, state = create_app(cfg)
    server = uvicorn.Server(uvicorn.Config(app, host=cfg.host, port=cfg.port, log_level="warning"))
    task = asyncio.create_task(server.serve())
    await wait_until(lambda: server.started, timeout=5.0, desc="uvicorn start")
    try:
        yield cfg, state, f"ws://{cfg.host}:{cfg.port}/ws/extension"
    finally:
        server.should_exit = True
        await task


async def _open(
    ws_url: str,
    token: str,
    client_id: str,
    *,
    proof_key: str | None = None,
    claim: str | None = None,
    origin: str = ORIGIN,
) -> tuple[Any, dict[str, Any], dict[str, Any]]:
    """Authenticate one WebSocket client and return (ws, auth_ok, initial policy_state)."""
    ws = await websockets.connect(ws_url, origin=origin)
    ch = json.loads(await ws.recv())
    client_nonce = secrets.token_hex(16)
    msg: dict[str, Any] = {
        "type": "auth_response",
        "nonce": ch["nonce"],
        "client_nonce": client_nonce,
        "client_id": client_id,
        "proof": compute_hmac_proof(token, ch["nonce"], client_id),
    }
    if proof_key:
        msg["control_proof"] = compute_control_proof(proof_key, ch["nonce"], client_nonce, client_id)
    if claim:
        msg["control_claim"] = claim
    await ws.send(json.dumps(msg))
    auth_ok = json.loads(await ws.recv())
    assert auth_ok["type"] == "auth_ok", auth_ok
    policy_state = json.loads(await ws.recv())
    assert policy_state["type"] == "policy_state"
    assert json.loads(await ws.recv())["type"] == "history_updated"
    return ws, auth_ok, policy_state


async def _expect_close(ws_url: str, token: str, client_id: str, **kw: Any) -> int:
    """Run the handshake and return the close code the Hub answers with."""
    ws = await websockets.connect(ws_url, origin=kw.pop("origin", ORIGIN))
    ch = json.loads(await ws.recv())
    client_nonce = secrets.token_hex(16)
    msg: dict[str, Any] = {
        "type": "auth_response",
        "nonce": ch["nonce"],
        "client_nonce": client_nonce,
        "client_id": client_id,
        "proof": compute_hmac_proof(token, ch["nonce"], client_id),
    }
    if kw.get("claim"):
        msg["control_claim"] = kw["claim"]
    await ws.send(json.dumps(msg))
    with pytest.raises(websockets.exceptions.ConnectionClosed) as exc_info:
        for _ in range(5):
            await asyncio.wait_for(ws.recv(), timeout=3.0)
    return exc_info.value.rcvd.code


async def _recv_until(ws: Any, pred: Callable[[dict[str, Any]], bool], timeout: float = 4.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("expected frame not received")
        frame = json.loads(await asyncio.wait_for(ws.recv(), timeout=remaining))
        if pred(frame):
            return frame


class MockExtension:
    """Key-verified mock worker: answers tool calls and queues approval requests."""

    def __init__(self, ws: Any, key: str) -> None:
        self.ws = ws
        self.key = key
        self.frames: list[dict[str, Any]] = []
        self.tool_invokes: list[dict[str, Any]] = []
        self.approvals: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self._task = asyncio.create_task(self._loop())

    async def _loop(self) -> None:
        try:
            async for raw in self.ws:
                m = json.loads(raw)
                self.frames.append(m)
                if m.get("type") == "tool_invoke":
                    if m["tool"] == "__internal_get_tab_url":
                        result: dict[str, Any] = {"url": PAGE_URL}
                    elif m["tool"] == "__internal_describe_target":
                        # W1_CLICK (H1): the Hub reads the exact target before it asks for approval
                        inner = m["args"]["args"]
                        result = {
                            "url": PAGE_URL,
                            "targets": [{"ref": inner.get("ref_id"), "role": "button", "tag": "button",
                                         "name": "Save", "binding_hash": "00112233aabbccdd"}],
                        }
                    else:
                        self.tool_invokes.append(m)
                        result = {"done": m["tool"]}
                    await self.ws.send(
                        json.dumps(
                            {
                                "type": "tool_result",
                                "request_id": m["request_id"],
                                "ok": True,
                                "result": result,
                                "current_url": PAGE_URL,
                            }
                        )
                    )
                elif m.get("type") == "approval_request":
                    await self.approvals.put(m)
        except websockets.exceptions.ConnectionClosed:
            pass

    async def sync_tab(self, state: HubState) -> None:
        await self.ws.send(
            json.dumps({"type": "tab_state_sync", "full_replace": True, "active_tab_id": 3, "tabs": {"3": PAGE_URL}})
        )
        await wait_until(lambda: state._active_tab_id == 3, desc="tab sync")

    async def send_signed(self, payload: dict[str, Any], **kw: Any) -> None:
        await self.ws.send(json.dumps(build_control_envelope(self.key, payload, **kw)))

    async def close(self) -> None:
        self._task.cancel()
        await self.ws.close()


async def _extension(ws_url: str, token: str, key: str, client_id: str = "bg:real") -> tuple[MockExtension, dict[str, Any]]:
    ws, auth_ok, _ = await _open(ws_url, token, client_id, proof_key=key, claim=key)
    assert auth_ok["control_status"] in ("claimed", "proven")
    return MockExtension(ws, key), auth_ok


def _new_key() -> str:
    return secrets.token_hex(32)


# --------------------------------------------------------------------------- H2


async def test_h2_token_holders_cannot_approve_change_mode_or_resume(tmp_path, monkeypatch) -> None:
    """Rogue clients with hub_token (any client id) are refused; the real Side Panel signature works."""
    async with _hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        token = cfg.load_token()
        key = _new_key()
        ext, auth_ok = await _extension(ws_url, token, key)
        assert auth_ok["control_status"] == "claimed"
        rogue, rogue_ok, _ = await _open(ws_url, token, "rogue:local-proc", claim=_new_key())
        assert rogue_ok["control_status"] == "none"
        ipc = HubIpcClient(cfg)
        try:
            await ext.sync_tab(state)
            click = asyncio.create_task(ipc.call_tool("browser_click_ref", {"tab_id": 3, "ref_id": "e1"}))
            req = await asyncio.wait_for(ext.approvals.get(), timeout=5.0)
            aid = req["approval_id"]

            # 1. Unsigned approval from a token holder: rejected, approval still pending
            await rogue.send(json.dumps({"type": "approval_decision", "approval_id": aid, "decision": "approve_once"}))
            err = await _recv_until(rogue, lambda f: f.get("type") == "error")
            assert err["code"] == "control_rejected" and err["rejected_type"] == "approval_decision"
            assert err["approval_request"]["approval_id"] == aid

            # 2. Envelope signed with a key the rogue made up: rejected too
            forged = build_control_envelope(_new_key(), {"type": "approval_decision", "approval_id": aid, "decision": "approve_once"})
            await rogue.send(json.dumps(forged))
            assert (await _recv_until(rogue, lambda f: f.get("type") == "error"))["code"] == "control_rejected"

            # 3. Mode change and resume from a token holder: rejected, nothing persisted
            await rogue.send(json.dumps({"type": "policy_update", "mode": "unattended"}))
            err_pol = await _recv_until(rogue, lambda f: f.get("type") == "error")
            assert err_pol["policy"]["mode"] == "strict"
            await rogue.send(json.dumps({"type": "resume", "reason": "x"}))
            assert (await _recv_until(rogue, lambda f: f.get("type") == "error"))["rejected_type"] == "resume"
            await asyncio.sleep(0.1)
            assert state.policy.mode.value == "strict"
            assert not cfg.hub_config_path.exists() or json.loads(cfg.hub_config_path.read_text())["policy"]["mode"] == "strict"
            assert aid in state._pending_approvals and not click.done()

            # 4. Unsigned approval on the real extension socket (e.g. a forged "bg:" frame): rejected
            await ext.ws.send(json.dumps({"type": "approval_decision", "approval_id": aid, "decision": "approve_once"}))
            await wait_until(
                lambda: any(f.get("code") == "control_rejected" for f in ext.frames), desc="ext rejection"
            )
            assert not click.done()

            # 5. The Side Panel's signed approval goes through
            await ext.send_signed({"type": "approval_decision", "approval_id": aid, "decision": "approve_once", "host": "example.com"})
            res = await asyncio.wait_for(click, timeout=5.0)
            assert res["ok"] is True
            assert [t["tool"] for t in ext.tool_invokes] == ["browser_click_ref"]
            assert any(e["decision"] == "rejected" and e["tool"] == "approval_decision" for e in state._audit_ring)
        finally:
            await ipc._close_conn()
            await rogue.close()
            await ext.close()


async def test_h2_extension_slot_needs_the_key_while_real_extension_is_connected(tmp_path, monkeypatch) -> None:
    async with _hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        token = cfg.load_token()
        key = _new_key()
        ext, _ = await _extension(ws_url, token, key)
        try:
            # A local process asking for the slot with its own claim, or none, is refused
            assert await _expect_close(ws_url, token, "bg:rogue", claim=_new_key()) == 4409
            assert await _expect_close(ws_url, token, "bg:rogue2") == 4409
            assert state.extension_ws is not None
            first_ws = state.extension_ws

            # The same browser session reconnecting (worker restart keeps the key) supersedes cleanly
            ext2, auth2 = await _extension(ws_url, token, key, client_id="bg:real-restarted")
            assert auth2["control_status"] == "proven"
            assert state.extension_ws is not first_ws
            await asyncio.wait_for(ext._task, timeout=3.0)  # the old socket's reader ends when the Hub closes it
            assert ext.ws.close_code == 4409
            await ext2.close()
        finally:
            await ext.close()


async def test_h2_bg_prefix_without_key_is_only_a_plain_client(tmp_path, monkeypatch) -> None:
    async with _hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        token = cfg.load_token()
        legacy, auth_ok, _ = await _open(ws_url, token, "bg:no-key")
        try:
            assert auth_ok["control_status"] == "none"
            assert state.extension_ws is None
            await legacy.send(json.dumps({"type": "tab_state_sync", "tabs": {"9": PAGE_URL}, "active_tab_id": 9}))
            await legacy.send(json.dumps(build_control_envelope(_new_key(), {"type": "policy_update", "mode": "unattended"})))
            err = await _recv_until(legacy, lambda f: f.get("type") == "error")
            assert err["code"] == "control_rejected"
            assert state._tab_urls == {} and state.policy.mode.value == "strict"
        finally:
            await legacy.close()


async def test_h2_signatures_reject_replay_stale_mismatch_and_hub_acts_on_signed_body(tmp_path, monkeypatch) -> None:
    async with _hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        token = cfg.load_token()
        key = _new_key()
        ext, _ = await _extension(ws_url, token, key)
        try:
            ok_frame = json.dumps(build_control_envelope(key, {"type": "policy_update", "mode": "balanced"}))
            await ext.ws.send(ok_frame)
            await wait_until(lambda: state.policy.mode.value == "balanced", desc="signed mode change")

            def rejections() -> int:
                return sum(1 for f in ext.frames if f.get("code") == "control_rejected")

            # Replay of the exact same signed frame
            state.apply_policy_update(PolicyUpdateMsg(mode="strict"))
            await ext.ws.send(ok_frame)
            await wait_until(lambda: rejections() == 1, desc="replay rejected")
            assert state.policy.mode.value == "strict"

            # Signature older than the 120 s window
            old_ts = int(time.time() * 1000) - 10 * 60 * 1000
            await ext.ws.send(json.dumps(build_control_envelope(key, {"type": "policy_update", "mode": "unattended"}, ts_ms=old_ts)))
            await wait_until(lambda: rejections() == 2, desc="stale rejected")

            # Signed body of a different type cannot be re-labelled
            env = build_control_envelope(key, {"type": "approval_decision", "approval_id": "x", "decision": "approve_once"})
            env["type"] = "policy_update"
            await ext.ws.send(json.dumps(env))
            await wait_until(lambda: rejections() == 3, desc="type mismatch rejected")

            # Tampered signature
            env2 = build_control_envelope(key, {"type": "policy_update", "mode": "unattended"})
            env2["control"]["sig"] = "0" * 64
            await ext.ws.send(json.dumps(env2))
            await wait_until(lambda: rejections() == 4, desc="bad sig rejected")
            assert state.policy.mode.value == "strict"

            # Unsigned outer fields are ignored: the Hub applies the signed body only
            env3 = build_control_envelope(key, {"type": "policy_update", "mode": "balanced"})
            env3["mode"] = "unattended"
            await ext.ws.send(json.dumps(env3))
            await wait_until(lambda: state.policy.mode.value == "balanced", desc="signed body applied")
            assert rejections() == 4
        finally:
            await ext.close()


async def test_h2_new_key_resets_relaxed_mode_and_session_grants(tmp_path, monkeypatch) -> None:
    async with _hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        token = cfg.load_token()
        observer, _, _ = await _open(ws_url, token, "sp:observer")
        key1 = _new_key()
        ext1, _ = await _extension(ws_url, token, key1)
        await ext1.send_signed({"type": "policy_update", "mode": "unattended"})
        await wait_until(lambda: state.policy.mode.value == "unattended", desc="relaxed mode")
        state.policy.session_allowed_hosts.add("example.com")
        await ext1.close()
        await wait_until(lambda: state.extension_ws is None, desc="first browser session gone")

        # A new browser session (new key, cannot prove the old one) reconnects
        ws2, auth2, policy2 = await _open(ws_url, token, "bg:new-session", claim=_new_key())
        try:
            assert auth2["control_status"] == "claimed"
            assert auth2["policy_mode"] == "strict"
            assert policy2["policy"]["mode"] == "strict" and "reset" in policy2["notice"]
            assert state.policy.session_allowed_hosts == set()
            assert json.loads(cfg.hub_config_path.read_text())["policy"]["mode"] == "strict"
            # P1-3: Unprivileged `sp:observer` (`role="client"`) must not eavesdrop on policy_state broadcasts
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(observer.recv(), timeout=0.25)
            assert any(e["tool"] == "control_key" and e["decision"] == "replaced" for e in state._audit_ring)
        finally:
            await ws2.close()
            await observer.close()


async def test_h2_hub_restart_first_claim_keeps_the_persisted_mode(tmp_path, monkeypatch) -> None:
    def _persist_unattended(cfg: HubConfig) -> None:
        cfg.config_dir.mkdir(parents=True, exist_ok=True)
        cfg.hub_config_path.write_text(json.dumps({"policy": {"mode": "unattended"}}), encoding="utf-8")

    async with _hub(tmp_path, monkeypatch, before_start=_persist_unattended) as (cfg, state, ws_url):
        ws, auth_ok, policy = await _open(ws_url, cfg.load_token(), "bg:after-hub-restart", claim=_new_key())
        try:
            assert auth_ok["control_status"] == "claimed"
            assert auth_ok["policy_mode"] == "unattended"
            assert "notice" not in policy
        finally:
            await ws.close()


async def test_h2_control_key_is_never_written_to_disk(tmp_path, monkeypatch) -> None:
    async with _hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        token = cfg.load_token()
        key = _new_key()
        ext, _ = await _extension(ws_url, token, key)
        try:
            await ext.send_signed({"type": "policy_update", "mode": "balanced"})
            await wait_until(lambda: state.policy.mode.value == "balanced", desc="mode change")
            await ext.ws.send(json.dumps({"type": "policy_update", "mode": "strict"}))  # rejected + logged
            await wait_until(lambda: any(f.get("code") == "control_rejected" for f in ext.frames), desc="rejection")
            assert key not in repr(state.control_keys)
        finally:
            await ext.close()
        for folder in (cfg.config_dir, cfg.runtime_dir):
            for path in folder.rglob("*"):
                if path.is_file():
                    assert key.encode() not in path.read_bytes(), f"control key leaked into {path}"


async def test_h2_ipc_clients_have_no_way_to_approve(tmp_path, monkeypatch) -> None:
    async with _hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        reader, writer = await asyncio.open_unix_connection(str(cfg.socket_path))
        try:
            for action in ("approval_decision", "policy_update", "resume"):
                writer.write(
                    (json.dumps({"action": action, "token": cfg.load_token(), "approval_id": "x", "decision": "approve_once", "mode": "unattended"}) + "\n").encode()
                )
                await writer.drain()
                reply = json.loads(await reader.readline())
                assert reply["ok"] is False and "Unknown IPC action" in reply["error"]
            assert state.policy.mode.value == "strict"
        finally:
            writer.close()
            await writer.wait_closed()


def test_h2_control_key_authority_unit() -> None:
    auth = ControlKeyAuthority()
    key = "5a" * 32
    assert auth.verify_envelope("resume", {"v": 1})[0] is None  # no key installed yet
    assert auth.install(key) is False
    assert auth.install(key) is False  # same key again is not a replacement
    assert compute_control_proof(key, "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210", "bg:vector") == (
        "9277a8506abf29fd85d5c9c915ee29a59e967dcf524fa5be140052614abd8dc9"
    )
    body = '{"type":"approval_decision","approval_id":"ap_vec","decision":"approve_once","host":"example.com"}'
    assert compute_control_signature(key, 1796300000000, "00112233445566778899aabbccddeeff", body) == (
        "d7ae0c565f457a2a26de82f759ea0e0d315b04bc76dd4cf97b9bcb38ed6fdd4e"
    )
    env = build_control_envelope(key, {"type": "resume", "reason": "resume_button"})
    parsed, reason = auth.verify_envelope("resume", env["control"])
    assert reason == "ok" and parsed == {"type": "resume", "reason": "resume_button"}
    assert auth.verify_envelope("resume", env["control"])[1] == "replayed signature nonce"
    assert auth.install("6b" * 32) is True
    assert auth.verify_envelope("resume", build_control_envelope(key, {"type": "resume"})["control"])[1] == "invalid signature"
    with pytest.raises(ValueError):
        auth.install("not-hex")
    # Malformed (non-hex, non-ASCII) proofs and signatures are refused instead of raising TypeError
    assert auth.proof_matches("é" * 64, "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210", "bg:x") is False
    bad_sig = dict(build_control_envelope("6b" * 32, {"type": "resume"})["control"], sig="é" * 64)
    assert auth.verify_envelope("resume", bad_sig)[1] == "invalid signature"


# --------------------------------------------------------------------------- M9


async def test_m9_bad_origin_flood_does_not_lock_out_the_real_extension(tmp_path, monkeypatch) -> None:
    async with _hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        for _ in range(40):
            with pytest.raises(websockets.exceptions.InvalidStatus) as exc_info:
                await websockets.connect(ws_url, origin="https://evil.example.com")
            assert exc_info.value.response.status_code == 403
        ws, auth_ok, _ = await _open(ws_url, cfg.load_token(), "bg:real", claim=_new_key())
        try:
            assert auth_ok["control_status"] == "claimed"
        finally:
            await ws.close()
        events = [
            json.loads(line)
            for line in state.telemetry.current_events_path().read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        rejected = [e for e in events if e.get("event") == "transport" and e.get("kind") == "ws_origin_rejected"]
        assert 1 <= len(rejected) <= 30, "origin-rejection telemetry must be rate limited"


async def test_m9_flood_from_another_extension_id_does_not_lock_out_this_one(tmp_path, monkeypatch) -> None:
    async with _hub(tmp_path, monkeypatch, pinned=False) as (cfg, state, ws_url):
        other_origin = f"chrome-extension://{OTHER_EXT_ID}"
        limited = 0
        for _ in range(34):
            try:
                ws = await websockets.connect(ws_url, origin=other_origin)
            except websockets.exceptions.InvalidStatus as exc:
                assert exc.response.status_code == 403
                limited += 1
                continue
            await ws.recv()  # challenge
            await ws.send("not-an-auth-response")
            with pytest.raises(websockets.exceptions.ConnectionClosed):
                await asyncio.wait_for(ws.recv(), timeout=3.0)
        assert limited >= 1, "the flooding extension ID must hit its own limit"
        ws, auth_ok, _ = await _open(ws_url, cfg.load_token(), "bg:real", claim=_new_key())
        try:
            assert auth_ok["type"] == "auth_ok"
        finally:
            await ws.close()


def test_m9_rate_limiter_prunes_idle_buckets() -> None:
    lim = SlidingWindowRateLimiter(max_events=2, window_seconds=1.0, max_keys=16)
    for i in range(16):
        assert lim.allow(f"k{i}", now=0.0)[0] is True
    assert lim.allow("fresh", now=5.0)[0] is True
    assert set(lim._events) == {"fresh"}
    assert lim.allow("fresh", now=5.1)[0] is True
    assert lim.allow("fresh", now=5.2)[0] is False


# --------------------------------------------------------------------------- M12


async def test_m12_stop_latch_refuses_every_source_until_signed_resume(tmp_path, monkeypatch) -> None:
    async with _hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        token = cfg.load_token()
        key = _new_key()
        ext, _ = await _extension(ws_url, token, key)
        await ext.send_signed({"type": "policy_update", "mode": "unattended"})
        await wait_until(lambda: state.policy.mode.value == "unattended", desc="unattended")
        rogue, _, _ = await _open(ws_url, token, "rogue:local-proc")
        ipc = HubIpcClient(cfg)
        try:
            await ext.sync_tab(state)
            assert (await ipc.call_tool("browser_click_ref", {"tab_id": 3, "ref_id": "e1"}))["ok"] is True

            await ext.ws.send(json.dumps({"type": "emergency_stop"}))
            await wait_until(lambda: state.stopped_by_user, desc="latch engaged")
            await wait_until(lambda: any(f.get("type") == "stop_state" and f["stopped"] for f in ext.frames), desc="stop_state")
            before = len(ext.tool_invokes)
            for tool in ("browser_click_ref", "browser_read_page"):
                res = await ipc.call_tool(tool, {"tab_id": 3, "ref_id": "e1"})
                assert res["ok"] is False and res["stopped_by_user"] is True
                assert "Stopped by user" in res["error"]
            sp_res = await state.invoke_browser_tool("browser_click_ref", {"tab_id": 3, "ref_id": "e1"}, source="sidepanel")
            assert sp_res["stopped_by_user"] is True
            assert len(ext.tool_invokes) == before, "no tool may reach the browser while stopped"

            late, late_ok, _ = await _open(ws_url, token, "sp:late")
            assert late_ok["stopped"] is True
            await late.close()

            # A token holder cannot lift the latch
            await rogue.send(json.dumps({"type": "resume", "reason": "new_prompt"}))
            err = await _recv_until(rogue, lambda f: f.get("type") == "error")
            assert err["rejected_type"] == "resume" and err["stopped"] is True
            assert state.stopped_by_user is True

            # The user resumes from the side panel (signed)
            await ext.send_signed({"type": "resume", "reason": "resume_button"})
            await wait_until(lambda: not state.stopped_by_user, desc="resumed")
            await wait_until(lambda: any(f.get("type") == "stop_state" and not f["stopped"] for f in ext.frames), desc="resume broadcast")
            assert (await ipc.call_tool("browser_click_ref", {"tab_id": 3, "ref_id": "e1"}))["ok"] is True
            decisions = [e["decision"] for e in state._audit_ring]
            assert "stopped_by_user" in decisions and "resumed" in decisions
        finally:
            await ipc._close_conn()
            await rogue.close()
            await ext.close()


async def test_m12_latch_is_set_before_the_async_cleanup_runs(tmp_path, monkeypatch) -> None:
    from hub.ws_handler import _dispatch_ws_message

    cfg = HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        agy_binary="nonexistent-test-agy-binary",
    )
    state = HubState(cfg)
    await _dispatch_ws_message(state, None, "client", "emergency_stop", {})  # type: ignore[arg-type]
    assert state.stopped_by_user is True  # before the spawned emergency_stop task has run
    res = await state.invoke_browser_tool("browser_click_ref", {"ref_id": "e1"})
    assert res["stopped_by_user"] is True
    await asyncio.gather(*list(state._bg_tasks), return_exceptions=True)


async def test_m12_resume_during_stop_cleanup_is_not_undone(tmp_path, monkeypatch) -> None:
    from hub.ws_handler import _dispatch_ws_message

    cfg = HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        agy_binary="nonexistent-test-agy-binary",
    )
    state = HubState(cfg)
    sent: list[dict] = []

    async def _capture(payload):
        sent.append(payload)

    monkeypatch.setattr(state, "broadcast_to_ui", _capture)
    await _dispatch_ws_message(state, None, "client", "emergency_stop", {})  # type: ignore[arg-type]
    assert await state.resume_after_stop(reason="resume_button") is True  # lands before the cleanup task runs
    await asyncio.gather(*list(state._bg_tasks), return_exceptions=True)
    assert state.stopped_by_user is False
    assert [p["stopped"] for p in sent if p.get("type") == "stop_state"] == [False, False]
    # A direct call (no prior synchronous latch) still latches
    await state.emergency_stop()
    assert state.stopped_by_user is True and sent[-1] == {"type": "stop_state", "stopped": True}


# --------------------------------------------------------------------------- L6


async def test_l6_handler_error_is_logged_with_client_and_role(tmp_path, monkeypatch, caplog) -> None:
    import hub.ws_handler as ws_handler

    real_dispatch = ws_handler._dispatch_ws_message

    async def _boom(state, websocket, role, msg_type, data, **kw):
        if msg_type == "get_history":
            raise RuntimeError("boom_in_dispatch")
        return await real_dispatch(state, websocket, role, msg_type, data, **kw)

    monkeypatch.setattr(ws_handler, "_dispatch_ws_message", _boom)
    async with _hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        ws, _, _ = await _open(ws_url, cfg.load_token(), "bg:l6", claim=_new_key())
        try:
            with caplog.at_level(logging.WARNING, logger="hub.ws_handler"):
                await ws.send(json.dumps({"type": "get_history"}))
                err_frame = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
                assert err_frame["type"] == "error"
                assert "get_history" in err_frame["error"]
            # M3-8: per-frame handler exception must stay isolated and never tear down the extension socket
            await ws.send(json.dumps({"type": "ping"}))
            assert json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))["type"] == "pong"
            assert state.extension_ws is not None
            errors = [r for r in caplog.records if r.name == "hub.ws_handler" and r.levelno >= logging.ERROR]
            assert errors, "handler error must be logged"
            assert "client_id=bg:l6" in errors[0].getMessage() and "role=extension" in errors[0].getMessage()
            assert errors[0].exc_info and "boom_in_dispatch" in str(errors[0].exc_info[1])
        finally:
            await ws.close()
        await wait_until(lambda: state.extension_ws is None, desc="cleanup")


async def test_l6_binary_frame_gets_an_error_and_the_connection_stays_open(tmp_path, monkeypatch, caplog) -> None:
    async with _hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        ws, _, _ = await _open(ws_url, cfg.load_token(), "sp:binary")
        try:
            with caplog.at_level(logging.WARNING, logger="hub.ws_handler"):
                await ws.send(b"\x00\x01binary")
                err = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
                assert err["type"] == "error" and "Binary frames" in err["error"]
            await ws.send(json.dumps({"type": "ping"}))
            assert json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))["type"] == "pong"
            assert any("client_id=sp:binary" in r.getMessage() for r in caplog.records if r.name == "hub.ws_handler")
        finally:
            await ws.close()


def test_l6_ws_handler_has_no_silent_exception_handlers() -> None:
    tree = ast.parse((ROOT / "hub" / "ws_handler.py").read_text(encoding="utf-8"))
    silent = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            catches_all = node.type is None or (isinstance(node.type, ast.Name) and node.type.id in ("Exception", "BaseException"))
            if catches_all and all(isinstance(stmt, ast.Pass) for stmt in node.body):
                silent.append(node.lineno)
    assert silent == [], f"bare 'except Exception: pass' at lines {silent}"


# --------------------------------------------------------------------------- C8


async def test_c8_auth_ok_lists_only_approvals_the_hub_still_waits_on(tmp_path, monkeypatch) -> None:
    async with _hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        token = cfg.load_token()
        key = _new_key()
        ext, auth1 = await _extension(ws_url, token, key)
        assert auth1["pending_approvals"] == []
        ipc = HubIpcClient(cfg)
        try:
            await ext.sync_tab(state)
            click = asyncio.create_task(ipc.call_tool("browser_click_ref", {"tab_id": 3, "ref_id": "e1"}))
            req = await asyncio.wait_for(ext.approvals.get(), timeout=5.0)

            # P1-3: Unprivileged `sp:viewer` (`role="client"`) never receives pending approval payloads,
            # while the Hub tracks the live pending approval for the key-verified extension.
            viewer, viewer_ok, _ = await _open(ws_url, token, "sp:viewer")
            assert viewer_ok["pending_approvals"] == []
            assert [a["approval_id"] for a in state.pending_approval_payloads()] == [req["approval_id"]]
            assert state.pending_approval_payloads()[0]["tool"] == "browser_click_ref"
            await viewer.close()

            # Worker restart: the socket drops, the Hub fails the approval, the new worker re-syncs to []
            await ext.close()
            res = await asyncio.wait_for(click, timeout=5.0)
            assert res["ok"] is False
            ext2, auth2 = await _extension(ws_url, token, key, client_id="bg:restarted")
            assert auth2["control_status"] == "proven"
            assert auth2["pending_approvals"] == []
            assert state._approval_payloads == {}
            await ext2.close()
        finally:
            await ipc._close_conn()
