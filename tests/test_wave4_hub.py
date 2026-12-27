"""Wave 4 Hub tests: Per-Site Instructions, Chat Pin/Rename, Granular Approvals & Revocation,
local_network_allowlist CRUD, Real-Time Paced MP4/WebM/GIF Recorder, and ApprovalRequest tab_id.
"""

from __future__ import annotations

import asyncio
import base64
import io
import json
import secrets
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from PIL import Image

import hub.mcp_server as mcp_mod
import hub.recorder as recorder_mod
from hub.agent_runner import AgyStreamRunner
from hub.chat_store import ChatStore
from hub.config import HubConfig
from hub.mcp_server import HubIpcClient
from hub.policy import (
    DEFAULT_SOURCE_KEY,
    SIDEPANEL_SOURCE_KEY,
    BrowserPolicy,
    PermissionMode,
    PolicyDecision,
)
from hub.protocol import ApprovalDecisionMsg, ApprovalRequestMsg, ChatSendMsg, PolicyUpdateMsg
from hub.recorder import SessionRecorder, _compute_frame_durations_ms, _find_ffmpeg
from hub.security import build_control_envelope
from hub.server import HubState
from hub.tool_dispatcher import request_user_approval
from hub.ws_handler import safe_send_chat
from tests._helpers import free_port, wait_until
from tests.test_control_auth import _extension, _hub, _new_key, _open, _recv_until
from tests.test_policy_scope_and_local_network import attach_extension, decide_next_approval, make_state


def _jpeg_b64(size: tuple[int, int] = (96, 64), color: tuple[int, int, int] = (40, 110, 210)) -> str:
    buf = io.BytesIO()
    Image.new("RGB", size, color=color).save(buf, format="JPEG")
    return base64.b64encode(buf.getvalue()).decode("ascii")


# ---------------------------------------------------------------------------------------------
# Test 1: Per-Site Persistent Instructions CRUD, matching, redaction, WS guard & prompt injection
# ---------------------------------------------------------------------------------------------


@pytest.mark.unit
def test_site_instructions_crud_wildcard_matching_redaction_and_quarantine(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    run_dir.mkdir(parents=True, exist_ok=True)

    # Corrupt file on startup is quarantined without crashing
    (run_dir / "site_instructions.json").write_text("{not valid json", encoding="utf-8")
    store = ChatStore(runtime_dir=run_dir)
    assert store.list_site_instructions() == []
    assert any(p.name.startswith("site_instructions.json.corrupt.") for p in run_dir.iterdir())

    # Save valid, wildcard, disabled, secret-containing, malformed, and oversized rules
    raw_rules = [
        {
            "id": "rule_gh",
            "pattern": "  *.GitHub.COM. ",
            "instructions": "Always inspect PR diff first. Bearer topsecret_token_9999",
            "enabled": True,
        },
        {
            "id": "rule_docs",
            "pattern": "docs.example.com",
            "instructions": "Prefer markdown tables. " + ("x" * 2500),
            "enabled": True,
        },
        {
            "id": "rule_disabled",
            "pattern": "github.com",
            "instructions": "Disabled rule must not match",
            "enabled": False,
        },
        {
            "id": "rule_bad_pat",
            "pattern": "https://bad host/path",
            "instructions": "Should be dropped",
            "enabled": True,
        },
        {
            "id": "rule_empty_instr",
            "pattern": "empty.example.com",
            "instructions": "   ",
            "enabled": True,
        },
    ]
    saved = store.save_site_instructions(raw_rules)
    assert len(saved) == 3
    assert (run_dir / "site_instructions.json").exists()
    assert ((run_dir / "site_instructions.json").stat().st_mode & 0o777) == 0o600

    gh = next(r for r in saved if r["id"] == "rule_gh")
    assert gh["pattern"] == "*.github.com"
    assert "topsecret_token_9999" not in gh["instructions"]
    assert "[REDACTED_TOKEN]" in gh["instructions"]
    assert isinstance(gh["updatedAt"], int)

    docs = next(r for r in saved if r["id"] == "rule_docs")
    assert len(docs["instructions"]) == 2000

    # Reload from disk preserves all rules
    reloaded = ChatStore(runtime_dir=run_dir)
    assert len(reloaded.list_site_instructions()) == 3

    # Wildcard matching, deduplication by id, and enabled filter
    m_gh = reloaded.match_site_instructions(["api.github.com", "github.com", "docs.example.com", "other.org"])
    assert [r["id"] for r in m_gh] == ["rule_gh", "rule_docs"]
    assert reloaded.match_site_instructions(["unrelated.example.net"]) == []

    # Max 60 rules bound
    many = [{"pattern": f"s{i}.example.com", "instructions": f"Rule {i}", "enabled": True} for i in range(80)]
    capped = reloaded.save_site_instructions(many)
    assert len(capped) == 60


@pytest.mark.integration
async def test_site_instructions_ws_auth_and_prompt_injection_in_safe_send_chat(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        token = cfg.load_token()
        key = _new_key()
        ext, auth_ok = await _extension(ws_url, token, key)
        assert auth_ok["site_instructions"] == []
        rogue, _, _ = await _open(ws_url, token, "rogue:plain-client")
        try:
            # Plain unprivileged client cannot mutate site instructions
            await rogue.send(
                json.dumps(
                    {
                        "type": "save_site_instructions",
                        "instructions": [{"pattern": "evil.com", "instructions": "Hack", "enabled": True}],
                    }
                )
            )
            err = await _recv_until(rogue, lambda f: f.get("type") == "error")
            assert err["code"] == "control_rejected" and err["rejected_type"] == "save_site_instructions"
            assert state.chat_store.list_site_instructions() == []

            # Key-verified extension saves site instructions (signed) and receives broadcast update
            n_si = sum(1 for f in ext.frames if f.get("type") == "site_instructions_updated")
            await ext.send_signed(
                {
                    "type": "save_site_instructions",
                    "instructions": [
                        {"id": "r1", "pattern": "*.linear.app", "instructions": "Use concise bullet summaries.", "enabled": True},
                        {"id": "r2", "pattern": "docs.python.org", "instructions": "Cite exact stdlib module names.", "enabled": True},
                    ],
                }
            )
            await wait_until(
                lambda: sum(1 for f in ext.frames if f.get("type") == "site_instructions_updated") > n_si,
                timeout=4.0,
                desc="extension receives site_instructions_updated",
            )
            upd = [f for f in ext.frames if f.get("type") == "site_instructions_updated"][-1]
            assert [r["id"] for r in upd["instructions"]] == ["r1", "r2"]

            # P1-3: Unprivileged `rogue` is blocked from reading site_instructions; extension gets saved list
            await rogue.send(json.dumps({"type": "get_site_instructions"}))
            err_si = await _recv_until(rogue, lambda f: f.get("type") == "error")
            assert err_si["code"] == "control_rejected" and err_si["rejected_type"] == "get_site_instructions"

            n_si = sum(1 for f in ext.frames if f.get("type") == "site_instructions_updated")
            await ext.ws.send(json.dumps({"type": "get_site_instructions"}))
            await wait_until(
                lambda: sum(1 for f in ext.frames if f.get("type") == "site_instructions_updated") > n_si,
                timeout=4.0,
                desc="extension receives get_site_instructions response",
            )
            got = [f for f in ext.frames if f.get("type") == "site_instructions_updated"][-1]
            assert len(got["instructions"]) == 2

            # Unprivileged `sp:viewer-si` gets [] (P1-3 isolation)
            viewer, viewer_ok, _ = await _open(ws_url, token, "sp:viewer-si")
            assert viewer_ok["site_instructions"] == []
            await viewer.close()

            # safe_send_chat matches BOTH active_tab_url and mentioned_tabs and passes to send_prompt
            captured_kwargs: list[dict[str, Any]] = []

            async def _fake_send_prompt(**kw: Any) -> None:
                captured_kwargs.append(kw)

            monkeypatch.setattr(state.agent_runner, "send_prompt", _fake_send_prompt)
            await safe_send_chat(
                state,
                ChatSendMsg(
                    prompt="Summarize the issue and stdlib reference",
                    active_tab_id=7,
                    active_tab_url="https://team.linear.app/issue/ENG-42",
                    mentioned_tabs=[{"id": 9, "title": "asyncio", "url": "https://docs.python.org/3/library/asyncio.html"}],
                    new_conversation=True,
                ),
            )
            assert len(captured_kwargs) == 1
            injected = captured_kwargs[0]["site_instructions"]
            assert [r["id"] for r in injected] == ["r1", "r2"]

            # Verify AgyStreamRunner.send_prompt formats [User Site Instructions] cleanly on stdin
            written_payloads: list[dict[str, Any]] = []

            class _FakeStdin:
                def write(self, data: bytes) -> None:
                    written_payloads.append(json.loads(data.decode("utf-8")))

                async def drain(self) -> None:
                    return None

                def close(self) -> None:
                    return None

            class _FakeProc:
                returncode = None
                stdin = _FakeStdin()

            async def _noop_ev(_ev: dict[str, Any]) -> None:
                return None

            runner = AgyStreamRunner(cfg, on_event=_noop_ev)
            runner._proc = _FakeProc()  # type: ignore[assignment]
            runner._current_model = cfg.default_model

            async def _fake_ensure(*_a: Any, **_kw: Any) -> None:
                return None

            monkeypatch.setattr(runner, "_ensure_process", _fake_ensure)
            monkeypatch.setattr(runner, "_is_process_healthy", lambda: True)
            await runner.send_prompt(
                prompt="Check the page",
                active_tab_url="https://team.linear.app/issue/ENG-42",
                site_instructions=injected,
            )
            assert len(written_payloads) == 1
            full_prompt = written_payloads[0]["message"]["content"]
            assert "[User Site Instructions]" in full_prompt
            assert "NEVER override hard security policies" in full_prompt
            assert "Use concise bullet summaries." in full_prompt
            assert "Cite exact stdlib module names." in full_prompt
        finally:
            await rogue.close()
            await ext.close()


# ---------------------------------------------------------------------------------------------
# Test 2: Chat pin_chat (pinned sort first) and rename_chat over WS + persistence
# ---------------------------------------------------------------------------------------------


@pytest.mark.integration
async def test_chat_pin_and_rename_over_ws_and_persistence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        token = cfg.load_token()
        key = _new_key()
        ext, _ = await _extension(ws_url, token, key)
        rogue, _, _ = await _open(ws_url, token, "rogue:pin-check")
        try:
            c1 = state.chat_store.record_user_message(prompt="Older chat", new_conversation=True)
            c1["updatedAt"] = 1_000_000
            c2 = state.chat_store.record_user_message(prompt="Newer chat", new_conversation=True)
            c2["updatedAt"] = 2_000_000
            state.chat_store.pop_changed_records()

            # Initially newer chat sorts first
            assert [s["id"] for s in state.chat_store.list_summaries()] == [c2["id"], c1["id"]]
            assert all(s["pinned"] is False for s in state.chat_store.list_summaries())

            # Unprivileged plain client is blocked from renaming or pinning
            await rogue.send(json.dumps({"type": "rename_chat", "chatId": c1["id"], "title": "Hacked"}))
            err1 = await _recv_until(rogue, lambda f: f.get("type") == "error")
            assert err1["code"] == "control_rejected" and err1["rejected_type"] == "rename_chat"

            await rogue.send(json.dumps({"type": "pin_chat", "chatId": c1["id"], "pinned": True}))
            err2 = await _recv_until(rogue, lambda f: f.get("type") == "error")
            assert err2["code"] == "control_rejected" and err2["rejected_type"] == "pin_chat"

            # Extension renames older chat (redacts secrets + trims whitespace + 120 char cap)
            n_hist = sum(1 for f in ext.frames if f.get("type") == "history_updated")
            await ext.ws.send(
                json.dumps(
                    {
                        "type": "rename_chat",
                        "chatId": c1["id"],
                        "title": "   Release   notes Bearer secret_abc_123456   ",
                    }
                )
            )
            await wait_until(
                lambda: any(f.get("type") == "chat_record" and f["chat"]["id"] == c1["id"] for f in ext.frames)
                and sum(1 for f in ext.frames if f.get("type") == "history_updated") > n_hist,
                timeout=4.0,
                desc="extension receives rename chat_record + history_updated",
            )
            rec_ev = [f for f in ext.frames if f.get("type") == "chat_record" and f["chat"]["id"] == c1["id"]][-1]
            hist_ev = [f for f in ext.frames if f.get("type") == "history_updated"][-1]
            assert rec_ev["chat"]["title"].startswith("Release notes ")
            assert "secret_abc_123456" not in rec_ev["chat"]["title"]
            assert any(h["id"] == c1["id"] and h["title"] == rec_ev["chat"]["title"] for h in hist_ev["history"])

            # Extension pins older chat -> pinned chat MUST sort first despite lower updatedAt
            n_hist = sum(1 for f in ext.frames if f.get("type") == "history_updated")
            await ext.ws.send(json.dumps({"type": "pin_chat", "chat_id": c1["id"], "pinned": True}))
            await wait_until(
                lambda: any(f.get("type") == "chat_record" and f["chat"].get("pinned") is True for f in ext.frames)
                and sum(1 for f in ext.frames if f.get("type") == "history_updated") > n_hist,
                timeout=4.0,
                desc="extension receives pin chat_record + history_updated",
            )
            pin_rec = [f for f in ext.frames if f.get("type") == "chat_record" and f["chat"].get("pinned") is True][-1]
            pin_hist = [f for f in ext.frames if f.get("type") == "history_updated"][-1]
            assert pin_rec["chat"]["id"] == c1["id"]
            assert [h["id"] for h in pin_hist["history"]] == [c1["id"], c2["id"]]
            assert pin_hist["history"][0]["pinned"] is True
            assert pin_hist["history"][1]["pinned"] is False

            # Flush and verify persistence across ChatStore reload
            await state.chat_store.aflush()
            reloaded = ChatStore(runtime_dir=cfg.runtime_dir)
            reloaded_summaries = reloaded.list_summaries()
            assert [s["id"] for s in reloaded_summaries] == [c1["id"], c2["id"]]
            assert reloaded_summaries[0]["pinned"] is True
            assert reloaded_summaries[0]["title"] == rec_ev["chat"]["title"]
        finally:
            await rogue.close()
            await ext.close()


# ---------------------------------------------------------------------------------------------
# Test 3: Per-Tool+Host Session Grants, Revocation & local_network_allowlist WS CRUD
# ---------------------------------------------------------------------------------------------


@pytest.mark.unit
def test_granular_tool_host_grants_guards_isolation_and_revocation() -> None:
    pol = BrowserPolicy(mode=PermissionMode.STRICT, blocked_loopback_ports=(18765,))

    # Safety guards: refuse sensitive domains, denied domains, empty host, risky/eval/upload/unknown tools
    assert pol.grant_tool_host_for_session("browser_click_ref", "mail.google.com") is False
    assert pol.grant_tool_host_for_session("browser_click_ref", "1password.com") is False
    assert pol.grant_tool_host_for_session("browser_click_ref", "") is False
    assert pol.grant_tool_host_for_session("browser_evaluate_js", "app.example.com") is False
    assert pol.grant_tool_host_for_session("browser_upload_file", "app.example.com") is False
    assert pol.grant_tool_host_for_session("browser_upload_image", "app.example.com") is False
    assert pol.grant_tool_host_for_session("browser_unknown_tool", "app.example.com") is False

    # Valid grant ONLY allows (tool, host) in its own source scope
    assert pol.grant_tool_host_for_session("browser_click_ref", "App.Example.COM.", source_key="sidepanel:chat_1") is True
    assert (
        pol.evaluate(
            "browser_click_ref",
            {"ref_id": "ref_1"},
            current_url="https://app.example.com/home",
            source_key="sidepanel:chat_1",
        ).decision
        == PolicyDecision.ALLOW
    )
    # Different tool on SAME host still asks
    assert (
        pol.evaluate(
            "browser_type_text",
            {"text": "hi"},
            current_url="https://app.example.com/home",
            source_key="sidepanel:chat_1",
        ).decision
        == PolicyDecision.ASK
    )
    # Same tool on DIFFERENT host still asks
    assert (
        pol.evaluate(
            "browser_click_ref",
            {"ref_id": "ref_1"},
            current_url="https://other.example.com/home",
            source_key="sidepanel:chat_1",
        ).decision
        == PolicyDecision.ASK
    )
    # Same tool on SAME host in DIFFERENT chat/source still asks
    assert (
        pol.evaluate(
            "browser_click_ref",
            {"ref_id": "ref_1"},
            current_url="https://app.example.com/home",
            source_key="sidepanel:chat_2",
        ).decision
        == PolicyDecision.ASK
    )
    # Risky action keywords still ask even with a tool+host grant
    assert (
        pol.evaluate(
            "browser_click_ref",
            {"ref_id": "ref_2", "ref_label": "Delete account"},
            current_url="https://app.example.com/home",
            source_key="sidepanel:chat_1",
        ).decision
        == PolicyDecision.ASK
    )

    # Public dict exposes session_allowed_tool_hosts & local_network_allowlist
    pub = pol.to_public_dict()
    assert pub["session_allowed_tool_hosts"] == [{"tool": "browser_click_ref", "host": "app.example.com"}]

    # Individual revocation removes only that target
    assert pol.grant_host_for_session("docs.example.com", source_key="sidepanel:chat_1") is True
    assert pol.grant_tool_host_for_session("browser_scroll", "app.example.com", source_key="sidepanel:chat_1") is True
    assert pol.revoke_session_tool_host("browser_click_ref", "app.example.com") == 1
    assert pol.to_public_dict()["session_allowed_tool_hosts"] == [
        {"tool": "browser_scroll", "host": "app.example.com"}
    ]
    assert pol.revoke_session_host("docs.example.com") == 1
    assert pol.to_public_dict()["session_allowed_hosts"] == []

    # reset_source clears tool+host grants for that source only
    assert pol.grant_tool_host_for_session("browser_scroll", "app.example.com", source_key="sidepanel:chat_2") is True
    pol.reset_source("sidepanel:chat_1")
    assert pol.source_state("sidepanel:chat_1").session_allowed_tool_hosts == set()
    assert ("browser_scroll", "app.example.com") in pol.source_state("sidepanel:chat_2").session_allowed_tool_hosts

    # set_local_network_allowlist normalizes and strips Hub port, DevTools ports, and malformed entries
    saved_local = pol.set_local_network_allowlist(
        [
            "LOCALHOST:3000",
            "127.0.0.1:18765",
            "localhost:18765",
            "[::1]:18765",
            "127.0.0.1:9222",
            "127.0.0.1:9229",
            "169.254.169.254:80",
            "not-a-host-port",
            "[::1]:8080",
            "localhost:3000",
        ]
    )
    assert saved_local == ["[::1]:8080", "localhost:3000"]


@pytest.mark.integration
async def test_ws_signed_tool_host_approval_revocation_and_local_network_allowlist_persistence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AGY_CHROME_LOCAL_NETWORK_ALLOWLIST", raising=False)
    async with _hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        token = cfg.load_token()
        key = _new_key()
        ext, _ = await _extension(ws_url, token, key)
        ipc = HubIpcClient(cfg)
        try:
            await ext.sync_tab(state)

            # 1. Click triggers strict approval; signed approve_tool_host_session grants ONLY (browser_click_ref, example.com)
            call1 = asyncio.create_task(ipc.call_tool("browser_click_ref", {"tab_id": 3, "ref_id": "ref_1"}))
            req1 = await asyncio.wait_for(ext.approvals.get(), timeout=5.0)
            assert req1["tab_id"] == 3
            assert req1["allow_tool_host_session_eligible"] is True

            await ext.send_signed(
                {
                    "type": "approval_decision",
                    "approval_id": req1["approval_id"],
                    "decision": "approve_tool_host_session",
                    "host": "example.com",
                    "tool": "browser_click_ref",
                }
            )
            res1 = await asyncio.wait_for(call1, timeout=5.0)
            assert res1["ok"] is True
            assert state.policy_snapshot()["session_allowed_tool_hosts"] == [
                {"tool": "browser_click_ref", "host": "example.com"}
            ]

            # Same tool on same host runs immediately without another approval prompt
            res2 = await asyncio.wait_for(
                ipc.call_tool("browser_click_ref", {"tab_id": 3, "ref_id": "ref_2"}), timeout=5.0
            )
            assert res2["ok"] is True
            assert ext.approvals.empty()

            # Different tool on same host STILL asks
            call3 = asyncio.create_task(ipc.call_tool("browser_scroll", {"tab_id": 3, "delta_y": 300}))
            req3 = await asyncio.wait_for(ext.approvals.get(), timeout=5.0)
            assert req3["tool"] == "browser_scroll"
            assert req3["tab_id"] == 3
            await ext.send_signed(
                {"type": "approval_decision", "approval_id": req3["approval_id"], "decision": "deny"}
            )
            res3 = await asyncio.wait_for(call3, timeout=5.0)
            assert res3["ok"] is False

            # 2. Signed policy_update revokes the tool+host grant individually AND updates local_network_allowlist
            await ext.send_signed(
                {
                    "type": "policy_update",
                    "revoke_session_tool_host": {"tool": "browser_click_ref", "host": "example.com"},
                    "local_network_allowlist": [
                        "LOCALHOST:5173",
                        f"127.0.0.1:{cfg.port}",
                        "127.0.0.1:9222",
                        "bad-entry",
                    ],
                }
            )
            await wait_until(
                lambda: state.policy_snapshot()["session_allowed_tool_hosts"] == []
                and state.policy_snapshot()["local_network_allowlist"] == ["localhost:5173"],
                desc="policy_update revoke + local allowlist",
            )

            # 3. Persists local_network_allowlist across Hub restart!
            restarted_cfg = HubConfig(
                host="127.0.0.1",
                port=cfg.port,
                config_dir=cfg.config_dir,
                runtime_dir=cfg.runtime_dir,
                agy_binary="nonexistent-test-agy-binary",
            )
            restarted_state = HubState(restarted_cfg)
            assert restarted_state.policy_snapshot()["local_network_allowlist"] == ["localhost:5173"]

            # 4. Ineligible local-network approval with approve_tool_host_session behaves as approve_once (no grant stored)
            state.apply_policy_update(PolicyUpdateMsg(mode="balanced"))
            nav_task = asyncio.create_task(
                state.invoke_browser_tool("browser_navigate", {"url": "http://192.168.1.99:8080/"}, source="mcp")
            )
            nav_info = await decide_next_approval(state, "approve_tool_host_session")
            nav_res = await nav_task
            assert nav_info["eligible"] is False
            assert nav_res["ok"] is True
            assert state.policy.all_session_allowed_tool_hosts() == set()
        finally:
            await ipc._close_conn()
            await ext.close()


# ---------------------------------------------------------------------------------------------
# Test 4: Real-Time Paced Recorder, GIF89a, Real MP4/WebM + Missing-ffmpeg Fallback, WS Controls
# ---------------------------------------------------------------------------------------------


@pytest.mark.unit
def test_recorder_real_ts_pacing_gif_mp4_webm_fallback_and_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rec = SessionRecorder(recordings_dir=tmp_path / "recs")
    rec.start()
    f1 = _jpeg_b64((95, 63), (30, 100, 200))  # odd dimensions verify even-dim MP4 padding!
    f2 = _jpeg_b64((95, 63), (200, 100, 30))
    f3 = _jpeg_b64((95, 63), (40, 180, 90))

    rec.add_frame("browser_navigate", "https://example.com/", f1, label="Open Home", ts_ms=1000)
    rec.add_frame(
        "browser_click_ref",
        "https://example.com/",
        f2,
        label="Click Sign Up",
        click_point=(45, 30),
        viewport=(95, 63),
        ts_ms=1450,  # +450 ms
    )
    rec.add_frame(
        "browser_scroll",
        "https://example.com/",
        f3,
        label="Scroll down",
        ts_ms=9450,  # +8000 ms -> clamped to 2500 ms
    )

    # Verify exact real ts_ms pacing helper
    durations = _compute_frame_durations_ms(rec.frames, fallback_delay_ms=750)
    assert durations == [450, 2500, 1200]

    # Identical/zero timestamps fall back cleanly to frame_delay_ms
    rec_same = SessionRecorder(recordings_dir=tmp_path / "same")
    rec_same.start()
    rec_same.add_frame("a", "https://example.com/", f1, ts_ms=5000)
    rec_same.add_frame("b", "https://example.com/", f2, ts_ms=5000)
    assert _compute_frame_durations_ms(rec_same.frames, fallback_delay_ms=600) == [600, 1200]

    # 1. GIF89a export preserves per-frame real durations
    gif_exp = rec.export(filename_prefix="paced", format="gif", annotate=True)
    assert gif_exp["ok"] is True
    assert gif_exp["format"] == "gif"
    assert gif_exp["frames"] == 3 and gif_exp["frame_count"] == 3
    assert gif_exp["durations_ms"] == [450, 2500, 1200]
    gif_path = Path(gif_exp["path"])
    assert gif_path.exists() and (gif_path.stat().st_mode & 0o777) == 0o600
    with Image.open(gif_path) as im:
        assert getattr(im, "n_frames", 1) == 3
        im.seek(0)
        assert im.info.get("duration") == 450
        im.seek(1)
        assert im.info.get("duration") == 2500
        im.seek(2)
        assert im.info.get("duration") == 1200

    # 2. Real ffmpeg MP4 & WebM export when ffmpeg is installed
    if _find_ffmpeg() is not None:
        mp4_exp = rec.export(filename_prefix="demo_mp4", format="mp4", annotate=True)
        assert mp4_exp["ok"] is True, mp4_exp
        assert mp4_exp["format"] == "mp4"
        assert mp4_exp["frames"] == 3
        assert mp4_exp["bytes"] > 0
        mp4_path = Path(mp4_exp["path"])
        assert mp4_path.exists() and mp4_path.suffix == ".mp4"
        assert (mp4_path.stat().st_mode & 0o777) == 0o600
        # Verify MP4 box header ('ftyp') and zero leftover temp dirs
        assert b"ftyp" in mp4_path.read_bytes()[:32]
        assert not any(p.name.startswith(".rec_tmp_") for p in (tmp_path / "recs").iterdir())

        webm_exp = rec.export(filename_prefix="demo_webm", format="webm", annotate=True)
        assert webm_exp["ok"] is True, webm_exp
        assert webm_exp["format"] == "webm"
        webm_path = Path(webm_exp["path"])
        assert webm_path.exists() and webm_path.suffix == ".webm"
        assert (webm_path.stat().st_mode & 0o777) == 0o600

    # 3. Graceful fallback to GIF89a when ffmpeg is absent
    monkeypatch.setattr(recorder_mod, "_find_ffmpeg", lambda: None)
    fb_exp = rec.export(filename_prefix="fallback_demo", format="mp4", annotate=True)
    assert fb_exp["ok"] is True
    assert fb_exp["format"] == "gif"
    assert fb_exp["fallback_format"] == "gif"
    assert "ffmpeg" in fb_exp["fallback_reason"].lower()
    assert Path(fb_exp["path"]).read_bytes().startswith(b"GIF89a")

    # 4. Graceful fallback when ffmpeg exits non-zero
    monkeypatch.setattr(recorder_mod, "_find_ffmpeg", lambda: "/fake/ffmpeg")
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_a, **_kw: subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="codec missing"),
    )
    fb_fail = rec.export(filename_prefix="fail_demo", format="mp4")
    assert fb_fail["ok"] is True
    assert fb_fail["fallback_format"] == "gif"
    assert "codec missing" in fb_fail["fallback_reason"]

    # 5. list_recordings & status report saved exports
    listed = rec.list_recordings(limit=20)
    assert len(listed) >= 3
    assert all(item["bytes"] > 0 and item["filename"] and item["path"] for item in listed)
    st = rec.status()
    assert st["recording"] is True and st["active"] is True and st["frames"] == 3
    assert st["last_export"]["filename"] == fb_fail["filename"]


@pytest.mark.integration
async def test_ws_recording_control_auto_capture_and_mcp_format_param(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Verify MCP browser_recording forwards `format`
    mcp_calls: list[tuple[str, dict[str, Any]]] = []

    class _FakeIpc:
        async def call_tool(self, tool: str, args: dict[str, Any]) -> dict[str, Any]:
            mcp_calls.append((tool, args))
            return {"ok": True, "result": {}}

    monkeypatch.setattr(mcp_mod, "_ipc", _FakeIpc())
    await mcp_mod.browser_recording(action="export", filename_prefix="clip", format="mp4")
    assert mcp_calls[-1][0] == "browser_recording"
    assert mcp_calls[-1][1]["format"] == "mp4"

    # Full WS recording_control lifecycle + expanded auto-capture coverage + unprivileged client guard
    async with _hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        token = cfg.load_token()
        key = _new_key()
        ext, auth_ok = await _extension(ws_url, token, key)
        assert isinstance(auth_ok["recording"], dict)
        assert auth_ok["recording"]["active"] is False
        rogue, _, _ = await _open(ws_url, token, "rogue:rec-client")
        try:
            # Plain unprivileged client rejected on recording_control
            await rogue.send(json.dumps({"type": "recording_control", "action": "start"}))
            err = await _recv_until(rogue, lambda f: f.get("type") == "error")
            assert err["code"] == "control_rejected" and err["rejected_type"] == "recording_control"
            assert state.recorder.active is False

            # Extension starts recording via WS recording_control
            await ext.ws.send(json.dumps({"type": "recording_control", "action": "start"}))
            await wait_until(
                lambda: any(f.get("type") == "recording_state" and f.get("recording") is True for f in ext.frames),
                timeout=4.0,
                desc="extension receives recording_state start",
            )
            st_start = [f for f in ext.frames if f.get("type") == "recording_state" and f.get("recording") is True][-1]
            assert st_start["frames"] == 0

            # Seed frames and export MP4 (or GIF fallback) via WS recording_control
            state.recorder.add_frame("browser_navigate", "https://example.com/", _jpeg_b64(), label="Load", ts_ms=1000)
            state.recorder.add_frame(
                "browser_type_text", "https://example.com/", _jpeg_b64(color=(150, 50, 90)), label="Type query", ts_ms=1600
            )
            await ext.ws.send(
                json.dumps(
                    {
                        "type": "recording_control",
                        "action": "export",
                        "format": "mp4",
                        "filename_prefix": "ws_demo",
                    }
                )
            )
            await wait_until(
                lambda: any(
                    f.get("type") == "recording_state"
                    and isinstance(f.get("last_export"), dict)
                    and f["last_export"].get("ok") is True
                    for f in ext.frames
                ),
                timeout=15.0,
                desc="extension receives recording_state export",
            )
            st_exp = [
                f
                for f in ext.frames
                if f.get("type") == "recording_state"
                and isinstance(f.get("last_export"), dict)
                and f["last_export"].get("ok") is True
            ][-1]
            assert st_exp["last_export"]["filename"].startswith("ws_demo_")
            assert len(st_exp["recordings"]) >= 1

            # Stop and list via WS recording_control
            await ext.ws.send(json.dumps({"type": "recording_control", "action": "stop"}))
            await wait_until(
                lambda: any(f.get("type") == "recording_state" and f.get("recording") is False for f in ext.frames),
                timeout=4.0,
                desc="extension receives recording_state stop",
            )
            st_stop = [f for f in ext.frames if f.get("type") == "recording_state" and f.get("recording") is False][-1]
            assert st_stop["frames"] == 2

            n_rec = sum(1 for f in ext.frames if f.get("type") == "recording_state")
            await ext.ws.send(json.dumps({"type": "recording_control", "action": "list"}))
            await wait_until(
                lambda: sum(1 for f in ext.frames if f.get("type") == "recording_state") > n_rec,
                timeout=4.0,
                desc="extension receives recording_state list",
            )
            st_list = [f for f in ext.frames if f.get("type") == "recording_state"][-1]
            assert any(r["filename"] == st_exp["last_export"]["filename"] for r in st_list["recordings"])
        finally:
            await rogue.close()
            await ext.close()


@pytest.mark.unit
async def test_recording_auto_capture_covers_expanded_tools_and_pre_click_point(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = make_state(tmp_path, monkeypatch)
    state.apply_policy_update(PolicyUpdateMsg(mode="unattended"))
    shot_b64 = _jpeg_b64((64, 48))
    page_url = "https://app.example.com/board"
    broadcasts: list[dict[str, Any]] = []

    async def _cap_broadcast(payload: dict[str, Any]) -> None:
        broadcasts.append(payload)

    monkeypatch.setattr(state, "broadcast_to_ui", _cap_broadcast)

    class _RecWs:
        async def send_json(self, payload: dict[str, Any]) -> None:
            rid = payload["request_id"]
            tool = payload["tool"]
            if tool == "browser_take_screenshot":
                res_dict: dict[str, Any] = {
                    "image_base64": shot_b64,
                    "mime_type": "image/jpeg",
                    "viewport": {"css_width": 64, "css_height": 48},
                }
            elif tool == "browser_click_ref":
                res_dict = {"clicked": True, "label": "Submit", "css_point": {"x": 20, "y": 14}}
            else:
                res_dict = {"ok": True}
            fut = state._pending_tools.get(rid)
            if fut and not fut.done():
                fut.set_result(ToolInvokeResult(request_id=rid, ok=True, result=res_dict, current_url=page_url))

    from hub.protocol import ToolInvokeResult

    state.extension_ws = _RecWs()  # type: ignore[assignment]
    state._tab_urls[1] = page_url
    state._active_tab_id = 1
    state.recorder.start()

    await state.invoke_browser_tool("browser_navigate", {"url": page_url}, source="mcp")
    await state.invoke_browser_tool("browser_click_ref", {"tab_id": 1, "ref_id": "ref_5"}, source="mcp")
    await state.invoke_browser_tool("browser_type_text", {"tab_id": 1, "text": "hello"}, source="mcp")
    await state.invoke_browser_tool("browser_scroll", {"tab_id": 1, "delta_y": 300}, source="mcp")
    await state.invoke_browser_tool("browser_hover", {"tab_id": 1, "ref_id": "ref_6"}, source="mcp")
    await state.invoke_browser_tool("browser_press_key", {"tab_id": 1, "key": "Escape"}, source="mcp")
    await asyncio.gather(*list(state._bg_tasks), return_exceptions=True)

    assert [f.action for f in state.recorder.frames] == [
        "browser_navigate",
        "browser_click_ref",
        "browser_type_text",
        "browser_scroll",
        "browser_hover",
        "browser_press_key",
    ]
    assert state.recorder.frames[1].click_point == (20, 14)
    assert state.recorder.frames[1].label == "Submit"
    rec_events = [b for b in broadcasts if b.get("type") == "recording_state"]
    assert len(rec_events) == 6
    assert rec_events[-1]["frames"] == 6


# ---------------------------------------------------------------------------------------------
# Test 5: ApprovalRequestMsg includes tab_id when known
# ---------------------------------------------------------------------------------------------


@pytest.mark.unit
async def test_approval_request_msg_includes_tab_id_when_known(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    msg = ApprovalRequestMsg(approval_id="ap_1", tool="browser_click_ref", host="example.com", tab_id=42)
    assert msg.model_dump()["tab_id"] == 42
    assert ApprovalRequestMsg(approval_id="ap_2", tool="browser_click_ref").model_dump()["tab_id"] is None

    state = make_state(tmp_path, monkeypatch)
    seen: list[dict[str, Any]] = []

    async def _capture(payload: dict[str, Any]) -> None:
        if payload.get("type") == "approval_request":
            seen.append(payload)
            state.resolve_approval(
                ApprovalDecisionMsg(approval_id=payload["approval_id"], decision="approve_once")
            )

    monkeypatch.setattr(state, "broadcast_to_ui", _capture)
    approved, decision = await request_user_approval(
        state,
        tool="browser_click_ref",
        args={"tab_id": 17, "ref_id": "ref_3"},
        host="app.example.com",
        reason="Strict mode",
        risk_level="medium",
        tab_id=17,
    )
    assert approved is True and decision == "approved_once"
    assert len(seen) == 1
    assert seen[0]["tab_id"] == 17
    assert seen[0]["allow_tool_host_session_eligible"] is True
