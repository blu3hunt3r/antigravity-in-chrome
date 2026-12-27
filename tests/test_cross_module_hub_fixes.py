"""Regression tests for Whole-System Auditor 3 non-Module-6 Hub fixes (Worker B).

Covers:
1. [P1-3] SessionTabRouter.apply_sync(full_replace=True) preserves tombstones and rejects stale pre-full-replace writes.
2. [P1-4] SessionTabRouter updates chat_tab_ids on sidepanel tab switch / navigate / session_tabs open + clear_chat_tab.
3. [P1-5] _handle_update_plan isolates per-chat and default plans without overwriting the active chat's plan.
4. [P2-1] dispatch_with_recovery catches non-timeout transport exceptions in _resolve_local_network_stop.
5. [P2-3] BrowserPolicy isolates consecutive_blocks per scope for both `mode` and `terminal_mode` (keeping UNATTENDED exempt).
6. [P2-5] IPC cancel_request cannot spoof cross-session `tool_cancel` frames to the Chrome extension.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from hub.config import HubConfig
from hub.ipc_server import handle_unix_client
from hub.pipeline import batch_stage, dispatch_stage
from hub.pipeline.invoke_request import CallerIdentity
from hub.pipeline.session_tabs import _MAX_CLOSED_TAB_TOMBSTONES, SessionTabRouter
from hub.policy import BrowserPolicy, PermissionMode, PolicyDecision, PolicyEvaluation
from hub.protocol import ToolInvokeResult
from hub.server import HubState


def _make_state(tmp_path: Path) -> HubState:
    cfg = HubConfig(
        config_dir=tmp_path / "cfg",
        runtime_dir=tmp_path / "rt",
    )
    return HubState(cfg)


# ---------------------------------------------------------------------------
# 1. [P1-3] SessionTabRouter.apply_sync(full_replace=True) tombstones & stale writes
# ---------------------------------------------------------------------------


def test_full_replace_preserves_tombstones_and_blocks_resurrection() -> None:
    router = SessionTabRouter()
    assert router.apply_sync(
        {
            "epoch": "ep-1",
            "seq": 1,
            "full_replace": True,
            "active_tab_id": 10,
            "tabs": {"10": "https://keep.example/", "42": "https://closing.example/", "43": "https://also-gone.example/"},
            "tab_owners": {"42": "mcp:sessA", "43": "mcp:sessB"},
        }
    )
    baseline_seq = router.last_seq  # 1

    # Explicit close of tab 42 at seq=2
    assert router.apply_sync({"epoch": "ep-1", "seq": 2, "tabs": {"42": None}}) is True
    assert router._closed_tab_seqs[42] == 2

    # Full replace at seq=3: only tab 10 survives (42 was already closed; 43 disappeared silently)
    assert router.apply_sync(
        {
            "epoch": "ep-1",
            "seq": 3,
            "full_replace": True,
            "active_tab_id": 10,
            "tabs": {"10": "https://keep.example/"},
        }
    )
    assert router._last_full_replace_seq == 3
    assert router._closed_tab_seqs[42] == 2
    assert router._closed_tab_seqs[43] == 3

    # Stale pre-full-replace writes for 42, 43, and unknown tab 99 MUST all be rejected
    assert router.can_record_tab_url(42, baseline_seq=baseline_seq) is False
    assert router.can_record_tab_url(42, baseline_seq=None) is False
    assert router.can_record_tab_url(43, baseline_seq=baseline_seq) is False
    assert router.can_record_tab_url(43, baseline_seq=None) is False
    assert router.can_record_tab_url(99, baseline_seq=baseline_seq) is False

    # Stale tool result for tab 43 cannot resurrect tab_urls, viewport, or session bindings
    stale_res = ToolInvokeResult(
        request_id="req-stale",
        ok=True,
        result={"tab_id": 43, "viewport": {"width": 1024, "height": 768}},
        current_url="https://also-gone.example/stale",
    )
    router.sync_tool_result(
        "browser_navigate",
        {"url": "https://also-gone.example/stale", "new_tab": True},
        stale_res,
        source_key="mcp:sessB",
        baseline_seq=baseline_seq,
    )
    assert 43 not in router.tab_urls
    assert 43 not in router.tab_viewport_state
    assert router.session_active_tab_ids.get("mcp:sessB") != 43

    # Post-full-replace newly opened tab (baseline_seq == 3) IS allowed
    assert router.can_record_tab_url(77, baseline_seq=3) is True
    assert router.record_tab_url(77, "https://fresh.example/", baseline_seq=3) is True
    assert router.tab_urls[77] == "https://fresh.example/"

    # New epoch resets _last_full_replace_seq and tombstones cleanly
    router.reset_for_epoch("ep-2")
    assert router._last_full_replace_seq == 0
    assert router._closed_tab_seqs == {}


def test_full_replace_tombstone_table_stays_bounded() -> None:
    router = SessionTabRouter()
    initial_tabs = {str(i): f"https://tab-{i}.example/" for i in range(1, _MAX_CLOSED_TAB_TOMBSTONES + 50)}
    router.apply_sync({"epoch": "ep-1", "seq": 1, "full_replace": True, "tabs": initial_tabs})
    # All tabs vanish except tab 1
    router.apply_sync({"epoch": "ep-1", "seq": 2, "full_replace": True, "tabs": {"1": "https://tab-1.example/"}})
    assert len(router._closed_tab_seqs) == _MAX_CLOSED_TAB_TOMBSTONES
    # Even a tab whose tombstone was evicted past the cap is still rejected for stale baseline_seq < 2
    assert router.can_record_tab_url(2, baseline_seq=1) is False


# ---------------------------------------------------------------------------
# 2. [P1-4 (Part 1)] Side Panel chat_tab_ids updated on switch / navigate / session_tabs
# ---------------------------------------------------------------------------


def test_sidepanel_chat_tab_ids_updated_and_clearable() -> None:
    router = SessionTabRouter()
    router.apply_sync(
        {
            "epoch": "ep-1",
            "seq": 1,
            "full_replace": True,
            "active_tab_id": 10,
            "tabs": {
                "10": "https://a.example/",
                "20": "https://b.example/",
                "30": "https://c.example/",
                "40": "https://d.example/",
                "50": "https://e.example/",
                "99": "https://other-chat.example/",
            },
        }
    )
    router.pin_chat_tab("chat_A", 10)
    router.pin_chat_tab("chat_B", 99)

    # 1. browser_switch_tab updates chat_A's pin without affecting chat_B
    router.sync_tool_result(
        "browser_switch_tab",
        {"tab_id": 20},
        ToolInvokeResult(request_id="r1", ok=True, result={"tab_id": 20}, current_url="https://b.example/"),
        source_key="sidepanel:chat_A",
        baseline_seq=1,
    )
    assert router.chat_tab_ids["chat_A"] == 20
    assert router.chat_tab_ids["chat_B"] == 99

    # 2. browser_navigate(new_tab=True) updates chat_A's pin
    router.sync_tool_result(
        "browser_navigate",
        {"url": "https://c.example/", "new_tab": True},
        ToolInvokeResult(request_id="r2", ok=True, result={"tab_id": 30}, current_url="https://c.example/"),
        source_key="sidepanel:chat_A",
        baseline_seq=1,
    )
    assert router.chat_tab_ids["chat_A"] == 30

    # 3. browser_navigate returning a different tab_id (even without new_tab=True) updates chat_A's pin
    router.sync_tool_result(
        "browser_navigate",
        {"url": "https://d.example/"},
        ToolInvokeResult(request_id="r3", ok=True, result={"tab_id": 40}, current_url="https://d.example/"),
        source_key="sidepanel:chat:chat_A",
        baseline_seq=1,
    )
    assert router.chat_tab_ids["chat_A"] == 40

    # 4. browser_session_tabs(action="open") updates chat_A's pin
    router.sync_tool_result(
        "browser_session_tabs",
        {"action": "open", "url": "https://e.example/"},
        ToolInvokeResult(request_id="r4", ok=True, result={"tab_id": 50}, current_url="https://e.example/"),
        source_key="sidepanel:chat_A",
        baseline_seq=1,
    )
    assert router.chat_tab_ids["chat_A"] == 50

    # 5. browser_navigate with no explicit tab_id does NOT hijack chat_A to unrelated active_tab_id
    router.active_tab_id = 99
    router.sync_tool_result(
        "browser_navigate",
        {"url": "https://e.example/sub"},
        ToolInvokeResult(request_id="r5", ok=True, result={}, current_url="https://e.example/sub"),
        source_key="sidepanel:chat_A",
        baseline_seq=1,
    )
    assert router.chat_tab_ids["chat_A"] == 50

    # 6. External or spoofed source never mutates chat_tab_ids
    router.sync_tool_result(
        "browser_switch_tab",
        {"tab_id": 10},
        ToolInvokeResult(request_id="r6", ok=True, result={"tab_id": 10}, current_url="https://a.example/"),
        source_key="sidepanel:anonymous",
        baseline_seq=1,
    )
    assert router.chat_tab_ids == {"chat_A": 50, "chat_B": 99}

    # 7. clear_chat_tab helper unpins chat_A cleanly
    router.clear_chat_tab("chat_A")
    assert "chat_A" not in router.chat_tab_ids
    assert router.chat_tab_ids["chat_B"] == 99


# ---------------------------------------------------------------------------
# 3. [P1-5] _handle_update_plan does not clobber active chat's stored plan
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_update_plan_does_not_overwrite_active_chat_from_background_or_mcp(tmp_path: Path) -> None:
    state = _make_state(tmp_path)
    chat_a = "chat_alpha"
    chat_b = "chat_beta"
    state.chat_store.active_chat_id = chat_a

    # Chat A sets its plan
    res_a = await batch_stage._handle_update_plan(
        state,
        {"steps": [{"step": "Plan A step 1", "status": "in_progress"}]},
        "sidepanel",
        source_key=f"sidepanel:{chat_a}",
    )
    assert res_a["ok"] is True
    assert state.plans_by_chat[chat_a] == [{"step": "Plan A step 1", "status": "in_progress"}]
    assert state.current_plan == [{"step": "Plan A step 1", "status": "in_progress"}]

    # Background Chat B updates its own plan -> MUST NOT clobber active Chat A!
    res_b = await batch_stage._handle_update_plan(
        state,
        {"steps": [{"step": "Plan B step 1", "status": "done"}]},
        "sidepanel",
        source_key=f"sidepanel:{chat_b}",
    )
    assert res_b["ok"] is True
    assert state.plans_by_chat[chat_b] == [{"step": "Plan B step 1", "status": "done"}]
    assert state.plans_by_chat[chat_a] == [{"step": "Plan A step 1", "status": "in_progress"}]
    assert state.current_plan == [{"step": "Plan A step 1", "status": "in_progress"}]

    # External MCP caller (plan_chat_id=None) updates plan -> writes _default_plan, MUST NOT clobber Chat A!
    res_mcp = await batch_stage._handle_update_plan(
        state,
        {"steps": [{"step": "MCP external plan", "status": "pending"}]},
        "mcp",
        source_key="mcp:ext-session",
    )
    assert res_mcp["ok"] is True
    assert "chat_id" not in res_mcp["result"]
    assert state._default_plan == [{"step": "MCP external plan", "status": "pending"}]
    assert state.plans_by_chat[chat_a] == [{"step": "Plan A step 1", "status": "in_progress"}]
    assert state.current_plan == [{"step": "Plan A step 1", "status": "in_progress"}]

    # SimpleNamespace stub compatibility (with current_plan=[] and plans_by_chat={})
    stub_broadcasts: list[dict[str, Any]] = []

    async def _stub_broadcast(msg: dict[str, Any]) -> None:
        stub_broadcasts.append(msg)

    stub = SimpleNamespace(
        current_plan=[{"step": "Existing", "status": "done"}],
        plans_by_chat={},
        broadcast_to_ui=_stub_broadcast,
        record_audit=lambda **_kw: None,
        telemetry=SimpleNamespace(record_hub_tool=lambda **_kw: None),
    )
    res_stub_chat = await batch_stage._handle_update_plan(
        stub,  # type: ignore[arg-type]
        {"steps": [{"step": "Stub chat plan", "status": "in_progress"}]},
        "sidepanel",
        source_key="sidepanel:chat:stub-1",
    )
    assert res_stub_chat["ok"] is True
    assert stub.plans_by_chat["stub-1"] == [{"step": "Stub chat plan", "status": "in_progress"}]
    assert stub.current_plan == [{"step": "Existing", "status": "done"}]

    res_stub_ext = await batch_stage._handle_update_plan(
        stub,  # type: ignore[arg-type]
        {"steps": [{"step": "Stub external", "status": "pending"}]},
        "mcp",
        source_key="mcp:ext",
    )
    assert res_stub_ext["ok"] is True
    assert stub.current_plan == [{"step": "Stub external", "status": "pending"}]


# ---------------------------------------------------------------------------
# 4. [P2-1] Unhandled non-timeout transport exception in _resolve_local_network_stop
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_local_network_stop_transport_exception_returns_structured_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = _make_state(tmp_path)
    audits: list[dict[str, Any]] = []
    telems: list[dict[str, Any]] = []
    monkeypatch.setattr(state, "record_audit", lambda **kw: audits.append(kw))
    monkeypatch.setattr(state.telemetry, "record_hub_tool", lambda **kw: telems.append(kw))

    async def _fake_send_tool_invoke(*_args: Any, **_kwargs: Any) -> ToolInvokeResult:
        return ToolInvokeResult(
            request_id="req-1",
            ok=False,
            error="Blocked local redirect",
            local_network_block={
                "phase": "after",
                "url": "http://127.0.0.1:9000/admin",
                "ip": "127.0.0.1",
                "why": "loopback",
                "tab_id": 12,
            },
        )

    async def _boom_resolve(*_args: Any, **_kwargs: Any) -> Any:
        raise ConnectionResetError("extension websocket dropped mid-recovery")

    monkeypatch.setattr(dispatch_stage, "send_tool_invoke", _fake_send_tool_invoke)
    monkeypatch.setattr(dispatch_stage, "_resolve_local_network_stop", _boom_resolve)

    caller = CallerIdentity(source_key="mcp:sess1", wire_source="mcp", chat_id=None)
    evaluation = PolicyEvaluation(PolicyDecision.ALLOW, "allowed", risk_level="low", mode=PermissionMode.AUTONOMOUS)
    res, early, _note = await dispatch_stage.dispatch_with_recovery(
        state,
        caller=caller,
        tool="browser_navigate",
        args={"url": "https://example.com"},
        dispatch_args={"url": "https://example.com"},
        evaluation=evaluation,
        pinned_tab_id=12,
        was_approved=False,
        approved_origin=None,
        call_mode="autonomous",
        host="example.com",
        target_url="https://example.com",
        current_url="https://example.com",
        action_summary="Navigate",
        started=0.0,
        url_cache_hit=True,
        describe_timeout=1.0,
    )
    assert res is None
    assert early is not None
    assert early["ok"] is False
    assert "Extension transport error:" in early["error"]
    assert "extension websocket dropped mid-recovery" in early["error"]
    assert any(a.get("decision") == "transport_error" for a in audits)
    assert any(t.get("decision") == "transport_error" for t in telems)


# ---------------------------------------------------------------------------
# 5. [P2-3] Per-scope consecutive_blocks isolation when terminal_mode is None
# ---------------------------------------------------------------------------


def test_mode_consecutive_blocks_isolated_across_scopes_and_pruned() -> None:
    pol = BrowserPolicy(
        mode=PermissionMode.AUTONOMOUS,
        terminal_mode=None,
        auto_downgrade_threshold=3,
    )
    # 1 block each across 3 distinct chats/MCP sessions MUST NOT combine to downgrade mode
    assert pol.record_block("sidepanel:chat_A") is False
    assert pol.record_block("sidepanel:chat_B") is False
    assert pol.record_block("mcp:sess1") is False
    assert pol.mode == PermissionMode.AUTONOMOUS
    assert pol.consecutive_blocks == 1

    # 2 blocks on chat_A + 2 blocks on mcp:sess1 still MUST NOT downgrade
    assert pol.record_block("sidepanel:chat_A") is False
    assert pol.record_block("mcp:sess1") is False
    assert pol.mode == PermissionMode.AUTONOMOUS
    assert pol.consecutive_blocks == 2

    # Allow on mcp:sess1 resets ONLY mcp:sess1; chat_A remains at 2
    pol.record_allow("mcp:sess1")
    assert pol._mode_consecutive_blocks_by_scope.get("mcp:sess1", 0) == 0
    assert pol._mode_consecutive_blocks_by_scope.get("sidepanel:chat_A") == 2
    assert pol.consecutive_blocks == 2

    # reset_source prunes chat_B without disturbing chat_A
    pol.reset_source("sidepanel:chat_B")
    assert "sidepanel:chat_B" not in pol._mode_consecutive_blocks_by_scope
    assert pol.consecutive_blocks == 2

    # Third consecutive block within the SAME scope (chat_A) downgrades mode -> STRICT
    assert pol.record_block("sidepanel:chat_A") is True
    assert pol.mode == PermissionMode.STRICT
    assert pol.consecutive_blocks == 0
    assert pol._mode_consecutive_blocks_by_scope == {}


def test_reset_source_and_mode_change_prune_both_counters_and_unattended_exempt() -> None:
    # UNATTENDED remains exempt even after repeated blocks in the same scope
    pol_unatt = BrowserPolicy(mode=PermissionMode.UNATTENDED, terminal_mode=None, auto_downgrade_threshold=3)
    for _ in range(5):
        assert pol_unatt.record_block("sidepanel:chat_A") is False
    assert pol_unatt.mode == PermissionMode.UNATTENDED

    # reset_source prunes both mode and terminal_mode counters for that scope
    pol = BrowserPolicy(
        mode=PermissionMode.BALANCED,
        terminal_mode=PermissionMode.BALANCED,
        auto_downgrade_threshold=3,
    )
    pol.record_block("sidepanel:chat_1")
    pol.record_block("sidepanel:chat_1")
    pol.record_block("mcp:sess1")
    pol.record_block("mcp:sess1")
    assert pol.consecutive_blocks == 2
    assert pol.terminal_consecutive_blocks == 2

    pol.reset_source("sidepanel:chat_1")
    assert pol.consecutive_blocks == 0
    assert pol.terminal_consecutive_blocks == 2

    pol.reset_source("mcp:sess1")
    assert pol.terminal_consecutive_blocks == 0

    # Explicit mode change clears _mode_consecutive_blocks_by_scope
    pol.record_block("sidepanel:chat_1")
    assert pol.consecutive_blocks == 1
    pol.mode = PermissionMode.AUTONOMOUS
    assert pol.consecutive_blocks == 0
    assert pol._mode_consecutive_blocks_by_scope == {}


# ---------------------------------------------------------------------------
# 6. [P2-5] IPC cancel_request cannot spoof cross-session tool_cancel
# ---------------------------------------------------------------------------


class _FakeStreamWriter:
    """In-memory StreamWriter double that feeds written NDJSON lines into an asyncio.Queue."""

    def __init__(self) -> None:
        self.lines: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self._buf = bytearray()
        self._closing = False

    def is_closing(self) -> bool:
        return self._closing

    def write(self, data: bytes) -> None:
        self._buf.extend(data)
        while b"\n" in self._buf:
            idx = self._buf.index(b"\n")
            raw = bytes(self._buf[:idx])
            del self._buf[: idx + 1]
            if raw.strip():
                self.lines.put_nowait(json.loads(raw.decode("utf-8")))

    async def drain(self) -> None:
        await asyncio.sleep(0)

    def close(self) -> None:
        self._closing = True

    async def wait_closed(self) -> None:
        return None


@pytest.mark.asyncio
async def test_ipc_cancel_request_rejects_cross_session_tool_cancel_spoof(tmp_path: Path) -> None:
    state = _make_state(tmp_path)
    sent_to_ext: list[dict[str, Any]] = []
    ext_invoke_started = asyncio.Event()
    ext_req_ids: list[str] = []

    class _MockExtWS:
        async def send_json(self, payload: dict[str, Any]) -> None:
            sent_to_ext.append(payload)
            if payload.get("type") == "tool_invoke":
                ext_req_ids.append(payload["request_id"])
                ext_invoke_started.set()

    state.extension_ws = _MockExtWS()  # type: ignore[assignment]
    state.policy.mode = PermissionMode.UNATTENDED
    state.policy.terminal_mode = PermissionMode.UNATTENDED
    state.tab_router.apply_sync(
        {
            "epoch": "ep-1",
            "seq": 1,
            "full_replace": True,
            "active_tab_id": 7,
            "tabs": {"7": "https://victim.example/"},
        }
    )

    token = state.token
    r1, w1 = asyncio.StreamReader(), _FakeStreamWriter()
    r2, w2 = asyncio.StreamReader(), _FakeStreamWriter()
    h1 = asyncio.create_task(handle_unix_client(state, r1, w1))  # type: ignore[arg-type]
    h2 = asyncio.create_task(handle_unix_client(state, r2, w2))  # type: ignore[arg-type]
    try:
        # Client 1 starts an in-flight tool call
        req_victim = {
            "action": "invoke_tool",
            "ipc_request_id": "ipc-victim-1",
            "token": token,
            "tool": "browser_get_page_text",
            "args": {"tab_id": 7},
            "source": "mcp",
            "client_session": "victim-sess",
        }
        r1.feed_data((json.dumps(req_victim) + "\n").encode("utf-8"))
        await asyncio.wait_for(ext_invoke_started.wait(), timeout=2.0)
        victim_ext_req_id = ext_req_ids[0]

        # Client 2 tries to spoof cancel_request with BOTH victim's extension request_id AND ipc_request_id
        for cid, target in (("spoof-1", victim_ext_req_id), ("spoof-2", "ipc-victim-1")):
            r2.feed_data(
                (
                    json.dumps(
                        {
                            "action": "cancel_request",
                            "ipc_request_id": cid,
                            "request_id": target,
                            "token": token,
                        }
                    )
                    + "\n"
                ).encode("utf-8")
            )
            resp = await asyncio.wait_for(w2.lines.get(), timeout=2.0)
            assert resp["ok"] is True
            assert resp["cancelled"] is False
            assert resp["ipc_request_id"] == cid

        await asyncio.sleep(0.05)
        # ZERO tool_cancel frames may have been sent to the extension!
        assert not any(f.get("type") == "tool_cancel" for f in sent_to_ext), sent_to_ext
        assert victim_ext_req_id in state._pending_tools

        # Now Client 1 legitimately cancels its OWN ipc_request_id -> cancels task & triggers authentic tool_cancel!
        r1.feed_data(
            (
                json.dumps(
                    {
                        "action": "cancel_request",
                        "ipc_request_id": "own-cancel-1",
                        "request_id": "ipc-victim-1",
                        "token": token,
                    }
                )
                + "\n"
            ).encode("utf-8")
        )

        replies_1 = [
            await asyncio.wait_for(w1.lines.get(), timeout=2.0),
            await asyncio.wait_for(w1.lines.get(), timeout=2.0),
        ]
        by_id = {r["ipc_request_id"]: r for r in replies_1}
        assert by_id["own-cancel-1"]["cancelled"] is True
        assert by_id["ipc-victim-1"]["ok"] is False
        assert by_id["ipc-victim-1"]["aborted"] is True
        assert by_id["ipc-victim-1"]["cancelled_by_client"] is True

        # Wait briefly for background _schedule_ext_tool_cancel task to send authentic tool_cancel
        for _ in range(40):
            if any(f.get("type") == "tool_cancel" for f in sent_to_ext):
                break
            await asyncio.sleep(0.025)
        cancel_frames = [f for f in sent_to_ext if f.get("type") == "tool_cancel"]
        assert len(cancel_frames) == 1
        assert cancel_frames[0]["request_id"] == victim_ext_req_id
    finally:
        r1.feed_eof()
        r2.feed_eof()
        await asyncio.gather(h1, h2, return_exceptions=True)


# ---------------------------------------------------------------------------
# 7. [HUB-P1-1] Extension WS reconnect handshake lock, AuthOk before publish,
#    try/finally cleanup, and superseded socket guard
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_hub_p1_1_extension_handshake_serialized_auth_ok_before_publish_and_cleanup(
    tmp_path: Path,
) -> None:
    import secrets

    from hub.security import compute_control_proof, compute_hmac_proof
    from hub.ws_handler import handle_extension_websocket

    ext_id = "a" * 32
    cfg = HubConfig(
        config_dir=tmp_path / "cfg",
        runtime_dir=tmp_path / "rt",
        allowed_extension_ids=(ext_id,),
        allow_unpacked_extension_origin=False,
    )
    token = cfg.load_token()
    state = HubState(cfg)
    control_key = secrets.token_hex(32)

    class _HandshakeWS:
        def __init__(
            self,
            client_id: str,
            *,
            claim: str | None = None,
            proof_key: str | None = None,
            fail_on: str | None = None,
            hold_auth_ok: asyncio.Event | None = None,
            auth_ok_started: asyncio.Event | None = None,
            hold_receive: asyncio.Event | None = None,
        ) -> None:
            self.headers = {"origin": f"chrome-extension://{ext_id}"}
            self.client_id = client_id
            self._claim = claim
            self._proof_key = proof_key
            self._fail_on = fail_on
            self._hold_auth_ok = hold_auth_ok
            self._auth_ok_started = auth_ok_started
            self._hold_receive = hold_receive
            self._nonce = ""
            self.sent: list[dict[str, Any]] = []
            self.ext_ws_during_auth_ok: Any = "UNSET"
            self.ext_ws_during_policy: Any = "UNSET"
            self.in_clients_during_policy: bool = False
            self.closed_codes: list[int] = []

        async def accept(self) -> None:
            return None

        async def send_json(self, data: dict[str, Any]) -> None:
            t = data.get("type")
            self.sent.append(data)
            if t == "auth_challenge":
                self._nonce = data["nonce"]
            elif t == "auth_ok":
                self.ext_ws_during_auth_ok = state.extension_ws
                if self._auth_ok_started is not None:
                    self._auth_ok_started.set()
                if self._hold_auth_ok is not None:
                    await self._hold_auth_ok.wait()
            elif t == "policy_state":
                self.ext_ws_during_policy = state.extension_ws
                self.in_clients_during_policy = self in state.sidepanel_clients
            if self._fail_on == t:
                raise RuntimeError(f"simulated send failure on {t}")

        async def receive_text(self) -> str:
            cnonce = secrets.token_hex(24)
            msg: dict[str, Any] = {
                "type": "auth_response",
                "nonce": self._nonce,
                "client_nonce": cnonce,
                "client_id": self.client_id,
                "proof": compute_hmac_proof(token, self._nonce, self.client_id),
            }
            if self._proof_key:
                msg["control_proof"] = compute_control_proof(
                    self._proof_key, self._nonce, cnonce, self.client_id
                )
            elif self._claim:
                msg["control_claim"] = self._claim
            return json.dumps(msg)

        async def receive(self) -> dict[str, Any]:
            if self._hold_receive is not None:
                await self._hold_receive.wait()
            return {"type": "websocket.disconnect", "code": 1000, "reason": "done"}

        async def close(self, code: int = 1000, reason: str = "") -> None:
            del reason
            self.closed_codes.append(code)
            if self._hold_receive is not None:
                self._hold_receive.set()

    try:
        # 1. AuthOk failure never publishes dead socket
        ws_fail_auth = _HandshakeWS("bg:fail-auth", claim=control_key, fail_on="auth_ok")
        await handle_extension_websocket(state, ws_fail_auth)  # type: ignore[arg-type]
        assert ws_fail_auth.ext_ws_during_auth_ok is None
        assert state.extension_ws is None
        assert ws_fail_auth not in state.sidepanel_clients

        # 2. Post-publish send error triggers try/finally cleanup and clears extension_ws
        ws_fail_policy = _HandshakeWS("bg:fail-policy", proof_key=control_key, fail_on="policy_state")
        await handle_extension_websocket(state, ws_fail_policy)  # type: ignore[arg-type]
        assert ws_fail_policy.ext_ws_during_auth_ok is None
        assert ws_fail_policy.ext_ws_during_policy is ws_fail_policy
        assert ws_fail_policy.in_clients_during_policy is True
        assert state.extension_ws is None
        assert ws_fail_policy not in state.sidepanel_clients

        # 3. Concurrent reconnects serialize under _extension_ws_lock & superseded socket cannot clobber newer one
        ws2_auth_started = asyncio.Event()
        ws2_release_auth = asyncio.Event()
        ws2_hold_recv = asyncio.Event()
        ws3_hold_recv = asyncio.Event()

        ws2 = _HandshakeWS(
            "bg:reconn-2",
            proof_key=control_key,
            auth_ok_started=ws2_auth_started,
            hold_auth_ok=ws2_release_auth,
            hold_receive=ws2_hold_recv,
        )
        ws3 = _HandshakeWS("bg:reconn-3", proof_key=control_key, hold_receive=ws3_hold_recv)

        t2 = asyncio.create_task(handle_extension_websocket(state, ws2))  # type: ignore[arg-type]
        await asyncio.wait_for(ws2_auth_started.wait(), timeout=2.0)
        assert state.extension_ws is None  # not published until AuthOk finishes

        t3 = asyncio.create_task(handle_extension_websocket(state, ws3))  # type: ignore[arg-type]
        await asyncio.sleep(0.04)
        # ws3 must wait behind _extension_ws_lock; it cannot send auth_ok while ws2 holds lock
        assert not any(f.get("type") == "auth_ok" for f in ws3.sent)

        ws2_release_auth.set()
        # Wait until ws3 completes handshake and supersedes ws2
        for _ in range(100):
            if state.extension_ws is ws3:
                break
            await asyncio.sleep(0.02)
        assert state.extension_ws is ws3
        assert ws2.closed_codes == [4409]
        await asyncio.wait_for(t2, timeout=2.0)
        # ws2's finally cleanup MUST NOT clear ws3 or leave ws2 in sidepanel_clients
        assert state.extension_ws is ws3
        assert ws2 not in state.sidepanel_clients
        assert ws3 in state.sidepanel_clients

        ws3_hold_recv.set()
        await asyncio.wait_for(t3, timeout=2.0)
        assert state.extension_ws is None
        assert ws3 not in state.sidepanel_clients
    finally:
        await state.shutdown()


# ---------------------------------------------------------------------------
# 8. [HUB-P1-4 Part 2] target_stage prunes stale chat_tab_ids & terminal turn
#    events clear chat_tab_ids
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_hub_p1_4_part2_target_stage_prunes_stale_chat_tab_and_terminal_events_clear_pin(
    tmp_path: Path,
) -> None:
    from hub.pipeline.session_tabs import ensure_tab_router
    from hub.pipeline.target_stage import resolve_target_tab
    from hub.runners.events import (
        build_chat_canceled,
        build_chat_error,
        build_chat_result,
        build_turn_meta,
    )

    state = _make_state(tmp_path)
    try:
        router = ensure_tab_router(state)
        router.pin_chat_tab("chat_stale", 42)
        router.pin_chat_tab("chat_other", 88)

        probed: list[int | None] = []

        async def _fake_fetch_live_tab(
            tab_id: int | None,
            *,
            source_key: str | None = None,
            source: str | None = None,
        ) -> tuple[int | None, str | None]:
            del source_key, source
            probed.append(tab_id)
            if tab_id == 42:
                return None, None  # tab 42 closed
            return 99, "https://fallback.example/"

        state._fetch_live_tab = _fake_fetch_live_tab  # type: ignore[method-assign]
        tid, url, hit = await resolve_target_tab(
            state,
            None,
            source_key="sidepanel:chat_stale",
            source="sidepanel",
        )
        assert probed == [42, None]
        assert tid == 99 and url == "https://fallback.example/" and hit is False
        assert "chat_stale" not in router.chat_tab_ids
        assert router.chat_tab_ids["chat_other"] == 88

        # Terminal events with known chat_id clear only that chat's tab pin
        for idx, ev in enumerate(
            (
                build_chat_result(
                    conversation_id="conv-1",
                    status="SUCCESS",
                    response="ok",
                    error=None,
                    duration_seconds=0.1,
                    num_turns=1,
                    usage=None,
                    meta=build_turn_meta(turn_id="t_r", chat_id="chat_term"),
                ),
                build_chat_canceled(
                    conversation_id=None,
                    meta=build_turn_meta(turn_id="t_c", chat_id="chat_term"),
                ),
                build_chat_error(
                    error="err",
                    meta=build_turn_meta(turn_id="t_e", chat_id="chat_term"),
                ),
            )
        ):
            router.pin_chat_tab("chat_term", 100 + idx)
            await state._on_agent_event(ev)
            assert "chat_term" not in router.chat_tab_ids
            assert router.chat_tab_ids["chat_other"] == 88
    finally:
        await state.shutdown()


# ---------------------------------------------------------------------------
# 9. [HUB-P2-2] delete_chat racing ACP ensure_started emits single chat_canceled
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_hub_p2_2_delete_chat_racing_acp_ensure_started_emits_single_chat_canceled(
    tmp_path: Path,
) -> None:
    from hub.acp_runner import AgyAcpDaemon
    from hub.chat_admission import safe_send_chat
    from hub.protocol import ChatSendMsg

    cfg = HubConfig(config_dir=tmp_path / "cfg", runtime_dir=tmp_path / "rt", agent_backend="acp")
    state = HubState(cfg)
    broadcasts: list[dict[str, Any]] = []

    async def _cap_broadcast(payload: dict[str, Any]) -> None:
        broadcasts.append(payload)

    state.broadcast_to_ui = _cap_broadcast  # type: ignore[method-assign]
    try:
        # Case 1: delete_chat removes chat from chat_store while ACP ensure_started is awaiting
        # (before backend reservation cancel ran) -> admission emits exactly one correlated chat_canceled.
        rec = state.chat_store.record_user_message(prompt="Seed", new_conversation=True)
        cid = rec["id"]
        acp = state.runners.active_backend()
        assert isinstance(acp, AgyAcpDaemon)

        entered = asyncio.Event()
        release = asyncio.Event()

        async def _slow_ensure_started() -> None:
            entered.set()
            await release.wait()

        acp.ensure_started = _slow_ensure_started  # type: ignore[method-assign]
        t = asyncio.create_task(
            safe_send_chat(
                state,
                ChatSendMsg(prompt="Race delete", chat_id=cid, client_send_id="cs_p22_del"),
            )
        )
        await asyncio.wait_for(entered.wait(), timeout=2.0)
        # Simulate handle_delete_chat deleting chat_store synchronously before _delete_bg runs cancel_turn
        state.chat_store.delete_chat(cid)
        release.set()
        await asyncio.wait_for(t, timeout=2.0)

        canceled_evs = [
            b
            for b in broadcasts
            if b.get("type") == "chat_canceled" and b.get("client_send_id") == "cs_p22_del"
        ]
        assert len(canceled_evs) == 1
        assert canceled_evs[0].get("chat_id") == cid
        assert acp._active_turns == {}
        assert acp._reserved_turns == {}

        # Case 2: backend cancel_turn ALREADY ran during ensure_started -> still exactly one chat_canceled!
        broadcasts.clear()
        rec2 = state.chat_store.record_user_message(prompt="Seed2", new_conversation=True)
        cid2 = rec2["id"]
        entered2 = asyncio.Event()
        release2 = asyncio.Event()

        async def _slow_ensure_started2() -> None:
            entered2.set()
            await release2.wait()

        acp.ensure_started = _slow_ensure_started2  # type: ignore[method-assign]
        t2 = asyncio.create_task(
            safe_send_chat(
                state,
                ChatSendMsg(prompt="Race cancel", chat_id=cid2, client_send_id="cs_p22_can"),
            )
        )
        await asyncio.wait_for(entered2.wait(), timeout=2.0)
        assert await state.cancel_active_turn(chat_id=cid2) is True
        release2.set()
        await asyncio.wait_for(t2, timeout=2.0)

        canceled_evs2 = [
            b
            for b in broadcasts
            if b.get("type") == "chat_canceled" and b.get("client_send_id") == "cs_p22_can"
        ]
        assert len(canceled_evs2) == 1
    finally:
        await state.shutdown()


# ---------------------------------------------------------------------------
# 10. [HUB-P2-4] AgyStreamRunner resets _active_scheduled_task / _active_scheduled_run_id
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_hub_p2_4_agent_runner_clears_active_scheduled_fields_on_turn_finish_cancel_stop(
    tmp_path: Path,
) -> None:
    from hub.agent_runner import AgyStreamRunner

    cfg = HubConfig(config_dir=tmp_path / "cfg", runtime_dir=tmp_path / "rt")
    events: list[dict[str, Any]] = []

    async def _cap_event(ev: dict[str, Any]) -> None:
        events.append(ev)

    runner = AgyStreamRunner(config=cfg, on_event=_cap_event)

    # 1. cancel_turn emits scheduled metadata then clears both fields
    runner._active_turn_id = "t_sched_1"
    runner._active_chat_id = "c_sched_1"
    runner._active_scheduled_task = "daily-digest"
    runner._active_scheduled_run_id = "run-001"
    runner._turn_done.clear()

    assert await runner.cancel_turn("t_sched_1", only_if_running=True) is True
    assert runner._active_turn_id is None
    assert runner._active_scheduled_task is None
    assert runner._active_scheduled_run_id is None
    assert any(
        e.get("type") == "chat_canceled"
        and e.get("scheduled_task") == "daily-digest"
        and e.get("scheduled_run_id") == "run-001"
        for e in events
    )

    # 2. _read_stdout result event preserves scheduled meta on chat_result, then clears runner fields
    events.clear()
    runner._stopping = False
    runner._active_turn_id = "t_sched_2"
    runner._active_chat_id = "c_sched_2"
    runner._active_scheduled_task = "hourly-sync"
    runner._active_scheduled_run_id = "run-002"
    runner._turn_done.clear()

    reader = asyncio.StreamReader()
    reader.feed_data(
        (
            json.dumps(
                {
                    "event": "result",
                    "result": {
                        "status": "SUCCESS",
                        "response": "Synced!",
                        "conversation_id": "conv_sched_2",
                    },
                }
            )
            + "\n"
        ).encode("utf-8")
    )
    reader.feed_eof()

    class _FakeProc:
        stdout = reader
        returncode = 0

        async def wait(self) -> int:
            return 0

    proc = _FakeProc()
    runner._proc = proc  # type: ignore[assignment]
    await runner._read_stdout(proc)  # type: ignore[arg-type]

    assert runner._active_turn_id is None
    assert runner._active_scheduled_task is None
    assert runner._active_scheduled_run_id is None
    assert any(
        e.get("type") == "chat_result"
        and e.get("scheduled_task") == "hourly-sync"
        and e.get("scheduled_run_id") == "run-002"
        for e in events
    )

    # 3. Direct stop() also clears scheduled fields
    runner._active_turn_id = "t_sched_3"
    runner._active_scheduled_task = "nightly-job"
    runner._active_scheduled_run_id = "run-003"
    await runner.stop()
    assert runner._active_turn_id is None
    assert runner._active_scheduled_task is None
    assert runner._active_scheduled_run_id is None


# ---------------------------------------------------------------------------
# 11. [HUB-P2-6] resolve_approval(allow_domain_session) reports approved_once
#     when host/tool is ineligible for a session domain grant
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_hub_p2_6_allow_domain_session_falls_back_to_approved_once_when_ineligible(
    tmp_path: Path,
) -> None:
    from hub.protocol import ApprovalDecisionMsg
    from hub.tool_dispatcher import PendingApproval

    state = _make_state(tmp_path)
    loop = asyncio.get_running_loop()
    try:
        # Case 1: Sensitive host refuses session grant -> must resolve as approved_once
        fut_sens: asyncio.Future[tuple[bool, str]] = loop.create_future()
        state._pending_approvals["ap_sens"] = PendingApproval(
            approval_id="ap_sens",
            tool="browser_click_ref",
            args={},
            host="accounts.google.com",
            reason="click",
            risk_level="medium",
            future=fut_sens,
            source_key="sidepanel:chat_p26",
            session_grant_eligible=True,
        )
        assert state.resolve_approval(
            ApprovalDecisionMsg(approval_id="ap_sens", decision="allow_domain_session")
        )
        assert fut_sens.result() == (True, "approved_once")
        assert "accounts.google.com" not in state.policy.source_state("sidepanel:chat_p26").session_allowed_hosts

        # Case 2: session_grant_eligible=False (e.g. non-http / denied / high-risk) -> approved_once
        fut_inelig: asyncio.Future[tuple[bool, str]] = loop.create_future()
        state._pending_approvals["ap_inelig"] = PendingApproval(
            approval_id="ap_inelig",
            tool="browser_click_ref",
            args={},
            host="docs.example.com",
            reason="click",
            risk_level="medium",
            future=fut_inelig,
            source_key="sidepanel:chat_p26",
            session_grant_eligible=False,
        )
        assert state.resolve_approval(
            ApprovalDecisionMsg(approval_id="ap_inelig", decision="allow_domain_session")
        )
        assert fut_inelig.result() == (True, "approved_once")

        # Case 3: Restricted tool (browser_evaluate_js) -> approved_once
        fut_js: asyncio.Future[tuple[bool, str]] = loop.create_future()
        state._pending_approvals["ap_js"] = PendingApproval(
            approval_id="ap_js",
            tool="browser_evaluate_js",
            args={},
            host="docs.example.com",
            reason="eval",
            risk_level="high",
            future=fut_js,
            source_key="sidepanel:chat_p26",
            session_grant_eligible=True,
        )
        assert state.resolve_approval(
            ApprovalDecisionMsg(approval_id="ap_js", decision="allow_domain_session")
        )
        assert fut_js.result() == (True, "approved_once")
        assert "docs.example.com" not in state.policy.source_state("sidepanel:chat_p26").session_allowed_hosts

        # Case 4: Eligible normal host & tool -> approved_domain_session + grant recorded!
        fut_ok: asyncio.Future[tuple[bool, str]] = loop.create_future()
        state._pending_approvals["ap_ok"] = PendingApproval(
            approval_id="ap_ok",
            tool="browser_click_ref",
            args={},
            host="docs.example.com",
            reason="click",
            risk_level="medium",
            future=fut_ok,
            source_key="sidepanel:chat_p26",
            session_grant_eligible=True,
        )
        assert state.resolve_approval(
            ApprovalDecisionMsg(approval_id="ap_ok", decision="allow_domain_session")
        )
        assert fut_ok.result() == (True, "approved_domain_session")
        assert "docs.example.com" in state.policy.source_state("sidepanel:chat_p26").session_allowed_hosts
    finally:
        await state.shutdown()
