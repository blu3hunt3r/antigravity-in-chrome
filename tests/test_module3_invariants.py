"""Architectural invariant & regression tests for Module 3 (Hub Dispatch & WS Decomposition).

Enforces the 5 Hub architectural invariants:
1. `ToolInvokeRequest(` is constructed ONLY in `hub/pipeline/invoke_request.py`, and
   `req.source == "sidepanel"` iff `is_sidepanel_source(caller.source_key)` (P2-9).
2. Zero ad-hoc scope-prefix `startswith("sidepanel"|"mcp:"|"sdk:"|"scheduled:")` parsing
   outside `hub/policy.py`.
3. `state._request_user_approval` is called ONLY in `hub/pipeline/approval_stage.py`, and
   `ApprovalRequestMsg` carries verified `source` + `chat_id` (P2-10).
4. `hub/tool_dispatcher.py` <= 600 LOC with no function > 150 LOC; `hub/ws_handler.py` dispatches
   solely via declarative `hub.ws_routes.ROUTES` with explicit `(privileged, control_signed)` flags
   and zero silent `except ...: pass` handlers across WS modules.
5. Tab URL/owner/session caches are mutated ONLY through `SessionTabRouter`
   (`hub/pipeline/session_tabs.py`), with zero duplicate fallback in `target_stage.py`.
"""

from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from hub.config import HubConfig
from hub.pipeline.approval_stage import request_user_approval
from hub.pipeline.invoke_request import build_tool_invoke, resolve_caller, send_tool_invoke
from hub.pipeline.recording_stage import _capture_recording_screenshot
from hub.pipeline.session_tabs import (
    SessionTabRouter,
    apply_tab_state_sync,
    ensure_tab_router,
    reset_tab_state,
)
from hub.pipeline.target_stage import sync_tab_url_cache
from hub.protocol import ToolInvokeResult
from hub.server import HubState
from hub.ws_handler import _dispatch_ws_message
from hub.ws_routes import ROUTES, WsRoute

ROOT = Path(__file__).resolve().parent.parent
HUB_DIR = ROOT / "hub"


def _iter_hub_py_files() -> list[Path]:
    return sorted(p for p in HUB_DIR.rglob("*.py") if "__pycache__" not in p.parts)


def _rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def test_invariant_1_single_tool_invoke_constructor_and_verified_sidepanel() -> None:
    """Invariant 1: ToolInvokeRequest is constructed ONLY in hub/pipeline/invoke_request.py,
    and no caller passes inject_session_scope=False."""
    offenders: list[str] = []
    scope_offenders: list[str] = []
    for py_file in _iter_hub_py_files():
        rel = _rel(py_file)
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                name = (
                    func.id
                    if isinstance(func, ast.Name)
                    else (func.attr if isinstance(func, ast.Attribute) else None)
                )
                if name == "ToolInvokeRequest" and rel != "hub/pipeline/invoke_request.py":
                    offenders.append(f"{rel}:{node.lineno}")
                for kw in node.keywords:
                    if (
                        kw.arg == "inject_session_scope"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is False
                    ):
                        scope_offenders.append(f"{rel}:{node.lineno}")
    assert offenders == [], f"Unauthorized ToolInvokeRequest(...) construction outside invoke_request.py: {offenders}"
    assert scope_offenders == [], f"Forbidden inject_session_scope=False found in hub/: {scope_offenders}"


def test_invariant_1_resolve_caller_enforces_verified_sidepanel_scope(tmp_path: Path) -> None:
    """P2-9: Unverified source='sidepanel' (including source_key=None) always downgrades to 'mcp'."""
    cfg = HubConfig(config_dir=tmp_path / "conf", runtime_dir=tmp_path / "run")
    state = HubState(cfg)
    state.sidepanel_client_session = "secret-sp-token"

    # 1. Spoofed sidepanel with no client_session -> downgraded to mcp, chat_id=None
    c_anon = resolve_caller(state, source="sidepanel", client_session=None, resolve_scope=True)
    assert c_anon.wire_source == "mcp"
    assert c_anon.chat_id is None
    req_anon = build_tool_invoke(c_anon, tool="browser_read_page", args={})
    assert req_anon.source == "mcp" and req_anon.chat_id is None

    # 2. Spoofed sidepanel with wrong secret -> downgraded to mcp
    c_bad = resolve_caller(state, source="sidepanel", client_session="not-the-secret", resolve_scope=True)
    assert c_bad.wire_source == "mcp"
    assert c_bad.chat_id is None

    # 3. Internal probe with source="sidepanel" and source_key=None -> downgraded to mcp (P2-9)
    c_none = resolve_caller(state, source="sidepanel", source_key=None, resolve_scope=False)
    assert c_none.wire_source == "mcp"
    assert c_none.source_key is None
    assert c_none.chat_id is None
    req_none = build_tool_invoke(c_none, tool="__internal_get_tab_url", args={"tab_id": 1})
    assert req_none.source == "mcp" and req_none.chat_id is None
    assert "_session_scope" not in req_none.args

    # 4. Verified sidepanel per-chat scope -> wire_source="sidepanel" + canonical chat_id
    c_sp = resolve_caller(state, source="mcp", source_key="sidepanel:chat_42", resolve_scope=False)
    assert c_sp.wire_source == "sidepanel"
    assert c_sp.chat_id == "chat_42"
    req_sp = build_tool_invoke(c_sp, tool="browser_read_page", args={"_session_scope": "mcp:forged"})
    assert req_sp.source == "sidepanel"
    assert req_sp.chat_id == "chat_42"
    assert req_sp.args["_session_scope"] == "sidepanel:chat_42"

    # 5. Verified bare legacy sidepanel -> wire_source="sidepanel", chat_id=None
    c_legacy = resolve_caller(state, source="sidepanel", client_session="secret-sp-token", resolve_scope=True)
    assert c_legacy.source_key == "sidepanel"
    assert c_legacy.wire_source == "sidepanel"
    assert c_legacy.chat_id is None

    # 6. SDK scope -> wire_source="sdk", chat_id=None
    c_sdk = resolve_caller(state, source="sdk", client_session="sdk-sess-1", resolve_scope=True)
    assert c_sdk.wire_source == "sdk"
    assert c_sdk.chat_id is None

    # 7. M3-5: Empty source_key="" normalizes to None; explicit mcp: key overrides contradicting source="sdk"
    c_empty = resolve_caller(state, source="mcp", source_key="   ", resolve_scope=False)
    assert c_empty.source_key is None and c_empty.wire_source == "mcp"
    c_conflict = resolve_caller(state, source="sdk", source_key="mcp:worker-1", resolve_scope=False)
    assert c_conflict.wire_source == "mcp" and c_conflict.source_key == "mcp:worker-1"


def test_invariant_2_no_adhoc_scope_prefix_parsing_outside_policy() -> None:
    """Invariant 2: No startswith('sidepanel'|'mcp:'|'sdk:'|'scheduled:'|'sess_'|'ipc:'|'cli:') outside hub/policy.py."""
    forbidden_prefixes = ("sidepanel", "mcp:", "sdk:", "scheduled:", "sess_", "ipc:", "cli:")
    offenders: list[str] = []

    def _string_constants(node: ast.AST) -> list[str]:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return [node.value]
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            out: list[str] = []
            for elt in node.elts:
                out.extend(_string_constants(elt))
            return out
        return []

    for py_file in _iter_hub_py_files():
        rel = _rel(py_file)
        if rel == "hub/policy.py":
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=rel)
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "startswith"
                and node.args
            ):
                for lit in _string_constants(node.args[0]):
                    if any(lit.startswith(p) for p in forbidden_prefixes):
                        offenders.append(f"{rel}:{node.lineno} startswith({lit!r})")
    assert offenders == [], f"Ad-hoc scope prefix checks found outside hub/policy.py: {offenders}"


def test_invariant_3_single_request_user_approval_call_site() -> None:
    """Invariant 3: state._request_user_approval is referenced ONLY in hub/pipeline/approval_stage.py."""
    offenders: list[str] = []
    for py_file in _iter_hub_py_files():
        rel = _rel(py_file)
        if rel in ("hub/pipeline/approval_stage.py", "hub/server.py"):
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr == "_request_user_approval":
                offenders.append(f"{rel}:{node.lineno}")
    assert offenders == [], f"Unauthorized _request_user_approval call outside approval_stage.py: {offenders}"


@pytest.mark.asyncio
async def test_invariant_3_approval_request_carries_source_and_chat_id(tmp_path: Path) -> None:
    """P2-10: ApprovalRequestMsg broadcasts verified source and chat_id for per-chat routing."""
    cfg = HubConfig(config_dir=tmp_path / "conf", runtime_dir=tmp_path / "run")
    state = HubState(cfg)
    sent: list[dict[str, Any]] = []

    async def _capture_broadcast(payload: dict[str, Any]) -> None:
        sent.append(payload)
        if payload.get("type") == "approval_request":
            aid = payload["approval_id"]
            pending = state._pending_approvals.get(aid)
            if pending is not None and not pending.future.done():
                pending.future.set_result((True, "approved_once"))

    state.broadcast_to_ui = _capture_broadcast  # type: ignore[method-assign]

    ok1, _ = await request_user_approval(
        state,
        tool="browser_click_ref",
        args={"ref_id": "ref_1", "tab_id": 7},
        host="example.com",
        reason="Confirm click",
        risk_level="medium",
        source_key="sidepanel:chat_42",
        tab_id=7,
    )
    assert ok1 is True
    req1 = next(m for m in sent if m.get("type") == "approval_request")
    assert req1["source"] == "sidepanel"
    assert req1["chat_id"] == "chat_42"

    sent.clear()
    ok2, _ = await request_user_approval(
        state,
        tool="browser_click_ref",
        args={"ref_id": "ref_2"},
        host="example.com",
        reason="Confirm MCP click",
        risk_level="medium",
        source_key="mcp:cli-session-9",
    )
    assert ok2 is True
    req2 = next(m for m in sent if m.get("type") == "approval_request")
    assert req2["source"] == "mcp"
    assert req2["chat_id"] is None


def test_invariant_4_dispatcher_size_and_ws_routes_declarative() -> None:
    """Invariant 4: tool_dispatcher.py <= 600 LOC (functions <= 150 LOC); ws_handler uses ROUTES."""
    disp_path = HUB_DIR / "tool_dispatcher.py"
    disp_lines = disp_path.read_text(encoding="utf-8").splitlines()
    assert len(disp_lines) <= 600, f"hub/tool_dispatcher.py has {len(disp_lines)} lines (cap 600)"

    disp_tree = ast.parse("\n".join(disp_lines), filename="hub/tool_dispatcher.py")
    for node in ast.walk(disp_tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            span = (node.end_lineno or node.lineno) - node.lineno + 1
            assert span <= 150, f"hub/tool_dispatcher.py:{node.name} is {span} lines (cap 150)"

    # Verify ws_handler._dispatch_ws_message is declarative (no msg_type == chains)
    ws_path = HUB_DIR / "ws_handler.py"
    ws_text = ws_path.read_text(encoding="utf-8")
    ws_tree = ast.parse(ws_text, filename="hub/ws_handler.py")
    dispatch_fn = next(
        n for n in ast.walk(ws_tree) if isinstance(n, ast.AsyncFunctionDef) and n.name == "_dispatch_ws_message"
    )
    dispatch_span = (dispatch_fn.end_lineno or dispatch_fn.lineno) - dispatch_fn.lineno + 1
    assert dispatch_span <= 40, f"_dispatch_ws_message is {dispatch_span} lines (expected compact table dispatch)"
    for sub in ast.walk(dispatch_fn):
        if isinstance(sub, ast.Compare):
            for comp in sub.comparators:
                if isinstance(comp, ast.Constant) and comp.value in ROUTES:
                    raise AssertionError(f"Hardcoded msg_type branch {comp.value!r} in _dispatch_ws_message")

    # Verify exact ROUTES table keys and explicit privilege/signing flags
    expected_routes = {
        "ping",
        "tab_state_sync",
        "tool_result",
        "sidepanel_presence",
        "managed_policy_sync",
        "approval_decision",
        "save_site_instructions",
        "resume",
        "policy_update",
        "emergency_stop",
        "get_site_instructions",
        "prewarm_agent",
        "chat_send",
        "chat_cancel",
        "get_history",
        "search_history",
        "rename_chat",
        "pin_chat",
        "load_chat",
        "delete_chat",
        "clear_chat",
        "get_memories",
        "add_memory",
        "delete_memory",
        "clear_memories",
        "set_memory_enabled",
        "recording_control",
        "get_audit",
        "get_diagnostics",
        "refresh_models",
        "voice_prewarm",
        "voice_model_download",
        "voice_transcribe",
    }
    assert set(ROUTES.keys()) == expected_routes
    signed_types = {"approval_decision", "policy_update", "resume", "save_site_instructions"}
    actual_signed = {k for k, v in ROUTES.items() if v.control_signed}
    assert actual_signed == signed_types
    for msg_type, route in ROUTES.items():
        assert isinstance(route, WsRoute)
        assert callable(route.handler)
        assert isinstance(route.privileged, bool)
        assert isinstance(route.control_signed, bool)
        assert isinstance(route.silent_if_unprivileged, bool)
        if msg_type in signed_types:
            assert route.control_signed is True and route.privileged is True
        elif msg_type == "ping":
            assert route.privileged is False and route.control_signed is False
        else:
            assert route.privileged is True

    # Verify zero silent `except ...: pass` across ws_handler, chat_admission, and ws_routes
    ws_files = [
        HUB_DIR / "ws_handler.py",
        HUB_DIR / "chat_admission.py",
        *sorted((HUB_DIR / "ws_routes").glob("*.py")),
    ]
    for fpath in ws_files:
        tree = ast.parse(fpath.read_text(encoding="utf-8"), filename=_rel(fpath))
        for node in ast.walk(tree):
            if isinstance(node, ast.ExceptHandler):
                if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                    raise AssertionError(f"Silent except:pass handler in {_rel(fpath)}:{node.lineno}")


def test_invariant_5_tab_caches_mutated_only_via_session_tab_router() -> None:
    """Invariant 5: Tab URL/owner/session/viewport caches are mutated ONLY in session_tabs.py."""
    cache_attrs = {
        "_tab_urls",
        "_tab_owners",
        "_chat_tab_ids",
        "_session_active_tab_ids",
        "_tab_viewport_state",
        "_tab_layout_dirty_ts",
        "_active_tab_id",
        "tab_urls",
        "tab_owners",
        "chat_tab_ids",
        "session_active_tab_ids",
        "tab_viewport_state",
        "tab_layout_dirty_ts",
    }
    mutating_methods = {"pop", "clear", "update", "setdefault", "__setitem__", "__delitem__"}
    allowed_files = {
        "hub/pipeline/session_tabs.py",
        "hub/server.py",  # HubState backwards-compat @property setters forwarding to self.tab_router
    }
    offenders: list[str] = []

    def _is_cache_attr(node: ast.AST, rel: str) -> str | None:
        if isinstance(node, ast.Attribute) and node.attr in cache_attrs:
            # AgyStreamRunner keeps its own per-runner `self._active_tab_id` (not Hub tab cache)
            if rel == "hub/agent_runner.py" and node.attr == "_active_tab_id":
                return None
            return node.attr
        return None

    for py_file in _iter_hub_py_files():
        rel = _rel(py_file)
        if rel in allowed_files:
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for tgt in node.targets:
                    attr = _is_cache_attr(tgt, rel)
                    if attr:
                        offenders.append(f"{rel}:{node.lineno} assign .{attr}")
                    elif isinstance(tgt, ast.Subscript):
                        sub_attr = _is_cache_attr(tgt.value, rel)
                        if sub_attr:
                            offenders.append(f"{rel}:{node.lineno} subscript assign .{sub_attr}[...]")
            elif isinstance(node, ast.Delete):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Subscript):
                        sub_attr = _is_cache_attr(tgt.value, rel)
                        if sub_attr:
                            offenders.append(f"{rel}:{node.lineno} del .{sub_attr}[...]")
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr in mutating_methods:
                    recv_attr = _is_cache_attr(node.func.value, rel)
                    if recv_attr:
                        offenders.append(f"{rel}:{node.lineno} .{recv_attr}.{node.func.attr}()")

    assert offenders == [], f"Direct tab-cache mutations outside SessionTabRouter: {offenders}"

    # Behavioral check: SimpleNamespace stub automatically binds a live SessionTabRouter
    stub = SimpleNamespace(
        _tab_urls={10: "https://one.example/"},
        _active_tab_id=10,
        _chat_tab_ids={"c1": 10},
        _session_active_tab_ids={"mcp:s1": 10},
    )
    router = ensure_tab_router(stub)
    assert isinstance(router, SessionTabRouter)
    assert apply_tab_state_sync(stub, {"tabs": {"10": None}}) is True
    assert stub._tab_urls == {}
    assert stub._active_tab_id is None
    assert stub._chat_tab_ids == {}
    assert stub._session_active_tab_ids == {}

    res = ToolInvokeResult(
        request_id="r1",
        ok=True,
        result={"tab_id": 22},
        current_url="https://two.example/",
    )
    assert sync_tab_url_cache(stub, "browser_navigate", {"url": "https://two.example/", "new_tab": True}, res, source_key="mcp:s1") == 22
    assert stub._tab_urls[22] == "https://two.example/"
    assert stub._session_active_tab_ids["mcp:s1"] == 22
    reset_tab_state(stub)
    assert stub._tab_urls == {}
    assert stub._active_tab_id is None


@pytest.mark.asyncio
async def test_step0_recording_screenshot_and_timeout_cancel_and_ws_negative(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Step 0 regressions: M3-2 scoped recording screenshot, M3-3 timeout tool_cancel, M3-8 WS checks."""
    import asyncio
    import logging

    cfg = HubConfig(config_dir=tmp_path / "conf", runtime_dir=tmp_path / "run")
    state = HubState(cfg)
    sent_frames: list[dict[str, Any]] = []

    class FakeWs:
        async def send_json(self, payload: dict[str, Any]) -> None:
            sent_frames.append(payload)
            if payload.get("type") == "tool_invoke" and payload.get("tool") == "browser_take_screenshot":
                fut = state._pending_tools.get(payload["request_id"])
                if fut is not None and not fut.done():
                    fut.set_result(
                        ToolInvokeResult(
                            request_id=payload["request_id"],
                            ok=True,
                            result={"image_base64": "AAAA", "mime_type": "image/jpeg"},
                            current_url="https://example.com/",
                        )
                    )

    state.extension_ws = FakeWs()  # type: ignore[assignment]
    state.recorder.start()

    # M3-2: recording screenshot carries triggering caller scope + sidepanel source
    shot = await _capture_recording_screenshot(
        state, 7, source="sidepanel", source_key="sidepanel:chat_99"
    )
    assert shot is not None
    rec_frame = sent_frames[-1]
    assert rec_frame["source"] == "sidepanel"
    assert rec_frame["chat_id"] == "chat_99"
    assert rec_frame["args"]["_session_scope"] == "sidepanel:chat_99"

    # M3-3: send_tool_invoke emits tool_cancel on asyncio.TimeoutError
    sent_frames.clear()
    caller = resolve_caller(state, source="mcp", source_key="mcp:worker-1", resolve_scope=False)
    req = build_tool_invoke(caller, tool="browser_click_ref", args={"ref_id": "ref_1"})
    with pytest.raises(asyncio.TimeoutError):
        await send_tool_invoke(state, req, timeout=0.01, source_key="mcp:worker-1")
    await asyncio.sleep(0.05)
    assert any(
        f.get("type") == "tool_cancel" and f.get("request_id") == req.request_id
        for f in sent_frames
    ), f"Expected tool_cancel on timeout, got: {sent_frames}"

    # M3-8: negative dispatch test + unknown msg_type warning
    unpriv_sent: list[dict[str, Any]] = []

    class UnprivWs:
        async def send_json(self, payload: dict[str, Any]) -> None:
            unpriv_sent.append(payload)

    unpriv_ws = UnprivWs()
    await _dispatch_ws_message(state, unpriv_ws, "client", "get_history", {}, client_id="c-unpriv")  # type: ignore[arg-type]
    assert any(m.get("type") == "error" for m in unpriv_sent)

    with caplog.at_level(logging.WARNING, logger="hub.ws_handler"):
        await _dispatch_ws_message(state, unpriv_ws, "extension", "totally_unknown_event", {}, client_id="ext-1")  # type: ignore[arg-type]
    assert any("totally_unknown_event" in rec.message for rec in caplog.records)


@pytest.mark.asyncio
async def test_step0_and_module5_hub_contracts(tmp_path: Path) -> None:
    """Verify M3-8 clear_chat/delete_chat scoping & ordering + Module 5 client_send_id echo."""
    import asyncio

    from hub.chat_admission import safe_send_chat
    from hub.config import HubConfig
    from hub.policy import sidepanel_chat_source_key
    from hub.protocol import ChatSendMsg
    from hub.server import HubState
    from hub.ws_routes.chat import handle_clear_chat, handle_delete_chat

    cfg = HubConfig(config_dir=tmp_path, runtime_dir=tmp_path)
    state = HubState(cfg)
    ui_events: list[dict[str, Any]] = []

    async def fake_broadcast(payload: dict[str, Any]) -> None:
        ui_events.append(payload)

    state.broadcast_to_ui = fake_broadcast  # type: ignore[assignment]

    # 1. client_send_id echoed on validation rejection AND busy rejection AND forwarded to runner
    req_bad = ChatSendMsg(
        prompt="Edit missing",
        chat_id="chat_missing_xyz",
        edit_user_index=0,
        client_send_id="csend_val_1",
    )
    await safe_send_chat(state, req_bad)
    assert any(
        e.get("type") == "chat_error"
        and e.get("rejected")
        and e.get("client_send_id") == "csend_val_1"
        for e in ui_events
    ), f"Expected client_send_id echoed on validation rejection, got: {ui_events}"

    received_kw: list[dict[str, Any]] = []

    class FakeOverrideRunner:
        is_running_turn = False
        active_turn_id: str | None = None
        active_chat_id: str | None = None
        _active_chat_id: str | None = None

        async def send_prompt(self, **kwargs: Any) -> None:
            received_kw.append(kwargs)
            await state.broadcast_to_ui(
                {
                    "type": "chat_started",
                    "chat_id": kwargs["chat_id"],
                    "turn_id": kwargs["turn_id"],
                    **({"client_send_id": kwargs["client_send_id"]} if kwargs.get("client_send_id") else {}),
                }
            )

        async def cancel_turn(self, *args: Any, **kwargs: Any) -> bool:
            return True

        async def prewarm(self, *args: Any, **kwargs: Any) -> None:
            return None

    fake_runner = FakeOverrideRunner()
    state._agent_runner_override = fake_runner  # type: ignore[assignment]

    ui_events.clear()
    req_ok = ChatSendMsg(prompt="Hello", new_conversation=True, client_send_id="csend_ok_2")
    await safe_send_chat(state, req_ok)
    assert received_kw and received_kw[-1].get("client_send_id") == "csend_ok_2"
    assert any(
        e.get("type") == "chat_started" and e.get("client_send_id") == "csend_ok_2"
        for e in ui_events
    )

    # Busy rejection echoes client_send_id + rejected_chat_id + chat_id
    fake_runner.is_running_turn = True
    fake_runner.active_turn_id = "turn_running_1"
    fake_runner.active_chat_id = "chat_A"
    ui_events.clear()
    req_busy = ChatSendMsg(prompt="Second", chat_id="chat_B", client_send_id="csend_busy_3")
    await safe_send_chat(state, req_busy)
    busy_ev = next((e for e in ui_events if e.get("rejected_busy") is True), None)
    assert busy_ev is not None
    assert busy_ev.get("client_send_id") == "csend_busy_3"
    assert busy_ev.get("rejected_chat_id") == "chat_B"
    assert busy_ev.get("chat_id") == "chat_B"

    # 2. M3-8 clear_chat scoped to chat_B leaves sibling chat_A policy grants & plan intact
    fake_runner.is_running_turn = False
    state._agent_runner_override = None
    scope_a = sidepanel_chat_source_key("chat_A")
    scope_b = sidepanel_chat_source_key("chat_B")
    state.policy.grant_tool_host_for_session("browser_click_ref", "a.example", source_key=scope_a)
    state.policy.grant_tool_host_for_session("browser_click_ref", "b.example", source_key=scope_b)
    state.plans_by_chat["chat_A"] = [{"id": "1", "text": "keep A", "status": "pending"}]
    state.plans_by_chat["chat_B"] = [{"id": "2", "text": "drop B", "status": "pending"}]
    state._last_turn_context["chat_A"] = {"prompt": "A", "host": "a.example", "url": "https://a.example"}
    state._last_turn_context["chat_B"] = {"prompt": "B", "host": "b.example", "url": "https://b.example"}

    class DummyWs:
        async def send_json(self, payload: dict[str, Any]) -> None:
            del payload

    await handle_clear_chat(state, DummyWs(), {"type": "clear_chat", "chatId": "chat_B"})  # type: ignore[arg-type]
    assert ("browser_click_ref", "a.example") in state.policy.source_state(scope_a).session_allowed_tool_hosts
    assert ("browser_click_ref", "b.example") not in state.policy.source_state(scope_b).session_allowed_tool_hosts
    assert "chat_A" in state.plans_by_chat
    assert "chat_B" not in state.plans_by_chat
    assert "chat_A" in state._last_turn_context
    assert "chat_B" not in state._last_turn_context

    # 3. M3-8 delete_chat cancels running turn BEFORE resetting policy scope
    order: list[str] = []
    rec_c = state.chat_store.record_user_message(prompt="Hi C", new_conversation=True)
    chat_c = rec_c["id"]
    scope_c = sidepanel_chat_source_key(chat_c)
    state.policy.grant_tool_host_for_session("browser_click_ref", "c.example", source_key=scope_c)
    orig_reset = state.policy.reset_source

    def tracked_reset(source_key: str | None) -> None:
        if source_key == scope_c:
            order.append("reset_source")
        orig_reset(source_key)

    state.policy.reset_source = tracked_reset  # type: ignore[method-assign]

    class OrderingRunner(FakeOverrideRunner):
        is_running_turn = True
        active_turn_id = "turn_c"
        active_chat_id = chat_c
        _active_chat_id = chat_c

        def is_cancel_target(self, turn_id: str | None = None) -> bool:
            return turn_id is None or turn_id == self.active_turn_id

        async def cancel_turn(self, *args: Any, **kwargs: Any) -> bool:
            order.append("cancel_turn")
            self.is_running_turn = False
            return True

    state._agent_runner_override = OrderingRunner()  # type: ignore[assignment]
    await handle_delete_chat(state, DummyWs(), {"type": "delete_chat", "chatId": chat_c})  # type: ignore[arg-type]
    # Flush background task spawned by handle_delete_chat
    await asyncio.sleep(0.05)
    assert order == ["cancel_turn", "reset_source"], f"Expected cancel before reset_source, got: {order}"
    assert ("browser_click_ref", "c.example") not in state.policy.source_state(scope_c).session_allowed_tool_hosts


@pytest.mark.asyncio
async def test_post_audit_hub_hardening(tmp_path: Path) -> None:
    """Verify F-N5/C-P1-4 id-less clear_chat, C-P2-3 running clear_chat, F-N10 validation echo, F-N2 runner meta, and N-7 workflow_heal."""
    import asyncio

    from hub.acp_runner import AgyAcpDaemon, _AcpActiveTurn
    from hub.agent_runner import AgyStreamRunner
    from hub.config import HubConfig
    from hub.policy import sidepanel_chat_source_key
    from hub.protocol import ChatSendMsg
    from hub.server import HubState
    from hub.ws_routes.chat import handle_chat_send, handle_clear_chat

    cfg = HubConfig(config_dir=tmp_path, runtime_dir=tmp_path)
    state = HubState(cfg)
    ui_events: list[dict[str, Any]] = []

    async def fake_broadcast(payload: dict[str, Any]) -> None:
        ui_events.append(payload)

    state.broadcast_to_ui = fake_broadcast  # type: ignore[assignment]

    class CapturingWs:
        def __init__(self) -> None:
            self.sent: list[dict[str, Any]] = []

        async def send_json(self, payload: dict[str, Any]) -> None:
            self.sent.append(payload)

    ws = CapturingWs()

    # 1. N-7: workflow_heal metadata accepted on ChatSendMsg
    heal_msg = ChatSendMsg(
        prompt="heal remaining steps",
        workflow_heal={"workflow": "triage", "completed_steps": 1, "failed_step_index": 1},
    )
    assert heal_msg.workflow_heal is not None and heal_msg.workflow_heal["workflow"] == "triage"

    # 2. F-N10: Pydantic validation failure on chat_send emits correlated chat_error with client_send_id
    await handle_chat_send(
        state,
        ws,  # type: ignore[arg-type]
        {"type": "chat_send", "prompt": 12345, "chat_id": "chat_val", "client_send_id": "csend_invalid_1"},
    )
    val_err = next((m for m in ws.sent if m.get("type") == "chat_error"), None)
    assert val_err is not None, f"Expected chat_error on validation failure, got {ws.sent}"
    assert val_err.get("rejected") == "validation_error"
    assert val_err.get("client_send_id") == "csend_invalid_1"
    assert val_err.get("chat_id") == "chat_val"

    # 3. F-N5 / C-P1-4: id-less clear_chat MUST NOT wipe prev_active (chat_A) grants, plan, or context
    rec_a = state.chat_store.record_user_message(prompt="Hi A", new_conversation=True)
    chat_a = rec_a["id"]
    scope_a = sidepanel_chat_source_key(chat_a)
    state.policy.grant_tool_host_for_session("browser_click_ref", "keep-a.example", source_key=scope_a)
    state.plans_by_chat[chat_a] = [{"id": "1", "text": "plan A", "status": "pending"}]
    state._last_turn_context[chat_a] = {"prompt": "Hi A", "host": "keep-a.example", "url": "https://keep-a.example"}

    await handle_clear_chat(state, ws, {"type": "clear_chat"})  # type: ignore[arg-type]
    assert ("browser_click_ref", "keep-a.example") in state.policy.source_state(scope_a).session_allowed_tool_hosts
    assert chat_a in state.plans_by_chat
    assert chat_a in state._last_turn_context

    # 4. C-P2-3 / F-N5: clear_chat on a RUNNING chat_B cancels FIRST and THEN resets sidepanel:chat_B grants
    rec_b = state.chat_store.record_user_message(prompt="Hi B", new_conversation=True)
    chat_b = rec_b["id"]
    scope_b = sidepanel_chat_source_key(chat_b)
    state.policy.grant_tool_host_for_session("browser_click_ref", "drop-b.example", source_key=scope_b)
    state.plans_by_chat[chat_b] = [{"id": "2", "text": "plan B", "status": "pending"}]
    state._last_turn_context[chat_b] = {"prompt": "Hi B", "host": "drop-b.example", "url": "https://drop-b.example"}

    clear_order: list[str] = []
    orig_reset = state.policy.reset_source

    def tracked_clear_reset(source_key: str | None) -> None:
        if source_key == scope_b:
            clear_order.append("reset_source")
        orig_reset(source_key)

    state.policy.reset_source = tracked_clear_reset  # type: ignore[method-assign]

    class RunningClearRunner:
        is_running_turn = True
        active_turn_id = "turn_b_run"
        active_chat_id = chat_b
        _active_chat_id = chat_b

        def is_cancel_target(self, turn_id: str | None = None) -> bool:
            return turn_id is None or turn_id == self.active_turn_id

        async def cancel_turn(self, *args: Any, **kwargs: Any) -> bool:
            clear_order.append("cancel_turn")
            self.is_running_turn = False
            return True

        async def prewarm(self, *args: Any, **kwargs: Any) -> None:
            return None

    state._agent_runner_override = RunningClearRunner()  # type: ignore[assignment]
    await handle_clear_chat(state, ws, {"type": "clear_chat", "chatId": chat_b})  # type: ignore[arg-type]
    await asyncio.sleep(0.05)
    assert clear_order == ["cancel_turn", "reset_source"], f"Expected cancel before reset, got {clear_order}"
    assert ("browser_click_ref", "drop-b.example") not in state.policy.source_state(scope_b).session_allowed_tool_hosts
    assert chat_b not in state.plans_by_chat
    assert chat_b not in state._last_turn_context
    assert ("browser_click_ref", "keep-a.example") in state.policy.source_state(scope_a).session_allowed_tool_hosts

    # 5. F-N2: ACP turn meta() + reserved-turn cancel AND CLI runner meta() + cold-start cancel include client_send_id
    acp_events: list[dict[str, Any]] = []

    async def on_acp_event(ev: dict[str, Any]) -> None:
        acp_events.append(ev)

    turn_obj = _AcpActiveTurn(
        turn_id="turn_acp_1",
        chat_id="chat_acp_1",
        model="auto",
        source_key="sidepanel:chat_acp_1",
        client_send_id="csend_acp_1",
    )
    assert turn_obj.meta().get("client_send_id") == "csend_acp_1"

    daemon = AgyAcpDaemon(config=cfg, on_event=on_acp_event)
    daemon.reserve_turn("chat_res_1", turn_id="turn_res_1", client_send_id="csend_res_1")
    canceled_res = await daemon.cancel_turn(chat_id="chat_res_1")
    assert canceled_res is True
    assert any(
        e.get("type") == "chat_canceled"
        and e.get("turn_id") == "turn_res_1"
        and e.get("client_send_id") == "csend_res_1"
        for e in acp_events
    ), f"Expected reserved ACP cancel to include client_send_id, got {acp_events}"

    cli_events: list[dict[str, Any]] = []

    async def on_cli_event(ev: dict[str, Any]) -> None:
        cli_events.append(ev)

    cli_runner = AgyStreamRunner(config=cfg, on_event=on_cli_event)
    cli_runner._active_turn_id = "turn_cli_1"
    cli_runner._active_chat_id = "chat_cli_1"
    cli_runner._active_client_send_id = "csend_cli_1"
    assert cli_runner._turn_meta().get("client_send_id") == "csend_cli_1"
    cli_runner._active_turn_id = None
    cli_runner._active_chat_id = None
    cli_runner._active_client_send_id = None

    # Cold-start cancel while _starting_turn_id is set must emit client_send_id
    cli_runner._starting_turn_id = "turn_start_1"
    cli_runner._starting_chat_id = "chat_start_1"
    cli_runner._starting_client_send_id = "csend_start_1"
    canceled_cli = await cli_runner.cancel_turn("turn_start_1", only_if_running=True)
    assert canceled_cli is True
    assert any(
        e.get("type") == "chat_canceled"
        and e.get("turn_id") == "turn_start_1"
        and e.get("client_send_id") == "csend_start_1"
        for e in cli_events
    ), f"Expected cold-start CLI cancel to include client_send_id, got {cli_events}"
