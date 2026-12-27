"""Module 6 architectural invariants and parametrized real-backend contract tests.

Enforces:
1. AST Invariant: Zero leaked backend internals (`_agent_runner_override`, `acp_daemon`,
   `_active_turns`, `_available_models`, `_slots`, `close_chat_session`) in `hub/ws_routes/*.py`,
   `hub/ws_handler.py`, `hub/pipeline/turn_context.py`, and `hub/pipeline/target_stage.py`.
2. AST Invariant: `hub/runners/events.py` is the single source of truth for all turn lifecycle
   wire dicts (`chat_started`, `chat_init`, `chat_canceled`, `chat_error`, `chat_result`,
   `rejected_busy`) across `hub/**/*.py`.
3. Protocol Invariant: `AgyRunnerPool`, `AgyAcpDaemon`, and `OverrideRunnerAdapter` all satisfy
   `hub.runners.RunnerBackend`, and `HubState.runners` is a `RunnerManager`.
4. Real-Backend Contract Parity (CLI pool stdio, ACP daemon JSON-RPC stdio, Override adapter):
   - `client_send_id` echoed on `chat_started`, `chat_result`, `rejected_busy`, and `chat_canceled`.
   - Pre-start reservation cancel by `client_send_id` emits correlated `chat_canceled` and blocks
     zombie launches on BOTH `AgyRunnerPool` and `AgyAcpDaemon`.
   - Cross-backend sole-turn guard refuses id-less cancel when 1 ACP turn + 1 CLI pool turn run
     concurrently, while explicit `client_send_id` cancels ONLY the targeted turn.
   - Draining-token eviction keeps `session_to_source_key` mapped and `_primary_token_in_use()` True
     until `runner.stop()` completes, and `clear_chat`/`delete_chat` enforce strict
     Cancel -> Close/Evict -> Policy Reset ordering.
   - ACP-to-CLI fallback under `safe_send_chat` preserves `client_send_id`, enforces
     `runner_pool.max_concurrent` atomically, and honors pre-start reservation cancellation.
"""

from __future__ import annotations

import ast
import asyncio
import inspect
import json
import os
import stat
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from hub.acp_runner import AgyAcpDaemon, _AcpChatSession
from hub.agent_runner import AgyStreamRunner
from hub.chat_admission import _cancel_turn_for_ui, safe_send_chat
from hub.config import HubConfig
from hub.policy import sidepanel_chat_source_key
from hub.protocol import ChatCancelMsg, ChatSendMsg
from hub.runners import (
    DEFAULT_CANCEL_MESSAGE,
    OverrideRunnerAdapter,
    RunnerBackend,
    RunnerManager,
    TurnReservation,
    build_busy_rejection,
    build_chat_canceled,
    build_chat_error,
    build_chat_result,
    build_chat_started,
    build_turn_meta,
)
from hub.server import HubState
from hub.ws_routes.chat import (
    handle_chat_cancel,
    handle_chat_send,
    handle_clear_chat,
    handle_delete_chat,
)

ROOT = Path(__file__).resolve().parent.parent


def _write_executable(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _make_fake_cli_binary(tmp_path: Path) -> Path:
    """Create a real executable stdio script speaking `agy --output-format stream-json`."""
    script = f"""#!{sys.executable}
import json, sys, time

sys.stdout.write(json.dumps({{
    "event": "init",
    "conversation_id": "conv_cli_m6",
    "init": {{"model": "gemini-4-neon-low", "tools": ["browser_read_page"]}},
}}) + "\\n")
sys.stdout.flush()

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    nested = msg.get("message") if isinstance(msg.get("message"), dict) else {{}}
    text = str(nested.get("content") or msg.get("prompt") or msg.get("text") or msg.get("content") or "")
    if "HOLD_FOREVER" in text:
        while True:
            time.sleep(0.2)
    sys.stdout.write(json.dumps({{
        "event": "step_update",
        "step_update": {{
            "conversation_id": "conv_cli_m6",
            "step_type": "agent_response",
            "text_delta": "CLI_REPLY",
            "state": "DONE",
            "step_index": 1,
        }},
    }}) + "\\n")
    sys.stdout.write(json.dumps({{
        "event": "result",
        "result": {{
            "conversation_id": "conv_cli_m6",
            "status": "SUCCESS",
            "response": "CLI_REPLY",
            "error": None,
            "duration_seconds": 0.01,
            "num_turns": 1,
            "usage": None,
        }},
    }}) + "\\n")
    sys.stdout.flush()
"""
    return _write_executable(tmp_path / "fake_cli_agy.py", script)


def _make_fake_acp_binary(tmp_path: Path) -> Path:
    """Create a real executable JSON-RPC 2.0 stdio script speaking `agy acp --stdio`."""
    script = f"""#!{sys.executable}
import json, sys

sess_counter = 0
pending_held = {{}}

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\\n")
    sys.stdout.flush()

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") or {{}}
    if method == "initialize":
        send({{
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {{
                "protocolVersion": 1,
                "agentCapabilities": {{}},
                "agentInfo": {{"name": "fake-acp-m6"}},
            }},
        }})
    elif method == "session/new":
        sess_counter += 1
        sid = f"acp_sess_{{sess_counter}}"
        send({{
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {{
                "sessionId": sid,
                "models": {{
                    "availableModels": [
                        {{"modelId": "gemini-4-neon-low", "name": "Gemini 4 Neon Low"}},
                    ]
                }},
            }},
        }})
    elif method in ("session/set_model", "session/close"):
        send({{"jsonrpc": "2.0", "id": req_id, "result": {{}}}})
    elif method == "session/cancel":
        sid = params.get("sessionId")
        held_id = pending_held.pop(sid, None)
        if held_id is not None:
            send({{"jsonrpc": "2.0", "id": held_id, "result": {{"stopReason": "cancelled"}}}})
    elif method == "session/prompt":
        sid = params.get("sessionId")
        blocks = params.get("prompt") or []
        text = " ".join(str(b.get("text") or "") for b in blocks if isinstance(b, dict))
        if "HOLD_FOREVER" in text:
            pending_held[sid] = req_id
            continue
        send({{
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {{
                "sessionId": sid,
                "update": {{
                    "sessionUpdate": "agent_message_chunk",
                    "content": {{"type": "text", "text": "ACP_REPLY"}},
                }},
            }},
        }})
        send({{"jsonrpc": "2.0", "id": req_id, "result": {{"stopReason": "end_turn"}}}})
"""
    return _write_executable(tmp_path / "fake_acp_agy.py", script)


async def _wait_for(predicate: Any, *, timeout: float = 5.0, desc: str = "condition") -> Any:
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        val = predicate()
        if val:
            return val
        await asyncio.sleep(0.02)
    raise AssertionError(f"Timed out waiting for {desc}")


# ---------------------------------------------------------------------------
# AST & Protocol Invariants
# ---------------------------------------------------------------------------


def test_module6_no_leaked_backend_internals_in_routes_or_pipeline() -> None:
    """WS routes, ws_handler, tool_dispatcher, pipeline, chat_admission, and server must not leak backend internals."""
    forbidden_attrs = {
        "_agent_runner_override",
        "acp_daemon",
        "_active_turns",
        "_available_models",
        "_slots",
        "close_chat_session",
        "runner_pool",
        "_acp_fallback_to_cli",
        "agent_runner",
    }
    strict_private_backend_internals = {
        "_active_turns",
        "_available_models",
        "_slots",
        "close_chat_session",
        "_reserved_turns",
        "_sessions",
        "_in_flight_by_chat",
    }
    target_files = [
        *sorted((ROOT / "hub" / "ws_routes").glob("*.py")),
        ROOT / "hub" / "ws_handler.py",
        ROOT / "hub" / "tool_dispatcher.py",
        *sorted((ROOT / "hub" / "pipeline").glob("*.py")),
    ]
    violations: list[str] = []

    def _scan_node(node: ast.AST, rel: Path, forbidden: set[str]) -> None:
        if isinstance(node, ast.Attribute) and node.attr in forbidden:
            violations.append(f"{rel}:{node.lineno} accesses .{node.attr}")
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in ("getattr", "setattr", "hasattr")
            and len(node.args) >= 2
            and isinstance(node.args[1], ast.Constant)
            and node.args[1].value in forbidden
        ):
            violations.append(f"{rel}:{node.lineno} {node.func.id}(..., {node.args[1].value!r})")

    for path in target_files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        rel = path.relative_to(ROOT)
        for node in ast.walk(tree):
            _scan_node(node, rel, forbidden_attrs)

    # chat_admission coordinates runner_pool/agent_runner dispatch and _acp_fallback_to_cli,
    # but must NEVER reach into private backend internals or _agent_runner_override / acp_daemon.
    admission_path = ROOT / "hub" / "chat_admission.py"
    admission_tree = ast.parse(admission_path.read_text(encoding="utf-8"), filename=str(admission_path))
    admission_forbidden = strict_private_backend_internals | {"_agent_runner_override", "acp_daemon"}
    for node in ast.walk(admission_tree):
        _scan_node(node, admission_path.relative_to(ROOT), admission_forbidden)

    # hub/server.py owns runner_pool/acp_daemon/_agent_runner_override ONLY inside its
    # designated HubState owner hooks; everywhere else in server.py must go through state.runners,
    # and NO code in server.py may touch private backend internals.
    server_path = ROOT / "hub" / "server.py"
    server_tree = ast.parse(server_path.read_text(encoding="utf-8"), filename=str(server_path))
    server_rel = server_path.relative_to(ROOT)
    server_owner_methods = {"__init__", "agent_runner", "sidepanel_sessions", "agent_environment_status"}
    server_owner_lines: set[int] = set()
    for node in ast.walk(server_tree):
        if isinstance(node, ast.ClassDef) and node.name == "HubState":
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name in server_owner_methods:
                    for ln in range(item.lineno, (item.end_lineno or item.lineno) + 1):
                        server_owner_lines.add(ln)
    for node in ast.walk(server_tree):
        _scan_node(node, server_rel, strict_private_backend_internals | {"_acp_fallback_to_cli"})
        if getattr(node, "lineno", -1) not in server_owner_lines:
            _scan_node(node, server_rel, forbidden_attrs)

    assert not violations, "Leaked backend internals:\n" + "\n".join(violations)


def test_module6_single_lifecycle_event_builder_source() -> None:
    """All turn lifecycle event wire dicts must be built exclusively in `hub/runners/events.py`."""
    lifecycle_types = {
        "chat_started",
        "chat_init",
        "chat_canceled",
        "chat_cancel_ignored",
        "chat_error",
        "chat_result",
    }
    canonical = (ROOT / "hub" / "runners" / "events.py").resolve()
    violations: list[str] = []
    for path in sorted((ROOT / "hub").rglob("*.py")):
        if path.resolve() == canonical:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        rel = path.relative_to(ROOT)
        for node in ast.walk(tree):
            if isinstance(node, ast.Dict):
                for k, v in zip(node.keys, node.values):
                    if not isinstance(k, ast.Constant) or not isinstance(k.value, str):
                        continue
                    if k.value == "rejected_busy":
                        violations.append(f"{rel}:{node.lineno} constructs raw dict with 'rejected_busy'")
                    elif (
                        k.value == "type"
                        and isinstance(v, ast.Constant)
                        and v.value in lifecycle_types
                    ):
                        violations.append(
                            f"{rel}:{node.lineno} constructs raw lifecycle dict type={v.value!r}"
                        )
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "dict"
            ):
                for kw in node.keywords:
                    if kw.arg == "rejected_busy":
                        violations.append(f"{rel}:{node.lineno} calls dict(rejected_busy=...)")
                    elif (
                        kw.arg == "type"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value in lifecycle_types
                    ):
                        violations.append(
                            f"{rel}:{node.lineno} calls dict(type={kw.value.value!r})"
                        )
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                val = node.value
                for tgt in targets:
                    if isinstance(tgt, ast.Subscript) and isinstance(tgt.slice, ast.Constant):
                        if tgt.slice.value == "rejected_busy":
                            violations.append(
                                f"{rel}:{node.lineno} assigns subscript ['rejected_busy']"
                            )
                        elif (
                            tgt.slice.value == "type"
                            and isinstance(val, ast.Constant)
                            and val.value in lifecycle_types
                        ):
                            violations.append(
                                f"{rel}:{node.lineno} assigns subscript ['type']={val.value!r}"
                            )
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr == "update":
                    for kw in node.keywords:
                        if kw.arg == "rejected_busy":
                            violations.append(f"{rel}:{node.lineno} calls .update(rejected_busy=...)")
                        elif (
                            kw.arg == "type"
                            and isinstance(kw.value, ast.Constant)
                            and kw.value.value in lifecycle_types
                        ):
                            violations.append(
                                f"{rel}:{node.lineno} calls .update(type={kw.value.value!r})"
                            )
                elif (
                    node.func.attr == "setdefault"
                    and len(node.args) >= 2
                    and isinstance(node.args[0], ast.Constant)
                ):
                    key_val = node.args[0].value
                    if key_val == "rejected_busy":
                        violations.append(f"{rel}:{node.lineno} calls .setdefault('rejected_busy', ...)")
                    elif (
                        key_val == "type"
                        and isinstance(node.args[1], ast.Constant)
                        and node.args[1].value in lifecycle_types
                    ):
                        violations.append(
                            f"{rel}:{node.lineno} calls .setdefault('type', {node.args[1].value!r})"
                        )
    assert not violations, "Ad-hoc lifecycle event dicts outside hub/runners/events.py:\n" + "\n".join(
        violations
    )

    # Verify canonical event builder wire shapes
    from hub.runners.events import (
        build_busy_rejection,
        build_chat_cancel_ignored,
        build_chat_init,
    )

    meta = build_turn_meta(turn_id="t1", chat_id="c1", client_send_id="cs1")
    started = build_chat_started(model="m1", meta=meta)
    assert started["type"] == "chat_started" and started["model"] == "m1" and started["chat_id"] == "c1"
    init_ev = build_chat_init(conversation_id="conv1", model="m1", tools_count=3, meta=meta)
    assert init_ev["type"] == "chat_init" and init_ev["conversation_id"] == "conv1" and init_ev["prewarm"] is False
    canceled = build_chat_canceled(conversation_id=None, meta=meta)
    assert canceled["type"] == "chat_canceled" and canceled["turn_id"] == "t1" and canceled["client_send_id"] == "cs1"
    ignored = build_chat_cancel_ignored(turn_id=None, turn_running=True, running_turns=[])
    assert ignored["type"] == "chat_cancel_ignored" and ignored["turn_running"] is True and ignored["running_turns"] == []
    err = build_chat_error(error="boom", meta=meta)
    assert err["type"] == "chat_error" and err["error"] == "boom" and err["chat_id"] == "c1"
    busy = build_busy_rejection(
        error="busy", rejected_chat_id="c2", running_turn_id="t1", running_chat_id="c1", running_turns=[]
    )
    assert busy["type"] == "chat_error" and busy["rejected_busy"] is True and busy["rejected_chat_id"] == "c2"
    res = build_chat_result(
        conversation_id="conv1",
        status="SUCCESS",
        response="ok",
        error=None,
        duration_seconds=0.1,
        num_turns=1,
        usage=None,
        meta=meta,
    )
    assert res["type"] == "chat_result" and res["status"] == "SUCCESS" and res["response"] == "ok"


def test_module6_backends_satisfy_runner_backend_protocol(tmp_path: Path) -> None:
    """AgyRunnerPool, AgyAcpDaemon, and OverrideRunnerAdapter satisfy `RunnerBackend` signatures & async contracts."""
    cfg = HubConfig(config_dir=tmp_path, runtime_dir=tmp_path)
    state = HubState(cfg)
    assert isinstance(state.runners, RunnerManager)

    async def _noop_event(_payload: dict[str, Any]) -> None:
        return None

    daemon = AgyAcpDaemon(config=cfg, on_event=_noop_event)
    backends = [state.runner_pool, daemon, state.runners.override_adapter()]

    required_sync = {
        "running_turns": (),
        "active_turn_count": (),
        "is_chat_running": ("chat_id",),
        "active_turn_id_for_source": ("source_key", "chat_id"),
        "is_cancel_target": ("turn_id", "chat_id", "client_send_id"),
        "resolve_cancel_scope": ("turn_id", "chat_id", "client_send_id"),
        "is_reservation_canceled": ("chat_id", "turn_id"),
        "has_live_reservation": ("chat_id", "turn_id", "runner"),
        "clear_reservation": ("chat_id", "turn_id"),
        "has_live_chat_resource": ("chat_id",),
        "cached_models": (),
        "environment_snapshot": (),
    }
    required_async = {
        "cancel_turn": ("turn_id", "chat_id", "client_send_id", "reason"),
        "cancel_all": ("reason",),
        "close_chat": ("chat_id",),
        "wait_for_stopping_turns": ("timeout",),
        "prewarm": ("model", "resume_conversation_id", "chat_id"),
        "reap_idle": ("now",),
        "shutdown": (),
    }

    for backend in backends:
        assert isinstance(backend, RunnerBackend), f"{type(backend).__name__} fails RunnerBackend"
        assert isinstance(getattr(backend, "max_concurrent", None), int)
        for name, expected_params in required_sync.items():
            fn = getattr(backend, name)
            assert callable(fn) and not inspect.iscoroutinefunction(fn), (
                f"{type(backend).__name__}.{name} must be a sync method"
            )
            params = inspect.signature(fn).parameters
            for p in expected_params:
                assert p in params, f"{type(backend).__name__}.{name} missing parameter {p!r}"
        for name, expected_params in required_async.items():
            fn = getattr(backend, name)
            assert inspect.iscoroutinefunction(fn), (
                f"{type(backend).__name__}.{name} must be an async coroutine method"
            )
            params = inspect.signature(fn).parameters
            for p in expected_params:
                assert p in params, f"{type(backend).__name__}.{name} missing parameter {p!r}"

    # ChatCancelMsg supports client_send_id for pre-start cancellation
    msg = ChatCancelMsg.model_validate({"type": "chat_cancel", "client_send_id": "csend_proto_1"})
    assert msg.client_send_id == "csend_proto_1"


# ---------------------------------------------------------------------------
# Parametrized Real-Backend Contract Tests (CLI Pool, ACP Daemon, Override)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("backend_kind", ["cli_pool", "acp_daemon", "override"])
async def test_module6_real_backend_lifecycle_contract(tmp_path: Path, backend_kind: str) -> None:
    """Real CLI stdio, real ACP JSON-RPC stdio, and OverrideRunnerAdapter share identical wire parity."""
    cli_bin = _make_fake_cli_binary(tmp_path)
    acp_bin = _make_fake_acp_binary(tmp_path)

    cfg = HubConfig(
        config_dir=tmp_path,
        runtime_dir=tmp_path,
        agy_binary=str(acp_bin if backend_kind == "acp_daemon" else cli_bin),
        agent_backend="acp" if backend_kind == "acp_daemon" else "cli",
        agy_app_data_dir="antigravity-chrome-m6-test",
    )
    state = HubState(cfg)
    state.runner_pool._primary_runner_ref.environment_check = lambda: {}
    ui_events: list[dict[str, Any]] = []

    async def capture_ui(payload: dict[str, Any]) -> None:
        ui_events.append(payload)

    state.broadcast_to_ui = capture_ui  # type: ignore[assignment]

    if backend_kind == "acp_daemon":
        daemon = state.runners.active_backend()
        assert isinstance(daemon, AgyAcpDaemon)
        daemon.environment_check = lambda: {}
    elif backend_kind == "override":

        class FakeOverrideRunner:
            is_running_turn = False
            active_turn_id: str | None = None
            active_chat_id: str | None = None
            _active_chat_id: str | None = None
            _active_client_send_id: str | None = None
            _starting_client_send_id: str | None = None
            environment: dict[str, Any] = {}

            def __init__(self) -> None:
                self._hold_event: asyncio.Event | None = None

            async def send_prompt(self, **kw: Any) -> None:
                self.is_running_turn = True
                self.active_turn_id = kw.get("turn_id")
                self.active_chat_id = kw.get("chat_id")
                self._active_chat_id = kw.get("chat_id")
                self._active_client_send_id = kw.get("client_send_id")
                meta = {
                    k: kw[k]
                    for k in ("turn_id", "chat_id", "client_send_id")
                    if kw.get(k)
                }
                await state._on_agent_event(build_chat_started(model=kw.get("model"), meta=meta))
                if "HOLD_FOREVER" in str(kw.get("prompt") or ""):
                    return
                self.is_running_turn = False
                self.active_turn_id = None
                self.active_chat_id = None
                self._active_chat_id = None
                self._active_client_send_id = None
                await state._on_agent_event(
                    build_chat_result(
                        conversation_id="conv_override",
                        status="SUCCESS",
                        response="OVERRIDE_REPLY",
                        error=None,
                        duration_seconds=0.01,
                        num_turns=1,
                        usage=None,
                        meta=meta,
                    )
                )

            def is_cancel_target(self, turn_id: str | None = None) -> bool:
                if not self.is_running_turn:
                    return False
                return turn_id is None or turn_id == self.active_turn_id

            async def cancel_turn(self, turn_id: str | None = None, *, only_if_running: bool = False) -> bool:
                if only_if_running and not self.is_cancel_target(turn_id):
                    return False
                meta = {
                    k: v
                    for k, v in (
                        ("turn_id", self.active_turn_id),
                        ("chat_id", self.active_chat_id),
                        ("client_send_id", self._active_client_send_id),
                    )
                    if v
                }
                self.is_running_turn = False
                self.active_turn_id = None
                self.active_chat_id = None
                self._active_chat_id = None
                self._active_client_send_id = None
                await state._on_agent_event(
                    build_chat_canceled(conversation_id="conv_override", meta=meta)
                )
                return True

            async def prewarm(self, **_kw: Any) -> None:
                return None

            async def stop(self) -> None:
                return None

        state.agent_runner = FakeOverrideRunner()

    try:
        # 1. Completed turn echoes `client_send_id` on chat_started and chat_result
        req1 = ChatSendMsg(prompt="Hello M6", new_conversation=True, client_send_id="csend_ok_1")
        await safe_send_chat(state, req1)
        res1 = await _wait_for(
            lambda: next((e for e in ui_events if e.get("type") == "chat_result"), None),
            desc=f"{backend_kind} chat_result",
        )
        started1 = next((e for e in ui_events if e.get("type") == "chat_started"), None)
        assert started1 is not None
        assert started1.get("client_send_id") == "csend_ok_1"
        assert res1.get("client_send_id") == "csend_ok_1"
        assert res1.get("turn_id") == started1.get("turn_id")
        chat_id = str(started1.get("chat_id") or "")
        assert chat_id

        # 2. Start a held turn, verify same-chat busy rejection echoes canonical fields, then cancel by client_send_id
        ui_events.clear()
        req_hold = ChatSendMsg(
            prompt="HOLD_FOREVER",
            chat_id=chat_id,
            client_send_id="csend_hold_2",
        )
        await safe_send_chat(state, req_hold)
        started_hold = await _wait_for(
            lambda: next(
                (
                    e
                    for e in ui_events
                    if e.get("type") == "chat_started" and e.get("client_send_id") == "csend_hold_2"
                ),
                None,
            ),
            desc=f"{backend_kind} held chat_started",
        )
        hold_tid = started_hold["turn_id"]
        # V-15: Verify HOLD_FOREVER actually stays running (does NOT finish immediately with chat_result!)
        await asyncio.sleep(0.12)
        assert not any(e.get("type") == "chat_result" for e in ui_events), (
            f"{backend_kind}: HOLD_FOREVER completed prematurely! events={ui_events}"
        )
        assert state.runners.is_chat_running(chat_id) is True

        # Same-chat busy rejection must echo client_send_id, rejected_chat_id, chat_id, running_turn_id, running_chat_id
        req_busy = ChatSendMsg(
            prompt="Should reject busy",
            chat_id=chat_id,
            client_send_id="csend_busy_3",
        )
        await safe_send_chat(state, req_busy)
        busy_ev = await _wait_for(
            lambda: next(
                (
                    e
                    for e in ui_events
                    if e.get("type") == "chat_error"
                    and e.get("rejected_busy") is True
                    and e.get("client_send_id") == "csend_busy_3"
                ),
                None,
            ),
            desc=f"{backend_kind} busy rejection",
        )
        assert busy_ev.get("rejected_chat_id") == chat_id
        assert busy_ev.get("chat_id") == chat_id
        assert busy_ev.get("running_turn_id") == hold_tid
        assert busy_ev.get("running_chat_id") == chat_id

        # Cancel mid-turn strictly by `client_send_id` via WS chat_cancel route!
        await handle_chat_cancel(
            state,
            None,  # type: ignore[arg-type]
            {"type": "chat_cancel", "client_send_id": "csend_hold_2"},
        )
        canceled_ev = await _wait_for(
            lambda: next(
                (
                    e
                    for e in ui_events
                    if e.get("type") == "chat_canceled"
                    and e.get("client_send_id") == "csend_hold_2"
                ),
                None,
            ),
            desc=f"{backend_kind} chat_canceled by client_send_id",
        )
        assert canceled_ev.get("turn_id") == hold_tid
        assert canceled_ev.get("chat_id") == chat_id
        assert canceled_ev.get("message") == DEFAULT_CANCEL_MESSAGE
        assert state.runners.running_turns() == []
    finally:
        await state.shutdown()


# ---------------------------------------------------------------------------
# Pre-Start Reservation Cancel & Anti-Zombie Launch Parity
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("backend_kind", ["cli_pool", "acp_daemon"])
async def test_module6_prestart_reservation_cancel_blocks_zombie_launch(
    tmp_path: Path, backend_kind: str
) -> None:
    """Canceling a reserved turn by `client_send_id` before `send_prompt` emits `chat_canceled` and blocks launch."""
    cfg = HubConfig(
        config_dir=tmp_path,
        runtime_dir=tmp_path,
        agent_backend="acp" if backend_kind == "acp_daemon" else "cli",
    )
    state = HubState(cfg)
    events: list[dict[str, Any]] = []

    async def capture_ui(payload: dict[str, Any]) -> None:
        events.append(payload)

    state.broadcast_to_ui = capture_ui  # type: ignore[assignment]

    try:
        if backend_kind == "acp_daemon":
            daemon = state.runners.active_backend()
            assert isinstance(daemon, AgyAcpDaemon)
            daemon.reserve_turn(
                "chat_res_acp",
                turn_id="turn_res_acp",
                client_send_id="csend_res_acp",
            )
            assert state.runners.is_chat_running("chat_res_acp") is True
            canceled = await state.cancel_active_turn(client_send_id="csend_res_acp")
            assert canceled is True
            assert daemon.is_reservation_canceled("chat_res_acp", "turn_res_acp") is True
            assert state.runners.is_chat_running("chat_res_acp") is False

            # Attempting send_prompt after reservation cancel must be a clean no-op (no zombie launch)
            ensure_called = False

            async def _should_not_start() -> None:
                nonlocal ensure_called
                ensure_called = True

            daemon.ensure_started = _should_not_start  # type: ignore[method-assign]
            await daemon.send_prompt(
                prompt="Zombie",
                chat_id="chat_res_acp",
                turn_id="turn_res_acp",
                client_send_id="csend_res_acp",
            )
            assert ensure_called is False
            canceled_ev = next((e for e in events if e.get("type") == "chat_canceled"), None)
            assert canceled_ev is not None
            assert canceled_ev["turn_id"] == "turn_res_acp"
            assert canceled_ev["chat_id"] == "chat_res_acp"
            assert canceled_ev["client_send_id"] == "csend_res_acp"
        else:
            # CLI pool path through real `safe_send_chat` where cancel lands right after acquire_for_turn
            orig_acquire = state.runner_pool.acquire_for_turn
            prompt_launched = False

            async def intercepting_acquire(*args: Any, **kwargs: Any) -> Any:
                runner = await orig_acquire(*args, **kwargs)
                cid = args[0]
                tid = kwargs["turn_id"]
                csid = kwargs.get("client_send_id")
                assert csid == "csend_res_cli"
                assert state.runners.is_chat_running(cid) is True
                # Cancel by client_send_id BEFORE safe_send_chat calls runner.send_prompt!
                ok = await state.cancel_active_turn(client_send_id="csend_res_cli")
                assert ok is True
                assert state.runner_pool.is_reservation_canceled(cid, tid) is True

                async def _forbid_send_prompt(**_kw: Any) -> None:
                    nonlocal prompt_launched
                    prompt_launched = True

                runner.send_prompt = _forbid_send_prompt  # type: ignore[method-assign]
                return runner

            state.runner_pool.acquire_for_turn = intercepting_acquire  # type: ignore[method-assign]
            await safe_send_chat(
                state,
                ChatSendMsg(
                    prompt="Zombie CLI",
                    new_conversation=True,
                    client_send_id="csend_res_cli",
                ),
            )
            assert prompt_launched is False, "BUG M6-B1 regression: canceled CLI reservation launched zombie turn!"
            canceled_ev = next((e for e in events if e.get("type") == "chat_canceled"), None)
            assert canceled_ev is not None
            assert canceled_ev.get("client_send_id") == "csend_res_cli"
            assert canceled_ev.get("turn_id")
            assert canceled_ev.get("chat_id")
            assert state.runners.running_turns() == []
    finally:
        await state.shutdown()


# ---------------------------------------------------------------------------
# Cross-Backend Sole-Turn Guard
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_module6_cross_backend_idless_cancel_refuses_to_guess(tmp_path: Path) -> None:
    """When 1 ACP turn + 1 CLI pool turn run concurrently, id-less cancel refuses to guess."""
    cfg = HubConfig(config_dir=tmp_path, runtime_dir=tmp_path, agent_backend="acp")
    state = HubState(cfg)
    events: list[dict[str, Any]] = []

    async def capture_ui(payload: dict[str, Any]) -> None:
        events.append(payload)

    state.broadcast_to_ui = capture_ui  # type: ignore[assignment]

    try:
        acp = state.runners.active_backend()
        assert isinstance(acp, AgyAcpDaemon)
        acp.reserve_turn("chat_acp", turn_id="turn_acp", client_send_id="csend_acp_1")
        await state.runner_pool.acquire_for_turn(
            "chat_cli",
            new_conversation=True,
            turn_id="turn_cli",
            client_send_id="csend_cli_1",
        )
        assert len(state.runners.running_turns()) == 2

        # Id-less cancel MUST refuse to guess and leave BOTH turns running
        assert await state.cancel_active_turn() is False
        assert len(state.runners.running_turns()) == 2

        # Explicit client_send_id cancels ONLY the CLI pool turn
        assert await state.cancel_active_turn(client_send_id="csend_cli_1") is True
        remaining = state.runners.running_turns()
        assert len(remaining) == 1
        assert remaining[0]["turn_id"] == "turn_acp"

        # Now only 1 turn remains globally -> id-less cancel cancels the sole remaining ACP turn
        assert await state.cancel_active_turn() is True
        assert state.runners.running_turns() == []
    finally:
        await state.shutdown()


# ---------------------------------------------------------------------------
# Draining Token Eviction & Strict Teardown Ordering (Cancel -> Close/Evict -> Policy Reset)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_module6_evict_chat_drains_token_and_teardown_order(tmp_path: Path) -> None:
    """`evict_chat` preserves token mapping until `stop()` finishes; clear/delete enforce Cancel -> Close -> Policy Reset."""
    cfg = HubConfig(config_dir=tmp_path, runtime_dir=tmp_path, agent_backend="cli")
    state = HubState(cfg)

    try:
        # 1. Draining token isolation in AgyRunnerPool.evict_chat (BUG M6-B4)
        runner = await state.runner_pool.acquire_for_turn("chat_drain", new_conversation=True, turn_id="t_drain")
        state.runner_pool.clear_reservation("chat_drain", "t_drain")
        token = state.runner_pool.client_session_for_chat("chat_drain")
        assert token == state.sidepanel_client_session

        stop_entered = asyncio.Event()
        release_stop = asyncio.Event()

        async def slow_stop() -> None:
            stop_entered.set()
            await release_stop.wait()

        runner.stop = slow_stop  # type: ignore[method-assign]
        evict_task = asyncio.create_task(state.runner_pool.evict_chat("chat_drain"))
        await asyncio.wait_for(stop_entered.wait(), timeout=2.0)

        # While stop() is still draining: token stays mapped AND primary token cannot be stolen!
        assert token in state.runner_pool.session_to_source_key
        assert state.runner_pool._primary_token_in_use() is True
        other_runner = await state.runner_pool.acquire_for_turn("chat_other", new_conversation=True)
        other_token = state.runner_pool.client_session_for_chat("chat_other")
        assert other_token is not None and other_token != token, "Primary token recycled before draining stop() finished!"

        release_stop.set()
        await evict_task
        assert token not in state.runner_pool.session_to_source_key
        assert other_runner is not None

        # 2. Strict Cancel -> Close/Evict -> Policy Reset ordering on BOTH ACP and CLI pool
        order: list[str] = []
        rec = state.chat_store.record_user_message(prompt="Teardown order", new_conversation=True)
        cid = rec["id"]
        scope = sidepanel_chat_source_key(cid)
        state.policy.grant_tool_host_for_session("browser_click_ref", "order.example", source_key=scope)

        # Attach real ACP daemon with a reserved turn and track close + policy reset order
        acp = AgyAcpDaemon(config=cfg, on_event=state._on_agent_event)
        state.acp_daemon = acp
        acp.reserve_turn(cid, turn_id="t_ord_acp", client_send_id="csend_ord")

        orig_acp_cancel = acp.cancel_turn
        orig_acp_close = acp.close_chat
        orig_pool_evict = state.runner_pool.evict_chat
        orig_reset = state.policy.reset_source

        async def tracked_acp_cancel(*args: Any, **kwargs: Any) -> bool:
            order.append("acp_cancel")
            return await orig_acp_cancel(*args, **kwargs)

        async def tracked_acp_close(target_cid: str) -> None:
            if target_cid == cid:
                order.append("acp_close")
            await orig_acp_close(target_cid)

        async def tracked_pool_evict(target_cid: str) -> None:
            if target_cid == cid:
                order.append("pool_evict")
            await orig_pool_evict(target_cid)

        def tracked_reset(source_key: str | None) -> None:
            if source_key == scope:
                order.append("policy_reset")
            orig_reset(source_key)

        acp.cancel_turn = tracked_acp_cancel  # type: ignore[method-assign]
        acp.close_chat = tracked_acp_close  # type: ignore[method-assign]
        state.runner_pool.evict_chat = tracked_pool_evict  # type: ignore[method-assign]
        state.policy.reset_source = tracked_reset  # type: ignore[method-assign]

        class _DummyWs:
            async def send_json(self, _payload: dict[str, Any]) -> None:
                return None

        await handle_clear_chat(state, _DummyWs(), {"type": "clear_chat", "chatId": cid})  # type: ignore[arg-type]
        await _wait_for(lambda: "policy_reset" in order, desc="clear_chat teardown order")
        assert order == ["acp_cancel", "acp_close", "pool_evict", "policy_reset"], order
        assert ("browser_click_ref", "order.example") not in state.policy.source_state(scope).session_allowed_tool_hosts

        # Also verify delete_chat enforces identical ordering
        order.clear()
        rec2 = state.chat_store.record_user_message(prompt="Delete order", new_conversation=True)
        cid2 = rec2["id"]
        scope2 = sidepanel_chat_source_key(cid2)
        state.policy.grant_tool_host_for_session("browser_click_ref", "del.example", source_key=scope2)
        acp.reserve_turn(cid2, turn_id="t_del_acp", client_send_id="csend_del")

        def tracked_reset2(source_key: str | None) -> None:
            if source_key == scope2:
                order.append("policy_reset")
            orig_reset(source_key)

        async def tracked_acp_close2(target_cid: str) -> None:
            if target_cid == cid2:
                order.append("acp_close")
            await orig_acp_close(target_cid)

        async def tracked_pool_evict2(target_cid: str) -> None:
            if target_cid == cid2:
                order.append("pool_evict")
            await orig_pool_evict(target_cid)

        acp.close_chat = tracked_acp_close2  # type: ignore[method-assign]
        state.runner_pool.evict_chat = tracked_pool_evict2  # type: ignore[method-assign]
        state.policy.reset_source = tracked_reset2  # type: ignore[method-assign]

        await handle_delete_chat(state, _DummyWs(), {"type": "delete_chat", "chatId": cid2})  # type: ignore[arg-type]
        await _wait_for(lambda: "policy_reset" in order, desc="delete_chat teardown order")
        assert order == ["acp_cancel", "acp_close", "pool_evict", "policy_reset"], order
    finally:
        await state.shutdown()


# ---------------------------------------------------------------------------
# ACP-to-CLI Fallback Atomic Concurrency & client_send_id Preservation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_module6_acp_to_cli_fallback_preserves_client_send_id_and_concurrency(
    tmp_path: Path,
) -> None:
    """ACP startup failure in auto mode falls back atomically to CLI pool with concurrency + client_send_id intact."""
    cfg = HubConfig(
        config_dir=tmp_path,
        runtime_dir=tmp_path,
        agy_binary="agy",
        agent_backend="auto",
    )
    state = HubState(cfg)
    state.mcp_http_live = True
    state.runner_pool.max_concurrent = 1
    events: list[dict[str, Any]] = []

    async def capture_ui(payload: dict[str, Any]) -> None:
        events.append(payload)

    state.broadcast_to_ui = capture_ui  # type: ignore[assignment]

    try:
        # Prepare a broken ACP daemon that fails startup
        acp = state.runners.active_backend()
        assert isinstance(acp, AgyAcpDaemon)

        async def fail_start() -> None:
            raise RuntimeError("acp binary missing")

        acp.ensure_started = fail_start  # type: ignore[method-assign]

        # Fill CLI pool to max_concurrent=1 AFTER ACP admission reserves, so fallback hits atomic cap check!
        orig_ensure = acp.ensure_started

        async def fail_after_pool_fills() -> None:
            await state.runner_pool.acquire_for_turn(
                "chat_blocker",
                new_conversation=True,
                turn_id="turn_blocker",
                client_send_id="csend_blocker",
            )
            await orig_ensure()

        acp.ensure_started = fail_after_pool_fills  # type: ignore[method-assign]

        await safe_send_chat(
            state,
            ChatSendMsg(
                prompt="Trigger fallback busy",
                new_conversation=True,
                client_send_id="csend_fb_busy",
            ),
        )
        busy_ev = next(
            (
                e
                for e in events
                if e.get("type") == "chat_error"
                and e.get("rejected_busy") is True
                and e.get("client_send_id") == "csend_fb_busy"
            ),
            None,
        )
        assert busy_ev is not None, f"Expected atomic fallback busy rejection with client_send_id, got {events}"
        assert busy_ev.get("running_turn_id") == "turn_blocker"
        assert state._acp_fallback_to_cli is True

        # Clean up blocker reservation
        state.runner_pool.clear_reservation("chat_blocker", "turn_blocker")
    finally:
        await state.shutdown()


# ---------------------------------------------------------------------------
# Post-Audit Hardening Regressions (V-01 through V-14)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("backend_kind", ["cli_pool", "acp_daemon"])
async def test_v01_eviction_and_turn2_overwrite_block_zombie_launch(
    tmp_path: Path, backend_kind: str
) -> None:
    """V-01: Eviction (`stop_and_close_chat`) or Turn-2 overwrite after cancel never launches zombie Turn 1."""
    cfg = HubConfig(
        config_dir=tmp_path,
        runtime_dir=tmp_path,
        agent_backend="acp" if backend_kind == "acp_daemon" else "cli",
    )
    state = HubState(cfg)
    try:
        if backend_kind == "cli_pool":
            r1 = await state.runner_pool.acquire_for_turn(
                "chat_v01", new_conversation=True, turn_id="turn_1", client_send_id="cs_1"
            )
            assert state.runner_pool.has_live_reservation("chat_v01", "turn_1", runner=r1) is True
            # Evict chat (simulating delete_chat/clear_chat mid-reservation)
            await state.runners.stop_and_close_chat("chat_v01")
            assert state.runner_pool.is_reservation_canceled("chat_v01", "turn_1") is True
            assert state.runner_pool.has_live_reservation("chat_v01", "turn_1", runner=r1) is False

            # Overwrite with Turn 2 on same chat_id
            r2 = await state.runner_pool.acquire_for_turn(
                "chat_v01", new_conversation=True, turn_id="turn_2", client_send_id="cs_2"
            )
            assert state.runner_pool.has_live_reservation("chat_v01", "turn_1", runner=r1) is False
            assert state.runner_pool.is_reservation_canceled("chat_v01", "turn_1") is True
            assert state.runner_pool.has_live_reservation("chat_v01", "turn_2", runner=r2) is True
            state.runner_pool.clear_reservation("chat_v01", "turn_2")
        else:
            acp = state.runners.active_backend()
            assert isinstance(acp, AgyAcpDaemon)
            acp.reserve_turn("chat_v01", turn_id="turn_1", client_send_id="cs_1")
            assert acp.has_live_reservation("chat_v01", "turn_1") is True
            await state.runners.stop_and_close_chat("chat_v01")
            assert acp.is_reservation_canceled("chat_v01", "turn_1") is True
            assert acp.has_live_reservation("chat_v01", "turn_1") is False

            acp.reserve_turn("chat_v01", turn_id="turn_2", client_send_id="cs_2")
            assert acp.has_live_reservation("chat_v01", "turn_1") is False
            assert acp.is_reservation_canceled("chat_v01", "turn_1") is True
            assert acp.has_live_reservation("chat_v01", "turn_2") is True
            acp.clear_reservation("chat_v01", "turn_2")
    finally:
        await state.shutdown()


@pytest.mark.asyncio
async def test_v02_primary_runner_and_readonly_introspection_safe_during_drain(tmp_path: Path) -> None:
    """V-02: Reading `state.agent_runner` or read-only status mid-drain never corrupts draining token mapping."""
    cfg = HubConfig(config_dir=tmp_path, runtime_dir=tmp_path, agent_backend="cli")
    state = HubState(cfg)
    state.runner_pool._primary_runner_ref.environment_check = lambda: {"ok": True}
    try:
        runner = await state.runner_pool.acquire_for_turn("chat_drain", new_conversation=True, turn_id="t_d")
        state.runner_pool.clear_reservation("chat_drain", "t_d")
        token = state.runner_pool.client_session_for_chat("chat_drain")
        assert token == state.sidepanel_client_session
        expected_scope = sidepanel_chat_source_key("chat_drain")

        stop_entered = asyncio.Event()
        release_stop = asyncio.Event()

        async def slow_stop() -> None:
            stop_entered.set()
            await release_stop.wait()

        runner.stop = slow_stop  # type: ignore[method-assign]
        evict_task = asyncio.create_task(state.runner_pool.evict_chat("chat_drain"))
        await asyncio.wait_for(stop_entered.wait(), timeout=2.0)

        # Mid-drain: `_slots` is empty while `token` is draining!
        assert not state.runner_pool._slots
        _ = state.agent_runner
        _ = state.runners.environment_snapshot()
        _ = state.runners.active_primary_turn_id()
        _ = await state.agent_environment_status()

        # Token mapping MUST still belong strictly to chat_drain (NEVER overwritten to 'sidepanel')
        assert state.runner_pool.session_to_source_key.get(token) == expected_scope
        assert state.runner_pool.FRESH_SLOT not in state.runner_pool._slots

        # Next new chat MUST allocate a distinct token while `token` is still draining
        await state.runner_pool.acquire_for_turn("chat_other", new_conversation=True)
        other_token = state.runner_pool.client_session_for_chat("chat_other")
        assert other_token is not None and other_token != token
        assert state.runner_pool.session_to_source_key.get(token) == expected_scope

        release_stop.set()
        await evict_task
        assert token not in state.runner_pool.session_to_source_key
    finally:
        await state.shutdown()


@pytest.mark.asyncio
async def test_v03_pre_reservation_cancel_and_delete_block_launch(tmp_path: Path) -> None:
    """V-03: Back-to-back chat_send + chat_cancel(client_send_id) / delete_chat cancels cleanly pre-reservation."""
    cfg = HubConfig(config_dir=tmp_path, runtime_dir=tmp_path, agent_backend="cli")
    state = HubState(cfg)
    events: list[dict[str, Any]] = []
    launched = False
    broadcast_entered = asyncio.Event()
    release_broadcast = asyncio.Event()

    async def slow_broadcast(payload: dict[str, Any]) -> None:
        events.append(payload)
        if payload.get("type") == "history_updated" and not broadcast_entered.is_set():
            broadcast_entered.set()
            await release_broadcast.wait()

    state.broadcast_to_ui = slow_broadcast  # type: ignore[assignment]
    orig_acquire = state.runner_pool.acquire_for_turn

    async def spy_acquire(*args: Any, **kwargs: Any) -> Any:
        nonlocal launched
        launched = True
        return await orig_acquire(*args, **kwargs)

    state.runner_pool.acquire_for_turn = spy_acquire  # type: ignore[method-assign]

    class _DummyWs:
        async def send_json(self, _p: dict[str, Any]) -> None:
            return None

    try:
        # 1. Cancel arriving while safe_send_chat is awaiting broadcast_to_ui (pre-reservation!)
        await handle_chat_send(
            state,
            _DummyWs(),  # type: ignore[arg-type]
            {"type": "chat_send", "prompt": "Cancel in admission", "new_conversation": True, "client_send_id": "cs_adm_1"},
        )
        await asyncio.wait_for(broadcast_entered.wait(), timeout=2.0)
        canceled = await state.cancel_active_turn(client_send_id="cs_adm_1")
        assert canceled is True, "V-03: pre-reservation cancel by client_send_id must return True"
        release_broadcast.set()
        await _wait_for(
            lambda: any(e.get("type") == "chat_canceled" and e.get("client_send_id") == "cs_adm_1" for e in events),
            desc="pre-reservation chat_canceled",
        )
        assert launched is False, "V-03: pre-reservation cancel must prevent backend acquire/launch"
        assert not any(e.get("type") == "chat_cancel_ignored" for e in events)

        # 2. Immediate synchronous cancel BEFORE background task even begins executing
        events.clear()
        broadcast_entered.set()  # don't block next broadcast
        await handle_chat_send(
            state,
            _DummyWs(),  # type: ignore[arg-type]
            {"type": "chat_send", "prompt": "Instant cancel", "new_conversation": True, "client_send_id": "cs_inst_2"},
        )
        # Cancel synchronously before yielding!
        assert await state.cancel_active_turn(client_send_id="cs_inst_2") is True
        await _wait_for(
            lambda: any(e.get("type") == "chat_canceled" and e.get("client_send_id") == "cs_inst_2" for e in events),
            desc="instant pre-start chat_canceled",
        )
        assert launched is False
    finally:
        await state.shutdown()


@pytest.mark.asyncio
async def test_v05_concurrent_acp_fallback_and_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """V-05: 3 concurrent auto-mode sends falling back to CLI (max_concurrent=2) admit 2, reject 1 cleanly with rollback."""
    monkeypatch.setenv("HOME", str(tmp_path))
    # Name the fake CLI binary "agy" so auto mode initially selects ACP, fails ACP startup,
    # and falls back to the real CLI runner pool without any runner monkeypatch override.
    raw_cli = _make_fake_cli_binary(tmp_path)
    fake_agy = tmp_path / "agy"
    raw_cli.rename(fake_agy)
    cfg = HubConfig(
        config_dir=tmp_path,
        runtime_dir=tmp_path,
        agy_binary=str(fake_agy),
        agent_backend="auto",
        agy_app_data_dir="antigravity-chrome-m6-test",
    )
    state = HubState(cfg)
    state.mcp_http_live = True
    state.runner_pool.max_concurrent = 2
    state.runner_pool.max_warm = 2
    state.runner_pool._primary_runner_ref.environment_check = lambda: {}
    events: list[dict[str, Any]] = []

    async def capture_ui(payload: dict[str, Any]) -> None:
        events.append(payload)

    state.broadcast_to_ui = capture_ui  # type: ignore[assignment]
    try:
        acp = state.runners.active_backend()
        assert isinstance(acp, AgyAcpDaemon)
        start_gate = asyncio.Event()
        waiters = 0

        async def fail_all_three() -> None:
            nonlocal waiters
            waiters += 1
            if waiters >= 3:
                start_gate.set()
            await start_gate.wait()
            raise RuntimeError("acp unavailable")

        acp.ensure_started = fail_all_three  # type: ignore[method-assign]

        tasks = [
            asyncio.create_task(
                safe_send_chat(
                    state,
                    ChatSendMsg(prompt=f"HOLD_FOREVER Msg {i}", new_conversation=True, client_send_id=f"cs_fb_{i}"),
                )
            )
            for i in range(3)
        ]
        busy_ev = await _wait_for(
            lambda: next((e for e in events if e.get("type") == "chat_error" and e.get("rejected_busy")), None),
            desc="1 of 3 fallback busy rejection",
        )
        await _wait_for(
            lambda: len([e for e in events if e.get("type") == "chat_started"]) == 2,
            desc="2 of 3 fallback CLI launches",
        )
        started_csids = [e.get("client_send_id") for e in events if e.get("type") == "chat_started"]
        assert len(started_csids) == 2, f"Expected 2 admitted on CLI fallback, got {started_csids}"
        rejected_cid = str(busy_ev.get("rejected_chat_id") or "")
        assert rejected_cid
        assert busy_ev.get("client_send_id") not in started_csids
        assert state.chat_store.is_chat_streaming(rejected_cid) is False
        assert state.chat_store.get_chat(rejected_cid) is None, "V-05: orphaned empty fallback chat must be rolled back"

        await state.runners.cancel_all()
        await asyncio.gather(*tasks)
    finally:
        await state.shutdown()


@pytest.mark.asyncio
async def test_v06_acp_crash_during_set_model_fallback_emits_chat_error(tmp_path: Path) -> None:
    """V-06: ACP daemon crash during `_set_session_model` `-32601` fallback propagates error and emits `chat_error`."""
    script = f"""#!{sys.executable}
import json, sys

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\\n")
    sys.stdout.flush()

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    method = msg.get("method")
    req_id = msg.get("id")
    if method == "initialize":
        send({{"jsonrpc": "2.0", "id": req_id, "result": {{"protocolVersion": 1, "agentCapabilities": {{}}, "agentInfo": {{"name": "crash-model-acp"}}}}}})
    elif method == "session/new":
        send({{"jsonrpc": "2.0", "id": req_id, "result": {{"sessionId": "sid_crash_1", "models": {{"availableModels": [{{"modelId": "gemini-4-neon-high", "name": "High"}}], "currentModelId": "gemini-4-neon-low"}}}}}})
    elif method == "session/set_model":
        send({{"jsonrpc": "2.0", "id": req_id, "error": {{"code": -32601, "message": "Method not found"}}}})
    elif method == "session/set_config_option":
        sys.exit(1)
"""
    crash_bin = _write_executable(tmp_path / "fake_crash_model_acp.py", script)
    cfg = HubConfig(
        config_dir=tmp_path,
        runtime_dir=tmp_path,
        agy_binary=str(crash_bin),
        agent_backend="acp",
    )
    state = HubState(cfg)
    events: list[dict[str, Any]] = []

    async def capture_ui(payload: dict[str, Any]) -> None:
        events.append(payload)

    state.broadcast_to_ui = capture_ui  # type: ignore[assignment]
    try:
        daemon = state.runners.active_backend()
        assert isinstance(daemon, AgyAcpDaemon)
        daemon.environment_check = lambda: {}
        await safe_send_chat(
            state,
            ChatSendMsg(
                prompt="Switch model and crash",
                model="gemini-4-neon-high",
                new_conversation=True,
                client_send_id="cs_v06",
            ),
        )
        err_ev = next((e for e in events if e.get("type") == "chat_error"), None)
        assert err_ev is not None, f"V-06: expected chat_error on crash during set_config_option, got {events}"
        assert err_ev.get("client_send_id") == "cs_v06"
        cid = str(err_ev.get("chat_id") or "")
        assert state.chat_store.is_chat_streaming(cid) is False
    finally:
        await state.shutdown()


@pytest.mark.asyncio
async def test_v07_pool_prewarm_vs_evict_and_shutdown_no_orphan_spawn(tmp_path: Path) -> None:
    """V-07: Detaching or shutting down a prewarming slot while draining victims never spawns an orphan."""
    cli_bin = _make_fake_cli_binary(tmp_path)
    cfg = HubConfig(config_dir=tmp_path, runtime_dir=tmp_path, agy_binary=str(cli_bin), agent_backend="cli")
    state = HubState(cfg)
    state.runner_pool.max_warm = 1
    try:
        # Fill warm capacity=1 with an idle slot whose stop() pauses so prewarm yields
        victim = await state.runner_pool.acquire_for_turn("chat_victim", new_conversation=True)
        stop_entered = asyncio.Event()
        release_stop = asyncio.Event()

        async def slow_stop() -> None:
            stop_entered.set()
            await release_stop.wait()

        victim.stop = slow_stop  # type: ignore[method-assign]
        prewarm_called = False

        orig_create = state.runner_pool._create_slot

        def spy_create(slot_key: str, **kw: Any) -> Any:
            slot = orig_create(slot_key, **kw)
            if slot_key == "chat_pre":
                async def _forbid_prewarm(**_pkw: Any) -> None:
                    nonlocal prewarm_called
                    prewarm_called = True

                slot.runner.prewarm = _forbid_prewarm  # type: ignore[method-assign]
            return slot

        state.runner_pool._create_slot = spy_create  # type: ignore[method-assign]
        pre_task = asyncio.create_task(state.runner_pool.prewarm(chat_id="chat_pre"))
        await asyncio.wait_for(stop_entered.wait(), timeout=2.0)

        # Evict chat_pre BEFORE victim finishes stopping!
        await state.runner_pool.evict_chat("chat_pre")
        release_stop.set()
        await pre_task
        assert prewarm_called is False, "V-07: detached prewarm slot spawned orphaned subprocess!"
    finally:
        await state.shutdown()


@pytest.mark.asyncio
async def test_v08_v09_acp_reap_idle_and_cancel_races(tmp_path: Path) -> None:
    """V-08 & V-09: `reap_idle` re-checks liveness across awaits; post-event cancel skips `session/prompt`; timeout bumps gen."""
    acp_bin = _make_fake_acp_binary(tmp_path)
    cfg = HubConfig(config_dir=tmp_path, runtime_dir=tmp_path, agy_binary=str(acp_bin), agent_backend="acp")
    revoked: list[str] = []
    events: list[dict[str, Any]] = []

    async def on_ev(p: dict[str, Any]) -> None:
        events.append(p)

    daemon = AgyAcpDaemon(
        config=cfg,
        on_event=on_ev,
        revoke_mcp_bearer=lambda tok: revoked.append(tok),
    )
    daemon.environment_check = lambda: {}
    try:
        # 1. V-08: reap_idle with 2 expired sessions; session 2 becomes active during session 1's close await
        s1 = _AcpChatSession(
            chat_id="c_idle_1", session_id="sid_1", source_key="sidepanel:c_idle_1",
            mcp_bearer_token="tok_1", last_used=10.0,
        )
        s2 = _AcpChatSession(
            chat_id="c_idle_2", session_id="sid_2", source_key="sidepanel:c_idle_2",
            mcp_bearer_token="tok_2", last_used=10.0,
        )
        daemon._sessions["c_idle_1"] = s1
        daemon._sessions["c_idle_2"] = s2
        orig_close = daemon._close_session_record

        async def activate_s2_during_s1_close(sess: _AcpChatSession, *, send_rpc: bool) -> None:
            if sess.chat_id == "c_idle_1":
                daemon.reserve_turn("c_idle_2", turn_id="t_live_2")
            await orig_close(sess, send_rpc=send_rpc)

        daemon._close_session_record = activate_s2_during_s1_close  # type: ignore[method-assign]
        reaped = await daemon.reap_idle(idle_seconds=60.0, now=1000.0)
        assert reaped == 1
        assert "c_idle_1" not in daemon._sessions and "tok_1" in revoked
        assert "c_idle_2" in daemon._sessions and "tok_2" not in revoked
        daemon.clear_reservation("c_idle_2", "t_live_2")
        daemon._close_session_record = orig_close  # type: ignore[method-assign]

        # 2. V-09(A): Cancel arriving inside `on_event(chat_started)` prevents writing `session/prompt`
        prompt_written = False
        orig_send_json = daemon._send_json_line

        async def spy_send_json(proc: Any, obj: dict[str, Any]) -> None:
            nonlocal prompt_written
            if obj.get("method") == "session/prompt":
                prompt_written = True
            await orig_send_json(proc, obj)

        async def cancel_on_started(ev: dict[str, Any]) -> None:
            events.append(ev)
            if ev.get("type") == "chat_started" and ev.get("turn_id") == "t_post_ev":
                # Mark canceled right during on_event(chat_started)
                turn = daemon._turn_by_id.get("t_post_ev")
                if turn is not None:
                    turn.canceled = True

        daemon._send_json_line = spy_send_json  # type: ignore[method-assign]
        daemon.on_event = cancel_on_started
        await daemon.send_prompt(prompt="Never send me", chat_id="c_v09a", turn_id="t_post_ev")
        assert prompt_written is False, "V-09(A): canceled turn wrote session/prompt after chat_started!"
        assert any(e.get("type") == "chat_canceled" and e.get("turn_id") == "t_post_ev" for e in events)
        daemon._send_json_line = orig_send_json  # type: ignore[method-assign]
        daemon.on_event = on_ev

        # 3. V-09(B): cancel_turn timeout bumps `_chat_generations[chat_id]`
        daemon.cancel_grace_seconds = 0.05
        daemon.reserve_turn("c_v09b", turn_id="t_slow_new")
        gen_before = daemon._chat_generations.get("c_v09b", 0)
        new_started = asyncio.Event()
        release_new = asyncio.Event()
        orig_rpc = daemon._send_rpc

        async def slow_session_new(method: str, params: dict[str, Any], **kw: Any) -> dict[str, Any]:
            if method == "session/new":
                new_started.set()
                await release_new.wait()
            return await orig_rpc(method, params, **kw)

        daemon._send_rpc = slow_session_new  # type: ignore[method-assign]
        t1 = asyncio.create_task(
            daemon.send_prompt(prompt="Slow new", chat_id="c_v09b", turn_id="t_slow_new", new_conversation=True)
        )
        await asyncio.wait_for(new_started.wait(), timeout=2.0)
        assert await daemon.cancel_turn(turn_id="t_slow_new") is True
        assert daemon._chat_generations.get("c_v09b", 0) > gen_before
        # Simulate Turn 2 installing its own session before Turn 1's slow session/new returns
        turn2_sess = _AcpChatSession(
            chat_id="c_v09b", session_id="sid_turn2_keep", source_key="sidepanel:c_v09b",
            mcp_bearer_token="tok_t2",
        )
        daemon._sessions["c_v09b"] = turn2_sess
        release_new.set()
        await t1
        assert daemon._sessions.get("c_v09b") is turn2_sess, "V-09(B): stale Turn 1 clobbered Turn 2's session!"
        assert "tok_t2" not in revoked
    finally:
        await daemon.shutdown()


@pytest.mark.asyncio
async def test_v10_cli_runner_atomic_cold_start_cancel(tmp_path: Path) -> None:
    """V-10: Concurrent cold-start cancels emit `chat_canceled` once with scheduled meta & never kill Turn 2."""
    cfg = HubConfig(config_dir=tmp_path, runtime_dir=tmp_path)
    events: list[dict[str, Any]] = []

    async def on_ev(p: dict[str, Any]) -> None:
        events.append(p)

    runner = AgyStreamRunner(config=cfg, on_event=on_ev)
    ensure_entered = asyncio.Event()
    release_ensure = asyncio.Event()

    async def blocking_ensure(**_kw: Any) -> None:
        ensure_entered.set()
        await release_ensure.wait()

    runner._ensure_process = blocking_ensure  # type: ignore[method-assign]
    t1 = asyncio.create_task(
        runner.send_prompt(
            prompt="Cold start",
            turn_id="t_cold_1",
            chat_id="c_cold_1",
            scheduled_task="nightly",
            scheduled_run_id="srun_42",
            client_send_id="cs_cold_1",
        )
    )
    await asyncio.wait_for(ensure_entered.wait(), timeout=2.0)

    # Fire TWO concurrent cold-start cancels!
    c1 = asyncio.create_task(runner.cancel_turn("t_cold_1", only_if_running=True))
    c2 = asyncio.create_task(runner.cancel_turn("t_cold_1", only_if_running=True))
    await asyncio.sleep(0.02)
    release_ensure.set()
    r1, r2 = await asyncio.gather(c1, c2)
    await t1
    assert sorted([r1, r2]) == [False, True], f"V-10: expected exactly 1 cancel claim, got {(r1, r2)}"
    canceled_evs = [e for e in events if e.get("type") == "chat_canceled"]
    assert len(canceled_evs) == 1, f"V-10: expected 1 chat_canceled, got {canceled_evs}"
    assert canceled_evs[0].get("scheduled_task") == "nightly"
    assert canceled_evs[0].get("scheduled_run_id") == "srun_42"
    assert canceled_evs[0].get("client_send_id") == "cs_cold_1"

    # Also verify _ensure_process() exception does NOT cause cancel_turn to emit spurious chat_canceled
    events.clear()
    ensure_entered.clear()
    release_ensure.clear()

    async def failing_ensure(**_kw: Any) -> None:
        ensure_entered.set()
        await release_ensure.wait()
        raise RuntimeError("binary crash")

    runner._ensure_process = failing_ensure  # type: ignore[method-assign]
    t_fail = asyncio.create_task(runner.send_prompt(prompt="Crash", turn_id="t_crash_1", chat_id="c_cold_1"))
    await asyncio.wait_for(ensure_entered.wait(), timeout=2.0)
    c_fail = asyncio.create_task(runner.cancel_turn("t_crash_1", only_if_running=True))
    await asyncio.sleep(0.02)
    release_ensure.set()
    with pytest.raises(RuntimeError, match="binary crash"):
        await t_fail
    assert await c_fail is False
    assert not any(e.get("type") == "chat_canceled" for e in events)


@pytest.mark.asyncio
async def test_v11_clear_chat_nonblocking_idle_teardown_and_closing_barrier(tmp_path: Path) -> None:
    """V-11: `handle_clear_chat` does not block WS loop on warm idle worker & barrier serializes Turn 2."""
    cfg = HubConfig(config_dir=tmp_path, runtime_dir=tmp_path, agent_backend="cli")
    state = HubState(cfg)
    try:
        rec = state.chat_store.record_user_message(prompt="Old turn", new_conversation=True)
        cid = rec["id"]
        state.chat_store.clear_in_flight(chat_id=cid)
        warm_runner = await state.runner_pool.acquire_for_turn(cid, new_conversation=True)
        stop_entered = asyncio.Event()
        release_stop = asyncio.Event()

        async def slow_stop() -> None:
            stop_entered.set()
            await release_stop.wait()

        warm_runner.stop = slow_stop  # type: ignore[method-assign]

        class _DummyWs:
            async def send_json(self, _p: dict[str, Any]) -> None:
                return None

        t0 = time.monotonic()
        await handle_clear_chat(state, _DummyWs(), {"type": "clear_chat", "chatId": cid})  # type: ignore[arg-type]
        elapsed = time.monotonic() - t0
        assert elapsed < 0.3, f"V-11: handle_clear_chat blocked WS loop for {elapsed:.2f}s!"
        await asyncio.wait_for(stop_entered.wait(), timeout=2.0)

        # Follow-up send on same chat_id MUST wait for the closing barrier before acquiring Turn 2!
        turn2_acquired = False
        orig_acquire = state.runner_pool.acquire_for_turn

        async def spy_acquire2(*args: Any, **kwargs: Any) -> Any:
            nonlocal turn2_acquired
            turn2_acquired = True
            r = await orig_acquire(*args, **kwargs)
            async def _noop_send(**_kw: Any) -> None:
                return None
            r.send_prompt = _noop_send  # type: ignore[method-assign]
            return r

        state.runner_pool.acquire_for_turn = spy_acquire2  # type: ignore[method-assign]
        t2 = asyncio.create_task(safe_send_chat(state, ChatSendMsg(prompt="Turn 2", chat_id=cid)))
        await asyncio.sleep(0.05)
        assert turn2_acquired is False, "V-11: Turn 2 bypassed closing barrier while clear_chat was tearing down!"
        release_stop.set()
        await asyncio.wait_for(t2, timeout=2.0)
        assert turn2_acquired is True
    finally:
        await state.shutdown()


@pytest.mark.asyncio
async def test_v13_v14_override_strict_client_send_id_stopping_wait_prewarm_and_validation(
    tmp_path: Path,
) -> None:
    """V-13 & V-14: strict override client_send_id, ACP stopping wait, monkeypatched prewarm, validation sched meta."""
    cfg = HubConfig(config_dir=tmp_path, runtime_dir=tmp_path, agent_backend="acp")
    state = HubState(cfg)
    try:
        # 1. V-13: OverrideRunnerAdapter.is_cancel_target(client_send_id=...) must NOT fall through when unset
        class _MinimalRunner:
            is_running_turn = True
            active_turn_id = "t_ov_1"
            active_chat_id = "c_ov_1"

        adapter = OverrideRunnerAdapter(_MinimalRunner())
        assert adapter.is_cancel_target(client_send_id="cs_wrong") is False
        assert adapter.is_cancel_target(chat_id="c_ov_1") is True

        # 2. V-14: wait_for_stopping_workers awaits a canceling ACP turn
        acp = state.runners.active_backend()
        assert isinstance(acp, AgyAcpDaemon)
        from hub.acp_runner import _AcpActiveTurn

        t_stopping = _AcpActiveTurn(
            turn_id="t_acp_stop", chat_id="c_acp_stop", model="auto", source_key="sidepanel:c_acp_stop"
        )
        t_stopping.canceled = True
        acp._active_turns["c_acp_stop"] = t_stopping
        done_flag = False

        async def _release_soon() -> None:
            nonlocal done_flag
            await asyncio.sleep(0.05)
            done_flag = True
            t_stopping.done_event.set()

        rel_task = asyncio.create_task(_release_soon())
        await state.runners.wait_for_stopping_workers(timeout=1.0)
        assert done_flag is True, "V-14: wait_for_stopping_workers did not await canceling ACP turn!"
        await rel_task
        acp._active_turns.pop("c_acp_stop", None)

        # 3. V-14: schedule_prewarm respects monkeypatched primary `prewarm`
        prewarm_hits: list[str | None] = []

        async def _patched_prewarm(model: str | None = None, resume_conversation_id: str | None = None) -> None:
            del resume_conversation_id
            prewarm_hits.append(model)

        state.runner_pool._primary_runner_ref.prewarm = _patched_prewarm  # type: ignore[method-assign]
        state.runners.schedule_prewarm(model="patched-model")
        await _wait_for(lambda: prewarm_hits == ["patched-model"], desc="monkeypatched prewarm called")

        # 4. V-14: handle_chat_send validation error preserves scheduled_task & scheduled_run_id
        sent_ws: list[dict[str, Any]] = []

        class _CaptureWs:
            async def send_json(self, payload: dict[str, Any]) -> None:
                sent_ws.append(payload)

        await handle_chat_send(
            state,
            _CaptureWs(),  # type: ignore[arg-type]
            {
                "type": "chat_send",
                "prompt": 123,  # invalid non-string prompt triggers ValidationError
                "chat_id": "c_val_sched",
                "client_send_id": "cs_val_sched",
                "scheduled_task": "daily_check",
                "scheduled_run_id": "srun_val_9",
            },
        )
        assert len(sent_ws) == 1
        assert sent_ws[0]["type"] == "chat_error"
        assert sent_ws[0].get("rejected") == "validation_error"
        assert sent_ws[0].get("client_send_id") == "cs_val_sched"
        assert sent_ws[0].get("scheduled_task") == "daily_check"
        assert sent_ws[0].get("scheduled_run_id") == "srun_val_9"
    finally:
        await state.shutdown()


# ---------------------------------------------------------------------------
# Fable 5.2 xhigh Behavioral Regression Tests (F-1, F-2, F-3, F-4)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_f1_prestart_idless_cancel_and_error_never_mutate_sibling_streaming_chat(
    tmp_path: Path,
) -> None:
    """F-1 / HUB-P1-2: Pre-lock id-less chat_canceled/chat_error must leave sibling streaming chat A untouched."""
    cfg = HubConfig(config_dir=tmp_path, runtime_dir=tmp_path, agent_backend="cli")
    state = HubState(cfg)
    broadcasts: list[dict[str, Any]] = []

    async def _cap_broadcast(payload: dict[str, Any]) -> None:
        broadcasts.append(payload)

    state.broadcast_to_ui = _cap_broadcast  # type: ignore[method-assign]
    try:
        # Chat A is actively streaming with telemetry, in-flight deltas, and turn context
        rec_a = state.chat_store.record_user_message(prompt="Analyze page A", new_conversation=True)
        cid_a = rec_a["id"]
        tid_a = state.telemetry.start_turn(
            prompt="Analyze page A",
            model="test-model",
            policy_mode="strict",
            turn_id="turn_f1_a",
        )
        state._last_turn_context[cid_a] = {
            "prompt": "Analyze page A",
            "host": "a.example",
            "url": "https://a.example/",
        }
        state.chat_store.record_delta("Streaming analysis for A...", chat_id=cid_a)

        # Send B is a new chat (chat_id=None) canceled pre-lock (turn_id=None)
        tok_b = state.runners.begin_admission(client_send_id="cs_f1_prelock", chat_id=None)
        tok_b.canceled = True
        await safe_send_chat(
            state,
            ChatSendMsg(prompt="New chat B", new_conversation=True, client_send_id="cs_f1_prelock"),
            admission_token=tok_b,
        )

        # Defense-in-depth: direct id-less chat_canceled and chat_error through _on_agent_event
        await state._on_agent_event(
            build_chat_canceled(
                conversation_id=None,
                meta=build_turn_meta(client_send_id="cs_f1_direct_cancel"),
            )
        )
        await state._on_agent_event(
            build_chat_error(
                error="Pre-start failure",
                meta=build_turn_meta(client_send_id="cs_f1_direct_error"),
            )
        )
        # Defense-in-depth: direct id-less telemetry calls must never pop Chat A's active turn
        state.telemetry.record_agent_event({"type": "chat_canceled"})
        state.telemetry.record_agent_event({"type": "chat_error", "error": "idless"})

        # Chat A's transcript, in-flight deltas, telemetry, and turn context MUST be 100% intact
        assert tid_a in state.telemetry._active_turns
        assert cid_a in state.chat_store._in_flight_by_chat
        assert state.chat_store._in_flight_by_chat[cid_a]["deltas"] == ["Streaming analysis for A..."]
        chat_a = state.chat_store.get_chat(cid_a)
        assert chat_a is not None
        assert len(chat_a["messages"]) == 1 and chat_a["messages"][0]["role"] == "user"
        assert state._last_turn_context[cid_a]["host"] == "a.example"
        assert any(
            b.get("type") == "chat_canceled" and b.get("client_send_id") == "cs_f1_prelock"
            for b in broadcasts
        )

        # Defense-in-depth on ChatStore with >=2 concurrent streaming chats
        rec_c = state.chat_store.record_user_message(prompt="Analyze page C", new_conversation=True)
        cid_c = rec_c["id"]
        state.chat_store.record_delta("Streaming C...", chat_id=cid_c)
        assert state.chat_store.record_canceled_partial(chat_id=None) is False
        state.chat_store.clear_in_flight(chat_id=None)
        assert cid_a in state.chat_store._in_flight_by_chat
        assert cid_c in state.chat_store._in_flight_by_chat
    finally:
        await state.shutdown()


@pytest.mark.asyncio
async def test_f2_cancel_during_prewarm_turn_lock_wait_prevents_zombie_turn(
    tmp_path: Path,
) -> None:
    """F-2: Stop acknowledged while send_prompt waits on _turn_lock held by prewarm must NOT start a zombie turn."""
    cfg = HubConfig(
        config_dir=tmp_path,
        runtime_dir=tmp_path,
        agent_backend="cli",
        agy_binary=sys.executable,
    )
    state = HubState(cfg)
    events: list[dict[str, Any]] = []

    orig_on_event = state._on_agent_event

    async def _cap_event(payload: dict[str, Any]) -> None:
        events.append(payload)
        await orig_on_event(payload)

    state._on_agent_event = _cap_event  # type: ignore[method-assign]
    state.runner_pool.on_event = _cap_event
    try:
        rec = state.chat_store.record_user_message(prompt="Seed", new_conversation=True)
        cid = rec["id"]
        # Allocate the chat's slot via runner_pool and simulate prewarm holding runner._turn_lock
        slot = state.runner_pool._slots.get(cid)
        if slot is None:
            r = await state.runner_pool.acquire_for_turn(cid, turn_id="t_seed_alloc")
            state.runner_pool.clear_reservation(cid, "t_seed_alloc")
            runner = r
        else:
            runner = slot.runner
        runner.on_event = _cap_event

        prewarm_entered = asyncio.Event()
        release_prewarm = asyncio.Event()
        ensure_calls = 0

        async def _blocking_ensure_process(**_kw: Any) -> Any:
            nonlocal ensure_calls
            ensure_calls += 1
            prewarm_entered.set()
            await release_prewarm.wait()
            return SimpleNamespace(returncode=None, stdin=None)

        runner._ensure_process = _blocking_ensure_process  # type: ignore[method-assign]

        prewarm_task = asyncio.create_task(runner.prewarm(model="test-model"))
        await asyncio.wait_for(prewarm_entered.wait(), timeout=2.0)
        assert runner._turn_lock.locked()

        # Dispatch a turn on cid: reserves slot, then blocks in runner.send_prompt waiting on _turn_lock
        send_task = asyncio.create_task(
            safe_send_chat(
                state,
                ChatSendMsg(prompt="Cancel me during prewarm", chat_id=cid, client_send_id="cs_f2"),
            )
        )
        await _wait_for(
            lambda: state.runner_pool.is_chat_running(cid),
            desc="slot reserved while send_prompt waits on _turn_lock",
        )
        # Allow send_prompt coroutine to reach `async with self._turn_lock`
        await asyncio.sleep(0.03)

        # User clicks Stop -> acknowledged immediately against the live reservation
        canceled = await state.cancel_active_turn(chat_id=cid)
        assert canceled is True
        assert any(
            e.get("type") == "chat_canceled" and e.get("client_send_id") == "cs_f2"
            for e in events
        )

        # Release prewarm -> send_prompt wakes up, evaluates abort_if(), and exits WITHOUT launching!
        release_prewarm.set()
        await asyncio.wait_for(asyncio.gather(prewarm_task, send_task), timeout=3.0)

        assert ensure_calls == 1, "F-2: send_prompt launched a zombie process after Stop!"
        assert not any(e.get("type") == "chat_started" for e in events), events
        assert runner.is_running_turn is False
        assert runner.active_turn_id is None
        assert state.runner_pool.running_turns() == []
    finally:
        await state.shutdown()


@pytest.mark.asyncio
async def test_f3_edit_rewind_restores_tail_messages_and_conversation_id_on_prestart_rollback(
    tmp_path: Path,
) -> None:
    """F-3: Pre-start rollback after edit-rewind restores original tail messages, title, and conversationId."""
    cfg = HubConfig(
        config_dir=tmp_path,
        runtime_dir=tmp_path,
        agent_backend="auto",
        agy_binary="agy",
    )
    state = HubState(cfg)
    state.mcp_http_live = True  # type: ignore[attr-defined]
    broadcasts: list[dict[str, Any]] = []

    async def _cap_broadcast(payload: dict[str, Any]) -> None:
        broadcasts.append(payload)

    state.broadcast_to_ui = _cap_broadcast  # type: ignore[method-assign]
    try:
        # Build a 2-turn chat with a bound conversationId
        rec = state.chat_store.record_user_message(prompt="First question", new_conversation=True)
        cid = rec["id"]
        state.chat_store.record_assistant_result("First answer", conversation_id="conv_orig_f3", chat_id=cid)
        state.chat_store.record_user_message(prompt="Second question", chat_id=cid)
        state.chat_store.record_assistant_result("Second answer", conversation_id="conv_orig_f3", chat_id=cid)
        state.chat_store.pop_changed_records()
        orig_chat = state.chat_store.get_chat(cid)
        assert orig_chat is not None
        orig_msgs = [(m["role"], m["text"]) for m in orig_chat["messages"]]
        assert orig_msgs == [
            ("user", "First question"),
            ("assistant", "First answer"),
            ("user", "Second question"),
            ("assistant", "Second answer"),
        ]
        assert orig_chat["conversationId"] == "conv_orig_f3"

        # Path 1: ACP startup fails -> CLI fallback at capacity -> _rollback_unstarted_turn
        state.runner_pool.max_concurrent = 1
        await state.runner_pool.acquire_for_turn("other_busy_chat", turn_id="t_busy_other")
        acp = state.runners.active_backend()
        assert isinstance(acp, AgyAcpDaemon)

        async def _fail_acp_start() -> None:
            raise RuntimeError("acp unavailable")

        acp.ensure_started = _fail_acp_start  # type: ignore[method-assign]
        await safe_send_chat(
            state,
            ChatSendMsg(
                prompt="Edited second question",
                chat_id=cid,
                edit_user_index=1,
                client_send_id="cs_f3_busy",
            ),
        )
        assert any(
            b.get("rejected_busy") is True and b.get("client_send_id") == "cs_f3_busy"
            for b in broadcasts
        )
        restored = state.chat_store.get_chat(cid)
        assert restored is not None
        assert [(m["role"], m["text"]) for m in restored["messages"]] == orig_msgs
        assert restored["conversationId"] == "conv_orig_f3"
        assert "conv_orig_f3" not in (restored.get("pastConversationIds") or [])
        assert any(
            b.get("type") == "chat_record"
            and b["chat"]["id"] == cid
            and len(b["chat"]["messages"]) == 4
            for b in broadcasts
        )
        state.runner_pool.clear_reservation("other_busy_chat", "t_busy_other")

        # Path 2: Unexpected pre-runner exception after edit_user_index=0 restores title & all 4 messages
        state._acp_fallback_to_cli = True
        orig_match = state.chat_store.match_site_instructions

        def _boom_match(_hosts: list[str]) -> list[dict[str, Any]]:
            raise RuntimeError("unexpected pre-runner error")

        state.chat_store.match_site_instructions = _boom_match  # type: ignore[method-assign]
        try:
            await safe_send_chat(
                state,
                ChatSendMsg(
                    prompt="Completely different title edit",
                    chat_id=cid,
                    edit_user_index=0,
                    client_send_id="cs_f3_exc",
                ),
            )
        finally:
            state.chat_store.match_site_instructions = orig_match  # type: ignore[method-assign]
        restored2 = state.chat_store.get_chat(cid)
        assert restored2 is not None
        assert [(m["role"], m["text"]) for m in restored2["messages"]] == orig_msgs
        assert restored2["conversationId"] == "conv_orig_f3"
        assert restored2["title"] == "First question"
    finally:
        await state.shutdown()


@pytest.mark.asyncio
async def test_f4_idless_cancel_during_active_admissions_reports_turn_running_true(
    tmp_path: Path,
) -> None:
    """F-4: Id-less cancel rejected while >=2 pre-reservation admissions are active reports turn_running=True."""
    cfg = HubConfig(config_dir=tmp_path, runtime_dir=tmp_path, agent_backend="cli")
    state = HubState(cfg)
    broadcasts: list[dict[str, Any]] = []

    async def _cap_broadcast(payload: dict[str, Any]) -> None:
        broadcasts.append(payload)

    state.broadcast_to_ui = _cap_broadcast  # type: ignore[method-assign]
    try:
        t1 = state.runners.begin_admission(client_send_id="cs_adm_1", chat_id="c_adm_1")
        t2 = state.runners.begin_admission(client_send_id="cs_adm_2", chat_id="c_adm_2")
        assert state.runners.running_turns() == []
        assert state.runners.has_active_admissions() is True
        assert state.runners.has_running_turns() is True

        await _cancel_turn_for_ui(state, None, chat_id=None, client_send_id=None)
        assert t1.canceled is False and t2.canceled is False
        ignored = [b for b in broadcasts if b.get("type") == "chat_cancel_ignored"]
        assert len(ignored) == 1
        assert ignored[0]["turn_running"] is True

        # After admissions finish, has_running_turns() returns False and cancel_ignored reports False
        state.runners.end_admission(t1)
        state.runners.end_admission(t2)
        assert state.runners.has_active_admissions() is False
        assert state.runners.has_running_turns() is False
        broadcasts.clear()
        await _cancel_turn_for_ui(state, None, chat_id=None, client_send_id=None)
        ignored2 = [b for b in broadcasts if b.get("type") == "chat_cancel_ignored"]
        assert len(ignored2) == 1
        assert ignored2[0]["turn_running"] is False
    finally:
        await state.shutdown()
