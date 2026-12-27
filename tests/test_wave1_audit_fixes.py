"""Regression tests for Wave 1 Hub, MCP, IPC, Prewarm, and Policy audit fixes."""

from __future__ import annotations

import asyncio
import base64
import io
import json
import os
from pathlib import Path
from typing import Any

import pytest

import hub.mcp_server as mcp_mod
from hub.agent_runner import AgyStreamRunner, discover_agy_models
from hub.config import HubConfig
from hub.policy import (
    BrowserPolicy,
    PermissionMode,
    PolicyDecision,
    validate_upload_paths,
)
from hub.protocol import PolicyUpdateMsg, ToolInvokeResult
from hub.sanitizer import (
    approval_preview_args,
    normalize_mcp_tool_name,
    redact_event_payload,
    redact_tool_args,
)
from hub.server import HubState
from hub.telemetry import SessionTelemetryLogger, classify_issue
from hub.tool_dispatcher import capture_annotated_action_frame, request_user_approval
from hub.tool_registry import TOOL_REGISTRY
from tests._helpers import wait_until
from tests.test_control_auth import _extension, _hub as _control_hub, _new_key, _open, _recv_until
from tests.test_ipc_stop_reply import STOP_ERROR, _connect_extension, _RawIpc, _running_hub as _ipc_hub
from tests.test_policy_scope_and_local_network import attach_extension, make_state
from tests.test_turn_lifecycle import FAKE_AGY, PAST_CHAT


# ---------------------------------------------------------------------------------------------
# 1. Eager alwaysLoad metadata, ToolAnnotations, screenshot defaults, MCP prefix unwrapping
# ---------------------------------------------------------------------------------------------


@pytest.mark.unit
async def test_mcp_eager_always_load_and_tool_annotations() -> None:
    tools = await mcp_mod.mcp.list_tools()
    by_name = {t.name: t for t in tools}
    assert len(by_name) == 44
    assert set(by_name) == set(TOOL_REGISTRY)

    expected_eager = {
        "browser_read_page",
        "browser_get_page_text",
        "browser_take_screenshot",
        "browser_click_ref",
        "browser_type_text",
        "browser_scroll",
        "browser_navigate",
        "browser_batch",
    }
    actual_eager = {
        name
        for name, tool in by_name.items()
        if isinstance(tool.meta, dict) and tool.meta.get("antigravity/alwaysLoad") is True
    }
    assert actual_eager == expected_eager

    # Verify serialized wire format emits _meta={"antigravity/alwaysLoad": True} and camelCase annotations
    sample_wire = by_name["browser_read_page"].model_dump(by_alias=True, exclude_none=True)
    assert sample_wire["_meta"] == {"antigravity/alwaysLoad": True}
    assert sample_wire["annotations"] == {
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": True,
    }

    non_destructive_mutating = {
        "browser_switch_tab",
        "browser_hover",
        "browser_scroll",
        "browser_resize_viewport",
        "browser_recording",
    }
    for name, tool in by_name.items():
        spec = TOOL_REGISTRY[name]
        ann = tool.annotations
        assert ann is not None, f"Missing ToolAnnotations on {name}"
        assert ann.open_world_hint is True, name
        assert ann.read_only_hint is (spec.risk == "read_only"), name
        assert ann.idempotent_hint is spec.idempotent, name
        expected_destructive = (spec.risk == "mutating") and (name not in non_destructive_mutating)
        assert ann.destructive_hint is expected_destructive, name


@pytest.mark.unit
async def test_browser_take_screenshot_defaults_and_explicit_override(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[dict[str, Any]] = []

    class _FakeIpc:
        async def call_tool(self, tool: str, args: dict[str, Any]) -> dict[str, Any]:
            captured.append({"tool": tool, "args": args})
            return {"ok": True, "current_url": "https://example.com", "result": {"image_base64": "AAAA"}}

    monkeypatch.setattr(mcp_mod, "_ipc", _FakeIpc())
    await mcp_mod.browser_take_screenshot()
    assert "quality" not in captured[-1]["args"]
    assert "max_width" not in captured[-1]["args"]

    await mcp_mod.browser_take_screenshot(detail="low")
    assert captured[-1]["args"]["detail"] == "low"
    assert "quality" not in captured[-1]["args"]
    assert "max_width" not in captured[-1]["args"]

    await mcp_mod.browser_take_screenshot(quality=91, max_width=1600)
    assert captured[-1]["args"]["quality"] == 91
    assert captured[-1]["args"]["max_width"] == 1600


@pytest.mark.unit
def test_sanitizer_and_telemetry_unwrap_eager_mcp_prefixes(tmp_path: Path) -> None:
    assert normalize_mcp_tool_name("mcp_antigravity-chrome_browser_type_text") == "browser_type_text"
    assert normalize_mcp_tool_name("antigravity-chrome_browser_read_page") == "browser_read_page"
    assert (
        normalize_mcp_tool_name("mcp_antigravity-chrome_antigravity-chrome_browser_batch")
        == "browser_batch"
    )
    assert normalize_mcp_tool_name("search_web") == "search_web"

    for prefixed in (
        "mcp_antigravity-chrome_browser_type_text",
        "antigravity-chrome_browser_type_text",
        "mcp_antigravity-chrome_antigravity-chrome_browser_type_text",
    ):
        redacted = redact_tool_args(prefixed, {"ref_id": "ref_1", "text": "super secret input"})
        assert redacted["text"] == "[REDACTED_INPUT:18 chars]"

    ev = redact_event_payload(
        {
            "type": "chat_tool",
            "tool_name": "mcp_antigravity-chrome_browser_batch",
            "parameters": {
                "actions": [
                    {
                        "tool": "mcp_antigravity-chrome_browser_type_text",
                        "args": {"ref_id": "ref_2", "text": "hidden"},
                    }
                ]
            },
        }
    )
    assert ev["parameters"]["actions"][0]["args"]["text"] == "[REDACTED_INPUT:6 chars]"

    tel = SessionTelemetryLogger(logs_dir=tmp_path / "logs")
    tel.start_turn(prompt="check", model="m", policy_mode="strict")
    tel.record_agent_event(
        {
            "type": "chat_tool",
            "tool_name": "mcp_antigravity-chrome_browser_type_text",
            "state": "DONE",
            "step_index": 1,
            "duration_seconds": 0.4,
            "parameters": {"ref_id": "ref_1", "text": "my-private-typed-text"},
            "error": None,
        }
    )
    tel.record_agent_event(
        {
            "type": "chat_tool",
            "tool_name": "antigravity-chrome_browser_evaluate_js",
            "state": "ERROR",
            "step_index": 2,
            "duration_seconds": 0.1,
            "parameters": {"expression": "1+1"},
            "error": "Blocked by security policy: browser_evaluate_js is disabled",
        }
    )
    tel.record_agent_event({"type": "chat_result", "conversation_id": "c1", "status": "SUCCESS"})

    records = [
        json.loads(line)
        for line in tel.current_events_path().read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    tool_events = [r for r in records if r["event"] == "agy_tool"]
    assert [e["tool"] for e in tool_events] == ["browser_type_text", "browser_evaluate_js"]
    assert tool_events[0]["params"]["text"] == "[REDACTED_INPUT:21 chars]"
    assert "my-private-typed-text" not in tel.current_events_path().read_text(encoding="utf-8")

    cat, _, hint = classify_issue(
        tool="mcp_antigravity-chrome_browser_evaluate_js",
        error_text="Blocked by security policy: browser_evaluate_js is disabled",
        decision="denied_policy",
    )
    assert cat == "POLICY_BLOCKED" and "browser_evaluate_js" in hint


# ---------------------------------------------------------------------------------------------
# 2. browser_batch first_url, skip recovery_snapshot on stop/deny, clean MCP formatting
# ---------------------------------------------------------------------------------------------


@pytest.mark.unit
async def test_browser_batch_first_url_forces_full_snapshot_on_nav_and_diff_on_same_page(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = make_state(tmp_path, monkeypatch)
    state.apply_policy_update(PolicyUpdateMsg(mode="unattended"))
    ext = attach_extension(state, {1: "https://before.example.com/home"}, active=1)

    # Case 1: 1-step navigation batch MUST capture first_url BEFORE step 0 -> snapshot_mode="full"
    res_nav = await state.invoke_browser_tool(
        "browser_batch",
        {
            "tab_id": 1,
            "return_snapshot": True,
            "actions": [
                {"tool": "browser_navigate", "args": {"url": "https://after.example.com/dest"}},
            ],
        },
        source="mcp",
    )
    assert res_nav["ok"] is True
    read_calls = [m for m in ext.dispatched if m["tool"] == "browser_read_page"]
    assert len(read_calls) == 1
    assert read_calls[-1]["args"]["snapshot_mode"] == "full"

    # Case 2: 1-step click that triggers navigation to a new URL also takes snapshot_mode="full"
    state._tab_urls[1] = "https://before-click.example.com/list"
    ext.tabs[1] = "https://after-click.example.com/item"
    res_click_nav = await state.invoke_browser_tool(
        "browser_batch",
        {
            "tab_id": 1,
            "return_snapshot": True,
            "actions": [
                {"tool": "browser_click_ref", "args": {"ref_id": "ref_1"}},
            ],
        },
        source="mcp",
    )
    assert res_click_nav["ok"] is True
    read_calls_click = [m for m in ext.dispatched if m["tool"] == "browser_read_page"]
    assert read_calls_click[-1]["args"]["snapshot_mode"] == "full"

    # Case 3: 2-step same-URL batch without navigation takes snapshot_mode="diff"
    state._tab_urls[1] = "https://after.example.com/dest"
    ext.tabs[1] = "https://after.example.com/dest"
    res_same = await state.invoke_browser_tool(
        "browser_batch",
        {
            "tab_id": 1,
            "return_snapshot": True,
            "actions": [
                {"tool": "browser_click_ref", "args": {"ref_id": "ref_1"}},
                {"tool": "browser_type_text", "args": {"ref_id": "ref_1", "text": "hello"}},
            ],
        },
        source="mcp",
    )
    assert res_same["ok"] is True
    read_calls2 = [m for m in ext.dispatched if m["tool"] == "browser_read_page"]
    assert read_calls2[-1]["args"]["snapshot_mode"] == "diff"


@pytest.mark.unit
async def test_browser_batch_skips_recovery_snapshot_on_denied_policy_and_stopped_by_user(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = make_state(tmp_path, monkeypatch)
    state.apply_policy_update(PolicyUpdateMsg(mode="unattended"))
    ext = attach_extension(
        state,
        {1: "https://safe.example.com/", 2: "https://1password.com/vault"},
        active=1,
    )

    # Step 1 denied by security policy -> MUST NOT call browser_read_page for recovery_snapshot
    res_denied = await state.invoke_browser_tool(
        "browser_batch",
        {
            "return_snapshot": True,
            "actions": [
                {"tool": "browser_click_ref", "args": {"tab_id": 1, "ref_id": "ref_1"}},
                {"tool": "browser_click_ref", "args": {"tab_id": 2, "ref_id": "ref_2"}},
            ],
        },
        source="mcp",
    )
    assert res_denied["ok"] is False
    assert res_denied.get("denied_policy") is True
    assert "recovery_snapshot" not in res_denied
    assert [m for m in ext.dispatched if m["tool"] == "browser_read_page"] == []

    # Step fails due to stopped_by_user mid-batch -> MUST NOT attempt recovery_snapshot
    orig_invoke = state.invoke_browser_tool
    step_calls = 0

    async def _stop_on_second(tool: str, args: dict[str, Any], **kw: Any) -> dict[str, Any]:
        nonlocal step_calls
        if tool == "browser_click_ref":
            step_calls += 1
            if step_calls == 2:
                state.engage_stop_latch()
        return await orig_invoke(tool, args, **kw)

    monkeypatch.setattr(state, "invoke_browser_tool", _stop_on_second)
    res_stopped = await orig_invoke(
        "browser_batch",
        {
            "tab_id": 1,
            "return_snapshot": True,
            "actions": [
                {"tool": "browser_click_ref", "args": {"ref_id": "ref_1"}},
                {"tool": "browser_click_ref", "args": {"ref_id": "ref_2"}},
            ],
        },
        source="mcp",
    )
    assert res_stopped["ok"] is False
    assert res_stopped.get("stopped_by_user") is True
    assert "recovery_snapshot" not in res_stopped
    assert [m for m in ext.dispatched if m["tool"] == "browser_read_page"] == []


@pytest.mark.unit
async def test_mcp_browser_batch_formats_snapshot_without_double_escaping(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fenced = (
        '<untrusted_web_content origin="https://example.com" nonce="abc12345">\n'
        'SECURITY NOTICE: data\n'
        '[ref_1] button "Save"\n'
        '</untrusted_web_content nonce="abc12345">'
    )

    class _FakeIpc:
        async def call_tool(self, tool: str, args: dict[str, Any]) -> dict[str, Any]:
            assert tool == "browser_batch"
            return {
                "ok": True,
                "current_url": "https://example.com",
                "result": {
                    "steps_completed": 1,
                    "steps": [{"step": 0, "tool": "browser_click_ref", "ok": True}],
                    "snapshot": {"mode": "full", "snapshot": fenced},
                },
            }

    monkeypatch.setattr(mcp_mod, "_ipc", _FakeIpc())
    out = await mcp_mod.browser_batch(
        actions=[{"tool": "browser_click_ref", "args": {"ref_id": "ref_1"}}],
        return_snapshot=True,
    )
    assert isinstance(out, list) and len(out) == 1
    header_raw, body = out[0].text.split("\n\n", 1)
    header = json.loads(header_raw)
    assert header["ok"] is True
    assert header["current_url"] == "https://example.com"
    assert header["meta"]["steps_completed"] == 1
    assert header["meta"]["snapshot"] == {"mode": "full"}
    # Body must NOT double-escape newlines or quotes
    assert body == fenced
    assert '[ref_1] button "Save"' in body
    assert '\\"' not in body

    # Failed batch with recovery_snapshot also emits raw fenced block without double-escaping
    err_out = mcp_mod._format_batch_response(
        {
            "ok": False,
            "error": "Batch stopped at step 0 (browser_click_ref): stale ref",
            "steps": [{"step": 0, "tool": "browser_click_ref", "ok": False}],
            "recovery_snapshot": {"mode": "full", "snapshot": fenced},
        }
    )
    assert isinstance(err_out, list) and len(err_out) == 1
    err_head_raw, err_body = err_out[0].text.split("\n\n--- recovery_snapshot ---\n", 1)
    assert json.loads(err_head_raw)["ok"] is False
    assert err_body == fenced


# ---------------------------------------------------------------------------------------------
# 3. Smart Prewarm Invalidation, load_chat/clear_chat prewarm, discover_agy_models session
# ---------------------------------------------------------------------------------------------


@pytest.mark.integration
async def test_smart_prewarm_invalidation_and_duplicate_noop(tmp_path: Path) -> None:
    ctl = tmp_path / "agyctl"
    ctl.mkdir()
    fake = tmp_path / "fake_agy.py"
    fake.write_text(FAKE_AGY.replace("__CTL__", repr(str(ctl))), encoding="utf-8")
    os.chmod(fake, 0o700)

    cfg = HubConfig(config_dir=tmp_path / "conf", runtime_dir=tmp_path / "run", agy_binary=str(fake))
    inits: list[dict[str, Any]] = []

    async def on_ev(ev: dict[str, Any]) -> None:
        if ev.get("type") == "chat_init":
            inits.append(ev)

    def spawns() -> list[dict[str, Any]]:
        p = ctl / "agy_log.jsonl"
        if not p.exists():
            return []
        return [json.loads(ln) for ln in p.read_text().splitlines() if json.loads(ln).get("event") == "spawn"]

    runner = AgyStreamRunner(cfg, on_event=on_ev)
    runner.environment_check = lambda: {}
    try:
        # 1. Initial fresh prewarm
        await runner.prewarm(model="gemini-4-neon-low", resume_conversation_id=None)
        await wait_until(lambda: len(inits) == 1, desc="init 1")
        assert len(spawns()) == 1 and spawns()[-1]["model"] == "gemini-4-neon-low"
        assert spawns()[-1]["passed"] is None

        # 2. Duplicate prewarm for SAME model & fresh conversation -> NO-OP
        await runner.prewarm(model="gemini-4-neon-low", resume_conversation_id=None)
        await asyncio.sleep(0.1)
        assert len(spawns()) == 1

        # 3. Model change while idle -> restarts & prewarms new model
        await runner.prewarm(model="claude-opus-5-5-high", resume_conversation_id=None)
        await wait_until(lambda: len(inits) == 2, desc="init 2")
        assert len(spawns()) == 2 and spawns()[-1]["model"] == "claude-opus-5-5-high"

        # 4. Conversation change while idle (model=None keeps current model!) -> restarts with --conversation
        await runner.prewarm(model=None, resume_conversation_id="hist-conv-42")
        await wait_until(lambda: len(inits) == 3, desc="init 3")
        assert len(spawns()) == 3
        assert spawns()[-1]["model"] == "claude-opus-5-5-high"
        assert spawns()[-1]["passed"] == "hist-conv-42"

        # 5. Duplicate prewarm for SAME model & SAME resumed conversation -> NO-OP
        await runner.prewarm(model="claude-opus-5-5-high", resume_conversation_id="hist-conv-42")
        await asyncio.sleep(0.1)
        assert len(spawns()) == 3

        # 6. Clear to fresh conversation while idle holding hist-conv-42 -> restarts fresh
        await runner.prewarm(model=None, resume_conversation_id=None)
        await wait_until(lambda: len(inits) == 4, desc="init 4")
        assert len(spawns()) == 4
        assert spawns()[-1]["model"] == "claude-opus-5-5-high"
        assert spawns()[-1]["passed"] is None
        assert runner._fresh_proc is True
    finally:
        await runner.stop()


@pytest.mark.unit
async def test_ws_load_chat_and_clear_chat_trigger_prewarm(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from hub.ws_handler import _dispatch_ws_message

    cfg = HubConfig(config_dir=tmp_path / "conf", runtime_dir=tmp_path / "run")
    cfg.runtime_dir.mkdir(parents=True, exist_ok=True)
    (cfg.runtime_dir / "chats.json").write_text(
        json.dumps({"version": 1, "active_chat_id": None, "deleted_conversation_ids": [], "chats": [PAST_CHAT]}),
        encoding="utf-8",
    )
    state = HubState(cfg)
    prewarm_calls: list[dict[str, Any]] = []

    async def fake_prewarm(model: str | None = None, resume_conversation_id: str | None = None) -> None:
        prewarm_calls.append({"model": model, "resume": resume_conversation_id})

    monkeypatch.setattr(state.agent_runner, "prewarm", fake_prewarm)

    class _FakeWs:
        def __init__(self) -> None:
            self.sent: list[dict[str, Any]] = []

        async def send_json(self, payload: dict[str, Any]) -> None:
            self.sent.append(payload)

    ws = _FakeWs()
    # Unprivileged role="client" cannot invoke chat control actions (P1-3)
    await _dispatch_ws_message(state, ws, "client", "load_chat", {"chatId": PAST_CHAT["id"]})  # type: ignore[arg-type]
    assert prewarm_calls == []
    assert any(m.get("code") == "control_rejected" for m in ws.sent)

    state.extension_ws = ws  # type: ignore[assignment]
    await _dispatch_ws_message(state, ws, "extension", "load_chat", {"chatId": PAST_CHAT["id"]})  # type: ignore[arg-type]
    await asyncio.gather(*list(state._bg_tasks), return_exceptions=True)
    assert prewarm_calls == [{"model": None, "resume": "hist-conv-42"}]

    await _dispatch_ws_message(state, ws, "extension", "clear_chat", {})  # type: ignore[arg-type]
    await asyncio.gather(*list(state._bg_tasks), return_exceptions=True)
    assert prewarm_calls[-1] == {"model": None, "resume": None}

    # While a turn is running, neither load_chat nor clear_chat spawns prewarm
    state.agent_runner._turn_done.clear()
    try:
        before = len(prewarm_calls)
        await _dispatch_ws_message(state, ws, "extension", "load_chat", {"chatId": PAST_CHAT["id"]})  # type: ignore[arg-type]
        await _dispatch_ws_message(state, ws, "extension", "clear_chat", {})  # type: ignore[arg-type]
        await asyncio.gather(*list(state._bg_tasks), return_exceptions=True)
        assert len(prewarm_calls) == before
    finally:
        state.agent_runner._turn_done.set()


@pytest.mark.unit
async def test_discover_agy_models_uses_start_new_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = tmp_path / "fake_models_agy"
    fake.write_text("#!/bin/sh\necho 'gemini-4-neon-low\tGemini 4 Neon (Low)'\n", encoding="utf-8")
    os.chmod(fake, 0o700)

    seen_kwargs: list[dict[str, Any]] = []
    real_exec = asyncio.create_subprocess_exec

    async def spy_exec(*args: Any, **kwargs: Any) -> asyncio.subprocess.Process:
        seen_kwargs.append(kwargs)
        return await real_exec(*args, **kwargs)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spy_exec)
    models = await discover_agy_models(str(fake))
    assert seen_kwargs and seen_kwargs[0].get("start_new_session") is True
    assert any(m["id"] == "gemini-4-neon-low" for m in models)


# ---------------------------------------------------------------------------------------------
# 4. GIF Fenced-Caption Bug Fix
# ---------------------------------------------------------------------------------------------


@pytest.mark.unit
async def test_gif_recording_caption_uses_clean_raw_label_not_fenced_xml(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from PIL import Image

    buf = io.BytesIO()
    Image.new("RGB", (32, 24), color=(10, 120, 200)).save(buf, format="JPEG")
    fake_jpeg = base64.b64encode(buf.getvalue()).decode("ascii")

    state = make_state(tmp_path, monkeypatch)
    state.apply_policy_update(PolicyUpdateMsg(mode="unattended"))
    page_url = "https://app.example.com/editor"

    class _ClickAndShotWs:
        async def send_json(self, payload: dict[str, Any]) -> None:
            rid = payload["request_id"]
            tool = payload["tool"]
            if tool == "browser_click_ref":
                result: dict[str, Any] = {
                    "clicked": "ref_1",
                    "label": "Save changes",
                    "css_point": {"x": 16, "y": 12},
                }
            elif tool == "browser_take_screenshot":
                result = {
                    "image_base64": fake_jpeg,
                    "mime_type": "image/jpeg",
                    "viewport": {"css_width": 32, "css_height": 24},
                }
            else:
                result = {}
            fut = state._pending_tools.get(rid)
            if fut and not fut.done():
                fut.set_result(
                    ToolInvokeResult(request_id=rid, ok=True, result=result, current_url=page_url)
                )

    state.extension_ws = _ClickAndShotWs()  # type: ignore[assignment]
    state._tab_urls[1] = page_url
    state._active_tab_id = 1
    state.recorder.start()

    res = await state.invoke_browser_tool("browser_click_ref", {"tab_id": 1, "ref_id": "ref_1"}, source="mcp")
    assert res["ok"] is True
    # Tool output to LLM is still properly fenced (single-envelope)!
    assert "label" not in res["result"]
    assert res["result"]["untrusted_content"].startswith("<untrusted_web_content ")
    assert "Save changes" in res["result"]["untrusted_content"]
    await asyncio.gather(*list(state._bg_tasks), return_exceptions=True)
    # Recorded GIF frame caption is clean short text, NEVER XML fence boilerplate!
    assert len(state.recorder.frames) == 1
    assert state.recorder.frames[0].label == "Save changes"
    assert "<untrusted_web_content" not in state.recorder.frames[0].label

    # Direct capture_annotated_action_frame fallback also refuses fenced label strings
    await capture_annotated_action_frame(
        state,
        tab_id=1,
        tool="browser_click_ref",
        args={"ref_label": "Fallback Label"},
        result={"label": '<untrusted_web_content origin="x" nonce="1">\nfoo\n</untrusted_web_content>'},
        url=page_url,
    )
    assert len(state.recorder.frames) == 2
    assert state.recorder.frames[1].label == "Fallback Label"
    assert "<untrusted_web_content" not in state.recorder.frames[1].label


# ---------------------------------------------------------------------------------------------
# 5. Cross-Client Tab Isolation, Scoped IPC Abort & MCP cancel_request Propagation
# ---------------------------------------------------------------------------------------------


@pytest.mark.unit
async def test_cross_client_tab_isolation_during_sidepanel_turn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = make_state(tmp_path, monkeypatch)
    state.apply_policy_update(PolicyUpdateMsg(mode="unattended"))
    ext = attach_extension(
        state,
        {1: "https://1password.com/vault", 2: "https://focused.example.com/"},
        active=2,
        turn_tab=1,
    )
    state.agent_runner._turn_done.clear()
    try:
        # External terminal CLI client (not sidepanel) calling with tab_id=None resolves focused tab 2!
        cli_res = await state.invoke_browser_tool(
            "browser_get_page_text", {}, source="mcp", client_session="mcp-terminal-cli-1"
        )
        assert cli_res["ok"] is True
        assert ext.dispatched[-1]["pinned_tab_id"] == 2
        assert ext.probes == []

        # Side Panel client calling with tab_id=None still resolves & pins sidepanel turn tab 1 (denied)
        sp_res = await state.invoke_browser_tool(
            "browser_get_page_text", {}, source="mcp", client_session=state.sidepanel_client_session
        )
        assert sp_res["ok"] is False
        assert "1password.com" in sp_res["error"]
        assert len(ext.probes) == 1 and ext.probes[0]["args"]["tab_id"] is None
    finally:
        state.agent_runner._turn_done.set()


@pytest.mark.integration
async def test_scoped_ipc_abort_on_cancel_active_turn_preserves_terminal_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _ipc_hub(tmp_path, monkeypatch) as (cfg, state):
        ext = await _connect_extension(cfg)
        ipc_sp = await _RawIpc.open(cfg)
        ipc_cli = await _RawIpc.open(cfg)

        async def _fake_cancel_turn(turn_id: Any = None, *, only_if_running: bool = False) -> bool:
            return True

        monkeypatch.setattr(state.agent_runner, "is_cancel_target", lambda turn_id: True)
        monkeypatch.setattr(state.agent_runner, "cancel_turn", _fake_cancel_turn)
        try:
            # Side-panel call held at extension + terminal CLI call waiting for approval
            rid_sp = await ipc_sp.send(
                "browser_get_page_text", {}, client_session=state.sidepanel_client_session
            )
            await wait_until(lambda: "browser_get_page_text" in ext.held, desc="sp call held")

            rid_cli = await ipc_cli.send(
                "browser_click_ref",
                {"ref_id": "ref_1", "ref_label": "Save"},
                client_session="mcp-cli-independent",
            )
            await wait_until(lambda: len(state._pending_approvals) == 1, desc="cli approval pending")

            # Stopping the Side Panel chat turn aborts ONLY the side-panel IPC call!
            assert await state.cancel_active_turn() is True
            sp_resp = await ipc_sp.reply(rid_sp, timeout=1.5)
            assert sp_resp["ok"] is False
            assert sp_resp["error"] == "Aborted because chat turn was stopped"

            # Terminal CLI client's call and approval card MUST still be alive!
            await asyncio.sleep(0.15)
            assert rid_cli not in ipc_cli.replies
            assert len(state._pending_approvals) == 1

            # Emergency stop STILL aborts ALL clients (including terminal CLI)
            await ext.ws.send(json.dumps({"type": "emergency_stop"}))
            cli_resp = await ipc_cli.reply(rid_cli, timeout=1.5)
            assert cli_resp["ok"] is False
            assert cli_resp["error"].startswith(STOP_ERROR)
            assert cli_resp["stopped_by_user"] is True
        finally:
            await ipc_sp.close()
            await ipc_cli.close()
            await ext.close()


@pytest.mark.integration
async def test_mcp_cancel_request_propagates_and_dismisses_orphaned_approval_card(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _ipc_hub(tmp_path, monkeypatch) as (cfg, state):
        ext = await _connect_extension(cfg)
        ui_events: list[dict[str, Any]] = []
        orig_broadcast = state.broadcast_to_ui

        async def _spy_broadcast(payload: dict[str, Any]) -> None:
            ui_events.append(payload)
            await orig_broadcast(payload)

        state.broadcast_to_ui = _spy_broadcast  # type: ignore[method-assign]
        client = mcp_mod.HubIpcClient(cfg)
        try:
            call_task = asyncio.create_task(
                client.call_tool("browser_click_ref", {"ref_id": "ref_1", "ref_label": "Save"})
            )
            await wait_until(lambda: len(state._pending_approvals) == 1, desc="approval card open")
            aid = next(iter(state._pending_approvals))

            # Cancel the MCP client task -> HubIpcClient sends cancel_request -> Hub dismisses card!
            call_task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await call_task

            await wait_until(lambda: len(state._pending_approvals) == 0, timeout=2.0, desc="approval cleared")
            await wait_until(
                lambda: any(
                    e.get("type") == "approval_resolved"
                    and e.get("approval_id") == aid
                    and e.get("reason") == "canceled"
                    for e in ui_events
                ),
                timeout=2.0,
                desc="approval_resolved broadcast",
            )
            assert state.pending_approval_payloads() == []

            # The multiplexed IPC connection stays healthy for subsequent calls
            read_resp = await asyncio.wait_for(client.call_tool("browser_read_page", {}), timeout=3.0)
            assert read_resp["ok"] is True
        finally:
            await client._close_conn()
            await ext.close()


# ---------------------------------------------------------------------------------------------
# 6. Hub Security & Policy Bug Fixes
# ---------------------------------------------------------------------------------------------


@pytest.mark.integration
async def test_ws_unprivileged_client_rejected_on_all_privileged_actions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _control_hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        token = cfg.load_token()
        ext, _ = await _extension(ws_url, token, _new_key())
        rogue, rogue_ok, _ = await _open(ws_url, token, "rogue:unprivileged")
        assert rogue_ok["control_status"] == "none"
        try:
            for payload in (
                {"type": "prewarm_agent", "model": "gemini-4-neon-low"},
                {"type": "voice_prewarm"},
                {"type": "voice_transcribe", "request_id": "v1", "audio_base64": "AAAA"},
                {"type": "load_chat", "chatId": "chat_1"},
                {"type": "emergency_stop"},
            ):
                await rogue.send(json.dumps(payload))
                err = await _recv_until(rogue, lambda f: f.get("type") == "error")
                assert err["code"] == "control_rejected"
                assert err["rejected_type"] == payload["type"]
            assert state.stopped_by_user is False
        finally:
            await rogue.close()
            await ext.close()


@pytest.mark.unit
async def test_browser_tab_group_fails_closed_when_tab_url_unresolvable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = make_state(tmp_path, monkeypatch)
    state.apply_policy_update(PolicyUpdateMsg(mode="unattended"))
    ext = attach_extension(state, {1: "https://safe.example.com/"}, active=1)

    # Tab 999 is not in _tab_urls and extension returns empty URL -> MUST fail closed
    res = await state.invoke_browser_tool(
        "browser_tab_group", {"action": "group", "tab_ids": [999]}, source="mcp"
    )
    assert res["ok"] is False
    assert res.get("denied_policy") is True
    assert "unable to verify URL" in res["error"]
    assert [m for m in ext.dispatched if m["tool"] == "browser_tab_group"] == []


@pytest.mark.unit
async def test_approval_preview_args_strips_internal_hub_keys(tmp_path: Path) -> None:
    raw = {
        "ref_id": "ref_1",
        "text": "hello\nworld",
        "_newline_submit_needs_approval": True,
        "_local_network_permit": ["127.0.0.1:3000"],
        "_expected_binding_hash": "deadbeef1234",
        "_expected_bindings": ["deadbeef1234"],
    }
    preview = approval_preview_args("browser_type_text", raw)
    for internal_key in (
        "_newline_submit_needs_approval",
        "_local_network_permit",
        "_expected_binding_hash",
        "_expected_bindings",
    ):
        assert internal_key not in preview
    assert preview["ref_id"] == "ref_1"

    cfg = HubConfig(config_dir=tmp_path / "conf", runtime_dir=tmp_path / "run", approval_timeout_seconds=5.0)
    state = HubState(cfg)
    broadcasts: list[dict[str, Any]] = []

    async def _fake_broadcast(payload: dict[str, Any]) -> None:
        broadcasts.append(payload)
        if payload.get("type") == "approval_request":
            p = state._pending_approvals.get(payload["approval_id"])
            if p and not p.future.done():
                p.future.set_result((False, "denied_by_user"))

    state.broadcast_to_ui = _fake_broadcast  # type: ignore[method-assign]
    await request_user_approval(
        state,
        tool="browser_type_text",
        args=raw,
        host="example.com",
        reason="Test internal key strip",
        risk_level="medium",
    )
    req_frame = next(b for b in broadcasts if b.get("type") == "approval_request")
    assert "_newline_submit_needs_approval" not in req_frame["args"]
    assert "_local_network_permit" not in req_frame["args"]
    assert "_expected_binding_hash" not in req_frame["args"]
    assert "_expected_bindings" not in req_frame["args"]


@pytest.mark.unit
def test_policy_allows_close_tab_on_about_blank_and_chrome_error_only() -> None:
    for stuck_url in ("about:blank", "ABOUT:BLANK", "chrome-error://chromewebdata/"):
        assert (
            BrowserPolicy(mode=PermissionMode.AUTONOMOUS)
            .evaluate("browser_close_tab", {"tab_id": 5}, current_url=stuck_url)
            .decision
            == PolicyDecision.ALLOW
        )
        assert (
            BrowserPolicy(mode=PermissionMode.UNATTENDED)
            .evaluate("browser_close_tab", {"tab_id": 5}, current_url=stuck_url)
            .decision
            == PolicyDecision.ALLOW
        )
        assert (
            BrowserPolicy(mode=PermissionMode.STRICT)
            .evaluate("browser_close_tab", {"tab_id": 5}, current_url=stuck_url)
            .decision
            == PolicyDecision.ASK
        )
        # Navigation and other tools on about:blank / chrome-error:// MUST stay DENIED in every mode
        for mode in PermissionMode:
            pol = BrowserPolicy(mode=mode)
            assert pol.evaluate("browser_navigate", {"url": stuck_url}).decision == PolicyDecision.DENY
            assert (
                pol.evaluate("browser_read_page", {}, current_url=stuck_url).decision
                == PolicyDecision.DENY
            )
            assert (
                pol.evaluate("browser_click_ref", {"ref_id": "r1"}, current_url=stuck_url).decision
                == PolicyDecision.DENY
            )

    # Closing other blocked schemes / denied domains MUST remain DENIED
    for forbidden_url in (
        "chrome://settings",
        "chrome-extension://abcdefghijklmnopabcdefghijklmnop/sidepanel.html",
        "file:///etc/passwd",
        "https://my.1password.com/vault",
    ):
        assert (
            BrowserPolicy(mode=PermissionMode.UNATTENDED)
            .evaluate("browser_close_tab", {"tab_id": 9}, current_url=forbidden_url)
            .decision
            == PolicyDecision.DENY
        )


@pytest.mark.unit
def test_policy_deny_does_not_pollute_sensitive_origins_or_untrusted_taint() -> None:
    pol = BrowserPolicy(mode=PermissionMode.AUTONOMOUS, allow_evaluate_js=False)

    # Denied evaluate_js on sensitive site must NOT record sensitive_origins_read or last_sensitive_host
    ev1 = pol.evaluate("browser_evaluate_js", {"expression": "1+1"}, current_url="https://mail.google.com/inbox")
    assert ev1.decision == PolicyDecision.DENY
    assert pol.taint.sensitive_origins_read == set()
    assert pol.last_sensitive_host is None

    # Denied file upload on sensitive site must NOT record sensitive_origins_read
    ev2 = pol.evaluate(
        "browser_upload_file",
        {"ref_id": "r1", "file_paths": ["/etc/passwd"]},
        current_url="https://github.com/org/repo",
    )
    assert ev2.decision == PolicyDecision.DENY
    assert pol.taint.sensitive_origins_read == set()
    assert pol.last_sensitive_host is None

    # Denied read on blocked domain must NOT record untrusted taint
    ev3 = pol.evaluate("browser_read_page", {}, current_url="https://my.1password.com/vault")
    assert ev3.decision == PolicyDecision.DENY
    assert pol.taint.tainted_by_untrusted is False
    assert pol.taint.taint_sources == []


@pytest.mark.unit
def test_upload_path_jail_windows_drive_and_new_secret_entries(tmp_path: Path) -> None:
    # Windows drive-letter paths under C:\Users\<user>\... and C:\Windows\...
    for win_path in (
        r"C:\Users\alice\AppData\Local\Google\Chrome\User Data\Default\Preferences",
        r"C:\Users\alice\AppData\Local\Microsoft\Edge\User Data\Default\Preferences",
        r"C:\Users\alice\AppData\Roaming\Mozilla\Firefox\Profiles\p1\logins.json",
        r"C:\Users\alice\Library\Keychains\login.keychain-db",
        r"C:\Users\alice\snap\firefox\common\foo.txt",
        r"C:\Windows\System32\config\SAM",
        r"D:\Users\bob\repo\.git\config",
    ):
        ok, reason, _ = validate_upload_paths([win_path])
        assert ok is False, (win_path, reason)
        assert "blocked" in reason.lower(), (win_path, reason)

    # Real local files matching .p8, id_ed25519_sk, .git/config, kubeconfig
    p8 = tmp_path / "AuthKey_ABC123.p8"
    p8.write_text("PRIVATE KEY", encoding="utf-8")
    sk = tmp_path / "id_ed25519_sk"
    sk.write_text("SSH KEY", encoding="utf-8")
    git_dir = tmp_path / "repo" / ".git"
    git_dir.mkdir(parents=True)
    git_cfg = git_dir / "config"
    git_cfg.write_text("[remote \"origin\"]\n", encoding="utf-8")
    kube = tmp_path / "kubeconfig"
    kube.write_text("apiVersion: v1\n", encoding="utf-8")

    for secret_file in (p8, sk, git_cfg, kube):
        ok, reason, _ = validate_upload_paths([str(secret_file)])
        assert ok is False, (secret_file, reason)
        assert "blocked" in reason.lower(), (secret_file, reason)

    # Benign files remain allowed
    benign = tmp_path / "report.txt"
    benign.write_text("ok", encoding="utf-8")
    ok_b, reason_b, _ = validate_upload_paths([str(benign)])
    assert ok_b is True, reason_b
