"""Unit tests covering Hub pipeline, sanitizer, and MCP server E2E bugfixes."""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import hub.mcp_compact as mcp_compact_mod
import hub.mcp_server as mcp_server_mod
from hub.config import HubConfig
from hub.ipc_server import _ipc_task_source_keys
from hub.mcp_compact import _format_screenshot_blocks, build_compact_mcp_server
from hub.mcp_http import McpHttpAuthMiddleware, _current_mcp_source_key
from hub.mcp_server import (
    _BATCH_FENCED_BODY_KEYS,
    _compact_batch_steps,
    _format_batch_response,
)
from hub.pipeline.batch_stage import _handle_batch
from hub.pipeline.result_stage import finalize_tool_result
from hub.pipeline.session_tabs import SessionTabRouter
from hub.pipeline.stages import _check_action_loop, _record_single_mutation_nudge
from hub.pipeline.target_stage import fetch_live_tab, fetch_live_tab_with_error
from hub.policy import (
    HTTP_TERMINAL_SOURCE_KEY,
    MAX_SOURCE_SCOPES,
    BrowserPolicy,
    PermissionMode,
    PolicyDecision,
    PolicyEvaluation,
    security_policy_scope_key,
)
from hub.protocol import ToolInvokeResult
from hub.server import HubState
from hub.tool_dispatcher import (
    _TAB_RESOLUTION_EXEMPT,
    _check_rate_limit,
    _narrow_terminal_source_key,
    _resolve_upload_source_url,
    invoke_browser_tool,
)
from hub.tool_sanitizer import _serialize_bounded_json_list, sanitize_tool_output

_FENCE_RE = re.compile(r"<untrusted_web_content\b[^>]*>\n?(.*?)\n?</untrusted_web_content[^>]*>", re.DOTALL)


def _extract_fenced_json(fenced: str) -> Any:
    m = _FENCE_RE.search(fenced)
    assert m is not None, f"Expected untrusted_web_content fence in: {fenced[:200]!r}"
    inner = m.group(1)
    lines = inner.splitlines()
    for i, line in enumerate(lines):
        if line.startswith("[") and not line.startswith("[meta] "):
            return json.loads("\n".join(lines[i:]))
    return json.loads(inner)


def _make_state(tmp_path: Path, mode: str = "autonomous") -> HubState:
    cfg = HubConfig(config_dir=tmp_path / "cfg", runtime_dir=tmp_path / "rt")
    state = HubState(cfg)
    state.policy.mode = PermissionMode(mode)
    return state


# ---------------------------------------------------------------------------
# P1-1: browser_get_active_tab semantics
# ---------------------------------------------------------------------------


def test_p1_1_get_active_tab_exempt_and_non_mutating() -> None:
    assert "browser_get_active_tab" in _TAB_RESOLUTION_EXEMPT

    router = SessionTabRouter()
    router.active_tab_id = 10
    router.session_active_tab_ids["mcp:a"] = 20
    router.chat_tab_ids["chat1"] = 30

    res = ToolInvokeResult(
        request_id="r1",
        ok=True,
        result={"id": 42, "title": "Focused Page"},
        current_url="https://focused.example.com/path",
    )
    ret = router.sync_tool_result("browser_get_active_tab", {}, res, source_key="mcp:a")
    assert ret == 42
    assert router.tab_urls[42] == "https://focused.example.com/path"
    assert router.active_tab_id == 10
    assert router.session_active_tab_ids["mcp:a"] == 20
    assert router.chat_tab_ids["chat1"] == 30


# ---------------------------------------------------------------------------
# P1-2: browser_take_screenshot(annotate_refs=True) keeps ref_legend
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_p1_2_screenshot_ref_legend_preserved_in_mcp_and_compact(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state = _make_state(tmp_path)
    shot_out = sanitize_tool_output(
        state.policy,
        "browser_take_screenshot",
        {
            "image_base64": "AAAA",
            "mime_type": "image/jpeg",
            "annotated": True,
            "annotated_count": 2,
            "viewport": {"width": 1280, "height": 720},
            "ref_legend": ["[ref_1] button 'Checkout'", "[ref_2] link 'Docs'"],
        },
        "https://shop.example.com/cart",
    )
    # Security invariant preserved: no top-level ref_legend from sanitizer
    assert "ref_legend" not in shot_out
    assert isinstance(shot_out.get("untrusted_content"), str)

    resp = {"ok": True, "current_url": "https://shop.example.com", "result": dict(shot_out)}

    # Full MCP tool
    class FakeIPC:
        async def call_tool(self, tool: str, args: dict[str, Any] | None = None, current_url: str | None = None) -> dict[str, Any]:
            return {"ok": True, "current_url": "https://shop.example.com", "result": dict(shot_out)}

    monkeypatch.setattr(mcp_server_mod, "_ipc", FakeIPC())
    blocks = await mcp_server_mod.browser_take_screenshot(annotate_refs=True)
    assert len(blocks) == 2
    assert "[ref_1] button" in blocks[0].text
    assert '"annotated_count":2' in blocks[0].text

    # Compact MCP screenshot formatter
    compact_blocks = _format_screenshot_blocks(
        {"ok": True, "current_url": "https://shop.example.com", "result": dict(shot_out)},
        is_zoom=False,
    )
    assert len(compact_blocks) == 2
    assert "[ref_1] button" in compact_blocks[0].text
    assert '"annotated_count":2' in compact_blocks[0].text

    # Non-final annotated screenshot inside browser_batch
    steps = [
        {"step": 0, "tool": "browser_take_screenshot", "ok": True, "result": dict(shot_out)},
        {"step": 1, "tool": "browser_wait", "ok": True, "result": {"waited": True}},
    ]
    compact_steps, images, trailing_bodies = _compact_batch_steps(steps)
    assert len(images) == 1
    assert compact_steps[0].get("body_attached") is True
    assert compact_steps[0].get("annotated_count") == 2
    assert len(trailing_bodies) == 1
    assert "[ref_1] button" in trailing_bodies[0][1]
    assert resp["ok"] is True


# ---------------------------------------------------------------------------
# P1-5: bounded valid JSON list serialization (no mid-JSON truncation)
# ---------------------------------------------------------------------------


def test_p1_5_bounded_json_list_always_valid(tmp_path: Path) -> None:
    state = _make_state(tmp_path)

    # Direct helper check with many entries
    entries = [{"i": i, "payload": "x" * 900} for i in range(60)]
    serialized, omitted = _serialize_bounded_json_list(entries, 32_000)
    parsed = json.loads(serialized)
    assert len(serialized) <= 32_000 - 600
    assert omitted > 0
    assert len(parsed) == len(entries) - omitted

    # Single huge entry exceeding budget must still produce valid JSON
    huge = [{"url": "https://a.example.com/x", "headers": {f"h{i}": "v" * 2000 for i in range(40)}}]
    huge_ser, huge_omitted = _serialize_bounded_json_list(huge, 32_000)
    huge_parsed = json.loads(huge_ser)
    assert len(huge_parsed) == 1
    assert huge_omitted == 0
    assert huge_parsed[0].get("_entry_truncated") is True

    # browser_read_network with large headers + long URL/title meta envelope
    long_url = "https://api.example.com/" + ("p" * 450)
    net_entries = [
        {
            "requestId": f"req-{i}",
            "url": f"https://api.example.com/item/{i}",
            "status": 200,
            "request_headers": {"x-big": "A" * 1200},
            "response_headers": {"x-resp": "B" * 1200},
        }
        for i in range(30)
    ]
    net_out = sanitize_tool_output(
        state.policy,
        "browser_read_network",
        {"entries": net_entries, "url": long_url, "title": "T" * 200},
        long_url,
    )
    assert net_out.get("truncated") is True
    assert net_out["total_entries"] == 30
    assert net_out["omitted_entries"] > 0
    net_parsed = _extract_fenced_json(net_out["fenced_summary"])
    assert len(net_parsed) == net_out["count"]
    assert net_out["count"] + net_out["omitted_entries"] == 30

    # browser_read_console
    con_entries = [{"level": "log", "text": f"msg-{i} " + ("c" * 1500)} for i in range(30)]
    con_out = sanitize_tool_output(state.policy, "browser_read_console", {"entries": con_entries}, "https://app.example.com/")
    assert con_out.get("truncated") is True
    con_parsed = _extract_fenced_json(con_out["fenced_summary"])
    assert len(con_parsed) == con_out["count"]

    # browser_find_elements
    el_matches = [{"ref_id": f"ref_{i}", "label": "e" * 1200} for i in range(30)]
    el_out = sanitize_tool_output(state.policy, "browser_find_elements", {"matches": el_matches}, "https://app.example.com/")
    assert el_out.get("truncated") is True
    el_parsed = _extract_fenced_json(el_out["fenced_matches"])
    assert len(el_parsed) == el_out["count"]

    # browser_find_text
    txt_matches = [{"snippet": f"match-{i} " + ("s" * 580)} for i in range(50)]
    txt_out = sanitize_tool_output(state.policy, "browser_find_text", {"query": "match", "matches": txt_matches}, "https://app.example.com/")
    assert txt_out.get("truncated") is True
    txt_parsed = _extract_fenced_json(txt_out["fenced_matches"])
    assert len(txt_parsed) == txt_out["match_count"]


# ---------------------------------------------------------------------------
# P2-6: Parallel terminal caller isolation (loop ring, nudge, auth middleware)
# ---------------------------------------------------------------------------


def test_p2_6_loop_and_mutation_nudge_isolated_per_tab(tmp_path: Path) -> None:
    state = _make_state(tmp_path)
    url = "https://app.example.com/board"
    stuck = {"page_state": "same"}

    # Interleaved actions on tab 1 vs tab 2 do not collide
    for _ in range(2):
        assert _check_action_loop(state, "browser_click_ref", {"tab_id": 1, "ref_id": "r1"}, stuck, url, source_key="mcp:http-terminal") is None
        assert _check_action_loop(state, "browser_click_ref", {"tab_id": 2, "ref_id": "r1"}, stuck, url, source_key="mcp:http-terminal") is None
    assert "Loop detected" in (_check_action_loop(state, "browser_click_ref", {"tab_id": 1, "ref_id": "r1"}, stuck, url, source_key="mcp:http-terminal") or "")
    # Tab 2 still has only 2 repeats, so its 3rd triggers cleanly independent of tab 1
    assert "Loop detected" in (_check_action_loop(state, "browser_click_ref", {"tab_id": 2, "ref_id": "r1"}, stuck, url, source_key="mcp:http-terminal") or "")

    # Bounded to max 32 tabs per scope
    scope = state.policy.source_state("mcp:http-terminal")
    for tid in range(100, 145):
        _check_action_loop(state, "browser_click_ref", {"tab_id": tid, "ref_id": "rx"}, stuck, url, source_key="mcp:http-terminal")
    assert len(getattr(scope, "recent_actions_by_tab", {})) <= 32
    assert len(getattr(scope, "scroll_streak_by_tab", {})) <= 32

    # Without tab_id, uses scope.recent_actions
    assert _check_action_loop(state, "browser_click_ref", {"ref_id": "r0"}, stuck, url, source_key="mcp:plain") is None
    assert len(state.policy.source_state("mcp:plain").recent_actions) == 1

    # Single-mutation nudge keyed by (source_key, tab_id)
    assert _record_single_mutation_nudge(state, source_key="mcp:t", tool="browser_click_ref", tab_id=1, in_batch=False) is None
    assert _record_single_mutation_nudge(state, source_key="mcp:t", tool="browser_click_ref", tab_id=2, in_batch=False) is None
    hint1 = _record_single_mutation_nudge(state, source_key="mcp:t", tool="browser_click_ref", tab_id=1, in_batch=False)
    assert hint1 is not None and "browser_batch" in hint1
    # Batch on tab 1 clears tab 1 only, keeping tab 2 streak
    _record_single_mutation_nudge(state, source_key="mcp:t", tool="browser_batch", tab_id=1, in_batch=True)
    assert _record_single_mutation_nudge(state, source_key="mcp:t", tool="browser_click_ref", tab_id=1, in_batch=False) is None
    assert _record_single_mutation_nudge(state, source_key="mcp:t", tool="browser_click_ref", tab_id=2, in_batch=False) is not None
    # Batch with tab_id=None clears all tabs for source_key
    _record_single_mutation_nudge(state, source_key="mcp:t", tool="browser_batch", tab_id=None, in_batch=True)
    assert _record_single_mutation_nudge(state, source_key="mcp:t", tool="browser_click_ref", tab_id=2, in_batch=False) is None


@pytest.mark.asyncio
async def test_p2_6_mcp_http_auth_middleware_subscope_and_narrowing(tmp_path: Path) -> None:
    state = _make_state(tmp_path)
    state.terminal_mcp_token = "tok-" + ("x" * 30)
    state.policy.terminal_mode = PermissionMode.BALANCED

    seen_scopes: list[str] = []

    class FakeSessionManager:
        async def asgi_app(self, scope: Any, receive: Any, send: Any) -> None:
            seen_scopes.append(_current_mcp_source_key.get())
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok", "more_body": False})

    runtime = SimpleNamespace(session_manager=FakeSessionManager())
    mw = McpHttpAuthMiddleware(runtime, state)  # type: ignore[arg-type]

    async def call_with_headers(extra: list[tuple[bytes, bytes]]) -> None:
        scope = {
            "type": "http",
            "headers": [
                (b"host", f"127.0.0.1:{state.config.port}".encode()),
                (b"authorization", f"Bearer {state.terminal_mcp_token}".encode()),
                *extra,
            ],
        }
        async def receive() -> dict[str, Any]:
            return {"type": "http.request", "body": b"", "more_body": False}
        async def send(msg: dict[str, Any]) -> None:
            pass
        await mw(scope, receive, send)

    await call_with_headers([(b"x-antigravity-client-id", b"worker_a-1.0")])
    await call_with_headers([(b"mcp-session-id", b"sess_b")])
    await call_with_headers([(b"x-antigravity-client-id", b"bad id with spaces!")])
    assert seen_scopes == [
        "mcp:http-terminal:worker_a-1.0",
        "mcp:http-terminal:sess_b",
        "mcp:http-terminal",
    ]
    assert state.policy.mode_slot("mcp:http-terminal:worker_a-1.0") == "terminal_mode"

    # Verify _narrow_terminal_source_key accepts valid sub-scope and blocks spoofing
    task = asyncio.current_task()
    assert task is not None
    _ipc_task_source_keys[task] = "mcp:http-terminal:worker_a-1.0"
    try:
        assert _narrow_terminal_source_key("mcp:http-terminal") == "mcp:http-terminal:worker_a-1.0"
        assert _narrow_terminal_source_key("mcp:other") == "mcp:other"
    finally:
        _ipc_task_source_keys.pop(task, None)
    _ipc_task_source_keys[task] = "sidepanel"
    try:
        assert _narrow_terminal_source_key("mcp:http-terminal") == "mcp:http-terminal"
    finally:
        _ipc_task_source_keys.pop(task, None)


# ---------------------------------------------------------------------------
# P2-8: browser_batch keeps non-final read/extract bodies (capped to last 3)
# ---------------------------------------------------------------------------


def test_p2_8_batch_preserves_non_final_read_bodies_capped_to_last_3() -> None:
    assert "fenced_summary" in _BATCH_FENCED_BODY_KEYS
    assert "body" in _BATCH_FENCED_BODY_KEYS

    raw_steps = [
        {"step": 0, "tool": "browser_get_page_text", "ok": True, "result": {"text": "B0"}},
        {"step": 1, "tool": "browser_read_console", "ok": True, "result": {"fenced_summary": "B1", "count": 1}},
        {"step": 2, "tool": "browser_read_network_body", "ok": True, "result": {"body": "B2"}},
        {"step": 3, "tool": "browser_find_text", "ok": True, "result": {"fenced_matches": "B3", "match_count": 2}},
        {"step": 4, "tool": "browser_wait", "ok": True, "result": {"waited": True}},
    ]
    compact_steps, _imgs, trailing = _compact_batch_steps(raw_steps)
    assert compact_steps[0].get("body_omitted") == "capped_to_last_3"
    assert compact_steps[1].get("body_attached") is True
    assert compact_steps[2].get("body_attached") is True
    assert compact_steps[3].get("body_attached") is True
    assert [label for label, _ in trailing] == [
        "step 1 (browser_read_console) fenced_summary",
        "step 2 (browser_read_network_body) body",
        "step 3 (browser_find_text) fenced_matches",
    ]

    blocks = _format_batch_response({"ok": True, "result": {"steps": raw_steps}})
    text = blocks[0].text
    assert "--- step 1 (browser_read_console) fenced_summary ---" in text
    assert "--- step 2 (browser_read_network_body) body ---" in text
    assert "--- step 3 (browser_find_text) fenced_matches ---" in text


# ---------------------------------------------------------------------------
# P3-1 / B4: fetch_live_tab_with_error & upload_image session isolation code
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_p3_1_fetch_live_tab_with_error_and_upload_source_isolation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state = _make_state(tmp_path)
    state.extension_ws = object()  # type: ignore[assignment]

    async def fake_send(*args: Any, **kwargs: Any) -> ToolInvokeResult:
        return ToolInvokeResult(
            request_id="req1",
            ok=False,
            error="Tab 7 belongs to another session",
            error_code="session_isolation_denied",
        )

    monkeypatch.setattr("hub.pipeline.target_stage.send_tool_invoke", fake_send)
    res4 = await fetch_live_tab_with_error(state, 7, source_key="mcp:a")
    assert res4 == (None, None, "Tab 7 belongs to another session", "session_isolation_denied")
    res2 = await fetch_live_tab(state, 7, source_key="mcp:a")
    assert res2 == (None, None)

    # _resolve_upload_source_url via extension error_code
    src_url, err = await _resolve_upload_source_url(
        state, "browser_upload_image", {"source_tab_id": 7}, source_key="mcp:a"
    )
    assert src_url is None
    assert err is not None and err["error_code"] == "session_isolation_denied" and err["denied_policy"] is True

    # _resolve_upload_source_url via router ownership check
    state.tab_router.tab_owners[8] = "mcp:other"
    src_url2, err2 = await _resolve_upload_source_url(
        state, "browser_upload_image", {"source_tab_id": 8}, source_key="mcp:a"
    )
    assert src_url2 is None
    assert err2 is not None and err2["error_code"] == "session_isolation_denied" and err2["denied_policy"] is True


# ---------------------------------------------------------------------------
# P3-2: nonexistent tab error, chrome:// DENY, origin-only current_url, MCP & SKILL
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_p3_2_closed_tab_error_and_chrome_url_deny(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state = _make_state(tmp_path)
    state.extension_ws = object()  # type: ignore[assignment]
    state.tab_router.tab_urls[99] = "https://stale.example.com/"

    async def fake_send_closed(*args: Any, **kwargs: Any) -> ToolInvokeResult:
        return ToolInvokeResult(request_id="r", ok=False, error="No tab with id: 99.")

    monkeypatch.setattr("hub.pipeline.target_stage.send_tool_invoke", fake_send_closed)
    res_closed = await invoke_browser_tool(state, "browser_read_page", {"tab_id": 99}, _force_live_url=True)
    assert res_closed["ok"] is False
    assert "99" in res_closed["error"] and "not found" in res_closed["error"].lower()
    assert 99 not in state.tab_router.tab_urls

    # chrome:// URL still flows through policy DENY
    async def fake_send_chrome(*args: Any, **kwargs: Any) -> ToolInvokeResult:
        return ToolInvokeResult(request_id="r2", ok=True, result={"id": 55}, current_url="chrome://settings")

    monkeypatch.setattr("hub.pipeline.target_stage.send_tool_invoke", fake_send_chrome)
    res_chrome = await invoke_browser_tool(state, "browser_read_page", {"tab_id": 55}, _force_live_url=True)
    assert res_chrome["ok"] is False
    assert res_chrome.get("denied_policy") is True


@pytest.mark.asyncio
async def test_p3_2_result_stage_origin_strips_current_url(tmp_path: Path) -> None:
    state = _make_state(tmp_path)
    ev = PolicyEvaluation(decision=PolicyDecision.ALLOW, reason="ok", risk_level="low", mode=PermissionMode.AUTONOMOUS)
    res_ok = ToolInvokeResult(
        request_id="r1",
        ok=True,
        result={"done": True},
        current_url="https://app.example.com/secret/path?token=supersecret#frag",
    )
    out = await finalize_tool_result(
        state,
        res_ok,
        tool="browser_wait",
        args={"ms": 10},
        source="mcp",
        source_key="mcp:test",
        evaluation=ev,
        host="app.example.com",
        current_url="https://app.example.com/secret/path?token=supersecret#frag",
        pinned_tab_id=1,
        started=0.0,
        url_cache_hit=True,
        active_turn_id=None,
        dispatch_baseline_seq=0,
        local_note="",
        pre_click_shot=None,
        skip_auto_record=True,
        in_batch=False,
    )
    assert out["current_url"] == "https://app.example.com"
    assert "supersecret" not in out["current_url"]

    res_err = ToolInvokeResult(
        request_id="r2",
        ok=False,
        error="boom",
        current_url="https://app.example.com/x?secret=leak",
    )
    out_err = await finalize_tool_result(
        state,
        res_err,
        tool="browser_wait",
        args={"ms": 10},
        source="mcp",
        source_key="mcp:test",
        evaluation=ev,
        host="app.example.com",
        current_url="https://app.example.com/x?secret=leak",
        pinned_tab_id=1,
        started=0.0,
        url_cache_hit=True,
        active_turn_id=None,
        dispatch_baseline_seq=0,
        local_note="",
        pre_click_shot=None,
        skip_auto_record=True,
        in_batch=False,
    )
    assert out_err["current_url"] == "https://app.example.com"
    assert "leak" not in out_err["current_url"]


@pytest.mark.asyncio
async def test_p3_2_mcp_unpacking_schemas_docstrings_and_skill(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state = _make_state(tmp_path)

    class FakeIPC:
        async def call_tool(self, tool: str, args: dict[str, Any] | None = None, current_url: str | None = None) -> dict[str, Any]:
            if tool == "browser_find_text":
                return {"ok": True, "current_url": "https://a.example.com", "result": {"match_count": 1, "fenced_matches": "<untrusted_web_content>hello</untrusted_web_content>"}}
            if tool == "browser_drag":
                return {"ok": True, "current_url": "https://a.example.com", "result": {"dragged": True, "untrusted_content": "<untrusted_web_content>card</untrusted_web_content>"}}
            return {"ok": True, "result": {}}

    monkeypatch.setattr(mcp_server_mod, "_ipc", FakeIPC())
    ft = await mcp_server_mod.browser_find_text("hello")
    assert "<untrusted_web_content>hello</untrusted_web_content>" in ft
    dr = await mcp_server_mod.browser_drag(start_ref="ref_1", end_ref="ref_2")
    assert "<untrusted_web_content>card</untrusted_web_content>" in dr

    # Full MCP schema & docstrings
    read_tool = mcp_server_mod.mcp._tool_manager._tools["browser_read_page"]
    snap_enum = read_tool.parameters["properties"]["snapshot_mode"]["enum"]
    assert "auto" in snap_enum
    assert "cross-origin" in (mcp_server_mod.browser_read_console.__doc__ or "").lower()
    assert "cross-origin" in (mcp_server_mod.browser_read_network.__doc__ or "").lower()

    # Compact MCP schema & docstrings
    compact = build_compact_mcp_server(state, dispatcher=FakeIPC())
    c_read = compact._tool_manager._tools["browser_read_page"]
    assert "auto" in c_read.parameters["properties"]["snapshot_mode"]["enum"]
    c_inspect = compact._tool_manager._tools["browser_inspect"]
    assert "cross-origin" in (c_inspect.description or "").lower()

    # SKILL.md sync checks
    skill_text = Path(".agents/plugins/antigravity-chrome/skills/antigravity-chrome/SKILL.md").read_text(encoding="utf-8")
    assert "default limit 25" in skill_text
    assert "read|write|clear" in skill_text
    assert "network_preset" in skill_text
    assert "gif|mp4|webm|html" in skill_text
    assert skill_text.index("browser_get_active_tab") < skill_text.index("browser_list_tabs")


# ---------------------------------------------------------------------------
# QA-P1-1: Source scope eviction never drops the newly inserted key & protects sidepanel chats
# ---------------------------------------------------------------------------


def test_qa_p1_1_eviction_never_drops_new_tainted_scope_and_protects_sidepanel() -> None:
    pol = BrowserPolicy(mode=PermissionMode.STRICT)
    pol.record_content_read("https://news.example/", source_key="sidepanel:chat_keep")
    # Fill remaining slots up to MAX_SOURCE_SCOPES with tainted non-sidepanel scopes
    for i in range(MAX_SOURCE_SCOPES - 1):
        pol.record_content_read(f"https://site-{i}.example/", source_key=f"mcp:sess-{i}")
    assert len(pol.sources) == MAX_SOURCE_SCOPES

    # Inserting a new tainted scope must NOT evict the new scope or sidepanel:chat_keep
    pol.record_content_read("https://evil.example/", source_key="mcp:brand-new")
    assert len(pol.sources) == MAX_SOURCE_SCOPES
    assert "mcp:brand-new" in pol.sources
    assert pol.sources["mcp:brand-new"].is_tainted() is True
    assert "evil.example" in pol.sources["mcp:brand-new"].taint.taint_sources
    assert "sidepanel:chat_keep" in pol.sources
    assert "mcp:sess-0" not in pol.sources

    # Even when all existing slots are tainted sidepanel chats, the new scope stays persisted
    pol_sp = BrowserPolicy(mode=PermissionMode.STRICT)
    for i in range(MAX_SOURCE_SCOPES):
        pol_sp.record_content_read(f"https://sp-{i}.example/", source_key=f"sidepanel:chat_{i}")
    pol_sp.record_content_read("https://new.example/", source_key="mcp:after-sp-full")
    assert len(pol_sp.sources) == MAX_SOURCE_SCOPES
    assert "mcp:after-sp-full" in pol_sp.sources
    assert pol_sp.sources["mcp:after-sp-full"].is_tainted() is True


# ---------------------------------------------------------------------------
# QA-P1-2: mcp:http-terminal:<cid> header rotation cannot bypass security controls
# ---------------------------------------------------------------------------


def test_qa_p1_2_terminal_subscopes_share_security_but_isolate_ux(tmp_path: Path) -> None:
    state = _make_state(tmp_path)
    state.config.max_actions_per_minute = 2
    state.rate_limiter.max_events = 2
    state.policy.terminal_mode = PermissionMode.BALANCED
    state.policy.allow_evaluate_js = True

    alpha = "mcp:http-terminal:client-alpha"
    beta = "mcp:http-terminal:client-beta"
    assert security_policy_scope_key(alpha) == HTTP_TERMINAL_SOURCE_KEY
    assert security_policy_scope_key(beta) == HTTP_TERMINAL_SOURCE_KEY
    assert security_policy_scope_key("sidepanel:chat_a") == "sidepanel:chat_a"
    assert security_policy_scope_key("mcp:unique-tok") == "mcp:unique-tok"

    # 1. Taint & lethal trifecta shared across rotated client IDs
    state.policy.record_content_read("https://evil.example/", source_key=alpha)
    state.policy.record_content_read("https://mail.google.com/", source_key=beta)
    ev = state.policy.evaluate(
        "browser_evaluate_js",
        {"expression": "1"},
        current_url="https://app.example.com/",
        source_key=alpha,
    )
    assert ev.decision == PolicyDecision.ASK and "Lethal-trifecta" in ev.reason
    # Unique sidepanel/mcp scopes remain isolated
    assert state.policy.source_state("sidepanel:chat_a").is_tainted() is False
    assert state.policy.source_state("mcp:unique-tok").is_tainted() is False

    # 2. Session grants shared across rotated client IDs
    assert state.policy.grant_host_for_session("docs.example.com", source_key=alpha) is True
    assert "docs.example.com" in state.policy.source_state(beta).session_allowed_hosts

    # 3. Auto-downgrade (threshold=3) shared across rotated client IDs
    assert state.policy.record_block(alpha) is False
    assert state.policy.record_block(alpha) is False
    assert state.policy.record_block(beta) is True
    assert state.policy.terminal_mode == PermissionMode.STRICT

    # 4. record_allow clears shared block counter
    state.policy.terminal_mode = PermissionMode.BALANCED
    assert state.policy.record_block(alpha) is False
    state.policy.record_allow(beta)
    assert state.policy.terminal_consecutive_blocks == 0

    # 5. Rate limiter shared across rotated client IDs (2/min limit hit on 3rd call across beta)
    assert _check_rate_limit(state, tool="browser_click_ref", args={}, source="mcp", source_key=alpha, current_url="https://a.example") is None
    assert _check_rate_limit(state, tool="browser_click_ref", args={}, source="mcp", source_key=alpha, current_url="https://a.example") is None
    limited = _check_rate_limit(state, tool="browser_click_ref", args={}, source="mcp", source_key=beta, current_url="https://a.example")
    assert limited is not None and limited["ok"] is False and "Rate limit exceeded" in limited["error"]

    # 6. UX isolation preserved: loop warnings (even without tab_id), batch nudges, and tab ownership
    stuck = {"page_state": "same"}
    url = "https://app.example.com/board"
    for _ in range(2):
        assert _check_action_loop(state, "browser_click_ref", {"ref_id": "r1"}, stuck, url, source_key=alpha) is None
        assert _check_action_loop(state, "browser_click_ref", {"ref_id": "r1"}, stuck, url, source_key=beta) is None
    assert "Loop detected" in (_check_action_loop(state, "browser_click_ref", {"ref_id": "r1"}, stuck, url, source_key=alpha) or "")
    assert "Loop detected" in (_check_action_loop(state, "browser_click_ref", {"ref_id": "r1"}, stuck, url, source_key=beta) or "")

    assert _record_single_mutation_nudge(state, source_key=alpha, tool="browser_click_ref", tab_id=1, in_batch=False) is None
    assert _record_single_mutation_nudge(state, source_key=beta, tool="browser_click_ref", tab_id=1, in_batch=False) is None
    assert _record_single_mutation_nudge(state, source_key=alpha, tool="browser_click_ref", tab_id=1, in_batch=False) is not None

    state.tab_router.tab_owners[42] = alpha
    assert state.tab_router.is_tab_owned_by_other(42, beta) is True
    assert state.tab_router.is_tab_owned_by_other(42, alpha) is False

    # 7. Rotating 300 client IDs cannot grow policy.sources past 1 shared entry
    before_count = len(state.policy.sources)
    for i in range(300):
        state.policy.source_state(f"mcp:http-terminal:spam-{i}")
    assert len(state.policy.sources) == before_count


# ---------------------------------------------------------------------------
# QA-P1-3 + QA-P2-4: Batch emits trailing bodies alongside snapshot, compacts
# failure payloads (no raw completed_steps leak), and keeps SoM ref_legends
# ---------------------------------------------------------------------------


def test_qa_p1_3_and_p2_4_batch_formatting_and_legend_preservation() -> None:
    # 1. ok=True emits trailing_bodies alongside raw snapshot
    ok_steps = [
        {"step": 0, "tool": "browser_get_page_text", "ok": True, "result": {"text": "BODY_ALPHA"}},
        {"step": 1, "tool": "browser_click_ref", "ok": True, "result": {"clicked": True}},
    ]
    ok_blocks = _format_batch_response(
        {"ok": True, "result": {"steps_completed": 2, "steps": ok_steps, "snapshot": {"snapshot": "SNAP_FINAL"}}}
    )
    ok_text = ok_blocks[0].text
    assert "SNAP_FINAL" in ok_text
    assert "BODY_ALPHA" in ok_text
    assert "--- step 0 (browser_get_page_text) text ---" in ok_text

    # 2. ok=False drops raw completed_steps (no huge base64 leak) and emits trailing_bodies
    huge_b64 = "A" * 2048
    fail_steps = [
        {
            "step": 0,
            "tool": "browser_take_screenshot",
            "ok": True,
            "result": {"image_base64": huge_b64, "mime_type": "image/png", "ref_legend": "LEGEND_KEEP"},
        },
        {"step": 1, "tool": "browser_get_page_text", "ok": True, "result": {"text": "BODY_BEFORE_FAIL"}},
        {"step": 2, "tool": "browser_click_ref", "ok": False, "error": "stale ref"},
    ]
    fail_blocks = _format_batch_response(
        {
            "ok": False,
            "error": "Batch stopped at step 2",
            "steps": fail_steps,
            "completed_steps": fail_steps,
            "recovery_snapshot": {"snapshot": "REC_SNAP"},
        }
    )
    fail_text = fail_blocks[0].text
    assert "completed_steps" not in fail_text
    assert huge_b64 not in fail_text
    assert "REC_SNAP" in fail_text
    assert "LEGEND_KEEP" in fail_text
    assert "BODY_BEFORE_FAIL" in fail_text
    fail_header = json.loads(fail_text.split("\n\n", 1)[0])
    assert fail_header["steps_completed"] == 3
    assert fail_header["steps"][0]["image_attached"] is True
    assert fail_header["steps"][0]["body_attached"] is True
    assert len(fail_blocks) == 2 and fail_blocks[1].data == huge_b64

    # 3. Kept SoM screenshot ref_legend is exempt from _BATCH_MAX_BODIES=3 eviction; dropped screenshot legend is not
    som_steps = [
        {"step": 0, "tool": "browser_take_screenshot", "ok": True, "result": {"image_base64": "OLD_IMG", "ref_legend": "DROP_LEG"}},
        {"step": 1, "tool": "browser_take_screenshot", "ok": True, "result": {"image_base64": "KEEP_IMG_1", "ref_legend": "KEEP_LEG_1"}},
        {"step": 2, "tool": "browser_take_screenshot", "ok": True, "result": {"image_base64": "KEEP_IMG_2", "untrusted_content": "KEEP_LEG_2"}},
        {"step": 3, "tool": "browser_get_page_text", "ok": True, "result": {"text": "B1"}},
        {"step": 4, "tool": "browser_read_console", "ok": True, "result": {"fenced_summary": "B2"}},
        {"step": 5, "tool": "browser_read_network_body", "ok": True, "result": {"body": "B3"}},
    ]
    compact_steps, imgs, trailing = _compact_batch_steps(som_steps)
    labels = [lbl for lbl, _ in trailing]
    assert len(imgs) == 2 and [b for b, _ in imgs] == ["KEEP_IMG_1", "KEEP_IMG_2"]
    assert compact_steps[0].get("image_omitted") == "capped_to_last_2"
    assert compact_steps[0].get("body_omitted") == "image_omitted"
    assert "step 0 (browser_take_screenshot) ref_legend" not in labels
    assert "step 1 (browser_take_screenshot) ref_legend" in labels
    assert "step 2 (browser_take_screenshot) untrusted_content" in labels
    assert "step 3 (browser_get_page_text) text" in labels
    assert "step 4 (browser_read_console) fenced_summary" in labels
    assert "step 5 (browser_read_network_body) body" in labels


# ---------------------------------------------------------------------------
# QA-P2-5: _handle_batch narrows terminal source key for tab URL resolution
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_qa_p2_5_batch_narrows_terminal_subscope_and_counts_block_on_base(tmp_path: Path) -> None:
    state = _make_state(tmp_path)
    state.policy.terminal_mode = PermissionMode.BALANCED
    seen_resolve_keys: list[str | None] = []

    async def fake_resolve_tab_url(tab_id: int | None, *, source_key: str | None = None, **kwargs: Any) -> tuple[str | None, bool]:
        seen_resolve_keys.append(source_key)
        return "https://app.example.com/", True

    async def fake_invoke(**kwargs: Any) -> dict[str, Any]:
        return {"ok": True, "result": {"waited": True}, "current_url": "https://app.example.com/"}

    state._resolve_tab_url = fake_resolve_tab_url  # type: ignore[method-assign]
    task = asyncio.current_task()
    assert task is not None
    _ipc_task_source_keys[task] = "mcp:http-terminal:cid_batch"
    try:
        res_ok = await _handle_batch(
            state,
            {"actions": [{"tool": "browser_wait", "args": {"ms": 10}}], "return_snapshot": True},
            "mcp",
            0.0,
            client_session=state.terminal_mcp_token,
            invoke_fn=fake_invoke,
        )
        assert res_ok["ok"] is True
        assert seen_resolve_keys == ["mcp:http-terminal:cid_batch"]

        res_bad = await _handle_batch(
            state,
            {"actions": [{"tool": "browser_evaluate_js", "args": {"expression": "1"}}]},
            "mcp",
            0.0,
            client_session=state.terminal_mcp_token,
            invoke_fn=fake_invoke,
        )
        assert res_bad["ok"] is False and res_bad["denied_policy"] is True
        assert state.policy.terminal_consecutive_blocks_by_scope.get(HTTP_TERMINAL_SOURCE_KEY) == 1
        assert "mcp:http-terminal:cid_batch" not in state.policy.terminal_consecutive_blocks_by_scope
    finally:
        _ipc_task_source_keys.pop(task, None)


# ---------------------------------------------------------------------------
# QA-P2-8: Oversized non-dict entry truncation & [:50] slice metadata
# ---------------------------------------------------------------------------


def test_qa_p2_8_serializer_and_slice_truncation_metadata(tmp_path: Path) -> None:
    state = _make_state(tmp_path)

    serialized, omitted = _serialize_bounded_json_list(["x" * 30_000], 24_000)
    assert omitted == 0
    assert '"_entry_truncated":true' in serialized
    parsed = json.loads(serialized)
    assert parsed[0]["_entry_truncated"] is True

    out_fe_big = sanitize_tool_output(
        state.policy,
        "browser_find_elements",
        {"matches": ["y" * 30_000]},
        "https://docs.example.com/",
    )
    assert out_fe_big["truncated"] is True
    assert out_fe_big["total_entries"] == 1

    out_ft_budget = sanitize_tool_output(
        state.policy,
        "browser_find_text",
        {"matches": [f"hit {i} " + ("y" * 550) for i in range(50)], "query": "y"},
        "https://docs.example.com/",
    )
    assert out_ft_budget["truncated"] is True
    assert out_ft_budget["omitted_entries"] > 0
    assert out_ft_budget["total_entries"] == 50

    out_ft_slice = sanitize_tool_output(
        state.policy,
        "browser_find_text",
        {"matches": [f"hit {i}" for i in range(60)], "query": "hit"},
        "https://docs.example.com/",
    )
    assert out_ft_slice["truncated"] is True
    assert out_ft_slice["match_count"] == 50
    assert out_ft_slice["omitted_entries"] == 10
    assert out_ft_slice["total_entries"] == 60

    out_dl_slice = sanitize_tool_output(
        state.policy,
        "browser_downloads",
        {"downloads": [{"id": i, "filename": f"/tmp/f{i}.txt", "state": "complete"} for i in range(60)]},
        "https://docs.example.com/",
    )
    assert len(out_dl_slice["downloads"]) == 50
    assert out_dl_slice["truncated"] is True
    assert out_dl_slice["omitted_entries"] == 10
    assert out_dl_slice["total_entries"] == 60


# ---------------------------------------------------------------------------
# T1: screenshot_unchanged omits duplicate ImageContent when unannotated & unsaved
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_t1_screenshot_unchanged_omits_duplicate_image_content(monkeypatch: pytest.MonkeyPatch) -> None:
    def _make_resp(*, annotated: bool = False, saved_path: str | None = None) -> dict[str, Any]:
        res: dict[str, Any] = {
            "image_base64": "DUP_IMG_B64",
            "mime_type": "image/jpeg",
            "screenshot_unchanged": True,
            "unchanged_hint": "Frame is visually identical",
        }
        if annotated:
            res["annotated"] = True
        if saved_path:
            res["saved_path"] = saved_path
        return {"ok": True, "current_url": "https://a.example.com", "result": res}

    class FakeIPC:
        def __init__(self, resp: dict[str, Any]) -> None:
            self.resp = resp

        async def call_tool(self, tool: str, args: dict[str, Any] | None = None, current_url: str | None = None) -> dict[str, Any]:
            return self.resp

    # Full MCP wrapper
    monkeypatch.setattr(mcp_server_mod, "_ipc", FakeIPC(_make_resp()))
    blocks = await mcp_server_mod.browser_take_screenshot()
    assert len(blocks) == 1
    meta = json.loads(blocks[0].text)
    assert meta["screenshot_unchanged"] is True and meta["image_omitted"] == "screenshot_unchanged"

    monkeypatch.setattr(mcp_server_mod, "_ipc", FakeIPC(_make_resp(annotated=True)))
    assert len(await mcp_server_mod.browser_take_screenshot(annotate_refs=True)) == 2
    monkeypatch.setattr(mcp_server_mod, "_ipc", FakeIPC(_make_resp(saved_path="/tmp/s.jpg")))
    assert len(await mcp_server_mod.browser_take_screenshot(save_to_disk=True)) == 2

    # Compact MCP formatter
    c_blocks = _format_screenshot_blocks(_make_resp(), is_zoom=False)
    assert len(c_blocks) == 1
    c_meta = json.loads(c_blocks[0].text)
    assert c_meta["screenshot_unchanged"] is True and c_meta["image_omitted"] == "screenshot_unchanged"
    assert len(_format_screenshot_blocks(_make_resp(annotated=True), is_zoom=False)) == 2
    assert len(_format_screenshot_blocks(_make_resp(saved_path="/tmp/s.jpg"), is_zoom=False)) == 2
