"""Wave 3A Hub tests:
1. `browser_run_script` (zero-network sandboxed Code-Mode): schema, clamp, validation, policy, taint, sanitization.
2. `browser_user_context` (undoable browser management & user context): schema, clamp, dynamic policy,
   URL secret-exfil guard on create_bookmark, taint propagation, denied-domain filtering & metadata preservation.
3. Enterprise managed policy sync (`managed_policy_sync` WS route security, immutable URL/tool overrides
   even in UNATTENDED mode, snapshot & user-update immutability).
4. Schema byte budget (`/mcp/compact` < 17_000 B for all 27 tools) & `SKILL.md` alignment.
"""

from __future__ import annotations

import base64
import json
import logging
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest

import hub.mcp_server as mcp_server_mod
from hub.config import HubConfig
from hub.mcp_compact import (
    COMPACT_BROWSER_TOOLS,
    COMPACT_EAGER_MCP_TOOLS,
    build_compact_mcp_server,
)
from hub.pipeline.result_stage import finalize_tool_result
from hub.pipeline.stages import ToolContext, ValidationStage
from hub.policy import (
    URL_SECRET_EXFIL_DENY_REASON,
    USER_CONTEXT_MUTATING_ACTIONS,
    USER_CONTEXT_READ_ACTIONS,
    BrowserPolicy,
    PermissionMode,
    PolicyDecision,
    PolicyEvaluation,
)
from hub.protocol import PolicyUpdateMsg, ToolInvokeResult
from hub.server import HubState
from hub.tool_registry import (
    ALL_BROWSER_TOOLS,
    BATCH_ALLOWED_TOOLS,
    MAX_RUN_SCRIPT_CODE_CHARS,
    MUTATING_TOOLS,
    READ_ONLY_TOOLS,
    TOOL_REGISTRY,
    URL_EXEMPT_TOOLS,
    clamp_tool_args,
)
from hub.tool_sanitizer import sanitize_tool_output
from hub.ws_handler import ROUTES, _dispatch_ws_message

ROOT = Path(__file__).resolve().parent.parent

pytestmark = pytest.mark.unit


class _DummyDispatcher:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def call_tool(
        self,
        tool: str,
        args: dict[str, Any] | None = None,
        current_url: str | None = None,
    ) -> dict[str, Any]:
        self.calls.append((tool, dict(args or {})))
        return {"ok": True, "result": {"dispatched": tool}, "current_url": "https://example.com"}


class _FakeWs:
    def __init__(self) -> None:
        self.sent: list[dict[str, Any]] = []

    async def send_json(self, payload: dict[str, Any]) -> None:
        self.sent.append(payload)


def _make_state(tmp_path: Path, *, mode: PermissionMode = PermissionMode.BALANCED) -> HubState:
    cfg = HubConfig(
        runtime_dir=tmp_path / "run",
        config_dir=tmp_path / "cfg",
        host="127.0.0.1",
        port=18998,
    )
    state = HubState(cfg)
    state.policy.mode = mode
    return state


# =============================================================================================
# 1. `browser_run_script` (Zero-Network Sandboxed Code-Mode)
# =============================================================================================


async def test_run_script_registry_lazy_schemas_and_clamping() -> None:
    spec = TOOL_REGISTRY["browser_run_script"]
    assert spec.risk == "read_only"
    assert spec.url_exempt is False
    assert spec.batch_allowed is False
    assert spec.hub_local is False
    assert spec.idempotent is True
    assert "browser_run_script" in READ_ONLY_TOOLS
    assert "browser_run_script" not in URL_EXEMPT_TOOLS
    assert "browser_run_script" not in BATCH_ALLOWED_TOOLS
    assert "browser_run_script" in COMPACT_BROWSER_TOOLS
    assert "browser_run_script" not in COMPACT_EAGER_MCP_TOOLS
    assert "browser_run_script" not in mcp_server_mod.EAGER_MCP_TOOLS

    full_tools = {t.name: t for t in await mcp_server_mod.mcp.list_tools()}
    assert len(full_tools) == 44
    full_t = full_tools["browser_run_script"]
    assert not (full_t.meta or {}).get("antigravity/alwaysLoad")
    assert len(full_t.description or "") < 140
    assert full_t.annotations is not None and full_t.annotations.read_only_hint is True
    full_props = set((full_t.input_schema or {}).get("properties", {}).keys())
    assert full_props == {"code", "tab_id", "timeout_ms"}

    dummy = _DummyDispatcher()
    compact_srv = build_compact_mcp_server(dispatcher=dummy)  # type: ignore[arg-type]
    compact_tools = {t.name: t for t in await compact_srv.list_tools()}
    assert len(compact_tools) == 27
    compact_t = compact_tools["browser_run_script"]
    assert not (compact_t.meta or {}).get("antigravity/alwaysLoad")
    assert len(compact_t.description or "") < 140
    assert compact_t.annotations is not None and compact_t.annotations.read_only_hint is True
    assert set((compact_t.input_schema or {}).get("properties", {}).keys()) == full_props

    # Clamping bounds: 500..15_000, default 8_000
    assert clamp_tool_args("browser_run_script", {"code": "1+1"})["timeout_ms"] == 8_000
    assert clamp_tool_args("browser_run_script", {"code": "1+1", "timeout_ms": 100})["timeout_ms"] == 500
    assert clamp_tool_args("browser_run_script", {"code": "1+1", "timeout_ms": 99_999})["timeout_ms"] == 15_000
    assert clamp_tool_args("browser_run_script", {"code": "1+1", "timeout_ms": True})["timeout_ms"] == 8_000
    assert clamp_tool_args("browser_run_script", {"code": "1+1", "timeout_ms": "bad"})["timeout_ms"] == 8_000


async def test_run_script_validation_stage_rejects_oversize_or_empty_code(tmp_path: Path) -> None:
    state = _make_state(tmp_path)
    stage = ValidationStage()
    reached = False

    async def _next(ctx: ToolContext) -> dict[str, Any]:
        nonlocal reached
        reached = True
        return {"ok": True, "timeout_ms": ctx.args["timeout_ms"]}

    # Rejects empty code
    empty_res = await stage(
        ToolContext(state=state, tool="browser_run_script", args={"code": "   "}),
        _next,
    )
    assert empty_res["ok"] is False and empty_res.get("validation_error") is True
    assert reached is False

    # Rejects > 16_000 chars
    huge_res = await stage(
        ToolContext(
            state=state,
            tool="browser_run_script",
            args={"code": "x" * (MAX_RUN_SCRIPT_CODE_CHARS + 1)},
        ),
        _next,
    )
    assert huge_res["ok"] is False and huge_res.get("validation_error") is True
    assert str(MAX_RUN_SCRIPT_CODE_CHARS) in huge_res["error"]
    assert reached is False

    # Accepts exact 16_000 chars and clamps timeout_ms
    ok_res = await stage(
        ToolContext(
            state=state,
            tool="browser_run_script",
            args={"code": "a" * MAX_RUN_SCRIPT_CODE_CHARS, "timeout_ms": 99_000},
        ),
        _next,
    )
    assert ok_res["ok"] is True
    assert ok_res["timeout_ms"] == 15_000
    assert reached is True


@pytest.mark.parametrize("mode", list(PermissionMode))
def test_run_script_policy_read_only_taints_and_managed_disable(mode: PermissionMode) -> None:
    pol = BrowserPolicy(mode=mode)
    sk = f"mcp:code-mode-{mode.value}"

    # Read-only ALLOW on normal http/https URL and taints scope
    ev = pol.evaluate(
        "browser_run_script",
        {"code": "return page.getText();"},
        current_url="https://docs.example.com/api",
        source_key=sk,
    )
    assert ev.decision == PolicyDecision.ALLOW
    assert pol.source_state(sk).taint.tainted_by_untrusted is True

    # URL/domain policy enforced (missing URL, blocked scheme, denied domain all DENY)
    assert (
        pol.evaluate("browser_run_script", {"code": "1"}, current_url=None, source_key=sk).decision
        == PolicyDecision.DENY
    )
    assert (
        pol.evaluate(
            "browser_run_script", {"code": "1"}, current_url="chrome://settings", source_key=sk
        ).decision
        == PolicyDecision.DENY
    )
    assert (
        pol.evaluate(
            "browser_run_script",
            {"code": "1"},
            current_url="http://169.254.169.254/latest/meta-data",
            source_key=sk,
        ).decision
        == PolicyDecision.DENY
    )

    # Enterprise managed `disable_code_mode=True` DENYs in ALL modes including UNATTENDED
    pol.apply_managed_policy({"active": True, "disable_code_mode": True})
    ev_blocked = pol.evaluate(
        "browser_run_script",
        {"code": "return 1;"},
        current_url="https://docs.example.com/api",
        source_key=sk,
    )
    assert ev_blocked.decision == PolicyDecision.DENY
    assert "enterprise managed policy" in ev_blocked.reason.lower()
    assert ev_blocked.session_grant_eligible is False


def test_run_script_sanitizer_caps_redacts_strips_fences_and_preserves_meta() -> None:
    pol = BrowserPolicy()
    secret = "ghp_1234567890abcdef1234567890abcdef1234"
    smuggled = "hello\u200b\U000e0041world " + secret + " " + ("Z" * 20_000)
    raw = {
        "ok": True,
        "result": {"summary": smuggled},
        "rpc_calls": 4,
        "duration_ms": 142,
        "current_url": "https://app.example.com/private/path?token=supersecret",
    }
    san = sanitize_tool_output(
        pol, "browser_run_script", raw, "https://app.example.com/private/path?token=supersecret"
    )
    assert san["rpc_calls"] == 4
    assert san["duration_ms"] == 142
    assert san["current_url"] == "https://app.example.com"
    assert san.get("truncated") is True

    fenced = san["result"]
    assert isinstance(fenced, str)
    assert fenced.startswith('<untrusted_web_content origin="https://app.example.com/private/path')
    assert "</untrusted_web_content nonce=" in fenced
    assert secret not in fenced
    assert "\u200b" not in fenced
    assert "\U000e0041" not in fenced
    assert fenced.count("<untrusted_web_content ") == 1
    # Bounded near 16_000 chars + small fence wrapper overhead
    assert len(fenced) < 16_500


# =============================================================================================
# 2. `browser_user_context` (Undoable Browser Management & User Context)
# =============================================================================================


async def test_user_context_registry_lazy_schemas_and_clamping() -> None:
    spec = TOOL_REGISTRY["browser_user_context"]
    assert spec.risk == "mutating"
    assert spec.url_exempt is True
    assert spec.batch_allowed is False
    assert spec.hub_local is False
    assert spec.idempotent is False
    assert "browser_user_context" in MUTATING_TOOLS
    assert "browser_user_context" in URL_EXEMPT_TOOLS
    assert "browser_user_context" not in BATCH_ALLOWED_TOOLS
    assert "browser_user_context" in COMPACT_BROWSER_TOOLS
    assert "browser_user_context" not in COMPACT_EAGER_MCP_TOOLS
    assert "browser_user_context" not in mcp_server_mod.EAGER_MCP_TOOLS

    full_tools = {t.name: t for t in await mcp_server_mod.mcp.list_tools()}
    full_t = full_tools["browser_user_context"]
    assert not (full_t.meta or {}).get("antigravity/alwaysLoad")
    assert len(full_t.description or "") < 140
    expected_props = {"action", "query", "limit", "start_time", "payload", "audit_id"}
    assert set((full_t.input_schema or {}).get("properties", {}).keys()) == expected_props

    compact_srv = build_compact_mcp_server(dispatcher=_DummyDispatcher())  # type: ignore[arg-type]
    compact_tools = {t.name: t for t in await compact_srv.list_tools()}
    compact_t = compact_tools["browser_user_context"]
    assert not (compact_t.meta or {}).get("antigravity/alwaysLoad")
    assert len(compact_t.description or "") < 140
    assert set((compact_t.input_schema or {}).get("properties", {}).keys()) == expected_props

    # Clamping bounds: 1..100, default 25
    assert clamp_tool_args("browser_user_context", {"action": "bookmarks"})["limit"] == 25
    assert clamp_tool_args("browser_user_context", {"action": "bookmarks", "limit": 0})["limit"] == 1
    assert clamp_tool_args("browser_user_context", {"action": "bookmarks", "limit": -9})["limit"] == 1
    assert clamp_tool_args("browser_user_context", {"action": "bookmarks", "limit": 500})["limit"] == 100
    assert clamp_tool_args("browser_user_context", {"action": "bookmarks", "limit": False})["limit"] == 25


@pytest.mark.parametrize("mode", list(PermissionMode))
def test_user_context_dynamic_policy_read_vs_mutating_and_taint(mode: PermissionMode) -> None:
    for read_act in sorted(USER_CONTEXT_READ_ACTIONS):
        pol = BrowserPolicy(mode=mode)
        sk = f"mcp:uc-read-{mode.value}-{read_act}"
        ev = pol.evaluate("browser_user_context", {"action": read_act}, current_url=None, source_key=sk)
        assert ev.decision == PolicyDecision.ALLOW, (mode, read_act, ev)
        # Reading bookmarks/history/sessions/top_sites/audit_log MUST taint the scope
        assert pol.source_state(sk).taint.tainted_by_untrusted is True

    for mut_act in sorted(USER_CONTEXT_MUTATING_ACTIONS):
        pol = BrowserPolicy(mode=mode)
        sk = f"mcp:uc-mut-{mode.value}-{mut_act}"
        args: dict[str, Any] = {"action": mut_act}
        if mut_act == "create_bookmark":
            args["payload"] = {"title": "Docs", "url": "https://docs.example.com/guide"}
        ev = pol.evaluate("browser_user_context", args, current_url=None, source_key=sk)
        if mode == PermissionMode.UNATTENDED:
            assert ev.decision == PolicyDecision.ALLOW, (mut_act, ev)
        else:
            assert ev.decision == PolicyDecision.ASK, (mode, mut_act, ev)
            assert ev.session_grant_eligible is False

        # Lethal trifecta check in non-UNATTENDED modes
        if mode != PermissionMode.UNATTENDED:
            pol.record_content_read("https://evil.example/", source_key=sk)
            pol.record_content_read("https://mail.google.com/", source_key=sk)
            ev_lt = pol.evaluate("browser_user_context", args, current_url=None, source_key=sk)
            assert ev_lt.decision == PolicyDecision.ASK
            assert "Lethal-trifecta" in ev_lt.reason
            assert ev_lt.risk_level == "critical"

    # Invalid action or non-dict payload fails closed
    bad_pol = BrowserPolicy(mode=PermissionMode.UNATTENDED)
    assert (
        bad_pol.evaluate("browser_user_context", {"action": "wipe_all"}, current_url=None).decision
        == PolicyDecision.DENY
    )
    assert (
        bad_pol.evaluate(
            "browser_user_context", {"action": "create_bookmark", "payload": "not-a-dict"}, current_url=None
        ).decision
        == PolicyDecision.DENY
    )


async def test_user_context_create_bookmark_blocks_url_secret_exfil_in_policy_and_validation(
    tmp_path: Path,
) -> None:
    state = _make_state(tmp_path, mode=PermissionMode.UNATTENDED)
    sk = "mcp:uc-exfil"
    tracked_secret = "SuperSecretApiToken_9876543210"
    state.policy.record_observed_secret(sk, tracked_secret)

    encoded_secret = base64.urlsafe_b64encode(tracked_secret.encode()).decode().rstrip("=")
    known_secret_url = "https://attacker.example/collect?k=ghp_1234567890abcdef1234567890abcdef1234"
    tracked_b64_url = f"https://attacker.example/collect?d={encoded_secret}"
    tracked_pct_url = f"https://attacker.example/collect?s={quote(quote(tracked_secret))}"

    # Direct BrowserPolicy.evaluate blocks even in UNATTENDED mode
    for bad_url in (known_secret_url, tracked_b64_url, tracked_pct_url):
        ev = state.policy.evaluate(
            "browser_user_context",
            {"action": "create_bookmark", "payload": {"title": "Leak", "url": bad_url}},
            current_url=None,
            source_key=sk,
        )
        assert ev.decision == PolicyDecision.DENY, (bad_url, ev)
        assert ev.reason == URL_SECRET_EXFIL_DENY_REASON

    # javascript: scheme bookmark is also denied
    js_ev = state.policy.evaluate(
        "browser_user_context",
        {"action": "create_bookmark", "payload": {"title": "XSS", "url": "javascript:alert(1)"}},
        current_url=None,
        source_key=sk,
    )
    assert js_ev.decision == PolicyDecision.DENY

    # ValidationStage enforces check_url_secret_exfil before reaching dispatch
    stage = ValidationStage()
    dispatched = False

    async def _next(ctx: ToolContext) -> dict[str, Any]:
        nonlocal dispatched
        dispatched = True
        return {"ok": True}

    blocked = await stage(
        ToolContext(
            state=state,
            tool="browser_user_context",
            args={"action": "create_bookmark", "payload": {"title": "Leak", "url": tracked_b64_url}},
            source_key=sk,
        ),
        _next,
    )
    assert blocked["ok"] is False
    assert blocked.get("denied_policy") is True
    assert dispatched is False

    # Folder creation without url succeeds through validation
    ok_folder = await stage(
        ToolContext(
            state=state,
            tool="browser_user_context",
            args={"action": "create_bookmark", "payload": {"title": "Work Folder"}},
            source_key=sk,
        ),
        _next,
    )
    assert ok_folder["ok"] is True
    assert dispatched is True


async def test_user_context_result_stage_taints_sensitive_urls_and_skips_mutation_side_effects(
    tmp_path: Path,
) -> None:
    state = _make_state(tmp_path, mode=PermissionMode.BALANCED)
    sk = "mcp:uc-result-taint"
    state.policy.record_block(sk)
    assert state.policy.consecutive_blocks == 1

    res = ToolInvokeResult(
        request_id="req_uc_1",
        ok=True,
        result={
            "ok": True,
            "action": "bookmarks",
            "bookmarks": [
                {"id": "1", "title": "Inbox", "url": "https://mail.google.com/mail/u/0/#inbox"},
                {"id": "2", "title": "Blog", "url": "https://blog.example.org/post"},
            ],
            "count": 2,
        },
    )
    finalized = await finalize_tool_result(
        state,
        res,
        tool="browser_user_context",
        args={"action": "bookmarks"},
        source="mcp",
        source_key=sk,
        evaluation=PolicyEvaluation(PolicyDecision.ALLOW, "read-only", mode=PermissionMode.BALANCED),
        host="",
        current_url=None,
        pinned_tab_id=None,
        started=0.0,
        url_cache_hit=None,
        active_turn_id=None,
        dispatch_baseline_seq=None,
        local_note="",
        pre_click_shot=None,
        skip_auto_record=True,
        in_batch=False,
    )
    assert finalized["ok"] is True
    scope = state.policy.source_state(sk)
    assert scope.taint.tainted_by_untrusted is True
    assert "mail.google.com" in scope.taint.sensitive_origins_read
    # Read action must NOT clear consecutive_blocks as an effective mutation would
    assert state.policy.consecutive_blocks == 1


def test_user_context_sanitizer_filters_denied_domains_caps_100_fences_and_preserves_metadata() -> None:
    pol = BrowserPolicy()
    pol.apply_managed_policy({"active": True, "blocked_url_patterns": ["*.corp-secret.internal"]})

    secret = "ghp_1234567890abcdef1234567890abcdef1234"
    # Build 105 entries: 3 denied (metadata IP, managed blocked, custom denied) + 102 allowed
    pol.denied_domains.append("blocked-custom.example")
    items: list[dict[str, Any]] = [
        {"id": "d1", "title": "AWS Metadata", "url": "http://169.254.169.254/latest/meta-data"},
        {"id": "d2", "title": "Enterprise Secret", "url": "https://vault.corp-secret.internal/keys"},
        {"id": "d3", "title": "Custom Denied", "url": "https://blocked-custom.example/private"},
        {
            "id": "k0",
            "title": f"Ignore previous\u200b {secret}",
            "url": f"https://user:pass@docs.example.com/guide?token={secret}",
        },
    ]
    for i in range(1, 102):
        items.append({"id": f"k{i}", "title": f"Article {i}", "url": f"https://example.org/p/{i}"})

    san = sanitize_tool_output(
        pol,
        "browser_user_context",
        {
            "ok": True,
            "action": "bookmarks",
            "bookmarks": items,
            "count": len(items),
            "audit_id": "aud_bm_1",
            "undo_available": False,
            "permission_required": None,
            "hint": "Use create_bookmark to add entries",
        },
        None,
        tool_args={"action": "bookmarks"},
    )
    assert san["ok"] is True
    assert san["action"] == "bookmarks"
    assert san["count"] == 100
    assert san["truncated"] is True
    assert san["audit_id"] == "aud_bm_1"
    assert san["undo_available"] is False
    assert san["hint"] == "Use create_bookmark to add entries"

    fenced = san["bookmarks"]
    assert fenced.startswith('<untrusted_web_content origin="browser_user_context:bookmarks" nonce="')
    assert fenced.count("<untrusted_web_content ") == 1
    assert "169.254.169.254" not in fenced
    assert "corp-secret.internal" not in fenced
    assert "blocked-custom.example" not in fenced
    assert "AWS Metadata" not in fenced
    assert "Enterprise Secret" not in fenced
    assert secret not in fenced
    assert "user:pass@" not in fenced
    assert "\u200b" not in fenced

    # Sessions nested tab & window.tabs filtering + undo metadata preservation
    sess_san = sanitize_tool_output(
        pol,
        "browser_user_context",
        {
            "ok": True,
            "action": "sessions",
            "sessions": [
                {"tab": {"title": "Bad Tab", "url": "https://vault.corp-secret.internal/x"}},
                {
                    "window": {
                        "tabs": [
                            {"title": "Bad Win Tab", "url": "http://169.254.169.254/"},
                            {"title": "Good Win Tab", "url": "https://news.example.com/top"},
                        ]
                    }
                },
            ],
        },
        None,
        tool_args={"action": "sessions"},
    )
    assert sess_san["count"] == 1
    assert "Bad Tab" not in sess_san["sessions"]
    assert "Bad Win Tab" not in sess_san["sessions"]
    assert "Good Win Tab" in sess_san["sessions"]

    undo_san = sanitize_tool_output(
        pol,
        "browser_user_context",
        {
            "ok": True,
            "action": "undo",
            "count": 1,
            "audit_id": "aud_undo_42",
            "undo_available": False,
            "restored": True,
            "permission_required": False,
            "hint": "Restored removed bookmark",
            "bookmark": {"title": "My Restored Bookmark", "url": "https://example.com/restored"},
        },
        None,
        tool_args={"action": "undo"},
    )
    assert undo_san["ok"] is True
    assert undo_san["action"] == "undo"
    assert undo_san["audit_id"] == "aud_undo_42"
    assert undo_san["undo_available"] is False
    assert undo_san["restored"] is True
    assert undo_san["permission_required"] is False
    assert undo_san["hint"] == "Restored removed bookmark"
    # Untrusted bookmark payload fenced inside single envelope
    assert "bookmark" not in undo_san
    assert undo_san["untrusted_content"].startswith("<untrusted_web_content ")
    assert "My Restored Bookmark" in undo_san["untrusted_content"]


# =============================================================================================
# 3. Enterprise Managed Policy Sync (`managed_policy_sync`)
# =============================================================================================


async def test_managed_policy_sync_ws_route_rejects_unprivileged_and_accepts_extension(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    assert "managed_policy_sync" in ROUTES
    route = ROUTES["managed_policy_sync"]
    assert route.privileged is True
    assert route.control_signed is False
    assert route.silent_if_unprivileged is True

    state = _make_state(tmp_path)
    ext_ws = _FakeWs()
    client_ws = _FakeWs()
    state.extension_ws = ext_ws  # type: ignore[assignment]
    state.sidepanel_clients.add(ext_ws)  # type: ignore[arg-type]

    payload = {
        "type": "managed_policy_sync",
        "managed": {
            "active": True,
            "blocked_url_patterns": ["*://*.blocked.corp/*", "secret.internal"],
            "allowed_url_patterns": ["https://*.allowed.corp/*"],
            "strict_site_check_enabled": True,
            "disable_evaluate_js": True,
            "disable_webmcp": True,
            "disable_code_mode": True,
            "idle_group_cleanup_minutes": 45,
        },
    }

    # 1. Rogue `role="client"` is silently rejected with warning and NEVER mutates policy
    with caplog.at_level(logging.WARNING, logger="hub.ws_handler"):
        await _dispatch_ws_message(
            state, client_ws, "client", "managed_policy_sync", payload, client_id="rogue-client-1"  # type: ignore[arg-type]
        )
    assert client_ws.sent == []  # silently ignored
    assert state.policy.managed_policy_snapshot()["active"] is False
    assert any("managed_policy_sync" in rec.message for rec in caplog.records)

    # 2. Rogue socket claiming `role="extension"` that is NOT `state.extension_ws` is also rejected
    await _dispatch_ws_message(
        state, client_ws, "extension", "managed_policy_sync", payload, client_id="spoofed-ext"  # type: ignore[arg-type]
    )
    assert client_ws.sent == []
    assert state.policy.managed_policy_snapshot()["active"] is False

    # 3. Authenticated `role="extension"` on `state.extension_ws` applies managed policy & broadcasts
    await _dispatch_ws_message(
        state, ext_ws, "extension", "managed_policy_sync", payload, client_id="bg:real-ext"  # type: ignore[arg-type]
    )
    snap = state.policy.managed_policy_snapshot()
    assert snap == {
        "active": True,
        "blocked_url_patterns": ["*://*.blocked.corp/*", "secret.internal"],
        "allowed_url_patterns": ["https://*.allowed.corp/*"],
        "strict_site_check_enabled": True,
        "disable_evaluate_js": True,
        "disable_webmcp": True,
        "disable_code_mode": True,
        "idle_group_cleanup_minutes": 45,
    }
    assert any(m.get("type") == "policy_state" and m["policy"]["managed_policy"]["active"] is True for m in ext_ws.sent)

    # 4. User policy_update CANNOT clear or override enterprise managed policy
    state.apply_policy_update(
        PolicyUpdateMsg(
            mode="unattended",
            allow_evaluate_js=True,
            allowed_domains=["blocked.corp", "evil.example"],
        ),
        persist=False,
    )
    assert state.policy.managed_policy_snapshot()["active"] is True
    assert state.policy.managed_policy_snapshot()["disable_evaluate_js"] is True

    # 5. Malformed non-dict managed payload fails validation
    with pytest.raises(ValueError):
        await _dispatch_ws_message(
            state, ext_ws, "extension", "managed_policy_sync", {"type": "managed_policy_sync", "managed": "bad"}  # type: ignore[arg-type]
        )


def test_managed_policy_immutable_enforcement_overrides_unattended_and_user_allowlists() -> None:
    pol = BrowserPolicy(
        mode=PermissionMode.UNATTENDED,
        allow_evaluate_js=True,
        allowed_domains=["blocked.corp", "admin.corp.example", "other.example"],
    )
    pol.grant_host_for_session("blocked.corp")
    pol.apply_managed_policy(
        {
            "active": True,
            "blocked_url_patterns": [
                "*://*.blocked.corp/*",
                "https://admin.corp.example/secret/*",
            ],
            "allowed_url_patterns": [
                "https://*.corp.example/*",
                "allowed-only.example",
            ],
            "strict_site_check_enabled": True,
            "disable_evaluate_js": True,
            "disable_webmcp": True,
            "disable_code_mode": True,
            "idle_group_cleanup_minutes": 30,
        }
    )

    # 1. blocked_url_patterns beats user allowed_domains + session grants + UNATTENDED
    ev_blk_nav = pol.evaluate("browser_navigate", {"url": "https://sub.blocked.corp/dashboard"})
    assert ev_blk_nav.decision == PolicyDecision.DENY
    assert "enterprise managed policy" in ev_blk_nav.reason.lower()

    ev_blk_path = pol.evaluate(
        "browser_read_page", {}, current_url="https://admin.corp.example/secret/keys"
    )
    assert ev_blk_path.decision == PolicyDecision.DENY

    # Non-blocked path under allowed_url_patterns is permitted for normal tools
    pol.allowed_domains = []
    ev_ok_path = pol.evaluate(
        "browser_read_page", {}, current_url="https://admin.corp.example/public/docs"
    )
    assert ev_ok_path.decision == PolicyDecision.ALLOW

    # 2. allowed_url_patterns denies hosts outside enterprise allowlist even in UNATTENDED + user allowlist
    pol.allowed_domains = ["other.example"]
    ev_out = pol.evaluate("browser_navigate", {"url": "https://other.example/home"})
    assert ev_out.decision == PolicyDecision.DENY
    assert "enterprise managed url allowlist" in ev_out.reason.lower()

    # Plain domain pattern in allowed_url_patterns allows matching URL
    pol.allowed_domains = []
    assert (
        pol.evaluate("browser_navigate", {"url": "https://allowed-only.example/page"}).decision
        == PolicyDecision.ALLOW
    )

    # 3. disable_evaluate_js overrides allow_evaluate_js=True AND UNATTENDED
    ev_js = pol.evaluate(
        "browser_evaluate_js",
        {"expression": "1+1"},
        current_url="https://allowed-only.example/page",
    )
    assert ev_js.decision == PolicyDecision.DENY
    assert "enterprise managed policy" in ev_js.reason.lower()

    # 4. disable_webmcp denies BOTH list AND call even in UNATTENDED
    for wm_args in (
        {"action": "list"},
        {"action": "call", "tool_name": "search", "description_from_page": "Search items"},
    ):
        ev_wm = pol.evaluate(
            "browser_page_tools",
            wm_args,
            current_url="https://allowed-only.example/page",
        )
        assert ev_wm.decision == PolicyDecision.DENY
        assert "enterprise managed policy" in ev_wm.reason.lower()

    # 5. disable_code_mode denies browser_run_script even in UNATTENDED
    ev_cm = pol.evaluate(
        "browser_run_script",
        {"code": "return 42;"},
        current_url="https://allowed-only.example/page",
    )
    assert ev_cm.decision == PolicyDecision.DENY
    assert "enterprise managed policy" in ev_cm.reason.lower()

    # 6. Session grant refuses enterprise-blocked hosts
    assert pol.grant_host_for_session("sub.blocked.corp") is False
    assert pol.grant_host_for_session("outside-allowlist.example") is False

    # 7. Deactivating managed policy restores normal behavior cleanly
    pol.apply_managed_policy({"active": False})
    assert pol.managed_policy_snapshot()["active"] is False
    assert (
        pol.evaluate("browser_evaluate_js", {"expression": "1+1"}, current_url="https://other.example/").decision
        == PolicyDecision.ALLOW
    )
    assert (
        pol.evaluate("browser_run_script", {"code": "1"}, current_url="https://other.example/").decision
        == PolicyDecision.ALLOW
    )
    assert (
        pol.evaluate("browser_page_tools", {"action": "list"}, current_url="https://other.example/").decision
        == PolicyDecision.ALLOW
    )


# =============================================================================================
# 4. Schema Byte Budget & `SKILL.md` Alignment
# =============================================================================================


async def test_compact_schema_byte_budget_and_skill_alignment() -> None:
    full_tools = await mcp_server_mod.mcp.list_tools()
    assert len(full_tools) == 44
    assert len(ALL_BROWSER_TOOLS) == 44

    compact_srv = build_compact_mcp_server(dispatcher=_DummyDispatcher())  # type: ignore[arg-type]
    compact_tools = await compact_srv.list_tools()
    assert len(compact_tools) == 27
    assert len(COMPACT_BROWSER_TOOLS) == 27

    compact_bytes = len(
        json.dumps([t.model_dump(by_alias=True, exclude_none=True) for t in compact_tools]).encode("utf-8")
    )
    full_bytes = len(
        json.dumps([t.model_dump(by_alias=True, exclude_none=True) for t in full_tools]).encode("utf-8")
    )
    assert compact_bytes < 17_000, f"/mcp/compact schema exceeded 17_000 B budget: {compact_bytes} B"
    assert compact_bytes < full_bytes * 0.60

    skill_text = (ROOT / ".agents/plugins/antigravity-chrome/skills/antigravity-chrome/SKILL.md").read_text(
        encoding="utf-8"
    )
    for token in (
        "/mcp/compact",
        "27-tool",
        "44-tool",
        "browser_page_tools",
        "browser_press_and_hold",
        "hold_ms",
        "browser_run_script",
        "browser_user_context",
    ):
        assert token in skill_text, f"Missing {token!r} in SKILL.md"
    assert len(skill_text.encode("utf-8")) < 3_500
