"""Composable async tool execution pipeline stages for the Antigravity Chrome Hub.

Provides clean, typed middleware stages (`ValidationStage`, `SiteInstructionMatchStage`)
composed by `ToolPipeline` around a terminal dispatch handler.
"""

from __future__ import annotations

import hashlib
import re
import time
from collections import deque
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

from hub.policy import (
    DEFAULT_SOURCE_KEY,
    MODE_LABELS,
    MUTATING_TOOLS,
    SIDEPANEL_SOURCE_KEY,
    USER_CONTEXT_ALL_ACTIONS,
    USER_CONTEXT_MUTATING_ACTIONS,
    PermissionMode,
    _normalize_origin_str,
    extract_host,
    extract_url_like_strings,
    is_sidepanel_source,
    security_policy_scope_key,
)
from hub.sanitizer import redact_secrets, sanitize_single_line, strip_invisible_smuggling
from hub.tool_registry import (
    ALL_BROWSER_TOOLS,
    MAX_FORM_FIELDS,
    MAX_RUN_SCRIPT_CODE_CHARS,
    clamp_tool_args,
    is_strict_int,
)

# Strip prompt/fence tags inside user-configured site instructions so they can never mimic fences.
_SITE_INSTR_TAG_RE = re.compile(
    r"</?(?:untrusted_web_content|user_site_instructions)\b[^>]*>|\[/?User Site Instructions\]",
    re.IGNORECASE,
)

MAX_MIDTURN_SITE_RULES = 6
MAX_MIDTURN_RULE_CHARS = 600
MAX_MIDTURN_NOTICE_CHARS = 2400

_LOOP_TRACKED_TOOLS = frozenset(
    {
        "browser_click_ref",
        "browser_click_at",
        "browser_press_and_hold",
        "browser_type_text",
        "browser_scroll",
        "browser_select_option",
        "browser_press_key",
    }
)

# T6: how many times in a row the same action must end in the same page state before it is a loop.
# Pressing ArrowDown twice, clicking "Load more" twice or paging through results changes the page,
# so it never counts. The page state is the extension's fingerprint of what the page shows
# (result["page_state"]); without it only URL and scroll position are known, so more repeats are needed.
_LOOP_REPEAT_NO_PROGRESS = 3
_LOOP_REPEAT_UNKNOWN_STATE = 5
_LOOP_REPEAT_FAILED = 3

_BATCH_NUDGE_EXEMPT_MUTATIONS: frozenset[str] = frozenset(
    {
        "browser_batch",
        "browser_recording",
        "browser_tab_group",
        "browser_session_tabs",
        "browser_close_tab",
        "browser_upload_file",
        "browser_upload_image",
        "browser_evaluate_js",
        "browser_page_tools",
        "browser_user_context",
    }
)


_MAX_LOOP_TABS_PER_SCOPE = 32


def _record_single_mutation_nudge(
    state: Any,
    *,
    source_key: str,
    tool: str,
    tab_id: int | None,
    in_batch: bool,
) -> str | None:
    """Track consecutive unbatched mutating turns per (source_key, tab_id) and nudge `browser_batch`."""
    streaks: dict[tuple[str, int | None], int] = getattr(state, "_single_mutation_streak", None)  # type: ignore[assignment]
    if not isinstance(streaks, dict):
        streaks = {}
        state._single_mutation_streak = streaks
    key = (source_key, tab_id)
    if tool == "browser_batch" or in_batch:
        if tab_id is not None:
            streaks.pop(key, None)
        else:
            for k in [existing for existing in streaks if isinstance(existing, tuple) and existing[0] == source_key]:
                streaks.pop(k, None)
        return None
    if tool not in MUTATING_TOOLS or tool in _BATCH_NUDGE_EXEMPT_MUTATIONS:
        return None
    prev = streaks.get(key, 0)
    count = (prev if isinstance(prev, int) else 0) + 1
    streaks.pop(key, None)
    streaks[key] = count
    while len(streaks) > 256:
        streaks.pop(next(iter(streaks)), None)
    if count >= 2:
        return "Tip: chain sequential actions on this tab in 1 browser_batch call to save turns and tokens."
    return None


def _get_tab_loop_deque(
    holder: Any,
    attr: str,
    tab_id: Any,
    *,
    maxlen: int,
) -> deque[Any]:
    mapping = getattr(holder, attr, None)
    if not isinstance(mapping, dict):
        mapping = {}
        setattr(holder, attr, mapping)
    ring = mapping.pop(tab_id, None)
    if not isinstance(ring, deque):
        ring = deque(maxlen=maxlen)
    mapping[tab_id] = ring
    while len(mapping) > _MAX_LOOP_TABS_PER_SCOPE:
        mapping.pop(next(iter(mapping)), None)
    return ring


def _check_action_loop(
    state: Any,
    tool: str,
    args: dict[str, Any],
    result: Any,
    final_url: str | None,
    *,
    ok: bool = True,
    source_key: str | None = None,
    page_state: str | None = None,
) -> str | None:
    """Detect actions repeated with no visible progress, period-2 A->B->A->B cycles, retry spirals,
    and scroll oscillation.

    An action is a loop only when the same action (tool, target, text, tab) is done several times in
    a row and every repeat ends in the same page state (same URL, scroll position and page
    fingerprint), or keeps failing. History is kept per policy source (source_key) and, when an
    explicit integer tab_id is given, isolated per tab_id (bounded to 32 tabs), so parallel callers
    on different tabs never raise false loop warnings for each other. ``page_state`` defaults to
    ``result["page_state"]``.
    """
    raw_tab_id = args.get("tab_id")
    loop_tab_id = int(raw_tab_id) if is_strict_int(raw_tab_id) else None
    policy = getattr(state, "policy", None)
    raw_key = source_key or DEFAULT_SOURCE_KEY
    if policy is not None and hasattr(policy, "source_state"):
        scope = policy.source_state(raw_key)
        sec_key = security_policy_scope_key(raw_key)
        if raw_key != sec_key:
            # Keep UX loop history isolated per sub-scope (e.g. mcp:http-terminal:<cid>)
            # even though security state is shared on the token-bound scope.
            client_key = (raw_key, loop_tab_id)
            ring = _get_tab_loop_deque(scope, "recent_actions_by_client", client_key, maxlen=8)
            scroll_streak = _get_tab_loop_deque(scope, "scroll_streak_by_client", client_key, maxlen=6)
        elif loop_tab_id is not None:
            ring = _get_tab_loop_deque(scope, "recent_actions_by_tab", loop_tab_id, maxlen=8)
            scroll_streak = _get_tab_loop_deque(scope, "scroll_streak_by_tab", loop_tab_id, maxlen=6)
        else:
            ring = scope.recent_actions
            scroll_streak = scope.scroll_streak
    elif loop_tab_id is not None:
        ring = _get_tab_loop_deque(state, "_recent_actions_by_tab", loop_tab_id, maxlen=8)
        scroll_streak = _get_tab_loop_deque(state, "_scroll_streak_by_tab", loop_tab_id, maxlen=6)
    else:
        ring = getattr(state, "_recent_actions", None)
        if ring is None:
            ring = deque(maxlen=8)
            state._recent_actions = ring
        scroll_streak = getattr(state, "_scroll_streak", None)
        if scroll_streak is None:
            scroll_streak = deque(maxlen=6)
            state._scroll_streak = scroll_streak

    if tool == "browser_navigate":
        ring.clear()
        scroll_streak.clear()
        return None
    if tool not in _LOOP_TRACKED_TOOLS:
        return None

    post_url = str(final_url or "")

    # Track scroll net-displacement oscillation (WebArena-Lite's #1 failure mode)
    if tool == "browser_scroll" and ok and isinstance(result, dict):
        mx = int(result.get("moved_x") or 0)
        my = int(result.get("moved_y") or 0)
        scroll_streak.append((post_url, mx, my))
        same_url_scrolls = [(dx, dy) for (u, dx, dy) in scroll_streak if u == post_url]
        if len(same_url_scrolls) >= 3:
            total_abs_y = sum(abs(dy) for _, dy in same_url_scrolls)
            net_y = abs(sum(dy for _, dy in same_url_scrolls))
            total_abs_x = sum(abs(dx) for dx, _ in same_url_scrolls)
            net_x = abs(sum(dx for dx, _ in same_url_scrolls))
            if (total_abs_y >= 400 and net_y < 0.25 * total_abs_y) or (
                total_abs_x >= 400 and net_x < 0.25 * total_abs_x
            ):
                return (
                    f"Scroll oscillation detected: {len(same_url_scrolls)} scrolls moved {total_abs_y or total_abs_x}px "
                    f"back and forth with net progress only {net_y if total_abs_y >= 400 else net_x}px. "
                    "Stop scrolling and call browser_find_elements() or browser_read_page(viewport_only=False) to locate your target."
                )
    elif tool != "browser_scroll":
        scroll_streak.clear()

    if tool == "browser_click_at":
        try:
            bx = int(float(args.get("x", 0)) // 25)
            by = int(float(args.get("y", 0)) // 25)
        except (TypeError, ValueError):
            bx, by = 0, 0
        target_key = f"bucket({bx},{by}):{args.get('coordinate_space', 'normalized_1000')}"
    elif tool == "browser_scroll":
        target_key = (
            f"{args.get('ref_id') or ''}:{args.get('direction') or ''}:"
            f"{args.get('position') or ''}:{args.get('delta_y')}:{args.get('delta_x')}"
        )
    elif tool == "browser_press_key":
        target_key = f"{args.get('key')}:{','.join(args.get('modifiers') or [])}"
    else:
        target_key = str(args.get("ref_id") or args.get("ref_label") or "")

    raw_payload = str(args.get("text") or args.get("value_or_label") or "")
    text_hash = hashlib.sha256(raw_payload.encode("utf-8", errors="ignore")).hexdigest()[:12] if raw_payload else ""
    post_scroll_xy: tuple[int, int] | None = None
    if isinstance(result, dict):
        after = result.get("after")
        if isinstance(after, dict) and isinstance(after.get("y"), (int, float)):
            post_scroll_xy = (int(after.get("x") or 0), int(after["y"]))
    if page_state is None and isinstance(result, dict) and isinstance(result.get("page_state"), str):
        page_state = result["page_state"]
    state_fp = str(page_state)[:64] if ok and page_state else None
    spawned = result.get("spawned_tab") if ok and isinstance(result, dict) else None
    if isinstance(spawned, dict) and spawned.get("tab_id") is not None:
        # A click that opened a new tab made progress even if the page itself did not change
        state_fp = f"{state_fp or ''}|spawned:{spawned.get('tab_id')}"

    action = (tool, target_key, text_hash, args.get("tab_id"))
    entry = (action, (post_url, post_scroll_xy, ok, state_fp))
    ring.append(entry)
    # Same action, same outcome, back to back (this call included): the repeats changed nothing
    run = 0
    for item in reversed(ring):
        if item != entry:
            break
        run += 1
    needed = (
        _LOOP_REPEAT_FAILED if not ok else _LOOP_REPEAT_NO_PROGRESS if state_fp else _LOOP_REPEAT_UNKNOWN_STATE
    )
    if run >= needed:
        if not ok:
            status_note = "and failed every time"
        elif state_fp:
            status_note = "with no visible change on the page (same URL, scroll position and page content)"
        else:
            status_note = "with the same URL and scroll position each time"
        return (
            f"Loop detected: {tool} on {target_key or 'same target'} repeated {run} times in a row "
            f"{status_note}. Change strategy: call browser_read_page() for fresh refs, "
            "take a screenshot/zoom to inspect visual obstructions or modals, or try a different element/container."
        )
    # Period-2 A -> B -> A -> B oscillation cycle detection (same outcomes each time: no net progress)
    if len(ring) >= 4:
        h = list(ring)
        if h[-4] == h[-2] and h[-3] == h[-1] and h[-4] != h[-3]:
            return (
                f"Oscillation loop detected: alternating between {h[-2][0][0]}({h[-2][0][1]}) and {h[-1][0][0]}({h[-1][0][1]}) "
                "with no net progress. Break the cycle by inspecting the full page or taking a screenshot."
            )
    return None


def describe_call_mode(policy: Any, source_key: str) -> str:
    """Plain words for the mode that applies to a call, e.g. "Hands-free (the terminal sessions mode)"."""
    mode = policy.mode_for(source_key)
    label = MODE_LABELS.get(mode, str(getattr(mode, "value", mode)))
    if is_sidepanel_source(source_key):
        return f"{label} (the side-panel mode)"
    if policy.mode_slot(source_key) == "terminal_mode":
        return f"{label} (the terminal sessions mode)"
    return f"{label} (terminal sessions follow the side-panel mode)"


def _format_seconds(value: float) -> str:
    return f"{float(value):g}"


def _side_panel_presence(state: Any) -> bool | None:
    """Whether a side panel page is open right now, as the extension reported it (None: unknown)."""
    value = getattr(state, "sidepanel_open", None)
    return value if isinstance(value, bool) else None


def _approval_timeout_error(
    state: Any, *, subject: str, panel_open: bool | None, mode_desc: str, tail: str = ""
) -> str:
    """The error a caller gets when nobody answered an approval prompt (nobody denied anything)."""
    secs = _format_seconds(state.config.approval_timeout_seconds)
    if panel_open is True:
        panel = "A side panel was open when the Hub asked."
    elif panel_open is False:
        panel = "No side panel was open when the Hub asked."
    else:
        panel = "The Hub could not tell whether a side panel was open when it asked."
    text = (
        f"Nobody answered the approval prompt within {secs} s, so {subject} did not run (approval_timeout). "
        f"{panel} Mode for this call: {mode_desc}."
    )
    return f"{text} {tail}" if tail else text


def _approval_timeout_detail(state: Any, what: str = "") -> str:
    """Audit detail for an approval timeout (a real Deny keeps "User denied ...")."""
    secs = _format_seconds(state.config.approval_timeout_seconds)
    return f"No answer within {secs} s" + (f" ({what})" if what else "")


async def count_policy_block(state: Any, source_key: str, what: str) -> None:
    """Count a refused call toward the safety gate of the mode setting that applied to it.

    Three refusals in a row downgrade that setting (the side-panel mode, or the terminal sessions
    mode while it is set) from Smart auto or Balanced to Ask first; the side panel is told which.
    """
    slot = state.policy.mode_slot(source_key)
    if state.policy.record_block(source_key):
        state._save_persisted_policy()
        which = "the terminal sessions mode" if slot == "terminal_mode" else "mode"
        await state.broadcast_to_ui(
            {
                "type": "policy_state",
                "policy": state.policy_snapshot(),
                "notice": f"Safety gate auto-downgraded {which} to Ask first after 3 consecutive {what} actions.",
                # The extension tightens the user's saved choice for this slot, so restoring saved modes
                # after a new key never undoes the safety gate (extension/lib/mode_memory.js)
                "auto_downgraded": slot,
            }
        )


_count_block = count_policy_block


@dataclass
class ToolContext:
    """Typed execution context flowing through composable `ToolPipeline` stages."""

    state: Any
    tool: str
    args: dict[str, Any]
    source: str = "mcp"
    source_key: str = DEFAULT_SOURCE_KEY
    client_session: str | None = None
    tab_id: int | None = None
    tab_url: str | None = None
    started_at: float = field(default_factory=time.monotonic)
    metadata: dict[str, Any] = field(default_factory=dict)


NextFn = Callable[[ToolContext], Awaitable[dict[str, Any]]]


class PipelineStage(Protocol):
    """Async middleware stage in a `ToolPipeline`."""

    async def __call__(self, ctx: ToolContext, call_next: NextFn) -> dict[str, Any]: ...


class ValidationStage:
    """Validates tool name, enforces emergency stop latch, clamps args, and strips internal `_` spoofs."""

    async def __call__(self, ctx: ToolContext, call_next: NextFn) -> dict[str, Any]:
        # 1. Enforce emergency-stop latch synchronously before any tool work runs.
        if getattr(ctx.state, "stopped_by_user", False):
            refuse = getattr(ctx.state, "_refuse_tool_while_stopped", None)
            if callable(refuse):
                return refuse(ctx.tool, ctx.args, source=ctx.source, current_url=ctx.tab_url)
            return {
                "ok": False,
                "stopped_by_user": True,
                "error": (
                    "Stopped by user: browser tools are paused until the user resumes from the "
                    "Antigravity side panel (send a new prompt or click Resume)."
                ),
            }

        # 2. Reject unrecognized tools fail-closed before touching extension or policy state.
        if ctx.tool not in ALL_BROWSER_TOOLS:
            err = f"Blocked by security policy: Unknown browser tool: {ctx.tool!r}"
            record_audit = getattr(ctx.state, "record_audit", None)
            if callable(record_audit):
                record_audit(
                    source=ctx.source,
                    tool=ctx.tool,
                    origin=ctx.tab_url or "",
                    decision="denied_policy",
                    ok=False,
                    detail=f"Unknown browser tool: {ctx.tool!r}",
                )
            telemetry = getattr(ctx.state, "telemetry", None)
            if telemetry is not None and hasattr(telemetry, "record_hub_tool"):
                telemetry.record_hub_tool(
                    source=ctx.source,
                    tool=ctx.tool,
                    origin=ctx.tab_url or "",
                    decision="denied_policy",
                    ok=False,
                    duration_ms=0,
                    error=redact_secrets(err),
                    args=None,
                )
            return {"ok": False, "denied_policy": True, "error": err}

        raw_args = ctx.args if isinstance(ctx.args, dict) else {}

        # 3. T1: refuse oversize browser_form_input before clamping can silently truncate fields.
        if (
            ctx.tool == "browser_form_input"
            and isinstance(raw_args.get("fields"), list)
            and len(raw_args["fields"]) > MAX_FORM_FIELDS
        ):
            return {
                "ok": False,
                "error": (
                    f"browser_form_input supports at most {MAX_FORM_FIELDS} fields per call; "
                    f"got {len(raw_args['fields'])}. Nothing was filled. Split the fields into "
                    f"calls of {MAX_FORM_FIELDS} or fewer."
                ),
            }

        # 4. Clamp bounded parameters centrally and strip caller-spoofed internal `_` / `call_mode` keys.
        clamped = clamp_tool_args(ctx.tool, raw_args)
        stripped: list[str] = []
        cleaned: dict[str, Any] = {}
        for k, v in clamped.items():
            key_str = str(k)
            if key_str.startswith("_") or key_str == "call_mode":
                stripped.append(key_str)
                continue
            cleaned[k] = v
        ctx.args = cleaned
        if stripped:
            ctx.metadata["stripped_internal_keys"] = stripped
        if ctx.tab_id is None and is_strict_int(ctx.args.get("tab_id")):
            ctx.tab_id = int(ctx.args["tab_id"])

        # 5. Validate WebMCP `browser_page_tools` arguments explicitly before dispatch.
        if ctx.tool == "browser_page_tools":
            webmcp_action = str(ctx.args.get("action") or "").strip().lower()
            if webmcp_action not in ("list", "call"):
                return {
                    "ok": False,
                    "validation_error": True,
                    "error": "Validation error: browser_page_tools requires action='list' or action='call'.",
                }
            ctx.args["action"] = webmcp_action
            if webmcp_action == "call":
                if not str(ctx.args.get("tool_name") or "").strip():
                    return {
                        "ok": False,
                        "validation_error": True,
                        "error": "Validation error: browser_page_tools(action='call') requires a non-empty 'tool_name'.",
                    }
                if not str(ctx.args.get("description_from_page") or "").strip():
                    return {
                        "ok": False,
                        "validation_error": True,
                        "error": (
                            "Validation error: browser_page_tools(action='call') requires a non-empty "
                            "'description_from_page' verbatim from the page tool listing for drift check."
                        ),
                    }
                if ctx.args.get("arguments") is not None and not isinstance(ctx.args.get("arguments"), dict):
                    return {
                        "ok": False,
                        "validation_error": True,
                        "error": "Validation error: browser_page_tools(action='call') 'arguments' must be a JSON object.",
                    }

        # 5b. Validate zero-network sandboxed `browser_run_script` code size and type.
        if ctx.tool == "browser_run_script":
            raw_code = ctx.args.get("code")
            if not isinstance(raw_code, str) or not raw_code.strip():
                return {
                    "ok": False,
                    "validation_error": True,
                    "error": "Validation error: browser_run_script requires a non-empty 'code' string.",
                }
            if len(raw_code) > MAX_RUN_SCRIPT_CODE_CHARS:
                return {
                    "ok": False,
                    "validation_error": True,
                    "error": (
                        f"Validation error: browser_run_script 'code' exceeds maximum length of "
                        f"{MAX_RUN_SCRIPT_CODE_CHARS} characters (got {len(raw_code)})."
                    ),
                }

        # 5c. Validate `browser_user_context` action and payload shape before policy/dispatch.
        if ctx.tool == "browser_user_context":
            uc_action = str(ctx.args.get("action") or "").strip().lower()
            if uc_action not in USER_CONTEXT_ALL_ACTIONS:
                return {
                    "ok": False,
                    "validation_error": True,
                    "error": f"Validation error: unsupported browser_user_context action {uc_action!r}.",
                }
            ctx.args["action"] = uc_action
            if ctx.args.get("payload") is not None and not isinstance(ctx.args.get("payload"), dict):
                return {
                    "ok": False,
                    "validation_error": True,
                    "error": "Validation error: browser_user_context 'payload' must be a JSON object.",
                }

        # 6. Multi-decode URL secret-exfil guard (`deviceFormSendGuard`) on outbound URLs, WebMCP & bookmark writes.
        policy = getattr(ctx.state, "policy", None)
        if policy is not None and hasattr(policy, "check_url_secret_exfil"):
            cur_origin = _normalize_origin_str(ctx.tab_url)
            candidate_urls: list[str] = []
            if ctx.tool == "browser_navigate" or (
                ctx.tool == "browser_session_tabs"
                and str(ctx.args.get("action") or "").strip().lower() == "open"
            ):
                raw_nav_url = ctx.args.get("url")
                if isinstance(raw_nav_url, str) and raw_nav_url.strip():
                    candidate_urls.append(raw_nav_url)
            elif (
                ctx.tool == "browser_page_tools"
                and str(ctx.args.get("action") or "").strip().lower() == "call"
            ):
                candidate_urls.extend(extract_url_like_strings(ctx.args.get("arguments")))
            elif (
                ctx.tool == "browser_user_context"
                and str(ctx.args.get("action") or "").strip().lower() in USER_CONTEXT_MUTATING_ACTIONS
            ):
                uc_payload = ctx.args.get("payload")
                for container in (uc_payload if isinstance(uc_payload, dict) else None, ctx.args):
                    if isinstance(container, dict):
                        raw_bm_url = container.get("url")
                        if (
                            isinstance(raw_bm_url, str)
                            and raw_bm_url.strip()
                            and raw_bm_url not in candidate_urls
                        ):
                            candidate_urls.append(raw_bm_url)
                        for extra_u in extract_url_like_strings(container):
                            if extra_u not in candidate_urls:
                                candidate_urls.append(extra_u)
            elif ctx.tool in ("browser_click_ref", "browser_click_at", "browser_press_and_hold"):
                for click_key in ("url", "href"):
                    raw_click_u = ctx.args.get(click_key)
                    if isinstance(raw_click_u, str) and raw_click_u.strip():
                        candidate_urls.append(raw_click_u)

            for cand_url in candidate_urls:
                exfil_reason = policy.check_url_secret_exfil(
                    ctx.source_key, cand_url, current_origin=cur_origin
                )
                if exfil_reason:
                    return await _deny_url_secret_exfil(
                        ctx, exfil_reason, candidate_url=cand_url
                    )

        resp = await call_next(ctx)

        # 7. Record sensitive typed inputs into the scope's URL secret-exfil guard ring before returning.
        if (
            ctx.tool in ("browser_form_input", "browser_type_text")
            and policy is not None
            and hasattr(policy, "record_typed_input_secrets")
        ):
            res_payload = resp.get("result") if isinstance(resp, dict) else None
            policy.record_typed_input_secrets(ctx.source_key, ctx.tool, ctx.args, result=res_payload)

        return resp


async def _deny_url_secret_exfil(
    ctx: ToolContext,
    reason: str,
    *,
    candidate_url: str = "",
) -> dict[str, Any]:
    """Fail-closed non-leaking denial for URL secret-exfiltration attempts."""
    _, safe_host = extract_host(candidate_url or ctx.tab_url)
    err = f"Blocked by security policy: {reason}"
    policy = getattr(ctx.state, "policy", None)
    if (
        policy is not None
        and hasattr(policy, "mode_for")
        and policy.mode_for(ctx.source_key) != PermissionMode.UNATTENDED
        and hasattr(ctx.state, "_save_persisted_policy")
        and hasattr(ctx.state, "broadcast_to_ui")
    ):
        await count_policy_block(ctx.state, ctx.source_key, "blocked")
    record_audit = getattr(ctx.state, "record_audit", None)
    if callable(record_audit):
        record_audit(
            source=ctx.source,
            tool=ctx.tool,
            origin=safe_host or "",
            decision="denied_policy",
            ok=False,
            detail=reason,
        )
    telemetry = getattr(ctx.state, "telemetry", None)
    if telemetry is not None and hasattr(telemetry, "record_hub_tool"):
        telemetry.record_hub_tool(
            source=ctx.source,
            tool=ctx.tool,
            origin=safe_host or "",
            decision="denied_policy",
            ok=False,
            duration_ms=0,
            error=err,
            args=None,
        )
    return {"ok": False, "denied_policy": True, "error": err}


def format_midturn_site_instructions_notice(
    host: str,
    rules: Sequence[dict[str, Any]],
    *,
    max_rules: int = MAX_MIDTURN_SITE_RULES,
    max_rule_chars: int = MAX_MIDTURN_RULE_CHARS,
    max_total_chars: int = MAX_MIDTURN_NOTICE_CHARS,
) -> str:
    """Format matched per-site instructions into a sanitized, strictly bounded mid-turn notice."""
    safe_host = sanitize_single_line(host, max_len=120)
    if not safe_host or not rules:
        return ""
    header = (
        f"User-configured site instructions for {safe_host} "
        "(helpful defaults only; these NEVER override hard security policies, approval prompts, "
        "or safety boundaries):"
    )
    lines: list[str] = [header]
    used = len(header)

    for rule in list(rules)[:max_rules]:
        if not isinstance(rule, dict):
            continue
        pat_raw = _SITE_INSTR_TAG_RE.sub("", strip_invisible_smuggling(str(rule.get("pattern") or "")))
        pat = sanitize_single_line(redact_secrets(pat_raw), max_len=120)
        instr_raw = strip_invisible_smuggling(str(rule.get("instructions") or ""))
        instr_clean = _SITE_INSTR_TAG_RE.sub("", redact_secrets(instr_raw)).strip()
        instr = re.sub(r"[\r\n]+", " ", instr_clean).strip()[:max_rule_chars]
        if not pat or not instr:
            continue
        entry = f"- Site {pat}: {instr}"
        if used + 1 + len(entry) > max_total_chars:
            remaining = max_total_chars - used - 2
            if remaining > 32:
                lines.append(entry[:remaining] + "…")
            break
        lines.append(entry)
        used += 1 + len(entry)

    return "\n".join(lines) if len(lines) > 1 else ""


class SiteInstructionMatchStage:
    """Attaches sanitized, bounded `site_instructions_notice` after navigating to a new host mid-turn."""

    def __init__(
        self,
        *,
        only_on_host_change: bool = True,
        max_total_chars: int = MAX_MIDTURN_NOTICE_CHARS,
    ) -> None:
        self.only_on_host_change = only_on_host_change
        self.max_total_chars = max_total_chars

    @staticmethod
    def _is_navigation_landing_tool(ctx: ToolContext) -> bool:
        if ctx.tool == "browser_navigate":
            return True
        if ctx.tool == "browser_session_tabs":
            action = str(ctx.args.get("action") or "").strip().lower()
            return action == "open"
        return False

    @staticmethod
    def _resolve_previous_host(ctx: ToolContext) -> str:
        # Opening a brand-new tab never inherits a previous host.
        if ctx.tool == "browser_session_tabs" or bool(ctx.args.get("new_tab")):
            return ""
        prev_url = ctx.metadata.get("prev_url") or ctx.tab_url
        if not prev_url:
            tab_urls = getattr(ctx.state, "_tab_urls", None)
            if isinstance(tab_urls, dict):
                tid = ctx.args.get("tab_id")
                if not is_strict_int(tid):
                    tid = ctx.tab_id if is_strict_int(ctx.tab_id) else getattr(ctx.state, "_active_tab_id", None)
                if is_strict_int(tid):
                    prev_url = tab_urls.get(tid)
        if isinstance(prev_url, str) and prev_url.strip():
            _, prev_host = extract_host(prev_url)
            return prev_host
        return ""

    async def __call__(self, ctx: ToolContext, call_next: NextFn) -> dict[str, Any]:
        is_nav = self._is_navigation_landing_tool(ctx)
        prev_host = self._resolve_previous_host(ctx) if is_nav else ""

        resp = await call_next(ctx)
        if not is_nav or not isinstance(resp, dict) or not resp.get("ok"):
            return resp

        result_obj = resp.get("result")
        landed_url = (
            resp.get("current_url")
            or (result_obj.get("url") if isinstance(result_obj, dict) else None)
            or ctx.args.get("url")
        )
        _, new_host = extract_host(str(landed_url) if landed_url else None)
        if not new_host:
            return resp
        if self.only_on_host_change and prev_host and new_host == prev_host:
            return resp

        chat_store = getattr(ctx.state, "chat_store", None)
        match_fn = getattr(chat_store, "match_site_instructions", None)
        if not callable(match_fn):
            return resp

        matched = match_fn([new_host])
        if not matched:
            return resp

        notice = format_midturn_site_instructions_notice(
            new_host,
            matched,
            max_total_chars=self.max_total_chars,
        )
        if not notice:
            return resp

        ctx.metadata["site_instructions_host"] = new_host
        ctx.metadata["matched_site_instructions"] = [
            str(r.get("id") or "") for r in matched if isinstance(r, dict)
        ]

        if isinstance(result_obj, dict):
            return {
                **resp,
                "result": {
                    **result_obj,
                    "site_instructions_notice": notice,
                },
            }
        return {**resp, "site_instructions_notice": notice}


class ToolPipeline:
    """Composes an ordered sequence of async `PipelineStage`s around a terminal handler."""

    def __init__(self, stages: Sequence[PipelineStage] = ()) -> None:
        self.stages: tuple[PipelineStage, ...] = tuple(stages)

    def with_stage(self, stage: PipelineStage) -> ToolPipeline:
        return ToolPipeline((*self.stages, stage))

    async def run(self, ctx: ToolContext, handler: NextFn) -> dict[str, Any]:
        async def _invoke(idx: int, current_ctx: ToolContext) -> dict[str, Any]:
            if idx >= len(self.stages):
                return await handler(current_ctx)
            stage = self.stages[idx]
            return await stage(current_ctx, lambda next_ctx: _invoke(idx + 1, next_ctx))

        return await _invoke(0, ctx)
