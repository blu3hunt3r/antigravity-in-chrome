"""Browser tool dispatcher orchestration.

Composes cohesive stages from ``hub.pipeline`` (``invoke_request``, ``target_stage``,
``approval_stage``, ``local_network_stage``, ``dispatch_stage``, ``result_stage``,
``recording_stage``, ``batch_stage``, ``turn_context``, ``stages``) while re-exporting
all public and test-imported symbols for full backwards compatibility.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

from hub.pipeline import (
    _AUTO_RECORD_ACTION_TOOLS,
    _BINDING_ARG_KEYS,
    _DESCRIBE_TIMEOUT_SECONDS,
    _LOCAL_STOP_MAX_HOPS,
    _LOOP_REPEAT_FAILED,
    _LOOP_REPEAT_NO_PROGRESS,
    _LOOP_REPEAT_UNKNOWN_STATE,
    _LOOP_TRACKED_TOOLS,
    _NAVIGATION_TOOLS,
    _SCREENSHOT_FRAMES_KEPT,
    _SCREENSHOT_PIXEL_TOLERANCE,
    _TARGET_FACT_LIMITS,
    CALL_MODE_KEY,
    ELEMENT_BOUND_TOOLS,
    LOCAL_NETWORK_PERMIT_KEY,
    ORIGIN_EXEMPT_TOOLS,
    ApprovalAsk,
    PendingApproval,
    SiteInstructionMatchStage,
    ToolContext,
    ToolPipeline,
    ValidationStage,
    _approval_timeout_detail,
    _approval_timeout_error,
    _bind_dispatch_to_targets,
    _capture_recording_screenshot,
    _check_action_loop,
    _clip_fact,
    _count_block,
    _extract_click_point,
    _format_seconds,
    _handle_batch,
    _handle_recording,
    _handle_update_plan,
    _is_binding_hash,
    _is_sensitive_recording_url,
    _is_sidepanel_scope,
    _local_block_error_notice,
    _local_network_notice,
    _notify_recording_state,
    _origin_from_url,
    _record_local_block,
    _record_single_mutation_nudge,
    _resolve_active_turn_id,
    _resolve_local_network_stop,
    _resolve_source_key,
    _save_screenshot_to_disk,
    _sensitive_capture_skipped,
    _side_panel_presence,
    _sidepanel_chat_id_from_source_key,
    _stop_fact,
    apply_screenshot_postprocessing,
    broadcast_recording_state,
    build_tool_invoke,
    capture_annotated_action_frame,
    compute_image_dhash,
    describe_action_targets,
    describe_call_mode,
    dispatch_with_recovery,
    fetch_live_tab,
    fetch_live_tab_url,
    finalize_tool_result,
    maybe_capture_pre_click_shot,
    maybe_record_post_action,
    prepare_dispatch_args,
    register_zoom_crop,
    remap_crop_coordinates,
    request_user_approval,
    resolve_caller,
    resolve_host_addresses,
    resolve_tab_url,
    resolve_target_tab,
    run_approval,
    screenshots_match,
    send_tool_invoke,
    sync_tab_url_cache,
    validate_tab_collection_targets,
)
from hub.pipeline.target_stage import (
    diagnose_missing_explicit_tab as _diagnose_missing_explicit_tab,
    narrow_terminal_source_key as _narrow_terminal_source_key,
    resolve_upload_source_url as _resolve_upload_source_url,
)
from hub.policy import (
    PermissionMode,
    PolicyDecision,
    extract_host,
    security_policy_scope_key,
)
from hub.protocol import ToolInvokeResult
from hub.sanitizer import redact_secrets
from hub.tool_registry import MAX_BATCH_ACTIONS, is_strict_int

if TYPE_CHECKING:
    from hub.server import HubState

__all__ = [
    "CALL_MODE_KEY",
    "ELEMENT_BOUND_TOOLS",
    "LOCAL_NETWORK_PERMIT_KEY",
    "PendingApproval",
    "_AUTO_RECORD_ACTION_TOOLS",
    "_BINDING_ARG_KEYS",
    "_DESCRIBE_TIMEOUT_SECONDS",
    "_DISPATCH_PIPELINE",
    "_LOCAL_STOP_MAX_HOPS",
    "_LOOP_REPEAT_FAILED",
    "_LOOP_REPEAT_NO_PROGRESS",
    "_LOOP_REPEAT_UNKNOWN_STATE",
    "_LOOP_TRACKED_TOOLS",
    "_NAVIGATION_TOOLS",
    "_SCREENSHOT_FRAMES_KEPT",
    "_SCREENSHOT_PIXEL_TOLERANCE",
    "_TARGET_FACT_LIMITS",
    "_approval_timeout_detail",
    "_approval_timeout_error",
    "_bind_dispatch_to_targets",
    "_capture_recording_screenshot",
    "_check_action_loop",
    "_clip_fact",
    "_count_block",
    "_extract_click_point",
    "_format_seconds",
    "_handle_batch",
    "_handle_recording",
    "_handle_update_plan",
    "_invoke_browser_tool_core",
    "_is_binding_hash",
    "_is_sensitive_recording_url",
    "_is_sidepanel_scope",
    "_local_block_error_notice",
    "_local_network_notice",
    "_notify_recording_state",
    "_origin_from_url",
    "_record_local_block",
    "_resolve_active_turn_id",
    "_resolve_local_network_stop",
    "_resolve_source_key",
    "_save_screenshot_to_disk",
    "_sensitive_capture_skipped",
    "_side_panel_presence",
    "_sidepanel_chat_id_from_source_key",
    "_stop_fact",
    "broadcast_recording_state",
    "capture_annotated_action_frame",
    "compute_image_dhash",
    "describe_action_targets",
    "describe_call_mode",
    "extract_host",
    "fetch_live_tab",
    "fetch_live_tab_url",
    "invoke_browser_tool",
    "register_zoom_crop",
    "remap_crop_coordinates",
    "request_user_approval",
    "resolve_host_addresses",
    "resolve_tab_url",
    "resolve_target_tab",
    "screenshots_match",
]

_DISPATCH_PIPELINE = ToolPipeline(
    (
        ValidationStage(),
        SiteInstructionMatchStage(),
    )
)

_TAB_RESOLUTION_EXEMPT = frozenset(
    {
        "browser_list_tabs",
        "browser_get_active_tab",
        "browser_navigate",
        "browser_tab_group",
        "browser_downloads",
        "browser_clipboard",
        "browser_session_tabs",
        "browser_user_context",
    }
)


def _check_rate_limit(
    state: HubState,
    *,
    tool: str,
    args: dict[str, Any],
    source: str,
    source_key: str,
    current_url: str | None,
) -> dict[str, Any] | None:
    is_valid_batch_outer = (
        tool == "browser_batch"
        and isinstance(args.get("actions"), list)
        and 0 < len(args["actions"]) <= MAX_BATCH_ACTIONS
    )
    if is_valid_batch_outer:
        return None
    rate_key = security_policy_scope_key(source_key)
    allowed_src, _ = state.rate_limiter.allow(rate_key)
    global_limiter = getattr(state, "global_rate_limiter", None)
    allowed_global = global_limiter.allow("__global__")[0] if global_limiter is not None else True
    if allowed_src and allowed_global:
        return None
    state.record_audit(
        source=source,
        tool=tool,
        origin=current_url or "",
        decision="rate_limited",
        ok=False,
        detail="Rate limit exceeded",
    )
    state.telemetry.record_hub_tool(
        source=source,
        tool=tool,
        origin=current_url or "",
        decision="rate_limited",
        ok=False,
        duration_ms=0,
        error="Rate limit exceeded",
        args=args,
    )
    return {
        "ok": False,
        "error": (
            f"Rate limit exceeded ({state.config.max_actions_per_minute} actions/min). "
            "Pausing to prevent runaway browser automation."
        ),
    }


async def invoke_browser_tool(
    state: HubState,
    tool: str,
    args: dict[str, Any],
    source: str = "mcp",
    current_url: str | None = None,
    *,
    client_session: str | None = None,
    _skip_auto_record: bool = False,
    _force_live_url: bool = False,
    _in_batch: bool = False,
) -> dict[str, Any]:
    """Validate, rate-limit, optionally request approval, and dispatch a browser tool."""
    started = time.monotonic()
    caller = resolve_caller(state, source=source, client_session=client_session, resolve_scope=True)
    effective_source_key = _narrow_terminal_source_key(caller.source_key or "")
    raw_args = dict(args) if isinstance(args, dict) else {}
    initial_tab_id = raw_args.get("tab_id") if is_strict_int(raw_args.get("tab_id")) else None
    ctx = ToolContext(
        state=state,
        tool=tool,
        args=raw_args,
        source=caller.wire_source,
        source_key=effective_source_key,
        client_session=client_session,
        tab_id=initial_tab_id,
        tab_url=current_url,
        started_at=started,
    )

    async def _dispatch_core(pipe_ctx: ToolContext) -> dict[str, Any]:
        return await _invoke_browser_tool_core(
            pipe_ctx.state,
            pipe_ctx.tool,
            pipe_ctx.args,
            source=pipe_ctx.source,
            source_key=pipe_ctx.source_key,
            current_url=pipe_ctx.tab_url,
            started=pipe_ctx.started_at,
            client_session=pipe_ctx.client_session,
            _skip_auto_record=_skip_auto_record,
            _force_live_url=_force_live_url,
            _in_batch=_in_batch,
        )

    return await _DISPATCH_PIPELINE.run(ctx, _dispatch_core)


async def _record_policy_deny(
    state: HubState,
    *,
    tool: str,
    args: dict[str, Any],
    wire_source: str,
    source_key: str,
    evaluation: Any,
    origin: str,
    started: float,
    url_cache_hit: bool | None,
) -> dict[str, Any]:
    if evaluation.mode != PermissionMode.UNATTENDED:
        await _count_block(state, source_key, "blocked")
    safe_reason = redact_secrets(str(evaluation.reason or ""))
    err = f"Blocked by security policy: {safe_reason}"
    state.record_audit(
        source=wire_source,
        tool=tool,
        origin=origin,
        decision="denied_policy",
        ok=False,
        detail=safe_reason,
    )
    state.telemetry.record_hub_tool(
        source=wire_source,
        tool=tool,
        origin=origin,
        decision="denied_policy",
        ok=False,
        duration_ms=int((time.monotonic() - started) * 1000),
        url_cache_hit=url_cache_hit,
        error=err,
        args=None,
    )
    return {"ok": False, "denied_policy": True, "error": err}


async def _try_hub_local_tool(
    state: HubState,
    *,
    tool: str,
    args: dict[str, Any],
    wire_source: str,
    source_key: str,
    current_url: str | None,
    started: float,
    client_session: str | None,
) -> dict[str, Any] | None:
    if state.extension_ws is None and tool not in ("browser_update_plan", "browser_recording"):
        err = "Chrome extension is not connected to the Antigravity Hub."
        state.telemetry.record_hub_tool(
            source=wire_source, tool=tool, origin=current_url or "", decision="extension_disconnected",
            ok=False, duration_ms=0, error=err, args=args,
        )
        return {"ok": False, "error": f"{err} Open Chrome, load the extension, and connect in the Side Panel."}
    if tool == "browser_update_plan":
        return await _handle_update_plan(state, args, wire_source, source_key)
    if tool == "browser_recording":
        return await _handle_recording(state, args, wire_source, client_session)
    if tool == "browser_batch":
        _record_single_mutation_nudge(state, source_key=source_key, tool=tool, tab_id=None, in_batch=True)
        return await _handle_batch(state, args, wire_source, started, client_session)
    return None


async def _invoke_browser_tool_core(
    state: HubState,
    tool: str,
    args: dict[str, Any],
    *,
    source: str,
    source_key: str,
    current_url: str | None,
    started: float,
    client_session: str | None = None,
    _skip_auto_record: bool = False,
    _force_live_url: bool = False,
    _in_batch: bool = False,
) -> dict[str, Any]:
    caller = resolve_caller(state, source=source, source_key=source_key, resolve_scope=(source != "sidepanel"))
    wire_source = caller.wire_source
    active_turn_id = _resolve_active_turn_id(state, source_key)

    if tool in ("browser_click_at", "browser_hover") and args.get("crop_id"):
        args, crop_err = remap_crop_coordinates(state, args)
        if crop_err:
            return {"ok": False, "error": crop_err}

    rate_err = _check_rate_limit(
        state, tool=tool, args=args, source=wire_source, source_key=source_key, current_url=current_url
    )
    if rate_err is not None:
        return rate_err

    local_res = await _try_hub_local_tool(
        state, tool=tool, args=args, wire_source=wire_source, source_key=source_key,
        current_url=current_url, started=started, client_session=client_session,
    )
    if local_res is not None:
        return local_res

    current_url, tab_val_err = await validate_tab_collection_targets(
        state, tool, args, source=wire_source, source_key=source_key, current_url=current_url, started=started
    )
    if tab_val_err is not None:
        return tab_val_err

    url_cache_hit: bool | None = None
    pinned_tab_id: int | None = None
    if current_url is None and tool not in _TAB_RESOLUTION_EXEMPT:
        raw_tid = args.get("tab_id")
        explicit_tid = int(raw_tid) if is_strict_int(raw_tid) else None
        pinned_tab_id, current_url, url_cache_hit = await resolve_target_tab(
            state, explicit_tid, force_live=_force_live_url, source_key=source_key
        )
        if explicit_tid is not None and current_url is None:
            current_url, miss_err = await _diagnose_missing_explicit_tab(state, explicit_tid, source_key=source_key)
            if miss_err is not None:
                return miss_err
        if pinned_tab_id is not None:
            args["tab_id"] = pinned_tab_id

    source_url, src_err = await _resolve_upload_source_url(state, tool, args, source_key=source_key)
    if src_err is not None:
        return src_err

    is_session_tab_open = (
        tool == "browser_session_tabs"
        and str(args.get("action") or "").strip().lower() == "open"
        and isinstance(args.get("url"), str) and bool(args["url"].strip())
    )
    resolved_ips: tuple[str, ...] = (
        await resolve_host_addresses(str(args.get("url") or ""))
        if (tool == "browser_navigate" or is_session_tab_open) else ()
    )

    evaluation = state.policy.evaluate(
        tool_name=tool, args=args, current_url=current_url,
        target_label=str(args.get("ref_label", "")), source_url=source_url,
        source_key=source_key, resolved_ips=resolved_ips,
    )
    target_url = args.get("url") if (tool == "browser_navigate" or is_session_tab_open) else current_url
    _, host = extract_host(str(target_url) if target_url else None)
    call_mode = evaluation.mode.value if evaluation.mode is not None else None

    if evaluation.decision == PolicyDecision.DENY:
        return await _record_policy_deny(
            state, tool=tool, args=args, wire_source=wire_source, source_key=source_key,
            evaluation=evaluation, origin=host or str(target_url or ""), started=started, url_cache_hit=url_cache_hit,
        )

    action_summary = str(args.get("action_summary") or "").strip()
    approval_targets: list[dict[str, Any]] | None = None
    approved_page_url: str | None = current_url
    if evaluation.decision == PolicyDecision.ASK:
        approval_tab_id = (
            pinned_tab_id
            if is_strict_int(pinned_tab_id)
            else (args.get("tab_id") if is_strict_int(args.get("tab_id")) else None)
        )
        outcome = await run_approval(
            state,
            ApprovalAsk(
                tool=tool, args=args, source=wire_source, source_key=source_key,
                prompt_host=host or str(target_url or "active-tab"),
                audit_origin=host or str(target_url or ""),
                reason=evaluation.reason, risk_level=evaluation.risk_level,
                allow_session_grant=evaluation.session_grant_eligible,
                tab_id=approval_tab_id, agent_summary=action_summary,
                mode=evaluation.mode, started=started, url_cache_hit=url_cache_hit,
                current_url=current_url, describe_targets=True,
            ),
            describe_timeout=_DESCRIBE_TIMEOUT_SECONDS,
        )
        if not outcome.approved:
            return outcome.early_return or {"ok": False, "denied_by_user": True, "error": f"Action denied by user: {tool}"}
        approval_targets = outcome.targets
        if outcome.page_url:
            approved_page_url = outcome.page_url

    was_approved = evaluation.decision == PolicyDecision.ASK
    approved_origin = _origin_from_url(approved_page_url) if was_approved and tool not in ORIGIN_EXEMPT_TOOLS else None
    dispatch_args, prep_err = prepare_dispatch_args(
        state, tool=tool, args=args, source_key=source_key, evaluation=evaluation,
        approval_targets=approval_targets, is_session_tab_open=is_session_tab_open,
        resolved_ips=resolved_ips,
    )
    if prep_err is not None or dispatch_args is None:
        return prep_err or {"ok": False, "error": "Failed to prepare dispatch arguments"}

    pre_click_shot = await maybe_capture_pre_click_shot(
        state, tool=tool, args=args, pinned_tab_id=pinned_tab_id,
        current_url=current_url, skip_auto_record=_skip_auto_record,
        source=wire_source, source_key=source_key,
    )
    dispatch_baseline_seq = getattr(getattr(state, "tab_router", None), "last_seq", None)
    res, early_return, local_note = await dispatch_with_recovery(
        state, caller=caller, tool=tool, args=args, dispatch_args=dispatch_args,
        evaluation=evaluation, pinned_tab_id=pinned_tab_id, was_approved=was_approved,
        approved_origin=approved_origin, call_mode=call_mode, host=host,
        target_url=target_url, current_url=current_url, action_summary=action_summary,
        started=started, url_cache_hit=url_cache_hit, describe_timeout=_DESCRIBE_TIMEOUT_SECONDS,
    )
    if early_return is not None or res is None:
        return early_return or {"ok": False, "error": f"Dispatch failed on {tool}"}

    return await finalize_tool_result(
        state, res, tool=tool, args=args, source=wire_source, source_key=source_key,
        evaluation=evaluation, host=host, current_url=current_url, pinned_tab_id=pinned_tab_id,
        started=started, url_cache_hit=url_cache_hit, active_turn_id=active_turn_id,
        dispatch_baseline_seq=dispatch_baseline_seq, local_note=local_note,
        pre_click_shot=pre_click_shot, skip_auto_record=_skip_auto_record, in_batch=_in_batch,
    )
