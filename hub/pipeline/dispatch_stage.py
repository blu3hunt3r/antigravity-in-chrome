"""Dispatch argument assembly, extension round-trip, DOM-guard re-dispatch, and local-network recovery."""

from __future__ import annotations

import asyncio
import logging
import time
from typing import TYPE_CHECKING, Any, Literal

from hub.pipeline.approval_stage import ApprovalAsk, run_approval
from hub.pipeline.invoke_request import (
    CallerIdentity,
    build_tool_invoke,
    send_tool_invoke,
)
from hub.pipeline.local_network_stage import (
    LOCAL_NETWORK_PERMIT_KEY,
    _resolve_local_network_stop,
)
from hub.pipeline.target_stage import (
    _BINDING_ARG_KEYS,
    _bind_dispatch_to_targets,
    _clip_fact,
    _origin_from_url,
)
from hub.policy import (
    PolicyEvaluation,
    extract_host,
    local_destination_host_port,
    validate_upload_paths,
)
from hub.protocol import ToolInvokeResult
from hub.tool_registry import is_strict_int

if TYPE_CHECKING:
    from hub.server import HubState

logger = logging.getLogger("hub.pipeline.dispatch_stage")

# Hub-only tool_invoke field: the permission mode the Hub evaluated the call in. A caller-supplied
# arg of this name is dropped before anything else sees the args (the extension reads only the
# message field, ToolInvokeRequest.call_mode).
CALL_MODE_KEY = "call_mode"

ORIGIN_EXEMPT_TOOLS = frozenset(
    {
        "browser_navigate",
        "browser_list_tabs",
        "browser_get_active_tab",
        "browser_tab_group",
        "browser_downloads",
        "browser_clipboard",
        "browser_session_tabs",
        "browser_user_context",
    }
)


def prepare_dispatch_args(
    state: HubState,
    *,
    tool: str,
    args: dict[str, Any],
    source_key: str,
    evaluation: PolicyEvaluation,
    approval_targets: list[dict[str, Any]] | None,
    is_session_tab_open: bool,
    resolved_ips: tuple[str, ...],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Assemble hardened dispatch args (strip binding/permit keys, bind targets, inject _session_scope).

    Returns ``(dispatch_args, early_error_or_None)``.
    """
    dispatch_args = dict(args)
    # Binding hashes only ever come from the Hub's own pre-approval read of the page.
    for key in _BINDING_ARG_KEYS:
        dispatch_args.pop(key, None)
    if approval_targets:
        _bind_dispatch_to_targets(dispatch_args, approval_targets)
    # N6: only the Hub tells the extension's local-network guard which local host:port may load
    dispatch_args.pop(LOCAL_NETWORK_PERMIT_KEY, None)
    if tool == "browser_navigate" or is_session_tab_open:
        # Reaching dispatch means the user approved this local destination or it is allowlisted
        nav_permit = local_destination_host_port(str(args.get("url") or ""), resolved_ips)
        dispatch_args[LOCAL_NETWORK_PERMIT_KEY] = [nav_permit] if nav_permit else []
    if tool == "browser_type_text":
        # Always set by the Hub (never trusted from the caller): would a submit ask here? The
        # extension uses it when a line break would press Enter in a field where Enter submits.
        dispatch_args["_newline_submit_needs_approval"] = bool(evaluation.newline_submit_needs_approval)
    # Inject isolated per-session scope AFTER binding across extension tools so the extension can
    # strictly isolate per-session tabs, groups, navigation workspaces, tab listings, and clipboards.
    dispatch_args.pop("_session_scope", None)
    if source_key:
        dispatch_args["_session_scope"] = source_key

    # Canonicalize & re-validate file upload paths RIGHT before dispatch (closes symlink/TOCTOU gap)
    if tool == "browser_upload_file":
        ok_paths, path_reason, resolved_paths = validate_upload_paths(
            list(dispatch_args.get("file_paths") or []),
            protected_dirs=state.policy.protected_upload_dirs,
        )
        if not ok_paths:
            return None, {"ok": False, "error": f"Blocked by security policy: {path_reason}"}
        dispatch_args["file_paths"] = resolved_paths

    return dispatch_args, None


async def dispatch_with_recovery(
    state: HubState,
    *,
    caller: CallerIdentity,
    tool: str,
    args: dict[str, Any],
    dispatch_args: dict[str, Any],
    evaluation: PolicyEvaluation,
    pinned_tab_id: int | None,
    was_approved: bool,
    approved_origin: str | None,
    call_mode: Literal["strict", "balanced", "autonomous", "unattended"] | None,
    host: str,
    target_url: Any,
    current_url: str | None,
    action_summary: str,
    started: float,
    url_cache_hit: bool | None,
    describe_timeout: float,
) -> tuple[ToolInvokeResult | None, dict[str, Any] | None, str]:
    """Send tool_invoke to extension, handle DOM-guard needs_approval & local-network stops.

    Returns ``(res, early_return, local_note)``.
    """
    source = caller.wire_source
    source_key = caller.source_key or ""

    async def _dispatch_once(
        approved_flag: bool, *, expected_origin: str | None = None
    ) -> ToolInvokeResult:
        req = build_tool_invoke(
            caller,
            tool=tool,
            args=dispatch_args,
            pinned_tab_id=pinned_tab_id,
            approved_by_user=approved_flag,
            approval_reason=evaluation.reason,
            risk_level=evaluation.risk_level,
            expected_origin=expected_origin,
            call_mode=call_mode,
        )
        return await send_tool_invoke(state, req, source_key=source_key)

    def _record_timeout() -> dict[str, Any]:
        elapsed_ms = int((time.monotonic() - started) * 1000)
        state.record_audit(
            source=source,
            tool=tool,
            origin=host,
            decision="timeout",
            ok=False,
            duration_ms=elapsed_ms,
            detail="Timed out waiting for Chrome extension",
        )
        state.telemetry.record_hub_tool(
            source=source,
            tool=tool,
            origin=host,
            decision="timeout",
            ok=False,
            duration_ms=elapsed_ms,
            url_cache_hit=url_cache_hit,
            error=f"Timed out waiting for Chrome extension on {tool}",
            args=args,
        )
        return {"ok": False, "error": f"Timed out waiting for Chrome extension on {tool}"}

    def _record_transport_error(exc: Exception) -> dict[str, Any]:
        elapsed_ms = int((time.monotonic() - started) * 1000)
        logger.exception("Extension transport error dispatching %s", tool)
        state.record_audit(
            source=source,
            tool=tool,
            origin=host,
            decision="transport_error",
            ok=False,
            duration_ms=elapsed_ms,
            detail=f"Extension transport error: {exc}",
        )
        state.telemetry.record_hub_tool(
            source=source,
            tool=tool,
            origin=host,
            decision="transport_error",
            ok=False,
            duration_ms=elapsed_ms,
            url_cache_hit=url_cache_hit,
            error=f"Extension transport error: {exc}",
            args=args,
        )
        return {"ok": False, "error": f"Extension transport error: {exc}"}

    local_note = ""
    try:
        res = await _dispatch_once(was_approved, expected_origin=approved_origin)
    except asyncio.TimeoutError:
        return None, _record_timeout(), local_note
    except Exception as exc:
        return None, _record_transport_error(exc), local_note

    # Extension-side real DOM label / cross-origin check detected a risky action requiring approval
    if not res.ok and res.needs_approval and not was_approved:
        dom_label = _clip_fact(res.resolved_label or "", 120)
        _, live_host = extract_host(res.current_url) if res.current_url else ("", "")
        prompt_host = live_host or host or str(target_url or "active-tab")
        err_low = (res.error or "").lower()
        allow_grant = not (
            tool == "browser_read_network_body"
            or "cross-origin" in err_low
            or "password" in err_low
            or "uninspectable" in err_low
        )
        approval_tab_id = (
            pinned_tab_id
            if is_strict_int(pinned_tab_id)
            else (dispatch_args.get("tab_id") if is_strict_int(dispatch_args.get("tab_id")) else None)
        )
        outcome = await run_approval(
            state,
            ApprovalAsk(
                tool=tool,
                args=args,
                prompt_args=dispatch_args,
                source=source,
                source_key=source_key,
                prompt_host=prompt_host,
                reason=(
                    f"Page element {dom_label!r} matched high-risk action guard"
                    if dom_label
                    else (res.error or "High-risk page element requires confirmation")
                ),
                risk_level="high",
                allow_session_grant=allow_grant,
                tab_id=approval_tab_id,
                agent_summary=action_summary,
                mode=evaluation.mode,
                started=started,
                url_cache_hit=url_cache_hit,
                current_url=res.current_url or current_url,
                describe_targets=True,
                describe_args=dispatch_args,
                audit_deny_detail=f"User denied DOM-guarded risky action ({dom_label})",
                audit_timeout_subject=f"DOM-guarded risky action {dom_label}",
            ),
            describe_timeout=describe_timeout,
        )
        if not outcome.approved:
            return None, outcome.early_return, local_note
        was_approved = True
        if tool not in ORIGIN_EXEMPT_TOOLS:
            approved_origin = _origin_from_url(outcome.page_url or res.current_url or current_url)
        if outcome.targets:
            _bind_dispatch_to_targets(dispatch_args, outcome.targets)
        elif res.binding_hash:
            dispatch_args["_expected_binding_hash"] = res.binding_hash
        try:
            res = await _dispatch_once(True, expected_origin=approved_origin)
        except asyncio.TimeoutError:
            return None, _record_timeout(), local_note
        except Exception as exc:
            return None, _record_transport_error(exc), local_note

    # N6: the extension stopped a load into an unapproved local address: ask, refuse, or go ahead
    if not res.ok and isinstance(res.local_network_block, dict):
        try:
            res, stop_return, local_note = await _resolve_local_network_stop(
                state,
                res,
                tool=tool,
                args=args,
                dispatch_args=dispatch_args,
                source=source,
                source_key=source_key,
                pinned_tab_id=pinned_tab_id,
                was_approved=was_approved,
                approval_reason=evaluation.reason,
                risk_level=evaluation.risk_level,
                call_mode=call_mode,
                expected_origin=approved_origin,
            )
        except asyncio.TimeoutError:
            return None, _record_timeout(), local_note
        except Exception as exc:
            return None, _record_transport_error(exc), local_note
        if stop_return is not None:
            state.telemetry.record_hub_tool(
                source=source,
                tool=tool,
                origin=host or str(target_url or ""),
                decision="denied_user" if stop_return.get("denied_by_user") else "denied_policy",
                ok=False,
                duration_ms=int((time.monotonic() - started) * 1000),
                url_cache_hit=url_cache_hit,
                error=str(stop_return.get("error") or ""),
                args=args,
            )
            return None, stop_return, local_note

    return res, None, local_note
