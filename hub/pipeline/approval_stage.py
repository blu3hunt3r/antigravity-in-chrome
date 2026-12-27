"""Unified user-approval stage for pre-dispatch, DOM-guard, and local-network stops.

Architectural Invariant:
- Every call to ``state._request_user_approval`` across the Hub lives in this module.
- Every ``ApprovalRequestMsg`` carries verified ``source`` and ``chat_id`` derived from
  ``source_key`` so the extension routes approval cards to the right Side Panel chat.
"""

from __future__ import annotations

import asyncio
import secrets
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from hub.pipeline.stages import (
    _approval_timeout_detail,
    _approval_timeout_error,
    _count_block,
    _side_panel_presence,
    describe_call_mode,
)
from hub.pipeline.target_stage import (
    ELEMENT_BOUND_TOOLS,
    _clip_fact,
    describe_action_targets,
)
from hub.policy import (
    DEFAULT_SOURCE_KEY,
    PermissionMode,
    _matches_any_pattern,
    extract_host,
    sidepanel_chat_id,
    source_kind_from_key,
)
from hub.protocol import ApprovalRequestMsg
from hub.sanitizer import (
    approval_input_preview,
    approval_preview_args,
    fence_untrusted_content,
    redact_secrets,
)
from hub.tool_registry import is_strict_int

if TYPE_CHECKING:
    from hub.server import HubState

_NON_BLOCKING_DECISIONS = frozenset(
    {"chat_canceled", "emergency_stop", "extension_disconnected", "approval_timeout"}
)


@dataclass
class PendingApproval:
    approval_id: str
    tool: str
    args: dict[str, Any]
    host: str
    reason: str
    risk_level: str
    future: asyncio.Future[tuple[bool, str]]
    # Policy scope of the caller: an "Allow site for session" grant lands only in this scope
    source_key: str = DEFAULT_SOURCE_KEY
    session_grant_eligible: bool = True


@dataclass
class ApprovalAsk:
    """Parameters for a single unified approval round-trip."""

    tool: str
    args: dict[str, Any]
    source: str
    source_key: str
    prompt_host: str
    reason: str
    risk_level: str
    prompt_tool: str | None = None
    prompt_args: dict[str, Any] | None = None
    audit_origin: str | None = None
    allow_session_grant: bool = True
    tab_id: int | None = None
    agent_summary: str = ""
    mode: PermissionMode | None = None
    started: float = 0.0
    url_cache_hit: bool | None = None
    current_url: str | None = None
    describe_targets: bool = False
    describe_args: dict[str, Any] | None = None
    record_telemetry_on_deny: bool = True
    audit_deny_detail: str = "User denied action"
    audit_timeout_subject: str | None = None
    timeout_tail: str = ""
    deny_suffix: str | None = None
    extra_deny_fields: dict[str, Any] = field(default_factory=dict)
    check_stopped_after_approve: bool = True


@dataclass
class ApprovalOutcome:
    """Result of ``run_approval``."""

    approved: bool
    decision: str
    early_return: dict[str, Any] | None = None
    targets: list[dict[str, Any]] | None = None
    page_url: str = ""
    prompt_host: str = ""


async def request_user_approval(
    state: HubState,
    *,
    tool: str,
    args: dict[str, Any],
    host: str,
    reason: str,
    risk_level: str,
    targets: list[dict[str, Any]] | None = None,
    agent_summary: str = "",
    source_key: str = DEFAULT_SOURCE_KEY,
    allow_session_grant: bool = True,
    tab_id: int | None = None,
) -> tuple[bool, str]:
    """Prompt the user in Side Panel / Extension UI and wait for decision or timeout.

    ``targets`` are facts the extension read from the page about the exact element(s) the action
    will touch (shown on the card as page facts). ``agent_summary`` is the agent's own description,
    shown separately and labelled as the agent's words.
    """
    approval_id = secrets.token_hex(10)
    loop = asyncio.get_running_loop()
    fut: asyncio.Future[tuple[bool, str]] = loop.create_future()
    pending = PendingApproval(
        approval_id=approval_id,
        tool=tool,
        args=args,
        host=host,
        reason=reason,
        risk_level=risk_level,
        future=fut,
        source_key=source_key,
        session_grant_eligible=allow_session_grant,
    )
    state._pending_approvals[approval_id] = pending

    # M13: the card shows the text that will be typed and the values form_input will set; only real
    # secrets (password fields, credential-looking values), secret-named args and blobs stay masked.
    # Strip Hub-internal dispatch keys (leading "_") so they never appear in "Inspect arguments".
    preview_src_args = (
        {k: v for k, v in args.items() if not str(k).startswith("_")}
        if isinstance(args, dict)
        else args
    )
    safe_args = approval_preview_args(tool, preview_src_args, targets)
    input_preview = approval_input_preview(tool, preview_src_args, targets)
    resolved_tab_id: int | None = (
        int(tab_id)
        if is_strict_int(tab_id)
        else (int(args["tab_id"]) if isinstance(args, dict) and is_strict_int(args.get("tab_id")) else None)
    )
    allow_domain_eligible = bool(
        allow_session_grant
        and host
        and "." in host
        and tool not in ("browser_upload_file", "browser_upload_image", "browser_evaluate_js")
        and not _matches_any_pattern(host, state.policy.sensitive_domains)
        and not _matches_any_pattern(host, state.policy.denied_domains)
    )

    timeout_secs = int(state.config.approval_timeout_seconds)
    expires_at_ms = int((time.time() + timeout_secs) * 1000)
    scope = state.policy.source_state(source_key)
    taint_summary = scope.taint.summary(scope.last_sensitive_host)
    wire_source = source_kind_from_key(source_key)
    wire_chat_id = sidepanel_chat_id(source_key) if wire_source == "sidepanel" else None

    req_msg = ApprovalRequestMsg(
        approval_id=approval_id,
        tool=tool,
        args=safe_args if isinstance(safe_args, dict) else {},
        host=host,
        tab_id=resolved_tab_id,
        reason=reason,
        risk_level=risk_level,
        allow_domain_session_eligible=allow_domain_eligible,
        allow_tool_host_session_eligible=allow_domain_eligible,
        timeout_seconds=timeout_secs,
        expires_at_ms=expires_at_ms,
        taint_summary=taint_summary,
        targets=list(targets or []),
        agent_summary=_clip_fact(agent_summary, 300),
        input_preview=input_preview,
        source=wire_source,
        chat_id=wire_chat_id,
    )
    await state.broadcast_to_ui(req_msg.model_dump())

    resolved_reason = "resolved"
    try:
        approved, decision = await asyncio.wait_for(fut, timeout=state.config.approval_timeout_seconds)
        resolved_reason = decision
        return approved, decision
    except asyncio.TimeoutError:
        resolved_reason = "approval_timeout"
        return False, "approval_timeout"
    except asyncio.CancelledError:
        resolved_reason = "canceled"
        raise
    finally:
        state._pending_approvals.pop(approval_id, None)
        # Always notify extension & all Side Panels so badges & ghost cards clear immediately
        state._spawn_bg(
            state.broadcast_to_ui(
                {
                    "type": "approval_resolved",
                    "approval_id": approval_id,
                    "reason": resolved_reason,
                }
            )
        )


def _fail_unreadable_target(
    state: HubState,
    ask: ApprovalAsk,
    prompt_host: str,
    why: str,
) -> dict[str, Any]:
    error = (
        f"{ask.tool} needs approval, but the target element could not be read from the page, "
        f"so the user was not asked and nothing was done: {why}"
    )
    state.record_audit(
        source=ask.source,
        tool=ask.tool,
        origin=prompt_host,
        decision="target_unreadable",
        ok=False,
        detail=why,
    )
    state.telemetry.record_hub_tool(
        source=ask.source,
        tool=ask.tool,
        origin=prompt_host,
        decision="target_unreadable",
        ok=False,
        duration_ms=int((time.monotonic() - ask.started) * 1000) if ask.started else 0,
        url_cache_hit=ask.url_cache_hit,
        error=error,
        args=ask.args,
    )
    # The extension's reason may echo page text: fence it like every other extension error.
    fenced = fence_untrusted_content(
        redact_secrets(error),
        origin=str(ask.current_url or prompt_host),
        max_chars=2000,
    )
    return {"ok": False, "error": fenced}


async def run_approval(
    state: HubState,
    ask: ApprovalAsk,
    *,
    describe_timeout: float | None = None,
) -> ApprovalOutcome:
    """Execute one unified approval workflow: optional H1 target read -> prompt -> audit/blocks."""
    prompt_host = ask.prompt_host
    targets: list[dict[str, Any]] | None = None
    page_url = ""

    if ask.describe_targets and ask.tool in ELEMENT_BOUND_TOOLS:
        # H1: read the exact target element BEFORE asking; fail closed if it cannot be read.
        targets, page_url, why = await describe_action_targets(
            state,
            ask.tool,
            ask.describe_args if ask.describe_args is not None else ask.args,
            source_key=ask.source_key,
            timeout=describe_timeout,
        )
        if targets is None:
            return ApprovalOutcome(
                approved=False,
                decision="target_unreadable",
                early_return=_fail_unreadable_target(state, ask, prompt_host, why),
                prompt_host=prompt_host,
            )
        _, page_host = extract_host(page_url) if page_url else ("", "")
        prompt_host = page_host or prompt_host

    panel_open = _side_panel_presence(state)
    mode_desc = describe_call_mode(state.policy, ask.source_key)

    call_kwargs: dict[str, Any] = {
        "tool": ask.prompt_tool or ask.tool,
        "args": ask.prompt_args if ask.prompt_args is not None else ask.args,
        "host": prompt_host,
        "reason": ask.reason,
        "risk_level": ask.risk_level,
        "source_key": ask.source_key,
        "allow_session_grant": ask.allow_session_grant,
        "tab_id": ask.tab_id if is_strict_int(ask.tab_id) else None,
    }
    if targets is not None or ask.describe_targets:
        call_kwargs["targets"] = targets
    if ask.agent_summary or ask.describe_targets:
        call_kwargs["agent_summary"] = ask.agent_summary

    approved, decision_label = await state._request_user_approval(**call_kwargs)

    effective_mode = ask.mode if ask.mode is not None else state.policy.mode_for(ask.source_key)
    audit_origin = ask.audit_origin if ask.audit_origin is not None else prompt_host

    if not approved:
        if (
            decision_label not in _NON_BLOCKING_DECISIONS
            and effective_mode != PermissionMode.UNATTENDED
        ):
            await _count_block(state, ask.source_key, "denied")
        timed_out = decision_label == "approval_timeout"
        if timed_out:
            refusal = _approval_timeout_error(
                state,
                subject=ask.tool,
                panel_open=panel_open,
                mode_desc=mode_desc,
                tail=ask.timeout_tail,
            )
            detail = (
                _approval_timeout_detail(state, ask.audit_timeout_subject)
                if ask.audit_timeout_subject
                else _approval_timeout_detail(state)
            )
        else:
            refusal = (
                f"Action denied by user ({decision_label}): {ask.deny_suffix}"
                if ask.deny_suffix
                else f"Action denied by user ({decision_label}): {ask.tool}"
            )
            detail = ask.audit_deny_detail

        state.record_audit(
            source=ask.source,
            tool=ask.tool,
            origin=audit_origin,
            decision=decision_label,
            ok=False,
            detail=detail,
        )
        if ask.record_telemetry_on_deny:
            state.telemetry.record_hub_tool(
                source=ask.source,
                tool=ask.tool,
                origin=audit_origin,
                decision=decision_label,
                ok=False,
                duration_ms=int((time.monotonic() - ask.started) * 1000) if ask.started else 0,
                url_cache_hit=ask.url_cache_hit,
                error=refusal,
                args=ask.args,
            )
        early_return: dict[str, Any] = {
            "ok": False,
            # Kept for callers that skip follow-up work after a refused approval (browser_batch);
            # approval_timeout says nobody answered
            "denied_by_user": True,
            **ask.extra_deny_fields,
            **({"approval_timeout": True} if timed_out else {}),
            "error": refusal,
        }
        return ApprovalOutcome(
            approved=False,
            decision=decision_label,
            early_return=early_return,
            targets=targets,
            page_url=page_url,
            prompt_host=prompt_host,
        )

    if ask.check_stopped_after_approve and state.stopped_by_user:
        return ApprovalOutcome(
            approved=False,
            decision="stopped_by_user",
            early_return=state._refuse_tool_while_stopped(
                ask.tool,
                ask.args,
                source=ask.source,
                current_url=page_url or ask.current_url,
            ),
            targets=targets,
            page_url=page_url,
            prompt_host=prompt_host,
        )

    return ApprovalOutcome(
        approved=True,
        decision=decision_label,
        targets=targets,
        page_url=page_url,
        prompt_host=prompt_host,
    )
