"""Local-network stop resolution and Hub-written security notices (N6 / M10)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Literal

from hub.pipeline.approval_stage import ApprovalAsk, run_approval
from hub.pipeline.invoke_request import build_tool_invoke, resolve_caller, send_tool_invoke
from hub.pipeline.stages import _count_block
from hub.policy import (
    PermissionMode,
    PolicyDecision,
    extract_host,
    local_destination_host_port,
)
from hub.protocol import ToolInvokeResult
from hub.sanitizer import redact_secrets, sanitize_single_line
from hub.tool_registry import is_strict_int

if TYPE_CHECKING:
    from hub.server import HubState

# --- N6: loads the extension stopped because they reached an unapproved local address ---
# The extension's local-network guard (extension/lib/local_network_guard.js) stops a redirect, meta
# refresh, script navigation or DNS-rebound load into the local network and reports the facts (the URL and
# the address Chrome connected to). The Hub applies M10's rule to them: ask in strict / balanced /
# autonomous (approve once, no session grant), refuse in unattended unless the exact host:port is on
# local_network_allowlist, refuse the Hub port and remote-debugging endpoints always. Only the Hub sets
# _local_network_permit, the list of host:port the guard may let through for that call.
LOCAL_NETWORK_PERMIT_KEY = "_local_network_permit"
_LOCAL_STOP_MAX_HOPS = 3
_NAVIGATION_TOOLS = ("browser_navigate", "browser_navigate_history")


def _stop_fact(block: dict[str, Any], key: str, max_len: int = 500) -> str:
    return sanitize_single_line(redact_secrets(str(block.get(key) or "")), max_len=max_len)


async def _record_local_block(state: HubState, *, by_user: bool, source_key: str) -> None:
    """Count a refused local-network stop toward the safety gate, like every other refusal."""
    await _count_block(state, source_key, "denied" if by_user else "blocked")


async def _resolve_local_network_stop(
    state: HubState,
    res: ToolInvokeResult,
    *,
    tool: str,
    args: dict[str, Any],
    dispatch_args: dict[str, Any],
    source: str,
    source_key: str,
    pinned_tab_id: int | None,
    was_approved: bool,
    approval_reason: str,
    risk_level: str,
    call_mode: Literal["strict", "balanced", "autonomous", "unattended"] | None = None,
    expected_origin: str | None = None,
) -> tuple[ToolInvokeResult, dict[str, Any] | None, str]:
    """Apply M10's rule to a stop the extension reported. Returns (result, early_return, note).

    Navigation tools: the stop is the outcome of the navigation; on approval (or an allowlisted
    host:port) the Hub opens the stopped URL in that tab with a permit. Other tools are refused by the
    extension only when the tab already shows an unapproved local document; on approval they run again
    with a permit. A stop that left Chrome's blocked page is reported as an error, without asking.
    """
    note = ""
    caller = resolve_caller(
        state,
        source=source,
        source_key=source_key,
        resolve_scope=(source != "sidepanel"),
    )
    for _hop in range(_LOCAL_STOP_MAX_HOPS):
        block = res.local_network_block
        if res.ok or not isinstance(block, dict):
            return res, None, note
        phase = str(block.get("phase") or "")
        if phase == "before" and block.get("error_page"):
            return res, None, note
        is_nav_tool = tool in _NAVIGATION_TOOLS or (
            tool == "browser_session_tabs" and str(args.get("action") or "").strip().lower() == "open"
        )
        if phase != "before" and not is_nav_tool:
            return res, None, note
        url = str(block.get("url") or "")
        ip = str(block.get("ip") or "")
        why = _stop_fact(block, "why", 200)
        evaluation = state.policy.evaluate_local_network_stop(
            url,
            connected_ip=ip or None,
            address_space=str(block.get("address_space") or "") or None,
            reported_why=why,
            source_key=source_key,
        )
        _, host = extract_host(url)
        host_port = (
            local_destination_host_port(url, (ip,) if ip else ())
            or _stop_fact(block, "host_port", 300)
            or host
        )
        raw_tab = block.get("tab_id")
        tab_id = (
            pinned_tab_id
            if pinned_tab_id is not None
            else (raw_tab if is_strict_int(raw_tab) else args.get("tab_id"))
        )
        safe_url = _stop_fact(block, "url")
        from_url = _stop_fact(block, "from_url")
        lead = (
            f"{tool} was refused on a tab showing {safe_url}"
            if phase == "before"
            else (
                f"{from_url} tried to open {safe_url}"
                if from_url and from_url != safe_url
                else f"The navigation reached {safe_url}"
            )
        )
        if evaluation is not None and evaluation.decision == PolicyDecision.DENY:
            if state.policy.mode_for(source_key) != PermissionMode.UNATTENDED:
                await _record_local_block(state, by_user=False, source_key=source_key)
            state.record_audit(
                source=source,
                tool=tool,
                origin=host or safe_url,
                decision="denied_policy",
                ok=False,
                detail=f"local network stop: {evaluation.reason}",
            )
            return res, {
                "ok": False,
                "denied_policy": True,
                "local_network_blocked": True,
                "error": f"Blocked by security policy: {lead}. {evaluation.reason}",
            }, note
        if evaluation is not None:
            suffix = f"{lead}, a local network address ({why or host_port}). Nothing from it was loaded."
            outcome = await run_approval(
                state,
                ApprovalAsk(
                    tool=tool,
                    prompt_tool="browser_navigate",
                    args=args,
                    prompt_args={
                        "url": url,
                        **({"tab_id": tab_id} if is_strict_int(tab_id) else {}),
                    },
                    source=source,
                    source_key=source_key,
                    prompt_host=host or host_port,
                    audit_origin=host or safe_url,
                    reason=f"{lead}. {evaluation.reason}",
                    risk_level="high",
                    allow_session_grant=False,
                    tab_id=tab_id if is_strict_int(tab_id) else None,
                    record_telemetry_on_deny=False,
                    audit_deny_detail=f"User denied local network destination {host_port}",
                    audit_timeout_subject=f"local network destination {host_port}",
                    timeout_tail=suffix,
                    deny_suffix=suffix,
                    extra_deny_fields={"local_network_blocked": True},
                    check_stopped_after_approve=False,
                ),
            )
            if not outcome.approved:
                return res, outcome.early_return, note
            note = f"{lead}; the user approved {host_port} for this tab."
        else:
            note = f"{lead}; {host_port} is on local_network_allowlist."
        permit = [host_port] if host_port else []
        if phase == "before":
            again_args = {**dispatch_args, LOCAL_NETWORK_PERMIT_KEY: permit}
            req = build_tool_invoke(
                caller,
                tool=tool,
                args=again_args,
                pinned_tab_id=pinned_tab_id,
                approved_by_user=was_approved,
                approval_reason=approval_reason,
                risk_level=risk_level,
                expected_origin=expected_origin,
                call_mode=call_mode,
                inject_session_scope=True,
            )
            res = await send_tool_invoke(state, req, source_key=source_key)
        else:
            nav_args: dict[str, Any] = {"url": url, LOCAL_NETWORK_PERMIT_KEY: permit}
            reopen_tab_id = tab_id if is_strict_int(tab_id) else None
            if reopen_tab_id is not None:
                nav_args["tab_id"] = reopen_tab_id
            if args.get("return_snapshot"):
                nav_args["return_snapshot"] = True
            req = build_tool_invoke(
                caller,
                tool="browser_navigate",
                args=nav_args,
                pinned_tab_id=reopen_tab_id,
                approved_by_user=evaluation is not None,
                approval_reason=evaluation.reason if evaluation is not None else "local_network_allowlist",
                risk_level="high",
                call_mode=call_mode,
                inject_session_scope=True,
            )
            res = await send_tool_invoke(state, req, source_key=source_key)
    return res, None, note


def _local_network_notice(items: Any, mode_is_unattended: bool) -> str:
    """Hub-written notice for stops the agent was not told about yet (iframes, self-navigating pages)."""
    if not isinstance(items, list) or not items:
        return ""
    parts = []
    for item in items[:5]:
        if not isinstance(item, dict):
            continue
        url = sanitize_single_line(redact_secrets(str(item.get("url") or "")), max_len=300)
        why = sanitize_single_line(redact_secrets(str(item.get("why") or "")), max_len=160)
        frame = "an iframe" if item.get("frame") == "sub" else "the page"
        if url:
            parts.append(f"{frame} tried to open {url} ({why})" if why else f"{frame} tried to open {url}")
    if not parts:
        return ""
    how = (
        "In unattended mode it stays blocked unless its host:port is on local_network_allowlist."
        if mode_is_unattended
        else "To open it, call browser_navigate with that URL; the user is asked first."
    )
    return (
        "Stopped loads into the local network that were not approved: "
        + "; ".join(parts)
        + ". Nothing from them was loaded. "
        + how
    )


def _local_block_error_notice(block: dict[str, Any], mode_is_unattended: bool) -> str:
    """Hub-written reason next to the fenced extension error when a tool was refused on a stopped load."""
    url = _stop_fact(block, "url", 300)
    why = _stop_fact(block, "why", 160)
    what = f"{url}, a local network address that was not approved" + (f" ({why})" if why else "")
    if block.get("error_page"):
        lead = f"The tab shows Chrome's blocked page for {what}."
    else:
        lead = f"The load of {what} was stopped."
    if block.get("hard_blocked"):
        how = "That address is always blocked."
    elif mode_is_unattended:
        how = "In unattended mode it stays blocked unless its host:port is on local_network_allowlist."
    else:
        how = "To open it, call browser_navigate with that URL; the user is asked first."
    return f"{lead} Nothing from it was loaded. {how}"
