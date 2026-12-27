"""Canonical caller identity resolution and single ToolInvokeRequest construction & transport.

Architectural Invariant:
- ``build_tool_invoke`` is the ONLY constructor of ``ToolInvokeRequest`` in the Hub.
- ``req.source == "sidepanel"`` if and only if ``is_sidepanel_source(caller.source_key)`` is True.
- Unverified callers claiming ``source="sidepanel"`` (including ``source_key=None``) are always
  downgraded to ``"mcp"`` with ``chat_id=None``.
"""

from __future__ import annotations

import asyncio
import secrets
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal

from hub.policy import (
    is_sidepanel_source,
    policy_source_key,
    sidepanel_chat_id,
    source_kind_from_key,
)
from hub.protocol import ToolInvokeRequest, ToolInvokeResult

if TYPE_CHECKING:
    from hub.server import HubState

WireSource = Literal["sidepanel", "mcp", "sdk"]


@dataclass(frozen=True)
class CallerIdentity:
    """Verified Hub-side caller identity used for policy scoping, wire framing, and audit."""

    source_key: str | None
    wire_source: WireSource
    chat_id: str | None


def _resolve_state_source_key(
    state: HubState,
    source: str,
    client_session: str | None,
) -> str:
    resolver = getattr(state, "resolve_policy_source_key", None)
    if callable(resolver):
        return str(resolver(source, client_session))
    return policy_source_key(
        source,
        client_session,
        sidepanel_session=getattr(state, "sidepanel_client_session", None),
    )


def resolve_caller(
    state: HubState,
    *,
    source: str | None = "mcp",
    client_session: str | None = None,
    source_key: str | None = None,
    resolve_scope: bool = True,
) -> CallerIdentity:
    """Resolve canonical `(source_key, wire_source, chat_id)` for a tool invocation or probe.

    When ``source_key`` is provided it is treated as the already-resolved policy scope key.
    When ``source_key`` is ``None`` and ``resolve_scope`` is True, the scope key is resolved
    against ``state`` (verifying any Side Panel secret). When ``resolve_scope`` is False
    (internal probes with no caller scope), ``source_key`` remains ``None`` and ``wire_source``
    can never be ``"sidepanel"``.
    """
    raw_src = source if source in ("sidepanel", "mcp", "sdk") else "mcp"
    resolved_key: str | None = (
        source_key.strip() if isinstance(source_key, str) and source_key.strip() else None
    )
    if resolved_key is None and resolve_scope:
        resolved_key = _resolve_state_source_key(state, raw_src, client_session)

    if is_sidepanel_source(resolved_key):
        wire_source: WireSource = "sidepanel"
        chat_id = sidepanel_chat_id(resolved_key)
    else:
        key_kind = source_kind_from_key(resolved_key)
        if resolved_key is not None:
            wire_source = "sdk" if key_kind == "sdk" else "mcp"
        else:
            wire_source = "sdk" if raw_src == "sdk" else "mcp"
        chat_id = None

    return CallerIdentity(
        source_key=resolved_key,
        wire_source=wire_source,
        chat_id=chat_id,
    )


def build_tool_invoke(
    caller: CallerIdentity,
    *,
    tool: str,
    args: dict[str, Any],
    request_id: str | None = None,
    pinned_tab_id: int | None = None,
    approved_by_user: bool = False,
    approval_reason: str = "",
    risk_level: str = "low",
    expected_origin: str | None = None,
    call_mode: Literal["strict", "balanced", "autonomous", "unattended"] | None = None,
    inject_session_scope: bool = True,
) -> ToolInvokeRequest:
    """Construct the sole validated ``ToolInvokeRequest`` frame for Hub -> Extension dispatch."""
    verified_sidepanel = is_sidepanel_source(caller.source_key)
    wire_source: WireSource
    if verified_sidepanel:
        wire_source = "sidepanel"
    elif caller.wire_source == "sdk":
        wire_source = "sdk"
    else:
        wire_source = "mcp"

    wire_chat_id = (
        caller.chat_id or sidepanel_chat_id(caller.source_key)
        if wire_source == "sidepanel"
        else None
    )

    wire_args = dict(args)
    if inject_session_scope:
        wire_args.pop("_session_scope", None)
        if caller.source_key:
            wire_args["_session_scope"] = caller.source_key

    return ToolInvokeRequest(
        request_id=request_id or secrets.token_hex(12),
        tool=tool,
        args=wire_args,
        source=wire_source,
        require_approval=False,
        approved_by_user=approved_by_user,
        approval_reason=approval_reason,
        risk_level=risk_level,
        pinned_tab_id=pinned_tab_id,
        expected_origin=expected_origin if approved_by_user else None,
        call_mode=call_mode,
        chat_id=wire_chat_id,
    )


def _schedule_ext_tool_cancel(state: HubState, request_id: str) -> None:
    """Best-effort abort an in-flight extension tool call after Hub cancellation or timeout."""

    async def _notify_ext_cancel() -> None:
        payload = {"type": "tool_cancel", "request_id": request_id}
        try:
            send_fn = getattr(state, "send_to_extension", None)
            if callable(send_fn):
                await asyncio.wait_for(send_fn(payload), timeout=1.0)
                return
            if state.extension_ws is not None:
                await asyncio.wait_for(state.extension_ws.send_json(payload), timeout=1.0)
        except Exception:
            pass

    spawn_bg = getattr(state, "_spawn_bg", None)
    if callable(spawn_bg):
        spawn_bg(_notify_ext_cancel())
    else:
        asyncio.create_task(_notify_ext_cancel())


async def send_tool_invoke(
    state: HubState,
    req: ToolInvokeRequest,
    *,
    timeout: float | None = None,
    source_key: str | None = None,
    check_stopped: bool = True,
    cancel_on_abort: bool = True,
) -> ToolInvokeResult:
    """Send a constructed ``ToolInvokeRequest`` over the extension WebSocket and await its reply."""
    if check_stopped and getattr(state, "stopped_by_user", False):
        return ToolInvokeResult(
            request_id="stopped",
            ok=False,
            error="Stopped by user: browser tools are paused until the user resumes from the Antigravity side panel.",
            denied_by_user=True,
        )
    ws = state.extension_ws
    if ws is None:
        return ToolInvokeResult(
            request_id="disconnected",
            ok=False,
            error="Chrome extension is not connected to the Antigravity Hub.",
        )

    effective_timeout = (
        float(timeout)
        if timeout is not None
        else float(state.config.tool_timeout_seconds)
    )
    request_id = req.request_id
    fut: asyncio.Future[ToolInvokeResult] = asyncio.get_running_loop().create_future()
    state._pending_tools[request_id] = fut
    tool_sources = getattr(state, "_pending_tool_sources", None)
    effective_source_key = (
        source_key.strip()
        if isinstance(source_key, str) and source_key.strip()
        else (
            str(req.args.get("_session_scope")).strip()
            if isinstance(req.args, dict) and isinstance(req.args.get("_session_scope"), str) and req.args.get("_session_scope").strip()
            else None
        )
    )
    if isinstance(tool_sources, dict) and effective_source_key:
        tool_sources[request_id] = effective_source_key

    try:
        if check_stopped and getattr(state, "stopped_by_user", False):
            state._pending_tools.pop(request_id, None)
            if isinstance(tool_sources, dict):
                tool_sources.pop(request_id, None)
            return ToolInvokeResult(
                request_id=request_id,
                ok=False,
                error="Stopped by user: browser tools are paused until the user resumes from the Antigravity side panel.",
                denied_by_user=True,
            )
        await ws.send_json(req.model_dump())
        return await asyncio.wait_for(fut, timeout=effective_timeout)
    except (asyncio.CancelledError, asyncio.TimeoutError):
        state._pending_tools.pop(request_id, None)
        if isinstance(tool_sources, dict):
            tool_sources.pop(request_id, None)
        if cancel_on_abort:
            _schedule_ext_tool_cancel(state, request_id)
        raise
    except BaseException:
        state._pending_tools.pop(request_id, None)
        if isinstance(tool_sources, dict):
            tool_sources.pop(request_id, None)
        raise
