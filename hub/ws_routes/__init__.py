"""Declarative WebSocket route registry with explicit privilege and control-signature flags."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from hub.ws_routes.chat import (
    handle_chat_cancel,
    handle_chat_send,
    handle_clear_chat,
    handle_delete_chat,
    handle_get_history,
    handle_load_chat,
    handle_pin_chat,
    handle_prewarm_agent,
    handle_rename_chat,
    handle_search_history,
)
from hub.ws_routes.control import (
    handle_approval_decision,
    handle_emergency_stop,
    handle_get_site_instructions,
    handle_managed_policy_sync,
    handle_policy_update,
    handle_resume,
    handle_save_site_instructions,
)
from hub.ws_routes.diagnostics import (
    handle_get_audit,
    handle_get_diagnostics,
    handle_recording_control,
    handle_refresh_models,
)
from hub.ws_routes.memory import (
    handle_add_memory,
    handle_clear_memories,
    handle_delete_memory,
    handle_get_memories,
    handle_set_memory_enabled,
)
from hub.ws_routes.tabs import (
    handle_ping,
    handle_sidepanel_presence,
    handle_tab_state_sync,
    handle_tool_result,
)
from hub.ws_routes.voice import (
    handle_voice_model_download,
    handle_voice_prewarm,
    handle_voice_transcribe,
)

if TYPE_CHECKING:
    from fastapi import WebSocket

    from hub.server import HubState

WsRouteHandler = Callable[["HubState", "WebSocket", dict[str, Any]], Awaitable[None]]


@dataclass(frozen=True)
class WsRoute:
    """Declarative route descriptor enforcing WS privilege & signed-control gates before dispatch."""

    handler: WsRouteHandler
    privileged: bool = True
    control_signed: bool = False
    silent_if_unprivileged: bool = False
    audit_silent_rejection: bool = False


ROUTES: dict[str, WsRoute] = {
    # Public liveness heartbeat
    "ping": WsRoute(handle_ping, privileged=False, control_signed=False),
    # Extension-only transport/state messages (silently ignored on non-extension sockets)
    "tab_state_sync": WsRoute(
        handle_tab_state_sync, privileged=True, control_signed=False, silent_if_unprivileged=True
    ),
    "tool_result": WsRoute(
        handle_tool_result, privileged=True, control_signed=False, silent_if_unprivileged=True
    ),
    "sidepanel_presence": WsRoute(
        handle_sidepanel_presence, privileged=True, control_signed=False, silent_if_unprivileged=True
    ),
    "managed_policy_sync": WsRoute(
        handle_managed_policy_sync,
        privileged=True,
        control_signed=False,
        silent_if_unprivileged=True,
        audit_silent_rejection=True,
    ),
    # Signed control messages (verified control envelope required; handler receives signed body)
    "approval_decision": WsRoute(handle_approval_decision, privileged=True, control_signed=True),
    "save_site_instructions": WsRoute(handle_save_site_instructions, privileged=True, control_signed=True),
    "resume": WsRoute(handle_resume, privileged=True, control_signed=True),
    "policy_update": WsRoute(handle_policy_update, privileged=True, control_signed=True),
    # Privileged Side Panel / extension actions
    "emergency_stop": WsRoute(handle_emergency_stop, privileged=True, control_signed=False),
    "get_site_instructions": WsRoute(handle_get_site_instructions, privileged=True, control_signed=False),
    "prewarm_agent": WsRoute(handle_prewarm_agent, privileged=True, control_signed=False),
    "chat_send": WsRoute(handle_chat_send, privileged=True, control_signed=False),
    "chat_cancel": WsRoute(handle_chat_cancel, privileged=True, control_signed=False),
    "get_history": WsRoute(handle_get_history, privileged=True, control_signed=False),
    "search_history": WsRoute(handle_search_history, privileged=True, control_signed=False),
    "rename_chat": WsRoute(handle_rename_chat, privileged=True, control_signed=False),
    "pin_chat": WsRoute(handle_pin_chat, privileged=True, control_signed=False),
    "load_chat": WsRoute(handle_load_chat, privileged=True, control_signed=False),
    "delete_chat": WsRoute(handle_delete_chat, privileged=True, control_signed=False),
    "clear_chat": WsRoute(handle_clear_chat, privileged=True, control_signed=False),
    "get_memories": WsRoute(handle_get_memories, privileged=True, control_signed=False),
    "add_memory": WsRoute(handle_add_memory, privileged=True, control_signed=False),
    "delete_memory": WsRoute(handle_delete_memory, privileged=True, control_signed=False),
    "clear_memories": WsRoute(handle_clear_memories, privileged=True, control_signed=False),
    "set_memory_enabled": WsRoute(handle_set_memory_enabled, privileged=True, control_signed=False),
    "recording_control": WsRoute(handle_recording_control, privileged=True, control_signed=False),
    "get_audit": WsRoute(handle_get_audit, privileged=True, control_signed=False),
    "get_diagnostics": WsRoute(handle_get_diagnostics, privileged=True, control_signed=False),
    "refresh_models": WsRoute(handle_refresh_models, privileged=True, control_signed=False),
    "voice_prewarm": WsRoute(handle_voice_prewarm, privileged=True, control_signed=False),
    "voice_model_download": WsRoute(handle_voice_model_download, privileged=True, control_signed=False),
    "voice_transcribe": WsRoute(handle_voice_transcribe, privileged=True, control_signed=False),
}

__all__ = ["ROUTES", "WsRoute", "WsRouteHandler"]
