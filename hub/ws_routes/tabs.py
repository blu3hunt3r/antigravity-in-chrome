"""Tab-state sync, tool results, heartbeat ping, and Side Panel presence WebSocket routes."""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

from hub.pipeline.session_tabs import apply_tab_state_sync
from hub.protocol import ToolInvokeResult

if TYPE_CHECKING:
    from fastapi import WebSocket

    from hub.server import HubState


async def handle_ping(state: HubState, websocket: WebSocket, data: dict[str, Any]) -> None:
    del state, data
    await websocket.send_json({"type": "pong", "ts": int(time.time() * 1000)})


async def handle_tab_state_sync(state: HubState, websocket: WebSocket, data: dict[str, Any]) -> None:
    del websocket
    apply_tab_state_sync(state, data)


async def handle_tool_result(state: HubState, websocket: WebSocket, data: dict[str, Any]) -> None:
    del websocket
    res = ToolInvokeResult.model_validate(data)
    state.resolve_tool_result(res)


async def handle_sidepanel_presence(state: HubState, websocket: WebSocket, data: dict[str, Any]) -> None:
    # The service worker says whether any side panel page is open (informational: approval
    # timeout messages say whether anyone could have seen the prompt)
    del websocket
    state.sidepanel_open = bool(data.get("open"))
