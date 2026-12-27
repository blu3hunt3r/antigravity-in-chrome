"""Semantic memory CRUD WebSocket routes."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from hub.tool_registry import clamp_int

if TYPE_CHECKING:
    from fastapi import WebSocket

    from hub.server import HubState


async def handle_get_memories(state: HubState, websocket: WebSocket, data: dict[str, Any]) -> None:
    raw_scope = data.get("scope")
    mem_scope = raw_scope if isinstance(raw_scope, str) and raw_scope.strip() else None
    limit = clamp_int(data.get("limit", 60), 1, 200, 60)
    await websocket.send_json(
        {
            "type": "memories_updated",
            "enabled": state.semantic_memory.enabled,
            "memories": state.semantic_memory.list_memories(scope=mem_scope, limit=limit),
        }
    )


async def handle_add_memory(state: HubState, websocket: WebSocket, data: dict[str, Any]) -> None:
    raw_scope = data.get("scope")
    mem_scope = raw_scope.strip() if isinstance(raw_scope, str) and raw_scope.strip() else "global"
    raw_summary = data.get("summary")
    mem_summary = raw_summary if isinstance(raw_summary, str) else ""
    raw_cat = data.get("category")
    mem_category = raw_cat.strip() if isinstance(raw_cat, str) and raw_cat.strip() else "preference"
    added = state.semantic_memory.add_manual_memory(
        scope=mem_scope,
        summary=mem_summary,
        category=mem_category,
        denied_domains=state.policy.denied_domains,
        sensitive_domains=state.policy.sensitive_domains,
    )
    if added is None:
        await websocket.send_json(
            {
                "type": "ui_error",
                "code": "memory_rejected",
                "error": (
                    "Memory was not saved: sensitive/private domains, local addresses, "
                    "secrets, PII, or invalid entries are blocked by the privacy floor."
                ),
            }
        )
        return
    await state.broadcast_to_ui(
        {
            "type": "memories_updated",
            "enabled": state.semantic_memory.enabled,
            "memories": state.semantic_memory.list_memories(limit=60),
        }
    )


async def handle_delete_memory(state: HubState, websocket: WebSocket, data: dict[str, Any]) -> None:
    del websocket
    mem_id = str(data.get("memory_id") or data.get("id") or "").strip()
    state.semantic_memory.delete_memory(mem_id)
    await state.broadcast_to_ui(
        {
            "type": "memories_updated",
            "enabled": state.semantic_memory.enabled,
            "memories": state.semantic_memory.list_memories(limit=60),
        }
    )


async def handle_clear_memories(state: HubState, websocket: WebSocket, data: dict[str, Any]) -> None:
    del websocket
    raw_scope = data.get("scope")
    mem_scope = raw_scope if isinstance(raw_scope, str) and raw_scope.strip() else None
    state.semantic_memory.clear_memories(scope=mem_scope)
    await state.broadcast_to_ui(
        {
            "type": "memories_updated",
            "enabled": state.semantic_memory.enabled,
            "memories": state.semantic_memory.list_memories(limit=60),
        }
    )


async def handle_set_memory_enabled(state: HubState, websocket: WebSocket, data: dict[str, Any]) -> None:
    del websocket
    state.semantic_memory.set_enabled(bool(data.get("enabled")))
    await state.broadcast_to_ui(
        {
            "type": "memories_updated",
            "enabled": state.semantic_memory.enabled,
            "memories": state.semantic_memory.list_memories(limit=60),
        }
    )
