"""Signed control actions (approval, policy, resume, site instructions) and emergency stop WS routes."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any

from hub.chat_admission import _emergency_stop_for_ui
from hub.protocol import ApprovalDecisionMsg, PolicyUpdateMsg, ResumeMsg

if TYPE_CHECKING:
    from fastapi import WebSocket

    from hub.server import HubState


async def handle_approval_decision(state: HubState, websocket: WebSocket, body: dict[str, Any]) -> None:
    del websocket
    decision = ApprovalDecisionMsg.model_validate(body)
    resolved = state.resolve_approval(decision)
    if resolved and decision.decision in ("allow_domain_session", "approve_tool_host_session"):
        await state.broadcast_to_ui({"type": "policy_state", "policy": state.policy_snapshot()})


async def handle_get_site_instructions(state: HubState, websocket: WebSocket, data: dict[str, Any]) -> None:
    del data
    await websocket.send_json(
        {
            "type": "site_instructions_updated",
            "instructions": state.chat_store.list_site_instructions(),
        }
    )


async def handle_save_site_instructions(state: HubState, websocket: WebSocket, body: dict[str, Any]) -> None:
    del websocket
    raw_rules = body.get("instructions")
    if raw_rules is None:
        raw_rules = []
    if not isinstance(raw_rules, list):
        raise ValueError("instructions must be a list")
    saved = state.chat_store.save_site_instructions(raw_rules)
    await state.broadcast_to_ui(
        {
            "type": "site_instructions_updated",
            "instructions": saved,
        }
    )


async def handle_emergency_stop(state: HubState, websocket: WebSocket, data: dict[str, Any]) -> None:
    del websocket, data
    # Latch first, synchronously, so no tool call can slip in before the async cleanup runs
    state.engage_stop_latch()
    state._spawn_bg(_emergency_stop_for_ui(state))


async def handle_resume(state: HubState, websocket: WebSocket, body: dict[str, Any]) -> None:
    del websocket
    resume_req = ResumeMsg.model_validate(body)
    await state.resume_after_stop(reason=resume_req.reason or "side_panel")


async def handle_policy_update(state: HubState, websocket: WebSocket, body: dict[str, Any]) -> None:
    del websocket
    upd = PolicyUpdateMsg.model_validate(body)
    snap = state.apply_policy_update(upd, persist=False)
    await asyncio.to_thread(state._save_persisted_policy)
    await state.broadcast_to_ui({"type": "policy_state", "policy": snap})


async def handle_managed_policy_sync(
    state: HubState, websocket: WebSocket, data: dict[str, Any]
) -> None:
    del websocket
    managed = data.get("managed")
    if not isinstance(managed, dict):
        raise ValueError("managed must be a JSON object")
    applied = state.policy.apply_managed_policy(managed)
    state.record_audit(
        source="hub",
        tool="managed_policy_sync",
        origin="",
        decision="applied",
        ok=True,
        detail=(
            f"active={applied['active']} blocked={len(applied['blocked_url_patterns'])} "
            f"allowed={len(applied['allowed_url_patterns'])} "
            f"disable_js={applied['disable_evaluate_js']} "
            f"disable_webmcp={applied['disable_webmcp']} "
            f"disable_code_mode={applied['disable_code_mode']}"
        ),
    )
    await state.broadcast_to_ui({"type": "policy_state", "policy": state.policy_snapshot()})
