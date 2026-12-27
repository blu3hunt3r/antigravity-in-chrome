"""Chat turn lifecycle, prewarm, history, search, rename, pin, load, delete, and clear WS routes."""

from __future__ import annotations

import inspect
from typing import TYPE_CHECKING, Any

from pydantic import ValidationError

from hub.chat_admission import (
    _cancel_turn_for_ui,
    _maybe_prewarm,
    _prewarm_conversation,
)
from hub.pipeline.session_tabs import ensure_tab_router
from hub.policy import SIDEPANEL_SOURCE_KEY, sidepanel_chat_source_key
from hub.protocol import ChatCancelMsg, ChatSendMsg
from hub.runners.events import build_chat_error, build_turn_meta
from hub.tool_registry import clamp_int

if TYPE_CHECKING:
    from fastapi import WebSocket

    from hub.server import HubState


async def handle_prewarm_agent(state: HubState, websocket: WebSocket, data: dict[str, Any]) -> None:
    del websocket
    raw_model = data.get("model")
    raw_chat_id = data.get("chat_id")
    safe_chat_id = (
        raw_chat_id if isinstance(raw_chat_id, str) and raw_chat_id and len(raw_chat_id) <= 128 else None
    )
    model_arg = raw_model if isinstance(raw_model, str) and raw_model else None
    resume_conv = _prewarm_conversation(state, safe_chat_id)
    _maybe_prewarm(
        state,
        model=model_arg,
        chat_id=safe_chat_id,
        resume_conversation_id=resume_conv,
    )


async def handle_chat_send(state: HubState, websocket: WebSocket, data: dict[str, Any]) -> None:
    # Look up `safe_send_chat` via `hub.ws_handler` at call time so test monkeypatches apply.
    import hub.ws_handler as ws_handler

    try:
        chat_req = ChatSendMsg.model_validate(data)
    except (ValidationError, ValueError, TypeError) as exc:
        # F-N10 / V-14: Always echo `client_send_id` and scheduled metadata on validation failure
        # as a correlated `chat_error` so SendTracker and scheduled runners roll back cleanly.
        raw_csid = data.get("client_send_id")
        safe_csid = raw_csid if isinstance(raw_csid, str) and 0 < len(raw_csid) <= 64 else None
        raw_cid = data.get("chat_id")
        safe_cid = raw_cid if isinstance(raw_cid, str) and 0 < len(raw_cid) <= 128 else None
        raw_sched = data.get("scheduled_task")
        safe_sched = raw_sched if isinstance(raw_sched, str) and 0 < len(raw_sched) <= 128 else None
        raw_srun = data.get("scheduled_run_id")
        safe_srun = raw_srun if isinstance(raw_srun, str) and 0 < len(raw_srun) <= 128 else None
        err_frame = build_chat_error(
            error=f"Invalid chat_send payload: {str(exc)[:200]}",
            rejected="validation_error",
            meta=build_turn_meta(
                chat_id=safe_cid,
                scheduled_task=safe_sched,
                scheduled_run_id=safe_srun,
                client_send_id=safe_csid,
                include_unbounded_scheduled=True,
            ),
        )
        if websocket is not None:
            await websocket.send_json(err_frame)
        else:
            await state.broadcast_to_ui(err_frame)
        return
    # V-03: Synchronously register admission token before `_spawn_bg` so an immediate
    # `chat_cancel(client_send_id=...)` or `delete_chat` is never dropped in the pre-start gap.
    send_fn = ws_handler.safe_send_chat
    accepts_adm = False
    try:
        params = inspect.signature(send_fn).parameters
        accepts_adm = "admission_token" in params or any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
        )
    except (TypeError, ValueError):
        accepts_adm = False
    if accepts_adm:
        adm_token = state.runners.begin_admission(
            client_send_id=chat_req.client_send_id,
            chat_id=chat_req.chat_id,
            scheduled_task=chat_req.scheduled_task,
            scheduled_run_id=chat_req.scheduled_run_id,
        )
        state._spawn_bg(send_fn(state, chat_req, admission_token=adm_token))
    else:
        state._spawn_bg(send_fn(state, chat_req))


async def handle_chat_cancel(state: HubState, websocket: WebSocket, data: dict[str, Any]) -> None:
    del websocket
    cancel_req = ChatCancelMsg.model_validate(data)
    state._spawn_bg(
        _cancel_turn_for_ui(
            state,
            cancel_req.turn_id,
            chat_id=cancel_req.chat_id,
            client_send_id=cancel_req.client_send_id,
        )
    )


async def handle_get_history(state: HubState, websocket: WebSocket, data: dict[str, Any]) -> None:
    del data
    await websocket.send_json(
        {
            "type": "history_updated",
            "history": state.chat_store.list_summaries(),
            "activeChatId": state.chat_store.active_chat_id,
        }
    )


async def handle_search_history(state: HubState, websocket: WebSocket, data: dict[str, Any]) -> None:
    raw_query = data.get("query")
    query = raw_query[:500] if isinstance(raw_query, str) else ""
    limit = clamp_int(data.get("limit", 30), 1, 50, 30)
    results = state.chat_store.search_chats(query.strip(), limit=limit) if query.strip() else []
    await websocket.send_json(
        {
            "type": "history_search_results",
            "query": query,
            "results": results,
        }
    )


async def handle_rename_chat(state: HubState, websocket: WebSocket, data: dict[str, Any]) -> None:
    del websocket
    chat_id = str(data.get("chatId") or data.get("chat_id") or "")
    title = str(data.get("title") or "")
    updated = state.chat_store.rename_chat(chat_id, title)
    if updated is not None:
        for changed in state.chat_store.pop_changed_records():
            await state.broadcast_to_ui({"type": "chat_record", "chat": changed})
        await state.broadcast_to_ui(
            {
                "type": "history_updated",
                "history": state.chat_store.list_summaries(),
                "activeChatId": state.chat_store.active_chat_id,
            }
        )


async def handle_pin_chat(state: HubState, websocket: WebSocket, data: dict[str, Any]) -> None:
    del websocket
    chat_id = str(data.get("chatId") or data.get("chat_id") or "")
    pinned = bool(data.get("pinned", True))
    updated = state.chat_store.pin_chat(chat_id, pinned)
    if updated is not None:
        for changed in state.chat_store.pop_changed_records():
            await state.broadcast_to_ui({"type": "chat_record", "chat": changed})
        await state.broadcast_to_ui(
            {
                "type": "history_updated",
                "history": state.chat_store.list_summaries(),
                "activeChatId": state.chat_store.active_chat_id,
            }
        )


async def handle_load_chat(state: HubState, websocket: WebSocket, data: dict[str, Any]) -> None:
    chat_id = str(data.get("chatId") or "")
    found = state.chat_store.load_chat(chat_id)
    if found is not None:
        await websocket.send_json(
            {
                "type": "chat_loaded",
                "chat": found,
                "history": state.chat_store.list_summaries(),
            }
        )
        if not state.stopped_by_user:
            resume_conv = _prewarm_conversation(state, chat_id)
            _maybe_prewarm(
                state,
                model=None,
                chat_id=chat_id,
                resume_conversation_id=resume_conv,
                skip_if_override_busy=True,
            )


async def handle_delete_chat(state: HubState, websocket: WebSocket, data: dict[str, Any]) -> None:
    del websocket
    chat_id = str(data.get("chatId") or data.get("chat_id") or "").strip()
    if chat_id:
        # Snapshot override running state BEFORE chat_store.delete_chat clears streaming flags (C6).
        # Teardown always runs in strict Cancel -> Close/Evict -> Policy Reset order via RunnerManager.
        override_tid = state.runners.resolve_override_running_turn_id(chat_id)
        override_was_running = bool(
            state.runners.is_override_active() and state.runners.is_chat_running(chat_id)
        )
        state.runners.cancel_admissions_for_chat(chat_id, "Aborted because chat was deleted")
        if state.runners.is_override_active() and not override_was_running:
            await state.runners.stop_and_close_chat(
                chat_id,
                reason="Aborted because chat was deleted",
                reset_policy_scope=True,
            )
        else:
            state.runners.acquire_closing_barrier(chat_id)

            async def _delete_bg(
                cid: str = chat_id,
                tid: str | None = override_tid,
                was_running: bool = override_was_running,
            ) -> None:
                try:
                    await state.runners.stop_and_close_chat(
                        cid,
                        reason="Aborted because chat was deleted",
                        reset_policy_scope=True,
                        override_turn_id=tid,
                        override_was_running=was_running,
                    )
                finally:
                    state.runners.release_closing_barrier(cid)

            state._spawn_bg(_delete_bg())
    ensure_tab_router(state).unpin_chat_tab(chat_id)
    state._last_turn_context.pop(chat_id, None)
    state.plans_by_chat.pop(chat_id, None)
    state.chat_store.delete_chat(chat_id)
    await state.broadcast_to_ui(
        {
            "type": "history_updated",
            "history": state.chat_store.list_summaries(),
            "activeChatId": state.chat_store.active_chat_id,
        }
    )


async def handle_clear_chat(state: HubState, websocket: WebSocket, data: dict[str, Any]) -> None:
    del websocket
    requested_chat_id = str(data.get("chatId") or data.get("chat_id") or "").strip()
    prev_active = state.chat_store.active_chat_id
    any_running = state.runners.has_running_turns()

    # F-N5 / C-P1-4: NEVER fall back to `prev_active` for per-chat scoped cleanup when `chatId`
    # is omitted — an id-less clear_chat must never wipe a sibling chat's grants, plan, or ACP session.
    if requested_chat_id:
        if requested_chat_id == prev_active:
            state.chat_store.clear_active()
            state._default_plan = []
    elif not any_running:
        state.chat_store.clear_active()
        state._default_plan = []

    if not any_running:
        if hasattr(state, "_zoom_crops"):
            state._zoom_crops.clear()
        # Reset only the legacy unscoped side-panel policy scope; MCP/IPC sessions keep theirs
        state.policy.reset_source(SIDEPANEL_SOURCE_KEY)

    if requested_chat_id:
        state.runners.cancel_admissions_for_chat(
            requested_chat_id, "Aborted because chat was cleared"
        )
        chat_is_running = state.runners.is_chat_running(requested_chat_id)
        override_tid = state.runners.resolve_override_running_turn_id(requested_chat_id)

        if chat_is_running:
            # Synchronously enter closing barrier BEFORE `_spawn_bg` so a fast follow-up
            # `chat_send(chat_id=requested_chat_id)` waits for Cancel -> Close -> Reset (V-11).
            state.runners.acquire_closing_barrier(requested_chat_id)

            async def _clear_running_scope(
                cid: str = requested_chat_id,
                tid: str | None = override_tid,
                was_running: bool = chat_is_running,
            ) -> None:
                try:
                    # Strict teardown order: Cancel -> Close/Evict -> Context/Plan Wipe -> Policy Reset
                    await state.runners.stop_and_close_chat(
                        cid,
                        reason="Aborted because chat was cleared",
                        reset_policy_scope=False,
                        override_turn_id=tid,
                        override_was_running=was_running,
                    )
                    if not state.runners.is_chat_running(cid):
                        state._last_turn_context.pop(cid, None)
                        state.plans_by_chat.pop(cid, None)
                        state.policy.reset_source(sidepanel_chat_source_key(cid))
                finally:
                    state.runners.release_closing_barrier(cid)

            state._spawn_bg(_clear_running_scope())
        else:
            # V-11: Synchronously detach any idle ACP session (instant token revocation) and
            # clear context/plan/policy, then offload any blocking RPC/worker shutdown to background
            # behind the closing barrier so the WS receive loop NEVER stalls up to 5s!
            detached_acp = state.runners.detach_idle_acp_session(requested_chat_id)
            state._last_turn_context.pop(requested_chat_id, None)
            state.plans_by_chat.pop(requested_chat_id, None)
            state.policy.reset_source(sidepanel_chat_source_key(requested_chat_id))
            if detached_acp is not None or state.runners.has_live_chat_resource(requested_chat_id):
                state.runners.acquire_closing_barrier(requested_chat_id)

                async def _clear_idle_resources(
                    cid: str = requested_chat_id,
                    acp_sess: Any = detached_acp,
                ) -> None:
                    try:
                        if acp_sess is not None:
                            await state.runners.finish_detached_acp_session(acp_sess)
                        await state.runners.stop_and_close_chat(
                            cid,
                            reason="Aborted because chat was cleared",
                            reset_policy_scope=False,
                        )
                    finally:
                        state.runners.release_closing_barrier(cid)

                state._spawn_bg(_clear_idle_resources())

    await state.broadcast_to_ui(
        {
            "type": "history_updated",
            "history": state.chat_store.list_summaries(),
            "activeChatId": state.chat_store.active_chat_id,
        }
    )
    if not state.stopped_by_user:
        _maybe_prewarm(
            state,
            model=None,
            chat_id=None,
            resume_conversation_id=None,
            skip_if_override_busy=True,
        )
