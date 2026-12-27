"""Side Panel chat turn admission, backend selection (ACP vs CLI pool), prewarm, and cancellation."""

from __future__ import annotations

import logging
import secrets
from typing import TYPE_CHECKING, Any

from hub.acp_runner import AgyAcpDaemon, select_effective_model
from hub.pipeline.session_tabs import ensure_tab_router
from hub.policy import SIDEPANEL_SOURCE_KEY, extract_host, sidepanel_chat_source_key
from hub.protocol import ChatSendMsg
from hub.runners.events import (
    build_busy_rejection,
    build_chat_cancel_ignored,
    build_chat_canceled,
    build_chat_error,
    build_turn_meta,
)
from hub.runners.manager import AdmissionToken, mcp_http_is_live
from hub.sanitizer import redact_event_payload
from hub.tool_registry import is_strict_int

if TYPE_CHECKING:
    from hub.server import HubState

logger = logging.getLogger(__name__)


def _mcp_http_is_live(state: HubState) -> bool:
    """True when the Hub's in-process Streamable HTTP `/mcp` runtime is mounted and running."""
    return mcp_http_is_live(state)


def _should_use_acp(state: HubState) -> bool:
    """Return True when the multiplexed `AgyAcpDaemon` backend should handle Side Panel turns."""
    return state.runners.should_use_acp()


def _active_backend(state: HubState) -> Any:
    """Return the active Side Panel backend (`AgyAcpDaemon` or `AgyRunnerPool`), creating ACP lazily."""
    return state.runners.active_backend()


def _running_turns(state: HubState) -> list[dict[str, Any]]:
    """Return active running turns across override runner, runner pool, and ACP daemon."""
    return state.runners.running_turns()


def _is_chat_running(state: HubState, chat_id: str | None) -> bool:
    return state.runners.is_chat_running(chat_id)


def _max_concurrent_turns(state: HubState) -> int:
    return state.runners.max_concurrent_turns()


async def _emergency_stop_for_ui(state: HubState) -> None:
    """Run Hub emergency_stop across all live runner backends (override, ACP, CLI pool)."""
    await state.emergency_stop(latch=False)


def _prewarm_conversation(state: HubState, chat_id: Any) -> str | None:
    """The agy conversation to prewarm for the chat the Side Panel shows, as the Hub stores it.

    None (an empty new conversation) for no chat, an unknown chat, a chat without a conversation, or
    a deleted conversation, which is never resumed (C3).
    """
    if not isinstance(chat_id, str) or not chat_id or len(chat_id) > 128:
        return None
    rec = state.chat_store.get_chat(chat_id)
    conv = rec.get("conversationId") if rec else None
    if not isinstance(conv, str) or not conv or conv in state.chat_store.deleted_conversation_ids:
        return None
    return conv


def _maybe_prewarm(
    state: HubState,
    *,
    model: str | None = None,
    chat_id: str | None = None,
    resume_conversation_id: str | None = None,
    skip_if_override_busy: bool = False,
) -> None:
    """Schedule background backend prewarm across override runner, ACP daemon, or CLI pool."""
    state.runners.schedule_prewarm(
        model=model,
        chat_id=chat_id,
        resume_conversation_id=resume_conversation_id,
        skip_if_override_busy=skip_if_override_busy,
    )


def _busy_rejection(
    req: ChatSendMsg,
    *,
    error: str,
    rejected_chat_id: str | None,
    running_turn_id: str | None,
    running_chat_id: str | None,
    running_turns: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build a canonical `chat_error` busy-rejection payload carrying `scheduled_run_id` and `client_send_id`."""
    return build_busy_rejection(
        error=error,
        rejected_chat_id=rejected_chat_id,
        running_turn_id=running_turn_id,
        running_chat_id=running_chat_id,
        running_turns=running_turns,
        scheduled_task=req.scheduled_task,
        scheduled_run_id=req.scheduled_run_id,
        client_send_id=req.client_send_id,
    )


def _send_prompt_kwargs(
    req: ChatSendMsg,
    *,
    prompt: str,
    model: str | None,
    new_conversation: bool,
    resume_conversation_id: str | None,
    turn_id: str,
    chat_id: str,
    site_instructions: list[dict[str, Any]],
    recalled_memories: list[dict[str, Any]],
) -> dict[str, Any]:
    """Assemble the unified kwargs passed to `agent_runner`/`acp_daemon`/`runner_pool` `send_prompt`."""
    kw: dict[str, Any] = {
        "prompt": prompt,
        "model": model,
        "active_tab_id": req.active_tab_id,
        "active_tab_url": req.active_tab_url,
        "active_tab_title": req.active_tab_title,
        "grouped_tabs": req.grouped_tabs,
        "new_conversation": new_conversation,
        "resume_conversation_id": resume_conversation_id,
        "attached_image_base64": req.attached_image_base64,
        "attached_files": req.attached_files,
        "mentioned_tabs": req.mentioned_tabs,
        "turn_id": turn_id,
        "chat_id": chat_id,
        "scheduled_task": req.scheduled_task,
        "scheduled_run_id": req.scheduled_run_id,
        "site_instructions": site_instructions,
        "recalled_memories": recalled_memories,
    }
    if req.client_send_id:
        kw["client_send_id"] = req.client_send_id
    return kw


def _turn_exception_event(req: ChatSendMsg, *, error: str, turn_id: str, chat_id: str) -> dict[str, Any]:
    return build_chat_error(
        error=error,
        meta=build_turn_meta(
            turn_id=turn_id,
            chat_id=chat_id,
            scheduled_task=req.scheduled_task,
            scheduled_run_id=req.scheduled_run_id,
            client_send_id=req.client_send_id,
        ),
    )


async def _rollback_unstarted_turn(
    state: HubState,
    *,
    chat_id: str | None,
    turn_id: str | None,
    created_new_chat: bool,
    telemetry_started: bool,
    reason: str,
    rewind_snapshot: dict[str, Any] | None = None,
    pop_user_msg: bool = True,
) -> None:
    """Undo persisted user message, edit-rewind, in-flight buffer, context, and telemetry on pre-start rejection (V-05 / F-3)."""
    changed = False
    if chat_id:
        changed = state.chat_store.rollback_unstarted_user_message(
            chat_id,
            delete_if_empty=created_new_chat,
            rewind_snapshot=rewind_snapshot,
            pop_user_msg=pop_user_msg,
        )
        state._last_turn_context.pop(chat_id, None)
    if telemetry_started and turn_id:
        state.telemetry.record_agent_event(
            build_chat_error(
                error=reason,
                meta=build_turn_meta(turn_id=turn_id, chat_id=chat_id),
            )
        )
    for rec in state.chat_store.pop_changed_records():
        await state.broadcast_to_ui({"type": "chat_record", "chat": rec})
    if changed:
        await state.broadcast_to_ui(
            {
                "type": "history_updated",
                "history": state.chat_store.list_summaries(),
                "activeChatId": state.chat_store.active_chat_id,
            }
        )


def _close_aborted_turn_state(
    state: HubState,
    req: ChatSendMsg,
    *,
    chat_id: str | None,
    turn_id: str | None,
    telemetry_started: bool,
) -> None:
    """Clear in-flight chat_store & telemetry bookkeeping when a reservation was already canceled/evicted."""
    if chat_id:
        state.chat_store.clear_in_flight(chat_id=chat_id)
        state._last_turn_context.pop(chat_id, None)
    if telemetry_started and turn_id:
        state.telemetry.record_agent_event(
            build_chat_canceled(
                conversation_id=None,
                meta=build_turn_meta(
                    turn_id=turn_id,
                    chat_id=chat_id,
                    scheduled_task=req.scheduled_task,
                    scheduled_run_id=req.scheduled_run_id,
                    client_send_id=req.client_send_id,
                ),
            )
        )


async def _emit_prestart_canceled(
    state: HubState,
    req: ChatSendMsg,
    *,
    chat_id: str | None,
    turn_id: str | None,
) -> None:
    """Emit one correlated `chat_canceled` event for pre-reservation cancels.

    When `turn_id` is None (pre-lock / pre-record cancel), nothing has been recorded in
    telemetry, `chat_store`, or `_last_turn_context` yet: broadcast directly to UI so an
    id-less pre-start cancel can never mutate a sibling streaming chat (F-1 / HUB-P1-2).
    """
    ev = build_chat_canceled(
        conversation_id=None,
        meta=build_turn_meta(
            turn_id=turn_id,
            chat_id=chat_id,
            scheduled_task=req.scheduled_task,
            scheduled_run_id=req.scheduled_run_id,
            client_send_id=req.client_send_id,
            include_unbounded_scheduled=True,
        ),
    )
    if not turn_id:
        await state.broadcast_to_ui(redact_event_payload(ev))
        return
    await state._on_agent_event(ev)


async def safe_send_chat(
    state: HubState,
    req: ChatSendMsg,
    *,
    admission_token: AdmissionToken | None = None,
) -> None:
    """Admit a chat turn (supporting bounded multi-chat concurrency) and stream events to UI."""
    tok = admission_token
    if tok is None:
        tok = state.runners.begin_admission(
            client_send_id=req.client_send_id,
            chat_id=req.chat_id,
            scheduled_task=req.scheduled_task,
            scheduled_run_id=req.scheduled_run_id,
        )
    ctx: dict[str, Any] = {
        "chat_id": req.chat_id,
        "turn_id": None,
        "created_new_chat": False,
        "user_msg_recorded": False,
        "rewind_snapshot": None,
        "telemetry_started": False,
        "dispatched": False,
    }
    try:
        await _safe_send_chat_impl(state, req, admission_token=tok, ctx=ctx)
    except Exception as exc:
        logger.exception("Unexpected pre-runner error in safe_send_chat (client_send_id=%r)", req.client_send_id)
        eff_chat_id = ctx.get("chat_id") or req.chat_id
        eff_turn_id = ctx.get("turn_id")
        err_text = f"Failed to start turn: {str(exc)[:200]}"
        if (ctx.get("user_msg_recorded") or ctx.get("rewind_snapshot") is not None) and not ctx.get("dispatched"):
            await _rollback_unstarted_turn(
                state,
                chat_id=eff_chat_id,
                turn_id=eff_turn_id,
                created_new_chat=bool(ctx.get("created_new_chat")),
                telemetry_started=bool(ctx.get("telemetry_started")),
                reason=err_text,
                rewind_snapshot=ctx.get("rewind_snapshot"),
                pop_user_msg=bool(ctx.get("user_msg_recorded")),
            )
        else:
            if eff_chat_id:
                state.chat_store.clear_in_flight(chat_id=eff_chat_id)
                state._last_turn_context.pop(eff_chat_id, None)
            if ctx.get("telemetry_started") and eff_turn_id:
                state.telemetry.record_agent_event(
                    build_chat_error(
                        error=err_text,
                        meta=build_turn_meta(turn_id=eff_turn_id, chat_id=eff_chat_id),
                    )
                )
        # F-N10: Always emit a correlated chat_error on unexpected admission/setup exceptions
        # so the extension's SendTracker never strands the pending send.
        await state.broadcast_to_ui(
            build_chat_error(
                error=err_text,
                rejected="internal_error",
                meta=build_turn_meta(
                    turn_id=eff_turn_id,
                    chat_id=eff_chat_id,
                    scheduled_task=req.scheduled_task,
                    scheduled_run_id=req.scheduled_run_id,
                    client_send_id=req.client_send_id,
                    include_unbounded_scheduled=True,
                ),
            )
        )
    finally:
        state.runners.end_admission(tok)


async def _safe_send_chat_impl(
    state: HubState,
    req: ChatSendMsg,
    *,
    admission_token: AdmissionToken,
    ctx: dict[str, Any],
) -> None:
    """Inner implementation of `safe_send_chat` wrapped by pre-runner correlation guard."""
    runner: Any = None
    acp_daemon: AgyAcpDaemon | None = None
    prompt_to_send = ""
    effective_new_conv = False
    resume_conv_id: str | None = None
    turn_id = ""
    chat_id = ""
    created_new_chat = False
    model_to_send: str | None = req.model

    # V-11: Wait for any in-flight clear_chat/delete_chat teardown on this chat_id before admitting Turn 2
    if req.chat_id:
        await state.runners.wait_for_chat_closing(req.chat_id)

    # V-03: Abort cleanly if canceled before acquiring `_chat_admission_lock`
    if admission_token.canceled:
        await _emit_prestart_canceled(state, req, chat_id=req.chat_id, turn_id=None)
        return

    async with state._chat_admission_lock:
        if admission_token.canceled:
            await _emit_prestart_canceled(state, req, chat_id=req.chat_id, turn_id=None)
            return
        use_override = state.runners.is_override_active()
        backend: Any = None
        if use_override:
            adapter = state.runners.override_adapter()
            if adapter.active_turn_count() > 0:
                running_ov = adapter.running_turns()
                # Says which send was refused and which turn keeps running, so the worker neither ends
                # that turn nor loses a scheduled run (B4)
                await state.broadcast_to_ui(
                    _busy_rejection(
                        req,
                        error="A turn is already running. Click Stop before sending another prompt.",
                        rejected_chat_id=req.chat_id,
                        running_turn_id=running_ov[0].get("turn_id") if running_ov else None,
                        running_chat_id=adapter.active_chat_id(),
                        running_turns=running_ov,
                    )
                )
                return
        else:
            backend = _active_backend(state)
            running = _running_turns(state)
            max_conc = int(getattr(backend, "max_concurrent", state.runner_pool.max_concurrent))
            same_chat_busy = bool(req.chat_id and _is_chat_running(state, req.chat_id))
            at_capacity = len(running) >= max_conc
            sched_deferred = bool(req.scheduled_task and len(running) > 0 and not req.allow_concurrent)
            if same_chat_busy or at_capacity or sched_deferred:
                first_running = (
                    next((t for t in running if t.get("chat_id") == req.chat_id), running[0])
                    if running
                    else {}
                )
                if same_chat_busy:
                    busy_err = "A turn is already running in this chat. Click Stop before sending another prompt."
                elif at_capacity:
                    busy_err = (
                        f"Maximum concurrent turns ({max_conc}) already running. "
                        "Click Stop or wait for a turn to finish."
                    )
                else:
                    busy_err = "A turn is already running. Click Stop before sending another prompt."
                await state.broadcast_to_ui(
                    _busy_rejection(
                        req,
                        error=busy_err,
                        rejected_chat_id=req.chat_id,
                        running_turn_id=first_running.get("turn_id"),
                        running_chat_id=first_running.get("chat_id"),
                        running_turns=running,
                    )
                )
                return

        turn_id = f"turn_{secrets.token_hex(6)}"
        ctx["turn_id"] = turn_id
        _, active_host = extract_host(req.active_tab_url)
        is_edit_rewind = req.edit_user_index is not None and req.edit_user_index >= 0
        # The chat comes from the Side Panel (chat_id), never from the Hub-global active chat (C1, C3)
        target, rejected = state.chat_store.resolve_send_target(
            chat_id=req.chat_id,
            new_conversation=req.new_conversation,
            resume_conversation_id=req.resume_conversation_id,
            edit_user_index=int(req.edit_user_index) if is_edit_rewind else None,
        )
        # Guard against same-chat collision when resolved via resume_conversation_id without chat_id
        if (
            not use_override
            and rejected is None
            and target is not None
            and _is_chat_running(state, target["id"])
        ):
            running = _running_turns(state)
            match_turn = next(
                (t for t in running if t.get("chat_id") == target["id"]),
                running[0] if running else {},
            )
            await state.broadcast_to_ui(
                _busy_rejection(
                    req,
                    error="A turn is already running in this chat. Click Stop before sending another prompt.",
                    rejected_chat_id=target["id"],
                    running_turn_id=match_turn.get("turn_id"),
                    running_chat_id=match_turn.get("chat_id"),
                    running_turns=running,
                )
            )
            return

        prior_context = ""
        if rejected is None and is_edit_rewind and target is not None:
            rewound = state.chat_store.rewind_before_user_index_with_snapshot(
                int(req.edit_user_index), chat_id=target["id"]
            )
            if rewound is None:
                rejected = "edit_index_invalid"
            else:
                prior_context, rewind_snapshot = rewound
                ctx["chat_id"] = target["id"]
                ctx["rewind_snapshot"] = rewind_snapshot
        elif rejected is None and target is not None and not target.get("conversationId") and target.get("messages"):
            # The chat has no agy conversation to resume: give the fresh session the chat so far
            prior_context = state.chat_store.recap_for_chat(target["id"])
        if rejected is not None:
            await state.broadcast_to_ui(
                build_chat_error(
                    error=state.chat_store.rejection_message(rejected),
                    rejected=rejected,
                    chat_id=req.chat_id,
                    include_chat_id=True,
                    edit_user_index=req.edit_user_index,
                    include_edit_user_index=True,
                    meta=build_turn_meta(client_send_id=req.client_send_id),
                )
            )
            return

        created_new_chat = target is None
        rec = state.chat_store.record_user_message(
            prompt=req.prompt,
            display_prompt=req.display_prompt,
            active_tab_url=req.active_tab_url,
            new_conversation=req.new_conversation and not is_edit_rewind,
            resume_conversation_id=None if is_edit_rewind else req.resume_conversation_id,
            chat_id=target["id"] if target is not None else None,
            update_title_if_empty_msgs=is_edit_rewind,
        )
        chat_id = str(rec.get("id") or "")
        ctx["chat_id"] = chat_id
        ctx["created_new_chat"] = created_new_chat
        ctx["user_msg_recorded"] = True
        state.runners.attach_admission(admission_token, chat_id=chat_id, turn_id=turn_id)

        for changed in state.chat_store.pop_changed_records():
            await state.broadcast_to_ui({"type": "chat_record", "chat": changed})
        if is_strict_int(req.active_tab_id):
            ensure_tab_router(state).pin_chat_tab(chat_id, int(req.active_tab_id))
        state._last_turn_context[chat_id] = {
            "prompt": req.prompt,
            "host": active_host,
            "url": str(req.active_tab_url or ""),
        }
        while len(state._last_turn_context) > 128:
            state._last_turn_context.pop(next(iter(state._last_turn_context)))
        effective_new_conv = is_edit_rewind or req.new_conversation or not rec.get("conversationId")
        resume_conv_id = None if effective_new_conv else rec.get("conversationId")
        if effective_new_conv:
            state.plans_by_chat[chat_id] = []
            if not _running_turns(state):
                state._default_plan = []
                if hasattr(state, "_zoom_crops"):
                    state._zoom_crops.clear()
            # Reset only THIS chat's policy scope; other concurrent chats and MCP/IPC sessions keep theirs
            state.policy.reset_source(sidepanel_chat_source_key(chat_id))
            if use_override or not _running_turns(state):
                state.policy.reset_source(SIDEPANEL_SOURCE_KEY)

        prompt_to_send = f"{prior_context}\n\n{req.prompt}" if prior_context else req.prompt
        matched_hosts: list[str] = []
        if active_host:
            matched_hosts.append(active_host)
        for mt in req.mentioned_tabs or []:
            if isinstance(mt, dict):
                _, mh = extract_host(str(mt.get("url") or ""))
                if mh:
                    matched_hosts.append(mh)
        matched_site_instructions = state.chat_store.match_site_instructions(matched_hosts)
        recall_hosts = list(matched_hosts)
        if req.active_tab_url and not active_host:
            recall_hosts.insert(0, str(req.active_tab_url))
        try:
            recalled_memories = state.semantic_memory.recall_for_turn(
                prompt=req.prompt,
                hosts=recall_hosts,
                limit=5,
                denied_domains=state.policy.denied_domains,
                sensitive_domains=state.policy.sensitive_domains,
            )
        except Exception as exc:
            logger.debug("Semantic memory recall failed for chat_id=%s: %r", chat_id, exc)
            recalled_memories = []

        await state.broadcast_to_ui(
            {
                "type": "history_updated",
                "history": state.chat_store.list_summaries(),
                "activeChatId": state.chat_store.active_chat_id,
            }
        )

        # V-03: Check if cancel_turn or delete_chat arrived during the `broadcast_to_ui` awaits above
        if admission_token.canceled or state.chat_store.get_chat(chat_id) is None:
            await _emit_prestart_canceled(state, req, chat_id=chat_id, turn_id=turn_id)
            return

        adaptive_enabled = bool(getattr(state.config, "adaptive_fast_model", False))
        if (req.model and req.model.strip().lower() == "auto") or (not req.model and adaptive_enabled):
            model_to_send = select_effective_model(
                req.model,
                req.prompt,
                default_model=state.config.default_model,
                adaptive_fast_model=adaptive_enabled,
            )
            telemetry_model = model_to_send
        else:
            model_to_send = req.model
            telemetry_model = req.model or state.config.default_model

        state.telemetry.start_turn(
            prompt=req.prompt,
            model=telemetry_model,
            policy_mode=state.policy.mode.value,
            active_tab_host=active_host,
            new_conversation=effective_new_conv,
            turn_id=turn_id,
        )
        ctx["telemetry_started"] = True
        if use_override:
            if admission_token.canceled or state.chat_store.get_chat(chat_id) is None:
                await _emit_prestart_canceled(state, req, chat_id=chat_id, turn_id=turn_id)
                return
            state.runners.mark_admission_handed_off(admission_token)
            ctx["dispatched"] = True
            try:
                await state.agent_runner.send_prompt(
                    **_send_prompt_kwargs(
                        req,
                        prompt=prompt_to_send,
                        model=req.model,
                        new_conversation=effective_new_conv,
                        resume_conversation_id=resume_conv_id,
                        turn_id=turn_id,
                        chat_id=chat_id,
                        site_instructions=matched_site_instructions,
                        recalled_memories=recalled_memories,
                    )
                )
            except Exception as exc:
                await state._on_agent_event(
                    _turn_exception_event(req, error=str(exc), turn_id=turn_id, chat_id=chat_id)
                )
            return

        if isinstance(backend, AgyAcpDaemon):
            acp_daemon = backend
            acp_daemon.reserve_turn(
                chat_id,
                turn_id=turn_id,
                scheduled_task=req.scheduled_task,
                scheduled_run_id=req.scheduled_run_id,
                active_tab_id=req.active_tab_id if is_strict_int(req.active_tab_id) else None,
                client_send_id=req.client_send_id,
            )
            state.runners.mark_admission_handed_off(admission_token)
        else:
            # Acquire & reserve this chat's dedicated pooled worker under the admission lock,
            # then release _chat_admission_lock before awaiting send_prompt so another chat can start concurrently.
            runner = await state.runner_pool.acquire_for_turn(
                chat_id,
                model=model_to_send,
                new_conversation=effective_new_conv,
                resume_conversation_id=resume_conv_id,
                turn_id=turn_id,
                scheduled_task=req.scheduled_task,
                scheduled_run_id=req.scheduled_run_id,
                active_tab_id=req.active_tab_id if is_strict_int(req.active_tab_id) else None,
                client_send_id=req.client_send_id,
            )
            # V-03 & V-01: Re-check after `acquire_for_turn` (which may have awaited Step-4 sched_victim drain)
            if (
                admission_token.canceled
                or state.chat_store.get_chat(chat_id) is None
                or not state.runner_pool.has_live_reservation(chat_id, turn_id, runner=runner)
            ):
                backend_already_canceled = state.runner_pool.is_reservation_canceled(chat_id, turn_id)
                state.runner_pool.clear_reservation(chat_id, turn_id)
                if not backend_already_canceled:
                    await _emit_prestart_canceled(state, req, chat_id=chat_id, turn_id=turn_id)
                else:
                    _close_aborted_turn_state(
                        state,
                        req,
                        chat_id=chat_id,
                        turn_id=turn_id,
                        telemetry_started=bool(ctx.get("telemetry_started")),
                    )
                return
            state.runners.mark_admission_handed_off(admission_token)

    send_kw = _send_prompt_kwargs(
        req,
        prompt=prompt_to_send,
        model=model_to_send,
        new_conversation=effective_new_conv,
        resume_conversation_id=resume_conv_id,
        turn_id=turn_id,
        chat_id=chat_id,
        site_instructions=matched_site_instructions,
        recalled_memories=recalled_memories,
    )

    if acp_daemon is not None:
        fallback_to_cli = False
        canceled_before_launch = False
        acp_already_canceled = False
        keep_acp_reservation_for_fallback = False
        try:
            if (
                not acp_daemon.has_live_reservation(chat_id, turn_id)
                or state.chat_store.get_chat(chat_id) is None
            ):
                canceled_before_launch = True
            else:
                try:
                    await acp_daemon.ensure_started()
                except Exception as start_exc:
                    if getattr(state.config, "agent_backend", "auto") == "auto":
                        logger.warning(
                            "ACP daemon startup failed (%s); falling back to CLI runner pool",
                            start_exc,
                        )
                        state._acp_fallback_to_cli = True
                        fallback_to_cli = True
                    else:
                        raise
                if (
                    not acp_daemon.has_live_reservation(chat_id, turn_id)
                    or state.chat_store.get_chat(chat_id) is None
                ):
                    canceled_before_launch = True
                    fallback_to_cli = False
                elif fallback_to_cli:
                    # V-03: Keep ACP's reservation live until INSIDE re-acquired `_chat_admission_lock`
                    # so `cancel_turn` / `delete_chat` cannot slip through the ACP->CLI fallback gap.
                    keep_acp_reservation_for_fallback = True
                else:
                    ctx["dispatched"] = True
                    await acp_daemon.send_prompt(
                        **send_kw,
                        abort_if=lambda: (
                            not acp_daemon.has_live_reservation(chat_id, turn_id)
                            or state.chat_store.get_chat(chat_id) is None
                        ),
                    )
        except Exception as exc:
            await state._on_agent_event(
                _turn_exception_event(req, error=str(exc), turn_id=turn_id, chat_id=chat_id)
            )
        finally:
            if not keep_acp_reservation_for_fallback:
                if canceled_before_launch:
                    acp_already_canceled = acp_daemon.is_reservation_canceled(chat_id, turn_id)
                acp_daemon.clear_reservation(chat_id, turn_id)
        if canceled_before_launch or not fallback_to_cli:
            if canceled_before_launch:
                if not acp_already_canceled:
                    await _emit_prestart_canceled(state, req, chat_id=chat_id, turn_id=turn_id)
                else:
                    _close_aborted_turn_state(
                        state,
                        req,
                        chat_id=chat_id,
                        turn_id=turn_id,
                        telemetry_started=bool(ctx.get("telemetry_started")),
                    )
            return
        # Re-enter `_chat_admission_lock` so ACP-to-CLI fallback enforces `runner_pool.max_concurrent`,
        # `same_chat_busy`, and `sched_deferred` atomically while ACP's reservation still protects us.
        try:
            async with state._chat_admission_lock:
                if (
                    not acp_daemon.has_live_reservation(chat_id, turn_id)
                    or state.chat_store.get_chat(chat_id) is None
                ):
                    acp_already_canceled = acp_daemon.is_reservation_canceled(chat_id, turn_id)
                    acp_daemon.clear_reservation(chat_id, turn_id)
                    if not acp_already_canceled:
                        await _emit_prestart_canceled(state, req, chat_id=chat_id, turn_id=turn_id)
                    else:
                        _close_aborted_turn_state(
                            state,
                            req,
                            chat_id=chat_id,
                            turn_id=turn_id,
                            telemetry_started=bool(ctx.get("telemetry_started")),
                        )
                    return
                running_fb = state.runners.fallback_cli_running_turns()
                same_chat_fb = state.runner_pool.is_chat_running(chat_id)
                at_cap_fb = len(running_fb) >= state.runner_pool.max_concurrent
                sched_deferred_fb = bool(
                    req.scheduled_task and len(running_fb) > 0 and not req.allow_concurrent
                )
                if same_chat_fb or at_cap_fb or sched_deferred_fb:
                    acp_daemon.clear_reservation(chat_id, turn_id)
                    first_fb = (
                        next((t for t in running_fb if t.get("chat_id") == chat_id), running_fb[0])
                        if running_fb
                        else {}
                    )
                    if same_chat_fb:
                        busy_err = "A turn is already running in this chat. Click Stop before sending another prompt."
                    elif at_cap_fb:
                        busy_err = (
                            f"Maximum concurrent turns ({state.runner_pool.max_concurrent}) already running. "
                            "Click Stop or wait for a turn to finish."
                        )
                    else:
                        busy_err = "A turn is already running. Click Stop before sending another prompt."
                    await _rollback_unstarted_turn(
                        state,
                        chat_id=chat_id,
                        turn_id=turn_id,
                        created_new_chat=created_new_chat,
                        telemetry_started=bool(ctx.get("telemetry_started")),
                        reason=busy_err,
                        rewind_snapshot=ctx.get("rewind_snapshot"),
                    )
                    await state.broadcast_to_ui(
                        _busy_rejection(
                            req,
                            error=busy_err,
                            rejected_chat_id=chat_id,
                            running_turn_id=first_fb.get("turn_id"),
                            running_chat_id=first_fb.get("chat_id"),
                            running_turns=running_fb,
                        )
                    )
                    return
                runner = await state.runner_pool.acquire_for_turn(
                    chat_id,
                    model=model_to_send,
                    new_conversation=effective_new_conv,
                    resume_conversation_id=resume_conv_id,
                    turn_id=turn_id,
                    scheduled_task=req.scheduled_task,
                    scheduled_run_id=req.scheduled_run_id,
                    active_tab_id=req.active_tab_id if is_strict_int(req.active_tab_id) else None,
                    client_send_id=req.client_send_id,
                )
                if (
                    not acp_daemon.has_live_reservation(chat_id, turn_id)
                    or not state.runner_pool.has_live_reservation(chat_id, turn_id, runner=runner)
                    or state.chat_store.get_chat(chat_id) is None
                ):
                    backend_already_canceled = (
                        acp_daemon.is_reservation_canceled(chat_id, turn_id)
                        or state.runner_pool.is_reservation_canceled(chat_id, turn_id)
                    )
                    state.runner_pool.clear_reservation(chat_id, turn_id)
                    acp_daemon.clear_reservation(chat_id, turn_id)
                    if not backend_already_canceled:
                        await _emit_prestart_canceled(state, req, chat_id=chat_id, turn_id=turn_id)
                    else:
                        _close_aborted_turn_state(
                            state,
                            req,
                            chat_id=chat_id,
                            turn_id=turn_id,
                            telemetry_started=bool(ctx.get("telemetry_started")),
                        )
                    return
                acp_daemon.clear_reservation(chat_id, turn_id)
        finally:
            acp_daemon.clear_reservation(chat_id, turn_id)

    cli_canceled_before_launch = False
    cli_already_canceled = False

    def _should_abort_cli_launch() -> bool:
        nonlocal cli_canceled_before_launch
        if (
            not state.runner_pool.has_live_reservation(chat_id, turn_id, runner=runner)
            or state.chat_store.get_chat(chat_id) is None
        ):
            cli_canceled_before_launch = True
            return True
        return False

    try:
        if (
            state.runner_pool.has_live_reservation(chat_id, turn_id, runner=runner)
            and state.chat_store.get_chat(chat_id) is not None
        ):
            ctx["dispatched"] = True
            await runner.send_prompt(**send_kw, abort_if=_should_abort_cli_launch)
        else:
            cli_canceled_before_launch = True
    except Exception as exc:
        await state._on_agent_event(
            _turn_exception_event(req, error=str(exc), turn_id=turn_id, chat_id=chat_id)
        )
    finally:
        if cli_canceled_before_launch:
            cli_already_canceled = state.runner_pool.is_reservation_canceled(chat_id, turn_id)
        state.runner_pool.clear_reservation(chat_id, turn_id)
    if cli_canceled_before_launch:
        if not cli_already_canceled:
            await _emit_prestart_canceled(state, req, chat_id=chat_id, turn_id=turn_id)
        else:
            _close_aborted_turn_state(
                state,
                req,
                chat_id=chat_id,
                turn_id=turn_id,
                telemetry_started=bool(ctx.get("telemetry_started")),
            )


async def _cancel_turn_for_ui(
    state: HubState,
    turn_id: str | None,
    *,
    chat_id: str | None = None,
    client_send_id: str | None = None,
) -> None:
    """Stop the running/reserved turn for a Side Panel cancel (C6).

    A cancel that finds nothing to stop (a duplicate, or a turn that already ended) changes nothing.
    The extension still learns the current running state, so a panel stuck on "Working..." can unlock.
    """
    if not await state.cancel_active_turn(
        turn_id=turn_id, chat_id=chat_id, client_send_id=client_send_id
    ):
        # If an earlier cancel is stopping a worker right now, wait briefly for it to finish
        await state.runners.wait_for_stopping_workers()
        running = state.runners.running_turns()
        await state.broadcast_to_ui(
            build_chat_cancel_ignored(
                turn_id=turn_id,
                chat_id=chat_id,
                client_send_id=client_send_id,
                turn_running=state.runners.has_running_turns(),
                running_turn_id=(
                    running[0].get("turn_id") if running else state.runners.active_primary_turn_id()
                ),
                running_turns=running,
            )
        )
