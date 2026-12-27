"""Authenticated WebSocket handler for the Chrome extension background & Side Panel bridge.

Delegates chat turn admission/backend selection to ``hub.chat_admission`` and inbound message
handling to the declarative ``hub.ws_routes.ROUTES`` registry while re-exporting all public and
test-imported symbols for full backwards compatibility.
"""

from __future__ import annotations

import asyncio
import json
import logging
import secrets
from typing import TYPE_CHECKING, Any

from fastapi import WebSocket, WebSocketDisconnect
from pydantic import ValidationError

from hub import __version__
from hub.chat_admission import (
    _active_backend,
    _cancel_turn_for_ui,
    _emergency_stop_for_ui,
    _is_chat_running,
    _max_concurrent_turns,
    _mcp_http_is_live,
    _maybe_prewarm,
    _prewarm_conversation,
    _running_turns,
    _should_use_acp,
    safe_send_chat,
)
from hub.pipeline.session_tabs import apply_tab_state_sync, reset_tab_state
from hub.protocol import AuthChallengeMsg, AuthOkMsg, AuthResponseMsg
from hub.security import (
    CHROME_EXT_ID_RE,
    compute_server_hmac_proof,
    validate_control_key,
    validate_extension_origin,
    validate_nonce_format,
)
from hub.voice import VOICE_TRANSCRIBE_TIMEOUT_S
from hub.ws_routes import ROUTES, WsRoute

if TYPE_CHECKING:
    from hub.server import HubState

logger = logging.getLogger(__name__)

KEY_RESET_NOTICE = (
    "A new browser session connected with a new approval key, so the permission modes (side panel "
    "and terminal sessions) were reset to Ask first (strict), temporary site grants were cleared, "
    "site instructions were quarantined, and the local-network allowlist was reset to default."
)

__all__ = [
    "KEY_RESET_NOTICE",
    "ROUTES",
    "VOICE_TRANSCRIBE_TIMEOUT_S",
    "WsRoute",
    "_active_backend",
    "_cancel_turn_for_ui",
    "_dispatch_ws_message",
    "_emergency_stop_for_ui",
    "_is_chat_running",
    "_max_concurrent_turns",
    "_maybe_prewarm",
    "_mcp_http_is_live",
    "_prewarm_conversation",
    "_reject_unprivileged_client_action",
    "_running_turns",
    "_should_use_acp",
    "_verified_control_body",
    "apply_tab_state_sync",
    "handle_extension_websocket",
    "safe_send_chat",
]


def _get_extension_ws_lock(state: HubState) -> asyncio.Lock:
    """Return the per-HubState lock serializing extension WebSocket handshakes."""
    lock = getattr(state, "_extension_ws_lock", None)
    if not isinstance(lock, asyncio.Lock):
        lock = asyncio.Lock()
        try:
            setattr(state, "_extension_ws_lock", lock)
        except Exception as exc:
            logger.debug("Could not cache _extension_ws_lock on state stub: %r", exc)
    return lock


def _build_auth_ok_payload(
    *,
    state: HubState,
    cfg: Any,
    session_id: str,
    server_proof: str,
    control_status: str,
    is_privileged_ext: bool,
    policy_reset: bool,
) -> dict[str, Any]:
    """Build the initial AuthOkMsg payload for an authenticated WebSocket."""
    running = state.runners.running_turns() if is_privileged_ext else []
    primary_running = running[0] if running else None
    return AuthOkMsg(
        session_id=session_id,
        policy_mode=state.policy.mode.value,
        allow_evaluate_js=state.policy.allow_evaluate_js,
        server_proof=server_proof,
        models=state._models if is_privileged_ext else [],
        recording=state.recorder.status()
        if is_privileged_ext
        else {"recording": False, "active": False, "frames": 0},
        recording_frames=len(state.recorder.frames) if is_privileged_ext else 0,
        site_instructions=state.chat_store.list_site_instructions() if is_privileged_ext else [],
        plan=list(state.current_plan) if is_privileged_ext else [],
        turn_running=state.runners.has_running_turns() if is_privileged_ext else False,
        active_turn_id=(
            (
                primary_running.get("turn_id")
                if primary_running
                else state.runners.active_primary_turn_id()
            )
            if is_privileged_ext
            else None
        ),
        active_chat_id=state.chat_store.active_chat_id if is_privileged_ext else None,
        running_turns=running,
        max_concurrent_turns=state.runners.max_concurrent_turns(),
        control_status=control_status,
        pending_approvals=state.pending_approval_payloads() if is_privileged_ext else [],
        stopped=state.stopped_by_user,
        max_frame_bytes=cfg.max_frame_bytes,
        tool_timeout_seconds=cfg.tool_timeout_seconds,
        terminal_mode=state.policy.terminal_mode.value if state.policy.terminal_mode is not None else None,
        policy_reset=policy_reset,
        semantic_memory_enabled=state.semantic_memory.enabled if is_privileged_ext else False,
        semantic_memories=state.semantic_memory.list_memories(limit=60) if is_privileged_ext else [],
    ).model_dump()


def _is_ws_disconnect_error(exc: BaseException) -> bool:
    """True for Starlette/ASGI disconnect RuntimeErrors raised on send/receive after close."""
    if isinstance(exc, WebSocketDisconnect):
        return True
    if isinstance(exc, RuntimeError):
        msg = str(exc).lower()
        return (
            "disconnect message has been received" in msg
            or "websocket is not connected" in msg
            or "after sending 'websocket.close'" in msg
            or 'after sending "websocket.close"' in msg
        )
    return False


async def _reject_unprivileged_client_action(
    state: HubState,
    websocket: WebSocket,
    role: str,
    msg_type: str,
    client_id: str,
) -> bool:
    """Block unprivileged `role='client'` sockets from mutations and sensitive reads.

    Returns True if rejected (caller must abort dispatch).
    """
    if (role == "extension" and websocket is state.extension_ws) or (
        role == "sidepanel" and websocket is None
    ):
        return False
    # Direct unit-test invocations pass `websocket=None` for the fail-safe kill switch
    if websocket is None and msg_type == "emergency_stop":
        return False
    reason = "only the key-verified extension may send this message"
    log_allowed, _ = state.ws_auth_limiter.allow("control_rejected_log")
    if log_allowed:
        logger.warning("Rejected %s from client_id=%s role=%s: %s", msg_type, client_id, role, reason)
        state.record_audit(
            source="hub",
            tool=msg_type,
            origin="",
            decision="rejected",
            ok=False,
            detail=f"{reason} (client {client_id[:64]}, role {role})",
        )
        state.telemetry.record_transport_event(
            event_kind="control_rejected",
            detail=f"{msg_type} from {client_id[:64]} ({role}): {reason}",
            ok=False,
        )
    if websocket is not None:
        await websocket.send_json(
            {
                "type": "error",
                "code": "control_rejected",
                "rejected_type": msg_type,
                "error": f"{msg_type} rejected: {reason}",
            }
        )
    return True


async def _verified_control_body(
    state: HubState,
    websocket: WebSocket,
    role: str,
    msg_type: str,
    data: dict[str, Any],
    client_id: str,
) -> dict[str, Any] | None:
    """Return the signed body of a control message, or reject it and return None.

    Control messages (approval_decision, policy_update, resume, save_site_instructions) are
    accepted only on the current key-verified extension connection and only with a valid side
    panel signature. The Hub acts on the signed body, never on the unsigned outer fields.
    """
    if role != "extension" or websocket is not state.extension_ws:
        reason = "only the side panel of the key-verified extension may send this message"
    else:
        body, reason = state.control_keys.verify_envelope(msg_type, data.get("control"))
        if body is not None:
            return body
    frame: dict[str, Any] = {
        "type": "error",
        "code": "control_rejected",
        "rejected_type": msg_type,
        "error": f"{msg_type} rejected: {reason}",
    }
    if msg_type == "approval_decision":
        aid = str(data.get("approval_id") or "")
        frame["approval_id"] = aid
        pending = state._pending_approvals.get(aid)
        if pending is not None and not pending.future.done() and aid in state._approval_payloads:
            frame["approval_request"] = state._approval_payloads[aid]
    elif msg_type == "policy_update":
        frame["policy"] = state.policy_snapshot()
    elif msg_type == "resume":
        frame["stopped"] = state.stopped_by_user
    elif msg_type == "save_site_instructions":
        frame["instructions"] = state.chat_store.list_site_instructions()
    log_allowed, _ = state.ws_auth_limiter.allow("control_rejected_log")
    if log_allowed:
        logger.warning("Rejected %s from client_id=%s role=%s: %s", msg_type, client_id, role, reason)
        state.record_audit(
            source="hub",
            tool=msg_type,
            origin="",
            decision="rejected",
            ok=False,
            detail=f"{reason} (client {client_id[:64]}, role {role})",
        )
        state.telemetry.record_transport_event(
            event_kind="control_rejected",
            detail=f"{msg_type} from {client_id[:64]} ({role}): {reason}",
            ok=False,
        )
    if websocket is not None:
        await websocket.send_json(frame)
    return None


def _record_silent_unprivileged_rejection(
    state: HubState,
    msg_type: str,
    client_id: str,
    role: str,
) -> None:
    """Rate-limit warning & audit entry when an unprivileged socket hits an audited silent route."""
    log_allowed, _ = state.ws_auth_limiter.allow(f"{msg_type}_rejected_log")
    if not log_allowed:
        return
    logger.warning(
        "Ignoring unprivileged %s from client_id=%s role=%s",
        msg_type,
        client_id,
        role,
    )
    state.record_audit(
        source="hub",
        tool=msg_type,
        origin="",
        decision="rejected",
        ok=False,
        detail=f"only the key-verified extension may send {msg_type} (client {client_id[:64]}, role {role})",
    )


async def _dispatch_ws_message(
    state: HubState,
    websocket: WebSocket,
    role: str,
    msg_type: Any,
    data: dict[str, Any],
    *,
    client_id: str = "",
) -> None:
    """Dispatch an inbound WS frame through the declarative `ROUTES` table."""
    if not isinstance(msg_type, str):
        return
    route = ROUTES.get(msg_type)
    if route is None:
        logger.warning("Ignoring unknown WS message type=%r from client_id=%s role=%s", msg_type, client_id, role)
        return
    if route.control_signed:
        body = await _verified_control_body(state, websocket, role, msg_type, data, client_id)
        if body is None:
            return
        await route.handler(state, websocket, body)
        return
    if route.privileged:
        if route.silent_if_unprivileged:
            if role != "extension" or websocket is not state.extension_ws:
                if route.audit_silent_rejection:
                    _record_silent_unprivileged_rejection(state, msg_type, client_id, role)
                return
        elif await _reject_unprivileged_client_action(state, websocket, role, msg_type, client_id):
            return
    await route.handler(state, websocket, data)


async def handle_extension_websocket(state: HubState, websocket: WebSocket) -> None:
    """Perform origin validation, mutual HMAC-SHA256 handshake, and message dispatch."""
    cfg = state.config
    # Check the Origin before touching the shared connect limiter, so floods from web pages or
    # other origins can never use up the real extension's connection budget.
    origin = websocket.headers.get("origin")
    valid_origin, reason, ext_id = validate_extension_origin(
        origin=origin,
        allowed_extension_ids=cfg.allowed_extension_ids,
        allow_any_chrome_extension=cfg.allow_unpacked_extension_origin,
    )
    if not valid_origin:
        log_allowed, _ = state.ws_auth_limiter.allow("ws_origin_rejected_log")
        if log_allowed:
            state.telemetry.record_transport_event(
                event_kind="ws_origin_rejected",
                detail=reason,
                ok=False,
                origin=str(origin or ""),
            )
        await websocket.close(code=4403, reason=reason[:120])
        return

    allowed_ws, _ = state.ws_auth_limiter.allow(f"ws_connect:{ext_id}")
    if not allowed_ws:
        await websocket.close(code=4429, reason="Too many WebSocket auth attempts")
        return
    global_limiter = getattr(state, "ws_global_connect_limiter", None)
    if global_limiter is not None:
        allowed_global, _ = global_limiter.allow("ws_connect:__global__")
        if not allowed_global:
            await websocket.close(code=4429, reason="Too many WebSocket auth attempts")
            return

    await websocket.accept()

    try:
        challenge = state.challenges.issue()
    except RuntimeError:
        await websocket.close(code=4429, reason="Too many pending auth challenges")
        return
    await websocket.send_json(
        AuthChallengeMsg(nonce=challenge.nonce, hub_version=__version__).model_dump()
    )

    try:
        raw = await asyncio.wait_for(websocket.receive_text(), timeout=10.0)
        if len(raw.encode("utf-8")) > 16_384:
            await websocket.close(code=4400, reason="Auth frame too large")
            return
        auth_msg = AuthResponseMsg.model_validate_json(raw)
    except Exception:
        await websocket.close(code=4401, reason="Invalid or timed-out auth response")
        return

    if not secrets.compare_digest(auth_msg.nonce, challenge.nonce):
        state.telemetry.record_transport_event(
            event_kind="ws_auth_failed",
            detail="Challenge nonce mismatch for connection",
            ok=False,
            origin=str(origin or ""),
        )
        await websocket.close(code=4401, reason="Challenge nonce mismatch")
        return

    if not validate_nonce_format(auth_msg.client_nonce):
        state.telemetry.record_transport_event(
            event_kind="ws_auth_failed",
            detail="Missing or invalid client_nonce for mutual authentication",
            ok=False,
            origin=str(origin or ""),
        )
        await websocket.close(code=4401, reason="Invalid client_nonce")
        return

    ok_auth, auth_reason = state.challenges.verify(
        token=state.token,
        nonce=auth_msg.nonce,
        client_id=auth_msg.client_id,
        proof=auth_msg.proof,
    )
    if not ok_auth:
        state.telemetry.record_transport_event(
            event_kind="ws_auth_failed",
            detail=auth_reason,
            ok=False,
            origin=str(origin or ""),
        )
        await websocket.close(code=4401, reason=auth_reason[:120])
        return

    # The "bg:" prefix only asks for the extension slot. The slot, and with it the power to send
    # signed approvals and mode changes, is granted only to a connection that proves it holds the
    # in-memory control key, or that claims a fresh key while no key-verified extension is connected.
    control_status = "none"
    key_replaced = False
    role = "client"
    session_id = secrets.token_hex(8)
    policy_reset_snapshot: dict[str, Any] | None = None
    slot_held_rejection = False
    server_proof = compute_server_hmac_proof(
        state.token,
        challenge.nonce,
        auth_msg.client_nonce,
        auth_msg.client_id,
    )

    handler_error: Exception | None = None
    disconnect_code: int | None = None
    disconnect_reason: str | None = None
    try:
        if auth_msg.client_id.startswith("bg:"):
            # Serialize extension control-key verification, supersede teardown, AuthOkMsg send,
            # and state.extension_ws publication so concurrent reconnects cannot interleave or
            # dispatch frames to an unacknowledged socket.
            async with _get_extension_ws_lock(state):
                if state.control_keys.proof_matches(
                    auth_msg.control_proof, challenge.nonce, auth_msg.client_nonce, auth_msg.client_id
                ):
                    control_status = "proven"
                elif state.extension_ws is not None:
                    state.telemetry.record_transport_event(
                        event_kind="ws_extension_slot_held",
                        detail="Extension connection without the current control key refused; a key-verified extension is connected",
                        ok=False,
                        origin=str(origin or ""),
                    )
                    slot_held_rejection = True
                elif validate_control_key(auth_msg.control_claim):
                    key_replaced = state.control_keys.install(auth_msg.control_claim)
                    control_status = "claimed"
                else:
                    state.telemetry.record_transport_event(
                        event_kind="ws_extension_unverified",
                        detail="bg: client sent no valid control key proof or claim; connected without extension rights",
                        ok=False,
                        origin=str(origin or ""),
                    )

                if not slot_held_rejection:
                    role = "extension" if control_status in ("proven", "claimed") else "client"
                    if key_replaced:
                        policy_reset_snapshot = state.reset_policy_for_new_control_key()
                    if control_status == "claimed":
                        state.record_audit(
                            source="hub",
                            tool="control_key",
                            origin="",
                            decision="replaced" if key_replaced else "claimed",
                            ok=True,
                            detail=(
                                "Extension claimed a new in-memory control key"
                                + ("; permission modes reset to strict" if policy_reset_snapshot is not None else "")
                            ),
                        )
                    if role == "extension":
                        prev_ws = state.extension_ws
                        if prev_ws is not None and prev_ws is not websocket:
                            state.extension_ws = None
                            state.sidepanel_clients.discard(prev_ws)
                            reset_tab_state(state)
                            await state._fail_connection_inflight(
                                "extension_superseded",
                                error_msg="Chrome extension connection was superseded by a newer session",
                            )
                            try:
                                await prev_ws.close(code=4409, reason="Superseded by newer extension connection")
                            except Exception as close_exc:
                                logger.debug(
                                    "Closing superseded extension socket failed (new client_id=%s): %r",
                                    auth_msg.client_id,
                                    close_exc,
                                )
                        # Send AuthOkMsg BEFORE publishing state.extension_ws = websocket so no
                        # concurrent tool invoke or UI broadcast can race ahead of auth_ok.
                        await websocket.send_json(
                            _build_auth_ok_payload(
                                state=state,
                                cfg=cfg,
                                session_id=session_id,
                                server_proof=server_proof,
                                control_status=control_status,
                                is_privileged_ext=True,
                                policy_reset=policy_reset_snapshot is not None,
                            )
                        )
                        state.extension_ws = websocket
                        state.extension_id = ext_id
                        state.session_id = session_id
                        # Unknown until this extension connection reports whether a side panel is open
                        state.sidepanel_open = None
                        # Only the active key-verified extension socket receives Side Panel broadcasts
                        if websocket is state.extension_ws:
                            state.sidepanel_clients.add(websocket)

        if slot_held_rejection:
            await websocket.close(code=4409, reason="Extension slot is held by a key-verified connection")
            return

        if role == "extension" and ext_id and CHROME_EXT_ID_RE.match(ext_id):
            try:
                pinned = await asyncio.to_thread(cfg.pin_extension_id_if_unpinned, ext_id)
                if pinned:
                    state.record_audit(
                        source="hub",
                        tool="extension_pin",
                        origin=f"chrome-extension://{ext_id}",
                        decision="pinned",
                        ok=True,
                        detail=f"Auto-pinned first paired extension ID {ext_id}",
                    )
            except Exception as pin_exc:
                logger.debug("Auto-pinning extension ID %s skipped: %r", ext_id, pin_exc)

        if policy_reset_snapshot is not None:
            for other_ws in [ws for ws in list(state.sidepanel_clients) if ws is not websocket]:
                try:
                    await asyncio.wait_for(
                        other_ws.send_json(
                            {"type": "policy_state", "policy": policy_reset_snapshot, "notice": KEY_RESET_NOTICE}
                        ),
                        timeout=3.0,
                    )
                except Exception as send_exc:
                    logger.debug("Dropping UI client after failed policy_state send: %r", send_exc)
                    state.sidepanel_clients.discard(other_ws)

        if role != "extension":
            await websocket.send_json(
                _build_auth_ok_payload(
                    state=state,
                    cfg=cfg,
                    session_id=session_id,
                    server_proof=server_proof,
                    control_status=control_status,
                    is_privileged_ext=False,
                    policy_reset=policy_reset_snapshot is not None,
                )
            )

        is_privileged_ext = role == "extension" and websocket is state.extension_ws
        initial_policy: dict[str, Any] = {
            "type": "policy_state",
            "policy": state.policy_snapshot(),
            "audit": state._audit_ring[-50:] if is_privileged_ext else [],
            "extension_connected": state.extension_ws is not None,
        }
        if policy_reset_snapshot is not None:
            initial_policy["notice"] = KEY_RESET_NOTICE
        await websocket.send_json(initial_policy)
        await websocket.send_json(
            {
                "type": "history_updated",
                "history": state.chat_store.list_summaries() if is_privileged_ext else [],
                "activeChatId": state.chat_store.active_chat_id if is_privileged_ext else None,
            }
        )

        while True:
            message = await websocket.receive()
            if message.get("type") == "websocket.disconnect":
                raise WebSocketDisconnect(message.get("code", 1000), message.get("reason"))
            raw_msg = message.get("text")
            if raw_msg is None:
                logger.warning(
                    "Ignoring binary WebSocket frame (client_id=%s role=%s); only JSON text frames are supported",
                    auth_msg.client_id,
                    role,
                )
                await websocket.send_json(
                    {"type": "error", "error": "Binary frames are not supported; send JSON text frames"}
                )
                continue
            if len(raw_msg.encode("utf-8")) > cfg.max_frame_bytes:
                await websocket.send_json({"type": "error", "error": "Frame exceeds size cap"})
                continue

            try:
                data = json.loads(raw_msg)
            except json.JSONDecodeError:
                await websocket.send_json({"type": "error", "error": "Malformed JSON frame"})
                continue
            if not isinstance(data, dict):
                await websocket.send_json({"type": "error", "error": "Expected JSON object frame"})
                continue
            msg_type = data.get("type")

            try:
                await _dispatch_ws_message(
                    state, websocket, role, msg_type, data, client_id=auth_msg.client_id
                )
            except (ValidationError, ValueError, TypeError) as exc:
                await websocket.send_json(
                    {"type": "error", "error": f"Invalid {msg_type or 'message'} payload: {str(exc)[:200]}"}
                )
            except WebSocketDisconnect:
                raise
            except Exception as exc:
                if _is_ws_disconnect_error(exc):
                    raise
                logger.exception(
                    "Unhandled error dispatching WS route %r (client_id=%s role=%s session_id=%s)",
                    msg_type,
                    auth_msg.client_id,
                    role,
                    session_id,
                )
                await websocket.send_json(
                    {"type": "error", "error": f"Internal error handling {msg_type or 'message'}"}
                )
    except WebSocketDisconnect as exc:
        disconnect_code = exc.code
        disconnect_reason = exc.reason
    except Exception as exc:
        if _is_ws_disconnect_error(exc):
            logger.debug(
                "WebSocket disconnected during frame I/O (client_id=%s role=%s session_id=%s): %r",
                auth_msg.client_id,
                role,
                session_id,
                exc,
            )
        else:
            handler_error = exc
            logger.exception(
                "WebSocket handler error; closing connection (client_id=%s role=%s session_id=%s)",
                auth_msg.client_id,
                role,
                session_id,
            )
            try:
                await websocket.close(code=1011, reason="Internal Hub error")
            except Exception as close_exc:
                logger.debug("Could not send close frame to client_id=%s: %r", auth_msg.client_id, close_exc)
    finally:
        state.sidepanel_clients.discard(websocket)
        if state.extension_ws is websocket:
            in_flight = len(state._pending_tools)
            clean_close = (
                disconnect_code in (1000, 1001)
                if disconnect_code is not None
                else True
            )
            if handler_error is not None:
                disconnect_detail = (
                    f"Chrome extension connection closed after a Hub error "
                    f"({type(handler_error).__name__}; {in_flight} in-flight)"
                )
            elif in_flight:
                code_part = f", code={disconnect_code}" if disconnect_code is not None else ""
                reason_part = f", reason={disconnect_reason}" if disconnect_reason else ""
                disconnect_detail = (
                    f"Chrome extension disconnected mid-request "
                    f"({in_flight} in-flight{code_part}{reason_part})"
                )
            elif not clean_close:
                reason_part = f" ({disconnect_reason})" if disconnect_reason else ""
                disconnect_detail = (
                    f"Chrome extension disconnected abnormally (code={disconnect_code}{reason_part})"
                )
            else:
                code_part = f" (code={disconnect_code})" if disconnect_code is not None else ""
                disconnect_detail = f"Chrome extension disconnected cleanly{code_part}"
            state.telemetry.record_transport_event(
                event_kind="ws_disconnect",
                detail=disconnect_detail,
                ok=(clean_close and in_flight == 0 and handler_error is None),
            )
            state.extension_ws = None
            state.extension_id = None
            state.sidepanel_open = None
            reset_tab_state(state)
            await state._fail_connection_inflight(
                "extension_disconnected",
                error_msg="Chrome extension disconnected mid-request",
            )
            if state.extension_ws is None:
                await state.broadcast_to_ui(
                    {"type": "extension_status", "connected": False}
                )
