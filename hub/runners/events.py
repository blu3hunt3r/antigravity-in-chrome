"""Canonical turn metadata, reservation records, and lifecycle event builders.

All Hub runner backends (`AgyStreamRunner`, `AgyRunnerPool`, `AgyAcpDaemon`,
`OverrideRunnerAdapter`), `chat_admission.py`, and `ws_routes/chat.py` assemble
lifecycle wire frames through this module so CLI, ACP, and override backends
maintain structural wire parity (`turn_id`, `chat_id`, `client_send_id`,
`scheduled_task`, `scheduled_run_id`, `tab_id`).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

DEFAULT_CANCEL_MESSAGE = "Turn stopped. Send a follow-up to resume this conversation."


def build_turn_meta(
    *,
    turn_id: str | None = None,
    chat_id: str | None = None,
    scheduled_task: str | None = None,
    scheduled_run_id: str | None = None,
    client_send_id: str | None = None,
    include_unbounded_scheduled: bool = False,
) -> dict[str, Any]:
    """Assemble canonical turn correlation metadata attached to streaming/terminal events."""
    meta: dict[str, Any] = {}
    if turn_id:
        meta["turn_id"] = turn_id
    if chat_id:
        meta["chat_id"] = chat_id
    if (turn_id or include_unbounded_scheduled) and scheduled_task:
        meta["scheduled_task"] = scheduled_task
    if (turn_id or include_unbounded_scheduled) and scheduled_run_id:
        meta["scheduled_run_id"] = scheduled_run_id
    if client_send_id:
        meta["client_send_id"] = client_send_id
    return meta


def build_running_turn_record(
    *,
    turn_id: str | None = None,
    chat_id: str | None = None,
    scheduled_task: str | None = None,
    scheduled_run_id: str | None = None,
    tab_id: int | None = None,
) -> dict[str, Any]:
    """Assemble one canonical entry for `running_turns()` (shared by auth_ok, busy, cancel_ignored)."""
    rec: dict[str, Any] = {
        "turn_id": turn_id,
        "chat_id": chat_id,
        "scheduled_task": scheduled_task,
        "tab_id": tab_id,
    }
    if scheduled_run_id:
        rec["scheduled_run_id"] = scheduled_run_id
    return rec


@dataclass(frozen=True)
class TurnMeta:
    """Immutable descriptor of a running or reserved turn's identity and correlation fields."""

    turn_id: str | None = None
    chat_id: str | None = None
    client_send_id: str | None = None
    scheduled_task: str | None = None
    scheduled_run_id: str | None = None
    tab_id: int | None = None
    source_key: str | None = None

    def to_event_meta(self, *, include_unbounded_scheduled: bool = False) -> dict[str, Any]:
        return build_turn_meta(
            turn_id=self.turn_id,
            chat_id=self.chat_id,
            scheduled_task=self.scheduled_task,
            scheduled_run_id=self.scheduled_run_id,
            client_send_id=self.client_send_id,
            include_unbounded_scheduled=include_unbounded_scheduled,
        )

    def to_running_turn_record(self) -> dict[str, Any]:
        return build_running_turn_record(
            turn_id=self.turn_id,
            chat_id=self.chat_id,
            scheduled_task=self.scheduled_task,
            scheduled_run_id=self.scheduled_run_id,
            tab_id=self.tab_id,
        )


@dataclass
class TurnReservation:
    """Atomic admission reservation held while a backend starts a turn outside `_chat_admission_lock`.

    Shared identically by `AgyAcpDaemon` and `AgyRunnerPool` so pre-start cancellations
    (`turn_id`, `chat_id`, or `client_send_id`) mark `canceled = True`, emit a correlated
    `chat_canceled` event, and prevent slow startup paths from launching a zombie turn.
    """

    turn_id: str
    chat_id: str
    source_key: str
    scheduled_task: str | None = None
    scheduled_run_id: str | None = None
    client_send_id: str | None = None
    tab_id: int | None = None
    canceled: bool = False

    def to_meta(self) -> TurnMeta:
        return TurnMeta(
            turn_id=self.turn_id,
            chat_id=self.chat_id,
            client_send_id=self.client_send_id,
            scheduled_task=self.scheduled_task,
            scheduled_run_id=self.scheduled_run_id,
            tab_id=self.tab_id,
            source_key=self.source_key,
        )

    def to_event_meta(self) -> dict[str, Any]:
        return self.to_meta().to_event_meta()

    def to_running_turn_record(self) -> dict[str, Any]:
        return self.to_meta().to_running_turn_record()

    def matches_cancel(
        self,
        *,
        turn_id: str | None = None,
        chat_id: str | None = None,
        client_send_id: str | None = None,
    ) -> bool:
        if self.canceled:
            return False
        if turn_id:
            return self.turn_id == turn_id
        if client_send_id:
            return bool(self.client_send_id and self.client_send_id == client_send_id)
        if chat_id:
            return self.chat_id == chat_id
        return False

    # Backwards-compatible mapping access for legacy introspection in tests (e.g. rec["turn_id"]).
    def __getitem__(self, key: str) -> Any:
        if hasattr(self, key):
            return getattr(self, key)
        raise KeyError(key)

    def get(self, key: str, default: Any = None) -> Any:
        return getattr(self, key, default)


def build_chat_started(
    *,
    model: str | None,
    meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "type": "chat_started",
        "model": model,
        **(meta or {}),
    }


def build_chat_init(
    *,
    conversation_id: str | None,
    model: str | None,
    tools_count: int,
    prewarm: bool = False,
    reused_prewarm: bool = False,
    meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "type": "chat_init",
        "conversation_id": conversation_id,
        "model": model,
        "tools_count": tools_count,
        "prewarm": prewarm,
    }
    if reused_prewarm:
        payload["reused_prewarm"] = True
    if meta:
        payload.update(meta)
    return payload


def build_chat_canceled(
    *,
    conversation_id: str | None = None,
    message: str = DEFAULT_CANCEL_MESSAGE,
    meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "type": "chat_canceled",
        "conversation_id": conversation_id,
        "message": message,
        **(meta or {}),
    }


def build_chat_cancel_ignored(
    *,
    turn_id: str | None = None,
    chat_id: str | None = None,
    client_send_id: str | None = None,
    turn_running: bool = False,
    running_turn_id: str | None = None,
    running_turns: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build the single canonical `chat_cancel_ignored` wire payload."""
    payload: dict[str, Any] = {
        "type": "chat_cancel_ignored",
        "turn_id": turn_id,
        "chat_id": chat_id,
        "turn_running": bool(turn_running),
        "running_turn_id": running_turn_id,
        "running_turns": running_turns if running_turns is not None else [],
    }
    if client_send_id:
        payload["client_send_id"] = client_send_id
    return payload


def build_chat_error(
    *,
    error: str,
    meta: dict[str, Any] | None = None,
    rejected: str | None = None,
    chat_id: str | None = None,
    include_chat_id: bool = False,
    edit_user_index: int | None = None,
    include_edit_user_index: bool = False,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "type": "chat_error",
        "error": error,
    }
    if rejected is not None:
        payload["rejected"] = rejected
    if meta:
        payload.update(meta)
    if include_chat_id or (chat_id and "chat_id" not in payload):
        payload["chat_id"] = chat_id
    if include_edit_user_index or edit_user_index is not None:
        payload["edit_user_index"] = edit_user_index
    if extra:
        payload.update(extra)
    return payload


def build_busy_rejection(
    *,
    error: str,
    rejected_chat_id: str | None = None,
    running_turn_id: str | None = None,
    running_chat_id: str | None = None,
    running_turns: list[dict[str, Any]] | None = None,
    scheduled_task: str | None = None,
    scheduled_run_id: str | None = None,
    client_send_id: str | None = None,
) -> dict[str, Any]:
    """Build the single canonical `chat_error` busy-rejection payload for all backends."""
    payload: dict[str, Any] = {
        "type": "chat_error",
        "rejected_busy": True,
        "error": error,
        "rejected_chat_id": rejected_chat_id,
        "scheduled_task": scheduled_task,
        "scheduled_run_id": scheduled_run_id,
        "running_turn_id": running_turn_id,
        "running_chat_id": running_chat_id,
    }
    if rejected_chat_id:
        payload["chat_id"] = rejected_chat_id
    if client_send_id:
        payload["client_send_id"] = client_send_id
    if running_turns is not None:
        payload["running_turns"] = running_turns
    return payload


def build_chat_result(
    *,
    conversation_id: str | None,
    status: str,
    response: str,
    error: str | None,
    duration_seconds: float | None,
    num_turns: int | None,
    usage: Any,
    meta: dict[str, Any] | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "type": "chat_result",
        "conversation_id": conversation_id,
        "status": status,
        "response": response,
        "error": error,
        "duration_seconds": duration_seconds,
        "num_turns": num_turns,
        "usage": usage,
    }
    if extra:
        payload.update(extra)
    if meta:
        payload.update(meta)
    return payload
