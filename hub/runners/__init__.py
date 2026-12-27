"""Unified runner lifecycle package (events, backend protocol, override adapter, manager)."""

from hub.runners.events import (
    DEFAULT_CANCEL_MESSAGE,
    TurnMeta,
    TurnReservation,
    build_busy_rejection,
    build_chat_cancel_ignored,
    build_chat_canceled,
    build_chat_error,
    build_chat_init,
    build_chat_result,
    build_chat_started,
    build_running_turn_record,
    build_turn_meta,
)
from hub.runners.manager import AdmissionToken, RunnerManager, mcp_http_is_live
from hub.runners.protocol import CancelScope, OverrideRunnerAdapter, RunnerBackend

__all__ = [
    "AdmissionToken",
    "CancelScope",
    "DEFAULT_CANCEL_MESSAGE",
    "OverrideRunnerAdapter",
    "RunnerBackend",
    "RunnerManager",
    "TurnMeta",
    "TurnReservation",
    "build_busy_rejection",
    "build_chat_cancel_ignored",
    "build_chat_canceled",
    "build_chat_error",
    "build_chat_init",
    "build_chat_result",
    "build_chat_started",
    "build_running_turn_record",
    "build_turn_meta",
    "mcp_http_is_live",
]
