"""Explicit `RunnerBackend` structural protocol and `OverrideRunnerAdapter` shim."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from hub.policy import SIDEPANEL_SOURCE_KEY
from hub.runners.events import build_running_turn_record

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class CancelScope:
    """Identifies which IPC client session and policy scope must be aborted before canceling a turn."""

    source_key: str | None = None
    client_session: str | None = None
    also_abort_sidepanel_scope: bool = False


@runtime_checkable
class RunnerBackend(Protocol):
    """Unified interface implemented by `AgyAcpDaemon`, `AgyRunnerPool`, and `OverrideRunnerAdapter`."""

    max_concurrent: int

    def running_turns(self) -> list[dict[str, Any]]: ...

    def active_turn_count(self) -> int: ...

    def is_chat_running(self, chat_id: str | None) -> bool: ...

    def active_turn_id_for_source(
        self, source_key: str, chat_id: str | None = None
    ) -> str | None: ...

    def is_cancel_target(
        self,
        *,
        turn_id: str | None = None,
        chat_id: str | None = None,
        client_send_id: str | None = None,
    ) -> bool: ...

    def resolve_cancel_scope(
        self,
        *,
        turn_id: str | None = None,
        chat_id: str | None = None,
        client_send_id: str | None = None,
    ) -> CancelScope | None: ...

    def is_reservation_canceled(
        self, chat_id: str, turn_id: str | None = None
    ) -> bool: ...

    def has_live_reservation(
        self,
        chat_id: str,
        turn_id: str | None = None,
        *,
        runner: Any = None,
    ) -> bool: ...

    def clear_reservation(
        self, chat_id: str, turn_id: str | None = None
    ) -> None: ...

    def has_live_chat_resource(self, chat_id: str) -> bool: ...

    async def wait_for_stopping_turns(self, *, timeout: float = 5.0) -> None: ...

    async def cancel_turn(
        self,
        *,
        turn_id: str | None = None,
        chat_id: str | None = None,
        client_send_id: str | None = None,
        reason: str = "Aborted because chat turn was stopped",
    ) -> bool: ...

    async def cancel_all(
        self, reason: str = "Aborted by emergency stop"
    ) -> int: ...

    async def close_chat(self, chat_id: str) -> None: ...

    async def prewarm(
        self,
        *,
        model: str | None = None,
        resume_conversation_id: str | None = None,
        chat_id: str | None = None,
    ) -> None: ...

    async def reap_idle(self, *, now: float | None = None) -> int: ...

    async def shutdown(self) -> None: ...

    def cached_models(self) -> list[dict[str, str]] | None: ...

    def environment_snapshot(self) -> dict[str, Any] | None: ...


class OverrideRunnerAdapter:
    """Thin `RunnerBackend` adapter wrapping a legacy/override single runner (e.g. test fakes).

    Preserves 100% compatibility with `state._agent_runner_override` and monkeypatched
    `state.agent_runner` methods (`send_prompt`, `prewarm`, `is_cancel_target`, `cancel_turn`)
    while letting `RunnerManager` treat every backend uniformly.
    """

    max_concurrent: int = 1

    def __init__(
        self,
        runner: Any,
        *,
        chat_store: Any = None,
        primary_session_token: str = "",
    ) -> None:
        self.runner = runner
        self._chat_store = chat_store
        self._primary_session_token = primary_session_token

    def active_chat_id(self) -> str | None:
        return getattr(
            self.runner,
            "active_chat_id",
            getattr(self.runner, "_active_chat_id", None),
        )

    def _active_chat_id(self) -> str | None:
        return self.active_chat_id()

    def _active_client_send_id(self) -> str | None:
        return (
            getattr(self.runner, "_active_client_send_id", None)
            or getattr(self.runner, "_starting_client_send_id", None)
        )

    def running_turns(self) -> list[dict[str, Any]]:
        if not getattr(self.runner, "is_running_turn", False):
            return []
        return [
            build_running_turn_record(
                turn_id=getattr(self.runner, "active_turn_id", None),
                chat_id=self._active_chat_id(),
                scheduled_task=getattr(self.runner, "_active_scheduled_task", None),
                scheduled_run_id=getattr(self.runner, "_active_scheduled_run_id", None),
                tab_id=getattr(self.runner, "active_tab_id", None),
            )
        ]

    def active_turn_count(self) -> int:
        return 1 if getattr(self.runner, "is_running_turn", False) else 0

    def is_chat_running(self, chat_id: str | None) -> bool:
        if not chat_id or not getattr(self.runner, "is_running_turn", False):
            return False
        if self._active_chat_id() == chat_id:
            return True
        if self._chat_store is not None and self._chat_store.is_chat_streaming(chat_id):
            return True
        return False

    def active_turn_id_for_source(
        self, source_key: str, chat_id: str | None = None
    ) -> str | None:
        tid = getattr(self.runner, "active_turn_id", None)
        if not isinstance(tid, str) or not tid:
            return None
        if source_key == SIDEPANEL_SOURCE_KEY:
            return tid
        if chat_id and self._active_chat_id() == chat_id:
            return tid
        return None

    def is_cancel_target(
        self,
        *,
        turn_id: str | None = None,
        chat_id: str | None = None,
        client_send_id: str | None = None,
    ) -> bool:
        if not getattr(self.runner, "is_running_turn", False):
            # Still defer to custom `is_cancel_target` when explicitly monkeypatched
            fn = getattr(self.runner, "is_cancel_target", None)
            if callable(fn) and (turn_id is not None or (not chat_id and not client_send_id)):
                return bool(fn(turn_id))
            return False
        if turn_id is not None:
            fn = getattr(self.runner, "is_cancel_target", None)
            if callable(fn):
                return bool(fn(turn_id))
            return getattr(self.runner, "active_turn_id", None) == turn_id
        if client_send_id:
            cur_csid = self._active_client_send_id()
            return bool(cur_csid and cur_csid == client_send_id)
        if chat_id:
            active_cid = self._active_chat_id()
            if active_cid is not None:
                return active_cid == chat_id
            if self._chat_store is not None and self._chat_store.is_chat_streaming(chat_id):
                return True
            return False
        fn = getattr(self.runner, "is_cancel_target", None)
        if callable(fn):
            return bool(fn(None))
        return True

    def resolve_cancel_scope(
        self,
        *,
        turn_id: str | None = None,
        chat_id: str | None = None,
        client_send_id: str | None = None,
    ) -> CancelScope | None:
        if not self.is_cancel_target(
            turn_id=turn_id, chat_id=chat_id, client_send_id=client_send_id
        ):
            return None
        return CancelScope(
            source_key=SIDEPANEL_SOURCE_KEY,
            client_session=self._primary_session_token or None,
        )

    def is_reservation_canceled(
        self, chat_id: str, turn_id: str | None = None
    ) -> bool:
        del chat_id, turn_id
        return False

    def has_live_reservation(
        self,
        chat_id: str,
        turn_id: str | None = None,
        *,
        runner: Any = None,
    ) -> bool:
        del chat_id, turn_id, runner
        return False

    def clear_reservation(
        self, chat_id: str, turn_id: str | None = None
    ) -> None:
        del chat_id, turn_id

    def has_live_chat_resource(self, chat_id: str) -> bool:
        return self.is_chat_running(chat_id)

    async def wait_for_stopping_turns(self, *, timeout: float = 5.0) -> None:
        if getattr(self.runner, "is_running_turn", False) and getattr(
            self.runner, "active_turn_id", None
        ) is None:
            done_ev = getattr(self.runner, "_turn_done", None)
            if done_ev is not None:
                try:
                    await asyncio.wait_for(done_ev.wait(), timeout=timeout)
                except asyncio.TimeoutError:
                    logger.debug("Timed out waiting for override runner turn stop confirmation")

    async def cancel_turn(
        self,
        *,
        turn_id: str | None = None,
        chat_id: str | None = None,
        client_send_id: str | None = None,
        reason: str = "Aborted because chat turn was stopped",
    ) -> bool:
        del reason
        if not self.is_cancel_target(
            turn_id=turn_id, chat_id=chat_id, client_send_id=client_send_id
        ):
            return False
        effective_tid = turn_id if turn_id is not None else getattr(self.runner, "active_turn_id", None)
        return bool(await self.runner.cancel_turn(effective_tid, only_if_running=True))

    async def cancel_all(
        self, reason: str = "Aborted by emergency stop"
    ) -> int:
        del reason
        ok = await self.runner.cancel_turn(only_if_running=True)
        return 1 if ok else 0

    async def close_chat(self, chat_id: str) -> None:
        del chat_id

    async def prewarm(
        self,
        *,
        model: str | None = None,
        resume_conversation_id: str | None = None,
        chat_id: str | None = None,
    ) -> None:
        del chat_id
        await self.runner.prewarm(
            model=model,
            resume_conversation_id=resume_conversation_id,
        )

    async def reap_idle(self, *, now: float | None = None) -> int:
        del now
        return 0

    async def shutdown(self) -> None:
        stop_fn = getattr(self.runner, "stop", None)
        if callable(stop_fn):
            await stop_fn()

    def cached_models(self) -> list[dict[str, str]] | None:
        return None

    def environment_snapshot(self) -> dict[str, Any] | None:
        env = getattr(self.runner, "environment", None)
        return env if isinstance(env, dict) and env else None
