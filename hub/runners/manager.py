"""Central `RunnerManager` coordinating ACP daemon, CLI runner pool, and test overrides.

Single source of truth on `HubState` (`state.runners`) for:
- Backend selection (`should_use_acp`, `active_backend`, override detection).
- Unified turn introspection (`running_turns`, `has_running_turns`, `is_chat_running`,
  `max_concurrent_turns`, `active_turn_id_for_source`, `cached_models`, `environment_snapshot`).
- Cross-backend sole-turn safe cancellation (`cancel_turn` supporting `turn_id`, `chat_id`,
  and pre-start `client_send_id`) with scoped IPC / connection in-flight abortion.
- Canonical chat teardown ordering (`stop_and_close_chat`: Cancel -> Close/Evict -> Reset Policy).
- Prewarm scheduling, idle reaping, and graceful shutdown across all live backends.
"""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
import logging
from pathlib import Path
import time
from typing import TYPE_CHECKING, Any, AsyncIterator

from hub.ipc_server import abort_ipc_requests
from hub.policy import SIDEPANEL_SOURCE_KEY, sidepanel_chat_id, sidepanel_chat_source_key
from hub.runners.protocol import CancelScope, OverrideRunnerAdapter, RunnerBackend

if TYPE_CHECKING:
    from hub.server import HubState

logger = logging.getLogger(__name__)

_MAX_CANCELED_CLIENT_SEND_IDS = 256
_CANCELED_CLIENT_SEND_ID_TTL_SECONDS = 15.0


@dataclass
class AdmissionToken:
    """Tracks an in-flight `chat_send` during pre-reservation admission windows.

    Allows `chat_cancel(client_send_id=...)`, `delete_chat`, `clear_chat`, and `cancel_all`
    to cancel a turn atomically even before the backend holds a `TurnReservation` (e.g.
    while queued behind `_chat_admission_lock`, awaiting `broadcast_to_ui`, or draining a
    previous scheduled-task slot in `acquire_for_turn`).
    """

    client_send_id: str | None = None
    chat_id: str | None = None
    turn_id: str | None = None
    scheduled_task: str | None = None
    scheduled_run_id: str | None = None
    canceled: bool = False
    cancel_reason: str | None = None
    handed_off: bool = False
    created_at: float = field(default_factory=time.monotonic)


def mcp_http_is_live(state: HubState) -> bool:
    """True when the Hub's in-process Streamable HTTP `/mcp` runtime is mounted and running."""
    if getattr(state, "mcp_http_live", False) or getattr(state, "mcp_http_bound", False):
        return True
    runtime = getattr(state, "_mcp_http_runtime", None)
    if runtime is not None:
        sm = getattr(runtime, "session_manager", None)
        if sm is not None and getattr(sm, "_has_started", False):
            return True
    return False


class RunnerManager:
    """Unified coordinator over `OverrideRunnerAdapter`, `AgyAcpDaemon`, and `AgyRunnerPool`."""

    def __init__(self, state: HubState) -> None:
        self._state = state
        self._in_admission: list[AdmissionToken] = []
        self._canceled_client_send_ids: OrderedDict[str, float] = OrderedDict()
        self._closing_chats: dict[str, asyncio.Event] = {}
        self._closing_counts: dict[str, int] = {}

    # --- Pre-reservation admission tracking (V-03) & chat closing barrier (V-11) ---

    def _prune_canceled_client_send_ids(self) -> None:
        now = time.monotonic()
        while self._canceled_client_send_ids:
            oldest_key, ts = next(iter(self._canceled_client_send_ids.items()))
            if (now - ts) > _CANCELED_CLIENT_SEND_ID_TTL_SECONDS or (
                len(self._canceled_client_send_ids) > _MAX_CANCELED_CLIENT_SEND_IDS
            ):
                self._canceled_client_send_ids.pop(oldest_key, None)
            else:
                break

    def _record_canceled_client_send_id(self, client_send_id: str) -> None:
        csid = (client_send_id or "").strip()
        if not csid:
            return
        self._prune_canceled_client_send_ids()
        self._canceled_client_send_ids[csid] = time.monotonic()
        self._canceled_client_send_ids.move_to_end(csid)
        while len(self._canceled_client_send_ids) > _MAX_CANCELED_CLIENT_SEND_IDS:
            self._canceled_client_send_ids.popitem(last=False)

    def begin_admission(
        self,
        *,
        client_send_id: str | None = None,
        chat_id: str | None = None,
        scheduled_task: str | None = None,
        scheduled_run_id: str | None = None,
    ) -> AdmissionToken:
        """Register a `chat_send` synchronously before spawning background admission work."""
        self._prune_canceled_client_send_ids()
        tok = AdmissionToken(
            client_send_id=(client_send_id or "").strip() or None,
            chat_id=(chat_id or "").strip() or None,
            scheduled_task=scheduled_task,
            scheduled_run_id=scheduled_run_id,
        )
        if tok.client_send_id and tok.client_send_id in self._canceled_client_send_ids:
            self._canceled_client_send_ids.pop(tok.client_send_id, None)
            tok.canceled = True
            tok.cancel_reason = "Aborted because chat turn was stopped"
        self._in_admission.append(tok)
        return tok

    def attach_admission(
        self,
        tok: AdmissionToken | None,
        *,
        chat_id: str | None = None,
        turn_id: str | None = None,
    ) -> None:
        if tok is None:
            return
        if chat_id:
            tok.chat_id = chat_id
        if turn_id:
            tok.turn_id = turn_id

    def mark_admission_handed_off(self, tok: AdmissionToken | None) -> None:
        """Mark that the backend now owns the live `TurnReservation` for `tok`."""
        if tok is not None:
            tok.handed_off = True

    def end_admission(self, tok: AdmissionToken | None) -> None:
        if tok is None:
            return
        try:
            self._in_admission.remove(tok)
        except ValueError:
            pass

    def _active_unhanded_admissions(self) -> list[AdmissionToken]:
        return [t for t in self._in_admission if not t.handed_off and not t.canceled]

    def _match_admission(
        self,
        *,
        turn_id: str | None = None,
        chat_id: str | None = None,
        client_send_id: str | None = None,
        idless: bool = False,
    ) -> AdmissionToken | None:
        candidates = self._active_unhanded_admissions()
        if not candidates:
            return None
        if turn_id:
            for tok in candidates:
                if tok.turn_id == turn_id:
                    return tok
            return None
        if client_send_id:
            for tok in candidates:
                if tok.client_send_id and tok.client_send_id == client_send_id:
                    return tok
            return None
        if chat_id:
            for tok in reversed(candidates):
                if tok.chat_id == chat_id:
                    return tok
            return None
        if idless and len(candidates) == 1:
            return candidates[0]
        return None

    def cancel_admissions_for_chat(self, chat_id: str, reason: str) -> int:
        cid = (chat_id or "").strip()
        if not cid:
            return 0
        count = 0
        for tok in self._in_admission:
            if not tok.handed_off and not tok.canceled and tok.chat_id == cid:
                tok.canceled = True
                tok.cancel_reason = reason
                count += 1
        return count

    def acquire_closing_barrier(self, chat_id: str) -> str:
        """Synchronously enter the per-chat closing barrier BEFORE spawning background teardown."""
        cid = (chat_id or "").strip()
        if not cid:
            return ""
        prev = self._closing_counts.get(cid, 0)
        self._closing_counts[cid] = prev + 1
        if prev == 0:
            self._closing_chats[cid] = asyncio.Event()
        return cid

    def release_closing_barrier(self, chat_id: str) -> None:
        cid = (chat_id or "").strip()
        if not cid:
            return
        remaining = self._closing_counts.get(cid, 1) - 1
        if remaining <= 0:
            self._closing_counts.pop(cid, None)
            ev = self._closing_chats.pop(cid, None)
            if ev is not None:
                ev.set()
        else:
            self._closing_counts[cid] = remaining

    def detach_idle_acp_session(self, chat_id: str) -> Any:
        """Synchronously detach & revoke an idle ACP session so clear_chat never blocks the WS loop."""
        cid = (chat_id or "").strip()
        acp = getattr(self._state, "acp_daemon", None)
        if not cid or acp is None:
            return None
        fn = getattr(acp, "detach_idle_session", None)
        return fn(cid) if callable(fn) else None

    async def finish_detached_acp_session(self, session: Any) -> None:
        acp = getattr(self._state, "acp_daemon", None)
        if session is None or acp is None:
            return
        fn = getattr(acp, "finish_close_session", None)
        if callable(fn):
            await fn(session)

    @asynccontextmanager
    async def chat_closing_barrier(self, chat_id: str) -> AsyncIterator[None]:
        """Serialize new `chat_send` admission behind an in-flight `clear_chat`/`delete_chat` teardown."""
        cid = self.acquire_closing_barrier(chat_id)
        if not cid:
            yield
            return
        try:
            yield
        finally:
            self.release_closing_barrier(cid)

    async def wait_for_chat_closing(
        self, chat_id: str | None, *, timeout: float = 10.0
    ) -> None:
        """Await any active background teardown for `chat_id` before starting a new turn."""
        cid = (chat_id or "").strip()
        if not cid:
            return
        deadline = time.monotonic() + timeout
        while True:
            ev = self._closing_chats.get(cid)
            if ev is None:
                return
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                logger.warning("Timed out waiting for chat %s teardown barrier", cid)
                return
            try:
                await asyncio.wait_for(ev.wait(), timeout=remaining)
            except asyncio.TimeoutError:
                logger.warning("Timed out waiting for chat %s teardown barrier", cid)
                return

    # --- Override & backend selection ---

    def is_override_active(self) -> bool:
        """True when a test replaced `state.agent_runner` or monkeypatched primary `send_prompt`."""
        return bool(
            self._state._agent_runner_override is not None
            or self._state.runner_pool._is_primary_monkeypatched("send_prompt")
        )

    def is_cancel_override_active(self) -> bool:
        """True when cancellation must route through the single legacy/override runner."""
        return bool(
            self._state._agent_runner_override is not None
            or self._state.runner_pool._is_primary_monkeypatched("is_cancel_target")
            or self._state.runner_pool._is_primary_monkeypatched("cancel_turn")
        )

    def override_adapter(self) -> OverrideRunnerAdapter:
        """Return a fresh `OverrideRunnerAdapter` wrapping the current override/primary runner."""
        return OverrideRunnerAdapter(
            self._state.agent_runner,
            chat_store=getattr(self._state, "chat_store", None),
            primary_session_token=getattr(self._state, "sidepanel_client_session", ""),
        )

    def should_use_acp(self) -> bool:
        """True when the multiplexed `AgyAcpDaemon` backend should handle new Side Panel turns."""
        if self.is_override_active():
            return False
        if getattr(self._state, "_acp_fallback_to_cli", False):
            return False
        backend = str(getattr(self._state.config, "agent_backend", "auto") or "auto").strip().lower()
        if backend == "cli":
            return False
        if backend == "acp":
            return True
        if not mcp_http_is_live(self._state):
            return False
        agy_bin_name = Path(str(getattr(self._state.config, "agy_binary", "agy") or "agy")).name
        return agy_bin_name == "agy"

    def active_backend(self) -> Any:
        """Return the active Side Panel backend (`AgyAcpDaemon` or `AgyRunnerPool`), creating ACP lazily."""
        if not self.should_use_acp():
            return self._state.runner_pool
        daemon = getattr(self._state, "acp_daemon", None)
        if daemon is None:
            state = self._state

            def _resolve_mcp_url() -> str | None:
                explicit = getattr(state, "mcp_http_url", None)
                if isinstance(explicit, str) and explicit.strip():
                    return explicit.strip()
                if mcp_http_is_live(state):
                    return f"http://{state.config.host}:{state.config.port}/mcp"
                return None

            from hub.acp_runner import AgyAcpDaemon

            daemon = AgyAcpDaemon(
                config=state.config,
                on_event=state._on_agent_event,
                allow_workspace_tools=False,
                deny_search_web_fn=lambda: bool(state.policy.allowed_domains),
                mcp_http_url=_resolve_mcp_url,
                mint_mcp_bearer=getattr(state, "mint_mcp_bearer", None),
                revoke_mcp_bearer=getattr(state, "revoke_mcp_bearer", None),
            )
            state.acp_daemon = daemon
        return daemon

    def live_backends(self, *, for_cancel: bool = False) -> list[RunnerBackend]:
        """Return currently active backends in dispatch priority order."""
        if (for_cancel and self.is_cancel_override_active()) or (
            not for_cancel and self._state._agent_runner_override is not None
        ):
            return [self.override_adapter()]
        backends: list[RunnerBackend] = []
        acp = getattr(self._state, "acp_daemon", None)
        if acp is not None:
            backends.append(acp)
        backends.append(self._state.runner_pool)
        return backends

    # --- Introspection ---

    def running_turns(self) -> list[dict[str, Any]]:
        """Return deduplicated active/reserved turn records across all live backends."""
        if self._state._agent_runner_override is not None:
            return self.override_adapter().running_turns()
        combined: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        # Preserve runner_pool-first ordering (matches historical HubState.running_turns)
        sources: list[Any] = [self._state.runner_pool]
        acp = getattr(self._state, "acp_daemon", None)
        if acp is not None:
            sources.append(acp)
        for backend in sources:
            for item in backend.running_turns():
                tid = item.get("turn_id")
                if tid and tid in seen_ids:
                    continue
                if tid:
                    seen_ids.add(tid)
                combined.append(item)
        return combined

    def fallback_cli_running_turns(self) -> list[dict[str, Any]]:
        """Return CLI pool running/reserved turns plus ONLY dispatched ACP turns.

        Excludes doomed sibling ACP `_reserved_turns` when multiple auto-mode turns fail
        ACP startup together and fall back atomically to the CLI pool (V-05).
        """
        if self._state._agent_runner_override is not None:
            return self.override_adapter().running_turns()
        combined: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for item in self._state.runner_pool.running_turns():
            tid = item.get("turn_id")
            if tid:
                seen_ids.add(tid)
            combined.append(item)
        acp = getattr(self._state, "acp_daemon", None)
        if acp is not None:
            dispatched_fn = getattr(acp, "active_dispatched_turns", None)
            acp_items = dispatched_fn() if callable(dispatched_fn) else acp.running_turns()
            for item in acp_items:
                tid = item.get("turn_id")
                if tid and tid in seen_ids:
                    continue
                if tid:
                    seen_ids.add(tid)
                combined.append(item)
        return combined

    def has_active_admissions(self) -> bool:
        """True when one or more `chat_send` requests are in pre-reservation admission (F-4)."""
        return bool(self._active_unhanded_admissions())

    def has_running_turns(self) -> bool:
        """True when ANY live backend, override runner, or pre-reservation admission is active."""
        if self.running_turns():
            return True
        if self.has_active_admissions():
            return True
        if self._state._agent_runner_override is not None:
            return bool(getattr(self._state._agent_runner_override, "is_running_turn", False))
        return False

    def is_chat_running(self, chat_id: str | None) -> bool:
        if not chat_id:
            return False
        for backend in self.live_backends():
            if backend.is_chat_running(chat_id):
                return True
        return False

    def has_live_chat_resource(self, chat_id: str | None) -> bool:
        """True when `chat_id` holds a warm/running CLI slot or ACP session (even if idle)."""
        cid = (chat_id or "").strip()
        if not cid:
            return False
        for backend in self.live_backends():
            fn = getattr(backend, "has_live_chat_resource", None)
            if callable(fn) and fn(cid):
                return True
            if backend.is_chat_running(cid):
                return True
        return False

    def active_primary_turn_id(self) -> str | None:
        """Non-allocating lookup of the primary runner's `active_turn_id` (never allocates a pool slot)."""
        if self._state._agent_runner_override is not None:
            tid = getattr(self._state._agent_runner_override, "active_turn_id", None)
            return tid if isinstance(tid, str) and tid else None
        getter = getattr(self._state.runner_pool, "active_primary_turn_id", None)
        if callable(getter):
            return getter()
        return None

    def max_concurrent_turns(self) -> int:
        if self.should_use_acp():
            acp = getattr(self._state, "acp_daemon", None)
            return int(acp.max_concurrent) if acp is not None else 4
        return int(self._state.runner_pool.max_concurrent)

    def active_turn_id_for_source(self, source_key: str) -> str | None:
        """Resolve the active chat `turn_id` for telemetry attribution without touching backend internals."""
        chat_id = sidepanel_chat_id(source_key)
        for backend in self.live_backends():
            fn = getattr(backend, "active_turn_id_for_source", None)
            if callable(fn):
                tid = fn(source_key, chat_id=chat_id)
                if isinstance(tid, str) and tid:
                    return tid
        if source_key == SIDEPANEL_SOURCE_KEY:
            return self.active_primary_turn_id()
        return None

    def cached_models(self) -> list[dict[str, str]] | None:
        """Return live backend-discovered models when populated (e.g. ACP `session/new` models)."""
        for backend in self.live_backends():
            getter = getattr(backend, "cached_models", None)
            if callable(getter):
                models = getter()
                if models:
                    return models
        return None

    def environment_snapshot(self) -> dict[str, Any] | None:
        """Return cached agent environment status without allocating any pool slot (V-02)."""
        if self._state._agent_runner_override is not None:
            override_env = getattr(self._state._agent_runner_override, "environment", None)
            if isinstance(override_env, dict) and override_env:
                return override_env
        for backend in self.live_backends():
            getter = getattr(backend, "environment_snapshot", None)
            if callable(getter):
                snap = getter()
                if isinstance(snap, dict) and snap:
                    return snap
        return None

    # --- Scoped IPC abort + turn cancellation ---

    async def _abort_scope_inflight(self, scope: CancelScope | None, reason: str) -> None:
        if scope is None:
            return
        if scope.client_session:
            abort_ipc_requests(
                self._state,
                reason,
                client_session=scope.client_session,
            )
        elif scope.source_key:
            abort_ipc_requests(
                self._state,
                reason,
                source_key=scope.source_key,
            )
        if scope.source_key:
            await self._state._fail_connection_inflight(
                "chat_canceled",
                error_msg=reason,
                source_key=scope.source_key,
            )
        if scope.also_abort_sidepanel_scope and scope.source_key != SIDEPANEL_SOURCE_KEY:
            await self._state._fail_connection_inflight(
                "chat_canceled",
                error_msg=reason,
                source_key=SIDEPANEL_SOURCE_KEY,
            )

    async def cancel_turn(
        self,
        *,
        turn_id: str | None = None,
        chat_id: str | None = None,
        client_send_id: str | None = None,
        reason: str = "Aborted because chat turn was stopped",
    ) -> bool:
        """Cancel the exact targeted turn (or the globally sole running turn when id-less).

        Aborts ONLY that turn's scoped IPC / connection requests before stopping the backend
        turn so sibling concurrent chats and external CLI sessions are never disturbed.
        """
        if self.is_cancel_override_active():
            adapter = self.override_adapter()
            if adapter.is_cancel_target(
                turn_id=turn_id, chat_id=chat_id, client_send_id=client_send_id
            ):
                scope = adapter.resolve_cancel_scope(
                    turn_id=turn_id, chat_id=chat_id, client_send_id=client_send_id
                )
                await self._abort_scope_inflight(scope, reason)
                return await adapter.cancel_turn(
                    turn_id=turn_id,
                    chat_id=chat_id,
                    client_send_id=client_send_id,
                    reason=reason,
                )
            adm = self._match_admission(
                turn_id=turn_id,
                chat_id=chat_id,
                client_send_id=client_send_id,
                idless=not turn_id and not chat_id and not client_send_id,
            )
            if adm is not None:
                adm.canceled = True
                adm.cancel_reason = reason
                return True
            if client_send_id:
                self._record_canceled_client_send_id(client_send_id)
            return False

        # Cross-backend sole-turn guard: an id-less cancel must NEVER guess when >= 2 turns
        # are running, reserved, or in pre-reservation admission across ACP and CLI pool combined.
        idless = not turn_id and not chat_id and not client_send_id
        running_count = len(self.running_turns())
        unhanded_admissions = self._active_unhanded_admissions()
        if idless and (running_count + len(unhanded_admissions)) > 1:
            return False

        cancel_kw: dict[str, Any] = {"turn_id": turn_id, "chat_id": chat_id}
        if client_send_id:
            cancel_kw["client_send_id"] = client_send_id

        backends = self.live_backends()
        if idless:
            matching = [b for b in backends if b.is_cancel_target(**cancel_kw)]
            if len(matching) > 1:
                return False
            if len(matching) == 1:
                backends = matching
            else:
                backends = []

        for backend in backends:
            if not idless and not backend.is_cancel_target(**cancel_kw):
                continue
            resolve_scope = getattr(backend, "resolve_cancel_scope", None)
            if callable(resolve_scope):
                scope = resolve_scope(**cancel_kw)
            else:
                skey_fn = getattr(backend, "source_key_for_cancel", None)
                skey = skey_fn(**cancel_kw) if callable(skey_fn) else None
                scope = CancelScope(source_key=skey) if skey else None
            await self._abort_scope_inflight(scope, reason)
            if await backend.cancel_turn(**cancel_kw, reason=reason):
                return True

        # Check pre-reservation admission queue (V-03: cancel arriving before backend reserves)
        adm = self._match_admission(
            turn_id=turn_id,
            chat_id=chat_id,
            client_send_id=client_send_id,
            idless=idless and running_count == 0,
        )
        if adm is not None:
            adm.canceled = True
            adm.cancel_reason = reason
            return True
        if client_send_id:
            self._record_canceled_client_send_id(client_send_id)
        return False

    async def cancel_all(self, reason: str = "Aborted by emergency stop") -> int:
        """Cancel all running/reserved/admitting turns across every live backend without killing idle workers."""
        total = 0
        for tok in self._active_unhanded_admissions():
            tok.canceled = True
            tok.cancel_reason = reason
            total += 1
        for backend in self.live_backends():
            if backend.active_turn_count() > 0 or self._state._agent_runner_override is not None:
                res = await backend.cancel_all(reason=reason)
                total += int(res) if isinstance(res, int) else len(res)
        return total

    def resolve_override_running_turn_id(self, chat_id: str) -> str | None:
        """Synchronously snapshot the override runner's turn_id for `chat_id` before chat_store mutates."""
        if self._state._agent_runner_override is None or not chat_id:
            return None
        if self.override_adapter().is_chat_running(chat_id):
            return getattr(self._state.agent_runner, "active_turn_id", None)
        return None

    async def stop_and_close_chat(
        self,
        chat_id: str,
        *,
        reason: str = "Aborted because chat was closed",
        reset_policy_scope: bool = True,
        override_turn_id: str | None = None,
        override_was_running: bool = False,
    ) -> None:
        """Canonical per-chat teardown enforcing strict Cancel -> Close/Evict -> Policy Reset order."""
        cid = (chat_id or "").strip()
        if not cid:
            return
        async with self.chat_closing_barrier(cid):
            self.cancel_admissions_for_chat(cid, reason)
            if self._state._agent_runner_override is not None:
                adapter = self.override_adapter()
                if override_was_running or override_turn_id is not None or adapter.is_chat_running(cid):
                    tid = (
                        override_turn_id
                        if override_turn_id is not None
                        else getattr(self._state.agent_runner, "active_turn_id", None)
                    )
                    await self.cancel_turn(turn_id=tid, reason=reason)
            else:
                for backend in self.live_backends():
                    if backend.is_chat_running(cid):
                        resolve_scope = getattr(backend, "resolve_cancel_scope", None)
                        if callable(resolve_scope):
                            scope = resolve_scope(chat_id=cid)
                        else:
                            skey_fn = getattr(backend, "source_key_for_cancel", None)
                            skey = skey_fn(chat_id=cid) if callable(skey_fn) else None
                            scope = CancelScope(source_key=skey) if skey else None
                        await self._abort_scope_inflight(scope, reason)
                        await backend.cancel_turn(chat_id=cid, reason=reason)
                    close_fn = getattr(backend, "close_chat", None) or getattr(
                        backend, "close_chat_session", None
                    )
                    if callable(close_fn):
                        await close_fn(cid)
            if reset_policy_scope and not self.is_chat_running(cid):
                self._state.policy.reset_source(sidepanel_chat_source_key(cid))

    async def wait_for_stopping_workers(self, *, timeout: float = 5.0) -> None:
        """Wait briefly for any canceling/winding-down turn across all live backends (V-14)."""
        for backend in self.live_backends():
            wait_fn = getattr(backend, "wait_for_stopping_turns", None)
            if callable(wait_fn):
                await wait_fn(timeout=timeout)

    # --- Prewarm, idle reaping, and shutdown ---

    def schedule_prewarm(
        self,
        *,
        model: str | None = None,
        chat_id: str | None = None,
        resume_conversation_id: str | None = None,
        skip_if_override_busy: bool = False,
    ) -> None:
        """Schedule background backend prewarm across override runner, ACP daemon, or CLI pool."""
        if self._state._agent_runner_override is not None or self._state.runner_pool._is_primary_monkeypatched(
            "prewarm"
        ):
            if skip_if_override_busy and self._state.agent_runner.is_running_turn:
                return
            self._state._spawn_bg(
                self._state.agent_runner.prewarm(
                    model=model,
                    resume_conversation_id=resume_conversation_id,
                )
            )
            return
        backend = self.active_backend()
        acp = getattr(self._state, "acp_daemon", None)
        if acp is not None and backend is acp:
            self._state._spawn_bg(
                backend.prewarm(
                    model=model,
                    resume_conversation_id=resume_conversation_id,
                )
            )
            return
        self._state._spawn_bg(
            backend.prewarm(
                model=model,
                resume_conversation_id=resume_conversation_id,
                chat_id=chat_id,
            )
        )

    async def reap_idle(self, *, now: float | None = None) -> int:
        """Reap idle sessions/workers across all live backends."""
        reaped = 0
        if now is None:
            reaped += int(await self._state.runner_pool.reap_idle() or 0)
        else:
            reaped += int(await self._state.runner_pool.reap_idle(now=now) or 0)
        acp = getattr(self._state, "acp_daemon", None)
        if acp is not None:
            if now is None:
                reaped += int(await acp.reap_idle() or 0)
            else:
                reaped += int(await acp.reap_idle(now=now) or 0)
        return reaped

    async def shutdown(self) -> None:
        """Gracefully shut down override runner, ACP daemon, and pooled CLI workers."""
        if self._state._agent_runner_override is not None:
            await self.override_adapter().shutdown()
        try:
            acp = getattr(self._state, "acp_daemon", None)
            if acp is not None:
                acp_shutdown = getattr(acp, "shutdown", None)
                if callable(acp_shutdown):
                    await acp_shutdown()
        finally:
            await self._state.runner_pool.shutdown()
