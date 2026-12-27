"""Secured local Hub server bridging Chrome Extension, Side Panel, and MCP servers.

Architecture (Phase 3 modular layout):
- `hub/tool_registry.py`   — Single Source of Truth for all 33 browser tools & arg bounds
- `hub/storage.py`         — Atomic 0600 file writes, fsync, advisory locks, quarantine
- `hub/tool_sanitizer.py`  — Universal nonce-fencing & secret redaction for tool results
- `hub/tool_dispatcher.py` — Policy evaluation, approval workflow, batch, and WS dispatch
- `hub/ipc_server.py`      — Local 0600 Unix domain socket server for Stdio MCP & Native Host
- `hub/ws_handler.py`      — Origin-checked mutual HMAC-SHA256 WebSocket handler
- `hub/server.py`          — Central `HubState` facade, FastAPI app factory, and CLI entrypoint
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import sys
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, Request, WebSocket
from fastapi.responses import JSONResponse

from hub import __version__
from hub.agent_runner import AgyRunnerPool, AgyStreamRunner, DEFAULT_MODELS, discover_agy_models
from hub.agy_environment import agent_environment_notices, check_agent_environment
from hub.chat_store import ChatStore
from hub.config import DEFAULT_RUNTIME_DIR, HubConfig, write_private_text
from hub.ipc_server import (
    abort_ipc_requests,
    handle_unix_client,
    is_healthy_hub_running,
    start_unix_ipc,
    stop_unix_ipc,
)
from hub.mcp_http import (
    _is_allowed_loopback_host,
    load_or_create_mcp_http_token,
    mcp_http_lifespan,
    mount_mcp_http,
)
from hub.pipeline.session_tabs import SessionTabRouter, ensure_tab_router
from hub.runners.manager import RunnerManager
from hub.policy import (
    DEFAULT_DENIED_DOMAINS,
    DEFAULT_SENSITIVE_DOMAINS,
    DEFAULT_SOURCE_KEY,
    SIDEPANEL_SOURCE_KEY,
    TERMINAL_MODE_INHERIT,
    BrowserPolicy,
    PermissionMode,
    _matches_any_pattern,
    is_sidepanel_source,
    normalize_host_port,
    policy_source_key,
    sidepanel_chat_source_key,
)
from hub.protocol import (
    ApprovalDecisionMsg,
    ChatSendMsg,
    PolicyUpdateMsg,
    ToolInvokeResult,
)
from hub.recorder import SessionRecorder
from hub.sanitizer import redact_event_payload, redact_secrets
from hub.security import ChallengeStore, ControlKeyAuthority, SlidingWindowRateLimiter
from hub.semantic_memory import SemanticMemoryEngine
from hub.storage import advisory_file_lock, quarantine_corrupt_file
from hub.telemetry import SessionTelemetryLogger
from hub.tool_dispatcher import (
    PendingApproval,
    capture_annotated_action_frame,
    fetch_live_tab,
    fetch_live_tab_url,
    invoke_browser_tool,
    request_user_approval,
    resolve_tab_url,
)
from hub.tool_registry import clamp_tool_args, is_strict_int
from hub.tool_sanitizer import is_denied_tab_url, sanitize_tool_output
from hub.voice import LocalVoiceTranscriber
from hub.ws_handler import handle_extension_websocket, safe_send_chat

# Backwards-compatible aliases
_is_strict_int = is_strict_int
_clamp_tool_args = clamp_tool_args
_safe_send_chat = safe_send_chat
_is_healthy_hub_running = is_healthy_hub_running


class HubState:
    """Central runtime state coordinating extension connections, approvals, and audit log."""

    def __init__(self, config: HubConfig) -> None:
        self.config = config
        self.token = config.load_token()
        self.challenges = ChallengeStore(ttl_seconds=15.0)
        self.rate_limiter = SlidingWindowRateLimiter(
            max_events=config.max_actions_per_minute, window_seconds=60.0
        )
        self.global_rate_limiter = SlidingWindowRateLimiter(
            max_events=max(config.max_actions_per_minute * 4, 240), window_seconds=60.0
        )
        self.ws_auth_limiter = SlidingWindowRateLimiter(
            max_events=30, window_seconds=60.0
        )
        self.ws_global_connect_limiter = SlidingWindowRateLimiter(
            max_events=120, window_seconds=60.0
        )
        self.policy = BrowserPolicy(
            mode=PermissionMode.STRICT,
            blocked_loopback_ports=(config.port,),
            local_network_allowlist=list(config.local_network_allowlist),
            protected_upload_dirs=(str(config.config_dir), str(config.runtime_dir)),
        )
        _initial_local = list(self.policy.local_network_allowlist)
        self._default_local_network_allowlist = self.policy.set_local_network_allowlist(_initial_local)
        self.policy.local_network_allowlist = _initial_local
        # Per-Hub secret handed to the side-panel agy process (AGY_CHROME_CLIENT_SESSION) so its
        # MCP calls land in the "sidepanel" policy scope instead of a per-client MCP scope.
        self.sidepanel_client_session = f"sidepanel-{secrets.token_urlsafe(24)}"
        self._load_persisted_policy()

        self.extension_ws: WebSocket | None = None
        self.extension_id: str | None = None
        self.session_id: str | None = None
        self.sidepanel_clients: set[WebSocket] = set()
        # Control key held in memory only; approvals, mode changes and resume must be signed with it
        self.control_keys = ControlKeyAuthority()
        # Emergency-stop latch: every new tool call is refused until the user resumes from the side panel
        self.stopped_by_user: bool = False
        # Whether a side panel page is open, as the key-verified extension last reported it
        # (sidepanel_presence); None until it reports. Used to tell the truth in approval timeouts.
        self.sidepanel_open: bool | None = None

        self._pending_tools: dict[str, asyncio.Future[ToolInvokeResult]] = {}
        self._pending_tool_sources: dict[str, str] = {}
        self._pending_approvals: dict[str, PendingApproval] = {}
        self._approval_payloads: dict[str, dict[str, Any]] = {}
        self.tab_router = SessionTabRouter()
        self._last_turn_context: dict[str, dict[str, str]] = {}
        self._audit_ring: list[dict[str, Any]] = []
        self._audit_executor: ThreadPoolExecutor | None = ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="agy-audit"
        )
        self._zoom_crops: dict[str, dict[str, Any]] = {}
        self._models: list[dict[str, str]] = list(DEFAULT_MODELS)
        self._unix_server: asyncio.AbstractServer | None = None
        self._lock_fd: int | None = None
        self._bound_socket_path: Path | None = None
        self._socket_symlink_path: Path | None = None
        self._refreshing_models: bool = False
        self._chat_admission_lock = asyncio.Lock()
        self._extension_ws_lock = asyncio.Lock()
        self._recording_export_lock = asyncio.Lock()
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self._active_ipc_tasks: set[asyncio.Task[Any]] = set()
        self._ipc_writers: set[asyncio.StreamWriter] = set()
        self._ipc_client_tasks: set[asyncio.Task[Any]] = set()
        self.recorder = SessionRecorder(recordings_dir=config.runtime_dir / "recordings")
        self.chat_store = ChatStore(
            runtime_dir=config.runtime_dir,
            brain_dir=config.agy_data_dir / "brain",
            auto_import_brain=(config.runtime_dir.resolve() == DEFAULT_RUNTIME_DIR.resolve()),
        )
        # Attach DB BEFORE SessionTelemetryLogger._hydrate_from_disk() runs in __init__.
        self.telemetry = SessionTelemetryLogger(logs_dir=config.logs_dir, db=self.chat_store.db)
        self.semantic_memory = SemanticMemoryEngine(self.chat_store.db)
        self.voice = LocalVoiceTranscriber(runtime_dir=config.runtime_dir)
        self.plans_by_chat: dict[str, list[dict[str, str]]] = {}
        self._default_plan: list[dict[str, str]] = []
        self._agent_runner_override: Any = None
        # Shared Wave 2 contract: ACP daemon (managed lazily by acp_runner) and in-process HTTP /mcp auth.
        self.acp_daemon: Any = None
        self.terminal_mcp_token: str = load_or_create_mcp_http_token(config.runtime_dir)
        self._mcp_bearer_scopes: dict[str, str] = {}
        self._mcp_http_runtime: Any = None
        self._mcp_http_server: Any = None
        self.runner_pool = AgyRunnerPool(
            config=config,
            on_event=self._on_agent_event,
            allow_workspace_tools=False,
            deny_search_web_fn=lambda: bool(self.policy.allowed_domains),
            primary_session_token=self.sidepanel_client_session,
        )
        self.runners = RunnerManager(self)

    @property
    def _tab_urls(self) -> dict[int, str]:
        return self.tab_router.tab_urls

    @_tab_urls.setter
    def _tab_urls(self, value: dict[int, str]) -> None:
        self.tab_router.tab_urls = value

    @property
    def _tab_owners(self) -> dict[int, str]:
        return self.tab_router.tab_owners

    @_tab_owners.setter
    def _tab_owners(self, value: dict[int, str]) -> None:
        self.tab_router.tab_owners = value

    @property
    def _active_tab_id(self) -> int | None:
        return self.tab_router.active_tab_id

    @_active_tab_id.setter
    def _active_tab_id(self, value: int | None) -> None:
        self.tab_router.active_tab_id = value

    @property
    def _chat_tab_ids(self) -> dict[str, int]:
        return self.tab_router.chat_tab_ids

    @_chat_tab_ids.setter
    def _chat_tab_ids(self, value: dict[str, int]) -> None:
        self.tab_router.chat_tab_ids = value

    @property
    def _session_active_tab_ids(self) -> dict[str, int]:
        return self.tab_router.session_active_tab_ids

    @_session_active_tab_ids.setter
    def _session_active_tab_ids(self, value: dict[str, int]) -> None:
        self.tab_router.session_active_tab_ids = value

    @property
    def _tab_viewport_state(self) -> dict[int, dict[str, Any]]:
        return self.tab_router.tab_viewport_state

    @_tab_viewport_state.setter
    def _tab_viewport_state(self, value: dict[int, dict[str, Any]]) -> None:
        self.tab_router.tab_viewport_state = value

    @property
    def _tab_layout_dirty_ts(self) -> dict[int, float]:
        return self.tab_router.tab_layout_dirty_ts

    @_tab_layout_dirty_ts.setter
    def _tab_layout_dirty_ts(self, value: dict[int, float]) -> None:
        self.tab_router.tab_layout_dirty_ts = value

    @property
    def agent_runner(self) -> Any:
        if self._agent_runner_override is not None:
            return self._agent_runner_override
        return self.runner_pool.primary_runner

    @agent_runner.setter
    def agent_runner(self, value: Any) -> None:
        self._agent_runner_override = value

    @property
    def current_plan(self) -> list[dict[str, str]]:
        cid = self.chat_store.active_chat_id
        if cid:
            return self.plans_by_chat.setdefault(cid, [])
        return self._default_plan

    @current_plan.setter
    def current_plan(self, value: list[dict[str, str]]) -> None:
        steps = list(value) if value is not None else []
        cid = self.chat_store.active_chat_id
        if cid:
            self.plans_by_chat[cid] = steps
        else:
            self._default_plan = steps

    @property
    def mcp_http_url(self) -> str:
        """Loopback Streamable HTTP `/mcp` endpoint URL for this Hub."""
        host = f"[{self.config.host}]" if ":" in self.config.host else self.config.host
        return f"http://{host}:{self.config.port}/mcp"

    @staticmethod
    def _strip_bearer_prefix(token: str | None) -> str:
        if not isinstance(token, str):
            return ""
        raw = token.strip()
        if not raw:
            return ""
        parts = raw.split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            return parts[1].strip()
        if len(parts) > 1:
            return ""
        return raw

    def mint_mcp_bearer(self, source_key: str) -> str:
        """Mint a per-session bearer token bound to a policy `source_key`."""
        cleaned = str(source_key or "").strip()
        if not cleaned:
            raise ValueError("source_key must be non-empty")
        token = f"sp-{secrets.token_urlsafe(24)}"
        self._mcp_bearer_scopes[token] = cleaned
        return token

    def revoke_mcp_bearer(self, token: str | None) -> None:
        """Revoke a previously minted per-session MCP HTTP bearer token."""
        raw = self._strip_bearer_prefix(token)
        if not raw:
            return
        self._mcp_bearer_scopes.pop(raw, None)

    def resolve_mcp_bearer(self, token: str | None) -> str | None:
        """Constant-time lookup of an MCP HTTP bearer token -> policy `source_key`."""
        raw = self._strip_bearer_prefix(token)
        if not raw:
            return None
        matched: str | None = None
        for candidate, scope in list(self._mcp_bearer_scopes.items()):
            if isinstance(candidate, str) and candidate and secrets.compare_digest(raw, candidate):
                matched = scope
        term_tok = getattr(self, "terminal_mcp_token", "")
        if isinstance(term_tok, str) and term_tok and secrets.compare_digest(raw, term_tok):
            if matched is None:
                matched = "mcp:http-terminal"
        return matched

    @property
    def sidepanel_sessions(self) -> dict[str, str]:
        """Map every active pooled worker's secret token -> its scoped policy source key."""
        sessions = dict(self.runner_pool.session_to_source_key)
        sessions.setdefault(self.sidepanel_client_session, SIDEPANEL_SOURCE_KEY)
        return sessions

    def resolve_policy_source_key(self, source: str, client_session: str | None) -> str:
        """Resolve a caller's policy scope key across HTTP MCP bearers and pooled Side Panel workers."""
        bearer_scope = self.resolve_mcp_bearer(client_session)
        if bearer_scope is not None:
            return bearer_scope
        return policy_source_key(
            source,
            client_session,
            sidepanel_session=self.sidepanel_client_session,
            sidepanel_sessions=self.sidepanel_sessions,
        )

    def running_turns(self) -> list[dict[str, Any]]:
        """Return active running turn records across override runner, runner pool, and ACP daemon."""
        return self.runners.running_turns()

    async def shutdown(self) -> None:
        """Gracefully shut down background tasks, pooled workers, IPC, and flush state."""
        for t in list(self._bg_tasks):
            if not t.done():
                t.cancel()
        for t in list(self._active_ipc_tasks):
            if not t.done():
                t.cancel()
        if self._bg_tasks:
            await asyncio.gather(*list(self._bg_tasks), return_exceptions=True)
        await self.voice.aclose()
        self.recorder.cancel_export()
        await self.recorder.aclose()
        try:
            await self.runners.shutdown()
        finally:
            await self.stop_unix_ipc()
            executor = self._audit_executor
            self._audit_executor = None
            if executor is not None:
                await asyncio.to_thread(executor.shutdown, wait=True)
            await self.chat_store.aflush()
            try:
                self.telemetry.close()
            finally:
                self.chat_store.close()

    # Loop-detector history now lives in the per-source policy scopes; these views keep the old
    # attribute names working for callers that do not pass a source (the default scope).
    @property
    def _recent_actions(self) -> deque[Any]:
        return self.policy.source_state(DEFAULT_SOURCE_KEY).recent_actions

    @property
    def _scroll_streak(self) -> deque[tuple[str, int, int]]:
        return self.policy.source_state(DEFAULT_SOURCE_KEY).scroll_streak

    def _spawn_bg(self, coro: Any) -> asyncio.Task[Any]:
        """Track background tasks with strong references and automatic cleanup."""
        task = asyncio.create_task(coro)
        self._bg_tasks.add(task)

        def _done(t: asyncio.Task[Any]) -> None:
            self._bg_tasks.discard(t)
            if not t.cancelled():
                exc = t.exception()
                if exc is not None:
                    try:
                        sys.stderr.write(f"[antigravity-chrome] background task error: {exc!r}\n")
                    except Exception:
                        pass

        task.add_done_callback(_done)
        return task

    async def _on_agent_event(self, payload: dict[str, Any]) -> None:
        """Record agent event into structured telemetry and durable chat store, then forward to UI."""
        if payload.get("rejected_busy"):
            await self.broadcast_to_ui(redact_event_payload(payload))
            return
        ev_type = payload.get("type")
        raw_cid = payload.get("chat_id")
        ev_chat_id = raw_cid if isinstance(raw_cid, str) and raw_cid else None
        raw_tid = payload.get("turn_id")
        ev_turn_id = raw_tid if isinstance(raw_tid, str) and raw_tid else None
        raw_csid = payload.get("client_send_id")
        has_client_send_id = isinstance(raw_csid, str) and bool(raw_csid)

        # Defense-in-depth (F-1 / HUB-P1-2): an id-less terminal cancel/error carrying neither
        # chat_id nor turn_id must NEVER mutate a sibling streaming chat's telemetry, transcript,
        # or turn context.
        if ev_type in ("chat_canceled", "chat_error") and ev_chat_id is None and ev_turn_id is None:
            await self.broadcast_to_ui(redact_event_payload(payload))
            return

        self.telemetry.record_agent_event(payload)
        history_changed = False
        memories_payload: dict[str, Any] | None = None
        # Only fall back to Hub-global active/latest chat when a legacy single-chat event
        # omits both chat_id and client_send_id AND at most one chat is streaming.
        allow_fallback = (
            ev_chat_id is None
            and not has_client_send_id
            and self.chat_store.streaming_chat_count() <= 1
        )
        ctx_chat_id = ev_chat_id or (self.chat_store.active_chat_id if allow_fallback else None)
        if ev_type == "chat_init":
            if not payload.get("prewarm") and (ev_chat_id is not None or allow_fallback):
                self.chat_store.bind_conversation_id(payload.get("conversation_id"), chat_id=ev_chat_id)
        elif ev_type == "chat_tool":
            if ev_chat_id is not None or allow_fallback:
                self.chat_store.record_tool_step(payload, chat_id=ev_chat_id)
        elif ev_type == "chat_delta":
            if ev_chat_id is not None or allow_fallback:
                self.chat_store.record_delta(str(payload.get("delta") or ""), chat_id=ev_chat_id)
        elif ev_type == "chat_result":
            if ev_chat_id is not None or allow_fallback:
                history_changed = self.chat_store.record_assistant_result(
                    str(payload.get("response") or ""),
                    conversation_id=payload.get("conversation_id"),
                    chat_id=ev_chat_id,
                )
            turn_ctx = self._last_turn_context.pop(ctx_chat_id, None) if ctx_chat_id else None
            if ev_chat_id:
                ensure_tab_router(self).clear_chat_tab(ev_chat_id)
            if turn_ctx and self.semantic_memory.enabled:
                try:
                    raw_host = str(turn_ctx.get("host") or "").strip()
                    raw_url = str(turn_ctx.get("url") or "").strip()
                    added = self.semantic_memory.extract_from_turn(
                        prompt=str(turn_ctx.get("prompt") or ""),
                        response=str(payload.get("response") or ""),
                        host=raw_host or None,
                        url=raw_url or None,
                        chat_id=ctx_chat_id,
                        denied_domains=self.policy.denied_domains,
                        sensitive_domains=self.policy.sensitive_domains,
                    )
                    if added:
                        memories_payload = {
                            "type": "memories_updated",
                            "enabled": self.semantic_memory.enabled,
                            "memories": self.semantic_memory.list_memories(limit=60),
                        }
                except Exception as exc:
                    try:
                        sys.stderr.write(f"[antigravity-chrome] semantic memory extract error: {exc!r}\n")
                    except Exception:
                        pass
        elif ev_type == "chat_canceled":
            if ev_chat_id is not None or allow_fallback:
                history_changed = self.chat_store.record_canceled_partial(
                    chat_id=ev_chat_id, allow_fallback=allow_fallback
                )
            if ctx_chat_id:
                self._last_turn_context.pop(ctx_chat_id, None)
            if ev_chat_id:
                ensure_tab_router(self).clear_chat_tab(ev_chat_id)
        elif ev_type == "chat_error":
            if ev_chat_id is not None or allow_fallback:
                self.chat_store.clear_in_flight(chat_id=ev_chat_id, allow_fallback=allow_fallback)
            if ctx_chat_id:
                self._last_turn_context.pop(ctx_chat_id, None)
            if ev_chat_id:
                ensure_tab_router(self).clear_chat_tab(ev_chat_id)
        # Push each chat whose stored content changed so the extension cache mirrors chats.json (C7)
        for changed in self.chat_store.pop_changed_records():
            await self.broadcast_to_ui({"type": "chat_record", "chat": changed})
        await self.broadcast_to_ui(redact_event_payload(payload))
        if history_changed:
            await self.broadcast_to_ui(
                {
                    "type": "history_updated",
                    "history": self.chat_store.list_summaries(),
                    "activeChatId": self.chat_store.active_chat_id,
                }
            )
        if memories_payload is not None:
            await self.broadcast_to_ui(memories_payload)

    def _append_audit_entry(self, entry: dict[str, Any]) -> None:
        try:
            audit_path = self.config.audit_log_path
            if audit_path.exists() and audit_path.stat().st_size > 5 * 1024 * 1024:
                audit_path.replace(audit_path.with_suffix(".jsonl.1"))
            fd = os.open(str(audit_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, (json.dumps(entry) + "\n").encode("utf-8"))
            finally:
                os.close(fd)
            os.chmod(audit_path, 0o600)
        except OSError:
            pass

    def record_audit(
        self,
        *,
        source: str,
        tool: str,
        origin: str,
        decision: str,
        ok: bool,
        duration_ms: int = 0,
        detail: str = "",
    ) -> None:
        entry = {
            "ts": int(time.time() * 1000),
            "source": source,
            "tool": tool,
            "origin": redact_secrets(origin)[:160],
            "decision": decision,
            "ok": ok,
            "duration_ms": duration_ms,
            "detail": redact_secrets(detail)[:240],
        }
        self._audit_ring.append(entry)
        if len(self._audit_ring) > 500:
            self._audit_ring = self._audit_ring[-500:]
        executor = self._audit_executor
        if executor is not None:
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                self._append_audit_entry(entry)
            else:
                try:
                    executor.submit(self._append_audit_entry, entry)
                    return
                except RuntimeError:
                    pass
        self._append_audit_entry(entry)

    async def broadcast_to_ui(self, payload: dict[str, Any]) -> None:
        """Broadcast an event concurrently to connected Side Panel / Extension UI sockets."""
        self._track_approval_payload(payload)
        targets: list[WebSocket] = []
        if self.extension_ws is not None:
            targets.append(self.extension_ws)
        for ws in list(self.sidepanel_clients):
            if ws is not self.extension_ws:
                targets.append(ws)
        if not targets:
            return

        async def _send_one(ws: WebSocket) -> None:
            try:
                await asyncio.wait_for(ws.send_json(payload), timeout=3.0)
            except Exception:
                self.sidepanel_clients.discard(ws)

        await asyncio.gather(*(_send_one(ws) for ws in targets), return_exceptions=True)

    async def broadcast_recording_state(
        self,
        *,
        last_export: dict[str, Any] | None = None,
        include_recordings: bool = False,
    ) -> dict[str, Any]:
        """Broadcast current SessionRecorder state (and optional export/file list) to all UI sockets."""
        st = self.recorder.status()
        payload: dict[str, Any] = {
            "type": "recording_state",
            "recording": st["recording"],
            "active": st["active"],
            "frames": st["frames"],
            "ffmpeg_available": st["ffmpeg_available"],
            "last_export": last_export if last_export is not None else st["last_export"],
        }
        if include_recordings:
            payload["recordings"] = self.recorder.list_recordings()
        await self.broadcast_to_ui(payload)
        return payload

    def _track_approval_payload(self, payload: dict[str, Any]) -> None:
        """Remember open approval_request payloads so (re)connecting clients can re-sync them."""
        ptype = payload.get("type")
        if ptype == "approval_request" and payload.get("approval_id"):
            self._approval_payloads[str(payload["approval_id"])] = payload
        elif ptype == "approval_resolved":
            self._approval_payloads.pop(str(payload.get("approval_id") or ""), None)
        elif ptype == "approvals_cleared":
            for aid in payload.get("approval_ids") or []:
                self._approval_payloads.pop(str(aid), None)

    def pending_approval_payloads(self) -> list[dict[str, Any]]:
        """Approval requests the Hub is still waiting on (the source of truth for every UI)."""
        live: list[dict[str, Any]] = []
        for aid in list(self._approval_payloads):
            pending = self._pending_approvals.get(aid)
            if pending is None or pending.future.done():
                self._approval_payloads.pop(aid, None)
                continue
            live.append(self._approval_payloads[aid])
        return live

    # --- Delegated sanitization & tool dispatch ---

    def _is_denied_tab_url(self, url: str) -> bool:
        return is_denied_tab_url(self.policy, url)

    def sanitize_tool_output(
        self,
        tool: str,
        result: Any,
        current_url: str | None,
        *,
        tool_args: dict[str, Any] | None = None,
    ) -> Any:
        return sanitize_tool_output(self.policy, tool, result, current_url, tool_args=tool_args)

    async def _fetch_live_tab_url(
        self,
        tab_id: int | None,
        *,
        source_key: str | None = None,
        source: str | None = None,
    ) -> str | None:
        return await fetch_live_tab_url(self, tab_id, source_key=source_key, source=source)

    async def _fetch_live_tab(
        self,
        tab_id: int | None,
        *,
        source_key: str | None = None,
        source: str | None = None,
    ) -> tuple[int | None, str | None]:
        return await fetch_live_tab(self, tab_id, source_key=source_key, source=source)

    async def _resolve_tab_url(
        self, tab_id: int | None, *, force_live: bool = False, source_key: str | None = None
    ) -> tuple[str | None, bool | None]:
        return await resolve_tab_url(self, tab_id, force_live=force_live, source_key=source_key)

    async def invoke_browser_tool(
        self,
        tool: str,
        args: dict[str, Any],
        source: str = "mcp",
        current_url: str | None = None,
        *,
        client_session: str | None = None,
        _skip_auto_record: bool = False,
        _force_live_url: bool = False,
        _in_batch: bool = False,
    ) -> dict[str, Any]:
        if self.stopped_by_user:
            return self._refuse_tool_while_stopped(tool, args, source=source, current_url=current_url)
        return await invoke_browser_tool(
            self,
            tool,
            args,
            source=source,
            current_url=current_url,
            client_session=client_session,
            _skip_auto_record=_skip_auto_record,
            _force_live_url=_force_live_url,
            _in_batch=_in_batch,
        )

    async def _capture_annotated_action_frame(
        self,
        *,
        tab_id: int | None,
        tool: str,
        args: dict[str, Any],
        result: dict[str, Any],
        url: str,
        label: str | None = None,
        source: str | None = None,
        source_key: str | None = None,
    ) -> None:
        await capture_annotated_action_frame(
            self,
            tab_id=tab_id,
            tool=tool,
            args=args,
            result=result,
            url=url,
            label=label,
            source=source,
            source_key=source_key,
        )

    async def _request_user_approval(
        self,
        *,
        tool: str,
        args: dict[str, Any],
        host: str,
        reason: str,
        risk_level: str,
        targets: list[dict[str, Any]] | None = None,
        agent_summary: str = "",
        source_key: str = DEFAULT_SOURCE_KEY,
        allow_session_grant: bool = True,
        tab_id: int | None = None,
    ) -> tuple[bool, str]:
        return await request_user_approval(
            self,
            tool=tool,
            args=args,
            host=host,
            reason=reason,
            risk_level=risk_level,
            targets=targets,
            agent_summary=agent_summary,
            source_key=source_key,
            allow_session_grant=allow_session_grant,
            tab_id=tab_id,
        )

    def resolve_approval(self, msg: ApprovalDecisionMsg) -> bool:
        pending = self._pending_approvals.get(msg.approval_id)
        if not pending or pending.future.done():
            return False
        if msg.decision == "approve_once":
            pending.future.set_result((True, "approved_once"))
        elif msg.decision == "approve_tool_host_session":
            target_host = (pending.host or "").lower().strip().rstrip(".")
            granted = False
            if target_host and pending.session_grant_eligible:
                granted = self.policy.grant_tool_host_for_session(
                    pending.tool, target_host, source_key=pending.source_key
                )
            pending.future.set_result(
                (True, "approved_tool_host_session" if granted else "approved_once")
            )
        elif msg.decision == "allow_domain_session":
            target_host = (pending.host or "").lower().strip().rstrip(".")
            granted = False
            if (
                target_host
                and pending.session_grant_eligible
                and pending.tool not in ("browser_evaluate_js", "browser_upload_file", "browser_upload_image")
            ):
                # The grant belongs to the source that asked (side panel or one MCP/IPC session)
                granted = bool(
                    self.policy.grant_host_for_session(target_host, source_key=pending.source_key)
                )
            pending.future.set_result(
                (True, "approved_domain_session" if granted else "approved_once")
            )
        else:
            pending.future.set_result((False, "denied_by_user"))
        return True

    def resolve_tool_result(self, res: ToolInvokeResult) -> None:
        self._pending_tool_sources.pop(res.request_id, None)
        fut = self._pending_tools.pop(res.request_id, None)
        if fut and not fut.done():
            fut.set_result(res)

    async def _fail_connection_inflight(
        self, reason: str, *, error_msg: str, source_key: str | None = None
    ) -> None:
        """Fail in-flight tool futures and pending approvals (all, or scoped to `source_key`)."""
        approval_ids: list[str] = []
        for aid, pending in list(self._pending_approvals.items()):
            if source_key is not None and pending.source_key != source_key:
                continue
            approval_ids.append(aid)
            if not pending.future.done():
                pending.future.set_result((False, reason))
            self._pending_approvals.pop(aid, None)

        for req_id, fut in list(self._pending_tools.items()):
            if source_key is not None and self._pending_tool_sources.get(req_id) != source_key:
                continue
            self._pending_tools.pop(req_id, None)
            self._pending_tool_sources.pop(req_id, None)
            if not fut.done():
                fut.set_result(
                    ToolInvokeResult(
                        request_id=req_id,
                        ok=False,
                        error=error_msg,
                        denied_by_user=(reason in ("emergency_stop", "chat_canceled")),
                    )
                )
        if approval_ids:
            await self.broadcast_to_ui(
                {"type": "approvals_cleared", "approval_ids": approval_ids, "reason": reason}
            )

    async def cancel_active_turn(
        self,
        *,
        turn_id: str | None = None,
        chat_id: str | None = None,
        client_send_id: str | None = None,
        reason: str = "Aborted because chat turn was stopped",
    ) -> bool:
        """End-to-end turn cancel: reject that worker's approvals, cancel its IPC tasks, and stop its agy.

        Only the running/reserved turn matching `(turn_id, client_send_id, chat_id)` (or the globally
        sole running turn if none is specified) is cancelled, and only IPC calls / approvals belonging
        to that worker's secret session are aborted — other concurrently running chats and external
        terminal CLI clients stay untouched. A duplicate or late cancel changes nothing (C6).
        """
        return await self.runners.cancel_turn(
            turn_id=turn_id,
            chat_id=chat_id,
            client_send_id=client_send_id,
            reason=reason,
        )

    def engage_stop_latch(self) -> bool:
        """Set the emergency-stop latch synchronously. Returns True if it was not set before."""
        newly = not self.stopped_by_user
        self.stopped_by_user = True
        return newly

    def _refuse_tool_while_stopped(
        self, tool: str, args: dict[str, Any], *, source: str, current_url: str | None
    ) -> dict[str, Any]:
        error = (
            "Stopped by user: browser tools are paused until the user resumes from the "
            "Antigravity side panel (send a new prompt or click Resume)."
        )
        safe_source = source if source in ("mcp", "sidepanel", "sdk") else "mcp"
        self.record_audit(
            source=safe_source,
            tool=tool,
            origin=current_url or "",
            decision="stopped_by_user",
            ok=False,
            detail="Refused: emergency stop is active",
        )
        self.telemetry.record_hub_tool(
            source=safe_source,
            tool=tool,
            origin=current_url or "",
            decision="stopped_by_user",
            ok=False,
            duration_ms=0,
            error=error,
            args=args if isinstance(args, dict) else {},
        )
        return {"ok": False, "stopped_by_user": True, "error": error}

    async def resume_after_stop(self, *, reason: str = "") -> bool:
        """Clear the emergency-stop latch (only reachable through a signed side panel message)."""
        if not self.stopped_by_user:
            return False
        self.stopped_by_user = False
        self.record_audit(
            source="user",
            tool="resume",
            origin="",
            decision="resumed",
            ok=True,
            detail=f"User resumed after emergency stop ({reason or 'side panel'})",
        )
        await self.broadcast_to_ui({"type": "stop_state", "stopped": False, "reason": reason or "resume"})
        return True

    def reset_policy_for_new_control_key(self) -> dict[str, Any] | None:
        """A new browser session claimed a new control key: drop relaxed modes, JS eval, session grants,
        and any modified local_network_allowlist entries.

        Whoever held the previous key (an earlier browser session, or a local process that raced
        for the slot) may have relaxed the side-panel mode or the terminal sessions mode, enabled
        browser_evaluate_js, weakened sensitive_domains, modified local_network_allowlist, or added
        session site grants in any source. Returns the new snapshot if anything changed. The real
        extension then restores the user's own saved choice (extension/lib/mode_memory.js).
        """
        current_sens_low = {d.lower() for d in self.policy.sensitive_domains}
        missing_default_sens = any(d.lower() not in current_sens_low for d in DEFAULT_SENSITIVE_DOMAINS)
        default_local = getattr(self, "_default_local_network_allowlist", None)
        if default_local is None:
            default_local = sorted(
                {n for n in (normalize_host_port(e) for e in self.config.local_network_allowlist) if n}
            )
        current_local = sorted(
            {n for n in (normalize_host_port(e) for e in self.policy.local_network_allowlist) if n}
        )
        local_allowlist_modified = current_local != list(default_local)
        quarantine_fn = getattr(self.chat_store, "quarantine_site_instructions", None)
        quarantined_rules = int(quarantine_fn()) if callable(quarantine_fn) else 0
        if (
            self.policy.mode == PermissionMode.STRICT
            and self.policy.terminal_mode is None
            and not self.policy.allow_evaluate_js
            and not self.policy.all_session_allowed_hosts()
            and not self.policy.all_session_allowed_tool_hosts()
            and not missing_default_sens
            and not local_allowlist_modified
            and quarantined_rules == 0
        ):
            return None
        if (
            self.policy.mode == PermissionMode.STRICT
            and self.policy.terminal_mode is None
            and not self.policy.allow_evaluate_js
            and not self.policy.all_session_allowed_hosts()
            and not self.policy.all_session_allowed_tool_hosts()
            and not missing_default_sens
            and not local_allowlist_modified
        ):
            return self.policy_snapshot()
        return self.apply_policy_update(
            PolicyUpdateMsg(
                mode="strict",
                terminal_mode=TERMINAL_MODE_INHERIT,
                allow_evaluate_js=False,
                sensitive_domains=list(self.policy.sensitive_domains),
                clear_session_grants=True,
                local_network_allowlist=list(default_local),
            )
        )

    async def emergency_stop(self, *, latch: bool = True) -> None:
        """Kill switch: cancel active agent turn, stop recorder, reject pending approvals, detach debugger.

        latch=False means the caller already set the stop latch synchronously (the WebSocket handler),
        so a Resume that lands while this cleanup runs is not undone when it finishes.
        """
        if latch:
            self.engage_stop_latch()
        # Cancel IPC calls before failing the futures they wait on, so every call in flight gets the
        # same single "Aborted by emergency stop" reply, whatever it was waiting for (N3)
        abort_ipc_requests(
            self,
            "Aborted by emergency stop. Browser tools stay paused until the user resumes from the "
            "Antigravity side panel.",
            stopped_by_user=True,
        )
        await self._fail_connection_inflight("emergency_stop", error_msg="Aborted by emergency stop")

        self.recorder.cancel_export()
        if self.recorder.active:
            self.recorder.stop()
            await self.broadcast_recording_state()

        # Only running turns are stopped and reported (A8): a STOP while all chats are idle (e.g.
        # the in-page HUD Stop during an MCP call) must not post "Turn stopped..." into any chat,
        # and keeps warm idle agy processes, as an idle chat_cancel does (C6)
        await self.runners.cancel_all(reason="Aborted by emergency stop")
        if self.extension_ws is not None:
            try:
                await self.extension_ws.send_json({"type": "emergency_stop"})
            except Exception:
                pass
        self.record_audit(
            source="user",
            tool="emergency_stop",
            origin="",
            decision="stopped",
            ok=True,
            detail="User triggered kill switch",
        )
        await self.broadcast_to_ui({"type": "stop_state", "stopped": self.stopped_by_user})

    # --- Policy persistence ---

    def _load_persisted_policy(self) -> None:
        """Restore saved permission mode and domain rules from 0600 hub_config.json."""
        cfg_file = self.config.hub_config_path
        if not cfg_file.exists():
            return
        try:
            data = json.loads(cfg_file.read_text(encoding="utf-8"))
        except Exception:
            return
        pol = data.get("policy")
        if not isinstance(pol, dict):
            return
        mode_str = pol.get("mode")
        if mode_str in ("strict", "balanced", "autonomous", "unattended"):
            self.policy.mode = PermissionMode(mode_str)
        # Terminal sessions mode: anything but one of the four modes means "same as the side panel"
        terminal_str = pol.get("terminal_mode")
        if terminal_str in ("strict", "balanced", "autonomous", "unattended"):
            self.policy.terminal_mode = PermissionMode(terminal_str)
        else:
            self.policy.terminal_mode = None
        if isinstance(pol.get("allow_evaluate_js"), bool):
            self.policy.allow_evaluate_js = pol["allow_evaluate_js"]
        if isinstance(pol.get("denied_domains"), list):
            merged = list(DEFAULT_DENIED_DOMAINS)
            seen = {d.lower() for d in merged}
            for d in pol["denied_domains"]:
                cleaned = str(d).strip().rstrip(".")
                if cleaned and cleaned.lower() not in seen:
                    merged.append(cleaned)
                    seen.add(cleaned.lower())
            self.policy.denied_domains = merged
        if isinstance(pol.get("sensitive_domains"), list):
            merged_sens = list(DEFAULT_SENSITIVE_DOMAINS)
            seen_sens = {d.lower() for d in merged_sens}
            for d in pol["sensitive_domains"]:
                cleaned = str(d).strip().rstrip(".")
                if cleaned and cleaned.lower() not in seen_sens:
                    merged_sens.append(cleaned)
                    seen_sens.add(cleaned.lower())
            self.policy.sensitive_domains = merged_sens
        if isinstance(pol.get("allowed_domains"), list):
            self.policy.allowed_domains = [str(d).strip() for d in pol["allowed_domains"] if str(d).strip()]
        if not os.environ.get("AGY_CHROME_LOCAL_NETWORK_ALLOWLIST", "").strip():
            if isinstance(pol.get("local_network_allowlist"), list):
                self.policy.set_local_network_allowlist(pol["local_network_allowlist"])

    def _save_persisted_policy(self) -> None:
        """Persist policy settings into 0600 hub_config.json under flock without disturbing pinned IDs."""
        cfg_file = self.config.hub_config_path
        with advisory_file_lock(self.config.hub_config_lock_path):
            existing: dict[str, Any] = {}
            corrupt_on_disk = False
            if cfg_file.exists():
                try:
                    loaded = json.loads(cfg_file.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        existing = loaded
                    else:
                        corrupt_on_disk = True
                except Exception:
                    corrupt_on_disk = True
            if corrupt_on_disk or self.config.config_corrupt:
                if corrupt_on_disk and cfg_file.exists():
                    quarantine_corrupt_file(cfg_file)
                existing.setdefault("allow_unpacked_extension_origin", False)
            existing["policy"] = {
                "mode": self.policy.mode.value,
                "terminal_mode": self.policy.terminal_mode.value if self.policy.terminal_mode is not None else None,
                "allow_evaluate_js": self.policy.allow_evaluate_js,
                "denied_domains": list(self.policy.denied_domains),
                "sensitive_domains": list(self.policy.sensitive_domains),
                "allowed_domains": list(self.policy.allowed_domains),
                "local_network_allowlist": list(self.policy.local_network_allowlist),
            }
            try:
                write_private_text(cfg_file, json.dumps(existing, indent=2) + "\n")
            except OSError:
                pass

    def apply_policy_update(
        self, msg: PolicyUpdateMsg, *, persist: bool = True
    ) -> dict[str, Any]:
        if msg.mode is not None:
            self.policy.mode = PermissionMode(msg.mode)
        if msg.terminal_mode is not None:
            self.policy.terminal_mode = (
                None if msg.terminal_mode == TERMINAL_MODE_INHERIT else PermissionMode(msg.terminal_mode)
            )
        if msg.allow_evaluate_js is not None:
            if self.policy._managed_active and self.policy._managed_disable_evaluate_js:
                self.policy.allow_evaluate_js = False
            else:
                self.policy.allow_evaluate_js = msg.allow_evaluate_js
        if msg.denied_domains is not None:
            merged = list(DEFAULT_DENIED_DOMAINS)
            seen = {d.lower() for d in merged}
            for d in msg.denied_domains:
                cleaned = d.strip().rstrip(".")
                if cleaned and cleaned.lower() not in seen:
                    merged.append(cleaned)
                    seen.add(cleaned.lower())
            self.policy.denied_domains = merged
        if msg.sensitive_domains is not None:
            merged_sens = list(DEFAULT_SENSITIVE_DOMAINS)
            seen_sens = {d.lower() for d in merged_sens}
            for d in msg.sensitive_domains:
                cleaned = d.strip().rstrip(".")
                if cleaned and cleaned.lower() not in seen_sens:
                    merged_sens.append(cleaned)
                    seen_sens.add(cleaned.lower())
            self.policy.sensitive_domains = merged_sens
        if msg.allowed_domains is not None:
            self.policy.allowed_domains = [
                d.strip().rstrip(".") for d in msg.allowed_domains if d.strip()
            ]
        if msg.clear_session_grants:
            self.policy.clear_session_grants()
        if msg.revoke_session_host is not None:
            self.policy.revoke_session_host(msg.revoke_session_host)
        if isinstance(msg.revoke_session_tool_host, dict):
            r_tool = str(msg.revoke_session_tool_host.get("tool") or "").strip()
            r_host = str(msg.revoke_session_tool_host.get("host") or "").strip()
            if r_tool and r_host:
                self.policy.revoke_session_tool_host(r_tool, r_host)
        if msg.local_network_allowlist is not None:
            self.policy.set_local_network_allowlist(msg.local_network_allowlist)
        if persist:
            self._save_persisted_policy()
        return self.policy_snapshot()

    def policy_snapshot(self) -> dict[str, Any]:
        return self.policy.to_public_dict()

    async def agent_environment_status(self) -> dict[str, Any]:
        """Side-panel agent setup for the Hub status: browser tools (E1) and agy's sandbox (M14).

        Uses the result of the last agy start; checks now if agy has not started yet.
        """
        runner = (
            self._agent_runner_override
            if self._agent_runner_override is not None
            else self.runner_pool._peek_primary_runner()
        )
        status = self.runners.environment_snapshot() or {}
        if not status:
            try:
                status = await asyncio.to_thread(runner.environment_check)
            except Exception as exc:
                status = {"error": f"agent environment check failed: {exc!r}"}
        if not isinstance(status, dict):
            status = {}
        return {
            **status,
            "notices": agent_environment_notices(status, allow_workspace_tools=runner.allow_workspace_tools),
        }

    # --- Delegated Unix Domain Socket IPC ---

    async def start_unix_ipc(self) -> None:
        await start_unix_ipc(self)

    async def stop_unix_ipc(self) -> None:
        await stop_unix_ipc(self)

    async def _handle_unix_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        await handle_unix_client(self, reader, writer)


def create_app(config: HubConfig | None = None) -> tuple[FastAPI, HubState]:
    """Create the FastAPI application and bound HubState (test-friendly factory)."""
    cfg = config or HubConfig()
    state = HubState(cfg)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        await state.start_unix_ipc()

        async def _load_models_bg() -> None:
            models = await discover_agy_models(cfg.agy_binary, app_data_dir=cfg.agy_app_data_dir)
            state._models = models
            await state.broadcast_to_ui({"type": "models", "models": models})

        models_task = state._spawn_bg(_load_models_bg())

        async def _reap_idle_loop() -> None:
            while True:
                await asyncio.sleep(60.0)
                try:
                    await state.runners.reap_idle()
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    try:
                        sys.stderr.write(f"[antigravity-chrome] idle worker reaper error: {exc!r}\n")
                    except Exception:
                        pass

        reaper_task = state._spawn_bg(_reap_idle_loop())
        try:
            async with mcp_http_lifespan(state):
                yield
        finally:
            if not models_task.done():
                models_task.cancel()
            if not reaper_task.done():
                reaper_task.cancel()
            await state.shutdown()

    app = FastAPI(
        title="Antigravity in Chrome Local Hub",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.hub = state
    mount_mcp_http(app, state)

    @app.get("/health")
    async def health(request: Request) -> JSONResponse:
        # DNS-rebinding & cross-origin browser probe defense on /health
        if request.headers.get("origin"):
            return JSONResponse(
                {"error": "Browser Origin header is not permitted on /health"},
                status_code=403,
                headers={"Cache-Control": "no-store"},
            )
        host_header = request.headers.get("host", "")
        if not _is_allowed_loopback_host(host_header, cfg):
            return JSONResponse(
                {"error": "Non-loopback Host header rejected"},
                status_code=403,
                headers={"Cache-Control": "no-store"},
            )
        return JSONResponse(
            {
                "status": "ok",
                "version": __version__,
                "extension_connected": state.extension_ws is not None,
                "mcp_http": {
                    "enabled": True,
                    "url": state.mcp_http_url,
                },
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.websocket("/ws/extension")
    async def ws_extension(websocket: WebSocket) -> None:
        await handle_extension_websocket(state, websocket)

    return app, state


def main() -> None:
    parser = argparse.ArgumentParser(description="Antigravity in Chrome Local Hub")
    parser.add_argument(
        "--if-not-running",
        action="store_true",
        help="Exit 0 cleanly if another healthy Hub instance already owns hub.lock",
    )
    args = parser.parse_args()

    os.umask(0o077)
    cfg = HubConfig()
    if args.if_not_running and is_healthy_hub_running(cfg):
        print(f"Antigravity in Chrome Local Hub is already running on http://{cfg.host}:{cfg.port}.")
        sys.exit(0)
    token = cfg.load_token()
    print("Antigravity in Chrome Local Hub")
    print(f"  Listening on : http://{cfg.host}:{cfg.port} (loopback only)")
    print(f"  MCP HTTP     : http://{cfg.host}:{cfg.port}/mcp (Bearer auth)")
    print(f"  Unix IPC     : {cfg.socket_path} (mode 0600)")
    print(f"  Token file   : {cfg.token_path} (mode 0600)")
    print(f"  Session logs : {cfg.logs_dir} (mode 0700)")
    if cfg.allowed_extension_ids:
        print(f"  Pinned IDs   : {', '.join(cfg.allowed_extension_ids)}")
    if os.environ.get("AGY_CHROME_PRINT_TOKEN", "").strip() == "1":
        print(f"  Pairing token: {token}")
    else:
        print("  Pairing      : Click 'Native Auto-Pair' in Chrome Side Panel, or run:")
        print(f"                 cat {cfg.token_path}")
    # Side-panel agent setup (E1, M14): say so now if its browser tools or agy's sandbox are missing
    try:
        startup_notices = agent_environment_notices(
            check_agent_environment(
                pinned_tool_permission=cfg.agent_tool_permission,
                app_data_dir=cfg.agy_app_data_dir,
            )
        )
    except Exception as exc:  # the check must never stop the Hub from starting
        startup_notices = [{"message": f"could not check the side-panel agent setup: {exc!r}"}]
    for notice in startup_notices:
        print(f"  Warning      : {notice['message']}")
    app, _ = create_app(cfg)
    uvicorn.run(
        app,
        host=cfg.host,
        port=cfg.port,
        log_level="info",
        ws_max_size=cfg.max_frame_bytes,
    )


if __name__ == "__main__":
    main()
