"""In-process Streamable HTTP `/mcp` server mounted inside the FastAPI Hub.

Executes all 44 browser tools directly in Python memory against `HubState.invoke_browser_tool`
(zero AF_UNIX socket, zero subprocess, zero extra JSON serialization) while enforcing strict
loopback Host validation, browser Origin rejection, and per-session Bearer token isolation.
"""

from __future__ import annotations

import asyncio
import contextvars
import json
import os
import re
import secrets
import types as pytypes
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any

from fastapi import FastAPI
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.tools.base import Tool
from mcp.server.transport_security import TransportSecuritySettings
from starlette.routing import Route

import hub.mcp_server as mcp_server_mod
from hub.ipc_server import (
    IPC_ABORTED_BY_HUB,
    _ipc_abort_replies,
    _ipc_task_sessions,
    _ipc_task_source_keys,
)
from hub.mcp_compact import build_compact_mcp_server
from hub.mcp_server import compress_mcp_server_schemas
from hub.policy import is_sidepanel_source
from hub.storage import atomic_write_private_text, ensure_private_dir

if TYPE_CHECKING:
    from starlette.types import Receive, Scope, Send

    from hub.config import HubConfig
    from hub.server import HubState

MCP_HTTP_TOKEN_FILENAME = "mcp_http_token"
_MIN_TOKEN_LEN = 24
_MAX_MCP_REQUEST_BODY_BYTES = 4 * 1024 * 1024  # 4 MiB ceiling for JSON-RPC POST bodies
_CLIENT_ID_RE = re.compile(r"^[a-zA-Z0-9._-]{1,64}$")

# Per-request execution context populated by `McpHttpAuthMiddleware` before dispatching into MCP.
_current_mcp_source_key: contextvars.ContextVar[str] = contextvars.ContextVar(
    "_current_mcp_source_key", default="mcp:http-anonymous"
)
_current_mcp_session_token: contextvars.ContextVar[str] = contextvars.ContextVar(
    "_current_mcp_session_token", default=""
)


def mcp_http_token_path(runtime_dir: Path) -> Path:
    """Return the path to the persistent 0600 terminal HTTP MCP bearer token."""
    return runtime_dir / MCP_HTTP_TOKEN_FILENAME


def load_or_create_mcp_http_token(runtime_dir: Path) -> str:
    """Load or atomically create (O_EXCL, mode 0600) the persistent HTTP MCP bearer token."""
    ensure_private_dir(runtime_dir)
    token_path = mcp_http_token_path(runtime_dir)
    if token_path.exists():
        try:
            existing = token_path.read_text(encoding="utf-8").strip()
        except OSError:
            existing = ""
        if len(existing) >= _MIN_TOKEN_LEN:
            try:
                os.chmod(token_path, 0o600)
            except OSError:
                pass
            return existing

    token = f"mcp-{secrets.token_urlsafe(24)}"
    try:
        fd = os.open(str(token_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(token + "\n")
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass
        except BaseException:
            try:
                token_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        try:
            os.chmod(token_path, 0o600)
        except OSError:
            pass
        return token
    except FileExistsError:
        try:
            existing = token_path.read_text(encoding="utf-8").strip()
        except OSError:
            existing = ""
        if len(existing) >= _MIN_TOKEN_LEN:
            try:
                os.chmod(token_path, 0o600)
            except OSError:
                pass
            return existing
        atomic_write_private_text(token_path, token + "\n")
        return token


class InProcessHubDispatcher:
    """Zero-hop in-process dispatcher bound as `_ipc` for cloned `hub/mcp_server.py` tool functions."""

    def __init__(self, state: HubState) -> None:
        self.state = state

    async def call_tool(
        self,
        tool: str,
        args: dict[str, Any] | None = None,
        current_url: str | None = None,
    ) -> dict[str, Any]:
        del current_url  # Hub always resolves authoritative tab URLs server-side
        source_key = _current_mcp_source_key.get()
        session_token = _current_mcp_session_token.get()
        source = "sidepanel" if is_sidepanel_source(source_key) else "mcp"
        args_dict = dict(args) if isinstance(args, dict) else {}
        norm_sess = session_token.strip()[:128] if isinstance(session_token, str) and session_token.strip() else None

        task = asyncio.create_task(
            self.state.invoke_browser_tool(
                tool,
                args_dict,
                source=source,
                current_url=None,
                client_session=session_token or None,
            )
        )
        _ipc_task_sessions[task] = norm_sess
        _ipc_task_source_keys[task] = source_key
        self.state._active_ipc_tasks.add(task)
        try:
            return await task
        except asyncio.CancelledError:
            abort_info = _ipc_abort_replies.pop(task, None)
            if not task.done():
                task.cancel()
                try:
                    await task
                except BaseException:
                    pass
                raise
            if abort_info is not None or self.state.stopped_by_user:
                info = dict(abort_info) if isinstance(abort_info, dict) else {}
                err_msg = str(
                    info.pop("error", "")
                    or ("Aborted by emergency stop" if self.state.stopped_by_user else IPC_ABORTED_BY_HUB)
                )
                stopped = bool(info.pop("stopped_by_user", False) or self.state.stopped_by_user)
                return {
                    "ok": False,
                    "aborted": True,
                    **({"stopped_by_user": True} if stopped else {}),
                    "error": err_msg,
                    **info,
                }
            raise
        finally:
            self.state._active_ipc_tasks.discard(task)
            _ipc_abort_replies.pop(task, None)


def _bind_tool_function(fn: Callable[..., Any], custom_globals: dict[str, Any]) -> Callable[..., Any]:
    """Clone a module-level tool function with `_ipc` bound to an in-process dispatcher."""
    bound = pytypes.FunctionType(
        fn.__code__,
        custom_globals,
        name=fn.__name__,
        argdefs=fn.__defaults__,
        closure=fn.__closure__,
    )
    bound.__kwdefaults__ = getattr(fn, "__kwdefaults__", None)
    bound.__annotations__ = dict(getattr(fn, "__annotations__", {}))
    bound.__doc__ = fn.__doc__
    bound.__qualname__ = fn.__qualname__
    bound.__module__ = fn.__module__
    if getattr(fn, "__dict__", None):
        bound.__dict__.update(fn.__dict__)
    return bound


def build_inprocess_mcp_server(state: HubState) -> MCPServer:
    """Construct an MCPServer reusing all 44 tool schemas, annotations, meta, and formatters in-process."""
    dispatcher = InProcessHubDispatcher(state)
    # Shallow copy of hub.mcp_server's globals with `_ipc` swapped to our zero-hop dispatcher.
    # Leaves hub.mcp_server._ipc completely untouched for stdio fallback and unit tests.
    custom_globals = dict(mcp_server_mod.__dict__)
    custom_globals["_ipc"] = dispatcher

    cloned_tools: list[Tool] = []
    for orig_tool in mcp_server_mod.mcp._tool_manager._tools.values():
        bound_fn = _bind_tool_function(orig_tool.fn, custom_globals)
        cloned_tools.append(orig_tool.model_copy(update={"fn": bound_fn}))

    server = MCPServer(
        name=mcp_server_mod.mcp.name,
        instructions=mcp_server_mod.mcp.instructions,
        tools=cloned_tools,
    )
    compress_mcp_server_schemas(server)
    return server


def _allowed_hosts_for_config(config: HubConfig) -> tuple[str, ...]:
    """Allowed Host header values for strict DNS-rebinding protection on `/mcp`."""
    port = config.port
    hosts: list[str] = ["127.0.0.1", f"127.0.0.1:{port}"]
    if config.host == "::1":
        hosts.extend(["[::1]", f"[::1]:{port}"])
    elif config.host == "localhost":
        hosts.extend(["localhost", f"localhost:{port}"])
    return tuple(hosts)


def _is_allowed_loopback_host(host_header: str, config: HubConfig) -> bool:
    if not host_header:
        return False
    normalized = host_header.strip().lower()
    return normalized in _allowed_hosts_for_config(config)


async def _send_json_error(
    send: Send,
    *,
    status_code: int,
    message: str,
    www_authenticate: str | None = None,
) -> None:
    body = json.dumps({"error": message}, separators=(",", ":")).encode("utf-8")
    headers: list[tuple[bytes, bytes]] = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
        (b"cache-control", b"no-store"),
    ]
    if www_authenticate:
        headers.append((b"www-authenticate", www_authenticate.encode("ascii")))
    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": body, "more_body": False})


class McpHttpRuntime:
    """Holds an in-process MCPServer and its Streamable HTTP session manager for a HubState."""

    def __init__(
        self,
        state: HubState,
        *,
        mcp_server: MCPServer | None = None,
        streamable_http_path: str = "/mcp",
    ) -> None:
        self.state = state
        self.streamable_http_path = streamable_http_path
        self.mcp_server = mcp_server if mcp_server is not None else build_inprocess_mcp_server(state)
        self.starlette_app = self._build_streamable_app()

    def _build_streamable_app(self) -> Any:
        cfg = self.state.config
        security = TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=list(_allowed_hosts_for_config(cfg)),
            allowed_origins=[],
        )
        max_body = min(int(cfg.max_frame_bytes), _MAX_MCP_REQUEST_BODY_BYTES)
        return self.mcp_server.streamable_http_app(
            streamable_http_path=self.streamable_http_path,
            json_response=True,
            stateless_http=True,
            max_request_body_size=max_body,
            transport_security=security,
            host=cfg.host,
        )

    @property
    def session_manager(self) -> Any:
        return self.mcp_server.session_manager

    def rebuild_session_manager(self) -> Any:
        """Create a fresh StreamableHTTPSessionManager if a previous lifespan already completed."""
        self.starlette_app = self._build_streamable_app()
        return self.session_manager


class McpHttpAuthMiddleware:
    """ASGI security boundary wrapping `/mcp`: loopback Host, zero browser Origin, Bearer auth."""

    def __init__(self, runtime: McpHttpRuntime, state: HubState) -> None:
        self.runtime = runtime
        self.state = state

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.runtime.session_manager.asgi_app(scope, receive, send)
            return

        host_headers: list[str] = []
        has_origin = False
        auth_headers: list[str] = []
        client_id_header: str = ""
        session_id_header: str = ""
        for raw_k, raw_v in scope.get("headers", ()):
            k = raw_k.decode("latin-1").lower()
            if k == "host":
                host_headers.append(raw_v.decode("latin-1").strip())
            elif k == "origin":
                has_origin = True
            elif k == "authorization":
                auth_headers.append(raw_v.decode("latin-1").strip())
            elif k == "x-antigravity-client-id":
                client_id_header = raw_v.decode("latin-1").strip()
            elif k == "mcp-session-id":
                session_id_header = raw_v.decode("latin-1").strip()

        # 1. Strict DNS-rebinding defense: only allow loopback Host header for this Hub.
        if len(host_headers) != 1 or not _is_allowed_loopback_host(host_headers[0], self.state.config):
            await _send_json_error(
                send,
                status_code=403,
                message="Forbidden: non-loopback Host header rejected",
            )
            return

        # 2. Reject any browser Origin header (blocks cross-origin webpage CSRF/fetch attacks).
        if has_origin:
            await _send_json_error(
                send,
                status_code=403,
                message="Forbidden: browser Origin header is not permitted on /mcp",
            )
            return

        # 3. Require valid Authorization: Bearer <token> mapped via constant-time HubState registry.
        if len(auth_headers) != 1:
            await _send_json_error(
                send,
                status_code=401,
                message="Unauthorized: missing or invalid Bearer token",
                www_authenticate="Bearer",
            )
            return

        parts = auth_headers[0].split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
            await _send_json_error(
                send,
                status_code=401,
                message="Unauthorized: missing or invalid Bearer token",
                www_authenticate="Bearer",
            )
            return

        raw_token = parts[1].strip()
        source_key = self.state.resolve_mcp_bearer(raw_token)
        if source_key is None:
            await _send_json_error(
                send,
                status_code=401,
                message="Unauthorized: missing or invalid Bearer token",
                www_authenticate="Bearer",
            )
            return

        if source_key == "mcp:http-terminal":
            candidate_cid = client_id_header or session_id_header
            if candidate_cid and _CLIENT_ID_RE.match(candidate_cid):
                source_key = f"mcp:http-terminal:{candidate_cid}"

        sk_reset = _current_mcp_source_key.set(source_key)
        tok_reset = _current_mcp_session_token.set(raw_token)
        try:
            await self.runtime.session_manager.asgi_app(scope, receive, send)
        finally:
            _current_mcp_session_token.reset(tok_reset)
            _current_mcp_source_key.reset(sk_reset)


def mount_mcp_http(app: FastAPI, state: HubState) -> McpHttpRuntime:
    """Mount both full `/mcp` (44 tools) and compact `/mcp/compact` (27 tools) HTTP servers."""
    runtime = McpHttpRuntime(state)
    compact_runtime = McpHttpRuntime(
        state,
        mcp_server=build_compact_mcp_server(state),
        streamable_http_path="/mcp/compact",
    )
    state._mcp_http_runtime = runtime
    state._mcp_http_server = runtime.mcp_server
    state._mcp_http_compact_runtime = compact_runtime
    state._mcp_http_compact_server = compact_runtime.mcp_server
    guarded_asgi = McpHttpAuthMiddleware(runtime, state)
    guarded_compact_asgi = McpHttpAuthMiddleware(compact_runtime, state)
    # Register direct ASGI routes (no 307 trailing-slash redirect on POST /mcp or /mcp/compact).
    app.router.routes.append(Route("/mcp", endpoint=guarded_asgi, include_in_schema=False))
    app.router.routes.append(Route("/mcp/", endpoint=guarded_asgi, include_in_schema=False))
    app.router.routes.append(Route("/mcp/compact", endpoint=guarded_compact_asgi, include_in_schema=False))
    app.router.routes.append(Route("/mcp/compact/", endpoint=guarded_compact_asgi, include_in_schema=False))
    return runtime


@asynccontextmanager
async def mcp_http_lifespan(state: HubState) -> AsyncIterator[None]:
    """Run both `/mcp` and `/mcp/compact` Streamable HTTP session managers inside FastAPI's lifespan."""
    runtime: McpHttpRuntime | None = getattr(state, "_mcp_http_runtime", None)
    if runtime is None:
        runtime = McpHttpRuntime(state)
        state._mcp_http_runtime = runtime
        state._mcp_http_server = runtime.mcp_server
    if getattr(runtime.session_manager, "_has_started", False):
        runtime.rebuild_session_manager()

    compact_runtime: McpHttpRuntime | None = getattr(state, "_mcp_http_compact_runtime", None)
    if compact_runtime is None:
        compact_runtime = McpHttpRuntime(
            state,
            mcp_server=build_compact_mcp_server(state),
            streamable_http_path="/mcp/compact",
        )
        state._mcp_http_compact_runtime = compact_runtime
        state._mcp_http_compact_server = compact_runtime.mcp_server
    if getattr(compact_runtime.session_manager, "_has_started", False):
        compact_runtime.rebuild_session_manager()

    async with runtime.session_manager.run(), compact_runtime.session_manager.run():
        yield
