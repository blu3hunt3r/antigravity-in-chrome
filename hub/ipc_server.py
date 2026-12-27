"""Local 0600 Unix Domain Socket NDJSON IPC server for Stdio MCP servers and Native Hosts."""

from __future__ import annotations

import asyncio
import fcntl
import json
import os
import secrets
import socket
import stat
import weakref
from pathlib import Path
from typing import TYPE_CHECKING, Any

from hub.config import HubConfig, resolve_unix_socket_path
from hub.policy import is_sidepanel_source

if TYPE_CHECKING:
    from hub.server import HubState

# N3: why the Hub cancelled an in-flight IPC request (STOP, a stopped chat turn). The request still
# answers its client once with this reply, so an MCP client never waits for its own timeout.
_ipc_abort_replies: weakref.WeakKeyDictionary[asyncio.Task[Any], dict[str, Any]] = weakref.WeakKeyDictionary()
# Client session and resolved policy source key recorded per active IPC task so
# cancel_active_turn can abort ONLY the stopped chat's worker session.
_ipc_task_sessions: weakref.WeakKeyDictionary[asyncio.Task[Any], str | None] = weakref.WeakKeyDictionary()
_ipc_task_source_keys: weakref.WeakKeyDictionary[asyncio.Task[Any], str | None] = weakref.WeakKeyDictionary()
# Reply for a request the Hub cancelled without saying why (for example while shutting down)
IPC_ABORTED_BY_HUB = "Aborted by the Hub before the call finished"


def abort_ipc_requests(
    state: HubState,
    error: str,
    *,
    client_session: str | None = None,
    source_key: str | None = None,
    **extra: Any,
) -> int:
    """Cancel in-flight IPC requests (all, or only those matching `client_session` / `source_key`).

    Each cancelled request still sends its client one reply:
    {"ok": false, "aborted": true, "error": error, **extra}.

    A request whose result is already being written keeps that result. Returns how many requests
    were cancelled.
    """
    target_sess = (
        client_session.strip()[:128]
        if isinstance(client_session, str) and client_session.strip()
        else None
    )
    count = 0
    for task in list(state._active_ipc_tasks):
        if task.done():
            continue
        if client_session is not None:
            task_sess = _ipc_task_sessions.get(task)
            if not task_sess or not target_sess or not secrets.compare_digest(task_sess, target_sess):
                continue
        if source_key is not None:
            task_skey = _ipc_task_source_keys.get(task)
            if task_skey != source_key:
                continue
        if task not in _ipc_abort_replies:
            _ipc_abort_replies[task] = {"error": error, **extra}
        task.cancel()
        count += 1
    return count


def is_healthy_hub_running(cfg: HubConfig) -> bool:
    """Return True if another Hub process already holds hub.lock and answers TCP on host:port."""
    lock_path = cfg.runtime_dir / "hub.lock"
    try:
        fd = os.open(str(lock_path), os.O_RDWR)
    except OSError:
        return False
    locked_by_other = False
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            locked_by_other = True
    finally:
        os.close(fd)
    if not locked_by_other:
        return False
    try:
        with socket.create_connection((cfg.host, cfg.port), timeout=0.5):
            return True
    except OSError:
        return False


def _ensure_secure_socket_dir(parent: Path) -> None:
    """Create and verify a 0700 non-symlink directory owned by the current user."""
    if parent.is_symlink():
        raise RuntimeError(f"Refusing to bind Unix socket inside symlinked directory: {parent}")
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = os.lstat(parent)
    if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
        raise RuntimeError(f"Refusing to bind Unix socket inside non-directory path: {parent}")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise RuntimeError(f"Refusing to bind Unix socket inside directory not owned by current user: {parent}")
    os.chmod(parent, 0o700)


async def start_unix_ipc(state: HubState) -> None:
    """Acquire exclusive hub.lock and bind the 0600 Unix domain socket."""
    requested_sock = state.config.requested_socket_path
    sock_path = resolve_unix_socket_path(requested_sock)
    lock_path = state.config.runtime_dir / "hub.lock"
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        os.chmod(lock_path, 0o600)
    except OSError:
        pass
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        os.close(fd)
        raise RuntimeError(
            f"Another Antigravity Chrome Hub instance already owns {lock_path}; refusing to unlink live {sock_path}"
        ) from exc
    state._lock_fd = fd
    try:
        os.ftruncate(fd, 0)
        os.write(fd, f"{os.getpid()}\n".encode("ascii"))
    except OSError:
        pass

    try:
        if sock_path != requested_sock:
            _ensure_secure_socket_dir(sock_path.parent)
        try:
            sock_path.unlink(missing_ok=True)
        except OSError:
            pass
        state._unix_server = await asyncio.start_unix_server(
            state._handle_unix_client,
            path=str(sock_path),
            limit=state.config.max_frame_bytes,
        )
        try:
            os.chmod(sock_path, 0o600)
        except OSError:
            pass
        state._bound_socket_path = sock_path
        if sock_path != requested_sock:
            try:
                requested_sock.unlink(missing_ok=True)
                requested_sock.symlink_to(sock_path)
                state._socket_symlink_path = requested_sock
            except OSError:
                state._socket_symlink_path = None
        else:
            state._socket_symlink_path = None
    except BaseException:
        state._bound_socket_path = None
        state._socket_symlink_path = None
        if state._lock_fd is not None:
            try:
                fcntl.flock(state._lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(state._lock_fd)
            except OSError:
                pass
            state._lock_fd = None
        raise


async def stop_unix_ipc(state: HubState) -> None:
    """Close the Unix socket server, disconnect active IPC clients, and release hub.lock cleanly."""
    server = state._unix_server
    state._unix_server = None
    if server is not None:
        server.close()

    # Cancel active per-request tasks first (bounded wait so shutdown never hangs)
    active_tasks = [t for t in list(state._active_ipc_tasks) if not t.done()]
    for t in active_tasks:
        t.cancel()
    if active_tasks:
        try:
            await asyncio.wait_for(
                asyncio.gather(*active_tasks, return_exceptions=True),
                timeout=2.0,
            )
        except asyncio.TimeoutError:
            pass

    # Close all connected client writers and cancel handler tasks so Python 3.12's
    # asyncio.Server.wait_closed() never deadlocks waiting on persistent IPC clients.
    writers = list(getattr(state, "_ipc_writers", ()))
    for writer in writers:
        try:
            writer.close()
        except Exception:
            pass
    client_tasks = [t for t in list(getattr(state, "_ipc_client_tasks", ())) if not t.done()]
    for t in client_tasks:
        t.cancel()
    if client_tasks:
        try:
            await asyncio.wait_for(
                asyncio.gather(*client_tasks, return_exceptions=True),
                timeout=2.0,
            )
        except asyncio.TimeoutError:
            pass

    if server is not None:
        try:
            await asyncio.wait_for(server.wait_closed(), timeout=3.0)
        except asyncio.TimeoutError:
            pass

    if state._lock_fd is not None:
        sock_path = getattr(state, "_bound_socket_path", None) or state.config.socket_path
        symlink_path = getattr(state, "_socket_symlink_path", None)
        try:
            sock_path.unlink(missing_ok=True)
        except OSError:
            pass
        if symlink_path is not None and symlink_path != sock_path:
            try:
                symlink_path.unlink(missing_ok=True)
            except OSError:
                pass
            try:
                sock_path.parent.rmdir()
            except OSError:
                pass
        state._bound_socket_path = None
        state._socket_symlink_path = None
        try:
            fcntl.flock(state._lock_fd, fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            os.close(state._lock_fd)
        except OSError:
            pass
        state._lock_fd = None


async def handle_unix_client(
    state: HubState, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> None:
    """Handle multiplexed NDJSON RPC requests from local Stdio MCP servers (0600 socket).

    Dispatches each request concurrently so parallel MCP tool calls (e.g. read_page +
    read_console + read_network) run without head-of-line blocking, while preserving
    immediate cancellation of all in-flight tasks when the client socket disconnects.
    """
    write_lock = asyncio.Lock()
    conn_tasks: set[asyncio.Task[Any]] = set()
    conn_tasks_by_id: dict[str, asyncio.Task[Any]] = {}
    max_concurrent_per_conn = 16
    sem = asyncio.Semaphore(max_concurrent_per_conn)
    # Set once this client is gone: its cancelled requests have nobody to answer
    client_gone = False
    ipc_writers = getattr(state, "_ipc_writers", None)
    if ipc_writers is None:
        ipc_writers = set()
        state._ipc_writers = ipc_writers
    ipc_writers.add(writer)
    ipc_client_tasks = getattr(state, "_ipc_client_tasks", None)
    if ipc_client_tasks is None:
        ipc_client_tasks = set()
        state._ipc_client_tasks = ipc_client_tasks
    handler_task = asyncio.current_task()
    if handler_task is not None:
        ipc_client_tasks.add(handler_task)

    async def _send_json_line(payload: dict[str, Any]) -> None:
        raw = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        async with write_lock:
            if writer.is_closing():
                return
            writer.write(raw)
            await writer.drain()

    async def _send_reply_quietly(payload: dict[str, Any]) -> None:
        try:
            await _send_json_line(payload)
        except Exception:
            pass

    async def _dispatch_request(req: dict[str, Any]) -> None:
        ipc_req_id = req.get("ipc_request_id")
        try:
            async with sem:
                action = req.get("action")
                if action == "status":
                    resp: dict[str, Any] = {
                        "ok": True,
                        "extension_connected": state.extension_ws is not None,
                        "extension_id": state.extension_id,
                        "policy": state.policy_snapshot(),
                        # Side-panel agent setup: browser tools registration and agy's sandbox
                        "agent_environment": await state.agent_environment_status(),
                    }
                elif action == "diagnostics":
                    resp = {
                        "ok": True,
                        "diagnostics": state.telemetry.get_diagnostics_snapshot(),
                    }
                elif action == "invoke_tool":
                    raw_src = str(req.get("source", "mcp"))
                    safe_src = raw_src if raw_src in ("mcp", "sidepanel", "sdk") else "mcp"
                    # Each client session gets its own policy scope (taint, grants, loop history)
                    raw_session = req.get("client_session")
                    norm_session = (
                        raw_session.strip()[:128]
                        if isinstance(raw_session, str) and raw_session.strip()
                        else None
                    )
                    current_task = asyncio.current_task()
                    if hasattr(state, "resolve_policy_source_key"):
                        from hub.pipeline.invoke_request import resolve_caller

                        caller = resolve_caller(
                            state,
                            source=safe_src,
                            client_session=norm_session,
                            resolve_scope=True,
                        )
                        safe_src = caller.wire_source
                        if current_task is not None and caller.source_key:
                            _ipc_task_source_keys[current_task] = caller.source_key
                    session_kw: dict[str, Any] = {"client_session": norm_session} if norm_session else {}
                    resp = await state.invoke_browser_tool(
                        tool=str(req.get("tool", "")),
                        args=req.get("args") if isinstance(req.get("args"), dict) else {},
                        source=safe_src,
                        current_url=None,
                        **session_kw,
                    )
                else:
                    resp = {"ok": False, "error": f"Unknown IPC action: {action!r}"}
        except asyncio.CancelledError:
            # The Hub cancelled this request (STOP, a stopped chat turn, shutdown) before it had a
            # result: answer it once so the client does not wait for its own timeout (N3). A request
            # cancelled because its client left has nobody to answer.
            current = asyncio.current_task()
            abort = _ipc_abort_replies.pop(current, None) if current is not None else None
            if client_gone or writer.is_closing():
                raise
            aborted: dict[str, Any] = {"ok": False, "aborted": True, **(abort or {"error": IPC_ABORTED_BY_HUB})}
            if ipc_req_id is not None:
                aborted["ipc_request_id"] = ipc_req_id
            try:
                await asyncio.wait_for(_send_reply_quietly(aborted), timeout=1.0)
            except Exception:
                pass
            raise
        except Exception as exc:
            resp = {"ok": False, "error": f"IPC execution error: {exc}"}

        if ipc_req_id is not None and isinstance(resp, dict):
            resp["ipc_request_id"] = ipc_req_id
        # The result is final: a cancel that lands while it waits to be written must neither drop it
        # nor replace it with an abort reply (one reply per request)
        await asyncio.shield(_send_reply_quietly(resp))

    try:
        while True:
            try:
                line = await reader.readline()
            except ValueError:
                # asyncio.StreamReader raises ValueError when a single line exceeds `limit`
                await _send_json_line({"ok": False, "error": "Frame too large"})
                break
            if not line:
                break
            if len(line) > state.config.max_frame_bytes:
                await _send_json_line({"ok": False, "error": "Frame too large"})
                continue
            try:
                req = json.loads(line.decode("utf-8"))
            except json.JSONDecodeError:
                await _send_json_line({"ok": False, "error": "Invalid JSON"})
                continue
            if not isinstance(req, dict):
                await _send_json_line({"ok": False, "error": "Expected JSON object"})
                continue

            ipc_req_id = req.get("ipc_request_id")
            req_token = str(req.get("token", ""))
            if not secrets.compare_digest(req_token, state.token):
                err_resp: dict[str, Any] = {"ok": False, "error": "Unauthorized IPC token"}
                if ipc_req_id is not None:
                    err_resp["ipc_request_id"] = ipc_req_id
                await _send_json_line(err_resp)
                continue

            # Handle per-request cancellation directly in the reader loop (bypasses semaphore so
            # cancellation takes effect immediately even if all 16 slots are busy awaiting approvals).
            # Only tasks owned by this connection (`conn_tasks_by_id`) may be cancelled; cancelling
            # the task triggers `send_tool_invoke`'s CancelledError handler, which notifies the
            # extension using the authentic Hub-generated extension request_id (preventing untrusted
            # `target_id` cross-session `tool_cancel` spoofing).
            if req.get("action") == "cancel_request":
                target_id = req.get("request_id") or req.get("target_request_id")
                cancelled = False
                if isinstance(target_id, str) and target_id:
                    target_task = conn_tasks_by_id.get(target_id)
                    if target_task is not None and not target_task.done():
                        if target_task not in _ipc_abort_replies:
                            _ipc_abort_replies[target_task] = {
                                "error": "Request cancelled by MCP client",
                                "cancelled_by_client": True,
                            }
                        target_task.cancel()
                        cancelled = True
                if ipc_req_id is not None:
                    await _send_json_line(
                        {
                            "ok": True,
                            "cancelled": cancelled,
                            "request_id": target_id,
                            "ipc_request_id": ipc_req_id,
                        }
                    )
                continue

            raw_sess = req.get("client_session")
            norm_sess = raw_sess.strip()[:128] if isinstance(raw_sess, str) and raw_sess.strip() else None
            raw_src_outer = str(req.get("source", "mcp"))
            safe_src_outer = raw_src_outer if raw_src_outer in ("mcp", "sidepanel", "sdk") else "mcp"

            task = asyncio.create_task(_dispatch_request(req))
            _ipc_task_sessions[task] = norm_sess
            if req.get("action") == "invoke_tool" and hasattr(state, "resolve_policy_source_key"):
                _ipc_task_source_keys[task] = state.resolve_policy_source_key(safe_src_outer, norm_sess)
            conn_tasks.add(task)
            state._active_ipc_tasks.add(task)
            if isinstance(ipc_req_id, str) and ipc_req_id:
                conn_tasks_by_id[ipc_req_id] = task

            def _cleanup(t: asyncio.Task[Any], req_key: Any = ipc_req_id) -> None:
                conn_tasks.discard(t)
                state._active_ipc_tasks.discard(t)
                if isinstance(req_key, str) and conn_tasks_by_id.get(req_key) is t:
                    conn_tasks_by_id.pop(req_key, None)

            task.add_done_callback(_cleanup)
    except asyncio.CancelledError:
        raise
    except Exception:
        pass
    finally:
        # Peer disconnected or server shutting down: cancel any still-running requests for this client
        client_gone = True
        ipc_writers.discard(writer)
        if handler_task is not None:
            ipc_client_tasks.discard(handler_task)
        remaining = [t for t in conn_tasks if not t.done()]
        for t in remaining:
            t.cancel()
        if remaining:
            await asyncio.gather(*remaining, return_exceptions=True)
        try:
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
        except Exception:
            pass
