"""N3: every IPC call in flight when the Hub cancels it (STOP, a stopped chat turn) gets one reply.

Before the fix `emergency_stop` cancelled the IPC task and `_dispatch_request` re-raised
CancelledError without answering, so an MCP client waited for its own timeout
(tool_timeout + approval_timeout + 15 s). These tests drive the real 0600 Unix socket.
"""

from __future__ import annotations

import asyncio
import json
import secrets
import socket
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
import uvicorn
import websockets

import hub.mcp_server as mcp_mod
from hub.config import HubConfig
from hub.ipc_server import IPC_ABORTED_BY_HUB, abort_ipc_requests
from hub.security import compute_hmac_proof
from hub.server import HubState, create_app
from tests._helpers import ControlSigningSocket, control_auth_fields, free_port, wait_until

pytestmark = pytest.mark.integration

EXT_ID = "abcdefghijklmnopabcdefghijklmnop"
ORIGIN = f"chrome-extension://{EXT_ID}"
PAGE = "https://app.example.com/dashboard"
STOP_ERROR = "Aborted by emergency stop"


def _config(tmp_path: Path) -> HubConfig:
    return HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        allowed_extension_ids=(EXT_ID,),
        allow_unpacked_extension_origin=False,
        # Long waits: a call that is not answered on STOP would hang far past the test's limits
        approval_timeout_seconds=60.0,
        tool_timeout_seconds=60.0,
        agy_binary="nonexistent-test-agy-binary",
    )


@asynccontextmanager
async def _running_hub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[tuple[HubConfig, HubState]]:
    cfg = _config(tmp_path)
    monkeypatch.setenv("AGY_CHROME_CONFIG_DIR", str(cfg.config_dir))
    monkeypatch.setenv("AGY_CHROME_RUNTIME_DIR", str(cfg.runtime_dir))
    monkeypatch.setenv("AGY_CHROME_SOCKET", str(cfg.socket_path))
    app, state = create_app(cfg)
    server = uvicorn.Server(uvicorn.Config(app, host=cfg.host, port=cfg.port, log_level="warning"))
    task = asyncio.create_task(server.serve())
    await wait_until(lambda: server.started, timeout=5.0, desc="uvicorn start")
    try:
        yield cfg, state
    finally:
        server.should_exit = True
        await task


@asynccontextmanager
async def _ipc_only_hub(tmp_path: Path) -> AsyncIterator[tuple[HubConfig, HubState]]:
    """HubState with only its Unix socket running (no HTTP/WebSocket server)."""
    cfg = _config(tmp_path)
    _app, state = create_app(cfg)
    await state.start_unix_ipc()
    try:
        yield cfg, state
    finally:
        await state.stop_unix_ipc()


class _MockExtension:
    """Answers tab-url, describe-target and read_page; holds every other tool; never decides approvals."""

    def __init__(self, ws: ControlSigningSocket) -> None:
        self.ws = ws
        self.held: list[str] = []
        self.task = asyncio.create_task(self._loop())

    async def _reply(self, rid: str, result: dict[str, Any]) -> None:
        await self.ws.send(
            json.dumps({"type": "tool_result", "request_id": rid, "ok": True, "result": result, "current_url": PAGE})
        )

    async def _loop(self) -> None:
        async for raw in self.ws:
            msg = json.loads(raw)
            if msg.get("type") != "tool_invoke":
                continue
            tool, rid = msg["tool"], msg["request_id"]
            if tool == "__internal_get_tab_url":
                await self._reply(rid, {"id": 7, "url": PAGE})
            elif tool == "__internal_describe_target":
                inner = msg["args"]["args"]
                await self._reply(
                    rid,
                    {
                        "targets": [
                            {
                                "ref": inner.get("ref_id"),
                                "role": "button",
                                "tag": "button",
                                "name": inner.get("ref_label") or "Save",
                                "binding_hash": "00112233aabbccdd",
                            }
                        ],
                        "url": PAGE,
                    },
                )
            elif tool == "browser_read_page":
                await self._reply(rid, {"url": PAGE, "title": "Dash", "snapshot": "[ref_1] button 'Save'"})
            else:
                self.held.append(tool)

    async def close(self) -> None:
        self.task.cancel()
        await asyncio.gather(self.task, return_exceptions=True)
        await self.ws.close()


async def _connect_extension(cfg: HubConfig) -> _MockExtension:
    ws = await websockets.connect(f"ws://{cfg.host}:{cfg.port}/ws/extension", origin=ORIGIN)
    ch = json.loads(await ws.recv())
    cid = "bg:test-n3"
    cn = secrets.token_hex(24)
    await ws.send(
        json.dumps(
            {
                "type": "auth_response",
                "nonce": ch["nonce"],
                "client_nonce": cn,
                "client_id": cid,
                "proof": compute_hmac_proof(cfg.load_token(), ch["nonce"], cid),
                **control_auth_fields(ch["nonce"], cn, cid),
            }
        )
    )
    signed = ControlSigningSocket(ws)
    assert json.loads(await signed.recv())["type"] == "auth_ok"
    return _MockExtension(signed)


class _RawIpc:
    """One raw NDJSON connection to the Hub socket that records every reply per ipc_request_id."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, token: str) -> None:
        self.reader, self.writer, self.token = reader, writer, token
        self.replies: dict[str, list[dict[str, Any]]] = {}
        self.task = asyncio.create_task(self._loop())

    @classmethod
    async def open(cls, cfg: HubConfig) -> _RawIpc:
        reader, writer = await asyncio.open_unix_connection(str(cfg.socket_path), limit=4 * cfg.max_frame_bytes)
        return cls(reader, writer, cfg.load_token())

    async def _loop(self) -> None:
        while True:
            line = await self.reader.readline()
            if not line:
                return
            resp = json.loads(line)
            self.replies.setdefault(str(resp.get("ipc_request_id")), []).append(resp)

    async def send(
        self, tool: str, args: dict[str, Any] | None = None, *, client_session: str = "test-n3"
    ) -> str:
        rid = secrets.token_hex(8)
        payload = {
            "action": "invoke_tool",
            "ipc_request_id": rid,
            "token": self.token,
            "tool": tool,
            "args": args or {},
            "source": "mcp",
            "client_session": client_session,
        }
        self.writer.write((json.dumps(payload) + "\n").encode("utf-8"))
        await self.writer.drain()
        return rid

    async def reply(self, rid: str, timeout: float) -> dict[str, Any]:
        await wait_until(lambda: rid in self.replies, timeout=timeout, desc=f"IPC reply {rid}")
        return self.replies[rid][0]

    async def close(self) -> None:
        self.writer.close()
        self.task.cancel()
        await asyncio.gather(self.task, return_exceptions=True)


async def _resume(ext: _MockExtension, state: HubState) -> None:
    """STOP latches (M12): a signed resume from the side panel lifts it."""
    await ext.ws.send(json.dumps({"type": "resume", "reason": "test"}))
    await wait_until(lambda: not state.stopped_by_user, timeout=3.0, desc="signed resume")


async def test_stop_answers_every_inflight_ipc_call_once_and_connection_stays_usable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _running_hub(tmp_path, monkeypatch) as (cfg, state):
        ext = await _connect_extension(cfg)
        ipc = await _RawIpc.open(cfg)
        try:
            # Three calls in flight on one connection: approval wait, extension wait, batch step wait
            rid_approval = await ipc.send("browser_click_ref", {"ref_id": "ref_1", "ref_label": "Save"})
            await wait_until(lambda: len(state._pending_approvals) == 1, desc="approval pending")
            rid_ext = await ipc.send("browser_get_page_text", {})
            await wait_until(lambda: "browser_get_page_text" in ext.held, desc="extension holds call")
            rid_batch = await ipc.send(
                "browser_batch",
                {"actions": [{"tool": "browser_read_page", "args": {}}, {"tool": "browser_find_elements", "args": {"query": "x"}}]},
            )
            await wait_until(lambda: "browser_find_elements" in ext.held, desc="batch step held")
            assert ipc.replies == {}

            started = time.monotonic()
            await ext.ws.send(json.dumps({"type": "emergency_stop"}))  # the side panel's STOP
            for rid in (rid_approval, rid_ext, rid_batch):
                resp = await ipc.reply(rid, timeout=1.0)
                assert resp["ok"] is False
                assert resp["error"].startswith(STOP_ERROR)
                assert resp["stopped_by_user"] is True
                assert resp["aborted"] is True
            assert time.monotonic() - started < 1.0
            assert state._pending_approvals == {}
            assert state._pending_tools == {}

            # The connection still works: refused while stopped, then a new call works after resume
            rid_refused = await ipc.send("browser_read_page", {})
            assert (await ipc.reply(rid_refused, timeout=2.0)).get("stopped_by_user") is True
            await _resume(ext, state)
            rid_new = await ipc.send("browser_read_page", {})
            resp_new = await ipc.reply(rid_new, timeout=3.0)
            assert resp_new["ok"] is True, resp_new
            assert "[ref_1]" in json.dumps(resp_new["result"])

            # No request was answered twice
            await asyncio.sleep(0.3)
            assert {rid: len(r) for rid, r in ipc.replies.items()} == {
                rid_approval: 1,
                rid_ext: 1,
                rid_batch: 1,
                rid_refused: 1,
                rid_new: 1,
            }
        finally:
            await ipc.close()
            await ext.close()


async def test_mcp_tool_returns_clear_stop_error_quickly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async with _running_hub(tmp_path, monkeypatch) as (cfg, state):
        ext = await _connect_extension(cfg)
        client = mcp_mod.HubIpcClient(cfg)
        monkeypatch.setattr(mcp_mod, "_ipc", client)
        try:
            tool_task = asyncio.create_task(mcp_mod.browser_click_ref(ref_id="ref_1", ref_label="Save"))
            await wait_until(lambda: len(state._pending_approvals) == 1, desc="approval pending")
            started = time.monotonic()
            await ext.ws.send(json.dumps({"type": "emergency_stop"}))
            text = await asyncio.wait_for(tool_task, timeout=1.0)
            assert time.monotonic() - started < 1.0
            body = json.loads(text)
            assert body["ok"] is False
            assert body["error"].startswith(STOP_ERROR)
            assert body["stopped_by_user"] is True

            # Same MCP client (same socket) works again after the signed resume
            await _resume(ext, state)
            text2 = await asyncio.wait_for(mcp_mod.browser_read_page(), timeout=3.0)
            assert '"ok":true' in text2.split("\n", 1)[0]
        finally:
            await client._close_conn()
            await ext.close()


async def test_chat_turn_stop_answers_inflight_ipc_calls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async with _running_hub(tmp_path, monkeypatch) as (cfg, state):
        ext = await _connect_extension(cfg)
        ipc = await _RawIpc.open(cfg)

        async def _fake_cancel_turn(turn_id: Any = None, *, only_if_running: bool = False) -> bool:
            return True

        monkeypatch.setattr(state.agent_runner, "is_cancel_target", lambda turn_id: True)
        monkeypatch.setattr(state.agent_runner, "cancel_turn", _fake_cancel_turn)
        try:
            rid = await ipc.send("browser_get_page_text", {}, client_session=state.sidepanel_client_session)
            await wait_until(lambda: "browser_get_page_text" in ext.held, desc="extension holds call")
            assert await state.cancel_active_turn() is True
            resp = await ipc.reply(rid, timeout=1.0)
            assert resp["ok"] is False
            assert resp["error"] == "Aborted because chat turn was stopped"
            assert "stopped_by_user" not in resp  # a chat stop does not latch browser tools
            assert state.stopped_by_user is False
        finally:
            await ipc.close()
            await ext.close()


async def test_hub_cancel_without_reason_still_answers(tmp_path: Path) -> None:
    async with _ipc_only_hub(tmp_path) as (cfg, state):
        gate = asyncio.Event()

        async def _slow_invoke(**kwargs: Any) -> dict[str, Any]:
            await gate.wait()
            return {"ok": True, "result": {}}

        state.invoke_browser_tool = _slow_invoke  # type: ignore[method-assign]
        ipc = await _RawIpc.open(cfg)
        try:
            rid = await ipc.send("browser_wait", {})
            await wait_until(lambda: len(state._active_ipc_tasks) == 1, desc="call in flight")
            for task in list(state._active_ipc_tasks):
                task.cancel()  # e.g. the Hub shutting down
            resp = await ipc.reply(rid, timeout=1.0)
            assert resp == {"ok": False, "aborted": True, "error": IPC_ABORTED_BY_HUB, "ipc_request_id": rid}
        finally:
            await ipc.close()


async def test_result_ready_before_stop_keeps_its_real_result(tmp_path: Path) -> None:
    """STOP lands while a finished call's reply waits to be written: the real result goes out, once."""
    async with _ipc_only_hub(tmp_path) as (cfg, state):

        async def _invoke(*, tool: str, **kwargs: Any) -> dict[str, Any]:
            if tool == "big":
                # Larger than the socket buffers: its write blocks while the client does not read,
                # and it holds the connection's write lock
                return {"ok": True, "result": {"blob": "x" * (6 * 1024 * 1024)}}
            return {"ok": True, "result": {"real": tool}}

        state.invoke_browser_tool = _invoke  # type: ignore[method-assign]
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.setblocking(False)
        try:
            await loop.sock_connect(sock, str(cfg.socket_path))
            token = cfg.load_token()
            for rid, tool in (("r-big", "big"), ("r-small", "small")):
                line = {"action": "invoke_tool", "ipc_request_id": rid, "token": token, "tool": tool, "args": {}}
                await loop.sock_sendall(sock, (json.dumps(line) + "\n").encode("utf-8"))
            # Nothing reads the socket yet: "big" is stuck writing, "small" waits for the write lock
            await wait_until(lambda: len(state._active_ipc_tasks) == 2, desc="both calls in flight")
            await asyncio.sleep(0.3)
            assert len(state._active_ipc_tasks) == 2
            assert abort_ipc_requests(state, STOP_ERROR, stopped_by_user=True) == 2

            buf = b""
            deadline = time.monotonic() + 10.0
            while buf.count(b"\n") < 2 and time.monotonic() < deadline:
                chunk = await asyncio.wait_for(loop.sock_recv(sock, 1 << 20), timeout=5.0)
                if not chunk:
                    break
                buf += chunk
            await asyncio.sleep(0.2)
            sock.setblocking(False)
            try:
                buf += sock.recv(1 << 20)
            except BlockingIOError:
                pass
            replies = [json.loads(raw) for raw in buf.split(b"\n") if raw.strip()]
            assert [r["ipc_request_id"] for r in replies] == ["r-big", "r-small"]
            big, small = replies
            assert big["ok"] is True and len(big["result"]["blob"]) == 6 * 1024 * 1024
            assert small == {"ok": True, "result": {"real": "small"}, "ipc_request_id": "r-small"}
        finally:
            sock.close()


async def test_result_finished_as_stop_lands_is_sent_once(tmp_path: Path) -> None:
    """STOP is requested inside the very step that produced the result: the result wins, no abort reply."""
    async with _ipc_only_hub(tmp_path) as (cfg, state):

        async def _invoke(**kwargs: Any) -> dict[str, Any]:
            abort_ipc_requests(state, STOP_ERROR, stopped_by_user=True)
            return {"ok": True, "result": {"done": True}}

        state.invoke_browser_tool = _invoke  # type: ignore[method-assign]
        ipc = await _RawIpc.open(cfg)
        try:
            rid = await ipc.send("browser_read_page")
            resp = await ipc.reply(rid, timeout=2.0)
            assert resp == {"ok": True, "result": {"done": True}, "ipc_request_id": rid}
            await asyncio.sleep(0.2)
            assert len(ipc.replies[rid]) == 1
        finally:
            await ipc.close()


async def test_client_that_left_gets_no_reply_and_tasks_end(tmp_path: Path) -> None:
    async with _ipc_only_hub(tmp_path) as (cfg, state):
        gate = asyncio.Event()

        async def _slow_invoke(**kwargs: Any) -> dict[str, Any]:
            await gate.wait()
            return {"ok": True, "result": {}}

        state.invoke_browser_tool = _slow_invoke  # type: ignore[method-assign]
        ipc = await _RawIpc.open(cfg)
        await ipc.send("browser_wait", {})
        await wait_until(lambda: len(state._active_ipc_tasks) == 1, desc="call in flight")
        await ipc.close()  # the client goes away mid-call
        await wait_until(lambda: not state._active_ipc_tasks, timeout=3.0, desc="request cancelled")
