"""Wave 3 tests for Multi-Chat Warm Runner Pool and 6-singleton concurrency refactor.

Covers:
1. Two concurrent Side Panel chats running in parallel via fake `agy` subprocesses with
   independent streaming deltas, tool steps, telemetry turns, and persisted `chats.json` records.
2. Warm pool PID reuse when switching back and forth between chats, LRU eviction of idle
   workers only when `max_warm` is exceeded, and `reap_idle()` TTL eviction.
3. Scoped cancellation (by `turn_id` and by `chat_id`) and `delete_chat` stopping ONLY the
   target chat and aborting ONLY that worker's IPC calls while the sibling chat finishes cleanly.
4. Per-chat policy isolation (`sidepanel:<chat_A>` vs `sidepanel:<chat_B>`): both inherit Side
   Panel `mode`, taint & session grants never leak across chats, and unverified callers cannot
   forge a verified per-chat side-panel scope.
5. Busy admission rules: same-chat double send, exceeding `max_concurrent`, and non-concurrent
   `scheduled_task` return `rejected_busy=True`; `scheduled_task` with `allow_concurrent=True`
   runs concurrently.
6. `AuthOkMsg` carries `running_turns` and `max_concurrent_turns` alongside backwards-compatible
   `turn_running`, `active_turn_id`, and `active_chat_id`.
"""

from __future__ import annotations

import asyncio
import json
import os
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator

import pytest
import uvicorn
import websockets

from hub.agent_runner import AgyRunnerPool
from hub.chat_store import ChatStore
from hub.config import HubConfig
from hub.policy import (
    SIDEPANEL_SOURCE_KEY,
    BrowserPolicy,
    PermissionMode,
    PolicyDecision,
    is_sidepanel_source,
    policy_source_key,
    sidepanel_chat_source_key,
)
from hub.protocol import PolicyUpdateMsg
from hub.security import compute_hmac_proof
from hub.server import HubState, create_app
from hub.telemetry import SessionTelemetryLogger
from tests._helpers import ControlSigningSocket, control_auth_fields, free_port, wait_until
from tests.test_ipc_stop_reply import EXT_ID, PAGE, _RawIpc

VALID_ORIGIN = f"chrome-extension://{EXT_ID}"

FAKE_POOL_AGY = r'''#!/usr/bin/env python3
import json, os, re, signal, sys, time
from pathlib import Path

CTL = Path(__CTL__)
args = sys.argv[1:]
if args[:1] == ["models"] or (len(args) >= 2 and args[0].startswith("--app_data_dir=") and args[1] == "models"):
    print("gemini-4-neon-low\tGemini 4 Neon (Low)")
    print("claude-opus-5-5-high\tClaude Opus 5.5 (High)")
    sys.exit(0)

model = args[args.index("--model") + 1] if "--model" in args else ""
passed = args[args.index("--conversation") + 1] if "--conversation" in args else None
pid = os.getpid()

# Atomic-ish sequence allocation across concurrent spawns
seq_dir = CTL / "seqs"
seq_dir.mkdir(exist_ok=True)
seq = 1
while True:
    try:
        fd = os.open(str(seq_dir / f"{seq}.lock"), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        os.close(fd)
        break
    except FileExistsError:
        seq += 1

conv = passed or f"conv-p-{seq}"

def log(name, ev):
    with open(CTL / name, "a", encoding="utf-8") as f:
        f.write(json.dumps(ev) + "\n")

signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))

log("spawns.jsonl", {
    "seq": seq,
    "pid": pid,
    "passed": passed,
    "conv": conv,
    "model": model,
    "client_session": os.environ.get("AGY_CHROME_CLIENT_SESSION"),
})
print(json.dumps({
    "event": "init",
    "conversation_id": conv,
    "init": {"model": model, "tools": ["browser_read_page"]},
}), flush=True)

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    prompt = json.loads(line).get("message", {}).get("content", "")
    tag_match = re.search(r"TAG:([A-Za-z0-9_-]+)", prompt)
    tag = tag_match.group(1) if tag_match else f"s{seq}"
    hold_match = re.search(r"HOLD:([A-Za-z0-9_-]+)", prompt)
    hold_name = hold_match.group(1) if hold_match else None

    log("prompts.jsonl", {"seq": seq, "pid": pid, "conv": conv, "tag": tag})

    # Stream first delta & a tool step before entering the hold barrier
    print(json.dumps({
        "event": "step_update",
        "step_update": {
            "conversation_id": conv,
            "step_index": 1,
            "step_type": "tool",
            "tool_name": f"mcp_antigravity-chrome_browser_read_page",
            "state": "DONE",
            "duration_seconds": 0.05,
            "tool_info": {"name": "browser_read_page", "parameters": {"tag": tag}, "error": None},
        },
    }), flush=True)
    print(json.dumps({
        "event": "step_update",
        "step_update": {
            "conversation_id": conv,
            "step_index": 2,
            "step_type": "agent_response",
            "state": "RUNNING",
            "text_delta": f"{tag}:chunk1|",
        },
    }), flush=True)

    if hold_name:
        (CTL / f"entered_{hold_name}").write_text(str(pid), encoding="utf-8")
        while (CTL / f"hold_{hold_name}").exists():
            time.sleep(0.02)

    print(json.dumps({
        "event": "step_update",
        "step_update": {
            "conversation_id": conv,
            "step_index": 3,
            "step_type": "agent_response",
            "state": "RUNNING",
            "text_delta": f"{tag}:chunk2",
        },
    }), flush=True)

    # USE_DELTAS leaves result.response empty so ChatStore must persist accumulated per-chat deltas
    final_resp = "" if "USE_DELTAS" in prompt else f"{tag}:final(pid={pid},conv={conv})"
    print(json.dumps({
        "event": "result",
        "result": {
            "conversation_id": conv,
            "status": "SUCCESS",
            "response": final_resp,
            "duration_seconds": 0.1,
        },
    }), flush=True)
'''


class _WsClient:
    """WebSocket client capturing auth_ok and every subsequent Hub event."""

    def __init__(self, ws: Any, auth_ok: dict[str, Any]) -> None:
        self.ws = ws
        self.auth_ok = auth_ok
        self.events: list[dict[str, Any]] = []
        self._task = asyncio.create_task(self._read())

    async def _read(self) -> None:
        try:
            async for raw in self.ws:
                self.events.append(json.loads(raw))
        except Exception:
            pass

    async def send(self, payload: dict[str, Any]) -> None:
        await self.ws.send(json.dumps(payload))

    def matching(self, pred: Any, start: int = 0) -> list[dict[str, Any]]:
        return [e for e in self.events[start:] if pred(e)]

    async def wait_for(
        self, pred: Any, *, start: int = 0, count: int = 1, timeout: float = 10.0, desc: str = "event"
    ) -> dict[str, Any]:
        await wait_until(lambda: len(self.matching(pred, start)) >= count, timeout=timeout, desc=desc)
        return self.matching(pred, start)[count - 1]

    async def close(self) -> None:
        await self.ws.close()
        self._task.cancel()
        try:
            await self._task
        except BaseException:
            pass


def _write_fake_agy(tmp_path: Path) -> tuple[Path, Path]:
    ctl = tmp_path / "agyctl"
    ctl.mkdir(exist_ok=True)
    fake = tmp_path / "fake_pool_agy.py"
    fake.write_text(FAKE_POOL_AGY.replace("__CTL__", repr(str(ctl))), encoding="utf-8")
    os.chmod(fake, 0o700)
    return fake, ctl


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


async def _connect_ws(cfg: HubConfig, client_id: str = "bg:wave3-test") -> _WsClient:
    ws = await websockets.connect(f"ws://{cfg.host}:{cfg.port}/ws/extension", origin=VALID_ORIGIN)
    challenge = json.loads(await ws.recv())
    await ws.send(
        json.dumps(
            {
                "type": "auth_response",
                "nonce": challenge["nonce"],
                "client_nonce": secrets.token_hex(24),
                "client_id": client_id,
                "proof": compute_hmac_proof(cfg.load_token(), challenge["nonce"], client_id),
                "control_claim": secrets.token_hex(32),
            }
        )
    )
    auth_ok: dict[str, Any] = {}
    while True:
        frame = json.loads(await asyncio.wait_for(ws.recv(), timeout=5.0))
        if frame.get("type") == "auth_ok":
            auth_ok = frame
        if frame.get("type") == "history_updated":
            break
    return _WsClient(ws, auth_ok)


@asynccontextmanager
async def _running_pool_hub(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    max_warm: int = 3,
    max_concurrent: int = 2,
) -> AsyncIterator[tuple[HubConfig, HubState, Path]]:
    fake, ctl = _write_fake_agy(tmp_path)
    cfg = HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        allowed_extension_ids=(EXT_ID,),
        allow_unpacked_extension_origin=False,
        agy_binary=str(fake),
    )
    monkeypatch.setenv("AGY_CHROME_CONFIG_DIR", str(cfg.config_dir))
    monkeypatch.setenv("AGY_CHROME_RUNTIME_DIR", str(cfg.runtime_dir))
    monkeypatch.setenv("AGY_CHROME_SOCKET", str(cfg.socket_path))
    app, state = create_app(cfg)
    state.runner_pool.max_warm = max_warm
    state.runner_pool.max_concurrent = max_concurrent
    state.agent_runner.environment_check = lambda: {}
    server = uvicorn.Server(uvicorn.Config(app, host=cfg.host, port=cfg.port, log_level="warning"))
    task = asyncio.create_task(server.serve())
    await wait_until(lambda: server.started, timeout=5.0, desc="hub started")
    try:
        yield cfg, state, ctl
    finally:
        server.should_exit = True
        await task


def _chat_msg(prompt: str, **extra: Any) -> dict[str, Any]:
    return {
        "type": "chat_send",
        "prompt": prompt,
        "display_prompt": prompt,
        "model": "gemini-4-neon-low",
        **extra,
    }


# ---------------------------------------------------------------------------------------------
# Test 1: Two concurrent Side Panel chats run in parallel with zero cross-contamination
# ---------------------------------------------------------------------------------------------


@pytest.mark.integration
async def test_1_two_concurrent_chats_stream_and_persist_without_cross_contamination(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _running_pool_hub(tmp_path, monkeypatch, max_warm=3, max_concurrent=2) as (cfg, state, ctl):
        client = await _connect_ws(cfg)
        try:
            (ctl / "hold_A").write_text("1")
            (ctl / "hold_B").write_text("1")

            # Launch chat A and chat B concurrently
            await client.send(_chat_msg("Run TAG:alpha HOLD:A USE_DELTAS", new_conversation=True))
            await client.send(_chat_msg("Run TAG:beta HOLD:B USE_DELTAS", new_conversation=True))

            # Both fake agy processes MUST be simultaneously inside their turn holds!
            await wait_until(
                lambda: (ctl / "entered_A").exists() and (ctl / "entered_B").exists(),
                timeout=8.0,
                desc="both concurrent turns entered hold",
            )

            pid_a = int((ctl / "entered_A").read_text())
            pid_b = int((ctl / "entered_B").read_text())
            assert pid_a != pid_b, "concurrent chats must run on distinct agy processes"

            started = client.matching(lambda e: e.get("type") == "chat_started")
            assert len(started) == 2
            chat_a, chat_b = started[0]["chat_id"], started[1]["chat_id"]
            turn_a, turn_b = started[0]["turn_id"], started[1]["turn_id"]
            assert chat_a != chat_b and turn_a != turn_b

            # Both turns are tracked simultaneously in runner_pool, chat_store, and telemetry
            assert state.runner_pool.active_turn_count() == 2
            assert state.runner_pool.is_chat_running(chat_a)
            assert state.runner_pool.is_chat_running(chat_b)
            assert set(state.telemetry._active_turns) == {turn_a, turn_b}
            assert state.chat_store.is_chat_streaming(chat_a)
            assert state.chat_store.is_chat_streaming(chat_b)

            # Distinct secret session tokens mapped to distinct per-chat policy scopes
            tok_a = state.runner_pool.client_session_for_chat(chat_a)
            tok_b = state.runner_pool.client_session_for_chat(chat_b)
            assert tok_a and tok_b and tok_a != tok_b
            assert state.resolve_policy_source_key("mcp", tok_a) == f"sidepanel:{chat_a}"
            assert state.resolve_policy_source_key("mcp", tok_b) == f"sidepanel:{chat_b}"

            # Release chat B first, then chat A (out-of-order completion!)
            (ctl / "hold_B").unlink()
            res_b = await client.wait_for(
                lambda e: e.get("type") == "chat_result" and e.get("chat_id") == chat_b,
                desc="chat B finished",
            )
            assert state.runner_pool.is_chat_running(chat_a)
            assert not state.runner_pool.is_chat_running(chat_b)
            assert turn_a in state.telemetry._active_turns
            assert turn_b not in state.telemetry._active_turns

            (ctl / "hold_A").unlink()
            res_a = await client.wait_for(
                lambda e: e.get("type") == "chat_result" and e.get("chat_id") == chat_a,
                desc="chat A finished",
            )
            assert state.runner_pool.active_turn_count() == 0
            assert state.telemetry._active_turns == {}
            assert res_a["conversation_id"] != res_b["conversation_id"]

            # Flush chats.json and verify ZERO cross-contamination of deltas, tool steps, or conv IDs
            await state.chat_store.aflush()
            disk = json.loads((cfg.runtime_dir / "chats.json").read_text(encoding="utf-8"))
            by_id = {c["id"]: c for c in disk["chats"]}
            rec_a, rec_b = by_id[chat_a], by_id[chat_b]

            asst_a = next(m for m in rec_a["messages"] if m["role"] == "assistant")
            asst_b = next(m for m in rec_b["messages"] if m["role"] == "assistant")
            assert asst_a["text"] == "alpha:chunk1|alpha:chunk2"
            assert asst_b["text"] == "beta:chunk1|beta:chunk2"
            assert [s["parameters"] for s in asst_a["steps"]] == [{"tag": "alpha"}]
            assert [s["parameters"] for s in asst_b["steps"]] == [{"tag": "beta"}]

            # Telemetry recorded two distinct turn summaries with independent tool counts
            sessions = _read_jsonl(cfg.logs_dir / "sessions.ndjson")
            by_turn = {s["turn_id"]: s for s in sessions}
            assert set(by_turn) == {turn_a, turn_b}
            assert by_turn[turn_a]["tool_calls"] == 1
            assert by_turn[turn_b]["tool_calls"] == 1
            assert by_turn[turn_a]["status"] == "SUCCESS"
            assert by_turn[turn_b]["status"] == "SUCCESS"
        finally:
            (ctl / "hold_A").unlink(missing_ok=True)
            (ctl / "hold_B").unlink(missing_ok=True)
            await client.close()


# ---------------------------------------------------------------------------------------------
# Test 2: Warm PID reuse across chat switching, LRU eviction of idle workers, and idle TTL reap
# ---------------------------------------------------------------------------------------------


@pytest.mark.integration
async def test_2_warm_pool_reuses_pids_on_chat_switch_evicts_lru_idle_and_reaps_ttl(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _running_pool_hub(tmp_path, monkeypatch, max_warm=2, max_concurrent=2) as (cfg, state, ctl):
        client = await _connect_ws(cfg)
        try:
            # Start chat A and chat B (fills max_warm=2)
            s0 = len(client.events)
            await client.send(_chat_msg("Turn A1 TAG:a1", new_conversation=True))
            r_a1 = await client.wait_for(lambda e: e.get("type") == "chat_result", start=s0, desc="A1")
            chat_a, conv_a = r_a1["chat_id"], r_a1["conversation_id"]

            s1 = len(client.events)
            await client.send(_chat_msg("Turn B1 TAG:b1", new_conversation=True))
            r_b1 = await client.wait_for(lambda e: e.get("type") == "chat_result", start=s1, desc="B1")
            chat_b, conv_b = r_b1["chat_id"], r_b1["conversation_id"]

            spawns_after_ab = _read_jsonl(ctl / "spawns.jsonl")
            assert len(spawns_after_ab) == 2
            pid_a = state.runner_pool.runner_for_chat(chat_a)._proc.pid
            pid_b = state.runner_pool.runner_for_chat(chat_b)._proc.pid
            assert pid_a != pid_b

            # Switch back to chat A -> 0ms reuse of pid_a (no new spawn!)
            s2 = len(client.events)
            await client.send(_chat_msg("Turn A2 TAG:a2", chat_id=chat_a, resume_conversation_id=conv_a))
            r_a2 = await client.wait_for(lambda e: e.get("type") == "chat_result", start=s2, desc="A2")
            assert f"pid={pid_a}" in r_a2["response"]

            # Switch back to chat B -> 0ms reuse of pid_b (no new spawn!)
            s3 = len(client.events)
            await client.send(_chat_msg("Turn B2 TAG:b2", chat_id=chat_b, resume_conversation_id=conv_b))
            r_b2 = await client.wait_for(lambda e: e.get("type") == "chat_result", start=s3, desc="B2")
            assert f"pid={pid_b}" in r_b2["response"]

            # Switch back to chat A once more so chat B is now the LRU idle worker
            s4 = len(client.events)
            await client.send(_chat_msg("Turn A3 TAG:a3", chat_id=chat_a, resume_conversation_id=conv_a))
            r_a3 = await client.wait_for(lambda e: e.get("type") == "chat_result", start=s4, desc="A3")
            assert f"pid={pid_a}" in r_a3["response"]
            assert len(_read_jsonl(ctl / "spawns.jsonl")) == 2, "switching between warm A and B must spawn 0 times"

            # Now start chat C while chat A is busy: chat B (LRU idle) MUST be evicted, chat A untouched!
            (ctl / "hold_A4").write_text("1")
            s5 = len(client.events)
            await client.send(_chat_msg("Turn A4 TAG:a4 HOLD:A4", chat_id=chat_a, resume_conversation_id=conv_a))
            await wait_until(lambda: (ctl / "entered_A4").exists(), desc="A4 running")

            s6 = len(client.events)
            await client.send(_chat_msg("Turn C1 TAG:c1", new_conversation=True))
            r_c1 = await client.wait_for(
                lambda e: e.get("type") == "chat_result" and e.get("chat_id") != chat_a,
                start=s6,
                desc="C1",
            )
            chat_c = r_c1["chat_id"]

            # chat B was evicted (its proc exited); chat A is still running on pid_a; chat C is warm
            assert state.runner_pool.runner_for_chat(chat_b) is None
            assert state.runner_pool.runner_for_chat(chat_a)._proc.pid == pid_a
            assert state.runner_pool.runner_for_chat(chat_c) is not None
            assert len(_read_jsonl(ctl / "spawns.jsonl")) == 3

            # reap_idle with future timestamp reaps idle chat C but NEVER kills busy chat A!
            future_now = state.runner_pool._slots[chat_c].last_used + state.runner_pool.idle_ttl_s + 5.0
            reaped = await state.runner_pool.reap_idle(now=future_now)
            assert reaped == 1
            assert state.runner_pool.runner_for_chat(chat_c) is None
            assert state.runner_pool.is_chat_running(chat_a)

            (ctl / "hold_A4").unlink()
            await client.wait_for(
                lambda e: e.get("type") == "chat_result" and e.get("chat_id") == chat_a,
                start=s5,
                desc="A4 finished",
            )
        finally:
            (ctl / "hold_A4").unlink(missing_ok=True)
            await client.close()


# ---------------------------------------------------------------------------------------------
# Test 3: Scoped cancel (by turn_id & chat_id) aborts ONLY chat_A + its IPC; chat_B finishes
# ---------------------------------------------------------------------------------------------


class _ReleasableExtension:
    """Extension WebSocket that holds tool_invoke calls by tool name until explicitly released."""

    def __init__(self, ws: ControlSigningSocket) -> None:
        self.ws = ws
        self.held: dict[str, str] = {}
        self.task = asyncio.create_task(self._loop())

    async def _reply(self, rid: str, result: dict[str, Any]) -> None:
        await self.ws.send(
            json.dumps(
                {"type": "tool_result", "request_id": rid, "ok": True, "result": result, "current_url": PAGE}
            )
        )

    async def release(self, tool: str) -> None:
        rid = self.held.pop(tool)
        await self._reply(rid, {"ok": True, "tool": tool, "url": PAGE})

    async def _loop(self) -> None:
        async for raw in self.ws:
            msg = json.loads(raw)
            if msg.get("type") != "tool_invoke":
                continue
            tool, rid = msg["tool"], msg["request_id"]
            if tool == "__internal_get_tab_url":
                await self._reply(rid, {"id": 7, "url": PAGE})
            else:
                self.held[tool] = rid

    async def close(self) -> None:
        self.task.cancel()
        await asyncio.gather(self.task, return_exceptions=True)
        await self.ws.close()


async def _connect_releasable_extension(cfg: HubConfig) -> _ReleasableExtension:
    ws = await websockets.connect(f"ws://{cfg.host}:{cfg.port}/ws/extension", origin=VALID_ORIGIN)
    ch = json.loads(await ws.recv())
    cid = "bg:wave3-ext"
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
    while json.loads(await asyncio.wait_for(signed.recv(), timeout=5.0)).get("type") != "history_updated":
        pass
    await signed.send(json.dumps({"type": "tab_state_sync", "tabs": {"7": PAGE}, "active_tab_id": 7}))
    return _ReleasableExtension(signed)


@pytest.mark.integration
@pytest.mark.parametrize("cancel_by", ["turn_id", "chat_id"])
async def test_3_scoped_cancel_stops_only_target_chat_and_its_ipc_while_sibling_finishes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cancel_by: str
) -> None:
    async with _running_pool_hub(tmp_path, monkeypatch, max_warm=3, max_concurrent=2) as (cfg, state, ctl):
        ext = await _connect_releasable_extension(cfg)
        ipc_a = await _RawIpc.open(cfg)
        ipc_b = await _RawIpc.open(cfg)
        try:
            ui_events: list[dict[str, Any]] = []
            orig_broadcast = state.broadcast_to_ui

            async def _spy(payload: dict[str, Any]) -> None:
                ui_events.append(payload)
                await orig_broadcast(payload)

            state.broadcast_to_ui = _spy  # type: ignore[method-assign]

            (ctl / "hold_CA").write_text("1")
            (ctl / "hold_CB").write_text("1")

            await ext.ws.send(json.dumps(_chat_msg("Task A TAG:ca HOLD:CA", new_conversation=True)))
            await ext.ws.send(json.dumps(_chat_msg("Task B TAG:cb HOLD:CB", new_conversation=True)))

            await wait_until(
                lambda: (ctl / "entered_CA").exists() and (ctl / "entered_CB").exists(),
                timeout=8.0,
                desc="both turns entered hold",
            )
            started = [e for e in ui_events if e.get("type") == "chat_started"]
            assert len(started) == 2
            chat_a, turn_a = started[0]["chat_id"], started[0]["turn_id"]
            chat_b, turn_b = started[1]["chat_id"], started[1]["turn_id"]

            tok_a = state.runner_pool.client_session_for_chat(chat_a)
            tok_b = state.runner_pool.client_session_for_chat(chat_b)
            assert tok_a and tok_b and tok_a != tok_b

            # Both workers issue an in-flight IPC tool call held at the extension
            rid_a = await ipc_a.send("browser_get_page_text", {}, client_session=tok_a)
            rid_b = await ipc_b.send("browser_read_console", {}, client_session=tok_b)
            await wait_until(
                lambda: "browser_get_page_text" in ext.held and "browser_read_console" in ext.held,
                timeout=5.0,
                desc="both IPC calls held",
            )

            # Cancel ONLY chat A (either by turn_id or by chat_id)
            cancel_start = len(ui_events)
            cancel_msg = (
                {"type": "chat_cancel", "turn_id": turn_a}
                if cancel_by == "turn_id"
                else {"type": "chat_cancel", "chat_id": chat_a}
            )
            await ext.ws.send(json.dumps(cancel_msg))

            # chat A's IPC call is aborted immediately; chat A emits chat_canceled
            resp_a = await ipc_a.reply(rid_a, timeout=2.5)
            assert resp_a["ok"] is False and resp_a.get("aborted") is True
            assert "stopped" in resp_a["error"].lower()

            await wait_until(
                lambda: any(
                    e.get("type") == "chat_canceled" and e.get("chat_id") == chat_a
                    for e in ui_events[cancel_start:]
                ),
                timeout=4.0,
                desc="chat A canceled",
            )

            # chat B and chat B's IPC call MUST remain completely alive!
            await asyncio.sleep(0.2)
            assert state.runner_pool.is_chat_running(chat_b)
            assert not state.runner_pool.is_chat_running(chat_a)
            assert rid_b not in ipc_b.replies

            # Release chat B's IPC call and chat B's turn -> both succeed cleanly
            await ext.release("browser_read_console")
            resp_b = await ipc_b.reply(rid_b, timeout=2.5)
            assert resp_b["ok"] is True

            (ctl / "hold_CB").unlink()
            await wait_until(
                lambda: any(
                    e.get("type") == "chat_result" and e.get("chat_id") == chat_b
                    for e in ui_events[cancel_start:]
                ),
                timeout=5.0,
                desc="chat B finished cleanly",
            )
            assert not any(
                e.get("type") == "chat_canceled" and e.get("chat_id") == chat_b
                for e in ui_events[cancel_start:]
            )
        finally:
            (ctl / "hold_CA").unlink(missing_ok=True)
            (ctl / "hold_CB").unlink(missing_ok=True)
            await ipc_a.close()
            await ipc_b.close()
            await ext.close()


@pytest.mark.integration
async def test_3b_delete_chat_cancels_and_evicts_only_deleted_chat_not_sibling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _running_pool_hub(tmp_path, monkeypatch, max_warm=3, max_concurrent=2) as (cfg, state, ctl):
        client = await _connect_ws(cfg)
        try:
            (ctl / "hold_DA").write_text("1")
            (ctl / "hold_DB").write_text("1")
            await client.send(_chat_msg("Del A TAG:da HOLD:DA", new_conversation=True, active_tab_id=101))
            await client.send(_chat_msg("Keep B TAG:db HOLD:DB", new_conversation=True, active_tab_id=202))
            await wait_until(
                lambda: (ctl / "entered_DA").exists() and (ctl / "entered_DB").exists(),
                timeout=8.0,
                desc="both turns entered hold",
            )
            started = client.matching(lambda e: e.get("type") == "chat_started")
            chat_a, chat_b = started[0]["chat_id"], started[1]["chat_id"]
            assert state._chat_tab_ids[chat_a] == 101
            assert state._chat_tab_ids[chat_b] == 202

            # Delete chat A while chat B keeps running
            mark = len(client.events)
            await client.send({"type": "delete_chat", "chatId": chat_a})
            await client.wait_for(
                lambda e: e.get("type") == "chat_canceled" and e.get("chat_id") == chat_a,
                start=mark,
                desc="deleted chat A canceled",
            )
            await wait_until(lambda: state.runner_pool.runner_for_chat(chat_a) is None, desc="chat A evicted")
            assert chat_a not in state._chat_tab_ids
            assert state._chat_tab_ids[chat_b] == 202
            assert state.runner_pool.is_chat_running(chat_b)

            (ctl / "hold_DB").unlink()
            res_b = await client.wait_for(
                lambda e: e.get("type") == "chat_result" and e.get("chat_id") == chat_b,
                start=mark,
                desc="chat B finished",
            )
            assert "db:final" in res_b["response"]
        finally:
            (ctl / "hold_DA").unlink(missing_ok=True)
            (ctl / "hold_DB").unlink(missing_ok=True)
            await client.close()


# ---------------------------------------------------------------------------------------------
# Test 4: Per-chat policy isolation (mode inheritance, taint/grant isolation, anti-forgery)
# ---------------------------------------------------------------------------------------------


@pytest.mark.unit
def test_4_per_chat_sidepanel_policy_isolation_and_mode_inheritance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pol = BrowserPolicy(mode=PermissionMode.BALANCED, terminal_mode=PermissionMode.UNATTENDED)
    tok_a = "sidepanel-secret-chat-A"
    tok_b = "sidepanel-secret-chat-B"
    sessions = {
        tok_a: sidepanel_chat_source_key("chat_A"),
        tok_b: sidepanel_chat_source_key("chat_B"),
    }

    sk_a = policy_source_key("mcp", tok_a, sidepanel_sessions=sessions)
    sk_b = policy_source_key("mcp", tok_b, sidepanel_sessions=sessions)
    assert sk_a == "sidepanel:chat_A"
    assert sk_b == "sidepanel:chat_B"
    # Mapping passed directly via sidepanel_session also works
    assert policy_source_key("mcp", tok_a, sidepanel_session=sessions) == "sidepanel:chat_A"
    # Legacy string sidepanel_session stays 100% backwards compatible
    assert policy_source_key("mcp", tok_a, sidepanel_session=tok_a) == SIDEPANEL_SOURCE_KEY

    # Verified per-chat scopes inherit Side Panel mode (NOT terminal_mode)
    assert is_sidepanel_source(SIDEPANEL_SOURCE_KEY) is True
    assert is_sidepanel_source(sk_a) is True
    assert is_sidepanel_source(sk_b) is True
    assert pol.effective_mode(sk_a) == PermissionMode.BALANCED
    assert pol.effective_mode(sk_b) == PermissionMode.BALANCED
    assert pol.mode_for("mcp:terminal-cli") == PermissionMode.UNATTENDED

    # Unverified callers CANNOT spoof a verified per-chat sidepanel key or escape terminal_mode
    assert is_sidepanel_source("sidepanel:anonymous") is False
    assert is_sidepanel_source("sidepanel:not-the-secret") is False
    forged = policy_source_key("sidepanel", "chat_A", sidepanel_sessions=sessions)
    assert forged != sk_a
    assert is_sidepanel_source(forged) is False
    assert pol.effective_mode(forged) == PermissionMode.UNATTENDED

    # Taint on chat_A (sensitive + untrusted read) triggers lethal-trifecta ASK on chat_A,
    # while chat_B remains completely untainted and allowed in BALANCED mode
    pol.record_content_read("https://mail.google.com/mail/u/0/#inbox", source_key=sk_a)
    pol.record_content_read("https://untrusted-blog.example.org/post", source_key=sk_a)
    assert pol.source_state(sk_a).is_tainted() is True
    assert pol.source_state(sk_b).is_tainted() is False

    ev_a = pol.evaluate(
        "browser_click_ref", {"ref_id": "r1"}, current_url="https://app.example.com/", source_key=sk_a
    )
    ev_b = pol.evaluate(
        "browser_click_ref", {"ref_id": "r1"}, current_url="https://app.example.com/", source_key=sk_b
    )
    assert ev_a.decision == PolicyDecision.ASK and "Lethal-trifecta" in ev_a.reason
    assert ev_b.decision == PolicyDecision.ALLOW

    # Session grants on chat_A never leak into chat_B
    strict_pol = BrowserPolicy(mode=PermissionMode.STRICT, terminal_mode=PermissionMode.UNATTENDED)
    strict_pol.source_state(sk_a).session_allowed_hosts.add("shop.example.com")
    assert (
        strict_pol.evaluate(
            "browser_click_ref", {"ref_id": "r1"}, current_url="https://shop.example.com/", source_key=sk_a
        ).decision
        == PolicyDecision.ALLOW
    )
    assert (
        strict_pol.evaluate(
            "browser_click_ref", {"ref_id": "r1"}, current_url="https://shop.example.com/", source_key=sk_b
        ).decision
        == PolicyDecision.ASK
    )

    # Resetting chat_A's taint leaves chat_B's taint untouched
    pol.record_content_read("https://mail.google.com/mail/u/0/", source_key=sk_b)
    assert pol.source_state(sk_b).is_tainted() is True
    pol.reset_source(sk_a)
    assert pol.source_state(sk_a).is_tainted() is False
    assert pol.source_state(sk_b).is_tainted() is True

    # HubState.resolve_policy_source_key integrates seamlessly with AgyRunnerPool sessions
    cfg = HubConfig(config_dir=tmp_path / "conf", runtime_dir=tmp_path / "run")
    state = HubState(cfg)
    state.apply_policy_update(PolicyUpdateMsg(mode="strict", terminal_mode="unattended"))
    state.runner_pool.session_to_source_key["tok-a"] = "sidepanel:chat_A"
    state.runner_pool.session_to_source_key["tok-b"] = "sidepanel:chat_B"
    assert state.resolve_policy_source_key("mcp", "tok-a") == "sidepanel:chat_A"
    assert state.resolve_policy_source_key("mcp", "tok-b") == "sidepanel:chat_B"
    assert state.policy.effective_mode("sidepanel:chat_A") == PermissionMode.STRICT
    assert state.policy.effective_mode("sidepanel:chat_B") == PermissionMode.STRICT
    assert state.policy.effective_mode("mcp:cli") == PermissionMode.UNATTENDED


# ---------------------------------------------------------------------------------------------
# Test 5: Busy admission rules (same-chat double send, max_concurrent, scheduled_task flags)
# ---------------------------------------------------------------------------------------------


@pytest.mark.integration
async def test_5_busy_refusals_and_allow_concurrent_scheduled_task(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _running_pool_hub(tmp_path, monkeypatch, max_warm=3, max_concurrent=2) as (cfg, state, ctl):
        client = await _connect_ws(cfg)
        try:
            (ctl / "hold_U1").write_text("1")
            await client.send(_chat_msg("User turn 1 TAG:u1 HOLD:U1", new_conversation=True))
            started1 = await client.wait_for(lambda e: e.get("type") == "chat_started", desc="U1 started")
            await wait_until(lambda: (ctl / "entered_U1").exists(), desc="U1 held")
            chat1, turn1 = started1["chat_id"], started1["turn_id"]

            # 5a. Same-chat double send -> rejected_busy=True
            mark = len(client.events)
            await client.send(_chat_msg("Double send same chat", chat_id=chat1))
            busy_same = await client.wait_for(
                lambda e: e.get("type") == "chat_error" and e.get("rejected_busy") is True,
                start=mark,
                desc="same chat busy",
            )
            assert busy_same["rejected_chat_id"] == chat1
            assert busy_same["running_turn_id"] == turn1

            # 5b. Non-concurrent scheduled_task while user turn runs -> rejected_busy=True (B4/E2!)
            mark = len(client.events)
            await client.send(
                _chat_msg("Digest ping", new_conversation=True, scheduled_task="Digest", allow_concurrent=False)
            )
            busy_sched = await client.wait_for(
                lambda e: e.get("type") == "chat_error" and e.get("rejected_busy") is True,
                start=mark,
                desc="scheduled busy",
            )
            assert busy_sched["scheduled_task"] == "Digest"
            assert busy_sched["running_turn_id"] == turn1

            # 5c. scheduled_task with allow_concurrent=True -> ADMITTED concurrently!
            (ctl / "hold_S1").write_text("1")
            mark = len(client.events)
            await client.send(
                _chat_msg(
                    "Concurrent digest TAG:sched1 HOLD:S1",
                    new_conversation=True,
                    scheduled_task="DigestParallel",
                    allow_concurrent=True,
                )
            )
            started_sched = await client.wait_for(
                lambda e: e.get("type") == "chat_started", start=mark, desc="concurrent sched started"
            )
            await wait_until(lambda: (ctl / "entered_S1").exists(), desc="S1 held")
            assert started_sched["scheduled_task"] == "DigestParallel"
            assert state.runner_pool.active_turn_count() == 2

            # 5d. Third concurrent chat exceeds max_concurrent=2 -> rejected_busy=True
            mark = len(client.events)
            await client.send(_chat_msg("Third chat rejected", new_conversation=True))
            busy_cap = await client.wait_for(
                lambda e: e.get("type") == "chat_error" and e.get("rejected_busy") is True,
                start=mark,
                desc="capacity busy",
            )
            assert len(busy_cap.get("running_turns") or []) == 2

            # Release both and let them finish cleanly
            (ctl / "hold_S1").unlink()
            (ctl / "hold_U1").unlink()
            await client.wait_for(
                lambda e: e.get("type") == "chat_result" and e.get("chat_id") == started_sched["chat_id"],
                desc="S1 finished",
            )
            await client.wait_for(
                lambda e: e.get("type") == "chat_result" and e.get("chat_id") == chat1,
                desc="U1 finished",
            )
        finally:
            (ctl / "hold_U1").unlink(missing_ok=True)
            (ctl / "hold_S1").unlink(missing_ok=True)
            await client.close()


# ---------------------------------------------------------------------------------------------
# Test 6: AuthOkMsg exposes running_turns + max_concurrent_turns with backwards compatibility
# ---------------------------------------------------------------------------------------------


@pytest.mark.integration
async def test_6_auth_ok_reports_running_turns_and_backwards_compatible_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _running_pool_hub(tmp_path, monkeypatch, max_warm=3, max_concurrent=2) as (cfg, state, ctl):
        # Idle connection: running_turns=[], turn_running=False
        c_idle = await _connect_ws(cfg, client_id="bg:idle-check")
        try:
            assert c_idle.auth_ok["turn_running"] is False
            assert c_idle.auth_ok["active_turn_id"] is None
            assert c_idle.auth_ok["running_turns"] == []
            assert c_idle.auth_ok["max_concurrent_turns"] == 2

            (ctl / "hold_AO1").write_text("1")
            (ctl / "hold_AO2").write_text("1")
            await c_idle.send(_chat_msg("Turn one TAG:ao1 HOLD:AO1", new_conversation=True))
            await c_idle.send(_chat_msg("Turn two TAG:ao2 HOLD:AO2", new_conversation=True))
            await wait_until(
                lambda: (ctl / "entered_AO1").exists() and (ctl / "entered_AO2").exists(),
                timeout=8.0,
                desc="both turns active",
            )
            started = c_idle.matching(lambda e: e.get("type") == "chat_started")
            assert len(started) == 2
            expected_turns = {(s["turn_id"], s["chat_id"]) for s in started}

            # P1-3: Unprivileged `client:sidepanel-reconnect` (`role="client"`) gets empty turn metadata,
            # while the Hub's running_turns snapshot (sent to key-verified extension) reports both turns.
            from hub.ws_handler import _running_turns

            c_reconnect = await _connect_ws(cfg, client_id="client:sidepanel-reconnect")
            try:
                ok = c_reconnect.auth_ok
                assert ok["turn_running"] is False
                assert ok["running_turns"] == []
                assert ok["max_concurrent_turns"] == 2
            finally:
                await c_reconnect.close()

            running = _running_turns(state)
            assert len(running) == 2
            assert running[0]["turn_id"] in {s["turn_id"] for s in started}
            assert state.chat_store.active_chat_id in {s["chat_id"] for s in started}
            reported = {(t["turn_id"], t["chat_id"]) for t in running}
            assert reported == expected_turns

            (ctl / "hold_AO1").unlink()
            (ctl / "hold_AO2").unlink()
            await c_idle.wait_for(lambda e: e.get("type") == "chat_result", count=2, desc="both finished")
        finally:
            (ctl / "hold_AO1").unlink(missing_ok=True)
            (ctl / "hold_AO2").unlink(missing_ok=True)
            await c_idle.close()


# ---------------------------------------------------------------------------------------------
# Unit sanity tests for ChatStore & SessionTelemetryLogger concurrent buffers
# ---------------------------------------------------------------------------------------------


@pytest.mark.unit
def test_chat_store_and_telemetry_concurrent_unit_invariants(tmp_path: Path) -> None:
    store = ChatStore(runtime_dir=tmp_path / "run")
    rec_a = store.record_user_message(prompt="Hello A", new_conversation=True)
    rec_b = store.record_user_message(prompt="Hello B", new_conversation=True)
    cid_a, cid_b = rec_a["id"], rec_b["id"]

    # Backwards-compatible _streaming_chat_id mirrors the latest active chat
    assert store._streaming_chat_id == cid_b

    # Interleaved deltas, tool steps, and conversation bindings stay strictly isolated
    store.bind_conversation_id("conv-A", chat_id=cid_a)
    store.bind_conversation_id("conv-B", chat_id=cid_b)
    store.record_delta("A1-", chat_id=cid_a)
    store.record_delta("B1-", chat_id=cid_b)
    store.record_tool_step({"tool_name": "browser_read_page", "step_index": 1, "state": "DONE"}, chat_id=cid_a)
    store.record_delta("A2", chat_id=cid_a)
    store.record_delta("B2", chat_id=cid_b)
    store.record_tool_step({"tool_name": "browser_scroll", "step_index": 1, "state": "DONE"}, chat_id=cid_b)

    assert store.record_canceled_partial(chat_id=cid_a) is True
    assert store.record_assistant_result("", conversation_id="conv-B", chat_id=cid_b) is True

    a_msgs = store.get_chat(cid_a)["messages"]
    b_msgs = store.get_chat(cid_b)["messages"]
    assert a_msgs[-1]["text"] == "A1-A2\n\n_(Paused)_"
    assert [s["tool_name"] for s in a_msgs[-1]["steps"]] == ["browser_read_page"]
    assert b_msgs[-1]["text"] == "B1-B2"
    assert [s["tool_name"] for s in b_msgs[-1]["steps"]] == ["browser_scroll"]

    # Telemetry concurrent turns with explicit turn_id
    tel = SessionTelemetryLogger(logs_dir=tmp_path / "logs")
    t1 = tel.start_turn(prompt="p1", model="m1", policy_mode="strict", turn_id="t_1")
    t2 = tel.start_turn(prompt="p2", model="m2", policy_mode="strict", turn_id="t_2")
    assert tel._active_turn is not None and tel._active_turn.turn_id == t2
    assert set(tel._active_turns) == {t1, t2}

    tel.record_tool_event(
        source="sidepanel", tool="browser_read_page", origin="a.example", decision="allowed",
        ok=True, duration_ms=10, url_cache_hit=True, turn_id=t1,
    )
    tel.record_tool_event(
        source="sidepanel", tool="browser_scroll", origin="b.example", decision="allowed",
        ok=True, duration_ms=20, url_cache_hit=False, turn_id=t2,
    )
    tel.record_agent_event({"type": "chat_result", "turn_id": t1, "conversation_id": "conv-A", "status": "SUCCESS"})
    assert set(tel._active_turns) == {t2}
    tel.record_agent_event({"type": "chat_result", "turn_id": t2, "conversation_id": "conv-B", "status": "SUCCESS"})
    assert tel._active_turns == {} and tel._active_turn is None

    by_tid = {s["turn_id"]: s for s in _read_jsonl(tel.sessions_index_path)}
    assert by_tid[t1]["url_cache_hits"] == 1 and by_tid[t1]["url_cache_misses"] == 0
    assert by_tid[t2]["url_cache_hits"] == 0 and by_tid[t2]["url_cache_misses"] == 1
