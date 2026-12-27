"""Hub regressions for the side-panel turn lifecycle: prewarm (N1, C4), cancel (C6), busy refusal (B4)
and scheduled turns (E2).

A real Hub runs on a free loopback port with a private config/runtime dir, and the real
AgyStreamRunner drives a fake `agy` subprocess. The fake logs every spawn and prompt, can hold its
`init` (like real agy's 10-13 s start) and can hold a turn open until the test releases it.
"""

from __future__ import annotations

import asyncio
import json
import os
import secrets
from pathlib import Path
from typing import Any

import pytest
import uvicorn
import websockets

from hub.config import HubConfig
from hub.security import compute_hmac_proof
from hub.server import create_app
from tests._helpers import free_port, wait_until

VALID_EXT_ID = "abcdefghijklmnopabcdefghijklmnop"
VALID_ORIGIN = f"chrome-extension://{VALID_EXT_ID}"
HOLD = "HOLD_TURN_MARKER"
pytestmark = pytest.mark.integration

FAKE_AGY = r'''#!/usr/bin/env python3
import json, select, signal, sys, time
from pathlib import Path
CTL = Path(__CTL__)
args = sys.argv[1:]
if args[:1] == ["models"] or (len(args) >= 2 and args[0].startswith("--app_data_dir=") and args[1] == "models"):
    print("gemini-4-neon-low\tGemini 4 Neon (Low)")
    print("claude-opus-5-5-high\tClaude Opus 5.5 (High)")
    sys.exit(0)
model = args[args.index("--model") + 1] if "--model" in args else ""
passed = args[args.index("--conversation") + 1] if "--conversation" in args else None
seq_file = CTL / "seq"
seq = (int(seq_file.read_text()) if seq_file.exists() else 0) + 1
seq_file.write_text(str(seq))
conv = passed or f"conv-{seq}"

def log(ev):
    with open(CTL / "agy_log.jsonl", "a") as f:
        f.write(json.dumps(ev) + "\n")

signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
log({"event": "spawn", "seq": seq, "passed": passed, "model": model})
early_stdin = False
while (CTL / f"init_gate_{seq}").exists():
    if select.select([sys.stdin], [], [], 0)[0]:
        early_stdin = True
    time.sleep(0.02)
if select.select([sys.stdin], [], [], 0)[0]:
    early_stdin = True
log({"event": "pre_init_stdin_check", "seq": seq, "early_stdin": early_stdin})
if early_stdin and (CTL / "fail_on_early_stdin").exists():
    print("error: failed to start conversation: backend returned an empty conversation id", file=sys.stderr, flush=True)
    sys.exit(1)
print(json.dumps({"event": "init", "conversation_id": conv, "init": {"model": model, "tools": []}}), flush=True)
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    prompt = json.loads(line).get("message", {}).get("content", "")
    log({"event": "prompt", "seq": seq, "conv": conv, "tail": prompt[-120:]})
    if "HOLD_TURN_MARKER" in prompt:
        while (CTL / "hold").exists():
            time.sleep(0.02)
    print(json.dumps({"event": "result", "result": {"conversation_id": conv, "status": "SUCCESS", "response": f"reply conv={conv}"}}), flush=True)
'''

PAST_CHAT = {
    "id": "chat_hist_1",
    "title": "Existing History Chat",
    "conversationId": "hist-conv-42",
    "host": "",
    "createdAt": 1700000000000,
    "updatedAt": 1700000000000,
    "messages": [
        {"role": "user", "text": "Old hist prompt", "ts": 1700000000000},
        {"role": "assistant", "text": "Old hist reply", "ts": 1700000001000},
    ],
}


class Client:
    """Extension WebSocket client that keeps every event the Hub sends."""

    def __init__(self, ws: Any) -> None:
        self.ws = ws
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

    def of(self, type_: str, start: int = 0) -> list[dict[str, Any]]:
        return [e for e in self.events[start:] if e.get("type") == type_]

    async def wait(self, type_: str, start: int = 0, count: int = 1, timeout: float = 8.0) -> dict[str, Any]:
        await wait_until(lambda: len(self.of(type_, start)) >= count, timeout=timeout, desc=type_)
        return self.of(type_, start)[count - 1]

    async def close(self) -> None:
        await self.ws.close()
        self._task.cancel()


@pytest.fixture
async def hub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    ctl = tmp_path / "agyctl"
    ctl.mkdir()
    fake = tmp_path / "fake_agy.py"
    fake.write_text(FAKE_AGY.replace("__CTL__", repr(str(ctl))), encoding="utf-8")
    os.chmod(fake, 0o700)
    cfg = HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        allowed_extension_ids=(VALID_EXT_ID,),
        allow_unpacked_extension_origin=False,
        agy_binary=str(fake),
    )
    cfg.runtime_dir.mkdir(parents=True, exist_ok=True)
    (cfg.runtime_dir / "chats.json").write_text(
        json.dumps({"version": 1, "active_chat_id": None, "deleted_conversation_ids": [], "chats": [PAST_CHAT]}),
        encoding="utf-8",
    )
    monkeypatch.setenv("AGY_CHROME_CONFIG_DIR", str(cfg.config_dir))
    monkeypatch.setenv("AGY_CHROME_RUNTIME_DIR", str(cfg.runtime_dir))
    monkeypatch.setenv("AGY_CHROME_SOCKET", str(cfg.socket_path))
    app, state = create_app(cfg)
    server = uvicorn.Server(uvicorn.Config(app, host=cfg.host, port=cfg.port, log_level="warning"))
    task = asyncio.create_task(server.serve())
    await wait_until(lambda: server.started, timeout=5.0, desc="hub started")
    try:
        yield cfg, state, ctl
    finally:
        server.should_exit = True
        await task


async def _connect(cfg: HubConfig) -> Client:
    ws = await websockets.connect(f"ws://{cfg.host}:{cfg.port}/ws/extension", origin=VALID_ORIGIN)
    challenge = json.loads(await ws.recv())
    client_id = "bg:test-turn-lifecycle"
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
    while json.loads(await asyncio.wait_for(ws.recv(), 5))["type"] != "history_updated":
        pass
    return Client(ws)


def _log(ctl: Path) -> list[dict[str, Any]]:
    path = ctl / "agy_log.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _spawns(ctl: Path) -> list[dict[str, Any]]:
    return [e for e in _log(ctl) if e["event"] == "spawn"]


def _prompts(ctl: Path) -> list[dict[str, Any]]:
    return [e for e in _log(ctl) if e["event"] == "prompt"]


def _send(prompt: str, **extra: Any) -> dict[str, Any]:
    return {"type": "chat_send", "prompt": prompt, "display_prompt": prompt, "model": "gemini-4-neon-low", **extra}


def _stored_conv(cfg: HubConfig, chat_id: str) -> str | None:
    data = json.loads((cfg.runtime_dir / "chats.json").read_text(encoding="utf-8"))
    return next(c for c in data["chats"] if c["id"] == chat_id).get("conversationId")


async def test_n1_prewarm_init_is_marked_and_never_moves_a_past_chat_to_its_conversation(hub) -> None:
    """N1: the panel reopens on a past chat, the old prewarm (no chat) starts an empty conversation,
    and its init arrives while the follow-up for the past chat is being admitted. That init used to
    go out with prewarm=false and was bound to the past chat (chats.json moved to the new conversation)."""
    cfg, state, ctl = hub
    client = await _connect(cfg)
    try:
        (ctl / "init_gate_1").write_text("hold")
        await client.send({"type": "prewarm_agent", "model": "gemini-4-neon-low"})
        await wait_until(lambda: len(_spawns(ctl)) == 1, desc="prewarm spawned")
        # The follow-up for the past chat is being admitted: the Hub has stored its message
        state.chat_store.record_user_message(prompt="Follow-up", chat_id=PAST_CHAT["id"])
        assert state.chat_store._streaming_chat_id == PAST_CHAT["id"]
        (ctl / "init_gate_1").unlink()
        init = await client.wait("chat_init")
        await state.chat_store.aflush()
        assert _stored_conv(cfg, PAST_CHAT["id"]) == "hist-conv-42"
        assert state.chat_store.get_chat(PAST_CHAT["id"])["conversationId"] == "hist-conv-42"
        assert init["prewarm"] is True, init
        assert init["conversation_id"] == "conv-1"
        assert "chat_id" not in init
    finally:
        state.chat_store.clear_in_flight()
        await client.close()


async def test_n1_c4_prewarm_for_the_shown_past_chat_resumes_it_and_the_follow_up_reuses_it(hub) -> None:
    cfg, state, ctl = hub
    client = await _connect(cfg)
    try:
        # The panel reopened on the past chat: its prewarm names the chat
        await client.send({"type": "prewarm_agent", "chat_id": PAST_CHAT["id"], "model": "gemini-4-neon-low"})
        init = await client.wait("chat_init")
        assert init["prewarm"] is True and init["conversation_id"] == "hist-conv-42"
        assert _spawns(ctl)[0]["passed"] == "hist-conv-42"
        start = len(client.events)
        await client.send(_send("Follow-up in past chat", chat_id=PAST_CHAT["id"], resume_conversation_id="hist-conv-42"))
        res = await client.wait("chat_result", start)
        assert res["conversation_id"] == "hist-conv-42" and res["chat_id"] == PAST_CHAT["id"]
        assert len(_spawns(ctl)) == 1, _spawns(ctl)  # the warm process ran the follow-up
        await state.chat_store.aflush()
        assert _stored_conv(cfg, PAST_CHAT["id"]) == "hist-conv-42"
        # Unknown chats and deleted conversations are never resumed by a prewarm
        from hub.ws_handler import _prewarm_conversation

        assert _prewarm_conversation(state, "chat_unknown") is None
        assert _prewarm_conversation(state, None) is None
        state.chat_store.deleted_conversation_ids.add("hist-conv-42")
        assert _prewarm_conversation(state, PAST_CHAT["id"]) is None
    finally:
        await client.close()


@pytest.mark.parametrize("prompt_before_init", [False, True])
async def test_c4_fresh_prewarm_is_used_by_a_new_chats_first_prompt(hub, prompt_before_init: bool) -> None:
    cfg, state, ctl = hub
    client = await _connect(cfg)
    try:
        if prompt_before_init:
            (ctl / "init_gate_1").write_text("hold")
        await client.send({"type": "prewarm_agent", "chat_id": None, "model": "gemini-4-neon-low"})
        await wait_until(lambda: len(_spawns(ctl)) == 1, desc="prewarm spawned")
        if not prompt_before_init:
            pre = await client.wait("chat_init")
            assert pre["prewarm"] is True and "chat_id" not in pre
        start = len(client.events)
        await client.send(_send("First prompt of a new chat", new_conversation=True, chat_id=None))
        started = await client.wait("chat_started", start)
        if prompt_before_init:
            (ctl / "init_gate_1").unlink()
        res = await client.wait("chat_result", start)
        assert len(_spawns(ctl)) == 1, _spawns(ctl)
        assert _prompts(ctl)[0]["seq"] == 1
        # The chat learns the warm process's conversation from an init that names the chat
        bound = [e for e in client.of("chat_init", start) if e.get("chat_id") == started["chat_id"]]
        assert bound and bound[-1]["conversation_id"] == "conv-1" and bound[-1]["prewarm"] is False
        assert res["conversation_id"] == "conv-1"
        await state.chat_store.aflush()
        assert _stored_conv(cfg, started["chat_id"]) == "conv-1"
        # The past chat was not touched
        assert _stored_conv(cfg, PAST_CHAT["id"]) == "hist-conv-42"
    finally:
        await client.close()


async def test_c4_a_send_for_another_conversation_never_uses_the_fresh_prewarm(hub) -> None:
    cfg, state, ctl = hub
    client = await _connect(cfg)
    try:
        await client.send({"type": "prewarm_agent", "model": "gemini-4-neon-low"})
        await client.wait("chat_init")
        start = len(client.events)
        await client.send(_send("Follow-up", chat_id=PAST_CHAT["id"], resume_conversation_id="hist-conv-42"))
        res = await client.wait("chat_result", start)
        assert res["conversation_id"] == "hist-conv-42"
        assert [s["passed"] for s in _spawns(ctl)] == [None, "hist-conv-42"]
    finally:
        await client.close()


@pytest.mark.parametrize("prewarm_names_chat", [True, False])
async def test_c4_follow_up_after_stop_resumes_the_stopped_conversation(hub, prewarm_names_chat: bool) -> None:
    """After Stop the panel reconnects and prewarms; a follow-up sent before that process's init
    used to run in the prewarm's brand-new conversation."""
    cfg, state, ctl = hub
    client = await _connect(cfg)
    try:
        await client.send(_send("Initial turn", new_conversation=True, chat_id=None))
        res1 = await client.wait("chat_result")
        conv1, chat1 = res1["conversation_id"], res1["chat_id"]
        (ctl / "hold").write_text("hold")
        start = len(client.events)
        await client.send(_send(f"Long turn {HOLD}", chat_id=chat1, resume_conversation_id=conv1))
        started = await client.wait("chat_started", start)
        await wait_until(lambda: any(HOLD in p["tail"] for p in _prompts(ctl)), desc="long turn running")
        await client.send({"type": "chat_cancel", "turn_id": started["turn_id"]})
        await client.wait("chat_canceled", start)
        (ctl / "hold").unlink()
        n = len(_spawns(ctl))
        (ctl / f"init_gate_{n + 1}").write_text("hold")
        prewarm = {"type": "prewarm_agent", "model": "gemini-4-neon-low"}
        if prewarm_names_chat:
            prewarm["chat_id"] = chat1
        await client.send(prewarm)
        await wait_until(lambda: len(_spawns(ctl)) == n + 1, desc="post-stop prewarm spawned")
        start = len(client.events)
        await client.send(_send("Follow-up after stop", chat_id=chat1, resume_conversation_id=conv1))
        await client.wait("chat_started", start)
        await asyncio.sleep(0.2)
        (ctl / f"init_gate_{n + 1}").unlink()
        res = await client.wait("chat_result", start)
        assert res["conversation_id"] == conv1, res
        follow = next(p for p in _prompts(ctl) if "Follow-up after stop" in p["tail"])
        assert follow["conv"] == conv1
        if prewarm_names_chat:
            # The warm process resumed the stopped conversation and ran the follow-up
            assert _spawns(ctl)[n]["passed"] == conv1 and follow["seq"] == n + 1
        await state.chat_store.aflush()
        assert _stored_conv(cfg, chat1) == conv1
    finally:
        await client.close()


async def test_c6_duplicate_late_and_idle_cancels_change_nothing(hub) -> None:
    cfg, state, ctl = hub
    client = await _connect(cfg)
    try:
        (ctl / "hold").write_text("hold")
        await client.send(_send(f"Running task {HOLD}", new_conversation=True, chat_id=None))
        started = await client.wait("chat_started")
        await wait_until(lambda: len(_prompts(ctl)) == 1, desc="turn running")
        start = len(client.events)
        # New Chat used to send two cancels; the second stopped nothing but still said "Turn stopped"
        await client.send({"type": "chat_cancel", "turn_id": started["turn_id"]})
        await client.send({"type": "chat_cancel", "turn_id": started["turn_id"]})
        await client.send({"type": "clear_chat"})
        await client.wait("chat_cancel_ignored", start)
        await asyncio.sleep(0.3)
        canceled = client.of("chat_canceled", start)
        assert len(canceled) == 1, canceled
        assert canceled[0]["turn_id"] == started["turn_id"] and canceled[0]["chat_id"] == started["chat_id"]
        ignored = client.of("chat_cancel_ignored", start)
        assert len(ignored) == 1 and ignored[0]["turn_running"] is False
        (ctl / "hold").unlink()

        # A late cancel for an old turn does not stop a newer turn
        (ctl / "hold").write_text("hold")
        start = len(client.events)
        await client.send(_send(f"Newer turn {HOLD}", new_conversation=True, chat_id=None))
        newer = await client.wait("chat_started", start)
        await wait_until(lambda: any("Newer turn" in p["tail"] for p in _prompts(ctl)), desc="newer turn running")
        await client.send({"type": "chat_cancel", "turn_id": started["turn_id"]})
        ign = await client.wait("chat_cancel_ignored", start)
        assert ign["turn_running"] is True and ign["running_turn_id"] == newer["turn_id"]
        assert state.agent_runner.is_running_turn
        assert not client.of("chat_canceled", start)
        (ctl / "hold").unlink()
        await client.wait("chat_result", start)

        # An idle cancel keeps the warm agy process
        proc = state.agent_runner._proc
        assert proc is not None and proc.returncode is None
        start = len(client.events)
        await client.send({"type": "chat_cancel"})
        await client.wait("chat_cancel_ignored", start)
        assert state.agent_runner._proc is proc and proc.returncode is None
        assert not client.of("chat_canceled", start)
    finally:
        await client.close()


async def test_b4_e2_busy_refusal_names_the_refused_send_and_scheduled_turns_are_tagged(hub) -> None:
    cfg, state, ctl = hub
    client = await _connect(cfg)
    try:
        (ctl / "hold").write_text("hold")
        await client.send(_send(f"Long user turn {HOLD}", new_conversation=True, chat_id=None))
        running = await client.wait("chat_started")
        await wait_until(lambda: len(_prompts(ctl)) == 1, desc="turn running")
        start = len(client.events)
        await client.send(_send("Scheduled ping", new_conversation=True, chat_id=None, scheduled_task="Digest"))
        busy = await client.wait("chat_error", start)
        assert busy["rejected_busy"] is True
        assert busy["scheduled_task"] == "Digest"
        assert busy["running_turn_id"] == running["turn_id"]
        assert busy["running_chat_id"] == running["chat_id"]
        assert state.agent_runner.is_running_turn
        (ctl / "hold").unlink()
        await client.wait("chat_result", start)

        # E2: a scheduled turn runs in its own chat and every event of it says so
        start = len(client.events)
        await client.send(_send("Scheduled ping", new_conversation=True, chat_id=None, scheduled_task="Digest"))
        res = await client.wait("chat_result", start)
        turn_events = [e for e in client.events[start:] if e.get("type") in ("chat_started", "chat_init", "chat_result")]
        assert turn_events and all(e.get("scheduled_task") == "Digest" for e in turn_events), turn_events
        assert res["chat_id"] not in (running["chat_id"], PAST_CHAT["id"])
        # The next normal turn is not tagged
        start = len(client.events)
        await client.send(_send("Normal follow-up", chat_id=running["chat_id"]))
        res2 = await client.wait("chat_result", start)
        assert "scheduled_task" not in res2
    finally:
        await client.close()


async def test_cold_start_waits_for_init_before_writing_stdin(hub) -> None:
    """Cold-start turns must wait for agy's init event before writing user JSON to stdin.

    Real `agy --input-format stream-json` aborts with `failed to start conversation: backend
    returned an empty conversation id` if a prompt hits stdin before `init` completes.
    """
    cfg, state, ctl = hub
    client = await _connect(cfg)
    try:
        (ctl / "fail_on_early_stdin").write_text("1")
        (ctl / "init_gate_1").write_text("hold")
        start = len(client.events)
        await client.send(_send("Cold start prompt", new_conversation=True, chat_id=None))
        started = await client.wait("chat_started", start)
        await wait_until(lambda: len(_spawns(ctl)) == 1, desc="cold-start agy spawned")
        await asyncio.sleep(0.15)
        assert _prompts(ctl) == [], "stdin must not be written before agy emits init"
        (ctl / "init_gate_1").unlink()
        res = await client.wait("chat_result", start)
        assert res["status"] == "SUCCESS"
        assert res["chat_id"] == started["chat_id"]
        assert res["conversation_id"] == "conv-1"
        checks = [e for e in _log(ctl) if e["event"] == "pre_init_stdin_check"]
        assert checks and checks[-1]["early_stdin"] is False, checks
    finally:
        await client.close()


async def test_cancel_while_waiting_for_cold_start_init_stops_immediately(hub) -> None:
    """Canceling while waiting for cold-start init interrupts startup without waiting or emitting chat_error."""
    cfg, state, ctl = hub
    client = await _connect(cfg)
    try:
        (ctl / "init_gate_1").write_text("hold")
        start = len(client.events)
        await client.send(_send("Slow cold start", new_conversation=True, chat_id=None))
        started = await client.wait("chat_started", start)
        await wait_until(lambda: len(_spawns(ctl)) == 1, desc="cold-start agy spawned")
        await client.send({"type": "chat_cancel", "turn_id": started["turn_id"]})
        canceled = await client.wait("chat_canceled", start, timeout=3.0)
        assert canceled["turn_id"] == started["turn_id"]
        assert not state.agent_runner.is_running_turn
        await asyncio.sleep(0.15)
        assert client.of("chat_error", start) == []
    finally:
        if (ctl / "init_gate_1").exists():
            (ctl / "init_gate_1").unlink()
        await client.close()
