"""N2: each side-panel turn's agy init time is counted once.

A turn's `init_ms` is written in its `agy_init` event and copied into its summary (the `turn_end`
event and sessions.ndjson). The copies are marked with the source (`init_ms_source`,
`init_event_ts`, same `turn_id`), so a reader can count each turn once. A turn that reused an agy
that had already started (follow-up, reused prewarm) has no init time.

A real Hub runs real turns through the real AgyStreamRunner and a fake `agy` with known init delays.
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
from hub.telemetry import SessionTelemetryLogger
from tests._helpers import free_port, wait_until

pytestmark = pytest.mark.integration

EXT_ID = "abcdefghijklmnopabcdefghijklmnop"
ORIGIN = f"chrome-extension://{EXT_ID}"
INIT_DELAYS = {1: 0.30, 2: 0.50, 3: 0.20}  # agy start time of each fake agy process, by spawn order

FAKE_AGY = r'''#!/usr/bin/env python3
import json, signal, sys, time
from pathlib import Path
CTL = Path(__CTL__)
args = sys.argv[1:]
if args[:1] == ["models"] or (len(args) >= 2 and args[0].startswith("--app_data_dir=") and args[1] == "models"):
    print("gemini-4-neon-low\tGemini 4 Neon (Low)")
    sys.exit(0)
model = args[args.index("--model") + 1] if "--model" in args else ""
passed = args[args.index("--conversation") + 1] if "--conversation" in args else None
seq_file = CTL / "seq"
seq = (int(seq_file.read_text()) if seq_file.exists() else 0) + 1
seq_file.write_text(str(seq))
conv = passed or f"conv-{seq}"
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
delay_file = CTL / f"init_delay_{seq}"
time.sleep(float(delay_file.read_text()) if delay_file.exists() else 0.0)
print(json.dumps({"event": "init", "conversation_id": conv, "init": {"model": model, "tools": []}}), flush=True)
for line in sys.stdin:
    if not line.strip():
        continue
    print(json.dumps({"event": "result", "result": {"conversation_id": conv, "status": "SUCCESS", "response": "ok", "duration_seconds": 0.01}}), flush=True)
'''


class _Client:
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

    def of(self, type_: str, start: int) -> list[dict[str, Any]]:
        return [e for e in self.events[start:] if e.get("type") == type_]

    async def send_and_wait(self, payload: dict[str, Any], type_: str) -> dict[str, Any]:
        start = len(self.events)
        await self.ws.send(json.dumps(payload))
        await wait_until(lambda: self.of(type_, start), timeout=10.0, desc=type_)
        return self.of(type_, start)[0]

    async def close(self) -> None:
        await self.ws.close()
        self._task.cancel()


def _send(prompt: str, **extra: Any) -> dict[str, Any]:
    return {"type": "chat_send", "prompt": prompt, "display_prompt": prompt, "model": "gemini-4-neon-low", **extra}


def _ndjson(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


async def test_real_turns_count_each_agy_init_time_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ctl = tmp_path / "agyctl"
    ctl.mkdir()
    for seq, delay in INIT_DELAYS.items():
        (ctl / f"init_delay_{seq}").write_text(str(delay))
    fake = tmp_path / "fake_agy.py"
    fake.write_text(FAKE_AGY.replace("__CTL__", repr(str(ctl))), encoding="utf-8")
    os.chmod(fake, 0o700)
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
    server = uvicorn.Server(uvicorn.Config(app, host=cfg.host, port=cfg.port, log_level="warning"))
    server_task = asyncio.create_task(server.serve())
    await wait_until(lambda: server.started, timeout=5.0, desc="hub started")
    try:
        ws = await websockets.connect(f"ws://{cfg.host}:{cfg.port}/ws/extension", origin=ORIGIN)
        ch = json.loads(await ws.recv())
        cid = "bg:test-n2"
        await ws.send(
            json.dumps(
                {
                    "type": "auth_response",
                    "nonce": ch["nonce"],
                    "client_nonce": secrets.token_hex(24),
                    "client_id": cid,
                    "proof": compute_hmac_proof(cfg.load_token(), ch["nonce"], cid),
                    "control_claim": secrets.token_hex(32),
                }
            )
        )
        while json.loads(await asyncio.wait_for(ws.recv(), 5))["type"] != "history_updated":
            pass
        client = _Client(ws)
        try:
            # 1: new chat, agy starts (0.30 s)
            r1 = await client.send_and_wait(_send("turn one", new_conversation=True, chat_id=None), "chat_result")
            # 2: follow-up, same agy, no init
            await client.send_and_wait(
                _send("turn two", chat_id=r1["chat_id"], resume_conversation_id=r1["conversation_id"]), "chat_result"
            )
            # 3: new chat, agy restarts (0.50 s)
            await client.send_and_wait(_send("turn three", new_conversation=True, chat_id=None), "chat_result")
            # 4: the panel reopens: prewarm starts agy (0.20 s) before the turn, the new chat reuses it
            await state.agent_runner.stop()
            pre = await client.send_and_wait({"type": "prewarm_agent", "chat_id": None, "model": "gemini-4-neon-low"}, "chat_init")
            assert pre["prewarm"] is True
            await client.send_and_wait(_send("turn four", new_conversation=True, chat_id=None), "chat_result")
        finally:
            await client.close()
    finally:
        server.should_exit = True
        await server_task

    logs = cfg.runtime_dir / "logs"
    events = [ev for f in sorted(logs.glob("events-*.ndjson")) for ev in _ndjson(f)]
    sessions = _ndjson(logs / "sessions.ndjson")
    turn_ids = [e["turn_id"] for e in events if e["event"] == "turn_start"]
    assert len(turn_ids) == len(set(turn_ids)) == 4
    t1, t2, t3, t4 = turn_ids

    # The source: one agy_init with a measured init_ms per turn whose agy started during the turn
    inits = [e for e in events if e["event"] == "agy_init"]
    measured = {e["turn_id"]: e for e in inits if e["init_ms"] is not None}
    assert set(measured) == {t1, t3}
    assert len([e for e in inits if e["init_ms"] is not None]) == 2
    assert INIT_DELAYS[1] * 1000 <= measured[t1]["init_ms"] < 5000
    assert INIT_DELAYS[2] * 1000 <= measured[t3]["init_ms"] < 5000
    prewarm_init = next(e for e in inits if e.get("prewarm"))
    assert prewarm_init["turn_id"] is None and prewarm_init["init_ms"] is None
    reused_init = next(e for e in inits if e.get("reused_prewarm"))
    assert reused_init["turn_id"] == t4 and reused_init["init_ms"] is None  # its agy started before the turn

    # The copies: one summary per turn in each place, each marked with the record it copies
    turn_ends = [e for e in events if e["event"] == "turn_end"]
    assert [s["turn_id"] for s in sessions] == [e["turn_id"] for e in turn_ends] == turn_ids
    for summary in turn_ends + sessions:
        src = measured.get(summary["turn_id"])
        if src is None:
            assert summary["init_ms"] is None and summary["init_ms_source"] is None
            assert summary["init_event_ts"] is None
        else:
            assert summary["init_ms"] == src["init_ms"]
            assert summary["init_ms_source"] == "agy_init"
            assert summary["init_event_ts"] == src["ts"]

    # A reader that collects every init_ms and keys it by the record it came from counts each turn once
    def source_key(rec: dict[str, Any]) -> tuple[str, int]:
        if rec.get("init_ms_source") == "agy_init":
            return rec["turn_id"], rec["init_event_ts"]
        assert rec.get("event") == "agy_init"
        return rec["turn_id"], rec["ts"]

    every = [r for r in events + sessions if isinstance(r.get("init_ms"), int)]
    assert len(every) == 6  # 2 turns x (agy_init + turn_end + sessions.ndjson)
    per_turn = {source_key(r): r["init_ms"] for r in every}
    assert sorted(per_turn.values()) == sorted(e["init_ms"] for e in measured.values())

    # The Hub's own timing statistics count each turn once, live and after a restart
    for tel in (state.telemetry, SessionTelemetryLogger(logs_dir=logs)):
        snap = tel.get_diagnostics_snapshot()
        assert snap["summary"]["total_turns"] == 4
        assert [t["turn_id"] for t in snap["recent_turns"]] == list(reversed(turn_ids))
        walls = [t["wall_ms"] for t in snap["recent_turns"]]
        assert snap["summary"]["avg_turn_ms"] == int(sum(walls) / len(walls))
