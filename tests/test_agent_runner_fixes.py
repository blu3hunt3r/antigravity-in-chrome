"""Hub regressions for the side-panel agy runner, found by the agy end-to-end smoke test (wave 4).

A2   prewarm race: agy's init read while _ensure_process() awaited the environment notices went out
     with prewarm=false, and prewarm() then reset the conversation id to None (N1, C4)
A3   the side-panel agy could read the system temp areas (/tmp, /var/tmp, /dev/shm, TMPDIR), which
     real agy 1.5.23 reads without asking under request-review; no deny may cover an allowed path
A8   STOP (the in-page HUD Stop) while no turn runs posted "Turn stopped. Send a follow-up ..."
A10  agy 1.5.23 auto-denies a tool under request-review, ends the turn with an empty reply and says
     why only on stderr: the chat stayed blank and nothing was saved

The Hub tests run a real Hub on a free loopback port with private dirs, and the real AgyStreamRunner
drives a fake agy that prints exactly what agy 1.5.23 printed in the smoke test.
"""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
import uvicorn

import hub.agent_runner as agent_runner_mod
from hub.agent_runner import (
    EMPTY_REPLY_TEXT,
    AgyStreamRunner,
    _parse_soft_deny,
    _soft_deny_reply_text,
    _system_temp_dirs,
)
from hub.config import HubConfig
from hub.server import HubState, create_app
from tests._helpers import free_port, wait_until
from tests.test_ipc_stop_reply import EXT_ID, STOP_ERROR, _connect_extension, _RawIpc
from tests.test_turn_lifecycle import PAST_CHAT, Client, _connect, _send, _stored_conv

pytestmark = pytest.mark.integration

# The exact stderr line agy 1.5.23 wrote when it auto-denied read_file under request-review
# (wt/AGY_SMOKE/notes/hub/run/logs/events-2026-12-04.ndjson, event agy_stderr)
AGY_SOFT_DENY_STDERR = (
    'jetski: no output produced — a tool required the "read_file" permission that headless mode cannot '
    "prompt for, so it was auto-denied. Add an allow-rule under permissions.allow in settings.json "
    "(e.g. read_file(<target>)). Alternatively, re-run with --dangerously-skip-permissions to auto-approve all tools."
)
READ_FILE_LINE = (
    "No reply: agy blocked its `read_file` tool. That tool needs approval, and the side panel cannot "
    "approve agy's own tools."
)
RAW_STDERR_BITS = ("jetski", "dangerously", "permissions.allow", "headless mode")

FAKE_AGY = r'''#!/usr/bin/env python3
import json, signal, sys, time
from pathlib import Path
CTL = Path(__CTL__)
STDERR_LINE = __STDERR__
args = sys.argv[1:]
if args[:1] == ["models"] or (len(args) >= 2 and args[0].startswith("--app_data_dir=") and args[1] == "models"):
    print("gemini-4-neon-low\tGemini 4 Neon (Low)")
    sys.exit(0)
passed = args[args.index("--conversation") + 1] if "--conversation" in args else None
seq_file = CTL / "seq"
seq = (int(seq_file.read_text()) if seq_file.exists() else 0) + 1
seq_file.write_text(str(seq))
conv = passed or f"conv-{seq}"
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
with open(CTL / "spawns.jsonl", "a") as f:
    f.write(json.dumps({"seq": seq, "passed": passed}) + "\n")
if (CTL / "stderr_at_start").exists():
    print(STDERR_LINE, file=sys.stderr, flush=True)
print(json.dumps({"event": "init", "conversation_id": conv, "init": {"model": "m", "tools": []}}), flush=True)
(CTL / f"init_sent_{seq}").write_text("1")

def step(i, **kw):
    print(json.dumps({"event": "step_update", "step_update": {"conversation_id": conv, "step_index": i, **kw}}), flush=True)

def result(text):
    print(json.dumps({"event": "result", "result": {"conversation_id": conv, "status": "SUCCESS", "response": text}}), flush=True)

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    prompt = json.loads(line).get("message", {}).get("content", "")
    with open(CTL / "prompts.jsonl", "a") as f:
        f.write(json.dumps({"seq": seq, "tail": prompt[-80:]}) + "\n")
    if "MK_HOLD" in prompt:
        while (CTL / "hold").exists():
            time.sleep(0.02)
    if "MK_NARRATE" in prompt:
        step(1, step_type="agent_response", state="RUNNING", text_delta="Let me read that file.")
    if "MK_SOFTDENY" in prompt:
        step(2, step_type="tool", tool_name="read_file", state="DONE",
             tool_info={"name": "read_file", "parameters": {"Path": "/home/u/outside.txt"}, "error": None})
        if "MK_LATE" not in prompt:
            print(STDERR_LINE, file=sys.stderr, flush=True)
        result("")
        if "MK_LATE" in prompt:
            time.sleep(0.15)
            print(STDERR_LINE, file=sys.stderr, flush=True)
    elif "MK_EMPTY" in prompt:
        result("")
    else:
        result(f"reply conv={conv}")
'''


def _write_fake_agy(tmp_path: Path) -> tuple[Path, Path]:
    ctl = tmp_path / "agyctl"
    ctl.mkdir()
    fake = tmp_path / "fake_agy.py"
    fake.write_text(
        FAKE_AGY.replace("__CTL__", repr(str(ctl))).replace("__STDERR__", repr(AGY_SOFT_DENY_STDERR)),
        encoding="utf-8",
    )
    os.chmod(fake, 0o700)
    return fake, ctl


def _spawns(ctl: Path) -> list[dict[str, Any]]:
    path = ctl / "spawns.jsonl"
    return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []


def _prompts(ctl: Path) -> list[dict[str, Any]]:
    path = ctl / "prompts.jsonl"
    return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []


# Environment problems, so _ensure_process() has notices to send before it returns
NOTICE_STATUS = {
    "browser_tools": {"registered": False, "problem": "not_registered", "detail": "test"},
    "terminal_sandbox": {"available": False, "reason": "AppArmor", "source": "kernel"},
    "tool_permission": {"pinned": "request-review", "inherited": None, "effective": "request-review", "set_by": "hub"},
}


@asynccontextmanager
async def _hub(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, past_chat: bool = False
) -> AsyncIterator[tuple[HubConfig, HubState, Path, list[dict[str, Any]]]]:
    fake, ctl = _write_fake_agy(tmp_path)
    cfg = HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        allowed_extension_ids=(EXT_ID,),
        allow_unpacked_extension_origin=False,
        approval_timeout_seconds=60.0,
        tool_timeout_seconds=60.0,
        agy_binary=str(fake),
    )
    if past_chat:
        cfg.runtime_dir.mkdir(parents=True, exist_ok=True)
        (cfg.runtime_dir / "chats.json").write_text(
            json.dumps({"version": 1, "active_chat_id": None, "deleted_conversation_ids": [], "chats": [PAST_CHAT]}),
            encoding="utf-8",
        )
    monkeypatch.setenv("AGY_CHROME_CONFIG_DIR", str(cfg.config_dir))
    monkeypatch.setenv("AGY_CHROME_RUNTIME_DIR", str(cfg.runtime_dir))
    monkeypatch.setenv("AGY_CHROME_SOCKET", str(cfg.socket_path))
    app, state = create_app(cfg)
    state.agent_runner.environment_check = lambda: {}
    ui_events: list[dict[str, Any]] = []
    orig_broadcast = state.broadcast_to_ui

    async def _spy(payload: dict[str, Any]) -> None:
        ui_events.append(payload)
        await orig_broadcast(payload)

    state.broadcast_to_ui = _spy  # type: ignore[method-assign]
    server = uvicorn.Server(uvicorn.Config(app, host=cfg.host, port=cfg.port, log_level="warning"))
    task = asyncio.create_task(server.serve())
    await wait_until(lambda: server.started, timeout=5.0, desc="hub started")
    try:
        yield cfg, state, ctl, ui_events
    finally:
        await state.agent_runner.stop()
        server.should_exit = True
        await task


def _gate_notices_on_init(runner: AgyStreamRunner, ctl: Path, seq: int = 1) -> None:
    """Hold each agent_notice until the fake agy has printed its init, so the init is there to be
    read while _ensure_process() still awaits the notices (the A2 race)."""
    orig = runner.on_event

    async def gated(ev: dict[str, Any]) -> None:
        if ev.get("type") == "agent_notice":
            await wait_until(lambda: (ctl / f"init_sent_{seq}").exists(), timeout=5.0, desc="agy printed init")
            await asyncio.sleep(0.1)  # give a running reader every chance to read it
        await orig(ev)

    runner.on_event = gated  # type: ignore[method-assign]


# --- A2: prewarm race ---------------------------------------------------------------------------


@pytest.mark.parametrize("resume", [None, "hist-conv-42"])
async def test_a2_init_emitted_during_the_notice_await_is_a_prewarm_init_and_keeps_its_conversation(
    tmp_path: Path, resume: str | None
) -> None:
    fake, ctl = _write_fake_agy(tmp_path)
    cfg = HubConfig(config_dir=tmp_path / "conf", runtime_dir=tmp_path / "run", agy_binary=str(fake))
    events: list[dict[str, Any]] = []

    async def on_event(ev: dict[str, Any]) -> None:
        events.append(ev)

    runner = AgyStreamRunner(cfg, on_event=on_event)
    runner.environment_check = lambda: NOTICE_STATUS
    _gate_notices_on_init(runner, ctl)
    try:
        await runner.prewarm(model="gemini-4-neon-low", resume_conversation_id=resume)
        await wait_until(lambda: any(e["type"] == "chat_init" for e in events), desc="chat_init")
        notices = [e for e in events if e["type"] == "agent_notice"]
        inits = [e for e in events if e["type"] == "chat_init"]
        assert notices, "the race needs notices"
        assert len(inits) == 1
        expected_conv = resume or "conv-1"
        assert inits[0]["prewarm"] is True, inits
        assert inits[0]["conversation_id"] == expected_conv
        assert "chat_id" not in inits[0]
        # The conversation id agy reported is kept, never reset to None
        assert runner.conversation_id == expected_conv
        assert runner._prewarming is True
        assert runner._fresh_proc is (resume is None)
        assert runner._sent_instructions_in_conv is (resume is not None)
        assert _spawns(ctl)[0]["passed"] == resume
    finally:
        await runner.stop()


async def test_a2_n1_c4_racy_prewarm_never_moves_a_past_chat_and_a_new_chat_reuses_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _hub(tmp_path, monkeypatch, past_chat=True) as (cfg, state, ctl, _ui):
        runner = state.agent_runner
        runner.environment_check = lambda: NOTICE_STATUS
        _gate_notices_on_init(runner, ctl)
        client: Client = await _connect(cfg)
        try:
            # A follow-up for the past chat is being admitted while the prewarm's init arrives (N1)
            state.chat_store.record_user_message(prompt="Follow-up", chat_id=PAST_CHAT["id"])
            await client.send({"type": "prewarm_agent", "model": "gemini-4-neon-low"})
            init = await client.wait("chat_init")
            assert init["prewarm"] is True, init
            assert init["conversation_id"] == "conv-1" and "chat_id" not in init
            await client.wait("agent_notice")  # the race needed the notices
            await state.chat_store.aflush()
            assert _stored_conv(cfg, PAST_CHAT["id"]) == "hist-conv-42"
            state.chat_store.clear_in_flight()

            # The fresh prewarm still knows its conversation, so a new chat's first prompt uses it
            # and the chat is bound to it by an init that names the chat (C4)
            runner.environment_check = lambda: {}
            start = len(client.events)
            await client.send(_send("First prompt of a new chat", new_conversation=True, chat_id=None))
            started = await client.wait("chat_started", start)
            res = await client.wait("chat_result", start)
            assert len(_spawns(ctl)) == 1, _spawns(ctl)
            bound = [e for e in client.of("chat_init", start) if e.get("chat_id") == started["chat_id"]]
            assert bound and bound[-1]["conversation_id"] == "conv-1" and bound[-1]["reused_prewarm"] is True
            assert res["conversation_id"] == "conv-1"
            await state.chat_store.aflush()
            assert _stored_conv(cfg, started["chat_id"]) == "conv-1"
            assert _stored_conv(cfg, PAST_CHAT["id"]) == "hist-conv-42"
        finally:
            await client.close()


# --- A3: temp areas in the side-panel agy's settings ----------------------------------------------


def _settings(runner: AgyStreamRunner, resume: str | None = None) -> dict[str, Any]:
    path = runner._write_locked_settings(resume_conversation_id=resume)
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    finally:
        path.unlink(missing_ok=True)


def _targets(rules: list[str]) -> list[str]:
    return [r[len("read_file(") : -1] for r in rules if r.startswith("read_file(") and r.endswith(")")]


def _covered(deny: list[str], path: Path | str) -> bool:
    p = os.path.normpath(str(path))
    return any(p == d or p.startswith(d.rstrip("/") + "/") for d in deny)


def _assert_no_allowed_path_denied(data: dict[str, Any], cfg: HubConfig) -> None:
    deny = _targets(data["permissions"]["deny"])
    allowed = _targets(data["permissions"]["allow"]) + [str(cfg.agent_cwd)]
    for path in allowed:
        assert not _covered(deny, path), f"{path} is allowed but a deny covers it"
        assert not _covered(deny, os.path.join(path, "inner.json")), f"files in {path} are denied"


async def _noop(_ev: dict[str, Any]) -> None:
    pass


def test_a3_default_temp_areas_and_tmpdir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    assert agent_runner_mod.SYSTEM_TEMP_DIRS == ("/tmp", "/var/tmp", "/dev/shm")
    monkeypatch.delenv("TMPDIR", raising=False)
    base = _system_temp_dirs()
    assert {"/tmp", "/var/tmp", "/dev/shm"} <= set(base)
    monkeypatch.setenv("TMPDIR", str(tmp_path / "envtmp") + "/")
    assert str(tmp_path / "envtmp") in _system_temp_dirs()
    monkeypatch.setenv("TMPDIR", "relative/tmp")  # not a path agy could use: ignored
    assert _system_temp_dirs() == base
    monkeypatch.setenv("TMPDIR", "/")  # never deny the whole disk
    assert "/" not in _system_temp_dirs()


def test_a3_temp_areas_are_denied_when_no_allowed_path_is_inside(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    fakes = [tmp_path / name for name in ("tmp", "var_tmp", "dev_shm", "env_tmp")]
    for d in fakes:
        d.mkdir()
    monkeypatch.setattr(agent_runner_mod, "SYSTEM_TEMP_DIRS", tuple(str(d) for d in fakes[:3]))
    monkeypatch.setenv("TMPDIR", str(fakes[3]))
    cfg = HubConfig(config_dir=tmp_path / "hub" / "conf", runtime_dir=tmp_path / "hub" / "run")
    data = _settings(AgyStreamRunner(cfg, _noop))
    for d in fakes:
        assert f"read_file({d})" in data["permissions"]["deny"]
        assert _covered(_targets(data["permissions"]["deny"]), d / "other_app_secret.txt")
    assert data["toolPermission"] == "request-review"
    _assert_no_allowed_path_denied(data, cfg)


def test_a3_real_tmp_is_denied_around_a_runtime_dir_inside_it(tmp_path: Path) -> None:
    """The Hub's runtime dir is in the real /tmp here (pytest's tmp_path): its screenshots stay
    readable, other files in /tmp do not."""
    temp_root = next((d for d in _system_temp_dirs() if _covered([d], tmp_path)), None)
    if temp_root is None:
        pytest.skip("tmp_path is not inside a system temp area")
    other = tmp_path / "other_app_secret.txt"
    other.write_text("OTHER_APP_SECRET")
    cfg = HubConfig(config_dir=tmp_path / "conf", runtime_dir=tmp_path / "run")
    data = _settings(AgyStreamRunner(cfg, _noop))
    deny = _targets(data["permissions"]["deny"])
    assert temp_root not in deny  # it holds the screenshots dir: denied entry by entry instead
    assert _covered(deny, other)
    assert _covered(deny, cfg.runtime_dir / "chats.json")
    assert _covered(deny, cfg.config_dir / "hub_token")
    _assert_no_allowed_path_denied(data, cfg)


def test_a3_allowed_paths_inside_temp_areas_stay_readable(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """HOME (agy's MCP schemas and brain/), the project (plugin dir) and the Hub runtime dir
    (screenshots) all inside temp areas: none is denied, everything else there still is."""
    fake_tmp, fake_var_tmp, fake_shm = (tmp_path / n for n in ("tmp", "var_tmp", "dev_shm"))
    home = fake_tmp / "home"
    agy = home / ".gemini" / "antigravity-chrome"
    personal_agy = home / ".gemini" / "antigravity-cli"
    for d in (agy / "mcp" / "antigravity-chrome", agy / "brain" / "this-chat", agy / "brain" / "other-chat",
              personal_agy / "conversations", home / ".ssh", fake_var_tmp / "hub",
              fake_shm / "proj" / ".agents" / "plugins" / "antigravity-chrome"):
        d.mkdir(parents=True)
    others = [fake_tmp / "other_app.txt", home / "notes.txt", agy / "history.jsonl", fake_var_tmp / "x.sock",
              fake_var_tmp / "hub" / "stray.txt", fake_shm / "shm_blob", fake_shm / "proj" / "secret.env"]
    for f in others:
        f.write_text("secret")
    monkeypatch.setattr(agent_runner_mod, "SYSTEM_TEMP_DIRS", (str(fake_tmp), str(fake_var_tmp), str(fake_shm)))
    monkeypatch.delenv("TMPDIR", raising=False)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("AGY_DATA_DIR", raising=False)
    monkeypatch.delenv("AGY_CHROME_APP_DATA_DIR", raising=False)
    monkeypatch.setattr(agent_runner_mod, "PROJECT_ROOT", fake_shm / "proj")
    cfg = HubConfig(config_dir=fake_var_tmp / "hub" / "conf", runtime_dir=fake_var_tmp / "hub" / "run")
    for resume in (None, "this-chat"):
        data = _settings(AgyStreamRunner(cfg, _noop), resume)
        deny = _targets(data["permissions"]["deny"])
        _assert_no_allowed_path_denied(data, cfg)
        for root in (fake_tmp, fake_var_tmp, fake_shm):
            assert str(root) not in deny
        for f in others:
            assert _covered(deny, f), f"{f} is readable"
        assert _covered(deny, home / ".ssh" / "id_ed25519")
        assert _covered(deny, agy / "brain" / "other-chat" / "transcript.jsonl")
        assert _covered(deny, personal_agy)
        assert _covered(deny, personal_agy / "conversations")
        assert _covered(deny, personal_agy / "conversations" / "secret.pb")
        # agy's own data dir is as readable as before: only its listed private entries are denied
        assert not _covered(deny, agy / "builtin" / "skill.md")
        assert _covered(deny, cfg.runtime_dir / "chats.json")
        assert _covered(deny, cfg.config_dir / "hub_token")
        assert "command(*)" in data["permissions"]["deny"] and "write_file(*)" in data["permissions"]["deny"]


def test_a3_symlinked_temp_area_is_denied_in_both_spellings(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Like macOS /tmp -> /private/tmp, with the Hub runtime dir spelled by its real path."""
    real = tmp_path / "private_tmp"
    real.mkdir()
    link = tmp_path / "tmp_link"
    link.symlink_to(real, target_is_directory=True)
    (real / "other_app.txt").write_text("secret")
    monkeypatch.setattr(agent_runner_mod, "SYSTEM_TEMP_DIRS", (str(link),))
    monkeypatch.delenv("TMPDIR", raising=False)
    cfg = HubConfig(config_dir=real / "hub" / "conf", runtime_dir=real / "hub" / "run")
    data = _settings(AgyStreamRunner(cfg, _noop))
    deny = _targets(data["permissions"]["deny"])
    assert str(link) not in deny and str(real) not in deny
    for spelling in (link, real):
        assert _covered(deny, spelling / "other_app.txt")
        assert not _covered(deny, spelling / "hub" / "run" / "screenshots" / "tab_1.jpg")
    _assert_no_allowed_path_denied(data, cfg)


def test_a3_workspace_tools_mode_adds_no_temp_denies(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    fake_tmp = tmp_path / "tmp"
    fake_tmp.mkdir()
    monkeypatch.setattr(agent_runner_mod, "SYSTEM_TEMP_DIRS", (str(fake_tmp),))
    cfg = HubConfig(config_dir=tmp_path / "hub" / "conf", runtime_dir=tmp_path / "hub" / "run")
    data = _settings(AgyStreamRunner(cfg, _noop, allow_workspace_tools=True))
    deny = _targets(data["permissions"]["deny"])
    assert not _covered(deny, fake_tmp / "file.txt")
    assert not _covered(deny, "/tmp/file.txt")


# --- A8: STOP while idle --------------------------------------------------------------------------


async def test_a8_stop_while_idle_latches_answers_ipc_once_and_posts_no_turn_stopped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _hub(tmp_path, monkeypatch) as (cfg, state, ctl, ui):
        ext = await _connect_extension(cfg)
        ipc = await _RawIpc.open(cfg)
        try:
            await state.agent_runner.prewarm(model="gemini-4-neon-low")  # a warm idle agy
            await wait_until(lambda: (ctl / "init_sent_1").exists(), desc="agy started")
            proc = state.agent_runner._proc
            assert proc is not None and not state.agent_runner.is_running_turn
            rid = await ipc.send("browser_get_page_text", {})
            await wait_until(lambda: "browser_get_page_text" in ext.held, desc="extension holds call")
            start = len(ui)
            await ext.ws.send(json.dumps({"type": "emergency_stop"}))  # what the in-page HUD Stop sends
            resp = await ipc.reply(rid, timeout=2.0)
            assert resp["ok"] is False and resp["error"].startswith(STOP_ERROR) and resp["stopped_by_user"] is True
            await wait_until(lambda: any(e.get("type") == "stop_state" for e in ui[start:]), desc="stop_state")
            await asyncio.sleep(0.3)
            assert state.stopped_by_user is True  # M12: STOP still latches
            assert not [e for e in ui[start:] if e.get("type") == "chat_canceled"]
            assert state.agent_runner._proc is proc and proc.returncode is None  # warm process kept
            assert ipc.replies[rid] == [resp]  # N3: one reply
            refused = await ipc.send("browser_read_page", {})
            assert (await ipc.reply(refused, timeout=2.0)).get("stopped_by_user") is True
        finally:
            await ipc.close()
            await ext.close()


async def test_a8_stop_while_a_turn_runs_stops_it_once_and_answers_ipc_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _hub(tmp_path, monkeypatch) as (cfg, state, ctl, ui):
        ext = await _connect_extension(cfg)
        ipc = await _RawIpc.open(cfg)
        try:
            (ctl / "hold").write_text("hold")
            start = len(ui)
            await ext.ws.send(json.dumps(_send("Long task MK_HOLD", new_conversation=True, chat_id=None)))
            await wait_until(lambda: any("MK_HOLD" in p["tail"] for p in _prompts(ctl)), desc="turn running")
            started = next(e for e in ui[start:] if e.get("type") == "chat_started")
            proc = state.agent_runner._proc
            rid = await ipc.send("browser_get_page_text", {})
            await wait_until(lambda: "browser_get_page_text" in ext.held, desc="extension holds call")
            start = len(ui)
            await ext.ws.send(json.dumps({"type": "emergency_stop"}))
            resp = await ipc.reply(rid, timeout=2.0)
            assert resp["ok"] is False and resp["stopped_by_user"] is True
            await wait_until(lambda: any(e.get("type") == "stop_state" for e in ui[start:]), desc="stop_state")
            await asyncio.sleep(0.3)
            canceled = [e for e in ui[start:] if e.get("type") == "chat_canceled"]
            assert len(canceled) == 1, canceled
            assert canceled[0]["message"] == "Turn stopped. Send a follow-up to resume this conversation."
            assert canceled[0]["turn_id"] == started["turn_id"] and canceled[0]["chat_id"] == started["chat_id"]
            assert not state.agent_runner.is_running_turn
            assert proc is not None and proc.returncode is not None  # the running agy was stopped
            assert state.stopped_by_user is True
            assert ipc.replies[rid] == [resp]
        finally:
            (ctl / "hold").unlink(missing_ok=True)
            await ipc.close()
            await ext.close()


# --- A10: auto-denied tool leaves an empty reply --------------------------------------------------


def test_a10_parse_takes_only_a_safe_tool_name() -> None:
    assert _parse_soft_deny(AGY_SOFT_DENY_STDERR) == "read_file"
    assert _parse_soft_deny(AGY_SOFT_DENY_STDERR.replace('"read_file"', '"command"')) == "command"
    # The marker without a tool name it can trust: a generic line, never the raw text
    assert _parse_soft_deny(AGY_SOFT_DENY_STDERR.replace('"read_file"', '"read_file</p><img src=x>"')) == ""
    assert _parse_soft_deny(AGY_SOFT_DENY_STDERR.replace('"read_file"', '"' + "a" * 80 + '"')) == ""
    assert _parse_soft_deny("jetski: no output produced, so it was auto-denied") == ""
    # Other stderr lines are not a soft deny
    assert _parse_soft_deny('a tool required the "read_file" permission') is None
    assert _parse_soft_deny("stream input cancelled: context canceled") is None


def test_a10_reply_text_is_fixed() -> None:
    assert _soft_deny_reply_text(["read_file"]) == READ_FILE_LINE
    assert _soft_deny_reply_text(["read_file", "read_file"]) == READ_FILE_LINE
    assert _soft_deny_reply_text(["read_file", "command"]) == (
        "No reply: agy blocked its `read_file`, `command` tools. These tools need approval, and the side "
        "panel cannot approve agy's own tools."
    )
    assert _soft_deny_reply_text([""]) == (
        "No reply: agy blocked one of its own tools. That tool needs approval, and the side panel cannot "
        "approve agy's own tools."
    )


@pytest.mark.parametrize(
    ("prompt", "expected_reply", "expected_kind", "saved_text"),
    [
        # stderr before the result, as agy 1.5.23 printed it
        ("Read it MK_SOFTDENY", READ_FILE_LINE, "tool_not_allowed", READ_FILE_LINE),
        # stderr read after the result
        ("Read it MK_SOFTDENY MK_LATE", READ_FILE_LINE, "tool_not_allowed", READ_FILE_LINE),
        # text streamed before the denied tool stays, the line follows it
        ("Read it MK_NARRATE MK_SOFTDENY", "Let me read that file.\n\n" + READ_FILE_LINE, "tool_not_allowed",
         "Let me read that file.\n\n" + READ_FILE_LINE),
        # empty for another reason
        ("Say nothing MK_EMPTY", EMPTY_REPLY_TEXT, "no_message", EMPTY_REPLY_TEXT),
        # streamed text with an empty final response is the reply, as before
        ("Say a little MK_NARRATE MK_EMPTY", "", None, "Let me read that file."),
    ],
)
async def test_a10_empty_reply_gets_a_fixed_line_that_is_saved_with_the_chat(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, prompt: str, expected_reply: str,
    expected_kind: str | None, saved_text: str,
) -> None:
    async with _hub(tmp_path, monkeypatch) as (cfg, state, ctl, _ui):
        client: Client = await _connect(cfg)
        try:
            await client.send(_send("hello", new_conversation=True, chat_id=None))
            first = await client.wait("chat_result")
            chat_id = first["chat_id"]
            start = len(client.events)
            await client.send(_send(prompt, chat_id=chat_id, resume_conversation_id=first["conversation_id"]))
            res = await client.wait("chat_result", start)
            assert res["response"] == expected_reply
            assert res["status"] == "SUCCESS" and res.get("error") is None
            assert res.get("empty_reply") == expected_kind
            if expected_kind == "tool_not_allowed":
                assert res["denied_tools"] == ["read_file"]
            await state.chat_store.aflush()
            raw = (cfg.runtime_dir / "chats.json").read_text(encoding="utf-8")
            chat = next(c for c in json.loads(raw)["chats"] if c["id"] == chat_id)
            last = chat["messages"][-1]
            assert last["role"] == "assistant" and last["text"] == saved_text
            if "MK_SOFTDENY" in prompt:
                assert [s["tool_name"] for s in last["steps"]] == ["read_file"]
            for bit in RAW_STDERR_BITS:
                assert bit not in json.dumps(res) and bit not in raw
        finally:
            await client.close()


async def test_a10_stderr_outside_a_turn_is_not_carried_into_a_later_turn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _hub(tmp_path, monkeypatch) as (cfg, state, ctl, _ui):
        (ctl / "stderr_at_start").write_text("1")  # the line comes while agy starts, before any turn
        client: Client = await _connect(cfg)
        try:
            await client.send({"type": "prewarm_agent", "model": "gemini-4-neon-low"})
            await client.wait("chat_init")
            await asyncio.sleep(0.2)
            start = len(client.events)
            await client.send(_send("Say nothing MK_EMPTY", new_conversation=True, chat_id=None))
            res = await client.wait("chat_result", start)
            assert len(_spawns(ctl)) == 1  # the prewarmed process ran the turn
            assert res["response"] == EMPTY_REPLY_TEXT and res["empty_reply"] == "no_message"
        finally:
            await client.close()
