"""N7: the side-panel agy's toolPermission is set by the Hub on purpose, or the inherited value is shown.

agy 1.5.23's own files name four toolPermission values (request-review = default, strict,
proceed-in-sandbox, always-proceed), read from ~/.gemini/antigravity-cli/settings.json, and take
settings.json keys "for this session only" from --settings. A real agy 1.5.23 check in the Hub's
stream-json run (2026-12-04) showed "request-review" keeps the browser tools working and soft-denies
reads outside the allow list, while "strict" blocks every browser tool call. So the Hub pins
"request-review" by default; "inherit" writes nothing (agy keeps the user's own value) and the Hub
warns when the side-panel agy then inherits "always-proceed". An invalid value falls back to the default.

Every test uses a fake home; the user's real ~/.gemini is never read.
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

from hub.agent_runner import AgyStreamRunner
from hub.agy_environment import (
    AGY_TOOL_PERMISSIONS,
    DEFAULT_AGENT_TOOL_PERMISSION,
    agent_environment_notices,
    check_agent_environment,
    inherited_tool_permission,
    tool_permission_status,
)
from hub.config import HubConfig
from hub.security import compute_hmac_proof
from hub.server import create_app
from tests._helpers import free_port, wait_until

EXT_ID = "abcdefghijklmnopabcdefghijklmnop"


def _agy_settings(home: Path, text: str, dir_name: str = "antigravity-cli") -> Path:
    path = home / ".gemini" / dir_name / "settings.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _codes(status: dict[str, Any]) -> set[str]:
    return {n["code"] for n in agent_environment_notices(status)}


@pytest.mark.unit
def test_inherited_tool_permission_reads_only_that_key(tmp_path: Path) -> None:
    home = tmp_path / "home"
    assert inherited_tool_permission(home) == {
        "value": None,
        "path": str(home / ".gemini" / "antigravity-cli" / "settings.json"),
        "problem": "",
    }
    _agy_settings(home, json.dumps({"toolPermission": "always-proceed", "apiKey": "secret-value"}))
    got = inherited_tool_permission(home)
    assert got["value"] == "always-proceed" and got["problem"] == ""
    assert "secret-value" not in json.dumps(got)
    # agy-style comments, trailing commas and a UTF-8 BOM
    _agy_settings(home, '﻿{\n  // mine\n  "toolPermission": "strict",\n}\n')
    assert inherited_tool_permission(home)["value"] == "strict"
    _agy_settings(home, json.dumps({"permissions": {}}))
    assert inherited_tool_permission(home)["value"] is None
    _agy_settings(home, json.dumps({"toolPermission": 3}))
    assert inherited_tool_permission(home)["value"] is None
    _agy_settings(home, "{not json")
    assert inherited_tool_permission(home) == {"value": None, "path": got["path"], "problem": "unreadable"}


@pytest.mark.unit
def test_tool_permission_status_and_warnings(tmp_path: Path) -> None:
    home = tmp_path / "home"
    _agy_settings(home, json.dumps({"toolPermission": "always-proceed"}))

    inherited = tool_permission_status(None, home)
    assert inherited["pinned"] is None and inherited["inherited"] == "always-proceed"
    assert inherited["effective"] == "always-proceed" and inherited["set_by"] == "inherited"
    status = check_agent_environment(home=home, proc_root=tmp_path / "proc")
    assert status["tool_permission"] == inherited
    notice = next(n for n in agent_environment_notices(status) if n["code"] == "tool_permission_always_proceed")
    assert notice["type"] == "agent_notice" and notice["level"] == "warning"
    assert "always-proceed" in notice["message"] and "agent_tool_permission" in notice["message"]
    assert str(home / ".gemini" / "antigravity-cli" / "settings.json") in notice["message"]

    for value in AGY_TOOL_PERMISSIONS:  # any deliberate pin: set by the Hub, no warning
        pinned = check_agent_environment(home=home, proc_root=tmp_path / "proc", pinned_tool_permission=value)
        assert pinned["tool_permission"]["pinned"] == value
        assert pinned["tool_permission"]["effective"] == value and pinned["tool_permission"]["set_by"] == "hub"
        assert not _codes(pinned) & {"tool_permission_always_proceed", "tool_permission_pin_invalid"}
    assert tool_permission_status(" Strict ", home)["pinned"] == "strict"

    invalid = check_agent_environment(home=home, proc_root=tmp_path / "proc", pinned_tool_permission="yolo")
    assert invalid["tool_permission"]["pinned"] == DEFAULT_AGENT_TOOL_PERMISSION  # fail safe, never inherit
    assert invalid["tool_permission"]["pinned_invalid"] == "yolo"
    assert invalid["tool_permission"]["set_by"] == "hub"
    assert "tool_permission_pin_invalid" in _codes(invalid)
    assert "tool_permission_always_proceed" not in _codes(invalid)
    invalid_notice = next(n for n in agent_environment_notices(invalid) if n["code"] == "tool_permission_pin_invalid")
    assert "'request-review'" in invalid_notice["message"]

    for inherit in ("inherit", " Inherit "):  # the explicit opt-out: no pin, the user's own value, warned
        opted_out = check_agent_environment(home=home, proc_root=tmp_path / "proc", pinned_tool_permission=inherit)
        assert opted_out["tool_permission"]["pinned"] is None and opted_out["tool_permission"]["pinned_invalid"] is None
        assert opted_out["tool_permission"]["set_by"] == "inherited"
        assert "tool_permission_always_proceed" in _codes(opted_out)
        assert "tool_permission_pin_invalid" not in _codes(opted_out)

    for other in ("request-review", "strict", "proceed-in-sandbox"):
        _agy_settings(home, json.dumps({"toolPermission": other}))
        assert "tool_permission_always_proceed" not in _codes(check_agent_environment(home=home, proc_root=tmp_path / "proc"))
    (home / ".gemini" / "antigravity-cli" / "settings.json").unlink()
    none_set = tool_permission_status(None, home)
    assert none_set["inherited"] is None and none_set["effective"] is None  # agy's own default


@pytest.mark.unit
def test_hub_config_agent_tool_permission_sources(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AGY_CHROME_AGENT_TOOL_PERMISSION", raising=False)
    conf = tmp_path / "conf"
    conf.mkdir()
    # Nothing configured: the Hub's default
    assert HubConfig(config_dir=conf, runtime_dir=tmp_path / "run").agent_tool_permission == "request-review"
    assert DEFAULT_AGENT_TOOL_PERMISSION == "request-review"
    (conf / "hub_config.json").write_text(json.dumps({"agent_tool_permission": " Inherit "}), encoding="utf-8")
    assert HubConfig(config_dir=conf, runtime_dir=tmp_path / "run").agent_tool_permission == "inherit"
    (conf / "hub_config.json").write_text(json.dumps({"agent_tool_permission": ""}), encoding="utf-8")
    assert HubConfig(config_dir=conf, runtime_dir=tmp_path / "run").agent_tool_permission == "request-review"
    (conf / "hub_config.json").write_text(json.dumps({"agent_tool_permission": " Request-Review "}), encoding="utf-8")
    assert HubConfig(config_dir=conf, runtime_dir=tmp_path / "run").agent_tool_permission == "request-review"
    monkeypatch.setenv("AGY_CHROME_AGENT_TOOL_PERMISSION", "strict")
    assert HubConfig(config_dir=conf, runtime_dir=tmp_path / "run").agent_tool_permission == "strict"
    explicit = HubConfig(config_dir=conf, runtime_dir=tmp_path / "run", agent_tool_permission="proceed-in-sandbox")
    assert explicit.agent_tool_permission == "proceed-in-sandbox"


@pytest.mark.unit
def test_locked_settings_write_tool_permission_only_when_pinned(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("AGY_CHROME_AGENT_TOOL_PERMISSION", raising=False)

    async def _noop(_ev: dict[str, Any]) -> None:
        return None

    def written(pin: str | None) -> dict[str, Any]:
        cfg = HubConfig(config_dir=tmp_path / "conf", runtime_dir=tmp_path / "run", agent_tool_permission=pin)
        path = AgyStreamRunner(cfg, _noop)._write_locked_settings()
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        finally:
            path.unlink()

    unpinned = written("inherit")
    assert "toolPermission" not in unpinned  # agy keeps the user's own value (shown as a warning)
    assert written(None)["toolPermission"] == "request-review"  # nothing configured: the Hub's default
    assert written("yolo")["toolPermission"] == "request-review"  # never hand agy a value it may not know
    for value in AGY_TOOL_PERMISSIONS:
        pinned = written(value)
        assert pinned["toolPermission"] == value
        assert pinned["permissions"] == unpinned["permissions"]  # the deny list is unchanged
        assert set(pinned) == {"permissions", "toolPermission"}


FAKE_AGY = r'''#!/usr/bin/env python3
import json, signal, sys
from pathlib import Path
args = sys.argv[1:]
if args[:1] == ["models"] or (len(args) >= 2 and args[0].startswith("--app_data_dir=") and args[1] == "models"):
    sys.exit(0)
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
settings = Path(args[args.index("--settings") + 1]).read_text(encoding="utf-8")
with open(__LOG__, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({"settings": json.loads(settings)}) + "\n")
print(json.dumps({"event": "init", "conversation_id": "conv-n7", "init": {"model": "m", "tools": []}}), flush=True)
for line in sys.stdin:
    print(json.dumps({"event": "result", "result": {"conversation_id": "conv-n7", "status": "SUCCESS", "response": "ok"}}), flush=True)
'''


@pytest.mark.integration
@pytest.mark.parametrize("pin", [None, "inherit", "strict"])
async def test_side_panel_and_hub_status_show_the_tool_permission(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pin: str | None
) -> None:
    """A real Hub starts the side-panel agy (prewarm, fake agy): the --settings file agy gets, the
    side panel's agent_notice events and the Hub status (IPC "status") all agree."""
    home = tmp_path / "home"
    _agy_settings(home, json.dumps({"toolPermission": "always-proceed"}), dir_name="antigravity-chrome")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("AGY_DATA_DIR", raising=False)
    monkeypatch.delenv("AGY_CHROME_APP_DATA_DIR", raising=False)
    monkeypatch.delenv("AGY_CHROME_AGENT_TOOL_PERMISSION", raising=False)
    agy_log = tmp_path / "agy_settings.jsonl"
    fake = tmp_path / "fake_agy.py"
    fake.write_text(FAKE_AGY.replace("__LOG__", repr(str(agy_log))), encoding="utf-8")
    os.chmod(fake, 0o700)
    conf = tmp_path / "conf"
    conf.mkdir()
    if pin:
        (conf / "hub_config.json").write_text(json.dumps({"agent_tool_permission": pin}), encoding="utf-8")
    cfg = HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=conf,
        runtime_dir=tmp_path / "run",
        allowed_extension_ids=(EXT_ID,),
        allow_unpacked_extension_origin=False,
        agy_binary=str(fake),
    )
    monkeypatch.setenv("AGY_CHROME_SOCKET", str(cfg.socket_path))
    app, state = create_app(cfg)
    server = uvicorn.Server(uvicorn.Config(app, host=cfg.host, port=cfg.port, log_level="warning"))
    server_task = asyncio.create_task(server.serve())
    await wait_until(lambda: server.started, timeout=5.0, desc="hub started")
    events: list[dict[str, Any]] = []
    try:
        ws = await websockets.connect(f"ws://{cfg.host}:{cfg.port}/ws/extension", origin=f"chrome-extension://{EXT_ID}")
        ch = json.loads(await ws.recv())
        cid = "bg:test-n7"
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

        async def _read() -> None:
            async for raw in ws:
                events.append(json.loads(raw))

        reader_task = asyncio.create_task(_read())
        try:
            await ws.send(json.dumps({"type": "prewarm_agent", "chat_id": None, "model": "gemini-4-neon-low"}))
            await wait_until(lambda: any(e.get("type") == "chat_init" for e in events), timeout=8.0, desc="agy init")

            reader, writer = await asyncio.open_unix_connection(str(cfg.socket_path), limit=cfg.max_frame_bytes)
            writer.write((json.dumps({"action": "status", "token": cfg.load_token()}) + "\n").encode("utf-8"))
            await writer.drain()
            status = json.loads(await asyncio.wait_for(reader.readline(), 5.0))
            writer.close()
        finally:
            reader_task.cancel()
            await ws.close()
            await state.agent_runner.stop()
    finally:
        server.should_exit = True
        await server_task

    given = json.loads(agy_log.read_text(encoding="utf-8").splitlines()[0])["settings"]
    side_panel_codes = {e.get("code") for e in events if e.get("type") == "agent_notice"}
    perm = status["agent_environment"]["tool_permission"]
    status_codes = {n["code"] for n in status["agent_environment"]["notices"]}
    assert perm["inherited"] == "always-proceed"
    assert perm["inherited_from"] == str(home / ".gemini" / "antigravity-chrome" / "settings.json")
    if pin == "inherit":
        assert "toolPermission" not in given
        assert perm["pinned"] is None and perm["effective"] == "always-proceed" and perm["set_by"] == "inherited"
        assert "tool_permission_always_proceed" in side_panel_codes
        assert "tool_permission_always_proceed" in status_codes
    else:
        expected = pin or "request-review"  # no hub_config.json value: the Hub's default
        assert given["toolPermission"] == expected
        assert perm["pinned"] == expected and perm["effective"] == expected and perm["set_by"] == "hub"
        assert "tool_permission_always_proceed" not in side_panel_codes | status_codes
    assert given["permissions"]["deny"], "the Hub's deny list is still written"
