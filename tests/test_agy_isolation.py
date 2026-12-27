"""Tests for dedicated agy app-data directory isolation (`--app_data_dir`)."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import pytest

import hub.agent_runner as agent_runner_mod
from hub.acp_runner import AgyAcpDaemon, is_allowed_acp_permission
from hub.agent_runner import AgyStreamRunner, _build_child_env, discover_agy_models
from hub.agy_environment import (
    DEFAULT_AGY_APP_DATA_DIR,
    agy_data_dir,
    check_agent_environment,
    detect_terminal_sandbox,
    normalize_agy_app_data_dir,
)
from hub.chat_store import ChatStore
from hub.config import HubConfig

pytestmark = pytest.mark.unit


def test_normalize_and_hub_config_agy_app_data_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AGY_CHROME_APP_DATA_DIR", raising=False)
    monkeypatch.delenv("AGY_DATA_DIR", raising=False)

    cfg = HubConfig(config_dir=tmp_path / "c1", runtime_dir=tmp_path / "r1")
    assert cfg.agy_app_data_dir == DEFAULT_AGY_APP_DATA_DIR == "antigravity-chrome"
    assert cfg.agy_data_dir == Path.home() / ".gemini" / "antigravity-chrome"

    # Env override to custom isolated dir
    monkeypatch.setenv("AGY_CHROME_APP_DATA_DIR", "chrome-isolated-custom")
    cfg_env = HubConfig(config_dir=tmp_path / "c2", runtime_dir=tmp_path / "r2")
    assert cfg_env.agy_app_data_dir == "chrome-isolated-custom"

    # Empty env string must NOT silently disable isolation
    monkeypatch.setenv("AGY_CHROME_APP_DATA_DIR", "   ")
    cfg_blank = HubConfig(config_dir=tmp_path / "c_blank", runtime_dir=tmp_path / "r_blank")
    assert cfg_blank.agy_app_data_dir == DEFAULT_AGY_APP_DATA_DIR

    # Explicit opt-out alias ('default') opts into standard CLI dir
    monkeypatch.setenv("AGY_CHROME_APP_DATA_DIR", "default")
    cfg_optout = HubConfig(config_dir=tmp_path / "c3", runtime_dir=tmp_path / "r3")
    assert cfg_optout.agy_app_data_dir is None
    assert cfg_optout.agy_data_dir == Path.home() / ".gemini" / "antigravity-cli"

    # hub_config.json setting when env var is unset
    monkeypatch.delenv("AGY_CHROME_APP_DATA_DIR", raising=False)
    conf_dir = tmp_path / "c4"
    conf_dir.mkdir(parents=True)
    (conf_dir / "hub_config.json").write_text(
        json.dumps({"agy_app_data_dir": "chrome-from-file"}), encoding="utf-8"
    )
    cfg_file = HubConfig(config_dir=conf_dir, runtime_dir=tmp_path / "r4")
    assert cfg_file.agy_app_data_dir == "chrome-from-file"

    # Empty string in hub_config.json preserves default isolation; non-string fails closed
    conf_empty = tmp_path / "c_file_empty"
    conf_empty.mkdir(parents=True)
    (conf_empty / "hub_config.json").write_text(json.dumps({"agy_app_data_dir": ""}), encoding="utf-8")
    assert HubConfig(config_dir=conf_empty, runtime_dir=tmp_path / "r_fe").agy_app_data_dir == DEFAULT_AGY_APP_DATA_DIR

    conf_bad_type = tmp_path / "c_bad_type"
    conf_bad_type.mkdir(parents=True)
    (conf_bad_type / "hub_config.json").write_text(json.dumps({"agy_app_data_dir": False}), encoding="utf-8")
    with pytest.raises(ValueError):
        HubConfig(config_dir=conf_bad_type, runtime_dir=tmp_path / "r_bt")

    # Unsafe / empty / dot / flag / reserved ~/.gemini entries must all be rejected
    for bad in (
        "",
        "   ",
        "../escape",
        "sub/dir",
        "sub\\dir",
        "-flag",
        ".hidden",
        "...",
        "..",
        ".",
        "config",
        "Config",
        "settings.json",
        "oauth_creds.json",
        "google_accounts.json",
    ):
        with pytest.raises(ValueError):
            normalize_agy_app_data_dir(bad)


def test_agy_data_dir_overrides_env_when_isolated_and_excludes_from_child_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home = tmp_path / "home"
    personal = fake_home / ".gemini" / "antigravity-cli"
    isolated = fake_home / ".gemini" / "antigravity-chrome"
    (personal / "conversations").mkdir(parents=True)
    (isolated / "brain" / "b1").mkdir(parents=True)
    monkeypatch.setattr(Path, "home", staticmethod(lambda: fake_home))
    monkeypatch.setenv("AGY_DATA_DIR", str(personal))
    monkeypatch.delenv("AGY_CHROME_APP_DATA_DIR", raising=False)

    # Real agy ignores AGY_DATA_DIR when --app_data_dir is used; Hub resolution must agree
    assert agy_data_dir(app_data_dir="antigravity-chrome") == isolated
    assert agy_data_dir() == personal

    cfg = HubConfig(config_dir=tmp_path / "conf", runtime_dir=tmp_path / "run")
    assert cfg.agy_data_dir == isolated

    # Child process env must never inherit AGY_DATA_DIR
    child_env = _build_child_env(cfg)
    assert "AGY_DATA_DIR" not in child_env

    # Locked settings must allow isolated dir and still hard-deny personal CLI dir + AGY_DATA_DIR
    runner = AgyStreamRunner(cfg, lambda _ev: asyncio.sleep(0))
    settings_path = runner._write_locked_settings()
    try:
        data = json.loads(settings_path.read_text(encoding="utf-8"))
        allow = data["permissions"]["allow"]
        deny = data["permissions"]["deny"]
        assert f"read_file({isolated / 'brain'})" in allow
        assert f"read_file({isolated / 'mcp' / 'antigravity-chrome'})" in allow
        assert f"read_file({personal})" in deny
        assert f"read_file({isolated / 'brain' / 'b1'})" in deny
    finally:
        settings_path.unlink(missing_ok=True)


def test_locked_settings_denies_symlinked_targets_and_monkeypatched_home_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home = tmp_path / "home"
    personal = fake_home / ".gemini" / "antigravity-cli"
    symlink_target = tmp_path / "vault_real_target"
    symlink_target.mkdir(parents=True)
    (fake_home / ".gemini").mkdir(parents=True)
    personal.symlink_to(symlink_target)
    isolated = fake_home / ".gemini" / "antigravity-chrome"
    (isolated / "brain" / "other").mkdir(parents=True)
    (isolated / "mcp" / "antigravity-chrome").mkdir(parents=True)
    monkeypatch.setattr(Path, "home", staticmethod(lambda: fake_home))
    monkeypatch.delenv("AGY_DATA_DIR", raising=False)
    monkeypatch.delenv("AGY_CHROME_APP_DATA_DIR", raising=False)

    cfg = HubConfig(config_dir=tmp_path / "conf", runtime_dir=tmp_path / "run")

    # Even with a 0-arg monkeypatch of agy_data_dir, personal CLI dir must still be hard-denied
    custom_dir = tmp_path / "custom_monkeypatched_agy"
    custom_dir.mkdir()
    monkeypatch.setattr(agent_runner_mod, "agy_data_dir", lambda: custom_dir)

    runner = AgyStreamRunner(cfg, lambda _ev: asyncio.sleep(0))
    settings_path = runner._write_locked_settings()
    try:
        data = json.loads(settings_path.read_text(encoding="utf-8"))
        deny = data["permissions"]["deny"]
        assert f"read_file({personal})" in deny
        assert f"read_file({symlink_target.resolve()})" in deny
    finally:
        settings_path.unlink(missing_ok=True)


def test_acp_permission_gate_blocks_personal_cli_and_fails_closed_on_invalid_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home = tmp_path / "home"
    personal_mcp = fake_home / ".gemini" / "antigravity-cli" / "mcp" / "antigravity-chrome"
    isolated_mcp = fake_home / ".gemini" / "antigravity-chrome" / "mcp" / "antigravity-chrome"
    isolated_brain = fake_home / ".gemini" / "antigravity-chrome" / "brain" / "sess-1"
    personal_brain = fake_home / ".gemini" / "antigravity-cli" / "brain" / "sess-1"
    for p in (personal_mcp, isolated_mcp, isolated_brain, personal_brain):
        p.mkdir(parents=True)
    monkeypatch.setattr(Path, "home", staticmethod(lambda: fake_home))
    monkeypatch.setenv("AGY_DATA_DIR", str(fake_home / ".gemini" / "antigravity-cli"))

    ok_iso_mcp, _, _ = is_allowed_acp_permission(
        {"toolCall": {"name": "read_file", "rawInput": {"Path": str(isolated_mcp / "t.json")}}},
        session_id="sess-1",
        app_data_dir="antigravity-chrome",
    )
    assert ok_iso_mcp is True

    ok_iso_brain, _, _ = is_allowed_acp_permission(
        {"toolCall": {"name": "read_file", "rawInput": {"Path": str(isolated_brain / "out.txt")}}},
        session_id="sess-1",
        app_data_dir="antigravity-chrome",
    )
    assert ok_iso_brain is True

    ok_pers_mcp, _, _ = is_allowed_acp_permission(
        {"toolCall": {"name": "read_file", "rawInput": {"Path": str(personal_mcp / "t.json")}}},
        session_id="sess-1",
        app_data_dir="antigravity-chrome",
    )
    assert ok_pers_mcp is False

    ok_pers_brain, _, _ = is_allowed_acp_permission(
        {"toolCall": {"name": "read_file", "rawInput": {"Path": str(personal_brain / "secret.txt")}}},
        session_id="sess-1",
        app_data_dir="antigravity-chrome",
    )
    assert ok_pers_brain is False

    # Invalid app_data_dir fails closed (returns False, does not raise ValueError in server handler)
    ok_bad, disp_bad, reason_bad = is_allowed_acp_permission(
        {"toolCall": {"name": "read_file", "rawInput": {"Path": str(isolated_mcp / "t.json")}}},
        session_id="sess-1",
        app_data_dir="../escape",
    )
    assert ok_bad is False and disp_bad == "read_file"
    assert "invalid agy_app_data_dir" in reason_bad


@pytest.mark.asyncio
async def test_stream_acp_and_discover_models_pass_app_data_dir_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home = tmp_path / "home"
    (fake_home / ".gemini" / "config").mkdir(parents=True)
    (fake_home / ".gemini" / "config" / "mcp_config.json").write_text(
        json.dumps({"mcpServers": {"antigravity-chrome": {"command": "true"}}}),
        encoding="utf-8",
    )
    monkeypatch.setattr(Path, "home", staticmethod(lambda: fake_home))
    monkeypatch.delenv("AGY_DATA_DIR", raising=False)
    monkeypatch.delenv("AGY_CHROME_APP_DATA_DIR", raising=False)

    argv_log = tmp_path / "argv.jsonl"
    fake_agy = tmp_path / "fake_agy.py"
    fake_agy.write_text(
        f"""#!{sys.executable}
import json, sys
from pathlib import Path

args = sys.argv[1:]
with open({str(argv_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(args) + "\\n")

if "models" in args[:2]:
    print("gemini-4-neon-low\\tGemini 4 Neon (Low)")
    sys.exit(0)
if "acp" in args:
    for line in sys.stdin:
        msg = json.loads(line)
        mid = msg.get("id")
        method = msg.get("method")
        if method == "initialize":
            print(json.dumps({{"jsonrpc": "2.0", "id": mid, "result": {{"protocolVersion": 1}}}}), flush=True)
        elif mid is not None:
            print(json.dumps({{"jsonrpc": "2.0", "id": mid, "result": {{}}}}), flush=True)
else:
    print(json.dumps({{"event": "init", "conversation_id": "c1", "init": {{"tools": []}}}}), flush=True)
    for _ in sys.stdin:
        pass
""",
        encoding="utf-8",
    )
    fake_agy.chmod(0o755)

    cfg = HubConfig(
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        agy_binary=str(fake_agy),
        agy_app_data_dir="antigravity-chrome-isolated",
    )

    events: list[dict[str, Any]] = []

    async def collect(ev: dict[str, Any]) -> None:
        events.append(ev)

    models = await discover_agy_models(str(fake_agy), app_data_dir=cfg.agy_app_data_dir)
    assert models == [{"id": "gemini-4-neon-low", "label": "Gemini 4 Neon (Low)"}]

    runner = AgyStreamRunner(cfg, collect)
    await runner.prewarm()
    for _ in range(100):
        if any(ev.get("type") == "chat_init" for ev in events):
            break
        await asyncio.sleep(0.02)
    await runner.stop()

    daemon = AgyAcpDaemon(cfg, collect)
    await daemon.ensure_started()
    await daemon.shutdown()

    recorded = [json.loads(line) for line in argv_log.read_text(encoding="utf-8").splitlines()]
    assert len(recorded) == 3
    assert recorded[0] == ["--app_data_dir=antigravity-chrome-isolated", "models"]
    assert "--app_data_dir=antigravity-chrome-isolated" in recorded[1]
    assert "--app_data_dir=antigravity-chrome-isolated" in recorded[2]


def test_environment_check_uses_isolated_logs_acp_logs_and_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    personal_dir = home / ".gemini" / "antigravity-cli"
    isolated_dir = home / ".gemini" / "antigravity-chrome"
    personal_log = personal_dir / "log"
    isolated_log = isolated_dir / "log"
    personal_log.mkdir(parents=True)
    isolated_log.mkdir(parents=True)
    monkeypatch.delenv("AGY_DATA_DIR", raising=False)

    # Personal CLI settings & unavailable log must NOT leak into isolated environment check
    (personal_dir / "settings.json").write_text(
        json.dumps({"toolPermission": "always-proceed"}), encoding="utf-8"
    )
    (personal_log / "cli-1.log").write_text("Terminal sandbox unavailable: personal block\n", encoding="utf-8")

    # Empty isolated dir: no fallback into personal CLI logs, reads isolated settings path
    env_empty = check_agent_environment(home=home, app_data_dir="antigravity-chrome")
    assert env_empty["terminal_sandbox"]["source"] != "agy_log"
    assert env_empty["terminal_sandbox"]["reason"] != "personal block"
    assert env_empty["tool_permission"]["inherited"] is None
    assert env_empty["tool_permission"]["inherited_from"] == str(isolated_dir / "settings.json")

    # Isolated settings + aged ACP log (acp-server-*.log) reported accurately
    (isolated_dir / "settings.json").write_text(
        json.dumps({"toolPermission": "strict"}), encoding="utf-8"
    )
    acp_ok = isolated_log / "acp-server-1.log"
    acp_ok.write_text("I1211 ACP server starting cleanly\n", encoding="utf-8")
    old = time.time() - 60
    os.utime(acp_ok, (old, old))

    env_ok = check_agent_environment(home=home, app_data_dir="antigravity-chrome")
    assert env_ok["terminal_sandbox"] == {
        "available": True,
        "reason": "",
        "source": "agy_log",
        "log": str(acp_ok.resolve()),
    }
    assert env_ok["tool_permission"]["inherited"] == "strict"

    # Newer ACP sandbox failure in isolated log overrides earlier OK log
    acp_fail = isolated_log / "acp-server-2.log"
    acp_fail.write_text("Terminal sandbox unavailable: isolated sandbox blocked\n", encoding="utf-8")
    report_fail = detect_terminal_sandbox(home=home, app_data_dir="antigravity-chrome")
    assert report_fail["available"] is False
    assert report_fail["source"] == "agy_log"
    assert report_fail["log"] == str(acp_fail.resolve())
    assert "isolated sandbox blocked" in report_fail["reason"]


def test_macos_firmlink_helper_is_bidirectional(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agent_runner_mod.sys, "platform", "darwin")
    assert (
        agent_runner_mod._macos_firmlink_form("/Users/alice/.gemini/antigravity-cli")
        == "/System/Volumes/Data/Users/alice/.gemini/antigravity-cli"
    )
    assert (
        agent_runner_mod._macos_firmlink_form("/System/Volumes/Data/Users/alice/.gemini/antigravity-cli")
        == "/Users/alice/.gemini/antigravity-cli"
    )
    assert agent_runner_mod._macos_firmlink_form("/System/Volumes/Data") is None


def test_chat_store_default_brain_dir_is_isolated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home = tmp_path / "home"
    personal_brain = fake_home / ".gemini" / "antigravity-cli" / "brain" / "personal-1"
    isolated_brain = fake_home / ".gemini" / "antigravity-chrome" / "brain" / "chrome-1"
    for conv_dir, label in ((personal_brain, "PERSONAL"), (isolated_brain, "ISOLATED")):
        logs = conv_dir / ".system_generated" / "logs"
        logs.mkdir(parents=True)
        (logs / "transcript.jsonl").write_text(
            json.dumps(
                {
                    "step_index": 0,
                    "type": "USER_INPUT",
                    "created_at": "2026-12-11T00:00:00Z",
                    "content": f"[Chrome Side Panel Session Context]\nHost: example.com\nPrompt {label}",
                }
            )
            + "\n",
            encoding="utf-8",
        )
    monkeypatch.setattr(Path, "home", staticmethod(lambda: fake_home))
    monkeypatch.delenv("AGY_DATA_DIR", raising=False)

    store = ChatStore(runtime_dir=tmp_path / "run", auto_import_brain=True)
    titles = [s.get("preview", "") + " " + s.get("title", "") for s in store.list_summaries()]
    combined = " ".join(titles)
    assert "ISOLATED" in combined or any(c.get("conversationId") == "chrome-1" for c in store.list_summaries())
    assert all(c.get("conversationId") != "personal-1" for c in store.list_summaries())
