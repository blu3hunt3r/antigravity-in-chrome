"""Side-panel agent setup: browser-tools registration (E1), agy state deny list and agy sandbox (M14)."""

from __future__ import annotations

import asyncio
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from hub.agent_runner import AGY_PRIVATE_STATE_ENTRIES, AgyStreamRunner
from hub.agy_environment import (
    agent_environment_notices,
    check_agent_environment,
    detect_terminal_sandbox,
    global_mcp_registration,
    load_mcp_config_text,
)
from hub.config import HubConfig

ROOT = Path(__file__).resolve().parent.parent
# Real line from agy 1.5.23's cli.log on the affected machine (shared/data/agy_cli_log_sandbox_lines.txt)
REAL_SANDBOX_LINE = (
    "W1202 11:55:33.233127     511 store.go:31] Terminal sandbox unavailable: AppArmor restricts "
    "unprivileged user namespaces (kernel.apparmor_restrict_unprivileged_userns = 1; fix: sudo sysctl "
    "-w kernel.apparmor_restrict_unprivileged_userns=0 or add an AppArmor profile)"
)


def _read_rules(rules: list[str]) -> list[Path]:
    out: list[Path] = []
    for r in rules:
        m = re.fullmatch(r"read_file\((.+)\)", r)
        if m:
            out.append(Path(m.group(1)))
    return out


def _covered(target: Path, denied: list[Path]) -> bool:
    return any(target == d or d in target.parents for d in denied)


def _mirror_agy_home(home: Path, dir_name: str = "antigravity-cli") -> Path:
    """A fake home shaped like `ls -la ~/.gemini/<dir_name>` on the affected machine."""
    agy = home / ".gemini" / dir_name
    for d in ("brain/other-conv-1", "brain/other-conv-2", "conversations", "knowledge", "log", "annotations",
              "implicit", "plugin_data", "crashes", "mcp/antigravity-chrome", "builtin", "cache"):
        (agy / d).mkdir(parents=True, exist_ok=True)
    for f in ("history.jsonl", "conversation_summaries.db", "conversation_summaries.db-wal",
              "conversation_summaries.db-shm", "jetbox_summaries_proto.pb", "jetski_state.pbtxt", "settings.json"):
        (agy / f).write_text("x", encoding="utf-8")
    (agy / "log" / "cli-20261203_154539.log").write_text("I start\n", encoding="utf-8")
    (agy / "cli.log").symlink_to("log/cli-20261203_154539.log")
    (home / ".local" / "share" / "keyrings").mkdir(parents=True, exist_ok=True)
    return agy


def _write_mcp_config(home: Path, text: str) -> Path:
    path = home / ".gemini" / "config" / "mcp_config.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _fake_proc(root: Path, apparmor: str | None) -> Path:
    if apparmor is not None:
        p = root / "sys" / "kernel" / "apparmor_restrict_unprivileged_userns"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(apparmor + "\n", encoding="utf-8")
    return root


# --- M14: deny list ---------------------------------------------------------------------------


def test_m14_deny_list_covers_agy_history_state_and_real_keyring(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    agy = _mirror_agy_home(home, "antigravity-chrome")
    personal_agy = _mirror_agy_home(home, "antigravity-cli")
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    monkeypatch.delenv("AGY_DATA_DIR", raising=False)
    monkeypatch.delenv("AGY_CHROME_APP_DATA_DIR", raising=False)
    cfg = HubConfig(config_dir=tmp_path / "conf", runtime_dir=tmp_path / "run", agy_binary="nonexistent-agy")

    async def _noop(_ev: dict[str, Any]) -> None:
        pass

    runner = AgyStreamRunner(cfg, _noop)
    path = runner._write_locked_settings()
    try:
        perms = json.loads(path.read_text(encoding="utf-8"))["permissions"]
    finally:
        path.unlink(missing_ok=True)
    denied = _read_rules(perms["deny"])

    must_deny = [
        home / ".local/share/keyrings",
        home / ".local/share/keyrings/login.keyring",
        agy / "history.jsonl",
        agy / "conversations" / "c1.pb",
        agy / "conversation_summaries.db",
        agy / "conversation_summaries.db-wal",
        agy / "conversation_summaries.db-shm",
        agy / "knowledge" / "item.md",
        agy / "cli.log",
        agy / "log" / "cli-20261203_154539.log",  # cli.log's real target
        agy / "jetbox_summaries_proto.pb",
        agy / "settings.json",
        agy / "plugin_data" / "token.json",
        agy / "brain" / "other-conv-1",
        agy / "brain" / "other-conv-2",
        personal_agy,
        personal_agy / "conversations" / "c1.pb",
        personal_agy / "brain" / "other-conv-1",
    ]
    missing = [str(t) for t in must_deny if not _covered(t, denied)]
    assert missing == [], f"side-panel agy may still read: {missing}"

    # What the agent legitimately needs stays readable (Deny > Allow in agy)
    allowed = _read_rules(perms["allow"])
    for needed in (agy / "mcp" / "antigravity-chrome", agy / "brain"):
        assert needed in allowed
        assert not _covered(needed, denied), f"{needed} must stay readable"
    assert not _covered(agy / "builtin", denied)
    # Every listed state entry is denied even if it does not exist yet (history.jsonl appears later)
    for name in AGY_PRIVATE_STATE_ENTRIES:
        assert f"read_file({agy / name})" in perms["deny"]


# --- M14: terminal sandbox detection ------------------------------------------------------------


def test_m14_sandbox_unavailable_read_from_agys_own_log(tmp_path: Path) -> None:
    home = tmp_path / "home"
    agy = _mirror_agy_home(home)
    (agy / "log" / "cli-20261203_154539.log").write_text(
        "I1202 11:55:33.100000     511 main.go:10] starting\n" + REAL_SANDBOX_LINE + "\n", encoding="utf-8"
    )
    old = time.time() - 120
    os.utime(agy / "log" / "cli-20261203_154539.log", (old, old))

    res = detect_terminal_sandbox(home=home, proc_root=_fake_proc(tmp_path / "proc", "0"))
    assert res["available"] is False
    assert res["source"] == "agy_log"
    assert res["reason"].startswith("AppArmor restricts unprivileged user namespaces")
    assert res["log"].endswith("cli-20261203_154539.log")


def test_m14_sandbox_log_without_the_line_means_available_even_if_kernel_restricts(tmp_path: Path) -> None:
    """agy's own report wins: no complaint in its newest log means its sandbox works (e.g. an AppArmor profile)."""
    home = tmp_path / "home"
    agy = _mirror_agy_home(home)
    old = time.time() - 120
    os.utime(agy / "log" / "cli-20261203_154539.log", (old, old))
    res = detect_terminal_sandbox(home=home, proc_root=_fake_proc(tmp_path / "proc", "1"))
    assert res["available"] is True and res["source"] == "agy_log"


def test_m14_sandbox_fresh_log_of_a_starting_agy_does_not_hide_the_previous_report(tmp_path: Path) -> None:
    home = tmp_path / "home"
    agy = _mirror_agy_home(home)
    prev = agy / "log" / "cli-20261203_150000.log"
    prev.write_text(REAL_SANDBOX_LINE + "\n", encoding="utf-8")
    old = time.time() - 600
    os.utime(prev, (old, old))
    os.utime(agy / "log" / "cli-20261203_154539.log", (old + 300, old + 300))
    fresh = agy / "log" / "cli-20261203_160000.log"
    fresh.write_text("I just started\n", encoding="utf-8")  # mtime now: still starting
    (agy / "cli.log").unlink()
    (agy / "cli.log").symlink_to("log/cli-20261203_160000.log")
    res = detect_terminal_sandbox(home=home, proc_root=_fake_proc(tmp_path / "proc", None))
    # newest (fresh) has no line, the next one (old, complete) has no line either -> available...
    assert res["available"] is True
    # ...but when the complete log right before the fresh one has the line, it is reported
    os.utime(agy / "log" / "cli-20261203_154539.log", (old - 300, old - 300))
    res2 = detect_terminal_sandbox(home=home, proc_root=_fake_proc(tmp_path / "proc", None))
    assert res2["available"] is False and res2["log"].endswith("cli-20261203_150000.log")


def test_m14_sandbox_kernel_fallback_when_agy_has_no_log(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    blocked = detect_terminal_sandbox(home=home, proc_root=_fake_proc(tmp_path / "p1", "1"), platform="linux")
    assert blocked["available"] is False and blocked["source"] == "kernel"
    assert "apparmor_restrict_unprivileged_userns = 1" in blocked["reason"]
    unknown = detect_terminal_sandbox(home=home, proc_root=_fake_proc(tmp_path / "p2", "0"), platform="linux")
    assert unknown["available"] is None
    mac = detect_terminal_sandbox(home=home, proc_root=_fake_proc(tmp_path / "p3", "1"), platform="darwin")
    assert mac["available"] is None


# --- E1: browser tools registration ---------------------------------------------------------------


def test_e1_registration_states(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    assert global_mcp_registration(home)["problem"] == "not_registered"  # no file at all

    _write_mcp_config(home, json.dumps({"mcpServers": {"other": {"command": sys.executable}}}))
    assert global_mcp_registration(home)["problem"] == "not_registered"

    _write_mcp_config(home, json.dumps({"mcpServers": {"antigravity-chrome": {"command": sys.executable, "disabled": True}}}))
    assert global_mcp_registration(home)["problem"] == "disabled"

    _write_mcp_config(home, json.dumps({"mcpServers": {"antigravity-chrome": {"command": "/nonexistent/python"}}}))
    assert global_mcp_registration(home)["problem"] == "command_missing"

    _write_mcp_config(home, "{ not json")
    assert global_mcp_registration(home)["problem"] == "unreadable"

    # agy accepts comments and trailing commas in mcp_config.json, so the Hub must too
    _write_mcp_config(
        home,
        "{\n  // browser tools\n  \"mcpServers\": {\n    /* the Hub's server */\n"
        f"    \"antigravity-chrome\": {{\"command\": {json.dumps(sys.executable)}, \"args\": [\"-m\", \"hub.mcp_server\"],}},\n"
        "  },\n}\n",
    )
    ok = global_mcp_registration(home)
    assert ok["registered"] is True and ok["problem"] == ""


def test_e1_jsonc_loader_keeps_strings_intact() -> None:
    data = load_mcp_config_text('{"a": "http://x//y", "b": "/* not a comment */", "c": [1, 2,],}')
    assert data == {"a": "http://x//y", "b": "/* not a comment */", "c": [1, 2]}


def test_notices_name_the_fix(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    status = check_agent_environment(home=home, proc_root=_fake_proc(tmp_path / "proc", "1"))
    notices = {n["code"]: n for n in agent_environment_notices(status)}
    assert set(notices) == {"browser_tools_missing", "terminal_sandbox_unavailable"}
    assert "scripts/register_mcp.py --apply" in notices["browser_tools_missing"]["message"]
    assert "README step 4" in notices["browser_tools_missing"]["message"]
    sb = notices["terminal_sandbox_unavailable"]["message"]
    assert "AppArmor" in sb and "--sandbox" in sb and "deny rules" in sb
    ws = agent_environment_notices(status, allow_workspace_tools=True)
    assert "without that isolation" in next(n for n in ws if n["code"] == "terminal_sandbox_unavailable")["message"]

    _write_mcp_config(home, json.dumps({"mcpServers": {"antigravity-chrome": {"command": sys.executable}}}))
    agy = home / ".gemini" / "antigravity-cli" / "log"
    agy.mkdir(parents=True)
    (agy / "cli-1.log").write_text("I fine\n", encoding="utf-8")
    old = time.time() - 120
    os.utime(agy / "cli-1.log", (old, old))
    assert agent_environment_notices(check_agent_environment(home=home, proc_root=tmp_path / "proc")) == []


# --- The Hub uses the checks: before every agy start, in its status, at startup -------------------


def _fake_agy(tmp_path: Path, marker: Path) -> Path:
    fake = tmp_path / "fake_agy.py"
    fake.write_text(
        f"""#!{sys.executable}
import json, sys
from pathlib import Path
Path({str(marker)!r}).write_text(json.dumps(sys.argv[1:]), encoding="utf-8")
print(json.dumps({{"event": "init", "conversation_id": "conv-env", "init": {{"model": "m", "tools": []}}}}), flush=True)
for line in sys.stdin:
    if line.strip():
        print(json.dumps({{"event": "result", "result": {{"conversation_id": "conv-env", "status": "SUCCESS", "response": "ok"}}}}), flush=True)
""",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    return fake


def fake_agy_that_logs_no_sandbox(tmp_path: Path, home: Path) -> Path:
    """A fake agy that, like agy 1.5.23 on a host without user namespaces, logs the sandbox line at start.

    It writes <home>/.gemini/antigravity-cli/log/cli-<time>-<pid>.log and points cli.log at it.
    """
    fake = tmp_path / "fake_agy_nosandbox.py"
    fake.write_text(
        f"""#!{sys.executable}
import json, os, sys, time
from pathlib import Path
data = Path({str(home)!r}) / ".gemini" / "antigravity-cli"
(data / "log").mkdir(parents=True, exist_ok=True)
log = data / "log" / ("cli-" + time.strftime("%Y%m%d_%H%M%S") + "-" + str(os.getpid()) + ".log")
log.write_text("I1203 20:00:00.000001 main.go:12] starting\\n" + {REAL_SANDBOX_LINE!r} + "\\n", encoding="utf-8")
link = data / "cli.log"
if link.is_symlink() or link.exists():
    link.unlink()
link.symlink_to(log)
print(json.dumps({{"event": "init", "conversation_id": "conv-nosb", "init": {{"model": "m", "tools": []}}}}), flush=True)
for line in sys.stdin:
    if line.strip():
        print(json.dumps({{"event": "result", "result": {{"conversation_id": "conv-nosb", "status": "SUCCESS", "response": "ok"}}}}), flush=True)
""",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    return fake


@pytest.mark.integration
async def test_m14_fake_agy_logging_sandbox_unavailable_is_detected_on_the_next_start(tmp_path: Path) -> None:
    """agy writes the sandbox line itself; the Hub reads it before the next agy start and warns."""
    home = tmp_path / "home"
    home.mkdir()
    _write_mcp_config(home, json.dumps({"mcpServers": {"antigravity-chrome": {"command": sys.executable}}}))
    open_kernel = _fake_proc(tmp_path / "proc", "0")  # the kernel check alone would say "available"
    cfg = HubConfig(config_dir=tmp_path / "conf", runtime_dir=tmp_path / "run",
                    agy_binary=str(fake_agy_that_logs_no_sandbox(tmp_path, home)))
    events: list[dict[str, Any]] = []

    async def on_ev(ev: dict[str, Any]) -> None:
        events.append(ev)

    first = AgyStreamRunner(cfg, on_ev)
    first.environment_check = lambda: check_agent_environment(home=home, proc_root=open_kernel)
    try:
        await first.prewarm()
        await asyncio.wait_for(_until(lambda: any(e.get("type") == "chat_init" for e in events)), 5.0)
        assert [e for e in events if e.get("type") == "agent_notice"] == []  # nothing known yet
    finally:
        await first.stop()
    assert (home / ".gemini" / "antigravity-cli" / "cli.log").is_symlink()

    events.clear()
    second = AgyStreamRunner(cfg, on_ev)
    second.environment_check = lambda: check_agent_environment(home=home, proc_root=open_kernel)
    try:
        await second.prewarm()
        await asyncio.wait_for(_until(lambda: any(e.get("type") == "chat_init" for e in events)), 5.0)
        notices = [e for e in events if e.get("type") == "agent_notice"]
        assert [n["code"] for n in notices] == ["terminal_sandbox_unavailable"]
        assert "AppArmor restricts unprivileged user namespaces" in notices[0]["message"]
        assert second.environment["terminal_sandbox"]["source"] == "agy_log"
    finally:
        await second.stop()


@pytest.mark.integration
async def test_runner_warns_side_panel_when_agy_starts_without_tools_or_sandbox(tmp_path: Path) -> None:
    marker = tmp_path / "agy_started.json"
    cfg = HubConfig(config_dir=tmp_path / "conf", runtime_dir=tmp_path / "run",
                    agy_binary=str(_fake_agy(tmp_path, marker)))
    home = tmp_path / "home"
    home.mkdir()
    proc_root = _fake_proc(tmp_path / "proc", "1")
    events: list[dict[str, Any]] = []
    checks_before_start: list[bool] = []

    async def on_ev(ev: dict[str, Any]) -> None:
        events.append(ev)

    def _check() -> dict[str, Any]:
        checks_before_start.append(not marker.exists())
        return check_agent_environment(home=home, proc_root=proc_root)

    runner = AgyStreamRunner(cfg, on_ev)
    runner.environment_check = _check
    try:
        await runner.prewarm()
        await asyncio.wait_for(_until(lambda: any(e.get("type") == "chat_init" for e in events)), 5.0)
        assert checks_before_start == [True], "the check must run before agy starts"
        notices = [e for e in events if e.get("type") == "agent_notice"]
        assert {n["code"] for n in notices} == {"browser_tools_missing", "terminal_sandbox_unavailable"}
        assert all(n["level"] == "warning" and n["message"] for n in notices)
        assert runner.environment["browser_tools"]["registered"] is False
        assert runner.environment["terminal_sandbox"]["available"] is False
        assert "--sandbox" in json.loads(marker.read_text(encoding="utf-8"))  # still passed, now not silently
    finally:
        await runner.stop()

    # Fixed setup: no warnings
    _write_mcp_config(home, json.dumps({"mcpServers": {"antigravity-chrome": {"command": sys.executable}}}))
    logs = home / ".gemini" / "antigravity-cli" / "log"
    logs.mkdir(parents=True)
    (logs / "cli-1.log").write_text("I fine\n", encoding="utf-8")
    old = time.time() - 120
    os.utime(logs / "cli-1.log", (old, old))
    events.clear()
    marker.unlink()
    runner2 = AgyStreamRunner(cfg, on_ev)
    runner2.environment_check = lambda: check_agent_environment(home=home, proc_root=proc_root)
    try:
        await runner2.prewarm()
        await asyncio.wait_for(_until(lambda: any(e.get("type") == "chat_init" for e in events)), 5.0)
        assert [e for e in events if e.get("type") == "agent_notice"] == []
    finally:
        await runner2.stop()


async def _until(pred: Any) -> None:
    while not pred():
        await asyncio.sleep(0.02)


@pytest.mark.integration
async def test_hub_status_reports_agent_environment(tmp_path: Path) -> None:
    from hub.server import create_app

    cfg = HubConfig(config_dir=tmp_path / "conf", runtime_dir=tmp_path / "run", agy_binary="nonexistent-agy")
    _app, state = create_app(cfg)
    home = tmp_path / "home"
    home.mkdir()
    state.agent_runner.environment_check = lambda: check_agent_environment(
        home=home, proc_root=_fake_proc(tmp_path / "proc", "1")
    )
    status = await state.agent_environment_status()
    assert status["browser_tools"]["registered"] is False
    assert status["terminal_sandbox"]["available"] is False
    assert {n["code"] for n in status["notices"]} == {"browser_tools_missing", "terminal_sandbox_unavailable"}


def test_hub_startup_output_prints_the_warnings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import hub.server as server_mod

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("AGY_CHROME_CONFIG_DIR", str(tmp_path / "conf"))
    monkeypatch.setenv("AGY_CHROME_RUNTIME_DIR", str(tmp_path / "run"))
    monkeypatch.setenv("AGY_CHROME_PORT", "18999")
    monkeypatch.setenv("AGY_BINARY", "nonexistent-agy")
    monkeypatch.setattr(sys, "argv", ["antigravity-chrome-hub"])
    monkeypatch.setattr(
        server_mod,
        "check_agent_environment",
        # **kw: the Hub also passes its toolPermission pin (N7)
        lambda **kw: check_agent_environment(home=home, proc_root=_fake_proc(tmp_path / "proc", "1"), **kw),
    )
    monkeypatch.setattr(server_mod.uvicorn, "run", lambda *a, **kw: None)
    old_umask = os.umask(0o022)
    os.umask(old_umask)
    try:
        server_mod.main()  # sets umask 0077 like the real Hub; restored below for the other tests
    finally:
        os.umask(old_umask)
    out = capsys.readouterr().out
    assert "Warning      : The side-panel agent has no browser tools" in out
    assert "Warning      : agy's terminal sandbox is unavailable" in out
