"""W7_MAC: the Hub on macOS (Apple Silicon). Runs on Linux by faking the platform and HOME.

- the side-panel agy's deny rules cover the macOS browser profiles, keychains, cookies, mail and
  messages under ~/Library, and system folders as resolved (/etc -> /private/etc);
- install_native_host.py writes the manifest to Chrome's macOS folder and pins the extension ID;
- install_service.py writes and loads a launchd agent on macOS (systemd on Linux unchanged);
- the voice code finds a Homebrew ffmpeg that is not on PATH.
"""

from __future__ import annotations

import json
import os
import plistlib
import stat
import sys
from pathlib import Path
from typing import Any

import pytest

import hub.agent_runner as agent_runner_mod
import hub.voice as voice_mod
from hub.agent_runner import MACOS_PRIVATE_HOME_DIRS, AgyStreamRunner, _system_private_dirs
from hub.config import HubConfig
from scripts import install_native_host, install_service

EXT_ID = "abcdefghijklmnopabcdefghijklmnop"


async def _noop(_ev: dict[str, Any]) -> None:
    pass


def _deny_targets(cfg: HubConfig) -> list[str]:
    path = AgyStreamRunner(cfg, _noop)._write_locked_settings()
    try:
        rules = json.loads(path.read_text(encoding="utf-8"))["permissions"]["deny"]
    finally:
        path.unlink(missing_ok=True)
    return [r[len("read_file(") : -1] for r in rules if r.startswith("read_file(") and r.endswith(")")]


def _covered(deny: list[str], path: Path | str) -> bool:
    p = os.path.normpath(str(path))
    return any(p == d or p.startswith(d.rstrip("/") + "/") for d in deny)


# --- deny rules -------------------------------------------------------------------------------------


def test_w7_side_panel_agy_cannot_read_macos_private_folders(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "Users" / "me"
    home.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    cfg = HubConfig(config_dir=tmp_path / "hub" / "conf", runtime_dir=tmp_path / "hub" / "run")
    deny = _deny_targets(cfg)
    for d in MACOS_PRIVATE_HOME_DIRS:
        assert str(home / d) in deny, d
    for secret in (
        "Library/Application Support/Google/Chrome/Default/Cookies",
        "Library/Application Support/Google/Chrome/Default/Login Data",
        "Library/Application Support/Arc/User Data/Default/History",
        "Library/Application Support/Firefox/Profiles/x.default/logins.json",
        "Library/Keychains/login.keychain-db",
        "Library/Cookies/Cookies.binarycookies",
        "Library/Safari/History.db",
        "Library/Messages/chat.db",
        "Library/Mail/V10/MailData/Envelope Index",
    ):
        assert _covered(deny, home / secret), secret
    # The Linux entries are still there
    assert str(home / ".config" / "google-chrome") in deny and str(home / ".ssh") in deny


def test_w7_system_folders_are_denied_as_written_and_as_resolved() -> None:
    mac_links = {"/etc": "/private/etc", "/var/run": "/private/var/run", "/var/log": "/private/var/log",
                 "/var/lib": "/private/var/lib", "/var/db": "/private/var/db", "/var/root": "/private/var/root"}
    on_mac = _system_private_dirs(lambda d: mac_links.get(d, d))
    for written, resolved in mac_links.items():
        assert written in on_mac and resolved in on_mac
    assert "/Library/Keychains" in on_mac
    assert len(on_mac) == len(set(on_mac))
    on_linux = _system_private_dirs(lambda d: "/run" if d == "/var/run" else d)
    assert on_linux.count("/run") == 1 and "/var/run" in on_linux


def test_w7_settings_still_deny_the_linux_system_folders(tmp_path: Path) -> None:
    cfg = HubConfig(config_dir=tmp_path / "conf", runtime_dir=tmp_path / "run")
    deny = _deny_targets(cfg)
    for d in ("/etc", "/proc", "/sys", "/dev", "/root", "/run", "/var/run", "/var/log", "/var/lib"):
        assert d in deny, d
    assert agent_runner_mod.SYSTEM_PRIVATE_DIRS[0] == "/etc"


# --- native host --------------------------------------------------------------------------------------


def test_w7_native_hosts_folder_per_platform(tmp_path: Path) -> None:
    f = install_native_host.native_hosts_dir
    assert f("chrome", "linux", tmp_path) == tmp_path / ".config/google-chrome/NativeMessagingHosts"
    assert f("chromium", "linux", tmp_path) == tmp_path / ".config/chromium/NativeMessagingHosts"
    assert f("chrome", "darwin", tmp_path) == tmp_path / "Library/Application Support/Google/Chrome/NativeMessagingHosts"
    assert f("chromium", "darwin", tmp_path) == tmp_path / "Library/Application Support/Chromium/NativeMessagingHosts"
    with pytest.raises(SystemExit):
        f("chrome", "win32", tmp_path)


def test_w7_native_host_dry_run_on_macos_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(sys, "argv", ["install_native_host.py", "--extension-id", EXT_ID])
    install_native_host.main()
    out = capsys.readouterr().out
    expected = tmp_path / "Library/Application Support/Google/Chrome/NativeMessagingHosts/com.antigravity.chrome_bridge.json"
    assert str(expected) in out and "Dry run only" in out
    assert not (tmp_path / "Library").exists()


def test_w7_native_host_install_on_macos_writes_manifest_and_pins_the_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    project = tmp_path / "proj"
    (project / "scripts").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("AGY_CHROME_CONFIG_DIR", str(tmp_path / "conf"))
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(install_native_host, "PROJECT_ROOT", project)
    monkeypatch.setattr(sys, "argv", ["install_native_host.py", "--extension-id", EXT_ID, "--install"])
    install_native_host.main()
    manifest_path = (tmp_path / "home" / "Library/Application Support/Google/Chrome/NativeMessagingHosts"
                     / "com.antigravity.chrome_bridge.json")
    manifest = json.loads(manifest_path.read_text())
    assert manifest["allowed_origins"] == [f"chrome-extension://{EXT_ID}/"]
    assert manifest["path"] == str(project / "scripts" / "run_native_host.sh")
    assert stat.S_IMODE(manifest_path.stat().st_mode) == 0o600
    assert os.access(project / "scripts" / "run_native_host.sh", os.X_OK)
    hub_cfg = json.loads((tmp_path / "conf" / "hub_config.json").read_text())
    assert hub_cfg["allowed_extension_ids"] == [EXT_ID]
    assert "launchctl kickstart -k gui/$(id -u)/com.antigravity.chrome-hub" in capsys.readouterr().out


# --- background service -------------------------------------------------------------------------------


def test_w7_launchd_dry_run_on_macos_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(install_service.subprocess, "run", lambda *a, **k: pytest.fail("ran a command"))
    monkeypatch.setattr(sys, "argv", ["install_service.py"])
    install_service.main()
    out = capsys.readouterr().out
    assert str(tmp_path / "Library/LaunchAgents/com.antigravity.chrome-hub.plist") in out
    assert "<key>Label</key>" in out and "Dry run only" in out
    assert not (tmp_path / "Library").exists()


def test_w7_launchd_install_on_macos(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[list[str], dict[str, Any]]] = []
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(install_service.subprocess, "run", lambda cmd, **k: calls.append((cmd, k)))
    monkeypatch.setattr(sys, "argv", ["install_service.py", "--install"])
    install_service.main()

    plist_path = tmp_path / "Library/LaunchAgents/com.antigravity.chrome-hub.plist"
    assert stat.S_IMODE(plist_path.stat().st_mode) == 0o600
    plist = plistlib.loads(plist_path.read_bytes())
    root = install_service.PROJECT_ROOT
    assert plist["Label"] == "com.antigravity.chrome-hub"
    assert plist["ProgramArguments"] == [str(root / ".venv/bin/python"), "-m", "hub.server"]
    assert plist["WorkingDirectory"] == str(root)
    env = plist["EnvironmentVariables"]
    assert env["PYTHONPATH"] == str(root) and env["PYTHONUNBUFFERED"] == "1"
    assert env["PATH"].split(":")[:2] == [f"{tmp_path}/.local/bin", "/opt/homebrew/bin"]
    assert plist["RunAtLoad"] is True and plist["KeepAlive"] == {"SuccessfulExit": False}
    assert plist["Umask"] == 0o077
    log = str(tmp_path / "Library/Logs/antigravity-chrome-hub.log")
    assert plist["StandardOutPath"] == log and plist["StandardErrorPath"] == log
    assert (tmp_path / "Library/Logs").is_dir()

    target = f"gui/{os.getuid()}/com.antigravity.chrome-hub"
    assert [c for c, _ in calls] == [
        ["launchctl", "bootout", target],
        ["launchctl", "enable", target],
        ["launchctl", "bootstrap", f"gui/{os.getuid()}", str(plist_path)],
    ]
    assert calls[0][1].get("check") is False, "an agent that is not loaded yet must not stop the install"
    assert all(k.get("check") is True for _, k in calls[1:])


def test_w7_linux_service_is_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    unit = install_service.build_unit(Path("/opt/proj"))
    for line in ("ExecStart=/opt/proj/.venv/bin/python -m hub.server", "UMask=0077", "NoNewPrivileges=true",
                 "Restart=on-failure", "Environment=PYTHONPATH=/opt/proj"):
        assert line in unit
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(sys, "argv", ["install_service.py"])
    install_service.main()
    assert "Unit path:" in capsys.readouterr().out
    monkeypatch.setattr(sys, "platform", "win32")
    with pytest.raises(SystemExit):
        install_service.main()


# --- ffmpeg on a Mac ----------------------------------------------------------------------------------


def test_w7_voice_finds_a_homebrew_ffmpeg_off_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert voice_mod.FFMPEG_FALLBACK_DIRS == ("~/.local/bin", "/opt/homebrew/bin", "/usr/local/bin")
    user_bin, brew_bin = tmp_path / "user", tmp_path / "brew"
    user_bin.mkdir()
    brew_bin.mkdir()
    monkeypatch.setattr(voice_mod.shutil, "which", lambda _name: None)
    monkeypatch.setattr(voice_mod, "FFMPEG_FALLBACK_DIRS", (str(user_bin), str(brew_bin)))
    assert voice_mod._find_ffmpeg() is None
    ffmpeg = brew_bin / "ffmpeg"
    ffmpeg.write_text("#!/bin/sh\n")
    ffmpeg.chmod(0o755)
    assert voice_mod._find_ffmpeg() == str(ffmpeg)
