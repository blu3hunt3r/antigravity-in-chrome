"""Linux compatibility tests: setup_linux.sh, setup.sh dispatch, systemd unit, native host, sandbox deny rules, and Linux CDP shortcuts."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

import hub.voice as voice_mod
from hub.agent_runner import LINUX_PRIVATE_HOME_DIRS, AgyStreamRunner
from hub.config import HubConfig
from scripts import install_native_host, install_service

ROOT = Path(__file__).resolve().parent.parent
LINUX_SCRIPT = ROOT / "scripts" / "setup_linux.sh"
DISPATCH_SCRIPT = ROOT / "scripts" / "setup.sh"
EXT_ID = "abcdefghijklmnopabcdefghijklmnop"
REAL_TOOLS = ("bash", "sh", "env", "sed", "grep", "dirname", "cat", "cp", "mkdir", "chmod", "tr")

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="bash not installed")


def _exe(path: Path, body: str) -> None:
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _setup(
    tmp_path: Path,
    *,
    os_name: str = "Linux",
    arch: str = "x86_64",
    uv: bool = True,
    ffmpeg: bool = False,
    voice_fails: bool = False,
    pkg_mgr: str | None = "apt-get",
) -> tuple[Path, Path, dict[str, str]]:
    proj = tmp_path / "proj"
    (proj / "scripts").mkdir(parents=True)
    shutil.copy2(LINUX_SCRIPT, proj / "scripts" / "setup_linux.sh")
    shutil.copy2(DISPATCH_SCRIPT, proj / "scripts" / "setup.sh")
    shutil.copy2(ROOT / "scripts" / "setup_mac.sh", proj / "scripts" / "setup_mac.sh")
    log = tmp_path / "calls.log"
    log.write_text("", encoding="utf-8")
    fake = tmp_path / "fakebin"
    fake.mkdir()
    real = tmp_path / "realbin"
    real.mkdir()
    for tool in REAL_TOOLS:
        found = shutil.which(tool)
        if found:
            (real / tool).symlink_to(found)
    _exe(
        fake / "uname",
        f'case "$1" in -s) echo {os_name} ;; -m) echo {arch} ;; *) echo {os_name} ;; esac\n',
    )
    if uv:
        _exe(
            fake / "uv",
            f'echo "uv $*" >> {log}\n'
            'if [ "$1" = venv ]; then for a in "$@"; do d="$a"; done; mkdir -p "$d/bin"; '
            f'printf "#!/bin/sh\\necho python \\"\\$*\\" >> {log}\\n" > "$d/bin/python"; chmod +x "$d/bin/python"; fi\n'
            + ('case "$*" in *"[dev,voice]"*) exit 1 ;; esac\n' if voice_fails else ""),
        )
    if ffmpeg:
        _exe(fake / "ffmpeg", "exit 0\n")
    if pkg_mgr:
        _exe(fake / pkg_mgr, "exit 0\n")
    env = {
        "PATH": f"{fake}:{real}",
        "HOME": str(tmp_path / "home"),
    }
    return proj, log, env


def _run(proj: Path, env: dict[str, str], *args: str, script: str = "setup_linux.sh") -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(proj / "scripts" / script), *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


# --- setup_linux.sh & setup.sh ----------------------------------------------------------------


def test_linux_setup_refuses_macos(tmp_path: Path) -> None:
    proj, log, env = _setup(tmp_path, os_name="Darwin")
    res = _run(proj, env)
    assert res.returncode == 1
    assert "This script is for Linux (found Darwin)" in res.stderr
    assert log.read_text(encoding="utf-8") == ""


def test_linux_setup_stops_clearly_without_uv(tmp_path: Path) -> None:
    proj, log, env = _setup(tmp_path, uv=False)
    res = _run(proj, env)
    assert res.returncode == 1
    assert "uv" in res.stderr and "astral.sh/uv" in res.stderr
    assert log.read_text(encoding="utf-8") == ""


@pytest.mark.parametrize(
    "args, text",
    [
        (["--extension-id", "not-an-id"], "32-letter ID"),
        (["--model", "huge"], "Unknown --model"),
        (["--browser", "safari"], "Unknown --browser"),
        (["--transport", "ws"], "Unknown --transport"),
        (["--profile", "tiny"], "Unknown --profile"),
        (["--model"], "--model needs a value"),
        (["--extension-id"], "--extension-id needs a value"),
        (["--bogus"], "Unknown option"),
    ],
)
def test_linux_setup_bad_arguments_exit_2(tmp_path: Path, args: list[str], text: str) -> None:
    proj, log, env = _setup(tmp_path)
    res = _run(proj, env, *args)
    assert res.returncode == 2 and text in res.stderr
    assert log.read_text(encoding="utf-8") == ""


def test_linux_setup_dry_run_plans_all_steps_and_changes_nothing(tmp_path: Path) -> None:
    proj, log, env = _setup(tmp_path, ffmpeg=False, pkg_mgr="apt-get")
    res = _run(
        proj,
        env,
        "--dry-run",
        "--browser",
        "vivaldi",
        "--extension-id",
        EXT_ID,
        "--register-mcp",
        "--transport",
        "http",
        "--profile",
        "compact",
        "--service",
    )
    assert res.returncode == 0, res.stderr
    py = f"{proj}/.venv/bin/python"
    planned = [line[2:] for line in res.stdout.splitlines() if line.startswith("+ ")]
    assert planned == [
        f"uv venv --python 3.12 {proj}/.venv",
        f"uv pip install --python {py} -e {proj}[dev,voice]",
        f"{py} -c from faster_whisper import download_model; print('model ready at', download_model('medium'))",
        f"{py} {proj}/scripts/install_native_host.py --browser vivaldi --extension-id {EXT_ID} --install",
        f"{py} {proj}/scripts/register_mcp.py --transport http --profile compact --apply",
        f"{py} {proj}/scripts/install_service.py --install",
    ]
    assert "apt-get install -y ffmpeg" in res.stdout
    assert "Dry run: nothing was changed." in res.stdout
    assert log.read_text(encoding="utf-8") == "" and not (proj / ".venv").exists()


def test_linux_setup_full_run_and_idempotent_second_run(tmp_path: Path) -> None:
    proj, log, env = _setup(tmp_path, uv=True, ffmpeg=True)
    res = _run(
        proj,
        env,
        "--model",
        "base.en",
        "--browser",
        "chromium",
        "--extension-id",
        EXT_ID,
        "--register-mcp",
        "--transport",
        "stdio",
        "--service",
    )
    assert res.returncode == 0, res.stdout + res.stderr
    calls = log.read_text(encoding="utf-8").splitlines()
    assert calls[0] == f"uv venv --python 3.12 {proj}/.venv"
    assert calls[1] == f"uv pip install --python {proj}/.venv/bin/python -e {proj}[dev,voice]"
    py_calls = [c for c in calls if c.startswith("python ")]
    assert py_calls == [
        "python -c from faster_whisper import download_model; print('model ready at', download_model('base.en'))",
        f"python {proj}/scripts/install_native_host.py --browser chromium --extension-id {EXT_ID} --install",
        f"python {proj}/scripts/register_mcp.py --transport stdio --apply",
        f"python {proj}/scripts/install_service.py --install",
    ]

    log.write_text("", encoding="utf-8")
    res2 = _run(proj, env, "--model", "none")
    assert res2.returncode == 0, res2.stderr
    calls2 = log.read_text(encoding="utf-8").splitlines()
    assert calls2 == [f"uv pip install --python {proj}/.venv/bin/python -e {proj}[dev,voice]"]
    assert "uv and ffmpeg are already installed." in res2.stdout
    assert ".venv already exists." in res2.stdout


def test_linux_setup_voice_fallback(tmp_path: Path) -> None:
    proj, log, env = _setup(tmp_path, uv=True, ffmpeg=True, voice_fails=True)
    res = _run(proj, env, "--model", "none")
    assert res.returncode == 0, res.stderr
    calls = log.read_text(encoding="utf-8").splitlines()
    assert calls[-2:] == [
        f"uv pip install --python {proj}/.venv/bin/python -e {proj}[dev,voice]",
        f"uv pip install --python {proj}/.venv/bin/python -e {proj}[dev]",
    ]
    assert "without voice dictation" in res.stderr


def test_setup_dispatcher_routes_linux_and_rejects_unknown_os(tmp_path: Path) -> None:
    proj, _log, env = _setup(tmp_path, os_name="Linux", uv=True, ffmpeg=True)
    res = _run(proj, env, "--dry-run", "--model", "none", script="setup.sh")
    assert res.returncode == 0, res.stderr
    assert "Linux x86_64" in res.stdout

    proj2, _log2, env2 = _setup(tmp_path / "other", os_name="FreeBSD", uv=True)
    res2 = _run(proj2, env2, script="setup.sh")
    assert res2.returncode == 1 and "Unsupported OS: FreeBSD" in res2.stderr


def test_linux_scripts_are_executable() -> None:
    assert os.access(LINUX_SCRIPT, os.X_OK)
    assert os.access(DISPATCH_SCRIPT, os.X_OK)


# --- Linux sandbox deny rules, native host, systemd unit, voice hint --------------------------


async def _noop(_ev: dict[str, Any]) -> None:
    pass


def test_linux_private_home_dirs_denied_in_side_panel_sandbox(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home" / "linuxuser"
    home.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    cfg = HubConfig(config_dir=tmp_path / "conf", runtime_dir=tmp_path / "run")
    path = AgyStreamRunner(cfg, _noop)._write_locked_settings()
    try:
        rules = json.loads(path.read_text(encoding="utf-8"))["permissions"]["deny"]
    finally:
        path.unlink(missing_ok=True)
    deny = [r[len("read_file(") : -1] for r in rules if r.startswith("read_file(") and r.endswith(")")]
    for d in LINUX_PRIVATE_HOME_DIRS:
        assert str(home / d) in deny, f"Missing Linux deny rule for {d}"
    for sample in (
        ".config/google-chrome/Default/Cookies",
        ".config/vivaldi/Default/Login Data",
        ".mozilla/firefox/profile/logins.json",
        "snap/chromium/common/chromium/Default/Cookies",
        ".var/app/com.google.Chrome/config/google-chrome/Default/Cookies",
        ".local/share/keyrings/login.keyring",
        ".local/share/kwalletd/kdewallet.kwl",
    ):
        full = os.path.normpath(str(home / sample))
        assert any(full == d or full.startswith(d.rstrip("/") + "/") for d in deny), sample


def test_linux_native_hosts_browsers_including_vivaldi(tmp_path: Path) -> None:
    f = install_native_host.native_hosts_dir
    assert f("chrome", "linux", tmp_path) == tmp_path / ".config/google-chrome/NativeMessagingHosts"
    assert f("chromium", "linux", tmp_path) == tmp_path / ".config/chromium/NativeMessagingHosts"
    assert f("chrome-beta", "linux", tmp_path) == tmp_path / ".config/google-chrome-beta/NativeMessagingHosts"
    assert f("chrome-canary", "linux", tmp_path) == tmp_path / ".config/google-chrome-unstable/NativeMessagingHosts"
    assert f("brave", "linux", tmp_path) == tmp_path / ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts"
    assert f("vivaldi", "linux", tmp_path) == tmp_path / ".config/vivaldi/NativeMessagingHosts"
    assert f("edge", "linux", tmp_path) == tmp_path / ".config/microsoft-edge/NativeMessagingHosts"
    assert f("vivaldi", "darwin", tmp_path) == tmp_path / "Library/Application Support/Vivaldi/NativeMessagingHosts"


def test_linux_systemd_unit_includes_agy_path_and_ext_pin_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(install_service, "_find_agy_binary", lambda _b: "/opt/agy/bin/agy")
    monkeypatch.setenv("AGY_CHROME_EXTENSION_IDS", EXT_ID)
    monkeypatch.setenv("AGY_CHROME_STRICT_EXT_ID", "1")
    unit = install_service.build_unit(Path("/opt/proj"), home=tmp_path)
    assert "/opt/agy/bin" in unit
    assert f"Environment=AGY_CHROME_EXTENSION_IDS={EXT_ID}" in unit
    assert "Environment=AGY_CHROME_STRICT_EXT_ID=1" in unit
    assert "UMask=0077" in unit and "NoNewPrivileges=true" in unit


def test_linux_voice_missing_ffmpeg_hint_mentions_apt_dnf_pacman(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(voice_mod, "_find_ffmpeg", lambda: None)
    dummy_audio = tmp_path / "clip.webm"
    dummy_audio.write_bytes(b"\x00")

    monkeypatch.setattr(sys, "platform", "linux")
    with pytest.raises(RuntimeError) as linux_err:
        voice_mod._decode_to_float32_16k(dummy_audio)
    msg = str(linux_err.value)
    assert "apt install ffmpeg" in msg and "dnf install ffmpeg" in msg and "pacman -S ffmpeg" in msg

    monkeypatch.setattr(sys, "platform", "darwin")
    with pytest.raises(RuntimeError) as mac_err:
        voice_mod._decode_to_float32_16k(dummy_audio)
    assert "brew install ffmpeg" in str(mac_err.value)


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_cdp_input_supports_linux_control_editing_commands() -> None:
    script = """
import { dispatchKey } from './extension/lib/cdp/input.js';
const seen = [];
const mgr = {
  _assertNoBlockingDialog: () => {},
  _sendInputWithDialogGuard: async (_tabId, _method, params) => {
    if (params.type === 'rawKeyDown') seen.push(params.commands || []);
    return { dialogOpened: false };
  },
};
const chords = [
  ['Control+Backspace', ['deleteWordBackward']],
  ['Control+Delete', ['deleteWordForward']],
  ['Control+ArrowLeft', ['moveWordBackward']],
  ['Control+ArrowRight', ['moveWordForward']],
  ['Control+Shift+ArrowLeft', ['moveWordBackwardAndModifySelection']],
  ['Control+Shift+ArrowRight', ['moveWordForwardAndModifySelection']],
  ['Control+Home', ['moveToBeginningOfDocument']],
  ['Control+End', ['moveToEndOfDocument']],
  ['Control+Shift+Home', ['moveToBeginningOfDocumentAndModifySelection']],
  ['Control+Shift+End', ['moveToEndOfDocumentAndModifySelection']],
];
for (const [chord, expected] of chords) {
  seen.length = 0;
  await dispatchKey(mgr, 1, chord);
  if (JSON.stringify(seen[0]) !== JSON.stringify(expected)) {
    console.error(`Mismatch for ${chord}: got ${JSON.stringify(seen[0])}, expected ${JSON.stringify(expected)}`);
    process.exit(1);
  }
}
"""
    res = subprocess.run(
        ["node", "--input-type=module", "-e", script],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert res.returncode == 0, res.stderr or res.stdout

