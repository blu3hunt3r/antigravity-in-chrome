"""W9_MACSETUP: scripts/setup_mac.sh, run on Linux with fake uname, brew, uv and python.

The script is copied into a scratch project, so its .venv and every call stay in tmp_path. PATH holds
only the fakes and links to the few real tools the script needs, so "missing" really means missing.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "setup_mac.sh"
EXT_ID = "abcdefghijklmnopabcdefghijklmnop"
REAL_TOOLS = ("bash", "sh", "env", "sed", "grep", "dirname", "cat", "cp", "mkdir", "chmod", "tr")

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="bash not installed")


def _exe(path: Path, body: str) -> None:
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _setup(tmp_path: Path, *, os_name: str = "Darwin", brew: bool = True, uv: bool = False,
           ffmpeg: bool = False, voice_fails: bool = False) -> tuple[Path, Path, dict[str, str]]:
    proj = tmp_path / "proj"
    (proj / "scripts").mkdir(parents=True)
    shutil.copy2(SCRIPT, proj / "scripts" / "setup_mac.sh")
    log = tmp_path / "calls.log"
    log.write_text("")
    fake = tmp_path / "fakebin"
    fake.mkdir()
    real = tmp_path / "realbin"
    real.mkdir()
    for tool in REAL_TOOLS:
        found = shutil.which(tool)
        if found:
            (real / tool).symlink_to(found)
    _exe(fake / "uname", f'case "$1" in -s) echo {os_name} ;; -m) echo arm64 ;; *) echo {os_name} ;; esac\n')
    # The fake uv logs its arguments; "uv venv ... DIR" also makes DIR/bin/python, a fake that logs too
    uv_fake = tmp_path / "uv_fake"
    _exe(uv_fake,
         f'echo "uv $*" >> {log}\n'
         'if [ "$1" = venv ]; then for a in "$@"; do d="$a"; done; mkdir -p "$d/bin"; '
         f'printf "#!/bin/sh\\necho python \\"\\$*\\" >> {log}\\n" > "$d/bin/python"; chmod +x "$d/bin/python"; fi\n'
         + ('case "$*" in *"[dev,voice]"*) exit 1 ;; esac\n' if voice_fails else ""))
    if brew:
        # "brew install uv ffmpeg" puts the fake uv and a fake ffmpeg on PATH, like the real one
        _exe(fake / "brew", f'echo "brew $*" >> {log}\n'
             f'if [ "$1" = install ]; then shift; for t in "$@"; do\n'
             f'  if [ "$t" = uv ]; then cp {uv_fake} {fake}/uv; else printf "#!/bin/sh\\nexit 0\\n" > {fake}/$t; fi\n'
             f'  chmod +x {fake}/$t\ndone; fi\n')
    if uv:
        shutil.copy2(uv_fake, fake / "uv")
    if ffmpeg:
        _exe(fake / "ffmpeg", "exit 0\n")
    env = {
        "PATH": f"{fake}:{real}",
        "HOME": str(tmp_path / "home"),
        "AGY_SETUP_SKIP_DEFAULT_BREW_DIRS": "1",
    }
    return proj, log, env


def _run(proj: Path, env: dict[str, str], *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["bash", str(proj / "scripts" / "setup_mac.sh"), *args], env=env,
                          capture_output=True, text=True, timeout=60, check=False)


def test_w9_refuses_to_run_on_linux(tmp_path: Path) -> None:
    proj, log, env = _setup(tmp_path, os_name="Linux")
    res = _run(proj, env)
    assert res.returncode == 1 and "This script is for macOS (found Linux)" in res.stderr
    assert log.read_text() == ""


def test_w9_stops_with_a_clear_message_without_homebrew(tmp_path: Path) -> None:
    proj, log, env = _setup(tmp_path, brew=False)
    res = _run(proj, env)
    assert res.returncode == 1 and "https://brew.sh" in res.stderr
    assert log.read_text() == ""


@pytest.mark.parametrize("args, text", [
    (["--extension-id", "not-an-id"], "32-letter ID"),
    (["--model", "huge"], "Unknown --model"),
    (["--model"], "--model needs a value"),
    (["--extension-id"], "--extension-id needs a value"),
    (["--bogus"], "Unknown option"),
])
def test_w9_bad_arguments_exit_2(tmp_path: Path, args: list[str], text: str) -> None:
    proj, log, env = _setup(tmp_path)
    res = _run(proj, env, *args)
    assert res.returncode == 2 and text in res.stderr
    assert log.read_text() == ""


def test_w9_dry_run_prints_every_step_and_runs_nothing(tmp_path: Path) -> None:
    proj, log, env = _setup(tmp_path)
    res = _run(proj, env, "--dry-run", "--extension-id", EXT_ID, "--register-mcp", "--service")
    assert res.returncode == 0, res.stderr
    py = f"{proj}/.venv/bin/python"
    planned = [line[2:] for line in res.stdout.splitlines() if line.startswith("+ ")]
    assert planned == [
        "brew install uv ffmpeg",
        f"uv venv --python 3.12 {proj}/.venv",
        f"uv pip install --python {py} -e {proj}[dev,voice]",
        f"{py} -c from faster_whisper import download_model; print('model ready at', download_model('medium'))",
        f"{py} {proj}/scripts/install_native_host.py --extension-id {EXT_ID} --install",
        f"{py} {proj}/scripts/register_mcp.py --apply",
        f"{py} {proj}/scripts/install_service.py --install",
    ]
    assert "Dry run: nothing was changed." in res.stdout
    assert log.read_text() == "" and not (proj / ".venv").exists()


def test_w9_full_run_fetches_everything_then_the_optional_steps(tmp_path: Path) -> None:
    proj, log, env = _setup(tmp_path)
    res = _run(proj, env, "--model", "base.en", "--extension-id", EXT_ID, "--register-mcp", "--service")
    assert res.returncode == 0, res.stdout + res.stderr
    calls = log.read_text().splitlines()
    assert calls[0] == "brew install uv ffmpeg"
    assert calls[1] == f"uv venv --python 3.12 {proj}/.venv"
    assert calls[2] == f"uv pip install --python {proj}/.venv/bin/python -e {proj}[dev,voice]"
    py_calls = [c for c in calls if c.startswith("python ")]
    assert py_calls == [
        "python -c from faster_whisper import download_model; print('model ready at', download_model('base.en'))",
        f"python {proj}/scripts/install_native_host.py --extension-id {EXT_ID} --install",
        f"python {proj}/scripts/register_mcp.py --apply",
        f"python {proj}/scripts/install_service.py --install",
    ]


def test_w9_second_run_skips_done_steps_and_optional_ones_not_asked_for(tmp_path: Path) -> None:
    proj, log, env = _setup(tmp_path, uv=True, ffmpeg=True)
    assert _run(proj, env, "--model", "none").returncode == 0
    log.write_text("")
    res = _run(proj, env, "--model", "none")
    assert res.returncode == 0, res.stderr
    calls = log.read_text().splitlines()
    assert not any(c.startswith("brew install") for c in calls)
    assert not any(c.startswith("uv venv") for c in calls)
    assert calls == [f"uv pip install --python {proj}/.venv/bin/python -e {proj}[dev,voice]"]
    assert "uv and ffmpeg are already installed." in res.stdout and ".venv already exists." in res.stdout
    assert "--extension-id <ID>" in res.stdout and "--register-mcp" in res.stdout and "--service" in res.stdout


def test_w9_falls_back_to_no_voice_when_the_voice_extra_fails(tmp_path: Path) -> None:
    proj, log, env = _setup(tmp_path, uv=True, ffmpeg=True, voice_fails=True)
    res = _run(proj, env, "--model", "none")
    assert res.returncode == 0, res.stderr
    calls = log.read_text().splitlines()
    assert calls[-2:] == [
        f"uv pip install --python {proj}/.venv/bin/python -e {proj}[dev,voice]",
        f"uv pip install --python {proj}/.venv/bin/python -e {proj}[dev]",
    ]
    assert "without voice dictation" in res.stderr


def test_w9_script_is_executable_and_documented() -> None:
    assert os.access(SCRIPT, os.X_OK)
    readme = (ROOT / "README.md").read_text()
    assert "scripts/setup_mac.sh" in readme and "MAC_SETUP_PROMPT.md" in readme
    prompt = (ROOT / "MAC_SETUP_PROMPT.md").read_text()
    assert "scripts/setup_mac.sh --model medium" in prompt and "Do not use sudo" in prompt
