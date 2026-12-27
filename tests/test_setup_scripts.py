"""Setup paths: register_mcp.py (E1), the plugin sidecar launcher (E7), start_hub.sh and the mcp floor (E5, L5)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
import tomllib
from pathlib import Path

import httpx
import pytest

from hub.agy_environment import global_mcp_registration
from tests._helpers import free_port

ROOT = Path(__file__).resolve().parent.parent
SIDECAR_DIR = ROOT / ".agents" / "plugins" / "antigravity-chrome" / "sidecars" / "antigravity-chrome-hub"
MINIMAL_PATH = "/usr/bin:/bin"  # no project .venv, no ~/.local/bin


def _run_register(home: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = {"HOME": str(home), "PATH": MINIMAL_PATH, "PYTHONPATH": str(ROOT)}
    return subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "register_mcp.py"), *args],
        env=env, capture_output=True, text=True, timeout=60, check=False,
    )


# --- E1: register_mcp.py ----------------------------------------------------------------------


def test_e1_register_mcp_check_and_apply_on_agy_style_jsonc(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    missing = _run_register(home, "--check")
    assert missing.returncode == 1
    assert "MISSING" in missing.stdout and "register_mcp.py --apply" in missing.stdout

    cfg = home / ".gemini" / "config" / "mcp_config.json"
    cfg.parent.mkdir(parents=True)
    # agy accepts comments and trailing commas; an earlier disabled entry must be replaced
    cfg.write_text(
        '{\n  // mine\n  "mcpServers": {\n    "other": {"command": "uvx", "args": ["x"],},\n'
        '    "antigravity-chrome": {"command": "/old/python", "disabled": true},\n  },\n}\n',
        encoding="utf-8",
    )
    applied = _run_register(home, "--apply")
    assert applied.returncode == 0, applied.stderr
    data = json.loads(cfg.read_text(encoding="utf-8"))
    assert data["mcpServers"]["other"] == {"command": "uvx", "args": ["x"]}
    entry = data["mcpServers"]["antigravity-chrome"]
    assert entry["command"] == str(ROOT / ".venv" / "bin" / "python")
    assert "disabled" not in entry
    assert list(cfg.parent.glob("mcp_config.json.bak.*")), "existing config must be backed up first"
    assert global_mcp_registration(home)["registered"] is True
    assert _run_register(home, "--check").returncode == 0


def test_e1_readme_step4_is_required() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "### 4. Optional" not in readme
    assert "### 4. Required: Register the Browser Tools with `agy`" in readme
    assert "scripts/register_mcp.py --apply" in readme


# --- E7: plugin sidecar ---------------------------------------------------------------------------


def _sidecar() -> dict:
    return json.loads((SIDECAR_DIR / "sidecar.json").read_text(encoding="utf-8"))


def test_e7_sidecar_command_resolves_without_the_venv_on_path() -> None:
    sc = _sidecar()
    assert shutil.which(sc["command"], path=MINIMAL_PATH), f"{sc['command']!r} is not on a minimal PATH"
    script = SIDECAR_DIR / sc["args"][0]
    assert script.is_file(), "the launcher named in sidecar.json must ship next to it"
    assert "--if-not-running" in sc["args"]


@pytest.mark.integration
def test_e7_sidecar_starts_the_hub_exactly_as_written(tmp_path: Path) -> None:
    """Run sidecar.json's command, args and env from the sidecar folder with no venv on PATH."""
    sc = _sidecar()
    port = free_port()
    env = {
        "PATH": MINIMAL_PATH,
        "HOME": str(tmp_path / "home"),
        **sc.get("env", {}),
        # isolation for the test only: private Hub dirs and port, no agy
        "AGY_CHROME_CONFIG_DIR": str(tmp_path / "conf"),
        "AGY_CHROME_RUNTIME_DIR": str(tmp_path / "run"),
        "AGY_CHROME_PORT": str(port),
        "AGY_BINARY": "nonexistent-agy",
    }
    (tmp_path / "home").mkdir()
    proc = subprocess.Popen(
        [sc["command"], *sc["args"]], cwd=str(SIDECAR_DIR), env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    try:
        health = None
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and proc.poll() is None:
            try:
                health = httpx.get(f"http://127.0.0.1:{port}/health", timeout=1.0, trust_env=False).json()
                break
            except Exception:
                time.sleep(0.2)
        assert proc.poll() is None, f"sidecar exited early:\n{proc.stdout.read() if proc.stdout else ''}"
        assert health and health["status"] == "ok"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def _copy_plugin(fake_root: Path) -> Path:
    dest = fake_root / ".agents" / "plugins" / "antigravity-chrome"
    shutil.copytree(ROOT / ".agents" / "plugins" / "antigravity-chrome", dest)
    return dest / "sidecars" / "antigravity-chrome-hub"


def test_e7_launcher_runs_the_projects_venv_with_the_args(tmp_path: Path) -> None:
    fake_root = tmp_path / "proj with space"
    sidecar_dir = _copy_plugin(fake_root)
    (fake_root / "hub").mkdir(parents=True)
    (fake_root / "hub" / "server.py").write_text("", encoding="utf-8")
    record = tmp_path / "record.json"
    py = fake_root / ".venv" / "bin" / "python"
    py.parent.mkdir(parents=True)
    py.write_text(
        f"#!{sys.executable}\nimport json, os, sys\n"
        f"json.dump({{'argv': sys.argv[1:], 'pythonpath': os.environ.get('PYTHONPATH'), 'cwd': os.getcwd()}}, "
        f"open({str(record)!r}, 'w'))\n",
        encoding="utf-8",
    )
    py.chmod(0o755)
    sc = _sidecar()
    res = subprocess.run([sc["command"], *sc["args"]], cwd=str(sidecar_dir), env={"PATH": MINIMAL_PATH},
                         capture_output=True, text=True, timeout=30, check=False)
    assert res.returncode == 0, res.stderr
    got = json.loads(record.read_text(encoding="utf-8"))
    assert got["argv"] == ["-m", "hub.server", "--if-not-running"]
    assert got["pythonpath"] == str(fake_root)


def test_e7_launcher_explains_a_missing_venv(tmp_path: Path) -> None:
    sidecar_dir = _copy_plugin(tmp_path / "proj")
    sc = _sidecar()
    res = subprocess.run([sc["command"], *sc["args"]], cwd=str(sidecar_dir), env={"PATH": MINIMAL_PATH},
                         capture_output=True, text=True, timeout=30, check=False)
    assert res.returncode == 127
    assert "start_hub.sh" in res.stderr and ".venv/bin/python not found" in res.stderr


# --- E5: start_hub.sh installs the voice extra without making it fatal ---------------------------


def _fake_uv(bin_dir: Path, log: Path, fail_voice: bool) -> None:
    bin_dir.mkdir(parents=True)
    uv = bin_dir / "uv"
    uv.write_text(
        "#!/bin/sh\n"
        f'echo "$*" >> "{log}"\n'
        'if [ "$1" = "venv" ]; then\n'
        '  for a in "$@"; do d="$a"; done\n'
        '  mkdir -p "$d/bin"\n'
        f'  printf \'#!/bin/sh\\necho "python $*" >> "{log}"\\n\' > "$d/bin/python"\n'
        '  chmod +x "$d/bin/python"\n'
        "  exit 0\n"
        "fi\n"
        + ('case "$*" in *"[dev,voice]"*) echo "no wheel for ctranslate2" >&2; exit 1;; esac\n' if fail_voice else "")
        + "exit 0\n",
        encoding="utf-8",
    )
    uv.chmod(0o755)


@pytest.mark.parametrize("fail_voice", [False, True])
def test_e5_start_hub_installs_voice_extra_and_still_starts_if_it_fails(tmp_path: Path, fail_voice: bool) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    shutil.copy2(ROOT / "start_hub.sh", root / "start_hub.sh")
    log = tmp_path / "uv.log"
    _fake_uv(tmp_path / "bin", log, fail_voice)
    res = subprocess.run(["bash", str(root / "start_hub.sh"), "--if-not-running"],
                         env={"PATH": f"{tmp_path / 'bin'}:{MINIMAL_PATH}"},
                         capture_output=True, text=True, timeout=30, check=False)
    assert res.returncode == 0, res.stderr
    lines = log.read_text(encoding="utf-8").splitlines()
    assert any(ln.startswith("venv ") and "--python 3.12" in ln for ln in lines)
    assert any(ln.endswith(f"-e {root}[dev,voice]") for ln in lines)
    assert lines[-1] == "python -m hub.server --if-not-running", "the Hub must start either way"
    if fail_voice:
        assert any(ln.endswith(f"-e {root}[dev]") for ln in lines)
        assert "could not install the voice extra" in res.stderr
        assert f'-e "{root}[voice]"' in res.stderr
    else:
        assert not any(ln.endswith(f"-e {root}[dev]") for ln in lines), "should not double-install when [dev,voice] succeeds"


# --- L5: mcp floor ------------------------------------------------------------------------------


def test_l5_mcp_floor_matches_the_mcpserver_api() -> None:
    from importlib.metadata import version

    from packaging.requirements import Requirement
    from packaging.version import Version

    deps = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["dependencies"]
    req = next(Requirement(d) for d in deps if Requirement(d).name == "mcp")
    # hub/mcp_server.py needs mcp.server.mcpserver.MCPServer: absent from every 1.x release
    for v1 in ("1.10.0", "1.27.0", "1.99.0"):
        assert Version(v1) not in req.specifier, f"{req} still admits mcp {v1}"
    installed = version("mcp")
    assert Version(installed) in req.specifier, f"installed mcp {installed} does not satisfy {req}"
    from mcp.server.mcpserver import MCPServer  # noqa: F401  (the API the floor protects)

    src = (ROOT / "hub" / "mcp_server.py").read_text(encoding="utf-8")
    assert "from mcp.server.mcpserver import MCPServer" in src
