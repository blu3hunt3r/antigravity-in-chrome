#!/usr/bin/env python3
"""Install and start the Hub as a background service for this user.

Linux: a hardened systemd --user unit. macOS: a launchd agent in ~/Library/LaunchAgents.
Without --install it only prints what it would write.
"""

from __future__ import annotations

import argparse
import os
import plistlib
import subprocess
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from hub.agent_runner import _find_agy_binary  # noqa: E402
from hub.config import HubConfig  # noqa: E402
from hub.ipc_server import is_healthy_hub_running  # noqa: E402

SERVICE_NAME = "antigravity-chrome-hub.service"
UNIT_DIR = Path.home() / ".config" / "systemd" / "user"
LAUNCHD_LABEL = "com.antigravity.chrome-hub"
TCC_PROTECTED_SUBDIRS = ("Downloads", "Desktop", "Documents")


def build_unit(project_root: Path, home: Path | None = None) -> str:
    home = home or Path.home()
    python_bin = project_root / ".venv" / "bin" / "python"
    path_parts = [
        f"{home}/.local/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
    ]
    agy_path = _find_agy_binary(os.environ.get("AGY_BINARY", "agy"))
    if agy_path:
        agy_dir = str(Path(agy_path).parent)
        if agy_dir not in path_parts:
            path_parts.append(agy_dir)
    extra_env_lines = []
    for env_key in ("AGY_CHROME_EXTENSION_IDS", "AGY_CHROME_STRICT_EXT_ID"):
        val = os.environ.get(env_key, "").strip()
        if val:
            extra_env_lines.append(f"Environment={env_key}={val}")
    extra_env_block = ("\n" + "\n".join(extra_env_lines)) if extra_env_lines else ""
    return f"""[Unit]
Description=Antigravity in Chrome Secured Local Hub
After=network.target

[Service]
Type=simple
WorkingDirectory={project_root}
ExecStart={python_bin} -m hub.server
Environment=PATH={':'.join(path_parts)}
Environment=PYTHONPATH={project_root}
Environment=PYTHONUNBUFFERED=1{extra_env_block}
UMask=0077
Restart=on-failure
RestartSec=2
NoNewPrivileges=true

[Install]
WantedBy=default.target
"""


def launchd_plist_path(home: Path | None = None) -> Path:
    return (home or Path.home()) / "Library" / "LaunchAgents" / f"{LAUNCHD_LABEL}.plist"


def launchd_log_path(home: Path | None = None) -> Path:
    return (home or Path.home()) / "Library" / "Logs" / "antigravity-chrome-hub.log"


def _is_under_tcc_protected_dir(project_root: Path, home: Path) -> Path | None:
    """Return the macOS TCC-protected ancestor (~/Downloads, ~/Desktop, ~/Documents) if project_root is inside it."""
    try:
        resolved_root = project_root.resolve(strict=False)
    except OSError:
        resolved_root = project_root
    for sub in TCC_PROTECTED_SUBDIRS:
        protected = (home / sub).resolve(strict=False)
        if resolved_root == protected or protected in resolved_root.parents:
            return home / sub
    return None


def _warn_if_tcc_protected(project_root: Path, home: Path) -> None:
    protected = _is_under_tcc_protected_dir(project_root, home)
    if protected is not None:
        print(
            f"Warning: {project_root} is inside macOS privacy-protected folder {protected}.\n"
            "launchd background agents often fail with 'Operation not permitted' when running from\n"
            "~/Downloads, ~/Desktop, or ~/Documents. Consider moving the repository to a non-TCC\n"
            "location such as ~/src/antigravity-in-chrome.",
            file=sys.stderr,
        )


def build_launchd_plist(project_root: Path, home: Path | None = None) -> bytes:
    """The launchd agent: same command, environment and restart rule as the systemd unit.

    PATH adds /opt/homebrew/bin (Homebrew on Apple Silicon), system sbin dirs, and the
    resolved `agy` directory so the Hub finds ffmpeg, agy, and system tools.
    Umask 0o077 matches UMask=0077. KeepAlive with SuccessfulExit false restarts it only after a
    failure, like Restart=on-failure.
    """
    home = home or Path.home()
    python_bin = project_root / ".venv" / "bin" / "python"
    log = str(launchd_log_path(home))
    path_parts = [
        f"{home}/.local/bin",
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
        "/usr/sbin",
        "/sbin",
        "/opt/homebrew/sbin",
    ]
    agy_path = _find_agy_binary(os.environ.get("AGY_BINARY", "agy"))
    if agy_path:
        agy_dir = str(Path(agy_path).parent)
        if agy_dir not in path_parts:
            path_parts.append(agy_dir)
    env_vars: dict[str, str] = {
        "PATH": ":".join(path_parts),
        "PYTHONPATH": str(project_root),
        "PYTHONUNBUFFERED": "1",
    }
    for env_key in ("AGY_CHROME_EXTENSION_IDS", "AGY_CHROME_STRICT_EXT_ID"):
        val = os.environ.get(env_key, "").strip()
        if val:
            env_vars[env_key] = val
    plist = {
        "Label": LAUNCHD_LABEL,
        "ProgramArguments": [str(python_bin), "-m", "hub.server"],
        "WorkingDirectory": str(project_root),
        "EnvironmentVariables": env_vars,
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
        "ThrottleInterval": 5,
        "Umask": 0o077,
        "StandardOutPath": log,
        "StandardErrorPath": log,
    }
    return plistlib.dumps(plist)


def _wait_for_launchd_unloaded(target: str, timeout_s: float = 1.5) -> None:
    """Poll launchctl briefly after bootout so bootstrap does not race asynchronous teardown."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        probe = subprocess.run(["launchctl", "print", target], check=False, capture_output=True)
        if probe is None or getattr(probe, "returncode", 1) != 0:
            return
        time.sleep(0.1)


def install_launchd(project_root: Path, install: bool, home: Path | None = None) -> None:
    home = home or Path.home()
    _warn_if_tcc_protected(project_root, home)
    plist_path = launchd_plist_path(home)
    plist_bytes = build_launchd_plist(project_root, home)
    print(f"launchd agent path: {plist_path}\n")
    print(plist_bytes.decode("utf-8"))
    if not install:
        print("Dry run only. Re-run with --install to activate.")
        return

    python_bin = project_root / ".venv" / "bin" / "python"
    if not python_bin.is_file():
        raise SystemExit(
            f"Virtual environment python not found at {python_bin}. "
            "Run ./scripts/setup_mac.sh or ./start_hub.sh first."
        )

    try:
        if is_healthy_hub_running(HubConfig()):
            print(
                "Warning: another Antigravity Chrome Hub process already owns hub.lock and is listening.\n"
                "Stop any foreground ./start_hub.sh instance before relying on launchd, otherwise\n"
                "launchd will repeatedly fail to acquire hub.lock every 5 seconds.",
                file=sys.stderr,
            )
    except Exception:
        pass

    plist_path.parent.mkdir(parents=True, exist_ok=True)
    launchd_log_path(home).parent.mkdir(parents=True, exist_ok=True)
    plist_path.write_bytes(plist_bytes)
    os.chmod(plist_path, 0o600)
    domain = f"gui/{os.getuid()}"
    target = f"{domain}/{LAUNCHD_LABEL}"
    try:
        # 1. Unload any earlier copy first (bootstrap refuses an already-loaded agent)
        bootout = subprocess.run(["launchctl", "bootout", target], check=False, capture_output=True)
        if bootout is not None and getattr(bootout, "returncode", None) == 0:
            _wait_for_launchd_unloaded(target)
        # 2. Enable BEFORE bootstrap so a previously disabled service does not fail with exit 125
        subprocess.run(["launchctl", "enable", target], check=True)
        # 3. Bootstrap with RunAtLoad=True starts the service immediately (no redundant kickstart -k)
        subprocess.run(["launchctl", "bootstrap", domain, str(plist_path)], check=True)
    except subprocess.CalledProcessError as exc:
        err_text = ""
        if getattr(exc, "stderr", None):
            err_text = exc.stderr.decode("utf-8", errors="replace").strip() if isinstance(exc.stderr, bytes) else str(exc.stderr).strip()
        detail = f": {err_text}" if err_text else ""
        raise SystemExit(
            f"launchctl command failed (exit {exc.returncode}){detail}. "
            f"Check {launchd_log_path(home)} or run: launchctl print {target}"
        ) from exc
    print(f"Loaded and started {LAUNCHD_LABEL}. Log: {launchd_log_path(home)}")
    print(f"Stop it with: launchctl bootout {target}")


def uninstall_launchd(home: Path | None = None) -> None:
    home = home or Path.home()
    plist_path = launchd_plist_path(home)
    target = f"gui/{os.getuid()}/{LAUNCHD_LABEL}"
    subprocess.run(["launchctl", "bootout", target], check=False, capture_output=True)
    removed = False
    if plist_path.exists() or plist_path.is_symlink():
        plist_path.unlink(missing_ok=True)
        removed = True
    print(
        f"Unloaded {target}"
        + (f" and removed {plist_path}." if removed else f" ({plist_path} was already absent).")
    )


def status_launchd(home: Path | None = None) -> None:
    home = home or Path.home()
    plist_path = launchd_plist_path(home)
    target = f"gui/{os.getuid()}/{LAUNCHD_LABEL}"
    print(f"Plist : {plist_path} ({'present' if plist_path.exists() else 'missing'})")
    print(f"Log   : {launchd_log_path(home)}")
    res = subprocess.run(["launchctl", "print", target], check=False, capture_output=True, text=True)
    if res is not None and res.returncode == 0:
        print(f"Status: loaded ({target})")
    else:
        print(f"Status: not loaded ({target})")
    try:
        healthy = is_healthy_hub_running(HubConfig())
        print(f"Hub   : {'healthy (lock held & TCP listening)' if healthy else 'not running'}")
    except Exception:
        pass


def install_systemd(project_root: Path, install: bool) -> None:
    unit_text = build_unit(project_root)
    unit_path = UNIT_DIR / SERVICE_NAME
    print(f"Unit path: {unit_path}\n")
    print(unit_text)

    if not install:
        print("Dry run only. Re-run with --install to activate.")
        return

    python_bin = project_root / ".venv" / "bin" / "python"
    if not python_bin.is_file():
        raise SystemExit(
            f"Virtual environment python not found at {python_bin}. Run ./scripts/setup_linux.sh or ./start_hub.sh first."
        )

    try:
        if is_healthy_hub_running(HubConfig()):
            print(
                "Warning: another Antigravity Chrome Hub process already owns hub.lock and is listening.\n"
                "Stop any foreground ./start_hub.sh instance before relying on systemd, otherwise\n"
                "the service may fail to acquire hub.lock.",
                file=sys.stderr,
            )
    except Exception:
        pass

    UNIT_DIR.mkdir(parents=True, exist_ok=True)
    unit_path.write_text(unit_text, encoding="utf-8")
    os.chmod(unit_path, 0o600)
    try:
        subprocess.run(["systemctl", "--user", "daemon-reload"], check=True)
        subprocess.run(["systemctl", "--user", "enable", "--now", SERVICE_NAME], check=True)
        subprocess.run(["systemctl", "--user", "restart", SERVICE_NAME], check=True)
    except FileNotFoundError as exc:
        raise SystemExit(
            "systemctl not found. On systems without systemd (e.g., containers or WSL without systemd), "
            "run ./start_hub.sh directly instead."
        ) from exc
    except subprocess.CalledProcessError as exc:
        raise SystemExit(
            f"systemctl command failed (exit {exc.returncode}). "
            "Ensure a user systemd session is active (XDG_RUNTIME_DIR set, or run ./start_hub.sh directly)."
        ) from exc
    print(f"Enabled and started {SERVICE_NAME}.")
    print(f"Logs: journalctl --user -u {SERVICE_NAME} -f")


def uninstall_systemd() -> None:
    unit_path = UNIT_DIR / SERVICE_NAME
    subprocess.run(["systemctl", "--user", "disable", "--now", SERVICE_NAME], check=False, capture_output=True)
    if unit_path.exists() or unit_path.is_symlink():
        unit_path.unlink(missing_ok=True)
    subprocess.run(["systemctl", "--user", "daemon-reload"], check=False, capture_output=True)
    print(f"Disabled and removed {unit_path}.")


def status_systemd() -> None:
    unit_path = UNIT_DIR / SERVICE_NAME
    print(f"Unit  : {unit_path} ({'present' if unit_path.exists() else 'missing'})")
    try:
        res = subprocess.run(["systemctl", "--user", "is-active", SERVICE_NAME], check=False, capture_output=True, text=True)
        state = (res.stdout or "").strip() if res is not None else "unknown"
    except FileNotFoundError:
        state = "systemd-unavailable"
    print(f"Status: {state or 'inactive'}")
    try:
        healthy = is_healthy_hub_running(HubConfig())
        print(f"Hub   : {'healthy (lock held & TCP listening)' if healthy else 'not running'}")
    except Exception:
        pass


def main() -> None:
    parser = argparse.ArgumentParser(description="Install the Hub as a user service (systemd or launchd)")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--install", action="store_true", help="Write, enable, and start the service")
    group.add_argument("--uninstall", action="store_true", help="Stop, unload, and remove the service")
    group.add_argument("--status", action="store_true", help="Show service installation and runtime status")
    args = parser.parse_args()

    if sys.platform == "darwin":
        if args.uninstall:
            uninstall_launchd()
        elif args.status:
            status_launchd()
        else:
            install_launchd(PROJECT_ROOT, args.install)
    elif sys.platform.startswith("linux"):
        if args.uninstall:
            uninstall_systemd()
        elif args.status:
            status_systemd()
        else:
            install_systemd(PROJECT_ROOT, args.install)
    else:
        raise SystemExit(f"Unsupported platform {sys.platform!r}: this script supports Linux and macOS.")


if __name__ == "__main__":
    main()
