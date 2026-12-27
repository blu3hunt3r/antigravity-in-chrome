#!/usr/bin/env python3
"""Generate and optionally install the Chrome Native Messaging Host manifest.

By default runs in --dry-run mode and prints the exact manifest and path without
touching Chrome's NativeMessagingHosts folder. Pass --install to write it.
Linux:  ~/.config/google-chrome/NativeMessagingHosts/
macOS:  ~/Library/Application Support/Google/Chrome/NativeMessagingHosts/
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import secrets
import shlex
import stat
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from hub.config import DEFAULT_CONFIG_DIR, write_private_text  # noqa: E402

HOST_NAME = "com.antigravity.chrome_bridge"
EXT_ID_RE = re.compile(r"^[a-p]{32}$")
EXT_ORIGIN_RE = re.compile(r"^chrome-extension://([a-p]{32})/$")

SUPPORTED_BROWSERS = (
    "chrome",
    "chromium",
    "chrome-beta",
    "chrome-canary",
    "brave",
    "vivaldi",
    "arc",
    "edge",
)

_MACOS_BROWSER_SUBDIRS: dict[str, tuple[str, ...]] = {
    "chrome": ("Google", "Chrome"),
    "chromium": ("Chromium",),
    "chrome-beta": ("Google", "Chrome Beta"),
    "chrome-canary": ("Google", "Chrome Canary"),
    "brave": ("BraveSoftware", "Brave-Browser"),
    "vivaldi": ("Vivaldi",),
    "arc": ("Arc", "User Data"),
    "edge": ("Microsoft Edge",),
}

_LINUX_BROWSER_SUBDIRS: dict[str, tuple[str, ...]] = {
    "chrome": ("google-chrome",),
    "chromium": ("chromium",),
    "chrome-beta": ("google-chrome-beta",),
    "chrome-canary": ("google-chrome-unstable",),
    "brave": ("BraveSoftware", "Brave-Browser"),
    "vivaldi": ("vivaldi",),
    "edge": ("microsoft-edge",),
}


def native_hosts_dir(browser: str, platform: str | None = None, home: Path | None = None) -> Path:
    """Per-user NativeMessagingHosts folder for this browser on Linux or macOS."""
    platform = platform or sys.platform
    home = home or Path.home()
    if platform.startswith("linux"):
        parts = _LINUX_BROWSER_SUBDIRS.get(browser)
        if parts is None:
            raise SystemExit(f"Browser {browser!r} is not supported on Linux; use --target-dir to specify the folder.")
        base = home / ".config"
        for p in parts:
            base = base / p
    elif platform == "darwin":
        parts = _MACOS_BROWSER_SUBDIRS.get(browser)
        if parts is None:
            raise SystemExit(f"Browser {browser!r} is not supported on macOS; use --target-dir to specify the folder.")
        base = home / "Library" / "Application Support"
        for p in parts:
            base = base / p
    else:
        raise SystemExit(f"Unsupported platform {platform!r}: this script supports Linux and macOS.")
    return base / "NativeMessagingHosts"


def hub_restart_hint(platform: str | None = None) -> str:
    if (platform or sys.platform) == "darwin":
        return (
            "Restart the Hub (launchctl kickstart -k gui/$(id -u)/com.antigravity.chrome-hub, or stop "
            "and re-run ./start_hub.sh) and reload the Chrome extension to apply."
        )
    return "Restart antigravity-chrome-hub.service and reload the Chrome extension to apply."


def wrapper_script_path(project_root: Path) -> Path:
    return project_root / "scripts" / "run_native_host.sh"


def build_wrapper_script(project_root: Path) -> Path:
    """Atomically write the 0700 wrapper script without changing permissions on the repo scripts/ dir."""
    wrapper = wrapper_script_path(project_root)
    wrapper.parent.mkdir(parents=True, exist_ok=True)
    python_bin = project_root / ".venv" / "bin" / "python"
    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        f"export PYTHONPATH={shlex.quote(str(project_root))}",
    ]
    for env_key in ("AGY_CHROME_PORT", "AGY_CHROME_CONFIG_DIR", "AGY_CHROME_RUNTIME_DIR"):
        val = os.environ.get(env_key, "").strip()
        if val:
            lines.append(f"export {env_key}={shlex.quote(val)}")
    lines.append(f'exec {shlex.quote(str(python_bin))} -m hub.native_host "$@"')
    content = "\n".join(lines) + "\n"

    tmp_path = wrapper.with_name(f".{wrapper.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o700)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.chmod(tmp_path, stat.S_IRWXU)
        os.replace(tmp_path, wrapper)
        os.chmod(wrapper, stat.S_IRWXU)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return wrapper


def _merge_allowed_origins(target_path: Path, new_origin: str) -> list[str]:
    """Preserve any existing valid chrome-extension:// origins when re-installing the manifest."""
    origins: list[str] = []
    if target_path.exists():
        try:
            loaded = json.loads(target_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("allowed_origins"), list):
                for item in loaded["allowed_origins"]:
                    cleaned = str(item).strip().lower()
                    if EXT_ORIGIN_RE.match(cleaned) and cleaned not in origins:
                        origins.append(cleaned)
        except Exception:
            pass
    if new_origin not in origins:
        origins.append(new_origin)
    return origins


def main() -> None:
    parser = argparse.ArgumentParser(description="Install Antigravity Chrome Native Messaging Host")
    parser.add_argument(
        "--extension-id",
        required=True,
        help="Exact 32-character Chrome extension ID shown at chrome://extensions",
    )
    parser.add_argument(
        "--install",
        action="store_true",
        help="Write the manifest into Chrome's NativeMessagingHosts directory",
    )
    parser.add_argument(
        "--browser",
        choices=list(SUPPORTED_BROWSERS),
        default="chrome",
        help="Target browser (Linux and macOS)",
    )
    parser.add_argument(
        "--target-dir",
        type=Path,
        default=None,
        help="Override the NativeMessagingHosts directory path",
    )
    args = parser.parse_args()

    ext_id = args.extension_id.strip().lower()
    if not EXT_ID_RE.match(ext_id):
        raise SystemExit(
            f"Invalid Chrome extension ID {ext_id!r}. Expected 32 lowercase characters [a-p]."
        )

    wrapper = wrapper_script_path(PROJECT_ROOT)
    target_dir = args.target_dir.expanduser() if args.target_dir is not None else native_hosts_dir(args.browser)
    target_path = target_dir / f"{HOST_NAME}.json"
    allowed_origins = _merge_allowed_origins(target_path, f"chrome-extension://{ext_id}/")
    manifest = {
        "name": HOST_NAME,
        "description": "Antigravity in Chrome secured local native messaging bridge",
        "path": str(wrapper),
        "type": "stdio",
        "allowed_origins": allowed_origins,
    }

    print(f"Native Host wrapper : {wrapper}")
    print(f"Target manifest path: {target_path}")
    print(json.dumps(manifest, indent=2))

    if not args.install:
        print("\nDry run only. Re-run with --install to register in Chrome.")
        return

    build_wrapper_script(PROJECT_ROOT)
    target_dir.mkdir(parents=True, exist_ok=True)
    write_private_text(target_path, json.dumps(manifest, indent=2) + "\n")
    print(f"\nInstalled {target_path} (mode 0600).")

    # Also pin the local Hub strictly to this extension ID in hub_config.json
    # while preserving existing policy settings and multi-browser pinned IDs.
    hub_cfg_dir = Path(os.environ.get("AGY_CHROME_CONFIG_DIR", str(DEFAULT_CONFIG_DIR)))
    hub_cfg_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(hub_cfg_dir, 0o700)
    hub_cfg_path = hub_cfg_dir / "hub_config.json"
    lock_path = hub_cfg_dir / ".hub_config.lock"
    lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        hub_cfg: dict[str, object] = {}
        if hub_cfg_path.exists():
            try:
                loaded = json.loads(hub_cfg_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    hub_cfg = loaded
            except Exception:
                hub_cfg = {}
        existing_ids = [
            str(x).strip().lower()
            for x in (hub_cfg.get("allowed_extension_ids") if isinstance(hub_cfg.get("allowed_extension_ids"), list) else [])
            if EXT_ID_RE.match(str(x).strip().lower())
        ]
        if ext_id not in existing_ids:
            existing_ids.append(ext_id)
        hub_cfg["allowed_extension_ids"] = existing_ids
        hub_cfg["allow_unpacked_extension_origin"] = False
        write_private_text(hub_cfg_path, json.dumps(hub_cfg, indent=2) + "\n")
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)
    print(f"Pinned Hub Origin policy in {hub_cfg_path} (mode 0600) to {existing_ids}.")
    print(hub_restart_hint())


if __name__ == "__main__":
    main()
