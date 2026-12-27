#!/usr/bin/env python3
"""Show, check or register the `antigravity-chrome` MCP server globally for Antigravity.

Supports both:
- `--transport stdio` (default): legacy AF_UNIX stdio bridge (`hub.mcp_server`)
- `--transport http`: zero-hop in-process Streamable HTTP endpoint (`/mcp/compact` by default, or `/mcp` with `--profile full`) with Bearer auth

Defaults to dry-run (never edits `~/.gemini/config/mcp_config.json` unless `--apply` is passed).
`--check` reports whether the entry is in place (exit code 0) or not (exit code 1).
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from hub.agy_environment import (  # noqa: E402
    MCP_SERVER_NAME,
    global_mcp_registration,
    load_mcp_config_text,
)
from hub.config import HubConfig  # noqa: E402
from hub.mcp_http import load_or_create_mcp_http_token, mcp_http_token_path  # noqa: E402
from hub.storage import advisory_file_lock, atomic_write_private_text  # noqa: E402

GLOBAL_MCP_CONFIG = Path.home() / ".gemini" / "config" / "mcp_config.json"


def build_entry(project_root: Path) -> dict[str, Any]:
    """Build the stdio MCP server config entry."""
    return {
        "command": str(project_root / ".venv" / "bin" / "python"),
        "args": ["-m", "hub.mcp_server"],
        "env": {
            "PYTHONPATH": str(project_root),
            "PYTHONUNBUFFERED": "1",
        },
    }


def build_http_entry(url: str, token: str) -> dict[str, Any]:
    """Build the Streamable HTTP MCP server config entry with Bearer auth."""
    return {
        "url": url,
        "serverUrl": url,
        "headers": {
            "Authorization": f"Bearer {token}",
        },
    }


def _default_mcp_http_url(cfg: HubConfig, profile: str = "compact") -> str:
    host = f"[{cfg.host}]" if ":" in cfg.host else cfg.host
    path = "/mcp/compact" if profile == "compact" else "/mcp"
    return f"http://{host}:{cfg.port}{path}"


def check_http_registration(config_path: Path) -> dict[str, Any]:
    """Check whether `config_path` has an enabled HTTP MCP entry with Bearer authorization."""
    result: dict[str, Any] = {"registered": False, "problem": "", "detail": "", "path": str(config_path)}
    try:
        text = config_path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        result.update(problem="not_registered", detail=f"{config_path} does not exist")
        return result
    except OSError as exc:
        result.update(problem="unreadable", detail=f"cannot read {config_path}: {exc.strerror or exc}")
        return result
    try:
        data = load_mcp_config_text(text)
    except (ValueError, json.JSONDecodeError) as exc:
        result.update(problem="unreadable", detail=f"cannot parse {config_path}: {exc}")
        return result
    servers = data.get("mcpServers")
    entry = servers.get(MCP_SERVER_NAME) if isinstance(servers, dict) else None
    if not isinstance(entry, dict):
        result.update(problem="not_registered", detail=f"{config_path} has no {MCP_SERVER_NAME!r} server")
        return result
    if entry.get("disabled") is True:
        result.update(problem="disabled", detail=f"the {MCP_SERVER_NAME!r} server is disabled in {config_path}")
        return result
    url = entry.get("url") or entry.get("serverUrl")
    if not isinstance(url, str) or not url.strip().startswith(("http://", "https://")):
        result.update(problem="url_missing", detail=f"the {MCP_SERVER_NAME!r} HTTP entry has no valid url")
        return result
    headers = entry.get("headers")
    auth = headers.get("Authorization") if isinstance(headers, dict) else None
    if not isinstance(auth, str) or not auth.strip().lower().startswith("bearer "):
        result.update(
            problem="auth_missing",
            detail=f"the {MCP_SERVER_NAME!r} HTTP entry is missing a Bearer Authorization header",
        )
        return result
    result["registered"] = True
    return result


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="Register antigravity-chrome MCP server in ~/.gemini/config/mcp_config.json"
    )
    parser.add_argument(
        "--transport",
        choices=("stdio", "http"),
        default="stdio",
        help="MCP transport mode: 'stdio' (default fallback) or 'http' (in-process Hub HTTP MCP)",
    )
    parser.add_argument(
        "--profile",
        choices=("compact", "full"),
        default="compact",
        help="HTTP MCP catalog profile: 'compact' (/mcp/compact, default, 27 tools) or 'full' (/mcp, 44 tools)",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Write the entry (backing up existing mcp_config.json first)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the generated MCP config entry without modifying mcp_config.json",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Only report whether agy has the entry the Side Panel agent needs (exit 1 if not)",
    )
    parser.add_argument(
        "--config-path",
        type=Path,
        default=None,
        help="Override path to mcp_config.json (defaults to ~/.gemini/config/mcp_config.json)",
    )
    parser.add_argument(
        "--runtime-dir",
        type=Path,
        default=None,
        help="Override Hub runtime directory containing mcp_http_token (for --transport http)",
    )
    parser.add_argument(
        "--url",
        type=str,
        default=None,
        help="Override HTTP MCP endpoint URL (defaults to http://<host>:<port>/mcp/compact, or /mcp with --profile full)",
    )
    args = parser.parse_args(argv)

    config_path = args.config_path.expanduser() if args.config_path is not None else GLOBAL_MCP_CONFIG

    if args.check:
        if args.transport == "http":
            status = check_http_registration(config_path)
            if status["registered"]:
                print(f"OK: antigravity-chrome (http) is registered in {status['path']}.")
                sys.exit(0)
            print(f"MISSING: {status['detail'] or status['problem']}.")
            print("Register the HTTP MCP endpoint with:")
            print("  .venv/bin/python scripts/register_mcp.py --transport http --apply")
            sys.exit(1)

        status = global_mcp_registration(config_path=config_path)
        if status["registered"]:
            print(f"OK: antigravity-chrome is registered in {status['path']}.")
            sys.exit(0)
        print(f"MISSING: {status['detail'] or status['problem']}.")
        print("The Side Panel agent has no browser tools until you run:")
        print("  .venv/bin/python scripts/register_mcp.py --apply")
        sys.exit(1)

    if args.transport == "http":
        cfg = HubConfig()
        runtime_dir = args.runtime_dir.expanduser() if args.runtime_dir is not None else cfg.runtime_dir
        mcp_url = (
            args.url.strip()
            if isinstance(args.url, str) and args.url.strip()
            else _default_mcp_http_url(cfg, profile=args.profile)
        )
        token = load_or_create_mcp_http_token(runtime_dir)
        entry = build_http_entry(mcp_url, token)
        print("MCP server entry for 'antigravity-chrome':")
        print(json.dumps({MCP_SERVER_NAME: entry}, indent=2))
        print(f"\nToken file: {mcp_http_token_path(runtime_dir)} (mode 0600)")
        print("\nEquivalent CLI command:")
        print(
            f'  agy mcp add --type http --header "Authorization: Bearer {token}" '
            f"{MCP_SERVER_NAME} {mcp_url}"
        )
    else:
        entry = build_entry(PROJECT_ROOT)
        print("MCP server entry for 'antigravity-chrome':")
        print(json.dumps({MCP_SERVER_NAME: entry}, indent=2))
        print("\nEquivalent CLI command:")
        print(
            f'  agy mcp add {MCP_SERVER_NAME} -- "{entry["command"]}" -m hub.mcp_server'
        )

    if args.dry_run or not args.apply:
        print(f"\nDry run only. Re-run with --apply to update {config_path}.")
        return

    if args.transport == "stdio":
        python_bin = Path(entry["command"])
        if not python_bin.is_file():
            raise SystemExit(
                f"Virtual environment python not found at {python_bin}. "
                "Run ./scripts/setup_mac.sh or ./start_hub.sh first."
            )

    config_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = config_path.parent / ".mcp_config.lock"
    with advisory_file_lock(lock_path):
        data: dict[str, Any] = {"mcpServers": {}}
        if config_path.exists():
            ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            backup = config_path.with_suffix(f".json.bak.{ts}")
            shutil.copy2(config_path, backup)
            print(f"Backed up existing config to {backup}")
            # agy accepts comments and trailing commas in this file; read it the same way
            data = load_mcp_config_text(config_path.read_text(encoding="utf-8-sig"))
            if not isinstance(data.get("mcpServers"), dict):
                data["mcpServers"] = {}

        data["mcpServers"][MCP_SERVER_NAME] = entry
        atomic_write_private_text(config_path, json.dumps(data, indent=2) + "\n")
    print(f"Updated {config_path} (mode 0600).")
    print("Restart the Hub so the Side Panel agent starts again with the browser tools.")


if __name__ == "__main__":
    main()
