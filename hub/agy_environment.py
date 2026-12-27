"""Checks of the local `agy` setup that the side-panel agent depends on.

Three things decide whether the side-panel agent can work safely, and none is visible from the
`agy` command line the Hub builds:

1. Browser tools (E1). agy 1.5.x has no command-line flag and no `--settings` key that adds an MCP
   server for one session. It reads MCP servers only from `~/.gemini/config/mcp_config.json` and
   from enabled plugins. The side-panel agy runs in an empty, untrusted working directory, so the
   only way it gets the `antigravity-chrome` tools is the global entry that
   `scripts/register_mcp.py --apply` writes. `global_mcp_registration()` checks that entry.

2. Terminal sandbox (M14). agy's terminal sandbox needs unprivileged user namespaces. When the
   kernel blocks them, agy logs `Terminal sandbox unavailable: <reason>` to its own log
   (`~/.gemini/antigravity-cli/cli.log` -> `log/cli-*.log`) and runs without that isolation even
   when started with `--sandbox`. `detect_terminal_sandbox()` reads agy's own report first and
   falls back to the kernel settings when agy has not written a log yet.

3. Tool permission (N7). agy's `toolPermission` setting decides whether agy runs its own tools
   without asking. agy 1.5.23's own files name four values: `request-review` (agy's default),
   `strict`, `proceed-in-sandbox` and `always-proceed` (its bundled Antigravity reference and its
   release notes). The CLI reads it from `~/.gemini/antigravity-cli/settings.json`, and `--settings`
   takes "settings.json keys" "for this session only, never saved". The Hub writes `toolPermission`
   into the side-panel agy's `--settings` file. HubConfig.agent_tool_permission defaults to
   `request-review`: a real agy 1.5.23 check (2026-12-04, Hub argv, stream-json) showed the browser
   tools, the allowlisted reads and search_web still run, a read outside the allow list is soft-denied
   within the turn ("Print mode: soft-denying tool confirmation"), and nothing hangs. `strict`
   soft-denied every browser tool call (call_mcp_tool) despite the mcp() allow rule. The value
   "inherit" writes nothing, so agy uses the user's own value; an invalid value falls back to the
   default. `tool_permission_status()` reports both, and an inherited `always-proceed` is a warning:
   then the Hub's deny rules are the only barrier between page content and agy's own tools.

`check_agent_environment()` runs all three; `agent_environment_notices()` turns problems into the
`agent_notice` events the Hub shows in the side panel and prints in its status.
"""

from __future__ import annotations

import inspect
import json
import os
import re
import shutil
import sys
import time
from pathlib import Path
from typing import Any

MCP_SERVER_NAME = "antigravity-chrome"
REGISTER_COMMAND = ".venv/bin/python scripts/register_mcp.py --apply"

# agy's toolPermission values (N7). Its default is request-review.
AGY_TOOL_PERMISSIONS = ("request-review", "strict", "proceed-in-sandbox", "always-proceed")
# The Hub's default for the side-panel agy, and the value that means "write nothing, use the user's own"
DEFAULT_AGENT_TOOL_PERMISSION = "request-review"
TOOL_PERMISSION_INHERIT = "inherit"
TOOL_PERMISSION_PIN_HINT = (
    'remove "agent_tool_permission": "inherit" from the Hub\'s hub_config.json (or unset '
    "AGY_CHROME_AGENT_TOOL_PERMISSION) and restart the Hub. The side-panel agent then uses "
    '"request-review", the Hub\'s default ("strict" blocks the browser tools in agy 1.5.23).'
)


def resolve_tool_permission_pin(pinned: str | None) -> tuple[str | None, str | None]:
    """(value the Hub writes into agy's --settings or None to inherit, the invalid raw value or None)."""
    raw = (pinned or "").strip().lower() or None
    if raw is None or raw == TOOL_PERMISSION_INHERIT:
        return None, None
    if raw in AGY_TOOL_PERMISSIONS:
        return raw, None
    # Fail safe: an unknown value never silently hands the side panel the user's own setting
    return DEFAULT_AGENT_TOOL_PERMISSION, raw

SANDBOX_UNAVAILABLE_RE = re.compile(r"Terminal sandbox unavailable:\s*(?P<reason>[^\r\n]+)")
# Non-sandboxed utility subcommands (like `agy models`) write cli-*.log without initializing a sandbox.
_NON_SANDBOX_LOG_RE = re.compile(
    r"(?:\bfetching\s+models\b|\bsubcommand[=:\s]+models\b|\bagy\s+models\b|\"models\")",
    re.IGNORECASE,
)
# agy writes the sandbox line while it starts, so it sits near the top of each log file.
_LOG_HEAD_BYTES = 1024 * 1024
_LOG_TAIL_BYTES = 256 * 1024
# A log younger than this may belong to an agy that is still starting; look at the next one too.
_FRESH_LOG_SECONDS = 10.0
_MAX_REASON_CHARS = 300


# Default isolated `~/.gemini/<name>` directory for Chrome Side Panel sessions so
# browser chats, prewarms, and probes never clutter `~/.gemini/antigravity-cli`.
DEFAULT_AGY_APP_DATA_DIR = "antigravity-chrome"
_AGY_DEFAULT_APP_DATA_ALIASES = frozenset({"default", "inherit", "none", "antigravity-cli"})
_AGY_RESERVED_APP_DATA_NAMES = frozenset(
    {
        "config",
        "settings.json",
        "oauth_creds.json",
        "google_accounts.json",
        "extensions",
        "antigravity",
        "antigravity-oauth-token",
        "mcp",
        "plugins",
    }
)
_AGY_APP_DATA_DIR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def normalize_agy_app_data_dir(raw: str | None) -> str | None:
    """Validate and normalize an `agy --app_data_dir` directory name.

    Returns a safe relative directory name under `~/.gemini/`, or `None` when the
    caller explicitly opted into agy's default directory (`default`/`inherit`/`antigravity-cli`).
    Empty strings are rejected so missing/blank values cannot silently disable isolation.
    """
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise ValueError(f"Invalid agy_app_data_dir: {raw!r} (expected string)")
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError(
            "Invalid agy_app_data_dir '': empty string cannot be used; pass None, a directory name, "
            "or 'default' to explicitly opt out"
        )
    lowered = cleaned.lower()
    if lowered in _AGY_DEFAULT_APP_DATA_ALIASES:
        return None
    if (
        cleaned in (".", "..")
        or "/" in cleaned
        or "\\" in cleaned
        or ".." in cleaned
        or lowered in _AGY_RESERVED_APP_DATA_NAMES
        or not _AGY_APP_DATA_DIR_RE.fullmatch(cleaned)
    ):
        raise ValueError(
            f"Invalid agy_app_data_dir {raw!r}: must be a non-reserved directory name under ~/.gemini/ "
            "(alphanumeric start, letters/digits/'.'/'_'/'-', not '.' or '..')"
        )
    return cleaned


def agy_app_data_cli_args(app_data_dir: str | None) -> list[str]:
    """Return validated CLI flags (`['--app_data_dir=<name>']` or `[]`) for `agy`."""
    safe_dir = normalize_agy_app_data_dir(app_data_dir)
    return [f"--app_data_dir={safe_dir}"] if safe_dir else []


def agy_data_dir(home: Path | None = None, app_data_dir: str | None = None) -> Path:
    safe_dir = normalize_agy_app_data_dir(app_data_dir)
    # Explicit `--app_data_dir` in real `agy` always resolves under `~/.gemini/<name>`
    # and ignores `AGY_DATA_DIR`, so it takes precedence when isolated.
    if safe_dir:
        return (home or Path.home()) / ".gemini" / safe_dir
    if home is None:
        env_dir = os.environ.get("AGY_DATA_DIR", "").strip()
        if env_dir:
            return Path(env_dir).expanduser()
    return (home or Path.home()) / ".gemini" / "antigravity-cli"


def resolve_agy_data_dir(
    data_dir_fn: Any = agy_data_dir,
    *,
    home: Path | None = None,
    app_data_dir: str | None = None,
) -> Path:
    """Resolve `agy_data_dir` while honoring test monkeypatches with a 0-arg signature."""
    safe_dir = normalize_agy_app_data_dir(app_data_dir)
    try:
        params = inspect.signature(data_dir_fn).parameters
    except (TypeError, ValueError):
        params = {}
    kwargs: dict[str, Any] = {}
    if home is not None and "home" in params:
        kwargs["home"] = home
    if safe_dir is not None and "app_data_dir" in params:
        kwargs["app_data_dir"] = safe_dir
    return data_dir_fn(**kwargs)


def global_mcp_config_path(home: Path | None = None) -> Path:
    return (home or Path.home()) / ".gemini" / "config" / "mcp_config.json"


def agy_settings_path(home: Path | None = None, app_data_dir: str | None = None) -> Path:
    """The agy CLI's own settings file (where the user's toolPermission lives)."""
    return agy_data_dir(home, app_data_dir=app_data_dir) / "settings.json"


def _strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas outside strings (agy accepts them)."""
    # Pass 1: strip // and /* */ comments outside string literals
    no_comments: list[str] = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            no_comments.append(ch)
            if ch == "\\" and i + 1 < n:
                no_comments.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            no_comments.append(ch)
            i += 1
            continue
        if text.startswith("//", i):
            nl = text.find("\n", i)
            i = n if nl < 0 else nl
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        no_comments.append(ch)
        i += 1

    # Pass 2: strip trailing commas before } or ] outside strings (handles `, // comment\n}`)
    cleaned = "".join(no_comments)
    out: list[str] = []
    i, n = 0, len(cleaned)
    in_str = False
    while i < n:
        ch = cleaned[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(cleaned[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < n and cleaned[j] in " \t\r\n":
                j += 1
            if j < n and cleaned[j] in "}]":
                i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def load_mcp_config_text(text: str) -> dict[str, Any]:
    """Parse mcp_config.json the way agy does (plain JSON, or JSON with comments and trailing commas)."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        data = json.loads(_strip_jsonc(text))
    if not isinstance(data, dict):
        raise ValueError("mcp_config.json must hold a JSON object")
    return data


def global_mcp_registration(
    home: Path | None = None, *, config_path: Path | None = None
) -> dict[str, Any]:
    """Report whether agy will start the `antigravity-chrome` MCP server for every session.

    Returns {"registered": bool, "problem": str, "detail": str, "path": str}. `problem` is "" when
    registered, else one of: not_registered, disabled, unreadable, command_missing.
    """
    path = config_path.expanduser() if config_path is not None else global_mcp_config_path(home)
    result: dict[str, Any] = {"registered": False, "problem": "", "detail": "", "path": str(path)}
    try:
        text = path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        result.update(problem="not_registered", detail=f"{path} does not exist")
        return result
    except OSError as exc:
        result.update(problem="unreadable", detail=f"cannot read {path}: {exc.strerror or exc}")
        return result
    try:
        data = load_mcp_config_text(text)
    except (ValueError, json.JSONDecodeError) as exc:
        result.update(problem="unreadable", detail=f"cannot parse {path}: {exc}")
        return result
    servers = data.get("mcpServers")
    entry = servers.get(MCP_SERVER_NAME) if isinstance(servers, dict) else None
    if not isinstance(entry, dict):
        result.update(problem="not_registered", detail=f"{path} has no {MCP_SERVER_NAME!r} server")
        return result
    if entry.get("disabled") is True:
        result.update(problem="disabled", detail=f"the {MCP_SERVER_NAME!r} server is disabled in {path}")
        return result
    # Streamable HTTP MCP registration (`url` or `serverUrl`) has no local stdio `command`.
    http_url = entry.get("url") or entry.get("serverUrl")
    if isinstance(http_url, str) and http_url.strip().startswith(("http://", "https://")):
        result["registered"] = True
        result["transport"] = "http"
        return result
    command = entry.get("command")
    if not isinstance(command, str) or not command.strip():
        result.update(
            problem="command_missing",
            detail=f"the {MCP_SERVER_NAME!r} server entry in {path} has no command",
        )
        return result
    cmd = command.strip()
    if os.path.isabs(cmd):
        usable = os.path.isfile(cmd) and os.access(cmd, os.X_OK)
    else:
        search_path = os.environ.get("PATH", "")
        if sys.platform == "darwin":
            parts = [p for p in search_path.split(os.pathsep) if p]
            for extra in (str(Path.home() / ".local" / "bin"), "/opt/homebrew/bin", "/usr/local/bin"):
                if extra not in parts:
                    parts.append(extra)
            search_path = os.pathsep.join(parts)
        usable = shutil.which(cmd, path=search_path or None) is not None
    if not usable:
        result.update(
            problem="command_missing",
            detail=f"the {MCP_SERVER_NAME!r} server command {cmd!r} in {path} cannot be run",
        )
        return result
    result["registered"] = True
    return result


def _read_log_text(path: Path) -> str:
    with path.open("rb") as fh:
        head = fh.read(_LOG_HEAD_BYTES)
        try:
            size = os.fstat(fh.fileno()).st_size
        except OSError:
            size = len(head)
        tail = b""
        if size > _LOG_HEAD_BYTES:
            fh.seek(max(_LOG_HEAD_BYTES, size - _LOG_TAIL_BYTES))
            tail = fh.read(_LOG_TAIL_BYTES)
    return (head + b"\n" + tail).decode("utf-8", errors="replace")


def _newest_agy_logs(data_dir: Path, limit: int = 3) -> list[Path]:
    """agy's own logs, newest first: the cli.log target, log/cli-*.log, and log/acp-server-*.log."""
    found: list[tuple[float, Path]] = []
    seen: set[Path] = set()
    candidates: list[Path] = []
    link = data_dir / "cli.log"
    try:
        if link.exists():
            candidates.append(link.resolve())
    except OSError:
        pass
    for pattern in ("cli-*.log", "acp-server-*.log"):
        try:
            candidates.extend((data_dir / "log").glob(pattern))
        except OSError:
            pass
    for cand in candidates:
        try:
            real = cand.resolve()
            if real in seen or not real.is_file():
                continue
            seen.add(real)
            found.append((real.stat().st_mtime, real))
        except OSError:
            continue
    found.sort(key=lambda item: item[0], reverse=True)
    return [p for _, p in found[:limit]]


def _sandbox_report_from_logs(data_dir: Path) -> dict[str, Any] | None:
    """agy's own verdict from its newest log, or None when there is no log to read."""
    logs = _newest_agy_logs(data_dir)
    if not logs:
        return None
    checked: list[str] = []
    now = time.time()
    for idx, log_path in enumerate(logs):
        try:
            text = _read_log_text(log_path)
            mtime = log_path.stat().st_mtime
        except OSError:
            continue
        matches = list(SANDBOX_UNAVAILABLE_RE.finditer(text))
        if matches:
            reason = " ".join(matches[-1].group("reason").split())[:_MAX_REASON_CHARS]
            return {"available": False, "reason": reason, "source": "agy_log", "log": str(log_path)}
        # Skip non-sandboxed utility runs (such as `agy models`) so they never falsely report available=True.
        if _NON_SANDBOX_LOG_RE.search(text) and "--sandbox" not in text:
            continue
        checked.append(str(log_path))
        # A just-created log may be from an agy that has not logged its sandbox state yet.
        if now - mtime >= _FRESH_LOG_SECONDS or idx == len(logs) - 1:
            return {"available": True, "reason": "", "source": "agy_log", "log": str(log_path)}
    if not checked:
        return None
    return {"available": True, "reason": "", "source": "agy_log", "log": checked[-1]}


def _read_proc_value(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return None


def _kernel_userns_block(proc_root: Path) -> str | None:
    """The kernel setting that stops unprivileged user namespaces (and so agy's sandbox), if any."""
    if _read_proc_value(proc_root / "sys" / "kernel" / "apparmor_restrict_unprivileged_userns") == "1":
        return (
            "AppArmor restricts unprivileged user namespaces "
            "(kernel.apparmor_restrict_unprivileged_userns = 1)"
        )
    if _read_proc_value(proc_root / "sys" / "kernel" / "unprivileged_userns_clone") == "0":
        return "unprivileged user namespaces are disabled (kernel.unprivileged_userns_clone = 0)"
    if _read_proc_value(proc_root / "sys" / "user" / "max_user_namespaces") == "0":
        return "user namespaces are disabled (user.max_user_namespaces = 0)"
    return None


def detect_terminal_sandbox(
    home: Path | None = None,
    proc_root: Path | None = None,
    platform: str | None = None,
    app_data_dir: str | None = None,
) -> dict[str, Any]:
    """Report whether agy's terminal sandbox works on this machine.

    Returns {"available": True | False | None, "reason": str, "source": str}. agy's own log line
    wins; the kernel/platform check is used only when agy has no log yet. None means unknown.
    """
    from_logs = _sandbox_report_from_logs(agy_data_dir(home, app_data_dir=app_data_dir))
    if from_logs is not None:
        return from_logs
    if platform is not None:
        if platform.startswith("linux"):
            blocked = _kernel_userns_block(proc_root or Path("/proc"))
            if blocked:
                return {"available": False, "reason": blocked, "source": "kernel"}
        return {"available": None, "reason": "", "source": "none"}
    # When a caller passes an explicit proc_root (e.g. unit/integration tests on macOS),
    # inspect it regardless of host platform.
    if proc_root is not None:
        blocked = _kernel_userns_block(proc_root)
        if blocked:
            return {"available": False, "reason": blocked, "source": "kernel"}
        return {"available": None, "reason": "", "source": "none"}
    if sys.platform.startswith("linux"):
        blocked = _kernel_userns_block(Path("/proc"))
        if blocked:
            return {"available": False, "reason": blocked, "source": "kernel"}
    elif sys.platform == "darwin":
        if not os.access("/usr/bin/sandbox-exec", os.X_OK):
            return {
                "available": False,
                "reason": "macOS Seatbelt (/usr/bin/sandbox-exec) is unavailable",
                "source": "seatbelt",
            }
    return {"available": None, "reason": "", "source": "none"}


def inherited_tool_permission(
    home: Path | None = None,
    app_data_dir: str | None = None,
) -> dict[str, Any]:
    """The toolPermission in the active agy settings, which a side-panel agy inherits unless pinned.

    Returns {"value": str | None, "path": str, "problem": str}. Only this one key is read and
    reported. `problem` is "" or "unreadable"; a missing file or key gives value None (agy's default).
    """
    path = agy_settings_path(home, app_data_dir=app_data_dir)
    result: dict[str, Any] = {"value": None, "path": str(path), "problem": ""}
    try:
        text = path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        return result
    except OSError:
        result["problem"] = "unreadable"
        return result
    try:
        data = load_mcp_config_text(text)
    except (ValueError, json.JSONDecodeError):
        result["problem"] = "unreadable"
        return result
    value = data.get("toolPermission")
    if isinstance(value, str) and value.strip():
        result["value"] = value.strip()[:64]
    return result


def tool_permission_status(
    pinned: str | None = None,
    home: Path | None = None,
    *,
    app_data_dir: str | None = None,
) -> dict[str, Any]:
    """Which toolPermission the side-panel agy runs with, and who chose it (N7).

    `pinned` is HubConfig.agent_tool_permission. A valid pin is written into the agy's --settings
    file; an invalid one is reported and replaced by the default. None or "inherit" means no pin, so
    agy uses the inherited value.
    """
    valid_pin, invalid = resolve_tool_permission_pin(pinned)
    inherited = inherited_tool_permission(home, app_data_dir=app_data_dir)
    return {
        "pinned": valid_pin,
        "pinned_invalid": invalid,
        "inherited": inherited["value"],
        "inherited_from": inherited["path"],
        "inherited_problem": inherited["problem"],
        # None: neither is set, so agy uses its own default (request-review)
        "effective": valid_pin or inherited["value"],
        "set_by": "hub" if valid_pin else "inherited",
    }


def check_agent_environment(
    home: Path | None = None,
    proc_root: Path | None = None,
    *,
    pinned_tool_permission: str | None = None,
    app_data_dir: str | None = None,
) -> dict[str, Any]:
    return {
        "browser_tools": global_mcp_registration(home),
        "terminal_sandbox": detect_terminal_sandbox(home, proc_root, app_data_dir=app_data_dir),
        "tool_permission": tool_permission_status(pinned_tool_permission, home, app_data_dir=app_data_dir),
        "checked_at": int(time.time() * 1000),
    }


def agent_environment_notices(
    status: dict[str, Any], *, allow_workspace_tools: bool = False
) -> list[dict[str, Any]]:
    """Side-panel warnings for the problems in a check_agent_environment() result."""
    notices: list[dict[str, Any]] = []
    tools = status.get("browser_tools") or {}
    if tools and not tools.get("registered"):
        notices.append(
            {
                "type": "agent_notice",
                "level": "warning",
                "code": "browser_tools_missing",
                "message": (
                    "The side-panel agent has no browser tools: agy does not have the "
                    f"{MCP_SERVER_NAME} MCP server ({tools.get('detail') or tools.get('problem')}). "
                    f"Run `{REGISTER_COMMAND}` in the project folder (README step 4), then restart the Hub."
                ),
            }
        )
    sandbox = status.get("terminal_sandbox") or {}
    if sandbox.get("available") is False:
        reason = sandbox.get("reason") or "unknown reason"
        if allow_workspace_tools:
            effect = "Workspace tools are on, so the agent's shell commands run without that isolation."
        else:
            effect = "The Hub's deny rules still block the agent's shell commands and file writes."
        notices.append(
            {
                "type": "agent_notice",
                "level": "warning",
                "code": "terminal_sandbox_unavailable",
                "message": (
                    f"agy's terminal sandbox is unavailable on this machine: {reason}. "
                    f"The Hub passes --sandbox, but agy runs without it. {effect}"
                ),
            }
        )
    perm = status.get("tool_permission") or {}
    if perm.get("pinned_invalid"):
        notices.append(
            {
                "type": "agent_notice",
                "level": "warning",
                "code": "tool_permission_pin_invalid",
                "message": (
                    f"The Hub's agent_tool_permission {perm['pinned_invalid']!r} is not an agy "
                    f"toolPermission ({', '.join(AGY_TOOL_PERMISSIONS)}) or \"{TOOL_PERMISSION_INHERIT}\", "
                    f"so the Hub uses its default {DEFAULT_AGENT_TOOL_PERMISSION!r} for the side-panel agent."
                ),
            }
        )
    if not perm.get("pinned") and perm.get("inherited") == "always-proceed":
        notices.append(
            {
                "type": "agent_notice",
                "level": "warning",
                "code": "tool_permission_always_proceed",
                "message": (
                    'The side-panel agent inherits toolPermission "always-proceed" from '
                    f"{perm.get('inherited_from') or 'your agy settings'}: agy runs its own tools "
                    "without asking, so the Hub's deny rules are the only barrier between web pages "
                    f"and agy's tools. To stop inheriting it, {TOOL_PERMISSION_PIN_HINT}"
                ),
            }
        )
    return notices
