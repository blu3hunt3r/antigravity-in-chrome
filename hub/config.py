"""Configuration and secure credential storage for the Antigravity Chrome Hub."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sys
from dataclasses import dataclass, field
from pathlib import Path

from hub.agy_environment import (
    DEFAULT_AGENT_TOOL_PERMISSION,
    DEFAULT_AGY_APP_DATA_DIR,
    agy_data_dir,
    normalize_agy_app_data_dir,
)
from hub.storage import advisory_file_lock, atomic_write_private_text, ensure_private_dir

_EXT_ID_LOWER_RE = __import__("re").compile(r"^[a-p]{32}$")


def _parse_bounded_float_env(name: str, default: float, min_val: float, max_val: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = float(raw)
    except ValueError:
        return default
    if val != val:  # NaN
        return default
    return max(min_val, min(max_val, val))

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_DIR = Path.home() / ".config" / "antigravity-chrome"
DEFAULT_RUNTIME_DIR = Path.home() / ".local" / "share" / "antigravity-chrome"

_ensure_private_dir = ensure_private_dir
write_private_text = atomic_write_private_text

# macOS caps sockaddr_un.sun_path at 104 bytes (103 + NUL). Keep a small safety margin.
MAX_UNIX_SOCKET_PATH_BYTES = 100
VALID_AGENT_BACKENDS = frozenset({"auto", "acp", "cli"})
VALID_MCP_PROFILES = frozenset({"compact", "full"})


def resolve_unix_socket_path(requested: Path) -> Path:
    """Return a bindable AF_UNIX socket path within macOS's 104-byte sun_path limit.

    Returns `requested` unchanged when its UTF-8 byte length is <= 100 bytes.
    When longer (for example under macOS $TMPDIR `/private/var/folders/...`), maps
    deterministically to `<realpath(/tmp)>/agychr-<uid>-<sha256[:12]>/hub.sock` (~45 bytes).
    """
    if len(str(requested).encode("utf-8")) <= MAX_UNIX_SOCKET_PATH_BYTES:
        return requested
    # Resolve ONLY the parent directory — never dereference a convenience symlink at
    # `requested` itself, otherwise the hash changes once start_unix_ipc creates the symlink.
    parent_canonical = os.path.normpath(os.path.abspath(str(requested.parent.resolve(strict=False))))
    canonical = os.path.join(parent_canonical, requested.name)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]
    uid = os.getuid() if hasattr(os, "getuid") else 0
    tmp_root = Path(os.path.realpath("/tmp"))
    return tmp_root / f"agychr-{uid}-{digest}" / "hub.sock"


def resolve_connect_socket_path(path: Path) -> Path:
    """Resolve an AF_UNIX path for connecting, dereferencing long convenience symlinks."""
    if path.is_symlink():
        try:
            target = path.resolve(strict=False)
            if len(str(target).encode("utf-8")) <= MAX_UNIX_SOCKET_PATH_BYTES:
                return target
        except OSError:
            pass
    encoded_len = len(str(path).encode("utf-8"))
    if encoded_len <= MAX_UNIX_SOCKET_PATH_BYTES:
        return path
    if path.exists() and not path.is_symlink() and sys.platform.startswith("linux") and encoded_len <= 107:
        return path
    return resolve_unix_socket_path(path)


def load_or_create_token(token_path: Path) -> str:
    """Load the 256-bit shared hub secret, creating it atomically (O_EXCL, 0600) if missing."""
    _ensure_private_dir(token_path.parent)
    if token_path.exists():
        token = token_path.read_text(encoding="utf-8").strip()
        if len(token) >= 32:
            try:
                os.chmod(token_path, 0o600)
            except OSError:
                pass
            return token

    token = secrets.token_urlsafe(32)
    try:
        fd = os.open(str(token_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(token + "\n")
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass
        except BaseException:
            try:
                token_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        try:
            os.chmod(token_path, 0o600)
        except OSError:
            pass
        return token
    except FileExistsError:
        existing = token_path.read_text(encoding="utf-8").strip()
        if len(existing) >= 32:
            try:
                os.chmod(token_path, 0o600)
            except OSError:
                pass
            return existing
        write_private_text(token_path, token + "\n")
        return token


@dataclass
class HubConfig:
    """Runtime configuration for the local hub daemon."""

    host: str = "127.0.0.1"
    port: int = field(
        default_factory=lambda: int(os.environ.get("AGY_CHROME_PORT", "18765"))
    )
    config_dir: Path = field(
        default_factory=lambda: Path(
            os.environ.get("AGY_CHROME_CONFIG_DIR", str(DEFAULT_CONFIG_DIR))
        )
    )
    runtime_dir: Path = field(
        default_factory=lambda: Path(
            os.environ.get("AGY_CHROME_RUNTIME_DIR", str(DEFAULT_RUNTIME_DIR))
        )
    )
    allowed_extension_ids: tuple[str, ...] = field(default_factory=tuple)
    allow_unpacked_extension_origin: bool | None = None
    # Exact "host:port" entries (e.g. "localhost:3000", "[::1]:8080") the agent may navigate to
    # on loopback/private/LAN addresses without asking. Empty by default: every local
    # destination asks (strict/balanced/autonomous) or is blocked (unattended).
    # Set via AGY_CHROME_LOCAL_NETWORK_ALLOWLIST (comma-separated) or hub_config.json
    # "local_network_allowlist".
    local_network_allowlist: tuple[str, ...] = field(default_factory=tuple)
    # The one frame-size limit (T4): uvicorn's ws_max_size (hub/server.py), the IPC line limit, and the
    # extension's own frame and screenshot budget, which reads it from auth_ok.max_frame_bytes.
    max_frame_bytes: int = 10 * 1024 * 1024  # 10 MB cap (screenshots)
    max_actions_per_minute: int = 60
    tool_timeout_seconds: float = 120.0
    approval_timeout_seconds: float = 120.0
    acp_prompt_timeout_seconds: float = field(
        default_factory=lambda: _parse_bounded_float_env(
            "AGY_CHROME_ACP_PROMPT_TIMEOUT_SECONDS", 600.0, 10.0, 3600.0
        )
    )
    agy_binary: str = field(
        default_factory=lambda: os.environ.get("AGY_BINARY", "agy")
    )
    default_model: str = field(
        default_factory=lambda: os.environ.get("AGY_CHROME_MODEL", "gemini-4-neon-low")
    )
    # Agent runtime backend:
    # - "auto" (default): uses the single multiplexed `agy acp` daemon when real `agy` and
    #   live HTTP MCP are active, falling back automatically to `AgyRunnerPool` (`cli`).
    # - "acp": explicitly forces `AgyAcpDaemon`.
    # - "cli": explicitly forces `AgyRunnerPool` (`agy --input-format stream-json`).
    agent_backend: str = field(
        default_factory=lambda: os.environ.get("AGY_CHROME_AGENT_BACKEND", "auto")
    )
    # HTTP MCP tool catalog profile for ACP sessions:
    # - "compact" (default): routes ACP sessions to `/mcp/compact` (27 orthogonal tools, ~40-50% fewer schema tokens).
    # - "full": routes ACP sessions to `/mcp` (full 44-tool catalog).
    mcp_profile: str = field(
        default_factory=lambda: os.environ.get("AGY_CHROME_MCP_PROFILE", "compact")
    )
    # When True (or when a turn explicitly passes model="auto"), routes simple read-only/Q&A
    # prompts to gemini-4-neon-low and complex multi-step actions to gemini-4-neon-high while
    # always respecting explicit user-pinned models.
    adaptive_fast_model: bool = field(
        default_factory=lambda: os.environ.get("AGY_CHROME_ADAPTIVE_FAST_MODEL", "").strip().lower()
        in ("1", "true", "yes")
    )
    workspace_dir: Path = field(
        default_factory=lambda: Path(
            os.environ.get("AGY_CHROME_WORKSPACE", str(PROJECT_ROOT))
        )
    )
    # N7: agy's toolPermission for the side-panel agent ("request-review", "strict",
    # "proceed-in-sandbox" or "always-proceed"), written into its --settings file. When neither
    # AGY_CHROME_AGENT_TOOL_PERMISSION nor hub_config.json "agent_tool_permission" sets it, it is
    # "request-review": agy runs what the Hub allowlists and soft-denies the rest, because nobody can
    # approve in the Hub's run. "inherit" writes nothing, so agy uses the user's own toolPermission
    # from ~/.gemini/antigravity-cli/settings.json. ("strict" blocks the browser tools in agy 1.5.23.)
    # Isolated ~/.gemini/<name> directory passed to `agy --app_data_dir=<name>` so
    # Chrome Side Panel conversations, brain transcripts, and logs never clutter
    # ~/.gemini/antigravity-cli (`agy --resume`). Defaults to "antigravity-chrome".
    # Set AGY_CHROME_APP_DATA_DIR="default" (or "inherit") to opt out.
    agy_app_data_dir: str | None = None
    agent_tool_permission: str | None = None
    config_corrupt: bool = field(default=False, init=False)
    _explicit_ext_origin_override: bool = field(default=False, init=False, repr=False)

    def __post_init__(self) -> None:
        # Never allow binding to non-loopback addresses
        if self.host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError(
                f"Refusing to bind hub to non-loopback address: {self.host!r}"
            )
        if not isinstance(self.port, int) or not (1 <= self.port <= 65535):
            raise ValueError(f"Invalid hub port: {self.port!r}")

        self._explicit_ext_origin_override = bool(
            self.allowed_extension_ids
            or self.allow_unpacked_extension_origin is not None
            or os.environ.get("AGY_CHROME_EXTENSION_IDS", "").strip()
            or os.environ.get("AGY_CHROME_STRICT_EXT_ID", "").strip()
            or os.environ.get("AGY_CHROME_ALLOW_UNPACKED", "").strip()
        )

        # Load persistent pinned config from ~/.config/antigravity-chrome/hub_config.json if present
        file_cfg: dict[str, object] = {}
        config_corrupt = False
        cfg_file = self.config_dir / "hub_config.json"
        if cfg_file.exists():
            try:
                loaded = json.loads(cfg_file.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    file_cfg = loaded
                else:
                    config_corrupt = True
            except Exception:
                config_corrupt = True
        self.config_corrupt = config_corrupt

        if not self.allowed_extension_ids:
            env_ids = os.environ.get("AGY_CHROME_EXTENSION_IDS", "").strip()
            if env_ids:
                self.allowed_extension_ids = tuple(
                    part.strip().lower() for part in env_ids.split(",") if part.strip()
                )
            elif isinstance(file_cfg.get("allowed_extension_ids"), list):
                self.allowed_extension_ids = tuple(
                    str(x).strip().lower()
                    for x in file_cfg["allowed_extension_ids"]
                    if str(x).strip()
                )

        if not self.local_network_allowlist:
            env_local = os.environ.get("AGY_CHROME_LOCAL_NETWORK_ALLOWLIST", "").strip()
            if env_local:
                self.local_network_allowlist = tuple(
                    part.strip().lower() for part in env_local.split(",") if part.strip()
                )
            elif isinstance(file_cfg.get("local_network_allowlist"), list):
                self.local_network_allowlist = tuple(
                    str(x).strip().lower()
                    for x in file_cfg["local_network_allowlist"]
                    if str(x).strip()
                )

        if self.agent_tool_permission is None:
            env_perm = os.environ.get("AGY_CHROME_AGENT_TOOL_PERMISSION", "").strip()
            file_perm = file_cfg.get("agent_tool_permission")
            if env_perm:
                self.agent_tool_permission = env_perm.lower()
            elif isinstance(file_perm, str) and file_perm.strip():
                self.agent_tool_permission = file_perm.strip().lower()
            else:
                self.agent_tool_permission = DEFAULT_AGENT_TOOL_PERMISSION

        if self.allow_unpacked_extension_origin is None:
            allow_dev = os.environ.get("AGY_CHROME_STRICT_EXT_ID", "").strip().lower()
            if allow_dev in ("1", "true", "yes"):
                self.allow_unpacked_extension_origin = False
            elif config_corrupt:
                # Fail closed if an existing hub_config.json cannot be parsed
                self.allow_unpacked_extension_origin = False
            elif isinstance(file_cfg.get("allow_unpacked_extension_origin"), bool):
                self.allow_unpacked_extension_origin = bool(
                    file_cfg["allow_unpacked_extension_origin"]
                )
            else:
                self.allow_unpacked_extension_origin = not bool(self.allowed_extension_ids)

        if self.agy_app_data_dir is None:
            env_app_data = os.environ.get("AGY_CHROME_APP_DATA_DIR", "").strip()
            if env_app_data:
                self.agy_app_data_dir = normalize_agy_app_data_dir(env_app_data)
            elif "agy_app_data_dir" in file_cfg:
                file_app_data = file_cfg["agy_app_data_dir"]
                if file_app_data is None:
                    self.agy_app_data_dir = DEFAULT_AGY_APP_DATA_DIR
                elif isinstance(file_app_data, str):
                    self.agy_app_data_dir = (
                        normalize_agy_app_data_dir(file_app_data)
                        if file_app_data.strip()
                        else DEFAULT_AGY_APP_DATA_DIR
                    )
                else:
                    raise ValueError(
                        f"Invalid hub_config.json 'agy_app_data_dir': {file_app_data!r} (expected string)"
                    )
            else:
                self.agy_app_data_dir = DEFAULT_AGY_APP_DATA_DIR
        else:
            self.agy_app_data_dir = normalize_agy_app_data_dir(self.agy_app_data_dir)

        raw_backend = str(self.agent_backend or "auto").strip().lower()
        if not os.environ.get("AGY_CHROME_AGENT_BACKEND", "").strip() and raw_backend == "auto":
            file_backend = file_cfg.get("agent_backend")
            if isinstance(file_backend, str) and file_backend.strip().lower() in VALID_AGENT_BACKENDS:
                raw_backend = file_backend.strip().lower()
        if raw_backend not in VALID_AGENT_BACKENDS:
            raise ValueError(
                f"Invalid agent_backend: {self.agent_backend!r} (expected one of 'auto', 'acp', 'cli')"
            )
        self.agent_backend = raw_backend

        raw_mcp_profile = str(self.mcp_profile or "compact").strip().lower()
        if not os.environ.get("AGY_CHROME_MCP_PROFILE", "").strip() and raw_mcp_profile == "compact":
            file_profile = file_cfg.get("mcp_profile")
            if isinstance(file_profile, str) and file_profile.strip().lower() in VALID_MCP_PROFILES:
                raw_mcp_profile = file_profile.strip().lower()
        if raw_mcp_profile not in VALID_MCP_PROFILES:
            raise ValueError(
                f"Invalid mcp_profile: {self.mcp_profile!r} (expected one of 'compact', 'full')"
            )
        self.mcp_profile = raw_mcp_profile

        if (
            not self.adaptive_fast_model
            and not os.environ.get("AGY_CHROME_ADAPTIVE_FAST_MODEL", "").strip()
            and isinstance(file_cfg.get("adaptive_fast_model"), bool)
        ):
            self.adaptive_fast_model = bool(file_cfg["adaptive_fast_model"])

        if not os.environ.get("AGY_CHROME_ACP_PROMPT_TIMEOUT_SECONDS", "").strip():
            raw_acp_to = file_cfg.get("acp_prompt_timeout_seconds")
            if isinstance(raw_acp_to, (int, float)) and not isinstance(raw_acp_to, bool):
                val = float(raw_acp_to)
                if val == val:  # not NaN
                    self.acp_prompt_timeout_seconds = max(10.0, min(3600.0, val))
        else:
            self.acp_prompt_timeout_seconds = max(10.0, min(3600.0, float(self.acp_prompt_timeout_seconds)))

    def pin_extension_id_if_unpinned(self, ext_id: str) -> bool:
        """Auto-pin the first explicitly paired extension ID into hub_config.json.

        Preserves explicit constructor/env overrides so multi-extension test harnesses
        and explicit AGY_CHROME_ALLOW_UNPACKED=1 setups are never surprised.
        """
        norm = str(ext_id or "").strip().lower()
        if not _EXT_ID_LOWER_RE.match(norm):
            return False
        if self.allowed_extension_ids or self._explicit_ext_origin_override or self.config_corrupt:
            return False
        if os.environ.get("AGY_CHROME_ALLOW_UNPACKED", "").strip().lower() in ("1", "true", "yes"):
            return False
        self.allowed_extension_ids = (norm,)
        self.allow_unpacked_extension_origin = False
        try:
            with advisory_file_lock(self.hub_config_lock_path):
                data: dict[str, object] = {}
                if self.hub_config_path.exists():
                    try:
                        loaded = json.loads(self.hub_config_path.read_text(encoding="utf-8"))
                        if isinstance(loaded, dict):
                            data = loaded
                    except Exception:
                        return True
                if data.get("allowed_extension_ids"):
                    return False
                data["allowed_extension_ids"] = [norm]
                data["allow_unpacked_extension_origin"] = False
                write_private_text(self.hub_config_path, json.dumps(data, indent=2) + "\n")
        except OSError:
            pass
        return True

    @property
    def hub_config_path(self) -> Path:
        return self.config_dir / "hub_config.json"

    @property
    def hub_config_lock_path(self) -> Path:
        _ensure_private_dir(self.config_dir)
        return self.config_dir / ".hub_config.lock"

    @property
    def agent_cwd(self) -> Path:
        """Isolated empty 0700 working directory for browser-only agy sessions."""
        return _ensure_private_dir(self.runtime_dir / "agent_cwd")

    @property
    def token_path(self) -> Path:
        return self.config_dir / "hub_token"

    @property
    def requested_socket_path(self) -> Path:
        _ensure_private_dir(self.runtime_dir)
        return self.runtime_dir / "hub.sock"

    @property
    def socket_path(self) -> Path:
        return resolve_unix_socket_path(self.requested_socket_path)

    @property
    def unix_socket_path(self) -> Path:
        return self.socket_path

    @property
    def audit_log_path(self) -> Path:
        _ensure_private_dir(self.runtime_dir)
        return self.runtime_dir / "audit.jsonl"

    @property
    def logs_dir(self) -> Path:
        return _ensure_private_dir(self.runtime_dir / "logs")

    @property
    def agy_data_dir(self) -> Path:
        """Effective agy app data directory (`~/.gemini/<agy_app_data_dir>` or `AGY_DATA_DIR`)."""
        return agy_data_dir(app_data_dir=self.agy_app_data_dir)

    def load_token(self) -> str:
        env_token = os.environ.get("AGY_CHROME_TOKEN", "").strip()
        if env_token:
            if len(env_token) < 32:
                raise ValueError(
                    "AGY_CHROME_TOKEN must be at least 32 characters long for cryptographic safety"
                )
            return env_token
        return load_or_create_token(self.token_path)
