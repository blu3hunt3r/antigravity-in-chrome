"""Server-side defense-in-depth policy engine for browser tool execution.

Both the Hub AND the Chrome extension enforce security policies independently so
a bug or bypass on one side still fails safe on the other.
"""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import ipaddress
import math
import os
import re
import secrets
import sys
import time
import unicodedata
from collections import OrderedDict, deque
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, unquote, unquote_plus, urlparse

from hub.sanitizer import fold_confusables
from hub.tool_registry import (
    ALL_BROWSER_TOOLS,
    BATCH_ALLOWED_TOOLS,
    MUTATING_TOOLS,
    READ_ONLY_TOOLS,
    URL_EXEMPT_TOOLS,
    clamp_int,
)

USER_CONTEXT_READ_ACTIONS: frozenset[str] = frozenset(
    {"bookmarks", "history", "sessions", "top_sites", "audit_log"}
)
USER_CONTEXT_MUTATING_ACTIONS: frozenset[str] = frozenset(
    {"create_bookmark", "move_bookmark", "remove_bookmark", "organize_tabs", "undo"}
)
USER_CONTEXT_ALL_ACTIONS: frozenset[str] = (
    USER_CONTEXT_READ_ACTIONS | USER_CONTEXT_MUTATING_ACTIONS
)
_MAX_MANAGED_URL_PATTERNS = 256
_MAX_MANAGED_PATTERN_LEN = 512


class PermissionMode(str, Enum):
    STRICT = "strict"          # Ask before every state-changing action
    BALANCED = "balanced"      # Auto-allow safe UI actions; ask for risky/sensitive ones
    AUTONOMOUS = "autonomous"  # Allow allowed sites freely; ask on sensitive/risky actions
    UNATTENDED = "unattended"  # Act without asking (keeps hard scheme/denylist/secret-path floor)


# Labels the side panel shows for each mode (hub error texts use the same words)
MODE_LABELS: dict[PermissionMode, str] = {
    PermissionMode.STRICT: "Ask first",
    PermissionMode.BALANCED: "Balanced",
    PermissionMode.AUTONOMOUS: "Smart auto",
    PermissionMode.UNATTENDED: "Hands-free",
}
# PolicyUpdateMsg.terminal_mode value meaning "terminal sessions use the side-panel mode" (None)
TERMINAL_MODE_INHERIT = "inherit"


class PolicyDecision(str, Enum):
    ALLOW = "allow"
    ASK = "ask"
    DENY = "deny"


# Schemes that the agent may NEVER navigate to or inspect
BLOCKED_SCHEMES = frozenset(
    {
        "chrome",
        "chrome-extension",
        "chrome-untrusted",
        "devtools",
        "edge",
        "about",
        "file",
        "javascript",
        "data",
        "vbscript",
        "view-source",
        "blob",
    }
)

# Tools that do not act on a single page DOM URL (metadata, local plan, or multi-tab validated separately)
# High-value domains and cloud metadata endpoints blocked from autonomous access by default
DEFAULT_DENIED_DOMAINS: tuple[str, ...] = (
    "chromewebstore.google.com",
    "chrome.google.com",
    "1password.com",
    "*.1password.com",
    "bitwarden.com",
    "*.bitwarden.com",
    "lastpass.com",
    "*.lastpass.com",
    "dashlane.com",
    "*.dashlane.com",
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "192.0.0.192",
    "fd00:ec2::254",
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
)

# Sensitive domains where mutating actions ALWAYS require explicit approval
DEFAULT_SENSITIVE_DOMAINS: tuple[str, ...] = (
    "accounts.google.com",
    "myaccount.google.com",
    "mail.google.com",
    "*.bank.*",
    "chase.com",
    "*.chase.com",
    "bankofamerica.com",
    "*.bankofamerica.com",
    "wellsfargo.com",
    "*.wellsfargo.com",
    "paypal.com",
    "*.paypal.com",
    "stripe.com",
    "dashboard.stripe.com",
    "console.aws.amazon.com",
    "*.console.aws.amazon.com",
    "console.cloud.google.com",
    "portal.azure.com",
    "github.com",
    "icloud.com",
    "*.icloud.com",
    "appleid.apple.com",
    "account.apple.com",
)

# Sensitive local path prefixes NEVER allowed for browser_upload_file
BLOCKED_UPLOAD_PATH_PARTS = frozenset(
    {
        ".ssh",
        ".aws",
        ".azure",
        ".gnupg",
        ".kube",
        ".docker",
        ".gemini",
        ".config",
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".pgpass",
        ".my.cnf",
        ".vault-token",
        ".env",
        ".mozilla",
        ".password-store",
        ".claude",
        "antigravity-chrome",
        "google-chrome",
        "google-chrome-beta",
        "google-chrome-unstable",
        "chromium",
        "bravesoftware",
        "brave-browser",
        "microsoft-edge",
        "microsoft-edge-beta",
        "microsoft-edge-dev",
        "keychains",
        "keyrings",
        "gnome-keyring",
        "kwalletd",
        "gcloud",
        "gh",
    }
)
# Folders under HOME that hold browser profiles, app sandboxes or keychains (matched after
# resolving symlinks). Linux browser profiles under ~/.config are already covered by ".config".
BLOCKED_UPLOAD_HOME_PREFIXES: tuple[str, ...] = (
    ".var/app",
    "snap/firefox",
    "snap/chromium",
    "snap/brave",
    "Library/Application Support/Google/Chrome",
    "Library/Application Support/Google/Chrome Beta",
    "Library/Application Support/Google/Chrome Canary",
    "Library/Application Support/Chromium",
    "Library/Application Support/BraveSoftware",
    "Library/Application Support/Microsoft Edge",
    "Library/Application Support/Microsoft Edge Beta",
    "Library/Application Support/Microsoft Edge Dev",
    "Library/Application Support/Microsoft Edge Canary",
    "Library/Application Support/Vivaldi",
    "Library/Application Support/com.operasoftware.Opera",
    "Library/Application Support/Firefox",
    "Library/Application Support/Arc",
    "Library/Application Support/Orion",
    "Library/Application Support/Zen",
    "Library/Application Support/1Password",
    "Library/Application Support/Bitwarden",
    "Library/Application Support/Slack",
    "Library/Application Support/Discord",
    "Library/Application Support/Signal",
    "Library/Application Support/Telegram Desktop",
    "Library/Application Support/Code",
    "Library/Application Support/Cursor",
    "Library/Application Support/AddressBook",
    "Library/Application Support/com.apple.TCC",
    "Library/Safari",
    "Library/Cookies",
    "Library/Keychains",
    "Library/Messages",
    "Library/Mail",
    "Library/Group Containers",
    "Library/Containers",
    "Library/HTTPStorages",
    "Library/WebKit",
    "Library/Accounts",
    "Library/Preferences",
    "Library/Calendars",
    "Library/Contacts",
    "AppData/Local/Google/Chrome",
    "AppData/Local/Google/Chrome Beta",
    "AppData/Local/Google/Chrome SxS",
    "AppData/Local/Chromium",
    "AppData/Local/BraveSoftware",
    "AppData/Local/Microsoft/Edge",
    "AppData/Local/Microsoft/Credentials",
    "AppData/Local/Microsoft/Vault",
    "AppData/Roaming/Mozilla",
    "AppData/Roaming/1Password",
    "AppData/Roaming/Bitwarden",
    "AppData/Roaming/Slack",
    "AppData/Roaming/Discord",
    "AppData/Roaming/Signal",
    "AppData/Roaming/Code",
    "AppData/Roaming/Cursor",
    "AppData/Roaming/Microsoft/Credentials",
    "AppData/Roaming/Microsoft/Protect",
)
BLOCKED_UPLOAD_EXTENSIONS: tuple[str, ...] = (
    ".pem",
    ".key",
    ".p8",
    ".p12",
    ".pfx",
    ".jks",
    ".kdbx",
    ".ovpn",
    ".keychain",
    ".keychain-db",
    ".binarycookies",
    ".mobileprovision",
    ".ppk",
    ".kdb",
)
BLOCKED_UPLOAD_FILENAMES = frozenset(
    {
        "id_rsa",
        "id_ed25519",
        "id_ed25519_sk",
        "id_ecdsa",
        "id_ecdsa_sk",
        "id_dsa",
        "kubeconfig",
        "credentials",
        "credentials.toml",
        "hub_token",
        "chats.json",
        "site_instructions.json",
        "audit.jsonl",
        "audit.jsonl.1",
        "login data",
        "cookies",
        "web data",
        "local state",
        ".git-credentials",
        ".bash_history",
        ".zsh_history",
        ".python_history",
        "fish_history",
        ".npmrc",
        ".pypirc",
        ".pgpass",
        ".my.cnf",
        ".vault-token",
        # Shell startup files (often hold exported tokens and API keys)
        ".bashrc",
        ".bash_profile",
        ".bash_login",
        ".profile",
        ".zshrc",
        ".zprofile",
        ".zshenv",
        ".zlogin",
    }
)
BLOCKED_UPLOAD_ROOTS: tuple[str, ...] = (
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/root",
    "/run",
    "/var/run",
    "/boot",
    "/var/lib",
    "/var/log",
    "/var/db",
    "/var/root",
    "/private/etc",
    "/private/var/run",
    "/private/var/lib",
    "/private/var/log",
    "/private/var/db",
    "/private/var/root",
    "/Library/Keychains",
    "/Library/Preferences",
    "/Library/Application Support/com.apple.TCC",
    "/System",
    "/System/Volumes/Data/private/etc",
    "/System/Volumes/Data/private/var/log",
    "/System/Volumes/Data/private/var/run",
    "/System/Volumes/Data/private/var/lib",
    "/System/Volumes/Data/private/var/db",
    "/System/Volumes/Data/private/var/root",
)
MAX_UPLOAD_TOTAL_BYTES = 10 * 1024 * 1024  # 10 MiB total per upload call

# Keywords in element labels or button text that indicate irreversible/risky actions
RISKY_ACTION_RE = re.compile(
    r"\b(pay|purchase|buy now|checkout|place order|transfer|wire|delete|remove|"
    r"destroy|terminate|publish|deploy|send|submit|confirm|authorize|grant|oauth|"
    r"approve|sign in|log in|login|password|token|secret|revoke|disconnect|"
    r"download|upload|trade|place bet|wager|captcha)\b",
    re.IGNORECASE,
)

# Social account hosts where automated write actions (post/reply/repost/follow/like/DM)
# require explicit confirmation to protect account standing while keeping passive browsing smooth.
_SOCIAL_ACCOUNT_HOSTS: tuple[str, ...] = (
    "x.com",
    "*.x.com",
    "twitter.com",
    "*.twitter.com",
)
_SOCIAL_WRITE_UI_TOOLS: frozenset[str] = frozenset(
    {
        "browser_click_ref",
        "browser_click_at",
        "browser_type_text",
        "browser_press_key",
        "browser_form_input",
    }
)
_SOCIAL_WRITE_ACTION_RE = re.compile(
    r"\b(post|reply|repost|retweet|quote|follow|unfollow|like|"
    r"direct\s+message|send\s+message|publish|tweet)\b",
    re.IGNORECASE,
)
_SOCIAL_SEARCH_LABEL_RE = re.compile(
    r"\b(search|find|filter|explore)\b",
    re.IGNORECASE,
)
_SOCIAL_WRITE_REASON = (
    "Social write action on x.com/twitter.com requires explicit confirmation to protect account standing"
)

_CLOUD_IMDS_IPS: frozenset[ipaddress.IPv4Address | ipaddress.IPv6Address] = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.170.2"),
        ipaddress.ip_address("100.100.100.200"),
        ipaddress.ip_address("192.0.0.192"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)
# Local-network destinations. browser_navigate to these asks in strict/balanced/autonomous mode
# and is denied in unattended mode, unless the exact host:port is on local_network_allowlist.
# (Link-local 169.254/16 and fe80::/10 are listed for completeness: validate_url denies them.)
_LOCAL_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = tuple(
    ipaddress.ip_network(net)
    for net in (
        "0.0.0.0/8",
        "::/128",
        "127.0.0.0/8",
        "::1/128",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "fc00::/7",
        "169.254.0.0/16",
        "fe80::/10",
    )
)
# Names that only resolve inside the machine or the local network
_LOCAL_ONLY_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".localdomain",
    ".home.arpa",
    ".internal",
    ".intranet",
    ".lan",
    ".home",
    ".corp",
)
# Chrome (--remote-debugging-port) and Node inspector default ports: blocked in every mode
DEVTOOLS_DEBUG_PORTS: tuple[int, ...] = (9222, 9229)
_DEVTOOLS_HTTP_PATHS = frozenset({"/json", "/json/list", "/json/version", "/json/protocol", "/json/new"})
_DEVTOOLS_HTTP_PREFIXES: tuple[str, ...] = ("/json/new", "/json/activate/", "/json/close/", "/devtools/")
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")
_URL_UNSAFE_CHARS_RE = re.compile(r"[\x00-\x1f\x7f\\]")
_LEGACY_IPV4_PART_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]*|[1-9][0-9]*)$", re.IGNORECASE)


def _parse_ipv4_number(part: str) -> int | None:
    if not _LEGACY_IPV4_PART_RE.match(part):
        return None
    try:
        if part.lower().startswith("0x"):
            return int(part, 16)
        if len(part) > 1 and part.startswith("0"):
            return int(part, 8)
        return int(part, 10)
    except ValueError:
        return None


_NAT64_WELL_KNOWN_NET = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_USE_NET = ipaddress.ip_network("64:ff9b:1::/48")
_OS_CLIPBOARD_MODIFIERS = frozenset({"meta", "control", "ctrl", "cmd", "command", "super", "os"})
_OS_CLIPBOARD_ALT_MODIFIERS = frozenset({"alt", "option", "altgraph"})
_OS_CLIPBOARD_KEYS = frozenset({"v", "c", "x", "paste", "copy", "cut"})


def _unwrap_embedded_ipv4(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Unwrap IPv4-mapped IPv6 (::ffff:0:0/96), 6to4 (2002::/16), and NAT64 (64:ff9b::/96, 64:ff9b:1::/48) to IPv4."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        if ip.sixtofour is not None:
            return ip.sixtofour
        if ip in _NAT64_WELL_KNOWN_NET or ip in _NAT64_LOCAL_USE_NET:
            return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip


def _is_os_clipboard_chord(args: dict[str, Any]) -> bool:
    """Return True if browser_press_key invokes an OS clipboard shortcut (Meta/Control + v/c/x without Alt)."""
    raw_key = fold_confusables(str(args.get("key") or "")).strip()
    parts = [p.strip().lower() for p in raw_key.split("+") if p.strip()]
    base_key = parts[-1] if parts else ""
    mods: set[str] = set(parts[:-1])
    raw_mods = args.get("modifiers")
    if isinstance(raw_mods, (list, tuple, set)):
        for m in raw_mods:
            ms = fold_confusables(str(m or "")).strip().lower()
            if ms:
                mods.add(ms)
    if base_key in ("paste", "copy", "cut"):
        return True
    if base_key in ("v", "c", "x") and (mods & _OS_CLIPBOARD_MODIFIERS) and not (mods & _OS_CLIPBOARD_ALT_MODIFIERS):
        return True
    return False


def parse_canonical_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse IPv4/IPv6 including IPv4-mapped IPv6, NAT64 IPv6, scoped IPv6, and legacy decimal/hex/octal IPv4 forms."""
    h = (host or "").strip().lower().strip("[]").rstrip(".")
    if not h:
        return None
    # Strip IPv6 %scope zone IDs (e.g. fd00:ec2::254%en0 or fe80::1%en0) so comparisons match canonical IPs
    if ":" in h and "%" in h:
        h = h.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(h)
        return _unwrap_embedded_ipv4(ip)
    except ValueError:
        pass

    # Handle WHATWG / inet_aton legacy IPv4 forms (decimal int, hex, octal, 1-3 dotted parts)
    parts = h.split(".")
    if 1 <= len(parts) <= 4 and all(parts):
        nums = [_parse_ipv4_number(p) for p in parts]
        if all(n is not None for n in nums):
            vals = [int(n) for n in nums if n is not None]
            if len(vals) == 1:
                if 0 <= vals[0] <= 0xFFFFFFFF:
                    return ipaddress.IPv4Address(vals[0])
            elif len(vals) == 2:
                if 0 <= vals[0] <= 0xFF and 0 <= vals[1] <= 0xFFFFFF:
                    return ipaddress.IPv4Address((vals[0] << 24) | vals[1])
            elif len(vals) == 3:
                if 0 <= vals[0] <= 0xFF and 0 <= vals[1] <= 0xFF and 0 <= vals[2] <= 0xFFFF:
                    return ipaddress.IPv4Address((vals[0] << 24) | (vals[1] << 16) | vals[2])
            elif len(vals) == 4:
                if all(0 <= v <= 0xFF for v in vals):
                    return ipaddress.IPv4Address(
                        (vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3]
                    )
    return None


def is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    """Return a denial reason if an IP is cloud metadata, link-local, or unspecified."""
    ip = _unwrap_embedded_ipv4(ip)
    if ip in _CLOUD_IMDS_IPS:
        return f"Cloud metadata IP {ip} is blocked by security policy"
    if ip.is_link_local:
        return f"Link-local IP {ip} is blocked by security policy"
    if ip.is_unspecified or (isinstance(ip, ipaddress.IPv4Address) and int(ip) < (1 << 24)):
        return f"Unspecified/zero-network IP {ip} is blocked by security policy"
    return None


def _normalize_hostname(raw_host: str) -> tuple[str, str | None]:
    """Normalize Unicode/IDNA/IP hostnames consistently with Chrome WHATWG URL parsing."""
    if not raw_host:
        return "", "URL is missing a valid hostname"
    if "%" in raw_host or "\\" in raw_host or "@" in raw_host:
        return "", f"Malformed characters in URL hostname: {raw_host!r}"
    # Strip invisible zero-width characters and map Unicode fullwidth/CJK dot equivalents
    h = _ZERO_WIDTH_RE.sub("", raw_host.strip())
    h = h.replace("\u3002", ".").replace("\uff0e", ".").replace("\uff61", ".")
    h = unicodedata.normalize("NFKC", h).strip().lower().strip("[]").rstrip(".")
    if not h:
        return "", "URL is missing a valid hostname"
    ip = parse_canonical_ip(h)
    if ip is not None:
        return str(ip), None
    try:
        ascii_host = h.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        return "", f"Invalid internationalized hostname: {raw_host!r}"
    if not ascii_host or " " in ascii_host or "\\" in ascii_host or "/" in ascii_host:
        return "", f"Invalid hostname: {raw_host!r}"
    # Re-check canonical IP after NFKC/IDNA (e.g. fullwidth digits)
    ip_after = parse_canonical_ip(ascii_host)
    if ip_after is not None:
        return str(ip_after), None
    return ascii_host, None


def extract_host(url: str | None) -> tuple[str, str]:
    """Return (scheme, normalized_canonical_hostname) for a URL string."""
    if not url:
        return "", ""
    raw = url.strip()
    if _URL_UNSAFE_CHARS_RE.search(raw):
        return "", ""
    try:
        parsed = urlparse(raw)
    except ValueError:
        return "", ""
    scheme = parsed.scheme.lower()
    if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
        return scheme, ""
    raw_host = parsed.hostname or ""
    if not raw_host:
        return scheme, ""
    norm_host, err = _normalize_hostname(raw_host)
    if err:
        return scheme, ""
    return scheme, norm_host


def _is_social_write_action(
    tool_name: str,
    host: str,
    args: dict[str, Any],
    target_label: str | None,
    combined_text: str,
) -> bool:
    """Return True when a mutating UI tool on x.com/twitter.com targets a social write action."""
    if not host or tool_name not in _SOCIAL_WRITE_UI_TOOLS:
        return False
    if not _matches_any_pattern(host, _SOCIAL_ACCOUNT_HOSTS):
        return False

    if _SOCIAL_WRITE_ACTION_RE.search(fold_confusables(combined_text)):
        return True

    # X/Twitter Cmd+Enter / Ctrl+Enter shortcut directly submits posts, replies, and DMs
    if tool_name == "browser_press_key":
        raw_key = str(args.get("key") or "").strip().lower()
        key_parts = [p.strip() for p in re.split(r"[+\s]+", raw_key) if p.strip()]
        mod_tokens: set[str] = set()
        raw_mods = args.get("modifiers")
        if isinstance(raw_mods, (list, tuple, set)):
            for m in raw_mods:
                tok = str(m or "").strip().lower()
                if tok:
                    mod_tokens.add(tok)
        elif isinstance(raw_mods, str) and raw_mods.strip():
            for m in re.split(r"[,+\s]+", raw_mods.strip().lower()):
                if m:
                    mod_tokens.add(m)
        if len(key_parts) > 1:
            mod_tokens.update(key_parts[:-1])
        base_key = key_parts[-1] if key_parts else raw_key
        if base_key in ("enter", "return") and bool(
            mod_tokens & {"meta", "control", "ctrl", "cmd", "command", "super", "os"}
        ):
            return True

    # For text-entry tools, inspect typed text/values unless the target is explicitly a search/filter field
    label_hint = fold_confusables(
        " ".join(
            part
            for part in (
                target_label or "",
                str(args.get("ref_label", "")),
                str(args.get("action_summary", "")),
            )
            if part
        )
    )
    is_search_target = bool(label_hint and _SOCIAL_SEARCH_LABEL_RE.search(label_hint))

    if tool_name == "browser_type_text" and not is_search_target:
        if bool(args.get("submit")):
            return True
        typed = str(args.get("text") or "")
        if typed and _SOCIAL_WRITE_ACTION_RE.search(fold_confusables(typed)):
            return True

    if tool_name == "browser_form_input" and isinstance(args.get("fields"), list):
        for f in args["fields"]:
            if not isinstance(f, dict):
                continue
            flabel = fold_confusables(str(f.get("ref_label") or ""))
            if flabel and _SOCIAL_SEARCH_LABEL_RE.search(flabel):
                continue
            fval = str(f.get("value") or "")
            if fval and _SOCIAL_WRITE_ACTION_RE.search(fold_confusables(fval)):
                return True

    return False


def _matches_any_pattern(host: str, patterns: tuple[str, ...] | list[str]) -> bool:
    if not host:
        return False
    host = host.lower().strip().strip("[]").rstrip(".")
    if not host:
        return False
    for pat in patterns:
        pat_l = pat.lower().strip().strip("[]").rstrip(".")
        if not pat_l:
            continue
        if fnmatch.fnmatch(host, pat_l):
            return True
        if pat_l.startswith("*.") and host == pat_l[2:]:
            return True
        if pat_l.startswith(".") and (host == pat_l[1:] or host.endswith(pat_l)):
            return True
    return False


_PCT_HEX_RE = re.compile(r"%[0-9a-fA-F]{2}")


def _decode_pct_tokens(text: str) -> str:
    if not text or "%" not in text:
        return text or ""
    return _PCT_HEX_RE.sub(lambda m: chr(int(m.group(0)[1:], 16)), text)


def _normalize_url_path_for_pattern(raw_path: str) -> str:
    """Decode `%xx` token-by-token, collapse `.` / `..` segments, and lowercase."""
    decoded = _decode_pct_tokens(raw_path or "")
    segments: list[str] = []
    for seg in decoded.split("/"):
        if seg == "" or seg == ".":
            continue
        if seg == "..":
            if segments:
                segments.pop()
            continue
        segments.append(seg)
    return "/".join(segments).lower()


def _canonicalize_pattern_host(raw_host: str) -> tuple[str, bool]:
    """Return `(normalized_host, is_ip_literal)` canonicalizing IPv4-mapped/IPv6 & IDNA hosts."""
    h = (raw_host or "").strip().lower().strip("[]").rstrip(".")
    if not h:
        return "", False
    if "*" in h or "?" in h:
        return h, False
    ip = parse_canonical_ip(h)
    if ip is not None:
        return str(ip), True
    norm, err = _normalize_hostname(h)
    if not err and norm:
        ip_after = parse_canonical_ip(norm)
        if ip_after is not None:
            return str(ip_after), True
        return norm, False
    return h, False


def _split_pattern_host_port(p_hp: str) -> tuple[str, str | None] | None:
    """Split `[ipv6]:port`, `[ipv6]`, `host:port`, `ipv6`, or `host` into `(host, port_or_none)`."""
    hp = (p_hp or "").strip().lower()
    if not hp:
        return None
    if hp.startswith("["):
        if "]:" in hp:
            p_h, p_p = hp[1:].rsplit("]:", 1)
            return p_h, p_p
        if hp.endswith("]"):
            return hp[1:-1], None
        return None
    if hp.count(":") == 1:
        p_h, p_p = hp.rsplit(":", 1)
        return p_h, p_p
    # Unbracketed IPv6 literal (`::1`, `::ffff:10.0.0.1`) or bare hostname
    return hp, None


def _matches_url_pattern(url: str, host: str, patterns: tuple[str, ...] | list[str]) -> bool:
    """Match a normalized URL/host against Chrome-enterprise glob or domain URL patterns."""
    if not patterns:
        return False
    raw_url = str(url or "").strip()
    norm_host = (host or "").lower().strip().strip("[]").rstrip(".")
    scheme = ""
    explicit_port_str = ""
    raw_path = ""
    raw_query = ""
    if raw_url:
        try:
            parsed = urlparse(raw_url)
        except ValueError:
            parsed = None
        if parsed is not None:
            scheme = (parsed.scheme or "").lower()
            if not norm_host and parsed.hostname:
                cand_h, err = _normalize_hostname(parsed.hostname)
                if not err and cand_h:
                    norm_host = cand_h
            try:
                if parsed.port is not None:
                    explicit_port_str = str(parsed.port)
            except ValueError:
                explicit_port_str = ""
            raw_path = parsed.path or ""
            raw_query = parsed.query or ""
    norm_host, _ = _canonicalize_pattern_host(norm_host)
    if not norm_host:
        return False

    # Normalize implicit default ports (:80 for http, :443 for https)
    if explicit_port_str:
        url_port = explicit_port_str
    elif scheme == "https":
        url_port = "443"
    elif scheme == "http":
        url_port = "80"
    else:
        url_port = ""

    norm_path = _normalize_url_path_for_pattern(raw_path)
    norm_query = _decode_pct_tokens(raw_query).lower()

    def _path_query_matches(p_pq: str | None) -> bool:
        if p_pq is None or p_pq in ("", "*"):
            return True
        if "?" in p_pq:
            p_path_raw, p_query_raw = p_pq.split("?", 1)
        else:
            p_path_raw, p_query_raw = p_pq, None

        # Compare path independently from query so `?foo=1` can never bypass a path block
        if p_path_raw not in ("", "*"):
            p_clean = _normalize_url_path_for_pattern(p_path_raw)
            if p_clean not in ("", "*"):
                path_ok = (
                    fnmatch.fnmatch(norm_path, p_clean)
                    or (p_clean.endswith("/*") and norm_path == p_clean[:-2])
                    or (
                        "*" not in p_clean
                        and "?" not in p_clean
                        and norm_path.startswith(p_clean.rstrip("/") + "/")
                    )
                )
                if not path_ok:
                    return False

        if p_query_raw is not None:
            p_q = _decode_pct_tokens(p_query_raw).lower()
            if p_q != "*" and not fnmatch.fnmatch(norm_query, p_q):
                return False
        return True

    def _host_port_matches(p_host_port: str, p_scheme: str | None) -> bool:
        p_hp = p_host_port.strip().lower()
        if not p_hp or p_hp == "*":
            if p_scheme == "https" and url_port and url_port != "443":
                return False
            if p_scheme == "http" and url_port and url_port != "80":
                return False
            return True
        split_hp = _split_pattern_host_port(p_hp)
        if split_hp is None:
            return False
        raw_p_h, raw_p_p = split_hp
        # Port check: explicit port OR implicit default port for http/https scheme patterns
        if raw_p_p is not None:
            if raw_p_p != "*" and raw_p_p != url_port:
                return False
        elif p_scheme == "https":
            if url_port != "443":
                return False
        elif p_scheme == "http":
            if url_port != "80":
                return False

        p_h, p_is_ip = _canonicalize_pattern_host(raw_p_h)
        if not p_h:
            return False
        if p_h == "*":
            return True
        # Bare domain patterns (e.g. `evil.com` or `evil.com/admin`) match both exact host AND subdomains
        if p_scheme is None and not p_is_ip and "*" not in p_h and "?" not in p_h and not p_h.startswith("."):
            return norm_host == p_h or norm_host.endswith("." + p_h)
        return _matches_any_pattern(norm_host, [p_h])

    for raw_pat in patterns:
        pat = str(raw_pat or "").strip().lower()
        if not pat:
            continue
        if pat in ("*", "*://*/*", "*://*"):
            return True
        if "://" in pat:
            p_scheme, p_rest = pat.split("://", 1)
            if p_scheme != "*" and (not scheme or not fnmatch.fnmatch(scheme, p_scheme)):
                continue
            if "/" in p_rest:
                p_hp, p_pq = p_rest.split("/", 1)
            elif "?" in p_rest:
                p_hp, q_only = p_rest.split("?", 1)
                p_pq = f"?{q_only}"
            else:
                p_hp, p_pq = p_rest, None
            if _host_port_matches(p_hp, p_scheme) and _path_query_matches(p_pq):
                return True
        elif "/" in pat:
            p_hp, p_pq = pat.split("/", 1)
            if _host_port_matches(p_hp, None) and _path_query_matches(p_pq):
                return True
        elif "?" in pat:
            p_hp, q_only = pat.split("?", 1)
            if _host_port_matches(p_hp, None) and _path_query_matches(f"?{q_only}"):
                return True
        else:
            if _host_port_matches(pat, None):
                return True
    return False


def _is_loopback_or_unspecified(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IP is loopback or unspecified (0.0.0.0/8, ::/128, which route to this host)."""
    ip = _unwrap_embedded_ipv4(ip)
    return (
        ip.is_loopback
        or ip.is_unspecified
        or (isinstance(ip, ipaddress.IPv4Address) and int(ip) < (1 << 24))
    )


def classify_local_destination(
    host: str, resolved_ips: tuple[str, ...] | list[str] | None = None
) -> tuple[bool, bool, str]:
    """Return (is_local, is_loopback, why) for a normalized hostname.

    Local means loopback, unspecified (0.0.0.0/8, ::), private/CGNAT/ULA/link-local ranges, names
    that only exist on the machine or LAN (localhost, *.localhost, single-label names, .local,
    .lan, ...), or a hostname whose DNS answers (resolved_ips, looked up by the Hub) fall in those
    ranges.
    """
    h = (host or "").strip().lower().strip("[]").rstrip(".")
    if not h:
        return False, False, ""
    ip = parse_canonical_ip(h)
    if ip is not None:
        if any(ip in net for net in _LOCAL_NETWORKS if net.version == ip.version):
            return True, _is_loopback_or_unspecified(ip), f"local network address {ip}"
        return False, False, ""
    # Always inspect resolved_ips for loopback even when host itself is a .local or single-label name
    resolved_loopback = False
    first_local_rip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    for raw_ip in resolved_ips or ():
        rip = parse_canonical_ip(str(raw_ip))
        if rip is not None and any(rip in net for net in _LOCAL_NETWORKS if net.version == rip.version):
            if first_local_rip is None:
                first_local_rip = rip
            if _is_loopback_or_unspecified(rip):
                resolved_loopback = True
    if h == "localhost" or h.endswith(".localhost"):
        return True, True, "loopback hostname"
    if "." not in h:
        return True, resolved_loopback, "single-label local hostname"
    if any(h.endswith(sfx) for sfx in _LOCAL_ONLY_SUFFIXES):
        return True, resolved_loopback, "local-only domain name"
    if first_local_rip is not None:
        return True, resolved_loopback, f"resolves to local network address {first_local_rip}"
    return False, False, ""


def normalize_host_port(entry: str) -> str | None:
    """Normalize a 'host:port' allowlist entry ('[::1]:8080' for IPv6) to 'host:port', or None."""
    e = str(entry or "").strip().lower()
    if not e:
        return None
    if e.startswith("["):
        end = e.find("]")
        if end < 0 or not e[end + 1 :].startswith(":"):
            return None
        raw_host, raw_port = e[1:end], e[end + 2 :]
    else:
        raw_host, sep, raw_port = e.rpartition(":")
        if not sep:
            return None
    if not raw_host or not raw_port.isdigit():
        return None
    port_num = int(raw_port)
    if not 1 <= port_num <= 65535:
        return None
    norm_host, err = _normalize_hostname(raw_host)
    if err or not norm_host:
        return None
    return f"[{norm_host}]:{port_num}" if ":" in norm_host else f"{norm_host}:{port_num}"


def _effective_port(parsed: Any) -> int | None:
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is not None:
        return port
    return 443 if (parsed.scheme or "").lower() == "https" else 80


# N6: Chrome's classification of the address it connected to (CDP resourceIPAddressSpace). Chrome 136+
# reports Loopback / Local / Public; older versions reported Local (loopback) / Private / Public.
LOCAL_ADDRESS_SPACES = frozenset({"Loopback", "Local", "Private"})


def local_destination_host_port(
    url: str | None, resolved_ips: tuple[str, ...] | list[str] | None = None
) -> str | None:
    """Normalized 'host:port' of a URL whose host is a local destination (name, literal or DNS answers)."""
    _, host = extract_host(url)
    if not host or not classify_local_destination(host, resolved_ips)[0]:
        return None
    try:
        port = _effective_port(urlparse(str(url)))
    except ValueError:
        return None
    if port is None:
        return None
    return normalize_host_port(f"[{host}]:{port}" if ":" in host else f"{host}:{port}")


def _devtools_endpoint_reason(is_local: bool, port: int | None, path: str) -> str | None:
    """Deny reason when a local URL points at a Chrome/Node remote-debugging endpoint."""
    if not is_local:
        return None
    if port in DEVTOOLS_DEBUG_PORTS:
        return f"Remote debugging port {port} on a local address is blocked by security policy"
    norm = os.path.normpath("/" + unquote(path or "/").lstrip("/")).lower()
    if norm in _DEVTOOLS_HTTP_PATHS or any(norm.startswith(p) for p in _DEVTOOLS_HTTP_PREFIXES):
        return f"Chrome remote debugging endpoint {norm!r} on a local address is blocked by security policy"
    return None


_DARWIN_DATA_FIRMLINK = "/system/volumes/data"
_DARWIN_OS_COMPAT_SYMLINKS: dict[str, str] = {
    "/tmp": "/private/tmp",
    "/var": "/private/var",
}


def _norm_fs_path(path_str: str, *, case_insensitive: bool | None = None) -> str:
    """Normalize a filesystem path for security comparisons.

    Applies slash collapsing, os.path.normpath, Unicode NFC normalization, macOS
    /System/Volumes/Data firmlink stripping (on darwin), and case-folding on macOS
    APFS/HFS+ (or when case_insensitive=True). Never relies on os.path.normcase(),
    which is a no-op on macOS.
    """
    raw = re.sub(r"/+", "/", str(path_str).replace("\\", "/"))
    norm = os.path.normpath(unicodedata.normalize("NFC", raw))
    is_darwin = sys.platform == "darwin"
    ci = is_darwin if case_insensitive is None else bool(case_insensitive)
    if is_darwin:
        prefix_len = len(_DARWIN_DATA_FIRMLINK)
        if len(norm) > prefix_len and norm[: prefix_len + 1].casefold() == _DARWIN_DATA_FIRMLINK + "/":
            norm = norm[prefix_len:]
            if not norm.startswith("/"):
                norm = "/" + norm
    return norm.casefold() if ci else norm


def _is_allowed_darwin_os_symlink(comp: Path) -> bool:
    """Allow macOS root-owned /tmp -> /private/tmp and /var -> /private/var compatibility symlinks."""
    if sys.platform != "darwin":
        return False
    comp_norm = _norm_fs_path(str(comp))
    expected = _DARWIN_OS_COMPAT_SYMLINKS.get(comp_norm)
    if expected is None:
        return False
    try:
        lst = comp.lstat()
        if lst.st_uid != 0:
            return False
        resolved_target = _norm_fs_path(os.path.realpath(str(comp)))
    except OSError:
        return False
    return resolved_target == _norm_fs_path(expected)


def _relative_to(path_str: str, base_str: str) -> str | None:
    """Return path_str relative to base_str ('' when equal), or None when it is outside."""
    norm_path = _norm_fs_path(path_str)
    norm_base = _norm_fs_path(base_str).rstrip("/") or "/"
    if norm_path == norm_base:
        return ""
    prefix = norm_base if norm_base.endswith("/") else norm_base + "/"
    if norm_path.startswith(prefix):
        return norm_path[len(prefix) :]
    return None


def _home_dirs() -> set[str]:
    """HOME as typed and with symlinks resolved."""
    home = os.path.expanduser("~")
    if not home or home == "~":
        return set()
    return {os.path.normpath(home), os.path.realpath(home)}


def _matches_blocked_home_prefix(rel_path: str) -> bool:
    rel_low = unicodedata.normalize("NFC", rel_path).casefold()
    for prefix in BLOCKED_UPLOAD_HOME_PREFIXES:
        p_low = unicodedata.normalize("NFC", prefix).casefold()
        if rel_low == p_low or rel_low.startswith(p_low + "/"):
            return True
    return False


_WINDOWS_DRIVE_PART_RE = re.compile(r"^[a-z]:$", re.IGNORECASE)
_WINDOWS_DRIVE_PREFIX_RE = re.compile(r"^[a-z]:/", re.IGNORECASE)


def _is_blocked_upload_path(candidate: Path, protected_dirs: tuple[str, ...] = ()) -> str | None:
    """Check a lexical or resolved path against blocked system roots and secret files."""
    # Collapse repeated slashes BEFORE normpath (POSIX normpath preserves leading `//`!)
    raw_clean = re.sub(r"/+", "/", str(candidate).replace("\\", "/"))
    cand_str = os.path.normpath(raw_clean)
    cand_norm = _norm_fs_path(cand_str)
    for root in BLOCKED_UPLOAD_ROOTS:
        root_norm = _norm_fs_path(root)
        if cand_norm == root_norm or cand_norm.startswith(root_norm + "/"):
            return f"Blocked sensitive system path: {cand_str}"
    parts = [p for p in cand_norm.split("/") if p]
    is_win_drive = bool(parts and _WINDOWS_DRIVE_PART_RE.fullmatch(parts[0]))
    if is_win_drive and len(parts) >= 2 and parts[1].casefold() == "windows":
        return f"Blocked sensitive system path: {cand_str}"
    for idx, part in enumerate(parts):
        part_low = part.casefold()
        if part_low in BLOCKED_UPLOAD_PATH_PARTS or part_low in BLOCKED_UPLOAD_FILENAMES:
            return f"Blocked sensitive credential/config file: {cand_str}"
        if part_low == ".git" and idx + 1 < len(parts) and parts[idx + 1].casefold() == "config":
            return f"Blocked sensitive credential/config file: {cand_str}"
        if part_low.startswith(".env"):
            return f"Blocked .env secret file: {cand_str}"
        if part_low.startswith("kubeconfig."):
            return f"Blocked sensitive credential/config file: {cand_str}"
        if any(part_low.endswith(ext) for ext in BLOCKED_UPLOAD_EXTENSIONS):
            return f"Blocked sensitive credential/key file: {cand_str}"
    for home in _home_dirs():
        rel = _relative_to(cand_str, home)
        if rel and _matches_blocked_home_prefix(rel):
            return f"Blocked browser profile/keychain path: {cand_str}"
    # Also catch macOS /Users/<any>/..., Linux /home/<any>/..., and Windows C:\Users\<any>\...
    path_parts = parts[1:] if is_win_drive else parts
    if len(path_parts) >= 3 and path_parts[0].casefold() in ("users", "home"):
        user_rel = "/".join(path_parts[2:])
        if _matches_blocked_home_prefix(user_rel):
            return f"Blocked browser profile/keychain path: {cand_str}"
    for raw_dir in protected_dirs:
        if not raw_dir:
            continue
        dir_forms = {os.path.normpath(os.path.abspath(raw_dir)), os.path.realpath(raw_dir)}
        if any(_relative_to(cand_str, d) is not None for d in dir_forms):
            return f"Blocked Antigravity Hub config/runtime file: {cand_str}"
    return None


def hidden_home_upload_reason(paths: list[str]) -> str:
    """Describe the first upload path that reaches a dotfile or dot-folder under HOME ('' if none).

    Callers pass paths already resolved by validate_upload_paths (symlinks are refused there).
    """
    homes = _home_dirs()
    for raw in paths:
        norm = os.path.normpath(str(raw))
        for home in homes:
            rel = _relative_to(norm, home)
            if rel and any(part.startswith(".") for part in rel.split("/") if part):
                return f"~/{rel}"
    return ""


def validate_upload_paths(
    paths: list[str], *, protected_dirs: tuple[str, ...] = ()
) -> tuple[bool, str, list[str]]:
    """Validate file paths for browser_upload_file against secret/system directories.

    protected_dirs are extra folders whose contents may never be uploaded (the Hub passes its
    own config and runtime folders, which hold hub_token, chats and logs).
    """
    if not paths:
        return False, "No file paths provided", []
    resolved_list: list[str] = []
    total_bytes = 0
    for raw in paths:
        if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
            return False, "Empty or invalid file path", []
        normalized_raw = re.sub(r"/+", "/", raw.strip().replace("\\", "/"))
        is_win_drive = bool(_WINDOWS_DRIVE_PREFIX_RE.match(normalized_raw))
        p = Path(normalized_raw).expanduser()
        # 1. Lexical check BEFORE stat/resolve prevents file-existence oracle on /etc or ~/.ssh
        lexical_candidate = p if (p.is_absolute() or is_win_drive) else (Path.cwd() / p)
        blocked_lexical = _is_blocked_upload_path(lexical_candidate, protected_dirs)
        if blocked_lexical:
            return False, blocked_lexical, []
        # 2. Reject symlinks on the target OR any ancestor directory component (anti-TOCTOU).
        # On macOS, /tmp -> private/tmp and /var -> private/var are root-owned OS compatibility
        # symlinks needed for /tmp and $TMPDIR (/var/folders/...); /etc and all other symlinks stay blocked.
        try:
            for comp in (lexical_candidate, *lexical_candidate.parents):
                if str(comp) in ("/", ""):
                    break
                if comp.is_symlink():
                    if comp != lexical_candidate and _is_allowed_darwin_os_symlink(comp):
                        continue
                    return False, f"Symlink uploads are blocked for security: {raw!r}", []
        except OSError:
            return False, f"File cannot be accessed: {raw!r}", []
        try:
            resolved = lexical_candidate.resolve(strict=True)
        except OSError:
            return False, f"File does not exist or cannot be accessed: {raw!r}", []
        blocked_resolved = _is_blocked_upload_path(resolved, protected_dirs)
        if blocked_resolved:
            return False, blocked_resolved, []
        if not resolved.is_file():
            return False, f"Upload target is not a regular file: {resolved}", []
        try:
            st = resolved.stat()
        except OSError:
            return False, f"Unable to stat upload file: {resolved}", []
        if st.st_nlink > 1:
            return False, f"Hardlinked file uploads are blocked for security: {raw!r}", []
        total_bytes += st.st_size
        if total_bytes > MAX_UPLOAD_TOTAL_BYTES:
            return False, "Total upload size exceeds 10 MB security limit", []
        resolved_list.append(str(resolved))
    return True, "Paths validated (still requires explicit user approval)", resolved_list


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _has_suspicious_url_exfil(url: str) -> tuple[bool, str]:
    """Detect CometJacking / HashJack exfiltration in query, #fragment, or path segments."""
    try:
        parsed = urlparse(str(url))
    except ValueError:
        return False, ""
    raw_q = parsed.query or ""
    raw_f = parsed.fragment or ""
    raw_p = parsed.path or ""
    dec_q = unquote(raw_q)
    dec_f = unquote(raw_f)
    dec_p = unquote(raw_p)

    if len(raw_q) > 256 or len(dec_q) > 256:
        return True, "oversized query string"
    if len(raw_f) > 256 or len(dec_f) > 256:
        return True, "oversized URL fragment"

    blob_re = re.compile(r"[A-Za-z0-9+/_=-]{64,}")
    for label, text in (("query", raw_q), ("query", dec_q), ("fragment", raw_f), ("fragment", dec_f)):
        if blob_re.search(text):
            return True, f"long encoded payload in URL {label}"
    # Check individual path segments (ignore benign short route slugs)
    for seg in dec_p.split("/"):
        if len(seg) >= 64 and blob_re.fullmatch(seg):
            return True, "long encoded payload in URL path"

    # High Shannon entropy (>= 4.2 bits/char) on any >= 48-char token in query/fragment/path
    token_re = re.compile(r"[A-Za-z0-9+/_=-]{48,}")
    for label, text in (("query", dec_q), ("fragment", dec_f), ("path", dec_p)):
        for match in token_re.finditer(text):
            tok = match.group(0)
            if _shannon_entropy(tok) >= 4.2:
                return True, f"high-entropy secret/data token in URL {label}"
    return False, ""


# ---------------------------------------------------------------------------------------------
# URL exfiltration scoring for browser_navigate (used by BrowserPolicy._exfil_check).
#
# A URL can carry data in four places: the query, the #fragment, the path, and the subdomain
# labels in front of the registrable domain ("<data>.attacker.example"). Every hit below makes
# the call ASK (never DENY), so ordinary browsing stays usable through one approval or a
# session site grant. "Trusted" destinations skip both tiers: hosts on allowed_domains, hosts
# this source granted for the session, and allowlisted local host:port entries.
#
# Tier A, bulk payload. Always on, in every mode, with or without a prior sensitive read:
#   A1 query or fragment longer than 256 chars (raw or percent-decoded);
#   A2 a run of 64+ [A-Za-z0-9+/_=-] chars in the query or fragment that is not word text;
#   A3 a path segment of 64+ such chars that is not a word slug;
#   A4 a 48+ char token with Shannon entropy >= 4.2 bits/char that is not word text (path
#      segments are measured whole, dots included, so dot-split payloads count);
#   A5 a subdomain label of 32+ chars that is not a word slug, or subdomain labels adding up to
#      64+ chars;
#   A6 data-like path segments (definition below) adding up to 96+ chars.
#   "Word text" splits on - _ . + ~ and spaces into 3+ parts, at least 60% of them plain words
#   of 1-20 letters: "how-i-built-a-thing-in-python-3f2a1b4c5d6e" and "q=how+to+build+a+..."
#   are word text; base64, hex and JWT payloads are not.
#
# Tier B, small data after a sensitive read. Applies once THIS source has read a site on
# sensitive_domains and navigates to a different, untrusted host:
#   B0 the original rules with no word-text tolerance (_has_suspicious_url_exfil): oversized
#      query/fragment, 64+ char blob, 64+ char path segment, 48+ char token with entropy >= 4.2.
#      B0 also applies when the destination is another sensitive site.
#   Only when the destination is not itself a sensitive site:
#   B1 a data-like subdomain label, 3+ subdomain labels, or subdomain labels adding up to 32+;
#   B2 a data-like path segment;
#   B3 4+ distinct host+path navigations to one registrable site within 60 s (drip of
#      innocent-looking chunks);
#   B4 4+ navigations with a query or fragment within 60 s (the original drip counter).
#   "Data-like" means any of: a 5+ digit run; letters plus 3+ digits in one segment
#   ("secret-email-data-123"); a part (split on - _ . + ~ =) of 4+ chars mixing letters and
#   digits ("chunk1", "secret123", hex); a 16+ char part with 3+ upper- and 3+ lower-case
#   letters (letters-only base64). Plain words, short numbers and dates pass:
#   "/2024/05/12/world/ukraine-election.html", "/about-us", "/3/library/asyncio.html".
#
# Known limits: data spelled as ordinary lowercase words only trips the drip counters (B3/B4);
# short query values after a sensitive read only trip B4; the host is scored on the URL the
# agent asked for, not on redirects the destination chooses later.
# ---------------------------------------------------------------------------------------------
_PAYLOAD_RUN_RE = re.compile(r"[A-Za-z0-9+/_=-]{64,}")
_PAYLOAD_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_=-]{48,}")
_WORD_SPLIT_RE = re.compile(r"[-_.+~\s]+")
_PLAIN_WORD_RE = re.compile(r"[A-Za-z]{1,20}")
_DATA_PART_SPLIT_RE = re.compile(r"[-_.+~=]+")
_FIVE_DIGITS_RE = re.compile(r"\d{5,}")
_WWW_LABEL_RE = re.compile(r"www\d*")
# Approximate public-suffix handling: common two-level country suffixes
_TWO_LEVEL_SUFFIXES = frozenset(
    {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "co.nz", "org.nz", "co.jp", "ne.jp", "or.jp", "ac.jp", "co.kr", "or.kr",
        "co.in", "net.in", "org.in", "co.za", "co.il", "co.id",
        "com.br", "com.cn", "com.hk", "com.sg", "com.tw", "com.mx", "com.ar", "com.tr",
    }
)


def _looks_like_word_text(token: str) -> bool:
    parts = [p for p in _WORD_SPLIT_RE.split(token) if p]
    if len(parts) < 3:
        return False
    words = sum(1 for p in parts if _PLAIN_WORD_RE.fullmatch(p))
    return words >= 0.6 * len(parts)


def _is_data_like(segment: str) -> bool:
    seg = (segment or "").strip()
    if not seg:
        return False
    if _FIVE_DIGITS_RE.search(seg):
        return True
    has_letters = any(c.isascii() and c.isalpha() for c in seg)
    if has_letters and sum(c.isdigit() for c in seg) >= 3:
        return True
    for part in _DATA_PART_SPLIT_RE.split(seg):
        if len(part) >= 4 and any(c.isdigit() for c in part) and any(c.isascii() and c.isalpha() for c in part):
            return True
        if (
            len(part) >= 16
            and sum(c.isupper() for c in part) >= 3
            and sum(c.islower() for c in part) >= 3
        ):
            return True
    return False


def _registrable_domain(host: str) -> str:
    if not host or parse_canonical_ip(host) is not None:
        return host
    labels = host.split(".")
    keep = 3 if len(labels) >= 3 and ".".join(labels[-2:]) in _TWO_LEVEL_SUFFIXES else 2
    return ".".join(labels[-keep:])


def _subdomain_labels(host: str) -> list[str]:
    """Labels in front of the registrable domain, ignoring www/www2."""
    if not host or parse_canonical_ip(host) is not None:
        return []
    labels = host.split(".")
    keep = len(_registrable_domain(host).split("."))
    return [lab for lab in labels[:-keep] if lab and not _WWW_LABEL_RE.fullmatch(lab)]


def _bulk_payload_reason(url: str, host: str) -> str:
    """Tier A: a large or high-entropy payload anywhere in the URL ('' when none)."""
    try:
        parsed = urlparse(str(url))
    except ValueError:
        return ""
    raw_q, raw_f, raw_p = parsed.query or "", parsed.fragment or "", parsed.path or ""
    dec_q, dec_f, dec_p = unquote(raw_q), unquote(raw_f), unquote(raw_p)
    if len(raw_q) > 256 or len(dec_q) > 256:
        return "oversized query string"
    if len(raw_f) > 256 or len(dec_f) > 256:
        return "oversized URL fragment"
    for label, text in (("query", raw_q), ("query", dec_q), ("fragment", raw_f), ("fragment", dec_f)):
        for match in _PAYLOAD_RUN_RE.finditer(text):
            if not _looks_like_word_text(match.group(0)):
                return f"long encoded payload in URL {label}"
        for match in _PAYLOAD_TOKEN_RE.finditer(text):
            tok = match.group(0)
            if _shannon_entropy(tok) >= 4.2 and not _looks_like_word_text(tok):
                return f"high-entropy data token in URL {label}"
    data_like_chars = 0
    for seg in dec_p.split("/"):
        if not seg:
            continue
        if len(seg) >= 64 and _PAYLOAD_RUN_RE.fullmatch(seg) and not _looks_like_word_text(seg):
            return "long encoded payload in URL path"
        if len(seg) >= 48 and _shannon_entropy(seg) >= 4.2 and not _looks_like_word_text(seg):
            return "high-entropy data token in URL path"
        if _is_data_like(seg):
            data_like_chars += len(seg)
    if data_like_chars >= 96:
        return "long data-like URL path"
    labels = _subdomain_labels(host)
    if sum(len(lab) for lab in labels) >= 64:
        return "long payload in subdomain labels"
    for lab in labels:
        if len(lab) >= 32 and not _looks_like_word_text(lab):
            return "long encoded payload in subdomain label"
    return ""


def _small_data_reason(host: str, path: str) -> str:
    """Tier B (B1/B2): data-like subdomain labels or path segments ('' when none)."""
    labels = _subdomain_labels(host)
    if len(labels) >= 3:
        return "many subdomain labels"
    if sum(len(lab) for lab in labels) >= 32:
        return "long subdomain"
    if any(_is_data_like(lab) for lab in labels):
        return "data-like subdomain label"
    if any(_is_data_like(seg) for seg in unquote(path or "").split("/")):
        return "data-like URL path segment"
    return ""


@dataclass
class SessionTaintState:
    """FIDES-inspired Integrity x Confidentiality session taint lattice."""

    tainted_by_untrusted: bool = False
    taint_sources: list[str] = field(default_factory=list)
    sensitive_origins_read: set[str] = field(default_factory=set)
    cross_origin_nav_times: list[float] = field(default_factory=list)

    def record_read(self, host: str, *, is_sensitive: bool) -> None:
        h = (host or "").strip().lower().rstrip(".")
        if not h:
            return
        if is_sensitive:
            self.sensitive_origins_read.add(h)
        else:
            self.tainted_by_untrusted = True
            if h not in self.taint_sources:
                self.taint_sources.append(h)
                if len(self.taint_sources) > 12:
                    self.taint_sources = self.taint_sources[-12:]

    def record_cross_origin_param_nav(self, now: float | None = None) -> int:
        ts = time.monotonic() if now is None else now
        cutoff = ts - 60.0
        self.cross_origin_nav_times = [t for t in self.cross_origin_nav_times if t >= cutoff]
        self.cross_origin_nav_times.append(ts)
        return len(self.cross_origin_nav_times)

    def is_lethal_trifecta(self, fallback_sensitive_host: str | None = None) -> bool:
        has_sensitive = bool(self.sensitive_origins_read or fallback_sensitive_host)
        return self.tainted_by_untrusted and has_sensitive

    def summary(self, fallback_sensitive_host: str | None = None) -> str:
        parts: list[str] = []
        if self.tainted_by_untrusted and self.taint_sources:
            parts.append(f"Untrusted content read from {', '.join(self.taint_sources[-3:])}")
        sens = set(self.sensitive_origins_read)
        if fallback_sensitive_host:
            sens.add(fallback_sensitive_host)
        if sens:
            parts.append(f"Sensitive origins accessed: {', '.join(sorted(sens)[:3])}")
        return " | ".join(parts)

    def reset(self) -> None:
        self.tainted_by_untrusted = False
        self.taint_sources.clear()
        self.sensitive_origins_read.clear()
        self.cross_origin_nav_times.clear()


# --- Per-source policy scopes --------------------------------------------------------------
# Taint, sensitive-read history, session site grants, drip counters and the loop-detector
# history belong to ONE source: the side-panel conversation, or one MCP / SDK / IPC client
# session. BrowserPolicy.sources maps a source key to its SourcePolicyState; domain lists stay
# global. The permission mode has two slots: `mode` for the side-panel conversation (the
# "sidepanel" key, only for callers that present the Hub's side-panel secret) and
# `terminal_mode` for every other caller (None: the same as `mode`). See BrowserPolicy.mode_for.
DEFAULT_SOURCE_KEY = "default"  # direct BrowserPolicy use (tests, scripts) with no source given
SIDEPANEL_SOURCE_KEY = "sidepanel"
# Verified per-chat side-panel policy scope prefixes. Only Hub-issued secret session tokens
# (mapped via sidepanel_sessions) may resolve to these keys; unverified callers claiming
# source="sidepanel" without a valid secret get "sidepanel:anonymous" / "sidepanel:<other>"
# (hashed if attempting to match a reserved prefix) and stay in the terminal-session slot.
SIDEPANEL_CHAT_PREFIX = "sidepanel:chat:"
_SIDEPANEL_SCOPED_PREFIXES: tuple[str, ...] = (
    "sidepanel:chat_",
    "sidepanel:conv_",
    "sidepanel:chat:",
    "sidepanel:chat/",
)
SIDEPANEL_SCOPED_PREFIXES: tuple[str, ...] = _SIDEPANEL_SCOPED_PREFIXES
EXTERNAL_SCOPE_PREFIXES: tuple[str, ...] = (
    "mcp:",
    "sdk:",
    "ipc:",
    "cli:",
)
SCHEDULED_SCOPE_PREFIX = "scheduled:"
# Canonical golden fixtures shared with extension/src/shared/security_constants.ts
# via scripts/generate_contracts.py so Hub and Extension scope classification never drift.
SCOPE_CONTRACT_GOLDEN_CASES: tuple[tuple[str, bool, bool, str], ...] = (
    # (scope_key, is_sidepanel, is_external, kind)
    ("", False, False, "unknown"),
    ("   ", False, False, "unknown"),
    ("sidepanel", True, False, "sidepanel"),
    (" sidepanel", True, False, "sidepanel"),
    ("sidepanel:chat_abc123", True, False, "sidepanel"),
    ("sidepanel:conv_xyz789", True, False, "sidepanel"),
    ("sidepanel:chat:chat-42", True, False, "sidepanel"),
    ("sidepanel:chat/thread-9", True, False, "sidepanel"),
    ("sidepanel:anonymous", False, True, "external"),
    ("sidepanel:spoofed", False, True, "external"),
    ("sidepanel:chat-42", False, True, "external"),
    ("scheduled:daily-brief", False, True, "scheduled"),
    ("scheduled:", False, True, "external"),
    ("mcp:sess-alpha", False, True, "external"),
    ("sdk:worker-1", False, True, "external"),
    ("ipc:client-2", False, True, "external"),
    ("cli:run-3", False, True, "external"),
    ("default", False, True, "external"),
)
MAX_SOURCE_SCOPES = 256
HTTP_TERMINAL_SOURCE_KEY = "mcp:http-terminal"
_HTTP_TERMINAL_SUBSCOPE_PREFIX = f"{HTTP_TERMINAL_SOURCE_KEY}:"
_CLIENT_SESSION_RE = re.compile(r"[A-Za-z0-9_.:-]{1,96}")


def security_policy_scope_key(source_key: str | None) -> str:
    """Map sub-scopes of a shared bearer token back to their token-bound security key.

    Callers holding the shared ``mcp:http-terminal`` bearer token may supply
    ``x-antigravity-client-id`` / ``mcp-session-id`` (``mcp:http-terminal:<cid>``) for
    non-security UX isolation (tab ownership, loop warnings, batch nudges). All security
    state (taint, lethal trifecta, exfil drip, session grants, block/auto-downgrade
    counters, and rate limits) is enforced against the token-bound base key
    ``"mcp:http-terminal"``. Other scopes (including per-chat ``sidepanel:<chat_id>`` and
    unique per-token ``mcp:<session>``) are returned unchanged.
    """
    if not isinstance(source_key, str):
        return DEFAULT_SOURCE_KEY
    s = source_key.strip()
    if not s:
        return DEFAULT_SOURCE_KEY
    if s == HTTP_TERMINAL_SOURCE_KEY or s.startswith(_HTTP_TERMINAL_SUBSCOPE_PREFIX):
        return HTTP_TERMINAL_SOURCE_KEY
    return s


def classify_scope_key(scope_key: str | None) -> str:
    """Classify a scope key into 'sidepanel' | 'scheduled' | 'external' | 'unknown'."""
    if not isinstance(scope_key, str):
        return "unknown"
    s = scope_key.strip()
    if not s:
        return "unknown"
    if is_sidepanel_source(s):
        return "sidepanel"
    if s.startswith(SCHEDULED_SCOPE_PREFIX) and len(s) > len(SCHEDULED_SCOPE_PREFIX):
        return "scheduled"
    return "external"


def sidepanel_chat_source_key(chat_id: str | None) -> str:
    """Return the canonical per-chat side-panel policy scope key for a chat ID."""
    if not isinstance(chat_id, str):
        return SIDEPANEL_SOURCE_KEY
    cid = chat_id.strip()
    if not cid:
        return SIDEPANEL_SOURCE_KEY
    if cid.startswith(("chat_", "conv_")):
        return f"{SIDEPANEL_SOURCE_KEY}:{cid}"
    return f"{SIDEPANEL_CHAT_PREFIX}{cid}"


def is_sidepanel_source(source_key: str | None) -> bool:
    """Return True when `source_key` identifies a verified Side Panel scope.

    Matches `SIDEPANEL_SOURCE_KEY` ("sidepanel") and verified per-chat scopes such as
    "sidepanel:<chat_id>" (e.g. "sidepanel:chat_...", "sidepanel:conv_...",
    "sidepanel:chat:..."). Unverified callers like "sidepanel:anonymous" or
    "sidepanel:not-the-secret" return False so they remain in the terminal-session mode slot.
    """
    if not isinstance(source_key, str):
        return False
    s = source_key.strip()
    if not s:
        return False
    if s == SIDEPANEL_SOURCE_KEY:
        return True
    return s.startswith(_SIDEPANEL_SCOPED_PREFIXES)


def is_scheduled_source_key(source_key: str | None) -> bool:
    """Return True when `source_key` identifies an isolated scheduled-task workspace scope."""
    return classify_scope_key(source_key) == "scheduled"


def is_external_source_key(source_key: str | None) -> bool:
    """Return True when `source_key` is a non-sidepanel scope (external or scheduled)."""
    kind = classify_scope_key(source_key)
    return kind in ("external", "scheduled")


def is_legacy_session_key(source_key: str | None) -> bool:
    """Return True when `source_key` is a legacy extension Side Panel `sess_...` key."""
    return isinstance(source_key, str) and source_key.strip().startswith("sess_")


def sidepanel_chat_id(source_key: str | None) -> str | None:
    """Extract the verified Side Panel chat_id from a canonical sidepanel scope key, or None.

    Only returns a chat_id when `is_sidepanel_source(source_key)` is True and a per-chat
    suffix is present (so bare `"sidepanel"` and spoofed `"sidepanel:anonymous"` return None).
    """
    if not isinstance(source_key, str):
        return None
    s = source_key.strip()
    if not s or s == SIDEPANEL_SOURCE_KEY or not is_sidepanel_source(s):
        return None
    if s.startswith(SIDEPANEL_CHAT_PREFIX):
        cid = s[len(SIDEPANEL_CHAT_PREFIX) :].strip()
        return cid or None
    if s.startswith("sidepanel:chat/"):
        cid = s[len("sidepanel:chat/") :].strip()
        return cid or None
    if s.startswith(f"{SIDEPANEL_SOURCE_KEY}:"):
        cid = s[len(f"{SIDEPANEL_SOURCE_KEY}:") :].strip()
        return cid or None
    return None


def source_kind_from_key(source_key: str | None) -> Literal["sidepanel", "mcp", "sdk"]:
    """Derive the canonical wire source ('sidepanel' | 'mcp' | 'sdk') from a policy scope key.

    Only verified Side Panel scope keys (per `is_sidepanel_source`) map to 'sidepanel'.
    """
    if is_sidepanel_source(source_key):
        return "sidepanel"
    if isinstance(source_key, str):
        s = source_key.strip()
        if s == "sdk" or s.startswith("sdk:"):
            return "sdk"
    return "mcp"


def policy_source_key(
    source: str,
    client_session: str | None = None,
    *,
    sidepanel_session: str | Mapping[str, str] | None = None,
    sidepanel_sessions: Mapping[str, str] | None = None,
) -> str:
    """Return the policy scope key for a caller.

    - "sidepanel" or "sidepanel:<chat_id>": a verified side-panel worker whose
      AGY_CHROME_CLIENT_SESSION matches a per-Hub secret in `sidepanel_sessions` or
      `sidepanel_session` via constant-time comparison.
    - "<source>:<client_session>": one MCP / SDK / IPC client session (each MCP server process
      sends its own random session id).
    - "<source>:anonymous": callers that send no session (older clients, raw IPC requests).
    The key only scopes policy memory. It is not an authentication boundary: the IPC token is.
    """
    src = source if source in ("mcp", "sidepanel", "sdk") else "mcp"
    sess = client_session.strip() if isinstance(client_session, str) else ""
    if sess:
        if sidepanel_sessions is not None:
            for token, mapped_key in sidepanel_sessions.items():
                if isinstance(token, str) and token and secrets.compare_digest(sess, token):
                    return str(mapped_key)
        if isinstance(sidepanel_session, Mapping):
            for token, mapped_key in sidepanel_session.items():
                if isinstance(token, str) and token and secrets.compare_digest(sess, token):
                    return str(mapped_key)
        elif isinstance(sidepanel_session, str) and sidepanel_session:
            if secrets.compare_digest(sess, sidepanel_session):
                return SIDEPANEL_SOURCE_KEY
    if sess and not _CLIENT_SESSION_RE.fullmatch(sess):
        sess = "h" + hashlib.sha256(sess.encode("utf-8", "ignore")).hexdigest()[:16]
    candidate = f"{src}:{sess or 'anonymous'}"
    # Prevent an unverified caller (no secret match) from forging a verified per-chat sidepanel key.
    if is_sidepanel_source(candidate):
        sess = "h" + hashlib.sha256(sess.encode("utf-8", "ignore")).hexdigest()[:16]
        candidate = f"{src}:{sess}"
    return candidate


# ---------------------------------------------------------------------------------------------
# Multi-Decode URL Secret-Exfil Guard (deviceFormSendGuard — Claude 1.0.118 pattern)
# ---------------------------------------------------------------------------------------------
URL_SECRET_EXFIL_DENY_REASON = (
    "Blocked outbound URL containing sensitive/secret data (URL exfiltration guard)."
)
_MAX_OBSERVED_SECRETS = 32
_MIN_OBSERVED_SECRET_LEN = 6
_MAX_OBSERVED_SECRET_LEN = 512

_SENSITIVE_INPUT_LABEL_RE = re.compile(
    r"\b(?:password|passwd|pwd|passcode|pin|secret|token|api[\s_-]*key|access[\s_-]*key|"
    r"private[\s_-]*key|client[\s_-]*secret|bearer|ssn|social[\s_-]*security|"
    r"credit[\s_-]*card|card[\s_-]*number|cvv|cvc|csc|security[\s_-]*code|otp|2fa|mfa|"
    r"recovery[\s_-]*phrase|seed[\s_-]*phrase|routing[\s_-]*number|account[\s_-]*number|"
    r"tax[\s_-]*id|ein|iban)\b",
    re.IGNORECASE,
)

_URL_SECRET_KNOWN_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsk-(?:proj|ant|live|test|or-v1|svcacct)-[A-Za-z0-9\-_]{12,}\b"),
    re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    # Legacy OpenAI sk- keys: require mixed-case + digit high-entropy token (never lowercase kebab slugs)
    re.compile(
        r"\bsk-(?=[A-Za-z0-9_]*[A-Z])(?=[A-Za-z0-9_]*[a-z])(?=[A-Za-z0-9_]*\d)[A-Za-z0-9_]{24,}\b"
    ),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bglpat-[A-Za-z0-9\-_]{16,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
    re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bpypi-[A-Za-z0-9\-_]{20,}\b"),
    re.compile(r"\bya29\.[0-9A-Za-z_\-]{20,}"),
    re.compile(r"(?<![0-9A-Za-z/])1//0[0-9A-Za-z_\-]{20,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"),
    re.compile(r"(?:^|[\s&?;,\"'=/])Bearer\s+[A-Za-z0-9\-._~+/=]{12,}", re.IGNORECASE),
)

_SSN_PATTERN_RE = re.compile(r"(?<!\d)(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)")
_CC_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_CC_URL_PARAM_CTX_RE = re.compile(
    r"(?:^|[&?;,\"'{\s])(?:card|cc|pan|credit|debit|payment|cardno|card_num|card_number|cc_num|ccnum|acct|account_num)[A-Za-z0-9_-]*[\"']?\s*[:=]\s*[\"']?$",
    re.IGNORECASE,
)
_CC_GROUPED_SEP_RE = re.compile(r"^\d{4}(?:[ -]\d{4}){2,3}(?:[ -]\d{1,4})?$|^\d{4}[ -]\d{6}[ -]\d{4,5}$")
_B64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_B64_SEGMENT_SPLIT_RE = re.compile(r"[/&?#=.;,\s]+")
_EMBEDDED_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_DIGITS_ONLY_RE = re.compile(r"^[\d\s-]+$")


def _luhn_checksum_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    parity = len(digits) % 2
    for idx, ch in enumerate(digits):
        d = ord(ch) - 48
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return (total % 10) == 0


def _matches_card_iin(digits: str) -> bool:
    n = len(digits)
    if digits.startswith("4") and n in (13, 16, 19):
        return True
    p2 = int(digits[:2])
    p4 = int(digits[:4])
    p6 = int(digits[:6])
    if n == 16 and ((51 <= p2 <= 55) or (2221 <= p4 <= 2720)):
        return True
    if n == 15 and p2 in (34, 37):
        return True
    if n in (16, 19) and (
        p4 == 6011 or p2 == 65 or (644 <= int(digits[:3]) <= 649) or (622126 <= p6 <= 622925)
    ):
        return True
    if n == 16 and (3528 <= p4 <= 3589):
        return True
    if n == 14 and ((300 <= int(digits[:3]) <= 305) or p2 in (36, 38)):
        return True
    if 16 <= n <= 19 and p2 == 62:
        return True
    return False


def _extract_luhn_credit_cards(text: str, *, require_url_context: bool = False) -> list[str]:
    if not text or len(text) < 13:
        return []
    found: list[str] = []
    for m in _CC_CANDIDATE_RE.finditer(text):
        raw = m.group(0).strip(" -")
        digits = re.sub(r"[ -]", "", raw)
        if not (_matches_card_iin(digits) and _luhn_checksum_valid(digits)):
            continue
        if require_url_context:
            has_sep_groups = bool(_CC_GROUPED_SEP_RE.fullmatch(raw))
            prefix = text[max(0, m.start() - 48) : m.start()]
            has_param_ctx = bool(_CC_URL_PARAM_CTX_RE.search(prefix))
            if not (has_sep_groups or has_param_ctx):
                continue
        found.append(digits)
        if len(found) >= 8:
            break
    return found


def _contains_known_secret_pattern(text: str, *, url_context: bool = False) -> bool:
    if not text:
        return False
    for pat in _URL_SECRET_KNOWN_PATTERNS:
        if pat.search(text):
            return True
    if _extract_luhn_credit_cards(text, require_url_context=url_context):
        return True
    return False


def _is_labeled_credential_value(val: str) -> bool:
    """Return True if a value typed into a sensitive-labeled field looks like an actual credential/PIN."""
    cleaned = val.strip()
    if len(cleaned) < _MIN_OBSERVED_SECRET_LEN or len(cleaned) > _MAX_OBSERVED_SECRET_LEN:
        return False
    if _looks_like_secret_value(cleaned):
        return True
    # Numeric PINs / OTPs / card or account numbers (>= 6 digits)
    if _DIGITS_ONLY_RE.match(cleaned):
        return len(re.sub(r"[\s-]", "", cleaned)) >= _MIN_OBSERVED_SECRET_LEN
    if any(ch.isspace() for ch in cleaned):
        return False
    classes = (
        int(any("a" <= c <= "z" for c in cleaned))
        + int(any("A" <= c <= "Z" for c in cleaned))
        + int(any("0" <= c <= "9" for c in cleaned))
        + int(any(not c.isalnum() for c in cleaned))
    )
    if len(cleaned) >= 8 and classes >= 3:
        return True
    if len(cleaned) >= 12 and classes >= 2 and not _looks_like_word_text(cleaned) and _shannon_entropy(cleaned) >= 3.2:
        return True
    return False


def _is_high_entropy_credential(val: str) -> bool:
    if len(val) < 20 or len(val) > _MAX_OBSERVED_SECRET_LEN:
        return False
    if any(ch.isspace() for ch in val):
        return False
    low = val.lower()
    if low.startswith(("http://", "https://", "/")):
        return False
    classes = (
        int(any("a" <= c <= "z" for c in val))
        + int(any("A" <= c <= "Z" for c in val))
        + int(any("0" <= c <= "9" for c in val))
        + int(any(not c.isalnum() for c in val))
    )
    if classes < 3:
        return False
    if _looks_like_word_text(val):
        return False
    return _shannon_entropy(val) >= 3.8


def _extract_secret_tokens_from_text(text: str) -> list[str]:
    """Extract matched secret literals (API keys, JWTs, Bearer tokens, PEM headers, SSNs, Luhn CCs)."""
    if not text or len(text) < _MIN_OBSERVED_SECRET_LEN:
        return []
    found: list[str] = []
    seen: set[str] = set()

    def _add(tok: str) -> None:
        s = tok.strip()
        if _MIN_OBSERVED_SECRET_LEN <= len(s) <= _MAX_OBSERVED_SECRET_LEN and s not in seen:
            seen.add(s)
            found.append(s)

    for pat in _URL_SECRET_KNOWN_PATTERNS:
        for m in pat.finditer(text):
            raw_m = m.group(0).strip(" \t\r\n&?;,\"'=")
            _add(raw_m)
            # For "Bearer <token>", also record the standalone token payload.
            if raw_m.lower().startswith("bearer "):
                _add(raw_m[7:].strip())
            if len(found) >= 16:
                return found
    for m in _SSN_PATTERN_RE.finditer(text):
        _add(m.group(0))
        _add(m.group(0).replace("-", ""))
    for digits in _extract_luhn_credit_cards(text):
        _add(digits)
    return found


def _looks_like_secret_value(val: str) -> bool:
    if len(val) < _MIN_OBSERVED_SECRET_LEN:
        return False
    if _contains_known_secret_pattern(val):
        return True
    if _SSN_PATTERN_RE.search(val):
        return True
    if _is_high_entropy_credential(val):
        return True
    return False


def _multi_unquote_variants(text: str, passes: int = 5) -> list[str]:
    """Decode `text` across `passes` consecutive `unquote_plus` passes (plus `unquote` to keep literal `+`)."""
    if not text:
        return []
    variants: list[str] = [text]
    seen: set[str] = {text}
    cur_plus = text
    cur_raw = text
    for _ in range(passes):
        nxt_plus = unquote_plus(cur_plus)
        if nxt_plus not in seen:
            seen.add(nxt_plus)
            variants.append(nxt_plus)
        cur_plus = nxt_plus
        nxt_raw = unquote(cur_raw)
        if nxt_raw not in seen:
            seen.add(nxt_raw)
            variants.append(nxt_raw)
        cur_raw = nxt_raw
    return variants


def _try_decode_urlsafe_b64(token: str) -> str | None:
    if len(token) < 12 or len(token) > 4096:
        return None
    norm = token.replace("-", "+").replace("_", "/")
    rem = len(norm) % 4
    if rem == 1:
        return None
    if rem:
        norm = norm + ("=" * (4 - rem))
    try:
        raw_bytes = base64.b64decode(norm, validate=True)
    except Exception:
        return None
    if not raw_bytes:
        return None
    decoded = raw_bytes.decode("utf-8", errors="ignore")
    if not decoded:
        return None
    printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
    if printable / max(len(decoded), 1) < 0.7:
        return None
    return decoded


def _select_head_tail_tokens(tokens: list[str], *, limit_each: int = 64) -> list[str]:
    """Return first `limit_each` + last `limit_each` unique tokens (defeats dummy-param flooding)."""
    if len(tokens) <= limit_each * 2:
        return list(tokens)
    selected = list(tokens[:limit_each])
    seen = set(selected)
    for tok in tokens[-limit_each:]:
        if tok not in seen:
            seen.add(tok)
            selected.append(tok)
    return selected


def _decode_url_for_secret_scan(candidate_url: str) -> list[str]:
    """Build multi-pass URL-decoded and recursive URL-safe-base64-decoded text views of an outbound URL."""
    raw = str(candidate_url or "").strip()
    if not raw:
        return []
    try:
        parsed = urlparse(raw)
    except ValueError:
        parsed = None

    components: list[str] = []
    if parsed is not None:
        netloc = parsed.netloc or ""
        host_port_raw = netloc
        if "@" in netloc:
            userinfo, host_port_raw = netloc.rsplit("@", 1)
            if userinfo:
                components.append(userinfo)
        # Preserve original case of host (crucial for case-sensitive base64/secrets in DNS labels!)
        raw_host = host_port_raw
        if raw_host.startswith("["):
            bracket_end = raw_host.find("]")
            raw_host = raw_host[1:bracket_end] if bracket_end > 0 else raw_host
        elif ":" in raw_host:
            raw_host = raw_host.rsplit(":", 1)[0]
        raw_host = raw_host.strip().rstrip(".")
        if raw_host:
            components.append(raw_host)
            for lbl in raw_host.split("."):
                if lbl:
                    components.append(lbl)
        if parsed.hostname:
            lower_host = parsed.hostname.strip().rstrip(".")
            if lower_host and lower_host != raw_host:
                components.append(lower_host)
                for lbl in lower_host.split("."):
                    if lbl:
                        components.append(lbl)
        if parsed.path:
            components.append(parsed.path)
            # Split path on `/` so leading `/` never misaligns 6-bit base64 framing on `/p/<b64>`
            for seg in parsed.path.split("/"):
                if seg:
                    components.append(seg)
        if parsed.query:
            components.append(parsed.query)
        if parsed.fragment:
            components.append(parsed.fragment)
    else:
        components.append(raw)

    if not components:
        return []

    candidates: list[str] = []
    seen: set[str] = set()

    def _add_candidate(s: str) -> None:
        if s and s not in seen:
            seen.add(s)
            candidates.append(s)

    def _collect_b64_into(s: str, target_list: list[str], target_seen: set[str]) -> None:
        if len(target_list) >= 4096:
            return
        # Collect segment-aligned tokens first (prevents `/` or `.` from corrupting 6-bit base64 alignment)
        for seg in _B64_SEGMENT_SPLIT_RE.split(s):
            if len(seg) >= 12 and seg not in target_seen:
                target_seen.add(seg)
                target_list.append(seg)
                if len(target_list) >= 4096:
                    return
        for m in _B64_CANDIDATE_RE.finditer(s):
            tok = m.group(0)
            if len(tok) >= 12 and tok not in target_seen:
                target_seen.add(tok)
                target_list.append(tok)
                if len(target_list) >= 4096:
                    return

    b64_tokens: list[str] = []
    b64_seen: set[str] = set()

    for comp in components:
        for variant in _multi_unquote_variants(comp, passes=5):
            _add_candidate(variant)
            _collect_b64_into(variant, b64_tokens, b64_seen)
            # Extract individual query/fragment parameter values explicitly for base64 decoding.
            if "=" in variant:
                for _k, v in parse_qsl(variant, keep_blank_values=True):
                    if v:
                        _add_candidate(v)
                        if len(v) >= 12 and v not in b64_seen and len(b64_tokens) < 4096:
                            b64_seen.add(v)
                            b64_tokens.append(v)

    # Run 2 recursive base64 decode passes (catches double-b64), scanning first 64 + last 64 unique tokens per pass
    decoded_tokens: set[str] = set()
    frontier = b64_tokens
    for _b64_pass in range(2):
        selected = _select_head_tail_tokens(frontier, limit_each=64)
        next_tokens: list[str] = []
        next_seen: set[str] = set()
        for tok in selected:
            if tok in decoded_tokens:
                continue
            decoded_tokens.add(tok)
            b64_dec = _try_decode_urlsafe_b64(tok)
            if b64_dec:
                for variant in _multi_unquote_variants(b64_dec, passes=5):
                    _add_candidate(variant)
                    _collect_b64_into(variant, next_tokens, next_seen)
        if not next_tokens:
            break
        frontier = next_tokens

    return candidates


def extract_url_like_strings(
    value: Any, *, max_depth: int = 8, max_urls: int = 64
) -> list[str]:
    """Recursively extract URL-like string values from nested tool arguments (e.g. WebMCP `arguments`)."""
    urls: list[str] = []
    seen: set[str] = set()

    def _add(u: str) -> None:
        s = u.strip()
        if s and s not in seen and len(urls) < max_urls:
            seen.add(s)
            urls.append(s)

    def _walk(node: Any, depth: int) -> None:
        if depth > max_depth or len(urls) >= max_urls:
            return
        if isinstance(node, str):
            s = node.strip()
            if not s:
                return
            low = s.lower()
            if (
                low.startswith(("http://", "https://", "ws://", "wss://", "ftp://", "//"))
                or "://" in low
                or (s.startswith("/") and ("?" in s or "#" in s))
            ):
                _add(s)
            for m in _EMBEDDED_URL_RE.finditer(s):
                _add(m.group(0))
        elif isinstance(node, dict):
            for v in node.values():
                _walk(v, depth + 1)
        elif isinstance(node, (list, tuple)):
            for item in node:
                _walk(item, depth + 1)

    _walk(value, 0)
    return urls


def _normalize_origin_str(raw: str | None) -> str:
    if not raw or not isinstance(raw, str):
        return ""
    try:
        p = urlparse(raw.strip())
    except ValueError:
        return ""
    scheme = (p.scheme or "").lower()
    raw_host = (p.hostname or "").strip()
    if not scheme or not raw_host:
        return ""
    host, err = _normalize_hostname(raw_host)
    if err or not host:
        return ""
    try:
        port = p.port
    except ValueError:
        return ""
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    host_fmt = f"[{host}]" if ":" in host else host
    return f"{scheme}://{host_fmt}:{port}" if port is not None else f"{scheme}://{host_fmt}"


@dataclass
class SourcePolicyState:
    """Policy memory owned by one source (side-panel conversation or one MCP/IPC client session)."""

    taint: SessionTaintState = field(default_factory=SessionTaintState)
    last_sensitive_host: str | None = None
    session_allowed_hosts: set[str] = field(default_factory=set)
    session_allowed_tool_hosts: set[tuple[str, str]] = field(default_factory=set)
    recent_actions: deque[Any] = field(default_factory=lambda: deque(maxlen=8))
    scroll_streak: deque[tuple[str, int, int]] = field(default_factory=lambda: deque(maxlen=6))
    site_nav_log: dict[str, list[tuple[float, str]]] = field(default_factory=dict)
    # Bounded per-scope sensitive/secret ring (never serialized or logged in plain text)
    observed_secrets: deque[str] = field(
        default_factory=lambda: deque(maxlen=_MAX_OBSERVED_SECRETS), repr=False
    )

    def reset_conversation(self) -> None:
        """Forget what this source read and did. Session site grants stay until cleared."""
        self.taint.reset()
        self.last_sensitive_host = None
        self.recent_actions.clear()
        self.scroll_streak.clear()
        self.site_nav_log.clear()
        self.observed_secrets.clear()

    def is_tainted(self) -> bool:
        return bool(
            self.taint.tainted_by_untrusted or self.taint.sensitive_origins_read or self.last_sensitive_host
        )

    def record_site_nav(self, site: str, fingerprint: str, now: float | None = None) -> int:
        """Record a data-carrying navigation to `site`; return distinct URLs seen there in 60 s."""
        ts = time.monotonic() if now is None else now
        cutoff = ts - 60.0
        log = [(t, fp) for (t, fp) in self.site_nav_log.get(site, []) if t >= cutoff]
        log.append((ts, fingerprint))
        self.site_nav_log[site] = log[-32:]
        if len(self.site_nav_log) > 64:
            for stale in [s for s, entries in self.site_nav_log.items() if not entries or entries[-1][0] < cutoff]:
                self.site_nav_log.pop(stale, None)
        return len({fp for _, fp in log})


@dataclass
class PolicyEvaluation:
    decision: PolicyDecision
    reason: str
    risk_level: str = "low"  # low | medium | high | critical
    # False when an "Allow site for session" grant must not be offered (local-network navigation)
    session_grant_eligible: bool = True
    # browser_type_text only: ALLOW now, but the same call with submit=True would ASK. The Hub
    # passes this to the extension, which asks before a line break presses Enter in a field
    # where Enter submits (single-line input, unknown focus); textareas never need it.
    newline_submit_needs_approval: bool = False
    # The permission mode this call was evaluated in (side-panel mode or terminal sessions mode).
    # Set by BrowserPolicy.evaluate; the Hub sends it to the extension as tool_invoke.call_mode.
    mode: PermissionMode | None = None


@dataclass
class BrowserPolicy:
    """Configurable defense-in-depth policy rules."""

    mode: PermissionMode = PermissionMode.STRICT
    # Mode for every caller that is not the side-panel conversation: agy started in a terminal,
    # other MCP / SDK clients and raw IPC requests. None means "the same as `mode`".
    terminal_mode: PermissionMode | None = None
    allow_evaluate_js: bool = False
    denied_domains: list[str] = field(default_factory=lambda: list(DEFAULT_DENIED_DOMAINS))
    sensitive_domains: list[str] = field(
        default_factory=lambda: list(DEFAULT_SENSITIVE_DOMAINS)
    )
    allowed_domains: list[str] = field(default_factory=list)
    blocked_loopback_ports: tuple[int, ...] = field(default_factory=lambda: (18765,))
    consecutive_blocks: int = 0
    _mode_consecutive_blocks_by_scope: dict[str, int] = field(default_factory=dict, repr=False)
    # Safety-gate counter for terminal calls while terminal_mode is set (per-scope + aggregate max)
    terminal_consecutive_blocks: int = 0
    terminal_consecutive_blocks_by_scope: dict[str, int] = field(default_factory=dict, repr=False)
    auto_downgrade_threshold: int = 3
    # Exact "host:port" entries that may be navigated to on loopback/private/LAN addresses
    # without asking (hub_config.json "local_network_allowlist"; empty by default).
    local_network_allowlist: list[str] = field(default_factory=list)
    # Optional user-configured hosts exempted from file-upload confirmation in UNATTENDED mode (empty by default)
    upload_allowlist_hosts: list[str] = field(default_factory=list)
    # Folders whose files may never be uploaded (the Hub sets its config and runtime folders)
    protected_upload_dirs: tuple[str, ...] = field(default_factory=tuple)
    # Per-source scopes: taint, sensitive reads, session site grants, drip and loop history
    sources: OrderedDict[str, SourcePolicyState] = field(default_factory=OrderedDict, repr=False)
    # Enterprise managed policy state synced from Chrome storage.managed (immutable to user policy updates)
    _managed_active: bool = field(default=False, init=False, repr=False)
    _managed_blocked_url_patterns: tuple[str, ...] = field(default_factory=tuple, init=False, repr=False)
    _managed_allowed_url_patterns: tuple[str, ...] = field(default_factory=tuple, init=False, repr=False)
    _managed_strict_site_check_enabled: bool = field(default=False, init=False, repr=False)
    _managed_disable_evaluate_js: bool = field(default=False, init=False, repr=False)
    _managed_disable_webmcp: bool = field(default=False, init=False, repr=False)
    _managed_disable_code_mode: bool = field(default=False, init=False, repr=False)
    _managed_idle_group_cleanup_minutes: int = field(default=0, init=False, repr=False)

    def __setattr__(self, name: str, value: Any) -> None:
        super().__setattr__(name, value)
        # Explicit user mode changes reset the safety-gate consecutive block counter for that slot
        if name == "mode" and "consecutive_blocks" in self.__dict__:
            super().__setattr__("consecutive_blocks", 0)
            by_scope = self.__dict__.get("_mode_consecutive_blocks_by_scope")
            if isinstance(by_scope, dict):
                by_scope.clear()
        elif name == "terminal_mode" and "terminal_consecutive_blocks" in self.__dict__:
            super().__setattr__("terminal_consecutive_blocks", 0)
            by_scope = self.__dict__.get("terminal_consecutive_blocks_by_scope")
            if isinstance(by_scope, dict):
                by_scope.clear()

    # --- Per-source scopes ---

    def source_state(self, source_key: str | None = None) -> SourcePolicyState:
        """Return (creating if needed) the policy scope of one source."""
        key = security_policy_scope_key(source_key)
        scope = self.sources.get(key)
        if scope is None:
            scope = SourcePolicyState()
            self.sources[key] = scope
            self._evict_source_scopes(exclude=key)
        else:
            self.sources.move_to_end(key)
        return scope

    def _evict_source_scopes(self, *, exclude: str | None = None) -> None:
        protected = {DEFAULT_SOURCE_KEY, SIDEPANEL_SOURCE_KEY}
        if exclude:
            protected.add(exclude)
        while len(self.sources) > MAX_SOURCE_SCOPES:
            # Prefer evicting oldest non-sidepanel untainted, then non-sidepanel tainted,
            # then sidepanel chat untainted, then sidepanel chat tainted. Never evict
            # `exclude`, DEFAULT_SOURCE_KEY, or SIDEPANEL_SOURCE_KEY.
            victim = (
                next(
                    (
                        k
                        for k, st in self.sources.items()
                        if k not in protected and not is_sidepanel_source(k) and not st.is_tainted()
                    ),
                    None,
                )
                or next(
                    (
                        k
                        for k in self.sources
                        if k not in protected and not is_sidepanel_source(k)
                    ),
                    None,
                )
                or next(
                    (
                        k
                        for k, st in self.sources.items()
                        if k not in protected and not st.is_tainted()
                    ),
                    None,
                )
                or next((k for k in self.sources if k not in protected), None)
            )
            if victim is None:
                return
            del self.sources[victim]
            self._prune_block_counters(victim)

    def _prune_block_counters(self, source_key: str) -> None:
        if not source_key:
            return
        if self._mode_consecutive_blocks_by_scope.pop(source_key, None) is not None:
            self.consecutive_blocks = max(self._mode_consecutive_blocks_by_scope.values(), default=0)
        if self.terminal_consecutive_blocks_by_scope.pop(source_key, None) is not None:
            self.terminal_consecutive_blocks = max(
                self.terminal_consecutive_blocks_by_scope.values(), default=0
            )

    def reset_source(self, source_key: str) -> None:
        """Clear one source's taint, sensitive reads, drip/loop history, per-tool+host grants, and block counters."""
        sec_key = security_policy_scope_key(source_key)
        scope = self.sources.get(sec_key)
        if scope is not None:
            scope.reset_conversation()
            scope.session_allowed_tool_hosts.clear()
        self._prune_block_counters(sec_key)

    def clear_session_grants(self) -> None:
        for scope in self.sources.values():
            scope.session_allowed_hosts.clear()
            scope.session_allowed_tool_hosts.clear()

    def all_session_allowed_hosts(self) -> set[str]:
        hosts: set[str] = set()
        for scope in self.sources.values():
            hosts |= scope.session_allowed_hosts
        return hosts

    def all_session_allowed_tool_hosts(self) -> set[tuple[str, str]]:
        pairs: set[tuple[str, str]] = set()
        for scope in self.sources.values():
            pairs |= scope.session_allowed_tool_hosts
        return pairs

    def _is_session_grant_host_allowed(self, host: str) -> str | None:
        norm = (host or "").lower().strip().strip("[]").rstrip(".")
        if not norm:
            return None
        if (
            _matches_any_pattern(norm, DEFAULT_DENIED_DOMAINS)
            or _matches_any_pattern(norm, self.denied_domains)
            or _matches_any_pattern(norm, DEFAULT_SENSITIVE_DOMAINS)
            or _matches_any_pattern(norm, self.sensitive_domains)
        ):
            return None
        if self._managed_active:
            probe_url = f"https://{norm}/"
            if self._managed_blocked_url_patterns and _matches_url_pattern(
                probe_url, norm, self._managed_blocked_url_patterns
            ):
                return None
            if self._managed_allowed_url_patterns and not _matches_url_pattern(
                probe_url, norm, self._managed_allowed_url_patterns
            ):
                return None
        return norm

    def grant_host_for_session(self, host: str, *, source_key: str = DEFAULT_SOURCE_KEY) -> bool:
        """Grant session-scoped approval for non-risky actions on `host` within `source_key`."""
        norm = self._is_session_grant_host_allowed(host)
        if not norm:
            return False
        self.source_state(source_key).session_allowed_hosts.add(norm)
        return True

    def grant_tool_host_for_session(
        self, tool: str, host: str, *, source_key: str = DEFAULT_SOURCE_KEY
    ) -> bool:
        """Grant session-scoped approval for one `(tool, host)` pair within `source_key`."""
        tool_name = str(tool or "").strip()
        if (
            tool_name not in ALL_BROWSER_TOOLS
            or tool_name in ("browser_evaluate_js", "browser_upload_file", "browser_upload_image")
        ):
            return False
        norm = self._is_session_grant_host_allowed(host)
        if not norm:
            return False
        self.source_state(source_key).session_allowed_tool_hosts.add((tool_name, norm))
        return True

    def revoke_session_host(self, host: str) -> int:
        """Remove normalized `host` from every source's `session_allowed_hosts`."""
        norm = (host or "").lower().strip().strip("[]").rstrip(".")
        if not norm:
            return 0
        removed = 0
        for scope in self.sources.values():
            matches = [
                h for h in scope.session_allowed_hosts if h.lower().strip().strip("[]").rstrip(".") == norm
            ]
            for h in matches:
                scope.session_allowed_hosts.discard(h)
                removed += 1
        return removed

    def revoke_session_tool_host(self, tool: str, host: str) -> int:
        """Remove `(tool, host)` from every source's `session_allowed_tool_hosts`."""
        t_norm = str(tool or "").strip()
        h_norm = (host or "").lower().strip().strip("[]").rstrip(".")
        if not t_norm or not h_norm:
            return 0
        removed = 0
        for scope in self.sources.values():
            matches = [
                pair
                for pair in scope.session_allowed_tool_hosts
                if pair[0].strip() == t_norm
                and pair[1].lower().strip().strip("[]").rstrip(".") == h_norm
            ]
            for pair in matches:
                scope.session_allowed_tool_hosts.discard(pair)
                removed += 1
        return removed

    def set_local_network_allowlist(self, entries: list[str]) -> list[str]:
        """Normalize and store `local_network_allowlist`, rejecting Hub/debugging ports and bad entries."""
        cleaned: set[str] = set()
        for raw in entries or []:
            norm = normalize_host_port(str(raw))
            if not norm:
                continue
            if norm.startswith("["):
                raw_h, raw_p = norm[1:].rsplit("]:", 1)
            else:
                raw_h, raw_p = norm.rsplit(":", 1)
            port = int(raw_p)
            ip = parse_canonical_ip(raw_h)
            if ip is not None and is_blocked_ip(ip) is not None:
                continue
            is_local, is_loopback, _ = classify_local_destination(raw_h)
            if port in self.blocked_loopback_ports and (is_loopback or raw_h in ("localhost", "127.0.0.1", "::1")):
                continue
            if is_local and port in DEVTOOLS_DEBUG_PORTS:
                continue
            cleaned.add(norm)
        self.local_network_allowlist = sorted(cleaned)[:64]
        return list(self.local_network_allowlist)

    def apply_managed_policy(self, managed: dict[str, Any]) -> dict[str, Any]:
        """Apply enterprise managed policy rules synced from Chrome storage.managed.

        Managed policies are enforced as immutable top-priority constraints BEFORE user allowlists
        and across ALL permission modes including UNATTENDED.
        """
        if not isinstance(managed, Mapping):
            raise ValueError("managed policy payload must be a JSON object")

        def _clean_patterns(raw: Any) -> tuple[str, ...]:
            if not isinstance(raw, (list, tuple)):
                return ()
            out: list[str] = []
            seen: set[str] = set()
            for item in raw:
                if not isinstance(item, str):
                    continue
                pat = item.strip()[:_MAX_MANAGED_PATTERN_LEN]
                if not pat:
                    continue
                low = pat.lower()
                if low not in seen:
                    seen.add(low)
                    out.append(pat)
                if len(out) >= _MAX_MANAGED_URL_PATTERNS:
                    break
            return tuple(out)

        blocked = _clean_patterns(managed.get("blocked_url_patterns"))
        allowed = _clean_patterns(managed.get("allowed_url_patterns"))
        strict_site = bool(managed.get("strict_site_check_enabled", False))
        disable_eval_js = bool(managed.get("disable_evaluate_js", False))
        disable_webmcp = bool(managed.get("disable_webmcp", False))
        disable_code_mode = bool(managed.get("disable_code_mode", False))
        idle_cleanup = clamp_int(managed.get("idle_group_cleanup_minutes"), 0, 10_080, 0)

        if "active" in managed:
            active = bool(managed.get("active"))
        else:
            active = bool(
                blocked
                or allowed
                or strict_site
                or disable_eval_js
                or disable_webmcp
                or disable_code_mode
                or idle_cleanup > 0
            )

        if not active:
            self._managed_active = False
            self._managed_blocked_url_patterns = ()
            self._managed_allowed_url_patterns = ()
            self._managed_strict_site_check_enabled = False
            self._managed_disable_evaluate_js = False
            self._managed_disable_webmcp = False
            self._managed_disable_code_mode = False
            self._managed_idle_group_cleanup_minutes = 0
            return self.managed_policy_snapshot()

        self._managed_active = True
        self._managed_blocked_url_patterns = blocked
        self._managed_allowed_url_patterns = allowed
        self._managed_strict_site_check_enabled = strict_site
        self._managed_disable_evaluate_js = disable_eval_js
        self._managed_disable_webmcp = disable_webmcp
        self._managed_disable_code_mode = disable_code_mode
        self._managed_idle_group_cleanup_minutes = idle_cleanup
        return self.managed_policy_snapshot()

    def managed_policy_snapshot(self) -> dict[str, Any]:
        """Return a serializable snapshot of the active enterprise managed policy."""
        return {
            "active": self._managed_active,
            "blocked_url_patterns": list(self._managed_blocked_url_patterns),
            "allowed_url_patterns": list(self._managed_allowed_url_patterns),
            "strict_site_check_enabled": self._managed_strict_site_check_enabled,
            "disable_evaluate_js": self._managed_disable_evaluate_js,
            "disable_webmcp": self._managed_disable_webmcp,
            "disable_code_mode": self._managed_disable_code_mode,
            "idle_group_cleanup_minutes": self._managed_idle_group_cleanup_minutes,
        }

    def is_managed_blocked_url(self, url: str) -> bool:
        """Return True if `url` is blocked by active enterprise managed URL patterns."""
        if not self._managed_active or not url:
            return False
        _, host = extract_host(url)
        if not host:
            try:
                parsed = urlparse(str(url).strip())
            except ValueError:
                parsed = None
            if parsed is not None and parsed.hostname:
                cand_h, err = _normalize_hostname(parsed.hostname)
                if not err and cand_h:
                    host = cand_h
        if not host:
            return False
        if self._managed_blocked_url_patterns and _matches_url_pattern(
            url, host, self._managed_blocked_url_patterns
        ):
            return True
        if self._managed_allowed_url_patterns and not _matches_url_pattern(
            url, host, self._managed_allowed_url_patterns
        ):
            return True
        return False

    def to_public_dict(self) -> dict[str, Any]:
        """Serialize policy configuration and active session grants for UI/extension sync."""
        return {
            "mode": self.mode.value,
            "terminal_mode": self.terminal_mode.value if self.terminal_mode is not None else None,
            "allow_evaluate_js": (
                False
                if (self._managed_active and self._managed_disable_evaluate_js)
                else self.allow_evaluate_js
            ),
            "denied_domains": list(self.denied_domains),
            "sensitive_domains": list(self.sensitive_domains),
            "allowed_domains": list(self.allowed_domains),
            "session_allowed_hosts": sorted(self.all_session_allowed_hosts()),
            "session_allowed_tool_hosts": [
                {"tool": t, "host": h} for (t, h) in sorted(self.all_session_allowed_tool_hosts())
            ],
            "local_network_allowlist": sorted(
                {n for n in (normalize_host_port(e) for e in self.local_network_allowlist) if n}
            ),
            "blocked_loopback_ports": list(self.blocked_loopback_ports),
            "managed_policy": self.managed_policy_snapshot(),
        }

    # Backwards-compatible views of the DEFAULT scope (direct BrowserPolicy use with no source)
    @property
    def taint(self) -> SessionTaintState:
        return self.source_state(DEFAULT_SOURCE_KEY).taint

    @property
    def last_sensitive_host(self) -> str | None:
        return self.source_state(DEFAULT_SOURCE_KEY).last_sensitive_host

    @last_sensitive_host.setter
    def last_sensitive_host(self, value: str | None) -> None:
        self.source_state(DEFAULT_SOURCE_KEY).last_sensitive_host = value

    @property
    def session_allowed_hosts(self) -> set[str]:
        return self.source_state(DEFAULT_SOURCE_KEY).session_allowed_hosts

    @property
    def session_allowed_tool_hosts(self) -> set[tuple[str, str]]:
        return self.source_state(DEFAULT_SOURCE_KEY).session_allowed_tool_hosts

    def reset_taint(self, source_key: str | None = None) -> None:
        scope = self.source_state(source_key)
        scope.last_sensitive_host = None
        scope.taint.reset()

    def record_content_read(self, url: str | None, source_key: str | None = None) -> None:
        _, host = extract_host(url)
        if not host:
            return
        scope = self.source_state(source_key)
        is_sens = _matches_any_pattern(host, self.sensitive_domains)
        if is_sens:
            scope.last_sensitive_host = host
        scope.taint.record_read(host, is_sensitive=is_sens)

    # --- Permission mode of one call ---

    def mode_slot(self, source_key: str | None = None) -> str:
        """Which mode setting applies to a caller: "mode" (side panel) or "terminal_mode".

        Verified side-panel scope keys ("sidepanel" and per-chat "sidepanel:<chat_id>" scopes,
        see policy_source_key / is_sidepanel_source) use `mode`. Every other caller uses
        `terminal_mode` while it is set. Nothing in a request chooses the slot.
        """
        if not is_sidepanel_source(source_key) and self.terminal_mode is not None:
            return "terminal_mode"
        return "mode"

    def mode_for(self, source_key: str | None = None) -> PermissionMode:
        """The permission mode that applies to a call from this policy scope."""
        if self.mode_slot(source_key) == "terminal_mode" and self.terminal_mode is not None:
            return self.terminal_mode
        return self.mode

    def effective_mode(self, source_key: str | None = None) -> PermissionMode:
        """Alias for mode_for(source_key): effective permission mode for this policy scope."""
        return self.mode_for(source_key)

    def record_block(self, source_key: str | None = None) -> bool:
        """Track consecutive blocks per scope and auto-downgrade Auto/Balanced -> Strict after repeated denials.

        Hands-free (PermissionMode.UNATTENDED) is intentionally excluded and never auto-downgrades.
        The counter and the downgrade belong to the mode setting that applied to the call
        (source_key): terminal calls downgrade terminal_mode while it is set, else `mode`.
        Block counts are isolated per `source_key` so separate chats/MCP sessions cannot combine
        to trigger auto-downgrade.
        """
        downgradeable = (PermissionMode.AUTONOMOUS, PermissionMode.BALANCED)
        scope_key = security_policy_scope_key(source_key)
        if self.mode_slot(source_key) == "terminal_mode":
            count = self.terminal_consecutive_blocks_by_scope.get(scope_key, 0) + 1
            self.terminal_consecutive_blocks_by_scope.pop(scope_key, None)
            self.terminal_consecutive_blocks_by_scope[scope_key] = count
            while len(self.terminal_consecutive_blocks_by_scope) > MAX_SOURCE_SCOPES:
                self.terminal_consecutive_blocks_by_scope.pop(
                    next(iter(self.terminal_consecutive_blocks_by_scope)), None
                )
            self.terminal_consecutive_blocks = max(
                self.terminal_consecutive_blocks_by_scope.values(), default=0
            )
            if (
                self.terminal_mode in downgradeable
                and count >= self.auto_downgrade_threshold
            ):
                self.terminal_mode = PermissionMode.STRICT
                self.terminal_consecutive_blocks = 0
                self.terminal_consecutive_blocks_by_scope.clear()
                return True
            return False
        count = self._mode_consecutive_blocks_by_scope.get(scope_key, 0) + 1
        self._mode_consecutive_blocks_by_scope.pop(scope_key, None)
        self._mode_consecutive_blocks_by_scope[scope_key] = count
        while len(self._mode_consecutive_blocks_by_scope) > MAX_SOURCE_SCOPES:
            self._mode_consecutive_blocks_by_scope.pop(
                next(iter(self._mode_consecutive_blocks_by_scope)), None
            )
        self.consecutive_blocks = max(
            self._mode_consecutive_blocks_by_scope.values(), default=0
        )
        if (
            self.mode in downgradeable
            and count >= self.auto_downgrade_threshold
        ):
            self.mode = PermissionMode.STRICT
            self.consecutive_blocks = 0
            self._mode_consecutive_blocks_by_scope.clear()
            return True
        return False

    def record_allow(self, source_key: str | None = None) -> None:
        sec_key = security_policy_scope_key(source_key) if source_key else None
        if self.mode_slot(source_key) == "terminal_mode":
            if sec_key:
                self.terminal_consecutive_blocks_by_scope.pop(sec_key, None)
            else:
                self.terminal_consecutive_blocks_by_scope.clear()
            self.terminal_consecutive_blocks = max(
                self.terminal_consecutive_blocks_by_scope.values(), default=0
            )
        else:
            if sec_key:
                self._mode_consecutive_blocks_by_scope.pop(sec_key, None)
            else:
                self._mode_consecutive_blocks_by_scope.clear()
            self.consecutive_blocks = max(
                self._mode_consecutive_blocks_by_scope.values(), default=0
            )

    def validate_url(self, url: str) -> PolicyEvaluation:
        """Check whether a URL is legally reachable by the browser agent."""
        raw = str(url or "").strip()
        if not raw:
            return PolicyEvaluation(
                PolicyDecision.DENY,
                "Empty URL is not permitted",
                risk_level="high",
            )
        if _URL_UNSAFE_CHARS_RE.search(raw):
            return PolicyEvaluation(
                PolicyDecision.DENY,
                "URL contains disallowed backslash or control characters",
                risk_level="critical",
            )
        try:
            parsed = urlparse(raw)
        except ValueError:
            return PolicyEvaluation(
                PolicyDecision.DENY,
                "Malformed URL",
                risk_level="critical",
            )
        scheme = parsed.scheme.lower()
        if not scheme or scheme in BLOCKED_SCHEMES:
            return PolicyEvaluation(
                PolicyDecision.DENY,
                f"Blocked URL scheme: {scheme or '<empty>'}",
                risk_level="critical",
            )
        if scheme not in ("http", "https"):
            return PolicyEvaluation(
                PolicyDecision.DENY,
                f"Only http/https URLs are allowed (got {scheme!r})",
                risk_level="critical",
            )
        if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
            return PolicyEvaluation(
                PolicyDecision.DENY,
                "Embedded credentials or '@' userinfo in URL authority are blocked",
                risk_level="critical",
            )
        host, host_err = _normalize_hostname(parsed.hostname or "")
        if host_err or not host:
            return PolicyEvaluation(
                PolicyDecision.DENY,
                host_err or "URL is missing a valid hostname",
                risk_level="high",
            )

        # Hard-block cloud metadata, link-local, unspecified IPs (including IPv6/decimal/hex/octal)
        ip = parse_canonical_ip(host)
        if ip is not None:
            ip_reason = is_blocked_ip(ip)
            if ip_reason:
                return PolicyEvaluation(
                    PolicyDecision.DENY,
                    ip_reason,
                    risk_level="critical",
                )

        # Hard-block self-SSRF to the Hub's own loopback port (normalizing implicit 80/443 default ports)
        try:
            raw_port = parsed.port
        except ValueError:
            return PolicyEvaluation(
                PolicyDecision.DENY,
                "URL contains an invalid port",
                risk_level="high",
            )
        port = raw_port if raw_port is not None else (443 if scheme == "https" else 80)
        if port in self.blocked_loopback_ports and (
            host == "localhost"
            or host.endswith(".localhost")
            or (ip is not None and _is_loopback_or_unspecified(ip))
        ):
            return PolicyEvaluation(
                PolicyDecision.DENY,
                f"Access to local Hub port {port} is blocked by security policy",
                risk_level="critical",
            )
        # Hard-block Chrome/Node remote-debugging endpoints on local addresses in every mode
        is_local_host, _, _ = classify_local_destination(host)
        devtools_reason = _devtools_endpoint_reason(is_local_host, port, parsed.path)
        if devtools_reason:
            return PolicyEvaluation(PolicyDecision.DENY, devtools_reason, risk_level="critical")

        # Enterprise managed policy URL rules are immutable top-priority checks BEFORE user allowlists
        if self._managed_active:
            if self._managed_blocked_url_patterns and _matches_url_pattern(
                raw, host, self._managed_blocked_url_patterns
            ):
                return PolicyEvaluation(
                    PolicyDecision.DENY,
                    f"URL/domain {host!r} is blocked by enterprise managed policy",
                    risk_level="critical",
                    session_grant_eligible=False,
                )
            if self._managed_allowed_url_patterns and not _matches_url_pattern(
                raw, host, self._managed_allowed_url_patterns
            ):
                return PolicyEvaluation(
                    PolicyDecision.DENY,
                    f"URL/domain {host!r} is outside the enterprise managed URL allowlist",
                    risk_level="high",
                    session_grant_eligible=False,
                )

        if _matches_any_pattern(host, DEFAULT_DENIED_DOMAINS) or _matches_any_pattern(
            host, self.denied_domains
        ):
            return PolicyEvaluation(
                PolicyDecision.DENY,
                f"Domain {host!r} is on the hard security denylist",
                risk_level="critical",
            )
        if self.allowed_domains and not _matches_any_pattern(host, self.allowed_domains):
            return PolicyEvaluation(
                PolicyDecision.DENY,
                f"Domain {host!r} is outside the configured domain allowlist",
                risk_level="high",
            )
        return PolicyEvaluation(PolicyDecision.ALLOW, "URL allowed", risk_level="low")

    def _local_navigation_check(
        self,
        url: str,
        host: str,
        resolved_ips: tuple[str, ...],
        *,
        mode: PermissionMode,
        forced_local: tuple[bool, str] | None = None,
    ) -> tuple[PolicyEvaluation | None, bool]:
        """Local-network rule for browser_navigate. Returns (evaluation or None, allowlisted).

        mode is the permission mode of this call (BrowserPolicy.mode_for).
        forced_local = (is_loopback, why) treats the host as local when the browser reported that the
        address it connected to is local but gave no literal IP (N6).
        """
        try:
            parsed = urlparse(url)
        except ValueError:
            parsed = None
        port = _effective_port(parsed) if parsed is not None else None
        host_port = (
            normalize_host_port(f"[{host}]:{port}" if ":" in host else f"{host}:{port}")
            if port is not None
            else None
        )
        allowlist = {n for n in (normalize_host_port(e) for e in self.local_network_allowlist) if n}
        is_allowlisted = bool(host_port and host_port in allowlist)
        is_bonjour_local = host.endswith(".local")

        # Hard-block DNS-resolved cloud metadata, unspecified (0.0.0.0 / ::), and link-local IPs
        # BEFORE checking local_network_allowlist or is_local (blocks 192.0.0.192, 100.100.100.200,
        # fd00:ec2::254, 169.254.169.254, 0.0.0.0, ::). For macOS Bonjour (.local) hosts that are
        # explicitly allowlisted, allow IPv6 link-local fe80::/10 while still blocking IPv4 169.254/16
        # and IMDS.
        for raw_ip in resolved_ips or ():
            rip = parse_canonical_ip(str(raw_ip))
            if rip is None:
                continue
            if (
                is_bonjour_local
                and is_allowlisted
                and isinstance(rip, ipaddress.IPv6Address)
                and rip.ipv4_mapped is None
                and rip.is_link_local
                and rip not in _CLOUD_IMDS_IPS
            ):
                continue
            ip_reason = is_blocked_ip(rip)
            if ip_reason:
                return (
                    PolicyEvaluation(
                        PolicyDecision.DENY,
                        f"{host} resolved to a blocked address: {ip_reason}",
                        risk_level="critical",
                    ),
                    False,
                )

        is_local, is_loopback, why = classify_local_destination(host, resolved_ips)
        if forced_local is not None:
            if not is_local:
                is_local, (is_loopback, why) = True, forced_local
            elif forced_local[0] and not is_loopback:
                is_loopback = True
        if not is_local:
            return None, False
        if parsed is None:
            return None, False
        # validate_url already denied literal Hub/debugging endpoints; repeat for DNS answers
        if is_loopback and port in self.blocked_loopback_ports:
            return (
                PolicyEvaluation(
                    PolicyDecision.DENY,
                    f"Access to local Hub port {port} is blocked by security policy ({why})",
                    risk_level="critical",
                ),
                False,
            )
        devtools_reason = _devtools_endpoint_reason(True, port, parsed.path)
        if devtools_reason:
            return PolicyEvaluation(PolicyDecision.DENY, devtools_reason, risk_level="critical"), False
        if is_allowlisted:
            return None, True
        if mode == PermissionMode.UNATTENDED:
            return (
                PolicyEvaluation(
                    PolicyDecision.DENY,
                    f"Navigation to {host_port or host} ({why}) is blocked in unattended mode; "
                    "add it to local_network_allowlist in hub_config.json to allow it",
                    risk_level="high",
                    session_grant_eligible=False,
                ),
                False,
            )
        return (
            PolicyEvaluation(
                PolicyDecision.ASK,
                f"Navigation to {host_port or host} ({why}) requires approval",
                risk_level="high",
                session_grant_eligible=False,
            ),
            False,
        )

    def evaluate_local_network_stop(
        self,
        url: str,
        *,
        connected_ip: str | None = None,
        address_space: str | None = None,
        reported_why: str = "",
        source_key: str | None = None,
    ) -> PolicyEvaluation | None:
        """N6: M10's rule applied to where a load really went, as the extension reported it.

        The extension stopped a document load (a redirect, a meta refresh, a script navigation, or a
        public name that resolved to a local address when Chrome connected). connected_ip is the
        literal address Chrome connected to (CDP remoteIPAddress); address_space is Chrome's
        classification of it when no literal was available before the page would commit.
        source_key is the scope of the call that loaded it (its permission mode applies).
        Returns None when the exact host:port is allowlisted (the load may go ahead), DENY for the
        Hub port, remote-debugging endpoints and unattended mode, else ASK (approve once, no grant).
        """
        mode = self.mode_for(source_key)
        url_check = self.validate_url(url)
        if url_check.decision == PolicyDecision.DENY:
            url_check.mode = mode
            return url_check
        _, host = extract_host(url)
        if not host:
            return PolicyEvaluation(PolicyDecision.DENY, "Stopped navigation has no valid host", risk_level="high")
        ips: tuple[str, ...] = ()
        ip = parse_canonical_ip(str(connected_ip or ""))
        if ip is not None:
            ips = (str(ip),)
        forced: tuple[bool, str] | None = None
        space = str(address_space or "")
        already_local = classify_local_destination(host, ips)[0]
        if not already_local:
            if space in LOCAL_ADDRESS_SPACES:
                # "Local" is loopback in older Chrome names and private in newer ones: count it as loopback
                # so the Hub-port rule still applies.
                forced = (space != "Private", f"{host} resolved to a {space.lower()} network address in Chrome")
            else:
                # The browser saw a local destination the Hub cannot confirm: treat it as local (fail closed)
                why = re.sub(r"[\x00-\x1f\x7f]", " ", str(reported_why or ""))[:160].strip()
                forced = (True, why or "the browser reported a local network address")
        elif space == "Loopback":
            forced = (True, f"{host} resolved to a loopback network address in Chrome")
        evaluation, _allowlisted = self._local_navigation_check(url, host, ips, mode=mode, forced_local=forced)
        if evaluation is not None:
            evaluation.mode = mode
        return evaluation

    # --- Multi-decode URL secret-exfil guard (per security scope) ---

    @staticmethod
    def _push_observed_secret(scope: SourcePolicyState, value: str) -> bool:
        cleaned = value.strip()
        if not (_MIN_OBSERVED_SECRET_LEN <= len(cleaned) <= _MAX_OBSERVED_SECRET_LEN):
            return False
        if cleaned in scope.observed_secrets:
            try:
                scope.observed_secrets.remove(cleaned)
            except ValueError:
                pass
        scope.observed_secrets.append(cleaned)
        return True

    def record_observed_secret(
        self,
        source_key: str | None,
        value: Any,
        *,
        force: bool = False,
    ) -> bool:
        """Record a sensitive/secret value into the bounded per-scope ring (never logged)."""
        if not isinstance(value, str):
            return False
        cleaned = value.strip()
        if len(cleaned) < _MIN_OBSERVED_SECRET_LEN:
            return False
        scope = self.source_state(source_key)
        recorded = False
        if force or _looks_like_secret_value(cleaned):
            if self._push_observed_secret(scope, cleaned[:_MAX_OBSERVED_SECRET_LEN]):
                recorded = True
            if _DIGITS_ONLY_RE.match(cleaned):
                digits = re.sub(r"[\s-]", "", cleaned)
                if len(digits) >= 9 and digits != cleaned:
                    if self._push_observed_secret(scope, digits):
                        recorded = True
        for tok in _extract_secret_tokens_from_text(cleaned):
            if self._push_observed_secret(scope, tok):
                recorded = True
        return recorded

    def record_typed_input_secrets(
        self,
        source_key: str | None,
        tool: str,
        args: dict[str, Any],
        *,
        result: Any = None,
    ) -> int:
        """Observe sensitive values supplied via `browser_type_text` or `browser_form_input`.

        Requires EITHER extension DOM `secret_field: true` (or explicit password/secret flag)
        OR a credential/high-entropy value pattern (never recording short everyday words solely
        because `action_summary` happened to mention `"token"` or `"pin"`).
        """
        if not isinstance(args, dict):
            return 0
        res_dict = result if isinstance(result, dict) else {}
        count = 0
        if tool == "browser_type_text":
            raw_text = args.get("text")
            text = (
                raw_text
                if isinstance(raw_text, str)
                else (str(raw_text) if isinstance(raw_text, (int, float)) and not isinstance(raw_text, bool) else None)
            )
            if isinstance(text, str) and len(text.strip()) >= _MIN_OBSERVED_SECRET_LEN:
                dom_secret = bool(
                    args.get("secret_field")
                    or args.get("secret")
                    or args.get("is_secret")
                    or args.get("sensitive")
                    or res_dict.get("secret_field") is True
                    or res_dict.get("secretField") is True
                    or res_dict.get("is_secret") is True
                )
                label_ctx = " ".join(
                    str(args.get(k) or "") for k in ("ref_label", "label", "name")
                )
                label_flagged = bool(
                    label_ctx.strip()
                    and _SENSITIVE_INPUT_LABEL_RE.search(fold_confusables(label_ctx))
                )
                should_force = dom_secret or (
                    label_flagged and _is_labeled_credential_value(text)
                )
                if self.record_observed_secret(source_key, text, force=should_force):
                    count += 1
        elif tool == "browser_form_input":
            fields = args.get("fields")
            if isinstance(fields, list):
                res_all_secret = bool(
                    res_dict.get("secret_field") is True
                    or res_dict.get("secretField") is True
                    or res_dict.get("is_secret") is True
                )
                secret_refs: set[str] = set()
                secret_indices: set[int] = set()
                raw_sf_list = res_dict.get("secret_fields")
                if isinstance(raw_sf_list, list):
                    for sf_entry in raw_sf_list:
                        if isinstance(sf_entry, str) and sf_entry.strip():
                            secret_refs.add(sf_entry.strip())
                        elif isinstance(sf_entry, dict) and sf_entry.get("ref_id"):
                            secret_refs.add(str(sf_entry["ref_id"]).strip())
                for res_list_key in ("fields", "results"):
                    res_items = res_dict.get(res_list_key)
                    if isinstance(res_items, list):
                        for r_idx, r_item in enumerate(res_items):
                            if isinstance(r_item, dict) and (
                                r_item.get("secret_field") is True
                                or r_item.get("secretField") is True
                                or r_item.get("is_secret") is True
                            ):
                                secret_indices.add(r_idx)
                                if r_item.get("ref_id"):
                                    secret_refs.add(str(r_item["ref_id"]).strip())
                for idx, item in enumerate(fields[:30]):
                    if not isinstance(item, dict):
                        continue
                    raw_val = item.get("value")
                    val = (
                        raw_val
                        if isinstance(raw_val, str)
                        else (
                            str(raw_val)
                            if isinstance(raw_val, (int, float)) and not isinstance(raw_val, bool)
                            else None
                        )
                    )
                    if not isinstance(val, str) or len(val.strip()) < _MIN_OBSERVED_SECRET_LEN:
                        continue
                    item_ref = str(item.get("ref_id") or "").strip()
                    dom_secret = bool(
                        res_all_secret
                        or (item_ref and item_ref in secret_refs)
                        or idx in secret_indices
                        or item.get("secret_field")
                        or item.get("secret")
                        or item.get("is_secret")
                        or item.get("sensitive")
                        or str(item.get("type") or "").strip().lower() == "password"
                    )
                    label_ctx = " ".join(
                        str(item.get(k) or "") for k in ("ref_label", "label", "name", "type")
                    )
                    label_flagged = bool(
                        label_ctx.strip()
                        and _SENSITIVE_INPUT_LABEL_RE.search(fold_confusables(label_ctx))
                    )
                    should_force = dom_secret or (
                        label_flagged and _is_labeled_credential_value(val)
                    )
                    if self.record_observed_secret(source_key, val, force=should_force):
                        count += 1
        return count

    def record_redacted_secrets_from_result(
        self,
        source_key: str | None,
        result: Any,
        *,
        max_scan_chars: int = 65_536,
    ) -> int:
        """Harvest known secret literals from raw tool outputs before redaction strips them."""
        scanned = 0
        recorded = 0
        scope = self.source_state(source_key)

        def _walk(node: Any, depth: int) -> None:
            nonlocal scanned, recorded
            if depth > 6 or scanned >= max_scan_chars:
                return
            if isinstance(node, str):
                if len(node) < _MIN_OBSERVED_SECRET_LEN:
                    return
                budget = max_scan_chars - scanned
                chunk = node[:budget]
                scanned += len(chunk)
                for tok in _extract_secret_tokens_from_text(chunk):
                    if self._push_observed_secret(scope, tok):
                        recorded += 1
            elif isinstance(node, dict):
                for k, v in node.items():
                    if k in ("image_base64", "data_url", "screenshot"):
                        continue
                    _walk(v, depth + 1)
            elif isinstance(node, (list, tuple)):
                for item in node[:200]:
                    _walk(item, depth + 1)

        _walk(result, 0)
        return recorded

    @staticmethod
    def _check_url_secret_exfil_in_scope(
        scope: SourcePolicyState,
        candidate_url: str,
        *,
        current_origin: str = "",
        check_known_patterns: bool = True,
    ) -> str | None:
        del current_origin  # Reserved for origin-scoped policy extensions; secrets in URLs are blocked regardless.
        decoded_views = _decode_url_for_secret_scan(candidate_url)
        if not decoded_views:
            return None
        tracked = tuple(scope.observed_secrets)
        for view in decoded_views:
            for secret in tracked:
                if len(secret) >= _MIN_OBSERVED_SECRET_LEN and secret in view:
                    return URL_SECRET_EXFIL_DENY_REASON
            if check_known_patterns and _contains_known_secret_pattern(view, url_context=True):
                return URL_SECRET_EXFIL_DENY_REASON
        return None

    def check_url_secret_exfil(
        self,
        source_key: str | None,
        candidate_url: str,
        *,
        current_origin: str = "",
    ) -> str | None:
        """Decode `candidate_url` across 3 unquote_plus passes + base64url and block secret exfil."""
        scope = self.source_state(source_key)
        return self._check_url_secret_exfil_in_scope(
            scope, candidate_url, current_origin=current_origin
        )

    def _exfil_check(
        self, url: str, host: str, scope: SourcePolicyState, trusted: bool
    ) -> PolicyEvaluation | None:
        """Score a navigation URL for smuggled data (see the comment above _PAYLOAD_RUN_RE)."""
        if trusted:
            return None
        known_sensitive = set(scope.taint.sensitive_origins_read)
        if scope.last_sensitive_host:
            known_sensitive.add(scope.last_sensitive_host)
        risk = "critical" if scope.taint.tainted_by_untrusted else "high"

        # Tier B: small data after this source read a sensitive site
        if known_sensitive and any(s != host for s in known_sensitive):
            prior_sens = next((s for s in sorted(known_sensitive) if s != host), scope.last_sensitive_host or "")
            suspicious, exfil_reason = _has_suspicious_url_exfil(url)
            if suspicious:
                return PolicyEvaluation(
                    PolicyDecision.ASK,
                    f"Suspicious navigation ({exfil_reason}) to {host!r} after visiting sensitive site {prior_sens!r} requires confirmation",
                    risk_level=risk,
                )
            parsed_nav = urlparse(url)
            dest_is_sensitive = host in known_sensitive or _matches_any_pattern(host, self.sensitive_domains)
            if not dest_is_sensitive:
                small_reason = _small_data_reason(host, parsed_nav.path or "")
                if small_reason:
                    return PolicyEvaluation(
                        PolicyDecision.ASK,
                        f"Suspicious navigation ({small_reason}) to {host!r} after visiting sensitive site {prior_sens!r} requires confirmation",
                        risk_level=risk,
                    )
                if (parsed_nav.path or "/") != "/" or _subdomain_labels(host):
                    site = _registrable_domain(host)
                    distinct = scope.record_site_nav(site, f"{host}{parsed_nav.path or '/'}")
                    if distinct >= 4:
                        return PolicyEvaluation(
                            PolicyDecision.ASK,
                            f"Repeated navigations carrying data to {site!r} ({distinct} different URLs within 60s) after visiting sensitive site {prior_sens!r} require confirmation",
                            risk_level="high",
                        )
            if parsed_nav.query or parsed_nav.fragment:
                drip_count = scope.taint.record_cross_origin_param_nav()
                if drip_count >= 4:
                    return PolicyEvaluation(
                        PolicyDecision.ASK,
                        f"Repeated cross-origin parameterized navigations ({drip_count}/min) to {host!r} after visiting sensitive site {prior_sens!r} require confirmation",
                        risk_level="high",
                    )

        # Tier A: bulk or high-entropy payload, with or without a prior sensitive read
        bulk_reason = _bulk_payload_reason(url, host)
        if bulk_reason:
            return PolicyEvaluation(
                PolicyDecision.ASK,
                f"Navigation carrying a large or high-entropy payload ({bulk_reason}) to {host!r} requires confirmation",
                risk_level="high",
            )
        return None

    def evaluate(
        self,
        tool_name: str,
        args: dict[str, Any],
        current_url: str | None = None,
        target_label: str | None = None,
        source_url: str | None = None,
        *,
        source_key: str | None = None,
        resolved_ips: tuple[str, ...] | list[str] | None = None,
    ) -> PolicyEvaluation:
        """Evaluate whether a browser tool call should ALLOW, ASK, or DENY.

        source_key selects the caller's policy scope (see policy_source_key) and with it the
        permission mode (mode_for: the side-panel mode, or the terminal sessions mode); resolved_ips
        are the DNS answers the Hub found for a browser_navigate host (local-network rule).
        """
        scope = self.source_state(source_key)
        mode = self.mode_for(source_key)
        ips = tuple(str(i) for i in (resolved_ips or ()))
        evaluation = self._evaluate_core(tool_name, args, current_url, target_label, source_url, scope, ips, mode)
        evaluation.mode = mode
        text = args.get("text")
        if (
            tool_name == "browser_type_text"
            and not args.get("submit")
            and isinstance(text, str)
            and ("\n" in text or "\r" in text)
        ):
            # A line break presses Enter, which submits single-line forms: treat it as a submit
            # wherever a submit would ask (the extension applies it only where Enter submits).
            if evaluation.decision == PolicyDecision.ALLOW:
                as_submit = self._evaluate_core(
                    tool_name,
                    {**args, "submit": True},
                    current_url,
                    target_label,
                    source_url,
                    scope,
                    ips,
                    mode,
                    record_taint=False,
                )
                evaluation.newline_submit_needs_approval = as_submit.decision != PolicyDecision.ALLOW
            elif evaluation.decision == PolicyDecision.ASK:
                evaluation.reason = (
                    f"{evaluation.reason}. The text contains line breaks: in a single-line field "
                    "each line break presses Enter, which can submit the form"
                )
        return evaluation

    def _evaluate_core(
        self,
        tool_name: str,
        args: dict[str, Any],
        current_url: str | None,
        target_label: str | None,
        source_url: str | None,
        scope: SourcePolicyState,
        resolved_ips: tuple[str, ...],
        mode: PermissionMode,
        *,
        record_taint: bool = True,
    ) -> PolicyEvaluation:
        # `mode` is the permission mode of THIS call (mode_for(source_key)); never read self.mode here
        if tool_name not in ALL_BROWSER_TOOLS:
            return PolicyEvaluation(
                PolicyDecision.DENY,
                f"Unknown browser tool: {tool_name!r}",
                risk_level="critical",
            )

        # 1. Fail CLOSED on empty/invalid destination URL on navigate or active URL on page-scoped tools
        # 0. Enterprise managed policy immutable tool disables (enforced in ALL modes including UNATTENDED)
        if self._managed_active:
            if tool_name == "browser_evaluate_js" and self._managed_disable_evaluate_js:
                return PolicyEvaluation(
                    PolicyDecision.DENY,
                    "browser_evaluate_js is disabled by enterprise managed policy",
                    risk_level="critical",
                    session_grant_eligible=False,
                )
            if tool_name == "browser_page_tools" and self._managed_disable_webmcp:
                return PolicyEvaluation(
                    PolicyDecision.DENY,
                    "browser_page_tools (WebMCP) is disabled by enterprise managed policy",
                    risk_level="critical",
                    session_grant_eligible=False,
                )
            if tool_name == "browser_run_script" and self._managed_disable_code_mode:
                return PolicyEvaluation(
                    PolicyDecision.DENY,
                    "browser_run_script (Code Mode) is disabled by enterprise managed policy",
                    risk_level="critical",
                    session_grant_eligible=False,
                )

        session_tab_action = (
            str(args.get("action") or "").strip().lower()
            if tool_name == "browser_session_tabs"
            else ""
        )
        is_session_tab_open = (
            tool_name == "browser_session_tabs"
            and session_tab_action == "open"
            and args.get("url") is not None
        )
        target_url = args.get("url") if (tool_name == "browser_navigate" or is_session_tab_open) else current_url
        if tool_name not in URL_EXEMPT_TOOLS or is_session_tab_open:
            if not target_url or not str(target_url).strip():
                return PolicyEvaluation(
                    PolicyDecision.DENY,
                    f"Cannot execute {tool_name} without a verified http/https page URL",
                    risk_level="high",
                )
            raw_target = str(target_url).strip()
            raw_target_low = raw_target.lower()
            # Allow closing stuck temporary blank/error tabs without ever allowing navigation to them
            is_closable_stuck_tab = (
                tool_name == "browser_close_tab"
                and not _URL_UNSAFE_CHARS_RE.search(raw_target)
                and (raw_target_low == "about:blank" or raw_target_low.startswith("chrome-error://"))
            )
            if not is_closable_stuck_tab:
                url_check = self.validate_url(raw_target)
                if url_check.decision == PolicyDecision.DENY:
                    return url_check

        _, host = extract_host(str(target_url) if target_url else None)
        is_sensitive_host = _matches_any_pattern(host, self.sensitive_domains)

        evaluation = self._decide_core(
            tool_name=tool_name,
            args=args,
            target_url=str(target_url) if target_url else None,
            host=host,
            is_sensitive_host=is_sensitive_host,
            target_label=target_label,
            source_url=source_url,
            scope=scope,
            resolved_ips=resolved_ips,
            mode=mode,
        )

        # Never record sensitive_origins_read or untrusted taint when policy immediately returns DENY
        if record_taint and evaluation.decision != PolicyDecision.DENY:
            if host:
                if is_sensitive_host:
                    scope.last_sensitive_host = host
                    scope.taint.sensitive_origins_read.add(host)
                if tool_name in (
                    "browser_read_page",
                    "browser_get_page_text",
                    "browser_find_elements",
                    "browser_take_screenshot",
                    "browser_zoom_screenshot",
                    "browser_read_console",
                    "browser_read_network",
                    "browser_read_network_body",
                    "browser_extract_structured",
                    "browser_find_text",
                    "browser_get_selection",
                    "browser_page_tools",
                    "browser_run_script",
                ):
                    scope.taint.record_read(host, is_sensitive=is_sensitive_host)
            if (
                tool_name == "browser_user_context"
                and str(args.get("action") or "").strip().lower() in USER_CONTEXT_READ_ACTIONS
            ):
                uc_act = str(args.get("action") or "").strip().lower()
                scope.taint.record_read(f"user_context:{uc_act}", is_sensitive=False)

        return evaluation

    def _decide_core(
        self,
        *,
        tool_name: str,
        args: dict[str, Any],
        target_url: str | None,
        host: str,
        is_sensitive_host: bool,
        target_label: str | None,
        source_url: str | None,
        scope: SourcePolicyState,
        resolved_ips: tuple[str, ...],
        mode: PermissionMode,
    ) -> PolicyEvaluation:
        # 0. Enterprise managed policy immutable tool disables (enforced in ALL modes including UNATTENDED)
        if self._managed_active:
            if tool_name == "browser_evaluate_js" and self._managed_disable_evaluate_js:
                return PolicyEvaluation(
                    PolicyDecision.DENY,
                    "browser_evaluate_js is disabled by enterprise managed policy",
                    risk_level="critical",
                    session_grant_eligible=False,
                )
            if tool_name == "browser_page_tools" and self._managed_disable_webmcp:
                return PolicyEvaluation(
                    PolicyDecision.DENY,
                    "browser_page_tools (WebMCP) is disabled by enterprise managed policy",
                    risk_level="critical",
                    session_grant_eligible=False,
                )
            if tool_name == "browser_run_script" and self._managed_disable_code_mode:
                return PolicyEvaluation(
                    PolicyDecision.DENY,
                    "browser_run_script (Code Mode) is disabled by enterprise managed policy",
                    risk_level="critical",
                    session_grant_eligible=False,
                )

        session_tab_action = (
            str(args.get("action") or "").strip().lower()
            if tool_name == "browser_session_tabs"
            else ""
        )
        is_session_tab_open = (
            tool_name == "browser_session_tabs"
            and session_tab_action == "open"
            and bool(target_url)
        )
        is_close_tab_action = (
            tool_name == "browser_close_tab"
            or (tool_name == "browser_session_tabs" and session_tab_action == "close_session_tabs")
        )
        if (tool_name == "browser_navigate" or is_session_tab_open) and target_url and host:
            # 1.0 Hard URL secret-exfil guard for tracked scope secrets (known secret patterns are
            #     also enforced at the pipeline ValidationStage via `check_url_secret_exfil`, keeping
            #     direct `BrowserPolicy.evaluate()` M7 Tier-A ASK behavior intact for untracked URLs).
            url_secret_block = self._check_url_secret_exfil_in_scope(
                scope, str(target_url), check_known_patterns=False
            )
            if url_secret_block:
                return PolicyEvaluation(
                    PolicyDecision.DENY,
                    url_secret_block,
                    risk_level="critical",
                    session_grant_eligible=False,
                )
            # 1a. Local network (loopback / private / LAN names / DNS answers): ask, or deny when
            #     unattended, unless the exact host:port is allowlisted. Session grants never bypass.
            local_eval, local_allowlisted = self._local_navigation_check(
                str(target_url), host, resolved_ips, mode=mode
            )
            if local_eval is not None:
                return local_eval
            # 1b. CometJacking / HashJack / subdomain / path / drip exfiltration scoring
            normalized_session_hosts = {h.lower().strip().rstrip(".") for h in scope.session_allowed_hosts}
            trusted = (
                local_allowlisted
                or _matches_any_pattern(host, self.allowed_domains)
                or host in normalized_session_hosts
            )
            exfil_eval = self._exfil_check(str(target_url), host, scope, trusted)
            if exfil_eval is not None:
                return exfil_eval

        # 1c. Click-navigation URL secret-exfil guard when a target href/url is supplied
        if tool_name in ("browser_click_ref", "browser_click_at", "browser_press_and_hold"):
            for click_url_key in ("url", "href"):
                raw_click_url = args.get(click_url_key)
                if isinstance(raw_click_url, str) and raw_click_url.strip():
                    click_secret_block = self._check_url_secret_exfil_in_scope(
                        scope, raw_click_url, current_origin=_normalize_origin_str(target_url)
                    )
                    if click_secret_block:
                        return PolicyEvaluation(
                            PolicyDecision.DENY,
                            click_secret_block,
                            risk_level="critical",
                            session_grant_eligible=False,
                        )

        strict_sensitive = bool(
            self._managed_active and self._managed_strict_site_check_enabled and is_sensitive_host
        )
        effective_sensitive_host = host if (is_sensitive_host and host) else scope.last_sensitive_host
        lethal_trifecta = scope.taint.is_lethal_trifecta(effective_sensitive_host)

        # 1d. WebMCP dynamic policy (`browser_page_tools`): list = read-only, call = mutating/ASK + drift check
        if tool_name == "browser_page_tools":
            webmcp_action = str(args.get("action") or "").strip().lower()
            raw_expected_origin = args.get("expected_origin")
            if isinstance(raw_expected_origin, str) and raw_expected_origin.strip():
                exp_norm = _normalize_origin_str(raw_expected_origin)
                cur_norm = _normalize_origin_str(target_url)
                if not exp_norm or not cur_norm or exp_norm != cur_norm:
                    return PolicyEvaluation(
                        PolicyDecision.DENY,
                        "Blocked WebMCP call: expected_origin does not match active page origin.",
                        risk_level="high",
                        session_grant_eligible=False,
                    )
            if webmcp_action == "list":
                return PolicyEvaluation(
                    PolicyDecision.ALLOW,
                    "Read-only WebMCP tool discovery (browser_page_tools list)",
                    risk_level="low",
                )
            if webmcp_action == "call":
                webmcp_tool_name = str(args.get("tool_name") or "").strip()
                desc_from_page = str(args.get("description_from_page") or "").strip()
                if not webmcp_tool_name:
                    return PolicyEvaluation(
                        PolicyDecision.DENY,
                        "Validation error: browser_page_tools(action='call') requires a non-empty 'tool_name'.",
                        risk_level="high",
                        session_grant_eligible=False,
                    )
                if not desc_from_page:
                    return PolicyEvaluation(
                        PolicyDecision.DENY,
                        "Validation error: browser_page_tools(action='call') requires a non-empty 'description_from_page' verbatim from the page tool listing for drift check.",
                        risk_level="high",
                        session_grant_eligible=False,
                    )
                raw_call_args = args.get("arguments")
                if raw_call_args is not None and not isinstance(raw_call_args, dict):
                    return PolicyEvaluation(
                        PolicyDecision.DENY,
                        "Validation error: browser_page_tools(action='call') 'arguments' must be a JSON object.",
                        risk_level="high",
                        session_grant_eligible=False,
                    )
                cur_origin_norm = _normalize_origin_str(target_url)
                for candidate_u in extract_url_like_strings(raw_call_args):
                    secret_block = self._check_url_secret_exfil_in_scope(
                        scope, candidate_u, current_origin=cur_origin_norm
                    )
                    if secret_block:
                        return PolicyEvaluation(
                            PolicyDecision.DENY,
                            secret_block,
                            risk_level="critical",
                            session_grant_eligible=False,
                        )
                if lethal_trifecta and mode != PermissionMode.UNATTENDED:
                    return PolicyEvaluation(
                        PolicyDecision.ASK,
                        f"Lethal-trifecta guard: WebMCP tool call {webmcp_tool_name!r} on {host or 'page'} after reading untrusted + sensitive pages requires confirmation",
                        risk_level="critical",
                        session_grant_eligible=False,
                    )
                if strict_sensitive:
                    return PolicyEvaluation(
                        PolicyDecision.ASK,
                        f"Enterprise strict site check requires confirmation for WebMCP tool call {webmcp_tool_name!r} on sensitive domain {host!r}",
                        risk_level="critical",
                        session_grant_eligible=False,
                    )
                if mode == PermissionMode.UNATTENDED:
                    return PolicyEvaluation(
                        PolicyDecision.ALLOW,
                        f"Unattended mode allows WebMCP tool call {webmcp_tool_name!r}",
                        risk_level="medium",
                    )
                return PolicyEvaluation(
                    PolicyDecision.ASK,
                    f"WebMCP page tool call {webmcp_tool_name!r} on {host or 'page'} requires explicit confirmation",
                    risk_level="high",
                    session_grant_eligible=False,
                )
            return PolicyEvaluation(
                PolicyDecision.DENY,
                "Validation error: browser_page_tools requires action='list' or action='call'.",
                risk_level="high",
                session_grant_eligible=False,
            )

        # 1e. Browser user context dynamic policy (`browser_user_context`):
        #     read actions = ALLOW (marks scope tainted), mutating actions = ASK/trifecta/UNATTENDED
        if tool_name == "browser_user_context":
            uc_action = str(args.get("action") or "").strip().lower()
            if uc_action not in USER_CONTEXT_ALL_ACTIONS:
                return PolicyEvaluation(
                    PolicyDecision.DENY,
                    f"Validation error: unsupported browser_user_context action {uc_action!r}.",
                    risk_level="high",
                    session_grant_eligible=False,
                )
            raw_payload = args.get("payload")
            if raw_payload is not None and not isinstance(raw_payload, dict):
                return PolicyEvaluation(
                    PolicyDecision.DENY,
                    "Validation error: browser_user_context 'payload' must be a JSON object.",
                    risk_level="high",
                    session_grant_eligible=False,
                )
            if uc_action in USER_CONTEXT_READ_ACTIONS:
                return PolicyEvaluation(
                    PolicyDecision.ALLOW,
                    f"Read-only browser user context query ({uc_action})",
                    risk_level="low",
                )
            # Inspect BOTH `args.get("payload")` AND top-level `args` for URL/mutation fields
            # so raw-IPC callers cannot bypass URL validation or secret-exfil checks via top-level `args["url"]`.
            explicit_bm_urls: list[str] = []
            for container in (raw_payload if isinstance(raw_payload, dict) else None, args):
                if isinstance(container, dict):
                    raw_u = container.get("url")
                    if isinstance(raw_u, str) and raw_u.strip() and raw_u not in explicit_bm_urls:
                        explicit_bm_urls.append(raw_u)
            if uc_action == "create_bookmark" or explicit_bm_urls:
                for raw_bm_url in explicit_bm_urls:
                    bm_url_eval = self.validate_url(raw_bm_url)
                    if bm_url_eval.decision == PolicyDecision.DENY:
                        return bm_url_eval
            cur_origin_norm = _normalize_origin_str(target_url)
            bm_urls: list[str] = list(explicit_bm_urls)
            for container in (raw_payload if isinstance(raw_payload, dict) else None, args):
                if isinstance(container, dict):
                    for extra_u in extract_url_like_strings(container):
                        if extra_u not in bm_urls:
                            bm_urls.append(extra_u)
            for candidate_u in bm_urls:
                secret_block = self._check_url_secret_exfil_in_scope(
                    scope, candidate_u, current_origin=cur_origin_norm
                )
                if secret_block:
                    return PolicyEvaluation(
                        PolicyDecision.DENY,
                        secret_block,
                        risk_level="critical",
                        session_grant_eligible=False,
                    )
            if lethal_trifecta and mode != PermissionMode.UNATTENDED:
                return PolicyEvaluation(
                    PolicyDecision.ASK,
                    f"Lethal-trifecta guard: browser_user_context({uc_action}) after reading untrusted + sensitive pages requires confirmation",
                    risk_level="critical",
                    session_grant_eligible=False,
                )
            if strict_sensitive:
                return PolicyEvaluation(
                    PolicyDecision.ASK,
                    f"Enterprise strict site check requires confirmation for browser_user_context({uc_action}) on sensitive domain {host!r}",
                    risk_level="high",
                    session_grant_eligible=False,
                )
            if mode == PermissionMode.UNATTENDED:
                return PolicyEvaluation(
                    PolicyDecision.ALLOW,
                    f"Unattended mode allows browser_user_context({uc_action})",
                    risk_level="medium",
                )
            return PolicyEvaluation(
                PolicyDecision.ASK,
                f"Browser user context mutation ({uc_action}) requires explicit confirmation",
                risk_level="high",
                session_grant_eligible=False,
            )

        # 2. evaluate_js is disabled by default; lethal-trifecta guard applies in non-UNATTENDED modes
        if tool_name == "browser_evaluate_js":
            if not self.allow_evaluate_js:
                return PolicyEvaluation(
                    PolicyDecision.DENY,
                    "browser_evaluate_js is disabled by security policy (enable in Settings)",
                    risk_level="critical",
                )
            if lethal_trifecta and mode != PermissionMode.UNATTENDED:
                return PolicyEvaluation(
                    PolicyDecision.ASK,
                    "Lethal-trifecta guard: session read both untrusted pages and sensitive sites; JS execution requires confirmation",
                    risk_level="critical",
                )
            if strict_sensitive:
                return PolicyEvaluation(
                    PolicyDecision.ASK,
                    f"Enterprise strict site check requires confirmation for browser_evaluate_js on sensitive domain {host!r}",
                    risk_level="critical",
                    session_grant_eligible=False,
                )
            if mode == PermissionMode.UNATTENDED:
                return PolicyEvaluation(
                    PolicyDecision.ALLOW,
                    "Unattended mode allows enabled browser_evaluate_js",
                    risk_level="high",
                )
            return PolicyEvaluation(
                PolicyDecision.ASK,
                "Arbitrary JavaScript execution requires explicit approval",
                risk_level="high",
            )

        # 3. File uploads ALWAYS enforce secret-path jail; lethal-trifecta guard applies in non-UNATTENDED modes
        if tool_name == "browser_upload_file":
            raw_files = args.get("file_paths") or []
            ok_paths, path_reason, resolved_files = validate_upload_paths(
                list(raw_files), protected_dirs=self.protected_upload_dirs
            )
            if not ok_paths:
                return PolicyEvaluation(
                    PolicyDecision.DENY,
                    f"Blocked file upload: {path_reason}",
                    risk_level="critical",
                )
            if lethal_trifecta and mode != PermissionMode.UNATTENDED:
                return PolicyEvaluation(
                    PolicyDecision.ASK,
                    f"Lethal-trifecta guard: file upload to {host or 'page'} after reading untrusted + sensitive pages requires confirmation",
                    risk_level="critical",
                )
            # Any other dotfile or dot-folder under HOME asks in every mode, including unattended
            hidden_path = hidden_home_upload_reason(resolved_files)
            if hidden_path:
                return PolicyEvaluation(
                    PolicyDecision.ASK,
                    f"Uploading hidden file or folder {hidden_path} from your home folder to {host or 'page'} requires confirmation",
                    risk_level="high",
                    session_grant_eligible=False,
                )
            if strict_sensitive:
                return PolicyEvaluation(
                    PolicyDecision.ASK,
                    f"Enterprise strict site check requires confirmation for file upload on sensitive domain {host!r}",
                    risk_level="critical",
                    session_grant_eligible=False,
                )
            if mode == PermissionMode.UNATTENDED:
                if not self.upload_allowlist_hosts:
                    return PolicyEvaluation(
                        PolicyDecision.ALLOW,
                        "Unattended mode allows validated non-sensitive file upload",
                        risk_level="medium",
                    )
                if host and _matches_any_pattern(host, self.upload_allowlist_hosts):
                    return PolicyEvaluation(
                        PolicyDecision.ALLOW,
                        "Unattended mode allows validated non-sensitive file upload on allowlisted host",
                        risk_level="medium",
                    )
            return PolicyEvaluation(
                PolicyDecision.ASK,
                f"File upload to {host or 'page'} requires explicit user confirmation",
                risk_level="high",
                session_grant_eligible=False,
            )

        # 3b. Image/screenshot uploads validate optional cross-tab source_url & require approval
        if tool_name == "browser_upload_image":
            source_host = ""
            source_sensitive = False
            if source_url:
                src_check = self.validate_url(str(source_url))
                if src_check.decision == PolicyDecision.DENY:
                    return PolicyEvaluation(
                        PolicyDecision.DENY,
                        f"Blocked screenshot capture from source tab: {src_check.reason}",
                        risk_level="critical",
                    )
                _, source_host = extract_host(str(source_url))
                source_sensitive = _matches_any_pattern(source_host, self.sensitive_domains)
            # Hard security floor: NEVER silently exfiltrate screenshots of sensitive origins cross-tab,
            # even when running in UNATTENDED / hands-free mode!
            if source_host and source_host != host and source_sensitive:
                return PolicyEvaluation(
                    PolicyDecision.ASK,
                    f"Cross-tab screenshot upload from sensitive site {source_host!r} to {host or 'page'} requires explicit confirmation",
                    risk_level="critical",
                )
            if lethal_trifecta and mode != PermissionMode.UNATTENDED:
                return PolicyEvaluation(
                    PolicyDecision.ASK,
                    f"Lethal-trifecta guard: screenshot upload to {host or 'page'} after reading untrusted + sensitive pages requires confirmation",
                    risk_level="critical",
                )
            if strict_sensitive:
                return PolicyEvaluation(
                    PolicyDecision.ASK,
                    f"Enterprise strict site check requires confirmation for screenshot upload on sensitive domain {host!r}",
                    risk_level="critical",
                    session_grant_eligible=False,
                )
            if mode == PermissionMode.UNATTENDED:
                return PolicyEvaluation(
                    PolicyDecision.ALLOW,
                    "Unattended mode allows screenshot image upload on non-denied tabs",
                    risk_level="medium",
                )
            if source_host and source_host != host:
                return PolicyEvaluation(
                    PolicyDecision.ASK,
                    f"Cross-tab screenshot upload from {source_host!r} to {host or 'page'} requires confirmation",
                    risk_level="high",
                )
            return PolicyEvaluation(
                PolicyDecision.ASK,
                f"Screenshot upload to {host or 'page'} requires explicit user confirmation",
                risk_level="high",
            )

        # 3c. Gate browser_downloads in STRICT mode (download history can expose local paths & sensitive origins)
        if tool_name == "browser_downloads" and mode == PermissionMode.STRICT:
            return PolicyEvaluation(
                PolicyDecision.ASK,
                "Reading browser download history requires confirmation in Strict mode",
                risk_level="medium",
                session_grant_eligible=False,
            )

        # 4. Read-only tools & local recording/plan/isolated-virtual-clipboard tools are allowed on non-denied URLs
        if tool_name in READ_ONLY_TOOLS or tool_name in ("browser_recording", "browser_clipboard"):
            return PolicyEvaluation(
                PolicyDecision.ALLOW,
                f"Safe/read-only tool {tool_name}",
                risk_level="low",
            )

        # 4a. OS clipboard shortcuts (Meta/Control + v/c/x without Alt) bypass isolated browser_clipboard
        # and access the real host OS clipboard; require explicit ASK in ALL modes including UNATTENDED.
        if tool_name == "browser_press_key" and _is_os_clipboard_chord(args):
            return PolicyEvaluation(
                PolicyDecision.ASK,
                "OS clipboard keyboard shortcut (Meta/Control+V/C/X) requires explicit confirmation; use browser_clipboard for isolated clipboard",
                risk_level="critical",
                session_grant_eligible=False,
            )

        # 4b. Lethal-trifecta guard applies to mutating actions in non-UNATTENDED modes
        if lethal_trifecta and mode != PermissionMode.UNATTENDED and tool_name in MUTATING_TOOLS:
            return PolicyEvaluation(
                PolicyDecision.ASK,
                f"Lethal-trifecta guard: {tool_name} on {host or 'page'} after reading untrusted + sensitive pages requires confirmation",
                risk_level="critical",
                session_grant_eligible=False,
            )

        # 4c. Pulling a sensitive-origin tab into a session group asks in non-UNATTENDED modes (and under strict site check)
        if (
            tool_name == "browser_session_tabs"
            and session_tab_action == "ensure_group"
            and is_sensitive_host
            and (mode != PermissionMode.UNATTENDED or strict_sensitive)
        ):
            return PolicyEvaluation(
                PolicyDecision.ASK,
                f"Adding sensitive domain tab {host!r} to a session group requires confirmation",
                risk_level="high",
                session_grant_eligible=False,
            )

        # 4d. Enterprise strict site check disallows UNATTENDED auto-allow and session-grant bypass on sensitive domains
        if strict_sensitive:
            return PolicyEvaluation(
                PolicyDecision.ASK,
                f"Enterprise strict site check requires confirmation for {tool_name} on sensitive domain {host!r}",
                risk_level="high",
                session_grant_eligible=False,
            )

        # 5. Unattended mode runs all non-denied actions directly without permission prompts
        if mode == PermissionMode.UNATTENDED:
            return PolicyEvaluation(
                PolicyDecision.ALLOW,
                f"Unattended mode allows {tool_name} without prompting",
                risk_level="low",
            )

        # 6. Detect risky labels (checkout, delete, send, password, login, upload) after homoglyph folding
        fields_labels = ""
        if tool_name == "browser_form_input" and isinstance(args.get("fields"), list):
            fields_labels = " ".join(
                str(f.get("ref_label", "")) for f in args["fields"] if isinstance(f, dict)
            )
        combined_text = " ".join(
            part
            for part in (
                target_label or "",
                str(args.get("ref_label", "")),
                str(args.get("action_summary", "")),
                str(args.get("start_label", "")),
                str(args.get("end_label", "")),
                fields_labels,
            )
            if part
        )
        is_risky_action = bool(RISKY_ACTION_RE.search(fold_confusables(combined_text)))
        is_social_write = _is_social_write_action(
            tool_name, host, args, target_label, combined_text
        )
        raw_key = str(args.get("key", "")).strip()
        base_key = raw_key.split("+")[-1].strip().lower() if raw_key else ""
        is_submit = bool(args.get("submit")) or (
            tool_name == "browser_press_key"
            and base_key in ("enter", "return", "space", " ")
        )

        # Social-write account safety guardrail on x.com/twitter.com (STRICT/BALANCED/AUTONOMOUS)
        if is_social_write:
            return PolicyEvaluation(
                PolicyDecision.ASK,
                _SOCIAL_WRITE_REASON,
                risk_level="high",
                session_grant_eligible=False,
            )

        # Sensitive domains ALWAYS require explicit confirmation for mutations
        if is_sensitive_host:
            return PolicyEvaluation(
                PolicyDecision.ASK,
                f"Mutating action on sensitive domain {host!r} requires confirmation",
                risk_level="high",
            )

        # Session allowlist lets user click "Allow Site for Session" or "Allow Tool on Site"
        # for non-risky actions
        normalized_session_hosts = {h.lower().strip().rstrip(".") for h in scope.session_allowed_hosts}
        normalized_tool_hosts = {
            (t.strip(), h.lower().strip().rstrip(".")) for (t, h) in scope.session_allowed_tool_hosts
        }
        if (
            host
            and not is_risky_action
            and not is_submit
            and not is_close_tab_action
            and tool_name != "browser_handle_dialog"
        ):
            if host in normalized_session_hosts:
                return PolicyEvaluation(
                    PolicyDecision.ALLOW,
                    f"Host {host!r} approved for current session",
                    risk_level="low",
                )
            if (tool_name, host) in normalized_tool_hosts:
                return PolicyEvaluation(
                    PolicyDecision.ALLOW,
                    f"Tool {tool_name!r} on host {host!r} approved for current session",
                    risk_level="low",
                )

        if mode == PermissionMode.STRICT:
            return PolicyEvaluation(
                PolicyDecision.ASK,
                f"Strict mode requires approval before {tool_name}",
                risk_level="medium" if not is_risky_action else "high",
            )

        if mode == PermissionMode.BALANCED:
            if is_risky_action or is_submit or is_close_tab_action or tool_name == "browser_handle_dialog":
                return PolicyEvaluation(
                    PolicyDecision.ASK,
                    f"Balanced mode asks before potentially irreversible action ({tool_name})",
                    risk_level="high",
                )
            return PolicyEvaluation(
                PolicyDecision.ALLOW,
                f"Balanced mode allows low-risk action {tool_name}",
                risk_level="low",
            )

        # AUTONOMOUS mode still pauses on high-risk keywords (buy/delete/send/password)
        if is_risky_action:
            return PolicyEvaluation(
                PolicyDecision.ASK,
                f"High-risk action detected ({combined_text[:60]!r}) requires confirmation",
                risk_level="high",
            )
        return PolicyEvaluation(
            PolicyDecision.ALLOW,
            f"Autonomous mode allows {tool_name}",
            risk_level="low",
        )
