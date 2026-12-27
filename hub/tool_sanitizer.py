"""Universal output sanitization and single-envelope nonce-fencing across all 44 browser tools.

Every webpage-derived string (DOM snapshots, AX trees, element labels, dialog text,
page text, text selections, search snippets, structured extracts, console logs,
network requests/headers/bodies, downloads, clipboard reads, evaluate_js values,
post-action deltas, and tab metadata) passes through `sanitize_tool_output` before
returning to any LLM.

Context-light single-envelope guarantee:
Each tool response emits AT MOST ONE `<untrusted_web_content origin="..." nonce="...">`
block, eliminating per-field 277 B XML fence boilerplate while keeping trusted control
metadata strictly separated from attacker-controlled page strings and URL paths/queries.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlsplit, urlunsplit

from hub.policy import (
    DEFAULT_DENIED_DOMAINS,
    DEFAULT_SENSITIVE_DOMAINS,
    BrowserPolicy,
    _matches_any_pattern,
    _normalize_hostname,
    extract_host,
)
from hub.sanitizer import (
    fence_untrusted_content,
    neutralize_fence_tags,
    redact_secrets,
    sanitize_console_entries,
    sanitize_headers,
    sanitize_network_entries,
    sanitize_single_line,
    strip_invisible_smuggling,
)

_SENSITIVE_DOWNLOAD_QUERY_KEY_RE = re.compile(
    r"(?:token|auth|secret|key|sig|signature|credential|pass|pwd|cookie|session|jwt|bearer|"
    r"code|oauth|policy|sas|x-amz-|x-goog-|awsaccesskey|googleaccessid|"
    r"^(?:sv|se|sp|sr|st|skt|ske|sks|skv|skoid|sktid)$)",
    re.IGNORECASE,
)

_HOME_DIR_PREFIX_RE = re.compile(
    r"^(?:/Users/[^/]+|/home/[^/]+|[A-Za-z]:\\Users\\[^\\]+)(?=[/\\]|$)"
)

_VOLATILE_KEYS = ("timestamp", "durationMs", "updated_at")
_TRUSTED_ACTION_DELTA_KEYS = frozenset(
    {
        "changed",
        "url_changed",
        "modal_opened",
        "modal_closed",
        "route_changed",
        "added_count",
        "removed_count",
        "changed_count",
        "count",
        "mode",
        "skipped",
    }
)


def _redact_nested_strings(val: Any) -> Any:
    """Recursively strip invisible smuggling chars and redact secrets in nested dicts/lists."""
    if isinstance(val, str):
        return redact_secrets(strip_invisible_smuggling(val))
    if isinstance(val, list):
        return [_redact_nested_strings(item) for item in val]
    if isinstance(val, dict):
        return {k: _redact_nested_strings(v) for k, v in val.items()}
    return val


def _safe_origin_only(raw_url: str) -> str:
    """Extract only `scheme://host[:port]` (no userinfo, path, query, or fragment) for trusted metadata."""
    text = sanitize_single_line(raw_url, max_len=500)
    if not text:
        return ""
    if text in ("[REDACTED_DENIED_DOMAIN]", "[REDACTED_SENSITIVE_DOMAIN]", "[restricted_url]"):
        return text
    if text.lower().startswith(("http://", "https://")):
        try:
            parsed = urlsplit(text)
        except ValueError:
            return text[:120]
        netloc = parsed.netloc
        if "@" in netloc:
            netloc = netloc.rsplit("@", 1)[-1]
        if netloc:
            return f"{parsed.scheme.lower()}://{netloc}"[:160]
    return text[:160]


def _extract_tab_host_lenient(url: str) -> str:
    _, host = extract_host(url)
    if not host and isinstance(url, str) and url.strip():
        try:
            parsed = urlparse(url.strip())
        except ValueError:
            parsed = None
        if parsed is not None and parsed.hostname:
            norm_host, err = _normalize_hostname(parsed.hostname)
            if not err and norm_host:
                host = norm_host
    return host


def is_denied_tab_url(policy: BrowserPolicy, url: str) -> bool:
    """Return True if a tab URL belongs to any hard-denied domain or enterprise managed block pattern."""
    if hasattr(policy, "is_managed_blocked_url") and policy.is_managed_blocked_url(url):
        return True
    host = _extract_tab_host_lenient(url)
    if not host:
        return False
    return _matches_any_pattern(host, DEFAULT_DENIED_DOMAINS) or _matches_any_pattern(
        host, policy.denied_domains
    )


def is_sensitive_tab_url(policy: BrowserPolicy, url: str) -> bool:
    """Return True if a URL belongs to any sensitive domain (banking, email, auth, cloud, etc.)."""
    host = _extract_tab_host_lenient(url)
    if not host:
        return False
    return _matches_any_pattern(host, DEFAULT_SENSITIVE_DOMAINS) or _matches_any_pattern(
        host, policy.sensitive_domains
    )


def _strip_local_home_prefix(filename: str) -> str:
    """Strip local OS home-directory/username paths from download filenames."""
    raw = str(filename or "").strip()
    if not raw:
        return ""
    # Strip any embedded query params after '?' in case a weird filename echoed a signed URL
    fn_clean = raw.split("?", 1)[0] if ("?" in raw and "=" in raw.split("?", 1)[1]) else raw
    try:
        home_str = str(Path.home())
    except Exception:
        home_str = ""
    if home_str and fn_clean.startswith(home_str):
        rel = fn_clean[len(home_str) :]
        fn_clean = "~" + rel if rel.startswith(("/", "\\")) or not rel else fn_clean
    else:
        fn_clean = _HOME_DIR_PREFIX_RE.sub("~", fn_clean)
    return sanitize_single_line(fn_clean, max_len=300)


def _sanitize_download_url(policy: BrowserPolicy, raw_url: str) -> str:
    """Redact secrets and strip sensitive query parameters/fragments/userinfo from download URLs."""
    text = str(raw_url or "").strip()
    if not text:
        return ""
    if is_denied_tab_url(policy, text):
        return "[REDACTED_DENIED_DOMAIN]"
    if is_sensitive_tab_url(policy, text):
        return "[REDACTED_SENSITIVE_DOMAIN]"
    low = text.lower()
    if low.startswith("data:"):
        return "data:[REDACTED]"
    try:
        parsed = urlsplit(text)
    except ValueError:
        return neutralize_fence_tags(sanitize_single_line(text, max_len=500))
    if parsed.scheme.lower() in ("http", "https"):
        netloc = parsed.netloc
        if "@" in netloc:
            netloc = netloc.rsplit("@", 1)[-1]
        safe_params: list[tuple[str, str]] = []
        if parsed.query:
            for k, v in parse_qsl(parsed.query, keep_blank_values=True):
                if _SENSITIVE_DOWNLOAD_QUERY_KEY_RE.search(k):
                    continue
                redacted_v = redact_secrets(v)
                if redacted_v != v:
                    continue
                safe_params.append((k, redacted_v))
        clean_query = urlencode(safe_params, doseq=True)
        rebuilt = urlunsplit((parsed.scheme, netloc, parsed.path, clean_query, ""))
        return neutralize_fence_tags(sanitize_single_line(rebuilt, max_len=500))
    # Strip query/fragment on non-http schemes like blob:
    rebuilt = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))
    return neutralize_fence_tags(sanitize_single_line(rebuilt, max_len=500))


def _sanitize_download_item(
    policy: BrowserPolicy, item: dict[str, Any], *, fence_fields: bool = False
) -> dict[str, Any]:
    """Sanitize a single Chrome download entry (URLs, referrer, filename, error).

    Redacts denied AND sensitive domains and strips local home-directory paths.
    Does not wrap individual fields in XML fences by default (single-envelope policy).
    """
    safe = dict(item)
    denied = False
    sensitive = False
    for url_key in ("url", "finalUrl", "final_url", "referrer"):
        if isinstance(safe.get(url_key), str):
            raw_u = safe[url_key]
            if is_denied_tab_url(policy, raw_u):
                denied = True
            elif is_sensitive_tab_url(policy, raw_u):
                sensitive = True
            safe[url_key] = _sanitize_download_url(policy, raw_u)
    if isinstance(safe.get("filename"), str):
        if denied:
            safe["filename"] = "[REDACTED_DENIED_DOMAIN]"
        elif sensitive:
            safe["filename"] = "[REDACTED_SENSITIVE_DOMAIN]"
        else:
            fn_single = _strip_local_home_prefix(safe["filename"])
            if fence_fields and fn_single:
                safe["filename"] = fence_untrusted_content(
                    fn_single, origin="chrome-downloads", max_chars=500
                )
            else:
                safe["filename"] = fn_single
    if isinstance(safe.get("error"), str) and safe["error"]:
        err_single = sanitize_single_line(safe["error"], max_len=240)
        safe["error"] = (
            fence_untrusted_content(err_single, origin="chrome-downloads", max_chars=400)
            if fence_fields and err_single
            else err_single
        )
    return safe


def _split_download_item(
    policy: BrowserPolicy, item: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Split a download entry into (trusted_meta, untrusted_strings) for single-envelope fencing."""
    clean = _sanitize_download_item(policy, item, fence_fields=False)
    trusted: dict[str, Any] = {}
    untrusted: dict[str, Any] = {}
    if "id" in clean:
        trusted["id"] = clean["id"]
        untrusted["id"] = clean["id"]
    for tkey in ("state", "bytesReceived", "totalBytes", "fileSize", "mime", "paused", "exists", "danger", "incognito"):
        if tkey in clean and clean[tkey] is not None:
            trusted[tkey] = clean[tkey]
    for ukey in ("filename", "url", "finalUrl", "final_url", "referrer", "error"):
        val = clean.get(ukey)
        if isinstance(val, str) and val:
            untrusted[ukey] = val
    return trusted, untrusted


_TAB_LIST_DEFAULT_LIMIT = 25
_TAB_LIST_MAX_LIMIT = 200
_TAB_LIST_URL_MAX_LEN = 180
_TAB_LIST_PATH_MAX_LEN = 80
_TAB_LIST_TITLE_MAX_LEN = 100


def _clip_single_line(text: Any, max_len: int) -> str:
    """Sanitize a single-line metadata string and clip with an ellipsis when over budget."""
    full = sanitize_single_line(text, max_len=max_len + 1)
    if len(full) > max_len:
        return full[: max_len - 1].rstrip() + "…"
    return full


def _strip_volatile_keys(obj: dict[str, Any], *, verbose: bool) -> None:
    if verbose:
        return
    for vk in _VOLATILE_KEYS:
        obj.pop(vk, None)


def _summarize_value_for_budget(val: Any, str_cap: int, max_items: int) -> Any:
    """Recursively shrink strings/containers so a single oversized JSON entry fits within budget."""
    if isinstance(val, str):
        return val if len(val) <= str_cap else val[: max(0, str_cap - 1)] + "…"
    if isinstance(val, dict):
        items = list(val.items())
        out_d: dict[str, Any] = {}
        for k, v in items[:max_items]:
            out_d[str(k)[:64]] = _summarize_value_for_budget(v, str_cap, max_items)
        if len(items) > max_items:
            out_d["_omitted_keys"] = len(items) - max_items
        return out_d
    if isinstance(val, list):
        out_l = [_summarize_value_for_budget(item, str_cap, max_items) for item in val[:max_items]]
        if len(val) > max_items:
            out_l.append({"_omitted_items": len(val) - max_items})
        return out_l
    return val


def _serialize_bounded_json_list(entries: list[Any], max_chars: int) -> tuple[str, int]:
    """Serialize complete JSON elements into a valid JSON array within `max_chars - 600`.

    Returns ``(json_array_str, omitted_count)``. Always produces valid JSON parseable by
    ``json.loads()``, summarizing oversized fields when even a single entry exceeds the budget.
    """
    budget = max(200, max_chars - 600)
    if not entries:
        return "[]", 0

    parts: list[str] = []
    used = 2  # "[" + "]"
    for entry in entries:
        item_json = json.dumps(entry, ensure_ascii=False, separators=(",", ":"), default=str)
        add_len = len(item_json) + (1 if parts else 0)
        if used + add_len <= budget:
            parts.append(item_json)
            used += add_len
        else:
            break

    if parts:
        omitted = len(entries) - len(parts)
        return "[" + ",".join(parts) + "]", omitted

    # Even the first entry alone exceeds budget: summarize its fields progressively until valid JSON fits.
    first = entries[0]
    omitted = len(entries) - 1
    for str_cap, max_items in ((512, 24), (256, 16), (128, 10), (48, 6), (24, 3)):
        shrunk = _summarize_value_for_budget(first, str_cap, max_items)
        if isinstance(shrunk, dict):
            shrunk["_entry_truncated"] = True
        else:
            shrunk = {"_entry_truncated": True, "preview": shrunk}
        cand = "[" + json.dumps(shrunk, ensure_ascii=False, separators=(",", ":"), default=str) + "]"
        if len(cand) <= budget:
            return cand, omitted

    # Hard final fallback: always valid JSON within budget.
    raw_preview = json.dumps(first, ensure_ascii=False, separators=(",", ":"), default=str)
    fallback_len = max(16, budget - 80)
    fallback = [{"_entry_truncated": True, "preview": raw_preview[:fallback_len]}]
    return json.dumps(fallback, ensure_ascii=False, separators=(",", ":")), omitted


def _format_envelope_payload(envelope: dict[str, Any]) -> str:
    """Serialize consolidated untrusted envelope concisely without redundant quoting."""
    if len(envelope) == 1:
        only_key, only_val = next(iter(envelope.items()))
        if isinstance(only_val, str):
            return only_val if only_key in ("content", "text", "matches", "tab_titles") else f"{only_key}: {only_val}"
    return json.dumps(envelope, ensure_ascii=False, separators=(",", ":"), default=str)


def _deduplicate_console_entries(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Collapse consecutive identical console entries (preserving post-action temporal order)."""
    deduped: list[dict[str, Any]] = []
    prev_key: tuple[Any, ...] | None = None
    prev_count = 0
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        key = (
            entry.get("level"),
            entry.get("text"),
            entry.get("url"),
            entry.get("line"),
            entry.get("stack"),
        )
        if prev_key is not None and key == prev_key:
            prev_count += 1
            deduped[-1]["count"] = prev_count
            continue
        prev_key = key
        prev_count = 1
        deduped.append(dict(entry))
    return deduped


def _snapshot_has_diff_changes(raw_snapshot: str) -> bool:
    """Return True if a diff snapshot contains actual added/changed/removed element lines."""
    for ln in raw_snapshot.splitlines():
        stripped = ln.lstrip()
        if stripped.startswith(("+ ", "- ", "~ ")):
            return True
    return False


def _is_zero_change_read_page_diff(out: dict[str, Any], raw_snapshot: str | None) -> bool:
    """Detect zero-change `browser_read_page` diff results so we avoid wrapping an empty stub."""
    if (
        out.get("snapshot_mode") != "diff"
        or out.get("cdp_ax_tree") is not None
        or out.get("has_cdp_ax_tree") is True
    ):
        return False
    if out.get("unchanged") is False:
        return False
    changes_count = out.get("changes_count")
    if isinstance(changes_count, int) and not isinstance(changes_count, bool) and changes_count > 0:
        return False
    snap = raw_snapshot or ""
    if "[cdp_ax_tree]" in snap or "[ref_" in snap or "[ax_" in snap:
        return False
    if _snapshot_has_diff_changes(snap):
        return False
    if out.get("unchanged") is True:
        return True
    if isinstance(changes_count, int) and not isinstance(changes_count, bool) and changes_count == 0:
        return True
    low = snap.lower()
    if not snap.strip():
        return True
    if (
        "delta (0 changes" in low
        or "(no interactive dom changes" in low
        or "(no changes" in low
        or re.search(r"\b0 changes\b", low) is not None
    ):
        return True
    return False


def _deduplicate_youtube_extract(out: dict[str, Any]) -> None:
    """Deduplicate redundant YouTube transcript representations (`lines`/`segments` vs `text`)."""
    has_lines = bool(out.get("lines") or out.get("segments") or out.get("youtube_transcript") or out.get("transcript"))
    if not has_lines:
        return
    raw_text = out.get("text")
    if not isinstance(raw_text, str) or not raw_text.strip():
        return
    # Keep the structured transcript lines/youtube_transcript once and drop the duplicated flat text
    # when the payload is clearly a YouTube transcript extraction.
    is_yt = (
        out.get("kind") == "youtube_transcript"
        or "youtube_transcript" in out
        or "video_id" in out
        or "video_title" in out
        or isinstance(out.get("lines"), list)
    )
    if is_yt:
        out.pop("text", None)


_WEBMCP_MAX_TOOLS = 64
_WEBMCP_MAX_SCHEMA_BYTES = 2048
_WEBMCP_SCHEMA_KEYS = ("inputSchema", "input_schema", "parameters", "schema")


def _bound_webmcp_schema(raw_schema: Any) -> Any:
    """Redact secrets and strictly bound a single WebMCP tool schema to <= 2048 UTF-8 bytes."""
    cleaned = _redact_nested_strings(raw_schema)
    serialized = json.dumps(cleaned, ensure_ascii=False, separators=(",", ":"), default=str)
    orig_bytes = len(serialized.encode("utf-8"))
    if orig_bytes <= _WEBMCP_MAX_SCHEMA_BYTES:
        return cleaned

    compacted = _summarize_value_for_budget(cleaned, str_cap=120, max_items=16)
    comp_ser = json.dumps(compacted, ensure_ascii=False, separators=(",", ":"), default=str)
    if len(comp_ser.encode("utf-8")) <= _WEBMCP_MAX_SCHEMA_BYTES:
        return compacted

    # Hard byte-exact fallback so per-tool schema can NEVER exceed 2048 UTF-8 bytes.
    preview_chars = 1600
    while preview_chars >= 0:
        fallback = {
            "truncated": True,
            "original_bytes": orig_bytes,
            "preview": serialized[:preview_chars],
        }
        fb_ser = json.dumps(fallback, ensure_ascii=False, separators=(",", ":"), default=str)
        if len(fb_ser.encode("utf-8")) <= _WEBMCP_MAX_SCHEMA_BYTES:
            return fallback
        preview_chars -= 128
    return {"truncated": True, "original_bytes": orig_bytes}


def _sanitize_webmcp_tool_entry(raw_tool: dict[str, Any]) -> dict[str, Any]:
    """Sanitize a single page-registered WebMCP tool descriptor (secret-redacted, schema <= 2 KB)."""
    entry: dict[str, Any] = {
        "name": redact_secrets(
            strip_invisible_smuggling(sanitize_single_line(raw_tool.get("name"), max_len=128))
        ),
        "description": redact_secrets(
            strip_invisible_smuggling(str(raw_tool.get("description") or ""))
        )[:2048],
    }
    for sk in _WEBMCP_SCHEMA_KEYS:
        if sk in raw_tool and raw_tool[sk] is not None:
            entry[sk] = _bound_webmcp_schema(raw_tool[sk])
    for extra_k, extra_v in raw_tool.items():
        if extra_k in ("name", "description", *_WEBMCP_SCHEMA_KEYS):
            continue
        if extra_k in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint") and isinstance(
            extra_v, bool
        ):
            entry[extra_k] = extra_v
        elif extra_k == "annotations" and isinstance(extra_v, dict):
            entry["annotations"] = _summarize_value_for_budget(
                _redact_nested_strings(extra_v), str_cap=120, max_items=16
            )
    return entry


_USER_CONTEXT_MAX_ITEMS = 100
_USER_CONTEXT_LIST_KEYS = ("items", "bookmarks", "history", "sessions", "top_sites", "audit_log", "entries")
_USER_CONTEXT_SAFE_TOP_KEYS = frozenset(
    {
        "ok",
        "action",
        "count",
        "audit_id",
        "undo_available",
        "restored",
        "restored_audit_id",
        "restored_action",
        "summary",
        "partial",
        "permission_required",
        "hint",
        "truncated",
        "total_count",
        "url",
        "current_url",
    }
)


def _strip_url_userinfo(raw_url: str) -> str:
    text = sanitize_single_line(raw_url, max_len=500)
    if not text:
        return ""
    if text.lower().startswith(("http://", "https://")):
        try:
            parsed = urlsplit(text)
            if "@" in parsed.netloc:
                netloc = parsed.netloc.rsplit("@", 1)[-1]
                text = urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, ""))
        except ValueError:
            pass
    return redact_secrets(strip_invisible_smuggling(text))[:500]


def _sanitize_user_context_entry(
    policy: BrowserPolicy, item: Any, *, depth: int = 0
) -> tuple[bool, Any]:
    """Filter denied-domain entries and redact secrets from a browser_user_context item.

    Returns `(keep, sanitized_item)`.
    """
    if depth > 4:
        return True, None
    if not isinstance(item, dict):
        if isinstance(item, str):
            if is_denied_tab_url(policy, item):
                return False, None
            return True, redact_secrets(strip_invisible_smuggling(item))[:500]
        return True, _redact_nested_strings(item)

    # Check direct URL fields on this entry
    for url_k in ("url", "finalUrl", "href"):
        raw_u = item.get(url_k)
        if isinstance(raw_u, str) and raw_u.strip() and is_denied_tab_url(policy, raw_u):
            return False, None

    # Check nested `tab` (Chrome sessions API)
    if isinstance(item.get("tab"), dict):
        tab_keep, tab_san = _sanitize_user_context_entry(policy, item["tab"], depth=depth + 1)
        if not tab_keep:
            return False, None
    else:
        tab_san = None

    # Check nested `window.tabs` (Chrome sessions API)
    win_san: dict[str, Any] | None = None
    if isinstance(item.get("window"), dict):
        raw_win = item["window"]
        raw_tabs = raw_win.get("tabs")
        if isinstance(raw_tabs, list):
            kept_tabs: list[Any] = []
            for t in raw_tabs:
                t_keep, t_san = _sanitize_user_context_entry(policy, t, depth=depth + 1)
                if t_keep:
                    kept_tabs.append(t_san)
                if len(kept_tabs) >= _USER_CONTEXT_MAX_ITEMS:
                    break
            if raw_tabs and not kept_tabs:
                return False, None
            win_san = {
                k: (_redact_nested_strings(v) if k != "tabs" else kept_tabs)
                for k, v in raw_win.items()
            }
        else:
            win_san = _redact_nested_strings(raw_win)

    sanitized: dict[str, Any] = {}
    for k, v in item.items():
        if k == "tab" and tab_san is not None:
            sanitized[k] = tab_san
        elif k == "window" and win_san is not None:
            sanitized[k] = win_san
        elif k == "children" and isinstance(v, list):
            kept_children: list[Any] = []
            for child in v:
                c_keep, c_san = _sanitize_user_context_entry(policy, child, depth=depth + 1)
                if c_keep:
                    kept_children.append(c_san)
                if len(kept_children) >= _USER_CONTEXT_MAX_ITEMS:
                    break
            sanitized[k] = kept_children
        elif k in ("url", "finalUrl", "href") and isinstance(v, str):
            sanitized[k] = _strip_url_userinfo(v)
        elif k in ("title", "name") and isinstance(v, str):
            sanitized[k] = redact_secrets(strip_invisible_smuggling(sanitize_single_line(v, max_len=240)))
        else:
            sanitized[k] = _redact_nested_strings(v)
    return True, sanitized


def sanitize_tool_output(
    policy: BrowserPolicy,
    tool: str,
    result: Any,
    current_url: str | None,
    *,
    tool_args: dict[str, Any] | None = None,
) -> Any:
    """Sanitize and single-envelope nonce-fence untrusted web content across all 44 tools."""
    origin = current_url or "unknown"
    if not isinstance(result, dict):
        return result

    req = tool_args if isinstance(tool_args, dict) else {}
    verbose = bool(req.get("verbose"))

    out = dict(result)
    _strip_volatile_keys(out, verbose=verbose)

    raw_top_url = result.get("url") if isinstance(result.get("url"), str) else ""
    raw_top_url_denied = bool(raw_top_url and is_denied_tab_url(policy, raw_top_url))

    # Consolidated untrusted text bucket — all non-primary untrusted fields go into ONE fence.
    envelope: dict[str, Any] = {}
    envelope_origin = origin
    envelope_max_chars = 24_000

    # Primary raw text body (if this tool produces a dedicated fenced body field).
    # We merge any `envelope` entries into this ONE fence so every tool response emits <= 1 fence.
    primary_key: str | None = None
    primary_raw: str | None = None
    primary_origin: str = origin
    primary_max_chars: int = 32_000

    # 1. Inline snapshot when return_snapshot=True was requested on a mutating tool
    if isinstance(out.get("snapshot"), str) and tool not in ("browser_read_page", "browser_find_elements"):
        primary_key = "snapshot"
        primary_raw = out.pop("snapshot")
        primary_origin = origin
        primary_max_chars = 32_000

    # 2. Pending JS dialog message/prompt: preserve nonce-fenced values directly on
    #    `pending_dialog` / `dialog` so mid-batch handlers never read empty `""` strings.
    for dlg_key in ("pending_dialog", "dialog"):
        dlg = out.get(dlg_key)
        if isinstance(dlg, dict):
            safe_dlg: dict[str, Any] = {}
            dlg_untrusted_url: str | None = None
            raw_dlg_url = dlg.get("url")
            dlg_origin = (
                _safe_origin_only(raw_dlg_url)
                if isinstance(raw_dlg_url, str) and raw_dlg_url
                else (origin or "js-dialog")
            )
            for k, v in dlg.items():
                if k in ("message", "defaultPrompt", "default_prompt") and isinstance(v, str) and v:
                    max_c = 2000 if k == "message" else 1000
                    fenced_v = (
                        v
                        if v.lstrip().startswith("<untrusted_web_content ")
                        else fence_untrusted_content(
                            sanitize_single_line(v, max_len=max_c),
                            origin=dlg_origin,
                            max_chars=max_c,
                        )
                    )
                    out_k = "default_prompt" if k == "defaultPrompt" else k
                    safe_dlg[out_k] = fenced_v
                elif k == "url" and isinstance(v, str):
                    safe_dlg["url"] = _safe_origin_only(v)
                    clean_u = sanitize_single_line(v, max_len=500)
                    if clean_u and clean_u != safe_dlg["url"] and clean_u != safe_dlg["url"] + "/":
                        dlg_untrusted_url = clean_u
                else:
                    safe_dlg[k] = v
            out[dlg_key] = safe_dlg
            if dlg_untrusted_url:
                envelope[f"{dlg_key}_url"] = dlg_untrusted_url

    # 3. Top-level URL metadata: keep strictly `scheme://host[:port]` outside fence; move full path/query inside
    for url_key in ("url", "current_url"):
        if isinstance(out.get(url_key), str):
            raw_u = out[url_key]
            if is_denied_tab_url(policy, raw_u):
                out[url_key] = "[REDACTED_DENIED_DOMAIN]"
            else:
                safe_org = _safe_origin_only(raw_u)
                clean_full = sanitize_single_line(raw_u, max_len=500)
                out[url_key] = safe_org
                if clean_full and clean_full != safe_org and clean_full != safe_org + "/":
                    envelope[url_key] = clean_full

    # 4. Page title (browser_tab_group's title is the group name chosen by the agent, not page text)
    if isinstance(out.get("title"), str) and tool != "browser_tab_group":
        raw_title = out.pop("title")
        if raw_title.strip():
            envelope["title"] = sanitize_single_line(raw_title, max_len=240)
        else:
            out["title"] = ""

    # 5. Short DOM scalar fields — consolidate into single envelope instead of N x 277B fences
    for dom_key in (
        "label",
        "hit_label",
        "hovered",
        "selected_label",
        "selected_value",
        "verified_value",
        "container",
        "reason",
    ):
        if isinstance(out.get(dom_key), str) and out[dom_key]:
            if dom_key == "container" and out[dom_key] == "window":
                continue
            envelope[dom_key] = sanitize_single_line(out.pop(dom_key), max_len=240)

    # 6. Spawned tab metadata
    if isinstance(out.get("spawned_tab"), dict):
        st_tab = dict(out["spawned_tab"])
        raw_st_url = st_tab.get("url") if isinstance(st_tab.get("url"), str) else ""
        if raw_st_url and is_denied_tab_url(policy, raw_st_url):
            st_tab["url"] = "[REDACTED_DENIED_DOMAIN]"
            if "title" in st_tab:
                st_tab["title"] = "[REDACTED_DENIED_DOMAIN]"
        else:
            st_untrusted: dict[str, Any] = {}
            if isinstance(st_tab.get("url"), str) and st_tab["url"]:
                safe_st_org = _safe_origin_only(st_tab["url"])
                clean_st_full = sanitize_single_line(st_tab["url"], max_len=500)
                st_tab["url"] = safe_st_org
                if clean_st_full and clean_st_full != safe_st_org and clean_st_full != safe_st_org + "/":
                    st_untrusted["url"] = clean_st_full
            if isinstance(st_tab.get("title"), str):
                st_title = st_tab.pop("title")
                if st_title.strip():
                    st_untrusted["title"] = sanitize_single_line(st_title, max_len=200)
            if st_untrusted:
                envelope["spawned_tab"] = st_untrusted
        out["spawned_tab"] = st_tab

    # 7. Extension post-action micro-delta (`action_delta`): trusted flags stay outside, untrusted text inside
    if isinstance(out.get("action_delta"), dict):
        raw_delta = out["action_delta"]
        trusted_delta: dict[str, Any] = {}
        untrusted_delta: dict[str, Any] = {}
        for dk, dv in raw_delta.items():
            if dk in _TRUSTED_ACTION_DELTA_KEYS and isinstance(dv, (bool, int, float, str)):
                trusted_delta[dk] = dv if not isinstance(dv, str) else sanitize_single_line(dv, max_len=40)
            elif dk in _VOLATILE_KEYS and not verbose:
                continue
            elif dv is not None and dv != "" and dv != [] and dv != {}:
                untrusted_delta[dk] = _redact_nested_strings(dv)
        if trusted_delta:
            out["action_delta"] = trusted_delta
        else:
            out.pop("action_delta", None)
        if untrusted_delta:
            envelope["action_delta"] = untrusted_delta

    # 8. SoM ref_legend -> consolidated envelope
    raw_legend = out.pop("ref_legend", None)
    if isinstance(raw_legend, list) and raw_legend:
        legend_lines: list[str] = []
        for item in raw_legend[:80]:
            if isinstance(item, str):
                legend_lines.append(sanitize_single_line(item, max_len=200))
            elif isinstance(item, dict):
                rid = sanitize_single_line(str(item.get("ref_id") or item.get("id") or ""), max_len=32)
                role = sanitize_single_line(str(item.get("role") or ""), max_len=32)
                lbl = sanitize_single_line(str(item.get("label") or item.get("name") or ""), max_len=140)
                legend_lines.append(f"[{rid}] {role} {json.dumps(lbl)}".strip())
        envelope["ref_legend"] = "\n".join(legend_lines)[:8_000]
    elif isinstance(raw_legend, str) and raw_legend:
        envelope["ref_legend"] = raw_legend[:8_000]

    # 9. Page blockers -> trusted kinds outside, labels inside single envelope
    if isinstance(out.get("page_blockers"), list):
        safe_blockers = []
        blocker_labels: list[str] = []
        for blk in out["page_blockers"][:8]:
            if isinstance(blk, dict):
                sb = dict(blk)
                raw_lbl = sb.pop("label", None)
                if isinstance(raw_lbl, str) and raw_lbl.strip():
                    blocker_labels.append(sanitize_single_line(raw_lbl, max_len=160))
                safe_blockers.append(sb)
        out["page_blockers"] = safe_blockers
        if blocker_labels:
            envelope["page_blockers"] = blocker_labels

    # 10. Tool-specific sanitization (all single-envelope)
    if tool == "browser_form_input" and isinstance(out.get("results"), list):
        safe_form_res = []
        untrusted_form_items: list[dict[str, Any]] = []
        for item in out["results"]:
            if isinstance(item, dict):
                sf = dict(item)
                uf: dict[str, Any] = {}
                if isinstance(sf.get("selected"), str):
                    sel = sf.pop("selected")
                    if sel.strip():
                        uf["selected"] = sanitize_single_line(sel, max_len=160)
                if isinstance(sf.get("error"), str):
                    err = sf.pop("error")
                    if err.strip():
                        uf["error"] = sanitize_single_line(err, max_len=240)
                if uf:
                    if sf.get("ref_id") is not None:
                        uf["ref_id"] = sanitize_single_line(sf["ref_id"], max_len=32)
                    untrusted_form_items.append(uf)
                safe_form_res.append(sf)
            else:
                safe_form_res.append(item)
        out["results"] = safe_form_res
        if untrusted_form_items:
            envelope["form_results"] = untrusted_form_items

    if tool == "browser_read_page":
        raw_snap = out.get("snapshot") if isinstance(out.get("snapshot"), str) else None
        if _is_zero_change_read_page_diff(out, raw_snap):
            out.pop("snapshot", None)
            out["unchanged"] = True
            out["changes_count"] = 0
            # Page is unchanged: avoid emitting a redundant untrusted fence just for url/title
            envelope.pop("url", None)
            envelope.pop("title", None)
        else:
            parts: list[str] = []
            if isinstance(out.get("snapshot"), str):
                parts.append(out.pop("snapshot"))
            if out.get("cdp_ax_tree") is not None:
                raw_ax = out.pop("cdp_ax_tree")
                ax_str = raw_ax if isinstance(raw_ax, str) else json.dumps(raw_ax, separators=(",", ":"), default=str)
                if ax_str:
                    parts.append(f"[cdp_ax_tree]\n{ax_str}" if parts else ax_str)
                    out["has_cdp_ax_tree"] = True
                    out["unchanged"] = False
            if parts:
                primary_key = "snapshot"
                primary_raw = "\n\n".join(parts)
                primary_origin = origin
                primary_max_chars = 32_000
                # Deduplicate url/title from [meta] when the snapshot header already includes them
                head = primary_raw[:600]
                if head.startswith("URL:") or "\nURL:" in head:
                    envelope.pop("url", None)
                if head.startswith("Title:") or "\nTitle:" in head:
                    envelope.pop("title", None)
    elif tool == "browser_find_elements":
        if "matches" in out:
            out.pop("snapshot", None)
            raw_matches = _redact_nested_strings(out.pop("matches"))
            primary_key = "fenced_matches"
            primary_origin = origin
            primary_max_chars = 24_000
            if isinstance(raw_matches, list):
                serialized, omitted = _serialize_bounded_json_list(raw_matches, primary_max_chars)
                primary_raw = serialized
                kept_count = len(raw_matches) - omitted
                if omitted > 0 or '"_entry_truncated":true' in serialized:
                    out["truncated"] = True
                    out["omitted_entries"] = omitted
                    out["total_entries"] = len(raw_matches)
                    out["count"] = kept_count
            else:
                primary_raw = json.dumps(raw_matches, ensure_ascii=False, separators=(",", ":"), default=str)
        elif isinstance(out.get("snapshot"), str):
            primary_key = "snapshot"
            primary_raw = out.pop("snapshot")
            primary_origin = origin
            primary_max_chars = 32_000
    elif tool == "browser_get_active_tab":
        if raw_top_url_denied or (isinstance(out.get("url"), str) and out["url"] == "[REDACTED_DENIED_DOMAIN]"):
            out["url"] = "[REDACTED_DENIED_DOMAIN]"
            out["title"] = "[REDACTED_DENIED_DOMAIN]"
            envelope.pop("title", None)
            envelope.pop("url", None)
    elif tool == "browser_get_page_text":
        if isinstance(out.get("query"), str):
            out["query"] = sanitize_single_line(out["query"], max_len=200)
        if isinstance(out.get("text"), str):
            primary_key = "text"
            primary_raw = out.pop("text")
            primary_origin = origin
            primary_max_chars = 36_000
    elif tool == "browser_read_console":
        raw_console = sanitize_console_entries(out.pop("entries", None) or [])
        if not verbose:
            for e in raw_console:
                if isinstance(e, dict):
                    _strip_volatile_keys(e, verbose=False)
        entries = raw_console if verbose else _deduplicate_console_entries(raw_console)
        if len(entries) < len(raw_console):
            out["raw_count"] = len(raw_console)
        primary_key = "fenced_summary"
        primary_origin = origin
        primary_max_chars = 32_000
        serialized, omitted = _serialize_bounded_json_list(entries, primary_max_chars)
        primary_raw = serialized
        kept_count = len(entries) - omitted
        out["count"] = kept_count
        if omitted > 0 or '"_entry_truncated":true' in serialized:
            out["truncated"] = True
            out["omitted_entries"] = omitted
            out["total_entries"] = len(entries)
    elif tool == "browser_read_network":
        raw_entries = [e for e in (out.pop("entries", None) or []) if isinstance(e, dict)]
        entries = sanitize_network_entries(raw_entries, include_headers=True)
        for raw_item, clean_entry in zip(raw_entries, entries):
            if "request_headers" in raw_item and raw_item.get("request_headers") is not None:
                clean_entry["request_headers"] = sanitize_headers(raw_item.get("request_headers"))
            if "response_headers" in raw_item and raw_item.get("response_headers") is not None:
                clean_entry["response_headers"] = sanitize_headers(raw_item.get("response_headers"))
            if not verbose:
                # Preserve durationMs for compact 1-line network formatting; strip timestamps.
                clean_entry.pop("timestamp", None)
                clean_entry.pop("updated_at", None)
        primary_key = "fenced_summary"
        primary_origin = origin
        primary_max_chars = 32_000
        serialized, omitted = _serialize_bounded_json_list(entries, primary_max_chars)
        primary_raw = serialized
        kept_count = len(entries) - omitted
        out["count"] = kept_count
        if omitted > 0 or '"_entry_truncated":true' in serialized:
            out["truncated"] = True
            out["omitted_entries"] = omitted
            out["total_entries"] = len(entries)
    elif tool == "browser_get_selection":
        sel_origin = f"selection:{out.get('url') or origin}"
        if isinstance(out.get("text"), str):
            primary_key = "text"
            primary_raw = out.pop("text")
            primary_origin = sel_origin
            primary_max_chars = 24_000
        for extra_key in ("context", "html", "selected_html"):
            if isinstance(out.get(extra_key), str):
                val = out.pop(extra_key)
                if val:
                    envelope[extra_key] = val[:8_000]
    elif tool == "browser_find_text":
        if isinstance(out.get("query"), str):
            out["query"] = sanitize_single_line(out["query"], max_len=300)
        raw_matches = out.pop("matches", None)
        compact_matches: list[Any] = []
        total_raw_matches = 0
        slice_omitted = 0
        if isinstance(raw_matches, list):
            total_raw_matches = len(raw_matches)
            sliced_matches = raw_matches[:50]
            slice_omitted = max(0, total_raw_matches - len(sliced_matches))
            for m in sliced_matches:
                if isinstance(m, dict):
                    cm: dict[str, Any] = {}
                    for k, v in m.items():
                        if k in _VOLATILE_KEYS and not verbose:
                            continue
                        if isinstance(v, str):
                            if v:
                                cm[k] = sanitize_single_line(v, max_len=600)
                        elif v is not None:
                            cm[k] = v
                    if cm:
                        compact_matches.append(cm)
                elif isinstance(m, str) and m:
                    compact_matches.append(sanitize_single_line(m, max_len=600))
        if isinstance(out.get("snippet"), str):
            snip = out.pop("snippet")
            if snip:
                envelope["snippet"] = sanitize_single_line(snip, max_len=2_000)
        if compact_matches:
            primary_key = "fenced_matches"
            primary_origin = origin
            primary_max_chars = 24_000
            serialized, omitted = _serialize_bounded_json_list(compact_matches, primary_max_chars)
            primary_raw = serialized
            kept_count = len(compact_matches) - omitted
            total_omitted = slice_omitted + omitted
            out["match_count"] = kept_count
            if total_omitted > 0 or '"_entry_truncated":true' in serialized:
                out["truncated"] = True
                out["omitted_entries"] = total_omitted
                out["total_entries"] = len(compact_matches) + slice_omitted
        elif slice_omitted > 0:
            out["truncated"] = True
            out["omitted_entries"] = slice_omitted
            out["total_entries"] = total_raw_matches
    elif tool == "browser_extract_structured":
        _deduplicate_youtube_extract(out)
        # Fence potentially attacker-controlled Google Workspace / YouTube / doc metadata fields
        for meta_str_key in (
            "video_title",
            "channel",
            "author",
            "description",
            "doc_title",
            "export_url",
            "doc_id",
            "pdf_hint",
        ):
            if isinstance(out.get(meta_str_key), str):
                val = out.pop(meta_str_key)
                if val.strip():
                    envelope[meta_str_key] = sanitize_single_line(val, max_len=500)
        extracted_blocks: dict[str, Any] = {}
        for str_key in ("content", "markdown", "csv", "text", "formatted"):
            if isinstance(out.get(str_key), str):
                val = out.pop(str_key)
                if val:
                    extracted_blocks[str_key] = val
        for struct_key in (
            "transcript",
            "youtube_transcript",
            "lines",
            "tables",
            "links",
            "headings",
            "metadata",
            "data",
            "google_workspace",
            "document",
            "slides",
            "sheets",
            "items",
            "sections",
            "segments",
        ):
            if struct_key not in out:
                continue
            raw_val = out.pop(struct_key)
            if raw_val is None or raw_val == "" or raw_val == [] or raw_val == {}:
                continue
            extracted_blocks[struct_key] = _redact_nested_strings(raw_val)
        if extracted_blocks:
            primary_key = "content"
            if len(extracted_blocks) == 1:
                only_val = next(iter(extracted_blocks.values()))
                primary_raw = (
                    only_val
                    if isinstance(only_val, str)
                    else json.dumps(only_val, ensure_ascii=False, separators=(",", ":"), default=str)
                )
            else:
                primary_raw = json.dumps(extracted_blocks, ensure_ascii=False, separators=(",", ":"), default=str)
            primary_origin = origin
            primary_max_chars = 36_000
    elif tool == "browser_downloads":
        # Remove any pre-existing duplicate fenced arrays and consolidate into ONE single fence
        out.pop("fenced_downloads", None)
        out.pop("fenced_download", None)
        envelope_origin = "chrome-downloads"
        if isinstance(out.get("downloads"), list):
            full_dl_items = out["downloads"]
            total_dl_entries = len(full_dl_items)
            raw_dl_items = full_dl_items[:50]
            dl_omitted = max(0, total_dl_entries - len(raw_dl_items))
            trusted_list: list[Any] = []
            untrusted_list: list[Any] = []
            for item in raw_dl_items:
                if isinstance(item, dict):
                    t_item, u_item = _split_download_item(policy, item)
                    trusted_list.append(t_item)
                    if u_item:
                        untrusted_list.append(u_item)
                else:
                    trusted_list.append(item)
            out["downloads"] = trusted_list
            if dl_omitted > 0:
                out["truncated"] = True
                out["omitted_entries"] = dl_omitted
                out["total_entries"] = total_dl_entries
            if untrusted_list:
                envelope["downloads"] = untrusted_list
        if isinstance(out.get("download"), dict):
            t_one, u_one = _split_download_item(policy, out["download"])
            out["download"] = t_one
            if u_one:
                envelope["download"] = u_one
        # Also sanitize top-level flattened download fields (status/wait)
        top_dl_denied = False
        top_dl_sensitive = False
        top_dl_untrusted: dict[str, Any] = {}
        for top_dl_url in ("url", "finalUrl", "final_url", "referrer"):
            if isinstance(result.get(top_dl_url), str):
                raw_u = result[top_dl_url]
                if is_denied_tab_url(policy, raw_u):
                    top_dl_denied = True
                elif is_sensitive_tab_url(policy, raw_u):
                    top_dl_sensitive = True
                sanitized_u = _sanitize_download_url(policy, raw_u)
                out.pop(top_dl_url, None)
                if sanitized_u:
                    top_dl_untrusted[top_dl_url] = sanitized_u
        if isinstance(out.get("filename"), str):
            raw_fn = out.pop("filename")
            if top_dl_denied:
                top_dl_untrusted["filename"] = "[REDACTED_DENIED_DOMAIN]"
            elif top_dl_sensitive:
                top_dl_untrusted["filename"] = "[REDACTED_SENSITIVE_DOMAIN]"
            else:
                fn_single = _strip_local_home_prefix(raw_fn)
                if fn_single:
                    top_dl_untrusted["filename"] = fn_single
        if isinstance(out.get("error"), str):
            raw_err = out.pop("error")
            if raw_err.strip():
                top_dl_untrusted["error"] = sanitize_single_line(raw_err, max_len=240)
        if top_dl_untrusted:
            envelope.update(top_dl_untrusted)
    elif tool == "browser_clipboard":
        max_clip_chars = 32_000
        envelope_origin = "agent-clipboard"
        envelope_max_chars = max_clip_chars
        for clip_key in ("text", "value", "content"):
            if isinstance(out.get(clip_key), str):
                cleaned = redact_secrets(strip_invisible_smuggling(out.pop(clip_key)))
                if len(cleaned) > max_clip_chars:
                    cleaned = cleaned[:max_clip_chars]
                    out["truncated"] = True
                if cleaned:
                    if primary_key is None:
                        primary_key = clip_key
                        primary_raw = cleaned
                        primary_origin = "agent-clipboard"
                        primary_max_chars = max_clip_chars
                    else:
                        envelope[clip_key] = cleaned
                else:
                    out[clip_key] = ""
        if isinstance(out.get("slots"), dict):
            clean_slots: dict[str, Any] = {}
            for sk, sv in out.pop("slots").items():
                if isinstance(sv, str):
                    c = redact_secrets(strip_invisible_smuggling(sv))
                    if len(c) > max_clip_chars:
                        c = c[:max_clip_chars]
                        out["truncated"] = True
                    clean_slots[str(sk)] = c
                else:
                    clean_slots[str(sk)] = sv
            if clean_slots:
                envelope["slots"] = clean_slots
            else:
                out["slots"] = {}
    elif tool == "browser_session_tabs":
        if raw_top_url_denied or (isinstance(out.get("url"), str) and out["url"] == "[REDACTED_DENIED_DOMAIN]"):
            out["url"] = "[REDACTED_DENIED_DOMAIN]"
            out["title"] = "[REDACTED_DENIED_DOMAIN]"
            envelope.pop("title", None)
            envelope.pop("url", None)
        if isinstance(out.get("tabs"), list):
            safe_session_tabs: list[dict[str, Any]] = []
            session_tab_lines: list[str] = []
            for tab in out["tabs"]:
                if not isinstance(tab, dict):
                    continue
                st = dict(tab)
                raw_turl = str(st.get("url", ""))
                denied = bool(raw_turl and is_denied_tab_url(policy, raw_turl))
                raw_ttitle = st.pop("title", "")
                if denied:
                    st["url"] = "[REDACTED_DENIED_DOMAIN]"
                    session_tab_lines.append(
                        f"tab {sanitize_single_line(st.get('id'), max_len=24)}: [REDACTED_DENIED_DOMAIN]"
                    )
                else:
                    safe_org = _safe_origin_only(raw_turl)
                    clean_full = sanitize_single_line(raw_turl, max_len=300)
                    st["url"] = safe_org
                    title_s = sanitize_single_line(raw_ttitle, max_len=160) if isinstance(raw_ttitle, str) else ""
                    suffix = f" ({clean_full})" if clean_full and clean_full != safe_org and clean_full != safe_org + "/" else ""
                    if title_s or suffix:
                        session_tab_lines.append(
                            f"tab {sanitize_single_line(st.get('id'), max_len=24)}: {title_s}{suffix}".strip()
                        )
                safe_session_tabs.append(st)
            out["tabs"] = safe_session_tabs
            if session_tab_lines:
                envelope["session_tabs"] = "\n".join(session_tab_lines)
        if isinstance(out.get("group"), dict):
            sg = dict(out["group"])
            if isinstance(sg.get("title"), str):
                sg["title"] = sanitize_single_line(sg["title"], max_len=120)
            out["group"] = sg
    elif tool == "browser_read_network_body":
        raw_body = str(out.pop("body", ""))
        primary_key = "body"
        primary_raw = raw_body
        primary_origin = origin
        primary_max_chars = 24_000
    elif tool == "browser_evaluate_js":
        raw_val = out.pop("value", None)
        serialized = raw_val if isinstance(raw_val, str) else json.dumps(raw_val, default=str)
        primary_key = "value"
        primary_raw = serialized
        primary_origin = origin
        primary_max_chars = 16_000
    elif tool == "browser_run_script":
        raw_script_res = out.pop("result", None)
        if raw_script_res is None and "value" in out:
            raw_script_res = out.pop("value")
        clean_script_res = _redact_nested_strings(raw_script_res)
        serialized = (
            clean_script_res
            if isinstance(clean_script_res, str)
            else json.dumps(clean_script_res, ensure_ascii=False, separators=(",", ":"), default=str)
        )
        if len(serialized) > 16_000:
            out["truncated"] = True
        # Preserve safe numeric/list runtime telemetry (`rpc_calls`, `duration_ms`) at top level
        if "rpc_calls" in out:
            rc = out["rpc_calls"]
            if isinstance(rc, int) and not isinstance(rc, bool):
                out["rpc_calls"] = max(0, rc)
            elif isinstance(rc, list):
                out["rpc_calls"] = [sanitize_single_line(x, max_len=64) for x in rc[:100]]
            else:
                out.pop("rpc_calls", None)
        if "duration_ms" in out:
            dm = out["duration_ms"]
            if isinstance(dm, (int, float)) and not isinstance(dm, bool):
                out["duration_ms"] = max(0, int(dm))
            else:
                out.pop("duration_ms", None)
        for extra_k in ("logs", "stdout", "stderr", "output", "error"):
            if extra_k in out and out[extra_k] is not None:
                clean_ex = _redact_nested_strings(out.pop(extra_k))
                ex_text = (
                    clean_ex
                    if isinstance(clean_ex, str)
                    else json.dumps(clean_ex, ensure_ascii=False, separators=(",", ":"), default=str)
                )
                if ex_text:
                    envelope[extra_k] = ex_text[:2_000]
        primary_key = "result"
        primary_raw = serialized[:16_000]
        primary_origin = origin
        primary_max_chars = 16_000
    elif tool == "browser_user_context":
        safe_action = sanitize_single_line(
            out.get("action") or req.get("action") or "user_context", max_len=64
        )
        if "action" in out and isinstance(out["action"], str):
            out["action"] = safe_action
        if "audit_id" in out and out["audit_id"] is not None:
            out["audit_id"] = sanitize_single_line(out["audit_id"], max_len=128)
        if "restored_audit_id" in out and out["restored_audit_id"] is not None:
            out["restored_audit_id"] = sanitize_single_line(out["restored_audit_id"], max_len=128)
        if "restored_action" in out and out["restored_action"] is not None:
            out["restored_action"] = sanitize_single_line(out["restored_action"], max_len=64)
        if "summary" in out and out["summary"] is not None:
            if isinstance(out["summary"], str):
                out["summary"] = redact_secrets(
                    strip_invisible_smuggling(sanitize_single_line(out["summary"], max_len=300))
                )
            else:
                out["summary"] = _redact_nested_strings(out["summary"])
        if "partial" in out and out["partial"] is not None:
            out["partial"] = bool(out["partial"])
        if "hint" in out and out["hint"] is not None:
            out["hint"] = redact_secrets(
                strip_invisible_smuggling(sanitize_single_line(out["hint"], max_len=300))
            )
        if "permission_required" in out and isinstance(out["permission_required"], str):
            out["permission_required"] = sanitize_single_line(out["permission_required"], max_len=120)
        uc_origin = f"browser_user_context:{safe_action or 'query'}"
        envelope_origin = uc_origin

        saw_list = False
        total_kept = 0
        for list_key in _USER_CONTEXT_LIST_KEYS:
            if isinstance(out.get(list_key), list):
                saw_list = True
                raw_list = out.pop(list_key)
                filtered_items: list[Any] = []
                for entry in raw_list:
                    keep, san_entry = _sanitize_user_context_entry(policy, entry)
                    if keep:
                        filtered_items.append(san_entry)
                if len(filtered_items) > _USER_CONTEXT_MAX_ITEMS:
                    out["truncated"] = True
                    filtered_items = filtered_items[:_USER_CONTEXT_MAX_ITEMS]
                total_kept += len(filtered_items)
                list_json = json.dumps(
                    filtered_items, ensure_ascii=False, separators=(",", ":"), default=str
                )
                if primary_key is None:
                    primary_key = list_key
                    primary_raw = list_json
                    primary_origin = uc_origin
                    primary_max_chars = max(48_000, min(120_000, len(list_json) + 512))
                else:
                    envelope[list_key] = filtered_items
        if saw_list:
            out["count"] = total_kept

        # Move any remaining untrusted mutation payloads (`bookmark`, `item`, `tabs`, `groups`, etc.) into envelope
        for extra_k in list(out.keys()):
            if extra_k in _USER_CONTEXT_SAFE_TOP_KEYS:
                continue
            extra_v = out.pop(extra_k)
            if extra_v is None:
                continue
            if isinstance(extra_v, dict):
                keep, san_v = _sanitize_user_context_entry(policy, extra_v)
                if keep and san_v is not None:
                    envelope[extra_k] = san_v
            elif isinstance(extra_v, list):
                kept_extra: list[Any] = []
                for entry in extra_v:
                    keep, san_entry = _sanitize_user_context_entry(policy, entry)
                    if keep:
                        kept_extra.append(san_entry)
                    if len(kept_extra) >= _USER_CONTEXT_MAX_ITEMS:
                        break
                envelope[extra_k] = kept_extra
            else:
                envelope[extra_k] = _redact_nested_strings(extra_v)
    elif tool == "browser_page_tools":
        raw_tn = out.pop("tool_name", None)
        if isinstance(raw_tn, str) and raw_tn.strip():
            envelope["tool_name"] = redact_secrets(
                strip_invisible_smuggling(sanitize_single_line(raw_tn, max_len=128))
            )
        if isinstance(out.get("tools"), list):
            raw_tools = [t for t in out.pop("tools") if isinstance(t, dict)]
            total_tools = len(raw_tools)
            capped_tools = [_sanitize_webmcp_tool_entry(t) for t in raw_tools[:_WEBMCP_MAX_TOOLS]]
            out["tool_count"] = len(capped_tools)
            if total_tools > _WEBMCP_MAX_TOOLS:
                out["total_tools"] = total_tools
                out["omitted_tools"] = total_tools - _WEBMCP_MAX_TOOLS
                out["tools_truncated"] = True
            tools_json = json.dumps(
                capped_tools, ensure_ascii=False, separators=(",", ":"), default=str
            )
            primary_key = "tools"
            primary_raw = tools_json
            primary_origin = origin
            primary_max_chars = min(160_000, max(48_000, len(tools_json) + 512))
        if "result" in out:
            raw_call_res = out.pop("result")
            clean_call_res = _redact_nested_strings(raw_call_res)
            res_text = (
                clean_call_res
                if isinstance(clean_call_res, str)
                else json.dumps(clean_call_res, ensure_ascii=False, separators=(",", ":"), default=str)
            )
            if primary_key is None:
                primary_key = "result"
                primary_raw = res_text
                primary_origin = origin
                primary_max_chars = 24_000
            else:
                envelope["result"] = res_text[:16_000]
        for extra_field in ("content", "output", "message", "error"):
            if extra_field in out and out[extra_field] is not None:
                clean_extra = _redact_nested_strings(out.pop(extra_field))
                extra_text = (
                    clean_extra
                    if isinstance(clean_extra, str)
                    else json.dumps(clean_extra, ensure_ascii=False, separators=(",", ":"), default=str)
                )
                if extra_text:
                    if primary_key is None:
                        primary_key = "result"
                        primary_raw = extra_text
                        primary_origin = origin
                        primary_max_chars = 24_000
                    else:
                        envelope[extra_field] = extra_text[:4_000]
    elif tool == "browser_list_tabs":
        current_window_only = bool(req.get("current_window_only"))
        agent_only = bool(req.get("agent_only"))
        query_str = str(req.get("query") or "").strip().lower()
        raw_limit = req.get("limit")
        if isinstance(raw_limit, int) and not isinstance(raw_limit, bool):
            limit = max(1, min(raw_limit, _TAB_LIST_MAX_LIMIT))
        else:
            limit = _TAB_LIST_DEFAULT_LIMIT

        raw_tabs = [t for t in (out.get("tabs") or []) if isinstance(t, dict)]
        existing_total = out.get("total_tabs")
        base_total = (
            existing_total
            if isinstance(existing_total, int) and not isinstance(existing_total, bool) and existing_total > 0
            else 0
        )
        existing_omitted = out.get("omitted_tabs")
        base_omitted = (
            existing_omitted
            if isinstance(existing_omitted, int) and not isinstance(existing_omitted, bool) and existing_omitted > 0
            else 0
        )

        active_window_id = next(
            (t.get("windowId") for t in raw_tabs if t.get("active") and t.get("windowId") is not None),
            None,
        )

        prepared: list[tuple[int, dict[str, Any], str, str]] = []
        for idx, tab in enumerate(raw_tabs):
            raw_turl = str(tab.get("url", ""))
            raw_title = str(tab.get("title", ""))
            denied = is_denied_tab_url(policy, raw_turl)
            ext_restricted = raw_turl == "[restricted_url]" or raw_title == "[restricted]"

            if denied:
                safe_title = "[REDACTED_DENIED_DOMAIN]"
                safe_url = "[REDACTED_DENIED_DOMAIN]"
                haystack = ""
            elif ext_restricted:
                safe_title = "[restricted]" if raw_title == "[restricted]" else _clip_single_line(raw_title, _TAB_LIST_TITLE_MAX_LEN)
                safe_url = "[restricted_url]" if raw_turl == "[restricted_url]" else _safe_origin_only(raw_turl)
                haystack = ""
            else:
                safe_title = _clip_single_line(raw_title, _TAB_LIST_TITLE_MAX_LEN)
                safe_url = _safe_origin_only(raw_turl)
                clean_raw = sanitize_single_line(raw_turl, max_len=500)
                if clean_raw and clean_raw != safe_url and clean_raw != safe_url + "/":
                    suffix_raw = clean_raw[len(safe_url) :] if clean_raw.startswith(safe_url) else clean_raw
                    path_clipped = _clip_single_line(suffix_raw, _TAB_LIST_PATH_MAX_LEN)
                    safe_title = f"{safe_title} ({path_clipped})" if safe_title else path_clipped
                haystack = (
                    sanitize_single_line(raw_turl, max_len=500)
                    + "\n"
                    + sanitize_single_line(raw_title, max_len=200)
                ).lower()

            entry = {
                "id": tab.get("id"),
                "url": safe_url,
                "active": bool(tab.get("active")),
                "windowId": tab.get("windowId"),
                "groupId": tab.get("groupId"),
                "agent_created": bool(tab.get("agent_created")),
            }
            prepared.append((idx, entry, safe_title, haystack))

        any_filter = bool(current_window_only or agent_only or query_str)
        filtered = prepared
        if current_window_only and active_window_id is not None:
            filtered = [row for row in filtered if row[1].get("windowId") == active_window_id]
        if agent_only:
            filtered = [row for row in filtered if row[1].get("agent_created")]
        if query_str:
            filtered = [row for row in filtered if row[3] and query_str in row[3]]

        extra_omitted = 0
        if len(filtered) > limit:
            def _tab_priority(row: tuple[int, dict[str, Any], str, str]) -> tuple[int, int]:
                orig_idx, entry, _, _ = row
                if entry["active"]:
                    tier = 0
                elif entry["agent_created"]:
                    tier = 1
                elif active_window_id is not None and entry.get("windowId") == active_window_id:
                    tier = 2
                else:
                    tier = 3
                return (tier, orig_idx)

            kept = sorted(filtered, key=_tab_priority)[:limit]
            extra_omitted = len(filtered) - len(kept)
        else:
            kept = filtered

        tabs = [row[1] for row in kept]
        title_lines = [
            f"tab {sanitize_single_line(entry.get('id'), max_len=24)}: {title}"
            for _, entry, title, _ in kept
        ]
        out["tabs"] = tabs
        primary_key = "tab_titles"
        primary_raw = "\n".join(title_lines)
        primary_origin = "open tabs (titles set by each page)"
        primary_max_chars = 24_000

        omitted_total = base_omitted + extra_omitted
        total_tabs = max(base_total, len(raw_tabs))
        if omitted_total > 0 or any_filter or base_total > len(tabs):
            out["total_tabs"] = total_tabs
        else:
            out.pop("total_tabs", None)
        if omitted_total > 0:
            out["omitted_tabs"] = omitted_total
        else:
            out.pop("omitted_tabs", None)

        if isinstance(out.get("groups"), list):
            kept_group_ids = {t.get("groupId") for t in tabs if t.get("groupId") not in (None, -1)}
            filter_groups = bool(omitted_total > 0 or any_filter)
            safe_groups = []
            for g in out["groups"]:
                if isinstance(g, dict):
                    if filter_groups and g.get("id") not in kept_group_ids:
                        continue
                    sg = dict(g)
                    if isinstance(sg.get("title"), str):
                        sg["title"] = sanitize_single_line(sg["title"], max_len=120)
                    safe_groups.append(sg)
            out["groups"] = safe_groups

    # 11. Emit AT MOST ONE `<untrusted_web_content ...>` block per tool response
    if primary_key is not None and primary_raw is not None:
        combined = primary_raw
        if envelope:
            meta_line = json.dumps(envelope, ensure_ascii=False, separators=(",", ":"), default=str)
            combined = f"[meta] {meta_line}\n{combined}" if combined else f"[meta] {meta_line}"
            # Reserve room for the prepended `[meta]` envelope so `browser_get_page_text` pagination
            # (`next_offset`) and `browser_run_script` outputs are never silently clipped by meta overhead.
            primary_max_chars += len(meta_line) + 16
            # If a bounded JSON array was emitted and `[meta]` pushed combined past primary_max_chars,
            # ensure fence_untrusted_content does not chop mid-JSON by raising max_chars only for the meta prefix
            if (
                tool in ("browser_read_network", "browser_read_console", "browser_find_elements", "browser_find_text")
                and primary_key in ("fenced_summary", "fenced_matches")
                and len(combined) > primary_max_chars
            ):
                primary_max_chars = len(combined) + 256
        out[primary_key] = fence_untrusted_content(
            combined, origin=primary_origin, max_chars=primary_max_chars
        )
    elif envelope:
        out["untrusted_content"] = fence_untrusted_content(
            _format_envelope_payload(envelope),
            origin=envelope_origin,
            max_chars=envelope_max_chars,
        )

    return out
