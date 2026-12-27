"""Single Source of Truth registry for all 44 Antigravity in Chrome browser tools.

Every policy classification (READ_ONLY_TOOLS, MUTATING_TOOLS, URL_EXEMPT_TOOLS,
BATCH_ALLOWED_TOOLS, HUB_LOCAL_TOOLS), idempotency rule, and central parameter
clamping spec is derived from `TOOL_REGISTRY` so Hub, MCP, policy, and contract
tests can never drift apart.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Literal


@dataclass(frozen=True)
class ToolSpec:
    name: str
    risk: Literal["read_only", "mutating"]
    url_exempt: bool = False
    batch_allowed: bool = False
    hub_local: bool = False
    idempotent: bool = False
    summary: str = ""


_SPECS: tuple[ToolSpec, ...] = (
    # --- Read-only inspection & diagnostics (17 tools) ---
    ToolSpec("browser_list_tabs", "read_only", url_exempt=True, batch_allowed=True, idempotent=True, summary="List open browser tabs and tab groups"),
    ToolSpec("browser_get_active_tab", "read_only", url_exempt=True, batch_allowed=True, idempotent=True, summary="Inspect active tab metadata and viewport"),
    ToolSpec("browser_read_page", "read_only", batch_allowed=True, idempotent=True, summary="Capture semantic DOM/AX snapshot with ref handles"),
    ToolSpec("browser_get_page_text", "read_only", batch_allowed=True, idempotent=True, summary="Extract clean readable text and image alt labels"),
    ToolSpec("browser_find_elements", "read_only", batch_allowed=True, idempotent=True, summary="Search elements by text/role while preserving refs"),
    ToolSpec("browser_take_screenshot", "read_only", batch_allowed=True, idempotent=True, summary="Capture viewport, cropped element, or full-page screenshot"),
    ToolSpec("browser_zoom_screenshot", "read_only", batch_allowed=True, idempotent=True, summary="Capture high-res zoomed region screenshot"),
    ToolSpec("browser_read_console", "read_only", idempotent=True, summary="Read buffered CDP console logs and JS exceptions"),
    ToolSpec("browser_read_network", "read_only", idempotent=True, summary="Read buffered CDP network requests and status codes"),
    ToolSpec("browser_read_network_body", "read_only", idempotent=True, summary="Fetch sanitized CDP network response body"),
    ToolSpec("browser_wait", "read_only", batch_allowed=True, idempotent=True, summary="Wait for delay, visible/disappearing CSS selector, text, URL substring, or network idle"),
    ToolSpec("browser_update_plan", "read_only", url_exempt=True, hub_local=True, idempotent=True, summary="Update pinned checklist in Side Panel"),
    ToolSpec("browser_get_selection", "read_only", url_exempt=False, batch_allowed=True, hub_local=False, idempotent=True, summary="Read active text selection from DOM, inputs, Shadow DOM, or Google Docs/Slides/Sheets"),
    ToolSpec("browser_downloads", "read_only", url_exempt=True, batch_allowed=False, hub_local=False, idempotent=True, summary="List, inspect, or wait for Chrome file downloads"),
    ToolSpec("browser_find_text", "read_only", url_exempt=False, batch_allowed=True, hub_local=False, idempotent=True, summary="Search visible page text by substring or regex with snippets and optional scroll"),
    ToolSpec("browser_extract_structured", "read_only", url_exempt=False, batch_allowed=True, hub_local=False, idempotent=True, summary="Extract structured tables, links, headings, OpenGraph/JSON-LD, Google Docs/Sheets/Slides, or YouTube transcripts"),
    ToolSpec("browser_run_script", "read_only", url_exempt=False, batch_allowed=False, idempotent=True, summary="Run read-only JS in zero-network sandbox with silent page reads"),
    # --- Navigation & tab lifecycle (6 tools) ---
    ToolSpec("browser_navigate", "mutating", batch_allowed=True, summary="Open a validated http/https URL in current or new tab"),
    ToolSpec("browser_navigate_history", "mutating", batch_allowed=True, summary="Back, forward, reload, or hard reload tab"),
    ToolSpec("browser_switch_tab", "mutating", batch_allowed=True, summary="Switch active tab and focus window"),
    ToolSpec("browser_close_tab", "mutating", summary="Detach debugger and close tab"),
    ToolSpec("browser_tab_group", "mutating", url_exempt=True, summary="Group, ungroup, or clean up Antigravity tabs"),
    ToolSpec("browser_session_tabs", "mutating", url_exempt=True, batch_allowed=False, hub_local=False, idempotent=False, summary="Manage an isolated per-session tab workspace and colored tab group"),
    # --- Page interaction, input, emulation & virtual clipboard (16 tools) ---
    ToolSpec("browser_click_ref", "mutating", batch_allowed=True, summary="Click a DOM ref handle via CDP mouse events"),
    ToolSpec("browser_click_at", "mutating", batch_allowed=True, summary="Click normalized or CSS viewport coordinates"),
    ToolSpec("browser_press_and_hold", "mutating", batch_allowed=True, summary="Press and hold mouse button on a ref or coordinate for hold_ms"),
    ToolSpec("browser_hover", "mutating", batch_allowed=True, summary="Hover a ref or coordinate to reveal menus/tooltips"),
    ToolSpec("browser_drag", "mutating", batch_allowed=True, summary="Drag between refs or coordinates"),
    ToolSpec("browser_type_text", "mutating", batch_allowed=True, summary="Type Unicode text via CDP (hard password block)"),
    ToolSpec("browser_form_input", "mutating", batch_allowed=True, summary="Fill multiple React/Vue/HTML form fields cleanly"),
    ToolSpec("browser_press_key", "mutating", batch_allowed=True, summary="Dispatch CDP keyboard chords with modifiers/repeat"),
    ToolSpec("browser_select_option", "mutating", batch_allowed=True, summary="Select option in a <select> dropdown"),
    ToolSpec("browser_scroll", "mutating", batch_allowed=True, summary="Scroll viewport, container, or ref into view"),
    ToolSpec("browser_handle_dialog", "mutating", batch_allowed=True, summary="Accept or dismiss JS alert/confirm/prompt dialogs"),
    ToolSpec("browser_resize_viewport", "mutating", summary="Emulate custom viewport dimensions or mobile"),
    ToolSpec("browser_emulate", "mutating", url_exempt=False, batch_allowed=False, hub_local=False, idempotent=False, summary="Emulate color scheme, reduced motion, network throttling, timezone, locale, or geolocation"),
    ToolSpec("browser_clipboard", "mutating", url_exempt=True, batch_allowed=True, hub_local=False, idempotent=False, summary="Read, write, or clear the isolated virtual agent clipboard without touching OS clipboard"),
    ToolSpec("browser_upload_file", "mutating", summary="Attach validated local file(s) to <input type=file>"),
    ToolSpec("browser_upload_image", "mutating", summary="Capture tab screenshot and inject into upload/dropzone"),
    # --- Composite, recording, WebMCP, user context & opt-in JS (5 tools) ---
    ToolSpec("browser_batch", "mutating", hub_local=True, summary="Execute sequential browser actions with per-step policy checks"),
    ToolSpec("browser_recording", "mutating", url_exempt=True, hub_local=True, summary="Record annotated local GIF89a session replay"),
    ToolSpec("browser_evaluate_js", "mutating", summary="Evaluate JS in page when explicitly opted in"),
    ToolSpec("browser_page_tools", "mutating", batch_allowed=False, summary="Discover or invoke page-registered WebMCP tools via document.modelContext"),
    ToolSpec("browser_user_context", "mutating", url_exempt=True, batch_allowed=False, idempotent=False, summary="Read bookmarks/history/sessions/top_sites or undoably organize bookmarks/tabs"),
)

TOOL_REGISTRY: dict[str, ToolSpec] = {spec.name: spec for spec in _SPECS}

READ_ONLY_TOOLS: frozenset[str] = frozenset(
    name for name, spec in TOOL_REGISTRY.items() if spec.risk == "read_only"
)
MUTATING_TOOLS: frozenset[str] = frozenset(
    name for name, spec in TOOL_REGISTRY.items() if spec.risk == "mutating"
)
ALL_BROWSER_TOOLS: frozenset[str] = READ_ONLY_TOOLS | MUTATING_TOOLS
URL_EXEMPT_TOOLS: frozenset[str] = frozenset(
    name for name, spec in TOOL_REGISTRY.items() if spec.url_exempt
)
BATCH_ALLOWED_TOOLS: frozenset[str] = frozenset(
    name for name, spec in TOOL_REGISTRY.items() if spec.batch_allowed
)
HUB_LOCAL_TOOLS: frozenset[str] = frozenset(
    name for name, spec in TOOL_REGISTRY.items() if spec.hub_local
)

# T1: list limits. A longer list is refused up front with an error naming the limit; it is never
# silently cut (the MCP schema carries the same limits as maxItems).
MAX_BATCH_ACTIONS = 12
MAX_FORM_FIELDS = 30
MAX_RUN_SCRIPT_CODE_CHARS = 16_000


def is_strict_int(val: Any) -> bool:
    """Return True only for genuine integers (rejecting booleans)."""
    return isinstance(val, int) and not isinstance(val, bool)


def clamp_int(val: Any, lo: int, hi: int, default: int) -> int:
    if isinstance(val, bool):
        return default
    try:
        return max(lo, min(int(val), hi))
    except (TypeError, ValueError):
        return default


def clamp_float(val: Any, lo: float, hi: float, default: float) -> float:
    if isinstance(val, bool):
        return default
    try:
        num = float(val)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(num):
        return default
    return max(lo, min(num, hi))


# browser_resize_viewport limits (L3). The same numbers bound the MCP input schema (hub/mcp_server.py),
# clamp_tool_args below, and VIEWPORT_LIMITS in extension/lib/cdp.js (tests/test_screen_fixes.py keeps
# the three in step).
VIEWPORT_WIDTH_RANGE: tuple[int, int] = (240, 3840)
VIEWPORT_HEIGHT_RANGE: tuple[int, int] = (240, 2160)
VIEWPORT_SCALE_RANGE: tuple[float, float] = (1.0, 3.0)


def is_tool_call_idempotent(tool: str, args: dict[str, Any] | None = None) -> bool:
    """Return True if retrying a failed IPC call cannot cause duplicate side effects."""
    spec = TOOL_REGISTRY.get(tool)
    if not spec or not spec.idempotent:
        return False
    if tool in ("browser_read_console", "browser_read_network") and bool((args or {}).get("clear")):
        return False
    return True


def clamp_tool_args(tool: str, raw_args: dict[str, Any]) -> dict[str, Any]:
    """Enforce central parameter bounds regardless of caller (MCP, browser_batch, or raw IPC)."""
    args = dict(raw_args) if isinstance(raw_args, dict) else {}
    if tool == "browser_press_key" and "repeat" in args:
        args["repeat"] = clamp_int(args["repeat"], 1, 50, 1)
    elif tool == "browser_drag" and "steps" in args:
        args["steps"] = clamp_int(args["steps"], 2, 40, 12)
    elif tool in ("browser_click_ref", "browser_click_at"):
        if "click_count" in args:
            args["click_count"] = clamp_int(args["click_count"], 1, 3, 1)
        if "hold_ms" in args:
            args["hold_ms"] = clamp_int(args["hold_ms"], 0, 15_000, 0)
    elif tool == "browser_press_and_hold":
        args["hold_ms"] = clamp_int(args.get("hold_ms"), 100, 15_000, 1500)
    elif tool == "browser_read_page":
        if "max_nodes" in args:
            args["max_nodes"] = clamp_int(args["max_nodes"], 10, 600, 180)
        if "depth" in args:
            args["depth"] = clamp_int(args["depth"], 1, 30, 12)
    elif tool == "browser_get_page_text":
        if "max_chars" in args:
            args["max_chars"] = clamp_int(args["max_chars"], 500, 36_000, 8_000)
        if "offset" in args:
            args["offset"] = clamp_int(args["offset"], 0, 500_000, 0)
        if "query" in args and args["query"] is not None:
            args["query"] = (args["query"] if isinstance(args["query"], str) else str(args["query"]))[:200]
    elif tool == "browser_take_screenshot":
        if "detail" in args:
            raw_detail = args["detail"]
            if raw_detail is None:
                args["detail"] = None
            elif isinstance(raw_detail, str) and raw_detail.strip().lower() in ("low", "medium", "high"):
                args["detail"] = raw_detail.strip().lower()
            else:
                args["detail"] = "medium"
    elif tool == "browser_form_input" and isinstance(args.get("fields"), list):
        args["fields"] = args["fields"][:30]
    elif tool == "browser_wait":
        if "ms" in args:
            args["ms"] = clamp_int(args["ms"], 0, 15_000, 800)
        if "timeout_ms" in args:
            args["timeout_ms"] = clamp_int(args["timeout_ms"], 200, 30_000, 10_000)
    elif tool == "browser_scroll" and "pages" in args and args["pages"] is not None:
        if not isinstance(args["pages"], bool):
            try:
                args["pages"] = max(-10.0, min(float(args["pages"]), 10.0))
            except (TypeError, ValueError):
                args["pages"] = None
    elif tool == "browser_read_console" and "limit" in args:
        args["limit"] = clamp_int(args["limit"], 1, 200, 50)
    elif tool == "browser_read_network" and "limit" in args:
        args["limit"] = clamp_int(args["limit"], 1, 200, 25)
    elif tool == "browser_resize_viewport":
        if "width" in args:
            args["width"] = clamp_int(args["width"], *VIEWPORT_WIDTH_RANGE, 1280)
        if "height" in args:
            args["height"] = clamp_int(args["height"], *VIEWPORT_HEIGHT_RANGE, 800)
        if "device_scale_factor" in args:
            args["device_scale_factor"] = clamp_float(args["device_scale_factor"], *VIEWPORT_SCALE_RANGE, 1.0)
    elif tool == "browser_get_selection" and "max_chars" in args:
        args["max_chars"] = clamp_int(args["max_chars"], 200, 24_000, 16_000)
    elif tool == "browser_downloads":
        if "limit" in args:
            args["limit"] = clamp_int(args["limit"], 1, 50, 20)
        if "timeout_ms" in args:
            args["timeout_ms"] = clamp_int(args["timeout_ms"], 500, 60_000, 15_000)
    elif tool == "browser_find_text" and "max_matches" in args:
        args["max_matches"] = clamp_int(args["max_matches"], 1, 50, 20)
    elif tool == "browser_emulate":
        if "latitude" in args and args["latitude"] is not None:
            args["latitude"] = clamp_float(args["latitude"], -90.0, 90.0, 0.0)
        if "longitude" in args and args["longitude"] is not None:
            args["longitude"] = clamp_float(args["longitude"], -180.0, 180.0, 0.0)
        if "accuracy" in args and args["accuracy"] is not None:
            args["accuracy"] = clamp_float(args["accuracy"], 1.0, 100_000.0, 50.0)
    elif tool == "browser_extract_structured":
        if "max_items" in args:
            args["max_items"] = clamp_int(args["max_items"], 1, 500, 200)
        if "max_chars" in args:
            args["max_chars"] = clamp_int(args["max_chars"], 500, 36_000, 24_000)
    elif tool == "browser_run_script":
        args["timeout_ms"] = clamp_int(args.get("timeout_ms"), 500, 15_000, 8_000)
    elif tool == "browser_user_context":
        args["limit"] = clamp_int(args.get("limit"), 1, 100, 25)
    return args
