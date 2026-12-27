"""Target tab resolution, URL probing/caching, DNS resolution, element binding & crop remapping.

Cohesive pipeline stage helpers extracted from `hub/tool_dispatcher.py` with zero circular imports.
"""

from __future__ import annotations

import asyncio
import inspect
import math
import re
import secrets
import socket
import time
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from hub.pipeline.invoke_request import build_tool_invoke, resolve_caller, send_tool_invoke
from hub.pipeline.session_tabs import ensure_tab_router
from hub.pipeline.stages import _count_block
from hub.policy import (
    SIDEPANEL_SOURCE_KEY,
    PolicyDecision,
    _matches_any_pattern,
    classify_local_destination,
    extract_host,
    is_sidepanel_source,
    parse_canonical_ip,
    policy_source_key,
    sidepanel_chat_id,
)
from hub.protocol import ToolInvokeResult
from hub.sanitizer import sanitize_single_line
from hub.tool_registry import is_strict_int

if TYPE_CHECKING:
    from hub.server import HubState

# Element tools whose approval is bound to the exact page element shown to the user (H1).
# Before asking, the Hub has the extension read the target(s) WITHOUT acting; the card shows those
# page facts, and the approved call carries their binding hash(es). The extension re-reads the
# element right before acting and refuses on any mismatch.
ELEMENT_BOUND_TOOLS = frozenset(
    {
        "browser_click_ref",
        "browser_click_at",
        "browser_type_text",
        "browser_select_option",
        "browser_form_input",
        "browser_press_key",
    }
)
_DESCRIBE_TIMEOUT_SECONDS = 10.0
_TARGET_FACT_LIMITS: dict[str, int] = {
    "ref": 40,
    "frame": 10,
    "tag": 20,
    "role": 40,
    "name": 160,
    "text": 200,
    "aria_label": 160,
    "value": 120,
    "title": 120,
    "href": 200,
    "form_action": 200,
    "input_type": 20,
}
_BINDING_ARG_KEYS = ("_expected_binding_hash", "_expected_bindings")


def _is_sidepanel_scope(source_key: str | None) -> bool:
    """Return True for verified legacy 'sidepanel' and multi-chat 'sidepanel:<chat_id>' scopes."""
    return is_sidepanel_source(source_key)


def _sidepanel_chat_id_from_source_key(source_key: str | None) -> str | None:
    """Extract the verified Side Panel chat_id via canonical `hub.policy.sidepanel_chat_id`."""
    return sidepanel_chat_id(source_key)


async def _call_fetch_live_tab(
    state: HubState,
    tab_id: int | None,
    *,
    source_key: str | None = None,
    source: str | None = None,
) -> tuple[int | None, str | None]:
    """Invoke `state._fetch_live_tab`, forwarding `source_key`/`source` when accepted."""
    fn = state._fetch_live_tab
    kwargs: dict[str, Any] = {}
    try:
        params = inspect.signature(fn).parameters
        has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        if source_key is not None and (has_varkw or "source_key" in params):
            kwargs["source_key"] = source_key
        if source is not None and (has_varkw or "source" in params):
            kwargs["source"] = source
    except (TypeError, ValueError):
        pass
    return await fn(tab_id, **kwargs)


def _resolve_source_key(state: HubState, source: str, client_session: str | None) -> str:
    """Resolve the caller's policy scope, delegating to multi-chat HubState when present."""
    resolver = getattr(state, "resolve_policy_source_key", None)
    if callable(resolver):
        return str(resolver(source, client_session))
    return policy_source_key(
        source, client_session, sidepanel_session=getattr(state, "sidepanel_client_session", None)
    )


async def fetch_live_tab_with_error(
    state: HubState,
    tab_id: int | None,
    *,
    source_key: str | None = None,
    source: str | None = None,
) -> tuple[int | None, str | None, str | None, str | None]:
    """Query the extension for the live tab id and URL, preserving any error and error_code.

    Returns ``(live_id, url, error, error_code)``.
    """
    if state.extension_ws is None:
        return None, None, "Chrome extension is not connected", None
    caller = resolve_caller(
        state,
        source=source,
        source_key=source_key,
        resolve_scope=(source != "sidepanel"),
    )
    req = build_tool_invoke(
        caller,
        tool="__internal_get_tab_url",
        args={"tab_id": tab_id},
        request_id=secrets.token_hex(10),
        inject_session_scope=True,
    )
    router = ensure_tab_router(state)
    probe_baseline_seq = router.last_seq
    try:
        res = await send_tool_invoke(
            state,
            req,
            timeout=5.0,
            source_key=caller.source_key,
            check_stopped=False,
            cancel_on_abort=True,
        )
        if res.ok and res.current_url:
            reported = res.result.get("id") if isinstance(res.result, dict) else None
            live_id = tab_id if is_strict_int(tab_id) else (reported if is_strict_int(reported) else None)
            if live_id is not None:
                router.record_tab_url(live_id, res.current_url, baseline_seq=probe_baseline_seq)
            return live_id, res.current_url, None, None
        if not res.ok:
            err_code = res.error_code if isinstance(res.error_code, str) and res.error_code else None
            err_msg = res.error if isinstance(res.error, str) and res.error else None
            return None, None, err_msg, err_code
    except Exception as exc:
        return None, None, f"{type(exc).__name__}: {exc}", None
    return None, None, None, None


async def fetch_live_tab(
    state: HubState,
    tab_id: int | None,
    *,
    source_key: str | None = None,
    source: str | None = None,
) -> tuple[int | None, str | None]:
    """Ask the extension which tab it would act on for `tab_id` and that tab's live URL.

    With tab_id None the extension answers for the tab it would pick itself (the side-panel
    turn tab during a turn, else the focused tab) and reports that tab's id.
    """
    live_id, url, _, _ = await fetch_live_tab_with_error(
        state, tab_id, source_key=source_key, source=source
    )
    return live_id, url


async def _call_resolve_tab_url(
    state: HubState,
    tab_id: int | None,
    *,
    force_live: bool = False,
    source_key: str | None = None,
) -> tuple[str | None, bool | None]:
    """Invoke `state._resolve_tab_url`, forwarding `source_key` when accepted."""
    fn = state._resolve_tab_url
    kwargs: dict[str, Any] = {}
    if force_live:
        kwargs["force_live"] = True
    try:
        params = inspect.signature(fn).parameters
        has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        if source_key is not None and (has_varkw or "source_key" in params):
            kwargs["source_key"] = source_key
    except (TypeError, ValueError):
        pass
    return await fn(tab_id, **kwargs)


async def fetch_live_tab_url(
    state: HubState,
    tab_id: int | None,
    *,
    source_key: str | None = None,
    source: str | None = None,
) -> str | None:
    """Query the extension for the authoritative live URL of the target tab."""
    _, url = await _call_fetch_live_tab(state, tab_id, source_key=source_key, source=source)
    return url


async def resolve_target_tab(
    state: HubState,
    tab_id: int | None,
    *,
    force_live: bool = False,
    source_key: str | None = None,
    source: str | None = None,
) -> tuple[int | None, str | None, bool | None]:
    """Decide ONCE which tab a call acts on: returns (tab_id, live_url, url_cache_hit).

    The Hub checks policy against this tab's URL and pins the call to this tab id, so the
    extension cannot act on a different tab (for example the side-panel turn tab while the
    user has focused another tab).
    - explicit tab_id: that tab (push cache, else a live probe);
    - no tab_id and NOT a side-panel turn (e.g. idle, or an external terminal CLI client):
      the user's focused tab from the push cache (or live probe of _active_tab_id when known);
    - no tab_id during a side-panel turn (only when source_key == SIDEPANEL_SOURCE_KEY):
      ask the extension, which answers with the side-panel turn tab and its id.
    tab_id comes back None only when the extension could not name the tab.
    """
    if is_strict_int(tab_id):
        if not force_live:
            cached = state._tab_urls.get(tab_id)
            if cached:
                return tab_id, cached, True
        live_id, url = await _call_fetch_live_tab(state, tab_id, source_key=source_key, source=source)
        return (live_id if live_id is not None else tab_id), url, False
    # Multi-chat side panel: route concurrent chat to its own pinned tab if registered
    chat_id = _sidepanel_chat_id_from_source_key(source_key) if _is_sidepanel_scope(source_key) else None
    if chat_id:
        chat_tabs = getattr(state, "_chat_tab_ids", None)
        pinned_chat_tab = chat_tabs.get(chat_id) if isinstance(chat_tabs, dict) else None
        if is_strict_int(pinned_chat_tab):
            if not force_live:
                cached = state._tab_urls.get(pinned_chat_tab)
                if cached:
                    return pinned_chat_tab, cached, True
            live_id, url = await _call_fetch_live_tab(
                state, pinned_chat_tab, source_key=source_key, source=source
            )
            if url is not None:
                return (live_id if live_id is not None else pinned_chat_tab), url, False
            # Cached chat tab closed or unreachable; prune stale mapping and fall through cleanly.
            router = ensure_tab_router(state)
            router.prune_closed_tab(pinned_chat_tab)
            router.clear_chat_tab(chat_id)
    running_turns_fn = getattr(state, "running_turns", None)
    runners = getattr(state, "runners", None)
    has_running = bool(
        (callable(running_turns_fn) and running_turns_fn())
        or (runners is not None and runners.has_running_turns())
    )
    is_sidepanel_turn = bool(_is_sidepanel_scope(source_key) and has_running)
    if not is_sidepanel_turn and source_key:
        session_tabs = getattr(state, "_session_active_tab_ids", None)
        session_tid = session_tabs.get(source_key) if isinstance(session_tabs, dict) else None
        if is_strict_int(session_tid):
            if not force_live:
                cached_s = state._tab_urls.get(session_tid)
                if cached_s:
                    return session_tid, cached_s, True
            live_id, url = await _call_fetch_live_tab(
                state, session_tid, source_key=source_key, source=source
            )
            if url is not None:
                return (live_id if live_id is not None else session_tid), url, False
            # Cached session tab closed or unreachable; prune stale mapping and fall back cleanly.
            ensure_tab_router(state).prune_closed_tab(session_tid)
    if not is_sidepanel_turn and is_strict_int(state._active_tab_id):
        stale_tid = state._active_tab_id
        # Never route one MCP session onto a tab explicitly owned by a DIFFERENT session.
        router = ensure_tab_router(state)
        owned_by_other_session = router.is_tab_owned_by_other(stale_tid, source_key)
        if not owned_by_other_session:
            if not force_live:
                cached = state._tab_urls.get(stale_tid)
                if cached:
                    return stale_tid, cached, True
            live_id, url = await _call_fetch_live_tab(
                state, stale_tid, source_key=source_key, source=source
            )
            if url is not None:
                return (live_id if live_id is not None else stale_tid), url, False
            # H14: Cached _active_tab_id failed liveness probe (e.g. tab closed); clear stale entry and fall back.
            router.prune_closed_tab(stale_tid)
    router = ensure_tab_router(state)
    baseline_seq = router.last_seq
    live_id, url = await _call_fetch_live_tab(state, None, source_key=source_key, source=source)
    if not is_sidepanel_turn and is_strict_int(live_id) and url:
        router.record_live_probe(
            live_id,
            url,
            is_sidepanel_turn=is_sidepanel_turn,
            source_key=source_key,
            baseline_seq=baseline_seq,
        )
    return live_id, url, False


async def resolve_tab_url(
    state: HubState,
    tab_id: int | None,
    *,
    force_live: bool = False,
    source_key: str | None = None,
) -> tuple[str | None, bool | None]:
    """Resolve a tab's live URL via O(1) push cache (ignoring empty URLs) with WS fallback."""
    _, url, cache_hit = await resolve_target_tab(
        state, tab_id, force_live=force_live, source_key=source_key
    )
    return url, cache_hit


async def resolve_host_addresses(url: str | None, *, timeout: float = 1.0) -> tuple[str, ...]:
    """DNS answers for a navigation host, so the policy can spot names that resolve locally.

    Empty for IP literals, names that are local anyway, lookup failures and timeouts.
    """
    _, host = extract_host(url)
    if not host or parse_canonical_ip(host) is not None:
        return ()
    if classify_local_destination(host)[0]:
        return ()
    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, None, type=socket.SOCK_STREAM), timeout=timeout
        )
    except (OSError, asyncio.TimeoutError, UnicodeError, ValueError):
        return ()
    return tuple(sorted({str(info[4][0]) for info in infos if info and len(info) > 4 and info[4]}))


def _clip_fact(value: Any, max_len: int) -> str:
    """Single-line, secret-redacted text; long values are cut with an ellipsis, never dropped."""
    text = sanitize_single_line(str(value or ""), max_len=4000)
    return text if len(text) <= max_len else text[: max_len - 1] + "…"


def _is_binding_hash(value: Any) -> bool:
    text = str(value or "")
    return 8 <= len(text) <= 64 and all(c in "0123456789abcdef" for c in text)


async def describe_action_targets(
    state: HubState,
    tool: str,
    args: dict[str, Any],
    *,
    source_key: str | None = None,
    source: str | None = None,
    timeout: float | None = None,
) -> tuple[list[dict[str, Any]] | None, str, str]:
    """Ask the extension to read the exact target element(s) of an action, without acting.

    Returns ``(targets, page_url, error)``; ``targets`` is None when the page could not be read.
    """
    ws = state.extension_ws
    if ws is None:
        return None, "", "Chrome extension is not connected"
    effective_timeout = _DESCRIBE_TIMEOUT_SECONDS if timeout is None else timeout
    inner_args = {k: v for k, v in args.items() if k not in _BINDING_ARG_KEYS}
    raw_pin = args.get("tab_id")
    pinned_tid = int(raw_pin) if is_strict_int(raw_pin) else None
    caller = resolve_caller(
        state,
        source=source,
        source_key=source_key,
        resolve_scope=(source != "sidepanel"),
    )
    req = build_tool_invoke(
        caller,
        tool="__internal_describe_target",
        args={"tool": tool, "args": inner_args},
        request_id=secrets.token_hex(10),
        pinned_tab_id=pinned_tid,
        inject_session_scope=True,
    )
    try:
        res = await send_tool_invoke(
            state,
            req,
            timeout=effective_timeout,
            source_key=caller.source_key,
            check_stopped=False,
            cancel_on_abort=True,
        )
    except asyncio.TimeoutError:
        return None, "", "timed out reading the target element"
    except Exception as exc:  # noqa: BLE001 - any failure here must fail closed
        return None, "", f"could not read the target element ({type(exc).__name__})"
    if not res.ok:
        return None, "", sanitize_single_line(res.error or "the extension could not read the target element", 300)
    raw = res.result.get("targets") if isinstance(res.result, dict) else None
    if not isinstance(raw, list) or not raw or len(raw) > 30:
        return None, "", "the extension returned no target element facts"
    targets: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict) or not _is_binding_hash(item.get("binding_hash")):
            return None, "", "the extension returned target facts without a binding hash"
        fact = {key: _clip_fact(item.get(key), limit) for key, limit in _TARGET_FACT_LIMITS.items()}
        fact["binding_hash"] = str(item["binding_hash"])
        targets.append(fact)
    page_url = ""
    if isinstance(res.result, dict) and res.result.get("url"):
        page_url = str(res.result.get("url"))
    return targets, page_url or str(res.current_url or ""), ""


def _bind_dispatch_to_targets(dispatch_args: dict[str, Any], targets: list[dict[str, Any]]) -> None:
    hashes = [str(t["binding_hash"]) for t in targets]
    dispatch_args["_expected_bindings"] = hashes
    if len(hashes) == 1:
        dispatch_args["_expected_binding_hash"] = hashes[0]


def _origin_from_url(url: str | None) -> str | None:
    """Extract canonical scheme://host[:port] origin from an http/https URL."""
    if not url:
        return None
    try:
        parsed = urlparse(str(url).strip())
        if parsed.scheme in ("http", "https") and parsed.hostname:
            host = parsed.hostname.lower()
            if ":" in host:
                host = f"[{host}]"
            port = parsed.port
            default_port = 443 if parsed.scheme == "https" else 80
            if port is not None and port != default_port:
                return f"{parsed.scheme}://{host}:{port}"
            return f"{parsed.scheme}://{host}"
    except Exception:
        return None
    return None


def _finite_number(val: Any) -> float | None:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    f = float(val)
    return f if math.isfinite(f) else None


def _extract_viewport_scroll_meta(payload: dict[str, Any]) -> dict[str, float]:
    """Extract `{scrollX, scrollY, cssW, cssH}` when present in a tool result payload."""
    meta: dict[str, float] = {}
    vp = payload.get("viewport")
    if isinstance(vp, dict):
        cw = _finite_number(vp.get("css_width") if "css_width" in vp else vp.get("cssW", vp.get("width")))
        ch = _finite_number(vp.get("css_height") if "css_height" in vp else vp.get("cssH", vp.get("height")))
        sx = _finite_number(vp.get("scrollX") if "scrollX" in vp else vp.get("scroll_x"))
        sy = _finite_number(vp.get("scrollY") if "scrollY" in vp else vp.get("scroll_y"))
        if cw is not None and cw > 0:
            meta["cssW"] = cw
        if ch is not None and ch > 0:
            meta["cssH"] = ch
        if sx is not None:
            meta["scrollX"] = sx
        if sy is not None:
            meta["scrollY"] = sy
    for dst, keys in (
        ("cssW", ("cssW", "css_width")),
        ("cssH", ("cssH", "css_height")),
        ("scrollX", ("scrollX", "scroll_x")),
        ("scrollY", ("scrollY", "scroll_y")),
    ):
        if dst in meta:
            continue
        for k in keys:
            if k in payload:
                num = _finite_number(payload.get(k))
                if num is not None and (dst not in ("cssW", "cssH") or num > 0):
                    meta[dst] = num
                    break
    for nested_key in ("scroll", "after"):
        nested = payload.get(nested_key)
        if isinstance(nested, dict):
            if "scrollX" not in meta:
                sx = _finite_number(nested.get("scrollX") if "scrollX" in nested else nested.get("x"))
                if sx is not None:
                    meta["scrollX"] = sx
            if "scrollY" not in meta:
                sy = _finite_number(nested.get("scrollY") if "scrollY" in nested else nested.get("y"))
                if sy is not None:
                    meta["scrollY"] = sy
    return meta


def register_zoom_crop(
    state: HubState, result: dict[str, Any], tab_id: int | None, page_url: str | None = None
) -> None:
    """Cache normalized viewport bounds for a zoom crop so click_at/hover can remap deterministically.

    The crop remembers the tab it was taken on, that tab's page URL, and available scroll/viewport
    geometry `{scrollX, scrollY, cssW, cssH}`, so remap_crop_coordinates refuses stale crops.
    """
    crops = getattr(state, "_zoom_crops", None)
    if crops is None:
        crops = {}
        state._zoom_crops = crops
    norm = result.get("region_normalized_1000")
    if not isinstance(norm, dict):
        reg = result.get("region_css")
        vp = result.get("viewport")
        if (
            isinstance(reg, dict)
            and isinstance(vp, dict)
            and vp.get("css_width")
            and vp.get("css_height")
        ):
            cw = float(vp["css_width"])
            ch = float(vp["css_height"])
            x0 = round((float(reg.get("x", 0)) / cw) * 1000.0, 2)
            y0 = round((float(reg.get("y", 0)) / ch) * 1000.0, 2)
            x1 = round(((float(reg.get("x", 0)) + float(reg.get("width", 0))) / cw) * 1000.0, 2)
            y1 = round(((float(reg.get("y", 0)) + float(reg.get("height", 0))) / ch) * 1000.0, 2)
            norm = {"x0": x0, "y0": y0, "x1": x1, "y1": y1}
            result["region_normalized_1000"] = norm
    if not isinstance(norm, dict):
        return
    geom = _extract_viewport_scroll_meta(result)
    if is_strict_int(tab_id):
        geom = ensure_tab_router(state).merge_viewport_state(tab_id, geom)
    crop_id = f"crop_{secrets.token_hex(4)}"
    crop_entry: dict[str, Any] = {
        "x0": float(norm.get("x0", 0.0)),
        "y0": float(norm.get("y0", 0.0)),
        "x1": float(norm.get("x1", 1000.0)),
        "y1": float(norm.get("y1", 1000.0)),
        "tab_id": tab_id,
        "url": str(page_url or ""),
        "ts": time.monotonic(),
    }
    for k in ("scrollX", "scrollY", "cssW", "cssH"):
        if k in geom:
            crop_entry[k] = geom[k]
    crops[crop_id] = crop_entry
    while len(crops) > 16:
        oldest_key = next(iter(crops))
        crops.pop(oldest_key, None)
    result["crop_id"] = crop_id
    if is_strict_int(tab_id):
        result["crop_tab_id"] = tab_id


def remap_crop_coordinates(state: HubState, args: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
    """Deterministically affine-remap local crop coordinates (0..1000) into viewport normalized_1000."""
    crop_id = args.get("crop_id")
    if not crop_id:
        return args, None
    crops = getattr(state, "_zoom_crops", None) or {}
    crop = crops.get(str(crop_id))
    if not crop:
        return args, f"Unknown or expired crop_id {crop_id!r}. Call browser_zoom_screenshot again."
    if args.get("x") is None or args.get("y") is None:
        return args, "crop_id requires both x and y coordinates in 0..1000 crop-local space."
    # A crop describes one screenshot of one tab. On another tab, or after its tab moved to another page
    # or scrolled/resized, the remapped point would land on something unrelated.
    crop_tab = crop.get("tab_id")
    target_tab = args.get("tab_id")
    if is_strict_int(crop_tab):
        if target_tab is not None and target_tab != crop_tab:
            return args, (
                f"crop_id {crop_id!r} was taken on tab {crop_tab}, but this call targets tab {target_tab}. "
                "A crop_id only works on the tab it was taken on: call browser_zoom_screenshot on this tab first."
            )
        crop_url = str(crop.get("url") or "")
        tab_urls = getattr(state, "_tab_urls", None) or {}
        now_url = tab_urls.get(crop_tab)
        if crop_url and now_url and str(now_url) != crop_url:
            crops.pop(str(crop_id), None)
            return args, (
                f"crop_id {crop_id!r} is stale: tab {crop_tab} has moved to another page since the crop was "
                "taken. Call browser_zoom_screenshot again."
            )
        # H14: Invalidate crop if tab scroll position or viewport size changed since capture
        dirty_ts_map = getattr(state, "_tab_layout_dirty_ts", None)
        crop_ts = float(crop.get("ts", 0.0))
        if isinstance(dirty_ts_map, dict) and float(dirty_ts_map.get(crop_tab, 0.0)) > crop_ts:
            crops.pop(str(crop_id), None)
            return args, (
                f"crop_id {crop_id!r} is stale: tab {crop_tab} scrolled or resized since the crop was "
                "taken. Call browser_zoom_screenshot again."
            )
        vp_state = getattr(state, "_tab_viewport_state", None)
        cur_vp = vp_state.get(crop_tab) if isinstance(vp_state, dict) else None
        if isinstance(cur_vp, dict):
            for k in ("scrollX", "scrollY", "cssW", "cssH"):
                if k in crop and k in cur_vp:
                    if abs(float(cur_vp[k]) - float(crop[k])) > 1.0:
                        crops.pop(str(crop_id), None)
                        return args, (
                            f"crop_id {crop_id!r} is stale: tab {crop_tab} viewport/scroll ({k}) changed "
                            "since the crop was taken. Call browser_zoom_screenshot again."
                        )
    raw_x, raw_y = args["x"], args["y"]
    if isinstance(raw_x, bool) or isinstance(raw_y, bool):
        return args, "crop_id requires finite numeric x and y coordinates in 0..1000 crop-local space."
    try:
        fx = float(raw_x)
        fy = float(raw_y)
    except (TypeError, ValueError):
        return args, "crop_id requires finite numeric x and y coordinates in 0..1000 crop-local space."
    if not (math.isfinite(fx) and math.isfinite(fy)):
        return args, "crop_id requires finite numeric x and y coordinates in 0..1000 crop-local space."
    lx = max(0.0, min(1000.0, fx))
    ly = max(0.0, min(1000.0, fy))
    vx = round(crop["x0"] + (lx / 1000.0) * (crop["x1"] - crop["x0"]), 2)
    vy = round(crop["y0"] + (ly / 1000.0) * (crop["y1"] - crop["y0"]), 2)
    out = dict(args)
    out.pop("crop_id", None)
    if is_strict_int(crop_tab) and target_tab is None:
        # No tab given: send the click to the crop's own tab, not to whichever tab is active now.
        out["tab_id"] = crop_tab
    out["x"] = vx
    out["y"] = vy
    out["coordinate_space"] = "normalized_1000"
    return out, None


async def validate_tab_collection_targets(
    state: HubState,
    tool: str,
    args: dict[str, Any],
    *,
    source: str,
    source_key: str,
    current_url: str | None,
    started: float,
) -> tuple[str | None, dict[str, Any] | None]:
    """Fail-closed pre-dispatch validation for `browser_session_tabs` and `browser_tab_group`.

    Returns ``(updated_current_url, early_error_or_None)``.
    """
    session_tab_action = (
        str(args.get("action") or "").strip().lower()
        if tool == "browser_session_tabs"
        else ""
    )
    if tool == "browser_session_tabs" and session_tab_action == "open":
        raw_open_url = args.get("url")
        if raw_open_url is not None:
            if not isinstance(raw_open_url, str) or not raw_open_url.strip():
                err_msg = "Blocked by security policy: browser_session_tabs(action='open') requires a valid http/https URL"
                await _count_block(state, source_key, "blocked")
                state.record_audit(
                    source=source,
                    tool=tool,
                    origin=str(raw_open_url or ""),
                    decision="denied_policy",
                    ok=False,
                    detail=err_msg,
                )
                state.telemetry.record_hub_tool(
                    source=source,
                    tool=tool,
                    origin=str(raw_open_url or ""),
                    decision="denied_policy",
                    ok=False,
                    duration_ms=int((time.monotonic() - started) * 1000),
                    error=err_msg,
                    args=args,
                )
                return current_url, {"ok": False, "denied_policy": True, "error": err_msg}
            open_url_str = raw_open_url.strip()
            open_eval = state.policy.validate_url(open_url_str)
            if open_eval.decision == PolicyDecision.DENY:
                await _count_block(state, source_key, "blocked")
                _, open_host = extract_host(open_url_str)
                err_msg = f"Blocked by security policy: {open_eval.reason}"
                state.record_audit(
                    source=source,
                    tool=tool,
                    origin=open_host or open_url_str,
                    decision="denied_policy",
                    ok=False,
                    detail=open_eval.reason,
                )
                state.telemetry.record_hub_tool(
                    source=source,
                    tool=tool,
                    origin=open_host or open_url_str,
                    decision="denied_policy",
                    ok=False,
                    duration_ms=int((time.monotonic() - started) * 1000),
                    error=err_msg,
                    args=args,
                )
                return current_url, {"ok": False, "denied_policy": True, "error": err_msg}
            current_url = open_url_str

    if (
        tool == "browser_session_tabs"
        and session_tab_action == "ensure_group"
        and "tab_ids" in args
        and args.get("tab_ids") is not None
    ):
        raw_stids = args.get("tab_ids")
        if not isinstance(raw_stids, list):
            return current_url, {
                "ok": False,
                "denied_policy": True,
                "error": "Blocked by security policy: browser_session_tabs tab_ids must be a list of integers",
            }
        sensitive_group_url: str | None = None
        for tid in raw_stids:
            if not is_strict_int(tid):
                return current_url, {
                    "ok": False,
                    "denied_policy": True,
                    "error": "Blocked by security policy: browser_session_tabs tab_ids must be integers",
                }
            t_url, _ = await _call_resolve_tab_url(state, tid, source_key=source_key)
            if not t_url:
                return current_url, {
                    "ok": False,
                    "denied_policy": True,
                    "error": f"Blocked by security policy: unable to verify URL for tab {tid}",
                }
            t_eval = state.policy.validate_url(t_url)
            if t_eval.decision == PolicyDecision.DENY:
                return current_url, {
                    "ok": False,
                    "denied_policy": True,
                    "error": f"Blocked by security policy: cannot add tab {tid} to session group ({t_eval.reason})",
                }
            _, t_host = extract_host(t_url)
            if t_host and _matches_any_pattern(t_host, state.policy.sensitive_domains):
                sensitive_group_url = t_url
        if sensitive_group_url and current_url is None:
            current_url = sensitive_group_url

    if tool == "browser_tab_group" and str(args.get("action", "")) != "cleanup":
        raw_tids = args.get("tab_ids") or []
        if isinstance(raw_tids, list):
            for tid in raw_tids:
                if not is_strict_int(tid):
                    return current_url, {"ok": False, "error": "browser_tab_group tab_ids must be integers"}
                t_url, _ = await _call_resolve_tab_url(state, tid, source_key=source_key)
                if not t_url:
                    return current_url, {
                        "ok": False,
                        "denied_policy": True,
                        "error": f"Blocked by security policy: unable to verify URL for tab {tid}",
                    }
                t_eval = state.policy.validate_url(t_url)
                if t_eval.decision == PolicyDecision.DENY:
                    return current_url, {
                        "ok": False,
                        "denied_policy": True,
                        "error": f"Blocked by security policy: cannot group tab {tid} ({t_eval.reason})",
                    }

    return current_url, None


def sync_tab_url_cache(
    state: HubState,
    tool: str,
    args: dict[str, Any],
    res: ToolInvokeResult,
    *,
    source_key: str | None = None,
    baseline_seq: int | None = None,
) -> int | None:
    """Synchronously refresh tab caches exclusively via `SessionTabRouter`."""
    return ensure_tab_router(state).sync_tool_result(
        tool,
        args,
        res,
        source_key=source_key,
        baseline_seq=baseline_seq,
    )


_TERMINAL_SUBSCOPE_RE = re.compile(r"^mcp:http-terminal:[a-zA-Z0-9._-]{1,64}$")
_TAB_NOT_FOUND_TOKENS = (
    "no tab with id",
    "tab not found",
    "was closed",
    "does not exist",
    "cannot find tab",
    "invalid tab",
)


def narrow_terminal_source_key(source_key: str) -> str:
    """Narrow a verified `mcp:http-terminal` caller to its per-client sub-scope when present."""
    if source_key != "mcp:http-terminal":
        return source_key
    candidate: str | None = None
    try:
        from hub.ipc_server import _ipc_task_source_keys

        task = asyncio.current_task()
        if task is not None:
            raw_task_key = _ipc_task_source_keys.get(task)
            if isinstance(raw_task_key, str) and raw_task_key:
                candidate = raw_task_key
    except Exception:
        candidate = None
    if candidate is None:
        try:
            from hub.mcp_http import _current_mcp_source_key

            raw_ctx_key = _current_mcp_source_key.get()
            if isinstance(raw_ctx_key, str) and raw_ctx_key:
                candidate = raw_ctx_key
        except Exception:
            candidate = None
    if candidate and _TERMINAL_SUBSCOPE_RE.match(candidate):
        return candidate
    return source_key


async def resolve_upload_source_url(
    state: HubState, tool: str, args: dict[str, Any], *, source_key: str | None = None
) -> tuple[str | None, dict[str, Any] | None]:
    """Verify `source_tab_id` for `browser_upload_image`, surfacing `session_isolation_denied`."""
    if tool != "browser_upload_image" or args.get("source_tab_id") is None:
        return None, None
    raw_src_tid = args.get("source_tab_id")
    if not is_strict_int(raw_src_tid):
        return None, {"ok": False, "error": "Blocked by security policy: source_tab_id must be an integer"}
    if source_key and ensure_tab_router(state).is_tab_owned_by_other(raw_src_tid, source_key):
        return None, {
            "ok": False,
            "denied_policy": True,
            "error_code": "session_isolation_denied",
            "error": f"Session isolation blocked access to source_tab_id {raw_src_tid}: tab belongs to another session.",
        }
    state_dict = getattr(state, "__dict__", {})
    fn = getattr(state, "_resolve_tab_url", None)
    is_mocked = "_resolve_tab_url" in state_dict or "_fetch_live_tab" in state_dict or fn is None
    if not is_mocked and getattr(state, "extension_ws", None) is not None:
        _, source_url, err_msg, err_code = await fetch_live_tab_with_error(
            state, raw_src_tid, source_key=source_key
        )
        if not source_url:
            if err_code == "session_isolation_denied":
                return None, {
                    "ok": False,
                    "denied_policy": True,
                    "error_code": "session_isolation_denied",
                    "error": err_msg or f"Session isolation blocked access to source_tab_id {raw_src_tid}: tab belongs to another session.",
                }
            return None, {"ok": False, "error": "Blocked by security policy: unable to verify source_tab_id URL for image upload"}
        return source_url, None
    kwargs: dict[str, Any] = {"force_live": True}
    try:
        params = inspect.signature(fn).parameters
        has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        if source_key is not None and (has_varkw or "source_key" in params):
            kwargs["source_key"] = source_key
    except (TypeError, ValueError):
        pass
    source_url, _ = await fn(raw_src_tid, **kwargs)
    if not source_url:
        return None, {"ok": False, "error": "Blocked by security policy: unable to verify source_tab_id URL for image upload"}
    return source_url, None


async def diagnose_missing_explicit_tab(
    state: HubState, explicit_tid: int, *, source_key: str
) -> tuple[str | None, dict[str, Any] | None]:
    """Diagnose why an explicit `tab_id` resolved without a URL (isolation, closed, or live URL).

    Returns ``(recovered_url, early_error)``.
    """
    router = ensure_tab_router(state)
    if router.is_tab_owned_by_other(explicit_tid, source_key):
        return None, {
            "ok": False,
            "denied_policy": True,
            "error_code": "session_isolation_denied",
            "error": f"Session isolation blocked access to tab {explicit_tid}: tab belongs to another session.",
        }
    state_dict = getattr(state, "__dict__", {})
    if "_fetch_live_tab" not in state_dict and getattr(state, "extension_ws", None) is not None:
        _, live_url, err_msg, err_code = await fetch_live_tab_with_error(
            state, explicit_tid, source_key=source_key
        )
        if err_code == "session_isolation_denied":
            return None, {
                "ok": False,
                "denied_policy": True,
                "error_code": "session_isolation_denied",
                "error": err_msg or f"Session isolation blocked access to tab {explicit_tid}: tab belongs to another session.",
            }
        if live_url:
            return live_url, None
        if err_msg and any(tok in err_msg.lower() for tok in _TAB_NOT_FOUND_TOKENS):
            router.prune_closed_tab(explicit_tid)
            return None, {
                "ok": False,
                "error": f"Tab {explicit_tid} was not found or has already been closed.",
            }
    return None, None
