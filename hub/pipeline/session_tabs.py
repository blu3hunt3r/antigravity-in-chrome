"""Authoritative Hub tab-state cache and per-session routing state.

The Chrome extension is the single source of truth for tab lifecycle and ownership
via ``tab_state_sync`` frames carrying ``(epoch, seq, tabs, tab_owners, active_tab_id,
active_by_window)``. ``SessionTabRouter`` mirrors that state in memory, drops
stale out-of-order frames, prevents in-flight tool results from resurrecting closed
tabs, and centralizes cache invalidation on extension disconnect/supersede/SW restart.
"""

from __future__ import annotations

import math
import time
from typing import Any

from hub.policy import (
    is_external_source_key,
    is_legacy_session_key,
    is_scheduled_source_key,
    is_sidepanel_source,
    sidepanel_chat_id,
)
from hub.protocol import ToolInvokeResult
from hub.tool_registry import is_strict_int

_MAX_CLOSED_TAB_TOMBSTONES = 256


def _finite_number(val: Any) -> float | None:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    f = float(val)
    return f if math.isfinite(f) else None


def _extract_viewport_scroll_meta(result: dict[str, Any]) -> dict[str, float]:
    out: dict[str, float] = {}
    vp = result.get("viewport")
    if isinstance(vp, dict):
        w = _finite_number(vp.get("width", vp.get("css_width")))
        h = _finite_number(vp.get("height", vp.get("css_height")))
        if w is not None and w > 0:
            out["cssW"] = w
        if h is not None and h > 0:
            out["cssH"] = h
        dpr = _finite_number(vp.get("dpr", vp.get("device_pixel_ratio")))
        if dpr is not None and dpr > 0:
            out["dpr"] = dpr
    for src_key, dst_key in (
        ("viewport_width", "cssW"),
        ("viewport_height", "cssH"),
        ("scroll_x", "scrollX"),
        ("scroll_y", "scrollY"),
        ("scrollX", "scrollX"),
        ("scrollY", "scrollY"),
    ):
        v = _finite_number(result.get(src_key))
        if v is not None:
            out[dst_key] = v
    scroll_obj = result.get("scroll")
    if isinstance(scroll_obj, dict):
        sx = _finite_number(scroll_obj.get("x", scroll_obj.get("scroll_x")))
        sy = _finite_number(scroll_obj.get("y", scroll_obj.get("scroll_y")))
        if sx is not None:
            out["scrollX"] = sx
        if sy is not None:
            out["scrollY"] = sy
    return out


def _is_external_owner(owner: str | None) -> bool:
    return is_external_source_key(owner) and not is_scheduled_source_key(owner)


def _sidepanel_chat_id(scope: str | None) -> str | None:
    return sidepanel_chat_id(scope)


class SessionTabRouter:
    """Single owner of Hub-side tab URL, ownership, viewport, and session routing caches.

    All dicts are mutated in place during resets/prunes so any reference held via
    ``HubState`` compatibility properties stays synchronized.
    """

    def __init__(self, *, _bound_stub: Any | None = None) -> None:
        self._bound_stub = _bound_stub
        self.epoch: str | None = None
        self.last_seq: int = 0
        self.tab_urls: dict[int, str] = {}
        self.tab_owners: dict[int, str] = {}
        self._active_tab_id_value: int | None = None
        self.active_by_window: dict[int, int] = {}
        self.chat_tab_ids: dict[str, int] = {}
        self.session_active_tab_ids: dict[str, int] = {}
        self.tab_viewport_state: dict[int, dict[str, Any]] = {}
        self.tab_layout_dirty_ts: dict[int, float] = {}
        self._closed_tab_seqs: dict[int, int] = {}
        self._last_full_replace_seq: int = 0

    @property
    def active_tab_id(self) -> int | None:
        if self._bound_stub is not None and hasattr(self._bound_stub, "_active_tab_id"):
            raw = self._bound_stub._active_tab_id
            return int(raw) if is_strict_int(raw) else None
        return self._active_tab_id_value

    @active_tab_id.setter
    def active_tab_id(self, value: int | None) -> None:
        norm = int(value) if is_strict_int(value) else None
        self._active_tab_id_value = norm
        if self._bound_stub is not None:
            self._bound_stub._active_tab_id = norm

    def pin_chat_tab(self, chat_id: str, tab_id: int) -> None:
        """Bind a Side Panel chat_id to its active/working tab."""
        if chat_id and is_strict_int(tab_id):
            self.chat_tab_ids[chat_id] = int(tab_id)

    def unpin_chat_tab(self, chat_id: str) -> None:
        """Remove a Side Panel chat_id tab binding."""
        if chat_id:
            self.chat_tab_ids.pop(chat_id, None)

    def clear_chat_tab(self, chat_id: str) -> None:
        """Remove a Side Panel chat_id tab binding (alias of ``unpin_chat_tab``)."""
        self.unpin_chat_tab(chat_id)

    def merge_viewport_state(self, tab_id: int, geom: dict[str, float]) -> dict[str, float]:
        """Merge known viewport/scroll geometry for `tab_id` into `geom` and persist updates."""
        out = dict(geom)
        if not is_strict_int(tab_id):
            return out
        tid = int(tab_id)
        known = self.tab_viewport_state.get(tid)
        if isinstance(known, dict):
            for k in ("scrollX", "scrollY", "cssW", "cssH"):
                if k not in out and k in known:
                    out[k] = float(known[k])
        if out:
            self.tab_viewport_state[tid] = {**(known if isinstance(known, dict) else {}), **out}
        return out

    def reset_for_epoch(self, epoch: str | None = None) -> None:
        """Clear all tab caches in place for a new extension connection or SW boot epoch."""
        self.epoch = epoch if isinstance(epoch, str) and epoch else None
        self.last_seq = 0
        self.tab_urls.clear()
        self.tab_owners.clear()
        self.active_tab_id = None
        self.active_by_window.clear()
        self.chat_tab_ids.clear()
        self.session_active_tab_ids.clear()
        self.tab_viewport_state.clear()
        self.tab_layout_dirty_ts.clear()
        self._closed_tab_seqs.clear()
        self._last_full_replace_seq = 0

    def _record_tombstone(self, tab_id: int, seq: int) -> None:
        if seq <= 0:
            seq = max(self.last_seq, 1)
        prev = self._closed_tab_seqs.get(tab_id, 0)
        if seq >= prev:
            self._closed_tab_seqs.pop(tab_id, None)
            self._closed_tab_seqs[tab_id] = seq
        while len(self._closed_tab_seqs) > _MAX_CLOSED_TAB_TOMBSTONES:
            oldest = next(iter(self._closed_tab_seqs))
            self._closed_tab_seqs.pop(oldest, None)

    def prune_closed_tab(self, tab_id: int, *, seq: int | None = None) -> None:
        """Evict a closed tab from every cache and record a tombstone seq."""
        self.tab_urls.pop(tab_id, None)
        self.tab_owners.pop(tab_id, None)
        self.tab_viewport_state.pop(tab_id, None)
        self.tab_layout_dirty_ts.pop(tab_id, None)
        if self.active_tab_id == tab_id:
            self.active_tab_id = None
        for wid in [w for w, tid in self.active_by_window.items() if tid == tab_id]:
            self.active_by_window.pop(wid, None)
        for cid in [c for c, tid in self.chat_tab_ids.items() if tid == tab_id]:
            self.chat_tab_ids.pop(cid, None)
        for sk in [k for k, tid in self.session_active_tab_ids.items() if tid == tab_id]:
            self.session_active_tab_ids.pop(sk, None)
        self._record_tombstone(tab_id, seq if seq is not None else self.last_seq)

    def apply_sync(self, data: dict[str, Any]) -> bool:
        """Apply an authoritative ``tab_state_sync`` payload from the extension.

        Returns ``False`` when a frame is dropped as stale (same epoch, ``seq <= last_seq``).
        Legacy frames without ``epoch``/``seq`` are still accepted for backwards compatibility.
        """
        raw_epoch = data.get("epoch")
        epoch = raw_epoch.strip() if isinstance(raw_epoch, str) and raw_epoch.strip() else None
        raw_seq = data.get("seq")
        seq = int(raw_seq) if is_strict_int(raw_seq) and int(raw_seq) > 0 else None

        if epoch is not None:
            if self.epoch is not None and epoch != self.epoch:
                self.reset_for_epoch(epoch)
            elif self.epoch is None:
                self.epoch = epoch

        if seq is not None:
            if seq <= self.last_seq:
                return False
            self.last_seq = seq

        full_replace = bool(data.get("full_replace"))
        raw_tabs = data.get("tabs")
        if isinstance(raw_tabs, dict):
            prev_ids: set[int] = set()
            seen_live_ids: set[int] = set()
            if full_replace:
                prev_ids = set(self.tab_urls.keys())
                self.tab_urls.clear()
                self.tab_owners.clear()
                self.active_by_window.clear()
                if self.last_seq > 0:
                    self._last_full_replace_seq = self.last_seq
            for k, v in raw_tabs.items():
                try:
                    tid = int(k)
                except (ValueError, TypeError):
                    continue
                if v is None:
                    self.prune_closed_tab(tid, seq=self.last_seq)
                else:
                    seen_live_ids.add(tid)
                    url_str = str(v).strip()
                    if url_str:
                        self.tab_urls[tid] = url_str
                    self._closed_tab_seqs.pop(tid, None)
            if full_replace:
                live_ids = set(self.tab_urls.keys()) | seen_live_ids
                for gone_tid in sorted(prev_ids - live_ids):
                    self._record_tombstone(gone_tid, self.last_seq)
                for sk in [k for k, tid in self.session_active_tab_ids.items() if tid not in live_ids]:
                    self.session_active_tab_ids.pop(sk, None)
                for cid in [c for c, tid in self.chat_tab_ids.items() if tid not in live_ids]:
                    self.chat_tab_ids.pop(cid, None)
                for tid in [t for t in self.tab_viewport_state if t not in live_ids]:
                    self.tab_viewport_state.pop(tid, None)
                for tid in [t for t in self.tab_layout_dirty_ts if t not in live_ids]:
                    self.tab_layout_dirty_ts.pop(tid, None)

        raw_owners = data.get("tab_owners")
        if bool(data.get("tab_owners_full_replace")):
            self.tab_owners.clear()
        if isinstance(raw_owners, dict):
            for k, owner in raw_owners.items():
                try:
                    tid = int(k)
                except (ValueError, TypeError):
                    continue
                if isinstance(owner, str) and owner.strip():
                    if tid in self.tab_urls or tid not in self._closed_tab_seqs:
                        self.tab_owners[tid] = owner.strip()
                else:
                    self.tab_owners.pop(tid, None)

        raw_active_by_win = data.get("active_by_window")
        if isinstance(raw_active_by_win, dict):
            for wk, tv in raw_active_by_win.items():
                try:
                    wid = int(wk)
                except (ValueError, TypeError):
                    continue
                if is_strict_int(tv):
                    self.active_by_window[wid] = int(tv)
                else:
                    self.active_by_window.pop(wid, None)

        if "active_tab_id" in data:
            aid = data.get("active_tab_id")
            self.active_tab_id = int(aid) if is_strict_int(aid) else None

        return True

    def can_record_tab_url(self, tab_id: int, *, baseline_seq: int | None = None) -> bool:
        """Return False if a newer ``tab_state_sync`` closed ``tab_id`` or replaced tab state without it."""
        if (
            baseline_seq is not None
            and self._last_full_replace_seq > 0
            and baseline_seq < self._last_full_replace_seq
            and tab_id not in self.tab_urls
        ):
            return False
        closed_seq = self._closed_tab_seqs.get(tab_id)
        if closed_seq is None:
            return True
        if baseline_seq is not None and closed_seq > baseline_seq:
            return False
        if tab_id not in self.tab_urls:
            return False
        return True

    def record_tab_url(
        self,
        tab_id: int,
        url: str,
        *,
        baseline_seq: int | None = None,
    ) -> bool:
        if not url or not self.can_record_tab_url(tab_id, baseline_seq=baseline_seq):
            return False
        self.tab_urls[tab_id] = url
        return True

    def is_tab_owned_by_other(self, tab_id: int, source_key: str | None) -> bool:
        """Check whether ``tab_id`` belongs to a different isolated session than ``source_key``."""
        if not source_key:
            return False
        caller_is_sidepanel = is_sidepanel_source(source_key)
        caller_chat_id = _sidepanel_chat_id(source_key) if caller_is_sidepanel else None

        owner = self.tab_owners.get(tab_id)
        if owner:
            if is_scheduled_source_key(owner):
                if owner != source_key:
                    return True
            elif is_sidepanel_source(owner):
                if not caller_is_sidepanel:
                    return True
                owner_chat_id = _sidepanel_chat_id(owner)
                if caller_chat_id and owner_chat_id and caller_chat_id != owner_chat_id:
                    return True
            elif is_legacy_session_key(owner):
                if not caller_is_sidepanel:
                    return True
            elif is_external_source_key(owner):
                if owner != source_key:
                    return True

        if any(k != source_key and v == tab_id for k, v in self.session_active_tab_ids.items()):
            return True
        if not caller_is_sidepanel and any(v == tab_id for v in self.chat_tab_ids.values()):
            return True
        if caller_is_sidepanel and caller_chat_id:
            if any(cid != caller_chat_id and tid == tab_id for cid, tid in self.chat_tab_ids.items()):
                return True
        return False

    def record_live_probe(
        self,
        live_id: int,
        url: str,
        *,
        is_sidepanel_turn: bool,
        source_key: str | None,
        baseline_seq: int | None = None,
    ) -> None:
        """Record a live tab probe without letting external MCP probes poison global ``active_tab_id``."""
        if not self.record_tab_url(live_id, url, baseline_seq=baseline_seq):
            return
        if is_sidepanel_turn:
            return
        owner = self.tab_owners.get(live_id)
        if source_key and not is_sidepanel_source(source_key):
            # External MCP/SDK caller: bind its own session slot if it owns the tab (or no one else does)
            if owner == source_key or (owner is None and not self.is_tab_owned_by_other(live_id, source_key)):
                if owner == source_key:
                    self.session_active_tab_ids[source_key] = live_id
            # Never overwrite global active_tab_id with an isolated external session's tab!
            if not _is_external_owner(owner) and self.active_tab_id is None:
                self.active_tab_id = live_id
            return
        if not _is_external_owner(owner):
            self.active_tab_id = live_id

    def sync_tool_result(
        self,
        tool: str,
        args: dict[str, Any],
        res: ToolInvokeResult,
        *,
        source_key: str | None = None,
        baseline_seq: int | None = None,
    ) -> int | None:
        """Synchronously refresh tab caches after a tool call without resurrecting closed tabs."""
        chat_id = _sidepanel_chat_id(source_key)
        is_get_active_tab = tool == "browser_get_active_tab"
        explicit_result_tab_id: int | None = None
        if isinstance(res.result, dict):
            if is_strict_int(res.result.get("tab_id")):
                explicit_result_tab_id = int(res.result["tab_id"])
            elif is_get_active_tab and is_strict_int(res.result.get("id")):
                explicit_result_tab_id = int(res.result["id"])
        explicit_arg_tab_id: int | None = (
            int(args["tab_id"]) if not is_get_active_tab and is_strict_int(args.get("tab_id")) else None
        )
        res_tab_id: int | None = None
        if is_get_active_tab:
            res_tab_id = explicit_result_tab_id
        elif explicit_result_tab_id is not None:
            res_tab_id = explicit_result_tab_id
        elif explicit_arg_tab_id is not None:
            res_tab_id = explicit_arg_tab_id
        elif chat_id and is_strict_int(self.chat_tab_ids.get(chat_id)):
            res_tab_id = int(self.chat_tab_ids[chat_id])
        elif source_key and is_strict_int(self.session_active_tab_ids.get(source_key)):
            res_tab_id = int(self.session_active_tab_ids[source_key])
        elif self.active_tab_id is not None:
            res_tab_id = self.active_tab_id

        tab_alive = res_tab_id is not None and self.can_record_tab_url(
            res_tab_id, baseline_seq=baseline_seq
        )
        if res_tab_id is not None and res.current_url and tab_alive:
            self.tab_urls[res_tab_id] = res.current_url

        if is_get_active_tab or not res.ok:
            return res_tab_id

        if is_strict_int(res_tab_id) and tab_alive and isinstance(res.result, dict):
            geom = _extract_viewport_scroll_meta(res.result)
            if tool == "browser_resize_viewport":
                w = _finite_number(res.result.get("width", args.get("width")))
                h = _finite_number(res.result.get("height", args.get("height")))
                if w is not None and w > 0:
                    geom["cssW"] = w
                if h is not None and h > 0:
                    geom["cssH"] = h
            if geom:
                prev_vp = self.tab_viewport_state.get(res_tab_id)
                self.tab_viewport_state[res_tab_id] = {
                    **(prev_vp if isinstance(prev_vp, dict) else {}),
                    **geom,
                }
            moved_scroll = tool == "browser_scroll" and (
                abs(_finite_number(res.result.get("moved_x")) or 0.0) > 1.0
                or abs(_finite_number(res.result.get("moved_y")) or 0.0) > 1.0
            )
            if moved_scroll or tool == "browser_resize_viewport":
                self.tab_layout_dirty_ts[res_tab_id] = time.monotonic()

        is_external_caller = bool(source_key and not is_sidepanel_source(source_key))
        has_explicit_tab = explicit_result_tab_id is not None or explicit_arg_tab_id is not None
        if tool == "browser_switch_tab" and is_strict_int(res_tab_id) and tab_alive:
            if is_external_caller:
                self.session_active_tab_ids[source_key] = res_tab_id
                if bool(args.get("focus_window")):
                    self.active_tab_id = res_tab_id
            else:
                if chat_id and has_explicit_tab:
                    self.chat_tab_ids[chat_id] = res_tab_id
                self.active_tab_id = res_tab_id
        elif tool == "browser_navigate" and is_strict_int(res_tab_id) and tab_alive:
            if bool(args.get("new_tab")):
                if is_external_caller:
                    self.session_active_tab_ids[source_key] = res_tab_id
                    self.tab_owners[res_tab_id] = source_key
                elif chat_id and has_explicit_tab:
                    self.chat_tab_ids[chat_id] = res_tab_id
                if bool(args.get("active")) or not source_key:
                    self.active_tab_id = res_tab_id
            elif chat_id and has_explicit_tab and self.chat_tab_ids.get(chat_id) != res_tab_id:
                self.chat_tab_ids[chat_id] = res_tab_id
        elif (
            tool == "browser_session_tabs"
            and str(args.get("action") or "").strip().lower() == "open"
            and is_strict_int(res_tab_id)
            and tab_alive
        ):
            if is_external_caller:
                self.session_active_tab_ids[source_key] = res_tab_id
                self.tab_owners[res_tab_id] = source_key
            elif chat_id and has_explicit_tab:
                self.chat_tab_ids[chat_id] = res_tab_id
            if bool(args.get("active")):
                self.active_tab_id = res_tab_id
        elif tool == "browser_close_tab" and isinstance(res.result, dict):
            closed_tid = res.result.get("closed_tab_id")
            if is_strict_int(closed_tid):
                self.prune_closed_tab(int(closed_tid))
        elif tool == "browser_session_tabs" and isinstance(res.result, dict):
            closed_ids = res.result.get("closed_tab_ids")
            if isinstance(closed_ids, list):
                for cid in closed_ids:
                    if is_strict_int(cid):
                        self.prune_closed_tab(int(cid))
        return res_tab_id


def is_extension_policy_block(res: ToolInvokeResult, raw_err: str) -> bool:
    """Return True if an extension failure represents a user/policy denial (never session isolation)."""
    err_code = res.error_code if isinstance(res.error_code, str) and res.error_code else None
    if err_code == "session_isolation_denied":
        return False
    if raw_err.startswith(("Aborted ", "Stopped by user")):
        return False
    if res.denied_by_user or err_code == "policy_blocked":
        return True
    if err_code is not None:
        return False
    low = raw_err.lower()
    return (
        ("extension security policy" in low or "extension policy blocked" in low)
        and "another session" not in low
        and "isolated" not in low
    )


def get_tab_router(state: Any) -> SessionTabRouter | None:
    """Return ``state.tab_router`` when present (None for uninitialized SimpleNamespace stubs)."""
    router = getattr(state, "tab_router", None)
    return router if isinstance(router, SessionTabRouter) else None


def _sync_stub_router_refs(state: Any, router: SessionTabRouter) -> SessionTabRouter:
    """Keep a SimpleNamespace stub's legacy dict attributes aliased to its bound router."""
    attr_map = (
        ("_tab_urls", "tab_urls"),
        ("_tab_owners", "tab_owners"),
        ("_chat_tab_ids", "chat_tab_ids"),
        ("_session_active_tab_ids", "session_active_tab_ids"),
        ("_tab_viewport_state", "tab_viewport_state"),
        ("_tab_layout_dirty_ts", "tab_layout_dirty_ts"),
    )
    for stub_attr, router_attr in attr_map:
        existing = getattr(state, stub_attr, None)
        if isinstance(existing, dict):
            if getattr(router, router_attr) is not existing:
                setattr(router, router_attr, existing)
        else:
            setattr(state, stub_attr, getattr(router, router_attr))
    if not hasattr(state, "_active_tab_id"):
        state._active_tab_id = router._active_tab_id_value
    return router


def ensure_tab_router(state: Any) -> SessionTabRouter:
    """Return the authoritative `SessionTabRouter` for `state`, lazily binding one on test stubs.

    Every tab-cache mutation in the Hub flows through `SessionTabRouter` (no duplicate fallback).
    """
    router = get_tab_router(state)
    if router is not None:
        if router._bound_stub is state:
            return _sync_stub_router_refs(state, router)
        return router
    router = SessionTabRouter(_bound_stub=state)
    _sync_stub_router_refs(state, router)
    try:
        state.tab_router = router
    except Exception:
        pass
    return router


def reset_tab_state(state: Any, epoch: str | None = None) -> None:
    """Reset tab caches on either a real HubState or a minimal SimpleNamespace stub."""
    ensure_tab_router(state).reset_for_epoch(epoch)


def apply_tab_state_sync(state: Any, data: dict[str, Any]) -> bool:
    """Apply ``tab_state_sync`` on either a real HubState or a SimpleNamespace stub."""
    return ensure_tab_router(state).apply_sync(data)
