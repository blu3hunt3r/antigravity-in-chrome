/**
 * ChromeTabGuard — single centralized choke point for every Chrome tab, tab-group,
 * and window mutation across the extension.
 *
 * Enforces:
 *   1. Non-disruptive background defaults: `active: true` and `focused: true` are
 *      stripped/rejected unless `userGesture === true` or an explicit allowlisted
 *      reason is declared (`explicit_switch_tab`, `explicit_navigate_active`,
 *      `explicit_focus_window`, `dialog_dismiss_bounce`).
 *   2. Serialized per-window tab grouping via `state.windowGroupLocks` and
 *      `state.groupingTabIds` so concurrent tools never race Chrome tab-group events.
 *   3. Complete background focus-emulation predicate covering unfocused and
 *      minimized windows (not merely `!tab.active`).
 */

import { isSidepanelScopeKey } from "./scope.js";

const ALLOWED_ACTIVATE_REASONS = new Set([
  "user_gesture",
  "explicit_switch_tab",
  "explicit_navigate_active",
  "dialog_dismiss_bounce",
]);

const ALLOWED_WINDOW_FOCUS_REASONS = new Set([
  "user_gesture",
  "explicit_focus_window",
]);

function canActivateTab({ reason = "", userGesture = false } = {}) {
  return userGesture === true || ALLOWED_ACTIVATE_REASONS.has(reason);
}

function canFocusWindow({ reason = "", userGesture = false } = {}) {
  return userGesture === true || ALLOWED_WINDOW_FOCUS_REASONS.has(reason);
}

/**
 * Resolve a preferred workspace windowId for background tab creation so new tabs
 * stay anchored in their session window instead of popping into the user's active window.
 */
export async function resolvePreferredWindowId(state, scope = null, fallbackWindowId = null) {
  let candidate = typeof fallbackWindowId === "number" ? fallbackWindowId : null;
  const cleanScope = typeof scope === "string" && scope.trim() ? scope.trim() : null;
  const scopeIsExternalOrScheduled = Boolean(cleanScope && !isSidepanelScopeKey(cleanScope));
  if (candidate == null && cleanScope && state?.sessionWorkspaces instanceof Map) {
    const ws = state.sessionWorkspaces.get(cleanScope);
    if (typeof ws?.windowId === "number") candidate = ws.windowId;
  }
  if (!scopeIsExternalOrScheduled && candidate == null && state?.sessionGroups instanceof Map) {
    const sk = state.activeTurnSessionKey || state.sessionKey || null;
    const rec = sk ? state.sessionGroups.get(sk) : null;
    if (typeof rec?.windowId === "number") {
      candidate = rec.windowId;
    } else if (rec?.groupsByWindow && typeof rec.groupsByWindow === "object") {
      const firstWin = Object.keys(rec.groupsByWindow)
        .map((k) => Number(k))
        .find((n) => Number.isInteger(n));
      if (typeof firstWin === "number") candidate = firstWin;
    }
  }
  if (
    !scopeIsExternalOrScheduled &&
    candidate == null &&
    typeof state?.activeTurnTabId === "number" &&
    typeof chrome !== "undefined" &&
    typeof chrome.tabs?.get === "function"
  ) {
    try {
      const t = await chrome.tabs.get(state.activeTurnTabId);
      if (typeof t?.windowId === "number") candidate = t.windowId;
    } catch {}
  }
  if (candidate != null && typeof chrome !== "undefined" && typeof chrome.windows?.get === "function") {
    try {
      const w = await chrome.windows.get(candidate);
      if (w && w.type === "normal") return w.id;
      return null;
    } catch {
      return null;
    }
  }
  return candidate;
}

/**
 * Create a Chrome tab. Defaults to `active: false` and strips `active: true`
 * unless explicitly authorized via `userGesture` or an allowlisted reason.
 */
export async function createTab(props = {}, guardOpts = {}) {
  if (typeof chrome === "undefined" || !chrome.tabs?.create) {
    throw new Error("chrome.tabs.create is unavailable");
  }
  const nextProps = { ...props };
  if (nextProps.active === true) {
    if (!canActivateTab(guardOpts)) {
      nextProps.active = false;
    }
  } else {
    nextProps.active = false;
  }
  if (nextProps.windowId == null) {
    delete nextProps.windowId;
  }
  return await chrome.tabs.create(nextProps);
}

/**
 * Update a Chrome tab. Strips `active: true` unless authorized via `userGesture`
 * or an allowlisted reason.
 */
export async function updateTab(tabId, props = {}, guardOpts = {}) {
  if (typeof chrome === "undefined" || !chrome.tabs?.update) {
    throw new Error("chrome.tabs.update is unavailable");
  }
  const nextProps = { ...props };
  if (nextProps.active === true && !canActivateTab(guardOpts)) {
    delete nextProps.active;
  }
  return await chrome.tabs.update(tabId, nextProps);
}

/**
 * Narrow non-focus helper for CdpManager auto-muting background tabs.
 */
export async function setTabMuted(tabId, muted) {
  if (typeof chrome === "undefined" || !chrome.tabs?.update) return false;
  try {
    await chrome.tabs.update(tabId, { muted: Boolean(muted) });
    return true;
  } catch {
    return false;
  }
}

/**
 * Navigate tab history (`back` | `forward` | `reload`) without changing focus.
 */
export async function navigateTabHistory(tabId, action) {
  if (typeof chrome === "undefined" || !chrome.tabs) {
    throw new Error("chrome.tabs is unavailable");
  }
  if (action === "back") {
    return await chrome.tabs.goBack(tabId);
  }
  if (action === "forward") {
    return await chrome.tabs.goForward(tabId);
  }
  return await chrome.tabs.reload(tabId);
}

/**
 * Remove one or more Chrome tabs, detaching CDP first when a CdpManager is provided.
 */
export async function removeTabs(tabIds, { cdp = null } = {}) {
  const list = (Array.isArray(tabIds) ? tabIds : [tabIds]).filter((id) => typeof id === "number");
  if (list.length === 0) return;
  if (cdp && typeof cdp.detach === "function") {
    for (const id of list) {
      await Promise.resolve(cdp.detach(id)).catch(() => {});
    }
  }
  if (typeof chrome === "undefined" || !chrome.tabs?.remove) return;
  if (list.length === 1) {
    await chrome.tabs.remove(list[0]);
  } else {
    await chrome.tabs.remove(list);
  }
}

/**
 * Group tabs inside Chrome while acquiring the per-window `windowGroupLocks`
 * mutex and tracking `groupingTabIds` so concurrent tools never race group events.
 */
export async function groupTabs(state, tabIds, { groupId = null, windowId = null, _alreadyLocked = false } = {}) {
  if (typeof chrome === "undefined" || !chrome.tabs?.group) {
    throw new Error("chrome.tabs.group is unavailable");
  }
  const ids = (Array.isArray(tabIds) ? tabIds : [tabIds]).filter((id) => typeof id === "number");
  if (ids.length === 0) {
    throw new Error("groupTabs requires at least one numeric tabId");
  }

  let lockKey = typeof windowId === "number" ? windowId : null;
  if (lockKey == null && typeof chrome.tabs?.get === "function") {
    try {
      const first = await chrome.tabs.get(ids[0]);
      if (typeof first?.windowId === "number") lockKey = first.windowId;
    } catch {}
  }

  const doGroup = async () => {
    const tracking = state?.groupingTabIds instanceof Set ? state.groupingTabIds : null;
    if (tracking) {
      for (const id of ids) tracking.add(id);
    }
    try {
      const opts = groupId != null ? { tabIds: ids, groupId } : { tabIds: ids };
      return await chrome.tabs.group(opts);
    } finally {
      if (tracking && !_alreadyLocked) {
        for (const id of ids) tracking.delete(id);
      }
    }
  };

  if (_alreadyLocked || lockKey == null || !(state?.windowGroupLocks instanceof Map)) {
    return await doGroup();
  }

  const prev = state.windowGroupLocks.get(lockKey) || Promise.resolve();
  let result;
  let failure;
  let failed = false;
  const next = prev
    .catch(() => {})
    .then(async () => {
      try {
        result = await doGroup();
      } catch (err) {
        failure = err;
        failed = true;
      }
    });
  state.windowGroupLocks.set(lockKey, next);
  await next;
  if (state.windowGroupLocks.get(lockKey) === next) {
    state.windowGroupLocks.delete(lockKey);
  }
  if (failed) throw failure;
  return result;
}

/**
 * Ungroup one or more tabs in Chrome.
 */
export async function ungroupTabs(tabIds) {
  if (typeof chrome === "undefined" || !chrome.tabs?.ungroup) return;
  const ids = (Array.isArray(tabIds) ? tabIds : [tabIds]).filter((id) => typeof id === "number");
  if (ids.length === 0) return;
  await chrome.tabs.ungroup(ids);
}

/**
 * Update Chrome tab-group metadata (title/color/collapsed).
 */
export async function updateTabGroup(groupId, props = {}) {
  if (typeof chrome === "undefined" || !chrome.tabGroups?.update) return null;
  return await chrome.tabGroups.update(groupId, props);
}

/**
 * Create a Chrome window. Always defaults `focused: false` unless `userGesture === true`.
 */
export async function createWindow(opts = {}, guardOpts = {}) {
  if (typeof chrome === "undefined" || !chrome.windows?.create) {
    throw new Error("chrome.windows.create is unavailable");
  }
  const nextOpts = { ...opts };
  if (nextOpts.focused === true) {
    if (guardOpts.userGesture !== true) {
      nextOpts.focused = false;
    }
  } else {
    nextOpts.focused = false;
  }
  return await chrome.windows.create(nextOpts);
}

/**
 * Focus a Chrome window ONLY when authorized by `userGesture` or explicit opt-in (`explicit_focus_window`).
 * Never un-fullscreens a macOS fullscreen Space; restores minimized windows only when requested.
 */
export async function focusWindow(windowId, { restoreMinimized = false, reason = "", userGesture = false } = {}) {
  if (!canFocusWindow({ reason, userGesture })) {
    return null;
  }
  if (typeof chrome === "undefined" || !chrome.windows?.update || windowId == null) {
    return null;
  }
  const updateInfo = { focused: true };
  if (restoreMinimized && typeof chrome.windows?.get === "function") {
    try {
      const win = await chrome.windows.get(windowId);
      if (win?.state === "minimized") {
        updateInfo.state = "normal";
      }
    } catch {}
  }
  return await chrome.windows.update(windowId, updateInfo);
}

/**
 * Return true when CDP should emulate page focus (`Emulation.setFocusEmulationEnabled(true)`).
 * True whenever the tab is NOT active, OR its window is NOT focused, OR its window is minimized.
 */
export async function shouldEmulateBackgroundFocus(tab) {
  if (!tab) return false;
  if (tab.active === false) return true;
  if (
    tab.windowId != null &&
    typeof chrome !== "undefined" &&
    typeof chrome.windows?.get === "function"
  ) {
    try {
      const win = await chrome.windows.get(tab.windowId);
      if (win) {
        if (win.focused === false) return true;
        if (win.state === "minimized") return true;
      }
    } catch {}
  }
  return false;
}
