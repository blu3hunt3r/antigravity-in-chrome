/**
 * Per-Session Chrome Tab Group manager, Tab-Group-Scoped Side Panel lifecycle,
 * automatic temporary AI tab cleanup, and event-driven load synchronization helpers.
 */

import {
  groupTabs,
  removeTabs,
  ungroupTabs,
  updateTab,
  updateTabGroup,
} from "./chrome_tab_guard.js";
import { getTabRegistry, isExternalScopeKey } from "./tab_registry.js";
import {
  broadcastToSidepanels,
  createSessionKey,
  getSessionChatSnapshot,
  migrateSessionKey,
  parseTabIdFromSenderUrl,
  persistOwnedGroupIds,
  persistSessionState,
  setSessionChatBinding,
} from "./sw_state.js";

const GROUP_STATUS_PREFIX_RE = /^(?:✓|⌛|🔔)\s*/u;

export const CHROME_GROUP_PALETTE = [
  { name: "orange", hex: "#f97316" },
  { name: "blue", hex: "#3b82f6" },
  { name: "green", hex: "#10b981" },
  { name: "purple", hex: "#8b5cf6" },
  { name: "cyan", hex: "#06b6d4" },
  { name: "pink", hex: "#ec4899" },
  { name: "red", hex: "#ef4444" },
  { name: "yellow", hex: "#ca8a04" },
  { name: "grey", hex: "#94a3b8" },
];

const KEEP_TAB_OPEN_RE =
  /^\s*(?:please\s+)?(?:open|pull\s+up|launch|take\s+me\s+to|go\s+to|navigate\s+to|visit)\b|\b(?:keep|leave)\s+(?:it|the\s+tab|this\s+tab|that\s+tab|them)?\s*open\b/i;

const FILLER_WORDS = new Set([
  "please",
  "can",
  "you",
  "could",
  "help",
  "me",
  "to",
  "the",
  "a",
  "an",
  "on",
  "in",
  "for",
  "this",
  "that",
  "tab",
  "page",
  "browser",
  "just",
  "quickly",
]);

export function userAskedToKeepTabOpen(promptText) {
  return KEEP_TAB_OPEN_RE.test(String(promptText || "").trim());
}

export function deriveSessionGroupTitle(rawPrompt) {
  const cleaned = String(rawPrompt || "")
    .replace(/^\[[^\]]+\]\s*/, "")
    .replace(/^\/[a-z0-9_-]+\s*/i, "")
    .replace(/https?:\/\/[^\s]+/gi, (u) => {
      try {
        return new URL(u).hostname.replace(/^www\./, "");
      } catch {
        return "";
      }
    })
    .replace(/[^\p{L}\p{N}\s._-]/gu, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (!cleaned) return "Antigravity";
  const words = cleaned.split(" ").filter(Boolean);
  const meaningful = words.filter((w) => !FILLER_WORDS.has(w.toLowerCase()));
  const chosen = (meaningful.length > 0 ? meaningful : words).slice(0, 3).join(" ");
  const clipped = chosen.length > 22 ? `${chosen.slice(0, 21).trim()}…` : chosen;
  return clipped ? clipped[0].toUpperCase() + clipped.slice(1) : "Antigravity";
}

async function pickDistinctThemeForWindow(state, windowId) {
  const used = new Set();
  for (const rec of state.sessionGroups.values()) {
    if (rec?.color && (windowId == null || rec.windowId === windowId)) {
      used.add(rec.color);
    }
  }
  try {
    if (chrome.tabGroups?.query) {
      const existing = await chrome.tabGroups.query(windowId != null ? { windowId } : {});
      for (const g of existing) {
        if (g.color) used.add(g.color);
      }
    }
  } catch {}
  const fresh = CHROME_GROUP_PALETTE.filter((c) => !used.has(c.name));
  const pool = fresh.length > 0 ? fresh : CHROME_GROUP_PALETTE;
  return pool[Math.floor(Math.random() * pool.length)];
}

export function getSessionTheme(state, sessionKey = null) {
  const key = sessionKey || state.sessionKey;
  const rec = state.sessionGroups?.get?.(key);
  if (rec?.color && rec?.hex) {
    const theme = { name: rec.color, hex: rec.hex };
    if (!sessionKey || key === state.sessionKey) {
      state.sessionGroupColor = theme;
    }
    return theme;
  }
  if (!state.sessionGroupColor) {
    state.sessionGroupColor =
      CHROME_GROUP_PALETTE[Math.floor(Math.random() * CHROME_GROUP_PALETTE.length)];
  }
  return state.sessionGroupColor;
}

export function getActiveSessionGroupRecord(state) {
  if (!state.sessionKey) state.sessionKey = createSessionKey();
  return state.sessionGroups.get(state.sessionKey) || null;
}

function getRecordGroupIds(rec) {
  if (!rec || typeof rec !== "object") return [];
  const ids = new Set();
  if (typeof rec.groupId === "number" && rec.groupId !== -1) ids.add(rec.groupId);
  if (rec.groupsByWindow && typeof rec.groupsByWindow === "object") {
    for (const gid of Object.values(rec.groupsByWindow)) {
      if (typeof gid === "number" && gid !== -1) ids.add(gid);
    }
  }
  return [...ids];
}

function getRecordGroupIdForWindow(rec, windowId) {
  if (!rec || typeof rec !== "object") return null;
  if (windowId != null && rec.groupsByWindow && typeof rec.groupsByWindow === "object") {
    const mapped = rec.groupsByWindow[windowId];
    if (typeof mapped === "number" && mapped !== -1) return mapped;
  }
  if (typeof rec.groupId === "number" && rec.groupId !== -1) {
    if (windowId == null || rec.windowId == null || rec.windowId === windowId) {
      return rec.groupId;
    }
  }
  return null;
}

function setRecordGroupForWindow(rec, windowId, groupId) {
  if (!rec.groupsByWindow || typeof rec.groupsByWindow !== "object") {
    rec.groupsByWindow = {};
    if (rec.windowId != null && typeof rec.groupId === "number" && rec.groupId !== -1) {
      rec.groupsByWindow[rec.windowId] = rec.groupId;
    }
  }
  if (windowId != null && typeof groupId === "number" && groupId !== -1) {
    rec.groupsByWindow[windowId] = groupId;
  }
  rec.groupId = groupId;
  rec.windowId = windowId;
}

function removeGroupIdFromRecord(rec, groupId) {
  if (!rec || typeof rec !== "object") return false;
  let removed = false;
  if (rec.groupsByWindow && typeof rec.groupsByWindow === "object") {
    for (const [wid, gid] of Object.entries(rec.groupsByWindow)) {
      if (gid === groupId) {
        delete rec.groupsByWindow[wid];
        removed = true;
      }
    }
  }
  if (rec.groupId === groupId) {
    removed = true;
    const remaining = rec.groupsByWindow ? Object.entries(rec.groupsByWindow) : [];
    if (remaining.length > 0) {
      const [nextWid, nextGid] = remaining[0];
      rec.windowId = Number(nextWid);
      rec.groupId = nextGid;
    } else {
      rec.groupId = null;
      rec.windowId = null;
    }
  }
  return removed;
}

export function isExternalWorkspaceScope(scope) {
  return isExternalScopeKey(scope);
}

export function findWorkspaceScopeByGroupId(state, groupId) {
  return getTabRegistry(state).findWorkspaceScopeByGroupId(groupId);
}

export function findWorkspaceScopeByTabId(state, tabId) {
  return getTabRegistry(state).findWorkspaceScopeByTabId(tabId);
}

export function pruneRemovedGroup(state, groupId) {
  if (typeof groupId !== "number" || groupId === -1) return;
  const hadOwned = Boolean(state.ownedGroupIds?.has?.(groupId));
  getTabRegistry(state).onGroupRemoved(groupId);
  for (const [sKey, rec] of [...state.sessionGroups.entries()]) {
    if (getRecordGroupIds(rec).length === 0) {
      state.sessionGroups.delete(sKey);
    }
  }
  if (state.antigravityGroupsByWindow.size === 0) {
    state.sessionGroupColor = null;
  }
  if (hadOwned) {
    persistOwnedGroupIds(state);
  }
}

export function findSessionKeyByGroupId(state, groupId) {
  return getTabRegistry(state).findSessionKeyByGroupId(groupId);
}

/**
 * Resolve the owning session key for a tab: prefer an explicit `tabSessionKeys` binding when it
 * exists in `sessionChats` (so switching away and back never snaps a freshly cleared tab back to
 * an old group chat), falling back to group ownership / adoption and finally any bare tabKey.
 */
export async function resolveTabOwnerSession(state, tab, { allowAdopt = true } = {}) {
  if (!tab || typeof tab.id !== "number") return null;
  const tabKey = state.tabSessionKeys?.get(tab.id) || null;
  if (tabKey && state.sessionChats?.has(tabKey)) {
    return tabKey;
  }
  const groupKey = findSessionKeyByGroupId(state, tab.groupId);
  if (groupKey) return groupKey;
  if (allowAdopt) {
    const adopted = await adoptSessionGroupForTab(state, tab);
    if (adopted) return adopted;
  }
  return tabKey;
}

/** Record a tab group this extension created: only such groups are adopted or ungrouped later (E4). */
export function rememberOwnedGroup(state, groupId) {
  if (!state.ownedGroupIds || typeof groupId !== "number" || groupId === -1) return;
  if (state.ownedGroupIds.has(groupId)) return;
  state.ownedGroupIds.add(groupId);
  persistOwnedGroupIds(state);
}

/**
 * Re-adopt a tab group this extension created (e.g. after extension reload or SW sleep) so all tabs
 * in that group immediately show up in the Side Panel Tab Strip and stay scoped. Ownership is the
 * group id recorded when the group was created (state.ownedGroupIds), never the title: a user's own
 * group named "Antigravity notes" or "✓ Reading" is not adopted (E4).
 */
export async function adoptSessionGroupForTab(state, tab, { switchActive = true } = {}) {
  if (!tab || typeof tab.groupId !== "number" || tab.groupId === -1) return null;
  // Never steal or switch away when this group is already owned by a tracked Side Panel session
  // or an isolated external MCP/AGY session workspace!
  if (findSessionKeyByGroupId(state, tab.groupId)) return null;
  if (findWorkspaceScopeByGroupId(state, tab.groupId)) return null;
  if (!state.ownedGroupIds?.has(tab.groupId)) return null;
  if (!chrome.tabGroups?.get) return null;
  try {
    const g = await chrome.tabGroups.get(tab.groupId);
    if (!g) return null;
    const pal = CHROME_GROUP_PALETTE.find((c) => c.name === g.color) || {
      name: g.color || "cyan",
      hex: "#06b6d4",
    };
    const title = String(g.title || "Antigravity").trim() || "Antigravity";
    const done = title.startsWith("✓ ");
    const status = done
      ? "done"
      : title.startsWith("⌛ ")
        ? "working"
        : title.startsWith("🔔 ")
          ? "approval"
          : "idle";
    const baseTitle = title.replace(GROUP_STATUS_PREFIX_RE, "").trim() || "Antigravity";
    const targetKey = state.sessionGroups.has(state.sessionKey)
      ? createSessionKey()
      : state.sessionKey || createSessionKey();
    if (switchActive) {
      state.sessionKey = targetKey;
    }
    state.sessionGroups.set(targetKey, {
      groupId: g.id,
      windowId: g.windowId,
      groupsByWindow: g.windowId != null ? { [g.windowId]: g.id } : {},
      title,
      baseTitle,
      color: pal.name,
      hex: pal.hex,
      done,
      status,
    });
    if (switchActive || targetKey === state.sessionKey) {
      state.antigravityGroupsByWindow.set(g.windowId, g.id);
      state.sessionGroupColor = { name: pal.name, hex: pal.hex };
    }
    persistSessionState(state);
    return targetKey;
  } catch {
    return null;
  }
}

function syncActiveWindowGroupMap(state, rec) {
  state.antigravityGroupsByWindow.clear();
  if (!rec) return;
  if (rec.groupsByWindow && typeof rec.groupsByWindow === "object") {
    for (const [wid, gid] of Object.entries(rec.groupsByWindow)) {
      const numWid = Number(wid);
      if (Number.isInteger(numWid) && typeof gid === "number" && gid !== -1) {
        state.antigravityGroupsByWindow.set(numWid, gid);
      }
    }
  }
  if (rec.windowId != null && rec.groupId != null) {
    state.antigravityGroupsByWindow.set(rec.windowId, rec.groupId);
  }
}

export function rekeySession(state, fromKey, nextKey) {
  if (!fromKey || !nextKey || fromKey === nextKey) return;
  getTabRegistry(state).alias(fromKey, nextKey);
  const prevRec = state.sessionGroups.get(fromKey);
  if (prevRec && !state.sessionGroups.has(nextKey)) {
    state.sessionGroups.set(nextKey, prevRec);
    state.sessionGroups.delete(fromKey);
  }
  migrateSessionKey(state, fromKey, nextKey);
  if (state.sessionKey === fromKey) {
    state.sessionKey = nextKey;
    const cur = state.sessionGroups.get(state.sessionKey);
    syncActiveWindowGroupMap(state, cur);
    if (cur?.color && cur?.hex) {
      state.sessionGroupColor = { name: cur.color, hex: cur.hex };
    }
  }
  persistSessionState(state);
}

export function rekeyActiveSession(state, nextKey) {
  if (!nextKey || nextKey === state.sessionKey) return;
  rekeySession(state, state.sessionKey, nextKey);
}

export function switchActiveSession(state, { sessionKey = null, fresh = false } = {}) {
  const targetKey = fresh ? createSessionKey() : sessionKey || createSessionKey();
  state.sessionKey = targetKey;
  const existing = state.sessionGroups.get(targetKey);
  syncActiveWindowGroupMap(state, existing);
  if (existing?.groupId != null && existing?.windowId != null) {
    state.sessionGroupColor = { name: existing.color, hex: existing.hex };
  } else {
    state.sessionGroupColor = null;
  }
  persistSessionState(state);
  return targetKey;
}

/**
 * Cleanly rekey and reset an existing session's tab group when starting a new chat (`+ New` or
 * `new_conversation: true`), updating all peer tabs/ports on `fromKey` to `nextKey` and resetting
 * any owned Chrome tab group's title back to "Antigravity" without touching Chat History.
 */
export async function resetSessionGroupForNewChat(
  state,
  fromKey,
  nextKey,
  { tabId = null, port = null } = {}
) {
  if (!nextKey) return null;
  const prevRec = fromKey ? state.sessionGroups.get(fromKey) : null;
  if (prevRec && fromKey !== nextKey) {
    prevRec.title = "Antigravity";
    prevRec.baseTitle = "Antigravity";
    prevRec.done = false;
    prevRec.status = "idle";
    state.sessionGroups.set(nextKey, prevRec);
    state.sessionGroups.delete(fromKey);
    const ownedIds = getRecordGroupIds(prevRec).filter((gid) => state.ownedGroupIds?.has(gid));
    for (const gid of ownedIds) {
      try {
        await updateTabGroup(gid, { title: "Antigravity" });
      } catch {}
    }
  }
  const tabReg = getTabRegistry(state);
  if (fromKey && state.tabSessionKeys) {
    for (const [tid, key] of [...state.tabSessionKeys.entries()]) {
      if (key === fromKey) tabReg.bindTabSession(tid, nextKey);
    }
  }
  if (typeof tabId === "number") {
    tabReg.bindTabSession(tabId, nextKey);
  }
  if (fromKey && state.portSessionKeys) {
    for (const [p, key] of state.portSessionKeys.entries()) {
      if (key === fromKey) state.portSessionKeys.set(p, nextKey);
    }
  }
  if (port) {
    state.portSessionKeys?.set(port, nextKey);
  }
  if (fromKey && fromKey !== nextKey) {
    state.sessionChats?.delete(fromKey);
  }
  setSessionChatBinding(state, nextKey, { chatId: null, conversationId: null });
  if (fromKey && state.sessionKey === fromKey) {
    state.sessionKey = nextKey;
    const cur = state.sessionGroups.get(nextKey) || null;
    syncActiveWindowGroupMap(state, cur);
    if (cur?.color && cur?.hex) {
      state.sessionGroupColor = { name: cur.color, hex: cur.hex };
    } else {
      state.sessionGroupColor = null;
    }
  }
  persistSessionState(state);
  return nextKey;
}

/**
 * Toolbar icon (`chrome.action.onClicked`) handler.
 *
 * Calls `sidePanel.setOptions` and `sidePanel.open` synchronously inside the user gesture, while
 * deferring session binding until `state.bootstrapReady` resolves on an MV3 cold wake so
 * `hydrateSessionState` can restore persisted `tabSessionKeys` & `sessionGroups` before any fresh
 * session key is created.
 */
export function handleActionClicked(state, policy, tab) {
  if (!tab || typeof tab.id !== "number") return null;
  // Call setOptions + open synchronously inside the user gesture so Chrome never rejects open()!
  try {
    chrome.sidePanel
      ?.setOptions?.({ tabId: tab.id, path: `sidepanel.html?tabId=${tab.id}`, enabled: true })
      ?.catch?.(() => {});
    chrome.sidePanel?.open?.({ tabId: tab.id })?.catch?.(() => {});
  } catch {}
  state.sidepanelEnabledTabs.add(tab.id);
  state.actionClickedTabs?.add(tab.id);

  let targetSessionKey = null;
  let createdFreshSync = false;
  if (state.bootstrapDone) {
    const existingTabKey = state.tabSessionKeys?.get(tab.id) || null;
    const syncOwner =
      (existingTabKey && state.sessionChats?.has(existingTabKey) ? existingTabKey : null) ||
      findSessionKeyByGroupId(state, tab.groupId) ||
      existingTabKey ||
      null;
    if (syncOwner) {
      targetSessionKey = syncOwner;
    } else {
      targetSessionKey = createSessionKey();
      createdFreshSync = true;
      getTabRegistry(state).bindTabSession(tab.id, targetSessionKey);
      setSessionChatBinding(state, targetSessionKey, { chatId: null, conversationId: null });
    }
  }

  const initPromise = (async () => {
    try {
      await state.bootstrapReady;
      const effectiveUrl = tab.pendingUrl || tab.url || "";
      let existingOwner = null;
      if (createdFreshSync) {
        // Tab had no sync owner; still check if its Chrome group is adoptable after reload.
        existingOwner =
          findSessionKeyByGroupId(state, tab.groupId) || (await adoptSessionGroupForTab(state, tab));
      } else {
        existingOwner = await resolveTabOwnerSession(state, tab, { allowAdopt: true });
      }
      if (existingOwner) {
        if (createdFreshSync && targetSessionKey && targetSessionKey !== existingOwner) {
          state.sessionChats?.delete(targetSessionKey);
        }
        targetSessionKey = existingOwner;
        getTabRegistry(state).bindTabSession(tab.id, existingOwner);
        switchActiveSession(state, { sessionKey: existingOwner });
      } else {
        if (!targetSessionKey) {
          targetSessionKey = createSessionKey();
          getTabRegistry(state).bindTabSession(tab.id, targetSessionKey);
          setSessionChatBinding(state, targetSessionKey, { chatId: null, conversationId: null });
        }
        switchActiveSession(state, { sessionKey: targetSessionKey });
      }

      const hasTrackedGroup = Boolean(state.sessionGroups.get(targetSessionKey));
      if (!hasTrackedGroup) {
        if (
          !tab.pinned &&
          state.autoGroupTabs &&
          /^https?:\/\//i.test(effectiveUrl) &&
          policy.validateUrl(effectiveUrl).allowed
        ) {
          if (tab.groupId == null || tab.groupId === -1) {
            const grouped = await highlightWorkingTab(state, policy, tab.id, {
              forceJoin: true,
              sessionKey: targetSessionKey,
            });
            if (!grouped) {
              // Grouping could not complete (e.g. tab became pinned): keep Side Panel pinned open on this tab!
              state.pinnedNonWebSidepanelTabs.add(tab.id);
            }
          } else {
            // Inside a user's unrelated custom group: bind panel to this tab without stealing the group
            state.pinnedNonWebSidepanelTabs.add(tab.id);
          }
        } else {
          // Non-web tab, pinned web tab, or autoGroupTabs === false: pin panel to this tab so syncSidepanelScope never closes it
          state.pinnedNonWebSidepanelTabs.add(tab.id);
        }
      }
      if (!state.activeTurnRunning) {
        const snap = getSessionChatSnapshot(state, targetSessionKey);
        state.activeChatId = snap.chatId;
        state.activeConversationId = snap.conversationId;
        state.chatTranscript = snap.transcript;
      }
      persistSessionState(state);
      await broadcastGroupedTabs(state, policy, tab.windowId);
    } catch {
    } finally {
      if (state.pendingTabInitPromises?.get(tab.id) === initPromise) {
        state.pendingTabInitPromises.delete(tab.id);
      }
      state.actionClickedTabs?.delete(tab.id);
    }
  })();
  state.pendingTabInitPromises?.set(tab.id, initPromise);
  return initPromise;
}

export function findOpenSidepanelPortForTab(state, tabId) {
  if (typeof tabId !== "number" || !state?.sidepanelPorts) return null;
  if (state.portTabIds) {
    for (const [port, tid] of state.portTabIds.entries()) {
      if (tid === tabId && state.sidepanelPorts.has(port)) {
        return port;
      }
    }
  }
  for (const port of state.sidepanelPorts) {
    if (parseTabIdFromSenderUrl(port?.sender?.url) === tabId) {
      return port;
    }
  }
  return null;
}

/**
 * Toggle the tab-scoped Side Panel synchronously inside a toolbar-click or hotkey user gesture.
 * If a Side Panel port is already connected for `tab.id`, asks it to `window.close()`; otherwise
 * opens it immediately via `handleActionClicked` without losing Chrome's user-gesture token.
 */
export function toggleSidepanelForTab(state, policy, tab) {
  if (!tab || typeof tab.id !== "number") return null;
  const openPort = findOpenSidepanelPortForTab(state, tab.id);
  if (openPort) {
    try {
      openPort.postMessage({ type: "close_side_panel", tabId: tab.id });
      return { action: "closed", tabId: tab.id };
    } catch {
      state.sidepanelPorts?.delete(openPort);
      state.portTabIds?.delete(openPort);
      state.portWindowIds?.delete(openPort);
      state.portSessionKeys?.delete(openPort);
    }
  }
  return handleActionClicked(state, policy, tab);
}

export const CONTEXT_MENU_ITEMS = [
  {
    id: "agy_root",
    title: "Antigravity in Chrome",
    contexts: ["page", "selection", "image", "link", "editable"],
  },
  {
    id: "agy_ask_selection",
    parentId: "agy_root",
    title: "Ask Antigravity about selection",
    contexts: ["selection"],
  },
  {
    id: "agy_summarize_selection",
    parentId: "agy_root",
    title: "Summarize selection",
    contexts: ["selection"],
  },
  {
    id: "agy_explain_selection",
    parentId: "agy_root",
    title: "Explain selection",
    contexts: ["selection"],
  },
  {
    id: "agy_rewrite_selection",
    parentId: "agy_root",
    title: "Rewrite & improve selection",
    contexts: ["selection"],
  },
  {
    id: "agy_analyze_image",
    parentId: "agy_root",
    title: "Analyze image with Antigravity",
    contexts: ["image"],
  },
  {
    id: "agy_ask_link",
    parentId: "agy_root",
    title: "Inspect link with Antigravity",
    contexts: ["link"],
  },
  {
    id: "agy_ask_page",
    parentId: "agy_root",
    title: "Ask Antigravity about this page",
    contexts: ["page", "editable"],
  },
];

export function buildContextMenuPrefill(info, tab) {
  const menuId = String(info?.menuItemId || "");
  if (!menuId || menuId === "agy_root") return null;
  const sel = String(info?.selectionText || "").trim().slice(0, 4000);
  const shortSel = sel.length > 220 ? `${sel.slice(0, 217)}…` : sel;
  const srcUrl = String(info?.srcUrl || "").trim().slice(0, 600);
  const linkUrl = String(info?.linkUrl || "").trim().slice(0, 600);
  const pageUrl = String(info?.pageUrl || tab?.url || "").trim().slice(0, 600);
  const pageTitle = String(tab?.title || "").trim().slice(0, 160);
  const ts = Date.now();

  switch (menuId) {
    case "agy_ask_selection":
      return {
        prompt: sel ? `Regarding this selected text:\n\n"${sel}"\n\n` : "Regarding this selection:\n\n",
        displayPrompt: sel ? `Regarding this selected text:\n\n"${sel}"\n\n` : "Regarding this selection:\n\n",
        autoSubmit: false,
        source: menuId,
        ts,
      };
    case "agy_summarize_selection":
      return {
        prompt: sel ? `Summarize this selected text concisely:\n\n"${sel}"` : "Summarize the selected text on this page.",
        displayPrompt: shortSel ? `Summarize selection: "${shortSel}"` : "Summarize selection",
        autoSubmit: true,
        source: menuId,
        ts,
      };
    case "agy_explain_selection":
      return {
        prompt: sel ? `Explain this selected text clearly:\n\n"${sel}"` : "Explain the selected text on this page.",
        displayPrompt: shortSel ? `Explain selection: "${shortSel}"` : "Explain selection",
        autoSubmit: true,
        source: menuId,
        ts,
      };
    case "agy_rewrite_selection":
      return {
        prompt: sel
          ? `Rewrite and improve this text for clarity and tone:\n\n"${sel}"\n\n`
          : "Rewrite and improve the selected text:\n\n",
        displayPrompt: sel
          ? `Rewrite and improve this text:\n\n"${sel}"\n\n`
          : "Rewrite and improve the selected text:\n\n",
        autoSubmit: false,
        source: menuId,
        ts,
      };
    case "agy_analyze_image":
      return {
        prompt: srcUrl
          ? `Analyze this image on the current page (${srcUrl}). Take a screenshot or zoom in on it if needed and describe what it shows in detail.`
          : "Analyze the selected image on the current page. Take a screenshot if needed and describe what it shows in detail.",
        displayPrompt: pageTitle ? `Analyze image on "${pageTitle}"` : "Analyze image on this page",
        autoSubmit: true,
        source: menuId,
        ts,
      };
    case "agy_ask_link":
      return {
        prompt: linkUrl ? `Inspect this link (${linkUrl}) and ` : "Inspect this link and ",
        displayPrompt: linkUrl ? `Inspect this link (${linkUrl}) and ` : "Inspect this link and ",
        autoSubmit: false,
        source: menuId,
        ts,
      };
    case "agy_ask_page":
      return {
        prompt: pageTitle
          ? `About "${pageTitle}" (${pageUrl || "current page"}): `
          : `About this page (${pageUrl || "current page"}): `,
        displayPrompt: pageTitle ? `About "${pageTitle}": ` : "About this page: ",
        autoSubmit: false,
        source: menuId,
        ts,
      };
    default:
      return null;
  }
}

export function handleContextMenuClick(state, policy, info, tab) {
  if (!tab || typeof tab.id !== "number") return null;
  const payload = buildContextMenuPrefill(info, tab);
  if (!payload) return null;

  const openPort = findOpenSidepanelPortForTab(state, tab.id);
  if (openPort) {
    try {
      openPort.postMessage({ type: "context_menu_prefill", ...payload });
      return { delivered: "port", payload };
    } catch {
      state.sidepanelPorts?.delete(openPort);
      state.portTabIds?.delete(openPort);
      state.portWindowIds?.delete(openPort);
      state.portSessionKeys?.delete(openPort);
    }
  }
  state.pendingContextPrefills?.set(tab.id, payload);
  handleActionClicked(state, policy, tab);
  return { delivered: "pending", payload };
}

export async function renameActiveSessionGroup(
  state,
  rawTitle,
  { done = false, status = null, sessionKey = null } = {}
) {
  const targetKey = sessionKey || state.sessionKey;
  const rec = state.sessionGroups.get(targetKey);
  const groupIds = getRecordGroupIds(rec);
  if (!rec || groupIds.length === 0) return;
  const ownedIds = groupIds.filter((gid) => state.ownedGroupIds?.has(gid));
  if (ownedIds.length === 0) return; // never rename a group this extension did not create (E4)
  const base = rawTitle ? deriveSessionGroupTitle(rawTitle) : rec.baseTitle || rec.title || "Antigravity";
  const cleanBase = String(base || "").replace(GROUP_STATUS_PREFIX_RE, "").trim() || "Antigravity";
  let finalTitle = cleanBase;
  let effectiveStatus = status;
  if (status === "working") {
    finalTitle = `⌛ ${cleanBase}`;
  } else if (status === "approval") {
    finalTitle = `🔔 ${cleanBase}`;
  } else if (done || status === "done") {
    finalTitle = `✓ ${cleanBase}`;
    effectiveStatus = "done";
  } else {
    finalTitle = cleanBase;
    effectiveStatus = status || "idle";
  }
  rec.baseTitle = cleanBase;
  rec.title = finalTitle;
  rec.done = effectiveStatus === "done";
  rec.status = effectiveStatus;
  for (const gid of ownedIds) {
    try {
      await updateTabGroup(gid, { title: finalTitle });
    } catch {}
  }
  persistSessionState(state);
}

export async function setSidepanelEnabledForTab(state, tabId, enabled) {
  if (typeof tabId !== "number") return;
  try {
    if (chrome.sidePanel?.setOptions) {
      await chrome.sidePanel.setOptions(
        enabled ? { tabId, path: `sidepanel.html?tabId=${tabId}`, enabled: true } : { tabId, enabled: false }
      );
    }
  } catch {}
  if (enabled) {
    state.sidepanelEnabledTabs.add(tabId);
  } else {
    state.sidepanelEnabledTabs.delete(tabId);
  }
}

/**
 * Scope Chrome's Side Panel strictly to tabs inside tracked Antigravity session tab groups
 * (plus any single non-web tab explicitly opened via toolbar icon).
 * When a tab leaves the group or the group closes, disabling Side Panel on non-member tabs
 * causes Chrome to auto-close the Side Panel immediately instead of lingering on unrelated tabs.
 */
async function runSyncSidepanelScope(state) {
  if (!chrome.sidePanel?.setOptions || !chrome.tabs?.query) return;
  try {
    const allowedTabs = new Set(state.pinnedNonWebSidepanelTabs);
    // Keep any tab mid-chrome.tabs.group() or mid-action.onClicked enabled so concurrent events
    // during cold wake never race and slam the panel shut
    if (state.groupingTabIds) {
      for (const tid of state.groupingTabIds) {
        if (typeof tid === "number") allowedTabs.add(tid);
      }
    }
    if (state.actionClickedTabs) {
      for (const tid of state.actionClickedTabs) {
        if (typeof tid === "number") allowedTabs.add(tid);
      }
    }
    const liveGroupIds = new Set();
    for (const [key, rec] of [...state.sessionGroups.entries()]) {
      const gids = getRecordGroupIds(rec);
      if (gids.length === 0) continue;
      let anyAlive = false;
      for (const gid of gids) {
        try {
          await chrome.tabGroups.get(gid);
          liveGroupIds.add(gid);
          anyAlive = true;
        } catch {
          removeGroupIdFromRecord(rec, gid);
          for (const [wid, mappedGid] of [...state.antigravityGroupsByWindow.entries()]) {
            if (mappedGid === gid) state.antigravityGroupsByWindow.delete(wid);
          }
        }
      }
      if (!anyAlive) {
        state.sessionGroups.delete(key);
        if (key === state.sessionKey) {
          state.antigravityGroupsByWindow.clear();
          state.sessionGroupColor = null;
        }
      }
    }
    for (const gid of liveGroupIds) {
      const tabs = await chrome.tabs.query({ groupId: gid }).catch(() => []);
      for (const t of tabs) {
        if (typeof t.id === "number") allowedTabs.add(t.id);
      }
    }

    // Re-check groupingTabIds & actionClickedTabs in case a new action started while we awaited tabs.query
    if (state.groupingTabIds) {
      for (const tid of state.groupingTabIds) {
        if (typeof tid === "number") allowedTabs.add(tid);
      }
    }
    if (state.actionClickedTabs) {
      for (const tid of state.actionClickedTabs) {
        if (typeof tid === "number") allowedTabs.add(tid);
      }
    }

    // Enable Side Panel on every tab inside an active session group
    for (const tid of allowedTabs) {
      if (!state.sidepanelEnabledTabs.has(tid)) {
        await setSidepanelEnabledForTab(state, tid, true);
      }
    }
    // Disable Side Panel on every previously enabled tab that left its group
    for (const tid of [...state.sidepanelEnabledTabs]) {
      if (!allowedTabs.has(tid) && !state.groupingTabIds?.has(tid) && !state.actionClickedTabs?.has(tid)) {
        await setSidepanelEnabledForTab(state, tid, false);
      }
    }
    persistSessionState(state);
  } catch {}
}

export function syncSidepanelScope(state) {
  const prev = state.sidepanelSyncChain || Promise.resolve();
  const next = prev.catch(() => {}).then(() => runSyncSidepanelScope(state));
  state.sidepanelSyncChain = next;
  return next;
}

export async function resolveTargetTab(tabId, { windowId = null } = {}) {
  if (typeof tabId === "number") {
    return chrome.tabs.get(tabId);
  }
  if (typeof windowId === "number") {
    const [winActive] = await chrome.tabs.query({ active: true, windowId }).catch(() => []);
    if (winActive) return winActive;
  }
  const [normalFocused] = await chrome.tabs
    .query({ active: true, lastFocusedWindow: true, windowType: "normal" })
    .catch(() => []);
  if (normalFocused) return normalFocused;
  const [anyNormal] = await chrome.tabs
    .query({ active: true, windowType: "normal" })
    .catch(() => []);
  if (anyNormal) return anyNormal;
  const [fallback] = await chrome.tabs.query({ active: true, lastFocusedWindow: true }).catch(() => []);
  if (fallback) return fallback;
  throw new Error("No active browser tab found");
}

export async function isInLastFocusedWindow(windowId) {
  try {
    const lastWin = await chrome.windows.getLastFocused({ windowTypes: ["normal"] });
    return lastWin ? lastWin.id === windowId : true;
  } catch {
    return true;
  }
}

/**
 * Resolve ONLY the Chrome tab group owned by the CURRENT active session in `windowId`.
 * Never steals or merges tabs into a different session's tab group.
 */
export async function resolveWindowAntigravityGroup(state, windowId, sessionKey = null) {
  const targetKey = sessionKey || state.sessionKey;
  const rec = state.sessionGroups.get(targetKey);
  const recGid = getRecordGroupIdForWindow(rec, windowId);
  if (rec && recGid != null) {
    try {
      const g = await chrome.tabGroups.get(recGid);
      if (g.windowId === windowId) {
        if (targetKey === state.sessionKey) state.antigravityGroupsByWindow.set(windowId, g.id);
        return g.id;
      }
    } catch {
      removeGroupIdFromRecord(rec, recGid);
      if (getRecordGroupIds(rec).length === 0) {
        state.sessionGroups.delete(targetKey);
      }
      if (targetKey === state.sessionKey) state.antigravityGroupsByWindow.delete(windowId);
    }
  }
  if (targetKey !== state.sessionKey) return null;
  // Fallback for active session window map (e.g. hydrated legacy session)
  const mappedId = state.antigravityGroupsByWindow.get(windowId) ?? null;
  if (mappedId != null) {
    try {
      const g = await chrome.tabGroups.get(mappedId);
      if (g.windowId === windowId) {
        const owner = findSessionKeyByGroupId(state, g.id);
        if (!owner || owner === state.sessionKey) {
          return g.id;
        }
      }
    } catch {}
    state.antigravityGroupsByWindow.delete(windowId);
  }
  return null;
}

function formatTabEntry(state, t) {
  const effectiveUrl = t.pendingUrl || t.url || "";
  return {
    id: t.id,
    title: String(t.title || "").slice(0, 120),
    url: String(effectiveUrl).slice(0, 400),
    favIconUrl:
      typeof t.favIconUrl === "string" && /^https?:\/\//i.test(t.favIconUrl)
        ? t.favIconUrl.slice(0, 300)
        : "",
    active: Boolean(t.active),
    windowId: t.windowId,
    groupId: t.groupId,
    agentCreated: state.agentCreatedTabs.has(t.id),
  };
}

export async function getSessionTabStripPayload(
  state,
  policy,
  preferredWindowId = null,
  { sessionKey = null, tabId = null } = {}
) {
  try {
    let winId = preferredWindowId;
    let activeTab = null;
    if (typeof tabId === "number" && chrome.tabs?.get) {
      activeTab = await chrome.tabs.get(tabId).catch(() => null);
      if (winId == null) winId = activeTab?.windowId ?? null;
    }
    if (!activeTab) {
      if (winId == null) {
        activeTab = await resolveTargetTab().catch(() => null);
        winId = activeTab?.windowId ?? null;
      } else if (chrome.tabs?.query) {
        const [winActive] = await chrome.tabs.query({ active: true, windowId: winId }).catch(() => []);
        activeTab = winActive || null;
      }
    }

    let ownerKey = sessionKey || state.sessionKey;
    let rec = state.sessionGroups.get(ownerKey) || null;
    let targetGid = getRecordGroupIdForWindow(rec, winId);

    // If the target tab in this window belongs to another tracked or adoptable session group, show that group
    // H15: Keep getSessionTabStripPayload side-effect-free on state.sessionKey!
    if (targetGid == null && activeTab && activeTab.groupId != null && activeTab.groupId !== -1) {
      const existingOwner =
        findSessionKeyByGroupId(state, activeTab.groupId) ||
        (await adoptSessionGroupForTab(state, activeTab, { switchActive: false }));
      if (existingOwner) {
        ownerKey = existingOwner;
        rec = state.sessionGroups.get(existingOwner) || null;
        targetGid = getRecordGroupIdForWindow(rec, winId);
      }
    }

    let groupMeta = null;
    const groupedTabs = [];
    const groupedIdSet = new Set();

    if (rec && targetGid != null) {
      try {
        const g = await chrome.tabGroups.get(targetGid);
        // Never leak another window's group into this window's Side Panel tab strip!
        if (winId == null || g.windowId === winId) {
          const pal = CHROME_GROUP_PALETTE.find((c) => c.name === g.color) || {
            name: g.color || rec.color || "blue",
            hex: rec.hex || "#3b82f6",
          };
          rec.title = g.title || rec.title || "Antigravity";
          rec.color = pal.name;
          rec.hex = pal.hex;
          groupMeta = {
            id: g.id,
            sessionKey: ownerKey,
            title: rec.title,
            color: pal.name,
            hex: pal.hex,
            done: Boolean(rec.done),
            status: rec.status || (rec.done ? "done" : "idle"),
          };
          const tabs = await chrome.tabs.query({ groupId: g.id }).catch(() => []);
          for (const t of tabs) {
            if (winId != null && t.windowId != null && t.windowId !== winId) continue;
            const effectiveUrl = t.pendingUrl || t.url || "";
            if (t.id != null && /^https?:\/\//i.test(effectiveUrl) && policy.validateUrl(effectiveUrl).allowed) {
              groupedTabs.push(formatTabEntry(state, t));
              groupedIdSet.add(t.id);
            }
          }
        }
      } catch {
        removeGroupIdFromRecord(rec, targetGid);
        if (getRecordGroupIds(rec).length === 0) {
          state.sessionGroups.delete(ownerKey);
          if (ownerKey === state.sessionKey) {
            state.antigravityGroupsByWindow.clear();
          }
        } else if (winId != null) {
          state.antigravityGroupsByWindow.delete(winId);
        }
        rec = null;
      }
    }

    // Collect other safe web tabs in the same window so the user can add them to this session in 1 click
    const availableTabs = [];
    if (chrome.tabs?.query) {
      const q = winId != null ? { windowId: winId } : {};
      const winTabs = await chrome.tabs.query(q).catch(() => []);
      for (const t of winTabs) {
        if (winId != null && t.windowId != null && t.windowId !== winId) continue;
        if (t.id == null || groupedIdSet.has(t.id)) continue;
        const extOwner = findWorkspaceScopeByTabId(state, t.id) || findWorkspaceScopeByGroupId(state, t.groupId);
        if (isExternalWorkspaceScope(extOwner)) continue;
        const effectiveUrl = t.pendingUrl || t.url || "";
        if (/^https?:\/\//i.test(effectiveUrl) && policy.validateUrl(effectiveUrl).allowed) {
          availableTabs.push(formatTabEntry(state, t));
        }
      }
    }

    return {
      windowId: winId,
      groupedTabs,
      sessionGroup: groupMeta,
      availableTabs: availableTabs.slice(0, 20),
    };
  } catch {
    return { windowId: preferredWindowId, groupedTabs: [], sessionGroup: null, availableTabs: [] };
  }
}

export async function getGroupedTabsContext(state, policy, preferredWindowId = null, opts = {}) {
  const { groupedTabs } = await getSessionTabStripPayload(state, policy, preferredWindowId, opts);
  return groupedTabs;
}

export async function broadcastGroupedTabs(state, policy, preferredWindowId = null) {
  await syncSidepanelScope(state);
  const portWindowIds = state.portWindowIds;
  const portSessionKeys = state.portSessionKeys;
  const portTabIds = state.portTabIds;
  const ports = [...(state.sidepanelPorts || [])];
  if (ports.length === 0) return;
  const hasPerPortScope = ports.some(
    (p) =>
      typeof portWindowIds?.get?.(p) === "number" ||
      Boolean(portSessionKeys?.get?.(p)) ||
      typeof portTabIds?.get?.(p) === "number"
  );
  if (!hasPerPortScope) {
    const payload = await getSessionTabStripPayload(state, policy, preferredWindowId);
    broadcastToSidepanels(state, {
      type: "grouped_tabs_update",
      windowId: payload.windowId ?? null,
      groupedTabs: payload.groupedTabs,
      sessionGroup: payload.sessionGroup,
      availableTabs: payload.availableTabs,
    });
    return;
  }
  const cache = new Map();
  const payloadFor = async (wid, sKey, tid) => {
    const key = `${wid == null ? "__default__" : wid}|${sKey || "__global__"}|${tid == null ? "" : tid}`;
    if (!cache.has(key)) {
      cache.set(key, await getSessionTabStripPayload(state, policy, wid, { sessionKey: sKey, tabId: tid }));
    }
    return cache.get(key);
  };
  for (const port of ports) {
    const wid = portWindowIds?.get?.(port) ?? preferredWindowId ?? null;
    const sKey = portSessionKeys?.get?.(port) || null;
    const tid = portTabIds?.get?.(port) ?? null;
    const payload = await payloadFor(wid, sKey, tid);
    try {
      port.postMessage({
        type: "grouped_tabs_update",
        windowId: payload.windowId ?? wid ?? null,
        ...(tid != null ? { tabId: tid } : {}),
        groupedTabs: payload.groupedTabs,
        sessionGroup: payload.sessionGroup,
        availableTabs: payload.availableTabs,
      });
    } catch {
      state.sidepanelPorts.delete(port);
      portWindowIds?.delete?.(port);
      portTabIds?.delete?.(port);
      portSessionKeys?.delete?.(port);
    }
  }
}

export async function highlightWorkingTab(
  state,
  policy,
  tabId,
  { focus = false, forceJoin = false, sessionKey = null, _relockDepth = 0 } = {}
) {
  if (focus) {
    try {
      await updateTab(tabId, { active: true }, { reason: "explicit_switch_tab" });
    } catch {}
  }
  if (forceJoin) {
    // An explicit join (Side Panel "add", toolbar icon) ends an earlier "keep ungrouped" (T9)
    if (state.keepUngroupedTabs?.delete(tabId)) persistSessionState(state);
  } else if (state.keepUngroupedTabs?.has(tabId)) {
    // The tab was taken out of its group on purpose; a later page tool must not put it back (T9)
    return false;
  }
  if (!state.autoGroupTabs && !forceJoin) return false;
  let tab;
  try {
    tab = await chrome.tabs.get(tabId);
  } catch {
    return false;
  }
  if (tab.pinned) return false;
  const wid = tab.windowId;
  const targetSessionKey = sessionKey || state.sessionKey;
  if (!state.groupingTabIds) state.groupingTabIds = new Set();
  // Serialize grouping per windowId so parallel tools in the SAME session never create duplicate groups
  const prev = state.windowGroupLocks.get(wid) || Promise.resolve();
  let groupedOk = false;
  let movedWindow = false;
  const next = prev
    .catch(() => {})
    .then(async () => {
      state.groupingTabIds.add(tabId);
      try {
        const freshTab = await chrome.tabs.get(tabId);
        if (freshTab.pinned) return;
        // H15: If the tab moved to another window while waiting on the old window's lock, release & re-lock on its new window!
        if (freshTab.windowId !== wid && _relockDepth < 2) {
          movedWindow = true;
          return;
        }
        const groupId = await resolveWindowAntigravityGroup(state, freshTab.windowId, targetSessionKey);
        // Never steal a tab owned by an external MCP/AGY session workspace into a Side Panel group
        const wsScopeForTab =
          findWorkspaceScopeByTabId(state, tabId) || findWorkspaceScopeByGroupId(state, freshTab.groupId);
        if (isExternalWorkspaceScope(wsScopeForTab)) {
          return;
        }
        // Do not steal a tab out of a user's unrelated custom tab group or another session's group
        if (
          !forceJoin &&
          freshTab.groupId != null &&
          freshTab.groupId !== -1 &&
          freshTab.groupId !== groupId
        ) {
          return;
        }
        if (freshTab.groupId === groupId && groupId != null) {
          getTabRegistry(state).bindTabSession(tabId, targetSessionKey);
          await setSidepanelEnabledForTab(state, tabId, true);
          groupedOk = true;
          return;
        }
        let rec = state.sessionGroups.get(targetSessionKey);
        if (!rec) {
          const picked = await pickDistinctThemeForWindow(state, freshTab.windowId);
          rec = {
            groupId: null,
            windowId: freshTab.windowId,
            groupsByWindow: {},
            title: "Antigravity",
            baseTitle: "Antigravity",
            color: picked.name,
            hex: picked.hex,
            done: false,
          };
          state.sessionGroups.set(targetSessionKey, rec);
        }
        const newGroupId = await groupTabs(state, [tabId], {
          groupId,
          windowId: freshTab.windowId,
          _alreadyLocked: true,
        });
        rememberOwnedGroup(state, newGroupId);
        setRecordGroupForWindow(rec, freshTab.windowId, newGroupId);
        if (targetSessionKey === state.sessionKey) {
          state.antigravityGroupsByWindow.set(freshTab.windowId, newGroupId);
          state.sessionGroupColor = { name: rec.color, hex: rec.hex };
        }
        getTabRegistry(state).bindTabSession(tabId, targetSessionKey);
        state.agentGroupedTabs.add(tabId);
        state.pinnedNonWebSidepanelTabs?.delete(tabId);
        await updateTabGroup(newGroupId, {
          title: rec.title || "Antigravity",
          color: rec.color,
        });
        await setSidepanelEnabledForTab(state, tabId, true);
        groupedOk = true;
        persistSessionState(state);
        broadcastGroupedTabs(state, policy, freshTab.windowId);
      } catch {
      } finally {
        state.groupingTabIds.delete(tabId);
      }
    });
  state.windowGroupLocks.set(wid, next);
  await next;
  if (state.windowGroupLocks.get(wid) === next) {
    state.windowGroupLocks.delete(wid);
  }
  if (movedWindow) {
    return highlightWorkingTab(state, policy, tabId, {
      focus: false,
      forceJoin,
      sessionKey,
      _relockDepth: _relockDepth + 1,
    });
  }
  return groupedOk;
}

export async function addTabToActiveSessionGroup(state, policy, tabId, { sessionKey = null } = {}) {
  const tab = await chrome.tabs.get(tabId);
  const extOwner = findWorkspaceScopeByTabId(state, tabId) || findWorkspaceScopeByGroupId(state, tab?.groupId);
  if (isExternalWorkspaceScope(extOwner)) {
    throw new Error(`Cannot add tab ${tabId} to Side Panel group: tab belongs to another Antigravity session (${extOwner})`);
  }
  const check = policy.validateUrl(tab.pendingUrl || tab.url || "");
  if (!check.allowed) {
    throw new Error(`Cannot add restricted tab: ${check.reason}`);
  }
  await highlightWorkingTab(state, policy, tabId, { focus: false, forceJoin: true, sessionKey });
}

export async function removeTabFromSessionGroup(
  state,
  policy,
  cdp,
  tabId,
  { closeIfAgent = true } = {}
) {
  const extOwner = findWorkspaceScopeByTabId(state, tabId);
  if (isExternalWorkspaceScope(extOwner)) {
    return;
  }
  const isAgent = state.agentCreatedTabs.has(tabId);
  state.agentGroupedTabs.delete(tabId);
  state.turnCreatedTabs.delete(tabId);
  if (isAgent && closeIfAgent) {
    state.agentCreatedTabs.delete(tabId);
    try {
      await removeTabs(tabId, { cdp, reason: "remove_tab_from_session_group" });
    } catch {}
  } else {
    try {
      await ungroupTabs([tabId]);
    } catch {}
    // Removed on purpose: the next page tool must not put it back (T9)
    state.keepUngroupedTabs?.add(tabId);
    getTabRegistry(state).unbindTabSession(tabId);
    await setSidepanelEnabledForTab(state, tabId, false);
  }
  persistSessionState(state);
  await broadcastGroupedTabs(state, policy);
}

/**
 * Automatically close temporary tabs opened by the agent so lingering tabs never pile up.
 * Never closes user tabs. When `onlyTurnTabs` is true and the user explicitly asked to
 * open/keep a page, keeps only the final active AI-opened tab and closes intermediate ones.
 */
export async function closeAgentCreatedTabs(
  state,
  policy,
  cdp,
  { onlyTurnTabs = false, promptText = "", sessionKey = null } = {}
) {
  const sourceSet = onlyTurnTabs ? state.turnCreatedTabs : state.agentCreatedTabs;
  let candidates = [...sourceSet].filter((tid) => !isExternalWorkspaceScope(findWorkspaceScopeByTabId(state, tid)));
  if (candidates.length === 0) return [];

  // Never close the sole remaining tab inside ANY group of the target session, or Chrome
  // will immediately close that window's Side Panel while the user is reading the answer!
  const targetSessionKey = sessionKey || state.sessionKey;
  const remainingByGroup = new Map(); // groupId -> Set<tabId>
  const tabToGroup = new Map(); // tabId -> groupId
  const activeRec = state.sessionGroups.get(targetSessionKey);
  const recGroupIds = getRecordGroupIds(activeRec);
  if (recGroupIds.length > 0 && chrome.tabs?.query) {
    for (const gid of recGroupIds) {
      const groupTabs = await chrome.tabs.query({ groupId: gid }).catch(() => []);
      const set = new Set();
      for (const t of groupTabs) {
        if (typeof t.id === "number") {
          set.add(t.id);
          tabToGroup.set(t.id, gid);
        }
      }
      remainingByGroup.set(gid, set);
    }
  }

  // When invoked for a specific session, only close AI tabs belonging to that session/group so
  // another tab/chat's agent-created tabs are never closed behind its back (even when onlyTurnTabs is true).
  if (sessionKey) {
    candidates = candidates.filter(
      (tid) => tabToGroup.has(tid) || state.tabSessionKeys?.get(tid) === sessionKey
    );
    if (candidates.length === 0) return [];
  }

  let keepTabId = null;
  if (onlyTurnTabs && userAskedToKeepTabOpen(promptText)) {
    keepTabId = candidates[candidates.length - 1];
  }

  const closed = [];
  for (const tid of candidates) {
    if (tid === keepTabId) continue;
    const gid = tabToGroup.get(tid);
    if (gid != null && (remainingByGroup.get(gid)?.size || 0) <= 1) {
      continue;
    }
    try {
      await removeTabs(tid, { cdp, reason: "close_agent_created_tabs" });
      closed.push(tid);
      if (gid != null) remainingByGroup.get(gid)?.delete(tid);
      // H15: Prune tracking Sets only after chrome.tabs.remove succeeds!
      state.agentCreatedTabs.delete(tid);
      state.turnCreatedTabs.delete(tid);
      if (state.turnCreatedTabsByChat instanceof Map) {
        for (const set of state.turnCreatedTabsByChat.values()) set?.delete?.(tid);
      }
      state.agentGroupedTabs.delete(tid);
      state.overlayTabs.delete(tid);
      getTabRegistry(state).unbindTabSession(tid);
    } catch {}
  }
  if (onlyTurnTabs) {
    const pruneFromTurn = [...closed, ...(keepTabId != null ? [keepTabId] : [])];
    for (const tid of pruneFromTurn) {
      state.turnCreatedTabs.delete(tid);
      if (state.turnCreatedTabsByChat instanceof Map) {
        for (const set of state.turnCreatedTabsByChat.values()) set?.delete?.(tid);
      }
    }
  }
  persistSessionState(state);
  await broadcastGroupedTabs(state, policy);
  return closed;
}

/**
 * STOP, the Side Panel "Ungroup" button and turning auto-grouping off: ungroup the active session's tabs.
 * Only tabs that sit in a group this extension created are touched; a user's group never is (E4).
 * Tabs currently displaying an open Side Panel are pinned in `pinnedNonWebSidepanelTabs` so Chrome
 * never slams the Side Panel shut (keeping the "Stopped... click Resume" banner visible!).
 */
export async function ungroupAgentTabs(state, policy, { sessionKey = null } = {}) {
  const targetSessionKey = sessionKey || state.sessionKey;
  const rec = state.sessionGroups.get(targetSessionKey);
  const toUngroup = new Set();
  const recGids = getRecordGroupIds(rec);
  if (recGids.length > 0) {
    for (const gid of recGids) {
      if (state.ownedGroupIds?.has(gid)) {
        try {
          const tabs = await chrome.tabs.query({ groupId: gid });
          for (const t of tabs) {
            if (typeof t.id === "number") toUngroup.add(t.id);
          }
        } catch {}
      }
    }
    state.sessionGroups.delete(targetSessionKey);
  } else if (!sessionKey || sessionKey === state.sessionKey) {
    for (const id of state.agentGroupedTabs) {
      const wsScope = findWorkspaceScopeByTabId(state, id);
      if (isExternalWorkspaceScope(wsScope)) continue;
      toUngroup.add(id);
    }
  }
  for (const id of toUngroup) {
    state.agentGroupedTabs.delete(id);
  }
  if (targetSessionKey === state.sessionKey) {
    state.antigravityGroupsByWindow.clear();
    state.sessionGroupColor = null;
  }

  const connectedWindowIds = new Set();
  if (state.portWindowIds) {
    for (const [port, wid] of state.portWindowIds.entries()) {
      if (state.sidepanelPorts?.has(port) && typeof wid === "number") {
        connectedWindowIds.add(wid);
      }
    }
  }
  const connectedTabIds = new Set();
  if (state.portTabIds) {
    for (const [port, tid] of state.portTabIds.entries()) {
      if (state.sidepanelPorts?.has(port) && typeof tid === "number") {
        connectedTabIds.add(tid);
      }
    }
  }
  const hasOpenSidepanel = (state.sidepanelPorts?.size || 0) > 0;

  const existingTabs = [];
  for (const id of toUngroup) {
    try {
      const t = await chrome.tabs.get(id);
      // A tab the user has since moved into one of their own groups stays there (E4),
      // and tabs belonging to an isolated external MCP/AGY session workspace are never ungrouped by Side Panel.
      const wsGroupScope = findWorkspaceScopeByGroupId(state, t.groupId);
      if (isExternalWorkspaceScope(wsGroupScope)) continue;
      if (typeof t.groupId === "number" && t.groupId !== -1 && state.ownedGroupIds?.has(t.groupId)) {
        existingTabs.push(t);
      }
    } catch {}
  }
  const existing = existingTabs.map((t) => t.id);
  if (existing.length > 0) {
    try {
      await ungroupTabs(existing);
    } catch {}
    for (const t of existingTabs) {
      const keepSidepanelOpen =
        state.pinnedNonWebSidepanelTabs.has(t.id) ||
        connectedTabIds.has(t.id) ||
        (hasOpenSidepanel &&
          Boolean(t.active) &&
          (connectedWindowIds.size === 0 || connectedWindowIds.has(t.windowId)));
      if (keepSidepanelOpen) {
        state.pinnedNonWebSidepanelTabs.add(t.id);
      } else {
        await setSidepanelEnabledForTab(state, t.id, false);
      }
    }
  }
  persistSessionState(state);
  await broadcastGroupedTabs(state, policy);
}

let _fallbackSyncEpoch = null;
let _fallbackSyncSeq = 0;

function _ensureSyncEnvelope(state) {
  if (state && typeof state === "object") {
    if (typeof state.tabSyncEpoch !== "string" || !state.tabSyncEpoch) {
      state.tabSyncEpoch =
        typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
          ? crypto.randomUUID()
          : `ep_${Date.now()}_${Math.random().toString(36).slice(2, 10)}`;
    }
    state.tabSyncSeq = (Number(state.tabSyncSeq) || 0) + 1;
    return { epoch: state.tabSyncEpoch, seq: state.tabSyncSeq };
  }
  if (!_fallbackSyncEpoch) {
    _fallbackSyncEpoch =
      typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
        ? crypto.randomUUID()
        : `ep_${Date.now()}_${Math.random().toString(36).slice(2, 10)}`;
  }
  _fallbackSyncSeq += 1;
  return { epoch: _fallbackSyncEpoch, seq: _fallbackSyncSeq };
}

export function emitTabStateSync(state, hub, payload = {}) {
  if (!hub || !hub.authenticated) return false;
  const { epoch, seq } = _ensureSyncEnvelope(state);
  try {
    const res = hub.send({
      type: "tab_state_sync",
      epoch,
      seq,
      ...payload,
    });
    return res !== false;
  } catch {
    return false;
  }
}

export async function syncAllTabUrlsToHub(hub, state = null, { _attempt = 0 } = {}) {
  if (!hub || !hub.authenticated) return;
  try {
    const startSeq = state ? Number(state.tabSyncSeq || 0) : 0;
    const tabs = await chrome.tabs.query({});
    let focused = await chrome.tabs
      .query({ active: true, lastFocusedWindow: true, windowType: "normal" })
      .catch(() => []);
    if (!focused.length) {
      focused = await chrome.tabs.query({ active: true, windowType: "normal" }).catch(() => []);
    }
    // If a delta (e.g. tab close) was emitted while our queries were awaiting, re-snapshot
    // so a stale full_replace can never resurrect a just-closed tab or wipe its tombstone.
    if (state && Number(state.tabSyncSeq || 0) !== startSeq && _attempt < 2) {
      return syncAllTabUrlsToHub(hub, state, { _attempt: _attempt + 1 });
    }
    const registry = state ? getTabRegistry(state) : null;
    const map = {};
    const tabOwners = {};
    const activeByWindow = {};
    let activeId = focused[0]?.id ?? null;
    let fallbackNonExternalActiveId = null;
    let fallbackAnyActiveId = null;
    for (const t of tabs) {
      if (t.id != null) {
        map[t.id] = t.pendingUrl || t.url || "";
        if (registry) registry.recordTabGroup(t.id, t.groupId);
        const owner = registry ? registry.getTabOwnerScope(t.id, t.groupId) : null;
        if (owner) {
          tabOwners[t.id] = owner;
        }
        if (t.active && t.windowId != null) {
          activeByWindow[String(t.windowId)] = t.id;
        }
        if (t.active) {
          if (fallbackAnyActiveId == null) fallbackAnyActiveId = t.id;
          if (
            fallbackNonExternalActiveId == null &&
            (!owner || !isExternalWorkspaceScope(owner))
          ) {
            fallbackNonExternalActiveId = t.id;
          }
        }
      }
    }
    if (activeId == null) {
      activeId = fallbackNonExternalActiveId ?? fallbackAnyActiveId ?? null;
    }
    emitTabStateSync(state, hub, {
      full_replace: true,
      active_tab_id: activeId,
      active_by_window: activeByWindow,
      tabs: map,
      tab_owners: tabOwners,
    });
  } catch {}
}

export async function waitForTabComplete(
  tabId,
  timeoutMs = 10000,
  { expectChange = false, previousUrl = "", signal = null } = {}
) {
  if (signal?.aborted) {
    try {
      return await chrome.tabs.get(tabId);
    } catch {
      return { id: tabId, url: "", title: "", status: "closed", closed: true };
    }
  }
  let sawLoading = !expectChange;
  return new Promise((resolve) => {
    let done = false;
    let settleTimer = null;
    let loadingGraceTimer = null;
    let deadlineTimer = null;

    const finish = async ({ closed = false } = {}) => {
      if (done) return;
      done = true;
      clearTimeout(settleTimer);
      clearTimeout(loadingGraceTimer);
      clearTimeout(deadlineTimer);
      try {
        chrome.tabs.onUpdated.removeListener(onUpdated);
        chrome.tabs.onRemoved.removeListener(onRemoved);
      } catch {}
      if (signal) {
        try {
          signal.removeEventListener("abort", onAbort);
        } catch {}
      }
      if (closed) {
        resolve({ id: tabId, url: "", title: "", status: "closed", closed: true });
        return;
      }
      try {
        const latest = await chrome.tabs.get(tabId);
        resolve(latest);
      } catch {
        resolve({ id: tabId, url: "", title: "", status: "closed", closed: true });
      }
    };

    const scheduleSettle = () => {
      clearTimeout(settleTimer);
      settleTimer = setTimeout(() => finish({ closed: false }), 300);
    };

    const onUpdated = (updatedId, changeInfo, tab) => {
      if (updatedId !== tabId) return;
      // H15: Fail fast if Chrome discarded/unloaded the tab so waitForTabComplete never hangs until timeoutMs.
      if (changeInfo.discarded || tab?.discarded || changeInfo.status === "unloaded" || tab?.status === "unloaded") {
        finish({ closed: false });
        return;
      }
      if (changeInfo.status === "loading" || (changeInfo.url && changeInfo.url !== previousUrl)) {
        sawLoading = true;
        clearTimeout(loadingGraceTimer);
        clearTimeout(settleTimer);
      }
      if (changeInfo.status === "complete" && (sawLoading || (tab?.url && tab.url !== previousUrl))) {
        scheduleSettle();
      }
    };

    const onRemoved = (removedId) => {
      if (removedId === tabId) finish({ closed: true });
    };

    const onAbort = () => {
      finish({ closed: false });
    };

    chrome.tabs.onUpdated.addListener(onUpdated);
    chrome.tabs.onRemoved.addListener(onRemoved);
    if (signal) {
      signal.addEventListener("abort", onAbort, { once: true });
    }
    deadlineTimer = setTimeout(() => finish({ closed: false }), timeoutMs);

    chrome.tabs
      .get(tabId)
      .then((tab) => {
        if (done) return;
        if (tab?.discarded || tab?.status === "unloaded") {
          finish({ closed: false });
          return;
        }
        if (tab.status === "loading") {
          sawLoading = true;
        } else if (tab.status === "complete") {
          if (!expectChange || (previousUrl && tab.url && tab.url !== previousUrl)) {
            scheduleSettle();
          } else {
            loadingGraceTimer = setTimeout(() => {
              if (!sawLoading) scheduleSettle();
            }, 450);
          }
        }
      })
      .catch(() => finish({ closed: true }));
  });
}
