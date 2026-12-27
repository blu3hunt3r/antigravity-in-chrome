/**
 * Chrome tab, tab-group, and window lifecycle event handlers.
 *
 * Registered synchronously at top level in `extension/background.js` to satisfy MV3
 * Service Worker cold-wake listener requirements.
 */

import { clearTabFrameCache } from "./content_rpc.js";
import {
  broadcastToSidepanels,
  getSessionChatSnapshot,
  getTurnRegistry,
  persistSessionState,
} from "./sw_state.js";
import {
  broadcastGroupedTabs,
  emitTabStateSync,
  getSessionTabStripPayload,
  isInLastFocusedWindow,
  pruneRemovedGroup,
  resolveTabOwnerSession,
  switchActiveSession,
  syncSidepanelScope,
} from "./tab_manager.js";
import { getTabRegistry } from "./tab_registry.js";
import { runIsolatedScript } from "./tool_executor.js";
import { installWorkflowRecorderInPage } from "./workflow_recorder.js";

function rememberTabUrl(state, tabId, url) {
  if (Number.isInteger(tabId) && typeof url === "string" && url) {
    state.tabUrlCache?.set?.(tabId, url);
  }
}

export async function handleTabCreated(ctx, tab) {
  const { state, hub } = ctx;
  try {
    await state.bootstrapReady;
    const adopted = getTabRegistry(state).onTabCreated(tab);
    if (adopted) {
      persistSessionState(state);
    }
    if (tab?.id != null) {
      const owner = getTabRegistry(state).getTabOwnerScope(tab.id, tab.groupId);
      const url = tab.pendingUrl || tab.url || "";
      if (url || owner) {
        emitTabStateSync(state, hub, {
          ...(url ? { tabs: { [tab.id]: url } } : {}),
          ...(owner ? { tab_owners: { [tab.id]: owner } } : {}),
        });
      }
    }
  } catch {}
}

export async function handleTabReplaced(ctx, addedTabId, removedTabId) {
  const { state, policy, cdp, hub, watcherManager } = ctx;
  try {
    await state.bootstrapReady;
    getTabRegistry(state).onTabReplaced(addedTabId, removedTabId);
    state.workflowRecordedTabs.delete(removedTabId);
    state.sidepanelEnabledTabs.delete(removedTabId);
    state.groupingTabIds?.delete(removedTabId);
    state.pendingTabInitPromises?.delete(removedTabId);
    state.actionClickedTabs?.delete(removedTabId);
    state.pendingContextPrefills?.delete(removedTabId);
    state.faviconBadgedTabs?.delete(removedTabId);
    state.audioKeepaliveTabs?.delete(removedTabId);
    state.tabUrlCache?.delete(removedTabId);
    clearTabFrameCache(removedTabId);
    cdp?.onTabReplaced?.(addedTabId, removedTabId);
    if (cdp?.localNetworkGuard?.onTabReplaced) {
      cdp.localNetworkGuard.onTabReplaced(addedTabId, removedTabId);
    } else {
      cdp?.localNetworkGuard?.cancelDeferredAgentNavigation?.(removedTabId);
    }
    watcherManager?.clearTabState?.(removedTabId);
    persistSessionState(state);
    let addedUrl = "";
    let addedOwner = null;
    try {
      const addedTab = await chrome.tabs.get(addedTabId);
      addedUrl = addedTab?.pendingUrl || addedTab?.url || "";
      addedOwner = getTabRegistry(state).getTabOwnerScope(addedTabId, addedTab?.groupId);
    } catch {}
    emitTabStateSync(state, hub, {
      tabs: {
        [removedTabId]: null,
        ...(addedUrl ? { [addedTabId]: addedUrl } : {}),
      },
      tab_owners: {
        [removedTabId]: null,
        ...(addedOwner ? { [addedTabId]: addedOwner } : {}),
      },
    });
    broadcastGroupedTabs(state, policy);
  } catch {}
}

export async function handleTabAttached(ctx, tabId, attachInfo) {
  const { state, policy } = ctx;
  try {
    await state.bootstrapReady;
    getTabRegistry(state).onTabWindowChanged(tabId, attachInfo?.newWindowId);
    persistSessionState(state);
    broadcastGroupedTabs(state, policy, attachInfo?.newWindowId ?? null);
  } catch {}
}

export async function handleTabDetached(ctx, _tabId, detachInfo) {
  const { state, policy } = ctx;
  try {
    await state.bootstrapReady;
    broadcastGroupedTabs(state, policy, detachInfo?.oldWindowId ?? null);
  } catch {}
}

export async function handleTabActivated(ctx, { tabId, windowId } = {}) {
  const { state, policy, cdp, hub, ui, faviconAlarmPrefix } = ctx;
  try {
    await state.bootstrapReady;
    const bounceTabs = cdp?._dialogBounceTabs;
    if (
      bounceTabs instanceof Set &&
      bounceTabs.size > 0 &&
      (bounceTabs.has(tabId) ||
        (typeof windowId === "number" && bounceTabs.has(`window:${windowId}`)))
    ) {
      return;
    }
    const anyTurnRunning = getTurnRegistry(state).count() > 0;
    if (state.faviconBadgedTabs?.has(tabId)) {
      const pendingRestoreAlarm = await chrome.alarms
        ?.get?.(`${faviconAlarmPrefix}${tabId}`)
        .catch(() => null);
      if (pendingRestoreAlarm || !anyTurnRunning) {
        ui?.setTabFaviconStatus?.(tabId, "restore")?.catch?.(() => {});
      }
    }
    const tab = await chrome.tabs.get(tabId);
    if (
      bounceTabs instanceof Set &&
      bounceTabs.size > 0 &&
      typeof tab?.windowId === "number" &&
      bounceTabs.has(`window:${tab.windowId}`)
    ) {
      return;
    }
    const effectiveUrl = tab.pendingUrl || tab.url || "";
    rememberTabUrl(state, tab.id, effectiveUrl);
    const ownerSession = await resolveTabOwnerSession(state, tab, { allowAdopt: true });
    if (ownerSession && ownerSession !== state.sessionKey) {
      switchActiveSession(state, { sessionKey: ownerSession });
      if (getTurnRegistry(state).count() === 0) {
        const snap = getSessionChatSnapshot(state, ownerSession);
        state.activeChatId = snap.chatId;
        state.activeConversationId = snap.conversationId;
        state.chatTranscript = snap.transcript;
      }
    }
    if (ownerSession) {
      await syncSidepanelScope(state);
    }
    const inFocused = await isInLastFocusedWindow(tab.windowId);
    const tabReg = getTabRegistry(state);
    tabReg.recordTabGroup(tab.id, tab.groupId);
    const ownerScope = tabReg.getTabOwnerScope(tab.id, tab.groupId);
    emitTabStateSync(state, hub, {
      ...(inFocused ? { active_tab_id: tab.id } : {}),
      ...(tab.windowId != null ? { active_by_window: { [String(tab.windowId)]: tab.id } } : {}),
      tabs: { [tab.id]: effectiveUrl },
      tab_owners: { [tab.id]: ownerScope },
    });
    const strip = await getSessionTabStripPayload(state, policy, tab.windowId, {
      sessionKey: ownerSession,
      tabId: tab.id,
    });
    broadcastToSidepanels(state, {
      type: "active_tab_update",
      windowId: tab.windowId,
      tabId: tab.id,
      anyTabAttached: (cdp.attachedTabs?.size || 0) > 0,
      activeTab: {
        id: tab.id,
        windowId: tab.windowId,
        title: tab.title || "",
        url: tab.url || "",
        attached: cdp.attachedTabs.has(tab.id),
      },
      groupedTabs: strip.groupedTabs,
      sessionGroup: strip.sessionGroup,
      availableTabs: strip.availableTabs,
    });
    if (state.workflowRecordingActive && /^https?:\/\//i.test(effectiveUrl)) {
      const check = policy.validateUrl(effectiveUrl);
      if (check.allowed) {
        await runIsolatedScript(cdp, tab.id, installWorkflowRecorderInPage, [], { allFrames: true }).catch(() => {});
        state.workflowRecordedTabs.add(tab.id);
        persistSessionState(state);
      }
    }
  } catch {}
}

export async function handleTabUpdated(ctx, tabId, changeInfo, tab) {
  const { state, policy, cdp, hub, watcherManager, scheduleOwnerSync } = ctx;
  try {
    await state.bootstrapReady;
    const effectiveUrl = changeInfo.url || tab.pendingUrl || tab.url || "";
    rememberTabUrl(state, tabId, effectiveUrl);
    if (changeInfo.url || changeInfo.status === "loading") {
      clearTabFrameCache(tabId);
    }
    if (changeInfo.status === "complete") {
      cdp.localNetworkGuard?.cancelDeferredAgentNavigation?.(tabId);
    }
    if (changeInfo.url || tab.pendingUrl) {
      if (effectiveUrl && !policy.validateUrl(effectiveUrl).allowed) {
        await cdp.noteTabDestination(tabId, effectiveUrl).catch(() => {});
      }
      const inFocused = tab.active ? await isInLastFocusedWindow(tab.windowId) : false;
      const tabReg = getTabRegistry(state);
      tabReg.recordTabGroup(tabId, tab.groupId);
      const ownerScope = tabReg.getTabOwnerScope(tabId, tab.groupId);
      emitTabStateSync(state, hub, {
        ...(inFocused ? { active_tab_id: tabId } : {}),
        ...(tab.active && tab.windowId != null
          ? { active_by_window: { [String(tab.windowId)]: tabId } }
          : {}),
        tabs: { [tabId]: effectiveUrl },
        tab_owners: { [tabId]: ownerScope },
      });
    }
    if (changeInfo.groupId !== undefined) {
      const tabReg = getTabRegistry(state);
      tabReg.recordTabGroup(tabId, changeInfo.groupId);
      // P2-4: Emit owner delta immediately when a tab joins/leaves a group.
      scheduleOwnerSync?.({ tabIds: [tabId] });
      broadcastGroupedTabs(state, policy, tab.windowId);
    }
    if (
      state.workflowRecordingActive &&
      changeInfo.status === "complete" &&
      tab.active &&
      /^https?:\/\//i.test(tab.url || "")
    ) {
      const check = policy.validateUrl(tab.url || "");
      if (check.allowed) {
        await runIsolatedScript(cdp, tabId, installWorkflowRecorderInPage, [], { allFrames: true }).catch(() => {});
        state.workflowRecordedTabs.add(tabId);
        persistSessionState(state);
      }
    }
    if ((changeInfo.status === "complete" || changeInfo.url) && effectiveUrl) {
      watcherManager?.handleTabNavigation?.(tabId, effectiveUrl, tab?.title || "")?.catch?.(() => {});
    }
    if (tab.active && (changeInfo.url || changeInfo.title || changeInfo.favIconUrl)) {
      const ownerSession = await resolveTabOwnerSession(state, tab, { allowAdopt: false });
      const strip = await getSessionTabStripPayload(state, policy, tab.windowId, {
        sessionKey: ownerSession,
        tabId: tab.id,
      });
      broadcastToSidepanels(state, {
        type: "active_tab_update",
        windowId: tab.windowId,
        tabId: tab.id,
        anyTabAttached: (cdp.attachedTabs?.size || 0) > 0,
        activeTab: {
          id: tab.id,
          windowId: tab.windowId,
          title: tab.title || "",
          url: tab.url || "",
          attached: cdp.attachedTabs.has(tab.id),
        },
        groupedTabs: strip.groupedTabs,
        sessionGroup: strip.sessionGroup,
        availableTabs: strip.availableTabs,
      });
    }
  } catch {}
}

export async function handleTabRemoved(ctx, tabId) {
  const { state, policy, cdp, hub, watcherManager, faviconAlarmPrefix } = ctx;
  try {
    await state.bootstrapReady;
    getTabRegistry(state).onTabRemoved(tabId);
    state.workflowRecordedTabs.delete(tabId);
    state.sidepanelEnabledTabs.delete(tabId);
    state.groupingTabIds?.delete(tabId);
    state.pendingTabInitPromises?.delete(tabId);
    state.actionClickedTabs?.delete(tabId);
    state.pendingContextPrefills?.delete(tabId);
    state.faviconBadgedTabs?.delete(tabId);
    state.audioKeepaliveTabs?.delete(tabId);
    state.tabUrlCache?.delete(tabId);
    clearTabFrameCache(tabId);
    cdp.localNetworkGuard?.cancelDeferredAgentNavigation?.(tabId);
    watcherManager?.clearTabState?.(tabId);
    try {
      chrome.alarms?.clear?.(`${faviconAlarmPrefix}${tabId}`)?.catch?.(() => {});
    } catch {}
    if (state.chatTurnTabIds instanceof Map) {
      for (const [cid, tid] of state.chatTurnTabIds.entries()) {
        if (tid === tabId) state.chatTurnTabIds.delete(cid);
      }
    }
    persistSessionState(state);
    emitTabStateSync(state, hub, {
      tabs: { [tabId]: null },
      tab_owners: { [tabId]: null },
    });
    broadcastToSidepanels(state, {
      type: "debugger_state_update",
      anyTabAttached: (cdp.attachedTabs?.size || 0) > 0,
    });
    broadcastGroupedTabs(state, policy);
  } catch {}
}

export async function handleTabGroupUpdated(ctx, group) {
  const { state, policy } = ctx;
  try {
    await state.bootstrapReady;
    broadcastGroupedTabs(state, policy, group?.windowId ?? null);
  } catch {}
}

export async function handleTabGroupRemoved(ctx, group) {
  const { state, policy } = ctx;
  try {
    await state.bootstrapReady;
    pruneRemovedGroup(state, group?.id);
    persistSessionState(state);
    broadcastGroupedTabs(state, policy, group?.windowId ?? null);
  } catch {}
}

export async function handleWindowFocusChanged(ctx, windowId) {
  const { state, policy, cdp, hub } = ctx;
  if (typeof chrome === "undefined" || windowId === chrome.windows?.WINDOW_ID_NONE) return;
  try {
    await state.bootstrapReady;
    const [tab] = await chrome.tabs.query({ active: true, windowId });
    if (!tab || tab.id == null) return;
    rememberTabUrl(state, tab.id, tab.pendingUrl || tab.url || "");
    const ownerSession = await resolveTabOwnerSession(state, tab, { allowAdopt: true });
    if (ownerSession && ownerSession !== state.sessionKey) {
      switchActiveSession(state, { sessionKey: ownerSession });
      if (getTurnRegistry(state).count() === 0) {
        const snap = getSessionChatSnapshot(state, ownerSession);
        state.activeChatId = snap.chatId;
        state.activeConversationId = snap.conversationId;
        state.chatTranscript = snap.transcript;
      }
    }
    const ownerScope = getTabRegistry(state).getTabOwnerScope(tab.id, tab.groupId);
    emitTabStateSync(state, hub, {
      active_tab_id: tab.id,
      ...(tab.windowId != null ? { active_by_window: { [String(tab.windowId)]: tab.id } } : {}),
      tabs: { [tab.id]: tab.pendingUrl || tab.url || "" },
      tab_owners: { [tab.id]: ownerScope },
    });
    const strip = await getSessionTabStripPayload(state, policy, tab.windowId, {
      sessionKey: ownerSession,
      tabId: tab.id,
    });
    broadcastToSidepanels(state, {
      type: "active_tab_update",
      windowId: tab.windowId,
      tabId: tab.id,
      anyTabAttached: (cdp.attachedTabs?.size || 0) > 0,
      activeTab: {
        id: tab.id,
        windowId: tab.windowId,
        title: tab.title || "",
        url: tab.url || "",
        attached: cdp.attachedTabs.has(tab.id),
      },
      groupedTabs: strip.groupedTabs,
      sessionGroup: strip.sessionGroup,
      availableTabs: strip.availableTabs,
    });
  } catch {}
}
