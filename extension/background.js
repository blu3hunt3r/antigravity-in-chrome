/**
 * Antigravity in Chrome — Manifest V3 Background Service Worker composition root.
 *
 * Keeps synchronous top-level MV3 listener registration (`chrome.tabs`, `chrome.tabGroups`,
 * `chrome.windows`, `chrome.alarms`, `chrome.runtime`, `chrome.action`, `chrome.commands`,
 * `chrome.contextMenus`, `chrome.notifications`) and delegates all Hub event routing, turn
 * lifecycle, tool invocation, scheduled-run tracking, owner sync, and tab events to focused
 * ES modules under `./lib/`.
 */

import { CdpManager } from "./lib/cdp.js";
import { createWindow, focusWindow } from "./lib/chrome_tab_guard.js";
import { invokeContentRpc } from "./lib/content_rpc.js";
import { createSessionControlKeyStore } from "./lib/control_auth.js";
import { dispatchHubMessage } from "./lib/hub_events/router.js";
import { dispatchWatcherRun } from "./lib/hub_events/scheduled_runs.js";
import { handleHubStatusChange } from "./lib/hub_events/session_events.js";
import { createToolInvocationRunner } from "./lib/hub_events/tool_invocations.js";
import { createModeMemory } from "./lib/mode_memory.js";
import { createIdbStorage, dropLegacySavedModes } from "./lib/mode_store.js";
import { createOwnerSyncScheduler } from "./lib/owner_sync.js";
import { createPageWatcherManager } from "./lib/page_watchers.js";
import { buildChatCancel } from "./lib/panel_commands/outbound.js";
import { ExtensionPolicy } from "./lib/policy.js";
import { HubSocketClient, fetchNativePairingInfo } from "./lib/protocol.js";
import {
  runScheduledTask,
  sanitizeWorkflowStep,
  syncScheduleAlarms,
} from "./lib/schedules_workflows.js";
import { secureStore } from "./lib/secure_store.js";
import { registerSidepanelBridge } from "./lib/sidepanel_bridge.js";
import {
  FAVICON_RESTORE_ALARM_PREFIX,
  IDLE_CDP_DETACH_ALARM,
  IDLE_GROUP_CLEANUP_ALARM,
  IDLE_OVERLAY_HIDE_ALARM,
  createSwLifecycle,
  runBoundedCleanup,
} from "./lib/sw_lifecycle.js";
import {
  MAX_WORKFLOW_STEPS,
  broadcastToSidepanels,
  countActiveTurns,
  createSwState,
  getHistorySummary,
  getTurnRegistry,
  hydrateChatHistory,
  hydrateSessionState,
  notifyUser,
  persistSessionState,
  updateBadge,
} from "./lib/sw_state.js";
import {
  handleTabActivated,
  handleTabAttached,
  handleTabCreated,
  handleTabDetached,
  handleTabGroupRemoved,
  handleTabGroupUpdated,
  handleTabRemoved,
  handleTabReplaced,
  handleTabUpdated,
  handleWindowFocusChanged,
} from "./lib/tab_events.js";
import {
  CONTEXT_MENU_ITEMS,
  adoptSessionGroupForTab,
  getSessionTabStripPayload,
  handleContextMenuClick,
  resolveTabOwnerSession,
  resolveTargetTab,
  syncSidepanelScope,
  toggleSidepanelForTab as toggleSidepanelForTabState,
} from "./lib/tab_manager.js";
import { getTabRegistry } from "./lib/tab_registry.js";
import { pushOverlay, resetEmulatedTabs } from "./lib/tool_executor.js";

const policy = new ExtensionPolicy();
const cdp = new CdpManager({ policy });
const state = createSwState();
state.cdp = cdp;
state.autoMutedTabs = cdp.autoMutedTabs;
state.localNetworkGuard = cdp.localNetworkGuard;
state.tabUrlCache = state.tabUrlCache instanceof Map ? state.tabUrlCache : new Map();
state.currentPlanChatId = state.currentPlanChatId || null;

function rememberTabUrl(tabId, url) {
  if (Number.isInteger(tabId) && typeof url === "string" && url) {
    state.tabUrlCache.set(tabId, url);
  }
}

cdp.onAutoMutedChange = () => {
  if (state.bootstrapDone) persistSessionState(state);
};

let guardPersistTimer = null;
cdp.localNetworkGuard?.setOnChange?.(() => {
  if (!state.bootstrapDone || guardPersistTimer != null) return;
  guardPersistTimer = setTimeout(() => {
    guardPersistTimer = null;
    persistSessionState(state);
  }, 50);
  guardPersistTimer?.unref?.();
});

// W5_MODES: user permission-mode choices kept in extension-origin IndexedDB (never chrome.storage.local).
const modeMemory = createModeMemory({ storage: createIdbStorage() });
dropLegacySavedModes().catch(() => {});

// Broadcast updated attach state to Side Panel immediately when Chrome's debugger infobar Cancel is clicked
cdp.onDetachCallback = (tabId) => {
  (async () => {
    try {
      await state.bootstrapReady;
      const detachedTab = await chrome.tabs.get(tabId).catch(() => null);
      const targetTab = detachedTab?.active
        ? detachedTab
        : detachedTab?.windowId != null
          ? (await chrome.tabs.query({ active: true, windowId: detachedTab.windowId }).catch(() => []))[0] || null
          : await resolveTargetTab().catch(() => null);
      const anyTabAttached = (cdp.attachedTabs?.size || 0) > 0;
      if (!targetTab) {
        broadcastToSidepanels(state, { type: "debugger_state_update", anyTabAttached });
        return;
      }
      const ownerSession = await resolveTabOwnerSession(state, targetTab, { allowAdopt: false });
      const strip = await getSessionTabStripPayload(state, policy, targetTab.windowId, {
        sessionKey: ownerSession,
        tabId: targetTab.id,
      });
      broadcastToSidepanels(state, {
        type: "active_tab_update",
        windowId: targetTab.windowId,
        tabId: targetTab.id,
        anyTabAttached,
        activeTab: {
          id: targetTab.id,
          windowId: targetTab.windowId,
          title: targetTab.title || "",
          url: targetTab.url || "",
          attached: cdp.attachedTabs.has(targetTab.id),
        },
        groupedTabs: strip.groupedTabs,
        sessionGroup: strip.sessionGroup,
        availableTabs: strip.availableTabs,
      });
    } catch {}
  })();
};

// --- Shared Service Worker Context & Hub Client ---

const ctx = {
  state,
  policy,
  cdp,
  hub: null,
  modeMemory,
  watcherManager: null,
  toolRunner: null,
  scheduleOwnerSync: null,
  faviconAlarmPrefix: FAVICON_RESTORE_ALARM_PREFIX,
  idle: null,
  localGuard: null,
  ui: null,
};

const lifecycle = createSwLifecycle(ctx);
ctx.idle = lifecycle.idle;
ctx.localGuard = lifecycle.localGuard;
ctx.ui = lifecycle.ui;

const hub = new HubSocketClient({
  rolePrefix: "bg",
  controlKeyStore: createSessionControlKeyStore(),
  preferNativeBridge:
    typeof chrome !== "undefined" && typeof chrome.runtime?.connectNative === "function",
  allowNativeFallback: true,
  onStatus: (status) => {
    handleHubStatusChange(ctx, status);
    if (!status?.authenticated && (state.faviconBadgedTabs?.size || 0) > 0) {
      lifecycle.ui.restoreAllTabPresence().catch(() => {});
    }
  },
  onMessage: (msg) => {
    const res = dispatchHubMessage(ctx, msg);
    if (msg?.type === "auth_ok") {
      lifecycle.managedPolicy.syncToHub();
    }
    return res;
  },
});
ctx.hub = hub;

const toolRunner = createToolInvocationRunner(ctx);
ctx.toolRunner = toolRunner;

const watcherManager = createPageWatcherManager({
  state,
  policy,
  storage: secureStore,
  notifyUser,
  invokeContentRpc,
  broadcastToSidepanels: (msg) => broadcastToSidepanels(state, msg),
  onTriggerPrompt: async (trigger) => dispatchWatcherRun(ctx, trigger),
});
ctx.watcherManager = watcherManager;

cdp.setNetworkResponseListener((tabId, entry) => {
  const cachedUrl = state.tabUrlCache?.get(tabId) || "";
  if (cachedUrl) {
    watcherManager.handleNetworkEvent(tabId, cachedUrl, entry).catch(() => {});
    return;
  }
  if (typeof chrome !== "undefined" && chrome.tabs?.get) {
    chrome.tabs
      .get(tabId)
      .then((tab) => {
        const tabUrl = tab?.pendingUrl || tab?.url || "";
        if (!tabUrl) return;
        rememberTabUrl(tabId, tabUrl);
        return watcherManager.handleNetworkEvent(tabId, tabUrl, entry);
      })
      .catch(() => {});
  }
});

// Coalesced `tab_state_sync` ownership deltas on every TabRegistry / TurnRegistry change.
const scheduleOwnerSync = createOwnerSyncScheduler(state, hub);
ctx.scheduleOwnerSync = scheduleOwnerSync;
getTabRegistry(state).setOwnershipChangeListener(scheduleOwnerSync);
getTurnRegistry(state).setChangeListener(scheduleOwnerSync);

registerSidepanelBridge(ctx, { performEmergencyStopCleanup: lifecycle.ui.performEmergencyStopCleanup });

// --- Synchronous Top-Level MV3 Event Listeners ---

chrome.notifications?.onClicked?.addListener(async (notifId) => {
  try {
    chrome.notifications?.clear?.(notifId);
    let win = await chrome.windows?.getLastFocused?.({ windowTypes: ["normal"] }).catch(() => null);
    if (!win || win.id == null) {
      const allWins = await chrome.windows?.getAll?.({ windowTypes: ["normal"] }).catch(() => []);
      win = (Array.isArray(allWins) && allWins[0]) || null;
    }
    if (win?.id != null) {
      await focusWindow(win.id, { restoreMinimized: true, reason: "user_gesture", userGesture: true }).catch(() => {});
    } else if (chrome.windows?.create) {
      await createWindow({ focused: true }, { reason: "user_gesture", userGesture: true }).catch(() => {});
    }
  } catch {}
});

function toggleSidepanelForTab(tab) {
  return toggleSidepanelForTabState(state, policy, tab);
}

chrome.action?.onClicked?.addListener((tab) => {
  toggleSidepanelForTab(tab);
});

chrome.commands?.onCommand?.addListener((command, tab) => {
  if (command === "toggle-side-panel") {
    if (tab && typeof tab.id === "number") {
      toggleSidepanelForTab(tab);
      return;
    }
    (async () => {
      try {
        const [active] = await chrome.tabs
          .query({ active: true, lastFocusedWindow: true, windowType: "normal" })
          .catch(() => []);
        const target = active || (await resolveTargetTab().catch(() => null));
        if (target && typeof target.id === "number") {
          toggleSidepanelForTab(target);
        }
      } catch {}
    })();
    return;
  }
  if (command === "stop-antigravity") {
    (async () => {
      try {
        await state.bootstrapReady;
        const turnIds = new Set();
        for (const rec of getTurnRegistry(state).list()) {
          if (rec?.turnId) turnIds.add(rec.turnId);
        }
        for (const tid of turnIds) {
          hub.send(buildChatCancel({ turnId: tid }));
        }
        hub.send({ type: "emergency_stop" });
        await lifecycle.ui.performEmergencyStopCleanup();
        broadcastToSidepanels(state, { type: "emergency_stop_ack" });
      } catch {}
    })();
  }
});

let contextMenusChain = Promise.resolve();
function registerContextMenus({ force = false } = {}) {
  if (!chrome.contextMenus?.create) return Promise.resolve();
  const next = contextMenusChain
    .catch(() => {})
    .then(async () => {
      try {
        if (!force && chrome.storage?.session?.get) {
          const flag = await chrome.storage.session.get(["contextMenusRegistered"]).catch(() => null);
          if (flag?.contextMenusRegistered) return;
        }
        if (typeof chrome.contextMenus.removeAll === "function") {
          await new Promise((resolve) => {
            try {
              const maybePromise = chrome.contextMenus.removeAll(() => {
                void chrome.runtime?.lastError;
                resolve();
              });
              if (maybePromise && typeof maybePromise.then === "function") {
                maybePromise.then(resolve, resolve);
              }
            } catch {
              resolve();
            }
          });
        }
        for (const item of CONTEXT_MENU_ITEMS) {
          try {
            chrome.contextMenus.create(item, () => {
              void chrome.runtime?.lastError;
            });
          } catch {}
        }
        await chrome.storage?.session?.set?.({ contextMenusRegistered: true }).catch(() => {});
      } catch {}
    });
  contextMenusChain = next;
  return next;
}

chrome.contextMenus?.onClicked?.addListener(async (info, tab) => {
  // Open Side Panel synchronously inside the user gesture BEFORE awaiting bootstrapReady.
  if (tab && typeof tab.id === "number") {
    try {
      chrome.sidePanel
        ?.setOptions?.({ tabId: tab.id, path: `sidepanel.html?tabId=${tab.id}`, enabled: true })
        ?.catch?.(() => {});
      chrome.sidePanel?.open?.({ tabId: tab.id })?.catch?.(() => {});
    } catch {}
  }
  try {
    await state.bootstrapReady;
    await handleContextMenuClick(state, policy, info, tab);
  } catch {}
});

try {
  chrome.tabs?.onCreated?.addListener((tab) => handleTabCreated(ctx, tab));
  chrome.tabs?.onReplaced?.addListener((addedTabId, removedTabId) =>
    handleTabReplaced(ctx, addedTabId, removedTabId)
  );
  chrome.tabs?.onAttached?.addListener((tabId, attachInfo) => handleTabAttached(ctx, tabId, attachInfo));
  chrome.tabs?.onDetached?.addListener((tabId, detachInfo) => handleTabDetached(ctx, tabId, detachInfo));
} catch {}

chrome.tabs.onActivated.addListener((info) => handleTabActivated(ctx, info));
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => handleTabUpdated(ctx, tabId, changeInfo, tab));
chrome.tabs.onRemoved.addListener((tabId) => handleTabRemoved(ctx, tabId));

try {
  chrome.tabGroups?.onUpdated?.addListener((group) => handleTabGroupUpdated(ctx, group));
  chrome.tabGroups?.onRemoved?.addListener((group) => handleTabGroupRemoved(ctx, group));
} catch {}

try {
  chrome.windows?.onFocusChanged?.addListener((windowId) => handleWindowFocusChanged(ctx, windowId));
} catch {}

chrome.alarms.onAlarm.addListener(async (alarm) => {
  await state.bootstrapReady;
  if (alarm.name === "hub_keepalive") {
    const res = hub.handleKeepaliveAlarm();
    if (
      res === "stopped" &&
      hub.preferNativeBridge &&
      typeof chrome !== "undefined" &&
      typeof chrome.runtime?.connectNative === "function" &&
      state.hubStatus?.state !== "forbidden"
    ) {
      hub.connect();
    }
    return;
  }
  if (alarm.name === IDLE_OVERLAY_HIDE_ALARM) {
    lifecycle.idle.runIdleOverlayHide().catch(() => {});
    return;
  }
  if (alarm.name === IDLE_CDP_DETACH_ALARM) {
    lifecycle.idle.runIdleCdpDetach().catch(() => {});
    return;
  }
  if (alarm.name === IDLE_GROUP_CLEANUP_ALARM) {
    lifecycle.idle.runIdleGroupCleanup().catch(() => {});
    return;
  }
  if (alarm.name.startsWith(FAVICON_RESTORE_ALARM_PREFIX)) {
    const tid = Number(alarm.name.slice(FAVICON_RESTORE_ALARM_PREFIX.length));
    if (Number.isInteger(tid)) {
      const hasPendingApproval = [...(state.pendingApprovals?.values?.() || [])].some(
        (ap) => ap && (ap.tabId === tid || ap.tab_id === tid)
      );
      if (!lifecycle.ui.isTabOwnedByActiveTurn(tid) && !hasPendingApproval) {
        lifecycle.ui.handleFaviconRestoreAlarm(tid).catch(() => {});
      }
    }
    return;
  }
  if (alarm.name.startsWith("sched:")) {
    const id = alarm.name.slice("sched:".length);
    const task = state.scheduledTasks.find((t) => t.id === id && t.enabled);
    if (task) {
      runScheduledTask(ctx, task).catch(() => {});
    }
  }
});

chrome.runtime.onMessage.addListener((msg, sender) => {
  if (sender.id !== chrome.runtime.id) return;
  const senderTabId = typeof sender?.tab?.id === "number" ? sender.tab.id : null;
  (async () => {
    try {
      await state.bootstrapReady;
      if (msg?.type === "inpage_emergency_stop") {
        if (sender?.frameId !== 0) return;
        if (senderTabId == null || !state.overlayTabs?.has(senderTabId)) return;
        const turns = getTurnRegistry(state);
        const activeList = turns.list();
        const primary = turns.getPrimary();
        const ownedByActiveTurn =
          activeList.some((t) => t.tabId === senderTabId) ||
          Boolean(state.turnCreatedTabs?.has(senderTabId)) ||
          Boolean(
            activeList.length > 0 &&
              primary?.tabId == null &&
              state.tabSessionKeys?.has(senderTabId)
          );
        if (ownedByActiveTurn) {
          await lifecycle.ui.performEmergencyStopCleanup();
          hub.send({ type: "emergency_stop" });
          broadcastToSidepanels(state, {
            type: "chat_canceled",
            message: "Stopped from in-browser Antigravity HUD.",
          });
        } else {
          toolRunner.abortInFlightTools("inpage_emergency_stop", { tabId: senderTabId });
          await runBoundedCleanup(resetEmulatedTabs(state, cdp, [senderTabId]), 2000);
          await runBoundedCleanup(pushOverlay(state, cdp, senderTabId, { action: "hide" }), 2000);
          await runBoundedCleanup(cdp.detach(senderTabId), 2000);
          persistSessionState(state);
          updateBadge(state);
        }
      } else if (msg?.type === "workflow_step_recorded" && state.workflowRecordingActive && msg.step) {
        if (senderTabId == null || !state.workflowRecordedTabs?.has(senderTabId)) return;
        const cleanStep = sanitizeWorkflowStep(msg.step);
        if (!cleanStep) return;
        if (state.recordedWorkflowSteps.length >= MAX_WORKFLOW_STEPS) {
          state.workflowStepLimitReached = true;
        } else {
          state.recordedWorkflowSteps.push(cleanStep);
          if (state.recordedWorkflowSteps.length >= MAX_WORKFLOW_STEPS) {
            state.workflowStepLimitReached = true;
          }
        }
        persistSessionState(state);
        broadcastToSidepanels(state, {
          type: "workflow_record_state",
          active: state.workflowRecordingActive,
          name: state.workflowRecordingName,
          steps: state.recordedWorkflowSteps,
          capped: state.workflowStepLimitReached,
        });
      } else if (msg?.type === "watcher_triggered") {
        if (sender?.frameId !== 0) return;
        if (sender?.tab?.id == null) return;
        await watcherManager.handleWatcherTriggered(msg, sender.tab);
      }
    } catch {}
  })();
});

async function configureDefaultSidepanelScope() {
  try {
    await chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: false });
    await chrome.sidePanel.setOptions({ enabled: false });
    await chrome.storage?.session?.set?.({ sidepanelScopeInitialized: true }).catch(() => {});
  } catch {}
}

chrome.runtime?.onInstalled?.addListener(() => {
  configureDefaultSidepanelScope().catch(() => {});
  registerContextMenus({ force: true }).catch(() => {});
});
chrome.runtime?.onStartup?.addListener(() => {
  configureDefaultSidepanelScope().catch(() => {});
  registerContextMenus({ force: true }).catch(() => {});
});

// --- Startup Bootstrap ---

async function bootstrap() {
  try {
    registerContextMenus().catch(() => {});
    try {
      const flag = await chrome.storage?.session?.get?.(["sidepanelScopeInitialized"]);
      if (!flag?.sidepanelScopeInitialized) {
        await configureDefaultSidepanelScope();
      }
    } catch {
      await configureDefaultSidepanelScope();
    }
    try {
      const existingKeepalive = await chrome.alarms.get("hub_keepalive");
      if (!existingKeepalive) {
        chrome.alarms.create("hub_keepalive", { periodInMinutes: 0.5 });
      }
    } catch {}
    lifecycle.idle.ensureIdleGroupCleanupAlarm();
    await lifecycle.managedPolicy.init();
    await hydrateSessionState(state, { reconcile: true });
    await hydrateChatHistory(state);
    await Promise.resolve(cdp.reconcileAttachedTargets?.()).catch(() => {});
    if (state.sessionGroups.size === 0) {
      const active = await resolveTargetTab().catch(() => null);
      if (active && active.groupId != null && active.groupId !== -1) {
        await adoptSessionGroupForTab(state, active);
      }
    }
    await syncSidepanelScope(state);
    const [stored, secureStored] = await Promise.all([
      chrome.storage.local.get([
        "hubUrl",
        "showAgentOverlay",
        "autoGroupTabs",
        "autoCloseAgentTabs",
        "humanMotionEnabled",
        "uiTheme",
        "selectedModel",
      ]),
      secureStore.get(["hubToken", "localAllowEvaluateJs", "scheduledTasks"]).catch(() => ({})),
    ]);
    if (typeof secureStored.localAllowEvaluateJs === "boolean") {
      state.localAllowEvaluateJs = secureStored.localAllowEvaluateJs;
      policy.allowEvaluateJs = state.localAllowEvaluateJs && !policy.isFeatureDisabled("evaluate_js");
    }
    if (typeof stored.showAgentOverlay === "boolean") state.showAgentOverlay = stored.showAgentOverlay;
    if (typeof stored.autoGroupTabs === "boolean") state.autoGroupTabs = stored.autoGroupTabs;
    if (typeof stored.autoCloseAgentTabs === "boolean") state.autoCloseAgentTabs = stored.autoCloseAgentTabs;
    if (typeof stored.humanMotionEnabled === "boolean") state.humanMotionEnabled = stored.humanMotionEnabled;
    if (["dark", "light", "system"].includes(stored.uiTheme)) state.uiTheme = stored.uiTheme;
    if (typeof stored.selectedModel === "string" && stored.selectedModel) {
      state.selectedModel = stored.selectedModel.slice(0, 128);
    }
    if (Array.isArray(secureStored.scheduledTasks)) {
      state.scheduledTasks = secureStored.scheduledTasks;
      await syncScheduleAlarms(state, { catchUp: true });
    }
    const loadedWatchers = await watcherManager.loadWatchers().catch(() => []);
    const hasEnabledWatchers = Array.isArray(loadedWatchers) && loadedWatchers.some((w) => w?.enabled);
    if (chrome.tabs?.query) {
      Promise.resolve().then(async () => {
        try {
          const openTabs = await chrome.tabs.query({}).catch(() => []);
          for (const t of Array.isArray(openTabs) ? openTabs : []) {
            const url = t?.pendingUrl || t?.url || "";
            if (Number.isInteger(t?.id) && url) {
              rememberTabUrl(t.id, url);
              if (hasEnabledWatchers && /^https?:\/\//i.test(url)) {
                await watcherManager.syncWatchersForTab(t.id, url).catch(() => {});
              }
            }
          }
        } catch {}
      });
    }
    // C-P3-4: mark bootstrapDone after all state hydration completes and BEFORE hub.connect().
    state.bootstrapDone = true;
    let shouldAutoPairAsync = false;
    const canPreferNative =
      Boolean(hub.preferNativeBridge) &&
      typeof chrome !== "undefined" &&
      typeof chrome.runtime?.connectNative === "function";
    if (secureStored.hubToken) {
      hub.configure(stored.hubUrl, secureStored.hubToken);
      hub.connect();
    } else if (canPreferNative) {
      hub.configure(stored.hubUrl, "");
      hub.connect();
      shouldAutoPairAsync = true;
    } else {
      updateBadge(state);
      shouldAutoPairAsync = true;
    }
    if (shouldAutoPairAsync) {
      Promise.resolve().then(async () => {
        try {
          const pair = await fetchNativePairingInfo();
          if (pair && pair.token && !hub.token) {
            await chrome.storage.local.set({ hubUrl: pair.hubUrl });
            await secureStore.set({ hubToken: pair.token });
            if (!hub.authenticated) {
              hub.configure(pair.hubUrl, pair.token);
              hub.connect({ prefetchedNativeInfo: pair });
            } else {
              hub.hubUrl = pair.hubUrl || hub.hubUrl;
              hub.token = pair.token.trim();
            }
          } else {
            updateBadge(state);
          }
        } catch {}
      });
    }
  } catch (err) {
    console.error("Antigravity background bootstrap failed:", err);
  } finally {
    state.bootstrapDone = true;
    broadcastToSidepanels(state, {
      type: "history_updated",
      history: getHistorySummary(state),
      activeChatId: state.activeChatId,
    });
  }
}

state.bootstrapReady = bootstrap();
cdp.setBootstrapReady(state.bootstrapReady);
