/**
 * Service Worker lifecycle helpers: LocalNetworkGuard turn hooks, idle CDP auto-detach &
 * overlay auto-hide timers/alarms, favicon status badges, and emergency-stop cleanup.
 */

import { ungroupTabs } from "./chrome_tab_guard.js";
import {
  DELIVERABLE_AUTO_RESTORE_MS,
  restoreAllFaviconBadges,
  restoreTabFaviconBadge,
  setTabFaviconBadge,
} from "./favicon_badge.js";
import { clearAllScheduledClaims, sweepScheduledRuns } from "./hub_events/scheduled_runs.js";
import { loadManagedPolicy, watchManagedPolicy } from "./managed_policy.js";
import { updateTabFaviconBadgeInPage } from "./page_picker.js";
import { buildManagedPolicySyncMessage } from "./panel_commands/outbound.js";
import { abortAllWorkflowReplays } from "./panel_commands/port_session.js";
import { scheduledScopeKey, sidepanelChatScopeKey } from "./scope.js";
import { dropAllPendingSends } from "./send_tracker.js";
import { dropQueuedScheduledTasks, stopWorkflowRecording } from "./schedules_workflows.js";
import {
  broadcastToSidepanels,
  clearAgentClipboardScopes,
  clearAllPendingApprovals,
  clearInFlightStepsForChat,
  clearTurnCreatedTabsForChat,
  countActiveTurns,
  getTurnRegistry,
  notifyUser,
  persistSessionState,
  updateBadge,
} from "./sw_state.js";
import { ungroupAgentTabs } from "./tab_manager.js";
import { getTabRegistry } from "./tab_registry.js";
import { clearAllOverlays, resetEmulatedTabs } from "./tool_executor.js";

export const IDLE_CDP_DETACH_ALARM = "agy_idle_cdp_detach";
export const IDLE_CDP_DETACH_MS = 28_000;
export const IDLE_OVERLAY_HIDE_ALARM = "agy_idle_overlay_hide";
export const IDLE_OVERLAY_HIDE_MS = 4_000;
export const FAVICON_RESTORE_ALARM_PREFIX = "agy_restore_favicon:";
export const IDLE_GROUP_CLEANUP_ALARM = "agy-idle-group-cleanup";
export const IDLE_GROUP_CLEANUP_PERIOD_MINUTES = 5;
export const DEFAULT_IDLE_GROUP_CLEANUP_MINUTES = 30;

/**
 * Resolve effective idle tab-group cleanup threshold in minutes:
 * enterprise managed policy -> chrome.storage.local `agyIdleGroupCleanupMinutes` -> default 30.
 * Returns `0` when explicitly disabled.
 */
export async function resolveIdleGroupCleanupMinutes({ policy = null, storage = null } = {}) {
  const managed = policy?.getManagedPolicy?.();
  if (
    managed &&
    managed.idle_group_cleanup_minutes !== null &&
    managed.idle_group_cleanup_minutes !== undefined &&
    Number.isFinite(Number(managed.idle_group_cleanup_minutes))
  ) {
    return Math.min(1440, Math.max(0, Math.floor(Number(managed.idle_group_cleanup_minutes))));
  }
  const store = storage || (typeof chrome !== "undefined" ? chrome.storage?.local : null);
  if (store && typeof store.get === "function") {
    try {
      const stored = await store.get(["agyIdleGroupCleanupMinutes"]);
      const raw = stored?.agyIdleGroupCleanupMinutes;
      if (raw !== undefined && raw !== null && raw !== "" && Number.isFinite(Number(raw))) {
        return Math.min(1440, Math.max(0, Math.floor(Number(raw))));
      }
    } catch {}
  }
  return DEFAULT_IDLE_GROUP_CLEANUP_MINUTES;
}

/**
 * Safely ungroup idle abandoned session tab groups without EVER closing user tabs,
 * and clear stale empty group IDs from `TabRegistry`.
 */
export async function cleanupIdleTabGroups({
  tabRegistry,
  turnRegistry = null,
  chromeTabGuard = null,
  idleMinutes = DEFAULT_IDLE_GROUP_CLEANUP_MINUTES,
  now = Date.now(),
} = {}) {
  const result = {
    disabled: false,
    ungroupedTabIds: [],
    clearedScopes: [],
    clearedGroupIds: [],
  };
  if (!Number.isFinite(idleMinutes) || idleMinutes <= 0) {
    result.disabled = true;
    return result;
  }
  if (!tabRegistry || typeof tabRegistry.findIdleWorkspaces !== "function") {
    return result;
  }

  const activeScopeKeys = new Set();
  const activeTurnTabIds = new Set();
  const turnsList = typeof turnRegistry?.list === "function" ? turnRegistry.list() : [];
  for (const t of turnsList) {
    if (!t) continue;
    if (t.sessionKey) activeScopeKeys.add(t.sessionKey);
    if (t.chatId) {
      activeScopeKeys.add(t.chatId);
      activeScopeKeys.add(sidepanelChatScopeKey(t.chatId));
    }
    if (t.scheduledRunId) {
      activeScopeKeys.add(t.scheduledRunId);
      activeScopeKeys.add(scheduledScopeKey(t.scheduledRunId));
    }
    if (t.scheduledTaskId) {
      activeScopeKeys.add(t.scheduledTaskId);
      activeScopeKeys.add(scheduledScopeKey(t.scheduledTaskId));
    }
    if (typeof t.tabId === "number") {
      activeTurnTabIds.add(t.tabId);
      const ownerScope = tabRegistry.findWorkspaceScopeByTabId?.(t.tabId);
      if (ownerScope) activeScopeKeys.add(ownerScope);
    }
  }

  const idleWorkspaces = tabRegistry.findIdleWorkspaces(idleMinutes * 60_000, activeScopeKeys, now);
  const idleSessionGroups =
    typeof tabRegistry.findIdleSessionGroups === "function"
      ? tabRegistry.findIdleSessionGroups(idleMinutes * 60_000, activeScopeKeys, now)
      : [];
  if (
    (!Array.isArray(idleWorkspaces) || idleWorkspaces.length === 0) &&
    (!Array.isArray(idleSessionGroups) || idleSessionGroups.length === 0)
  ) {
    return result;
  }

  const ungroupFn =
    typeof chromeTabGuard?.ungroupTabs === "function" ? chromeTabGuard.ungroupTabs : ungroupTabs;

  let liveTabs = null;
  if (typeof chrome !== "undefined" && typeof chrome.tabs?.query === "function") {
    try {
      const queried = await chrome.tabs.query({});
      if (Array.isArray(queried)) liveTabs = queried;
    } catch {}
  }

  const processedGroupIds = new Set();

  for (const entry of Array.isArray(idleWorkspaces) ? idleWorkspaces : []) {
    const scope = entry?.scope;
    const groupIds = Array.isArray(entry?.groupIds) ? entry.groupIds : [];
    const wsTabIds = Array.isArray(entry?.tabIds) ? entry.tabIds : [];
    if (!scope || (groupIds.length === 0 && wsTabIds.length > 0)) {
      continue;
    }

    const tabsToUngroup = new Set();
    let hasActiveTurnTabInGroup = false;
    if (groupIds.length > 0) {
      const groupSet = new Set(groupIds);
      if (Array.isArray(liveTabs)) {
        for (const t of liveTabs) {
          if (Number.isInteger(t?.id) && typeof t.groupId === "number" && groupSet.has(t.groupId)) {
            if (activeTurnTabIds.has(t.id)) {
              hasActiveTurnTabInGroup = true;
            } else {
              tabsToUngroup.add(t.id);
            }
          }
        }
      } else {
        for (const tid of wsTabIds) {
          if (!Number.isInteger(tid)) continue;
          if (activeTurnTabIds.has(tid)) {
            hasActiveTurnTabInGroup = true;
          } else {
            tabsToUngroup.add(tid);
          }
        }
      }
    }

    if (hasActiveTurnTabInGroup) continue;

    let ungroupOk = true;
    const ungroupList = [...tabsToUngroup];
    if (ungroupList.length > 0) {
      if (typeof ungroupFn !== "function") {
        ungroupOk = false;
      } else {
        try {
          const ugRes = await ungroupFn(ungroupList);
          if (ugRes && typeof ugRes === "object" && ugRes.ok === false) {
            ungroupOk = false;
          } else {
            result.ungroupedTabIds.push(...ungroupList);
          }
        } catch {
          ungroupOk = false;
        }
      }
    }

    if (ungroupOk && !hasActiveTurnTabInGroup) {
      const clearedIds = tabRegistry.clearWorkspaceGroups?.(scope) || [];
      for (const gid of clearedIds) processedGroupIds.add(gid);
      if (clearedIds.length > 0 || (groupIds.length === 0 && wsTabIds.length === 0)) {
        result.clearedScopes.push(scope);
        result.clearedGroupIds.push(...clearedIds);
      }
    }
  }

  for (const sg of Array.isArray(idleSessionGroups) ? idleSessionGroups : []) {
    const sessionKey = sg?.sessionKey;
    const gid = typeof sg?.groupId === "number" && sg.groupId !== -1 ? sg.groupId : null;
    if (!sessionKey) continue;
    if (gid != null && processedGroupIds.has(gid)) continue;

    const tabsToUngroup = new Set();
    let hasActiveTurnTabInGroup = false;
    if (gid != null) {
      if (Array.isArray(liveTabs)) {
        for (const t of liveTabs) {
          if (Number.isInteger(t?.id) && t.groupId === gid) {
            if (activeTurnTabIds.has(t.id)) {
              hasActiveTurnTabInGroup = true;
            } else {
              tabsToUngroup.add(t.id);
            }
          }
        }
      } else {
        for (const tid of Array.isArray(sg.tabIds) ? sg.tabIds : []) {
          if (!Number.isInteger(tid)) continue;
          if (activeTurnTabIds.has(tid)) {
            hasActiveTurnTabInGroup = true;
          } else {
            tabsToUngroup.add(tid);
          }
        }
      }
    }

    if (hasActiveTurnTabInGroup) continue;

    let ungroupOk = true;
    const ungroupList = [...tabsToUngroup];
    if (ungroupList.length > 0) {
      if (typeof ungroupFn !== "function") {
        ungroupOk = false;
      } else {
        try {
          const ugRes = await ungroupFn(ungroupList);
          if (ugRes && typeof ugRes === "object" && ugRes.ok === false) {
            ungroupOk = false;
          } else {
            result.ungroupedTabIds.push(...ungroupList);
          }
        } catch {
          ungroupOk = false;
        }
      }
    }

    if (ungroupOk && !hasActiveTurnTabInGroup) {
      const clearedIds = tabRegistry.clearSessionGroup?.(sessionKey) || [];
      for (const cgid of clearedIds) processedGroupIds.add(cgid);
      result.clearedScopes.push(sessionKey);
      result.clearedGroupIds.push(...clearedIds);
    }
  }

  return result;
}

export function runBoundedCleanup(promise, ms = 3000) {
  let timer = null;
  const timeout = new Promise((resolve) => {
    timer = setTimeout(resolve, ms);
    timer?.unref?.();
  });
  return Promise.race([Promise.resolve(promise).catch(() => {}), timeout]).finally(() => {
    if (timer != null) clearTimeout(timer);
  });
}

export function createSwLifecycle(ctx) {
  const { state, policy, cdp } = ctx;
  let idleCdpDetachTimer = null;
  let idleOverlayHideTimer = null;
  const _tabBadgeGen = new Map();

  function bumpSwTabBadgeGen(tabId) {
    const next = (_tabBadgeGen.get(tabId) || 0) + 1;
    _tabBadgeGen.set(tabId, next);
    return next;
  }

  async function notifyTurnStart(activeCount = null) {
    try {
      const guard = cdp.localNetworkGuard;
      if (!guard) return;
      const count = Math.max(1, Number(activeCount ?? countActiveTurns(state)) || 1);
      let tabIds = null;
      if (guard._activeTurnCount === 0 && chrome.tabs?.query) {
        const allTabs = await chrome.tabs.query({}).catch(() => []);
        tabIds = (Array.isArray(allTabs) ? allTabs : [])
          .map((t) => t?.id)
          .filter((id) => Number.isInteger(id));
      }
      if (typeof guard.syncTurnCount === "function") {
        guard.syncTurnCount(count, tabIds);
      } else {
        if (tabIds && typeof guard.seedExistingTabs === "function") guard.seedExistingTabs(tabIds);
        guard.setTurnActive?.(true);
      }
    } catch {}
  }

  function notifyTurnEnd({ forceReset = false } = {}) {
    try {
      const guard = cdp.localNetworkGuard;
      if (!guard) return;
      if (forceReset) {
        if (typeof guard.exitTurn === "function") guard.exitTurn({ forceReset: true });
        else guard.setTurnActive?.(false);
        return;
      }
      const remaining = countActiveTurns(state);
      if (typeof guard.syncTurnCount === "function") {
        guard.syncTurnCount(remaining);
      } else if (remaining === 0) {
        guard.setTurnActive?.(false);
      }
    } catch {}
  }

  function cancelOverlayHide() {
    if (idleOverlayHideTimer != null) {
      clearTimeout(idleOverlayHideTimer);
      idleOverlayHideTimer = null;
    }
    try {
      chrome.alarms?.clear?.(IDLE_OVERLAY_HIDE_ALARM)?.catch?.(() => {});
    } catch {}
  }

  async function runIdleOverlayHide() {
    idleOverlayHideTimer = null;
    try {
      await state.bootstrapReady;
      if (ctx.toolRunner?.getInFlightCount?.() > 0) return;
      if (countActiveTurns(state) > 0) return;
      if (state.recordingActive || state.recordingState?.recording) return;
      if ((state.overlayTabs?.size || 0) === 0) return;
      await clearAllOverlays(state, cdp).catch(() => {});
    } catch {}
  }

  function scheduleOverlayHide() {
    cancelOverlayHide();
    if (ctx.toolRunner?.getInFlightCount?.() > 0) return;
    if (countActiveTurns(state) > 0) return;
    if (state.recordingActive || state.recordingState?.recording) return;
    if ((state.overlayTabs?.size || 0) === 0) return;
    idleOverlayHideTimer = setTimeout(() => {
      runIdleOverlayHide().catch(() => {});
    }, IDLE_OVERLAY_HIDE_MS);
    idleOverlayHideTimer?.unref?.();
    try {
      chrome.alarms?.create?.(IDLE_OVERLAY_HIDE_ALARM, { delayInMinutes: 0.5 });
    } catch {}
  }

  function cancelCdpDetach() {
    if (idleCdpDetachTimer != null) {
      clearTimeout(idleCdpDetachTimer);
      idleCdpDetachTimer = null;
    }
    try {
      chrome.alarms?.clear?.(IDLE_CDP_DETACH_ALARM)?.catch?.(() => {});
    } catch {}
  }

  async function runIdleCdpDetach() {
    idleCdpDetachTimer = null;
    try {
      await state.bootstrapReady;
      if (ctx.toolRunner?.getInFlightCount?.() > 0) return;
      if (countActiveTurns(state) > 0) return;
      if (state.recordingActive || state.recordingState?.recording) return;
      if ((state.overlayTabs?.size || 0) > 0) {
        await clearAllOverlays(state, cdp).catch(() => {});
      }
      if ((cdp.attachedTabs?.size || 0) === 0) return;
      await resetEmulatedTabs(state, cdp).catch(() => {});
      await cdp.detachAll().catch(() => {});
      broadcastToSidepanels(state, {
        type: "debugger_state_update",
        anyTabAttached: (cdp.attachedTabs?.size || 0) > 0,
      });
    } catch {}
  }

  function scheduleCdpDetach() {
    cancelCdpDetach();
    if (ctx.toolRunner?.getInFlightCount?.() > 0) return;
    if (countActiveTurns(state) > 0) return;
    if (state.recordingActive || state.recordingState?.recording) return;
    if ((cdp.attachedTabs?.size || 0) === 0 && (state.overlayTabs?.size || 0) === 0) return;
    idleCdpDetachTimer = setTimeout(() => {
      runIdleCdpDetach().catch(() => {});
    }, IDLE_CDP_DETACH_MS);
    idleCdpDetachTimer?.unref?.();
    try {
      chrome.alarms?.create?.(IDLE_CDP_DETACH_ALARM, { delayInMinutes: 0.5 });
    } catch {}
  }

  function ensureIdleGroupCleanupAlarm() {
    try {
      if (!chrome.alarms?.create) return;
      chrome.alarms
        .get?.(IDLE_GROUP_CLEANUP_ALARM)
        ?.then?.((existing) => {
          if (!existing) {
            chrome.alarms.create(IDLE_GROUP_CLEANUP_ALARM, {
              periodInMinutes: IDLE_GROUP_CLEANUP_PERIOD_MINUTES,
            });
          }
        })
        ?.catch?.(() => {
          try {
            chrome.alarms.create(IDLE_GROUP_CLEANUP_ALARM, {
              periodInMinutes: IDLE_GROUP_CLEANUP_PERIOD_MINUTES,
            });
          } catch {}
        });
    } catch {}
  }

  async function runIdleGroupCleanup() {
    try {
      await state.bootstrapReady;
      const idleMinutes = await resolveIdleGroupCleanupMinutes({ policy });
      const res = await cleanupIdleTabGroups({
        tabRegistry: getTabRegistry(state),
        turnRegistry: getTurnRegistry(state),
        chromeTabGuard: { ungroupTabs },
        idleMinutes,
      });
      if (res.ungroupedTabIds.length > 0 || res.clearedScopes.length > 0) {
        persistSessionState(state);
      }
      return res;
    } catch {
      return { disabled: false, ungroupedTabIds: [], clearedScopes: [], clearedGroupIds: [] };
    }
  }

  let unwatchManagedPolicy = null;

  function syncManagedPolicyToHub() {
    try {
      if (!ctx.hub?.authenticated) return false;
      ctx.hub.send(buildManagedPolicySyncMessage(policy.getManagedPolicy()));
      return true;
    } catch {
      return false;
    }
  }

  async function initManagedPolicy() {
    try {
      const loaded = await loadManagedPolicy();
      policy.setManagedPolicy(loaded);
      state.managedPolicy = policy.getManagedPolicy();
      if (typeof unwatchManagedPolicy === "function") {
        unwatchManagedPolicy();
      }
      unwatchManagedPolicy = watchManagedPolicy((next) => {
        policy.setManagedPolicy(next);
        state.managedPolicy = policy.getManagedPolicy();
        syncManagedPolicyToHub();
      });
      syncManagedPolicyToHub();
      return state.managedPolicy;
    } catch {
      return policy.getManagedPolicy();
    }
  }

  function showModeNotice(notice) {
    notifyUser("Antigravity safety update", notice);
    broadcastToSidepanels(state, {
      type: "policy_state",
      ...(state.latestPolicyState ? { policy: state.latestPolicyState } : {}),
      notice,
    });
  }

  async function isPolicyAllowedWebTab(tabId) {
    if (typeof tabId !== "number" || !chrome.tabs?.get) return false;
    try {
      const tab = await chrome.tabs.get(tabId);
      const url = tab?.pendingUrl || tab?.url || "";
      return /^https?:\/\//i.test(url) && Boolean(policy.validateUrl(url).allowed);
    } catch {
      return false;
    }
  }

  async function setTabFaviconStatus(tabId, mode) {
    if (typeof tabId !== "number" || !chrome.scripting?.executeScript) return false;
    const gen = bumpSwTabBadgeGen(tabId);
    const alarmName = `${FAVICON_RESTORE_ALARM_PREFIX}${tabId}`;
    try {
      chrome.alarms?.clear?.(alarmName)?.catch?.(() => {});
    } catch {}
    const webAllowed = await isPolicyAllowedWebTab(tabId);
    if (_tabBadgeGen.get(tabId) !== gen) return false;
    if (!webAllowed) {
      if (state.faviconBadgedTabs?.delete(tabId)) {
        persistSessionState(state);
      }
      return false;
    }
    try {
      if (mode === "restore") {
        await restoreTabFaviconBadge(tabId, { policy });
        if (_tabBadgeGen.get(tabId) !== gen) return false;
        // Also clear any legacy favicon state left by earlier page_picker helper if present
        if (typeof updateTabFaviconBadgeInPage === "function") {
          await chrome.scripting
            .executeScript({
              target: { tabId, frameIds: [0] },
              world: "ISOLATED",
              func: updateTabFaviconBadgeInPage,
              args: ["restore"],
            })
            .catch(() => {});
        }
        if (_tabBadgeGen.get(tabId) !== gen) return false;
        state.faviconBadgedTabs?.delete(tabId);
      } else {
        const res = await setTabFaviconBadge(tabId, mode, {
          policy,
          autoRestoreMs: mode === "deliverable" ? DELIVERABLE_AUTO_RESTORE_MS : 0,
          onAutoRestore: (restoredTabId) => {
            if (_tabBadgeGen.get(restoredTabId) !== gen) return;
            if (state.faviconBadgedTabs?.delete(restoredTabId)) {
              persistSessionState(state);
            }
            try {
              chrome.alarms?.clear?.(`${FAVICON_RESTORE_ALARM_PREFIX}${restoredTabId}`)?.catch?.(() => {});
            } catch {}
          },
        });
        if (_tabBadgeGen.get(tabId) !== gen) return false;
        if (!res?.ok) return false;
        state.faviconBadgedTabs?.add(tabId);
        if (mode === "deliverable") {
          try {
            chrome.alarms?.create?.(alarmName, { delayInMinutes: 0.5 });
          } catch {}
        }
      }
      persistSessionState(state);
      return true;
    } catch {
      return false;
    }
  }

  async function handleFaviconRestoreAlarm(tabId) {
    if (!Number.isInteger(tabId)) return false;
    if (isTabOwnedByActiveTurn(tabId)) return false;
    if (state.pendingApprovals instanceof Map) {
      for (const ap of state.pendingApprovals.values()) {
        if (ap && (ap.tabId === tabId || ap.tab_id === tabId)) return false;
      }
    }
    return setTabFaviconStatus(tabId, "restore");
  }

  async function restoreAllTabPresence(extraTabIds = null) {
    const ids = new Set();
    if (typeof extraTabIds === "number") {
      ids.add(extraTabIds);
    } else if (Array.isArray(extraTabIds)) {
      for (const tid of extraTabIds) {
        if (typeof tid === "number") ids.add(tid);
      }
    }
    for (const tid of state.faviconBadgedTabs || []) {
      if (typeof tid === "number") ids.add(tid);
    }
    const gens = new Map();
    for (const tid of ids) {
      gens.set(tid, bumpSwTabBadgeGen(tid));
    }
    state.audioKeepaliveTabs?.clear?.();
    await restoreAllFaviconBadges([...ids], { policy }).catch(() => {});
    for (const tid of ids) {
      if (_tabBadgeGen.get(tid) !== gens.get(tid)) continue;
      state.faviconBadgedTabs?.delete(tid);
      try {
        chrome.alarms?.clear?.(`${FAVICON_RESTORE_ALARM_PREFIX}${tid}`)?.catch?.(() => {});
      } catch {}
    }
    if (ids.size > 0) persistSessionState(state);
  }

  async function performEmergencyStopCleanup() {
    const turns = getTurnRegistry(state);
    const stoppedTabIds = turns
      .list()
      .map((t) => t.tabId)
      .filter((id) => typeof id === "number");
    ctx.toolRunner?.abortInFlightTools?.("emergency_stop");
    abortAllWorkflowReplays(state, "emergency_stop");
    cancelCdpDetach();
    clearAllPendingApprovals(state);
    clearAgentClipboardScopes(state, null);
    state.recordingActive = false;
    state.recordingState = {
      ...(state.recordingState || { frames: 0, last_export: null, recordings: [] }),
      recording: false,
    };
    turns.clear();
    clearAllScheduledClaims(state);
    sweepScheduledRuns(state, { runningTurns: [], closeIsolatedTabs: true });
    dropAllPendingSends(state, { notifyPorts: false });
    state.turnStartedAtMs = 0;
    clearInFlightStepsForChat(state, null);
    clearTurnCreatedTabsForChat(state, null);
    notifyTurnEnd({ forceReset: true });
    dropQueuedScheduledTasks(state, "you pressed Stop");
    if (state.workflowRecordingActive) {
      await runBoundedCleanup(stopWorkflowRecording(ctx, { save: false }), 2000);
    }
    await runBoundedCleanup(resetEmulatedTabs(state, cdp), 2000);
    await Promise.all([
      runBoundedCleanup(clearAllOverlays(state, cdp), 3000),
      runBoundedCleanup(restoreAllTabPresence(stoppedTabIds), 2000),
      runBoundedCleanup(ungroupAgentTabs(state, policy), 3000),
      runBoundedCleanup(cdp.detachAll(), 3000),
    ]);
    persistSessionState(state);
    updateBadge(state);
  }

  function isTabOwnedByActiveTurn(tabId) {
    if (typeof tabId !== "number") return false;
    return getTurnRegistry(state)
      .list()
      .some((t) => t && t.tabId === tabId);
  }

  function getOtherActiveTurnTabIds(excludeChatId = null) {
    const ids = new Set();
    for (const t of getTurnRegistry(state).list()) {
      if (!t || typeof t.tabId !== "number") continue;
      if (excludeChatId && t.chatId === excludeChatId) continue;
      ids.add(t.tabId);
    }
    return ids;
  }

  return {
    idle: {
      cancelOverlayHide,
      runIdleOverlayHide,
      scheduleOverlayHide,
      cancelCdpDetach,
      runIdleCdpDetach,
      scheduleCdpDetach,
      ensureIdleGroupCleanupAlarm,
      runIdleGroupCleanup,
    },
    managedPolicy: {
      init: initManagedPolicy,
      syncToHub: syncManagedPolicyToHub,
    },
    localGuard: {
      notifyTurnStart,
      notifyTurnEnd,
    },
    ui: {
      showModeNotice,
      setTabFaviconStatus,
      handleFaviconRestoreAlarm,
      restoreAllTabPresence,
      runBoundedCleanup,
      performEmergencyStopCleanup,
      isTabOwnedByActiveTurn,
      getOtherActiveTurnTabIds,
    },
  };
}
