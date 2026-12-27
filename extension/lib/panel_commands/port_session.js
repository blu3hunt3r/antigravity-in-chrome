/**
 * Per-port Side Panel session lifecycle: `PortContext`, `init_state` hydration,
 * `port_hello`, connect/disconnect cleanup, and global-chat compatibility shim.
 *
 * Enforces:
 * - Zero reads of legacy `state.activeTurn*` or `state.activeScheduledTaskName`.
 * - Isolated background scheduled runs NEVER lock newly opened unrelated panels (M4-8).
 * - Port disconnect drops pending sends via `send_tracker.js` (single owner).
 */

import { getPendingApprovalsForPort } from "../hub_events/approvals.js";
import { getScheduledRun } from "../hub_events/scheduled_runs.js";
import { cancelLocalTurn } from "../hub_events/turn_lifecycle.js";
import { secureStore } from "../secure_store.js";
import { dropPendingSendsForPort } from "../send_tracker.js";
import {
  countActiveTurns,
  createSessionKey,
  findActiveTurnForSession,
  getHistorySummary,
  getInFlightStepsForChat,
  getPlanForChat,
  getSessionChatSnapshot,
  getTurnRegistry,
  persistSessionState,
  preferredModel,
  setSessionChatBinding,
} from "../sw_state.js";
import {
  adoptSessionGroupForTab,
  findSessionKeyByGroupId,
  getSessionTabStripPayload,
  resolveTargetTab,
  syncSidepanelScope,
} from "../tab_manager.js";
import { getTabRegistry } from "../tab_registry.js";
import { buildGetHistory, buildPrewarmAgent, buildSidepanelPresence } from "./outbound.js";

export const CONTEXT_PREFILL_TTL_MS = 120_000;
export const PENDING_TAB_INIT_WAIT_MS = 2_000;

export function withTimeout(promise, ms, label = "operation") {
  if (!Number.isFinite(ms) || ms <= 0) return promise;
  let timer = null;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => {
      reject(new Error(`Timed out waiting for ${label} (${ms}ms)`));
    }, ms);
    timer?.unref?.();
  });
  return Promise.race([Promise.resolve(promise), timeoutPromise]).finally(() => {
    if (timer != null) clearTimeout(timer);
  });
}

export function extractHostname(url) {
  try {
    return new URL(url || "").hostname.replace(/^www\./, "");
  } catch {
    return "";
  }
}

export function getPortWindowId(state, port) {
  const wid = state.portWindowIds?.get(port);
  return typeof wid === "number" ? wid : null;
}

export function getPortTabId(state, port) {
  const tid = state.portTabIds?.get(port);
  return typeof tid === "number" ? tid : null;
}

export function consumePendingContextPrefill(state, tabId) {
  if (tabId == null || !state.pendingContextPrefills?.has(tabId)) return null;
  const pending = state.pendingContextPrefills.get(tabId);
  state.pendingContextPrefills.delete(tabId);
  if (!pending || typeof pending !== "object") return null;
  if (pending.ts && Date.now() - Number(pending.ts) > CONTEXT_PREFILL_TTL_MS) return null;
  return pending;
}

export function reportSidepanelPresence({ state, hub }) {
  try {
    hub?.send?.(buildSidepanelPresence({ open: state.sidepanelPorts.size > 0 }));
  } catch {}
}

/**
 * Return the first non-isolated scheduled turn (if any) that occupies the shared workspace.
 * Isolated scheduled runs (`scheduledRunsInFlight.get(runId)?.isolated === true`) run in
 * their own tab/workspace and MUST NOT lock unrelated newly opened Side Panels (M4-8).
 */
export function findBlockingScheduledTurn(state) {
  const turns = getTurnRegistry(state).list();
  for (const t of turns) {
    if (!t || !t.scheduledTaskName) continue;
    const inFlight = t.scheduledRunId ? getScheduledRun(state, t.scheduledRunId) : null;
    if (inFlight?.isolated || inFlight?.kind === "watcher") continue;
    return t;
  }
  return null;
}

/**
 * Single compatibility shim for updating legacy global active-chat fields + chrome.storage.local.
 * Keeps unscoped/legacy Side Panels working while concentrating writes in one place.
 */
export function syncGlobalChatCompat(
  state,
  { chatId = undefined, conversationId = undefined, transcript = undefined, persistLocal = false } = {}
) {
  if (chatId !== undefined) state.activeChatId = chatId;
  if (conversationId !== undefined) state.activeConversationId = conversationId;
  if (transcript !== undefined) state.chatTranscript = transcript;
  if (persistLocal && typeof chrome !== "undefined" && chrome.storage?.local?.set) {
    return chrome.storage.local.set({ activeChatId: state.activeChatId }).catch(() => {});
  }
  return Promise.resolve();
}

const _resolvingSessionByPort = new WeakMap();

export async function resolvePortSessionKey(state, port) {
  const existingPortKey = state.portSessionKeys?.get(port) || null;
  if (existingPortKey) return existingPortKey;
  const tabId = getPortTabId(state, port);
  if (tabId == null) return null;
  const existingTabKey = state.tabSessionKeys?.get(tabId) || null;
  if (existingTabKey) {
    state.portSessionKeys?.set(port, existingTabKey);
    return existingTabKey;
  }
  // C-P2-8: Deduplicate concurrent resolve calls between unqueued onConnect init and queued port_hello.
  const inflight = _resolvingSessionByPort.get(port);
  if (inflight) return inflight;

  const promise = (async () => {
    const tab = chrome.tabs?.get ? await chrome.tabs.get(tabId).catch(() => null) : null;
    // Re-check after await in case another path bound this port or tab while chrome.tabs.get ran.
    const boundPortKey = state.portSessionKeys?.get(port) || null;
    if (boundPortKey) return boundPortKey;
    const boundTabKey = state.tabSessionKeys?.get(tabId) || null;
    if (boundTabKey) {
      state.portSessionKeys?.set(port, boundTabKey);
      return boundTabKey;
    }
    if (tab && typeof tab.groupId === "number" && tab.groupId !== -1) {
      const owner =
        findSessionKeyByGroupId(state, tab.groupId) || (await adoptSessionGroupForTab(state, tab));
      if (owner) {
        getTabRegistry(state).bindTabSession(tabId, owner);
        state.portSessionKeys?.set(port, owner);
        return owner;
      }
    }
    const afterAdoptPortKey = state.portSessionKeys?.get(port) || null;
    if (afterAdoptPortKey) return afterAdoptPortKey;
    const afterAdoptTabKey = state.tabSessionKeys?.get(tabId) || null;
    if (afterAdoptTabKey) {
      state.portSessionKeys?.set(port, afterAdoptTabKey);
      return afterAdoptTabKey;
    }
    const freshKey = createSessionKey();
    getTabRegistry(state).bindTabSession(tabId, freshKey);
    state.portSessionKeys?.set(port, freshKey);
    setSessionChatBinding(state, freshKey, { chatId: null, conversationId: null });
    persistSessionState(state);
    return freshKey;
  })();

  _resolvingSessionByPort.set(port, promise);
  try {
    return await promise;
  } finally {
    if (_resolvingSessionByPort.get(port) === promise) {
      _resolvingSessionByPort.delete(port);
    }
  }
}

function ensureReplayControllersSet(state) {
  if (!(state.workflowReplayAbortControllers instanceof Set)) {
    state.workflowReplayAbortControllers = new Set();
  }
  return state.workflowReplayAbortControllers;
}

/**
 * Abort ALL active workflow replays across every open Side Panel (used by emergency_stop).
 */
export function abortAllWorkflowReplays(state, reason = "emergency_stop") {
  const controllers = ensureReplayControllersSet(state);
  for (const ac of [...controllers]) {
    controllers.delete(ac);
    try {
      ac.abort(reason);
    } catch {}
  }
  if (state.workflowReplayAbortController) {
    const legacy = state.workflowReplayAbortController;
    state.workflowReplayAbortController = null;
    try {
      legacy.abort(reason);
    } catch {}
  }
}

/**
 * Create the per-port execution context (`pctx`) passed to every command handler.
 */
export function createPortContext(
  ctx,
  port,
  { getWatcherManager, performEmergencyStopCleanup, runWorkflowFn }
) {
  const { state } = ctx;
  let portWorkflowReplayController = null;
  let activePreSendController = null;
  let pendingCancelBeforeSend = false;

  const safePost = (payload) => {
    if (!state.sidepanelPorts.has(port)) return false;
    try {
      port.postMessage(payload);
      return true;
    } catch {
      return false;
    }
  };

  // F-N7: Per-port workflow replay abort controller so Panel B never aborts Panel A's replay.
  const setActiveWorkflowReplayController = (ac) => {
    const set = ensureReplayControllersSet(state);
    if (portWorkflowReplayController && portWorkflowReplayController !== ac) {
      set.delete(portWorkflowReplayController);
    }
    portWorkflowReplayController = ac || null;
    if (ac) set.add(ac);
  };

  const clearActiveWorkflowReplayController = (ac) => {
    const set = ensureReplayControllersSet(state);
    if (ac) set.delete(ac);
    if (portWorkflowReplayController === ac) {
      portWorkflowReplayController = null;
    }
  };

  const abortActiveWorkflowReplay = (reason = "aborted") => {
    const prev = portWorkflowReplayController;
    if (prev) {
      portWorkflowReplayController = null;
      ensureReplayControllersSet(state).delete(prev);
      try {
        prev.abort(reason);
      } catch {}
    }
  };

  // F-N3 / C-P2-7: Per-port pre-send abort + cancel latch so chat_cancel/clear_chat aborts slow
  // pre-send awaits immediately even when cancel_wait times out.
  const beginPreSend = (ac) => {
    pendingCancelBeforeSend = false;
    activePreSendController = ac;
  };

  const endPreSend = (ac) => {
    if (activePreSendController === ac) {
      activePreSendController = null;
    }
  };

  const requestCancelInFlightSend = (reason = "chat_cancel") => {
    pendingCancelBeforeSend = true;
    if (activePreSendController) {
      const ac = activePreSendController;
      activePreSendController = null;
      try {
        ac.abort(reason);
      } catch {}
    }
  };

  const isCancelRequestedBeforeSend = () => pendingCancelBeforeSend;

  return {
    port,
    safePost,
    setActiveWorkflowReplayController,
    clearActiveWorkflowReplayController,
    abortActiveWorkflowReplay,
    beginPreSend,
    endPreSend,
    requestCancelInFlightSend,
    isCancelRequestedBeforeSend,
    getWatcherManager,
    performEmergencyStopCleanup,
    runWorkflowFn,
    getWindowId: () => getPortWindowId(state, port),
    getTabId: () => getPortTabId(state, port),
    getSessionKey: () => state.portSessionKeys?.get(port) || null,
    resolveSessionKey: () => resolvePortSessionKey(state, port),
  };
}

export function buildInitStatePayload(
  ctx,
  pctx,
  { stored, secureStored, activeTab, effectiveSessionKey, effectiveSnap, strip }
) {
  const { state, policy, cdp } = ctx;
  const { port } = pctx;
  const portTabId = pctx.getTabId();

  const runningTurnsCount = countActiveTurns(state);
  const maxConcurrentTurns = Math.max(1, Number(state.maxConcurrentTurns || 2));
  const thisChatTurn = findActiveTurnForSession(state, {
    sessionKey: effectiveSessionKey,
    chatId: effectiveSnap.chatId,
  });
  // M4-8: Only non-isolated scheduled runs lock unrelated panels; isolated runs only count toward capacity.
  const blockingScheduledTurn = findBlockingScheduledTurn(state);
  const atConcurrencyLimit = !thisChatTurn && !blockingScheduledTurn && runningTurnsCount >= maxConcurrentTurns;
  const otherTabRunning = Boolean(atConcurrencyLimit);
  const panelTurnRunning = Boolean(thisChatTurn || blockingScheduledTurn || atConcurrencyLimit);
  const activeForPanel = thisChatTurn || blockingScheduledTurn || null;
  const contextPrefill = consumePendingContextPrefill(state, portTabId);

  return {
    type: "init_state",
    ...(contextPrefill ? { contextPrefill } : {}),
    hubStatus: state.hubStatus,
    hubUrl: stored.hubUrl || "ws://127.0.0.1:18765/ws/extension",
    hasToken: Boolean(secureStored.hubToken),
    models: state.availableModels,
    selectedModel: state.selectedModel,
    policy: state.latestPolicyState || {
      mode: policy.mode,
      allow_evaluate_js: policy.allowEvaluateJs,
      denied_domains: policy.deniedDomains,
      sensitive_domains: policy.sensitiveDomains,
      allowed_domains: policy.allowedDomains,
      session_allowed_hosts: [],
      session_allowed_tool_hosts: [],
      local_network_allowlist: [...(policy.localNetworkAllowlist || [])],
    },
    pendingApprovals: getPendingApprovalsForPort(state, port),
    hubStopped: Boolean(state.hubStopped),
    siteInstructions: Array.isArray(state.siteInstructions) ? state.siteInstructions : [],
    chatTranscript: effectiveSnap.transcript,
    activeChatId: effectiveSnap.chatId,
    activeConversationId: effectiveSnap.conversationId,
    turnState: {
      running: panelTurnRunning,
      turnId: activeForPanel?.turnId || null,
      chatId: activeForPanel?.chatId || null,
      scheduledTaskName: blockingScheduledTurn?.scheduledTaskName || null,
      runningTurnsCount,
      maxConcurrentTurns,
      ...(otherTabRunning ? { otherTabRunning: true } : {}),
    },
    inFlightSteps: thisChatTurn ? getInFlightStepsForChat(state, effectiveSnap.chatId || thisChatTurn.chatId) : [],
    chatHistory: getHistorySummary(state),
    currentPlan: effectiveSnap.chatId
      ? getPlanForChat(state, effectiveSnap.chatId)
      : !effectiveSessionKey || effectiveSessionKey === state.sessionKey
        ? state.currentPlan
        : [],
    recordingActive: state.recordingActive,
    recordingState: state.recordingState || {
      recording: Boolean(state.recordingActive),
      frames: 0,
      last_export: null,
      recordings: [],
    },
    workflowRecording: {
      active: state.workflowRecordingActive,
      name: state.workflowRecordingName,
      steps: state.recordedWorkflowSteps,
      capped: state.workflowStepLimitReached,
    },
    scheduledTasks: state.scheduledTasks,
    pageWatchers: ctx.watcherManager
      ? ctx.watcherManager.listWatchers()
      : Array.isArray(state.pageWatchers)
        ? state.pageWatchers
        : [],
    groupedTabs: strip.groupedTabs,
    sessionGroup: strip.sessionGroup,
    availableTabs: strip.availableTabs,
    showAgentOverlay: state.showAgentOverlay,
    autoGroupTabs: state.autoGroupTabs,
    autoCloseAgentTabs: state.autoCloseAgentTabs,
    humanMotionEnabled: state.humanMotionEnabled !== false,
    semanticMemoryEnabled: state.semanticMemoryEnabled !== false,
    semanticMemories: Array.isArray(state.semanticMemories) ? state.semanticMemories : [],
    uiTheme: state.uiTheme,
    shortcuts: Array.isArray(secureStored.shortcuts) ? secureStored.shortcuts : null,
    anyTabAttached: (cdp.attachedTabs?.size || 0) > 0,
    activeTab: activeTab
      ? {
          id: activeTab.id,
          windowId: activeTab.windowId,
          title: activeTab.title || "",
          url: activeTab.url || "",
          attached: cdp.attachedTabs.has(activeTab.id),
        }
      : null,
  };
}

export async function runPortConnectInit(ctx, pctx) {
  const { state, policy, hub } = ctx;
  const { port } = pctx;
  try {
    await state.bootstrapReady;
    if (!state.sidepanelPorts.has(port)) return;
    const portWinId = pctx.getWindowId();
    const portTabId = pctx.getTabId();
    if (portTabId != null) {
      const pendingInit = state.pendingTabInitPromises?.get(portTabId);
      if (pendingInit) {
        await withTimeout(pendingInit, PENDING_TAB_INIT_WAIT_MS, "pending_tab_init").catch(() => {});
      }
    }
    if (!state.sidepanelPorts.has(port)) return;
    const portSessionKey = await pctx.resolveSessionKey();
    const snap = getSessionChatSnapshot(state, portSessionKey);
    if (hub.authenticated) {
      // Pre-warm `agy` as soon as the Side Panel opens, for the chat THIS panel will show and
      // with the model it will send (C4, C5, N1).
      hub.send(buildPrewarmAgent({ chatId: snap.chatId || null, model: preferredModel(state) }));
      hub.send(buildGetHistory());
    }
    const [stored, secureStored] = await Promise.all([
      chrome.storage.local.get(["hubUrl"]).catch(() => ({})),
      secureStore.get(["hubToken", "shortcuts"]).catch(() => ({})),
    ]);
    const activeTab =
      portTabId != null && chrome.tabs?.get
        ? await chrome.tabs.get(portTabId).catch(() => null)
        : await resolveTargetTab(null, { windowId: portWinId }).catch(() => null);
    if (activeTab && activeTab.groupId != null && activeTab.groupId !== -1) {
      const adopted = await adoptSessionGroupForTab(state, activeTab);
      if (adopted) {
        if (portTabId != null && !state.tabSessionKeys?.has(portTabId)) {
          getTabRegistry(state).bindTabSession(portTabId, adopted);
          state.portSessionKeys?.set(port, adopted);
        }
        await syncSidepanelScope(state);
      }
    }
    const effectiveSessionKey = state.portSessionKeys?.get(port) || portSessionKey;
    const effectiveSnap =
      effectiveSessionKey !== portSessionKey ? getSessionChatSnapshot(state, effectiveSessionKey) : snap;
    const strip = await getSessionTabStripPayload(state, policy, portWinId ?? activeTab?.windowId ?? null, {
      sessionKey: effectiveSessionKey,
      tabId: portTabId,
    });
    if (!state.sidepanelPorts.has(port)) return;
    const initPayload = buildInitStatePayload(ctx, pctx, {
      stored,
      secureStored,
      activeTab,
      effectiveSessionKey,
      effectiveSnap,
      strip,
    });
    port.postMessage(initPayload);
    for (const notice of state.agentNotices?.values?.() || []) {
      port.postMessage(notice);
    }
  } catch {
    state.sidepanelPorts.delete(port);
    state.portWindowIds?.delete(port);
    state.portTabIds?.delete(port);
    state.portSessionKeys?.delete(port);
    try {
      port.disconnect?.();
    } catch {}
    reportSidepanelPresence(ctx);
  }
}

export async function handlePortHello(ctx, pctx, msg) {
  const { state, policy, cdp } = ctx;
  const { port } = pctx;
  if (typeof msg.tabId === "number" && Number.isInteger(msg.tabId) && msg.tabId >= 0) {
    state.portTabIds?.set(port, msg.tabId);
  }
  if (typeof msg.windowId === "number") {
    state.portWindowIds?.set(port, msg.windowId);
    const portTabId = pctx.getTabId();
    if (portTabId != null) {
      const pendingInit = state.pendingTabInitPromises?.get(portTabId);
      if (pendingInit) {
        await withTimeout(pendingInit, PENDING_TAB_INIT_WAIT_MS, "pending_tab_init").catch(() => {});
      }
    }
    const portSessionKey = await pctx.resolveSessionKey();
    const activeTab =
      portTabId != null && chrome.tabs?.get
        ? await chrome.tabs.get(portTabId).catch(() => null)
        : await resolveTargetTab(null, { windowId: msg.windowId }).catch(() => null);
    const strip = await getSessionTabStripPayload(state, policy, msg.windowId, {
      sessionKey: portSessionKey,
      tabId: portTabId,
    });
    if (state.sidepanelPorts.has(port)) {
      port.postMessage({
        type: "active_tab_update",
        windowId: msg.windowId,
        ...(portTabId != null ? { tabId: portTabId } : {}),
        anyTabAttached: (cdp.attachedTabs?.size || 0) > 0,
        activeTab: activeTab
          ? {
              id: activeTab.id,
              windowId: activeTab.windowId,
              title: activeTab.title || "",
              url: activeTab.url || "",
              attached: cdp.attachedTabs.has(activeTab.id),
            }
          : null,
        groupedTabs: strip.groupedTabs,
        sessionGroup: strip.sessionGroup,
        availableTabs: strip.availableTabs,
      });
      const latePrefill = consumePendingContextPrefill(state, portTabId);
      if (latePrefill) {
        port.postMessage({ type: "context_menu_prefill", ...latePrefill });
      }
    }
  }
}

export function handlePortDisconnect(ctx, pctx) {
  const { state } = ctx;
  const { port } = pctx;
  pctx.requestCancelInFlightSend?.("port_disconnect");
  pctx.abortActiveWorkflowReplay?.("port_disconnect");
  state.sidepanelPorts.delete(port);
  state.portWindowIds?.delete(port);
  state.portTabIds?.delete(port);
  state.portSessionKeys?.delete(port);
  // F-N6: Cancel optimistic turns created by dropped pending sends so disconnected sends never leave ghost turns.
  const dropped = dropPendingSendsForPort(state, port);
  for (const rec of dropped) {
    if (rec?.createdOptimisticTurn) {
      cancelLocalTurn(ctx, {
        chatId: rec.chatId || null,
        sessionKey: rec.optimisticTurnSessionKey || rec.sessionKey || null,
      });
    }
  }
  reportSidepanelPresence(ctx);
  for (const [reqId, entry] of state.pendingVoicePorts.entries()) {
    if (entry.port === port) {
      clearTimeout(entry.timer);
      state.pendingVoicePorts.delete(reqId);
    }
  }
}
