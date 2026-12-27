/**
 * Hub -> Extension `chat_*` turn lifecycle handlers.
 *
 * Architectural invariants enforced here:
 * - Single `resolveEventTurn(state, msg)` lookup: falls back to the primary turn ONLY when
 *   the message carries no explicit `chat_id`, `turn_id`, or `scheduled_run_id`.
 * - Single `endTurn(ctx, msg, opts)` terminal path shared by `chat_result`, `chat_error`,
 *   and `chat_canceled`, checking stale-event guards BEFORE touching `pendingSends` (P1-1).
 * - Zero reads of legacy `state.activeTurn*` or `state.activeScheduledTaskName` getters.
 * - `handleChatStarted` performs all TurnRegistry/TabRegistry mutations synchronously before
 *   any async side effects so `chat_started` -> `tool_invoke` ordering is preserved.
 */

import { removeTabs } from "../chrome_tab_guard.js";
import {
  restoreAllFaviconBadges,
  restoreTabFaviconBadge,
  setTabFaviconBadge,
} from "../favicon_badge.js";
import {
  requeueRefusedScheduledRun,
  runQueuedScheduledTasks,
} from "../schedules_workflows.js";
import {
  broadcastToSessionSidepanels,
  broadcastToSidepanels,
  clearInFlightStepsForChat,
  clearTurnCreatedTabsForChat,
  countActiveTurns,
  findActiveTurnForSession,
  findSessionKeyForChatId,
  getHistorySummary,
  getSessionChatSnapshot,
  getTurnRegistry,
  notifyUser,
  persistChatHistory,
  persistSessionState,
  portMatchesSession,
  removeActiveTurn,
  setInFlightStepForChat,
  setSessionChatBinding,
  upsertActiveTurn,
} from "../sw_state.js";
import {
  broadcastGroupedTabs,
  closeAgentCreatedTabs,
  findWorkspaceScopeByTabId,
  isExternalWorkspaceScope,
  rekeyActiveSession,
  rekeySession,
  renameActiveSessionGroup,
  userAskedToKeepTabOpen,
} from "../tab_manager.js";
import { getTabRegistry } from "../tab_registry.js";
import { clearAllOverlays, pushOverlay, resetEmulatedTabs } from "../tool_executor.js";
import { buildChatCancel, buildLoadChat } from "../panel_commands/outbound.js";
import {
  getOldestPendingSessionKey,
  matchPendingSendByClientSendId,
  matchPendingSendForRejection,
  matchPendingSendForStarted,
  resolvePendingSend,
} from "../send_tracker.js";
import {
  finishScheduledRun,
  getScheduledRun,
  isNonBlockingBackgroundRun,
  matchSentClaimForEvent,
  onScheduledRunStarted,
} from "./scheduled_runs.js";

/**
 * Resolve the turn a Hub `chat_*` event refers to.
 * Only falls back to the primary turn when the message carries NO explicit id.
 */
export function resolveEventTurn(state, msg) {
  const hasExplicitMsgId = Boolean(msg?.chat_id || msg?.turn_id || msg?.scheduled_run_id);
  const msgClientSendId =
    typeof msg?.client_send_id === "string" && msg.client_send_id ? msg.client_send_id : null;
  const preStartMatch =
    msgClientSendId && !msg?.scheduled_task && !msg?.scheduled_run_id
      ? matchPendingSendByClientSendId(state, msgClientSendId)
      : { key: null, pending: null };
  const preStartPending = preStartMatch.pending || null;

  let existingTurn = null;
  if (hasExplicitMsgId) {
    existingTurn = findActiveTurnForSession(state, {
      chatId: msg.chat_id || null,
      turnId: msg.turn_id || null,
      scheduledRunId: msg.scheduled_run_id || null,
    });
  } else if (msgClientSendId) {
    // F-1: An id-less event carrying `client_send_id` is explicitly scoped to that pre-start send
    // and MUST NEVER fall back to `turns.getPrimary()` (which may belong to a sibling panel).
    if (preStartPending) {
      existingTurn = findActiveTurnForSession(state, {
        chatId: preStartPending.chatId || null,
        sessionKey: preStartPending.optimisticTurnSessionKey || preStartPending.sessionKey || null,
      });
    }
  } else {
    existingTurn = getTurnRegistry(state).getPrimary();
  }

  const hasExplicitScope = hasExplicitMsgId || Boolean(msgClientSendId);
  const primary = !hasExplicitScope ? getTurnRegistry(state).getPrimary() : null;
  const isScheduledEvent = Boolean(
    msg?.scheduled_task ||
      msg?.scheduled_run_id ||
      existingTurn?.scheduledTaskName ||
      existingTurn?.scheduledRunId ||
      (!hasExplicitScope && primary?.scheduledTaskName)
  );
  const turnSessionKey =
    findSessionKeyForChatId(state, msg?.chat_id) ||
    existingTurn?.sessionKey ||
    preStartPending?.sessionKey ||
    preStartPending?.optimisticTurnSessionKey ||
    (!hasExplicitScope ? getOldestPendingSessionKey(state) || primary?.sessionKey : null) ||
    null;
  const targetChatId =
    msg?.chat_id ||
    existingTurn?.chatId ||
    preStartPending?.chatId ||
    (!hasExplicitScope ? primary?.chatId : null) ||
    null;
  const isNonBlockingBg =
    isScheduledEvent &&
    isNonBlockingBackgroundRun(state, {
      runId: msg?.scheduled_run_id || existingTurn?.scheduledRunId || null,
      chatId: targetChatId,
    });
  return {
    hasExplicitMsgId: hasExplicitScope,
    existingTurn,
    isScheduledEvent,
    isNonBlockingBg,
    turnSessionKey,
    targetChatId,
  };
}

export function adoptCreatedChat(state, chatId, turnSessionKey = null) {
  const created = state.chatHistory.find((c) => c.id === chatId);
  if (turnSessionKey) {
    rekeySession(state, turnSessionKey, chatId);
    setSessionChatBinding(state, chatId, {
      chatId,
      conversationId: created?.conversationId || null,
    });
    if (state.sessionKey === chatId || !state.activeChatId) {
      state.activeChatId = chatId;
      if (created) {
        state.chatTranscript = Array.isArray(created.messages) ? [...created.messages] : state.chatTranscript;
        state.activeConversationId = created.conversationId || null;
      }
    }
  } else {
    state.activeChatId = chatId;
    if (created) {
      state.chatTranscript = Array.isArray(created.messages) ? [...created.messages] : state.chatTranscript;
      state.activeConversationId = created.conversationId || null;
    }
    rekeyActiveSession(state, chatId);
    setSessionChatBinding(state, chatId, {
      chatId,
      conversationId: created?.conversationId || null,
    });
  }
  if (typeof chrome !== "undefined" && chrome.storage?.local?.set) {
    chrome.storage.local.set({ activeChatId: state.activeChatId }).catch(() => {});
  }
}

/**
 * Controlled local turn cancellation (used by send rejections, local chat_cancel when Hub is
 * disconnected, and delete_chat/clear_chat) so callers outside turn_lifecycle.js never mutate
 * TurnRegistry directly.
 */
export function cancelLocalTurn(
  ctx,
  { turnId = null, chatId = null, sessionKey = null, scheduledRunId = null } = {}
) {
  const { state, localGuard, ui } = ctx;
  const turns = getTurnRegistry(state);
  const removed = removeActiveTurn(state, {
    turnId,
    chatId,
    scheduledRunId,
    sessionKey,
  });
  if (!removed) return null;
  const endedChatId = chatId || removed.chatId || null;
  clearInFlightStepsForChat(state, endedChatId);
  clearTurnCreatedTabsForChat(state, endedChatId);
  localGuard?.notifyTurnEnd?.();
  if (turns.count() === 0) {
    state.turnStartedAtMs = 0;
    clearInFlightStepsForChat(state, null);
    clearTurnCreatedTabsForChat(state, null);
  }
  if (typeof removed.tabId === "number" && !ui?.isTabOwnedByActiveTurn?.(removed.tabId)) {
    if (ui?.setTabFaviconStatus) {
      ui.setTabFaviconStatus(removed.tabId, "restore")?.catch?.(() => {});
    } else {
      restoreTabFaviconBadge(removed.tabId).catch(() => {});
    }
  }
  persistSessionState(state);
  return removed;
}

export function handleHubSendRejection(ctx, msg, { preMatched = null } = {}) {
  const { state, hub } = ctx;
  const matched = preMatched || matchPendingSendForRejection(state, msg);
  const { key: pendingKey, pending } = matched;
  if (pendingKey || pending) {
    resolvePendingSend(state, { key: pendingKey, pending });
  }
  // M4-9 & F-N4: Only remove the optimistic turn if THIS send created it (or legacy undefined);
  // never kill a sibling panel's already-running turn on same-chat busy rejection.
  if (pending) {
    if (pending.createdOptimisticTurn === true) {
      cancelLocalTurn(ctx, {
        chatId: pending.chatId || null,
        sessionKey: pending.optimisticTurnSessionKey || pending.sessionKey || null,
      });
    } else if (pending.createdOptimisticTurn === undefined) {
      cancelLocalTurn(ctx, {
        chatId: msg.rejected_chat_id || msg.chat_id || pending.chatId || null,
        sessionKey: pending.sessionKey || null,
      });
    }
  } else if (msg.rejected_chat_id || msg.chat_id) {
    cancelLocalTurn(ctx, {
      chatId: msg.rejected_chat_id || msg.chat_id,
    });
  }
  const restoreChatId = pending
    ? pending.rollbackChatId !== undefined
      ? pending.rollbackChatId
      : (pending.chatId ?? null)
    : null;
  if (pending && restoreChatId === state.activeChatId) {
    state.chatTranscript = pending.transcript;
    state.activeConversationId = pending.conversationId;
  }
  const gone = msg.rejected === "chat_not_found" || msg.rejected === "conversation_deleted";
  const goneChatId = msg.chat_id || restoreChatId || null;
  const goneConvId = msg.rejected === "conversation_deleted" ? pending?.conversationId || null : null;
  if (pending?.sessionKey && !gone) {
    setSessionChatBinding(state, pending.sessionKey, {
      chatId: restoreChatId,
      conversationId: pending.conversationId,
    });
  }
  if (gone) {
    if (goneChatId) {
      state.chatHistory = state.chatHistory.filter((c) => c.id !== goneChatId);
      state.hubHistorySummary = state.hubHistorySummary.filter((c) => c.id !== goneChatId);
    }
    if (
      (goneChatId && state.activeChatId === goneChatId) ||
      (goneConvId && state.activeConversationId === goneConvId)
    ) {
      state.activeChatId = null;
      state.activeConversationId = null;
      state.chatTranscript = [];
    }
    broadcastToSidepanels(state, {
      type: "chat_deleted",
      chatId: goneChatId,
      conversationId: goneConvId,
      notice: msg.error,
    });
  }
  if (pending?.port && state.sidepanelPorts.has(pending.port)) {
    try {
      pending.port.postMessage({
        type: "chat_send_rejected",
        error: msg.error || "Message was not sent.",
        restorePrompt: pending.prompt,
      });
    } catch {
      state.sidepanelPorts.delete(pending.port);
    }
  } else {
    for (const port of state.sidepanelPorts) {
      try {
        port.postMessage({
          type: "chat_send_rejected",
          error: msg.error || "Message was not sent.",
          ...(port === pending?.port ? { restorePrompt: pending.prompt } : {}),
        });
      } catch {
        state.sidepanelPorts.delete(port);
      }
    }
  }
  if (!gone) {
    const chatPayload = {
      type: "chat_loaded",
      refresh: true,
      chat: pending
        ? { id: restoreChatId, conversationId: pending.conversationId, messages: pending.transcript }
        : { id: state.activeChatId, conversationId: state.activeConversationId, messages: state.chatTranscript },
      history: getHistorySummary(state),
    };
    if (pending?.port && state.sidepanelPorts.has(pending.port)) {
      try {
        pending.port.postMessage(chatPayload);
      } catch {
        state.sidepanelPorts.delete(pending.port);
      }
    } else if (!pending) {
      broadcastToSidepanels(state, chatPayload);
    }
    const editChatId = restoreChatId || msg.chat_id || state.activeChatId;
    if (msg.rejected === "edit_index_invalid" && editChatId && hub.authenticated) {
      state.refreshChatId = editChatId;
      hub.send(buildLoadChat({ chatId: editChatId }));
    }
  }
  persistSessionState(state);
  persistChatHistory(state).catch(() => {});
}

export function handleHubBusyRejection(ctx, msg) {
  const { state } = ctx;
  const turns = getTurnRegistry(state);
  if (msg.scheduled_task || msg.scheduled_run_id) {
    requeueRefusedScheduledRun(state, msg, {
      onRollbackWatcherQuota: (ruleId, triggerTs) => {
        ctx.watcherManager?.rollbackTriggerQuota?.(ruleId, triggerTs)?.catch?.(() => {});
      },
      onWatcherRefused: (rec) => {
        broadcastToSidepanels(state, {
          type: "ui_notice",
          notice: `${rec?.name || "Page watcher"} skipped (Hub busy); cooldown and quota were preserved.`,
        });
      },
    });
    ctx.localGuard?.notifyTurnEnd?.();
  } else {
    const matched = matchPendingSendForRejection(state, msg);
    const { pending } = matched;
    if (pending) {
      if (countActiveTurns(state) <= 1) {
        state.turnCreatedTabs = new Set(pending.turnCreatedTabs || []);
      }
      handleHubSendRejection(ctx, msg, { preMatched: matched });
    }
    if (Array.isArray(msg.running_turns) && msg.running_turns.length > 0) {
      turns.reconcileFromHub(msg.running_turns, {
        findSessionKey: (cid) => findSessionKeyForChatId(state, cid),
        findScheduledRun: (rid) => getScheduledRun(state, rid),
      });
    } else {
      const primary = turns.getPrimary();
      const runningTurnId = msg.running_turn_id || primary?.turnId || null;
      const runningChatId = msg.running_chat_id || primary?.chatId || null;
      if (runningTurnId || runningChatId) {
        turns.upsert({
          turnId: runningTurnId,
          chatId: runningChatId,
          tabId: pending?.turnTabId ?? primary?.tabId ?? null,
        });
      }
    }
    persistSessionState(state);
  }
  // F-N8 / C-P2-5: Post scoped per-port `turn_state` so idle panels below concurrency capacity
  // never receive an unqualified `running: true` frame that falsely locks them.
  const primaryAfter = turns.getPrimary();
  const runningTurnsCount = turns.count();
  const maxConcurrentTurns = Math.max(1, Number(state.maxConcurrentTurns || 2));
  const atLimit = runningTurnsCount >= maxConcurrentTurns;
  const blockingSched = turns
    .list()
    .find(
      (t) =>
        t?.scheduledTaskName &&
        !isNonBlockingBackgroundRun(state, { runId: t.scheduledRunId || null, chatId: t.chatId || null })
    );
  for (const port of [...state.sidepanelPorts]) {
    const pKey = state.portSessionKeys?.get(port) || null;
    const pSnap = getSessionChatSnapshot(state, pKey);
    const ownTurn = findActiveTurnForSession(state, { sessionKey: pKey, chatId: pSnap.chatId });
    try {
      if (ownTurn) {
        port.postMessage({
          type: "turn_state",
          running: true,
          turnId: ownTurn.turnId || null,
          chatId: ownTurn.chatId || null,
          scheduledTaskName: ownTurn.scheduledTaskName || null,
        });
      } else if (blockingSched) {
        port.postMessage({
          type: "turn_state",
          running: true,
          turnId: blockingSched.turnId || null,
          chatId: blockingSched.chatId || null,
          scheduledTaskName: blockingSched.scheduledTaskName || null,
        });
      } else {
        port.postMessage({
          type: "turn_state",
          running: atLimit,
          otherTabRunning: atLimit,
          runningTurnsCount,
          maxConcurrentTurns,
          ...(atLimit
            ? {
                turnId: primaryAfter?.turnId || null,
                chatId: primaryAfter?.chatId || null,
              }
            : {}),
        });
      }
    } catch {
      state.sidepanelPorts.delete(port);
    }
  }
}

export async function closeTurnCreatedTabsForEndedChat(ctx, chatId, { sessionKey = null, promptText = "" } = {}) {
  const { state, policy, cdp, ui } = ctx;
  const chatSet =
    chatId && state.turnCreatedTabsByChat instanceof Map
      ? state.turnCreatedTabsByChat.get(chatId)
      : null;
  const candidates = [...(chatSet || [])].filter((id) => Number.isInteger(id));
  if (candidates.length === 0) {
    if (chatId) clearTurnCreatedTabsForChat(state, chatId);
    return [];
  }

  const otherActiveTurnTabs = ui?.getOtherActiveTurnTabIds?.(chatId) || new Set();
  const targetSessionKey = sessionKey || state.sessionKey;
  const remainingGroupTabs = new Set();
  const activeRec = state.sessionGroups.get(targetSessionKey);
  const groupIds = new Set();
  if (typeof activeRec?.groupId === "number" && activeRec.groupId !== -1) {
    groupIds.add(activeRec.groupId);
  }
  if (activeRec?.groupsByWindow && typeof activeRec.groupsByWindow === "object") {
    for (const gid of Object.values(activeRec.groupsByWindow)) {
      if (typeof gid === "number" && gid !== -1) groupIds.add(gid);
    }
  }
  if (groupIds.size > 0 && typeof chrome !== "undefined" && chrome.tabs?.query) {
    for (const gid of groupIds) {
      const groupTabs = await chrome.tabs.query({ groupId: gid }).catch(() => []);
      for (const t of groupTabs) {
        if (typeof t.id === "number") remainingGroupTabs.add(t.id);
      }
    }
  }

  let keepTabId = null;
  if (userAskedToKeepTabOpen(promptText)) {
    keepTabId = candidates[candidates.length - 1];
  }

  const closed = [];
  for (const tid of candidates) {
    if (tid === keepTabId) continue;
    if (otherActiveTurnTabs.has(tid)) continue;
    // Never close tabs belonging to an independent external MCP/AGY workspace or non-agent-created user tabs
    if (isExternalWorkspaceScope(findWorkspaceScopeByTabId(state, tid))) continue;
    if (!state.agentCreatedTabs.has(tid)) continue;
    if (remainingGroupTabs.has(tid) && remainingGroupTabs.size <= 1) continue;
    try {
      await removeTabs(tid, { cdp, reason: "ended_chat_cleanup" });
      closed.push(tid);
      remainingGroupTabs.delete(tid);
    } catch {}
    getTabRegistry(state).onTabRemoved(tid);
    state.agentCreatedTabs.delete(tid);
    state.turnCreatedTabs.delete(tid);
    state.agentGroupedTabs.delete(tid);
    state.overlayTabs.delete(tid);
  }
  if (chatId) clearTurnCreatedTabsForChat(state, chatId);
  persistSessionState(state);
  await broadcastGroupedTabs(state, policy).catch(() => {});
  return closed;
}

function syncIdlePortsConcurrency(state, excludeSessionKey, excludeChatId, { turnId = null, chatId = null } = {}) {
  const runningTurnsCount = countActiveTurns(state);
  const maxConcurrentTurns = Math.max(1, Number(state.maxConcurrentTurns || 2));
  const atLimit = runningTurnsCount >= maxConcurrentTurns;
  for (const port of [...state.sidepanelPorts]) {
    if (portMatchesSession(state, port, excludeSessionKey, { targetChatId: excludeChatId })) continue;
    const pKey = state.portSessionKeys?.get(port) || null;
    const pSnap = getSessionChatSnapshot(state, pKey);
    const ownTurn = findActiveTurnForSession(state, { sessionKey: pKey, chatId: pSnap.chatId });
    if (ownTurn) continue;
    try {
      port.postMessage({
        type: "turn_state",
        running: atLimit,
        otherTabRunning: atLimit,
        runningTurnsCount,
        maxConcurrentTurns,
        ...(atLimit ? { turnId, chatId } : {}),
      });
    } catch {
      state.sidepanelPorts.delete(port);
    }
  }
}

function broadcastChatMessage(
  state,
  msg,
  {
    isScheduledEvent,
    isNonBlockingBg = false,
    turnSessionKey,
    targetChatId,
    shouldSyncIdleConcurrency,
    concurrencyNoticeMeta,
  }
) {
  if (isScheduledEvent && !isNonBlockingBg) {
    broadcastToSidepanels(state, msg);
  } else {
    // C-P1-2: Isolated `srun_*` and watcher `wrun_*` runs NEVER broadcast globally to unrelated
    // Side Panels; only ports explicitly viewing that chat receive the stream, while idle panels
    // receive capacity-only `turn_state` updates when concurrency hits maxConcurrentTurns.
    broadcastToSessionSidepanels(state, turnSessionKey, msg, { targetChatId });
    if (shouldSyncIdleConcurrency) {
      syncIdlePortsConcurrency(state, turnSessionKey, targetChatId, concurrencyNoticeMeta);
    }
  }
}

function cleanupOverlaysForEndedTurn(ctx, { endedTabId, endedChatCreatedTabs, anyTurnStillRunning }) {
  const { state, cdp, idle, toolRunner, ui } = ctx;
  const inFlightTools = toolRunner?.getInFlightCount?.() || 0;

  if (!anyTurnStillRunning) {
    if (inFlightTools > 0) {
      // External MCP tool currently in flight: clean only this ending chat's tabs.
      const ownTabs = new Set(endedChatCreatedTabs.filter((tid) => typeof tid === "number"));
      if (typeof endedTabId === "number") ownTabs.add(endedTabId);
      for (const tid of ownTabs) {
        if (state.overlayTabs?.has(tid)) {
          pushOverlay(state, cdp, tid, { action: "hide" }).catch(() => {});
        }
      }
      const ownEmulated = [...ownTabs].filter((tid) => state.emulatedTabs?.has(tid));
      if (ownEmulated.length > 0) {
        resetEmulatedTabs(state, cdp, ownEmulated).catch(() => {});
      }
    } else {
      clearAllOverlays(state, cdp).catch(() => {});
      resetEmulatedTabs(state, cdp).catch(() => {});
      idle?.scheduleCdpDetach?.();
    }
    return;
  }

  const isOwnedByActive = (tid) => Boolean(ui?.isTabOwnedByActiveTurn?.(tid));
  const tabsToClean = new Set();
  if (typeof endedTabId === "number" && !isOwnedByActive(endedTabId)) {
    tabsToClean.add(endedTabId);
  }
  for (const tid of endedChatCreatedTabs) {
    if (typeof tid === "number" && !isOwnedByActive(tid) && state.overlayTabs?.has(tid)) {
      tabsToClean.add(tid);
    }
  }
  for (const tid of tabsToClean) {
    if (state.overlayTabs?.has(tid)) {
      pushOverlay(state, cdp, tid, { action: "hide" }).catch(() => {});
    }
  }
  const emulatedToReset = [...tabsToClean].filter((tid) => state.emulatedTabs?.has(tid));
  if (emulatedToReset.length > 0) {
    resetEmulatedTabs(state, cdp, emulatedToReset).catch(() => {});
  }
}

/**
 * Single terminal path for `chat_result`, `chat_error`, and `chat_canceled`.
 */
export function endTurn(ctx, msg, { outcome, resolved }) {
  const { state, policy, localGuard, ui } = ctx;
  const turns = getTurnRegistry(state);
  const { hasExplicitMsgId, existingTurn, isScheduledEvent, isNonBlockingBg } = resolved;
  let { turnSessionKey } = resolved;

  const evChatId = typeof msg.chat_id === "string" && msg.chat_id ? msg.chat_id : null;
  const evTurnId = typeof msg.turn_id === "string" && msg.turn_id ? msg.turn_id : null;
  const errRunId = typeof msg.scheduled_run_id === "string" && msg.scheduled_run_id ? msg.scheduled_run_id : null;
  const { sentClaim, matches: claimMatchesErr } =
    outcome === "result" ? { sentClaim: null, matches: false } : matchSentClaimForEvent(state, msg);

  // F-N2 / F-1: Match pre-start terminal events (`chat_error` / `chat_canceled` before `chat_started`)
  // by exact `client_send_id` BEFORE resolving or touching `turns.getPrimary()` so id-less pre-start
  // failures/cancels clean up ONLY their own pending send / optimistic turn and NEVER touch a sibling turn!
  const msgClientSendId =
    typeof msg.client_send_id === "string" && msg.client_send_id ? msg.client_send_id : null;
  const matchedPreStart =
    msgClientSendId && !isScheduledEvent
      ? matchPendingSendByClientSendId(state, msgClientSendId)
      : { key: null, pending: null };

  let endedChatId =
    evChatId ||
    matchedPreStart.pending?.chatId ||
    existingTurn?.chatId ||
    (!hasExplicitMsgId && !msgClientSendId ? turns.getPrimary()?.chatId : null) ||
    null;

  let removedTurn = null;
  if (!evChatId && !evTurnId && !errRunId && msgClientSendId) {
    if (matchedPreStart.pending) {
      const pRec = matchedPreStart.pending;
      turnSessionKey = pRec.sessionKey || pRec.optimisticTurnSessionKey || turnSessionKey || null;
      endedChatId = pRec.chatId || null;
      if (pRec.createdOptimisticTurn !== false) {
        removedTurn = removeActiveTurn(state, {
          chatId: pRec.chatId || null,
          sessionKey: pRec.optimisticTurnSessionKey || pRec.sessionKey || null,
        });
      }
      resolvePendingSend(state, matchedPreStart);
    }
  } else {
    removedTurn = removeActiveTurn(state, {
      turnId: evTurnId,
      chatId: endedChatId,
      scheduledRunId: errRunId,
      sessionKey: hasExplicitMsgId ? null : turnSessionKey,
    });

    if (!removedTurn && matchedPreStart.pending) {
      const pRec = matchedPreStart.pending;
      if (!turnSessionKey) turnSessionKey = pRec.sessionKey || null;
      if (pRec.createdOptimisticTurn !== false) {
        removedTurn = removeActiveTurn(state, {
          chatId: pRec.chatId || null,
          sessionKey: pRec.optimisticTurnSessionKey || pRec.sessionKey || null,
        });
      }
      resolvePendingSend(state, matchedPreStart);
      const clearedBeforeStart = Boolean(
        pRec.cancelRequested && pRec.cancelReason === "clear_chat"
      );
      if (evChatId && !pRec.chatId && !clearedBeforeStart) {
        adoptCreatedChat(state, evChatId, turnSessionKey || pRec.sessionKey);
        turnSessionKey = evChatId;
      }
    } else if (removedTurn && matchedPreStart.pending) {
      resolvePendingSend(state, matchedPreStart);
    }
  }

  const endedChatCreatedTabs =
    endedChatId && state.turnCreatedTabsByChat instanceof Map && state.turnCreatedTabsByChat.has(endedChatId)
      ? [...state.turnCreatedTabsByChat.get(endedChatId)]
      : [];

  const anyTurnStillRunning = turns.count() > 0;
  // P1-1 / F-1: Check stale unknown-ID event BEFORE adoptCreatedChat, pendingSends, finishScheduledRun, or notifyUser!
  const isStaleUnknownEvent = Boolean(
    hasExplicitMsgId &&
      !removedTurn &&
      !matchedPreStart.pending &&
      (anyTurnStillRunning || (!evChatId && !evTurnId && !errRunId && Boolean(msgClientSendId)))
  );
  if (isStaleUnknownEvent) {
    if (endedChatId) {
      clearInFlightStepsForChat(state, endedChatId);
      clearTurnCreatedTabsForChat(state, endedChatId);
    }
    persistSessionState(state);
    return;
  }

  if (outcome === "error" && !matchedPreStart.pending && !msg.scheduled_task && !errRunId && msg.chat_id) {
    const matchedErr = matchPendingSendForStarted(state, msg);
    if (matchedErr.pending && !matchedErr.pending.chatId) {
      adoptCreatedChat(state, msg.chat_id, turnSessionKey || matchedErr.pending.sessionKey);
      turnSessionKey = msg.chat_id;
      resolvePendingSend(state, matchedErr);
    }
  }

  const cleanupRunId = errRunId || removedTurn?.scheduledRunId || (claimMatchesErr ? sentClaim?.runId : null) || null;
  const inFlightRec = cleanupRunId ? getScheduledRun(state, cleanupRunId) : null;
  const wasNonBlockingBg =
    isNonBlockingBg ||
    Boolean(inFlightRec?.isolated || inFlightRec?.kind === "watcher") ||
    (typeof cleanupRunId === "string" && cleanupRunId.startsWith("wrun_"));
  const scheduledTaskName =
    msg.scheduled_task ||
    removedTurn?.scheduledTaskName ||
    inFlightRec?.name ||
    (claimMatchesErr ? sentClaim?.name : null) ||
    null;
  const wasScheduled = Boolean(isScheduledEvent || cleanupRunId || removedTurn?.scheduledTaskId || scheduledTaskName);

  if (cleanupRunId || removedTurn?.scheduledTaskId || msg.scheduled_task) {
    finishScheduledRun(state, {
      runId: cleanupRunId,
      taskId: removedTurn?.scheduledTaskId || inFlightRec?.taskId || null,
      chatId: endedChatId,
      closeIsolatedTab: false,
    });
  }

  const endedTabId =
    typeof removedTurn?.tabId === "number"
      ? removedTurn.tabId
      : endedChatId && typeof state.chatTurnTabIds?.get?.(endedChatId) === "number"
        ? state.chatTurnTabIds.get(endedChatId)
        : !anyTurnStillRunning
          ? turns.getPrimary()?.tabId ?? null
          : null;

  if (turnSessionKey) {
    resolvePendingSend(state, { sessionKey: turnSessionKey });
  }

  if (outcome === "result") {
    const matchesActive = Boolean(endedChatId) && endedChatId === state.activeChatId;
    if (msg.conversation_id) {
      if (matchesActive) state.activeConversationId = msg.conversation_id;
      if (endedChatId && state.sessionChats) {
        for (const [sKey, binding] of state.sessionChats.entries()) {
          if (binding?.chatId === endedChatId) {
            state.sessionChats.set(sKey, { chatId: endedChatId, conversationId: msg.conversation_id });
          }
        }
      }
    }
    const startedAt = Number(removedTurn?.startedAtMs || state.turnStartedAtMs || 0);
    const elapsedMs = startedAt > 0 ? Date.now() - startedAt : 0;
    if (!anyTurnStillRunning) state.turnStartedAtMs = 0;

    if (scheduledTaskName) {
      notifyUser(
        `Scheduled task done: ${scheduledTaskName}`,
        String(msg.response || msg.error || "Completed").slice(0, 180)
      );
    } else if (elapsedMs >= 12000) {
      notifyUser(
        "Antigravity finished",
        String(msg.response || "Browser task completed.").slice(0, 180)
      );
    }

    clearInFlightStepsForChat(state, endedChatId);
    if (!anyTurnStillRunning) clearInFlightStepsForChat(state, null);
    localGuard?.notifyTurnEnd?.();
    cleanupOverlaysForEndedTurn(ctx, { endedTabId, endedChatCreatedTabs, anyTurnStillRunning });
    if (turnSessionKey) getTabRegistry(state).touchWorkspace(turnSessionKey);
    persistSessionState(state);
    if (typeof endedTabId === "number") {
      if (ui?.setTabFaviconStatus) {
        ui.setTabFaviconStatus(endedTabId, "deliverable")?.catch?.(() => {});
      } else {
        setTabFaviconBadge(endedTabId, "deliverable").catch(() => {});
      }
    }
    // C-P2-6: Background scheduled/watcher runs must NOT flip the user's foreground session tab group badge.
    if (!wasScheduled) {
      renameActiveSessionGroup(state, null, { done: true, sessionKey: turnSessionKey || state.sessionKey })
        .then(() => broadcastGroupedTabs(state, policy))
        .catch(() => {});
    }

    if (state.autoCloseAgentTabs && !anyTurnStillRunning && state.turnCreatedTabs.size > 0) {
      closeAgentCreatedTabs(state, policy, ctx.cdp, {
        onlyTurnTabs: true,
        promptText: state.lastTurnPrompt,
        sessionKey: turnSessionKey || state.sessionKey,
      }).catch(() => {});
    } else if (state.autoCloseAgentTabs && anyTurnStillRunning && endedChatId && endedChatCreatedTabs.length > 0) {
      closeTurnCreatedTabsForEndedChat(ctx, endedChatId, {
        sessionKey: turnSessionKey || state.sessionKey,
        promptText: state.lastTurnPrompt,
      }).catch(() => {});
    } else if (!anyTurnStillRunning) {
      clearTurnCreatedTabsForChat(state, null);
    } else if (endedChatId) {
      clearTurnCreatedTabsForChat(state, endedChatId);
    }
  } else {
    if (outcome === "error" && (msg.scheduled_task || errRunId || claimMatchesErr)) {
      notifyUser(
        `Scheduled task failed: ${scheduledTaskName || "Scheduled task"}`,
        String(msg.error || "The run did not finish.").slice(0, 180)
      );
    }
    clearInFlightStepsForChat(state, endedChatId);
    clearTurnCreatedTabsForChat(state, endedChatId);
    localGuard?.notifyTurnEnd?.();
    if (!anyTurnStillRunning) {
      state.turnStartedAtMs = 0;
      clearInFlightStepsForChat(state, null);
      clearTurnCreatedTabsForChat(state, null);
    }
    cleanupOverlaysForEndedTurn(ctx, { endedTabId, endedChatCreatedTabs, anyTurnStillRunning });
    if (turnSessionKey) getTabRegistry(state).touchWorkspace(turnSessionKey);
    persistSessionState(state);
    if (!wasScheduled) {
      renameActiveSessionGroup(state, null, {
        status: "idle",
        done: false,
        sessionKey: turnSessionKey || state.sessionKey,
      })
        .then(() => broadcastGroupedTabs(state, policy))
        .catch(() => {});
    }
    if (anyTurnStillRunning && typeof endedTabId === "number") {
      if (ui?.setTabFaviconStatus) {
        ui.setTabFaviconStatus(endedTabId, "restore")?.catch?.(() => {});
      } else {
        restoreTabFaviconBadge(endedTabId).catch(() => {});
      }
    } else {
      if (ui?.restoreAllTabPresence) {
        ui.restoreAllTabPresence(endedTabId)?.catch?.(() => {});
      } else {
        restoreAllFaviconBadges(endedTabId).catch(() => {});
      }
    }
  }

  broadcastChatMessage(state, msg, {
    isScheduledEvent: wasScheduled,
    isNonBlockingBg: wasNonBlockingBg,
    turnSessionKey,
    targetChatId: endedChatId,
    shouldSyncIdleConcurrency: true,
    concurrencyNoticeMeta: { turnId: msg.turn_id || null, chatId: endedChatId },
  });
  runQueuedScheduledTasks(ctx).catch(() => {});
}

export function handleChatStarted(ctx, msg) {
  const { state, policy, hub, idle, localGuard, ui } = ctx;
  const resolved = resolveEventTurn(state, msg);
  let { turnSessionKey, targetChatId, isNonBlockingBg } = resolved;
  let shouldSyncIdleConcurrency = false;
  let concurrencyNoticeMeta = { turnId: msg.turn_id || null, chatId: targetChatId };

  if (msg.scheduled_task || msg.scheduled_run_id) {
    const schedStarted = onScheduledRunStarted(state, msg, resolved.existingTurn);
    if (!turnSessionKey && schedStarted?.resolvedRunId) {
      turnSessionKey = schedStarted.resolvedRunId;
    }
    if (msg.chat_id) targetChatId = msg.chat_id;
    isNonBlockingBg = isNonBlockingBackgroundRun(state, {
      runId: schedStarted?.resolvedRunId || msg.scheduled_run_id || null,
      chatId: targetChatId,
    });
    if (isNonBlockingBg) {
      concurrencyNoticeMeta = { turnId: msg.turn_id || null, chatId: targetChatId };
      shouldSyncIdleConcurrency = true;
    }
  } else {
    const hasExplicitClientSendId =
      typeof msg?.client_send_id === "string" && msg.client_send_id.length > 0;
    const matchedStart = matchPendingSendForStarted(state, msg);
    const pendingRec = matchedStart.pending || null;
    const unmatchedExplicitClientSend = hasExplicitClientSendId && !pendingRec;
    if (!turnSessionKey) {
      turnSessionKey = unmatchedExplicitClientSend
        ? msg.chat_id || null
        : pendingRec?.sessionKey || getTurnRegistry(state).getPrimary()?.sessionKey || null;
    }
    const currentTurnChatId =
      (turnSessionKey ? state.sessionChats?.get(turnSessionKey)?.chatId || null : null) ||
      resolved.existingTurn?.chatId ||
      (!turnSessionKey && !unmatchedExplicitClientSend ? state.activeChatId : null);
    const resolvedChatId = msg.chat_id || currentTurnChatId || null;
    const clearedBeforeStart = Boolean(pendingRec?.cancelRequested && pendingRec?.cancelReason === "clear_chat");
    if (msg.chat_id && !currentTurnChatId && !clearedBeforeStart && !unmatchedExplicitClientSend) {
      adoptCreatedChat(state, msg.chat_id, turnSessionKey);
      turnSessionKey = msg.chat_id;
    }
    targetChatId = resolvedChatId;
    const turnTabId =
      typeof pendingRec?.tabId === "number"
        ? pendingRec.tabId
        : typeof resolved.existingTurn?.tabId === "number"
          ? resolved.existingTurn.tabId
          : null;
    upsertActiveTurn(state, {
      turnId: msg.turn_id || null,
      chatId: resolvedChatId,
      sessionKey: turnSessionKey,
      tabId: turnTabId,
      scheduledTaskName: null,
    });
    if (!unmatchedExplicitClientSend && (matchedStart.key || pendingRec || turnSessionKey)) {
      resolvePendingSend(state, {
        key: matchedStart.key,
        pending: pendingRec,
        sessionKey: turnSessionKey,
      });
    }
    // F-N3: If user pressed Stop or Clear while this send was still awaiting chat_started,
    // immediately issue an id-bearing chat_cancel now that Hub assigned turn_id + chat_id.
    if (pendingRec?.cancelRequested && hub?.authenticated && (msg.turn_id || resolvedChatId)) {
      hub.send(buildChatCancel({ turnId: msg.turn_id || null, chatId: resolvedChatId }));
    }
    concurrencyNoticeMeta = { turnId: msg.turn_id || null, chatId: targetChatId };
    shouldSyncIdleConcurrency = true;
  }

  idle?.cancelOverlayHide?.();
  idle?.cancelCdpDetach?.();
  if (targetChatId) {
    clearInFlightStepsForChat(state, targetChatId);
    clearTurnCreatedTabsForChat(state, targetChatId);
  } else if (countActiveTurns(state) <= 1) {
    state.inFlightSteps.clear();
    state.turnCreatedTabs.clear();
  }
  state.turnStartedAtMs = Date.now();
  localGuard?.notifyTurnStart?.(countActiveTurns(state))?.catch?.(() => {});
  persistSessionState(state);
  // C-P2-6: Do NOT flip foreground `state.sessionKey` tab-group badge on background scheduled/watcher runs.
  if (!resolved.isScheduledEvent) {
    renameActiveSessionGroup(state, null, {
      status: "working",
      sessionKey: turnSessionKey || state.sessionKey,
    })
      .then(() => broadcastGroupedTabs(state, policy))
      .catch(() => {});
  }

  const startedTurn = findActiveTurnForSession(state, {
    sessionKey: turnSessionKey,
    chatId: targetChatId,
    scheduledRunId: msg.scheduled_run_id || null,
  });
  if (turnSessionKey) getTabRegistry(state).touchWorkspace(turnSessionKey);
  if (typeof startedTurn?.tabId === "number") {
    if (ui?.setTabFaviconStatus) {
      ui.setTabFaviconStatus(startedTurn.tabId, "active")?.catch?.(() => {});
    } else {
      setTabFaviconBadge(startedTurn.tabId, "active").catch(() => {});
    }
  }

  broadcastChatMessage(state, isNonBlockingBg ? { ...msg, isolated: true } : msg, {
    isScheduledEvent: resolved.isScheduledEvent,
    isNonBlockingBg,
    turnSessionKey,
    targetChatId,
    shouldSyncIdleConcurrency,
    concurrencyNoticeMeta,
  });
}

export function handleChatInit(ctx, msg) {
  const { state } = ctx;
  const resolved = resolveEventTurn(state, msg);
  if (msg.conversation_id && !msg.prewarm && msg.chat_id) {
    if (msg.chat_id === state.activeChatId) {
      state.activeConversationId = msg.conversation_id;
    }
    if (state.sessionChats) {
      for (const [sKey, binding] of state.sessionChats.entries()) {
        if (binding?.chatId === msg.chat_id) {
          state.sessionChats.set(sKey, { chatId: msg.chat_id, conversationId: msg.conversation_id });
        }
      }
    }
  }
  broadcastChatMessage(state, msg, {
    isScheduledEvent: resolved.isScheduledEvent,
    isNonBlockingBg: resolved.isNonBlockingBg,
    turnSessionKey: resolved.turnSessionKey,
    targetChatId: resolved.targetChatId,
    shouldSyncIdleConcurrency: false,
    concurrencyNoticeMeta: { turnId: msg.turn_id || null, chatId: resolved.targetChatId },
  });
}

export function handleChatTool(ctx, msg) {
  const { state, ui } = ctx;
  const resolved = resolveEventTurn(state, msg);
  const stepChatId =
    msg.chat_id ||
    resolved.existingTurn?.chatId ||
    (!resolved.hasExplicitMsgId ? getTurnRegistry(state).getPrimary()?.chatId : null) ||
    null;
  const existingMap = stepChatId ? state.inFlightStepsByChat?.get?.(stepChatId) : null;
  const k =
    msg.step_index != null
      ? `step:${msg.step_index}`
      : `s:${(existingMap?.size ?? state.inFlightSteps.size) + 1}`;
  setInFlightStepForChat(state, stepChatId, k, {
    tool_name: msg.tool_name,
    state: msg.state,
    step_index: msg.step_index,
    duration_seconds: msg.duration_seconds,
    parameters: msg.parameters,
    error: msg.error,
  });
  if (resolved.turnSessionKey) {
    getTabRegistry(state).touchWorkspace(resolved.turnSessionKey);
  }
  const toolTabId =
    typeof resolved.existingTurn?.tabId === "number" ? resolved.existingTurn.tabId : null;
  if (toolTabId != null) {
    let hasPendingApprovalForTab = false;
    if (state.pendingApprovals instanceof Map) {
      for (const ap of state.pendingApprovals.values()) {
        if (ap && (ap.tabId === toolTabId || ap.tab_id === toolTabId)) {
          hasPendingApprovalForTab = true;
          break;
        }
      }
    }
    if (!hasPendingApprovalForTab) {
      if (ui?.setTabFaviconStatus) {
        ui.setTabFaviconStatus(toolTabId, "active")?.catch?.(() => {});
      } else {
        setTabFaviconBadge(toolTabId, "active").catch(() => {});
      }
    }
  }
  broadcastChatMessage(state, msg, {
    isScheduledEvent: resolved.isScheduledEvent,
    isNonBlockingBg: resolved.isNonBlockingBg,
    turnSessionKey: resolved.turnSessionKey,
    targetChatId: resolved.targetChatId,
    shouldSyncIdleConcurrency: false,
    concurrencyNoticeMeta: { turnId: msg.turn_id || null, chatId: resolved.targetChatId },
  });
}

export function handleChatStreamChunk(ctx, msg) {
  const { state } = ctx;
  const resolved = resolveEventTurn(state, msg);
  broadcastChatMessage(state, msg, {
    isScheduledEvent: resolved.isScheduledEvent,
    isNonBlockingBg: resolved.isNonBlockingBg,
    turnSessionKey: resolved.turnSessionKey,
    targetChatId: resolved.targetChatId,
    shouldSyncIdleConcurrency: false,
    concurrencyNoticeMeta: { turnId: msg.turn_id || null, chatId: resolved.targetChatId },
  });
}

export function handleChatResult(ctx, msg) {
  const resolved = resolveEventTurn(ctx.state, msg);
  endTurn(ctx, msg, { outcome: "result", resolved });
}

export function handleChatCanceled(ctx, msg) {
  const resolved = resolveEventTurn(ctx.state, msg);
  endTurn(ctx, msg, { outcome: "canceled", resolved });
}

export function handleChatError(ctx, msg) {
  if (msg.rejected_busy) {
    handleHubBusyRejection(ctx, msg);
    return;
  }
  if (msg.rejected) {
    const rejRunId = typeof msg.scheduled_run_id === "string" && msg.scheduled_run_id ? msg.scheduled_run_id : null;
    if (rejRunId) {
      finishScheduledRun(ctx.state, { runId: rejRunId, closeIsolatedTab: true });
      removeActiveTurn(ctx.state, { scheduledRunId: rejRunId });
    }
    handleHubSendRejection(ctx, msg);
    runQueuedScheduledTasks(ctx).catch(() => {});
    return;
  }
  const resolved = resolveEventTurn(ctx.state, msg);
  endTurn(ctx, msg, { outcome: "error", resolved });
}

export function handleChatCancelIgnored(ctx, msg) {
  const { state, cdp, idle, localGuard } = ctx;
  const turns = getTurnRegistry(state);
  const msgClientSendId =
    typeof msg?.client_send_id === "string" && msg.client_send_id ? msg.client_send_id : null;

  // V-04: Scoped pre-start `client_send_id` handling — unlock ONLY the canceling panel/turn
  // whether `turn_running` is false OR a sibling turn is actively running, and NEVER `turns.clear()`.
  if (msgClientSendId) {
    const matched = matchPendingSendByClientSendId(state, msgClientSendId);
    if (matched.pending) {
      const pRec = matched.pending;
      const targetSessionKey = pRec.optimisticTurnSessionKey || pRec.sessionKey || null;
      const targetChatId = pRec.chatId || msg.chat_id || null;
      if (pRec.createdOptimisticTurn !== false) {
        removeActiveTurn(state, {
          chatId: targetChatId,
          sessionKey: targetSessionKey,
        });
      }
      resolvePendingSend(state, matched);
      if (turns.count() === 0) {
        state.turnStartedAtMs = 0;
        clearInFlightStepsForChat(state, null);
        clearAllOverlays(state, cdp).catch(() => {});
        localGuard?.notifyTurnEnd?.({ forceReset: true });
        idle?.scheduleCdpDetach?.();
        persistSessionState(state);
        broadcastToSidepanels(state, { type: "turn_state", running: false });
        runQueuedScheduledTasks(ctx).catch(() => {});
      } else {
        localGuard?.notifyTurnEnd?.();
        persistSessionState(state);
        const unlockPayload = {
          type: "turn_state",
          running: false,
          ...(targetChatId ? { chatId: targetChatId } : {}),
        };
        if (targetSessionKey) {
          broadcastToSessionSidepanels(state, targetSessionKey, unlockPayload, {
            targetChatId,
          });
        } else if (pRec.port) {
          try {
            pRec.port.postMessage(unlockPayload);
          } catch {
            // Port already closed
          }
        }
      }
    }
    return;
  }

  // F-4: Only clear a turn when explicitly scoped by `turn_id` or `chat_id` (or `client_send_id` above).
  // Never invoke a global `turns.clear()` on an id-less `chat_cancel_ignored` that could wipe
  // unrelated in-flight optimistic turns across sibling panels.
  if (!msg.turn_running && turns.count() > 0 && (msg.turn_id || msg.chat_id)) {
    removeActiveTurn(state, { turnId: msg.turn_id || null, chatId: msg.chat_id || null });
    if (turns.count() === 0) {
      state.turnStartedAtMs = 0;
      clearInFlightStepsForChat(state, null);
      clearAllOverlays(state, cdp).catch(() => {});
      localGuard?.notifyTurnEnd?.({ forceReset: true });
      idle?.scheduleCdpDetach?.();
      persistSessionState(state);
      broadcastToSidepanels(state, { type: "turn_state", running: false });
      runQueuedScheduledTasks(ctx).catch(() => {});
    } else {
      localGuard?.notifyTurnEnd?.();
      persistSessionState(state);
    }
  }
}
