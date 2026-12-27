/**
 * Side Panel chat history and chat lifecycle command handlers:
 * `clear_chat`, `load_chat`, `delete_chat`, `pin_chat`, `rename_chat`, `get_history`, `search_history`.
 *
 * Enforces:
 * - `clear_chat` ALWAYS sends explicit `chatId` via `buildClearChat` (closing M3-8 P1).
 * - Zero reads of legacy `state.activeTurn*` or `state.activeScheduledTaskName`.
 * - Zero direct `removeActiveTurn` calls (uses `cancelLocalTurn` from `turn_lifecycle.js`).
 */

import { cancelLocalTurn } from "../hub_events/turn_lifecycle.js";
import { markPendingSendCancelRequested } from "../send_tracker.js";
import {
  broadcastToOtherSidepanels,
  broadcastToSessionSidepanels,
  clearAgentClipboardScopes,
  clearInFlightStepsForChat,
  clearTurnCreatedTabsForChat,
  countActiveTurns,
  createSessionKey,
  findActiveTurnForSession,
  getHistorySummary,
  getSessionChatSnapshot,
  getTurnRegistry,
  persistChatHistory,
  persistSessionState,
  portMatchesSession,
  setSessionChatBinding,
} from "../sw_state.js";
import {
  broadcastGroupedTabs,
  resetSessionGroupForNewChat,
  switchActiveSession,
} from "../tab_manager.js";
import {
  buildChatCancel,
  buildClearChat,
  buildDeleteChat,
  buildGetHistory,
  buildLoadChat,
  buildPinChat,
  buildRenameChat,
  buildSearchHistory,
} from "./outbound.js";
import { findBlockingScheduledTurn, syncGlobalChatCompat } from "./port_session.js";

function syncGuardTurnCount(ctx, count) {
  if (count === 0 && ctx.localGuard?.notifyTurnEnd) {
    ctx.localGuard.notifyTurnEnd({ forceReset: true });
    return;
  }
  const guard = ctx.cdp?.localNetworkGuard;
  if (!guard) return;
  if (typeof guard.syncTurnCount === "function") {
    guard.syncTurnCount(count);
  } else if (count === 0) {
    guard.setTurnActive?.(false);
  }
}

export async function handleClearChat(ctx, pctx, msg, signal) {
  const { state, policy, hub } = ctx;
  const { port } = pctx;
  const turns = getTurnRegistry(state);

  pctx.abortActiveWorkflowReplay("clear_chat");
  pctx.requestCancelInFlightSend?.("clear_chat");
  const portTabId = pctx.getTabId();
  const prevPortSessionKey = pctx.getSessionKey();
  const prevSnap = getSessionChatSnapshot(state, prevPortSessionKey);
  const markedPending = markPendingSendCancelRequested(state, {
    port,
    sessionKey: prevPortSessionKey,
    chatId: prevSnap.chatId || null,
    reason: "clear_chat",
  });
  const thisChatTurn = findActiveTurnForSession(state, {
    sessionKey: prevPortSessionKey,
    chatId: prevSnap.chatId,
  });
  const primaryTurn = turns.getPrimary();
  const turnBelongsToThisPort = Boolean(
    thisChatTurn ||
      !prevPortSessionKey ||
      (primaryTurn &&
        portMatchesSession(state, port, primaryTurn.sessionKey, { targetChatId: primaryTurn.chatId }))
  );
  const targetTurn = thisChatTurn || (!prevPortSessionKey ? primaryTurn : null);
  const isScheduled = Boolean(targetTurn?.scheduledTaskName);

  // New chat sends at most ONE cancel, here, for the turn the panel showed.
  // A scheduled run or another tab's turn goes on (C6, E2).
  const cancelTurn =
    turnBelongsToThisPort &&
    !isScheduled &&
    (msg.cancelTurn === true || (msg.cancelTurn === undefined && Boolean(thisChatTurn || (!prevPortSessionKey && turns.hasAny()))));

  if (cancelTurn && hub.authenticated) {
    const cancelTurnId = targetTurn?.turnId || null;
    const hasOtherTurns = turns.count() > 1;
    const explicitChatId = thisChatTurn?.chatId || prevSnap.chatId || null;
    const cancelChatId = hasOtherTurns || !cancelTurnId ? explicitChatId : null;
    const cancelClientSendId =
      !cancelTurnId && markedPending.length > 0
        ? markedPending[markedPending.length - 1]?.clientSendId || null
        : null;
    // F-N5 / F-N3 / V-12: Never send an id-less chat_cancel when clearing a pre-start send;
    // forward `client_send_id` so Hub cancels the queued/reserved turn immediately while
    // `markPendingSendCancelRequested` stays armed if `chat_started` is already in flight.
    if (
      cancelTurnId ||
      cancelChatId ||
      cancelClientSendId ||
      (!hasOtherTurns && markedPending.length === 0)
    ) {
      hub.send(
        buildChatCancel({
          turnId: cancelTurnId,
          chatId: cancelChatId,
          clientSendId: cancelClientSendId,
        })
      );
    }
  }

  const clearedChatId =
    thisChatTurn?.chatId || prevSnap.chatId || (!prevPortSessionKey ? state.activeChatId : null);
  const clipboardScopesToClear = [
    prevPortSessionKey,
    clearedChatId,
    ...(!prevPortSessionKey || (state.sessionChats?.size || 0) <= 1 ? ["default"] : []),
  ].filter(Boolean);
  clearAgentClipboardScopes(state, clipboardScopesToClear);

  if (clearedChatId) {
    state.plansByChat?.delete?.(clearedChatId);
    clearInFlightStepsForChat(state, clearedChatId);
    clearTurnCreatedTabsForChat(state, clearedChatId);
  }

  if (cancelTurn) {
    cancelLocalTurn(ctx, {
      turnId: thisChatTurn?.turnId || null,
      chatId: thisChatTurn?.chatId || prevSnap.chatId || null,
      sessionKey: prevPortSessionKey,
    });
    const remainingTurns = countActiveTurns(state);
    syncGuardTurnCount(ctx, remainingTurns);
    if (!turns.hasAny()) {
      state.inFlightSteps.clear();
      state.turnCreatedTabs.clear();
    }
  } else if (!turns.hasAny()) {
    state.inFlightSteps.clear();
    state.turnCreatedTabs.clear();
    syncGuardTurnCount(ctx, 0);
  }

  let broadcastSessionKey = prevPortSessionKey;
  if (prevPortSessionKey) {
    const nextKey = createSessionKey();
    const wasActiveSession = state.sessionKey === prevPortSessionKey;
    await resetSessionGroupForNewChat(state, prevPortSessionKey, nextKey, {
      tabId: portTabId,
      port,
    });
    broadcastSessionKey = nextKey;
    if (wasActiveSession || state.sessionKey === nextKey) {
      syncGlobalChatCompat(state, { chatId: null, conversationId: null, transcript: [] });
      state.currentPlan = [];
      switchActiveSession(state, { sessionKey: nextKey });
    }
  } else {
    syncGlobalChatCompat(state, { chatId: null, conversationId: null, transcript: [] });
    state.currentPlan = [];
    const prevGlobalKey = state.sessionKey;
    const nextKey = createSessionKey();
    if (prevGlobalKey && state.sessionGroups.has(prevGlobalKey)) {
      await resetSessionGroupForNewChat(state, prevGlobalKey, nextKey, { tabId: portTabId });
      switchActiveSession(state, { sessionKey: nextKey });
    } else {
      switchActiveSession(state, { fresh: true });
    }
  }

  persistSessionState(state);
  if (signal?.aborted) return;
  if (hub.authenticated && !isScheduled && clearedChatId) {
    // M3-8 / F-N5 / C-P1-4: ONLY send clear_chat when this panel owns a concrete chatId!
    // Never emit an id-less clear_chat (e.g. optimistic pre-start send) that could wipe a sibling chat.
    hub.send(buildClearChat({ chatId: clearedChatId }));
  }
  await persistChatHistory(state);
  await broadcastGroupedTabs(state, policy);

  const blockingSched = findBlockingScheduledTurn(state);
  const anyRemaining = turns.hasAny();
  broadcastToSessionSidepanels(
    state,
    broadcastSessionKey,
    {
      type: "chat_cleared",
      // A non-isolated scheduled run that goes on keeps the other windows locked too
      turnRunning: Boolean(blockingSched || (!broadcastSessionKey && anyRemaining)),
      scheduledTaskName: blockingSched?.scheduledTaskName || null,
    },
    { excludePort: port }
  );
}

export async function handleLoadChat(ctx, pctx, msg, signal) {
  const { state, hub } = ctx;
  if (state.pendingChatDeletes.has(msg.chatId)) return;
  const loadSessionKey = await pctx.resolveSessionKey();
  if (signal?.aborted) return;

  if (loadSessionKey && typeof msg.chatId === "string" && msg.chatId && state.pendingLoadSessionKeys) {
    state.pendingLoadSessionKeys.set(msg.chatId, loadSessionKey);
    while (state.pendingLoadSessionKeys.size > 30) {
      const oldest = state.pendingLoadSessionKeys.keys().next().value;
      state.pendingLoadSessionKeys.delete(oldest);
    }
  }
  if (hub.authenticated) {
    hub.send(buildLoadChat({ chatId: msg.chatId }));
  }
  const found = state.chatHistory.find((c) => c.id === msg.chatId);
  if (found && !hub.authenticated) {
    state.pendingLoadSessionKeys?.delete(msg.chatId);
    if (loadSessionKey) {
      setSessionChatBinding(state, loadSessionKey, {
        chatId: found.id,
        conversationId: found.conversationId || null,
      });
    }
    state.currentPlan = [];
    await syncGlobalChatCompat(state, {
      chatId: found.id,
      conversationId: found.conversationId || null,
      transcript: Array.isArray(found.messages) ? [...found.messages] : [],
      persistLocal: true,
    });
    persistSessionState(state);
    // Scoped to the requesting tab's session (unscoped panels still stay in step, C3)
    broadcastToSessionSidepanels(state, loadSessionKey, { type: "plan_update", steps: [] });
    broadcastToSessionSidepanels(state, loadSessionKey, {
      type: "chat_loaded",
      chat: found,
      history: getHistorySummary(state),
    });
  }
}

export async function handleDeleteChat(ctx, pctx, msg) {
  const { state, hub } = ctx;
  const { port } = pctx;
  const turns = getTurnRegistry(state);

  if (typeof msg.chatId !== "string" || !msg.chatId) return;
  // Kept until the Hub confirms it, so a delete made while the Hub is away is applied on reconnect (C7)
  state.pendingChatDeletes.add(msg.chatId);
  state.chatHistory = state.chatHistory.filter((c) => c.id !== msg.chatId);
  state.hubHistorySummary = state.hubHistorySummary.filter((c) => c.id !== msg.chatId);

  const deletedClipboardScopes = [msg.chatId];
  if (state.sessionChats) {
    for (const [sKey, binding] of state.sessionChats.entries()) {
      if (binding?.chatId === msg.chatId) {
        deletedClipboardScopes.push(sKey);
        state.sessionChats.set(sKey, { chatId: null, conversationId: null });
      }
    }
  }
  clearAgentClipboardScopes(state, deletedClipboardScopes);
  state.plansByChat?.delete?.(msg.chatId);
  state.chatTurnTabIds?.delete?.(msg.chatId);
  clearInFlightStepsForChat(state, msg.chatId);
  clearTurnCreatedTabsForChat(state, msg.chatId);

  const deletedTurn = findActiveTurnForSession(state, { chatId: msg.chatId });
  if (deletedTurn && !deletedTurn.scheduledTaskName) {
    cancelLocalTurn(ctx, { turnId: deletedTurn.turnId || null, chatId: msg.chatId });
    syncGuardTurnCount(ctx, countActiveTurns(state));
  }

  if (state.activeChatId === msg.chatId) {
    // The Hub stops the deleted chat's turn itself when it gets delete_chat (C6).
    const primaryTurn = turns.getPrimary();
    const turnOfThisChat =
      Boolean(primaryTurn) &&
      !primaryTurn.scheduledTaskName &&
      (!primaryTurn.chatId || primaryTurn.chatId === msg.chatId);
    syncGlobalChatCompat(state, { chatId: null, conversationId: null, transcript: [] });
    if (turnOfThisChat) {
      cancelLocalTurn(ctx, { chatId: msg.chatId, turnId: primaryTurn?.turnId || null });
      syncGuardTurnCount(ctx, countActiveTurns(state));
    }
    persistSessionState(state);
  } else {
    persistSessionState(state);
  }

  if (hub.authenticated) {
    hub.send(buildDeleteChat({ chatId: msg.chatId }));
  }
  await persistChatHistory(state);
  // Any other window showing this chat clears it, so typing there cannot bring it back (C3)
  broadcastToOtherSidepanels(state, port, { type: "chat_deleted", chatId: msg.chatId });
}

export async function handlePinChat(ctx, _pctx, msg) {
  const { state, hub } = ctx;
  if (typeof msg.chatId !== "string" || !msg.chatId) return;
  const pinned = Boolean(msg.pinned);
  for (const c of state.chatHistory) {
    if (c && c.id === msg.chatId) c.pinned = pinned;
  }
  for (const h of state.hubHistorySummary) {
    if (h && h.id === msg.chatId) h.pinned = pinned;
  }
  if (hub.authenticated) {
    hub.send(buildPinChat({ chatId: msg.chatId, pinned }));
  }
  await persistChatHistory(state);
}

export async function handleRenameChat(ctx, _pctx, msg) {
  const { state, hub } = ctx;
  if (typeof msg.chatId !== "string" || !msg.chatId) return;
  const title = String(msg.title || "").trim().slice(0, 120);
  if (!title) return;
  for (const c of state.chatHistory) {
    if (c && c.id === msg.chatId) c.title = title;
  }
  for (const h of state.hubHistorySummary) {
    if (h && h.id === msg.chatId) h.title = title;
  }
  if (hub.authenticated) {
    hub.send(buildRenameChat({ chatId: msg.chatId, title }));
  }
  await persistChatHistory(state);
}

export function handleGetHistory(ctx, pctx) {
  const { state, hub } = ctx;
  const { port } = pctx;
  if (hub.authenticated) {
    hub.send(buildGetHistory());
  }
  const snap = getSessionChatSnapshot(state, pctx.getSessionKey());
  port.postMessage({
    type: "history_updated",
    history: getHistorySummary(state),
    activeChatId: snap.chatId,
  });
}

export function handleSearchHistory(ctx, pctx, msg) {
  const { hub } = ctx;
  const { port } = pctx;
  const query = String(msg.query || "").trim().slice(0, 200);
  if (!query) {
    port.postMessage({ type: "history_search_results", query: "", results: [] });
    return;
  }
  const rawLimit = Number(msg.limit);
  const limit = Number.isFinite(rawLimit) && rawLimit > 0 ? Math.min(100, Math.floor(rawLimit)) : null;
  if (hub.authenticated) {
    const sent = hub.send(buildSearchHistory({ query, limit }));
    if (!sent) {
      port.postMessage({ type: "history_search_results", query, results: null, offline: true });
    }
  } else {
    port.postMessage({ type: "history_search_results", query, results: null, offline: true });
  }
}

export const CHAT_COMMAND_HANDLERS = {
  clear_chat: handleClearChat,
  load_chat: handleLoadChat,
  delete_chat: handleDeleteChat,
  pin_chat: handlePinChat,
  rename_chat: handleRenameChat,
  get_history: handleGetHistory,
  search_history: handleSearchHistory,
};
