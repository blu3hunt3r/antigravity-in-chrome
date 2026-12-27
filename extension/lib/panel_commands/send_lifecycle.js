/**
 * Side Panel `chat_send` and `chat_cancel` command handlers.
 *
 * Enforces:
 * - Synchronous register-before-send (M4-6): `beginPendingSend` + `upsertActiveTurn` run
 *   synchronously BEFORE `hub.send`, with a unique `client_send_id` (M4-4), so a fast busy
 *   rejection or concurrent new-chat reply is always correlated cleanly.
 * - Zero reads of legacy `state.activeTurn*` or `state.activeScheduledTaskName`.
 * - Zero direct `removeActiveTurn` calls (uses `cancelLocalTurn` from `turn_lifecycle.js`).
 */

import { cancelLocalTurn } from "../hub_events/turn_lifecycle.js";
import {
  beginPendingSend,
  createClientSendId,
  markPendingSendCancelRequested,
  resolvePendingSend,
} from "../send_tracker.js";
import {
  broadcastToSessionSidepanels,
  countActiveTurns,
  createSessionKey,
  findActiveTurnForSession,
  getHistorySummary,
  getSessionChatSnapshot,
  getTurnRegistry,
  persistSessionState,
  portMatchesSession,
  setSessionChatBinding,
  upsertActiveTurn,
} from "../sw_state.js";
import {
  broadcastGroupedTabs,
  getGroupedTabsContext,
  renameActiveSessionGroup,
  resetSessionGroupForNewChat,
  resolveTargetTab,
  switchActiveSession,
} from "../tab_manager.js";
import { buildChatCancel, buildChatSend } from "./outbound.js";
import { syncGlobalChatCompat } from "./port_session.js";

const MAX_ATTACHED_FILES = 4;
const MAX_ATTACHED_FILE_CHARS = 120 * 1024;
const MAX_MENTIONED_TABS = 6;

export function sanitizeAttachedFiles(raw) {
  if (!Array.isArray(raw) || raw.length === 0) return null;
  const out = [];
  for (const item of raw) {
    if (out.length >= MAX_ATTACHED_FILES) break;
    if (!item || typeof item !== "object") continue;
    const rawName = String(item.name || "attachment.txt")
      .replace(/[\r\n\x00-\x1f/\\]+/g, "_")
      .trim()
      .slice(0, 120);
    const name = rawName || "attachment.txt";
    const mime_type =
      String(item.mime_type || "text/plain")
        .replace(/[\r\n\x00-\x1f]+/g, "")
        .trim()
        .slice(0, 80) || "text/plain";
    let text = typeof item.text === "string" ? item.text : "";
    if (text.length > MAX_ATTACHED_FILE_CHARS) {
      text = text.slice(0, MAX_ATTACHED_FILE_CHARS);
    }
    if (!text) continue;
    out.push({ name, mime_type, text });
  }
  return out.length > 0 ? out : null;
}

export function sanitizeMentionedTabs(raw, policy) {
  if (!Array.isArray(raw) || raw.length === 0) return null;
  const out = [];
  const seen = new Set();
  for (const item of raw) {
    if (out.length >= MAX_MENTIONED_TABS) break;
    if (!item || typeof item !== "object") continue;
    const id = Number(item.id);
    if (!Number.isInteger(id) || id < 0 || seen.has(id)) continue;
    const url = String(item.url || "").trim().slice(0, 500);
    if (!url || !/^https?:\/\//i.test(url) || !policy.validateUrl(url).allowed) {
      continue;
    }
    seen.add(id);
    const title = String(item.title || "").slice(0, 160);
    out.push({ id, title, url });
  }
  return out.length > 0 ? out : null;
}

export function triggerLocalGuardTurnStart(ctx) {
  const { state, cdp, localGuard } = ctx;
  const turnCount = Math.max(1, countActiveTurns(state));
  if (localGuard?.notifyTurnStart) {
    localGuard.notifyTurnStart(turnCount).catch(() => {});
    return;
  }
  const guard = cdp?.localNetworkGuard;
  if (!guard) return;
  Promise.resolve()
    .then(async () => {
      const allTabs = chrome.tabs?.query ? await chrome.tabs.query({}).catch(() => []) : [];
      const tabIds = (Array.isArray(allTabs) ? allTabs : [])
        .map((t) => t?.id)
        .filter((id) => Number.isInteger(id));
      if (typeof guard.syncTurnCount === "function") {
        guard.syncTurnCount(turnCount, tabIds);
      } else {
        guard.seedExistingTabs?.(tabIds);
        guard.setTurnActive?.(true);
      }
    })
    .catch(() => {});
}

export async function handleChatSend(ctx, pctx, msg, signal) {
  const { state, policy, hub } = ctx;
  const { port } = pctx;
  const turns = getTurnRegistry(state);

  const isEditRewind = typeof msg.edit_user_index === "number" && msg.edit_user_index >= 0;
  const newConversation = !isEditRewind && Boolean(msg.new_conversation);
  // The chat this panel shows (null = empty new-chat view). The Hub appends to / edits only
  // this chat and refuses an edit without it, never falling back to its own active chat (C1, C3).
  const panelChatId = typeof msg.chat_id === "string" && msg.chat_id ? msg.chat_id : null;
  const portTabId = pctx.getTabId();
  const shownPrompt = msg.displayPrompt || msg.prompt;

  // F-N3 / C-P2-7 / F-N11: Track a per-port pre-send AbortController linked to router timeout
  // and cancel/clear requests so slow pre-send awaits abort immediately and never send after cancel.
  if (signal?.aborted) return;
  const preSendAc = new AbortController();
  const onRouterAbort = () => {
    try {
      preSendAc.abort(signal?.reason || "timeout");
    } catch {}
  };
  signal?.addEventListener?.("abort", onRouterAbort, { once: true });
  pctx.beginPreSend?.(preSendAc);

  const checkAbortedBeforeSend = () => {
    if (!preSendAc.signal.aborted && !signal?.aborted) return false;
    if (!signal?.aborted) {
      const preSessionKey = pctx.getSessionKey?.() || null;
      const preSnap = preSessionKey ? getSessionChatSnapshot(state, preSessionKey) : null;
      pctx.safePost({
        type: "chat_send_rejected",
        restorePrompt: shownPrompt,
        error: "Message canceled before sending.",
        rollbackOptimistic: true,
      });
      if (preSnap) {
        pctx.safePost({
          type: "chat_loaded",
          refresh: true,
          chat: {
            id: newConversation ? null : panelChatId,
            conversationId: newConversation ? null : preSnap.conversationId,
            messages: newConversation ? [] : [...preSnap.transcript],
          },
          history: getHistorySummary(state),
        });
      }
    }
    return true;
  };

  try {
    let portSessionKey = await pctx.resolveSessionKey();
    if (checkAbortedBeforeSend()) return;

    // C-P2-2: Capture the port's prior chat snapshot BEFORE `resetSessionGroupForNewChat`
    // rotates `portSessionKey` and clears `sessionChats`, so rejecting/failing a `new_conversation`
    // send restores the user's prior chat instead of stranding them on `chatId: null`.
    const preResetSnap =
      newConversation && portSessionKey ? getSessionChatSnapshot(state, portSessionKey) : null;

    if (portSessionKey) {
      const existingRec = state.sessionGroups.get(portSessionKey);
      const needsGroupReset =
        newConversation &&
        (Boolean(state.sessionChats?.get(portSessionKey)?.chatId) ||
          Boolean(existingRec && (existingRec.done || (existingRec.baseTitle && existingRec.baseTitle !== "Antigravity"))));
      if (needsGroupReset) {
        const prevKey = portSessionKey;
        const freshKey = createSessionKey();
        await resetSessionGroupForNewChat(state, prevKey, freshKey, { tabId: portTabId, port });
        if (checkAbortedBeforeSend()) return;
        portSessionKey = freshKey;
      }
      switchActiveSession(state, { sessionKey: portSessionKey });
    } else if (newConversation) {
      const prevGlobalKey = state.sessionKey;
      const freshKey = createSessionKey();
      if (prevGlobalKey && state.sessionGroups.has(prevGlobalKey)) {
        await resetSessionGroupForNewChat(state, prevGlobalKey, freshKey, { tabId: portTabId });
        if (checkAbortedBeforeSend()) return;
        switchActiveSession(state, { sessionKey: freshKey });
      } else {
        switchActiveSession(state, { fresh: true });
      }
    }

    const portWinId = pctx.getWindowId();
    const tab =
      portTabId != null && chrome.tabs?.get
        ? await chrome.tabs.get(portTabId).catch(() => null)
        : await resolveTargetTab(null, { windowId: portWinId }).catch(() => null);
    if (checkAbortedBeforeSend()) return;

    const groupedTabs = await getGroupedTabsContext(state, policy, portWinId ?? tab?.windowId ?? null, {
      sessionKey: portSessionKey,
      tabId: portTabId,
    });
    if (checkAbortedBeforeSend()) return;

    // Compute port-scoped baseline AFTER all awaits and BEFORE registering/sending (closes M4-6).
    const portSnap = getSessionChatSnapshot(state, portSessionKey);
    const effectivePreSnap = preResetSnap || portSnap;
    const shownHistoryChat = !newConversation && panelChatId ? state.chatHistory.find((c) => c.id === panelChatId) : null;
    const baselineChatId = newConversation ? effectivePreSnap.chatId : panelChatId;
    const baselineConvId = newConversation
      ? effectivePreSnap.conversationId
      : shownHistoryChat?.conversationId || (panelChatId && panelChatId === portSnap.chatId ? portSnap.conversationId : null);
    const baselineTranscript = newConversation
      ? [...effectivePreSnap.transcript]
      : shownHistoryChat && Array.isArray(shownHistoryChat.messages)
        ? [...shownHistoryChat.messages]
        : panelChatId && panelChatId === portSnap.chatId
          ? [...portSnap.transcript]
          : !portSessionKey && panelChatId === state.activeChatId
            ? [...state.chatTranscript]
            : [];

    if (!newConversation && panelChatId !== state.activeChatId) {
      syncGlobalChatCompat(state, {
        chatId: panelChatId,
        conversationId: baselineConvId,
        transcript: [...baselineTranscript],
      });
      if (!portSessionKey && panelChatId) switchActiveSession(state, { sessionKey: panelChatId });
    }

    const prevChatId = baselineChatId;
    const prevConvId = baselineConvId;
    const prevTranscriptLen = baselineTranscript.length;
    const attachedFiles = sanitizeAttachedFiles(msg.attached_files);
    const mentionedTabs = sanitizeMentionedTabs(msg.mentioned_tabs, policy);
    const effectiveChatId = newConversation ? null : panelChatId;
    const clientSendId = createClientSendId();

    // F-N11: Final synchronous abort check right before registration and hub.send.
    if (checkAbortedBeforeSend()) return;

    // Synchronous register-before-send (M4-4, M4-6, C-P2-2, F-N4, F-N10):
    // Store wire `chatId: effectiveChatId` (null for newConversation) separately from `rollbackChatId`,
    // and track `createdOptimisticTurn` so rejections only remove turns created by this send.
    const primaryBefore = turns.getPrimary();
    const optimisticTurnSessionKey = portSessionKey || clientSendId;
    const existingTurnForSend = findActiveTurnForSession(state, {
      sessionKey: portSessionKey,
      chatId: effectiveChatId,
    });
    const createdOptimisticTurn = !existingTurnForSend;

    const pendingRecord = beginPendingSend(state, {
      clientSendId,
      port,
      sessionKey: portSessionKey,
      prompt: shownPrompt,
      chatId: effectiveChatId,
      rollbackChatId: baselineChatId,
      conversationId: baselineConvId,
      transcript: [...baselineTranscript],
      turnTabId: primaryBefore?.tabId ?? null,
      tabId: tab?.id ?? null,
      turnCreatedTabs: [...state.turnCreatedTabs],
      createdOptimisticTurn,
      optimisticTurnSessionKey,
      onTimeout: (expired) => {
        if (expired.createdOptimisticTurn) {
          cancelLocalTurn(ctx, {
            chatId: expired.chatId || null,
            sessionKey: expired.optimisticTurnSessionKey || expired.sessionKey || null,
          });
        }
        const restoreCid =
          expired.rollbackChatId !== undefined ? expired.rollbackChatId : (expired.chatId ?? null);
        if (expired.sessionKey && restoreCid) {
          setSessionChatBinding(state, expired.sessionKey, {
            chatId: restoreCid,
            conversationId: expired.conversationId ?? null,
          });
        }
        if (expired.port && state.sidepanelPorts?.has?.(expired.port)) {
          try {
            expired.port.postMessage({
              type: "chat_send_rejected",
              restorePrompt: expired.prompt,
              error: "Timed out waiting for Local Hub to start the turn.",
              rollbackOptimistic: true,
            });
            expired.port.postMessage({
              type: "chat_loaded",
              refresh: true,
              chat: {
                id: expired.chatId ?? null,
                conversationId: expired.chatId ? (expired.conversationId ?? null) : null,
                messages: expired.chatId
                  ? Array.isArray(expired.transcript)
                    ? [...expired.transcript]
                    : []
                  : [],
              },
              history: getHistorySummary(state),
            });
          } catch {
            state.sidepanelPorts.delete(expired.port);
          }
        }
      },
    });

    if (createdOptimisticTurn) {
      upsertActiveTurn(state, {
        chatId: effectiveChatId,
        sessionKey: optimisticTurnSessionKey,
        tabId: tab?.id ?? null,
      });
    }

    const sent = hub.send(
      buildChatSend({
        prompt: msg.prompt,
        displayPrompt: shownPrompt,
        model: msg.model || null,
        activeTabId: tab?.id ?? null,
        activeTabUrl: tab?.url ?? null,
        activeTabTitle: tab?.title ?? null,
        groupedTabs,
        newConversation,
        chatId: effectiveChatId,
        resumeConversationId: isEditRewind || newConversation ? null : msg.resume_conversation_id || null,
        editUserIndex: isEditRewind ? msg.edit_user_index : null,
        attachedImageBase64: msg.attached_image_base64 || null,
        attachedFiles,
        mentionedTabs,
        clientSendId,
      })
    );

    if (!sent) {
      resolvePendingSend(state, { key: clientSendId, pending: pendingRecord });
      if (createdOptimisticTurn) {
        cancelLocalTurn(ctx, {
          chatId: effectiveChatId,
          sessionKey: optimisticTurnSessionKey,
        });
      }
      if (portSessionKey && baselineChatId) {
        setSessionChatBinding(state, portSessionKey, {
          chatId: baselineChatId,
          conversationId: baselineConvId,
        });
      }
      port.postMessage({
        type: "chat_send_rejected",
        restorePrompt: shownPrompt,
        error: "Not connected to Local Hub. Start ./start_hub.sh and pair in Settings.",
        rollbackOptimistic: true,
      });
      port.postMessage({
        type: "chat_loaded",
        refresh: true,
        chat: {
          id: effectiveChatId,
          conversationId: effectiveChatId ? baselineConvId : null,
          messages: effectiveChatId ? [...baselineTranscript] : [],
        },
        history: getHistorySummary(state),
      });
      return;
    }

    // Fire local network guard update asynchronously — never blocks registration or send.
    triggerLocalGuardTurnStart(ctx);

    let nextTranscript = [...baselineTranscript];
    let nextChatId = effectiveChatId;
    let nextConvId = baselineConvId;
    if (isEditRewind) {
      let seen = 0;
      let cut = nextTranscript.length;
      for (let i = 0; i < nextTranscript.length; i += 1) {
        if (nextTranscript[i]?.role === "user") {
          if (seen === msg.edit_user_index) {
            cut = i;
            break;
          }
          seen += 1;
        }
      }
      nextTranscript = nextTranscript.slice(0, cut);
      nextConvId = null;
    } else if (newConversation) {
      nextChatId = null;
      nextConvId = null;
      nextTranscript = [];
    }
    nextTranscript.push({ role: "user", text: shownPrompt, ts: Date.now() });

    if (!portSessionKey || state.sessionKey === portSessionKey) {
      syncGlobalChatCompat(state, {
        chatId: nextChatId,
        conversationId: nextConvId,
        transcript: nextTranscript,
      });
    }
    if (portSessionKey) {
      setSessionChatBinding(state, portSessionKey, {
        chatId: nextChatId,
        conversationId: nextConvId,
      });
    }
    state.lastTurnPrompt = shownPrompt;
    if (countActiveTurns(state) <= 1) {
      state.turnCreatedTabs.clear();
    }
    const activeRec = state.sessionGroups.get(portSessionKey || state.sessionKey);
    if (
      activeRec &&
      (isEditRewind && msg.edit_user_index === 0
        ? true
        : !activeRec.baseTitle || activeRec.baseTitle === "Antigravity")
    ) {
      renameActiveSessionGroup(state, shownPrompt, {
        done: false,
        sessionKey: portSessionKey || state.sessionKey,
      })
        .then(() => broadcastGroupedTabs(state, policy))
        .catch(() => {});
    } else if (activeRec?.done) {
      renameActiveSessionGroup(state, null, {
        done: false,
        sessionKey: portSessionKey || state.sessionKey,
      })
        .then(() => broadcastGroupedTabs(state, policy))
        .catch(() => {});
    }

    persistSessionState(state);
    broadcastToSessionSidepanels(
      state,
      portSessionKey,
      {
        type: "chat_user_message",
        chatId: nextChatId,
        text: shownPrompt,
        newConversation,
        editUserIndex: isEditRewind ? msg.edit_user_index : null,
        prevChatId,
        prevConvId,
        prevTranscriptLen,
      },
      { excludePort: port, targetChatId: nextChatId }
    );
  } finally {
    signal?.removeEventListener?.("abort", onRouterAbort);
    pctx.endPreSend?.(preSendAc);
  }
}

export function handleChatCancel(ctx, pctx) {
  const { state, hub } = ctx;
  const { port } = pctx;
  const turns = getTurnRegistry(state);

  // F-N3 / C-P2-7: Immediately abort any in-flight pre-send awaits on this port.
  pctx.requestCancelInFlightSend?.("chat_cancel");
  pctx.abortActiveWorkflowReplay("chat_cancel");

  // Never allow another tab's panel to silently cancel a turn belonging to a different session
  const portSessionKey = pctx.getSessionKey();
  const snap = getSessionChatSnapshot(state, portSessionKey);
  const markedPending = markPendingSendCancelRequested(state, {
    port,
    sessionKey: portSessionKey,
    chatId: snap.chatId,
  });

  const thisChatTurn = findActiveTurnForSession(state, {
    sessionKey: portSessionKey,
    chatId: snap.chatId,
  });
  const primaryTurn = turns.getPrimary();
  const turnBelongsToThisPort = Boolean(
    thisChatTurn ||
      (!portSessionKey &&
        primaryTurn &&
        portMatchesSession(state, port, primaryTurn.sessionKey, { targetChatId: primaryTurn.chatId }))
  );
  const targetTurn = thisChatTurn || (!portSessionKey ? primaryTurn : null);
  const isScheduled = Boolean(targetTurn?.scheduledTaskName);
  if (turnBelongsToThisPort && !isScheduled) {
    const cancelTurnId = targetTurn?.turnId || null;
    const cancelChatId = targetTurn?.chatId || (portSessionKey ? snap.chatId : null) || null;
    const cancelClientSendId =
      !cancelTurnId && markedPending.length > 0
        ? markedPending[markedPending.length - 1]?.clientSendId || null
        : null;
    // M6 / V-12: When canceling ANY pre-start send (new or existing chat) with no turnId yet,
    // forward its exact `client_send_id` so Hub cancels the queued/reserved turn immediately
    // without ever guessing a sibling turn (while `cancelRequested` stays armed if `chat_started` is in flight).
    if (cancelTurnId || cancelChatId || cancelClientSendId || turns.count() <= 1 || markedPending.length === 0) {
      hub.send(
        buildChatCancel({
          turnId: cancelTurnId,
          chatId: cancelChatId,
          clientSendId: cancelClientSendId,
        })
      );
    }
  }
}

export const SEND_LIFECYCLE_HANDLERS = {
  chat_send: handleChatSend,
  chat_cancel: handleChatCancel,
};
