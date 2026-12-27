/**
 * Pending `chat_send` correlation & rollback tracker — sole owner of `state.pendingSends`
 * and `state.pendingSend` (alongside `sw_state.js` initialization/rekey).
 *
 * Guarantees:
 * - Every outgoing Side Panel `chat_send` is registered synchronously BEFORE `hub.send` with
 *   a unique `clientSendId` (closing M4-6).
 * - Matches Hub `chat_started` and `chat_error` (both busy and validation rejections) by:
 *   1. Exact `client_send_id` echo (new Hubs),
 *   2. Explicit `rejected_chat_id` / `chat_id` or bound `sessionKey`,
 *   3. Oldest-first FIFO for new-chat sends (`!chatId`) on legacy Hubs without `client_send_id`
 *      — never the newest global `state.pendingSend` (closing M4-4).
 * - On Hub disconnect, `dropAll(..., { notifyPorts: true })` restores each pending prompt to
 *   its originating port so disconnects never silently eat a user prompt (closing M4-11).
 */

import { findSessionKeyForChatId, getHistorySummary } from "./sw_state.js";

export const PENDING_SEND_TTL_MS = 60_000;

const _pendingTimers = new Map();

function clearPendingTimer(clientSendId) {
  if (!clientSendId) return;
  const timer = _pendingTimers.get(clientSendId);
  if (timer) {
    clearTimeout(timer);
    _pendingTimers.delete(clientSendId);
  }
}

function clearAllPendingTimers() {
  for (const timer of _pendingTimers.values()) {
    clearTimeout(timer);
  }
  _pendingTimers.clear();
}

function ensurePendingMap(state) {
  if (!(state.pendingSends instanceof Map)) {
    state.pendingSends = new Map();
  }
  return state.pendingSends;
}

function syncLegacyPendingSend(state) {
  const map = ensurePendingMap(state);
  if (map.size === 0) {
    state.pendingSend = null;
    return;
  }
  let latest = null;
  for (const rec of map.values()) {
    latest = rec;
  }
  state.pendingSend = latest;
}

export function createClientSendId() {
  return `send_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
}

/**
 * Register a pending Side Panel `chat_send` synchronously BEFORE calling `hub.send`.
 * Returns the stored record (including its `clientSendId`).
 */
export function beginPendingSend(state, entry = {}) {
  const map = ensurePendingMap(state);
  const clientSendId =
    typeof entry.clientSendId === "string" && entry.clientSendId
      ? entry.clientSendId
      : createClientSendId();
  const rollbackChatId =
    entry.rollbackChatId !== undefined ? entry.rollbackChatId : (entry.chatId ?? null);
  const record = {
    ...entry,
    clientSendId,
    chatId: entry.chatId ?? null,
    rollbackChatId,
    createdOptimisticTurn:
      entry.createdOptimisticTurn !== undefined ? Boolean(entry.createdOptimisticTurn) : undefined,
    optimisticTurnSessionKey: entry.optimisticTurnSessionKey || entry.sessionKey || clientSendId,
    cancelRequested: Boolean(entry.cancelRequested),
    createdAtMs: Number(entry.createdAtMs || Date.now()),
  };
  map.set(clientSendId, record);
  state.pendingSend = record;

  // F-N10: Guard against uncorrelated Hub errors / dropped frames leaving a send pending forever.
  clearPendingTimer(clientSendId);
  const ttlMs =
    typeof entry.ttlMs === "number" && Number.isFinite(entry.ttlMs)
      ? entry.ttlMs
      : PENDING_SEND_TTL_MS;
  if (ttlMs > 0 && typeof entry.onTimeout === "function") {
    const timer = setTimeout(() => {
      _pendingTimers.delete(clientSendId);
      const current = map.get(clientSendId);
      if (current !== record) return;
      map.delete(clientSendId);
      if (state.pendingSend === record) syncLegacyPendingSend(state);
      try {
        entry.onTimeout(record);
      } catch {}
    }, ttlMs);
    timer?.unref?.();
    _pendingTimers.set(clientSendId, timer);
  }
  return record;
}

/**
 * Return true if `clientSendId` is currently tracked as an in-flight pending send.
 */
export function hasPendingSend(state, clientSendId) {
  if (typeof clientSendId !== "string" || !clientSendId) return false;
  const map = state?.pendingSends instanceof Map ? state.pendingSends : null;
  if (map?.has(clientSendId)) return true;
  if (map) {
    for (const rec of map.values()) {
      if (rec?.clientSendId === clientSendId) return true;
    }
  }
  return Boolean(state?.pendingSend?.clientSendId === clientSendId);
}

/**
 * Exact `client_send_id` match ONLY (zero fallback). Used for pre-start terminal events (F-N2).
 */
export function matchPendingSendByClientSendId(state, clientSendId) {
  if (typeof clientSendId !== "string" || !clientSendId) {
    return { key: null, pending: null };
  }
  const map = ensurePendingMap(state);
  if (map.has(clientSendId)) {
    return { key: clientSendId, pending: map.get(clientSendId) };
  }
  for (const [k, rec] of map.entries()) {
    if (rec?.clientSendId === clientSendId) {
      return { key: k, pending: rec };
    }
  }
  if (state.pendingSend?.clientSendId === clientSendId) {
    return { key: clientSendId, pending: state.pendingSend };
  }
  return { key: null, pending: null };
}

/**
 * Mark any in-flight pending send belonging to `port` / `sessionKey` / `chatId` as cancel-requested,
 * so when Hub's `chat_started` arrives with `turn_id` + `chat_id`, it is immediately canceled (F-N3).
 */
export function markPendingSendCancelRequested(
  state,
  { port = null, sessionKey = null, chatId = null, reason = "cancel" } = {}
) {
  const map = ensurePendingMap(state);
  const matched = [];
  for (const rec of map.values()) {
    if (!rec) continue;
    const hit =
      (port && rec.port === port) ||
      (sessionKey && (rec.sessionKey === sessionKey || rec.optimisticTurnSessionKey === sessionKey)) ||
      (chatId && rec.chatId === chatId);
    if (hit) {
      rec.cancelRequested = true;
      rec.cancelReason = reason;
      matched.push(rec);
    }
  }
  if (
    state.pendingSend &&
    !matched.includes(state.pendingSend) &&
    ((port && state.pendingSend.port === port) ||
      (sessionKey && state.pendingSend.sessionKey === sessionKey) ||
      (chatId && state.pendingSend.chatId === chatId))
  ) {
    state.pendingSend.cancelRequested = true;
    state.pendingSend.cancelReason = reason;
    matched.push(state.pendingSend);
  }
  return matched;
}

/**
 * Match an incoming Hub `chat_started` (or non-rejection `chat_error` for a brand-new chat)
 * to its pending send record.
 */
export function matchPendingSendForStarted(state, msg) {
  const map = ensurePendingMap(state);
  const clientSendId = typeof msg?.client_send_id === "string" && msg.client_send_id ? msg.client_send_id : null;
  const msgChatId = typeof msg?.chat_id === "string" && msg.chat_id ? msg.chat_id : null;
  const boundSessionKey = msgChatId ? findSessionKeyForChatId(state, msgChatId) || msgChatId : null;

  if (map.size > 0) {
    // 1. Exact client_send_id correlation (unambiguous across concurrent panels & new chats).
    // F-N6: When a frame carries an explicit `client_send_id` that matched nothing (e.g. origin
    // port disconnected), NEVER fall through to FIFO and hijack another panel's pending send!
    if (clientSendId) {
      if (map.has(clientSendId)) {
        return { key: clientSendId, pending: map.get(clientSendId) };
      }
      for (const [k, rec] of map.entries()) {
        if (rec?.clientSendId === clientSendId) {
          return { key: k, pending: rec };
        }
      }
      return { key: null, pending: null };
    }
    // 2. Explicit chat_id / bound sessionKey match
    if (boundSessionKey && map.has(boundSessionKey)) {
      return { key: boundSessionKey, pending: map.get(boundSessionKey) };
    }
    if (msgChatId) {
      for (const [k, rec] of map.entries()) {
        if (
          rec &&
          (rec.chatId === msgChatId ||
            rec.sessionKey === msgChatId ||
            (boundSessionKey && rec.sessionKey === boundSessionKey))
        ) {
          return { key: k, pending: rec };
        }
      }
    }
    // 3. Oldest-first FIFO match for a new-chat send (`!rec.chatId`) on legacy Hubs without client_send_id
    for (const [k, rec] of map.entries()) {
      if (rec && !rec.chatId) {
        return { key: k, pending: rec };
      }
    }
    // 4. Oldest-first fallback only when message has no explicit chat_id
    if (!msgChatId) {
      const first = map.entries().next().value;
      if (first) return { key: first[0], pending: first[1] };
    }
  }

  // Legacy test fallback: direct `state.pendingSend` set without map entry
  if (
    !clientSendId &&
    state.pendingSend &&
    (!msgChatId || !state.pendingSend.chatId || state.pendingSend.chatId === msgChatId)
  ) {
    return { key: state.pendingSend.clientSendId || state.pendingSend.sessionKey || null, pending: state.pendingSend };
  }
  return { key: null, pending: null };
}

/**
 * Match an incoming Hub `chat_error` rejection (`rejected_busy` or `rejected`) to its pending send.
 * Honors `client_send_id` -> `rejected_chat_id` / `chat_id` -> oldest-first FIFO (for new-chat sends).
 */
export function matchPendingSendForRejection(state, msg) {
  const map = ensurePendingMap(state);
  const clientSendId = typeof msg?.client_send_id === "string" && msg.client_send_id ? msg.client_send_id : null;
  const hasExplicitRejectedChatId =
    typeof msg?.rejected_chat_id === "string" && msg.rejected_chat_id.length > 0;
  const rejectedChatId =
    (hasExplicitRejectedChatId ? msg.rejected_chat_id : null) ||
    (typeof msg?.chat_id === "string" && msg.chat_id ? msg.chat_id : null);
  const boundSessionKey = rejectedChatId ? findSessionKeyForChatId(state, rejectedChatId) || rejectedChatId : null;

  if (map.size > 0) {
    // 1. Exact client_send_id correlation (F-N6: never fall through on unknown explicit client_send_id)
    if (clientSendId) {
      if (map.has(clientSendId)) {
        return { key: clientSendId, pending: map.get(clientSendId) };
      }
      for (const [k, rec] of map.entries()) {
        if (rec?.clientSendId === clientSendId) {
          return { key: k, pending: rec };
        }
      }
      return { key: null, pending: null };
    }
    // 2. Exact chat_id / rejected_chat_id / sessionKey match
    if (boundSessionKey && map.has(boundSessionKey)) {
      return { key: boundSessionKey, pending: map.get(boundSessionKey) };
    }
    if (rejectedChatId) {
      for (const [k, rec] of map.entries()) {
        if (
          rec &&
          (rec.chatId === rejectedChatId ||
            rec.sessionKey === rejectedChatId ||
            (boundSessionKey && rec.sessionKey === boundSessionKey))
        ) {
          return { key: k, pending: rec };
        }
      }
      // Explicit chat_id was provided and matched nothing — do NOT pop an unrelated panel's pending send!
      return { key: null, pending: null };
    }
    // 3. No chat_id on rejection (new-chat send refused on legacy Hub): oldest-first FIFO `!chatId`, then oldest overall
    for (const [k, rec] of map.entries()) {
      if (rec && !rec.chatId) {
        return { key: k, pending: rec };
      }
    }
    const first = map.entries().next().value;
    if (first) return { key: first[0], pending: first[1] };
  }

  if (!clientSendId && state.pendingSend) {
    if (
      !rejectedChatId ||
      state.pendingSend.chatId === rejectedChatId ||
      state.pendingSend.sessionKey === rejectedChatId
    ) {
      return {
        key: state.pendingSend.clientSendId || state.pendingSend.sessionKey || null,
        pending: state.pendingSend,
      };
    }
  }
  return { key: null, pending: null };
}

/**
 * Remove a matched pending send record and keep legacy `state.pendingSend` synchronized.
 */
export function resolvePendingSend(state, { key = null, pending = null, sessionKey = null, clientSendId = null } = {}) {
  const map = ensurePendingMap(state);
  let removed = null;
  if (key && map.has(key)) {
    removed = map.get(key);
    map.delete(key);
  }
  if (!removed && clientSendId && map.has(clientSendId)) {
    removed = map.get(clientSendId);
    map.delete(clientSendId);
  }
  if (!removed && pending) {
    for (const [k, rec] of [...map.entries()]) {
      if (rec === pending || (pending.clientSendId && rec?.clientSendId === pending.clientSendId)) {
        removed = rec;
        map.delete(k);
        break;
      }
    }
  }
  if (!removed && sessionKey) {
    for (const [k, rec] of [...map.entries()]) {
      if (k === sessionKey || rec?.sessionKey === sessionKey) {
        removed = rec;
        map.delete(k);
        break;
      }
    }
  }
  if (removed?.clientSendId) clearPendingTimer(removed.clientSendId);
  if (clientSendId) clearPendingTimer(clientSendId);
  if (pending?.clientSendId) clearPendingTimer(pending.clientSendId);
  if (state.pendingSend && (state.pendingSend === removed || state.pendingSend === pending)) {
    syncLegacyPendingSend(state);
  } else if (map.size === 0 && !state.pendingSend) {
    state.pendingSend = null;
  } else if (removed) {
    syncLegacyPendingSend(state);
  }
  return removed;
}

/**
 * Return the oldest pending send's sessionKey (used only when a legacy Hub event omits all IDs).
 */
export function getOldestPendingSessionKey(state) {
  const map = ensurePendingMap(state);
  if (map.size > 0) {
    const first = map.values().next().value;
    if (first?.sessionKey) return first.sessionKey;
  }
  return state.pendingSend?.sessionKey || null;
}

/**
 * Drop any pending sends belonging to a disconnecting Side Panel port.
 */
export function dropPendingSendsForPort(state, port) {
  const dropped = [];
  const map = ensurePendingMap(state);
  for (const [k, rec] of [...map.entries()]) {
    if (rec?.port === port) {
      map.delete(k);
      if (rec?.clientSendId) clearPendingTimer(rec.clientSendId);
      dropped.push(rec);
    }
  }
  if (state.pendingSend?.port === port) {
    if (!dropped.includes(state.pendingSend)) dropped.push(state.pendingSend);
    syncLegacyPendingSend(state);
  } else if (dropped.length > 0) {
    syncLegacyPendingSend(state);
  }
  return dropped;
}

/**
 * Clear all pending sends (e.g. Hub disconnect or emergency stop).
 * When `notifyPorts: true`, restores each pending prompt to its originating Side Panel port (M4-11).
 */
export function dropAllPendingSends(
  state,
  { notifyPorts = false, reason = "Disconnected from Hub before the message started." } = {}
) {
  const map = ensurePendingMap(state);
  const entries = [...map.values()];
  if (state.pendingSend && !entries.includes(state.pendingSend)) {
    entries.push(state.pendingSend);
  }
  map.clear();
  clearAllPendingTimers();
  state.pendingSend = null;

  if (notifyPorts && entries.length > 0) {
    const history = getHistorySummary(state);
    for (const pending of entries) {
      if (!pending) continue;
      const restoreChatId =
        pending.rollbackChatId !== undefined ? pending.rollbackChatId : (pending.chatId ?? null);
      if (restoreChatId === state.activeChatId && Array.isArray(pending.transcript)) {
        state.chatTranscript = pending.transcript;
        state.activeConversationId = pending.conversationId ?? null;
      }
      if (pending.port && state.sidepanelPorts?.has?.(pending.port)) {
        try {
          pending.port.postMessage({
            type: "chat_send_rejected",
            error: reason,
            restorePrompt: pending.prompt,
          });
          if (Array.isArray(pending.transcript)) {
            pending.port.postMessage({
              type: "chat_loaded",
              refresh: true,
              chat: {
                id: restoreChatId,
                conversationId: pending.conversationId ?? null,
                messages: pending.transcript,
              },
              history,
            });
          }
        } catch {
          state.sidepanelPorts.delete(pending.port);
        }
      }
    }
  }
  return entries;
}

/**
 * Rekey any pending sends when a temporary `sess_*` session is adopted into a Hub `chatId`.
 */
export function rekeyPendingSends(state, oldKey, newKey) {
  if (!oldKey || !newKey || oldKey === newKey) return;
  const map = ensurePendingMap(state);
  for (const [k, rec] of [...map.entries()]) {
    if (!rec) continue;
    if (k === oldKey || rec.sessionKey === oldKey) {
      const updated = { ...rec, sessionKey: newKey };
      if (k === oldKey) {
        map.delete(oldKey);
        map.set(updated.clientSendId || newKey, updated);
      } else {
        map.set(k, updated);
      }
      if (state.pendingSend === rec) {
        state.pendingSend = updated;
      }
    }
  }
  if (state.pendingSend && state.pendingSend.sessionKey === oldKey) {
    state.pendingSend = { ...state.pendingSend, sessionKey: newKey };
  }
}
