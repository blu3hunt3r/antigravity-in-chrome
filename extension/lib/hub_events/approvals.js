/**
 * Hub -> Extension approval event handlers and per-chat approval audience routing (P2-10).
 *
 * Enforces:
 * - Side Panel approvals with an explicit `chat_id` are delivered ONLY to ports bound
 *   to that chat (and replayed ONLY to matching ports on reconnect/init_state), unless
 *   no port is viewing that chat and the approval belongs to a background scheduled run.
 * - External MCP/SDK approvals (no `chat_id`) are delivered to all connected Side Panels.
 * - Never falls back to another chat's `activeTurnTabId` when choosing the handoff favicon tab.
 */

import { classifyScopeKey, isSidepanelScopeKey, sidepanelScopeChatId } from "../scope.js";
import {
  broadcastToOtherSidepanels,
  broadcastToSidepanels,
  clearAllPendingApprovals,
  clearApprovalNotification,
  findActiveTurnForSession,
  findSessionKeyForChatId,
  getSessionChatSnapshot,
  getTurnRegistry,
  notifyUser,
  persistSessionState,
  portMatchesSession,
  updateBadge,
} from "../sw_state.js";
import { broadcastGroupedTabs, renameActiveSessionGroup } from "../tab_manager.js";
import { hasScheduledRunForChat } from "./scheduled_runs.js";

function extractApprovalAudience(approval) {
  if (!approval || typeof approval !== "object") {
    return { isSidepanel: false, targetChatId: null };
  }
  let source = typeof approval.source === "string" && approval.source.trim() ? approval.source.trim() : null;
  let chatId = typeof approval.chat_id === "string" && approval.chat_id.trim() ? approval.chat_id.trim() : null;
  const rawScope =
    typeof approval.scope_key === "string" && approval.scope_key.trim()
      ? approval.scope_key.trim()
      : typeof approval.source_key === "string" && approval.source_key.trim()
        ? approval.source_key.trim()
        : null;
  if (rawScope && (!source || !chatId)) {
    const scopeKind = classifyScopeKey(rawScope);
    if (!source) source = scopeKind;
    if (!chatId && isSidepanelScopeKey(rawScope)) {
      chatId = sidepanelScopeChatId(rawScope);
    }
  }
  if (!source && chatId) {
    source = "sidepanel";
  }
  return {
    isSidepanel: source === "sidepanel",
    targetChatId: chatId,
  };
}

/**
 * Check whether `port` is directly viewing or bound to `approval`'s target chat/session
 * (excluding orphan background-run fallback).
 */
function portDirectlyMatchesApproval(state, approval, port) {
  if (!approval || typeof approval !== "object") return false;
  const { isSidepanel, targetChatId } = extractApprovalAudience(approval);
  if (!isSidepanel || !targetChatId) {
    // External (MCP/SDK) or legacy unscoped sidepanel approval: visible in any open panel.
    return true;
  }
  const portSessionKey = state.portSessionKeys?.get?.(port) || null;
  const snap = getSessionChatSnapshot(state, portSessionKey);
  if (snap.chatId === targetChatId || snap.conversationId === targetChatId) {
    return true;
  }
  const approvalSessionKey =
    approval.sessionKey ||
    findSessionKeyForChatId(state, targetChatId) ||
    (state.sessionGroups?.has?.(targetChatId) ? targetChatId : null);
  return portMatchesSession(state, port, approvalSessionKey, { targetChatId });
}

/**
 * True when a sidepanel approval belongs to a background scheduled or watcher run whose chat
 * is NOT currently bound to any open Side Panel port (so surfacing it in open panels prevents
 * an invisible deadlock on panel open or `approvals_sync` — C-P1-1).
 */
function isOrphanScheduledApproval(state, approval) {
  const { isSidepanel, targetChatId } = extractApprovalAudience(approval);
  if (!isSidepanel || !targetChatId) return false;

  const ports = state.sidepanelPorts;
  if (ports instanceof Set) {
    for (const p of ports) {
      if (portDirectlyMatchesApproval(state, approval, p)) {
        return false;
      }
    }
  }

  if (approval?.scheduled_task || hasScheduledRunForChat(state, targetChatId)) {
    return true;
  }
  const turns = getTurnRegistry(state);
  let turn = turns.find({ chatId: targetChatId });
  if (!turn && state.sessionChats instanceof Map) {
    for (const binding of state.sessionChats.values()) {
      if (binding?.conversationId === targetChatId && binding?.chatId) {
        turn = turns.find({ chatId: binding.chatId });
        if (turn) break;
      }
    }
  }
  return Boolean(turn?.scheduledTaskName || turn?.scheduledRunId);
}

/**
 * Determine whether a pending approval card should be shown in `port`.
 */
export function approvalMatchesPort(state, approval, port) {
  if (!approval || typeof approval !== "object") return false;
  if (portDirectlyMatchesApproval(state, approval, port)) return true;
  return isOrphanScheduledApproval(state, approval);
}

/**
 * Return the subset of `state.pendingApprovals` visible to `port` (used on port connect replay).
 */
export function getPendingApprovalsForPort(state, port) {
  if (!(state.pendingApprovals instanceof Map) || state.pendingApprovals.size === 0) {
    return [];
  }
  const out = [];
  for (const approval of state.pendingApprovals.values()) {
    if (approvalMatchesPort(state, approval, port)) {
      out.push(approval);
    }
  }
  return out;
}

/**
 * Deliver an approval message (`approval_request` or `approval_resolved`) to its exact audience.
 */
export function deliverApprovalToAudience(state, approvalMeta, wirePayload) {
  const ports = state.sidepanelPorts;
  if (!(ports instanceof Set) || ports.size === 0) return;

  const { isSidepanel, targetChatId } = extractApprovalAudience(approvalMeta);

  if (!isSidepanel || !targetChatId) {
    broadcastToSidepanels(state, wirePayload);
    return;
  }

  let delivered = 0;
  for (const port of [...ports]) {
    if (!portDirectlyMatchesApproval(state, approvalMeta, port)) continue;
    try {
      port.postMessage(wirePayload);
      delivered += 1;
    } catch {
      ports.delete(port);
    }
  }

  // Background scheduled/watcher runs do not have an open panel bound to their new chat;
  // if zero ports matched directly and the turn is a background run, surface the card so it doesn't deadlock.
  if (delivered === 0 && isOrphanScheduledApproval(state, approvalMeta)) {
    broadcastToSidepanels(state, wirePayload);
  }
}

/**
 * Deliver per-port filtered `approvals_sync` frames after Hub reconnect.
 */
export function broadcastApprovalsSyncPerPort(state) {
  const ports = state.sidepanelPorts;
  if (!(ports instanceof Set) || ports.size === 0) return;
  for (const port of [...ports]) {
    const visible = getPendingApprovalsForPort(state, port);
    try {
      port.postMessage({ type: "approvals_sync", approvals: visible });
    } catch {
      ports.delete(port);
    }
  }
}

function resolveApprovalSessionKey(state, msg) {
  const { isSidepanel, targetChatId } = extractApprovalAudience(msg);
  if (!isSidepanel || !targetChatId) return null;
  const direct = findSessionKeyForChatId(state, targetChatId);
  if (direct) return direct;
  // Support `sidepanel:conv_*` chat IDs by matching conversationId on sessionChats
  if (state.sessionChats instanceof Map) {
    for (const [sKey, binding] of state.sessionChats.entries()) {
      if (binding?.conversationId === targetChatId || binding?.chatId === targetChatId) {
        return sKey;
      }
    }
  }
  return state.sessionGroups?.has?.(targetChatId) ? targetChatId : null;
}

export function handleApprovalRequest(ctx, msg) {
  const { state, policy, ui } = ctx;
  const { targetChatId } = extractApprovalAudience(msg);
  const approvalSessionKey = resolveApprovalSessionKey(state, msg);
  const matchingTurn =
    approvalSessionKey || targetChatId
      ? findActiveTurnForSession(state, { sessionKey: approvalSessionKey, chatId: targetChatId || null })
      : null;
  const approvalTabId =
    typeof msg.tab_id === "number"
      ? msg.tab_id
      : typeof matchingTurn?.tabId === "number"
        ? matchingTurn.tabId
        : null;

  const storedEntry = {
    ...msg,
    tabId: typeof approvalTabId === "number" ? approvalTabId : null,
    sessionKey: approvalSessionKey || null,
  };
  state.pendingApprovals.set(msg.approval_id, storedEntry);
  persistSessionState(state);
  updateBadge(state);

  if (approvalSessionKey) {
    renameActiveSessionGroup(state, null, {
      status: "approval",
      sessionKey: approvalSessionKey,
    })
      .then(() => broadcastGroupedTabs(state, policy))
      .catch(() => {});
  }
  if (typeof approvalTabId === "number") {
    ui?.setTabFaviconStatus?.(approvalTabId, "handoff")?.catch?.(() => {});
  }
  notifyUser(
    "Approval needed",
    `${msg.tool} on ${msg.host || "active tab"}${msg.reason ? ` — ${msg.reason}` : ""}`,
    `approval_${msg.approval_id}`,
    { requireInteraction: true }
  );
  deliverApprovalToAudience(state, storedEntry, msg);
}

/**
 * Re-store a Hub-returned approval request (e.g. after `control_rejected`) with derived
 * `tabId`/`sessionKey` metadata and restore its handoff/approval presence badges.
 */
export function restoreApprovalRequest(ctx, approvalReq) {
  const { state, policy, ui } = ctx;
  if (!approvalReq || typeof approvalReq.approval_id !== "string" || !approvalReq.approval_id) return;
  const { targetChatId } = extractApprovalAudience(approvalReq);
  const approvalSessionKey = approvalReq.sessionKey || resolveApprovalSessionKey(state, approvalReq);
  const matchingTurn =
    approvalSessionKey || targetChatId
      ? findActiveTurnForSession(state, { sessionKey: approvalSessionKey, chatId: targetChatId || null })
      : null;
  const approvalTabId =
    typeof approvalReq.tabId === "number"
      ? approvalReq.tabId
      : typeof approvalReq.tab_id === "number"
        ? approvalReq.tab_id
        : typeof matchingTurn?.tabId === "number"
          ? matchingTurn.tabId
          : null;
  const storedEntry = {
    ...approvalReq,
    tabId: approvalTabId,
    sessionKey: approvalSessionKey || null,
  };
  state.pendingApprovals.set(approvalReq.approval_id, storedEntry);
  persistSessionState(state);
  updateBadge(state);
  if (approvalSessionKey) {
    renameActiveSessionGroup(state, null, { status: "approval", sessionKey: approvalSessionKey })
      .then(() => broadcastGroupedTabs(state, policy))
      .catch(() => {});
  }
  if (typeof approvalTabId === "number") {
    ui?.setTabFaviconStatus?.(approvalTabId, "handoff")?.catch?.(() => {});
  }
  deliverApprovalToAudience(state, storedEntry, approvalReq);
}

/**
 * Re-apply `"handoff"` tab favicons and `"approval"` tab-group statuses for all currently
 * pending approvals (called after reconnect `replacePendingApprovalsFromHub`).
 */
export function restoreApprovalBadges(ctx) {
  const { state, policy, ui } = ctx;
  if (!(state.pendingApprovals instanceof Map) || state.pendingApprovals.size === 0) return;
  const seenSessions = new Set();
  for (const entry of state.pendingApprovals.values()) {
    const tid =
      typeof entry?.tabId === "number"
        ? entry.tabId
        : typeof entry?.tab_id === "number"
          ? entry.tab_id
          : null;
    if (tid != null) {
      ui?.setTabFaviconStatus?.(tid, "handoff")?.catch?.(() => {});
    }
    const sKey = entry?.sessionKey || resolveApprovalSessionKey(state, entry);
    if (sKey && !seenSessions.has(sKey)) {
      seenSessions.add(sKey);
      renameActiveSessionGroup(state, null, { status: "approval", sessionKey: sKey })
        .then(() => broadcastGroupedTabs(state, policy))
        .catch(() => {});
    }
  }
}

/**
 * Restore group status and favicon badges after one or more pending approvals are removed.
 */
function reconcileApprovalBadges(ctx, removedEntries) {
  const { state, policy, ui } = ctx;
  const turns = getTurnRegistry(state);
  const primaryTurn = turns.getPrimary();
  const anyTurnRunning = turns.count() > 0;

  const remainingTabIds = new Set();
  const remainingSessions = new Set();
  for (const pending of state.pendingApprovals.values()) {
    const pTabId = typeof pending?.tabId === "number" ? pending.tabId : pending?.tab_id;
    if (typeof pTabId === "number") remainingTabIds.add(pTabId);
    if (pending?.sessionKey) remainingSessions.add(pending.sessionKey);
  }

  const touchedTabIds = new Set();
  const touchedSessions = new Map(); // sessionKey -> chatId | null
  for (const entry of removedEntries) {
    if (!entry) continue;
    const tid =
      typeof entry.tabId === "number"
        ? entry.tabId
        : typeof entry.tab_id === "number"
          ? entry.tab_id
          : null;
    if (tid != null) touchedTabIds.add(tid);
    const sKey = entry.sessionKey || resolveApprovalSessionKey(state, entry);
    if (sKey && !touchedSessions.has(sKey)) {
      touchedSessions.set(sKey, entry.chat_id || null);
    }
  }

  for (const [sKey, chatId] of touchedSessions.entries()) {
    if (remainingSessions.has(sKey)) continue;
    const sessionStillRunning = Boolean(
      findActiveTurnForSession(state, { sessionKey: sKey, chatId })
    );
    renameActiveSessionGroup(state, null, {
      status: sessionStillRunning ? "working" : "idle",
      sessionKey: sKey,
    })
      .then(() => broadcastGroupedTabs(state, policy))
      .catch(() => {});
  }
  if (touchedSessions.size === 0 && anyTurnRunning && state.pendingApprovals.size === 0) {
    renameActiveSessionGroup(state, null, {
      status: "working",
      sessionKey: primaryTurn?.sessionKey || state.sessionKey,
    })
      .then(() => broadcastGroupedTabs(state, policy))
      .catch(() => {});
  }

  for (const tid of touchedTabIds) {
    if (remainingTabIds.has(tid)) continue;
    const tabStillWorking = Boolean(ui?.isTabOwnedByActiveTurn?.(tid));
    ui?.setTabFaviconStatus?.(tid, tabStillWorking ? "active" : "restore")?.catch?.(() => {});
  }
  if (touchedTabIds.size === 0 && anyTurnRunning && state.pendingApprovals.size === 0) {
    if (typeof primaryTurn?.tabId === "number") {
      ui?.setTabFaviconStatus?.(primaryTurn.tabId, "active")?.catch?.(() => {});
    }
  }
}

/**
 * Shared resolution path used by BOTH Hub `approval_resolved` events and local panel
 * `approval_decision` submissions so tabId/sessionKey metadata is never lost before cleanup (M4-7).
 */
export function resolveApprovalEntry(
  ctx,
  approvalId,
  { wirePayload = null, tabId = null, broadcast = true, excludePort = null } = {}
) {
  const { state } = ctx;
  const resolvedEntry = approvalId ? state.pendingApprovals.get(approvalId) || null : null;
  if (approvalId && state.pendingApprovals.has(approvalId)) {
    state.pendingApprovals.delete(approvalId);
    clearApprovalNotification(approvalId);
    persistSessionState(state);
    updateBadge(state);
  } else if (approvalId) {
    clearApprovalNotification(approvalId);
  }

  const effectiveEntry =
    resolvedEntry || (typeof tabId === "number" ? { tabId, sessionKey: null } : null);
  reconcileApprovalBadges(ctx, effectiveEntry ? [effectiveEntry] : []);

  if (broadcast && wirePayload) {
    if (excludePort) {
      broadcastToOtherSidepanels(state, excludePort, wirePayload);
    } else if (resolvedEntry) {
      deliverApprovalToAudience(state, resolvedEntry, wirePayload);
    } else {
      broadcastToSidepanels(state, wirePayload);
    }
  }
  return resolvedEntry;
}

export function handleApprovalResolved(ctx, msg) {
  return resolveApprovalEntry(ctx, msg?.approval_id || null, {
    wirePayload: msg,
    tabId: typeof msg?.tab_id === "number" ? msg.tab_id : null,
    broadcast: true,
  });
}

export function handleApprovalsCleared(ctx, msg) {
  const { state } = ctx;
  const reason = msg?.reason || "hub_cleared";
  if (Array.isArray(msg?.approval_ids)) {
    // M4-1: Scoped clear — remove ONLY the listed approval IDs and keep other chats'/MCP cards alive.
    const removedEntries = [];
    const clearedIds = [];
    for (const rawId of msg.approval_ids) {
      const aid = typeof rawId === "string" ? rawId.trim() : "";
      if (!aid) continue;
      clearedIds.push(aid);
      const entry = state.pendingApprovals.get(aid);
      if (entry) {
        removedEntries.push(entry);
        state.pendingApprovals.delete(aid);
      }
      clearApprovalNotification(aid);
    }
    if (removedEntries.length > 0) {
      persistSessionState(state);
      updateBadge(state);
      reconcileApprovalBadges(ctx, removedEntries);
    }
    if (clearedIds.length > 0) {
      broadcastToSidepanels(state, {
        type: "approvals_cleared",
        approval_ids: clearedIds,
        reason,
      });
    }
    return;
  }

  const removedEntries = [...state.pendingApprovals.values()];
  const hadPending = clearAllPendingApprovals(state);
  if (hadPending) {
    persistSessionState(state);
    updateBadge(state);
    reconcileApprovalBadges(ctx, removedEntries);
  }
  broadcastToSidepanels(state, {
    type: "approvals_cleared",
    reason,
  });
}
