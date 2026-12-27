/**
 * Scheduled-run lifecycle tracker — sole owner of `state.scheduledRunsInFlight` and
 * `state.pendingScheduledRun`.
 *
 * Enforces:
 * - Every scheduled run gets a unique `runId` (`srun_...`) and per-run isolated workspace
 *   (`scheduled:<runId>`) so two concurrent runs of the SAME task stay distinct and never
 *   collide in `aliasGroups` or tab-owner export.
 * - Legacy Hubs that omit `scheduled_run_id` fall back to name matching inside a single
 *   isolated helper (`matchLegacyClaimByName`) with a counter for observability.
 * - Disconnect, reconnect (`auth_ok`), refusal, completion, and STOP sweep dead runs,
 *   unalias `scheduled:*` and `sidepanel:<chatId>`, and remove orphan `scheduled:*` workspaces.
 */

import { removeTabs } from "../chrome_tab_guard.js";
import {
  isScheduledScopeKey,
  scheduledScopeKey,
  scheduledScopeSuffix,
  sidepanelChatScopeKey,
} from "../scope.js";
import { buildChatSend } from "../panel_commands/outbound.js";
import {
  countActiveTurns,
  findSessionKeyForChatId,
  getTurnRegistry,
  persistOwnedGroupIds,
  persistSessionState,
  preferredModel,
  upsertActiveTurn,
} from "../sw_state.js";
import { getTabRegistry } from "../tab_registry.js";

function ensureInFlightMap(state) {
  if (!(state.scheduledRunsInFlight instanceof Map)) {
    state.scheduledRunsInFlight = new Map();
  }
  return state.scheduledRunsInFlight;
}

/**
 * Isolated legacy name-match fallback for Hubs that omit `scheduled_run_id`.
 */
function matchLegacyClaimByName(state, sentClaim, scheduledTaskName) {
  if (!sentClaim || !scheduledTaskName) return false;
  if (sentClaim.name !== scheduledTaskName) return false;
  state.legacyScheduledNameMatchCount = Number(state.legacyScheduledNameMatchCount || 0) + 1;
  return true;
}

const SENT_CLAIM_TIMEOUT_MS = 30_000;

export function hasPendingScheduledClaim(state) {
  const claim = state.pendingScheduledRun;
  if (!claim) return false;
  if (claim.sent && typeof claim.sentAtMs === "number" && Date.now() - claim.sentAtMs > SENT_CLAIM_TIMEOUT_MS) {
    state.pendingScheduledRun = null;
    return false;
  }
  return true;
}

export function isScheduledClaimActive(state, claim) {
  return Boolean(claim && state.pendingScheduledRun === claim);
}

export function beginScheduledRun(state, task) {
  const runId = `srun_${String(task?.id || "t").slice(0, 20)}_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
  const claim = { runId, taskId: task?.id || null, name: task?.name || "Scheduled task", sent: false };
  state.pendingScheduledRun = claim;
  return { runId, claim };
}

export function releaseScheduledClaim(state, claim) {
  if (claim && state.pendingScheduledRun === claim) {
    state.pendingScheduledRun = null;
  }
}

export function clearSentScheduledClaim(state) {
  if (state.pendingScheduledRun?.sent) {
    state.pendingScheduledRun = null;
  }
}

export function clearAllScheduledClaims(state) {
  state.pendingScheduledRun = null;
}

export function takeUnsentScheduledClaim(state) {
  if (state.pendingScheduledRun && !state.pendingScheduledRun.sent) {
    const claim = state.pendingScheduledRun;
    state.pendingScheduledRun = null;
    return claim;
  }
  return null;
}

export function markScheduledRunSent(
  state,
  claim,
  {
    task,
    tabId = null,
    groupId = null,
    isolated = false,
    sentAtMs = Date.now(),
    workspaceScope = null,
    disabledOnce = false,
    kind = "scheduled",
  } = {}
) {
  if (claim) {
    claim.sent = true;
    claim.sentAtMs = sentAtMs;
  }
  const runId = claim?.runId || `srun_${Date.now()}`;
  const map = ensureInFlightMap(state);
  const record = {
    runId,
    kind,
    taskId: task?.id || claim?.taskId || null,
    name: task?.name || claim?.name || "Scheduled task",
    tabId: typeof tabId === "number" ? tabId : null,
    groupId: typeof groupId === "number" ? groupId : null,
    isolated: Boolean(isolated),
    workspaceScope: workspaceScope || (isolated ? scheduledScopeKey(runId) : null),
    chatId: null,
    sentAtMs,
    disabledOnce: Boolean(disabledOnce),
  };
  map.set(runId, record);
  return record;
}

/**
 * Register a non-scheduler background run (e.g. page watcher `wrun_*`) in the run tracker
 * before `hub.send` so tab attribution, favicon, overlay cleanup, and busy refusal work identically.
 */
export function beginBackgroundRun(
  state,
  {
    kind = "watcher",
    runId,
    taskId = null,
    name = "Page watcher",
    tabId = null,
    groupId = null,
    isolated = false,
    workspaceScope = null,
    sentAtMs = Date.now(),
    triggerTs = null,
  } = {}
) {
  const effectiveRunId =
    typeof runId === "string" && runId ? runId : `wrun_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
  const map = ensureInFlightMap(state);
  const record = {
    runId: effectiveRunId,
    kind,
    taskId: taskId || null,
    name: String(name || "Page watcher").slice(0, 64),
    tabId: typeof tabId === "number" ? tabId : null,
    groupId: typeof groupId === "number" ? groupId : null,
    isolated: Boolean(isolated),
    workspaceScope: workspaceScope || null,
    chatId: null,
    sentAtMs,
    triggerTs: Number.isFinite(Number(triggerTs)) ? Math.floor(Number(triggerTs)) : sentAtMs,
    disabledOnce: false,
  };
  map.set(effectiveRunId, record);
  return record;
}

/**
 * Register, dispatch, and roll back (if send fails) a page watcher `wrun_*` run (M4-5).
 * Registers in both `scheduledRunsInFlight` and `TurnRegistry` synchronously BEFORE `hub.send`
 * so tab ownership, favicon, concurrency cap, overlay cleanup, and busy refusal all work cleanly.
 */
export function dispatchWatcherRun(ctx, { rule, tabId, url, title, prompt, ts = null } = {}) {
  const { state, hub, localGuard } = ctx;
  if (!hub?.authenticated || state.hubStopped) {
    return { ok: false, skipped: true, reason: state.hubStopped ? "stopped" : "hub_disconnected" };
  }
  const maxConc = Math.max(1, Number(state.maxConcurrentTurns || 2));
  if (countActiveTurns(state) >= maxConc) {
    return { ok: false, skipped: true, reason: "concurrency_limit" };
  }
  const watcherLabel = String(rule?.name || rule?.id || "Rule").slice(0, 52);
  const taskName = `Watcher: ${watcherLabel}`.slice(0, 64);
  const displayPrompt = `[Watcher: ${watcherLabel}] ${String(prompt || "").slice(0, 240)}`;
  const watcherRunId = `wrun_${String(rule?.id || "r").slice(0, 16)}_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
  const safeTabId = typeof tabId === "number" ? tabId : null;
  const runTs = Date.now();
  const triggerTs = Number.isFinite(Number(ts)) && Number(ts) > 0 ? Math.floor(Number(ts)) : runTs;

  beginBackgroundRun(state, {
    kind: "watcher",
    runId: watcherRunId,
    taskId: rule?.id || null,
    name: taskName,
    tabId: safeTabId,
    isolated: false,
    // C-P1-5: Unique per-run scope (`scheduled:wrun_*`) so concurrent triggers of the same
    // watcher rule NEVER collide on shared `scheduled:<rule.id>` and never merge TabRegistry principals.
    workspaceScope: scheduledScopeKey(watcherRunId),
    sentAtMs: runTs,
    triggerTs,
  });
  upsertActiveTurn(state, {
    turnId: null,
    chatId: null,
    sessionKey: watcherRunId,
    tabId: safeTabId,
    scheduledRunId: watcherRunId,
    scheduledTaskId: rule?.id || null,
    scheduledTaskName: taskName,
    startedAtMs: runTs,
  });

  const sent = hub.send(
    buildChatSend({
      prompt: String(prompt || ""),
      displayPrompt,
      model: preferredModel(state),
      activeTabId: safeTabId,
      activeTabUrl: url || null,
      activeTabTitle: title || null,
      groupedTabs: [],
      newConversation: true,
      chatId: null,
      resumeConversationId: null,
      scheduledTask: taskName,
      scheduledRunId: watcherRunId,
      allowConcurrent: true,
    })
  );
  if (!sent) {
    finishScheduledRun(state, { runId: watcherRunId, taskId: rule?.id || null, closeIsolatedTab: false });
    getTurnRegistry(state).remove({ scheduledRunId: watcherRunId });
    return { ok: false, skipped: true, reason: "hub_send_failed" };
  }
  localGuard?.notifyTurnStart?.(countActiveTurns(state))?.catch?.(() => {});
  persistSessionState(state);
  return { ok: true, dispatched: true, runId: watcherRunId };
}

export function getScheduledRun(state, runId) {
  if (!runId || !(state.scheduledRunsInFlight instanceof Map)) return null;
  return state.scheduledRunsInFlight.get(runId) || null;
}

export function hasScheduledRunForChat(state, chatId) {
  if (!chatId || !(state.scheduledRunsInFlight instanceof Map)) return false;
  for (const rec of state.scheduledRunsInFlight.values()) {
    if (rec && rec.chatId === chatId) return true;
  }
  return false;
}

/**
 * Return true when a background run is isolated (`isolated: true`) or a page watcher (`kind: "watcher"` / `wrun_*`),
 * meaning it must NOT lock unrelated open Side Panels or overwrite their foreground `activeTurnChatId` (C-P1-2).
 */
export function isNonBlockingBackgroundRun(state, { runId = null, chatId = null } = {}) {
  if (typeof runId === "string" && runId.startsWith("wrun_")) return true;
  const rec =
    (runId && getScheduledRun(state, runId)) ||
    (chatId && state.scheduledRunsInFlight instanceof Map
      ? [...state.scheduledRunsInFlight.values()].find((r) => r?.chatId === chatId) || null
      : null);
  if (!rec) return false;
  return Boolean(rec.isolated || rec.kind === "watcher");
}

export function matchSentClaimForEvent(state, msg) {
  const sentClaim = state.pendingScheduledRun?.sent ? state.pendingScheduledRun : null;
  if (!sentClaim) return { sentClaim: null, matches: false };
  const msgRunId = typeof msg?.scheduled_run_id === "string" && msg.scheduled_run_id ? msg.scheduled_run_id : null;
  const matches = msgRunId
    ? sentClaim.runId === msgRunId
    : matchLegacyClaimByName(state, sentClaim, msg?.scheduled_task || null);
  return { sentClaim, matches };
}

/**
 * Synchronous handler for `chat_started` when `msg.scheduled_task || msg.scheduled_run_id`.
 * MUST remain synchronous so `TabRegistry.alias` is installed before the first `tool_invoke`.
 */
export function onScheduledRunStarted(state, msg, existingTurnForMsg = null) {
  const msgRunId = typeof msg.scheduled_run_id === "string" && msg.scheduled_run_id ? msg.scheduled_run_id : null;
  const { sentClaim, matches: claimMatches } = matchSentClaimForEvent(state, msg);
  const inFlight =
    (msgRunId && getScheduledRun(state, msgRunId)) ||
    (claimMatches && sentClaim?.runId && getScheduledRun(state, sentClaim.runId)) ||
    null;
  const resolvedRunId = msgRunId || inFlight?.runId || (claimMatches ? sentClaim.runId : null) || null;
  const resolvedTaskId =
    inFlight?.taskId ||
    (claimMatches ? sentClaim.taskId || null : null) ||
    existingTurnForMsg?.scheduledTaskId ||
    null;
  const resolvedTabId =
    typeof inFlight?.tabId === "number"
      ? inFlight.tabId
      : typeof existingTurnForMsg?.tabId === "number"
        ? existingTurnForMsg.tabId
        : null;

  if (inFlight && msg.chat_id) {
    inFlight.chatId = msg.chat_id;
  }

  const mergedTurn = upsertActiveTurn(state, {
    turnId: msg.turn_id || null,
    chatId: msg.chat_id || null,
    sessionKey: resolvedRunId || null,
    tabId: resolvedTabId,
    scheduledRunId: resolvedRunId,
    scheduledTaskId: resolvedTaskId,
    scheduledTaskName: msg.scheduled_task || inFlight?.name || null,
  });

  const tabReg = getTabRegistry(state);
  const finalTaskId = mergedTurn?.scheduledTaskId || resolvedTaskId;
  const isWatcher =
    inFlight?.kind === "watcher" ||
    (typeof resolvedRunId === "string" && resolvedRunId.startsWith("wrun_"));
  const runScope =
    inFlight?.workspaceScope ||
    (resolvedRunId
      ? scheduledScopeKey(resolvedRunId)
      : finalTaskId && tabReg.getWorkspace(scheduledScopeKey(finalTaskId))
        ? scheduledScopeKey(finalTaskId)
        : null);

  if (runScope && msg.chat_id) {
    // Bind ONLY this run's unique per-run scope (`scheduled:srun_*` / `scheduled:wrun_*`)
    // to THIS run's canonical Hub chat scope (C-P1-5: never share `scheduled:<ruleId>` across concurrent runs).
    tabReg.alias(runScope, sidepanelChatScopeKey(msg.chat_id));
  } else if (!isWatcher && !resolvedRunId && finalTaskId && msg.chat_id) {
    // Legacy Hub fallback only when no `scheduled_run_id` exists.
    tabReg.alias(scheduledScopeKey(finalTaskId), sidepanelChatScopeKey(msg.chat_id));
  }

  // Only clear a matching `sent` claim — never clobber another task preparing (`sent: false`).
  if (claimMatches) {
    state.pendingScheduledRun = null;
  }

  return { mergedTurn, resolvedRunId, resolvedTaskId, resolvedTabId };
}

/**
 * Clean up a completed, failed, canceled, or rejected scheduled run.
 */
export function finishScheduledRun(
  state,
  { runId = null, taskId = null, chatId = null, closeIsolatedTab = false, removeTabsFn = removeTabs } = {}
) {
  const tabReg = getTabRegistry(state);
  const inFlight = runId ? getScheduledRun(state, runId) : null;
  if (runId && state.scheduledRunsInFlight instanceof Map) {
    state.scheduledRunsInFlight.delete(runId);
  }
  if (runId && state.pendingScheduledRun?.sent && state.pendingScheduledRun.runId === runId) {
    state.pendingScheduledRun = null;
  }

  const scopesToClean = new Set();
  if (inFlight?.workspaceScope) scopesToClean.add(inFlight.workspaceScope);
  if (runId) scopesToClean.add(scheduledScopeKey(runId));
  if (taskId) scopesToClean.add(scheduledScopeKey(taskId));

  // Unalias ONLY the scheduled run/task scopes (never wholesale-unalias `sidepanel:<chatId>`,
  // which could strip an unrelated rekey alias held by that chat).
  for (const scope of scopesToClean) {
    if (!scope) continue;
    if (closeIsolatedTab && inFlight?.isolated && typeof inFlight.tabId === "number") {
      tabReg.unregisterScheduledTab(scope, inFlight.tabId);
      tabReg.unalias(scope);
    } else if (scope === inFlight?.workspaceScope || (runId && scope === scheduledScopeKey(runId))) {
      // Unalias and release the run's isolated workspace binding once the run ends.
      tabReg.removeScheduledWorkspace(scope);
    } else {
      // Legacy task-keyed workspace: only unalias if no other active turn is using the same taskId.
      const stillRunningTask = getTurnRegistry(state)
        .list()
        .some((t) => t.scheduledTaskId === taskId);
      if (!stillRunningTask) {
        tabReg.unalias(scope);
      }
    }
  }

  if (inFlight?.isolated) {
    if (typeof inFlight.groupId === "number") {
      if (state.ownedGroupIds?.delete?.(inFlight.groupId)) {
        persistOwnedGroupIds(state);
      }
    }
    if (closeIsolatedTab && typeof inFlight.tabId === "number" && typeof removeTabsFn === "function") {
      Promise.resolve(removeTabsFn(inFlight.tabId, { reason: "scheduled_cleanup" })).catch(() => {});
    }
  }
  return inFlight;
}

/**
 * Handle a Hub busy refusal for a scheduled run: clean up ONLY the refused run's optimistic
 * turn + isolated tab, reconcile Hub's running_turns with findSessionKey, and requeue the task.
 */
export function refuseScheduledRun(
  state,
  msg,
  {
    isIsolatedTask,
    queueTask,
    onReenableTask = null,
    onRollbackWatcherQuota = null,
    onWatcherRefused = null,
    removeTabsFn = removeTabs,
  } = {}
) {
  const msgRunId = typeof msg?.scheduled_run_id === "string" && msg.scheduled_run_id ? msg.scheduled_run_id : null;
  const sentClaim = state.pendingScheduledRun?.sent ? state.pendingScheduledRun : null;
  let runId = msgRunId || sentClaim?.runId || null;
  let inFlight = runId ? getScheduledRun(state, runId) : null;
  // Legacy Hub fallback: if Hub omitted `scheduled_run_id`, match oldest in-flight run by task name.
  if (!inFlight && !runId && msg?.scheduled_task && state.scheduledRunsInFlight instanceof Map) {
    for (const [k, entry] of state.scheduledRunsInFlight.entries()) {
      if (entry && entry.name === msg.scheduled_task && !entry.chatId) {
        runId = k;
        inFlight = entry;
        state.legacyScheduledNameMatchCount = Number(state.legacyScheduledNameMatchCount || 0) + 1;
        break;
      }
    }
  }
  if (runId && state.scheduledRunsInFlight instanceof Map) {
    state.scheduledRunsInFlight.delete(runId);
  }
  if (
    sentClaim &&
    (!runId ||
      sentClaim.runId === runId ||
      (!sentClaim.runId && (sentClaim.taskId === inFlight?.taskId || sentClaim.name === msg?.scheduled_task)))
  ) {
    state.pendingScheduledRun = null;
  }

  const taskId = inFlight?.taskId || (sentClaim && (!runId || sentClaim.runId === runId) ? sentClaim.taskId : null);
  const task =
    (taskId && state.scheduledTasks.find((t) => t.id === taskId)) ||
    (!runId && msg?.scheduled_task ? state.scheduledTasks.find((t) => t.name === msg.scheduled_task) : null) ||
    null;

  // M4-8: If a one-time (`once`) task was disabled optimistically on send and Hub refused it, re-enable it before queueing.
  if (inFlight?.disabledOnce && task && task.cadence === "once") {
    task.enabled = true;
    if (typeof onReenableTask === "function") {
      try {
        onReenableTask(task);
      } catch {}
    }
  }

  const turns = getTurnRegistry(state);
  let removedOptimistic = null;
  if (runId) {
    removedOptimistic = turns.remove({ scheduledRunId: runId });
  } else if (task?.id) {
    removedOptimistic = turns.remove({ scheduledTaskId: task.id });
  }

  const leakTabId =
    typeof inFlight?.tabId === "number"
      ? inFlight.tabId
      : typeof removedOptimistic?.tabId === "number"
        ? removedOptimistic.tabId
        : null;
  const shouldCleanTab = Boolean(inFlight?.isolated) || (task && typeof isIsolatedTask === "function" ? isIsolatedTask(task) : false);
  if (shouldCleanTab && typeof leakTabId === "number") {
    const cleanScopeKey =
      inFlight?.workspaceScope || runId || task?.id || inFlight?.taskId || removedOptimistic?.scheduledTaskId || null;
    if (cleanScopeKey) {
      getTabRegistry(state).unregisterScheduledTab(cleanScopeKey, leakTabId);
    } else {
      getTabRegistry(state).onTabRemoved(leakTabId);
    }
    if (typeof inFlight?.groupId === "number") {
      if (state.ownedGroupIds?.delete?.(inFlight.groupId)) {
        persistOwnedGroupIds(state);
      }
    }
    if (typeof removeTabsFn === "function") {
      Promise.resolve(removeTabsFn(leakTabId, { reason: "scheduled_refused_cleanup" })).catch(() => {});
    }
  }

  if (Array.isArray(msg?.running_turns) && msg.running_turns.length > 0) {
    turns.reconcileFromHub(msg.running_turns, {
      findSessionKey: (cid) => findSessionKeyForChatId(state, cid),
      findScheduledRun: (rid) => getScheduledRun(state, rid),
    });
  } else if (msg?.running_turn_id || msg?.running_chat_id) {
    turns.upsert({
      turnId: msg.running_turn_id || turns.getPrimary()?.turnId || null,
      chatId: msg.running_chat_id || null,
      scheduledTaskName: null,
    });
  }

  const isWatcherRefusal = Boolean(
    inFlight?.kind === "watcher" || (typeof runId === "string" && runId.startsWith("wrun_"))
  );
  if (isWatcherRefusal) {
    if (typeof onRollbackWatcherQuota === "function" && inFlight?.taskId) {
      try {
        onRollbackWatcherQuota(inFlight.taskId, inFlight.triggerTs || inFlight.sentAtMs || null);
      } catch {}
    }
    if (typeof onWatcherRefused === "function") {
      try {
        onWatcherRefused(inFlight || { runId, name: msg?.scheduled_task || "Page watcher" });
      } catch {}
    }
  }

  if (task && typeof queueTask === "function") {
    queueTask(state, task);
  }
  persistSessionState(state);
}

/**
 * Sweep orphaned `scheduledRunsInFlight` entries, stale `scheduled:*` workspaces, and
 * leftover aliases after Hub reconnect (`auth_ok`), emergency stop, or fatal disconnect.
 */
export function sweepScheduledRuns(
  state,
  { runningTurns = null, closeIsolatedTabs = false, removeTabsFn = removeTabs } = {}
) {
  const tabReg = getTabRegistry(state);
  const turns = getTurnRegistry(state);
  const activeRunIds = new Set();
  const activeChatIds = new Set();
  const activeTaskIds = new Set();

  if (Array.isArray(runningTurns)) {
    for (const rt of runningTurns) {
      if (!rt || typeof rt !== "object") continue;
      if (typeof rt.scheduled_run_id === "string" && rt.scheduled_run_id) activeRunIds.add(rt.scheduled_run_id);
      if (typeof rt.chat_id === "string" && rt.chat_id) activeChatIds.add(rt.chat_id);
    }
  }
  for (const t of turns.list()) {
    if (t.scheduledRunId) activeRunIds.add(t.scheduledRunId);
    if (t.chatId) activeChatIds.add(t.chatId);
    if (t.scheduledTaskId) activeTaskIds.add(t.scheduledTaskId);
  }

  let swept = 0;
  if (state.scheduledRunsInFlight instanceof Map) {
    for (const [runId, entry] of [...state.scheduledRunsInFlight.entries()]) {
      const stillAlive =
        activeRunIds.has(runId) ||
        (entry?.chatId && activeChatIds.has(entry.chatId));
      if (stillAlive) continue;
      finishScheduledRun(state, {
        runId,
        taskId: entry?.taskId || null,
        chatId: entry?.chatId || null,
        closeIsolatedTab: closeIsolatedTabs,
        removeTabsFn,
      });
      swept += 1;
    }
  }

  // Also sweep any orphan `scheduled:*` workspace left in `sessionWorkspaces` after a crash/restart.
  if (state.sessionWorkspaces instanceof Map) {
    for (const scope of [...state.sessionWorkspaces.keys()]) {
      const suffix = scheduledScopeSuffix(scope);
      if (!suffix) continue;
      const inFlightMatches =
        state.scheduledRunsInFlight instanceof Map &&
        [...state.scheduledRunsInFlight.values()].some(
          (e) => e && (e.workspaceScope === scope || e.runId === suffix || e.taskId === suffix)
        );
      if (inFlightMatches || activeRunIds.has(suffix) || activeTaskIds.has(suffix)) continue;
      const ws = state.sessionWorkspaces.get(scope);
      if (closeIsolatedTabs && ws?.tabIds instanceof Set && typeof removeTabsFn === "function") {
        const tids = [...ws.tabIds].filter((id) => Number.isInteger(id));
        if (tids.length > 0) {
          Promise.resolve(removeTabsFn(tids, { reason: "scheduled_sweep_cleanup" })).catch(() => {});
        }
      }
      tabReg.removeScheduledWorkspace(scope);
      swept += 1;
    }
  }

  // Sweep any leftover `scheduled:*` alias groups whose scopes are no longer active.
  for (const scope of [...tabReg.aliasGroups.keys()]) {
    const suffix = scheduledScopeSuffix(scope);
    if (!suffix) continue;
    if (
      activeRunIds.has(suffix) ||
      activeTaskIds.has(suffix) ||
      state.sessionWorkspaces?.has?.(scope)
    ) {
      continue;
    }
    tabReg.unalias(scope);
  }

  return swept;
}
