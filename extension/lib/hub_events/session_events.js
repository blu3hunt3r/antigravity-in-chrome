/**
 * Hub -> Extension session lifecycle events: `auth_ok`, `emergency_stop`, and Hub connect/disconnect.
 *
 * Enforces:
 * - Zero reads of legacy `state.activeTurn*` getters (reads `TurnRegistry` directly).
 * - Sweeps orphaned `scheduledRunsInFlight` entries, stale `scheduled:*` workspaces, and
 *   leftover alias groups on `auth_ok`, `emergency_stop`, and fatal disconnect.
 * - Replays pending approvals per-port on reconnect (P2-10).
 */

import { loadControlKey, signControlPayload } from "../control_auth.js";
import { restoreSavedModes } from "../mode_memory.js";
import { dropLegacySavedModes } from "../mode_store.js";
import { buildDeleteChat } from "../panel_commands/outbound.js";
import { runQueuedScheduledTasks } from "../schedules_workflows.js";
import { dropAllPendingSends } from "../send_tracker.js";
import { reportSidepanelPresence } from "../sidepanel_bridge.js";
import {
  broadcastToSidepanels,
  clearAllPendingApprovals,
  clearInFlightStepsForChat,
  countActiveTurns,
  findSessionKeyForChatId,
  getTurnRegistry,
  persistSessionState,
  replacePendingApprovalsFromHub,
  updateBadge,
} from "../sw_state.js";
import { syncAllTabUrlsToHub } from "../tab_manager.js";
import { clearAllOverlays } from "../tool_executor.js";
import { broadcastApprovalsSyncPerPort, restoreApprovalBadges } from "./approvals.js";
import {
  clearSentScheduledClaim,
  getScheduledRun,
  isNonBlockingBackgroundRun,
  sweepScheduledRuns,
} from "./scheduled_runs.js";

export function handleHubStatusChange(ctx, status) {
  const { state, cdp, toolRunner, localGuard } = ctx;
  state.hubStatus = status;
  if (
    !status.authenticated &&
    (status.state === "disconnected" ||
      status.state === "reconnecting" ||
      status.state === "auth_failed" ||
      status.state === "unpaired")
  ) {
    toolRunner?.abortInFlightTools?.(`hub_${status.state}`);
    const hadPending = clearAllPendingApprovals(state);
    if (hadPending) {
      ctx.ui?.restoreAllTabPresence?.()?.catch?.(() => {});
    }
    getTurnRegistry(state).clear({ preserveReconnectCache: true });
    dropAllPendingSends(state, {
      notifyPorts: true,
      reason: "Disconnected from Hub before the message started.",
    });
    state.turnStartedAtMs = 0;
    clearInFlightStepsForChat(state, null);
    clearAllOverlays(state, cdp).catch(() => {});
    localGuard?.notifyTurnEnd?.({ forceReset: true });
    clearSentScheduledClaim(state);
    if (status.state === "auth_failed" || status.state === "unpaired") {
      sweepScheduledRuns(state, { runningTurns: [], closeIsolatedTabs: true });
    }
    persistSessionState(state);
    if (hadPending) {
      broadcastToSidepanels(state, { type: "approvals_cleared", reason: status.state });
    }
    broadcastToSidepanels(state, { type: "turn_state", running: false });
  }
  updateBadge(state);
  broadcastToSidepanels(state, { type: "hub_status", status });
}

export function handleAuthOk(ctx, msg) {
  const { state, policy, cdp, hub, modeMemory, idle, localGuard, ui } = ctx;
  const turns = getTurnRegistry(state);

  state.agentNotices.clear();
  state.availableModels = msg.models || [];
  policy.updateFromHub(
    {
      mode: msg.policy_mode || "strict",
      ...("terminal_mode" in msg ? { terminal_mode: msg.terminal_mode } : {}),
      allow_evaluate_js: Boolean(msg.allow_evaluate_js),
    },
    { localAllowEvaluateJs: state.localAllowEvaluateJs }
  );

  if (typeof msg.recording === "boolean") {
    state.recordingActive = msg.recording;
    state.recordingState = {
      recording: msg.recording,
      frames: Number(msg.recording_frames || 0),
      last_export: msg.recording_last_export ?? state.recordingState?.last_export ?? null,
      recordings: Array.isArray(msg.recordings)
        ? msg.recordings
        : state.recordingState?.recordings || [],
    };
  } else if (msg.recording && typeof msg.recording === "object") {
    const isRec = Boolean(msg.recording.recording ?? msg.recording.active);
    state.recordingActive = isRec;
    state.recordingState = {
      recording: isRec,
      frames: Number(msg.recording.frames ?? msg.recording_frames ?? 0),
      last_export: msg.recording.last_export ?? state.recordingState?.last_export ?? null,
      recordings: Array.isArray(msg.recording.recordings)
        ? msg.recording.recordings
        : state.recordingState?.recordings || [],
    };
  }

  if (Array.isArray(msg.site_instructions)) {
    state.siteInstructions = msg.site_instructions;
  }
  if (typeof msg.semantic_memory_enabled === "boolean") {
    state.semanticMemoryEnabled = msg.semantic_memory_enabled;
  }
  if (Array.isArray(msg.semantic_memories)) {
    state.semanticMemories = msg.semantic_memories;
  }

  const primaryBefore = turns.getPrimary();
  if (Array.isArray(msg.plan)) {
    state.currentPlan = msg.plan;
    if (msg.plan_chat_id !== undefined) {
      state.currentPlanChatId = msg.plan_chat_id || null;
    } else if (msg.plan.length === 0) {
      state.currentPlanChatId = null;
    } else if (!state.currentPlanChatId) {
      state.currentPlanChatId = msg.active_chat_id || primaryBefore?.chatId || null;
    }
  }

  if (typeof msg.max_concurrent_turns === "number" && msg.max_concurrent_turns >= 1) {
    state.maxConcurrentTurns = Math.floor(msg.max_concurrent_turns);
  }

  if (Array.isArray(msg.running_turns) || typeof msg.turn_running === "boolean") {
    const hasRunning = turns.reconcileFromHub(
      Array.isArray(msg.running_turns) ? msg.running_turns : null,
      {
        turnRunning: typeof msg.turn_running === "boolean" ? msg.turn_running : null,
        activeChatId: msg.active_chat_id || null,
        activeTurnId: msg.active_turn_id || null,
        activeTabId: typeof msg.active_tab_id === "number" ? msg.active_tab_id : null,
        findSessionKey: (cid) => findSessionKeyForChatId(state, cid),
        findScheduledRun: (rid) => getScheduledRun(state, rid),
      }
    );
    // Sweep orphaned scheduled runs and stale `scheduled:*` workspaces not confirmed by Hub.
    sweepScheduledRuns(state, {
      runningTurns: Array.isArray(msg.running_turns) ? msg.running_turns : [],
      closeIsolatedTabs: true,
    });
    if (hasRunning) {
      idle?.cancelOverlayHide?.();
      idle?.cancelCdpDetach?.();
      localGuard?.notifyTurnStart?.(countActiveTurns(state))?.catch?.(() => {});
    } else {
      clearInFlightStepsForChat(state, null);
      state.turnStartedAtMs = 0;
      clearAllOverlays(state, cdp).catch(() => {});
      localGuard?.notifyTurnEnd?.({ forceReset: true });
      idle?.scheduleCdpDetach?.();
    }
  } else {
    // Legacy auth_ok without turn fields: still sweep dead scheduled runs not backed by an active turn.
    sweepScheduledRuns(state, { runningTurns: [], closeIsolatedTabs: true });
  }

  if (Array.isArray(msg.pending_approvals)) {
    replacePendingApprovalsFromHub(state, msg.pending_approvals);
    restoreApprovalBadges(ctx);
    broadcastApprovalsSyncPerPort(state);
  }
  if (typeof msg.stopped === "boolean") {
    state.hubStopped = msg.stopped;
    broadcastToSidepanels(state, { type: "stop_state", stopped: state.hubStopped });
  }

  updateBadge(state);
  persistSessionState(state);
  syncAllTabUrlsToHub(hub, state);

  for (const chatId of state.pendingChatDeletes) {
    hub.send(buildDeleteChat({ chatId }));
  }
  state.reconcileAfterConnect = true;

  const primaryAfter = turns.getPrimary();
  broadcastToSidepanels(state, {
    type: "auth_ok",
    models: state.availableModels,
    policy_mode: policy.mode,
    allow_evaluate_js: policy.allowEvaluateJs,
    recording: state.recordingActive,
    recording_frames: state.recordingState?.frames || msg.recording_frames || 0,
    recordingState: state.recordingState,
    site_instructions: Array.isArray(state.siteInstructions) ? state.siteInstructions : [],
    semantic_memory_enabled: state.semanticMemoryEnabled !== false,
    semantic_memories: Array.isArray(state.semanticMemories) ? state.semanticMemories : [],
    plan: state.currentPlan,
    plan_chat_id: state.currentPlanChatId || primaryAfter?.chatId || null,
    turn_running: turns.count() > 0,
    active_turn_id: primaryAfter?.turnId || null,
    active_chat_id: primaryAfter?.chatId || null,
    max_concurrent_turns: state.maxConcurrentTurns || 2,
    running_turns: turns.list().map((t) => ({
      turn_id: t.turnId,
      chat_id: t.chatId,
      tab_id: typeof t.tabId === "number" ? t.tabId : null,
      scheduled_task: t.scheduledTaskName || null,
      scheduled_run_id: t.scheduledRunId || null,
      isolated: isNonBlockingBackgroundRun(state, {
        runId: t.scheduledRunId || null,
        chatId: t.chatId || null,
      }),
    })),
  });

  runQueuedScheduledTasks(ctx).catch(() => {});
  reportSidepanelPresence(ctx);
  dropLegacySavedModes().catch(() => {});
  if (modeMemory) {
    restoreSavedModes({
      authOk: msg,
      memory: modeMemory,
      hub,
      loadKey: () => loadControlKey(),
      sign: signControlPayload,
    })
      .then((out) => {
        if (out?.status === "failed" && out.notice) {
          console.warn("Antigravity: could not restore the saved permission modes:", out.notice);
          ui?.showModeNotice?.(out.notice);
        }
      })
      .catch(() => {});
  }
}

export async function handleEmergencyStop(ctx) {
  await ctx.ui?.performEmergencyStopCleanup?.();
  broadcastToSidepanels(ctx.state, { type: "emergency_stop_ack" });
}
