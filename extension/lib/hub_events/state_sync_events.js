/**
 * Hub -> Extension state-sync, history, voice, diagnostics, notice, and control-rejection handlers.
 *
 * Pure `(ctx, msg)` handlers with zero module-level mutable state and zero reads of legacy
 * `state.activeTurn*` getters (reads `TurnRegistry` directly).
 */

import { secureStore } from "../secure_store.js";
import {
  applyHubChatRecord,
  applyHubHistory,
  broadcastToSessionSidepanels,
  broadcastToSidepanels,
  findSessionKeyForChatId,
  getHistorySummary,
  getTurnRegistry,
  notifyUser,
  persistChatHistory,
  persistSessionState,
  setPlanForChat,
  setSessionChatBinding,
  updateBadge,
  upsertLocalChatCache,
} from "../sw_state.js";
import { buildLoadChat } from "../panel_commands/outbound.js";
import { broadcastGroupedTabs, switchActiveSession } from "../tab_manager.js";
import { broadcastApprovalsSyncPerPort, restoreApprovalRequest } from "./approvals.js";

const CONTROL_REJECTED_LABELS = {
  approval_decision: "Your approval decision",
  policy_update: "The permission change",
  resume: "Resume",
  save_site_instructions: "Your site instructions change",
};

export function handlePolicyState(ctx, msg) {
  const { state, policy, modeMemory } = ctx;
  if (msg.policy) {
    state.prevLocalAllowEvaluateJs = undefined;
    state.latestPolicyState = {
      ...msg.policy,
      allow_evaluate_js: Boolean(state.localAllowEvaluateJs && msg.policy.allow_evaluate_js),
    };
    policy.updateFromHub(msg.policy, { localAllowEvaluateJs: state.localAllowEvaluateJs });
  }
  const restored = modeMemory.onPolicyState(msg);
  const out = restored.notice ? { ...msg, notice: restored.notice } : msg;
  if (out.notice) {
    notifyUser("Antigravity safety update", out.notice);
  }
  broadcastToSidepanels(state, out);
}

export function handleModels(ctx, msg) {
  const { state } = ctx;
  state.availableModels = msg.models || [];
  broadcastToSidepanels(state, msg);
}

export function handlePlanUpdate(ctx, msg) {
  const { state } = ctx;
  const primary = getTurnRegistry(state).getPrimary();
  const planChatId = msg.chat_id || primary?.chatId || state.activeChatId || null;
  const planSessionKey =
    findSessionKeyForChatId(state, msg.chat_id) || primary?.sessionKey || state.sessionKey;
  state.currentPlanChatId = msg.chat_id || planChatId || null;
  setPlanForChat(state, planChatId, msg.steps || []);
  persistSessionState(state);
  broadcastToSessionSidepanels(
    state,
    planSessionKey,
    planChatId && !msg.chat_id ? { ...msg, chat_id: planChatId } : msg,
    { targetChatId: planChatId }
  );
}

export function handleRecordingState(ctx, msg) {
  const { state, idle } = ctx;
  const isRec = Boolean(msg.recording);
  state.recordingActive = isRec;
  const prev = state.recordingState || { recording: false, frames: 0, last_export: null, recordings: [] };
  const nextExport =
    msg.last_export !== undefined
      ? msg.last_export
      : msg.path
        ? { path: String(msg.path), format: String(msg.format || ""), frames: Number(msg.frames || prev.frames || 0) }
        : prev.last_export || null;
  state.recordingState = {
    recording: isRec,
    frames: typeof msg.frames === "number" ? msg.frames : prev.frames || 0,
    last_export: nextExport,
    recordings: Array.isArray(msg.recordings) ? msg.recordings : prev.recordings || [],
  };
  if (isRec) {
    idle?.cancelOverlayHide?.();
    idle?.cancelCdpDetach?.();
  } else if (getTurnRegistry(state).count() === 0) {
    idle?.scheduleOverlayHide?.();
    idle?.scheduleCdpDetach?.();
  }
  persistSessionState(state);
  updateBadge(state);
  broadcastToSidepanels(state, { ...msg, recordingState: state.recordingState });
}

export function handleSiteInstructionsUpdated(ctx, msg) {
  const { state } = ctx;
  const rules = Array.isArray(msg.instructions)
    ? msg.instructions
    : Array.isArray(msg.site_instructions)
      ? msg.site_instructions
      : Array.isArray(msg.rules)
        ? msg.rules
        : [];
  state.siteInstructions = rules;
  persistSessionState(state);
  broadcastToSidepanels(state, {
    type: "site_instructions_updated",
    instructions: state.siteInstructions,
    site_instructions: state.siteInstructions,
  });
}

export function handleMemoriesUpdated(ctx, msg) {
  const { state } = ctx;
  if (typeof msg.enabled === "boolean") {
    state.semanticMemoryEnabled = msg.enabled;
  } else if (typeof msg.semantic_memory_enabled === "boolean") {
    state.semanticMemoryEnabled = msg.semantic_memory_enabled;
  }
  const memories = Array.isArray(msg.memories)
    ? msg.memories
    : Array.isArray(msg.semantic_memories)
      ? msg.semantic_memories
      : null;
  if (memories) {
    state.semanticMemories = memories;
  }
  persistSessionState(state);
  broadcastToSidepanels(state, {
    type: "memories_updated",
    enabled: state.semanticMemoryEnabled !== false,
    memories: Array.isArray(state.semanticMemories) ? state.semanticMemories : [],
    ...(msg.error ? { error: String(msg.error) } : {}),
    ...(msg.notice ? { notice: String(msg.notice) } : {}),
  });
}

export function handleVoiceModelStatus(ctx, msg) {
  broadcastToSidepanels(ctx.state, msg);
}

export function handleAgentNotice(ctx, msg) {
  const { state } = ctx;
  if (msg.code) state.agentNotices.set(String(msg.code), msg);
  broadcastToSidepanels(state, msg);
}

export function handleStopState(ctx, msg) {
  const { state } = ctx;
  state.hubStopped = Boolean(msg.stopped);
  persistSessionState(state);
  broadcastToSidepanels(state, {
    type: "stop_state",
    stopped: state.hubStopped,
    reason: msg.reason || "",
  });
}

export function handleUiError(ctx, msg) {
  broadcastToSidepanels(ctx.state, {
    type: "ui_error",
    ...(msg.code ? { code: String(msg.code) } : {}),
    error: String(msg.error || "Action could not be completed."),
  });
}

export function handleControlRejected(ctx, msg) {
  const { state, policy, modeMemory, ui } = ctx;
  const restoreRefusal = modeMemory.onControlRejected(msg);
  if (msg.rejected_type === "approval_decision" && msg.approval_request?.approval_id) {
    restoreApprovalRequest(ctx, msg.approval_request);
  } else if (msg.rejected_type === "policy_update") {
    if (typeof state.prevLocalAllowEvaluateJs === "boolean") {
      state.localAllowEvaluateJs = state.prevLocalAllowEvaluateJs;
      state.prevLocalAllowEvaluateJs = undefined;
      secureStore.set({ localAllowEvaluateJs: state.localAllowEvaluateJs }).catch(() => {});
    } else if (msg.policy && typeof msg.policy.allow_evaluate_js === "boolean") {
      state.localAllowEvaluateJs = Boolean(msg.policy.allow_evaluate_js);
      secureStore.set({ localAllowEvaluateJs: state.localAllowEvaluateJs }).catch(() => {});
    }
    const basePol = msg.policy || state.latestPolicyState;
    if (basePol) {
      policy.allowEvaluateJs = Boolean(state.localAllowEvaluateJs && basePol.allow_evaluate_js);
      state.latestPolicyState = {
        ...basePol,
        allow_evaluate_js: policy.allowEvaluateJs,
      };
    }
    const label = CONTROL_REJECTED_LABELS[msg.rejected_type] || "Permission change";
    broadcastToSidepanels(state, {
      type: "policy_update_failed",
      error: `${label} was refused by the Local Hub (${msg.error || "not signed by this browser session"}).`,
      ...(state.latestPolicyState ? { policy: state.latestPolicyState } : {}),
    });
  } else if (msg.rejected_type === "resume" && typeof msg.stopped === "boolean") {
    state.hubStopped = msg.stopped;
    persistSessionState(state);
    broadcastToSidepanels(state, { type: "stop_state", stopped: state.hubStopped });
  } else if (msg.rejected_type === "save_site_instructions") {
    const authoritative = Array.isArray(msg.instructions)
      ? msg.instructions
      : Array.isArray(state.siteInstructions)
        ? state.siteInstructions
        : [];
    state.siteInstructions = authoritative;
    persistSessionState(state);
    broadcastToSidepanels(state, {
      type: "site_instructions_updated",
      instructions: authoritative,
      site_instructions: authoritative,
    });
  }
  if (restoreRefusal.notice) {
    console.warn("Antigravity: the Local Hub refused restoring the saved permission modes:", msg.error);
    ui?.showModeNotice?.(restoreRefusal.notice);
    return;
  }
  const label = CONTROL_REJECTED_LABELS[msg.rejected_type] || "This change";
  broadcastToSidepanels(state, {
    type: "ui_error",
    error: `${label} was refused by the Local Hub (${msg.error || "not signed by this browser session"}). Reconnect from Settings if this keeps happening.`,
  });
}

export function handleError(ctx, msg) {
  if (msg.code === "control_rejected") {
    handleControlRejected(ctx, msg);
  }
}

export function handleHistoryUpdated(ctx, msg) {
  const { state, hub } = ctx;
  if (Array.isArray(msg.history)) {
    const staleShown = applyHubHistory(state, msg.history);
    if (state.reconcileAfterConnect) {
      state.reconcileAfterConnect = false;
      if (staleShown && getTurnRegistry(state).count() === 0) {
        state.refreshChatId = staleShown.id;
        hub.send(buildLoadChat({ chatId: staleShown.id }));
      }
    }
    persistChatHistory(state).catch(() => {});
    return;
  }
  broadcastToSidepanels(state, {
    type: "history_updated",
    history: getHistorySummary(state),
    activeChatId: state.activeChatId,
  });
}

export function handleHistorySearchResults(ctx, msg) {
  broadcastToSidepanels(ctx.state, {
    type: "history_search_results",
    query: String(msg.query || ""),
    results: Array.isArray(msg.results)
      ? msg.results
      : Array.isArray(msg.hits)
        ? msg.hits
        : Array.isArray(msg.history)
          ? msg.history
          : [],
  });
}

export function handleChatRecord(ctx, msg) {
  const { state } = ctx;
  if (applyHubChatRecord(state, msg.chat)) {
    persistSessionState(state);
    persistChatHistory(state).catch(() => {});
  }
}

export function handleChatLoaded(ctx, msg) {
  const { state, policy } = ctx;
  if (msg.history && Array.isArray(msg.history)) {
    applyHubHistory(state, msg.history);
  }
  if (!msg.chat) return;
  const isRefresh = Boolean(msg.chat.id) && state.refreshChatId === msg.chat.id;
  if (isRefresh) state.refreshChatId = null;
  const loadSessionKey =
    isRefresh || !msg.chat.id ? null : state.pendingLoadSessionKeys?.get(msg.chat.id) || null;
  if (!isRefresh && msg.chat.id) {
    state.pendingLoadSessionKeys?.delete(msg.chat.id);
  }
  if (state.pendingChatDeletes.has(msg.chat.id) || (isRefresh && state.activeChatId !== msg.chat.id)) {
    applyHubChatRecord(state, msg.chat);
    persistChatHistory(state).catch(() => {});
    return;
  }
  if (loadSessionKey) {
    setSessionChatBinding(state, loadSessionKey, {
      chatId: msg.chat.id,
      conversationId: msg.chat.conversationId || null,
    });
  } else {
    setSessionChatBinding(state, msg.chat.id, {
      chatId: msg.chat.id,
      conversationId: msg.chat.conversationId || null,
    });
  }
  state.activeChatId = msg.chat.id;
  state.activeConversationId = msg.chat.conversationId || null;
  state.chatTranscript = Array.isArray(msg.chat.messages) ? [...msg.chat.messages] : [];
  if (!isRefresh) {
    state.currentPlan = [];
    state.currentPlanChatId = null;
    if (!loadSessionKey) {
      switchActiveSession(state, { sessionKey: msg.chat.id });
    } else {
      switchActiveSession(state, { sessionKey: loadSessionKey });
    }
  }
  upsertLocalChatCache(state, msg.chat);
  persistSessionState(state);
  persistChatHistory(state).catch(() => {});
  if (!isRefresh) {
    broadcastToSessionSidepanels(state, loadSessionKey, { type: "plan_update", steps: [] });
  }
  if (isRefresh) {
    broadcastToSidepanels(state, {
      type: "chat_loaded",
      chat: msg.chat,
      history: getHistorySummary(state),
      refresh: true,
    });
  } else {
    broadcastToSessionSidepanels(state, loadSessionKey, {
      type: "chat_loaded",
      chat: msg.chat,
      history: getHistorySummary(state),
    });
  }
  if (!isRefresh) {
    // M4-3: Replay any pending approval waiting for the newly loaded chat so cards never disappear on chat switch.
    broadcastApprovalsSyncPerPort(state);
    broadcastGroupedTabs(state, policy).catch(() => {});
  }
}

export function handleVoiceTranscript(ctx, msg) {
  const { state } = ctx;
  const reqId = String(msg.request_id || "");
  const target = state.pendingVoicePorts.get(reqId);
  if (!msg.partial && target) {
    clearTimeout(target.timer);
    state.pendingVoicePorts.delete(reqId);
  }
  if (target?.port && state.sidepanelPorts.has(target.port)) {
    try {
      target.port.postMessage(msg);
    } catch {
      state.sidepanelPorts.delete(target.port);
    }
  }
}

export function handleBroadcastPassthrough(ctx, msg) {
  broadcastToSidepanels(ctx.state, msg);
}

export function handleNoopHubEvent(_ctx, _msg) {
  // Handled at transport layer (`pong`) or informational Hub log (`chat_log`, `extension_status`).
}
