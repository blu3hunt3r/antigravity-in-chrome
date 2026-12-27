/**
 * Declarative worker→Side Panel port event router.
 *
 * Replaces the monolithic `switch (msg.type)` dispatch in extension/sidepanel.js with an
 * explicit handler table (`handlers`) and `PORT_EVENT_TYPES` manifest. Unknown or malformed
 * message types warn via `console.warn` and return `false` without throwing.
 */

import {
  renderAuditEntries,
  renderDiagnostics,
  renderDiagnosticsOffline,
  renderPlan,
  renderWorkflowRecorderState,
  setHubStatus,
  setModeUI,
  updateActiveTab,
} from "../views_renderer.js";
import { TURN_EVENT_TYPES } from "./turn_events.js";

export const PORT_EVENT_TYPES = Object.freeze([
  ...TURN_EVENT_TYPES,
  "init_state",
  "close_side_panel",
  "context_menu_prefill",
  "mention_candidates",
  "tab_selection_result",
  "page_element_picked",
  "ui_error",
  "control_rejected",
  "ui_theme_updated",
  "settings_updated",
  "ui_notice",
  "history_updated",
  "history_search_results",
  "workflow_replay_progress",
  "workflow_replay_handoff",
  "workflow_replay_result",
  "workflow_replay_complete",
  "hub_status",
  "emergency_stop_ack",
  "auth_ok",
  "models",
  "policy_state",
  "policy_update_failed",
  "site_instructions_updated",
  "memories_updated",
  "memory_feedback",
  "recording_state",
  "workflow_record_state",
  "schedules_updated",
  "schedule_feedback",
  "watchers_updated",
  "watcher_feedback",
  "watcher_fired",
  "debugger_state_update",
  "diagnostics_offline",
  "shortcuts_updated",
  "grouped_tabs_update",
  "active_tab_update",
  "approval_request",
  "approval_resolved",
  "approvals_cleared",
  "approvals_sync",
  "stop_state",
  "native_pair_result",
  "audit_log",
  "diagnostics_report",
  "voice_transcript",
  "voice_model_status",
  "agent_notice",
]);

export function createPortEventRouter({
  els,
  st,
  portClient,
  theme,
  mentionMenu,
  chat,
  voice,
  approvals,
  composer,
  views,
  turnEvents,
  sendToBg,
  showTransientNotice,
  announceScreenReader,
  setStopBanner,
  onPickStarter,
  renderPlanFn = renderPlan,
  setHubStatusFn = setHubStatus,
  setModeUIFn = setModeUI,
  renderAuditEntriesFn = renderAuditEntries,
  renderDiagnosticsFn = renderDiagnostics,
  renderDiagnosticsOfflineFn = renderDiagnosticsOffline,
  renderWorkflowRecorderStateFn = renderWorkflowRecorderState,
  updateActiveTabFn = updateActiveTab,
}) {
  function matchesWorkflowReplayTarget(msg) {
    const replayChatId = msg.chat_id || msg.chatId || null;
    const replayTabId =
      typeof msg.tab_id === "number"
        ? msg.tab_id
        : typeof msg.tabId === "number"
          ? msg.tabId
          : null;
    const currentActiveTabId = portClient.getCurrentTabId?.() ?? st.lastActiveTabInfo?.id ?? null;
    const matchesActiveChat = Boolean(replayChatId && st.activeChatId && replayChatId === st.activeChatId);
    if (replayChatId && replayChatId !== st.activeChatId) return false;
    if (
      replayTabId != null &&
      currentActiveTabId != null &&
      replayTabId !== currentActiveTabId &&
      !matchesActiveChat
    ) {
      return false;
    }
    return true;
  }

  const handlers = Object.freeze({
    ...turnEvents.handlers,

    init_state(msg) {
      const wasTurnRunningBeforeInit = st.isTurnRunning;
      const renderedCountBeforeInit = chat.getRenderedMessageCount();
      if (msg.uiTheme) theme.applyThemeChoice(msg.uiTheme);
      st.hubConnected = msg.hubStatus?.state === "connected";
      setHubStatusFn(els, msg.hubStatus);
      setStopBanner(Boolean(msg.hubStopped));
      if (msg.hubUrl && els.hubUrlInput) els.hubUrlInput.value = msg.hubUrl;
      if (els.hubTokenInput) {
        els.hubTokenInput.placeholder = msg.hasToken
          ? "Saved token stored (leave blank to keep)"
          : "Optional if Native Auto-Pair is installed";
      }
      if (typeof msg.selectedModel === "string" && msg.selectedModel) {
        st.preferredModelId = msg.selectedModel;
      }
      turnEvents.applyModelList(msg.models);
      views.hydratePolicyView(msg.policy);
      if (Array.isArray(msg.siteInstructions)) {
        st.siteInstructionsList = msg.siteInstructions;
      }
      views.renderSiteInstructionsView();
      if (typeof msg.semanticMemoryEnabled === "boolean") {
        st.semanticMemoryEnabled = msg.semanticMemoryEnabled;
      }
      if (Array.isArray(msg.semanticMemories)) {
        st.semanticMemoriesList = msg.semanticMemories;
      }
      views.renderSemanticMemoriesView();
      st.lastActiveTabInfo = msg.activeTab || null;
      st.anyTabAttached = Boolean(msg.anyTabAttached);
      if (msg.workflowRecording) {
        const wf = renderWorkflowRecorderStateFn(els, msg.workflowRecording, {
          wasActive: st.workflowRecordActive,
          gifRecordingActive: Boolean(msg.recordingState?.recording ?? msg.recordingActive),
        });
        st.workflowRecordActive = wf.active;
      }
      views.applyRecordingState(
        msg.recordingState || {
          recording: Boolean(msg.recordingActive),
          frames: 0,
          last_export: null,
          recordings: [],
        }
      );
      st.activeTabAttached = updateActiveTabFn(els, msg.activeTab, {
        isTurnRunning: st.isTurnRunning,
        anyTabAttached: st.anyTabAttached,
        recordingActive: st.gifRecordingActive || st.workflowRecordActive,
        onPickStarter,
      });
      views.renderTabStrip(msg.groupedTabs, msg.sessionGroup || null, msg.availableTabs || []);
      renderPlanFn(els, msg.currentPlan || []);
      if (Array.isArray(msg.scheduledTasks)) {
        st.scheduledTasksList = msg.scheduledTasks;
        views.renderSchedulesView();
      }
      if (Array.isArray(msg.pageWatchers)) {
        st.pageWatchersList = msg.pageWatchers;
      }
      views.renderPageWatchersView();
      if (typeof msg.showAgentOverlay === "boolean" && els.overlayToggle) {
        els.overlayToggle.checked = msg.showAgentOverlay;
      }
      if (typeof msg.autoGroupTabs === "boolean" && els.autoGroupToggle) {
        els.autoGroupToggle.checked = msg.autoGroupTabs;
      }
      if (typeof msg.autoCloseAgentTabs === "boolean" && els.autoCloseTabsToggle) {
        els.autoCloseTabsToggle.checked = msg.autoCloseAgentTabs;
      }
      if (typeof msg.humanMotionEnabled === "boolean" && els.humanMotionToggle) {
        els.humanMotionToggle.checked = msg.humanMotionEnabled;
      }
      if (Array.isArray(msg.shortcuts)) st.shortcuts = msg.shortcuts;
      views.renderShortcutsView();
      if (Array.isArray(msg.pendingApprovals)) {
        approvals.syncApprovalCards(msg.pendingApprovals);
      }
      if (Array.isArray(msg.chatHistory)) st.chatHistoryList = msg.chatHistory;
      const shownBeforeInit = st.activeChatId;
      if (msg.activeChatId !== undefined) st.activeChatId = msg.activeChatId;
      if (msg.activeConversationId !== undefined) st.activeConversationId = msg.activeConversationId;
      if (msg.turnState) {
        st.currentTurnChatId = msg.turnState.chatId || null;
        st.backgroundTurnName = (msg.turnState.running && msg.turnState.scheduledTaskName) || null;
        st.otherTabTurnRunning = Boolean(msg.turnState.running && msg.turnState.otherTabRunning);
        turnEvents.setRunningState(Boolean(msg.turnState.running));
        if (st.backgroundTurnName) turnEvents.setTurnStateText(`Running ${st.backgroundTurnName}...`);
        else if (st.otherTabTurnRunning) turnEvents.setTurnStateText("Working in another tab...");
      } else {
        st.otherTabTurnRunning = false;
        turnEvents.syncStopButtonVisibility();
      }
      views.renderHistoryView();
      const incomingTranscript = Array.isArray(msg.chatTranscript) ? msg.chatTranscript : [];
      if (!st.hasHydratedInit) {
        st.hasHydratedInit = true;
        if (incomingTranscript.length > 0) {
          chat.renderSavedTranscript(incomingTranscript);
        }
        if (msg.turnState?.running && !st.backgroundTurnName && !st.otherTabTurnRunning) {
          chat.beginThinkingTurn("Working...");
          if (Array.isArray(msg.inFlightSteps)) {
            for (const step of msg.inFlightSteps) {
              chat.recordToolStep(step);
            }
          }
        }
      } else {
        // On SW restart reconnect, recover completed replies if turn finished or transcript grew while disconnected!
        const turnFinishedWhileAway = wasTurnRunningBeforeInit && !msg.turnState?.running;
        const transcriptGrew = incomingTranscript.length > renderedCountBeforeInit;
        if (
          !msg.turnState?.running &&
          (st.activeChatId !== shownBeforeInit || turnFinishedWhileAway || transcriptGrew)
        ) {
          st.startNewNextTurn = false;
          chat.finalizeActiveSteps();
          chat.resetActiveTurnBuffers();
          chat.renderSavedTranscript(incomingTranscript);
        } else if (
          msg.turnState?.running &&
          !wasTurnRunningBeforeInit &&
          !st.backgroundTurnName &&
          !st.otherTabTurnRunning
        ) {
          if (incomingTranscript.length > renderedCountBeforeInit) {
            chat.renderSavedTranscript(incomingTranscript);
          }
          chat.beginThinkingTurn("Working...");
          if (Array.isArray(msg.inFlightSteps)) {
            for (const step of msg.inFlightSteps) {
              chat.recordToolStep(step);
            }
          }
        } else if (
          msg.turnState?.running &&
          wasTurnRunningBeforeInit &&
          !st.backgroundTurnName &&
          !st.otherTabTurnRunning
        ) {
          // SW restarted mid-turn while this panel was already tracking the running turn:
          // catch up any transcript changes and replay missed in-flight steps idempotently.
          if (st.activeChatId !== shownBeforeInit || incomingTranscript.length > renderedCountBeforeInit) {
            chat.renderSavedTranscript(incomingTranscript);
            chat.beginThinkingTurn("Working...");
          }
          if (Array.isArray(msg.inFlightSteps) && msg.inFlightSteps.length > 0) {
            for (const step of msg.inFlightSteps) {
              chat.recordToolStep(step);
            }
          }
        }
      }
      if (st.activeView === "audit" && !st.hubConnected) {
        renderDiagnosticsOfflineFn(els);
      }
      if (msg.contextPrefill) {
        composer.applyContextPrefill(msg.contextPrefill);
      }
    },

    close_side_panel(msg) {
      const myTabId = portClient.getCurrentTabId?.();
      if (msg.tabId == null || msg.tabId === myTabId) {
        globalThis.window?.close?.();
      }
    },

    context_menu_prefill(msg) {
      composer.applyContextPrefill(msg);
    },

    mention_candidates(msg) {
      mentionMenu.setCandidates(msg.tabs || [], msg.activeTabId ?? null);
    },

    tab_selection_result(msg) {
      if (msg.ok && String(msg.text || "").trim()) {
        showTransientNotice("");
        composer.addContextChip({
          kind: "selection",
          text: String(msg.text).trim(),
          title: String(msg.title || st.lastActiveTabInfo?.title || "Active tab"),
          url: String(msg.url || st.lastActiveTabInfo?.url || ""),
        });
        els.promptInput?.focus();
      } else {
        const fallback = msg.isGoogleDocs
          ? "Google Docs hides selections from extensions — copy text (Cmd/Ctrl+C) and paste into chat."
          : "No text is highlighted on this tab.";
        showTransientNotice(msg.error || fallback, 4500);
      }
    },

    page_element_picked(msg) {
      if (!st.isTurnRunning) turnEvents.setTurnStateText("Idle");
      if (msg.canceled) {
        showTransientNotice("Picker canceled.", 2200);
        return;
      }
      if (msg.ok) {
        showTransientNotice("");
        const hasElementMeta = Boolean(
          msg.selector || msg.tagName || msg.role || msg.label || msg.text || msg.htmlPreview
        );
        if (hasElementMeta) {
          composer.addContextChip({
            kind: "element",
            selector: String(msg.selector || ""),
            tagName: String(msg.tagName || ""),
            role: String(msg.role || ""),
            label: String(msg.label || ""),
            text: String(msg.text || ""),
            htmlPreview: String(msg.htmlPreview || ""),
            host: String(msg.host || ""),
          });
        }
        if (msg.image_base64) {
          const cap = msg.label
            ? `${msg.label} capture`
            : msg.host
              ? `${msg.host} capture`
              : hasElementMeta
                ? "Picked element capture"
                : "Captured region";
          composer.attachImageBase64(msg.image_base64, msg.mime_type || "image/png", cap);
        }
        els.promptInput?.focus();
      } else {
        showTransientNotice(msg.error || "Could not capture page selection.", 4500);
      }
    },

    ui_error(msg) {
      if (msg.code === "memory_rejected") {
        st.pendingClearMemoryForm = false;
        if (els.memoryFeedback) {
          els.memoryFeedback.textContent = msg.error || "Memory was rejected by the privacy floor.";
        }
      } else {
        st.pendingClearMemoryForm = false;
        st.pendingClearSchedForm = false;
        st.pendingClearWatcherForm = false;
      }
      approvals.reEnablePendingApprovalCards(msg.approval_id || msg.approval_request?.approval_id || null);
      showTransientNotice(msg.error || "Action could not be completed.", 4500);
      announceScreenReader(msg.error || "Action could not be completed.");
    },

    control_rejected(msg) {
      approvals.reEnablePendingApprovalCards(msg.approval_id || msg.approval_request?.approval_id || null);
      if (msg.error) {
        showTransientNotice(msg.error, 4500);
        announceScreenReader(msg.error);
      }
    },

    ui_theme_updated(msg) {
      if (msg.uiTheme) theme.applyThemeChoice(msg.uiTheme);
    },

    settings_updated(msg) {
      if (typeof msg.showAgentOverlay === "boolean" && els.overlayToggle) {
        els.overlayToggle.checked = msg.showAgentOverlay;
      }
      if (typeof msg.autoGroupTabs === "boolean" && els.autoGroupToggle) {
        els.autoGroupToggle.checked = msg.autoGroupTabs;
      }
      if (typeof msg.autoCloseAgentTabs === "boolean" && els.autoCloseTabsToggle) {
        els.autoCloseTabsToggle.checked = msg.autoCloseAgentTabs;
      }
      if (typeof msg.humanMotionEnabled === "boolean" && els.humanMotionToggle) {
        els.humanMotionToggle.checked = msg.humanMotionEnabled;
      }
      if (typeof msg.selectedModel === "string" && msg.selectedModel) {
        // Picked in another window: show the same model here (C5)
        st.preferredModelId = msg.selectedModel;
        if (els.modelSelect && [...(els.modelSelect.options || [])].some((o) => o.value === st.preferredModelId)) {
          els.modelSelect.value = st.preferredModelId;
        }
      }
    },

    ui_notice(msg) {
      if (msg.notice) showTransientNotice(String(msg.notice), 6000);
    },

    history_updated(msg) {
      if (Array.isArray(msg.history)) st.chatHistoryList = msg.history;
      // Never take the chat id from a history list: it can name a chat other than the one on
      // screen (e.g. the Hub's active chat after a restart), and an Edit would then cut it (C1)
      views.renderHistoryView();
    },

    history_search_results(msg) {
      const currentQuery = (els.historySearchInput?.value || "").trim();
      const respQuery = String(msg.query || "").trim();
      if (!currentQuery || respQuery !== currentQuery) return;
      if (Array.isArray(msg.results)) {
        st.activeHistorySearchQuery = respQuery;
        st.activeHistorySearchResults = msg.results;
        views.renderHistoryView();
      }
    },

    workflow_replay_progress(msg) {
      if (!matchesWorkflowReplayTarget(msg)) return;
      if (st.isTurnRunning) {
        const wf = String(msg.workflow || "playbook");
        const stepNum = typeof msg.stepIndex === "number" ? msg.stepIndex + 1 : null;
        const total = typeof msg.totalSteps === "number" ? msg.totalSteps : null;
        const suffix = stepNum && total ? ` (${stepNum}/${total})` : "";
        turnEvents.setTurnStateText(`Replaying /${wf}${suffix}...`);
      }
    },

    workflow_replay_handoff(msg) {
      const notice = String(msg.notice || `Self-healing /${msg.workflow || "playbook"} with agent...`);
      turnEvents.setTurnStateText("Self-healing with agent...");
      showTransientNotice(notice, 5000);
    },

    workflow_replay_result(msg) {
      if (!matchesWorkflowReplayTarget(msg)) return;
      const replayChatId = msg.chat_id || msg.chatId || null;
      const wfName = String(msg.workflow || "playbook");
      const notice = String(msg.notice || msg.message || "").trim();
      if (msg.status === "needs_llm_heal") {
        if (msg.llmDispatched === false) {
          chat.finalizeActiveSteps();
          chat.resetActiveTurnBuffers();
          st.currentTurnChatId = null;
          turnEvents.setRunningState(false);
          const failMsg = notice || `Playbook /${wfName} could not hand off to the agent.`;
          showTransientNotice(failMsg, 6000);
          chat.appendMessage("system", failMsg);
          announceScreenReader(failMsg);
        } else {
          turnEvents.setTurnStateText("Self-healing with agent...");
          if (notice) showTransientNotice(notice, 5000);
        }
        return;
      }
      chat.finalizeActiveSteps();
      chat.resetActiveTurnBuffers();
      if (replayChatId) st.perChatStreams.delete(replayChatId);
      st.currentTurnChatId = null;
      turnEvents.setRunningState(false);
      if (msg.status === "completed") {
        const reply = notice || `⚡ Replayed /${wfName} deterministically (0 LLM tokens).`;
        chat.appendMessage("assistant", reply);
        announceScreenReader(reply);
      } else if (msg.status === "needs_manual_input") {
        const manualMsg =
          notice || "Manual input required — please enter the secret field manually in the page.";
        showTransientNotice(manualMsg, 8000);
        chat.appendMessage("system", manualMsg);
        announceScreenReader(manualMsg);
      } else if (msg.status === "aborted" || msg.aborted) {
        const cancelMsg = notice || `Playbook /${wfName} canceled.`;
        showTransientNotice(cancelMsg, 5000);
        chat.appendMessage("system", cancelMsg);
        announceScreenReader(cancelMsg);
      } else {
        const errMsg = notice || msg.reason || `Playbook /${wfName} could not complete.`;
        showTransientNotice(errMsg, 6000);
        chat.appendMessage("system", errMsg);
        announceScreenReader(errMsg);
      }
    },

    workflow_replay_complete(msg) {
      chat.finalizeActiveSteps();
      chat.resetActiveTurnBuffers();
      st.currentTurnChatId = null;
      turnEvents.setRunningState(false);
      const text = String(msg.message || "").trim();
      if (msg.status === "completed") {
        const reply = text || `⚡ Replayed /${msg.workflow || "playbook"} deterministically (0 LLM tokens).`;
        chat.appendMessage("assistant", reply);
        announceScreenReader(reply);
      } else if (msg.status === "needs_manual_input") {
        const notice = text || "Manual input required — please enter the password manually in the page.";
        showTransientNotice(notice, 8000);
        chat.appendMessage("system", notice);
        announceScreenReader(notice);
      } else {
        const notice = text || `Playbook /${msg.workflow || "playbook"} could not complete.`;
        showTransientNotice(notice, 6000);
        chat.appendMessage("system", notice);
        announceScreenReader(notice);
      }
    },

    hub_status(msg) {
      st.hubConnected = msg.status?.state === "connected";
      setHubStatusFn(els, msg.status);
      if (msg.status?.state === "connected") {
        if (els.pairFeedback) els.pairFeedback.textContent = "Connected (Mutual HMAC-SHA256 verified).";
        if (st.activeView === "audit") {
          sendToBg({ type: "get_audit" });
        }
      } else if (msg.status?.state === "connecting" || msg.status?.state === "authenticating") {
        if (els.pairFeedback) els.pairFeedback.textContent = msg.status.detail || "Connecting to Local Hub...";
      } else if (msg.status?.state === "auth_failed" || msg.status?.state === "forbidden") {
        if (els.pairFeedback) {
          els.pairFeedback.textContent = msg.status.detail || "Authentication failed. Check Hub token.";
        }
        turnEvents.resetLiveTurnOnDisconnect(msg.status.state);
        if (st.activeView === "audit") renderDiagnosticsOfflineFn(els, msg.status.detail);
      } else if (
        msg.status?.state === "disconnected" ||
        msg.status?.state === "reconnecting" ||
        msg.status?.state === "error" ||
        msg.status?.state === "unpaired"
      ) {
        if (els.pairFeedback) els.pairFeedback.textContent = msg.status.detail || "Local Hub disconnected.";
        turnEvents.resetLiveTurnOnDisconnect(msg.status.state);
        if (st.activeView === "audit") renderDiagnosticsOfflineFn(els, msg.status.detail);
      }
    },

    emergency_stop_ack() {
      if (
        voice?.isListening?.() ||
        voice?.isTranscribing?.() ||
        voice?.hasPendingVoice?.() ||
        voice?.isDownloadingModel?.()
      ) {
        voice.resetVoiceState();
      }
      approvals.clearAllApprovalCards();
      st.perChatStreams?.clear?.();
      chat.finalizeActiveSteps?.();
      chat.resetActiveTurnBuffers?.();
      st.gifRecordingActive = false;
      st.workflowRecordActive = false;
      views.applyRecordingState({ ...st.recordingState, recording: false });
      st.activeTabAttached = false;
      st.anyTabAttached = false;
      st.currentTurnChatId = null;
      st.backgroundTurnName = null;
      st.otherTabTurnRunning = false;
      els.recBadge?.classList.add("hidden");
      showTransientNotice("");
      turnEvents.setRunningState(false);
    },

    auth_ok(msg) {
      st.hubConnected = true;
      st.shownAgentNotices.clear();
      turnEvents.applyModelList(msg.models);
      if (msg.policy_mode) setModeUIFn(els, msg.policy_mode);
      if (Array.isArray(msg.site_instructions)) {
        st.siteInstructionsList = msg.site_instructions;
        views.renderSiteInstructionsView();
      }
      if (typeof msg.semantic_memory_enabled === "boolean") {
        st.semanticMemoryEnabled = msg.semantic_memory_enabled;
      }
      if (Array.isArray(msg.semantic_memories)) {
        st.semanticMemoriesList = msg.semantic_memories;
      }
      views.renderSemanticMemoriesView();
      if (msg.recordingState && typeof msg.recordingState === "object") {
        views.applyRecordingState(msg.recordingState);
      } else if (typeof msg.recording === "boolean") {
        views.applyRecordingState({
          ...st.recordingState,
          recording: msg.recording,
          frames: Number(msg.recording_frames || st.recordingState.frames || 0),
        });
      }
      if (
        Array.isArray(msg.plan) &&
        st.activeChatId &&
        (!msg.plan_chat_id || msg.plan_chat_id === st.activeChatId)
      ) {
        renderPlanFn(els, msg.plan);
      } else if (!st.activeChatId || (msg.plan_chat_id && msg.plan_chat_id !== st.activeChatId)) {
        renderPlanFn(els, []);
      }
      turnEvents.applyAuthRunningTurns(msg);
    },

    models(msg) {
      turnEvents.applyModelList(msg.models);
      if (msg.policy_mode) setModeUIFn(els, msg.policy_mode);
    },

    policy_state(msg) {
      views.hydratePolicyView(msg.policy);
      if (st.pendingPolicyFeedback?.el) {
        st.pendingPolicyFeedback.el.textContent = st.pendingPolicyFeedback.successText;
        st.pendingPolicyFeedback = null;
      }
      if (msg.audit) renderAuditEntriesFn(els, msg.audit);
      if (msg.notice) chat.appendMessage("system", msg.notice);
    },

    policy_update_failed(msg) {
      if (msg.policy) views.hydratePolicyView(msg.policy);
      if (st.pendingPolicyFeedback?.el) {
        st.pendingPolicyFeedback.el.textContent =
          msg.error || "Not connected to Local Hub — change was not saved.";
        st.pendingPolicyFeedback = null;
      } else if (els.policyFeedback) {
        els.policyFeedback.textContent = msg.error || "Not connected to Local Hub — change was not saved.";
      }
    },

    site_instructions_updated(msg) {
      st.siteInstructionsList = Array.isArray(msg.instructions)
        ? msg.instructions
        : Array.isArray(msg.site_instructions)
          ? msg.site_instructions
          : Array.isArray(msg.rules)
            ? msg.rules
            : [];
      views.renderSiteInstructionsView();
    },

    memories_updated(msg) {
      if (typeof msg.enabled === "boolean") {
        st.semanticMemoryEnabled = msg.enabled;
      } else if (typeof msg.semantic_memory_enabled === "boolean") {
        st.semanticMemoryEnabled = msg.semantic_memory_enabled;
      }
      if (Array.isArray(msg.memories)) {
        st.semanticMemoriesList = msg.memories;
      } else if (Array.isArray(msg.semantic_memories)) {
        st.semanticMemoriesList = msg.semantic_memories;
      }
      views.renderSemanticMemoriesView();
      if (st.pendingClearMemoryForm) {
        st.pendingClearMemoryForm = false;
        if (!msg.error && els.memorySummaryInput) {
          els.memorySummaryInput.value = "";
        }
      }
      if (els.memoryFeedback) {
        if (msg.error || msg.notice) {
          els.memoryFeedback.textContent = String(msg.error || msg.notice);
        } else if (
          els.memoryFeedback.textContent === "Saving memory..." ||
          els.memoryFeedback.textContent === "Clearing memories..."
        ) {
          els.memoryFeedback.textContent = "";
        }
      }
    },

    memory_feedback(msg) {
      if (msg.ok === false || msg.error) {
        st.pendingClearMemoryForm = false;
      }
      if (els.memoryFeedback) {
        els.memoryFeedback.textContent = String(msg.error || msg.message || "");
      }
    },

    recording_state(msg) {
      views.applyRecordingState(
        msg.recordingState || {
          recording: Boolean(msg.recording),
          frames: typeof msg.frames === "number" ? msg.frames : st.recordingState.frames,
          last_export:
            msg.last_export !== undefined
              ? msg.last_export
              : msg.path
                ? { path: msg.path, format: msg.format || "", frames: msg.frames || 0 }
                : st.recordingState.last_export,
          recordings: Array.isArray(msg.recordings) ? msg.recordings : st.recordingState.recordings,
        }
      );
      if (msg.error || (msg.last_export && msg.last_export.ok === false && msg.last_export.error)) {
        showTransientNotice(String(msg.error || msg.last_export?.error || "Recording export failed."), 5000);
      } else if (msg.path || (msg.last_export && msg.last_export.ok !== false && msg.last_export.path)) {
        const p = String(msg.path || msg.last_export?.path || "");
        const base = p.split(/[\\/]/).pop() || p;
        showTransientNotice(`Saved recording: ${base}`, 5000);
      }
    },

    workflow_record_state(msg) {
      const wf = renderWorkflowRecorderStateFn(els, msg, {
        wasActive: st.workflowRecordActive,
        gifRecordingActive: st.gifRecordingActive,
      });
      st.workflowRecordActive = wf.active;
      turnEvents.syncStopButtonVisibility();
    },

    schedules_updated(msg) {
      st.scheduledTasksList = Array.isArray(msg.scheduledTasks) ? msg.scheduledTasks : [];
      if (st.pendingClearSchedForm) {
        st.pendingClearSchedForm = false;
        views.resetScheduleForm();
      }
      views.renderSchedulesView();
    },

    schedule_feedback(msg) {
      const feedbackText = String(msg.error || msg.warning || msg.message || "");
      if (msg.ok === false || msg.error || /not saved|invalid|blocked|error|failed/i.test(feedbackText)) {
        st.pendingClearSchedForm = false;
      }
      if (els.schedFeedback) {
        els.schedFeedback.textContent = feedbackText;
      }
    },

    watchers_updated(msg) {
      st.pageWatchersList = Array.isArray(msg.watchers) ? msg.watchers : [];
      if (st.pendingClearWatcherForm) {
        st.pendingClearWatcherForm = false;
        views.resetWatcherForm();
      }
      views.renderPageWatchersView();
    },

    watcher_feedback(msg) {
      if (msg.ok === false || msg.error) {
        st.pendingClearWatcherForm = false;
      }
      if (els.watcherFeedback) {
        els.watcherFeedback.textContent = String(msg.error || msg.message || "");
      }
    },

    watcher_fired(msg) {
      if (msg.watcherId) {
        st.pageWatchersList = st.pageWatchersList.map((w) =>
          w && w.id === msg.watcherId
            ? {
                ...w,
                fireCount: typeof msg.fireCount === "number" ? msg.fireCount : (Number(w.fireCount) || 0) + 1,
                lastTriggeredAt: typeof msg.ts === "number" ? msg.ts : Date.now(),
              }
            : w
        );
        views.renderPageWatchersView();
      }
      const wLabel = String(msg.name || "Page watcher");
      const wDetail = String(msg.summary || "Triggered").slice(0, 160);
      showTransientNotice(`Watcher "${wLabel}": ${wDetail}`, 5000);
    },

    debugger_state_update(msg) {
      if (typeof msg.anyTabAttached === "boolean") {
        st.anyTabAttached = msg.anyTabAttached;
        turnEvents.syncStopButtonVisibility();
      }
    },

    diagnostics_offline(msg) {
      renderDiagnosticsOfflineFn(els, msg.error);
    },

    shortcuts_updated(msg) {
      if (Array.isArray(msg.shortcuts)) {
        st.shortcuts = msg.shortcuts;
        views.renderShortcutsView();
      }
    },

    grouped_tabs_update(msg) {
      const myTabId = portClient.getCurrentTabId?.();
      if (myTabId != null && msg.tabId != null && msg.tabId !== myTabId) {
        return;
      }
      const curWin = portClient.getCurrentWindowId?.();
      if (msg.windowId != null && curWin != null && msg.windowId !== curWin) {
        return;
      }
      views.renderTabStrip(msg.groupedTabs, msg.sessionGroup || null, msg.availableTabs || []);
    },

    active_tab_update(msg) {
      if (typeof msg.anyTabAttached === "boolean") {
        st.anyTabAttached = msg.anyTabAttached;
      }
      const myTabId = portClient.getCurrentTabId?.();
      if (myTabId != null && msg.tabId != null && msg.tabId !== myTabId) {
        turnEvents.syncStopButtonVisibility();
        return;
      }
      const winId = portClient.getCurrentWindowId?.();
      if (msg.windowId != null && winId != null && msg.windowId !== winId) {
        turnEvents.syncStopButtonVisibility();
        return;
      }
      st.lastActiveTabInfo = msg.activeTab || null;
      st.activeTabAttached = updateActiveTabFn(els, msg.activeTab, {
        isTurnRunning: st.isTurnRunning,
        anyTabAttached: st.anyTabAttached,
        recordingActive: st.gifRecordingActive || st.workflowRecordActive,
        onPickStarter,
      });
      turnEvents.syncStopButtonVisibility();
      if (msg.groupedTabs !== undefined) {
        views.renderTabStrip(msg.groupedTabs, msg.sessionGroup || null, msg.availableTabs || []);
      } else {
        views.renderTabStrip(st.lastGroupedTabs, st.lastSessionGroup, st.lastAvailableTabs);
      }
    },

    approval_request(msg) {
      approvals.attachApprovalCard(msg);
    },

    approval_resolved(msg) {
      approvals.resolveApprovalCard(msg.approval_id);
    },

    approvals_cleared(msg) {
      approvals.clearApprovalCardsByIds(msg.approval_ids);
    },

    approvals_sync(msg) {
      approvals.syncApprovalCards(msg.approvals);
    },

    stop_state(msg) {
      setStopBanner(Boolean(msg.stopped));
    },

    native_pair_result(msg) {
      const pairMsg = msg.ok ? `Paired with ${msg.hubUrl}` : msg.error || "Auto-pair failed.";
      if (els.pairFeedback) els.pairFeedback.textContent = pairMsg;
      if (st.activeView === "chat") {
        showTransientNotice(pairMsg, msg.ok ? 3500 : 5000);
      }
    },

    audit_log(msg) {
      renderAuditEntriesFn(els, msg.entries);
      if (msg.diagnostics) st.latestDiagnostics = renderDiagnosticsFn(els, msg.diagnostics);
    },

    diagnostics_report(msg) {
      if (msg.diagnostics) st.latestDiagnostics = renderDiagnosticsFn(els, msg.diagnostics);
      if (msg.audit) renderAuditEntriesFn(els, msg.audit);
    },

    voice_transcript(msg) {
      voice.handleVoiceTranscript(msg);
    },

    voice_model_status(msg) {
      voice.handleVoiceModelStatus(msg);
    },

    agent_notice(msg) {
      // The Hub's warning about the agent itself: no browser tools (E1) or no agy sandbox (M14)
      const key = `${msg.code || ""}|${msg.message || ""}`;
      if (msg.message && !st.shownAgentNotices.has(key)) {
        st.shownAgentNotices.add(key);
        chat.appendNotice({ level: msg.level, code: msg.code, text: String(msg.message) });
      }
    },
  });

  function dispatch(msg) {
    const type = typeof msg?.type === "string" ? msg.type : "";
    if (!type || !Object.prototype.hasOwnProperty.call(handlers, type)) {
      console.warn(`[sidepanel] Unhandled worker message type: ${type || "<missing>"}`);
      return false;
    }
    handlers[type](msg);
    return true;
  }

  return { handlers, dispatch };
}
