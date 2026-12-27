/**
 * Side Panel turn & chat lifecycle state machine.
 *
 * Owns turn running state transitions, model selection synchronization, clean new-chat reset,
 * scheduled/multi-tab background turn isolation, disconnect cleanup, and declarative handlers
 * for all turn/chat lifecycle port events.
 */

import { populateModels, renderPlan, syncStatusLine } from "../views_renderer.js";
import { isStreamForActiveView, saveActiveChatStreamState } from "./state.js";

export const TURN_EVENT_TYPES = Object.freeze([
  "turn_state",
  "chat_loaded",
  "chat_user_message",
  "chat_cleared",
  "chat_deleted",
  "chat_init",
  "chat_started",
  "chat_delta",
  "chat_tool",
  "chat_result",
  "chat_canceled",
  "chat_error",
  "chat_send_rejected",
  "plan_update",
  "screenshot_preview",
  "tab_screenshot_attached",
]);

export function createTurnEventsController({
  els,
  st,
  chat,
  voice,
  sendToBg,
  showTransientNotice,
  announceScreenReader,
  clearAllApprovalCards,
  clearApprovalCardsForChat,
  renderHistoryView,
  switchView,
  autoGrowTextarea,
  attachImageBase64,
  renderPlanFn = renderPlan,
  populateModelsFn = populateModels,
  syncStatusLineFn = syncStatusLine,
}) {
  function setTurnStateText(text) {
    if (els.turnState) els.turnState.textContent = text;
    syncStatusLineFn(els);
  }

  function syncStopButtonVisibility() {
    const show = Boolean(
      st.isTurnRunning ||
        st.activeTabAttached ||
        st.anyTabAttached ||
        st.gifRecordingActive ||
        st.workflowRecordActive
    );
    els.stopBtn?.classList.toggle("hidden", !show);
  }

  function applyModelList(models) {
    const res = populateModelsFn(els, models, st.preferredModelId);
    if (
      res.missing &&
      Array.isArray(models) &&
      models.length > 0 &&
      st.missingModelNoticeFor !== st.preferredModelId
    ) {
      // Never switch the model silently: say that the remembered one is not offered any more
      st.missingModelNoticeFor = st.preferredModelId;
      showTransientNotice(
        `Model "${st.preferredModelId}" is not offered now. Using ${res.selected || "the default"}.`,
        6000
      );
    }
  }

  function setRunningState(running) {
    st.isTurnRunning = Boolean(running);
    const foreignTurn = st.isTurnRunning && Boolean(st.otherTabTurnRunning || st.backgroundTurnName);
    setTurnStateText(
      !st.isTurnRunning
        ? voice.isListening()
          ? "Listening..."
          : "Idle"
        : st.backgroundTurnName
          ? `Running ${st.backgroundTurnName}...`
          : st.otherTabTurnRunning
            ? "Working in another tab..."
            : "Working..."
    );
    // Only show Cancel for this tab's own turn; never let another tab's panel silently cancel it!
    const showCancel = st.isTurnRunning && !foreignTurn;
    els.cancelTurnBtn?.classList.toggle("hidden", !showCancel);
    if (els.cancelTurnBtn) {
      els.cancelTurnBtn.disabled = false;
      els.cancelTurnBtn.title = st.isMac ? "Stop response (⌘.)" : "Stop response (Ctrl+.)";
      els.cancelTurnBtn.setAttribute("aria-label", "Stop response");
    }
    els.sendBtn?.classList.toggle("hidden", showCancel);
    if (els.sendBtn) {
      els.sendBtn.disabled = st.isTurnRunning;
      if (st.isTurnRunning && st.otherTabTurnRunning) {
        els.sendBtn.title = "Another tab is currently running a turn";
      } else if (st.isTurnRunning && st.backgroundTurnName) {
        els.sendBtn.title = `Scheduled task "${st.backgroundTurnName}" is currently running`;
      } else {
        els.sendBtn.title = "Send message";
      }
    }
    syncStopButtonVisibility();
  }

  function startCleanNewChat() {
    // The worker's clear_chat stops the open chat's turn: exactly one cancel (C6). A scheduled run
    // or another tab's turn goes on in its own chat, so New Chat here does not stop it (E2).
    const cancelTurn = st.isTurnRunning && !st.backgroundTurnName && !st.otherTabTurnRunning;
    const outgoingChatId = st.activeChatId;
    if (cancelTurn) {
      if (outgoingChatId) st.perChatStreams.delete(outgoingChatId);
      st.ignoreStreamUntilNextStart = true;
      setRunningState(false);
    }
    showTransientNotice("");
    // Only clear approval cards belonging to this chat; never wipe pending
    // approvals belonging to another tab, a scheduled run, or an external MCP session!
    if (cancelTurn && !st.otherTabTurnRunning && !st.backgroundTurnName) {
      clearApprovalCardsForChat(outgoingChatId);
    }
    st.shownAgentNotices.clear();
    st.startNewNextTurn = true;
    st.activeChatId = null;
    st.activeConversationId = null;
    if (!st.backgroundTurnName && !st.otherTabTurnRunning) {
      st.currentTurnChatId = null;
    }
    chat.clearMessageCanvas();
    chat.showEmptyState();
    renderPlanFn(els, []);
    switchView("chat");
    sendToBg({ type: "clear_chat", cancelTurn });
    els.promptInput?.focus();
  }

  /**
   * The end of a scheduled run in its own chat: unlock, and say where its reply is (E2). Returns
   * false (draw it like any turn) if the user has opened that chat meanwhile.
   */
  function endBackgroundTurn(msg, how) {
    if (!st.backgroundTurnName && !msg?.scheduled_task) return false;
    const taskName = msg?.scheduled_task || st.backgroundTurnName;
    st.backgroundTurnName = null;
    if (msg?.chat_id && msg.chat_id === st.activeChatId) return false;
    st.currentTurnChatId = null;
    setRunningState(false);
    showTransientNotice(`Scheduled task "${taskName}" ${how}. Open it from History.`, 6000);
    return true;
  }

  function resetLiveTurnOnDisconnect(stateLabel) {
    clearAllApprovalCards();
    st.perChatStreams.clear();
    if (st.isTurnRunning) {
      chat.finalizeActiveSteps();
      if (chat.hasActiveStream() && chat.getActiveStreamRaw().trim()) {
        chat.flushStreamMarkdown(true);
      }
      chat.resetActiveTurnBuffers();
      st.currentTurnChatId = null;
      st.backgroundTurnName = null;
      st.otherTabTurnRunning = false;
      setRunningState(false);
      showTransientNotice(
        `Local Hub ${stateLabel || "disconnected"} while working — composer unlocked.`,
        4500
      );
    }
    if (
      voice.isListening() ||
      voice.isTranscribing() ||
      voice.hasPendingVoice() ||
      voice.isDownloadingModel?.()
    ) {
      voice.resetVoiceState({ errorNotice: "Voice dictation canceled: Hub disconnected." });
    }
  }

  function applyAuthRunningTurns(msg) {
    if (Array.isArray(msg.running_turns)) {
      const maxConc = Math.max(1, Number(msg.max_concurrent_turns || 2));
      const isIsolatedRun = (t) =>
        Boolean(t?.isolated) ||
        String(t?.scheduled_run_id || t?.scheduledRunId || "").startsWith("wrun_");
      const mine = st.activeChatId
        ? msg.running_turns.find((t) => t && (t.chat_id === st.activeChatId || t.chatId === st.activeChatId))
        : null;
      const visibleTurns = msg.running_turns.filter((t) => t && !isIsolatedRun(t));
      const sched = visibleTurns.find((t) => t.scheduled_task || t.scheduledTaskName);
      if (mine) {
        st.backgroundTurnName = null;
        st.otherTabTurnRunning = false;
        st.currentTurnChatId = mine.chat_id || mine.chatId || st.activeChatId;
        setRunningState(true);
      } else if (sched) {
        st.backgroundTurnName = sched.scheduled_task || sched.scheduledTaskName;
        st.otherTabTurnRunning = false;
        st.currentTurnChatId = sched.chat_id || sched.chatId || null;
        setRunningState(true);
        setTurnStateText(`Running ${st.backgroundTurnName}...`);
      } else if (visibleTurns.length >= maxConc) {
        st.backgroundTurnName = null;
        st.otherTabTurnRunning = true;
        st.currentTurnChatId = visibleTurns[0]?.chat_id || visibleTurns[0]?.chatId || null;
        setRunningState(true);
        setTurnStateText("Working in another tab...");
      } else {
        st.backgroundTurnName = null;
        st.otherTabTurnRunning = false;
        st.currentTurnChatId = null;
        setRunningState(false);
      }
    } else if (typeof msg.turn_running === "boolean") {
      st.currentTurnChatId = msg.active_chat_id || null;
      if (!msg.turn_running) {
        st.backgroundTurnName = null;
        st.otherTabTurnRunning = false;
      }
      setRunningState(msg.turn_running);
      if (st.backgroundTurnName) setTurnStateText(`Running ${st.backgroundTurnName}...`);
    } else {
      syncStopButtonVisibility();
    }
  }

  const handlers = Object.freeze({
    turn_state(msg) {
      // If this panel is running its own active turn, never let a foreign concurrency unlock interrupt it
      if (
        st.isTurnRunning &&
        !st.otherTabTurnRunning &&
        !st.backgroundTurnName &&
        !msg.running &&
        msg.otherTabRunning === false
      ) {
        return;
      }
      // The worker's view of the running turn, e.g. after the Hub refused a send because another
      // turn runs or concurrency limit was reached: stay locked without mixing streams (B4)
      st.currentTurnChatId = msg.running ? msg.chatId || null : null;
      st.backgroundTurnName = (msg.running && msg.scheduledTaskName) || null;
      st.otherTabTurnRunning = Boolean(msg.running && msg.otherTabRunning);
      if (!msg.running) {
        chat.finalizeActiveSteps();
        chat.resetActiveTurnBuffers();
      }
      setRunningState(Boolean(msg.running));
      if (st.backgroundTurnName) setTurnStateText(`Running ${st.backgroundTurnName}...`);
      else if (st.otherTabTurnRunning) setTurnStateText("Working in another tab...");
    },

    chat_loaded(msg) {
      if (Array.isArray(msg.history)) st.chatHistoryList = msg.history;
      if (msg.chat && msg.refresh) {
        // The worker re-synced the chat on screen with the Hub: redraw it in place
        if (msg.chat.id === st.activeChatId) {
          st.activeConversationId = msg.chat.conversationId || null;
          chat.renderSavedTranscript(msg.chat.messages || []);
        }
        renderHistoryView();
        return;
      }
      if (msg.chat) {
        if (st.activeChatId && st.activeChatId !== msg.chat.id) {
          saveActiveChatStreamState(st, chat);
        }
        st.activeChatId = msg.chat.id;
        st.activeConversationId = msg.chat.conversationId || null;
        // A follow-up continues this chat (chat_id). If it has no agy conversation any more (H4),
        // the Hub starts a fresh agy session and hands it this chat's earlier turns.
        st.startNewNextTurn = false;
        st.ignoreStreamUntilNextStart = false;
        showTransientNotice("");
        renderPlanFn(els, []);
        chat.renderSavedTranscript(msg.chat.messages || []);
        const savedStream = st.perChatStreams.get(st.activeChatId);
        if (savedStream?.running) {
          st.otherTabTurnRunning = false;
          st.currentTurnChatId = st.activeChatId;
          setRunningState(true);
          chat.restoreStreamBuffer?.(savedStream.streamRaw || "");
        } else if (!st.backgroundTurnName && !st.otherTabTurnRunning) {
          st.currentTurnChatId = null;
          setRunningState(false);
        }
      }
      renderHistoryView();
      switchView("chat");
    },

    chat_user_message(msg) {
      // Mirror a message sent from another window only into the same chat (C3)
      if (msg.chatId && st.activeChatId && msg.chatId !== st.activeChatId && !msg.newConversation) return;
      if (msg.newConversation) {
        st.activeChatId = null;
        st.activeConversationId = null;
      } else if (msg.chatId) {
        st.activeChatId = msg.chatId;
      }
      st.startNewNextTurn = false;
      if (typeof msg.editUserIndex === "number" && msg.editUserIndex >= 0) {
        chat.rewindToUserIndex(msg.editUserIndex, msg.text || "");
        renderPlanFn(els, []);
      } else {
        if (msg.newConversation) {
          chat.clearMessageCanvas();
          renderPlanFn(els, []);
        }
        if (msg.text) {
          chat.setLastUserPromptText(msg.text);
          chat.appendMessage("user", msg.text);
        }
      }
    },

    chat_cleared(msg) {
      const clearedChatId = msg.chatId || msg.chat_id || st.activeChatId;
      if (clearedChatId) st.perChatStreams.delete(clearedChatId);
      if (!st.otherTabTurnRunning && !st.backgroundTurnName && !(msg.turnRunning && msg.scheduledTaskName)) {
        clearApprovalCardsForChat(clearedChatId);
      }
      st.shownAgentNotices.clear();
      st.activeChatId = null;
      st.activeConversationId = null;
      st.startNewNextTurn = true;
      if (msg.turnRunning && msg.scheduledTaskName) {
        // A scheduled run goes on in its own chat: stay locked until it ends (E2)
        st.backgroundTurnName = msg.scheduledTaskName;
        st.otherTabTurnRunning = false;
        setRunningState(true);
        setTurnStateText(`Running ${st.backgroundTurnName}...`);
      } else {
        st.currentTurnChatId = null;
        st.backgroundTurnName = null;
        st.otherTabTurnRunning = false;
        setRunningState(false);
      }
      showTransientNotice("");
      chat.clearMessageCanvas();
      chat.showEmptyState();
      renderPlanFn(els, []);
    },

    chat_deleted(msg) {
      // Deleted in another window (or the Hub says it no longer exists): clear it here too, so
      // typing in this window cannot bring it back (C3)
      if (msg.chatId) st.perChatStreams.delete(msg.chatId);
      const deletedTrackedOtherTurn = Boolean(
        st.otherTabTurnRunning && msg.chatId && msg.chatId === st.currentTurnChatId
      );
      if (
        (msg.chatId && msg.chatId === st.activeChatId) ||
        (msg.conversationId && msg.conversationId === st.activeConversationId)
      ) {
        const keepBackgroundRun = st.isTurnRunning && Boolean(st.backgroundTurnName);
        const keepOtherTabRun =
          st.isTurnRunning && Boolean(st.otherTabTurnRunning) && !deletedTrackedOtherTurn;
        if (st.isTurnRunning && !keepBackgroundRun && !keepOtherTabRun) {
          st.ignoreStreamUntilNextStart = true;
        }
        clearApprovalCardsForChat(msg.chatId || st.activeChatId);
        st.activeChatId = null;
        st.activeConversationId = null;
        st.startNewNextTurn = true;
        if (!keepBackgroundRun && !keepOtherTabRun) {
          st.currentTurnChatId = null;
          st.backgroundTurnName = null;
          st.otherTabTurnRunning = false;
          setRunningState(false);
        }
        chat.clearMessageCanvas();
        chat.showEmptyState();
        renderPlanFn(els, []);
        showTransientNotice(msg.notice || "This chat was deleted in another window.", 5000);
      } else if (deletedTrackedOtherTurn) {
        clearApprovalCardsForChat(msg.chatId);
        st.currentTurnChatId = null;
        st.otherTabTurnRunning = false;
        setRunningState(false);
      }
    },

    chat_init(msg) {
      // Only a turn of the chat on screen names its conversation. A prewarm init never does: it
      // would move a reopened past chat to a brand-new conversation (N1). A new chat learns its
      // conversation once its first turn binds it (this init carries the chat id then).
      if (!msg.prewarm && msg.conversation_id && msg.chat_id && msg.chat_id === st.activeChatId) {
        st.activeConversationId = msg.conversation_id;
      }
    },

    chat_started(msg) {
      chat.clearRewindSnapshot?.();
      chat.clearOptimisticUserMessage?.();
      if (msg.scheduled_task || msg.scheduledTaskName) {
        const taskName = msg.scheduled_task || msg.scheduledTaskName;
        const isIsolatedBg =
          Boolean(msg.isolated) ||
          (typeof msg.scheduled_run_id === "string" && msg.scheduled_run_id.startsWith("wrun_"));
        const viewingThisBgChat = Boolean(msg.chat_id && st.activeChatId && msg.chat_id === st.activeChatId);
        // C-P1-2: Never let an isolated/watcher background run lock an unrelated panel or
        // overwrite an already running foreground turn's currentTurnChatId.
        if (isIsolatedBg && !viewingThisBgChat) {
          return;
        }
        if (
          st.isTurnRunning &&
          st.currentTurnChatId &&
          (!msg.chat_id || msg.chat_id !== st.currentTurnChatId) &&
          !viewingThisBgChat
        ) {
          return;
        }
        // A blocking (non-isolated) scheduled run in its own new chat (E2): lock the composer and
        // say what runs, but leave the open chat, its id and its conversation alone.
        if (msg.chat_id) st.currentTurnChatId = msg.chat_id;
        if (st.backgroundTurnName !== taskName) {
          showTransientNotice(`Scheduled task "${taskName}" is running in its own chat (see History).`, 6000);
        }
        st.backgroundTurnName = taskName;
        setRunningState(true);
        setTurnStateText(`Running ${taskName}...`);
        return;
      }
      if (msg.chat_id) {
        st.perChatStreams.set(msg.chat_id, { running: true, streamRaw: "" });
      }
      if (msg.chat_id && st.activeChatId && msg.chat_id !== st.activeChatId) {
        if (msg.otherTabRunning || msg.at_concurrency_limit) {
          st.otherTabTurnRunning = true;
          st.currentTurnChatId = msg.chat_id;
          setRunningState(true);
          setTurnStateText("Working in another tab...");
        }
        return;
      }
      st.backgroundTurnName = null;
      st.otherTabTurnRunning = false;
      st.ignoreStreamUntilNextStart = false;
      st.currentTurnChatId = msg.chat_id || st.activeChatId || null;
      if (msg.chat_id && !st.activeChatId) {
        // The chat that this empty view's first message created: follow-ups continue it,
        // also in a window that had pressed New before (C3)
        st.activeChatId = msg.chat_id;
        st.startNewNextTurn = false;
      }
      setRunningState(true);
      showTransientNotice("");
      chat.beginThinkingTurn("Thinking...");
    },

    chat_delta(msg) {
      if (!isStreamForActiveView(st, msg)) {
        if (msg.chat_id) {
          const bgStream = st.perChatStreams.get(msg.chat_id);
          if (bgStream && bgStream.running) {
            bgStream.streamRaw += String(msg.delta || "");
          }
        }
        return;
      }
      showTransientNotice("");
      chat.appendStreamDelta(msg.delta || "", { stepIndex: msg.step_index ?? null });
      if (st.activeChatId && st.perChatStreams.has(st.activeChatId)) {
        st.perChatStreams.get(st.activeChatId).streamRaw = chat.getActiveStreamRaw?.() || "";
      }
    },

    chat_tool(msg) {
      if (!isStreamForActiveView(st, msg)) return;
      showTransientNotice("");
      chat.recordToolStep(msg);
    },

    chat_result(msg) {
      if (msg.chat_id) st.perChatStreams.delete(msg.chat_id);
      if (endBackgroundTurn(msg, "finished")) {
        if (st.otherTabTurnRunning && (!msg.chat_id || msg.chat_id === st.currentTurnChatId)) {
          st.otherTabTurnRunning = false;
        }
        if (msg.chat_id) clearApprovalCardsForChat(msg.chat_id);
        return;
      }
      const streamForActive = isStreamForActiveView(st, msg);
      if (!streamForActive) {
        if (msg.chat_id) clearApprovalCardsForChat(msg.chat_id);
        const matchesTrackedTurn = !msg.chat_id || msg.chat_id === st.currentTurnChatId;
        if (st.otherTabTurnRunning && matchesTrackedTurn) {
          st.otherTabTurnRunning = false;
        }
        if (st.ignoreStreamUntilNextStart || matchesTrackedTurn) {
          st.ignoreStreamUntilNextStart = false;
          st.currentTurnChatId = null;
          setRunningState(false);
        }
        return;
      }
      showTransientNotice("");
      clearApprovalCardsForChat(msg.chat_id || st.currentTurnChatId || st.activeChatId);
      chat.finalizeActiveSteps();
      if (chat.hasActiveStream()) {
        if (msg.response && String(msg.response).trim()) {
          // Always prefer the clean final response over intermediate pre-tool stream narration
          chat.setActiveStreamRaw(String(msg.response));
        }
        chat.flushStreamMarkdown(true);
        if (msg.error) chat.appendMessage("error", msg.error);
      } else if (msg.response) {
        chat.appendMessage("assistant", msg.response, {
          isMarkdown: true,
          retryPrompt: chat.getLastUserPromptText(),
        });
        if (msg.error) chat.appendMessage("error", msg.error);
      } else if (msg.error) {
        chat.appendMessage("error", msg.error);
      }
      chat.resetActiveTurnBuffers();
      if (st.activeChatId) st.perChatStreams.delete(st.activeChatId);
      st.currentTurnChatId = null;
      setRunningState(false);
      announceScreenReader(msg.error ? `Response finished with error: ${msg.error}` : "Response complete.");
    },

    chat_canceled(msg) {
      if (msg.chat_id) st.perChatStreams.delete(msg.chat_id);
      if (endBackgroundTurn(msg, "was stopped")) {
        if (st.otherTabTurnRunning && (!msg.chat_id || msg.chat_id === st.currentTurnChatId)) {
          st.otherTabTurnRunning = false;
        }
        if (msg.chat_id) clearApprovalCardsForChat(msg.chat_id);
        return;
      }
      if (
        msg.chat_id &&
        !st.activeChatId &&
        st.isTurnRunning &&
        !st.ignoreStreamUntilNextStart &&
        !st.otherTabTurnRunning
      ) {
        // Turn was canceled before chat_started, but the Hub already stored this view's first
        // message in a new chat: adopt it so follow-ups continue that chat (V-12).
        st.activeChatId = msg.chat_id;
        st.startNewNextTurn = false;
      }
      const streamForActive = isStreamForActiveView(st, msg);
      if (!streamForActive) {
        if (msg.chat_id) clearApprovalCardsForChat(msg.chat_id);
        const matchesTrackedTurn = !msg.chat_id || msg.chat_id === st.currentTurnChatId;
        if (st.otherTabTurnRunning && matchesTrackedTurn) {
          st.otherTabTurnRunning = false;
        }
        if (st.ignoreStreamUntilNextStart || matchesTrackedTurn) {
          st.ignoreStreamUntilNextStart = false;
          st.currentTurnChatId = null;
          setRunningState(false);
        }
        return;
      }
      showTransientNotice("");
      clearApprovalCardsForChat(msg.chat_id || st.currentTurnChatId || st.activeChatId);
      chat.finalizeActiveSteps();
      chat.flushStreamMarkdown(true);
      chat.resetActiveTurnBuffers();
      if (st.activeChatId) st.perChatStreams.delete(st.activeChatId);
      st.currentTurnChatId = null;
      setRunningState(false);
      chat.appendMessage("system", msg.message || "Paused.");
      announceScreenReader(msg.message || "Response stopped.");
    },

    chat_error(msg) {
      if (msg.chat_id) st.perChatStreams.delete(msg.chat_id);
      if (endBackgroundTurn(msg, "failed")) {
        if (st.otherTabTurnRunning && (!msg.chat_id || msg.chat_id === st.currentTurnChatId)) {
          st.otherTabTurnRunning = false;
        }
        if (msg.chat_id) clearApprovalCardsForChat(msg.chat_id);
        return;
      }
      if (
        msg.chat_id &&
        !st.activeChatId &&
        st.isTurnRunning &&
        !st.ignoreStreamUntilNextStart &&
        !st.otherTabTurnRunning
      ) {
        // agy failed before chat_started, but the Hub already stored this view's first message
        // in a new chat: follow-ups continue that chat
        st.activeChatId = msg.chat_id;
        st.startNewNextTurn = false;
      }
      const streamForActive = isStreamForActiveView(st, msg);
      if (!streamForActive) {
        if (msg.chat_id) clearApprovalCardsForChat(msg.chat_id);
        const matchesTrackedTurn = !msg.chat_id || msg.chat_id === st.currentTurnChatId;
        if (st.otherTabTurnRunning && matchesTrackedTurn) {
          st.otherTabTurnRunning = false;
        }
        if (st.ignoreStreamUntilNextStart || matchesTrackedTurn) {
          st.ignoreStreamUntilNextStart = false;
          st.currentTurnChatId = null;
          setRunningState(false);
        }
        return;
      }
      showTransientNotice("");
      clearApprovalCardsForChat(msg.chat_id || st.currentTurnChatId || st.activeChatId);
      chat.finalizeActiveSteps();
      if (chat.hasActiveStream() && chat.getActiveStreamRaw().trim()) {
        chat.flushStreamMarkdown(true);
      }
      chat.resetActiveTurnBuffers();
      if (st.activeChatId) st.perChatStreams.delete(st.activeChatId);
      st.currentTurnChatId = null;
      setRunningState(false);
      chat.appendMessage("error", msg.error || "Unknown error");
      announceScreenReader(`Error: ${msg.error || "Unknown error"}`);
    },

    chat_send_rejected(msg) {
      const restoredRewind = chat.restoreLastRewind?.();
      if (!restoredRewind) {
        chat.removeLastOptimisticUserMessage?.();
      }
      if (msg.restorePrompt && els.promptInput && !els.promptInput.value.trim()) {
        els.promptInput.value = msg.restorePrompt;
        autoGrowTextarea();
      }
      chat.finalizeActiveSteps();
      chat.resetActiveTurnBuffers();
      if (st.activeChatId) st.perChatStreams.delete(st.activeChatId);
      st.currentTurnChatId = null;
      st.backgroundTurnName = null;
      st.otherTabTurnRunning = false;
      setRunningState(false);
      showTransientNotice(msg.error || "Not connected to Local Hub.", 5000);
      announceScreenReader(msg.error || "Not connected to Local Hub.");
    },

    plan_update(msg) {
      if (msg.chat_id && msg.chat_id !== st.activeChatId) return;
      renderPlanFn(els, msg.steps || []);
    },

    screenshot_preview(msg) {
      if (!isStreamForActiveView(st, msg)) return;
      chat.appendScreenshotPreview(msg);
    },

    tab_screenshot_attached(msg) {
      if (!st.isTurnRunning) setTurnStateText("Idle");
      if (msg.canceled) {
        showTransientNotice("Capture canceled.", 2200);
        return;
      }
      if (msg.ok && msg.image_base64) {
        showTransientNotice("");
        attachImageBase64(
          msg.image_base64,
          msg.mime_type || "image/jpeg",
          msg.host ? `${msg.host} screenshot attached` : "Tab screenshot attached"
        );
        els.promptInput?.focus();
      } else {
        showTransientNotice(msg.error || "Could not capture tab screenshot.", 4000);
        chat.appendMessage("system", msg.error || "Could not capture tab screenshot.");
      }
    },
  });

  return {
    setTurnStateText,
    syncStopButtonVisibility,
    applyModelList,
    setRunningState,
    startCleanNewChat,
    endBackgroundTurn,
    resetLiveTurnOnDisconnect,
    applyAuthRunningTurns,
    handlers,
  };
}
