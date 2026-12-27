/**
 * Minimalist Claude/Linear-inspired Side Panel UI coordinator.
 *
 * Delegates focused concerns to native ES modules under ./ui/ and ./ui/sidepanel/:
 * - ./ui/port_client.js             Resilient runtime.Port reconnect & window ID tracking
 * - ./ui/dom_controls.js            DOM registry, theme radio toggle, inert lightbox, slash/mention menus
 * - ./ui/voice_controller.js        Local Whisper MediaRecorder dictation & mic permission helper
 * - ./ui/chat_renderer.js           DOM-only Markdown chat, collapsed steps accordion, Blob URL cache
 * - ./ui/views_renderer.js          Pure DOM renderers for History, Approvals, Workflows, Diagnostics
 * - ./ui/sidepanel/state.js         Shared mutable Side Panel state & stream-isolation helpers
 * - ./ui/sidepanel/approvals.js     Approval cards lifecycle & Hub sync controller
 * - ./ui/sidepanel/composer.js      Attachments, context chips, template modal & prompt submission
 * - ./ui/sidepanel/views.js         History, shortcuts, policy, site rules, memories, schedules, watchers, tabs
 * - ./ui/sidepanel/turn_events.js   Turn & chat lifecycle state machine
 * - ./ui/sidepanel/port_events.js   Declarative worker->panel port message router
 *
 * Design & security guarantees: zero `innerHTML` anywhere.
 */

import { createControlSender } from "./lib/control_auth.js";
import { createChatRenderer } from "./ui/chat_renderer.js";
import {
  createLightboxController,
  createMentionMenuController,
  createSlashMenuController,
  createThemeController,
  querySidepanelElements,
} from "./ui/dom_controls.js";
import { createPortClient } from "./ui/port_client.js";
import { createApprovalsController } from "./ui/sidepanel/approvals.js";
import { createComposerController } from "./ui/sidepanel/composer.js";
import { createPortEventRouter } from "./ui/sidepanel/port_events.js";
import { createSidepanelState, saveActiveChatStreamState } from "./ui/sidepanel/state.js";
import { createTurnEventsController } from "./ui/sidepanel/turn_events.js";
import { createViewsController } from "./ui/sidepanel/views.js";
import { renderRecentChatsPeek } from "./ui/views_renderer.js";
import { createVoiceController } from "./ui/voice_controller.js";

const els = querySidepanelElements();
for (const id of [
  "attachMenuBtn", "attachMenu", "humanMotionToggle",
  "watcherNameInput", "watcherUrlInput", "watcherKindSelect",
  "watcherSelectorField", "watcherSelectorInput", "watcherTextField",
  "watcherTextLabel", "watcherTextInput", "watcherNetRow",
  "watcherNetStatus", "watcherNetMethod", "watcherActionSelect",
  "watcherPromptField", "watcherPromptInput", "addWatcherBtn",
  "watcherFeedback", "watchersList", "semanticMemoryToggle",
  "memoryScopeInput", "memorySummaryInput", "addMemoryBtn",
  "clearMemoriesBtn", "memoryFeedback", "memoriesList",
]) {
  els[id] = els[id] || document.getElementById(id);
}

const st = createSidepanelState();
document.documentElement.dataset.os = st.isMac ? "mac" : "other";
if (els.cancelTurnBtn && st.isMac) {
  els.cancelTurnBtn.title = "Stop response (⌘.)";
}
const appRootEl = document.querySelector(".app");

let portEvents = null;
const portClient = createPortClient({
  onMessage: (msg) => portEvents?.dispatch(msg),
  onDisconnect: () => {
    approvals.reEnablePendingApprovalCards();
  },
});

// Approvals, permission changes and Resume are signed with the in-memory control key
// (chrome.storage.session) before they leave this page; see lib/control_auth.js.
const controlSender = createControlSender({ post: (payload) => portClient.send(payload) });
const sendToBg = (payload) => {
  if (
    st.hubStopped &&
    (payload?.type === "chat_send" || (payload?.type === "run_workflow_shortcut" && st.hubConnected))
  ) {
    // A new prompt is the user's way to resume after Stop: lift the Hub's stop latch first
    controlSender.send({ type: "resume", reason: "new_prompt" });
  }
  controlSender.send(payload);
};

function setStopBanner(stopped) {
  st.hubStopped = Boolean(stopped);
  els.stopBanner?.classList.toggle("hidden", !st.hubStopped);
}

function showTransientNotice(text, durationMs = 3200) {
  if (!els.transientNotice) return;
  if (st.transientNoticeTimer) {
    clearTimeout(st.transientNoticeTimer);
    st.transientNoticeTimer = null;
  }
  const msg = String(text || "").trim();
  if (!msg) {
    els.transientNotice.classList.add("hidden");
    els.transientNotice.textContent = "";
    return;
  }
  els.transientNotice.textContent = msg;
  els.transientNotice.classList.remove("hidden");
  if (durationMs > 0) {
    st.transientNoticeTimer = setTimeout(() => {
      st.transientNoticeTimer = null;
      els.transientNotice.classList.add("hidden");
    }, durationMs);
  }
}

function announceScreenReader(text) {
  if (!els.srStatusLive) return;
  const msg = String(text || "").trim();
  if (!msg) return;
  els.srStatusLive.textContent = "";
  const commit = () => {
    if (els.srStatusLive) els.srStatusLive.textContent = msg;
  };
  if (typeof requestAnimationFrame === "function") {
    requestAnimationFrame(commit);
  } else {
    commit();
  }
}

// --- Modular UI Controllers ---

const theme = createThemeController({ els, sendToBg });
theme.bindEvents();

const lightbox = createLightboxController({ els, appRootEl });
lightbox.bindEvents();

const slashMenu = createSlashMenuController({
  els,
  autoGrowTextarea: () => composer.autoGrowTextarea(),
  getShortcuts: () => st.shortcuts,
});

const mentionMenu = createMentionMenuController({
  els,
  requestCandidates: () => sendToBg({ type: "get_mention_candidates" }),
  onSelectMention: (item) => composer.handleSelectMention(item),
});

const onLoadChat = (chatId) => {
  if (chatId && chatId !== st.activeChatId) {
    saveActiveChatStreamState(st, chat);
  }
  sendToBg({ type: "load_chat", chatId });
};

const onPickStarter = (prompt) => {
  els.promptInput.value = prompt;
  els.chatForm.requestSubmit();
};

const chat = createChatRenderer({
  els,
  openLightbox: (src, caption, mimeType) => lightbox.open(src, caption, mimeType),
  autoGrowTextarea: () => composer.autoGrowTextarea(),
  onSubmitPrompt: () => els.chatForm.requestSubmit(),
  onEditPrompt: (userIndex, rawText) => composer.submitEditedPrompt(userIndex, rawText),
  canStartEdit: () => {
    if (st.isTurnRunning) return false;
    if (!st.hubConnected) {
      showTransientNotice("Not connected to Local Hub.", 4500);
      return false;
    }
    return true;
  },
  onShowEmptyState: () => renderRecentChatsPeek(els, st.chatHistoryList, { onLoadChat }),
  getIsTurnRunning: () => st.isTurnRunning,
});
chat.bindEvents();

const voice = createVoiceController({
  els,
  sendToBg,
  autoGrowTextarea: () => composer.autoGrowTextarea(),
  showTransientNotice,
  appendMessage: (role, text, opts) => chat.appendMessage(role, text, opts),
  onSubmitPrompt: () => els.chatForm.requestSubmit(),
  getIsTurnRunning: () => st.isTurnRunning,
});
voice.bindEvents();

const approvals = createApprovalsController({ els, st, sendToBg });
approvals.bindEvents();

const turnEvents = createTurnEventsController({
  els,
  st,
  chat,
  voice,
  sendToBg,
  showTransientNotice,
  announceScreenReader,
  clearAllApprovalCards: () => approvals.clearAllApprovalCards(),
  clearApprovalCardsForChat: (chatId) => approvals.clearApprovalCardsForChat(chatId),
  renderHistoryView: () => views.renderHistoryView(),
  switchView: (name) => views.switchView(name),
  autoGrowTextarea: () => composer.autoGrowTextarea(),
  attachImageBase64: (b64, mime, label) => composer.attachImageBase64(b64, mime, label),
});

const views = createViewsController({
  els,
  st,
  chat,
  sendToBg,
  controlSender,
  showTransientNotice,
  setTurnStateText: (text) => turnEvents.setTurnStateText(text),
  setRunningState: (running) => turnEvents.setRunningState(running),
  syncStopButtonVisibility: () => turnEvents.syncStopButtonVisibility(),
  clearApprovalCardsForChat: (chatId) => approvals.clearApprovalCardsForChat(chatId),
  closeAttachMenu: (opts) => composer.closeAttachMenu(opts),
  onLoadChat,
  onPickStarter,
});
views.bindEvents();

const composer = createComposerController({
  els,
  st,
  chat,
  voice,
  lightbox,
  slashMenu,
  mentionMenu,
  appRootEl,
  sendToBg,
  showTransientNotice,
  setTurnStateText: (text) => turnEvents.setTurnStateText(text),
  setRunningState: (running) => turnEvents.setRunningState(running),
  switchView: (name) => views.switchView(name),
});
composer.bindEvents();

portEvents = createPortEventRouter({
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
});

// --- Header, Stop/Resume & Global Keyboard Shortcuts ---

window.addEventListener("pagehide", () => {
  if (st.historySearchTimer) {
    clearTimeout(st.historySearchTimer);
    st.historySearchTimer = null;
  }
  voice.handlePageHide();
  composer.clearAttachedScreenshot();
  chat.revokeAllScreenshotUrls();
  slashMenu.destroy?.();
  mentionMenu.destroy?.();
});

els.cancelTurnBtn.addEventListener("click", () => {
  if (st.otherTabTurnRunning || st.backgroundTurnName || els.cancelTurnBtn.disabled) return;
  els.cancelTurnBtn.disabled = true;
  els.cancelTurnBtn.title = "Stopping...";
  els.cancelTurnBtn.setAttribute("aria-label", "Stopping...");
  turnEvents.setTurnStateText("Stopping...");
  showTransientNotice("Stopping...", 3000);
  sendToBg({ type: "chat_cancel", chat_id: st.activeChatId || st.currentTurnChatId || null });
});

els.modelSelect.addEventListener("change", () => {
  // Remembered by the worker (chrome.storage.local) for every panel and after a restart (C5)
  st.preferredModelId = els.modelSelect.value || null;
  if (st.preferredModelId) sendToBg({ type: "set_model", model: st.preferredModelId });
});

els.stopBtn.addEventListener("click", () => {
  if (voice.isListening() || voice.isTranscribing() || voice.isDownloadingModel?.()) {
    voice.resetVoiceState();
  }
  approvals.clearAllApprovalCards();
  st.perChatStreams.clear();
  els.recBadge.classList.add("hidden");
  st.gifRecordingActive = false;
  st.workflowRecordActive = false;
  views.applyRecordingState({ ...st.recordingState, recording: false });
  st.activeTabAttached = false;
  st.anyTabAttached = false;
  showTransientNotice("");
  chat.finalizeActiveSteps();
  st.currentTurnChatId = null;
  st.backgroundTurnName = null;
  st.otherTabTurnRunning = false;
  turnEvents.setRunningState(false);
  setStopBanner(true);
  sendToBg({ type: "emergency_stop" });
  chat.appendMessage("system", "Stopped. Active turn canceled and debugger detached.");
});

els.resumeBtn?.addEventListener("click", () => {
  sendToBg({ type: "resume", reason: "resume_button" });
});

els.newChatBtn.addEventListener("click", () => turnEvents.startCleanNewChat());
els.historyNewChatBtn?.addEventListener("click", () => turnEvents.startCleanNewChat());
els.attachBtn.addEventListener("click", () => sendToBg({ type: "toggle_attach_active" }));

document.addEventListener("keydown", (ev) => {
  const lightboxOpen = Boolean(els.lightbox && !els.lightbox.classList.contains("hidden"));
  const templateModalOpen = Boolean(
    els.templateVarModal && !els.templateVarModal.classList.contains("hidden")
  );
  if (
    (ev.ctrlKey || ev.metaKey) &&
    ev.key === "." &&
    st.isTurnRunning &&
    !st.otherTabTurnRunning &&
    !st.backgroundTurnName &&
    !els.cancelTurnBtn.disabled
  ) {
    ev.preventDefault();
    els.cancelTurnBtn.disabled = true;
    els.cancelTurnBtn.title = "Stopping...";
    els.cancelTurnBtn.setAttribute("aria-label", "Stopping...");
    turnEvents.setTurnStateText("Stopping...");
    showTransientNotice("Stopping...", 3000);
    sendToBg({ type: "chat_cancel", chat_id: st.activeChatId || st.currentTurnChatId || null });
    return;
  }
  if (!lightboxOpen && !templateModalOpen && (ev.metaKey || ev.ctrlKey) && !ev.altKey) {
    const k = String(ev.key || "").toLowerCase();
    if (!ev.shiftKey && k === "n") {
      ev.preventDefault();
      turnEvents.startCleanNewChat();
      return;
    }
    if (!ev.shiftKey && k === "k") {
      ev.preventDefault();
      views.switchView("history");
      els.historySearchInput?.focus();
      return;
    }
    if (ev.key === "/") {
      ev.preventDefault();
      views.switchView("chat");
      if (els.promptInput) {
        if (!els.promptInput.value.trim()) {
          els.promptInput.value = "/";
          composer.autoGrowTextarea();
        }
        els.promptInput.focus();
        const len = els.promptInput.value.length;
        els.promptInput.setSelectionRange?.(len, len);
        mentionMenu.close();
        slashMenu.render(els.promptInput.value);
      }
      return;
    }
  }
  if (ev.key !== "Escape") return;
  if (ev.defaultPrevented) return;
  if (lightboxOpen) return;
  if (templateModalOpen) {
    ev.preventDefault();
    composer.closeTemplateVarModal();
    return;
  }
  if (document.activeElement?.classList?.contains("inline-edit-input")) return;
  if (els.moreMenu?.matches?.(":popover-open")) return;
  if (composer.isAttachMenuOpen()) {
    ev.preventDefault();
    composer.closeAttachMenu({ restoreFocus: true });
    return;
  }
  if (els.groupTabsDrawer && !els.groupTabsDrawer.classList.contains("hidden")) {
    els.groupTabsDrawer.classList.add("hidden");
    els.addTabPicker?.classList.add("hidden");
    els.groupTabsBadge?.setAttribute("aria-expanded", "false");
    els.addTabBtn?.setAttribute("aria-expanded", "false");
    return;
  }
  if (st.activeView !== "chat") {
    views.switchView("chat");
    els.promptInput?.focus();
    return;
  }
  if (
    st.activeView === "chat" &&
    st.approvalCards.size > 0 &&
    els.approvalTray &&
    !els.approvalTray.classList.contains("hidden") &&
    !slashMenu.isOpen?.() &&
    !mentionMenu.isOpen?.()
  ) {
    if (ev.isTrusted === false) return;
    ev.preventDefault();
    const topCard = st.approvalCards.values().next().value;
    topCard?._deny?.();
  }
});

portClient.connect();
