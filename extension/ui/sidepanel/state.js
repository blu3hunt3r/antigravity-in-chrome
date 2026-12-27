/**
 * Side Panel shared constants, mutable state container, and pure stream-isolation helpers.
 *
 * Pure module (zero DOM mutations, zero imports from extension/sidepanel.js) so it can be
 * exercised directly in Node unit tests.
 */

export const DEFAULT_SHORTCUTS = [
  {
    name: "inspect",
    prompt: "Call browser_read_page on the active tab and summarize its key controls, forms, and state.",
  },
  {
    name: "debug",
    prompt:
      "Inspect browser_read_console (errors) and browser_read_network (only_errors=true), inspect any failing response body with browser_read_network_body, and explain the exact root cause.",
  },
  {
    name: "visual",
    prompt:
      "Call browser_take_screenshot on the active tab and inspect layout alignment, contrast, overflow, or broken UI components.",
  },
  {
    name: "forms",
    prompt:
      "Call browser_read_page(interactive_only=true) and list all form fields, validation states, and required inputs without submitting anything.",
  },
  {
    name: "text",
    prompt: "Call browser_get_page_text and give me a concise structured summary of the main content.",
  },
];

export const MAX_IMAGE_BYTES = 6 * 1024 * 1024;
export const ALLOWED_IMAGE_MIMES = new Set(["image/png", "image/jpeg", "image/webp", "image/gif"]);
export const MAX_TEXT_FILES = 4;
export const MAX_TEXT_FILE_BYTES = 120 * 1024;
export const ALLOWED_TEXT_MIMES = new Set([
  "application/json",
  "application/xml",
  "application/javascript",
  "application/x-javascript",
  "application/typescript",
  "application/yaml",
  "application/x-yaml",
  "application/csv",
  "application/sql",
  "application/xhtml+xml",
]);
export const ALLOWED_TEXT_EXT_RE =
  /\.(txt|md|markdown|csv|tsv|json|jsonl|html|htm|css|scss|less|js|mjs|cjs|ts|tsx|jsx|py|rb|go|rs|java|kt|swift|c|h|cpp|hpp|cs|php|sh|bash|zsh|yaml|yml|toml|ini|cfg|conf|xml|svg|sql|log|env|graphql|vue|svelte)$/i;

function detectIsMac() {
  try {
    const nav = globalThis.navigator;
    return /Mac|iPhone|iPad|iPod/i.test(nav?.platform || nav?.userAgent || "");
  } catch {
    return false;
  }
}

export function createSidepanelState({ isMac = detectIsMac() } = {}) {
  return {
    isMac: Boolean(isMac),
    latestDiagnostics: null,
    chatHistoryList: [],
    historySearchTimer: null,
    activeHistorySearchQuery: "",
    activeHistorySearchResults: null,
    scheduledTasksList: [],
    pageWatchersList: [],
    siteInstructionsList: [],
    semanticMemoryEnabled: true,
    semanticMemoriesList: [],
    editingSiteInstrId: null,
    editingShortcutName: null,
    editingScheduleId: null,
    pendingTemplateSubmit: null,
    templateVarPrevFocus: null,
    recordingState: { recording: false, frames: 0, last_export: null, recordings: [] },
    activeChatId: null,
    activeConversationId: null,
    currentTurnChatId: null,
    pendingAttachedImage: null,
    pendingAttachedImageMime: "image/jpeg",
    pendingAttachedImageLabel: "Tab screenshot",
    pendingAttachedPreviewUrl: null,
    pendingAttachedFiles: [],
    pendingContextChips: [],
    pendingPrefillOverride: null,
    lastAppliedPrefillKey: null,
    nextChipSeq: 1,
    dragDepth: 0,
    gifRecordingActive: false,
    workflowRecordActive: false,
    activeTabAttached: false,
    anyTabAttached: false,
    hubConnected: false,
    isTurnRunning: false,
    pendingPolicyFeedback: null,
    pendingClearMemoryForm: false,
    pendingClearSchedForm: false,
    pendingClearWatcherForm: false,
    // The scheduled task whose run is going on in its own chat (E2): the panel stays locked but the
    // open chat is not touched, and New Chat does not stop it
    backgroundTurnName: null,
    // Another tab's Side Panel is running a turn on the shared Hub: lock the composer without
    // mixing its stream or drawing a phantom Thinking bubble in this tab's chat.
    otherTabTurnRunning: false,
    // The model the user picked last (worker "selectedModel"), shown again on reopen (C5)
    preferredModelId: null,
    missingModelNoticeFor: null,
    startNewNextTurn: false,
    ignoreStreamUntilNextStart: false,
    transientNoticeTimer: null,
    shortcuts: [...DEFAULT_SHORTCUTS],
    activeView: "chat",
    hasHydratedInit: false,
    hubStopped: false,
    lastActiveTabInfo: null,
    lastGroupedTabs: [],
    lastSessionGroup: null,
    lastAvailableTabs: [],
    // Hub warnings about the side-panel agent already shown in this panel (code|message)
    shownAgentNotices: new Set(),
    approvalCards: new Map(),
    // H17: Per-chat running & buffered stream state so switching from streaming Chat A
    // to idle Chat B unlocks Chat B's composer, prevents Cancel in B from killing A,
    // and restores Chat A's live stream buffer when switching back.
    perChatStreams: new Map(),
  };
}

export function saveActiveChatStreamState(st, chat) {
  if (!st.activeChatId) return;
  if (st.isTurnRunning && !st.backgroundTurnName && !st.otherTabTurnRunning) {
    st.perChatStreams.set(st.activeChatId, {
      running: true,
      streamRaw: chat?.getActiveStreamRaw?.() || "",
    });
  } else if (!st.isTurnRunning && st.perChatStreams.has(st.activeChatId)) {
    st.perChatStreams.delete(st.activeChatId);
  }
}

export function isStreamForActiveView(st, msg) {
  if (st.ignoreStreamUntilNextStart) return false;
  if (st.otherTabTurnRunning && msg?.chat_id && msg.chat_id !== st.activeChatId) return false;
  // A scheduled run streams into its own chat, never into the one on screen (E2)
  if (msg?.scheduled_task && msg.chat_id !== st.activeChatId) return false;
  if (msg?.chat_id && st.activeChatId && msg.chat_id !== st.activeChatId) return false;
  // An empty New Chat view must not absorb stream events from another tab's already-named chat
  if (
    msg?.chat_id &&
    !st.activeChatId &&
    (!st.isTurnRunning || st.otherTabTurnRunning || st.backgroundTurnName)
  ) {
    return false;
  }
  return true;
}
