// Cross-module UI <-> Bridge <-> SW Seam Fixes, FABLE Extension Findings (F-1, F-4),
// and Protocol Wire Coverage tests (UI-P1-1 through UI-P3-8 + HUB-P3-1).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { ExtensionPolicy } from "../extension/lib/policy.js";
import { createSwLifecycle } from "../extension/lib/sw_lifecycle.js";
import {
  createSwState,
  getTurnRegistry,
  setSessionChatBinding,
  upsertActiveTurn,
} from "../extension/lib/sw_state.js";
import { HUB_ROUTES } from "../extension/lib/hub_events/router.js";
import { beginBackgroundRun } from "../extension/lib/hub_events/scheduled_runs.js";
import { handleAuthOk } from "../extension/lib/hub_events/session_events.js";
import { handleControlRejected } from "../extension/lib/hub_events/state_sync_events.js";
import {
  handleChatCancelIgnored,
  handleChatCanceled,
  handleChatError,
  handleChatStarted,
  resolveEventTurn,
} from "../extension/lib/hub_events/turn_lifecycle.js";
import { PANEL_ROUTES, dispatchPanelMessage } from "../extension/lib/panel_commands/router.js";
import { runWorkflowWithDeterministicFallback } from "../extension/lib/schedules_workflows.js";
import { beginPendingSend, hasPendingSend } from "../extension/lib/send_tracker.js";
import { registerSidepanelBridge } from "../extension/lib/sidepanel_bridge.js";
import { createChatRenderer } from "../extension/ui/chat_renderer.js";
import { createComposerController } from "../extension/ui/sidepanel/composer.js";
import { PORT_EVENT_TYPES, createPortEventRouter } from "../extension/ui/sidepanel/port_events.js";
import { createSidepanelState } from "../extension/ui/sidepanel/state.js";
import { TURN_EVENT_TYPES, createTurnEventsController } from "../extension/ui/sidepanel/turn_events.js";
import { createViewsController } from "../extension/ui/sidepanel/views.js";

// ---------------------------------------------------------------------------
// Minimal Fake Chrome + Fake DOM Helpers
// ---------------------------------------------------------------------------

function makeFakeElement(tag = "div") {
  const classes = new Set();
  const listeners = new Map();
  const attrs = new Map();
  let ownText = "";
  const el = {
    tagName: tag.toUpperCase(),
    children: [],
    parentElement: null,
    get textContent() {
      if (el.children.length === 0) return ownText;
      return ownText + el.children.map((c) => c.textContent || "").join("");
    },
    set textContent(v) {
      ownText = String(v ?? "");
      if (el.children.length) {
        for (const c of el.children) c.parentElement = null;
        el.children.length = 0;
      }
    },
    value: "",
    disabled: false,
    title: "",
    open: false,
    dataset: {},
    style: {},
    scrollTop: 0,
    scrollHeight: 0,
    clientHeight: 100,
    get className() {
      return [...classes].join(" ");
    },
    set className(val) {
      classes.clear();
      for (const c of String(val || "").split(/\s+/).filter(Boolean)) classes.add(c);
    },
    classList: {
      add: (...cs) => cs.forEach((c) => classes.add(c)),
      remove: (...cs) => cs.forEach((c) => classes.delete(c)),
      contains: (c) => classes.has(c),
      toggle: (c, force) => {
        if (force === undefined) {
          if (classes.has(c)) {
            classes.delete(c);
            return false;
          }
          classes.add(c);
          return true;
        }
        if (force) classes.add(c);
        else classes.delete(c);
        return Boolean(force);
      },
    },
    setAttribute: (k, v) => attrs.set(k, String(v)),
    getAttribute: (k) => attrs.get(k) ?? null,
    addEventListener: (ev, fn) => {
      if (!listeners.has(ev)) listeners.set(ev, []);
      listeners.get(ev).push(fn);
    },
    click: () => {
      for (const fn of listeners.get("click") || []) fn({ preventDefault() {}, stopPropagation() {} });
    },
    focus: () => {},
    scrollTo: () => {},
    appendChild(child) {
      if (child?.isFragment) {
        for (const c of [...child.children]) el.appendChild(c);
        return child;
      }
      if (child.parentElement) child.remove?.();
      child.parentElement = el;
      el.children.push(child);
      return child;
    },
    append(...nodes) {
      for (const n of nodes) {
        if (typeof n === "string") el.textContent += n;
        else el.appendChild(n);
      }
    },
    insertBefore(child, ref) {
      const idx = el.children.indexOf(ref);
      child.parentElement = el;
      if (idx >= 0) el.children.splice(idx, 0, child);
      else el.children.push(child);
      return child;
    },
    remove() {
      if (!el.parentElement) return;
      const idx = el.parentElement.children.indexOf(el);
      if (idx >= 0) el.parentElement.children.splice(idx, 1);
      el.parentElement = null;
    },
    get nextElementSibling() {
      if (!el.parentElement) return null;
      const idx = el.parentElement.children.indexOf(el);
      return idx >= 0 ? el.parentElement.children[idx + 1] || null : null;
    },
    querySelector(sel) {
      const cls = sel.startsWith(".") ? sel.slice(1) : null;
      const queue = [...el.children];
      while (queue.length) {
        const cur = queue.shift();
        if (cls && cur.classList?.contains(cls)) return cur;
        if (cur.children?.length) queue.push(...cur.children);
      }
      return null;
    },
    querySelectorAll(sel) {
      const out = [];
      const cls = sel.startsWith(".") ? sel.slice(1) : null;
      const queue = [...el.children];
      while (queue.length) {
        const cur = queue.shift();
        if (cls && cur.classList?.contains(cls)) out.push(cur);
        if (cur.children?.length) queue.push(...cur.children);
      }
      return out;
    },
  };
  return el;
}

function withFakeDocument(fn) {
  const prevDoc = globalThis.document;
  globalThis.document = {
    createElement: (tag) => makeFakeElement(tag),
    createDocumentFragment: () => Object.assign(makeFakeElement("fragment"), { isFragment: true }),
    createTextNode: (t) => ({ textContent: String(t), remove() {}, parentElement: null }),
    getElementById: () => null,
  };
  try {
    return fn();
  } finally {
    globalThis.document = prevDoc;
  }
}

function makeFakePort(tabId = null) {
  const msgListeners = [];
  const discListeners = [];
  return {
    name: "sidepanel",
    sender: {
      id: "test-ext-id",
      url:
        tabId != null
          ? `chrome-extension://test-ext-id/sidepanel.html?tabId=${tabId}`
          : "chrome-extension://test-ext-id/sidepanel.html",
    },
    posted: [],
    disconnected: false,
    postMessage(msg) {
      this.posted.push(msg);
    },
    disconnect() {
      this.disconnected = true;
      for (const fn of [...discListeners]) fn();
    },
    onMessage: { addListener: (fn) => msgListeners.push(fn) },
    onDisconnect: { addListener: (fn) => discListeners.push(fn) },
    async emitMessage(msg) {
      const results = [];
      for (const fn of msgListeners) results.push(fn(msg));
      await Promise.all(results);
    },
  };
}

async function withFakeChrome(fn, { tabs = [], storage = {} } = {}) {
  const prevChrome = globalThis.chrome;
  const connectListeners = [];
  const tabMap = new Map(tabs.map((t) => [t.id, { ...t }]));
  const localStore = { ...storage };
  const sessionStore = {};
  globalThis.chrome = {
    runtime: {
      id: "test-ext-id",
      getURL: (p) => `chrome-extension://test-ext-id/${p}`,
      onConnect: { addListener: (cb) => connectListeners.push(cb) },
      sendMessage: async () => ({}),
    },
    storage: {
      local: {
        get: async (keys) => {
          if (!keys) return { ...localStore };
          const list = Array.isArray(keys) ? keys : [keys];
          const out = {};
          for (const k of list) if (k in localStore) out[k] = localStore[k];
          return out;
        },
        set: async (obj) => Object.assign(localStore, obj),
        remove: async (keys) => {
          for (const k of Array.isArray(keys) ? keys : [keys]) delete localStore[k];
        },
      },
      session: {
        get: async () => ({ ...sessionStore }),
        set: async (obj) => Object.assign(sessionStore, obj),
        remove: async () => {},
      },
    },
    tabs: {
      get: async (id) => tabMap.get(id) || null,
      query: async () => [...tabMap.values()],
      update: async (id, props) => {
        const cur = tabMap.get(id) || { id };
        const next = { ...cur, ...props };
        tabMap.set(id, next);
        return next;
      },
      remove: async (ids) => {
        for (const id of Array.isArray(ids) ? ids : [ids]) tabMap.delete(id);
      },
      group: async ({ tabIds }) => {
        const gid = 777;
        for (const id of Array.isArray(tabIds) ? tabIds : [tabIds]) {
          const t = tabMap.get(id);
          if (t) t.groupId = gid;
        }
        return gid;
      },
      ungroup: async () => {},
      sendMessage: async () => ({ ok: true }),
    },
    tabGroups: {
      get: async (id) => ({ id, windowId: 1, title: "Antigravity" }),
      update: async () => ({}),
    },
    windows: {
      get: async (id) => ({ id, type: "normal", focused: true }),
      getAll: async () => [{ id: 1, type: "normal", focused: true }],
      getLastFocused: async () => ({ id: 1, type: "normal", focused: true }),
    },
    action: {
      setBadgeText: () => {},
      setBadgeBackgroundColor: () => {},
    },
    notifications: { create: () => {} },
    alarms: { create: () => {}, clear: () => {} },
  };
  try {
    return await fn({
      triggerConnect: (port) => {
        for (const cb of connectListeners) cb(port);
      },
      tabMap,
      localStore,
    });
  } finally {
    globalThis.chrome = prevChrome;
  }
}

function makeSwCtx({ hubSendReturn = true } = {}) {
  const state = createSwState();
  state.bootstrapReady = Promise.resolve();
  const policy = new ExtensionPolicy();
  const sentToHub = [];
  const hub = {
    authenticated: true,
    token: "tok",
    hubUrl: "http://127.0.0.1:8765",
    status: { state: "connected" },
    send(msg) {
      sentToHub.push(msg);
      return typeof hubSendReturn === "function" ? hubSendReturn(msg) : hubSendReturn;
    },
  };
  const cdp = {
    attachedTabs: new Set(),
    detachAll: async () => {},
  };
  const ctx = {
    state,
    policy,
    cdp,
    hub,
    modeMemory: {
      onControlRejected: () => ({}),
      onPolicyState: () => ({}),
      noteUserChange: () => {},
    },
    toolRunner: {
      abortInFlightTools: () => {},
      getInFlightCount: () => 0,
    },
  };
  return { ctx, state, policy, hub, sentToHub };
}

function makeTurnEventsHarness() {
  const st = createSidepanelState();
  const notices = [];
  const srAnnouncements = [];
  const renderedMessages = [];
  const appendedMessages = [];
  const attachedImages = [];
  const clearedChats = [];
  let finalizeCount = 0;
  let resetBuffersCount = 0;
  let clearApprovalsCount = 0;
  let voiceResetCalls = 0;
  let restoreRewindResult = false;
  let removeOptimisticCalls = 0;

  const els = {
    turnState: makeFakeElement("span"),
    stopBtn: makeFakeElement("button"),
    cancelTurnBtn: makeFakeElement("button"),
    sendBtn: makeFakeElement("button"),
    promptInput: makeFakeElement("textarea"),
    recBadge: makeFakeElement("span"),
    policyFeedback: makeFakeElement("span"),
  };
  const chat = {
    finalizeActiveSteps: () => {
      finalizeCount += 1;
    },
    resetActiveTurnBuffers: () => {
      resetBuffersCount += 1;
    },
    hasActiveStream: () => false,
    getActiveStreamRaw: () => "",
    flushStreamMarkdown: () => {},
    clearMessageCanvas: () => {
      renderedMessages.length = 0;
    },
    showEmptyState: () => {},
    renderSavedTranscript: (msgs) => {
      renderedMessages.length = 0;
      renderedMessages.push(...msgs);
    },
    appendMessage: (role, text) => {
      appendedMessages.push({ role, text });
    },
    clearRewindSnapshot: () => {},
    clearOptimisticUserMessage: () => {},
    restoreLastRewind: () => restoreRewindResult,
    removeLastOptimisticUserMessage: () => {
      removeOptimisticCalls += 1;
      return true;
    },
    beginThinkingTurn: () => {},
    getRenderedMessageCount: () => renderedMessages.length,
    getLastUserPromptText: () => "",
    setLastUserPromptText: () => {},
    appendScreenshotPreview: () => {},
  };
  const voice = {
    listening: false,
    transcribing: false,
    isListening: () => voice.listening,
    isTranscribing: () => voice.transcribing,
    hasPendingVoice: () => false,
    isDownloadingModel: () => false,
    resetVoiceState: () => {
      voiceResetCalls += 1;
      voice.listening = false;
      voice.transcribing = false;
    },
    handleVoiceTranscript: () => {},
    handleVoiceModelStatus: () => {},
  };

  const turnEvents = createTurnEventsController({
    els,
    st,
    chat,
    voice,
    sendToBg: () => {},
    showTransientNotice: (msg) => notices.push(msg),
    announceScreenReader: (msg) => srAnnouncements.push(msg),
    clearAllApprovalCards: () => {
      clearApprovalsCount += 1;
    },
    clearApprovalCardsForChat: (cid) => clearedChats.push(cid),
    renderHistoryView: () => {},
    switchView: () => {},
    autoGrowTextarea: () => {},
    attachImageBase64: (...args) => attachedImages.push(args),
    renderPlanFn: () => {},
    populateModelsFn: () => ({ missing: false, selected: "" }),
    syncStatusLineFn: () => {},
  });

  return {
    st,
    els,
    chat,
    voice,
    turnEvents,
    notices,
    srAnnouncements,
    renderedMessages,
    appendedMessages,
    attachedImages,
    clearedChats,
    getCounts: () => ({ finalizeCount, resetBuffersCount, clearApprovalsCount, voiceResetCalls, removeOptimisticCalls }),
    setRestoreRewindResult: (v) => {
      restoreRewindResult = v;
    },
  };
}

// ---------------------------------------------------------------------------
// 1. UI-P1-1: Cross-window workflow replay broadcast scoping + sidepanel guards
// ---------------------------------------------------------------------------

test("UI-P1-1: workflow replay progress, result, and ui_notice stay scoped to initiating session/panel", async () => {
  await withFakeChrome(
    async ({ triggerConnect }) => {
      const { ctx, state } = makeSwCtx();
      registerSidepanelBridge(ctx, {
        performEmergencyStopCleanup: async () => {},
        runWorkflowFn: (c, opts) =>
          runWorkflowWithDeterministicFallback(c, {
            ...opts,
            executeStepFn: async () => ({ ok: true }),
            getTabUrlFn: async () => "https://example.com/",
          }),
      });

      const portA = makeFakePort(101);
      const portB = makeFakePort(102);
      triggerConnect(portA);
      triggerConnect(portB);
      await new Promise((r) => setTimeout(r, 15));

      portA.posted.length = 0;
      portB.posted.length = 0;

      await portA.emitMessage({
        type: "run_workflow_shortcut",
        shortcut: {
          name: "deploy-check",
          steps: [{ kind: "click", label: "Deploy", locators: [{ kind: "css", value: "#go" }] }],
        },
      });

      assert.ok(
        portA.posted.some((m) => m.type === "workflow_replay_progress"),
        "Initiating Panel A receives workflow_replay_progress"
      );
      assert.ok(
        portA.posted.some((m) => m.type === "workflow_replay_result" && m.status === "completed"),
        "Initiating Panel A receives workflow_replay_result"
      );
      assert.ok(
        portA.posted.some((m) => m.type === "ui_notice"),
        "Initiating Panel A receives workflow ui_notice"
      );

      assert.equal(
        portB.posted.some((m) => m.type === "workflow_replay_progress"),
        false,
        "Sibling Panel B must NOT receive Panel A's workflow_replay_progress"
      );
      assert.equal(
        portB.posted.some((m) => m.type === "workflow_replay_result"),
        false,
        "Sibling Panel B must NOT receive Panel A's workflow_replay_result"
      );
      assert.equal(
        portB.posted.some((m) => m.type === "ui_notice"),
        false,
        "Sibling Panel B must NOT receive Panel A's workflow ui_notice"
      );
    },
    {
      tabs: [
        { id: 101, windowId: 1, url: "https://example.com/", title: "Tab A", active: true, groupId: -1 },
        { id: 102, windowId: 1, url: "https://other.example/", title: "Tab B", active: false, groupId: -1 },
      ],
    }
  );
});

test("UI-P1-1: port_events.js guards BOTH workflow_replay_progress and workflow_replay_result by chatId + tabId", () => {
  const h = makeTurnEventsHarness();
  const router = createPortEventRouter({
    els: h.els,
    st: h.st,
    portClient: { getCurrentTabId: () => 202 },
    theme: { applyThemeChoice: () => {} },
    mentionMenu: { setCandidates: () => {} },
    chat: h.chat,
    voice: h.voice,
    approvals: { clearAllApprovalCards: () => {}, clearApprovalCardsForChat: () => {} },
    composer: { applyContextPrefill: () => {} },
    views: { applyRecordingState: () => {}, hydratePolicyView: () => {}, renderHistoryView: () => {} },
    turnEvents: h.turnEvents,
    sendToBg: () => {},
    showTransientNotice: (m) => h.notices.push(m),
    announceScreenReader: (m) => h.srAnnouncements.push(m),
    setStopBanner: () => {},
    onPickStarter: () => {},
  });

  // Panel B is fresh (activeChatId=null) on tab 202; Panel A emits replay events for tab 101 & chat_A
  h.st.activeChatId = null;
  h.st.isTurnRunning = true;
  h.els.turnState.textContent = "Working...";

  router.dispatch({
    type: "workflow_replay_progress",
    workflow: "wfA",
    chat_id: "chat_A",
    tab_id: 101,
    stepIndex: 0,
    totalSteps: 2,
  });
  assert.equal(h.els.turnState.textContent, "Working...", "Foreign chat_id progress ignored when activeChatId is null");

  // Id-less replay result from sibling tab 101 must NOT render in tab 202
  router.dispatch({
    type: "workflow_replay_result",
    workflow: "wfA",
    chat_id: null,
    tab_id: 101,
    status: "completed",
    notice: "Done on tab 101",
  });
  assert.equal(h.appendedMessages.length, 0, "Foreign tab_id workflow_replay_result must not append to Panel B");
  assert.equal(h.st.isTurnRunning, true, "Foreign tab_id workflow_replay_result must not unlock Panel B");

  // Foreign chat_id replay result (even on null activeChatId) must NOT render in Panel B
  router.dispatch({
    type: "workflow_replay_result",
    workflow: "wfA",
    chat_id: "chat_A",
    tab_id: 202,
    status: "completed",
    notice: "Done on chat_A",
  });
  assert.equal(h.appendedMessages.length, 0, "Foreign chat_id workflow_replay_result ignored when activeChatId is null");

  // Matching tab_id with null chat_id renders cleanly
  router.dispatch({
    type: "workflow_replay_result",
    workflow: "wfB",
    chat_id: null,
    tab_id: 202,
    status: "completed",
    notice: "Done on tab 202",
  });
  assert.equal(h.appendedMessages.length, 1);
  assert.equal(h.appendedMessages[0].text, "Done on tab 202");
  assert.equal(h.st.isTurnRunning, false);
});

// ---------------------------------------------------------------------------
// 2. UI-P1-2: Isolated / watcher runs forwarded with isolated flag & filtered in sidepanel
// ---------------------------------------------------------------------------

test("UI-P1-2: auth_ok forwards isolated flag and applyAuthRunningTurns filters isolated & wrun_* runs", async () => {
  await withFakeChrome(async () => {
    const { ctx, state } = makeSwCtx();
    const port = makeFakePort(301);
    state.sidepanelPorts.add(port);

    beginBackgroundRun(state, {
      runId: "srun_iso_1",
      taskId: "t_iso",
      name: "Nightly Audit",
      kind: "scheduled",
      isolated: true,
      tabId: 501,
    });
    beginBackgroundRun(state, {
      runId: "wrun_watch_1",
      taskId: "w_1",
      name: "Price Watcher",
      kind: "watcher",
      isolated: false,
      tabId: 502,
    });
    upsertActiveTurn(state, {
      turnId: "turn_iso",
      chatId: "chat_iso",
      scheduledRunId: "srun_iso_1",
      scheduledTaskName: "Nightly Audit",
      tabId: 501,
    });
    upsertActiveTurn(state, {
      turnId: "turn_w",
      chatId: "chat_w",
      scheduledRunId: "wrun_watch_1",
      scheduledTaskName: "Price Watcher",
      tabId: 502,
    });

    handleAuthOk(ctx, {
      type: "auth_ok",
      policy_mode: "balanced",
      allow_evaluate_js: false,
      max_concurrent_turns: 2,
    });

    const authMsg = port.posted.find((m) => m.type === "auth_ok");
    assert.ok(authMsg && Array.isArray(authMsg.running_turns));
    const isoEntry = authMsg.running_turns.find((t) => t.scheduled_run_id === "srun_iso_1");
    const watcherEntry = authMsg.running_turns.find((t) => t.scheduled_run_id === "wrun_watch_1");
    assert.equal(isoEntry?.isolated, true, "Isolated scheduled run forwarded with isolated: true");
    assert.equal(watcherEntry?.isolated, true, "Watcher wrun_* run forwarded with isolated: true");

    // Unrelated sidepanel must NOT lock or show otherTabTurnRunning / backgroundTurnName
    const h = makeTurnEventsHarness();
    h.st.activeChatId = "chat_user_own";
    h.turnEvents.applyAuthRunningTurns({
      max_concurrent_turns: 2,
      running_turns: [
        { chat_id: "chat_iso", scheduled_task: "Nightly Audit", scheduled_run_id: "srun_iso_1", isolated: true },
        { chat_id: "chat_w", scheduled_task: "Price Watcher", scheduled_run_id: "wrun_watch_1", isolated: false },
      ],
    });
    assert.equal(h.st.isTurnRunning, false, "Isolated + wrun_* runs must NOT lock unrelated panel");
    assert.equal(h.st.backgroundTurnName, null);
    assert.equal(h.st.otherTabTurnRunning, false);

    // If user explicitly opens the isolated chat itself, it still reflects running state
    h.st.activeChatId = "chat_iso";
    h.turnEvents.applyAuthRunningTurns({
      max_concurrent_turns: 2,
      running_turns: [
        { chat_id: "chat_iso", scheduled_task: "Nightly Audit", scheduled_run_id: "srun_iso_1", isolated: true },
      ],
    });
    assert.equal(h.st.isTurnRunning, true, "Explicitly viewing the isolated chat still shows it running");
    assert.equal(h.st.currentTurnChatId, "chat_iso");
  });
});

// ---------------------------------------------------------------------------
// 3. UI-P1-3: Stale st.otherTabTurnRunning cleared on delete/clear & composer start
// ---------------------------------------------------------------------------

test("UI-P1-3: chat_cleared, chat_deleted, views.onDeleteChat, and composer reset stale otherTabTurnRunning", () => {
  // 3a. turn_events: chat_cleared & chat_deleted
  const h = makeTurnEventsHarness();
  h.st.otherTabTurnRunning = true;
  h.st.currentTurnChatId = "chat_other";
  h.st.isTurnRunning = true;
  h.turnEvents.handlers.chat_cleared({ chatId: "chat_local", turnRunning: false });
  assert.equal(h.st.otherTabTurnRunning, false, "chat_cleared clears stale otherTabTurnRunning");
  assert.equal(h.st.isTurnRunning, false);

  // Deleting the tracked other-tab chat via chat_deleted unlocks this panel
  h.st.activeChatId = "chat_local";
  h.st.otherTabTurnRunning = true;
  h.st.currentTurnChatId = "chat_other";
  h.st.isTurnRunning = true;
  h.turnEvents.handlers.chat_deleted({ chatId: "chat_other" });
  assert.equal(h.st.otherTabTurnRunning, false, "chat_deleted of tracked other-tab chat clears otherTabTurnRunning");
  assert.equal(h.st.currentTurnChatId, null);
  assert.equal(h.st.isTurnRunning, false);

  // Deleting an unrelated active chat while another tab is running keeps otherTabTurnRunning consistent (not half-cleared)
  h.st.activeChatId = "chat_local";
  h.st.otherTabTurnRunning = true;
  h.st.currentTurnChatId = "chat_other_2";
  h.st.isTurnRunning = true;
  h.turnEvents.handlers.chat_deleted({ chatId: "chat_local" });
  assert.equal(h.st.otherTabTurnRunning, true);
  assert.equal(h.st.currentTurnChatId, "chat_other_2");
  assert.equal(h.st.isTurnRunning, true);

  // 3b. composer: resets stale otherTabTurnRunning & backgroundTurnName right before setRunningState(true)
  withFakeDocument(() => {
    const st = createSidepanelState();
    st.hubConnected = true;
    st.activeChatId = "chat_mine";
    st.otherTabTurnRunning = true;
    st.backgroundTurnName = "Stale Task";
    let stateWhenSetRunning = null;
    const els = {
      promptInput: makeFakeElement("textarea"),
      modelSelect: makeFakeElement("select"),
      chatForm: makeFakeElement("form"),
      attachMenu: makeFakeElement("div"),
      attachBtn: makeFakeElement("button"),
      contextChipsBar: makeFakeElement("div"),
      attachedImgPreview: makeFakeElement("div"),
      attachedImgThumb: makeFakeElement("img"),
      attachedImgName: makeFakeElement("span"),
      attachedImgRemove: makeFakeElement("button"),
      attachScreenshotBtn: makeFakeElement("button"),
      attachSelectionBtn: makeFakeElement("button"),
      attachPageBtn: makeFakeElement("button"),
      attachElementBtn: makeFakeElement("button"),
      attachRegionBtn: makeFakeElement("button"),
      attachFileBtn: makeFakeElement("button"),
      attachFileInput: makeFakeElement("input"),
      templateVarModal: makeFakeElement("div"),
      templateVarForm: makeFakeElement("form"),
      templateVarFields: makeFakeElement("div"),
      templateVarTitle: makeFakeElement("div"),
      templateVarCancel: makeFakeElement("button"),
    };
    const composer = createComposerController({
      els,
      st,
      chat: {
        setLastUserPromptText: () => {},
        pinAutoScroll: () => {},
        appendMessage: () => {},
        scrollToBottom: () => {},
        resetActiveTurnBuffers: () => {},
        beginThinkingTurn: () => {},
        restoreLastRewind: () => {},
      },
      slashMenu: { expandShortcut: (s) => s, close: () => {}, isOpen: () => false, render: () => {} },
      mentionMenu: { close: () => {}, isOpen: () => false, render: () => {} },
      voice: { isListening: () => false, requestSubmitAfterVoice: () => {} },
      sendToBg: () => {},
      showTransientNotice: () => {},
      setRunningState: (running) => {
        stateWhenSetRunning = {
          running,
          otherTabTurnRunning: st.otherTabTurnRunning,
          backgroundTurnName: st.backgroundTurnName,
        };
      },
      setTurnStateText: () => {},
      autoGrowTextarea: () => {},
    });

    composer.submitEditedPrompt(0, "Edited prompt");
    assert.deepEqual(
      stateWhenSetRunning,
      { running: true, otherTabTurnRunning: false, backgroundTurnName: null },
      "submitEditedPrompt clears stale otherTabTurnRunning & backgroundTurnName before setRunningState(true)"
    );
  });

  // 3c. views.js onDeleteChat: clears otherTabTurnRunning when tracked other-tab chat is deleted
  withFakeDocument(() => {
    const st = createSidepanelState();
    st.activeChatId = "chat_local";
    st.otherTabTurnRunning = true;
    st.currentTurnChatId = "chat_other_run";
    st.isTurnRunning = true;
    st.chatHistoryList = [
      { id: "chat_local", title: "Local", updatedAt: 2, messageCount: 2 },
      { id: "chat_other_run", title: "Other", updatedAt: 1, messageCount: 2 },
    ];
    let runningStateCalls = [];
    const els = {
      historyList: makeFakeElement("div"),
      historySearchInput: makeFakeElement("input"),
      planBox: makeFakeElement("div"),
      planList: makeFakeElement("div"),
      planProgress: makeFakeElement("span"),
    };
    const views = createViewsController({
      els,
      st,
      chat: { clearMessageCanvas: () => {}, showEmptyState: () => {} },
      sendToBg: () => {},
      controlSender: { send: () => {} },
      showTransientNotice: () => {},
      setTurnStateText: () => {},
      setRunningState: (r) => {
        st.isTurnRunning = r;
        runningStateCalls.push(r);
      },
      syncStopButtonVisibility: () => {},
      clearApprovalCardsForChat: () => {},
      closeAttachMenu: () => {},
      onLoadChat: () => {},
      onPickStarter: () => {},
    });
    views.renderHistoryView();
    // Find all buttons with aria-label starting with "Delete "
    const findButtons = (root, out = []) => {
      for (const c of root.children || []) {
        if (c.tagName === "BUTTON" && String(c.getAttribute?.("aria-label") || "").startsWith("Delete ")) {
          out.push(c);
        }
        findButtons(c, out);
      }
      return out;
    };
    const deleteBtns = findButtons(els.historyList);
    assert.ok(deleteBtns.length >= 2, "History list rendered delete buttons");
    const otherBtn = deleteBtns.find((b) => b.getAttribute("aria-label") === "Delete Other");
    assert.ok(otherBtn, "Delete button for Other chat found");
    otherBtn.click();
    assert.equal(st.otherTabTurnRunning, false, "views onDeleteChat clears otherTabTurnRunning for deleted other-tab chat");
    assert.equal(st.currentTurnChatId, null);
    assert.equal(st.isTurnRunning, false);
    assert.deepEqual(runningStateCalls, [false]);
  });
});

// ---------------------------------------------------------------------------
// 4. UI-P1-4: Disconnect perChatStreams cleanup + Emergency Stop full cleanup & broadcast
// ---------------------------------------------------------------------------

test("UI-P1-4: resetLiveTurnOnDisconnect & emergency_stop_ack clear perChatStreams, buffers, voice; SW aborts replays & broadcasts ack", async () => {
  // 4a. resetLiveTurnOnDisconnect clears perChatStreams even when panel itself is idle
  const h = makeTurnEventsHarness();
  h.st.isTurnRunning = false;
  h.st.perChatStreams.set("chat_bg", { running: true, streamRaw: "partial..." });
  h.turnEvents.resetLiveTurnOnDisconnect("disconnected");
  assert.equal(h.st.perChatStreams.size, 0, "resetLiveTurnOnDisconnect must clear st.perChatStreams");

  // 4b. port_events emergency_stop_ack clears perChatStreams, finalizes steps, resets buffers, and resets active voice
  h.st.perChatStreams.set("chat_1", { running: true, streamRaw: "hello" });
  h.voice.listening = true;
  const router = createPortEventRouter({
    els: h.els,
    st: h.st,
    portClient: { getCurrentTabId: () => 10 },
    theme: { applyThemeChoice: () => {} },
    mentionMenu: { setCandidates: () => {} },
    chat: h.chat,
    voice: h.voice,
    approvals: { clearAllApprovalCards: () => {} },
    composer: { applyContextPrefill: () => {} },
    views: { applyRecordingState: () => {}, hydratePolicyView: () => {} },
    turnEvents: h.turnEvents,
    sendToBg: () => {},
    showTransientNotice: () => {},
    announceScreenReader: () => {},
    setStopBanner: () => {},
    onPickStarter: () => {},
  });
  const before = h.getCounts();
  router.dispatch({ type: "emergency_stop_ack" });
  const after = h.getCounts();
  assert.equal(h.st.perChatStreams.size, 0, "emergency_stop_ack clears perChatStreams");
  assert.equal(after.finalizeCount, before.finalizeCount + 1, "emergency_stop_ack finalizes active steps");
  assert.equal(after.resetBuffersCount, before.resetBuffersCount + 1, "emergency_stop_ack resets active turn buffers");
  assert.equal(after.voiceResetCalls, before.voiceResetCalls + 1, "emergency_stop_ack resets active voice dictation");

  // 4c. sw_lifecycle performEmergencyStopCleanup aborts running workflow replays, and
  // control_commands handleEmergencyStop broadcasts emergency_stop_ack to ALL sidepanel ports (including peers!)
  await withFakeChrome(
    async ({ triggerConnect }) => {
      const { ctx, state } = makeSwCtx();
      const lifecycle = createSwLifecycle(ctx);
      registerSidepanelBridge(ctx, {
        performEmergencyStopCleanup: lifecycle.ui.performEmergencyStopCleanup,
      });

      const portA = makeFakePort(401);
      const portB = makeFakePort(402);
      triggerConnect(portA);
      triggerConnect(portB);
      await new Promise((r) => setTimeout(r, 15));

      // Simulate an active workflow replay AbortController in state
      state.workflowReplayAbortControllers = new Set();
      const replayAc1 = new AbortController();
      state.workflowReplayAbortControllers.add(replayAc1);

      // Direct performEmergencyStopCleanup (e.g. keyboard shortcut or Hub-triggered) aborts replays
      await lifecycle.ui.performEmergencyStopCleanup();
      assert.equal(replayAc1.signal.aborted, true, "performEmergencyStopCleanup aborts running workflow replays");

      // Sidepanel-triggered emergency_stop from Port A broadcasts emergency_stop_ack to peer Port B too!
      const replayAc2 = new AbortController();
      state.workflowReplayAbortControllers.add(replayAc2);
      portA.posted.length = 0;
      portB.posted.length = 0;
      await portA.emitMessage({ type: "emergency_stop" });
      assert.equal(replayAc2.signal.aborted, true);
      assert.ok(
        portA.posted.some((m) => m.type === "emergency_stop_ack"),
        "Initiating Port A receives emergency_stop_ack"
      );
      assert.ok(
        portB.posted.some((m) => m.type === "emergency_stop_ack"),
        "Peer Port B ALSO receives emergency_stop_ack on emergency_stop"
      );
    },
    {
      tabs: [
        { id: 401, windowId: 1, url: "https://a.example/", title: "A", active: true, groupId: -1 },
        { id: 402, windowId: 1, url: "https://b.example/", title: "B", active: false, groupId: -1 },
      ],
    }
  );
});

// ---------------------------------------------------------------------------
// 5. UI-P2-5: PANEL_ROUTES null-prototype + hasOwnProperty guard
// ---------------------------------------------------------------------------

test("UI-P2-5: PANEL_ROUTES has null prototype and rejects Object.prototype keys cleanly", async () => {
  assert.equal(Object.getPrototypeOf(PANEL_ROUTES), null, "PANEL_ROUTES must have null prototype");
  assert.equal(PANEL_ROUTES["constructor"], undefined);
  assert.equal(PANEL_ROUTES["toString"], undefined);
  assert.equal(PANEL_ROUTES["__proto__"], undefined);

  const { ctx } = makeSwCtx();
  const port = makeFakePort(501);
  const pctx = { port, safePost: (m) => port.postMessage(m) };

  const prevWarn = console.warn;
  console.warn = () => {};
  try {
    for (const badType of ["constructor", "toString", "valueOf", "hasOwnProperty", "__proto__"]) {
      const ok = await dispatchPanelMessage(ctx, pctx, { type: badType });
      assert.equal(ok, false, `Prototype property "${badType}" must be rejected without throwing`);
    }
  } finally {
    console.warn = prevWarn;
  }
  assert.equal(port.posted.length, 0, "Rejected prototype message types must not post ui_error");
});

// ---------------------------------------------------------------------------
// 6. UI-P2-6: control_rejected(policy_update) emits policy_update_failed (not policy_state)
// ---------------------------------------------------------------------------

test("UI-P2-6: control_rejected for policy_update emits policy_update_failed and sidepanel displays rejection error", async () => {
  await withFakeChrome(async () => {
    const { ctx, state, policy } = makeSwCtx();
    const port = makeFakePort(601);
    state.sidepanelPorts.add(port);
    state.prevLocalAllowEvaluateJs = false;
    state.localAllowEvaluateJs = true;
    policy.allowEvaluateJs = true;

    handleControlRejected(ctx, {
      type: "error",
      code: "control_rejected",
      rejected_type: "policy_update",
      error: "invalid control signature",
      policy: { mode: "strict", allow_evaluate_js: false, denied_domains: [], sensitive_domains: [], allowed_domains: [] },
    });

    assert.equal(
      port.posted.some((m) => m.type === "policy_state"),
      false,
      "Rejected policy_update must NOT emit policy_state"
    );
    const failedMsg = port.posted.find((m) => m.type === "policy_update_failed");
    assert.ok(failedMsg, "Rejected policy_update must emit policy_update_failed");
    assert.equal(failedMsg.policy?.mode, "strict");
    assert.match(failedMsg.error, /invalid control signature/i);

    // Verify sidepanel handler updates pendingPolicyFeedback with error (not successText) and rehydrates policy
    const h = makeTurnEventsHarness();
    const feedbackEl = makeFakeElement("span");
    h.st.pendingPolicyFeedback = { el: feedbackEl, successText: "Saved!" };
    let hydratedPolicy = null;
    const router = createPortEventRouter({
      els: h.els,
      st: h.st,
      portClient: { getCurrentTabId: () => 601 },
      theme: { applyThemeChoice: () => {} },
      mentionMenu: { setCandidates: () => {} },
      chat: h.chat,
      voice: h.voice,
      approvals: { clearAllApprovalCards: () => {} },
      composer: { applyContextPrefill: () => {} },
      views: {
        applyRecordingState: () => {},
        hydratePolicyView: (p) => {
          hydratedPolicy = p;
        },
      },
      turnEvents: h.turnEvents,
      sendToBg: () => {},
      showTransientNotice: () => {},
      announceScreenReader: () => {},
      setStopBanner: () => {},
      onPickStarter: () => {},
    });
    router.dispatch(failedMsg);
    assert.equal(hydratedPolicy?.mode, "strict");
    assert.notEqual(feedbackEl.textContent, "Saved!");
    assert.match(feedbackEl.textContent, /invalid control signature/i);
  });
});

// ---------------------------------------------------------------------------
// 7. UI-P2-7: Local chat_send_rejected rolls back ONLY uncommitted optimistic user bubble
// ---------------------------------------------------------------------------

test("UI-P2-7: local chat_send_rejected emits refresh rollback and removes ONLY uncommitted optimistic bubble", async () => {
  // 7a. SW side: disconnected hub.send emits chat_send_rejected + chat_loaded { refresh: true }
  await withFakeChrome(
    async ({ triggerConnect }) => {
      const { ctx, state } = makeSwCtx({ hubSendReturn: false });
      state.chatHistory = [
        {
          id: "chat_prev",
          title: "Prev",
          conversationId: "conv_prev",
          messages: [{ role: "user", text: "Committed Q" }, { role: "assistant", text: "Committed A" }],
        },
      ];
      registerSidepanelBridge(ctx, { performEmergencyStopCleanup: async () => {} });

      const port = makeFakePort(701);
      triggerConnect(port);
      await new Promise((r) => setTimeout(r, 15));
      const sk = state.portSessionKeys.get(port);
      setSessionChatBinding(state, sk, { chatId: "chat_prev", conversationId: "conv_prev" });

      port.posted.length = 0;
      await port.emitMessage({ type: "chat_send", prompt: "Offline Q", chat_id: "chat_prev", new_conversation: false });
      const rej = port.posted.find((m) => m.type === "chat_send_rejected");
      const refresh = port.posted.find((m) => m.type === "chat_loaded" && m.refresh === true);
      assert.ok(rej, "Local offline failure emits chat_send_rejected");
      assert.equal(rej.rollbackOptimistic, true);
      assert.ok(refresh, "Local offline failure emits chat_loaded { refresh: true }");
      assert.equal(refresh.chat.id, "chat_prev");
      assert.equal(refresh.chat.messages.length, 2, "Refresh preserves committed messages without rejected prompt");
    },
    { tabs: [{ id: 701, windowId: 1, url: "https://a.example/", title: "A", active: true, groupId: -1 }] }
  );

  // 7b. Sidepanel side: real chat_renderer rolls back optimistic user bubble cleanly without eating committed msgs
  withFakeDocument(() => {
    const messagesEl = makeFakeElement("div");
    const emptyStateEl = makeFakeElement("div");
    messagesEl.appendChild(emptyStateEl);
    const els = {
      messages: messagesEl,
      emptyState: emptyStateEl,
      jumpBottomBtn: makeFakeElement("button"),
      turnState: makeFakeElement("span"),
      stopBtn: makeFakeElement("button"),
      cancelTurnBtn: makeFakeElement("button"),
      sendBtn: makeFakeElement("button"),
      promptInput: makeFakeElement("textarea"),
    };
    const st = createSidepanelState();
    const chat = createChatRenderer({
      els,
      openLightbox: () => {},
      onRetryPrompt: () => {},
      onEditPrompt: () => {},
      onShowEmptyState: () => {},
      getIsTurnRunning: () => st.isTurnRunning,
    });
    const turnEvents = createTurnEventsController({
      els,
      st,
      chat,
      voice: { isListening: () => false, isTranscribing: () => false, hasPendingVoice: () => false },
      sendToBg: () => {},
      showTransientNotice: () => {},
      announceScreenReader: () => {},
      clearAllApprovalCards: () => {},
      clearApprovalCardsForChat: () => {},
      renderHistoryView: () => {},
      switchView: () => {},
      autoGrowTextarea: () => {},
      attachImageBase64: () => {},
      renderPlanFn: () => {},
      populateModelsFn: () => ({ missing: false, selected: "" }),
      syncStatusLineFn: () => {},
    });

    // Committed history: 1 user + 1 assistant
    chat.appendMessage("user", "Earlier committed question");
    chat.appendMessage("assistant", "Earlier committed answer");
    assert.equal(chat.getRenderedMessageCount(), 2);

    // User sends optimistic message that gets locally rejected
    chat.appendMessage("user", "Will be rejected", { optimistic: true });
    chat.beginThinkingTurn("Thinking...");
    assert.equal(chat.getRenderedMessageCount(), 3);

    turnEvents.handlers.chat_send_rejected({
      type: "chat_send_rejected",
      restorePrompt: "Will be rejected",
      error: "Not connected to Local Hub.",
    });
    assert.equal(chat.getRenderedMessageCount(), 2, "Optimistic bubble removed; 2 committed messages remain");
    assert.equal(els.promptInput.value, "Will be rejected", "Prompt restored to composer");

    // A second spurious chat_send_rejected MUST NOT eat the earlier committed user message!
    turnEvents.handlers.chat_send_rejected({
      type: "chat_send_rejected",
      error: "Late duplicate rejection",
    });
    assert.equal(chat.getRenderedMessageCount(), 2, "Committed messages must NEVER be eaten");

    // Once chat_started arrives for a new optimistic send, a late rejection must NOT remove it
    chat.appendMessage("user", "Accepted turn", { optimistic: true });
    assert.equal(chat.getRenderedMessageCount(), 3);
    turnEvents.handlers.chat_started({ type: "chat_started", chat_id: "chat_ok" });
    turnEvents.handlers.chat_send_rejected({ type: "chat_send_rejected", error: "Unrelated" });
    assert.equal(chat.getRenderedMessageCount(), 3, "Committed turn after chat_started is never removed");
  });
});

// ---------------------------------------------------------------------------
// 8. UI-P3-8: tab_screenshot_attached canceled path short-circuits cleanly
// ---------------------------------------------------------------------------

test("UI-P3-8: tab_screenshot_attached short-circuits cleanly when msg.canceled is true", () => {
  const h = makeTurnEventsHarness();
  h.st.isTurnRunning = false;
  h.turnEvents.handlers.tab_screenshot_attached({
    type: "tab_screenshot_attached",
    ok: false,
    canceled: true,
  });
  assert.equal(h.attachedImages.length, 0, "Canceled capture must not attach an image");
  assert.equal(h.appendedMessages.length, 0, "Canceled capture must not append an error system message");
  assert.equal(h.notices[h.notices.length - 1], "Capture canceled.");
});

// ---------------------------------------------------------------------------
// 9. FABLE F-1 & F-4 direct unit checks on resolveEventTurn + handleChatCancelIgnored
// ---------------------------------------------------------------------------

test("FABLE F-1 & F-4: resolveEventTurn never hijacks sibling primary turn on client_send_id; id-less cancel_ignored preserves active turns", () => {
  const { ctx, state } = makeSwCtx();
  const portA = makeFakePort(801);
  const portB = makeFakePort(802);
  state.sidepanelPorts.add(portA);
  state.sidepanelPorts.add(portB);
  state.portSessionKeys.set(portA, "sess_A");
  state.portSessionKeys.set(portB, "sess_B");

  // Sibling primary turn in Panel A
  upsertActiveTurn(state, { turnId: "turn_A", chatId: "chat_A", sessionKey: "sess_A", tabId: 801 });
  // Pre-start pending send + optimistic turn in Panel B
  beginPendingSend(state, {
    clientSendId: "send_B_unit",
    port: portB,
    sessionKey: "sess_B",
    prompt: "B pre-start",
    chatId: null,
    createdOptimisticTurn: true,
    optimisticTurnSessionKey: "sess_B",
  });
  upsertActiveTurn(state, { chatId: null, sessionKey: "sess_B", tabId: 802 });

  const resolved = resolveEventTurn(state, { type: "chat_canceled", client_send_id: "send_B_unit" });
  assert.equal(resolved.turnSessionKey, "sess_B", "resolveEventTurn scopes to Panel B's sessionKey");
  assert.equal(resolved.targetChatId, null, "resolveEventTurn must NOT pick up sibling chat_A");
  assert.notEqual(resolved.existingTurn?.turnId, "turn_A", "resolveEventTurn must NOT grab sibling primary turn_A");

  // Id-less chat_canceled resolves ONLY Panel B
  handleChatCanceled(ctx, { type: "chat_canceled", client_send_id: "send_B_unit" });
  assert.equal(getTurnRegistry(state).count(), 1);
  assert.equal(getTurnRegistry(state).find({ chatId: "chat_A" })?.turnId, "turn_A");
  assert.equal(hasPendingSend(state, "send_B_unit"), false);

  // F-4: id-less chat_cancel_ignored(turn_running: false) leaves turn_A intact
  handleChatCancelIgnored(ctx, { type: "chat_cancel_ignored", turn_running: false });
  assert.equal(getTurnRegistry(state).count(), 1, "F-4: id-less chat_cancel_ignored must NOT wipe active turns");
  assert.equal(getTurnRegistry(state).find({ chatId: "chat_A" })?.turnId, "turn_A");
});

// ---------------------------------------------------------------------------
// 10. HUB-P3-1: 100% protocol.ts live wire coverage parity
// ---------------------------------------------------------------------------

test("HUB-P3-1: extension/src/shared/protocol.ts covers 100% of live Hub<->Ext and Panel<->Worker wire message types", () => {
  const protoSrc = readFileSync(new URL("../extension/src/shared/protocol.ts", import.meta.url), "utf8");
  const extractTypes = (unionName) => {
    const m = protoSrc.match(new RegExp(`export type ${unionName}\\s*=\\s*([\\s\\S]*?);\\n\\n`));
    assert.ok(m, `Union ${unionName} must exist in protocol.ts`);
    return new Set([...m[1].matchAll(/readonly type:\s*"([a-z0-9_]+)"/g)].map((x) => x[1]));
  };

  const extToHub = extractTypes("ExtToHubMsg");
  const hubToExt = extractTypes("HubToExtMsg");
  const portToBg = extractTypes("PortToBgMsg");
  const bgToPort = extractTypes("BgToPortMsg");

  // Ext -> Hub parity against hub/ws_routes/__init__.py
  const routesPy = readFileSync(new URL("../hub/ws_routes/__init__.py", import.meta.url), "utf8");
  const hubRoutes = new Set([...routesPy.matchAll(/^\s+"([a-z0-9_]+)":\s*WsRoute\(/gm)].map((x) => x[1]));
  hubRoutes.add("auth_response");
  assert.deepEqual(
    [...hubRoutes].filter((t) => !extToHub.has(t)).sort(),
    [],
    "All live Ext->Hub routes must exist in ExtToHubMsg"
  );

  // Hub -> Ext parity against HUB_ROUTES
  assert.deepEqual(
    Object.keys(HUB_ROUTES).filter((t) => !hubToExt.has(t)).sort(),
    [],
    "All live HUB_ROUTES types must exist in HubToExtMsg"
  );

  // Panel -> Worker parity against PANEL_ROUTES
  assert.deepEqual(
    Object.keys(PANEL_ROUTES).filter((t) => !portToBg.has(t)).sort(),
    [],
    "All live PANEL_ROUTES types must exist in PortToBgMsg"
  );

  // Worker -> Panel parity against PORT_EVENT_TYPES + TURN_EVENT_TYPES
  const allPortEvents = new Set([...PORT_EVENT_TYPES, ...TURN_EVENT_TYPES]);
  assert.deepEqual(
    [...allPortEvents].filter((t) => !bgToPort.has(t)).sort(),
    [],
    "All live PORT_EVENT_TYPES must exist in BgToPortMsg"
  );
});
