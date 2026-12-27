// Module 7 Invariant & Behavioral Tests:
// Side Panel modularization (extension/sidepanel.js -> extension/ui/sidepanel/*.js).
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { createApprovalsController } from "../extension/ui/sidepanel/approvals.js";
import { PORT_EVENT_TYPES, createPortEventRouter } from "../extension/ui/sidepanel/port_events.js";
import {
  createSidepanelState,
  isStreamForActiveView,
  saveActiveChatStreamState,
} from "../extension/ui/sidepanel/state.js";
import { TURN_EVENT_TYPES, createTurnEventsController } from "../extension/ui/sidepanel/turn_events.js";

function walkJsFiles(dirUrl, prefix = "") {
  const out = [];
  for (const entry of readdirSync(fileURLToPath(dirUrl), { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (entry.name === "dist" || entry.name === "node_modules") continue;
      out.push(...walkJsFiles(new URL(`${entry.name}/`, dirUrl), `${prefix}${entry.name}/`));
    } else if (entry.name.endsWith(".js")) {
      out.push({ rel: `${prefix}${entry.name}`, url: new URL(entry.name, dirUrl) });
    }
  }
  return out;
}

/**
 * Strip JS comments and string/template literals while preserving line count.
 */
function stripCommentsAndStrings(src) {
  let out = "";
  let i = 0;
  const n = src.length;
  let lastNonWs = "";
  const templateBraceDepths = [];
  const canStartRegex = (prev) => !prev || "=([,:!&|?{};\n+-*~^%<>".includes(prev);

  while (i < n) {
    const ch = src[i];
    const next = src[i + 1];
    if (ch === "/" && next === "/") {
      while (i < n && src[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < n && !(src[i] === "*" && src[i + 1] === "/")) {
        if (src[i] === "\n") out += "\n";
        i += 1;
      }
      i += 2;
      continue;
    }
    if (ch === "/" && canStartRegex(lastNonWs)) {
      out += " ";
      i += 1;
      let inClass = false;
      while (i < n && src[i] !== "\n") {
        if (src[i] === "\\") {
          i += 2;
          continue;
        }
        if (src[i] === "[") inClass = true;
        else if (src[i] === "]") inClass = false;
        else if (src[i] === "/" && !inClass) {
          i += 1;
          while (i < n && /[a-z]/i.test(src[i])) i += 1;
          break;
        }
        i += 1;
      }
      lastNonWs = "/";
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      out += " ";
      i += 1;
      while (i < n && src[i] !== quote) {
        if (src[i] === "\\") {
          i += 2;
          continue;
        }
        if (src[i] === "\n") out += "\n";
        i += 1;
      }
      i += 1;
      lastNonWs = quote;
      continue;
    }
    if (ch === "`") {
      out += " ";
      i += 1;
      while (i < n && src[i] !== "`") {
        if (src[i] === "\\") {
          i += 2;
          continue;
        }
        if (src[i] === "$" && src[i + 1] === "{") {
          out += " ";
          i += 2;
          templateBraceDepths.push(1);
          lastNonWs = "{";
          break;
        }
        if (src[i] === "\n") out += "\n";
        i += 1;
      }
      if (templateBraceDepths.length === 0) {
        i += 1;
        lastNonWs = "`";
      }
      continue;
    }
    if (templateBraceDepths.length > 0) {
      if (ch === "{") {
        templateBraceDepths[templateBraceDepths.length - 1] += 1;
      } else if (ch === "}") {
        templateBraceDepths[templateBraceDepths.length - 1] -= 1;
        if (templateBraceDepths[templateBraceDepths.length - 1] === 0) {
          templateBraceDepths.pop();
          out += " ";
          i += 1;
          while (i < n && src[i] !== "`") {
            if (src[i] === "\\") {
              i += 2;
              continue;
            }
            if (src[i] === "$" && src[i + 1] === "{") {
              out += " ";
              i += 2;
              templateBraceDepths.push(1);
              lastNonWs = "{";
              break;
            }
            if (src[i] === "\n") out += "\n";
            i += 1;
          }
          if (i < n && src[i] === "`") {
            i += 1;
            lastNonWs = "`";
          }
          continue;
        }
      }
    }
    out += ch;
    if (!/\s/.test(ch)) lastNonWs = ch;
    else if (ch === "\n") lastNonWs = "\n";
    i += 1;
  }
  return out;
}

function makeFakeClassList(initial = []) {
  const set = new Set(initial);
  return {
    add: (...cls) => cls.forEach((c) => set.add(c)),
    remove: (...cls) => cls.forEach((c) => set.delete(c)),
    contains: (c) => set.has(c),
    toggle: (c, force) => {
      if (force === true) {
        set.add(c);
        return true;
      }
      if (force === false) {
        set.delete(c);
        return false;
      }
      if (set.has(c)) {
        set.delete(c);
        return false;
      }
      set.add(c);
      return true;
    },
  };
}

function makeFakeEl(initialClasses = []) {
  const attrs = new Map();
  return {
    textContent: "",
    value: "",
    title: "",
    disabled: false,
    classList: makeFakeClassList(initialClasses),
    dataset: {},
    style: {},
    setAttribute: (k, v) => attrs.set(k, String(v)),
    getAttribute: (k) => (attrs.has(k) ? attrs.get(k) : null),
    focus: () => {},
    remove: () => {},
  };
}

function createHarness(overrides = {}) {
  const st = createSidepanelState({ isMac: false });
  const els = {
    turnState: makeFakeEl(),
    statusLine: makeFakeEl(["hidden"]),
    statusText: makeFakeEl(),
    stopBtn: makeFakeEl(["hidden"]),
    cancelTurnBtn: makeFakeEl(["hidden"]),
    sendBtn: makeFakeEl(),
    promptInput: makeFakeEl(),
    approvalTray: makeFakeEl(["hidden"]),
    planTray: makeFakeEl(["hidden"]),
    modelSelect: makeFakeEl(),
    pairFeedback: makeFakeEl(),
    recBadge: makeFakeEl(["hidden"]),
    ...overrides.els,
  };

  let streamRaw = "";
  let activeStream = false;
  let lastUserPrompt = "";
  const events = {
    sentToBg: [],
    notices: [],
    announcements: [],
    plans: [],
    messages: [],
    toolSteps: [],
    transcripts: [],
    restoredStreams: [],
    clearedCanvas: 0,
    emptyStates: 0,
    clearedApprovalsAll: 0,
    clearedApprovalsForChat: [],
    flushedStreams: [],
    finalizedSteps: 0,
    resetBuffers: 0,
    voiceResets: [],
    switchedViews: [],
    renderedHistory: 0,
  };

  const chat = {
    getActiveStreamRaw: () => streamRaw,
    setActiveStreamRaw: (v) => {
      streamRaw = String(v);
      activeStream = true;
    },
    hasActiveStream: () => activeStream,
    beginThinkingTurn: () => {
      activeStream = true;
    },
    appendStreamDelta: (delta) => {
      activeStream = true;
      streamRaw += String(delta || "");
    },
    flushStreamMarkdown: (isFinal) => {
      events.flushedStreams.push({ raw: streamRaw, isFinal });
    },
    finalizeActiveSteps: () => {
      events.finalizedSteps += 1;
    },
    resetActiveTurnBuffers: () => {
      activeStream = false;
      streamRaw = "";
      events.resetBuffers += 1;
    },
    restoreStreamBuffer: (raw) => {
      activeStream = true;
      streamRaw = String(raw || "");
      events.restoredStreams.push(streamRaw);
    },
    appendMessage: (role, text, opts) => {
      events.messages.push({ role, text, opts });
    },
    recordToolStep: (step) => {
      events.toolSteps.push(step);
    },
    renderSavedTranscript: (msgs) => {
      events.transcripts.push(msgs);
    },
    clearMessageCanvas: () => {
      events.clearedCanvas += 1;
    },
    showEmptyState: () => {
      events.emptyStates += 1;
    },
    getLastUserPromptText: () => lastUserPrompt,
    setLastUserPromptText: (t) => {
      lastUserPrompt = String(t || "");
    },
    clearRewindSnapshot: () => {},
    restoreLastRewind: () => {},
    getRenderedMessageCount: () => 0,
    appendScreenshotPreview: () => {},
    appendNotice: (n) => events.messages.push({ role: "notice", ...n }),
  };

  const voiceState = {
    listening: false,
    transcribing: false,
    pending: false,
    downloading: false,
  };
  const voice = {
    isListening: () => voiceState.listening,
    isTranscribing: () => voiceState.transcribing,
    hasPendingVoice: () => voiceState.pending,
    isDownloadingModel: () => voiceState.downloading,
    resetVoiceState: (opts) => {
      voiceState.listening = false;
      voiceState.transcribing = false;
      voiceState.pending = false;
      voiceState.downloading = false;
      events.voiceResets.push(opts || {});
    },
    handleVoiceTranscript: () => {},
    handleVoiceModelStatus: () => {},
  };

  const sendToBg = (payload) => events.sentToBg.push(payload);
  const showTransientNotice = (text, ms) => events.notices.push({ text, ms });
  const announceScreenReader = (text) => events.announcements.push(text);
  const renderPlanFn = (_els, steps) => events.plans.push(steps);
  const populateModelsFn = () => ({ selected: "auto", missing: false });
  const syncStatusLineFn = () => {};

  const turnEvents = createTurnEventsController({
    els,
    st,
    chat,
    voice,
    sendToBg,
    showTransientNotice,
    announceScreenReader,
    clearAllApprovalCards: () => {
      events.clearedApprovalsAll += 1;
    },
    clearApprovalCardsForChat: (cid) => {
      events.clearedApprovalsForChat.push(cid);
    },
    renderHistoryView: () => {
      events.renderedHistory += 1;
    },
    switchView: (name) => {
      st.activeView = name;
      events.switchedViews.push(name);
    },
    autoGrowTextarea: () => {},
    attachImageBase64: () => {},
    renderPlanFn,
    populateModelsFn,
    syncStatusLineFn,
  });

  const router = createPortEventRouter({
    els,
    st,
    portClient: { getCurrentTabId: () => 1, getCurrentWindowId: () => 1 },
    theme: { applyThemeChoice: () => {} },
    mentionMenu: { setCandidates: () => {} },
    chat,
    voice,
    approvals: {
      clearAllApprovalCards: () => {
        events.clearedApprovalsAll += 1;
      },
      attachApprovalCard: () => {},
      resolveApprovalCard: () => {},
      clearApprovalCardsByIds: () => {},
      syncApprovalCards: () => {},
      reEnablePendingApprovalCards: () => {},
    },
    composer: {
      applyContextPrefill: () => {},
      addContextChip: () => {},
      attachImageBase64: () => {},
    },
    views: {
      hydratePolicyView: () => {},
      renderSiteInstructionsView: () => {},
      renderSemanticMemoriesView: () => {},
      applyRecordingState: () => {},
      renderTabStrip: () => {},
      renderSchedulesView: () => {},
      renderPageWatchersView: () => {},
      renderShortcutsView: () => {},
      renderHistoryView: () => {
        events.renderedHistory += 1;
      },
      resetScheduleForm: () => {},
      resetWatcherForm: () => {},
    },
    turnEvents,
    sendToBg,
    showTransientNotice,
    announceScreenReader,
    setStopBanner: (stopped) => {
      st.hubStopped = Boolean(stopped);
    },
    onPickStarter: () => {},
    renderPlanFn,
    setHubStatusFn: () => {},
    setModeUIFn: () => {},
    renderAuditEntriesFn: () => {},
    renderDiagnosticsFn: (e, d) => d,
    renderDiagnosticsOfflineFn: () => {},
    renderWorkflowRecorderStateFn: () => ({ active: false }),
    updateActiveTabFn: () => false,
  });

  return { st, els, chat, voice, voiceState, turnEvents, router, events };
}

// ---------------------------------------------------------------------------
// Static & Architectural Invariants
// ---------------------------------------------------------------------------

test("Module 7 Inv 1: extension/sidepanel.js <= 450 LOC and zero switch(msg.type) in sidepanel tree", () => {
  const spSrc = readFileSync(new URL("../extension/sidepanel.js", import.meta.url), "utf8");
  const spLoc = spSrc.split("\n").length;
  assert.ok(spLoc <= 450, `extension/sidepanel.js must be <= 450 LOC (found ${spLoc})`);

  const spFiles = [
    { rel: "extension/sidepanel.js", url: new URL("../extension/sidepanel.js", import.meta.url) },
    ...walkJsFiles(new URL("../extension/ui/sidepanel/", import.meta.url), "extension/ui/sidepanel/"),
  ];
  assert.ok(spFiles.length >= 7, `Expected sidepanel.js + 6 modular files, found ${spFiles.length}`);

  for (const f of spFiles) {
    const stripped = stripCommentsAndStrings(readFileSync(f.url, "utf8"));
    assert.doesNotMatch(
      stripped,
      /\bswitch\s*\(\s*msg\s*\??\.\s*type\s*\)/,
      `Forbidden switch(msg.type) found in ${f.rel}`
    );
  }
});

test("Module 7 Inv 2: 100% Worker->Panel declarative handler parity & unknown/prototype message types warn and return false", () => {
  const { router } = createHarness();
  const handlerKeys = Object.keys(router.handlers);

  // PORT_EVENT_TYPES must contain zero duplicates and match router.handlers 1:1
  assert.equal(new Set(PORT_EVENT_TYPES).size, PORT_EVENT_TYPES.length, "PORT_EVENT_TYPES must not have duplicates");
  assert.deepEqual(
    [...handlerKeys].sort(),
    [...PORT_EVENT_TYPES].sort(),
    "router.handlers keys must match PORT_EVENT_TYPES 1:1"
  );
  for (const t of TURN_EVENT_TYPES) {
    assert.equal(typeof router.handlers[t], "function", `Turn event "${t}" must be a handler function`);
  }

  // Every worker->panel message type posted across background.js + extension/lib/** must have a handler
  const workerFiles = [
    { rel: "extension/background.js", url: new URL("../extension/background.js", import.meta.url) },
    ...walkJsFiles(new URL("../extension/lib/", import.meta.url), "extension/lib/"),
  ].filter(
    (f) => f.rel !== "extension/lib/content_rpc.js" && f.rel !== "extension/lib/native_transport.js"
  );
  const postRe =
    /(?:port\.postMessage|safePost|broadcastToSidepanels|broadcastToOtherSidepanels|broadcastToSessionSidepanels)\s*\([^;]{0,160}?\{\s*type:\s*"([a-z0-9_]+)"/gs;
  const workerSentTypes = new Set();
  for (const f of workerFiles) {
    const src = readFileSync(f.url, "utf8");
    for (const m of src.matchAll(postRe)) {
      workerSentTypes.add(m[1]);
    }
  }
  const missing = [...workerSentTypes].filter((t) => typeof router.handlers[t] !== "function").sort();
  assert.deepEqual(missing, [], `Worker->Panel types missing declarative handler: ${missing.join(", ")}`);

  // Unknown, missing, and prototype-property message types must warn and return false without throwing
  const warnings = [];
  const origWarn = console.warn;
  console.warn = (...args) => warnings.push(args.join(" "));
  try {
    assert.equal(router.dispatch({ type: "nonexistent_worker_event_xyz" }), false);
    assert.equal(router.dispatch({}), false);
    assert.equal(router.dispatch(null), false);
    assert.equal(router.dispatch({ type: "toString" }), false);
    assert.equal(router.dispatch({ type: "constructor" }), false);
    assert.equal(router.dispatch({ type: "__proto__" }), false);
    assert.equal(warnings.length, 6, "Each unhandled dispatch must log a console.warn");
    assert.match(warnings[0], /nonexistent_worker_event_xyz/);
  } finally {
    console.warn = origWarn;
  }
});

test("Module 7 Inv 3: zero circular imports from extension/ui/sidepanel/* to sidepanel.js & zero raw chrome.tabs/tabGroups/windows mutations", () => {
  const modFiles = walkJsFiles(
    new URL("../extension/ui/sidepanel/", import.meta.url),
    "extension/ui/sidepanel/"
  );
  assert.equal(modFiles.length, 6, "Expected exactly 6 modules under extension/ui/sidepanel/");

  const importGraph = new Map();
  const importRe = /\bimport\s+(?:[^"']+from\s+)?["']([^"']+)["']/g;
  for (const f of modFiles) {
    const src = readFileSync(f.url, "utf8");
    const deps = [];
    for (const m of src.matchAll(importRe)) {
      const spec = m[1];
      assert.equal(
        /(?:^|\/)sidepanel\.js$/.test(spec),
        false,
        `Circular import back to sidepanel.js forbidden in ${f.rel}: "${spec}"`
      );
      if (spec.startsWith("./")) {
        deps.push(`extension/ui/sidepanel/${spec.slice(2)}`);
      }
    }
    importGraph.set(f.rel, deps);
  }

  // DFS cycle detection across extension/ui/sidepanel/*.js
  const visiting = new Set();
  const visited = new Set();
  const visit = (node) => {
    if (visited.has(node)) return;
    assert.equal(visiting.has(node), false, `Circular import detected involving ${node}`);
    visiting.add(node);
    for (const dep of importGraph.get(node) || []) {
      visit(dep);
    }
    visiting.delete(node);
    visited.add(node);
  };
  for (const node of importGraph.keys()) visit(node);

  // Zero raw chrome.tabs / tabGroups / windows mutations across sidepanel.js + ui/sidepanel/*.js
  const allSpFiles = [
    { rel: "extension/sidepanel.js", url: new URL("../extension/sidepanel.js", import.meta.url) },
    ...modFiles,
  ];
  const forbiddenChromeCall =
    /\bchrome\s*\??\.\s*(?:tabs\s*\??\.\s*(?:create|update|remove|group|ungroup|goBack|goForward|reload)|tabGroups\s*\??\.\s*update|windows\s*\??\.\s*(?:create|update))\s*(?:\??\.\s*)?\(/g;
  const violations = [];
  for (const f of allSpFiles) {
    const stripped = stripCommentsAndStrings(readFileSync(f.url, "utf8"));
    const lines = stripped.split("\n");
    for (let idx = 0; idx < lines.length; idx += 1) {
      forbiddenChromeCall.lastIndex = 0;
      const m = forbiddenChromeCall.exec(lines[idx]);
      if (m) violations.push(`${f.rel}:${idx + 1}: ${m[0].trim()}`);
    }
  }
  assert.deepEqual(violations, [], `Forbidden chrome mutation calls:\n${violations.join("\n")}`);
});

test("Module 7 Inv 4: zero forbidden sinks in extension/sidepanel.js and extension/ui/**/*.js", () => {
  const files = [
    { rel: "extension/sidepanel.js", url: new URL("../extension/sidepanel.js", import.meta.url) },
    ...walkJsFiles(new URL("../extension/ui/", import.meta.url), "extension/ui/"),
  ];
  assert.ok(files.length >= 12);
  const forbiddenAllUi = [
    { name: "innerHTML", re: /\binnerHTML\b/ },
    { name: "outerHTML", re: /\bouterHTML\b/ },
    { name: "insertAdjacentHTML", re: /\binsertAdjacentHTML\b/ },
    { name: "eval(", re: /\beval\s*\(/ },
    { name: "new Function", re: /\bnew\s+Function\b/ },
  ];
  const violations = [];
  for (const f of files) {
    const code = stripCommentsAndStrings(readFileSync(f.url, "utf8"));
    for (const rule of forbiddenAllUi) {
      if (rule.re.test(code)) {
        violations.push(`${f.rel}: forbidden sink "${rule.name}"`);
      }
    }
    if (
      (f.rel === "extension/sidepanel.js" || f.rel.startsWith("extension/ui/sidepanel/")) &&
      /\binstanceof\s+HTMLElement\b/.test(code)
    ) {
      violations.push(`${f.rel}: forbidden sink "instanceof HTMLElement"`);
    }
  }
  assert.deepEqual(violations, [], `Forbidden sinks detected:\n${violations.join("\n")}`);
});

// ---------------------------------------------------------------------------
// Behavioral State Machine Tests
// ---------------------------------------------------------------------------

test("State machine: isStreamForActiveView isolates sibling chats, scheduled runs, and idle new-chat views", () => {
  const st = createSidepanelState({ isMac: false });

  // Active chat accepts matching chat_id and rejects sibling chat_id
  st.activeChatId = "chat_A";
  assert.equal(isStreamForActiveView(st, { chat_id: "chat_A" }), true);
  assert.equal(isStreamForActiveView(st, { chat_id: "chat_B" }), false);

  // Scheduled task for a different chat is rejected even when activeChatId is null
  st.activeChatId = null;
  st.isTurnRunning = true;
  assert.equal(isStreamForActiveView(st, { chat_id: "chat_sched", scheduled_task: "Daily" }), false);

  // New chat actively running its own turn accepts its first chat_id stream
  assert.equal(isStreamForActiveView(st, { chat_id: "chat_new" }), true);

  // Idle empty New Chat view must NEVER absorb another tab's already-named chat stream
  st.isTurnRunning = false;
  assert.equal(isStreamForActiveView(st, { chat_id: "chat_foreign" }), false);

  // Empty New Chat locked by another tab's turn must NOT absorb that foreign stream
  st.isTurnRunning = true;
  st.otherTabTurnRunning = true;
  assert.equal(isStreamForActiveView(st, { chat_id: "chat_foreign" }), false);

  // ignoreStreamUntilNextStart blocks everything until next chat_started
  st.otherTabTurnRunning = false;
  st.activeChatId = "chat_A";
  st.ignoreStreamUntilNextStart = true;
  assert.equal(isStreamForActiveView(st, { chat_id: "chat_A" }), false);
});

test("State machine (V-12): pre-start chat_canceled adopts activeChatId & clears startNewNextTurn without touching sibling chats", () => {
  const { st, router, events } = createHarness();

  // Case 1: Empty New Chat sent a turn (startNewNextTurn=true, activeChatId=null, isTurnRunning=true)
  // and Hub cancels before chat_started arrives with the newly persisted chat_id.
  st.activeChatId = null;
  st.startNewNextTurn = true;
  st.isTurnRunning = true;
  assert.equal(
    router.dispatch({ type: "chat_canceled", chat_id: "chat_prestart_1", message: "Stopped before start." }),
    true
  );
  assert.equal(st.activeChatId, "chat_prestart_1", "Must adopt msg.chat_id on pre-start cancel");
  assert.equal(st.startNewNextTurn, false, "Must clear startNewNextTurn so follow-ups continue chat_prestart_1");
  assert.equal(st.isTurnRunning, false);
  assert.equal(events.messages.at(-1)?.text, "Stopped before start.");

  // Case 2: Sibling chat cancel while viewing chat_A must NOT adopt or overwrite chat_A or unlock chat_A's own turn
  st.activeChatId = "chat_A";
  st.currentTurnChatId = "chat_A";
  st.isTurnRunning = true;
  st.perChatStreams.set("chat_B", { running: true, streamRaw: "partial B" });
  const msgCountBefore = events.messages.length;
  router.dispatch({ type: "chat_canceled", chat_id: "chat_B", message: "Canceled B" });
  assert.equal(st.activeChatId, "chat_A");
  assert.equal(st.isTurnRunning, true, "Sibling cancel must not stop chat_A's active turn");
  assert.equal(st.perChatStreams.has("chat_B"), false, "Sibling stream buffer must be cleaned up");
  assert.equal(events.messages.length, msgCountBefore, "Sibling cancel must not write into chat_A");
  assert.deepEqual(events.clearedApprovalsForChat.at(-1), "chat_B");
});

test("State machine: plan_update ignores mismatched chat_id and renders matching chat_id", () => {
  const { st, router, events } = createHarness();
  st.activeChatId = "chat_A";

  router.dispatch({ type: "plan_update", chat_id: "chat_B", steps: [{ step: "Foreign", status: "in_progress" }] });
  assert.equal(events.plans.length, 0, "Mismatched chat_id plan_update must be ignored");

  router.dispatch({ type: "plan_update", chat_id: "chat_A", steps: [{ step: "Local step", status: "done" }] });
  assert.equal(events.plans.length, 1);
  assert.deepEqual(events.plans[0], [{ step: "Local step", status: "done" }]);
});

test("State machine: switching chats saves/restores perChatStreams and buffers background deltas", () => {
  const { st, els, router, events } = createHarness();

  // Start streaming in Chat A
  st.activeChatId = "chat_A";
  router.dispatch({ type: "chat_started", chat_id: "chat_A" });
  router.dispatch({ type: "chat_delta", chat_id: "chat_A", delta: "Hello " });
  assert.equal(st.isTurnRunning, true);
  assert.equal(st.perChatStreams.get("chat_A")?.streamRaw, "Hello ");

  // Switch to idle Chat B via chat_loaded: saves Chat A stream and unlocks Chat B composer
  router.dispatch({
    type: "chat_loaded",
    chat: { id: "chat_B", conversationId: "conv_B", messages: [{ role: "user", text: "Hi B" }] },
  });
  assert.equal(st.activeChatId, "chat_B");
  assert.equal(st.isTurnRunning, false, "Idle Chat B must unlock composer");
  assert.equal(els.sendBtn.disabled, false);
  assert.equal(st.perChatStreams.get("chat_A")?.running, true);
  assert.equal(st.perChatStreams.get("chat_A")?.streamRaw, "Hello ");

  // While viewing Chat B, a delta arrives for Chat A: buffered in perChatStreams without touching Chat B
  router.dispatch({ type: "chat_delta", chat_id: "chat_A", delta: "world!" });
  assert.equal(st.perChatStreams.get("chat_A")?.streamRaw, "Hello world!");

  // Switch back to Chat A: restores running state and accumulated stream buffer
  router.dispatch({
    type: "chat_loaded",
    chat: { id: "chat_A", conversationId: "conv_A", messages: [{ role: "user", text: "Hi A" }] },
  });
  assert.equal(st.activeChatId, "chat_A");
  assert.equal(st.isTurnRunning, true);
  assert.equal(st.currentTurnChatId, "chat_A");
  assert.equal(events.restoredStreams.at(-1), "Hello world!");

  // Also test pure saveActiveChatStreamState deletes entry when chat is no longer running
  st.isTurnRunning = false;
  saveActiveChatStreamState(st, { getActiveStreamRaw: () => "" });
  assert.equal(st.perChatStreams.has("chat_A"), false);
});

test("State machine: resetLiveTurnOnDisconnect resets running turn and stops active/transcribing voice", () => {
  const { st, chat, voiceState, turnEvents, events } = createHarness();
  st.activeChatId = "chat_A";
  st.currentTurnChatId = "chat_A";
  st.isTurnRunning = true;
  chat.appendStreamDelta("Partial reply");
  voiceState.listening = true;

  turnEvents.resetLiveTurnOnDisconnect("disconnected");

  assert.equal(events.clearedApprovalsAll, 1);
  assert.equal(events.flushedStreams.length, 1);
  assert.equal(events.flushedStreams[0].raw, "Partial reply");
  assert.equal(st.isTurnRunning, false);
  assert.equal(st.currentTurnChatId, null);
  assert.equal(st.otherTabTurnRunning, false);
  assert.equal(st.backgroundTurnName, null);
  assert.equal(voiceState.listening, false);
  assert.equal(events.voiceResets.length, 1);
  assert.match(events.voiceResets[0].errorNotice, /Hub disconnected/);

  // Also verify transcribing voice resets even when no turn is running
  voiceState.transcribing = true;
  turnEvents.resetLiveTurnOnDisconnect("reconnecting");
  assert.equal(voiceState.transcribing, false);
  assert.equal(events.voiceResets.length, 2);
});

test("State machine: chat_started/delta/result/error transitions & auth_ok running_turns multi-tab banner state", () => {
  const { st, els, router, events } = createHarness();

  // 1. chat_started on new empty chat adopts activeChatId, chat_delta streams, chat_result prefers final response
  st.startNewNextTurn = true;
  router.dispatch({ type: "chat_started", chat_id: "chat_1" });
  assert.equal(st.activeChatId, "chat_1");
  assert.equal(st.startNewNextTurn, false);
  assert.equal(st.isTurnRunning, true);

  router.dispatch({ type: "chat_delta", chat_id: "chat_1", delta: "Thinking out loud..." });
  router.dispatch({ type: "chat_tool", chat_id: "chat_1", tool: "browser_read_page", status: "done" });
  assert.equal(events.toolSteps.length, 1);

  router.dispatch({ type: "chat_result", chat_id: "chat_1", response: "Clean final answer." });
  assert.equal(st.isTurnRunning, false);
  assert.equal(st.currentTurnChatId, null);
  assert.equal(events.flushedStreams.at(-1)?.raw, "Clean final answer.");
  assert.equal(st.perChatStreams.has("chat_1"), false);

  // 2. chat_error on pre-start new chat adopts activeChatId and appends error message
  st.activeChatId = null;
  st.startNewNextTurn = true;
  st.isTurnRunning = true;
  router.dispatch({ type: "chat_error", chat_id: "chat_err_1", error: "Upstream timeout" });
  assert.equal(st.activeChatId, "chat_err_1");
  assert.equal(st.startNewNextTurn, false);
  assert.equal(st.isTurnRunning, false);
  assert.deepEqual(events.messages.at(-1), { role: "error", text: "Upstream timeout", opts: undefined });

  // 3. auth_ok running_turns at max concurrency locks panel as foreign tab with exact tooltip & banner
  st.activeChatId = "chat_local";
  router.dispatch({
    type: "auth_ok",
    max_concurrent_turns: 2,
    running_turns: [{ chat_id: "chat_tab_1" }, { chat_id: "chat_tab_2" }],
  });
  assert.equal(st.isTurnRunning, true);
  assert.equal(st.otherTabTurnRunning, true);
  assert.equal(els.turnState.textContent, "Working in another tab...");
  assert.equal(els.cancelTurnBtn.classList.contains("hidden"), true, "Foreign turn must hide Cancel button");
  assert.equal(els.sendBtn.disabled, true);
  assert.equal(els.sendBtn.title, "Another tab is currently running a turn");

  // 4. auth_ok running_turns with free concurrency slot unlocks panel
  router.dispatch({
    type: "auth_ok",
    max_concurrent_turns: 2,
    running_turns: [{ chat_id: "chat_tab_1" }],
  });
  assert.equal(st.isTurnRunning, false);
  assert.equal(st.otherTabTurnRunning, false);
  assert.equal(els.turnState.textContent, "Idle");
  assert.equal(els.sendBtn.disabled, false);

  // 5. auth_ok running_turns with scheduled task sets backgroundTurnName banner
  router.dispatch({
    type: "auth_ok",
    max_concurrent_turns: 2,
    running_turns: [{ chat_id: "chat_sched_9", scheduled_task: "Morning Brief" }],
  });
  assert.equal(st.isTurnRunning, true);
  assert.equal(st.backgroundTurnName, "Morning Brief");
  assert.equal(els.turnState.textContent, "Running Morning Brief...");
  assert.equal(els.sendBtn.title, 'Scheduled task "Morning Brief" is currently running');
});

test("Approvals controller: clearApprovalCardsForChat preserves MCP/terminal cards and sibling chat cards", () => {
  const st = createSidepanelState({ isMac: false });
  const els = { approvalTray: makeFakeEl() };
  const removed = [];
  const makeCard = (id, source, chatId) => ({
    dataset: { source, chatId },
    _cleanup: () => {},
    remove: () => removed.push(id),
  });

  const approvals = createApprovalsController({
    els,
    st,
    sendToBg: () => {},
    renderApprovalCardFn: (_els, map, req) => {
      map.set(req.approval_id, makeCard(req.approval_id, req.source || "", req.chat_id || ""));
    },
    syncApprovalTrayBarFn: () => {},
  });

  approvals.attachApprovalCard({ approval_id: "a_mine", source: "sidepanel", chat_id: "chat_A" });
  approvals.attachApprovalCard({ approval_id: "a_sibling", source: "sidepanel", chat_id: "chat_B" });
  approvals.attachApprovalCard({ approval_id: "a_mcp", source: "mcp", chat_id: "chat_A" });

  approvals.clearApprovalCardsForChat("chat_A");

  assert.deepEqual(removed, ["a_mine"]);
  assert.equal(st.approvalCards.has("a_mine"), false);
  assert.equal(st.approvalCards.has("a_sibling"), true);
  assert.equal(st.approvalCards.has("a_mcp"), true);
});
