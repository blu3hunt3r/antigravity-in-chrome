import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { ExtensionPolicy } from "../extension/lib/policy.js";
import { createSwLifecycle } from "../extension/lib/sw_lifecycle.js";
import {
  createSwState,
  getTurnRegistry,
  hydrateSessionState,
  persistSessionState,
  replacePendingApprovalsFromHub,
  setSessionChatBinding,
  upsertActiveTurn,
} from "../extension/lib/sw_state.js";
import { getTabRegistry } from "../extension/lib/tab_registry.js";
import { createOwnerSyncScheduler } from "../extension/lib/owner_sync.js";
import {
  broadcastApprovalsSyncPerPort,
  getPendingApprovalsForPort,
  handleApprovalRequest,
  handleApprovalResolved,
  handleApprovalsCleared,
  restoreApprovalBadges,
} from "../extension/lib/hub_events/approvals.js";
import { dispatchHubMessage } from "../extension/lib/hub_events/router.js";
import { dispatchWatcherRun, getScheduledRun } from "../extension/lib/hub_events/scheduled_runs.js";
import { handleAuthOk, handleHubStatusChange } from "../extension/lib/hub_events/session_events.js";
import { handleChatLoaded } from "../extension/lib/hub_events/state_sync_events.js";
import { createToolInvocationRunner } from "../extension/lib/hub_events/tool_invocations.js";
import {
  handleChatCanceled,
  handleChatError,
  handleChatStarted,
} from "../extension/lib/hub_events/turn_lifecycle.js";
import { createPageWatcherManager } from "../extension/lib/page_watchers.js";
import { OUTBOUND_HUB_BUILDERS, buildClearChat } from "../extension/lib/panel_commands/outbound.js";
import {
  PANEL_ROUTES,
  dispatchPanelMessage,
} from "../extension/lib/panel_commands/router.js";
import {
  buildInitStatePayload,
  createPortContext,
  resolvePortSessionKey,
} from "../extension/lib/panel_commands/port_session.js";
import { hasPendingSend } from "../extension/lib/send_tracker.js";
import { registerSidepanelBridge } from "../extension/lib/sidepanel_bridge.js";
import {
  requeueRefusedScheduledRun,
  runScheduledTask,
  runWorkflowWithDeterministicFallback,
} from "../extension/lib/schedules_workflows.js";
import { PORT_EVENT_TYPES, createPortEventRouter } from "../extension/ui/sidepanel/port_events.js";
import { createSidepanelState } from "../extension/ui/sidepanel/state.js";
import { createTurnEventsController } from "../extension/ui/sidepanel/turn_events.js";

function walkJsFiles(dirUrl, prefix = "") {
  const results = [];
  const entries = readdirSync(fileURLToPath(dirUrl), { withFileTypes: true });
  for (const entry of entries) {
    if (entry.name === "dist" || entry.name === "node_modules") continue;
    const childUrl = new URL(`${entry.name}${entry.isDirectory() ? "/" : ""}`, dirUrl);
    const rel = `${prefix}${entry.name}`;
    if (entry.isDirectory()) {
      results.push(...walkJsFiles(childUrl, `${rel}/`));
    } else if (entry.name.endsWith(".js")) {
      results.push({ rel, url: childUrl });
    }
  }
  return results;
}

function stripCommentsAndStrings(src) {
  let out = "";
  let i = 0;
  const n = src.length;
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
    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch;
      i += 1;
      out += quote;
      while (i < n && src[i] !== quote) {
        if (src[i] === "\\") {
          i += 2;
          continue;
        }
        if (src[i] === "\n") out += "\n";
        i += 1;
      }
      if (i < n) i += 1;
      out += quote;
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

function makeFakePort(tabId = null, windowId = 1) {
  const posted = [];
  const messageListeners = [];
  const disconnectListeners = [];
  return {
    name: "sidepanel",
    sender: {
      id: "ext-test-id",
      url: tabId != null
        ? `chrome-extension://ext-test-id/sidepanel.html?tabId=${tabId}`
        : "chrome-extension://ext-test-id/sidepanel.html",
    },
    posted,
    postMessage: (msg) => posted.push(msg),
    disconnect: () => {},
    onMessage: {
      addListener: (fn) => messageListeners.push(fn),
    },
    onDisconnect: {
      addListener: (fn) => disconnectListeners.push(fn),
    },
    async emitMessage(msg) {
      const results = [];
      for (const fn of messageListeners) {
        results.push(fn(msg));
      }
      await Promise.all(results);
    },
    emitDisconnect() {
      for (const fn of disconnectListeners) fn();
    },
  };
}

function withFakeChrome(fn, { tabs = [], onConnectRegister = null } = {}) {
  const prevChrome = globalThis.chrome;
  const sessionStore = {};
  const localStore = {};
  const tabsById = new Map(tabs.map((t) => [t.id, { ...t }]));
  const connectListeners = [];
  globalThis.chrome = {
    runtime: {
      id: "ext-test-id",
      onConnect: {
        addListener: (cb) => {
          connectListeners.push(cb);
          onConnectRegister?.(cb);
        },
      },
      getURL: (p) => `chrome-extension://ext-test-id/${String(p || "").replace(/^\/+/, "")}`,
    },
    storage: {
      session: {
        get: async (keys) => {
          if (Array.isArray(keys)) {
            const res = {};
            for (const k of keys) if (k in sessionStore) res[k] = sessionStore[k];
            return res;
          }
          return { ...sessionStore };
        },
        set: async (obj) => {
          Object.assign(sessionStore, obj);
        },
      },
      local: {
        get: async (keys) => {
          if (Array.isArray(keys)) {
            const res = {};
            for (const k of keys) if (k in localStore) res[k] = localStore[k];
            return res;
          }
          return { ...localStore };
        },
        set: async (obj) => {
          Object.assign(localStore, obj);
        },
      },
    },
    tabs: {
      get: async (tid) => tabsById.get(tid) || null,
      query: async () => [...tabsById.values()],
      create: async (opts) => {
        const id = 500 + tabsById.size;
        const tab = { id, windowId: 1, url: opts?.url || "about:blank", active: false, groupId: -1 };
        tabsById.set(id, tab);
        return tab;
      },
      remove: async (ids) => {
        for (const id of Array.isArray(ids) ? ids : [ids]) tabsById.delete(id);
      },
      group: async ({ tabIds }) => {
        const gid = 800 + Math.floor(Math.random() * 100);
        for (const id of Array.isArray(tabIds) ? tabIds : [tabIds]) {
          const t = tabsById.get(id);
          if (t) t.groupId = gid;
        }
        return gid;
      },
    },
    tabGroups: {
      get: async () => null,
      update: async () => ({}),
    },
    windows: {
      getAll: async () => [{ id: 1, type: "normal", focused: true }],
      getLastFocused: async () => ({ id: 1, type: "normal", focused: true }),
    },
    notifications: {
      create: async () => {},
      clear: async () => {},
    },
    alarms: {
      create: async () => {},
      clear: async () => {},
      getAll: async () => [],
    },
    action: {
      setBadgeText: async () => {},
      setBadgeBackgroundColor: async () => {},
    },
  };
  const triggerConnect = (port) => {
    for (const cb of connectListeners) cb(port);
  };
  const result = fn({ sessionStore, localStore, tabsById, triggerConnect });
  if (result && typeof result.finally === "function") {
    return result.finally(() => {
      globalThis.chrome = prevChrome;
    });
  }
  globalThis.chrome = prevChrome;
  return result;
}

function makeTestCtx({ onHubSend = null } = {}) {
  const state = createSwState();
  state.bootstrapReady = Promise.resolve();
  const policy = new ExtensionPolicy();
  const sentToHub = [];
  const faviconCalls = [];
  const guardCounts = [];
  const hub = {
    authenticated: true,
    token: "tok_test",
    send: (payload) => {
      sentToHub.push(payload);
      if (typeof onHubSend === "function") {
        const res = onHubSend(payload);
        if (res === false) return false;
      }
      return true;
    },
  };
  const cdp = {
    attachedTabs: new Set(),
    localNetworkGuard: {
      syncTurnCount: (count) => guardCounts.push(count),
      exitTurn: () => guardCounts.push(0),
      setTurnActive: (active) => guardCounts.push(active ? 1 : 0),
      seedExistingTabs: () => {},
      hidesTitle: () => false,
    },
    detachAll: async () => {},
  };
  const ctx = {
    state,
    policy,
    cdp,
    hub,
    modeMemory: null,
    watcherManager: {
      listWatchers: () => [],
      handleTabNavigation: async () => {},
      clearTabState: () => {},
    },
    toolRunner: {
      getInFlightCount: () => 0,
      abortInFlightTools: () => 0,
      handleToolInvokeMessage: async () => {},
      handleToolCancelMessage: () => {},
    },
    scheduleOwnerSync: null,
    faviconAlarmPrefix: "agy_restore_favicon:",
    idle: null,
    localGuard: null,
    ui: null,
  };
  const lifecycle = createSwLifecycle(ctx);
  ctx.idle = lifecycle.idle;
  ctx.localGuard = lifecycle.localGuard;
  ctx.ui = {
    ...lifecycle.ui,
    setTabFaviconStatus: async (tabId, mode) => {
      faviconCalls.push({ tabId, mode });
      return true;
    },
    restoreAllTabPresence: async (extraTabIds) => {
      faviconCalls.push({ tabId: extraTabIds, mode: "restore_all" });
    },
  };
  ctx.scheduleOwnerSync = createOwnerSyncScheduler(state, hub);
  return { ctx, state, policy, hub, cdp, sentToHub, faviconCalls, guardCounts };
}

// ---------------------------------------------------------------------------
// Module 5 Static / Structural Invariants (1-6)
// ---------------------------------------------------------------------------

test("Module 5 Inv 1: Extension->Hub AST parity (all hub.send types in Hub ROUTES & all non-transport routes in outbound.js)", () => {
  const routesPy = readFileSync(new URL("../hub/ws_routes/__init__.py", import.meta.url), "utf8");
  const hubRouteTypes = new Set();
  for (const m of routesPy.matchAll(/^\s+"([a-z0-9_]+)":\s*WsRoute\(/gm)) {
    hubRouteTypes.add(m[1]);
  }
  assert.ok(hubRouteTypes.size >= 25, `Expected >=25 Hub routes, got ${hubRouteTypes.size}`);

  // 1a. Every literal hub.send({ type: "..." }) across extension/ must exist in Hub ROUTES
  const extFiles = walkJsFiles(new URL("../extension/", import.meta.url), "extension/");
  const unknownSent = [];
  const hubSendRe = /hub\.send\s*\(\s*\{\s*type:\s*"([a-z0-9_]+)"/g;
  for (const f of extFiles) {
    const src = readFileSync(f.url, "utf8");
    for (const m of src.matchAll(hubSendRe)) {
      if (!hubRouteTypes.has(m[1])) {
        unknownSent.push(`${f.rel}: ${m[1]}`);
      }
    }
  }
  assert.deepEqual(unknownSent, [], `Unknown hub.send message types not in Hub ROUTES:\n${unknownSent.join("\n")}`);

  // 1b. Every non-transport Hub route must have a typed builder in OUTBOUND_HUB_BUILDERS
  const TRANSPORT_ONLY = new Set(["ping", "tab_state_sync", "tool_result"]);
  const missingBuilders = [...hubRouteTypes]
    .filter((t) => !TRANSPORT_ONLY.has(t) && typeof OUTBOUND_HUB_BUILDERS[t] !== "function")
    .sort();
  assert.deepEqual(
    missingBuilders,
    [],
    `Hub routes missing typed builder in panel_commands/outbound.js: ${missingBuilders.join(", ")}`
  );

  // 1c. Every builder in OUTBOUND_HUB_BUILDERS must correspond to a real Hub route
  const extraBuilders = Object.keys(OUTBOUND_HUB_BUILDERS)
    .filter((t) => !hubRouteTypes.has(t))
    .sort();
  assert.deepEqual(
    extraBuilders,
    [],
    `OUTBOUND_HUB_BUILDERS contains unknown Hub routes: ${extraBuilders.join(", ")}`
  );

  // 1d. Tightened AST invariant (F-N7 / F-N5 / V-15 / FABLE Sec 3): zero raw chat lifecycle
  // frames (`chat_send` | `clear_chat` | `chat_cancel` | `delete_chat`) anywhere outside outbound.js —
  // catches single/double/backtick quotes, reordered keys, `hub?.send`, and variable-built frames.
  const stripJsComments = (s) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/[^\n]*/g, "");
  const rawHubSendChatRe =
    /hub\s*\??\.\s*send\s*\(\s*\{[^{}]*(?:\btype|["']type["'])\s*:\s*["'`](chat_send|clear_chat|chat_cancel|delete_chat)["'`]/g;
  const rawSwChatFrameRe =
    /\{[^{}]*(?:\btype|["']type["'])\s*:\s*["'`](chat_send|clear_chat|chat_cancel|delete_chat)["'`]/g;
  // Self-verify tightened regexes catch single quotes, reordered keys, optional chaining, and variable-built frames.
  assert.ok(rawHubSendChatRe.test("hub.send({ type: 'chat_send', prompt: 'hi' })"));
  rawHubSendChatRe.lastIndex = 0;
  assert.ok(rawHubSendChatRe.test('hub?.send({ chatId: "c1", type: "clear_chat" })'));
  rawHubSendChatRe.lastIndex = 0;
  assert.ok(rawSwChatFrameRe.test("const frame = { chat_id: 'c1', type: `chat_cancel` }; hub?.send(frame);"));
  rawSwChatFrameRe.lastIndex = 0;

  const rawForbidden = [];
  for (const f of extFiles) {
    if (f.rel === "extension/lib/panel_commands/outbound.js") continue;
    const stripped = stripJsComments(readFileSync(f.url, "utf8"));
    for (const m of stripped.matchAll(rawHubSendChatRe)) {
      rawForbidden.push(`${f.rel}: raw hub.send({ type: "${m[1]}" })`);
    }
    const isWorkerFile = f.rel === "extension/background.js" || f.rel.startsWith("extension/lib/");
    if (isWorkerFile) {
      for (const m of stripped.matchAll(rawSwChatFrameRe)) {
        rawForbidden.push(`${f.rel}: raw worker chat frame literal { type: "${m[1]}" }`);
      }
    }
  }
  assert.deepEqual(
    rawForbidden,
    [],
    `Found raw chat lifecycle frame bypassing outbound.js:\n${rawForbidden.join("\n")}`
  );

  // 1e. buildClearChat MUST reject missing/empty chatId so id-less clear_chat can never be emitted
  assert.throws(() => buildClearChat({}), TypeError);
  assert.throws(() => buildClearChat({ chatId: null }), TypeError);
  assert.throws(() => buildClearChat({ chatId: "   " }), TypeError);
  assert.deepEqual(buildClearChat({ chatId: "chat_123" }), { type: "clear_chat", chatId: "chat_123" });
});

test("Module 5 Inv 2: Bidirectional Panel<->Worker message parity & unknown panel type warning", async () => {
  // 2a. Every message type posted by extension/sidepanel.js + extension/ui/*.js must exist in PANEL_ROUTES
  const panelFiles = [
    { rel: "extension/sidepanel.js", url: new URL("../extension/sidepanel.js", import.meta.url) },
    ...walkJsFiles(new URL("../extension/ui/", import.meta.url), "extension/ui/"),
  ];
  const panelSentTypes = new Set();
  const sendRe = /(?:sendToBg|portClient\.send|controlSender\.send|postMessage|onSend|send)\s*\(\s*\{\s*type:\s*"([a-z0-9_]+)"/g;
  for (const f of panelFiles) {
    const src = readFileSync(f.url, "utf8");
    for (const m of src.matchAll(sendRe)) {
      panelSentTypes.add(m[1]);
    }
  }
  assert.ok(panelSentTypes.size >= 55, `Expected >=55 Panel->Worker types, found ${panelSentTypes.size}`);
  const missingRoutes = [...panelSentTypes].filter((t) => !PANEL_ROUTES[t]).sort();
  assert.deepEqual(missingRoutes, [], `Panel message types missing from PANEL_ROUTES: ${missingRoutes.join(", ")}`);

  // 2b. Every message type posted by worker to Side Panels must have a declarative handler
  // in extension/ui/sidepanel/ (port_events.js / turn_events.js)
  const noop = () => {};
  const stubTurnEvents = createTurnEventsController({
    els: {},
    st: createSidepanelState({ isMac: false }),
    chat: {},
    voice: { isListening: () => false, isTranscribing: () => false, hasPendingVoice: () => false },
    sendToBg: noop,
    showTransientNotice: noop,
    announceScreenReader: noop,
    clearAllApprovalCards: noop,
    clearApprovalCardsForChat: noop,
    renderHistoryView: noop,
    switchView: noop,
    autoGrowTextarea: noop,
    attachImageBase64: noop,
  });
  const stubRouter = createPortEventRouter({
    els: {},
    st: createSidepanelState({ isMac: false }),
    portClient: {},
    theme: {},
    mentionMenu: {},
    chat: {},
    voice: {},
    approvals: {},
    composer: {},
    views: {},
    turnEvents: stubTurnEvents,
    sendToBg: noop,
    showTransientNotice: noop,
    announceScreenReader: noop,
    setStopBanner: noop,
    onPickStarter: noop,
  });
  const handledTypes = new Set(Object.keys(stubRouter.handlers));
  assert.deepEqual(
    [...handledTypes].sort(),
    [...new Set(PORT_EVENT_TYPES)].sort(),
    "PORT_EVENT_TYPES must match declarative router handlers 1:1"
  );
  const workerFiles = [
    { rel: "extension/background.js", url: new URL("../extension/background.js", import.meta.url) },
    ...walkJsFiles(new URL("../extension/lib/", import.meta.url), "extension/lib/"),
  ].filter(
    (f) => f.rel !== "extension/lib/content_rpc.js" && f.rel !== "extension/lib/native_transport.js"
  );

  const workerSentTypes = new Set();
  const postRe =
    /(?:port\.postMessage|safePost|broadcastToSidepanels|broadcastToOtherSidepanels|broadcastToSessionSidepanels)\s*\([^;]{0,160}?\{\s*type:\s*"([a-z0-9_]+)"/gs;
  for (const f of workerFiles) {
    const src = readFileSync(f.url, "utf8");
    for (const m of src.matchAll(postRe)) {
      workerSentTypes.add(m[1]);
    }
  }
  const unhandledWorkerTypes = [...workerSentTypes].filter((t) => !handledTypes.has(t)).sort();
  assert.deepEqual(
    unhandledWorkerTypes,
    [],
    `Worker->Panel message types missing declarative handler in extension/ui/sidepanel/: ${unhandledWorkerTypes.join(", ")}`
  );

  // 2c. Unknown panel message type logs warning and returns false
  const { ctx } = makeTestCtx();
  const port = makeFakePort(10);
  const pctx = createPortContext(ctx, port, {
    getWatcherManager: () => ctx.watcherManager,
    performEmergencyStopCleanup: async () => {},
    runWorkflowFn: async () => ({ status: "completed" }),
  });
  const warnings = [];
  const origWarn = console.warn;
  console.warn = (...args) => warnings.push(args.join(" "));
  try {
    const handled = await dispatchPanelMessage(ctx, pctx, { type: "totally_unknown_panel_cmd" });
    assert.equal(handled, false);
    assert.ok(
      warnings.some((w) => w.includes("totally_unknown_panel_cmd")),
      `Expected warning for unknown panel command, got: ${JSON.stringify(warnings)}`
    );
  } finally {
    console.warn = origWarn;
  }
});

test("Module 5 Inv 3: sidepanel_bridge.js <= 450 LOC & zero msg.type === dispatch chains in panel_commands/** or sidepanel_bridge.js", () => {
  const bridgeSrc = readFileSync(new URL("../extension/lib/sidepanel_bridge.js", import.meta.url), "utf8");
  const loc = bridgeSrc.split("\n").length;
  assert.ok(loc <= 450, `sidepanel_bridge.js must be <= 450 LOC, got ${loc}`);

  const targets = [
    { rel: "extension/lib/sidepanel_bridge.js", url: new URL("../extension/lib/sidepanel_bridge.js", import.meta.url) },
    ...walkJsFiles(new URL("../extension/lib/panel_commands/", import.meta.url), "extension/lib/panel_commands/"),
  ];
  const violations = [];
  for (const f of targets) {
    const stripped = stripCommentsAndStrings(readFileSync(f.url, "utf8"));
    const matches = stripped.match(/\bmsg\.type\s*===/g) || [];
    if (matches.length > 0) {
      violations.push(`${f.rel}: ${matches.length} msg.type === checks`);
    }
  }
  assert.deepEqual(violations, [], `Dispatch must stay declarative in PANEL_ROUTES:\n${violations.join("\n")}`);
});

test("Module 5 Inv 4: zero legacy activeTurn* reads in panel_commands/** & sidepanel_bridge.js; global burn-down cap <= 20", () => {
  const extFiles = walkJsFiles(new URL("../extension/", import.meta.url), "extension/");
  const legacyRe = /\bstate\.(?:activeTurn(?:Running|Id|ChatId|TabId|SessionKey)|activeScheduledTaskName)\b/g;

  const panelViolations = [];
  let globalCount = 0;
  for (const f of extFiles) {
    if (f.rel === "extension/lib/sw_state.js" || f.rel === "extension/lib/turn_registry.js") continue;
    const stripped = stripCommentsAndStrings(readFileSync(f.url, "utf8"));
    const hits = stripped.match(legacyRe) || [];
    globalCount += hits.length;
    if (
      hits.length > 0 &&
      (f.rel === "extension/lib/sidepanel_bridge.js" || f.rel.startsWith("extension/lib/panel_commands/"))
    ) {
      panelViolations.push(`${f.rel}: ${hits.join(", ")}`);
    }
  }
  assert.deepEqual(
    panelViolations,
    [],
    `Legacy activeTurn* reads forbidden in sidepanel_bridge.js & panel_commands/**:\n${panelViolations.join("\n")}`
  );
  assert.ok(
    globalCount <= 20,
    `Global legacy activeTurn* reads across extension/ (excl sw_state/turn_registry) regressed above 20: got ${globalCount}`
  );
});

test("Module 5 Inv 5: pendingSend and pendingSends appear ONLY in send_tracker.js and sw_state.js", () => {
  const extFiles = walkJsFiles(new URL("../extension/", import.meta.url), "extension/");
  const ALLOWED = new Set(["extension/lib/send_tracker.js", "extension/lib/sw_state.js"]);
  const psRe = /\bpendingSends?\b/g;
  const violations = [];
  for (const f of extFiles) {
    if (ALLOWED.has(f.rel)) continue;
    const stripped = stripCommentsAndStrings(readFileSync(f.url, "utf8"));
    const lines = stripped.split("\n");
    for (let i = 0; i < lines.length; i += 1) {
      psRe.lastIndex = 0;
      const m = psRe.exec(lines[i]);
      if (m) violations.push(`${f.rel}:${i + 1}: ${m[0]}`);
    }
  }
  assert.deepEqual(
    violations,
    [],
    `pendingSend/pendingSends must only be touched in send_tracker.js & sw_state.js:\n${violations.join("\n")}`
  );
});

test("Module 5 Inv 6: global chat field writes burn-down cap & single compat shim in panel_commands/**", () => {
  const extFiles = walkJsFiles(new URL("../extension/", import.meta.url), "extension/");
  const writeRe = /\bstate\.(?:activeChatId|activeConversationId|chatTranscript)\s*=(?!=)/g;
  let totalWrites = 0;
  const panelViolations = [];
  for (const f of extFiles) {
    if (f.rel === "extension/lib/sw_state.js") continue;
    const stripped = stripCommentsAndStrings(readFileSync(f.url, "utf8"));
    const hits = stripped.match(writeRe) || [];
    totalWrites += hits.length;
    if (
      hits.length > 0 &&
      (f.rel === "extension/lib/sidepanel_bridge.js" ||
        (f.rel.startsWith("extension/lib/panel_commands/") &&
          f.rel !== "extension/lib/panel_commands/port_session.js"))
    ) {
      panelViolations.push(`${f.rel}: ${hits.length} direct global chat writes`);
    }
  }
  assert.deepEqual(
    panelViolations,
    [],
    `Panel commands must write global chat fields only via syncGlobalChatCompat in port_session.js:\n${panelViolations.join("\n")}`
  );
  assert.ok(
    totalWrites <= 35,
    `Global activeChatId/activeConversationId/chatTranscript writes regressed above 35: got ${totalWrites}`
  );
});

// ---------------------------------------------------------------------------
// Module 5 & Step 0 Behavioral Tests
// ---------------------------------------------------------------------------

test("Module 5 Behavior (M4-4, M4-6): interleaved new-chat sends bind cleanly with client_send_id AND legacy FIFO fallback", async () => {
  await withFakeChrome(
    async ({ triggerConnect }) => {
      const { ctx, state, sentToHub } = makeTestCtx();
      registerSidepanelBridge(ctx, { performEmergencyStopCleanup: async () => {} });

      const portA = makeFakePort(101);
      const portB = makeFakePort(102);
      triggerConnect(portA);
      triggerConnect(portB);
      await new Promise((r) => setTimeout(r, 15));

      // Panel A sends new chat, then Panel B sends new chat BEFORE Hub replies
      await portA.emitMessage({ type: "chat_send", prompt: "Prompt A", new_conversation: true });
      await portB.emitMessage({ type: "chat_send", prompt: "Prompt B", new_conversation: true });

      const sends = sentToHub.filter((m) => m.type === "chat_send");
      assert.equal(sends.length, 2);
      assert.ok(sends[0].client_send_id, "Send A must carry client_send_id");
      assert.ok(sends[1].client_send_id, "Send B must carry client_send_id");
      assert.notEqual(sends[0].client_send_id, sends[1].client_send_id);

      // Hub replies out-of-order WITH client_send_id: B starts first, A starts second
      handleChatStarted(ctx, {
        type: "chat_started",
        chat_id: "chat_B",
        turn_id: "turn_B",
        client_send_id: sends[1].client_send_id,
      });
      handleChatStarted(ctx, {
        type: "chat_started",
        chat_id: "chat_A",
        turn_id: "turn_A",
        client_send_id: sends[0].client_send_id,
      });

      assert.equal(state.portSessionKeys.get(portA), "chat_A", "Port A must adopt chat_A");
      assert.equal(state.portSessionKeys.get(portB), "chat_B", "Port B must adopt chat_B");
      assert.equal(getTurnRegistry(state).find({ chatId: "chat_A" })?.tabId, 101);
      assert.equal(getTurnRegistry(state).find({ chatId: "chat_B" })?.tabId, 102);

      // Legacy Hub WITHOUT client_send_id echo: oldest-first FIFO binds Panel A -> chat_C, Panel B -> chat_D
      await portA.emitMessage({ type: "chat_send", prompt: "Legacy A", new_conversation: true });
      await portB.emitMessage({ type: "chat_send", prompt: "Legacy B", new_conversation: true });

      handleChatStarted(ctx, { type: "chat_started", chat_id: "chat_C", turn_id: "turn_C" });
      handleChatStarted(ctx, { type: "chat_started", chat_id: "chat_D", turn_id: "turn_D" });

      assert.equal(state.portSessionKeys.get(portA), "chat_C", "FIFO must bind oldest send (Port A) first");
      assert.equal(state.portSessionKeys.get(portB), "chat_D", "FIFO must bind second send (Port B) second");
    },
    {
      tabs: [
        { id: 101, windowId: 1, url: "https://a.example/", title: "A", active: true, groupId: -1 },
        { id: 102, windowId: 1, url: "https://b.example/", title: "B", active: false, groupId: -1 },
      ],
    }
  );
});

test("Module 5 Behavior (M4-6, M4-9): synchronous busy rejection inside hub.send & non-busy rejection leave zero ghost turns", async () => {
  await withFakeChrome(
    async ({ triggerConnect }) => {
      let ctxRef = null;
      const { ctx, state } = makeTestCtx({
        onHubSend: (payload) => {
          // Simulate a fast synchronous Hub busy rejection arriving BEFORE hub.send returns (M4-6!)
          if (payload.type === "chat_send" && payload.prompt === "Fast Busy") {
            handleChatError(ctxRef, {
              type: "chat_error",
              rejected_busy: true,
              rejected_chat_id: null,
              client_send_id: payload.client_send_id,
              error: "Busy",
              running_turns: [{ turn_id: "turn_A", chat_id: "chat_A" }],
            });
          }
        },
      });
      ctxRef = ctx;
      registerSidepanelBridge(ctx, { performEmergencyStopCleanup: async () => {} });

      // Existing running turn for Chat A
      upsertActiveTurn(state, { turnId: "turn_A", chatId: "chat_A", sessionKey: "chat_A", tabId: 201 });

      const portB = makeFakePort(202);
      triggerConnect(portB);
      await new Promise((r) => setTimeout(r, 15));

      await portB.emitMessage({ type: "chat_send", prompt: "Fast Busy", new_conversation: true });
      const rejected = portB.posted.find((m) => m.type === "chat_send_rejected");
      assert.ok(rejected, "Panel B must receive chat_send_rejected");
      assert.equal(rejected.restorePrompt, "Fast Busy");
      // Only Chat A remains active; Panel B's optimistic turn was cleaned up
      assert.equal(getTurnRegistry(state).count(), 1);
      assert.equal(getTurnRegistry(state).find({ chatId: "chat_A" })?.turnId, "turn_A");

      // Now test M4-9: non-busy rejection (e.g. edit_index_invalid / chat_not_found) clears optimistic turn!
      getTurnRegistry(state).clear();
      portB.posted.length = 0;
      await portB.emitMessage({
        type: "chat_send",
        prompt: "Stale edit",
        chat_id: "chat_gone",
        new_conversation: false,
      });
      assert.equal(getTurnRegistry(state).count(), 1, "Optimistic turn registered synchronously");

      handleChatError(ctx, {
        type: "chat_error",
        rejected: "chat_not_found",
        chat_id: "chat_gone",
        error: "Chat no longer exists.",
      });
      assert.equal(getTurnRegistry(state).count(), 0, "M4-9: non-busy rejection must remove optimistic turn (zero ghost turn)");
      assert.ok(portB.posted.some((m) => m.type === "chat_send_rejected" && m.restorePrompt === "Stale edit"));
    },
    {
      tabs: [
        { id: 201, windowId: 1, url: "https://a.example/", title: "A", active: true, groupId: -1 },
        { id: 202, windowId: 1, url: "https://b.example/", title: "B", active: false, groupId: -1 },
      ],
    }
  );
});

test("Module 5 Behavior (M3-8): clear_chat from Panel B sends explicit chatId and leaves Chat A untouched", async () => {
  await withFakeChrome(
    async ({ triggerConnect }) => {
      const { ctx, state, sentToHub } = makeTestCtx();
      registerSidepanelBridge(ctx, { performEmergencyStopCleanup: async () => {} });

      const portA = makeFakePort(301);
      const portB = makeFakePort(302);
      triggerConnect(portA);
      triggerConnect(portB);
      await new Promise((r) => setTimeout(r, 15));

      state.portSessionKeys.set(portA, "chat_A");
      state.portSessionKeys.set(portB, "chat_B");
      setSessionChatBinding(state, "chat_A", { chatId: "chat_A", conversationId: "conv_A" });
      setSessionChatBinding(state, "chat_B", { chatId: "chat_B", conversationId: "conv_B" });
      upsertActiveTurn(state, { turnId: "turn_A", chatId: "chat_A", sessionKey: "chat_A", tabId: 301 });
      state.agentClipboards.set("chat_A:slot1", { text: "keep A", updatedAt: 1, length: 6 });
      state.agentClipboards.set("chat_B:slot1", { text: "drop B", updatedAt: 1, length: 6 });

      sentToHub.length = 0;
      await portB.emitMessage({ type: "clear_chat" });

      const clearFrames = sentToHub.filter((m) => m.type === "clear_chat");
      assert.equal(clearFrames.length, 1);
      assert.equal(clearFrames[0].chatId, "chat_B", "M3-8: clear_chat MUST send Panel B's explicit chatId");
      assert.equal(getTurnRegistry(state).find({ chatId: "chat_A" })?.turnId, "turn_A", "Chat A turn stays running");
      assert.equal(state.agentClipboards.has("chat_A:slot1"), true, "Chat A clipboard untouched");
      assert.equal(state.agentClipboards.has("chat_B:slot1"), false, "Chat B clipboard cleared");
    },
    {
      tabs: [
        { id: 301, windowId: 1, url: "https://a.example/", title: "A", active: true, groupId: -1 },
        { id: 302, windowId: 1, url: "https://b.example/", title: "B", active: false, groupId: -1 },
      ],
    }
  );
});

test("Module 5 Behavior (M4-7, M4-1, M4-2, M4-3, P1-1): unified approval resolve, scoped clear, chat-load replay, ui guards & stale P1-1", async () => {
  await withFakeChrome(
    async ({ triggerConnect }) => {
      const { ctx, state, faviconCalls } = makeTestCtx();
      registerSidepanelBridge(ctx, { performEmergencyStopCleanup: async () => {} });

      const portA = makeFakePort(401);
      const portB = makeFakePort(402);
      triggerConnect(portA);
      triggerConnect(portB);
      await new Promise((r) => setTimeout(r, 15));

      state.portSessionKeys.set(portA, "chat_A");
      state.portSessionKeys.set(portB, "chat_B");
      setSessionChatBinding(state, "chat_A", { chatId: "chat_A", conversationId: "conv_A" });
      setSessionChatBinding(state, "chat_B", { chatId: "chat_B", conversationId: "conv_B" });
      upsertActiveTurn(state, { turnId: "turn_A", chatId: "chat_A", sessionKey: "chat_A", tabId: 401 });
      upsertActiveTurn(state, { turnId: "turn_B", chatId: "chat_B", sessionKey: "chat_B", tabId: 402 });

      // M4-2: ctx.ui active-turn ownership helpers exist and work accurately
      assert.equal(ctx.ui.isTabOwnedByActiveTurn(401), true);
      assert.equal(ctx.ui.isTabOwnedByActiveTurn(999), false);
      assert.deepEqual([...ctx.ui.getOtherActiveTurnTabIds("chat_A")], [402]);

      // Request approvals for Chat A, Chat B, and MCP
      handleApprovalRequest(ctx, {
        type: "approval_request",
        approval_id: "appr_A",
        tool: "browser_click_ref",
        source: "sidepanel",
        chat_id: "chat_A",
        tab_id: 401,
        host: "a.example",
      });
      handleApprovalRequest(ctx, {
        type: "approval_request",
        approval_id: "appr_B",
        tool: "browser_click_ref",
        source: "sidepanel",
        chat_id: "chat_B",
        tab_id: 402,
        host: "b.example",
      });
      handleApprovalRequest(ctx, {
        type: "approval_request",
        approval_id: "appr_MCP",
        tool: "browser_click_ref",
        source: "mcp",
        tab_id: 403,
        host: "mcp.example",
      });

      // M4-7: Approving appr_A locally in Panel A restores tab 401 favicon to "active" (turn A still runs)
      // and leaves appr_B and appr_MCP intact!
      faviconCalls.length = 0;
      await portA.emitMessage({
        type: "approval_decision",
        approval_id: "appr_A",
        decision: "approve_once",
        host: "a.example",
        control: { sig: "opaque-sig", body: "{}" },
      });
      assert.equal(state.pendingApprovals.has("appr_A"), false);
      assert.equal(state.pendingApprovals.has("appr_B"), true);
      assert.ok(
        faviconCalls.some((c) => c.tabId === 401 && c.mode === "active"),
        `M4-7: expected tab 401 favicon restored to active, got ${JSON.stringify(faviconCalls)}`
      );

      // M4-1: Scoped approvals_cleared with approval_ids removes ONLY appr_B and keeps appr_MCP intact!
      faviconCalls.length = 0;
      portA.posted.length = 0;
      portB.posted.length = 0;
      handleApprovalsCleared(ctx, {
        type: "approvals_cleared",
        approval_ids: ["appr_B"],
        reason: "chat_canceled",
      });
      assert.equal(state.pendingApprovals.has("appr_B"), false);
      assert.equal(state.pendingApprovals.has("appr_MCP"), true, "M4-1: MCP card must survive scoped clear");
      assert.ok(
        faviconCalls.some((c) => c.tabId === 402 && c.mode === "active"),
        "M4-1: cleared approval tab must restore favicon"
      );
      const clearedMsg = portB.posted.find((m) => m.type === "approvals_cleared");
      assert.deepEqual(clearedMsg?.approval_ids, ["appr_B"]);

      // M4-3: Switching a panel to a chat with a waiting approval replays approvals_sync on handleChatLoaded
      handleApprovalRequest(ctx, {
        type: "approval_request",
        approval_id: "appr_C",
        tool: "browser_type_text",
        source: "sidepanel",
        chat_id: "chat_C",
        tab_id: 404,
        host: "c.example",
      });
      portB.posted.length = 0;
      state.pendingLoadSessionKeys.set("chat_C", "chat_B");
      handleChatLoaded(ctx, {
        type: "chat_loaded",
        chat: { id: "chat_C", conversationId: "conv_C", messages: [] },
        history: [],
      });
      const syncMsg = portB.posted.find((m) => m.type === "approvals_sync");
      assert.ok(syncMsg, "M4-3: handleChatLoaded must replay approvals_sync");
      assert.ok(
        syncMsg.approvals.some((a) => a.approval_id === "appr_C"),
        "M4-3: replayed approvals_sync must include chat_C's waiting approval"
      );

      // P1-1 residual: stale chat_error with unknown chat_id must NOT hijack a pending new-chat send
      await portA.emitMessage({ type: "chat_send", prompt: "Fresh New Chat", new_conversation: true });
      const beforePendingCount = state.pendingSends.size;
      assert.equal(beforePendingCount, 1);
      dispatchHubMessage(ctx, {
        type: "chat_error",
        chat_id: "chat_ghost_999",
        turn_id: "turn_ghost_999",
        error: "Stale error from old chat",
      });
      assert.equal(state.pendingSends.size, 1, "P1-1: stale chat_error must NOT hijack pending new-chat send");
      assert.notEqual(state.portSessionKeys.get(portA), "chat_ghost_999");
    },
    {
      tabs: [
        { id: 401, windowId: 1, url: "https://a.example/", title: "A", active: true, groupId: -1 },
        { id: 402, windowId: 1, url: "https://b.example/", title: "B", active: false, groupId: -1 },
      ],
    }
  );
});

test("Module 5 Behavior (M4-5, M4-8, M4-11): watcher wrun_* lifecycle, isolated init_state non-locking, once-task refusal, disconnect rollback & cold-wake persist", async () => {
  await withFakeChrome(
    async ({ sessionStore, triggerConnect }) => {
      const { ctx, state, sentToHub, guardCounts } = makeTestCtx();
      registerSidepanelBridge(ctx, { performEmergencyStopCleanup: async () => {} });

      // 1. M4-5: Watcher wrun_* dispatch registers in scheduledRunsInFlight & TurnRegistry with tabId BEFORE hub.send
      const res = dispatchWatcherRun(ctx, {
        rule: { id: "rule_1", name: "Price Watch" },
        tabId: 501,
        url: "https://shop.example/item",
        title: "Item",
        prompt: "Alert me",
      });
      assert.equal(res.ok, true);
      assert.ok(res.runId.startsWith("wrun_"));
      assert.equal(getScheduledRun(state, res.runId)?.tabId, 501);
      assert.equal(getTurnRegistry(state).find({ scheduledRunId: res.runId })?.tabId, 501);

      // Busy refusal on watcher run removes turn, removes in-flight record, decrements guard, does NOT close tab 501
      handleChatError(ctx, {
        type: "chat_error",
        rejected_busy: true,
        scheduled_task: "Watcher: Price Watch",
        scheduled_run_id: res.runId,
      });
      assert.equal(getScheduledRun(state, res.runId), null, "M4-5: watcher in-flight cleaned on busy refusal");
      assert.equal(getTurnRegistry(state).count(), 0, "M4-5: watcher optimistic turn removed on busy refusal");
      assert.equal(guardCounts[guardCounts.length - 1], 0, "M4-5: guard count decremented on watcher refusal");

      // 2. M4-8: Isolated scheduled run does NOT lock newly opened unrelated Side Panel in init_state
      const onceTask = {
        id: "sch_once_1",
        name: "One-off Check",
        prompt: "Check once",
        cadence: "once",
        enabled: true,
        isolatedTab: true,
        startUrl: "https://example.com/",
      };
      state.scheduledTasks.push(onceTask);
      const started = await runScheduledTask(ctx, onceTask);
      assert.equal(started, true);
      const schedSend = sentToHub.find((m) => m.type === "chat_send" && m.scheduled_task === "One-off Check");
      assert.ok(schedSend?.scheduled_run_id);

      const newPort = makeFakePort(502);
      const pctx = createPortContext(ctx, newPort, {
        getWatcherManager: () => ctx.watcherManager,
        performEmergencyStopCleanup: async () => {},
        runWorkflowFn: async () => ({ status: "completed" }),
      });
      const initPayload = buildInitStatePayload(ctx, pctx, {
        stored: {},
        secureStored: {},
        activeTab: { id: 502, windowId: 1, title: "Other", url: "https://other.example/" },
        effectiveSessionKey: "sess_other",
        effectiveSnap: { chatId: null, conversationId: null, transcript: [] },
        strip: { groupedTabs: [], sessionGroup: null, availableTabs: [] },
      });
      assert.equal(
        initPayload.turnState.running,
        false,
        "M4-8: isolated scheduled run must NOT lock newly opened unrelated panel"
      );

      // M4-8: Busy refusal re-enables refused `once` task so it can run from queuedScheduleIds!
      assert.equal(onceTask.enabled, false, "once task disabled optimistically when sent");
      requeueRefusedScheduledRun(state, {
        type: "chat_error",
        rejected_busy: true,
        scheduled_task: "One-off Check",
        scheduled_run_id: schedSend.scheduled_run_id,
      });
      assert.equal(onceTask.enabled, true, "M4-8: refused once task must be re-enabled before queueing");
      assert.ok(state.queuedScheduleIds.includes("sch_once_1"));

      // 3. M4-11: Disconnect restores pending prompt to origin port AND persists turnReconnectSnapshot across cold wake!
      const portC = makeFakePort(502);
      triggerConnect(portC);
      await new Promise((r) => setTimeout(r, 15));

      upsertActiveTurn(state, { turnId: "turn_live", chatId: "chat_live", sessionKey: "chat_live", tabId: 501 });
      await portC.emitMessage({ type: "chat_send", prompt: "Do not eat me", new_conversation: true });
      portC.posted.length = 0;

      handleHubStatusChange(ctx, { state: "disconnected", authenticated: false });
      const discRej = portC.posted.find((m) => m.type === "chat_send_rejected");
      assert.ok(discRej, "M4-11: disconnect must return pending prompt to origin port");
      assert.equal(discRej.restorePrompt, "Do not eat me");

      await persistSessionState(state, { immediate: true });
      assert.ok(
        Array.isArray(sessionStore.swSession?.turnReconnectSnapshot) &&
          sessionStore.swSession.turnReconnectSnapshot.some((t) => t.chatId === "chat_live" && t.tabId === 501),
        "M4-11: turnReconnectSnapshot must persist across SW restart during outage"
      );

      // Cold wake into a brand-new state, hydrate from chrome.storage.session, then receive auth_ok
      const freshCtxObj = makeTestCtx();
      await hydrateSessionState(freshCtxObj.state);
      handleAuthOk(freshCtxObj.ctx, {
        type: "auth_ok",
        policy_mode: "balanced",
        running_turns: [{ turn_id: "turn_live", chat_id: "chat_live" }],
      });
      assert.equal(
        getTurnRegistry(freshCtxObj.state).find({ chatId: "chat_live" })?.tabId,
        501,
        "M4-11: hydrated cold wake + auth_ok must recover tabId 501"
      );
    },
    {
      tabs: [
        { id: 501, windowId: 1, url: "https://shop.example/item", title: "Item", active: true, groupId: -1 },
        { id: 502, windowId: 1, url: "https://other.example/", title: "Other", active: false, groupId: -1 },
      ],
    }
  );
});

// ---------------------------------------------------------------------------
// Post-Audit Hardening Regression Tests (Fable 5.2 + Gemini 4 Carbon)
// ---------------------------------------------------------------------------

test("Post-Audit (P0 F-N1): tool_invocations resolves sidepanel:<chatId> via TurnRegistry.find and never hangs Hub on pre-exec error", async () => {
  await withFakeChrome(
    async () => {
      globalThis.chrome.tabGroups.query = async () => [];
      const { ctx, state, sentToHub } = makeTestCtx();
      upsertActiveTurn(state, {
        turnId: "turn_live_1",
        chatId: "chat_live",
        sessionKey: "chat_live",
        tabId: 501,
      });

      const runner = createToolInvocationRunner(ctx);
      await runner.handleToolInvokeMessage({
        type: "tool_invoke",
        request_id: "req_list_tabs_1",
        tool: "browser_list_tabs",
        args: {},
        session_scope: "sidepanel:chat_live",
      });

      const resFrame = sentToHub.find((m) => m.type === "tool_result" && m.request_id === "req_list_tabs_1");
      assert.ok(resFrame, "F-N1: tab-less sidepanel:<chatId> tool_invoke must dispatch tool_result without throwing");
      assert.equal(resFrame.ok, true, `Expected browser_list_tabs ok=true, got: ${JSON.stringify(resFrame)}`);
      assert.equal(runner.getInFlightCount(), 0, "F-N1: inFlightToolInvokes must return to 0");

      // Also verify an unexpected pre-execution error sends an error tool_result & decrements counter
      const prevImpl = ctx.handleToolInvokeImpl;
      ctx.handleToolInvokeImpl = async () => {
        throw new Error("Simulated unexpected pre-send crash");
      };
      try {
        await runner.handleToolInvokeMessage({
          type: "tool_invoke",
          request_id: "req_crash_2",
          tool: "browser_read_page",
          args: {},
          session_scope: "mcp:external_cli",
        });
      } finally {
        ctx.handleToolInvokeImpl = prevImpl;
      }
      const errFrame = sentToHub.find((m) => m.type === "tool_result" && m.request_id === "req_crash_2");
      assert.ok(errFrame, "F-N1: unexpected exception must emit error tool_result so Hub never hangs until timeout");
      assert.equal(errFrame.ok, false);
      assert.equal(runner.getInFlightCount(), 0, "F-N1: inFlightToolInvokes must still decrement to 0 on error");
    },
    {
      tabs: [
        { id: 501, windowId: 1, url: "https://example.com/", title: "Ex", active: true, groupId: -1 },
      ],
    }
  );
});

test("Post-Audit (C-P1-1 & P2-1): orphan scheduled/watcher approvals surface in init_state & approvals_sync, and reconnect preserves tabId/favicon", async () => {
  await withFakeChrome(
    async ({ triggerConnect }) => {
      const { ctx, state, faviconCalls } = makeTestCtx();
      registerSidepanelBridge(ctx, { performEmergencyStopCleanup: async () => {} });

      const portA = makeFakePort(501);
      triggerConnect(portA);
      await new Promise((r) => setTimeout(r, 15));
      const keyA = state.portSessionKeys.get(portA);
      setSessionChatBinding(state, keyA, { chatId: "chat_A", conversationId: "conv_A" });

      // Start a background watcher run with NO open panel bound to chat_bg_watch
      const watchRes = await dispatchWatcherRun(ctx, {
        ruleId: "rule_approve",
        name: "Approval Watch",
        tabId: 502,
        url: "https://shop.example/",
        title: "Shop",
        prompt: "Buy item",
      });
      assert.equal(watchRes.ok, true);
      handleChatStarted(ctx, {
        type: "chat_started",
        turn_id: "turn_bg_w1",
        chat_id: "chat_bg_watch",
        scheduled_task: "Watcher: Approval Watch",
        scheduled_run_id: watchRes.runId,
      });

      portA.posted.length = 0;
      handleApprovalRequest(ctx, {
        type: "approval_request",
        approval_id: "appr_orphan_1",
        tool: "browser_click_ref",
        chat_id: "chat_bg_watch",
        tab_id: 502,
      });

      // Live orphan delivery reaches Port A, AND init_state/approvals_sync preserve it while orphaned!
      assert.ok(portA.posted.some((m) => m.type === "approval_request" && m.approval_id === "appr_orphan_1"));
      assert.ok(
        getPendingApprovalsForPort(state, portA).some((a) => a.approval_id === "appr_orphan_1"),
        "C-P1-1: getPendingApprovalsForPort MUST include orphan scheduled/watcher approvals on panel open"
      );
      portA.posted.length = 0;
      broadcastApprovalsSyncPerPort(state);
      const syncA = portA.posted.find((m) => m.type === "approvals_sync");
      assert.ok(
        syncA?.approvals?.some((a) => a.approval_id === "appr_orphan_1"),
        "C-P1-1: approvals_sync must NOT wipe an orphan background approval"
      );

      // Once Port B binds directly to chat_bg_watch, ONLY Port B sees it (no longer orphan)
      const portB = makeFakePort(502);
      triggerConnect(portB);
      await new Promise((r) => setTimeout(r, 15));
      const keyB = state.portSessionKeys.get(portB);
      setSessionChatBinding(state, keyB, { chatId: "chat_bg_watch", conversationId: null });
      assert.equal(
        getPendingApprovalsForPort(state, portA).some((a) => a.approval_id === "appr_orphan_1"),
        false,
        "Once a panel opens the background chat, unrelated Port A must no longer receive its approval"
      );
      assert.equal(
        getPendingApprovalsForPort(state, portB).some((a) => a.approval_id === "appr_orphan_1"),
        true
      );

      // P2-1: replacePendingApprovalsFromHub preserves tabId/sessionKey and restores favicon on resolve
      upsertActiveTurn(state, { turnId: "turn_A", chatId: "chat_A", sessionKey: keyA, tabId: 501 });
      const apprReqA = {
        type: "approval_request",
        approval_id: "appr_reconn_A",
        tool: "browser_click_ref",
        chat_id: "chat_A",
        tab_id: 501,
      };
      handleApprovalRequest(ctx, apprReqA);
      replacePendingApprovalsFromHub(state, [apprReqA]);
      const storedRec = state.pendingApprovals.get("appr_reconn_A");
      assert.equal(storedRec?.tabId, 501, "P2-1: replacePendingApprovalsFromHub must preserve tabId (not _tabId)");
      assert.ok(storedRec?.sessionKey, "P2-1: replacePendingApprovalsFromHub must preserve sessionKey");

      faviconCalls.length = 0;
      restoreApprovalBadges(ctx);
      assert.ok(
        faviconCalls.some((c) => c.tabId === 501 && c.mode === "handoff"),
        "P2-1: restoreApprovalBadges must re-arm handoff favicon after Hub reconnect"
      );

      faviconCalls.length = 0;
      handleApprovalResolved(ctx, { type: "approval_resolved", approval_id: "appr_reconn_A", approved: true });
      assert.ok(
        faviconCalls.some((c) => c.tabId === 501 && c.mode === "active"),
        "P2-1: resolving reconnected approval must restore Tab 501 favicon to active"
      );
    },
    {
      tabs: [
        { id: 501, windowId: 1, url: "https://a.example/", title: "A", active: true, groupId: -1 },
        { id: 502, windowId: 1, url: "https://shop.example/", title: "Shop", active: false, groupId: -1 },
      ],
    }
  );
});

test("Post-Audit (C-P1-2, F-N8 / C-P2-5): isolated/watcher chat_started and busy rejection never lock idle panels below concurrency cap", async () => {
  await withFakeChrome(
    async ({ triggerConnect }) => {
      const { ctx, state } = makeTestCtx();
      state.maxConcurrentTurns = 2;
      registerSidepanelBridge(ctx, { performEmergencyStopCleanup: async () => {} });

      const portA = makeFakePort(501);
      const portB = makeFakePort(502);
      triggerConnect(portA);
      triggerConnect(portB);
      await new Promise((r) => setTimeout(r, 15));
      const keyA = state.portSessionKeys.get(portA);
      const keyB = state.portSessionKeys.get(portB);
      setSessionChatBinding(state, keyA, { chatId: "chat_A", conversationId: "conv_A" });
      setSessionChatBinding(state, keyB, { chatId: "chat_B", conversationId: "conv_B" });

      // 1. Watcher run starts in background while Port A & Port B are open (1/2 concurrency)
      portA.posted.length = 0;
      portB.posted.length = 0;
      const watchRes = await dispatchWatcherRun(ctx, {
        ruleId: "rule_bg",
        name: "Silent Watcher",
        tabId: 503,
        url: "https://bg.example/",
        title: "BG",
        prompt: "Watch",
      });
      handleChatStarted(ctx, {
        type: "chat_started",
        turn_id: "turn_w_bg",
        chat_id: "chat_w_bg",
        scheduled_task: "Watcher: Silent Watcher",
        scheduled_run_id: watchRes.runId,
      });
      assert.equal(
        portB.posted.some((m) => m.type === "chat_started"),
        false,
        "C-P1-2: isolated watcher chat_started must NOT be broadcast to unrelated Port B"
      );
      assert.equal(
        portB.posted.some((m) => m.type === "turn_state" && m.running === true),
        false,
        "C-P1-2: Port B must stay unlocked when below maxConcurrentTurns"
      );

      // 2. Busy rejection while 1/2 turns running sends turn_state { running: false } to idle Port B (F-N8 / C-P2-5)
      portB.posted.length = 0;
      upsertActiveTurn(state, { turnId: "turn_A", chatId: "chat_A", sessionKey: keyA, tabId: 501 });
      handleChatError(ctx, {
        type: "chat_error",
        rejected_busy: true,
        rejected_chat_id: "chat_A",
        running_turns: [{ turn_id: "turn_A", chat_id: "chat_A" }],
        error: "Same chat already running",
      });
      const tsB = portB.posted.filter((m) => m.type === "turn_state").at(-1);
      assert.ok(tsB, "Port B must receive scoped turn_state on busy rejection");
      assert.equal(tsB.running, false, "F-N8 / C-P2-5: idle Port B below concurrency limit must NOT be locked");
      assert.equal(tsB.otherTabRunning, false);
    },
    {
      tabs: [
        { id: 501, windowId: 1, url: "https://a.example/", title: "A", active: true, groupId: -1 },
        { id: 502, windowId: 1, url: "https://b.example/", title: "B", active: false, groupId: -1 },
        { id: 503, windowId: 1, url: "https://bg.example/", title: "BG", active: false, groupId: -1 },
      ],
    }
  );
});

test("Post-Audit (F-N7 / C-P1-3): workflow self-heal uses single SendTracker+buildChatSend path and per-port replay abort", async () => {
  await withFakeChrome(
    async ({ triggerConnect }) => {
      const { ctx, state, hub, sentToHub } = makeTestCtx();
      // Intercept hub.send synchronously to simulate immediate Hub busy rejection!
      const origSend = hub.send.bind(hub);
      hub.send = (msg) => {
        origSend(msg);
        if (msg.type === "chat_send" && msg.client_send_id) {
          handleChatError(ctx, {
            type: "chat_error",
            rejected_busy: true,
            client_send_id: msg.client_send_id,
            error: "Hub busy during heal",
          });
        }
        return true;
      };

      const shortcut = {
        name: "drift-flow",
        prompt: "Fallback",
        steps: [
          {
            kind: "click",
            url: "https://app.example/",
            label: "Missing Btn",
            locators: [{ kind: "testid", value: "missing-btn" }],
          },
        ],
      };

      registerSidepanelBridge(ctx, {
        performEmergencyStopCleanup: async () => {},
        runWorkflowFn: (c, opts) =>
          runWorkflowWithDeterministicFallback(c, {
            ...opts,
            stepTimeoutMs: 25,
            pollIntervalMs: 10,
            getTabUrlFn: async () => "https://app.example/",
            executeStepFn: async () => ({ ok: false, notFound: true, retryable: false, error: "Not found" }),
          }),
      });

      const portA = makeFakePort(501);
      triggerConnect(portA);
      await new Promise((r) => setTimeout(r, 15));
      sentToHub.length = 0;
      portA.posted.length = 0;

      await portA.emitMessage({ type: "run_workflow_shortcut", shortcutName: "drift-flow", shortcut });

      const healFrame = sentToHub.find((m) => m.type === "chat_send");
      assert.ok(healFrame, "F-N7: workflow self-heal must send chat_send");
      assert.ok(healFrame.client_send_id, "F-N7: workflow self-heal chat_send MUST carry client_send_id");
      assert.equal(healFrame.workflow_heal?.workflow, "drift-flow", "F-N7: workflow_heal metadata must be preserved");
      assert.equal(
        hasPendingSend(state, healFrame.client_send_id),
        false,
        "F-N7: synchronous busy rejection must clear SendTracker"
      );
      assert.equal(getTurnRegistry(state).count(), 0, "F-N7: synchronous busy rejection must leave zero ghost turns");
      assert.equal(
        portA.posted.some((m) => m.type === "workflow_replay_handoff"),
        false,
        "F-N7: synchronous rejection must NOT post false workflow_replay_handoff"
      );

      // Per-port replay abort isolation: Panel B aborting its replay must NOT abort Panel A's replay
      let portASignal = null;
      let portBSignal = null;
      const pctxA = createPortContext(ctx, portA, {
        getWatcherManager: () => ctx.watcherManager,
        performEmergencyStopCleanup: async () => {},
        runWorkflowFn: async () => ({ status: "completed" }),
      });
      const portB = makeFakePort(502);
      const pctxB = createPortContext(ctx, portB, {
        getWatcherManager: () => ctx.watcherManager,
        performEmergencyStopCleanup: async () => {},
        runWorkflowFn: async () => ({ status: "completed" }),
      });
      const acA = new AbortController();
      const acB = new AbortController();
      portASignal = acA.signal;
      portBSignal = acB.signal;
      pctxA.setActiveWorkflowReplayController(acA);
      pctxB.setActiveWorkflowReplayController(acB);
      pctxB.abortActiveWorkflowReplay("clear_chat");
      assert.equal(portBSignal.aborted, true);
      assert.equal(portASignal.aborted, false, "F-N7: aborting Port B's replay must NOT abort Port A's replay");
    },
    {
      tabs: [
        { id: 501, windowId: 1, url: "https://app.example/", title: "App", active: true, groupId: -1 },
        { id: 502, windowId: 1, url: "https://other.example/", title: "Other", active: false, groupId: -1 },
      ],
    }
  );
});

test("Post-Audit (F-N2, F-N3, F-N4, F-N5, F-N6, C-P2-2, C-P2-8): SendTracker correlation, pre-start cancel/clear/error, disconnect, and session memoization", async () => {
  await withFakeChrome(
    async ({ triggerConnect }) => {
      const { ctx, state, sentToHub } = makeTestCtx();
      state.maxConcurrentTurns = 3;
      registerSidepanelBridge(ctx, { performEmergencyStopCleanup: async () => {} });

      // C-P2-8: concurrent resolvePortSessionKey calls mint only ONE sess_* key
      const portMemo = makeFakePort(503);
      state.sidepanelPorts.add(portMemo);
      state.portTabIds.set(portMemo, 503);
      const [k1, k2] = await Promise.all([
        resolvePortSessionKey(state, portMemo),
        resolvePortSessionKey(state, portMemo),
      ]);
      assert.ok(k1 && k1 === k2, `C-P2-8: concurrent resolvePortSessionKey must return identical key (${k1} vs ${k2})`);

      const portA = makeFakePort(501);
      const portB = makeFakePort(502);
      triggerConnect(portA);
      triggerConnect(portB);
      await new Promise((r) => setTimeout(r, 15));
      const keyA = state.portSessionKeys.get(portA);
      setSessionChatBinding(state, keyA, { chatId: "chat_A", conversationId: "conv_A" });
      upsertActiveTurn(state, { turnId: "turn_A", chatId: "chat_A", sessionKey: keyA, tabId: 501 });

      // 1. F-N2: pre-start chat_error WITH client_send_id cleans optimistic turn while sibling chat_A runs
      sentToHub.length = 0;
      portB.posted.length = 0;
      await portB.emitMessage({ type: "chat_send", prompt: "Pre-start fail", new_conversation: true });
      const sendB1 = sentToHub.find((m) => m.type === "chat_send" && m.prompt === "Pre-start fail");
      assert.ok(sendB1?.client_send_id);
      assert.equal(getTurnRegistry(state).count(), 2);

      // Stale unknown chat_error WITHOUT client_send_id must STILL be dropped (P1-1 intact!)
      handleChatError(ctx, { type: "chat_error", chat_id: "chat_ghost_999", turn_id: "turn_ghost_999", error: "stale" });
      assert.equal(getTurnRegistry(state).count(), 2, "P1-1: stale unknown chat_error without client_send_id stays dropped");

      // Correlated pre-start chat_error WITH client_send_id MUST clean up Port B's optimistic turn!
      handleChatError(ctx, {
        type: "chat_error",
        chat_id: "chat_new_failed",
        turn_id: "turn_new_failed",
        client_send_id: sendB1.client_send_id,
        error: "ACP startup failed",
      });
      assert.equal(getTurnRegistry(state).count(), 1, "F-N2: correlated pre-start chat_error must clear optimistic turn");
      assert.ok(getTurnRegistry(state).find({ chatId: "chat_A" }), "Sibling chat_A must remain running");
      assert.equal(hasPendingSend(state, sendB1.client_send_id), false);

      // 2. F-N5 / C-P1-4: clear_chat on optimistic new-chat send emits NO id-less clear_chat or chat_cancel,
      //    and immediately cancels with exact IDs once chat_started arrives!
      sentToHub.length = 0;
      await portB.emitMessage({ type: "chat_send", prompt: "Clear me before start", new_conversation: true });
      const sendB2 = sentToHub.find((m) => m.type === "chat_send" && m.prompt === "Clear me before start");
      assert.ok(sendB2?.client_send_id);
      sentToHub.length = 0;

      await portB.emitMessage({ type: "clear_chat" });
      assert.equal(
        sentToHub.some((m) => m.type === "clear_chat"),
        false,
        "F-N5: clear_chat on pre-start new-chat must NOT send id-less clear_chat"
      );
      assert.equal(
        sentToHub.some((m) => m.type === "chat_cancel" && !m.turn_id && !m.chat_id && !m.client_send_id),
        false,
        "F-N5: clear_chat on pre-start new-chat must NOT send id-less chat_cancel while chat_A runs"
      );
      const preStartClearCancel = sentToHub.find(
        (m) => m.type === "chat_cancel" && m.client_send_id === sendB2.client_send_id
      );
      assert.ok(
        preStartClearCancel,
        "V-12: clear_chat on pre-start new-chat must emit chat_cancel carrying client_send_id"
      );
      assert.ok(getTurnRegistry(state).find({ chatId: "chat_A" }), "Sibling chat_A stays untouched");

      // Now Hub's chat_started arrives for sendB2 -> extension MUST immediately emit id-bearing chat_cancel
      handleChatStarted(ctx, {
        type: "chat_started",
        turn_id: "turn_late_b2",
        chat_id: "chat_late_b2",
        client_send_id: sendB2.client_send_id,
      });
      const deferredCancel = sentToHub.find(
        (m) => m.type === "chat_cancel" && m.turn_id === "turn_late_b2" && m.chat_id === "chat_late_b2"
      );
      assert.ok(deferredCancel, "F-N3 / F-N5: chat_started for canceled pre-start send must emit id-bearing chat_cancel");
      // Finish late turn cleanly so registry returns to just chat_A
      handleChatCanceled(ctx, {
        type: "chat_canceled",
        turn_id: "turn_late_b2",
        chat_id: "chat_late_b2",
        client_send_id: sendB2.client_send_id,
      });

      // 3. F-N4: Same-chat busy rejection from Panel A2 must NOT cancel Panel A's running turn!
      const portA2 = makeFakePort(501);
      triggerConnect(portA2);
      await new Promise((r) => setTimeout(r, 15));
      state.portSessionKeys.set(portA2, keyA);
      sentToHub.length = 0;
      await portA2.emitMessage({ type: "chat_send", prompt: "Duplicate on chat_A", chat_id: "chat_A" });
      const dupSend = sentToHub.find((m) => m.type === "chat_send" && m.prompt === "Duplicate on chat_A");
      assert.ok(dupSend?.client_send_id);
      handleChatError(ctx, {
        type: "chat_error",
        rejected_busy: true,
        rejected_chat_id: "chat_A",
        client_send_id: dupSend.client_send_id,
        running_turns: [{ turn_id: "turn_A", chat_id: "chat_A" }],
        error: "Same chat running",
      });
      assert.ok(
        getTurnRegistry(state).find({ turnId: "turn_A" }),
        "F-N4: same-chat busy rejection must NOT cancel Panel A's running turn"
      );

      // 4. F-N6: Disconnected Panel C's orphan chat_started with unmatched client_send_id must NOT hijack Panel B
      const portC = makeFakePort(503);
      triggerConnect(portC);
      await new Promise((r) => setTimeout(r, 15));
      sentToHub.length = 0;
      await portC.emitMessage({ type: "chat_send", prompt: "Orphan send", new_conversation: true });
      const orphanSend = sentToHub.find((m) => m.type === "chat_send" && m.prompt === "Orphan send");
      const turnsBeforeDisc = getTurnRegistry(state).count();
      portC.emitDisconnect();
      assert.equal(
        getTurnRegistry(state).count(),
        turnsBeforeDisc - 1,
        "F-N6: disconnecting a port with a pending optimistic send must remove its optimistic turn"
      );

      await portB.emitMessage({ type: "chat_send", prompt: "Real B send", new_conversation: true });
      const realBSend = sentToHub.find((m) => m.type === "chat_send" && m.prompt === "Real B send");
      handleChatStarted(ctx, {
        type: "chat_started",
        turn_id: "turn_orphan_c",
        chat_id: "chat_orphan_c",
        client_send_id: orphanSend.client_send_id,
      });
      assert.equal(
        hasPendingSend(state, realBSend.client_send_id),
        true,
        "F-N6: orphan chat_started with unmatched client_send_id must NEVER hijack Panel B's pending send"
      );
      // Clean up realBSend pending timer
      handleChatError(ctx, {
        type: "chat_error",
        rejected: "cleanup",
        client_send_id: realBSend.client_send_id,
        error: "done",
      });

      // 5. C-P2-2: newConversation: true from existing chat restores rollbackChatId on rejection
      const keyBNow = state.portSessionKeys.get(portB);
      setSessionChatBinding(state, keyBNow, { chatId: "chat_B_old", conversationId: "conv_B_old" });
      sentToHub.length = 0;
      await portB.emitMessage({ type: "chat_send", prompt: "New conv fail", new_conversation: true });
      const newConvSend = sentToHub.find((m) => m.type === "chat_send" && m.prompt === "New conv fail");
      assert.equal(newConvSend.chat_id, null);
      const keyBAfterSend = state.portSessionKeys.get(portB);
      handleChatError(ctx, {
        type: "chat_error",
        rejected: "validation_error",
        client_send_id: newConvSend.client_send_id,
        error: "Invalid payload",
      });
      assert.equal(
        state.sessionChats.get(keyBAfterSend)?.chatId,
        "chat_B_old",
        "C-P2-2: rejecting a new_conversation send must restore rollbackChatId onto the port's active session"
      );
    },
    {
      tabs: [
        { id: 501, windowId: 1, url: "https://a.example/", title: "A", active: true, groupId: -1 },
        { id: 502, windowId: 1, url: "https://b.example/", title: "B", active: false, groupId: -1 },
        { id: 503, windowId: 1, url: "https://c.example/", title: "C", active: false, groupId: -1 },
      ],
    }
  );
});

test("Post-Audit (C-P1-5 & F-N9 / C-P2-4): concurrent same-rule watchers stay strictly disjoint and rollback quota on skip/busy", async () => {
  await withFakeChrome(
    async () => {
      const { ctx, state } = makeTestCtx();
      state.maxConcurrentTurns = 4;

      // 1. C-P1-5: Two concurrent watcher invocations for the SAME rule on Tab 501 and Tab 502
      const sameRule = { id: "rule_same", name: "Price Monitor" };
      const r1 = await dispatchWatcherRun(ctx, {
        rule: sameRule,
        tabId: 501,
        url: "https://shop.example/1",
        title: "Item 1",
        prompt: "Check 1",
      });
      const r2 = await dispatchWatcherRun(ctx, {
        rule: sameRule,
        tabId: 502,
        url: "https://shop.example/2",
        title: "Item 2",
        prompt: "Check 2",
      });
      assert.equal(r1.ok, true);
      assert.equal(r2.ok, true);
      assert.notEqual(r1.runId, r2.runId);

      handleChatStarted(ctx, {
        type: "chat_started",
        turn_id: "turn_w1",
        chat_id: "chat_w1",
        scheduled_task: "Watcher: Price Monitor",
        scheduled_run_id: r1.runId,
      });
      handleChatStarted(ctx, {
        type: "chat_started",
        turn_id: "turn_w2",
        chat_id: "chat_w2",
        scheduled_task: "Watcher: Price Monitor",
        scheduled_run_id: r2.runId,
      });

      const tabReg = getTabRegistry(state);
      assert.equal(
        tabReg.areScopesEquivalent("sidepanel:chat_w1", "sidepanel:chat_w2"),
        false,
        "C-P1-5: concurrent same-rule watcher chats must NEVER alias into the same principal!"
      );
      const pW1 = tabReg.resolvePrincipal({
        scope: "sidepanel:chat_w1",
        source: "sidepanel",
        chatId: "chat_w1",
        sessionKey: r1.runId,
      });
      const pW2 = tabReg.resolvePrincipal({
        scope: "sidepanel:chat_w2",
        source: "sidepanel",
        chatId: "chat_w2",
        sessionKey: r2.runId,
      });
      assert.equal(tabReg.canAccess(pW1, { id: 501, groupId: -1 }, "read").allowed, true);
      assert.equal(tabReg.canAccess(pW2, { id: 502, groupId: -1 }, "read").allowed, true);
      assert.equal(tabReg.canAccess(pW1, { id: 502, groupId: -1 }, "read").allowed, false);
      assert.equal(tabReg.canAccess(pW2, { id: 501, groupId: -1 }, "read").allowed, false);
      // Verify workspace tabs created under each watcher's unique run scope remain disjoint too
      tabReg.registerWorkspaceTab(`scheduled:${r1.runId}`, 601, { created: true });
      tabReg.registerWorkspaceTab(`scheduled:${r2.runId}`, 602, { created: true });
      assert.equal(tabReg.canAccess(pW1, { id: 601, groupId: -1 }, "read").allowed, true);
      assert.equal(tabReg.canAccess(pW1, { id: 602, groupId: -1 }, "read").allowed, false);
      assert.equal(tabReg.canAccess(pW2, { id: 602, groupId: -1 }, "read").allowed, true);
      assert.equal(tabReg.canAccess(pW2, { id: 601, groupId: -1 }, "read").allowed, false);

      // 2. F-N9 / C-P2-4: Watcher quota & cooldown roll back cleanly when onTriggerPrompt skips or Hub rejects busy
      const memStore = {};
      const storage = {
        get: async (keys) => {
          const out = {};
          for (const k of Array.isArray(keys) ? keys : [keys]) out[k] = memStore[k];
          return out;
        },
        set: async (obj) => Object.assign(memStore, obj),
      };
      const notices = [];
      let promptBehavior = async () => ({ ok: false, skipped: true, reason: "busy" });
      const wm = createPageWatcherManager({
        state,
        policy: ctx.policy,
        storage,
        broadcastToSidepanels: (m) => notices.push(m),
        onTriggerPrompt: async (payload) => promptBehavior(payload),
      });
      const saved = await wm.saveWatcher({
        name: "Stock Alert",
        urlPattern: "shop.example/*",
        kind: "dom_text",
        textContains: "In Stock",
        action: "run_prompt",
        prompt: "Alert user",
        cooldownMs: 300_000,
      });
      assert.equal(saved.ok, true, `Expected saveWatcher ok=true, got: ${JSON.stringify(saved)}`);
      const ruleId = saved.rule.id;

      // Local skip rolls back fireCount & lastTriggeredAt immediately
      const skipRes = await wm.handleWatcherTriggered(
        { watcherId: ruleId, matchText: "Matched In Stock" },
        { id: 501, url: "https://shop.example/1", title: "Item 1" }
      );
      assert.equal(skipRes.ok, false);
      assert.equal(skipRes.skipped, true);
      let ruleNow = wm.listWatchers().find((r) => r.id === ruleId);
      assert.equal(ruleNow.fireCount, 0, "F-N9: skipped watcher must roll back fireCount to 0");
      assert.equal(ruleNow.lastTriggeredAt, 0, "F-N9: skipped watcher must roll back lastTriggeredAt to 0");
      assert.ok(notices.some((n) => n.type === "ui_notice"), "F-N9: skipped watcher must notify user");

      // Hub async busy refusal also rolls back quota via rollbackTriggerQuota
      ctx.watcherManager = wm;
      let capturedRunId = null;
      promptBehavior = async (payload) => {
        const d = await dispatchWatcherRun(ctx, {
          rule: payload.rule,
          tabId: payload.tabId,
          url: payload.url,
          title: payload.title,
          prompt: payload.prompt,
          ts: payload.ts,
        });
        capturedRunId = d.runId;
        return d;
      };
      const fireRes = await wm.handleWatcherTriggered(
        { watcherId: ruleId, matchText: "Matched In Stock" },
        { id: 501, url: "https://shop.example/1", title: "Item 1" }
      );
      assert.equal(fireRes.ok, true);
      assert.equal(wm.listWatchers().find((r) => r.id === ruleId).fireCount, 1);

      handleChatError(ctx, {
        type: "chat_error",
        rejected_busy: true,
        scheduled_task: "Watcher: Stock Alert",
        scheduled_run_id: capturedRunId,
      });
      await new Promise((r) => setTimeout(r, 15));
      ruleNow = wm.listWatchers().find((r) => r.id === ruleId);
      assert.equal(ruleNow.fireCount, 0, "F-N9: Hub busy refusal must roll back watcher fireCount via rollbackTriggerQuota");
      assert.equal(ruleNow.lastTriggeredAt, 0, "F-N9: Hub busy refusal must roll back watcher lastTriggeredAt to 0");
    },
    {
      tabs: [
        { id: 501, windowId: 1, url: "https://shop.example/1", title: "Item 1", active: true, groupId: -1 },
        { id: 502, windowId: 1, url: "https://shop.example/2", title: "Item 2", active: false, groupId: -1 },
      ],
    }
  );
});

test("Module 6: pre-start chat_cancel on new-chat send with sibling running turn emits client_send_id", async () => {
  await withFakeChrome(
    async ({ triggerConnect }) => {
      const { ctx, state, sentToHub } = makeTestCtx();
      state.maxConcurrentTurns = 3;
      registerSidepanelBridge(ctx, { performEmergencyStopCleanup: async () => {} });

      // Port A has an active running turn
      const portA = makeFakePort(601);
      triggerConnect(portA);
      await new Promise((r) => setTimeout(r, 15));
      await portA.emitMessage({ type: "chat_send", prompt: "Sibling A", new_conversation: true });
      const sendA = sentToHub.find((m) => m.type === "chat_send" && m.prompt === "Sibling A");
      handleChatStarted(ctx, {
        type: "chat_started",
        turn_id: "turn_sib_A",
        chat_id: "chat_sib_A",
        client_send_id: sendA.client_send_id,
      });

      // Port B starts a new-chat send (no turn_id / chat_id yet) and user clicks Stop immediately
      sentToHub.length = 0;
      const portB = makeFakePort(602);
      triggerConnect(portB);
      await new Promise((r) => setTimeout(r, 15));
      await portB.emitMessage({ type: "chat_send", prompt: "Cancel me early", new_conversation: true });
      const sendB = sentToHub.find((m) => m.type === "chat_send" && m.prompt === "Cancel me early");
      assert.ok(sendB?.client_send_id);

      sentToHub.length = 0;
      await portB.emitMessage({ type: "chat_cancel" });
      const cancelMsg = sentToHub.find((m) => m.type === "chat_cancel");
      assert.ok(cancelMsg, "M6: pre-start chat_cancel must emit chat_cancel carrying client_send_id");
      assert.equal(cancelMsg.turn_id, null);
      assert.equal(cancelMsg.chat_id, undefined);
      assert.equal(cancelMsg.client_send_id, sendB.client_send_id);
      assert.ok(getTurnRegistry(state).find({ chatId: "chat_sib_A" }), "Sibling chat_sib_A must stay untouched");
    },
    {
      tabs: [
        { id: 601, windowId: 1, url: "https://a.example", title: "Tab A", active: true, groupId: -1 },
        { id: 602, windowId: 1, url: "https://b.example", title: "Tab B", active: false, groupId: -1 },
      ],
    }
  );
});

test("Module 6 (V-04): handleChatCancelIgnored with client_send_id unlocks ONLY canceling panel (turn_running false AND true)", async () => {
  const { handleChatCancelIgnored } = await import("../extension/lib/hub_events/turn_lifecycle.js");
  await withFakeChrome(
    async ({ triggerConnect }) => {
      const { ctx, state, sentToHub } = makeTestCtx();
      state.maxConcurrentTurns = 3;
      registerSidepanelBridge(ctx, { performEmergencyStopCleanup: async () => {} });

      // 1. Both Panel A and Panel B have optimistic pre-start sends (no chat_started yet).
      // Hub replies `chat_cancel_ignored(client_send_id=B, turn_running=false)` -> MUST NOT clear Panel A!
      const portA = makeFakePort(701);
      const portB = makeFakePort(702);
      triggerConnect(portA);
      triggerConnect(portB);
      await new Promise((r) => setTimeout(r, 15));
      await portA.emitMessage({ type: "chat_send", prompt: "Prestart A", new_conversation: true });
      await portB.emitMessage({ type: "chat_send", prompt: "Prestart B", new_conversation: true });
      const sendA = sentToHub.find((m) => m.type === "chat_send" && m.prompt === "Prestart A");
      const sendB = sentToHub.find((m) => m.type === "chat_send" && m.prompt === "Prestart B");
      assert.ok(sendA?.client_send_id && sendB?.client_send_id);
      assert.equal(getTurnRegistry(state).count(), 2);

      portA.posted.length = 0;
      portB.posted.length = 0;
      handleChatCancelIgnored(ctx, {
        type: "chat_cancel_ignored",
        turn_id: null,
        chat_id: null,
        client_send_id: sendB.client_send_id,
        turn_running: false,
        running_turns: [],
      });
      assert.equal(getTurnRegistry(state).count(), 1, "V-04: Panel A optimistic turn MUST survive Panel B cancel_ignored");
      assert.equal(hasPendingSend(state, sendA.client_send_id), true, "Panel A pending send stays tracked");
      assert.equal(hasPendingSend(state, sendB.client_send_id), false, "Panel B pending send resolved");
      assert.ok(
        portB.posted.some((m) => m.type === "turn_state" && m.running === false),
        "V-04: Panel B receives scoped turn_state(running:false)"
      );
      assert.equal(
        portA.posted.some((m) => m.type === "turn_state" && m.running === false),
        false,
        "V-04: Panel A MUST NOT receive turn_state(running:false)"
      );

      // 2. Now Panel A is running (`turn_running: true`) and Panel B starts another pre-start send.
      // Hub replies `chat_cancel_ignored(client_send_id=B2, turn_running=true)` -> MUST unlock Panel B!
      handleChatStarted(ctx, {
        type: "chat_started",
        turn_id: "turn_A_live",
        chat_id: "chat_A_live",
        client_send_id: sendA.client_send_id,
      });
      sentToHub.length = 0;
      await portB.emitMessage({ type: "chat_send", prompt: "Prestart B2", new_conversation: true });
      const sendB2 = sentToHub.find((m) => m.type === "chat_send" && m.prompt === "Prestart B2");
      assert.ok(sendB2?.client_send_id);
      assert.equal(getTurnRegistry(state).count(), 2);

      portA.posted.length = 0;
      portB.posted.length = 0;
      handleChatCancelIgnored(ctx, {
        type: "chat_cancel_ignored",
        turn_id: null,
        chat_id: null,
        client_send_id: sendB2.client_send_id,
        turn_running: true,
        running_turn_id: "turn_A_live",
        running_turns: [{ turn_id: "turn_A_live", chat_id: "chat_A_live" }],
      });
      assert.equal(getTurnRegistry(state).count(), 1, "V-04: Panel B2 optimistic turn removed when turn_running=true");
      assert.ok(getTurnRegistry(state).find({ chatId: "chat_A_live" }), "Panel A live turn preserved");
      assert.equal(hasPendingSend(state, sendB2.client_send_id), false, "Panel B2 pending send resolved");
      assert.ok(
        portB.posted.some((m) => m.type === "turn_state" && m.running === false),
        "V-04: Panel B unlocked even when sibling turn_running=true"
      );
      assert.equal(
        portA.posted.some((m) => m.type === "turn_state" && m.running === false),
        false,
        "V-04: Panel A unaffected when Panel B2 cancel_ignored"
      );
    },
    {
      tabs: [
        { id: 701, windowId: 1, url: "https://a.example", title: "Tab A", active: true, groupId: -1 },
        { id: 702, windowId: 1, url: "https://b.example", title: "Tab B", active: false, groupId: -1 },
      ],
    }
  );
});

test("Module 6 (V-12): existing-chat pre-start cancel emits client_send_id; pre-start chat_canceled after clear_chat does not re-adopt; sidepanel.js adopts activeChatId", async () => {
  await withFakeChrome(
    async ({ triggerConnect }) => {
      const { ctx, state, sentToHub } = makeTestCtx();
      state.maxConcurrentTurns = 3;
      registerSidepanelBridge(ctx, { performEmergencyStopCleanup: async () => {} });

      // 1. Existing-chat pre-start Stop emits client_send_id alongside chat_id
      const portA = makeFakePort(801);
      triggerConnect(portA);
      await new Promise((r) => setTimeout(r, 15));
      await portA.emitMessage({ type: "chat_send", prompt: "Follow-up", chat_id: "chat_existing_1" });
      const sendFollow = sentToHub.find((m) => m.type === "chat_send" && m.prompt === "Follow-up");
      assert.ok(sendFollow?.client_send_id);

      sentToHub.length = 0;
      await portA.emitMessage({ type: "chat_cancel" });
      const cancelFollow = sentToHub.find((m) => m.type === "chat_cancel");
      assert.ok(cancelFollow, "V-12: existing-chat pre-start Stop must emit chat_cancel");
      assert.equal(cancelFollow.chat_id, "chat_existing_1");
      assert.equal(cancelFollow.client_send_id, sendFollow.client_send_id);

      // 2a. Pre-start id-less chat_canceled (actual Hub wire shape: no turn_id, no chat_id) after clear_chat
      const portB0 = makeFakePort(803);
      triggerConnect(portB0);
      await new Promise((r) => setTimeout(r, 15));
      sentToHub.length = 0;
      await portB0.emitMessage({ type: "chat_send", prompt: "Idless pre-start cancel", new_conversation: true });
      const sendB0 = sentToHub.find((m) => m.type === "chat_send" && m.prompt === "Idless pre-start cancel");
      assert.ok(sendB0?.client_send_id);
      handleChatCanceled(ctx, {
        type: "chat_canceled",
        client_send_id: sendB0.client_send_id,
        message: "Canceled before start.",
      });
      assert.equal(hasPendingSend(state, sendB0.client_send_id), false, "V-12: id-less pre-start chat_canceled resolves pending send");

      // 2b. Pre-start chat_canceled WITH chat_id AFTER clear_chat must NOT re-adopt the canceled chat onto the fresh session
      const portB = makeFakePort(802);
      triggerConnect(portB);
      await new Promise((r) => setTimeout(r, 15));
      sentToHub.length = 0;
      await portB.emitMessage({ type: "chat_send", prompt: "Clear before cancel", new_conversation: true });
      const sendB = sentToHub.find((m) => m.type === "chat_send" && m.prompt === "Clear before cancel");
      assert.ok(sendB?.client_send_id);
      await portB.emitMessage({ type: "clear_chat" });
      const keyAfterClear = state.portSessionKeys.get(portB);

      handleChatCanceled(ctx, {
        type: "chat_canceled",
        turn_id: "turn_pre_clr",
        chat_id: "chat_abandoned_clr",
        client_send_id: sendB.client_send_id,
      });
      assert.notEqual(
        state.portSessionKeys.get(portB),
        "chat_abandoned_clr",
        "V-12: clear_chat'd panel MUST NOT re-adopt chat_abandoned_clr on pre-start chat_canceled"
      );
      assert.equal(state.portSessionKeys.get(portB), keyAfterClear);
    },
    {
      tabs: [
        { id: 801, windowId: 1, url: "https://a.example", title: "Tab A", active: true, groupId: -1 },
        { id: 802, windowId: 1, url: "https://b.example", title: "Tab B", active: false, groupId: -1 },
        { id: 803, windowId: 1, url: "https://c.example", title: "Tab C", active: false, groupId: -1 },
      ],
    }
  );

  // 3. Verify turn_events.js adopts activeChatId on pre-start chat_canceled (mirroring chat_error)
  const turnEventsSrc = readFileSync(new URL("../extension/ui/sidepanel/turn_events.js", import.meta.url), "utf8");
  const canceledIdx = turnEventsSrc.indexOf("chat_canceled(msg)");
  const errorIdx = turnEventsSrc.indexOf("chat_error(msg)");
  assert.ok(canceledIdx > 0 && errorIdx > canceledIdx);
  const canceledBlock = turnEventsSrc.slice(canceledIdx, errorIdx);
  assert.match(
    canceledBlock,
    /if\s*\(\s*msg\.chat_id\s*&&\s*!st\.activeChatId\s*&&\s*st\.isTurnRunning/,
    "V-12: turn_events.js chat_canceled must adopt msg.chat_id when pre-start canceled"
  );
});

test("FABLE F-1: id-less pre-start chat_canceled and chat_error with client_send_id NEVER touch sibling primary running turn", async () => {
  await withFakeChrome(
    async ({ triggerConnect }) => {
      const { ctx, state, sentToHub } = makeTestCtx();
      state.maxConcurrentTurns = 3;
      registerSidepanelBridge(ctx, { performEmergencyStopCleanup: async () => {} });

      const portA = makeFakePort(901);
      const portB = makeFakePort(902);
      triggerConnect(portA);
      triggerConnect(portB);
      await new Promise((r) => setTimeout(r, 15));

      // Panel A starts and runs a live primary turn (`turn_A`, `chat_A`).
      await portA.emitMessage({ type: "chat_send", prompt: "Live Task A", new_conversation: true });
      const sendA = sentToHub.find((m) => m.type === "chat_send" && m.prompt === "Live Task A");
      assert.ok(sendA?.client_send_id);
      handleChatStarted(ctx, {
        type: "chat_started",
        turn_id: "turn_A_f1",
        chat_id: "chat_A_f1",
        client_send_id: sendA.client_send_id,
      });
      assert.equal(getTurnRegistry(state).getPrimary()?.turnId, "turn_A_f1");

      // Panel B sends a pre-start new-chat message (`sendB`), then Hub emits id-less `chat_canceled`
      // carrying ONLY `client_send_id` (no `chat_id`, no `turn_id`).
      sentToHub.length = 0;
      await portB.emitMessage({ type: "chat_send", prompt: "Prestart Cancel B", new_conversation: true });
      const sendB = sentToHub.find((m) => m.type === "chat_send" && m.prompt === "Prestart Cancel B");
      assert.ok(sendB?.client_send_id);
      assert.equal(getTurnRegistry(state).count(), 2);

      portA.posted.length = 0;
      portB.posted.length = 0;
      handleChatCanceled(ctx, {
        type: "chat_canceled",
        client_send_id: sendB.client_send_id,
        message: "Canceled before start.",
      });

      assert.equal(getTurnRegistry(state).count(), 1, "F-1: sibling turn MUST survive id-less pre-start chat_canceled");
      assert.equal(getTurnRegistry(state).find({ chatId: "chat_A_f1" })?.turnId, "turn_A_f1");
      assert.equal(hasPendingSend(state, sendB.client_send_id), false, "F-1: Panel B pending send cleaned up");
      assert.ok(portB.posted.some((m) => m.type === "chat_canceled"), "F-1: Panel B receives scoped chat_canceled");
      assert.equal(
        portA.posted.some((m) => m.type === "chat_canceled" || (m.type === "turn_state" && m.running === false)),
        false,
        "F-1: Panel A MUST NOT receive Panel B's id-less chat_canceled or unlock"
      );

      // Repeat for id-less pre-start `chat_error` carrying ONLY `client_send_id` (no `chat_id`, no `turn_id`).
      sentToHub.length = 0;
      await portB.emitMessage({ type: "chat_send", prompt: "Prestart Error B2", new_conversation: true });
      const sendB2 = sentToHub.find((m) => m.type === "chat_send" && m.prompt === "Prestart Error B2");
      assert.ok(sendB2?.client_send_id);
      assert.equal(getTurnRegistry(state).count(), 2);

      portA.posted.length = 0;
      portB.posted.length = 0;
      handleChatError(ctx, {
        type: "chat_error",
        client_send_id: sendB2.client_send_id,
        error: "Pre-start model failure",
      });

      assert.equal(getTurnRegistry(state).count(), 1, "F-1: sibling turn MUST survive id-less pre-start chat_error");
      assert.equal(getTurnRegistry(state).find({ chatId: "chat_A_f1" })?.turnId, "turn_A_f1");
      assert.equal(hasPendingSend(state, sendB2.client_send_id), false, "F-1: Panel B2 pending send cleaned up");
      assert.ok(portB.posted.some((m) => m.type === "chat_error"), "F-1: Panel B receives scoped chat_error");
      assert.equal(
        portA.posted.some((m) => m.type === "chat_error" || (m.type === "turn_state" && m.running === false)),
        false,
        "F-1: Panel A MUST NOT receive Panel B2's id-less chat_error"
      );

      // Unknown/late id-less `client_send_id` must ALSO leave sibling primary turn untouched.
      portA.posted.length = 0;
      handleChatCanceled(ctx, {
        type: "chat_canceled",
        client_send_id: "send_stale_unknown_999",
      });
      assert.equal(getTurnRegistry(state).count(), 1, "F-1: unknown id-less client_send_id never touches sibling");
      assert.equal(portA.posted.some((m) => m.type === "chat_canceled"), false);
    },
    {
      tabs: [
        { id: 901, windowId: 1, url: "https://a.example", title: "Tab A", active: true, groupId: -1 },
        { id: 902, windowId: 1, url: "https://b.example", title: "Tab B", active: false, groupId: -1 },
      ],
    }
  );
});

test("FABLE F-4: id-less chat_cancel_ignored with turn_running:false NEVER wipes active or optimistic turns", async () => {
  const { handleChatCancelIgnored } = await import("../extension/lib/hub_events/turn_lifecycle.js");
  await withFakeChrome(
    async ({ triggerConnect }) => {
      const { ctx, state, sentToHub } = makeTestCtx();
      state.maxConcurrentTurns = 3;
      registerSidepanelBridge(ctx, { performEmergencyStopCleanup: async () => {} });

      const portA = makeFakePort(911);
      triggerConnect(portA);
      await new Promise((r) => setTimeout(r, 15));

      // Panel A has an in-flight optimistic turn not yet acknowledged by Hub.
      await portA.emitMessage({ type: "chat_send", prompt: "In-flight A", new_conversation: true });
      const sendA = sentToHub.find((m) => m.type === "chat_send" && m.prompt === "In-flight A");
      assert.ok(sendA?.client_send_id);
      assert.equal(getTurnRegistry(state).count(), 1);

      // Hub sends an id-less `chat_cancel_ignored` with `turn_running: false` (no chat_id, turn_id, or client_send_id).
      portA.posted.length = 0;
      handleChatCancelIgnored(ctx, {
        type: "chat_cancel_ignored",
        turn_running: false,
        running_turns: [],
      });

      assert.equal(
        getTurnRegistry(state).count(),
        1,
        "F-4: id-less chat_cancel_ignored(turn_running:false) MUST NOT call turns.clear() and wipe optimistic turns"
      );
      assert.equal(hasPendingSend(state, sendA.client_send_id), true, "F-4: Panel A pending send stays intact");
      assert.equal(
        portA.posted.some((m) => m.type === "turn_state" && m.running === false),
        false,
        "F-4: Panel A must not be unlocked by an unscoped id-less cancel_ignored"
      );

      // Explicit scoped `chat_id` on `chat_cancel_ignored(turn_running:false)` still cleans that exact turn.
      handleChatStarted(ctx, {
        type: "chat_started",
        turn_id: "turn_A_f4",
        chat_id: "chat_A_f4",
        client_send_id: sendA.client_send_id,
      });
      handleChatCancelIgnored(ctx, {
        type: "chat_cancel_ignored",
        chat_id: "chat_A_f4",
        turn_id: "turn_A_f4",
        turn_running: false,
      });
      assert.equal(getTurnRegistry(state).count(), 0, "F-4: explicitly scoped chat_cancel_ignored still clears matching turn");
    },
    {
      tabs: [{ id: 911, windowId: 1, url: "https://a.example", title: "Tab A", active: true, groupId: -1 }],
    }
  );
});
