// Module 4 Architectural Invariants & Handler-Level Behavioral Tests.
// Auto-executed by tests/test_js_suite.py and `node --test tests/test_module4_invariants.mjs`.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  broadcastApprovalsSyncPerPort,
  getPendingApprovalsForPort,
  handleApprovalRequest,
  handleApprovalResolved,
} from "../extension/lib/hub_events/approvals.js";
import { HUB_ROUTES, dispatchHubMessage } from "../extension/lib/hub_events/router.js";
import {
  beginScheduledRun,
  getScheduledRun,
  markScheduledRunSent,
  sweepScheduledRuns,
} from "../extension/lib/hub_events/scheduled_runs.js";
import { handleAuthOk, handleEmergencyStop, handleHubStatusChange } from "../extension/lib/hub_events/session_events.js";
import { createOwnerSyncScheduler } from "../extension/lib/owner_sync.js";
import { ExtensionPolicy } from "../extension/lib/policy.js";
import { scheduledScopeKey, sidepanelChatScopeKey } from "../extension/lib/scope.js";
import { createSwLifecycle } from "../extension/lib/sw_lifecycle.js";
import {
  createSwState,
  getTurnRegistry,
  setSessionChatBinding,
  upsertActiveTurn,
} from "../extension/lib/sw_state.js";
import { handleTabUpdated } from "../extension/lib/tab_events.js";
import { getTabRegistry } from "../extension/lib/tab_registry.js";

function walkJsFiles(dirUrl, prefix = "") {
  const out = [];
  for (const entry of readdirSync(dirUrl, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (entry.name === "dist" || entry.name === "node_modules") continue;
      out.push(...walkJsFiles(new URL(`${entry.name}/`, dirUrl), `${prefix}${entry.name}/`));
    } else if (entry.name.endsWith(".js")) {
      out.push({ rel: `${prefix}${entry.name}`, url: new URL(entry.name, dirUrl) });
    }
  }
  return out;
}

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

function makeTestHarness() {
  const state = createSwState();
  state.bootstrapReady = Promise.resolve();
  state.bootstrapDone = true;
  const policy = new ExtensionPolicy();
  const sentToHub = [];
  const hub = {
    authenticated: true,
    send(payload) {
      sentToHub.push(payload);
      return true;
    },
  };
  const cdp = {
    attachedTabs: new Set(),
    localNetworkGuard: {
      _activeTurnCount: 0,
      syncTurnCount() {},
      exitTurn() {},
      cancelDeferredAgentNavigation() {},
    },
    async noteTabDestination() {},
    async detach() {},
    async detachAll() {},
  };
  const faviconCalls = [];
  const abortedCalls = [];
  const ctx = {
    state,
    policy,
    cdp,
    hub,
    modeMemory: null,
    watcherManager: {
      handleTabNavigation: async () => {},
      clearTabState: () => {},
    },
    toolRunner: {
      getInFlightCount: () => 0,
      abortInFlightTools: (reason, opts) => {
        abortedCalls.push({ reason, opts });
        return 0;
      },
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
  return { ctx, state, policy, hub, cdp, sentToHub, faviconCalls, abortedCalls };
}

function makeFakePort(name = "sidepanel") {
  const messages = [];
  return {
    name,
    messages,
    postMessage(msg) {
      messages.push(msg);
    },
  };
}

// ---------------------------------------------------------------------------
// Static Architectural Invariants (Module 4)
// ---------------------------------------------------------------------------

test("Module 4 Inv 1: Hub->Extension AST route parity (every Hub message type is in HUB_ROUTES) & unknown types warn", () => {
  const repoRoot = fileURLToPath(new URL("../", import.meta.url));
  const pyCode = `
import ast, json, os
types = set()
# 1. hub/protocol.py outbound Hub->Ext models
proto_tree = ast.parse(open("hub/protocol.py").read(), filename="hub/protocol.py")
INBOUND_OR_PREAUTH = {"auth_challenge", "auth_response", "tool_result", "approval_decision", "chat_send", "chat_cancel", "resume", "policy_update"}
for node in ast.walk(proto_tree):
    if isinstance(node, ast.ClassDef):
        for stmt in node.body:
            if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.target.id == "type":
                if isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                    if stmt.value.value not in INBOUND_OR_PREAUTH:
                        types.add(stmt.value.value)
# 2. All Hub dict literals with "type": "<str>" (excluding ASGI/ACP content blocks)
NON_WS_BLOCKS = {"http", "http.response.start", "http.response.body", "image", "text"}
for root, dirs, files in os.walk("hub"):
    for f in sorted(files):
        if not f.endswith(".py") or f in ("protocol.py", "mcp_stdio.py", "native_bridge.py"):
            continue
        path = os.path.join(root, f)
        tree = ast.parse(open(path).read(), filename=path)
        for node in ast.walk(tree):
            if isinstance(node, ast.Dict):
                for k, v in zip(node.keys, node.values):
                    if isinstance(k, ast.Constant) and k.value == "type" and isinstance(v, ast.Constant) and isinstance(v.value, str):
                        if v.value not in NON_WS_BLOCKS and v.value not in INBOUND_OR_PREAUTH:
                            types.add(v.value)
print(json.dumps(sorted(types)))
`;
  const res = spawnSync("python3", ["-c", pyCode], {
    cwd: repoRoot,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
  assert.equal(res.status, 0, `AST scan failed: ${res.stderr}`);
  const hubEventTypes = JSON.parse(res.stdout.trim());
  assert.ok(hubEventTypes.length >= 30, `Expected >= 30 Hub->Ext event types, got ${hubEventTypes.length}`);

  const routeKeys = new Set(Object.keys(HUB_ROUTES));
  const missing = hubEventTypes.filter((t) => !routeKeys.has(t));
  assert.deepEqual(
    missing,
    [],
    `Hub->Extension message types missing from HUB_ROUTES: ${missing.join(", ")}`
  );

  // Unknown Hub message types warn rather than silently failing or throwing
  const warnings = [];
  const origWarn = console.warn;
  console.warn = (...args) => warnings.push(args.join(" "));
  try {
    const { ctx } = makeTestHarness();
    assert.equal(dispatchHubMessage(ctx, { type: "unknown_future_frame_xyz" }), undefined);
    assert.equal(warnings.length, 1);
    assert.match(warnings[0], /unknown_future_frame_xyz/);
  } finally {
    console.warn = origWarn;
  }
});

test("Module 4 Inv 2: background.js <= 700 LOC, zero switch(msg.type), and zero case \"chat_*\" outside turn_lifecycle.js", () => {
  const bgSrc = readFileSync(new URL("../extension/background.js", import.meta.url), "utf8");
  const bgLoc = bgSrc.split("\n").length;
  assert.ok(bgLoc <= 700, `extension/background.js must stay <= 700 LOC (found ${bgLoc})`);
  assert.doesNotMatch(stripCommentsAndStrings(bgSrc), /\bswitch\s*\(\s*msg\s*\??\.\s*type\s*\)/);

  const files = walkJsFiles(new URL("../extension/", import.meta.url), "extension/");
  const chatCaseViolations = [];
  for (const f of files) {
    if (f.rel === "extension/lib/hub_events/turn_lifecycle.js") continue;
    // Sidepanel UI renders chat events in its own port switch; enforce service-worker boundary
    if (f.rel === "extension/sidepanel.js") continue;
    const raw = readFileSync(f.url, "utf8");
    const lines = raw.split("\n");
    for (let i = 0; i < lines.length; i += 1) {
      if (/\bcase\s+["']chat_/.test(lines[i])) {
        chatCaseViolations.push(`${f.rel}:${i + 1}: ${lines[i].trim()}`);
      }
    }
  }
  assert.deepEqual(
    chatCaseViolations,
    [],
    `Unexpected case "chat_*" outside turn_lifecycle.js:\n${chatCaseViolations.join("\n")}`
  );
});

test("Module 4 Inv 3: zero reads of legacy activeTurn* or activeScheduledTaskName in extension/lib/hub_events/**", () => {
  const files = walkJsFiles(
    new URL("../extension/lib/hub_events/", import.meta.url),
    "extension/lib/hub_events/"
  );
  assert.ok(files.length >= 6, `Expected >= 6 hub_events modules, found ${files.length}`);
  const forbidden =
    /\.\s*(?:activeTurn(?:Running|Id|ChatId|SessionKey|TabId)|activeScheduledTaskName)\b/g;
  const violations = [];
  for (const f of files) {
    const stripped = stripCommentsAndStrings(readFileSync(f.url, "utf8"));
    const lines = stripped.split("\n");
    for (let i = 0; i < lines.length; i += 1) {
      forbidden.lastIndex = 0;
      const m = forbidden.exec(lines[i]);
      if (m) violations.push(`${f.rel}:${i + 1}: ${m[0].trim()}`);
    }
  }
  assert.deepEqual(
    violations,
    [],
    `Legacy activeTurn* reads forbidden inside extension/lib/hub_events/:\n${violations.join("\n")}`
  );
});

test("Module 4 Inv 4: single-owner scheduledRunsInFlight/pendingScheduledRun & controlled turn removal boundaries", () => {
  const files = walkJsFiles(new URL("../extension/", import.meta.url), "extension/");
  const ALLOWED_SCHED = new Set([
    "extension/lib/hub_events/scheduled_runs.js",
    "extension/lib/sw_state.js",
  ]);
  const ALLOWED_TURN_REMOVE = new Set([
    "extension/lib/hub_events/turn_lifecycle.js",
    "extension/lib/hub_events/scheduled_runs.js",
    "extension/lib/turn_registry.js",
    "extension/lib/sw_state.js",
  ]);
  const ALLOWED_TURN_CLEAR = new Set([
    "extension/lib/hub_events/turn_lifecycle.js",
    "extension/lib/hub_events/session_events.js",
    "extension/lib/sw_lifecycle.js",
    "extension/lib/turn_registry.js",
    "extension/lib/sw_state.js",
  ]);
  const schedRe = /\b(?:scheduledRunsInFlight|pendingScheduledRun)\b/g;
  const removeRe = /\b(?:turns\.remove|removeActiveTurn)\s*\(/g;
  const clearRe = /\b(?:turns|getTurnRegistry\([^)]*\))\.clear\s*\(/g;

  const schedViolations = [];
  const removeViolations = [];
  const clearViolations = [];
  for (const f of files) {
    const stripped = stripCommentsAndStrings(readFileSync(f.url, "utf8"));
    const lines = stripped.split("\n");
    for (let i = 0; i < lines.length; i += 1) {
      if (!ALLOWED_SCHED.has(f.rel)) {
        schedRe.lastIndex = 0;
        const m = schedRe.exec(lines[i]);
        if (m) schedViolations.push(`${f.rel}:${i + 1}: ${m[0]}`);
      }
      if (!ALLOWED_TURN_REMOVE.has(f.rel)) {
        removeRe.lastIndex = 0;
        const m = removeRe.exec(lines[i]);
        if (m) removeViolations.push(`${f.rel}:${i + 1}: ${m[0]}`);
      }
      if (!ALLOWED_TURN_CLEAR.has(f.rel)) {
        clearRe.lastIndex = 0;
        const m = clearRe.exec(lines[i]);
        if (m) clearViolations.push(`${f.rel}:${i + 1}: ${m[0]}`);
      }
    }
  }
  assert.deepEqual(
    schedViolations,
    [],
    `scheduledRunsInFlight/pendingScheduledRun must only be accessed in scheduled_runs.js & sw_state.js:\n${schedViolations.join("\n")}`
  );
  assert.deepEqual(
    removeViolations,
    [],
    `Turn removal must stay in controlled lifecycle modules:\n${removeViolations.join("\n")}`
  );
  assert.deepEqual(
    clearViolations,
    [],
    `Turn clearing must stay in controlled lifecycle modules:\n${clearViolations.join("\n")}`
  );
});

test("Module 4 Inv 5: ownership-set direct writes burn-down cap (<= 28 total, 0 in background.js)", () => {
  const files = walkJsFiles(new URL("../extension/", import.meta.url), "extension/");
  const ALLOWED = new Set(["extension/lib/tab_registry.js", "extension/lib/sw_state.js"]);
  const ZERO_FILES = new Set([
    "extension/background.js",
    "extension/lib/hub_events/router.js",
    "extension/lib/hub_events/approvals.js",
    "extension/lib/hub_events/state_sync_events.js",
    "extension/lib/hub_events/session_events.js",
    "extension/lib/hub_events/tool_invocations.js",
  ]);
  const ownRe =
    /\b(?:agentCreatedTabs|ownedGroupIds|tabGroupIds|sessionGroups|turnCreatedTabs|turnCreatedTabsByChat)\s*\??\.\s*(?:add|set|delete|clear)\s*\(/g;

  const hits = [];
  const zeroViolations = [];
  for (const f of files) {
    if (ALLOWED.has(f.rel)) continue;
    const stripped = stripCommentsAndStrings(readFileSync(f.url, "utf8"));
    const lines = stripped.split("\n");
    for (let i = 0; i < lines.length; i += 1) {
      ownRe.lastIndex = 0;
      const m = ownRe.exec(lines[i]);
      if (m) {
        hits.push(`${f.rel}:${i + 1}: ${m[0]}`);
        if (ZERO_FILES.has(f.rel)) zeroViolations.push(`${f.rel}:${i + 1}: ${m[0]}`);
      }
    }
  }
  assert.deepEqual(zeroViolations, [], `Forbidden direct ownership-set writes:\n${zeroViolations.join("\n")}`);
  assert.ok(
    hits.length <= 28,
    `Ownership-set writes outside tab_registry.js/sw_state.js grew above baseline 28 (found ${hits.length}):\n${hits.join("\n")}`
  );
});

test("Module 4 Inv 6: JS twin of Hub Inv 2 — zero literal scope .startsWith() outside extension/lib/scope.js", () => {
  const files = walkJsFiles(new URL("../extension/", import.meta.url), "extension/");
  const literalPrefixRe =
    /\.startsWith\(\s*["'](?:sidepanel|mcp:|sdk:|scheduled:|sess_|ipc:|cli:)/g;
  const violations = [];
  for (const f of files) {
    if (f.rel === "extension/lib/scope.js") continue;
    const raw = readFileSync(f.url, "utf8");
    const lines = raw.split("\n");
    for (let i = 0; i < lines.length; i += 1) {
      const lineNoComment = lines[i].replace(/\/\/.*$/, "");
      literalPrefixRe.lastIndex = 0;
      const m = literalPrefixRe.exec(lineNoComment);
      if (m) violations.push(`${f.rel}:${i + 1}: ${m[0]}`);
    }
  }
  assert.deepEqual(
    violations,
    [],
    `Literal scope prefix checks must use extension/lib/scope.js:\n${violations.join("\n")}`
  );
});

// ---------------------------------------------------------------------------
// Handler-Level Behavioral & Leak Tests (Module 4 Inv 7)
// ---------------------------------------------------------------------------

test("Module 4 Behavior (P1-1): unknown-id terminal chat_result/chat_error/chat_canceled leaves running turn & pendingSends intact", () => {
  const { ctx, state } = makeTestHarness();
  const turns = getTurnRegistry(state);

  // Active turn A running + pendingSend for Chat B in flight
  upsertActiveTurn(state, {
    turnId: "turn_A",
    chatId: "chat_A",
    sessionKey: "chat_A",
    tabId: 101,
  });
  const pendingB = {
    sessionKey: "sess_B",
    chatId: "chat_B",
    conversationId: "conv_B",
    prompt: "Still waiting",
    transcript: [],
    turnCreatedTabs: [],
  };
  state.pendingSends.set("sess_B", pendingB);
  state.pendingSend = pendingB;

  for (const type of ["chat_result", "chat_error", "chat_canceled"]) {
    dispatchHubMessage(ctx, {
      type,
      chat_id: "chat_ghost_stale",
      turn_id: "turn_ghost_stale",
      text: "stale event",
      error: "stale error",
    });
    assert.equal(turns.count(), 1, `${type} with unknown id must NOT remove running turn A`);
    assert.equal(turns.find({ chatId: "chat_A" })?.turnId, "turn_A");
    assert.equal(state.pendingSends.has("sess_B"), true, `${type} with unknown id must NOT delete Chat B pendingSend`);
    assert.equal(state.pendingSend, pendingB);
  }
});

test("Module 4 Behavior (P1-3 + synchronous ordering): concurrent same-named isolated scheduled runs get distinct workspaces, aliases, and clean up with zero leaks", () => {
  const { ctx, state } = makeTestHarness();
  const tabReg = getTabRegistry(state);
  const turns = getTurnRegistry(state);
  const task = { id: "task_daily", name: "Daily Sync", isolatedTab: true };

  // Launch run 1
  const r1 = beginScheduledRun(state, task);
  tabReg.registerScheduledTab(task.id, 301, { groupId: 701, windowId: 1, runId: r1.runId });
  markScheduledRunSent(state, r1.claim, { task, tabId: 301, groupId: 701, isolated: true });
  upsertActiveTurn(state, {
    turnId: null,
    chatId: null,
    sessionKey: r1.runId,
    tabId: 301,
    scheduledRunId: r1.runId,
    scheduledTaskId: task.id,
    scheduledTaskName: task.name,
  });
  // Release claim as runScheduledTask does for isolated runs
  state.pendingScheduledRun = null;

  // Launch run 2 of the EXACT SAME task concurrently
  const r2 = beginScheduledRun(state, task);
  tabReg.registerScheduledTab(task.id, 302, { groupId: 702, windowId: 1, runId: r2.runId });
  markScheduledRunSent(state, r2.claim, { task, tabId: 302, groupId: 702, isolated: true });
  upsertActiveTurn(state, {
    turnId: null,
    chatId: null,
    sessionKey: r2.runId,
    tabId: 302,
    scheduledRunId: r2.runId,
    scheduledTaskId: task.id,
    scheduledTaskName: task.name,
  });

  // Synchronous chat_started -> alias MUST be installed before any microtask tick!
  dispatchHubMessage(ctx, {
    type: "chat_started",
    turn_id: "turn_s1",
    chat_id: "chat_s1",
    scheduled_task: task.name,
    scheduled_run_id: r1.runId,
  });
  assert.equal(
    tabReg.areScopesEquivalent(scheduledScopeKey(r1.runId), sidepanelChatScopeKey("chat_s1")),
    true,
    "chat_started must synchronously bind scheduled:<run1> <-> sidepanel:chat_s1"
  );

  dispatchHubMessage(ctx, {
    type: "chat_started",
    turn_id: "turn_s2",
    chat_id: "chat_s2",
    scheduled_task: task.name,
    scheduled_run_id: r2.runId,
  });
  assert.equal(
    tabReg.areScopesEquivalent(scheduledScopeKey(r2.runId), sidepanelChatScopeKey("chat_s2")),
    true
  );
  // Strict isolation: run 1 and run 2 MUST NOT share an alias group or tab access!
  assert.equal(
    tabReg.areScopesEquivalent(sidepanelChatScopeKey("chat_s1"), sidepanelChatScopeKey("chat_s2")),
    false,
    "concurrent runs of the same task must stay strictly isolated"
  );
  const p1 = tabReg.resolvePrincipal({ scope: sidepanelChatScopeKey("chat_s1"), source: "sidepanel" });
  const p2 = tabReg.resolvePrincipal({ scope: sidepanelChatScopeKey("chat_s2"), source: "sidepanel" });
  assert.equal(tabReg.canAccess(p1, { id: 301, groupId: 701 }, "act", "browser_click_ref").allowed, true);
  assert.equal(tabReg.canAccess(p1, { id: 302, groupId: 702 }, "read", "browser_read_page").allowed, false);
  assert.equal(tabReg.canAccess(p2, { id: 302, groupId: 702 }, "act", "browser_click_ref").allowed, true);
  assert.equal(tabReg.canAccess(p2, { id: 301, groupId: 701 }, "read", "browser_read_page").allowed, false);

  // exportTabOwners() reports each tab under its own distinct owner scope
  const owners = tabReg.exportTabOwners();
  assert.notEqual(owners[301], owners[302]);

  // Complete run 1: run 2 remains completely intact
  dispatchHubMessage(ctx, {
    type: "chat_result",
    turn_id: "turn_s1",
    chat_id: "chat_s1",
    scheduled_task: task.name,
    scheduled_run_id: r1.runId,
    text: "Run 1 done",
  });
  assert.equal(turns.count(), 1);
  assert.equal(getScheduledRun(state, r1.runId), null);
  assert.notEqual(getScheduledRun(state, r2.runId), null);
  assert.equal(tabReg.getWorkspace(scheduledScopeKey(r1.runId)), null);
  assert.notEqual(tabReg.getWorkspace(scheduledScopeKey(r2.runId)), null);

  // Complete run 2: zero leaks remain
  dispatchHubMessage(ctx, {
    type: "chat_result",
    turn_id: "turn_s2",
    chat_id: "chat_s2",
    scheduled_task: task.name,
    scheduled_run_id: r2.runId,
    text: "Run 2 done",
  });
  assert.equal(turns.count(), 0);
  assert.equal(state.scheduledRunsInFlight.size, 0);
  assert.equal(tabReg.aliasGroups.size, 0);
  assert.equal(
    [...state.sessionWorkspaces.keys()].filter((k) => k.startsWith("scheduled:")).length,
    0
  );
});

function withFakeChrome(overrides, fn) {
  const prev = globalThis.chrome;
  globalThis.chrome = {
    action: { setBadgeText: async () => {}, setBadgeBackgroundColor: async () => {} },
    alarms: { clear: async () => true, create: () => {}, get: async () => null },
    notifications: { create: () => {}, clear: () => {} },
    storage: {
      local: { get: async () => ({}), set: async () => {} },
      session: { get: async () => ({}), set: async () => {} },
    },
    tabs: {
      query: async () => [],
      remove: async () => {},
      ungroup: async () => {},
    },
    ...(overrides || {}),
  };
  const cleanup = () => {
    if (prev === undefined) delete globalThis.chrome;
    else globalThis.chrome = prev;
  };
  try {
    const out = fn();
    if (out && typeof out.then === "function") {
      return out.finally(cleanup);
    }
    cleanup();
    return out;
  } catch (err) {
    cleanup();
    throw err;
  }
}

test("Module 4 Behavior (Reconnect sweep): disconnect + auth_ok preserves live scheduled run and sweeps orphaned ones", () => {
  return withFakeChrome(null, () => {
  const { ctx, state } = makeTestHarness();
  const tabReg = getTabRegistry(state);
  const turns = getTurnRegistry(state);
  const taskA = { id: "tA", name: "Alive Job", isolatedTab: true };
  const taskB = { id: "tB", name: "Dead Job", isolatedTab: true };

  const alive = beginScheduledRun(state, taskA);
  tabReg.registerScheduledTab(taskA.id, 401, { groupId: 801, windowId: 1, runId: alive.runId });
  markScheduledRunSent(state, alive.claim, { task: taskA, tabId: 401, groupId: 801, isolated: true });
  dispatchHubMessage(ctx, {
    type: "chat_started",
    turn_id: "turn_alive",
    chat_id: "chat_alive",
    scheduled_task: taskA.name,
    scheduled_run_id: alive.runId,
  });

  const dead = beginScheduledRun(state, taskB);
  tabReg.registerScheduledTab(taskB.id, 402, { groupId: 802, windowId: 1, runId: dead.runId });
  markScheduledRunSent(state, dead.claim, { task: taskB, tabId: 402, groupId: 802, isolated: true });
  dispatchHubMessage(ctx, {
    type: "chat_started",
    turn_id: "turn_dead",
    chat_id: "chat_dead",
    scheduled_task: taskB.name,
    scheduled_run_id: dead.runId,
  });

  // Hub drops briefly (reconnecting)
  handleHubStatusChange(ctx, { state: "reconnecting", authenticated: false });
  assert.equal(turns.count(), 0);
  // Both inFlight records remain until auth_ok tells us which survived
  assert.equal(state.scheduledRunsInFlight.size, 2);

  // Hub reconnects: ONLY `alive` is still running
  handleAuthOk(ctx, {
    type: "auth_ok",
    models: [],
    running_turns: [
      {
        turn_id: "turn_alive",
        chat_id: "chat_alive",
        scheduled_task: taskA.name,
        scheduled_run_id: alive.runId,
      },
    ],
    pending_approvals: [],
  });
  assert.equal(turns.count(), 1);
  const reconciled = turns.find({ chatId: "chat_alive" });
  assert.equal(reconciled?.tabId, 401, "reconnect must preserve alive scheduled run's tabId");
  assert.equal(reconciled?.scheduledTaskId, "tA");
  assert.notEqual(getScheduledRun(state, alive.runId), null);
  assert.equal(getScheduledRun(state, dead.runId), null, "dead run must be swept on auth_ok");
  assert.equal(tabReg.getWorkspace(scheduledScopeKey(dead.runId)), null);
  assert.notEqual(tabReg.getWorkspace(scheduledScopeKey(alive.runId)), null);

  // Subsequent auth_ok with running_turns: [] sweeps the last run cleanly too
  handleAuthOk(ctx, {
    type: "auth_ok",
    models: [],
    running_turns: [],
    pending_approvals: [],
  });
  assert.equal(turns.count(), 0);
  assert.equal(state.scheduledRunsInFlight.size, 0);
  assert.equal(tabReg.aliasGroups.size, 0);
  assert.equal(
    [...state.sessionWorkspaces.keys()].filter((k) => k.startsWith("scheduled:")).length,
    0
  );
  });
});

test("Module 4 Behavior (P2-10): per-chat approval routing isolates Chat A from Chat B across live, connect replay, reconnect sync, resolved, and favicon", () => {
  return withFakeChrome(null, () => {
  const { ctx, state, faviconCalls } = makeTestHarness();
  const portA = makeFakePort("spA");
  const portB = makeFakePort("spB");
  state.sidepanelPorts.add(portA);
  state.sidepanelPorts.add(portB);
  state.portSessionKeys.set(portA, "sess_A");
  state.portSessionKeys.set(portB, "sess_B");
  setSessionChatBinding(state, "sess_A", { chatId: "chat_A", conversationId: "conv_A" });
  setSessionChatBinding(state, "sess_B", { chatId: "chat_B", conversationId: "conv_B" });

  // Chat B has an active turn on tab 22; Chat A has NO tab bound yet (testing favicon fallback safety!)
  upsertActiveTurn(state, { turnId: "turn_B", chatId: "chat_B", sessionKey: "sess_B", tabId: 22 });

  const reqA = {
    type: "approval_request",
    approval_id: "appr_A1",
    tool: "browser_click_ref",
    source: "sidepanel",
    chat_id: "chat_A",
    reason: "Click submit",
  };
  handleApprovalRequest(ctx, reqA);

  // Only Port A received appr_A1; Port B received NOTHING!
  assert.equal(portA.messages.filter((m) => m.type === "approval_request").length, 1);
  assert.equal(portB.messages.filter((m) => m.type === "approval_request").length, 0);
  // Handoff favicon MUST NOT fall back to Chat B's tab 22!
  assert.equal(
    faviconCalls.some((c) => c.tabId === 22),
    false,
    "Chat A approval handoff favicon must NEVER touch Chat B's tab"
  );

  // Sidepanel connect replay filters per port (also verifying conv_ scope_key matching!)
  const reqConvA = {
    type: "approval_request",
    approval_id: "appr_A2",
    tool: "browser_type_text",
    scope_key: "sidepanel:conv_A",
    reason: "Type text",
  };
  handleApprovalRequest(ctx, reqConvA);

  assert.deepEqual(
    getPendingApprovalsForPort(state, portA).map((a) => a.approval_id),
    ["appr_A1", "appr_A2"]
  );
  assert.deepEqual(getPendingApprovalsForPort(state, portB), []);

  // Reconnect approvals_sync sends per-port filtered lists
  broadcastApprovalsSyncPerPort(state);
  const syncA = portA.messages.find((m) => m.type === "approvals_sync");
  const syncB = portB.messages.find((m) => m.type === "approvals_sync");
  assert.equal(syncA.approvals.length, 2);
  assert.equal(syncB.approvals.length, 0);

  // External MCP approval broadcasts to ALL ports so the user can approve CLI/MCP prompts
  const reqMcp = {
    type: "approval_request",
    approval_id: "appr_M1",
    tool: "browser_navigate",
    source: "mcp",
    chat_id: null,
    scope_key: "mcp:cli-session-1",
    reason: "External CLI navigate",
  };
  handleApprovalRequest(ctx, reqMcp);
  assert.equal(portA.messages.some((m) => m.approval_id === "appr_M1"), true);
  assert.equal(portB.messages.some((m) => m.approval_id === "appr_M1"), true);

  // approval_resolved for Chat A reaches ONLY Port A (not Port B)
  handleApprovalResolved(ctx, { type: "approval_resolved", approval_id: "appr_A1", approved: true });
  assert.equal(
    portA.messages.some((m) => m.type === "approval_resolved" && m.approval_id === "appr_A1"),
    true
  );
  assert.equal(
    portB.messages.some((m) => m.type === "approval_resolved" && m.approval_id === "appr_A1"),
    false
  );
  });
});

test("Module 4 Behavior (P2-2 & P2-4): exportTabOwners includes group-derived owners and handleTabUpdated groupId emits coalesced owner delta", async () => {
  const { ctx, state, sentToHub } = makeTestHarness();
  const tabReg = getTabRegistry(state);

  // Register workspace for group 500 without explicitly adding tab 77 to ws.tabIds yet
  tabReg.setWorkspaceGroup("mcp:sess_group", 500, { windowId: 1 });
  tabReg.recordTabGroup(77, 500);

  // P2-2: full exportTabOwners MUST include tab 77 via tabGroupIds
  const fullOwners = tabReg.exportTabOwners();
  assert.equal(fullOwners[77], "mcp:sess_group");

  // P2-4: handleTabUpdated with changeInfo.groupId schedules coalesced owner_sync
  await withFakeChrome(null, async () => {
    await handleTabUpdated(
      ctx,
      77,
      { groupId: 500 },
      { id: 77, windowId: 1, groupId: 500, active: false, url: "https://example.com/" }
    );
    // Wait for queueMicrotask coalescer to flush
    await new Promise((r) => setTimeout(r, 0));
    const ownerFrames = sentToHub.filter(
      (f) => f.type === "tab_state_sync" && f.tab_owners && f.tab_owners[77] === "mcp:sess_group"
    );
    assert.ok(ownerFrames.length >= 1, "handleTabUpdated groupId change must emit tab_owners delta for tab 77");
  });
});

test("Module 4 Behavior (Zero-leak matrix): error, cancel, busy refusal, and emergency_stop leave zero scheduled leaks", async () => {
  const outcomes = ["chat_error", "chat_canceled", "chat_busy", "emergency_stop"];
  await withFakeChrome(null, async () => {
    for (const outcome of outcomes) {
      const { ctx, state } = makeTestHarness();
      const tabReg = getTabRegistry(state);
      const turns = getTurnRegistry(state);
      const task = { id: `task_${outcome}`, name: `Job ${outcome}`, isolatedTab: true, enabled: true };
      state.scheduledTasks.push(task);

      const { runId, claim } = beginScheduledRun(state, task);
      tabReg.registerScheduledTab(task.id, 601, { groupId: 901, windowId: 1, runId });
      markScheduledRunSent(state, claim, { task, tabId: 601, groupId: 901, isolated: true });
      upsertActiveTurn(state, {
        turnId: null,
        chatId: null,
        sessionKey: runId,
        tabId: 601,
        scheduledRunId: runId,
        scheduledTaskId: task.id,
        scheduledTaskName: task.name,
      });

      if (outcome !== "chat_busy") {
        dispatchHubMessage(ctx, {
          type: "chat_started",
          turn_id: `t_${outcome}`,
          chat_id: `c_${outcome}`,
          scheduled_task: task.name,
          scheduled_run_id: runId,
        });
      }

      if (outcome === "chat_error") {
        dispatchHubMessage(ctx, {
          type: "chat_error",
          turn_id: `t_${outcome}`,
          chat_id: `c_${outcome}`,
          scheduled_task: task.name,
          scheduled_run_id: runId,
          error: "boom",
        });
      } else if (outcome === "chat_canceled") {
        dispatchHubMessage(ctx, {
          type: "chat_canceled",
          turn_id: `t_${outcome}`,
          chat_id: `c_${outcome}`,
          scheduled_task: task.name,
          scheduled_run_id: runId,
        });
      } else if (outcome === "chat_busy") {
        dispatchHubMessage(ctx, {
          type: "chat_error",
          rejected: "chat_busy",
          scheduled_task: task.name,
          scheduled_run_id: runId,
          running_turns: [],
        });
      } else if (outcome === "emergency_stop") {
        await handleEmergencyStop(ctx);
      }

      assert.equal(turns.count(), 0, `${outcome}: activeTurns must be empty`);
      assert.equal(state.scheduledRunsInFlight.size, 0, `${outcome}: scheduledRunsInFlight must be empty`);
      assert.equal(state.pendingScheduledRun, null, `${outcome}: pendingScheduledRun must be null`);
      assert.equal(
        [...state.sessionWorkspaces.keys()].filter((k) => k.startsWith("scheduled:")).length,
        0,
        `${outcome}: zero scheduled:* workspaces may remain`
      );
      assert.equal(
        [...tabReg.aliasGroups.keys()].filter((k) => k.startsWith("scheduled:")).length,
        0,
        `${outcome}: zero scheduled:* alias groups may remain`
      );
      // Extra sweep should report 0 remaining orphans
      assert.equal(sweepScheduledRuns(state, { runningTurns: [] }), 0, `${outcome}: sweep must find 0 orphans`);
    }
  });
});
