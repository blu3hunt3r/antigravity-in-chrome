// Architectural Invariants & ChromeTabGuard Unit Tests (Phase 1a).
// Auto-executed by tests/test_js_suite.py and `npm run test:invariants`.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  createTab,
  createWindow,
  focusWindow,
  groupTabs,
  resolvePreferredWindowId,
  shouldEmulateBackgroundFocus,
  updateTab,
} from "../extension/lib/chrome_tab_guard.js";
import { createSwState, removeActiveTurn, upsertActiveTurn } from "../extension/lib/sw_state.js";
import { requeueRefusedScheduledRun } from "../extension/lib/schedules_workflows.js";
import { syncAllTabUrlsToHub } from "../extension/lib/tab_manager.js";
import {
  classifyScopeKey,
  getTabRegistry,
  isExternalScopeKey,
  isScheduledScopeKey,
  isSidepanelScopeKey,
  sidepanelChatScopeKey,
} from "../extension/lib/tab_registry.js";
import { getTurnRegistry } from "../extension/lib/turn_registry.js";
import { SCOPE_CONTRACT_GOLDEN_CASES } from "../extension/dist/security_constants.js";
import {
  APPROVAL_BOUND_TOOLS,
  ORIGIN_BIND_EXEMPT_TOOLS,
  PAGE_STATE_TOOLS,
} from "../extension/lib/tool_executor.js";
import {
  DESCRIPTOR_APPROVAL_BOUND_TOOLS,
  DESCRIPTOR_ORIGIN_BIND_EXEMPT_TOOLS,
  DESCRIPTOR_PAGE_STATE_TOOLS,
  TOOL_DESCRIPTORS,
  TOOL_DESCRIPTOR_LIST,
} from "../extension/lib/tools/registry.js";
import * as pageScripts from "../extension/lib/tools/page_scripts.js";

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

/**
 * Strip JS comments and string/template literals while preserving line count
 * so static invariant scans never trigger on comments/docs and never miss optional chaining.
 */
function stripCommentsAndStrings(src) {
  let out = "";
  let i = 0;
  const n = src.length;
  let lastNonWs = "";
  const templateBraceDepths = [];
  const canStartRegex = (prev) =>
    !prev || "=([,:!&|?{};\n+-*~^%<>".includes(prev);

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
      // Regex literal: consume cleanly so quotes inside /['"]/ never swallow code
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
          // Resume scanning the enclosing template literal chunk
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

test("Invariant: zero raw chrome.tabs/tabGroups/windows mutation calls outside chrome_tab_guard.js", () => {
  const files = walkJsFiles(new URL("../extension/", import.meta.url), "extension/");
  const ALLOWED = new Set([
    "extension/lib/chrome_tab_guard.js",
    // Voice mic permission popup window (explicit user-initiated UI click)
    "extension/ui/voice_controller.js",
  ]);
  // Matches both normal property access and optional chaining (`chrome.tabs?.remove?.(`)
  const forbiddenCall =
    /\bchrome\s*\??\.\s*(?:tabs\s*\??\.\s*(?:create|update|remove|group|ungroup|goBack|goForward|reload)|tabGroups\s*\??\.\s*update|windows\s*\??\.\s*(?:create|update))\s*\??\.\s*\(|\bchrome\s*\??\.\s*(?:tabs\s*\??\.\s*(?:create|update|remove|group|ungroup|goBack|goForward|reload)|tabGroups\s*\??\.\s*update|windows\s*\??\.\s*(?:create|update))\s*\(/g;

  const violations = [];
  for (const f of files) {
    if (ALLOWED.has(f.rel)) continue;
    const stripped = stripCommentsAndStrings(readFileSync(f.url, "utf8"));
    const lines = stripped.split("\n");
    for (let idx = 0; idx < lines.length; idx += 1) {
      forbiddenCall.lastIndex = 0;
      const m = forbiddenCall.exec(lines[idx]);
      if (m) {
        violations.push(`${f.rel}:${idx + 1}: ${m[0].trim()}`);
      }
    }
  }
  assert.deepEqual(
    violations,
    [],
    `Direct Chrome tab/window/group mutations must go through extension/lib/chrome_tab_guard.js:\n${violations.join("\n")}`
  );
});

test("ChromeTabGuard: strips unauthorized active:true and focused:true, honors allowlisted reasons & userGesture", async () => {
  const calls = [];
  const prevChrome = globalThis.chrome;
  globalThis.chrome = {
    tabs: {
      create: async (p) => {
        calls.push({ api: "tabs.create", props: p });
        return { id: 101, ...p };
      },
      update: async (id, p) => {
        calls.push({ api: "tabs.update", id, props: p });
        return { id, ...p };
      },
    },
    windows: {
      create: async (p) => {
        calls.push({ api: "windows.create", props: p });
        return { id: 201, ...p };
      },
      update: async (id, p) => {
        calls.push({ api: "windows.update", id, props: p });
        return { id, ...p };
      },
      get: async (id) => ({ id, focused: false, state: "normal" }),
    },
  };
  try {
    await createTab({ url: "https://a.test/", active: true }, { reason: "background_auto" });
    await createTab({ url: "https://b.test/", active: true }, { reason: "explicit_navigate_active" });
    await updateTab(101, { url: "https://c.test/", active: true }, { reason: "background_auto" });
    await updateTab(101, { active: true }, { reason: "explicit_switch_tab" });
    await createWindow({ url: "about:blank", focused: true }, { reason: "zero_window_fallback" });
    await focusWindow(201, { reason: "background_auto" });
    await focusWindow(201, { reason: "user_gesture", userGesture: true });

    assert.equal(calls[0].props.active, false);
    assert.equal(calls[1].props.active, true);
    assert.equal("active" in calls[2].props, false);
    assert.equal(calls[3].props.active, true);
    assert.equal(calls[4].props.focused, false);
    // Unauthorized focusWindow must be a no-op (only the user_gesture call should execute)
    const winUpdates = calls.filter((c) => c.api === "windows.update");
    assert.equal(winUpdates.length, 1);
    assert.equal(winUpdates[0].props.focused, true);
  } finally {
    if (prevChrome === undefined) delete globalThis.chrome;
    else globalThis.chrome = prevChrome;
  }
});

test("ChromeTabGuard: shouldEmulateBackgroundFocus returns true for active tab in unfocused or minimized window", async () => {
  const prevChrome = globalThis.chrome;
  let winState = { id: 1, focused: true, state: "normal" };
  globalThis.chrome = {
    windows: {
      get: async () => winState,
    },
  };
  try {
    assert.equal(await shouldEmulateBackgroundFocus({ id: 1, windowId: 1, active: false }), true);
    assert.equal(await shouldEmulateBackgroundFocus({ id: 1, windowId: 1, active: true }), false);

    winState = { id: 1, focused: false, state: "normal" };
    assert.equal(await shouldEmulateBackgroundFocus({ id: 1, windowId: 1, active: true }), true);

    winState = { id: 1, focused: true, state: "minimized" };
    assert.equal(await shouldEmulateBackgroundFocus({ id: 1, windowId: 1, active: true }), true);
  } finally {
    if (prevChrome === undefined) delete globalThis.chrome;
    else globalThis.chrome = prevChrome;
  }
});

test("ChromeTabGuard: groupTabs serializes concurrent calls per window via windowGroupLocks", async () => {
  const state = createSwState();
  const order = [];
  const prevChrome = globalThis.chrome;
  globalThis.chrome = {
    tabs: {
      group: async ({ tabIds }) => {
        order.push(`start:${tabIds[0]}`);
        await new Promise((r) => setTimeout(r, 15));
        order.push(`end:${tabIds[0]}`);
        return 500;
      },
    },
  };
  try {
    await Promise.all([
      groupTabs(state, [10], { windowId: 1 }),
      groupTabs(state, [11], { windowId: 1 }),
    ]);
    assert.deepEqual(order, ["start:10", "end:10", "start:11", "end:11"]);
    assert.equal(state.groupingTabIds.size, 0);
    assert.equal(state.windowGroupLocks.size, 0);
  } finally {
    if (prevChrome === undefined) delete globalThis.chrome;
    else globalThis.chrome = prevChrome;
  }
});

test("TabRegistry: principal aliasing preserves ownership across rekey and mid-life scope rebinds", () => {
  const state = createSwState();
  const reg = getTabRegistry(state);
  state.sessionWorkspaces.set("mcp:sess-old", {
    groupId: 10,
    windowId: 1,
    groupsByWindow: { "1": 10 },
    tabIds: new Set([42]),
    createdTabIds: new Set([42]),
    title: "AGY",
    color: "blue",
  });
  // Before aliasing, mcp:sess-new is denied
  const pBefore = reg.resolvePrincipal({ scope: "mcp:sess-new", source: "mcp" });
  assert.equal(reg.canAccess(pBefore, { id: 42, groupId: 10 }, "read", "browser_read_page").allowed, false);
  // After aliasing, mcp:sess-new resolves to the same principal and is allowed
  reg.alias("mcp:sess-old", "mcp:sess-new");
  const pAfter = reg.resolvePrincipal({ scope: "mcp:sess-new", source: "mcp" });
  assert.equal(reg.canAccess(pAfter, { id: 42, groupId: 10 }, "destructive", "browser_close_tab").allowed, true);
});

test("TabRegistry: scheduled tabs are isolated per run (sidepanel:chat_id), aliases survive export/import, and activeTurns cleans sched_*", () => {
  const state = createSwState();
  const reg = getTabRegistry(state);
  // Register two independent scheduled tasks WITHOUT passing runScope:"sidepanel"
  reg.registerScheduledTab("daily-brief", 88, { groupId: 33, windowId: 2 });
  reg.registerScheduledTab("hourly-check", 89, { groupId: 34, windowId: 2 });

  // Simulate background.js chat_started aliasing scheduled:<taskId> -> sidepanel:<chatId>
  reg.alias("scheduled:daily-brief", "sidepanel:chat_sched_1");
  reg.alias("scheduled:daily-brief", "sidepanel:chat:chat_sched_1");
  reg.alias("scheduled:hourly-check", "sidepanel:chat_sched_2");
  reg.alias("scheduled:hourly-check", "sidepanel:chat:chat_sched_2");

  // External MCP session is denied both scheduled tabs
  const mcpP = reg.resolvePrincipal({ scope: "mcp:ext-1", source: "mcp" });
  assert.equal(reg.canAccess(mcpP, { id: 88, groupId: 33 }, "read", "browser_read_page").allowed, false);
  assert.equal(reg.canAccess(mcpP, { id: 88, groupId: 33 }, "destructive", "browser_close_tab").allowed, false);

  // Task 1's real Hub scope accesses its own tab 88, and is DENIED task 2's tab 89!
  const sched1P = reg.resolvePrincipal({ scope: "sidepanel:chat_sched_1", source: "sidepanel" });
  assert.equal(reg.canAccess(sched1P, { id: 88, groupId: 33 }, "act", "browser_click_ref").allowed, true);
  assert.equal(reg.canAccess(sched1P, { id: 89, groupId: 34 }, "read", "browser_read_page").allowed, false);

  // Task 2's real Hub scope accesses tab 89, and is DENIED task 1's tab 88!
  const sched2P = reg.resolvePrincipal({ scope: "sidepanel:chat_sched_2", source: "sidepanel" });
  assert.equal(reg.canAccess(sched2P, { id: 89, groupId: 34 }, "act", "browser_click_ref").allowed, true);
  assert.equal(reg.canAccess(sched2P, { id: 88, groupId: 33 }, "read", "browser_read_page").allowed, false);

  // Aliases survive SW persistence round-trip (exportAliases / importAliases)
  const exported = reg.exportAliases();
  const state2 = createSwState();
  for (const [k, v] of state.sessionWorkspaces.entries()) {
    state2.sessionWorkspaces.set(k, {
      ...v,
      tabIds: new Set(v.tabIds),
      createdTabIds: new Set(v.createdTabIds),
    });
  }
  const reg2 = getTabRegistry(state2);
  reg2.importAliases(exported);
  const sched1Hydrated = reg2.resolvePrincipal({ scope: "sidepanel:chat_sched_1", source: "sidepanel" });
  assert.equal(reg2.canAccess(sched1Hydrated, { id: 88, groupId: 33 }, "act", "browser_click_ref").allowed, true);
  assert.equal(reg2.canAccess(sched1Hydrated, { id: 89, groupId: 34 }, "read", "browser_read_page").allowed, false);

  // P1-2: Optimistic sched_* activeTurn merges cleanly with Hub chat_started and leaves 0 phantom entries on finish
  upsertActiveTurn(state, {
    turnId: "sched_12345",
    sessionKey: "scheduled_daily",
    tabId: 88,
    scheduledTaskName: "Daily Brief",
    scheduledTaskId: "daily-brief",
  });
  assert.equal(state.activeTurns.size, 1);
  upsertActiveTurn(state, {
    chatId: "chat_sched_1",
    sessionKey: "scheduled_daily",
    tabId: 88,
    scheduledTaskName: "Daily Brief",
  });
  // Merged in-place rather than leaving a phantom sched_12345 entry behind
  assert.equal(state.activeTurns.size, 1);
  removeActiveTurn(state, { chatId: "chat_sched_1", scheduledTaskName: "Daily Brief" });
  assert.equal(state.activeTurns.size, 0);
});

test("ChromeTabGuard (P1-7): resolvePreferredWindowId anchors sidepanel via sessionGroups and rejects non-normal windows", async () => {
  const state = createSwState();
  state.sessionKey = "sess_sp";
  state.sessionGroups.set("sess_sp", { groupId: 12, windowId: 7 });
  const prevChrome = globalThis.chrome;
  let winMap = {
    7: { id: 7, type: "normal" },
    9: { id: 9, type: "popup" },
  };
  globalThis.chrome = {
    windows: {
      get: async (id) => {
        if (!winMap[id]) throw new Error("No window");
        return winMap[id];
      },
    },
    tabs: {
      get: async () => {
        throw new Error("No tab");
      },
    },
  };
  try {
    // Sidepanel scope with no sessionWorkspaces entry resolves windowId 7 via sessionGroups
    assert.equal(await resolvePreferredWindowId(state, "sidepanel:chat_1", null), 7);
    // Explicit popup fallback windowId is rejected (returns null)
    const emptyState = createSwState();
    assert.equal(await resolvePreferredWindowId(emptyState, "mcp:new", 9), null);
    // Missing windowId returns null instead of passing a dead windowId
    assert.equal(await resolvePreferredWindowId(emptyState, "mcp:new", 999), null);
  } finally {
    if (prevChrome === undefined) delete globalThis.chrome;
    else globalThis.chrome = prevChrome;
  }
});

test("Security (P1-4): browser_upload_image enforces assertCanAccessTab on cross-session source_tab_id", async () => {
  const prevChrome = globalThis.chrome;
  globalThis.chrome = {
    tabs: {
      get: async (id) => ({ id, url: "https://secret-b.example/", windowId: 1, groupId: 22 }),
    },
  };
  try {
    const uploadDesc = TOOL_DESCRIPTORS.get("browser_upload_image");
    assert.ok(uploadDesc, "browser_upload_image descriptor missing");
    let checkedTabId = null;
    const err = Object.assign(new Error("Cross-session access denied"), {
      errorCode: "session_isolation_denied",
    });
    await assert.rejects(
      () =>
        uploadDesc.execute(
          {
            ctx: {},
            policy: { validateUrl: () => ({ allowed: true }) },
            cdp: {},
            tool: "browser_upload_image",
            args: { tab_id: 10, source_tab_id: 20, ref_id: "ref_1" },
            assertCanAccessTab: (t) => {
              checkedTabId = t.id;
              throw err;
            },
            runIso: async () => null,
            overlay: async () => {},
            pointFor: async () => ({ x: 0, y: 0 }),
            localNetworkGateFor: () => null,
          },
          { tab: { id: 10, url: "https://a.example/", windowId: 1, groupId: 11 } }
        ),
      (caught) => caught?.errorCode === "session_isolation_denied"
    );
    assert.equal(checkedTabId, 20);
  } finally {
    if (prevChrome === undefined) delete globalThis.chrome;
    else globalThis.chrome = prevChrome;
  }
});

test("Security (P1-6): tool_executor only tracks inFlightOpeners for mutating tools, not read-only tools", () => {
  const src = readFileSync(new URL("../extension/lib/tool_executor.js", import.meta.url), "utf8");
  assert.match(
    src,
    /toolDesc\s*&&\s*!toolDesc\.readOnly[\s\S]{0,1200}trackInFlightOpener/,
    "tool_executor.js must guard trackInFlightOpener behind !toolDesc.readOnly"
  );
  // Also verify onTabCreated prefers openerTabId's recorded tabSessionKeys over generic state.sessionKey
  const state = createSwState();
  state.sessionKey = "stale_global_session";
  state.tabSessionKeys.set(20, "real_opener_session");
  const reg = getTabRegistry(state);
  const spP = reg.resolvePrincipal({ scope: "sidepanel:chat_opener", source: "sidepanel" });
  const tok = reg.trackInFlightOpener(20, spP);
  assert.equal(reg.onTabCreated({ id: 777, openerTabId: 20, windowId: 1 }), true);
  assert.equal(state.tabSessionKeys.get(777), "real_opener_session");
  reg.releaseInFlightOpener(20, tok);
});

test("TabRegistry: onTabCreated inherits owner ONLY when openerTabId has an in-flight principal call", () => {
  const state = createSwState();
  const reg = getTabRegistry(state);
  const mcpP = reg.resolvePrincipal({ scope: "mcp:sess-A", source: "mcp" });

  // Unrelated new tab with no in-flight call must NOT be claimed
  assert.equal(reg.onTabCreated({ id: 500, openerTabId: 20, windowId: 1 }), false);
  assert.equal(reg.findWorkspaceScopeByTabId(500), null);

  // During an in-flight call on openerTabId 20, target=_blank tab 501 inherits mcp:sess-A
  const tok = reg.trackInFlightOpener(20, mcpP);
  assert.equal(reg.onTabCreated({ id: 501, openerTabId: 20, windowId: 1 }), true);
  assert.equal(reg.findWorkspaceScopeByTabId(501), "mcp:sess-A");
  reg.releaseInFlightOpener(20, tok);

  // After release, tab 502 is NOT claimed
  assert.equal(reg.onTabCreated({ id: 502, openerTabId: 20, windowId: 1 }), false);
  assert.equal(reg.findWorkspaceScopeByTabId(502), null);
});

test("TabRegistry: onTabReplaced transfers ownership and reconcileWithChrome prunes dead tabs/groups", async () => {
  const state = createSwState();
  const reg = getTabRegistry(state);
  state.sessionWorkspaces.set("mcp:sess-A", {
    groupId: 77,
    windowId: 1,
    groupsByWindow: { "1": 77 },
    tabIds: new Set([10, 99]),
    createdTabIds: new Set([10, 99]),
    title: "AGY",
    color: "blue",
  });
  state.ownedGroupIds.add(77);
  state.ownedGroupIds.add(88);
  state.agentCreatedTabs.add(10);
  state.agentCreatedTabs.add(99);

  // Prerender replace 10 -> 110
  reg.onTabReplaced(110, 10);
  assert.equal(reg.findWorkspaceScopeByTabId(10), null);
  assert.equal(reg.findWorkspaceScopeByTabId(110), "mcp:sess-A");
  assert.equal(state.agentCreatedTabs.has(110), true);

  // Cold-wake reconcile: only tab 110 and group 77 are still alive in Chrome
  const prevChrome = globalThis.chrome;
  globalThis.chrome = {
    tabs: { query: async () => [{ id: 110, windowId: 2, groupId: 77, active: false }] },
    tabGroups: { query: async () => [{ id: 77, windowId: 2 }] },
  };
  try {
    const stats = await reg.reconcileWithChrome();
    assert.equal(stats.prunedTabs, 1);
    assert.equal(stats.prunedGroups, 1);
    assert.equal(state.agentCreatedTabs.has(99), false);
    assert.equal(state.ownedGroupIds.has(88), false);
    assert.equal(state.ownedGroupIds.has(77), true);
  } finally {
    if (prevChrome === undefined) delete globalThis.chrome;
    else globalThis.chrome = prevChrome;
  }
});

test("Invariant (Phase 3): zero circular imports from extension/lib/tools/* back to tool_executor.js", () => {
  const toolFiles = walkJsFiles(new URL("../extension/lib/tools/", import.meta.url), "extension/lib/tools/");
  assert.ok(toolFiles.length >= 8, `Expected >= 8 files under extension/lib/tools/, found ${toolFiles.length}`);
  const violations = [];
  for (const f of toolFiles) {
    const src = readFileSync(f.url, "utf8");
    if (/\bfrom\s+["'][^"']*tool_executor\.js["']/.test(src) || /\bimport\s*\(\s*["'][^"']*tool_executor\.js["']\s*\)/.test(src)) {
      violations.push(f.rel);
    }
  }
  assert.deepEqual(violations, [], `Circular import back to tool_executor.js detected: ${violations.join(", ")}`);
});

test("Invariant (Phase 3): 43-tool descriptor registry parity and dynamic needsDebugger predicates", () => {
  assert.equal(TOOL_DESCRIPTORS.size, 43, `Expected 43 tool descriptors (41 public + 2 internal), got ${TOOL_DESCRIPTORS.size}`);
  assert.equal(TOOL_DESCRIPTOR_LIST.length, 43);
  assert.equal(TOOL_DESCRIPTORS.has("__internal_get_tab_url"), true);
  assert.equal(TOOL_DESCRIPTORS.has("__internal_describe_target"), true);
  assert.equal(TOOL_DESCRIPTORS.has("browser_page_tools"), true);
  assert.equal(TOOL_DESCRIPTORS.has("browser_press_and_hold"), true);
  assert.equal(TOOL_DESCRIPTORS.has("browser_run_script"), true);
  assert.equal(TOOL_DESCRIPTORS.has("browser_user_context"), true);

  assert.deepEqual([...DESCRIPTOR_APPROVAL_BOUND_TOOLS].sort(), [...APPROVAL_BOUND_TOOLS].sort());
  assert.deepEqual([...DESCRIPTOR_ORIGIN_BIND_EXEMPT_TOOLS].sort(), [...ORIGIN_BIND_EXEMPT_TOOLS].sort());
  assert.deepEqual([...DESCRIPTOR_PAGE_STATE_TOOLS].sort(), [...PAGE_STATE_TOOLS].sort());

  for (const desc of TOOL_DESCRIPTOR_LIST) {
    assert.equal(typeof desc.needsDebugger, "function", `${desc.name} missing needsDebugger predicate`);
    assert.equal(typeof desc.execute, "function", `${desc.name} missing execute handler`);
  }

  // Dynamic debugger predicate checks: read-only Side Panel turns must stay debugger-free
  const unattachedCtx = { cdp: { attachedTabs: new Set() } };
  const attachedCtx = { cdp: { attachedTabs: new Set([42]) } };
  const activeTab = { id: 42, active: true };
  const bgTab = { id: 42, active: false };

  const readPage = TOOL_DESCRIPTORS.get("browser_read_page");
  assert.equal(readPage.needsDebugger({}, activeTab, unattachedCtx), false);
  assert.equal(readPage.needsDebugger({ use_cdp_ax_tree: true }, activeTab, unattachedCtx), true);
  assert.equal(readPage.needsDebugger({}, activeTab, attachedCtx), true);

  const scroll = TOOL_DESCRIPTORS.get("browser_scroll");
  assert.equal(scroll.needsDebugger({}, activeTab, unattachedCtx), false);
  assert.equal(scroll.needsDebugger({ container_ref: "e1" }, activeTab, unattachedCtx), true);
  assert.equal(scroll.needsDebugger({ ref_id: "ax_1" }, activeTab, unattachedCtx), true);

  const shot = TOOL_DESCRIPTORS.get("browser_take_screenshot");
  const prevChrome = globalThis.chrome;
  globalThis.chrome = { tabs: { captureVisibleTab: async () => "" } };
  try {
    assert.equal(shot.needsDebugger({}, activeTab, unattachedCtx), false);
    assert.equal(shot.needsDebugger({ full_page: true }, activeTab, unattachedCtx), true);
    assert.equal(shot.needsDebugger({}, bgTab, unattachedCtx), true);
  } finally {
    if (prevChrome === undefined) delete globalThis.chrome;
    else globalThis.chrome = prevChrome;
  }
});

test("Invariant (Phase 3): extension/lib/tools/page_scripts.js has zero imports and self-contained standalone functions", async () => {
  const src = readFileSync(new URL("../extension/lib/tools/page_scripts.js", import.meta.url), "utf8");
  assert.doesNotMatch(src, /^\s*import\s+/m, "page_scripts.js must have zero module imports");
  const exportedNames = Object.keys(pageScripts);
  assert.ok(exportedNames.length >= 11, `Expected >= 11 exported page scripts, found ${exportedNames.length}`);

  // Verify zero top-level non-function declarations at brace depth 0 (no shared module-level state
  // or module-local helper closures that would break when serialized by chrome.scripting.executeScript).
  const stripped = stripCommentsAndStrings(src);
  let depth = 0;
  let topLevelBuf = "";
  for (let i = 0; i < stripped.length; i += 1) {
    const ch = stripped[i];
    if (ch === "{") {
      if (depth === 0) topLevelBuf += " {} ";
      depth += 1;
    } else if (ch === "}") {
      depth = Math.max(0, depth - 1);
    } else if (depth === 0) {
      topLevelBuf += ch;
    }
  }
  // Remove every valid `export [async] function <name>(...) {}` skeleton from topLevelBuf
  const remaining = topLevelBuf
    .replace(/\bexport\s+(?:async\s+)?function\s+[A-Za-z_$][\w$]*\s*\([^)]*\)\s*\{\}/g, "")
    .trim();
  assert.equal(
    remaining,
    "",
    `page_scripts.js must only contain self-contained exported functions (found unexpected top-level code: ${remaining.slice(0, 120)})`
  );
  // Every serialized function body must parse standalone without depending on any outer module lexical scope
  for (const [name, fn] of Object.entries(pageScripts)) {
    assert.equal(typeof fn, "function", `Expected ${name} to be a function`);
    const fnSrc = fn.toString();
    assert.doesNotThrow(() => new Function(`"use strict"; return (${fnSrc});`), `${name} must serialize standalone`);
    // Ensure no page script calls another page script by name (which would fail inside chrome.scripting.executeScript)
    const bodyWithoutHeader = fnSrc.slice(fnSrc.indexOf("{"));
    for (const otherName of exportedNames) {
      if (otherName === name) continue;
      assert.equal(
        new RegExp(`\\b${otherName}\\b`).test(bodyWithoutHeader),
        false,
        `Page script ${name} must not reference sibling page script ${otherName} (broken when serialized)`
      );
    }
  }
});

test("Invariant (T6): zero undefined identifiers or broken module exports across extension/background.js and extension/lib/**/*.js", () => {
  const repoRoot = fileURLToPath(new URL("../", import.meta.url));
  const tscBin = fileURLToPath(new URL("../node_modules/.bin/tsc", import.meta.url));
  assert.equal(existsSync(tscBin), true, `Expected local tsc binary at ${tscBin}`);
  const targetFiles = [
    "extension/background.js",
    ...walkJsFiles(new URL("../extension/lib/", import.meta.url), "extension/lib/").map((f) => f.rel),
  ];
  assert.ok(targetFiles.length >= 10, "Expected extension JS files to typecheck");
  const res = spawnSync(
    tscBin,
    [
      "--ignoreConfig",
      "--allowJs",
      "--checkJs",
      "--noEmit",
      "--target",
      "es2022",
      "--module",
      "esnext",
      "--moduleResolution",
      "bundler",
      "--lib",
      "es2022,dom",
      ...targetFiles,
    ],
    { cwd: repoRoot, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }
  );
  assert.equal(res.error, undefined, `tsc failed to launch: ${res.error?.message}`);
  assert.equal(typeof res.status, "number", `tsc did not exit normally (signal=${res.signal})`);
  const rawOut = `${res.stdout || ""}\n${res.stderr || ""}`;
  assert.equal(
    /\berror TS51\d{2}\b/.test(rawOut),
    false,
    `tsc rejected CLI flags instead of checking files:\n${rawOut}`
  );
  // Ensure tsc genuinely executed and analyzed files (either exit 0 or emitted real TS diagnostics)
  assert.ok(
    res.status === 0 || /\berror TS\d{4}:/.test(rawOut),
    `tsc exited with status ${res.status} without TS diagnostics (possible crash):\n${rawOut}`
  );
  const allowedGlobals =
    /Cannot find name '(chrome|OffscreenCanvas|createImageBitmap|importScripts|clients|self|__AGY_[^']+)'/;
  const undefDiagnostics = rawOut
    .split("\n")
    .filter((line) => /\bTS(2304|2552|2305|2614)\b/.test(line))
    .filter((line) => !allowedGlobals.test(line));
  assert.deepEqual(
    undefDiagnostics,
    [],
    `Undefined identifiers or broken exports found by tsc:\n${undefDiagnostics.join("\n")}`
  );
});

test("Invariant (Module 1): zero direct activeTurn* / activeTurns / turn.tabId mutations outside turn_registry.js & sw_state.js", () => {
  const files = walkJsFiles(new URL("../extension/", import.meta.url), "extension/");
  const ALLOWED = new Set(["extension/lib/turn_registry.js", "extension/lib/sw_state.js"]);
  const forbidden =
    /\.\s*(?:activeTurn(?:Running|Id|ChatId|SessionKey|TabId)|activeScheduledTaskName)\s*(?:\?\?=|\|\|=|&&=|=(?!=))|\.\s*activeTurns\s*\??\.\s*(?:set|delete|clear)\s*\(|\bturn\s*\.\s*tabId\s*=(?!=)/g;
  const violations = [];
  for (const f of files) {
    if (ALLOWED.has(f.rel)) continue;
    const stripped = stripCommentsAndStrings(readFileSync(f.url, "utf8"));
    const lines = stripped.split("\n");
    for (let idx = 0; idx < lines.length; idx += 1) {
      forbidden.lastIndex = 0;
      const m = forbidden.exec(lines[idx]);
      if (m) violations.push(`${f.rel}:${idx + 1}: ${m[0].trim()}`);
    }
  }
  assert.deepEqual(
    violations,
    [],
    `Direct turn state mutations must go through TurnRegistry:\n${violations.join("\n")}`
  );
});

test("Invariant (Module 2): zero direct sessionWorkspaces / tabSessionKeys / workspace field mutations outside tab_registry.js & sw_state.js", () => {
  const files = walkJsFiles(new URL("../extension/", import.meta.url), "extension/");
  const ALLOWED = new Set(["extension/lib/tab_registry.js", "extension/lib/sw_state.js"]);
  const forbidden =
    /\bsessionWorkspaces\s*\??\.\s*(?:set|delete|clear)\s*\(|\btabSessionKeys\s*\??\.\s*(?:set|delete|clear)\s*\(|\bws\s*\??\.\s*(?:tabIds|createdTabIds)\s*\??\.\s*(?:add|delete|clear)\s*\(|\bws\s*\.\s*(?:tabIds|createdTabIds|groupId)\s*=(?!=)/g;
  const violations = [];
  for (const f of files) {
    if (ALLOWED.has(f.rel)) continue;
    const stripped = stripCommentsAndStrings(readFileSync(f.url, "utf8"));
    const lines = stripped.split("\n");
    for (let idx = 0; idx < lines.length; idx += 1) {
      forbidden.lastIndex = 0;
      const m = forbidden.exec(lines[idx]);
      if (m) violations.push(`${f.rel}:${idx + 1}: ${m[0].trim()}`);
    }
  }
  assert.deepEqual(
    violations,
    [],
    `Direct sessionWorkspaces/tabSessionKeys mutations must go through TabRegistry:\n${violations.join("\n")}`
  );
});

test("Module 1 (TurnRegistry): derived legacy getters, reconcileFromHub preservation, and legacy snapshot hydration", () => {
  const state = createSwState();
  const turns = getTurnRegistry(state);
  assert.equal(state.activeTurnRunning, false);
  assert.equal(state.activeTurnTabId, null);

  turns.upsert({
    turnId: "t_sched_1",
    chatId: "chat_sched_1",
    sessionKey: "sched_daily",
    tabId: 88,
    scheduledTaskId: "daily-brief",
    scheduledTaskName: "Daily Brief",
  });
  assert.equal(state.activeTurnRunning, true);
  assert.equal(state.activeTurnChatId, "chat_sched_1");
  assert.equal(state.activeTurnTabId, 88);
  assert.equal(state.activeScheduledTaskName, "Daily Brief");

  // Reconcile from Hub running_turns without tab_id / scheduled_task_id preserves local metadata
  assert.equal(
    turns.reconcileFromHub([{ turn_id: "t_sched_1", chat_id: "chat_sched_1", scheduled_task: "Daily Brief" }]),
    true
  );
  const preserved = turns.find({ chatId: "chat_sched_1" });
  assert.equal(preserved?.tabId, 88);
  assert.equal(preserved?.scheduledTaskId, "daily-brief");

  // replaceTabId & clearTabId update turn records + live getters atomically
  turns.replaceTabId(88, 188);
  assert.equal(state.activeTurnTabId, 188);
  turns.clearTabId(188);
  assert.equal(state.activeTurnTabId, null);

  // Legacy snapshot without activeTurns hydrates cleanly into TurnRegistry
  const state2 = createSwState();
  getTurnRegistry(state2).importFromStorage({
    activeTurnRunning: true,
    activeTurnId: "legacy_turn",
    activeTurnChatId: "chat_legacy",
    activeTurnSessionKey: "sess_legacy",
    activeTurnTabId: 42,
    activeScheduledTaskName: "Legacy Job",
  });
  assert.equal(state2.activeTurns.size, 1);
  assert.equal(state2.activeTurnRunning, true);
  assert.equal(state2.activeTurnId, "legacy_turn");
  assert.equal(state2.activeTurnTabId, 42);
  assert.equal(state2.activeScheduledTaskName, "Legacy Job");

  // Legacy setter activeTurnRunning = false clears all turns cleanly
  state2.activeTurnRunning = false;
  assert.equal(state2.activeTurns.size, 0);
  assert.equal(state2.activeTurnId, null);
});

test("Module 2 (TabRegistry): ownership-change listener & aliased exportTabOwners sync deltas", () => {
  const state = createSwState();
  const reg = getTabRegistry(state);
  const events = [];
  reg.setOwnershipChangeListener((ev) => events.push(ev));

  reg.registerWorkspaceTab("mcp:sess-A", 42, { created: true, windowId: 1 });
  assert.equal(events.length, 1);
  assert.deepEqual(events[0].tabIds, [42]);
  assert.deepEqual(reg.exportTabOwners([42]), { 42: "mcp:sess-A" });

  // Scheduled tab aliased to verified sidepanel:chat_1 exports verified Hub scope
  reg.registerScheduledTab("daily-brief", 88, { windowId: 1 });
  reg.alias("scheduled:daily-brief", "sidepanel:chat_sched_1");
  assert.equal(reg.getTabOwnerScope(88), "sidepanel:chat_sched_1");
  assert.equal(events.some((e) => e.reason === "alias" && e.full === true), true);

  // Unregistering tab emits null in delta so Hub clears stale owner pin
  reg.unregisterWorkspaceTab("mcp:sess-A", 42);
  assert.deepEqual(reg.exportTabOwners([42]), { 42: null });
});

test("Module 2 (Scope Contract): Extension scope classification matches Hub golden fixtures 100%", () => {
  assert.ok(SCOPE_CONTRACT_GOLDEN_CASES.length >= 15, "Expected >= 15 golden scope cases");
  for (const tc of SCOPE_CONTRACT_GOLDEN_CASES) {
    assert.equal(
      isSidepanelScopeKey(tc.scope),
      tc.isSidepanel,
      `isSidepanelScopeKey(${JSON.stringify(tc.scope)}) mismatch`
    );
    assert.equal(
      isExternalScopeKey(tc.scope),
      tc.isExternal,
      `isExternalScopeKey(${JSON.stringify(tc.scope)}) mismatch`
    );
    assert.equal(
      classifyScopeKey(tc.scope),
      tc.kind,
      `classifyScopeKey(${JSON.stringify(tc.scope)}) mismatch`
    );
    assert.equal(
      isScheduledScopeKey(tc.scope),
      tc.kind === "scheduled",
      `isScheduledScopeKey(${JSON.stringify(tc.scope)}) mismatch`
    );
  }
  assert.equal(sidepanelChatScopeKey("chat_123"), "sidepanel:chat_123");
  assert.equal(sidepanelChatScopeKey("conv_9"), "sidepanel:conv_9");
  assert.equal(sidepanelChatScopeKey("custom-id"), "sidepanel:chat:custom-id");
  // Spoofed sidepanel scope must NOT resolve to principal kind="sidepanel"
  const reg = getTabRegistry(createSwState());
  assert.notEqual(reg.resolvePrincipal({ scope: "sidepanel:spoofed", source: "mcp" }).kind, "sidepanel");
  assert.notEqual(reg.resolvePrincipal({ scope: "sidepanel:anonymous" }).kind, "sidepanel");
  assert.equal(reg.resolvePrincipal({ scope: "sidepanel:chat_valid", source: "sidepanel" }).kind, "sidepanel");
});

test("Hardening (P1-1): TurnRegistry.remove with unknown explicit chatId/turnId never kills unrelated running turn", () => {
  const state = createSwState();
  const turns = getTurnRegistry(state);
  turns.upsert({ turnId: "t_Y", chatId: "chat_Y", sessionKey: "sess_shared", tabId: 77 });
  const removed = turns.remove({ turnId: "t_unknown_X", chatId: "chat_unknown_X", sessionKey: "sess_shared" });
  assert.equal(removed, null);
  assert.equal(turns.size, 1);
  assert.equal(turns.find({ chatId: "chat_Y" })?.tabId, 77);
});

test("Hardening (P1-3): concurrent same-named scheduled runs stay distinct via scheduledRunId and never cross-merge", () => {
  const state = createSwState();
  const turns = getTurnRegistry(state);
  turns.upsert({
    sessionKey: "srun_1",
    scheduledRunId: "srun_1",
    scheduledTaskId: "task_A",
    scheduledTaskName: "Daily Check",
    tabId: 101,
  });
  turns.upsert({
    sessionKey: "srun_2",
    scheduledRunId: "srun_2",
    scheduledTaskId: "task_B",
    scheduledTaskName: "Daily Check",
    tabId: 202,
  });
  assert.equal(turns.size, 2);
  // Hub echoes chat_started for srun_1 with truncated/default name
  const m1 = turns.upsert({
    turnId: "t1",
    chatId: "chat_1",
    scheduledRunId: "srun_1",
    scheduledTaskName: "Daily Check",
  });
  const m2 = turns.upsert({
    turnId: "t2",
    chatId: "chat_2",
    scheduledRunId: "srun_2",
    scheduledTaskName: "Daily Check",
  });
  assert.equal(turns.size, 2);
  assert.equal(m1.scheduledTaskId, "task_A");
  assert.equal(m1.tabId, 101);
  assert.equal(m2.scheduledTaskId, "task_B");
  assert.equal(m2.tabId, 202);
});

test("Hardening (P1-2 & P1-4): requeueRefusedScheduledRun preserves preparing claim, preserves active sibling run, cleans leaked tab, and reconciles running_turns", () => {
  const state = createSwState();
  state.scheduledTasks = [
    { id: "task_1", name: "Monitor", enabled: true, isolated: true, prompt: "check" },
    { id: "task_2", name: "Digest", enabled: true, isolated: true, prompt: "digest" },
  ];
  // Another task is currently preparing (sent: false)
  const preparingClaim = { runId: "srun_prep", taskId: "task_2", name: "Digest", sent: false };
  state.pendingScheduledRun = preparingClaim;
  // Earlier run of task_1 is actively executing on tab 301
  const turns = getTurnRegistry(state);
  turns.upsert({
    turnId: "t_live",
    chatId: "chat_live",
    scheduledRunId: "srun_live",
    scheduledTaskId: "task_1",
    scheduledTaskName: "Monitor",
    tabId: 301,
  });
  // Second run of task_1 was sent optimistically with isolated tab 302 and got busy-refused
  turns.upsert({
    sessionKey: "srun_refused",
    scheduledRunId: "srun_refused",
    scheduledTaskId: "task_1",
    scheduledTaskName: "Monitor",
    tabId: 302,
  });
  const reg = getTabRegistry(state);
  reg.registerScheduledTab("task_1", 301, { windowId: 1 });
  reg.registerScheduledTab("task_1", 302, { windowId: 1 });
  state.scheduledRunsInFlight.set("srun_refused", {
    runId: "srun_refused",
    taskId: "task_1",
    name: "Monitor",
    tabId: 302,
    groupId: 909,
    isolated: true,
    sentAtMs: Date.now(),
  });

  requeueRefusedScheduledRun(state, {
    scheduled_task: "Monitor",
    scheduled_run_id: "srun_refused",
    running_turns: [{ turn_id: "t_live", chat_id: "chat_live", scheduled_task: "Monitor", scheduled_run_id: "srun_live" }],
  });

  // Preparing claim for task_2 was NOT clobbered
  assert.equal(state.pendingScheduledRun, preparingClaim);
  // Active sibling run on tab 301 survived reconciliation; refused run & tab 302 were removed
  assert.equal(turns.size, 1);
  assert.equal(turns.find({ chatId: "chat_live" })?.tabId, 301);
  assert.equal(reg.findWorkspaceScopeByTabId(302), null);
  assert.equal(reg.findWorkspaceScopeByTabId(301), "scheduled:task_1");
  assert.ok(state.queuedScheduleIds.includes("task_1"));
});

test("Hardening (P2-1, P2-5, P2-7): unalias shrinks groups, sess_ exports cleanly, and reconnect preserves turn metadata", () => {
  const state = createSwState();
  const reg = getTabRegistry(state);
  const turns = getTurnRegistry(state);

  // P2-1: unalias + active-run owner preference
  reg.registerScheduledTab("daily", 88, { windowId: 1 });
  reg.alias("scheduled:daily", "sidepanel:chat_old");
  reg.unalias("sidepanel:chat_old");
  assert.equal(reg.areScopesEquivalent("scheduled:daily", "sidepanel:chat_old"), false);
  reg.alias("scheduled:daily", "sidepanel:chat_new");
  assert.equal(reg.getTabOwnerScope(88), "sidepanel:chat_new");

  // P2-5: unbound sess_ key exports raw sess_, bound sess_ exports canonical chat scope
  reg.bindTabSession(55, "sess_unbound");
  assert.equal(reg.getTabOwnerScope(55), "sess_unbound");
  state.sessionChats.set("sess_unbound", { chatId: "chat_bound_55", conversationId: null });
  assert.equal(reg.getTabOwnerScope(55), "sidepanel:chat_bound_55");

  // P2-7: clear({ preserveReconnectCache: true }) preserves tabId & scheduledTaskId across reconcileFromHub
  turns.upsert({
    turnId: "t_recon",
    chatId: "chat_recon",
    scheduledRunId: "srun_recon",
    scheduledTaskId: "daily",
    scheduledTaskName: "Daily",
    tabId: 88,
  });
  turns.clear({ preserveReconnectCache: true });
  assert.equal(turns.size, 0);
  turns.reconcileFromHub([{ turn_id: "t_recon", chat_id: "chat_recon", scheduled_run_id: "srun_recon" }]);
  assert.equal(turns.find({ chatId: "chat_recon" })?.tabId, 88);
  assert.equal(turns.find({ chatId: "chat_recon" })?.scheduledTaskId, "daily");
});

test("Hardening (P2-3 & P2-6): syncAllTabUrlsToHub retries on mid-await seq bump and resolvePreferredWindowId isolates external scopes", async () => {
  // P2-6: external scope must NOT inherit Side Panel's sessionGroups window
  const state = createSwState();
  state.sessionKey = "sess_sp";
  state.sessionGroups.set("sess_sp", { groupId: 10, windowId: 777, groupsByWindow: { 777: 10 } });
  const prevChrome = globalThis.chrome;
  try {
    globalThis.chrome = {
      windows: { get: async (id) => ({ id, type: "normal" }) },
      tabs: {
        query: async () => [],
      },
    };
    const mcpWin = await resolvePreferredWindowId(state, "mcp:sess-isolated");
    assert.equal(mcpWin, null);
    const spWin = await resolvePreferredWindowId(state, "sidepanel:chat_1");
    assert.equal(spWin, 777);

    // P2-3: syncAllTabUrlsToHub re-queries when state.tabSyncSeq advances mid-await
    let queryCalls = 0;
    const sentFrames = [];
    globalThis.chrome.tabs.query = async (filter) => {
      if (!filter || Object.keys(filter).length === 0) {
        queryCalls += 1;
        if (queryCalls === 1) {
          // Simulate a tab-close delta advancing tabSyncSeq mid-await
          state.tabSyncSeq = (state.tabSyncSeq || 0) + 1;
          return [{ id: 10, url: "https://stale.example/", active: true, windowId: 1 }];
        }
        return [{ id: 11, url: "https://fresh.example/", active: true, windowId: 1 }];
      }
      return [{ id: 11, url: "https://fresh.example/", active: true, windowId: 1 }];
    };
    const fakeHub = {
      authenticated: true,
      send(msg) {
        sentFrames.push(msg);
        return true;
      },
    };
    await syncAllTabUrlsToHub(fakeHub, state);
    assert.equal(queryCalls, 2);
    assert.equal(sentFrames.length, 1);
    assert.deepEqual(sentFrames[0].tabs, { 11: "https://fresh.example/" });
  } finally {
    globalThis.chrome = prevChrome;
  }
});
