// Phase 0 Characterization Suite: locks in today's exact tab access matrix,
// multi-session isolation rules, idle fallback behavior, and sole-tab safety
// before Phase 1a/1b architectural refactors begin.
import assert from "node:assert/strict";
import test from "node:test";

import { ExtensionPolicy } from "../extension/lib/policy.js";
import { createSwState } from "../extension/lib/sw_state.js";
import { closeAgentCreatedTabs } from "../extension/lib/tab_manager.js";
import { executeTool } from "../extension/lib/tool_executor.js";

async function withMockChrome(tabsList, fn, extra = {}) {
  const tabs = new Map(tabsList.map((t) => [t.id, { ...t }]));
  const removed = [];
  const grouped = [];
  const prevChrome = globalThis.chrome;
  globalThis.chrome = {
    tabs: {
      query: async (q = {}) => {
        const all = [...tabs.values()];
        return all.filter((t) => {
          if (q.active === true && !t.active) return false;
          if (q.windowId != null && t.windowId !== q.windowId) return false;
          if (q.groupId != null && t.groupId !== q.groupId) return false;
          return true;
        });
      },
      get: async (id) => {
        const t = tabs.get(id);
        if (!t) throw new Error(`No tab with id: ${id}`);
        return { ...t };
      },
      update: async (id, props) => {
        const t = tabs.get(id);
        if (!t) throw new Error(`No tab with id: ${id}`);
        Object.assign(t, props);
        return { ...t };
      },
      remove: async (ids) => {
        const list = Array.isArray(ids) ? ids : [ids];
        for (const id of list) {
          tabs.delete(id);
          removed.push(id);
        }
      },
      group: async ({ tabIds, groupId }) => {
        const gid = groupId ?? 900;
        for (const id of Array.isArray(tabIds) ? tabIds : [tabIds]) {
          const t = tabs.get(id);
          if (t) t.groupId = gid;
        }
        grouped.push({ tabIds, groupId: gid });
        return gid;
      },
      ungroup: async (ids) => {
        for (const id of Array.isArray(ids) ? ids : [ids]) {
          const t = tabs.get(id);
          if (t) t.groupId = -1;
        }
      },
    },
    tabGroups: {
      query: async () => [],
      update: async (gid, props) => ({ id: gid, ...props }),
    },
    windows: {
      get: async (id) => ({ id, focused: true, state: "normal", type: "normal" }),
      getAll: async () => [{ id: 1, focused: true, state: "normal", type: "normal" }],
      getLastFocused: async () => ({ id: 1, focused: true, state: "normal", type: "normal" }),
      update: async (id, props) => ({ id, ...props }),
    },
    scripting: {
      executeScript: async () => [{ result: { ok: true, text: "ok", title: "Page", url: "https://example.com/" } }],
    },
    storage: {
      local: { get: async () => ({}), set: async () => {} },
      session: { get: async () => ({}), set: async () => {} },
    },
    ...(extra.chrome || {}),
  };
  try {
    return await fn({ tabs, removed, grouped });
  } finally {
    if (prevChrome === undefined) delete globalThis.chrome;
    else globalThis.chrome = prevChrome;
  }
}

function makeDeps(state) {
  const policy = new ExtensionPolicy();
  policy.mode = "unattended";
  const cdp = {
    attachedTabs: new Set(),
    ensureAttached: async () => {},
    detach: async () => {},
    setFocusEmulation: async () => {},
    getPendingDialog: () => null,
    send: async () => ({}),
  };
  return { cdp, policy, state };
}

test("Characterization: external MCP can read an idle Side Panel tab, but cannot close or group it", async () => {
  const state = createSwState();
  state.tabSessionKeys.set(10, "sess-sp");
  state.sessionGroups.set("sess-sp", {
    groupId: 50,
    windowId: 1,
    groupsByWindow: { "1": 50 },
    title: "Antigravity",
    color: "blue",
  });
  state.ownedGroupIds.add(50);

  await withMockChrome(
    [
      { id: 10, windowId: 1, url: "https://idle-sp.example.com/", title: "Idle SP", active: true, groupId: 50, status: "complete" },
      { id: 11, windowId: 1, url: "https://user.example.com/", title: "User", active: false, groupId: -1, status: "complete" },
    ],
    async () => {
      const deps = makeDeps(state);
      // Reading an idle (no active turn) Side Panel tab is currently allowed for MCP:
      const readRes = await executeTool(
        deps,
        "browser_get_page_text",
        { tab_id: 10, _session_scope: "mcp:ext-1" },
        { source: "mcp" }
      );
      assert.equal(readRes.result.ok, true);

      // Closing or grouping that same idle Side Panel tab is denied for MCP:
      await assert.rejects(
        () => executeTool(deps, "browser_close_tab", { tab_id: 10, _session_scope: "mcp:ext-1" }, { source: "mcp" }),
        /Session isolation blocked/
      );
      await assert.rejects(
        () => executeTool(deps, "browser_tab_group", { action: "group", tab_ids: [10], _session_scope: "mcp:ext-1" }, { source: "mcp" }),
        /Session isolation blocked/
      );
    }
  );
});

test("Characterization: external MCP is blocked from reading a Side Panel tab while a turn is active on it", async () => {
  const state = createSwState();
  state.activeTurnRunning = true;
  state.activeTurnTabId = 10;
  state.tabSessionKeys.set(10, "sess-sp");

  await withMockChrome(
    [{ id: 10, windowId: 1, url: "https://active-sp.example.com/", title: "Active SP", active: true, groupId: -1, status: "complete" }],
    async () => {
      const deps = makeDeps(state);
      await assert.rejects(
        () => executeTool(deps, "browser_get_page_text", { tab_id: 10, _session_scope: "mcp:ext-1" }, { source: "mcp" }),
        /Session isolation blocked/
      );
    }
  );
});

test("Characterization: two concurrent MCP scopes are strictly isolated for read, close, and listing", async () => {
  const state = createSwState();
  state.sessionWorkspaces.set("mcp:sess-A", {
    groupId: 71,
    windowId: 1,
    groupsByWindow: { "1": 71 },
    tabIds: new Set([20]),
    createdTabIds: new Set([20]),
    title: "AGY A",
    color: "blue",
  });
  state.sessionWorkspaces.set("mcp:sess-B", {
    groupId: 72,
    windowId: 1,
    groupsByWindow: { "1": 72 },
    tabIds: new Set([21]),
    createdTabIds: new Set([21]),
    title: "AGY B",
    color: "purple",
  });

  await withMockChrome(
    [
      { id: 1, windowId: 1, url: "https://user.example.com/", title: "User", active: true, groupId: -1, status: "complete" },
      { id: 20, windowId: 1, url: "https://a.example.com/", title: "A", active: false, groupId: 71, status: "complete" },
      { id: 21, windowId: 1, url: "https://b.example.com/", title: "B", active: false, groupId: 72, status: "complete" },
    ],
    async () => {
      const deps = makeDeps(state);
      const listed = await executeTool(deps, "browser_list_tabs", { compact: false, _session_scope: "mcp:sess-A" }, { source: "mcp" });
      const ids = (listed.result?.tabs || []).map((t) => t.id);
      assert.ok(ids.includes(1), "unowned user tab remains visible");
      assert.ok(ids.includes(20), "own session tab visible");
      assert.ok(!ids.includes(21), "other MCP session tab must be hidden");

      await assert.rejects(
        () => executeTool(deps, "browser_get_page_text", { tab_id: 21, _session_scope: "mcp:sess-A" }, { source: "mcp" }),
        /Session isolation blocked/
      );
      await assert.rejects(
        () => executeTool(deps, "browser_close_tab", { tab_id: 21, _session_scope: "mcp:sess-A" }, { source: "mcp" }),
        /Session isolation blocked/
      );
    }
  );
});

test("Characterization: concurrent Side Panel chats isolate active-turn and turn-created tabs", async () => {
  const state = createSwState();
  state.activeTurns.set("run-1", { runId: "run-1", chatId: "chat-A", tabId: 30 });
  state.turnCreatedTabsByChat.set("chat-A", new Set([30]));

  await withMockChrome(
    [
      { id: 30, windowId: 1, url: "https://chat-a.example.com/", title: "Chat A", active: false, groupId: -1, status: "complete" },
      { id: 31, windowId: 1, url: "https://chat-b.example.com/", title: "Chat B", active: true, groupId: -1, status: "complete" },
    ],
    async () => {
      const deps = makeDeps(state);
      await assert.rejects(
        () => executeTool(deps, "browser_get_page_text", { tab_id: 30, _session_scope: "sidepanel:chat-B" }, { source: "sidepanel", chatId: "chat-B" }),
        /Session isolation blocked/
      );
      const own = await executeTool(
        deps,
        "browser_get_page_text",
        { tab_id: 30, _session_scope: "sidepanel:chat-A" },
        { source: "sidepanel", chatId: "chat-A" }
      );
      assert.equal(own.result.ok, true);
    }
  );
});

test("Characterization: closeAgentCreatedTabs never closes the sole remaining tab in a session group", async () => {
  const state = createSwState();
  state.sessionKey = "sess-sole";
  state.tabSessionKeys.set(40, "sess-sole");
  state.sessionGroups.set("sess-sole", {
    groupId: 60,
    windowId: 1,
    groupsByWindow: { "1": 60 },
    title: "Antigravity",
    color: "blue",
  });
  state.ownedGroupIds.add(60);
  state.agentCreatedTabs.add(40);

  await withMockChrome(
    [{ id: 40, windowId: 1, url: "https://only.example.com/", title: "Only", active: true, groupId: 60, status: "complete" }],
    async ({ removed }) => {
      const { cdp } = makeDeps(state);
      const closed = await closeAgentCreatedTabs(state, cdp, { sessionKey: "sess-sole" });
      assert.deepEqual(removed, []);
      assert.deepEqual(closed, []);
    }
  );
});
