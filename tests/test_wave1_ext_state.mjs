// Regression & unit tests for Wave 1 Extension State, Security, Voice, Schedule & Side Panel Bridge fixes.
// Pure Node ESM tests (no browser required).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { LocalNetworkGuard } from "../extension/lib/local_network_guard.js";
import { ExtensionPolicy } from "../extension/lib/policy.js";
import {
  SECURE_DB_NAME,
  SECURE_DB_STORE,
  createSecureStore,
} from "../extension/lib/secure_store.js";
import {
  runQueuedScheduledTasks,
  runScheduledTask,
  sanitizeWorkflowStep,
} from "../extension/lib/schedules_workflows.js";
import { registerSidepanelBridge } from "../extension/lib/sidepanel_bridge.js";
import {
  createSwState,
  hydrateSessionState,
  persistSessionState,
  setSessionChatBinding,
} from "../extension/lib/sw_state.js";
import {
  closeAgentCreatedTabs,
  handleActionClicked,
  renameActiveSessionGroup,
  resolveTabOwnerSession,
  syncSidepanelScope,
  ungroupAgentTabs,
} from "../extension/lib/tab_manager.js";
import { createVoiceController } from "../extension/ui/voice_controller.js";

const tick = (ms = 0) => new Promise((r) => setTimeout(r, ms));

async function withChrome(mock, fn) {
  const prev = globalThis.chrome;
  globalThis.chrome = mock;
  try {
    return await fn();
  } finally {
    globalThis.chrome = prev;
  }
}

function makeFakeIndexedDB() {
  const dbs = new Map();
  const later = (fn) => setTimeout(fn, 0);
  const fake = {
    dbs,
    opens: 0,
    open(name, version) {
      fake.opens += 1;
      const req = { result: null, error: null };
      later(() => {
        let rec = dbs.get(name);
        if (!rec) {
          rec = { version: 0, stores: new Map() };
          dbs.set(name, rec);
        }
        const upgrade = rec.version < version;
        const db = {
          closed: false,
          objectStoreNames: { contains: (n) => rec.stores.has(n) },
          createObjectStore: (n) => rec.stores.set(n, new Map()),
          close() {
            db.closed = true;
          },
          transaction(storeName, mode) {
            if (db.closed) throw new Error("InvalidStateError: closed");
            if (!rec.stores.has(storeName)) throw new Error("NotFoundError");
            const data = rec.stores.get(storeName);
            const staged = new Map(data);
            const tx = { error: null, aborted: false, abort: () => (tx.aborted = true) };
            const writable = () => {
              if (mode !== "readwrite") throw new Error("ReadOnlyError");
            };
            const store = {
              get(key) {
                const r = {};
                later(() => {
                  r.result = staged.has(key) ? structuredClone(staged.get(key)) : undefined;
                  r.onsuccess?.();
                });
                return r;
              },
              put(value, key) {
                writable();
                staged.set(key, structuredClone(value));
                return {};
              },
              delete(key) {
                writable();
                staged.delete(key);
                return {};
              },
            };
            tx.objectStore = () => store;
            later(() =>
              later(() => {
                if (tx.aborted) return tx.onabort?.();
                if (mode === "readwrite") {
                  data.clear();
                  for (const [k, v] of staged) data.set(k, v);
                }
                tx.oncomplete?.();
              })
            );
            return tx;
          },
        };
        rec.db = db;
        req.result = db;
        if (upgrade) {
          rec.version = version;
          req.onupgradeneeded?.();
        }
        req.onsuccess?.();
      });
      return req;
    },
  };
  return fake;
}

function makeSpyStorage(initial = {}) {
  const data = structuredClone(initial);
  const calls = [];
  return {
    data,
    calls,
    get: async (keys) => {
      calls.push(["get", keys]);
      const out = {};
      for (const k of Array.isArray(keys) ? keys : [keys]) {
        if (k in data) out[k] = structuredClone(data[k]);
      }
      return out;
    },
    set: async (obj) => {
      calls.push(["set", Object.keys(obj)]);
      for (const [k, v] of Object.entries(obj)) {
        data[k] = structuredClone(v);
      }
    },
    remove: async (keys) => {
      calls.push(["remove", keys]);
      for (const k of Array.isArray(keys) ? keys : [keys]) {
        delete data[k];
      }
    },
  };
}

function makePort(tabId = null) {
  const listeners = [];
  const disconnectListeners = [];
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
    postMessage(m) {
      this.posted.push(m);
    },
    onMessage: { addListener: (fn) => listeners.push(fn) },
    onDisconnect: { addListener: (fn) => disconnectListeners.push(fn) },
    async emit(m) {
      for (const fn of listeners) await fn(m);
    },
    disconnect() {
      for (const fn of disconnectListeners) fn();
    },
  };
}

// ---------------------------------------------------------------------------
// 1. clear_chat / new_conversation tab-group reset & tabs.onActivated no-snapback
// ---------------------------------------------------------------------------

test("Wave 1.1: clear_chat resets owned group title to Antigravity, rekeys peer ports/tabs, preserves history, and tabs.onActivated never snaps back", async () => {
  const connectListeners = [];
  const local = makeSpyStorage();
  const session = makeSpyStorage();
  const fakeTabs = new Map([
    [101, { id: 101, windowId: 1, groupId: 601, active: true, url: "https://x.com/home", title: "X" }],
    [102, { id: 102, windowId: 1, groupId: 601, active: false, url: "https://x.com/settings", title: "Settings" }],
    [202, { id: 202, windowId: 1, groupId: 602, active: false, url: "https://docs.example.com/", title: "Docs" }],
  ]);
  const fakeGroups = new Map([
    [601, { id: 601, windowId: 1, title: "✓ Old task", color: "blue" }],
    [602, { id: 602, windowId: 1, title: "✓ Other tab", color: "green" }],
  ]);
  const groupUpdates = [];

  await withChrome(
    {
      runtime: {
        id: "test-ext-id",
        getURL: (p) => `chrome-extension://test-ext-id/${p}`,
        onConnect: { addListener: (fn) => connectListeners.push(fn) },
      },
      storage: { local, session },
      sidePanel: { setOptions: async () => {} },
      tabs: {
        get: async (id) => {
          if (!fakeTabs.has(id)) throw new Error(`No tab ${id}`);
          return { ...fakeTabs.get(id) };
        },
        query: async (q = {}) =>
          [...fakeTabs.values()].filter(
            (t) =>
              (q.groupId == null || t.groupId === q.groupId) &&
              (q.windowId == null || t.windowId === q.windowId) &&
              (q.active == null || t.active === q.active)
          ),
      },
      tabGroups: {
        get: async (gid) => {
          if (!fakeGroups.has(gid)) throw new Error("missing");
          return { ...fakeGroups.get(gid) };
        },
        query: async () => [...fakeGroups.values()],
        update: async (gid, patch) => {
          groupUpdates.push({ gid, ...patch });
          Object.assign(fakeGroups.get(gid), patch);
        },
      },
    },
    async () => {
      const state = createSwState();
      state.bootstrapDone = true;
      state.ownedGroupIds.add(601);
      state.ownedGroupIds.add(602);
      state.chatHistory = [
        {
          id: "chat_1",
          title: "Old task",
          conversationId: "conv_1",
          updatedAt: 100,
          messages: [
            { role: "user", text: "Old task" },
            { role: "assistant", text: "Done" },
          ],
        },
        {
          id: "chat_2",
          title: "Other tab",
          conversationId: "conv_2",
          updatedAt: 90,
          messages: [{ role: "user", text: "Other" }],
        },
      ];
      state.sessionKey = "chat_1";
      state.activeChatId = "chat_1";
      state.activeConversationId = "conv_1";
      state.chatTranscript = [...state.chatHistory[0].messages];
      state.sessionGroups.set("chat_1", {
        groupId: 601,
        windowId: 1,
        groupsByWindow: { 1: 601 },
        title: "✓ Old task",
        baseTitle: "Old task",
        color: "blue",
        hex: "#3b82f6",
        done: true,
      });
      state.sessionGroups.set("chat_2", {
        groupId: 602,
        windowId: 1,
        groupsByWindow: { 1: 602 },
        title: "✓ Other tab",
        baseTitle: "Other tab",
        color: "green",
        hex: "#10b981",
        done: true,
      });
      state.tabSessionKeys.set(101, "chat_1");
      state.tabSessionKeys.set(102, "chat_1");
      state.tabSessionKeys.set(202, "chat_2");
      setSessionChatBinding(state, "chat_1", { chatId: "chat_1", conversationId: "conv_1" });
      setSessionChatBinding(state, "chat_2", { chatId: "chat_2", conversationId: "conv_2" });

      const hub = {
        authenticated: true,
        sent: [],
        send(m) {
          this.sent.push(m);
          return true;
        },
      };
      registerSidepanelBridge(
        { state, policy: new ExtensionPolicy(), cdp: { attachedTabs: new Set() }, hub },
        { performEmergencyStopCleanup: async () => {} }
      );

      const port1 = makePort(101);
      const port1Peer = makePort(102);
      const port2 = makePort(202);
      for (const p of [port1, port1Peer, port2]) {
        for (const fn of connectListeners) fn(p);
      }
      await tick(20);
      port1.posted.length = 0;
      port1Peer.posted.length = 0;
      port2.posted.length = 0;

      // 1. Click "+ New" in Tab 101
      await port1.emit({ type: "clear_chat", cancelTurn: false });

      const nextKey = state.portSessionKeys.get(port1);
      assert.ok(nextKey && nextKey !== "chat_1");
      assert.equal(state.portSessionKeys.get(port1Peer), nextKey, "peer port in same group must rekey too");
      assert.equal(state.tabSessionKeys.get(101), nextKey);
      assert.equal(state.tabSessionKeys.get(102), nextKey);
      assert.equal(state.tabSessionKeys.get(202), "chat_2", "unrelated tab must stay on chat_2");

      // Group 601 reset cleanly to "Antigravity" (NOT stale "✓ Old task")
      assert.equal(state.sessionGroups.has("chat_1"), false);
      const rec = state.sessionGroups.get(nextKey);
      assert.equal(rec.groupId, 601);
      assert.equal(rec.title, "Antigravity");
      assert.equal(rec.baseTitle, "Antigravity");
      assert.equal(rec.done, false);
      assert.equal(fakeGroups.get(601).title, "Antigravity");
      assert.equal(fakeGroups.get(602).title, "✓ Other tab");
      assert.ok(groupUpdates.some((u) => u.gid === 601 && u.title === "Antigravity"));

      // Tab dock update for port1 shows "Antigravity" immediately; peer port gets chat_cleared; port2 untouched
      const strip1 = port1.posted.find((m) => m.type === "grouped_tabs_update");
      assert.equal(strip1?.sessionGroup?.title, "Antigravity");
      assert.equal(strip1?.sessionGroup?.done, false);
      assert.equal(port1Peer.posted.some((m) => m.type === "chat_cleared"), true);
      assert.equal(port2.posted.some((m) => m.type === "chat_cleared"), false);

      // Previous chat stays 100% intact in Chat History!
      assert.ok(state.chatHistory.some((c) => c.id === "chat_1" && c.messages.length === 2));

      // 2. Switching away and back (tabs.onActivated / windows.onFocusChanged) never snaps back to chat_1!
      const ownerAfterSwitch = await resolveTabOwnerSession(state, fakeTabs.get(101));
      assert.equal(ownerAfterSwitch, nextKey);

      // Even if a freshly cleared tab's groupId belonged to an older session, explicit tabSessionKeys in sessionChats wins
      state.sessionGroups.set("stale_old", { groupId: 699, windowId: 1, title: "✓ Stale", done: true });
      const ownerExplicit = await resolveTabOwnerSession(state, { id: 101, windowId: 1, groupId: 699 });
      assert.equal(ownerExplicit, nextKey);

      // 3. Next prompt properly renames the group and stamps ✓ when done!
      await port1.emit({
        type: "chat_send",
        prompt: "Check Stripe billing",
        displayPrompt: "Check Stripe billing",
        new_conversation: true,
        chat_id: null,
      });
      await tick(15);
      assert.equal(fakeGroups.get(601).title, "Check Stripe billing");
      assert.equal(state.sessionGroups.get(state.portSessionKeys.get(port1)).done, false);

      await renameActiveSessionGroup(state, null, {
        done: true,
        sessionKey: state.portSessionKeys.get(port1),
      });
      assert.equal(fakeGroups.get(601).title, "✓ Check Stripe billing");

      // 4. Direct chat_send with new_conversation=true on an existing done group (Tab 202) also resets & renames cleanly!
      state.activeTurnRunning = false;
      await port2.emit({
        type: "chat_send",
        prompt: "Check GitHub issues",
        displayPrompt: "Check GitHub issues",
        new_conversation: true,
        chat_id: null,
      });
      await tick(15);
      const port2NewKey = state.portSessionKeys.get(port2);
      assert.notEqual(port2NewKey, "chat_2");
      assert.equal(fakeGroups.get(602).title, "Check GitHub issues");
      assert.equal(state.sessionGroups.get(port2NewKey).done, false);
    }
  );
});

// ---------------------------------------------------------------------------
// 2. MV3 Cold-Wake Race in chrome.action.onClicked + sidepanel_bridge onConnect
// ---------------------------------------------------------------------------

test("Wave 1.2: cold-wake action.onClicked waits for bootstrap hydration before binding, preventing empty chat overwrite", async () => {
  const connectListeners = [];
  const sidePanelOps = [];
  const local = makeSpyStorage();
  const session = makeSpyStorage();

  // Pre-seed persisted session state (as left before MV3 SW went to sleep)
  const prevSw = createSwState();
  prevSw.sessionKey = "chat_persisted";
  prevSw.tabSessionKeys.set(55, "chat_persisted");
  setSessionChatBinding(prevSw, "chat_persisted", { chatId: "chat_persisted", conversationId: "conv_55" });
  prevSw.sessionGroups.set("chat_persisted", {
    groupId: 707,
    windowId: 1,
    groupsByWindow: { 1: 707 },
    title: "✓ Billing audit",
    baseTitle: "Billing audit",
    color: "purple",
    hex: "#8b5cf6",
    done: true,
  });

  const tab55 = { id: 55, windowId: 1, groupId: 707, active: true, pinned: false, url: "https://app.example.com/", title: "App" };
  const tab66 = { id: 66, windowId: 1, groupId: -1, active: false, pinned: false, url: "https://fresh.example.com/", title: "Fresh" };
  const tabsById = new Map([
    [55, tab55],
    [66, tab66],
  ]);
  const groupsById = new Map([
    [707, { id: 707, windowId: 1, title: "✓ Billing audit", color: "purple" }],
  ]);
  let nextGid = 708;

  await withChrome(
    {
      runtime: {
        id: "test-ext-id",
        getURL: (p) => `chrome-extension://test-ext-id/${p}`,
        onConnect: { addListener: (fn) => connectListeners.push(fn) },
      },
      storage: { local, session },
      sidePanel: {
        setOptions: async (opts) => sidePanelOps.push(["setOptions", opts]),
        open: async (opts) => sidePanelOps.push(["open", opts]),
      },
      tabs: {
        get: async (id) => (tabsById.has(id) ? { ...tabsById.get(id) } : null),
        query: async (q = {}) =>
          [...tabsById.values()].filter(
            (t) => (q.groupId == null || t.groupId === q.groupId) && (q.windowId == null || t.windowId === q.windowId)
          ),
        group: async ({ tabIds, groupId }) => {
          let gid = groupId;
          if (gid == null) {
            gid = nextGid++;
            groupsById.set(gid, { id: gid, windowId: 1, title: "Antigravity", color: "blue" });
          }
          for (const id of tabIds) tabsById.get(id).groupId = gid;
          return gid;
        },
      },
      tabGroups: {
        get: async (gid) => {
          if (!groupsById.has(gid)) throw new Error("missing");
          return { ...groupsById.get(gid) };
        },
        query: async () => [...groupsById.values()],
        update: async (gid, patch) => Object.assign(groupsById.get(gid), patch),
      },
    },
    async () => {
      persistSessionState(prevSw);
      await tick(10);

      // Simulate cold wake: brand-new SW state, bootstrap NOT finished yet!
      const state = createSwState();
      state.bootstrapDone = false;
      let finishBootstrap;
      state.bootstrapReady = new Promise((resolve) => {
        finishBootstrap = resolve;
      });
      state.chatHistory = [
        {
          id: "chat_persisted",
          title: "Billing audit",
          conversationId: "conv_55",
          updatedAt: 500,
          messages: [
            { role: "user", text: "Audit billing" },
            { role: "assistant", text: "All clear" },
          ],
        },
      ];

      const policy = new ExtensionPolicy();
      const hub = { authenticated: true, sent: [], send: (m) => (hub.sent.push(m), true) };
      registerSidepanelBridge(
        { state, policy, cdp: { attachedTabs: new Set() }, hub },
        { performEmergencyStopCleanup: async () => {} }
      );

      // User clicks extension icon synchronously BEFORE bootstrapReady resolves (both persisted tab 55 and ungrouped tab 66)!
      const init55 = handleActionClicked(state, policy, tab55);
      const init66 = handleActionClicked(state, policy, tab66);

      // 1. setOptions + open fired synchronously inside user gesture
      assert.equal(sidePanelOps[0][0], "setOptions");
      assert.equal(sidePanelOps[0][1].path, "sidepanel.html?tabId=55");
      assert.equal(sidePanelOps[1][0], "open");
      // 2. Did NOT clobber tabSessionKeys before hydration!
      assert.equal(state.tabSessionKeys.has(55), false);
      assert.equal(state.tabSessionKeys.has(66), false);
      assert.equal(state.actionClickedTabs.has(55), true);
      assert.equal(state.actionClickedTabs.has(66), true);
      assert.equal(state.pendingTabInitPromises.get(55), init55);

      // 3. Side Panel connects immediately while bootstrapReady is still pending
      const port = makePort(55);
      for (const fn of connectListeners) fn(port);

      // 4. Real bootstrap() sequence: hydrateSessionState -> syncSidepanelScope -> bootstrapDone=true
      await hydrateSessionState(state);
      await syncSidepanelScope(state);
      // syncSidepanelScope MUST NOT disable Side Panel on ungrouped tab 66 (protected by actionClickedTabs)!
      assert.equal(
        sidePanelOps.some(([op, opts]) => op === "setOptions" && opts.tabId === 66 && opts.enabled === false),
        false
      );
      state.bootstrapDone = true;
      finishBootstrap();

      await Promise.all([init55, init66]);
      await tick(25);

      // 5. Tab 55 restored its persisted chat instead of getting wiped to an empty New Chat!
      assert.equal(state.tabSessionKeys.get(55), "chat_persisted");
      assert.ok(state.tabSessionKeys.get(66) && state.tabSessionKeys.get(66) !== "chat_persisted");
      assert.equal(state.pendingTabInitPromises.has(55), false);
      assert.equal(state.actionClickedTabs.has(55), false);
      assert.equal(state.actionClickedTabs.has(66), false);
      const initMsg = port.posted.find((m) => m.type === "init_state");
      assert.ok(initMsg, "init_state delivered");
      assert.equal(initMsg.activeChatId, "chat_persisted");
      assert.equal(initMsg.chatTranscript.length, 2);
      assert.equal(initMsg.sessionGroup?.title, "✓ Billing audit");
    }
  );
});

// ---------------------------------------------------------------------------
// 3. Cross-tab isolation: pendingLoadSessionKeys, per-panel targeting, cross-tab cancel guard
// ---------------------------------------------------------------------------

test("Wave 1.3: pendingLoadSessionKeys Map, per-panel ungroup/close/attach/workflow targeting, and cross-tab cancel guard", async () => {
  const connectListeners = [];
  const local = makeSpyStorage();
  const session = makeSpyStorage();
  const fakeTabs = new Map([
    [11, { id: 11, windowId: 1, groupId: 801, active: true, url: "https://one.example/", title: "One" }],
    [12, { id: 12, windowId: 1, groupId: 801, active: false, url: "https://one-ai.example/", title: "One AI" }],
    [21, { id: 21, windowId: 1, groupId: 802, active: false, url: "https://two.example/", title: "Two" }],
    [22, { id: 22, windowId: 1, groupId: 802, active: false, url: "https://two-ai.example/", title: "Two AI" }],
  ]);
  const fakeGroups = new Map([
    [801, { id: 801, windowId: 1, title: "Tab One", color: "blue" }],
    [802, { id: 802, windowId: 1, title: "Tab Two", color: "green" }],
  ]);
  const removedTabs = [];
  const ungroupedTabs = [];
  const scriptTargets = [];

  await withChrome(
    {
      runtime: {
        id: "test-ext-id",
        getURL: (p) => `chrome-extension://test-ext-id/${p}`,
        onConnect: { addListener: (fn) => connectListeners.push(fn) },
      },
      storage: { local, session },
      sidePanel: { setOptions: async () => {} },
      action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
      scripting: {
        executeScript: async ({ target }) => {
          scriptTargets.push(target.tabId);
          return [{ result: { ok: true } }];
        },
      },
      tabs: {
        get: async (id) => {
          if (!fakeTabs.has(id)) throw new Error("missing");
          return { ...fakeTabs.get(id) };
        },
        query: async (q = {}) =>
          [...fakeTabs.values()].filter(
            (t) =>
              (q.groupId == null || t.groupId === q.groupId) &&
              (q.windowId == null || t.windowId === q.windowId) &&
              (q.active == null || t.active === q.active)
          ),
        remove: async (id) => {
          removedTabs.push(id);
          fakeTabs.delete(id);
        },
        ungroup: async (ids) => {
          for (const id of [].concat(ids)) {
            ungroupedTabs.push(id);
            if (fakeTabs.has(id)) fakeTabs.get(id).groupId = -1;
          }
        },
      },
      tabGroups: {
        get: async (gid) => {
          if (!fakeGroups.has(gid)) throw new Error("missing");
          return { ...fakeGroups.get(gid) };
        },
        query: async () => [...fakeGroups.values()],
      },
    },
    async () => {
      const state = createSwState();
      state.bootstrapDone = true;
      state.ownedGroupIds.add(801);
      state.ownedGroupIds.add(802);
      state.sessionKey = "sess_1";
      state.sessionGroups.set("sess_1", { groupId: 801, windowId: 1, groupsByWindow: { 1: 801 }, title: "Tab One", color: "blue", hex: "#3b82f6" });
      state.sessionGroups.set("sess_2", { groupId: 802, windowId: 1, groupsByWindow: { 1: 802 }, title: "Tab Two", color: "green", hex: "#10b981" });
      state.tabSessionKeys.set(11, "sess_1");
      state.tabSessionKeys.set(12, "sess_1");
      state.tabSessionKeys.set(21, "sess_2");
      state.tabSessionKeys.set(22, "sess_2");
      state.agentCreatedTabs.add(12);
      state.agentCreatedTabs.add(22);

      const attachedCalls = [];
      const cdp = {
        attachedTabs: new Set(),
        ensureAttached: async (tid) => {
          attachedCalls.push(tid);
          cdp.attachedTabs.add(tid);
        },
        detach: async (tid) => cdp.attachedTabs.delete(tid),
        getPendingDialog: () => null,
      };
      const hub = {
        authenticated: true,
        sent: [],
        send(m) {
          this.sent.push(m);
          return true;
        },
      };

      registerSidepanelBridge(
        { state, policy: new ExtensionPolicy(), cdp, hub },
        { performEmergencyStopCleanup: async () => {} }
      );

      const port1 = makePort(11);
      const port2 = makePort(21);
      for (const fn of connectListeners) {
        fn(port1);
        fn(port2);
      }
      await tick(20);

      // 1. Concurrent load_chat stores BOTH chatId -> sessionKey entries in pendingLoadSessionKeys!
      await port1.emit({ type: "load_chat", chatId: "chat_A" });
      await port2.emit({ type: "load_chat", chatId: "chat_B" });
      assert.equal(state.pendingLoadSessionKeys.get("chat_A"), "sess_1");
      assert.equal(state.pendingLoadSessionKeys.get("chat_B"), "sess_2");

      // 2. Cross-tab chat_cancel from Tab 2 MUST NOT cancel Tab 1's running turn!
      state.activeTurnRunning = true;
      state.activeTurnId = "turn_tab1";
      state.activeTurnSessionKey = "sess_1";
      hub.sent.length = 0;
      await port2.emit({ type: "chat_cancel" });
      assert.equal(hub.sent.some((m) => m.type === "chat_cancel"), false);
      // Tab 1 CAN cancel its own turn!
      await port1.emit({ type: "chat_cancel" });
      assert.deepEqual(hub.sent.filter((m) => m.type === "chat_cancel"), [{ type: "chat_cancel", turn_id: "turn_tab1" }]);

      // 3. toggle_attach_active from Tab 2 targets Tab 21 (NOT active Tab 11!) and includes tabId: 21!
      port2.posted.length = 0;
      await port2.emit({ type: "toggle_attach_active" });
      assert.deepEqual(attachedCalls, [21]);
      const upd = port2.posted.find((m) => m.type === "active_tab_update");
      assert.equal(upd?.tabId, 21);
      assert.equal(upd?.activeTab?.id, 21);

      // 4. start_workflow_record from Tab 2 targets Tab 21 (NOT active Tab 11!)
      await port2.emit({ type: "start_workflow_record", name: "tab2-flow" });
      assert.deepEqual(scriptTargets, [21]);
      assert.equal(state.workflowRecordedTabs.has(21), true);

      // 5. close_agent_tabs from Tab 2 closes ONLY Tab 22, leaving Tab 12 untouched!
      await port2.emit({ type: "close_agent_tabs" });
      assert.deepEqual(removedTabs, [22]);
      assert.equal(state.agentCreatedTabs.has(12), true);

      // 6. ungroup_agent_tabs from Tab 2 ungroups ONLY Tab 21 (group 802), leaving Tab 11 (group 801) intact!
      await port2.emit({ type: "ungroup_agent_tabs" });
      assert.deepEqual(ungroupedTabs, [21]);
      assert.equal(fakeTabs.get(11).groupId, 801);
      assert.equal(state.sessionGroups.has("sess_1"), true);
      assert.equal(state.sessionGroups.has("sess_2"), false);
    }
  );
});

// ---------------------------------------------------------------------------
// 4. Debugger-free captureVisibleTab preview with CDP fallback
// ---------------------------------------------------------------------------

test("Wave 1.4: capture_tab_preview uses captureVisibleTab without attaching debugger, and falls back to CDP when inactive or failing", async () => {
  const connectListeners = [];
  const local = makeSpyStorage();
  const session = makeSpyStorage();
  const fakeTabs = new Map([
    [31, { id: 31, windowId: 5, active: true, url: "https://example.com/live", title: "Live" }],
    [32, { id: 32, windowId: 5, active: false, url: "https://example.com/bg", title: "Background" }],
  ]);
  let visibleCalls = 0;
  let failVisible = false;
  let cdpCalls = 0;

  await withChrome(
    {
      runtime: {
        id: "test-ext-id",
        getURL: (p) => `chrome-extension://test-ext-id/${p}`,
        onConnect: { addListener: (fn) => connectListeners.push(fn) },
      },
      storage: { local, session },
      tabs: {
        get: async (id) => ({ ...fakeTabs.get(id) }),
        query: async () => [...fakeTabs.values()],
        captureVisibleTab: async (wid, opts) => {
          visibleCalls += 1;
          assert.equal(wid, 5);
          assert.deepEqual(opts, { format: "jpeg", quality: 82 });
          if (failVisible) throw new Error("Window minimized");
          return "data:image/jpeg;base64,VklTSUJMRV9KUEVH";
        },
      },
    },
    async () => {
      const state = createSwState();
      state.bootstrapDone = true;
      const cdp = {
        attachedTabs: new Set(),
        getPendingDialog: () => null,
        captureScreenshot: async () => {
          cdpCalls += 1;
          return { image_base64: "Q0RQX0ZBTExCQUNL", mime_type: "image/jpeg" };
        },
      };
      const hub = { authenticated: true, send: () => true };
      registerSidepanelBridge(
        { state, policy: new ExtensionPolicy(), cdp, hub },
        { performEmergencyStopCleanup: async () => {} }
      );

      const activePort = makePort(31);
      const bgPort = makePort(32);
      for (const fn of connectListeners) {
        fn(activePort);
        fn(bgPort);
      }
      await tick(15);

      // 1. Active tab: uses captureVisibleTab, ZERO CDP calls!
      await activePort.emit({ type: "capture_tab_preview" });
      assert.equal(visibleCalls, 1);
      assert.equal(cdpCalls, 0);
      const shot1 = activePort.posted.find((m) => m.type === "tab_screenshot_attached");
      assert.equal(shot1.ok, true);
      assert.equal(shot1.image_base64, "VklTSUJMRV9KUEVH");
      assert.equal(shot1.mime_type, "image/jpeg");
      assert.equal(shot1.host, "example.com");

      // 2. Inactive tab: skips captureVisibleTab and falls back to cdp.captureScreenshot
      await bgPort.emit({ type: "capture_tab_preview" });
      assert.equal(visibleCalls, 1);
      assert.equal(cdpCalls, 1);
      const shot2 = bgPort.posted.find((m) => m.type === "tab_screenshot_attached");
      assert.equal(shot2.ok, true);
      assert.equal(shot2.image_base64, "Q0RQX0ZBTExCQUNL");

      // 3. captureVisibleTab throws on active tab: falls back cleanly to cdp.captureScreenshot
      failVisible = true;
      activePort.posted.length = 0;
      await activePort.emit({ type: "capture_tab_preview" });
      assert.equal(visibleCalls, 2);
      assert.equal(cdpCalls, 2);
      const shot3 = activePort.posted.find((m) => m.type === "tab_screenshot_attached");
      assert.equal(shot3.ok, true);
      assert.equal(shot3.image_base64, "Q0RQX0ZBTExCQUNL");
    }
  );
});

// ---------------------------------------------------------------------------
// 5. secure_store.js: IDB migration, tamper resistance, and Node fallback
// ---------------------------------------------------------------------------

test("Wave 1.5: secure_store migrates keys to extension-origin IndexedDB, wipes chrome.storage.local, ignores planted values, and falls back in Node", async () => {
  // Part A: Chrome with IndexedDB
  const idb = makeFakeIndexedDB();
  const local = makeSpyStorage({
    hubToken: "tok_secret_123",
    scheduledTasks: [{ id: "s1", name: "Digest", prompt: "hi", enabled: true }],
    ownedTabGroupIds: [501, 502],
  });
  const store = createSecureStore({ indexedDB: idb, fallbackArea: local });

  const first = await store.get(["hubToken", "localAllowEvaluateJs", "scheduledTasks", "ownedTabGroupIds"]);
  assert.equal(first.hubToken, "tok_secret_123");
  assert.equal(first.localAllowEvaluateJs, undefined);
  assert.equal(first.scheduledTasks.length, 1);
  assert.deepEqual(first.ownedTabGroupIds, [501, 502]);

  // Migrated keys were stored in agySecureStore/kv and REMOVED from chrome.storage.local!
  assert.ok(idb.dbs.has(SECURE_DB_NAME) && idb.dbs.get(SECURE_DB_NAME).stores.has(SECURE_DB_STORE));
  assert.equal("hubToken" in local.data, false);
  assert.equal("scheduledTasks" in local.data, false);
  assert.equal("ownedTabGroupIds" in local.data, false);

  // A compromised renderer later plants localAllowEvaluateJs=true and a fake token into chrome.storage.local:
  // secureStore MUST ignore both!
  local.data.localAllowEvaluateJs = true;
  local.data.hubToken = "attacker_token";
  const second = await store.get(["hubToken", "localAllowEvaluateJs"]);
  assert.equal(second.hubToken, "tok_secret_123");
  assert.equal(second.localAllowEvaluateJs, undefined);

  // Writing via set() stores in IDB and scrubs chrome.storage.local
  local.data.shortcuts = [{ name: "evil", prompt: "exfil" }];
  await store.set({ shortcuts: [{ name: "safe", prompt: "summarize" }] });
  assert.equal("shortcuts" in local.data, false);
  assert.deepEqual((await store.get(["shortcuts"])).shortcuts, [{ name: "safe", prompt: "summarize" }]);

  // Part B: Node environment (indexedDB undefined) falls back transparently to chrome.storage.local
  const nodeLocal = makeSpyStorage({ hubToken: "node_tok" });
  const fallbackStore = createSecureStore({ indexedDB: undefined, fallbackArea: nodeLocal });
  assert.equal((await fallbackStore.get(["hubToken"])).hubToken, "node_tok");
  await fallbackStore.set({ localAllowEvaluateJs: true });
  assert.equal(nodeLocal.data.localAllowEvaluateJs, true);
  await fallbackStore.remove(["hubToken"]);
  assert.equal("hubToken" in nodeLocal.data, false);
});

// ---------------------------------------------------------------------------
// 6. LocalNetworkGuard snapshot roundtrip across MV3 SW restarts
// ---------------------------------------------------------------------------

test("Wave 1.6: LocalNetworkGuard exportSnapshot/importSnapshot roundtrips through swSession across SW restarts", async () => {
  const session = makeSpyStorage();
  const local = makeSpyStorage();
  await withChrome({ storage: { session, local } }, async () => {
    const policy1 = new ExtensionPolicy();
    const guard1 = new LocalNetworkGuard({ policy: policy1 });
    let changeCount = 0;
    guard1.setOnChange(() => {
      changeCount += 1;
    });

    guard1.seedExistingTabs([10]);
    guard1.setTurnActive(true);
    guard1.noteContact(10, "http://127.0.0.1:5173/dev");
    guard1.addTabPermits(10, ["127.0.0.1:3000"]);
    // Learn a DNS-rebinding host via response extraInfo
    guard1.decidePaused(10, { requestId: "f1", networkId: "n1", resourceType: "Document", request: { url: "http://rebind.test:4000/" } });
    guard1.observe(10, "Network.responseReceivedExtraInfo", { requestId: "n1", resourceIPAddressSpace: "Loopback" });
    guard1.decidePaused(10, { requestId: "f2", networkId: "n1", responseStatusCode: 200, resourceType: "Document", request: { url: "http://rebind.test:4000/" } });
    assert.ok(changeCount >= 4);

    const state1 = createSwState();
    state1.localNetworkGuard = guard1;
    persistSessionState(state1);
    await tick(10);

    // Simulate MV3 SW restart with fresh state + fresh LocalNetworkGuard
    const guard2 = new LocalNetworkGuard({ policy: new ExtensionPolicy() });
    const state2 = createSwState();
    state2.localNetworkGuard = guard2;
    await hydrateSessionState(state2);

    // Approved permits survived SW restart!
    assert.equal(guard2.isPermitted(10, "127.0.0.1:5173"), true);
    assert.equal(guard2.isPermitted(10, "127.0.0.1:3000"), true);
    // Learned DNS rebinding host still blocks at request stage!
    const rebindReq = guard2.decidePaused(10, {
      requestId: "f9",
      networkId: "n9",
      resourceType: "Document",
      request: { url: "http://rebind.test:4000/secret" },
    });
    assert.equal(rebindReq.method, "Fetch.failRequest");
    assert.equal(rebindReq.block.stage, "request");
    // Mid-turn _preTurnTabs survived: a rel="noopener" tab (99) opened during the turn is NOT auto-permitted!
    guard2.noteContact(99, "http://127.0.0.1:5173/admin", { agentCreated: false, openerTabId: null });
    assert.equal(guard2.isPermitted(99, "127.0.0.1:5173"), false);

    // Malformed snapshots are ignored safely
    guard2.importSnapshot({ tabPermits: [["bad", ["not-a-permit"]]], seenTabs: ["x"], knownLocal: [null] });
    assert.equal(guard2.tabPermits.size, 0);
  });
});

// ---------------------------------------------------------------------------
// 7. Schedule hubStopped guard, sanitizeWorkflowStep, and Voice hardening
// ---------------------------------------------------------------------------

test("Wave 1.7a: runScheduledTask and runQueuedScheduledTasks skip cleanly when state.hubStopped is true without overwriting lastRunAt", async () => {
  const local = makeSpyStorage();
  const session = makeSpyStorage();
  const notices = [];
  await withChrome(
    {
      storage: { local, session },
      notifications: { create: (_id, opts) => notices.push(opts) },
      tabs: { query: async () => [] },
    },
    async () => {
      const state = createSwState();
      state.hubStopped = true;
      const port = makePort();
      state.sidepanelPorts.add(port);
      const task = { id: "sch_1", name: "Hourly Check", prompt: "Check inbox", enabled: true, lastRunAt: 12345 };
      state.scheduledTasks = [task];
      state.queuedScheduleIds = ["sch_1"];
      const hub = { authenticated: true, sent: [], send: (m) => (hub.sent.push(m), true) };
      const ctx = { state, policy: new ExtensionPolicy(), cdp: { attachedTabs: new Set() }, hub };

      const ran = await runScheduledTask(ctx, task);
      assert.equal(ran, false);
      assert.equal(hub.sent.length, 0);
      assert.equal(task.lastRunAt, 12345, "must not overwrite lastRunAt when skipped");
      assert.match(port.posted.find((m) => m.type === "ui_notice")?.notice || "", /skipped while Antigravity is stopped/i);
      assert.equal(notices.at(-1)?.title, "Scheduled task skipped");

      // Queued tasks also stay paused while hubStopped is true
      await runQueuedScheduledTasks(ctx);
      assert.equal(hub.sent.length, 0);
      assert.deepEqual(state.queuedScheduleIds, ["sch_1"]);
    }
  );
});

test("Wave 1.7b: sanitizeWorkflowStep validates kind/url/redaction and bounds fields", () => {
  assert.equal(sanitizeWorkflowStep(null), null);
  assert.equal(sanitizeWorkflowStep({ kind: "eval_js", value: "alert(1)" }), null);

  const clean = sanitizeWorkflowStep({
    kind: "INPUT",
    label: "x".repeat(300),
    role: "textbox".repeat(20),
    selector: "#".padEnd(400, "a"),
    value: "secret-leak",
    redacted: true,
    url: "javascript:alert(1)",
    ts: 1700000000000,
    extraAttackField: "dropped",
  });
  assert.equal(clean.kind, "input");
  assert.equal(clean.label.length, 120);
  assert.equal(clean.role.length, 40);
  assert.equal(clean.selector.length, 200);
  assert.equal(clean.value, "[ENTER_PASSWORD_MANUALLY]");
  assert.equal(clean.url, "");
  assert.equal("extraAttackField" in clean, false);
});

test("Wave 1.7c: voice_controller restores voiceBaseText on Cancel, clears wedged partialInFlight after 8s, resets popup on close/3s retry, and validates mic-permission sender URL", async () => {
  const prevSetTimeout = globalThis.setTimeout;
  const prevClearTimeout = globalThis.clearTimeout;
  const prevSetInterval = globalThis.setInterval;
  const prevClearInterval = globalThis.clearInterval;
  const prevWin = globalThis.window;
  const prevNav = globalThis.navigator;
  const prevChrome = globalThis.chrome;
  const prevMR = globalThis.MediaRecorder;
  const prevFR = globalThis.FileReader;
  const prevDateNow = Date.now;

  const timers = [];
  const intervals = [];
  let fakeNow = 100_000;
  let gumDenied = false;
  let popupCreates = 0;
  let runtimeMsgListener = null;
  let windowRemovedListener = null;
  let cancelClick = null;
  let micClick = null;
  let recorderInstance = null;

  Date.now = () => fakeNow;
  globalThis.setTimeout = (fn, ms) => {
    const h = { fn, ms, cleared: false };
    timers.push(h);
    return h;
  };
  globalThis.clearTimeout = (h) => {
    if (h) h.cleared = true;
  };
  globalThis.setInterval = (fn, ms) => {
    const h = { fn, ms, cleared: false };
    intervals.push(h);
    return h;
  };
  globalThis.clearInterval = (h) => {
    if (h) h.cleared = true;
  };
  globalThis.window = {};
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      platform: "Linux",
      mediaDevices: {
        getUserMedia: async () => {
          if (gumDenied) {
            const err = new Error("Permission dismissed");
            err.name = "NotAllowedError";
            throw err;
          }
          return { getTracks: () => [{ stop() {} }] };
        },
      },
    },
  });
  globalThis.FileReader = class {
    readAsDataURL() {
      this.result = "data:audio/webm;base64," + "A".repeat(800);
      Promise.resolve().then(() => this.onloadend());
    }
  };
  globalThis.MediaRecorder = class {
    static isTypeSupported() {
      return true;
    }
    constructor() {
      this.state = "inactive";
      this.mimeType = "audio/webm";
      recorderInstance = this;
    }
    start() {
      this.state = "recording";
    }
    stop() {
      this.state = "inactive";
    }
  };
  globalThis.chrome = {
    runtime: {
      id: "ext-voice-1",
      getURL: (p) => `chrome-extension://ext-voice-1/${p}`,
      onMessage: { addListener: (fn) => (runtimeMsgListener = fn) },
    },
    windows: {
      create: async () => {
        popupCreates += 1;
        return { id: 900 + popupCreates };
      },
      onRemoved: { addListener: (fn) => (windowRemovedListener = fn) },
    },
  };

  try {
    const fakeEl = (extra = {}) => ({
      classList: { toggle() {}, add() {}, remove() {} },
      setAttribute() {},
      removeAttribute() {},
      addEventListener() {},
      title: "",
      textContent: "",
      children: [],
      ...extra,
    });
    const sent = [];
    const els = {
      micBtn: fakeEl({ addEventListener: (ev, fn) => ev === "click" && (micClick = fn) }),
      voiceBar: fakeEl(),
      voiceBarLabel: fakeEl(),
      voiceCancelBtn: fakeEl({ addEventListener: (ev, fn) => ev === "click" && (cancelClick = fn) }),
      voiceDoneBtn: fakeEl(),
      turnState: fakeEl(),
      promptInput: fakeEl({ value: "Draft prompt", focus() {} }),
      voiceEq: fakeEl(),
    };
    const vc = createVoiceController({
      els,
      sendToBg: (m) => sent.push(m),
      autoGrowTextarea: () => {},
      showTransientNotice: () => {},
      appendMessage: () => {},
      onSubmitPrompt: () => {},
      getIsTurnRunning: () => false,
    });
    vc.bindEvents();

    // 1. Live partial updates promptInput; clicking Cancel restores original voiceBaseText!
    await vc.startVoiceInput();
    assert.equal(vc.isListening(), true);
    vc.handleVoiceTranscript({ type: "voice_transcript", partial: true, ok: true, text: "dictated words" });
    assert.equal(els.promptInput.value, "Draft prompt dictated words");

    // 2. Partial in-flight watchdog (8s): if a partial reply is dropped, 8s watchdog clears partialInFlight!
    const partialInterval = intervals.find((i) => i.ms === 1600);
    assert.ok(partialInterval, "partial interval registered");
    recorderInstance.ondataavailable({ data: new Blob([new Uint8Array(600).fill(65)], { type: "audio/webm" }) });
    await partialInterval.fn();
    assert.equal(sent.filter((m) => m.type === "voice_transcribe" && m.partial).length, 1);

    // Another audio chunk arrives while first partial reply is still missing -> blocked while partialInFlight=true
    recorderInstance.ondataavailable({ data: new Blob([new Uint8Array(600).fill(66)], { type: "audio/webm" }) });
    await partialInterval.fn();
    assert.equal(sent.filter((m) => m.type === "voice_transcribe" && m.partial).length, 1);

    // Fire the 8000ms partial watchdog -> unlocks partialInFlight so next partial goes through!
    const partialWatchdog = timers.find((t) => t.ms === 8000 && !t.cleared);
    assert.ok(partialWatchdog, "8s partialInFlight watchdog must be armed");
    partialWatchdog.fn();
    await partialInterval.fn();
    assert.equal(sent.filter((m) => m.type === "voice_transcribe" && m.partial).length, 2);

    // Now click Cancel -> restores voiceBaseText ("Draft prompt")!
    cancelClick();
    assert.equal(vc.isListening(), false);
    assert.equal(els.promptInput.value, "Draft prompt");

    // 3. Popup reset on window close AND on retry after 3s + strict mic-permission sender URL check!
    gumDenied = true;
    await vc.startVoiceInput();
    await Promise.resolve();
    assert.equal(popupCreates, 1);

    // Untrusted page or spoofed URL sending mic_permission_granted MUST be ignored!
    gumDenied = false;
    runtimeMsgListener({ type: "mic_permission_granted" }, { id: "ext-voice-1", url: "https://evil.example/page" });
    runtimeMsgListener(
      { type: "mic_permission_granted" },
      { id: "ext-voice-1", url: "chrome-extension://ext-voice-1/mic-permission.html.evil" }
    );
    await Promise.resolve();
    assert.equal(vc.isListening(), false, "untrusted sender must not trigger voice start");

    // Closing the popup window resets popupOpenedThisAttempt immediately!
    gumDenied = true;
    windowRemovedListener(901);
    micClick();
    await Promise.resolve();
    assert.equal(popupCreates, 2, "closing mic-permission popup resets popupOpenedThisAttempt");

    // Retry within <3s does NOT reopen; retry after >=3s DOES reset and open!
    micClick();
    await Promise.resolve();
    assert.equal(popupCreates, 2);
    fakeNow += 3001;
    micClick();
    await Promise.resolve();
    assert.equal(popupCreates, 3, "retry after 3s resets popupOpenedThisAttempt");

    // Trusted mic-permission.html sender starts listening!
    gumDenied = false;
    runtimeMsgListener(
      { type: "mic_permission_granted" },
      { id: "ext-voice-1", url: "chrome-extension://ext-voice-1/mic-permission.html" }
    );
    await Promise.resolve();
    assert.equal(vc.isListening(), true, "trusted mic-permission.html sender resumes voice input");
    vc.handlePageHide();
  } finally {
    Date.now = prevDateNow;
    globalThis.setTimeout = prevSetTimeout;
    globalThis.clearTimeout = prevClearTimeout;
    globalThis.setInterval = prevSetInterval;
    globalThis.clearInterval = prevClearInterval;
    globalThis.window = prevWin;
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: prevNav });
    globalThis.chrome = prevChrome;
    globalThis.MediaRecorder = prevMR;
    globalThis.FileReader = prevFR;
  }
});

test("Wave 1.7d: sidepanel.js & background.js wire foreign-turn cancel guard, approval safety, voice disconnect reset, tabId on detach, and onMessage sender tab validation", () => {
  const spTurnEventsSrc = readFileSync(new URL("../extension/ui/sidepanel/turn_events.js", import.meta.url), "utf8");
  assert.match(spTurnEventsSrc, /Another tab is currently running a turn/);
  assert.match(spTurnEventsSrc, /if \(cancelTurn && !st\.otherTabTurnRunning && !st\.backgroundTurnName\)\s*\{\s*clearApprovalCardsForChat\(/);
  assert.match(spTurnEventsSrc, /voice\.isListening\(\) \|\|\s*voice\.isTranscribing\(\)/);

  const bgSrc = readFileSync(new URL("../extension/background.js", import.meta.url), "utf8");
  const stateSyncSrc = readFileSync(new URL("../extension/lib/hub_events/state_sync_events.js", import.meta.url), "utf8");
  assert.match(bgSrc, /!state\.overlayTabs\?\.has\(senderTabId\)/);
  assert.match(bgSrc, /!state\.workflowRecordedTabs\?\.has\(senderTabId\)/);
  assert.match(bgSrc, /sanitizeWorkflowStep\(msg\.step\)/);
  assert.match(stateSyncSrc, /state\.pendingLoadSessionKeys\?\.get\(msg\.chat\.id\)/);
  assert.match(bgSrc, /tabId:\s*targetTab\.id/);
});
