// Wave 2 Entry, Hotkeys, Context Menus, Tab-Group Status Prefixes & Bridge Handler tests.
// Pure Node ESM tests (no browser required).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { ExtensionPolicy } from "../extension/lib/policy.js";
import {
  readPageSelectionInPage,
  startElementPickerInPage,
  startRegionSelectInPage,
} from "../extension/lib/page_picker.js";
import { registerSidepanelBridge } from "../extension/lib/sidepanel_bridge.js";
import { createSwState } from "../extension/lib/sw_state.js";
import {
  CONTEXT_MENU_ITEMS,
  buildContextMenuPrefill,
  handleContextMenuClick,
  renameActiveSessionGroup,
  toggleSidepanelForTab,
} from "../extension/lib/tab_manager.js";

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

function makeSpyStorage(initial = {}) {
  const data = structuredClone(initial);
  return {
    data,
    get: async (keys) => {
      const out = {};
      for (const k of Array.isArray(keys) ? keys : [keys]) {
        if (k in data) out[k] = structuredClone(data[k]);
      }
      return out;
    },
    set: async (obj) => {
      for (const [k, v] of Object.entries(obj)) {
        data[k] = structuredClone(v);
      }
    },
  };
}

function makePort(tabId = null, { throwOnPost = false } = {}) {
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
      if (throwOnPost) throw new Error("Attempting to use a disconnected port object");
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
// 1. manifest.json permissions, commands, and strict CSP contracts
// ---------------------------------------------------------------------------

test("Wave 2.1: manifest.json registers contextMenus, favicon, global commands, no activeTab, and strict CSP", () => {
  const manifest = JSON.parse(readFileSync(new URL("../extension/manifest.json", import.meta.url), "utf8"));
  assert.equal(manifest.manifest_version, 3);
  assert.ok(manifest.permissions.includes("contextMenus"));
  assert.ok(manifest.permissions.includes("favicon"));
  assert.equal(manifest.permissions.includes("activeTab"), false, "must never request redundant activeTab");

  assert.deepEqual(manifest.commands?.["toggle-side-panel"], {
    suggested_key: { default: "Ctrl+Shift+E", mac: "Command+Shift+E" },
    description: "Toggle Antigravity Side Panel",
  });
  assert.deepEqual(manifest.commands?.["stop-antigravity"], {
    description: "Stop active Antigravity turn",
  });

  const csp = manifest.content_security_policy?.extension_pages || "";
  assert.ok(csp.includes("default-src 'self'"));
  assert.ok(csp.includes("script-src 'self'"));
  assert.ok(csp.includes("object-src 'none'"));
  assert.ok(csp.includes("ws://127.0.0.1:*"));
  assert.equal(csp.includes("localhost"), false);
});

// ---------------------------------------------------------------------------
// 2. Toggle-close Side Panel (open vs already open vs dead port)
// ---------------------------------------------------------------------------

test("Wave 2.2: toggleSidepanelForTab opens synchronously when closed, closes via port when open, and isolates tabs", async () => {
  const sidePanelOps = [];
  const local = makeSpyStorage();
  const session = makeSpyStorage();
  const tab42 = { id: 42, windowId: 1, groupId: -1, active: true, pinned: false, url: "https://example.com/", title: "Ex" };
  const tab99 = { id: 99, windowId: 1, groupId: -1, active: false, pinned: false, url: "https://other.example/", title: "Other" };

  await withChrome(
    {
      storage: { local, session },
      sidePanel: {
        setOptions: async (opts) => sidePanelOps.push(["setOptions", opts]),
        open: async (opts) => sidePanelOps.push(["open", opts]),
      },
      tabs: {
        get: async (id) => (id === 42 ? { ...tab42 } : { ...tab99 }),
        query: async () => [tab42, tab99],
        group: async () => 501,
      },
      tabGroups: {
        get: async (id) => ({ id, windowId: 1, title: "Antigravity", color: "blue" }),
        query: async () => [],
        update: async () => {},
      },
    },
    async () => {
      const state = createSwState();
      state.bootstrapDone = true;
      const policy = new ExtensionPolicy();

      // 1. Closed panel on tab 42 (while tab 99 has an open port): opens tab 42 synchronously, never closes tab 99!
      const port99 = makePort(99);
      state.sidepanelPorts.add(port99);
      state.portTabIds.set(port99, 99);

      const openRes = toggleSidepanelForTab(state, policy, tab42);
      assert.equal(sidePanelOps[0][0], "setOptions");
      assert.equal(sidePanelOps[0][1].tabId, 42);
      assert.equal(sidePanelOps[1][0], "open");
      assert.equal(sidePanelOps[1][1].tabId, 42);
      assert.equal(port99.posted.length, 0);
      await openRes;

      // 2. Now tab 42 has an open Side Panel port: toggling sends close_side_panel and does NOT call open()!
      sidePanelOps.length = 0;
      const port42 = makePort(42);
      state.sidepanelPorts.add(port42);
      state.portTabIds.set(port42, 42);

      const closeRes = toggleSidepanelForTab(state, policy, tab42);
      assert.deepEqual(closeRes, { action: "closed", tabId: 42 });
      assert.deepEqual(port42.posted, [{ type: "close_side_panel", tabId: 42 }]);
      assert.equal(sidePanelOps.length, 0, "must not call sidePanel.open when closing");

      // 3. Stale/dead port throws on postMessage -> dropped and falls back to synchronous open!
      state.sidepanelPorts.delete(port42);
      state.portTabIds.delete(port42);
      const deadPort = makePort(42, { throwOnPost: true });
      state.sidepanelPorts.add(deadPort);
      state.portTabIds.set(deadPort, 42);

      const reopenRes = toggleSidepanelForTab(state, policy, tab42);
      assert.equal(state.sidepanelPorts.has(deadPort), false);
      assert.equal(state.portTabIds.has(deadPort), false);
      assert.equal(sidePanelOps[0][0], "setOptions");
      assert.equal(sidePanelOps[1][0], "open");
      await reopenRes;
    }
  );
});

// ---------------------------------------------------------------------------
// 3. Right-Click Context Menus (open port vs closed panel init_state prefill)
// ---------------------------------------------------------------------------

test("Wave 2.3: context menu prefills deliver immediately to open panel or queue into init_state once on closed panel", async () => {
  // Verify menu registry contains exact expected root + 7 actions
  const ids = CONTEXT_MENU_ITEMS.map((i) => i.id);
  assert.deepEqual(ids, [
    "agy_root",
    "agy_ask_selection",
    "agy_summarize_selection",
    "agy_explain_selection",
    "agy_rewrite_selection",
    "agy_analyze_image",
    "agy_ask_link",
    "agy_ask_page",
  ]);

  // Verify autoSubmit flags & bounded truncation
  const hugeSel = "x".repeat(8000);
  const sumPayload = buildContextMenuPrefill(
    { menuItemId: "agy_summarize_selection", selectionText: hugeSel },
    { id: 10, url: "https://docs.example.com/a", title: "Spec" }
  );
  assert.equal(sumPayload.autoSubmit, true);
  assert.equal(sumPayload.source, "agy_summarize_selection");
  assert.ok(sumPayload.prompt.length <= 4100, "selection text must be bounded");
  assert.ok(sumPayload.displayPrompt.length <= 260);

  const askPayload = buildContextMenuPrefill(
    { menuItemId: "agy_ask_selection", selectionText: "hello world" },
    { id: 10, url: "https://docs.example.com/a", title: "Spec" }
  );
  assert.equal(askPayload.autoSubmit, false);

  const imgPayload = buildContextMenuPrefill(
    { menuItemId: "agy_analyze_image", srcUrl: "https://cdn.example.com/chart.png" },
    { id: 10, url: "https://docs.example.com/a", title: "Spec" }
  );
  assert.equal(imgPayload.autoSubmit, true);
  assert.ok(imgPayload.prompt.includes("https://cdn.example.com/chart.png"));

  const linkPayload = buildContextMenuPrefill(
    { menuItemId: "agy_ask_link", linkUrl: "https://api.example.com/v2" },
    { id: 10, url: "https://docs.example.com/a", title: "Spec" }
  );
  assert.equal(linkPayload.autoSubmit, false);
  assert.ok(linkPayload.prompt.includes("https://api.example.com/v2"));

  const pagePayload = buildContextMenuPrefill(
    { menuItemId: "agy_ask_page" },
    { id: 10, url: "https://docs.example.com/a", title: "Spec" }
  );
  assert.equal(pagePayload.autoSubmit, false);
  assert.ok(pagePayload.prompt.includes("Spec"));

  const connectListeners = [];
  const sidePanelOps = [];
  const local = makeSpyStorage();
  const session = makeSpyStorage();
  const tab10 = { id: 10, windowId: 1, groupId: -1, active: true, pinned: false, url: "https://docs.example.com/a", title: "Spec" };
  const tab20 = { id: 20, windowId: 1, groupId: -1, active: false, pinned: false, url: "https://blog.example.com/b", title: "Blog" };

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
        get: async (id) => (id === 10 ? { ...tab10 } : { ...tab20 }),
        query: async () => [tab10, tab20],
        group: async () => 601,
      },
      tabGroups: {
        get: async (id) => ({ id, windowId: 1, title: "Antigravity", color: "cyan" }),
        query: async () => [],
        update: async () => {},
      },
    },
    async () => {
      const state = createSwState();
      state.bootstrapDone = true;
      const policy = new ExtensionPolicy();
      const hub = { authenticated: true, sent: [], send: (m) => (hub.sent.push(m), true) };

      registerSidepanelBridge(
        { state, policy, cdp: { attachedTabs: new Set() }, hub },
        { performEmergencyStopCleanup: async () => {} }
      );

      // Case A: Closed Side Panel on tab 10 -> queues pendingContextPrefills + opens panel synchronously
      const closedRes = handleContextMenuClick(
        state,
        policy,
        { menuItemId: "agy_explain_selection", selectionText: "MV3 service worker" },
        tab10
      );
      assert.equal(closedRes.delivered, "pending");
      assert.equal(state.pendingContextPrefills.has(10), true);
      assert.equal(sidePanelOps.some(([op, o]) => op === "open" && o.tabId === 10), true);

      // Panel opens and connects -> init_state delivers contextPrefill and consumes it!
      const port10 = makePort(10);
      for (const fn of connectListeners) fn(port10);
      await tick(25);

      const init10 = port10.posted.find((m) => m.type === "init_state");
      assert.ok(init10?.contextPrefill, "init_state must carry queued contextPrefill");
      assert.equal(init10.contextPrefill.source, "agy_explain_selection");
      assert.equal(init10.contextPrefill.autoSubmit, true);
      assert.ok(init10.contextPrefill.prompt.includes("MV3 service worker"));
      assert.equal(state.pendingContextPrefills.has(10), false, "prefill must be deleted after delivery");

      // Case B: Already-open Side Panel on tab 10 -> posts context_menu_prefill directly, no sidePanel.open!
      sidePanelOps.length = 0;
      port10.posted.length = 0;
      const openRes = handleContextMenuClick(
        state,
        policy,
        { menuItemId: "agy_rewrite_selection", selectionText: "rough draft sentence" },
        tab10
      );
      assert.equal(openRes.delivered, "port");
      assert.equal(sidePanelOps.length, 0);
      assert.equal(state.pendingContextPrefills.has(10), false);
      assert.equal(port10.posted.length, 1);
      assert.equal(port10.posted[0].type, "context_menu_prefill");
      assert.equal(port10.posted[0].autoSubmit, false);
      assert.equal(port10.posted[0].source, "agy_rewrite_selection");
      assert.ok(port10.posted[0].prompt.includes("rough draft sentence"));
    }
  );
});

// ---------------------------------------------------------------------------
// 4. Tab-Group Live Status Prefixes (⌛ / 🔔 / ✓ / idle)
// ---------------------------------------------------------------------------

test("Wave 2.4: renameActiveSessionGroup applies and strips ⌛ / 🔔 / ✓ prefixes while protecting unowned groups", async () => {
  const groupTitles = new Map([
    [701, "Pricing audit"],
    [702, "User Custom Group"],
  ]);

  await withChrome(
    {
      storage: { session: makeSpyStorage() },
      tabGroups: {
        update: async (gid, patch) => {
          groupTitles.set(gid, patch.title);
        },
      },
    },
    async () => {
      const state = createSwState();
      state.ownedGroupIds.add(701); // 702 is NOT owned!
      state.sessionGroups.set("sess_a", {
        groupId: 701,
        windowId: 1,
        groupsByWindow: { 1: 701 },
        title: "Pricing audit",
        baseTitle: "Pricing audit",
        color: "blue",
        hex: "#3b82f6",
        done: false,
      });
      state.sessionGroups.set("sess_user", {
        groupId: 702,
        windowId: 1,
        groupsByWindow: { 1: 702 },
        title: "User Custom Group",
        baseTitle: "User Custom Group",
        color: "purple",
        hex: "#8b5cf6",
        done: false,
      });

      await renameActiveSessionGroup(state, null, { status: "working", sessionKey: "sess_a" });
      assert.equal(groupTitles.get(701), "⌛ Pricing audit");
      assert.equal(state.sessionGroups.get("sess_a").done, false);

      await renameActiveSessionGroup(state, null, { status: "approval", sessionKey: "sess_a" });
      assert.equal(groupTitles.get(701), "🔔 Pricing audit");
      assert.equal(state.sessionGroups.get("sess_a").done, false);

      await renameActiveSessionGroup(state, null, { status: "working", sessionKey: "sess_a" });
      assert.equal(groupTitles.get(701), "⌛ Pricing audit");

      await renameActiveSessionGroup(state, null, { done: true, sessionKey: "sess_a" });
      assert.equal(groupTitles.get(701), "✓ Pricing audit");
      assert.equal(state.sessionGroups.get("sess_a").done, true);

      await renameActiveSessionGroup(state, null, { status: "idle", done: false, sessionKey: "sess_a" });
      assert.equal(groupTitles.get(701), "Pricing audit");
      assert.equal(state.sessionGroups.get("sess_a").done, false);

      // Even if title already starts with a status prefix and baseTitle was cleared, cleanBase strips it!
      state.sessionGroups.get("sess_a").baseTitle = "";
      state.sessionGroups.get("sess_a").title = "🔔 Pricing audit";
      await renameActiveSessionGroup(state, null, { status: "done", sessionKey: "sess_a" });
      assert.equal(groupTitles.get(701), "✓ Pricing audit");

      // Unowned group is NEVER renamed!
      await renameActiveSessionGroup(state, null, { status: "working", sessionKey: "sess_user" });
      assert.equal(groupTitles.get(702), "User Custom Group");
    }
  );
});

// ---------------------------------------------------------------------------
// 5. Bridge Handlers: get_mention_candidates, read_tab_selection, pick_page_element,
//    pick_page_region, and chat_send attached_files/mentioned_tabs forwarding
// ---------------------------------------------------------------------------

test("Wave 2.5: get_mention_candidates filters denied/internal tabs and caps at 25", async () => {
  const connectListeners = [];
  const local = makeSpyStorage();
  const session = makeSpyStorage();

  const fakeTabs = [
    { id: 1, windowId: 1, active: true, url: "https://www.github.com/org/repo", title: "GitHub Repo" },
    { id: 2, windowId: 1, active: false, url: "chrome://settings", title: "Settings" },
    { id: 3, windowId: 1, active: false, url: "https://my.1password.com/vault", title: "1Password" },
    { id: 4, windowId: 1, active: false, url: "http://169.254.169.254/latest/meta-data/", title: "IMDS" },
    { id: 5, windowId: 1, active: false, url: "file:///etc/passwd", title: "Passwd" },
    { id: 6, windowId: 1, active: false, url: "https://secret.corp.internal/admin", title: "Denied Custom" },
  ];
  for (let i = 10; i < 45; i++) {
    fakeTabs.push({ id: i, windowId: 2, active: false, url: `https://page${i}.example.com/`, title: `Page ${i}` });
  }

  await withChrome(
    {
      runtime: {
        id: "test-ext-id",
        getURL: (p) => `chrome-extension://test-ext-id/${p}`,
        onConnect: { addListener: (fn) => connectListeners.push(fn) },
      },
      storage: { local, session },
      tabs: {
        get: async (id) => fakeTabs.find((t) => t.id === id) || null,
        query: async () => [...fakeTabs],
      },
    },
    async () => {
      const state = createSwState();
      state.bootstrapDone = true;
      const policy = new ExtensionPolicy();
      policy.setDeniedDomains(["secret.corp.internal"]);
      const hub = { authenticated: true, sent: [], send: () => true };

      registerSidepanelBridge(
        { state, policy, cdp: { attachedTabs: new Set() }, hub },
        { performEmergencyStopCleanup: async () => {} }
      );

      const port = makePort(1);
      for (const fn of connectListeners) fn(port);
      await tick(20);
      port.posted.length = 0;

      await port.emit({ type: "get_mention_candidates" });
      const res = port.posted.find((m) => m.type === "mention_candidates");
      assert.ok(res);
      assert.equal(res.activeTabId, 1);
      assert.equal(res.tabs.length, 25, "must cap at 25 tabs");
      assert.equal(res.tabs[0].id, 1);
      assert.equal(res.tabs[0].host, "github.com");
      assert.equal(res.tabs[0].active, true);
      for (const t of res.tabs) {
        assert.equal(t.url.includes("1password"), false);
        assert.equal(t.url.includes("169.254.169.254"), false);
        assert.equal(t.url.includes("secret.corp.internal"), false);
        assert.equal(t.url.startsWith("chrome://"), false);
        assert.equal(t.url.startsWith("file://"), false);
      }
    }
  );
});

test("Wave 2.6: read_tab_selection, pick_page_element, and pick_page_region enforce policy and use expected capture paths", async () => {
  const connectListeners = [];
  const local = makeSpyStorage();
  const session = makeSpyStorage();
  const fakeTabs = new Map([
    [11, { id: 11, windowId: 3, active: true, url: "https://docs.google.com/document/d/1", title: "Launch Doc" }],
    [12, { id: 12, windowId: 3, active: true, url: "https://vault.1password.com/home", title: "Vault" }],
  ]);

  let nextScriptResult = { ok: true, text: "Selected paragraph", isGoogleDocs: true };
  const scriptCalls = [];
  let visibleCaptureCalls = 0;
  const zoomCalls = [];

  await withChrome(
    {
      runtime: {
        id: "test-ext-id",
        getURL: (p) => `chrome-extension://test-ext-id/${p}`,
        onConnect: { addListener: (fn) => connectListeners.push(fn) },
      },
      storage: { local, session },
      scripting: {
        executeScript: async (opts) => {
          scriptCalls.push(opts);
          return [{ result: nextScriptResult }];
        },
      },
      tabs: {
        get: async (id) => ({ ...fakeTabs.get(id) }),
        query: async () => [...fakeTabs.values()],
        captureVisibleTab: async () => {
          visibleCaptureCalls += 1;
          return "data:image/jpeg;base64,VklTSUJMRV9QTkc=";
        },
      },
    },
    async () => {
      const state = createSwState();
      state.bootstrapDone = true;
      const policy = new ExtensionPolicy();
      const cdp = {
        attachedTabs: new Set(),
        captureZoomScreenshot: async (tabId, opts) => {
          zoomCalls.push({ tabId, opts });
          return { image_base64: "Q1JPUFBFRF9SRUdJT04=", mime_type: "image/jpeg" };
        },
        captureScreenshot: async () => ({ image_base64: "RkFMTEJBQ0s=", mime_type: "image/jpeg" }),
      };
      const hub = { authenticated: true, sent: [], send: () => true };

      registerSidepanelBridge(
        { state, policy, cdp, hub },
        { performEmergencyStopCleanup: async () => {} }
      );

      const portOk = makePort(11);
      const portDenied = makePort(12);
      for (const fn of connectListeners) {
        fn(portOk);
        fn(portDenied);
      }
      await tick(20);
      portOk.posted.length = 0;
      portDenied.posted.length = 0;

      // 1. read_tab_selection on allowed tab
      await portOk.emit({ type: "read_tab_selection" });
      assert.equal(scriptCalls.at(-1).func, readPageSelectionInPage);
      assert.equal(scriptCalls.at(-1).world, "ISOLATED");
      const selOk = portOk.posted.find((m) => m.type === "tab_selection_result");
      assert.equal(selOk.ok, true);
      assert.equal(selOk.text, "Selected paragraph");
      assert.equal(selOk.isGoogleDocs, true);
      assert.equal(selOk.title, "Launch Doc");

      // 2. read_tab_selection on denied domain -> blocked before executeScript!
      const callsBeforeDenied = scriptCalls.length;
      await portDenied.emit({ type: "read_tab_selection" });
      assert.equal(scriptCalls.length, callsBeforeDenied);
      const selDenied = portDenied.posted.find((m) => m.type === "tab_selection_result");
      assert.equal(selDenied.ok, false);

      // 3. pick_page_element on allowed tab
      portOk.posted.length = 0;
      nextScriptResult = {
        ok: true,
        selector: "#submit-btn",
        tagName: "button",
        role: "button",
        label: "Publish",
        text: "Publish",
        box: { x: 10, y: 20, width: 100, height: 40 },
      };
      await portOk.emit({ type: "pick_page_element" });
      assert.equal(scriptCalls.at(-1).func, startElementPickerInPage);
      const picked = portOk.posted.find((m) => m.type === "page_element_picked");
      assert.equal(picked.ok, true);
      assert.equal(picked.selector, "#submit-btn");
      assert.equal(picked.image_base64, "VklTSUJMRV9QTkc=");
      assert.equal(picked.host, "docs.google.com");
      assert.equal(picked.tabTitle, "Launch Doc");

      // 4. pick_page_region with dragged box -> uses cdp.captureZoomScreenshot
      portOk.posted.length = 0;
      nextScriptResult = { ok: true, fullView: false, box: { x: 40, y: 60, width: 200, height: 120 } };
      await portOk.emit({ type: "pick_page_region" });
      assert.equal(scriptCalls.at(-1).func, startRegionSelectInPage);
      assert.equal(zoomCalls.length, 1);
      assert.deepEqual(zoomCalls[0], {
        tabId: 11,
        opts: { x0: 40, y0: 60, x1: 240, y1: 180, coordinateSpace: "css_pixels", scale: 1.5 },
      });
      const regionShot = portOk.posted.find((m) => m.type === "tab_screenshot_attached");
      assert.equal(regionShot.ok, true);
      assert.equal(regionShot.image_base64, "Q1JPUFBFRF9SRUdJT04=");
      assert.equal(regionShot.title, "Selected region");

      // 5. pick_page_region with fullView click -> uses captureVisibleTab (zero extra CDP zoom calls!)
      portOk.posted.length = 0;
      const visibleBefore = visibleCaptureCalls;
      nextScriptResult = { ok: true, fullView: true, box: { x: 0, y: 0, width: 1280, height: 800 } };
      await portOk.emit({ type: "pick_page_region" });
      assert.equal(zoomCalls.length, 1, "fullView must not call CDP zoom screenshot");
      assert.equal(visibleCaptureCalls, visibleBefore + 1);
      const fullShot = portOk.posted.find((m) => m.type === "tab_screenshot_attached");
      assert.equal(fullShot.ok, true);
      assert.equal(fullShot.image_base64, "VklTSUJMRV9QTkc=");
    }
  );
});

test("Wave 2.7: chat_send forwards bounded attached_files and policy-filtered mentioned_tabs to Hub", async () => {
  const connectListeners = [];
  const local = makeSpyStorage();
  const session = makeSpyStorage();
  const tab1 = { id: 1, windowId: 1, active: true, url: "https://example.com/work", title: "Work" };

  await withChrome(
    {
      runtime: {
        id: "test-ext-id",
        getURL: (p) => `chrome-extension://test-ext-id/${p}`,
        onConnect: { addListener: (fn) => connectListeners.push(fn) },
      },
      storage: { local, session },
      tabs: {
        get: async () => ({ ...tab1 }),
        query: async () => [tab1],
      },
    },
    async () => {
      const state = createSwState();
      state.bootstrapDone = true;
      const policy = new ExtensionPolicy();
      const hub = {
        authenticated: true,
        sent: [],
        send(m) {
          this.sent.push(m);
          return true;
        },
      };

      registerSidepanelBridge(
        { state, policy, cdp: { attachedTabs: new Set() }, hub },
        { performEmergencyStopCleanup: async () => {} }
      );

      const port = makePort(1);
      for (const fn of connectListeners) fn(port);
      await tick(20);
      hub.sent.length = 0;

      const bigText = "A".repeat(130 * 1024);
      await port.emit({
        type: "chat_send",
        prompt: "Compare @tab2 with attached logs",
        displayPrompt: "Compare @tab2 with attached logs",
        new_conversation: true,
        attached_files: [
          { name: "../../notes.md", mime_type: "text/markdown", text: bigText },
          { name: "data.csv", mime_type: "text/csv", text: "a,b\n1,2" },
          { name: "f3.txt", mime_type: "text/plain", text: "3" },
          { name: "f4.txt", mime_type: "text/plain", text: "4" },
          { name: "f5-dropped.txt", mime_type: "text/plain", text: "5" },
        ],
        mentioned_tabs: [
          { id: 2, title: "Docs", url: "https://docs.example.com/api" },
          { id: 3, title: "Vault", url: "https://my.1password.com/vault" }, // denied -> filtered!
          { id: 2, title: "Dup", url: "https://docs.example.com/api" }, // dup -> deduped!
          { id: 4, title: "T4", url: "https://t4.example.com" },
          { id: 5, title: "T5", url: "https://t5.example.com" },
          { id: 6, title: "T6", url: "https://t6.example.com" },
          { id: 7, title: "T7", url: "https://t7.example.com" },
          { id: 8, title: "T8", url: "https://t8.example.com" },
          { id: 9, title: "T9-dropped", url: "https://t9.example.com" },
        ],
      });

      const sent = hub.sent.find((m) => m.type === "chat_send");
      assert.ok(sent);
      assert.equal(sent.attached_files.length, 4, "max 4 attached files");
      assert.equal(sent.attached_files[0].text.length, 120 * 1024, "each file capped at 120 KB");
      assert.equal(sent.attached_files[0].name.includes("/"), false);

      assert.equal(sent.mentioned_tabs.length, 6, "max 6 mentioned tabs");
      assert.equal(
        sent.mentioned_tabs.some((t) => t.url.includes("1password")),
        false,
        "denied domain must never be forwarded in mentioned_tabs"
      );
      assert.deepEqual(
        sent.mentioned_tabs.map((t) => t.id),
        [2, 4, 5, 6, 7, 8]
      );
    }
  );
});

// ---------------------------------------------------------------------------
// 6. background.js Wave 2 wiring check
// ---------------------------------------------------------------------------

test("Wave 2.8: background.js wires global hotkeys, context menus, group status prefixes, and favicon/audio hooks", () => {
  const bgSrc = readFileSync(new URL("../extension/background.js", import.meta.url), "utf8");
  const lifeSrc = readFileSync(new URL("../extension/lib/sw_lifecycle.js", import.meta.url), "utf8");
  const turnSrc = readFileSync(new URL("../extension/lib/hub_events/turn_lifecycle.js", import.meta.url), "utf8");
  const approvalsSrc = readFileSync(new URL("../extension/lib/hub_events/approvals.js", import.meta.url), "utf8");
  assert.match(bgSrc, /chrome\.action\?\.onClicked\?\.addListener\(\(tab\)\s*=>\s*\{\s*toggleSidepanelForTab\(tab\);/);
  assert.match(bgSrc, /chrome\.commands\?\.onCommand\?\.addListener/);
  assert.match(bgSrc, /command === "toggle-side-panel"/);
  assert.match(bgSrc, /command === "stop-antigravity"/);
  assert.match(bgSrc, /chrome\.contextMenus\?\.onClicked\?\.addListener/);
  assert.match(bgSrc, /registerContextMenus\(\)/);
  assert.match(turnSrc, /status:\s*"working"/);
  assert.match(approvalsSrc, /status:\s*"approval"/);
  assert.match(lifeSrc, /setTabFaviconStatus\(/);
  assert.match(lifeSrc, /updateTabFaviconBadgeInPage/);
});
