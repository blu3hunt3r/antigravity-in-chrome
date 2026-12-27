// V3 Extension Integration Tests:
// 1. Live Native Bridge Cutover (preferNativeBridge + allowNativeFallback) & background.js lifecycle wiring
// 2. Pure DOM XSS-safe renderPageWatchers & renderSemanticMemories (zero innerHTML)
// 3. sidepanel_bridge.js routing for Page Watchers CRUD, Semantic Memory sync, and Human Motion setting
// 4. Full extension/ static security scan & sidepanel.html zero-inline-style/handler + ID contract gate
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { createPageWatcherManager } from "../extension/lib/page_watchers.js";
import { ExtensionPolicy } from "../extension/lib/policy.js";
import { HubSocketClient } from "../extension/lib/protocol.js";
import { registerSidepanelBridge } from "../extension/lib/sidepanel_bridge.js";
import {
  broadcastToSidepanels,
  createSwState,
  hydrateSessionState,
  persistSessionState,
} from "../extension/lib/sw_state.js";
import { renderPageWatchers, renderSemanticMemories } from "../extension/ui/views_renderer.js";

// ---------------------------------------------------------------------------
// Minimal strict fake DOM (throws if innerHTML/outerHTML/insertAdjacentHTML is ever touched!)
// ---------------------------------------------------------------------------

function createStrictTestDom() {
  class FakeClassList {
    constructor() {
      this._set = new Set();
    }
    _sync(str) {
      this._set = new Set(String(str || "").split(/\s+/).filter(Boolean));
    }
    _str() {
      return [...this._set].join(" ");
    }
    add(...cls) {
      for (const c of cls) this._set.add(c);
    }
    remove(...cls) {
      for (const c of cls) this._set.delete(c);
    }
    toggle(c, force) {
      if (force === true) {
        this._set.add(c);
        return true;
      }
      if (force === false) {
        this._set.delete(c);
        return false;
      }
      if (this._set.has(c)) {
        this._set.delete(c);
        return false;
      }
      this._set.add(c);
      return true;
    }
    contains(c) {
      return this._set.has(c);
    }
  }

  class FakeNode {
    constructor(nodeType, text = "") {
      this.nodeType = nodeType;
      this.parentNode = null;
      this.parentElement = null;
      this._text = text;
    }
    get textContent() {
      return this._text;
    }
    set textContent(v) {
      this._text = String(v ?? "");
    }
    remove() {
      if (this.parentNode) {
        const idx = this.parentNode.childNodes.indexOf(this);
        if (idx >= 0) this.parentNode.childNodes.splice(idx, 1);
        this.parentNode = null;
        this.parentElement = null;
      }
    }
  }

  class FakeElement extends FakeNode {
    constructor(tagName) {
      super(1);
      this.tagName = String(tagName).toUpperCase();
      this.childNodes = [];
      this.attributes = new Map();
      this.dataset = {};
      this.style = {
        setProperty(k, v) {
          this[k] = v;
        },
      };
      this.listeners = new Map();
      this.classList = new FakeClassList();
      this.id = "";
      this.value = "";
      this.title = "";
      this.type = "";
      this.disabled = false;
      this.checked = false;
    }
    get innerHTML() {
      throw new Error("innerHTML access is strictly forbidden");
    }
    set innerHTML(_v) {
      throw new Error("innerHTML assignment is strictly forbidden");
    }
    get outerHTML() {
      throw new Error("outerHTML access is strictly forbidden");
    }
    set outerHTML(_v) {
      throw new Error("outerHTML assignment is strictly forbidden");
    }
    insertAdjacentHTML() {
      throw new Error("insertAdjacentHTML is strictly forbidden");
    }
    get className() {
      return this.classList._str();
    }
    set className(v) {
      this.classList._sync(v);
    }
    get children() {
      return this.childNodes.filter((n) => n.nodeType === 1);
    }
    get textContent() {
      return this.childNodes.map((n) => n.textContent).join("");
    }
    set textContent(v) {
      this.childNodes = [];
      const s = String(v ?? "");
      if (s) {
        const tn = new FakeNode(3, s);
        tn.parentNode = this;
        tn.parentElement = this;
        this.childNodes.push(tn);
      }
    }
    appendChild(child) {
      if (!child) return child;
      child.parentNode = this;
      child.parentElement = this;
      this.childNodes.push(child);
      return child;
    }
    append(...nodes) {
      for (const n of nodes) {
        if (typeof n === "string") {
          this.appendChild(new FakeNode(3, n));
        } else if (n) {
          this.appendChild(n);
        }
      }
    }
    setAttribute(k, v) {
      const val = String(v);
      this.attributes.set(k, val);
      if (k === "id") this.id = val;
      if (k === "class") this.className = val;
      if (k === "title") this.title = val;
    }
    getAttribute(k) {
      return this.attributes.has(k) ? this.attributes.get(k) : null;
    }
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, []);
      this.listeners.get(type).push(fn);
    }
    dispatchEvent(type, ev = {}) {
      const event = {
        type,
        target: this,
        isTrusted: true,
        preventDefault() {},
        stopPropagation() {},
        ...ev,
      };
      for (const fn of this.listeners.get(type) || []) {
        fn(event);
      }
    }
    click() {
      this.dispatchEvent("click");
    }
    querySelectorAll(selector) {
      const out = [];
      const matches = (el) => {
        if (selector.startsWith(".")) return el.classList.contains(selector.slice(1));
        if (selector.startsWith("#")) return el.id === selector.slice(1);
        return el.tagName === selector.toUpperCase();
      };
      const walk = (node) => {
        for (const ch of node.children || []) {
          if (matches(ch)) out.push(ch);
          walk(ch);
        }
      };
      walk(this);
      return out;
    }
    querySelector(selector) {
      return this.querySelectorAll(selector)[0] || null;
    }
  }

  return {
    createElement: (tag) => new FakeElement(tag),
  };
}

// ---------------------------------------------------------------------------
// Test 1: Live Native Bridge Cutover & background.js lifecycle wiring
// ---------------------------------------------------------------------------

test("V3-Ext.1: background.js enables preferNativeBridge when connectNative exists and wires watcherManager + memories_updated + humanMotionEnabled", async () => {
  const bgSrc = readFileSync(new URL("../extension/background.js", import.meta.url), "utf8");

  // 1a. Live Native Bridge Cutover configuration in background.js
  assert.match(
    bgSrc,
    /preferNativeBridge\s*:\s*typeof\s+chrome\s*!==\s*"undefined"\s*&&\s*typeof\s+chrome\.runtime\?\.connectNative\s*===\s*"function"/,
    "background.js must enable preferNativeBridge whenever chrome.runtime.connectNative is available"
  );
  assert.match(bgSrc, /allowNativeFallback\s*:\s*true/, "background.js must enable allowNativeFallback");

  // Behavioral check on HubSocketClient with vs without chrome.runtime.connectNative
  const prevChrome = globalThis.chrome;
  try {
    // With connectNative available (Chrome runtime)
    const nativeConnections = [];
    globalThis.chrome = {
      runtime: {
        connectNative: (hostName) => {
          nativeConnections.push(hostName);
          return {
            onMessage: { addListener() {} },
            onDisconnect: { addListener() {} },
            postMessage() {},
            disconnect() {},
          };
        },
      },
    };
    const chromeHub = new HubSocketClient({
      rolePrefix: "bg",
      preferNativeBridge:
        typeof chrome !== "undefined" && typeof chrome.runtime?.connectNative === "function",
      allowNativeFallback: true,
    });
    assert.equal(chromeHub.preferNativeBridge, true);
    chromeHub.configure("ws://127.0.0.1:18765/ws/extension", "tok_test_1234567890");
    await chromeHub.connect();
    assert.equal(nativeConnections.length, 1, "Chrome runtime with connectNative must connect over Native Bridge");
    assert.equal(chromeHub.transportMode, "native");
    chromeHub.disconnect();

    // Without connectNative (bare Node unit test runtime)
    delete globalThis.chrome;
    const nodeHub = new HubSocketClient({
      rolePrefix: "bg",
      preferNativeBridge:
        typeof chrome !== "undefined" && typeof chrome.runtime?.connectNative === "function",
      allowNativeFallback: true,
    });
    assert.equal(nodeHub.preferNativeBridge, false, "Node runtime without connectNative must stay on WebSocket");
    assert.equal(nodeHub.transportMode, "websocket");
  } finally {
    globalThis.chrome = prevChrome;
  }

  // 1b. background.js + extracted modules lifecycle wiring checks for Page Watchers, Semantic Memory, and Human Motion
  const tabEventsSrc = readFileSync(new URL("../extension/lib/tab_events.js", import.meta.url), "utf8");
  const sessionEventsSrc = readFileSync(new URL("../extension/lib/hub_events/session_events.js", import.meta.url), "utf8");
  const routerSrc = readFileSync(new URL("../extension/lib/hub_events/router.js", import.meta.url), "utf8");
  assert.match(bgSrc, /import\s*\{\s*createPageWatcherManager\s*\}\s*from\s*"\.\/lib\/page_watchers\.js"/);
  assert.match(bgSrc, /import\s*\{[^}]*\binvokeContentRpc\b[^}]*\}\s*from\s*"\.\/lib\/content_rpc\.js"/);
  assert.match(bgSrc, /const\s+watcherManager\s*=\s*createPageWatcherManager\s*\(/);
  assert.match(bgSrc, /watcherManager\.loadWatchers\s*\(/);
  assert.match(tabEventsSrc, /watcherManager\?\.handleTabNavigation\?\.\(/);
  assert.match(tabEventsSrc, /watcherManager\?\.clearTabState\?\.\(/);
  assert.match(bgSrc, /msg\?\.type\s*===\s*"watcher_triggered"/);
  assert.match(bgSrc, /watcherManager\.handleWatcherTriggered\s*\(/);
  assert.match(bgSrc, /const\s+ctx\s*=\s*\{[^}]*\bwatcherManager\b[^}]*\}/);
  assert.match(sessionEventsSrc, /msg\.semantic_memory_enabled/);
  assert.match(sessionEventsSrc, /msg\.semantic_memories/);
  assert.match(routerSrc, /\bmemories_updated\s*:/);
  assert.match(routerSrc, /\bui_error\s*:/);
  assert.match(bgSrc, /"humanMotionEnabled"/);

  // 1c. sw_state.js defaults & session round-trip
  const sessionStore = new Map();
  globalThis.chrome = {
    storage: {
      session: {
        get: async (keys) => {
          const out = {};
          for (const k of keys) out[k] = sessionStore.get(k);
          return out;
        },
        set: async (obj) => {
          for (const [k, v] of Object.entries(obj)) sessionStore.set(k, v);
        },
      },
    },
  };
  try {
    const s1 = createSwState();
    assert.deepEqual(s1.pageWatchers, []);
    assert.equal(s1.semanticMemoryEnabled, true);
    assert.deepEqual(s1.semanticMemories, []);
    assert.notEqual(s1.humanMotionEnabled, false);

    s1.humanMotionEnabled = false;
    s1.semanticMemoryEnabled = false;
    s1.semanticMemories = [{ id: "mem_1", scope: "x.com", summary: "Use concise bullets", category: "preference" }];
    await persistSessionState(s1, { immediate: true });

    const s2 = createSwState();
    await hydrateSessionState(s2);
    assert.equal(s2.humanMotionEnabled, false);
    assert.equal(s2.semanticMemoryEnabled, false);
    assert.equal(s2.semanticMemories.length, 1);
    assert.equal(s2.semanticMemories[0].id, "mem_1");
  } finally {
    globalThis.chrome = prevChrome;
  }
});

// ---------------------------------------------------------------------------
// Test 2: Pure DOM XSS-safe renderPageWatchers & renderSemanticMemories
// ---------------------------------------------------------------------------

test("V3-Ext.2: renderPageWatchers & renderSemanticMemories render safely via textContent (XSS-safe, zero innerHTML) and wire callbacks", () => {
  const prevDoc = globalThis.document;
  const doc = createStrictTestDom();
  globalThis.document = doc;
  try {
    // 2a. renderPageWatchers empty state
    const watchersList = doc.createElement("div");
    renderPageWatchers({ watchersList }, [], {});
    assert.match(watchersList.textContent, /No live page watchers saved yet/);

    // 2b. renderPageWatchers active + paused + XSS payload
    const toggles = [];
    const deletes = [];
    const xssPayload = '<img src=x onerror="alert(1)"><script>evil()</script>';
    renderPageWatchers(
      { watchersList },
      [
        {
          id: "w_1",
          name: `Deploy ${xssPayload}`,
          urlPattern: "*.github.com/pulls",
          kind: "dom_appear",
          selector: ".merge-ready",
          action: "run_prompt",
          enabled: true,
          fireCount: 3,
          lastTriggeredAt: Date.now() - 120_000,
        },
        {
          id: "w_2",
          name: "Price Drop",
          urlPattern: "example.com/shop*",
          kind: "url_change",
          textContains: "sale",
          action: "notify",
          enabled: false,
          fireCount: 1,
          lastTriggeredAt: 0,
        },
      ],
      {
        onToggle: (id, enabled) => toggles.push({ id, enabled }),
        onDelete: (id) => deletes.push(id),
      }
    );

    const rows = watchersList.querySelectorAll(".watcher-row");
    assert.equal(rows.length, 2);
    assert.equal(watchersList.querySelectorAll("img").length, 0, "XSS <img> must never be parsed as HTML");
    assert.equal(watchersList.querySelectorAll("script").length, 0, "XSS <script> must never be parsed as HTML");

    assert.equal(rows[0].querySelector(".watcher-name").textContent, `Deploy ${xssPayload}`);
    assert.equal(rows[0].querySelector(".watcher-kind-badge").textContent, "DOM Appears");
    assert.equal(rows[0].querySelector(".watcher-status-badge").textContent, "Active");
    assert.match(rows[0].querySelector(".watcher-meta").textContent, /\*\.github\.com\/pulls/);
    assert.match(rows[0].querySelector(".watcher-meta").textContent, /3 fires/);

    assert.equal(rows[1].classList.contains("watcher-disabled"), true);
    assert.equal(rows[1].querySelector(".watcher-kind-badge").textContent, "URL Changes");
    assert.equal(rows[1].querySelector(".watcher-status-badge").textContent, "Paused");
    assert.match(rows[1].querySelector(".watcher-meta").textContent, /1 fire\b/);

    // Toggle checkbox & Delete button callbacks
    const chk0 = rows[0].querySelector(".watcher-toggle");
    assert.equal(chk0.checked, true);
    chk0.checked = false;
    chk0.dispatchEvent("change");
    assert.deepEqual(toggles, [{ id: "w_1", enabled: false }]);

    rows[1].querySelector(".watcher-del").click();
    assert.deepEqual(deletes, ["w_2"]);

    // 2c. renderSemanticMemories empty paused vs enabled + XSS payload + delete callback
    const memoriesList = doc.createElement("div");
    const semanticMemoryToggle = doc.createElement("input");
    const clearMemoriesBtn = doc.createElement("button");
    const memEls = { memoriesList, semanticMemoryToggle, clearMemoriesBtn };

    renderSemanticMemories(memEls, [], false, {});
    assert.equal(semanticMemoryToggle.checked, false);
    assert.equal(clearMemoriesBtn.disabled, true);
    assert.match(memoriesList.textContent, /paused/i);

    const deletedMems = [];
    renderSemanticMemories(
      memEls,
      [
        {
          id: "mem_a",
          scope: "x.com",
          category: "preference",
          summary: `Always output tables ${xssPayload}`,
          use_count: 4,
          updated_at: Date.now() - 60_000,
        },
        {
          id: "mem_b",
          scope: "global",
          category: "workflow_habit",
          summary: "Export reports as CSV",
          use_count: 0,
          created_at: Date.now(),
        },
      ],
      true,
      { onDelete: (id) => deletedMems.push(id) }
    );

    assert.equal(semanticMemoryToggle.checked, true);
    assert.equal(clearMemoriesBtn.disabled, false);
    const memRows = memoriesList.querySelectorAll(".memory-row");
    assert.equal(memRows.length, 2);
    assert.equal(memoriesList.querySelectorAll("img").length, 0);
    assert.equal(memoriesList.querySelectorAll("script").length, 0);

    assert.equal(memRows[0].querySelector(".memory-scope-badge").textContent, "x.com");
    assert.equal(memRows[0].querySelector(".memory-cat-badge").textContent, "Preference");
    assert.equal(memRows[0].querySelector(".memory-summary").textContent, `Always output tables ${xssPayload}`);
    assert.match(memRows[0].querySelector(".memory-meta").textContent, /Recalled 4×/);

    assert.equal(memRows[1].querySelector(".memory-scope-badge").textContent, "global");
    assert.equal(memRows[1].querySelector(".memory-cat-badge").textContent, "Workflow");

    memRows[0].querySelector(".memory-del").click();
    assert.deepEqual(deletedMems, ["mem_a"]);
  } finally {
    globalThis.document = prevDoc;
  }
});

// ---------------------------------------------------------------------------
// Test 3: sidepanel_bridge.js routing for Watchers, Semantic Memory & Human Motion
// ---------------------------------------------------------------------------

test("V3-Ext.3: sidepanel_bridge.js routes watcher CRUD, semantic memory commands (online/offline), and set_human_motion cleanly", async () => {
  const prevChrome = globalThis.chrome;
  const connectListeners = [];
  const localStore = new Map();
  const agyKvStore = new Map();
  const rpcCalls = [];
  const openTabs = [
    { id: 101, windowId: 1, url: "https://example.com/dashboard", title: "Dashboard", active: true },
    { id: 102, windowId: 1, url: "chrome://extensions", title: "Extensions", active: false },
  ];

  globalThis.chrome = {
    runtime: {
      id: "test-ext-v3",
      getURL: (p) => `chrome-extension://test-ext-v3/${p}`,
      onConnect: {
        addListener: (fn) => connectListeners.push(fn),
      },
    },
    storage: {
      local: {
        get: async (keys) => {
          const out = {};
          for (const k of keys) out[k] = localStore.get(k);
          return out;
        },
        set: async (obj) => {
          for (const [k, v] of Object.entries(obj)) localStore.set(k, v);
        },
      },
      session: {
        get: async () => ({}),
        set: async () => {},
      },
    },
    tabs: {
      query: async () => openTabs,
      get: async (id) => openTabs.find((t) => t.id === id) || null,
    },
  };

  function createFakePort(tabId) {
    const msgListeners = [];
    const discListeners = [];
    const posted = [];
    return {
      name: "sidepanel",
      sender: { id: "test-ext-v3", url: `chrome-extension://test-ext-v3/sidepanel.html?tabId=${tabId}` },
      posted,
      postMessage(msg) {
        posted.push(msg);
      },
      disconnect() {
        for (const fn of discListeners) fn();
      },
      onMessage: { addListener: (fn) => msgListeners.push(fn) },
      onDisconnect: { addListener: (fn) => discListeners.push(fn) },
      async send(msg) {
        const results = msgListeners.map((fn) => fn(msg));
        await Promise.all(results);
      },
    };
  }

  try {
    const state = createSwState();
    state.bootstrapDone = true;
    state.bootstrapReady = Promise.resolve();
    state.semanticMemories = [
      { id: "mem_cached", scope: "example.com", category: "preference", summary: "Cached note" },
    ];
    const policy = new ExtensionPolicy();
    const fakeAgyStorage = {
      get: async (keys) => {
        const out = {};
        for (const k of keys) out[k] = agyKvStore.get(k);
        return out;
      },
      set: async (obj) => {
        for (const [k, v] of Object.entries(obj)) agyKvStore.set(k, structuredClone(v));
      },
    };
    const watcherManager = createPageWatcherManager({
      state,
      policy,
      storage: fakeAgyStorage,
      invokeContentRpc: async (tabId, op, args, opts) => {
        rpcCalls.push({ tabId, op, args, opts });
        return { ok: true };
      },
      broadcastToSidepanels: (msg) => broadcastToSidepanels(state, msg),
    });

    const hubSent = [];
    let hubOnline = true;
    const hub = {
      get authenticated() {
        return hubOnline;
      },
      send(msg) {
        if (!hubOnline) return false;
        hubSent.push(msg);
        return true;
      },
    };

    const ctx = {
      state,
      policy,
      cdp: { attachedTabs: new Set(), localNetworkGuard: null },
      hub,
      watcherManager,
    };

    registerSidepanelBridge(ctx, { performEmergencyStopCleanup: async () => {} });
    assert.equal(connectListeners.length, 1);

    const port1 = createFakePort(101);
    const port2 = createFakePort(102);
    connectListeners[0](port1);
    connectListeners[0](port2);
    await new Promise((r) => setTimeout(r, 25));

    // Verify init_state carries all V3 fields
    const init1 = port1.posted.find((m) => m.type === "init_state");
    assert.ok(init1, "port1 must receive init_state");
    assert.deepEqual(init1.pageWatchers, []);
    assert.equal(init1.humanMotionEnabled, true);
    assert.equal(init1.semanticMemoryEnabled, true);
    assert.equal(init1.semanticMemories.length, 1);
    assert.equal(init1.semanticMemories[0].id, "mem_cached");

    // --- 3a. Page Watchers CRUD + immediate open-tab sync ---
    port1.posted.length = 0;
    port2.posted.length = 0;
    rpcCalls.length = 0;

    await port1.send({
      type: "save_watcher",
      rule: {
        id: "w_dash",
        name: "Toast Alert",
        urlPattern: "example.com/dashboard*",
        kind: "dom_appear",
        selector: ".toast-ready",
        action: "notify",
      },
    });

    assert.equal(agyKvStore.get("pageWatchers").length, 1, "Watcher must persist into unified agyDb storage");
    assert.equal(localStore.has("pageWatchers"), false, "Watcher must NEVER persist into chrome.storage.local");
    assert.equal(state.pageWatchers.length, 1);
    assert.ok(port1.posted.some((m) => m.type === "watchers_updated" && m.watchers.length === 1));
    assert.ok(port2.posted.some((m) => m.type === "watchers_updated" && m.watchers.length === 1));
    assert.ok(port1.posted.some((m) => m.type === "watcher_feedback" && m.ok === true));
    assert.equal(rpcCalls.length, 1, "Only allowed matching http/https tab must be synced (chrome:// skipped)");
    assert.equal(rpcCalls[0].tabId, 101);
    assert.equal(rpcCalls[0].op, "watch_start");

    // Blocked scheme rejected fail-closed
    port1.posted.length = 0;
    await port1.send({
      type: "save_watcher",
      rule: { name: "Bad", urlPattern: "chrome://settings", kind: "dom_appear", selector: "div", action: "notify" },
    });
    assert.ok(port1.posted.some((m) => m.type === "watcher_feedback" && m.ok === false));
    assert.equal(state.pageWatchers.length, 1);

    // Toggle watcher off -> persists & stops DOM watcher on open tab
    rpcCalls.length = 0;
    port1.posted.length = 0;
    await port1.send({ type: "toggle_watcher", id: "w_dash", enabled: false });
    assert.equal(state.pageWatchers[0].enabled, false);
    assert.equal(rpcCalls.length, 1);
    assert.equal(rpcCalls[0].op, "watch_stop");

    // get_watchers returns current snapshot
    port1.posted.length = 0;
    await port1.send({ type: "get_watchers" });
    const getW = port1.posted.find((m) => m.type === "watchers_updated");
    assert.ok(getW && getW.watchers.length === 1 && getW.watchers[0].id === "w_dash");

    // Delete watcher -> removes & persists
    await port1.send({ type: "delete_watcher", id: "w_dash" });
    assert.equal(state.pageWatchers.length, 0);
    assert.equal(agyKvStore.get("pageWatchers").length, 0);

    // --- 3b. Semantic Memory commands (online) ---
    hubSent.length = 0;
    port2.posted.length = 0;
    await port1.send({ type: "get_memories", scope: "example.com" });
    await port1.send({ type: "add_memory", scope: "x.com", summary: "Use short bullets", category: "preference" });
    await port1.send({ type: "delete_memory", id: "mem_42" });
    await port1.send({ type: "clear_memories" });
    await port1.send({ type: "set_memory_enabled", enabled: false });

    assert.deepEqual(
      hubSent.map((m) => m.type),
      ["get_memories", "add_memory", "delete_memory", "clear_memories", "set_memory_enabled"]
    );
    assert.equal(hubSent[1].scope, "x.com");
    assert.equal(hubSent[1].summary, "Use short bullets");
    assert.equal(hubSent[2].id, "mem_42");
    assert.equal(hubSent[2].memory_id, "mem_42");
    assert.equal(state.semanticMemoryEnabled, false);
    assert.ok(
      port2.posted.some((m) => m.type === "memories_updated" && m.enabled === false),
      "set_memory_enabled must sync sibling Side Panels"
    );

    // Semantic Memory commands (offline notice & revert)
    hubOnline = false;
    port1.posted.length = 0;
    await port1.send({ type: "get_memories" });
    await port1.send({ type: "add_memory", scope: "x.com", summary: "Offline note" });
    await port1.send({ type: "delete_memory", id: "mem_99" });
    await port1.send({ type: "clear_memories" });
    await port1.send({ type: "set_memory_enabled", enabled: true });

    const offlineNotices = port1.posted.filter((m) => m.type === "ui_notice");
    assert.equal(offlineNotices.length, 5, "All 5 offline memory actions must emit clean ui_notice");
    assert.equal(state.semanticMemoryEnabled, false, "Offline set_memory_enabled must NOT mutate authoritative state");
    assert.ok(port1.posted.some((m) => m.type === "memories_updated" && m.enabled === false));

    // --- 3c. Human Motion setting persistence & sibling broadcast ---
    port1.posted.length = 0;
    port2.posted.length = 0;
    await port1.send({ type: "set_human_motion", enabled: false });
    assert.equal(state.humanMotionEnabled, false);
    assert.equal(localStore.get("humanMotionEnabled"), false);
    assert.ok(
      port2.posted.some((m) => m.type === "settings_updated" && m.humanMotionEnabled === false),
      "Sibling panel must receive settings_updated for humanMotionEnabled"
    );
    assert.equal(
      port1.posted.some((m) => m.type === "settings_updated"),
      false,
      "Originating panel should not receive duplicate settings_updated echo"
    );

    await port1.send({ type: "set_human_motion", enabled: true });
    assert.equal(state.humanMotionEnabled, true);
    assert.equal(localStore.get("humanMotionEnabled"), true);
  } finally {
    globalThis.chrome = prevChrome;
  }
});

// ---------------------------------------------------------------------------
// Test 4: Static security scan & HTML/JS contract verification
// ---------------------------------------------------------------------------

function collectJsFiles(dir) {
  const out = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) out.push(...collectJsFiles(full));
    else if (entry.endsWith(".js") || entry.endsWith(".mjs")) out.push(full);
  }
  return out;
}

function stripJsComments(source) {
  let out = "";
  let i = 0;
  const n = source.length;
  while (i < n) {
    const ch = source[i];
    const next = source[i + 1];
    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch;
      out += ch;
      i += 1;
      while (i < n) {
        const c = source[i];
        out += c;
        i += 1;
        if (c === "\\" && i < n) {
          out += source[i];
          i += 1;
        } else if (c === quote) {
          break;
        }
      }
      continue;
    }
    if (ch === "/" && next === "/") {
      while (i < n && source[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < n && !(source[i] === "*" && source[i + 1] === "/")) i += 1;
      i += 2;
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

test("V3-Ext.4: static security scan confirms zero forbidden sinks across extension/ and zero inline styles/handlers in sidepanel.html", () => {
  const extDir = fileURLToPath(new URL("../extension", import.meta.url));
  const files = collectJsFiles(extDir);
  assert.ok(files.length >= 10);

  const forbiddenJs = [
    { name: "innerHTML", re: /\binnerHTML\b/ },
    { name: "outerHTML", re: /\bouterHTML\b/ },
    { name: "insertAdjacentHTML", re: /\binsertAdjacentHTML\b/ },
    { name: "eval(", re: /\beval\s*\(/ },
    { name: "new Function", re: /\bnew\s+Function\b/ },
    { name: "window.prompt(", re: /\bwindow\.prompt\s*\(/ },
  ];

  for (const file of files) {
    const code = stripJsComments(readFileSync(file, "utf8"));
    for (const rule of forbiddenJs) {
      assert.equal(rule.re.test(code), false, `Forbidden sink "${rule.name}" found in ${file}`);
    }
  }

  const html = readFileSync(new URL("../extension/sidepanel.html", import.meta.url), "utf8");
  assert.equal(/<style[\s>]/i.test(html), false, "sidepanel.html must have zero <style> blocks");
  assert.equal(/\sstyle\s*=/i.test(html), false, "sidepanel.html must have zero inline style= attributes");
  assert.equal(/\son[a-z]+\s*=/i.test(html), false, "sidepanel.html must have zero inline on*= event handlers");

  // Verify all required V3 HTML IDs exist alongside key legacy IDs
  for (const id of [
    // Live Page Watchers (#view-workflows)
    "watcherNameInput",
    "watcherUrlInput",
    "watcherKindSelect",
    "watcherSelectorInput",
    "watcherTextInput",
    "watcherActionSelect",
    "watcherPromptInput",
    "addWatcherBtn",
    "watchersList",
    // Cross-Session Semantic Memory (#view-settings)
    "semanticMemoryToggle",
    "memoryScopeInput",
    "memorySummaryInput",
    "addMemoryBtn",
    "clearMemoriesBtn",
    "memoriesList",
    // Natural Human Motion (#view-settings)
    "humanMotionToggle",
    // Existing core IDs preserved
    "view-chat",
    "view-history",
    "view-workflows",
    "view-settings",
    "view-audit",
    "overlayToggle",
    "autoGroupToggle",
    "autoCloseTabsToggle",
    "siteInstrList",
    "schedList",
  ]) {
    assert.ok(html.includes(`id="${id}"`), `sidepanel.html must contain #${id}`);
  }

  // Verify modular sidepanel tree wires all new V3 messages and renderers
  const spModDir = fileURLToPath(new URL("../extension/ui/sidepanel", import.meta.url));
  const spSrc = [
    readFileSync(new URL("../extension/sidepanel.js", import.meta.url), "utf8"),
    ...readdirSync(spModDir)
      .filter((name) => name.endsWith(".js"))
      .map((name) => readFileSync(join(spModDir, name), "utf8")),
  ].join("\n");
  for (const token of [
    "renderPageWatchers",
    "renderSemanticMemories",
    '"save_watcher"',
    '"toggle_watcher"',
    '"delete_watcher"',
    '"get_watchers"',
    '"watchers_updated"',
    '"watcher_fired"',
    '"get_memories"',
    '"add_memory"',
    '"delete_memory"',
    '"clear_memories"',
    '"set_memory_enabled"',
    '"memories_updated"',
    '"set_human_motion"',
    '"memory_rejected"',
  ]) {
    assert.ok(spSrc.includes(token), `sidepanel modules must reference ${token}`);
  }
});
