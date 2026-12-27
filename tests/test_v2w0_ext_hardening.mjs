// v2-Wave 0 (Emergency P0 Extension Security, MV3 Lifecycle, Debugger-Free Reads & Extractor Fixes)
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { CdpManager } from "../extension/lib/cdp.js";
import {
  CONTROL_MESSAGE_TYPES,
  createControlSender,
  generateControlKeyHex,
} from "../extension/lib/control_auth.js";
import { LocalNetworkGuard } from "../extension/lib/local_network_guard.js";
import { updateAgentOverlayInPage } from "../extension/lib/overlay.js";
import { ExtensionPolicy } from "../extension/lib/policy.js";
import { HubSocketClient } from "../extension/lib/protocol.js";
import { SECURE_DB_NAME } from "../extension/lib/secure_store.js";
import { registerSidepanelBridge } from "../extension/lib/sidepanel_bridge.js";
import {
  addTurnCreatedTab,
  clearAgentClipboardScopes,
  createSwState,
  getInFlightStepsForChat,
  getPlanForChat,
  hydrateSessionState,
  persistSessionState,
  setInFlightStepForChat,
  setPlanForChat,
} from "../extension/lib/sw_state.js";
import {
  buildGoogleWorkspaceExportTarget,
  executeTool,
  extractStructuredInPage,
  handleToolInvoke,
  readYoutubePlayerCaptionsMainWorld,
  resetEmulatedTabs,
} from "../extension/lib/tool_executor.js";

const tick = (ms = 0) => new Promise((r) => setTimeout(r, ms));

async function withGlobals(overrides, fn) {
  const saved = new Map();
  for (const [k, v] of Object.entries(overrides)) {
    saved.set(k, Object.getOwnPropertyDescriptor(globalThis, k) || null);
    Object.defineProperty(globalThis, k, {
      value: v,
      configurable: true,
      writable: true,
      enumerable: true,
    });
  }
  try {
    return await fn();
  } finally {
    for (const [k, desc] of saved.entries()) {
      if (desc) Object.defineProperty(globalThis, k, desc);
      else delete globalThis[k];
    }
  }
}

function makeFakeIndexedDB() {
  const stores = new Map();
  return {
    stores,
    open(dbName) {
      const req = {
        result: null,
        error: null,
        onupgradeneeded: null,
        onsuccess: null,
        onerror: null,
      };
      queueMicrotask(() => {
        if (!stores.has(dbName)) stores.set(dbName, new Map());
        const dbMap = stores.get(dbName);
        const db = {
          objectStoreNames: {
            contains: (name) => dbMap.has(name),
          },
          createObjectStore(name) {
            if (!dbMap.has(name)) dbMap.set(name, new Map());
          },
          transaction(storeName) {
            if (!dbMap.has(storeName)) dbMap.set(storeName, new Map());
            const kv = dbMap.get(storeName);
            const tx = {
              oncomplete: null,
              onerror: null,
              onabort: null,
              abort() {},
              objectStore() {
                return {
                  get(key) {
                    const r = { result: undefined, onsuccess: null };
                    queueMicrotask(() => {
                      r.result = kv.has(key) ? structuredClone(kv.get(key)) : undefined;
                      r.onsuccess?.();
                    });
                    return r;
                  },
                  put(val, key) {
                    kv.set(key, structuredClone(val));
                  },
                  delete(key) {
                    kv.delete(key);
                  },
                };
              },
            };
            setTimeout(() => tx.oncomplete?.(), 0);
            return tx;
          },
          close() {},
        };
        req.result = db;
        req.onupgradeneeded?.();
        req.onsuccess?.();
      });
      return req;
    },
  };
}

// ---------------------------------------------------------------------------
// 1. [HIGH-3] protocol.js token refresh -> secureStore only + single stringify
// ---------------------------------------------------------------------------

test("V2W0.1: protocol.js token refresh writes ONLY to secureStore (never chrome.storage.local) and handleToolInvoke avoids double JSON.stringify", async () => {
  const localSetCalls = [];
  const localRemoved = [];
  const fakeIdb = makeFakeIndexedDB();
  let wsOpened = 0;

  class FakeWebSocket {
    static OPEN = 1;
    static CONNECTING = 0;
    constructor(url) {
      this.url = url;
      this.readyState = FakeWebSocket.OPEN;
      wsOpened += 1;
    }
    close() {
      this.readyState = 3;
    }
    send() {}
  }

  await withGlobals(
    {
      indexedDB: fakeIdb,
      WebSocket: FakeWebSocket,
      chrome: {
        storage: {
          local: {
            get: async () => ({}),
            set: async (obj) => {
              localSetCalls.push(obj);
            },
            remove: async (keys) => {
              localRemoved.push(...(Array.isArray(keys) ? keys : [keys]));
            },
          },
        },
        runtime: {
          sendNativeMessage: (_host, _req, cb) => {
            cb({
              ok: true,
              hub_url: "ws://127.0.0.1:18765/ws/extension",
              token: "rotated_secret_token_999",
              hub_online: true,
            });
          },
        },
      },
    },
    async () => {
      const client = new HubSocketClient({
        rolePrefix: "bg",
        onMessage: () => {},
        onStatus: () => {},
      });
      client.configure("ws://127.0.0.1:18765/ws/extension", "old_token_111");
      await client.connect();

      assert.equal(wsOpened, 1);
      assert.equal(client.token, "rotated_secret_token_999");
      assert.equal(
        localSetCalls.some((c) => "hubToken" in c),
        false,
        "hubToken must NEVER be written to chrome.storage.local"
      );
      const idbKv = fakeIdb.stores.get(SECURE_DB_NAME)?.get("kv");
      assert.equal(idbKv?.get("hubToken"), "rotated_secret_token_999");
      assert.ok(localRemoved.includes("hubToken"), "legacy chrome.storage.local hubToken is cleaned up");
      client.disconnect();
    }
  );

  // Single JSON.stringify via HubSocketClient.sendRaw in handleToolInvoke
  const client = new HubSocketClient({ rolePrefix: "bg", onMessage: () => {}, onStatus: () => {} });
  const wire = [];
  client.ws = { readyState: WebSocket.OPEN, send: (raw) => wire.push(raw) };
  client.authenticated = true;
  client.maxFrameBytes = 1024 * 1024;

  let stringifyCount = 0;
  const origStringify = JSON.stringify;
  JSON.stringify = (...a) => {
    stringifyCount += 1;
    return origStringify(...a);
  };
  try {
    const ctx = {
      state: createSwState(),
      policy: new ExtensionPolicy(),
      cdp: { attachedTabs: new Set(), getPendingDialog: () => null },
      hub: client,
    };
    await handleToolInvoke(ctx, {
      request_id: "req_single_ser",
      tool: "browser_clipboard",
      args: { action: "read", slot: "s1" },
    });
  } finally {
    JSON.stringify = origStringify;
  }
  assert.equal(stringifyCount, 1, "handleToolInvoke must serialize the response frame exactly ONCE");
  assert.equal(wire.length, 1);
  assert.equal(JSON.parse(wire[0]).request_id, "req_single_ser");
  assert.equal(JSON.parse(wire[0]).ok, true);
});

// ---------------------------------------------------------------------------
// 2. [HIGH-4] save_site_instructions signed with control_key & forwarded
// ---------------------------------------------------------------------------

test("V2W0.2: save_site_instructions is in CONTROL_MESSAGE_TYPES, signed by controlSender, and forwarded with control by bridge", async () => {
  assert.equal(CONTROL_MESSAGE_TYPES.has("save_site_instructions"), true);

  const key = generateControlKeyHex();
  const posted = [];
  const sender = createControlSender({
    post: (m) => posted.push(m),
    loadKey: async () => key,
    canSign: () => true,
  });
  const rules = [{ id: "si_1", pattern: "x.com", instructions: "Read-only", enabled: true }];
  sender.send({ type: "save_site_instructions", instructions: rules });
  await tick(30);

  assert.equal(posted.length, 1);
  assert.equal(posted[0].type, "save_site_instructions");
  assert.ok(posted[0].control && typeof posted[0].control.sig === "string" && posted[0].control.sig.length === 64);

  // Verify sidepanel views controller uses controlSender.send for save_site_instructions
  const spViewsSrc = readFileSync(new URL("../extension/ui/sidepanel/views.js", import.meta.url), "utf8");
  assert.match(spViewsSrc, /controlSender\.send\(\{\s*type:\s*"save_site_instructions",\s*instructions:/);

  // Verify sidepanel_bridge.js preserves msg.control when forwarding to Hub
  const connectListeners = [];
  await withGlobals(
    {
      chrome: {
        runtime: {
          id: "ext-ctrl",
          getURL: (p) => `chrome-extension://ext-ctrl/${p}`,
          onConnect: { addListener: (fn) => connectListeners.push(fn) },
        },
        storage: {
          local: { get: async () => ({}), set: async () => {} },
          session: { get: async () => ({}), set: async () => {} },
        },
        tabs: { get: async () => ({ id: 1, windowId: 1, active: true, url: "https://x.com", groupId: -1 }), query: async () => [] },
      },
    },
    async () => {
      const state = createSwState();
      state.bootstrapDone = true;
      const hubSent = [];
      const hub = { authenticated: true, send: (m) => (hubSent.push(m), true) };
      registerSidepanelBridge(
        { state, policy: new ExtensionPolicy(), cdp: { attachedTabs: new Set() }, hub },
        { performEmergencyStopCleanup: async () => {} }
      );
      const msgListeners = [];
      const port = {
        name: "sidepanel",
        sender: { id: "ext-ctrl", url: "chrome-extension://ext-ctrl/sidepanel.html?tabId=1" },
        postMessage: () => {},
        onMessage: { addListener: (fn) => msgListeners.push(fn) },
        onDisconnect: { addListener: () => {} },
      };
      connectListeners[0](port);
      await tick(15);

      await msgListeners[0](posted[0]);
      const forwarded = hubSent.find((m) => m.type === "save_site_instructions");
      assert.ok(forwarded);
      assert.deepEqual(forwarded.control, posted[0].control, "bridge must preserve control signature");
    }
  );
});

// ---------------------------------------------------------------------------
// 3. Debugger-free reads + pick_page_region OffscreenCanvas crop + idle auto-detach
// ---------------------------------------------------------------------------

test("V2W0.3: browser_get_active_tab, browser_wait, browser_scroll, active-tab browser_take_screenshot, and pick_page_region stay 100% debugger-free", async () => {
  let attachCalls = 0;
  let cdpScreenshotCalls = 0;
  let cdpScrollCalls = 0;
  let cdpViewportCalls = 0;
  let visibleTabCalls = 0;

  const tab = { id: 77, windowId: 2, active: true, url: "https://example.com/docs", title: "Docs", status: "complete" };
  const cdp = {
    attachedTabs: new Set(),
    pendingDialogs: new Map([[77, { type: "alert", message: "stale" }]]),
    ensureAttached: async () => {
      attachCalls += 1;
      return true;
    },
    getPendingDialog: (id) => (cdp.attachedTabs.has(id) ? cdp.pendingDialogs.get(id) || null : null),
    getViewportCss: async () => {
      cdpViewportCalls += 1;
      return { cssWidth: 1280, cssHeight: 800 };
    },
    dispatchScroll: async () => {
      cdpScrollCalls += 1;
      return { dialogOpened: false };
    },
    waitForActionSettle: async () => ({ settled: true, dialogOpened: false }),
    captureScreenshot: async () => {
      cdpScreenshotCalls += 1;
      return { image_base64: "Q0RQ", mime_type: "image/jpeg" };
    },
    captureZoomScreenshot: async () => {
      cdpScreenshotCalls += 1;
      return { image_base64: "Wk9PTQ==", mime_type: "image/jpeg" };
    },
    localNetworkGuard: null,
  };

  let scrollY = 0;
  const fakeJpegB64 = Buffer.from([
    0xff, 0xd8, 0xff, 0xc0, 0x00, 0x11, 0x08, 0x03, 0x20, 0x05, 0x00, 0x03, 0x01, 0x11, 0x00, 0x02, 0x11, 0x01, 0x03,
    0x11, 0x01, 0xff, 0xd9,
  ]).toString("base64");

  await withGlobals(
    {
      chrome: {
        tabs: {
          get: async () => ({ ...tab }),
          query: async () => [{ ...tab }],
          captureVisibleTab: async (winId, opts) => {
            assert.equal(winId, 2);
            assert.equal(opts.format, "jpeg");
            visibleTabCalls += 1;
            return `data:image/jpeg;base64,${fakeJpegB64}`;
          },
        },
        scripting: {
          executeScript: async ({ func }) => {
            if (func.name === "readPerformanceResourcesInPage") {
              return [{ result: { count: 3, latestEnd: 100, now: 900 } }];
            }
            if (func.name === "measureScrollStateInPage") {
              return [
                {
                  result: {
                    x: 0,
                    y: scrollY,
                    max_scroll_y: 2000,
                    max_scroll_x: 0,
                    scroll_height: 2800,
                    viewport_height: 800,
                    container: "window",
                  },
                },
              ];
            }
            if (func.name === "fallbackDomScrollInPage") {
              scrollY += 500;
              return [{ result: { ok: true, used_fallback: "window" } }];
            }
            return [{ result: { css_width: 1280, css_height: 800, cssWidth: 1280, cssHeight: 800, dpr: 1, device_pixel_ratio: 1 } }];
          },
        },
      },
    },
    async () => {
      const ctx = {
        state: createSwState(),
        policy: new ExtensionPolicy({ mode: "autonomous" }),
        cdp,
        hub: {},
      };
      ctx.state.showAgentOverlay = false;
      ctx.state.autoGroupTabs = false;

      // 1. browser_get_active_tab: NO attach, ignores pendingDialogs while unattached
      const activeRes = await executeTool(ctx, "browser_get_active_tab", {});
      assert.equal(attachCalls, 0);
      assert.equal(activeRes.result.debugger_attached, false);
      assert.equal(activeRes.result.pending_dialog, null);

      // 2. browser_wait (network_idle + plain delay): NO attach (uses PerformanceResourceTiming)
      const waitRes = await executeTool(ctx, "browser_wait", { network_idle: true, timeout_ms: 1500 });
      assert.equal(waitRes.result.matched, true);
      assert.equal(attachCalls, 0);

      // 3. browser_scroll (viewport): NO attach, NO cdp.getViewportCss, NO cdp.dispatchScroll
      const scrollRes = await executeTool(ctx, "browser_scroll", { direction: "down", amount: 500 });
      assert.equal(scrollRes.result.moved_y, 500);
      assert.equal(attachCalls, 0);
      assert.equal(cdpViewportCalls, 0);
      assert.equal(cdpScrollCalls, 0);

      // 4. active-tab viewport browser_take_screenshot: uses captureVisibleTab, NO attach, NO cdp.captureScreenshot
      const shotRes = await executeTool(ctx, "browser_take_screenshot", {});
      assert.equal(shotRes.result.image_base64, fakeJpegB64);
      assert.equal(visibleTabCalls, 1);
      assert.equal(attachCalls, 0);
      assert.equal(cdpScreenshotCalls, 0);

      // 5. full_page screenshot STILL falls back to CDP captureScreenshot
      await executeTool(ctx, "browser_take_screenshot", { full_page: true });
      assert.equal(cdpScreenshotCalls, 1);
    }
  );

  // 6. pick_page_region uses captureVisibleTab + OffscreenCanvas crop FIRST without CDP zoom!
  const connectListeners = [];
  let zoomCalls = 0;
  let drawArgs = null;

  class FakeOffscreenCanvas {
    constructor(w, h) {
      this.width = w;
      this.height = h;
    }
    getContext() {
      return {
        drawImage: (...args) => {
          drawArgs = args;
        },
      };
    }
    async convertToBlob() {
      return {
        async arrayBuffer() {
          return Uint8Array.from([0xaa, 0xbb, 0xcc]).buffer;
        },
      };
    }
  }

  await withGlobals(
    {
      OffscreenCanvas: FakeOffscreenCanvas,
      createImageBitmap: async () => ({ width: 2560, height: 1600, close() {} }),
      chrome: {
        runtime: {
          id: "ext-reg",
          getURL: (p) => `chrome-extension://ext-reg/${p}`,
          onConnect: { addListener: (fn) => connectListeners.push(fn) },
        },
        storage: { local: { get: async () => ({}) }, session: { get: async () => ({}), set: async () => {} } },
        tabs: {
          get: async () => ({ ...tab }),
          query: async () => [{ ...tab }],
          captureVisibleTab: async () => `data:image/jpeg;base64,${fakeJpegB64}`,
        },
        scripting: {
          executeScript: async () => [
            {
              result: {
                ok: true,
                fullView: false,
                box: { x: 100, y: 200, width: 300, height: 150, dpr: 2, viewportWidth: 1280, viewportHeight: 800 },
              },
            },
          ],
        },
      },
    },
    async () => {
      const state = createSwState();
      state.bootstrapDone = true;
      const bridgeCdp = {
        attachedTabs: new Set(),
        captureZoomScreenshot: async () => {
          zoomCalls += 1;
          return { image_base64: "Wk9PTQ==", mime_type: "image/jpeg" };
        },
      };
      registerSidepanelBridge(
        { state, policy: new ExtensionPolicy(), cdp: bridgeCdp, hub: { authenticated: true, send: () => true } },
        { performEmergencyStopCleanup: async () => {} }
      );
      const msgListeners = [];
      const posted = [];
      connectListeners[0]({
        name: "sidepanel",
        sender: { id: "ext-reg", url: "chrome-extension://ext-reg/sidepanel.html?tabId=77" },
        postMessage: (m) => posted.push(m),
        onMessage: { addListener: (fn) => msgListeners.push(fn) },
        onDisconnect: { addListener: () => {} },
      });
      await tick(15);
      posted.length = 0;

      await msgListeners[0]({ type: "pick_page_region" });
      const shotMsg = posted.find((m) => m.type === "tab_screenshot_attached");
      assert.equal(shotMsg?.ok, true);
      assert.equal(zoomCalls, 0, "pick_page_region must crop captureVisibleTab via OffscreenCanvas without CDP");
      assert.ok(drawArgs, "OffscreenCanvas 2d context drawImage must run");
      // 100*2=200, 200*2=400, 300*2=600, 150*2=300
      assert.deepEqual(drawArgs.slice(1, 5), [200, 400, 600, 300]);
    }
  );
});

// ---------------------------------------------------------------------------
// 4. [CRITICAL-2 & HIGH-2] browser_downloads, browser_session_tabs, browser_emulate, browser_clipboard
// ---------------------------------------------------------------------------

test("V2W0.4: browser_downloads closes query oracle and redacts both filename & url on denied domains", async () => {
  const seenQueries = [];
  const rawDownloads = [
    {
      id: 1,
      filename: "/Users/alice/TopSecretClient/invoice.pdf",
      state: "complete",
      bytesReceived: 100,
      totalBytes: 100,
      mime: "application/pdf",
      url: "https://billing.example.com/dl?token=ULTRA_SECRET_TOKEN_XYZ&id=42",
    },
    {
      id: 2,
      filename: "/Users/alice/Downloads/1password-backup-2026.1pux",
      state: "complete",
      bytesReceived: 200,
      totalBytes: 200,
      mime: "application/octet-stream",
      url: "https://my.1password.com/vault/export",
    },
  ];
  await withGlobals(
    {
      chrome: {
        downloads: {
          search: async (q) => {
            seenQueries.push(q);
            return rawDownloads;
          },
        },
      },
    },
    async () => {
      const ctx = {
        state: createSwState(),
        policy: new ExtensionPolicy(),
        cdp: { getPendingDialog: () => null },
        hub: {},
      };

      // Querying raw filesystem path segment returns 0 matches (oracle closed!)
      const pathProbe = await executeTool(ctx, "browser_downloads", { action: "list", query: "TopSecretClient" });
      assert.equal(pathProbe.result.count, 0);
      assert.equal("query" in seenQueries[0], false, "args.query must NEVER be forwarded to chrome.downloads.search");

      // Querying secret URL token returns 0 matches
      const tokenProbe = await executeTool(ctx, "browser_downloads", { action: "list", query: "ULTRA_SECRET_TOKEN_XYZ" });
      assert.equal(tokenProbe.result.count, 0);

      // Querying denied domain's filename returns 0 matches & list redacts BOTH filename and url
      const deniedProbe = await executeTool(ctx, "browser_downloads", { action: "list", query: "1password-backup" });
      assert.equal(deniedProbe.result.count, 0);

      const all = await executeTool(ctx, "browser_downloads", { action: "list" });
      assert.equal(all.result.count, 2);
      assert.equal(all.result.downloads[0].filename, "invoice.pdf");
      assert.equal(all.result.downloads[0].url, "https://billing.example.com/dl?token=[REDACTED]&id=42");
      assert.equal(all.result.downloads[1].filename, "[restricted]");
      assert.equal(all.result.downloads[1].url, "[restricted]");

      // Legitimate query against sanitized basename succeeds
      const okQuery = await executeTool(ctx, "browser_downloads", { action: "list", query: "invoice.pdf" });
      assert.equal(okQuery.result.count, 1);
      assert.equal(okQuery.result.downloads[0].id, 1);
    }
  );
});

test("V2W0.5: browser_session_tabs blocks local URLs, redacts post-redirect denied URLs, and blocks foreign/adopted tab close", async () => {
  let nextId = 200;
  let nextGroupId = 900;
  const tabs = new Map([
    [10, { id: 10, windowId: 1, url: "https://example.com/user-tab", title: "User Tab", active: true, groupId: -1 }],
    [11, { id: 11, windowId: 1, url: "https://mail.google.com/mail/u/0/", title: "Gmail", active: false, groupId: -1 }],
    [12, { id: 12, windowId: 1, url: "https://example.com/user-grouped", title: "Grouped", active: false, groupId: 777 }],
  ]);
  const removed = [];
  let redirectNextOpenTo = null;

  await withGlobals(
    {
      chrome: {
        tabs: {
          create: async ({ url, active }) => {
            const t = { id: ++nextId, windowId: 1, url, title: "New", active: Boolean(active), groupId: -1, status: "complete" };
            tabs.set(t.id, t);
            return { ...t };
          },
          update: async (id, patch) => {
            const t = tabs.get(id);
            if (!t) throw new Error("missing");
            if (patch.url) {
              t.url = redirectNextOpenTo || patch.url;
              t.title = redirectNextOpenTo ? "Secret Vault" : "Loaded";
              redirectNextOpenTo = null;
            }
            return { ...t };
          },
          get: async (id) => {
            if (!tabs.has(id)) throw new Error("No tab");
            return { ...tabs.get(id) };
          },
          group: async ({ tabIds, groupId }) => {
            const gid = groupId ?? ++nextGroupId;
            for (const tid of tabIds) {
              if (tabs.has(tid)) tabs.get(tid).groupId = gid;
            }
            return gid;
          },
          remove: async (id) => {
            removed.push(id);
            tabs.delete(id);
          },
          onUpdated: { addListener: () => {}, removeListener: () => {} },
        },
        tabGroups: { get: async (id) => ({ id }), update: async () => ({}) },
        storage: { session: { set: async () => {} } },
      },
    },
    async () => {
      const policy = new ExtensionPolicy();
      const guard = new LocalNetworkGuard({ policy });
      const ctx = {
        state: createSwState(),
        policy,
        cdp: {
          attachedTabs: new Set(),
          ensureAttached: async () => true,
          detach: async () => {},
          getPendingDialog: () => null,
          localNetworkGuard: guard,
        },
        hub: {},
      };

      // Local / private / loopback URLs are blocked unless allowlisted
      for (const badUrl of ["http://127.0.0.1:8080/admin", "http://localhost:3000/", "http://192.168.1.5/"]) {
        await assert.rejects(
          () => executeTool(ctx, "browser_session_tabs", { action: "open", url: badUrl, _session_scope: "sA" }),
          /blocked local\/private session tab URL/i
        );
      }

      // Allowlisted local URL succeeds
      policy.setLocalNetworkAllowlist(["127.0.0.1:3000"]);
      const localOk = await executeTool(ctx, "browser_session_tabs", {
        action: "open",
        url: "http://127.0.0.1:3000/app",
        _session_scope: "sA",
      });
      assert.equal(localOk.result.ok, true);
      assert.equal(ctx.state.agentCreatedTabs.has(localOk.result.tab_id), true);

      // Post-redirect to denied domain redacts URL & title
      redirectNextOpenTo = "https://1password.com/signin";
      const redirRes = await executeTool(ctx, "browser_session_tabs", {
        action: "open",
        url: "https://short.example.com/go",
        _session_scope: "sA",
      });
      assert.equal(redirRes.result.ok, false);
      assert.equal(redirRes.result.blocked_by_policy, true);
      assert.equal(redirRes.result.url, "[restricted_url]");
      assert.equal(redirRes.result.title, "[restricted]");

      // ensure_group fails closed on sensitive domain (Gmail), unresolvable tab, and user-grouped tab
      await assert.rejects(
        () => executeTool(ctx, "browser_session_tabs", { action: "ensure_group", tab_ids: [11], _session_scope: "sA" }),
        /sensitive-domain/i
      );
      await assert.rejects(
        () => executeTool(ctx, "browser_session_tabs", { action: "ensure_group", tab_ids: [9999], _session_scope: "sA" }),
        /unresolvable tab/i
      );
      await assert.rejects(
        () => executeTool(ctx, "browser_session_tabs", { action: "ensure_group", tab_ids: [12], _session_scope: "sA" }),
        /user-grouped/i
      );

      // ensure_group blocks adopting tab owned by another session
      await assert.rejects(
        () =>
          executeTool(ctx, "browser_session_tabs", {
            action: "ensure_group",
            tab_ids: [localOk.result.tab_id],
            _session_scope: "sB",
          }),
        /owned by another session/i
      );

      // Adopting plain ungrouped user tab 10 works for grouping, but close_session_tabs MUST NOT close tab 10!
      await executeTool(ctx, "browser_session_tabs", { action: "ensure_group", tab_ids: [10], _session_scope: "sA" });
      const closed = await executeTool(ctx, "browser_session_tabs", { action: "close_session_tabs", _session_scope: "sA" });
      assert.equal(closed.result.closed_tab_ids.includes(10), false, "adopted user tab must NEVER be closed");
      assert.equal(tabs.has(10), true, "user tab 10 must remain open");
      assert.equal(closed.result.closed_tab_ids.includes(localOk.result.tab_id), true);
    }
  );
});

test("V2W0.6: browser_emulate preserves Network.enable buffer caps and resets cleanly via resetEmulatedTabs; clipboard clears on clear_chat/delete_chat", async () => {
  const sent = [];
  const cdp = new CdpManager({ policy: new ExtensionPolicy() });
  cdp.attachedTabs.add(31);
  // Intentionally omit "Network" from enabledDomains to verify ensureNetworkEnabled sends buffer caps!
  cdp.enabledDomains.set(31, new Set(["Runtime", "Page"]));
  cdp.send = async (_tid, method, params) => {
    sent.push({ method, params });
    return {};
  };

  await withGlobals(
    {
      chrome: {
        tabs: {
          get: async () => ({ id: 31, windowId: 1, active: true, url: "https://example.com", title: "Ex" }),
          query: async () => [{ id: 31, windowId: 1, active: true, url: "https://example.com", title: "Ex" }],
        },
        storage: { session: { set: async () => {} } },
      },
    },
    async () => {
      const ctx = {
        state: createSwState(),
        policy: new ExtensionPolicy({ mode: "autonomous" }),
        cdp,
        hub: {},
      };
      ctx.state.showAgentOverlay = false;
      ctx.state.autoGroupTabs = false;

      await executeTool(ctx, "browser_emulate", { network_preset: "offline", latitude: 10, longitude: 20 });
      const netEnable = sent.find((c) => c.method === "Network.enable");
      assert.ok(netEnable, "ensureNetworkEnabled must enable Network domain");
      assert.equal(netEnable.params.maxTotalBufferSize, 10 * 1024 * 1024);
      assert.equal(netEnable.params.maxResourceBufferSize, 2 * 1024 * 1024);
      assert.equal(ctx.state.emulatedTabs.has(31), true);

      // Auto-reset clears offline/geo/media/tz/locale overrides!
      sent.length = 0;
      const resetIds = await resetEmulatedTabs(ctx.state, cdp);
      assert.deepEqual(resetIds, [31]);
      assert.equal(ctx.state.emulatedTabs.size, 0);
      assert.ok(sent.some((c) => c.method === "Network.emulateNetworkConditions" && c.params.offline === false));
      assert.ok(sent.some((c) => c.method === "Emulation.clearGeolocationOverride"));
      assert.ok(sent.some((c) => c.method === "Emulation.setEmulatedMedia" && c.params.features.length === 0));
    }
  );

  // Clipboard cleanup on clear_chat, delete_chat (via sidepanel_bridge), and emergency stop
  const connectListeners = [];
  await withGlobals(
    {
      chrome: {
        runtime: {
          id: "ext-clip",
          getURL: (p) => `chrome-extension://ext-clip/${p}`,
          onConnect: { addListener: (fn) => connectListeners.push(fn) },
        },
        storage: {
          local: { get: async () => ({}), set: async () => {} },
          session: { get: async () => ({}), set: async () => {} },
        },
        tabs: {
          get: async () => ({ id: 1, windowId: 1, active: true, url: "https://example.com", groupId: -1 }),
          query: async () => [],
        },
        tabGroups: { query: async () => [] },
      },
    },
    async () => {
      const state = createSwState();
      state.bootstrapDone = true;
      state.tabSessionKeys.set(1, "sess_1");
      state.sessionChats.set("sess_1", { chatId: "chat_1", conversationId: null });
      state.sessionChats.set("sess_2", { chatId: "chat_2", conversationId: null });
      state.agentClipboards.set("chat_1:draft", { text: "secret1", updatedAt: 1, length: 7 });
      state.agentClipboards.set("sess_1:notes", { text: "secret1b", updatedAt: 1, length: 8 });
      state.agentClipboards.set("chat_2:draft", { text: "secret2", updatedAt: 2, length: 7 });
      state.agentClipboards.set("sess_2:notes", { text: "secret2b", updatedAt: 2, length: 8 });

      const hub = { authenticated: true, send: () => true };
      registerSidepanelBridge(
        { state, policy: new ExtensionPolicy(), cdp: { attachedTabs: new Set() }, hub },
        { performEmergencyStopCleanup: async () => {} }
      );
      const msgListeners = [];
      connectListeners[0]({
        name: "sidepanel",
        sender: { id: "ext-clip", url: "chrome-extension://ext-clip/sidepanel.html?tabId=1" },
        postMessage: () => {},
        onMessage: { addListener: (fn) => msgListeners.push(fn) },
        onDisconnect: { addListener: () => {} },
      });
      await tick(15);

      // clear_chat on sess_1 clears sess_1 & chat_1 clipboard slots, preserving chat_2 / sess_2!
      await msgListeners[0]({ type: "clear_chat" });
      assert.equal(state.agentClipboards.has("chat_1:draft"), false);
      assert.equal(state.agentClipboards.has("sess_1:notes"), false);
      assert.equal(state.agentClipboards.has("chat_2:draft"), true);
      assert.equal(state.agentClipboards.has("sess_2:notes"), true);

      // delete_chat on chat_2 clears chat_2 & sess_2 slots!
      await msgListeners[0]({ type: "delete_chat", chatId: "chat_2" });
      assert.equal(state.agentClipboards.has("chat_2:draft"), false);
      assert.equal(state.agentClipboards.has("sess_2:notes"), false);

      // emergency_stop helper clears all slots unconditionally
      state.agentClipboards.set("default:x", { text: "y", updatedAt: 3, length: 1 });
      clearAgentClipboardScopes(state, null);
      assert.equal(state.agentClipboards.size, 0);
    }
  );
});

// ---------------------------------------------------------------------------
// 5. MV3 SW restart persistence, coalescing writer, LocalNetworkGuard ref-count & cold-wake race
// ---------------------------------------------------------------------------

test("V2W0.7: LocalNetworkGuard ref-counts multi-turn active turns (Turn 2 never blesses Turn 1 popup) and roundtrips docs/errorPages", async () => {
  const guard = new LocalNetworkGuard({ policy: new ExtensionPolicy() });

  // Turn 1 starts with existing tab 1
  assert.equal(guard.enterTurn([1]), 1);
  // Turn 1 triggers rel="noopener" popup tab 50
  // Turn 2 starts while Turn 1 is active and sees tabs [1, 50]
  assert.equal(guard.enterTurn([1, 50]), 2);
  // Even calling seedExistingTabs([1, 50]) mid-turn must NOT overwrite _preTurnTabs!
  guard.seedExistingTabs([1, 50]);

  // Tab 1 WAS pre-existing -> gets user-opened auto-permit
  guard.noteContact(1, "http://127.0.0.1:5173/app");
  assert.equal(guard.isPermitted(1, "127.0.0.1:5173"), true);

  // Tab 50 opened during Turn 1 -> MUST NOT be blessed by Turn 2!
  guard.noteContact(50, "http://127.0.0.1:5173/admin", { agentCreated: false, openerTabId: null });
  assert.equal(guard.isPermitted(50, "127.0.0.1:5173"), false);

  // Turn 1 exits (count 2 -> 1): turn STILL active, _preTurnTabs preserved
  assert.equal(guard.exitTurn(), 1);
  assert.equal(guard._turnActive, true);
  guard.noteContact(51, "http://127.0.0.1:5173/admin2");
  assert.equal(guard.isPermitted(51, "127.0.0.1:5173"), false);

  // Record docs and errorPages and verify export/import snapshot roundtrip
  guard.observe(1, "Page.frameNavigated", { frame: { id: "M", url: "http://example.com/a", loaderId: "L1" } });
  guard.decidePaused(2, {
    requestId: "f_err",
    networkId: "n_err",
    resourceType: "Document",
    request: { url: "http://127.0.0.1:9999/secret" },
  });
  const snap = guard.exportSnapshot();
  assert.equal(snap.activeTurnCount, 1);
  assert.ok(snap.docs.some(([tid, d]) => tid === 1 && d.url === "http://example.com/a"));
  assert.ok(snap.errorPages.some(([tid, u]) => tid === 2 && u === "http://127.0.0.1:9999/secret"));

  const guard2 = new LocalNetworkGuard({ policy: new ExtensionPolicy() });
  guard2.importSnapshot(snap);
  assert.equal(guard2._activeTurnCount, 1);
  assert.equal(guard2.docs.get(1)?.url, "http://example.com/a");
  assert.equal(guard2.errorPages.get(2), "http://127.0.0.1:9999/secret");

  // Turn 2 exits (count 1 -> 0): inactive and _preTurnTabs cleared
  assert.equal(guard.exitTurn(), 0);
  assert.equal(guard._turnActive, false);
  assert.equal(guard._preTurnTabs.size, 0);
});

test("V2W0.8: CdpManager._answerGuardedRequest awaits bootstrapReady on cold wake before deciding Fetch.requestPaused", async () => {
  const sent = [];
  let finishBootstrap;
  const bootstrapReady = new Promise((resolve) => {
    finishBootstrap = resolve;
  });

  await withGlobals(
    {
      chrome: {
        debugger: {
          onEvent: { addListener: () => {} },
          onDetach: { addListener: () => {} },
          sendCommand: async (target, method, params) => {
            sent.push({ target, method, params });
            return {};
          },
        },
        tabs: { onRemoved: { addListener: () => {} } },
      },
    },
    async () => {
      const cdp = new CdpManager({ policy: new ExtensionPolicy(), bootstrapReady });
      // Cold-wake Fetch.requestPaused arrives BEFORE bootstrap hydrated tabPermits!
      cdp._handleCdpEvent(7, "Fetch.requestPaused", {
        requestId: "req_cold",
        networkId: "net_cold",
        resourceType: "Document",
        request: { url: "http://127.0.0.1:5173/dev" },
      });
      await tick(15);
      assert.equal(sent.length, 0, "must wait for bootstrapReady instead of deciding against empty tabPermits");

      // Bootstrap hydrates the approved tab permit and resolves
      cdp.localNetworkGuard.addTabPermits(7, ["127.0.0.1:5173"]);
      finishBootstrap();
      await tick(20);

      assert.equal(sent.length, 1);
      assert.equal(sent[0].method, "Fetch.continueRequest", "hydrated permit must allow the request");
    }
  );
});

test("V2W0.9: sw_state roundtrips Wave 2-4 volatile state & per-chat buffers and coalesces rapid writes sequentially", async () => {
  const store = {};
  let concurrentWrites = 0;
  let maxConcurrent = 0;
  let totalWrites = 0;

  await withGlobals(
    {
      chrome: {
        storage: {
          session: {
            set: async (obj) => {
              totalWrites += 1;
              concurrentWrites += 1;
              maxConcurrent = Math.max(maxConcurrent, concurrentWrites);
              await tick(15);
              Object.assign(store, structuredClone(obj));
              concurrentWrites -= 1;
            },
            get: async (keys) => {
              const out = {};
              for (const k of keys) out[k] = structuredClone(store[k]);
              return out;
            },
          },
        },
      },
    },
    async () => {
      const st1 = createSwState();
      st1.activeTurnRunning = true;
      st1.agentClipboards.set("chat_A:notes", { text: "hello", updatedAt: 123, length: 5 });
      st1.sessionWorkspaces.set("chat_A", {
        groupId: 505,
        tabIds: new Set([10, 11]),
        createdTabIds: new Set([11]),
        title: "Work",
        color: "cyan",
      });
      st1.emulatedTabs.add(10);
      st1.faviconBadgedTabs.add(11);
      st1.audioKeepaliveTabs.add(12);
      st1.autoMutedTabs.add(13);
      st1.chatTurnTabIds.set("chat_A", 10);
      setPlanForChat(st1, "chat_A", [{ step: "Step A", status: "in_progress" }]);
      setPlanForChat(st1, "chat_B", [{ step: "Step B", status: "pending" }]);
      setInFlightStepForChat(st1, "chat_A", "step:1", { tool_name: "browser_read_page", state: "running" });
      addTurnCreatedTab(st1, 11, "chat_A");

      // Fire 6 rapid calls -> must NEVER overlap and must coalesce!
      persistSessionState(st1);
      st1.agentClipboards.set("chat_A:notes", { text: "v2", updatedAt: 124, length: 2 });
      persistSessionState(st1);
      persistSessionState(st1);
      st1.agentClipboards.set("chat_A:notes", { text: "v3-final", updatedAt: 125, length: 8 });
      persistSessionState(st1);
      await persistSessionState(st1, { immediate: true });

      assert.equal(maxConcurrent, 1, "writes must be strictly sequential (zero last-writer-wins race)");
      assert.ok(totalWrites <= 3, `expected coalesced writes <= 3, got ${totalWrites}`);

      const st2 = createSwState();
      st2.cdp = { autoMutedTabs: new Set() };
      await hydrateSessionState(st2);

      assert.equal(st2.agentClipboards.get("chat_A:notes")?.text, "v3-final");
      assert.equal(st2.sessionWorkspaces.get("chat_A")?.groupId, 505);
      assert.deepEqual([...st2.sessionWorkspaces.get("chat_A").tabIds], [10, 11]);
      assert.deepEqual([...st2.sessionWorkspaces.get("chat_A").createdTabIds], [11]);
      assert.equal(st2.emulatedTabs.has(10), true);
      assert.equal(st2.faviconBadgedTabs.has(11), true);
      assert.equal(st2.audioKeepaliveTabs.has(12), true);
      assert.equal(st2.autoMutedTabs.has(13), true);
      assert.equal(st2.cdp.autoMutedTabs.has(13), true);
      assert.equal(st2.chatTurnTabIds.get("chat_A"), 10);
      assert.deepEqual(getPlanForChat(st2, "chat_A"), [{ step: "Step A", status: "in_progress" }]);
      assert.deepEqual(getPlanForChat(st2, "chat_B"), [{ step: "Step B", status: "pending" }]);
      assert.equal(getInFlightStepsForChat(st2, "chat_A")[0]?.tool_name, "browser_read_page");
      assert.equal(st2.turnCreatedTabsByChat.get("chat_A")?.has(11), true);
    }
  );
});

// ---------------------------------------------------------------------------
// 6. overlay.js "highlight", Google Docs /u/1/ SW export, YouTube host guard & MAIN probe
// ---------------------------------------------------------------------------

test("V2W0.10: overlay.js highlight action pulses ring for 3000ms without moving cursor and supports label toast when box omitted", async () => {
  const timeouts = [];
  const makeEl = (tag) => {
    const attrs = new Map();
    const classes = new Set();
    const el = {
      nodeType: 1,
      tagName: tag.toUpperCase(),
      isConnected: true,
      children: [],
      attributes: [],
      style: {
        setProperty(k, v) {
          this[k] = v;
        },
      },
      classList: {
        add: (...cs) => cs.forEach((c) => classes.add(c)),
        remove: (...cs) => cs.forEach((c) => classes.delete(c)),
        toggle: (c, f) => (f ? classes.add(c) : classes.delete(c)),
        contains: (c) => classes.has(c),
      },
      setAttribute(k, v) {
        attrs.set(k, String(v));
        this.attributes = [...attrs.entries()].map(([name, value]) => ({ name, value }));
      },
      getAttribute: (k) => (attrs.has(k) ? attrs.get(k) : null),
      removeAttribute: (k) => attrs.delete(k),
      appendChild(c) {
        this.children.push(c);
        return c;
      },
      append(...cs) {
        this.children.push(...cs);
      },
      addEventListener() {},
      remove() {
        this.isConnected = false;
      },
      attachShadow() {
        const sr = makeEl("#shadow");
        el._shadow = sr;
        return sr;
      },
      getBoundingClientRect: () => ({ left: 0, top: 0, width: 100, height: 30 }),
    };
    return el;
  };
  const docEl = makeEl("html");
  const fakeDoc = {
    documentElement: docEl,
    body: makeEl("body"),
    createElement: (t) => makeEl(t),
    createElementNS: (_ns, t) => makeEl(t),
    elementFromPoint: () => null,
  };
  class FakeObserver {
    observe() {}
    disconnect() {}
  }

  await withGlobals(
    {
      document: fakeDoc,
      window: { innerWidth: 1280, innerHeight: 800, matchMedia: () => ({ matches: false }) },
      getComputedStyle: () => ({ opacity: "1", visibility: "visible", display: "block", filter: "none", clipPath: "none", mask: "none", transform: "none" }),
      MutationObserver: FakeObserver,
      setTimeout: (fn, ms) => {
        const id = timeouts.length + 1;
        timeouts.push({ id, fn, ms, cleared: false });
        return id;
      },
      clearTimeout: (id) => {
        const hit = timeouts.find((t) => t.id === id);
        if (hit) hit.cleared = true;
      },
    },
    async () => {
      // Box highlight: does NOT move/position cursor, adds pulsing + visible for 3000ms
      const r1 = updateAgentOverlayInPage({
        action: "highlight",
        x: 10,
        y: 20,
        box: { left: 100, top: 200, width: 160, height: 44 },
        label: "Publish button",
      });
      assert.equal(r1.ok, true);
      assert.equal(r1.highlighted, true);
      assert.equal(r1.mode, "box");
      assert.equal(r1.durationMs, 3000);
      const st = globalThis[Symbol.for("agy.overlay_state.v1")];
      assert.equal(st.hasPositioned, false, "highlight must not move/park the agent cursor");
      assert.equal(st.cursorWrap.classList.contains("visible"), false);
      assert.equal(st.highlight.classList.contains("visible"), true);
      assert.equal(st.highlight.classList.contains("pulsing"), true);
      assert.equal(st.highlightTag.getAttribute("data-words"), "Publish button");
      assert.equal(timeouts.at(-1).ms, 3000);

      // Toast highlight when box omitted
      const r2 = updateAgentOverlayInPage({
        action: "highlight",
        label: "Approval target on example.com",
      });
      assert.equal(r2.mode, "toast");
      assert.equal(st.highlightToast.classList.contains("visible"), true);
      assert.equal(st.highlightToast.getAttribute("data-words"), "Approval target on example.com");
      assert.equal(st.hasPositioned, false);

      // Clean up global overlay state
      updateAgentOverlayInPage({ action: "hide" });
    }
  );
});

test("V2W0.11: Google Docs /u/1/ SW export URL preservation and YouTube non-YouTube host guard + live MAIN-world captions", async () => {
  // 1. Multi-account /u/N/ prefix preservation
  const docTarget = buildGoogleWorkspaceExportTarget("https://docs.google.com/document/u/1/d/doc_ABC-1/edit#heading=h.1", "json");
  assert.equal(docTarget?.exportUrl, "https://docs.google.com/document/u/1/d/doc_ABC-1/export?format=txt");
  const mdTarget = buildGoogleWorkspaceExportTarget("https://docs.google.com/document/u/2/d/doc_ABC-1/edit", "markdown");
  assert.equal(mdTarget?.exportUrl, "https://docs.google.com/document/u/2/d/doc_ABC-1/export?format=md");
  const sheetTarget = buildGoogleWorkspaceExportTarget("https://docs.google.com/spreadsheets/u/3/d/sh_99/edit#gid=42");
  assert.equal(sheetTarget?.exportUrl, "https://docs.google.com/spreadsheets/u/3/d/sh_99/export?format=csv&gid=42");
  const slideTarget = buildGoogleWorkspaceExportTarget("https://docs.google.com/presentation/u/1/d/sl_7/edit");
  assert.equal(slideTarget?.exportUrl, "https://docs.google.com/presentation/u/1/d/sl_7/export?format=txt");

  // 2. Service Worker authenticated fetch runs directly for Google Docs /u/1/ (bypassing page CORS!)
  const fetchedUrls = [];
  let scriptCalls = 0;
  await withGlobals(
    {
      fetch: async (url, opts) => {
        fetchedUrls.push({ url, credentials: opts?.credentials });
        return { ok: true, status: 200, text: async () => "SW Exported Multi-Account Doc" };
      },
      chrome: {
        tabs: {
          get: async () => ({
            id: 44,
            windowId: 1,
            active: true,
            url: "https://docs.google.com/document/u/1/d/doc_ABC-1/edit",
            title: "Q4 Plan",
          }),
        },
        scripting: {
          executeScript: async () => {
            scriptCalls += 1;
            return [{ result: { ok: true } }];
          },
        },
      },
    },
    async () => {
      const ctx = {
        state: createSwState(),
        policy: new ExtensionPolicy(),
        cdp: { attachedTabs: new Set(), getPendingDialog: () => null, localNetworkGuard: null },
        hub: {},
      };
      ctx.state.showAgentOverlay = false;
      ctx.state.autoGroupTabs = false;

      const out = await executeTool(ctx, "browser_extract_structured", { tab_id: 44, kind: "google_workspace" });
      assert.equal(out.result.source, "sw_export_endpoint");
      assert.equal(out.result.text, "SW Exported Multi-Account Doc");
      assert.equal(fetchedUrls[0].url, "https://docs.google.com/document/u/1/d/doc_ABC-1/export?format=txt");
      assert.equal(fetchedUrls[0].credentials, "include");
      assert.equal(scriptCalls, 0, "SW export succeeded so page fallback script did not need to run");
    }
  );

  // 3. YouTube strict host guard: crafted non-YouTube page spoofing ytd-transcript-segment-renderer
  //    and ytInitialPlayerResponse must NEVER trigger any fetch to youtube.com!
  let evilFetchCount = 0;
  const evilDoc = {
    nodeType: 9,
    title: "Evil Page",
    contentType: "text/html",
    documentElement: { getAttribute: () => "en" },
    body: {
      nodeType: 1,
      tagName: "BODY",
      querySelectorAll: () => [],
      querySelector: () => null,
    },
    querySelector: (sel) => (sel.includes("ytd-transcript") ? { nodeType: 1 } : null),
    querySelectorAll: (sel) =>
      sel === "script"
        ? [
            {
              textContent:
                'var ytInitialPlayerResponse = {"captions":{"playerCaptionsTracklistRenderer":{"captionTracks":[{"languageCode":"en","baseUrl":"https://www.youtube.com/api/timedtext?v=secret"}]}}};',
            },
          ]
        : [],
  };
  await withGlobals(
    {
      document: evilDoc,
      window: {
        ytInitialPlayerResponse: {
          captions: {
            playerCaptionsTracklistRenderer: {
              captionTracks: [{ languageCode: "en", baseUrl: "https://www.youtube.com/api/timedtext?v=secret" }],
            },
          },
        },
      },
      location: { href: "https://evil.example/watch?v=1", hostname: "evil.example", pathname: "/watch" },
      fetch: async () => {
        evilFetchCount += 1;
        return { ok: true, text: async () => "{}" };
      },
    },
    async () => {
      const res = await extractStructuredInPage({ kind: "youtube_transcript" });
      assert.equal(res.detected, false);
      assert.equal(evilFetchCount, 0, "non-YouTube host must NEVER trigger a credentialed fetch to youtube.com");
      assert.equal(readYoutubePlayerCaptionsMainWorld(), null, "MAIN-world probe must refuse non-YouTube hosts");
    }
  );

  // 4. YouTube MAIN-world probe reads live movie_player.getPlayerResponse() after SPA navigation
  await withGlobals(
    {
      location: { hostname: "www.youtube.com" },
      document: {
        getElementById: (id) =>
          id === "movie_player"
            ? {
                getPlayerResponse: () => ({
                  videoDetails: { videoId: "spa_vid_2" },
                  captions: {
                    playerCaptionsTracklistRenderer: {
                      captionTracks: [
                        { languageCode: "en", baseUrl: "https://www.youtube.com/api/timedtext?v=spa_vid_2" },
                      ],
                    },
                  },
                }),
              }
            : null,
      },
    },
    async () => {
      const probed = readYoutubePlayerCaptionsMainWorld();
      assert.equal(probed?.videoId, "spa_vid_2");
      assert.equal(probed?.tracks[0]?.baseUrl, "https://www.youtube.com/api/timedtext?v=spa_vid_2");
    }
  );

  // 5. YouTube newer `transcript-segment-view-model` DOM selector works on youtube.com
  const makeSimpleNode = (tag, text, children = [], cls = "") => ({
    nodeType: 1,
    tagName: tag.toUpperCase(),
    className: cls,
    hidden: false,
    childNodes: text ? [{ nodeType: 3, textContent: text }] : children,
    getBoundingClientRect: () => ({ left: 0, top: 0, width: 100, height: 20 }),
    querySelector(sel) {
      for (const ch of children) {
        if (sel.includes("Timestamp") && ch.className.includes("Timestamp")) return ch;
        if (sel.includes("Text") && ch.className.includes("Text")) return ch;
      }
      return null;
    },
  });
  const seg1 = makeSimpleNode("transcript-segment-view-model", "", [
    makeSimpleNode("div", "0:12", [], "ytwTranscriptSegmentViewModelTimestamp"),
    makeSimpleNode("span", "Welcome to v2 Wave 0", [], "ytwTranscriptSegmentViewModelText"),
  ]);
  const ytDomDoc = {
    nodeType: 9,
    title: "YT Video",
    contentType: "text/html",
    documentElement: { getAttribute: () => "en" },
    body: { nodeType: 1, tagName: "BODY" },
    querySelector: () => null,
    querySelectorAll: (sel) => (sel.includes("transcript-segment-view-model") ? [seg1] : []),
  };
  await withGlobals(
    {
      document: ytDomDoc,
      window: {
        getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1" }),
      },
      location: { href: "https://www.youtube.com/watch?v=newdom", hostname: "www.youtube.com", pathname: "/watch" },
    },
    async () => {
      const domRes = await extractStructuredInPage({ kind: "youtube_transcript" });
      assert.equal(domRes.detected, true);
      assert.equal(domRes.source, "dom_transcript_panel");
      assert.equal(domRes.text, "[0:12] Welcome to v2 Wave 0");
    }
  );
});

// ---------------------------------------------------------------------------
// 7. background.js lifecycle wiring verification (idle detach, favicon alarm, tab_id preservation)
// ---------------------------------------------------------------------------

test("V2W0.12: background.js wires idle CDP detach alarm, idle overlay auto-hide alarm, MV3 favicon restore alarm, auth_ok tab_id fallback, and disables audio keepalive calls", () => {
  const bgSrc = readFileSync(new URL("../extension/background.js", import.meta.url), "utf8");
  const lifeSrc = readFileSync(new URL("../extension/lib/sw_lifecycle.js", import.meta.url), "utf8");
  const toolInvSrc = readFileSync(new URL("../extension/lib/hub_events/tool_invocations.js", import.meta.url), "utf8");
  const sessionSrc = readFileSync(new URL("../extension/lib/hub_events/session_events.js", import.meta.url), "utf8");
  assert.match(lifeSrc, /export const IDLE_CDP_DETACH_ALARM = "agy_idle_cdp_detach"/);
  assert.match(lifeSrc, /export const IDLE_OVERLAY_HIDE_ALARM = "agy_idle_overlay_hide"/);
  assert.match(toolInvSrc, /idle\?\.scheduleOverlayHide\?\.\(\)/);
  assert.match(lifeSrc, /export const FAVICON_RESTORE_ALARM_PREFIX = "agy_restore_favicon:"/);
  assert.match(bgSrc, /cdp\.setBootstrapReady\(state\.bootstrapReady\)/);
  assert.match(lifeSrc, /resetEmulatedTabs\(state,\s*cdp\)/);
  assert.match(lifeSrc, /clearAgentClipboardScopes\(state,\s*null\)/);
  assert.match(sessionSrc, /reconcileFromHub\(/);
  const trSrc = readFileSync(new URL("../extension/lib/turn_registry.js", import.meta.url), "utf8");
  assert.match(trSrc, /existingTurn\?\.tabId/);
  assert.equal(/\bsetTabAudioKeepalive\s*\(/.test(`${bgSrc}\n${lifeSrc}`), false, "broken audio keepalive must not be invoked");
});

test("V2W0.13: external MCP calls stay isolated from Side Panel tab groups, activeTurnTabId, and turnCreatedTabs", async () => {
  const { executeTool } = await import("../extension/lib/tool_executor.js");
  const { ExtensionPolicy } = await import("../extension/lib/policy.js");
  const { createSwState } = await import("../extension/lib/sw_state.js");

  const tabs = new Map([
    [10, { id: 10, windowId: 1, url: "https://sidepanel-chat.example.com/", title: "Side Panel", active: false, groupId: 77, pinned: false }],
    [20, { id: 20, windowId: 1, url: "https://terminal-cli.example.com/", title: "Terminal CLI", active: true, groupId: -1, pinned: false }],
  ]);
  let nextTabId = 30;
  const groupedCalls = [];
  const prevChrome = globalThis.chrome;
  globalThis.chrome = {
    tabs: {
      get: async (id) => {
        const t = tabs.get(id);
        if (!t) throw new Error(`No tab ${id}`);
        return { ...t };
      },
      query: async (q = {}) => {
        let out = [...tabs.values()];
        if (q.active) out = out.filter((t) => t.active);
        if (typeof q.groupId === "number") out = out.filter((t) => t.groupId === q.groupId);
        if (typeof q.windowId === "number") out = out.filter((t) => t.windowId === q.windowId);
        return out.map((t) => ({ ...t }));
      },
      create: async ({ url = "about:blank", active = true } = {}) => {
        const id = nextTabId++;
        const t = { id, windowId: 1, url, title: "", active: Boolean(active), groupId: -1, pinned: false };
        if (active) {
          for (const existing of tabs.values()) existing.active = false;
        }
        tabs.set(id, t);
        return { ...t };
      },
      update: async (id, patch = {}) => {
        const t = tabs.get(id);
        if (!t) throw new Error(`No tab ${id}`);
        if (patch.active) {
          for (const existing of tabs.values()) existing.active = false;
          t.active = true;
        }
        if (typeof patch.url === "string") t.url = patch.url;
        return { ...t };
      },
      group: async (opts) => {
        groupedCalls.push(opts);
        const gid = opts.groupId ?? 99;
        for (const tid of opts.tabIds || []) {
          const t = tabs.get(tid);
          if (t) t.groupId = gid;
        }
        return gid;
      },
    },
    tabGroups: {
      get: async (gid) => ({ id: gid, windowId: 1, title: "Antigravity", color: "blue" }),
      update: async () => {},
      query: async () => [{ id: 77, windowId: 1, title: "Antigravity", color: "blue" }],
    },
    scripting: {
      executeScript: async () => [{ result: { ok: true, title: "Terminal CLI", text: "CLI body", url: "https://terminal-cli.example.com/" } }],
    },
    sidePanel: { setOptions: async () => {} },
    storage: {
      session: { set: async () => {}, get: async () => ({}) },
      local: { set: async () => {}, get: async () => ({}) },
    },
  };

  try {
    const state = createSwState();
    state.autoGroupTabs = true;
    state.showAgentOverlay = false;
    state.sessionKey = "sess_sidepanel";
    state.activeChatId = "chat_sidepanel";
    state.activeTurnRunning = true;
    state.activeTurnChatId = "chat_sidepanel";
    state.activeTurnSessionKey = "sess_sidepanel";
    state.activeTurnTabId = 10;
    state.sessionGroups.set("sess_sidepanel", {
      groupId: 77,
      windowId: 1,
      groupsByWindow: { 1: 77 },
      title: "Antigravity",
      baseTitle: "Antigravity",
      color: "blue",
      hex: "#3b82f6",
      done: false,
    });
    state.ownedGroupIds.add(77);
    state.tabSessionKeys.set(10, "sess_sidepanel");

    const policy = new ExtensionPolicy();
    policy.updateFromHub({ mode: "unattended" });
    const cdp = {
      attachedTabs: new Set(),
      getPendingDialog: () => null,
      onceDialogOpened: () => ({ promise: new Promise(() => {}), cancel() {} }),
      ensureAttached: async () => {},
      detach: async () => {},
    };
    const ctx = { state, policy, cdp };

    // 1. External MCP read without tab_id targets focused tab 20 (NOT Side Panel turn tab 10) and NEVER groups tab 20
    const readOut = await executeTool(ctx, "browser_get_page_text", {}, { source: "mcp" });
    assert.equal(readOut.currentUrl, "https://terminal-cli.example.com/");
    assert.equal(groupedCalls.length, 0, "external MCP read must never group tabs into Side Panel group");
    assert.equal(tabs.get(20).groupId, -1);
    assert.equal(state.tabSessionKeys.has(20), false);

    // 2. External MCP browser_navigate(new_tab: true) NEVER groups into Side Panel, NEVER overwrites activeTurnTabId,
    //    and NEVER adds the new tab to Side Panel's turnCreatedTabs
    const navOut = await executeTool(
      ctx,
      "browser_navigate",
      { url: "https://external-mcp.example.org/", new_tab: true, wait_until_loaded: false },
      { source: "mcp" }
    );
    const createdId = navOut.result.tab_id;
    assert.equal(groupedCalls.length, 0, "external MCP navigate must never group into Side Panel group");
    assert.equal(tabs.get(createdId).groupId, -1);
    assert.equal(state.tabSessionKeys.has(createdId), false);
    assert.equal(state.activeTurnTabId, 10, "external MCP navigate must never overwrite Side Panel activeTurnTabId");
    assert.equal(state.turnCreatedTabs.has(createdId), false, "external MCP tab must not be auto-closed by Side Panel turn");

    // 3. Side Panel call with chatId="chat_A" groups strictly into chat_A's group even when global state.sessionKey is chat_B
    state.sessionKey = "sess_B";
    state.sessionChats.set("sess_A", { chatId: "chat_A", conversationId: null, transcript: [] });
    state.sessionGroups.set("sess_A", {
      groupId: 88,
      windowId: 1,
      groupsByWindow: { 1: 88 },
      title: "Chat A",
      baseTitle: "Chat A",
      color: "green",
      hex: "#10b981",
      done: false,
    });
    state.ownedGroupIds.add(88);
    await executeTool(
      ctx,
      "browser_navigate",
      { url: "https://chat-a.example.org/", new_tab: true, wait_until_loaded: false },
      { source: "sidepanel", chatId: "chat_A" }
    );
    assert.equal(groupedCalls.length, 1);
    assert.equal(groupedCalls[0].groupId, 88, "Side Panel call must group into its own chat_A group, not global state.sessionKey");
  } finally {
    globalThis.chrome = prevChrome;
  }
});
