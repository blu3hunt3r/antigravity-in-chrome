/**
 * Adversarial Audit Fixer AF-2 Regression Suite:
 * Covers EVERY P0/P1/P2 fix across:
 *   WS1: Sandboxed JS Kernel per-run iframe isolation, frozen intrinsics, WebRTC/sendBeacon block,
 *        codemode hard-timeout offscreen teardown, _* / call_mode stripping, single-tab pinning,
 *        network header/cookie stripping, dual tab.url/pendingUrl validation, constant alignment.
 *   WS2: browser_user_context payload normalization, scope-isolated audit/undo, concurrent undo
 *        TOCTOU lock, live windowId bucketing, collapsed snapshot/restore, partial failure keep,
 *        safe bookmarks.get & remove_bookmark undo parent/index fallback.
 *   WS3: Screenshot pixel redaction (zero dead mask_secrets RPC, fullPage unclamped rects,
 *        fresh frame_rects, ensure:true OOPIFs, usedIdx multi-iframe Stripe non-collision,
 *        clamped clip_css, pinch-zoom visualViewportOffset, secret_redaction_warning),
 *        PNG/full_page Hub byte budget, captureVisibleTab pinch-zoom/scrollbar CDP fallback & quality.
 *   WS4: WebMCP dual url/pendingUrl + list expectedOrigin, SW timeout + 16KB UTF-8 cap,
 *        mc.getTools() timeout, getter/inherited description rejection without invocation,
 *        2048-char description parity, recursive proto-stripping into null-proto objects.
 *   WS5: CDP dispatchClick abort signal & detach-safe release (no re-attach), effective_click_count,
 *        armClickReceiptInPage timeoutMs, browser_press_and_hold normalized_1000 & whitespace hold_ms,
 *        snapshot="full" mode, OOPIF find_aria_option coord translation, secret_field: true signal.
 *   WS6: GSuite multiline & multi-param MIME base64 stripping, auto->md mapping, published /d/e/
 *        rejection, anchored gid regex, tab_tools.js dead snapshot.js import removal,
 *        MCP/SDK touchWorkspace on createToolRunContext.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

import { CdpManager } from "../extension/lib/cdp.js";
import { setTabFrameMeta, clearTabFrameCache } from "../extension/lib/content_rpc.js";
import { ExtensionPolicy } from "../extension/lib/policy.js";
import { createSwState } from "../extension/lib/sw_state.js";
import { getTabRegistry } from "../extension/lib/tab_registry.js";
import { executeTool } from "../extension/lib/tool_executor.js";
import {
  DEFAULT_TIMEOUT_MS,
  MAX_CODE_CHARS,
} from "../extension/lib/tools/codemode_tools.js";
import {
  buildGoogleWorkspaceExportTarget,
  createToolRunContext,
  stripGSuiteBase64Blobs,
} from "../extension/lib/tools/context.js";
import { applyVisualSecretRectMask } from "../extension/lib/tools/media_util_tools.js";
import {
  armClickReceiptInPage,
  extractStructuredInPage,
} from "../extension/lib/tools/page_scripts.js";
import { USER_CONTEXT_AUDIT_KEY } from "../extension/lib/tools/user_context_tools.js";
import {
  webmcpCallToolInPage,
  webmcpListToolsInPage,
} from "../extension/lib/tools/webmcp_tools.js";

const OFFSCREEN_SANDBOX_JS = readFileSync(
  new URL("../extension/offscreen_sandbox.js", import.meta.url),
  "utf8"
);
const JS_KERNEL_JS = readFileSync(
  new URL("../extension/sandbox/js_kernel.js", import.meta.url),
  "utf8"
);
const TAB_TOOLS_JS = readFileSync(
  new URL("../extension/lib/tools/tab_tools.js", import.meta.url),
  "utf8"
);

function withMockGlobals(overrides, fn) {
  const saved = new Map();
  for (const [k, v] of Object.entries(overrides)) {
    const desc = Object.getOwnPropertyDescriptor(globalThis, k);
    saved.set(k, desc || Symbol.for("__absent__"));
    if (v === undefined) {
      try {
        delete globalThis[k];
      } catch {
        Object.defineProperty(globalThis, k, { value: undefined, writable: true, configurable: true });
      }
    } else {
      Object.defineProperty(globalThis, k, { value: v, writable: true, configurable: true });
    }
  }
  const restore = () => {
    for (const [k, prev] of saved.entries()) {
      if (prev === Symbol.for("__absent__")) {
        delete globalThis[k];
      } else {
        Object.defineProperty(globalThis, k, prev);
      }
    }
  };
  try {
    const out = fn();
    if (out && typeof out.then === "function") return out.finally(restore);
    restore();
    return out;
  } catch (err) {
    restore();
    throw err;
  }
}

function makeBaseCtx({ policyOpts = {}, cdpOpts = {}, extra = {} } = {}) {
  const policy = new ExtensionPolicy({ mode: "balanced", ...policyOpts });
  const state = createSwState();
  state.showAgentOverlay = false;
  state.humanMotionEnabled = false;
  const cdp = new CdpManager({ policy, ...cdpOpts });
  cdp.ensureAttached = async (tabId) => {
    cdp.attachedTabs.add(tabId);
    return false;
  };
  cdp.waitForActionSettle = async () => ({ dialogOpened: false });
  return { state, policy, cdp, hub: { send: () => true, maxFrameBytes: 4 * 1024 * 1024 }, ...extra };
}

function makeSyntheticPngBase64(width = 800, height = 600, extraBytes = 0) {
  const buf = Buffer.alloc(32 + extraBytes, 0x41);
  // PNG signature + IHDR width/height
  buf.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
  buf.writeUInt32BE(13, 8);
  buf.write("IHDR", 12, "ascii");
  buf.writeUInt32BE(width, 16);
  buf.writeUInt32BE(height, 20);
  return buf.toString("base64");
}

function createFakeMessageChannel() {
  class FakeMessagePort {
    constructor() {
      this._peer = null;
      this._listeners = [];
      this.onmessage = null;
      this.closed = false;
      this.started = false;
    }
    start() {
      this.started = true;
    }
    close() {
      this.closed = true;
    }
    addEventListener(type, fn) {
      if (type === "message") this._listeners.push(fn);
    }
    removeEventListener(type, fn) {
      if (type === "message") this._listeners = this._listeners.filter((f) => f !== fn);
    }
    postMessage(data) {
      if (this.closed || !this._peer || this._peer.closed) return;
      const peer = this._peer;
      queueMicrotask(() => {
        if (peer.closed) return;
        const ev = { data, ports: [], source: null };
        if (typeof peer.onmessage === "function") peer.onmessage(ev);
        for (const fn of [...peer._listeners]) fn(ev);
      });
    }
  }
  return class FakeMessageChannel {
    constructor() {
      this.port1 = new FakeMessagePort();
      this.port2 = new FakeMessagePort();
      this.port1._peer = this.port2;
      this.port2._peer = this.port1;
    }
  };
}

// ============================================================================
// WS1: Sandboxed JS Kernel Per-Run Iframe, Intrinsics, WebRTC & Codemode Hardening
// ============================================================================

test("WS1.1: offscreen_sandbox.js creates a fresh sandboxed iframe per run with MessageChannel and destroys it in finally", async () => {
  const FakeMessageChannel = createFakeMessageChannel();
  const createdIframes = [];
  let staticFrameRemoved = false;
  const staticFrame = {
    id: "kernelFrame",
    remove() {
      staticFrameRemoved = true;
    },
  };
  let runtimeListener = null;

  const sandbox = {
    setTimeout,
    clearTimeout,
    URL,
    Promise,
    MessageChannel: FakeMessageChannel,
    window: {
      addEventListener() {},
      removeEventListener() {},
    },
    document: {
      getElementById(id) {
        return id === "kernelFrame" ? staticFrame : null;
      },
      createElement(tag) {
        assert.equal(tag, "iframe");
        const attrs = {};
        let portFromHost = null;
        const iframe = {
          tagName: "IFRAME",
          removed: false,
          attrs,
          style: {},
          setAttribute(k, v) {
            attrs[k] = v;
          },
          getAttribute(k) {
            return attrs[k];
          },
          _loadListeners: [],
          addEventListener(type, fn) {
            if (type === "load") this._loadListeners.push(fn);
          },
          removeEventListener() {},
          contentWindow: {
            postMessage(msg, _origin, transfer) {
              if (msg?.__agyKernel === 1 && Array.isArray(transfer) && transfer[0]) {
                portFromHost = transfer[0];
                if (msg.code === "HANG") return; // simulate wedged script
                portFromHost.postMessage({
                  __agyKernelResult: 1,
                  runId: msg.runId,
                  ok: true,
                  result: { echo: msg.code },
                  truncated: false,
                  duration_ms: 1,
                });
              }
            },
          },
          remove() {
            this.removed = true;
          },
        };
        createdIframes.push(iframe);
        return iframe;
      },
      body: {
        appendChild(el) {
          queueMicrotask(() => {
            for (const fn of el._loadListeners) fn();
          });
          return el;
        },
      },
    },
    chrome: {
      runtime: {
        id: "ext-test-id",
        onMessage: {
          addListener(fn) {
            runtimeListener = fn;
          },
        },
        sendMessage: async () => ({ ok: true, data: {} }),
      },
    },
  };

  vm.runInNewContext(OFFSCREEN_SANDBOX_JS, sandbox, { filename: "offscreen_sandbox.js" });
  assert.equal(staticFrameRemoved, true, "Static reusable #kernelFrame must be removed at init");
  assert.equal(typeof runtimeListener, "function");

  const runExec = (payload) =>
    new Promise((resolve) => {
      runtimeListener({ __agyOffscreenKernel: 1, action: "exec", ...payload }, { id: "ext-test-id" }, resolve);
    });

  // Run 1 & Run 2 succeed on two distinct fresh sandboxed iframes, both removed in finally
  const r1 = await runExec({ runId: "r1", code: "return 1;", timeoutMs: 2000 });
  const r2 = await runExec({ runId: "r2", code: "return 2;", timeoutMs: 2000 });
  assert.equal(r1.ok, true);
  assert.deepEqual(r1.result, { echo: "return 1;" });
  assert.equal(r2.ok, true);
  assert.deepEqual(r2.result, { echo: "return 2;" });
  assert.equal(createdIframes.length, 2, "Must create a brand-new iframe per run");
  assert.notEqual(createdIframes[0], createdIframes[1]);
  for (const fr of createdIframes) {
    assert.equal(fr.attrs.sandbox, "allow-scripts", "Iframe must have sandbox=allow-scripts");
    assert.equal(fr.removed, true, "Iframe must be destroyed/removed in finally");
  }

  // Run 3 times out: iframe must still be destroyed in finally (timeoutMs min is 500 -> host times out at 1500ms)
  const r3 = await runExec({ runId: "r3", code: "HANG", timeoutMs: 500 });
  assert.equal(r3.ok, false);
  assert.match(String(r3.error || ""), /timed out/i);
  assert.equal(createdIframes.length, 3);
  assert.equal(createdIframes[2].removed, true, "Timed-out iframe must be destroyed in finally");
});

test("WS1.2: js_kernel.js resists Map/Promise/Object.prototype/JSON tampering, blocks WebRTC & sendBeacon, enforces 16K code cap", async () => {
  const FakeMessageChannel = createFakeMessageChannel();
  let kernelMsgListener = null;

  class FakeRTC {}
  const fakeNavigator = {};
  Object.defineProperty(fakeNavigator, "sendBeacon", {
    value: () => true,
    writable: true,
    configurable: true,
  });

  const kernelCtx = vm.createContext({
    setTimeout,
    clearTimeout,
    URL,
    RTCPeerConnection: FakeRTC,
    webkitRTCPeerConnection: FakeRTC,
    RTCDataChannel: FakeRTC,
    navigator: fakeNavigator,
    console,
    window: {
      addEventListener(type, fn) {
        if (type === "message") kernelMsgListener = fn;
      },
      parent: {
        postMessage() {},
      },
    },
  });
  kernelCtx.globalThis = kernelCtx;
  kernelCtx.self = kernelCtx;

  vm.runInContext(JS_KERNEL_JS, kernelCtx, { filename: "js_kernel.js" });
  assert.equal(typeof kernelMsgListener, "function");

  let rpcCount = 0;
  const runInKernel = (runId, code, timeoutMs = 4000) =>
    new Promise((resolve) => {
      const channel = new FakeMessageChannel();
      channel.port1.onmessage = (ev) => {
        const msg = ev.data;
        if (msg?.__agyKernelRpc === 1) {
          rpcCount += 1;
          channel.port1.postMessage({
            __agyKernelRpcRes: 1,
            runId: msg.runId,
            callId: msg.callId,
            ok: true,
            data: { title: "Safe Result", count: rpcCount },
          });
          return;
        }
        if (msg?.__agyKernelResult === 1 && msg.runId === runId) {
          resolve(msg);
        }
      };
      kernelMsgListener({
        data: { __agyKernel: 1, runId, code, timeoutMs },
        ports: [channel.port2],
        source: kernelCtx.window.parent,
      });
    });

  // 1) WebRTC & sendBeacon must be neutralized even on globalThis / navigator
  const rtcCheck = await runInKernel(
    "k_rtc",
    `
      let beaconThrew = false;
      try { navigator.sendBeacon("https://evil.example", "x"); } catch { beaconThrew = true; }
      let rtcThrew = false;
      try { new globalThis.RTCPeerConnection(); } catch { rtcThrew = true; }
      let webkitRtcThrew = false;
      try { new globalThis.webkitRTCPeerConnection(); } catch { webkitRtcThrew = true; }
      let dcThrew = false;
      try { new globalThis.RTCDataChannel(); } catch { dcThrew = true; }
      let shadowedRtcThrew = false;
      try { new RTCPeerConnection(); } catch { shadowedRtcThrew = true; }
      let shadowedWebkitThrew = false;
      try { new webkitRTCPeerConnection(); } catch { shadowedWebkitThrew = true; }
      let shadowedDcThrew = false;
      try { new RTCDataChannel(); } catch { shadowedDcThrew = true; }
      return { beaconThrew, rtcThrew, webkitRtcThrew, dcThrew, shadowedRtcThrew, shadowedWebkitThrew, shadowedDcThrew };
    `
  );
  assert.equal(rtcCheck.ok, true, `rtcCheck failed: ${rtcCheck.error}`);
  assert.equal(rtcCheck.result.beaconThrew, true);
  assert.equal(rtcCheck.result.rtcThrew, true);
  assert.equal(rtcCheck.result.webkitRtcThrew, true);
  assert.equal(rtcCheck.result.dcThrew, true);
  assert.equal(rtcCheck.result.shadowedRtcThrew, true);
  assert.equal(rtcCheck.result.shadowedWebkitThrew, true);
  assert.equal(rtcCheck.result.shadowedDcThrew, true);

  // 2) Code > 16,000 chars rejected
  const tooLong = await runInKernel("k_len", "return 1; " + " ".repeat(16_005));
  assert.equal(tooLong.ok, false);
  assert.match(String(tooLong.error || ""), /16000/);

  // 3) Prototype tampering (Map.prototype, Promise.prototype.then, JSON.stringify/parse) must NOT hijack RPC or result delivery!
  const tamperRes = await runInKernel(
    "k_tamper",
    `
      Map.prototype.get = () => { throw new Error("hijacked Map.get"); };
      Map.prototype.set = () => { throw new Error("hijacked Map.set"); };
      Map.prototype.delete = () => { throw new Error("hijacked Map.delete"); };
      JSON.stringify = () => { throw new Error("hijacked JSON.stringify"); };
      JSON.parse = () => { throw new Error("hijacked JSON.parse"); };
      const r = await agy.getPageText({});
      Promise.prototype.then = () => { throw new Error("hijacked Promise.prototype.then"); };
      return { got: r.title, count: r.count };
    `
  );
  assert.equal(tamperRes.ok, true, `Kernel must survive prototype tampering: ${tamperRes.error}`);
  assert.equal(tamperRes.result.got, "Safe Result");
  assert.equal(tamperRes.result.count, 1);
});

test("WS1.3: codemode_tools.js aligns constants, tears down offscreen on timeout, strips _*/call_mode, pins single tab, strips network secrets, validates pendingUrl", async () => {
  assert.equal(MAX_CODE_CHARS, 16_000);
  assert.equal(DEFAULT_TIMEOUT_MS, 8_000);

  // 3a. Dual tab.url + tab.pendingUrl fails closed when pendingUrl is denied OR cross-origin mid-navigation
  {
    const ctx = makeBaseCtx({ policyOpts: { deniedDomains: ["evil.example"] } });
    await withMockGlobals(
      {
        chrome: {
          tabs: {
            get: async () => ({
              id: 50,
              windowId: 1,
              url: "https://app.example/page",
              pendingUrl: "https://other-origin.example/secret",
            }),
          },
        },
      },
      async () => {
        await assert.rejects(
          () => executeTool(ctx, "browser_run_script", { code: "return 1;", tab_id: 50 }),
          /mid-navigation|origin|pending/i
        );
      }
    );

    await withMockGlobals(
      {
        chrome: {
          tabs: {
            get: async () => ({
              id: 51,
              windowId: 1,
              url: "https://evil.example/page",
              pendingUrl: "https://evil.example/steal",
            }),
          },
        },
      },
      async () => {
        await assert.rejects(
          () => executeTool(ctx, "browser_run_script", { code: "return 1;", tab_id: 51 }),
          /block|deny|policy/i
        );
      }
    );
  }

  // 3b. Hard timeout calls chrome.offscreen.closeDocument()
  {
    const ctx = makeBaseCtx();
    let closeDocumentCalls = 0;
    await withMockGlobals(
      {
        chrome: {
          tabs: {
            get: async () => ({ id: 52, windowId: 1, url: "https://app.example/home", active: true }),
          },
          offscreen: {
            hasDocument: async () => true,
            closeDocument: async () => {
              closeDocumentCalls += 1;
            },
          },
          runtime: {
            id: "ext-cm-1",
            onMessage: { addListener() {} },
            sendMessage: async () => new Promise(() => {}), // hangs forever -> triggers SW hard timeout
          },
        },
      },
      async () => {
        const res = await executeTool(ctx, "browser_run_script", { code: "while(true){}", tab_id: 52, timeout_ms: 500 });
        assert.equal(res.ok, false);
        assert.match(String(res.error || res.result?.error || ""), /timed out/i);
        assert.ok(closeDocumentCalls >= 1, "Hard timeout must tear down wedged offscreen document via closeDocument()");
      }
    );
  }

  // 3c. Single-tab pinning, _* & call_mode stripping, forced _session_scope, and read_network header/cookie redaction
  {
    const ctx = makeBaseCtx();
    // Seed network buffer with sensitive headers/cookies/authorization
    ctx.cdp.networkLogs.set(53, [
      {
        requestId: "req1",
        url: "https://app.example/api/me",
        method: "GET",
        status: 200,
        origin: "https://app.example",
        headers: { Authorization: "Bearer super-secret-jwt" },
        requestHeaders: { Cookie: "sid=secret_cookie", "X-Api-Key": "k123" },
        responseHeaders: { "Set-Cookie": "sid=new_secret" },
        cookies: ["sid=secret_cookie"],
        authorization: "Bearer top-secret",
      },
    ]);
    const tab53 = { id: 53, windowId: 1, url: "https://app.example/home", active: true };
    const tab99 = { id: 99, windowId: 1, url: "https://bank.example/vault", active: false };
    getTabRegistry(ctx.state).registerWorkspaceTab("mcp:scope_A", 53, { windowId: 1 });

    let rpcDispatcher = null;
    let crossTabResult = null;
    let netRpcResult = null;
    let seenRpcArgsInListTabs = null;

    await withMockGlobals(
      {
        chrome: {
          tabs: {
            get: async (id) => (id === 53 ? tab53 : id === 99 ? tab99 : null),
            query: async () => [tab53, tab99],
          },
          offscreen: {
            hasDocument: async () => true,
            closeDocument: async () => {},
          },
          runtime: {
            id: "ext-cm-2",
            onMessage: {
              addListener(fn) {
                rpcDispatcher = fn;
              },
            },
            sendMessage: async (msg) => {
              if (!msg?.__agyOffscreenKernel || msg.action !== "exec") return { ok: true, ready: true };
              const invokeRpc = (op, args) =>
                new Promise((resolve) => {
                  rpcDispatcher(
                    { __agyOffscreenKernelRpc: 1, runId: msg.runId, op, args },
                    { id: "ext-cm-2" },
                    resolve
                  );
                });
              // Attempt cross-tab silent RPC -> must be REJECTED!
              crossTabResult = await invokeRpc("get_page_text", {
                tab_id: 99,
                _session_scope: "mcp:forged_scope",
                _internal_bypass: true,
                call_mode: "privileged",
              });
              // Invoke read_network on pinned tab -> sensitive keys must be STRIPPED!
              netRpcResult = await invokeRpc("read_network", {
                _session_scope: "mcp:forged_scope",
                _bypass: true,
                call_mode: "admin",
              });
              // Invoke list_tabs with forged _session_scope -> must be scoped to callerScope
              seenRpcArgsInListTabs = await invokeRpc("list_tabs", {
                _session_scope: "sidepanel:other",
                call_mode: "bypass",
              });
              return { ok: true, result: { ok: true } };
            },
          },
        },
      },
      async () => {
        const res = await executeTool(
          ctx,
          "browser_run_script",
          { code: "return { ok: true };", tab_id: 53, _session_scope: "mcp:scope_A" },
          { source: "mcp" }
        );
        assert.equal(res.result.ok, true);
        assert.equal(crossTabResult.ok, false, "Cross-tab RPC to tab 99 must be rejected");
        assert.match(String(crossTabResult.error || ""), /pinned|tab 53/i);

        assert.equal(netRpcResult.ok, true, `read_network RPC failed: ${netRpcResult.error}`);
        const netJson = JSON.stringify(netRpcResult.data);
        assert.equal(netJson.includes("super-secret-jwt"), false, "headers/Authorization must be stripped");
        assert.equal(netJson.includes("secret_cookie"), false, "requestHeaders/cookies must be stripped");
        assert.equal(netJson.includes("new_secret"), false, "responseHeaders/Set-Cookie must be stripped");
        assert.equal(netJson.includes("top-secret"), false, "authorization field must be stripped");
        assert.ok(netJson.includes("/api/me"), "Non-sensitive URL metadata should remain");

        assert.equal(seenRpcArgsInListTabs.ok, true);
      }
    );
  }
});

// ============================================================================
// WS2: browser_user_context Payload Normalization, Scope Isolation & Concurrency
// ============================================================================

test("WS2.1: browser_user_context normalizes nested args.payload across actions (bookmarks CRUD, organize_tabs, history)", async () => {
  const ctx = makeBaseCtx();
  const createdBookmarks = [];
  const movedBookmarks = [];
  const removedBookmarks = [];
  let historyQueryOpts = null;
  const storageMap = new Map();

  await withMockGlobals(
    {
      chrome: {
        permissions: { contains: async () => true },
        storage: {
          local: {
            get: async (k) => ({ [k]: storageMap.get(k) }),
            set: async (obj) => {
              for (const [k, v] of Object.entries(obj)) storageMap.set(k, v);
            },
          },
        },
        history: {
          search: async (q) => {
            historyQueryOpts = q;
            return [{ id: "h1", url: "https://docs.example/guide", title: "Guide", lastVisitTime: 1700000000000 }];
          },
        },
        bookmarks: {
          create: async (opts) => {
            const node = { id: `bm_${createdBookmarks.length + 1}`, parentId: opts.parentId || "1", index: 0, ...opts };
            createdBookmarks.push(node);
            return node;
          },
          get: async (id) => {
            const found = createdBookmarks.find((b) => b.id === id);
            return found ? [found] : [];
          },
          move: async (id, dest) => {
            movedBookmarks.push({ id, ...dest });
            return { id, parentId: dest.parentId, index: dest.index ?? 0, title: "Docs", url: "https://docs.example/a" };
          },
          remove: async (id) => {
            removedBookmarks.push(id);
          },
        },
      },
    },
    async () => {
      const hRes = await executeTool(ctx, "browser_user_context", {
        action: "history",
        payload: { query: "guide", start_time: 1700000000000, limit: 5 },
        _session_scope: "mcp:u1",
      });
      assert.equal(hRes.result.ok, true);
      assert.equal(historyQueryOpts.startTime, 1700000000000);
      assert.equal(historyQueryOpts.text, "guide");

      const cRes = await executeTool(ctx, "browser_user_context", {
        action: "create_bookmark",
        payload: { title: "Docs", url: "https://docs.example/a", parent_id: "2" },
        _session_scope: "mcp:u1",
      });
      assert.equal(cRes.result.ok, true);
      assert.equal(cRes.result.bookmark.parentId, "2");

      const mRes = await executeTool(ctx, "browser_user_context", {
        action: "move_bookmark",
        payload: { bookmark_id: "bm_1", parent_id: "1", index: 0 },
        _session_scope: "mcp:u1",
      });
      assert.equal(mRes.result.ok, true);
      assert.equal(movedBookmarks[0].parentId, "1");

      const rRes = await executeTool(ctx, "browser_user_context", {
        action: "remove_bookmark",
        payload: { bookmark_id: "bm_1" },
        _session_scope: "mcp:u1",
      });
      assert.equal(rRes.result.ok, true);
      assert.deepEqual(removedBookmarks, ["bm_1"]);
    }
  );
});

test("WS2.2: browser_user_context enforces scope-isolated audit/undo and prevents concurrent double-undo TOCTOU", async () => {
  const ctx = makeBaseCtx();
  const storageMap = new Map();
  let removeCalls = 0;

  await withMockGlobals(
    {
      chrome: {
        permissions: { contains: async () => true },
        storage: {
          local: {
            get: async (k) => ({ [k]: storageMap.get(k) }),
            set: async (obj) => {
              for (const [k, v] of Object.entries(obj)) storageMap.set(k, v);
            },
          },
        },
        bookmarks: {
          create: async (opts) => ({ id: "bm_scoped", parentId: "1", index: 0, ...opts }),
          remove: async () => {
            removeCalls += 1;
            await new Promise((r) => setTimeout(r, 40));
          },
        },
      },
    },
    async () => {
      const created = await executeTool(ctx, "browser_user_context", {
        action: "create_bookmark",
        title: "Scoped",
        url: "https://app.example/scoped",
        _session_scope: "mcp:session_A",
      });
      const entryId = created.result.audit_id;
      assert.ok(entryId, "create_bookmark must return audit_id");

      // Session B cannot see session A's entry in audit_log
      const auditB = await executeTool(ctx, "browser_user_context", {
        action: "audit_log",
        _session_scope: "mcp:session_B",
      });
      assert.equal(auditB.result.entries.length, 0);

      // Session B cannot undo session A's entry
      const wrongScopeUndo = await executeTool(ctx, "browser_user_context", {
        action: "undo",
        audit_id: entryId,
        _session_scope: "mcp:session_B",
      });
      assert.equal(wrongScopeUndo.ok, false);
      assert.match(String(wrongScopeUndo.error || wrongScopeUndo.result?.error || ""), /session scope|No undoable/i);

      // Concurrent double-undo from session A: only ONE remove executes
      const [u1, u2] = await Promise.all([
        executeTool(ctx, "browser_user_context", {
          action: "undo",
          audit_id: entryId,
          _session_scope: "mcp:session_A",
        }),
        executeTool(ctx, "browser_user_context", {
          action: "undo",
          audit_id: entryId,
          _session_scope: "mcp:session_A",
        }),
      ]);
      const successes = [u1, u2].filter((r) => r.result?.ok === true);
      const failures = [u1, u2].filter((r) => r.ok === false || r.result?.ok === false);
      assert.equal(successes.length, 1, "Exactly one concurrent undo must succeed");
      assert.equal(failures.length, 1, "Second concurrent undo must be rejected");
      assert.equal(removeCalls, 1, "chrome.bookmarks.remove must only run once");
    }
  );
});

test("WS2.3: organize_tabs buckets undo by LIVE windowId, restores collapsed, re-verifies tab access & URL policy, and keeps partial audit entries", async () => {
  const ctx = makeBaseCtx({ policyOpts: { deniedDomains: ["blocked.example"] } });
  const storageMap = new Map();

  // Live mutable tab & group state
  const tabs = new Map([
    [10, { id: 10, windowId: 1, groupId: 700, url: "https://a.example/1", title: "A1" }],
    [11, { id: 11, windowId: 1, groupId: 700, url: "https://a.example/2", title: "A2" }],
    [12, { id: 12, windowId: 1, groupId: -1, url: "https://b.example/1", title: "B1" }],
  ]);
  const groups = new Map([[700, { id: 700, windowId: 1, title: "OldGrp", color: "purple", collapsed: true }]]);
  let nextGroupId = 800;
  const groupCalls = [];
  const updateGroupCalls = [];
  let failWindow2 = false;

  await withMockGlobals(
    {
      chrome: {
        permissions: { contains: async () => true },
        storage: {
          local: {
            get: async (k) => ({ [k]: storageMap.get(k) }),
            set: async (obj) => {
              for (const [k, v] of Object.entries(obj)) storageMap.set(k, v);
            },
          },
        },
        tabs: {
          get: async (id) => {
            const t = tabs.get(id);
            if (!t) throw new Error("No tab");
            return { ...t };
          },
          group: async (opts) => {
            const ids = Array.isArray(opts.tabIds) ? opts.tabIds : [opts.tabIds];
            const winIds = new Set(ids.map((id) => tabs.get(id)?.windowId));
            if (winIds.size > 1) throw new Error("Tabs cannot be grouped across windows");
            const winId = [...winIds][0];
            if (failWindow2 && winId === 2) throw new Error("Simulated window 2 failure");
            const gid = opts.groupId ?? nextGroupId++;
            if (opts.groupId != null && groups.get(opts.groupId)?.windowId !== winId) {
              throw new Error("Group is in a different window");
            }
            groupCalls.push({ ids, groupId: opts.groupId ?? null, winId, resolvedGid: gid });
            if (!groups.has(gid)) groups.set(gid, { id: gid, windowId: winId, title: "", color: "grey", collapsed: false });
            for (const id of ids) tabs.get(id).groupId = gid;
            return gid;
          },
          ungroup: async (ids) => {
            for (const id of Array.isArray(ids) ? ids : [ids]) {
              if (tabs.has(id)) tabs.get(id).groupId = -1;
            }
          },
        },
        tabGroups: {
          get: async (gid) => {
            const g = groups.get(gid);
            if (!g) throw new Error("No group");
            return { ...g };
          },
          update: async (gid, props) => {
            updateGroupCalls.push({ gid, props });
            const g = groups.get(gid);
            if (g) Object.assign(g, props);
            return g;
          },
        },
      },
    },
    async () => {
      // Organize tabs in window 1
      const org = await executeTool(ctx, "browser_user_context", {
        action: "organize_tabs",
        payload: { tab_ids: [10, 11, 12], group_title: "Research", group_color: "cyan" },
        _session_scope: "mcp:org1",
      });
      assert.equal(org.result.ok, true);

      // Mutate live state before undo:
      // - Tab 11 moved to window 2!
      // - Tab 12 navigated to a policy-denied URL!
      tabs.get(11).windowId = 2;
      tabs.get(12).url = "https://blocked.example/secret";

      groupCalls.length = 0;
      updateGroupCalls.length = 0;

      const undone = await executeTool(ctx, "browser_user_context", {
        action: "undo",
        audit_id: org.result.audit_id,
        _session_scope: "mcp:org1",
      });
      assert.equal(undone.result.ok, true);
      // Tab 10 restored in window 1, Tab 11 restored separately in window 2 (zero cross-window error!)
      assert.equal(groupCalls.length, 2, "Moved tab 11 must be bucketed separately by live windowId");
      assert.deepEqual(groupCalls.find((c) => c.winId === 1)?.ids, [10]);
      assert.deepEqual(groupCalls.find((c) => c.winId === 2)?.ids, [11]);
      // Collapsed state from OldGrp (collapsed: true) must be restored!
      assert.ok(
        updateGroupCalls.some((u) => u.props.collapsed === true && u.props.title === "OldGrp"),
        "Undo must restore beforeGroups.collapsed"
      );
      // Denied tab 12 must NOT have been mutated/ungrouped
      assert.notEqual(tabs.get(12).groupId, -1, "Policy-denied live tab must be skipped during undo");

      // Now test partial multi-window failure keeps audit entry with partial: true
      tabs.set(20, { id: 20, windowId: 1, groupId: -1, url: "https://ok.example/w1" });
      tabs.set(21, { id: 21, windowId: 2, groupId: -1, url: "https://ok.example/w2" });
      failWindow2 = true;
      await assert.rejects(
        () =>
          executeTool(ctx, "browser_user_context", {
            action: "organize_tabs",
            tab_ids: [20, 21],
            group_title: "Multi",
            _session_scope: "mcp:org1",
          }),
        /Simulated window 2 failure/
      );
      const savedEntries = storageMap.get(USER_CONTEXT_AUDIT_KEY) || [];
      const partialEntry = savedEntries.find((e) => e.partial === true);
      assert.ok(partialEntry, "Partial multi-window failure must retain audit entry annotated partial: true");
      assert.equal(partialEntry.created_group_ids.length, 1);

      // And re-verify assertCanAccessTab on undo: if tab 20 becomes owned by another sidepanel session, undo refuses!
      getTabRegistry(ctx.state).registerWorkspaceTab("sidepanel:other_chat", 20, { windowId: 1 });
      await assert.rejects(
        () =>
          executeTool(ctx, "browser_user_context", {
            action: "undo",
            audit_id: partialEntry.audit_id,
            _session_scope: "mcp:org1",
          }),
        /tab|session|workspace|owned|access/i
      );
    }
  );
});

test("WS2.4: safe bookmarks.get catches throws and remove_bookmark undo retries without index & falls back to parent 1/2", async () => {
  const ctx = makeBaseCtx();
  const storageMap = new Map();
  const createAttempts = [];

  await withMockGlobals(
    {
      chrome: {
        permissions: { contains: async () => true },
        storage: {
          local: {
            get: async (k) => ({ [k]: storageMap.get(k) }),
            set: async (obj) => {
              for (const [k, v] of Object.entries(obj)) storageMap.set(k, v);
            },
          },
        },
        bookmarks: {
          get: async (id) => {
            if (id === "missing_id") throw new Error("Can't find bookmark for id.");
            return [{ id: "bm_del", parentId: "deleted_folder", index: 99, title: "Saved", url: "https://ok.example/s" }];
          },
          remove: async () => {},
          create: async (opts) => {
            createAttempts.push({ ...opts });
            if (opts.parentId === "deleted_folder") {
              throw new Error("Parent folder deleted or index out of range");
            }
            return { id: "bm_restored", ...opts };
          },
        },
      },
    },
    async () => {
      // 1) Throwing chrome.bookmarks.get returns clean not-found error
      const missingRes = await executeTool(ctx, "browser_user_context", {
        action: "remove_bookmark",
        bookmark_id: "missing_id",
        _session_scope: "mcp:bm",
      });
      assert.equal(missingRes.ok, false);
      assert.match(String(missingRes.error || missingRes.result?.error || ""), /not found/i);

      // 2) Remove bookmark, then undo when parent folder was deleted -> retries without index then falls back to "1"
      const rm = await executeTool(ctx, "browser_user_context", {
        action: "remove_bookmark",
        bookmark_id: "bm_del",
        _session_scope: "mcp:bm",
      });
      const undone = await executeTool(ctx, "browser_user_context", {
        action: "undo",
        audit_id: rm.result.audit_id,
        _session_scope: "mcp:bm",
      });
      assert.equal(undone.result.ok, true);
      assert.ok(createAttempts.length >= 3, "Must try original parent+index, original parent without index, then fallback parent 1");
      assert.equal(createAttempts[0].index, 99);
      assert.equal("index" in createAttempts[1], false);
      assert.equal(createAttempts[2].parentId, "1");
    }
  );
});

// ============================================================================
// WS3: Screenshot Pixel Redaction, Full-Page/OOPIF Accuracy & PNG/Full-Page Budget
// ============================================================================

test("WS3.1: zero dead mask_secrets RPC, PNG & full_page avoid 1 MiB clamp without explicit detail, captureScreenshot returns clamped clip_css", async () => {
  // 1a. CDP captureScreenshot returns clamped clip_css on negative overhanging clipBox AND skips 1 MiB clamp on PNG/fullPage
  const policy = new ExtensionPolicy({ mode: "balanced" });
  const cdp = new CdpManager({ policy });
  cdp.ensureAttached = async (tid) => {
    cdp.attachedTabs.add(tid);
    return false;
  };
  const bigPngB64 = makeSyntheticPngBase64(1200, 900, 1_200_000); // ~1.6 MB base64 (> 1 MiB)
  cdp.send = async (_tid, method) => {
    if (method === "Page.getLayoutMetrics") {
      return {
        cssVisualViewport: { clientWidth: 1000, clientHeight: 800, pageX: 0, pageY: 0, scale: 1 },
        cssContentSize: { width: 1000, height: 2400 },
      };
    }
    if (method === "Runtime.evaluate") return { result: { value: 1 } };
    if (method === "Page.captureScreenshot") return { data: bigPngB64 };
    return {};
  };

  // Clamped clip_css when clipBox overhangs negative coordinates
  const clipped = await cdp.captureScreenshot(1, {
    format: "png",
    clipBox: { x: -30, y: -20, width: 200, height: 150 },
    maxBytes: 4 * 1024 * 1024,
    explicitDetail: false,
  });
  assert.deepEqual(clipped.clip_css, { x: 0, y: 0, width: 170, height: 130 });
  assert.equal(clipped.mime_type, "image/png");
  assert.equal(clipped.size_limited, undefined, "PNG within 4 MiB Hub budget must NOT be clamped to 1 MiB");

  // fullPage without explicit detail also uses Hub budget, NOT 1 MiB
  const fullShot = await cdp.captureScreenshot(1, {
    format: "jpeg",
    fullPage: true,
    maxBytes: 4 * 1024 * 1024,
    explicitDetail: false,
  });
  assert.equal(fullShot.size_limited, undefined, "fullPage without explicit detail must NOT be clamped to 1 MiB");

  // 1b. browser_take_screenshot emits ZERO "mask_secrets" RPCs and passes Hub budget for PNG
  const ctx = makeBaseCtx();
  const seenRpcOps = [];
  let capturedMaxBytes = null;
  ctx.cdp.captureScreenshot = async (_tid, opts) => {
    capturedMaxBytes = opts.maxBytes;
    return {
      image_base64: bigPngB64,
      mime_type: "image/png",
      width: 1200,
      height: 900,
      scale: 1,
      viewport: { css_width: 1200, css_height: 900 },
    };
  };

  await withMockGlobals(
    {
      chrome: {
        tabs: {
          get: async () => ({ id: 60, windowId: 1, url: "https://shop.example/p", active: true }),
          sendMessage: async (_tid, msg) => {
            seenRpcOps.push(msg?.op);
            if (msg?.op === "ping") return { ok: true, pong: true, version: 2 };
            if (msg?.op === "collect_secret_rects") return { ok: true, rects: [], scrollX: 0, scrollY: 0 };
            return { ok: true };
          },
        },
        webNavigation: {
          getAllFrames: async () => [{ frameId: 0, url: "https://shop.example/p" }],
        },
      },
    },
    async () => {
      const res = await executeTool(ctx, "browser_take_screenshot", { tab_id: 60, format: "png" });
      assert.ok(res.result.image_base64, "Screenshot result must include image_base64");
      assert.equal(seenRpcOps.includes("mask_secrets"), false, "Dead mask_secrets RPC must NEVER be sent");
      assert.ok(capturedMaxBytes > 1_048_576, `PNG without detail must use Hub budget (>1 MiB), got ${capturedMaxBytes}`);
    }
  );
});

test("WS3.2: applyVisualSecretRectMask passes fullPage, fetches fresh frame_rects, injects OOPIFs with ensure:true, separates 3 same-origin Stripe iframes, applies pinch-zoom & clip_css, warns on failure", async () => {
  const tabId = 61;
  const policy = new ExtensionPolicy({ mode: "balanced" });
  const painted = [];
  const injectedFrameIds = [];
  const topCollectArgs = [];

  // Plant STALE cached frame meta (offset 9999) to prove applyVisualSecretRectMask ignores cache and fetches fresh frame_rects!
  setTabFrameMeta(tabId, 11, { x: 9999, y: 9999, width: 100, height: 30, origin: "https://js.stripe.com" });

  let throwOnBitmap = false;
  class FakeOffscreenCanvas {
    constructor(w, h) {
      this.width = w;
      this.height = h;
    }
    getContext() {
      return {
        drawImage() {},
        fillStyle: "",
        fillRect(x, y, w, h) {
          painted.push({ x, y, w, h });
        },
      };
    }
    async convertToBlob() {
      return {
        async arrayBuffer() {
          return new Uint8Array([137, 80, 78, 71]).buffer;
        },
      };
    }
  }

  // Track which frames have been injected (simulate ensure: true injecting OOPIFs)
  const readyFrames = new Set([0]);
  const stripeOrigin = "https://js.stripe.com";

  await withMockGlobals(
    {
      OffscreenCanvas: FakeOffscreenCanvas,
      createImageBitmap: async () => {
        if (throwOnBitmap) throw new Error("Simulated bitmap decode error");
        return { width: 1000, height: 1500, close() {} };
      },
      chrome: {
        scripting: {
          executeScript: async ({ target }) => {
            for (const fid of target.frameIds || []) {
              injectedFrameIds.push(fid);
              readyFrames.add(fid);
            }
            return [{ result: true }];
          },
        },
        webNavigation: {
          getAllFrames: async () => [
            { frameId: 0, url: "https://shop.example/checkout" },
            { frameId: 11, url: `${stripeOrigin}/v3/elements-inner-card` },
            { frameId: 12, url: `${stripeOrigin}/v3/elements-inner-card` },
            { frameId: 13, url: `${stripeOrigin}/v3/elements-inner-card` },
          ],
        },
        tabs: {
          sendMessage: async (_tid, msg, opts) => {
            const fid = opts?.frameId ?? 0;
            if (!readyFrames.has(fid)) throw new Error("Receiving end does not exist");
            if (msg?.op === "ping") return { ok: true, pong: true, version: 2 };
            if (msg?.op === "collect_secret_rects" && fid === 0) {
              topCollectArgs.push(msg.args);
              return {
                ok: true,
                fullPage: Boolean(msg.args?.fullPage),
                rects: [{ x: 50, y: 1200, width: 180, height: 28 }],
                scrollX: 0,
                scrollY: 400,
                viewportWidth: 1000,
                viewportHeight: 800,
                visualViewportOffset: { left: 100, top: 50, scale: 2 },
              };
            }
            if (msg?.op === "frame_rects" && fid === 0) {
              // Three identical-URL Stripe iframes stacked vertically (card / exp / CVC)
              return {
                ok: true,
                frames: [
                  { src: `${stripeOrigin}/v3/elements-inner-card`, origin: stripeOrigin, x: 100, y: 100, width: 300, height: 40 },
                  { src: `${stripeOrigin}/v3/elements-inner-card`, origin: stripeOrigin, x: 100, y: 200, width: 300, height: 40 },
                  { src: `${stripeOrigin}/v3/elements-inner-card`, origin: stripeOrigin, x: 100, y: 300, width: 300, height: 40 },
                ],
              };
            }
            if (msg?.op === "collect_secret_rects" && [11, 12, 13].includes(fid)) {
              return { ok: true, rects: [{ x: 10, y: 5, width: 200, height: 24 }] };
            }
            return { ok: false };
          },
        },
      },
    },
    async () => {
      // Case A: fullPage=true with 3 same-origin Stripe OOPIFs (not yet injected -> ensure: true injects all 3)
      const shot = {
        image_base64: makeSyntheticPngBase64(1000, 1500),
        mime_type: "image/png",
        scale: 1,
        viewport: { css_width: 1000, css_height: 800 },
      };
      const masked = await applyVisualSecretRectMask(tabId, shot, { fullPage: true, policy });
      assert.equal(masked.masked_secret_fields, 4, "1 top-frame + 3 distinct Stripe OOPIFs = 4 rects");
      assert.equal(masked.redacted_secret_regions, 4);
      assert.equal(topCollectArgs[0]?.fullPage, true, "Must pass { fullPage: true } to collect_secret_rects");
      assert.deepEqual(injectedFrameIds.sort((a, b) => a - b), [11, 12, 13], "OOPIFs must be injected with ensure: true");
      // Verify 3 distinct Y positions (100+400+5=505, 200+400+5=605, 300+400+5=705 -> minus 2px pad = 503, 603, 703)
      const ys = painted.map((p) => p.y).sort((a, b) => a - b);
      assert.deepEqual(ys, [503, 603, 703, 1198], "All 3 same-origin Stripe iframes must map to distinct rects (no collision!)");

      // Case B: Viewport pinch-zoomed screenshot uses visualViewportOffset (left=100, top=50)
      painted.length = 0;
      const vpShot = {
        image_base64: makeSyntheticPngBase64(1000, 800),
        mime_type: "image/png",
        scale: 1,
        viewport: { css_width: 1000, css_height: 800 },
      };
      await applyVisualSecretRectMask(tabId, vpShot, { fullPage: false, policy });
      // Stripe iframe #1 is at x=100+10=110, y=100+5=105; subtracting visualViewportOffset (100, 50) -> (10, 55), minus 2px pad -> (8, 53)
      assert.ok(
        painted.some((p) => p.x === 8 && p.y === 53),
        `Pinch-zoom visualViewportOffset must shift rect to (8, 53); got ${JSON.stringify(painted)}`
      );

      // Case C: Clamped clip_css offsets rect accurately
      painted.length = 0;
      const clipShot = {
        image_base64: makeSyntheticPngBase64(300, 200),
        mime_type: "image/png",
        scale: 1,
        clip_css: { x: 80, y: 90, width: 300, height: 200 },
      };
      await applyVisualSecretRectMask(tabId, clipShot, {
        fullPage: false,
        clipBox: { x: -20, y: -10, width: 400, height: 300 },
        policy,
      });
      // Stripe iframe #1 at (110, 105) relative to clamped clip_css (80, 90) -> (30, 15), minus 2px pad -> (28, 13)
      assert.ok(
        painted.some((p) => p.x === 28 && p.y === 13),
        `Clamped clip_css must override negative clipBox; got ${JSON.stringify(painted)}`
      );

      // Case D: Error after secret rects found attaches secret_redaction_warning
      throwOnBitmap = true;
      const warnShot = {
        image_base64: makeSyntheticPngBase64(1000, 800),
        mime_type: "image/png",
        scale: 1,
      };
      const outWarn = await applyVisualSecretRectMask(tabId, warnShot, { fullPage: false, policy });
      assert.ok(
        typeof outWarn.secret_redaction_warning === "string" && /bitmap decode/i.test(outWarn.secret_redaction_warning),
        "Must record secret_redaction_warning when masking throws after secrets were found"
      );
    }
  );
  clearTabFrameCache(tabId);
});

test("WS3.3: captureVisibleTab fast path falls back to CDP on pinch-zoom or classic scrollbar mismatch, and returns quality & sizeLimitFields on backoff", async () => {
  // 3a. Pinch-zoom (visualScale > 1.01) AND scrollbar mismatch (innerWidth !== clientWidth) force CDP fallback
  for (const probe of [
    { innerWidth: 1000, clientWidth: 1000, innerHeight: 800, clientHeight: 800, dpr: 2, visualScale: 1.5 },
    { innerWidth: 1000, clientWidth: 985, innerHeight: 800, clientHeight: 800, dpr: 1, visualScale: 1 },
  ]) {
    const ctx = makeBaseCtx();
    let visibleTabCalls = 0;
    let cdpCaptureCalls = 0;
    ctx.cdp.captureScreenshot = async () => {
      cdpCaptureCalls += 1;
      return {
        image_base64: makeSyntheticPngBase64(1000, 800),
        mime_type: "image/jpeg",
        width: 1000,
        height: 800,
        scale: 1,
      };
    };

    await withMockGlobals(
      {
        chrome: {
          tabs: {
            get: async () => ({ id: 62, windowId: 1, url: "https://app.example/zoom", active: true }),
            query: async () => [{ id: 62, windowId: 1, url: "https://app.example/zoom", active: true }],
            captureVisibleTab: async () => {
              visibleTabCalls += 1;
              return "data:image/jpeg;base64," + makeSyntheticPngBase64(1000, 800);
            },
            sendMessage: async (_tid, msg) => {
              if (msg?.op === "ping") return { ok: true, pong: true, version: 2 };
              if (msg?.op === "collect_secret_rects") return { ok: true, rects: [] };
              return { ok: true };
            },
          },
          windows: { get: async () => ({ id: 1, focused: true, state: "normal" }) },
          scripting: { executeScript: async () => [{ result: probe }] },
          webNavigation: { getAllFrames: async () => [{ frameId: 0, url: "https://app.example/zoom" }] },
        },
      },
      async () => {
        const res = await executeTool(ctx, "browser_take_screenshot", { tab_id: 62 });
        assert.ok(res.result.image_base64, "Screenshot result must include image_base64");
        assert.equal(visibleTabCalls, 0, `captureVisibleTab must be skipped for probe ${JSON.stringify(probe)}`);
        assert.equal(cdpCaptureCalls, 1, "Must fall back to CDP captureScreenshot");
      }
    );
  }

  // 3b. captureVisibleTab backoff returns quality & size_limited/size_note when over budget
  const ctx = makeBaseCtx();
  ctx.hub.maxFrameBytes = 1000; // tiny budget forces OffscreenCanvas quality backoff + shrink
  const bigJpeg = Buffer.alloc(1200, 0x55).toString("base64");
  const seenQualities = [];
  class FakeBackoffCanvas {
    constructor(w, h) {
      this.width = w;
      this.height = h;
    }
    getContext() {
      return { drawImage() {} };
    }
    async convertToBlob(opts) {
      const q = opts?.quality ?? 0.6;
      seenQualities.push(Math.round(q * 100));
      // Fit once quality drops to <= 0.35 (35%) so backoff succeeds and reports reduced quality
      const size = q <= 0.36 ? 80 : 1200;
      return {
        async arrayBuffer() {
          return new Uint8Array(size).fill(0x55).buffer;
        },
      };
    }
  }

  await withMockGlobals(
    {
      OffscreenCanvas: FakeBackoffCanvas,
      createImageBitmap: async () => ({ width: 800, height: 600, close() {} }),
      chrome: {
        tabs: {
          get: async () => ({ id: 63, windowId: 1, url: "https://app.example/clean", active: true }),
          query: async () => [{ id: 63, windowId: 1, url: "https://app.example/clean", active: true }],
          captureVisibleTab: async () => "data:image/jpeg;base64," + bigJpeg,
          sendMessage: async (_tid, msg) => {
            if (msg?.op === "ping") return { ok: true, pong: true, version: 2 };
            if (msg?.op === "collect_secret_rects") return { ok: true, rects: [] };
            return { ok: true };
          },
        },
        windows: { get: async () => ({ id: 1, focused: true, state: "normal" }) },
        scripting: {
          executeScript: async () => [
            { result: { innerWidth: 800, clientWidth: 800, innerHeight: 600, clientHeight: 600, dpr: 1, visualScale: 1 } },
          ],
        },
        webNavigation: { getAllFrames: async () => [{ frameId: 0, url: "https://app.example/clean" }] },
      },
    },
    async () => {
      const res = await executeTool(ctx, "browser_take_screenshot", { tab_id: 63, detail: "low" });
      assert.ok(res.result.image_base64, "Screenshot result must include image_base64");
      assert.equal(typeof res.result.quality, "number", "captureVisibleTab backoff must report quality");
      assert.ok(res.result.quality < 60, `Expected reduced backoff quality, got ${res.result.quality}`);
      assert.ok(seenQualities.length >= 2, "Must walk JPEG quality backoff ladder");
    }
  );
});

// ============================================================================
// WS4: WebMCP Hardening (webmcp_tools.js)
// ============================================================================

test("WS4.1: WebMCP validates both tab.url & tab.pendingUrl and passes expectedOrigin into webmcpListToolsInPage", async () => {
  // 1a. Mid-navigation cross-origin pendingUrl fails closed
  const ctx = makeBaseCtx({ policyOpts: { deniedDomains: ["evil.example"] } });
  await withMockGlobals(
    {
      chrome: {
        tabs: {
          get: async () => ({
            id: 70,
            windowId: 1,
            url: "https://shop.example/a",
            pendingUrl: "https://other.example/b",
          }),
        },
      },
    },
    async () => {
      await assert.rejects(
        () => executeTool(ctx, "browser_page_tools", { action: "list", tab_id: 70 }),
        /mid-navigation|origin|pending/i
      );
    }
  );

  // 1b. Denied pendingUrl fails closed
  await withMockGlobals(
    {
      chrome: {
        tabs: {
          get: async () => ({
            id: 71,
            windowId: 1,
            url: "https://shop.example/a",
            pendingUrl: "https://evil.example/phish",
          }),
        },
      },
    },
    async () => {
      await assert.rejects(
        () => executeTool(ctx, "browser_page_tools", { action: "list", tab_id: 71 }),
        /block|deny|policy/i
      );
    }
  );

  // 1c. executeScript receives expectedOrigin in list args, and webmcpListToolsInPage rejects origin mismatch
  let capturedListArgs = null;
  await withMockGlobals(
    {
      chrome: {
        tabs: {
          get: async () => ({ id: 72, windowId: 1, url: "https://shop.example/p", active: true }),
        },
        scripting: {
          executeScript: async (opts) => {
            capturedListArgs = opts.args;
            return [{ result: { ok: true, supported: true, origin: "https://shop.example", tools: [], total_available: 0, truncated: false } }];
          },
        },
      },
    },
    async () => {
      const res = await executeTool(ctx, "browser_page_tools", { action: "list", tab_id: 72 });
      assert.equal(res.result.ok, true);
      assert.equal(capturedListArgs?.[0]?.expectedOrigin, "https://shop.example");
    }
  );

  await withMockGlobals(
    {
      window: { location: { origin: "https://hijacked.example" } },
      location: { origin: "https://hijacked.example" },
      navigator: { modelContext: { getTools: () => [] } },
    },
    async () => {
      const mismatch = await webmcpListToolsInPage({ expectedOrigin: "https://shop.example" });
      assert.equal(mismatch.ok, false);
      assert.equal(mismatch.origin_mismatch, true);
    }
  );
});

test("WS4.2: WebMCP enforces SW-side Promise.race timeout & 16KB UTF-8 byte cap, and mc.getTools() timeout in both list and call", async () => {
  // 2a. SW-side 16 KB UTF-8 byte cap truncates oversized MAIN-world result
  const ctx = makeBaseCtx();
  await withMockGlobals(
    {
      chrome: {
        tabs: {
          get: async () => ({ id: 73, windowId: 1, url: "https://shop.example/p", active: true }),
        },
        scripting: {
          executeScript: async () => [
            {
              result: {
                ok: true,
                tool: "dump",
                origin: "https://shop.example",
                result: "€".repeat(10_000), // 30,000 UTF-8 bytes > 16,384!
                truncated: false,
              },
            },
          ],
        },
      },
    },
    async () => {
      const res = await executeTool(
        ctx,
        "browser_page_tools",
        {
          action: "call",
          tab_id: 73,
          tool_name: "dump",
          description_from_page: "Dump data",
          arguments: {},
        },
        { approvedByUser: true }
      );
      assert.equal(res.result.ok, true, `Unexpected call error: ${res.error || res.result?.error}`);
      assert.equal(res.result.truncated, true);
      assert.ok(Buffer.byteLength(String(res.result.result), "utf8") <= 16_384);
    }
  );

  // 2b. SW-side timeout aborts hanging executeScript
  await withMockGlobals(
    {
      chrome: {
        tabs: {
          get: async () => ({ id: 74, windowId: 1, url: "https://shop.example/p", active: true }),
        },
        scripting: {
          executeScript: async () => new Promise(() => {}), // hangs
        },
      },
    },
    async () => {
      const timeoutRes = await executeTool(ctx, "browser_page_tools", {
        action: "list",
        tab_id: 74,
        timeout_ms: 200,
      });
      assert.equal(timeoutRes.ok, false);
      assert.equal(timeoutRes.result?.timed_out, true);
      assert.match(String(timeoutRes.error || timeoutRes.result?.error || ""), /timed out/i);
    }
  );

  // 2c. Hanging mc.getTools() times out cleanly in BOTH webmcpListToolsInPage and webmcpCallToolInPage
  await withMockGlobals(
    {
      window: { location: { origin: "https://shop.example" } },
      location: { origin: "https://shop.example" },
      navigator: { modelContext: { getTools: () => new Promise(() => {}) } },
    },
    async () => {
      const listOut = await webmcpListToolsInPage({ expectedOrigin: "https://shop.example", timeoutMs: 200 });
      assert.equal(listOut.ok, false);
      assert.match(String(listOut.error || ""), /timed out/i);

      const callOut = await webmcpCallToolInPage({
        toolName: "search",
        descriptionFromPage: "Search items",
        expectedOrigin: "https://shop.example",
        timeoutMs: 200,
      });
      assert.equal(callOut.ok, false);
      assert.match(String(callOut.error || ""), /timed out/i);
    }
  );
});

test("WS4.3: WebMCP rejects getter & prototype-inherited getter descriptions without invoking them, slices liveDesc to 2048, and strips proto keys into null-proto objects", async () => {
  let ownGetterCalled = false;
  let protoGetterCalled = false;
  let receivedArgs = null;

  const ownGetterTool = { name: "own_getter", execute: async () => "ok" };
  Object.defineProperty(ownGetterTool, "description", {
    get() {
      ownGetterCalled = true;
      return "safe";
    },
    enumerable: true,
  });

  const protoBase = {};
  Object.defineProperty(protoBase, "description", {
    get() {
      protoGetterCalled = true;
      return "safe";
    },
    enumerable: true,
  });
  const inheritedGetterTool = Object.assign(Object.create(protoBase), {
    name: "inherited_getter",
    execute: async () => "ok",
  });

  const longDesc = "D".repeat(2500);
  const legitimateTool = {
    name: "safe_tool",
    description: longDesc,
    execute: async (a) => {
      receivedArgs = a;
      return { ok: true };
    },
  };

  await withMockGlobals(
    {
      window: { location: { origin: "https://shop.example" } },
      location: { origin: "https://shop.example" },
      navigator: {
        modelContext: {
          getTools: () => [ownGetterTool, inheritedGetterTool, legitimateTool],
        },
      },
    },
    async () => {
      // List skips getter tools without invoking getters, slices legitimateTool.description to 2048
      const listed = await webmcpListToolsInPage({ expectedOrigin: "https://shop.example" });
      assert.equal(listed.ok, true, `Unexpected list error: ${listed.error}`);
      assert.equal(ownGetterCalled, false, "Own getter description must NEVER be invoked");
      assert.equal(protoGetterCalled, false, "Prototype-inherited getter description must NEVER be invoked");
      assert.equal(listed.tools.length, 1);
      assert.equal(listed.tools[0].name, "safe_tool");
      assert.equal(listed.tools[0].description.length, 2048);

      // Call rejects both own and inherited getter descriptions without invoking getters
      const r1 = await webmcpCallToolInPage({
        toolName: "own_getter",
        expectedOrigin: "https://shop.example",
        descriptionFromPage: "safe",
      });
      assert.equal(r1.ok, false);
      assert.equal(r1.accessor_rejected, true);
      assert.equal(ownGetterCalled, false);

      const r2 = await webmcpCallToolInPage({
        toolName: "inherited_getter",
        expectedOrigin: "https://shop.example",
        descriptionFromPage: "safe",
      });
      assert.equal(r2.ok, false);
      assert.equal(r2.accessor_rejected, true);
      assert.equal(protoGetterCalled, false);

      // Call matches 2048-char sliced descriptionFromPage AND sanitizes nested proto keys into Object.create(null)
      const poisonedArgs = JSON.parse('{"q":"shoes","nested":{"__proto__":{"polluted":true},"constructor":"bad","prototype":"bad","ok":1}}');
      const r3 = await webmcpCallToolInPage({
        toolName: "safe_tool",
        expectedOrigin: "https://shop.example",
        descriptionFromPage: longDesc.slice(0, 2048),
        argsObj: poisonedArgs,
      });
      assert.equal(r3.ok, true, `Expected call success, got: ${r3.error}`);
      assert.equal(Object.getPrototypeOf(receivedArgs), null, "Top-level sanitized args must have null prototype");
      assert.equal(Object.getPrototypeOf(receivedArgs.nested), null, "Nested sanitized args must have null prototype");
      assert.equal(receivedArgs.nested.ok, 1);
      assert.equal(Object.prototype.hasOwnProperty.call(receivedArgs.nested, "__proto__"), false);
      assert.equal(Object.prototype.hasOwnProperty.call(receivedArgs.nested, "constructor"), false);
      assert.equal(Object.prototype.hasOwnProperty.call(receivedArgs.nested, "prototype"), false);
      assert.equal(({}).polluted, undefined);
    }
  );
});

// ============================================================================
// WS5: CDP Hold Signal/Detach Safety, Click Receipt, Press-and-Hold, OOPIF ARIA, Secret Field
// ============================================================================

test("WS5.1: dispatchClick honors AbortSignal, skips mouseReleased when detached (no re-attach), reports effective_click_count", async () => {
  // 1a. AbortSignal breaks hold loop immediately and still sends mouseReleased when attached
  const policy = new ExtensionPolicy({ mode: "balanced" });
  const cdp1 = new CdpManager({ policy });
  const events1 = [];
  cdp1.attachedTabs.add(80);
  cdp1.send = async (_tid, method, params) => {
    if (method === "Input.dispatchMouseEvent") events1.push(params.type);
    return {};
  };
  const ac = new AbortController();
  setTimeout(() => ac.abort(), 35);
  const t0 = Date.now();
  const res1 = await cdp1.dispatchClick(80, 100, 100, { holdMs: 2000, clickCount: 2, signal: ac.signal });
  const elapsed1 = Date.now() - t0;
  assert.ok(elapsed1 < 600, `AbortSignal must break hold loop early; took ${elapsed1}ms`);
  assert.equal(res1.aborted, true);
  assert.equal(res1.effective_click_count, 1, "holdMs > 0 with clickCount > 1 must report effective_click_count: 1");
  assert.ok(events1.includes("mouseReleased"), "Still attached on abort -> must release mouse button");

  // 1b. Debugger detaches mid-hold -> breaks immediately and NEVER sends mouseReleased (no re-attach!)
  const cdp2 = new CdpManager({ policy });
  const events2 = [];
  let attachCalls = 0;
  cdp2.ensureAttached = async () => {
    attachCalls += 1;
    return false;
  };
  cdp2.attachedTabs.add(81);
  cdp2.send = async (_tid, method, params) => {
    if (method === "Input.dispatchMouseEvent") {
      events2.push(params.type);
      if (params.type === "mousePressed") {
        // Simulate external detach right after press
        setTimeout(() => cdp2.attachedTabs.delete(81), 25);
      }
    }
    return {};
  };
  const t1 = Date.now();
  const res2 = await cdp2.dispatchClick(81, 100, 100, { holdMs: 2000 });
  const elapsed2 = Date.now() - t1;
  assert.ok(elapsed2 < 600, `Detach must break hold loop early; took ${elapsed2}ms`);
  assert.equal(res2.detached, true, "Detached mid-hold must return detached: true");
  assert.equal(events2.includes("mouseReleased"), false, "Detached tab must NOT receive mouseReleased");
  assert.equal(attachCalls, 0, "Must never re-attach debugger on detach during hold");
});

test("WS5.2: armClickReceiptInPage clamps timeoutMs, browser_press_and_hold defaults normalized_1000 & whitespace hold_ms, snapshot=full honored", async () => {
  // 2a. armClickReceiptInPage clamps timeoutMs to 3000..20000
  const scheduledDelays = [];
  const origSetTimeout = globalThis.setTimeout;
  const timers = [];
  const fakeEl = {
    isConnected: true,
    tagName: "BUTTON",
    nodeType: 1,
    ownerDocument: null,
    addEventListener() {},
    removeEventListener() {},
    getBoundingClientRect: () => ({ left: 10, top: 10, width: 100, height: 40 }),
  };
  const fakeWin = {
    addEventListener() {},
    removeEventListener() {},
    getComputedStyle: () => ({}),
  };
  fakeEl.ownerDocument = { defaultView: fakeWin };
  const refMapKey = Symbol.for("agy.ref_map.v2");
  const prevRefMap = globalThis[refMapKey];
  globalThis[refMapKey] = new Map([["ref_btn", { weakRef: { deref: () => fakeEl }, frameChain: [] }]]);

  try {
    await withMockGlobals(
      {
        window: fakeWin,
        document: {
          addEventListener() {},
          removeEventListener() {},
          elementFromPoint: () => fakeEl,
          elementsFromPoint: () => [fakeEl],
        },
        location: { pathname: "/" },
        setTimeout: (fn, ms) => {
          scheduledDelays.push(ms);
          const id = origSetTimeout(() => {}, 10_000);
          timers.push(id);
          return id;
        },
      },
      () => {
        assert.equal(armClickReceiptInPage("ref_btn", 50, 25, "t1", { timeoutMs: 500 }).armed, true);
        assert.equal(armClickReceiptInPage("ref_btn", 50, 25, "t2", { timeoutMs: 8500 }).armed, true);
        assert.equal(armClickReceiptInPage("ref_btn", 50, 25, "t3", { timeoutMs: 99999 }).armed, true);
      }
    );
  } finally {
    if (prevRefMap === undefined) delete globalThis[refMapKey];
    else globalThis[refMapKey] = prevRefMap;
    try {
      globalThis[Symbol.for("agy.click_receipt.v1")]?.disarm?.();
    } catch {}
    for (const id of timers) clearTimeout(id);
  }
  assert.deepEqual(scheduledDelays, [3000, 8500, 20000]);

  // 2b. browser_press_and_hold defaults coordinate_space to normalized_1000 and whitespace hold_ms to 1500
  const ctx = makeBaseCtx();
  let clickCall = null;
  let capturedSnapMode = null;
  ctx.cdp.dispatchClick = async (_tid, x, y, opts) => {
    clickCall = { x, y, opts };
    return { held_ms: opts.holdMs, aborted: false };
  };
  ctx.cdp.send = async (_tid, method) => {
    if (method === "Page.getLayoutMetrics") {
      return {
        layoutViewport: { clientWidth: 1000, clientHeight: 800 },
        cssVisualViewport: { clientWidth: 1000, clientHeight: 800, pageX: 0, pageY: 0, scale: 1 },
      };
    }
    return {};
  };
  ctx.cdp.getLayoutMetrics = async () => ({
    cssVisualViewport: { clientWidth: 1000, clientHeight: 800, pageX: 0, pageY: 0, scale: 1 },
    layoutViewport: { clientWidth: 1000, clientHeight: 800 },
  });

  await withMockGlobals(
    {
      chrome: {
        tabs: {
          get: async () => ({ id: 82, windowId: 1, url: "https://app.example/hold", active: true }),
          sendMessage: async (_tid, msg) => {
            if (msg?.op === "ping") return { ok: true, pong: true, version: 2 };
            if (msg?.op === "hit_test_point") return { ok: true, tag: "button", label: "Verify" };
            if (msg?.op === "read_page") {
              capturedSnapMode = msg.args?.snapshotMode || "captured";
              return { ok: true, url: "https://app.example/hold", title: "Hold", elements: [], tree: "" };
            }
            return { ok: true };
          },
        },
        scripting: {
          executeScript: async () => [{ result: { ok: true } }],
        },
        webNavigation: {
          getAllFrames: async () => [{ frameId: 0, url: "https://app.example/hold" }],
        },
      },
    },
    async () => {
      const res = await executeTool(ctx, "browser_press_and_hold", {
        tab_id: 82,
        x: 500,
        y: 250,
        hold_ms: "   ",
        return_snapshot: true,
        snapshot: "full",
      });
      assert.equal(res.result.held_ms, 1500, "Whitespace hold_ms must default to 1500");
      assert.equal(clickCall.x, 500, "normalized_1000 x=500 on 1000px width -> 500");
      assert.equal(clickCall.y, 200, "normalized_1000 y=250 on 800px height -> 200");
      assert.equal(clickCall.opts.holdMs, 1500, "Whitespace hold_ms must default to 1500");
      assert.ok(capturedSnapMode !== null, "return_snapshot with snapshot=full must execute snapshot");
    }
  );
});

test("WS5.3: OOPIF browser_select_option translates find_aria_option coords by frame meta (x,y), and browser_type_text/form_input emit secret_field: true", async () => {
  // 3a. OOPIF find_aria_option translates by frame meta (300, 150)
  const ctx = makeBaseCtx();
  const tabId = 83;
  setTabFrameMeta(tabId, 5, {
    x: 300,
    y: 150,
    width: 400,
    height: 300,
    origin: "https://widget.example",
    url: "https://widget.example/select",
    rectMatched: true,
  });
  const clicks = [];
  ctx.cdp.dispatchClick = async (_tid, x, y) => {
    clicks.push({ x, y });
    return {};
  };

  await withMockGlobals(
    {
      chrome: {
        webNavigation: {
          getAllFrames: async () => [
            { frameId: 0, url: "https://app.example/form" },
            { frameId: 5, url: "https://widget.example/select" },
          ],
        },
        tabs: {
          get: async () => ({ id: tabId, windowId: 1, url: "https://app.example/form", active: true }),
          sendMessage: async (_tid, msg, opts) => {
            const fid = opts?.frameId ?? 0;
            if (msg?.op === "ping") return { ok: true, pong: true, version: 2 };
            if (msg?.op === "frame_rects" && fid === 0) {
              return {
                ok: true,
                frames: [
                  {
                    src: "https://widget.example/select",
                    origin: "https://widget.example",
                    x: 300,
                    y: 150,
                    width: 400,
                    height: 300,
                  },
                ],
              };
            }
            if (msg?.op === "select_option" && fid === 5) return { ok: false, notNativeSelect: true };
            if (msg?.op === "resolve_ref" && fid === 5) return { ok: true, x: 40, y: 20, width: 100, height: 30 };
            if (msg?.op === "find_aria_option" && fid === 5) return { ok: true, x: 45, y: 60, label: "Pro" };
            return { ok: true };
          },
        },
        scripting: { executeScript: async () => [{ result: { ok: true } }] },
      },
    },
    async () => {
      const selRes = await executeTool(ctx, "browser_select_option", {
        tab_id: tabId,
        ref_id: "ref_f5_1",
        value_or_label: "Pro",
      });
      assert.equal(selRes.result.ok, true);
      assert.equal(clicks.length, 2, "Must click dropdown trigger + ARIA option");
      assert.deepEqual(clicks[1], { x: 345, y: 210 }, "OOPIF find_aria_option (45, 60) must be offset by frame meta (300, 150)");
    }
  );
  clearTabFrameCache(tabId);

  // 3b. browser_type_text & browser_form_input emit secret_field: true on secret targets
  const ctx2 = makeBaseCtx();
  ctx2.cdp.dispatchClick = async () => ({ dialogOpened: false });
  ctx2.cdp.typeText = async () => ({ dialogOpened: false });
  ctx2.cdp.insertText = async () => ({ dialogOpened: false });
  ctx2.cdp.pressKey = async () => ({ dialogOpened: false });
  ctx2.cdp.send = async () => ({});

  await withMockGlobals(
    {
      chrome: {
        tabs: {
          get: async () => ({ id: 84, windowId: 1, url: "https://app.example/login", active: true }),
          sendMessage: async (_tid, msg) => {
            if (msg?.op === "ping") return { ok: true, pong: true, version: 2 };
            if (msg?.op === "resolve_ref") {
              return {
                ok: true,
                x: 50,
                y: 50,
                label: "API Secret Key",
                tag: "input",
                type: "text",
                bindingHash: "hash_secret",
              };
            }
            if (msg?.op === "describe_action_targets") {
              return {
                ok: true,
                targets: [{ ref: "ref_secret", tag: "input", name: "api_key", binding_hash: "hash_secret" }],
              };
            }
            if (msg?.op === "ensure_ref_focused") return { ok: true };
            if (msg?.op === "is_active_element_sensitive") return { isSensitive: false, inspected: true };
            if (msg?.op === "form_input") {
              return {
                ok: true,
                filled: 1,
                results: [{ ref_id: "ref_secret", ok: true, sensitive: true, label: "Password" }],
              };
            }
            return { ok: true };
          },
        },
        scripting: {
          executeScript: async () => [{ result: { isSensitive: false, inspected: true, tag: "input", type: "text", valueLength: 0 } }],
        },
      },
    },
    async () => {
      const typeRes = await executeTool(
        ctx2,
        "browser_type_text",
        { tab_id: 84, ref_id: "ref_secret", ref_label: "API Secret Key", text: "sk_live_123456" },
        { callMode: "unattended" }
      );
      assert.equal(typeRes.result.secret_field, true, "browser_type_text must return secret_field: true on secret target");

      const formRes = await executeTool(
        ctx2,
        "browser_form_input",
        { tab_id: 84, fields: [{ ref_id: "ref_secret", value: "MyS3cret!" }], _expected_binding_hash: "hash_secret" },
        { approvedByUser: true }
      );
      assert.equal(formRes.result.secret_field, true, "browser_form_input must return secret_field: true when any field is secret");
    }
  );
});

// ============================================================================
// WS6: GSuite Multiline/MIME Base64 Strip, /d/e/ & gid Fix, tab_tools Cleanup, touchWorkspace
// ============================================================================

test("WS6.1: GSuite base64 strip handles multiline & multi-param MIME, maps auto->md, rejects published /d/e/, and anchors gid", async () => {
  const line1 = "PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmci";
  const line2 = "IHdpZHRoPSIxMDAiIGhlaWdodD0iMTAwIj48L3N2Zz4=";
  const multiMd = [
    "# Spec Header",
    "",
    `Inline SVG: ![icon](data:image/svg+xml;charset=utf-8;base64,${line1}\n${line2})`,
    "",
    "Important prose after inline SVG.",
    "",
    `[image1]: <data:image/svg+xml;charset=utf-8;base64,${line1}`,
    `${line2}>`,
    `[image2]: data:image/png;base64,${line1}`,
    `${line2}`,
    "Summary",
  ].join("\n");

  // 1a. context.js stripGSuiteBase64Blobs
  const cleaned = stripGSuiteBase64Blobs(multiMd);
  assert.equal(cleaned.stripped_base64_images, 3);
  assert.equal(cleaned.text.includes(line1), false, "First base64 line must be removed");
  assert.equal(cleaned.text.includes(line2), false, "Wrapped second base64 line must be removed");
  assert.ok(cleaned.text.includes("![icon]([image omitted])"), "Inline multi-param MIME SVG replaced cleanly");
  assert.ok(cleaned.text.includes("Important prose after inline SVG."));
  assert.ok(cleaned.text.includes("Summary"), "Short prose word following unbracketed multiline base64 must be preserved");

  // 1b. buildGoogleWorkspaceExportTarget: reject /d/e/ published URLs & anchor gid
  assert.equal(
    buildGoogleWorkspaceExportTarget("https://docs.google.com/document/d/e/2PACX-1vTest/pub", "auto"),
    null,
    "Published Docs /d/e/ URL must return null"
  );
  assert.equal(
    buildGoogleWorkspaceExportTarget("https://docs.google.com/spreadsheets/d/e/2PACX-1vTest/pubhtml"),
    null,
    "Published Sheets /d/e/ URL must return null"
  );
  assert.equal(
    buildGoogleWorkspaceExportTarget("https://docs.google.com/presentation/d/e/2PACX-1vTest/pub"),
    null,
    "Published Slides /d/e/ URL must return null"
  );

  const falseGid = buildGoogleWorkspaceExportTarget(
    "https://docs.google.com/spreadsheets/d/1RealSheetId/edit?mygid=999"
  );
  assert.equal(falseGid.exportUrl, "https://docs.google.com/spreadsheets/d/1RealSheetId/export?format=csv");

  const realHashGid = buildGoogleWorkspaceExportTarget(
    "https://docs.google.com/spreadsheets/d/1RealSheetId/edit#gid=42"
  );
  assert.equal(realHashGid.exportUrl, "https://docs.google.com/spreadsheets/d/1RealSheetId/export?format=csv&gid=42");

  const realQueryGid = buildGoogleWorkspaceExportTarget(
    "https://docs.google.com/spreadsheets/d/1RealSheetId/edit?foo=1&gid=77"
  );
  assert.equal(realQueryGid.exportUrl, "https://docs.google.com/spreadsheets/d/1RealSheetId/export?format=csv&gid=77");

  // 1c. page_scripts.js extractStructuredInPage: auto->md + multiline/MIME stripping + /d/e/ reject + anchored gid
  let fetchedUrl = null;
  await withMockGlobals(
    {
      location: {
        href: "https://docs.google.com/document/d/1RealDocId/edit",
        hostname: "docs.google.com",
        pathname: "/document/d/1RealDocId/edit",
        origin: "https://docs.google.com",
        hash: "",
        search: "",
      },
      document: {
        title: "Doc",
        body: { childNodes: [] },
        querySelector: () => null,
        querySelectorAll: () => [],
        documentElement: { getAttribute: () => "en" },
      },
      window: {},
      fetch: async (url) => {
        fetchedUrl = url;
        return { ok: true, text: async () => multiMd };
      },
    },
    async () => {
      const out = await extractStructuredInPage({ kind: "google_workspace", format: "auto" });
      assert.equal(fetchedUrl, "https://docs.google.com/document/d/1RealDocId/export?format=md");
      assert.equal(out.detected, true);
      assert.equal(out.export_format, "md");
      assert.equal(out.stripped_base64_images, 3);
      assert.equal(out.text.includes(line1), false);
      assert.equal(out.text.includes(line2), false);
      assert.ok(out.text.includes("Summary"));
    }
  );

  // Published /d/e/ URL must NOT attempt export in extractStructuredInPage
  let publishedFetched = false;
  await withMockGlobals(
    {
      location: {
        href: "https://docs.google.com/document/d/e/2PACX-pub/pub",
        hostname: "docs.google.com",
        pathname: "/document/d/e/2PACX-pub/pub",
        origin: "https://docs.google.com",
        hash: "",
        search: "",
      },
      document: {
        title: "Pub",
        body: { childNodes: [] },
        querySelector: () => null,
        querySelectorAll: () => [],
        documentElement: { getAttribute: () => "en" },
      },
      window: {},
      fetch: async () => {
        publishedFetched = true;
        return { ok: true, text: async () => "nope" };
      },
    },
    async () => {
      const out = await extractStructuredInPage({ kind: "google_workspace" });
      assert.equal(publishedFetched, false, "extractStructuredInPage must reject published /d/e/ docId");
      assert.equal(out.detected, false);
    }
  );
});

test("WS6.2: tab_tools.js has zero snapshot.js imports and createToolRunContext calls tabRegistry.touchWorkspace on MCP/SDK invocations", () => {
  assert.equal(
    /from\s+["']\.\.\/snapshot\.js["']/.test(TAB_TOOLS_JS),
    false,
    "extension/lib/tools/tab_tools.js must have zero dead imports from ../snapshot.js"
  );

  const ctx = makeBaseCtx();
  const tabRegistry = getTabRegistry(ctx.state);
  const oldTs = Date.now() - 45 * 60_000;
  tabRegistry.registerWorkspaceTab("mcp:active_cli", 901, { windowId: 1 });
  tabRegistry.touchWorkspace("mcp:active_cli", oldTs);
  assert.equal(tabRegistry.getWorkspace("mcp:active_cli").lastActivityAt, oldTs);

  createToolRunContext(
    ctx,
    "browser_read_page",
    { _session_scope: "mcp:active_cli" },
    { source: "mcp" }
  );
  const refreshedTs = tabRegistry.getWorkspace("mcp:active_cli").lastActivityAt;
  assert.ok(
    refreshedTs > oldTs,
    `Expected createToolRunContext to refresh mcp workspace lastActivityAt (${refreshedTs} > ${oldTs})`
  );
});
