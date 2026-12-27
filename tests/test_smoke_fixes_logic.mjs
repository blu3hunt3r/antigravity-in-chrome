// Regressions for issues found by the agy end-to-end smoke test (wave 4, extension batch): A1 (logs after a
// restricted navigation), A5 (screenshot time limits), A6 (type_text asks before it clicks), A7 (typed counts when a
// dialog opens), A9 (card expiry and security-code fields are secret). Pure extension logic, no browser.
// Real Chrome behaviour is covered by tests/test_live_smoke_fixes.py (live_chrome).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

import { CdpManager, captureTimeoutMs } from "../extension/lib/cdp.js";
import { ExtensionPolicy } from "../extension/lib/policy.js";
import { computeServerHmacHex, DEFAULT_HUB_TOOL_TIMEOUT_SECONDS, HubSocketClient } from "../extension/lib/protocol.js";
import { executeTool, refLineBreakSubmits, screenshotTimeBudgetMs } from "../extension/lib/tool_executor.js";

const EXT_ID = "selfextensionid";
const flush = () => new Promise((resolve) => setTimeout(resolve, 0));

async function withChrome(chromeMock, fn) {
  const prev = globalThis.chrome;
  globalThis.chrome = chromeMock;
  try {
    return await fn();
  } finally {
    globalThis.chrome = prev;
  }
}

// ---------------------------------------------------------------------------------------------------------------
// A1: a tab that leaves for a restricted or denied URL loses its logs, whichever event comes first
// ---------------------------------------------------------------------------------------------------------------

function makeNavChrome() {
  const listeners = { event: null, detach: null };
  const calls = { detach: [] };
  const tab = { id: 31, active: true, windowId: 1, url: "https://a.example/one", pendingUrl: "" };
  const chromeFake = {
    runtime: { id: EXT_ID },
    debugger: {
      attach: async () => {},
      detach: async (target) => {
        calls.detach.push(target.tabId);
      },
      sendCommand: async () => ({}),
      getTargets: async () => [],
      onEvent: { addListener: (fn) => (listeners.event = fn) },
      onDetach: { addListener: (fn) => (listeners.detach = fn) },
    },
    tabs: {
      onRemoved: { addListener: () => {} },
      get: async (id) => {
        if (tab.closed) throw new Error(`No tab with id: ${id}`);
        return { ...tab, id };
      },
    },
  };
  return { chromeFake, listeners, calls, tab };
}

// Attach, then give page A a console line and a request, as the agent would see them
async function attachWithLogs(cdp, listeners) {
  await cdp.ensureAttached(31);
  const ev = (method, params) => listeners.event({ tabId: 31 }, method, params);
  ev("Page.frameNavigated", { frame: { id: "F", url: "https://a.example/one", loaderId: "LA" } });
  ev("Runtime.consoleAPICalled", { type: "log", args: [{ type: "string", value: "SENSITIVE_A_LOG" }] });
  ev("Network.requestWillBeSent", { requestId: "R1", type: "Fetch", request: { url: "https://a.example/secret_api", method: "GET" } });
  assert.ok(cdp.getConsoleEntries(31, "all", 50).some((e) => e.text === "SENSITIVE_A_LOG"));
  assert.ok(cdp.getNetworkEntries(31, { limit: 50 }).some((e) => e.url.endsWith("/secret_api")));
  return ev;
}

const logsGone = (cdp) => cdp.getConsoleEntries(31, "all", 50).length === 0 && cdp.getNetworkEntries(31, { limit: 50 }).length === 0;

test("A1: Chrome detaches first (chrome://, the Web Store), then tabs.onUpdated: the logs are wiped", { timeout: 15_000 }, async () => {
  const { chromeFake, listeners, calls, tab } = makeNavChrome();
  await withChrome(chromeFake, async () => {
    const cdp = new CdpManager({ policy: new ExtensionPolicy() });
    await attachWithLogs(cdp, listeners);
    // Measured in Chrome for Testing: onDetach(target_closed) comes first, and chrome.tabs.get already shows the
    // destination as pendingUrl. No Page.frameNavigated arrives.
    tab.pendingUrl = "chrome://settings/";
    listeners.detach({ tabId: 31 }, "target_closed");
    await flush();
    assert.ok(logsGone(cdp), "logs must be wiped when Chrome detached for a restricted page");
    assert.equal(cdp.attachedTabs.has(31), false);
    assert.deepEqual(calls.detach, [], "Chrome already detached; nothing left to detach");
    // tabs.onUpdated follows (background.js): the same outcome, no detach call for a tab that is not attached
    assert.equal(await cdp.noteTabDestination(31, "chrome://settings/"), true);
    assert.ok(logsGone(cdp));
    assert.deepEqual(calls.detach, []);
  });

  // Chrome's detach seen before the tab reports where it goes: tabs.onUpdated then wipes, though no longer attached
  const h = makeNavChrome();
  await withChrome(h.chromeFake, async () => {
    const cdp = new CdpManager({ policy: new ExtensionPolicy() });
    await attachWithLogs(cdp, h.listeners);
    h.listeners.detach({ tabId: 31 }, "target_closed");
    await flush();
    assert.equal(logsGone(cdp), false, "nothing says the tab left for a restricted page yet");
    assert.equal(await cdp.noteTabDestination(31, "https://chromewebstore.google.com/"), true);
    assert.ok(logsGone(cdp));
    assert.deepEqual(h.calls.detach, []);
  });
});

test("A1: tabs.onUpdated first, then a late Page.frameNavigated: wiped and detached once by the first", { timeout: 15_000 }, async () => {
  const { chromeFake, listeners, calls } = makeNavChrome();
  await withChrome(chromeFake, async () => {
    const cdp = new CdpManager({ policy: new ExtensionPolicy() });
    const ev = await attachWithLogs(cdp, listeners);
    // A denylisted domain that Chrome itself would let the extension debug
    assert.equal(await cdp.noteTabDestination(31, "https://bitwarden.com/vault"), true);
    assert.ok(logsGone(cdp));
    assert.deepEqual(calls.detach, [31]);
    assert.equal(cdp.attachedTabs.has(31), false);
    // An event that was already on its way changes nothing
    ev("Page.frameNavigated", { frame: { id: "F", url: "https://bitwarden.com/vault", loaderId: "LB" } });
    await flush();
    assert.ok(logsGone(cdp));
  });
});

test("A1: Page.frameNavigated first (about:blank), then tabs.onUpdated: wiped and detached", { timeout: 15_000 }, async () => {
  const { chromeFake, listeners, calls } = makeNavChrome();
  await withChrome(chromeFake, async () => {
    const cdp = new CdpManager({ policy: new ExtensionPolicy() });
    const ev = await attachWithLogs(cdp, listeners);
    ev("Page.frameNavigated", { frame: { id: "F", url: "about:blank", loaderId: "LC" } });
    await flush();
    assert.ok(logsGone(cdp));
    assert.deepEqual(calls.detach, [31]);
    assert.equal(await cdp.noteTabDestination(31, "about:blank"), true);
    assert.deepEqual(calls.detach, [31], "the tab is no longer attached: no second detach");
  });
});

test("A1: T5 stays: other detaches, allowed destinations and closed tabs keep the logs", { timeout: 15_000 }, async () => {
  const { chromeFake, listeners, calls, tab } = makeNavChrome();
  await withChrome(chromeFake, async () => {
    const cdp = new CdpManager({ policy: new ExtensionPolicy() });
    await attachWithLogs(cdp, listeners);
    // An allowed cross-site destination (tabs.onUpdated) keeps everything, debugger included
    assert.equal(await cdp.noteTabDestination(31, "https://b.example/two"), false);
    assert.equal(logsGone(cdp), false);
    assert.ok(cdp.attachedTabs.has(31));
    assert.deepEqual(calls.detach, []);
    assert.equal(await cdp.noteTabDestination(31, ""), false);
    // The user closed the debugging bar: the logs stay (T5)
    tab.pendingUrl = "chrome://settings/";
    listeners.detach({ tabId: 31 }, "canceled_by_user");
    await flush();
    assert.equal(logsGone(cdp), false);
    // Chrome detached while the tab stays on an allowed page: the logs stay
    await cdp.ensureAttached(31);
    tab.pendingUrl = "";
    listeners.detach({ tabId: 31 }, "target_closed");
    await flush();
    assert.equal(logsGone(cdp), false);
    // The tab was closed: chrome.tabs.onRemoved drops the logs, not this path
    await cdp.ensureAttached(31);
    tab.closed = true;
    listeners.detach({ tabId: 31 }, "target_closed");
    await flush();
    assert.equal(logsGone(cdp), false);
    // A plain detach keeps them too (T5)
    tab.closed = false;
    await cdp.ensureAttached(31);
    await cdp.detach(31);
    assert.equal(logsGone(cdp), false);
  });
});

test("A1: background.js hands every restricted or denied destination to the CDP layer, attached or not", () => {
  const bgSrc = readFileSync(new URL("../extension/background.js", import.meta.url), "utf8");
  assert.match(bgSrc, /chrome\.tabs\.onUpdated\.addListener\(\(tabId, changeInfo, tab\) => handleTabUpdated\(ctx, tabId, changeInfo, tab\)\)/);
  const src = readFileSync(new URL("../extension/lib/tab_events.js", import.meta.url), "utf8");
  const start = src.indexOf("export async function handleTabUpdated(ctx, tabId, changeInfo, tab)");
  assert.ok(start >= 0, "handleTabUpdated handler not found");
  const end = src.indexOf("export async function handleTabRemoved", start);
  const body = src.slice(start, end > start ? end : undefined);
  assert.match(body, /cdp\.noteTabDestination\(tabId, effectiveUrl\)/);
  assert.doesNotMatch(body, /cdp\.attachedTabs\.has\(tabId\) &&/, "the wipe must not depend on the debugger still being attached");
});

// ---------------------------------------------------------------------------------------------------------------
// A5: screenshot time limits fit the image and stay inside the Hub's tool timeout
// ---------------------------------------------------------------------------------------------------------------

/** A base64 PNG whose IHDR says width x height (the body is not a real image). */
function fakePngB64(width, height, totalBytes = 64) {
  const buf = Buffer.alloc(Math.max(33, Math.round(totalBytes)));
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(buf, 0);
  buf.writeUInt32BE(13, 8);
  buf.write("IHDR", 12, "ascii");
  buf.writeUInt32BE(width, 16);
  buf.writeUInt32BE(height, 20);
  return buf.toString("base64");
}

function makeShotCdp({ cssW = 1280, cssH = 717, contentH = 717, bytesPerPixel = 0 } = {}) {
  const cdp = new CdpManager({ policy: new ExtensionPolicy() });
  const sent = [];
  cdp.send = async (_tabId, method, params = {}, opts = {}) => {
    sent.push({ method, params, timeoutMs: opts.timeoutMs });
    if (method === "Page.getLayoutMetrics") {
      return {
        layoutViewport: { clientWidth: cssW, clientHeight: cssH, pageX: 0, pageY: 0 },
        cssLayoutViewport: { clientWidth: cssW, clientHeight: cssH, pageX: 0, pageY: 0 },
        cssContentSize: { width: cssW, height: contentH },
      };
    }
    if (method === "Page.captureScreenshot") {
      const w = Math.max(1, Math.round(params.clip.width * params.clip.scale));
      const h = Math.max(1, Math.round(params.clip.height * params.clip.scale));
      return { data: fakePngB64(w, h, 64 + w * h * bytesPerPixel) };
    }
    return {};
  };
  const captures = () => sent.filter((s) => s.method === "Page.captureScreenshot");
  return { cdp, sent, captures };
}

test("A5: captureTimeoutMs grows with the image and is bounded", () => {
  assert.equal(captureTimeoutMs(0, 0), 12_000);
  assert.equal(captureTimeoutMs(1280, 717), 13_836); // a viewport: about the old 12 s
  assert.equal(captureTimeoutMs(1265, 16000), 52_480); // the 16,000 px page at scale 1
  assert.equal(captureTimeoutMs(1265 * 0.586, 16000 * 0.586), 25_901); // its smaller retry
  assert.equal(captureTimeoutMs(3840, 16000), 90_000); // capped
  assert.equal(captureTimeoutMs(Number.NaN, 100), 12_000);
});

test("A5: each Page.captureScreenshot gets the limit that fits its image, inside the caller's time budget", { timeout: 15_000 }, async () => {
  // Viewport capture: about the old 12 s
  let { cdp, captures } = makeShotCdp();
  await cdp.captureScreenshot(1, { format: "png", timeBudgetMs: 112_000 });
  assert.equal(captures()[0].timeoutMs, captureTimeoutMs(1280, 717));

  // Full page of 16,000 CSS px: 53 s for the first capture; the smaller retry gets less
  ({ cdp, captures } = makeShotCdp({ contentH: 16000, bytesPerPixel: 0.05 }));
  const res = await cdp.captureScreenshot(1, { fullPage: true, format: "png", maxBytes: 200_000, timeBudgetMs: 112_000 });
  assert.equal(res.size_limited, true);
  const shots = captures();
  assert.ok(shots.length >= 2);
  assert.equal(shots[0].timeoutMs, captureTimeoutMs(1280, 16000));
  assert.ok(shots[1].timeoutMs < shots[0].timeoutMs);

  // A Hub with a 30 s tool timeout: no capture may wait longer than the budget left
  ({ cdp, captures } = makeShotCdp({ contentH: 16000 }));
  await cdp.captureScreenshot(1, { fullPage: true, format: "png", timeBudgetMs: screenshotTimeBudgetMs({ toolTimeoutSeconds: 30 }) });
  assert.ok(captures()[0].timeoutMs <= 22_000 && captures()[0].timeoutMs > 20_000, String(captures()[0].timeoutMs));

  // Zoom crops get a fitted limit too
  ({ cdp, captures } = makeShotCdp());
  cdp.getViewportCss = async () => ({ cssWidth: 1280, cssHeight: 717, pageX: 0, pageY: 0, layoutDpr: 1 });
  await cdp.captureZoomScreenshot(1, { x0: 0, y0: 0, x1: 400, y1: 300, coordinateSpace: "css_pixels", scale: 2, timeBudgetMs: 60_000 });
  assert.equal(captures()[0].timeoutMs, captureTimeoutMs(800, 600));

  // No budget given (older callers): only the fitted limit
  ({ cdp, captures } = makeShotCdp({ contentH: 16000 }));
  await cdp.captureScreenshot(1, { fullPage: true, format: "png" });
  assert.equal(captures()[0].timeoutMs, captureTimeoutMs(1280, 16000));
});

test("A5: a capture that runs out of time ends with a clear error before the budget, naming a background tab", { timeout: 20_000 }, async () => {
  const run = async ({ active, budgetMs }) => {
    const listeners = {};
    let captureCalls = 0;
    const chromeFake = {
      runtime: { id: EXT_ID },
      debugger: {
        attach: async () => {},
        detach: async () => {},
        // Page.captureScreenshot never answers (a background tab Chrome does not draw); everything else does
        sendCommand: (_t, method) => {
          if (method === "Page.captureScreenshot") {
            captureCalls += 1;
            return new Promise(() => {});
          }
          if (method === "Page.getLayoutMetrics") {
            return Promise.resolve({
              cssLayoutViewport: { clientWidth: 1280, clientHeight: 717, pageX: 0, pageY: 0 },
              cssContentSize: { width: 1280, height: 16000 },
            });
          }
          return Promise.resolve({});
        },
        getTargets: async () => [],
        onEvent: { addListener: (fn) => (listeners.event = fn) },
        onDetach: { addListener: () => {} },
      },
      tabs: { onRemoved: { addListener: () => {} }, get: async (id) => ({ id, active, windowId: 1 }) },
      windows: { get: async () => ({ state: "normal" }) },
    };
    return withChrome(chromeFake, async () => {
      const cdp = new CdpManager({ policy: new ExtensionPolicy() });
      await cdp.ensureAttached(5);
      const t0 = Date.now();
      const err = await cdp.captureScreenshot(5, { fullPage: true, format: "png", timeBudgetMs: budgetMs }).then(
        () => null,
        (e) => e
      );
      return { err, ms: Date.now() - t0, captureCalls };
    });
  };
  let out = await run({ active: false, budgetMs: 2_000 });
  assert.ok(out.err, "must fail");
  assert.ok(out.ms < 3_500, `took ${out.ms} ms`);
  assert.match(out.err.message, /The screenshot \(1280x16000 CSS px at scale 1\.00\) did not finish within 2 s/);
  assert.match(out.err.message, /not the visible tab of its window.*browser_switch_tab/);
  assert.match(out.err.message, /format='jpeg'/);
  out = await run({ active: true, budgetMs: 1_500 });
  assert.match(out.err.message, /did not finish within \d s\. The page may be busy: retry\./);
  // No time left at all: refused before Chrome is asked
  out = await run({ active: true, budgetMs: 1 });
  assert.match(out.err.message, /did not finish before the time left for this tool call ran out/);
  assert.equal(out.captureCalls, 0);
});

test("A5: the time budget follows the Hub's tool timeout, and every screenshot tool passes it", { timeout: 15_000 }, async () => {
  assert.equal(DEFAULT_HUB_TOOL_TIMEOUT_SECONDS, 120); // HubConfig.tool_timeout_seconds default
  assert.equal(screenshotTimeBudgetMs({}), 112_000);
  assert.equal(screenshotTimeBudgetMs({ toolTimeoutSeconds: 60 }), 52_000);
  assert.equal(screenshotTimeBudgetMs({ toolTimeoutSeconds: 30 }), 22_000);
  assert.equal(screenshotTimeBudgetMs({ toolTimeoutSeconds: 6 }), 5_000);
  assert.equal(screenshotTimeBudgetMs({ toolTimeoutSeconds: "junk" }), 112_000);

  const seen = [];
  const tab = { id: 7, windowId: 1, status: "complete", title: "", url: "https://shop.example.com/", active: true };
  const chromeMock = {
    runtime: { id: EXT_ID },
    tabs: { get: async () => ({ ...tab }), query: async () => [{ ...tab }], update: async () => ({ ...tab }) },
    windows: { update: async () => ({}) },
    scripting: { executeScript: async () => [{ result: null }] },
  };
  const shot = { image_base64: "aGk=", mime_type: "image/png" };
  const cdp = {
    attachedTabs: new Set(),
    ensureAttached: async () => false,
    getPendingDialog: () => null,
    captureScreenshot: async (_t, opts) => (seen.push(["shot", opts.timeBudgetMs]), shot),
    captureZoomScreenshot: async (_t, opts) => (seen.push(["zoom", opts.timeBudgetMs]), shot),
  };
  const state = { showAgentOverlay: false, autoGroupTabs: false, sidepanelPorts: new Set(), overlayTabs: new Set() };
  const ctx = { state, policy: new ExtensionPolicy({ mode: "autonomous" }), cdp, hub: { send: () => {}, toolTimeoutSeconds: 45 } };
  await withChrome(chromeMock, async () => {
    await executeTool(ctx, "browser_take_screenshot", { full_page: true, format: "png" });
    await executeTool(ctx, "browser_zoom_screenshot", { x0: 0, y0: 0, x1: 500, y1: 500 });
  });
  assert.deepEqual(seen, [
    ["shot", 37_000],
    ["zoom", 37_000],
  ]);
});

test("A5: HubSocketClient keeps the Hub's tool timeout from auth_ok", { timeout: 15_000 }, async () => {
  const token = "deadbeef".repeat(8);
  const origWs = globalThis.WebSocket;
  class FakeWS {
    static OPEN = 1;
    constructor() {
      this.readyState = 1;
      setTimeout(() => this.onopen?.(), 0);
    }
    send(data) {
      const msg = JSON.parse(data);
      if (msg.type === "auth_response") {
        (async () => {
          const proof = await computeServerHmacHex(token, this._nonce, msg.client_nonce, msg.client_id);
          this.onmessage?.({ data: JSON.stringify({ type: "auth_ok", server_proof: proof, tool_timeout_seconds: 45 }) });
        })();
      }
    }
    close() {
      this.readyState = 3;
    }
  }
  globalThis.WebSocket = FakeWS;
  try {
    const client = new HubSocketClient({ rolePrefix: "bg", onMessage: () => {}, onStatus: () => {} });
    assert.equal(client.toolTimeoutSeconds, 120);
    client.configure("ws://127.0.0.1:18765/ws/extension", token);
    client.connect();
    await new Promise((r) => setTimeout(r, 15));
    const nonce = "0123456789abcdef0123456789abcdef";
    client.ws._nonce = nonce;
    client.ws.onmessage({ data: JSON.stringify({ type: "auth_challenge", nonce }) });
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(client.authenticated, true);
    assert.equal(client.toolTimeoutSeconds, 45);
    assert.equal(screenshotTimeBudgetMs(client), 37_000);
    client.disconnect();
  } finally {
    globalThis.WebSocket = origWs;
  }
});

// ---------------------------------------------------------------------------------------------------------------
// A6 / A7: browser_type_text asks before it clicks; typed counts when a dialog opens
// ---------------------------------------------------------------------------------------------------------------

const BINDING_HASH = "00112233aabbccdd";
const INPUT_LOC = {
  ok: true,
  x: 40,
  y: 50,
  label: "Search Box",
  riskText: "Search Box",
  tagName: "INPUT",
  isContentEditable: false,
  isPassword: false,
  box: { left: 10, top: 40, width: 200, height: 24 },
};

function makeTypingHarness({ mode = "balanced", loc = INPUT_LOC, axLoc = null, focusKind = "input", onKey = null, onInsert = null } = {}) {
  const calls = { scripts: [], inserted: [], keys: [], clicks: [], order: [] };
  let pendingDialog = null;
  const tab = { id: 7, windowId: 1, status: "complete", title: "", url: "https://shop.example.com/search", active: true };
  const chromeMock = {
    runtime: { id: EXT_ID, onMessage: { addListener: () => {} } },
    tabs: {
      get: async () => ({ ...tab }),
      query: async () => [{ ...tab }],
      update: async () => ({ ...tab }),
      onUpdated: { addListener: () => {}, removeListener: () => {} },
      onRemoved: { addListener: () => {}, removeListener: () => {} },
    },
    windows: { update: async () => ({}) },
    scripting: {
      executeScript: async ({ func }) => {
        calls.scripts.push(func.name);
        calls.order.push(`script:${func.name}`);
        const answer = {
          resolveAndHighlightRefInPage: loc,
          ensureRefFocusedInPage: { ok: true, focused: true, tagName: loc?.tagName, isContentEditable: Boolean(loc?.isContentEditable) },
          isActiveElementSensitiveInPage: { isSensitive: false, inspected: true },
          describeTypingTargetInPage: { kind: focusKind },
          trackTypingTargetInPage: { ok: true },
          describeActionTargetsInPage: { ok: true, targets: [{ ref: "ref_1", tag: "input", name: "Search Box", binding_hash: BINDING_HASH }] },
        }[func.name];
        return [{ frameId: 0, result: answer ?? null }];
      },
    },
  };
  const cdp = {
    attachedTabs: new Set(),
    axNodeMap: new Map(),
    ensureAttached: async (id) => {
      cdp.attachedTabs.add(id);
      return false;
    },
    getPendingDialog: () => pendingDialog,
    openDialog: (type = "alert") => {
      pendingDialog = { type, message: "ENTER_ALERT" };
    },
    resolveAxNodeBox: async () => axLoc,
    navigationRequests: () => ({ main: 0, sub: 0 }),
    dispatchClick: async (_t, x, y) => {
      calls.clicks.push([x, y]);
      calls.order.push("click");
      return { dialogOpened: false };
    },
    dispatchInsertText: async (_t, text) => {
      calls.inserted.push(text);
      calls.order.push(`insert:${text}`);
      return (onInsert && onInsert(text, cdp)) || { dialogOpened: false };
    },
    dispatchKey: async (_t, key, mods) => {
      const k = `${(mods || []).length ? `${mods.join("+")}+` : ""}${key}`;
      calls.keys.push(k);
      calls.order.push(`key:${k}`);
      return (onKey && onKey(k, cdp)) || { dialogOpened: false };
    },
    waitForActionSettle: async () => ({ settled: true }),
  };
  const state = { showAgentOverlay: false, autoGroupTabs: false, sidepanelPorts: new Set(), overlayTabs: new Set(), agentCreatedTabs: new Set() };
  const ctx = { state, policy: new ExtensionPolicy({ mode }), cdp, hub: { send: () => {} } };
  return { ctx, calls, chromeMock, cdp };
}

test("A6: a line break into a single-line ref asks before anything reaches the page; approval then clicks and types", { timeout: 15_000 }, async () => {
  const h = makeTypingHarness();
  await withChrome(h.chromeMock, async () => {
    const args = { ref_id: "ref_1", text: "hello\nworld", _newline_submit_needs_approval: true };
    const out = await executeTool(h.ctx, "browser_type_text", args);
    assert.equal(out.needsApproval, true);
    assert.equal(out.resolvedLabel, null, "the M6 card text, not a risky-label notice");
    assert.equal(out.error, 'Typing a line break into "Search Box" presses Enter, which can submit the form; approval required');
    // Nothing reached the page: no click, no focus call, no text, no key
    assert.deepEqual(h.calls.clicks, []);
    assert.equal(h.calls.scripts.includes("ensureRefFocusedInPage"), false);
    assert.deepEqual(h.calls.inserted, []);
    assert.deepEqual(h.calls.keys, []);
    assert.deepEqual(h.calls.scripts, ["resolveAndHighlightRefInPage"]);

    // Approved (with the Hub's binding hash): the W1_CLICK binding check, then click, focus, text and Enter
    h.calls.order.length = 0;
    const done = await executeTool(h.ctx, "browser_type_text", { ...args, _expected_binding_hash: BINDING_HASH }, { approvedByUser: true });
    assert.equal(done.result.submitted, true);
    assert.equal(done.result.typed_chars, "hello\nworld".length);
    const o = h.calls.order;
    assert.ok(o.indexOf("script:describeActionTargetsInPage") < o.indexOf("click"), o.join(","));
    assert.ok(o.indexOf("click") < o.indexOf("script:ensureRefFocusedInPage"), o.join(","));
    assert.deepEqual(h.calls.inserted, ["hello", "world"]);
    assert.deepEqual(h.calls.keys, ["Enter"]);
  });

  // An approval that is not bound to the element is still refused before the click (W1_CLICK)
  const unbound = makeTypingHarness();
  await withChrome(unbound.chromeMock, async () => {
    await assert.rejects(
      executeTool(unbound.ctx, "browser_type_text", { ref_id: "ref_1", text: "a\nb", _newline_submit_needs_approval: true }, { approvedByUser: true }),
      /not bound to the page element/
    );
    assert.deepEqual(unbound.calls.clicks, []);
  });

  // Older Hub without the hint: balanced and strict ask before the click; autonomous types at once
  for (const [mode, asks] of [
    ["strict", true],
    ["balanced", true],
    ["autonomous", false],
    ["unattended", false],
  ]) {
    const m = makeTypingHarness({ mode });
    await withChrome(m.chromeMock, async () => {
      const out = await executeTool(m.ctx, "browser_type_text", { ref_id: "ref_1", text: "x\ny" });
      assert.equal(Boolean(out.needsApproval), asks, mode);
      assert.equal(m.calls.clicks.length, asks ? 0 : 1, mode);
    });
  }
});

test("A6: M6 is unchanged: textareas and editors type line breaks without asking; the check after the click stays", { timeout: 15_000 }, async () => {
  // Textarea ref: no approval, the text keeps its line breaks, no Enter
  let h = makeTypingHarness({ loc: { ...INPUT_LOC, tagName: "TEXTAREA", label: "Notes Box" }, focusKind: "textarea" });
  await withChrome(h.chromeMock, async () => {
    const out = await executeTool(h.ctx, "browser_type_text", { ref_id: "ref_1", text: "line1\nline2", _newline_submit_needs_approval: true });
    assert.equal(out.needsApproval, undefined);
    assert.deepEqual(h.calls.clicks.length, 1);
    assert.deepEqual(h.calls.inserted, ["line1\nline2"]);
    assert.deepEqual(h.calls.keys, []);
  });
  // contenteditable ref: Shift+Enter, no approval
  h = makeTypingHarness({ loc: { ...INPUT_LOC, tagName: "DIV", isContentEditable: true }, focusKind: "contenteditable" });
  await withChrome(h.chromeMock, async () => {
    const out = await executeTool(h.ctx, "browser_type_text", { ref_id: "ref_1", text: "hi\nthere", _newline_submit_needs_approval: true });
    assert.equal(out.needsApproval, undefined);
    assert.ok(h.calls.keys.every((k) => k === "Shift+Enter"));
  });
  // A textarea ref whose click moved focus into a single-line field: the check after the click still asks
  h = makeTypingHarness({ loc: { ...INPUT_LOC, tagName: "TEXTAREA" }, focusKind: "input" });
  await withChrome(h.chromeMock, async () => {
    const out = await executeTool(h.ctx, "browser_type_text", { ref_id: "ref_1", text: "a\nb", _newline_submit_needs_approval: true });
    assert.equal(out.needsApproval, true);
    assert.match(out.error, /presses Enter, which can submit the form/);
    assert.deepEqual(h.calls.keys, []);
  });
  // submit=true is the Hub's own decision; the line-break check does not add a second ask
  h = makeTypingHarness({ mode: "autonomous" });
  await withChrome(h.chromeMock, async () => {
    const out = await executeTool(h.ctx, "browser_type_text", { ref_id: "ref_1", text: "q\nr", submit: true, _newline_submit_needs_approval: true });
    assert.equal(out.needsApproval, undefined);
  });
  // A risky label still gets the risky-label approval first (resolvedLabel), before any click
  h = makeTypingHarness({ loc: { ...INPUT_LOC, label: "Send payment", riskText: "Send payment" } });
  await withChrome(h.chromeMock, async () => {
    const out = await executeTool(h.ctx, "browser_type_text", { ref_id: "ref_1", text: "x\n", _newline_submit_needs_approval: true });
    assert.equal(out.needsApproval, true);
    assert.equal(out.resolvedLabel, "Send payment");
    assert.deepEqual(h.calls.clicks, []);
  });
  // A password ref is still refused before anything (W2_CONTENT_A)
  h = makeTypingHarness({ loc: { ...INPUT_LOC, isPassword: true } });
  await withChrome(h.chromeMock, async () => {
    await assert.rejects(
      executeTool(h.ctx, "browser_type_text", { ref_id: "ref_1", text: "x\ny", _newline_submit_needs_approval: true }),
      /Blocked automated typing into <input type='password'>/
    );
    assert.deepEqual(h.calls.clicks, []);
  });
  // No ref: nothing is clicked anyway; the focused field decides as before
  h = makeTypingHarness({ focusKind: "input" });
  await withChrome(h.chromeMock, async () => {
    const out = await executeTool(h.ctx, "browser_type_text", { text: "x\ny", _newline_submit_needs_approval: true });
    assert.equal(out.needsApproval, true);
    assert.deepEqual(h.calls.clicks, []);
  });
});

test("A6: accessibility refs use the AX facts: a same-page multi-line box types; a cross-origin frame asks first", { timeout: 15_000 }, async () => {
  const ax = { ok: true, x: 30, y: 30, label: "Message", riskText: "Message textbox", isPassword: false, isContentEditable: false };
  let h = makeTypingHarness({ axLoc: { ...ax, inIframe: false, multiline: true, editable: "plaintext" }, focusKind: "textarea" });
  await withChrome(h.chromeMock, async () => {
    const out = await executeTool(h.ctx, "browser_type_text", { ref_id: "ax_12", text: "a\nb", _newline_submit_needs_approval: true });
    assert.equal(out.needsApproval, undefined);
    assert.deepEqual(h.calls.inserted, ["a\nb"]);
  });
  // Focus inside a cross-origin frame cannot be read after the click either: ask before clicking
  h = makeTypingHarness({ axLoc: { ...ax, inIframe: true, multiline: true, editable: "plaintext" }, focusKind: "other" });
  await withChrome(h.chromeMock, async () => {
    const out = await executeTool(h.ctx, "browser_type_text", { ref_id: "ax_s1_12", text: "a\nb", _newline_submit_needs_approval: true });
    assert.equal(out.needsApproval, true);
    assert.deepEqual(h.calls.clicks, []);
  });
  // A single-line AX textbox on the page asks before clicking
  h = makeTypingHarness({ axLoc: { ...ax, inIframe: false, multiline: false, editable: "plaintext" } });
  await withChrome(h.chromeMock, async () => {
    const out = await executeTool(h.ctx, "browser_type_text", { ref_id: "ax_9", text: "a\nb", _newline_submit_needs_approval: true });
    assert.equal(out.needsApproval, true);
    assert.deepEqual(h.calls.clicks, []);
  });

  // The rule on its own
  assert.equal(refLineBreakSubmits({ tagName: "INPUT" }, "ref_1"), true);
  assert.equal(refLineBreakSubmits({ tagName: "TEXTAREA" }, "ref_1"), false);
  assert.equal(refLineBreakSubmits({ tagName: "DIV", isContentEditable: true }, "ref_1"), false);
  assert.equal(refLineBreakSubmits({ tagName: "DIV" }, "ref_1"), true);
  assert.equal(refLineBreakSubmits(null, "ref_1"), true);
  assert.equal(refLineBreakSubmits({ multiline: true }, "ref_1"), true, "AX facts only count for ax_ refs");
  assert.equal(refLineBreakSubmits({ editable: "richtext", inIframe: false }, "ax_3"), false);
  assert.equal(refLineBreakSubmits({ editable: "richtext", inIframe: true }, "ax_s2_3"), true);
});

test("A6: the CDP layer records multiline and editable for accessibility refs", { timeout: 15_000 }, async () => {
  const listeners = {};
  const chromeFake = {
    runtime: { id: EXT_ID },
    debugger: {
      attach: async () => {},
      detach: async () => {},
      sendCommand: async (_t, method, params) => {
        if (method === "Accessibility.getFullAXTree") {
          return {
            nodes: [
              { nodeId: "1", role: { value: "textbox" }, name: { value: "Notes" }, backendDOMNodeId: 11, properties: [{ name: "multiline", value: { type: "boolean", value: true } }, { name: "editable", value: { type: "token", value: "plaintext" } }] },
              { nodeId: "2", role: { value: "textbox" }, name: { value: "Search" }, backendDOMNodeId: 12, properties: [{ name: "editable", value: { type: "token", value: "plaintext" } }] },
            ],
          };
        }
        if (method === "DOM.getContentQuads") return { quads: [[0, 0, 100, 0, 100, 20, 0, 20]] };
        return {};
      },
      getTargets: async () => [],
      onEvent: { addListener: (fn) => (listeners.event = fn) },
      onDetach: { addListener: () => {} },
    },
    tabs: { onRemoved: { addListener: () => {} }, get: async (id) => ({ id, active: true }) },
  };
  await withChrome(chromeFake, async () => {
    const cdp = new CdpManager({ policy: new ExtensionPolicy() });
    cdp._ownHostNodeIds = async () => ({ ids: new Set(), hosts: 0 });
    await cdp.readCompactAxTree(3, 50);
    const notes = await cdp.resolveAxNodeBox(3, "ax_1");
    const search = await cdp.resolveAxNodeBox(3, "ax_2");
    assert.equal(notes.multiline, true);
    assert.equal(notes.editable, "plaintext");
    assert.equal(search.multiline, false);
    assert.equal(refLineBreakSubmits(notes, "ax_1"), false);
    assert.equal(refLineBreakSubmits(search, "ax_2"), true);
  });
});

test("A7: a dialog opened by the Enter stops the typing and reports what was typed, what was not, and the dialog", { timeout: 15_000 }, async () => {
  const text = "hi\nNEVER_TYPED_TAIL";
  const h = makeTypingHarness({
    mode: "unattended",
    onKey: (k, cdp) => {
      if (k === "Enter") {
        cdp.openDialog("alert");
        return { dialogOpened: true };
      }
      return null;
    },
  });
  await withChrome(h.chromeMock, async () => {
    const out = await executeTool(h.ctx, "browser_type_text", { ref_id: "ref_1", text, _newline_submit_needs_approval: false });
    const r = out.result;
    assert.deepEqual(h.calls.inserted, ["hi"]);
    assert.deepEqual(h.calls.keys, ["Enter"]);
    assert.equal(r.typed_chars, 3);
    assert.equal(r.not_typed_chars, 16);
    assert.equal(r.typed_chars + r.not_typed_chars, text.length);
    assert.equal(r.dialog_opened, true);
    assert.equal(r.submitted, false, "N8: a dialog in the way is not reported as a submit");
    assert.match(r.not_typed_reason, /^a JavaScript alert dialog opened while typing, so the rest was not typed/);
    assert.match(r.not_typed_reason, /browser_handle_dialog/);
    assert.equal(r.pending_dialog.type, "alert");
  });
});

test("A7: a dialog from the page's input handler, after the last Enter, or on a one-shot insert is counted right", { timeout: 15_000 }, async () => {
  // The second line's insert opens the dialog: that line was typed, the rest was not
  let h = makeTypingHarness({
    mode: "unattended",
    onInsert: (text, cdp) => {
      if (text === "b") {
        cdp.openDialog("confirm");
        return { dialogOpened: true };
      }
      return null;
    },
  });
  await withChrome(h.chromeMock, async () => {
    const r = (await executeTool(h.ctx, "browser_type_text", { text: "a\nb\nc", _newline_submit_needs_approval: false })).result;
    assert.deepEqual(h.calls.inserted, ["a", "b"]);
    assert.equal(r.typed_chars, 3);
    assert.equal(r.not_typed_chars, 2);
    assert.match(r.not_typed_reason, /a JavaScript confirm dialog/);
    assert.equal(r.dialog_opened, true);
  });

  // The Enter at the very end opens it: everything was typed, nothing is missing
  h = makeTypingHarness({
    mode: "unattended",
    onKey: (k, cdp) => (k === "Enter" ? (cdp.openDialog(), { dialogOpened: true }) : null),
  });
  await withChrome(h.chromeMock, async () => {
    const r = (await executeTool(h.ctx, "browser_type_text", { text: "hi\n", _newline_submit_needs_approval: false })).result;
    assert.equal(r.typed_chars, 3);
    assert.equal(r.not_typed_chars, undefined);
    assert.equal(r.dialog_opened, true);
  });

  // One insert without line breaks is all or nothing (unchanged count), and says a dialog opened
  h = makeTypingHarness({ mode: "unattended", onInsert: (_t, cdp) => (cdp.openDialog(), { dialogOpened: true }) });
  await withChrome(h.chromeMock, async () => {
    const r = (await executeTool(h.ctx, "browser_type_text", { text: "plain text" })).result;
    assert.equal(r.typed_chars, "plain text".length);
    assert.equal(r.not_typed_chars, undefined);
    assert.equal(r.dialog_opened, true);
  });

  // No dialog: the result has no dialog fields (unchanged)
  h = makeTypingHarness({ mode: "unattended" });
  await withChrome(h.chromeMock, async () => {
    const r = (await executeTool(h.ctx, "browser_type_text", { text: "red\ngreen", _newline_submit_needs_approval: false })).result;
    assert.equal(r.typed_chars, "red\ngreen".length);
    assert.equal(r.dialog_opened, undefined);
    assert.equal(r.not_typed_chars, undefined);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// A9: card expiry and security-code fields are secret by name, id, label or placeholder; ordinary dates are not
// ---------------------------------------------------------------------------------------------------------------

const SNAPSHOT_SRC = readFileSync(new URL("../extension/lib/snapshot.js", import.meta.url), "utf8");
const RECORDER_SRC = readFileSync(new URL("../extension/lib/workflow_recorder.js", import.meta.url), "utf8");
const REPLAYER_SRC = readFileSync(new URL("../extension/lib/workflow_replayer.js", import.meta.url), "utf8");
const SECRET_RE = /\/\/ ==== agy:secret-field:begin ====[\s\S]*?\/\/ ==== agy:secret-field:end ====/g;

function loadSecretBlock(src) {
  const block = src.match(SECRET_RE)[0];
  const ctx = vm.createContext({ Symbol, WeakSet, WeakMap, Map, Set, Math, Number, String, Array, parseFloat });
  vm.runInContext(`${block}\n;globalThis.__out = { agySecretField, agySecretHint };`, ctx);
  return ctx.__out;
}

function fakeInput(attrs = {}, labels = []) {
  return {
    nodeType: 1,
    tagName: "INPUT",
    type: (attrs.type || "text").toLowerCase(),
    id: attrs.id || "",
    labels: labels.map((t) => ({ textContent: t })),
    isContentEditable: false,
    ownerDocument: {
      defaultView: { getComputedStyle: () => ({ webkitTextSecurity: "none", getPropertyValue: () => "" }) },
      getElementById: () => null,
    },
    getRootNode() {
      return this.ownerDocument;
    },
    getAttribute: (k) => (k === "id" ? attrs.id || null : attrs[k] ?? null),
  };
}

const CARD_FIELDS = [
  [{ name: "expiry", placeholder: "MM/YY" }, []], // the smoke test's field
  [{ name: "expiry" }, []],
  [{ id: "f9" }, ["Expiry date"]],
  [{ name: "f9", placeholder: "MM / YY" }, []],
  [{ name: "f9", placeholder: "MMYY" }, []],
  [{ name: "f9", placeholder: "MM/AA" }, []],
  [{ name: "cc-exp" }, []],
  [{ id: "cardExpiry" }, []],
  [{ name: "card_expiration_date" }, []],
  [{ name: "exp_month" }, []],
  [{ name: "exp-year" }, []],
  [{ id: "expirationMonth" }, []],
  [{ name: "expiryYear" }, []],
  [{ name: "expDate" }, []],
  [{ "aria-label": "Valid thru" }, []],
  [{ name: "cvn" }, []],
  [{ id: "f3" }, ["CVD"]],
  [{ name: "cvc2" }, []],
  [{ name: "card_verification_value" }, []],
  [{ "aria-label": "Verification value" }, []],
  [{ placeholder: "Security code" }, []],
  [{ name: "ccexpmonth" }, []],
  [{ id: "billingCCExpiry" }, []],
  [{ name: "x_card_exp_mm" }, []],
  [{ name: "f9" }, ["Card expires"]],
];

const ORDINARY_FIELDS = [
  [{ name: "booking_date", placeholder: "DD/MM/YYYY" }, ["Booking date"]],
  [{ name: "dob", placeholder: "MM/DD/YYYY" }, ["Date of birth"]],
  [{ name: "birthdate" }, ["Birth date"]],
  [{ name: "birth_month" }, []],
  [{ name: "checkin", placeholder: "mm/dd/yyyy" }, ["Check-in"]],
  [{ name: "start_date", placeholder: "MM/YYYY" }, ["Start date"]], // job history: a four-digit year
  [{ name: "expected_delivery" }, ["Expected date"]],
  [{ name: "export_date" }, []],
  [{ name: "experience" }, ["Experience"]],
  [{ name: "month" }, ["Month"]],
  [{ name: "date" }, ["Date"]],
  [{ name: "exp_years" }, ["Years of experience"]], // job forms
  [{ id: "expYears" }, []],
  [{ name: "exp_months" }, []],
  [{ name: "accExpenses" }, ["Account expenses"]],
  [{ name: "card_expenses" }, []],
  [{ name: "membership_valid_through" }, []],
  [{ name: "expiration_date" }, ["Expiration date"]], // without a card word or MM/YY: a document or product date
  [{ name: "fullName" }, []],
  [{ name: "shippingCity" }, []],
];

test("A9: canonical secret_field.ts and every workflow copy catch card expiry and security-code fields by name, id, label or placeholder", async () => {
  assert.ok(SNAPSHOT_SRC.split("\n").length <= 80, "snapshot.js must be a thin <= 80 line facade");
  assert.equal((SNAPSHOT_SRC.match(SECRET_RE) || []).length, 0, "snapshot.js must have zero duplicate agy:secret-field blocks");

  const { agySecretField: tsSecretField } = await import("../extension/dist/snapshot_compat.js");
  const recCopies = RECORDER_SRC.match(SECRET_RE) || [];
  const repCopies = REPLAYER_SRC.match(SECRET_RE) || [];
  assert.equal(recCopies.length, 1);
  assert.ok(repCopies.length >= 2);
  for (const copy of repCopies) {
    assert.equal(copy, recCopies[0], "workflow_replayer.js agy:secret-field must stay byte-identical to workflow_recorder.js");
  }

  for (const [label, agySecretField] of [
    ["secret_field.ts", tsSecretField],
    ["workflow_recorder.js", loadSecretBlock(RECORDER_SRC).agySecretField],
    ["workflow_replayer.js", loadSecretBlock(REPLAYER_SRC).agySecretField],
  ]) {
    for (const [attrs, labels] of CARD_FIELDS) {
      const r = agySecretField(fakeInput(attrs, labels));
      assert.equal(r.secret, true, `${label}: ${JSON.stringify(attrs)} ${labels} must be secret`);
      assert.equal(r.strong, false, `${label}: a name hint redacts but does not block typing`);
    }
    // The autocomplete tokens stay strong signals
    for (const ac of ["cc-exp", "cc-exp-month", "cc-exp-year", "cc-csc"]) {
      assert.equal(agySecretField(fakeInput({ autocomplete: ac })).strong, true, `${label}: ${ac}`);
    }
  }
});

test("A9: ordinary date fields (a booking date, a birth date) and plain fields are not caught", () => {
  const { agySecretField, agySecretHint } = loadSecretBlock(RECORDER_SRC);
  for (const [attrs, labels] of ORDINARY_FIELDS) {
    assert.equal(agySecretField(fakeInput(attrs, labels)).secret, false, `${JSON.stringify(attrs)} ${labels} must stay plain`);
  }
  // The E3 fields from before still match, and the old plain ones still do not
  for (const name of ["billingCardNumber", "cardnumber", "card_number", "cvv2", "otpcode", "userpassword"]) {
    assert.equal(agySecretHint(name), true, name);
  }
  for (const name of ["footprint", "description", "opinion", "secretary", "shipping"]) {
    assert.equal(agySecretHint(name), false, name);
  }
  // Page text is untrusted: a long crafted label is still checked at once
  const t0 = Date.now();
  for (const text of ["cc exp " + "yy ".repeat(20_000) + "x", "card expiry " + "mm".repeat(40_000) + "!", "exp ".repeat(30_000)]) {
    agySecretHint(text);
  }
  assert.ok(Date.now() - t0 < 1_000, `took ${Date.now() - t0} ms`);
});
