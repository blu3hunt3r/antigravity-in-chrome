// Page-action race regressions (N4, N5, N8) for extension logic that runs without a browser.
// Real Chrome behaviour is covered by tests/test_live_page_races.py (live_chrome).
import assert from "node:assert/strict";
import test from "node:test";

import { CdpManager } from "../extension/lib/cdp.js";
import { ExtensionPolicy } from "../extension/lib/policy.js";
import {
  AX_TREE_OWN_UI_NOTICE,
  clickReceiptVerdict,
  executeTool,
  noteClickReceipt,
  trackTypingTargetInPage,
} from "../extension/lib/tool_executor.js";

const EXT_ID = "selfextensionid";

async function withChrome(chromeMock, fn) {
  const prev = globalThis.chrome;
  globalThis.chrome = chromeMock;
  try {
    return await fn();
  } finally {
    globalThis.chrome = prev;
  }
}

// Executor harness: fake chrome.* and a fake CdpManager. `scripts` answers in-page functions by name.
function makeHarness({ url = "https://shop.example.com/search", mode = "autonomous", scripts = {}, cdpExtra = {} } = {}) {
  const calls = { scripts: [], inserted: [], keys: [], clicks: [], settles: 0, sent: [] };
  const tab = { id: 7, windowId: 1, status: "complete", title: "", url, active: true };
  const listeners = { message: [], updated: new Set() };
  const chromeMock = {
    runtime: { id: EXT_ID, onMessage: { addListener: (fn) => listeners.message.push(fn) } },
    tabs: {
      get: async (id) => {
        if (id !== tab.id) throw new Error(`No tab with id: ${id}`);
        return { ...tab };
      },
      query: async () => [{ ...tab }],
      update: async () => ({ ...tab }),
      onUpdated: { addListener: (fn) => listeners.updated.add(fn), removeListener: (fn) => listeners.updated.delete(fn) },
      onRemoved: { addListener: () => {}, removeListener: () => {} },
    },
    windows: { update: async () => ({}) },
    scripting: {
      executeScript: async ({ target, func, args }) => {
        calls.scripts.push({ tabId: target.tabId, name: func.name, args });
        if (scripts[func.name]) return [{ frameId: 0, result: await scripts[func.name](...(args || [])) }];
        if (func.name === "isActiveElementSensitiveInPage") return [{ result: { isSensitive: false } }];
        if (func.name === "describeTypingTargetInPage") return [{ result: { kind: "input" } }];
        if (func.name === "trackTypingTargetInPage") return [{ result: { ok: true } }];
        return [{ result: null }];
      },
    },
  };
  const cdp = {
    attachedTabs: new Set(),
    axNodeMap: new Map(),
    ensureAttached: async (tabId) => {
      cdp.attachedTabs.add(tabId);
      return false;
    },
    getPendingDialog: () => null,
    dispatchInsertText: async (_tabId, text) => {
      calls.inserted.push(text);
      return { dialogOpened: false };
    },
    dispatchKey: async (_tabId, key, mods) => {
      calls.keys.push(`${(mods || []).length ? `${mods.join("+")}+` : ""}${key}`);
      return { dialogOpened: false };
    },
    dispatchClick: async (_tabId, x, y) => {
      calls.clicks.push([x, y]);
      return { dialogOpened: false };
    },
    waitForActionSettle: async () => {
      calls.settles += 1;
      return { settled: true };
    },
    ...cdpExtra,
  };
  const state = {
    showAgentOverlay: false,
    autoGroupTabs: false,
    activeTurnRunning: false,
    activeTurnTabId: null,
    agentCreatedTabs: new Set(),
    turnCreatedTabs: new Set(),
    overlayTabs: new Set(),
  };
  const ctx = { state, policy: new ExtensionPolicy({ mode }), cdp, hub: { send: (m) => calls.sent.push(m) } };
  // The page navigates: the tab reports the new URL, as chrome.tabs does once the load finished
  const navigate = (newUrl) => {
    tab.url = newUrl;
    for (const fn of [...listeners.updated]) fn(tab.id, { status: "complete", url: newUrl }, { ...tab });
  };
  return { ctx, calls, chromeMock, listeners, tab, navigate };
}

// ---------------------------------------------------------------------------------------------------------
// N8: typing after a submitting Enter
// ---------------------------------------------------------------------------------------------------------

test("N8: an Enter that starts a navigation stops the typing loop and reports what was not typed", { timeout: 15_000 }, async () => {
  const nav = { main: 0, sub: 0 };
  const h = makeHarness({ cdpExtra: { navigationRequests: () => ({ ...nav }) } });
  h.ctx.cdp.dispatchKey = async (_tabId, key) => {
    h.calls.keys.push(key);
    nav.main += 1; // Chrome reports Page.frameRequestedNavigation while the Enter is still being handled
    h.navigate("https://shop.example.com/results?q=first");
    return { dialogOpened: false };
  };
  await withChrome(h.chromeMock, async () => {
    const out = await executeTool(h.ctx, "browser_type_text", { text: "first\nsecond\nthird", _newline_submit_needs_approval: false });
    // Only the first line and its Enter: nothing typed into the old field again, nor into the next page
    assert.deepEqual(h.calls.inserted, ["first"]);
    assert.deepEqual(h.calls.keys, ["Enter"]);
    assert.equal(out.result.submitted, true);
    assert.equal(out.result.typed_chars, "first\n".length);
    assert.equal(out.result.not_typed_chars, "second\nthird".length);
    assert.match(out.result.not_typed_reason, /started loading another page/);
    assert.equal(out.result.url, "https://shop.example.com/results?q=first");
    assert.equal(out.result.page_still_loading, undefined);
    // The field is marked before typing; no read-back of the old field after the page changed
    assert.ok(h.calls.scripts.some((s) => s.name === "trackTypingTargetInPage" && s.args[0] === "mark"));
    assert.ok(!h.calls.scripts.some((s) => s.name === "readRefValueInPage"));
  });
});

test("N8: an Enter whose key-up fails because its navigation already started still counts as pressed", { timeout: 15_000 }, async () => {
  const nav = { main: 0, sub: 0 };
  const h = makeHarness({ cdpExtra: { navigationRequests: () => ({ ...nav }) } });
  h.ctx.cdp.dispatchKey = async () => {
    h.calls.keys.push("Enter");
    nav.main += 1;
    h.navigate("https://shop.example.com/results?q=a");
    throw new Error("Inspected target navigated or closed");
  };
  await withChrome(h.chromeMock, async () => {
    const out = await executeTool(h.ctx, "browser_type_text", { text: "a\r\nb", _newline_submit_needs_approval: false });
    assert.deepEqual(h.calls.inserted, ["a"]);
    assert.equal(out.result.submitted, true);
    assert.equal(out.result.typed_chars, "a\r\n".length);
    assert.equal(out.result.not_typed_chars, 1);
  });

  // Without a navigation the same failure is a real error, never swallowed
  const h2 = makeHarness({ cdpExtra: { navigationRequests: () => ({ main: 0, sub: 0 }) } });
  h2.ctx.cdp.dispatchKey = async () => {
    throw new Error("key press failed");
  };
  await withChrome(h2.chromeMock, async () => {
    await assert.rejects(
      executeTool(h2.ctx, "browser_type_text", { text: "a\nb", _newline_submit_needs_approval: false }),
      /key press failed/
    );
  });
});

test("N8: a field that is gone, lost focus, or cannot be found after the Enter stops the typing", { timeout: 15_000 }, async () => {
  const cases = [
    { answer: { ok: false, reason: "field_gone" }, reason: /field was removed/ },
    { answer: { ok: false, reason: "focus_moved" }, reason: /focus left the field/ },
    { answer: { ok: false, reason: "page_changed" }, reason: /could not be found again/ },
    { answer: null, reason: /could not be found again/ }, // the probe itself failed: fail closed
  ];
  for (const c of cases) {
    const h = makeHarness({
      cdpExtra: { navigationRequests: () => ({ main: 0, sub: 0 }) },
      scripts: { trackTypingTargetInPage: (action) => (action === "mark" ? { ok: true, inFrame: false, tag: "INPUT" } : c.answer) },
    });
    await withChrome(h.chromeMock, async () => {
      const out = await executeTool(h.ctx, "browser_type_text", { text: "first\nsecond", _newline_submit_needs_approval: false });
      assert.deepEqual(h.calls.inserted, ["first"], JSON.stringify(c));
      assert.deepEqual(h.calls.keys, ["Enter"], "no further Enter and no final submit Enter");
      assert.equal(out.result.typed_chars, "first\n".length);
      assert.equal(out.result.not_typed_chars, "second".length);
      assert.match(out.result.not_typed_reason, c.reason);
      assert.equal(out.result.url, undefined);
    });
  }
});

test("N8: an Enter that keeps the field (tag inputs, chat boxes) types every line and reports nothing missing", { timeout: 15_000 }, async () => {
  const nav = { main: 0, sub: 0 };
  const h = makeHarness({
    cdpExtra: { navigationRequests: () => ({ ...nav }) },
    scripts: { trackTypingTargetInPage: (action) => (action === "mark" ? { ok: true, inFrame: false, tag: "INPUT" } : { ok: true }) },
  });
  // A navigation inside a sub-frame (an ad, a widget) does not stop typing into a top-level field
  h.ctx.cdp.dispatchKey = async (_tabId, key) => {
    h.calls.keys.push(key);
    nav.sub += 1;
    return { dialogOpened: false };
  };
  await withChrome(h.chromeMock, async () => {
    const out = await executeTool(h.ctx, "browser_type_text", { text: "red\ngreen\nblue", _newline_submit_needs_approval: false });
    assert.deepEqual(h.calls.inserted, ["red", "green", "blue"]);
    assert.deepEqual(h.calls.keys, ["Enter", "Enter"]);
    assert.equal(out.result.typed_chars, "red\ngreen\nblue".length);
    assert.equal(out.result.not_typed_chars, undefined);
    assert.equal(out.result.not_typed_reason, undefined);
    assert.equal(h.calls.scripts.filter((s) => s.name === "trackTypingTargetInPage" && s.args[0] === "check").length, 2);
  });

  // The same sub-frame navigation stops typing when the field itself is inside a frame
  const nav2 = { main: 0, sub: 0 };
  const h2 = makeHarness({
    cdpExtra: { navigationRequests: () => ({ ...nav2 }) },
    scripts: { trackTypingTargetInPage: (action) => (action === "mark" ? { ok: true, inFrame: true, tag: "IFRAME" } : { ok: true }) },
  });
  h2.ctx.cdp.dispatchKey = async (_tabId, key) => {
    h2.calls.keys.push(key);
    nav2.sub += 1;
    return { dialogOpened: false };
  };
  await withChrome(h2.chromeMock, async () => {
    const out = await executeTool(h2.ctx, "browser_type_text", { text: "red\ngreen", _newline_submit_needs_approval: false });
    assert.deepEqual(h2.calls.inserted, ["red"]);
    assert.equal(out.result.not_typed_chars, "green".length);
    assert.match(out.result.not_typed_reason, /started loading another page/);
  });
});

test("N8: trackTypingTargetInPage answers page_changed in a new document, field_gone and focus_moved", () => {
  const KEY = Symbol.for("agy.typing_target.v1");
  const prevDoc = globalThis.document;
  const field = { tagName: "INPUT", isConnected: true };
  const other = { tagName: "INPUT", isConnected: true };
  globalThis.document = { activeElement: field };
  try {
    delete globalThis[KEY];
    assert.deepEqual(trackTypingTargetInPage("mark", "tok1"), { ok: true, inFrame: false, tag: "INPUT" });
    assert.deepEqual(trackTypingTargetInPage("check", "tok1"), { ok: true });
    // Another call's token (or a fresh document without any mark) is never taken for this field
    assert.deepEqual(trackTypingTargetInPage("check", "tok2"), { ok: false, reason: "page_changed" });
    globalThis.document.activeElement = other;
    assert.deepEqual(trackTypingTargetInPage("check", "tok1"), { ok: false, reason: "focus_moved" });
    field.isConnected = false;
    assert.deepEqual(trackTypingTargetInPage("check", "tok1"), { ok: false, reason: "field_gone" });
    delete globalThis[KEY];
    assert.deepEqual(trackTypingTargetInPage("check", "tok1"), { ok: false, reason: "page_changed" });
  } finally {
    delete globalThis[KEY];
    globalThis.document = prevDoc;
  }
});

test("N8: CdpManager counts navigation requests of the main frame and of sub-frames separately", () => {
  const cdp = new CdpManager({});
  assert.deepEqual(cdp.navigationRequests(3), { main: 0, sub: 0 });
  cdp.mainFrameIds.set(3, "MAIN");
  cdp._handleCdpEvent(3, "Page.frameRequestedNavigation", { frameId: "MAIN", reason: "formSubmissionGet" });
  cdp._handleCdpEvent(3, "Page.frameRequestedNavigation", { frameId: "CHILD" });
  cdp._handleCdpEvent(3, "Page.frameStartedLoading", { frameId: "MAIN" });
  cdp._handleCdpEvent(3, "Page.frameRequestedNavigation", { frameId: "OOPIF" }, "child-session");
  assert.deepEqual(cdp.navigationRequests(3), { main: 2, sub: 2 });
  // The counter only grows while the debugger stays attached (a detach keeps it; closing the tab drops it)
  cdp._clearTabTransientState(3, { includeLogs: false });
  assert.deepEqual(cdp.navigationRequests(3), { main: 2, sub: 2 });
  cdp._clearTabTransientState(3, { includeLogs: true });
  assert.deepEqual(cdp.navigationRequests(3), { main: 0, sub: 0 });
});

// ---------------------------------------------------------------------------------------------------------
// N4: click receipts
// ---------------------------------------------------------------------------------------------------------

test("N4: clickReceiptVerdict decides on the click event, then on the press, and frames only fail on a stray", () => {
  const reached = { phase: "final", reached: true, ambiguous: false, stray: null, blocked: false };
  const strayFinal = { phase: "final", reached: false, ambiguous: false, stray: "button#trap", blocked: true };
  const ambiguousFinal = { phase: "final", reached: false, ambiguous: true, stray: null, blocked: false };
  const pressReached = { phase: "press", reached: true, ambiguous: false, stray: null, blocked: false };
  const strayPress = { phase: "press", reached: false, ambiguous: false, stray: "body", blocked: true };

  assert.deepEqual(clickReceiptVerdict([pressReached, reached]), { landed: true, stray: null, blocked: false });
  assert.deepEqual(clickReceiptVerdict([strayPress, strayFinal]), { landed: false, stray: "button#trap", blocked: true });
  // Window listener cannot see into a closed shadow root; the element's own listener settles it
  assert.equal(clickReceiptVerdict([ambiguousFinal, reached]).landed, true);
  assert.deepEqual(clickReceiptVerdict([ambiguousFinal]), { landed: false, stray: null, blocked: false });
  // A control that acts on mousedown and goes away: the press decides
  assert.equal(clickReceiptVerdict([pressReached]).landed, true);
  assert.deepEqual(clickReceiptVerdict([strayPress]), { landed: false, stray: "body", blocked: true });
  assert.deepEqual(clickReceiptVerdict([]), { landed: false, stray: null, blocked: false });
  // A frame element: its events happen in another document, so only a stray outside it is a miss
  assert.equal(clickReceiptVerdict([], { opaque: true }).landed, true);
  assert.deepEqual(clickReceiptVerdict([strayPress], { opaque: true }), { landed: false, stray: "body", blocked: true });
});

test("N4: noteClickReceipt ignores messages that are not a known receipt", async () => {
  await withChrome({ runtime: { id: EXT_ID } }, async () => {
    assert.equal(noteClickReceipt({ type: "other", token: "x" }, { id: EXT_ID }), false);
    assert.equal(noteClickReceipt({ type: "agy_click_receipt", token: "unknown" }, { id: EXT_ID, tab: { id: 7 } }), false);
    assert.equal(noteClickReceipt(null, { id: EXT_ID }), false);
  });
});

// A click_ref harness: the ref resolves to (100, 200); the page's receipt messages are chosen per test.
function makeClickHarness({ arm = () => ({ ok: true, armed: true, opaque: false }), verify = () => ({ ok: true }), onClick = null } = {}) {
  const armCalls = [];
  const h = makeHarness({
    mode: "unattended",
    scripts: {
      waitForRefSettledInPage: () => ({ ok: true, settled: true, waitedMs: 0 }),
      resolveAndHighlightRefInPage: () => ({ ok: true, x: 100, y: 200, label: "Load more", riskText: "Load more", bindingHash: "abc" }),
      verifyRefAtomicInPage: (...a) => verify(...a),
      armClickReceiptInPage: (refId, x, y, token, options) => {
        armCalls.push({ refId, x, y, token, options });
        return arm({ refId, x, y, token, options }, armCalls.length);
      },
    },
  });
  h.armCalls = armCalls;
  // The page reports where the press and the click landed (chrome.runtime.onMessage in the service worker)
  h.report = (msg, sender = { id: EXT_ID, tab: { id: 7 } }) => {
    for (const fn of h.listeners.message) fn({ type: "agy_click_receipt", ...msg }, sender);
  };
  h.ctx.cdp.dispatchClick = async (_tabId, x, y) => {
    h.calls.clicks.push([x, y]);
    const token = armCalls.filter((c) => c.token).at(-1)?.token;
    if (onClick) onClick(h, token);
    return { dialogOpened: false };
  };
  return h;
}

test("N4: click_ref reports ok only when the page saw the click reach the element", { timeout: 15_000 }, async () => {
  const h = makeClickHarness({
    onClick: (hh, token) => {
      hh.report({ token, phase: "press", reached: true });
      hh.report({ token, phase: "final", reached: true });
    },
  });
  await withChrome(h.chromeMock, async () => {
    const out = await executeTool(h.ctx, "browser_click_ref", { ref_id: "ref_1" });
    assert.equal(out.result.clicked, "ref_1");
    assert.deepEqual(h.calls.clicks, [[100, 200]]);
    // Armed right before the click, with a fresh random token and the click type to watch
    assert.equal(h.armCalls.length, 1);
    assert.match(h.armCalls[0].token, /^[0-9a-f]{32}$/);
    assert.equal(h.armCalls[0].options.finalType, "click");
    // It waited for the element to stand still first
    const order = h.calls.scripts.map((s) => s.name).filter((n) => n !== "isActiveElementSensitiveInPage");
    assert.ok(order.indexOf("waitForRefSettledInPage") < order.indexOf("resolveAndHighlightRefInPage"), order.join(","));
  });
});

test("N4: a click that landed elsewhere is an error naming what it hit, never ok=True", { timeout: 15_000 }, async () => {
  const h = makeClickHarness({
    onClick: (hh, token) => {
      hh.report({ token, phase: "press", reached: false, stray: "button#trap", blocked: true });
      hh.report({ token, phase: "final", reached: false, stray: "button#trap", blocked: true });
    },
  });
  await withChrome(h.chromeMock, async () => {
    await assert.rejects(
      executeTool(h.ctx, "browser_click_ref", { ref_id: "ref_1" }),
      /did not land on the element: it reached button#trap instead, and that stray click was stopped before the page acted on it/
    );
  });

  // No receipt at all (the click went nowhere the page could see) is a miss too
  const h2 = makeClickHarness();
  await withChrome(h2.chromeMock, async () => {
    await assert.rejects(executeTool(h2.ctx, "browser_click_ref", { ref_id: "ref_1" }), /no part of the click reached it/);
  });
});

test("N4: receipts from another sender, another tab or another token are ignored", { timeout: 15_000 }, async () => {
  const h = makeClickHarness({
    onClick: (hh, token) => {
      hh.report({ token, phase: "final", reached: true }, { id: "otherextension", tab: { id: 7 } });
      hh.report({ token, phase: "final", reached: true }, { id: EXT_ID, tab: { id: 99 } });
      hh.report({ token: "0".repeat(32), phase: "final", reached: true });
    },
  });
  await withChrome(h.chromeMock, async () => {
    await assert.rejects(executeTool(h.ctx, "browser_click_ref", { ref_id: "ref_1" }), /did not land on the element/);
  });
});

test("N4: a moving element is retried after it settles, and refused if it keeps moving", { timeout: 15_000 }, async () => {
  // Moving on the first attempt, still on the second: one click, on the second attempt
  const h = makeClickHarness({
    arm: (_c, n) => (n === 1 ? { ok: false, moving: true, inside: false, speed: 30 } : { ok: true, armed: true, opaque: false }),
    onClick: (hh, token) => hh.report({ token, phase: "final", reached: true }),
  });
  await withChrome(h.chromeMock, async () => {
    const out = await executeTool(h.ctx, "browser_click_ref", { ref_id: "ref_1" });
    assert.equal(out.result.clicked, "ref_1");
    assert.equal(h.calls.clicks.length, 1);
    assert.equal(h.calls.scripts.filter((s) => s.name === "waitForRefSettledInPage").length, 2);
  });

  // Never stops moving: refused after 3 attempts, nothing clicked
  const h2 = makeClickHarness({ arm: () => ({ ok: false, moving: true, inside: true, speed: 12 }) });
  await withChrome(h2.chromeMock, async () => {
    await assert.rejects(executeTool(h2.ctx, "browser_click_ref", { ref_id: "ref_1" }), /ref_1 kept moving .* so it was not clicked/);
    assert.equal(h2.calls.clicks.length, 0);
    assert.equal(h2.armCalls.length, 3);
  });

  // W1_CLICK's position guard refusing because of motion is retried too; a refusal for another reason is not
  let verifyRuns = 0;
  const h3 = makeClickHarness({
    verify: () => (++verifyRuns === 1 ? { ok: false, error: "Anti-TOCTOU guard: ref_1 shifted position right before click." } : { ok: true }),
    arm: (c) => (c.options?.checkOnly ? { ok: false, moving: true } : { ok: true, armed: true, opaque: false }),
    onClick: (hh, token) => hh.report({ token, phase: "final", reached: true }),
  });
  await withChrome(h3.chromeMock, async () => {
    await executeTool(h3.ctx, "browser_click_ref", { ref_id: "ref_1" });
    assert.equal(verifyRuns, 2);
    assert.equal(h3.calls.clicks.length, 1);
  });
  const h4 = makeClickHarness({
    verify: () => ({ ok: false, error: "Anti-TOCTOU guard: ref_1 is covered by another element." }),
    arm: () => ({ ok: true, moving: false }),
  });
  await withChrome(h4.chromeMock, async () => {
    await assert.rejects(executeTool(h4.ctx, "browser_click_ref", { ref_id: "ref_1" }), /is covered by another element/);
    assert.equal(h4.calls.clicks.length, 0);
  });
});

test("N4: a dialog opened by the press is not reported as a miss", { timeout: 15_000 }, async () => {
  const h = makeClickHarness();
  h.ctx.cdp.dispatchClick = async (_tabId, x, y) => {
    h.calls.clicks.push([x, y]);
    return { dialogOpened: true };
  };
  await withChrome(h.chromeMock, async () => {
    const out = await executeTool(h.ctx, "browser_click_ref", { ref_id: "ref_1" });
    assert.equal(out.result.clicked, "ref_1");
  });
});

// ---------------------------------------------------------------------------------------------------------
// N5: the extension's own overlay in the CDP accessibility tree
// ---------------------------------------------------------------------------------------------------------

function makeAxChrome({ ownHostIds = [100] } = {}) {
  const listeners = { event: null };
  const sent = [];
  const ownWorld = `chrome-extension://${EXT_ID}`;
  const chromeMock = {
    runtime: { id: EXT_ID },
    debugger: {
      attach: async () => {},
      sendCommand: async (target, method, params) => {
        sent.push({ target, method, params });
        if (method === "Runtime.evaluate") {
          assert.match(params.expression, /agy\.own_hosts\.v1/);
          return { result: { type: "object", subtype: "array", objectId: `arr:${params.uniqueContextId || params.contextId}` } };
        }
        if (method === "Runtime.getProperties") {
          return {
            result: [
              ...ownHostIds.map((id, i) => ({ name: String(i), value: { type: "object", objectId: `host:${id}` } })),
              { name: "length", value: { type: "number", value: ownHostIds.length } },
              { name: "__proto__", value: { type: "object", objectId: "proto" } },
            ],
          };
        }
        if (method === "DOM.describeNode") {
          const id = Number(String(params.objectId).split(":")[1]);
          assert.equal(params.pierce, true);
          assert.equal(params.depth, -1);
          // host -> closed shadow root -> wrapper -> button
          return { node: { backendNodeId: id, shadowRoots: [{ backendNodeId: id + 1, children: [{ backendNodeId: id + 2, children: [{ backendNodeId: id + 3 }] }] }] } };
        }
        if (method === "Accessibility.getFullAXTree") {
          return {
            nodes: [
              { nodeId: "1", backendDOMNodeId: 1, role: { value: "RootWebArea" }, name: { value: "Shop" } },
              // The page's own look-alikes: same texts as the overlay
              { nodeId: "2", backendDOMNodeId: 50, parentId: "1", role: { value: "button" }, name: { value: "Stop" } },
              { nodeId: "3", backendDOMNodeId: 51, parentId: "1", role: { value: "StaticText" }, name: { value: "Antigravity" } },
              // The extension's overlay host and its shadow tree
              { nodeId: "10", backendDOMNodeId: 100, parentId: "1", role: { value: "generic" }, name: { value: "" } },
              { nodeId: "11", backendDOMNodeId: 102, parentId: "10", role: { value: "StaticText" }, name: { value: "Antigravity" } },
              { nodeId: "12", backendDOMNodeId: 103, parentId: "10", role: { value: "button" }, name: { value: "Stop" } },
              { nodeId: "13", parentId: "12", role: { value: "StaticText" }, name: { value: "Reading page..." } },
            ],
          };
        }
        return {};
      },
      getTargets: async () => [],
      onEvent: { addListener: (fn) => { listeners.event = fn; } },
      onDetach: { addListener: () => {} },
    },
    tabs: { onRemoved: { addListener: () => {} } },
  };
  const ctxEvent = (id, origin, type, extra = {}) =>
    listeners.event({ tabId: 5, ...extra }, "Runtime.executionContextCreated", { context: { id, uniqueId: `u${id}`, origin, auxData: { type, frameId: "F" } } });
  return { chromeMock, listeners, sent, ownWorld, ctxEvent };
}

test("N5: the CDP AX tree leaves out every node of the extension's own hosts and keeps page look-alikes", { timeout: 15_000 }, async () => {
  const f = makeAxChrome();
  await withChrome(f.chromeMock, async () => {
    const cdp = new CdpManager({});
    await cdp.ensureAttached(5);
    f.ctxEvent(1, "https://shop.example.com", "default"); // the page's own world
    f.ctxEvent(8, "chrome-extension://someotherextension", "isolated"); // another extension
    f.ctxEvent(9, f.ownWorld, "isolated", { sessionId: "child-session" }); // a child target's session
    f.ctxEvent(7, f.ownWorld, "isolated"); // this extension's isolated world on the tab's own session
    assert.deepEqual([...cdp.ownWorlds.get(5).keys()], [7]);

    const ax = await cdp.readCompactAxTree(5, 100);
    assert.equal(ax.ownHosts, 1);
    const lines = ax.text.split("\n");
    assert.deepEqual(lines, ['[ax_1] RootWebArea "Shop"', '[ax_2] button "Stop"', '[ax_3] StaticText "Antigravity"']);
    // No ref ever points into the overlay
    const refNodes = [...cdp.axNodeMap.get(5).values()].map((v) => v.backendNodeId);
    assert.deepEqual(refNodes.sort((a, b) => a - b), [1, 50, 51]);
    // Only this extension's world was asked, by its unique id, before and after the tree read
    const evals = f.sent.filter((c) => c.method === "Runtime.evaluate");
    assert.deepEqual(evals.map((c) => c.params.uniqueContextId), ["u7", "u7"]);
    assert.equal(f.sent.filter((c) => c.method === "Runtime.releaseObjectGroup").length, 2);
    // getCompactCdpAxTree (older callers) returns the same text
    assert.equal(await cdp.getCompactCdpAxTree(5, 100), ax.text);

    // The world goes away (page navigated): nothing is known to leave out, and ownHosts says so
    f.listeners.event({ tabId: 5 }, "Runtime.executionContextDestroyed", { executionContextId: 7, executionContextUniqueId: "u7" });
    const after = await cdp.readCompactAxTree(5, 100);
    assert.equal(after.ownHosts, 0);
    f.ctxEvent(7, f.ownWorld, "isolated");
    f.listeners.event({ tabId: 5 }, "Runtime.executionContextsCleared", {});
    assert.equal(cdp.ownWorlds.get(5), undefined);
  });
});

test("N5: a session adopted after a service-worker restart re-learns its isolated worlds (Runtime disable, enable)", { timeout: 15_000 }, async () => {
  const f = makeAxChrome();
  f.chromeMock.debugger.attach = async () => {
    throw new Error("Another debugger is already attached to the tab with id: 5.");
  };
  await withChrome(f.chromeMock, async () => {
    const cdp = new CdpManager({});
    assert.equal(await cdp.ensureAttached(5), false);
    const runtime = f.sent.filter((c) => c.method.startsWith("Runtime.")).map((c) => c.method);
    assert.deepEqual(runtime.slice(0, 2), ["Runtime.disable", "Runtime.enable"]);
  });

  // A fresh attach enables Runtime once, without a disable
  const g = makeAxChrome();
  await withChrome(g.chromeMock, async () => {
    const cdp = new CdpManager({});
    assert.equal(await cdp.ensureAttached(5), true);
    assert.deepEqual(g.sent.filter((c) => c.method.startsWith("Runtime.")).map((c) => c.method), ["Runtime.enable"]);
  });
});

test("N5: read_page withholds the AX tree when the page holds own hosts that were not left out", { timeout: 15_000 }, async () => {
  const run = async ({ ownHostsInTree, ownOnPage }) => {
    const h = makeHarness({
      mode: "unattended",
      scripts: {
        buildPageSnapshotInPage: () => ({ ok: true, snapshot: "[ref_1] button Stop" }),
        collectSecretFieldValuesInPage: () => ({ ok: true, origin: "https://shop.example.com", values: [] }),
        listOwnHostsInPage: (countOnly) => (countOnly === true ? ownOnPage : null),
      },
      cdpExtra: {
        readCompactAxTree: async () => ({ text: '[ax_2] button "Stop"', ownHosts: ownHostsInTree }),
      },
    });
    h.ctx.cdp.axNodeMap.set(7, new Map([["ax_2", { backendNodeId: 50 }]]));
    const out = await withChrome(h.chromeMock, () => executeTool(h.ctx, "browser_read_page", { use_cdp_ax_tree: true }));
    return { tree: out.result.cdp_ax_tree, refs: h.ctx.cdp.axNodeMap.get(7) };
  };
  // Every own host on the page was found and left out: the tree is shown
  assert.deepEqual(await run({ ownHostsInTree: 1, ownOnPage: 1 }), { tree: '[ax_2] button "Stop"', refs: new Map([["ax_2", { backendNodeId: 50 }]]) });
  assert.equal((await run({ ownHostsInTree: 0, ownOnPage: 0 })).tree, '[ax_2] button "Stop"');
  // The overlay is on the page but its world was not known: withheld, and its ax_ refs dropped
  assert.deepEqual(await run({ ownHostsInTree: 0, ownOnPage: 1 }), { tree: AX_TREE_OWN_UI_NOTICE, refs: undefined });
  // The count could not be read: withheld too
  assert.equal((await run({ ownHostsInTree: 1, ownOnPage: null })).tree, AX_TREE_OWN_UI_NOTICE);
});
