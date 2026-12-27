import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

import {
  BLOCKED_SCHEMES,
  DEFAULT_DENIED_DOMAINS,
  DEFAULT_SENSITIVE_DOMAINS,
  ExtensionPolicy,
  READ_ONLY_TOOLS,
  isLocalNetworkIp,
  validateUploadFilePaths,
} from "../extension/lib/policy.js";
import * as securityConstants from "../extension/dist/security_constants.js";
import { CdpManager } from "../extension/lib/cdp.js";
import { LocalNetworkGuard } from "../extension/lib/local_network_guard.js";
import { describeActionTargetsInPage, renderSomOverlayInPage } from "../extension/lib/snapshot.js";
import { executeTool, handleToolInvoke } from "../extension/lib/tool_executor.js";
import { URGENT_PORT_MESSAGES, registerSidepanelBridge } from "../extension/lib/sidepanel_bridge.js";
import { createSwState } from "../extension/lib/sw_state.js";
import { createPageWatcherManager } from "../extension/lib/page_watchers.js";
import { runScheduledTask } from "../extension/lib/schedules_workflows.js";
import { createPortClient } from "../extension/ui/port_client.js";
import { renderApprovalCard } from "../extension/ui/views_renderer.js";
import { inferImageExtension } from "../extension/ui/dom_controls.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

function readRepoFile(relPath) {
  return readFileSync(resolve(REPO_ROOT, relPath), "utf8");
}

async function withChrome(chromeMock, fn) {
  const prevChrome = globalThis.chrome;
  globalThis.chrome = chromeMock;
  try {
    return await fn();
  } finally {
    globalThis.chrome = prevChrome;
  }
}

function makeFakeElement(tagName) {
  const attrs = new Map();
  const listeners = new Map();
  const classes = new Set();
  const el = {
    tagName: String(tagName || "div").toUpperCase(),
    nodeType: 1,
    children: [],
    parentNode: null,
    textContent: "",
    type: "",
    disabled: false,
    title: "",
    get className() {
      return [...classes].join(" ");
    },
    set className(val) {
      classes.clear();
      for (const tok of String(val || "").split(/\s+/).filter(Boolean)) classes.add(tok);
    },
    classList: {
      add: (...names) => names.forEach((n) => n && classes.add(n)),
      remove: (...names) => names.forEach((n) => classes.delete(n)),
      toggle: (name, force) => {
        const want = force === undefined ? !classes.has(name) : Boolean(force);
        if (want) classes.add(name);
        else classes.delete(name);
        return want;
      },
      contains: (name) => classes.has(name),
    },
    setAttribute: (k, v) => attrs.set(String(k), String(v)),
    getAttribute: (k) => (attrs.has(String(k)) ? attrs.get(String(k)) : null),
    removeAttribute: (k) => attrs.delete(String(k)),
    hasAttribute: (k) => attrs.has(String(k)),
    addEventListener: (ev, fn) => {
      if (!listeners.has(ev)) listeners.set(ev, []);
      listeners.get(ev).push(fn);
    },
    click: (ev = { isTrusted: true, stopPropagation: () => {} }) => {
      for (const fn of listeners.get("click") || []) fn(ev);
    },
    appendChild: (child) => {
      if (child && typeof child === "object") {
        child.parentNode = el;
        el.children.push(child);
      }
      return child;
    },
    append: (...nodes) => {
      for (const n of nodes) {
        if (n && typeof n === "object") el.appendChild(n);
      }
    },
    remove: () => {
      if (el.parentNode) {
        el.parentNode.children = el.parentNode.children.filter((c) => c !== el);
        el.parentNode = null;
      }
    },
  };
  return el;
}

function findAllByClass(root, cls, out = []) {
  if (!root) return out;
  if (root.classList?.contains(cls)) out.push(root);
  for (const child of root.children || []) findAllByClass(child, cls, out);
  return out;
}

function makeCdpTestChrome({ onSend = null } = {}) {
  const listeners = { event: null, detach: null };
  const calls = { attach: [], detach: [], send: [], tabs: [] };
  const chromeFake = {
    debugger: {
      attach: async (target) => {
        calls.attach.push(target.tabId);
      },
      detach: async (target) => {
        calls.detach.push(target.tabId);
      },
      sendCommand: (target, method, params) => {
        calls.send.push({ target, method, params });
        return onSend ? onSend(target, method, params) : Promise.resolve({});
      },
      getTargets: async () => [],
      onEvent: { addListener: (fn) => { listeners.event = fn; } },
      onDetach: { addListener: (fn) => { listeners.detach = fn; } },
    },
    tabs: {
      onRemoved: { addListener: () => {} },
      get: async (id) => ({ id, active: true, windowId: 1, index: 0, url: "https://example.com/" }),
      query: async () => [],
    },
  };
  return { chromeFake, listeners, calls };
}

function makeToolHarness({
  tabs = [{ id: 10, windowId: 1, active: true, status: "complete", title: "Demo", url: "https://example.com/app" }],
  queryTabs = null,
  onExecuteScript = null,
  onSendMessage = null,
  captureVisibleTab = null,
  captureScreenshot = null,
  mode = "balanced",
} = {}) {
  const calls = {
    scripts: [],
    sendMessages: [],
    clicks: [],
    keys: [],
    captureVisibleTab: [],
    cdpScreenshots: [],
    sent: [],
  };
  const tabMap = new Map(tabs.map((t) => [t.id, { windowId: 1, status: "complete", title: "", ...t }]));
  const chromeMock = {
    tabs: {
      get: async (id) => {
        const t = tabMap.get(id);
        if (!t) throw new Error(`No tab with id: ${id}`);
        return { ...t };
      },
      query: async (q = {}) => {
        if (typeof queryTabs === "function") return queryTabs(q);
        let list = [...tabMap.values()].map((t) => ({ ...t }));
        if (q.active !== undefined) list = list.filter((t) => Boolean(t.active) === Boolean(q.active));
        if (q.windowId !== undefined) list = list.filter((t) => t.windowId === q.windowId);
        return list;
      },
      update: async (id, patch) => {
        const cur = tabMap.get(id);
        if (cur) Object.assign(cur, patch);
        return cur ? { ...cur } : null;
      },
      ...(captureVisibleTab
        ? {
            captureVisibleTab: async (...args) => {
              calls.captureVisibleTab.push(args);
              return captureVisibleTab(...args);
            },
          }
        : {}),
      ...(onSendMessage
        ? {
            sendMessage: async (tabId, msg, opts) => {
              calls.sendMessages.push({ tabId, msg, opts });
              return onSendMessage(tabId, msg, opts);
            },
          }
        : {}),
    },
    windows: { update: async () => ({}) },
    scripting: {
      executeScript: async (req) => {
        const name = req?.func?.name || (Array.isArray(req?.files) ? `files:${req.files.join(",")}` : "unknown");
        calls.scripts.push({ tabId: req?.target?.tabId, name, args: req?.args || [] });
        if (typeof onExecuteScript === "function") {
          const custom = await onExecuteScript(req, name);
          if (custom !== undefined) return custom;
        }
        if (name === "isActiveElementSensitiveInPage") return [{ result: { isSensitive: false, inspected: true } }];
        if (name === "describeTypingTargetInPage") return [{ result: { kind: "input" } }];
        if (name === "pageStateFingerprintInPage") return [{ result: "0123456789abcdef" }];
        return [{ result: null }];
      },
    },
  };
  const cdp = {
    attachedTabs: new Set(),
    ensureAttached: async (tabId) => {
      cdp.attachedTabs.add(tabId);
      return false;
    },
    getPendingDialog: () => null,
    dispatchKey: async (tabId, key, mods, repeat = 1, opts = {}) => {
      calls.keys.push({ tabId, key, mods: mods || [], repeat, opts: opts || {} });
      return { dialogOpened: false };
    },
    dispatchClick: async (tabId, x, y, opts) => {
      calls.clicks.push({ tabId, x, y, opts: opts || {} });
      return { dialogOpened: false };
    },
    waitForActionSettle: async () => ({ dialogOpened: false }),
    captureScreenshot: async (tabId, opts) => {
      calls.cdpScreenshots.push({ tabId, opts });
      if (typeof captureScreenshot === "function") return captureScreenshot(tabId, opts);
      return {
        image_base64: "iVBORw0KGgo=",
        mime_type: "image/jpeg",
        width: 1280,
        height: 720,
      };
    },
  };
  const state = createSwState();
  state.showAgentOverlay = false;
  state.autoGroupTabs = false;
  const ctx = {
    state,
    policy: new ExtensionPolicy({ mode }),
    cdp,
    hub: { send: (m) => { calls.sent.push(m); return true; } },
  };
  return { ctx, calls, chromeMock };
}

// ---------------------------------------------------------------------------
// 1. P0-2: Cross-engine binding_hash parity (contenteditable + secret masking)
// ---------------------------------------------------------------------------
test("P0-2: snapshot.js is a thin TS-backed facade with zero duplicate binding-facts blocks, backed by canonical binding_facts.ts", () => {
  const snapSrc = readRepoFile("extension/lib/snapshot.js");
  assert.ok(snapSrc.split("\n").length <= 80, "snapshot.js must stay a thin <= 80 line facade");
  assert.match(snapSrc, /from\s+["']\.\.\/dist\/snapshot_compat\.js["']/);
  const blocks = [...snapSrc.matchAll(/\/\/ ==== agy:binding-facts:begin ====[\s\S]*?\/\/ ==== agy:binding-facts:end ====/g)];
  assert.equal(blocks.length, 0, "snapshot.js must have ZERO duplicate inline agy:binding-facts blocks");

  const tsSrc = readRepoFile("extension/src/content/binding_facts.ts");
  assert.match(tsSrc, /Boolean\(\(el as HTMLElement\)\.isContentEditable\)/, "isFormControl must include contenteditable");
  assert.match(tsSrc, /docLevel \|\| isSecret \? "" : /, "secret controls must suppress visibleText");
  assert.match(tsSrc, /\.slice\(0, 40\)/, "explicit ARIA role must be capped at 40 chars");
  assert.match(tsSrc, /export function describeElementFacts\(/);
  assert.match(tsSrc, /export function verifyRefAtomic\(/);
  assert.match(tsSrc, /export function describeActionTargets\(/);
  assert.match(tsSrc, /export function collectSecretRects\(/);

  const formSrc = readRepoFile("extension/src/content/form_actions.ts");
  assert.match(formSrc, /describeElementFacts\(/, "resolveRef must derive binding facts from canonical describeElementFacts");

  const rpcSrc = readRepoFile("extension/lib/content_rpc.js");
  assert.match(rpcSrc, /"verify_ref_atomic"/);
  const execSrc =
    readRepoFile("extension/lib/tool_executor.js") +
    "\n" +
    readRepoFile("extension/lib/tools/context.js") +
    "\n" +
    readRepoFile("extension/lib/tools/input_tools.js");
  assert.match(execSrc, /"describe_action_targets"/);
  assert.match(execSrc, /"verify_ref_atomic"/);

  // Runtime check on describeActionTargetsInPage for contenteditable and password fields
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevLoc = globalThis.location;
  const prevNode = globalThis.Node;
  try {
    globalThis.Node = { TEXT_NODE: 3, ELEMENT_NODE: 1 };
    const ceEl = {
      nodeType: 1,
      tagName: "DIV",
      isConnected: true,
      isContentEditable: true,
      id: "composer",
      textContent: "Draft message body",
      innerText: "Draft message body",
      childNodes: [{ nodeType: 3, textContent: "Draft message body" }],
      getAttribute: (k) => (k === "aria-label" ? "Message composer" : null),
      hasAttribute: (k) => k === "aria-label",
      getBoundingClientRect: () => ({ left: 10, top: 20, width: 300, height: 80 }),
      closest: () => null,
      getRootNode: () => globalThis.document,
    };
    const pwEl = {
      nodeType: 1,
      tagName: "INPUT",
      type: "password",
      value: "TopSecretPassword123!",
      isConnected: true,
      isContentEditable: false,
      id: "pwd",
      textContent: "TopSecretPassword123!",
      innerText: "TopSecretPassword123!",
      childNodes: [{ nodeType: 3, textContent: "TopSecretPassword123!" }],
      getAttribute: (k) => (k === "type" ? "password" : k === "aria-label" ? "Account Password" : null),
      hasAttribute: (k) => k === "type" || k === "aria-label",
      getBoundingClientRect: () => ({ left: 10, top: 120, width: 200, height: 32 }),
      closest: () => null,
      getRootNode: () => globalThis.document,
    };
    const fakeDoc = {
      title: "Compose",
      activeElement: ceEl,
      getElementById: () => null,
      querySelector: () => null,
      defaultView: null,
    };
    const fakeWin = {
      document: fakeDoc,
      getComputedStyle: () => ({
        display: "block",
        visibility: "visible",
        opacity: "1",
        getPropertyValue: () => "",
      }),
    };
    fakeDoc.defaultView = fakeWin;
    ceEl.ownerDocument = fakeDoc;
    pwEl.ownerDocument = fakeDoc;
    globalThis.document = fakeDoc;
    globalThis.window = fakeWin;
    globalThis.location = { href: "https://example.com/compose", pathname: "/compose" };

    const ceOut = describeActionTargetsInPage([{ kind: "focused" }]);
    assert.equal(ceOut.ok, true);
    assert.equal(ceOut.targets[0].role, "textbox");
    assert.equal(ceOut.targets[0].name, "Message composer");
    assert.match(ceOut.targets[0].binding_hash, /^[0-9a-f]{16}$/);

    fakeDoc.activeElement = pwEl;
    const pwOut = describeActionTargetsInPage([{ kind: "focused" }]);
    assert.equal(pwOut.ok, true);
    assert.equal(pwOut.targets[0].role, "password_input");
    assert.equal(pwOut.targets[0].text, "");
    assert.equal(JSON.stringify(pwOut).includes("TopSecretPassword123!"), false);
  } finally {
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
    globalThis.location = prevLoc;
    globalThis.Node = prevNode;
  }
});

// ---------------------------------------------------------------------------
// 2. P0-3: Closed custom ARIA combobox fallback in browser_select_option
// ---------------------------------------------------------------------------
test("P0-3: browser_select_option opens custom ARIA comboboxes on notNativeSelect/needsOpen", async () => {
  const formActionsTs = readRepoFile("extension/src/content/form_actions.ts");
  assert.match(formActionsTs, /notNativeSelect:\s*true/);
  assert.match(formActionsTs, /needsOpen:\s*true/);

  const h = makeToolHarness({
    onExecuteScript: (_req, name) => {
      if (name === "resolveAndHighlightRefInPage") {
        return [
          {
            result: {
              ok: true,
              x: 200,
              y: 120,
              tagName: "BUTTON",
              role: "combobox",
              label: "Theme",
              box: { x: 160, y: 105, width: 80, height: 30 },
              bindingHash: "1122334455667788",
            },
          },
        ];
      }
      if (name === "selectOptionInPage") {
        return [
          {
            result: {
              ok: false,
              notNativeSelect: true,
              needsOpen: true,
              error: "Custom ARIA combobox is closed; open dropdown first",
            },
          },
        ];
      }
      if (name === "findAriaOptionInPage") {
        return [{ result: { ok: true, x: 210, y: 165, label: "Dark Mode" } }];
      }
      return undefined;
    },
  });

  await withChrome(h.chromeMock, async () => {
    const out = await executeTool(
      h.ctx,
      "browser_select_option",
      { ref_id: "ref_1", value_or_label: "Dark Mode" },
      { pinnedTabId: 10 }
    );
    assert.equal(out.result.ok, true);
    assert.equal(out.result.custom_aria_select, true);
    assert.equal(out.result.selected_label, "Dark Mode");
    assert.equal(h.calls.clicks.length, 2);
    assert.deepEqual([h.calls.clicks[0].x, h.calls.clicks[0].y], [200, 120]);
    assert.deepEqual([h.calls.clicks[1].x, h.calls.clicks[1].y], [210, 165]);
  });
});

// ---------------------------------------------------------------------------
// 3. P1-1: OS clipboard paste block & browser_press_key hardening
// ---------------------------------------------------------------------------
test("P1-1: CdpManager.dispatchKey strips OS clipboard commands unless allowOsClipboard=true", async () => {
  const { chromeFake, calls } = makeCdpTestChrome();
  await withChrome(chromeFake, async () => {
    const cdp = new CdpManager({ policy: new ExtensionPolicy() });
    const keyDown = async (spec, mods = [], opts = {}) => {
      calls.send.length = 0;
      await cdp.dispatchKey(5, spec, mods, 1, opts);
      return calls.send.find((c) => c.method === "Input.dispatchKeyEvent" && c.params.type !== "keyUp").params;
    };

    for (const spec of ["Control+C", "Control+X", "Control+V", "Control+Shift+V", "Meta+V", "Meta+C"]) {
      const p = await keyDown(spec);
      assert.equal(p.commands, undefined, `${spec} must not emit Blink OS clipboard command without allowOsClipboard`);
    }

    assert.deepEqual((await keyDown("Control+A")).commands, ["selectAll"]);
    assert.deepEqual((await keyDown("Control+Z")).commands, ["undo"]);
    assert.deepEqual((await keyDown("Control+C", [], { allowOsClipboard: true })).commands, ["copy"]);
    assert.deepEqual((await keyDown("Control+X", [], { allowOsClipboard: true })).commands, ["cut"]);
    assert.deepEqual((await keyDown("Control+V", [], { allowOsClipboard: true })).commands, ["paste"]);
    assert.deepEqual((await keyDown("Control+Shift+V", [], { allowOsClipboard: true })).commands, [
      "pasteAndMatchStyle",
    ]);
  });
});

test("P1-1: browser_press_key gates OS clipboard chords and risky Enter on activeElement", async () => {
  const h = makeToolHarness({
    onExecuteScript: (_req, name) => {
      if (name === "describeActionTargetsInPage") {
        return [
          {
            result: {
              ok: true,
              targets: [
                {
                  ref: "focused",
                  tag: "button",
                  text: "Delete Account",
                  binding_hash: "abcd1234abcd1234",
                },
              ],
            },
          },
        ];
      }
      return undefined;
    },
  });

  await withChrome(h.chromeMock, async () => {
    // 1. Meta+v without approval -> needsApproval
    const blockedClip = await executeTool(
      h.ctx,
      "browser_press_key",
      { key: "Meta+v" },
      { pinnedTabId: 10, approvedByUser: false }
    );
    assert.equal(blockedClip.needsApproval, true);
    assert.match(blockedClip.error, /browser_clipboard/i);
    assert.equal(h.calls.keys.length, 0);

    // 2. Meta+v WITH approval + target binding -> dispatches with allowOsClipboard: true
    const allowedClip = await executeTool(
      h.ctx,
      "browser_press_key",
      { key: "Meta+v", _expected_binding_hash: "abcd1234abcd1234" },
      { pinnedTabId: 10, approvedByUser: true }
    );
    assert.equal(allowedClip.needsApproval, undefined);
    assert.equal(h.calls.keys.length, 1);
    assert.equal(h.calls.keys[0].opts.allowOsClipboard, true);

    // 3. Enter without ref_id while risky button focused -> needsApproval
    h.calls.keys.length = 0;
    const riskyEnter = await executeTool(
      h.ctx,
      "browser_press_key",
      { key: "Enter" },
      { pinnedTabId: 10, approvedByUser: false }
    );
    assert.equal(riskyEnter.needsApproval, true);
    assert.equal(riskyEnter.bindingHash, "abcd1234abcd1234");
    assert.equal(h.calls.keys.length, 0);
  });
});

// ---------------------------------------------------------------------------
// 4. P1-10: Approval card allowHostEligible gate & critical cooldown
// ---------------------------------------------------------------------------
test("P1-10: renderApprovalCard enforces allowHostEligible and disables all approve buttons on critical cooldown", async () => {
  const prevDoc = globalThis.document;
  globalThis.document = { createElement: (tag) => makeFakeElement(tag) };
  try {
    const makeEls = () => ({
      approvalTray: makeFakeElement("div"),
      approvalTrayBar: makeFakeElement("div"),
      approvalTrayCount: makeFakeElement("span"),
    });

    // Sensitive domain -> never show Allow <host>
    const els1 = makeEls();
    const cards1 = new Map();
    renderApprovalCard(els1, cards1, {
      approval_id: "ap_sens",
      tool: "browser_click_ref",
      host: "mail.google.com",
      risk_level: "high",
      is_sensitive: true,
    });
    assert.equal(findAllByClass(cards1.get("ap_sens"), "btn-allow-site").length, 0);
    assert.equal(findAllByClass(cards1.get("ap_sens"), "btn-allow-tool-host").length, 0);

    // session_grant_eligible: false -> never show Allow <host>
    const els2 = makeEls();
    const cards2 = new Map();
    renderApprovalCard(els2, cards2, {
      approval_id: "ap_nogrant",
      tool: "browser_click_ref",
      host: "example.com",
      risk_level: "high",
      session_grant_eligible: false,
    });
    assert.equal(findAllByClass(cards2.get("ap_nogrant"), "btn-allow-site").length, 0);

    // High-risk no-grant tool -> never show Allow <host>
    const els3 = makeEls();
    const cards3 = new Map();
    renderApprovalCard(els3, cards3, {
      approval_id: "ap_upload",
      tool: "browser_upload_file",
      host: "example.com",
      risk_level: "high",
    });
    assert.equal(findAllByClass(cards3.get("ap_upload"), "btn-allow-site").length, 0);

    // Normal eligible high-risk click -> shows Allow <host>
    const els4 = makeEls();
    const cards4 = new Map();
    renderApprovalCard(els4, cards4, {
      approval_id: "ap_ok",
      tool: "browser_click_ref",
      host: "example.com",
      risk_level: "high",
    });
    assert.equal(findAllByClass(cards4.get("ap_ok"), "btn-allow-site").length, 1);

    // Critical risk -> disables ALL approve buttons during cooldown and blocks premature clicks
    const els5 = makeEls();
    const cards5 = new Map();
    const decisions = [];
    renderApprovalCard(
      els5,
      cards5,
      {
        approval_id: "ap_crit",
        tool: "browser_evaluate_js",
        host: "example.com",
        risk_level: "critical",
      },
      {
        criticalCooldownMs: 40,
        onDecision: (id, decision) => decisions.push({ id, decision }),
      }
    );
    const critCard = cards5.get("ap_crit");
    const allowBtns = findAllByClass(critCard, "btn-allow");
    assert.equal(allowBtns.length, 1);
    assert.equal(allowBtns[0].disabled, true);
    assert.equal(allowBtns[0].getAttribute("data-cooldown"), "1");
    allowBtns[0].click();
    assert.equal(decisions.length, 0, "click during cooldown must be ignored");

    await new Promise((r) => setTimeout(r, 65));
    assert.equal(allowBtns[0].disabled, false);
    assert.equal(allowBtns[0].getAttribute("data-cooldown"), null);
    allowBtns[0].click();
    assert.deepEqual(decisions, [{ id: "ap_crit", decision: "approve_once" }]);
  } finally {
    globalThis.document = prevDoc;
  }
});

// ---------------------------------------------------------------------------
// 5. P1-10: URGENT_PORT_MESSAGES, approval_decision failure & port_hello order
// ---------------------------------------------------------------------------
test("P1-10: approval_decision is urgent and preserves pendingApprovals when hub.send fails", async () => {
  assert.equal(URGENT_PORT_MESSAGES.has("approval_decision"), true);

  let onConnectListener = null;
  const chromeMock = {
    runtime: {
      id: "ext-test-id",
      getURL: (p) => `chrome-extension://ext-test-id/${p}`,
      onConnect: { addListener: (fn) => { onConnectListener = fn; } },
      onMessage: { addListener: () => {} },
    },
    storage: {
      local: { get: async () => ({}) },
      session: { get: async () => ({}), set: async () => {} },
    },
    tabs: {
      query: async () => [],
      get: async () => null,
    },
    notifications: { clear: () => {} },
    action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
  };

  await withChrome(chromeMock, async () => {
    const state = createSwState();
    state.bootstrapReady = Promise.resolve();
    const pendingReq = { type: "approval_request", approval_id: "ap_99", tool: "browser_click_ref", host: "example.com" };
    state.pendingApprovals.set("ap_99", pendingReq);

    const ctx = {
      state,
      policy: new ExtensionPolicy(),
      cdp: { attachedTabs: new Set() },
      hub: {
        authenticated: false,
        connected: false,
        send: () => false,
      },
    };
    registerSidepanelBridge(ctx, { performEmergencyStopCleanup: async () => {} });
    assert.equal(typeof onConnectListener, "function");

    const posted = [];
    const msgListeners = [];
    const fakePort = {
      name: "sidepanel",
      sender: { id: "ext-test-id", url: "chrome-extension://ext-test-id/sidepanel.html" },
      postMessage: (m) => posted.push(m),
      disconnect: () => {},
      onMessage: { addListener: (fn) => msgListeners.push(fn) },
      onDisconnect: { addListener: () => {} },
    };
    onConnectListener(fakePort);
    await new Promise((r) => setTimeout(r, 15));

    posted.length = 0;
    for (const fn of msgListeners) {
      fn({ type: "approval_decision", approval_id: "ap_99", decision: "approve_once", host: "example.com" });
    }
    await new Promise((r) => setTimeout(r, 15));

    assert.equal(state.pendingApprovals.has("ap_99"), true, "pending approval must not be deleted when hub.send fails");
    assert.ok(
      posted.some((m) => m.type === "ui_error" && m.code === "approval_send_failed"),
      "port must receive approval_send_failed ui_error"
    );
    assert.ok(
      posted.some((m) => m.type === "approval_request" && m.approval_id === "ap_99"),
      "port must re-receive pending approval card for retry"
    );
  });
});

test("P1-10: createPortClient sends port_hello synchronously before queued port messages", () => {
  const createdPorts = [];
  let deferredWinCb = null;
  const chromeMock = {
    windows: {
      getCurrent: (cb) => {
        deferredWinCb = cb;
      },
    },
    runtime: {
      id: "ext-test-id",
      connect: ({ name }) => {
        const sent = [];
        const p = {
          name,
          sent,
          postMessage: (m) => sent.push(m),
          onMessage: { addListener: () => {} },
          onDisconnect: { addListener: () => {} },
        };
        createdPorts.push(p);
        return p;
      },
    },
  };

  const prevChrome = globalThis.chrome;
  globalThis.chrome = chromeMock;
  try {
    const client = createPortClient({ onMessage: () => {} });
    client.connect();
    client.send({ type: "ping" });
    // Still waiting on async windows.getCurrent: ping must wait behind port_hello
    assert.equal(createdPorts[0].sent.length, 0);
    assert.equal(typeof deferredWinCb, "function");

    deferredWinCb({ id: 88 });
    assert.deepEqual(createdPorts[0].sent, [
      { type: "port_hello", windowId: 88 },
      { type: "ping" },
    ]);
  } finally {
    globalThis.chrome = prevChrome;
  }
});

// ---------------------------------------------------------------------------
// 6. P2-2: Policy unification, sensitive merge, IPv6/NAT64 & macOS firmlink
// ---------------------------------------------------------------------------
test("P2-2: policy.js consumes dist/security_constants.js, merges sensitive domains, parses 128-bit IPv6 & strips macOS firmlink", () => {
  // Single source of truth re-exports
  assert.strictEqual(BLOCKED_SCHEMES, securityConstants.BLOCKED_SCHEMES);
  assert.strictEqual(DEFAULT_DENIED_DOMAINS, securityConstants.DEFAULT_DENIED_DOMAINS);
  assert.strictEqual(DEFAULT_SENSITIVE_DOMAINS, securityConstants.DEFAULT_SENSITIVE_DOMAINS);
  assert.strictEqual(READ_ONLY_TOOLS, securityConstants.READ_ONLY_TOOLS);

  const policySrc = readRepoFile("extension/lib/policy.js");
  assert.match(policySrc, /from\s+"\.\.\/dist\/security_constants\.js"/);

  // DEFAULT_SENSITIVE_DOMAINS preserved on updateFromHub
  const pol = new ExtensionPolicy();
  pol.updateFromHub({ sensitive_domains: ["custom-vault.internal"] });
  assert.equal(pol.isSensitiveUrl("https://mail.google.com/mail/u/0/"), true);
  assert.equal(pol.isSensitiveUrl("https://custom-vault.internal/account"), true);

  // Canonical 128-bit IPv6 / IPv4-mapped / NAT64 blocking
  for (const url of [
    "http://[0:0:0:0:0:0:0:1]:18765/health",
    "http://[0:0:0:0:0:ffff:127.0.0.1]:18765/health",
    "http://[0:0:0:0:0:ffff:127.0.0.1]:9222/json",
    "http://[64:ff9b::169.254.169.254]/latest/meta-data",
    "http://[::ffff:169.254.169.254]/latest/meta-data",
  ]) {
    assert.equal(pol.validateUrl(url).allowed, false, `Must block ${url}`);
  }
  assert.equal(isLocalNetworkIp("0:0:0:0:0:0:0:1"), true);
  assert.equal(isLocalNetworkIp("64:ff9b::10.0.0.1"), true);

  // Implicit port 80/443 normalization on blocked loopback ports
  pol.setBlockedLoopbackPorts([80, 443]);
  assert.equal(pol.validateUrl("http://127.0.0.1/").allowed, false);
  assert.equal(pol.validateUrl("https://localhost/admin").allowed, false);

  // macOS /System/Volumes/Data firmlink stripping in upload validation
  assert.equal(validateUploadFilePaths(["/System/Volumes/Data/Users/alice/.ssh/id_rsa"]).allowed, false);
  assert.equal(validateUploadFilePaths(["/System/Volumes/Data/Users/alice/app/.env"]).allowed, false);
  assert.equal(validateUploadFilePaths(["/System/Volumes/Data/Users/alice/Documents/report.pdf"]).allowed, true);
});

// ---------------------------------------------------------------------------
// 7. P1-7: Stable refs, snapshot_mode="auto", homoglyph sanitizer & action_delta
// ---------------------------------------------------------------------------
test("P1-7: stable refs, auto diff mode, homoglyph sanitizer, and automatic post-action action_delta", async () => {
  const rpcSrc = readRepoFile("extension/lib/content_rpc.js");
  assert.match(rpcSrc, /preserveExistingRefs:\s*true/);
  assert.match(rpcSrc, /snapshot_mode === "auto"/);

  const domSnapTs = readRepoFile("extension/src/content/dom_snapshot.ts");
  assert.match(domSnapTs, /export function sanitizeAccessibleName\(/);
  assert.match(domSnapTs, /export function capturePostActionDelta\(/);
  assert.match(domSnapTs, /2500/);
  assert.match(domSnapTs, /0\.55/);
  assert.match(domSnapTs, /!interactiveOnly/);

  // Runtime test: handleToolInvoke attaches action_delta on mutating tool without return_snapshot
  const deltaPayload = {
    changed: true,
    url_changed: false,
    focus: "ref_3",
    modal: null,
    changes: ['+ ref_9 [button] "Saved"'],
  };
  const h = makeToolHarness({
    onSendMessage: (_tabId, msg) => {
      if (msg?.op === "capture_post_action_delta") {
        return { ok: true, action_delta: deltaPayload };
      }
      return { ok: true };
    },
  });

  await withChrome(h.chromeMock, async () => {
    await handleToolInvoke(h.ctx, {
      request_id: "req_delta_1",
      tool: "browser_press_key",
      args: { key: "ArrowDown" },
      pinned_tab_id: 10,
    });
    assert.equal(h.calls.sent.length, 1);
    assert.equal(h.calls.sent[0].ok, true);
    assert.deepEqual(h.calls.sent[0].result.action_delta, deltaPayload);

    // When args.snapshot === "none", skip capture_post_action_delta
    h.calls.sendMessages.length = 0;
    h.calls.sent.length = 0;
    await handleToolInvoke(h.ctx, {
      request_id: "req_delta_2",
      tool: "browser_press_key",
      args: { key: "ArrowDown", snapshot: "none" },
      pinned_tab_id: 10,
    });
    assert.equal(
      h.calls.sendMessages.some((m) => m.msg?.op === "capture_post_action_delta"),
      false,
      "snapshot='none' must skip capture_post_action_delta"
    );
    assert.equal(h.calls.sent[0].result.action_delta, undefined);
  });
});

// ---------------------------------------------------------------------------
// 8. P0-8, P1-2, P1-5, P0-7 & P1-10: Cross-tab privacy, guard, logs, watchers,
//    schedules, DOM controls, manifest & plugin contracts
// ---------------------------------------------------------------------------
test("P0-8: browser_take_screenshot falls back to CDP when live active tab switches before captureVisibleTab", async () => {
  const h = makeToolHarness({
    tabs: [
      { id: 10, windowId: 1, active: true, url: "https://example.com/target" },
      { id: 20, windowId: 1, active: false, url: "https://mail.google.com/inbox" },
    ],
    // Simulate user switching active tab to tab 20 right before captureVisibleTab!
    queryTabs: async () => [{ id: 20, windowId: 1, active: true, url: "https://mail.google.com/inbox" }],
    captureVisibleTab: async () => "data:image/jpeg;base64,WRONG_TAB",
  });

  await withChrome(h.chromeMock, async () => {
    const out = await executeTool(h.ctx, "browser_take_screenshot", {}, { pinnedTabId: 10 });
    assert.equal(h.calls.captureVisibleTab.length, 0, "captureVisibleTab must NOT run when live active tab changed");
    assert.equal(h.calls.cdpScreenshots.length, 1, "must fall back to tab-scoped CDP screenshot");
    assert.equal(h.calls.cdpScreenshots[0].tabId, 10);
    assert.equal(out.result.image_base64, "iVBORw0KGgo=");
  });
});

test("P1-2 & P1-5: LocalNetworkGuard deferred nav + external tool count, CDP waitForDebuggerOnStart & cross-origin log isolation", async () => {
  // LocalNetworkGuard deferred navigation & external tool tracking
  const guard = new LocalNetworkGuard({ policy: new ExtensionPolicy() });
  guard.beginAgentNavigation(10);
  guard.endAgentNavigationDeferred(10, 5000);
  assert.equal(guard.agentNavigations.get(10), 1);
  guard.cancelDeferredAgentNavigation(10);
  assert.equal(guard.agentNavigations.get(10), undefined);

  guard.beginExternalTool([{ id: 1, url: "https://example.com" }]);
  assert.equal(guard._externalToolActiveCount, 1);
  guard.endExternalTool();
  assert.equal(guard._externalToolActiveCount, 0);

  // CDP Target.setAutoAttach uses waitForDebuggerOnStart: true & isolates cross-origin logs
  const { chromeFake, listeners, calls } = makeCdpTestChrome();
  await withChrome(chromeFake, async () => {
    const pol = new ExtensionPolicy({ mode: "unattended" });
    const cdp = new CdpManager({ policy: pol });
    await cdp.ensureAttached(31);

    const autoAttach = calls.send.find((c) => c.method === "Target.setAutoAttach");
    assert.ok(autoAttach, "Target.setAutoAttach must be issued");
    assert.equal(autoAttach.params.waitForDebuggerOnStart, true);

    const ev = (method, params) => listeners.event({ tabId: 31 }, method, params);
    ev("Page.frameNavigated", { frame: { id: "F", url: "https://a.example/one", loaderId: "LA" } });
    ev("Runtime.consoleAPICalled", { type: "log", args: [{ type: "string", value: "secret from A" }] });
    ev("Network.requestWillBeSent", { requestId: "R1", type: "Fetch", request: { url: "https://a.example/api", method: "GET" } });

    // Cross-origin navigation to b.example isolates A's console and network logs
    ev("Network.requestWillBeSent", { requestId: "LB", type: "Document", request: { url: "https://b.example/two", method: "GET" } });
    ev("Page.frameNavigated", { frame: { id: "F", url: "https://b.example/two", loaderId: "LB" } });
    ev("Runtime.consoleAPICalled", { type: "log", args: [{ type: "string", value: "msg from B" }] });

    const net = cdp.getNetworkEntries(31, { limit: 50 });
    assert.equal(net.some((e) => e.requestId === "R1"), false, "prior-origin network request must not leak");
    const con = cdp.getConsoleEntries(31, "all", 50);
    assert.equal(con.some((e) => String(e.text).includes("secret from A")), false, "prior-origin console log must not leak");
    assert.equal(con.some((e) => String(e.text).includes("msg from B")), true);

    // getNetworkResponseBody requires confirmation on sensitive & cross-origin URLs even in unattended mode
    ev("Network.requestWillBeSent", {
      requestId: "R_SENS",
      type: "Fetch",
      request: { url: "https://mail.google.com/mail/u/0/data", method: "GET" },
    });
    const sensBody = await cdp.getNetworkResponseBody(31, "R_SENS", {
      approvedByUser: false,
      tabUrl: "https://b.example/two",
      mode: "unattended",
    });
    assert.equal(sensBody.needsApproval, true);
    assert.match(sensBody.reason, /sensitive/i);

    ev("Network.requestWillBeSent", {
      requestId: "R_XORIGIN",
      type: "Fetch",
      request: { url: "https://api.other.example/profile", method: "GET" },
    });
    const xOriginBody = await cdp.getNetworkResponseBody(31, "R_XORIGIN", {
      approvedByUser: false,
      tabUrl: "https://b.example/two",
      mode: "unattended",
    });
    assert.equal(xOriginBody.needsApproval, true);
    assert.match(xOriginBody.reason, /cross-origin/i);
  });
});

test("P1-10 & P0-7: compact list_tabs, blob image extension, watcher session persistence, schedule tab cleanup & plugin contracts", async () => {
  // 1. browser_list_tabs defaults to limit=10 with active tab first
  const manyTabs = Array.from({ length: 15 }, (_, i) => ({
    id: i + 1,
    windowId: 1,
    index: i,
    active: i === 12,
    title: `Tab ${i + 1}`,
    url: `https://example.com/page-${i + 1}`,
  }));
  const h = makeToolHarness({ tabs: manyTabs });
  await withChrome(h.chromeMock, async () => {
    const out = await executeTool(h.ctx, "browser_list_tabs", {}, {});
    assert.equal(out.result.tabs.length, 10);
    assert.equal(out.result.tabs[0].id, 13, "active tab must be prioritized first");
  });

  // 2. inferImageExtension handles blob: URLs with mimeType
  assert.equal(inferImageExtension("blob:chrome-extension://abc/123", "image/jpeg"), "jpg");
  assert.equal(inferImageExtension("blob:chrome-extension://abc/123", "image/webp"), "webp");
  assert.equal(inferImageExtension("data:image/gif;base64,R0lGODlh", ""), "gif");

  // 3. renderSomOverlayInPage returns compact ref_legend without duplicate legend array
  const somSrc = String(renderSomOverlayInPage);
  assert.equal(/\blegend\s*,/.test(somSrc), false, "renderSomOverlayInPage must not duplicate legend array alongside ref_legend");

  // 4. Page watcher session persistence across SW restart
  const sessionBox = {};
  const memStore = new Map();
  const watcherStorage = {
    get: async (keys) => {
      const out = {};
      for (const k of keys) out[k] = memStore.get(k);
      return out;
    },
    set: async (obj) => {
      for (const [k, v] of Object.entries(obj)) memStore.set(k, v);
    },
  };
  await withChrome(
    {
      storage: {
        session: {
          get: async (keys) => {
            const out = {};
            for (const k of keys) out[k] = sessionBox[k];
            return out;
          },
          set: async (obj) => Object.assign(sessionBox, obj),
        },
      },
    },
    async () => {
      const nowTs = 1_700_000_000_000;
      const mgr1 = createPageWatcherManager({
        state: { pageWatchers: [], hubStopped: false },
        policy: new ExtensionPolicy(),
        storage: watcherStorage,
        notifyUser: () => {},
        now: () => nowTs,
      });
      await mgr1.upsertWatcher({
        id: "w_nav_1",
        name: "Deploy watcher",
        kind: "url_change",
        urlPattern: "https://example.com/deploy*",
        action: "notify",
        cooldownMs: 30_000,
        maxFiresPerHour: 1,
        enabled: true,
      });
      const r1 = await mgr1.handleTabNavigation(55, "https://example.com/deploy/1", "Deploy 1");
      assert.equal(r1.triggered.filter((t) => t.fired).length, 1);
      assert.ok(sessionBox.agyWatcherRuntimeState, "watcher runtime state must persist to chrome.storage.session");

      // Simulate SW restart with fresh manager instance 60s later (past 30s cooldown, still within 1h rate window)
      const mgr2 = createPageWatcherManager({
        state: { pageWatchers: [], hubStopped: false },
        policy: new ExtensionPolicy(),
        storage: watcherStorage,
        notifyUser: () => {},
        now: () => nowTs + 60_000,
      });
      await mgr2.loadWatchers();
      // Same URL on tab 55 must be deduped via restored lastNavUrlByTab, and new URL still rate-capped by restored fireHistoryByRule
      const rDup = await mgr2.handleTabNavigation(55, "https://example.com/deploy/1", "Deploy 1");
      assert.equal(rDup.triggered.length, 0);
      const rRateCap = await mgr2.handleTabNavigation(56, "https://example.com/deploy/2", "Deploy 2");
      assert.equal(rRateCap.triggered.filter((t) => t.fired).length, 0);
    }
  );

  // 5. runScheduledTask cleans up created isolated background tab when hub.send fails
  const removedTabs = [];
  await withChrome(
    {
      tabs: {
        create: async () => ({ id: 777, windowId: 1, url: "https://example.com/job" }),
        remove: async (tid) => { removedTabs.push(tid); },
        group: async () => 901,
      },
      tabGroups: { update: async () => ({}) },
      storage: { local: { get: async () => ({}) }, session: { set: async () => {} } },
      notifications: { create: () => {} },
    },
    async () => {
      const state = createSwState();
      const ctx = {
        state,
        policy: new ExtensionPolicy(),
        hub: {
          authenticated: true,
          connected: true,
          send: () => false,
        },
      };
      const ok = await runScheduledTask(ctx, {
        id: "sched_1",
        name: "Nightly",
        prompt: "Check status",
        isolatedTab: true,
        startUrl: "https://example.com/job",
      });
      assert.equal(ok, false);
      assert.deepEqual(removedTabs, [777], "isolated scheduled tab must be removed when dispatch fails");
      assert.equal(state.agentCreatedTabs.has(777), false);
      assert.equal(state.ownedGroupIds.has(901), false);
    }
  );

  // 6. Manifest, background.js (P0-7 + per-tab serialization), and Plugin docs contracts
  const manifest = JSON.parse(readRepoFile("extension/manifest.json"));
  assert.ok(manifest.permissions.includes("webNavigation"), "manifest must include webNavigation permission");

  const bgSrc = readRepoFile("extension/background.js");
  const turnLifecycleSrc = readRepoFile("extension/lib/hub_events/turn_lifecycle.js");
  const toolInvokesSrc = readRepoFile("extension/lib/hub_events/tool_invocations.js");
  assert.match(bgSrc, /hydrateChatHistory/);
  assert.match(turnLifecycleSrc, /persistChatHistory/);
  assert.match(toolInvokesSrc, /serializeForTab/);

  const agentsMd = readRepoFile(".agents/plugins/antigravity-chrome/rules/AGENTS.md");
  assert.match(agentsMd, /action_delta/);
  assert.match(agentsMd, /browser_batch/);

  const skillMd = readRepoFile(".agents/plugins/antigravity-chrome/skills/antigravity-chrome/SKILL.md");
  assert.ok(Buffer.byteLength(skillMd, "utf8") < 4096, "SKILL.md must stay slim (< 4 KB)");
  assert.ok(
    skillMd.indexOf("browser_get_active_tab") < skillMd.indexOf("browser_list_tabs"),
    "SKILL.md must introduce browser_get_active_tab before browser_list_tabs"
  );
});
