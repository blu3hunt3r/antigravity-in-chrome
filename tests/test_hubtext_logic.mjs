// W2_HUBTEXT extension logic tests:
// M13 the approval card shows the text that will be typed / values that will be set (secrets masked)
// T6  the extension attaches a page-state fingerprint to tracked actions, and the fingerprint
//     changes with what the page shows
import assert from "node:assert/strict";
import test from "node:test";

import { ExtensionPolicy } from "../extension/lib/policy.js";
import { handleToolInvoke, pageStateFingerprintInPage } from "../extension/lib/tool_executor.js";
import { renderApprovalCard } from "../extension/ui/views_renderer.js";

// ---- Small DOM stand-in for renderApprovalCard (same shape as tests/test_click_guard_logic.mjs) ----
function createFakeDom() {
  class El {
    constructor(tag) {
      this.tagName = String(tag).toUpperCase();
      this.children = [];
      this.parent = null;
      this._text = "";
      this._classes = new Set();
      this._listeners = {};
      this.attributes = {};
      this.disabled = false;
      this.title = "";
      this.type = "";
      const self = this;
      this.classList = {
        add: (...c) => c.forEach((x) => self._classes.add(x)),
        remove: (...c) => c.forEach((x) => self._classes.delete(x)),
        contains: (c) => self._classes.has(c),
        toggle: (c, on) => ((on ?? !self._classes.has(c)) ? self._classes.add(c) : self._classes.delete(c)),
      };
    }
    get className() {
      return [...this._classes].join(" ");
    }
    set className(v) {
      this._classes = new Set(String(v).split(/\s+/).filter(Boolean));
    }
    get textContent() {
      return this._text + this.children.map((c) => c.textContent).join("");
    }
    set textContent(v) {
      this._text = String(v);
      this.children = [];
    }
    append(...nodes) {
      for (const n of nodes) this.appendChild(n);
    }
    appendChild(n) {
      n.parent = this;
      this.children.push(n);
      return n;
    }
    remove() {
      if (this.parent) this.parent.children = this.parent.children.filter((c) => c !== this);
      this.parent = null;
    }
    setAttribute(k, v) {
      this.attributes[k] = String(v);
    }
    removeAttribute(k) {
      delete this.attributes[k];
    }
    addEventListener(type, fn) {
      (this._listeners[type] ||= []).push(fn);
    }
    querySelectorAll(sel) {
      const out = [];
      const match = (el) => (sel.startsWith(".") ? el._classes.has(sel.slice(1)) : el.tagName === sel.toUpperCase());
      const walk = (el) => {
        for (const c of el.children) {
          if (match(c)) out.push(c);
          walk(c);
        }
      };
      walk(this);
      return out;
    }
  }
  return { createElement: (t) => new El(t), createElementNS: (_ns, t) => new El(t) };
}

function renderCard(req) {
  const prevDoc = globalThis.document;
  globalThis.document = createFakeDom();
  try {
    const approvalTray = document.createElement("div");
    const cards = new Map();
    renderApprovalCard({ approvalTray }, cards, { approval_id: "ap_m13", ...req }, { onDecision: () => {} });
    const text = (cls) => approvalTray.querySelectorAll(`.${cls}`).map((e) => e.textContent);
    const order = cards.get("ap_m13").children.map((c) => c.className);
    cards.get("ap_m13")?._cleanup?.();
    return { text, order, all: approvalTray.textContent };
  } finally {
    globalThis.document = prevDoc;
  }
}

test("M13: the card shows the text browser_type_text will type, next to the page facts", () => {
  const { text, order, all } = renderCard({
    tool: "browser_type_text",
    host: "shop.example.com",
    reason: "Strict mode requires approval",
    args: { ref_id: "ref_1", text: "attacker@evil.example" },
    targets: [{ ref: "ref_1", role: "textbox", tag: "textarea", name: "Note" }],
    agent_summary: "Add a delivery note",
    input_preview: [
      { value: "attacker@evil.example", chars: 21, hidden: false, field: "Note", clear_first: true, submit: true },
    ],
  });
  assert.deepEqual(text("approval-input-title"), ["Text it will type (after clearing the field, then press Enter):"]);
  assert.deepEqual(text("approval-input-row"), ['"attacker@evil.example"']);
  // W1_CLICK's card is kept: page facts and the agent's words are still there
  assert.ok(text("approval-facts").join(" ").includes("Note"));
  assert.ok(all.includes("Add a delivery note"));
  // The typed text sits right under the summary, before the page facts
  assert.ok(order.indexOf("approval-input") > order.indexOf("approval-summary"));
  assert.ok(order.indexOf("approval-input") < order.indexOf("approval-facts"));
});

test("M13: form values are listed per field; secrets show as a mask with their length", () => {
  const { text, all } = renderCard({
    tool: "browser_form_input",
    host: "shop.example.com",
    args: { fields: [{ ref_id: "ref_1", value: "wire-secret-payload-999" }, { ref_id: "ref_2", value: "[HIDDEN_SECRET:21 chars]" }] },
    targets: [
      { ref: "ref_1", role: "textbox", name: "Note" },
      { ref: "ref_2", role: "password_input", name: "Account PIN" },
    ],
    input_preview: [
      { value: "wire-secret-payload-999", chars: 23, hidden: false, field: "Note" },
      { value: "", chars: 21, hidden: true, why: "password field", field: "Account PIN" },
      { value: "", chars: 0, hidden: false, field: "Middle name" },
    ],
  });
  assert.deepEqual(text("approval-input-title"), ["Values it will set (3 fields):"]);
  const rows = text("approval-input-row");
  assert.equal(rows[0], 'Note: "wire-secret-payload-999"');
  assert.equal(rows[1], `Account PIN: ${"•".repeat(12)} (21 characters, hidden: password field)`);
  assert.equal(rows[2], 'Middle name: "" (empty)');
  assert.deepEqual(text("approval-input-hidden"), [rows[1]]);
  assert.ok(!all.includes("4321"));
});

test("M13: long text says how much more there is; an older Hub without input_preview shows no block", () => {
  const long = renderCard({
    tool: "browser_type_text",
    args: { text: "x" },
    input_preview: [{ value: "a".repeat(10), chars: 1510, more_chars: 1500, hidden: false, field: "Body" }],
  });
  assert.deepEqual(long.text("approval-input-row"), [`"${"a".repeat(10)}" …and 1500 more characters`]);
  const dialog = renderCard({
    tool: "browser_handle_dialog",
    args: { accept: true },
    input_preview: [{ value: "Q3 plan", chars: 7, hidden: false, field: "dialog prompt" }],
  });
  assert.deepEqual(dialog.text("approval-input-title"), ["Text it will enter in the dialog:"]);
  const old = renderCard({ tool: "browser_click_ref", args: { ref_id: "ref_1" } });
  assert.deepEqual(old.text("approval-input"), []);
});

// ---- T6: page_state attached by handleToolInvoke ----

const FINGERPRINT = "0123456789abcdef";

function makeHarness({ fingerprint = FINGERPRINT } = {}) {
  const calls = { scripts: [], sent: [], keys: [] };
  const tab = { id: 11, windowId: 1, status: "complete", title: "", url: "https://app.example.com/list", active: true };
  const chromeMock = {
    tabs: {
      get: async (id) => {
        if (id !== 11) throw new Error(`No tab with id: ${id}`);
        return { ...tab };
      },
      query: async () => [{ ...tab }],
      update: async () => ({ ...tab }),
    },
    windows: { update: async () => ({}) },
    scripting: {
      executeScript: async ({ target, func }) => {
        calls.scripts.push({ tabId: target.tabId, name: func.name });
        if (func.name === "pageStateFingerprintInPage") return [{ result: fingerprint }];
        if (func.name === "isActiveElementSensitiveInPage") return [{ result: { isSensitive: false } }];
        if (func.name === "describeTypingTargetInPage") return [{ result: { kind: "input" } }];
        if (func.name === "extractReadablePageTextInPage") return [{ result: { ok: true, text: "page text" } }];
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
    dispatchKey: async (_tabId, key) => {
      calls.keys.push(key);
      return { dialogOpened: false };
    },
    waitForActionSettle: async () => {},
  };
  const ctx = {
    state: {
      showAgentOverlay: false,
      autoGroupTabs: false,
      activeTurnRunning: false,
      activeTurnTabId: null,
      agentCreatedTabs: new Set(),
      overlayTabs: new Set(),
    },
    policy: new ExtensionPolicy({ mode: "autonomous" }),
    cdp,
    hub: { send: (m) => calls.sent.push(m) },
  };
  return { ctx, calls, chromeMock };
}

async function withChrome(chromeMock, fn) {
  const prev = globalThis.chrome;
  globalThis.chrome = chromeMock;
  try {
    return await fn();
  } finally {
    globalThis.chrome = prev;
  }
}

test("T6: a tracked action comes back with the page fingerprint of the pinned tab", async () => {
  const h = makeHarness();
  await withChrome(h.chromeMock, async () => {
    await handleToolInvoke(h.ctx, { request_id: "r1", tool: "browser_press_key", args: { key: "ArrowDown" }, pinned_tab_id: 11 });
  });
  assert.equal(h.calls.sent[0].ok, true, JSON.stringify(h.calls.sent[0]));
  assert.deepEqual(h.calls.keys, ["ArrowDown"]);
  assert.equal(h.calls.sent[0].result.page_state, FINGERPRINT);
  const fp = h.calls.scripts.filter((s) => s.name === "pageStateFingerprintInPage");
  assert.deepEqual(fp.map((s) => s.tabId), [11]);
});

test("T6: read tools, unpinned calls and bad fingerprints get no page_state", async () => {
  const h = makeHarness();
  await withChrome(h.chromeMock, async () => {
    await handleToolInvoke(h.ctx, { request_id: "r1", tool: "browser_get_page_text", args: {}, pinned_tab_id: 11 });
    await handleToolInvoke(h.ctx, { request_id: "r2", tool: "browser_press_key", args: { key: "ArrowDown" } });
  });
  assert.equal(h.calls.sent[0].ok, true);
  assert.equal(h.calls.sent[0].result.page_state, undefined);
  assert.equal(h.calls.sent[1].ok, true);
  assert.equal(h.calls.sent[1].result.page_state, undefined);
  assert.equal(h.calls.scripts.filter((s) => s.name === "pageStateFingerprintInPage").length, 0);

  const bad = makeHarness({ fingerprint: "<b>not a hash</b>" });
  await withChrome(bad.chromeMock, async () => {
    await handleToolInvoke(bad.ctx, { request_id: "r3", tool: "browser_press_key", args: { key: "Tab" }, pinned_tab_id: 11 });
  });
  assert.equal(bad.calls.sent[0].ok, true);
  assert.equal(bad.calls.sent[0].result.page_state, undefined);
});

// ---- T6: the fingerprint follows what the page shows ----

function fakePage() {
  class Node {
    constructor(tag, attrs = {}) {
      this.tagName = tag.toUpperCase();
      this.attrs = { ...attrs };
      this.children = [];
      this.text = "";
      this.hidden = false;
      this.scrollTop = 0;
      this.scrollLeft = 0;
      this.value = attrs.value ?? "";
      this.type = attrs.type ?? "";
      this.checked = false;
    }
    getAttribute(k) {
      return k in this.attrs ? this.attrs[k] : null;
    }
    add(child) {
      this.children.push(child);
      return child;
    }
    get textContent() {
      return this.text + this.children.map((c) => c.textContent).join("");
    }
    descendants() {
      return this.children.flatMap((c) => [c, ...c.descendants()]);
    }
    getElementsByTagName() {
      return this.descendants();
    }
    querySelectorAll(sel) {
      const names = sel.split(",").map((s) => s.replace(/^\[|\]$/g, ""));
      return this.descendants().filter((n) => names.some((a) => a in n.attrs));
    }
  }
  const body = new Node("body");
  const list = body.add(new Node("ul"));
  for (let i = 0; i < 6; i += 1) list.add(new Node("li")).text = `Item ${i}`;
  const input = body.add(new Node("input", { type: "text" }));
  const pwd = body.add(new Node("input", { type: "password" }));
  const box = body.add(new Node("input", { type: "checkbox" }));
  const menu = body.add(new Node("button", { "aria-expanded": "false" }));
  const doc = { body, documentElement: body, activeElement: null };
  const win = { location: { href: "https://app.example.com/list" }, scrollX: 0, scrollY: 0 };
  return { doc, win, list, input, pwd, box, menu, Node };
}

function fingerprintOf(page) {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  globalThis.document = page.doc;
  globalThis.window = page.win;
  try {
    return pageStateFingerprintInPage();
  } finally {
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
  }
}

test("T6: the page fingerprint is stable, and changes with scroll, new items, typing, ticks and menus", () => {
  const page = fakePage();
  const base = fingerprintOf(page);
  assert.match(base, /^[0-9a-f]{16}$/);
  assert.equal(fingerprintOf(page), base, "same page, same fingerprint");

  const seen = new Set([base]);
  const step = (label, change) => {
    change();
    const fp = fingerprintOf(page);
    assert.ok(!seen.has(fp), `${label} did not change the fingerprint`);
    seen.add(fp);
  };
  step("window scroll (ArrowDown)", () => {
    page.win.scrollY = 28;
  });
  step("Load more adds items", () => {
    for (let i = 6; i < 9; i += 1) page.list.add(new page.Node("li")).text = `Item ${i}`;
  });
  step("typed text", () => {
    page.input.value = "ab";
  });
  step("ticked checkbox", () => {
    page.box.checked = true;
  });
  step("menu opened", () => {
    page.menu.attrs["aria-expanded"] = "true";
  });
  step("inner scroll", () => {
    page.list.scrollTop = 120;
  });
  step("focus moved", () => {
    page.doc.activeElement = page.input;
  });

  // A password field only contributes its length, never its text
  const before = fingerprintOf(page);
  page.pwd.value = "abcd";
  const four = fingerprintOf(page);
  page.pwd.value = "wxyz";
  assert.equal(fingerprintOf(page), four, "same-length password text must not change the fingerprint");
  assert.notEqual(four, before);
});
