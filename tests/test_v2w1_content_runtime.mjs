// v2-Wave 1 Part A: Build system, Python->TS contract generator, static security gates,
// and end-to-end tests of the REAL compiled extension/dist/content_runtime.js across all 11 RPC ops.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

import * as secConstants from "../extension/dist/security_constants.js";

const ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const RUNTIME_BUNDLE_PATH = resolve(ROOT, "extension/dist/content_runtime.js");
const RUNTIME_SRC = readFileSync(RUNTIME_BUNDLE_PATH, "utf8");

// ---------------------------------------------------------------------------
// Minimal Realistic Mock DOM VM Factory (supports open & closed Shadow DOM,
// <slot>, computed styles, rects, selection, events, SPA pathname changes)
// ---------------------------------------------------------------------------

function createMockDomVm({ url = "https://app.example.com/checkout", title = "Checkout App", isTop = true } = {}) {
  const closedShadowMap = new WeakMap();
  const messageListeners = [];

  class MockEvent {
    constructor(type, init = {}) {
      this.type = type;
      this.bubbles = Boolean(init.bubbles);
      this.cancelable = Boolean(init.cancelable);
      this.defaultPrevented = false;
      this.inputType = init.inputType || "";
      this.data = init.data ?? null;
      this.clipboardData = init.clipboardData || null;
    }
    preventDefault() {
      if (this.cancelable) this.defaultPrevented = true;
    }
  }

  class MockDataTransfer {
    constructor() {
      this._store = new Map();
    }
    setData(k, v) {
      this._store.set(k, String(v));
    }
    getData(k) {
      return this._store.get(k) || "";
    }
  }

  class MockNode {
    constructor(nodeType, ownerDocument) {
      this.nodeType = nodeType;
      this.ownerDocument = ownerDocument;
      this.parentNode = null;
      this.parentElement = null;
      this.childNodes = [];
      this.assignedSlot = null;
    }
    get isConnected() {
      let cur = this;
      while (cur) {
        if (cur === this.ownerDocument || cur === this.ownerDocument?.documentElement) return true;
        if (cur.nodeType === 11 && cur.host) cur = cur.host;
        else cur = cur.parentNode;
      }
      return false;
    }
    getRootNode() {
      let cur = this;
      while (cur) {
        if (cur.nodeType === 11 || cur.nodeType === 9) return cur;
        if (!cur.parentNode) return cur;
        cur = cur.parentNode;
      }
      return this.ownerDocument;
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

  class MockText extends MockNode {
    constructor(text, ownerDocument) {
      super(3, ownerDocument);
      this.textContent = String(text);
    }
  }

  class MockShadowRoot extends MockNode {
    constructor(host, mode, ownerDocument) {
      super(11, ownerDocument);
      this.host = host;
      this.mode = mode;
      this.activeElement = null;
      this._selection = null;
    }
    get children() {
      return this.childNodes.filter((n) => n.nodeType === 1);
    }
    appendChild(child) {
      child.remove();
      child.parentNode = this;
      child.parentElement = null;
      this.childNodes.push(child);
      return child;
    }
    contains(other) {
      let cur = other;
      while (cur) {
        if (cur === this) return true;
        cur = cur.parentNode;
      }
      return false;
    }
    getElementById(id) {
      return matchAllInTree(this, `#${id}`, false)[0] || null;
    }
    querySelectorAll(sel) {
      return matchAllInTree(this, sel, false);
    }
    querySelector(sel) {
      return this.querySelectorAll(sel)[0] || null;
    }
    getSelection() {
      return this._selection;
    }
  }

  class MockElement extends MockNode {
    constructor(tagName, ownerDocument, opts = {}) {
      super(1, ownerDocument);
      this.tagName = String(tagName).toUpperCase();
      this.namespaceURI = opts.namespaceURI || "http://www.w3.org/1999/xhtml";
      this.attributes = new Map();
      this._style = {
        display: this.tagName === "SPAN" || this.tagName === "A" ? "inline" : "block",
        visibility: "visible",
        opacity: "1",
        color: "rgb(17, 17, 17)",
        backgroundColor: "rgba(0, 0, 0, 0)",
        backgroundImage: "none",
        backdropFilter: "none",
        fontSize: "14px",
        textIndent: "0px",
        overflow: "visible",
        overflowX: "visible",
        overflowY: "visible",
        clip: "auto",
        clipPath: "none",
        filter: "none",
        cursor: this.tagName === "BUTTON" || this.tagName === "A" ? "pointer" : "auto",
        position: "static",
        pointerEvents: "auto",
        borderLeftWidth: "0px",
        borderTopWidth: "0px",
        borderRightWidth: "0px",
        borderBottomWidth: "0px",
        paddingLeft: "0px",
        paddingTop: "0px",
        paddingRight: "0px",
        paddingBottom: "0px",
        webkitTextSecurity: "none",
        getPropertyValue(prop) {
          if (prop === "-webkit-text-security") return this.webkitTextSecurity || "none";
          return this[prop] || "";
        },
        ...(opts.style || {}),
      };
      this._rect = {
        left: 20,
        top: 20,
        width: 140,
        height: 36,
        ...(opts.rect || {}),
      };
      this.scrollLeft = 0;
      this.scrollTop = 0;
      this.scrollHeight = this._rect.height;
      this.clientHeight = this._rect.height;
      this.scrollWidth = this._rect.width;
      this.hidden = Boolean(opts.hidden);
      this.disabled = Boolean(opts.disabled);
      this.readOnly = Boolean(opts.readOnly);
      this.required = Boolean(opts.required);
      this.checked = Boolean(opts.checked);
      this.isContentEditable = Boolean(opts.isContentEditable);
      this.shadowRoot = null;
      this.labels = opts.labels || [];
      this.options = opts.options || [];
      this.caption = opts.caption || null;
      this.selectionStart = opts.selectionStart ?? null;
      this.selectionEnd = opts.selectionEnd ?? null;
      this._value = opts.value !== undefined ? String(opts.value) : "";
      this._assignedNodes = opts.assignedNodes || [];
      this._listeners = new Map();
      this.eventsFired = [];
      this.scrolledIntoViewCount = 0;
      this.clickedCount = 0;
      this.focused = false;
      this.id = "";
      this.className = "";
      this.baseURI = url;
      this._valueTracker = opts.valueTracker || null;
      if (opts.attrs) {
        for (const [k, v] of Object.entries(opts.attrs)) {
          this.setAttribute(k, v);
        }
      }
      if (opts.text !== undefined) {
        this.appendChild(new MockText(opts.text, ownerDocument));
      }
    }
    get value() {
      return this._value;
    }
    set value(v) {
      this._value = String(v ?? "");
    }
    get type() {
      return (this.getAttribute("type") || "text").toLowerCase();
    }
    set type(v) {
      this.setAttribute("type", String(v));
    }
    get src() {
      return this.getAttribute("src") || "";
    }
    get offsetWidth() {
      return this._rect.width;
    }
    get offsetHeight() {
      return this._rect.height;
    }
    get children() {
      return this.childNodes.filter((n) => n.nodeType === 1);
    }
    get textContent() {
      return this.childNodes.map((n) => n.textContent).join("");
    }
    set textContent(v) {
      this.childNodes = [];
      if (v != null && String(v) !== "") {
        this.appendChild(new MockText(String(v), this.ownerDocument));
      }
    }
    get innerText() {
      return this.textContent;
    }
    set innerText(v) {
      this.textContent = v;
    }
    setAttribute(k, v) {
      const val = String(v);
      this.attributes.set(k, val);
      if (k === "id") this.id = val;
      if (k === "class") this.className = val;
      if (k === "contenteditable" && (val === "" || val === "true")) this.isContentEditable = true;
    }
    getAttribute(k) {
      return this.attributes.has(k) ? this.attributes.get(k) : null;
    }
    hasAttribute(k) {
      return this.attributes.has(k);
    }
    removeAttribute(k) {
      this.attributes.delete(k);
      if (k === "id") this.id = "";
      if (k === "class") this.className = "";
    }
    appendChild(child) {
      child.remove();
      child.parentNode = this;
      child.parentElement = this;
      this.childNodes.push(child);
      return child;
    }
    getBoundingClientRect() {
      const { left, top, width, height } = this._rect;
      return { left, top, width, height, right: left + width, bottom: top + height, x: left, y: top };
    }
    scrollIntoView() {
      this.scrolledIntoViewCount += 1;
    }
    focus() {
      this.focused = true;
      this.ownerDocument.activeElement = this;
    }
    click() {
      this.clickedCount += 1;
      if (this.tagName === "INPUT" && (this.type === "checkbox" || this.type === "radio")) {
        this.checked = !this.checked;
      } else if (this.getAttribute("role") === "switch" || this.getAttribute("role") === "checkbox") {
        this.setAttribute("aria-checked", this.getAttribute("aria-checked") === "true" ? "false" : "true");
      }
      this.dispatchEvent(new MockEvent("click", { bubbles: true }));
    }
    addEventListener(type, fn) {
      if (!this._listeners.has(type)) this._listeners.set(type, []);
      this._listeners.get(type).push(fn);
    }
    dispatchEvent(ev) {
      this.eventsFired.push(ev.type);
      for (const fn of this._listeners.get(ev.type) || []) {
        fn(ev);
      }
      return !ev.defaultPrevented;
    }
    contains(other) {
      let cur = other;
      while (cur) {
        if (cur === this) return true;
        cur = cur.parentNode;
      }
      return false;
    }
    closest(sel) {
      let cur = this;
      while (cur && cur.nodeType === 1) {
        if (matchesSimpleSelector(cur, sel)) return cur;
        cur = cur.parentElement;
      }
      return null;
    }
    assignedNodes() {
      return this._assignedNodes;
    }
    attachShadow({ mode }) {
      const sr = new MockShadowRoot(this, mode, this.ownerDocument);
      if (mode === "open") {
        this.shadowRoot = sr;
      } else {
        this.shadowRoot = null;
        closedShadowMap.set(this, sr);
      }
      return sr;
    }
    querySelectorAll(sel) {
      return matchAllInTree(this, sel, false);
    }
    querySelector(sel) {
      return this.querySelectorAll(sel)[0] || null;
    }
  }

  function matchesSingleSelector(el, rawSel) {
    const sel = rawSel.trim();
    if (!sel) return false;
    if (sel === "*") return true;
    if (sel.startsWith("#")) return el.id === sel.slice(1).replace(/\\/g, "");
    if (sel.startsWith(".")) return String(el.className || "").split(/\s+/).includes(sel.slice(1));
    // Handle tag[attr="val"] / [attr^="val"] / [attr]
    const attrRe = /^([a-zA-Z0-9_-]*)\[([a-zA-Z0-9_-]+)(?:(\^?=)"([^"]*)")?\]$/;
    const am = attrRe.exec(sel);
    if (am) {
      const [, tag, attr, op, val] = am;
      if (tag && el.tagName !== tag.toUpperCase()) return false;
      const got = el.getAttribute(attr);
      if (got === null) return false;
      if (!op) return true;
      if (op === "=") return got === val;
      if (op === "^=") return got.startsWith(val);
      return false;
    }
    return el.tagName === sel.toUpperCase();
  }

  function matchesSimpleSelector(el, selectorList) {
    return selectorList.split(",").some((part) => matchesSingleSelector(el, part));
  }

  function matchAllInTree(root, selectorList, includeRoot = false) {
    const out = [];
    const walk = (node, isRoot) => {
      if (!node) return;
      if (!isRoot && node.nodeType === 1 && matchesSimpleSelector(node, selectorList)) {
        out.push(node);
      }
      for (const ch of node.childNodes || []) {
        if (ch.nodeType === 1) walk(ch, false);
      }
    };
    walk(root, !includeRoot);
    return out;
  }

  const parsedUrl = new URL(url);
  const loc = {
    href: parsedUrl.href,
    origin: parsedUrl.origin,
    hostname: parsedUrl.hostname,
    pathname: parsedUrl.pathname,
    search: parsedUrl.search,
    hash: parsedUrl.hash,
  };

  let currentSelection = { anchorNode: null, focusNode: null, toString: () => "" };

  const doc = {
    nodeType: 9,
    title,
    contentType: "text/html",
    activeElement: null,
    documentElement: null,
    body: null,
    scrollingElement: null,
    defaultView: null,
    createElement(tag, opts) {
      return new MockElement(tag, doc, opts);
    },
    createTextNode(text) {
      return new MockText(text, doc);
    },
    createRange() {
      let target = null;
      return {
        selectNodeContents(n) {
          target = n;
        },
        getBoundingClientRect() {
          const el = target?.nodeType === 1 ? target : target?.parentElement;
          return el ? el.getBoundingClientRect() : { left: 10, top: 10, right: 110, bottom: 30, width: 100, height: 20 };
        },
      };
    },
    getElementById(id) {
      return matchAllInTree(doc.documentElement, `#${id}`, false)[0] || null;
    },
    querySelectorAll(sel) {
      return matchAllInTree(doc.documentElement, sel, false);
    },
    querySelector(sel) {
      return doc.querySelectorAll(sel)[0] || null;
    },
    elementsFromPoint(x, y) {
      const hits = [];
      const walk = (n) => {
        if (!n) return;
        if (n.nodeType === 1 && n._style.display !== "none" && n._style.visibility !== "hidden") {
          const r = n.getBoundingClientRect();
          if (x >= r.left && x <= r.right && y >= r.top && y <= r.bottom) {
            hits.push(n);
          }
        }
        for (const ch of n.childNodes || []) walk(ch);
      };
      walk(doc.body);
      return hits.reverse();
    },
    elementFromPoint(x, y) {
      return doc.elementsFromPoint(x, y)[0] || null;
    },
    dispatchEvent() {
      return true;
    },
  };

  doc.documentElement = new MockElement("html", doc, {
    rect: { left: 0, top: 0, width: 1280, height: 1200 },
    style: { backgroundColor: "rgb(255, 255, 255)" },
  });
  doc.body = new MockElement("body", doc, {
    rect: { left: 0, top: 0, width: 1280, height: 1200 },
    style: { backgroundColor: "rgb(255, 255, 255)" },
  });
  doc.documentElement.appendChild(doc.body);
  doc.scrollingElement = doc.documentElement;

  const win = {
    innerWidth: 1280,
    innerHeight: 800,
    scrollX: 0,
    scrollY: 0,
    devicePixelRatio: 2,
    document: doc,
    location: loc,
    Event: MockEvent,
    InputEvent: MockEvent,
    ClipboardEvent: MockEvent,
    DataTransfer: MockDataTransfer,
    HTMLInputElement: { prototype: Object.getOwnPropertyDescriptors(MockElement.prototype) },
    HTMLTextAreaElement: { prototype: Object.getOwnPropertyDescriptors(MockElement.prototype) },
    HTMLSelectElement: { prototype: Object.getOwnPropertyDescriptors(MockElement.prototype) },
    getComputedStyle(el) {
      return el?._style || {};
    },
    getSelection() {
      return currentSelection;
    },
    scrollBy() {},
    matchMedia: () => ({ matches: false }),
  };
  win.HTMLInputElement = { prototype: MockElement.prototype };
  win.HTMLTextAreaElement = { prototype: MockElement.prototype };
  win.HTMLSelectElement = { prototype: MockElement.prototype };
  win.self = win;
  win.top = isTop ? win : {};
  doc.defaultView = win;

  const chromeMock = {
    dom: {
      openOrClosedShadowRoot(el) {
        return el?.shadowRoot || closedShadowMap.get(el) || null;
      },
    },
    runtime: {
      onMessage: {
        addListener(fn) {
          messageListeners.push(fn);
        },
      },
    },
  };

  const sandbox = {
    window: win,
    document: doc,
    location: loc,
    chrome: chromeMock,
    URL,
    Event: MockEvent,
    InputEvent: MockEvent,
    ClipboardEvent: MockEvent,
    DataTransfer: MockDataTransfer,
    WeakRef,
    WeakMap,
    WeakSet,
    Map,
    Set,
    Symbol,
    Promise,
    Math,
    Number,
    String,
    Array,
    Object,
    JSON,
    RegExp,
    Error,
    Uint32Array,
    parseFloat,
    parseInt,
    setTimeout,
    clearTimeout,
    performance,
    crypto: globalThis.crypto,
    CSS: { escape: (s) => String(s).replace(/([^\w-])/g, "\\$1") },
  };
  const ctx = vm.createContext(sandbox);

  function loadRuntime() {
    vm.runInContext(RUNTIME_SRC, ctx);
  }

  function getDispatch() {
    return vm.runInContext('globalThis[Symbol.for("agy.content_runtime_dispatch.v2")]', ctx);
  }

  function getRefMap() {
    return vm.runInContext('globalThis[Symbol.for("agy.ref_map.v2")]', ctx);
  }

  function dispatch(msg) {
    const fn = getDispatch();
    assert.equal(typeof fn, "function", "Expected compiled runtime to expose dispatch symbol");
    return fn(msg);
  }

  function setUrl(nextUrl) {
    const u = new URL(nextUrl);
    loc.href = u.href;
    loc.origin = u.origin;
    loc.hostname = u.hostname;
    loc.pathname = u.pathname;
    loc.search = u.search;
    loc.hash = u.hash;
  }

  function setSelection(sel) {
    currentSelection = sel;
  }

  return {
    ctx,
    doc,
    win,
    loc,
    chromeMock,
    messageListeners,
    MockElement,
    MockText,
    MockEvent,
    loadRuntime,
    getRefMap,
    dispatch,
    setUrl,
    setSelection,
  };
}

// ---------------------------------------------------------------------------
// 1. Contract Generator, TypeScript Typecheck, ESM Output & Static Security Gates
// ---------------------------------------------------------------------------

test("Build & Contract Gates: generate_contracts.py --check, tsc --noEmit, ESM constants parity, and zero forbidden sinks", () => {
  // 1a. Python -> TS single-source contract drift check
  const checkOut = execFileSync(resolve(ROOT, ".venv/bin/python"), [resolve(ROOT, "scripts/generate_contracts.py"), "--check"], {
    cwd: ROOT,
    encoding: "utf8",
  });
  assert.match(checkOut, /OK:.*44 tools/);

  // 1b. TypeScript strict typecheck
  execFileSync("npm", ["run", "typecheck"], { cwd: ROOT, encoding: "utf8" });

  // 1c. Compiled ESM security_constants.js exports exact Python contract values
  assert.equal(secConstants.TOOL_NAMES.length, 44);
  assert.equal(secConstants.READ_ONLY_TOOLS.size, 17);
  assert.equal(secConstants.MUTATING_TOOLS.size, 27);
  assert.equal(secConstants.ALL_BROWSER_TOOLS.size, 44);
  assert.equal(secConstants.HUB_LOCAL_TOOLS.size, 3);
  assert.equal(secConstants.MAX_BATCH_ACTIONS, 12);
  assert.equal(secConstants.MAX_FORM_FIELDS, 30);
  assert.deepEqual([...secConstants.VIEWPORT_WIDTH_RANGE], [240, 3840]);
  assert.deepEqual([...secConstants.VIEWPORT_HEIGHT_RANGE], [240, 2160]);
  assert.deepEqual([...secConstants.VIEWPORT_SCALE_RANGE], [1, 3]);
  assert.equal(secConstants.BLOCKED_SCHEMES.has("chrome:"), true);
  assert.equal(secConstants.BLOCKED_SCHEME_NAMES.includes("chrome"), true);
  assert.ok(secConstants.DEFAULT_DENIED_DOMAINS.includes("1password.com"));
  assert.ok(secConstants.DEFAULT_SENSITIVE_DOMAINS.includes("github.com"));
  assert.ok(secConstants.BLOCKED_UPLOAD_EXTENSIONS.includes(".pem"));
  assert.equal(secConstants.BLOCKED_UPLOAD_FILENAMES.has("id_rsa"), true);
  assert.equal(secConstants.BLOCKED_UPLOAD_PATH_PARTS.has(".ssh"), true);

  // 1d. Zero forbidden sinks in BOTH extension/src/** AND compiled extension/dist/**
  const collectFiles = (dir) => {
    const out = [];
    for (const entry of readdirSync(dir)) {
      const full = join(dir, entry);
      if (statSync(full).isDirectory()) out.push(...collectFiles(full));
      else if (entry.endsWith(".ts") || entry.endsWith(".js") || entry.endsWith(".mjs")) out.push(full);
    }
    return out;
  };
  const files = [
    ...collectFiles(resolve(ROOT, "extension/src")),
    ...collectFiles(resolve(ROOT, "extension/dist")),
  ];
  assert.ok(files.length >= 12);

  const forbidden = [
    /\binnerHTML\b/,
    /\bouterHTML\b/,
    /\binsertAdjacentHTML\b/,
    /\beval\s*\(/,
    /\bnew\s+Function\b/,
    /\bwindow\.prompt\s*\(/,
  ];
  for (const f of files) {
    const src = readFileSync(f, "utf8");
    for (const re of forbidden) {
      assert.equal(re.test(src), false, `Forbidden sink ${re} found in ${f}`);
    }
  }
});

// ---------------------------------------------------------------------------
// 2. Idempotent Runtime Install & chrome.runtime.onMessage Bridge (ping + unknown op)
// ---------------------------------------------------------------------------

test("Content Runtime installs idempotently, handles chrome.runtime.onMessage, and answers ping cleanly", async () => {
  const vmEnv = createMockDomVm({ url: "https://shop.example.com/cart", title: "My Cart", isTop: true });
  vmEnv.loadRuntime();
  vmEnv.loadRuntime(); // Re-injecting must NEVER register a second listener!

  assert.equal(vmEnv.messageListeners.length, 1, "Idempotency guard must keep exactly one onMessage listener");

  const listener = vmEnv.messageListeners[0];
  let unrelatedCalled = false;
  const ignored = listener({ type: "other_msg" }, {}, () => {
    unrelatedCalled = true;
  });
  assert.equal(ignored, false);
  assert.equal(unrelatedCalled, false);

  const pong = await new Promise((resolveResp) => {
    const keepOpen = listener({ __agyRuntime: 1, op: "ping", framePrefix: "f0" }, {}, resolveResp);
    assert.equal(keepOpen, true);
  });
  assert.deepEqual(
    { ...pong },
    {
      ok: true,
      pong: true,
      version: 2,
      url: "https://shop.example.com/cart",
      pathname: "/cart",
      is_top: true,
      frame_prefix: "f0",
    }
  );

  const unknown = await vmEnv.dispatch({ __agyRuntime: 1, op: "nonexistent_op" });
  assert.equal(unknown.ok, false);
  assert.match(unknown.error, /Unknown content runtime op/);
});

// ---------------------------------------------------------------------------
// 3. Per-Frame Refs (ref_f0_N / ref_f7_N), preserveExistingRefs Default, & SPA Route Guard
// ---------------------------------------------------------------------------

test("Per-frame ref_f0_N / ref_f7_N minting, default preserveExistingRefs stability, and SPA pathname stale-ref block", async () => {
  const topVm = createMockDomVm({ url: "https://shop.example.com/checkout", title: "Checkout" });
  topVm.loadRuntime();

  const btnContinue = topVm.doc.createElement("button", {
    attrs: { id: "primary-btn", "data-testid": "cta" },
    text: "Continue",
    rect: { left: 40, top: 100, width: 160, height: 40 },
  });
  const btnFilter = topVm.doc.createElement("button", {
    attrs: { id: "filter-btn" },
    text: "Filter",
    rect: { left: 40, top: 160, width: 120, height: 36 },
  });
  topVm.doc.body.appendChild(btnContinue);
  topVm.doc.body.appendChild(btnFilter);

  const snap1 = await topVm.dispatch({ __agyRuntime: 1, op: "read_page", framePrefix: "f0", args: {} });
  assert.equal(snap1.ok, true);
  assert.equal(snap1.frame_prefix, "f0");
  assert.match(snap1.snapshot, /\[ref_f0_1\] button "Continue"/);
  assert.match(snap1.snapshot, /\[ref_f0_2\] button "Filter"/);

  // Verify entry in Symbol.for("agy.ref_map.v2") stores url, pathname, bindingHash, etc.
  const refMap = topVm.getRefMap();
  assert.ok(refMap && typeof refMap.get === "function");
  const entry1 = refMap.get("ref_f0_1");
  assert.equal(entry1.pathname, "/checkout");
  assert.equal(entry1.url, "https://shop.example.com/checkout");
  assert.equal(entry1.tag, "BUTTON");
  assert.ok(entry1.bindingHash.length === 16);

  // Add a 3rd button and re-run read_page WITHOUT passing preserveExistingRefs -> defaults true!
  const btnHelp = topVm.doc.createElement("button", {
    attrs: { id: "help-btn" },
    text: "Help",
    rect: { left: 40, top: 220, width: 100, height: 36 },
  });
  topVm.doc.body.appendChild(btnHelp);

  const snap2 = await topVm.dispatch({ __agyRuntime: 1, op: "read_page", framePrefix: "f0", args: {} });
  // Default snapshotMode is "auto" -> emits compact diff showing only the newly added button while preserving ref_f0_1/ref_f0_2
  assert.equal(snap2.snapshot_mode, "diff");
  assert.equal(snap2.changes_count, 1);
  assert.equal(snap2.unchanged, false);
  assert.match(snap2.snapshot, /\+ \[ref_f0_3\] button "Help"/);

  const snap2Full = await topVm.dispatch({
    __agyRuntime: 1,
    op: "read_page",
    framePrefix: "f0",
    args: { snapshot_mode: "full" },
  });
  assert.equal(snap2Full.snapshot_mode, "full");
  assert.match(snap2Full.snapshot, /\[ref_f0_1\] button "Continue"/);
  assert.match(snap2Full.snapshot, /\[ref_f0_2\] button "Filter"/);
  assert.match(snap2Full.snapshot, /\[ref_f0_3\] button "Help"/);

  // Same-route React remount of non-risky "Filter" button self-heals cleanly!
  btnFilter.remove();
  const remountedFilter = topVm.doc.createElement("button", {
    attrs: { id: "filter-btn" },
    text: "Filter",
    rect: { left: 40, top: 160, width: 120, height: 36 },
  });
  topVm.doc.body.appendChild(remountedFilter);
  const healedRes = await topVm.dispatch({
    __agyRuntime: 1,
    op: "resolve_ref",
    args: { ref_id: "ref_f0_2", action_label: "click" },
  });
  assert.equal(healedRes.ok, true);
  assert.equal(healedRes.healed, true);
  assert.equal(healedRes.x, 100);
  assert.equal(healedRes.y, 178);

  // CRITICAL SPA GUARD: pushState to Route B (/confirm) with an IDENTICAL button id & label must NEVER self-heal!
  btnContinue.remove();
  topVm.setUrl("https://shop.example.com/confirm");
  const routeBBtn = topVm.doc.createElement("button", {
    attrs: { id: "primary-btn", "data-testid": "cta" },
    text: "Continue",
    rect: { left: 40, top: 100, width: 160, height: 40 },
  });
  topVm.doc.body.appendChild(routeBBtn);

  const staleRes = await topVm.dispatch({
    __agyRuntime: 1,
    op: "resolve_ref",
    args: { ref_id: "ref_f0_1", action_label: "click" },
  });
  assert.equal(staleRes.ok, false);
  assert.equal(staleRes.stale_route, true);
  assert.match(staleRes.error, /belongs to route \/checkout.*current route is \/confirm/);

  // OOPIF framePrefix "f7" mints ref_f7_N independently!
  const oopifVm = createMockDomVm({ url: "https://widgets.partner.com/embed", title: "Widget", isTop: false });
  oopifVm.loadRuntime();
  const widgetBtn = oopifVm.doc.createElement("button", {
    text: "Apply Promo",
    rect: { left: 10, top: 10, width: 120, height: 32 },
  });
  oopifVm.doc.body.appendChild(widgetBtn);
  const iframeSnap = await oopifVm.dispatch({ __agyRuntime: 1, op: "read_page", framePrefix: "f7", args: {} });
  assert.equal(iframeSnap.ok, true);
  assert.equal(iframeSnap.frame_prefix, "f7");
  assert.match(iframeSnap.snapshot, /\[ref_f7_1\] button "Apply Promo"/);

  const resolvedOopif = await oopifVm.dispatch({
    __agyRuntime: 1,
    op: "resolve_ref",
    args: { ref_id: "ref_f7_1", action_label: "click" },
  });
  assert.equal(resolvedOopif.ok, true);
  assert.equal(resolvedOopif.frame_prefix, "f7");
  assert.equal(resolvedOopif.x, 70);
  assert.equal(resolvedOopif.y, 26);
});

// ---------------------------------------------------------------------------
// 4. Canonical secret_field.ts Across ALL 6 Handlers
// ---------------------------------------------------------------------------

test("Canonical secret_field.ts blocks/redacts password, show-password toggle, -webkit-text-security, cc-csc, MM/YY, and aria-labelledby across ALL handlers", async () => {
  const vmEnv = createMockDomVm({ url: "https://pay.example.com/form", title: "Payment Form" });
  vmEnv.loadRuntime();

  const pwInput = vmEnv.doc.createElement("input", {
    attrs: { id: "pw", type: "password", name: "acct_pass" },
    value: "SECRET_PW_111",
    rect: { left: 20, top: 20, width: 200, height: 32 },
  });
  const cssMasked = vmEnv.doc.createElement("input", {
    attrs: { id: "cssmask", type: "text", name: "field_a" },
    value: "SECRET_CSS_222",
    style: { webkitTextSecurity: "disc" },
    rect: { left: 20, top: 60, width: 200, height: 32 },
  });
  const ccCsc = vmEnv.doc.createElement("input", {
    attrs: { id: "csc", type: "text", autocomplete: "section-pay cc-csc" },
    value: "SECRET_CSC_333",
    rect: { left: 20, top: 100, width: 100, height: 32 },
  });
  const mmYy = vmEnv.doc.createElement("input", {
    attrs: { id: "exp", type: "text", placeholder: "MM/YY" },
    value: "12/29",
    rect: { left: 20, top: 140, width: 100, height: 32 },
  });
  const secLbl = vmEnv.doc.createElement("span", {
    attrs: { id: "lbl-sec-code" },
    text: "Card Security Code",
    rect: { left: 20, top: 180, width: 160, height: 20 },
  });
  const ariaSecretCe = vmEnv.doc.createElement("div", {
    attrs: { id: "ce-sec", contenteditable: "true", "aria-labelledby": "lbl-sec-code" },
    isContentEditable: true,
    text: "SECRET_ARIA_555",
    rect: { left: 20, top: 205, width: 160, height: 30 },
  });
  const plainCity = vmEnv.doc.createElement("input", {
    attrs: { id: "city", type: "text", name: "shippingCity" },
    value: "Springfield",
    rect: { left: 20, top: 250, width: 200, height: 32 },
  });

  // Table containing a secret contenteditable cell and a normal cell
  const table = vmEnv.doc.createElement("table", { rect: { left: 20, top: 300, width: 400, height: 80 } });
  const tr1 = vmEnv.doc.createElement("tr", { rect: { left: 20, top: 300, width: 400, height: 40 } });
  const th1 = vmEnv.doc.createElement("th", { text: "Field", rect: { left: 20, top: 300, width: 200, height: 40 } });
  const th2 = vmEnv.doc.createElement("th", { text: "Value", rect: { left: 220, top: 300, width: 200, height: 40 } });
  tr1.appendChild(th1);
  tr1.appendChild(th2);
  const tr2 = vmEnv.doc.createElement("tr", { rect: { left: 20, top: 340, width: 400, height: 40 } });
  const td1 = vmEnv.doc.createElement("td", { text: "CVV Cell", rect: { left: 20, top: 340, width: 200, height: 40 } });
  const td2 = vmEnv.doc.createElement("td", { rect: { left: 220, top: 340, width: 200, height: 40 } });
  const tdSecretCe = vmEnv.doc.createElement("div", {
    attrs: { contenteditable: "true", placeholder: "MM/YY" },
    isContentEditable: true,
    text: "SECRET_TABLE_666",
    rect: { left: 220, top: 340, width: 180, height: 30 },
  });
  td2.appendChild(tdSecretCe);
  tr2.appendChild(td1);
  tr2.appendChild(td2);
  table.appendChild(tr1);
  table.appendChild(tr2);

  for (const el of [pwInput, cssMasked, ccCsc, mmYy, secLbl, ariaSecretCe, plainCity, table]) {
    vmEnv.doc.body.appendChild(el);
  }

  // 4a. read_page masks EVERY secret field and never leaks raw values
  const snap = await vmEnv.dispatch({ __agyRuntime: 1, op: "read_page", framePrefix: "f0", args: {} });
  assert.equal(snap.ok, true);
  for (const leaked of ["SECRET_PW_111", "SECRET_CSS_222", "SECRET_CSC_333", "12/29", "SECRET_ARIA_555", "SECRET_TABLE_666"]) {
    assert.equal(snap.snapshot.includes(leaked), false, `read_page leaked ${leaked}:\n${snap.snapshot}`);
  }
  assert.match(snap.snapshot, /value="\[REDACTED_PASSWORD\]"/);
  assert.match(snap.snapshot, /value="Springfield"/);

  // 4b. Show-password toggle: pwInput changes type="text" -> STILL blocked by form_input & STILL redacted!
  pwInput.setAttribute("type", "text");
  const snapAfterToggle = await vmEnv.dispatch({ __agyRuntime: 1, op: "read_page", framePrefix: "f0", args: {} });
  assert.equal(snapAfterToggle.snapshot.includes("SECRET_PW_111"), false, "Show-password toggle must remain redacted");

  // 4c. get_page_text never leaks secret contenteditable text
  const textRes = await vmEnv.dispatch({ __agyRuntime: 1, op: "get_page_text", args: {} });
  assert.equal(textRes.ok, true);
  assert.equal(textRes.text.includes("SECRET_ARIA_555"), false);
  assert.equal(textRes.text.includes("SECRET_TABLE_666"), false);

  // 4d. find_text never matches text inside secret fields
  const findSec = await vmEnv.dispatch({ __agyRuntime: 1, op: "find_text", args: { query: "SECRET_ARIA_555" } });
  assert.equal(findSec.ok, true);
  assert.equal(findSec.total_matches, 0);

  // 4e. extract_structured never leaks secret contenteditable values in tables
  const structTables = await vmEnv.dispatch({
    __agyRuntime: 1,
    op: "extract_structured",
    args: { kind: "tables", format: "json" },
  });
  assert.equal(structTables.ok, true);
  assert.equal(JSON.stringify(structTables).includes("SECRET_TABLE_666"), false);

  // 4f. get_selection skips secret fields (toggled password, -webkit-text-security, cc-csc, MM/YY, aria-labelledby)
  for (const secEl of [pwInput, cssMasked, ccCsc, mmYy]) {
    secEl.selectionStart = 0;
    secEl.selectionEnd = secEl.value.length;
    vmEnv.doc.activeElement = secEl;
    const selRes = await vmEnv.dispatch({ __agyRuntime: 1, op: "get_selection", args: {} });
    assert.equal(selRes.ok, true);
    assert.equal(selRes.text, "", `get_selection leaked secret from #${secEl.id}`);
  }
  vmEnv.doc.activeElement = ariaSecretCe;
  vmEnv.setSelection({ anchorNode: ariaSecretCe.childNodes[0], focusNode: ariaSecretCe.childNodes[0], toString: () => "SECRET_ARIA_555" });
  const selAria = await vmEnv.dispatch({ __agyRuntime: 1, op: "get_selection", args: {} });
  assert.equal(selAria.text, "");

  // Plain field selection DOES work
  plainCity.selectionStart = 0;
  plainCity.selectionEnd = 11;
  vmEnv.doc.activeElement = plainCity;
  const selPlain = await vmEnv.dispatch({ __agyRuntime: 1, op: "get_selection", args: {} });
  assert.equal(selPlain.text, "Springfield");

  // 4g. form_input hard-blocks strong secret fields (toggled pw, -webkit-text-security, cc-csc) and allows plainCity
  const refMap = vmEnv.getRefMap();
  const refOf = (targetEl) => [...refMap.entries()].find(([, e]) => e.weakRef.deref() === targetEl)?.[0];
  const rPw = refOf(pwInput);
  const rCss = refOf(cssMasked);
  const rCsc = refOf(ccCsc);
  const rCity = refOf(plainCity);
  assert.ok(rPw && rCss && rCsc && rCity);

  const tracked = [];
  plainCity._valueTracker = { setValue: (v) => tracked.push(v) };

  const fillRes = await vmEnv.dispatch({
    __agyRuntime: 1,
    op: "form_input",
    args: {
      fields: [
        { ref_id: rPw, value: "Hacked1" },
        { ref_id: rCss, value: "Hacked2" },
        { ref_id: rCsc, value: "999" },
        { ref_id: rCity, value: "Austin" },
      ],
    },
  });
  assert.equal(fillRes.ok, false);
  assert.equal(fillRes.results[0].ok, false);
  assert.match(fillRes.results[0].error, /Blocked automated fill/);
  assert.equal(fillRes.results[1].ok, false);
  assert.match(fillRes.results[1].error, /Blocked automated fill/);
  assert.equal(fillRes.results[2].ok, false);
  assert.match(fillRes.results[2].error, /Blocked automated fill/);
  assert.equal(fillRes.results[3].ok, true);
  assert.equal(plainCity.value, "Austin");
  assert.deepEqual(tracked, ["Springfield"]);
  assert.ok(plainCity.eventsFired.includes("input"));
  assert.ok(plainCity.eventsFired.includes("change"));
});

// ---------------------------------------------------------------------------
// 5. Canvas Landmarks + visible_canvases, Closed Shadow DOM Piercing, & Remaining Ops
// ---------------------------------------------------------------------------

test("Canvas landmarks + visible_canvases, closed Shadow DOM in structured & selection, find_elements/find_text, select_option, and frame_rects", async () => {
  const vmEnv = createMockDomVm({ url: "https://design.example.com/board?token=SECRET_TOK&view=1", title: "Design Board" });
  vmEnv.loadRuntime();

  // Visible <canvas> elements (plain chart canvas + interactive Figma-like canvas)
  const chartCanvas = vmEnv.doc.createElement("canvas", {
    attrs: { id: "revenue-chart", "aria-label": "Q4 Revenue Chart" },
    rect: { left: 30, top: 40, width: 600, height: 320 },
  });
  const boardCanvas = vmEnv.doc.createElement("canvas", {
    attrs: { id: "figma-board", tabindex: "0", "aria-label": "Design Workspace" },
    rect: { left: 30, top: 380, width: 800, height: 400 },
  });
  const bigImg = vmEnv.doc.createElement("img", {
    attrs: { alt: "Architecture diagram" },
    rect: { left: 660, top: 40, width: 200, height: 150 },
  });
  vmEnv.doc.body.appendChild(chartCanvas);
  vmEnv.doc.body.appendChild(boardCanvas);
  vmEnv.doc.body.appendChild(bigImg);

  // Visible paragraph with repeated word for find_text + scrollToMatch
  const para = vmEnv.doc.createElement("p", {
    text: "Deploy pipeline status: green. Second pipeline check: green.",
    rect: { left: 30, top: 800, width: 500, height: 30 },
  });
  vmEnv.doc.body.appendChild(para);

  // Native <select> for select_option
  const selectEl = vmEnv.doc.createElement("select", {
    attrs: { id: "region", "aria-label": "Region" },
    rect: { left: 30, top: 850, width: 180, height: 34 },
    options: [
      { value: "us-east", text: "US East", disabled: false, selected: true },
      { value: "eu-west", text: "Europe West", disabled: false, selected: false },
    ],
    value: "us-east",
  });
  vmEnv.doc.body.appendChild(selectEl);

  // Host with CLOSED Shadow DOM containing: heading, table, link, ARIA option, input (for selection!), and nested iframe
  const closedHost = vmEnv.doc.createElement("div", {
    attrs: { id: "closed-widget" },
    rect: { left: 30, top: 900, width: 600, height: 240 },
  });
  const closedSr = closedHost.attachShadow({ mode: "closed" });
  assert.equal(closedHost.shadowRoot, null, "Closed shadow root must not be exposed on el.shadowRoot");

  const closedH2 = vmEnv.doc.createElement("h2", {
    text: "Closed Shadow Metrics",
    rect: { left: 30, top: 900, width: 300, height: 28 },
  });
  const closedLink = vmEnv.doc.createElement("a", {
    attrs: { href: "https://docs.example.com/spec?api_key=LEAKME&page=2" },
    text: "Spec Doc",
    rect: { left: 30, top: 932, width: 120, height: 24 },
  });
  const closedTable = vmEnv.doc.createElement("table", { rect: { left: 30, top: 960, width: 400, height: 60 } });
  const ctr1 = vmEnv.doc.createElement("tr", { rect: { left: 30, top: 960, width: 400, height: 30 } });
  ctr1.appendChild(vmEnv.doc.createElement("th", { text: "Metric", rect: { left: 30, top: 960, width: 200, height: 30 } }));
  ctr1.appendChild(vmEnv.doc.createElement("th", { text: "Score", rect: { left: 230, top: 960, width: 200, height: 30 } }));
  const ctr2 = vmEnv.doc.createElement("tr", { rect: { left: 30, top: 990, width: 400, height: 30 } });
  ctr2.appendChild(vmEnv.doc.createElement("td", { text: "Latency", rect: { left: 30, top: 990, width: 200, height: 30 } }));
  ctr2.appendChild(vmEnv.doc.createElement("td", { text: "12ms", rect: { left: 230, top: 990, width: 200, height: 30 } }));
  closedTable.appendChild(ctr1);
  closedTable.appendChild(ctr2);

  const ariaOpt = vmEnv.doc.createElement("div", {
    attrs: { role: "option", "data-value": "pro-tier" },
    text: "Pro Enterprise Tier",
    rect: { left: 30, top: 1030, width: 200, height: 30 },
  });
  const closedInput = vmEnv.doc.createElement("input", {
    attrs: { id: "shadow-note", type: "text", name: "note" },
    value: "Selected inside closed shadow!",
    selectionStart: 0,
    selectionEnd: 30,
    rect: { left: 30, top: 1070, width: 260, height: 32 },
  });
  const nestedIframe = vmEnv.doc.createElement("iframe", {
    attrs: { src: "https://embed.partner.net/frame?id=9", title: "Partner Frame", name: "partner" },
    rect: { left: 100, top: 200, width: 420, height: 310 },
    style: { borderLeftWidth: "2px", borderTopWidth: "3px", borderRightWidth: "2px", borderBottomWidth: "3px", paddingLeft: "4px", paddingTop: "5px", paddingRight: "4px", paddingBottom: "5px" },
  });
  const hiddenIframe = vmEnv.doc.createElement("iframe", {
    attrs: { src: "https://hidden.example.com/pixel" },
    style: { display: "none" },
    rect: { left: 0, top: 0, width: 0, height: 0 },
  });

  for (const el of [closedH2, closedLink, closedTable, ariaOpt, closedInput, nestedIframe, hiddenIframe]) {
    closedSr.appendChild(el);
  }
  vmEnv.doc.body.appendChild(closedHost);

  // OpenGraph + JSON-LD metadata in head
  const head = vmEnv.doc.createElement("head", { style: { display: "none" } });
  head.appendChild(vmEnv.doc.createElement("meta", { attrs: { property: "og:title", content: "OG Board Title" } }));
  head.appendChild(
    vmEnv.doc.createElement("script", {
      attrs: { type: "application/ld+json" },
      text: JSON.stringify({ "@type": "WebApplication", name: "Board" }),
    })
  );
  vmEnv.doc.documentElement.appendChild(head);

  // 5a. read_page emits [canvas] landmarks with boxes AND visible_canvases === 2 (explicit viewport_only: false includes offscreen <select> at top=850)
  const snap = await vmEnv.dispatch({
    __agyRuntime: 1,
    op: "read_page",
    framePrefix: "f0",
    args: { viewport_only: false },
  });
  assert.equal(snap.ok, true);
  assert.equal(snap.visible_canvases, 2);
  assert.match(snap.snapshot, /\[canvas\] "Q4 Revenue Chart" box=\(30,40,600x320\)/);
  assert.match(snap.snapshot, /\[canvas\].*"Design Workspace".*box=\(30,380,800x400\)/);
  assert.equal(snap.canvases.length, 2);

  // 5b. get_page_text reports visible_images === 1 AND visible_canvases === 2 AND pierces closed Shadow DOM!
  const txt = await vmEnv.dispatch({ __agyRuntime: 1, op: "get_page_text", args: {} });
  assert.equal(txt.ok, true);
  assert.equal(txt.visible_images, 1);
  assert.equal(txt.visible_canvases, 2);
  assert.match(txt.text, /\[Canvas: Q4 Revenue Chart \(600x320\)\]/);
  assert.match(txt.text, /Closed Shadow Metrics/);

  // 5c. find_elements fuzzy match (typo "Desgn Workspce" still finds interactive canvas!)
  const foundEls = await vmEnv.dispatch({
    __agyRuntime: 1,
    op: "find_elements",
    framePrefix: "f0",
    args: { query: "Desgn Workspce", limit: 10 },
  });
  assert.equal(foundEls.ok, true);
  assert.ok(foundEls.matches.length >= 1);
  assert.equal(foundEls.matches[0].name, "Design Workspace");

  // 5d. find_text: substring + regex + ReDoS rejection + smooth scroll
  const ft = await vmEnv.dispatch({
    __agyRuntime: 1,
    op: "find_text",
    args: { query: "pipeline", scroll_to_match: 2 },
  });
  assert.equal(ft.ok, true);
  assert.equal(ft.total_matches, 2);
  assert.equal(ft.scrolled_to, 2);
  assert.equal(para.scrolledIntoViewCount, 1);

  const ftRe = await vmEnv.dispatch({
    __agyRuntime: 1,
    op: "find_text",
    args: { query: "\\b12ms\\b", regex: true },
  });
  assert.equal(ftRe.ok, true);
  assert.equal(ftRe.total_matches, 1);

  const ftBadRe = await vmEnv.dispatch({
    __agyRuntime: 1,
    op: "find_text",
    args: { query: "(a+)+$", regex: true },
  });
  assert.equal(ftBadRe.ok, false);
  assert.match(ftBadRe.error, /Unsafe nested quantifier/);

  // 5e. extract_structured pierces CLOSED Shadow DOM for tables (JSON/CSV/Markdown), links (redacts api_key), headings, metadata!
  const sAuto = await vmEnv.dispatch({ __agyRuntime: 1, op: "extract_structured", args: { kind: "auto" } });
  assert.equal(sAuto.ok, true);
  assert.equal(sAuto.detected_kind, "webpage");
  assert.equal(sAuto.metadata.opengraph["og:title"], "OG Board Title");
  assert.equal(sAuto.metadata.url.includes("SECRET_TOK"), false, "metadata URL must redact token=");
  assert.equal(sAuto.metadata.json_ld[0].name, "Board");
  assert.ok(sAuto.headings.some((h) => h.text === "Closed Shadow Metrics"));
  assert.equal(sAuto.tables.length, 1);
  assert.deepEqual([...sAuto.tables[0].headers], ["Metric", "Score"]);
  assert.deepEqual(
    Array.from(sAuto.tables[0].rows, (r) => [...r]),
    [["Latency", "12ms"]]
  );
  assert.equal(sAuto.links.length, 1);
  assert.equal(sAuto.links[0].href.includes("LEAKME"), false);
  assert.match(sAuto.links[0].href, /api_key=\[REDACTED\]/);

  const sCsv = await vmEnv.dispatch({
    __agyRuntime: 1,
    op: "extract_structured",
    args: { kind: "tables", format: "csv" },
  });
  assert.equal(sCsv.tables[0].content, "Metric,Score\nLatency,12ms");

  const sMd = await vmEnv.dispatch({
    __agyRuntime: 1,
    op: "extract_structured",
    args: { kind: "tables", format: "markdown" },
  });
  assert.match(sMd.tables[0].content, /\| Metric \| Score \|/);

  // 5f. get_selection pierces CLOSED Shadow DOM!
  vmEnv.doc.activeElement = closedHost;
  closedSr.activeElement = closedInput;
  const selClosed = await vmEnv.dispatch({ __agyRuntime: 1, op: "get_selection", args: {} });
  assert.equal(selClosed.ok, true);
  assert.equal(selClosed.text, "Selected inside closed shadow!");

  // 5g. select_option: native <select> AND ARIA listbox option inside CLOSED Shadow DOM!
  const refMap = vmEnv.getRefMap();
  const selectRef = [...refMap.entries()].find(([, e]) => e.weakRef.deref() === selectEl)?.[0];
  assert.ok(selectRef);

  const selNative = await vmEnv.dispatch({
    __agyRuntime: 1,
    op: "select_option",
    args: { ref_id: selectRef, value_or_label: "Europe West" },
  });
  assert.equal(selNative.ok, true);
  assert.equal(selNative.mode, "native_select");
  assert.equal(selNative.selected_value, "eu-west");
  assert.equal(selectEl.value, "eu-west");
  assert.ok(selectEl.eventsFired.includes("change"));

  const selAria = await vmEnv.dispatch({
    __agyRuntime: 1,
    op: "select_option",
    args: { value_or_label: "Pro Enterprise" },
  });
  assert.equal(selAria.ok, true);
  assert.equal(selAria.mode, "aria_option");
  assert.equal(selAria.selected_label, "Pro Enterprise Tier");
  assert.equal(selAria.clicked, true);
  assert.equal(ariaOpt.clickedCount, 1);

  // 5h. frame_rects pierces closed Shadow DOM, excludes hidden iframe, and adjusts for border+padding!
  const rectsRes = await vmEnv.dispatch({ __agyRuntime: 1, op: "frame_rects", args: {} });
  assert.equal(rectsRes.ok, true);
  assert.equal(rectsRes.frames.length, 1);
  assert.deepEqual(
    { ...rectsRes.frames[0] },
    {
      src: "https://embed.partner.net/frame?id=9",
      origin: "https://embed.partner.net",
      x: 106, // 100 + 2 border + 4 padding
      y: 208, // 200 + 3 border + 5 padding
      width: 408, // 420 - 12
      height: 294, // 310 - 16
      title: "Partner Frame",
      name: "partner",
      in_viewport: true,
    }
  );
});

test("extract_structured detects PDF viewer hints and get_selection supports Google Docs copy fallback", async () => {
  // PDF hint test
  const pdfVm = createMockDomVm({ url: "https://files.example.com/report.pdf", title: "Report PDF" });
  pdfVm.doc.contentType = "application/pdf";
  pdfVm.loadRuntime();
  const pdfRes = await pdfVm.dispatch({ __agyRuntime: 1, op: "extract_structured", args: { kind: "auto" } });
  assert.equal(pdfRes.ok, true);
  assert.equal(pdfRes.detected_kind, "pdf");
  assert.equal(pdfRes.pdf_detected, true);
  assert.match(pdfRes.pdf_hint, /PDF document detected/);

  // Google Docs safe copy-event fallback test
  const docsVm = createMockDomVm({ url: "https://docs.google.com/document/d/abc123/edit", title: "Spec Doc" });
  const surface = docsVm.doc.createElement("div", {
    attrs: { class: "kix-appview-editor" },
    rect: { left: 0, top: 0, width: 900, height: 700 },
  });
  surface.addEventListener("copy", (ev) => {
    ev.clipboardData.setData("text/plain", "Highlighted paragraph from Google Docs");
  });
  docsVm.doc.body.appendChild(surface);
  docsVm.loadRuntime();

  const docsSel = await docsVm.dispatch({ __agyRuntime: 1, op: "get_selection", args: {} });
  assert.equal(docsSel.ok, true);
  assert.equal(docsSel.isGoogleDocs, true);
  assert.equal(docsSel.text, "Highlighted paragraph from Google Docs");
});
