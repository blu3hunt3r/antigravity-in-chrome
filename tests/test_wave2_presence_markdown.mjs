// Comprehensive Wave 2 tests: page_picker.js, overlay.js presence upgrades,
// cdp.js focus emulation / foreign-iframe stripper / wakeHiddenTab, and markdown.js upgrades.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

import * as pagePicker from "../extension/lib/page_picker.js";
import { updateAgentOverlayInPage } from "../extension/lib/overlay.js";
import { CdpManager } from "../extension/lib/cdp.js";
import { parseMarkdownBlocks, renderMarkdownInto, tokenizeInline } from "../extension/lib/markdown.js";

async function withGlobals(overrides, fn) {
  const saved = new Map();
  for (const [k, v] of Object.entries(overrides)) {
    saved.set(k, Object.getOwnPropertyDescriptor(globalThis, k) || null);
    Object.defineProperty(globalThis, k, { value: v, configurable: true, writable: true, enumerable: true });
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

function makeRichFakeDom({ supportsPopover = true, url = "https://app.example.com/dashboard", title = "Dashboard" } = {}) {
  const winListeners = new Map();
  const docListeners = new Map();
  const dispatchedWinEvents = [];

  class FakeClassList {
    constructor() {
      this._set = new Set();
    }
    _sync(s) {
      this._set = new Set(String(s || "").split(/\s+/).filter(Boolean));
    }
    _str() {
      return [...this._set].join(" ");
    }
    add(...cs) {
      for (const c of cs) this._set.add(c);
    }
    remove(...cs) {
      for (const c of cs) this._set.delete(c);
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
      if (this.parentNode && Array.isArray(this.parentNode.childNodes)) {
        const idx = this.parentNode.childNodes.indexOf(this);
        if (idx >= 0) this.parentNode.childNodes.splice(idx, 1);
      }
      this.parentNode = null;
      this.parentElement = null;
      this.isConnected = false;
    }
  }

  class FakeElement extends FakeNode {
    constructor(tagName) {
      super(1);
      this.tagName = String(tagName || "div").toUpperCase();
      this.childNodes = [];
      this._attrs = new Map();
      this.attributes = [];
      this.classList = new FakeClassList();
      this.style = {
        setProperty(k, v) {
          this[k] = v;
        },
      };
      this.isConnected = false;
      this.offsetHeight = 0;
      this.listeners = new Map();
      this.animations = [];
      this.popoverOpen = false;
      this.showPopoverCalls = 0;
      this.hidePopoverCalls = 0;
      this._closedShadow = null;
      this.shadowRoot = null;
      this.rect = { left: 20, top: 30, width: 120, height: 36 };
      this.href = "";
      this.type = "";
      this.value = "";
      this.checked = false;
      this.disabled = false;
      this.start = 1;
      this.rel = "";
      this.target = "";
      this.id = "";
      this.labels = [];
      this.ownerDocument = null;

      if (supportsPopover) {
        this.showPopover = () => {
          if (!this.isConnected) throw new Error("InvalidStateError: element is not connected");
          this.popoverOpen = true;
          this.showPopoverCalls += 1;
        };
        this.hidePopover = () => {
          this.popoverOpen = false;
          this.hidePopoverCalls += 1;
        };
      }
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
    get firstChild() {
      return this.childNodes[0] || null;
    }
    get lastChild() {
      return this.childNodes[this.childNodes.length - 1] || null;
    }
    get lastElementChild() {
      const ch = this.children;
      return ch[ch.length - 1] || null;
    }
    get nextElementSibling() {
      if (!this.parentNode) return null;
      const sibs = this.parentNode.children;
      const idx = sibs.indexOf(this);
      return idx >= 0 && idx + 1 < sibs.length ? sibs[idx + 1] : null;
    }
    get textContent() {
      return this.childNodes.map((n) => n.textContent).join("");
    }
    set textContent(v) {
      this.childNodes = [];
      const s = String(v ?? "");
      if (s) this.appendChild(new FakeNode(3, s));
    }
    setAttribute(k, v) {
      const val = String(v);
      this._attrs.set(k, val);
      this.attributes = [...this._attrs.entries()].map(([name, value]) => ({ name, value }));
      if (k === "class") this.className = val;
      if (k === "id") this.id = val;
      if (k === "href") this.href = val;
      if (k === "type") this.type = val;
      if (k === "rel") this.rel = val;
    }
    getAttribute(k) {
      if (k === "class") return this.className || null;
      return this._attrs.has(k) ? this._attrs.get(k) : null;
    }
    hasAttribute(k) {
      return this._attrs.has(k);
    }
    removeAttribute(k) {
      this._attrs.delete(k);
      this.attributes = [...this._attrs.entries()].map(([name, value]) => ({ name, value }));
      if (k === "href") this.href = "";
    }
    appendChild(child) {
      if (child.nodeType === 11) {
        for (const c of [...child.childNodes]) this.appendChild(c);
        return child;
      }
      child.remove();
      child.parentNode = this;
      child.parentElement = this;
      child.isConnected = this.isConnected;
      const markConnected = (node, state) => {
        node.isConnected = state;
        for (const sub of node.childNodes || []) markConnected(sub, state);
      };
      markConnected(child, this.isConnected);
      this.childNodes.push(child);
      return child;
    }
    append(...nodes) {
      for (const n of nodes) {
        if (typeof n === "string") this.appendChild(new FakeNode(3, n));
        else if (n) this.appendChild(n);
      }
    }
    replaceChild(next, prev) {
      const idx = this.childNodes.indexOf(prev);
      if (idx < 0) return this.appendChild(next);
      prev.parentNode = null;
      prev.parentElement = null;
      prev.isConnected = false;
      next.remove();
      next.parentNode = this;
      next.parentElement = this;
      next.isConnected = this.isConnected;
      this.childNodes[idx] = next;
      return prev;
    }
    removeChild(child) {
      const idx = this.childNodes.indexOf(child);
      if (idx >= 0) {
        this.childNodes.splice(idx, 1);
        child.parentNode = null;
        child.parentElement = null;
        child.isConnected = false;
      }
      return child;
    }
    attachShadow({ mode }) {
      const sr = new FakeElement("#SHADOW-ROOT");
      sr.mode = mode;
      sr.host = this;
      this._closedShadow = sr;
      if (mode === "open") this.shadowRoot = sr;
      return sr;
    }
    animate(keyframes, options) {
      const rec = {
        keyframes,
        options,
        canceled: false,
        cancel() {
          this.canceled = true;
        },
      };
      this.animations.push(rec);
      return rec;
    }
    getBoundingClientRect() {
      return { ...this.rect };
    }
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, []);
      this.listeners.get(type).push(fn);
    }
    dispatchEvent(ev) {
      for (const fn of this.listeners.get(ev.type) || []) fn(ev);
      return !ev.defaultPrevented;
    }
    click() {
      for (const fn of this.listeners.get("click") || []) {
        fn({ preventDefault() {}, stopPropagation() {}, stopImmediatePropagation() {} });
      }
    }
    querySelectorAll(sel) {
      const out = [];
      const walk = (el) => {
        for (const c of el.children) {
          if (matchesSimpleSelector(c, sel)) out.push(c);
          walk(c);
        }
      };
      walk(this);
      return out;
    }
    querySelector(sel) {
      return this.querySelectorAll(sel)[0] || null;
    }
  }

  function matchesSimpleSelector(el, sel) {
    for (const part of String(sel).split(",").map((s) => s.trim())) {
      if (!part) continue;
      if (part === "*") return true;
      if (part.startsWith("#")) {
        if (el.id === part.slice(1)) return true;
      } else if (part.startsWith(".")) {
        if (el.classList.contains(part.slice(1))) return true;
      } else if (part === 'link[rel*="icon"]') {
        if (el.tagName === "LINK" && String(el.getAttribute("rel") || "").includes("icon")) return true;
      } else if (/^[a-z0-9-]+$/i.test(part)) {
        if (el.tagName === part.toUpperCase()) return true;
      } else if (part.includes("[")) {
        const m = part.match(/^([a-z0-9-]*)\[([^=\]]+)="([^"]*)"\]$/i);
        if (m) {
          const [, tag, attr, val] = m;
          if ((!tag || el.tagName === tag.toUpperCase()) && el.getAttribute(attr) === val) return true;
        }
      }
    }
    return false;
  }

  class FakeFragment extends FakeElement {
    constructor() {
      super("#FRAGMENT");
      this.nodeType = 11;
    }
  }

  const docEl = new FakeElement("html");
  docEl.isConnected = true;
  const head = new FakeElement("head");
  const body = new FakeElement("body");
  docEl.append(head, body);

  let hitTarget = null;
  let activeElement = body;
  let selectionText = "";
  let selectionAnchor = null;

  class MockCustomEvent {
    constructor(type, init = {}) {
      this.type = type;
      this.detail = init.detail;
      this.defaultPrevented = false;
    }
    preventDefault() {
      this.defaultPrevented = true;
    }
  }

  const win = {
    innerWidth: 1280,
    innerHeight: 800,
    devicePixelRatio: 2,
    CustomEvent: MockCustomEvent,
    getComputedStyle: () => ({ opacity: "1", visibility: "visible", display: "block", webkitTextSecurity: "none" }),
    matchMedia: () => ({ matches: false }),
    getSelection: () => ({
      toString: () => selectionText,
      anchorNode: selectionAnchor,
      focusNode: selectionAnchor,
    }),
    addEventListener: (type, fn) => {
      if (!winListeners.has(type)) winListeners.set(type, []);
      winListeners.get(type).push(fn);
    },
    removeEventListener: (type, fn) => {
      const arr = winListeners.get(type);
      if (!arr) return;
      const idx = arr.indexOf(fn);
      if (idx >= 0) arr.splice(idx, 1);
    },
    dispatchEvent: (ev) => {
      dispatchedWinEvents.push(ev);
      for (const fn of [...(winListeners.get(ev.type) || [])]) fn(ev);
      return !ev.defaultPrevented;
    },
    open: function originalWindowOpen() {
      return { opened: true };
    },
  };

  const doc = {
    documentElement: docEl,
    head,
    body,
    title,
    hidden: true,
    visibilityState: "hidden",
    defaultView: win,
    get activeElement() {
      return activeElement;
    },
    set activeElement(v) {
      activeElement = v;
    },
    createElement: (t) => {
      const el = new FakeElement(t);
      el.ownerDocument = doc;
      return el;
    },
    createElementNS: (_ns, t) => {
      const el = new FakeElement(t);
      el.ownerDocument = doc;
      return el;
    },
    createTextNode: (t) => new FakeNode(3, t),
    createDocumentFragment: () => new FakeFragment(),
    elementFromPoint: () => hitTarget,
    querySelectorAll: (sel) => docEl.querySelectorAll(sel),
    querySelector: (sel) => docEl.querySelector(sel),
    getElementById: (id) => docEl.querySelector(`#${id}`),
    addEventListener: (type, fn, opts) => {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push({ fn, once: Boolean(opts && typeof opts === "object" && opts.once) });
    },
    removeEventListener: (type, fn) => {
      const arr = docListeners.get(type);
      if (!arr) return;
      const idx = arr.findIndex((item) => item.fn === fn);
      if (idx >= 0) arr.splice(idx, 1);
    },
    dispatchEvent: (ev) => {
      const list = [...(docListeners.get(ev.type) || [])];
      for (const entry of list) {
        if (entry.once) doc.removeEventListener(ev.type, entry.fn);
        entry.fn(ev);
      }
      return !ev.defaultPrevented;
    },
  };
  docEl.ownerDocument = doc;
  head.ownerDocument = doc;
  body.ownerDocument = doc;
  win.document = doc;

  const parsed = new URL(url);
  const locationObj = { href: parsed.href, hostname: parsed.hostname, pathname: parsed.pathname };

  return {
    win,
    doc,
    docEl,
    head,
    body,
    locationObj,
    dispatchedWinEvents,
    winListeners,
    setHitTarget: (el) => {
      hitTarget = el;
    },
    setSelection: (txt, anchor = null) => {
      selectionText = txt;
      selectionAnchor = anchor;
    },
  };
}

// ---------------------------------------------------------------------------
// 1. Static security hygiene & exact export + self-contained serialization checks
// ---------------------------------------------------------------------------

test("Wave 2 static security: zero innerHTML/outerHTML/insertAdjacentHTML/eval/new Function/instanceof HTMLElement", () => {
  const files = [
    "../extension/lib/page_picker.js",
    "../extension/lib/overlay.js",
    "../extension/lib/cdp.js",
    "../extension/lib/markdown.js",
  ];
  for (const rel of files) {
    const raw = readFileSync(new URL(rel, import.meta.url), "utf8");
    const codeOnly = raw.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
    assert.equal(/\binnerHTML\b/.test(codeOnly), false, `${rel} must not use innerHTML`);
    assert.equal(/\bouterHTML\b/.test(codeOnly), false, `${rel} must not use outerHTML`);
    assert.equal(/\binsertAdjacentHTML\b/.test(codeOnly), false, `${rel} must not use insertAdjacentHTML`);
    assert.equal(/\beval\s*\(/.test(codeOnly), false, `${rel} must not use eval()`);
    assert.equal(/\bnew\s+Function\b/.test(codeOnly), false, `${rel} must not use new Function`);
    assert.equal(/\binstanceof\s+HTMLElement\b/.test(codeOnly), false, `${rel} must not use instanceof HTMLElement`);
  }

  // Exact 4 active exports in page_picker.js (popup/audio keepalive helpers retired in V2W0)
  assert.deepEqual(Object.keys(pagePicker).sort(), [
    "readPageSelectionInPage",
    "startElementPickerInPage",
    "startRegionSelectInPage",
    "updateTabFaviconBadgeInPage",
  ]);

  // Every exported function in page_picker.js must serialize cleanly into a bare VM context
  // (simulating chrome.scripting.executeScript({ target, func })).
  for (const [name, fn] of Object.entries(pagePicker)) {
    const ctx = vm.createContext({
      Symbol,
      WeakSet,
      Set,
      Map,
      Array,
      Number,
      String,
      Boolean,
      Math,
      Promise,
      URL,
      encodeURIComponent,
      setTimeout,
      clearTimeout,
    });
    const compiled = vm.runInContext(`(${fn.toString()})`, ctx);
    assert.equal(typeof compiled, "function", `${name} must serialize cleanly`);
  }
});

// ---------------------------------------------------------------------------
// 2. page_picker.js helpers
// ---------------------------------------------------------------------------

test("page_picker.js: startElementPickerInPage captures clicked element, masks passwords, and cancels on Escape", async () => {
  const dom = makeRichFakeDom({ supportsPopover: true });
  const btn = dom.doc.createElement("button");
  btn.setAttribute("id", "deploy-btn");
  btn.setAttribute("aria-label", "Deploy release");
  btn.textContent = "Deploy Now";
  btn.rect = { left: 100, top: 200, width: 140, height: 40 };
  dom.body.appendChild(btn);

  const pwd = dom.doc.createElement("input");
  pwd.setAttribute("type", "password");
  pwd.setAttribute("name", "account_password");
  pwd.value = "TopSecretPassword!99";
  pwd.rect = { left: 50, top: 80, width: 220, height: 32 };
  dom.body.appendChild(pwd);

  await withGlobals({ window: dom.win, document: dom.doc, location: dom.locationObj }, async () => {
    // 1. Hover & click normal button
    dom.setHitTarget(btn);
    const pickPromise = pagePicker.startElementPickerInPage();
    const host = dom.docEl.children.at(-1);
    assert.equal(host.getAttribute("popover"), "manual");
    assert.equal(host.showPopoverCalls, 1);
    assert.equal(host.shadowRoot, null, "Shadow DOM must be closed");
    assert.equal(globalThis[Symbol.for("agy.own_hosts.v1")].has(host), true);

    dom.win.dispatchEvent({ type: "mousemove", clientX: 150, clientY: 220, target: btn });
    let prevented = false;
    let stopped = false;
    dom.win.dispatchEvent({
      type: "click",
      clientX: 150,
      clientY: 220,
      target: btn,
      preventDefault: () => {
        prevented = true;
      },
      stopImmediatePropagation: () => {
        stopped = true;
      },
    });
    const res = await pickPromise;
    assert.equal(prevented, true);
    assert.equal(stopped, true);
    assert.equal(res.ok, true);
    assert.equal(res.selector, "#deploy-btn");
    assert.equal(res.tagName, "button");
    assert.equal(res.role, "button");
    assert.equal(res.label, "Deploy release");
    assert.equal(res.text, "Deploy Now");
    assert.match(res.htmlPreview, /<button id="deploy-btn"/);
    assert.deepEqual(res.box, {
      x: 100,
      y: 200,
      width: 140,
      height: 40,
      dpr: 2,
      viewportWidth: 1280,
      viewportHeight: 800,
    });
    assert.equal(host.isConnected, false, "overlay host must clean up after click");

    // 2. Secret password input must NEVER leak value
    dom.setHitTarget(pwd);
    const pwdPromise = pagePicker.startElementPickerInPage();
    dom.win.dispatchEvent({
      type: "click",
      clientX: 60,
      clientY: 90,
      target: pwd,
      preventDefault() {},
      stopImmediatePropagation() {},
    });
    const pwdRes = await pwdPromise;
    assert.equal(pwdRes.ok, true);
    assert.equal(pwdRes.tagName, "input");
    assert.equal(pwdRes.text, "", "password value must never be captured");
    assert.equal(pwdRes.htmlPreview.includes("TopSecretPassword!99"), false);
    assert.equal(pwdRes.label.includes("TopSecretPassword!99"), false);

    // 3. Escape cancels cleanly
    const escPromise = pagePicker.startElementPickerInPage();
    dom.win.dispatchEvent({
      type: "keydown",
      key: "Escape",
      preventDefault() {},
      stopImmediatePropagation() {},
    });
    const escRes = await escPromise;
    assert.deepEqual(escRes, { ok: false, canceled: true });
  });
});

test("page_picker.js: startRegionSelectInPage supports drag selection, click fullView, and Escape cancel", async () => {
  const dom = makeRichFakeDom({ supportsPopover: true });

  await withGlobals({ window: dom.win, document: dom.doc, location: dom.locationObj }, async () => {
    // 1. Drag selection
    const dragPromise = pagePicker.startRegionSelectInPage();
    dom.win.dispatchEvent({ type: "mousedown", button: 0, clientX: 40, clientY: 60, preventDefault() {}, stopImmediatePropagation() {} });
    dom.win.dispatchEvent({ type: "mousemove", clientX: 240, clientY: 210, preventDefault() {}, stopImmediatePropagation() {} });
    dom.win.dispatchEvent({ type: "mouseup", clientX: 240, clientY: 210, preventDefault() {}, stopImmediatePropagation() {} });
    const dragRes = await dragPromise;
    assert.equal(dragRes.ok, true);
    assert.equal(dragRes.fullView, false);
    assert.deepEqual(dragRes.box, {
      x: 40,
      y: 60,
      width: 200,
      height: 150,
      dpr: 2,
      viewportWidth: 1280,
      viewportHeight: 800,
    });

    // 2. Click without drag -> fullView = true
    const clickPromise = pagePicker.startRegionSelectInPage();
    dom.win.dispatchEvent({ type: "mousedown", button: 0, clientX: 300, clientY: 300, preventDefault() {}, stopImmediatePropagation() {} });
    dom.win.dispatchEvent({ type: "mouseup", clientX: 302, clientY: 301, preventDefault() {}, stopImmediatePropagation() {} });
    const clickRes = await clickPromise;
    assert.equal(clickRes.ok, true);
    assert.equal(clickRes.fullView, true);
    assert.deepEqual(clickRes.box, {
      x: 0,
      y: 0,
      width: 1280,
      height: 800,
      dpr: 2,
      viewportWidth: 1280,
      viewportHeight: 800,
    });

    // 3. Escape cancels
    const cancelPromise = pagePicker.startRegionSelectInPage();
    dom.win.dispatchEvent({ type: "keydown", key: "Escape", preventDefault() {}, stopImmediatePropagation() {} });
    assert.deepEqual(await cancelPromise, { ok: false, canceled: true });
  });
});

test("page_picker.js: readPageSelectionInPage reads text/input selections, blocks passwords, and recovers Google Docs via copy event", async () => {
  // 1. Standard selection + 24k truncation
  const dom = makeRichFakeDom({ url: "https://example.com/article", title: "Spec" });
  dom.setSelection("a".repeat(25000));
  await withGlobals({ window: dom.win, document: dom.doc, location: dom.locationObj }, () => {
    const r = pagePicker.readPageSelectionInPage();
    assert.equal(r.ok, true);
    assert.equal(r.text.length, 24000);
    assert.equal(r.truncated, true);
    assert.equal(r.isGoogleDocs, false);
    assert.equal(r.url, "https://example.com/article");
    assert.equal(r.title, "Spec");
  });

  // 2. Textarea selection & password exclusion
  dom.setSelection("");
  const ta = dom.doc.createElement("textarea");
  ta.value = "Hello selected world";
  ta.selectionStart = 6;
  ta.selectionEnd = 14;
  dom.doc.activeElement = ta;
  await withGlobals({ window: dom.win, document: dom.doc, location: dom.locationObj }, () => {
    const r = pagePicker.readPageSelectionInPage();
    assert.equal(r.text, "selected");
  });

  const pwd = dom.doc.createElement("input");
  pwd.setAttribute("type", "password");
  pwd.value = "MySecretPass123";
  pwd.selectionStart = 0;
  pwd.selectionEnd = 15;
  dom.doc.activeElement = pwd;
  dom.setSelection("MySecretPass123", pwd);
  await withGlobals({ window: dom.win, document: dom.doc, location: dom.locationObj }, () => {
    const r = pagePicker.readPageSelectionInPage();
    assert.equal(r.text, "", "must never return password selection");
  });

  // 3. Google Docs synthetic ClipboardEvent("copy") recovery
  const gdocs = makeRichFakeDom({ url: "https://docs.google.com/document/d/abc/edit", title: "Roadmap" });
  const kix = gdocs.doc.createElement("div");
  kix.className = "kix-appview-editor";
  gdocs.body.appendChild(kix);
  gdocs.doc.activeElement = kix;
  kix.addEventListener("copy", (ev) => {
    ev.clipboardData.setData("text/plain", "Recovered Google Docs paragraph");
  });
  class MockDataTransfer {
    constructor() {
      this._m = new Map();
    }
    setData(k, v) {
      this._m.set(k, v);
    }
    getData(k) {
      return this._m.get(k) || "";
    }
  }
  class MockClipboardEvent {
    constructor(type, init = {}) {
      this.type = type;
      this.clipboardData = init.clipboardData;
      this.bubbles = Boolean(init.bubbles);
      this.cancelable = Boolean(init.cancelable);
    }
  }

  await withGlobals(
    {
      window: gdocs.win,
      document: gdocs.doc,
      location: gdocs.locationObj,
      DataTransfer: MockDataTransfer,
      ClipboardEvent: MockClipboardEvent,
    },
    () => {
      const r = pagePicker.readPageSelectionInPage();
      assert.equal(r.ok, true);
      assert.equal(r.isGoogleDocs, true);
      assert.equal(r.text, "Recovered Google Docs paragraph");
    }
  );
});

test("page_picker.js: updateTabFaviconBadgeInPage switches modes, restores original, and falls back on CSP violation", async () => {
  const dom = makeRichFakeDom();
  const icon = dom.doc.createElement("link");
  icon.setAttribute("rel", "icon");
  icon.setAttribute("href", "https://app.example.com/favicon.ico");
  dom.head.appendChild(icon);

  await withGlobals({ window: dom.win, document: dom.doc, location: dom.locationObj }, () => {
    try {
      const active = pagePicker.updateTabFaviconBadgeInPage("active");
      assert.equal(active.ok, true);
      assert.match(icon.getAttribute("href"), /^data:image\/svg\+xml,/);
      assert.equal(globalThis[Symbol.for("agy.orig_favicon.v1")].origHref, "https://app.example.com/favicon.ico");

      const deliv = pagePicker.updateTabFaviconBadgeInPage("deliverable");
      assert.equal(deliv.ok, true);
      assert.match(decodeURIComponent(icon.getAttribute("href")), /#22c55e/);

      const handoff = pagePicker.updateTabFaviconBadgeInPage("handoff");
      assert.equal(handoff.ok, true);
      assert.match(decodeURIComponent(icon.getAttribute("href")), /#facc15/);

      const restored = pagePicker.updateTabFaviconBadgeInPage("restore");
      assert.equal(restored.restored, true);
      assert.equal(icon.getAttribute("href"), "https://app.example.com/favicon.ico");
      assert.equal(globalThis[Symbol.for("agy.orig_favicon.v1")], undefined);

      // CSP violation fallback: restores original cleanly and marks cspBlocked
      pagePicker.updateTabFaviconBadgeInPage("active");
      dom.doc.dispatchEvent({
        type: "securitypolicyviolation",
        effectiveDirective: "img-src",
        blockedURI: "data",
      });
      assert.equal(icon.getAttribute("href"), "https://app.example.com/favicon.ico");
      const afterCsp = pagePicker.updateTabFaviconBadgeInPage("deliverable");
      assert.equal(afterCsp.cspBlocked, true);
      assert.equal(icon.getAttribute("href"), "https://app.example.com/favicon.ico");
    } finally {
      pagePicker.updateTabFaviconBadgeInPage("restore");
    }
  });
});

// Popup-guard and audio-keepalive helpers were retired in V2W0 hardening
// (verified by tests/test_v2w0_ext_hardening.mjs).

// ---------------------------------------------------------------------------
// 3. overlay.js Wave 2 presence upgrades
// ---------------------------------------------------------------------------

test("overlay.js: Top Layer popover, CSS attr(data-words) text, opacity screenshot_hide, Fitts glide, no 15s hide, and guardHost SPA tolerance", async () => {
  const dom = makeRichFakeDom({ supportsPopover: true });
  let moCallback = null;
  class MockMO {
    constructor(cb) {
      moCallback = cb;
    }
    observe() {}
    disconnect() {}
  }

  await withGlobals(
    {
      document: dom.doc,
      window: dom.win,
      MutationObserver: MockMO,
      getComputedStyle: dom.win.getComputedStyle,
    },
    () => {
      const STATE_KEY = Symbol.for("agy.overlay_state.v1");
      try {
        // 1. Mounts in Top Layer with popover="manual" + showPopover()
        const init = updateAgentOverlayInPage({ action: "move", x: 100, y: 100, statusText: "Scanning page" });
        assert.equal(init.ok, true);
        const st = globalThis[STATE_KEY];
        assert.equal(st.topLayer, true);
        assert.equal(st.host.getAttribute("popover"), "manual");
        assert.equal(st.host.showPopoverCalls, 1);

        // 2. Zero Shadow DOM text nodes (invisible to window.find()) — text lives in data-words
        assert.equal(st.hudText.textContent, "");
        assert.equal(st.hudText.getAttribute("data-words"), "Scanning page");
        assert.equal(st.badge.textContent, "");
        assert.equal(st.badge.getAttribute("data-words"), "Antigravity");
        assert.equal(st.stopBtn.textContent, "");
        assert.equal(st.stopBtn.getAttribute("data-words"), "Stop");
        assert.equal(st.idleTimer, null, "must NOT auto-hide Stop button after 15s");

        // 3. screenshot_hide in Top Layer uses opacity:0 + animation-play-state:paused WITHOUT display:none
        updateAgentOverlayInPage({ action: "screenshot_hide" });
        assert.match(st.expectedStyle, /opacity:0 !important/);
        assert.match(st.expectedStyle, /animation-play-state:paused !important/);
        assert.match(st.expectedStyle, /display:block !important/, "Top Layer popover must not be torn down with display:none");
        assert.equal(st.expectedStyle.includes("display:none"), false);

        updateAgentOverlayInPage({ action: "screenshot_show" });
        assert.match(st.expectedStyle, /opacity:1 !important/);
        assert.match(st.expectedStyle, /animation-play-state:running !important/);

        // 4. Fitts's-Law glide duration + curved WAAPI arc + highlight data-words
        updateAgentOverlayInPage({
          action: "click",
          x: 900,
          y: 600,
          box: { left: 860, top: 580, width: 80, height: 40 },
          label: "Submit button",
        });
        const dist = Math.hypot(900 - 100, 600 - 100);
        const expectedMs = Math.round(Math.max(140, Math.min(380, 80 + 70 * Math.log2(dist / 24 + 1))));
        assert.equal(st.lastGlideMs, expectedMs);
        assert.match(st.cursorWrap.style.transition, new RegExp(`transform ${expectedMs}ms`));
        assert.equal(st.cursorWrap.animations.length, 1);
        assert.equal(st.cursorWrap.animations[0].keyframes.length, 3, "curved arc should have 3 keyframes");
        assert.equal(st.highlightTag.textContent, "");
        assert.equal(st.highlightTag.getAttribute("data-words"), "Submit button");

        // 5. guardHost does NOT burn repair budget on unrelated SPA portal mounts on <html>
        const portal = dom.doc.createElement("div");
        dom.docEl.appendChild(portal);
        assert.equal(st.host.nextElementSibling, portal);
        moCallback();
        assert.equal(st.tamperCount, 0, "SPA portal sibling mount must NOT count as tamper");
        assert.equal(st.repairTimes.length, 0);

        // 6. Disconnecting host DOES trigger repair + re-calls showPopover()
        st.host.remove();
        assert.equal(st.host.isConnected, false);
        moCallback();
        assert.equal(st.host.isConnected, true);
        assert.equal(st.tamperCount, 1);
        assert.equal(st.host.showPopoverCalls, 2);
      } finally {
        const st = globalThis[STATE_KEY];
        updateAgentOverlayInPage({ action: "hide" });
        if (st) assert.equal(st.host.hidePopoverCalls, 1);
      }
    }
  );
});

// ---------------------------------------------------------------------------
// 4. cdp.js Wave 2 ergonomics
// ---------------------------------------------------------------------------

test("cdp.js: setFocusEmulation auto-mutes background tabs and restores on disable or detach", async () => {
  const tabUpdates = [];
  const sent = [];
  const tabsState = new Map([
    [10, { id: 10, active: false, mutedInfo: { muted: false } }],
    [11, { id: 11, active: false, mutedInfo: { muted: true } }], // already user-muted
    [12, { id: 12, active: true, mutedInfo: { muted: false } }], // foreground tab
  ]);

  const chromeMock = {
    runtime: { id: "own-ext" },
    debugger: {
      onEvent: { addListener: () => {} },
      onDetach: { addListener: () => {} },
      attach: async () => {},
      detach: async () => {},
      sendCommand: async (target, method, params) => {
        sent.push({ target, method, params });
        return {};
      },
    },
    tabs: {
      onRemoved: { addListener: () => {} },
      get: async (id) => ({ ...tabsState.get(id) }),
      update: async (id, patch) => {
        tabUpdates.push({ id, patch });
        const cur = tabsState.get(id);
        if (cur && "muted" in patch) cur.mutedInfo = { muted: patch.muted };
        return cur;
      },
    },
  };

  await withGlobals({ chrome: chromeMock }, async () => {
    const cdp = new CdpManager();
    cdp.attachedTabs.add(10);
    cdp.attachedTabs.add(11);
    cdp.attachedTabs.add(12);

    // Unmuted background tab 10 -> preemptively muted
    const r1 = await cdp.setFocusEmulation(10, true);
    assert.equal(r1.autoMuted, true);
    assert.equal(cdp.autoMutedTabs.has(10), true);
    assert.deepEqual(tabUpdates, [{ id: 10, patch: { muted: true } }]);
    assert.ok(sent.some((s) => s.method === "Emulation.setFocusEmulationEnabled" && s.params.enabled === true));

    // Disable -> cleanly unmutes tab 10
    const r1Off = await cdp.setFocusEmulation(10, false);
    assert.equal(r1Off.unmuted, true);
    assert.equal(cdp.autoMutedTabs.has(10), false);
    assert.deepEqual(tabUpdates.at(-1), { id: 10, patch: { muted: false } });

    // Re-enable then detach(10) -> detach also cleanly unmutes tab 10!
    await cdp.setFocusEmulation(10, true);
    assert.equal(cdp.autoMutedTabs.has(10), true);
    await cdp.detach(10);
    assert.equal(cdp.autoMutedTabs.has(10), false);
    assert.deepEqual(tabUpdates.at(-1), { id: 10, patch: { muted: false } });

    // Already-muted background tab 11 and active tab 12 -> never touched in tabUpdates
    const countBefore = tabUpdates.length;
    await cdp.setFocusEmulation(11, true);
    await cdp.setFocusEmulation(11, false);
    await cdp.setFocusEmulation(12, true);
    await cdp.setFocusEmulation(12, false);
    assert.equal(tabUpdates.length, countBefore);
  });
});

test("cdp.js: ensureAttached strips foreign chrome-extension:// iframes (excluding own id) and retries once; wakeHiddenTab sends 1%-JPEG screenshot", async () => {
  const dom = makeRichFakeDom();
  const foreignIframe = dom.doc.createElement("iframe");
  foreignIframe.setAttribute("src", "chrome-extension://foreignext999/overlay.html");
  const ownIframe = dom.doc.createElement("iframe");
  ownIframe.setAttribute("src", "chrome-extension://ownext123/sidepanel.html");
  const shadowHost = dom.doc.createElement("div");
  const openSr = shadowHost.attachShadow({ mode: "open" });
  const shadowForeignIframe = dom.doc.createElement("iframe");
  shadowForeignIframe.setAttribute("src", "chrome-extension://anotherext777/widget.html");
  openSr.appendChild(shadowForeignIframe);
  dom.body.append(foreignIframe, ownIframe, shadowHost);

  let attachAttempts = 0;
  const commands = [];
  const chromeMock = {
    runtime: { id: "ownext123" },
    debugger: {
      onEvent: { addListener: () => {} },
      onDetach: { addListener: () => {} },
      attach: async ({ tabId }) => {
        attachAttempts += 1;
        if (tabId === 21 && attachAttempts === 1) {
          throw new Error("Cannot access a chrome-extension://foreignext999/overlay.html URL of different extension");
        }
        if (tabId === 22) {
          throw new Error("Cannot attach to a chrome:// URL");
        }
      },
      detach: async () => {},
      sendCommand: async (_target, method, params) => {
        commands.push({ method, params });
        if (method === "Page.getFrameTree") return { frameTree: { frame: { id: "main-1" } } };
        if (method === "Page.captureScreenshot") return { data: "base64jpeg" };
        return {};
      },
    },
    scripting: {
      executeScript: async ({ func, args }) => {
        const res = await withGlobals({ document: dom.doc }, () => func(...(args || [])));
        return [{ result: res }];
      },
    },
    tabs: { onRemoved: { addListener: () => {} } },
  };

  await withGlobals({ chrome: chromeMock }, async () => {
    const cdp = new CdpManager();
    const fresh = await cdp.ensureAttached(21);
    assert.equal(fresh, true);
    assert.equal(attachAttempts, 2, "should retry attach exactly once after stripping foreign iframes");
    assert.equal(foreignIframe.isConnected, false, "foreign top-level iframe must be removed");
    assert.equal(shadowForeignIframe.parentNode, null, "foreign open-shadow iframe must be removed");
    assert.equal(ownIframe.isConnected, true, "our own extension iframe must NOT be removed");

    // Non-extension error (chrome://) must NOT retry
    const prevAttempts = attachAttempts;
    await assert.rejects(cdp.ensureAttached(22), /chrome:\/\//);
    assert.equal(attachAttempts, prevAttempts + 1);

    // wakeHiddenTab sends throwaway quality:1 JPEG screenshot
    commands.length = 0;
    const wakeRes = await cdp.wakeHiddenTab(21);
    assert.equal(wakeRes.ok, true);
    assert.deepEqual(commands, [
      { method: "Page.captureScreenshot", params: { format: "jpeg", quality: 1, fromSurface: true } },
    ]);
  });
});

// ---------------------------------------------------------------------------
// 5. markdown.js Wave 2 upgrades + strict O(n) ReDoS checks
// ---------------------------------------------------------------------------

test("markdown.js: nested ul/ol lists (preserving ol start), GFM task lists, table alignment + Copy CSV", async () => {
  const dom = makeRichFakeDom();
  let copiedText = "";
  const mockNav = {
    clipboard: {
      writeText: async (txt) => {
        copiedText = txt;
      },
    },
  };

  await withGlobals({ document: dom.doc, window: dom.win, navigator: mockNav }, async () => {
    const container = dom.doc.createElement("div");
    const md = [
      "- Parent bullet",
      "  3. Nested ordered start 3",
      "  4. Nested ordered 4",
      "    - Deep grandchild",
      "- [x] Shipped feature",
      "- [ ] Pending task with **bold**",
      "",
      "| Name | Score | Notes |",
      "| :--- | :---: | ---: |",
      '| Alice | 98 | "A, B" |',
      "| Bob | 87 | OK |",
    ].join("\n");

    const blocks = parseMarkdownBlocks(md);
    assert.deepEqual(
      blocks.map((b) => b.type),
      ["ul", "table"]
    );
    assert.deepEqual(blocks[1].alignments, ["left", "center", "right"]);

    renderMarkdownInto(container, md);

    // Nested lists preserve <ol start="3">
    const nestedOls = container.querySelectorAll("ol");
    assert.equal(nestedOls.length, 1);
    assert.equal(nestedOls[0].start, 3);
    const nestedUls = container.querySelectorAll("ul");
    assert.equal(nestedUls.length, 2, "root ul + grandchild ul");

    // GFM task list items
    const taskItems = container.querySelectorAll(".md-task-item");
    assert.equal(taskItems.length, 2);
    const checkboxes = container.querySelectorAll("input");
    assert.equal(checkboxes.length, 2);
    assert.equal(checkboxes[0].type, "checkbox");
    assert.equal(checkboxes[0].disabled, true);
    assert.equal(checkboxes[0].checked, true);
    assert.equal(checkboxes[1].checked, false);
    assert.equal(taskItems[1].querySelectorAll("strong").length, 1);

    // Table alignment
    const ths = container.querySelectorAll("th");
    assert.deepEqual(
      ths.map((el) => el.style.textAlign),
      ["left", "center", "right"]
    );
    const tds = container.querySelectorAll("td");
    assert.deepEqual(
      tds.slice(0, 3).map((el) => el.style.textAlign),
      ["left", "center", "right"]
    );

    // Copy CSV button inside .md-table-wrap
    const csvBtn = container.querySelector(".md-table-copy");
    assert.ok(csvBtn, "Copy CSV button must render inside .md-table-wrap");
    csvBtn.click();
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(copiedText, 'Name,Score,Notes\nAlice,98,"""A, B"""\nBob,87,OK');
  });
});

test("markdown.js: bare URL autolinks, clean image references, bracketed link labels, multi-line emphasis, and 15k ReDoS safety", async () => {
  const dom = makeRichFakeDom();

  await withGlobals({ document: dom.doc, window: dom.win }, () => {
    // 1. Bare URL autolinking (trailing punct stripped, balanced parens kept, code span untouched)
    const bareTokens = tokenizeInline(
      "Visit https://example.com/docs. Also (see https://en.wikipedia.org/wiki/Python_(programming_language)), and `https://code.example.com`."
    );
    const bareLinks = bareTokens.filter((t) => t.type === "link");
    assert.deepEqual(
      bareLinks.map((l) => l.href),
      ["https://example.com/docs", "https://en.wikipedia.org/wiki/Python_(programming_language)"]
    );
    assert.equal(bareTokens.some((t) => t.type === "code" && t.text === "https://code.example.com"), true);

    // 2. Clean Markdown image references: NO stray `!`, NO <img> tags, safe badge link
    const imgContainer = dom.doc.createElement("div");
    renderMarkdownInto(
      imgContainer,
      "See ![Architecture](https://example.com/arch.png) and ![Evil](javascript:alert(1)) plus ![Pixel](data:image/png;base64,AA)."
    );
    assert.equal(imgContainer.querySelectorAll("img").length, 0, "must NEVER emit remote <img> tags");
    assert.equal(imgContainer.textContent.includes("!["), false, "must NOT emit stray ! before image ref");
    const imgLinks = imgContainer.querySelectorAll("a");
    assert.equal(imgLinks.length, 1);
    assert.equal(imgLinks[0].href, "https://example.com/arch.png");
    assert.equal(imgLinks[0].textContent, "[Image: Architecture]");
    assert.equal(imgContainer.textContent.includes("[Image: Evil]"), true);

    // 3. Bracketed link labels
    const brTokens = tokenizeInline("Merge [Fix [123]](https://example.com/pr/123) now");
    const brLink = brTokens.find((t) => t.type === "link");
    assert.ok(brLink);
    assert.equal(brLink.text, "Fix [123]");
    assert.equal(brLink.href, "https://example.com/pr/123");

    // 4. Multi-line bold & italic emphasis within the same paragraph
    const mlContainer = dom.doc.createElement("div");
    renderMarkdownInto(mlContainer, "Start **bold across\ntwo lines** and *italic\nhere* end.");
    const strongs = mlContainer.querySelectorAll("strong");
    const ems = mlContainer.querySelectorAll("em");
    assert.equal(strongs.length, 1);
    assert.equal(strongs[0].querySelectorAll("br").length, 1);
    assert.equal(ems.length, 1);
    assert.equal(ems[0].querySelectorAll("br").length, 1);

    // 5. 15k adversarial ReDoS stress checks across all new inline paths
    const adversarial = [
      "[a](".repeat(15000) + "](",
      "[".repeat(7500) + "]".repeat(7500),
      "![[".repeat(15000),
      "https://".repeat(15000),
      "*word\n".repeat(15000),
      "[`".repeat(15000),
    ];
    for (const sample of adversarial) {
      const t0 = performance.now();
      tokenizeInline(sample);
      const elapsed = performance.now() - t0;
      assert.ok(elapsed < 500, `Adversarial input took ${elapsed.toFixed(1)}ms (expected O(n) < 500ms)`);
    }
  });
});
