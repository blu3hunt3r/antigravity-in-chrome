import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

import {
  buildPageSnapshotInPage,
  extractReadablePageTextInPage,
  renderSomOverlayInPage,
  resolveAndHighlightRefInPage,
} from "../extension/lib/snapshot.js";
import { findTextInPage } from "../extension/lib/tools/page_scripts.js";

const ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const RUNTIME_SRC = readFileSync(resolve(ROOT, "extension/dist/content_runtime.js"), "utf8");

function makeRect(x = 0, y = 0, width = 100, height = 30) {
  return {
    x,
    y,
    left: x,
    top: y,
    right: x + width,
    bottom: y + height,
    width,
    height,
    toJSON() {
      return { x, y, left: x, top: y, right: x + width, bottom: y + height, width, height };
    },
  };
}

function makeDom({
  url = "https://example.com/",
  title = "Test",
  contentType = "text/html",
  bodyTag = "BODY",
  colorSchemeMeta = "",
  rootColorScheme = "",
  darkMedia = false,
  width = 1280,
  height = 800,
} = {}) {
  const closedShadowMap = new WeakMap();
  const stylesByEl = new WeakMap();
  const rectsByEl = new WeakMap();

  class MockNode {
    constructor(nodeType, ownerDocument) {
      this.nodeType = nodeType;
      this.ownerDocument = ownerDocument;
      this.parentNode = null;
      this.parentElement = null;
      this.childNodes = [];
    }
    get isConnected() {
      let cur = this;
      while (cur) {
        if (cur === this.ownerDocument || cur === this.ownerDocument?.documentElement) return true;
        cur = cur.nodeType === 11 && cur.host ? cur.host : cur.parentNode;
      }
      return false;
    }
    getRootNode() {
      let cur = this;
      while (cur && cur.parentNode) cur = cur.parentNode;
      return cur || this.ownerDocument;
    }
  }

  class MockText extends MockNode {
    constructor(text, ownerDocument) {
      super(3, ownerDocument);
      this._text = String(text);
    }
    get textContent() {
      return this._text;
    }
    set textContent(v) {
      this._text = String(v);
    }
  }

  function matchesSimple(el, sel) {
    const s = String(sel || "").trim();
    if (!s) return false;
    if (s === "*") return true;
    if (s.includes(",")) {
      return s.split(",").some((part) => matchesSimple(el, part));
    }
    if (s === 'meta[name="color-scheme"]') {
      return el.tagName === "META" && String(el.getAttribute("name") || "").toLowerCase() === "color-scheme";
    }
    if (s === 'a[href]') return el.tagName === "A" && el.hasAttribute("href");
    if (s === 'input:not([type="hidden"])') {
      return el.tagName === "INPUT" && String(el.getAttribute("type") || "text").toLowerCase() !== "hidden";
    }
    if (s === '[contenteditable="true"]') return el.getAttribute("contenteditable") === "true";
    if (s === '[tabindex]:not([tabindex="-1"])') {
      return el.hasAttribute("tabindex") && el.getAttribute("tabindex") !== "-1";
    }
    const roleM = /^\[role="([^"]+)"\]$/.exec(s);
    if (roleM) return el.getAttribute("role") === roleM[1];
    if (s.startsWith("#")) return el.id === s.slice(1);
    return el.tagName === s.toUpperCase();
  }

  class MockElement extends MockNode {
    constructor(tagName, ownerDocument, attrs = {}) {
      super(1, ownerDocument);
      this.tagName = String(tagName).toUpperCase();
      this.namespaceURI = "http://www.w3.org/1999/xhtml";
      this._attrs = new Map();
      this.style = {
        cssText: "",
        left: "",
        top: "",
        width: "",
        height: "",
        borderColor: "",
        background: "",
      };
      this.value = "";
      this.checked = false;
      this.disabled = false;
      this.options = [];
      this.scrollLeft = 0;
      this.scrollTop = 0;
      this.scrollWidth = width;
      this.scrollHeight = height;
      this.offsetWidth = 100;
      this.offsetHeight = 30;
      this.contentDocument = null;
      this.contentWindow = null;
      for (const [k, v] of Object.entries(attrs)) this.setAttribute(k, v);
      stylesByEl.set(this, {
        display: "block",
        visibility: "visible",
        opacity: "1",
        color: "rgb(17, 17, 17)",
        backgroundColor: "rgba(0, 0, 0, 0)",
        backgroundImage: "none",
        fontSize: "14px",
        textIndent: "0px",
        overflow: "visible",
        overflowX: "visible",
        overflowY: "visible",
        clip: "auto",
        clipPath: "none",
        filter: "none",
        backdropFilter: "none",
        cursor: "auto",
        pointerEvents: "auto",
        borderLeftWidth: "0px",
        borderTopWidth: "0px",
        borderRightWidth: "0px",
        borderBottomWidth: "0px",
        paddingLeft: "0px",
        paddingTop: "0px",
        paddingRight: "0px",
        paddingBottom: "0px",
        colorScheme: "",
      });
      rectsByEl.set(this, makeRect(10, 10, 100, 30));
    }
    get id() {
      return this.getAttribute("id") || "";
    }
    set id(v) {
      this.setAttribute("id", v);
    }
    get src() {
      return this.getAttribute("src") || "";
    }
    get href() {
      return this.getAttribute("href") || "";
    }
    get children() {
      return this.childNodes.filter((n) => n.nodeType === 1);
    }
    get isContentEditable() {
      return this.getAttribute("contenteditable") === "true";
    }
    getAttribute(k) {
      return this._attrs.has(String(k).toLowerCase()) ? this._attrs.get(String(k).toLowerCase()) : null;
    }
    hasAttribute(k) {
      return this._attrs.has(String(k).toLowerCase());
    }
    setAttribute(k, v) {
      const key = String(k).toLowerCase();
      this._attrs.set(key, String(v));
      if (key === "value") this.value = String(v);
    }
    appendChild(ch) {
      ch.parentNode = this;
      ch.parentElement = this.nodeType === 1 ? this : null;
      this.childNodes.push(ch);
      return ch;
    }
    append(...nodes) {
      for (const n of nodes) this.appendChild(n);
    }
    get textContent() {
      return this.childNodes.map((n) => n.textContent || "").join("");
    }
    set textContent(v) {
      this.childNodes = [];
      if (v) this.appendChild(new MockText(v, this.ownerDocument));
    }
    get innerText() {
      return this.textContent;
    }
    getBoundingClientRect() {
      return rectsByEl.get(this) || makeRect(10, 10, 100, 30);
    }
    setRect(x, y, w, h) {
      rectsByEl.set(this, makeRect(x, y, w, h));
      this.offsetWidth = w;
      this.offsetHeight = h;
    }
    setStyle(patch) {
      Object.assign(stylesByEl.get(this), patch);
    }
    getStyle() {
      return stylesByEl.get(this);
    }
    attachShadow({ mode }) {
      const sr = {
        nodeType: 11,
        mode,
        host: this,
        childNodes: [],
        children: [],
        appendChild(n) {
          n.parentNode = sr;
          n.parentElement = null;
          sr.childNodes.push(n);
          if (n.nodeType === 1) sr.children.push(n);
          return n;
        },
        append(...ns) {
          for (const n of ns) sr.appendChild(n);
        },
        querySelectorAll(sel) {
          const out = [];
          const rec = (n) => {
            if (n.nodeType === 1 && matchesSimple(n, sel)) out.push(n);
            for (const ch of n.childNodes || []) rec(ch);
          };
          for (const ch of sr.childNodes) rec(ch);
          return out;
        },
      };
      closedShadowMap.set(this, sr);
      if (mode === "open") this.shadowRoot = sr;
      return sr;
    }
    querySelector(sel) {
      return this.querySelectorAll(sel)[0] || null;
    }
    querySelectorAll(sel) {
      const out = [];
      const rec = (n) => {
        for (const ch of n.childNodes || []) {
          if (ch.nodeType === 1) {
            if (matchesSimple(ch, sel)) out.push(ch);
            rec(ch);
          }
        }
      };
      rec(this);
      return out;
    }
    closest(sel) {
      let cur = this;
      while (cur && cur.nodeType === 1) {
        if (matchesSimple(cur, sel)) return cur;
        cur = cur.parentElement;
      }
      return null;
    }
    contains(other) {
      let cur = other;
      while (cur) {
        if (cur === this) return true;
        cur = cur.parentNode;
      }
      return false;
    }
    checkVisibility() {
      const st = stylesByEl.get(this);
      return st.display !== "none" && st.visibility !== "hidden" && Number(st.opacity) >= 0.05;
    }
    scrollIntoView() {}
  }

  let parsed = new URL(url);
  const location = {
    get href() { return parsed.href; },
    set href(v) { parsed = new URL(v); },
    get origin() { return parsed.origin; },
    get pathname() { return parsed.pathname; },
    get search() { return parsed.search; },
    get hash() { return parsed.hash; },
  };

  const doc = {
    nodeType: 9,
    title,
    contentType,
    location,
    get baseURI() { return parsed.href; },
    activeElement: null,
    createElement(tag, attrs = {}) { return new MockElement(tag, doc, attrs); },
    createTextNode(txt) { return new MockText(txt, doc); },
    createRange() {
      let target = null;
      return {
        selectNodeContents(n) { target = n; },
        getBoundingClientRect() {
          if (!target) return makeRect(0, 0, 0, 0);
          const p = target.parentElement;
          return p ? p.getBoundingClientRect() : makeRect(10, 10, 80, 16);
        },
      };
    },
    getElementById(id) {
      return doc.documentElement.querySelector(`#${id}`);
    },
    querySelector(sel) {
      return doc.documentElement.querySelector(sel);
    },
    querySelectorAll(sel) {
      return doc.documentElement.querySelectorAll(sel);
    },
    elementsFromPoint() {
      return [];
    },
  };

  const html = new MockElement("HTML", doc);
  const head = new MockElement("HEAD", doc);
  const body = new MockElement(bodyTag, doc);
  html.setRect(0, 0, width, height);
  body.setRect(0, 0, width, height);
  if (rootColorScheme) html.setStyle({ colorScheme: rootColorScheme });
  if (colorSchemeMeta) {
    head.appendChild(new MockElement("META", doc, { name: "color-scheme", content: colorSchemeMeta }));
  }
  html.appendChild(head);
  html.appendChild(body);
  doc.documentElement = html;
  doc.head = head;
  doc.body = body;
  doc.scrollingElement = html;
  doc.activeElement = body;

  const win = {
    document: doc,
    location,
    innerWidth: width,
    innerHeight: height,
    scrollX: 0,
    scrollY: 0,
    devicePixelRatio: 1,
    getComputedStyle(el) {
      return stylesByEl.get(el) || {
        display: "block",
        visibility: "visible",
        opacity: "1",
        color: "rgb(17, 17, 17)",
        backgroundColor: "rgba(0, 0, 0, 0)",
        backgroundImage: "none",
        fontSize: "14px",
        textIndent: "0px",
        overflow: "visible",
        overflowX: "visible",
        overflowY: "visible",
        clip: "auto",
        clipPath: "none",
        filter: "none",
        backdropFilter: "none",
        colorScheme: "",
      };
    },
    matchMedia(q) {
      return { matches: darkMedia && /dark/i.test(q) };
    },
  };
  win.window = win;
  win.self = win;
  win.top = win;
  doc.defaultView = win;

  const chrome = {
    dom: {
      openOrClosedShadowRoot(el) {
        return closedShadowMap.get(el) || null;
      },
    },
    runtime: {
      id: "ext-test-id",
      onMessage: { addListener() {} },
    },
  };

  return { doc, win, html, head, body, location, chrome, MockElement, MockText, closedShadowMap };
}

function loadRuntime(env) {
  const ctx = vm.createContext({
    window: env.win,
    document: env.doc,
    location: env.location,
    chrome: env.chrome,
    URL,
    WeakRef,
    WeakMap,
    WeakSet,
    Map,
    Set,
    Array,
    Object,
    String,
    Number,
    Boolean,
    RegExp,
    Math,
    JSON,
    Date,
    Symbol,
    performance: { now: () => Date.now() },
    console,
  });
  ctx.globalThis = ctx;
  ctx.self = env.win;
  ctx.top = env.win;
  vm.runInContext(RUNTIME_SRC, ctx);
  const dispatch = vm.runInContext('globalThis[Symbol.for("agy.content_runtime_dispatch.v2")]', ctx);
  return { ctx, dispatch };
}

function withGlobals(env, fn) {
  const keys = ["window", "document", "location", "chrome", "getComputedStyle"];
  const prev = {};
  for (const k of keys) prev[k] = Object.getOwnPropertyDescriptor(globalThis, k);
  const prevV2 = globalThis[Symbol.for("agy.ref_map.v2")];
  const prevLegacy = globalThis.__agyRefMap;
  const prevLast = globalThis.__agyLastSnap;
  const prevSom = globalThis[Symbol.for("agy.som_host.v1")];
  const prevOwn = globalThis[Symbol.for("agy.own_hosts.v1")];

  Object.defineProperty(globalThis, "window", { value: env.win, configurable: true, writable: true });
  Object.defineProperty(globalThis, "document", { value: env.doc, configurable: true, writable: true });
  Object.defineProperty(globalThis, "location", { value: env.location, configurable: true, writable: true });
  Object.defineProperty(globalThis, "chrome", { value: env.chrome, configurable: true, writable: true });
  Object.defineProperty(globalThis, "getComputedStyle", { value: env.win.getComputedStyle, configurable: true, writable: true });

  try {
    return fn();
  } finally {
    for (const k of keys) {
      if (prev[k]) Object.defineProperty(globalThis, k, prev[k]);
      else delete globalThis[k];
    }
    if (prevV2 === undefined) delete globalThis[Symbol.for("agy.ref_map.v2")];
    else globalThis[Symbol.for("agy.ref_map.v2")] = prevV2;
    if (prevLegacy === undefined) delete globalThis.__agyRefMap;
    else globalThis.__agyRefMap = prevLegacy;
    if (prevLast === undefined) delete globalThis.__agyLastSnap;
    else globalThis.__agyLastSnap = prevLast;
    if (prevSom === undefined) delete globalThis[Symbol.for("agy.som_host.v1")];
    else globalThis[Symbol.for("agy.som_host.v1")] = prevSom;
    if (prevOwn === undefined) delete globalThis[Symbol.for("agy.own_hosts.v1")];
    else globalThis[Symbol.for("agy.own_hosts.v1")] = prevOwn;
  }
}

test("P1-2: renderSomOverlayInPage populates v2 top-level fields and sorts ref_legend numerically", () => {
  const somSrc = String(renderSomOverlayInPage);
  assert.equal(/\blegend\s*,/.test(somSrc), false);

  // (a) Auto-scan mints v2 entries with top-level tag/role/name/label/hiddenLabel
  const envAuto = makeDom({ url: "https://example.com/som-auto" });
  const goBtn = envAuto.doc.createElement("BUTTON");
  goBtn.textContent = "Go";
  goBtn.setRect(20, 20, 80, 30);
  envAuto.body.appendChild(goBtn);
  withGlobals(envAuto, () => {
    const v2 = new Map();
    globalThis[Symbol.for("agy.ref_map.v2")] = v2;
    const out = renderSomOverlayInPage({ action: "show", maxTags: 20 });
    assert.equal(out.ok, true);
    const autoEntry = v2.get("ref_f0_1");
    assert.ok(autoEntry, "auto-scanned element should mint ref_f0_1");
    assert.equal(autoEntry.tag, "BUTTON");
    assert.equal(autoEntry.role, "button");
    assert.equal(autoEntry.name, "Go");
    assert.equal(autoEntry.label, "Go");
    assert.equal(autoEntry.hiddenLabel, "");
  });

  // (b) Pre-populated map sorts ref_legend numerically (1, 2, 10)
  const env = makeDom({ url: "https://example.com/som" });
  withGlobals(env, () => {
    const v2 = new Map();
    globalThis[Symbol.for("agy.ref_map.v2")] = v2;
    const b10 = env.doc.createElement("BUTTON");
    b10.textContent = "Ten";
    b10.setRect(20, 80, 80, 30);
    const b2 = env.doc.createElement("BUTTON");
    b2.textContent = "Two";
    b2.setRect(20, 140, 120, 30);
    const b1 = env.doc.createElement("BUTTON");
    b1.textContent = "One";
    b1.setRect(20, 200, 180, 30);
    env.body.append(b10, b2, b1);

    v2.set("ref_f0_10", {
      refId: "ref_f0_10", framePrefix: "f0", url: env.location.href, pathname: "/som",
      weakRef: new WeakRef(b10), frameChain: [], tag: "BUTTON", role: "button", name: "Ten", label: "Ten",
      hiddenLabel: "", fingerprint: "BUTTON:button:Ten", meta: { role: "button", name: "Ten" },
    });
    v2.set("ref_f0_2", {
      refId: "ref_f0_2", framePrefix: "f0", url: env.location.href, pathname: "/som",
      weakRef: new WeakRef(b2), frameChain: [], tag: "BUTTON", role: "button", name: "Two", label: "Two",
      hiddenLabel: "", fingerprint: "BUTTON:button:Two", meta: { role: "button", name: "Two" },
    });
    v2.set("ref_f0_1", {
      refId: "ref_f0_1", framePrefix: "f0", url: env.location.href, pathname: "/som",
      weakRef: new WeakRef(b1), frameChain: [], tag: "BUTTON", role: "button", name: "One", label: "One",
      hiddenLabel: "", fingerprint: "BUTTON:button:One", meta: { role: "button", name: "One" },
    });

    const out = renderSomOverlayInPage({ action: "show", maxTags: 20 });
    assert.equal(out.ok, true);
    const order = out.ref_legend.split("\n").map((l) => /^\[(\d+)=/.exec(l)?.[1]);
    assert.deepEqual(order, ["1", "2", "10"]);
  });
});

test("P2-1: compactHref avoids literal 'null' origin prefix for non-http protocols", async () => {
  const env = makeDom({ url: "https://example.com/links" });
  const jsLink = env.doc.createElement("A", { href: "javascript:void(0)" });
  jsLink.textContent = "JS Action";
  jsLink.setRect(10, 10, 100, 24);
  const mailLink = env.doc.createElement("A", { href: "mailto:help@example.com?subject=secret" });
  mailLink.textContent = "Email";
  mailLink.setRect(10, 50, 100, 24);
  const telLink = env.doc.createElement("A", { href: "tel:+15551234567" });
  telLink.textContent = "Call";
  telLink.setRect(10, 90, 100, 24);
  const dataLink = env.doc.createElement("A", { href: "data:text/plain,hello" });
  dataLink.textContent = "Data";
  dataLink.setRect(10, 130, 100, 24);
  env.body.append(jsLink, mailLink, telLink, dataLink);

  const { dispatch } = loadRuntime(env);
  const tsRes = await dispatch({
    __agyRuntime: 1,
    op: "read_page",
    args: { interactive_only: true },
    framePrefix: "f0",
  });
  assert.equal(tsRes.ok, true);
  assert.doesNotMatch(tsRes.snapshot, /href="null/);
  assert.match(tsRes.snapshot, /href="javascript:void\(0\)"/);
  assert.match(tsRes.snapshot, /href="mailto:help@example\.com"/);
  assert.match(tsRes.snapshot, /href="tel:\+15551234567"/);
  assert.match(tsRes.snapshot, /href="data:text\/plain,hello"/);

  withGlobals(env, () => {
    const legRes = buildPageSnapshotInPage({ interactiveOnly: true });
    assert.equal(legRes.ok, true);
    assert.doesNotMatch(legRes.snapshot, /href="null/);
    assert.match(legRes.snapshot, /href="javascript:void\(0\)"/);
    assert.match(legRes.snapshot, /href="mailto:help@example\.com"/);
    assert.match(legRes.snapshot, /href="tel:\+15551234567"/);
  });
});

test("P2-3: <frameset>/<frame> recursion works in read_page, text excerpt, get_page_text, and frame_rects", async () => {
  const outer = makeDom({ url: "https://example.com/nested_frames", bodyTag: "FRAMESET" });

  const makeChildFrame = (name, url, text, x, y, w, h) => {
    const child = makeDom({ url });
    const p = child.doc.createElement("P");
    p.textContent = text;
    p.setRect(10, 10, 120, 24);
    child.body.appendChild(p);
    const frameEl = outer.doc.createElement("FRAME", { name, src: url });
    frameEl.setRect(x, y, w, h);
    frameEl.contentDocument = child.doc;
    frameEl.contentWindow = child.win;
    return { frameEl, child };
  };

  const topFrame = outer.doc.createElement("FRAME", { name: "frame-top", src: "https://example.com/frame_top" });
  topFrame.setRect(0, 0, 1280, 400);
  const topDoc = makeDom({ url: "https://example.com/frame_top", bodyTag: "FRAMESET" });
  topFrame.contentDocument = topDoc.doc;
  topFrame.contentWindow = topDoc.win;

  const { frameEl: left } = makeChildFrame("frame-left", "https://example.com/frame_left", "LEFT", 0, 0, 400, 400);
  const { frameEl: middle } = makeChildFrame("frame-middle", "https://example.com/frame_middle", "MIDDLE", 400, 0, 400, 400);
  const { frameEl: right } = makeChildFrame("frame-right", "https://example.com/frame_right", "RIGHT", 800, 0, 480, 400);
  topDoc.body.append(left, middle, right);

  const { frameEl: bottom } = makeChildFrame("frame-bottom", "https://example.com/frame_bottom", "BOTTOM", 0, 400, 1280, 400);
  outer.body.append(topFrame, bottom);

  const { dispatch } = loadRuntime(outer);
  const snapRes = await dispatch({
    __agyRuntime: 1,
    op: "read_page",
    args: { interactive_only: false },
    framePrefix: "f0",
  });
  assert.equal(snapRes.ok, true);
  assert.match(snapRes.snapshot, /\[frame\] https:\/\/example\.com\/frame_top/);
  assert.match(snapRes.snapshot, /\[frame\] https:\/\/example\.com\/frame_bottom/);
  for (const label of ["LEFT", "MIDDLE", "RIGHT", "BOTTOM"]) {
    assert.ok(snapRes.snapshot.includes(label), `read_page missing ${label}`);
  }

  const txtRes = await dispatch({ __agyRuntime: 1, op: "get_page_text", args: {} });
  assert.equal(txtRes.ok, true);
  for (const label of ["LEFT", "MIDDLE", "RIGHT", "BOTTOM"]) {
    assert.ok(txtRes.text.includes(label), `get_page_text missing ${label}`);
  }

  const rectsRes = await dispatch({ __agyRuntime: 1, op: "frame_rects", args: { include_offscreen: true } });
  assert.equal(rectsRes.ok, true);
  const frameNames = Array.from(rectsRes.frames, (f) => f.name);
  assert.deepEqual(frameNames.sort(), ["frame-bottom", "frame-left", "frame-middle", "frame-right", "frame-top"]);

  withGlobals(outer, () => {
    const legSnap = buildPageSnapshotInPage({ interactiveOnly: false });
    assert.equal(legSnap.ok, true);
    for (const label of ["LEFT", "MIDDLE", "RIGHT", "BOTTOM"]) {
      assert.ok(legSnap.snapshot.includes(label), `legacy snapshot missing ${label}`);
    }
    const legTxt = extractReadablePageTextInPage({});
    assert.equal(legTxt.ok, true);
    for (const label of ["LEFT", "MIDDLE", "RIGHT", "BOTTOM"]) {
      assert.ok(legTxt.text.includes(label), `legacy get_page_text missing ${label}`);
    }
  });
});

test("P2-4: dark-mode meta color-scheme and application/json / text/plain extraction fallbacks", async () => {
  const env = makeDom({
    url: "https://example.com/data.json",
    contentType: "application/json",
    colorSchemeMeta: "light dark",
    darkMedia: true,
  });
  const pre = env.doc.createElement("PRE");
  pre.textContent = '{"status":"ok","items":[1,2,3]}';
  pre.setStyle({ color: "rgb(235, 235, 235)" });
  pre.setRect(0, 0, 400, 40);
  env.body.appendChild(pre);

  const { dispatch } = loadRuntime(env);
  const txtRes = await dispatch({ __agyRuntime: 1, op: "get_page_text", args: {} });
  assert.equal(txtRes.ok, true);
  assert.equal(txtRes.text, '{"status":"ok","items":[1,2,3]}');
  assert.equal(txtRes.char_count, txtRes.text.length);

  const snapRes = await dispatch({ __agyRuntime: 1, op: "read_page", args: { interactive_only: false } });
  assert.equal(snapRes.ok, true);
  assert.match(snapRes.snapshot, /"status":"ok"/);

  // Also test pure fallback when normal walk yields 0 chars (e.g. invisible pre)
  const plain = makeDom({
    url: "https://example.com/readme.txt",
    contentType: "text/plain",
  });
  const hiddenPre = plain.doc.createElement("PRE");
  hiddenPre.textContent = "plain fallback payload";
  hiddenPre.setStyle({ color: "rgb(255, 255, 255)" });
  hiddenPre.setRect(0, 0, 0, 0);
  plain.body.appendChild(hiddenPre);

  const plainRuntime = loadRuntime(plain);
  const plainTxt = await plainRuntime.dispatch({ __agyRuntime: 1, op: "get_page_text", args: {} });
  assert.equal(plainTxt.ok, true);
  assert.equal(plainTxt.text, "plain fallback payload");

  const plainSnap = await plainRuntime.dispatch({ __agyRuntime: 1, op: "read_page", args: { interactive_only: false } });
  assert.equal(plainSnap.ok, true);
  assert.match(plainSnap.snapshot, /\[document\] content_type=text\/plain chars=22/);
  assert.match(plainSnap.snapshot, /plain fallback payload/);

  withGlobals(plain, () => {
    const legTxt = extractReadablePageTextInPage({});
    assert.equal(legTxt.ok, true);
    assert.equal(legTxt.text, "plain fallback payload");
    const legSnap = buildPageSnapshotInPage({ interactiveOnly: false });
    assert.equal(legSnap.ok, true);
    assert.match(legSnap.snapshot, /\[document\] content_type=text\/plain chars=22/);
    assert.match(legSnap.snapshot, /plain fallback payload/);
  });
});

test("P2-7: 1st capturePostActionDelta after read_page emits zero false '~' diffs", async () => {
  const env = makeDom({ url: "https://example.com/form" });
  const link = env.doc.createElement("A", { href: "https://example.com/docs/intro?tab=1" });
  link.textContent = "Docs";
  link.setRect(10, 10, 80, 24);
  const input = env.doc.createElement("INPUT", { type: "text", placeholder: "Search here" });
  input.value = "hello";
  input.setRect(10, 50, 200, 32);
  const btn = env.doc.createElement("BUTTON", { "aria-expanded": "false" });
  btn.textContent = "Menu";
  btn.setRect(10, 100, 90, 32);
  env.body.append(link, input, btn);

  const { dispatch } = loadRuntime(env);
  const snap = await dispatch({
    __agyRuntime: 1,
    op: "read_page",
    args: { interactive_only: true },
    framePrefix: "f0",
  });
  assert.equal(snap.ok, true);
  // Rich snapshot still keeps href/placeholder for read_page
  assert.match(snap.snapshot, /href="\/docs\/intro"/);

  const delta = await dispatch({
    __agyRuntime: 1,
    op: "capture_post_action_delta",
    args: {},
    framePrefix: "f0",
  });
  assert.equal(delta.ok, true);
  assert.equal(delta.action_delta.changed, false);
  assert.equal(delta.action_delta.changes, undefined);

  // Now mutate input value and confirm delta DOES detect the real change
  input.value = "world";
  const delta2 = await dispatch({
    __agyRuntime: 1,
    op: "capture_post_action_delta",
    args: {},
    framePrefix: "f0",
  });
  assert.equal(delta2.ok, true);
  assert.equal(delta2.action_delta.changed, true);
  assert.ok(delta2.action_delta.changes.some((c) => c.startsWith("~ ") && c.includes("world")));
});

test("P2-9: stale-ref error preserves hash fragment in TS runtime and legacy snapshot.js", async () => {
  const env = makeDom({ url: "https://example.com/todomvc/#/" });
  const btn = env.doc.createElement("BUTTON");
  btn.textContent = "All";
  btn.setRect(10, 10, 60, 24);
  env.body.appendChild(btn);

  const { dispatch } = loadRuntime(env);
  const snap = await dispatch({
    __agyRuntime: 1,
    op: "read_page",
    args: { interactive_only: true },
    framePrefix: "f0",
  });
  assert.equal(snap.ok, true);
  const refMatch = /\[(ref_f0_\d+)\]/.exec(snap.snapshot);
  assert.ok(refMatch);
  const refId = refMatch[1];

  // Navigate hash route
  env.location.href = "https://example.com/todomvc/#/active";
  const res = await dispatch({ __agyRuntime: 1, op: "resolve_ref", args: { ref_id: refId } });
  assert.equal(res.ok, false);
  assert.equal(res.stale_route, true);
  assert.match(res.error, /belongs to route \/todomvc\/#\/ \(current route is \/todomvc\/#\/active\)/);

  withGlobals(env, () => {
    const v2 = new Map();
    v2.set("ref_f0_1", {
      refId: "ref_f0_1",
      url: "https://example.com/todomvc/#/",
      pathname: "/todomvc/",
      weakRef: new WeakRef(btn),
      frameChain: [],
    });
    globalThis[Symbol.for("agy.ref_map.v2")] = v2;
    env.location.href = "https://example.com/other/#/active";
    const legErr = resolveAndHighlightRefInPage("ref_f0_1");
    assert.equal(legErr.ok, false);
    assert.equal(legErr.stale_route, true);
    assert.match(legErr.error, /belongs to route \/todomvc\/#\/ \(current route is \/other\/#\/active\)/);
  });
});

test("P3-2: no double Invalid regular expression prefix and accurate char_count on truncation", async () => {
  const env = makeDom({ url: "https://example.com/article" });
  const p = env.doc.createElement("P");
  p.textContent = "A".repeat(1200);
  p.setRect(10, 10, 500, 100);
  env.body.appendChild(p);

  const { dispatch } = loadRuntime(env);
  const badTs = await dispatch({ __agyRuntime: 1, op: "find_text", args: { query: "[unclosed", regex: true } });
  assert.equal(badTs.ok, false);
  assert.match(badTs.error, /^Invalid regular expression: /);
  assert.equal((badTs.error.match(/Invalid regular expression:/gi) || []).length, 1);

  const txtTs = await dispatch({ __agyRuntime: 1, op: "get_page_text", args: { max_chars: 500 } });
  assert.equal(txtTs.ok, true);
  assert.equal(txtTs.text.length, 500);
  assert.equal(txtTs.char_count, 500);
  assert.equal(txtTs.truncated, true);
  assert.equal(txtTs.total_char_count, 1200);

  withGlobals(env, () => {
    const badLeg = findTextInPage({ query: "[unclosed", regex: true });
    assert.equal(badLeg.ok, false);
    assert.match(badLeg.error, /^Invalid regular expression: /);
    assert.equal((badLeg.error.match(/Invalid regular expression:/gi) || []).length, 1);

    const txtLeg = extractReadablePageTextInPage({ maxChars: 500 });
    assert.equal(txtLeg.ok, true);
    assert.equal(txtLeg.text.length, 500);
    assert.equal(txtLeg.char_count, 500);
    assert.equal(txtLeg.truncated, true);
    assert.equal(txtLeg.total_char_count, 1200);
  });
});
