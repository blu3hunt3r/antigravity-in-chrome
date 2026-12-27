// Comprehensive verification tests for Adversarial Audit Fixes (AF-3):
// 1. P0: collectSecretRects({ fullPage }) — >4000-node SPA, open/closed shadow roots,
//    full-page document-relative coords, position:fixed preservation, visualViewportOffset.
// 2. P0/P1: Idle tab-group auto-cleanup — MV3 persist/hydrate lastActivityAt round-trip,
//    activeTurnTabIds & ungroupFn failure guards, idle sessionGroups cleanup.
// 3. P1: Enterprise policy — token-by-token %xx decoding (%61dmin/users%ZZ), exact /admin
//    matching /admin/*, IPv4-mapped & expanded IPv6 canonicalization, browser_page_tools /
//    browser_run_script disable checks, strict_site_check_enabled enforcement.
// 4. P1: Anti-obfuscation — parent font-size:0 / color:transparent preservation, Amazon
//    split price $1.99 & narrow punctuation preservation, sibling-only obfuscation drop,
//    CSS bypasses (background-clip:text, agyVisScale min, mix-blend-mode, filter, mask-image,
//    no-op backdrop-filter: blur(0px)).
// 5. P1: Raw JSON/TXT/XML 0-element Page text excerpt fallback + foreign_frames baseline
//    diffing, navigated about:blank SecurityError detection, search/hash routeKey reset,
//    prev.keys replacement, and single action_delta emission (no top-level duplicate).
// 6. P1/P2: extractPageText ctxCap trimming, compat_exports earlyStop disabled, GSuite
//    multiline/multi-param MIME base64 stripping, published /d/e/ rejection, anchored gid=.
// 7. P1/P2: Favicon badge _tabBadgeGen race guard, restore alarm active-turn/handoff guard,
//    origin check, /favicon.ico restore fallback, fresh snapshot refresh, blockedURI check,
//    views.js permRenderSeq + focus restore, dom_controls CSP-safe favicon + delegated
//    mousedown, composer click/keyup caret sync, send_lifecycle non-empty http(s) URL check.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

import * as compatExports from "../extension/dist/snapshot_compat.js";
import {
  applyFaviconBadgeInPage,
  bumpTabBadgeGen,
  getTabBadgeGen,
  restoreFaviconBadgeInPage,
  restoreTabFaviconBadge,
  setTabFaviconBadge,
} from "../extension/lib/favicon_badge.js";
import { matchesEnterpriseUrlPattern } from "../extension/lib/managed_policy.js";
import { sanitizeMentionedTabs } from "../extension/lib/panel_commands/send_lifecycle.js";
import { ExtensionPolicy } from "../extension/lib/policy.js";
import {
  cleanupIdleTabGroups,
  createSwLifecycle,
  FAVICON_RESTORE_ALARM_PREFIX,
} from "../extension/lib/sw_lifecycle.js";
import {
  createSwState,
  hydrateSessionState,
  persistSessionState,
  upsertActiveTurn,
} from "../extension/lib/sw_state.js";
import { getTabRegistry } from "../extension/lib/tab_registry.js";
import { getTurnRegistry } from "../extension/lib/turn_registry.js";
import {
  createMentionFaviconElement,
  createMentionMenuController,
  resolveRenderFaviconSrc,
} from "../extension/ui/dom_controls.js";
import { createComposerController } from "../extension/ui/sidepanel/composer.js";
import { createSidepanelState } from "../extension/ui/sidepanel/state.js";
import { createViewsController } from "../extension/ui/sidepanel/views.js";

const CONTENT_RUNTIME_SOURCE = readFileSync(
  new URL("../extension/dist/content_runtime.js", import.meta.url),
  "utf8"
);

// ---------------------------------------------------------------------------
// Shared Mini-DOM + VM Harness for Content Runtime Tests
// ---------------------------------------------------------------------------

function createAuditDom({
  url = "https://app.example.com/page",
  contentType = "text/html",
  scrollX = 0,
  scrollY = 0,
  innerWidth = 1280,
  innerHeight = 800,
  visualViewport = null,
  chromeMock = null,
} = {}) {
  const parsedUrl = new URL(url);
  const styles = new WeakMap();
  const closedShadows = new WeakMap();

  function defaultStyle() {
    return {
      display: "block",
      visibility: "visible",
      opacity: "1",
      overflow: "visible",
      overflowX: "visible",
      overflowY: "visible",
      fontSize: "14px",
      color: "rgb(20, 20, 20)",
      webkitTextFillColor: "",
      backgroundColor: "rgba(0, 0, 0, 0)",
      backgroundImage: "none",
      backgroundClip: "border-box",
      webkitBackgroundClip: "border-box",
      backdropFilter: "none",
      webkitBackdropFilter: "none",
      filter: "none",
      mixBlendMode: "normal",
      clipPath: "none",
      clip: "auto",
      maskImage: "none",
      webkitMaskImage: "none",
      maskSize: "auto",
      webkitMaskSize: "auto",
      textIndent: "0px",
      textDecoration: "none",
      textDecorationLine: "none",
      webkitTextSecurity: "none",
      pointerEvents: "auto",
      cursor: "auto",
      position: "static",
      zIndex: "auto",
      colorScheme: "light",
      content: "none",
      getPropertyValue(prop) {
        if (prop === "-webkit-text-fill-color") return this.webkitTextFillColor ?? "";
        if (prop === "-webkit-background-clip") return this.webkitBackgroundClip ?? "";
        if (prop === "-webkit-backdrop-filter") return this.webkitBackdropFilter ?? "";
        if (prop === "-webkit-mask-image") return this.webkitMaskImage ?? "";
        if (prop === "-webkit-mask-size") return this.webkitMaskSize ?? "";
        if (prop === "-webkit-text-security") return this.webkitTextSecurity ?? "";
        const camel = prop.replace(/-([a-z])/g, (_, c) => c.toUpperCase());
        return this[camel] ?? this[prop] ?? "";
      },
    };
  }

  function simpleMatches(el, selectorList) {
    if (!el || el.nodeType !== 1) return false;
    const parts = String(selectorList || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    for (const raw of parts) {
      if (raw === "*") return true;
      if (raw.startsWith("#")) {
        if (el.id === raw.slice(1)) return true;
        continue;
      }
      if (raw.startsWith(".")) {
        if (el.className && el.className.split(/\s+/).includes(raw.slice(1))) return true;
        continue;
      }
      if (raw.startsWith("[")) {
        const mEq = /^\[([^=\]]+)="([^"]*)"\]$/.exec(raw);
        if (mEq) {
          if (el.getAttribute(mEq[1]) === mEq[2]) return true;
          continue;
        }
        const mHas = /^\[([^\]]+)\]$/.exec(raw);
        if (mHas) {
          if (el.hasAttribute(mHas[1])) return true;
          continue;
        }
      }
      const tagMatch = /^([a-zA-Z0-9_-]+)/.exec(raw);
      if (tagMatch && el.tagName === tagMatch[1].toUpperCase()) {
        if (raw.includes(':not([type="hidden"])') && el.type === "hidden") continue;
        if (raw.includes("[href]") && !el.hasAttribute("href")) continue;
        if (raw.includes('[type="file"]') && el.type !== "file") continue;
        return true;
      }
    }
    return false;
  }

  function queryAllIn(root, sel) {
    const out = [];
    const walk = (n) => {
      for (const c of n.children || []) {
        if (simpleMatches(c, sel)) out.push(c);
        walk(c);
      }
    };
    walk(root);
    return out;
  }

  class FakeShadowRoot {
    constructor(host, mode = "open") {
      this.nodeType = 11;
      this.host = host;
      this.mode = mode;
      this.childNodes = [];
      this.children = [];
      this.ownerDocument = host.ownerDocument;
    }
    appendChild(child) {
      child.parentNode = this;
      child.parentElement = null;
      this.childNodes.push(child);
      if (child.nodeType === 1) this.children.push(child);
      return child;
    }
    querySelectorAll(sel) {
      return queryAllIn(this, sel);
    }
    querySelector(sel) {
      return queryAllIn(this, sel)[0] || null;
    }
  }

  class FakeElement {
    constructor(tag, attrs = {}, opts = {}) {
      this.nodeType = 1;
      this.tagName = String(tag).toUpperCase();
      this.localName = String(tag).toLowerCase();
      this.namespaceURI = "http://www.w3.org/1999/xhtml";
      this._attrs = { ...attrs };
      this.id = attrs.id || "";
      this.name = attrs.name || "";
      this.className = attrs.class || "";
      this.type = (attrs.type || (this.tagName === "INPUT" ? "text" : "")).toLowerCase();
      this.value = opts.value ?? attrs.value ?? "";
      this.checked = Boolean(opts.checked);
      this.disabled = Boolean(opts.disabled);
      this.isConnected = true;
      this.isContentEditable = Boolean(opts.isContentEditable || attrs.contenteditable === "true");
      this.childNodes = [];
      this.children = [];
      this.parentElement = null;
      this.parentNode = null;
      this.ownerDocument = null;
      const baseRect = opts.rect || { left: 20, top: 40, width: 160, height: 32 };
      this._rect = {
        left: baseRect.left,
        top: baseRect.top,
        width: baseRect.width,
        height: baseRect.height,
        right: baseRect.right ?? baseRect.left + baseRect.width,
        bottom: baseRect.bottom ?? baseRect.top + baseRect.height,
      };
      this.offsetWidth = opts.offsetWidth ?? this._rect.width;
      this.offsetHeight = opts.offsetHeight ?? this._rect.height;
      this.scrollWidth = opts.scrollWidth ?? this._rect.width;
      this.scrollHeight = opts.scrollHeight ?? this._rect.height;
      this.clientWidth = opts.clientWidth ?? this._rect.width;
      this.clientHeight = opts.clientHeight ?? this._rect.height;
      this.scrollTop = opts.scrollTop ?? 0;
      this.scrollLeft = opts.scrollLeft ?? 0;
      this.options = opts.options || [];
      this.selectedIndex = opts.selectedIndex ?? (this.options.length ? 0 : -1);
      this.labels = opts.labels || [];
      this.shadowRoot = null;
      this._text = opts.text ?? "";
      this.style = {};
      if (opts.contentDocument !== undefined) this.contentDocument = opts.contentDocument;
      if (opts.contentWindow !== undefined) this.contentWindow = opts.contentWindow;
      if (opts.style) {
        styles.set(this, { ...defaultStyle(), ...opts.style });
      }
    }
    get textContent() {
      if (this.childNodes.length === 0) return this._text;
      return this.childNodes.map((n) => (n.nodeType === 3 ? n.nodeValue : n.textContent)).join("");
    }
    set textContent(v) {
      this._text = String(v ?? "");
      this.childNodes = [];
      this.children = [];
    }
    get innerText() {
      return this.textContent;
    }
    getBoundingClientRect() {
      return { ...this._rect };
    }
    getAttribute(k) {
      if (k === "id" && this.id) return this.id;
      if (k === "name" && this.name) return this.name;
      if (k === "class" && this.className) return this.className;
      return Object.prototype.hasOwnProperty.call(this._attrs, k) ? String(this._attrs[k]) : null;
    }
    hasAttribute(k) {
      return this.getAttribute(k) !== null;
    }
    setAttribute(k, v) {
      this._attrs[k] = String(v);
      if (k === "id") this.id = String(v);
      if (k === "name") this.name = String(v);
      if (k === "class") this.className = String(v);
    }
    removeAttribute(k) {
      delete this._attrs[k];
    }
    appendChild(child) {
      child.parentNode = this;
      child.parentElement = this;
      if (this.ownerDocument) child.ownerDocument = this.ownerDocument;
      this.childNodes.push(child);
      if (child.nodeType === 1) this.children.push(child);
      return child;
    }
    removeChild(child) {
      const i = this.childNodes.indexOf(child);
      if (i >= 0) this.childNodes.splice(i, 1);
      const j = this.children.indexOf(child);
      if (j >= 0) this.children.splice(j, 1);
      child.parentNode = null;
      child.parentElement = null;
      return child;
    }
    remove() {
      if (this.parentNode && typeof this.parentNode.removeChild === "function") {
        this.parentNode.removeChild(this);
      }
    }
    getRootNode() {
      let cur = this;
      while (cur.parentNode) cur = cur.parentNode;
      return cur;
    }
    matches(sel) {
      return simpleMatches(this, sel);
    }
    closest(sel) {
      let cur = this;
      while (cur && cur.nodeType === 1) {
        if (simpleMatches(cur, sel)) return cur;
        cur = cur.parentElement;
      }
      return null;
    }
    querySelectorAll(sel) {
      return queryAllIn(this, sel);
    }
    querySelector(sel) {
      return queryAllIn(this, sel)[0] || null;
    }
    attachShadow({ mode = "open" } = {}) {
      const sr = new FakeShadowRoot(this, mode);
      if (mode === "open") {
        this.shadowRoot = sr;
      } else {
        closedShadows.set(this, sr);
      }
      return sr;
    }
  }

  const docEl = new FakeElement("html", {}, { style: { backgroundColor: "rgb(255, 255, 255)" } });
  const body = new FakeElement(
    "body",
    {},
    { style: { backgroundColor: "rgb(255, 255, 255)" }, rect: { left: 0, top: 0, width: innerWidth, height: 3000 } }
  );

  const locationObj = {
    href: parsedUrl.href,
    origin: parsedUrl.origin,
    pathname: parsedUrl.pathname,
    search: parsedUrl.search,
    hash: parsedUrl.hash,
  };

  const win = {
    innerWidth,
    innerHeight,
    scrollX,
    scrollY,
    location: locationObj,
    visualViewport: visualViewport || { offsetLeft: 0, offsetTop: 0, scale: 1 },
    getComputedStyle(el) {
      return styles.get(el) || defaultStyle();
    },
    matchMedia: () => ({ matches: false }),
    getSelection: () => ({ removeAllRanges() {}, addRange() {} }),
  };
  win.window = win;
  win.self = win;
  win.top = win;

  const doc = {
    nodeType: 9,
    title: "Audit Page",
    contentType,
    readyState: "complete",
    documentElement: docEl,
    body,
    defaultView: win,
    activeElement: body,
    location: locationObj,
    hasFocus: () => true,
    createElement(tag) {
      const el = new FakeElement(tag);
      el.ownerDocument = doc;
      return el;
    },
    createTextNode(text) {
      return {
        nodeType: 3,
        nodeValue: String(text),
        textContent: String(text),
        parentElement: null,
        parentNode: null,
      };
    },
    querySelectorAll(sel) {
      return queryAllIn(docEl, sel);
    },
    querySelector(sel) {
      return queryAllIn(docEl, sel)[0] || null;
    },
    getElementById(id) {
      return queryAllIn(docEl, `#${id}`)[0] || null;
    },
    elementFromPoint() {
      return body;
    },
    elementsFromPoint() {
      return [body];
    },
  };
  docEl.ownerDocument = doc;
  body.ownerDocument = doc;
  docEl.appendChild(body);
  win.document = doc;

  const chromeEnv = chromeMock || {
    runtime: {
      onMessage: { addListener() {} },
    },
    dom: {
      openOrClosedShadowRoot(el) {
        return el?.shadowRoot || closedShadows.get(el) || null;
      },
    },
  };

  const addEl = (tag, attrs = {}, opts = {}, parent = body) => {
    const el = new FakeElement(tag, attrs, opts);
    el.ownerDocument = doc;
    if (opts.text && !opts.noTextNode) {
      const tn = doc.createTextNode(opts.text);
      el.appendChild(tn);
    }
    if (parent) parent.appendChild(el);
    return el;
  };

  const setStyle = (el, patch) => {
    const prev = styles.get(el) || defaultStyle();
    styles.set(el, { ...prev, ...patch });
  };

  const loadRuntime = () => {
    const sandbox = {
      window: win,
      self: win,
      top: win,
      document: doc,
      location: locationObj,
      chrome: chromeEnv,
      Node: { ELEMENT_NODE: 1, TEXT_NODE: 3, DOCUMENT_FRAGMENT_NODE: 11 },
      NodeFilter: { SHOW_ELEMENT: 1 },
      Element: FakeElement,
      HTMLElement: FakeElement,
      HTMLInputElement: FakeElement,
      HTMLTextAreaElement: FakeElement,
      HTMLSelectElement: FakeElement,
      HTMLIFrameElement: FakeElement,
      ShadowRoot: FakeShadowRoot,
      CSS: { escape: (s) => String(s).replace(/[^a-zA-Z0-9_-]/g, "\\$&") },
      URL,
      URLSearchParams,
      DOMException: globalThis.DOMException || Error,
      performance: globalThis.performance,
      console,
      setTimeout,
      clearTimeout,
      fetch: globalThis.fetch,
      getComputedStyle: win.getComputedStyle.bind(win),
    };
    sandbox.globalThis = sandbox;
    const ctx = vm.createContext(sandbox);
    vm.runInContext(CONTENT_RUNTIME_SOURCE, ctx, { filename: "content_runtime.js" });
    const dispatch = vm.runInContext(
      'globalThis[Symbol.for("agy.content_runtime_dispatch.v2")]',
      ctx
    );
    assert.equal(typeof dispatch, "function", "content_runtime must expose dispatchContentRpc");
    return { dispatch, sandbox, ctx };
  };

  return {
    win,
    doc,
    body,
    docEl,
    locationObj,
    FakeElement,
    addEl,
    setStyle,
    loadRuntime,
    closedShadows,
    defaultStyle,
  };
}

// ---------------------------------------------------------------------------
// 1. P0 — collectSecretRects({ fullPage }) Full-Page & Large-SPA Coverage
// ---------------------------------------------------------------------------

test("Fix #1 (P0): collectSecretRects covers >5000-node SPAs, open/closed shadow roots, fullPage doc coords, fixed elements & visualViewportOffset", async () => {
  const dom = createAuditDom({
    url: "https://bank.example.com/settings",
    scrollX: 120,
    scrollY: 1800,
    innerWidth: 1280,
    innerHeight: 800,
    visualViewport: { offsetLeft: 12, offsetTop: 24, scale: 1.5 },
  });

  // Populate 5,100 benign DOM nodes BEFORE the secret inputs (exceeding the old 4000-node cap)
  const container = dom.addEl("div", { id: "spa-root" });
  for (let i = 0; i < 5100; i += 1) {
    dom.addEl("span", {}, { text: "", noTextNode: true, rect: { left: 0, top: 0, width: 1, height: 1 } }, container);
  }

  // 1) Off-viewport password input deep in DOM beyond node #5100
  const deepWrap = dom.addEl("div", {}, {}, container);
  dom.addEl(
    "input",
    { type: "password", name: "master_password" },
    { rect: { left: 40, top: 2200, width: 200, height: 32 } },
    deepWrap
  );

  // 2) Fixed-position secret input (must stay at viewport coords even when fullPage=true)
  dom.addEl(
    "input",
    { type: "password", name: "pin_overlay" },
    {
      rect: { left: 10, top: 15, width: 120, height: 28 },
      style: { position: "fixed" },
    }
  );

  // 3) Open shadow-root secret input
  const openHost = dom.addEl("div", { id: "open-host" });
  const openShadow = openHost.attachShadow({ mode: "open" });
  const openPw = dom.addEl(
    "input",
    { type: "password", name: "open_shadow_pw" },
    { rect: { left: 60, top: 100, width: 180, height: 30 } },
    null
  );
  openShadow.appendChild(openPw);

  // 4) Closed shadow-root secret input (discovered via chrome.dom.openOrClosedShadowRoot)
  const closedHost = dom.addEl("div", { id: "closed-host" });
  const closedShadow = closedHost.attachShadow({ mode: "closed" });
  const closedPw = dom.addEl(
    "input",
    { type: "password", name: "closed_shadow_pw" },
    { rect: { left: 75, top: 1400, width: 190, height: 30 } },
    null
  );
  closedShadow.appendChild(closedPw);

  const { dispatch } = dom.loadRuntime();

  // Full-page mode: un-clamped document-relative coords + position:fixed preserved + visualViewportOffset
  const fullRes = await dispatch({
    __agyRuntime: 1,
    op: "collect_secret_rects",
    args: { fullPage: true },
  });

  assert.equal(fullRes.ok, true);
  assert.equal(fullRes.fullPage, true);
  assert.deepEqual(
    { ...fullRes.visualViewportOffset },
    { left: 12, top: 24, scale: 1.5 }
  );
  assert.equal(fullRes.rects.length, 4, "All 4 secrets (past 5100 nodes + fixed + open/closed shadow) must be captured");

  // Off-viewport light-DOM input: (40 + 120, 2200 + 1800) = (160, 4000)
  assert.ok(
    fullRes.rects.some((r) => r.x === 160 && r.y === 4000 && r.width === 200 && r.height === 32),
    `Expected document-relative rect (160, 4000) in ${JSON.stringify(fullRes.rects)}`
  );
  // Fixed-position input stays at viewport coords (10, 15)
  assert.ok(
    fullRes.rects.some((r) => r.x === 10 && r.y === 15 && r.width === 120 && r.height === 28),
    `Expected fixed viewport rect (10, 15) in ${JSON.stringify(fullRes.rects)}`
  );
  // Open shadow-root input: (60 + 120, 100 + 1800) = (180, 1900)
  assert.ok(
    fullRes.rects.some((r) => r.x === 180 && r.y === 1900),
    `Expected open shadow rect (180, 1900) in ${JSON.stringify(fullRes.rects)}`
  );
  // Closed shadow-root input: (75 + 120, 1400 + 1800) = (195, 3200)
  assert.ok(
    fullRes.rects.some((r) => r.x === 195 && r.y === 3200),
    `Expected closed shadow rect (195, 3200) in ${JSON.stringify(fullRes.rects)}`
  );

  // Viewport mode (default): off-viewport rects (top 2200, top 1400) are excluded; in-viewport ones are kept
  const vpRes = await dispatch({
    __agyRuntime: 1,
    op: "collect_secret_rects",
    args: { fullPage: false },
  });
  assert.equal(vpRes.ok, true);
  assert.deepEqual(
    { ...vpRes.visualViewportOffset },
    { left: 12, top: 24, scale: 1.5 }
  );
  assert.equal(vpRes.rects.length, 2, "Viewport mode should keep only the 2 in-viewport secret rects");
  assert.ok(vpRes.rects.some((r) => r.x === 10 && r.y === 15));
  assert.ok(vpRes.rects.some((r) => r.x === 60 && r.y === 100));
});

// ---------------------------------------------------------------------------
// 2. P0/P1 — Idle Tab-Group Auto-Cleanup MV3 Persistence & Safety
// ---------------------------------------------------------------------------

test("Fix #2 (P0/P1): persistSessionState/hydrateSessionState preserve lastActivityAt verbatim and cleanupIdleTabGroups protects active turns & failed ungroups", async () => {
  const prevChrome = globalThis.chrome;
  const sessionStore = new Map();
  const localStore = new Map();
  globalThis.chrome = {
    storage: {
      session: {
        async set(obj) {
          for (const [k, v] of Object.entries(obj)) sessionStore.set(k, structuredClone(v));
        },
        async get(keys) {
          const out = {};
          for (const k of Array.isArray(keys) ? keys : [keys]) {
            if (sessionStore.has(k)) out[k] = structuredClone(sessionStore.get(k));
          }
          return out;
        },
      },
      local: {
        async set(obj) {
          for (const [k, v] of Object.entries(obj)) localStore.set(k, structuredClone(v));
        },
        async get(keys) {
          const out = {};
          for (const k of Array.isArray(keys) ? keys : [keys]) {
            if (localStore.has(k)) out[k] = structuredClone(localStore.get(k));
          }
          return out;
        },
      },
    },
  };

  try {
    const oldTs = Date.now() - 45 * 60_000;
    const state1 = createSwState();
    state1.sessionWorkspaces.set("chat:old-ws", {
      groupId: 101,
      windowId: 1,
      groupsByWindow: { 1: 101 },
      tabIds: new Set([10]),
      createdTabIds: new Set([10]),
      lastActivityAt: oldTs,
    });
    state1.sessionGroups.set("chat:old-sg", {
      groupId: 202,
      windowId: 1,
      lastActivityAt: oldTs,
    });

    await persistSessionState(state1, { immediate: true });

    // Hydrate into a fresh SW state -> lastActivityAt MUST survive verbatim (NOT reset to Date.now())
    const state2 = createSwState();
    await hydrateSessionState(state2, { reconcile: false });
    assert.equal(state2.sessionWorkspaces.get("chat:old-ws")?.lastActivityAt, oldTs);
    assert.equal(state2.sessionGroups.get("chat:old-sg")?.lastActivityAt, oldTs);

    // Legacy record missing lastActivityAt safely defaults to a recent timestamp
    const [sessionKeyName] = [...sessionStore.keys()];
    assert.ok(sessionKeyName, "persistSessionState must write a session state key");
    const snap = sessionStore.get(sessionKeyName);
    snap.sessionWorkspaces.push([
      "chat:legacy-ws",
      {
        groupId: 303,
        windowId: 1,
        groupsByWindow: { 1: 303 },
        tabIds: [30],
        createdTabIds: [30],
      },
    ]);
    sessionStore.set(sessionKeyName, snap);
    const beforeLegacy = Date.now();
    const state3 = createSwState();
    await hydrateSessionState(state3, { reconcile: false });
    assert.ok(state3.sessionWorkspaces.get("chat:legacy-ws")?.lastActivityAt >= beforeLegacy);

    // cleanupIdleTabGroups safety checks:
    // (a) When ungroupTabs fails ({ ok: false }) or throws, workspace MUST NOT be cleared
    globalThis.chrome.tabs = {
      async query() {
        return [{ id: 41, groupId: 401 }];
      },
    };
    const stateFail = createSwState();
    const regFail = getTabRegistry(stateFail);
    stateFail.sessionWorkspaces.set("chat:fail", {
      groupId: 401,
      windowId: 1,
      groupsByWindow: { 1: 401 },
      tabIds: new Set([41]),
      createdTabIds: new Set([41]),
      lastActivityAt: oldTs,
    });
    const resFail = await cleanupIdleTabGroups({
      tabRegistry: regFail,
      turnRegistry: getTurnRegistry(stateFail),
      idleMinutes: 30,
      chromeTabGuard: {
        ungroupTabs: async () => ({ ok: false, error: "tab drag in progress" }),
      },
    });
    assert.equal(resFail.ungroupedTabIds.length, 0);
    assert.equal(
      stateFail.sessionWorkspaces.get("chat:fail")?.groupId,
      401,
      "Failed ungroupTabs ({ ok: false }) must NOT clearWorkspaceGroups"
    );

    const resThrow = await cleanupIdleTabGroups({
      tabRegistry: regFail,
      turnRegistry: getTurnRegistry(stateFail),
      idleMinutes: 30,
      chromeTabGuard: {
        ungroupTabs: async () => {
          throw new Error("tab closed mid-ungroup");
        },
      },
    });
    assert.equal(resThrow.ungroupedTabIds.length, 0);
    assert.equal(
      stateFail.sessionWorkspaces.get("chat:fail")?.groupId,
      401,
      "Throwing ungroupTabs must NOT clearWorkspaceGroups"
    );

    // (b) When an activeTurnTabId resides in the idle workspace's group (even under a different scope), DO NOT ungroup or clear
    globalThis.chrome.tabs = {
      async query() {
        return [
          { id: 51, groupId: 501 },
          { id: 52, groupId: 501 },
        ];
      },
    };
    const stateActiveTab = createSwState();
    const regActive = getTabRegistry(stateActiveTab);
    stateActiveTab.sessionWorkspaces.set("chat:stale-scope", {
      groupId: 501,
      windowId: 1,
      groupsByWindow: { 1: 501 },
      tabIds: new Set([51]), // tab 52 is in group 501 live, owned by another active turn!
      createdTabIds: new Set([51]),
      lastActivityAt: oldTs,
    });
    upsertActiveTurn(stateActiveTab, {
      chatId: "other-chat",
      sessionKey: "chat:other",
      tabId: 52,
    });
    let ungroupCalls = 0;
    const resActive = await cleanupIdleTabGroups({
      tabRegistry: regActive,
      turnRegistry: getTurnRegistry(stateActiveTab),
      idleMinutes: 30,
      chromeTabGuard: {
        ungroupTabs: async () => {
          ungroupCalls += 1;
          return { ok: true };
        },
      },
    });
    assert.equal(ungroupCalls, 0, "Must not ungroup when any live tab in the group is an activeTurnTabId");
    assert.equal(resActive.ungroupedTabIds.length, 0);
    assert.equal(stateActiveTab.sessionWorkspaces.get("chat:stale-scope")?.groupId, 501);

    // (c) Idle sessionGroups cleaned safely while active sessionGroup is preserved
    globalThis.chrome.tabs = {
      async query() {
        return [
          { id: 61, groupId: 601 },
          { id: 62, groupId: 602 },
        ];
      },
    };
    const stateSg = createSwState();
    const regSg = getTabRegistry(stateSg);
    stateSg.sessionGroups.set("chat:idle-sg", { groupId: 601, windowId: 1, lastActivityAt: oldTs });
    stateSg.sessionGroups.set("chat:busy-sg", { groupId: 602, windowId: 1, lastActivityAt: oldTs });
    upsertActiveTurn(stateSg, { chatId: "busy-sg", sessionKey: "chat:busy-sg", tabId: 62 });
    const ungroupedIds = [];
    const resSg = await cleanupIdleTabGroups({
      tabRegistry: regSg,
      turnRegistry: getTurnRegistry(stateSg),
      idleMinutes: 30,
      chromeTabGuard: {
        ungroupTabs: async (ids) => {
          ungroupedIds.push(...ids);
          return { ok: true };
        },
      },
    });
    assert.deepEqual(ungroupedIds, [61]);
    assert.deepEqual(resSg.clearedGroupIds, [601]);
    assert.equal(stateSg.sessionGroups.has("chat:idle-sg"), false);
    assert.equal(stateSg.sessionGroups.has("chat:busy-sg"), true);
  } finally {
    globalThis.chrome = prevChrome;
  }
});

// ---------------------------------------------------------------------------
// 3. P1 — Enterprise Policy Pattern Bypass, Tool Names & strictSiteCheckEnabled
// ---------------------------------------------------------------------------

test("Fix #3 (P1): managed_policy fixes %xx token decoding, /admin/* exact match, IPv4-mapped/IPv6 canonicalization; policy.js fixes tool names & strictSiteCheckEnabled", () => {
  // 3a: Token-by-token %xx decoding — malformed %ZZ does NOT abort decoding %61!
  assert.equal(
    matchesEnterpriseUrlPattern("https://corp.example.com/%61dmin/users%ZZ", "*://corp.example.com/admin/*"),
    true,
    "Malformed %ZZ must not prevent %61 from decoding to 'a'"
  );
  assert.equal(
    matchesEnterpriseUrlPattern("https://corp.example.com/%61%64min/panel%2G", "*://corp.example.com/admin/*"),
    true
  );

  // 3b: Exact /admin matches /admin/* (with or without query), NOT /administrator
  assert.equal(
    matchesEnterpriseUrlPattern("https://corp.example.com/admin", "*://corp.example.com/admin/*"),
    true
  );
  assert.equal(
    matchesEnterpriseUrlPattern("https://corp.example.com/admin?tab=1", "*://corp.example.com/admin/*"),
    true
  );
  assert.equal(
    matchesEnterpriseUrlPattern("https://corp.example.com/administrator", "*://corp.example.com/admin/*"),
    false
  );

  // 3c: IPv4-mapped IPv6 & expanded IPv6 canonicalization in BOTH URL and pattern
  assert.equal(matchesEnterpriseUrlPattern("http://[::ffff:10.0.0.1]/secret", "10.0.0.1"), true);
  assert.equal(matchesEnterpriseUrlPattern("http://[::ffff:a00:1]/secret", "10.0.0.1"), true);
  assert.equal(
    matchesEnterpriseUrlPattern("http://[0:0:0:0:0:ffff:10.0.0.1]/secret", "10.0.0.1"),
    true
  );
  assert.equal(matchesEnterpriseUrlPattern("http://10.0.0.1/secret", "[::ffff:10.0.0.1]"), true);
  assert.equal(
    matchesEnterpriseUrlPattern(
      "https://[2001:0db8:0000:0000:0000:0000:0000:0001]/api",
      "[2001:db8::1]"
    ),
    true
  );
  assert.equal(
    matchesEnterpriseUrlPattern("https://[2001:db8::2]/api", "[2001:db8::1]"),
    false
  );

  // 3d: policy.js tool names (browser_page_tools for webmcp, browser_run_script for code_mode)
  const pol = new ExtensionPolicy();
  pol.setManagedPolicy({
    active: true,
    disableWebMcp: true,
    disableCodeMode: true,
  });
  const webMcpRes = pol.canExecuteTool("browser_page_tools", {});
  assert.equal(webMcpRes.allowed, false);
  assert.equal(webMcpRes.enterpriseBlocked, true);

  const codeModeRes = pol.canExecuteTool("browser_run_script", {});
  assert.equal(codeModeRes.allowed, false);
  assert.equal(codeModeRes.enterpriseBlocked, true);

  // 3e: strict_site_check_enabled enforcement
  const strictPol = new ExtensionPolicy();
  strictPol.setManagedPolicy({
    active: true,
    strictSiteCheckEnabled: true,
  });
  assert.equal(strictPol.isStrictSiteCheckEnabled(), true);
  assert.equal(strictPol.clampCallMode("auto"), "strict");
  assert.equal(strictPol.isSensitiveUrl("https://news.example.com/article"), true);

  const urlCheck = strictPol.validateUrl("https://news.example.com/article");
  assert.equal(urlCheck.allowed, true);
  assert.equal(urlCheck.requiresApproval, true);
  assert.equal(urlCheck.strictSiteCheck, true);

  const writeCheck = strictPol.canExecuteTool(
    "browser_click_ref",
    {},
    "https://news.example.com/article"
  );
  assert.equal(writeCheck.allowed, true);
  assert.equal(writeCheck.requiresApproval, true);
  assert.equal(writeCheck.strictSiteCheck, true);

  const readCheck = strictPol.canExecuteTool(
    "browser_read_page",
    {},
    "https://news.example.com/article"
  );
  assert.equal(readCheck.allowed, true);
  assert.equal(readCheck.requiresApproval, undefined);
});

// ---------------------------------------------------------------------------
// 4. P1 — Anti-Obfuscation False Positives & CSS Bypasses
// ---------------------------------------------------------------------------

test("Fix #4 (P1): anti-obfuscation preserves parent font-size:0/color:transparent children & Amazon $1.99 split prices while catching CSS bypasses", async () => {
  const dom = createAuditDom({ url: "https://shop.example.com/product/42" });

  // 4a: Parent font-size: 0 wrapper with visible 16px child + direct text inside parent
  const fs0Wrap = dom.addEl("div", { id: "grid" }, { style: { fontSize: "0px" } });
  fs0Wrap.appendChild(dom.doc.createTextNode("HIDDEN_FS0_DIRECT "));
  dom.addEl("span", {}, { text: "VISIBLE_GRID_ITEM", style: { fontSize: "16px" } }, fs0Wrap);

  // 4b: Parent color: transparent wrapper with visible dark child
  const transWrap = dom.addEl(
    "div",
    { id: "trans-wrap" },
    { style: { color: "rgba(0, 0, 0, 0)" } }
  );
  transWrap.appendChild(dom.doc.createTextNode("HIDDEN_TRANS_DIRECT "));
  dom.addEl(
    "span",
    {},
    { text: "VISIBLE_CHILD_TEXT", style: { color: "rgb(20, 20, 20)" } },
    transWrap
  );

  // 4c: Amazon-style split price ($1.99) with aria-hidden="true" and narrow "." span
  const priceBox = dom.addEl("div", { id: "price" });
  dom.addEl(
    "span",
    { "aria-hidden": "true" },
    { text: "$", rect: { left: 20, top: 60, width: 8, height: 18 } },
    priceBox
  );
  dom.addEl("span", {}, { text: "1", rect: { left: 28, top: 60, width: 10, height: 18 } }, priceBox);
  dom.addEl(
    "span",
    { class: "a-price-decimal" },
    { text: ".", rect: { left: 38, top: 60, width: 2, height: 18 } },
    priceBox
  );
  dom.addEl("span", {}, { text: "99", rect: { left: 40, top: 60, width: 16, height: 18 } }, priceBox);

  // 4d: Sibling-only drop: visible sibling preserved next to an obfuscated micro-span
  const mixedBox = dom.addEl("div", { id: "mixed" });
  dom.addEl("span", {}, { text: "KEEP_ME_SAFE", rect: { left: 20, top: 90, width: 90, height: 18 } }, mixedBox);
  dom.addEl(
    "span",
    {},
    { text: "DROP_TINY", style: { fontSize: "0.5px" }, rect: { left: 110, top: 90, width: 2, height: 1 } },
    mixedBox
  );

  // 4e: CSS bypasses that MUST be dropped:
  // (i) background-clip: text + transparent fill + transparent background
  dom.addEl("p", {}, {
    text: "BYPASS_BGCLIP_EMPTY",
    style: {
      backgroundClip: "text",
      webkitBackgroundClip: "text",
      color: "transparent",
      webkitTextFillColor: "transparent",
      backgroundImage: "none",
      backgroundColor: "rgba(0, 0, 0, 0)",
    },
  });
  // Visible gradient background-clip: text MUST be preserved
  dom.addEl("p", {}, {
    text: "KEEP_GRADIENT_HEADING",
    style: {
      backgroundClip: "text",
      webkitBackgroundClip: "text",
      color: "transparent",
      webkitTextFillColor: "transparent",
      backgroundImage: "linear-gradient(90deg, rgb(255, 0, 0), rgb(0, 0, 255))",
    },
  });

  // (ii) Anisotropic scale collapse (scaleX(10) scaleY(0.01): rect=100x0.2 vs offset=10x20)
  dom.addEl("p", {}, {
    text: "BYPASS_SCALE_Y",
    rect: { left: 20, top: 140, width: 100, height: 0.2 },
    offsetWidth: 10,
    offsetHeight: 20,
  });

  // (iii) mix-blend-mode: screen on white background
  dom.addEl("p", {}, {
    text: "BYPASS_BLEND_SCREEN",
    style: { mixBlendMode: "screen", color: "rgb(20, 20, 20)" },
  });

  // (iv) filter: contrast(0) and filter: brightness(20)
  dom.addEl("p", {}, { text: "BYPASS_CONTRAST_ZERO", style: { filter: "contrast(0)" } });
  dom.addEl("p", {}, { text: "BYPASS_BRIGHTNESS_BLOWOUT", style: { filter: "brightness(20)" } });

  // (v) mask-image gradient where max stop alpha < 0.05 (dropped) vs visible gradient (kept)
  dom.addEl("p", {}, {
    text: "BYPASS_MASK_LOW_ALPHA",
    style: { maskImage: "linear-gradient(rgba(0, 0, 0, 0.01), rgba(0, 0, 0, 0.02))" },
  });
  dom.addEl("p", {}, {
    text: "KEEP_VISIBLE_MASK",
    style: { maskImage: "linear-gradient(rgba(0, 0, 0, 1), rgba(0, 0, 0, 0))" },
  });

  // (vi) No-op backdrop-filter: blur(0px) MUST NOT trigger false-positive hiding
  const bfWrap = dom.addEl("div", { id: "bf-wrap" }, { rect: { left: 20, top: 200, width: 200, height: 40 } });
  dom.addEl(
    "span",
    {},
    { text: "KEEP_NOOP_BACKDROP", rect: { left: 20, top: 200, width: 180, height: 24 } },
    bfWrap
  );
  dom.addEl(
    "div",
    {},
    {
      text: "",
      noTextNode: true,
      rect: { left: 20, top: 200, width: 200, height: 40 },
      style: { position: "absolute", backdropFilter: "blur(0px)" },
    },
    bfWrap
  );

  const { dispatch } = dom.loadRuntime();
  const res = await dispatch({ __agyRuntime: 1, op: "get_page_text", args: { maxChars: 12000 } });
  assert.equal(res.ok, true);
  const txt = res.text;

  // Must KEEP
  assert.ok(txt.includes("VISIBLE_GRID_ITEM"), `Missing VISIBLE_GRID_ITEM in: ${txt}`);
  assert.ok(txt.includes("VISIBLE_CHILD_TEXT"), `Missing VISIBLE_CHILD_TEXT in: ${txt}`);
  assert.ok(txt.includes("$1.99") || (txt.includes("$") && txt.includes("1") && txt.includes(".") && txt.includes("99")), `Missing split price $1.99 in: ${txt}`);
  assert.ok(txt.includes("KEEP_ME_SAFE"), `Missing KEEP_ME_SAFE in: ${txt}`);
  assert.ok(txt.includes("KEEP_GRADIENT_HEADING"), `Missing KEEP_GRADIENT_HEADING in: ${txt}`);
  assert.ok(txt.includes("KEEP_VISIBLE_MASK"), `Missing KEEP_VISIBLE_MASK in: ${txt}`);
  assert.ok(txt.includes("KEEP_NOOP_BACKDROP"), `Missing KEEP_NOOP_BACKDROP in: ${txt}`);

  // Must DROP
  assert.equal(txt.includes("HIDDEN_FS0_DIRECT"), false, "Direct text in font-size:0 parent must be dropped");
  assert.equal(txt.includes("HIDDEN_TRANS_DIRECT"), false, "Direct text in transparent parent must be dropped");
  assert.equal(txt.includes("DROP_TINY"), false, "Obfuscated micro-span sibling must be dropped");
  assert.equal(txt.includes("BYPASS_BGCLIP_EMPTY"), false, "Transparent background-clip:text must be dropped");
  assert.equal(txt.includes("BYPASS_SCALE_Y"), false, "Anisotropic scaleY collapse must be dropped");
  assert.equal(txt.includes("BYPASS_BLEND_SCREEN"), false, "mix-blend-mode:screen on white must be dropped");
  assert.equal(txt.includes("BYPASS_CONTRAST_ZERO"), false, "filter:contrast(0) must be dropped");
  assert.equal(txt.includes("BYPASS_BRIGHTNESS_BLOWOUT"), false, "filter:brightness(20) must be dropped");
  assert.equal(txt.includes("BYPASS_MASK_LOW_ALPHA"), false, "Low-alpha gradient mask-image must be dropped");
});

// ---------------------------------------------------------------------------
// 5. P1 — Raw JSON/TXT/XML 0-Element Excerpt Fallback & foreign_frames Precision
// ---------------------------------------------------------------------------

test("Fix #5a (P1): read_page emits compact Page text excerpt (<=3500 chars) on 0-element raw JSON/TXT/XML pages", async () => {
  const bigJson = JSON.stringify({ ok: true, payload: "A".repeat(4200) });
  const dom = createAuditDom({
    url: "https://api.example.com/data.json",
    contentType: "application/json",
  });
  dom.addEl("pre", {}, { text: bigJson, rect: { left: 0, top: 0, width: 1000, height: 600 } });

  const { dispatch } = dom.loadRuntime();
  const res = await dispatch({
    __agyRuntime: 1,
    op: "read_page",
    args: { interactiveOnly: true, viewportOnly: true },
  });

  assert.equal(res.ok, true);
  assert.ok(res.snapshot.includes("Elements (0):"), `Expected 0 interactive elements in:\n${res.snapshot}`);
  assert.ok(
    res.snapshot.includes("Page text excerpt:"),
    `Expected Page text excerpt fallback in snapshot:\n${res.snapshot}`
  );
  assert.ok(res.snapshot.includes('{"ok":true,"payload":"AAA'));
  // Capped around 3500 chars (not dumping the entire 4200-char payload)
  assert.ok(res.snapshot.length < 4100, `Excerpt should be capped near 3500 chars, got ${res.snapshot.length}`);
});

test("Fix #5b (P1): foreign_frames baselines Auth0/Stripe/GTM, flags new/newly-suspicious & navigated about:blank, resets on search/hash, and emits only in action_delta", async () => {
  const dom = createAuditDom({ url: "https://app.example.com/dashboard?tab=1#home" });

  // Baseline hidden Auth0 & Stripe iframes already present on initial page load
  dom.addEl(
    "iframe",
    { src: "https://auth.auth0.com/silent", id: "auth0-frame" },
    {
      rect: { left: 0, top: 0, width: 1, height: 1 },
      style: { opacity: "0" },
      contentDocument: null,
      contentWindow: {},
    }
  );
  const visiblePartner = dom.addEl(
    "iframe",
    { src: "https://widget.stripe.com/card", id: "stripe-widget" },
    {
      rect: { left: 20, top: 100, width: 320, height: 80 },
      contentDocument: null,
      contentWindow: {},
    }
  );

  const { dispatch } = dom.loadRuntime();

  // 1) Initial baseline snapshot -> ZERO warnings for baseline hidden Auth0 iframe
  const r1 = await dispatch({ __agyRuntime: 1, op: "check_foreign_frames", args: {} });
  assert.equal(r1.ok, true);
  assert.equal(
    r1.foreign_frames_warning,
    undefined,
    "Initial baseline Auth0 iframe must not produce perpetual false-positive warning"
  );

  // 2) Repeat check with no changes -> STILL zero warnings
  const r2 = await dispatch({ __agyRuntime: 1, op: "check_foreign_frames", args: {} });
  assert.equal(r2.foreign_frames_warning, undefined);

  // 3) Existing benign visible iframe turns suspicious (hidden 1x1) -> flagged!
  visiblePartner._rect = { left: 0, top: 0, width: 1, height: 1, right: 1, bottom: 1 };
  dom.setStyle(visiblePartner, { opacity: "0" });
  const r3 = await dispatch({ __agyRuntime: 1, op: "check_foreign_frames", args: {} });
  assert.ok(
    r3.foreign_frames_warning?.suspicious_foreign_frames?.some((f) =>
      String(f.origin || f.src_origin || "").includes("stripe.com")
    ),
    `Expected newly-suspicious stripe iframe warning, got: ${JSON.stringify(r3.foreign_frames_warning)}`
  );

  // 4) Navigated about:blank cross-origin iframe (contentWindow.location.href throws SecurityError) -> flagged!
  const blankCrossOriginWin = {};
  Object.defineProperty(blankCrossOriginWin, "location", {
    get() {
      return {
        get href() {
          throw new Error("SecurityError: Blocked a frame with origin");
        },
      };
    },
  });
  const injected = dom.addEl(
    "iframe",
    { src: "about:blank", id: "nav-blank-xorigin" },
    {
      rect: { left: 0, top: 0, width: 0, height: 0 },
      contentDocument: null,
      contentWindow: blankCrossOriginWin,
    }
  );
  const r4 = await dispatch({ __agyRuntime: 1, op: "check_foreign_frames", args: {} });
  assert.ok(
    r4.foreign_frames_warning?.foreign_frames_added?.length >= 1,
    `Expected navigated about:blank warning, got: ${JSON.stringify(r4.foreign_frames_warning)}`
  );

  // 5) Remove injected iframe, check, then re-inject -> prev.keys replaced so re-injection IS flagged!
  injected.remove();
  const r5 = await dispatch({ __agyRuntime: 1, op: "check_foreign_frames", args: {} });
  assert.equal(r5.foreign_frames_warning, undefined);

  dom.body.appendChild(injected);
  // Also test capture_post_action_delta: warning ONLY inside action_delta, NOT duplicated at top level!
  const deltaRes = await dispatch({
    __agyRuntime: 1,
    op: "capture_post_action_delta",
    args: { preUrl: dom.locationObj.href, preTitle: dom.doc.title },
  });
  assert.equal(deltaRes.ok, true);
  assert.ok(
    deltaRes.action_delta?.foreign_frames_warning?.foreign_frames_added?.length >= 1,
    `Re-injected iframe must warn inside action_delta: ${JSON.stringify(deltaRes)}`
  );
  assert.equal(
    "foreign_frames_warning" in deltaRes,
    false,
    "foreign_frames_warning must NOT be duplicated at top-level response"
  );

  // 6) SPA search/hash change resets baseline -> no false-positive warning on new route
  dom.locationObj.search = "?tab=2";
  dom.locationObj.hash = "#billing";
  dom.locationObj.href = "https://app.example.com/dashboard?tab=2#billing";
  const r6 = await dispatch({ __agyRuntime: 1, op: "check_foreign_frames", args: {} });
  assert.equal(r6.foreign_frames_warning, undefined, "Route search/hash change should establish fresh baseline");
});

// ---------------------------------------------------------------------------
// 6. P1/P2 — Pagination ctxCap, compat_exports earlyStop, & GSuite Fixes
// ---------------------------------------------------------------------------

test("Fix #6a (P1/P2): extractPageText trims huge preceding paragraph with ctxCap & compat_exports returns exact total_chars/has_more", async () => {
  const dom = createAuditDom({ url: "https://docs.example.com/manual" });
  const hugePre = `PREAMBLE_NOISE ${"lorem ".repeat(400)}TAIL_MARKER`;
  const targetPara = "CRITICAL_MATCH_NEEDLE exact answer is 42.";
  dom.addEl("p", {}, { text: hugePre });
  dom.addEl("p", {}, { text: targetPara });
  dom.addEl("p", {}, { text: "Trailing paragraph content ".repeat(40) });

  const { dispatch } = dom.loadRuntime();
  const qRes = await dispatch({
    __agyRuntime: 1,
    op: "get_page_text",
    args: { query: "CRITICAL_MATCH_NEEDLE", maxChars: 900 },
  });
  assert.equal(qRes.ok, true);
  assert.ok(
    qRes.text.includes("CRITICAL_MATCH_NEEDLE exact answer is 42."),
    `Huge preceding paragraph must not crowd out query match:\n${qRes.text}`
  );
  assert.ok(qRes.text.includes("TAIL_MARKER"), "Trimmed preceding context should keep tail near match");

  // compat_exports.extractReadablePageTextInPage with small maxChars -> exact total_chars (no earlyStop truncation)
  const prevWin = globalThis.window;
  const prevDoc = globalThis.document;
  const prevLoc = globalThis.location;
  const prevNode = globalThis.Node;
  const prevGetCS = globalThis.getComputedStyle;
  globalThis.window = dom.win;
  globalThis.document = dom.doc;
  globalThis.location = dom.locationObj;
  globalThis.Node = { ELEMENT_NODE: 1, TEXT_NODE: 3, DOCUMENT_FRAGMENT_NODE: 11 };
  globalThis.getComputedStyle = dom.win.getComputedStyle.bind(dom.win);
  try {
    const full = compatExports.extractReadablePageTextInPage({ maxChars: 50000 });
    const slice = compatExports.extractReadablePageTextInPage({ maxChars: 500 });
    assert.equal(slice.has_more, true);
    assert.equal(
      slice.total_chars,
      full.total_chars,
      "compat_exports must report exact total_chars without earlyStop undercounting"
    );
    assert.ok(slice.total_chars > 2500);
  } finally {
    globalThis.window = prevWin;
    globalThis.document = prevDoc;
    globalThis.location = prevLoc;
    globalThis.Node = prevNode;
    globalThis.getComputedStyle = prevGetCS;
  }
});

test("Fix #6b (P1/P2): structured.ts strips multiline/multi-param MIME base64, rejects /document/d/e/ published URLs, and anchors gid=", async () => {
  const prevFetch = globalThis.fetch;
  try {
    // 1) Published Google Docs URL /document/d/e/... must NOT fetch /document/d/e/export!
    const fetchedUrls = [];
    globalThis.fetch = async (u) => {
      fetchedUrls.push(String(u));
      return { ok: true, text: async () => "should not be called" };
    };
    const pubDom = createAuditDom({
      url: "https://docs.google.com/document/d/e/2PACX-1vSomePublishedDocId/pub",
    });
    pubDom.addEl("p", {}, { text: "Published doc body" });
    const pubRt = pubDom.loadRuntime();
    const pubRes = await pubRt.dispatch({
      __agyRuntime: 1,
      op: "extract_structured",
      args: { kind: "google_workspace" },
    });
    assert.equal(pubRes.ok, true);
    assert.equal(pubRes.detected, false);
    assert.equal(fetchedUrls.length, 0, "Published /document/d/e/... URL must NOT attempt /d/e/export fetch");

    // 2) Sheets URL with decoy mygid=999 and real #gid=42 -> anchored gid= selects 42!
    const sheetUrls = [];
    globalThis.fetch = async (u) => {
      sheetUrls.push(String(u));
      return {
        ok: true,
        text: async () => "ColA,ColB\n1,2\n",
      };
    };
    const sheetDom = createAuditDom({
      url: "https://docs.google.com/spreadsheets/d/1AbCdEfGhIjKlMnOpQrStUv/edit?mygid=999#gid=42",
    });
    const sheetRt = sheetDom.loadRuntime();
    const sheetRes = await sheetRt.dispatch({
      __agyRuntime: 1,
      op: "extract_structured",
      args: { kind: "google_workspace" },
    });
    assert.equal(sheetRes.ok, true);
    assert.equal(sheetUrls.length, 1);
    assert.ok(sheetUrls[0].includes("gid=42"), `Expected gid=42 in export URL, got ${sheetUrls[0]}`);
    assert.equal(sheetUrls[0].includes("999"), false, `Must ignore decoy mygid=999: ${sheetUrls[0]}`);

    // 3) Multiline base64 + multi-param MIME header stripped from Google Doc export
    const multilineMd = [
      "# Spec",
      `![logo](data:image/svg+xml;charset=utf-8;base64,${"PHN2ZyB4bWxucz0i".repeat(4)}\n${"aHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciPg==".repeat(2)})`,
      "",
      `[image1]: <data:image/png;base64,${"iVBORw0KGgoAAAANSUhEUgAA".repeat(3)}\n${"AAUAAAAFCAYAAACNbyblAAAAHElEQVQI12P4".repeat(2)}>`,
      "Real body content",
    ].join("\n");
    globalThis.fetch = async () => ({
      ok: true,
      text: async () => multilineMd,
    });
    const docDom = createAuditDom({
      url: "https://docs.google.com/document/d/1AbCdEfGhIjKlMnOpQrStUv/edit",
    });
    const docRt = docDom.loadRuntime();
    const docRes = await docRt.dispatch({
      __agyRuntime: 1,
      op: "extract_structured",
      args: { kind: "google_workspace" },
    });
    assert.equal(docRes.ok, true);
    const mdText = docRes.text || "";
    assert.ok(mdText.includes("Real body content"), `Missing doc text in ${JSON.stringify(docRes)}`);
    assert.equal(mdText.includes("PHN2Zy"), false, `Multiline SVG base64 blob was not stripped:\n${mdText}`);
    assert.equal(mdText.includes("iVBORw0KGgo"), false, `Multiline PNG ref base64 blob was not stripped:\n${mdText}`);
    assert.ok(mdText.includes("[image omitted]"));
  } finally {
    globalThis.fetch = prevFetch;
  }
});

// ---------------------------------------------------------------------------
// 7. P1/P2 — Favicon Badges, Settings Focus, @-Mentions CSP/UX & send_lifecycle
// ---------------------------------------------------------------------------

test("Fix #7a (P1/P2): favicon_badge _tabBadgeGen aborts stale writes/timers & handleFaviconRestoreAlarm skips active turns and pending handoffs", async () => {
  const prevChrome = globalThis.chrome;
  let releaseFirstTabGet;
  let getCallCount = 0;
  const executedFuncs = [];

  globalThis.chrome = {
    tabs: {
      async get(tabId) {
        getCallCount += 1;
        if (getCallCount === 1) {
          await new Promise((r) => {
            releaseFirstTabGet = r;
          });
        }
        return { id: tabId, url: "https://app.example.com/work" };
      },
    },
    scripting: {
      async executeScript({ func, args }) {
        executedFuncs.push({ name: func.name, args });
        return [{ result: { ok: true } }];
      },
    },
    alarms: {
      create() {},
      clear() {},
    },
  };

  try {
    // Launch a slow "active" badge write on tab 77
    const slowWrite = setTabFaviconBadge(77, "active");
    // Before slowWrite finishes chrome.tabs.get, restoreTabFaviconBadge bumps generation!
    const restoreRes = await restoreTabFaviconBadge(77);
    assert.equal(restoreRes.ok, true);
    const genAfterRestore = getTabBadgeGen(77);

    // Now unblock slowWrite -> it MUST detect generation mismatch and abort WITHOUT calling executeScript!
    releaseFirstTabGet();
    const staleRes = await slowWrite;
    assert.equal(staleRes.skipped, true);
    assert.equal(staleRes.reason, "stale_generation");
    assert.equal(getTabBadgeGen(77), genAfterRestore);
    assert.equal(
      executedFuncs.filter((x) => x.name === "applyFaviconBadgeInPage").length,
      0,
      "Stale applyFaviconBadgeInPage must NOT run after newer restore bumped generation"
    );

    // Deliverable auto-restore timer aborted when newer bumpTabBadgeGen occurs
    let autoRestored = 0;
    const delivRes = await setTabFaviconBadge(88, "deliverable", {
      autoRestoreMs: 25,
      onAutoRestore: () => {
        autoRestored += 1;
      },
    });
    assert.equal(delivRes.ok, true);
    bumpTabBadgeGen(88);
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(autoRestored, 0, "Stale deliverable auto-restore timer must abort after generation bump");

    // sw_lifecycle.handleFaviconRestoreAlarm skips when tab is owned by active turn OR pending handoff
    const state = createSwState();
    const lc = createSwLifecycle({
      state,
      policy: new ExtensionPolicy(),
      cdp: { isConnected: () => false },
      hub: {},
    });
    executedFuncs.length = 0;

    // Active turn owns tab 91 -> alarm must skip restore!
    upsertActiveTurn(state, { chatId: "c1", sessionKey: "chat:c1", tabId: 91 });
    const alarmActive = await lc.ui.handleFaviconRestoreAlarm(`${FAVICON_RESTORE_ALARM_PREFIX}91`);
    assert.equal(alarmActive, false);

    // Pending handoff approval owns tab 92 -> alarm must skip restore!
    state.pendingApprovals.set("ap-1", { id: "ap-1", tabId: 92, type: "handoff" });
    const alarmHandoff = await lc.ui.handleFaviconRestoreAlarm(`${FAVICON_RESTORE_ALARM_PREFIX}92`);
    assert.equal(alarmHandoff, false);
    assert.equal(executedFuncs.length, 0);
  } finally {
    globalThis.chrome = prevChrome;
  }
});

test("Fix #7b (P1/P2): applyFaviconBadgeInPage / restoreFaviconBadgeInPage enforce origin check, /favicon.ico restore fallback, fresh snapshot refresh, and blockedURI check", async () => {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevLoc = globalThis.location;
  const prevImg = globalThis.Image;

  const headChildren = [];
  const docListeners = new Map();

  function makeLink(attrs = {}) {
    const map = new Map(Object.entries(attrs));
    const el = {
      tagName: "LINK",
      rel: attrs.rel || "icon",
      href: attrs.href || "",
      parentNode: head,
      getAttribute(k) {
        return map.has(k) ? map.get(k) : null;
      },
      setAttribute(k, v) {
        map.set(k, String(v));
        if (k === "rel") el.rel = String(v);
        if (k === "href") el.href = String(v);
      },
      remove() {
        const idx = headChildren.indexOf(el);
        if (idx >= 0) headChildren.splice(idx, 1);
      },
    };
    return el;
  }

  const head = {
    appendChild(el) {
      el.parentNode = head;
      headChildren.push(el);
      return el;
    },
  };

  const doc = {
    head,
    documentElement: head,
    title: "App",
    createElement(tag) {
      if (tag === "canvas") {
        return {
          width: 0,
          height: 0,
          getContext() {
            return {
              clearRect() {},
              fillRect() {},
              strokeRect() {},
              drawImage() {},
              beginPath() {},
              moveTo() {},
              lineTo() {},
              arc() {},
              fill() {},
              stroke() {},
              fillText() {},
            };
          },
          toDataURL() {
            return "data:image/png;base64,BADGE_DATA_URL_123";
          },
        };
      }
      return makeLink();
    },
    querySelectorAll(sel) {
      if (sel === 'link[data-agy-badge="1"]') {
        return headChildren.filter((el) => el.getAttribute("data-agy-badge") === "1");
      }
      if (sel === 'link[data-agy-restore-fallback="1"]') {
        return headChildren.filter((el) => el.getAttribute("data-agy-restore-fallback") === "1");
      }
      if (sel.startsWith('link[rel~="icon"]') || sel.startsWith('link[rel*="icon"]')) {
        return headChildren.filter(
          (el) =>
            /\bicon\b/i.test(el.rel || "") &&
            (!sel.includes(':not([data-agy-badge="1"])') || el.getAttribute("data-agy-badge") !== "1") &&
            (!sel.includes(':not([data-agy-restore-fallback="1"])') ||
              el.getAttribute("data-agy-restore-fallback") !== "1")
        );
      }
      return [];
    },
    addEventListener(type, fn) {
      if (!docListeners.has(type)) docListeners.set(type, new Set());
      docListeners.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      docListeners.get(type)?.delete(fn);
    },
  };

  const imageLoads = [];
  class FakeImage {
    set src(val) {
      imageLoads.push(val);
      this._src = val;
      setTimeout(() => this.onerror?.(), 0);
    }
    get src() {
      return this._src;
    }
  }

  const loc = { href: "https://example.com/app", origin: "https://example.com" };
  const win = {
    location: loc,
    document: doc,
    addEventListener() {},
    removeEventListener() {},
  };

  globalThis.document = doc;
  globalThis.window = win;
  globalThis.location = loc;
  globalThis.Image = FakeImage;

  try {
    // 1) Prefix-spoofed favicon URL (https://example.com.evil.org/fav.png) MUST NOT load as same-origin Image!
    headChildren.push(makeLink({ rel: "icon", href: "https://example.com.evil.org/fav.png" }));
    const res1 = await applyFaviconBadgeInPage("active");
    assert.equal(res1.ok, true);
    assert.equal(
      imageLoads.length,
      0,
      `Prefix-spoofed origin https://example.com.evil.org must NOT pass same-origin check: ${imageLoads}`
    );

    // 2) Unrelated securitypolicyviolation blockedURI must NOT set cspBlocked; matching badge data URL DOES
    for (const fn of docListeners.get("securitypolicyviolation") || []) {
      fn({ effectiveDirective: "img-src", blockedURI: "https://tracker.thirdparty.test/pixel.gif" });
    }
    assert.equal(
      globalThis[Symbol.for("agy.orig_favicon_badge.v1")].cspBlocked,
      false,
      "Unrelated CSP violation must NOT set cspBlocked"
    );
    for (const fn of docListeners.get("securitypolicyviolation") || []) {
      fn({ effectiveDirective: "img-src", blockedURI: "data:image/png;base64,BADGE_DATA_URL_123" });
    }
    assert.equal(
      globalThis[Symbol.for("agy.orig_favicon_badge.v1")].cspBlocked,
      true,
      "Matching badge data URL CSP violation must set cspBlocked"
    );

    // Restore cleans badge and restores original link
    restoreFaviconBadgeInPage();
    assert.equal(headChildren.some((el) => el.getAttribute("data-agy-badge") === "1"), false);
    assert.equal(headChildren.length, 1);

    // 3) Refresh snapshot on fresh badge apply when SPA added a new <link rel="icon"> after restore
    headChildren.length = 0;
    headChildren.push(makeLink({ rel: "icon", href: "https://example.com/new-spa-icon.png" }));
    await applyFaviconBadgeInPage("handoff");
    assert.equal(
      globalThis[Symbol.for("agy.orig_favicon_badge.v1")].origHref,
      "https://example.com/new-spa-icon.png",
      "Fresh badge apply must refresh non-badge <link> snapshot"
    );
    restoreFaviconBadgeInPage();

    // 4) When page had ZERO original <link rel="icon">, restore inserts temporary /favicon.ico fallback
    headChildren.length = 0;
    await applyFaviconBadgeInPage("active");
    const restoreEmpty = restoreFaviconBadgeInPage();
    assert.equal(restoreEmpty.ok, true);
    const fallbackLink = headChildren.find(
      (el) => el.getAttribute("data-agy-restore-fallback") === "1"
    );
    assert.ok(fallbackLink, "Restore with 0 original links must insert /favicon.ico fallback link");
    assert.equal(fallbackLink.getAttribute("href"), "/favicon.ico");
  } finally {
    delete globalThis[Symbol.for("agy.orig_favicon_badge.v1")];
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
    globalThis.location = prevLoc;
    globalThis.Image = prevImg;
  }
});

test("Fix #7c (P1/P2): views.js permRenderSeq prevents stale overwrite and restores keyboard focus to [data-perm-id]", async () => {
  const prevDoc = globalThis.document;
  const prevChrome = globalThis.chrome;

  const doc = {
    activeElement: null,
    getElementById() {
      return null;
    },
    createElement(tag) {
      const attrs = new Map();
      const listeners = new Map();
      const el = {
        tagName: tag.toUpperCase(),
        className: "",
        type: "",
        disabled: false,
        dataset: {},
        childNodes: [],
        _text: "",
        get textContent() {
          return this._text;
        },
        set textContent(v) {
          this._text = String(v ?? "");
          if (this._text === "") this.childNodes = [];
        },
        setAttribute(k, v) {
          attrs.set(k, String(v));
        },
        getAttribute(k) {
          return attrs.has(k) ? attrs.get(k) : null;
        },
        appendChild(c) {
          this.childNodes.push(c);
          return c;
        },
        addEventListener(type, fn) {
          if (!listeners.has(type)) listeners.set(type, []);
          listeners.get(type).push(fn);
        },
        async click() {
          for (const fn of listeners.get("click") || []) {
            await fn();
          }
        },
        focus() {
          doc.activeElement = el;
        },
        querySelector(sel) {
          const m = /^\[data-perm-id="([^"]+)"\]$/.exec(sel);
          if (!m) return null;
          const target = m[1];
          const stack = [...this.childNodes];
          while (stack.length) {
            const n = stack.shift();
            if (n.getAttribute?.("data-perm-id") === target) return n;
            if (n.childNodes) stack.push(...n.childNodes);
          }
          return null;
        },
      };
      return el;
    },
  };

  let callRound = 0;
  const firstRoundResolvers = [];
  let bookmarksGranted = false;

  globalThis.document = doc;
  globalThis.chrome = {
    permissions: {
      async contains({ permissions }) {
        const p = permissions[0];
        if (callRound === 1) {
          await new Promise((r) => {
            firstRoundResolvers.push(r);
          });
          return false; // stale snapshot!
        }
        return p === "bookmarks" ? bookmarksGranted : false;
      },
      async request({ permissions }) {
        if (permissions[0] === "bookmarks") {
          bookmarksGranted = true;
          return true;
        }
        return false;
      },
      async remove() {
        bookmarksGranted = false;
        return true;
      },
    },
  };

  try {
    const listEl = doc.createElement("div");
    const feedbackEl = doc.createElement("div");
    const views = createViewsController({
      els: { optionalPermissionsList: listEl, optionalPermissionsFeedback: feedbackEl },
      st: createSidepanelState({ isMac: false }),
      sendToBg: () => {},
      showTransientNotice: () => {},
      onSelectChat: () => {},
      onDeleteChat: () => {},
      onOpenAutomationModal: () => {},
    });

    // 1) Overlapping renders: start slow render #1, then complete fast render #2 -> render #1 MUST bail out!
    callRound = 1;
    const staleRender = views.renderOptionalPermissionsView();
    callRound = 2;
    bookmarksGranted = true;
    await views.renderOptionalPermissionsView();
    assert.equal(listEl.querySelector('[data-perm-id="bookmarks"]')?.textContent, "Revoke");

    firstRoundResolvers.forEach((r) => r());
    await staleRender;
    assert.equal(
      listEl.querySelector('[data-perm-id="bookmarks"]')?.textContent,
      "Revoke",
      "Stale renderOptionalPermissionsView must NOT overwrite newer render"
    );

    // 2) Focus preservation across click (even though button gets disabled/blurred during async request)
    bookmarksGranted = false;
    await views.renderOptionalPermissionsView();
    const bmBtn = listEl.querySelector('[data-perm-id="bookmarks"]');
    assert.ok(bmBtn);
    bmBtn.focus();
    assert.equal(doc.activeElement, bmBtn);

    // Simulate Chrome blurring a disabled button when actionBtn.disabled = true runs
    const origClick = bmBtn.click.bind(bmBtn);
    Object.defineProperty(bmBtn, "disabled", {
      get() {
        return this._disabled;
      },
      set(v) {
        this._disabled = Boolean(v);
        if (this._disabled && doc.activeElement === bmBtn) doc.activeElement = null;
      },
    });

    await origClick();
    const newBmBtn = listEl.querySelector('[data-perm-id="bookmarks"]');
    assert.ok(newBmBtn && newBmBtn !== bmBtn);
    assert.equal(newBmBtn.textContent, "Revoke");
    assert.equal(
      doc.activeElement,
      newBmBtn,
      "Keyboard focus must be restored to [data-perm-id='bookmarks'] after re-render"
    );
  } finally {
    globalThis.document = prevDoc;
    globalThis.chrome = prevChrome;
  }
});

test("Fix #7d (P1/P2): dom_controls CSP-safe resolveRenderFaviconSrc, delegated mousedown across repaint, composer click/keyup caret sync & sanitizeMentionedTabs URL check", () => {
  const prevDoc = globalThis.document;
  const prevChrome = globalThis.chrome;
  const prevLoc = globalThis.location;

  try {
    // 1) resolveRenderFaviconSrc strictly rejects raw http:/https: fallback, allows data:/blob:/same-origin
    globalThis.chrome = undefined;
    globalThis.location = {
      href: "chrome-extension://extabc/sidepanel.html",
      origin: "chrome-extension://extabc",
    };

    assert.equal(
      resolveRenderFaviconSrc({
        url: "https://github.com/org/repo",
        favIconUrl: "https://github.githubassets.com/favicons/favicon.png",
      }),
      "",
      "Must NEVER fall back to raw https: favicon URL (MV3 CSP violation)"
    );
    assert.equal(
      resolveRenderFaviconSrc({
        url: "http://example.com/",
        favIconUrl: "http://example.com/favicon.ico",
      }),
      "",
      "Must NEVER fall back to raw http: favicon URL"
    );
    assert.equal(
      resolveRenderFaviconSrc({
        url: "https://example.com/",
        favIconUrl: "data:image/png;base64,iVBORw0KGgo=",
      }),
      "data:image/png;base64,iVBORw0KGgo="
    );
    assert.equal(
      resolveRenderFaviconSrc({
        url: "https://example.com/",
        favIconUrl: "blob:chrome-extension://extabc/550e8400-e29b-41d4-a716-446655440000",
      }),
      "blob:chrome-extension://extabc/550e8400-e29b-41d4-a716-446655440000"
    );
    assert.equal(
      resolveRenderFaviconSrc({
        url: "https://example.com/",
        favIconUrl: "blob:https://evil.example/uuid",
      }),
      "",
      "Cross-origin blob URL must be rejected"
    );
    assert.equal(
      resolveRenderFaviconSrc({
        url: "https://example.com/",
        favIconUrl: "chrome-extension://extabc/icons/icon16.png",
      }),
      "chrome-extension://extabc/icons/icon16.png"
    );
    assert.equal(
      resolveRenderFaviconSrc({
        url: "https://example.com/",
        favIconUrl: "chrome-extension://otherext/icons/icon16.png",
      }),
      ""
    );

    // 2) Delegated mousedown on els.mentionMenu with ev.preventDefault() survives async setCandidates repaint
    const makeNode = (tag) => {
      const attrs = new Map();
      const listeners = new Map();
      const classes = new Set();
      const node = {
        tagName: tag.toUpperCase(),
        id: "",
        title: "",
        value: "",
        selectionStart: 0,
        dataset: {},
        style: {},
        childNodes: [],
        parentNode: null,
        parentElement: null,
        classList: {
          add: (...c) => c.forEach((x) => classes.add(x)),
          remove: (...c) => c.forEach((x) => classes.delete(x)),
          contains: (c) => classes.has(c),
          toggle: (c, f) => (f === undefined ? (classes.has(c) ? classes.delete(c) : classes.add(c)) : f ? classes.add(c) : classes.delete(c)),
        },
        set className(s) {
          classes.clear();
          String(s || "").split(/\s+/).filter(Boolean).forEach((x) => classes.add(x));
        },
        get className() {
          return [...classes].join(" ");
        },
        set textContent(v) {
          if (v === "") this.childNodes = [];
          this._text = String(v ?? "");
        },
        get textContent() {
          return this._text || "";
        },
        setAttribute(k, v) {
          attrs.set(k, String(v));
        },
        getAttribute(k) {
          return attrs.has(k) ? attrs.get(k) : null;
        },
        removeAttribute(k) {
          attrs.delete(k);
        },
        appendChild(c) {
          c.parentNode = this;
          c.parentElement = this;
          this.childNodes.push(c);
          return c;
        },
        append(...items) {
          for (const it of items) this.appendChild(it);
        },
        addEventListener(type, fn) {
          if (!listeners.has(type)) listeners.set(type, new Set());
          listeners.get(type).add(fn);
        },
        removeEventListener(type, fn) {
          listeners.get(type)?.delete(fn);
        },
        dispatchEvent(ev) {
          for (const fn of listeners.get(ev.type) || []) fn(ev);
        },
        querySelectorAll(sel) {
          const cls = sel.startsWith(".") ? sel.slice(1) : "";
          const out = [];
          const walk = (n) => {
            for (const c of n.childNodes || []) {
              if (cls && c.classList?.contains(cls)) out.push(c);
              walk(c);
            }
          };
          walk(this);
          return out;
        },
        setSelectionRange(a) {
          this.selectionStart = a;
        },
        focus() {},
      };
      return node;
    };

    const docListeners = new Map();
    globalThis.document = {
      createElement: (tag) => makeNode(tag),
      addEventListener(type, fn) {
        if (!docListeners.has(type)) docListeners.set(type, new Set());
        docListeners.get(type).add(fn);
      },
      removeEventListener(type, fn) {
        docListeners.get(type)?.delete(fn);
      },
    };

    const mentionMenuEl = makeNode("div");
    mentionMenuEl.classList.add("hidden");
    const slashMenuEl = makeNode("div");
    slashMenuEl.classList.add("hidden");
    const promptInput = makeNode("textarea");

    const selected = [];
    const ctrl = createMentionMenuController({
      els: { mentionMenu: mentionMenuEl, slashMenu: slashMenuEl, promptInput },
      requestCandidates: () => {},
      onSelectMention: (item) => selected.push(item),
    });

    const tabList = [
      { id: 501, title: "Alpha PR", url: "https://github.com/org/alpha", host: "github.com" },
      { id: 502, title: "Beta Doc", url: "https://docs.google.com/d/beta", host: "docs.google.com" },
    ];
    ctrl.setCandidates(tabList);
    promptInput.value = "@";
    promptInput.selectionStart = 1;
    ctrl.render(promptInput.value, 1);

    const oldButtons = mentionMenuEl.querySelectorAll(".mention-item");
    const oldTab501Btn = oldButtons.find((b) => b.getAttribute("data-tab-id") === "501");
    assert.ok(oldTab501Btn, "Tab button must expose data-tab-id attribute");
    assert.ok(oldTab501Btn.getAttribute("data-idx") !== null, "Mention button must expose data-idx");

    // Async repaint replaces DOM buttons with a reordered list before the user's mousedown settles!
    ctrl.setCandidates([tabList[1], tabList[0]]);

    let prevented = false;
    mentionMenuEl.dispatchEvent({
      type: "mousedown",
      button: 0,
      target: oldTab501Btn,
      preventDefault() {
        prevented = true;
      },
    });
    assert.equal(prevented, true, "Delegated mousedown must call ev.preventDefault()");
    assert.equal(selected.length, 1);
    assert.equal(selected[0].tabId, 501, "Must select tab 501 by data-tab-id even across async repaint");
    ctrl.destroy();

    // 3) composer.js re-evaluates mentionMenu.render on click & keyup caret movement
    const renderCalls = [];
    let mentionOpen = false;
    const composerInput = makeNode("textarea");
    const composerForm = makeNode("form");
    const composer = createComposerController({
      els: {
        promptInput: composerInput,
        chatForm: composerForm,
        contextChipsBar: makeNode("div"),
        modelSelect: makeNode("select"),
      },
      st: createSidepanelState({ isMac: false }),
      chat: {
        createScreenshotSrc: () => "",
        setLastUserPromptText: () => "",
        pinAutoScroll: () => {},
        appendMessage: () => {},
        scrollToBottom: () => {},
        resetActiveTurnBuffers: () => {},
        beginThinkingTurn: () => {},
      },
      voice: { isListening: () => false },
      lightbox: { open: () => {} },
      slashMenu: {
        render: () => {},
        close: () => {},
        isOpen: () => false,
        handleKeyDown: () => false,
        expandShortcut: (s) => s,
      },
      mentionMenu: {
        render: (val, pos) => {
          renderCalls.push({ val, pos });
          mentionOpen = true;
        },
        close: () => {
          mentionOpen = false;
        },
        isOpen: () => mentionOpen,
        handleKeyDown: () => false,
      },
      appRootEl: null,
      sendToBg: () => {},
      showTransientNotice: () => {},
      setTurnStateText: () => {},
      setRunningState: () => {},
      switchView: () => {},
    });
    composer.bindEvents();

    composerInput.value = "Compare @git with @docs";
    composerInput.selectionStart = 12; // inside @git
    composerInput.dispatchEvent({ type: "click" });
    assert.deepEqual(renderCalls[renderCalls.length - 1], { val: "Compare @git with @docs", pos: 12 });

    composerInput.selectionStart = 23; // inside @docs
    composerInput.dispatchEvent({ type: "keyup", key: "ArrowRight" });
    assert.deepEqual(renderCalls[renderCalls.length - 1], { val: "Compare @git with @docs", pos: 23 });

    // Keyup on Escape or ArrowDown while menu open MUST NOT re-trigger render
    const countBeforeIgnore = renderCalls.length;
    composerInput.dispatchEvent({ type: "keyup", key: "ArrowDown" });
    composerInput.dispatchEvent({ type: "keyup", key: "Escape" });
    assert.equal(renderCalls.length, countBeforeIgnore);

    // 4) send_lifecycle.js sanitizeMentionedTabs rejects empty/missing URLs & non-http(s) URLs
    const pol = new ExtensionPolicy();
    const cleaned = sanitizeMentionedTabs(
      [
        { id: 1, title: "Empty URL", url: "" },
        { id: 2, title: "Spaces URL", url: "   " },
        { id: 3, title: "Chrome URL", url: "chrome://settings" },
        { id: 4, title: "Valid Tab", url: "https://example.com/ok" },
      ],
      pol
    );
    assert.deepEqual(cleaned, [{ id: 4, title: "Valid Tab", url: "https://example.com/ok" }]);

    // createMentionFaviconElement on cross-origin https without chrome -> renders fallback badge (not <img>)
    const el = createMentionFaviconElement({
      host: "github.com",
      url: "https://github.com/org/repo",
      favIconUrl: "https://github.githubassets.com/favicons/favicon.png",
    });
    assert.equal(el.tagName, "SPAN");
  } finally {
    globalThis.document = prevDoc;
    globalThis.chrome = prevChrome;
    globalThis.location = prevLoc;
  }
});
