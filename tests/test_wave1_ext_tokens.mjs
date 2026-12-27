// Wave 1 Worker B: Unified browser_read_page defaults & zero-change diff signal,
// text_extract 8K default cap + offset & query pagination, and adaptive screenshot
// detail presets + Claude-style 28px patch-budget downscaler + JPEG quality backoff.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

import { CdpManager } from "../extension/lib/cdp.js";
import {
  DEFAULT_JPEG_MAX_BYTES,
  JPEG_QUALITY_BACKOFF_LADDER,
  SCREENSHOT_DETAIL_PRESETS,
  captureScaled,
  captureScreenshot,
  computePatchBudgetDimensions,
  estimateGeminiVisionTiles,
  resolveScreenshotDetailPreset,
} from "../extension/lib/cdp/screenshots.js";
import { clearTabFrameCache, readUnifiedMultiFrameSnapshot } from "../extension/lib/content_rpc.js";
import { ExtensionPolicy } from "../extension/lib/policy.js";
import { createSwState } from "../extension/lib/sw_state.js";
import { executeTool } from "../extension/lib/tool_executor.js";

const ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const RUNTIME_SRC = readFileSync(resolve(ROOT, "extension/dist/content_runtime.js"), "utf8");

async function withGlobals(overrides, fn) {
  const saved = new Map();
  for (const [k, v] of Object.entries(overrides)) {
    saved.set(k, Object.prototype.hasOwnProperty.call(globalThis, k) ? globalThis[k] : undefined);
    if (v === undefined) delete globalThis[k];
    else globalThis[k] = v;
  }
  try {
    return await fn();
  } finally {
    for (const [k, prev] of saved.entries()) {
      if (prev === undefined) delete globalThis[k];
      else globalThis[k] = prev;
    }
  }
}

function makeFakePngBase64(width, height, totalBytes = 64) {
  const buf = Buffer.alloc(Math.max(33, Math.round(totalBytes)));
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(buf, 0);
  buf.writeUInt32BE(13, 8);
  buf.write("IHDR", 12, "ascii");
  buf.writeUInt32BE(width, 16);
  buf.writeUInt32BE(height, 20);
  return buf.toString("base64");
}

function makeFakeJpegBase64(width, height, totalBytes = 64) {
  // Minimal valid JPEG SOI + SOF0 header so parseImageDimensions/base64ImageDimensions decodes width & height
  const size = Math.max(20, Math.round(totalBytes));
  const buf = Buffer.alloc(size, 0x42);
  buf[0] = 0xff;
  buf[1] = 0xd8; // SOI
  buf[2] = 0xff;
  buf[3] = 0xc0; // SOF0
  buf.writeUInt16BE(11, 4); // segment length
  buf[6] = 8; // precision
  buf.writeUInt16BE(Math.max(1, Math.min(65535, Math.round(height))), 7);
  buf.writeUInt16BE(Math.max(1, Math.min(65535, Math.round(width))), 9);
  buf[11] = 3; // components
  return buf.toString("base64");
}

// ---------------------------------------------------------------------------
// Compact Mock DOM VM Factory for testing compiled extension/dist/content_runtime.js
// ---------------------------------------------------------------------------

function createMockDomVm({ url = "https://app.example.com/docs", title = "Docs", innerWidth = 1280, innerHeight = 800 } = {}) {
  const messageListeners = [];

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
        cur = cur.parentNode;
      }
      return false;
    }
    getRootNode() {
      let cur = this;
      while (cur && cur.parentNode) cur = cur.parentNode;
      return cur || this.ownerDocument;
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

  class MockElement extends MockNode {
    constructor(tag, ownerDocument, opts = {}) {
      super(1, ownerDocument);
      this.tagName = String(tag).toUpperCase();
      this.nodeName = this.tagName;
      this._attrs = new Map();
      for (const [k, v] of Object.entries(opts.attrs || {})) {
        this._attrs.set(k.toLowerCase(), String(v));
      }
      this.id = this._attrs.get("id") || "";
      this.className = this._attrs.get("class") || "";
      this.type = this._attrs.get("type") || "";
      this.name = this._attrs.get("name") || "";
      this.value = opts.value ?? "";
      this.disabled = Boolean(opts.disabled);
      this.isContentEditable = Boolean(opts.contentEditable);
      this._rect = {
        left: opts.rect?.left ?? 20,
        top: opts.rect?.top ?? 20,
        width: opts.rect?.width ?? 200,
        height: opts.rect?.height ?? 32,
      };
      this._style = {
        display: "block",
        visibility: "visible",
        opacity: "1",
        fontSize: "14px",
        color: "rgb(17, 17, 17)",
        backgroundColor: "rgba(0, 0, 0, 0)",
        pointerEvents: "auto",
        overflow: "visible",
        overflowX: "visible",
        overflowY: "visible",
        cursor: this.tagName === "BUTTON" || this.tagName === "A" ? "pointer" : "auto",
        position: "static",
        ...opts.style,
      };
      if (opts.text !== undefined) {
        this.appendChild(new MockText(opts.text, ownerDocument));
      }
    }
    get children() {
      return this.childNodes.filter((n) => n.nodeType === 1);
    }
    get textContent() {
      return this.childNodes.map((c) => c.textContent || "").join("");
    }
    set textContent(v) {
      this.childNodes = [];
      if (v != null && String(v) !== "") this.appendChild(new MockText(String(v), this.ownerDocument));
    }
    get innerText() {
      return this.textContent;
    }
    appendChild(child) {
      child.parentNode = this;
      child.parentElement = this;
      this.childNodes.push(child);
      return child;
    }
    getAttribute(k) {
      const v = this._attrs.get(String(k).toLowerCase());
      return v === undefined ? null : v;
    }
    setAttribute(k, v) {
      const lk = String(k).toLowerCase();
      this._attrs.set(lk, String(v));
      if (lk === "id") this.id = String(v);
      if (lk === "class") this.className = String(v);
    }
    hasAttribute(k) {
      return this._attrs.has(String(k).toLowerCase());
    }
    getBoundingClientRect() {
      const r = this._rect;
      return {
        left: r.left,
        top: r.top,
        width: r.width,
        height: r.height,
        right: r.left + r.width,
        bottom: r.top + r.height,
        x: r.left,
        y: r.top,
      };
    }
    matches(sel) {
      const s = String(sel || "").trim();
      if (s === "[inert]") return this.hasAttribute("inert");
      if (s.startsWith("#")) return this.id === s.slice(1);
      if (s.startsWith(".")) return this.className.split(/\s+/).includes(s.slice(1));
      return this.tagName.toLowerCase() === s.toLowerCase();
    }
    closest(sel) {
      let cur = this;
      while (cur && cur.nodeType === 1) {
        if (cur.matches(sel)) return cur;
        cur = cur.parentElement;
      }
      return null;
    }
    querySelector(sel) {
      for (const ch of this.children) {
        if (ch.matches(sel)) return ch;
        const found = ch.querySelector(sel);
        if (found) return found;
      }
      return null;
    }
    querySelectorAll(sel) {
      const out = [];
      for (const ch of this.children) {
        if (ch.matches(sel)) out.push(ch);
        out.push(...ch.querySelectorAll(sel));
      }
      return out;
    }
    getElementsByTagName(tag) {
      const up = String(tag).toUpperCase();
      const out = [];
      for (const ch of this.children) {
        if (up === "*" || ch.tagName === up) out.push(ch);
        out.push(...ch.getElementsByTagName(tag));
      }
      return out;
    }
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

  const doc = {
    nodeType: 9,
    title,
    contentType: "text/html",
    activeElement: null,
    createElement(tag, opts = {}) {
      return new MockElement(tag, doc, opts);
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
    elementFromPoint() {
      return null;
    },
    elementsFromPoint() {
      return [];
    },
  };
  doc.documentElement = new MockElement("html", doc, {
    rect: { left: 0, top: 0, width: innerWidth, height: 1800 },
  });
  doc.documentElement.scrollHeight = 1800;
  doc.documentElement.scrollTop = 0;
  doc.documentElement.clientWidth = innerWidth;
  doc.documentElement.clientHeight = innerHeight;
  doc.body = new MockElement("body", doc, {
    rect: { left: 0, top: 0, width: innerWidth, height: 1800 },
  });
  doc.documentElement.appendChild(doc.body);
  doc.scrollingElement = doc.documentElement;

  const win = {
    innerWidth,
    innerHeight,
    scrollX: 0,
    scrollY: 0,
    devicePixelRatio: 2,
    document: doc,
    location: loc,
    HTMLInputElement: { prototype: MockElement.prototype },
    HTMLTextAreaElement: { prototype: MockElement.prototype },
    HTMLSelectElement: { prototype: MockElement.prototype },
    getComputedStyle(el) {
      return el?._style || {};
    },
    getSelection() {
      return null;
    },
    scrollBy() {},
    matchMedia: () => ({ matches: false }),
  };
  win.self = win;
  win.top = win;
  doc.defaultView = win;

  const sandbox = {
    window: win,
    document: doc,
    location: loc,
    chrome: {
      dom: { openOrClosedShadowRoot: () => null },
      runtime: { onMessage: { addListener: (fn) => messageListeners.push(fn) } },
    },
    URL,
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
  vm.runInContext(RUNTIME_SRC, ctx);

  return {
    doc,
    win,
    dispatch(msg) {
      const fn = vm.runInContext('globalThis[Symbol.for("agy.content_runtime_dispatch.v2")]', ctx);
      return fn(msg);
    },
  };
}

// ===========================================================================
// 1. Unified browser_read_page Defaults & Zero-Change Diff Signal
// ===========================================================================

test("W1-B.1: dom_snapshot defaults interactiveOnly=true, viewportOnly=true, snapshotMode='auto' & emits unchanged/changes_count in diff mode", async () => {
  const vmEnv = createMockDomVm({ url: "https://shop.example.com/catalog", title: "Catalog" });

  // Visible interactive button
  const btnBuy = vmEnv.doc.createElement("button", {
    attrs: { id: "buy-btn" },
    text: "Buy Now",
    rect: { left: 40, top: 100, width: 140, height: 40 },
  });
  // Non-interactive landmark + paragraph (omitted when interactiveOnly=true, included when interactiveOnly=false)
  const mainLandmark = vmEnv.doc.createElement("main", {
    attrs: { "aria-label": "Main Catalog" },
    rect: { left: 20, top: 60, width: 800, height: 600 },
  });
  const introP = vmEnv.doc.createElement("p", {
    text: "Welcome to our spring catalog narrative excerpt.",
    rect: { left: 40, top: 160, width: 500, height: 30 },
  });
  // Offscreen interactive button below 800px viewport (omitted when viewportOnly=true, included when viewportOnly=false)
  const btnFooter = vmEnv.doc.createElement("button", {
    attrs: { id: "footer-btn" },
    text: "Load Archive",
    rect: { left: 40, top: 1100, width: 160, height: 40 },
  });
  mainLandmark.appendChild(btnBuy);
  mainLandmark.appendChild(introP);
  mainLandmark.appendChild(btnFooter);
  vmEnv.doc.body.appendChild(mainLandmark);

  // 1a. First read_page with omitted args -> interactiveOnly=true, viewportOnly=true, snapshotMode="auto" (first visit => full)
  const snap1 = await vmEnv.dispatch({ __agyRuntime: 1, op: "read_page", framePrefix: "f0", args: {} });
  assert.equal(snap1.ok, true);
  assert.equal(snap1.snapshot_mode, "full");
  assert.equal(snap1.unchanged, undefined);
  assert.equal(snap1.changes_count, undefined);
  assert.match(snap1.snapshot, /button "Buy Now"/);
  assert.doesNotMatch(snap1.snapshot, /Load Archive/, "viewportOnly defaults true -> offscreen button omitted");
  assert.doesNotMatch(snap1.snapshot, /Visible Page Text Excerpt/, "interactiveOnly defaults true -> text summary omitted");

  // 1b. Second read_page with omitted args and NO DOM changes -> auto picks diff with unchanged:true, changes_count:0!
  const snap2 = await vmEnv.dispatch({ __agyRuntime: 1, op: "read_page", framePrefix: "f0", args: {} });
  assert.equal(snap2.ok, true);
  assert.equal(snap2.snapshot_mode, "diff");
  assert.equal(snap2.unchanged, true);
  assert.equal(snap2.changes_count, 0);
  assert.match(snap2.snapshot, /No interactive DOM changes/);

  // 1c. Explicit snapshot_mode="diff" with no changes also reports unchanged:true, changes_count:0
  const snapDiff = await vmEnv.dispatch({
    __agyRuntime: 1,
    op: "read_page",
    framePrefix: "f0",
    args: { snapshot_mode: "diff" },
  });
  assert.equal(snapDiff.snapshot_mode, "diff");
  assert.equal(snapDiff.unchanged, true);
  assert.equal(snapDiff.changes_count, 0);

  // 1d. Mutating DOM (add a visible button) -> auto picks diff with unchanged:false, changes_count:1
  const btnCart = vmEnv.doc.createElement("button", {
    attrs: { id: "cart-btn" },
    text: "Add to Cart",
    rect: { left: 200, top: 100, width: 140, height: 40 },
  });
  mainLandmark.appendChild(btnCart);
  const snap3 = await vmEnv.dispatch({ __agyRuntime: 1, op: "read_page", framePrefix: "f0", args: {} });
  assert.equal(snap3.snapshot_mode, "diff");
  assert.equal(snap3.unchanged, false);
  assert.equal(snap3.changes_count, 1);
  assert.match(snap3.snapshot, /\+ \[ref_f0_\d+\] button "Add to Cart"/);

  // 1e. Explicit interactive_only:false, viewport_only:false, snapshot_mode:"full" honors all explicit overrides
  const snapExplicit = await vmEnv.dispatch({
    __agyRuntime: 1,
    op: "read_page",
    framePrefix: "f0",
    args: { interactive_only: false, viewport_only: false, snapshot_mode: "full" },
  });
  assert.equal(snapExplicit.snapshot_mode, "full");
  assert.equal(snapExplicit.unchanged, undefined);
  assert.equal(snapExplicit.changes_count, undefined);
  assert.match(snapExplicit.snapshot, /button "Buy Now"/);
  assert.match(snapExplicit.snapshot, /button "Load Archive"/, "viewport_only:false must include offscreen controls");
  assert.match(snapExplicit.snapshot, /spring catalog narrative excerpt/, "interactive_only:false must include text summary");

  // 1f. find_elements still searches below the viewport and stays full mode (does not inherit viewportOnly=true)
  const foundOffscreen = await vmEnv.dispatch({
    __agyRuntime: 1,
    op: "find_elements",
    framePrefix: "f0",
    args: { query: "Load Archive" },
  });
  assert.equal(foundOffscreen.ok, true);
  assert.equal(foundOffscreen.snapshot_mode, "full");
  assert.ok(foundOffscreen.matches.some((m) => m.name === "Load Archive"));
});

test("W1-B.2: read_tools.js & content_rpc.js default interactive_only=true, viewport_only=true, snapshot_mode='auto' and aggregate OOPIF unchanged", async () => {
  const tabId = 404;
  clearTabFrameCache(tabId);
  const tab = { id: tabId, windowId: 1, active: true, url: "https://main.example.com/page", title: "Main", status: "complete" };
  const capturedRpcArgs = [];

  let childUnchanged = true;
  let childChanges = 0;

  const chromeMock = {
    tabs: {
      get: async () => ({ ...tab }),
      query: async () => [{ ...tab }],
      sendMessage: async (_tid, msg, opts = {}) => {
        if (msg.op === "ping") return { ok: true, pong: true };
        if (msg.op === "frame_rects") return { ok: true, frames: [] };
        if (msg.op === "read_page") {
          capturedRpcArgs.push({ frameId: opts.frameId ?? 0, args: msg.args });
          if ((opts.frameId ?? 0) === 0) {
            return {
              ok: true,
              url: tab.url,
              title: "Main",
              viewport: { css_width: 1280, css_height: 800, device_pixel_ratio: 2 },
              node_count: 2,
              snapshot_mode: msg.args.snapshotMode === "full" ? "full" : "diff",
              ...(msg.args.snapshotMode === "full" ? {} : { unchanged: true, changes_count: 0 }),
              snapshot: "Delta (0 changes of 2 elements):\n(No interactive DOM changes since previous snapshot)",
            };
          }
          return {
            ok: true,
            url: "https://widget.partner.example/embed",
            title: "Widget",
            viewport: { css_width: 400, css_height: 300, device_pixel_ratio: 2 },
            node_count: 1,
            snapshot_mode: "diff",
            unchanged: childUnchanged,
            changes_count: childChanges,
            snapshot: childUnchanged ? "Delta (0 changes of 1 elements):" : "+ [ref_f5_1] button \"Pay\"",
          };
        }
        return { ok: true };
      },
    },
    scripting: {
      executeScript: async () => [],
    },
    webNavigation: {
      getAllFrames: async () => [
        { frameId: 0, url: tab.url, parentFrameId: -1 },
        { frameId: 5, url: "https://widget.partner.example/embed", parentFrameId: 0 },
      ],
    },
  };

  const cdp = { attachedTabs: new Set(), getPendingDialog: () => null, ensureAttached: async () => false };
  const state = createSwState();
  state.showAgentOverlay = false;
  state.autoGroupTabs = false;
  const policy = new ExtensionPolicy({ mode: "balanced" });
  const ctx = { state, policy, cdp };

  await withGlobals({ chrome: chromeMock }, async () => {
    // 2a. Omitted args via executeTool("browser_read_page", {}) -> interactiveOnly:true, viewportOnly:true, snapshotMode:"auto"
    const resDefault = await executeTool(ctx, "browser_read_page", { tab_id: tabId });
    assert.equal(resDefault.result.ok, true);
    assert.equal(resDefault.result.unchanged, true);
    assert.equal(resDefault.result.changes_count, 0);

    const topCall = capturedRpcArgs.find((c) => c.frameId === 0);
    const childCall = capturedRpcArgs.find((c) => c.frameId === 5);
    assert.equal(topCall.args.interactiveOnly, true);
    assert.equal(topCall.args.viewportOnly, true);
    assert.equal(topCall.args.snapshotMode, "auto");
    assert.equal(childCall.args.interactiveOnly, true);
    assert.equal(childCall.args.viewportOnly, true);
    assert.equal(childCall.args.snapshotMode, "auto");

    // 2b. When OOPIF child frame has changes, aggregated multi-frame snapshot sets unchanged:false and sums changes_count
    childUnchanged = false;
    childChanges = 2;
    const resChildChanged = await readUnifiedMultiFrameSnapshot(tabId, policy, {});
    assert.equal(resChildChanged.unchanged, false);
    assert.equal(resChildChanged.changes_count, 2);

    // 2c. Explicit false / "full" overrides are honored cleanly
    capturedRpcArgs.length = 0;
    await executeTool(ctx, "browser_read_page", {
      tab_id: tabId,
      interactive_only: false,
      viewport_only: false,
      snapshot_mode: "full",
    });
    assert.equal(capturedRpcArgs[0].args.interactiveOnly, false);
    assert.equal(capturedRpcArgs[0].args.viewportOnly, false);
    assert.equal(capturedRpcArgs[0].args.snapshotMode, "full");
  });
  clearTabFrameCache(tabId);
});

// ===========================================================================
// 2. text_extract.ts Tighter Default Cap (8_000) + offset & query Pagination
// ===========================================================================

test("W1-B.3: text_extract lowers default cap to 8_000 (clamped 500..36_000), paginates with offset, and filters with query + ±1 context", async () => {
  const vmEnv = createMockDomVm({ url: "https://docs.example.com/guide", title: "Long Guide" });

  // Build a multi-paragraph document > 18,000 chars with a known query hit past char 12,000
  const paraLines = [];
  for (let i = 0; i < 60; i += 1) {
    const line =
      i === 42
        ? `Section 42: Enterprise Pricing tier costs $49/seat with SSO support.`
        : `Section ${String(i).padStart(2, "0")}: ${"Lorem ipsum dolor sit amet ".repeat(11)}end-${i}.`;
    paraLines.push(line);
    const p = vmEnv.doc.createElement("p", {
      text: line,
      rect: { left: 20, top: 20 + i * 30, width: 900, height: 24 },
    });
    vmEnv.doc.body.appendChild(p);
  }
  // Secret password field that must NEVER leak even when matched by query
  const secretPw = vmEnv.doc.createElement("input", {
    attrs: { type: "password", name: "pricing_secret" },
    text: "PricingSecretToken999",
    value: "PricingSecretToken999",
    rect: { left: 20, top: 1850, width: 200, height: 30 },
  });
  vmEnv.doc.body.appendChild(secretPw);

  // 3a. Default cap is 8_000
  const rDefault = await vmEnv.dispatch({ __agyRuntime: 1, op: "get_page_text", args: {} });
  assert.equal(rDefault.ok, true);
  assert.equal(rDefault.returned_chars, 8_000);
  assert.equal(rDefault.char_count, 8_000);
  assert.equal(rDefault.offset, 0);
  assert.ok(rDefault.total_chars > 15_000, `expected >15k chars, got ${rDefault.total_chars}`);
  assert.equal(rDefault.has_more, true);
  assert.equal(rDefault.next_offset, 8_000);
  assert.equal(rDefault.truncated, true);
  assert.equal(rDefault.query_matches, undefined);

  // 3b. Paginate with offset until has_more === false and reconstruct the full extracted text losslessly
  let assembled = rDefault.text;
  let nextOff = rDefault.next_offset;
  let pages = 1;
  while (nextOff != null) {
    const page = await vmEnv.dispatch({
      __agyRuntime: 1,
      op: "get_page_text",
      args: { offset: nextOff, max_chars: 8_000 },
    });
    assert.equal(page.ok, true);
    assert.equal(page.offset, nextOff);
    assert.equal(page.total_chars, rDefault.total_chars);
    assembled += page.text;
    pages += 1;
    if (page.has_more) {
      assert.equal(page.next_offset, nextOff + page.returned_chars);
      assert.equal(page.truncated, true);
    } else {
      assert.equal(page.next_offset, null);
      assert.equal(page.truncated, false);
    }
    nextOff = page.next_offset;
    assert.ok(pages <= 10, "pagination loop guard");
  }
  assert.equal(assembled.length, rDefault.total_chars);
  assert.match(assembled, /Section 42: Enterprise Pricing tier/);

  // 3c. Out-of-bounds & negative offsets handled cleanly
  const rPastEnd = await vmEnv.dispatch({ __agyRuntime: 1, op: "get_page_text", args: { offset: 999_999 } });
  assert.equal(rPastEnd.text, "");
  assert.equal(rPastEnd.returned_chars, 0);
  assert.equal(rPastEnd.has_more, false);
  assert.equal(rPastEnd.next_offset, null);
  assert.equal(rPastEnd.truncated, false);

  const rNeg = await vmEnv.dispatch({ __agyRuntime: 1, op: "get_page_text", args: { offset: -250, max_chars: 600 } });
  assert.equal(rNeg.offset, 0);
  assert.equal(rNeg.returned_chars, 600);

  // 3d. Clamping maxChars to 500..36_000 (both lower and upper bounds)
  const rMinClamp = await vmEnv.dispatch({ __agyRuntime: 1, op: "get_page_text", args: { max_chars: 120 } });
  assert.equal(rMinClamp.returned_chars, 500);

  const vmHuge = createMockDomVm({ url: "https://docs.example.com/huge", title: "Huge" });
  const multiParas = [
    "alpha-hit-1",
    "context-after-1",
    "unrelated-a",
    "unrelated-b",
    "context-before-2",
    "ALPHA-HIT-2",
    "context-after-2",
  ];
  for (let i = 0; i < multiParas.length; i += 1) {
    vmHuge.doc.body.appendChild(
      vmHuge.doc.createElement("p", {
        text: multiParas[i],
        rect: { left: 20, top: 20 + i * 24, width: 900, height: 20 },
      })
    );
  }
  // Disjoint multi-match query joins separate windows with "..." separator and reports exact query_matches === 2
  const rMulti = await vmHuge.dispatch({ __agyRuntime: 1, op: "get_page_text", args: { query: "alpha-hit" } });
  assert.equal(rMulti.query_matches, 2);
  assert.match(rMulti.text, /alpha-hit-1\ncontext-after-1\n\.\.\.\ncontext-before-2\nALPHA-HIT-2\ncontext-after-2/);
  assert.doesNotMatch(rMulti.text, /unrelated-a/);

  vmHuge.doc.body.appendChild(
    vmHuge.doc.createElement("p", {
      text: "Z".repeat(42_000),
      rect: { left: 20, top: 140, width: 900, height: 100 },
    })
  );
  const rMaxClamp = await vmHuge.dispatch({ __agyRuntime: 1, op: "get_page_text", args: { max_chars: 99_999 } });
  assert.equal(rMaxClamp.returned_chars, 36_000);
  assert.equal(rMaxClamp.has_more, true);
  assert.equal(rMaxClamp.next_offset, 36_000);

  // 3e. Case-insensitive query finds hit past 8,000 chars with ±1 neighboring context lines, never leaks password field
  const rQuery = await vmEnv.dispatch({
    __agyRuntime: 1,
    op: "get_page_text",
    args: { query: "enterprise PRICING" },
  });
  assert.equal(rQuery.ok, true);
  assert.equal(rQuery.query_matches, 1);
  assert.match(rQuery.text, /Section 41:/, "must include -1 context line");
  assert.match(rQuery.text, /Section 42: Enterprise Pricing tier/, "must include matching line");
  assert.match(rQuery.text, /Section 43:/, "must include +1 context line");
  assert.doesNotMatch(rQuery.text, /Section 40:/, "must exclude lines outside ±1 window");
  assert.doesNotMatch(rQuery.text, /Section 44:/, "must exclude lines outside ±1 window");
  assert.doesNotMatch(rQuery.text, /PricingSecretToken999/, "secret fields must stay excluded");
  assert.equal(rQuery.has_more, false);
  assert.equal(rQuery.next_offset, null);
  assert.equal(rQuery.truncated, false);

  // 3f. Zero-match query returns empty text and query_matches === 0
  const rNoMatch = await vmEnv.dispatch({
    __agyRuntime: 1,
    op: "get_page_text",
    args: { query: "nonexistent-needle-xyz" },
  });
  assert.equal(rNoMatch.ok, true);
  assert.equal(rNoMatch.query_matches, 0);
  assert.equal(rNoMatch.total_chars, 0);
  assert.equal(rNoMatch.returned_chars, 0);
  assert.equal(rNoMatch.text, "");
  assert.equal(rNoMatch.has_more, false);
  assert.equal(rNoMatch.next_offset, null);
  assert.equal(rNoMatch.truncated, false);

  // 3g. Query filtering + offset slicing works together (filters BEFORE slicing)
  const rQuerySlice = await vmEnv.dispatch({
    __agyRuntime: 1,
    op: "get_page_text",
    args: { query: "enterprise pricing", offset: 15, max_chars: 500 },
  });
  assert.equal(rQuerySlice.query_matches, 1);
  assert.equal(rQuerySlice.offset, 15);
  assert.equal(rQuerySlice.text, rQuery.text.slice(15, 515));
});

test("W1-B.4: read_tools.js browser_get_page_text forwards default 8_000 cap, offset & query and passes through pagination fields", async () => {
  const tabId = 405;
  const tab = { id: tabId, windowId: 1, active: true, url: "https://docs.example.com/api", title: "API", status: "complete" };
  const sentArgs = [];

  const chromeMock = {
    tabs: {
      get: async () => ({ ...tab }),
      query: async () => [{ ...tab }],
      sendMessage: async (_tid, msg) => {
        if (msg.op === "ping") return { ok: true, pong: true };
        if (msg.op === "get_page_text") {
          sentArgs.push(msg.args);
          return {
            ok: true,
            url: tab.url,
            title: tab.title,
            char_count: 500,
            total_chars: 1450,
            offset: msg.args.offset ?? 0,
            returned_chars: 500,
            has_more: true,
            next_offset: (msg.args.offset ?? 0) + 500,
            truncated: true,
            ...(msg.args.query ? { query_matches: 3 } : {}),
            text: "A".repeat(500),
          };
        }
        return { ok: true };
      },
    },
    scripting: { executeScript: async () => [] },
  };

  const cdp = { attachedTabs: new Set(), getPendingDialog: () => null };
  const state = createSwState();
  state.showAgentOverlay = false;
  state.autoGroupTabs = false;
  const ctx = { state, policy: new ExtensionPolicy({ mode: "balanced" }), cdp };

  await withGlobals({ chrome: chromeMock }, async () => {
    const r1 = await executeTool(ctx, "browser_get_page_text", { tab_id: tabId });
    assert.equal(sentArgs[0].maxChars, 8_000);
    assert.equal(r1.result.total_chars, 1450);
    assert.equal(r1.result.returned_chars, 500);
    assert.equal(r1.result.has_more, true);
    assert.equal(r1.result.next_offset, 500);

    const r2 = await executeTool(ctx, "browser_get_page_text", {
      tab_id: tabId,
      max_chars: 1200,
      offset: 500,
      query: "rate limit",
    });
    assert.equal(sentArgs[1].maxChars, 1200);
    assert.equal(sentArgs[1].offset, 500);
    assert.equal(sentArgs[1].query, "rate limit");
    assert.equal(r2.result.offset, 500);
    assert.equal(r2.result.next_offset, 1000);
    assert.equal(r2.result.query_matches, 3);
  });
});

// ===========================================================================
// 3. Adaptive Screenshot detail Presets + 28px Patch-Budget Math + JPEG Backoff
// ===========================================================================

test("W1-B.5: computePatchBudgetDimensions implements 28px-aligned patch/tile budgets and detail presets", () => {
  // Preset table invariants
  assert.equal(SCREENSHOT_DETAIL_PRESETS.low.targetMaxSide, 768);
  assert.equal(SCREENSHOT_DETAIL_PRESETS.low.maxBytes, 350_000);
  assert.equal(SCREENSHOT_DETAIL_PRESETS.low.quality, 72);
  assert.equal(SCREENSHOT_DETAIL_PRESETS.medium.targetMaxSide, 1024);
  assert.equal(SCREENSHOT_DETAIL_PRESETS.medium.maxBytes, 750_000);
  assert.equal(SCREENSHOT_DETAIL_PRESETS.medium.quality, 78);
  assert.equal(SCREENSHOT_DETAIL_PRESETS.high.targetMaxSide, 1280);
  assert.equal(SCREENSHOT_DETAIL_PRESETS.high.maxBytes, 1_048_576);
  assert.equal(SCREENSHOT_DETAIL_PRESETS.high.quality, 84);
  assert.equal(resolveScreenshotDetailPreset("unknown").detail, "medium");

  // detail="low" on 1440x900 -> 28px-aligned <= 768, fits 1 Gemini 768x768 tile (258 tokens)
  const low = computePatchBudgetDimensions(1440, 900, { detail: "low" });
  assert.equal(low.detail, "low");
  assert.equal(low.width % 28, 0);
  assert.equal(low.width, 756);
  assert.ok(low.width <= 768 && low.height <= 768);
  assert.equal(low.estimatedVisionTiles, 1);
  assert.equal(low.maxBytes, 350_000);
  assert.equal(low.quality, 72);

  // detail="medium" on 1280x800 -> 28px-aligned <= 1024, fits 2 Gemini tiles (516 tokens, 50% savings vs 1280x800's 4 tiles!)
  const med = computePatchBudgetDimensions(1280, 800, { detail: "medium" });
  assert.equal(med.detail, "medium");
  assert.equal(med.width % 28, 0);
  assert.equal(med.width, 1008);
  assert.equal(med.height, 630);
  assert.equal(med.estimatedVisionTiles, 2);
  assert.equal(estimateGeminiVisionTiles(1280, 800), 4);
  assert.equal(med.maxBytes, 750_000);
  assert.equal(med.quality, 78);

  // detail="high" on 1920x1200 -> 28px-aligned <= 1280, fits <= 4 Gemini tiles, 1 MiB cap
  const high = computePatchBudgetDimensions(1920, 1200, { detail: "high" });
  assert.equal(high.detail, "high");
  assert.equal(high.width % 28, 0);
  assert.equal(high.width, 1260);
  assert.ok(high.estimatedVisionTiles <= 4);
  assert.equal(high.maxBytes, 1_048_576);
  assert.equal(high.quality, 84);

  // Portrait viewport aligns longest side (height) to 28px without aspect distortion
  const portrait = computePatchBudgetDimensions(900, 1600, { detail: "low" });
  assert.equal(portrait.height % 28, 0);
  assert.equal(portrait.height, 756);
  assert.equal(portrait.estimatedVisionTiles, 1);

  // Small viewport never upscales beyond CSS dimensions
  const small = computePatchBudgetDimensions(600, 400, { detail: "low" });
  assert.equal(small.scale, 1);
  assert.equal(small.width, 600);
  assert.equal(small.height, 400);
  assert.equal(small.estimatedVisionTiles, 1);

  // Square viewport obeys patch ceiling
  const sq = computePatchBudgetDimensions(1280, 1280, { detail: "low" });
  assert.ok(sq.patchCount <= SCREENSHOT_DETAIL_PRESETS.low.maxPatches);
  assert.equal(sq.estimatedVisionTiles, 1);

  // Explicit maxWidth / quality overrides take precedence over preset
  const override = computePatchBudgetDimensions(1920, 1080, { detail: "low", maxWidth: 1400, quality: 91 });
  assert.equal(override.width, 1400);
  assert.equal(override.quality, 91);
  assert.equal(override.maxBytes, 350_000);
});

test("W1-B.6: captureScaled performs progressive JPEG quality backoff (78->65->50->35->22->12) and scale step-down while preserving css_width/css_height", async () => {
  assert.deepEqual([...JPEG_QUALITY_BACKOFF_LADDER], [78, 65, 50, 35, 22, 12]);
  assert.equal(DEFAULT_JPEG_MAX_BYTES, 1_048_576);

  // 6a. JPEG quality backoff resolves budget without shrinking pixel scale
  const cdpA = new CdpManager();
  const seenQualitiesA = [];
  const seenScalesA = [];
  cdpA.send = async (_tid, method, params) => {
    assert.equal(method, "Page.captureScreenshot");
    seenQualitiesA.push(params.quality);
    seenScalesA.push(params.clip.scale);
    const w = Math.max(1, Math.round(params.clip.width * params.clip.scale));
    const h = Math.max(1, Math.round(params.clip.height * params.clip.scale));
    // Simulate file size proportional to JPEG quality: quality 50 fits within 6000 base64 chars
    const totalBytes = params.quality * 80;
    return { data: makeFakeJpegBase64(w, h, totalBytes) };
  };

  const capA = await captureScaled(
    cdpA,
    11,
    { format: "jpeg", quality: 84, fromSurface: true },
    { x: 0, y: 0, width: 1008, height: 630 },
    { scale: 1.0, dprHint: 1, maxBytes: 6_000 }
  );
  assert.deepEqual(seenQualitiesA, [84, 78, 65, 50]);
  assert.equal(capA.quality, 50);
  assert.equal(capA.qualitySteps, 3);
  assert.equal(capA.shrinks, 0, "quality backoff satisfied byte budget with zero pixel shrink");
  assert.equal(seenScalesA.every((s) => s === 1), true);
  assert.ok(capA.b64.length <= 6_000);

  // 6b. When even quality=12 exceeds maxBytes, captureScaled walks full ladder then steps down scale,
  //     and captureScreenshot keeps original viewport css_width / css_height 100% intact!
  const cdpB = new CdpManager();
  const seenQualitiesB = [];
  const seenScalesB = [];
  cdpB.send = async (_tid, method, params) => {
    if (method === "Page.getLayoutMetrics") {
      return {
        cssLayoutViewport: { clientWidth: 1440, clientHeight: 900, pageX: 0, pageY: 0 },
        layoutViewport: { clientWidth: 1440, clientHeight: 900, pageX: 0, pageY: 0 },
      };
    }
    if (method === "Page.captureScreenshot") {
      seenQualitiesB.push(params.quality);
      seenScalesB.push(params.clip.scale);
      const w = Math.max(1, Math.round(params.clip.width * params.clip.scale));
      const h = Math.max(1, Math.round(params.clip.height * params.clip.scale));
      // Large image: quality alone cannot fit 40_000 base64 chars until scale drops too
      const totalBytes = Math.round(w * h * (0.04 + params.quality / 1000));
      return { data: makeFakeJpegBase64(w, h, totalBytes) };
    }
    return {};
  };

  const shotB = await captureScreenshot(cdpB, 12, {
    detail: "medium",
    format: "jpeg",
    maxBytes: 40_000,
  });
  // Ladder walked from medium initial 78 -> 65 -> 50 -> 35 -> 22 -> 12, then stepped down scale
  assert.deepEqual(seenQualitiesB.slice(0, 6), [78, 65, 50, 35, 22, 12]);
  assert.ok(seenScalesB.at(-1) < seenScalesB[0], "scale must step down after quality hits 12");
  assert.ok(shotB.image_base64.length <= 40_000);
  // Original CSS viewport dimensions MUST stay untouched for accurate click coordinates!
  assert.deepEqual(shotB.viewport, { css_width: 1440, css_height: 900 });
  assert.equal(shotB.detail, "medium");
  assert.equal(shotB.quality, 12);
  assert.equal(shotB.size_limited, true);
  assert.ok(shotB.estimated_vision_tiles >= 1);

  // 6c. Omitted maxBytes in JPEG mode enforces default 1 MiB (1_048_576) cap via quality backoff
  const cdpDefault = new CdpManager();
  const seenDefaultQ = [];
  cdpDefault.send = async (_tid, _method, params) => {
    seenDefaultQ.push(params.quality);
    const bytes = params.quality >= 78 ? 850_000 : 400_000; // 850KB raw -> ~1.13 MiB base64 (> 1 MiB)
    return { data: makeFakeJpegBase64(1008, 630, bytes) };
  };
  const capDefault = await captureScaled(
    cdpDefault,
    13,
    { format: "jpeg", quality: 78, fromSurface: true },
    { x: 0, y: 0, width: 1008, height: 630 },
    { scale: 1.0, dprHint: 1 }
  );
  assert.deepEqual(seenDefaultQ, [78, 65]);
  assert.equal(capDefault.quality, 65);
  assert.ok(capDefault.b64.length <= DEFAULT_JPEG_MAX_BYTES);
});

test("W1-B.7: browser_take_screenshot wires detail presets, smart defaults (medium vs high), explicit overrides, and vision tile metadata", async () => {
  const tabId = 505;
  const bgTab = { id: tabId, windowId: 1, active: false, url: "https://app.example.com/board", title: "Board", status: "complete" };
  const activeTab = { ...bgTab, active: true };
  const cdpCalls = [];
  const visTabCalls = [];

  const cdp = {
    attachedTabs: new Set(),
    getPendingDialog: () => null,
    ensureAttached: async () => true,
    captureScreenshot: async (_tid, opts) => {
      cdpCalls.push(opts);
      const plan = computePatchBudgetDimensions(1440, 900, {
        detail: opts.detail,
        maxWidth: opts.maxWidth,
        quality: opts.quality,
        maxBytes: opts.maxBytes,
        fullPage: opts.fullPage,
      });
      return {
        image_base64: makeFakeJpegBase64(plan.width, plan.height, 256),
        mime_type: opts.format === "png" ? "image/png" : "image/jpeg",
        full_page: Boolean(opts.fullPage),
        scale: Number((plan.width / 1440).toFixed(3)),
        device_pixel_ratio: 2,
        viewport: { css_width: 1440, css_height: 900 },
        image_size: { width: plan.width, height: plan.height },
        detail: plan.detail,
        estimated_vision_tiles: plan.estimatedVisionTiles,
      };
    },
  };

  let curTab = bgTab;
  const chromeMock = {
    tabs: {
      get: async () => ({ ...curTab }),
      query: async () => [{ ...curTab }],
      captureVisibleTab: async (_winId, opts) => {
        visTabCalls.push(opts);
        return `data:image/jpeg;base64,${makeFakeJpegBase64(1008, 630, 256)}`;
      },
    },
    scripting: {
      executeScript: async ({ func }) => {
        const name = func?.name || "";
        if (name === "renderSomOverlayInPage") return [{ frameId: 0, result: { ok: true, count: 2, ref_legend: "[ref_1] button" } }];
        return [{ frameId: 0, result: { cssWidth: 1440, cssHeight: 900, dpr: 2 } }];
      },
    },
  };

  const state = createSwState();
  state.showAgentOverlay = false;
  state.autoGroupTabs = false;
  const ctx = { state, policy: new ExtensionPolicy({ mode: "balanced" }), cdp, hub: { maxFrameBytes: 10 * 1024 * 1024 } };

  await withGlobals({ chrome: chromeMock }, async () => {
    // 7a. Default omitted detail on normal JPEG -> "medium" (quality 78, maxBytes 750_000, 2 tiles)
    const rMed = await executeTool(ctx, "browser_take_screenshot", { tab_id: tabId });
    assert.equal(cdpCalls.at(-1).detail, "medium");
    assert.equal(cdpCalls.at(-1).quality, 78);
    assert.equal(cdpCalls.at(-1).maxBytes, 750_000);
    assert.equal(rMed.result.detail, "medium");
    assert.equal(rMed.result.estimated_vision_tiles, 2);

    // 7b. Omitted detail with annotate_refs=true -> defaults to "high" (quality 84, maxBytes 1_048_576)
    const rSom = await executeTool(ctx, "browser_take_screenshot", { tab_id: tabId, annotate_refs: true });
    assert.equal(cdpCalls.at(-1).detail, "high");
    assert.equal(cdpCalls.at(-1).quality, 84);
    assert.equal(cdpCalls.at(-1).maxBytes, 1_048_576);
    assert.equal(rSom.result.detail, "high");

    // 7c. Omitted detail with format="png" -> defaults to "high"
    await executeTool(ctx, "browser_take_screenshot", { tab_id: tabId, format: "png" });
    assert.equal(cdpCalls.at(-1).detail, "high");

    // 7d. Omitted detail with full_page=true -> defaults to "high"
    await executeTool(ctx, "browser_take_screenshot", { tab_id: tabId, full_page: true });
    assert.equal(cdpCalls.at(-1).detail, "high");

    // 7e. Explicit detail="low" -> low preset (quality 72, maxBytes 350_000, 1 tile)
    const rLow = await executeTool(ctx, "browser_take_screenshot", { tab_id: tabId, detail: "low" });
    assert.equal(cdpCalls.at(-1).detail, "low");
    assert.equal(cdpCalls.at(-1).quality, 72);
    assert.equal(cdpCalls.at(-1).maxBytes, 350_000);
    assert.equal(rLow.result.detail, "low");
    assert.equal(rLow.result.estimated_vision_tiles, 1);

    // 7f. Explicit max_width and quality take precedence over detail preset
    const rOverride = await executeTool(ctx, "browser_take_screenshot", {
      tab_id: tabId,
      detail: "low",
      max_width: 900,
      quality: 90,
    });
    assert.equal(cdpCalls.at(-1).detail, "low");
    assert.equal(cdpCalls.at(-1).maxWidth, 900);
    assert.equal(cdpCalls.at(-1).quality, 90);
    assert.equal(rOverride.result.image_size.width, 900);

    // 7g. Active-tab captureVisibleTab fast path also applies detail preset quality and returns detail + estimated_vision_tiles
    curTab = activeTab;
    const rFast = await executeTool(ctx, "browser_take_screenshot", { tab_id: tabId, detail: "low" });
    assert.equal(visTabCalls.length, 1);
    assert.deepEqual(visTabCalls[0], { format: "jpeg", quality: 72 });
    assert.equal(rFast.result.detail, "low");
    assert.equal(rFast.result.estimated_vision_tiles, 2); // 1008x630 returned by mock without OffscreenCanvas in Node
  });
});
