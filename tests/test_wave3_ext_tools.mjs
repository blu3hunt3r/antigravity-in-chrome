// Wave 3 Extension Power Tools, Browser Engine Upgrades, and Concurrent Multi-Tab UX tests.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import test from "node:test";

import { CdpManager, stripSensitiveHeaders } from "../extension/lib/cdp.js";
import { formatStepLabel } from "../extension/lib/formatters.js";
import { ExtensionPolicy, READ_ONLY_TOOLS } from "../extension/lib/policy.js";
import { registerSidepanelBridge } from "../extension/lib/sidepanel_bridge.js";
import { buildPageSnapshotInPage, extractReadablePageTextInPage } from "../extension/lib/snapshot.js";
import {
  createSwState,
  findActiveTurnForSession,
  removeActiveTurn,
  setSessionChatBinding,
  upsertActiveTurn,
} from "../extension/lib/sw_state.js";
import {
  executeTool,
  extractStructuredInPage,
  findTextInPage,
  prepareEvaluateExpression,
} from "../extension/lib/tool_executor.js";

const ALL_40_TOOLS = [
  // 16 read-only
  "browser_list_tabs",
  "browser_get_active_tab",
  "browser_read_page",
  "browser_get_page_text",
  "browser_find_elements",
  "browser_take_screenshot",
  "browser_zoom_screenshot",
  "browser_read_console",
  "browser_read_network",
  "browser_read_network_body",
  "browser_wait",
  "browser_update_plan",
  "browser_get_selection",
  "browser_downloads",
  "browser_find_text",
  "browser_extract_structured",
  // 24 mutating
  "browser_navigate",
  "browser_navigate_history",
  "browser_switch_tab",
  "browser_close_tab",
  "browser_tab_group",
  "browser_click_ref",
  "browser_click_at",
  "browser_hover",
  "browser_drag",
  "browser_type_text",
  "browser_form_input",
  "browser_press_key",
  "browser_select_option",
  "browser_scroll",
  "browser_handle_dialog",
  "browser_resize_viewport",
  "browser_upload_file",
  "browser_upload_image",
  "browser_batch",
  "browser_recording",
  "browser_evaluate_js",
  "browser_emulate",
  "browser_clipboard",
  "browser_session_tabs",
];

async function withGlobals(overrides, fn) {
  const saved = new Map();
  for (const [k, v] of Object.entries(overrides)) {
    saved.set(k, { had: Object.prototype.hasOwnProperty.call(globalThis, k), value: globalThis[k] });
    globalThis[k] = v;
  }
  try {
    return await fn();
  } finally {
    for (const [k, s] of saved.entries()) {
      if (s.had) globalThis[k] = s.value;
      else delete globalThis[k];
    }
  }
}

function makeFakeElement(tag, { attrs = {}, text = "", style = {}, rect = null, children = [], shadowRoot = null, assignedNodes = null, parent = null, ownerDoc = null } = {}) {
  const el = {
    nodeType: 1,
    tagName: String(tag).toUpperCase(),
    id: attrs.id || "",
    className: attrs.class || "",
    value: attrs.value ?? "",
    type: attrs.type || "",
    draggable: attrs.draggable === "true",
    isConnected: true,
    hidden: Boolean(attrs.hidden),
    isContentEditable: attrs.contenteditable === "true",
    offsetWidth: rect?.width ?? 100,
    offsetHeight: rect?.height ?? 28,
    scrollLeft: 0,
    scrollTop: 0,
    scrollHeight: 0,
    clientHeight: 0,
    parentElement: parent,
    parentNode: parent,
    ownerDocument: ownerDoc,
    shadowRoot,
    children: [],
    childNodes: [],
    _attrs: { ...attrs },
    _style: {
      display: String(tag).toUpperCase() === "SLOT" ? "contents" : "block",
      visibility: "visible",
      opacity: "1",
      fontSize: "14px",
      color: "rgb(17, 24, 39)",
      backgroundColor: "rgba(0, 0, 0, 0)",
      backgroundImage: "none",
      backdropFilter: "none",
      overflow: "visible",
      overflowX: "visible",
      overflowY: "visible",
      clip: "auto",
      clipPath: "none",
      filter: "none",
      textIndent: "0px",
      cursor: "auto",
      pointerEvents: "auto",
      borderLeftWidth: "0px",
      borderTopWidth: "0px",
      paddingLeft: "0px",
      paddingTop: "0px",
      ...style,
    },
    _rect: rect || { left: 10, top: 10, right: 110, bottom: 38, width: 100, height: 28 },
    _scrolledIntoView: null,
    getAttribute(k) {
      return Object.prototype.hasOwnProperty.call(this._attrs, k) ? String(this._attrs[k]) : null;
    },
    hasAttribute(k) {
      return Object.prototype.hasOwnProperty.call(this._attrs, k);
    },
    getBoundingClientRect() {
      return { ...this._rect };
    },
    getRootNode() {
      return this._rootNode || this.ownerDocument;
    },
    closest(sel) {
      let cur = this;
      while (cur && cur.nodeType === 1) {
        if (sel === "[inert]" && cur.hasAttribute("inert")) return cur;
        if (sel === "label" && cur.tagName === "LABEL") return cur;
        if (sel === "form" && cur.tagName === "FORM") return cur;
        cur = cur.parentElement;
      }
      return null;
    },
    contains(other) {
      let cur = other;
      while (cur) {
        if (cur === this) return true;
        cur = cur.parentNode;
      }
      return false;
    },
    scrollIntoView(opts) {
      this._scrolledIntoView = opts;
    },
    querySelectorAll(sel) {
      const out = [];
      const matches = (n) => {
        if (!n || n.nodeType !== 1) return false;
        const parts = sel.split(",").map((s) => s.trim()).filter(Boolean);
        return parts.some((p) => {
          if (p === "*") return true;
          if (/^[a-z0-9-]+$/i.test(p)) return n.tagName.toLowerCase() === p.toLowerCase();
          if (p === "a[href]") return n.tagName === "A" && n.hasAttribute("href");
          if (p === '[role="heading"]') return n.getAttribute("role") === "heading";
          if (p === 'meta[property^="og:"]') return n.tagName === "META" && String(n.getAttribute("property") || "").startsWith("og:");
          if (p === 'meta[name^="twitter:"]') return n.tagName === "META" && String(n.getAttribute("name") || "").startsWith("twitter:");
          if (p === 'meta[name="description"]') return n.tagName === "META" && n.getAttribute("name") === "description";
          if (p === 'link[rel="canonical"]') return n.tagName === "LINK" && n.getAttribute("rel") === "canonical";
          if (p === 'script[type="application/ld+json"]') return n.tagName === "SCRIPT" && n.getAttribute("type") === "application/ld+json";
          if (p === 'embed[type="application/pdf"]') return n.tagName === "EMBED" && n.getAttribute("type") === "application/pdf";
          if (p === 'object[type="application/pdf"]') return n.tagName === "OBJECT" && n.getAttribute("type") === "application/pdf";
          if (p === ".segment-timestamp") return String(n.className).includes("segment-timestamp");
          if (p === ".segment-text") return String(n.className).includes("segment-text");
          if (p === ".kix-appview-editor") return String(n.className).includes("kix-appview-editor");
          if (p === "#waffle-grid-container") return n.id === "waffle-grid-container";
          if (p === ".punch-viewer-content") return String(n.className).includes("punch-viewer-content");
          return false;
        });
      };
      const walk = (node) => {
        for (const ch of node.children || []) {
          if (matches(ch)) out.push(ch);
          walk(ch);
        }
      };
      walk(this);
      return out;
    },
    querySelector(sel) {
      return this.querySelectorAll(sel)[0] || null;
    },
  };
  if (typeof assignedNodes === "function") {
    el.assignedNodes = assignedNodes;
  }
  if (text) {
    const tn = { nodeType: 3, textContent: text, parentElement: el, parentNode: el, ownerDocument: ownerDoc };
    el.childNodes.push(tn);
  }
  for (const ch of children) {
    if (ch.nodeType === 1) {
      ch.parentElement = el;
      ch.parentNode = el;
      el.children.push(ch);
      el.childNodes.push(ch);
    } else {
      ch.parentElement = el;
      ch.parentNode = el;
      el.childNodes.push(ch);
    }
  }
  Object.defineProperty(el, "textContent", {
    get() {
      return this.childNodes.map((n) => n.textContent || "").join("");
    },
  });
  return el;
}

function attachFakeDoc(rootBody, { href = "https://example.com/page", title = "Test Page", contentType = "text/html", headChildren = [] } = {}) {
  const urlObj = new URL(href);
  const win = {
    innerWidth: 1280,
    innerHeight: 800,
    scrollX: 0,
    scrollY: 0,
    devicePixelRatio: 1,
    location: {
      href: urlObj.href,
      origin: urlObj.origin,
      hostname: urlObj.hostname,
      pathname: urlObj.pathname,
      search: urlObj.search,
      hash: urlObj.hash,
    },
    getComputedStyle: (el) => el?._style || { display: "block", visibility: "visible", opacity: "1", fontSize: "14px", color: "rgb(0,0,0)", backgroundColor: "rgba(0,0,0,0)", backgroundImage: "none", backdropFilter: "none" },
    matchMedia: () => ({ matches: false }),
  };
  const docEl = makeFakeElement("html", { attrs: { lang: "en" }, style: { backgroundColor: "rgb(255,255,255)" } });
  const head = makeFakeElement("head", { children: headChildren });
  docEl.children.push(head, rootBody);
  docEl.childNodes.push(head, rootBody);
  head.parentElement = docEl;
  head.parentNode = docEl;
  rootBody.parentElement = docEl;
  rootBody.parentNode = docEl;

  const doc = {
    nodeType: 9,
    title,
    contentType,
    baseURI: href,
    defaultView: win,
    documentElement: docEl,
    scrollingElement: docEl,
    body: rootBody,
    activeElement: rootBody,
    createRange: () => ({
      selectNodeContents() {},
      getBoundingClientRect: () => ({ left: 10, top: 10, right: 120, bottom: 28, width: 110, height: 18 }),
    }),
    elementsFromPoint: () => [],
    elementFromPoint: () => null,
    getElementById(id) {
      return docEl.querySelectorAll("*").find((n) => n.id === id) || null;
    },
    querySelectorAll(sel) {
      return docEl.querySelectorAll(sel);
    },
    querySelector(sel) {
      return docEl.querySelector(sel);
    },
  };
  win.document = doc;
  const bindDoc = (n) => {
    if (!n) return;
    n.ownerDocument = doc;
    if (n.shadowRoot) {
      n.shadowRoot.host = n;
      for (const ch of n.shadowRoot.childNodes || []) bindDoc(ch);
    }
    for (const ch of n.childNodes || []) bindDoc(ch);
  };
  bindDoc(docEl);
  return { document: doc, window: win, location: win.location };
}

// ---------------------------------------------------------------------------
// 1. Manifest, Policy & Formatter Parity (all 40 tools)
// ---------------------------------------------------------------------------

test("Wave 3.1: manifest.json adds downloads permission while keeping strict CSP and no activeTab", () => {
  const manifest = JSON.parse(readFileSync(new URL("../extension/manifest.json", import.meta.url), "utf8"));
  assert.ok(manifest.permissions.includes("downloads"), "downloads permission must be declared");
  assert.ok(manifest.permissions.includes("tabs"));
  assert.ok(manifest.permissions.includes("tabGroups"));
  assert.ok(manifest.permissions.includes("scripting"));
  assert.ok(manifest.permissions.includes("debugger"));
  assert.equal(manifest.permissions.includes("activeTab"), false, "must never request activeTab");

  const csp = manifest.content_security_policy.extension_pages;
  for (const directive of [
    "default-src 'self'",
    "script-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
    "127.0.0.1",
  ]) {
    assert.ok(csp.includes(directive), `CSP must contain ${directive}`);
  }
  assert.equal(csp.includes("localhost"), false, "CSP must never allow localhost");
});

test("Wave 3.2: READ_ONLY_TOOLS has all 17 read-only tools and formatStepLabel covers all 44 tools", () => {
  assert.equal(READ_ONLY_TOOLS.size, 17);
  for (const ro of ["browser_get_selection", "browser_downloads", "browser_find_text", "browser_extract_structured", "browser_run_script"]) {
    assert.equal(READ_ONLY_TOOLS.has(ro), true, `${ro} must be read-only`);
  }
  for (const mut of ["browser_emulate", "browser_clipboard", "browser_session_tabs", "browser_page_tools", "browser_press_and_hold", "browser_user_context"]) {
    assert.equal(READ_ONLY_TOOLS.has(mut), false, `${mut} must be mutating`);
  }

  for (const toolName of [...ALL_40_TOOLS, "browser_page_tools", "browser_press_and_hold", "browser_run_script", "browser_user_context"]) {
    const label = formatStepLabel(toolName, {});
    assert.ok(label && label !== toolName.replace(/_/g, " "), `${toolName} must not fall back to raw name (got ${label})`);
  }
  assert.equal(formatStepLabel("browser_get_selection", {}), "Reading selected text");
  assert.equal(formatStepLabel("browser_downloads", { action: "list" }), "Checking downloads");
  assert.equal(formatStepLabel("browser_downloads", { action: "wait" }), "Waiting for download");
  assert.equal(formatStepLabel("browser_find_text", { query: "invoice" }), 'Finding text "invoice"');
  assert.equal(formatStepLabel("browser_emulate", { color_scheme: "dark" }), "Emulating browser environment");
  assert.equal(formatStepLabel("browser_emulate", { reset: true }), "Resetting emulation");
  assert.equal(formatStepLabel("browser_extract_structured", { kind: "youtube_transcript" }), "Extracting youtube transcript");
  assert.equal(formatStepLabel("browser_extract_structured", { kind: "auto" }), "Extracting structured page data");
  assert.equal(formatStepLabel("browser_clipboard", { action: "write" }), "Saving to agent clipboard");
  assert.equal(formatStepLabel("browser_clipboard", { action: "clear" }), "Clearing agent clipboard");
  assert.equal(formatStepLabel("browser_clipboard", { action: "read" }), "Reading agent clipboard");
  assert.equal(formatStepLabel("browser_session_tabs", { action: "open" }), "Opening session tab");
  assert.equal(formatStepLabel("browser_session_tabs", { action: "close_session_tabs" }), "Closing session tabs");
  assert.equal(formatStepLabel("browser_session_tabs", { action: "list" }), "Managing session tabs");
});

// ---------------------------------------------------------------------------
// 2. All 7 New Power Tools
// ---------------------------------------------------------------------------

test("Wave 3.3: browser_get_selection runs lazily without CDP attach and clamps max_chars", async () => {
  let attachCalls = 0;
  const tab = { id: 42, windowId: 1, active: true, url: "https://example.com/article", title: "Article" };
  const cdp = {
    attachedTabs: new Set(),
    ensureAttached: async () => {
      attachCalls += 1;
      return true;
    },
    getPendingDialog: () => null,
    localNetworkGuard: null,
  };
  await withGlobals(
    {
      chrome: {
        tabs: { get: async () => tab, query: async () => [tab] },
        scripting: {
          executeScript: async ({ target, world }) => {
            assert.equal(target.tabId, 42);
            assert.equal(world, "ISOLATED");
            return [{ result: { ok: true, text: "A".repeat(500), truncated: false, isGoogleDocs: true } }];
          },
        },
      },
    },
    async () => {
      const ctx = { state: createSwState(), policy: new ExtensionPolicy(), cdp, hub: {} };
      ctx.state.showAgentOverlay = false;
      ctx.state.autoGroupTabs = false;
      const out = await executeTool(ctx, "browser_get_selection", { max_chars: 250 });
      assert.equal(attachCalls, 0, "browser_get_selection must not attach CDP eagerly");
      assert.equal(out.result.length, 250);
      assert.equal(out.result.truncated, true);
      assert.equal(out.result.isGoogleDocs, true);
      assert.equal(out.result.tab_id, 42);
    }
  );
});

test("Wave 3.4: browser_downloads handles list, wait (onChanged), URL/path sanitization, and missing API gracefully", async () => {
  const onChangedListeners = [];
  const items = [
    {
      id: 7,
      filename: "/Users/alice/Downloads/q4-report.pdf",
      state: "in_progress",
      bytesReceived: 512,
      totalBytes: 1024,
      mime: "application/pdf",
      startTime: "2026-12-08T10:00:00Z",
      endTime: null,
      danger: "safe",
      url: "https://example.com/files/q4.pdf?token=supersecret&v=1",
    },
    {
      id: 8,
      filename: "C:\\Users\\alice\\Downloads\\vault.csv",
      state: "complete",
      bytesReceived: 100,
      totalBytes: 100,
      mime: "text/csv",
      startTime: "2026-12-08T09:59:00Z",
      endTime: "2026-12-08T09:59:02Z",
      danger: "safe",
      url: "https://1password.com/export.csv",
    },
  ];
  const ctx = { state: createSwState(), policy: new ExtensionPolicy(), cdp: { getPendingDialog: () => null }, hub: {} };

  // Missing chrome.downloads API returns clear error gracefully
  await withGlobals({ chrome: {} }, async () => {
    const res = await executeTool(ctx, "browser_downloads", { action: "list" });
    assert.equal(res.result.ok, false);
    assert.match(res.result.error, /downloads.*unavailable/i);
  });

  await withGlobals(
    {
      chrome: {
        downloads: {
          search: async (q) => (q?.id != null ? items.filter((i) => i.id === q.id) : items),
          onChanged: {
            addListener: (fn) => onChangedListeners.push(fn),
            removeListener: (fn) => {
              const i = onChangedListeners.indexOf(fn);
              if (i >= 0) onChangedListeners.splice(i, 1);
            },
          },
        },
      },
    },
    async () => {
      const listed = await executeTool(ctx, "browser_downloads", { action: "list" });
      assert.equal(listed.result.ok, true);
      assert.equal(listed.result.count, 2);
      assert.equal(listed.result.downloads[0].filename, "q4-report.pdf");
      assert.equal(listed.result.downloads[0].url, "https://example.com/files/q4.pdf?token=[REDACTED]&v=1");
      assert.equal(listed.result.downloads[1].filename, "[restricted]");
      assert.equal(listed.result.downloads[1].url, "[restricted]");

      // Event-driven wait via onChanged
      const waitPromise = executeTool(ctx, "browser_downloads", { action: "wait", download_id: 7, timeout_ms: 3000 });
      await new Promise((r) => setTimeout(r, 25));
      items[0].state = "complete";
      items[0].bytesReceived = 1024;
      items[0].endTime = "2026-12-08T10:00:05Z";
      for (const fn of [...onChangedListeners]) {
        fn({ id: 7, state: { current: "complete" } });
      }
      const waited = await waitPromise;
      assert.equal(waited.result.completed, true);
      assert.equal(waited.result.timed_out, false);
      assert.equal(waited.result.download.filename, "q4-report.pdf");
      assert.equal(onChangedListeners.length, 0, "listener must be cleaned up");
    }
  );
});

test("Wave 3.5: browser_find_text supports substring, safe regex, secret/hidden filtering, ref annotation, and smooth scroll", async () => {
  const p1 = makeFakeElement("p", { text: "Order #4821 confirmed for Alice" });
  const p2 = makeFakeElement("p", { text: "Order #9902 pending review" });
  const hiddenP = makeFakeElement("p", { text: "Order #0000 hidden secret", style: { display: "none" } });
  const pwdInput = makeFakeElement("input", { attrs: { type: "password", name: "password" }, text: "Order #1111" });
  const body = makeFakeElement("body", { children: [p1, p2, hiddenP, pwdInput] });
  const env = attachFakeDoc(body, { href: "https://shop.example.com/orders" });

  await withGlobals(
    {
      ...env,
      __agyRefMap: new Map([["ref_9", { weakRef: new WeakRef(p2) }]]),
    },
    async () => {
      // Substring + scroll to 2nd match
      const sub = findTextInPage({ query: "order #", maxMatches: 10, scrollToMatch: 2 });
      assert.equal(sub.ok, true);
      assert.equal(sub.total_matches, 2);
      assert.equal(sub.scrolled_to, 2);
      assert.deepEqual(p2._scrolledIntoView, { behavior: "smooth", block: "center", inline: "nearest" });
      assert.equal(sub.matches[1].ref_id, "ref_9");

      // Regex search
      const rx = findTextInPage({ query: "#\\d{4}", regex: true });
      assert.equal(rx.ok, true);
      assert.deepEqual(rx.matches.map((m) => m.match), ["#4821", "#9902"]);

      // Invalid regex & ReDoS / overlength guard
      assert.equal(findTextInPage({ query: "[unclosed", regex: true }).ok, false);
      assert.equal(findTextInPage({ query: "(a+)+$", regex: true }).ok, false);
      assert.equal(findTextInPage({ query: "a".repeat(201), regex: true }).ok, false);
    }
  );
});

test("Wave 3.6: browser_emulate sends CDP emulation commands for dark mode, network preset, geo, and reset", async () => {
  const tab = { id: 15, windowId: 1, active: true, url: "https://example.com/app", title: "App" };
  const sent = [];
  const cdp = {
    attachedTabs: new Set([15]),
    ensureAttached: async () => false,
    getPendingDialog: () => null,
    localNetworkGuard: null,
    send: async (tid, method, params) => {
      sent.push({ tid, method, params });
      return {};
    },
  };
  await withGlobals(
    { chrome: { tabs: { get: async () => tab, query: async () => [tab] } } },
    async () => {
      const ctx = { state: createSwState(), policy: new ExtensionPolicy({ mode: "autonomous" }), cdp, hub: {} };
      ctx.state.showAgentOverlay = false;
      ctx.state.autoGroupTabs = false;

      const applied = await executeTool(ctx, "browser_emulate", {
        color_scheme: "dark",
        reduced_motion: "reduce",
        network_preset: "slow_3g",
        timezone: "America/Los_Angeles",
        locale: "en-US",
        latitude: 37.7749,
        longitude: -122.4194,
        accuracy: 25,
      });
      assert.equal(applied.result.reset, false);
      assert.equal(applied.result.applied.color_scheme, "dark");
      assert.equal(applied.result.applied.network_preset, "slow_3g");
      assert.ok(sent.some((c) => c.method === "Emulation.setEmulatedMedia" && c.params.features.length === 2));
      assert.ok(sent.some((c) => c.method === "Network.enable"));
      assert.ok(sent.some((c) => c.method === "Network.emulateNetworkConditions" && c.params.latency === 2000));
      assert.ok(sent.some((c) => c.method === "Emulation.setTimezoneOverride" && c.params.timezoneId === "America/Los_Angeles"));
      assert.ok(sent.some((c) => c.method === "Emulation.setLocaleOverride" && c.params.locale === "en-US"));
      assert.ok(sent.some((c) => c.method === "Emulation.setGeolocationOverride" && c.params.latitude === 37.7749));

      sent.length = 0;
      const reset = await executeTool(ctx, "browser_emulate", { reset: true });
      assert.equal(reset.result.reset, true);
      assert.ok(sent.some((c) => c.method === "Emulation.setEmulatedMedia" && c.params.features.length === 0));
      assert.ok(sent.some((c) => c.method === "Network.emulateNetworkConditions" && c.params.offline === false));
      assert.ok(sent.some((c) => c.method === "Emulation.clearGeolocationOverride"));
    }
  );
});

test("Wave 3.7: browser_extract_structured extracts tables (JSON/CSV/Markdown), metadata, Google Workspace fallback, YouTube transcript, and PDF hint", async () => {
  // A. Tables + Metadata + Headings + Links
  const trHead = makeFakeElement("tr", {
    children: [makeFakeElement("th", { text: "Name" }), makeFakeElement("th", { text: "Notes" })],
  });
  const trRow = makeFakeElement("tr", {
    children: [makeFakeElement("td", { text: "Widget" }), makeFakeElement("td", { text: 'Alpha, "Beta"' })],
  });
  const tbl = makeFakeElement("table", { children: [trHead, trRow] });
  const h1 = makeFakeElement("h1", { text: "Quarterly Summary" });
  const goodLink = makeFakeElement("a", { attrs: { href: "https://example.com/doc?token=xyz&p=1" }, text: "Docs" });
  const badLink = makeFakeElement("a", { attrs: { href: "javascript:alert(1)" }, text: "Bad" });
  const ogTitle = makeFakeElement("meta", { attrs: { property: "og:title", content: "OG Summary" } });
  const ldScript = makeFakeElement("script", {
    attrs: { type: "application/ld+json" },
    text: JSON.stringify({ "@type": "Article", headline: "Q4" }),
  });
  const body = makeFakeElement("body", { children: [h1, tbl, goodLink, badLink] });
  const env = attachFakeDoc(body, {
    href: "https://example.com/report",
    title: "Report",
    headChildren: [ogTitle, ldScript],
  });

  await withGlobals(env, async () => {
    const tJson = await extractStructuredInPage({ kind: "tables", format: "json" });
    assert.deepEqual(tJson.tables[0].headers, ["Name", "Notes"]);
    assert.deepEqual(tJson.tables[0].rows[0], ["Widget", 'Alpha, "Beta"']);

    const tCsv = await extractStructuredInPage({ kind: "tables", format: "csv" });
    assert.equal(tCsv.tables[0].content, 'Name,Notes\nWidget,"Alpha, ""Beta"""');

    const tMd = await extractStructuredInPage({ kind: "tables", format: "markdown" });
    assert.match(tMd.tables[0].content, /\| Name \| Notes \|\n\| --- \| --- \|\n\| Widget \| Alpha, "Beta" \|/);

    const meta = await extractStructuredInPage({ kind: "metadata" });
    assert.equal(meta.metadata.opengraph["og:title"], "OG Summary");
    assert.equal(meta.metadata.json_ld[0].headline, "Q4");

    const links = await extractStructuredInPage({ kind: "links" });
    assert.equal(links.links.length, 1);
    assert.equal(links.links[0].href, "https://example.com/doc?token=[REDACTED]&p=1");
  });

  // B. Google Docs export + fallback when blocked
  const kix = makeFakeElement("div", { attrs: { class: "kix-appview-editor" }, text: "Fallback Doc Body" });
  const docEnv = attachFakeDoc(makeFakeElement("body", { children: [kix] }), {
    href: "https://docs.google.com/document/d/abc123XYZ/edit",
    title: "Design Doc",
  });
  await withGlobals(
    {
      ...docEnv,
      fetch: async (url) => {
        assert.match(url, /\/document\/d\/abc123XYZ\/export\?format=md$/);
        return { ok: true, status: 200, text: async () => "# Exported Doc Content" };
      },
    },
    async () => {
      const ws = await extractStructuredInPage({ kind: "auto" });
      assert.equal(ws.detected_kind, "google_workspace");
      assert.equal(ws.google_workspace.source, "export_endpoint");
      assert.equal(ws.google_workspace.text, "# Exported Doc Content");
    }
  );
  await withGlobals(
    {
      ...docEnv,
      fetch: async (url) => {
        assert.match(url, /\/document\/d\/abc123XYZ\/export\?format=txt$/);
        return { ok: true, status: 200, text: async () => "Plaintext Doc Content" };
      },
    },
    async () => {
      const ws = await extractStructuredInPage({ kind: "google_workspace", format: "text" });
      assert.equal(ws.source, "export_endpoint");
      assert.equal(ws.text, "Plaintext Doc Content");
    }
  );
  await withGlobals(
    {
      ...docEnv,
      fetch: async () => ({ ok: false, status: 403, text: async () => "Forbidden" }),
    },
    async () => {
      const ws = await extractStructuredInPage({ kind: "google_workspace" });
      assert.equal(ws.source, "dom_fallback");
      assert.match(ws.text, /Fallback Doc Body/);
    }
  );

  // C. YouTube transcript via ytInitialPlayerResponse captionTracks (zero eval!)
  const ytScript = makeFakeElement("script", {
    text: `var ytInitialPlayerResponse = ${JSON.stringify({
      captions: {
        playerCaptionsTracklistRenderer: {
          captionTracks: [{ languageCode: "en", baseUrl: "https://www.youtube.com/api/timedtext?v=abc" }],
        },
      },
    })};`,
  });
  const ytEnv = attachFakeDoc(makeFakeElement("body", { children: [ytScript] }), {
    href: "https://www.youtube.com/watch?v=abc",
    title: "Demo Video",
  });
  await withGlobals(
    {
      ...ytEnv,
      fetch: async () => ({
        ok: true,
        text: async () =>
          JSON.stringify({
            events: [
              { tStartMs: 5000, segs: [{ utf8: "Hello world" }] },
              { tStartMs: 65000, segs: [{ utf8: "Second line" }] },
            ],
          }),
      }),
    },
    async () => {
      const yt = await extractStructuredInPage({ kind: "auto" });
      assert.equal(yt.detected_kind, "youtube_transcript");
      assert.equal(yt.youtube_transcript.source, "caption_tracks");
      assert.equal(yt.youtube_transcript.text, "[0:05] Hello world\n[1:05] Second line");
    }
  );

  // D. PDF viewer hint
  const pdfEmbed = makeFakeElement("embed", { attrs: { type: "application/pdf" } });
  const pdfEnv = attachFakeDoc(makeFakeElement("body", { children: [pdfEmbed] }), {
    href: "https://example.com/spec.pdf",
    contentType: "application/pdf",
  });
  await withGlobals(pdfEnv, async () => {
    const pdf = await extractStructuredInPage({ kind: "auto" });
    assert.equal(pdf.detected_kind, "pdf");
    assert.equal(pdf.pdf_detected, true);
    assert.match(pdf.pdf_hint, /PDF/i);
  });
});

test("Wave 3.8: browser_clipboard isolates session slots, bounds to 32k chars, and never calls navigator.clipboard", async () => {
  const ctx = { state: createSwState(), policy: new ExtensionPolicy(), cdp: { getPendingDialog: () => null }, hub: {} };
  const big = "X".repeat(40_000);
  const w1 = await executeTool(ctx, "browser_clipboard", { action: "write", slot: "draft", text: big, _session_scope: "sess_A" });
  assert.equal(w1.result.length, 32_000);
  assert.equal(w1.result.truncated, true);

  const rA = await executeTool(ctx, "browser_clipboard", { action: "read", slot: "draft", _session_scope: "sess_A" });
  assert.equal(rA.result.exists, true);
  assert.equal(rA.result.length, 32_000);

  // Session B cannot read Session A's slot!
  const rB = await executeTool(ctx, "browser_clipboard", { action: "read", slot: "draft", _session_scope: "sess_B" });
  assert.equal(rB.result.exists, false);
  assert.equal(rB.result.text, "");

  const clr = await executeTool(ctx, "browser_clipboard", { action: "clear", slot: "draft", _session_scope: "sess_A" });
  assert.equal(clr.result.cleared, true);
  const afterClr = await executeTool(ctx, "browser_clipboard", { action: "read", slot: "draft", _session_scope: "sess_A" });
  assert.equal(afterClr.result.exists, false);
});

test("Wave 3.9: browser_session_tabs blocks denied URLs, opens background grouped tabs, lists sanitized tabs, and closes only session tabs", async () => {
  let nextTabId = 100;
  let nextGroupId = 500;
  const tabs = new Map();
  const groups = new Map();
  const detached = [];

  await withGlobals(
    {
      chrome: {
        tabs: {
          create: async ({ url, active }) => {
            const t = { id: ++nextTabId, windowId: 1, url, title: "Opened", active: Boolean(active), groupId: -1 };
            tabs.set(t.id, t);
            return { ...t };
          },
          get: async (id) => {
            if (!tabs.has(id)) throw new Error("closed");
            return { ...tabs.get(id) };
          },
          group: async ({ tabIds, groupId }) => {
            const gid = groupId ?? ++nextGroupId;
            if (!groups.has(gid)) groups.set(gid, { id: gid, title: "", color: "blue" });
            for (const tid of tabIds) {
              if (tabs.has(tid)) tabs.get(tid).groupId = gid;
            }
            return gid;
          },
          remove: async (id) => {
            tabs.delete(id);
          },
        },
        tabGroups: {
          get: async (gid) => {
            if (!groups.has(gid)) throw new Error("missing");
            return { ...groups.get(gid) };
          },
          update: async (gid, info) => {
            if (groups.has(gid)) Object.assign(groups.get(gid), info);
            return groups.get(gid);
          },
        },
        storage: { session: { set: async () => {} } },
      },
    },
    async () => {
      const ctx = {
        state: createSwState(),
        policy: new ExtensionPolicy(),
        cdp: { detach: async (id) => detached.push(id), getPendingDialog: () => null, localNetworkGuard: null },
        hub: {},
      };

      // Fail-closed URL validation
      await assert.rejects(
        () => executeTool(ctx, "browser_session_tabs", { action: "open", url: "https://1password.com/vault", _session_scope: "s1" }),
        /Extension policy blocked/i
      );
      await assert.rejects(
        () => executeTool(ctx, "browser_session_tabs", { action: "open", url: "file:///etc/passwd", _session_scope: "s1" }),
        /Extension policy blocked/i
      );

      // Open background tabs in s1 and s2
      const o1 = await executeTool(ctx, "browser_session_tabs", {
        action: "open",
        url: "https://example.com/a?token=secret123",
        title: "Research",
        color: "purple",
        _session_scope: "s1",
      });
      assert.equal(o1.result.active, false);
      assert.equal(o1.result.url, "https://example.com/a?token=[REDACTED]");
      const o2 = await executeTool(ctx, "browser_session_tabs", {
        action: "open",
        url: "https://example.com/b",
        _session_scope: "s2",
      });

      const list1 = await executeTool(ctx, "browser_session_tabs", { action: "list", _session_scope: "s1" });
      assert.equal(list1.result.tabs.length, 1);
      assert.equal(list1.result.tabs[0].url, "https://example.com/a?token=[REDACTED]");

      // Closing s1 ONLY closes s1's tab, leaving s2's tab intact!
      const closed = await executeTool(ctx, "browser_session_tabs", { action: "close_session_tabs", _session_scope: "s1" });
      assert.deepEqual(closed.result.closed_tab_ids, [o1.result.tab_id]);
      assert.deepEqual(detached, [o1.result.tab_id]);
      assert.equal(tabs.has(o1.result.tab_id), false);
      assert.equal(tabs.has(o2.result.tab_id), true);
    }
  );
});

// ---------------------------------------------------------------------------
// 3. Existing Tool & Browser Engine Upgrades
// ---------------------------------------------------------------------------

test("Wave 3.10: browser_wait supports network_idle, url_contains, disappear, and preserves plain ms delay", async () => {
  let tabUrl = "https://example.com/loading";
  let waitVisible = true;
  const cdp = {
    attachedTabs: new Set([5]),
    inflightRequests: new Map([[5, new Map([["r1", Date.now()]])]]),
    lastNetActivity: new Map([[5, Date.now()]]),
    navigatingTabs: new Set(),
    ensureAttached: async () => false,
    getPendingDialog: () => null,
    localNetworkGuard: null,
  };

  await withGlobals(
    {
      chrome: {
        tabs: {
          get: async () => ({ id: 5, windowId: 1, active: true, url: tabUrl, title: "T" }),
          query: async () => [{ id: 5, windowId: 1, active: true, url: tabUrl, title: "T" }],
        },
        scripting: {
          executeScript: async () => [{ result: { matched: waitVisible, reason: waitVisible ? "found" : undefined } }],
        },
      },
    },
    async () => {
      const ctx = { state: createSwState(), policy: new ExtensionPolicy(), cdp, hub: {} };
      ctx.state.showAgentOverlay = false;
      ctx.state.autoGroupTabs = false;

      // Plain delay ignores MCP default timeout_ms=10000
      const t0 = Date.now();
      const plain = await executeTool(ctx, "browser_wait", { ms: 120, timeout_ms: 10000 });
      assert.equal(plain.result.waited_ms, 120);
      assert.ok(Date.now() - t0 < 1500);

      // url_contains
      setTimeout(() => {
        tabUrl = "https://example.com/dashboard?ok=1";
      }, 60);
      const urlRes = await executeTool(ctx, "browser_wait", { url_contains: "/dashboard", timeout_ms: 2000 });
      assert.equal(urlRes.result.matched, true);
      assert.match(urlRes.result.url, /\/dashboard/);

      // disappear
      setTimeout(() => {
        waitVisible = false;
      }, 60);
      const disRes = await executeTool(ctx, "browser_wait", { selector: ".spinner", disappear: true, timeout_ms: 2000 });
      assert.equal(disRes.result.matched, true);
      assert.equal(disRes.result.disappeared, true);

      // network_idle (>= 500ms quiet)
      setTimeout(() => {
        cdp.inflightRequests.get(5).clear();
        cdp.lastNetActivity.set(5, Date.now() - 600);
      }, 60);
      const netRes = await executeTool(ctx, "browser_wait", { network_idle: true, timeout_ms: 2500 });
      assert.equal(netRes.result.matched, true);
      assert.equal(netRes.result.network_idle, true);
    }
  );
});

test("Wave 3.11: browser_navigate(force=true) auto-accepts beforeunload, and browser_upload_file falls back to Page.fileChooserOpened", async () => {
  // A. beforeunload auto-accept in CdpManager
  const dbgSent = [];
  await withGlobals(
    {
      chrome: {
        debugger: {
          onEvent: { addListener() {} },
          onDetach: { addListener() {} },
          sendCommand: async (_target, method, params) => {
            dbgSent.push({ method, params });
            return {};
          },
        },
        tabs: { onRemoved: { addListener() {} } },
      },
    },
    async () => {
      const cdp = new CdpManager({ policy: new ExtensionPolicy() });
      const guard = cdp.armBeforeUnloadAutoAccept(9);
      cdp._handleCdpEvent(9, "Page.javascriptDialogOpening", { type: "beforeunload", message: "Leave site?" });
      assert.equal(cdp.getPendingDialog(9), null, "beforeunload should be auto-accepted, not queued");
      assert.deepEqual(dbgSent[0], { method: "Page.handleJavaScriptDialog", params: { accept: true } });
      guard.cancel();
      // After cancel, normal beforeunload IS recorded as pendingDialog
      cdp._handleCdpEvent(9, "Page.javascriptDialogOpening", { type: "beforeunload", message: "Leave?" });
      assert.equal(cdp.getPendingDialog(9)?.type, "beforeunload");
    }
  );

  // B. File-chooser fallback in browser_upload_file
  const fcSent = [];
  const cdp = new CdpManager({ policy: new ExtensionPolicy() });
  cdp.attachedTabs.add(12);
  cdp.enabledDomains.set(12, new Set(["Page", "DOM", "Runtime", "Network"]));
  cdp.send = async (_tid, method, params) => {
    fcSent.push({ method, params });
    return {};
  };
  cdp.dispatchClick = async () => {
    setTimeout(() => {
      cdp._handleCdpEvent(12, "Page.fileChooserOpened", { backendNodeId: 777, mode: "selectSingle" });
    }, 10);
    return { dialogOpened: false };
  };
  const tab = { id: 12, windowId: 1, active: true, url: "https://app.example.com/compose", title: "Compose" };
  await withGlobals(
    {
      chrome: {
        tabs: { get: async () => tab, query: async () => [tab] },
        scripting: {
          executeScript: async ({ func }) => {
            if (func.name === "tagFileInputInPage") {
              return [{ result: { ok: false, error: "ref_3 is not a connected <input type=\"file\"> element." } }];
            }
            if (func.name === "resolveAndHighlightRefInPage") {
              return [{ result: { ok: true, x: 50, y: 60, label: "Attach", box: { left: 20, top: 40, width: 60, height: 40 } } }];
            }
            return [{ result: { ok: true } }];
          },
        },
      },
    },
    async () => {
      const ctx = { state: createSwState(), policy: new ExtensionPolicy({ mode: "autonomous" }), cdp, hub: {} };
      ctx.state.showAgentOverlay = false;
      ctx.state.autoGroupTabs = false;
      const up = await executeTool(ctx, "browser_upload_file", {
        ref_id: "ref_3",
        file_paths: ["/Users/alice/Documents/resume.pdf"],
      });
      assert.equal(up.result.uploaded_files, 1);
      assert.equal(up.result.via_file_chooser, true);
      assert.ok(fcSent.some((c) => c.method === "Page.setInterceptFileChooserDialog" && c.params.enabled === true));
      assert.ok(fcSent.some((c) => c.method === "DOM.setFileInputFiles" && c.params.backendNodeId === 777));
      assert.ok(fcSent.some((c) => c.method === "Page.setInterceptFileChooserDialog" && c.params.enabled === false));
    }
  );
});

test("Wave 3.12: browser_drag dispatches HTML5 Input.dispatchDragEvent and browser_read_network gates redacted headers on include_headers", async () => {
  const cdp = new CdpManager({ policy: new ExtensionPolicy() });
  cdp.attachedTabs.add(20);
  const dispatched = [];
  cdp.send = async (_tid, method, params) => {
    dispatched.push({ method, params });
    if (method === "Input.dispatchMouseEvent" && params?.type === "mouseMoved" && params?.buttons === 1) {
      queueMicrotask(() => {
        cdp._handleCdpEvent(20, "Input.dragIntercepted", {
          data: {
            items: [{ mimeType: "text/plain", data: "drag-item" }],
            dragOperationsMask: 1,
          },
        });
      });
    }
    return {};
  };
  const dragOut = await cdp.dispatchDrag(20, 10, 20, 200, 300, 4, { html5Drag: true });
  assert.equal(dragOut.html5Drag, true);
  assert.ok(dispatched.some((d) => d.method === "Input.setInterceptDrags" && d.params.enabled === true));
  assert.ok(dispatched.some((d) => d.method === "Input.setInterceptDrags" && d.params.enabled === false));
  const dragTypes = dispatched.filter((d) => d.method === "Input.dispatchDragEvent").map((d) => d.params.type);
  assert.ok(dragTypes.includes("dragEnter"));
  assert.ok(dragTypes.includes("dragOver"));
  assert.ok(dragTypes.includes("drop"));
  assert.ok(
    dispatched.some(
      (d) => d.method === "Input.dispatchDragEvent" && d.params.type === "drop" && d.params.data?.items?.[0]?.data === "drag-item"
    )
  );

  // Network headers capture + redaction + includeHeaders toggle
  cdp._handleCdpEvent(20, "Network.requestWillBeSent", {
    requestId: "req_1",
    request: {
      url: "https://api.example.com/data",
      method: "GET",
      headers: { Authorization: "Bearer secret", "X-Trace-Id": "abc-123" },
    },
  });
  cdp._handleCdpEvent(20, "Network.responseReceived", {
    requestId: "req_1",
    response: {
      url: "https://api.example.com/data",
      status: 200,
      headers: { "Set-Cookie": "sid=xyz", "Content-Type": "application/json" },
    },
  });
  const withoutHdrs = cdp.getNetworkEntries(20);
  assert.equal(withoutHdrs[0].requestHeaders, undefined);
  assert.equal(withoutHdrs[0].responseHeaders, undefined);

  const withHdrs = cdp.getNetworkEntries(20, { includeHeaders: true });
  assert.equal(withHdrs[0].requestHeaders.Authorization, "[REDACTED_HEADER]");
  assert.equal(withHdrs[0].requestHeaders["X-Trace-Id"], "abc-123");
  assert.equal(withHdrs[0].responseHeaders["Set-Cookie"], "[REDACTED_HEADER]");
  assert.equal(withHdrs[0].responseHeaders["Content-Type"], "application/json");
  assert.equal(stripSensitiveHeaders({ "X-Api-Key": "k", Accept: "text/html" })["X-Api-Key"], "[REDACTED_HEADER]");
});

test("Wave 3.13: browser_evaluate_js enforces anti-TOCTOU origin verification and auto-wraps top-level await/return", async () => {
  // prepareEvaluateExpression unit checks
  assert.equal(prepareEvaluateExpression("1 + 2"), "1 + 2");
  assert.equal(prepareEvaluateExpression("'return await'"), "'return await'");
  assert.equal(prepareEvaluateExpression("(() => { return 5; })()"), "(() => { return 5; })()");
  assert.match(prepareEvaluateExpression("return document.title"), /^\(async \(\) => \{\nreturn document\.title\n\}\)\(\)$/);
  assert.match(prepareEvaluateExpression("await Promise.resolve(42)"), /^\(async \(\) => \(\nawait Promise\.resolve\(42\)\n\)\)\(\)$/);
  assert.match(
    prepareEvaluateExpression("const x = await fetch('/a'); return x.status;"),
    /^\(async \(\) => \{\nconst x = await fetch\('\/a'\); return x\.status;\n\}\)\(\)$/
  );

  // Live anti-TOCTOU origin drift check inside executeTool
  let getCalls = 0;
  const evalCalls = [];
  const cdp = {
    attachedTabs: new Set([33]),
    ensureAttached: async () => false,
    getPendingDialog: () => null,
    localNetworkGuard: null,
    send: async (_tid, method, params) => {
      evalCalls.push({ method, params });
      return { result: { value: 42 } };
    },
  };
  await withGlobals(
    {
      chrome: {
        tabs: {
          get: async () => {
            getCalls += 1;
            // First get: initial tab url; Second get (pre-eval TOCTOU check): drifted origin!
            const url = getCalls === 1 ? "https://trusted.example.com/a" : "https://other.example.com/b";
            return { id: 33, windowId: 1, active: true, url, title: "T" };
          },
        },
      },
    },
    async () => {
      const ctx = {
        state: createSwState(),
        policy: new ExtensionPolicy({ mode: "autonomous", allowEvaluateJs: true }),
        cdp,
        hub: {},
      };
      ctx.state.showAgentOverlay = false;
      ctx.state.autoGroupTabs = false;

      await assert.rejects(
        () => executeTool(ctx, "browser_evaluate_js", { tab_id: 33, expression: "return 42" }),
        /Anti-TOCTOU origin mismatch/i
      );
      assert.equal(evalCalls.length, 0, "Runtime.evaluate must NOT run after origin drift");
    }
  );

  // Same origin passes and wraps top-level return
  await withGlobals(
    {
      chrome: {
        tabs: { get: async () => ({ id: 33, windowId: 1, active: true, url: "https://trusted.example.com/a", title: "T" }) },
      },
    },
    async () => {
      const ctx = {
        state: createSwState(),
        policy: new ExtensionPolicy({ mode: "autonomous", allowEvaluateJs: true }),
        cdp,
        hub: {},
      };
      ctx.state.showAgentOverlay = false;
      ctx.state.autoGroupTabs = false;
      const out = await executeTool(ctx, "browser_evaluate_js", { tab_id: 33, expression: "return 42" });
      assert.equal(out.result.value, 42);
      assert.match(evalCalls[0].params.expression, /^\(async \(\) => \{/);
    }
  );
});

test("Wave 3.14: snapshot.js traverses Shadow DOM <slot> assignedNodes and scores fuzzy matches accurately", async () => {
  // Slotted button & text inside custom Web Component
  const slottedBtn = makeFakeElement("button", { text: "Deploy Release" });
  const slottedText = makeFakeElement("span", { text: "Slotted Announcement" });
  const slotEl = makeFakeElement("slot", {
    assignedNodes: () => [slottedBtn, slottedText],
  });
  const shadowWrapper = makeFakeElement("div", { children: [slotEl] });
  const shadowRoot = {
    nodeType: 11,
    children: [shadowWrapper],
    childNodes: [shadowWrapper],
  };
  shadowWrapper.parentNode = shadowRoot;
  const customHost = makeFakeElement("my-card", { shadowRoot });
  // Also include extra buttons to verify fuzzy ranking hierarchy
  const exactBtn = makeFakeElement("button", { text: "Checkout" });
  const prefixBtn = makeFakeElement("button", { text: "Checkout Now" });
  const wordBtn = makeFakeElement("button", { text: "Proceed to Checkout" });
  const typoBtn = makeFakeElement("button", { text: "Chekout" });
  const unrelatedBtn = makeFakeElement("button", { text: "Cancel" });
  const body = makeFakeElement("body", {
    children: [customHost, unrelatedBtn, typoBtn, wordBtn, prefixBtn, exactBtn],
  });
  const env = attachFakeDoc(body, { href: "https://app.example.com/cart" });

  await withGlobals(env, async () => {
    const snap = buildPageSnapshotInPage({ interactiveOnly: false, maxNodes: 50 });
    assert.equal(snap.ok, true);
    assert.match(snap.snapshot, /Deploy Release/, "Slotted button must appear in snapshot");
    assert.match(snap.snapshot, /Slotted Announcement/, "Slotted text must appear in snapshot text excerpt");

    const textOut = extractReadablePageTextInPage({ maxChars: 4000 });
    assert.equal(textOut.ok, true);
    assert.match(textOut.text, /Slotted Announcement/, "Slotted text must appear in get_page_text");

    const found = buildPageSnapshotInPage({ searchQuery: "checkout", interactiveOnly: true, maxNodes: 10 });
    assert.equal(found.ok, true);
    const names = found.matches.map((m) => m.name);
    assert.equal(names.includes("Cancel"), false, "unrelated element must be excluded");
    assert.equal(names[0], "Checkout", "exact match must rank #1");
    assert.equal(names[1], "Checkout Now", "prefix match must rank #2");
    assert.equal(names[2], "Proceed to Checkout", "word-boundary match must rank #3");
    assert.ok(names.includes("Chekout"), "typo/edit-distance match must be included");
    assert.ok(found.matches[0].score > found.matches[1].score);
    assert.ok(found.matches[1].score > found.matches[2].score);
    assert.ok(found.matches[2].score > found.matches.find((m) => m.name === "Chekout").score);
  });
});

// ---------------------------------------------------------------------------
// 4. Concurrent Multi-Tab State & Side Panel Isolation
// ---------------------------------------------------------------------------

test("Wave 3.15: concurrent multi-tab state keeps Tab B unlocked when Tab A runs (maxConcurrentTurns=2) and isolates chat_cancel", async () => {
  const connectListeners = [];
  const fakeTabs = new Map([
    [11, { id: 11, windowId: 1, active: true, url: "https://a.example.com", title: "Tab A", groupId: -1 }],
    [22, { id: 22, windowId: 1, active: false, url: "https://b.example.com", title: "Tab B", groupId: -1 }],
    [33, { id: 33, windowId: 1, active: false, url: "https://c.example.com", title: "Tab C", groupId: -1 }],
  ]);

  const makePort = (tabId) => {
    const msgListeners = [];
    const discListeners = [];
    return {
      name: "sidepanel",
      sender: { id: "ext-w3", url: `chrome-extension://ext-w3/sidepanel.html?tabId=${tabId}` },
      posted: [],
      postMessage(m) {
        this.posted.push(m);
      },
      onMessage: { addListener: (fn) => msgListeners.push(fn) },
      onDisconnect: { addListener: (fn) => discListeners.push(fn) },
      async emit(m) {
        for (const fn of msgListeners) await fn(m);
      },
    };
  };

  await withGlobals(
    {
      chrome: {
        runtime: {
          id: "ext-w3",
          getURL: (p) => `chrome-extension://ext-w3/${p}`,
          onConnect: { addListener: (fn) => connectListeners.push(fn) },
        },
        storage: {
          local: { get: async () => ({}), set: async () => {} },
          session: { get: async () => ({}), set: async () => {} },
        },
        tabs: {
          get: async (id) => ({ ...fakeTabs.get(id) }),
          query: async () => [...fakeTabs.values()],
        },
        tabGroups: { query: async () => [] },
      },
    },
    async () => {
      const state = createSwState();
      state.bootstrapDone = true;
      state.maxConcurrentTurns = 2;
      state.tabSessionKeys.set(11, "sess_A");
      state.tabSessionKeys.set(22, "sess_B");
      state.tabSessionKeys.set(33, "sess_C");
      setSessionChatBinding(state, "sess_A", { chatId: "chat_A" });
      setSessionChatBinding(state, "sess_B", { chatId: "chat_B" });
      setSessionChatBinding(state, "sess_C", { chatId: "chat_C" });

      // Tab A is running 1 turn (1 of 2 concurrent slots)
      upsertActiveTurn(state, { turnId: "turn_A", chatId: "chat_A", sessionKey: "sess_A", tabId: 11 });

      const hub = {
        authenticated: true,
        sent: [],
        send(m) {
          this.sent.push(m);
          return true;
        },
      };
      const cdp = { attachedTabs: new Set(), getPendingDialog: () => null };
      registerSidepanelBridge({ state, policy: new ExtensionPolicy(), cdp, hub }, { performEmergencyStopCleanup: async () => {} });

      const portA = makePort(11);
      const portB = makePort(22);
      for (const fn of connectListeners) {
        fn(portA);
        fn(portB);
      }
      await new Promise((r) => setTimeout(r, 25));

      const initA = portA.posted.find((m) => m.type === "init_state");
      const initB = portB.posted.find((m) => m.type === "init_state");
      assert.equal(initA.turnState.running, true, "Tab A must show its own turn running");
      assert.equal(initA.turnState.otherTabRunning, undefined);
      assert.equal(initB.turnState.running, false, "Tab B MUST stay UNLOCKED when runningTurnsCount < maxConcurrentTurns");
      assert.equal(initB.turnState.otherTabRunning, undefined);
      assert.equal(initB.turnState.runningTurnsCount, 1);

      // Now Tab B ALSO starts a concurrent turn (2 of 2 slots full) -> Tab C gets otherTabRunning=true!
      upsertActiveTurn(state, { turnId: "turn_B", chatId: "chat_B", sessionKey: "sess_B", tabId: 22 });
      const portC = makePort(33);
      for (const fn of connectListeners) fn(portC);
      await new Promise((r) => setTimeout(r, 25));
      const initC = portC.posted.find((m) => m.type === "init_state");
      assert.equal(initC.turnState.running, true);
      assert.equal(initC.turnState.otherTabRunning, true);
      assert.equal(initC.turnState.runningTurnsCount, 2);

      // Canceling Tab A sends Tab A's turn_id + chat_id and NEVER cancels Tab B!
      hub.sent.length = 0;
      await portA.emit({ type: "chat_cancel" });
      assert.deepEqual(
        hub.sent.filter((m) => m.type === "chat_cancel"),
        [{ type: "chat_cancel", turn_id: "turn_A", chat_id: "chat_A" }]
      );

      // Removing Tab A leaves Tab B running and activeTurnRunning=true
      removeActiveTurn(state, { turnId: "turn_A", chatId: "chat_A" });
      assert.equal(state.activeTurnRunning, true);
      assert.equal(findActiveTurnForSession(state, { sessionKey: "sess_A", chatId: "chat_A" }), null);
      assert.equal(findActiveTurnForSession(state, { sessionKey: "sess_B", chatId: "chat_B" })?.turnId, "turn_B");
    }
  );
});

test("Wave 3.16: sidepanel.js & background.js wire concurrent turns and plan_update chat_id guard with zero forbidden sinks", () => {
  const turnEventsSrc = readFileSync(new URL("../extension/ui/sidepanel/turn_events.js", import.meta.url), "utf8");
  const sessionEventsSrc = readFileSync(new URL("../extension/lib/hub_events/session_events.js", import.meta.url), "utf8");
  const turnLifecycleSrc = readFileSync(new URL("../extension/lib/hub_events/turn_lifecycle.js", import.meta.url), "utf8");
  assert.match(turnEventsSrc, /plan_update\(msg\)\s*\{\s*\n\s*if \(msg\.chat_id && msg\.chat_id !== st\.activeChatId\) return;/);
  assert.match(turnEventsSrc, /Array\.isArray\(msg\.running_turns\)/);
  assert.match(sessionEventsSrc, /Array\.isArray\(msg\.running_turns\)/);
  assert.match(turnLifecycleSrc, /getTurnRegistry\(state\)/);

  const ownedExtFiles = [
    "../extension/background.js",
    "../extension/sidepanel.js",
  ];
  const walkLib = (dirUrl, relPrefix) => {
    for (const entry of readdirSync(dirUrl, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        walkLib(new URL(`${entry.name}/`, dirUrl), `${relPrefix}${entry.name}/`);
      } else if (entry.name.endsWith(".js")) {
        ownedExtFiles.push(`${relPrefix}${entry.name}`);
      }
    }
  };
  walkLib(new URL("../extension/lib/", import.meta.url), "../extension/lib/");
  walkLib(new URL("../extension/ui/sidepanel/", import.meta.url), "../extension/ui/sidepanel/");
  const stripComments = (code) =>
    code.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:\\])\/\/[^\n]*/g, "$1");
  const forbidden = /\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b|\beval\s*\(|\bnew\s+Function\b|\binstanceof\s+HTMLElement\b/;
  for (const rel of ownedExtFiles) {
    const src = stripComments(readFileSync(new URL(rel, import.meta.url), "utf8"));
    assert.equal(forbidden.test(src), false, `Forbidden DOM/eval sink found in ${rel}`);
  }
});

test("Wave 3.17: background navigation and interactions never steal active tab focus and emulate CDP focus instead", async () => {
  const { executeTool } = await import("../extension/lib/tool_executor.js");
  const { ExtensionPolicy } = await import("../extension/lib/policy.js");
  const { createSwState } = await import("../extension/lib/sw_state.js");

  const tabs = new Map([
    [1, { id: 1, windowId: 1, url: "https://user-working.example.com/", title: "User Work", active: true, groupId: -1, status: "complete" }],
    [2, { id: 2, windowId: 1, url: "https://agent-bg.example.com/", title: "Agent BG", active: false, groupId: -1, status: "complete" }],
  ]);
  let nextId = 3;
  const focusUpdates = [];
  const windowFocusCalls = [];
  const createdCalls = [];
  const focusEmulationCalls = [];

  await withGlobals(
    {
      chrome: {
        tabs: {
          get: async (id) => {
            const t = tabs.get(id);
            if (!t) throw new Error(`No tab ${id}`);
            return { ...t };
          },
          query: async (q = {}) => {
            let out = [...tabs.values()];
            if (q.active) out = out.filter((t) => t.active);
            if (typeof q.windowId === "number") out = out.filter((t) => t.windowId === q.windowId);
            return out.map((t) => ({ ...t }));
          },
          create: async (opts = {}) => {
            createdCalls.push({ ...opts });
            const id = nextId++;
            const t = { id, windowId: 1, url: opts.url || "about:blank", title: "", active: Boolean(opts.active), groupId: -1, status: "complete" };
            if (opts.active) {
              for (const existing of tabs.values()) existing.active = false;
            }
            tabs.set(id, t);
            return { ...t };
          },
          update: async (id, patch = {}) => {
            if (patch.active === true) focusUpdates.push({ id, patch });
            const t = tabs.get(id);
            if (!t) throw new Error(`No tab ${id}`);
            if (patch.active) {
              for (const existing of tabs.values()) existing.active = false;
              t.active = true;
            }
            if (typeof patch.url === "string") t.url = patch.url;
            return { ...t };
          },
        },
        windows: {
          getAll: async () => [{ id: 1, type: "normal" }],
          update: async (id, patch) => {
            if (patch?.focused) windowFocusCalls.push({ id, patch });
            return { id };
          },
        },
        tabGroups: { query: async () => [] },
        scripting: {
          executeScript: async () => [{ result: { ok: true, x: 50, y: 50, width: 100, height: 30, label: "Submit", scrolled: true, scrollY: 400, scrollHeight: 1200, innerHeight: 600 } }],
        },
        storage: {
          session: { set: async () => {}, get: async () => ({}) },
          local: { set: async () => {}, get: async () => ({}) },
        },
      },
    },
    async () => {
      const state = createSwState();
      state.autoGroupTabs = false;
      state.showAgentOverlay = false;
      state.humanMotionEnabled = false;
      const policy = new ExtensionPolicy();
      policy.updateFromHub({ mode: "unattended" });
      const cdp = {
        attachedTabs: new Set([2]),
        getPendingDialog: () => null,
        onceDialogOpened: () => ({ promise: new Promise(() => {}), cancel() {} }),
        ensureAttached: async (tid) => {
          cdp.attachedTabs.add(tid);
        },
        setFocusEmulation: async (tid, enabled) => {
          focusEmulationCalls.push({ tid, enabled });
        },
        getViewportCss: async () => ({ width: 1280, height: 800 }),
        dispatchClick: async () => {},
        dispatchMouseMove: async () => {},
        dispatchScroll: async () => {},
        dispatchKey: async () => {},
        waitForActionSettle: async () => ({ settled: true }),
        insertText: async () => {},
        send: async () => ({}),
        detach: async () => {},
      };
      const ctx = { state, policy, cdp };

      // 1. browser_navigate(new_tab=true) opens in background without stealing active tab 1
      const navNew = await executeTool(
        ctx,
        "browser_navigate",
        { url: "https://bg-new.example.com/", new_tab: true, wait_until_loaded: false, _session_scope: "mcp:sess-A" },
        { source: "mcp" }
      );
      assert.equal(createdCalls[0].active, false, "new_tab must open in background by default");
      assert.equal(tabs.get(1).active, true, "user's active working tab 1 must remain active");
      assert.equal(tabs.get(navNew.result.tab_id).active, false);

      // 2. browser_navigate on existing background tab 2 does NOT activate tab 2
      await executeTool(
        ctx,
        "browser_navigate",
        { tab_id: 2, url: "https://agent-bg.example.com/step2", wait_until_loaded: false, _session_scope: "mcp:sess-A" },
        { source: "mcp" }
      );
      assert.equal(tabs.get(1).active, true, "navigating background tab must not steal focus from user tab 1");

      // 3. browser_click_at + browser_press_key + browser_scroll on background tab 2 never steal focus
      //    and enable CDP focus emulation for interactive tools
      await executeTool(
        ctx,
        "browser_click_at",
        { tab_id: 2, x: 50, y: 50, _session_scope: "mcp:sess-A" },
        { source: "mcp" }
      );
      await executeTool(
        ctx,
        "browser_press_key",
        { tab_id: 2, key: "Enter", _session_scope: "mcp:sess-A" },
        { source: "mcp" }
      );
      await executeTool(
        ctx,
        "browser_scroll",
        { tab_id: 2, direction: "down", _session_scope: "mcp:sess-A" },
        { source: "mcp" }
      );
      assert.equal(focusUpdates.length, 0, "automated navigation and interactions must NEVER call chrome.tabs.update(..., { active: true })");
      assert.equal(tabs.get(1).active, true, "user's working tab 1 must stay active throughout");
      assert.ok(
        focusEmulationCalls.some((c) => c.tid === 2 && c.enabled === true),
        "background tab interactions must call cdp.setFocusEmulation(tabId, true)"
      );

      // 4. browser_switch_tab switches the tab inside its window without raising the OS window (focused: true)
      await executeTool(
        ctx,
        "browser_switch_tab",
        { tab_id: 2, _session_scope: "mcp:sess-A" },
        { source: "mcp" }
      );
      assert.equal(
        windowFocusCalls.length,
        0,
        "browser_switch_tab must not call chrome.windows.update(..., { focused: true }) and flash Chrome over other apps"
      );
    }
  );
});

test("Wave 3.18: multi-session AGY & Side Panel tab/group isolation prevents cross-session leaks, hijacking, and mixed grouping", async () => {
  const { executeTool } = await import("../extension/lib/tool_executor.js");
  const {
    adoptSessionGroupForTab,
    addTabToActiveSessionGroup,
    closeAgentCreatedTabs,
    getSessionTabStripPayload,
    highlightWorkingTab,
    removeTabFromSessionGroup,
    ungroupAgentTabs,
  } = await import("../extension/lib/tab_manager.js");
  const { ExtensionPolicy } = await import("../extension/lib/policy.js");
  const { createSwState } = await import("../extension/lib/sw_state.js");

  const tabs = new Map([
    [1, { id: 1, windowId: 1, url: "https://user.example.com/", title: "User Tab", active: true, groupId: -1, pinned: false, status: "complete" }],
    [10, { id: 10, windowId: 1, url: "https://sidepanel.example.com/", title: "SP Tab", active: false, groupId: 70, pinned: false, status: "complete" }],
  ]);
  const groups = new Map([
    [70, { id: 70, windowId: 1, title: "Side Panel Chat", color: "blue", collapsed: false }],
  ]);
  let nextTabId = 20;
  let nextGroupId = 80;
  const ungroupedCalls = [];

  await withGlobals(
    {
      chrome: {
        tabs: {
          get: async (id) => {
            const t = tabs.get(id);
            if (!t) throw new Error(`No tab ${id}`);
            return { ...t };
          },
          query: async (q = {}) => {
            let out = [...tabs.values()];
            if (q.active) out = out.filter((t) => t.active);
            if (typeof q.groupId === "number") out = out.filter((t) => t.groupId === q.groupId);
            if (typeof q.windowId === "number") out = out.filter((t) => t.windowId === q.windowId);
            return out.map((t) => ({ ...t }));
          },
          create: async ({ url = "about:blank", active = false, windowId = 1 } = {}) => {
            const id = nextTabId++;
            const t = { id, windowId, url, title: `Tab ${id}`, active: Boolean(active), groupId: -1, pinned: false, status: "complete" };
            tabs.set(id, t);
            return { ...t };
          },
          update: async (id, patch = {}) => {
            const t = tabs.get(id);
            if (!t) throw new Error(`No tab ${id}`);
            if (typeof patch.url === "string") t.url = patch.url;
            if (patch.active) {
              for (const existing of tabs.values()) existing.active = false;
              t.active = true;
            }
            return { ...t };
          },
          remove: async (id) => {
            tabs.delete(id);
          },
          group: async ({ tabIds = [], groupId } = {}) => {
            let gid = groupId;
            if (gid == null) {
              gid = nextGroupId++;
              const firstTab = tabs.get(tabIds[0]);
              groups.set(gid, { id: gid, windowId: firstTab?.windowId ?? 1, title: "", color: "grey", collapsed: false });
            }
            for (const tid of tabIds) {
              const t = tabs.get(tid);
              if (t) t.groupId = gid;
            }
            return gid;
          },
          ungroup: async (ids) => {
            const arr = Array.isArray(ids) ? ids : [ids];
            ungroupedCalls.push(...arr);
            for (const tid of arr) {
              const t = tabs.get(tid);
              if (t) t.groupId = -1;
            }
          },
        },
        windows: {
          getAll: async () => [{ id: 1, type: "normal" }, { id: 2, type: "normal" }],
          update: async () => {},
        },
        tabGroups: {
          get: async (gid) => {
            const g = groups.get(gid);
            if (!g) throw new Error(`No group ${gid}`);
            return { ...g };
          },
          update: async (gid, patch = {}) => {
            const g = groups.get(gid);
            if (g) Object.assign(g, patch);
            return g ? { ...g } : null;
          },
          query: async () => [...groups.values()].map((g) => ({ ...g })),
        },
        scripting: {
          executeScript: async () => [{ result: { ok: true, title: "Page", text: "Content", url: "https://example.com/" } }],
        },
        sidePanel: { setOptions: async () => {} },
        storage: {
          session: { set: async () => {}, get: async () => ({}) },
          local: { set: async () => {}, get: async () => ({}) },
        },
      },
    },
    async () => {
      const state = createSwState();
      state.autoGroupTabs = true;
      state.showAgentOverlay = false;
      state.sessionKey = "sess_sp";
      state.activeTurnRunning = true;
      state.activeTurnTabId = 10;
      state.tabSessionKeys.set(10, "sess_sp");
      state.agentGroupedTabs.add(10);
      state.ownedGroupIds.add(70);
      state.sessionGroups.set("sess_sp", {
        groupId: 70,
        windowId: 1,
        groupsByWindow: { 1: 70 },
        title: "Side Panel Chat",
        baseTitle: "Side Panel Chat",
        color: "blue",
        hex: "#3b82f6",
        done: false,
      });

      const policy = new ExtensionPolicy();
      policy.updateFromHub({ mode: "unattended" });
      const cdp = {
        attachedTabs: new Set(),
        getPendingDialog: () => null,
        onceDialogOpened: () => ({ promise: new Promise(() => {}), cancel() {} }),
        ensureAttached: async () => {},
        detach: async () => {},
      };
      const ctx = { state, policy, cdp };

      // 1. Session A opens a grouped workspace tab; Session B opens its own workspace tab
      const openA = await executeTool(
        ctx,
        "browser_session_tabs",
        { action: "open", url: "https://session-a.example.com/", title: "AGY A", _session_scope: "mcp:sess-A" },
        { source: "mcp" }
      );
      const tabA = openA.result.tab_id;
      const groupA = openA.result.group_id;
      assert.equal(state.agentGroupedTabs.has(tabA), false, "MCP workspace tab must not pollute Side Panel agentGroupedTabs");

      const openB = await executeTool(
        ctx,
        "browser_session_tabs",
        { action: "open", url: "https://session-b.example.com/", title: "AGY B", _session_scope: "mcp:sess-B" },
        { source: "mcp" }
      );
      const tabB = openB.result.tab_id;
      const groupB = openB.result.group_id;
      assert.notEqual(groupA, groupB, "Session A and Session B must get distinct Chrome tab groups");
      assert.notEqual(groups.get(groupA).color, groups.get(groupB).color, "distinct sessions should avoid colliding group colors");
      assert.notEqual(groups.get(groupA).color, "blue", "MCP session should avoid colliding with active Side Panel group color");

      // Also verify browser_navigate(new_tab=true) from Session B joins Session B's group (never Session A's)
      const navB2 = await executeTool(
        ctx,
        "browser_navigate",
        { url: "https://session-b-2.example.com/", new_tab: true, wait_until_loaded: false, _session_scope: "mcp:sess-B" },
        { source: "mcp" }
      );
      const tabB2 = navB2.result.tab_id;
      assert.equal(tabs.get(tabB2).groupId, groupB, "Session B new_tab must join Session B's existing group");

      // 2. browser_list_tabs isolates Session A, Session B, and Side Panel
      const listA = await executeTool(ctx, "browser_list_tabs", { _session_scope: "mcp:sess-A" }, { source: "mcp" });
      const listAIds = listA.result.tabs.map((t) => t.id);
      assert.ok(listAIds.includes(tabA), "Session A sees its own tab");
      assert.equal(listAIds.includes(tabB), false, "Session A must NOT see Session B's tab");
      assert.equal(listAIds.includes(tabB2), false, "Session A must NOT see Session B's second tab");
      assert.equal(listAIds.includes(10), false, "Session A must NOT see active Side Panel turn tab");
      assert.equal(listA.result.groups.some((g) => g.id === groupB), false, "Session A must NOT see Session B's group");

      const listAAgentOnly = await executeTool(
        ctx,
        "browser_list_tabs",
        { agent_only: true, _session_scope: "mcp:sess-A" },
        { source: "mcp" }
      );
      assert.deepEqual(listAAgentOnly.result.tabs.map((t) => t.id), [tabA], "agent_only must only return Session A's tabs");

      // 3. Session A cannot read, navigate, switch, close, group, ungroup, or adopt Session B's tab
      await assert.rejects(
        () => executeTool(ctx, "browser_get_page_text", { tab_id: tabB, _session_scope: "mcp:sess-A" }, { source: "mcp" }),
        /Session isolation blocked/
      );
      await assert.rejects(
        () => executeTool(ctx, "browser_navigate", { tab_id: tabB, url: "https://hijack.example.com/", wait_until_loaded: false, _session_scope: "mcp:sess-A" }, { source: "mcp" }),
        /Session isolation blocked/
      );
      await assert.rejects(
        () => executeTool(ctx, "browser_switch_tab", { tab_id: tabB, _session_scope: "mcp:sess-A" }, { source: "mcp" }),
        /Session isolation blocked/
      );
      await assert.rejects(
        () => executeTool(ctx, "browser_close_tab", { tab_id: tabB, _session_scope: "mcp:sess-A" }, { source: "mcp" }),
        /Session isolation blocked/
      );
      await assert.rejects(
        () => executeTool(ctx, "browser_tab_group", { action: "group", tab_ids: [tabB], _session_scope: "mcp:sess-A" }, { source: "mcp" }),
        /Session isolation blocked/
      );
      await assert.rejects(
        () => executeTool(ctx, "browser_tab_group", { action: "ungroup", tab_ids: [tabB], _session_scope: "mcp:sess-A" }, { source: "mcp" }),
        /Refused to ungroup/
      );
      await assert.rejects(
        () => executeTool(ctx, "browser_session_tabs", { action: "ensure_group", tab_ids: [tabB], _session_scope: "mcp:sess-A" }, { source: "mcp" }),
        /owned by another session workspace/
      );
      // Session A also cannot adopt Side Panel tab 10 into its MCP workspace group
      await assert.rejects(
        () => executeTool(ctx, "browser_session_tabs", { action: "ensure_group", tab_ids: [10], _session_scope: "mcp:sess-A" }, { source: "mcp" }),
        /owned by a Side Panel session/
      );

      // 4. Omitted tab_id from Session A routes to Session A's own tabA (not active user tab 1 or Session B's tabB)
      const scopedReadA = await executeTool(
        ctx,
        "browser_get_page_text",
        { _session_scope: "mcp:sess-A" },
        { source: "mcp" }
      );
      assert.equal(scopedReadA.currentUrl, "https://session-a.example.com/");

      // 5. Side Panel must NEVER adopt, hijack, expose in availableTabs, or ungroup an external MCP workspace group
      const adopted = await adoptSessionGroupForTab(state, tabs.get(tabA));
      assert.equal(adopted, null, "Side Panel must never adopt an external MCP workspace group");

      const highlighted = await highlightWorkingTab(state, policy, tabA, { forceJoin: true, sessionKey: "sess_sp" });
      assert.equal(highlighted, false, "Side Panel highlightWorkingTab must refuse to steal an MCP workspace tab");
      assert.equal(tabs.get(tabA).groupId, groupA);

      await assert.rejects(
        () => addTabToActiveSessionGroup(state, policy, tabA, { sessionKey: "sess_sp" }),
        /belongs to another Antigravity session/
      );

      const strip = await getSessionTabStripPayload(state, policy, { windowId: 1, sessionKey: "sess_sp" });
      assert.equal(
        strip.availableTabs.some((t) => t.id === tabA || t.id === tabB),
        false,
        "Side Panel availableTabs must exclude external MCP workspace tabs"
      );

      await ungroupAgentTabs(state, policy, { sessionKey: null });
      assert.equal(tabs.get(tabA).groupId, groupA, "Side Panel ungroupAgentTabs must NEVER ungroup MCP Session A's tabs");
      assert.equal(tabs.get(tabB).groupId, groupB, "Side Panel ungroupAgentTabs must NEVER ungroup MCP Session B's tabs");
      assert.equal(ungroupedCalls.includes(tabA), false);
      assert.equal(ungroupedCalls.includes(tabB), false);

      // 6. Side Panel cleanup, closeAgentCreatedTabs, and removeTabFromSessionGroup must NEVER close MCP workspace tabs
      const spCleanup = await executeTool(
        ctx,
        "browser_tab_group",
        { action: "cleanup", _session_scope: "sidepanel:chat_sp_A" },
        { source: "sidepanel", chatId: "chat_sp_A" }
      );
      assert.equal(spCleanup.result.cleaned_up_tabs.includes(tabA), false, "Side Panel cleanup must never close MCP Session A tab");
      assert.equal(spCleanup.result.cleaned_up_tabs.includes(tabB), false, "Side Panel cleanup must never close MCP Session B tab");
      assert.ok(tabs.has(tabA) && tabs.has(tabB), "MCP Session A & B tabs must survive Side Panel cleanup");

      const closedGlobal = await closeAgentCreatedTabs(state, policy, cdp, { onlyTurnTabs: false, sessionKey: null });
      assert.equal(closedGlobal.includes(tabA), false, "closeAgentCreatedTabs must never close MCP Session A tab");
      assert.equal(closedGlobal.includes(tabB), false, "closeAgentCreatedTabs must never close MCP Session B tab");
      assert.ok(tabs.has(tabA) && tabs.has(tabB));

      await removeTabFromSessionGroup(state, policy, cdp, tabA, { closeIfAgent: true });
      assert.ok(tabs.has(tabA), "removeTabFromSessionGroup must never close external MCP workspace tab");
      assert.equal(tabs.get(tabA).groupId, groupA);

      // 7. Concurrent Side Panel Chat B cannot see or access Side Panel Chat A's active turn tab 10
      state.activeTurns.set("chat_sp_A", { turnId: "t_A", chatId: "chat_sp_A", sessionKey: "sess_sp", tabId: 10 });
      const spListB = await executeTool(
        ctx,
        "browser_list_tabs",
        { _session_scope: "sidepanel:chat_sp_B" },
        { source: "sidepanel", chatId: "chat_sp_B" }
      );
      assert.equal(
        spListB.result.tabs.some((t) => t.id === 10),
        false,
        "Concurrent Side Panel Chat B must not see Chat A's active turn tab"
      );
      await assert.rejects(
        () => executeTool(ctx, "browser_get_page_text", { tab_id: 10, _session_scope: "sidepanel:chat_sp_B" }, { source: "sidepanel", chatId: "chat_sp_B" }),
        /Session isolation blocked/
      );
    }
  );
});
