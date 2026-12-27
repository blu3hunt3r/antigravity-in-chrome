// Wave 2B-2 Unit Tests: Side Panel `@`-Tab Mention Upgrade (pure Node ESM).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import {
  handleGetMentionCandidates,
  sanitizeSafeFaviconUrl,
} from "../extension/lib/panel_commands/tab_commands.js";
import { ExtensionPolicy } from "../extension/lib/policy.js";
import {
  CHROME_GROUP_COLOR_HEX,
  createMentionMenuController,
  filterAndRankMentionTabs,
  findMentionTrigger,
  getMentionStatusMeta,
  sanitizeSafeFaviconUrl as sanitizeUiFaviconUrl,
} from "../extension/ui/dom_controls.js";
import {
  MAX_MENTIONED_TABS,
  createComposerController,
} from "../extension/ui/sidepanel/composer.js";
import { createSidepanelState } from "../extension/ui/sidepanel/state.js";

function createTestDom() {
  class FakeClassList {
    constructor() {
      this._set = new Set();
    }
    _sync(str) {
      this._set = new Set(String(str || "").split(/\s+/).filter(Boolean));
    }
    _str() {
      return [...this._set].join(" ");
    }
    add(...cls) {
      for (const c of cls) this._set.add(c);
    }
    remove(...cls) {
      for (const c of cls) this._set.delete(c);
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
      if (this.parentNode) {
        const idx = this.parentNode.childNodes.indexOf(this);
        if (idx >= 0) this.parentNode.childNodes.splice(idx, 1);
        this.parentNode = null;
        this.parentElement = null;
      }
    }
  }

  class FakeElement extends FakeNode {
    constructor(tagName) {
      super(1);
      this.tagName = String(tagName).toUpperCase();
      this.childNodes = [];
      this.attributes = new Map();
      this.dataset = {};
      this.style = {
        setProperty(k, v) {
          this[k] = v;
        },
      };
      this.listeners = new Map();
      this.classList = new FakeClassList();
      this.id = "";
      this.value = "";
      this.src = "";
      this.alt = "";
      this.title = "";
      this.type = "";
      this.referrerPolicy = "";
      this.focused = false;
      this.scrollHeight = 44;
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
    get textContent() {
      return this.childNodes.map((n) => n.textContent).join("");
    }
    set textContent(v) {
      this.childNodes = [];
      const s = String(v ?? "");
      if (s) this.appendChild(new FakeNode(3, s));
    }
    setAttribute(k, v) {
      this.attributes.set(k, String(v));
      if (k === "class") this.className = String(v);
      if (k === "id") this.id = String(v);
    }
    getAttribute(k) {
      if (k === "class") return this.className;
      return this.attributes.has(k) ? this.attributes.get(k) : null;
    }
    removeAttribute(k) {
      this.attributes.delete(k);
      if (k === "src") this.src = "";
    }
    contains(other) {
      let cur = other;
      while (cur) {
        if (cur === this) return true;
        cur = cur.parentNode || cur.parentElement;
      }
      return false;
    }
    appendChild(child) {
      child.remove();
      child.parentNode = this;
      child.parentElement = this;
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
      next.remove();
      next.parentNode = this;
      next.parentElement = this;
      this.childNodes[idx] = next;
      return prev;
    }
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, []);
      this.listeners.get(type).push(fn);
    }
    removeEventListener(type, fn) {
      const list = this.listeners.get(type);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx >= 0) list.splice(idx, 1);
    }
    dispatchEvent(type, ev = {}) {
      for (const fn of [...(this.listeners.get(type) || [])]) {
        fn({ target: this, stopPropagation() {}, preventDefault() {}, ...ev });
      }
    }
    click() {
      this.dispatchEvent("click");
    }
    focus() {
      this.focused = true;
    }
    setSelectionRange(start, end) {
      this.selectionStart = start;
      this.selectionEnd = end;
    }
    scrollIntoView() {}
    querySelectorAll(sel) {
      const out = [];
      const walk = (el) => {
        for (const c of el.children) {
          if (sel.startsWith(".")) {
            if (c.classList.contains(sel.slice(1))) out.push(c);
          } else if (c.tagName === sel.toUpperCase()) {
            out.push(c);
          }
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

  const docListeners = new Map();
  return {
    body: new FakeElement("body"),
    documentElement: new FakeElement("html"),
    activeElement: null,
    createElement(tag) {
      return new FakeElement(tag);
    },
    createTextNode(text) {
      return new FakeNode(3, text);
    },
    addEventListener(type, fn) {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    },
    removeEventListener(type, fn) {
      const list = docListeners.get(type);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx >= 0) list.splice(idx, 1);
    },
    dispatchEvent(type, ev = {}) {
      for (const fn of [...(docListeners.get(type) || [])]) {
        fn({ preventDefault() {}, stopPropagation() {}, ...ev });
      }
    },
  };
}

function makeKeyEvent(key, extra = {}) {
  let prevented = false;
  return {
    key,
    shiftKey: false,
    preventDefault() {
      prevented = true;
    },
    get defaultPrevented() {
      return prevented;
    },
    ...extra,
  };
}

function withFakeChrome(mockChrome, fn) {
  const prev = globalThis.chrome;
  globalThis.chrome = mockChrome;
  const res = fn();
  if (res && typeof res.finally === "function") {
    return res.finally(() => {
      globalThis.chrome = prev;
    });
  }
  globalThis.chrome = prev;
  return res;
}

// ---------------------------------------------------------------------------
// 1. Safe Favicon Validation (Worker + UI Defense-in-Depth)
// ---------------------------------------------------------------------------

test("sanitizeSafeFaviconUrl strictly allows http/https/data:image<=8KB and blocks unsafe schemes", () => {
  for (const fn of [sanitizeSafeFaviconUrl, sanitizeUiFaviconUrl]) {
    // Allowed URLs
    assert.equal(
      fn("https://github.githubassets.com/favicons/favicon.png"),
      "https://github.githubassets.com/favicons/favicon.png"
    );
    assert.equal(fn("http://localhost:3000/favicon.ico"), "http://localhost:3000/favicon.ico");
    const smallPng = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB";
    assert.equal(fn(smallPng), smallPng);
    const cleanSvg = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg'%3E%3C/svg%3E";
    assert.equal(fn(cleanSvg), cleanSvg);

    // Exact 8KB boundary
    const prefix = "data:image/png;base64,";
    const exact8k = prefix + "A".repeat(8192 - prefix.length);
    const over8k = prefix + "A".repeat(8193 - prefix.length);
    assert.equal(fn(exact8k), exact8k);
    assert.equal(fn(over8k), "", "data:image > 8KB must be rejected");

    // Blocked schemes & injection vectors
    for (const bad of [
      "javascript:alert(1)",
      "JAVASCRIPT:void(0)",
      "  javascript:alert(1)  ",
      "chrome://favicon2/?size=32",
      "chrome://theme/IDR_FAVICON",
      "chrome-extension://abcdef/icon.png",
      "file:///etc/passwd",
      "blob:https://example.com/1234",
      "data:text/html,<script>alert(1)</script>",
      "data:text/javascript,alert(1)",
      "data:image/svg+xml,<svg onload=alert(1)>",
      `data:image/svg+xml;base64,${Buffer.from("<svg><script>alert(1)</script></svg>").toString("base64")}`,
      "https://user:pass@example.com/icon.png",
      "https://example.com/bad\nline.png",
      "",
      null,
      undefined,
      42,
    ]) {
      assert.equal(fn(bad), "", `Unsafe favicon must be stripped: ${String(bad)}`);
    }
  }
});

// ---------------------------------------------------------------------------
// 2. handleGetMentionCandidates Enrichment & Policy Filtering
// ---------------------------------------------------------------------------

test("handleGetMentionCandidates enriches favIconUrl, tab group metadata, status/discarded/scriptable, and filters denied URLs", async () => {
  const smallDataImg = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==";
  const hugeDataImg = `data:image/png;base64,${"A".repeat(9000)}`;
  const tabs = [
    {
      id: 10,
      windowId: 1,
      active: true,
      url: "https://github.com/org/repo/pull/42",
      title: "Pull Request #42",
      favIconUrl: "https://github.githubassets.com/favicons/favicon.png",
      groupId: 77,
      discarded: false,
      status: "complete",
    },
    {
      id: 11,
      windowId: 1,
      active: false,
      url: "https://docs.google.com/spreadsheets/d/q4-budget",
      title: "Q4 Budget",
      favIconUrl: smallDataImg,
      groupId: 77,
      discarded: false,
      status: "loading",
    },
    {
      id: 12,
      windowId: 1,
      active: false,
      url: "https://linear.app/team/sprint",
      title: "Sprint Board",
      favIconUrl: "javascript:alert(1)",
      groupId: 88,
      discarded: true,
      status: "unloaded",
    },
    {
      id: 13,
      windowId: 2,
      active: false,
      url: "https://example.com/chrome-fav",
      title: "Unsafe Chrome Favicon",
      favIconUrl: "chrome://favicon/https://example.com/",
      groupId: -1,
      discarded: false,
      status: "complete",
    },
    {
      id: 14,
      windowId: 2,
      active: false,
      url: "https://example.com/huge-fav",
      title: "Oversized Favicon",
      favIconUrl: hugeDataImg,
      groupId: -1,
    },
    // Policy-denied / internal tabs — MUST be excluded
    { id: 20, windowId: 1, active: false, url: "chrome://settings", title: "Settings" },
    { id: 21, windowId: 1, active: false, url: "https://my.1password.com/vault", title: "1Password" },
    { id: 22, windowId: 1, active: false, url: "https://chromewebstore.google.com/detail/x", title: "WebStore" },
    { id: 23, windowId: 1, active: false, url: "https://blocked.corp.internal/secret", title: "Internal" },
    { id: 24, windowId: 1, active: false, url: "http://169.254.169.254/latest/meta-data/", title: "IMDS" },
    { id: 25, windowId: 1, active: false, url: "file:///etc/passwd", title: "Local File" },
    { id: 26, windowId: 1, active: false, windowType: "popup", url: "https://popup.example.com/", title: "Popup" },
  ];

  const getCalls = [];
  await withFakeChrome(
    {
      tabs: { query: async () => tabs },
      tabGroups: {
        // Only provide `get` (no `query`) to verify cached per-groupId lookup works without duplicates
        get: async (gid) => {
          getCalls.push(gid);
          if (gid === 77) return { id: 77, title: "Work", color: "blue" };
          if (gid === 88) return { id: 88, title: "Planning", color: "invalid-color" };
          return null;
        },
      },
    },
    async () => {
      const policy = new ExtensionPolicy();
      policy.setDeniedDomains(["blocked.corp.internal"]);
      const posted = [];
      const port = { postMessage: (msg) => posted.push(msg) };
      const pctx = { port, getTabId: () => 10, getWindowId: () => 1 };

      await handleGetMentionCandidates({ policy }, pctx);

      assert.equal(posted.length, 1);
      const res = posted[0];
      assert.equal(res.type, "mention_candidates");
      assert.equal(res.activeTabId, 10);
      assert.equal(res.tabs.length, 5, "Denied/internal/popup tabs must be filtered out");

      // Group 77 is shared by tabs 10 and 11 -> tabGroups.get must be called ONCE per unique groupId
      assert.deepEqual(getCalls.sort((a, b) => a - b), [77, 88]);

      const byId = new Map(res.tabs.map((t) => [t.id, t]));
      assert.equal(res.tabs[0].id, 10, "Active port tab must be ranked first");

      assert.equal(byId.get(10).favIconUrl, "https://github.githubassets.com/favicons/favicon.png");
      assert.equal(byId.get(10).groupId, 77);
      assert.equal(byId.get(10).groupTitle, "Work");
      assert.equal(byId.get(10).groupColor, "blue");
      assert.equal(byId.get(10).discarded, false);
      assert.equal(byId.get(10).status, "complete");
      assert.equal(byId.get(10).scriptable, true);

      assert.equal(byId.get(11).favIconUrl, smallDataImg);
      assert.equal(byId.get(11).groupTitle, "Work");
      assert.equal(byId.get(11).groupColor, "blue");
      assert.equal(byId.get(11).status, "loading");
      assert.equal(byId.get(11).scriptable, true);

      assert.equal(byId.get(12).favIconUrl, "", "javascript: favicon must be stripped");
      assert.equal(byId.get(12).groupId, 88);
      assert.equal(byId.get(12).groupTitle, "Planning");
      assert.equal(byId.get(12).groupColor, "", "Unknown tab group color must normalize to empty");
      assert.equal(byId.get(12).discarded, true);
      assert.equal(byId.get(12).status, "complete");

      assert.equal(byId.get(13).favIconUrl, "", "chrome:// favicon must be stripped");
      assert.equal(byId.get(13).groupId, -1);
      assert.equal(byId.get(13).groupTitle, "");
      assert.equal(byId.get(13).groupColor, "");

      assert.equal(byId.get(14).favIconUrl, "", "Oversized >8KB data:image favicon must be stripped");
    }
  );
});

test("handleGetMentionCandidates uses chrome.tabGroups.query batch cache when available", async () => {
  let queryCalls = 0;
  let getCalls = 0;
  await withFakeChrome(
    {
      tabs: {
        query: async () => [
          { id: 1, windowId: 1, active: true, url: "https://a.example.com/", title: "A", groupId: 5 },
          { id: 2, windowId: 1, active: false, url: "https://b.example.com/", title: "B", groupId: 5 },
        ],
      },
      tabGroups: {
        query: async () => {
          queryCalls += 1;
          return [{ id: 5, title: "Research", color: "purple" }];
        },
        get: async () => {
          getCalls += 1;
          return null;
        },
      },
    },
    async () => {
      const policy = new ExtensionPolicy();
      const posted = [];
      await handleGetMentionCandidates(
        { policy },
        { port: { postMessage: (m) => posted.push(m) }, getTabId: () => 1, getWindowId: () => 1 }
      );
      assert.equal(queryCalls, 1);
      assert.equal(getCalls, 0, "tabGroups.get should not be called when query already resolved the group");
      assert.equal(posted[0].tabs[0].groupTitle, "Research");
      assert.equal(posted[0].tabs[0].groupColor, "purple");
      assert.equal(posted[0].tabs[1].groupTitle, "Research");
    }
  );
});

// ---------------------------------------------------------------------------
// 3. Multi-Token Fuzzy Matching & Ranking
// ---------------------------------------------------------------------------

test("findMentionTrigger supports multi-token queries (@git pr, @docs budget) while preserving trailing-space & email rejection", () => {
  assert.deepEqual(findMentionTrigger("@git pr"), { query: "git pr", start: 0, end: 7 });
  assert.deepEqual(findMentionTrigger("Compare @docs budget"), {
    query: "docs budget",
    start: 8,
    end: 20,
  });
  assert.deepEqual(findMentionTrigger("Check @work q4 report"), {
    query: "work q4 report",
    start: 6,
    end: 21,
  });
  assert.deepEqual(findMentionTrigger("Email a@b.com about @git pr"), {
    query: "git pr",
    start: 20,
    end: 27,
  });
  assert.equal(findMentionTrigger("@page "), null);
  assert.equal(findMentionTrigger("@ "), null);
  assert.equal(findMentionTrigger("alice@example.com"), null);
  assert.equal(findMentionTrigger("@git\npr"), null);
  assert.equal(findMentionTrigger("@one two three four five"), null);
});

test("filterAndRankMentionTabs matches multi-token queries across host/title/url/groupTitle and ranks active & prefix matches first", () => {
  const tabs = [
    {
      id: 1,
      host: "mygittools.io",
      title: "Git Utilities",
      url: "https://mygittools.io/tools",
      groupTitle: "Personal",
      active: false,
      scriptable: true,
      discarded: false,
    },
    {
      id: 2,
      host: "github.com",
      title: "Pull Request #42: Auth refactor",
      url: "https://github.com/org/repo/pull/42",
      groupTitle: "Work",
      active: false,
      scriptable: true,
      discarded: false,
    },
    {
      id: 3,
      host: "github.com",
      title: "PR #99: Side panel polish",
      url: "https://github.com/org/repo/pull/99",
      groupTitle: "Work",
      active: true,
      scriptable: true,
      discarded: false,
    },
    {
      id: 4,
      host: "github.com",
      title: "API Reference",
      url: "https://github.com/org/repo/wiki/api",
      groupTitle: "Work",
      active: false,
      scriptable: true,
      discarded: false,
    },
    {
      id: 5,
      host: "docs.google.com",
      title: "Q4 Budget Forecast",
      url: "https://docs.google.com/spreadsheets/d/budget-2026",
      groupTitle: "Finance",
      active: false,
      scriptable: true,
      discarded: false,
    },
    {
      id: 6,
      host: "docs.google.com",
      title: "Weekly Standup Notes",
      url: "https://docs.google.com/document/d/standup",
      groupTitle: "Work",
      active: false,
      scriptable: true,
      discarded: false,
    },
  ];

  // @git pr matches PR #99 (active + prefix) FIRST, then Pull Request #42 (initials fuzzy), excluding API Reference
  const gitPr = filterAndRankMentionTabs(tabs, "git pr");
  assert.deepEqual(
    gitPr.map((t) => t.id),
    [3, 2],
    "Multi-token '@git pr' must rank active+prefix PR #99 before initials-matched Pull Request #42 and exclude unrelated tabs"
  );

  // @docs budget matches only Q4 Budget Forecast
  const docsBudget = filterAndRankMentionTabs(tabs, "docs budget");
  assert.deepEqual(
    docsBudget.map((t) => t.id),
    [5]
  );

  // @work matches groupTitle (case-insensitive) and ranks active tab #3 first
  const workTabs = filterAndRankMentionTabs(tabs, "WORK");
  assert.equal(workTabs[0].id, 3, "Active tab in Work group must rank first");
  assert.deepEqual(new Set(workTabs.map((t) => t.id)), new Set([2, 3, 4, 6]));

  // @git ranks host prefix github.com (active #3 first, then #2/#4) ahead of substring mygittools.io (#1)
  const gitTabs = filterAndRankMentionTabs(tabs, "git");
  assert.equal(gitTabs[0].id, 3, "Active host-prefix match must rank #1");
  assert.equal(gitTabs[gitTabs.length - 1].id, 1, "Substring host match must rank after prefix matches");

  // 3+ char fuzzy single-word abbreviation (@docs bdgt -> Q4 Budget Forecast)
  const fuzzyBudget = filterAndRankMentionTabs(tabs, "docs bdgt");
  assert.deepEqual(
    fuzzyBudget.map((t) => t.id),
    [5]
  );
});

// ---------------------------------------------------------------------------
// 4. Safe DOM Rendering in createMentionMenuController
// ---------------------------------------------------------------------------

test("createMentionMenuController renders safe favicons, group pills, status badges, ARIA, keyboard nav, and async reopen", () => {
  const prevDoc = globalThis.document;
  const prevChrome = globalThis.chrome;
  const doc = createTestDom();
  globalThis.document = doc;
  globalThis.chrome = undefined;

  try {
    const mentionMenuEl = doc.createElement("div");
    mentionMenuEl.classList.add("hidden");
    const slashMenuEl = doc.createElement("div");
    slashMenuEl.classList.add("hidden");
    const promptInput = doc.createElement("textarea");

    const selected = [];
    let reqCount = 0;
    const ctrl = createMentionMenuController({
      els: { mentionMenu: mentionMenuEl, slashMenu: slashMenuEl, promptInput },
      requestCandidates: () => {
        reqCount += 1;
      },
      onSelectMention: (item) => selected.push(item),
    });

    // Type "@git pr" BEFORE candidates arrive -> menu awaits candidates, then auto-opens when setCandidates fires
    promptInput.value = "Review @git pr";
    ctrl.render(promptInput.value);
    assert.equal(reqCount, 1);
    assert.equal(ctrl.isOpen(), false, "Empty candidate list closes menu while waiting");

    ctrl.setCandidates(
      [
        {
          id: 101,
          title: "Pull Request #42",
          url: "https://github.com/org/repo/pull/42",
          host: "github.com",
          active: true,
          favIconUrl: "https://github.githubassets.com/favicons/favicon.png",
          groupId: 9,
          groupTitle: "Work",
          groupColor: "blue",
          discarded: false,
          status: "complete",
          scriptable: true,
        },
        {
          id: 102,
          title: "Q4 Budget",
          url: "https://docs.google.com/spreadsheets/d/1",
          host: "docs.google.com",
          active: false,
          favIconUrl: "data:image/png;base64,iVBORw0KGgo=",
          groupId: 10,
          groupTitle: "Finance",
          groupColor: "green",
          discarded: false,
          status: "loading",
          scriptable: true,
        },
        {
          id: 103,
          title: "Sleeping Tab",
          url: "https://notes.example.com/archive",
          host: "notes.example.com",
          active: false,
          favIconUrl: "javascript:alert(1)",
          groupId: -1,
          groupTitle: "",
          groupColor: "",
          discarded: true,
          status: "complete",
          scriptable: true,
        },
        {
          id: 104,
          title: "Restricted Page",
          url: "https://restricted.example.com/",
          host: "restricted.example.com",
          active: false,
          favIconUrl: "",
          groupId: -1,
          discarded: false,
          status: "complete",
          scriptable: false,
        },
      ],
      101
    );

    // Async reopen matched "@git pr" -> tab 101!
    assert.equal(ctrl.isOpen(), true);
    assert.equal(ctrl.getItems().length, 1);
    assert.equal(ctrl.getItems()[0].tabId, 101);

    // Now render full "@" list to inspect all 4 tabs + 2 builtins
    promptInput.value = "@";
    ctrl.render(promptInput.value);
    assert.equal(ctrl.getItems().length, 6);
    assert.equal(promptInput.getAttribute("aria-controls"), "mentionMenu");
    assert.equal(promptInput.getAttribute("aria-expanded"), "true");
    assert.equal(promptInput.getAttribute("aria-activedescendant"), "mentionOpt-0");

    const rows = mentionMenuEl.querySelectorAll(".mention-item");
    assert.equal(rows.length, 6);

    // Row 2: Tab 101 (Active, Work/blue group, cross-origin https favicon without chrome.runtime.getURL
    // must fall back to badge instead of violating MV3 CSP with raw http(s) <img src>)
    const row101 = rows[2];
    assert.equal(row101.getAttribute("role"), "option");
    assert.equal(
      row101.querySelector("img"),
      null,
      "Cross-origin https favicon without chrome.runtime.getURL must not render raw https <img>"
    );
    const fb101 = row101.querySelector(".mention-item-favicon-fallback");
    assert.ok(fb101);
    assert.equal(fb101.textContent, "G");

    const group101 = row101.querySelector(".mention-item-group");
    assert.ok(group101, "Grouped tab must render group pill");
    assert.equal(group101.dataset.groupColor, "blue");
    assert.equal(group101.querySelector(".mention-item-group-label")?.textContent, "Work");
    assert.equal(
      group101.querySelector(".mention-item-group-dot")?.style.backgroundColor,
      CHROME_GROUP_COLOR_HEX.blue
    );
    const status101 = row101.querySelector(".mention-item-status");
    assert.equal(status101?.textContent, "Active");
    assert.ok(status101?.classList.contains("mention-item-status-active"));

    // Row 3: Tab 102 (Loading, Finance/green, safe data:image favicon with referrerPolicy="no-referrer")
    const row102 = rows[3];
    const img102 = row102.querySelector("img");
    assert.ok(img102, "Safe data:image favicon should render <img>");
    assert.equal(img102?.src, "data:image/png;base64,iVBORw0KGgo=");
    assert.equal(img102.referrerPolicy, "no-referrer");
    assert.equal(img102.getAttribute("referrerpolicy"), "no-referrer");
    assert.ok(img102.classList.contains("mention-item-favicon"));
    assert.equal(row102.querySelector(".mention-item-status")?.textContent, "Loading");
    assert.ok(row102.querySelector(".mention-item-status")?.classList.contains("mention-item-status-loading"));

    // Simulate favicon error -> swaps idempotently to fallback badge
    img102.onerror();
    img102.onerror();
    assert.equal(row102.querySelector("img"), null);
    const fb102 = row102.querySelector(".mention-item-favicon-fallback");
    assert.ok(fb102);
    assert.equal(fb102.textContent, "D");

    // Row 4: Tab 103 (Sleeping, unsafe javascript: favicon -> NO <img>, fallback badge, no group pill)
    const row103 = rows[4];
    assert.equal(row103.querySelector("img"), null, "Unsafe javascript: favicon must never render <img>");
    assert.equal(row103.querySelector(".mention-item-favicon-fallback")?.textContent, "N");
    assert.equal(row103.querySelector(".mention-item-group"), null, "Ungrouped tab must not render group pill");
    assert.equal(row103.querySelector(".mention-item-status")?.textContent, "Sleeping");
    assert.ok(row103.querySelector(".mention-item-status")?.classList.contains("mention-item-status-sleeping"));

    // Row 5: Tab 104 (Restricted, missing favicon -> fallback badge)
    const row104 = rows[5];
    assert.equal(row104.querySelector("img"), null);
    assert.equal(row104.querySelector(".mention-item-favicon-fallback")?.textContent, "R");
    assert.equal(row104.querySelector(".mention-item-status")?.textContent, "Restricted");
    assert.ok(row104.querySelector(".mention-item-status")?.classList.contains("mention-item-status-restricted"));

    // Keyboard navigation: ArrowDown twice -> mentionOpt-2 (Tab 101) -> Enter selects it
    promptInput.value = "Compare @";
    ctrl.render(promptInput.value);
    assert.equal(ctrl.handleKeyDown(makeKeyEvent("ArrowDown")), true);
    assert.equal(ctrl.handleKeyDown(makeKeyEvent("ArrowDown")), true);
    assert.equal(promptInput.getAttribute("aria-activedescendant"), "mentionOpt-2");
    assert.equal(ctrl.handleKeyDown(makeKeyEvent("Enter")), true);
    assert.equal(ctrl.isOpen(), false);
    assert.equal(promptInput.value, "Compare ");
    assert.equal(selected.length, 1);
    assert.equal(selected[0].tabId, 101);
    assert.equal(selected[0].groupTitle, "Work");
    assert.equal(selected[0].groupColor, "blue");

    // Status helper returns null for normal inactive ready tab
    assert.equal(
      getMentionStatusMeta({ kind: "tab", active: false, discarded: false, status: "complete", scriptable: true }),
      null
    );

    ctrl.destroy();
  } finally {
    globalThis.document = prevDoc;
    globalThis.chrome = prevChrome;
  }
});

test("createMentionMenuController uses MV3 CSP-safe /_favicon/ when chrome.runtime.getURL is present", () => {
  const prevDoc = globalThis.document;
  const prevChrome = globalThis.chrome;
  const doc = createTestDom();
  globalThis.document = doc;
  globalThis.chrome = {
    runtime: {
      getURL: (p) => `chrome-extension://testid${p}`,
    },
  };
  try {
    const mentionMenuEl = doc.createElement("div");
    mentionMenuEl.classList.add("hidden");
    const slashMenuEl = doc.createElement("div");
    slashMenuEl.classList.add("hidden");
    const promptInput = doc.createElement("textarea");

    const ctrl = createMentionMenuController({
      els: { mentionMenu: mentionMenuEl, slashMenu: slashMenuEl, promptInput },
      requestCandidates: () => {},
      onSelectMention: () => {},
    });

    ctrl.setCandidates([
      {
        id: 1,
        title: "GitHub",
        url: "https://github.com/org/repo",
        host: "github.com",
        favIconUrl: "https://github.githubassets.com/favicons/favicon.png",
      },
      {
        id: 2,
        title: "Data URI",
        url: "https://data.example.com/",
        host: "data.example.com",
        favIconUrl: "data:image/png;base64,iVBORw0KGgo=",
      },
    ]);
    promptInput.value = "@";
    ctrl.render(promptInput.value);

    const rows = mentionMenuEl.querySelectorAll(".mention-item");
    assert.equal(
      rows[2].querySelector("img")?.src,
      "chrome-extension://testid/_favicon/?pageUrl=https%3A%2F%2Fgithub.com%2Forg%2Frepo&size=32"
    );
    assert.equal(rows[3].querySelector("img")?.src, "data:image/png;base64,iVBORw0KGgo=");
    ctrl.destroy();
  } finally {
    globalThis.document = prevDoc;
    globalThis.chrome = prevChrome;
  }
});

// ---------------------------------------------------------------------------
// 5. Composer Richer Context Chips & Max-6 Tab Guard + CSS Rules Check
// ---------------------------------------------------------------------------

test("composer preserves favicon & group dot on @tab chips, shows multi-tab count/tooltip, and enforces max-6 tab guard", () => {
  const prevDoc = globalThis.document;
  const prevChrome = globalThis.chrome;
  const doc = createTestDom();
  globalThis.document = doc;
  globalThis.chrome = undefined;

  try {
    const st = createSidepanelState({ isMac: false });
    st.hubConnected = true;
    const contextChipsBar = doc.createElement("div");
    contextChipsBar.classList.add("hidden");
    const promptInput = doc.createElement("textarea");
    const modelSelect = doc.createElement("select");
    modelSelect.value = "auto";
    const chatForm = doc.createElement("form");

    const notices = [];
    const sentToBg = [];

    const composer = createComposerController({
      els: { contextChipsBar, promptInput, modelSelect, chatForm },
      st,
      chat: {
        createScreenshotSrc: () => "",
        setLastUserPromptText: () => {},
        pinAutoScroll: () => {},
        appendMessage: () => {},
        scrollToBottom: () => {},
        resetActiveTurnBuffers: () => {},
        beginThinkingTurn: () => {},
      },
      voice: { isListening: () => false },
      lightbox: { open: () => {} },
      slashMenu: { close: () => {}, expandShortcut: (s) => s },
      mentionMenu: { close: () => {}, isOpen: () => false },
      appRootEl: null,
      sendToBg: (payload) => sentToBg.push(payload),
      showTransientNotice: (msg, ms) => notices.push({ msg, ms }),
      setTurnStateText: () => {},
      setRunningState: () => {},
      switchView: () => {},
    });

    assert.equal(MAX_MENTIONED_TABS, 6);

    // Attach 1st tab with CSP-safe data: favicon + group color -> no count pill yet, has group dot + safe favicon img
    composer.handleSelectMention({
      kind: "tab",
      tabId: 1,
      title: "PR #1",
      url: "https://github.com/org/repo/pull/1",
      host: "github.com",
      favIconUrl: "data:image/png;base64,iVBORw0KGgo=",
      groupId: 7,
      groupTitle: "Work",
      groupColor: "blue",
      discarded: false,
      status: "complete",
      scriptable: true,
    });

    assert.equal(contextChipsBar.classList.contains("hidden"), false);
    assert.equal(contextChipsBar.querySelector(".context-chips-count"), null, "1 tab should not show multi-tab count");
    const chip1 = contextChipsBar.querySelector(".context-chip-tab");
    assert.ok(chip1);
    assert.equal(chip1.dataset.groupColor, "blue");
    assert.equal(
      chip1.querySelector(".context-chip-group-dot")?.style.backgroundColor,
      CHROME_GROUP_COLOR_HEX.blue
    );
    const chip1Img = chip1.querySelector("img");
    assert.equal(chip1Img?.src, "data:image/png;base64,iVBORw0KGgo=");
    assert.equal(chip1Img?.referrerPolicy, "no-referrer");
    assert.ok(chip1.title.includes("Group: Work"));

    // Attach 2nd tab with unsafe favicon -> renders fallback badge (no <img>) & shows 2/6 count pill with tooltip
    composer.handleSelectMention({
      kind: "tab",
      tabId: 2,
      title: "Budget Sheet",
      url: "https://docs.google.com/spreadsheets/d/1",
      host: "docs.google.com",
      favIconUrl: "javascript:alert(1)",
      groupId: 8,
      groupTitle: "Finance",
      groupColor: "green",
      discarded: true,
      status: "complete",
      scriptable: true,
    });

    const countPill = contextChipsBar.querySelector(".context-chips-count");
    assert.ok(countPill, "Multiple attached tabs must show count badge");
    assert.equal(countPill.textContent, "2/6 tabs");
    assert.ok(countPill.title.includes("1. PR #1 [Work]"));
    assert.ok(countPill.title.includes("2. Budget Sheet [Finance]"));

    const tabChipsNow = contextChipsBar.querySelectorAll(".context-chip-tab");
    assert.equal(tabChipsNow.length, 2);
    assert.equal(tabChipsNow[1].querySelector("img"), null, "Unsafe favicon on chip must not render <img>");
    assert.equal(tabChipsNow[1].querySelector(".context-chip-favicon-fallback")?.textContent, "D");
    assert.ok(tabChipsNow[1].title.includes("Status: Sleeping"));

    // Attach tabs 3..6 -> all succeed, count reaches 6/6 tabs
    for (let id = 3; id <= 6; id += 1) {
      const ok = composer.addContextChip({
        kind: "tab",
        tabId: id,
        title: `Tab ${id}`,
        url: `https://tab${id}.example.com/`,
        host: `tab${id}.example.com`,
      });
      assert.equal(ok, true);
    }
    assert.equal(st.pendingContextChips.filter((c) => c.kind === "tab").length, 6);
    assert.equal(contextChipsBar.querySelector(".context-chips-count")?.textContent, "6/6 tabs");

    // Re-attaching an already-attached tab (#2) updates in place without triggering max-6 warning
    const updatedExisting = composer.addContextChip({
      kind: "tab",
      tabId: 2,
      title: "Budget Sheet Updated",
      url: "https://docs.google.com/spreadsheets/d/1",
      host: "docs.google.com",
      groupId: 8,
      groupTitle: "Finance",
      groupColor: "green",
    });
    assert.equal(updatedExisting, true);
    assert.equal(st.pendingContextChips.filter((c) => c.kind === "tab").length, 6);
    assert.equal(notices.length, 0);

    // Non-tab chips (@page) still attach cleanly alongside 6 tab chips
    assert.equal(
      composer.addContextChip({
        kind: "page",
        title: "Current page",
        url: "https://current.example.com/",
        host: "current.example.com",
      }),
      true
    );

    // Attempting to attach a 7th distinct tab MUST be blocked with clear transient notice
    const seventh = composer.addContextChip({
      kind: "tab",
      tabId: 7,
      title: "Tab 7 Overflow",
      url: "https://tab7.example.com/",
      host: "tab7.example.com",
    });
    assert.equal(seventh, false);
    assert.equal(st.pendingContextChips.filter((c) => c.kind === "tab").length, 6);
    assert.equal(notices.length, 1);
    assert.match(notices[0].msg, /up to 6/i);

    // Removing one tab chip via its remove button allows adding Tab 7
    const removeButtons = contextChipsBar.querySelectorAll(".context-chip-remove");
    removeButtons[0].click();
    assert.equal(st.pendingContextChips.filter((c) => c.kind === "tab").length, 5);
    assert.equal(contextChipsBar.querySelector(".context-chips-count")?.textContent, "5/6 tabs");

    assert.equal(
      composer.addContextChip({
        kind: "tab",
        tabId: 7,
        title: "Tab 7 Allowed Now",
        url: "https://tab7.example.com/",
        host: "tab7.example.com",
      }),
      true
    );
    assert.equal(st.pendingContextChips.filter((c) => c.kind === "tab").length, 6);

    // Dispatch submission sends bounded 6 mentioned_tabs
    composer.dispatchChatSubmission({
      rawInput: "Compare these tabs",
      raw: "Compare these tabs",
      prefillDisplay: null,
      expandedSlash: "Compare these tabs",
      attachedB64: null,
      attachedImgLabel: "",
      attachedFilesSnapshot: [],
      contextChipsSnapshot: [...st.pendingContextChips],
    });
    const chatSend = sentToBg.find((m) => m.type === "chat_send");
    assert.ok(chatSend);
    assert.equal(chatSend.mentioned_tabs.length, 6);
  } finally {
    globalThis.document = prevDoc;
    globalThis.chrome = prevChrome;
  }
});

test("sidepanel.css defines theme-aware mention & chip classes with zero external URLs", () => {
  const css = readFileSync(new URL("../extension/sidepanel.css", import.meta.url), "utf8");
  for (const selector of [
    ".mention-item-favicon",
    ".mention-item-group",
    ".mention-item-group-dot",
    ".mention-item-status",
    ".mention-item-status-active",
    ".mention-item-status-loading",
    ".mention-item-status-sleeping",
    ".mention-item-status-restricted",
    ".context-chips-count",
    ".context-chip-group-dot",
    ".context-chip-favicon",
  ]) {
    assert.ok(css.includes(selector), `sidepanel.css must define ${selector}`);
  }
  assert.doesNotMatch(css, /url\(\s*["']?https?:\/\//i, "Strict MV3 CSP forbids external URLs in CSS");
});
