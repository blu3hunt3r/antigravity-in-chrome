// Wave 2 Side Panel Daily UX unit & static security tests (pure Node ESM).
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  buildChatExportFilename,
  createChatRenderer,
  exportChatJson,
  exportChatMarkdown,
} from "../extension/ui/chat_renderer.js";
import {
  createLightboxController,
  createMentionMenuController,
  createSlashMenuController,
  findMentionTrigger,
} from "../extension/ui/dom_controls.js";
import { updateGroupTabsBadge } from "../extension/ui/views_renderer.js";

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
      this.href = "";
      this.download = "";
      this.type = "";
      this.focused = false;
      this.clicked = 0;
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
      if (child.nodeType === 11) {
        for (const c of [...child.childNodes]) this.appendChild(c);
        return child;
      }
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
      this.clicked += 1;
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

  class FakeFragment extends FakeElement {
    constructor() {
      super("#FRAGMENT");
      this.nodeType = 11;
    }
  }

  const docListeners = new Map();
  const body = new FakeElement("body");
  const createdLinks = [];

  const doc = {
    body,
    documentElement: new FakeElement("html"),
    activeElement: null,
    createdLinks,
    createElement(tag) {
      const el = new FakeElement(tag);
      if (String(tag).toLowerCase() === "a") createdLinks.push(el);
      return el;
    },
    createTextNode(text) {
      return new FakeNode(3, text);
    },
    createDocumentFragment() {
      return new FakeFragment();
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
  return doc;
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

test("findMentionTrigger matches @ at line start or after whitespace and ignores emails", () => {
  assert.deepEqual(findMentionTrigger("@"), { query: "", start: 0, end: 1 });
  assert.deepEqual(findMentionTrigger("Compare @sel"), { query: "sel", start: 8, end: 12 });
  assert.deepEqual(findMentionTrigger("Line 1\n@docs"), { query: "docs", start: 7, end: 12 });
  assert.deepEqual(findMentionTrigger("Compare @tab with this", 12), { query: "tab", start: 8, end: 12 });
  assert.equal(findMentionTrigger("alice@example.com"), null);
  assert.equal(findMentionTrigger("@page "), null);
  assert.equal(findMentionTrigger("plain text"), null);
});

test("createMentionMenuController: builtins, live tab filtering, keyboard nav, selection, and outside-click close", () => {
  const prevDoc = globalThis.document;
  const doc = createTestDom();
  globalThis.document = doc;
  try {
    const mentionMenuEl = doc.createElement("div");
    mentionMenuEl.classList.add("hidden");
    const slashMenuEl = doc.createElement("div");
    slashMenuEl.classList.add("hidden");
    const promptInput = doc.createElement("textarea");
    const outsideEl = doc.createElement("div");

    let candidateRequests = 0;
    const selected = [];

    const ctrl = createMentionMenuController({
      els: { mentionMenu: mentionMenuEl, slashMenu: slashMenuEl, promptInput },
      requestCandidates: () => {
        candidateRequests += 1;
      },
      onSelectMention: (item) => selected.push(item),
    });

    // Typing "@" opens menu with built-in @selection and @page and requests live candidates
    promptInput.value = "Summarize @";
    ctrl.render(promptInput.value);
    assert.equal(ctrl.isOpen(), true);
    assert.equal(candidateRequests, 1);
    assert.deepEqual(
      ctrl.getItems().map((i) => i.kind),
      ["selection", "page"]
    );
    assert.equal(promptInput.getAttribute("aria-controls"), "mentionMenu");
    assert.equal(promptInput.getAttribute("aria-expanded"), "true");

    // Live open tabs arrive asynchronously -> immediately reflected in open menu
    ctrl.setCandidates(
      [
        { id: 101, title: "Pull Request #42", url: "https://github.com/org/repo/pull/42", host: "github.com", active: true },
        { id: 102, title: "API Reference", url: "https://docs.example.com/api", host: "docs.example.com", active: false },
      ],
      101
    );
    assert.equal(ctrl.getItems().length, 4);
    assert.equal(mentionMenuEl.querySelectorAll(".mention-item").length, 4);

    // Filtering live as user types "@git" narrows to GitHub tab
    promptInput.value = "Compare @git";
    ctrl.render(promptInput.value);
    assert.equal(ctrl.getItems().length, 1);
    assert.equal(ctrl.getItems()[0].tabId, 101);

    // ArrowDown / ArrowUp + Tab selects item and removes the "@..." token cleanly
    promptInput.value = "Check @";
    ctrl.render(promptInput.value);
    const downEv = makeKeyEvent("ArrowDown");
    assert.equal(ctrl.handleKeyDown(downEv), true);
    assert.equal(downEv.defaultPrevented, true);
    assert.equal(promptInput.getAttribute("aria-activedescendant"), "mentionOpt-1");

    const tabEv = makeKeyEvent("Tab");
    assert.equal(ctrl.handleKeyDown(tabEv), true);
    assert.equal(ctrl.isOpen(), false);
    assert.equal(promptInput.value, "Check ");
    assert.equal(selected.length, 1);
    assert.equal(selected[0].kind, "page");

    // Escape closes open mention menu
    promptInput.value = "@sel";
    ctrl.render(promptInput.value);
    assert.equal(ctrl.isOpen(), true);
    const escEv = makeKeyEvent("Escape");
    assert.equal(ctrl.handleKeyDown(escEv), true);
    assert.equal(ctrl.isOpen(), false);

    // Clicking inside menu or promptInput keeps menu open; clicking outside closes it
    promptInput.value = "@";
    ctrl.render(promptInput.value);
    assert.equal(ctrl.isOpen(), true);
    doc.dispatchEvent("mousedown", { target: promptInput });
    assert.equal(ctrl.isOpen(), true);
    doc.dispatchEvent("mousedown", { target: mentionMenuEl.children[0] });
    assert.equal(ctrl.isOpen(), true);
    doc.dispatchEvent("mousedown", { target: outsideEl });
    assert.equal(ctrl.isOpen(), false);

    ctrl.destroy();
  } finally {
    globalThis.document = prevDoc;
  }
});

test("createSlashMenuController closes on outside click and Escape while staying open on inside clicks", () => {
  const prevDoc = globalThis.document;
  const doc = createTestDom();
  globalThis.document = doc;
  try {
    const slashMenuEl = doc.createElement("div");
    slashMenuEl.classList.add("hidden");
    const mentionMenuEl = doc.createElement("div");
    mentionMenuEl.classList.add("hidden");
    const promptInput = doc.createElement("textarea");
    const outsideEl = doc.createElement("div");

    const slash = createSlashMenuController({
      els: { slashMenu: slashMenuEl, mentionMenu: mentionMenuEl, promptInput },
      autoGrowTextarea: () => {},
      getShortcuts: () => [
        { name: "inspect", prompt: "Inspect active tab" },
        { name: "debug", prompt: "Check console errors" },
      ],
    });

    slash.render("/");
    assert.equal(slash.isOpen(), true);

    // Interaction inside promptInput or slashMenu does NOT close menu
    doc.dispatchEvent("mousedown", { target: promptInput });
    assert.equal(slash.isOpen(), true);
    doc.dispatchEvent("mousedown", { target: slashMenuEl.children[0] });
    assert.equal(slash.isOpen(), true);

    // Clicking outside closes slashMenu cleanly
    doc.dispatchEvent("click", { target: outsideEl });
    assert.equal(slash.isOpen(), false);
    assert.equal(promptInput.getAttribute("aria-expanded"), "false");

    // Escape closes slashMenu cleanly via handleKeyDown
    slash.render("/deb");
    assert.equal(slash.isOpen(), true);
    const escEv = makeKeyEvent("Escape");
    assert.equal(slash.handleKeyDown(escEv), true);
    assert.equal(slash.isOpen(), false);

    slash.destroy();
  } finally {
    globalThis.document = prevDoc;
  }
});

test("createLightboxController downloads active screenshot on #lightboxDownloadBtn click", () => {
  const prevDoc = globalThis.document;
  const doc = createTestDom();
  globalThis.document = doc;
  try {
    const lightbox = doc.createElement("div");
    lightbox.classList.add("hidden");
    const lightboxCaption = doc.createElement("span");
    const lightboxImg = doc.createElement("img");
    const lightboxDownloadBtn = doc.createElement("button");
    const lightboxCloseBtn = doc.createElement("button");
    const appRootEl = doc.createElement("div");

    const lb = createLightboxController({
      els: { lightbox, lightboxCaption, lightboxImg, lightboxDownloadBtn, lightboxCloseBtn },
      appRootEl,
    });
    lb.bindEvents();

    lb.open("data:image/png;base64,iVBORw0KGgo=", "https://docs.example.com/guide");
    assert.equal(lightbox.classList.contains("hidden"), false);

    lightboxDownloadBtn.click();
    assert.equal(doc.createdLinks.length, 1);
    assert.equal(doc.createdLinks[0].href, "data:image/png;base64,iVBORw0KGgo=");
    assert.equal(doc.createdLinks[0].download, "docs-example-com-guide.png");
    assert.equal(doc.createdLinks[0].clicked, 1);

    lb.close();
    assert.equal(lightbox.classList.contains("hidden"), true);
  } finally {
    globalThis.document = prevDoc;
  }
});

test("chat_renderer: user message puts Edit FIRST and Copy SECOND, and Copy copies raw prompt", async () => {
  const prevDoc = globalThis.document;
  const prevNav = globalThis.navigator;
  const doc = createTestDom();
  globalThis.document = doc;
  const copied = [];
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      clipboard: {
        writeText: async (txt) => copied.push(txt),
      },
    },
  });
  try {
    const messages = doc.createElement("div");
    const emptyState = doc.createElement("div");
    messages.appendChild(emptyState);
    const chat = createChatRenderer({
      els: {
        messages,
        emptyState,
        jumpBottomBtn: doc.createElement("button"),
        promptInput: doc.createElement("textarea"),
      },
      openLightbox: () => {},
      autoGrowTextarea: () => {},
      onSubmitPrompt: () => {},
      onEditPrompt: () => {},
      onShowEmptyState: () => {},
      getIsTurnRunning: () => false,
    });

    const u0 = chat.appendMessage("user", "Inspect pricing table");
    const firstBtn = u0.wrap.querySelector(".msg-action-btn");
    const allBtns = u0.wrap.querySelectorAll(".msg-action-btn");
    assert.equal(firstBtn.textContent, "Edit", "First .msg-action-btn MUST remain Edit");
    assert.deepEqual(
      allBtns.map((b) => b.textContent),
      ["Edit", "Copy"]
    );

    allBtns[1].click();
    await new Promise((r) => setTimeout(r, 5));
    assert.deepEqual(copied, ["Inspect pricing table"]);
  } finally {
    globalThis.document = prevDoc;
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: prevNav });
  }
});

test("exportChatMarkdown, exportChatJson, buildChatExportFilename, and getTranscriptMessages preserve Markdown", () => {
  const prevDoc = globalThis.document;
  const doc = createTestDom();
  globalThis.document = doc;
  try {
    const messages = doc.createElement("div");
    const emptyState = doc.createElement("div");
    messages.appendChild(emptyState);
    const chat = createChatRenderer({
      els: {
        messages,
        emptyState,
        jumpBottomBtn: doc.createElement("button"),
        promptInput: doc.createElement("textarea"),
      },
      openLightbox: () => {},
      autoGrowTextarea: () => {},
      onSubmitPrompt: () => {},
      onShowEmptyState: () => {},
      getIsTurnRunning: () => false,
    });

    chat.appendMessage("user", "Show me a snippet");
    chat.appendStreamDelta("Here is **bold** code:\n\n```js\nconst a = 1;\n```");
    chat.flushStreamMarkdown(true);
    chat.appendMessage("error", "Minor warning");

    const transcript = chat.getTranscriptMessages();
    assert.equal(transcript.length, 3);
    assert.equal(transcript[0].role, "user");
    assert.equal(transcript[0].text, "Show me a snippet");
    assert.equal(transcript[1].role, "assistant");
    assert.ok(transcript[1].text.includes("```js\nconst a = 1;\n```"));
    assert.equal(transcript[2].role, "error");

    assert.equal(buildChatExportFilename("Debug Checkout Flow #12!", "md"), "debug-checkout-flow-12.md");
    assert.equal(buildChatExportFilename("   ", "json"), "antigravity-chat.json");

    const md = exportChatMarkdown(transcript, {
      title: "Checkout Debug",
      chatId: "chat_42",
      exportedAt: "2026-12-08T10:00:00.000Z",
      url: "https://shop.example.com/checkout",
    });
    assert.ok(md.startsWith("# Checkout Debug\n"));
    assert.ok(md.includes("- Chat ID: chat_42"));
    assert.ok(md.includes("## You\n\nShow me a snippet"));
    assert.ok(md.includes("## Antigravity\n\nHere is **bold** code:"));
    assert.ok(md.includes("> **Error:** Minor warning"));

    const jsonStr = exportChatJson(transcript, {
      title: "Checkout Debug",
      chatId: "chat_42",
      exportedAt: "2026-12-08T10:00:00.000Z",
    });
    const parsed = JSON.parse(jsonStr);
    assert.equal(parsed.version, 1);
    assert.equal(parsed.title, "Checkout Debug");
    assert.equal(parsed.chatId, "chat_42");
    assert.equal(parsed.messageCount, 3);
    assert.equal(parsed.messages[1].text.includes("const a = 1;"), true);
  } finally {
    globalThis.document = prevDoc;
  }
});

test("updateGroupTabsBadge renders Chrome /_favicon/ img when chrome.runtime.getURL exists and falls back to monogram on error", () => {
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
    const els = {
      sessionGroupDot: doc.createElement("span"),
      groupTabsBadge: doc.createElement("button"),
      addTabBtn: doc.createElement("button"),
      sessionTabRail: doc.createElement("div"),
      groupTabsDrawer: doc.createElement("div"),
      groupDrawerTitle: doc.createElement("span"),
      closeAiTabsBtn: doc.createElement("button"),
      groupTabsList: doc.createElement("div"),
      addTabPicker: doc.createElement("div"),
      addTabList: doc.createElement("div"),
    };

    updateGroupTabsBadge(
      els,
      [{ id: 1, title: "Docs", url: "https://docs.example.com/page", active: true }],
      { sessionGroup: { id: 50, title: "Docs", hex: "#2563eb" } }
    );

    const favImg = els.sessionTabRail.querySelector(".tab-chip-fav");
    assert.ok(favImg, "Should render real favicon <img> when chrome.runtime.getURL is available");
    assert.equal(favImg.tagName, "IMG");
    assert.equal(
      favImg.src,
      "chrome-extension://testid/_favicon/?pageUrl=https%3A%2F%2Fdocs.example.com%2Fpage&size=32"
    );

    // Simulate favicon load failure -> swaps cleanly to .tab-chip-fallback monogram (idempotently)
    favImg.onerror();
    favImg.onerror();
    assert.equal(els.sessionTabRail.querySelector(".tab-chip-fav"), null);
    const mono = els.sessionTabRail.querySelector(".tab-chip-fallback");
    assert.ok(mono);
    assert.equal(mono.textContent, "D");
  } finally {
    globalThis.document = prevDoc;
    globalThis.chrome = prevChrome;
  }
});

test("sidepanel.html contains Wave 2 controls and accessible live region split", () => {
  const htmlPath = fileURLToPath(new URL("../extension/sidepanel.html", import.meta.url));
  const html = readFileSync(htmlPath, "utf8");

  // #messages keeps role="log" without aria-live="polite" streaming chatter
  const messagesTag = html.match(/<div[^>]*id="messages"[^>]*>/)?.[0] || "";
  assert.ok(messagesTag.includes('role="log"'));
  assert.equal(messagesTag.includes("aria-live"), false);

  // Dedicated visually-hidden live status region exists
  const srTag = html.match(/<div[^>]*id="srStatusLive"[^>]*>/)?.[0] || "";
  assert.ok(srTag.includes('aria-live="polite"'));
  assert.ok(srTag.includes('aria-atomic="true"'));

  for (const id of [
    "mentionMenu",
    "contextChipsBar",
    "pickElementBtn",
    "pickRegionBtn",
    "dropOverlay",
    "exportChatMdBtn",
    "exportChatJsonBtn",
    "lightboxDownloadBtn",
    "copyStartHubBtn",
    "offlineAutoPairBtn",
    "connAutoPairBtn",
  ]) {
    assert.ok(html.includes(`id="${id}"`), `sidepanel.html must include #${id}`);
  }
});

function collectJsFiles(dir) {
  const out = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) out.push(...collectJsFiles(full));
    else if (entry.endsWith(".js") || entry.endsWith(".mjs")) out.push(full);
  }
  return out;
}

function stripJsComments(source) {
  // Strip /* ... */ block comments and // line comments while skipping string literals
  let out = "";
  let i = 0;
  const n = source.length;
  while (i < n) {
    const ch = source[i];
    const next = source[i + 1];
    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch;
      out += ch;
      i += 1;
      while (i < n) {
        const c = source[i];
        out += c;
        i += 1;
        if (c === "\\" && i < n) {
          out += source[i];
          i += 1;
        } else if (c === quote) {
          break;
        }
      }
      continue;
    }
    if (ch === "/" && next === "/") {
      while (i < n && source[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < n && !(source[i] === "*" && source[i + 1] === "/")) i += 1;
      i += 2;
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

test("Security invariant: zero innerHTML, outerHTML, insertAdjacentHTML, eval, or new Function in extension/ JS", () => {
  const extDir = fileURLToPath(new URL("../extension", import.meta.url));
  const files = collectJsFiles(extDir);
  assert.ok(files.length >= 6, "Expected to scan extension JS files");

  const forbidden = [
    { name: "innerHTML", re: /\binnerHTML\b/ },
    { name: "outerHTML", re: /\bouterHTML\b/ },
    { name: "insertAdjacentHTML", re: /\binsertAdjacentHTML\b/ },
    { name: "eval(", re: /\beval\s*\(/ },
    { name: "new Function", re: /\bnew\s+Function\b/ },
  ];

  for (const file of files) {
    const raw = readFileSync(file, "utf8");
    const code = stripJsComments(raw);
    for (const rule of forbidden) {
      assert.equal(
        rule.re.test(code),
        false,
        `Forbidden sink "${rule.name}" found in ${file}`
      );
    }
  }
});
