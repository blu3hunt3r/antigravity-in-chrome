// v2-Wave 5 Part B: Side Panel UI Declutter, Playbook vs. Video Recorder Disambiguation,
// Deterministic /shortcut Replay Wiring, FTS5 Full-Text History Search & Adaptive "auto" Model.
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { ExtensionPolicy } from "../extension/lib/policy.js";
import { registerSidepanelBridge } from "../extension/lib/sidepanel_bridge.js";
import { createSwState } from "../extension/lib/sw_state.js";
import {
  populateModels,
  renderHistoryList,
  renderShortcutsSettings,
} from "../extension/ui/views_renderer.js";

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
      this.title = "";
      this.type = "";
      this.disabled = false;
      this.checked = false;
      this.focused = false;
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
      if (s) {
        const tn = new FakeNode(3, s);
        tn.parentNode = this;
        tn.parentElement = this;
        this.childNodes.push(tn);
      }
    }
    appendChild(child) {
      if (child.parentNode) child.remove();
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
    replaceChild(newChild, oldChild) {
      const idx = this.childNodes.indexOf(oldChild);
      if (idx < 0) throw new Error("oldChild not found");
      if (newChild.parentNode) newChild.remove();
      oldChild.parentNode = null;
      oldChild.parentElement = null;
      newChild.parentNode = this;
      newChild.parentElement = this;
      this.childNodes[idx] = newChild;
      return oldChild;
    }
    setAttribute(k, v) {
      this.attributes.set(k, String(v));
      if (k === "id") this.id = String(v);
      if (k === "class") this.className = String(v);
    }
    getAttribute(k) {
      return this.attributes.has(k) ? this.attributes.get(k) : null;
    }
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, []);
      this.listeners.get(type).push(fn);
    }
    dispatchEvent(type, ev = {}) {
      const eventObj = {
        type,
        target: this,
        isTrusted: true,
        preventDefault() {},
        stopPropagation() {},
        ...ev,
      };
      for (const fn of this.listeners.get(type) || []) fn(eventObj);
    }
    click(ev = {}) {
      this.dispatchEvent("click", ev);
    }
    focus() {
      this.focused = true;
    }
    select() {}
    querySelectorAll(sel) {
      const out = [];
      const cls = sel.startsWith(".") ? sel.slice(1) : null;
      const walk = (node) => {
        for (const c of node.children) {
          if (cls ? c.classList.contains(cls) : c.tagName === sel.toUpperCase()) {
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

  return {
    createElement: (tag) => new FakeElement(tag),
    createTextNode: (t) => new FakeNode(3, t),
  };
}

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

// ---------------------------------------------------------------------------
// Test 1: sidepanel.html attach popover + Playbook vs Video Recorder headings
//         + static security scan across all extension/ files
// ---------------------------------------------------------------------------

test("V2W5.1: sidepanel.html has #attachMenuBtn/#attachMenu with capture IDs, Playbook vs Video headings, and zero forbidden sinks", () => {
  const html = readFileSync(new URL("../extension/sidepanel.html", import.meta.url), "utf8");

  // Attach popover trigger & menu inside .composer-actions
  const attachBtnMatch = html.match(/<button[^>]*id="attachMenuBtn"[^>]*>/);
  assert.ok(attachBtnMatch, "sidepanel.html must have #attachMenuBtn");
  assert.ok(attachBtnMatch[0].includes('aria-haspopup="menu"'), "#attachMenuBtn must declare aria-haspopup='menu'");
  assert.ok(attachBtnMatch[0].includes('aria-expanded="false"'), "#attachMenuBtn must start aria-expanded='false'");

  const attachMenuStart = html.indexOf('id="attachMenu"');
  assert.ok(attachMenuStart > 0, "sidepanel.html must have #attachMenu");
  const micBtnIdx = html.indexOf('id="micBtn"');
  assert.ok(micBtnIdx > attachMenuStart, "#attachMenu must sit inside .composer-actions before #micBtn");
  const attachMenuSlice = html.slice(attachMenuStart, micBtnIdx);
  for (const id of ["pickElementBtn", "pickRegionBtn", "snapTabBtn"]) {
    assert.ok(attachMenuSlice.includes(`id="${id}"`), `#attachMenu must contain #${id}`);
  }

  // Preserved critical IDs across the panel
  for (const id of [
    "micBtn",
    "sendBtn",
    "cancelTurnBtn",
    "modelSelect",
    "modeSelect",
    "historySearchInput",
    "historyList",
    "recordingBar",
    "sessionRecToggleBtn",
  ]) {
    assert.ok(html.includes(`id="${id}"`), `sidepanel.html must keep #${id}`);
  }

  // Clear disambiguation between Playbook Recorder and Session Video Recorder in #view-workflows
  const wfStart = html.indexOf('id="view-workflows"');
  const settingsStart = html.indexOf('id="view-settings"');
  assert.ok(wfStart > 0 && settingsStart > wfStart);
  const wfSection = html.slice(wfStart, settingsStart);
  assert.match(wfSection, /Playbook Recorder \(0-Token Replay\)/);
  assert.match(wfSection, /self-healing/i);
  assert.match(wfSection, /Session Video Recorder \(MP4 \/ GIF \/ WebM\)/);

  // Zero inline styles/handlers or <style> tags in sidepanel.html
  assert.equal(/<style[\s>]/i.test(html), false, "sidepanel.html must have zero <style> tags");
  assert.equal(/\sstyle\s*=/i.test(html), false, "sidepanel.html must have zero inline style= attributes");
  assert.equal(/\son[a-z]+\s*=/i.test(html), false, "sidepanel.html must have zero inline on*= attributes");

  // Static wiring checks on sidepanel.js + modular ui/sidepanel/*.js & background.js
  const spModDir = fileURLToPath(new URL("../extension/ui/sidepanel", import.meta.url));
  const spJs = [
    readFileSync(new URL("../extension/sidepanel.js", import.meta.url), "utf8"),
    ...collectJsFiles(spModDir).map((f) => readFileSync(f, "utf8")),
  ].join("\n");
  assert.ok(spJs.includes("attachMenuBtn") && spJs.includes("attachMenu"), "sidepanel modules must wire attach popover");
  assert.ok(spJs.includes('"search_history"') && spJs.includes('"history_search_results"'), "sidepanel modules must wire FTS5 history search");
  assert.ok(spJs.includes('"run_workflow_shortcut"') && spJs.includes('"workflow_replay_complete"'), "sidepanel modules must wire deterministic replay");

  const routerJs = readFileSync(new URL("../extension/lib/hub_events/router.js", import.meta.url), "utf8");
  assert.ok(routerJs.includes("history_search_results:"), "hub_events/router.js must forward history_search_results");

  // Zero forbidden sinks across ALL JS/MJS files in extension/
  const extDir = fileURLToPath(new URL("../extension", import.meta.url));
  const files = collectJsFiles(extDir);
  assert.ok(files.length >= 10);
  const forbidden = [
    { name: "innerHTML", re: /\binnerHTML\b/ },
    { name: "outerHTML", re: /\bouterHTML\b/ },
    { name: "insertAdjacentHTML", re: /\binsertAdjacentHTML\b/ },
    { name: "eval(", re: /\beval\s*\(/ },
    { name: "new Function", re: /\bnew\s+Function\b/ },
  ];
  for (const file of files) {
    const code = stripJsComments(readFileSync(file, "utf8"));
    for (const rule of forbidden) {
      assert.equal(rule.re.test(code), false, `Forbidden sink "${rule.name}" found in ${file}`);
    }
  }
});

// ---------------------------------------------------------------------------
// Test 2: renderShortcutsSettings Fast Replay badge + Run button + Edit/Remove
// ---------------------------------------------------------------------------

test("V2W5.2: renderShortcutsSettings renders Fast replay badge & Run button for recorded playbooks while preserving Edit/Remove", () => {
  const prevDoc = globalThis.document;
  const doc = createTestDom();
  globalThis.document = doc;
  try {
    const shortcutsList = doc.createElement("div");
    const runCalls = [];
    const editCalls = [];
    const removeCalls = [];

    renderShortcutsSettings(
      { shortcutsList },
      [
        {
          name: "morning-triage",
          prompt: "Open dashboard and click unread",
          steps: [
            { kind: "navigate", url: "https://app.example.com/inbox" },
            { kind: "click", label: "Unread", locators: [{ kind: "testid", value: "unread-btn" }] },
          ],
        },
        {
          name: "plain-prompt",
          prompt: "Summarize the current page cleanly",
        },
      ],
      {
        onRunShortcut: (s) => runCalls.push(s.name),
        onEditShortcut: (s) => editCalls.push(s.name),
        onRemoveShortcut: (name) => removeCalls.push(name),
      }
    );

    const rows = shortcutsList.querySelectorAll(".shortcut-row");
    assert.equal(rows.length, 2);

    // First row (has steps) gets ⚡ Fast replay badge and Run button
    const fastBadge = rows[0].querySelector(".shortcut-fast-badge");
    assert.ok(fastBadge, "Shortcut with steps must show .shortcut-fast-badge");
    assert.equal(fastBadge.textContent, "⚡ Fast replay");

    const runBtn = rows[0].querySelector(".shortcut-run-btn");
    assert.ok(runBtn, "Shortcut with steps must show Run button");
    assert.equal(runBtn.textContent, "Run");
    runBtn.click();
    assert.deepEqual(runCalls, ["morning-triage"]);

    // Edit & Remove callbacks preserved on first row
    rows[0].querySelector(".shortcut-edit-btn").click();
    assert.deepEqual(editCalls, ["morning-triage"]);
    const buttons0 = rows[0].querySelectorAll("button");
    const removeBtn0 = buttons0.find((b) => b.textContent === "Remove");
    assert.ok(removeBtn0);
    removeBtn0.click();
    assert.deepEqual(removeCalls, ["morning-triage"]);

    // Second row (prompt-only, no steps) has NO Fast replay badge and NO Run button
    assert.equal(rows[1].querySelector(".shortcut-fast-badge"), null);
    assert.equal(rows[1].querySelector(".shortcut-run-btn"), null);
    rows[1].querySelector(".shortcut-edit-btn").click();
    assert.deepEqual(editCalls, ["morning-triage", "plain-prompt"]);
  } finally {
    globalThis.document = prevDoc;
  }
});

// ---------------------------------------------------------------------------
// Test 3: renderHistoryList renders matchSnippet via textContent (XSS-safe)
// ---------------------------------------------------------------------------

test("V2W5.3: renderHistoryList renders matchSnippet via textContent (neutralizing HTML) alongside Pin/Rename/Delete", () => {
  const prevDoc = globalThis.document;
  const doc = createTestDom();
  globalThis.document = doc;
  try {
    const historyList = doc.createElement("div");
    const pinned = [];
    const renamed = [];
    const deleted = [];
    const loaded = [];
    const now = Date.now();
    const xssSnippet = 'Matched <img src=x onerror=alert(1)> in [stripe_webhook] payload';

    renderHistoryList(
      { historyList, historySearchInput: { value: "stripe_webhook" } },
      [
        {
          id: "chat_fts_1",
          title: "Checkout investigation",
          host: "shop.example.com",
          updatedAt: now,
          messageCount: 6,
          pinned: false,
          matchSnippet: xssSnippet,
        },
      ],
      "other_chat",
      {
        preFiltered: true,
        onLoadChat: (id) => loaded.push(id),
        onPinChat: (id, p) => pinned.push({ id, p }),
        onRenameChat: (id, t) => renamed.push({ id, t }),
        onDeleteChat: (id) => deleted.push(id),
      }
    );

    const rows = historyList.querySelectorAll(".history-item");
    assert.equal(rows.length, 1, "FTS5 body match must remain visible even when query is absent from title/host");

    const snippetEl = rows[0].querySelector(".history-snippet");
    assert.ok(snippetEl, "Must render .history-snippet when matchSnippet is present");
    assert.equal(snippetEl.textContent, xssSnippet, "Snippet must be exact plain text via textContent");
    assert.equal(snippetEl.children.length, 0, "HTML tags inside matchSnippet must NEVER be parsed as DOM elements");

    // Verify Pin, Rename, Delete, and Load all still work with snippet present
    rows[0].querySelector(".history-pin").click();
    assert.deepEqual(pinned, [{ id: "chat_fts_1", p: true }]);

    rows[0].querySelector(".history-rename").click();
    const renameInp = rows[0].querySelector(".history-rename-input");
    assert.ok(renameInp);
    renameInp.value = "Stripe Webhook Fix";
    renameInp.dispatchEvent("keydown", { key: "Enter" });
    assert.deepEqual(renamed, [{ id: "chat_fts_1", t: "Stripe Webhook Fix" }]);

    rows[0].querySelector(".history-main").click();
    assert.deepEqual(loaded, ["chat_fts_1"]);

    rows[0].querySelector(".history-del").click();
    assert.deepEqual(deleted, ["chat_fts_1"]);
  } finally {
    globalThis.document = prevDoc;
  }
});

// ---------------------------------------------------------------------------
// Test 4: populateModels includes "auto" without displacing default/preferred
// ---------------------------------------------------------------------------

test('V2W5.4: populateModels adds "auto" ("Auto · Adaptive") without displacing default first model or preferred model', () => {
  const prevDoc = globalThis.document;
  globalThis.document = { createElement: () => ({ value: "", textContent: "", title: "" }) };
  const makeSelect = () => ({
    options: [],
    _value: "",
    get value() {
      return this._value;
    },
    set value(v) {
      if (this.options.some((o) => o.value === v)) this._value = v;
    },
    set textContent(_v) {
      this.options = [];
      this._value = "";
    },
    appendChild(o) {
      this.options.push(o);
      if (!this._value) this._value = o.value;
    },
  });

  try {
    const MODELS = [
      { id: "gemini-4-neon-low", label: "Gemini 4 Neon (Low)" },
      { id: "claude-opus-5-5-high", label: "Claude Opus 5.5 (High)" },
    ];
    const snapshotBefore = JSON.stringify(MODELS);

    // 4a. Default first model stays selected when no preferred model is set
    const sel1 = makeSelect();
    const res1 = populateModels({ modelSelect: sel1 }, MODELS, null);
    assert.equal(res1.selected, "gemini-4-neon-low", "Auto must NOT displace default first model");
    assert.equal(res1.missing, false);
    const autoOpt = sel1.options.find((o) => o.value === "auto");
    assert.ok(autoOpt, 'populateModels must include an option with value="auto"');
    assert.equal(autoOpt.textContent, "Auto · Adaptive");
    assert.equal(autoOpt.title, "Auto (Fast Q&A · Deep Actions)");
    assert.equal(sel1.options[sel1.options.length - 1].value, "auto", '"auto" should be appended at the end');
    assert.equal(JSON.stringify(MODELS), snapshotBefore, "Must not mutate caller models array");

    // 4b. Existing user-pinned preferred model is preserved
    const sel2 = makeSelect();
    const res2 = populateModels({ modelSelect: sel2 }, MODELS, "claude-opus-5-5-high");
    assert.deepEqual(res2, { selected: "claude-opus-5-5-high", missing: false });

    // 4c. Selecting "auto" as preferred model works cleanly and is never flagged missing
    const sel3 = makeSelect();
    const res3 = populateModels({ modelSelect: sel3 }, MODELS, "auto");
    assert.deepEqual(res3, { selected: "auto", missing: false });
    assert.equal(sel3.value, "auto");

    // 4d. Does not duplicate "auto" if Hub already provides one
    const sel4 = makeSelect();
    populateModels(
      { modelSelect: sel4 },
      [...MODELS, { id: "auto", label: "Auto (Fast Q&A · Deep Actions)" }],
      null
    );
    assert.equal(sel4.options.filter((o) => o.value === "auto").length, 1);

    // 4e. Offline/fallback list (empty Hub models) also includes "auto" without displacing fallback default
    const sel5 = makeSelect();
    const res5 = populateModels({ modelSelect: sel5 }, [], null);
    assert.equal(res5.selected, "gemini-4-neon-low");
    assert.ok(sel5.options.some((o) => o.value === "auto" && o.textContent === "Auto · Adaptive"));
  } finally {
    globalThis.document = prevDoc;
  }
});

// ---------------------------------------------------------------------------
// Test 5: sidepanel_bridge.js routes search_history & run_workflow_shortcut
//         through real runWorkflowWithDeterministicFallback (0-token + manual + self-heal)
// ---------------------------------------------------------------------------

test("V2W5.5: sidepanel_bridge routes search_history to Hub and run_workflow_shortcut through deterministic 0-token replay + manual pause + LLM self-heal", async () => {
  const prevChrome = globalThis.chrome;
  const localStore = {};
  const sessionStore = {};
  const connectListeners = [];
  let scriptHandler = async () => [{ result: { ok: true } }];

  globalThis.chrome = {
    runtime: {
      id: "ext-v2w5",
      getURL: (p) => `chrome-extension://ext-v2w5/${p}`,
      onConnect: { addListener: (fn) => connectListeners.push(fn) },
    },
    storage: {
      session: {
        set: async (obj) => Object.assign(sessionStore, obj),
        get: async (keys) => {
          const out = {};
          for (const k of Array.isArray(keys) ? keys : [keys]) out[k] = sessionStore[k];
          return out;
        },
      },
      local: {
        set: async (obj) => Object.assign(localStore, obj),
        get: async (keys) => {
          const out = {};
          for (const k of Array.isArray(keys) ? keys : [keys]) out[k] = localStore[k];
          return out;
        },
      },
    },
    tabs: {
      get: async (id) => ({
        id,
        windowId: 10,
        active: true,
        url: "https://app.example.com/dashboard",
        title: "Dashboard",
        groupId: -1,
      }),
      query: async () => [
        {
          id: 5,
          windowId: 10,
          active: true,
          url: "https://app.example.com/dashboard",
          title: "Dashboard",
          groupId: -1,
        },
      ],
      update: async () => ({}),
    },
    windows: {
      update: async () => ({}),
    },
    scripting: {
      executeScript: async (opts) => scriptHandler(opts),
    },
    action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
    notifications: { clear: () => {}, create: () => {} },
    alarms: { getAll: async () => [], clear: async () => {}, create: () => {} },
  };

  try {
    const state = createSwState();
    state.bootstrapDone = true;
    const hubSent = [];
    const hub = {
      authenticated: true,
      send(m) {
        hubSent.push(m);
        return this.authenticated;
      },
    };
    const cdp = { attachedTabs: new Set(), getPendingDialog: () => null };
    const policy = new ExtensionPolicy({ mode: "balanced" });

    // Seed saved shortcuts via storage
    localStore.shortcuts = [
      {
        name: "quick-triage",
        prompt: "Fallback prompt for quick-triage",
        recordedSteps: 2,
        steps: [
          {
            kind: "input",
            url: "https://app.example.com/dashboard",
            label: "Filter",
            value: "{{tag}}",
            locators: [{ kind: "testid", value: "filter-box" }],
          },
          {
            kind: "click",
            url: "https://app.example.com/dashboard",
            label: "Apply Filter",
            locators: [{ kind: "testid", value: "apply-btn" }],
          },
        ],
      },
      {
        name: "login-flow",
        prompt: "Login flow",
        recordedSteps: 2,
        steps: [
          {
            kind: "input",
            url: "https://app.example.com/dashboard",
            label: "Email",
            value: "alex@example.com",
            locators: [{ kind: "testid", value: "email" }],
          },
          {
            kind: "input",
            url: "https://app.example.com/dashboard",
            label: "Password",
            value: "[ENTER_PASSWORD_MANUALLY]",
            redacted: true,
            locators: [{ kind: "css", value: "input[type=password]" }],
          },
        ],
      },
    ];

    registerSidepanelBridge({ state, policy, cdp, hub }, { performEmergencyStopCleanup: async () => {} });

    const portMsgs = [];
    const msgListeners = [];
    const port = {
      name: "sidepanel",
      sender: { id: "ext-v2w5", url: "chrome-extension://ext-v2w5/sidepanel.html?tabId=5" },
      postMessage: (m) => portMsgs.push(m),
      disconnect: () => {},
      onMessage: { addListener: (fn) => msgListeners.push(fn) },
      onDisconnect: { addListener: () => {} },
    };

    connectListeners[0](port);
    await new Promise((r) => setTimeout(r, 20));
    hubSent.length = 0;
    portMsgs.length = 0;

    // 5a. search_history forwards query to Hub when connected
    await msgListeners[0]({ type: "search_history", query: "stripe webhook" });
    const searchMsg = hubSent.find((m) => m.type === "search_history");
    assert.deepEqual(searchMsg, { type: "search_history", query: "stripe webhook" });

    // Offline search_history responds cleanly without crashing
    hub.authenticated = false;
    await msgListeners[0]({ type: "search_history", query: "offline query" });
    const offlineSearchResp = portMsgs.find(
      (m) => m.type === "history_search_results" && m.query === "offline query"
    );
    assert.ok(offlineSearchResp);
    assert.equal(offlineSearchResp.offline, true);
    hub.authenticated = true;

    // 5b. run_workflow_shortcut 0-token deterministic completion (ZERO chat_send calls to Hub!)
    hubSent.length = 0;
    portMsgs.length = 0;
    const seenStepValues = [];
    scriptHandler = async ({ args }) => {
      seenStepValues.push(args?.[0]?.value ?? null);
      return [{ result: { ok: true, matchedLocator: "testid" } }];
    };
    await msgListeners[0]({
      type: "run_workflow_shortcut",
      shortcutName: "quick-triage",
      variables: { tag: "urgent" },
      model: "auto",
    });

    assert.equal(seenStepValues[0], "urgent", "Template variable {{tag}} must be substituted before step execution");
    assert.equal(
      hubSent.filter((m) => m.type === "chat_send").length,
      0,
      "0-token deterministic completion must NEVER dispatch chat_send to Hub"
    );
    const completeMsg = portMsgs.find((m) => m.type === "workflow_replay_complete");
    assert.ok(completeMsg, "Must post workflow_replay_complete to Side Panel");
    assert.equal(completeMsg.status, "completed");
    assert.equal(completeMsg.llmTokensUsed, 0);
    assert.match(
      completeMsg.message,
      /^⚡ Replayed \/quick-triage deterministically \(2 steps in \d+ms · 0 LLM tokens\)\.$/
    );

    // 5c. run_workflow_shortcut pauses cleanly on secret/password step (needs_manual_input)
    hubSent.length = 0;
    portMsgs.length = 0;
    scriptHandler = async () => [{ result: { ok: true } }];
    await msgListeners[0]({
      type: "run_workflow_shortcut",
      shortcutName: "login-flow",
    });
    assert.equal(hubSent.filter((m) => m.type === "chat_send").length, 0);
    const manualMsg = portMsgs.find((m) => m.type === "workflow_replay_complete");
    assert.ok(manualMsg);
    assert.equal(manualMsg.status, "needs_manual_input");
    assert.match(manualMsg.message, /manual/i);

    // 5d. run_workflow_shortcut selector drift on Step 2 triggers needs_llm_heal handoff to Hub
    hubSent.length = 0;
    portMsgs.length = 0;
    let callIdx = 0;
    scriptHandler = async () => {
      callIdx += 1;
      if (callIdx === 1) return [{ result: { ok: true, matchedLocator: "testid" } }];
      return [{ result: { ok: false, notFound: true, retryable: false, error: "Apply button moved" } }];
    };
    await msgListeners[0]({
      type: "run_workflow_shortcut",
      shortcutName: "quick-triage",
      variables: { tag: "p0" },
      model: "auto",
    });

    const healSends = hubSent.filter((m) => m.type === "chat_send");
    assert.equal(healSends.length, 1, "Drifted playbook must hand off concise healPrompt to Hub once");
    assert.equal(healSends[0].model, "auto", "Selected model (including 'auto') must pass through to self-heal turn");
    assert.match(healSends[0].prompt, /Step 2 \(click "Apply Filter"\) drifted/);
    assert.equal(healSends[0].prompt.includes("p0"), false, "Completed step 1 value must not be repeated in healPrompt");

    const handoffMsg = portMsgs.find((m) => m.type === "workflow_replay_handoff");
    assert.ok(handoffMsg, "Must notify Side Panel of LLM self-heal handoff");
    assert.equal(handoffMsg.status, "needs_llm_heal");
    assert.equal(handoffMsg.completedSteps, 1);
    assert.equal(handoffMsg.failedStepIndex, 1);
  } finally {
    globalThis.chrome = prevChrome;
  }
});
