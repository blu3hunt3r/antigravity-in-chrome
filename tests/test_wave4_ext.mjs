// Wave 4 Extension UI & Pro Automation unit, bridge & static security tests (pure Node ESM).
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { ExtensionPolicy } from "../extension/lib/policy.js";
import {
  isWallClockOrOnceSchedule,
  nextScheduleRunAt,
  runScheduledTask,
  syncScheduleAlarms,
} from "../extension/lib/schedules_workflows.js";
import { registerSidepanelBridge } from "../extension/lib/sidepanel_bridge.js";
import { createSwState, getHistorySummary, hydrateSessionState, persistSessionState } from "../extension/lib/sw_state.js";
import {
  applyTemplateVariables,
  compileWorkflowStepsToPrompt,
  extractTemplateVariables,
  installWorkflowRecorderInPage,
  sanitizeRecordedUrl,
  uninstallWorkflowRecorderInPage,
} from "../extension/lib/workflow_recorder.js";
import {
  hydratePolicy,
  renderApprovalCard,
  renderHistoryList,
  renderScheduledTasks,
  renderSessionRecordingState,
  renderShortcutsSettings,
  renderSiteInstructions,
  syncApprovalTrayBar,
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
      this.checked = false;
      this.disabled = false;
      this.title = "";
      this.type = "";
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
    dispatchEvent(type, ev = {}) {
      for (const fn of [...(this.listeners.get(type) || [])]) {
        fn({ target: this, isTrusted: true, stopPropagation() {}, preventDefault() {}, ...ev });
      }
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
      const walk = (el) => {
        for (const c of el.children) {
          if (sel.startsWith(".")) {
            if (c.classList.contains(sel.slice(1))) out.push(c);
          } else if (sel.startsWith("#")) {
            if (c.id === sel.slice(1)) out.push(c);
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

  return {
    createElement: (tag) => new FakeElement(tag),
    createTextNode: (text) => new FakeNode(3, text),
  };
}

// ---------------------------------------------------------------------------
// 1. Per-Site Instructions UI & Bridge + Session Recording Bridge/State
// ---------------------------------------------------------------------------

test("Wave 4.1: renderSiteInstructions renders, toggles, edits, and deletes rules safely with zero innerHTML", () => {
  const prevDoc = globalThis.document;
  const doc = createTestDom();
  globalThis.document = doc;
  try {
    const siteInstrList = doc.createElement("div");
    renderSiteInstructions({ siteInstrList }, [], {});
    assert.match(siteInstrList.textContent, /No per-site instructions saved yet/);

    const toggled = [];
    const edited = [];
    const deleted = [];
    const rules = [
      { id: "si_1", pattern: "x.com", instructions: "Read-only; never click Post or Reply.", enabled: true },
      { id: "si_2", pattern: "*.github.com", instructions: "Always check CI status before merging.", enabled: false },
    ];
    renderSiteInstructions(
      { siteInstrList },
      rules,
      {
        onToggle: (id, en) => toggled.push({ id, en }),
        onEdit: (r) => edited.push(r),
        onDelete: (id) => deleted.push(id),
      }
    );

    const rows = siteInstrList.querySelectorAll(".site-instr-row");
    assert.equal(rows.length, 2);
    assert.equal(rows[0].querySelector(".site-instr-pattern").textContent, "x.com");
    assert.equal(rows[0].querySelector(".site-instr-text").textContent, "Read-only; never click Post or Reply.");

    const chk0 = rows[0].querySelector("input");
    assert.equal(chk0.checked, true);
    chk0.checked = false;
    chk0.dispatchEvent("change");
    assert.deepEqual(toggled, [{ id: "si_1", en: false }]);

    rows[0].querySelector(".site-instr-edit").click();
    assert.equal(edited.length, 1);
    assert.equal(edited[0].id, "si_1");

    rows[1].querySelector(".site-instr-del").click();
    assert.deepEqual(deleted, ["si_2"]);
  } finally {
    globalThis.document = prevDoc;
  }
});

test("Wave 4.1b: sw_state persists siteInstructions/recordingState and bridge routes site instructions, recording_control, pin_chat, rename_chat", async () => {
  const prevChrome = globalThis.chrome;
  const sessionStore = {};
  const localStore = {};
  const connectListeners = [];
  const overlayCalls = [];
  const tabUpdateCalls = [];
  const winUpdateCalls = [];

  globalThis.chrome = {
    runtime: {
      id: "ext-wave4",
      getURL: (p) => `chrome-extension://ext-wave4/${p}`,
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
        url: id === 5 ? "https://app.example.com/checkout" : "chrome://settings",
        title: "Checkout",
        groupId: -1,
      }),
      query: async () => [],
      update: async (id, info) => tabUpdateCalls.push({ id, ...info }),
    },
    windows: {
      update: async (id, info) => winUpdateCalls.push({ id, ...info }),
    },
    scripting: {
      executeScript: async ({ target, func, args }) => {
        if (func.name === "resolveAndHighlightRefInPage") {
          return [{ result: { ok: true, x: 120, y: 240, box: { left: 100, top: 220, width: 40, height: 40 }, label: "Submit" } }];
        }
        if (func.name === "updateAgentOverlayInPage") {
          overlayCalls.push({ tabId: target.tabId, payload: args[0] });
          return [{ result: { ok: true } }];
        }
        return [{ result: null }];
      },
    },
    action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
    notifications: { clear: () => {}, create: () => {} },
    alarms: { getAll: async () => [], clear: async () => {}, create: () => {} },
  };

  try {
    // Session roundtrip for siteInstructions + recordingState
    const st1 = createSwState();
    st1.siteInstructions = [{ id: "si_a", pattern: "x.com", instructions: "Read only", enabled: true }];
    st1.recordingState = { recording: true, frames: 7, last_export: { path: "/tmp/rec.mp4", format: "mp4" }, recordings: [] };
    st1.recordingActive = true;
    persistSessionState(st1);

    const st2 = createSwState();
    await hydrateSessionState(st2);
    assert.equal(st2.siteInstructions.length, 1);
    assert.equal(st2.siteInstructions[0].pattern, "x.com");
    assert.equal(st2.recordingState.recording, true);
    assert.equal(st2.recordingState.frames, 7);
    assert.equal(st2.recordingState.last_export.path, "/tmp/rec.mp4");

    // Bridge routing test
    const state = createSwState();
    state.bootstrapDone = true;
    state.siteInstructions = [{ id: "si_1", pattern: "x.com", instructions: "Read only", enabled: true }];
    state.recordingState = { recording: false, frames: 3, last_export: null, recordings: [] };
    state.chatHistory = [{ id: "c1", title: "Old title", updatedAt: 1000, messages: [] }];
    state.hubHistorySummary = [{ id: "c1", title: "Old title", updatedAt: 1000, messageCount: 0, pinned: false }];

    const hubSent = [];
    const hub = {
      authenticated: true,
      send(m) {
        hubSent.push(m);
        return this.authenticated;
      },
    };
    const cdp = { attachedTabs: new Set(), getPendingDialog: () => null };
    const policy = new ExtensionPolicy();
    registerSidepanelBridge({ state, policy, cdp, hub }, { performEmergencyStopCleanup: async () => {} });

    const portMsgs = [];
    const listeners = { message: [], disconnect: [] };
    const port = {
      name: "sidepanel",
      sender: { id: "ext-wave4", url: "chrome-extension://ext-wave4/sidepanel.html?tabId=5" },
      postMessage: (m) => portMsgs.push(m),
      disconnect: () => {},
      onMessage: { addListener: (fn) => listeners.message.push(fn) },
      onDisconnect: { addListener: (fn) => listeners.disconnect.push(fn) },
    };
    connectListeners[0](port);
    await new Promise((r) => setTimeout(r, 20));

    const initMsg = portMsgs.find((m) => m.type === "init_state");
    assert.ok(initMsg, "init_state must be sent");
    assert.equal(initMsg.siteInstructions.length, 1);
    assert.equal(initMsg.recordingState.frames, 3);

    // 1. save_site_instructions forwards `instructions` to Hub
    await listeners.message[0]({
      type: "save_site_instructions",
      instructions: [{ id: "si_2", pattern: "*.github.com", instructions: "Never force-push", enabled: true }],
    });
    const saveSiteMsg = hubSent.find((m) => m.type === "save_site_instructions");
    assert.ok(saveSiteMsg);
    assert.equal(saveSiteMsg.instructions[0].pattern, "*.github.com");

    // 2. approval_decision forwards `tool` alongside `host` & `decision`
    await listeners.message[0]({
      type: "approval_decision",
      approval_id: "ap_tool",
      decision: "approve_tool_host_session",
      host: "app.example.com",
      tool: "browser_click_ref",
      control: { v: 1 },
    });
    const decMsg = hubSent.find((m) => m.type === "approval_decision");
    assert.equal(decMsg.decision, "approve_tool_host_session");
    assert.equal(decMsg.tool, "browser_click_ref");
    assert.equal(decMsg.host, "app.example.com");

    // 3. locate_approval_target activates tab and flashes overlay on allowed URL, refuses chrome://
    await listeners.message[0]({
      type: "locate_approval_target",
      tab_id: 5,
      ref_id: "ref_7",
      target: { name: "Submit" },
    });
    assert.equal(tabUpdateCalls.length, 1);
    assert.equal(tabUpdateCalls[0].id, 5);
    assert.equal(tabUpdateCalls[0].active, true);
    assert.equal(overlayCalls.length, 1);
    assert.equal(overlayCalls[0].payload.action, "highlight");

    const noticeCountBefore = portMsgs.filter((m) => m.type === "ui_notice").length;
    await listeners.message[0]({ type: "locate_approval_target", tab_id: 99, ref_id: "ref_1" });
    assert.equal(portMsgs.filter((m) => m.type === "ui_notice").length, noticeCountBefore + 1);
    assert.equal(tabUpdateCalls.length, 1, "chrome:// tab must never be activated/located");

    // 4. recording_control forwards action + format to Hub
    await listeners.message[0]({
      type: "recording_control",
      action: "export",
      format: "mp4",
      filename_prefix: "demo",
    });
    const recMsg = hubSent.find((m) => m.type === "recording_control");
    assert.deepEqual(recMsg, { type: "recording_control", action: "export", format: "mp4", filename_prefix: "demo" });

    // 5. pin_chat & rename_chat update local state and forward to Hub
    await listeners.message[0]({ type: "pin_chat", chatId: "c1", pinned: true });
    await listeners.message[0]({ type: "rename_chat", chatId: "c1", title: "Renamed Q4" });
    assert.equal(hubSent.some((m) => m.type === "pin_chat" && m.chatId === "c1" && m.pinned === true), true);
    assert.equal(hubSent.some((m) => m.type === "rename_chat" && m.chatId === "c1" && m.title === "Renamed Q4"), true);
    const summary = getHistorySummary(state);
    assert.equal(summary[0].pinned, true);
    assert.equal(summary[0].title, "Renamed Q4");

    // 6. Disconnected save_site_instructions notifies gracefully without crashing
    hub.authenticated = false;
    const noticesBeforeOffline = portMsgs.filter((m) => m.type === "ui_notice").length;
    await listeners.message[0]({ type: "save_site_instructions", instructions: [] });
    assert.equal(portMsgs.filter((m) => m.type === "ui_notice").length, noticesBeforeOffline + 1);
  } finally {
    globalThis.chrome = prevChrome;
  }
});

// ---------------------------------------------------------------------------
// 2. Granular Approval Card UX, Locate on Page, Tray Bar & Revocation + Allowlist
// ---------------------------------------------------------------------------

test("Wave 4.2: approval card renders Allow <tool> on <host>, Locate on page, tray bar, preserves H1/Deny-first, and hydratePolicy supports grant revocation + local_network_allowlist", () => {
  const prevDoc = globalThis.document;
  const doc = createTestDom();
  globalThis.document = doc;
  try {
    const approvalTray = doc.createElement("div");
    const approvalTrayBar = doc.createElement("div");
    approvalTrayBar.classList.add("hidden");
    const approvalTrayCount = doc.createElement("span");
    const cards = new Map();
    const decisions = [];
    const located = [];

    const req1 = {
      approval_id: "ap_w4_1",
      tool: "browser_click_ref",
      host: "docs.example.com",
      tab_id: 14,
      reason: "Strict mode requires approval before click",
      risk_level: "medium",
      allow_domain_session_eligible: true,
      allow_tool_host_session_eligible: true,
      args: { ref_id: "ref_42" },
      targets: [{ ref: "ref_42", role: "button", tag: "button", name: "Publish", text: "Publish" }],
    };

    renderApprovalCard(
      { approvalTray, approvalTrayBar, approvalTrayCount },
      cards,
      req1,
      {
        onDecision: (id, dec, host, tool) => decisions.push({ id, dec, host, tool }),
        onLocate: (r) => located.push(r.approval_id),
      }
    );

    // H1 title preserved verbatim & Deny FIRST, Allow SECOND in .approval-actions-main
    assert.equal(approvalTray.querySelector(".approval-title").textContent, "Allow browser_click_ref on docs.example.com?");
    const mainBtns = approvalTray.querySelector(".approval-actions-main").querySelectorAll("button").map((b) => b.textContent);
    assert.deepEqual(mainBtns, ["Deny", "Allow"]);

    // Granular tool+host grant button & Locate on page button present
    const toolHostBtn = approvalTray.querySelector(".btn-allow-tool-host");
    assert.ok(toolHostBtn, "btn-allow-tool-host must render for eligible non-sensitive approval");
    assert.equal(toolHostBtn.textContent, "Allow click on docs.example.com");

    const locateBtn = approvalTray.querySelector(".btn-locate-target");
    assert.ok(locateBtn, "btn-locate-target must render when onLocate and target/tab/ref exist");
    locateBtn.click();
    assert.deepEqual(located, ["ap_w4_1"]);

    // Single card keeps tray bar hidden; adding a 2nd card reveals tray bar with "2 pending approvals"
    assert.equal(approvalTrayBar.classList.contains("hidden"), true);
    renderApprovalCard(
      { approvalTray, approvalTrayBar, approvalTrayCount },
      cards,
      {
        approval_id: "ap_w4_2",
        tool: "browser_type_text",
        host: "docs.example.com",
        reason: "Strict mode",
        risk_level: "medium",
        allow_domain_session_eligible: true,
        allow_tool_host_session_eligible: true,
        args: { ref_id: "ref_9" },
      },
      {
        onDecision: (id, dec, host, tool) => decisions.push({ id, dec, host, tool }),
        onLocate: (r) => located.push(r.approval_id),
      }
    );
    assert.equal(approvalTrayBar.classList.contains("hidden"), false);
    assert.equal(approvalTrayCount.textContent, "2 pending approvals");

    // Synthetic untrusted click on toolHostBtn is ignored; trusted click emits approve_tool_host_session with tool & host
    toolHostBtn.click({ isTrusted: false });
    assert.equal(decisions.length, 0);
    toolHostBtn.click({ isTrusted: true });
    assert.deepEqual(decisions, [
      { id: "ap_w4_1", dec: "approve_tool_host_session", host: "docs.example.com", tool: "browser_click_ref" },
    ]);
    assert.equal(cards.size, 1);
    assert.equal(approvalTrayBar.classList.contains("hidden"), true);

    // Esc / Deny-all uses card._deny()
    cards.get("ap_w4_2")._deny();
    assert.equal(cards.size, 0);
    assert.equal(decisions[1].dec, "deny");
    syncApprovalTrayBar({ approvalTrayBar, approvalTrayCount }, cards);
    assert.equal(approvalTrayBar.classList.contains("hidden"), true);

    // Critical / upload / evaluate_js / sensitive cards NEVER show .btn-allow-tool-host
    renderApprovalCard(
      { approvalTray, approvalTrayBar, approvalTrayCount },
      cards,
      {
        approval_id: "ap_sens",
        tool: "browser_click_ref",
        host: "bank.example.com",
        reason: "Sensitive domain",
        risk_level: "high",
        args: { ref_id: "ref_1" },
      },
      { onDecision: () => {} }
    );
    assert.equal(cards.get("ap_sens").querySelector(".btn-allow-tool-host"), null);
    cards.get("ap_sens")._cleanup?.();

    // hydratePolicy renders removable host + tool-host grant chips and populates localNetworkAllowlistInput
    const sessionGrantsRow = doc.createElement("div");
    const localNetworkAllowlistInput = doc.createElement("textarea");
    const evalJsToggle = doc.createElement("input");
    const revokedHosts = [];
    const revokedToolHosts = [];
    hydratePolicy(
      {
        modeSelect: doc.createElement("select"),
        settingsModeSelect: doc.createElement("select"),
        evalJsToggle,
        deniedDomainsInput: doc.createElement("textarea"),
        sensitiveDomainsInput: doc.createElement("textarea"),
        allowedDomainsInput: doc.createElement("textarea"),
        localNetworkAllowlistInput,
        sessionGrantsRow,
      },
      {
        mode: "balanced",
        allow_evaluate_js: false,
        denied_domains: ["evil.com"],
        sensitive_domains: ["bank.com"],
        allowed_domains: [],
        local_network_allowlist: ["localhost:3000", "127.0.0.1:8080"],
        session_allowed_hosts: ["docs.example.com"],
        session_allowed_tool_hosts: [{ tool: "browser_click_ref", host: "app.example.com" }],
      },
      {
        onRevokeHost: (h) => revokedHosts.push(h),
        onRevokeToolHost: (t, h) => revokedToolHosts.push({ t, h }),
      }
    );

    assert.equal(localNetworkAllowlistInput.value, "localhost:3000\n127.0.0.1:8080");
    const chips = sessionGrantsRow.querySelectorAll(".site-grant-chip");
    assert.equal(chips.length, 2);
    chips[0].querySelector(".site-grant-revoke").click();
    chips[1].querySelector(".site-grant-revoke").click();
    assert.deepEqual(revokedHosts, ["docs.example.com"]);
    assert.deepEqual(revokedToolHosts, [{ t: "browser_click_ref", h: "app.example.com" }]);
  } finally {
    globalThis.document = prevDoc;
  }
});

// ---------------------------------------------------------------------------
// 3. Workflow Recorder SPA Navigate, Flush on Unload, Redaction & Templates
// ---------------------------------------------------------------------------

test("Wave 4.3: workflow_recorder captures SPA navigate, flushes on pagehide/beforeunload, preserves agy:secret-field, and resolves {{variable}} templates", () => {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevLoc = globalThis.location;
  const prevHist = globalThis.history;
  const prevChrome = globalThis.chrome;
  const prevRecorder = globalThis.__agyWorkflowRecorder;

  const docListeners = new Map();
  const winListeners = new Map();
  const sent = [];

  globalThis.location = { href: "https://app.example.com/start" };
  const origPush = function (_state, _title, url) {
    if (url) globalThis.location.href = `https://app.example.com${url}`;
  };
  const origReplace = function (_state, _title, url) {
    if (url) globalThis.location.href = `https://app.example.com${url}`;
  };
  const fakeHistory = { pushState: origPush, replaceState: origReplace };
  globalThis.history = fakeHistory;
  globalThis.document = {
    title: "App Dashboard",
    addEventListener: (t, fn) => docListeners.set(t, fn),
    removeEventListener: (t) => docListeners.delete(t),
    querySelector: () => null,
    getElementById: () => null,
  };
  globalThis.window = {
    history: fakeHistory,
    getComputedStyle: () => ({ webkitTextSecurity: "none", getPropertyValue: () => "" }),
    addEventListener: (t, fn) => winListeners.set(t, fn),
    removeEventListener: (t) => winListeners.delete(t),
  };
  globalThis.chrome = { runtime: { sendMessage: (m) => sent.push(m) } };
  globalThis.__agyWorkflowRecorder = null;

  try {
    installWorkflowRecorderInPage();

    // SPA pushState emits a navigate step
    fakeHistory.pushState({}, "", "/reports?token=TOPSECRET&page=2");
    assert.equal(sent.length, 1);
    assert.equal(sent[0].step.kind, "navigate");
    assert.match(sent[0].step.url, /\/reports/);

    // popstate emits a navigate step when URL changes
    globalThis.location.href = "https://app.example.com/settings";
    winListeners.get("popstate")();
    assert.equal(sent.length, 2);
    assert.equal(sent[1].step.kind, "navigate");
    assert.equal(sent[1].step.url, "https://app.example.com/settings");

    // Pending input flushes immediately on beforeunload / pagehide
    const inputEl = {
      nodeType: 1,
      tagName: "INPUT",
      id: "query",
      isContentEditable: false,
      isConnected: true,
      value: "quarterly revenue",
      labels: [],
      ownerDocument: globalThis.document,
      getRootNode() {
        return this.ownerDocument;
      },
      getAttribute: (k) => (k === "id" ? "query" : k === "placeholder" ? "Search" : k === "type" ? "text" : null),
    };
    docListeners.get("input")({ isTrusted: true, target: inputEl });
    assert.equal(sent.length, 2, "debounced before timer fires");
    winListeners.get("beforeunload")();
    assert.equal(sent.length, 3, "beforeunload must flush pending input immediately");
    assert.equal(sent[2].step.kind, "input");
    assert.equal(sent[2].step.value, "quarterly revenue");

    // Uninstall restores history.pushState & history.replaceState cleanly
    uninstallWorkflowRecorderInPage();
    assert.equal(fakeHistory.pushState, origPush);
    assert.equal(fakeHistory.replaceState, origReplace);
    assert.equal(winListeners.size, 0);

    // URL secret redaction + compileWorkflowStepsToPrompt
    const cleanUrl = sanitizeRecordedUrl(
      "https://app.example.com/cb?token=secret1&note=sk-proj-abcdefghijklmnopqrstuvwxyz123456&tab=overview#frag"
    );
    assert.equal(cleanUrl.includes("secret1"), false);
    assert.equal(cleanUrl.includes("sk-proj-"), false);
    assert.equal(cleanUrl.includes("#frag"), false);
    assert.equal(cleanUrl.includes("tab=overview"), true);

    const compiled = compileWorkflowStepsToPrompt("spa-flow", [
      { kind: "navigate", url: "https://app.example.com/reports?api_key=MYSECRET&page=2" },
      { kind: "click", label: "Export", selector: "#exp", url: "https://app.example.com/reports?api_key=MYSECRET&page=2" },
    ]);
    assert.equal(compiled.includes("MYSECRET"), false);
    assert.match(compiled, /Navigate to https:\/\/app\.example\.com\/reports/);

    // snapshot.js has ZERO duplicate agy:secret-field blocks; workflow_recorder.js & workflow_replayer.js stay synced with secret_field.ts
    const snapSrc = readFileSync(new URL("../extension/lib/snapshot.js", import.meta.url), "utf8");
    const recSrc = readFileSync(new URL("../extension/lib/workflow_recorder.js", import.meta.url), "utf8");
    const repSrc = readFileSync(new URL("../extension/lib/workflow_replayer.js", import.meta.url), "utf8");
    const tsSecretSrc = readFileSync(new URL("../extension/src/content/secret_field.ts", import.meta.url), "utf8");
    const reBlock = /\/\/ ==== agy:secret-field:begin ====[\s\S]*?\/\/ ==== agy:secret-field:end ====/g;
    assert.ok(snapSrc.split("\n").length <= 80, "snapshot.js must stay a thin <= 80 line facade");
    assert.equal((snapSrc.match(reBlock) || []).length, 0, "snapshot.js must have zero duplicate agy:secret-field blocks");
    const recBlocks = recSrc.match(reBlock) || [];
    const repBlocks = repSrc.match(reBlock) || [];
    assert.equal(recBlocks.length, 1);
    assert.ok(repBlocks.length >= 2);
    for (const blk of repBlocks) {
      assert.equal(blk, recBlocks[0], "workflow_replayer.js agy:secret-field must match workflow_recorder.js");
    }
    for (const token of ["AGY_SECRET_AUTOCOMPLETE", "AGY_SECRET_JOINED", "AGY_SECRET_WORDS", "agySecretField"]) {
      assert.ok(tsSecretSrc.includes(token), `secret_field.ts missing ${token}`);
    }

    // Template helpers
    const tpl = "Review PR #{{pr_number}} in {{ repo_name }} and tag {{pr_number}} owners.";
    assert.deepEqual(extractTemplateVariables(tpl), ["pr_number", "repo_name"]);
    assert.equal(
      applyTemplateVariables(tpl, { pr_number: "42", repo_name: "antigravity" }),
      "Review PR #42 in antigravity and tag 42 owners."
    );
    assert.equal(
      applyTemplateVariables(tpl, { pr_number: "7" }),
      "Review PR #7 in {{ repo_name }} and tag 7 owners."
    );
  } finally {
    globalThis.__agyWorkflowRecorder = prevRecorder;
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
    globalThis.location = prevLoc;
    globalThis.history = prevHist;
    globalThis.chrome = prevChrome;
  }
});

// ---------------------------------------------------------------------------
// 4. Wall-Clock Schedules, Alarms & Isolated Background Tab Runs
// ---------------------------------------------------------------------------

test("Wave 4.4: nextScheduleRunAt computes wall-clock daily/weekdays/weekly/monthly/once and runScheduledTask supports isolated background tabs fail-closed", async () => {
  // Friday 2026-12-11 10:00 local time
  const fri10am = new Date(2026, 11, 11, 10, 0, 0, 0).getTime();

  // Daily: later same day (14:30) vs next day (09:00)
  const dailySameDay = nextScheduleRunAt({ cadence: "daily", timeOfDay: "14:30" }, 1440, fri10am);
  assert.equal(dailySameDay, new Date(2026, 11, 11, 14, 30, 0, 0).getTime());
  const dailyNextDay = nextScheduleRunAt({ cadence: "daily", timeOfDay: "09:00" }, 1440, fri10am);
  assert.equal(dailyNextDay, new Date(2026, 11, 12, 9, 0, 0, 0).getTime());

  // Weekdays: Friday 10:00 asking for 09:00 must skip Sat (12) & Sun (13) -> Monday Dec 14 09:00!
  const nextWeekday = nextScheduleRunAt({ cadence: "weekdays", timeOfDay: "09:00" }, 1440, fri10am);
  const nextWeekdayDt = new Date(nextWeekday);
  assert.equal(nextWeekdayDt.getDay(), 1, "Must land on Monday (skipping Sat/Sun)");
  assert.equal(nextWeekday, new Date(2026, 11, 14, 9, 0, 0, 0).getTime());

  // Weekly: target Wednesday (3) at 08:15 -> Wed Dec 16 08:15
  const nextWed = nextScheduleRunAt({ cadence: "weekly", timeOfDay: "08:15", dayOfWeek: 3 }, 10080, fri10am);
  assert.equal(new Date(nextWed).getDay(), 3);
  assert.equal(nextWed, new Date(2026, 11, 16, 8, 15, 0, 0).getTime());

  // Monthly: day 15 -> Dec 15; day 5 (passed) -> Jan 5, 2027
  const dec15 = nextScheduleRunAt({ cadence: "monthly", timeOfDay: "07:00", dayOfMonth: 15 }, 43200, fri10am);
  assert.equal(dec15, new Date(2026, 11, 15, 7, 0, 0, 0).getTime());
  const jan5 = nextScheduleRunAt({ cadence: "monthly", timeOfDay: "07:00", dayOfMonth: 5 }, 43200, fri10am);
  assert.equal(jan5, new Date(2027, 0, 5, 7, 0, 0, 0).getTime());

  // Once: future runAt respected; past runAt clamped to now + 1000
  const futureOnce = fri10am + 600_000;
  assert.equal(nextScheduleRunAt({ cadence: "once", runAt: futureOnce }, 0, fri10am), futureOnce);
  assert.equal(nextScheduleRunAt({ cadence: "once", runAt: fri10am - 5000 }, 0, fri10am), fri10am + 1000);

  // Legacy interval schedule preserved
  assert.equal(nextScheduleRunAt({ cadence: "hourly", lastRunAt: fri10am - 10 * 60_000 }, 60, fri10am), fri10am + 50 * 60_000);
  assert.equal(isWallClockOrOnceSchedule({ cadence: "hourly" }), false);
  assert.equal(isWallClockOrOnceSchedule({ cadence: "weekdays", timeOfDay: "09:00" }), true);
  assert.equal(isWallClockOrOnceSchedule({ cadence: "once", runAt: futureOnce }), true);

  // Isolated background tab run + blocked startUrl fail-closed + concurrent with active user turn
  const prevChrome = globalThis.chrome;
  const createdTabs = [];
  const groupedTabs = [];
  const groupUpdates = [];
  const createdAlarms = [];
  const clearedAlarms = [];
  globalThis.chrome = {
    storage: {
      session: { set: async () => {} },
      local: { get: async () => ({}), set: async () => {} },
    },
    tabs: {
      create: async (opts) => {
        const t = { id: 700 + createdTabs.length, windowId: 1, url: opts.url, active: opts.active, title: "BG Tab" };
        createdTabs.push(opts);
        return t;
      },
      group: async ({ tabIds }) => {
        groupedTabs.push(tabIds);
        return 901;
      },
      query: async () => [],
    },
    tabGroups: {
      update: async (gid, info) => groupUpdates.push({ gid, ...info }),
    },
    alarms: {
      getAll: async () => [],
      clear: async (n) => clearedAlarms.push(n),
      create: (name, info) => createdAlarms.push({ name, ...info }),
    },
    notifications: { create: () => {} },
  };

  try {
    const state = createSwState();
    state.bootstrapDone = true;
    state.maxConcurrentTurns = 2;
    // Simulate an interactive user turn already running (slot 1 of 2)
    state.activeTurnRunning = true;
    state.activeTurnId = "turn_user";
    state.activeTurnChatId = "chat_user";
    state.activeTurnTabId = 10;

    const hubSent = [];
    const hub = {
      authenticated: true,
      send(m) {
        hubSent.push(m);
        return true;
      },
    };
    const policy = new ExtensionPolicy();
    const ctx = { state, policy, cdp: { attachedTabs: new Set() }, hub };

    // 1. Blocked startUrl (chrome:// or denied domain) is refused fail-closed
    const blockedTask = {
      id: "s_bad",
      name: "Bad",
      prompt: "Check",
      cadence: "daily",
      timeOfDay: "09:00",
      isolatedTab: true,
      startUrl: "chrome://extensions",
      enabled: true,
    };
    assert.equal(await runScheduledTask(ctx, blockedTask), false);
    assert.equal(createdTabs.length, 0);
    assert.equal(hubSent.length, 0);

    // 2. Valid isolated one-time schedule runs concurrently alongside active user turn in background tab!
    const isoTask = {
      id: "s_iso",
      name: "PR Digest",
      prompt: "Summarize PRs",
      cadence: "once",
      runAt: Date.now() + 5000,
      isolatedTab: true,
      startUrl: "https://example.com/prs",
      enabled: true,
    };
    state.scheduledTasks = [isoTask];
    const ran = await runScheduledTask(ctx, isoTask);
    assert.equal(ran, true);
    assert.equal(createdTabs.length, 1);
    assert.equal(createdTabs[0].active, false, "Isolated tab must open in background without stealing focus");
    assert.equal(createdTabs[0].url, "https://example.com/prs");
    assert.deepEqual(groupedTabs, [[700]]);
    assert.equal(groupUpdates[0].title, "Scheduled · PR Digest");
    assert.equal(hubSent.length, 1);
    assert.equal(hubSent[0].allow_concurrent, true);
    assert.equal(hubSent[0].active_tab_id, 700);
    assert.equal(isoTask.enabled, false, "One-time schedule disables itself after running");

    // 3. syncScheduleAlarms creates one-shot { when } alarm for wall-clock task (no periodInMinutes)
    state.scheduledTasks = [
      { id: "s_wc", name: "Morning", prompt: "Hi", cadence: "weekdays", timeOfDay: "09:00", enabled: true },
    ];
    createdAlarms.length = 0;
    await syncScheduleAlarms(state);
    assert.equal(createdAlarms.length, 1);
    assert.equal(createdAlarms[0].name, "sched:s_wc");
    assert.equal(typeof createdAlarms[0].when, "number");
    assert.equal(createdAlarms[0].periodInMinutes, undefined);
  } finally {
    globalThis.chrome = prevChrome;
  }
});

// ---------------------------------------------------------------------------
// 5. History Pin/Rename, Shortcuts Edit, Schedules Edit & Session Recording UI
// ---------------------------------------------------------------------------

test("Wave 4.5: renderHistoryList shows Pinned bucket + Pin/Rename controls; shortcuts/schedules support Edit; recording bar renders state", () => {
  const prevDoc = globalThis.document;
  const doc = createTestDom();
  globalThis.document = doc;
  try {
    const historyList = doc.createElement("div");
    const pinnedEvents = [];
    const renamedEvents = [];
    const now = Date.now();
    renderHistoryList(
      { historyList, historySearchInput: { value: "" } },
      [
        { id: "c_old", title: "Normal chat", updatedAt: now, messageCount: 2, pinned: false },
        { id: "c_pin", title: "Pinned chat", updatedAt: now - 10 * 86400000, messageCount: 5, pinned: true },
      ],
      "c_old",
      {
        onLoadChat: () => {},
        onDeleteChat: () => {},
        onPinChat: (id, p) => pinnedEvents.push({ id, p }),
        onRenameChat: (id, t) => renamedEvents.push({ id, t }),
      }
    );

    const groupLabels = historyList.querySelectorAll(".history-group-lbl").map((el) => el.textContent);
    assert.deepEqual(groupLabels, ["Pinned", "Today"]);
    const rows = historyList.querySelectorAll(".history-item");
    assert.equal(rows.length, 2);
    assert.equal(rows[0].querySelector(".history-title").textContent, "Pinned chat");

    // Click Pin on second row (unpinned -> true)
    rows[1].querySelector(".history-pin").click();
    assert.deepEqual(pinnedEvents, [{ id: "c_old", p: true }]);

    // Click Rename on first row -> inline input -> Enter commits
    rows[0].querySelector(".history-rename").click();
    const renameInput = rows[0].querySelector(".history-rename-input");
    assert.ok(renameInput, "Rename must open inline input, never window.prompt");
    renameInput.value = "Updated Pinned Title";
    renameInput.dispatchEvent("keydown", { key: "Enter" });
    assert.deepEqual(renamedEvents, [{ id: "c_pin", t: "Updated Pinned Title" }]);

    // Shortcuts Edit callback
    const shortcutsList = doc.createElement("div");
    const editedShortcuts = [];
    renderShortcutsSettings(
      { shortcutsList },
      [{ name: "triage", prompt: "Check {{repo}} issues" }],
      { onEditShortcut: (s) => editedShortcuts.push(s), onRemoveShortcut: () => {} }
    );
    shortcutsList.querySelector(".shortcut-edit-btn").click();
    assert.equal(editedShortcuts.length, 1);
    assert.equal(editedShortcuts[0].name, "triage");

    // Schedules Edit callback & wall-clock / bg-tab metadata
    const schedList = doc.createElement("div");
    const editedSchedules = [];
    renderScheduledTasks(
      { schedList },
      [
        {
          id: "sch_1",
          name: "Standup Prep",
          prompt: "/inspect",
          cadence: "weekdays",
          timeOfDay: "09:15",
          isolatedTab: true,
          enabled: true,
        },
      ],
      { onToggle: () => {}, onRunNow: () => {}, onEdit: (t) => editedSchedules.push(t), onDelete: () => {} }
    );
    const meta = schedList.querySelector(".sched-meta").textContent;
    assert.match(meta, /Weekdays/);
    assert.match(meta, /at 09:15/);
    assert.match(meta, /bg tab/);
    schedList.querySelector(".sched-edit-btn").click();
    assert.equal(editedSchedules[0].id, "sch_1");

    // Session Recording UI state
    const recEls = {
      recBadge: doc.createElement("button"),
      recordingBar: doc.createElement("div"),
      sessionRecStatus: doc.createElement("span"),
      sessionRecToggleBtn: doc.createElement("button"),
      sessionRecExportBtn: doc.createElement("button"),
      sessionRecCopyPathBtn: doc.createElement("button"),
      menuRecToggleLabel: doc.createElement("span"),
      wfSessionRecToggleBtn: doc.createElement("button"),
      wfSessionRecExportBtn: doc.createElement("button"),
      wfSessionRecStatus: doc.createElement("p"),
    };
    renderSessionRecordingState(recEls, { recording: true, frames: 12, last_export: null });
    assert.equal(recEls.recBadge.classList.contains("hidden"), false);
    assert.equal(recEls.recordingBar.classList.contains("hidden"), false);
    assert.equal(recEls.sessionRecStatus.textContent, "● REC · 12 frames");
    assert.equal(recEls.sessionRecToggleBtn.textContent, "Stop");
    assert.equal(recEls.sessionRecExportBtn.classList.contains("hidden"), false);
    assert.equal(recEls.sessionRecCopyPathBtn.classList.contains("hidden"), true);

    renderSessionRecordingState(recEls, {
      recording: false,
      frames: 12,
      last_export: { ok: true, path: "/Users/dev/recordings/session_123.mp4", format: "mp4" },
    });
    assert.equal(recEls.sessionRecStatus.textContent, "Saved session_123.mp4");
    assert.equal(recEls.sessionRecCopyPathBtn.classList.contains("hidden"), false);
  } finally {
    globalThis.document = prevDoc;
  }
});

// ---------------------------------------------------------------------------
// 6. Static Security Scan & HTML Structure Contracts
// ---------------------------------------------------------------------------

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

test("Wave 4.6: static security scan — zero forbidden sinks in extension/ JS and zero inline styles/handlers in sidepanel.html", () => {
  const extDir = fileURLToPath(new URL("../extension", import.meta.url));
  const files = collectJsFiles(extDir);
  assert.ok(files.length >= 10);

  const forbiddenJs = [
    { name: "innerHTML", re: /\binnerHTML\b/ },
    { name: "outerHTML", re: /\bouterHTML\b/ },
    { name: "insertAdjacentHTML", re: /\binsertAdjacentHTML\b/ },
    { name: "eval(", re: /\beval\s*\(/ },
    { name: "new Function", re: /\bnew\s+Function\b/ },
    { name: "window.prompt", re: /\bwindow\.prompt\s*\(/ },
  ];

  for (const file of files) {
    const code = stripJsComments(readFileSync(file, "utf8"));
    for (const rule of forbiddenJs) {
      assert.equal(rule.re.test(code), false, `Forbidden sink "${rule.name}" found in ${file}`);
    }
  }

  const html = readFileSync(new URL("../extension/sidepanel.html", import.meta.url), "utf8");
  assert.equal(/<style[\s>]/i.test(html), false, "sidepanel.html must have zero <style> blocks");
  assert.equal(/\sstyle\s*=/i.test(html), false, "sidepanel.html must have zero inline style= attributes");
  assert.equal(/\son[a-z]+\s*=/i.test(html), false, "sidepanel.html must have zero inline on*= event handlers");

  // Verify all required Wave 4 IDs exist in sidepanel.html
  for (const id of [
    "siteInstrPatternInput",
    "siteInstrTextInput",
    "addSiteInstrBtn",
    "siteInstrList",
    "approvalTrayBar",
    "denyAllApprovalsBtn",
    "localNetworkAllowlistInput",
    "recordingBar",
    "sessionRecToggleBtn",
    "sessionRecFormatSelect",
    "sessionRecExportBtn",
    "sessionRecStatus",
    "schedTimeInput",
    "schedStartUrlInput",
    "schedIsolatedTabToggle",
    "templateVarModal",
  ]) {
    assert.ok(html.includes(`id="${id}"`), `sidepanel.html must contain #${id}`);
  }
});
