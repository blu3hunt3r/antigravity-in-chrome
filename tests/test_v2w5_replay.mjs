// v2-Wave 5 Part A: Deterministic + Self-Healing Workflow Replay Engine unit & integration tests.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { ExtensionPolicy } from "../extension/lib/policy.js";
import {
  runWorkflowWithDeterministicFallback,
  sanitizeWorkflowLocators,
  sanitizeWorkflowStep,
  stopWorkflowRecording,
} from "../extension/lib/schedules_workflows.js";
import { createSwState } from "../extension/lib/sw_state.js";
import {
  installWorkflowRecorderInPage,
  uninstallWorkflowRecorderInPage,
} from "../extension/lib/workflow_recorder.js";
import {
  buildSelfHealingPrompt,
  executeDeterministicStepInPage,
  replayWorkflowDeterministic,
  resolveLocatorInPage,
} from "../extension/lib/workflow_replayer.js";

/**
 * Lightweight standards-compliant DOM harness supporting open & closed Shadow DOM,
 * visibility/bounding-box checks, form value setters, select options, checkboxes, and events.
 */
function createReplayTestDom() {
  const closedShadows = new WeakMap();

  class FakeEl {
    constructor(tagName, ownerDocument, attrs = {}) {
      this.nodeType = 1;
      this.tagName = String(tagName).toUpperCase();
      this.ownerDocument = ownerDocument;
      this.parentNode = null;
      this.childNodes = [];
      this.children = [];
      this.attributes = new Map();
      this.style = { display: "", visibility: "", opacity: "1", webkitTextSecurity: "none" };
      this.hidden = false;
      this.disabled = false;
      this.readOnly = false;
      this.isConnected = true;
      this.isContentEditable = false;
      this.labels = [];
      this.options = [];
      this.selectedIndex = -1;
      this.checked = false;
      this._value = "";
      this.textContent = "";
      this.innerText = "";
      this.id = "";
      this.type = "";
      this.shadowRoot = null;
      this.events = [];
      this.clickCount = 0;
      this.focused = false;
      this._rect = { left: 10, top: 10, width: 120, height: 32 };
      this._valueTrackerValue = null;
      this._valueTracker = {
        setValue: (v) => {
          this._valueTrackerValue = v;
        },
      };
      for (const [k, v] of Object.entries(attrs)) {
        this.setAttribute(k, v);
      }
    }

    get value() {
      return this._value;
    }

    set value(v) {
      this._value = String(v ?? "");
    }

    setAttribute(k, v) {
      const s = String(v);
      this.attributes.set(k, s);
      if (k === "id") this.id = s;
      if (k === "type") this.type = s.toLowerCase();
      if (k === "value") this._value = s;
      if (k === "disabled") this.disabled = true;
      if (k === "hidden") this.hidden = true;
    }

    getAttribute(k) {
      return this.attributes.has(k) ? this.attributes.get(k) : null;
    }

    hasAttribute(k) {
      return this.attributes.has(k);
    }

    appendChild(child) {
      child.parentNode = this;
      this.childNodes.push(child);
      if (child.nodeType === 1) this.children.push(child);
      return child;
    }

    attachShadow({ mode = "open" } = {}) {
      const sr = {
        nodeType: 11,
        host: this,
        ownerDocument: this.ownerDocument,
        children: [],
        appendChild: (child) => {
          child.parentNode = sr;
          sr.children.push(child);
          return child;
        },
        querySelectorAll: (sel) => queryTree(sr, sel),
        querySelector: (sel) => queryTree(sr, sel)[0] || null,
        getElementById: (id) => queryTree(sr, `#${id}`)[0] || null,
      };
      if (mode === "open") {
        this.shadowRoot = sr;
      } else {
        closedShadows.set(this, sr);
      }
      return sr;
    }

    getRootNode() {
      let cur = this;
      while (cur.parentNode) cur = cur.parentNode;
      return cur === this ? this.ownerDocument : cur;
    }

    getBoundingClientRect() {
      return this._rect;
    }

    scrollIntoView() {}

    focus() {
      this.focused = true;
    }

    dispatchEvent(ev) {
      this.events.push(ev?.type || String(ev));
      return true;
    }

    click() {
      this.clickCount += 1;
      if (this.tagName === "INPUT" && (this.type === "checkbox" || this.type === "radio")) {
        this.checked = !this.checked;
      }
      this.dispatchEvent({ type: "click" });
    }

    closest(sel) {
      const parts = sel.split(",").map((p) => p.trim().toLowerCase());
      let cur = this;
      while (cur && cur.nodeType === 1) {
        const tag = cur.tagName.toLowerCase();
        const role = (cur.getAttribute("role") || "").toLowerCase();
        for (const p of parts) {
          if (p === tag) return cur;
          const m = p.match(/^\[role=['"]([^'"]+)['"]\]$/);
          if (m && role === m[1]) return cur;
        }
        cur = cur.parentNode && cur.parentNode.nodeType === 1 ? cur.parentNode : null;
      }
      return null;
    }
  }

  function matchesSimpleSelector(el, sel) {
    const s = sel.trim();
    if (s === "*") return true;
    if (s.startsWith("#")) return el.id === s.slice(1);
    if (s.startsWith(".")) {
      const cls = (el.getAttribute("class") || "").split(/\s+/);
      return cls.includes(s.slice(1));
    }
    const attrMatch = s.match(/^([a-z0-9_-]*)\[([a-z0-9_-]+)=["']([^"']+)["']\]$/i);
    if (attrMatch) {
      const [, tag, attr, val] = attrMatch;
      if (tag && el.tagName.toLowerCase() !== tag.toLowerCase()) return false;
      return el.getAttribute(attr) === val;
    }
    return el.tagName.toLowerCase() === s.toLowerCase();
  }

  function queryTree(root, sel) {
    const out = [];
    const walk = (node) => {
      for (const c of node.children || []) {
        if (c.nodeType === 1) {
          if (matchesSimpleSelector(c, sel)) out.push(c);
          walk(c);
        }
      }
    };
    walk(root);
    return out;
  }

  const fakeWin = {
    getComputedStyle(el) {
      return {
        display: el.style?.display || "block",
        visibility: el.style?.visibility || "visible",
        opacity: el.style?.opacity ?? "1",
        webkitTextSecurity: el.style?.webkitTextSecurity || "none",
        getPropertyValue: (prop) => (prop === "-webkit-text-security" ? el.style?.webkitTextSecurity || "none" : ""),
      };
    },
  };

  const doc = {
    nodeType: 9,
    title: "Test App",
    defaultView: fakeWin,
    children: [],
    appendChild(child) {
      child.parentNode = doc;
      doc.children.push(child);
      return child;
    },
    createElement(tag, attrs = {}) {
      return new FakeEl(tag, doc, attrs);
    },
    querySelectorAll(sel) {
      return queryTree(doc, sel);
    },
    querySelector(sel) {
      return queryTree(doc, sel)[0] || null;
    },
    getElementById(id) {
      return queryTree(doc, `#${id}`)[0] || null;
    },
  };

  return {
    doc,
    win: fakeWin,
    openOrClosedShadowRoot: (el) => el?.shadowRoot || closedShadows.get(el) || null,
  };
}

// ---------------------------------------------------------------------------
// Test 1: Multi-locator recording, secret redaction, byte-identical guard,
//         sanitizeWorkflowStep locator bounds, and shortcut `steps` persistence
// ---------------------------------------------------------------------------

test("Test 1: workflow_recorder captures multi-locator strategies, redacts secrets, preserves agy:secret-field byte-for-byte, and stopWorkflowRecording saves structured steps", async () => {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevLoc = globalThis.location;
  const prevHist = globalThis.history;
  const prevChrome = globalThis.chrome;
  const prevRecorder = globalThis.__agyWorkflowRecorder;

  const docListeners = new Map();
  const winListeners = new Map();
  const sentMessages = [];
  const localStore = {};
  const { doc, win } = createReplayTestDom();
  doc.addEventListener = (t, fn) => docListeners.set(t, fn);
  doc.removeEventListener = (t) => docListeners.delete(t);
  win.addEventListener = (t, fn) => winListeners.set(t, fn);
  win.removeEventListener = (t) => winListeners.delete(t);

  globalThis.document = doc;
  globalThis.window = win;
  globalThis.location = { href: "https://app.example.com/login" };
  globalThis.history = { pushState() {}, replaceState() {} };
  globalThis.chrome = {
    runtime: { sendMessage: (m) => sentMessages.push(m) },
    storage: {
      local: {
        get: async (keys) => {
          const out = {};
          for (const k of Array.isArray(keys) ? keys : [keys]) out[k] = localStore[k];
          return out;
        },
        set: async (obj) => Object.assign(localStore, obj),
      },
      session: { set: async () => {} },
    },
    action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
  };
  globalThis.__agyWorkflowRecorder = null;

  try {
    installWorkflowRecorderInPage();

    // 1a. Non-secret input captures testid, aria, placeholder, name, css in priority order
    const emailInput = doc.createElement("input", {
      id: "email-field",
      type: "email",
      name: "user_email",
      placeholder: "Work email",
      "aria-label": "Work Email Address",
      "data-testid": "login-email",
    });
    emailInput.value = "dev@example.com";
    doc.appendChild(emailInput);

    docListeners.get("change")({ isTrusted: true, target: emailInput });
    assert.equal(sentMessages.length, 1);
    const emailStep = sentMessages[0].step;
    assert.equal(emailStep.kind, "input");
    assert.equal(emailStep.value, "dev@example.com");
    assert.equal(emailStep.redacted, false);
    assert.equal(emailStep.selector, "#email-field");
    assert.deepEqual(
      emailStep.locators.map((l) => l.kind),
      ["testid", "aria", "placeholder", "name", "css"]
    );
    assert.deepEqual(emailStep.locators[0], { kind: "testid", value: "login-email" });
    assert.deepEqual(emailStep.locators[1], { kind: "aria", role: "input", name: "Work Email Address" });
    assert.deepEqual(emailStep.locators[2], { kind: "placeholder", value: "Work email" });
    assert.deepEqual(emailStep.locators[3], { kind: "name", tag: "input", value: "user_email" });
    assert.deepEqual(emailStep.locators[4], { kind: "css", value: "#email-field" });

    // 1b. Password input NEVER records secret value AND omits `aria` locator on sensitive fields
    const pwInput = doc.createElement("input", {
      id: "pw-field",
      type: "password",
      name: "password",
      placeholder: "Password",
      "aria-label": "Account Password",
      "data-cy": "login-password",
    });
    pwInput.value = "SuperSecret!999";
    doc.appendChild(pwInput);

    docListeners.get("change")({ isTrusted: true, target: pwInput });
    assert.equal(sentMessages.length, 2);
    const pwStep = sentMessages[1].step;
    assert.equal(pwStep.redacted, true);
    assert.equal(pwStep.value, "[ENTER_PASSWORD_MANUALLY]");
    assert.equal(JSON.stringify(pwStep).includes("SuperSecret!999"), false);
    assert.equal(
      pwStep.locators.some((l) => l.kind === "aria"),
      false,
      "Sensitive fields must NOT emit aria locators"
    );
    assert.deepEqual(pwStep.locators[0], { kind: "testid", value: "login-password" });

    // 1c. Button click captures testid + aria + css
    const submitBtn = doc.createElement("button", {
      id: "submit-btn",
      "data-test": "sign-in-submit",
    });
    submitBtn.innerText = "Sign In";
    submitBtn.textContent = "Sign In";
    doc.appendChild(submitBtn);

    docListeners.get("click")({ isTrusted: true, target: submitBtn });
    assert.equal(sentMessages.length, 3);
    const btnStep = sentMessages[2].step;
    assert.equal(btnStep.kind, "click");
    assert.deepEqual(
      btnStep.locators.map((l) => l.kind),
      ["testid", "aria", "css"]
    );
    assert.deepEqual(btnStep.locators[1], { kind: "aria", role: "button", name: "Sign In" });

    uninstallWorkflowRecorderInPage();

    // 1d. snapshot.js has ZERO duplicate agy:secret-field blocks (thin <= 80 line TS facade);
    //     workflow_recorder.js & workflow_replayer.js stay byte-identical and synced with secret_field.ts
    const reBlock = /\/\/ ==== agy:secret-field:begin ====[\s\S]*?\/\/ ==== agy:secret-field:end ====/g;
    const snapSrc = readFileSync(new URL("../extension/lib/snapshot.js", import.meta.url), "utf8");
    assert.ok(snapSrc.split("\n").length <= 80, "snapshot.js must stay a thin <= 80 line facade");
    assert.equal((snapSrc.match(reBlock) || []).length, 0, "snapshot.js must have zero duplicate agy:secret-field blocks");
    const recBlocks = readFileSync(new URL("../extension/lib/workflow_recorder.js", import.meta.url), "utf8").match(reBlock) || [];
    const repBlocks = readFileSync(new URL("../extension/lib/workflow_replayer.js", import.meta.url), "utf8").match(reBlock) || [];
    const tsSecretSrc = readFileSync(new URL("../extension/src/content/secret_field.ts", import.meta.url), "utf8");
    assert.equal(recBlocks.length, 1);
    assert.ok(repBlocks.length >= 2, "workflow_replayer.js embeds shared agy:secret-field block");
    for (const blk of repBlocks) {
      assert.equal(blk, recBlocks[0], "workflow_replayer.js agy:secret-field must be byte-identical to workflow_recorder.js");
    }
    for (const token of ["AGY_SECRET_AUTOCOMPLETE", "AGY_SECRET_JOINED", "AGY_SECRET_WORDS", "agySecretField"]) {
      assert.ok(recBlocks[0].includes(token), `workflow_recorder.js secret-field block missing ${token}`);
      assert.ok(tsSecretSrc.includes(token), `secret_field.ts missing ${token}`);
    }

    // 1e. sanitizeWorkflowStep bounds locators (max 6, max 160 chars) and strips unsafe/secret locators
    const sanitized = sanitizeWorkflowStep({
      kind: "input",
      label: "Email",
      role: "input",
      selector: "#email",
      value: "ok@example.com",
      redacted: false,
      url: "https://app.example.com/login?token=LEAKED&step=1",
      locators: [
        { kind: "testid", value: "x".repeat(250), evilProp: "drop" },
        { kind: "aria", role: "button", name: "javascript:alert(1)" },
        { kind: "css", value: "sk-proj-abcdefghijklmnopqrstuvwxyz123456" },
        { kind: "invalid_kind", value: "nope" },
        { kind: "placeholder", value: "p1" },
        { kind: "placeholder", value: "p2" },
        { kind: "placeholder", value: "p3" },
        { kind: "name", tag: "INPUT", value: "n1" },
        { kind: "css", value: "#c1" },
        { kind: "css", value: "#c2_overflow" },
      ],
    });
    assert.equal(sanitized.locators.length, 6, "Must cap locators at 6");
    assert.equal(sanitized.locators[0].value.length, 160, "Must bound locator value at 160 chars");
    assert.equal("evilProp" in sanitized.locators[0], false, "Must strip unexpected properties");
    assert.equal(sanitized.locators.some((l) => /javascript:/i.test(l.name || l.value || "")), false);
    assert.equal(sanitized.locators.some((l) => /sk-proj-/.test(l.value || "")), false);
    assert.equal(sanitized.url.includes("LEAKED"), false, "Must redact sensitive URL params");

    // Redacted step drops aria locators cleanly
    assert.deepEqual(
      sanitizeWorkflowLocators(
        [
          { kind: "testid", value: "pw" },
          { kind: "aria", role: "textbox", name: "leaked secret" },
        ],
        { redacted: true }
      ),
      [{ kind: "testid", value: "pw" }]
    );

    // 1f. stopWorkflowRecording persists BOTH compiled `prompt` AND structured `steps` on saved shortcut
    const state = createSwState();
    state.workflowRecordingActive = true;
    state.workflowRecordingName = "team-login";
    state.recordedWorkflowSteps = [emailStep, pwStep, btnStep].map((s) => sanitizeWorkflowStep(s));
    const saved = await stopWorkflowRecording({ state, cdp: {} }, { save: true, name: "team-login" });
    assert.ok(saved, "stopWorkflowRecording must return savedShortcut");
    assert.equal(saved.name, "team-login");
    assert.equal(saved.recordedSteps, 3);
    assert.equal(Array.isArray(saved.steps), true);
    assert.equal(saved.steps.length, 3);
    assert.equal(saved.steps[0].locators[0].kind, "testid");
    assert.equal(saved.steps[1].value, "[ENTER_PASSWORD_MANUALLY]");
    assert.match(saved.prompt, /Replay the recorded workflow "\/team-login"/);
    const storedShortcut = localStore.shortcuts.find((s) => s.name === "team-login");
    assert.ok(storedShortcut);
    assert.equal(storedShortcut.steps.length, 3);
    assert.equal(storedShortcut.recordedSteps, 3);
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
// Test 2: 4-step deterministic workflow (<100ms, 0 LLM tokens) + fallback from
//         broken CSS selector to aria/testid + Shadow DOM piercing
// ---------------------------------------------------------------------------

test("Test 2: replayWorkflowDeterministic runs 4-step navigate->input({{var}})->select->click in <100ms with 0 LLM tokens and heals broken CSS via testid/aria & Shadow DOM", async () => {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevChrome = globalThis.chrome;

  const { doc, win, openOrClosedShadowRoot } = createReplayTestDom();
  globalThis.document = doc;
  globalThis.window = win;
  globalThis.chrome = { dom: { openOrClosedShadowRoot } };

  // Build page DOM:
  // 1. Search input inside a CLOSED Shadow DOM whose old `#old-search-css` ID drifted,
  //    but `data-testid="repo-query"` still exists!
  const shadowHost = doc.createElement("div", { id: "app-shell" });
  doc.appendChild(shadowHost);
  const closedRoot = shadowHost.attachShadow({ mode: "closed" });
  const searchInput = doc.createElement("input", {
    id: "redesigned-search-v2",
    type: "text",
    "data-testid": "repo-query",
    placeholder: "Search issues",
  });
  closedRoot.appendChild(searchInput);

  // 2. Select dropdown whose CSS selector drifted, resolved via `name`
  const teamSelect = doc.createElement("select", { id: "team-v2", name: "team_filter" });
  teamSelect.options = [
    { value: "all", text: "All Teams", disabled: false },
    { value: "eng", text: "Engineering", disabled: false },
    { value: "design", text: "Design", disabled: false },
  ];
  teamSelect.value = "all";
  teamSelect.selectedIndex = 0;
  doc.appendChild(teamSelect);

  // 3. Submit button whose CSS selector `#btn-old-123` drifted, resolved via `aria` role+name!
  const applyBtn = doc.createElement("button", { id: "btn-new-999", "aria-label": "Apply Filters" });
  applyBtn.innerText = "Apply Filters";
  doc.appendChild(applyBtn);

  let currentUrl = "https://app.example.com/home";
  const navigatedUrls = [];
  const matchedLocators = [];

  try {
    const policy = new ExtensionPolicy({ mode: "balanced" });
    const steps = [
      {
        kind: "navigate",
        url: "https://app.example.com/org/{{org}}/issues",
        label: "Issues",
        locators: [],
      },
      {
        kind: "input",
        url: "https://app.example.com/org/{{org}}/issues",
        label: "Search issues",
        role: "input",
        selector: "#old-search-css",
        value: "status:open label:{{label}}",
        locators: [
          { kind: "css", value: "#old-search-css" },
          { kind: "testid", value: "repo-query" },
        ],
      },
      {
        kind: "select",
        url: "https://app.example.com/org/{{org}}/issues",
        label: "Team",
        role: "combobox",
        selector: "#old-team-select",
        value: "Engineering",
        locators: [
          { kind: "css", value: "#old-team-select" },
          { kind: "name", tag: "select", value: "team_filter" },
        ],
      },
      {
        kind: "click",
        url: "https://app.example.com/org/{{org}}/issues",
        label: "Apply Filters",
        role: "button",
        selector: "#btn-old-123",
        locators: [
          { kind: "css", value: "#btn-old-123" },
          { kind: "aria", role: "button", name: "Apply Filters" },
        ],
      },
    ];

    const res = await replayWorkflowDeterministic({
      tabId: 42,
      steps,
      variables: { org: "antigravity", label: "p0-bug" },
      policy,
      getTabUrlFn: async () => currentUrl,
      executeStepFn: async ({ step }) => {
        if (step.kind === "navigate") {
          currentUrl = step.url;
          navigatedUrls.push(step.url);
          return { ok: true, kind: "navigate", url: step.url };
        }
        const pageRes = executeDeterministicStepInPage(step);
        if (pageRes.matchedLocator) matchedLocators.push(pageRes.matchedLocator.kind);
        return pageRes;
      },
    });

    assert.equal(res.ok, true);
    assert.equal(res.status, "completed");
    assert.equal(res.completedSteps, 4);
    assert.equal(res.llmTokensUsed, 0);
    assert.ok(res.durationMs < 100, `Expected <100ms deterministic replay, got ${res.durationMs}ms`);

    assert.deepEqual(navigatedUrls, ["https://app.example.com/org/antigravity/issues"]);
    assert.equal(searchInput.value, "status:open label:p0-bug");
    assert.equal(searchInput.events.includes("input"), true);
    assert.equal(searchInput.events.includes("change"), true);
    assert.equal(teamSelect.value, "eng");
    assert.equal(teamSelect.selectedIndex, 1);
    assert.equal(applyBtn.clickCount, 1);
    assert.deepEqual(matchedLocators, ["testid", "name", "aria"]);

    // Also verify resolveLocatorInPage directly resolves closed Shadow DOM & skips hidden elements
    const hiddenBtn = doc.createElement("button", { "data-testid": "ghost" });
    hiddenBtn.style.display = "none";
    doc.appendChild(hiddenBtn);
    assert.equal(
      resolveLocatorInPage([{ kind: "testid", value: "ghost" }]).ok,
      false,
      "Hidden elements must not match"
    );
    const closedHit = resolveLocatorInPage([{ kind: "testid", value: "repo-query" }]);
    assert.equal(closedHit.ok, true);
    assert.equal(closedHit.matchedLocator.kind, "testid");
  } finally {
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
    globalThis.chrome = prevChrome;
  }
});

// ---------------------------------------------------------------------------
// Test 3: Secret checkpoint guard pauses cleanly with `needs_manual_input`
//         and NEVER types into password/sensitive fields
// ---------------------------------------------------------------------------

test("Test 3: replayWorkflowDeterministic pauses with needs_manual_input on redacted/password steps and in-page secret fields without ever typing", async () => {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;

  const { doc, win } = createReplayTestDom();
  globalThis.document = doc;
  globalThis.window = win;

  const emailEl = doc.createElement("input", { id: "email", type: "email", "data-testid": "email" });
  const pwEl = doc.createElement("input", { id: "password", type: "password", "data-testid": "pw" });
  const cvvEl = doc.createElement("input", { id: "cvv", type: "text", name: "card_cvv", "data-testid": "cvv" });
  doc.appendChild(emailEl);
  doc.appendChild(pwEl);
  doc.appendChild(cvvEl);

  try {
    const policy = new ExtensionPolicy({ mode: "balanced" });
    const executedIndices = [];

    // 3a. Recorded step with `redacted: true` / `[ENTER_PASSWORD_MANUALLY]` stops BEFORE executor runs
    const res1 = await replayWorkflowDeterministic({
      tabId: 11,
      policy,
      initialUrl: "https://app.example.com/signin",
      steps: [
        {
          kind: "input",
          url: "https://app.example.com/signin",
          label: "Email",
          value: "alice@example.com",
          locators: [{ kind: "testid", value: "email" }],
        },
        {
          kind: "input",
          url: "https://app.example.com/signin",
          label: "Password",
          role: "password_input",
          value: "[ENTER_PASSWORD_MANUALLY]",
          redacted: true,
          locators: [{ kind: "testid", value: "pw" }],
        },
        {
          kind: "click",
          url: "https://app.example.com/signin",
          label: "Sign In",
          locators: [{ kind: "testid", value: "submit" }],
        },
      ],
      executeStepFn: async ({ step, stepIndex }) => {
        executedIndices.push(stepIndex);
        return executeDeterministicStepInPage(step);
      },
    });

    assert.equal(res1.ok, false);
    assert.equal(res1.status, "needs_manual_input");
    assert.equal(res1.completedSteps, 1);
    assert.equal(res1.failedStepIndex, 1);
    assert.equal(res1.step.label, "Password");
    assert.equal(res1.message, "Paused at secret field — enter manually to continue.");
    assert.deepEqual(executedIndices, [0], "Must NEVER invoke executor on redacted/password step");
    assert.equal(emailEl.value, "alice@example.com");
    assert.equal(pwEl.value, "", "Password input must remain untouched");

    // 3b. Defense-in-depth: even if a crafted non-redacted step targets `<input type="password">`
    //     or a secret-hinted CVV input, `executeDeterministicStepInPage` refuses to type and pauses!
    const res2 = await replayWorkflowDeterministic({
      tabId: 11,
      policy,
      initialUrl: "https://app.example.com/signin",
      steps: [
        {
          kind: "input",
          url: "https://app.example.com/signin",
          label: "Sneaky",
          value: "should-never-be-typed",
          redacted: false,
          locators: [{ kind: "testid", value: "pw" }],
        },
      ],
      executeStepFn: async ({ step }) => executeDeterministicStepInPage(step),
    });
    assert.equal(res2.ok, false);
    assert.equal(res2.status, "needs_manual_input");
    assert.equal(pwEl.value, "", "In-page agySecretField guard must block typing into type=password");

    const res3 = await replayWorkflowDeterministic({
      tabId: 11,
      policy,
      initialUrl: "https://app.example.com/checkout",
      steps: [
        {
          kind: "input",
          url: "https://app.example.com/checkout",
          label: "Code",
          value: "999",
          redacted: false,
          locators: [{ kind: "testid", value: "cvv" }],
        },
      ],
      executeStepFn: async ({ step }) => executeDeterministicStepInPage(step),
    });
    assert.equal(res3.ok, false);
    assert.equal(res3.status, "needs_manual_input");
    assert.equal(cvvEl.value, "", "In-page agySecretField guard must block typing into CVV field");
  } finally {
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
  }
});

// ---------------------------------------------------------------------------
// Test 4: Security Policy Gate blocks denied domains (`1password.com`) &
//         unsafe schemes fail-closed; strict mode defers sensitiveDomains
// ---------------------------------------------------------------------------

test("Test 4: replayWorkflowDeterministic blocks denied domains (1password.com) and blocked schemes fail-closed, and defers sensitiveDomains in strict mode", async () => {
  const policyBalanced = new ExtensionPolicy({ mode: "balanced" });
  let execCalls = 0;
  const spyExec = async () => {
    execCalls += 1;
    return { ok: true };
  };

  // 4a. Denied domain on navigate step -> fail-closed `blocked_by_policy`, 0 executions
  const deniedNav = await replayWorkflowDeterministic({
    tabId: 7,
    policy: policyBalanced,
    steps: [{ kind: "navigate", url: "https://1password.com/vault", label: "Vault" }],
    executeStepFn: spyExec,
  });
  assert.equal(deniedNav.ok, false);
  assert.equal(deniedNav.status, "blocked_by_policy");
  assert.match(deniedNav.reason, /1password\.com/i);
  assert.equal(execCalls, 0);

  // 4b. Template variable trying to inject denied domain or javascript: scheme -> fail-closed!
  const injectedScheme = await replayWorkflowDeterministic({
    tabId: 7,
    policy: policyBalanced,
    variables: { dest: "javascript:alert(1)" },
    steps: [{ kind: "navigate", url: "{{dest}}", label: "Bad" }],
    executeStepFn: spyExec,
  });
  assert.equal(injectedScheme.ok, false);
  assert.equal(injectedScheme.status, "blocked_by_policy");
  assert.equal(execCalls, 0);

  // 4c. Mid-flow redirect to denied domain (`1password.com`) caught by live tab URL check on Step 2!
  let liveTabUrl = "https://app.example.com/start";
  const midRedirect = await replayWorkflowDeterministic({
    tabId: 7,
    policy: policyBalanced,
    getTabUrlFn: async () => liveTabUrl,
    steps: [
      { kind: "click", url: "https://app.example.com/start", label: "Open SSO", locators: [{ kind: "testid", value: "sso" }] },
      { kind: "click", url: "https://app.example.com/start", label: "Next", locators: [{ kind: "testid", value: "next" }] },
    ],
    executeStepFn: async ({ stepIndex }) => {
      execCalls += 1;
      if (stepIndex === 0) liveTabUrl = "https://my.1password.com/signin";
      return { ok: true };
    },
  });
  assert.equal(midRedirect.ok, false);
  assert.equal(midRedirect.status, "blocked_by_policy");
  assert.equal(midRedirect.completedSteps, 1);
  assert.equal(midRedirect.failedStepIndex, 1);
  assert.equal(execCalls, 1, "Must stop immediately before Step 2 runs on redirected denied domain");

  // 4d. Strict mode on sensitiveDomains (`mail.google.com`) defers to approval-gated LLM handoff
  execCalls = 0;
  const policyStrict = new ExtensionPolicy({ mode: "strict" });
  const strictSens = await replayWorkflowDeterministic({
    tabId: 7,
    policy: policyStrict,
    initialUrl: "https://mail.google.com/mail/u/0/#inbox",
    steps: [
      {
        kind: "click",
        url: "https://mail.google.com/mail/u/0/#inbox",
        label: "Send",
        locators: [{ kind: "testid", value: "send" }],
      },
    ],
    executeStepFn: spyExec,
  });
  assert.equal(strictSens.ok, false);
  assert.equal(strictSens.status, "needs_llm_heal");
  assert.equal(strictSens.requiresApproval, true);
  assert.equal(execCalls, 0, "Strict mode must NOT silently execute on sensitiveDomains");
});

// ---------------------------------------------------------------------------
// Test 5: Selector drift on Step 3 of 4 triggers `needs_llm_heal` and
//         dispatches ONLY the concise `healPrompt` for steps 3–4
// ---------------------------------------------------------------------------

test("Test 5: runWorkflowWithDeterministicFallback emits needs_llm_heal on Step 3 drift and dispatches ONLY concise healPrompt for steps 3-4 (never repeating steps 1-2)", async () => {
  const state = createSwState();
  const sidepanelMsgs = [];
  state.sidepanelPorts.add({ postMessage: (m) => sidepanelMsgs.push(m) });

  const hubSent = [];
  const hub = {
    authenticated: true,
    send(msg) {
      hubSent.push(msg);
      return true;
    },
  };
  const policy = new ExtensionPolicy({ mode: "balanced" });
  const ctx = { state, policy, cdp: {}, hub };

  const shortcut = {
    name: "export-q4-csv",
    prompt: "Full fallback prompt that should NOT be used when steps 1-2 already succeeded",
    recordedSteps: 4,
    steps: [
      {
        kind: "navigate",
        url: "https://analytics.example.com/reports",
        label: "Analytics Reports",
        locators: [],
      },
      {
        kind: "input",
        url: "https://analytics.example.com/reports",
        label: "Quarter Filter",
        selector: "#quarter",
        value: "{{quarter}}",
        locators: [{ kind: "testid", value: "quarter-input" }],
      },
      {
        kind: "click",
        url: "https://analytics.example.com/reports",
        label: "Export CSV Legacy",
        selector: "#old-export-btn",
        locators: [
          { kind: "testid", value: "missing-export-id" },
          { kind: "aria", role: "button", name: "Export CSV Legacy" },
          { kind: "css", value: "#old-export-btn" },
        ],
      },
      {
        kind: "click",
        url: "https://analytics.example.com/reports",
        label: "Confirm Download",
        selector: "#confirm-dl",
        locators: [{ kind: "testid", value: "confirm-dl" }],
      },
    ],
  };

  const executedSteps = [];
  const res = await runWorkflowWithDeterministicFallback(ctx, {
    shortcut,
    tabId: 55,
    variables: { quarter: "2026-Q4" },
    getTabUrlFn: async () => "https://analytics.example.com/reports",
    stepTimeoutMs: 40,
    pollIntervalMs: 15,
    executeStepFn: async ({ step, stepIndex }) => {
      if (stepIndex < 2) {
        executedSteps.push({ stepIndex, kind: step.kind, value: step.value });
        return { ok: true };
      }
      return { ok: false, notFound: true, retryable: true, error: "Element not found for any locator" };
    },
  });

  // Steps 1 & 2 ran deterministically; Step 3 drifted -> needs_llm_heal
  assert.equal(executedSteps.length, 2);
  assert.equal(executedSteps[1].value, "2026-Q4");
  assert.equal(res.ok, false);
  assert.equal(res.status, "needs_llm_heal");
  assert.equal(res.completedSteps, 2);
  assert.equal(res.failedStepIndex, 2);
  assert.equal(res.remainingSteps.length, 2);
  assert.equal(res.llmDispatched, true);

  // Hub received exactly 1 chat_send with ONLY the concise healPrompt for steps 3..4!
  assert.equal(hubSent.length, 1);
  const chatMsg = hubSent[0];
  assert.equal(chatMsg.type, "chat_send");
  assert.equal(chatMsg.prompt, res.healPrompt);
  assert.match(chatMsg.prompt, /Steps 1\.\.2.*already succeeded deterministically/);
  assert.match(chatMsg.prompt, /Step 3 \(click "Export CSV Legacy"\) drifted/);
  assert.match(chatMsg.prompt, /complete steps 3\.\.4, and keep secrets manual/);
  assert.match(chatMsg.prompt, /3\. Click "Export CSV Legacy"\./);
  assert.match(chatMsg.prompt, /4\. Click "Confirm Download"\./);
  // Steps 1 and 2 must NEVER be re-instructed inside healPrompt
  assert.equal(chatMsg.prompt.includes("Quarter Filter"), false, "healPrompt must not repeat step 2");
  assert.equal(chatMsg.prompt.includes("2026-Q4"), false, "healPrompt must not repeat step 2 value");
  assert.equal(chatMsg.prompt.includes("Analytics Reports"), false, "healPrompt must not repeat step 1");
  assert.equal(chatMsg.workflow_heal.completed_steps, 2);
  assert.equal(chatMsg.workflow_heal.failed_step_index, 2);

  // Side Panel received structured workflow_replay_result + ui_notice
  const replayResultMsg = sidepanelMsgs.find((m) => m.type === "workflow_replay_result");
  assert.ok(replayResultMsg);
  assert.equal(replayResultMsg.status, "needs_llm_heal");

  // Also verify 0-token completion broadcasts summary with ZERO Hub calls
  hubSent.length = 0;
  sidepanelMsgs.length = 0;
  const okRes = await runWorkflowWithDeterministicFallback(ctx, {
    shortcut: { ...shortcut, steps: shortcut.steps.slice(0, 2) },
    tabId: 55,
    variables: { quarter: "2026-Q4" },
    getTabUrlFn: async () => "https://analytics.example.com/reports",
    executeStepFn: async () => ({ ok: true }),
  });
  assert.equal(okRes.ok, true);
  assert.equal(okRes.status, "completed");
  assert.equal(okRes.llmTokensUsed, 0);
  assert.equal(okRes.llmDispatched, false);
  assert.equal(hubSent.length, 0, "0-token deterministic completion must NEVER call Hub");
  assert.equal(
    sidepanelMsgs.some((m) => m.type === "ui_notice" && /0 LLM tokens/.test(m.notice)),
    true
  );

  // Also verify buildSelfHealingPrompt redacts any remaining secret step cleanly
  const healWithSecret = buildSelfHealingPrompt(
    [
      { kind: "click", label: "Step1" },
      { kind: "click", label: "Drifted" },
      { kind: "input", label: "Password", value: "[ENTER_PASSWORD_MANUALLY]", redacted: true },
    ],
    1,
    {},
    "timeout"
  );
  assert.match(healWithSecret, /3\. Pause and ask the user to enter "Password" manually/);
});
