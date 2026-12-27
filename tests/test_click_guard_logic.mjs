// Click-guard regression tests (H1, B1, H3, M4, M12, L8) for pure extension logic.
// Browser behaviour is covered by tests/test_live_click_guard.py (live_chrome).
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import test from "node:test";

import { renderApprovalCard } from "../extension/ui/views_renderer.js";

const SNAPSHOT_SRC = readFileSync(new URL("../extension/lib/snapshot.js", import.meta.url), "utf8");
const BINDING_FACTS_TS = readFileSync(new URL("../extension/src/content/binding_facts.ts", import.meta.url), "utf8");
const FORM_ACTIONS_TS = readFileSync(new URL("../extension/src/content/form_actions.ts", import.meta.url), "utf8");
const VISIBILITY_TS = readFileSync(new URL("../extension/src/content/visibility.ts", import.meta.url), "utf8");
const PAGE_OPS_TS = readFileSync(new URL("../extension/src/content/page_ops.ts", import.meta.url), "utf8");

// Small DOM stand-in: enough for renderApprovalCard (createElement, append, classList, text, events).
function createFakeDom() {
  class El {
    constructor(tag) {
      this.tagName = String(tag).toUpperCase();
      this.children = [];
      this.parent = null;
      this._text = "";
      this._classes = new Set();
      this._listeners = {};
      this.attributes = {};
      this.disabled = false;
      this.title = "";
      this.type = "";
      const self = this;
      this.classList = {
        add: (...c) => c.forEach((x) => self._classes.add(x)),
        remove: (...c) => c.forEach((x) => self._classes.delete(x)),
        contains: (c) => self._classes.has(c),
        toggle: (c, on) => ((on ?? !self._classes.has(c)) ? self._classes.add(c) : self._classes.delete(c)),
      };
    }
    get className() {
      return [...this._classes].join(" ");
    }
    set className(v) {
      this._classes = new Set(String(v).split(/\s+/).filter(Boolean));
    }
    get textContent() {
      return this._text + this.children.map((c) => c.textContent).join("");
    }
    set textContent(v) {
      this._text = String(v);
      this.children = [];
    }
    append(...nodes) {
      for (const n of nodes) this.appendChild(n);
    }
    appendChild(n) {
      n.parent = this;
      this.children.push(n);
      return n;
    }
    remove() {
      if (this.parent) this.parent.children = this.parent.children.filter((c) => c !== this);
      this.parent = null;
    }
    setAttribute(k, v) {
      this.attributes[k] = String(v);
    }
    removeAttribute(k) {
      delete this.attributes[k];
    }
    addEventListener(type, fn) {
      (this._listeners[type] ||= []).push(fn);
    }
    click() {
      for (const fn of this._listeners.click || []) fn({ isTrusted: true });
    }
    querySelectorAll(sel) {
      const out = [];
      const match = (el) => (sel.startsWith(".") ? el._classes.has(sel.slice(1)) : el.tagName === sel.toUpperCase());
      const walk = (el) => {
        for (const c of el.children) {
          if (match(c)) out.push(c);
          walk(c);
        }
      };
      walk(this);
      return out;
    }
  }
  return { createElement: (t) => new El(t), createElementNS: (_ns, t) => new El(t) };
}

function renderCard(req) {
  const prevDoc = globalThis.document;
  globalThis.document = createFakeDom();
  try {
    const approvalTray = document.createElement("div");
    const cards = new Map();
    renderApprovalCard({ approvalTray }, cards, { approval_id: "ap_h1", ...req }, { onDecision: () => {} });
    const text = (cls) => approvalTray.querySelectorAll(`.${cls}`).map((e) => e.textContent);
    const card = cards.get("ap_h1");
    card?._cleanup?.();
    return { text, all: approvalTray.textContent };
  } finally {
    globalThis.document = prevDoc;
  }
}

test("B1: binding facts + hash code has ONE canonical TS source shared by resolve, verify and describe (zero duplicates in snapshot.js)", () => {
  assert.ok(SNAPSHOT_SRC.split("\n").length <= 80, "snapshot.js must be a thin <= 80 line facade");
  assert.equal(
    (SNAPSHOT_SRC.match(/\/\/ ==== agy:binding-facts:begin ====/g) || []).length,
    0,
    "snapshot.js must not duplicate binding-facts blocks"
  );
  // Every label source used for the accessible name is part of canonical describeElementFacts.
  for (const src of ["labelledBy", "labelFor", "parentLabel", "ariaLabel", "buttonValue", "agyNodeToken(el)"]) {
    assert.ok(BINDING_FACTS_TS.includes(src), `canonical facts miss ${src}`);
  }
  // resolve, verify, and describe all derive their hash from canonical describeElementFacts, not a private formula.
  assert.match(FORM_ACTIONS_TS, /const bindingFacts = describeElementFacts\(el\);/);
  assert.match(FORM_ACTIONS_TS, /bindingHash:\s*bindingFacts\.hash/);
  assert.match(BINDING_FACTS_TS, /const live = describeElementFacts\(el\);/);
  assert.match(BINDING_FACTS_TS, /const liveHash = live\.hash;/);
  assert.match(BINDING_FACTS_TS, /const described = describeElementFacts\(el\);/);
});

test("H3: no extension code recognises its own elements by id, class or attribute", () => {
  const roots = [
    { prefix: "../extension/lib/", url: new URL("../extension/lib/", import.meta.url), recursive: true },
    { prefix: "../extension/ui/", url: new URL("../extension/ui/", import.meta.url), recursive: true },
    { prefix: "../extension/src/content/", url: new URL("../extension/src/content/", import.meta.url), recursive: true },
    { prefix: "../extension/", url: new URL("../extension/", import.meta.url), recursive: false },
  ];
  const offenders = [];
  const walk = (dirUrl, prefix, recursive) => {
    for (const entry of readdirSync(dirUrl, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        if (recursive) walk(new URL(`${entry.name}/`, dirUrl), `${prefix}${entry.name}/`, true);
        continue;
      }
      if (!entry.name.endsWith(".js") && !entry.name.endsWith(".ts")) continue;
      const src = readFileSync(new URL(entry.name, dirUrl), "utf8");
      if (/agy-agent-overlay-root|agy-som-layer|data-agy-overlay|__agyOverlayState/.test(src)) {
        offenders.push(`${prefix}${entry.name}`);
      }
    }
  };
  for (const r of roots) walk(r.url, r.prefix, r.recursive);
  assert.deepEqual(offenders, []);
  // Occlusion checks skip only hosts registered by reference, and verify does not skip them at all.
  assert.match(BINDING_FACTS_TS, /agyClickReaches\(el, liveFrames, clickX, clickY, false\)/);
  assert.match(VISIBILITY_TS, /Symbol\.for\("agy\.own_hosts\.v1"\)/);
  assert.match(PAGE_OPS_TS, /Symbol\.for\("agy\.own_hosts\.v1"\)/);
});

test("M4 + M12 + L8: separate risk sources, Stop never click-through, symbol-keyed overlay state", () => {
  const exec =
    readFileSync(new URL("../extension/lib/tool_executor.js", import.meta.url), "utf8") +
    "\n" +
    readFileSync(new URL("../extension/lib/tools/input_tools.js", import.meta.url), "utf8");
  assert.match(exec, /riskSources\.some\(\(src\) => matchesRiskyAction\(src\)\)/);
  assert.match(exec, /hitSources\.some\(\(src\) => matchesRiskyAction\(src\)\)/);
  assert.doesNotMatch(FORM_ACTIONS_TS, /\.slice\(0, 240\)/, "risk text must not be cut to 240 chars");
  const overlay = readFileSync(new URL("../extension/lib/overlay.js", import.meta.url), "utf8");
  assert.match(overlay, /\.hud\.passthrough \.hud-stop \{\s*pointer-events: auto !important;/);
  assert.match(overlay, /Symbol\.for\("agy\.overlay_state\.v1"\)/);
  assert.match(overlay, /new MutationObserver\(/);
  assert.doesNotMatch(overlay, /host\.id\s*=|setAttribute\("data-agy/);
});

test("H1: approval card shows page facts apart from the agent's words, with a mismatch warning", () => {
  const { text, all } = renderCard({
    tool: "browser_click_ref",
    host: "shop.example.com",
    reason: "Strict mode requires approval before browser_click_ref",
    risk_level: "high",
    agent_summary: "Close the popup",
    args: { ref_id: "ref_7", ref_label: "Close the popup", action_summary: "Close the popup" },
    targets: [{ ref: "ref_7", role: "button", tag: "button", name: "Pay $1000", text: "Pay $1000", binding_hash: "a1b2c3d4e5f60718" }],
  });
  assert.equal(text("approval-title")[0], "Allow browser_click_ref on shop.example.com?");
  // The summary is built from the page facts only.
  assert.equal(text("approval-summary")[0], 'Click button "Pay $1000"');
  const facts = text("approval-facts")[0];
  assert.match(facts, /From the page \(read by the extension, not the agent\)/);
  assert.match(facts, /Name: "Pay \$1000"/);
  assert.match(facts, /Page: shop\.example\.com/);
  assert.doesNotMatch(facts, /Close the popup/);
  // The agent's own words are shown, but separately and labelled.
  assert.match(text("approval-agent-words")[0], /^Agent's words \(not checked\): "Close the popup"/);
  assert.match(text("approval-mismatch")[0], /agent called this "Close the popup"/);
  assert.doesNotMatch(text("approval-meta")[0], /Close the popup/);
  assert.ok(all.indexOf("Pay $1000") < all.indexOf("Close the popup"));
});

test("H1/M4: long page names are cut with an ellipsis (never dropped) and hidden aria-labels are shown", () => {
  const longText = `Pay $1000 ${"z".repeat(400)}`;
  const { text } = renderCard({
    tool: "browser_click_ref",
    host: "shop.example.com",
    reason: "High-risk element",
    args: { ref_id: "ref_3" },
    targets: [
      { ref: "ref_3", role: "button", name: "Cancel", value: longText, aria_label: "Cancel", binding_hash: "0011223344556677" },
    ],
  });
  // The summary shows what is on screen, not the (misleading) accessible name.
  assert.ok(text("approval-summary")[0].startsWith('Click button "Pay $1000 '));
  const facts = text("approval-facts")[0];
  assert.match(facts, /Name: "Cancel"/);
  const shows = facts.match(/Shows on screen: "([^"]*)"/);
  assert.ok(shows, facts);
  assert.ok(shows[1].startsWith("Pay $1000 "));
  assert.ok(shows[1].endsWith("…"));
  assert.equal(shows[1].length, 200);
  assert.equal(text("approval-mismatch").length, 0, "no ref_label claimed, so no mismatch warning");
});

test("H1: approvals without page targets never show agent text as the summary", () => {
  const { text } = renderCard({
    tool: "browser_navigate",
    host: "example.com",
    reason: "Strict mode requires approval",
    args: { url: "https://example.com/", action_summary: "Totally harmless" },
  });
  assert.equal(text("approval-summary")[0], "Opening example.com");
  assert.match(text("approval-agent-words")[0], /Agent's words \(not checked\): "Totally harmless"/);
  assert.equal(text("approval-facts").length, 0);
});
