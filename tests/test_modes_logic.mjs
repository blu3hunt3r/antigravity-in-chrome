// W5_MODES: per-call permission mode in the extension (Part 2), the user's saved modes restored after a
// new control key (Part 3), and the Terminal sessions hint (Part 4). Pure extension logic, no browser.
// Real Chrome behaviour is covered by tests/test_live_terminal_mode.py (live_chrome).
import assert from "node:assert/strict";
import test from "node:test";
import { createHmac } from "node:crypto";

import { CdpManager } from "../extension/lib/cdp.js";
import { signControlPayload } from "../extension/lib/control_auth.js";
import {
  SAVED_MODES_KEY,
  TERMINAL_MODE_HINT,
  createModeMemory,
  normalizeSavedModes,
  restoreSavedModes,
  restoredNotice,
  terminalChoiceOf,
  terminalModeHint,
} from "../extension/lib/mode_memory.js";
import {
  LEGACY_SAVED_MODES_KEY,
  MODE_DB_NAME,
  MODE_DB_STORE,
  createIdbStorage,
  dropLegacySavedModes,
} from "../extension/lib/mode_store.js";
import { ExtensionPolicy } from "../extension/lib/policy.js";
import { registerSidepanelBridge } from "../extension/lib/sidepanel_bridge.js";
import { createSwState } from "../extension/lib/sw_state.js";
import { callModeFor, executeTool, handleToolInvoke } from "../extension/lib/tool_executor.js";

const EXT_ID = "selfextensionid";
const KEY = "5a".repeat(32);

async function withChrome(chromeMock, fn) {
  const prev = globalThis.chrome;
  globalThis.chrome = chromeMock;
  try {
    return await fn();
  } finally {
    globalThis.chrome = prev;
  }
}

// ---------------------------------------------------------------------------------------------------------
// Part 2: tool_executor uses the mode the Hub sent for this call
// ---------------------------------------------------------------------------------------------------------

// A click_ref harness: ref_1 resolves to a risky "Delete account" button at (100, 200); the page reports
// that the click landed. `mode` is the extension's global (side-panel) mode.
function makeClickHarness({ mode = "strict", url = "https://shop.example.com/account", label = "Delete account" } = {}) {
  const calls = { scripts: [], clicks: [], sent: [] };
  const tab = { id: 7, windowId: 1, status: "complete", title: "", url, active: true };
  const listeners = { message: [] };
  const report = (token) => {
    for (const fn of listeners.message) fn({ type: "agy_click_receipt", token, phase: "final", reached: true }, { id: EXT_ID, tab: { id: 7 } });
  };
  let lastToken = null;
  const scripts = {
    waitForRefSettledInPage: () => ({ ok: true, settled: true, waitedMs: 0 }),
    resolveAndHighlightRefInPage: () => ({ ok: true, x: 100, y: 200, label, riskText: label, bindingHash: "abc" }),
    verifyRefAtomicInPage: () => ({ ok: true }),
    armClickReceiptInPage: (_ref, _x, _y, token) => {
      lastToken = token;
      return { ok: true, armed: true, opaque: false };
    },
    isActiveElementSensitiveInPage: () => ({ isSensitive: false }),
    describeTypingTargetInPage: () => ({ kind: "input" }),
    trackTypingTargetInPage: () => ({ ok: true }),
  };
  const chromeMock = {
    runtime: { id: EXT_ID, onMessage: { addListener: (fn) => listeners.message.push(fn) } },
    tabs: {
      get: async (id) => {
        if (id !== tab.id) throw new Error(`No tab with id: ${id}`);
        return { ...tab };
      },
      query: async () => [{ ...tab }],
      update: async () => ({ ...tab }),
      onUpdated: { addListener: () => {}, removeListener: () => {} },
      onRemoved: { addListener: () => {}, removeListener: () => {} },
    },
    windows: { update: async () => ({}) },
    scripting: {
      executeScript: async ({ target, func, args }) => {
        calls.scripts.push({ tabId: target.tabId, name: func.name });
        const fn = scripts[func.name];
        return [{ frameId: 0, result: fn ? await fn(...(args || [])) : null }];
      },
    },
  };
  const cdp = {
    attachedTabs: new Set(),
    axNodeMap: new Map(),
    ensureAttached: async (tabId) => {
      cdp.attachedTabs.add(tabId);
      return false;
    },
    getPendingDialog: () => null,
    dispatchClick: async (_tabId, x, y) => {
      calls.clicks.push([x, y]);
      report(lastToken);
      return { dialogOpened: false };
    },
    dispatchInsertText: async () => ({ dialogOpened: false }),
    dispatchKey: async () => ({ dialogOpened: false }),
    waitForActionSettle: async () => ({ settled: true }),
  };
  const state = {
    showAgentOverlay: false,
    autoGroupTabs: false,
    activeTurnRunning: false,
    activeTurnTabId: null,
    agentCreatedTabs: new Set(),
    turnCreatedTabs: new Set(),
    overlayTabs: new Set(),
  };
  const ctx = { state, policy: new ExtensionPolicy({ mode }), cdp, hub: { send: (m) => calls.sent.push(m) } };
  return { ctx, calls, chromeMock };
}

test("callModeFor: the Hub's per-call mode wins; a missing or unknown value falls back to policy.mode", () => {
  const pol = new ExtensionPolicy({ mode: "strict" });
  assert.equal(callModeFor(pol, "unattended"), "unattended");
  assert.equal(callModeFor(pol, "balanced"), "balanced");
  assert.equal(callModeFor(pol, undefined), "strict");
  assert.equal(callModeFor(pol, null), "strict");
  assert.equal(callModeFor(pol, "yolo"), "strict");
  assert.equal(callModeFor(new ExtensionPolicy({ mode: "autonomous" }), ""), "autonomous");
});

test("Part 2: a risky-label click in a terminal Hands-free call does not ask while the side panel is strict", { timeout: 15_000 }, async () => {
  const h = makeClickHarness({ mode: "strict" });
  await withChrome(h.chromeMock, async () => {
    const out = await executeTool(h.ctx, "browser_click_ref", { ref_id: "ref_1" }, { callMode: "unattended" });
    assert.equal(out.needsApproval, undefined, JSON.stringify(out));
    assert.equal(out.result.clicked, "ref_1");
    assert.deepEqual(h.calls.clicks, [[100, 200]]);
  });
});

test("Part 2: the same click with per-call mode strict asks, and a missing field falls back to policy.mode", { timeout: 15_000 }, async () => {
  // Global mode Hands-free, but the Hub says this call runs in Ask first: the extension asks
  const strictCall = makeClickHarness({ mode: "unattended" });
  await withChrome(strictCall.chromeMock, async () => {
    const out = await executeTool(strictCall.ctx, "browser_click_ref", { ref_id: "ref_1" }, { callMode: "strict" });
    assert.equal(out.needsApproval, true);
    assert.match(out.error, /Delete account/);
    assert.deepEqual(strictCall.calls.clicks, []);
  });
  // Older Hub (no field): the global mode decides, as before
  const oldHubStrict = makeClickHarness({ mode: "strict" });
  await withChrome(oldHubStrict.chromeMock, async () => {
    const out = await executeTool(oldHubStrict.ctx, "browser_click_ref", { ref_id: "ref_1" }, {});
    assert.equal(out.needsApproval, true);
  });
  const oldHubUnattended = makeClickHarness({ mode: "unattended" });
  await withChrome(oldHubUnattended.chromeMock, async () => {
    const out = await executeTool(oldHubUnattended.ctx, "browser_click_ref", { ref_id: "ref_1" }, {});
    assert.equal(out.result.clicked, "ref_1");
  });
});

test("Part 2: handleToolInvoke reads call_mode from the message, never from the tool args", { timeout: 15_000 }, async () => {
  const h = makeClickHarness({ mode: "strict" });
  await withChrome(h.chromeMock, async () => {
    // A caller-supplied arg of the same name changes nothing (the Hub strips it as well)
    await handleToolInvoke(h.ctx, { request_id: "r1", tool: "browser_click_ref", args: { ref_id: "ref_1", call_mode: "unattended" }, pinned_tab_id: 7 });
    assert.equal(h.calls.sent[0].needs_approval, true, JSON.stringify(h.calls.sent[0]));
    await handleToolInvoke(h.ctx, { request_id: "r2", tool: "browser_click_ref", args: { ref_id: "ref_1" }, pinned_tab_id: 7, call_mode: "unattended" });
    assert.equal(h.calls.sent[1].ok, true, JSON.stringify(h.calls.sent[1]));
    assert.equal(h.calls.sent[1].needs_approval, undefined);
    // An unknown value is not trusted: back to the global mode
    await handleToolInvoke(h.ctx, { request_id: "r3", tool: "browser_click_ref", args: { ref_id: "ref_1" }, pinned_tab_id: 7, call_mode: "yolo" });
    assert.equal(h.calls.sent[2].needs_approval, true);
  });
});

test("Part 2: sensitive-site mutations and the line-break fallback follow the per-call mode", { timeout: 15_000 }, async () => {
  const sens = makeClickHarness({ mode: "strict", url: "https://mail.google.com/mail/u/0/", label: "Archive" });
  await withChrome(sens.chromeMock, async () => {
    const asked = await executeTool(sens.ctx, "browser_click_ref", { ref_id: "ref_1" }, { callMode: "balanced" });
    assert.equal(asked.needsApproval, true);
    assert.match(asked.error, /sensitive domain/);
    const ran = await executeTool(sens.ctx, "browser_click_ref", { ref_id: "ref_1" }, { callMode: "unattended" });
    assert.equal(ran.result.clicked, "ref_1");
  });
  // No Hub hint (_newline_submit_needs_approval missing): strict asks, Hands-free types
  const typing = makeClickHarness({ mode: "strict", label: "Search" });
  await withChrome(typing.chromeMock, async () => {
    const asked = await executeTool(typing.ctx, "browser_type_text", { text: "x\ny" }, {});
    assert.equal(asked.needsApproval, true);
    const ran = await executeTool(typing.ctx, "browser_type_text", { text: "x\ny" }, { callMode: "unattended" });
    assert.equal(ran.needsApproval, undefined);
  });
});

test("Part 2: network body reads require approval cross-origin and on sensitive sites even in unattended", async () => {
  const cdp = new CdpManager({ policy: new ExtensionPolicy({ mode: "strict" }) });
  cdp.networkLogs.set(
    5,
    new Map([
      ["R1", { requestId: "R1", url: "https://cdn.other.example/app.json", mimeType: "application/json" }],
      ["R2", { requestId: "R2", url: "https://shop.example.com/api/items.json", mimeType: "application/json" }],
      ["R3", { requestId: "R3", url: "https://mail.google.com/mail/u/0/data.json", mimeType: "application/json" }],
    ]),
  );
  cdp.send = async () => ({ body: "{\"ok\":true}", base64Encoded: false });
  const tabUrl = "https://shop.example.com/";
  const asked = await cdp.getNetworkResponseBody(5, "R1", { tabUrl, mode: "strict" });
  assert.equal(asked.needsApproval, true);
  const old = await cdp.getNetworkResponseBody(5, "R1", { tabUrl });
  assert.equal(old.needsApproval, true, "no per-call mode: the global strict mode asks");
  // Hardened P1-5: cross-origin and sensitive-domain response bodies always require explicit approval even in unattended
  const crossUnattended = await cdp.getNetworkResponseBody(5, "R1", { tabUrl, mode: "unattended" });
  assert.equal(crossUnattended.needsApproval, true);
  const crossApproved = await cdp.getNetworkResponseBody(5, "R1", { tabUrl, mode: "unattended", approvedByUser: true });
  assert.equal(crossApproved.needsApproval, undefined);
  const sensitiveUnattended = await cdp.getNetworkResponseBody(5, "R3", {
    tabUrl: "https://mail.google.com/mail/u/0/",
    mode: "unattended",
  });
  assert.equal(sensitiveUnattended.needsApproval, true);
  // Same-origin non-sensitive read is permitted without prompting
  const sameNonSensitive = await cdp.getNetworkResponseBody(5, "R2", { tabUrl, mode: "unattended" });
  assert.equal(sameNonSensitive.needsApproval, undefined);
});

// ---------------------------------------------------------------------------------------------------------
// Part 3: the user's own saved modes
// ---------------------------------------------------------------------------------------------------------

function memStorage(initial = {}) {
  const data = JSON.parse(JSON.stringify(initial));
  return {
    data,
    get: async (keys) => {
      const out = {};
      for (const k of Array.isArray(keys) ? keys : [keys]) if (k in data) out[k] = JSON.parse(JSON.stringify(data[k]));
      return out;
    },
    set: async (obj) => Object.assign(data, JSON.parse(JSON.stringify(obj))),
  };
}

const snap = (mode, terminal_mode = null) => ({ mode, terminal_mode });

test("Part 3: only the user's own changes, confirmed by the Hub, are saved", async () => {
  const storage = memStorage();
  const mem = createModeMemory({ storage });
  // Values merely reported by the Hub are never saved (a reset to strict, or a relaxed value)
  mem.onPolicyState({ type: "policy_state", policy: snap("unattended", "unattended") });
  await mem.flush();
  assert.equal(storage.data[SAVED_MODES_KEY], undefined);

  // The side panel picks Hands-free for terminal sessions; the Hub confirms it
  assert.equal(mem.noteUserChange({ type: "policy_update", terminal_mode: "unattended" }), true);
  mem.onPolicyState({ type: "policy_state", policy: snap("strict", null) }); // not the answer yet
  await mem.flush();
  assert.equal(storage.data[SAVED_MODES_KEY], undefined);
  mem.onPolicyState({ type: "policy_state", policy: snap("strict", "unattended") });
  await mem.flush();
  assert.deepEqual(normalizeSavedModes(storage.data[SAVED_MODES_KEY]), { terminal_mode: "unattended" });

  // Then the side-panel mode; the earlier terminal choice is kept
  mem.noteUserChange({ type: "policy_update", mode: "strict" });
  mem.onPolicyState({ type: "policy_state", policy: snap("strict", "unattended") });
  await mem.flush();
  assert.deepEqual(normalizeSavedModes(storage.data[SAVED_MODES_KEY]), { mode: "strict", terminal_mode: "unattended" });

  // "Same as side panel" is a valid saved choice
  mem.noteUserChange({ type: "policy_update", terminal_mode: "inherit" });
  mem.onPolicyState({ type: "policy_state", policy: snap("strict", null) });
  await mem.flush();
  assert.deepEqual(normalizeSavedModes(storage.data[SAVED_MODES_KEY]), { mode: "strict", terminal_mode: "inherit" });

  // A change the Hub refused is not saved
  mem.noteUserChange({ type: "policy_update", mode: "unattended" });
  mem.onControlRejected({ rejected_type: "policy_update", error: "policy_update rejected: invalid signature" });
  mem.onPolicyState({ type: "policy_state", policy: snap("unattended", null) });
  await mem.flush();
  assert.equal(normalizeSavedModes(storage.data[SAVED_MODES_KEY]).mode, "strict");

  // Domain-only updates are not mode choices
  assert.equal(mem.noteUserChange({ type: "policy_update", denied_domains: ["x.example"] }), false);
  assert.equal(mem.noteUserChange({ type: "policy_update", mode: "everything" }), false);
});

test("Part 3: a stale pending change expires instead of saving a much later Hub value", async () => {
  let now = 1_000;
  const storage = memStorage();
  const mem = createModeMemory({ storage, now: () => now });
  mem.noteUserChange({ type: "policy_update", mode: "autonomous" });
  now += 120_000;
  mem.onPolicyState({ type: "policy_state", policy: snap("autonomous") });
  await mem.flush();
  assert.equal(storage.data[SAVED_MODES_KEY], undefined);
});

test("Part 3: restore only after a claimed key that really reset the policy, and only when something is saved", async () => {
  const sent = [];
  const hub = { send: (m) => (sent.push(m), true) };
  const saved = memStorage({ [SAVED_MODES_KEY]: { mode: "strict", terminal_mode: "unattended", saved_at: 1 } });
  const mem = createModeMemory({ storage: saved });
  const opts = { memory: mem, hub, loadKey: async () => KEY, sign: signControlPayload };

  for (const authOk of [
    { control_status: "proven", policy_reset: false },
    { control_status: "claimed", policy_reset: false },
    { control_status: "claimed" }, // an older Hub that does not say
    { control_status: "none", policy_reset: true },
  ]) {
    const out = await restoreSavedModes({ authOk, ...opts });
    assert.equal(out.status, "skipped", JSON.stringify(authOk));
  }
  assert.equal(sent.length, 0);

  const nothing = createModeMemory({ storage: memStorage() });
  const none = await restoreSavedModes({ authOk: { control_status: "claimed", policy_reset: true }, ...opts, memory: nothing });
  assert.equal(none.status, "nothing_saved");
  assert.equal(sent.length, 0);

  const out = await restoreSavedModes({ authOk: { control_status: "claimed", policy_reset: true }, ...opts });
  assert.equal(out.status, "sent");
  assert.equal(sent.length, 1);
  // Signed exactly like the side panel's own control messages (lib/control_auth.js)
  const frame = sent[0];
  assert.equal(frame.type, "policy_update");
  const body = JSON.parse(frame.control.body);
  assert.deepEqual(body, { type: "policy_update", mode: "strict", terminal_mode: "unattended" });
  const expected = createHmac("sha256", Buffer.from(KEY, "hex"))
    .update(`agy-control-msg:v1\n${frame.control.ts}\n${frame.control.nonce}\n${frame.control.body}`)
    .digest("hex");
  assert.equal(frame.control.sig, expected);

  // The reset notice (it carries a notice) is not the answer; the Hub's plain policy_state is
  assert.equal(mem.onPolicyState({ type: "policy_state", policy: snap("strict", null), notice: "reset" }).notice, undefined);
  const confirmed = mem.onPolicyState({ type: "policy_state", policy: snap("strict", "unattended") });
  assert.equal(confirmed.notice, "Restored your saved modes: side panel Ask first, terminal sessions Hands-free.");
  // Only once
  assert.equal(mem.onPolicyState({ type: "policy_state", policy: snap("strict", "unattended") }).notice, undefined);
  // The restore itself is not a new user change: nothing new is written
  await mem.flush();
  assert.deepEqual(normalizeSavedModes(saved.data[SAVED_MODES_KEY]), { mode: "strict", terminal_mode: "unattended" });
});

test("Part 3: a refused restore is reported once, with the Hub's reason, and never retried", async () => {
  const sent = [];
  const hub = { send: (m) => (sent.push(m), true) };
  const mem = createModeMemory({ storage: memStorage({ [SAVED_MODES_KEY]: { mode: "balanced", terminal_mode: "unattended" } }) });
  await restoreSavedModes({ authOk: { control_status: "claimed", policy_reset: true }, memory: mem, hub, loadKey: async () => KEY, sign: signControlPayload });
  assert.equal(sent.length, 1);
  const refused = mem.onControlRejected({ rejected_type: "policy_update", error: "policy_update rejected: replayed signature nonce" });
  assert.match(refused.notice, /^Could not restore your saved modes \(side panel Balanced, terminal sessions Hands-free\)/);
  assert.match(refused.notice, /replayed signature nonce/);
  assert.match(refused.notice, /Ask first/);
  assert.equal(mem.onControlRejected({ rejected_type: "policy_update", error: "again" }).notice, undefined);
  assert.equal(sent.length, 1);

  // No key to sign with: not sent, reported
  const sent2 = [];
  const out = await restoreSavedModes({
    authOk: { control_status: "claimed", policy_reset: true },
    memory: createModeMemory({ storage: memStorage({ [SAVED_MODES_KEY]: { mode: "balanced" } }) }),
    hub: { send: (m) => (sent2.push(m), true) },
    loadKey: async () => null,
    sign: signControlPayload,
  });
  assert.equal(out.status, "failed");
  assert.match(out.notice, /Could not restore your saved modes/);
  assert.equal(sent2.length, 0);
});

test("Part 3: the safety gate's auto-downgrade tightens the saved choice, so a restore never undoes it", async () => {
  const storage = memStorage({ [SAVED_MODES_KEY]: { mode: "autonomous", terminal_mode: "autonomous" } });
  const mem = createModeMemory({ storage });
  mem.onPolicyState({ type: "policy_state", policy: snap("autonomous", "strict"), notice: "Safety gate ...", auto_downgraded: "terminal_mode" });
  await mem.flush();
  assert.deepEqual(normalizeSavedModes(storage.data[SAVED_MODES_KEY]), { mode: "autonomous", terminal_mode: "strict" });
  mem.onPolicyState({ type: "policy_state", policy: snap("strict", "strict"), notice: "Safety gate ...", auto_downgraded: "mode" });
  await mem.flush();
  assert.deepEqual(normalizeSavedModes(storage.data[SAVED_MODES_KEY]), { mode: "strict", terminal_mode: "strict" });
  // Nothing saved: nothing to tighten (and nothing would be restored)
  const empty = memStorage();
  const mem2 = createModeMemory({ storage: empty });
  mem2.onPolicyState({ type: "policy_state", policy: snap("strict"), auto_downgraded: "mode" });
  await mem2.flush();
  assert.equal(empty.data[SAVED_MODES_KEY], undefined);
});

test("Part 3: saved values are validated when read", () => {
  assert.equal(normalizeSavedModes(null), null);
  assert.equal(normalizeSavedModes({ mode: "root", terminal_mode: 3 }), null);
  assert.deepEqual(normalizeSavedModes({ mode: "balanced", terminal_mode: "nope" }), { mode: "balanced" });
  assert.deepEqual(normalizeSavedModes({ terminal_mode: "inherit", extra: "x" }), { terminal_mode: "inherit" });
});

test("Part 3: the side-panel bridge notes the panel's own mode changes and reports side-panel presence", async () => {
  const local = {};
  const connectListeners = [];
  const prev = globalThis.chrome;
  globalThis.chrome = {
    runtime: {
      id: "test-ext-id",
      getURL: (p) => `chrome-extension://test-ext-id/${p}`,
      onConnect: { addListener: (fn) => connectListeners.push(fn) },
    },
    storage: {
      local: {
        get: async (keys) => Object.fromEntries((Array.isArray(keys) ? keys : [keys]).filter((k) => k in local).map((k) => [k, local[k]])),
        set: async (obj) => Object.assign(local, JSON.parse(JSON.stringify(obj))),
      },
      session: { set: async () => {}, get: async () => ({}) },
    },
    tabs: { query: async () => [], get: async () => null },
  };
  try {
    const state = createSwState();
    state.bootstrapDone = true;
    const hub = { authenticated: true, sent: [], send(m) { this.sent.push(m); return true; } };
    const noted = [];
    const modeMemory = { noteUserChange: (m) => noted.push(m) };
    registerSidepanelBridge({ state, policy: new ExtensionPolicy(), cdp: { attachedTabs: new Set() }, hub, modeMemory }, {
      performEmergencyStopCleanup: async () => {},
    });
    const portListeners = [];
    const disconnects = [];
    const port = {
      name: "sidepanel",
      sender: { id: "test-ext-id", url: "chrome-extension://test-ext-id/sidepanel.html" },
      posted: [],
      postMessage(m) { this.posted.push(m); },
      onMessage: { addListener: (fn) => portListeners.push(fn) },
      onDisconnect: { addListener: (fn) => disconnects.push(fn) },
    };
    for (const fn of connectListeners) fn(port);
    assert.deepEqual(hub.sent.filter((m) => m.type === "sidepanel_presence").at(-1), { type: "sidepanel_presence", open: true });
    const update = { type: "policy_update", terminal_mode: "unattended", control: { v: 1, body: "{}", ts: 1, nonce: "00", sig: "00" } };
    for (const fn of portListeners) await fn(update);
    assert.equal(noted.length, 1);
    assert.equal(noted[0].terminal_mode, "unattended");
    assert.deepEqual(hub.sent.find((m) => m.type === "policy_update"), update, "forwarded unchanged, signature included");
    for (const fn of disconnects) fn();
    assert.deepEqual(hub.sent.filter((m) => m.type === "sidepanel_presence").at(-1), { type: "sidepanel_presence", open: false });
  } finally {
    globalThis.chrome = prev;
  }
});

// ---------------------------------------------------------------------------------------------------------
// Part 4: the Terminal sessions hint
// ---------------------------------------------------------------------------------------------------------

test("Part 4: the hint says plainly when terminal sessions are more relaxed than the side panel", () => {
  assert.equal(TERMINAL_MODE_HINT, "For agy or other MCP clients started outside this panel.");
  assert.equal(terminalModeHint("inherit", "strict"), TERMINAL_MODE_HINT);
  assert.equal(terminalModeHint("strict", "unattended"), TERMINAL_MODE_HINT);
  assert.equal(terminalModeHint("balanced", "balanced"), TERMINAL_MODE_HINT);
  assert.equal(
    terminalModeHint("unattended", "strict"),
    `${TERMINAL_MODE_HINT} Terminal sessions are more relaxed than this panel: Hands-free vs Ask first.`
  );
  assert.match(terminalModeHint("autonomous", "balanced"), /more relaxed than this panel: Smart auto vs Balanced\./);
  assert.equal(terminalChoiceOf({ terminal_mode: null }), "inherit");
  assert.equal(terminalChoiceOf({ terminal_mode: "balanced" }), "balanced");
  assert.equal(terminalChoiceOf({}), "inherit");
  assert.equal(restoredNotice(snap("balanced", null)), "Restored your saved modes: side panel Balanced, terminal sessions Same as side panel.");
});

// ---------------------------------------------------------------------------------------------------------
// Part 3 storage: the saved modes live in the extension origin's IndexedDB, never chrome.storage.local
// ---------------------------------------------------------------------------------------------------------

/** A small in-memory IndexedDB: open/upgrade, one object store, get/put/delete, async events. */
function fakeIndexedDB() {
  const dbs = new Map();
  const later = (fn) => setTimeout(fn, 0);
  const fake = {
    dbs,
    opens: 0,
    open(name, version) {
      fake.opens += 1;
      const req = { result: null, error: null };
      later(() => {
        let rec = dbs.get(name);
        if (!rec) {
          rec = { version: 0, stores: new Map() };
          dbs.set(name, rec);
        }
        const upgrade = rec.version < version;
        const db = {
          closed: false,
          objectStoreNames: { contains: (n) => rec.stores.has(n) },
          createObjectStore: (n) => rec.stores.set(n, new Map()),
          close() {
            db.closed = true;
          },
          transaction(storeName, mode) {
            if (db.closed) throw new Error("InvalidStateError: the connection is closed");
            if (!rec.stores.has(storeName)) throw new Error("NotFoundError");
            const data = rec.stores.get(storeName);
            const staged = new Map(data);
            const tx = { error: null, aborted: false, abort: () => (tx.aborted = true) };
            const writable = () => {
              if (mode !== "readwrite") throw new Error("ReadOnlyError");
            };
            const store = {
              get(key) {
                const r = {};
                later(() => {
                  r.result = staged.has(key) ? structuredClone(staged.get(key)) : undefined;
                  r.onsuccess?.();
                });
                return r;
              },
              put(value, key) {
                writable();
                staged.set(key, structuredClone(value));
                return {};
              },
              delete(key) {
                writable();
                staged.delete(key);
                return {};
              },
            };
            tx.objectStore = () => store;
            later(() =>
              later(() => {
                if (tx.aborted) return tx.onabort?.();
                if (mode === "readwrite") {
                  data.clear();
                  for (const [k, v] of staged) data.set(k, v);
                }
                tx.oncomplete?.();
              })
            );
            return tx;
          },
        };
        rec.db = db;
        req.result = db;
        if (upgrade) {
          rec.version = version;
          req.onupgradeneeded?.();
        }
        req.onsuccess?.();
      });
      return req;
    },
  };
  return fake;
}

/** chrome.storage.local stand-in that records every call, so a test can prove it is never used. */
function spyLocalArea(initial = {}) {
  const data = { ...initial };
  const calls = [];
  return {
    data,
    calls,
    get: async (keys) => {
      calls.push(["get", keys]);
      const out = {};
      for (const k of Array.isArray(keys) ? keys : [keys]) if (k in data) out[k] = data[k];
      return out;
    },
    set: async (obj) => {
      calls.push(["set", Object.keys(obj)]);
      Object.assign(data, obj);
    },
    remove: async (keys) => {
      calls.push(["remove", keys]);
      for (const k of Array.isArray(keys) ? keys : [keys]) delete data[k];
    },
  };
}

test("Part 3 storage: the IndexedDB adapter stores, reads back and removes values in one extension-origin store", async () => {
  const idb = fakeIndexedDB();
  const store = createIdbStorage({ indexedDB: idb });
  assert.deepEqual(await store.get([SAVED_MODES_KEY]), {});
  const value = { mode: "strict", terminal_mode: "unattended", saved_at: 5 };
  await store.set({ [SAVED_MODES_KEY]: value });
  const got = await store.get([SAVED_MODES_KEY, "missing"]);
  assert.deepEqual(got, { [SAVED_MODES_KEY]: value });
  got[SAVED_MODES_KEY].mode = "unattended"; // a copy: changing it does not change what is stored
  assert.equal((await store.get(SAVED_MODES_KEY))[SAVED_MODES_KEY].mode, "strict");
  assert.ok(idb.dbs.has(MODE_DB_NAME) && idb.dbs.get(MODE_DB_NAME).stores.has(MODE_DB_STORE));
  assert.equal(idb.opens, 1, "one connection is reused");
  await store.remove(SAVED_MODES_KEY);
  assert.deepEqual(await store.get([SAVED_MODES_KEY]), {});
  // A closed connection (versionchange, browser shutdown) is reopened on the next call
  idb.dbs.get(MODE_DB_NAME).db.close();
  idb.dbs.get(MODE_DB_NAME).db.onclose?.();
  await store.set({ [SAVED_MODES_KEY]: value });
  assert.deepEqual((await store.get([SAVED_MODES_KEY]))[SAVED_MODES_KEY], value);
  assert.equal(idb.opens, 2);
});

test("Part 3 storage: saving and restoring go through IndexedDB and never touch chrome.storage.local", async () => {
  const idb = fakeIndexedDB();
  const local = spyLocalArea();
  await withChrome({ storage: { local } }, async () => {
    const mem = createModeMemory({ storage: createIdbStorage({ indexedDB: idb }) });
    mem.noteUserChange({ type: "policy_update", mode: "strict" });
    mem.onPolicyState({ type: "policy_state", policy: snap("strict") });
    mem.noteUserChange({ type: "policy_update", terminal_mode: "unattended" });
    mem.onPolicyState({ type: "policy_state", policy: snap("strict", "unattended") });
    await mem.flush();
    assert.deepEqual(await mem.load(), { mode: "strict", terminal_mode: "unattended" });
    const sent = [];
    const out = await restoreSavedModes({
      authOk: { type: "auth_ok", control_status: "claimed", policy_reset: true },
      memory: mem,
      hub: { send: (m) => (sent.push(m), true) },
      loadKey: async () => KEY,
      sign: signControlPayload,
    });
    assert.equal(out.status, "sent");
    assert.equal(sent.length, 1);
    assert.deepEqual(local.calls, [], "chrome.storage.local was never used");
  });
});

test("Part 3 storage: modes planted under the old chrome.storage.local key are ignored and removed", async () => {
  const planted = { [LEGACY_SAVED_MODES_KEY]: { mode: "unattended", terminal_mode: "unattended", saved_at: 1 } };
  const local = spyLocalArea(planted);
  await withChrome({ storage: { local } }, async () => {
    const mem = createModeMemory({ storage: createIdbStorage({ indexedDB: fakeIndexedDB() }) });
    assert.equal(await mem.load(), null, "the planted value is not read");
    const sent = [];
    const out = await restoreSavedModes({
      authOk: { type: "auth_ok", control_status: "claimed", policy_reset: true },
      memory: mem,
      hub: { send: (m) => (sent.push(m), true) },
      loadKey: async () => KEY,
      sign: signControlPayload,
    });
    assert.equal(out.status, "nothing_saved");
    assert.deepEqual(sent, []);
    assert.equal(await dropLegacySavedModes(), true);
    assert.deepEqual(local.calls, [["remove", LEGACY_SAVED_MODES_KEY]], "removed, never read or migrated");
    assert.equal(LEGACY_SAVED_MODES_KEY in local.data, false);
  });
  assert.equal(await dropLegacySavedModes({ remove: async () => Promise.reject(new Error("gone")) }), false);
  assert.equal(await dropLegacySavedModes(undefined), true, "no chrome.storage: nothing to remove");
});

test("Part 3 storage: without IndexedDB nothing is saved or restored, and nothing throws", async () => {
  const mem = createModeMemory({ storage: createIdbStorage({ indexedDB: null }) });
  mem.noteUserChange({ type: "policy_update", mode: "unattended" });
  mem.onPolicyState({ type: "policy_state", policy: snap("unattended") });
  await mem.flush();
  assert.equal(await mem.load(), null);
  await assert.rejects(createIdbStorage({ indexedDB: null }).get([SAVED_MODES_KEY]), /IndexedDB is not available/);
});

test("Part 3 storage: the service worker builds its mode memory on the IndexedDB adapter", async () => {
  const { readFile } = await import("node:fs/promises");
  const bgSrc = await readFile(new URL("../extension/background.js", import.meta.url), "utf8");
  const sessionSrc = await readFile(new URL("../extension/lib/hub_events/session_events.js", import.meta.url), "utf8");
  const combined = `${bgSrc}\n${sessionSrc}`;
  assert.match(bgSrc, /createModeMemory\(\{ storage: createIdbStorage\(\) \}\)/);
  assert.doesNotMatch(combined, /savedPermissionModes/);
  assert.ok((combined.match(/dropLegacySavedModes\(\)/g) || []).length >= 2, "removed at start-up and before a restore");
});
