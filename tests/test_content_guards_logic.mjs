// Content-guard regression tests (M2, M3, M5, T7, E3) for pure extension logic.
// Browser behaviour is covered by tests/test_live_content_guards.py (live_chrome).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

import {
  agySecretField,
  agySecretHint,
  agyVisClipHidesAll,
  agyVisColor,
  agyVisIsSvg,
  agyVisOwnOpacity,
} from "../extension/dist/snapshot_compat.js";
import { ExtensionPolicy } from "../extension/lib/policy.js";
import { readRefValueInPage } from "../extension/lib/snapshot.js";
import {
  AX_TREE_UNCHECKED_NOTICE,
  executeTool,
  inspectFocusedFieldForTyping,
  redactSecretValuesInAxTree,
} from "../extension/lib/tool_executor.js";

const SNAPSHOT_SRC = readFileSync(new URL("../extension/lib/snapshot.js", import.meta.url), "utf8");
const RECORDER_SRC = readFileSync(new URL("../extension/lib/workflow_recorder.js", import.meta.url), "utf8");
const REPLAYER_SRC = readFileSync(new URL("../extension/lib/workflow_replayer.js", import.meta.url), "utf8");
const VISIBILITY_TS = readFileSync(new URL("../extension/src/content/visibility.ts", import.meta.url), "utf8");
const SECRET_FIELD_TS = readFileSync(new URL("../extension/src/content/secret_field.ts", import.meta.url), "utf8");
const DOM_SNAPSHOT_TS = readFileSync(new URL("../extension/src/content/dom_snapshot.ts", import.meta.url), "utf8");
const FORM_ACTIONS_TS = readFileSync(new URL("../extension/src/content/form_actions.ts", import.meta.url), "utf8");
const PAGE_OPS_TS = readFileSync(new URL("../extension/src/content/page_ops.ts", import.meta.url), "utf8");
const TEXT_EXTRACT_TS = readFileSync(new URL("../extension/src/content/text_extract.ts", import.meta.url), "utf8");

function functionSource(src, name) {
  const start = src.indexOf(`export function ${name}(`);
  assert.ok(start >= 0, `missing ${name}`);
  const next = src.indexOf("\nexport function ", start + 10);
  return src.slice(start, next < 0 ? src.length : next);
}

function blocks(fnSrc, tag) {
  const re = new RegExp(`// ==== agy:${tag}:begin ====[\\s\\S]*?// ==== agy:${tag}:end ====`, "g");
  return fnSrc.match(re) || [];
}

// Evaluate one embedded block in a sandbox and hand back the functions it defines.
function loadBlock(src, names, sandbox = {}) {
  const ctx = vm.createContext({ Symbol, WeakSet, WeakMap, Map, Set, Math, Number, String, Array, parseFloat, ...sandbox });
  vm.runInContext(`${src}\n;globalThis.__out = { ${names.join(", ")} };`, ctx);
  return ctx.__out;
}

test("M2: visibility rules live in one canonical TS module (zero duplicate blocks in snapshot.js)", () => {
  assert.ok(SNAPSHOT_SRC.split("\n").length <= 80, "snapshot.js must be a thin <= 80 line facade");
  assert.equal(blocks(SNAPSHOT_SRC, "visibility").length, 0, "snapshot.js must have zero duplicate visibility blocks");
  const allContentTs = [VISIBILITY_TS, DOM_SNAPSHOT_TS, TEXT_EXTRACT_TS, FORM_ACTIONS_TS, PAGE_OPS_TS].join("\n");
  // The old private copies (the source of the drift between read_page and get_page_text) are gone.
  for (const old of ["function parseRgba(", "function hasLowContrast(", "function getEffectiveBgRgb(", "function getAccessibleName("]) {
    assert.equal(allContentTs.includes(old), false, `${old} still exists`);
  }
  // No code compares tagName with an uppercase "SVG" (tagName of SVG elements is lowercase).
  assert.equal(/["']SVG["']/.test(allContentTs), false);
  // The ref check and read_page share canonical agyVisName.
  assert.match(FORM_ACTIONS_TS, /const named = agyVisName\(el\);/);
  assert.match(DOM_SNAPSHOT_TS, /const named = agyVisName\(node\);/);
});

test("M3/E3: zero duplicate secret-field blocks in snapshot.js; workflow recorder & replayer stay synced with secret_field.ts", () => {
  assert.equal(blocks(SNAPSHOT_SRC, "secret-field").length, 0, "snapshot.js must have zero duplicate secret-field blocks");
  const recBlocks = blocks(functionSource(RECORDER_SRC, "installWorkflowRecorderInPage"), "secret-field");
  const repBlocks = blocks(REPLAYER_SRC, "secret-field");
  assert.equal(recBlocks.length, 1, "installWorkflowRecorderInPage must embed the secret-field block once");
  assert.ok(repBlocks.length >= 2, "workflow_replayer.js must embed the secret-field block");
  for (const b of repBlocks) {
    assert.equal(b, recBlocks[0], "workflow_replayer.js secret-field block must match workflow_recorder.js byte-for-byte");
  }
  assert.match(SECRET_FIELD_TS, /export function agySecretField\(/);
  assert.match(SECRET_FIELD_TS, /export function agySecretHint\(/);
  // No private sensitivity lists are left next to it.
  assert.equal(RECORDER_SRC.includes("SENSITIVE_AUTOCOMPLETE"), false);
  assert.equal(SNAPSHOT_SRC.includes("SENSITIVE_AC_TOKENS"), false);
});

function fakeInput(attrs = {}, extra = {}) {
  return {
    nodeType: 1,
    tagName: extra.tagName || "INPUT",
    type: (attrs.type || "text").toLowerCase(),
    id: attrs.id || "",
    labels: (extra.labels || []).map((t) => ({ textContent: t })),
    isContentEditable: false,
    ownerDocument: {
      defaultView: { getComputedStyle: () => ({ webkitTextSecurity: extra.textSecurity || "none", getPropertyValue: () => "" }) },
      getElementById: () => null,
    },
    getRootNode() {
      return this.ownerDocument;
    },
    getAttribute: (k) => (k === "id" ? attrs.id || null : attrs[k] ?? null),
    ...extra.props,
  };
}

const RECORDER_SECRET_BLOCK = blocks(functionSource(RECORDER_SRC, "installWorkflowRecorderInPage"), "secret-field")[0];

test("E3/M3: canonical TS secret_field.ts and workflow_recorder.js catch card, CVV, OTP and password fields by name, label, CSS and type", () => {
  const recorderImpl = loadBlock(RECORDER_SECRET_BLOCK, ["agySecretField", "agySecretHint"]);
  for (const [label, impl] of [
    ["secret_field.ts", { agySecretField, agySecretHint }],
    ["workflow_recorder.js", recorderImpl],
  ]) {
    const checkField = impl.agySecretField;
    const checkHint = impl.agySecretHint;
    // The six recorder fields from the verification (word-boundary regex missed all of them)
    for (const name of ["billingCardNumber", "cardnumber", "card_number", "cvv2", "otpcode", "userpassword"]) {
      const r = checkField(fakeInput({ type: "text", name }));
      assert.equal(r.secret, true, `${label}: ${name} must be secret`);
      assert.equal(r.strong, false, `${label}: ${name} is a name hint only (typing is not blocked)`);
    }
    // Names the old recorder regex already caught stay caught
    for (const name of ["userPassword", "card_num", "cvv", "credit_card", "smsOtp", "otp_code", "pin"]) {
      assert.equal(checkField(fakeInput({ name })).secret, true, `${label}: ${name}`);
    }
    // M3 fixture: autocomplete="off" card/CVV/OTP named fields, and labels
    for (const attrs of [
      { name: "cardnumber", autocomplete: "off" },
      { name: "cvv", autocomplete: "off" },
      { name: "otp", autocomplete: "off" },
    ]) {
      assert.equal(checkField(fakeInput(attrs)).secret, true, `${label}: ${JSON.stringify(attrs)}`);
    }
    assert.equal(checkField(fakeInput({ id: "f7" }, { labels: ["Credit Card Number"] })).secret, true);
    assert.equal(checkField(fakeInput({ id: "f8" }, { labels: ["One-Time Passcode"] })).secret, true);
    // Strong signals: type=password, -webkit-text-security, credential/payment autocomplete
    assert.deepEqual(
      [
        checkField(fakeInput({ type: "password" })).strong,
        checkField(fakeInput({ type: "text" }, { textSecurity: "disc" })).strong,
        checkField(fakeInput({ autocomplete: "one-time-code" })).strong,
        checkField(fakeInput({ autocomplete: "section-pay billing cc-number" })).strong,
        checkField(fakeInput({ autocomplete: "current-password" })).strong,
      ],
      [true, true, true, true, true]
    );
    // A show-password toggle (type=password -> text) keeps the field secret once it was seen
    const toggled = fakeInput({ type: "password", name: "field1" });
    assert.equal(checkField(toggled).strong, true);
    toggled.getAttribute = (k) => (k === "type" ? "text" : k === "name" ? "field1" : null);
    toggled.type = "text";
    const after = checkField(toggled);
    assert.equal(after.strong, true);
    assert.match(after.reason, /show-password toggle/);
    // Plain fields stay plain (no "pin" inside "shipping", no "otp" inside "footprint")
    for (const attrs of [
      { name: "shippingCity" },
      { name: "q", type: "search" },
      { name: "email" },
      { name: "footprint" },
      { name: "description" },
      { name: "opinion" },
      { name: "secretary" },
    ]) {
      assert.equal(checkField(fakeInput(attrs)).secret, false, `${label}: ${JSON.stringify(attrs)}`);
    }
    assert.equal(checkHint("Gift card number"), true);
    assert.equal(checkHint("Spinner speed"), false);
  }
});

test("M3: readRefValueInPage returns only the length of a secret field, never its value", () => {
  const prevMap = globalThis.__agyRefMap;
  const prevWin = globalThis.window;
  globalThis.window = { getComputedStyle: () => ({ webkitTextSecurity: "none" }) };
  const fields = {
    ref_1: fakeInput({ name: "cardnumber", autocomplete: "off" }, { props: { value: "4242-4242-4242-9876", isConnected: true } }),
    ref_2: fakeInput({ type: "text" }, { textSecurity: "disc", props: { value: "CssMaskedSecret991", isConnected: true } }),
    ref_3: fakeInput({ autocomplete: "one-time-code" }, { props: { value: "AC_OTP_884422", isConnected: true } }),
    ref_4: fakeInput({ name: "city" }, { props: { value: "Springfield", isConnected: true } }),
  };
  globalThis.__agyRefMap = new Map(Object.entries(fields).map(([k, el]) => [k, { weakRef: { deref: () => el } }]));
  try {
    for (const k of ["ref_1", "ref_2", "ref_3"]) {
      const r = readRefValueInPage(k);
      assert.equal(r.sensitive, true, k);
      assert.equal("value" in r || "preview" in r, false, `${k} leaked ${JSON.stringify(r)}`);
      assert.equal(r.length, fields[k].value.length);
    }
    assert.equal(readRefValueInPage("ref_4").value, "Springfield");
  } finally {
    globalThis.__agyRefMap = prevMap;
    globalThis.window = prevWin;
  }
});

test("M2: clip-path inset() that covers the box, oklch/lab alpha and SVG detection", () => {
  const box = { offsetWidth: 200, offsetHeight: 40 };
  const rect = { width: 200, height: 40 };
  const hides = (clipPath, clip = "auto") => agyVisClipHidesAll(box, { clipPath, clip }, rect);
  // Chrome computes inset(0 0 100% 0) as "inset(0px 0px 100%)": the old regex missed it
  assert.equal(hides("inset(0px 0px 100%)"), true);
  assert.equal(hides("inset(0px 100% 0px 0px)"), true);
  assert.equal(hides("inset(20px 0px 20px)"), true);
  assert.equal(hides("inset(50%)"), true);
  assert.equal(hides("circle(0px at 50% 50%)"), true);
  assert.equal(hides("inset(0px 0px 10%)"), false);
  assert.equal(hides("inset(5px round 4px)"), false);
  assert.equal(hides("none"), false);
  assert.equal(hides("none", "rect(0px, 0px, 0px, 0px)"), true);
  // Colours the canvas cannot parse here (no canvas in Node) still honour an explicit zero alpha
  assert.deepEqual(Array.from(agyVisColor("rgba(0, 0, 0, 0)")), [0, 0, 0, 0]);
  assert.equal(agyVisColor("oklch(0 0 0 / 0)")[3], 0);
  assert.equal(agyVisColor("lab(0 0 0 / 0%)")[3], 0);
  assert.equal(agyVisColor("oklch(1 0 0)"), null);
  // filter: opacity() multiplies with opacity
  assert.equal(agyVisOwnOpacity({ opacity: "0.5", filter: "opacity(0.2)" }).toFixed(2), "0.10");
  assert.equal(agyVisOwnOpacity({ opacity: "1", filter: "blur(1px) opacity(0%)" }), 0);
  assert.equal(agyVisIsSvg({ nodeType: 1, tagName: "svg", namespaceURI: "http://www.w3.org/2000/svg" }), true);
  assert.equal(agyVisIsSvg({ nodeType: 1, tagName: "text", namespaceURI: "http://www.w3.org/2000/svg" }), true);
  assert.equal(agyVisIsSvg({ nodeType: 1, tagName: "DIV", namespaceURI: "http://www.w3.org/1999/xhtml" }), false);
});

function typingHarness({ frames, mode = "balanced" }) {
  // frames: { top: result | Error, all: [{ frameId, result }] | Error } (all = the allFrames run)
  const calls = { scripts: [], inserted: [], keys: [] };
  const tab = { id: 5, url: "https://shop.example.com/checkout", windowId: 1, status: "complete", active: true, title: "" };
  const chromeMock = {
    tabs: { get: async () => ({ ...tab }), query: async () => [{ ...tab }], update: async () => ({ ...tab }) },
    windows: { update: async () => ({}) },
    scripting: {
      executeScript: async ({ target, func }) => {
        const where = target.allFrames ? "all" : "top";
        calls.scripts.push({ name: func.name, where });
        if (func.name === "isActiveElementSensitiveInPage") {
          const r = frames[where];
          if (r instanceof Error) throw r;
          return where === "all" ? r || [] : [{ frameId: 0, result: r }];
        }
        if (func.name === "describeActionTargetsInPage") {
          return [{ result: { ok: true, targets: [{ ref: "focused", tag: "iframe", name: "", binding_hash: "00112233aabbccdd" }] } }];
        }
        return [{ result: null }];
      },
    },
  };
  const cdp = {
    ensureAttached: async () => false,
    getPendingDialog: () => null,
    dispatchInsertText: async (_t, text) => {
      calls.inserted.push(text);
      return { dialogOpened: false };
    },
    dispatchKey: async (_t, key) => {
      calls.keys.push(key);
      return { dialogOpened: false };
    },
    waitForActionSettle: async () => {},
  };
  const state = {
    showAgentOverlay: false,
    autoGroupTabs: false,
    activeTurnRunning: false,
    activeTurnTabId: null,
    agentCreatedTabs: new Set(),
    overlayTabs: new Set(),
  };
  return { calls, chromeMock, cdp, ctx: { state, cdp, policy: new ExtensionPolicy({ mode }), hub: { send: () => {} } } };
}

async function withChrome(mock, fn) {
  const prev = globalThis.chrome;
  globalThis.chrome = mock;
  try {
    return await fn();
  } finally {
    globalThis.chrome = prev;
  }
}

const CROSS = { isSensitive: false, inspected: false, focused: true, reason: "the focused field is inside a cross-origin frame" };

test("M5: the typing guard checks the focused cross-origin frame and blocks its password field", async () => {
  const h = typingHarness({
    frames: {
      top: CROSS,
      all: [
        { frameId: 0, result: CROSS },
        // an unfocused frame with a plain field does not count
        { frameId: 4, result: { isSensitive: false, inspected: true, focused: false } },
        { frameId: 7, result: { isSensitive: true, inspected: true, focused: true, reason: "Active element is <input type='password'>" } },
      ],
    },
  });
  await withChrome(h.chromeMock, async () => {
    const check = await inspectFocusedFieldForTyping(h.cdp, 5);
    assert.equal(check.isSensitive, true);
    assert.deepEqual(h.calls.scripts.map((s) => s.where), ["top", "all"]);
    await assert.rejects(
      executeTool(h.ctx, "browser_type_text", { text: "CrossOriginSecret123!" }),
      /Blocked automated typing: Active element is <input type='password'>/
    );
    await assert.rejects(executeTool(h.ctx, "browser_press_key", { key: "Z" }), /Blocked automated keystrokes/);
    // Even an approved call never types into an inspected password field
    await assert.rejects(
      executeTool(h.ctx, "browser_type_text", { text: "x", _expected_binding_hash: "00112233aabbccdd" }, { approvedByUser: true }),
      /Blocked automated typing/
    );
    assert.deepEqual(h.calls.inserted, []);
    assert.deepEqual(h.calls.keys, []);
  });
});

test("M5: a plain field in a focused cross-origin frame types normally; same-origin focus needs no frame scan", async () => {
  const h = typingHarness({
    frames: {
      top: CROSS,
      all: [
        { frameId: 0, result: CROSS },
        { frameId: 3, result: CROSS }, // a nested cross-origin parent on the focus path
        { frameId: 9, result: { isSensitive: false, inspected: true, focused: true } },
      ],
    },
  });
  await withChrome(h.chromeMock, async () => {
    const out = await executeTool(h.ctx, "browser_type_text", { text: "blue shoes" });
    assert.equal(out.needsApproval, undefined);
    assert.deepEqual(h.calls.inserted, ["blue shoes"]);
  });
  const plain = typingHarness({ frames: { top: { isSensitive: false, inspected: true, focused: true } } });
  await withChrome(plain.chromeMock, async () => {
    await executeTool(plain.ctx, "browser_type_text", { text: "hello" });
    assert.deepEqual(plain.calls.inserted, ["hello"]);
    assert.deepEqual(plain.calls.scripts.filter((s) => s.name === "isActiveElementSensitiveInPage").map((s) => s.where), ["top"]);
  });
});

test("M5: a field nobody could inspect asks for approval instead of typing (fail closed)", async () => {
  const cases = [
    // the focused frame could not be scripted: only its cross-origin parents answered
    { top: CROSS, all: [{ frameId: 0, result: CROSS }] },
    // the frame that answered is not on the focus path
    { top: CROSS, all: [{ frameId: 0, result: CROSS }, { frameId: 2, result: { isSensitive: false, inspected: true, focused: false } }] },
    { top: CROSS, all: new Error("Cannot access contents of the page") },
    { top: new Error("Frame with ID 0 was removed.") },
    { top: null },
  ];
  for (const frames of cases) {
    const h = typingHarness({ frames });
    await withChrome(h.chromeMock, async () => {
      const out = await executeTool(h.ctx, "browser_type_text", { text: "secret?" });
      assert.equal(out.needsApproval, true, JSON.stringify(frames));
      assert.match(out.error, /could not be checked for a password field/);
      assert.deepEqual(h.calls.inserted, []);
      const key = await executeTool(h.ctx, "browser_press_key", { key: "a" });
      assert.equal(key.needsApproval, true);
      assert.deepEqual(h.calls.keys, []);
      // After the user approves, the text is typed (the user decided)
      const approved = await executeTool(
        h.ctx,
        "browser_type_text",
        { text: "secret?", _expected_binding_hash: "00112233aabbccdd" },
        { approvedByUser: true }
      );
      assert.equal(approved.result.typed_chars, 7);
      assert.deepEqual(h.calls.inserted, ["secret?"]);
    });
  }
  // Non-printable keys (Tab, Enter) are not typing and are not held up
  const h = typingHarness({ frames: { top: null } });
  await withChrome(h.chromeMock, async () => {
    const out = await executeTool(h.ctx, "browser_press_key", { key: "Tab" });
    assert.equal(out.needsApproval, undefined);
    assert.deepEqual(h.calls.keys, ["Tab"]);
  });
});

test("M3: secret values are removed from the CDP accessibility tree (value= and the field's inner StaticText)", () => {
  const ax = [
    '[ax_1] RootWebArea "Checkout"',
    '[ax_4] textbox "OTP With Autocomplete" value="AC_OTP_884422"',
    '[ax_8] textbox "Credit Card Number" value="4242-4242-4242-9876"',
    '[ax_9] textbox "Card CVV" value="739"',
    '[ax_10] textbox "City" value="Springfield"',
    '[ax_11] StaticText "Step 739 of 800"',
    '[ax_28] StaticText "4242-4242-4242-9876"',
    '[ax_31] StaticText "739"',
    '[ax_40] textbox "Private key" value="-----BEGIN KEY-----\\nMIIBVQIBADANBg\\n-----END KEY-----"',
    '[ax_41] StaticText "MIIBVQIBADANBg"',
    '# [cross-origin-iframe session=s1 origin="https://pay.example.net"]',
    '[ax_s1_5] textbox "Card number" value="5500111122223333"',
    '[ax_s1_6] StaticText "5500111122223333"',
    '# [cross-origin-iframe session=s2 origin="https://ads.example.org"]',
    '[ax_s2_3] textbox "Promo" value="UNCHECKED_FRAME_VALUE"',
  ].join("\n");
  const frames = [
    {
      frameId: 0,
      result: {
        ok: true,
        origin: "https://shop.example.com",
        values: ["AC_OTP_884422", "4242-4242-4242-9876", "739", "-----BEGIN KEY-----\nMIIBVQIBADANBg\n-----END KEY-----"],
      },
    },
    { frameId: 3, result: { ok: true, origin: "https://pay.example.net", values: ["5500111122223333"] } },
  ];
  const out = redactSecretValuesInAxTree(ax, frames);
  for (const secret of ["AC_OTP_884422", "4242-4242-4242-9876", '"739"', "MIIBVQIBADANBg", "5500111122223333", "UNCHECKED_FRAME_VALUE"]) {
    assert.equal(out.includes(secret), false, `${secret} leaked:\n${out}`);
  }
  assert.match(out, /\[ax_9\] textbox "Card CVV" value="\[REDACTED_PASSWORD\]"/);
  // Plain values and text that only contains a secret as part of a longer string stay
  assert.match(out, /value="Springfield"/);
  assert.match(out, /StaticText "Step 739 of 800"/);
  // A cross-origin frame that could not be checked is withheld, a checked one is kept (redacted)
  assert.match(out, /origin="https:\/\/ads\.example\.org"\] \(accessibility tree withheld/);
  assert.match(out, /\[ax_s1_5\] textbox "Card number" value="\[REDACTED_PASSWORD\]"/);
  // Without the top frame's answer nothing of the tree is returned
  assert.equal(redactSecretValuesInAxTree(ax, []), AX_TREE_UNCHECKED_NOTICE);
  assert.equal(redactSecretValuesInAxTree(ax, [{ frameId: 0, result: null }]), AX_TREE_UNCHECKED_NOTICE);
});

test("T7: the annotated screenshot only adds refs; it never replaces, clears or renumbers the ref map", () => {
  const somStart = PAGE_OPS_TS.indexOf("export function renderSomOverlay(");
  assert.ok(somStart >= 0, "missing renderSomOverlay in page_ops.ts");
  const som = PAGE_OPS_TS.slice(somStart);
  assert.equal(/\bmap\.(clear|delete)\(/.test(som), false);
  assert.equal(/globalThis\.__agyRefMap\s*=/.test(som), false);
  // New ids continue after the highest existing ref_N, and elements that already have a ref are skipped
  assert.match(som, /seq = Math\.max\(seq, parseInt\(m\[1\], 10\)\)/);
  assert.match(som, /if \(knownEls\.has\(el\)\) continue;/);
  assert.match(som, /const refId = `ref_\$\{seq\}`;/);
});
