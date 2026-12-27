// Regression tests for Track 3: macOS browser automation engine, dark-mode/glass visibility,
// Shadow DOM & iframe accuracy, CDP lifecycle/OOPIF/Retina/SSRF hardening, and overlay concurrency.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

import {
  agyVisBackground,
  agyVisTextPaintVisible,
  resetVisibilityCaches,
} from "../extension/dist/snapshot_compat.js";
import { CdpManager, VIEWPORT_LIMITS } from "../extension/lib/cdp.js";
import { LocalNetworkGuard } from "../extension/lib/local_network_guard.js";
import { updateAgentOverlayInPage } from "../extension/lib/overlay.js";
import { ExtensionPolicy } from "../extension/lib/policy.js";
import {
  applyFormInputInPage,
  ensureRefFocusedInPage,
  extractReadablePageTextInPage,
  measureScrollStateInPage,
  pasteRichTextInPage,
  waitConditionInPage,
} from "../extension/lib/snapshot.js";
import {
  approvalTargetSpecs,
  armClickReceiptInPage,
  callModeFor,
  executeTool,
  isPrintableKeyPress,
  pageStateFingerprintInPage,
} from "../extension/lib/tool_executor.js";

const SNAPSHOT_SRC = readFileSync(new URL("../extension/lib/snapshot.js", import.meta.url), "utf8");
const RECORDER_SRC = readFileSync(new URL("../extension/lib/workflow_recorder.js", import.meta.url), "utf8");
const REPLAYER_SRC = readFileSync(new URL("../extension/lib/workflow_replayer.js", import.meta.url), "utf8");
const OVERLAY_SRC = readFileSync(new URL("../extension/lib/overlay.js", import.meta.url), "utf8");
const PAGE_OPS_TS = readFileSync(new URL("../extension/src/content/page_ops.ts", import.meta.url), "utf8");
const VISIBILITY_TS = readFileSync(new URL("../extension/src/content/visibility.ts", import.meta.url), "utf8");
const FORM_ACTIONS_TS = readFileSync(new URL("../extension/src/content/form_actions.ts", import.meta.url), "utf8");
const BINDING_FACTS_TS = readFileSync(new URL("../extension/src/content/binding_facts.ts", import.meta.url), "utf8");
const DOM_SNAPSHOT_TS = readFileSync(new URL("../extension/src/content/dom_snapshot.ts", import.meta.url), "utf8");
const TEXT_EXTRACT_TS = readFileSync(new URL("../extension/src/content/text_extract.ts", import.meta.url), "utf8");
const SECRET_FIELD_TS = readFileSync(new URL("../extension/src/content/secret_field.ts", import.meta.url), "utf8");

function functionSource(src, name) {
  const start = src.indexOf(`export function ${name}(`);
  assert.ok(start >= 0, `missing export function ${name}`);
  const next = src.indexOf("\nexport function ", start + 10);
  return src.slice(start, next < 0 ? src.length : next);
}

function extractBlocks(src, tag) {
  const re = new RegExp(`// ==== agy:${tag}:begin ====[\\s\\S]*?// ==== agy:${tag}:end ====`, "g");
  return src.match(re) || [];
}

function loadBlock(src, names, sandbox = {}) {
  const ctx = vm.createContext({
    Symbol,
    WeakSet,
    WeakMap,
    Map,
    Set,
    Math,
    Number,
    String,
    Array,
    Boolean,
    parseFloat,
    ...sandbox,
  });
  vm.runInContext(`${src}\n;globalThis.__out = { ${names.join(", ")} };`, ctx);
  return ctx.__out;
}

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

// ---------------------------------------------------------------------------------------------------------
// 1. Embedded block integrity & cross-realm instanceof removal
// ---------------------------------------------------------------------------------------------------------

test("snapshot.js: thin TS-backed facade with zero duplicate blocks; recorder/replayer stay synced; no instanceof HTMLElement", () => {
  assert.ok(SNAPSHOT_SRC.split("\n").length <= 80, "snapshot.js must stay a thin <= 80 line facade");
  assert.equal(extractBlocks(SNAPSHOT_SRC, "visibility").length, 0, "snapshot.js must have 0 duplicate visibility blocks");
  assert.equal(extractBlocks(SNAPSHOT_SRC, "secret-field").length, 0, "snapshot.js must have 0 duplicate secret-field blocks");
  assert.equal(extractBlocks(SNAPSHOT_SRC, "binding-facts").length, 0, "snapshot.js must have 0 duplicate binding-facts blocks");

  const recorderSecrets = extractBlocks(RECORDER_SRC, "secret-field");
  const replayerSecrets = extractBlocks(REPLAYER_SRC, "secret-field");
  assert.equal(recorderSecrets.length, 1);
  assert.ok(replayerSecrets.length >= 2);
  for (const b of replayerSecrets) {
    assert.equal(b, recorderSecrets[0], "workflow_replayer.js secret-field blocks must match workflow_recorder.js byte-for-byte");
  }

  // Cross-realm same-origin iframe elements fail `instanceof HTMLElement`
  for (const [name, src] of [
    ["snapshot.js", SNAPSHOT_SRC],
    ["overlay.js", OVERLAY_SRC],
    ["page_ops.ts", PAGE_OPS_TS],
    ["visibility.ts", VISIBILITY_TS],
    ["form_actions.ts", FORM_ACTIONS_TS],
    ["binding_facts.ts", BINDING_FACTS_TS],
    ["dom_snapshot.ts", DOM_SNAPSHOT_TS],
    ["text_extract.ts", TEXT_EXTRACT_TS],
    ["secret_field.ts", SECRET_FIELD_TS],
  ]) {
    assert.equal(/\binstanceof\s+HTMLElement\b/.test(src), false, `${name} must not use instanceof HTMLElement`);
  }

  // DOM scan caps raised to 4000 with wall-clock deadline in deep scanners;
  // collectSecretRects uses targeted querySelectorAll + shadow walk with wall-clock deadline (no 4000-node truncation)
  for (const [name, src] of [
    ["visibility.ts (queryAllDeep)", VISIBILITY_TS],
    ["page_ops.ts (waitCondition/findAriaOption/renderSomOverlay)", PAGE_OPS_TS],
  ]) {
    assert.match(src, /4000/, `${name} should use raised 4000 element cap`);
    assert.match(src, /deadline/, `${name} should enforce wall-clock deadline`);
  }
  assert.match(BINDING_FACTS_TS, /querySelectorAll/, "binding_facts.ts (collectSecretRects) should use targeted querySelectorAll");
  assert.match(BINDING_FACTS_TS, /deadline/, "binding_facts.ts (collectSecretRects) should enforce wall-clock deadline");
});

// ---------------------------------------------------------------------------------------------------------
// 2. macOS Dark Mode / Gradients / Frosted Glass / Deep Ancestor Visibility + Injection Preservation
// ---------------------------------------------------------------------------------------------------------

function makeVisDom({ colorScheme = "normal", prefersDark = false, bodyBg = "rgba(0, 0, 0, 0)", htmlBg = "rgba(0, 0, 0, 0)" } = {}) {
  const styles = new WeakMap();
  const docEl = { nodeType: 1, tagName: "HTML", parentElement: null };
  const body = { nodeType: 1, tagName: "BODY", parentElement: docEl };
  const win = {
    getComputedStyle: (el) => styles.get(el) || {},
    matchMedia: (q) => ({ matches: q.includes("dark") ? prefersDark : false }),
  };
  const doc = { documentElement: docEl, body, defaultView: win };
  docEl.ownerDocument = doc;
  body.ownerDocument = doc;
  styles.set(docEl, { colorScheme, backgroundColor: htmlBg, backgroundImage: "none", backdropFilter: "none" });
  styles.set(body, { backgroundColor: bodyBg, backgroundImage: "none", backdropFilter: "none" });

  const makeEl = (style, parent = body) => {
    const el = {
      nodeType: 1,
      tagName: "DIV",
      parentElement: parent,
      ownerDocument: doc,
      offsetWidth: 120,
      offsetHeight: 24,
    };
    styles.set(el, {
      display: "block",
      fontSize: "14px",
      textIndent: "0px",
      backgroundColor: "rgba(0, 0, 0, 0)",
      backgroundImage: "none",
      backdropFilter: "none",
      color: "rgb(20, 20, 20)",
      ...style,
    });
    return el;
  };
  return { win, doc, body, docEl, makeEl, styles };
}

test("macOS Dark Mode, gradients, frosted glass, and deep ancestors stay visible while white-on-white injections stay hidden", async () => {
  const rect = { width: 120, height: 24 };

  // 1) Normal light page: white-on-white & low-contrast hidden text prompt injections remain BLOCKED
  {
    const dom = makeVisDom({ colorScheme: "normal", prefersDark: false });
    await withGlobals({ window: dom.win, document: dom.doc }, () => {
      resetVisibilityCaches();
      const whiteSpan = dom.makeEl({ color: "rgb(255, 255, 255)" });
      assert.deepEqual(Array.from(agyVisBackground(whiteSpan)), [255, 255, 255, 1]);
      assert.equal(agyVisTextPaintVisible(whiteSpan, dom.styles.get(whiteSpan), rect), false);

      const lowContrastSpan = dom.makeEl({ color: "rgb(245, 245, 245)" });
      assert.equal(agyVisTextPaintVisible(lowContrastSpan, dom.styles.get(lowContrastSpan), rect), false);
    });
  }

  // 2) macOS Dark Mode: color-scheme: dark with transparent html/body -> dark canvas [18,18,18,1]
  {
    const dom = makeVisDom({ colorScheme: "dark", prefersDark: false });
    await withGlobals({ window: dom.win, document: dom.doc }, () => {
      resetVisibilityCaches();
      const lightText = dom.makeEl({ color: "rgb(245, 245, 245)" });
      assert.deepEqual(Array.from(agyVisBackground(lightText)), [18, 18, 18, 1]);
      assert.equal(agyVisTextPaintVisible(lightText, dom.styles.get(lightText), rect), true);
      // Dark-on-dark hidden injection is still caught!
      const darkOnDark = dom.makeEl({ color: "rgb(20, 20, 20)" });
      assert.equal(agyVisTextPaintVisible(darkOnDark, dom.styles.get(darkOnDark), rect), false);
    });
  }

  // 3) color-scheme: light dark respects prefers-color-scheme: dark
  {
    const darkDom = makeVisDom({ colorScheme: "light dark", prefersDark: true });
    await withGlobals({ window: darkDom.win, document: darkDom.doc }, () => {
      resetVisibilityCaches();
      const elDark = darkDom.makeEl({ color: "rgb(248, 248, 250)" });
      assert.equal(agyVisTextPaintVisible(elDark, darkDom.styles.get(elDark), rect), true);
    });

    const lightDom = makeVisDom({ colorScheme: "light dark", prefersDark: false });
    await withGlobals({ window: lightDom.win, document: lightDom.doc }, () => {
      resetVisibilityCaches();
      const elLight = lightDom.makeEl({ color: "rgb(248, 248, 250)" });
      assert.equal(agyVisTextPaintVisible(elLight, lightDom.styles.get(elLight), rect), false);
    });
  }

  // 4) Gradient hero / frosted glass backdropFilter -> indeterminate (null) -> text stays visible
  {
    const dom = makeVisDom();
    await withGlobals({ window: dom.win, document: dom.doc }, () => {
      resetVisibilityCaches();
      const hero = dom.makeEl({ backgroundImage: "linear-gradient(135deg, #111827, #1e293b)" });
      const heroText = dom.makeEl({ color: "rgb(255, 255, 255)" }, hero);
      assert.equal(agyVisBackground(heroText), null);
      assert.equal(agyVisTextPaintVisible(heroText, dom.styles.get(heroText), rect), true);

      const glass = dom.makeEl({ backdropFilter: "blur(16px)", backgroundColor: "rgba(18, 18, 20, 0.55)" });
      const glassText = dom.makeEl({ color: "rgb(255, 255, 255)" }, glass);
      assert.equal(agyVisBackground(glassText), null);
      assert.equal(agyVisTextPaintVisible(glassText, dom.styles.get(glassText), rect), true);
    });
  }

  // 5) Semi-transparent dark glass rgba(20, 20, 22, 0.8) without backdropFilter composites properly over light root
  {
    const dom = makeVisDom();
    await withGlobals({ window: dom.win, document: dom.doc }, () => {
      resetVisibilityCaches();
      const panel = dom.makeEl({ backgroundColor: "rgba(20, 20, 22, 0.8)" });
      const whiteLabel = dom.makeEl({ color: "rgb(255, 255, 255)" }, panel);
      const bg = agyVisBackground(whiteLabel);
      assert.ok(bg && bg[0] < 80, `expected dark composited bg, got ${JSON.stringify(bg)}`);
      assert.equal(agyVisTextPaintVisible(whiteLabel, dom.styles.get(whiteLabel), rect), true);
    });
  }

  // 6) Deep DOM tree (24 nested transparent wrappers under dark app shell) > old 12-level cap
  {
    const dom = makeVisDom();
    await withGlobals({ window: dom.win, document: dom.doc }, () => {
      resetVisibilityCaches();
      let cur = dom.makeEl({ backgroundColor: "rgb(15, 23, 42)" });
      for (let i = 0; i < 24; i += 1) {
        cur = dom.makeEl({}, cur);
      }
      const leaf = dom.makeEl({ color: "rgb(248, 250, 252)" }, cur);
      assert.deepEqual(Array.from(agyVisBackground(leaf)), [15, 23, 42, 1]);
      assert.equal(agyVisTextPaintVisible(leaf, dom.styles.get(leaf), rect), true);
    });
  }
});

// ---------------------------------------------------------------------------------------------------------
// 3. Snapshot Engine: extractReadablePageTextInPage, waitConditionInPage, ensureRefFocusedInPage,
//    pasteRichTextInPage, applyFormInputInPage, measureScrollStateInPage
// ---------------------------------------------------------------------------------------------------------

test("extractReadablePageTextInPage redacts secret contenteditable/textarea fields and stops early past maxChars + 512", async () => {
  const styles = new WeakMap();
  let visitedAfterLimit = 0;
  const win = {
    innerWidth: 1280,
    innerHeight: 800,
    scrollX: 0,
    scrollY: 0,
    getComputedStyle: (el) => styles.get(el) || {
      display: "block",
      visibility: "visible",
      opacity: "1",
      overflow: "visible",
      overflowX: "visible",
      overflowY: "visible",
      fontSize: "14px",
      color: "rgb(17, 17, 17)",
      backgroundColor: "rgb(255, 255, 255)",
      backgroundImage: "none",
      backdropFilter: "none",
      webkitTextSecurity: "none",
      getPropertyValue: () => "",
    },
  };
  const makeNode = (tag, attrs = {}, extra = {}) => {
    const n = {
      nodeType: 1,
      tagName: tag,
      id: attrs.id || "",
      isContentEditable: Boolean(extra.isContentEditable),
      labels: [],
      childNodes: [],
      offsetWidth: 200,
      offsetHeight: 30,
      getAttribute: (k) => (k === "id" ? attrs.id || null : attrs[k] ?? null),
      getBoundingClientRect: () => ({ left: 10, top: 10, right: 210, bottom: 40, width: 200, height: 30 }),
      closest: () => null,
      ...extra,
    };
    if (extra.style) styles.set(n, { ...win.getComputedStyle({}), ...extra.style });
    return n;
  };
  const makeText = (val, parent) => ({
    nodeType: 3,
    textContent: val,
    parentElement: parent,
    ownerDocument: null,
  });

  const body = makeNode("BODY");
  const docEl = makeNode("HTML");
  const doc = {
    documentElement: docEl,
    scrollingElement: docEl,
    body,
    title: "Test",
    defaultView: win,
    querySelector: () => null,
    querySelectorAll: () => [],
    getElementById: () => null,
    createRange: () => ({
      selectNodeContents: () => {},
      getBoundingClientRect: () => ({ left: 10, top: 10, right: 120, bottom: 30, width: 110, height: 20 }),
    }),
  };
  win.document = doc;
  docEl.ownerDocument = doc;
  body.ownerDocument = doc;
  body.parentElement = docEl;

  const attach = (parent, child) => {
    child.ownerDocument = doc;
    child.parentElement = parent;
    if (child.nodeType === 1) child.getRootNode = () => doc;
    parent.childNodes.push(child);
    return child;
  };

  // Normal visible paragraph
  const p = attach(body, makeNode("P"));
  attach(p, makeText("Public paragraph content", p));

  // Secret contenteditable with aria-label="API Token"
  const secretEditable = attach(body, makeNode("DIV", { "aria-label": "API Token" }, { isContentEditable: true }));
  attach(secretEditable, makeText("sk-live-secret-token-9999", secretEditable));

  // Masked CSS span (-webkit-text-security: disc)
  const maskedDiv = attach(body, makeNode("DIV", {}, { style: { webkitTextSecurity: "disc" } }));
  attach(maskedDiv, makeText("MaskedPin4321", maskedDiv));

  // Many large blocks to verify early walk termination past maxChars + 512 (walkLimit >= 1512)
  for (let i = 0; i < 40; i += 1) {
    const block = attach(body, makeNode("P"));
    if (i >= 30) {
      Object.defineProperty(block, "tagName", {
        get() {
          visitedAfterLimit += 1;
          return "P";
        },
      });
    }
    attach(block, makeText(`Chunk ${i}: ` + "x".repeat(120), block));
  }

  await withGlobals({ window: win, document: doc, location: { href: "https://example.com/" } }, () => {
    const resEarly = extractReadablePageTextInPage({ maxChars: 1000, earlyStop: true });
    assert.equal(resEarly.ok, true);
    assert.match(resEarly.text, /Public paragraph content/);
    assert.equal(resEarly.text.includes("sk-live-secret-token-9999"), false, "secret contenteditable leaked!");
    assert.equal(resEarly.text.includes("MaskedPin4321"), false, "CSS-masked secret leaked!");
    assert.equal(resEarly.has_more, true, "earlyStop must preserve has_more=true");
    assert.equal(visitedAfterLimit, 0, "walkText should stop early once walkLimit is reached when earlyStop=true");

    // Default (pagination mode) computes exact total_chars while keeping secrets masked
    const resExact = extractReadablePageTextInPage({ maxChars: 1000 });
    assert.equal(resExact.ok, true);
    assert.equal(resExact.has_more, true);
    assert.equal(resExact.next_offset, 1000);
    assert.ok(resExact.total_chars > 4000, `expected exact total_chars > 4000, got ${resExact.total_chars}`);
    assert.equal(resExact.text.includes("sk-live-secret-token-9999"), false, "secret contenteditable leaked!");
    assert.equal(resExact.text.includes("MaskedPin4321"), false, "CSS-masked secret leaked!");
  });
});

test("waitConditionInPage excludes Shadow DOM <style>/<script> text while matching visible Shadow DOM text", async () => {
  const styleNode = { nodeType: 1, tagName: "STYLE", childNodes: [{ nodeType: 3, textContent: ".done { content: 'OrderCompleteToken'; }" }] };
  const scriptNode = { nodeType: 1, tagName: "SCRIPT", childNodes: [{ nodeType: 3, textContent: "const x = 'HiddenScriptToken';" }] };
  const spanNode = { nodeType: 1, tagName: "SPAN", childNodes: [{ nodeType: 3, textContent: "Visible Shadow Status" }] };
  const sr = {
    textContent: ".done { content: 'OrderCompleteToken'; } const x = 'HiddenScriptToken'; Visible Shadow Status",
    childNodes: [styleNode, scriptNode, spanNode],
    querySelectorAll: () => [],
  };
  const host = { nodeType: 1, tagName: "DIV", shadowRoot: sr };
  const doc = {
    body: { innerText: "" },
    querySelectorAll: () => [host],
  };

  await withGlobals({ document: doc, window: {}, chrome: undefined }, () => {
    assert.equal(waitConditionInPage({ text: "OrderCompleteToken" }).matched, false);
    assert.equal(waitConditionInPage({ text: "HiddenScriptToken" }).matched, false);
    const ok = waitConditionInPage({ text: "Visible Shadow Status" });
    assert.equal(ok.matched, true);
  });
});

test("ensureRefFocusedInPage walks nested Shadow DOM activeElement chain", async () => {
  let focusCalled = 0;
  const innerInput = {
    nodeType: 1,
    tagName: "INPUT",
    isConnected: true,
    isContentEditable: false,
    contains: (n) => n === innerInput,
    focus: () => {
      focusCalled += 1;
    },
  };
  const innerShadow = { activeElement: innerInput };
  const innerHost = { nodeType: 1, tagName: "INNER-BOX", shadowRoot: innerShadow };
  const outerShadow = { activeElement: innerHost };
  const outerHost = { nodeType: 1, tagName: "OUTER-BOX", shadowRoot: outerShadow };
  const doc = { activeElement: outerHost, defaultView: {} };
  innerInput.ownerDocument = doc;

  const refMap = new Map([["ref_9", { weakRef: { deref: () => innerInput } }]]);
  await withGlobals({ __agyRefMap: refMap, document: doc, window: doc.defaultView, chrome: undefined }, () => {
    const res = ensureRefFocusedInPage("ref_9");
    assert.equal(res.ok, true);
    assert.equal(res.focused, true);
    assert.equal(focusCalled, 0, "should recognize shadow-active element without re-focusing");
  });
});

test("pasteRichTextInPage and applyFormInputInPage prevent async React/Lexical double-paste on preventDefault()", async () => {
  class MockDataTransfer {
    constructor() {
      this.data = new Map();
    }
    setData(k, v) {
      this.data.set(k, v);
    }
    getData(k) {
      return this.data.get(k) || "";
    }
  }
  class MockClipboardEvent {
    constructor(type, init = {}) {
      this.type = type;
      this.clipboardData = init.clipboardData;
      this.defaultPrevented = false;
    }
    preventDefault() {
      this.defaultPrevented = true;
    }
  }

  let execCommandCalls = 0;
  const editor = {
    nodeType: 1,
    tagName: "DIV",
    isConnected: true,
    isContentEditable: true,
    innerText: "",
    textContent: "",
    disabled: false,
    closest: (sel) => (sel === "[data-lexical-editor]" ? editor : null),
    hasAttribute: (k) => k === "data-lexical-editor",
    getAttribute: () => null,
    scrollIntoView: () => {},
    focus: () => {},
    dispatchEvent(ev) {
      if (ev.type === "paste") {
        ev.preventDefault();
        const txt = ev.clipboardData.getData("text/plain");
        // Async React 18 / Lexical state commit (fires on next macrotask, NOT synchronously)
        setTimeout(() => {
          editor.innerText += txt;
          editor.textContent = editor.innerText;
        }, 4);
        return false; // defaultPrevented
      }
      return true;
    },
  };
  const win = {
    DataTransfer: MockDataTransfer,
    ClipboardEvent: MockClipboardEvent,
    Event: class MockEv {},
    getComputedStyle: () => ({ webkitTextSecurity: "none", getPropertyValue: () => "" }),
    getSelection: () => null,
  };
  const doc = {
    defaultView: win,
    getElementById: () => null,
    execCommand: () => {
      execCommandCalls += 1;
      return true;
    },
  };
  editor.ownerDocument = doc;
  editor.getRootNode = () => doc;

  const refMap = new Map([["ref_1", { weakRef: { deref: () => editor } }]]);
  await withGlobals({ __agyRefMap: refMap, window: win, document: doc }, async () => {
    const pasteRes = await pasteRichTextInPage("ref_1", "Hello Lexical");
    assert.equal(pasteRes.ok, true);
    assert.equal(pasteRes.editorKind, "lexical");
    assert.equal(pasteRes.ingested, true);
    assert.equal(editor.innerText, "Hello Lexical", "paste should commit once without duplication");

    editor.innerText = "";
    editor.textContent = "";
    const formRes = await applyFormInputInPage([{ ref_id: "ref_1", value: "Updated Async" }]);
    assert.equal(formRes.ok, true);
    assert.equal(execCommandCalls, 0, "applyFormInputInPage must not fall back to execCommand after preventDefault()");
    assert.equal(editor.innerText, "Updated Async", "no double-paste in applyFormInputInPage");
  });
});

test("measureScrollStateInPage accounts for iframe rect + clientLeft/clientTop/padding offsets", async () => {
  const scroller = {
    nodeType: 1,
    tagName: "DIV",
    id: "inner-feed",
    scrollHeight: 2000,
    clientHeight: 300,
    scrollWidth: 400,
    clientWidth: 400,
    scrollTop: 100,
    scrollLeft: 0,
    getBoundingClientRect: () => ({ left: 20, top: 30, width: 300, height: 200 }),
  };
  const childWin = {
    getComputedStyle: () => ({ overflowY: "auto", overflowX: "hidden" }),
  };
  let seenChildPt = null;
  const childDoc = {
    defaultView: childWin,
    documentElement: {},
    body: {},
    elementFromPoint: (x, y) => {
      seenChildPt = [x, y];
      return scroller;
    },
  };
  scroller.ownerDocument = childDoc;

  const iframe = {
    nodeType: 1,
    tagName: "IFRAME",
    clientLeft: 4,
    clientTop: 6,
    contentDocument: childDoc,
    contentWindow: childWin,
    getBoundingClientRect: () => ({ left: 100, top: 50, width: 400, height: 300 }),
  };
  const topWin = {
    innerWidth: 1280,
    innerHeight: 800,
    getComputedStyle: () => ({ borderLeftWidth: "4px", borderTopWidth: "6px", paddingLeft: "10px", paddingTop: "8px" }),
  };
  const topDoc = {
    defaultView: topWin,
    documentElement: {},
    scrollingElement: {},
    body: {},
    elementFromPoint: () => iframe,
  };
  iframe.ownerDocument = topDoc;
  childWin.frameElement = iframe;

  await withGlobals({ window: topWin, document: topDoc, chrome: undefined }, () => {
    const m = measureScrollStateInPage(200, 150, 0, 400);
    // Offset = (100 + 4 + 10 = 114, 50 + 6 + 8 = 64)
    assert.deepEqual(seenChildPt, [86, 86], "iframe hit-test must subtract border+padding");
    // container_point = (114 + 20 + 150 = 284, 64 + 30 + 100 = 194)
    assert.deepEqual(m.container_point, { x: 284, y: 194 });
  });
});

// ---------------------------------------------------------------------------------------------------------
// 4. macOS CDP Keyboard Chords & Password Guard H4
// ---------------------------------------------------------------------------------------------------------

test("CdpManager.dispatchKey maps macOS Meta/Alt editing and navigation chords to Blink commands", async () => {
  const cdp = new CdpManager();
  const sent = [];
  cdp.send = async (_tabId, method, params) => {
    if (method === "Input.dispatchKeyEvent" && (params.type === "rawKeyDown" || params.type === "keyDown")) {
      sent.push({ key: params.key, modifiers: params.modifiers, commands: params.commands || [] });
    }
    return {};
  };

  const cases = [
    ["Meta+Backspace", [], ["deleteToBeginningOfLine"]],
    ["Meta+Delete", [], ["deleteToEndOfLine"]],
    ["Meta+ArrowLeft", [], ["moveToBeginningOfLine"]],
    ["Meta+Shift+ArrowLeft", [], ["moveToBeginningOfLineAndModifySelection"]],
    ["Meta+ArrowRight", [], ["moveToEndOfLine"]],
    ["Meta+Shift+ArrowRight", [], ["moveToEndOfLineAndModifySelection"]],
    ["Meta+ArrowUp", [], ["moveToBeginningOfDocument"]],
    ["Meta+Shift+ArrowUp", [], ["moveToBeginningOfDocumentAndModifySelection"]],
    ["Meta+ArrowDown", [], ["moveToEndOfDocument"]],
    ["Meta+Shift+ArrowDown", [], ["moveToEndOfDocumentAndModifySelection"]],
    ["Alt+Backspace", [], ["deleteWordBackward"]],
    ["Alt+Delete", [], ["deleteWordForward"]],
    ["Alt+ArrowLeft", [], ["moveWordBackward"]],
    ["Alt+Shift+ArrowLeft", [], ["moveWordBackwardAndModifySelection"]],
    ["Alt+ArrowRight", [], ["moveWordForward"]],
    ["Alt+Shift+ArrowRight", [], ["moveWordForwardAndModifySelection"]],
    ["Meta+a", [], ["selectAll"]],
    ["Control+Shift+z", [], ["redo"]],
    ["Control+y", [], ["redo"]],
  ];

  for (const [chord, mods, expectedCommands] of cases) {
    sent.length = 0;
    await cdp.dispatchKey(1, chord, mods);
    assert.equal(sent.length, 1, chord);
    assert.deepEqual(sent[0].commands, expectedCommands, `commands mismatch for ${chord}`);
  }
});

test("H4: isPrintableKeyPress catches Shift+a / Shift+Space and browser_press_key blocks them on password fields", async () => {
  assert.equal(isPrintableKeyPress("Shift+a"), true);
  assert.equal(isPrintableKeyPress("Shift+Z"), true);
  assert.equal(isPrintableKeyPress("Shift+Space"), true);
  assert.equal(isPrintableKeyPress("a", ["Shift"]), true);
  assert.equal(isPrintableKeyPress("Control+a"), false);
  assert.equal(isPrintableKeyPress("Meta+v"), false);
  assert.equal(isPrintableKeyPress("Alt+ArrowLeft"), false);
  assert.equal(isPrintableKeyPress("Tab"), false);
  assert.equal(isPrintableKeyPress("Enter"), false);

  const tab = { id: 4, url: "https://example.com/login", windowId: 1, status: "complete", active: true };
  const dispatched = [];
  const chromeMock = {
    tabs: { get: async () => ({ ...tab }), query: async () => [{ ...tab }], update: async () => ({ ...tab }) },
    windows: { update: async () => ({}) },
    scripting: {
      executeScript: async ({ func }) => {
        if (func.name === "isActiveElementSensitiveInPage") {
          return [{ frameId: 0, result: { isSensitive: true, inspected: true, focused: true, reason: "Active element is <input type='password'>" } }];
        }
        return [{ result: null }];
      },
    },
  };
  const cdp = {
    ensureAttached: async () => false,
    getPendingDialog: () => null,
    dispatchKey: async (_t, k) => {
      dispatched.push(k);
      return { dialogOpened: false };
    },
    waitForActionSettle: async () => {},
  };
  const state = { showAgentOverlay: false, autoGroupTabs: false, activeTurnRunning: false, agentCreatedTabs: new Set(), overlayTabs: new Set() };
  const ctx = { state, policy: new ExtensionPolicy({ mode: "balanced" }), cdp, hub: { send: () => {} } };

  await withGlobals({ chrome: chromeMock }, async () => {
    await assert.rejects(
      executeTool(ctx, "browser_press_key", { key: "Shift+a" }),
      /Blocked automated keystrokes into sensitive field/
    );
    assert.deepEqual(dispatched, []);
  });
});

// ---------------------------------------------------------------------------------------------------------
// 5. H5: armClickReceiptInPage sibling <label for="id"> checkbox/radio forwarding
// ---------------------------------------------------------------------------------------------------------

test("H5: armClickReceiptInPage allows trusted click forwarded from <label for> to sibling control while blocking strays", async () => {
  const winListeners = new Map();
  const messages = [];
  const checkbox = {
    nodeType: 1,
    tagName: "INPUT",
    id: "agree",
    isConnected: true,
    contains: (n) => n === checkbox,
  };
  const siblingOther = {
    nodeType: 1,
    tagName: "BUTTON",
    id: "evil-btn",
    isConnected: true,
  };
  const label = {
    nodeType: 1,
    tagName: "LABEL",
    id: "lbl-agree",
    isConnected: true,
    control: checkbox,
    getAttribute: (k) => (k === "for" ? "agree" : null),
    closest: (sel) => (sel === "label" ? label : null),
    getBoundingClientRect: () => ({ left: 10, top: 10, right: 110, bottom: 40, width: 100, height: 30 }),
    addEventListener: () => {},
    removeEventListener: () => {},
    getRootNode: () => doc,
  };
  const win = {
    addEventListener: (type, fn) => {
      const list = winListeners.get(type) || [];
      list.push(fn);
      winListeners.set(type, list);
    },
    removeEventListener: () => {},
  };
  const doc = {
    defaultView: win,
    getElementById: (id) => (id === "agree" ? checkbox : null),
  };
  label.ownerDocument = doc;
  checkbox.ownerDocument = doc;

  const chromeMock = {
    runtime: {
      sendMessage: (m) => {
        messages.push(m);
        return Promise.resolve();
      },
    },
  };
  const refMap = new Map([["ref_lbl", { weakRef: { deref: () => label }, frameChain: [] }]]);

  await withGlobals({ __agyRefMap: refMap, window: win, document: doc, chrome: chromeMock }, () => {
    const armed = armClickReceiptInPage("ref_lbl", 50, 25, "tok1", { finalType: "click", clickCount: 1 });
    assert.equal(armed.ok, true);

    // 1) Trusted forwarded click on checkbox (label.control) -> reached, NOT blocked!
    let prevented = false;
    let stopped = false;
    const fwdEv = {
      type: "click",
      isTrusted: true,
      target: checkbox,
      composedPath: () => [checkbox],
      preventDefault: () => {
        prevented = true;
      },
      stopImmediatePropagation: () => {
        stopped = true;
      },
    };
    for (const fn of winListeners.get("click") || []) fn(fwdEv);
    assert.equal(prevented, false, "forwarded click to label.control must NOT be prevented");
    assert.equal(stopped, false, "forwarded click to label.control must NOT be stopped");
    assert.equal(messages.some((m) => m.phase === "final" && m.reached === true), true);

    // 2) Unrelated stray element -> MUST be blocked!
    let strayPrevented = false;
    let strayStopped = false;
    const strayEv = {
      type: "mousedown",
      isTrusted: true,
      target: siblingOther,
      composedPath: () => [siblingOther],
      preventDefault: () => {
        strayPrevented = true;
      },
      stopImmediatePropagation: () => {
        strayStopped = true;
      },
    };
    for (const fn of winListeners.get("mousedown") || []) fn(strayEv);
    assert.equal(strayPrevented, true, "stray hit must be prevented");
    assert.equal(strayStopped, true, "stray hit must be stopped");
    assert.equal(messages.some((m) => m.phase === "press" && m.stray === "button#evil-btn" && m.blocked === true), true);

    globalThis[Symbol.for("agy.click_receipt.v1")]?.disarm?.();
  });
});

// ---------------------------------------------------------------------------------------------------------
// 6. CDP Lifecycle (H3, H9), onDetachCallback, OOPIF Network & AXTree (M6), SSRF (H-2), Fail-Closed (M-6),
//    Retina DPR & Screenshot Overhang/Pinch-Zoom
// ---------------------------------------------------------------------------------------------------------

test("CDP H3/H9: attach/detach generation guard, onDetachCallback + DPR cache clear, and reconcileAttachedTargets", async () => {
  let resolveAttach;
  const detachedIds = [];
  const detachListeners = [];
  const targetsList = [
    { attached: true, tabId: 10, extensionId: "ext-1", url: "https://allowed.example/" },
    { attached: true, tabId: 11, extensionId: "ext-1", url: "https://1password.com/vault" },
    { attached: true, tabId: 12, extensionId: "other-ext", url: "https://other.example/" },
  ];

  const chromeMock = {
    runtime: { id: "ext-1" },
    debugger: {
      onEvent: { addListener: () => {} },
      onDetach: { addListener: (fn) => detachListeners.push(fn) },
      attach: async ({ tabId }) => {
        if (tabId === 99) {
          await new Promise((r) => {
            resolveAttach = r;
          });
          return;
        }
        if (tabId === 10) {
          throw new Error("Another debugger is already attached to the tab with id: 10.");
        }
      },
      detach: async ({ tabId }) => {
        detachedIds.push(tabId);
      },
      sendCommand: async ({ tabId }, method) => {
        if (method === "Target.getTargetInfo") {
          if (tabId === 10 || tabId === 11 || tabId === 55) return { targetInfo: { targetId: `t${tabId}` } };
          throw new Error("Not attached");
        }
        return {};
      },
      getTargets: async () => targetsList,
    },
    tabs: {
      onRemoved: { addListener: () => {} },
      get: async (id) => ({
        id,
        url: id === 11 ? "https://1password.com/vault" : "https://allowed.example/",
      }),
    },
  };

  await withGlobals({ chrome: chromeMock }, async () => {
    const policy = new ExtensionPolicy({ mode: "balanced" });
    const cdp = new CdpManager({ policy });

    // H3: concurrent detach while chrome.debugger.attach is pending must NOT poison attachedTabs
    const attachPromise = cdp.ensureAttached(99);
    await new Promise((r) => setTimeout(r, 5));
    await cdp.detach(99);
    resolveAttach();
    await assert.rejects(attachPromise, /detached while attaching/i);
    assert.equal(cdp.attachedTabs.has(99), false);
    assert.ok(detachedIds.includes(99), "leaked attach must be detached immediately");

    // onDetachCallback & _shotDprHints cleanup
    const cbEvents = [];
    cdp.onDetachCallback = (tabId, reason) => cbEvents.push([tabId, reason]);
    cdp.attachedTabs.add(77);
    cdp._rememberScreenshotDpr(77, 1, 2);
    assert.equal(cdp._shotDprHints.has(77), true);
    for (const fn of detachListeners) fn({ tabId: 77 }, "canceled_by_user");
    assert.deepEqual(cbEvents, [[77, "canceled_by_user"]]);
    assert.equal(cdp._shotDprHints.has(77), false);

    // H9: reconcileAttachedTargets adopts owned allowed tab 10, detaches denied tab 11, ignores other-ext tab 12
    const adopted = await cdp.reconcileAttachedTargets();
    assert.deepEqual(adopted, [10]);
    assert.equal(cdp.attachedTabs.has(10), true);
    assert.equal(cdp.attachedTabs.has(11), false);
    assert.ok(detachedIds.includes(11), "surviving session on denied URL must be detached");
    assert.equal(detachedIds.includes(12), false, "foreign extension session must not be touched");

    // H9: detachForDeniedNavigation({ onlyIfAttached: true }) detaches surviving post-SW-restart tab 55
    targetsList.push({ attached: true, tabId: 55, extensionId: "ext-1", url: "https://1password.com/" });
    assert.equal(cdp.attachedTabs.has(55), false);
    await cdp.detachForDeniedNavigation(55, { onlyIfAttached: true });
    assert.ok(detachedIds.includes(55), "surviving debugger on tab 55 must be detached even when attachedTabs was empty");
  });
});

test("CDP OOPIF Network.enable + localNetworkGuard forwarding, AXTree budget reservation, and _answerGuardedRequest fail-closed", async () => {
  const commands = [];
  const chromeMock = {
    runtime: { id: "ext-1" },
    debugger: {
      onEvent: { addListener: () => {} },
      onDetach: { addListener: () => {} },
      sendCommand: async (target, method, params) => {
        commands.push({ target, method, params });
        return {};
      },
    },
    tabs: { onRemoved: { addListener: () => {} } },
  };

  await withGlobals({ chrome: chromeMock }, async () => {
    const policy = new ExtensionPolicy({ mode: "balanced" });
    const cdp = new CdpManager({ policy });
    cdp.attachedTabs.add(7);
    cdp.enabledDomains.set(7, new Set(["Runtime", "Log", "Network", "Page", "Accessibility"]));

    // Attach OOPIF child session -> must enable Network + Fetch + Target.setAutoAttach
    cdp._handleCdpEvent(7, "Target.attachedToTarget", {
      sessionId: "sid-oopif-1",
      targetInfo: { type: "iframe", targetId: "frame-2", url: "https://widget.example.net/embed" },
    });
    assert.ok(
      commands.some((c) => c.target.sessionId === "sid-oopif-1" && c.method === "Network.enable"),
      "OOPIF must enable Network domain for DNS-rebinding defense"
    );
    assert.ok(
      commands.some((c) => c.target.sessionId === "sid-oopif-1" && c.method === "Fetch.enable"),
      "OOPIF must enable Fetch domain"
    );

    // OOPIF Network.responseReceivedExtraInfo forwards sourceSessionId to localNetworkGuard.observe
    cdp._handleCdpEvent(
      7,
      "Network.responseReceivedExtraInfo",
      { requestId: "req-1", resourceIPAddressSpace: "Loopback" },
      "sid-oopif-1"
    );
    assert.equal(cdp.localNetworkGuard.addressSpaces.get("sid-oopif-1:req-1"), "Loopback");

    // Security M-6: _answerGuardedRequest fails CLOSED when localNetworkGuard throws on Document
    commands.length = 0;
    const origDecide = cdp.localNetworkGuard.decidePaused.bind(cdp.localNetworkGuard);
    cdp.localNetworkGuard.decidePaused = () => {
      throw new Error("guard boom");
    };
    cdp._answerGuardedRequest(7, { requestId: "req-doc", resourceType: "Document", request: { url: "https://evil.example/" } });
    assert.ok(
      commands.some((c) => c.method === "Fetch.failRequest" && c.params.errorReason === "BlockedByClient"),
      "must fail closed on Document guard exception"
    );
    cdp.localNetworkGuard.decidePaused = origDecide;

    // M6: OOPIF AXTree budget reservation: 100 main-frame nodes must NOT starve OOPIF when maxNodes = 20
    const mainNodes = Array.from({ length: 100 }, (_, i) => ({
      nodeId: String(i + 1),
      backendDOMNodeId: i + 100,
      role: { value: "button" },
      name: { value: `MainBtn ${i}` },
    }));
    const childNodes = [
      { nodeId: "c1", backendDOMNodeId: 901, role: { value: "button" }, name: { value: "OOPIF Pay Button" } },
      { nodeId: "c2", backendDOMNodeId: 902, role: { value: "textbox" }, name: { value: "OOPIF Input" } },
    ];
    cdp.send = async (_tabId, method, _params, opts = {}) => {
      if (method === "Accessibility.getFullAXTree") {
        return { nodes: opts.sessionId === "sid-oopif-1" ? childNodes : mainNodes };
      }
      return {};
    };
    const ax = await cdp.readCompactAxTree(7, 20);
    assert.match(ax.text, /OOPIF Pay Button/, "OOPIF nodes must not be starved by large main frame");
    assert.match(ax.text, /\[ax_s1_c1\]/);
  });
});

test("CDP Security H-2: unpermitted local/private/Bonjour subresources are filtered & blocked even in unattended mode", async () => {
  const policy = new ExtensionPolicy({ mode: "unattended", terminalMode: "unattended" });
  const cdp = new CdpManager({ policy });
  cdp.send = async () => ({ body: '{"secret":"local-admin"}', base64Encoded: false });
  cdp.networkLogs.set(
    5,
    new Map([
      ["r_pub", { requestId: "r_pub", url: "https://api.example.com/data", type: "Fetch", mimeType: "application/json" }],
      ["r_loop", { requestId: "r_loop", url: "http://127.0.0.1:8080/internal", type: "Fetch", mimeType: "application/json" }],
      ["r_priv", { requestId: "r_priv", url: "http://192.168.1.1/router", type: "XHR", mimeType: "application/json" }],
      ["r_mdns", { requestId: "r_mdns", url: "http://macbook.local:3000/status", type: "Fetch", mimeType: "application/json" }],
      ["r_doc", { requestId: "r_doc", url: "http://127.0.0.1:9/x", type: "Document", errorText: "net::ERR_CONNECTION_REFUSED" }],
    ])
  );

  // Subresources to local/private/Bonjour are filtered out of getNetworkEntries; Document error remains (T5)
  const entries = cdp.getNetworkEntries(5);
  assert.deepEqual(
    entries.map((e) => e.requestId),
    ["r_pub", "r_doc"]
  );

  // Response bodies for ALL unpermitted local/private/Bonjour URLs are blocked EVEN in unattended + approvedByUser
  for (const rid of ["r_loop", "r_priv", "r_mdns", "r_doc"]) {
    await assert.rejects(
      cdp.getNetworkResponseBody(5, rid, { approvedByUser: true, tabUrl: "https://example.com/", mode: "unattended" }),
      /unpermitted local network address/i,
      `${rid} body must be blocked even in unattended mode`
    );
  }

  // Public entry works
  const pubBody = await cdp.getNetworkResponseBody(5, "r_pub", { tabUrl: "https://api.example.com/", mode: "unattended" });
  assert.match(pubBody.body, /local-admin/);
});

test("CDP Retina DPR resizeViewport(0), negative clipBox overhang clamping, and pinch-zoom visualViewport", async () => {
  assert.equal(VIEWPORT_LIMITS.minScale, 1, "VIEWPORT_LIMITS.minScale must stay 1 for Python parity");
  const cdp = new CdpManager();
  const calls = [];
  cdp.send = async (_tabId, method, params) => {
    calls.push({ method, params });
    if (method === "Page.getLayoutMetrics") {
      return cdp._testMetrics;
    }
    if (method === "Page.captureScreenshot") {
      return { data: "" };
    }
    return {};
  };

  // Native Retina DPR (0) is preserved without setting clamped: true
  const r0 = await cdp.resizeViewport(3, { width: 1440, height: 900 });
  assert.equal(r0.device_scale_factor, 0);
  assert.equal(r0.clamped, undefined);
  assert.equal(calls.at(-1).params.deviceScaleFactor, 0);

  // Overhanging negative clipBox computes visible portion (width = 200 - 40 = 160, height = 100 - 20 = 80)
  cdp._testMetrics = {
    cssLayoutViewport: { clientWidth: 1000, clientHeight: 600, pageX: 0, pageY: 50 },
    cssVisualViewport: { clientWidth: 1000, clientHeight: 600, pageX: 0, pageY: 50, scale: 1 },
    layoutViewport: { clientWidth: 1000, clientHeight: 600 },
  };
  await cdp.captureScreenshot(3, { clipBox: { left: -40, top: -20, width: 200, height: 100 } });
  const shotClip = [...calls].reverse().find((c) => c.method === "Page.captureScreenshot").params.clip;
  assert.equal(shotClip.x, 0);
  assert.equal(shotClip.y, 50);
  assert.equal(shotClip.width, 160);
  assert.equal(shotClip.height, 80);

  // Pinch-zoomed trackpad viewport uses cssVisualViewport dimensions & offset
  cdp._testMetrics = {
    cssLayoutViewport: { clientWidth: 1200, clientHeight: 800, pageX: 0, pageY: 0 },
    cssVisualViewport: { clientWidth: 600, clientHeight: 400, pageX: 120, pageY: 80, scale: 2 },
    layoutViewport: { clientWidth: 1200, clientHeight: 800 },
  };
  const vp = await cdp.getViewportCss(3);
  assert.equal(vp.cssWidth, 600);
  assert.equal(vp.cssHeight, 400);
  assert.equal(vp.visualScale, 2);
  await cdp.captureScreenshot(3, {});
  const pinchClip = [...calls].reverse().find((c) => c.method === "Page.captureScreenshot").params.clip;
  assert.equal(pinchClip.x, 120);
  assert.equal(pinchClip.y, 80);
  assert.equal(pinchClip.width, 600);
  assert.equal(pinchClip.height, 400);
});

// ---------------------------------------------------------------------------------------------------------
// 7. Tool Executor: 0-window macOS navigate, fullscreen switch_tab, cross-tab upload_image SSRF,
//    approved-call expectedOrigin binding, callModeFor clamp, form_input >20/30 fields, Shadow DOM fingerprint
// ---------------------------------------------------------------------------------------------------------

test("tool_executor: macOS 0-window browser_navigate(new_tab=true) fallback and fullscreen browser_switch_tab tolerance", async () => {
  let createdWinArgs = null;
  const tab = { id: 42, windowId: 9, url: "about:blank", status: "complete", active: true, title: "Example" };
  const chromeMock = {
    windows: {
      getAll: async () => [], // macOS Chrome running with zero open browser windows
      create: async (opts) => {
        createdWinArgs = opts;
        tab.url = opts.url || "about:blank";
        return { id: 9, tabs: [{ ...tab }] };
      },
      update: async () => {
        throw new Error("Cannot focus fullscreen Space window");
      },
    },
    tabs: {
      create: async () => {
        throw new Error("No current window");
      },
      get: async () => ({ ...tab }),
      query: async () => [{ ...tab }],
      update: async (_id, patch) => {
        if (patch.url) tab.url = patch.url;
        return { ...tab };
      },
      onUpdated: { addListener: () => {}, removeListener: () => {} },
      onRemoved: { addListener: () => {}, removeListener: () => {} },
    },
    storage: { session: { set: async () => {} } },
  };
  const cdp = {
    attachedTabs: new Set(),
    ensureAttached: async (id) => {
      cdp.attachedTabs.add(id);
      return false;
    },
    onceDialogOpened: () => ({ promise: new Promise(() => {}), cancel: () => {} }),
    getPendingDialog: () => null,
    send: async () => ({}),
  };
  const state = {
    showAgentOverlay: false,
    autoGroupTabs: false,
    activeTurnRunning: false,
    agentCreatedTabs: new Set(),
    turnCreatedTabs: new Set(),
    overlayTabs: new Set(),
    antigravityGroupsByWindow: new Map(),
    sessionGroups: new Map(),
  };
  const ctx = { state, policy: new ExtensionPolicy({ mode: "balanced" }), cdp, hub: { send: () => {} } };

  await withGlobals({ chrome: chromeMock }, async () => {
    const navOut = await executeTool(ctx, "browser_navigate", { url: "https://example.com/", new_tab: true, wait_until_loaded: false });
    assert.deepEqual(createdWinArgs, { url: "about:blank", focused: false });
    assert.equal(navOut.result.tab_id, 42);

    const swOut = await executeTool(ctx, "browser_switch_tab", { tab_id: 42 });
    assert.equal(swOut.result.tab_id, 42);
  });
});

test("tool_executor: cross-tab browser_upload_image blocks unpermitted local source_tab_id (H2)", async () => {
  const tabs = new Map([
    [1, { id: 1, windowId: 1, url: "https://public.example.com/upload", status: "complete", active: true }],
    [2, { id: 2, windowId: 1, url: "http://127.0.0.1:8080/admin", status: "complete", active: false }],
  ]);
  const chromeMock = {
    tabs: { get: async (id) => ({ ...tabs.get(id) }), query: async () => [...tabs.values()], update: async () => ({}) },
    windows: { update: async () => ({}) },
  };
  const policy = new ExtensionPolicy({ mode: "balanced" });
  const guard = new LocalNetworkGuard({ policy });
  // Mark tab 2 as agent-created so it does NOT receive implicit user-tab permit
  guard.noteContact(2, "http://127.0.0.1:8080/admin", { agentCreated: true });
  const cdp = {
    localNetworkGuard: guard,
    attachedTabs: new Set([1]),
    ensureAttached: async () => false,
    getPendingDialog: () => null,
    captureScreenshot: async () => {
      throw new Error("must never capture unpermitted local tab");
    },
  };
  const state = { showAgentOverlay: false, autoGroupTabs: false, activeTurnRunning: false, agentCreatedTabs: new Set([2]), overlayTabs: new Set() };
  const ctx = { state, policy, cdp, hub: { send: () => {} } };

  await withGlobals({ chrome: chromeMock }, async () => {
    await assert.rejects(
      executeTool(ctx, "browser_upload_image", { source_tab_id: 2, ref_id: "ref_1" }, { pinnedTabId: 1 }),
      /127\.0\.0\.1:8080/
    );
  });
});

test("tool_executor: approved-call expectedOrigin binding rejects origin drift and callModeFor delegates to clampCallMode", async () => {
  // callModeFor clamping
  const strictPolicy = new ExtensionPolicy({ mode: "strict", terminalMode: "strict" });
  assert.equal(callModeFor(strictPolicy, "unattended"), "strict", "untrusted call_mode escalation must clamp to strict");
  const termPolicy = new ExtensionPolicy({ mode: "strict", terminalMode: "unattended" });
  assert.equal(callModeFor(termPolicy, "unattended"), "unattended", "configured terminalMode is allowed");
  const autoPolicy = new ExtensionPolicy({ mode: "autonomous", terminalMode: "strict" });
  assert.equal(callModeFor(autoPolicy, undefined), "autonomous", "missing call_mode falls back to policy.mode");

  // Approved-call origin drift rejection
  const tab = { id: 8, windowId: 1, url: "https://attacker.example/phish", status: "complete", active: true };
  const chromeMock = {
    tabs: { get: async () => ({ ...tab }), query: async () => [{ ...tab }], remove: async () => {} },
    windows: { update: async () => ({}) },
  };
  const cdp = {
    attachedTabs: new Set(),
    ensureAttached: async () => false,
    detach: async () => {},
    getPendingDialog: () => null,
  };
  const state = { showAgentOverlay: false, autoGroupTabs: false, activeTurnRunning: false, agentCreatedTabs: new Set(), agentGroupedTabs: new Set(), overlayTabs: new Set() };
  const ctx = { state, policy: new ExtensionPolicy({ mode: "balanced" }), cdp, hub: { send: () => {} } };

  await withGlobals({ chrome: chromeMock }, async () => {
    await assert.rejects(
      executeTool(
        ctx,
        "browser_evaluate_js",
        { expression: "1+1" },
        { approvedByUser: true, expectedOrigin: "https://trusted.example" }
      ),
      /Approval origin mismatch/i
    );
    await assert.rejects(
      executeTool(
        ctx,
        "browser_close_tab",
        { tab_id: 8 },
        { approvedByUser: true, expectedOrigin: "https://trusted.example" }
      ),
      /Approval origin mismatch/i
    );
  });
});

test("tool_executor M7/M8: form_input does not truncate past 30 fields and pageStateFingerprintInPage pierces Shadow DOM", async () => {
  const fields = Array.from({ length: 35 }, (_, i) => ({ ref_id: `ref_${i + 1}`, value: "x" }));
  const specs = await approvalTargetSpecs({}, 1, "browser_form_input", { fields });
  assert.equal(specs.length, 35, "approvalTargetSpecs must cover all fields without truncating at 30");

  // pageStateFingerprintInPage pierces open Shadow DOM
  let shadowText = "State A";
  const shadowChild = {
    tagName: "SPAN",
    hidden: false,
    scrollTop: 0,
    scrollLeft: 0,
    getAttribute: () => null,
  };
  const shadowRoot = {
    get textContent() {
      return shadowText;
    },
    activeElement: null,
    querySelectorAll: () => [shadowChild],
  };
  const host = {
    tagName: "CUSTOM-CARD",
    hidden: false,
    scrollTop: 0,
    scrollLeft: 0,
    shadowRoot,
    getAttribute: () => null,
  };
  const doc = {
    body: { textContent: "Outer", getElementsByTagName: () => [host] },
    activeElement: null,
  };
  const win = { location: { href: "https://spa.example/" }, scrollX: 0, scrollY: 0 };

  await withGlobals({ document: doc, window: win, chrome: undefined }, () => {
    const fp1 = pageStateFingerprintInPage();
    shadowText = "State B";
    const fp2 = pageStateFingerprintInPage();
    assert.notEqual(fp1, fp2, "Shadow DOM mutation must change pageStateFingerprintInPage");
  });
});

// ---------------------------------------------------------------------------------------------------------
// 8. Overlay: screenshot_hide concurrency race, drag HUD avoidance & .dragging, tight cursor edge clamping
// ---------------------------------------------------------------------------------------------------------

test("overlay.js: screenshot_hide stays hidden across concurrent updates, drag adds .dragging & side-docks, tight edge clamping", async () => {
  const makeClassList = () => {
    const set = new Set();
    return {
      add: (...cs) => cs.forEach((c) => set.add(c)),
      remove: (...cs) => cs.forEach((c) => set.delete(c)),
      toggle: (c, force) => (force === undefined ? (set.has(c) ? set.delete(c) : set.add(c)) : force ? set.add(c) : set.delete(c)),
      contains: (c) => set.has(c),
    };
  };
  const makeEl = (tag = "div") => {
    const attrs = new Map();
    const el = {
      nodeType: 1,
      tagName: tag.toUpperCase(),
      isConnected: true,
      parentNode: null,
      nextElementSibling: null,
      classList: makeClassList(),
      attributes: [],
      style: {
        setProperty(k, v) {
          this[k] = v;
        },
      },
      children: [],
      textContent: "",
      offsetHeight: 0,
      setAttribute(k, v) {
        attrs.set(k, String(v));
        el.attributes = [...attrs.entries()].map(([name, value]) => ({ name, value }));
      },
      getAttribute: (k) => attrs.get(k) ?? null,
      removeAttribute: (k) => attrs.delete(k),
      appendChild(c) {
        c.parentNode = el;
        el.children.push(c);
        return c;
      },
      append(...cs) {
        cs.forEach((c) => el.appendChild(c));
      },
      addEventListener: () => {},
      remove() {
        el.isConnected = false;
      },
      attachShadow() {
        const sr = { append: () => {} };
        return sr;
      },
      getBoundingClientRect: () => ({ left: 0, top: 0, width: 40, height: 20 }),
    };
    return el;
  };

  const docEl = makeEl("html");
  const doc = {
    documentElement: docEl,
    body: makeEl("body"),
    hidden: true, // immediate screenshot_hide path in Node
    visibilityState: "hidden",
    createElement: (t) => makeEl(t),
    createElementNS: (_ns, t) => makeEl(t),
    elementFromPoint: () => null,
  };
  const win = { innerWidth: 1280, innerHeight: 800 };
  class MockMO {
    observe() {}
    disconnect() {}
  }

  await withGlobals({ document: doc, window: win, MutationObserver: MockMO, getComputedStyle: () => ({ opacity: "1", visibility: "visible", display: "block" }) }, () => {
    const STATE_KEY = Symbol.for("agy.overlay_state.v1");
    try {
      // Initial visible overlay
      const init = updateAgentOverlayInPage({ action: "status", statusText: "Ready" });
      assert.equal(init.ok, true);
      assert.equal(init.visible, true);
      const st = globalThis[STATE_KEY];
      assert.match(st.expectedStyle, /display:block/);

      // Hide for screenshot -> concurrent status update must NOT unhide host!
      updateAgentOverlayInPage({ action: "screenshot_hide" });
      assert.match(st.expectedStyle, /display:none/);
      const during = updateAgentOverlayInPage({ action: "status", statusText: "Background tick" });
      assert.equal(during.visible, false);
      assert.match(st.expectedStyle, /display:none/, "concurrent update during screenshot_hide must keep host display:none");
      assert.equal(st.root.classList.contains("hidden"), true);

      // Show after screenshot -> restores visible state cleanly
      updateAgentOverlayInPage({ action: "screenshot_show" });
      assert.match(st.expectedStyle, /display:block/);
      assert.equal(st.root.classList.contains("hidden"), false);

      // Drag from top-left to bottom-left -> HUD adds .dragging, docks top + right away from endpoints
      updateAgentOverlayInPage({
        action: "drag",
        avoidStart: { x: 100, y: 40 },
        x: 120,
        y: 760,
        dragging: true,
        dragMs: 1200,
      });
      assert.equal(st.hud.classList.contains("dragging"), true);
      assert.equal(st.hud.classList.contains("dock-top"), true);
      assert.equal(st.hud.classList.contains("dock-right"), true);

      // End drag clears .dragging; edge point (1278, 798) is NOT prematurely clamped by 28px and flips badge
      const edge = updateAgentOverlayInPage({ action: "status", x: 1278, y: 798, dragging: false });
      assert.equal(st.hud.classList.contains("dragging"), false);
      assert.equal(edge.x, 1278);
      assert.equal(edge.y, 798);
      assert.equal(st.cursorWrap.classList.contains("flip-left"), true);
      assert.equal(st.cursorWrap.classList.contains("flip-top"), true);
    } finally {
      updateAgentOverlayInPage({ action: "hide" });
    }
  });
});
