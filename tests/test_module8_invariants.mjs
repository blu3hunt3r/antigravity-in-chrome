// Module 8 Architectural Invariants & Extracted CDP Submodule Unit Tests.
// Verifies decomposition of extension/lib/cdp.js into extension/lib/cdp/*.js.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import test from "node:test";

import * as cdpFacade from "../extension/lib/cdp.js";
import { CdpManager } from "../extension/lib/cdp.js";
import * as axTreeMod from "../extension/lib/cdp/ax_tree.js";
import * as constantsMod from "../extension/lib/cdp/constants.js";
import * as eventsMod from "../extension/lib/cdp/events.js";
import * as inputMod from "../extension/lib/cdp/input.js";
import * as lifecycleMod from "../extension/lib/cdp/lifecycle.js";
import * as screenshotsMod from "../extension/lib/cdp/screenshots.js";

const CDP_DIR_URL = new URL("../extension/lib/cdp/", import.meta.url);
const CDP_FACADE_URL = new URL("../extension/lib/cdp.js", import.meta.url);

function listCdpSubmodules() {
  return readdirSync(CDP_DIR_URL, { withFileTypes: true })
    .filter((e) => e.isFile() && e.name.endsWith(".js"))
    .map((e) => ({
      name: e.name,
      rel: `extension/lib/cdp/${e.name}`,
      url: new URL(e.name, CDP_DIR_URL),
    }))
    .sort((a, b) => a.name.localeCompare(b.name));
}

function stripCommentsAndStrings(src) {
  let out = "";
  let i = 0;
  const n = src.length;
  let lastNonWs = "";
  const templateBraceDepths = [];
  const canStartRegex = (prev) => !prev || "=([,:!&|?{};\n+-*~^%<>".includes(prev);

  while (i < n) {
    const ch = src[i];
    const next = src[i + 1];
    if (ch === "/" && next === "/") {
      while (i < n && src[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < n && !(src[i] === "*" && src[i + 1] === "/")) {
        if (src[i] === "\n") out += "\n";
        i += 1;
      }
      i += 2;
      continue;
    }
    if (ch === "/" && canStartRegex(lastNonWs)) {
      out += " ";
      i += 1;
      let inClass = false;
      while (i < n && src[i] !== "\n") {
        if (src[i] === "\\") {
          i += 2;
          continue;
        }
        if (src[i] === "[") inClass = true;
        else if (src[i] === "]") inClass = false;
        else if (src[i] === "/" && !inClass) {
          i += 1;
          while (i < n && /[a-z]/i.test(src[i])) i += 1;
          break;
        }
        i += 1;
      }
      lastNonWs = "/";
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      out += " ";
      i += 1;
      while (i < n && src[i] !== quote) {
        if (src[i] === "\\") {
          i += 2;
          continue;
        }
        if (src[i] === "\n") out += "\n";
        i += 1;
      }
      i += 1;
      lastNonWs = quote;
      continue;
    }
    if (ch === "`") {
      out += " ";
      i += 1;
      while (i < n && src[i] !== "`") {
        if (src[i] === "\\") {
          i += 2;
          continue;
        }
        if (src[i] === "$" && src[i + 1] === "{") {
          out += " ";
          i += 2;
          templateBraceDepths.push(1);
          lastNonWs = "{";
          break;
        }
        if (src[i] === "\n") out += "\n";
        i += 1;
      }
      if (templateBraceDepths.length === 0) {
        i += 1;
        lastNonWs = "`";
      }
      continue;
    }
    if (templateBraceDepths.length > 0) {
      if (ch === "{") {
        templateBraceDepths[templateBraceDepths.length - 1] += 1;
      } else if (ch === "}") {
        templateBraceDepths[templateBraceDepths.length - 1] -= 1;
        if (templateBraceDepths[templateBraceDepths.length - 1] === 0) {
          templateBraceDepths.pop();
          out += " ";
          i += 1;
          while (i < n && src[i] !== "`") {
            if (src[i] === "\\") {
              i += 2;
              continue;
            }
            if (src[i] === "$" && src[i + 1] === "{") {
              out += " ";
              i += 2;
              templateBraceDepths.push(1);
              lastNonWs = "{";
              break;
            }
            if (src[i] === "\n") out += "\n";
            i += 1;
          }
          if (i < n && src[i] === "`") {
            i += 1;
            lastNonWs = "`";
          }
          continue;
        }
      }
    }
    out += ch;
    if (!/\s/.test(ch)) lastNonWs = ch;
    else if (ch === "\n") lastNonWs = "\n";
    i += 1;
  }
  return out;
}

function makeFakePngBase64(width, height, paddingBytes = 0) {
  const bytes = new Uint8Array(24 + paddingBytes);
  bytes.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
  const view = new DataView(bytes.buffer);
  view.setUint32(16, width, false);
  view.setUint32(20, height, false);
  return Buffer.from(bytes).toString("base64");
}

// ---------------------------------------------------------------------------
// Inv 1: Slim facade LOC ceiling & zero circular imports
// ---------------------------------------------------------------------------

test("Module 8 Inv 1: extension/lib/cdp.js <= 480 LOC and extension/lib/cdp/*.js have zero circular imports", () => {
  const facadeSrc = readFileSync(CDP_FACADE_URL, "utf8");
  const facadeLines = facadeSrc.split("\n").length;
  assert.ok(
    facadeLines <= 480,
    `Expected extension/lib/cdp.js <= 480 LOC, got ${facadeLines} LOC`
  );

  const subFiles = listCdpSubmodules();
  assert.deepEqual(
    subFiles.map((f) => f.name),
    ["ax_tree.js", "constants.js", "events.js", "input.js", "lifecycle.js", "screenshots.js"],
    "Expected exact 6 cohesive submodules under extension/lib/cdp/"
  );

  const backImportViolations = [];
  const graph = new Map();
  for (const f of subFiles) {
    const src = readFileSync(f.url, "utf8");
    const imports = [];
    for (const m of src.matchAll(/\b(?:from\s+|import\s*\(\s*)["']([^"']+)["']/g)) {
      const spec = m[1];
      if (/(?:^|\/)cdp\.js$/.test(spec)) {
        backImportViolations.push(`${f.rel} imports ${spec}`);
      }
      if (spec.startsWith("./") && spec.endsWith(".js")) {
        imports.push(spec.slice(2));
      }
    }
    graph.set(f.name, imports);
  }
  assert.deepEqual(
    backImportViolations,
    [],
    `Circular imports back to cdp.js detected:\n${backImportViolations.join("\n")}`
  );

  // Also ensure the internal dependency graph among extension/lib/cdp/*.js is acyclic
  const visiting = new Set();
  const visited = new Set();
  function dfs(node, trail) {
    if (visiting.has(node)) {
      assert.fail(`Cycle detected within extension/lib/cdp/: ${[...trail, node].join(" -> ")}`);
    }
    if (visited.has(node)) return;
    visiting.add(node);
    for (const dep of graph.get(node) || []) {
      dfs(dep, [...trail, node]);
    }
    visiting.delete(node);
    visited.add(node);
  }
  for (const node of graph.keys()) dfs(node, []);
});

// ---------------------------------------------------------------------------
// Inv 2: 100% export parity & CdpManager prototype/field parity
// ---------------------------------------------------------------------------

test("Module 8 Inv 2: 100% named export parity and CdpManager prototype/field parity", () => {
  const EXPECTED_HELPER_EXPORTS = [
    "MODIFIER_BITS",
    "VIEWPORT_LIMITS",
    "base64ImageDimensions",
    "captureTimeoutMs",
    "formatRemoteObject",
    "layoutDevicePixelRatio",
    "listOwnHostsInPage",
    "modifiersListToMask",
    "normalizeModifierName",
    "parseImageDimensions",
    "parseKeyChord",
    "preAttachDialogMessage",
    "redactPostDataPreview",
    "resolveKeyDescriptor",
    "stripSensitiveHeaders",
  ];

  assert.deepEqual(
    Object.keys(cdpFacade).sort(),
    ["CdpManager", ...EXPECTED_HELPER_EXPORTS].sort(),
    "extension/lib/cdp.js must re-export CdpManager + all 15 named helpers/constants"
  );

  for (const name of EXPECTED_HELPER_EXPORTS) {
    assert.strictEqual(
      cdpFacade[name],
      constantsMod[name],
      `Export ${name} on cdp.js must reference cdp/constants.js`
    );
  }

  const EXPECTED_PROTO_METHODS = [
    "_answerGuardedRequest",
    "_assertNoBlockingDialog",
    "_captureScaled",
    "_captureTimeoutError",
    "_clearPreAttachDialog",
    "_clearTabTransientState",
    "_deleteChildSessionDomains",
    "_dismissPreAttachDialog",
    "_ensureDomain",
    "_getInflightMap",
    "_getNetMap",
    "_glidePointer",
    "_handleCdpEvent",
    "_handleUnannouncedDialog",
    "_isOwnedByThisExtension",
    "_isRendererBlocked",
    "_isSensitiveAxNode",
    "_isUrlAllowedByPolicy",
    "_localVerdictForEntry",
    "_markNavigation",
    "_noteNavigationRequest",
    "_notePreAttachDialog",
    "_notifyDialogWaiters",
    "_notifyFileChooserWaiters",
    "_originOf",
    "_ownHostNodeIds",
    "_ownWorldOrigin",
    "_pushConsole",
    "_randBetween",
    "_recordPointer",
    "_rememberScreenshotDpr",
    "_resolveMotion",
    "_restoreAutoMutedTab",
    "_screenshotDprHint",
    "_sendInputWithDialogGuard",
    "_setupListeners",
    "_sleepMotion",
    "_trackInflightDone",
    "_trackInflightStart",
    "_trackOwnWorld",
    "_wipeLogsIfTabLeftForDeniedUrl",
    "armBeforeUnloadAutoAccept",
    "axNodeStillAt",
    "captureScreenshot",
    "captureZoomScreenshot",
    "constructor",
    "detach",
    "detachAll",
    "detachForDeniedNavigation",
    "dispatchClick",
    "dispatchDrag",
    "dispatchHover",
    "dispatchInsertText",
    "dispatchKey",
    "dispatchScroll",
    "ensureAttached",
    "ensureNetworkEnabled",
    "getCompactCdpAxTree",
    "getConsoleEntries",
    "getNetworkEntries",
    "getNetworkResponseBody",
    "getPendingDialog",
    "getViewportCss",
    "handleDialog",
    "isTabNavigating",
    "navigationRequests",
    "noteTabDestination",
    "onceDialogOpened",
    "readCompactAxTree",
    "reconcileAttachedTargets",
    "resizeViewport",
    "resolveAxNodeBox",
    "send",
    "setBootstrapReady",
    "setFileInputByAttr",
    "setFocusEmulation",
    "setNetworkResponseListener",
    "setPolicy",
    "typeText",
    "uploadViaFileChooser",
    "waitForActionSettle",
    "waitForAxNodeSettled",
    "wakeHiddenTab",
  ];

  const actualProto = Object.getOwnPropertyNames(CdpManager.prototype).sort();
  assert.deepEqual(actualProto, EXPECTED_PROTO_METHODS, "CdpManager.prototype method parity mismatch");

  const EXPECTED_FIELDS = [
    "_attachGeneration",
    "_attachPromises",
    "_attachSeq",
    "_autoAcceptBeforeUnload",
    "_bootstrapReady",
    "_bootstrapSettled",
    "_dialogWaiters",
    "_fileChooserChains",
    "_fileChooserWaiters",
    "_motionRng",
    "_motionSleepFn",
    "_navMarkerSeq",
    "_networkResponseListener",
    "_sessionCounters",
    "attachInitTimeoutMs",
    "attachedTabs",
    "autoMutedTabs",
    "axNodeMap",
    "childSessions",
    "consoleLogs",
    "enabledDomains",
    "focusEmulatedTabs",
    "inflightRequests",
    "lastNetActivity",
    "lastPointerByTab",
    "localNetworkGuard",
    "mainFrameIds",
    "motionPacer",
    "navRequests",
    "navigatingTabs",
    "networkLogs",
    "onAutoMutedChange",
    "onDetachCallback",
    "ownWorlds",
    "pendingDialogs",
    "policy",
    "stripForeignExtensionIframes",
    "tabHosts",
  ];
  const inst = new CdpManager();
  assert.deepEqual(Object.keys(inst).sort(), EXPECTED_FIELDS, "CdpManager instance fields parity mismatch");
});

// ---------------------------------------------------------------------------
// Inv 3: Zero forbidden DOM/eval sinks & zero raw Chrome tab/window mutations
// ---------------------------------------------------------------------------

test("Module 8 Inv 3: zero forbidden DOM/eval sinks and zero raw Chrome tab/window mutations across cdp.js & cdp/*.js", () => {
  const files = [
    { rel: "extension/lib/cdp.js", url: CDP_FACADE_URL },
    ...listCdpSubmodules(),
  ];

  const forbiddenSinks = [
    { label: "innerHTML", re: /\binnerHTML\b/ },
    { label: "outerHTML", re: /\bouterHTML\b/ },
    { label: "insertAdjacentHTML", re: /\binsertAdjacentHTML\b/ },
    { label: "eval()", re: /\beval\s*\(/ },
    { label: "new Function", re: /\bnew\s+Function\b/ },
    { label: "instanceof HTMLElement", re: /\binstanceof\s+HTMLElement\b/ },
  ];

  const rawChromeMutation =
    /\bchrome\s*\??\.\s*(?:tabs\s*\??\.\s*(?:create|update|remove|group|ungroup|goBack|goForward|reload)|tabGroups\s*\??\.\s*update|windows\s*\??\.\s*(?:create|update))\s*\??\.\s*\(|\bchrome\s*\??\.\s*(?:tabs\s*\??\.\s*(?:create|update|remove|group|ungroup|goBack|goForward|reload)|tabGroups\s*\??\.\s*update|windows\s*\??\.\s*(?:create|update))\s*\(/g;

  const sinkViolations = [];
  const chromeViolations = [];
  for (const f of files) {
    const raw = readFileSync(f.url, "utf8");
    const codeOnly = stripCommentsAndStrings(raw);
    for (const sink of forbiddenSinks) {
      if (sink.re.test(codeOnly)) {
        sinkViolations.push(`${f.rel}: forbidden sink ${sink.label}`);
      }
    }
    const lines = codeOnly.split("\n");
    for (let idx = 0; idx < lines.length; idx += 1) {
      rawChromeMutation.lastIndex = 0;
      const m = rawChromeMutation.exec(lines[idx]);
      if (m) {
        chromeViolations.push(`${f.rel}:${idx + 1}: ${m[0].trim()}`);
      }
    }
  }

  assert.deepEqual(sinkViolations, [], `Forbidden sinks found:\n${sinkViolations.join("\n")}`);
  assert.deepEqual(
    chromeViolations,
    [],
    `Raw Chrome tab/window/group mutations found (must route through chrome_tab_guard.js):\n${chromeViolations.join("\n")}`
  );
});

// ---------------------------------------------------------------------------
// Behavioral Unit Tests: constants.js
// ---------------------------------------------------------------------------

test("Module 8 constants.js: VIEWPORT_LIMITS, key chords, header/postData redaction, image dimensions & capture timeout", () => {
  assert.deepEqual(constantsMod.VIEWPORT_LIMITS, {
    minWidth: 240,
    maxWidth: 3840,
    minHeight: 240,
    maxHeight: 2160,
    minScale: 1,
    maxScale: 3,
  });
  assert.equal(Object.isFrozen(constantsMod.VIEWPORT_LIMITS), true);

  assert.deepEqual(constantsMod.parseKeyChord("Control+Shift++"), {
    keyName: "+",
    modifiers: ["Control", "Shift"],
  });
  assert.deepEqual(constantsMod.parseKeyChord("cmd+z", ["opt"]), {
    keyName: "z",
    modifiers: ["Alt", "Meta"],
  });

  const periodDesc = constantsMod.resolveKeyDescriptor(".");
  assert.equal(periodDesc.code, "Period");
  assert.equal(periodDesc.keyCode, 190);
  const escDesc = constantsMod.resolveKeyDescriptor("esc");
  assert.equal(escDesc.key, "Escape");
  assert.equal(escDesc.keyCode, 27);

  const sanitized = constantsMod.stripSensitiveHeaders({
    Authorization: "Bearer supersecret",
    Cookie: "sid=123",
    "X-Custom-Token": "abc",
    "Content-Type": "application/json",
  });
  assert.equal(sanitized.Authorization, "[REDACTED_HEADER]");
  assert.equal(sanitized.Cookie, "[REDACTED_HEADER]");
  assert.equal(sanitized["X-Custom-Token"], "[REDACTED_HEADER]");
  assert.equal(sanitized["Content-Type"], "application/json");

  const redactedJson = constantsMod.redactPostDataPreview(
    JSON.stringify({ user: "alice", password: "pw", nested: { accessToken: "tok", note: "Bearer xyz123" } })
  );
  assert.ok(redactedJson.includes('"user":"alice"'));
  assert.ok(redactedJson.includes('"password":"[REDACTED]"'));
  assert.ok(redactedJson.includes('"accessToken":"[REDACTED]"'));
  assert.ok(redactedJson.includes('"note":"Bearer [REDACTED]"'));

  const redactedForm = constantsMod.redactPostDataPreview("user=bob&client_secret=s3cr3t&ok=1");
  assert.equal(redactedForm, "user=bob&client_secret=[REDACTED]&ok=1");

  const pngBytes = Buffer.from(makeFakePngBase64(1920, 1080), "base64");
  assert.deepEqual(constantsMod.parseImageDimensions(new Uint8Array(pngBytes)), {
    width: 1920,
    height: 1080,
    format: "png",
  });

  assert.equal(constantsMod.captureTimeoutMs(0, 0), 12_000);
  assert.equal(constantsMod.captureTimeoutMs(4000, 5000), 52_000);
  assert.equal(constantsMod.captureTimeoutMs(100_000, 100_000), 90_000);
});

// ---------------------------------------------------------------------------
// Behavioral Unit Tests: lifecycle.js
// ---------------------------------------------------------------------------

test("Module 8 lifecycle.js: setFocusEmulation auto-mute/restore via ChromeTabGuard, assertNoBlockingDialog, and detach cleanup", async () => {
  const prevChrome = globalThis.chrome;
  const tabUpdates = [];
  const detachedTabs = [];
  globalThis.chrome = {
    tabs: {
      get: async (id) => ({ id, active: false, mutedInfo: { muted: false } }),
      update: async (id, props) => {
        tabUpdates.push({ id, props });
        return { id, ...props };
      },
    },
    debugger: {
      detach: async ({ tabId }) => {
        detachedTabs.push(tabId);
      },
    },
  };

  try {
    const cdp = new CdpManager();
    const sent = [];
    cdp.send = async (tabId, method, params) => {
      sent.push({ tabId, method, params });
      return {};
    };
    cdp.attachedTabs.add(42);
    cdp.enabledDomains.set(42, new Set(["Page", "DOM"]));
    cdp.axNodeMap.set(42, new Map([["ax_1", { backendNodeId: 10 }]]));
    cdp.lastPointerByTab.set(42, { x: 10, y: 20 });

    // Enable focus emulation on background unmuted tab -> auto-mutes via ChromeTabGuard
    const onRes = await lifecycleMod.setFocusEmulation(cdp, 42, true);
    assert.deepEqual(onRes, { ok: true, enabled: true, autoMuted: true });
    assert.equal(cdp.autoMutedTabs.has(42), true);
    assert.equal(cdp.focusEmulatedTabs.has(42), true);
    assert.deepEqual(tabUpdates[0], { id: 42, props: { muted: true } });
    assert.equal(sent[0].method, "Emulation.setFocusEmulationEnabled");
    assert.deepEqual(sent[0].params, { enabled: true });

    // Blocking dialog guard throws descriptive errors for announced & pre-attach dialogs
    cdp.pendingDialogs.set(42, { type: "confirm", message: "Delete item?" });
    assert.throws(
      () => lifecycleMod.assertNoBlockingDialog(cdp, 42),
      /JavaScript confirm dialog is open.*Delete item\?/
    );
    cdp.pendingDialogs.delete(42);
    lifecycleMod.notePreAttachDialog(cdp, 42);
    assert.throws(
      () => lifecycleMod.assertNoBlockingDialog(cdp, 42),
      /opened before the debugger attached/
    );

    // Detach cleans transient state, clears pendingDialogs, and unmutes auto-muted tab
    await lifecycleMod.detach(cdp, 42);
    assert.equal(cdp.attachedTabs.has(42), false);
    assert.equal(cdp.focusEmulatedTabs.has(42), false);
    assert.equal(cdp.autoMutedTabs.has(42), false);
    assert.equal(cdp.enabledDomains.has(42), false);
    assert.equal(cdp.axNodeMap.has(42), false);
    assert.equal(cdp.pendingDialogs.has(42), false);
    assert.equal(cdp.lastPointerByTab.has(42), false);
    assert.deepEqual(tabUpdates[1], { id: 42, props: { muted: false } });
    assert.deepEqual(detachedTabs, [42]);
  } finally {
    if (prevChrome === undefined) delete globalThis.chrome;
    else globalThis.chrome = prevChrome;
  }
});

// ---------------------------------------------------------------------------
// Behavioral Unit Tests: events.js
// ---------------------------------------------------------------------------

test("Module 8 events.js: console & network ring-buffer caps and strict origin isolation", () => {
  const cdp = new CdpManager();
  const tabId = 77;
  cdp.tabHosts.set(tabId, "https://alpha.example");

  // Push > MAX_CONSOLE_ENTRIES (200) entries to verify FIFO ring-buffer cap
  for (let i = 0; i < 225; i += 1) {
    eventsMod.pushConsole(cdp, tabId, {
      level: "log",
      text: `msg-${i}`,
      url: "https://alpha.example/app.js",
      timestamp: i,
    });
  }
  const allConsole = cdp.consoleLogs.get(tabId);
  assert.equal(allConsole.length, constantsMod.MAX_CONSOLE_ENTRIES);
  assert.equal(allConsole[0].text, "msg-25");
  assert.equal(allConsole[allConsole.length - 1].text, "msg-224");

  // Push > MAX_NETWORK_ENTRIES (200) requests via handleCdpEvent
  for (let i = 0; i < 215; i += 1) {
    eventsMod.handleCdpEvent(cdp, tabId, "Network.requestWillBeSent", {
      requestId: `req-${i}`,
      type: "Fetch",
      request: {
        url: `https://alpha.example/api/${i}`,
        method: "GET",
        headers: { Authorization: "Bearer secret" },
      },
    });
  }
  const netMap = cdp.networkLogs.get(tabId);
  assert.equal(netMap.size, constantsMod.MAX_NETWORK_ENTRIES);
  assert.equal(netMap.has("req-0"), false);
  assert.equal(netMap.has("req-15"), true);
  assert.equal(netMap.has("req-214"), true);

  // Cross-origin entry is hidden when tabHosts is https://alpha.example
  eventsMod.pushConsole(cdp, tabId, {
    level: "error",
    text: "other-origin-leak",
    origin: "https://beta.example",
    url: "https://beta.example/x.js",
    timestamp: 999,
  });
  const alphaOnly = eventsMod.getConsoleEntries(cdp, tabId, "all", 200);
  assert.equal(alphaOnly.some((e) => e.text === "other-origin-leak"), false);

  // Cross-origin main-frame navigation partitions & clears prior-origin logs
  eventsMod.handleCdpEvent(cdp, tabId, "Page.frameNavigated", {
    frame: { id: "main-1", url: "https://beta.example/home", loaderId: "doc-beta" },
  });
  assert.equal(cdp.tabHosts.get(tabId), "https://beta.example");
  const betaConsole = eventsMod.getConsoleEntries(cdp, tabId, "all", 200);
  assert.equal(betaConsole.some((e) => e.text.startsWith("msg-")), false);
  assert.equal(betaConsole.some((e) => e.level === "navigation"), true);

  const betaNet = eventsMod.getNetworkEntries(cdp, tabId, { limit: 200 });
  assert.equal(betaNet.some((e) => e.url.includes("alpha.example")), false);
  assert.equal(betaNet.some((e) => e.navigationMarker === true), true);
});

// ---------------------------------------------------------------------------
// Behavioral Unit Tests: screenshots.js (+ monkeypatch compatibility)
// ---------------------------------------------------------------------------

test("Module 8 screenshots.js: DPR hint cache & captureScaled byte-budget shrinking with monkeypatched mgr.send", async () => {
  const cdp = new CdpManager();
  const tabId = 91;

  // DPR hint cache remembers override DPR when layoutDpr matches, clears when equal
  assert.equal(screenshotsMod.screenshotDprHint(cdp, tabId, 1), 1);
  screenshotsMod.rememberScreenshotDpr(cdp, tabId, 1, 2);
  assert.equal(screenshotsMod.screenshotDprHint(cdp, tabId, 1), 2);
  assert.equal(screenshotsMod.screenshotDprHint(cdp, tabId, 2), 2);
  screenshotsMod.rememberScreenshotDpr(cdp, tabId, 2, 2);
  assert.equal(cdp._shotDprHints.has(tabId), false);

  // Monkeypatch mgr.send to simulate oversized capture that shrinks cleanly within byte budget
  const seenScales = [];
  cdp.send = async (_tid, method, params) => {
    assert.equal(method, "Page.captureScreenshot");
    const clipScale = params.clip.scale;
    seenScales.push(clipScale);
    const w = Math.max(1, Math.round(params.clip.width * clipScale));
    const h = Math.max(1, Math.round(params.clip.height * clipScale));
    // First attempt returns ~4000 base64 chars (> budget 1200); second attempt shrinks below budget
    const padding = seenScales.length === 1 ? 3000 : 200;
    return { data: makeFakePngBase64(w, h, padding) };
  };

  const cap = await screenshotsMod.captureScaled(
    cdp,
    tabId,
    { format: "png", fromSurface: true },
    { x: 0, y: 0, width: 1000, height: 800 },
    { scale: 1.0, dprHint: 1, maxBytes: 1200 }
  );

  assert.equal(seenScales.length, 2);
  assert.ok(seenScales[1] < seenScales[0], "Second capture attempt must use a smaller clip.scale");
  assert.equal(cap.shrinks, 1);
  assert.ok(cap.b64.length <= 1200, "Final base64 payload must fit within maxBytes budget");
  assert.equal(cap.dpr, 1);
});

// ---------------------------------------------------------------------------
// Behavioral Unit Tests: ax_tree.js & input.js monkeypatch routing
// ---------------------------------------------------------------------------

test("Module 8 ax_tree.js & input.js: submodule delegation routes through monkeypatched mgr methods", async () => {
  const cdp = new CdpManager();
  const tabId = 55;
  let sendCalls = 0;
  cdp.send = async (_tid, method, params) => {
    sendCalls += 1;
    if (method === "Emulation.setDeviceMetricsOverride") {
      return { applied: params };
    }
    return {};
  };

  // Sensitive AX node detection
  assert.equal(axTreeMod.isSensitiveAxNode(cdp, {}, "password"), true);
  assert.equal(
    axTreeMod.isSensitiveAxNode(
      cdp,
      { properties: [{ name: "autocomplete", value: { value: "one-time-code" } }] },
      "textbox"
    ),
    true
  );
  assert.equal(axTreeMod.isSensitiveAxNode(cdp, {}, "button"), false);

  // resizeViewport clamps oversized dimensions via VIEWPORT_LIMITS and calls monkeypatched mgr.send
  const resized = await inputMod.resizeViewport(cdp, tabId, {
    width: 99999,
    height: 10,
    deviceScaleFactor: 9,
  });
  assert.equal(resized.width, 3840);
  assert.equal(resized.height, 240);
  assert.equal(resized.device_scale_factor, 3);
  assert.equal(resized.clamped, true);
  assert.equal(sendCalls, 1);
});
