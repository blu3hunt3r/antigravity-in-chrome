// Regression tests for Track 4 macOS / Extension Core / Lifecycle / Side Panel UI / Voice UI / Workflow fixes.
// Pure Node ESM tests (no browser required).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import {
  HubSocketClient,
  fetchNativePairingInfo,
  getLastNativePairingError,
  validateLoopbackHubUrl,
} from "../extension/lib/protocol.js";
import { ExtensionPolicy } from "../extension/lib/policy.js";
import { registerSidepanelBridge } from "../extension/lib/sidepanel_bridge.js";
import {
  createSwState,
  hydrateSessionState,
  persistSessionState,
} from "../extension/lib/sw_state.js";
import {
  getSessionTabStripPayload,
  highlightWorkingTab,
  isInLastFocusedWindow,
  pruneRemovedGroup,
  resolveTargetTab,
  syncSidepanelScope,
  ungroupAgentTabs,
  waitForTabComplete,
} from "../extension/lib/tab_manager.js";
import {
  compileWorkflowStepsToPrompt,
  installWorkflowRecorderInPage,
  sanitizeRecordedUrl,
  uninstallWorkflowRecorderInPage,
} from "../extension/lib/workflow_recorder.js";
import { createPortClient } from "../extension/ui/port_client.js";
import {
  renderDiagnosticsOffline,
  renderWorkflowRecorderState,
  syncStatusLine,
} from "../extension/ui/views_renderer.js";
import { createVoiceController } from "../extension/ui/voice_controller.js";

async function withChrome(mock, fn) {
  const prev = globalThis.chrome;
  globalThis.chrome = mock;
  try {
    return await fn();
  } finally {
    globalThis.chrome = prev;
  }
}

// ---------------------------------------------------------------------------
// 1. manifest.json CSP
// ---------------------------------------------------------------------------

test("manifest.json CSP pins connect-src to 127.0.0.1 and validateLoopbackHubUrl canonicalizes localhost", () => {
  const manifest = JSON.parse(
    readFileSync(new URL("../extension/manifest.json", import.meta.url), "utf8")
  );
  const csp = manifest.content_security_policy?.extension_pages || "";
  assert.match(csp, /connect-src[^;]*ws:\/\/127\.0\.0\.1:\*/);
  assert.equal(csp.includes("localhost"), false);
  const loc = validateLoopbackHubUrl("ws://localhost:18765/ws/extension");
  assert.equal(loc.valid, true);
  assert.equal(loc.url, "ws://127.0.0.1:18765/ws/extension");
  const ip = validateLoopbackHubUrl("ws://127.0.0.1:18765/ws/extension");
  assert.equal(ip.valid, true);
  assert.equal(ip.url, "ws://127.0.0.1:18765/ws/extension");
});

// ---------------------------------------------------------------------------
// 2. workflow_recorder.js: contentEditable secret redaction, URL params,
//    checkbox click+toggle compaction, and synchronous flushedStep on uninstall
// ---------------------------------------------------------------------------

test("workflow_recorder: contentEditable sensitive field never leaks innerText into label and uninstall flushes pending input synchronously", () => {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevLoc = globalThis.location;
  const prevChrome = globalThis.chrome;
  const prevRecorder = globalThis.__agyWorkflowRecorder;

  const listeners = new Map();
  const sentMessages = [];

  globalThis.document = {
    addEventListener(type, fn) {
      listeners.set(type, fn);
    },
    removeEventListener(type) {
      listeners.delete(type);
    },
    querySelector: () => null,
    getElementById: () => null,
  };
  globalThis.window = {
    getComputedStyle: () => ({ webkitTextSecurity: "none", getPropertyValue: () => "" }),
  };
  globalThis.location = { href: "https://app.example.com/security" };
  globalThis.chrome = {
    runtime: {
      sendMessage: (msg) => sentMessages.push(msg),
    },
  };
  globalThis.__agyWorkflowRecorder = null;

  try {
    const installRes = installWorkflowRecorderInPage();
    assert.equal(installRes.ok, true);

    // 1. Sensitive contentEditable element with NO aria-label/placeholder (only id="otp-box"):
    //    innerText holds the secret code — must NEVER leak into `label` OR `value`!
    const secretCe = {
      nodeType: 1,
      tagName: "DIV",
      id: "otp-box",
      isContentEditable: true,
      isConnected: true,
      innerText: "SUPER_SECRET_OTP_998877",
      textContent: "SUPER_SECRET_OTP_998877",
      labels: [],
      ownerDocument: globalThis.document,
      getRootNode() {
        return this.ownerDocument;
      },
      getAttribute: (k) => (k === "id" ? "otp-box" : null),
    };
    listeners.get("change")({ isTrusted: true, target: secretCe });
    assert.equal(sentMessages.length, 1);
    const secretStep = sentMessages[0].step;
    assert.equal(secretStep.redacted, true);
    assert.equal(secretStep.value, "[ENTER_PASSWORD_MANUALLY]");
    assert.equal(secretStep.label.includes("SUPER_SECRET_OTP_998877"), false);

    // 2. Typing a raw API key into a generic non-sensitive input is also redacted!
    const genericInput = {
      nodeType: 1,
      tagName: "INPUT",
      id: "notes",
      isContentEditable: false,
      isConnected: true,
      value: "sk-proj-abcdefghijklmnopqrstuvwxyz123456",
      labels: [],
      ownerDocument: globalThis.document,
      getRootNode() {
        return this.ownerDocument;
      },
      getAttribute: (k) => (k === "id" ? "notes" : k === "type" ? "text" : null),
    };
    listeners.get("change")({ isTrusted: true, target: genericInput });
    assert.equal(sentMessages.length, 2);
    assert.equal(sentMessages[1].step.redacted, true);
    assert.equal(sentMessages[1].step.value, "[ENTER_PASSWORD_MANUALLY]");

    // 3. Pending input typed within 900ms is returned synchronously in uninstallWorkflowRecorderInPage().flushedStep!
    const searchBox = {
      nodeType: 1,
      tagName: "INPUT",
      id: "search",
      isContentEditable: false,
      isConnected: true,
      value: "hello macos",
      labels: [],
      ownerDocument: globalThis.document,
      getRootNode() {
        return this.ownerDocument;
      },
      getAttribute: (k) => (k === "id" ? "search" : k === "placeholder" ? "Search" : k === "type" ? "text" : null),
    };
    const countBefore = sentMessages.length;
    listeners.get("input")({ isTrusted: true, target: searchBox });
    const uninstallRes = uninstallWorkflowRecorderInPage();
    assert.equal(uninstallRes.ok, true);
    assert.ok(uninstallRes.flushedStep, "flushedStep must be returned synchronously on uninstall");
    assert.equal(uninstallRes.flushedStep.kind, "input");
    assert.equal(uninstallRes.flushedStep.value, "hello macos");
    assert.equal(uninstallRes.flushedStep.label, "Search");
    assert.equal(sentMessages.length, countBefore, "uninstall must return flushedStep without duplicating via sendMessage");
  } finally {
    globalThis.__agyWorkflowRecorder = prevRecorder;
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
    globalThis.location = prevLoc;
    globalThis.chrome = prevChrome;
  }
});

test("workflow_recorder: case-insensitive URL param redaction, secret value redaction, and click+toggle compaction", () => {
  const sanitized = sanitizeRecordedUrl(
    "https://app.example.com/cb?ID_TOKEN=secret1&Refresh_Token=secret2&Session_ID=s3&JWT=j4&Sig=s5&Client_Secret=c6&X-Amz-Signature=a7&page=3#frag"
  );
  for (const leaked of ["secret1", "secret2", "s3", "j4", "s5", "c6", "a7", "#frag"]) {
    assert.equal(sanitized.includes(leaked), false, `Must redact ${leaked} in ${sanitized}`);
  }
  assert.equal(sanitized.includes("page=3"), true);

  const prompt = compileWorkflowStepsToPrompt("settings-flow", [
    { kind: "navigate", url: "https://app.example.com/prefs?Token=TOPSECRET&tab=1" },
    { kind: "click", label: "Enable dark mode", selector: "#dark", url: "https://app.example.com/prefs?Token=TOPSECRET&tab=1" },
    { kind: "toggle", label: "Enable dark mode", selector: "#dark", value: "checked", url: "https://app.example.com/prefs?Token=TOPSECRET&tab=1" },
    {
      kind: "input",
      label: "Token Box",
      selector: "#box",
      value: "ghp_1234567890abcdefghij1234567890",
      redacted: false,
      url: "https://app.example.com/prefs?Token=TOPSECRET&tab=1",
    },
  ]);
  assert.equal(prompt.includes("TOPSECRET"), false);
  assert.equal(prompt.includes("ghp_1234567890"), false);
  assert.ok(prompt.includes("Navigate to https://app.example.com/prefs"));
  assert.equal(prompt.includes('Click "Enable dark mode"'), false, "redundant click before toggle must be compacted");
  assert.ok(prompt.includes('Set "Enable dark mode" to checked'));
  assert.ok(prompt.includes('Pause and ask the user to enter "Token Box" manually'));
});

// ---------------------------------------------------------------------------
// 3. tab_manager.js: undocked DevTools, 0 windows, pinned tabs,
//    ungroupAgentTabs preserving active Side Panel, multi-window, waitForTabComplete
// ---------------------------------------------------------------------------

test("tab_manager: resolveTargetTab falls back past undocked DevTools to normal windows and rejects cleanly on 0 windows", async () => {
  const normalTab = { id: 12, windowId: 2, active: true, url: "https://example.com/" };
  const queries = [];
  await withChrome(
    {
      tabs: {
        query: async (q) => {
          queries.push(q);
          // Undocked DevTools focused -> lastFocusedWindow + normal returns []
          if (q.lastFocusedWindow && q.windowType === "normal") return [];
          // Fallback to any open normal window succeeds!
          if (!q.lastFocusedWindow && q.windowType === "normal") return [normalTab];
          return [];
        },
      },
      windows: {
        getLastFocused: async (opts) => {
          assert.deepEqual(opts, { windowTypes: ["normal"] });
          return { id: 2, type: "normal" };
        },
      },
    },
    async () => {
      const resolved = await resolveTargetTab();
      assert.equal(resolved.id, 12);
      assert.equal(await isInLastFocusedWindow(2), true);
      assert.equal(await isInLastFocusedWindow(99), false);
    }
  );

  // macOS 0-window state: all queries return [] -> throws cleanly
  await withChrome(
    {
      tabs: { query: async () => [] },
    },
    async () => {
      await assert.rejects(resolveTargetTab(), /No active browser tab found/);
    }
  );
});

test("tab_manager: ungroupAgentTabs preserves active Side Panel tab, pinned tabs stay ungrouped, and multi-window groups do not clobber each other", async () => {
  const tabs = new Map([
    [1, { id: 1, windowId: 10, groupId: -1, active: true, pinned: false, url: "https://a.example/", title: "A" }],
    [2, { id: 2, windowId: 10, groupId: -1, active: false, pinned: false, url: "https://b.example/", title: "B" }],
    [3, { id: 3, windowId: 20, groupId: -1, active: true, pinned: false, url: "https://c.example/", title: "C" }],
    [4, { id: 4, windowId: 10, groupId: -1, active: false, pinned: true, url: "https://pinned.example/", title: "Pinned" }],
  ]);
  const groups = new Map();
  let nextGid = 700;
  const sidepanelCalls = [];
  const chromeMock = {
    storage: { session: { set: async () => {} }, local: { set: async () => {} } },
    sidePanel: { setOptions: async (opts) => sidepanelCalls.push(opts) },
    tabs: {
      get: async (id) => ({ ...tabs.get(id) }),
      query: async (q = {}) =>
        [...tabs.values()].filter(
          (t) =>
            (q.groupId == null || t.groupId === q.groupId) &&
            (q.windowId == null || t.windowId === q.windowId) &&
            (!q.active || t.active)
        ),
      group: async ({ tabIds, groupId }) => {
        const firstTab = tabs.get(tabIds[0]);
        let gid = groupId;
        if (gid == null) {
          gid = nextGid++;
          groups.set(gid, { id: gid, windowId: firstTab.windowId, title: "", color: "blue" });
        }
        for (const id of tabIds) tabs.get(id).groupId = gid;
        return gid;
      },
      ungroup: async (ids) => {
        for (const id of [].concat(ids)) tabs.get(id).groupId = -1;
      },
    },
    tabGroups: {
      get: async (gid) => {
        if (!groups.has(gid)) throw new Error("missing");
        return { ...groups.get(gid) };
      },
      query: async ({ windowId } = {}) =>
        [...groups.values()].filter((g) => windowId == null || g.windowId === windowId),
      update: async (gid, patch) => Object.assign(groups.get(gid), patch),
    },
  };

  await withChrome(chromeMock, async () => {
    const state = createSwState();
    const policy = new ExtensionPolicy();

    // Pinned web tab must NOT be passed to chrome.tabs.group()
    assert.equal(await highlightWorkingTab(state, policy, 4, { forceJoin: true }), false);
    assert.equal(tabs.get(4).groupId, -1);

    // Group tabs in Window 10 and Window 20 under the same session — Window 20 must NOT overwrite Window 10!
    assert.equal(await highlightWorkingTab(state, policy, 1), true);
    assert.equal(await highlightWorkingTab(state, policy, 2), true);
    assert.equal(await highlightWorkingTab(state, policy, 3), true);
    const gidWin10 = tabs.get(1).groupId;
    const gidWin20 = tabs.get(3).groupId;
    assert.notEqual(gidWin10, gidWin20);

    // syncSidepanelScope keeps BOTH Window 10 and Window 20 tabs enabled!
    await syncSidepanelScope(state);
    assert.equal(state.sidepanelEnabledTabs.has(1), true);
    assert.equal(state.sidepanelEnabledTabs.has(3), true);

    // getSessionTabStripPayload filters strictly to the requested window!
    const strip10 = await getSessionTabStripPayload(state, policy, 10);
    const strip20 = await getSessionTabStripPayload(state, policy, 20);
    assert.deepEqual(strip10.groupedTabs.map((t) => t.id).sort(), [1, 2]);
    assert.deepEqual(strip20.groupedTabs.map((t) => t.id), [3]);

    // Connected Side Panel in Window 10: ungroupAgentTabs MUST NOT disable Side Panel on active Tab 1!
    const fakePort = { postMessage() {} };
    state.sidepanelPorts.add(fakePort);
    state.portWindowIds.set(fakePort, 10);
    sidepanelCalls.length = 0;

    await ungroupAgentTabs(state, policy);
    assert.equal(tabs.get(1).groupId, -1);
    assert.equal(tabs.get(2).groupId, -1);
    assert.equal(state.pinnedNonWebSidepanelTabs.has(1), true, "active Side Panel tab must be preserved");
    assert.equal(
      sidepanelCalls.some((c) => c.tabId === 1 && c.enabled === false),
      false,
      "must never slam Side Panel shut on active tab 1"
    );
    assert.equal(
      sidepanelCalls.some((c) => c.tabId === 2 && c.enabled === false),
      true,
      "background tab 2 may be disabled cleanly"
    );

    // pruneRemovedGroup cleans ownedGroupIds
    state.ownedGroupIds.add(999);
    pruneRemovedGroup(state, 999);
    assert.equal(state.ownedGroupIds.has(999), false);
  });
});

test("tab_manager: waitForTabComplete reports closed status when tab is removed mid-navigation", async () => {
  let removedListener = null;
  let updatedRemoved = false;
  let removedRemoved = false;
  await withChrome(
    {
      tabs: {
        get: async (id) => ({ id, url: "https://example.com/", status: "loading" }),
        onUpdated: {
          addListener: () => {},
          removeListener: () => {
            updatedRemoved = true;
          },
        },
        onRemoved: {
          addListener: (fn) => {
            removedListener = fn;
          },
          removeListener: () => {
            removedRemoved = true;
          },
        },
      },
    },
    async () => {
      const p = waitForTabComplete(42, 5000);
      await new Promise((r) => setTimeout(r, 10));
      removedListener(42);
      const res = await p;
      assert.equal(res.status, "closed");
      assert.equal(res.closed, true);
      assert.equal(updatedRemoved, true);
      assert.equal(removedRemoved, true);
    }
  );
});

// ---------------------------------------------------------------------------
// 4. protocol.js: hub_keepalive respecting _shouldReconnect, configure() guard,
//    and fetchNativePairingInfo detailed lastError reporting
// ---------------------------------------------------------------------------

test("protocol: handleKeepaliveAlarm respects _shouldReconnect=false and active backoff, and configure() resets _connectingGuard", async () => {
  const client = new HubSocketClient({ rolePrefix: "bg", onMessage: () => {}, onStatus: () => {} });
  let connectCalls = 0;
  client.connect = async () => {
    connectCalls += 1;
  };
  client.configure("ws://127.0.0.1:18765/ws/extension", "tok-123");

  // 1. After 4401/4402/4403 or disconnect: _shouldReconnect is false -> keepalive MUST NOT reconnect
  client._shouldReconnect = false;
  assert.equal(client.handleKeepaliveAlarm(), "stopped");
  assert.equal(connectCalls, 0);

  // 2. While exponential backoff timer is active and not yet due -> keepalive MUST NOT override backoff
  client._shouldReconnect = true;
  client._reconnectTimer = 12345;
  client._reconnectDueAt = Date.now() + 60_000;
  assert.equal(client.handleKeepaliveAlarm(), "backoff");
  assert.equal(connectCalls, 0);

  // 3. configure() resets stuck _connectingGuard cleanly
  client._connectingGuard = true;
  client.configure("ws://localhost:18765/ws/extension", "tok-456");
  assert.equal(client._connectingGuard, false);
});

test("protocol: fetchNativePairingInfo surfaces chrome.runtime.lastError in detailed mode while keeping null default", async () => {
  await withChrome(
    {
      runtime: {
        lastError: { message: "Access to the specified native messaging host is forbidden." },
        sendNativeMessage: (_host, _msg, cb) => cb(undefined),
      },
    },
    async () => {
      const legacy = await fetchNativePairingInfo();
      assert.equal(legacy, null);
      assert.match(getLastNativePairingError(), /forbidden/i);

      const detailed = await fetchNativePairingInfo({ detailed: true });
      assert.equal(detailed.ok, false);
      assert.match(detailed.error, /forbidden/i);
    }
  );
});

// ---------------------------------------------------------------------------
// 5. sw_state.js: separate swSession / swChatTranscript persistence
// ---------------------------------------------------------------------------

test("sw_state: persists turnStartedAtMs, currentPlan, and hubStopped even if swChatTranscript hits quota", async () => {
  const sessionStore = {};
  await withChrome(
    {
      storage: {
        session: {
          set: async (obj) => {
            if ("swChatTranscript" in obj && obj.swChatTranscript.length > 50) {
              throw new Error("QUOTA_BYTES quota exceeded");
            }
            Object.assign(sessionStore, obj);
          },
          get: async (keys) => {
            const out = {};
            for (const k of keys) out[k] = sessionStore[k];
            return out;
          },
        },
      },
    },
    async () => {
      const st1 = createSwState();
      st1.activeTurnRunning = true;
      st1.turnStartedAtMs = 1700000000000;
      st1.currentPlan = [{ step: "Inspect form", status: "in_progress" }];
      st1.hubStopped = true;
      st1.chatTranscript = Array.from({ length: 80 }, (_, i) => ({ role: "user", text: `m${i}` }));
      persistSessionState(st1);
      await new Promise((r) => setTimeout(r, 10));

      const st2 = createSwState();
      await hydrateSessionState(st2);
      assert.equal(st2.turnStartedAtMs, 1700000000000);
      assert.deepEqual(st2.currentPlan, [{ step: "Inspect form", status: "in_progress" }]);
      assert.equal(st2.hubStopped, true);
      assert.equal(st2.chatTranscript.length, 20, "fallback saved last 20 messages cleanly");
    }
  );
});

// ---------------------------------------------------------------------------
// 6. sidepanel_bridge.js: offline policy_update does not mutate localAllowEvaluateJs
// ---------------------------------------------------------------------------

test("sidepanel_bridge: offline policy_update refuses to persist localAllowEvaluateJs and returns policy_update_failed", async () => {
  const local = {};
  const connectListeners = [];
  await withChrome(
    {
      runtime: {
        id: "test-ext",
        getURL: (p) => `chrome-extension://test-ext/${p}`,
        onConnect: { addListener: (fn) => connectListeners.push(fn) },
      },
      storage: {
        local: {
          get: async () => ({ ...local }),
          set: async (o) => Object.assign(local, o),
        },
        session: { get: async () => ({}), set: async () => {} },
      },
      tabs: { query: async () => [] },
    },
    async () => {
      const state = createSwState();
      state.bootstrapDone = true;
      const policy = new ExtensionPolicy();
      const hub = { authenticated: false, send: () => false };
      registerSidepanelBridge({ state, policy, cdp: { attachedTabs: new Set() }, hub }, {
        performEmergencyStopCleanup: async () => {},
      });
      const portListeners = [];
      const port = {
        name: "sidepanel",
        sender: { id: "test-ext", url: "chrome-extension://test-ext/sidepanel.html" },
        posted: [],
        postMessage(m) {
          this.posted.push(m);
        },
        onMessage: { addListener: (fn) => portListeners.push(fn) },
        onDisconnect: { addListener: () => {} },
      };
      for (const fn of connectListeners) fn(port);
      for (const fn of portListeners) await fn({ type: "policy_update", allow_evaluate_js: true });
      assert.equal(state.localAllowEvaluateJs, false);
      assert.equal(policy.allowEvaluateJs, false);
      assert.equal(local.localAllowEvaluateJs, undefined);
      assert.ok(port.posted.some((m) => m.type === "policy_update_failed"));
    }
  );
});

// ---------------------------------------------------------------------------
// 7. voice_controller.js & views_renderer.js & port_client.js
// ---------------------------------------------------------------------------

test("voice_controller: breaks infinite popup loop, gives macOS TCC guidance, handles partial missing-model, and resets downloadingModel", async () => {
  const prevWin = globalThis.window;
  const prevNav = globalThis.navigator;
  const prevChrome = globalThis.chrome;
  const prevMR = globalThis.MediaRecorder;
  const prevFR = globalThis.FileReader;

  let popupCreates = 0;
  let gumMode = "system_denied";
  const messages = [];
  const sent = [];
  let micClick = null;

  const fakeEl = (extra = {}) => {
    const cls = new Set();
    return {
      classList: {
        add: (...c) => c.forEach((x) => cls.add(x)),
        remove: (...c) => c.forEach((x) => cls.delete(x)),
        contains: (c) => cls.has(c),
        toggle: (c, f) => (f === true ? cls.add(c) : f === false ? cls.delete(c) : cls.has(c) ? cls.delete(c) : cls.add(c)),
      },
      setAttribute() {},
      removeAttribute() {},
      addEventListener() {},
      title: "",
      textContent: "",
      children: [],
      ...extra,
    };
  };

  globalThis.window = {};
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      platform: "MacIntel",
      mediaDevices: {
        getUserMedia: async () => {
          if (gumMode === "system_denied") {
            const e = new Error("Permission denied by system");
            e.name = "NotAllowedError";
            throw e;
          }
          if (gumMode === "chrome_denied") {
            const e = new Error("Permission dismissed");
            e.name = "NotAllowedError";
            throw e;
          }
          return { getTracks: () => [{ stop() {} }] };
        },
      },
    },
  });
  globalThis.MediaRecorder = class {
    static isTypeSupported() {
      return true;
    }
    constructor() {
      this.state = "inactive";
      this.mimeType = "audio/webm";
    }
    start() {
      this.state = "recording";
    }
    stop() {
      this.state = "inactive";
    }
  };
  globalThis.FileReader = class {
    readAsDataURL() {
      this.result = "data:audio/webm;base64,AAAA";
      setImmediate(() => this.onloadend());
    }
  };
  globalThis.chrome = {
    runtime: { onMessage: { addListener() {} }, getURL: (p) => p },
    windows: {
      create: (opts) => {
        popupCreates += 1;
        assert.equal(opts.width, 420);
        assert.equal(opts.height, 300);
      },
    },
  };

  try {
    const statusLine = fakeEl();
    statusLine.classList.add("hidden");
    const els = {
      micBtn: fakeEl({
        addEventListener: (ev, fn) => {
          if (ev === "click") micClick = fn;
        },
      }),
      voiceBar: fakeEl(),
      voiceBarLabel: fakeEl(),
      voiceCancelBtn: fakeEl(),
      voiceDoneBtn: fakeEl(),
      turnState: fakeEl(),
      statusText: fakeEl(),
      statusLine,
      promptInput: fakeEl({ value: "", focus() {} }),
      voiceEq: fakeEl(),
    };
    const vc = createVoiceController({
      els,
      sendToBg: (m) => sent.push(m),
      autoGrowTextarea: () => {},
      showTransientNotice: () => {},
      appendMessage: (role, text) => messages.push({ role, text }),
      onSubmitPrompt: () => {},
      getIsTurnRunning: () => false,
    });
    vc.bindEvents();

    // 1. macOS TCC system denial skips popup and gives System Settings instructions
    await vc.startVoiceInput();
    assert.equal(popupCreates, 0);
    assert.match(messages.at(-1).text, /System Settings.*Privacy & Security.*Microphone/);
    assert.equal(statusLine.classList.contains("hidden"), false, "statusLine must become visible");

    // 2. Chrome-level denial opens popup ONCE; 2nd click does NOT spawn an infinite popup loop
    gumMode = "chrome_denied";
    micClick();
    await new Promise((r) => setImmediate(r));
    assert.equal(popupCreates, 1);
    micClick();
    await new Promise((r) => setImmediate(r));
    assert.equal(popupCreates, 1, "2nd click must show Chrome settings recovery instead of looping popups");
    assert.match(messages.at(-1).text, /chrome:\/\/settings\/content\/microphone/);

    // 3. Partial missing-model response stops listening immediately and surfaces consent prompt;
    //    resetVoiceState clears downloadingModel cleanly!
    gumMode = "ok";
    await vc.startVoiceInput();
    assert.equal(vc.isListening(), true);
    vc.handleVoiceTranscript({
      type: "voice_transcript",
      partial: true,
      ok: false,
      code: "voice_model_download_required",
      model: "base.en",
      error: "Needs one-time model download.",
    });
    assert.equal(vc.isListening(), false);
    assert.match(messages.at(-1).text, /one-time model download/);
    vc.requestModelDownload();
    assert.equal(vc.isDownloadingModel(), true);
    vc.resetVoiceState();
    assert.equal(vc.isDownloadingModel(), false);
    vc.handlePageHide();
  } finally {
    globalThis.window = prevWin;
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: prevNav });
    globalThis.chrome = prevChrome;
    globalThis.MediaRecorder = prevMR;
    globalThis.FileReader = prevFR;
  }
});

test("views_renderer: syncStatusLine, renderWorkflowRecorderState discard, and renderDiagnosticsOffline", () => {
  const prevDoc = globalThis.document;
  globalThis.document = {
    createElement: () => ({
      className: "",
      textContent: "",
      children: [],
      append(...n) {
        this.children.push(...n);
      },
      appendChild(n) {
        this.children.push(n);
      },
    }),
  };
  try {
    const cls = new Set(["hidden"]);
    const statusLine = {
      classList: {
        toggle: (c, f) => (f ? cls.add(c) : cls.delete(c)),
        contains: (c) => cls.has(c),
      },
    };
    const els = {
      statusLine,
      statusText: { textContent: "Connected (Mutual HMAC verified)" },
      turnState: { textContent: "Idle" },
      wfFeedback: { textContent: "" },
      diagSummary: { textContent: "", children: [], appendChild(n) { this.children.push(n); } },
      diagIssuesList: { textContent: "", children: [], appendChild(n) { this.children.push(n); } },
      diagTurnsList: { textContent: "", children: [], appendChild(n) { this.children.push(n); } },
      auditList: { textContent: "", children: [], appendChild(n) { this.children.push(n); } },
    };
    syncStatusLine(els);
    assert.equal(statusLine.classList.contains("hidden"), true);
    els.turnState.textContent = "Downloading speech model...";
    syncStatusLine(els);
    assert.equal(statusLine.classList.contains("hidden"), false);

    renderWorkflowRecorderState(
      els,
      { active: false, steps: [], discarded: true, savedShortcut: null },
      { wasActive: true, gifRecordingActive: false }
    );
    assert.equal(els.wfFeedback.textContent, "Recording discarded.");

    renderDiagnosticsOffline(els, "Hub offline");
    assert.equal(els.diagIssuesList.children[0].textContent, "Hub offline");
    assert.equal(els.auditList.children[0].textContent, "Hub offline");
  } finally {
    globalThis.document = prevDoc;
  }
});

test("port_client: stops reconnecting when extension context is invalidated and sends port_hello asynchronously", async () => {
  const sent = [];
  let connects = 0;
  let discFn = null;
  const runtime = {
    id: "ext-live",
    connect: () => {
      connects += 1;
      return {
        postMessage: (m) => sent.push(m),
        onMessage: { addListener: () => {} },
        onDisconnect: { addListener: (fn) => (discFn = fn) },
      };
    },
  };
  await withChrome(
    {
      windows: { getCurrent: (cb) => cb({ id: 55 }) },
      runtime,
    },
    async () => {
      const client = createPortClient({ onMessage: () => {} });
      client.connect();
      await Promise.resolve();
      assert.deepEqual(sent, [{ type: "port_hello", windowId: 55 }]);

      // Invalidate runtime.id -> disconnect must NOT schedule further reconnects
      runtime.id = undefined;
      discFn();
      await new Promise((r) => setTimeout(r, 50));
      assert.equal(connects, 1);
    }
  );
});
