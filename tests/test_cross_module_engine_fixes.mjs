// Regression suite for Fix Worker A: all 17 cross-module CDP, Tool Engine,
// TabRegistry, TabEvents, LocalNetworkGuard & Workflow Replayer hardening fixes.
import assert from "node:assert/strict";
import test from "node:test";

import { CdpManager } from "../extension/lib/cdp.js";
import * as cdpEvents from "../extension/lib/cdp/events.js";
import * as cdpInput from "../extension/lib/cdp/input.js";
import { LocalNetworkGuard } from "../extension/lib/local_network_guard.js";
import { ExtensionPolicy } from "../extension/lib/policy.js";
import { createSwState } from "../extension/lib/sw_state.js";
import { handleTabActivated, handleTabReplaced } from "../extension/lib/tab_events.js";
import { getTabRegistry, scheduledScopeKey } from "../extension/lib/tab_registry.js";
import { executeTool } from "../extension/lib/tool_executor.js";
import {
  createChromeStepExecutor,
  replayWorkflowDeterministic,
} from "../extension/lib/workflow_replayer.js";

async function withGlobals(overrides, fn) {
  const saved = new Map();
  for (const [k, v] of Object.entries(overrides)) {
    saved.set(k, Object.prototype.hasOwnProperty.call(globalThis, k) ? globalThis[k] : Symbol.for("missing"));
    globalThis[k] = v;
  }
  try {
    return await fn();
  } finally {
    for (const [k, v] of saved.entries()) {
      if (v === Symbol.for("missing")) delete globalThis[k];
      else globalThis[k] = v;
    }
  }
}

function makeFakePngBase64(width = 400, height = 200) {
  const bytes = new Uint8Array(24);
  bytes.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
  const view = new DataView(bytes.buffer);
  view.setUint32(16, width, false);
  view.setUint32(20, height, false);
  return Buffer.from(bytes).toString("base64");
}

// ---------------------------------------------------------------------------
// [P1-1] browser_read_network_body enforces SOP & sensitive-domain approval in unattended mode
// ---------------------------------------------------------------------------

test("P1-1: browser_read_network_body requires approval for cross-origin & sensitive bodies in unattended mode, while allowing same-origin", async () => {
  const cdp = new CdpManager({ policy: new ExtensionPolicy({ mode: "unattended" }) });
  const tabId = 101;
  cdp.attachedTabs.add(tabId);
  cdp.tabHosts.set(tabId, "https://app.example");
  cdp.networkLogs.set(
    tabId,
    new Map([
      [
        "req_same",
        {
          requestId: "req_same",
          url: "https://app.example/api/data",
          origin: "https://app.example",
          mimeType: "application/json",
        },
      ],
      [
        "req_xorigin",
        {
          requestId: "req_xorigin",
          url: "https://other.example/secret",
          origin: "https://app.example",
          mimeType: "application/json",
        },
      ],
      [
        "req_sens",
        {
          requestId: "req_sens",
          url: "https://mail.google.com/mail/u/0/api",
          origin: "https://app.example",
          mimeType: "application/json",
        },
      ],
    ])
  );
  cdp.send = async (_tid, method, params) => {
    if (method === "Network.getResponseBody") {
      return { body: `{"id":"${params.requestId}"}`, base64Encoded: false };
    }
    return {};
  };

  const tab = { id: tabId, windowId: 1, url: "https://app.example/home", active: true, status: "complete" };
  await withGlobals(
    {
      chrome: {
        tabs: { get: async () => tab, query: async () => [tab] },
      },
    },
    async () => {
      const ctx = { state: createSwState(), policy: cdp.policy, cdp, hub: {} };

      // Same-origin non-sensitive body stays auto-allowed in unattended mode
      const sameRes = await executeTool(ctx, "browser_read_network_body", { tab_id: tabId, request_id: "req_same" });
      assert.equal(sameRes.needsApproval, undefined);
      assert.match(sameRes.result.body, /req_same/);

      // Cross-origin body MUST request approval even in unattended mode
      const xRes = await executeTool(ctx, "browser_read_network_body", { tab_id: tabId, request_id: "req_xorigin" });
      assert.equal(xRes.needsApproval, true);
      assert.match(xRes.error, /Cross-origin/i);

      // Sensitive-domain body MUST request approval even in unattended mode
      const sRes = await executeTool(ctx, "browser_read_network_body", { tab_id: tabId, request_id: "req_sens" });
      assert.equal(sRes.needsApproval, true);
      assert.match(sRes.error, /Sensitive-domain/i);

      // Explicitly approved cross-origin body succeeds
      const approvedRes = await executeTool(
        ctx,
        "browser_read_network_body",
        { tab_id: tabId, request_id: "req_xorigin" },
        { approvedByUser: true }
      );
      assert.equal(approvedRes.needsApproval, undefined);
      assert.match(approvedRes.result.body, /req_xorigin/);
    }
  );
});

// ---------------------------------------------------------------------------
// [P1-2] Visual secret-field pixel masking uses shot.region_css on zoom/region captures
// ---------------------------------------------------------------------------

test("P1-2: browser_zoom_screenshot masks secret rects relative to shot.region_css coordinates", async () => {
  const fillRectCalls = [];
  const pngB64 = makeFakePngBase64(400, 200);
  const tab = { id: 102, windowId: 1, url: "https://app.example/login", active: true, status: "complete" };

  class FakeOffscreenCanvas {
    constructor(w, h) {
      this.width = w;
      this.height = h;
    }
    getContext() {
      return {
        fillStyle: "",
        drawImage() {},
        fillRect(x, y, w, h) {
          fillRectCalls.push({ x, y, w, h });
        },
      };
    }
    async convertToBlob() {
      return new Blob([Uint8Array.from(Buffer.from(pngB64, "base64"))], { type: "image/png" });
    }
  }

  const cdp = {
    attachedTabs: new Set([102]),
    getPendingDialog: () => null,
    ensureAttached: async () => false,
    captureZoomScreenshot: async () => ({
      image_base64: pngB64,
      mime_type: "image/png",
      region_css: { x: 400, y: 300, width: 200, height: 100 },
      viewport: { css_width: 1280, css_height: 800 },
      image_size: { width: 400, height: 200 },
      scale: 2.0,
    }),
  };

  await withGlobals(
    {
      OffscreenCanvas: FakeOffscreenCanvas,
      createImageBitmap: async () => ({ width: 400, height: 200, close() {} }),
      chrome: {
        tabs: {
          get: async () => tab,
          query: async () => [tab],
          sendMessage: async (_tid, msg) => {
            if (msg?.op === "ping") return { ok: true };
            if (msg?.op === "mask_secrets") return { ok: true };
            if (msg?.op === "collect_secret_rects") {
              return {
                ok: true,
                rects: [{ left: 420, top: 310, width: 100, height: 20 }],
                scrollX: 0,
                scrollY: 0,
                viewportWidth: 1280,
                viewportHeight: 800,
              };
            }
            return { ok: true };
          },
        },
        scripting: {
          executeScript: async () => [{ result: { ok: true } }],
        },
      },
    },
    async () => {
      const ctx = { state: createSwState(), policy: new ExtensionPolicy(), cdp, hub: {} };
      const out = await executeTool(ctx, "browser_zoom_screenshot", {
        tab_id: 102,
        x0: 400,
        y0: 300,
        x1: 600,
        y1: 400,
        coordinate_space: "css_pixels",
        scale: 2.0,
      });
      assert.equal(out.result.masked_secret_fields, 1);
      assert.equal(fillRectCalls.length, 1);
      // (420 - 400 - 2) * 2 = 36, (310 - 300 - 2) * 2 = 16, (100 + 4) * 2 = 208, (20 + 4) * 2 = 48
      assert.deepEqual(fillRectCalls[0], { x: 36, y: 16, w: 208, h: 48 });
    }
  );
});

// ---------------------------------------------------------------------------
// [P1-3] CDP finally blocks guard attachedTabs + uploadViaFileChooser cleans up on throw
// ---------------------------------------------------------------------------

test("P1-3: CDP finally blocks do not re-attach detached tabs and uploadViaFileChooser cleans waiters/timer on throw", async () => {
  const sentMethods = [];
  const cdp = new CdpManager({ policy: new ExtensionPolicy() });
  const tabId = 103;
  cdp.attachedTabs.add(tabId);
  cdp.ownWorlds.set(tabId, new Map([[1, { id: 1, uniqueId: "u1", frameId: "f1" }]]));

  // 1. ownHostNodeIds: if tab detaches mid-body, finally must NOT call Runtime.releaseObjectGroup
  cdp.send = async (tid, method) => {
    sentMethods.push(method);
    if (method === "Runtime.evaluate") {
      cdp.attachedTabs.delete(tid);
      throw new Error("detached");
    }
    return {};
  };
  await cdpEvents.ownHostNodeIds(cdp, tabId);
  assert.equal(sentMethods.includes("Runtime.releaseObjectGroup"), false);

  // 2. setFileInputByAttr: if tab detaches during search, finally must NOT call DOM.discardSearchResults
  sentMethods.length = 0;
  cdp.attachedTabs.add(tabId);
  cdp._ensureDomain = async () => {};
  cdp.send = async (tid, method) => {
    sentMethods.push(method);
    if (method === "DOM.performSearch") return { searchId: "s1", resultCount: 1 };
    if (method === "DOM.getSearchResults") {
      cdp.attachedTabs.delete(tid);
      throw new Error("detached");
    }
    if (method === "DOM.getDocument") throw new Error("detached");
    return {};
  };
  await assert.rejects(cdpInput.setFileInputByAttr(cdp, tabId, "data-agy-file", "tok", ["/tmp/a.txt"]));
  assert.equal(sentMethods.includes("DOM.discardSearchResults"), false);

  // 3. uploadViaFileChooser: if Page.setInterceptFileChooserDialog({enabled:true}) throws after detach,
  //    waiters + timer are cleaned up and enabled:false is NOT sent to the detached tab.
  sentMethods.length = 0;
  cdp.attachedTabs.add(tabId);
  cdp.send = async (tid, method, params) => {
    sentMethods.push([method, params]);
    if (method === "Page.setInterceptFileChooserDialog" && params?.enabled === true) {
      cdp.attachedTabs.delete(tid);
      throw new Error("tab detached");
    }
    return {};
  };
  await assert.rejects(
    cdpInput.uploadViaFileChooser(cdp, tabId, async () => ({}), ["/tmp/a.txt"], { timeoutMs: 2000 }),
    /tab detached/
  );
  assert.equal(cdp._fileChooserWaiters.has(tabId), false, "_fileChooserWaiters must be cleaned up");
  assert.equal(cdp._dialogWaiters.has(tabId), false, "_dialogWaiters must be cleaned up");
  assert.equal(
    sentMethods.some(([m, p]) => m === "Page.setInterceptFileChooserDialog" && p?.enabled === false),
    false,
    "must not call setInterceptFileChooserDialog(false) on detached tab"
  );
});

// ---------------------------------------------------------------------------
// [P1-4] Stale tabHosts cleared on detachForDeniedNavigation & re-synced on ensureAttached
// ---------------------------------------------------------------------------

test("P1-4: detachForDeniedNavigation clears tabHosts/navRequests and ensureAttached re-syncs live origin and purges cross-origin logs", async () => {
  let tabUrl = "https://origin-a.example/page1";
  let listeners = {};
  const chromeFake = {
    runtime: { id: "ext-test" },
    debugger: {
      attach: async () => {},
      detach: async () => {},
      sendCommand: async (_t, method) => {
        if (method === "Page.getFrameTree") return { frameTree: { frame: { id: "F1", url: tabUrl } } };
        return {};
      },
      getTargets: async () => [],
      onEvent: { addListener: (fn) => (listeners.event = fn) },
      onDetach: { addListener: (fn) => (listeners.detach = fn) },
    },
    tabs: {
      onRemoved: { addListener: () => {} },
      get: async (id) => ({ id, url: tabUrl, windowId: 1 }),
    },
  };

  await withGlobals({ chrome: chromeFake }, async () => {
    const cdp = new CdpManager({ policy: new ExtensionPolicy() });
    await cdp.ensureAttached(104);
    assert.equal(cdp.tabHosts.get(104), "https://origin-a.example");
    listeners.event({ tabId: 104 }, "Runtime.consoleAPICalled", {
      type: "log",
      args: [{ type: "string", value: "SECRET_FROM_A" }],
    });
    listeners.event({ tabId: 104 }, "Network.requestWillBeSent", {
      requestId: "rA",
      type: "Fetch",
      request: { url: "https://origin-a.example/token", method: "GET" },
    });
    assert.equal(cdp.getConsoleEntries(104).length, 1);
    assert.equal(cdp.getNetworkEntries(104).length, 1);

    // Plain detach while tab stays on same origin: re-attach keeps same-origin logs (T5)
    await cdp.detach(104);
    await cdp.ensureAttached(104);
    assert.equal(cdp.getConsoleEntries(104).length, 1);
    assert.equal(cdp.getNetworkEntries(104).length, 1);

    // Plain detach, then tab navigates cross-origin to origin-b while detached, then re-attach:
    // tabHosts MUST update to origin-b and purge origin-a logs so nothing bleeds!
    await cdp.detach(104);
    tabUrl = "https://origin-b.example/dashboard";
    await cdp.ensureAttached(104);
    assert.equal(cdp.tabHosts.get(104), "https://origin-b.example");
    assert.equal(cdp.getConsoleEntries(104, "all", 50, { includeAllOrigins: true }).length, 0);
    assert.equal(cdp.getNetworkEntries(104, { includeAllOrigins: true }).length, 0);

    // New events on origin-b are tagged with origin-b, NOT stale origin-a
    listeners.event({ tabId: 104 }, "Runtime.consoleAPICalled", {
      type: "log",
      args: [{ type: "string", value: "HELLO_B" }],
    });
    const conB = cdp.getConsoleEntries(104);
    assert.equal(conB.length, 1);
    assert.equal(conB[0].origin, "https://origin-b.example");

    // detachForDeniedNavigation clears tabHosts & navRequests too
    cdp._noteNavigationRequest(104, true);
    assert.ok(cdp.navRequests.has(104));
    await cdp.detachForDeniedNavigation(104);
    assert.equal(cdp.tabHosts.has(104), false);
    assert.equal(cdp.navRequests.has(104), false);
  });
});

// ---------------------------------------------------------------------------
// [P1-5] External MCP browser_tab_group protects user groups & sensitive domains
// ---------------------------------------------------------------------------

test("P1-5: external MCP browser_tab_group refuses ungrouping or hijacking unowned user groups and sensitive tabs", async () => {
  const tabs = new Map([
    [1, { id: 1, windowId: 10, url: "https://example.com/a", groupId: 777 }], // user's unowned personal group
    [2, { id: 2, windowId: 10, url: "https://mail.google.com/mail/u/0/", groupId: -1 }], // sensitive domain
    [3, { id: 3, windowId: 10, url: "https://example.com/b", groupId: 888 }], // owned MCP group
  ]);
  let ungrouped = [];
  let grouped = [];
  const state = createSwState();
  state.ownedGroupIds.add(888);
  const reg = getTabRegistry(state);
  reg.setWorkspaceGroup("mcp:client-1", 888, { windowId: 10, title: "MCP", color: "blue" });
  reg.registerWorkspaceTab("mcp:client-1", 3, { created: true, windowId: 10, groupId: 888 });

  await withGlobals(
    {
      chrome: {
        tabs: {
          get: async (id) => {
            const t = tabs.get(id);
            if (!t) throw new Error("missing");
            return { ...t };
          },
          query: async () => [...tabs.values()],
          ungroup: async (ids) => ungrouped.push(...ids),
          group: async ({ tabIds }) => {
            grouped.push(...tabIds);
            return 888;
          },
        },
        tabGroups: {
          get: async (id) => ({ id, windowId: 10, title: id === 888 ? "MCP" : "User" }),
          query: async () => [],
          update: async () => ({}),
        },
      },
    },
    async () => {
      const ctx = { state, policy: new ExtensionPolicy(), cdp: { attachedTabs: new Set() }, hub: {} };

      // Cannot ungroup a user's unowned personal group
      await assert.rejects(
        executeTool(ctx, "browser_tab_group", { action: "ungroup", tab_ids: [1], _session_scope: "mcp:client-1" }, { source: "mcp" }),
        /not owned by Antigravity/i
      );
      assert.deepEqual(ungrouped, []);

      // Cannot hijack a tab already in a user's unowned personal group
      await assert.rejects(
        executeTool(ctx, "browser_tab_group", { action: "group", tab_ids: [1], _session_scope: "mcp:client-1" }, { source: "mcp" }),
        /user tab group not owned by Antigravity/i
      );
      assert.deepEqual(grouped, []);

      // Cannot group an unapproved sensitive-domain tab
      await assert.rejects(
        executeTool(ctx, "browser_tab_group", { action: "group", tab_ids: [2], _session_scope: "mcp:client-1" }, { source: "mcp" }),
        /sensitive-domain/i
      );
      assert.deepEqual(grouped, []);

      // Can ungroup its own owned group tab
      const okUngroup = await executeTool(
        ctx,
        "browser_tab_group",
        { action: "ungroup", tab_ids: [3], _session_scope: "mcp:client-1" },
        { source: "mcp" }
      );
      assert.deepEqual(okUngroup.result.ungrouped, [3]);
      assert.deepEqual(ungrouped, [3]);
    }
  );
});

// ---------------------------------------------------------------------------
// [P1-6] browser_clipboard prevents delimiter collisions & cross-session eviction
// ---------------------------------------------------------------------------

test("P1-6: browser_clipboard prevents colon delimiter collisions, isolates scopes via callerPrincipal, and enforces per-scope eviction caps", async () => {
  const ctx = { state: createSwState(), policy: new ExtensionPolicy(), cdp: { getPendingDialog: () => null }, hub: {} };

  // Delimiter collision test: ("sidepanel", "chat_1:draft") vs ("sidepanel:chat_1", "draft")
  await executeTool(ctx, "browser_clipboard", {
    action: "write",
    slot: "chat_1:draft",
    text: "FROM_SIDEPANEL",
    _session_scope: "sidepanel",
  });
  await executeTool(ctx, "browser_clipboard", {
    action: "write",
    slot: "draft",
    text: "FROM_CHAT_1",
    _session_scope: "sidepanel:chat_1",
  });

  const r1 = await executeTool(ctx, "browser_clipboard", {
    action: "read",
    slot: "chat_1:draft",
    _session_scope: "sidepanel",
  });
  const r2 = await executeTool(ctx, "browser_clipboard", {
    action: "read",
    slot: "draft",
    _session_scope: "sidepanel:chat_1",
  });
  assert.equal(r1.result.text, "FROM_SIDEPANEL");
  assert.equal(r2.result.text, "FROM_CHAT_1");

  // Without _session_scope, distinct chatIds do NOT collapse onto shared "default"
  await executeTool(ctx, "browser_clipboard", { action: "write", slot: "note", text: "A_NOTE" }, { source: "sidepanel", chatId: "chat_alpha" });
  const betaRead = await executeTool(ctx, "browser_clipboard", { action: "read", slot: "note" }, { source: "sidepanel", chatId: "chat_beta" });
  assert.equal(betaRead.result.exists, false);

  // Per-scope cap prevents one noisy session from evicting another session's slots
  await executeTool(ctx, "browser_clipboard", {
    action: "write",
    slot: "precious",
    text: "KEEP_ME",
    _session_scope: "sess_victim",
  });
  for (let i = 0; i < 80; i += 1) {
    await executeTool(ctx, "browser_clipboard", {
      action: "write",
      slot: `spam_${i}`,
      text: `v${i}`,
      _session_scope: "sess_noisy",
    });
  }
  const victimRead = await executeTool(ctx, "browser_clipboard", {
    action: "read",
    slot: "precious",
    _session_scope: "sess_victim",
  });
  assert.equal(victimRead.result.exists, true);
  assert.equal(victimRead.result.text, "KEEP_ME");
});

// ---------------------------------------------------------------------------
// [P1-7] workflow_replayer subframe policy/local-network gates & navigate local-network gate
// ---------------------------------------------------------------------------

test("P1-7: workflow_replayer blocks denied/strict-sensitive/local subframes and unpermitted local-network navigate steps", async () => {
  const policy = new ExtensionPolicy({ mode: "strict" });
  const guard = new LocalNetworkGuard({ policy });
  const updatedUrls = [];
  const scriptedTargets = [];

  await withGlobals(
    {
      chrome: {
        tabs: {
          get: async (id) => ({ id, url: "https://app.example/home", status: "complete" }),
          update: async (_id, props) => {
            updatedUrls.push(props.url);
            return { id: 107, url: props.url, status: "complete" };
          },
        },
        webNavigation: {
          getAllFrames: async () => [
            { frameId: 0, url: "https://app.example/home" },
            { frameId: 10, url: "https://1password.com/embed" }, // denied
            { frameId: 11, url: "https://mail.google.com/widget" }, // strict-sensitive
            { frameId: 12, url: "http://192.168.1.50/router" }, // unpermitted local
            { frameId: 13, url: "https://allowed-sub.example/frame" }, // allowed
          ],
        },
        scripting: {
          executeScript: async ({ target }) => {
            scriptedTargets.push(target);
            if (target.frameIds?.includes(13)) {
              return [{ frameId: 13, result: { ok: true, kind: "click" } }];
            }
            return [{ frameId: 0, result: { ok: false, notFound: true } }];
          },
        },
      },
    },
    async () => {
      // 1. validateStepPolicy blocks unpermitted local-network navigate (requiresApproval in strict/balanced)
      const localNav = await replayWorkflowDeterministic({
        tabId: 107,
        policy,
        localNetworkGuard: guard,
        steps: [{ kind: "navigate", url: "http://192.168.1.50/admin", label: "Router" }],
        initialUrl: "https://app.example/home",
        stepTimeoutMs: 50,
      });
      assert.equal(localNav.ok, false);
      assert.equal(localNav.status, "needs_llm_heal");
      assert.equal(localNav.requiresApproval, true);
      assert.deepEqual(updatedUrls, [], "must never call chrome.tabs.update on unpermitted local URL");

      // 2. Hard-blocked local port (default Hub port 18765) is blocked_by_policy directly
      const policyWithHub = new ExtensionPolicy({ mode: "balanced" });
      const guardWithHub = new LocalNetworkGuard({ policy: policyWithHub });
      const hubNav = await replayWorkflowDeterministic({
        tabId: 107,
        policy: policyWithHub,
        localNetworkGuard: guardWithHub,
        steps: [{ kind: "navigate", url: "http://127.0.0.1:18765/api", label: "Hub" }],
        initialUrl: "https://app.example/home",
        stepTimeoutMs: 50,
      });
      assert.equal(hubNav.status, "blocked_by_policy");
      assert.deepEqual(updatedUrls, []);

      // 3. Direct createChromeStepExecutor navigate also blocks unpermitted local URL
      const exec = createChromeStepExecutor({ policy, localNetworkGuard: guard });
      const directLocal = await exec({
        tabId: 107,
        step: { kind: "navigate", url: "http://127.0.0.1:9999/secret" },
      });
      assert.equal(directLocal.ok, false);
      assert.equal(directLocal.requiresApproval, true);
      assert.deepEqual(updatedUrls, []);

      // 4. Subframe fallback ONLY scripts frameId 13 (skipping denied 10, sensitive 11, local 12!)
      const subRes = await exec({
        tabId: 107,
        step: { kind: "click", label: "Submit", locators: [{ kind: "testid", value: "go" }] },
      });
      assert.equal(subRes.ok, true);
      const subCalls = scriptedTargets.filter((t) => Array.isArray(t.frameIds));
      assert.ok(subCalls.length >= 2, "expected lookup + execution in allowed subframe");
      for (const t of subCalls) {
        assert.deepEqual(t.frameIds, [13], "denied/sensitive/local subframes must NEVER be scripted");
      }
    }
  );
});

// ---------------------------------------------------------------------------
// [P1-8] browser_get_active_tab bounds viewport probe to 1200ms & reports pre-attach dialog
// ---------------------------------------------------------------------------

test("P1-8: browser_get_active_tab bounds viewport probe and surfaces pending_dialog on timeout without attaching debugger", async () => {
  let attachCalled = false;
  const tab = { id: 108, windowId: 1, url: "https://app.example/alert", active: true, status: "complete", title: "Alert" };
  const cdp = {
    attachedTabs: new Set(),
    pendingDialogs: new Map(),
    getPendingDialog: () => null,
    ensureAttached: async () => {
      attachCalled = true;
    },
  };

  // Simulate chrome.scripting.executeScript hanging forever (frozen by pre-attach JS alert)
  await withGlobals(
    {
      chrome: {
        tabs: { get: async () => tab, query: async () => [tab] },
        scripting: {
          executeScript: () => new Promise(() => {}), // hangs forever
        },
      },
    },
    async () => {
      const ctx = { state: createSwState(), policy: new ExtensionPolicy(), cdp, hub: {} };
      const t0 = Date.now();
      const out = await executeTool(ctx, "browser_get_active_tab", { tab_id: 108 });
      const elapsed = Date.now() - t0;
      assert.ok(elapsed < 4000, `Expected bounded ~1200ms timeout, took ${elapsed}ms`);
      assert.equal(attachCalled, false, "must stay 100% debugger-free");
      assert.equal(out.result.debugger_attached, false);
      assert.equal(out.result.viewport, null);
      assert.equal(out.result.pending_dialog?.openedBeforeDebugger, true);
      assert.equal(out.result.pending_dialog?.type, "unknown");
      assert.match(out.result.pending_dialog?.note || "", /browser_handle_dialog/i);
    }
  );
});

// ---------------------------------------------------------------------------
// [P2-9] Scheduled-task popups stay bound to scheduled workspace
// ---------------------------------------------------------------------------

test("P2-9: scheduled-task target=_blank popups stay in scheduled workspace (never leak into Side Panel)", () => {
  const state = createSwState();
  const reg = getTabRegistry(state);
  const schedScope = scheduledScopeKey("run_42");
  reg.registerScheduledTab("task_42", 200, { runId: "run_42", windowId: 1 });

  // Simulate an internal scheduled run (isExternal: false) opening a popup from tab 200
  const principal = reg.resolvePrincipal({
    scope: schedScope,
    source: "sidepanel",
    chatId: "chat_sched_42",
    sessionKey: state.sessionKey,
  });
  const token = reg.trackInFlightOpener(200, principal);
  try {
    const adopted = reg.onTabCreated({ id: 201, openerTabId: 200, windowId: 1 });
    assert.equal(adopted, true);
  } finally {
    reg.releaseInFlightOpener(200, token);
  }

  assert.equal(reg.findWorkspaceScopeByTabId(201), schedScope);
  assert.equal(reg.getTabOwnerScope(201), schedScope);
  assert.equal(state.turnCreatedTabs.has(201), false, "popup must not leak into Side Panel turnCreatedTabs");
  assert.equal(
    Boolean(state.turnCreatedTabsByChat.get("chat_sched_42")?.has(201)),
    false,
    "popup must not leak into Side Panel turnCreatedTabsByChat"
  );
  assert.equal(state.tabSessionKeys.has(201), false, "popup must not bind to Side Panel sessionKey");
  const sidepanelPrincipal = reg.resolvePrincipal({
    source: "sidepanel",
    chatId: "chat_user_other",
    sessionKey: state.sessionKey,
  });
  assert.equal(
    reg.canAccess(sidepanelPrincipal, { id: 201, windowId: 1, url: "https://example.com" }, "act").allowed,
    false,
    "Side Panel session must be isolated from scheduled-task popup"
  );
});

// ---------------------------------------------------------------------------
// [P2-10] windowGroupLocks serializes concurrent check-then-group calls in tab_tools.js
// ---------------------------------------------------------------------------

test("P2-10: concurrent browser_tab_group calls for same window share one Chrome tab group via windowGroupLocks", async () => {
  let nextGroupId = 500;
  const groupCalls = [];
  const tabs = new Map([
    [1, { id: 1, windowId: 7, url: "https://example.com/1", groupId: -1 }],
    [2, { id: 2, windowId: 7, url: "https://example.com/2", groupId: -1 }],
  ]);
  const groups = new Map();

  await withGlobals(
    {
      chrome: {
        tabs: {
          get: async (id) => ({ ...tabs.get(id) }),
          query: async () => [...tabs.values()],
          group: async ({ tabIds, groupId }) => {
            groupCalls.push({ tabIds: [...tabIds], groupId: groupId ?? null });
            await new Promise((r) => setTimeout(r, 20));
            const gid = groupId ?? (nextGroupId += 1);
            groups.set(gid, { id: gid, windowId: 7 });
            for (const tid of tabIds) tabs.get(tid).groupId = gid;
            return gid;
          },
        },
        tabGroups: {
          get: async (id) => {
            const g = groups.get(id);
            if (!g) throw new Error("missing group");
            return g;
          },
          query: async () => [...groups.values()],
          update: async () => ({}),
        },
      },
    },
    async () => {
      const state = createSwState();
      const ctx = { state, policy: new ExtensionPolicy(), cdp: { attachedTabs: new Set() }, hub: {} };
      const [r1, r2] = await Promise.all([
        executeTool(ctx, "browser_tab_group", { action: "group", tab_ids: [1], _session_scope: "mcp:race" }, { source: "mcp" }),
        executeTool(ctx, "browser_tab_group", { action: "group", tab_ids: [2], _session_scope: "mcp:race" }, { source: "mcp" }),
      ]);
      assert.equal(r1.result.group_id, r2.result.group_id, "both concurrent calls must share ONE group");
      assert.equal(groupCalls[0].groupId, null);
      assert.equal(groupCalls[1].groupId, r1.result.group_id, "second call must observe first call's groupId");
      assert.equal(state.groupingTabIds.size, 0, "groupingTabIds must be cleaned up");
      assert.equal(state.windowGroupLocks.size, 0, "windowGroupLocks must be cleaned up");
    }
  );
});

// ---------------------------------------------------------------------------
// [P2-11] tabs.onReplaced cleans CdpManager and migrates LocalNetworkGuard per-tab state
// ---------------------------------------------------------------------------

test("P2-11: handleTabReplaced invokes cdp.onTabReplaced and migrates LocalNetworkGuard state to addedTabId", async () => {
  const state = createSwState();
  state.bootstrapReady = Promise.resolve();
  const policy = new ExtensionPolicy();
  const cdp = new CdpManager({ policy });
  let autoMutedChanged = 0;
  cdp.onAutoMutedChange = () => {
    autoMutedChanged += 1;
  };
  const oldId = 301;
  const newId = 302;
  cdp.attachedTabs.add(oldId);
  cdp.autoMutedTabs.add(oldId);
  cdp.focusEmulatedTabs.add(oldId);
  cdp.tabHosts.set(oldId, "https://app.example");
  cdp.consoleLogs.set(oldId, [{ text: "old", origin: "https://app.example" }]);
  cdp.localNetworkGuard.seenTabs.add(oldId);
  cdp.localNetworkGuard._preTurnTabs.add(oldId);
  cdp.localNetworkGuard.addTabPermits(oldId, ["127.0.0.1:3000"]);
  cdp.localNetworkGuard.docs.set(oldId, { url: "http://127.0.0.1:3000/", hostPort: "127.0.0.1:3000", ip: "127.0.0.1" });
  cdp.localNetworkGuard.errorPages.set(oldId, "http://192.168.1.9/");

  await withGlobals(
    {
      chrome: {
        tabs: {
          get: async (id) => ({ id, url: "http://127.0.0.1:3000/", groupId: -1, windowId: 1 }),
          query: async () => [],
        },
        storage: { session: { set: async () => {} } },
      },
    },
    async () => {
      await handleTabReplaced(
        { state, policy, cdp, hub: { send: () => {} }, watcherManager: { clearTabState: () => {} } },
        newId,
        oldId
      );
    }
  );

  // Old tab cleaned from CdpManager
  assert.equal(cdp.attachedTabs.has(oldId), false);
  assert.equal(cdp.autoMutedTabs.has(oldId), false);
  assert.equal(cdp.focusEmulatedTabs.has(oldId), false);
  assert.equal(cdp.tabHosts.has(oldId), false);
  assert.equal(cdp.consoleLogs.has(oldId), false);
  assert.equal(autoMutedChanged, 1);

  // LocalNetworkGuard state migrated from oldId -> newId and oldId cleared
  assert.equal(cdp.localNetworkGuard.seenTabs.has(oldId), false);
  assert.equal(cdp.localNetworkGuard.seenTabs.has(newId), true);
  assert.equal(cdp.localNetworkGuard._preTurnTabs.has(newId), true);
  assert.equal(cdp.localNetworkGuard.isPermitted(newId, "127.0.0.1:3000"), true);
  assert.equal(cdp.localNetworkGuard.isPermitted(oldId, "127.0.0.1:3000"), false);
  assert.equal(cdp.localNetworkGuard.docs.get(newId)?.hostPort, "127.0.0.1:3000");
  assert.equal(cdp.localNetworkGuard.docs.has(oldId), false);
  assert.equal(cdp.localNetworkGuard.errorPages.get(newId), "http://192.168.1.9/");
  assert.equal(cdp.localNetworkGuard.errorPages.has(oldId), false);
});

// ---------------------------------------------------------------------------
// [P2-12] Post-redirect denied URLs call detachForDeniedNavigation & browser_wait enforces localNetworkGateFor
// ---------------------------------------------------------------------------

test("P2-12: browser_wait calls detachForDeniedNavigation on denied redirect and enforces localNetworkGateFor mid-poll", async () => {
  const deniedDetached = [];
  const policy = new ExtensionPolicy();
  const guard = new LocalNetworkGuard({ policy });
  let liveUrl = "https://public.example/start";
  let getCount = 0;

  const cdp = {
    attachedTabs: new Set([112]),
    localNetworkGuard: guard,
    ensureAttached: async () => false,
    getPendingDialog: () => null,
    detach: async () => {
      throw new Error("should call detachForDeniedNavigation, not plain detach");
    },
    detachForDeniedNavigation: async (tid) => {
      deniedDetached.push(tid);
      cdp.attachedTabs.delete(tid);
    },
  };

  await withGlobals(
    {
      chrome: {
        tabs: {
          get: async (id) => {
            getCount += 1;
            // First get (pre-check): public. Second get (inside wait loop): denied domain
            return {
              id,
              windowId: 1,
              url: getCount >= 2 ? liveUrl : "https://public.example/start",
              active: true,
              status: "complete",
            };
          },
          query: async () => [{ id: 112, windowId: 1, url: "https://public.example/start", active: true }],
        },
      },
    },
    async () => {
      const ctx = { state: createSwState(), policy, cdp, hub: {} };

      // 1. Mid-wait redirect to denied domain calls detachForDeniedNavigation
      liveUrl = "https://1password.com/vault";
      getCount = 0;
      await assert.rejects(
        executeTool(ctx, "browser_wait", { tab_id: 112, url_contains: "done", timeout_ms: 500 }),
        /policy blocked tab destination/i
      );
      assert.deepEqual(deniedDetached, [112]);

      // 2. Mid-wait redirect to unpermitted local network address aborts via localNetworkGateFor
      liveUrl = "http://192.168.1.99/admin";
      getCount = 0;
      cdp.attachedTabs.add(112);
      await assert.rejects(
        executeTool(ctx, "browser_wait", { tab_id: 112, url_contains: "done", timeout_ms: 500 }),
        /local/i
      );
    }
  );
});

// ---------------------------------------------------------------------------
// [P2-13] reconcileAttachedTargets checks ownership BEFORE adding to liveTabIds
// ---------------------------------------------------------------------------

test("P2-13: reconcileAttachedTargets excludes foreign debuggers from liveTabIds and prunes stale local state", async () => {
  const chromeFake = {
    runtime: { id: "ext-own" },
    debugger: {
      onEvent: { addListener: () => {} },
      onDetach: { addListener: () => {} },
      getTargets: async () => [
        // Foreign debugger (e.g. Chrome DevTools, no extensionId) on tab 401
        { attached: true, tabId: 401, url: "https://example.com/" },
      ],
      sendCommand: async () => {
        throw new Error("Debugger is not attached to the tab");
      },
      attach: async () => {},
      detach: async () => {},
    },
    tabs: {
      onRemoved: { addListener: () => {} },
      update: async () => ({}),
    },
  };

  await withGlobals({ chrome: chromeFake }, async () => {
    const cdp = new CdpManager({ policy: new ExtensionPolicy() });
    // Stale local tracking for tab 401 before foreign debugger took over
    cdp.attachedTabs.add(401);
    cdp.focusEmulatedTabs.add(401);
    cdp.autoMutedTabs.add(401);

    const adopted = await cdp.reconcileAttachedTargets();
    assert.deepEqual(adopted, []);
    assert.equal(cdp.attachedTabs.has(401), false, "foreign-owned tab must be pruned from attachedTabs");
    assert.equal(cdp.focusEmulatedTabs.has(401), false, "foreign-owned tab must be pruned from focusEmulatedTabs");
    assert.equal(cdp.autoMutedTabs.has(401), false, "foreign-owned tab must be pruned from autoMutedTabs");
  });
});

// ---------------------------------------------------------------------------
// [P2-14] Runtime.exceptionThrown & Log.entryAdded tag OOPIF origin & frameSessionId
// ---------------------------------------------------------------------------

test("P2-14: Runtime.exceptionThrown and Log.entryAdded tag OOPIF child-session entries with child origin and frameSessionId", () => {
  const cdp = new CdpManager({ policy: new ExtensionPolicy() });
  const tabId = 114;
  cdp.tabHosts.set(tabId, "https://top.example");
  cdp.childSessions.set(
    tabId,
    new Map([["sid-oopif-1", { targetId: "T1", url: "https://frame.other/embed", origin: "https://frame.other", index: 1 }]])
  );

  cdpEvents.handleCdpEvent(
    cdp,
    tabId,
    "Runtime.exceptionThrown",
    {
      exceptionDetails: {
        text: "Uncaught Error: frame secret",
        url: "https://frame.other/app.js",
        lineNumber: 12,
      },
    },
    "sid-oopif-1"
  );
  cdpEvents.handleCdpEvent(
    cdp,
    tabId,
    "Log.entryAdded",
    {
      entry: {
        level: "warning",
        text: "Frame warning secret",
        url: "https://frame.other/embed",
        lineNumber: 4,
      },
    },
    "sid-oopif-1"
  );

  // Default same-origin view for top.example MUST NOT include cross-origin OOPIF errors/logs
  assert.equal(cdp.getConsoleEntries(tabId, "all", 50).length, 0);

  // Raw/all-origins view verifies origin + frameSessionId tags
  const all = cdp.getConsoleEntries(tabId, "all", 50, { includeAllOrigins: true });
  assert.equal(all.length, 2);
  assert.equal(all[0].origin, "https://frame.other");
  assert.equal(all[0].frameSessionId, "sid-oopif-1");
  assert.equal(all[1].origin, "https://frame.other");
  assert.equal(all[1].frameSessionId, "sid-oopif-1");
});

// ---------------------------------------------------------------------------
// [P2-15] dismissPreAttachDialog suppresses handleTabActivated & avoids unrelated user tab
// ---------------------------------------------------------------------------

test("P2-15: dismissPreAttachDialog sets _dialogBounceTabs to suppress handleTabActivated and uses temp about:blank instead of unrelated user tab", async () => {
  const tabOps = [];
  const state = createSwState();
  state.bootstrapReady = Promise.resolve();
  let activatedDuringBounce = false;
  let tabsGetDuringActivate = 0;

  const userTab = { id: 500, windowId: 1, url: "https://user-personal.example/", groupId: -1, active: false };
  const agentTab = { id: 501, windowId: 1, url: "https://agent.example/", groupId: 77, active: true };

  const cdp = new CdpManager({ policy: new ExtensionPolicy() });
  cdp.attachedTabs.add(501);
  cdp.detach = async (tid) => {
    cdp.attachedTabs.delete(tid);
  };
  cdp.ensureAttached = async (tid) => {
    cdp.attachedTabs.add(tid);
    return true;
  };
  cdp._isRendererBlocked = async () => false;

  const chromeFake = {
    tabs: {
      get: async (id) => {
        if (id === 501) return { ...agentTab };
        if (id === 500) return { ...userTab };
        tabsGetDuringActivate += 1;
        return { id, windowId: 1, url: "about:blank", active: true };
      },
      query: async () => [{ ...userTab }, { ...agentTab }],
      create: async (opts) => {
        tabOps.push(["create", opts]);
        // Simulate Chrome firing tabs.onActivated synchronously during bounce
        activatedDuringBounce = cdp._dialogBounceTabs.has(501) && cdp._dialogBounceTabs.has("window:1");
        await handleTabActivated(
          { state, policy: cdp.policy, cdp, hub: { send: () => {} }, ui: {}, faviconAlarmPrefix: "fav_" },
          { tabId: 999, windowId: 1 }
        );
        return { id: 999, windowId: 1, url: "about:blank", active: true };
      },
      update: async (id, props) => {
        tabOps.push(["update", id, props]);
        await handleTabActivated(
          { state, policy: cdp.policy, cdp, hub: { send: () => {} }, ui: {}, faviconAlarmPrefix: "fav_" },
          { tabId: id, windowId: 1 }
        );
        return { id, windowId: 1, ...props };
      },
      remove: async (id) => {
        tabOps.push(["remove", id]);
      },
    },
  };

  await withGlobals({ chrome: chromeFake }, async () => {
    const res = await cdp._dismissPreAttachDialog(501, { type: "unknown" });
    assert.equal(res.handled, true);
    assert.equal(activatedDuringBounce, true, "_dialogBounceTabs must be populated during bounce");
    assert.equal(tabsGetDuringActivate, 0, "handleTabActivated must return early during bounce");
    assert.equal(cdp._dialogBounceTabs.size, 0, "_dialogBounceTabs must be cleared after bounce");
    // Must NOT activate unrelated user tab 500; must create temp about:blank tab 999 instead
    assert.equal(tabOps.some(([op, id]) => op === "update" && id === 500), false);
    assert.deepEqual(
      tabOps.map((x) => x[0]),
      ["create", "update", "remove"]
    );
  });
});

// ---------------------------------------------------------------------------
// [P3-16] browser_session_tabs(open, wait_until_loaded=true) races blockWait
// ---------------------------------------------------------------------------

test("P3-16: browser_session_tabs(open, wait_until_loaded=true) aborts promptly when localNetworkGuard blocks redirect", async () => {
  const policy = new ExtensionPolicy();
  const guard = new LocalNetworkGuard({ policy });
  const tabs = new Map();
  let nextTabId = 600;
  const onRemovedListeners = new Set();

  await withGlobals(
    {
      chrome: {
        tabs: {
          create: async (opts) => {
            const id = nextTabId++;
            const t = { id, windowId: 1, url: opts.url || "about:blank", status: "complete", active: false, groupId: -1 };
            tabs.set(id, t);
            return { ...t };
          },
          update: async (id, props) => {
            const t = tabs.get(id);
            t.url = props.url;
            t.status = "loading"; // never transitions to complete because guard fails it!
            // Trigger main-frame local-network block shortly after navigation begins
            setTimeout(() => {
              guard.decidePaused(id, {
                requestId: "nav1",
                frameId: "MAIN",
                resourceType: "Document",
                request: { url: "http://192.168.1.55/internal" },
              }, { isMainFrame: true });
            }, 30);
            return { ...t };
          },
          get: async (id) => ({ ...tabs.get(id) }),
          query: async () => [...tabs.values()],
          group: async ({ tabIds }) => {
            for (const tid of tabIds) tabs.get(tid).groupId = 700;
            return 700;
          },
          onUpdated: { addListener: () => {}, removeListener: () => {} },
          onRemoved: {
            addListener: (fn) => onRemovedListeners.add(fn),
            removeListener: (fn) => onRemovedListeners.delete(fn),
          },
        },
        tabGroups: { update: async () => ({}), query: async () => [] },
        windows: { getAll: async () => [{ id: 1, type: "normal", focused: true }] },
      },
    },
    async () => {
      const cdp = {
        attachedTabs: new Set(),
        localNetworkGuard: guard,
        ensureAttached: async (tid) => {
          cdp.attachedTabs.add(tid);
        },
        getPendingDialog: () => null,
        detachForDeniedNavigation: async () => {},
      };
      const ctx = { state: createSwState(), policy, cdp, hub: {} };
      const t0 = Date.now();
      await assert.rejects(
        executeTool(
          ctx,
          "browser_session_tabs",
          { action: "open", url: "https://public.example/bounce", wait_until_loaded: true, _session_scope: "mcp:s16" },
          { source: "mcp" }
        ),
        /local/i
      );
      const elapsed = Date.now() - t0;
      assert.ok(elapsed < 2500, `Expected prompt abort via blockWait (<2.5s), took ${elapsed}ms`);
      // Release background waitForTabComplete 10s timer so the test runner exits immediately
      for (const fn of [...onRemovedListeners]) fn(600);
    }
  );
});

// ---------------------------------------------------------------------------
// [P3-17] browser_downloads masks local-network URLs & onRemoved calls onAutoMutedChange
// ---------------------------------------------------------------------------

test("P3-17: browser_downloads masks unpermitted local-network downloads and tabs.onRemoved fires onAutoMutedChange", async () => {
  const policy = new ExtensionPolicy();
  const guard = new LocalNetworkGuard({ policy });
  let onRemovedCb = null;
  let muteChangeCount = 0;

  await withGlobals(
    {
      chrome: {
        runtime: { id: "ext-17" },
        debugger: {
          onEvent: { addListener: () => {} },
          onDetach: { addListener: () => {} },
        },
        tabs: {
          onRemoved: { addListener: (fn) => (onRemovedCb = fn) },
        },
        downloads: {
          search: async () => [
            {
              id: 1,
              filename: "/Users/alice/Downloads/public.pdf",
              state: "complete",
              bytesReceived: 100,
              totalBytes: 100,
              mime: "application/pdf",
              url: "https://files.example.com/public.pdf",
            },
            {
              id: 2,
              filename: "/Users/alice/Downloads/router-backup.bin",
              state: "complete",
              bytesReceived: 200,
              totalBytes: 200,
              mime: "application/octet-stream",
              url: "http://192.168.1.1/admin/router-backup.bin",
            },
            {
              id: 3,
              filename: "/Users/alice/Downloads/local-dev.log",
              state: "complete",
              bytesReceived: 50,
              totalBytes: 50,
              mime: "text/plain",
              url: "http://localhost:8080/secret.log",
            },
          ],
        },
      },
    },
    async () => {
      const cdp = new CdpManager({ policy });
      cdp.localNetworkGuard = guard;
      cdp.onAutoMutedChange = () => {
        muteChangeCount += 1;
      };
      cdp.autoMutedTabs.add(777);

      // 1. browser_downloads masks unpermitted local-network items (URL + filename)
      const ctx = { state: createSwState(), policy, cdp, hub: {} };
      const res = await executeTool(ctx, "browser_downloads", { action: "list" });
      assert.equal(res.result.count, 3);
      assert.equal(res.result.downloads[0].filename, "public.pdf");
      assert.equal(res.result.downloads[0].url, "https://files.example.com/public.pdf");
      assert.equal(res.result.downloads[1].filename, "[restricted]");
      assert.equal(res.result.downloads[1].url, "[restricted]");
      assert.equal(res.result.downloads[2].filename, "[restricted]");
      assert.equal(res.result.downloads[2].url, "[restricted]");

      // 2. chrome.tabs.onRemoved notifies onAutoMutedChange when removing an auto-muted tab
      assert.equal(typeof onRemovedCb, "function");
      onRemovedCb(777);
      assert.equal(cdp.autoMutedTabs.has(777), false);
      assert.equal(muteChangeCount, 1);

      // Removing a non-auto-muted tab does not spuriously fire onAutoMutedChange
      onRemovedCb(888);
      assert.equal(muteChangeCount, 1);
    }
  );
});
