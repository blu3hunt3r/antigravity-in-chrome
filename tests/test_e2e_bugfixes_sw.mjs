// Regression suite for Worker H3 e2e bugfixes (SW, CDP, and browser tools):
// P1-1, P1-3/B2, P1-4, P2-2/B1, P2-3, P2-5, P2-7, P3-1/B3.
import assert from "node:assert/strict";
import test from "node:test";

import { CdpManager } from "../extension/lib/cdp.js";
import * as cdpLifecycle from "../extension/lib/cdp/lifecycle.js";
import { ExtensionPolicy } from "../extension/lib/policy.js";
import { createSwState } from "../extension/lib/sw_state.js";
import { getTabRegistry } from "../extension/lib/tab_registry.js";
import {
  PAGE_STATE_TOOLS,
  TOOL_DESCRIPTORS,
  executeTool,
  handleToolInvoke,
  resolvePoint,
} from "../extension/lib/tool_executor.js";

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

function makeFakeCdp({ attached = true } = {}) {
  const cdp = new CdpManager({
    policy: new ExtensionPolicy(),
    sleepFn: async () => {},
  });
  if (attached) {
    cdp.attachedTabs.add(1);
  }
  cdp.ensureAttached = async (tid) => {
    cdp.attachedTabs.add(tid);
    return true;
  };
  cdp.getViewportCss = async () => ({ cssWidth: 1000, cssHeight: 800 });
  cdp.getPendingDialog = () => null;
  cdp.waitForActionSettle = async () => ({ dialogOpened: false });
  cdp.ensureTabAwake = async () => {};
  cdp.emulateFocus = async () => {};
  cdp.send = async () => ({});
  return cdp;
}

// ---------------------------------------------------------------------------
// P1-1: browser_get_active_tab returns real active tab for external MCP calls
// ---------------------------------------------------------------------------
test("P1-1: external MCP browser_get_active_tab returns Chrome's real active tab and enforces isolation", async () => {
  const state = createSwState();
  const registry = getTabRegistry(state);
  registry.ensureWorkspace("mcp:alpha", { color: "blue", title: "Alpha" });
  registry.registerWorkspaceTab("mcp:alpha", 10, { created: true, windowId: 1, groupId: 101 });
  registry.ensureWorkspace("mcp:beta", { color: "red", title: "Beta" });
  registry.registerWorkspaceTab("mcp:beta", 20, { created: true, windowId: 1, groupId: 102 });

  const tabs = new Map([
    [10, { id: 10, windowId: 1, groupId: 101, active: false, url: "https://example.com/ws", title: "Workspace Tab", status: "complete" }],
    [11, { id: 11, windowId: 1, groupId: -1, active: false, url: "https://example.com/sidepanel", title: "Sidepanel Tab", status: "complete" }],
    [20, { id: 20, windowId: 1, groupId: 102, active: false, url: "https://example.com/beta", title: "Beta Tab", status: "complete" }],
    [30, { id: 30, windowId: 1, groupId: -1, active: true, url: "https://example.com/real-active", title: "Real Active", status: "complete" }],
  ]);

  let currentActiveId = 30;
  const mockChrome = {
    tabs: {
      get: async (id) => {
        const t = tabs.get(id);
        if (!t) throw new Error(`No tab ${id}`);
        return { ...t, active: t.id === currentActiveId };
      },
      query: async (q) => {
        return [...tabs.values()]
          .map((t) => ({ ...t, active: t.id === currentActiveId }))
          .filter((t) => (q?.active ? t.active : true));
      },
    },
    scripting: {
      executeScript: async () => [{ result: { css_width: 1280, css_height: 720, device_pixel_ratio: 1 } }],
    },
    storage: { local: { get: async () => ({}), set: async () => {} }, session: { get: async () => ({}), set: async () => {} } },
  };

  await withGlobals({ chrome: mockChrome }, async () => {
    const ctx = { state, policy: new ExtensionPolicy(), cdp: makeFakeCdp({ attached: false }), hub: {} };

    // External MCP without tab_id -> real active tab 30, NOT workspace tab 10
    const out = await executeTool(
      ctx,
      "browser_get_active_tab",
      { _session_scope: "mcp:alpha" },
      { source: "mcp" }
    );
    assert.equal(out.result.id, 30);
    assert.equal(out.result.url, "https://example.com/real-active");

    // External MCP with explicit tab_id=10 -> returns workspace tab 10
    const outExplicit = await executeTool(
      ctx,
      "browser_get_active_tab",
      { tab_id: 10, _session_scope: "mcp:alpha" },
      { source: "mcp" }
    );
    assert.equal(outExplicit.result.id, 10);

    // If real active tab belongs to another session workspace (tab 20), enforce isolation
    currentActiveId = 20;
    await assert.rejects(
      executeTool(ctx, "browser_get_active_tab", { _session_scope: "mcp:alpha" }, { source: "mcp" }),
      (err) => err?.errorCode === "session_isolation_denied"
    );

    // Sidepanel active turn still prefers activeTurnTabId via resolveScopedTab
    state.activeTurnRunning = true;
    state.activeTurnTabId = 11;
    state.agentCreatedTabs.add(11);
    const outSidepanel = await executeTool(ctx, "browser_get_active_tab", {}, { source: "sidepanel" });
    assert.equal(outSidepanel.result.id, 11);
  });
});

// ---------------------------------------------------------------------------
// P1-3 / B2: Subframe ERR_BLOCKED_BY_CLIENT never fails main-frame navigation
// ---------------------------------------------------------------------------
test("P1-3: subframe Document ERR_BLOCKED_BY_CLIENT preserves navigatingTabs and passes browser_navigate", async () => {
  const cdp = makeFakeCdp({ attached: true });
  cdp.mainFrameIds.set(7, "MAIN_FRAME");
  cdp.navigatingTabs.set(7, Date.now());
  cdp.attachedTabs.add(7);

  // Subframe request blocked by extension/adblocker
  cdp._handleCdpEvent(7, "Network.requestWillBeSent", {
    requestId: "sub_doc_1",
    frameId: "SUB_FRAME",
    type: "Document",
    request: { url: "https://ads.example.com/frame", method: "GET" },
  });
  const subEntry = cdp.networkLogs.get(7).get("sub_doc_1");
  assert.equal(subEntry.frameId, "SUB_FRAME");
  assert.equal(subEntry.isMainFrame, false);

  cdp._handleCdpEvent(7, "Network.loadingFailed", {
    requestId: "sub_doc_1",
    type: "Document",
    errorText: "net::ERR_BLOCKED_BY_CLIENT",
  });
  assert.equal(subEntry.errorText, "net::ERR_BLOCKED_BY_CLIENT");
  assert.equal(cdp.navigatingTabs.has(7), true, "subframe failure must not clear main-frame navigatingTabs");

  // browser_navigate should ignore the blocked subframe Document error
  const state = createSwState();
  const tabObj = { id: 7, windowId: 1, groupId: -1, url: "https://example.com/article", title: "Article", status: "complete" };
  cdp.send = async (_tid, method) => {
    if (method === "Page.getFrameTree") return { frameTree: { frame: { id: "MAIN_FRAME", url: tabObj.url } } };
    if (method === "Page.getNavigationHistory") return { currentIndex: 0, entries: [{ url: tabObj.url, title: tabObj.title }] };
    return {};
  };
  cdp.waitForActionSettle = async () => ({ dialogOpened: false });
  const mockChrome = {
    tabs: {
      get: async () => ({ ...tabObj }),
      query: async () => [{ ...tabObj, active: true }],
      update: async (_id, info) => {
        Object.assign(tabObj, info);
        return { ...tabObj };
      },
      onUpdated: { addListener() {}, removeListener() {} },
      onRemoved: { addListener() {}, removeListener() {} },
    },
    scripting: { executeScript: async () => [{ result: null }] },
    storage: { local: { get: async () => ({}), set: async () => {} }, session: { get: async () => ({}), set: async () => {} } },
  };

  await withGlobals({ chrome: mockChrome }, async () => {
    const ctx = { state, policy: new ExtensionPolicy(), cdp, hub: {} };
    const okNav = await executeTool(ctx, "browser_navigate", { tab_id: 7, url: "https://example.com/article" });
    assert.notEqual(okNav.ok, false);
    assert.equal(okNav.result.navigation_error, undefined);

    // Main-frame Document failure DOES clear navigatingTabs and fail browser_navigate
    cdp.navigatingTabs.set(7, Date.now());
    cdp._handleCdpEvent(7, "Network.requestWillBeSent", {
      requestId: "main_doc_2",
      frameId: "MAIN_FRAME",
      type: "Document",
      request: { url: "https://example.com/broken", method: "GET" },
    });
    const mainEntry = cdp.networkLogs.get(7).get("main_doc_2");
    assert.equal(mainEntry.isMainFrame, true);
    cdp._handleCdpEvent(7, "Network.loadingFailed", {
      requestId: "main_doc_2",
      type: "Document",
      errorText: "net::ERR_NAME_NOT_RESOLVED",
    });
    assert.equal(cdp.navigatingTabs.has(7), false);

    const failNav = await executeTool(ctx, "browser_navigate", { tab_id: 7, url: "https://example.com/broken" });
    assert.equal(failNav.ok, false);
    assert.equal(failNav.result.navigation_error, true);
    assert.match(failNav.error, /ERR_NAME_NOT_RESOLVED/);
  });
});

// ---------------------------------------------------------------------------
// P1-4: Real HTML5 drag interception + fallback + detach cleanup
// ---------------------------------------------------------------------------
test("P1-4: dispatchDrag intercepts real DragData, falls back when not intercepted, and cleans up on detach", async () => {
  // 1) Real Input.dragIntercepted path
  const cdp = makeFakeCdp({ attached: true });
  const calls = [];
  const realDragData = { items: [{ mimeType: "text/plain", data: "card-42" }], dragOperationsMask: 7 };
  let moveCount = 0;
  cdp.send = async (tid, method, params) => {
    calls.push({ method, params });
    if (method === "Input.dispatchMouseEvent" && params.type === "mouseMoved" && params.buttons === 1) {
      moveCount += 1;
      if (moveCount === 2) {
        queueMicrotask(() => {
          cdp._handleCdpEvent(tid, "Input.dragIntercepted", { data: realDragData });
        });
      }
    }
    return {};
  };
  const resHtml5 = await cdp.dispatchDrag(1, 50, 50, 300, 200, 6, { html5Drag: true });
  assert.equal(resHtml5.html5Drag, true);
  assert.equal(resHtml5.dialogOpened, false);
  assert.equal(cdp.dragInterceptWaiters.size, 0);
  const interceptCalls = calls.filter((c) => c.method === "Input.setInterceptDrags").map((c) => c.params.enabled);
  assert.deepEqual(interceptCalls, [true, false]);
  const dragEvents = calls.filter((c) => c.method === "Input.dispatchDragEvent");
  assert.ok(dragEvents.some((e) => e.params.type === "dragEnter"));
  assert.ok(dragEvents.some((e) => e.params.type === "dragOver"));
  assert.ok(dragEvents.some((e) => e.params.type === "drop"));
  assert.deepEqual(dragEvents[0].params.data, realDragData);

  // 2) Fallback path when Input.dragIntercepted does NOT fire
  const calls2 = [];
  cdp.send = async (_tid, method, params) => {
    calls2.push({ method, params });
    return {};
  };
  const resFallback = await cdp.dispatchDrag(1, 50, 50, 250, 150, 6, { html5Drag: true });
  assert.equal(resFallback.html5Drag, false);
  assert.equal(resFallback.dialogOpened, false);
  assert.equal(cdp.dragInterceptWaiters.size, 0);
  assert.equal(calls2.filter((c) => c.method === "Input.dispatchDragEvent").length, 0);
  assert.deepEqual(
    calls2.filter((c) => c.method === "Input.setInterceptDrags").map((c) => c.params.enabled),
    [true, false]
  );
  const lastMove = calls2.filter((c) => c.method === "Input.dispatchMouseEvent" && c.params.type === "mouseMoved").at(-1);
  assert.equal(lastMove.params.x, 250);
  assert.equal(lastMove.params.y, 150);

  // 3) Detach cleans up & rejects pending waiter
  cdp.send = async (tid, method, params) => {
    if (method === "Input.dispatchMouseEvent" && params.type === "mouseMoved" && params.buttons === 1) {
      queueMicrotask(() => cdpLifecycle.clearTabTransientState(cdp, tid, { includeLogs: false }));
    }
    return {};
  };
  await assert.rejects(
    cdp.dispatchDrag(1, 10, 10, 200, 200, 4, { html5Drag: true }),
    /detached/i
  );
  assert.equal(cdp.dragInterceptWaiters.size, 0);
});

test("P1-4: browser_drag without start_ref checks draggable at start coordinates", async () => {
  const state = createSwState();
  const cdp = makeFakeCdp({ attached: true });
  const seenHtml5 = [];
  cdp.dispatchDrag = async (_tid, _x1, _y1, _x2, _y2, _steps, opts) => {
    seenHtml5.push(opts.html5Drag);
    return { dialogOpened: false, html5Drag: false };
  };
  const mockChrome = {
    tabs: {
      get: async () => ({ id: 1, windowId: 1, groupId: -1, url: "https://example.com/dnd", status: "complete" }),
      query: async () => [{ id: 1, windowId: 1, groupId: -1, active: true, url: "https://example.com/dnd", status: "complete" }],
    },
    scripting: {
      executeScript: async ({ args }) => {
        // Point draggable probe passes [startPt.x, startPt.y]
        if (Array.isArray(args) && args.length === 2 && args[0] === 100 && args[1] === 120) {
          return [{ result: true }];
        }
        return [{ result: null }];
      },
    },
    storage: { local: { get: async () => ({}), set: async () => {} }, session: { get: async () => ({}), set: async () => {} } },
  };
  await withGlobals({ chrome: mockChrome }, async () => {
    const ctx = { state, policy: new ExtensionPolicy(), cdp, hub: {} };
    await executeTool(ctx, "browser_drag", {
      tab_id: 1,
      start_x: 100,
      start_y: 120,
      end_x: 400,
      end_y: 300,
      coordinate_space: "css_pixels",
    });
    assert.deepEqual(seenHtml5, [true]);
  });
});

// ---------------------------------------------------------------------------
// P2-2 / B1: Concurrent browser_session_tabs(ensure_group) distinct colors
// ---------------------------------------------------------------------------
test("P2-2: concurrent browser_session_tabs(ensure_group) assign distinct colors via lock", async () => {
  const state = createSwState();
  let nextGroupId = 500;
  const groups = new Map();
  const tabs = new Map([
    [1, { id: 1, windowId: 1, groupId: -1, url: "https://example.com/1", status: "complete" }],
    [2, { id: 2, windowId: 1, groupId: -1, url: "https://example.com/2", status: "complete" }],
    [3, { id: 3, windowId: 1, groupId: -1, url: "https://example.com/3", status: "complete" }],
  ]);

  const mockChrome = {
    tabs: {
      get: async (id) => ({ ...tabs.get(id) }),
      group: async ({ tabIds }) => {
        const gid = nextGroupId++;
        groups.set(gid, { id: gid, windowId: 1, color: "grey", title: "" });
        for (const tid of tabIds) tabs.get(tid).groupId = gid;
        return gid;
      },
    },
    tabGroups: {
      query: async () => {
        await new Promise((r) => setTimeout(r, 15));
        return [...groups.values()];
      },
      get: async (gid) => ({ ...groups.get(gid) }),
      update: async (gid, info) => {
        const g = groups.get(gid);
        Object.assign(g, info);
        return { ...g };
      },
    },
    storage: { local: { get: async () => ({}), set: async () => {} }, session: { get: async () => ({}), set: async () => {} } },
  };

  await withGlobals({ chrome: mockChrome }, async () => {
    const ctx = { state, policy: new ExtensionPolicy(), cdp: makeFakeCdp({ attached: false }), hub: {} };
    const results = await Promise.all([
      executeTool(ctx, "browser_session_tabs", { action: "ensure_group", tab_ids: [1], _session_scope: "mcp:s1" }, { source: "mcp" }),
      executeTool(ctx, "browser_session_tabs", { action: "ensure_group", tab_ids: [2], _session_scope: "mcp:s2" }, { source: "mcp" }),
      executeTool(ctx, "browser_session_tabs", { action: "ensure_group", tab_ids: [3], _session_scope: "mcp:s3" }, { source: "mcp" }),
    ]);
    const colors = results.map((r) => r.result.color);
    assert.equal(new Set(colors).size, 3, `Expected 3 distinct colors, got ${JSON.stringify(colors)}`);
  });
});

// ---------------------------------------------------------------------------
// P2-3: readCompactAxTree covers same-session <frameset>/<frame> child frames
// ---------------------------------------------------------------------------
test("P2-3: readCompactAxTree reads same-session child frames recursively with ax_fN_ prefix, skips denied & OOPIF frames", async () => {
  const policy = new ExtensionPolicy();
  const cdp = new CdpManager({ policy });
  cdp.attachedTabs.add(5);
  cdp.childSessions.set(
    5,
    new Map([
      ["sid-oopif", { targetId: "OOPIF_FRAME", parentSessionId: null, url: "https://other.example/widget", index: 1 }],
    ])
  );
  cdp._ownHostNodeIds = async () => ({ ids: new Set([999]), hosts: 1 });
  cdp._ensureDomain = async () => {};
  cdp.send = async (_tid, method, params) => {
    if (method === "Page.getFrameTree") {
      return {
        frameTree: {
          frame: { id: "MAIN", url: "https://example.com/frameset" },
          childFrames: [
            {
              frame: { id: "FRAME_A", url: "https://example.com/nav.html" },
              childFrames: [
                { frame: { id: "FRAME_NESTED", url: "https://example.com/inner.html" }, childFrames: [] },
              ],
            },
            { frame: { id: "FRAME_BLOCKED", url: "http://169.254.169.254/latest/meta-data" }, childFrames: [] },
            { frame: { id: "OOPIF_FRAME", url: "https://other.example/widget" }, childFrames: [] },
          ],
        },
      };
    }
    if (method === "Accessibility.getFullAXTree") {
      if (params?.frameId === "FRAME_A") {
        return {
          nodes: [
            { nodeId: "10", role: { value: "link" }, name: { value: "Nav Link" }, backendDOMNodeId: 10 },
            { nodeId: "11", role: { value: "textbox" }, name: { value: "Pass" }, value: { value: "hunter2" }, backendDOMNodeId: 11, properties: [{ name: "inputType", value: { value: "password" } }] },
            { nodeId: "12", role: { value: "button" }, name: { value: "Own Overlay" }, backendDOMNodeId: 999 },
          ],
        };
      }
      if (params?.frameId === "FRAME_NESTED") {
        return {
          nodes: [{ nodeId: "20", role: { value: "button" }, name: { value: "Nested Action" }, backendDOMNodeId: 20 }],
        };
      }
      if (params?.frameId === "FRAME_BLOCKED") {
        throw new Error("Should never query blocked frame");
      }
      if (params?.frameId === "OOPIF_FRAME") {
        throw new Error("Should never re-query OOPIF frame in top session");
      }
      return {
        nodes: [{ nodeId: "1", role: { value: "heading" }, name: { value: "Frameset Top" }, backendDOMNodeId: 1 }],
      };
    }
    return {};
  };

  const out = await cdp.readCompactAxTree(5, 100);
  assert.match(out.text, /\[ax_1\] heading "Frameset Top"/);
  assert.match(out.text, /\[ax_f1_10\] link "Nav Link"/);
  assert.match(out.text, /\[ax_f1_11\] textbox "Pass" value="\[REDACTED_PASSWORD\]"/);
  assert.doesNotMatch(out.text, /hunter2/);
  assert.doesNotMatch(out.text, /Own Overlay/);
  assert.match(out.text, /\[ax_f2_20\] button "Nested Action"/);

  const meta = cdp.axNodeMap.get(5).get("ax_f1_10");
  assert.equal(meta.sessionId, null);
  assert.equal(meta.backendNodeId, 10);
});

// ---------------------------------------------------------------------------
// P2-5: resolvePoint rejects non-finite and out-of-bounds coordinates
// ---------------------------------------------------------------------------
test("P2-5: resolvePoint rejects non-finite and out-of-bounds normalized_1000 / css_pixels coordinates", async () => {
  const cdp = makeFakeCdp({ attached: true });
  await assert.rejects(
    resolvePoint(cdp, 1, { x: Number.NaN, y: 500, coordinate_space: "normalized_1000" }, "click"),
    /finite/i
  );
  await assert.rejects(
    resolvePoint(cdp, 1, { x: -1, y: 500, coordinate_space: "normalized_1000" }, "click"),
    /out of bounds/i
  );
  await assert.rejects(
    resolvePoint(cdp, 1, { x: 1001, y: 500, coordinate_space: "normalized_1000" }, "click"),
    /out of bounds/i
  );
  await assert.rejects(
    resolvePoint(cdp, 1, { x: 1001, y: 100, coordinate_space: "css_pixels" }, "click"),
    /out of bounds/i
  );
  await assert.rejects(
    resolvePoint(cdp, 1, { x: 100, y: 801, coordinate_space: "css_pixels" }, "click"),
    /out of bounds/i
  );
  const okNorm = await resolvePoint(cdp, 1, { x: 1000, y: 0, coordinate_space: "normalized_1000" }, "click");
  assert.equal(okNorm.x, 1000);
  assert.equal(okNorm.y, 0);
  const okCss = await resolvePoint(cdp, 1, { x: 1000, y: 800, coordinate_space: "css_pixels" }, "click");
  assert.equal(okCss.x, 1000);
  assert.equal(okCss.y, 800);
});

// ---------------------------------------------------------------------------
// P2-7: page_state / action_delta on hover, drag, args.tab_id fallback, and scroll_to_ref metrics
// ---------------------------------------------------------------------------
test("P2-7: browser_hover and browser_drag track page_state, attachPageState falls back to args.tab_id, and scroll_to_ref reports metrics", async () => {
  assert.equal(PAGE_STATE_TOOLS.has("browser_hover"), true);
  assert.equal(PAGE_STATE_TOOLS.has("browser_drag"), true);
  assert.equal(TOOL_DESCRIPTORS.get("browser_hover").attachPageState, true);
  assert.equal(TOOL_DESCRIPTORS.get("browser_drag").attachPageState, true);

  const sent = [];
  const state = createSwState();
  const cdp = makeFakeCdp({ attached: true });
  cdp.dispatchHover = async () => ({ dialogOpened: false });
  let scrollCalls = 0;
  const mockChrome = {
    tabs: {
      get: async () => ({ id: 1, windowId: 1, groupId: -1, url: "https://example.com/p", status: "complete" }),
      query: async () => [{ id: 1, windowId: 1, groupId: -1, active: true, url: "https://example.com/p", status: "complete" }],
    },
    scripting: {
      executeScript: async ({ func, args }) => {
        const src = String(func || "");
        if ((func?.name === "measureScrollStateInPage" || src.includes("agy.own_hosts.v1")) && Array.isArray(args) && args.length === 4) {
          scrollCalls += 1;
          return [
            {
              result:
                scrollCalls === 1
                  ? { y: 100, max_scroll_y: 1200, pixels_above: 100, pixels_below: 1100, pages_above: 0.2, pages_below: 1.8 }
                  : { y: 650, max_scroll_y: 1200, pixels_above: 650, pixels_below: 550, pages_above: 1.0, pages_below: 0.9 },
            },
          ];
        }
        if (src.includes("scroll_to") || (Array.isArray(args) && args[0] === "ref_9")) {
          return [{ result: { ok: true, x: 200, y: 300, label: "Section 9", box: { left: 100, top: 280, width: 200, height: 40 } } }];
        }
        // pageStateFingerprintInPage returns 16-hex string
        return [{ result: "0123456789abcdef" }];
      },
    },
    storage: { local: { get: async () => ({}), set: async () => {} }, session: { get: async () => ({}), set: async () => {} } },
  };

  await withGlobals({ chrome: mockChrome }, async () => {
    const ctx = {
      state,
      policy: new ExtensionPolicy(),
      cdp,
      hub: { send: (m) => { sent.push(m); return true; } },
    };

    // No pinned_tab_id -> attachPageState falls back to msg.args.tab_id
    await handleToolInvoke(ctx, {
      request_id: "r_hover",
      tool: "browser_hover",
      args: { tab_id: 1, x: 200, y: 200, coordinate_space: "css_pixels" },
    });
    const hoverMsg = sent.at(-1);
    assert.equal(hoverMsg.ok, true);
    assert.equal(hoverMsg.result.page_state, "0123456789abcdef");

    const scrollOut = await executeTool(ctx, "browser_scroll", {
      tab_id: 1,
      ref_id: "ref_9",
      scroll_to_ref: true,
    });
    assert.equal(scrollOut.result.scrolled_to, "ref_9");
    assert.equal(scrollOut.result.moved_y, 550);
    assert.equal(scrollOut.result.pixels_above, 650);
    assert.equal(scrollOut.result.pixels_below, 550);
    assert.equal(scrollOut.result.pages_above, 1.0);
    assert.equal(scrollOut.result.pages_below, 0.9);
    assert.ok(scrollOut.result.after && scrollOut.result.after.y === 650);
  });
});

// ---------------------------------------------------------------------------
// P3-1 / B3: cross-session browser_tab_group(ungroup) sets errorCode
// ---------------------------------------------------------------------------
test("P3-1: cross-session browser_tab_group(ungroup) sets errorCode=session_isolation_denied and handleToolInvoke forwards error_code", async () => {
  const state = createSwState();
  const registry = getTabRegistry(state);
  registry.ensureWorkspace("mcp:owner", { color: "green", title: "Owner" });
  registry.registerWorkspaceTab("mcp:owner", 42, { created: true, windowId: 1, groupId: 77 });
  state.ownedGroupIds.add(77);

  const tabs = new Map([
    [42, { id: 42, windowId: 1, groupId: 77, url: "https://example.com/owned", status: "complete" }],
    [99, { id: 99, windowId: 1, groupId: 88, url: "https://example.com/user", status: "complete" }],
  ]);

  const sent = [];
  const mockChrome = {
    tabs: {
      get: async (id) => ({ ...tabs.get(id) }),
      query: async () => [...tabs.values()],
      ungroup: async () => {},
    },
    storage: { local: { get: async () => ({}), set: async () => {} }, session: { get: async () => ({}), set: async () => {} } },
  };

  await withGlobals({ chrome: mockChrome }, async () => {
    const ctx = {
      state,
      policy: new ExtensionPolicy(),
      cdp: makeFakeCdp({ attached: false }),
      hub: { send: (m) => { sent.push(m); return true; } },
    };

    await handleToolInvoke(ctx, {
      request_id: "r_ungroup_iso",
      tool: "browser_tab_group",
      source: "mcp",
      args: { action: "ungroup", tab_ids: [42], _session_scope: "mcp:intruder" },
    });
    const resMsg = sent.at(-1);
    assert.equal(resMsg.ok, false);
    assert.equal(resMsg.error_code, "session_isolation_denied");
    assert.match(resMsg.error, /Refused to ungroup/);

    // Unowned user tab group keeps its message without session_isolation_denied
    await assert.rejects(
      executeTool(ctx, "browser_tab_group", { action: "ungroup", tab_ids: [99], _session_scope: "mcp:intruder" }, { source: "mcp" }),
      (err) => /not owned by Antigravity/i.test(err.message) && err.errorCode !== "session_isolation_denied"
    );
  });
});

// ---------------------------------------------------------------------------
// QA-P2-9: browser_read_page cdp_ax_tree dedup uses (role, name) multiplicity,
// preserves all child frames, matches always-keep roles only on role, and never falls back to rawAx
// ---------------------------------------------------------------------------
test("QA-P2-9: cdp_ax_tree dedup uses (role, name) multiplicity, preserves child frames, checks role only, and drops rawAx fallback", async () => {
  const domSnapshot = [
    '# Page: "Dedup" (https://example.com/dedup)',
    '[ref_f0_1] heading "Save"',
    '[ref_f0_2] button "Stop"',
    '[ref_f0_3] button "Stop"',
    '[ref_f0_4] button "Canvas Guide"',
  ].join("\n");

  const makeReadHarness = (axText) => {
    const state = createSwState();
    const cdp = makeFakeCdp({ attached: true });
    cdp.readCompactAxTree = async () => ({ text: axText, ownHosts: 0 });
    const mockChrome = {
      tabs: {
        get: async () => ({ id: 1, windowId: 1, groupId: -1, url: "https://example.com/dedup", title: "Dedup", status: "complete" }),
        query: async () => [{ id: 1, windowId: 1, groupId: -1, active: true, url: "https://example.com/dedup", title: "Dedup", status: "complete" }],
      },
      scripting: {
        executeScript: async ({ func }) => {
          const fname = func?.name || "";
          if (fname === "listOwnHostsInPage") {
            return [{ frameId: 0, result: 0 }];
          }
          if (fname === "collectSecretFieldValuesInPage") {
            return [{ frameId: 0, result: { ok: true, origin: "https://example.com", values: [] } }];
          }
          if (fname === "buildPageSnapshotInPage") {
            return [{ frameId: 0, result: { ok: true, snapshot: domSnapshot, node_count: 4 } }];
          }
          return [{ frameId: 0, result: null }];
        },
      },
      storage: { local: { get: async () => ({}), set: async () => {} }, session: { get: async () => ({}), set: async () => {} } },
    };
    return { ctx: { state, policy: new ExtensionPolicy(), cdp, hub: {} }, mockChrome };
  };

  // Case 1: Mixed roles, duplicate shadow button, non-role "Canvas" word, and # [frame] section
  const mixedAx = [
    '[ax_1] heading "Save"',
    '[ax_2] button "Save"',
    '[ax_3] button "Stop"',
    '[ax_4] button "Stop"',
    '[ax_5] button "Stop"',
    '[ax_6] button "Canvas Guide"',
    '[ax_7] canvas "Chart"',
    '# [frame id="F1" origin="https://example.com"]',
    '[ax_f1_10] button "Stop"',
    '[ax_20] button "Canvas Guide"',
  ].join("\n");
  const h1 = makeReadHarness(mixedAx);
  await withGlobals({ chrome: h1.mockChrome }, async () => {
    const out = await executeTool(h1.ctx, "browser_read_page", { tab_id: 1, use_cdp_ax_tree: true });
    const lines = out.result.cdp_ax_tree.split("\n");
    assert.deepEqual(lines, [
      '[ax_2] button "Save"',
      '[ax_5] button "Stop"',
      '[ax_7] canvas "Chart"',
      '# [frame id="F1" origin="https://example.com"]',
      '[ax_f1_10] button "Stop"',
      '[ax_20] button "Canvas Guide"',
    ]);
  });

  // Case 2: 100% covered top-frame AX tree yields "" (no rawAx fallback!)
  const coveredAx = [
    '[ax_1] heading "Save"',
    '[ax_2] button "Stop"',
    '[ax_3] button "Stop"',
    '[ax_4] button "Canvas Guide"',
  ].join("\n");
  const h2 = makeReadHarness(coveredAx);
  await withGlobals({ chrome: h2.mockChrome }, async () => {
    const out = await executeTool(h2.ctx, "browser_read_page", { tab_id: 1, use_cdp_ax_tree: true });
    assert.equal(out.result.cdp_ax_tree, "");
  });
});

// ---------------------------------------------------------------------------
// QA-P2-6: dispatchDrag serialization, mouseReleased on error, dialog-safe finally
// ---------------------------------------------------------------------------
test("QA-P2-6: dispatchDrag serializes per tab, releases mouse on mid-drag error, and skips intercept/release during dialogs", async () => {
  // 1) Serialization per tabId
  const cdpSer = makeFakeCdp({ attached: true });
  const events = [];
  let inFlight = 0;
  let maxInFlight = 0;
  cdpSer.send = async (_tid, method, params) => {
    if (method === "Input.dispatchMouseEvent" && params.type === "mousePressed") {
      inFlight += 1;
      maxInFlight = Math.max(maxInFlight, inFlight);
      events.push(`down:${params.x}`);
      await new Promise((r) => setTimeout(r, 15));
    } else if (method === "Input.dispatchMouseEvent" && params.type === "mouseReleased") {
      events.push(`up:${params.x}`);
      inFlight -= 1;
    }
    return {};
  };
  await Promise.all([
    cdpSer.dispatchDrag(1, 10, 10, 100, 100, 2, { html5Drag: false }),
    cdpSer.dispatchDrag(1, 20, 20, 200, 200, 2, { html5Drag: false }),
  ]);
  assert.equal(maxInFlight, 1);
  assert.deepEqual(events, ["down:10", "up:100", "down:20", "up:200"]);

  // 2) Non-dialog mid-drag error sends best-effort mouseReleased + short-timeout setInterceptDrags(false)
  const cdpErr = makeFakeCdp({ attached: true });
  const sentErr = [];
  let dragOverFailed = false;
  cdpErr.send = async (tid, method, params, opts) => {
    sentErr.push({ method, params, opts });
    if (method === "Input.dispatchMouseEvent" && params.type === "mouseMoved" && params.buttons === 1 && !dragOverFailed) {
      queueMicrotask(() => {
        cdpErr._handleCdpEvent(tid, "Input.dragIntercepted", { data: { items: [], dragOperationsMask: 1 } });
      });
    }
    if (method === "Input.dispatchDragEvent" && params.type === "dragOver") {
      dragOverFailed = true;
      throw new Error("dragOver boom");
    }
    return {};
  };
  await assert.rejects(
    cdpErr.dispatchDrag(1, 10, 10, 200, 200, 3, { html5Drag: true }),
    /dragOver boom/
  );
  const relCall = sentErr.find((c) => c.method === "Input.dispatchMouseEvent" && c.params.type === "mouseReleased");
  assert.ok(relCall, "expected best-effort mouseReleased after mid-drag error");
  assert.equal(relCall.opts?.timeoutMs, 1500);
  const disableCall = sentErr.find((c) => c.method === "Input.setInterceptDrags" && c.params.enabled === false);
  assert.ok(disableCall, "expected Input.setInterceptDrags(false) when no dialog is pending");
  assert.equal(disableCall.opts?.timeoutMs, 1500);

  // 3) Dialog active during catch/finally skips both mouseReleased and setInterceptDrags(false)
  const cdpDlg = makeFakeCdp({ attached: true });
  let pendingDlg = null;
  const sentDlg = [];
  cdpDlg.getPendingDialog = () => pendingDlg;
  cdpDlg.send = async (tid, method, params, opts) => {
    sentDlg.push({ method, params, opts });
    if (method === "Input.dispatchMouseEvent" && params.type === "mouseMoved" && params.buttons === 1) {
      queueMicrotask(() => {
        cdpDlg._handleCdpEvent(tid, "Input.dragIntercepted", { data: { items: [], dragOperationsMask: 1 } });
      });
    }
    if (method === "Input.dispatchDragEvent" && params.type === "dragEnter") {
      pendingDlg = { type: "alert", message: "blocked" };
      throw new Error("dialog opened mid-drag");
    }
    return {};
  };
  await assert.rejects(
    cdpDlg.dispatchDrag(1, 10, 10, 200, 200, 3, { html5Drag: true }),
    /dialog opened mid-drag/
  );
  assert.equal(
    sentDlg.some((c) => c.method === "Input.dispatchMouseEvent" && c.params.type === "mouseReleased"),
    false,
    "must not send mouseReleased while a dialog is pending"
  );
  assert.equal(
    sentDlg.some((c) => c.method === "Input.setInterceptDrags" && c.params.enabled === false),
    false,
    "must skip setInterceptDrags(false) while a dialog is pending"
  );
});

// ---------------------------------------------------------------------------
// QA-P2-7: browser_drag iframe ax_* draggable detection via CDP DOM
// ---------------------------------------------------------------------------
test("QA-P2-7: browser_drag checks ax_* backendNodeId via CDP DOM.describeNode/getAttributes and falls back cleanly", async () => {
  const runAxDrag = async ({ meta, sendImpl, fallbackDraggable = false }) => {
    const state = createSwState();
    const cdp = makeFakeCdp({ attached: true });
    cdp.axNodeMap.set(1, new Map([["ax_s1_7", meta]]));
    cdp.resolveAxNodeBox = async (_tid, ref) => ({
      x: ref === "ax_s1_7" ? 80 : 300,
      y: ref === "ax_s1_7" ? 90 : 250,
      label: ref,
    });
    const sendCalls = [];
    cdp.send = async (tid, method, params, opts) => {
      sendCalls.push({ method, params, opts });
      return sendImpl(tid, method, params, opts);
    };
    const seenHtml5 = [];
    cdp.dispatchDrag = async (_tid, _x1, _y1, _x2, _y2, _steps, opts) => {
      seenHtml5.push(opts.html5Drag);
      return { dialogOpened: false, html5Drag: opts.html5Drag };
    };
    let fallbackCalled = false;
    const mockChrome = {
      tabs: {
        get: async () => ({ id: 1, windowId: 1, groupId: -1, url: "https://example.com/dnd", status: "complete" }),
        query: async () => [{ id: 1, windowId: 1, groupId: -1, active: true, url: "https://example.com/dnd", status: "complete" }],
      },
      scripting: {
        executeScript: async ({ args }) => {
          if (Array.isArray(args) && args.length === 2 && args[0] === 80 && args[1] === 90) {
            fallbackCalled = true;
            return [{ result: fallbackDraggable }];
          }
          return [{ result: null }];
        },
      },
      storage: { local: { get: async () => ({}), set: async () => {} }, session: { get: async () => ({}), set: async () => {} } },
    };
    await withGlobals({ chrome: mockChrome }, async () => {
      const ctx = { state, policy: new ExtensionPolicy(), cdp, hub: {} };
      await executeTool(ctx, "browser_drag", {
        tab_id: 1,
        start_ref: "ax_s1_7",
        end_x: 320,
        end_y: 260,
        coordinate_space: "css_pixels",
      });
    });
    return { seenHtml5, sendCalls, fallbackCalled };
  };

  // 1) Explicit draggable="true" in child session OOPIF
  const r1 = await runAxDrag({
    meta: { backendNodeId: 77, sessionId: "sid-1" },
    sendImpl: async (_tid, method) => {
      if (method === "DOM.describeNode") return { node: { nodeId: 12, nodeName: "DIV", attributes: ["draggable", "true"] } };
      return {};
    },
  });
  assert.deepEqual(r1.seenHtml5, [true]);
  assert.equal(r1.fallbackCalled, false);
  assert.deepEqual(r1.sendCalls[0].opts, { sessionId: "sid-1", timeoutMs: 1200 });

  // 2) Ancestor draggable="true" via DOM.getAttributes fallback when node.attributes omitted
  const r2 = await runAxDrag({
    meta: { backendNodeId: 78, sessionId: "sid-2" },
    sendImpl: async (_tid, method, params) => {
      if (method === "DOM.describeNode" && params.backendNodeId === 78) return { node: { nodeId: 10, nodeName: "SPAN", parentId: 9 } };
      if (method === "DOM.getAttributes" && params.nodeId === 10) return { attributes: ["class", "title"] };
      if (method === "DOM.describeNode" && params.nodeId === 9) return { node: { nodeId: 9, nodeName: "DIV", attributes: ["draggable", "true"] } };
      return {};
    },
  });
  assert.deepEqual(r2.seenHtml5, [true]);
  assert.equal(r2.fallbackCalled, false);

  // 3) Failure falls back cleanly to top-frame elementFromPoint check
  const r3 = await runAxDrag({
    meta: { backendNodeId: 79, sessionId: null },
    sendImpl: async () => {
      throw new Error("DOM unavailable");
    },
    fallbackDraggable: true,
  });
  assert.deepEqual(r3.seenHtml5, [true]);
  assert.equal(r3.fallbackCalled, true);
});

// ---------------------------------------------------------------------------
// QA-P3-12: browser_session_tabs(ensure_group) validates all tab_ids before mutating workspace state
// ---------------------------------------------------------------------------
test("QA-P3-12: browser_session_tabs(ensure_group) validates all tab_ids before registering any tab", async () => {
  const state = createSwState();
  const registry = getTabRegistry(state);
  const tabs = new Map([
    [10, { id: 10, windowId: 1, groupId: -1, url: "https://example.com/ok", status: "complete" }],
    [11, { id: 11, windowId: 1, groupId: -1, url: "https://1password.com/vault", status: "complete" }],
  ]);
  const mockChrome = {
    tabs: {
      get: async (id) => {
        const t = tabs.get(id);
        if (!t) throw new Error(`No tab ${id}`);
        return { ...t };
      },
      group: async () => {
        throw new Error("Should not group when validation fails");
      },
    },
    tabGroups: {
      query: async () => [],
      get: async () => null,
      update: async () => {},
    },
    storage: { local: { get: async () => ({}), set: async () => {} }, session: { get: async () => ({}), set: async () => {} } },
  };
  await withGlobals({ chrome: mockChrome }, async () => {
    const ctx = { state, policy: new ExtensionPolicy(), cdp: makeFakeCdp({ attached: false }), hub: {} };
    await assert.rejects(
      executeTool(
        ctx,
        "browser_session_tabs",
        { action: "ensure_group", tab_ids: [10, 11], _session_scope: "mcp:atomic" },
        { source: "mcp" }
      ),
      /restricted tab 11/i
    );
    const ws = registry.getWorkspace("mcp:atomic");
    assert.equal(ws.tabIds.has(10), false, "valid earlier tab 10 must not be registered when later tab 11 fails validation");
    assert.equal(ws.tabIds.has(11), false);
    assert.equal(ws.tabIds.size, 0);
  });
});
