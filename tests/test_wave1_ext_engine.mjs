// Wave 1 Extension Browser Engine regression tests:
// - Lazy CDP attach for pure isolated-world DOM read tools
// - browser_type_text approval binding on ax_ refs & OOPIF richtext isContentEditable
// - browser_list_tabs & detectSpawnedTab URL/title privacy & secret-param redaction
// - browser_tab_group sole-tab cleanup protection, ownedGroupIds/policy ungroup guard, multi-window groupsByWindow merge
// - CDP formatRemoteObject previews, Network postDataPreview redaction, and OOPIF Network.* capture
// - snapshot.js hitTestPointInPage (agySecretField) & shadowVisibleText visibility checks
// - policy.js Windows drive-letter home jail, .p8 / id_ed25519_sk / .git/config / kubeconfig, & Python parity
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { CdpManager, formatRemoteObject, redactPostDataPreview } from "../extension/lib/cdp.js";
import { LocalNetworkGuard } from "../extension/lib/local_network_guard.js";
import {
  BLOCKED_SCHEMES,
  DEFAULT_DENIED_DOMAINS,
  DEFAULT_SENSITIVE_DOMAINS,
  ExtensionPolicy,
  READ_ONLY_TOOLS,
  validateUploadFilePaths,
} from "../extension/lib/policy.js";
import { hitTestPointInPage, waitConditionInPage } from "../extension/lib/snapshot.js";
import { createSwState } from "../extension/lib/sw_state.js";
import {
  approvalTargetSpecs,
  executeTool,
  sanitizeTabUrlForListing,
} from "../extension/lib/tool_executor.js";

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
// 1. Lazy CDP attach for pure read-only DOM tools
// ---------------------------------------------------------------------------------------------------------

test("Lazy CDP attach: pure DOM read tools skip ensureAttached when unattached; AX tree & mutations still attach", async () => {
  const tab = { id: 10, windowId: 1, url: "https://docs.example.com/guide", title: "Guide", active: true, status: "complete" };
  const attachCalls = [];
  const chromeMock = {
    tabs: {
      get: async () => ({ ...tab }),
      query: async () => [{ ...tab }],
      update: async () => ({ ...tab }),
    },
    windows: { update: async () => ({}) },
    scripting: {
      executeScript: async ({ func }) => {
        if (func.name === "buildPageSnapshotInPage") return [{ result: { ok: true, snapshot: "[ref_1] heading Guide" } }];
        if (func.name === "extractReadablePageTextInPage") return [{ result: { ok: true, text: "Guide body text" } }];
        if (func.name === "collectSecretFieldValuesInPage") return [{ frameId: 0, result: { ok: true, origin: "https://docs.example.com", values: [] } }];
        if (func.name === "listOwnHostsInPage") return [{ result: 0 }];
        if (func.name === "isActiveElementSensitiveInPage") return [{ result: { isSensitive: false, inspected: true, focused: true } }];
        return [{ result: null }];
      },
    },
  };
  const cdp = {
    attachedTabs: new Set(),
    ensureAttached: async (tabId) => {
      attachCalls.push(tabId);
      cdp.attachedTabs.add(tabId);
      return true;
    },
    getPendingDialog: () => null,
    readCompactAxTree: async () => ({ text: '[ax_1] heading "Guide"', ownHosts: 0 }),
    dispatchKey: async () => ({ dialogOpened: false }),
    waitForActionSettle: async () => ({ settled: true, dialogOpened: false }),
  };
  const state = createSwState();
  state.showAgentOverlay = false;
  state.autoGroupTabs = false;
  const ctx = { state, policy: new ExtensionPolicy({ mode: "autonomous" }), cdp, hub: { send: () => {} } };

  await withGlobals({ chrome: chromeMock }, async () => {
    // Pure read-only DOM tools on an unattached tab must NOT pop Chrome's debugger infobar
    const readRes = await executeTool(ctx, "browser_read_page", {});
    assert.equal(readRes.result.ok, true);
    const textRes = await executeTool(ctx, "browser_get_page_text", {});
    assert.equal(textRes.result.ok, true);
    const findRes = await executeTool(ctx, "browser_find_elements", { query: "Guide" });
    assert.equal(findRes.result.ok, true);
    assert.deepEqual(attachCalls, [], "pure DOM reads must not eagerly attach CDP");
    assert.equal(cdp.attachedTabs.has(10), false);

    // browser_read_page with use_cdp_ax_tree=true MUST attach CDP
    const axRes = await executeTool(ctx, "browser_read_page", { use_cdp_ax_tree: true });
    assert.match(axRes.result.cdp_ax_tree, /\[ax_1\] heading "Guide"/);
    assert.ok(attachCalls.includes(10), "use_cdp_ax_tree=true must attach CDP");
    assert.equal(cdp.attachedTabs.has(10), true);

    // When already attached, pure DOM reads continue working cleanly & honor pending dialogs
    cdp.getPendingDialog = () => ({ type: "alert", message: "Wait!" });
    const dlgRes = await executeTool(ctx, "browser_read_page", {});
    assert.equal(dlgRes.result.pending_dialog.type, "alert");
    assert.match(dlgRes.result.notice, /browser_handle_dialog/);

    // Mutating tools on an unattached tab still eagerly attach CDP
    cdp.attachedTabs.clear();
    cdp.getPendingDialog = () => null;
    attachCalls.length = 0;
    await executeTool(ctx, "browser_press_key", { key: "Tab" });
    assert.deepEqual(attachCalls, [10], "mutating tools must eagerly attach CDP");
  });
});

// ---------------------------------------------------------------------------------------------------------
// 2. browser_type_text approval binding on ax_ refs & OOPIF richtext isContentEditable
// ---------------------------------------------------------------------------------------------------------

test("approvalTargetSpecs resolves ax_ refs for browser_type_text, and resolveAxNodeBox sets isContentEditable from editable==='richtext'", async () => {
  const cdpMock = {
    resolveAxNodeBox: async (_tabId, ref) => {
      if (ref === "ax_5") return { x: 140, y: 260, label: "Search" };
      if (ref === "ax_s1_9") return { x: 420, y: 310, label: "Editor" };
      throw new Error(`unexpected ref ${ref}`);
    },
  };
  assert.deepEqual(
    await approvalTargetSpecs(cdpMock, 7, "browser_type_text", { ref_id: "ax_5" }),
    [{ kind: "point", x: 140, y: 260 }]
  );
  assert.deepEqual(
    await approvalTargetSpecs(cdpMock, 7, "browser_type_text", { ref_id: "ax_s1_9" }),
    [{ kind: "point", x: 420, y: 310 }]
  );
  assert.deepEqual(
    await approvalTargetSpecs(cdpMock, 7, "browser_type_text", { ref_id: "ref_3" }),
    [{ kind: "ref", ref: "ref_3" }]
  );
  assert.deepEqual(
    await approvalTargetSpecs(cdpMock, 7, "browser_type_text", {}),
    [{ kind: "focused" }]
  );

  // Real CdpManager.resolveAxNodeBox: editable === "richtext" -> isContentEditable: true (including OOPIF)
  const chromeFake = {
    runtime: { id: "ext-wave1" },
    debugger: {
      attach: async () => {},
      detach: async () => {},
      sendCommand: async (target, method) => {
        if (method === "Accessibility.getFullAXTree") {
          if (target.sessionId === "sid-oopif") {
            return {
              nodes: [
                {
                  nodeId: "9",
                  role: { value: "textbox" },
                  name: { value: "Rich Composer" },
                  backendDOMNodeId: 901,
                  properties: [
                    { name: "editable", value: { type: "token", value: "richtext" } },
                    { name: "multiline", value: { type: "boolean", value: true } },
                  ],
                },
              ],
            };
          }
          return {
            nodes: [
              {
                nodeId: "1",
                role: { value: "textbox" },
                name: { value: "Plain Input" },
                backendDOMNodeId: 101,
                properties: [{ name: "editable", value: { type: "token", value: "plaintext" } }],
              },
            ],
          };
        }
        if (method === "DOM.getFrameOwner") return { backendNodeId: 500 };
        if (method === "DOM.getContentQuads") return { quads: [[10, 20, 210, 20, 210, 120, 10, 120]] };
        if (method === "Page.getLayoutMetrics") return { cssLayoutViewport: { clientWidth: 200, clientHeight: 100 } };
        return {};
      },
      onEvent: { addListener: () => {} },
      onDetach: { addListener: () => {} },
    },
    tabs: { onRemoved: { addListener: () => {} } },
  };

  await withGlobals({ chrome: chromeFake }, async () => {
    const cdp = new CdpManager({ policy: new ExtensionPolicy() });
    cdp._ownHostNodeIds = async () => ({ ids: new Set(), hosts: 0 });
    cdp.attachedTabs.add(3);
    cdp.enabledDomains.set(3, new Set(["Runtime", "Log", "Network", "Page"]));
    cdp.childSessions.set(
      3,
      new Map([["sid-oopif", { sessionId: "sid-oopif", targetId: "frame-2", parentSessionId: null, url: "https://editor.example/", index: 1 }]])
    );
    await cdp.readCompactAxTree(3, 50);
    const plain = await cdp.resolveAxNodeBox(3, "ax_1");
    const richOopif = await cdp.resolveAxNodeBox(3, "ax_s1_9");
    assert.equal(plain.isContentEditable, false);
    assert.equal(richOopif.inIframe, true);
    assert.equal(richOopif.isContentEditable, true);
    assert.equal(richOopif.editable, "richtext");

    // Typing a newline into the OOPIF richtext ax_ ref uses Shift+Enter instead of plain Enter
    const dispatchedKeys = [];
    const tab = { id: 3, windowId: 1, url: "https://app.example/", active: true, status: "complete" };
    const execChrome = {
      ...chromeFake,
      tabs: { get: async () => ({ ...tab }), query: async () => [{ ...tab }], update: async () => ({ ...tab }) },
      windows: { update: async () => ({}) },
      scripting: {
        executeScript: async ({ func }) => {
          if (func.name === "isActiveElementSensitiveInPage") return [{ result: { isSensitive: false, inspected: true, focused: true } }];
          if (func.name === "describeTypingTargetInPage") return [{ result: { kind: "other", tagName: "IFRAME" } }];
          if (func.name === "trackTypingTargetInPage") return [{ result: { ok: true, inFrame: true } }];
          return [{ result: null }];
        },
      },
    };
    const cdpExec = {
      attachedTabs: new Set([3]),
      ensureAttached: async () => false,
      getPendingDialog: () => null,
      resolveAxNodeBox: async () => richOopif,
      dispatchClick: async () => ({ dialogOpened: false }),
      dispatchInsertText: async () => ({ dialogOpened: false }),
      dispatchKey: async (_t, key, mods) => {
        dispatchedKeys.push({ key, mods: [...(mods || [])] });
        return { dialogOpened: false };
      },
      waitForActionSettle: async () => ({ settled: true, dialogOpened: false }),
    };
    const state = createSwState();
    state.showAgentOverlay = false;
    state.autoGroupTabs = false;
    const ctx = { state, policy: new ExtensionPolicy({ mode: "autonomous" }), cdp: cdpExec, hub: { send: () => {} } };
    await withGlobals({ chrome: execChrome }, async () => {
      await executeTool(ctx, "browser_type_text", {
        ref_id: "ax_s1_9",
        text: "hello\nworld",
        _newline_submit_needs_approval: false,
      });
    });
    assert.deepEqual(dispatchedKeys, [{ key: "Enter", mods: ["Shift"] }]);
  });
});

// ---------------------------------------------------------------------------------------------------------
// 3. browser_list_tabs & detectSpawnedTab privacy & secret-param redaction
// ---------------------------------------------------------------------------------------------------------

test("sanitizeTabUrlForListing, browser_list_tabs, and detectSpawnedTab redact restricted tabs and secret URL params", async () => {
  // Query + hash params redaction
  const clean1 = sanitizeTabUrlForListing(
    "https://app.example.com/oauth/cb?code=AUTH123&state=ok&api_key=sk-live-99&page=2#access_token=tok_xyz&id_token=id_abc&tab=home"
  );
  assert.equal(
    clean1,
    "https://app.example.com/oauth/cb?code=[REDACTED]&state=ok&api_key=[REDACTED]&page=2#access_token=[REDACTED]&id_token=[REDACTED]&tab=home"
  );
  // SPA hash-route query params
  const clean2 = sanitizeTabUrlForListing(
    "https://spa.example.com/#/reset?token=reset999&sig=hmac123&author=alice&view=1"
  );
  assert.equal(
    clean2,
    "https://spa.example.com/#/reset?token=[REDACTED]&sig=[REDACTED]&author=alice&view=1"
  );
  // Plain fragment anchor preserved
  assert.equal(
    sanitizeTabUrlForListing("https://docs.example.com/ref?q=hello#getting-started"),
    "https://docs.example.com/ref?q=hello#getting-started"
  );
  // All 19 required sensitive param names are redacted
  for (const param of [
    "token",
    "access_token",
    "id_token",
    "refresh_token",
    "code",
    "api_key",
    "apikey",
    "key",
    "secret",
    "password",
    "passwd",
    "pwd",
    "auth",
    "session",
    "sid",
    "jwt",
    "bearer",
    "sig",
    "signature",
  ]) {
    const out = sanitizeTabUrlForListing(`https://example.com/p?${param}=SENSITIVE_VAL&ok=1`);
    assert.equal(out, `https://example.com/p?${param}=[REDACTED]&ok=1`, `must redact ${param}`);
  }

  // browser_list_tabs redacts denied domains & internal schemes completely, and sanitizes allowed tabs
  const tabsList = [
    { id: 1, url: "https://my.1password.com/vaults/all", title: "1Password — Family Vault", active: true, windowId: 1, groupId: -1 },
    { id: 2, url: "https://vault.bitwarden.com/#/vault", title: "Bitwarden Vault", active: false, windowId: 1, groupId: -1 },
    { id: 3, url: "chrome://settings/passwords", title: "Password Manager", active: false, windowId: 1, groupId: -1 },
    { id: 4, url: "chrome-extension://abcdef/sidepanel.html", title: "Antigravity", active: false, windowId: 1, groupId: -1 },
    { id: 5, url: "https://app.example.com/cb?access_token=SECRET_TOK&view=1", title: "Dashboard", active: false, windowId: 1, groupId: -1 },
    { id: 6, url: "http://127.0.0.1:8080/admin", title: "Local Admin Secret", active: false, windowId: 1, groupId: -1 },
  ];
  const policy = new ExtensionPolicy({ mode: "balanced" });
  const guard = new LocalNetworkGuard({ policy });
  guard.noteContact(6, "http://127.0.0.1:8080/admin", { agentCreated: true });

  const chromeMock = {
    tabs: { query: async () => tabsList.map((t) => ({ ...t })) },
    tabGroups: { query: async () => [] },
  };
  const state = createSwState();
  const ctx = {
    state,
    policy,
    cdp: { attachedTabs: new Set(), localNetworkGuard: guard },
    hub: { send: () => {} },
  };

  await withGlobals({ chrome: chromeMock }, async () => {
    const out = await executeTool(ctx, "browser_list_tabs", {});
    const byId = new Map(out.result.tabs.map((t) => [t.id, t]));
    for (const restrictedId of [1, 2, 3, 4]) {
      assert.equal(byId.get(restrictedId).url, "[restricted_url]", `tab ${restrictedId} url`);
      assert.equal(byId.get(restrictedId).title, "[restricted]", `tab ${restrictedId} title`);
    }
    assert.equal(out.currentUrl, "", "active restricted tab must not leak into currentUrl");
    assert.equal(byId.get(5).url, "https://app.example.com/cb?access_token=[REDACTED]&view=1");
    assert.equal(byId.get(5).title, "Dashboard");
    // Unapproved local tab still keeps URL (for N6 tests) while hiding its title
    assert.equal(byId.get(6).url, "http://127.0.0.1:8080/admin");
    assert.equal(byId.get(6).title, "");
  });

  // detectSpawnedTab redacts BOTH url and title when spawned tab is blocked by policy, and sanitizes allowed URLs
  let spawnedTabs = [];
  const openerTab = { id: 20, windowId: 1, url: "https://example.com/", title: "Home", active: true, status: "complete" };
  const spawnChrome = {
    tabs: {
      get: async () => ({ ...openerTab }),
      update: async () => ({ ...openerTab }),
      query: async () => [{ ...openerTab }, ...spawnedTabs.map((t) => ({ ...t }))],
    },
    windows: { update: async () => ({}) },
    scripting: {
      executeScript: async ({ func }) => {
        if (func.name === "hitTestPointInPage") return [{ result: { found: true, label: "Open", riskSources: ["Open"] } }];
        return [{ result: null }];
      },
    },
    storage: { session: { set: async () => {} } },
  };
  let nextSpawn = null;
  const spawnCdp = {
    attachedTabs: new Set([20]),
    ensureAttached: async () => false,
    getPendingDialog: () => null,
    getViewportCss: async () => ({ cssWidth: 1000, cssHeight: 800 }),
    dispatchClick: async () => {
      if (nextSpawn) spawnedTabs.push(nextSpawn);
      return { dialogOpened: false };
    },
    waitForActionSettle: async () => ({ settled: true, dialogOpened: false }),
  };
  const spawnState = createSwState();
  spawnState.showAgentOverlay = false;
  spawnState.autoGroupTabs = false;
  const spawnCtx = { state: spawnState, policy: new ExtensionPolicy({ mode: "autonomous" }), cdp: spawnCdp, hub: { send: () => {} } };

  await withGlobals({ chrome: spawnChrome }, async () => {
    nextSpawn = { id: 21, openerTabId: 20, url: "https://1password.com/vault", title: "1Password Vault Secret" };
    const clickOut = await executeTool(spawnCtx, "browser_click_at", { x: 100, y: 100, coordinate_space: "css_pixels" });
    assert.deepEqual(clickOut.result.spawned_tab, {
      tab_id: 21,
      url: "[restricted_url]",
      title: "[restricted]",
      blocked_by_policy: true,
    });

    // Allowed spawned tab sanitizes secret query/hash params
    nextSpawn = {
      id: 22,
      openerTabId: 20,
      url: "https://auth.example.com/done?code=OAUTH_CODE&ok=1#token=HASH_TOK",
      title: "Signed in",
    };
    const clickOut2 = await executeTool(spawnCtx, "browser_click_at", { x: 100, y: 100, coordinate_space: "css_pixels" });
    assert.deepEqual(clickOut2.result.spawned_tab, {
      tab_id: 22,
      url: "https://auth.example.com/done?code=[REDACTED]&ok=1#token=[REDACTED]",
      title: "Signed in",
    });
  });
});

// ---------------------------------------------------------------------------------------------------------
// 4. browser_tab_group: sole-tab cleanup guard, ownedGroupIds/policy ungroup guard, multi-window merge
// ---------------------------------------------------------------------------------------------------------

function makeMultiWindowTabChrome(initialTabs, initialGroups = []) {
  const tabs = new Map(initialTabs.map((t) => [t.id, { windowId: 100, groupId: -1, active: false, ...t }]));
  const groups = new Map(initialGroups.map((g) => [g.id, { windowId: 100, title: "", color: "grey", ...g }]));
  let nextGid = 200;
  const log = { removed: [], ungrouped: [], grouped: [] };
  const chromeMock = {
    storage: { session: { get: async () => ({}), set: async () => {} }, local: { get: async () => ({}), set: async () => {} } },
    sidePanel: { setOptions: async () => {} },
    tabs: {
      get: async (id) => {
        if (!tabs.has(id)) throw new Error(`No tab ${id}`);
        return { ...tabs.get(id) };
      },
      query: async (q = {}) =>
        [...tabs.values()].filter(
          (t) =>
            (q.groupId == null || t.groupId === q.groupId) &&
            (q.windowId == null || t.windowId === q.windowId) &&
            (!q.active || t.active)
        ),
      group: async ({ tabIds, groupId }) => {
        let gid = groupId;
        if (gid == null) {
          gid = nextGid++;
          const firstTab = tabs.get(tabIds[0]);
          groups.set(gid, { id: gid, windowId: firstTab?.windowId ?? 100, title: "", color: "grey" });
        }
        for (const id of tabIds) tabs.get(id).groupId = gid;
        log.grouped.push({ tabIds: [...tabIds], gid });
        return gid;
      },
      ungroup: async (ids) => {
        const list = [].concat(ids);
        for (const id of list) tabs.get(id).groupId = -1;
        log.ungrouped.push(list);
      },
      remove: async (id) => {
        tabs.delete(id);
        log.removed.push(id);
      },
      update: async (id) => ({ ...tabs.get(id) }),
    },
    tabGroups: {
      get: async (gid) => {
        if (!groups.has(gid)) throw new Error(`No group ${gid}`);
        return { ...groups.get(gid) };
      },
      query: async () => [...groups.values()],
      update: async (gid, patch) => {
        Object.assign(groups.get(gid), patch);
      },
    },
  };
  return { tabs, groups, log, chromeMock };
}

test("browser_tab_group: cleanup protects sole remaining session-group tab, ungroup enforces ownedGroupIds & policy, and group merges groupsByWindow", async () => {
  const fake = makeMultiWindowTabChrome(
    [
      { id: 1, windowId: 100, url: "https://example.com/a", groupId: 50, active: true }, // user's personal group
      { id: 2, windowId: 100, url: "https://1password.com/vault", groupId: 60 }, // denied domain inside owned group
      { id: 3, windowId: 100, url: "https://example.com/c", groupId: 60 }, // owned group, win 100
      { id: 4, windowId: 100, url: "https://example.com/d", groupId: 60 }, // owned group, win 100
      { id: 5, windowId: 200, url: "https://example.com/e", groupId: -1 }, // win 200
      { id: 6, windowId: 300, url: "https://example.com/f", groupId: -1 }, // win 300
    ],
    [
      { id: 50, windowId: 100, title: "Personal", color: "purple" },
      { id: 60, windowId: 100, title: "Antigravity", color: "blue" },
    ]
  );

  const state = createSwState();
  state.ownedGroupIds.add(60);
  state.sessionGroups.set(state.sessionKey, {
    groupId: 60,
    windowId: 100,
    groupsByWindow: { 100: 60 },
    title: "Antigravity",
    baseTitle: "Antigravity",
    color: "blue",
    hex: "#3b82f6",
    done: false,
  });
  state.antigravityGroupsByWindow.set(100, 60);
  const policy = new ExtensionPolicy({ mode: "unattended" });
  const ctx = {
    state,
    policy,
    cdp: { attachedTabs: new Set(), detach: async () => {} },
    hub: { send: () => {} },
  };

  await withGlobals({ chrome: fake.chromeMock }, async () => {
    // 1. ungroup MUST refuse a user's personal group (not in ownedGroupIds)
    await assert.rejects(
      executeTool(ctx, "browser_tab_group", { action: "ungroup", tab_ids: [1] }),
      /not owned by Antigravity/i
    );
    assert.equal(fake.tabs.get(1).groupId, 50);
    assert.deepEqual(fake.log.ungrouped, []);

    // 2. ungroup MUST refuse denied-domain tabs even if in an owned group
    await assert.rejects(
      executeTool(ctx, "browser_tab_group", { action: "ungroup", tab_ids: [2] }),
      /Extension policy blocked ungrouping restricted tab 2/i
    );
    assert.deepEqual(fake.log.ungrouped, []);

    // 3. Mixed ungroup: ungroups owned tab 3 while skipping unowned user-group tab 1
    const mixOut = await executeTool(ctx, "browser_tab_group", { action: "ungroup", tab_ids: [1, 3] });
    assert.deepEqual(mixOut.result, { ungrouped: [3], skipped_unowned: [1] });
    assert.equal(fake.tabs.get(1).groupId, 50);
    assert.equal(fake.tabs.get(3).groupId, -1);

    // 4. Multi-window group MUST preserve/merge groupsByWindow across windows 100, 200, and 300
    const grpOut = await executeTool(ctx, "browser_tab_group", { action: "group", tab_ids: [5, 6], title: "Research" });
    assert.equal(grpOut.result.tab_ids.length, 2);
    const rec = state.sessionGroups.get(state.sessionKey);
    assert.equal(rec.groupsByWindow[100], 60, "earlier window 100 must be preserved");
    assert.ok(typeof rec.groupsByWindow[200] === "number", "window 200 group must be recorded");
    assert.ok(typeof rec.groupsByWindow[300] === "number", "window 300 group must be recorded");
    assert.notEqual(rec.groupsByWindow[200], rec.groupsByWindow[300]);

    // 5. cleanup MUST protect the sole remaining tab in an active session group so Side Panel stays open
    // Put two agent tabs (3, 4) into a fresh active session group (only tabs 3 and 4 in group 60; remove tab 2 first)
    fake.tabs.delete(2);
    fake.tabs.get(3).groupId = 60;
    fake.tabs.get(4).groupId = 60;
    state.agentCreatedTabs.add(3);
    state.agentCreatedTabs.add(4);
    state.agentCreatedTabs.add(5); // sole tab in win 200 group!
    const cleanOut = await executeTool(ctx, "browser_tab_group", { action: "cleanup" });
    // Tab 3 closes (leaving tab 4 as sole remaining in group 60), tab 4 is kept, tab 5 is kept (sole in win 200 group)
    assert.deepEqual(cleanOut.result.cleaned_up_tabs, [3]);
    assert.deepEqual(cleanOut.result.kept_sole_group_tabs, [4, 5]);
    assert.equal(fake.tabs.has(3), false);
    assert.equal(fake.tabs.has(4), true);
    assert.equal(fake.tabs.has(5), true);
  });
});

// ---------------------------------------------------------------------------------------------------------
// 5. CDP console object previews, Network postDataPreview redaction, and OOPIF Network.* capture
// ---------------------------------------------------------------------------------------------------------

test("CDP formatRemoteObject renders compact object & array previews capped at 6 properties / 240 chars", () => {
  // Plain object preview
  const errObj = {
    type: "object",
    className: "Object",
    description: "Object",
    preview: {
      type: "object",
      overflow: false,
      properties: [
        { name: "status", type: "number", value: "500" },
        { name: "msg", type: "string", value: "bad" },
      ],
    },
  };
  assert.equal(formatRemoteObject(errObj), '{status: 500, msg: "bad"}');

  // Array preview
  const arrObj = {
    type: "object",
    subtype: "array",
    description: "Array(2)",
    preview: {
      type: "object",
      subtype: "array",
      overflow: false,
      properties: [
        { name: "0", type: "string", value: "item1" },
        { name: "1", type: "number", value: "42" },
      ],
    },
  };
  assert.equal(formatRemoteObject(arrObj), '["item1", 42]');

  // >6 properties capped at 6 with ellipsis
  const manyProps = {
    type: "object",
    description: "Object",
    preview: {
      type: "object",
      overflow: false,
      properties: Array.from({ length: 10 }, (_, i) => ({ name: `k${i}`, type: "number", value: String(i) })),
    },
  };
  assert.equal(formatRemoteObject(manyProps), "{k0: 0, k1: 1, k2: 2, k3: 3, k4: 4, k5: 5, ...}");

  // >240 chars capped cleanly
  const hugeObj = {
    type: "object",
    description: "Object",
    preview: {
      type: "object",
      properties: [
        { name: "a", type: "string", value: "x".repeat(200) },
        { name: "b", type: "string", value: "y".repeat(200) },
      ],
    },
  };
  const formattedHuge = formatRemoteObject(hugeObj);
  assert.ok(formattedHuge.length <= 240, `expected <=240 chars, got ${formattedHuge.length}`);
  assert.ok(formattedHuge.endsWith("...}"));

  // Console integration: console.error("fail", errObj)
  const cdp = new CdpManager({ policy: new ExtensionPolicy() });
  cdp._handleCdpEvent(9, "Runtime.consoleAPICalled", {
    type: "error",
    args: [{ type: "string", value: "fail" }, errObj],
  });
  const logs = cdp.getConsoleEntries(9, "error", 10);
  assert.equal(logs[0].text, 'fail {status: 500, msg: "bad"}');
});

test("CDP redactPostDataPreview and Network.requestWillBeSent redact JSON/form secrets and cap at 512 chars", () => {
  // JSON payload with nested sensitive fields + benign fields
  const jsonOut = redactPostDataPreview(
    JSON.stringify({
      username: "alice",
      author: "bob",
      password: "SuperSecretPassword!",
      authorization: "Bearer eyJabc123456",
      nested: { access_token: "tok_999", clientSecret: "sec_888", safe: true },
    })
  );
  assert.equal(jsonOut.includes("SuperSecretPassword"), false);
  assert.equal(jsonOut.includes("eyJabc123456"), false);
  assert.equal(jsonOut.includes("tok_999"), false);
  assert.equal(jsonOut.includes("sec_888"), false);
  assert.match(jsonOut, /"username":"alice"/);
  assert.match(jsonOut, /"author":"bob"/);
  assert.match(jsonOut, /"password":"\[REDACTED\]"/);
  assert.match(jsonOut, /"access_token":"\[REDACTED\]"/);

  // Form-urlencoded payload
  const formOut = redactPostDataPreview("user=alice&password=s3cr3t&refresh_token=rf_123&note=hello");
  assert.equal(formOut, "user=alice&password=[REDACTED]&refresh_token=[REDACTED]&note=hello");

  // Truncated / malformed JSON fallback
  const badJsonOut = redactPostDataPreview('{"email":"a@b.com","password":"raw_secret_value","token":"tok123');
  assert.equal(badJsonOut.includes("raw_secret_value"), false);
  assert.equal(badJsonOut.includes("tok123"), false);
  assert.match(badJsonOut, /"email":"a@b\.com"/);

  // 512 char cap
  const longOut = redactPostDataPreview(JSON.stringify({ note: "z".repeat(900) }));
  assert.ok(longOut.length <= 512, `expected <=512, got ${longOut.length}`);
  assert.ok(longOut.endsWith("..."));

  // Integration in Network.requestWillBeSent
  const cdp = new CdpManager({ policy: new ExtensionPolicy() });
  cdp._handleCdpEvent(4, "Network.requestWillBeSent", {
    requestId: "r-post",
    type: "Fetch",
    request: {
      url: "https://api.example.com/login",
      method: "POST",
      postData: '{"email":"a@example.com","password":"my_password","apiKey":"sk-123"}',
    },
  });
  cdp._handleCdpEvent(4, "Network.requestWillBeSent", {
    requestId: "r-get",
    type: "Fetch",
    request: { url: "https://api.example.com/me", method: "GET" },
  });
  const entries = cdp.getNetworkEntries(4);
  const postEntry = entries.find((e) => e.requestId === "r-post");
  const getEntry = entries.find((e) => e.requestId === "r-get");
  assert.ok(postEntry.postDataPreview);
  assert.equal(postEntry.postDataPreview.includes("my_password"), false);
  assert.equal(postEntry.postDataPreview.includes("sk-123"), false);
  assert.match(postEntry.postDataPreview, /"email":"a@example\.com"/);
  assert.equal(getEntry.postDataPreview, undefined);
});

test("CDP OOPIF Network.* events are captured under session-scoped keys, respect policy, support body reads, and never wipe main-frame logs", async () => {
  const sent = [];
  const chromeMock = {
    runtime: { id: "ext-wave1" },
    debugger: {
      attach: async () => {},
      sendCommand: async (target, method, params) => {
        sent.push({ target, method, params });
        if (method === "Network.getResponseBody") {
          return { body: '{"iframeOk":true}', base64Encoded: false };
        }
        return {};
      },
      onEvent: { addListener: () => {} },
      onDetach: { addListener: () => {} },
    },
    tabs: { onRemoved: { addListener: () => {} } },
  };

  await withGlobals({ chrome: chromeMock }, async () => {
    const policy = new ExtensionPolicy({ mode: "unattended" });
    const cdp = new CdpManager({ policy });
    cdp.attachedTabs.add(8);

    // Same raw requestId "req-1" in main frame AND OOPIF must never collide
    cdp._handleCdpEvent(8, "Network.requestWillBeSent", {
      requestId: "req-1",
      type: "Fetch",
      request: { url: "https://main.example.com/api", method: "GET" },
    });
    cdp._handleCdpEvent(
      8,
      "Network.requestWillBeSent",
      {
        requestId: "req-1",
        type: "Fetch",
        request: {
          url: "https://widget.example.net/submit",
          method: "POST",
          postData: '{"secret":"oopif_sec","ok":1}',
        },
      },
      "sid-child-1"
    );
    cdp._handleCdpEvent(
      8,
      "Network.responseReceivedExtraInfo",
      { requestId: "req-1", resourceIPAddressSpace: "Public" },
      "sid-child-1"
    );
    cdp._handleCdpEvent(
      8,
      "Network.responseReceived",
      {
        requestId: "req-1",
        response: { url: "https://widget.example.net/submit", status: 201, statusText: "Created", mimeType: "application/json" },
      },
      "sid-child-1"
    );
    cdp._handleCdpEvent(8, "Network.loadingFinished", { requestId: "req-1" }, "sid-child-1");

    // Denied domain inside OOPIF MUST NOT be recorded
    cdp._handleCdpEvent(
      8,
      "Network.requestWillBeSent",
      {
        requestId: "req-denied",
        type: "Fetch",
        request: { url: "https://1password.com/secret", method: "GET" },
      },
      "sid-child-1"
    );

    // OOPIF Page.frameNavigated MUST NOT wipe main-frame console or network logs
    cdp._handleCdpEvent(8, "Runtime.consoleAPICalled", { type: "log", args: [{ type: "string", value: "main log" }] });
    cdp._handleCdpEvent(8, "Page.frameNavigated", { frame: { id: "sub", url: "https://1password.com/vault" } }, "sid-child-1");

    const net = cdp.getNetworkEntries(8);
    assert.equal(net.length, 2);
    const mainReq = net.find((e) => e.requestId === "req-1");
    const oopifReq = net.find((e) => e.requestId === "sid-child-1:req-1");
    assert.ok(mainReq && !mainReq.frameSessionId);
    assert.ok(oopifReq);
    assert.equal(oopifReq.frameSessionId, "sid-child-1");
    assert.equal(oopifReq.status, 201);
    assert.equal(oopifReq.finished, true);
    assert.equal(oopifReq.addressSpace, "Public");
    assert.equal(oopifReq.postDataPreview.includes("oopif_sec"), false);
    assert.match(oopifReq.postDataPreview, /"ok":1/);
    assert.equal(cdp.getConsoleEntries(8).length, 1, "OOPIF navigation must not wipe main-frame console logs");

    // Reading OOPIF response body routes CDP command to child sessionId with unwrapped raw requestId
    const body = await cdp.getNetworkResponseBody(8, "sid-child-1:req-1", {
      approvedByUser: true,
      tabUrl: "https://main.example.com/",
      mode: "unattended",
    });
    assert.equal(body.body, '{"iframeOk":true}');
    const getBodyCmd = sent.find((c) => c.method === "Network.getResponseBody");
    assert.deepEqual(getBodyCmd.target, { tabId: 8, sessionId: "sid-child-1" });
    assert.deepEqual(getBodyCmd.params, { requestId: "req-1" });
  });
});

// ---------------------------------------------------------------------------------------------------------
// 6. Snapshot & Policy edge cases
// ---------------------------------------------------------------------------------------------------------

test("hitTestPointInPage uses agySecretField for -webkit-text-security, cc-exp-*, and show-password toggles", async () => {
  const makeTarget = (attrs = {}, textSecurity = "none") => {
    const win = {
      getComputedStyle: () => ({ webkitTextSecurity: textSecurity, getPropertyValue: () => "" }),
    };
    const el = {
      nodeType: 1,
      tagName: "INPUT",
      type: (attrs.type || "text").toLowerCase(),
      id: attrs.id || "",
      labels: [],
      isContentEditable: false,
      innerText: "",
      textContent: "",
      value: "",
      ownerDocument: { defaultView: win, getElementById: () => null },
      getRootNode() {
        return this.ownerDocument;
      },
      closest: () => el,
      getAttribute: (k) => (k === "id" ? attrs.id || null : attrs[k] ?? null),
    };
    return el;
  };

  let curEl = null;
  const doc = { elementFromPoint: () => curEl, elementsFromPoint: () => (curEl ? [curEl] : []) };
  await withGlobals({ document: doc, window: { getComputedStyle: () => ({ webkitTextSecurity: "none", getPropertyValue: () => "" }) } }, () => {
    // 1. -webkit-text-security masking
    curEl = makeTarget({ type: "text" }, "disc");
    assert.equal(hitTestPointInPage(10, 10).isPassword, true);

    // 2. cc-exp-month / cc-exp-year
    curEl = makeTarget({ type: "text", autocomplete: "cc-exp-month" });
    assert.equal(hitTestPointInPage(10, 10).isPassword, true);
    curEl = makeTarget({ type: "text", autocomplete: "cc-exp-year" });
    assert.equal(hitTestPointInPage(10, 10).isPassword, true);

    // 3. Show-password toggle (was password -> toggled to text)
    const toggled = makeTarget({ type: "password", name: "p" });
    curEl = toggled;
    assert.equal(hitTestPointInPage(10, 10).isPassword, true);
    toggled.type = "text";
    toggled.getAttribute = (k) => (k === "type" ? "text" : k === "name" ? "p" : null);
    assert.equal(hitTestPointInPage(10, 10).isPassword, true);

    // 4. Plain input stays false
    curEl = makeTarget({ type: "text", name: "search" });
    assert.equal(hitTestPointInPage(10, 10).isPassword, false);
  });
});

test("waitConditionInPage shadowVisibleText ignores display:none, visibility:hidden, opacity:0, and hidden Shadow DOM nodes", async () => {
  const styles = new WeakMap();
  const win = {
    getComputedStyle: (el) => styles.get(el) || { display: "block", visibility: "visible", opacity: "1" },
  };
  const makeEl = (tag, text, style = {}, extra = {}) => {
    const el = {
      nodeType: 1,
      tagName: tag,
      ownerDocument: { defaultView: win },
      childNodes: text ? [{ nodeType: 3, textContent: text }] : [],
      ...extra,
    };
    styles.set(el, { display: "block", visibility: "visible", opacity: "1", ...style });
    return el;
  };

  const hiddenDisplay = makeEl("DIV", "HiddenDisplayToken", { display: "none" });
  const hiddenVis = makeEl("SPAN", "HiddenVisToken", { visibility: "hidden" });
  const hiddenOpacity = makeEl("P", "HiddenOpacityToken", { opacity: "0" });
  const hiddenAttr = makeEl("DIV", "HiddenAttrToken", {}, { hidden: true });
  const visibleNode = makeEl("SPAN", "TrulyVisibleShadowText", { display: "inline", opacity: "0.9" });

  const srVisibleHost = {
    childNodes: [hiddenDisplay, hiddenVis, hiddenOpacity, hiddenAttr, visibleNode],
    querySelectorAll: () => [],
  };
  const visibleHost = makeEl("MY-WIDGET", "", {}, { shadowRoot: srVisibleHost });

  const srHiddenHost = {
    childNodes: [makeEl("SPAN", "InsideHiddenHostToken")],
    querySelectorAll: () => [],
  };
  const hiddenHost = makeEl("MY-MODAL", "", { display: "none" }, { shadowRoot: srHiddenHost });

  const doc = {
    body: { innerText: "" },
    defaultView: win,
    querySelectorAll: () => [visibleHost, hiddenHost],
  };

  await withGlobals({ document: doc, window: win, chrome: undefined }, () => {
    assert.equal(waitConditionInPage({ text: "HiddenDisplayToken" }).matched, false);
    assert.equal(waitConditionInPage({ text: "HiddenVisToken" }).matched, false);
    assert.equal(waitConditionInPage({ text: "HiddenOpacityToken" }).matched, false);
    assert.equal(waitConditionInPage({ text: "HiddenAttrToken" }).matched, false);
    assert.equal(waitConditionInPage({ text: "InsideHiddenHostToken" }).matched, false);
    assert.equal(waitConditionInPage({ text: "TrulyVisibleShadowText" }).matched, true);
  });
});

test("policy.js blocks Windows drive-letter home paths, .p8, id_ed25519_sk, .git/config, kubeconfig and stays in 100% parity with hub/policy.py", () => {
  const blocked = [
    "C:\\Users\\Alice\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\History",
    "C:\\Users\\Alice\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\abc\\key4.db",
    "C:\\Users\\Alice\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\Preferences",
    "C:\\Users\\Alice\\AppData\\Local\\1Password\\data.sqlite",
    "D:\\Users\\Bob\\Library\\Keychains\\login.db",
    "C:\\Windows\\System32\\config\\SAM",
    "/Users/alice/certs/AuthKey_XYZ123.p8",
    "C:\\Users\\alice\\keys\\apns.P8",
    "/Users/alice/keys/id_ed25519_sk",
    "/Users/alice/projects/app/.git/config",
    "C:\\Users\\alice\\projects\\app\\.git\\config",
    "/Users/alice/infra/kubeconfig",
    "/Users/alice/infra/kubeconfig.yaml",
  ];
  for (const p of blocked) {
    assert.equal(validateUploadFilePaths([p]).allowed, false, `must block ${p}`);
  }

  // Normal Windows & POSIX document/config paths remain allowed
  assert.equal(validateUploadFilePaths(["C:\\Users\\Alice\\Documents\\report.pdf"]).allowed, true);
  assert.equal(validateUploadFilePaths(["/Users/alice/projects/app/config.json"]).allowed, true);

  // Verify 100% parity of READ_ONLY_TOOLS, BLOCKED_SCHEMES, DEFAULT_DENIED_DOMAINS, DEFAULT_SENSITIVE_DOMAINS with Python
  const pyPolicy = readFileSync(new URL("../hub/policy.py", import.meta.url), "utf8");
  const pyRegistry = readFileSync(new URL("../hub/tool_registry.py", import.meta.url), "utf8");

  const extractPyStrings = (src, varName) => {
    const m = src.match(new RegExp(`${varName}[^=]*=\\s*(?:frozenset\\(\\s*\\{|\\()([\\s\\S]*?)(?:\\}\\s*\\)|\\n\\))`));
    assert.ok(m, `could not locate ${varName} in Python source`);
    return [...m[1].matchAll(/"([^"]+)"/g)].map((x) => x[1]);
  };

  const pyBlockedSchemes = extractPyStrings(pyPolicy, "BLOCKED_SCHEMES").map((s) => `${s}:`);
  assert.deepEqual([...BLOCKED_SCHEMES].sort(), pyBlockedSchemes.sort());

  const pyDenied = extractPyStrings(pyPolicy, "DEFAULT_DENIED_DOMAINS");
  assert.deepEqual([...DEFAULT_DENIED_DOMAINS], pyDenied);

  const pySensitive = extractPyStrings(pyPolicy, "DEFAULT_SENSITIVE_DOMAINS");
  assert.deepEqual([...DEFAULT_SENSITIVE_DOMAINS], pySensitive);

  const pyReadOnly = [...pyRegistry.matchAll(/ToolSpec\("([^"]+)",\s*"read_only"/g)].map((m) => m[1]);
  assert.deepEqual([...READ_ONLY_TOOLS].sort(), pyReadOnly.sort());
});

test("browser_list_tabs limits, prioritizes active/agent tabs, clips long URLs/titles, and never leaks restricted/N6 tabs to query", async () => {
  const tabsList = [];
  for (let i = 1; i <= 35; i++) {
    const longSlug = Array.from({ length: 22 }, (_, j) => `seg-${i}-${j}`).join("/");
    tabsList.push({
      id: i,
      url: `https://docs.example.com/${longSlug}?idx=${i}`,
      title: `Long Workspace Page #${i} — ${"Summary ".repeat(18)}`,
      active: i === 32,
      windowId: i % 2 === 0 ? 2 : 1,
      groupId: i === 32 ? 50 : i === 3 ? 60 : -1,
    });
  }
  // Tab 5: denied password manager domain
  tabsList[4] = {
    id: 5,
    url: "https://my.1password.com/vaults/all",
    title: "1Password — Family Vault",
    active: false,
    windowId: 2,
    groupId: -1,
  };
  // Tab 6: unapproved N6 local network tab with hidden title
  tabsList[5] = {
    id: 6,
    url: "http://127.0.0.1:8080/admin",
    title: "Local Admin Secret",
    active: false,
    windowId: 2,
    groupId: -1,
  };
  // Tab 10: allowed tab with redacted OAuth token
  tabsList[9] = {
    id: 10,
    url: "https://github.com/org/repo?access_token=SECRET_TOK_123&view=1",
    title: "GitHub Repository",
    active: false,
    windowId: 2,
    groupId: -1,
  };

  const policy = new ExtensionPolicy({ mode: "balanced" });
  const guard = new LocalNetworkGuard({ policy });
  guard.noteContact(6, "http://127.0.0.1:8080/admin", { agentCreated: true });

  const state = createSwState();
  state.agentCreatedTabs.add(31);

  const chromeMock = {
    tabs: { query: async () => tabsList.map((t) => ({ ...t })) },
    tabGroups: {
      query: async () => [
        { id: 50, title: "Antigravity", color: "blue", collapsed: false },
        { id: 60, title: "Old Group", color: "grey", collapsed: true },
      ],
    },
  };
  const ctx = {
    state,
    policy,
    cdp: { attachedTabs: new Set(), localNetworkGuard: guard },
    hub: { send: () => {} },
  };

  await withGlobals({ chrome: chromeMock }, async () => {
    // 1. Default limit=10 prioritizes active (32), then agent_created (31), then window 2
    const out = await executeTool(ctx, "browser_list_tabs", {});
    assert.equal(out.result.tabs.length, 10);
    assert.equal(out.result.total_tabs, 35);
    assert.equal(out.result.omitted_tabs, 25);
    assert.equal(out.result.tabs[0].id, 32);
    assert.equal(out.result.tabs[1].id, 31);
    assert.ok(out.result.tabs[0].url.length <= 180 && out.result.tabs[0].url.endsWith("…"));
    assert.ok(out.result.tabs[0].title.length <= 100 && out.result.tabs[0].title.endsWith("…"));

    // 2. agent_only filters cleanly and drops unreferenced groups
    const agentOut = await executeTool(ctx, "browser_list_tabs", { agent_only: true });
    assert.deepEqual(
      agentOut.result.tabs.map((t) => t.id),
      [31],
    );
    assert.equal(agentOut.result.total_tabs, 35);
    assert.equal(agentOut.result.omitted_tabs, undefined);
    assert.deepEqual(agentOut.result.groups, []);

    // 3. current_window_only filters to active window (windowId=2)
    const winOut = await executeTool(ctx, "browser_list_tabs", { current_window_only: true, limit: 50 });
    assert.ok(winOut.result.tabs.length > 0 && winOut.result.tabs.every((t) => t.windowId === 2));

    // 4. query matches allowed tab and NEVER leaks denied domains, N6 hidden titles, or redacted tokens
    const ghOut = await executeTool(ctx, "browser_list_tabs", { query: "github" });
    assert.deepEqual(
      ghOut.result.tabs.map((t) => t.id),
      [10],
    );
    assert.ok(!ghOut.result.tabs[0].url.includes("SECRET_TOK_123"));

    for (const probe of ["1password", "family vault", "local admin", "SECRET_TOK_123"]) {
      const leakOut = await executeTool(ctx, "browser_list_tabs", { query: probe });
      assert.deepEqual(leakOut.result.tabs, [], `query=${probe} must not match restricted/hidden/redacted content`);
    }
  });
});
