import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import {
  applyFaviconBadgeInPage,
  getBadgedTabIds,
  restoreAllFaviconBadges,
  restoreFaviconBadgeInPage,
  restoreTabFaviconBadge,
  setTabFaviconBadge,
} from "../extension/lib/favicon_badge.js";
import {
  handleChatCanceled,
  handleChatError,
  handleChatResult,
  handleChatStarted,
  handleChatTool,
} from "../extension/lib/hub_events/turn_lifecycle.js";
import {
  buildManagedPolicySyncPayload,
  loadManagedPolicy,
  matchesEnterpriseUrlPattern,
  normalizeManagedPolicy,
  watchManagedPolicy,
} from "../extension/lib/managed_policy.js";
import {
  OUTBOUND_HUB_BUILDERS,
  buildManagedPolicySyncMessage,
} from "../extension/lib/panel_commands/outbound.js";
import { ExtensionPolicy } from "../extension/lib/policy.js";
import {
  DEFAULT_IDLE_GROUP_CLEANUP_MINUTES,
  IDLE_GROUP_CLEANUP_ALARM,
  cleanupIdleTabGroups,
  resolveIdleGroupCleanupMinutes,
} from "../extension/lib/sw_lifecycle.js";
import { createSwState, getTurnRegistry } from "../extension/lib/sw_state.js";
import { getTabRegistry } from "../extension/lib/tab_registry.js";
import { createSidepanelState } from "../extension/ui/sidepanel/state.js";
import { createViewsController } from "../extension/ui/sidepanel/views.js";

function withMockGlobals(overrides, fn) {
  const prev = {};
  for (const key of Object.keys(overrides)) {
    prev[key] = Object.prototype.hasOwnProperty.call(globalThis, key) ? globalThis[key] : undefined;
    if (overrides[key] === undefined) {
      delete globalThis[key];
    } else {
      globalThis[key] = overrides[key];
    }
  }
  const restore = () => {
    for (const key of Object.keys(overrides)) {
      if (prev[key] === undefined) {
        delete globalThis[key];
      } else {
        globalThis[key] = prev[key];
      }
    }
  };
  try {
    const out = fn();
    if (out && typeof out.then === "function") {
      return out.finally(restore);
    }
    restore();
    return out;
  } catch (err) {
    restore();
    throw err;
  }
}

// ---------------------------------------------------------------------------
// 1. managed_schema.json & manifest.json
// ---------------------------------------------------------------------------

test("Deliverable 1: managed_schema.json and manifest.json declare valid MV3 enterprise, optional_permissions, offscreen & sandbox contracts", () => {
  const schema = JSON.parse(
    readFileSync(new URL("../extension/managed_schema.json", import.meta.url), "utf8")
  );
  assert.equal(schema.type, "object");
  const props = schema.properties;
  assert.ok(props && typeof props === "object");

  assert.equal(props.blockedUrlPatterns.type, "array");
  assert.equal(props.blockedUrlPatterns.items.type, "string");
  assert.equal(props.allowedUrlPatterns.type, "array");
  assert.equal(props.allowedUrlPatterns.items.type, "string");
  assert.equal(props.strictSiteCheckEnabled.type, "boolean");
  assert.equal(props.disableEvaluateJs.type, "boolean");
  assert.equal(props.disableWebMcp.type, "boolean");
  assert.equal(props.disableCodeMode.type, "boolean");
  assert.equal(props.idleGroupCleanupMinutes.type, "integer");
  assert.equal(props.idleGroupCleanupMinutes.minimum, 0);
  assert.equal(props.idleGroupCleanupMinutes.maximum, 1440);

  const manifest = JSON.parse(
    readFileSync(new URL("../extension/manifest.json", import.meta.url), "utf8")
  );
  assert.deepEqual(manifest.storage, { managed_schema: "managed_schema.json" });
  assert.ok(manifest.permissions.includes("offscreen"), "offscreen permission must be declared");
  assert.deepEqual(manifest.optional_permissions, ["bookmarks", "history", "sessions", "topSites"]);
  assert.deepEqual(manifest.sandbox, { pages: ["sandbox/js_kernel.html"] });
  assert.equal(
    manifest.content_security_policy.extension_pages,
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; connect-src 'self' ws://127.0.0.1:*;"
  );
  assert.equal(
    manifest.content_security_policy.sandbox,
    "sandbox allow-scripts; script-src 'self' 'unsafe-eval'; connect-src 'none'; default-src 'none';"
  );
});

// ---------------------------------------------------------------------------
// 2. managed_policy.js, policy.js & outbound.js
// ---------------------------------------------------------------------------

test("Deliverable 2a: matchesEnterpriseUrlPattern supports bare domains, subdomain wildcards, scheme/path globs, exact origins, and is ReDoS-safe", () => {
  // Bare domain
  assert.equal(matchesEnterpriseUrlPattern("https://evil.com/login", "evil.com"), true);
  assert.equal(matchesEnterpriseUrlPattern("http://sub.evil.com/x", "evil.com"), true);
  assert.equal(matchesEnterpriseUrlPattern("HTTPS://A.B.EVIL.COM./path", "EVIL.COM"), true);
  assert.equal(matchesEnterpriseUrlPattern("https://notevil.com/", "evil.com"), false);
  assert.equal(matchesEnterpriseUrlPattern("https://evil.com.attacker.org/", "evil.com"), false);

  // Subdomain wildcard
  assert.equal(matchesEnterpriseUrlPattern("https://sub.evil.com/a", "*.evil.com"), true);
  assert.equal(matchesEnterpriseUrlPattern("https://a.b.evil.com/a", "*.evil.com"), true);
  assert.equal(matchesEnterpriseUrlPattern("https://evil.com/a", "*.evil.com"), true);
  assert.equal(matchesEnterpriseUrlPattern("https://not-evil.com/a", "*.evil.com"), false);

  // Scheme + wildcard host + path glob (including traversal & percent-encoding hardening)
  const pat = "https://*.corp.internal/admin/*";
  assert.equal(matchesEnterpriseUrlPattern("https://app.corp.internal/admin/users", pat), true);
  assert.equal(matchesEnterpriseUrlPattern("https://APP.CORP.INTERNAL/Admin/Keys?x=1", pat), true);
  assert.equal(matchesEnterpriseUrlPattern("https://app.corp.internal/public/../admin/keys", pat), true);
  assert.equal(matchesEnterpriseUrlPattern("https://app.corp.internal/%61dmin/keys", pat), true);
  assert.equal(matchesEnterpriseUrlPattern("http://app.corp.internal/admin/users", pat), false);
  assert.equal(matchesEnterpriseUrlPattern("https://app.corp.internal/public/docs", pat), false);

  // Exact origin match (scheme + exact host + exact effective port)
  assert.equal(matchesEnterpriseUrlPattern("https://portal.example.com/dashboard", "https://portal.example.com"), true);
  assert.equal(matchesEnterpriseUrlPattern("https://portal.example.com:443/a", "https://portal.example.com"), true);
  assert.equal(matchesEnterpriseUrlPattern("http://portal.example.com/dashboard", "https://portal.example.com"), false);
  assert.equal(matchesEnterpriseUrlPattern("https://portal.example.com:8443/a", "https://portal.example.com"), false);
  assert.equal(matchesEnterpriseUrlPattern("https://sub.portal.example.com/a", "https://portal.example.com"), false);
  assert.equal(matchesEnterpriseUrlPattern("https://portal.example.com:8443/a", "https://portal.example.com:8443"), true);

  // ReDoS safety: multi-star adversarial pattern on long non-matching URL finishes in microseconds
  const adversarialPat = "https://example.com/" + "*a".repeat(25) + "*b";
  const adversarialUrl = "https://example.com/" + "a".repeat(4000) + "c";
  const t0 = performance.now();
  assert.equal(matchesEnterpriseUrlPattern(adversarialUrl, adversarialPat), false);
  const elapsedMs = performance.now() - t0;
  assert.ok(elapsedMs < 50, `Expected ReDoS-safe match in <50ms, took ${elapsedMs.toFixed(2)}ms`);
});

test("Deliverable 2b: loadManagedPolicy & watchManagedPolicy handle unmanaged, managed, errors, and live updates", async () => {
  // Unmanaged / Node test fallback
  await withMockGlobals({ chrome: undefined }, async () => {
    const res = await loadManagedPolicy();
    assert.equal(res.active, false);
    assert.deepEqual(res.blocked_url_patterns, []);
    assert.equal(res.idle_group_cleanup_minutes, null);
  });

  // Managed storage + live watcher
  let currentManaged = {
    blockedUrlPatterns: ["evil.com", "https://*.corp.internal/admin/*"],
    allowedUrlPatterns: ["*.corp.internal", "docs.example.com"],
    strictSiteCheckEnabled: true,
    disableEvaluateJs: true,
    disableWebMcp: true,
    disableCodeMode: false,
    idleGroupCleanupMinutes: 45,
  };
  const listeners = new Set();
  const mockChrome = {
    runtime: { lastError: null },
    storage: {
      managed: {
        get: (_keys, cb) => {
          if (typeof cb === "function") cb(currentManaged);
          return Promise.resolve(currentManaged);
        },
      },
      onChanged: {
        addListener: (fn) => listeners.add(fn),
        removeListener: (fn) => listeners.delete(fn),
      },
    },
  };

  await withMockGlobals({ chrome: mockChrome }, async () => {
    const loaded = await loadManagedPolicy();
    assert.equal(loaded.active, true);
    assert.deepEqual(loaded.blocked_url_patterns, ["evil.com", "https://*.corp.internal/admin/*"]);
    assert.deepEqual(loaded.allowed_url_patterns, ["*.corp.internal", "docs.example.com"]);
    assert.equal(loaded.strict_site_check_enabled, true);
    assert.equal(loaded.disable_evaluate_js, true);
    assert.equal(loaded.disable_webmcp, true);
    assert.equal(loaded.disable_code_mode, false);
    assert.equal(loaded.idle_group_cleanup_minutes, 45);

    const seen = [];
    const unwatch = watchManagedPolicy((next) => seen.push(next));

    // Non-managed storage change must be ignored
    for (const fn of listeners) await fn({ uiTheme: { newValue: "light" } }, "local");
    assert.equal(seen.length, 0);

    // Managed storage change triggers callback with fresh normalized policy
    currentManaged = { disableCodeMode: true, idleGroupCleanupMinutes: 9999 };
    for (const fn of listeners) await fn({ disableCodeMode: { newValue: true } }, "managed");
    assert.equal(seen.length, 1);
    assert.equal(seen[0].active, true);
    assert.equal(seen[0].disable_code_mode, true);
    assert.equal(seen[0].idle_group_cleanup_minutes, 1440); // clamped to schema max

    unwatch();
    assert.equal(listeners.size, 0);
  });

  // Hub inactive snapshot (`active: false, idle_group_cleanup_minutes: 0`) stays inactive
  const inactiveFromHub = normalizeManagedPolicy({
    active: false,
    blocked_url_patterns: [],
    allowed_url_patterns: [],
    strict_site_check_enabled: false,
    disable_evaluate_js: false,
    disable_webmcp: false,
    disable_code_mode: false,
    idle_group_cleanup_minutes: 0,
  });
  assert.equal(inactiveFromHub.active, false);
  assert.equal(inactiveFromHub.idle_group_cleanup_minutes, null);
});

test("Deliverable 2c: ExtensionPolicy enforces immutable enterprise blocks, feature disables, and outbound managed_policy_sync parity", () => {
  const policy = new ExtensionPolicy({
    allowEvaluateJs: true,
    allowedDomains: ["evil.com", "allowed.example.com", "blocked.allowed.example.com"],
  });

  policy.setManagedPolicy({
    blockedUrlPatterns: ["evil.com", "https://blocked.allowed.example.com/secret/*"],
    allowedUrlPatterns: ["*.allowed.example.com", "evil.com"],
    strictSiteCheckEnabled: true,
    disableEvaluateJs: true,
    disableWebMcp: true,
    disableCodeMode: true,
    idleGroupCleanupMinutes: 15,
  });

  assert.equal(policy.isFeatureDisabled("evaluate_js"), true);
  assert.equal(policy.isFeatureDisabled("webmcp"), true);
  assert.equal(policy.isFeatureDisabled("code_mode"), true);
  assert.equal(policy.isFeatureDisabled("unknown_feature"), false);
  assert.equal(policy.allowEvaluateJs, false);

  // Even after Hub updateFromHub tries to enable evaluate_js, enterprise disable wins!
  policy.updateFromHub({ allow_evaluate_js: true, mode: "unattended" }, { localAllowEvaluateJs: true });
  assert.equal(policy.allowEvaluateJs, false);
  const evalCheck = policy.canExecuteTool("browser_evaluate_js", {}, "https://allowed.example.com/");
  assert.equal(evalCheck.allowed, false);
  assert.equal(evalCheck.enterpriseBlocked, true);

  assert.equal(
    policy.canExecuteTool("browser_webmcp_call", {}, "https://allowed.example.com/").allowed,
    false
  );
  assert.equal(
    policy.canExecuteTool("browser_code_mode", {}, "https://allowed.example.com/").allowed,
    false
  );

  // Enterprise blockedUrlPatterns CANNOT be bypassed by user allowedDomains OR enterprise allowedUrlPatterns
  const blockedEvil = policy.validateUrl("https://evil.com/page");
  assert.equal(blockedEvil.allowed, false);
  assert.equal(blockedEvil.enterpriseBlocked, true);

  const blockedSub = policy.validateUrl("https://blocked.allowed.example.com/secret/token");
  assert.equal(blockedSub.allowed, false);
  assert.equal(blockedSub.enterpriseBlocked, true);

  // Enterprise allowlist blocks URLs outside allowlist
  const outsideAllowlist = policy.validateUrl("https://other.org/");
  assert.equal(outsideAllowlist.allowed, false);
  assert.equal(outsideAllowlist.enterpriseBlocked, true);

  // URL allowed by both enterprise allowlist and user allowlist passes
  assert.equal(policy.validateUrl("https://allowed.example.com/home").allowed, true);

  // Enterprise allowlist "*" NEVER weakens hard security guards (IMDS / Hub port)
  policy.setManagedPolicy({ allowedUrlPatterns: ["*"] });
  assert.equal(policy.validateUrl("http://169.254.169.254/latest/meta-data/").allowed, false);
  assert.equal(policy.validateUrl("http://127.0.0.1:18765/health").allowed, false);

  // Outbound builder emits exact "managed_policy_sync" payload matching Hub ROUTES
  assert.equal(OUTBOUND_HUB_BUILDERS.managed_policy_sync, buildManagedPolicySyncMessage);
  const syncFrame = buildManagedPolicySyncMessage(policy.getManagedPolicy());
  assert.equal(syncFrame.type, "managed_policy_sync");
  assert.deepEqual(syncFrame.managed, buildManagedPolicySyncPayload(policy.getManagedPolicy()));
  assert.deepEqual(Object.keys(syncFrame.managed).sort(), [
    "active",
    "allowed_url_patterns",
    "blocked_url_patterns",
    "disable_code_mode",
    "disable_evaluate_js",
    "disable_webmcp",
    "idle_group_cleanup_minutes",
    "strict_site_check_enabled",
  ]);
});

// ---------------------------------------------------------------------------
// 3. Idle Tab-Group Auto-Cleanup
// ---------------------------------------------------------------------------

test("Deliverable 3: Idle tab-group cleanup skips active turns, ungroups idle groups via ChromeTabGuard, NEVER closes tabs, and respects idleMinutes=0", async () => {
  assert.equal(IDLE_GROUP_CLEANUP_ALARM, "agy-idle-group-cleanup");
  assert.equal(DEFAULT_IDLE_GROUP_CLEANUP_MINUTES, 30);

  const state = createSwState();
  const tabRegistry = getTabRegistry(state);
  const turnRegistry = getTurnRegistry(state);

  const baseNow = 1_700_000_000_000;
  // Workspace 1: idle abandoned workspace (45 min old, group 501, tabs 10 & 11)
  tabRegistry.registerWorkspaceTab("sidepanel:chat_idle", 10, { windowId: 1, groupId: 501 });
  tabRegistry.registerWorkspaceTab("sidepanel:chat_idle", 11, { windowId: 1, groupId: 501 });
  tabRegistry.touchWorkspace("sidepanel:chat_idle", baseNow - 45 * 60_000);

  // Workspace 2: old timestamp (60 min old) BUT currently running a turn -> MUST BE SKIPPED!
  tabRegistry.registerWorkspaceTab("sidepanel:chat_active", 20, { windowId: 1, groupId: 502 });
  tabRegistry.touchWorkspace("sidepanel:chat_active", baseNow - 60 * 60_000);
  turnRegistry.upsert({ turnId: "turn_1", chatId: "chat_active", sessionKey: "chat_active", tabId: 20 });

  // Workspace 3: recently active (5 min old) -> MUST BE SKIPPED!
  tabRegistry.registerWorkspaceTab("sidepanel:chat_recent", 30, { windowId: 1, groupId: 503 });
  tabRegistry.touchWorkspace("sidepanel:chat_recent", baseNow - 5 * 60_000);

  // Workspace 4: stale empty workspace with leftover groupId 504 (40 min old, 0 tabs)
  tabRegistry.ensureWorkspace("sidepanel:chat_empty", { windowId: 1, groupId: 504 });
  tabRegistry.setWorkspaceGroup("sidepanel:chat_empty", 504, { windowId: 1 });
  tabRegistry.touchWorkspace("sidepanel:chat_empty", baseNow - 40 * 60_000);

  // Verify findIdleWorkspaces skips active & recent workspaces
  const foundIdle = tabRegistry.findIdleWorkspaces(30 * 60_000, null, baseNow);
  assert.deepEqual(
    foundIdle.map((w) => w.scope).sort(),
    ["sidepanel:chat_empty", "sidepanel:chat_idle"]
  );

  // Disabled when idleMinutes === 0
  const ungroupedCalls = [];
  const removedCalls = [];
  const mockChrome = {
    tabs: {
      query: async () => [
        { id: 10, groupId: 501 },
        { id: 11, groupId: 501 },
        { id: 20, groupId: 502 },
        { id: 30, groupId: 503 },
      ],
      remove: async (ids) => removedCalls.push(ids),
    },
  };
  const mockGuard = {
    ungroupTabs: async (ids) => ungroupedCalls.push([...ids]),
  };

  await withMockGlobals({ chrome: mockChrome }, async () => {
    const disabledRes = await cleanupIdleTabGroups({
      tabRegistry,
      turnRegistry,
      chromeTabGuard: mockGuard,
      idleMinutes: 0,
      now: baseNow,
    });
    assert.equal(disabledRes.disabled, true);
    assert.deepEqual(ungroupedCalls, []);
    assert.deepEqual(removedCalls, []);

    // Active cleanup with 30 min threshold
    const res = await cleanupIdleTabGroups({
      tabRegistry,
      turnRegistry,
      chromeTabGuard: mockGuard,
      idleMinutes: 30,
      now: baseNow,
    });
    assert.equal(res.disabled, false);
    assert.deepEqual(res.ungroupedTabIds.sort((a, b) => a - b), [10, 11]);
    assert.deepEqual(ungroupedCalls, [[10, 11]]);
    assert.deepEqual(removedCalls, [], "Idle cleanup MUST NEVER close user tabs");
    assert.deepEqual(res.clearedScopes.sort(), ["sidepanel:chat_empty", "sidepanel:chat_idle"]);
    assert.deepEqual(res.clearedGroupIds.sort((a, b) => a - b), [501, 504]);

    // Cleared idle workspace has groupId reset to null; active & recent workspaces stay untouched!
    assert.equal(tabRegistry.getWorkspace("sidepanel:chat_idle")?.groupId, null);
    assert.equal(tabRegistry.getWorkspace("sidepanel:chat_empty"), null);
    assert.equal(tabRegistry.getWorkspace("sidepanel:chat_active")?.groupId, 502);
    assert.equal(tabRegistry.getWorkspace("sidepanel:chat_recent")?.groupId, 503);
  });

  // Priority: managedPolicy > chrome.storage.local > default 30
  const pol = new ExtensionPolicy();
  const fakeLocal = { get: async () => ({ agyIdleGroupCleanupMinutes: 12 }) };
  assert.equal(await resolveIdleGroupCleanupMinutes({ policy: pol, storage: fakeLocal }), 12);
  pol.setManagedPolicy({ idleGroupCleanupMinutes: 0 });
  assert.equal(await resolveIdleGroupCleanupMinutes({ policy: pol, storage: fakeLocal }), 0);
  pol.setManagedPolicy({ idleGroupCleanupMinutes: 25 });
  assert.equal(await resolveIdleGroupCleanupMinutes({ policy: pol, storage: fakeLocal }), 25);
});

// ---------------------------------------------------------------------------
// 4. Favicon Status Badges with Clean Restore & Turn Lifecycle Wiring
// ---------------------------------------------------------------------------

function createMiniFaviconDom({ origHref = "https://app.example.com/favicon.ico", protocol = "https:" } = {}) {
  const headChildren = [];
  const canvasCalls = [];
  const pagehideListeners = [];
  const cspListeners = [];

  const makeEl = (tag) => {
    const attrs = new Map();
    const el = {
      tagName: tag.toUpperCase(),
      width: 0,
      height: 0,
      setAttribute(k, v) {
        attrs.set(k, String(v));
      },
      getAttribute(k) {
        return attrs.has(k) ? attrs.get(k) : null;
      },
      hasAttribute(k) {
        return attrs.has(k);
      },
      removeAttribute(k) {
        attrs.delete(k);
      },
      get href() {
        return attrs.get("href") || "";
      },
      remove() {
        const idx = headChildren.indexOf(el);
        if (idx >= 0) headChildren.splice(idx, 1);
      },
      getContext(type) {
        if (tag !== "canvas" || type !== "2d") return null;
        return {
          clearRect: (...a) => canvasCalls.push(["clearRect", ...a]),
          drawImage: (...a) => canvasCalls.push(["drawImage", ...a]),
          fillRect: (...a) => canvasCalls.push(["fillRect", ...a]),
          strokeRect: (...a) => canvasCalls.push(["strokeRect", ...a]),
          beginPath: () => canvasCalls.push(["beginPath"]),
          arc: (...a) => canvasCalls.push(["arc", ...a]),
          moveTo: (...a) => canvasCalls.push(["moveTo", ...a]),
          lineTo: (...a) => canvasCalls.push(["lineTo", ...a]),
          fill() {
            canvasCalls.push(["fill", this.fillStyle]);
          },
          stroke() {
            canvasCalls.push(["stroke", this.strokeStyle]);
          },
          fillStyle: "",
          strokeStyle: "",
          lineWidth: 1,
          lineCap: "",
          lineJoin: "",
        };
      },
      toDataURL(mime) {
        return `data:${mime || "image/png"};base64,FAKE32X32_${canvasCalls.length}`;
      },
    };
    return el;
  };

  const origLink = makeEl("link");
  origLink.setAttribute("rel", "shortcut icon");
  origLink.setAttribute("href", origHref);
  headChildren.push(origLink);

  const document = {
    head: {
      appendChild(el) {
        headChildren.push(el);
        return el;
      },
    },
    documentElement: null,
    createElement: makeEl,
    querySelector(sel) {
      return this.querySelectorAll(sel)[0] || null;
    },
    querySelectorAll(sel) {
      if (sel === 'link[data-agy-badge="1"]') {
        return headChildren.filter((el) => el.tagName === "LINK" && el.getAttribute("data-agy-badge") === "1");
      }
      if (sel.includes('rel~="icon"') || sel.includes('rel*="icon"')) {
        const excludeBadge = sel.includes(":not(");
        return headChildren.filter((el) => {
          if (el.tagName !== "LINK") return false;
          const rel = String(el.getAttribute("rel") || "");
          const isIcon = rel.split(/\s+/).includes("icon") || rel.includes("icon");
          if (!isIcon) return false;
          if (excludeBadge && el.getAttribute("data-agy-badge") === "1") return false;
          return true;
        });
      }
      return [];
    },
    addEventListener(type, fn) {
      if (type === "securitypolicyviolation") cspListeners.push(fn);
    },
    removeEventListener(type, fn) {
      if (type === "securitypolicyviolation") {
        const idx = cspListeners.indexOf(fn);
        if (idx >= 0) cspListeners.splice(idx, 1);
      }
    },
  };

  return {
    document,
    headChildren,
    origLink,
    canvasCalls,
    pagehideListeners,
    cspListeners,
    location: { protocol, href: `${protocol}//app.example.com/`, origin: `${protocol}//app.example.com` },
    addEventListener(type, fn) {
      if (type === "pagehide") pagehideListeners.push(fn);
    },
    removeEventListener(type, fn) {
      if (type === "pagehide") {
        const idx = pagehideListeners.indexOf(fn);
        if (idx >= 0) pagehideListeners.splice(idx, 1);
      }
    },
  };
}

test("Deliverable 4a: applyFaviconBadgeInPage & restoreFaviconBadgeInPage draw 32x32 canvas badges, snapshot originals, handle pagehide, and restore cleanly", () => {
  const sym = Symbol.for("agy.orig_favicon_badge.v1");
  const dom = createMiniFaviconDom();

  withMockGlobals(
    {
      document: dom.document,
      location: dom.location,
      addEventListener: dom.addEventListener,
      removeEventListener: dom.removeEventListener,
    },
    () => {
      // active -> emerald (#10b981)
      const rActive = applyFaviconBadgeInPage("active");
      assert.equal(rActive.ok, true);
      assert.ok(globalThis[sym], "Original favicon snapshot must be stored on global symbol");
      assert.equal(globalThis[sym].origHref, "https://app.example.com/favicon.ico");
      assert.equal(dom.pagehideListeners.length, 1, "Must register one-time pagehide listener");
      assert.ok(dom.canvasCalls.some((c) => c[0] === "fill" && c[1] === "#10b981"));
      const badgeLink = dom.document.querySelector('link[data-agy-badge="1"]');
      assert.ok(badgeLink, "Must insert <link rel='icon' data-agy-badge='1'>");
      assert.match(badgeLink.getAttribute("href"), /^data:image\/png;base64,/);

      // handoff -> amber (#f59e0b)
      const rHandoff = applyFaviconBadgeInPage("handoff");
      assert.equal(rHandoff.ok, true);
      assert.ok(dom.canvasCalls.some((c) => c[0] === "fill" && c[1] === "#f59e0b"));

      // deliverable -> blue (#3b82f6) + checkmark stroke
      const rDeliv = applyFaviconBadgeInPage("deliverable");
      assert.equal(rDeliv.ok, true);
      assert.ok(dom.canvasCalls.some((c) => c[0] === "fill" && c[1] === "#3b82f6"));
      assert.ok(dom.canvasCalls.some((c) => c[0] === "stroke" && c[1] === "#ffffff"));

      // Explicit restore removes [data-agy-badge="1"] and restores original href
      const rRestore = restoreFaviconBadgeInPage();
      assert.equal(rRestore.ok, true);
      assert.equal(dom.document.querySelector('link[data-agy-badge="1"]'), null);
      assert.equal(dom.origLink.getAttribute("href"), "https://app.example.com/favicon.ico");
      assert.equal(globalThis[sym], undefined);

      // Re-apply and trigger pagehide -> automatically restores & cleans up!
      applyFaviconBadgeInPage("active");
      assert.equal(dom.pagehideListeners.length, 1);
      dom.pagehideListeners[0]();
      assert.equal(dom.document.querySelector('link[data-agy-badge="1"]'), null);
      assert.equal(dom.origLink.getAttribute("href"), "https://app.example.com/favicon.ico");
      assert.equal(globalThis[sym], undefined);
    }
  );
});

test("Deliverable 4b: setTabFaviconBadge / restoreTabFaviconBadge / restoreAllFaviconBadges no-op on chrome:// and auto-restore deliverables", async () => {
  const execCalls = [];
  const tabUrls = new Map([
    [101, "https://example.com/app"],
    [102, "chrome://extensions/"],
    [103, "about:blank"],
  ]);
  const mockChrome = {
    tabs: {
      get: async (id) => ({ id, url: tabUrls.get(id) || "" }),
    },
    scripting: {
      executeScript: async (details) => {
        execCalls.push(details);
        return [{ result: { ok: true } }];
      },
    },
  };

  await withMockGlobals({ chrome: mockChrome }, async () => {
    // Non-web tabs must safely no-op without calling executeScript
    const rChrome = await setTabFaviconBadge(102, "active");
    const rAbout = await setTabFaviconBadge(103, "handoff");
    assert.equal(rChrome.ok, false);
    assert.equal(rAbout.ok, false);
    assert.equal(execCalls.length, 0);

    // Web tab executes in frameIds:[0], world:"ISOLATED"
    const rActive = await setTabFaviconBadge(101, "active");
    assert.equal(rActive.ok, true);
    assert.equal(execCalls.length, 1);
    assert.deepEqual(execCalls[0].target, { tabId: 101, frameIds: [0] });
    assert.equal(execCalls[0].world, "ISOLATED");
    assert.deepEqual(execCalls[0].args, ["active"]);
    assert.ok(getBadgedTabIds().includes(101));

    // Deliverable auto-restores cleanly after short timer
    const rDeliv = await setTabFaviconBadge(101, "deliverable", { autoRestoreMs: 25 });
    assert.equal(rDeliv.ok, true);
    await new Promise((resolve) => setTimeout(resolve, 60));
    assert.equal(execCalls.length, 3, "active + deliverable + auto-restore");
    assert.equal(execCalls[2].func, restoreFaviconBadgeInPage);
    assert.equal(getBadgedTabIds().includes(101), false);

    // restoreAllFaviconBadges restores all tracked tabs
    await setTabFaviconBadge(101, "handoff");
    assert.ok(getBadgedTabIds().includes(101));
    const allRes = await restoreAllFaviconBadges();
    assert.equal(allRes.restoredCount, 1);
    assert.equal(getBadgedTabIds().length, 0);
  });

  // Explicit restore on unavailable chrome.scripting gracefully no-ops
  await withMockGlobals({ chrome: undefined }, async () => {
    const r = await restoreTabFaviconBadge(101);
    assert.equal(r.ok, false);
  });
});

test("Deliverable 4c: turn_lifecycle.js wires active / tool-active (preserving handoff) / deliverable / restore favicon transitions", () => {
  const faviconCalls = [];
  const state = createSwState();
  const policy = new ExtensionPolicy();
  const ctx = {
    state,
    policy,
    cdp: { attachedTabs: new Set(), detach: async () => {}, detachAll: async () => {} },
    hub: { authenticated: true, send: () => {} },
    idle: {
      cancelOverlayHide: () => {},
      cancelCdpDetach: () => {},
      scheduleOverlayHide: () => {},
      scheduleCdpDetach: () => {},
    },
    localGuard: { notifyTurnStart: async () => {}, notifyTurnEnd: () => {} },
    ui: {
      setTabFaviconStatus: async (tabId, mode) => {
        faviconCalls.push([tabId, mode]);
        return true;
      },
      restoreAllTabPresence: async (tabId) => {
        faviconCalls.push([tabId, "restore_all"]);
      },
      isTabOwnedByActiveTurn: () => false,
    },
  };

  getTurnRegistry(state).upsert({ chatId: "chat_f1", sessionKey: "chat_f1", tabId: 77 });
  handleChatStarted(ctx, { type: "chat_started", turn_id: "t1", chat_id: "chat_f1" });
  assert.deepEqual(faviconCalls.at(-1), [77, "active"]);

  // Tool event sets active when no approval is pending
  handleChatTool(ctx, { type: "chat_tool", turn_id: "t1", chat_id: "chat_f1", tool_name: "browser_click", step_index: 0 });
  assert.deepEqual(faviconCalls.at(-1), [77, "active"]);

  // Pending approval on tab 77 holds handoff and is NOT clobbered by chat_tool
  const countBefore = faviconCalls.length;
  state.pendingApprovals.set("ap_1", { approval_id: "ap_1", tabId: 77 });
  handleChatTool(ctx, { type: "chat_tool", turn_id: "t1", chat_id: "chat_f1", tool_name: "browser_click", step_index: 1 });
  assert.equal(faviconCalls.length, countBefore);
  state.pendingApprovals.clear();

  // Result -> deliverable
  handleChatResult(ctx, { type: "chat_result", turn_id: "t1", chat_id: "chat_f1", response: "Done." });
  assert.deepEqual(faviconCalls.at(-1), [77, "deliverable"]);

  // Error -> restore_all
  getTurnRegistry(state).upsert({ chatId: "chat_f2", sessionKey: "chat_f2", tabId: 88 });
  handleChatError(ctx, { type: "chat_error", turn_id: "t2", chat_id: "chat_f2", error: "boom" });
  assert.deepEqual(faviconCalls.at(-1), [88, "restore_all"]);

  // Cancel -> restore_all
  getTurnRegistry(state).upsert({ chatId: "chat_f3", sessionKey: "chat_f3", tabId: 99 });
  handleChatCanceled(ctx, { type: "chat_canceled", turn_id: "t3", chat_id: "chat_f3" });
  assert.deepEqual(faviconCalls.at(-1), [99, "restore_all"]);
});

// ---------------------------------------------------------------------------
// 5. Settings Optional-Permissions & Enterprise Banner UI
// ---------------------------------------------------------------------------

test("Deliverable 5: Settings HTML + views.js render Optional Browser Access & Enterprise Policy Banner safely without innerHTML", async () => {
  const html = readFileSync(new URL("../extension/sidepanel.html", import.meta.url), "utf8");
  assert.match(html, /id="enterprisePolicyBanner"/);
  assert.match(html, /id="enterprisePolicyList"/);
  assert.match(html, /id="optionalPermissionsCard"/);
  assert.match(html, /id="optionalPermissionsList"/);

  const makeMockNode = (tag = "div") => {
    const classes = new Set();
    const attrs = new Map();
    const listeners = new Map();
    const children = [];
    let _text = "";
    const node = {
      tagName: tag.toUpperCase(),
      className: "",
      dataset: {},
      disabled: false,
      checked: false,
      title: "",
      children,
      classList: {
        add: (...c) => c.forEach((x) => classes.add(x)),
        remove: (...c) => c.forEach((x) => classes.delete(x)),
        contains: (c) => classes.has(c),
        toggle: (c, force) => (force ? classes.add(c) : classes.delete(c)),
      },
      setAttribute: (k, v) => attrs.set(k, String(v)),
      getAttribute: (k) => (attrs.has(k) ? attrs.get(k) : null),
      removeAttribute: (k) => attrs.delete(k),
      appendChild(child) {
        children.push(child);
        return child;
      },
      addEventListener(type, fn) {
        listeners.set(type, fn);
      },
      async click() {
        const fn = listeners.get("click");
        if (fn) await fn();
      },
      get textContent() {
        return _text;
      },
      set textContent(v) {
        _text = String(v);
        if (_text === "") children.length = 0;
      },
    };
    return node;
  };

  const els = {
    modeSelect: makeMockNode("select"),
    settingsModeSelect: makeMockNode("select"),
    enterprisePolicyBanner: makeMockNode("div"),
    enterprisePolicySummary: makeMockNode("p"),
    enterprisePolicyList: makeMockNode("ul"),
    optionalPermissionsList: makeMockNode("div"),
    optionalPermissionsFeedback: makeMockNode("p"),
    evalJsToggle: makeMockNode("input"),
  };
  els.enterprisePolicyBanner.classList.add("hidden");
  els.evalJsToggle.checked = true;

  const grantedPerms = new Set(["bookmarks"]);
  const permCalls = [];
  const mockChrome = {
    permissions: {
      contains: async ({ permissions }) => permissions.every((p) => grantedPerms.has(p)),
      request: async ({ permissions }) => {
        permCalls.push(["request", ...permissions]);
        permissions.forEach((p) => grantedPerms.add(p));
        return true;
      },
      remove: async ({ permissions }) => {
        permCalls.push(["remove", ...permissions]);
        permissions.forEach((p) => grantedPerms.delete(p));
        return true;
      },
    },
  };

  await withMockGlobals(
    {
      chrome: mockChrome,
      document: {
        createElement: makeMockNode,
        getElementById: (id) => els[id] || null,
      },
    },
    async () => {
      const st = createSidepanelState({ isMac: true });
      const views = createViewsController({
        els,
        st,
        chat: {},
        sendToBg: () => {},
        controlSender: {},
        showTransientNotice: () => {},
        setTurnStateText: () => {},
        setRunningState: () => {},
        syncStopButtonVisibility: () => {},
        clearApprovalCardsForChat: () => {},
        closeAttachMenu: () => {},
        onLoadChat: () => {},
        onPickStarter: () => {},
      });

      // Render optional permissions: bookmarks=Granted, others=Off
      await views.renderOptionalPermissionsView();
      assert.equal(els.optionalPermissionsList.children.length, 4);
      const bookmarksRow = els.optionalPermissionsList.children[0];
      const historyRow = els.optionalPermissionsList.children[1];
      assert.equal(bookmarksRow.dataset.permission, "bookmarks");
      assert.equal(bookmarksRow.children[1].textContent, "Revoke");
      assert.equal(historyRow.dataset.permission, "history");
      assert.equal(historyRow.children[1].textContent, "Grant");

      // Click Grant on history -> calls chrome.permissions.request & flips button to Revoke
      await historyRow.children[1].click();
      assert.deepEqual(permCalls[0], ["request", "history"]);
      assert.equal(els.optionalPermissionsList.children[1].children[1].textContent, "Revoke");
      assert.match(els.optionalPermissionsFeedback.textContent, /Granted History/);

      // Click Revoke on bookmarks -> calls chrome.permissions.remove & flips button to Grant
      await els.optionalPermissionsList.children[0].children[1].click();
      assert.deepEqual(permCalls[1], ["remove", "bookmarks"]);
      assert.equal(els.optionalPermissionsList.children[0].children[1].textContent, "Grant");
      assert.match(els.optionalPermissionsFeedback.textContent, /Revoked Bookmarks/);

      // Enterprise Policy Banner hidden when inactive
      views.renderEnterprisePolicyBanner({ active: false });
      assert.equal(els.enterprisePolicyBanner.classList.contains("hidden"), true);
      assert.equal(els.evalJsToggle.disabled, false);

      // Enterprise Policy Banner visible when active via hydratePolicyView({ managed_policy })
      views.hydratePolicyView({
        mode: "balanced",
        allow_evaluate_js: true,
        managed_policy: {
          active: true,
          blocked_url_patterns: ["evil.com"],
          allowed_url_patterns: ["*.corp.internal"],
          strict_site_check_enabled: true,
          disable_evaluate_js: true,
          disable_webmcp: true,
          disable_code_mode: true,
          idle_group_cleanup_minutes: 20,
        },
      });
      assert.equal(els.enterprisePolicyBanner.classList.contains("hidden"), false);
      assert.equal(els.evalJsToggle.disabled, true);
      assert.equal(els.evalJsToggle.checked, false);
      const renderedItems = els.enterprisePolicyList.children.map((li) => li.textContent);
      assert.ok(renderedItems.some((t) => t.includes("evil.com")));
      assert.ok(renderedItems.some((t) => t.includes("*.corp.internal")));
      assert.ok(renderedItems.some((t) => t.includes("browser_evaluate_js")));
      assert.ok(renderedItems.some((t) => t.includes("WebMCP")));
      assert.ok(renderedItems.some((t) => t.includes("Code Mode")));
      assert.ok(renderedItems.some((t) => t.includes("20 min")));
    }
  );
});
