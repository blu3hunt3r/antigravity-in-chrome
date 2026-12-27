// v2-Wave 1 Part B: Content Runtime RPC, Debugger-Free allFrames OOPIFs,
// and Unified Single IndexedDB ("agyDb") Storage + 80-Chat Offline Cache.
import assert from "node:assert/strict";
import test from "node:test";

import {
  CONTENT_RUNTIME_FILE,
  clearTabFrameCache,
  discoverTabFrames,
  dispatchUnifiedRefAction,
  ensureContentRuntime,
  getTabFrameMeta,
  invokeContentRpc,
  isContentRuntimeAvailable,
  parseFrameRefId,
  readUnifiedMultiFrameSnapshot,
} from "../extension/lib/content_rpc.js";
import { createModeMemory, SAVED_MODES_KEY } from "../extension/lib/mode_memory.js";
import {
  LEGACY_SAVED_MODES_KEY,
  MODE_DB_NAME,
  MODE_DB_STORE,
  createIdbStorage,
} from "../extension/lib/mode_store.js";
import { ExtensionPolicy } from "../extension/lib/policy.js";
import {
  LEGACY_MODE_DB_NAME,
  LEGACY_SECURE_DB_NAME,
  MAX_IDB_CHATS,
  SECURE_DB_NAME,
  UNIFIED_CHATS_STORE,
  UNIFIED_DB_NAME,
  UNIFIED_KV_STORE,
  createSecureStore,
  createUnifiedDb,
  secureStore,
  unifiedDb,
} from "../extension/lib/secure_store.js";
import {
  createSwState,
  hydrateChatHistory,
  persistChatHistory,
} from "../extension/lib/sw_state.js";
import { executeTool } from "../extension/lib/tool_executor.js";

async function withGlobals(overrides, fn) {
  const saved = new Map();
  for (const [k, v] of Object.entries(overrides)) {
    saved.set(k, Object.getOwnPropertyDescriptor(globalThis, k) || null);
    if (v === undefined) {
      delete globalThis[k];
    } else {
      Object.defineProperty(globalThis, k, {
        value: v,
        configurable: true,
        writable: true,
        enumerable: true,
      });
    }
  }
  try {
    return await fn();
  } finally {
    for (const [k, desc] of saved.entries()) {
      if (desc) Object.defineProperty(globalThis, k, desc);
      else delete globalThis[k];
    }
  }
}

/**
 * Full-featured in-memory IndexedDB supporting `databases()`, `deleteDatabase()`,
 * `getAllKeys()`, `getAll()`, `get()`, `put()`, `delete()`, and `onupgradeneeded`.
 */
function makeFullFakeIndexedDB(seedDbs = {}) {
  const dbs = new Map();
  for (const [dbName, storesObj] of Object.entries(seedDbs)) {
    const stores = new Map();
    for (const [storeName, entriesObj] of Object.entries(storesObj)) {
      const m = new Map();
      for (const [k, v] of Object.entries(entriesObj)) {
        m.set(k, structuredClone(v));
      }
      stores.set(storeName, m);
    }
    dbs.set(dbName, { version: 1, stores, db: null });
  }

  const later = (fn) => setTimeout(fn, 0);
  const fake = {
    dbs,
    opens: [],
    deleted: [],
    async databases() {
      return [...dbs.entries()].map(([name, rec]) => ({ name, version: rec.version }));
    },
    deleteDatabase(name) {
      fake.deleted.push(name);
      const req = { result: undefined, error: null };
      later(() => {
        dbs.delete(name);
        req.onsuccess?.();
      });
      return req;
    },
    open(name, version) {
      fake.opens.push({ name, version: version ?? null });
      const req = { result: null, error: null };
      later(() => {
        let rec = dbs.get(name);
        const existed = Boolean(rec);
        if (!rec) {
          rec = { version: 0, stores: new Map(), db: null };
          dbs.set(name, rec);
        }
        const targetVersion = version ?? (existed ? rec.version : 1);
        const upgrade = rec.version < targetVersion;
        const db = {
          name,
          closed: false,
          objectStoreNames: { contains: (n) => rec.stores.has(n) },
          createObjectStore(n) {
            if (!rec.stores.has(n)) rec.stores.set(n, new Map());
          },
          close() {
            db.closed = true;
          },
          transaction(storeName, mode = "readonly") {
            if (db.closed) throw new Error("InvalidStateError: connection closed");
            if (!rec.stores.has(storeName)) throw new Error(`NotFoundError: ${storeName}`);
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
              getAllKeys() {
                const r = {};
                later(() => {
                  r.result = [...staged.keys()];
                  r.onsuccess?.();
                });
                return r;
              },
              getAll() {
                const r = {};
                later(() => {
                  r.result = [...staged.values()].map((v) => structuredClone(v));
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
          rec.version = targetVersion;
          req.onupgradeneeded?.();
        }
        req.onsuccess?.();
      });
      return req;
    },
  };
  return fake;
}

function makeSpyStorage(initial = {}, { onSet = null } = {}) {
  const data = structuredClone(initial);
  const calls = [];
  return {
    data,
    calls,
    async get(keys) {
      calls.push(["get", keys]);
      const list = Array.isArray(keys) ? keys : [keys];
      const out = {};
      for (const k of list) {
        if (k in data) out[k] = structuredClone(data[k]);
      }
      return out;
    },
    async set(obj) {
      calls.push(["set", Object.keys(obj)]);
      if (onSet) await onSet(obj);
      for (const [k, v] of Object.entries(obj)) {
        data[k] = structuredClone(v);
      }
    },
    async remove(keys) {
      calls.push(["remove", keys]);
      const list = Array.isArray(keys) ? keys : [keys];
      for (const k of list) delete data[k];
    },
  };
}

// ---------------------------------------------------------------------------
// 1. parseFrameRefId
// ---------------------------------------------------------------------------

test("V2W1.1: parseFrameRefId parses multi-frame refs, legacy refs, and rejects invalid/ax refs", () => {
  assert.deepEqual(parseFrameRefId("ref_f0_1"), {
    frameId: 0,
    localRefId: "ref_f0_1",
    isMultiFrame: true,
  });
  assert.deepEqual(parseFrameRefId("ref_f12_4"), {
    frameId: 12,
    localRefId: "ref_f12_4",
    isMultiFrame: true,
  });
  assert.deepEqual(parseFrameRefId("ref_5"), {
    frameId: 0,
    localRefId: "ref_5",
    isMultiFrame: false,
  });

  for (const bad of ["", null, undefined, 123, "ax_1", "ref_f_1", "ref_f3_", "ref_f-1_2", "ref_abc", " ref_f0_1 "]) {
    assert.equal(parseFrameRefId(bad), null, `Expected null for ${JSON.stringify(bad)}`);
  }
});

// ---------------------------------------------------------------------------
// 2. Lazy injection fast-path, re-inject on missing receiver, & Node fallback
// ---------------------------------------------------------------------------

test("V2W1.2: ensureContentRuntime fast-paths on ping, invokeContentRpc re-injects once on missing receiver, and bare Node falls back cleanly", async () => {
  const tabId = 42;
  const injectedCalls = [];
  const loadedFrames = new Set([0]);

  const chromeMock = {
    tabs: {
      sendMessage: async (tid, msg, opts) => {
        assert.equal(tid, tabId);
        assert.equal(msg.__agyRuntime, 1);
        const fid = opts?.frameId ?? 0;
        if (!loadedFrames.has(fid)) {
          throw new Error("Could not establish connection. Receiving end does not exist.");
        }
        if (msg.op === "ping") {
          return { ok: true, pong: true, version: 2, frame_prefix: msg.framePrefix };
        }
        return { ok: true, op: msg.op, frameId: fid, framePrefix: msg.framePrefix, args: msg.args };
      },
    },
    scripting: {
      executeScript: async ({ target, files }) => {
        injectedCalls.push({ target, files });
        assert.deepEqual(files, [CONTENT_RUNTIME_FILE]);
        if (target.allFrames) {
          loadedFrames.add(0);
          loadedFrames.add(3);
        } else if (Array.isArray(target.frameIds)) {
          for (const f of target.frameIds) loadedFrames.add(f);
        }
        return [];
      },
    },
  };

  await withGlobals({ chrome: chromeMock }, async () => {
    assert.equal(isContentRuntimeAvailable(), true);

    // Hot frame 0: ping succeeds -> ZERO executeScript injections!
    const okHot = await ensureContentRuntime(tabId, { frameId: 0 });
    assert.equal(okHot, true);
    assert.equal(injectedCalls.length, 0, "Hot frame must not trigger executeScript");

    // Cold frame 3: invokeContentRpc catches 'Receiving end does not exist', injects frame 3, retries once!
    const res3 = await invokeContentRpc(tabId, "get_page_text", { maxChars: 500 }, { frameId: 3 });
    assert.deepEqual(res3, {
      ok: true,
      op: "get_page_text",
      frameId: 3,
      framePrefix: "f3",
      args: { maxChars: 500 },
    });
    assert.equal(injectedCalls.length, 1);
    assert.deepEqual(injectedCalls[0], {
      target: { tabId, frameIds: [3] },
      files: [CONTENT_RUNTIME_FILE],
    });
  });

  // Bare Node mock (no chrome.tabs.sendMessage): gracefully unavailable -> returns null
  await withGlobals(
    {
      chrome: {
        tabs: {},
        scripting: { executeScript: async () => [] },
      },
    },
    async () => {
      assert.equal(isContentRuntimeAvailable(), false);
      assert.equal(await ensureContentRuntime(tabId), false);
      assert.equal(await invokeContentRpc(tabId, "get_page_text", {}), null);
    }
  );
});

// ---------------------------------------------------------------------------
// 3. readUnifiedMultiFrameSnapshot & browser_read_page: OOPIF stitching,
//    denied-domain skipping, and ZERO CDP debugger attach
// ---------------------------------------------------------------------------

test("V2W1.3: readUnifiedMultiFrameSnapshot stitches top + allowed OOPIF, skips 1password.com & about:blank, and attaches ZERO CDP debugger", async () => {
  clearTabFrameCache();
  const tabId = 101;
  const tab = {
    id: tabId,
    windowId: 1,
    active: true,
    status: "complete",
    title: "Checkout — Demo Shop",
    url: "https://shop.example.com/checkout",
  };

  const rpcLog = [];
  const injectLog = [];
  let cdpAttachCount = 0;

  const chromeMock = {
    tabs: {
      get: async (id) => {
        if (id !== tabId) throw new Error("missing tab");
        return { ...tab };
      },
      query: async () => [{ ...tab }],
      sendMessage: async (tid, msg, opts) => {
        const fid = opts?.frameId ?? 0;
        rpcLog.push({ tid, fid, op: msg.op, framePrefix: msg.framePrefix, args: msg.args });
        if (msg.op === "ping") {
          return { ok: true, pong: true, version: 2, frame_prefix: msg.framePrefix };
        }
        if (msg.op === "frame_rects" && fid === 0) {
          return {
            ok: true,
            url: tab.url,
            origin: "https://shop.example.com",
            viewport: { width: 1280, height: 800 },
            frames: [
              {
                src: "https://elements.stripe.com/card-input",
                origin: "https://elements.stripe.com",
                x: 120,
                y: 240,
                width: 420,
                height: 180,
                in_viewport: true,
              },
              {
                src: "https://vault.1password.com/autofill",
                origin: "https://vault.1password.com",
                x: 600,
                y: 240,
                width: 200,
                height: 60,
                in_viewport: true,
              },
            ],
          };
        }
        if (msg.op === "read_page" && fid === 0) {
          return {
            ok: true,
            url: tab.url,
            title: tab.title,
            frame_prefix: "f0",
            viewport: { css_width: 1280, css_height: 800, device_pixel_ratio: 2 },
            node_count: 2,
            snapshot_mode: "full",
            snapshot: "URL: https://shop.example.com/checkout\nElements (2):\n[ref_f0_1] textbox \"Full Name\"\n[ref_f0_2] button \"Continue\"",
          };
        }
        if (msg.op === "read_page" && fid === 3) {
          return {
            ok: true,
            url: "https://elements.stripe.com/card-input",
            title: "Stripe Card",
            frame_prefix: "f3",
            node_count: 2,
            snapshot_mode: "full",
            snapshot: "[ref_f3_1] textbox \"Promo Code\"\n[ref_f3_2] button \"Apply Promo\"",
          };
        }
        if (fid === 7) {
          throw new Error("SECURITY VIOLATION: denied 1password.com frame must NEVER receive RPC!");
        }
        return { ok: false, error: `Unexpected RPC ${msg.op} on frame ${fid}` };
      },
    },
    scripting: {
      executeScript: async ({ target, files, func }) => {
        if (files) {
          injectLog.push({ target, files });
          return [];
        }
        if (target.allFrames && typeof func === "function") {
          return [
            {
              frameId: 0,
              result: { ok: true, url: "https://shop.example.com/checkout", origin: "https://shop.example.com", isTop: true },
            },
            {
              frameId: 3,
              result: { ok: true, url: "https://elements.stripe.com/card-input", origin: "https://elements.stripe.com", isTop: false },
            },
            {
              frameId: 5,
              result: { ok: true, url: "https://shop.example.com/same-origin-footer", origin: "https://shop.example.com", isTop: false },
            },
            {
              frameId: 7,
              result: { ok: true, url: "https://vault.1password.com/autofill", origin: "https://vault.1password.com", isTop: false },
            },
            {
              frameId: 9,
              result: { ok: true, url: "about:blank", origin: "null", isTop: false },
            },
          ];
        }
        return [{ frameId: 0, result: null }];
      },
    },
  };

  const policy = new ExtensionPolicy({ mode: "balanced" });
  const cdp = {
    attachedTabs: new Set(),
    ensureAttached: async () => {
      cdpAttachCount += 1;
      return true;
    },
    getPendingDialog: () => null,
  };
  const state = createSwState();
  state.showAgentOverlay = false;
  state.autoGroupTabs = false;

  await withGlobals({ chrome: chromeMock }, async () => {
    // Direct discoverTabFrames skips denied 1password.com & about:blank
    const discovered = await discoverTabFrames(tabId, policy);
    assert.deepEqual(
      discovered.map((f) => f.frameId),
      [0, 3, 5],
      "discoverTabFrames must keep only allowed http(s) frames and exclude 1password.com + about:blank"
    );

    const out = await executeTool({ state, policy, cdp }, "browser_read_page", { tab_id: tabId });

    // ZERO CDP debugger attach!
    assert.equal(cdpAttachCount, 0, "browser_read_page multi-frame OOPIF read must attach ZERO CDP debugger");

    // Injected dist/content_runtime.js with allFrames: true
    assert.ok(
      injectLog.some((c) => c.target.allFrames === true && c.files[0] === CONTENT_RUNTIME_FILE),
      "must lazily inject dist/content_runtime.js with allFrames: true"
    );

    // Top frame + allowed cross-origin frame 3 stitched cleanly; same-origin frame 5 not duplicated; 1password.com frame 7 NEVER queried!
    assert.match(out.result.snapshot, /\[ref_f0_1\] textbox "Full Name"/);
    assert.match(out.result.snapshot, /--- \[iframe frame=f3 origin=https:\/\/elements\.stripe\.com\] ---/);
    assert.match(out.result.snapshot, /\[ref_f3_1\] textbox "Promo Code"/);
    assert.match(out.result.snapshot, /\[ref_f3_2\] button "Apply Promo"/);
    assert.equal(out.result.node_count, 4);
    assert.equal(rpcLog.some((r) => r.fid === 7), false, "denied 1password.com frame must NEVER be queried");
    assert.equal(rpcLog.some((r) => r.fid === 5 && r.op === "read_page"), false, "same-origin child frame already traversed by top frame");

    // Verify frame 3 viewport rect offset cached in SW
    const meta3 = getTabFrameMeta(tabId, 3);
    assert.ok(meta3);
    assert.equal(meta3.x, 120);
    assert.equal(meta3.y, 240);
    assert.equal(meta3.width, 420);
    assert.equal(meta3.height, 180);
    assert.equal(meta3.origin, "https://elements.stripe.com");
  });
});

// ---------------------------------------------------------------------------
// 4. Cross-origin OOPIF browser_form_input, browser_select_option,
//    browser_click_ref (frame rect offset + TOCTOU), browser_hover, and policy denial
// ---------------------------------------------------------------------------

test("V2W1.4: browser_form_input groups by frameId, browser_select_option routes to frame 3, browser_click_ref/hover add OOPIF offset, and denied OOPIFs fail closed", async () => {
  clearTabFrameCache();
  const tabId = 202;
  const tab = {
    id: tabId,
    windowId: 1,
    active: true,
    status: "complete",
    title: "Checkout",
    url: "https://shop.example.com/checkout",
  };

  const sentRpcs = [];
  const cdpClicks = [];
  const cdpHovers = [];
  let mutateBindingHashOnRecheck = false;
  let resolveCount = 0;

  const chromeMock = {
    tabs: {
      get: async (id) => {
        if (id !== tabId) throw new Error("missing tab");
        return { ...tab };
      },
      query: async () => [{ ...tab }],
      update: async () => ({ ...tab }),
      sendMessage: async (_tid, msg, opts) => {
        const fid = opts?.frameId ?? 0;
        sentRpcs.push({ fid, op: msg.op, framePrefix: msg.framePrefix, args: msg.args });
        if (fid === 7) {
          throw new Error("SECURITY VIOLATION: denied frame 7 must NEVER receive sendMessage!");
        }
        if (msg.op === "frame_rects" && fid === 0) {
          return {
            ok: true,
            url: tab.url,
            origin: "https://shop.example.com",
            viewport: { width: 1280, height: 800 },
            frames: [
              {
                src: "https://widgets.partner.example/embed",
                origin: "https://widgets.partner.example",
                x: 150,
                y: 300,
                width: 500,
                height: 260,
                in_viewport: true,
              },
            ],
          };
        }
        if (msg.op === "read_page" && fid === 0) {
          return {
            ok: true,
            url: tab.url,
            title: tab.title,
            viewport: { css_width: 1280, css_height: 800, device_pixel_ratio: 1 },
            node_count: 2,
            snapshot: "[ref_f0_1] textbox \"Name\"\n[ref_f0_2] textbox \"City\"",
          };
        }
        if (msg.op === "read_page" && fid === 3) {
          return {
            ok: true,
            url: "https://widgets.partner.example/embed",
            title: "Widget",
            node_count: 3,
            snapshot: "[ref_f3_1] textbox \"Coupon\"\n[ref_f3_2] button \"Apply\"\n[ref_f3_4] combobox \"Shipping\"",
          };
        }
        if (msg.op === "resolve_ref" && fid === 0) {
          return {
            ok: true,
            x: 80,
            y: 40,
            box: { left: 40, top: 25, width: 80, height: 30 },
            label: "Name",
            riskText: "Name",
            riskSources: ["Name"],
            bindingHash: "hash_f0",
          };
        }
        if (msg.op === "resolve_ref" && fid === 3) {
          resolveCount += 1;
          const hash = mutateBindingHashOnRecheck && resolveCount >= 2 ? "hash_swapped_evil" : "hash_f3_2";
          return {
            ok: true,
            x: 55,
            y: 35,
            box: { left: 15, top: 15, width: 80, height: 40 },
            label: "Apply",
            riskText: "Apply",
            riskSources: ["Apply"],
            bindingHash: hash,
          };
        }
        if (msg.op === "form_input") {
          const fields = msg.args?.fields || [];
          return {
            ok: true,
            results: fields.map((f) => ({ ref_id: f.ref_id, ok: true, value: f.value, frameId: fid })),
          };
        }
        if (msg.op === "select_option" && fid === 3) {
          return {
            ok: true,
            mode: "native_select",
            selected_value: "express",
            selected_label: msg.args.valueOrLabel,
          };
        }
        return { ok: false, error: `Unhandled ${msg.op} on frame ${fid}` };
      },
    },
    windows: { update: async () => ({}) },
    scripting: {
      executeScript: async ({ target, files, func }) => {
        if (files) return [];
        if (target.allFrames && typeof func === "function") {
          return [
            { frameId: 0, result: { ok: true, url: tab.url, origin: "https://shop.example.com", isTop: true } },
            { frameId: 3, result: { ok: true, url: "https://widgets.partner.example/embed", origin: "https://widgets.partner.example", isTop: false } },
            { frameId: 7, result: { ok: true, url: "https://1password.com/vault", origin: "https://1password.com", isTop: false } },
          ];
        }
        return [{ frameId: 0, result: null }];
      },
    },
  };

  const policy = new ExtensionPolicy({ mode: "unattended" });
  const cdp = {
    attachedTabs: new Set(),
    ensureAttached: async (tid) => {
      cdp.attachedTabs.add(tid);
      return true;
    },
    getPendingDialog: () => null,
    dispatchClick: async (_tid, x, y, opts) => {
      cdpClicks.push({ x, y, opts });
      return { dialogOpened: false };
    },
    dispatchHover: async (_tid, x, y) => {
      cdpHovers.push({ x, y });
    },
    waitForActionSettle: async () => ({ settled: true }),
  };
  const state = createSwState();
  state.showAgentOverlay = false;
  state.autoGroupTabs = false;

  await withGlobals({ chrome: chromeMock }, async () => {
    // Prime frame rect cache via unified multi-frame read
    const snap = await readUnifiedMultiFrameSnapshot(tabId, policy, {});
    assert.ok(snap?.ok);

    // 1) Multi-frame browser_form_input: top frame (f0) + OOPIF (f3) in ONE call!
    sentRpcs.length = 0;
    const formOut = await executeTool({ state, policy, cdp }, "browser_form_input", {
      tab_id: tabId,
      fields: [
        { ref_id: "ref_f0_1", value: "Alice" },
        { ref_id: "ref_f3_1", value: "SAVE20" },
        { ref_id: "ref_f0_2", value: "San Francisco" },
      ],
    });
    assert.equal(formOut.result.ok, true);
    assert.equal(formOut.result.filled, 3);
    assert.deepEqual(
      formOut.result.results.map((r) => [r.ref_id, r.frameId, r.value]),
      [
        ["ref_f0_1", 0, "Alice"],
        ["ref_f3_1", 3, "SAVE20"],
        ["ref_f0_2", 0, "San Francisco"],
      ],
      "Merged results must preserve caller field order while dispatching each group to its exact frameId"
    );
    const formRpcs = sentRpcs.filter((r) => r.op === "form_input");
    assert.equal(formRpcs.length, 2);
    assert.deepEqual(
      formRpcs.find((r) => r.fid === 0)?.args?.fields.map((f) => f.ref_id),
      ["ref_f0_1", "ref_f0_2"]
    );
    assert.deepEqual(
      formRpcs.find((r) => r.fid === 3)?.args?.fields.map((f) => f.ref_id),
      ["ref_f3_1"]
    );

    // 2) Cross-origin OOPIF browser_select_option routes directly to frameId: 3
    sentRpcs.length = 0;
    const selOut = await executeTool({ state, policy, cdp }, "browser_select_option", {
      tab_id: tabId,
      ref_id: "ref_f3_4",
      value_or_label: "Express Shipping",
    });
    assert.equal(selOut.result.ok, true);
    assert.equal(selOut.result.selected_label, "Express Shipping");
    const selRpc = sentRpcs.find((r) => r.op === "select_option");
    assert.equal(selRpc?.fid, 3);
    assert.equal(selRpc?.framePrefix, "f3");

    // 3) Cross-origin OOPIF browser_click_ref adds cached frame offset (150 + 55 = 205, 300 + 35 = 335)!
    resolveCount = 0;
    const clickOut = await executeTool({ state, policy, cdp }, "browser_click_ref", {
      tab_id: tabId,
      ref_id: "ref_f3_2",
    });
    assert.equal(clickOut.result.clicked, "ref_f3_2");
    assert.equal(clickOut.result.in_iframe, true);
    assert.deepEqual(clickOut.result.css_point, { x: 205, y: 335 });
    assert.equal(cdpClicks.length, 1);
    assert.equal(cdpClicks[0].x, 205);
    assert.equal(cdpClicks[0].y, 335);

    // 4) Cross-origin OOPIF browser_hover also adds cached frame offset (205, 335)!
    await executeTool({ state, policy, cdp }, "browser_hover", {
      tab_id: tabId,
      ref_id: "ref_f3_2",
    });
    assert.deepEqual(cdpHovers, [{ x: 205, y: 335 }]);

    // 5) Anti-TOCTOU guard on OOPIF ref aborts click if bindingHash changes before dispatch!
    resolveCount = 0;
    mutateBindingHashOnRecheck = true;
    await assert.rejects(
      executeTool({ state, policy, cdp }, "browser_click_ref", { tab_id: tabId, ref_id: "ref_f3_2" }),
      /Anti-TOCTOU/
    );
    assert.equal(cdpClicks.length, 1, "Aborted TOCTOU click must NOT dispatch CDP mouse click");
    mutateBindingHashOnRecheck = false;

    // 6) Policy fail-closed: targeting denied domain frame 7 (1password.com) throws BEFORE sendMessage!
    await assert.rejects(
      dispatchUnifiedRefAction(tabId, policy, "form_input", "ref_f7_1", {
        fields: [{ ref_id: "ref_f7_1", value: "test" }],
      }),
      /Extension security policy denied cross-origin frame f7/
    );
  });
});

// ---------------------------------------------------------------------------
// 5. Read-only tools wired through content_rpc.js (0 CDP attach + inline fallback)
// ---------------------------------------------------------------------------

test("V2W1.5: read-only DOM tools route through content_rpc.js with zero CDP attach and fall back cleanly when runtime returns null", async () => {
  const tabId = 303;
  const tab = {
    id: tabId,
    windowId: 1,
    active: true,
    status: "complete",
    title: "Article",
    url: "https://docs.example.com/guide",
  };
  let attachCalls = 0;
  const rpcOps = [];
  let forceUnavailable = false;
  const fallbackFuncs = [];

  const chromeMock = {
    tabs: {
      get: async () => ({ ...tab }),
      query: async () => [{ ...tab }],
      sendMessage: async (_tid, msg) => {
        if (forceUnavailable) throw new Error("Receiving end does not exist");
        rpcOps.push(msg.op);
        if (msg.op === "get_page_text") return { ok: true, text: "Hello from runtime", char_count: 18 };
        if (msg.op === "find_elements") return { ok: true, node_count: 1, snapshot: "[ref_f0_1] button \"Go\"" };
        if (msg.op === "get_selection") return { ok: true, text: "Selected passage", truncated: false, isGoogleDocs: false };
        if (msg.op === "find_text") return { ok: true, total_matches: 1, matches: [{ index: 1, match: "Guide", snippet: "...Guide...", tag: "h1" }], scrolled_to: null };
        if (msg.op === "extract_structured") return { ok: true, kind: "metadata", pdf_detected: false, metadata: { title: "Article" } };
        return { ok: true };
      },
    },
    scripting: {
      executeScript: async ({ files, func }) => {
        if (files) {
          if (forceUnavailable) throw new Error("files not supported in mock");
          return [];
        }
        fallbackFuncs.push(func?.name || "anon");
        return [{ frameId: 0, result: { ok: true, text: "Inline fallback text", total_matches: 0, matches: [] } }];
      },
    },
  };

  const cdp = {
    attachedTabs: new Set(),
    ensureAttached: async () => {
      attachCalls += 1;
      return true;
    },
    getPendingDialog: () => null,
  };
  const state = createSwState();
  state.showAgentOverlay = false;
  state.autoGroupTabs = false;
  const ctx = { state, policy: new ExtensionPolicy({ mode: "balanced" }), cdp };

  await withGlobals({ chrome: chromeMock }, async () => {
    const rText = await executeTool(ctx, "browser_get_page_text", { tab_id: tabId });
    assert.equal(rText.result.text, "Hello from runtime");

    const rFind = await executeTool(ctx, "browser_find_elements", { tab_id: tabId, query: "Go" });
    assert.match(rFind.result.snapshot, /ref_f0_1/);

    const rSel = await executeTool(ctx, "browser_get_selection", { tab_id: tabId });
    assert.equal(rSel.result.text, "Selected passage");

    const rFt = await executeTool(ctx, "browser_find_text", { tab_id: tabId, query: "Guide" });
    assert.equal(rFt.result.total_matches, 1);

    const rExt = await executeTool(ctx, "browser_extract_structured", { tab_id: tabId, kind: "metadata" });
    assert.equal(rExt.result.metadata.title, "Article");

    assert.deepEqual(rpcOps, [
      "get_page_text",
      "find_elements",
      "get_selection",
      "find_text",
      "extract_structured",
    ]);
    assert.equal(attachCalls, 0, "All 5 read tools must stay 100% debugger-free");

    // In real Chrome (tabs.sendMessage present), runtime failure fails cleanly instead of serializing ESM wrappers
    forceUnavailable = true;
    await assert.rejects(
      executeTool(ctx, "browser_get_page_text", { tab_id: tabId }),
      /Failed to extract page text/
    );

    // In bare Node harnesses where content runtime is unavailable (no tabs.sendMessage), falls back to executeScript({ func })
    const savedSendMessage = chromeMock.tabs.sendMessage;
    delete chromeMock.tabs.sendMessage;
    try {
      const rFb = await executeTool(ctx, "browser_get_page_text", { tab_id: tabId });
      assert.equal(rFb.result.text, "Inline fallback text");
      assert.ok(fallbackFuncs.includes("extractReadablePageTextInPage"));
    } finally {
      chromeMock.tabs.sendMessage = savedSendMessage;
    }
  });
});

// ---------------------------------------------------------------------------
// 6. Unified Single IndexedDB ("agyDb"): legacy migration + mode_store unification
// ---------------------------------------------------------------------------

test("V2W1.6: unified agyDb migrates legacy agySecureStore + agyModeMemory into ONE DB and shares connection with mode_store", async () => {
  const idb = makeFullFakeIndexedDB({
    [LEGACY_SECURE_DB_NAME]: {
      kv: {
        hubToken: "tok_migrated_v1",
        localAllowEvaluateJs: false,
        scheduledTasks: [{ id: "sched_1", name: "Daily", prompt: "check", enabled: true }],
        shortcuts: [{ name: "tldr", prompt: "summarize" }],
        ownedTabGroupIds: [10, 20],
      },
    },
    [LEGACY_MODE_DB_NAME]: {
      modes: {
        [SAVED_MODES_KEY]: { mode: "balanced", terminal_mode: "unattended", saved_at: 777 },
      },
    },
  });
  const local = makeSpyStorage({
    [LEGACY_SAVED_MODES_KEY]: { mode: "unattended", terminal_mode: "unattended", saved_at: 999 },
  });

  const db = createUnifiedDb({ indexedDB: idb, fallbackArea: local });
  const sec = createSecureStore({ indexedDB: idb, fallbackArea: local });
  const modeStorage = createIdbStorage({ indexedDB: idb });

  assert.equal(SECURE_DB_NAME, UNIFIED_DB_NAME);
  assert.equal(MODE_DB_NAME, UNIFIED_DB_NAME);
  assert.equal(MODE_DB_STORE, UNIFIED_KV_STORE);
  assert.equal(db.isIndexedDbBackend(), true);
  assert.equal(sec.isIndexedDbBackend(), true);

  // Reading triggers transparent one-time migration from both legacy DBs into agyDb!
  const migratedSec = await sec.migrateKeys();
  assert.equal(migratedSec.hubToken, "tok_migrated_v1");
  assert.equal(migratedSec.localAllowEvaluateJs, false);
  assert.equal(migratedSec.scheduledTasks.length, 1);
  assert.equal(migratedSec.shortcuts[0].name, "tldr");
  assert.deepEqual(migratedSec.ownedTabGroupIds, [10, 20]);

  // Mode memory backed on unified agyDb sees the migrated saved modes (and NEVER reads planted chrome.storage.local)!
  const mem = createModeMemory({ storage: modeStorage });
  const loadedModes = await mem.load();
  assert.deepEqual(loadedModes, { mode: "balanced", terminal_mode: "unattended" });
  assert.equal(
    local.calls.some(([op, keys]) => op === "get" && String(keys).includes(LEGACY_SAVED_MODES_KEY)),
    false,
    "mode_store must NEVER read savedPermissionModes from chrome.storage.local"
  );

  // Verify agyDb holds both "kv" and "chats" object stores and legacy DBs were deleted
  assert.ok(idb.dbs.has(UNIFIED_DB_NAME));
  assert.ok(idb.dbs.get(UNIFIED_DB_NAME).stores.has(UNIFIED_KV_STORE));
  assert.ok(idb.dbs.get(UNIFIED_DB_NAME).stores.has(UNIFIED_CHATS_STORE));

  // Wait one macrotask for async deleteDatabase completion
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(idb.dbs.has(LEGACY_SECURE_DB_NAME), false, "legacy agySecureStore removed after migration");
  assert.equal(idb.dbs.has(LEGACY_MODE_DB_NAME), false, "legacy agyModeMemory removed after migration");
  assert.deepEqual([...idb.dbs.keys()], [UNIFIED_DB_NAME], "ONLY ONE unified agyDb database remains");

  // Also test legacy agyModeMemory using store name "kv" (v1 layout)
  const idbKvMode = makeFullFakeIndexedDB({
    [LEGACY_MODE_DB_NAME]: {
      kv: {
        [SAVED_MODES_KEY]: { mode: "strict", terminal_mode: "autonomous", saved_at: 888 },
      },
    },
  });
  const mem2 = createModeMemory({ storage: createIdbStorage({ indexedDB: idbKvMode }) });
  assert.deepEqual(await mem2.load(), { mode: "strict", terminal_mode: "autonomous" });
});

// ---------------------------------------------------------------------------
// 7. Offline 80-chat cache in agyDb "chats" store (zero 10 MiB storage.local
//    quota impact) + Node fallback
// ---------------------------------------------------------------------------

test("V2W1.7: persistChatHistory/hydrateChatHistory store 80 large chats in agyDb chats store without touching chrome.storage.local quota, and fall back in Node", async () => {
  const idb = makeFullFakeIndexedDB();
  const local = makeSpyStorage(
    {},
    {
      onSet(obj) {
        if ("chatHistory" in obj) {
          throw new Error("QUOTA_BYTES_PER_ITEM: full chatHistory must NOT be written to chrome.storage.local when IndexedDB is available!");
        }
        const approxBytes = JSON.stringify(obj).length;
        if (approxBytes > 512 * 1024) {
          throw new Error(`chrome.storage.local write too large (${approxBytes} bytes)`);
        }
      },
    }
  );

  // Build 85 large chats (~140 KB each -> >11 MiB total, well over Chrome's 10 MiB chrome.storage.local cliff!)
  const largePayload = "X".repeat(140_000);
  const allChats = [];
  for (let i = 1; i <= 85; i += 1) {
    allChats.push({
      id: `chat_${i}`,
      title: `Large Chat #${i}`,
      conversationId: `conv_${i}`,
      updatedAt: 1_700_000_000_000 + i * 1000,
      messages: [
        { role: "user", text: `Prompt ${i}` },
        { role: "assistant", text: `Reply ${i}: ${largePayload}` },
      ],
    });
  }

  await withGlobals(
    {
      indexedDB: idb,
      chrome: { storage: { local } },
    },
    async () => {
      assert.equal(unifiedDb.isIndexedDbBackend(), true);
      assert.equal(secureStore.isIndexedDbBackend(), true);

      const state1 = createSwState();
      state1.bootstrapDone = true;
      state1.activeChatId = "chat_85";
      state1.chatHistory = [...allChats];
      state1.hubHistorySummary = allChats.slice(-80).map((c) => ({
        id: c.id,
        title: c.title,
        updatedAt: c.updatedAt,
        messageCount: c.messages.length,
      }));

      await persistChatHistory(state1);

      // Capped cleanly at MAX_IDB_CHATS (80), newest first
      assert.equal(state1.chatHistory.length, MAX_IDB_CHATS);
      assert.equal(state1.chatHistory[0].id, "chat_85");
      assert.equal(state1.chatHistory[79].id, "chat_6");

      // chrome.storage.local has ONLY compact metadata, NEVER full chatHistory!
      assert.equal("chatHistory" in local.data, false);
      assert.equal(local.data.activeChatId, "chat_85");
      assert.equal(local.data.hubHistorySummary.length, 80);

      // Simulate Service Worker restart and hydrate from unified agyDb "chats" store!
      const state2 = createSwState();
      await hydrateChatHistory(state2);
      assert.equal(state2.chatHistory.length, 80);
      assert.equal(state2.chatHistory[0].id, "chat_85");
      assert.equal(state2.chatHistory[0].messages[1].text.length, largePayload.length + "Reply 85: ".length);
      assert.equal(state2.activeChatId, "chat_85");
      assert.equal(state2.activeConversationId, "conv_85");
      assert.equal(state2.chatTranscript.length, 2);

      // Test deleting a chat prunes stale record from agyDb "chats" store too
      state2.bootstrapDone = true;
      state2.chatHistory = state2.chatHistory.slice(0, 5);
      await persistChatHistory(state2);
      const reloaded = await unifiedDb.getChatHistory();
      assert.deepEqual(
        reloaded.map((c) => c.id),
        ["chat_85", "chat_84", "chat_83", "chat_82", "chat_81"]
      );
      const rawChatsStore = idb.dbs.get(UNIFIED_DB_NAME).stores.get(UNIFIED_CHATS_STORE);
      assert.equal(rawChatsStore.has("chat_6"), false, "removed chats must be deleted from agyDb chats store");
    }
  );

  // Test transparent one-shot migration of legacy chrome.storage.local.chatHistory into agyDb on hydrate
  const freshIdb = makeFullFakeIndexedDB();
  const legacyLocal = makeSpyStorage({
    activeChatId: "legacy_1",
    chatHistory: [
      { id: "legacy_1", title: "Old Local Chat", updatedAt: 500, messages: [{ role: "user", text: "hi" }] },
    ],
  });
  await withGlobals({ indexedDB: freshIdb, chrome: { storage: { local: legacyLocal } } }, async () => {
    const s = createSwState();
    await hydrateChatHistory(s);
    assert.equal(s.chatHistory.length, 1);
    assert.equal(s.chatHistory[0].id, "legacy_1");
    assert.equal("chatHistory" in legacyLocal.data, false, "legacy chrome.storage.local chatHistory scrubbed after migration");
    const inIdb = await unifiedDb.getChatHistory();
    assert.equal(inIdb.length, 1);
    assert.equal(inIdb[0].id, "legacy_1");
  });

  // Test Node fallback when indexedDB is absent: falls back cleanly to chrome.storage.local!
  const nodeLocal = makeSpyStorage();
  await withGlobals({ indexedDB: undefined, chrome: { storage: { local: nodeLocal } } }, async () => {
    assert.equal(unifiedDb.isIndexedDbBackend(), false);
    const s1 = createSwState();
    s1.bootstrapDone = true;
    s1.activeChatId = "node_chat_1";
    s1.chatHistory = [
      { id: "node_chat_1", title: "Node Chat", updatedAt: 999, messages: [{ role: "user", text: "hello" }] },
    ];
    await persistChatHistory(s1);
    assert.equal(nodeLocal.data.chatHistory.length, 1);
    assert.equal(nodeLocal.data.chatHistory[0].id, "node_chat_1");

    const s2 = createSwState();
    await hydrateChatHistory(s2);
    assert.equal(s2.chatHistory.length, 1);
    assert.equal(s2.chatHistory[0].id, "node_chat_1");
    assert.equal(s2.activeChatId, "node_chat_1");
    assert.equal(s2.chatTranscript.length, 1);
  });
});
