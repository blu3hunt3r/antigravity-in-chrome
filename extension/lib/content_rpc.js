/**
 * Service-Worker RPC client for the unified lazy `dist/content_runtime.js` content script
 * across top frames and cross-origin OOPIF child frames (`allFrames: true`).
 *
 * Key properties:
 * - Zero `chrome.debugger.attach` needed for multi-frame DOM snapshots (`browser_read_page`)
 *   or cross-origin OOPIF reads, form fills, and select options.
 * - Lazy injection: pings `{ __agyRuntime: 1, op: "ping" }` first (0 script injection on hot frames),
 *   and injects `dist/content_runtime.js` on demand when missing or scanning all frames.
 * - Defense-in-depth policy enforcement: every child frame URL/origin is verified against
 *   `policy.validateUrl(url)` before querying or acting on it; denied domains (e.g. password
 *   managers, cloud metadata endpoints) are strictly skipped/refused.
 * - 100% graceful fallback: returns `null` / `false` cleanly in bare Node tests where
 *   `chrome.tabs.sendMessage` or `chrome.scripting.executeScript({ files })` is not mocked,
 *   letting `tool_executor.js` fall back seamlessly to inline `executeScript({ func })`.
 */

import { isLocalNetworkHost, parseUrlParts, urlHostPort } from "./policy.js";

export const CONTENT_RUNTIME_FILE = "dist/content_runtime.js";
export const MAX_OOPIF_FRAMES = 8;

const DEFAULT_RPC_TIMEOUT_MS = 12_000;
const MAX_CACHED_TABS = 64;
const MAX_CACHED_FRAMES_PER_TAB = 32;

const MULTI_FRAME_REF_RE = /^ref_f(\d+)_(\d+)$/;
const LEGACY_REF_RE = /^ref_(\d+)$/;

// Bounded SW cache: tabId -> { updatedAt, frames: Map<frameId, { x, y, width, height, origin, url, rectMatched }> }
const tabFrameCache = new Map();
// Per-tab cache of Map<frameId, documentId> known to have `dist/content_runtime.js` injected
// (keyed by documentId so OOPIF reloads/navigations while frame 0 stays alive trigger re-injection).
const injectedFramesByTab = new Map();
// Coalesce concurrent `ensureContentRuntime(tabId, ...)` calls so parallel reads don't double-inject.
const inflightEnsureByKey = new Map();

function markFrameInjected(tabId, frameId, documentId = "") {
  if (!Number.isInteger(tabId) || !Number.isInteger(frameId) || frameId < 0) return;
  let map = injectedFramesByTab.get(tabId);
  if (!map) {
    if (injectedFramesByTab.size >= MAX_CACHED_TABS) {
      const oldest = injectedFramesByTab.keys().next().value;
      if (oldest !== undefined) injectedFramesByTab.delete(oldest);
    }
    map = new Map();
    injectedFramesByTab.set(tabId, map);
  }
  if (!map.has(frameId) && map.size >= MAX_CACHED_FRAMES_PER_TAB) {
    const oldestFrame = map.keys().next().value;
    if (oldestFrame !== undefined) map.delete(oldestFrame);
  }
  const docId = typeof documentId === "string" ? documentId : "";
  const prevDocId = map.get(frameId);
  map.set(frameId, docId || prevDocId || "");
}

function unmarkFrameInjected(tabId, frameId = null) {
  if (!Number.isInteger(tabId)) return;
  if (frameId == null) {
    injectedFramesByTab.delete(tabId);
    return;
  }
  const map = injectedFramesByTab.get(tabId);
  if (map) map.delete(frameId);
}

function isUrlLocalNetwork(rawUrl) {
  const parts = parseUrlParts(rawUrl);
  if (!parts.valid || !parts.host) return false;
  return isLocalNetworkHost(parts.host);
}

/**
 * Smart non-prison cross-origin local-network subframe guard:
 * - If the main frame (frame 0) is ITSELF a local-network origin (e.g. local dev on localhost:3000),
 *   local subframes remain allowed (subject to policy.validateUrl hard-blocks like IMDS / Hub port).
 * - If the main frame is a PUBLIC origin and a subframe targets a loopback/private/link-local/.local
 *   destination (or a host known to LocalNetworkGuard to resolve locally), block/skip that subframe
 *   unless explicitly permitted by LocalNetworkGuard or policy.localNetworkAllowlist.
 */
function isSubframeLocalBlocked(tabId, subUrl, mainUrl, policy = null, localNetworkGuard = null) {
  if (!subUrl || !isHttpUrl(subUrl)) return null;
  if (mainUrl && isUrlLocalNetwork(mainUrl)) {
    return null;
  }
  const urlIsLocal = isUrlLocalNetwork(subUrl);
  const guard =
    localNetworkGuard ||
    (policy && typeof policy === "object" && policy.localNetworkGuard ? policy.localNetworkGuard : null);
  const guardVerdict =
    guard && typeof guard.verdictFor === "function" ? guard.verdictFor(tabId, subUrl) : null;

  if (!urlIsLocal && !guardVerdict?.local) {
    return null;
  }
  if (guardVerdict) {
    if (guardVerdict.hardBlocked) return guardVerdict.hardBlocked;
    if (guardVerdict.permitted) return null;
    return guardVerdict.why || `local-network subframe ${guardVerdict.hostPort || subUrl} is blocked on public page`;
  }
  const hp = urlHostPort(subUrl);
  if (hp && guard && typeof guard.isPermitted === "function" && guard.isPermitted(tabId, hp)) {
    return null;
  }
  if (hp && policy?.localNetworkAllowlist?.has?.(hp)) {
    return null;
  }
  return `local-network subframe ${hp || subUrl} is blocked on public page`;
}

function safeOrigin(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return "";
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
    return parsed.origin;
  } catch {
    return "";
  }
}

function isHttpUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return false;
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

function isReceivingEndMissingError(err) {
  const msg = String(err?.message || err || "");
  return (
    /Receiving end does not exist/i.test(msg) ||
    /Could not establish connection/i.test(msg) ||
    /message port closed/i.test(msg)
  );
}

/**
 * Parse a multi-frame (`ref_f3_1`, `ref_f0_2`) or legacy (`ref_5`) DOM ref ID.
 * Returns `null` for non-DOM refs (e.g. `ax_12`) or invalid strings.
 */
export function parseFrameRefId(refId) {
  if (typeof refId !== "string" || !refId) return null;
  const multi = MULTI_FRAME_REF_RE.exec(refId);
  if (multi) {
    const frameId = Number(multi[1]);
    if (!Number.isSafeInteger(frameId) || frameId < 0) return null;
    return { frameId, localRefId: refId, isMultiFrame: true };
  }
  const legacy = LEGACY_REF_RE.exec(refId);
  if (legacy) {
    return { frameId: 0, localRefId: refId, isMultiFrame: false };
  }
  return null;
}

/**
 * True when both `chrome.tabs.sendMessage` and `chrome.scripting.executeScript` exist.
 * Returns `false` in bare Node unit tests that only mock `executeScript({ func })`.
 */
export function isContentRuntimeAvailable() {
  return (
    typeof chrome !== "undefined" &&
    typeof chrome.tabs?.sendMessage === "function" &&
    typeof chrome.scripting?.executeScript === "function"
  );
}

/** Store or update a cached frame rect & origin entry for `(tabId, frameId)` in the bounded SW cache. */
export function setTabFrameMeta(tabId, frameId, meta = {}) {
  if (!Number.isInteger(tabId) || !Number.isInteger(frameId) || frameId < 0) return;
  let tabEntry = tabFrameCache.get(tabId);
  if (!tabEntry) {
    if (tabFrameCache.size >= MAX_CACHED_TABS) {
      const oldestKey = tabFrameCache.keys().next().value;
      if (oldestKey !== undefined) tabFrameCache.delete(oldestKey);
    }
    tabEntry = { updatedAt: Date.now(), frames: new Map() };
    tabFrameCache.set(tabId, tabEntry);
  }
  tabEntry.updatedAt = Date.now();
  if (!tabEntry.frames.has(frameId) && tabEntry.frames.size >= MAX_CACHED_FRAMES_PER_TAB) {
    const oldestFrame = tabEntry.frames.keys().next().value;
    if (oldestFrame !== undefined) tabEntry.frames.delete(oldestFrame);
  }
  const prev = tabEntry.frames.get(frameId) || {};
  const url = typeof meta.url === "string" && meta.url ? meta.url : prev.url || "";
  const origin =
    typeof meta.origin === "string" && meta.origin
      ? meta.origin
      : safeOrigin(url) || prev.origin || "";
  tabEntry.frames.set(frameId, {
    x: Number.isFinite(Number(meta.x)) ? Number(meta.x) : Number(prev.x || 0),
    y: Number.isFinite(Number(meta.y)) ? Number(meta.y) : Number(prev.y || 0),
    width: Number.isFinite(Number(meta.width)) ? Number(meta.width) : Number(prev.width || 0),
    height: Number.isFinite(Number(meta.height)) ? Number(meta.height) : Number(prev.height || 0),
    origin,
    url,
    rectMatched: meta.rectMatched !== undefined ? Boolean(meta.rectMatched) : Boolean(prev.rectMatched),
  });
}

/** Look up cached viewport offset & origin metadata for `(tabId, frameId)`. */
export function getTabFrameMeta(tabId, frameId) {
  if (!Number.isInteger(tabId) || !Number.isInteger(frameId)) return null;
  const tabEntry = tabFrameCache.get(tabId);
  if (!tabEntry) return null;
  const rec = tabEntry.frames.get(frameId);
  return rec ? { ...rec } : null;
}

/** Clear cached frame rects and injected-runtime state for one tab (or all tabs when `tabId == null`). */
export function clearTabFrameCache(tabId = null) {
  if (tabId == null) {
    tabFrameCache.clear();
    injectedFramesByTab.clear();
    inflightEnsureByKey.clear();
  } else {
    tabFrameCache.delete(tabId);
    injectedFramesByTab.delete(tabId);
    const prefix = `${tabId}:`;
    for (const key of inflightEnsureByKey.keys()) {
      if (key.startsWith(prefix)) inflightEnsureByKey.delete(key);
    }
  }
}

function sendTabMessageWithTimeout(tabId, message, frameId, timeoutMs = DEFAULT_RPC_TIMEOUT_MS) {
  const limit = Math.max(500, Number(timeoutMs) || DEFAULT_RPC_TIMEOUT_MS);
  let timer = null;
  const callPromise = Promise.resolve().then(() =>
    chrome.tabs.sendMessage(tabId, message, { frameId })
  );
  // Prevent unhandled rejection if timeoutPromise settles first and sendMessage rejects later.
  callPromise.catch(() => {});
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => {
      reject(new Error(`Content runtime RPC "${message?.op || "unknown"}" timed out after ${limit}ms`));
    }, limit);
    timer?.unref?.();
  });
  return Promise.race([callPromise, timeoutPromise]).finally(() => {
    if (timer != null) clearTimeout(timer);
  });
}

async function pingFrame(tabId, frameId, timeoutMs = 2_000) {
  try {
    const res = await sendTabMessageWithTimeout(
      tabId,
      { __agyRuntime: 1, op: "ping", args: {}, framePrefix: `f${frameId}` },
      frameId,
      timeoutMs
    );
    return Boolean(res && typeof res === "object" && (res.ok === true || res.pong === true));
  } catch {
    return false;
  }
}

async function injectContentRuntimeFile(
  tabId,
  { allFrames = false, frameId = null, frameIds = null, frameDocById = null, timeoutMs = 2_500 } = {}
) {
  let timer = null;
  try {
    let target;
    if (Array.isArray(frameIds) && frameIds.length > 0) {
      target = { tabId, frameIds };
    } else if (allFrames) {
      target = { tabId, allFrames: true };
    } else {
      target = { tabId, frameIds: [Number.isInteger(frameId) && frameId >= 0 ? frameId : 0] };
    }
    const execPromise = Promise.resolve().then(() =>
      chrome.scripting.executeScript({
        target,
        files: [CONTENT_RUNTIME_FILE],
      })
    );
    execPromise.catch(() => {});
    const limit = Math.max(500, Number(timeoutMs) || 2_500);
    const timeoutPromise = new Promise((_, reject) => {
      timer = setTimeout(() => {
        reject(new Error(`Content runtime inject timed out after ${limit}ms`));
      }, limit);
      timer?.unref?.();
    });
    await Promise.race([execPromise, timeoutPromise]);
    if (Array.isArray(frameIds) && frameIds.length > 0) {
      for (const fid of frameIds) markFrameInjected(tabId, fid, frameDocById?.get?.(fid) || "");
    } else if (!allFrames) {
      const fid = Number.isInteger(frameId) && frameId >= 0 ? frameId : 0;
      markFrameInjected(tabId, fid, frameDocById?.get?.(fid) || "");
    } else {
      markFrameInjected(tabId, 0, frameDocById?.get?.(0) || "");
    }
    return true;
  } catch {
    return false;
  } finally {
    if (timer != null) clearTimeout(timer);
  }
}

async function ensureContentRuntimeImpl(tabId, { allFrames = false, frameId = null } = {}) {
  const targetFrameId = Number.isInteger(frameId) && frameId >= 0 ? frameId : 0;

  if (!allFrames) {
    if (await pingFrame(tabId, targetFrameId)) {
      markFrameInjected(tabId, targetFrameId);
      return true;
    }
    unmarkFrameInjected(tabId, targetFrameId);
    return injectContentRuntimeFile(tabId, { allFrames: false, frameId: targetFrameId });
  }

  // Multi-frame fast path: check frame 0 liveness and discover live HTTP(S) frames via webNavigation.
  if (typeof chrome.webNavigation?.getAllFrames === "function") {
    try {
      const [topAlive, rawFrames] = await Promise.all([
        pingFrame(tabId, 0),
        chrome.webNavigation.getAllFrames({ tabId }).catch(() => null),
      ]);
      if (Array.isArray(rawFrames) && rawFrames.length > 0) {
        const httpFrameIds = [];
        const frameDocById = new Map();
        for (const f of rawFrames) {
          const fid = Number(f?.frameId);
          if (!Number.isInteger(fid) || fid < 0) continue;
          const docId = typeof f?.documentId === "string" ? f.documentId : "";
          if (fid === 0 || isHttpUrl(String(f?.url || ""))) {
            if (!httpFrameIds.includes(fid)) httpFrameIds.push(fid);
            if (docId) frameDocById.set(fid, docId);
          }
        }
        if (!topAlive) {
          unmarkFrameInjected(tabId);
        }
        const known = injectedFramesByTab.get(tabId);
        const missing = httpFrameIds.filter((fid) => {
          if (fid === 0) return !topAlive;
          if (!known || !known.has(fid)) return true;
          const curDocId = frameDocById.get(fid) || "";
          const prevDocId = known.get(fid) || "";
          // OOPIF reloaded or navigated while frame 0 stayed alive: documentId changed -> re-inject!
          if (curDocId && curDocId !== prevDocId) return true;
          return false;
        });
        if (missing.length === 0 && topAlive) {
          markFrameInjected(tabId, 0, frameDocById.get(0) || "");
          return true;
        }
        if (missing.length > 0) {
          const okMissing = await injectContentRuntimeFile(tabId, { frameIds: missing, frameDocById });
          if (okMissing) {
            if (topAlive) markFrameInjected(tabId, 0, frameDocById.get(0) || "");
            return true;
          }
        }
      }
    } catch {}
  }

  // Fallback: inject across all frames so dynamically spawned cross-origin iframes are covered.
  const injected = await injectContentRuntimeFile(tabId, { allFrames: true });
  if (injected) return true;
  // If a test harness mocks sendMessage without executeScript({ files }), check whether frame 0 answers ping.
  const alive = await pingFrame(tabId, 0);
  if (alive) markFrameInjected(tabId, 0);
  return alive;
}

/**
 * Ensure `dist/content_runtime.js` is loaded in the target frame(s).
 * Coalesces concurrent calls for the same `(tabId, scope)` via an inflight promise Map.
 * - Fast path (`allFrames === false`): pings `{ __agyRuntime: 1, op: "ping" }` first;
 *   returns `true` with 0 `executeScript` calls if already loaded.
 * - Multi-frame path (`allFrames === true`): caches injected `(tabId, frameId -> documentId)` and
 *   verifies top-frame liveness via ping; when `chrome.webNavigation.getAllFrames` is available,
 *   re-injects missing frames AND any OOPIF whose `documentId` changed after reload/navigation.
 */
export async function ensureContentRuntime(tabId, { allFrames = false, frameId = null } = {}) {
  if (!isContentRuntimeAvailable()) return false;
  const targetFrameId = Number.isInteger(frameId) && frameId >= 0 ? frameId : 0;
  const inflightKey = `${tabId}:${allFrames ? "all" : targetFrameId}`;
  const existing = inflightEnsureByKey.get(inflightKey);
  if (existing) return existing;
  const run = ensureContentRuntimeImpl(tabId, { allFrames, frameId: targetFrameId }).finally(() => {
    if (inflightEnsureByKey.get(inflightKey) === run) {
      inflightEnsureByKey.delete(inflightKey);
    }
  });
  inflightEnsureByKey.set(inflightKey, run);
  return run;
}

/**
 * Invoke an operation on `dist/content_runtime.js` in a specific frame.
 * Re-injects once on `"Receiving end does not exist"` (or empty response when `ensure === true`).
 * Returns `null` cleanly if the content runtime is unavailable so callers fall back to inline scripts.
 */
export async function invokeContentRpc(
  tabId,
  op,
  args = {},
  { frameId = 0, ensure = true, timeoutMs = DEFAULT_RPC_TIMEOUT_MS } = {}
) {
  if (!isContentRuntimeAvailable()) return null;
  const fid = Number.isInteger(frameId) && frameId >= 0 ? frameId : 0;
  const message = {
    __agyRuntime: 1,
    op,
    args: args && typeof args === "object" ? args : {},
    framePrefix: `f${fid}`,
  };

  let firstErr = null;
  try {
    const res = await sendTabMessageWithTimeout(tabId, message, fid, timeoutMs);
    if (res && typeof res === "object") {
      markFrameInjected(tabId, fid);
      return res;
    }
  } catch (err) {
    firstErr = err;
    if (isReceivingEndMissingError(err)) {
      unmarkFrameInjected(tabId, fid);
    }
  }

  if (!ensure) {
    return null;
  }
  if (firstErr && /timed out after/i.test(String(firstErr?.message || ""))) {
    return null;
  }

  // Re-inject once on "Receiving end does not exist" or uninitialized frame, then retry once.
  const shouldReinject = !firstErr || isReceivingEndMissingError(firstErr);
  if (!shouldReinject) {
    return null;
  }
  const okInject = await injectContentRuntimeFile(tabId, { allFrames: false, frameId: fid });
  if (!okInject) return null;

  try {
    const retryRes = await sendTabMessageWithTimeout(tabId, message, fid, timeoutMs);
    return retryRes && typeof retryRes === "object" ? retryRes : null;
  } catch {
    return null;
  }
}

async function discoverRawTabFrames(tabId) {
  if (typeof chrome === "undefined") return null;

  if (typeof chrome.webNavigation?.getAllFrames === "function") {
    try {
      const raw = await chrome.webNavigation.getAllFrames({ tabId });
      if (Array.isArray(raw)) {
        return raw
          .filter((f) => f && Number.isInteger(Number(f.frameId)) && Number(f.frameId) >= 0)
          .map((f) => {
            const fid = Number(f.frameId);
            const url = String(f.url || "");
            return {
              frameId: fid,
              url,
              origin: safeOrigin(url),
              isTop: fid === 0,
              documentId: typeof f.documentId === "string" ? f.documentId : "",
            };
          });
      }
    } catch {}
  }

  if (typeof chrome.scripting?.executeScript === "function") {
    try {
      const results = await chrome.scripting.executeScript({
        target: { tabId, allFrames: true },
        world: "ISOLATED",
        func: () => ({
          ok: true,
          url: String(location.href || ""),
          origin: String(location.origin || ""),
          isTop: window === window.top,
        }),
      });
      if (Array.isArray(results)) {
        return results
          .filter((r) => r && r.result && r.result.ok === true)
          .map((r) => {
            const fid = Number.isInteger(Number(r.frameId)) ? Number(r.frameId) : 0;
            const url = String(r.result.url || "");
            const origin =
              typeof r.result.origin === "string" && r.result.origin && r.result.origin !== "null"
                ? r.result.origin
                : safeOrigin(url);
            return {
              frameId: fid,
              url,
              origin,
              isTop: Boolean(r.result.isTop || fid === 0),
            };
          });
      }
    } catch {}
  }

  return null;
}

/**
 * Discover all scriptable HTTP(S) frames in a tab, filtering out `about:blank`, non-web schemes,
 * any domain denied by `policy.validateUrl(url)`, and cross-origin local-network subframes embedded
 * inside a public main frame (unless permitted by `localNetworkGuard` / `policy.localNetworkAllowlist`).
 */
export async function discoverTabFrames(tabId, policy = null, { localNetworkGuard = null } = {}) {
  const raw = await discoverRawTabFrames(tabId);
  if (!Array.isArray(raw)) return [];

  const mainFrame = raw.find((f) => f && f.frameId === 0) || null;
  const mainUrl = mainFrame?.url || getTabFrameMeta(tabId, 0)?.url || "";

  const dedup = new Map();
  for (const frame of raw) {
    if (!frame || !Number.isInteger(frame.frameId) || frame.frameId < 0) continue;
    if (!isHttpUrl(frame.url)) continue;
    if (policy && typeof policy.validateUrl === "function") {
      const check = policy.validateUrl(frame.url);
      if (!check?.allowed) continue;
    }
    if (frame.frameId !== 0 && isSubframeLocalBlocked(tabId, frame.url, mainUrl, policy, localNetworkGuard)) {
      continue;
    }
    if (!dedup.has(frame.frameId)) {
      dedup.set(frame.frameId, frame);
    }
  }

  return [...dedup.values()].sort((a, b) => a.frameId - b.frameId);
}

function normalizeFrameRectList(rectsRes) {
  const rawList = Array.isArray(rectsRes)
    ? rectsRes
    : Array.isArray(rectsRes?.frames)
      ? rectsRes.frames
      : Array.isArray(rectsRes?.rects)
        ? rectsRes.rects
        : [];
  return rawList
    .filter((item) => item && typeof item === "object")
    .map((item) => {
      const src = String(item.src || item.url || "");
      const origin =
        typeof item.origin === "string" && item.origin && item.origin !== "null"
          ? item.origin
          : safeOrigin(src);
      return {
        frameId:
          item.frameId != null && Number.isInteger(Number(item.frameId)) ? Number(item.frameId) : null,
        src,
        origin,
        x: Number(item.x ?? item.left ?? item.rect?.x ?? item.rect?.left ?? 0),
        y: Number(item.y ?? item.top ?? item.rect?.y ?? item.rect?.top ?? 0),
        width: Number(item.width ?? item.rect?.width ?? 0),
        height: Number(item.height ?? item.rect?.height ?? 0),
      };
    });
}

function matchAndCacheFrameRects(tabId, childFrames, rectsRes) {
  const rectList = normalizeFrameRectList(rectsRes);
  const used = new Set();

  for (const child of childFrames) {
    let matchedIdx = -1;

    // 1. Explicit frameId match (when supplied by bridge/test)
    matchedIdx = rectList.findIndex(
      (r, idx) => !used.has(idx) && r.frameId != null && r.frameId === child.frameId
    );

    // 2. Exact src/url match
    if (matchedIdx < 0 && child.url) {
      matchedIdx = rectList.findIndex(
        (r, idx) => !used.has(idx) && r.src && r.src === child.url
      );
    }

    // 3. Exact origin match
    if (matchedIdx < 0 && child.origin) {
      matchedIdx = rectList.findIndex(
        (r, idx) => !used.has(idx) && r.origin && r.origin === child.origin
      );
    }

    // 4. Unattributed iframe rect (no src/origin known from top frame)
    if (matchedIdx < 0) {
      matchedIdx = rectList.findIndex(
        (r, idx) => !used.has(idx) && !r.origin && !r.src && r.frameId == null
      );
    }

    if (matchedIdx >= 0) {
      used.add(matchedIdx);
      const r = rectList[matchedIdx];
      setTabFrameMeta(tabId, child.frameId, {
        x: r.x,
        y: r.y,
        width: r.width,
        height: r.height,
        origin: child.origin || r.origin,
        url: child.url || r.src,
        rectMatched: true,
      });
    } else {
      setTabFrameMeta(tabId, child.frameId, {
        x: 0,
        y: 0,
        width: 0,
        height: 0,
        origin: child.origin,
        url: child.url,
        rectMatched: false,
      });
    }
  }
}

async function refreshTabFrameRects(tabId, policy, localNetworkGuard = null) {
  const [rectsRes, frames] = await Promise.all([
    invokeContentRpc(tabId, "frame_rects", {}, { frameId: 0, ensure: true }).catch(() => null),
    discoverTabFrames(tabId, policy, { localNetworkGuard }).catch(() => []),
  ]);
  const children = frames.filter((f) => f.frameId > 0);
  if (children.length > 0 && rectsRes) {
    matchAndCacheFrameRects(tabId, children, rectsRes);
  }
}

/**
 * Debugger-free unified multi-frame snapshot:
 * 1. Lazily injects `dist/content_runtime.js` with `allFrames: true`.
 * 2. Queries top frame (`frameId: 0`) `read_page` + `frame_rects` and discovers frames.
 * 3. Queries up to `MAX_OOPIF_FRAMES` (8) allowed cross-origin child frames (`frameId > 0`),
 *    strictly skipping denied domains via `policy.validateUrl(url)`.
 * 4. Caches per-frame viewport rect offsets (`frameId -> { x, y, width, height, origin }`)
 *    and stitches child OOPIF snapshots cleanly into the returned snapshot string.
 * Returns `null` cleanly if the content runtime is unavailable (triggers inline fallback).
 */
export async function readUnifiedMultiFrameSnapshot(tabId, policy, args = {}) {
  if (!isContentRuntimeAvailable()) return null;

  const ready = await ensureContentRuntime(tabId, { allFrames: true });
  if (!ready) return null;

  const mode =
    args.snapshot_mode === "full"
      ? "full"
      : args.snapshot_mode === "diff"
        ? "diff"
        : args.snapshot_mode === "auto"
          ? "auto"
          : "auto";
  const interactiveOnly =
    args.interactive_only != null ? Boolean(args.interactive_only) : true;
  const viewportOnly =
    args.viewport_only != null ? Boolean(args.viewport_only) : true;
  const parsedScopeRef = args.ref_id ? parseFrameRefId(String(args.ref_id)) : null;

  const topReadArgs = {
    scopeSelector: args.scope_selector || null,
    refIdScope: parsedScopeRef && parsedScopeRef.frameId > 0 ? null : args.ref_id || null,
    interactiveOnly,
    viewportOnly,
    snapshotMode: mode,
    preserveExistingRefs: true,
    maxDepth: args.depth || 12,
    maxNodes: args.max_nodes || 180,
  };

  const localNetworkGuard = args.localNetworkGuard || args._localNetworkGuard || null;
  const [topSnap, frameRectsRes, discoveredFrames] = await Promise.all([
    invokeContentRpc(tabId, "read_page", topReadArgs, { frameId: 0, ensure: false }),
    invokeContentRpc(tabId, "frame_rects", {}, { frameId: 0, ensure: false }).catch(() => null),
    discoverTabFrames(tabId, policy, { localNetworkGuard }).catch(() => []),
  ]);

  if (!topSnap || typeof topSnap !== "object") {
    return null;
  }
  if (!topSnap.ok) {
    return topSnap;
  }

  const topDiscovered = discoveredFrames.find((f) => f.frameId === 0) || null;
  const topUrl = String(topSnap.url || topDiscovered?.url || "");
  const topOrigin = safeOrigin(topUrl) || topDiscovered?.origin || "";

  setTabFrameMeta(tabId, 0, {
    x: 0,
    y: 0,
    width: Number(topSnap.viewport?.css_width || 0),
    height: Number(topSnap.viewport?.css_height || 0),
    origin: topOrigin,
    url: topUrl,
    rectMatched: true,
  });

  // Only query allowed cross-origin child frames (same-origin iframes are already traversed by frame 0)
  const crossOriginChildren = discoveredFrames
    .filter((f) => {
      if (f.frameId <= 0) return false;
      if (!isHttpUrl(f.url)) return false;
      if (policy && typeof policy.validateUrl === "function" && !policy.validateUrl(f.url)?.allowed) {
        return false;
      }
      if (parsedScopeRef && parsedScopeRef.frameId > 0 && f.frameId !== parsedScopeRef.frameId) {
        return false;
      }
      if (topOrigin && f.origin && f.origin === topOrigin) {
        return false;
      }
      return true;
    })
    .slice(0, MAX_OOPIF_FRAMES);

  if (crossOriginChildren.length > 0) {
    matchAndCacheFrameRects(tabId, crossOriginChildren, frameRectsRes);
  }

  // If the caller explicitly scoped to a top-frame selector or top-frame ref, skip stitching child OOPIFs
  const skipChildren =
    Boolean(args.scope_selector) ||
    Boolean(args.ref_id && (!parsedScopeRef || parsedScopeRef.frameId === 0));

  if (skipChildren || crossOriginChildren.length === 0) {
    return topSnap;
  }

  const childReadArgsBase = {
    interactiveOnly,
    viewportOnly,
    snapshotMode: mode,
    preserveExistingRefs: true,
    maxDepth: Math.min(Number(args.depth) || 12, 10),
    maxNodes: Math.min(Number(args.max_nodes) || 180, 80),
  };

  const childResults = await Promise.all(
    crossOriginChildren.map(async (frame) => {
      // Defense-in-depth policy re-check immediately prior to RPC
      if (policy && typeof policy.validateUrl === "function" && !policy.validateUrl(frame.url)?.allowed) {
        return null;
      }
      const childArgs =
        parsedScopeRef && parsedScopeRef.frameId === frame.frameId
          ? { ...childReadArgsBase, refIdScope: parsedScopeRef.localRefId }
          : childReadArgsBase;
      const snap = await invokeContentRpc(tabId, "read_page", childArgs, {
        frameId: frame.frameId,
        ensure: false,
      }).catch(() => null);
      return snap ? { frame, snap } : null;
    })
  );

  const sections = [String(topSnap.snapshot || "")];
  const oopifFrames = [];
  let addedNodes = 0;
  let allDiff = topSnap.snapshot_mode === "diff";
  let allUnchanged = topSnap.unchanged === true;
  let totalChangesCount = typeof topSnap.changes_count === "number" ? topSnap.changes_count : 0;

  for (const item of childResults) {
    if (!item || !item.snap || !item.snap.ok) continue;
    // Anti-TOCTOU: re-validate returned child URL against policy & public->local subframe guard before stitching
    const liveChildUrl = String(item.snap.url || item.frame.url || "");
    if (
      liveChildUrl &&
      policy &&
      typeof policy.validateUrl === "function" &&
      !policy.validateUrl(liveChildUrl)?.allowed
    ) {
      continue;
    }
    if (liveChildUrl && isSubframeLocalBlocked(tabId, liveChildUrl, topUrl, policy, localNetworkGuard)) {
      continue;
    }
    const origin = item.frame.origin || safeOrigin(liveChildUrl) || "unknown";
    const body = String(item.snap.snapshot || "").trim();
    if (!body) continue;
    sections.push(`--- [iframe frame=f${item.frame.frameId} origin=${origin}] ---\n${body}`);
    const count = Number(item.snap.node_count || 0);
    addedNodes += count;
    if (item.snap.snapshot_mode !== "diff") {
      allDiff = false;
      allUnchanged = false;
    } else {
      if (typeof item.snap.changes_count === "number") {
        totalChangesCount += item.snap.changes_count;
      }
      if (item.snap.unchanged !== true) {
        allUnchanged = false;
      }
    }
    oopifFrames.push({
      frame_id: item.frame.frameId,
      frame_prefix: `f${item.frame.frameId}`,
      origin,
      node_count: count,
    });
  }

  if (oopifFrames.length === 0) {
    return topSnap;
  }

  return {
    ...topSnap,
    node_count: Number(topSnap.node_count || 0) + addedNodes,
    ...(topSnap.snapshot_mode === "diff"
      ? {
          changes_count: allDiff ? totalChangesCount : Math.max(1, totalChangesCount + addedNodes),
          unchanged: allDiff && allUnchanged && totalChangesCount === 0,
        }
      : {}),
    oopif_frames: oopifFrames,
    snapshot: sections.join("\n\n"),
  };
}

async function assertFrameAllowedByPolicy(tabId, frameId, policy, localNetworkGuard = null) {
  const hasValidate = Boolean(policy && typeof policy.validateUrl === "function");
  if (!hasValidate && frameId === 0) return;

  const cached = getTabFrameMeta(tabId, frameId);
  const cachedUrl = cached?.url || (cached?.origin ? `${cached.origin}/` : "");
  const cachedMain = frameId !== 0 ? getTabFrameMeta(tabId, 0) : null;
  let mainUrl = cachedMain?.url || (cachedMain?.origin ? `${cachedMain.origin}/` : "");

  if (cachedUrl) {
    if (hasValidate) {
      const check = policy.validateUrl(cachedUrl);
      if (!check?.allowed) {
        throw new Error(
          `Extension security policy denied cross-origin frame f${frameId}: ${check?.reason || "restricted origin"}`
        );
      }
    }
    if (frameId !== 0) {
      if (!mainUrl) {
        const rawForMain = await discoverRawTabFrames(tabId);
        const topFrame = Array.isArray(rawForMain) ? rawForMain.find((f) => f.frameId === 0) : null;
        if (topFrame?.url) mainUrl = topFrame.url;
      }
      const localBlock = isSubframeLocalBlocked(tabId, cachedUrl, mainUrl, policy, localNetworkGuard);
      if (localBlock) {
        throw new Error(
          `Extension security policy denied cross-origin frame f${frameId}: ${localBlock}`
        );
      }
    }
    return;
  }

  if (frameId === 0) return;

  // Cache miss on child frame: discover raw frames so denied domains and unpermitted local subframes are refused fail-closed.
  const rawFrames = await discoverRawTabFrames(tabId);
  if (Array.isArray(rawFrames)) {
    if (!mainUrl) {
      const topFrame = rawFrames.find((f) => f.frameId === 0);
      if (topFrame?.url) mainUrl = topFrame.url;
    }
    const found = rawFrames.find((f) => f.frameId === frameId);
    if (found) {
      const checkUrl = found.url || (found.origin ? `${found.origin}/` : "");
      if (hasValidate && (!checkUrl || !policy.validateUrl(checkUrl)?.allowed)) {
        const reason = checkUrl ? policy.validateUrl(checkUrl)?.reason : "restricted frame URL";
        throw new Error(
          `Extension security policy denied cross-origin frame f${frameId}: ${reason || "restricted origin"}`
        );
      }
      const localBlock = isSubframeLocalBlocked(tabId, checkUrl, mainUrl, policy, localNetworkGuard);
      if (localBlock) {
        throw new Error(
          `Extension security policy denied cross-origin frame f${frameId}: ${localBlock}`
        );
      }
      setTabFrameMeta(tabId, frameId, { origin: found.origin, url: found.url });
    }
  }
}

/**
 * Route a ref-targeted action (`resolve_ref`, `form_input`, `select_option`) directly to the exact
 * `frameId` encoded in `ref_f<frameId>_<n>` after verifying the frame's origin against `policy`.
 * For `resolve_ref` on child OOPIFs (`frameId > 0`), translates frame-local coordinates into
 * top-viewport CSS coordinates `(frameRect.x + localX, frameRect.y + localY)` for CDP clicks/hovers.
 * Returns `null` cleanly if the content runtime is unavailable.
 */
export async function dispatchUnifiedRefAction(tabId, policy, op, refId, args = {}) {
  const parsed = parseFrameRefId(refId);
  if (!parsed) return null;
  if (!isContentRuntimeAvailable()) return null;

  const { frameId, localRefId } = parsed;
  const localNetworkGuard = args.localNetworkGuard || args._localNetworkGuard || null;
  await assertFrameAllowedByPolicy(tabId, frameId, policy, localNetworkGuard);

  let rpcArgs;
  if (op === "resolve_ref") {
    rpcArgs = {
      refId: localRefId,
      actionLabel: args.actionLabel || args.action_label || "click",
      scrollIntoView: args.scrollIntoView !== false,
      ...(args.expectedBindingHash ? { expectedBindingHash: args.expectedBindingHash } : {}),
    };
  } else if (op === "verify_ref_atomic") {
    let localClickX = args.clickX ?? args.click_x ?? null;
    let localClickY = args.clickY ?? args.click_y ?? null;
    if (frameId > 0 && localClickX !== null && localClickY !== null) {
      await refreshTabFrameRects(tabId, policy, localNetworkGuard).catch(() => {});
      const meta = getTabFrameMeta(tabId, frameId);
      if (!meta?.rectMatched) {
        return {
          ok: false,
          error: `Could not locate cross-origin iframe bounds safely for frame f${frameId}`,
          frameId,
          inIframe: true,
        };
      }
      localClickX = Number(localClickX) - Number(meta.x || 0);
      localClickY = Number(localClickY) - Number(meta.y || 0);
    }
    rpcArgs = {
      refId: localRefId,
      expectedBindingHash: args.expectedBindingHash ?? args.expected_binding_hash ?? null,
      clickX: localClickX,
      clickY: localClickY,
    };
  } else if (op === "form_input") {
    const fields = Array.isArray(args.fields)
      ? args.fields
      : [{ ref_id: localRefId, value: args.value }];
    rpcArgs = {
      fields,
      ...(args.approvedByUser ? { approvedByUser: true } : {}),
    };
  } else if (op === "select_option") {
    rpcArgs = {
      refId: localRefId,
      valueOrLabel: args.valueOrLabel ?? args.value_or_label ?? args.value ?? "",
    };
  } else {
    rpcArgs = { refId: localRefId, ...(args && typeof args === "object" ? args : {}) };
  }

  const res = await invokeContentRpc(tabId, op, rpcArgs, { frameId, ensure: true });
  if (!res || typeof res !== "object") return null;

  // Post-response defense-in-depth origin check if the frame included its live URL/origin
  const respUrl =
    typeof res.url === "string" && res.url
      ? res.url
      : typeof res.origin === "string" && res.origin
        ? `${res.origin}/`
        : "";
  if (respUrl && policy && typeof policy.validateUrl === "function") {
    const check = policy.validateUrl(respUrl);
    if (!check?.allowed) {
      throw new Error(
        `Extension security policy denied cross-origin frame f${frameId}: ${check?.reason || "restricted origin"}`
      );
    }
  }
  if (frameId > 0 && respUrl) {
    const mainUrl = getTabFrameMeta(tabId, 0)?.url || "";
    const localBlock = isSubframeLocalBlocked(tabId, respUrl, mainUrl, policy, localNetworkGuard);
    if (localBlock) {
      throw new Error(
        `Extension security policy denied cross-origin frame f${frameId}: ${localBlock}`
      );
    }
  }

  if (op === "resolve_ref" && res.ok && frameId > 0) {
    // Always refresh top-frame iframe rects for child OOPIFs so scrolled pages never click stale offsets.
    await refreshTabFrameRects(tabId, policy, localNetworkGuard).catch(() => {});
    const meta = getTabFrameMeta(tabId, frameId);
    if (!meta?.rectMatched) {
      return {
        ok: false,
        error: `Could not locate cross-origin iframe bounds safely for frame f${frameId}`,
        frameId,
        inIframe: true,
      };
    }
    const ox = Number(meta.x || 0);
    const oy = Number(meta.y || 0);
    const localX =
      res.x != null
        ? Number(res.x)
        : res.box
          ? Number(res.box.left ?? res.box.x ?? 0) + Number(res.box.width ?? 0) / 2
          : 0;
    const localY =
      res.y != null
        ? Number(res.y)
        : res.box
          ? Number(res.box.top ?? res.box.y ?? 0) + Number(res.box.height ?? 0) / 2
          : 0;
    const translatedBox = res.box
      ? {
          left: Number(res.box.left ?? res.box.x ?? 0) + ox,
          top: Number(res.box.top ?? res.box.y ?? 0) + oy,
          width: Number(res.box.width ?? res.width ?? 0),
          height: Number(res.box.height ?? res.height ?? 0),
        }
      : null;
    return {
      ...res,
      x: localX + ox,
      y: localY + oy,
      localX,
      localY,
      frameId,
      frameOffset: { x: ox, y: oy },
      inIframe: true,
      ...(translatedBox ? { box: translatedBox } : {}),
    };
  }

  return res;
}
