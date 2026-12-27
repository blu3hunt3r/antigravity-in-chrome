/**
 * Extension WebMCP tool (`browser_page_tools`) — discovers and safely invokes
 * page-registered tools exposed via `document.modelContext` / `navigator.modelContext`
 * in the page's MAIN world.
 *
 * Security invariants:
 * - Enterprise feature flag kill-switch (`policy.isFeatureDisabled("webmcp")`).
 * - Tab isolation (`assertCanAccessTab`) + dual `tab.url`/`tab.pendingUrl` policy + local-network guard.
 * - Prototype-pollution name rejection (`__proto__`, `constructor`, `prototype`) & recursive null-proto arg sanitization.
 * - Bounded listing (max 64 tools, each `inputSchema` capped to 2048 bytes, `mc.getTools()` timeout-raced).
 * - Anti-TOCTOU origin verification (`expected_origin` vs live `location.origin`) INSIDE MAIN world for BOTH `list` and `call`.
 * - Accessor/getter rejection across prototype chain + verbatim `description_from_page` drift check (sliced to 2048 chars) INSIDE MAIN world before invocation.
 * - Both MAIN-world 15s timeout race AND SW-side 16s `Promise.race` timeout + 16 KB UTF-8 byte cap around `executeScript`.
 */

import { preAttachDialogMessage } from "../cdp.js";
import { utf8ByteLength } from "../protocol.js";
import { localNetworkStopError } from "./context.js";

const PROTO_POLLUTING_NAMES = new Set(["__proto__", "constructor", "prototype"]);
const SW_EXECUTE_SCRIPT_TIMEOUT_MS = 16_000;
const SW_MAX_RESULT_BYTES = 16_384;

function normalizeOriginStr(raw) {
  if (typeof raw !== "string" || !raw.trim()) return "";
  try {
    const u = new URL(raw.trim());
    if (u.protocol !== "http:" && u.protocol !== "https:") return "";
    return u.origin.toLowerCase();
  } catch {
    return "";
  }
}

function isPlainObject(val) {
  if (!val || typeof val !== "object" || Array.isArray(val)) return false;
  const proto = Object.getPrototypeOf(val);
  return proto === Object.prototype || proto === null;
}

function sanitizeArgsDeepNullProto(val, depth = 0, seen = new WeakSet()) {
  if (val === null || val === undefined) return val;
  const t = typeof val;
  if (t === "boolean" || t === "string" || t === "number") return val;
  if (t !== "object" || depth > 16) return undefined;
  if (seen.has(val)) return undefined;
  seen.add(val);
  try {
    if (Array.isArray(val)) {
      const outArr = [];
      for (let i = 0; i < val.length; i += 1) {
        const cleaned = sanitizeArgsDeepNullProto(val[i], depth + 1, seen);
        outArr.push(cleaned);
      }
      return outArr;
    }
    const outObj = Object.create(null);
    for (const k of Object.keys(val)) {
      if (PROTO_POLLUTING_NAMES.has(k)) continue;
      const cleaned = sanitizeArgsDeepNullProto(val[k], depth + 1, seen);
      if (cleaned !== undefined) {
        outObj[k] = cleaned;
      }
    }
    return outObj;
  } finally {
    seen.delete(val);
  }
}

function truncateUtf8Sw(str, maxBytes) {
  if (utf8ByteLength(str) <= maxBytes) return { text: str, truncated: false };
  let lo = 0;
  let hi = Math.min(str.length, maxBytes);
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (utf8ByteLength(str.slice(0, mid)) <= maxBytes) lo = mid;
    else hi = mid - 1;
  }
  return { text: str.slice(0, lo), truncated: true };
}

function enforceSwResultByteCap(rawVal, alreadyTruncated = false) {
  if (rawVal === undefined) return { value: null, truncated: Boolean(alreadyTruncated) };
  if (typeof rawVal === "string") {
    const cut = truncateUtf8Sw(rawVal, SW_MAX_RESULT_BYTES);
    return { value: cut.text, truncated: Boolean(alreadyTruncated || cut.truncated) };
  }
  const seen = new WeakSet();
  let jsonStr = "";
  try {
    jsonStr = JSON.stringify(rawVal, (key, v) => {
      if (PROTO_POLLUTING_NAMES.has(key)) return undefined;
      if (typeof v === "bigint") return v.toString();
      if (typeof v === "object" && v !== null) {
        if (seen.has(v)) return "[Circular]";
        seen.add(v);
      }
      return v;
    });
  } catch {
    jsonStr = String(rawVal);
  }
  if (typeof jsonStr !== "string") return { value: null, truncated: Boolean(alreadyTruncated) };
  if (utf8ByteLength(jsonStr) <= SW_MAX_RESULT_BYTES) {
    try {
      return { value: JSON.parse(jsonStr), truncated: Boolean(alreadyTruncated) };
    } catch {
      return { value: jsonStr, truncated: Boolean(alreadyTruncated) };
    }
  }
  const cut = truncateUtf8Sw(jsonStr, SW_MAX_RESULT_BYTES);
  return { value: cut.text, truncated: true };
}

function validateTabUrlsForWebMcp(tab, { policy, assertApprovedOrigin, localNetworkGateFor, tool }) {
  const committedUrl = typeof tab?.url === "string" ? tab.url.trim() : "";
  const pendingUrl = typeof tab?.pendingUrl === "string" ? tab.pendingUrl.trim() : "";
  const urlsToCheck = [];
  if (committedUrl) urlsToCheck.push(committedUrl);
  if (pendingUrl && pendingUrl !== committedUrl) urlsToCheck.push(pendingUrl);

  if (urlsToCheck.length === 0) {
    const err = new Error(`Extension security policy denied ${tool}: tab has no verified http/https URL`);
    err.errorCode = "policy_blocked";
    throw err;
  }

  for (const candidateUrl of urlsToCheck) {
    assertApprovedOrigin(candidateUrl);
    const urlCheck = policy.validateUrl(candidateUrl);
    if (!urlCheck?.allowed) {
      const err = new Error(
        `Extension security policy denied ${tool}: ${urlCheck?.reason || "URL denied"}`
      );
      err.errorCode = "policy_blocked";
      throw err;
    }
    const localGate = localNetworkGateFor(tab, candidateUrl);
    if (localGate) {
      throw localNetworkStopError(localGate.block, { phase: "before", tool });
    }
  }

  if (committedUrl && pendingUrl && committedUrl !== pendingUrl) {
    const committedOrigin = normalizeOriginStr(committedUrl);
    const pendingOrigin = normalizeOriginStr(pendingUrl);
    if (!committedOrigin || !pendingOrigin || committedOrigin !== pendingOrigin) {
      const err = new Error(
        `Extension security policy denied ${tool}: tab is mid-navigation across origins (${committedOrigin || "invalid"} -> ${pendingOrigin || "invalid"}).`
      );
      err.errorCode = "policy_blocked";
      throw err;
    }
  }

  return {
    liveTabUrl: pendingUrl || committedUrl,
    urlsToCheck,
  };
}

/**
 * Pure, self-contained MAIN-world script for `browser_page_tools(action="list")`.
 * MUST remain 100% standalone (zero references to outer module scope).
 */
export async function webmcpListToolsInPage(payload) {
  const MAX_TOOLS = 64;
  const MAX_SCHEMA_BYTES = 2048;
  const MAX_NAME_LEN = 128;
  const MAX_DESC_LEN = 2048;
  const DEFAULT_TIMEOUT_MS = 15_000;
  const origin = String(typeof window !== "undefined" && window.location ? window.location.origin || "" : "");

  const opts = payload && typeof payload === "object" ? payload : {};
  const expectedOriginRaw = typeof opts.expectedOrigin === "string" ? opts.expectedOrigin.trim() : "";
  const rawTimeout = Number(opts.timeoutMs);
  const timeoutMs =
    Number.isFinite(rawTimeout) && rawTimeout > 0
      ? Math.max(200, Math.min(Math.round(rawTimeout), DEFAULT_TIMEOUT_MS))
      : DEFAULT_TIMEOUT_MS;

  const isProtoName = (n) => n === "__proto__" || n === "constructor" || n === "prototype";
  const utf8Bytes = (s) => {
    try {
      if (typeof TextEncoder === "function") return new TextEncoder().encode(s).length;
    } catch {}
    return s.length;
  };
  const readSafeDataProp = (obj, prop) => {
    let cur = obj;
    let hops = 0;
    while (cur && (typeof cur === "object" || typeof cur === "function") && hops < 16) {
      hops += 1;
      const desc = Object.getOwnPropertyDescriptor(cur, prop);
      if (desc) {
        if (typeof desc.get === "function" || typeof desc.set === "function") {
          return { ok: false, isAccessor: true, value: undefined };
        }
        return { ok: true, isAccessor: false, value: desc.value };
      }
      cur = Object.getPrototypeOf(cur);
    }
    return { ok: true, isAccessor: false, value: undefined };
  };
  const raceWithTimeout = async (fn, ms, label) => {
    let t = null;
    try {
      const p = Promise.resolve().then(fn);
      p.catch(() => {});
      const tp = new Promise((_, reject) => {
        t = setTimeout(() => reject(new Error(`${label} timed out after ${ms}ms`)), ms);
      });
      return await Promise.race([p, tp]);
    } finally {
      if (t != null) clearTimeout(t);
    }
  };
  const cleanJson = (val, depth, seen) => {
    if (val === null || val === undefined) return null;
    const t = typeof val;
    if (t === "boolean" || t === "string") return val;
    if (t === "number") return Number.isFinite(val) ? val : null;
    if (t !== "object" || depth > 8) return undefined;
    if (seen.has(val)) return undefined;
    seen.add(val);
    try {
      if (Array.isArray(val)) {
        const arr = [];
        const lim = Math.min(val.length, 64);
        for (let i = 0; i < lim; i += 1) {
          const item = cleanJson(val[i], depth + 1, seen);
          if (item !== undefined) arr.push(item);
        }
        return arr;
      }
      const out = {};
      const keys = Object.keys(val);
      const lim = Math.min(keys.length, 64);
      for (let i = 0; i < lim; i += 1) {
        const k = keys[i];
        if (isProtoName(k)) continue;
        const v = cleanJson(val[k], depth + 1, seen);
        if (v !== undefined) out[k] = v;
      }
      return out;
    } finally {
      seen.delete(val);
    }
  };
  const stripSchemaVerbose = (val, depth) => {
    if (!val || typeof val !== "object" || depth > 8) return val;
    if (Array.isArray(val)) return val.map((x) => stripSchemaVerbose(x, depth + 1));
    const out = {};
    for (const k of Object.keys(val)) {
      if (isProtoName(k)) continue;
      if (k === "description" || k === "examples" || k === "$comment" || k === "$defs" || k === "definitions") {
        continue;
      }
      out[k] = stripSchemaVerbose(val[k], depth + 1);
    }
    return out;
  };
  const boundSchema = (rawSchema) => {
    if (!rawSchema || typeof rawSchema !== "object") return undefined;
    const cleaned = cleanJson(rawSchema, 0, new WeakSet());
    if (!cleaned || typeof cleaned !== "object") return undefined;
    let jsonStr = "";
    try {
      jsonStr = JSON.stringify(cleaned);
    } catch {
      return { type: "object", _truncated: true };
    }
    const origBytes = utf8Bytes(jsonStr);
    if (origBytes <= MAX_SCHEMA_BYTES) return cleaned;
    const compact = stripSchemaVerbose(cleaned, 0);
    try {
      const compactStr = JSON.stringify(compact);
      if (utf8Bytes(compactStr) <= MAX_SCHEMA_BYTES) return compact;
    } catch {}
    return { type: "object", _truncated: true, _original_bytes: origBytes };
  };

  // Anti-TOCTOU live origin check inside MAIN world on list too
  if (expectedOriginRaw) {
    let normExpected = expectedOriginRaw.toLowerCase();
    try {
      normExpected = new URL(expectedOriginRaw).origin.toLowerCase();
    } catch {}
    const normLive = origin.toLowerCase();
    if (!normLive || normLive === "null" || normLive !== normExpected) {
      return {
        ok: false,
        action: "list",
        origin,
        origin_mismatch: true,
        error: `WebMCP origin mismatch inside page: expected ${normExpected}, live page is ${normLive || "unknown"}.`,
      };
    }
  }

  try {
    const docAny = /** @type {any} */ (typeof document !== "undefined" ? document : null);
    const navAny = /** @type {any} */ (typeof navigator !== "undefined" ? navigator : null);
    const mc = (docAny && docAny.modelContext) || (navAny && navAny.modelContext) || null;
    if (!mc || typeof mc !== "object") {
      return {
        ok: true,
        action: "list",
        origin,
        tools: [],
        available: false,
        total_tools: 0,
        tools_truncated: false,
      };
    }

    let rawList = null;
    if (typeof mc.getTools === "function") {
      rawList = await raceWithTimeout(() => mc.getTools(), timeoutMs, "WebMCP getTools()");
    } else if (Array.isArray(mc.tools)) {
      rawList = mc.tools;
    } else if (mc.tools && typeof mc.tools[Symbol.iterator] === "function") {
      rawList = Array.from(mc.tools);
    }
    if (!rawList) {
      return {
        ok: true,
        action: "list",
        origin,
        tools: [],
        available: false,
        total_tools: 0,
        tools_truncated: false,
      };
    }

    let rawEntries = [];
    if (Array.isArray(rawList)) {
      rawEntries = rawList;
    } else if (rawList instanceof Map) {
      rawEntries = Array.from(rawList.values());
    } else if (typeof rawList[Symbol.iterator] === "function") {
      rawEntries = Array.from(rawList);
    } else if (typeof rawList === "object") {
      rawEntries = Object.keys(rawList)
        .filter((k) => !isProtoName(k))
        .map((k) => rawList[k]);
    }

    const seenNames = new Set();
    const valid = [];
    for (const item of rawEntries) {
      if (!item || typeof item !== "object") continue;
      const nameRead = readSafeDataProp(item, "name");
      if (!nameRead.ok) continue;
      const rawName = typeof nameRead.value === "string" ? nameRead.value.trim() : "";
      if (!rawName || rawName.length > MAX_NAME_LEN) continue;
      if (isProtoName(rawName)) continue;
      if (/[\x00-\x1f\x7f]/.test(rawName)) continue;
      if (seenNames.has(rawName)) continue;
      const descRead = readSafeDataProp(item, "description");
      if (!descRead.ok) continue;
      seenNames.add(rawName);
      valid.push({ rawName, rawDesc: descRead.value, item });
    }

    const totalTools = valid.length;
    const toolsTruncated = totalTools > MAX_TOOLS;
    const capped = valid.slice(0, MAX_TOOLS).map(({ rawName, rawDesc, item }) => {
      const desc = String(rawDesc ?? "").slice(0, MAX_DESC_LEN);
      const rawSchema = item.inputSchema ?? item.parameters ?? item.schema;
      const inputSchema = boundSchema(rawSchema);
      const entry = {
        name: rawName,
        description: desc,
      };
      if (inputSchema !== undefined) {
        entry.inputSchema = inputSchema;
      }
      for (const hintKey of ["readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"]) {
        if (typeof item[hintKey] === "boolean") {
          entry[hintKey] = item[hintKey];
        }
      }
      return entry;
    });

    return {
      ok: true,
      action: "list",
      origin,
      available: true,
      tools: capped,
      total_tools: totalTools,
      tools_truncated: toolsTruncated,
    };
  } catch (err) {
    return {
      ok: false,
      action: "list",
      origin,
      error: `Failed to inspect page WebMCP tools: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

/**
 * Pure, self-contained MAIN-world script for `browser_page_tools(action="call")`.
 * MUST remain 100% standalone (zero references to outer module scope).
 */
export async function webmcpCallToolInPage(payload) {
  const MAX_RESULT_BYTES = 16_384;
  const MAX_DESC_LEN = 2048;
  const DEFAULT_TIMEOUT_MS = 15_000;
  const origin = String(typeof window !== "undefined" && window.location ? window.location.origin || "" : "");

  const isProtoName = (n) => n === "__proto__" || n === "constructor" || n === "prototype";
  const utf8Bytes = (s) => {
    try {
      if (typeof TextEncoder === "function") return new TextEncoder().encode(s).length;
    } catch {}
    return s.length;
  };
  const readSafeDataProp = (obj, prop) => {
    let cur = obj;
    let hops = 0;
    while (cur && (typeof cur === "object" || typeof cur === "function") && hops < 16) {
      hops += 1;
      const desc = Object.getOwnPropertyDescriptor(cur, prop);
      if (desc) {
        if (typeof desc.get === "function" || typeof desc.set === "function") {
          return { ok: false, isAccessor: true, value: undefined };
        }
        return { ok: true, isAccessor: false, value: desc.value };
      }
      cur = Object.getPrototypeOf(cur);
    }
    return { ok: true, isAccessor: false, value: undefined };
  };
  const sanitizeDeepNullProto = (val, depth, seen) => {
    if (val === null || val === undefined) return val;
    const t = typeof val;
    if (t === "boolean" || t === "string" || t === "number") return val;
    if (t !== "object" || depth > 16) return undefined;
    if (seen.has(val)) return undefined;
    seen.add(val);
    try {
      if (Array.isArray(val)) {
        const arr = [];
        for (let i = 0; i < val.length; i += 1) {
          arr.push(sanitizeDeepNullProto(val[i], depth + 1, seen));
        }
        return arr;
      }
      const out = Object.create(null);
      const keys = Object.keys(val);
      for (let i = 0; i < keys.length; i += 1) {
        const k = keys[i];
        if (isProtoName(k)) continue;
        const v = sanitizeDeepNullProto(val[k], depth + 1, seen);
        if (v !== undefined) out[k] = v;
      }
      return out;
    } finally {
      seen.delete(val);
    }
  };
  const raceWithTimeout = async (fn, ms, label) => {
    let t = null;
    try {
      const p = Promise.resolve().then(fn);
      p.catch(() => {});
      const tp = new Promise((_, reject) => {
        t = setTimeout(() => reject(new Error(`${label} timed out after ${ms}ms`)), ms);
      });
      return await Promise.race([p, tp]);
    } finally {
      if (t != null) clearTimeout(t);
    }
  };
  const truncateUtf8 = (s, maxBytes) => {
    if (utf8Bytes(s) <= maxBytes) return { text: s, truncated: false };
    let lo = 0;
    let hi = Math.min(s.length, maxBytes);
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      if (utf8Bytes(s.slice(0, mid)) <= maxBytes) lo = mid;
      else hi = mid - 1;
    }
    return { text: s.slice(0, lo), truncated: true };
  };
  const safeSerializeResult = (val) => {
    if (val === undefined) return { value: null, truncated: false };
    if (typeof val === "string") {
      const cut = truncateUtf8(val, MAX_RESULT_BYTES);
      return { value: cut.text, truncated: cut.truncated };
    }
    const seen = new WeakSet();
    let jsonStr = "";
    try {
      jsonStr = JSON.stringify(val, (key, v) => {
        if (isProtoName(key)) return undefined;
        if (typeof v === "bigint") return v.toString();
        if (typeof v === "object" && v !== null) {
          if (seen.has(v)) return "[Circular]";
          seen.add(v);
        }
        return v;
      });
    } catch {
      jsonStr = String(val);
    }
    if (typeof jsonStr !== "string") return { value: null, truncated: false };
    if (utf8Bytes(jsonStr) <= MAX_RESULT_BYTES) {
      try {
        return { value: JSON.parse(jsonStr), truncated: false };
      } catch {
        return { value: jsonStr, truncated: false };
      }
    }
    const cut = truncateUtf8(jsonStr, MAX_RESULT_BYTES);
    return { value: cut.text, truncated: true };
  };

  const opts = payload && typeof payload === "object" ? payload : {};
  const toolName = typeof opts.toolName === "string" ? opts.toolName.trim() : "";
  const descriptionFromPage = typeof opts.descriptionFromPage === "string" ? opts.descriptionFromPage : "";
  const expectedOriginRaw = typeof opts.expectedOrigin === "string" ? opts.expectedOrigin.trim() : "";
  const rawTimeout = Number(opts.timeoutMs);
  const timeoutMs =
    Number.isFinite(rawTimeout) && rawTimeout > 0
      ? Math.max(200, Math.min(Math.round(rawTimeout), DEFAULT_TIMEOUT_MS))
      : DEFAULT_TIMEOUT_MS;
  const deadline = Date.now() + timeoutMs;

  if (!toolName || isProtoName(toolName)) {
    return {
      ok: false,
      action: "call",
      origin,
      tool_name: toolName,
      error: "Invalid or prototype-polluting WebMCP tool_name.",
    };
  }
  if (!descriptionFromPage.trim()) {
    return {
      ok: false,
      action: "call",
      origin,
      tool_name: toolName,
      error: "description_from_page is required for WebMCP tool invocation.",
    };
  }

  // Anti-TOCTOU live origin verification inside MAIN world immediately before tool lookup/call
  if (expectedOriginRaw) {
    let normExpected = expectedOriginRaw.toLowerCase();
    try {
      normExpected = new URL(expectedOriginRaw).origin.toLowerCase();
    } catch {}
    const normLive = origin.toLowerCase();
    if (!normLive || normLive === "null" || normLive !== normExpected) {
      return {
        ok: false,
        action: "call",
        origin,
        tool_name: toolName,
        origin_mismatch: true,
        error: `WebMCP origin mismatch inside page: expected ${normExpected}, live page is ${normLive || "unknown"}.`,
      };
    }
  }

  const docAny = /** @type {any} */ (typeof document !== "undefined" ? document : null);
  const navAny = /** @type {any} */ (typeof navigator !== "undefined" ? navigator : null);
  const mc = (docAny && docAny.modelContext) || (navAny && navAny.modelContext) || null;
  if (!mc || typeof mc !== "object") {
    return {
      ok: false,
      action: "call",
      origin,
      tool_name: toolName,
      available: false,
      error: "Page does not expose document.modelContext or navigator.modelContext.",
    };
  }

  let rawList = null;
  try {
    if (typeof mc.getTools === "function") {
      const rem = Math.max(50, deadline - Date.now());
      rawList = await raceWithTimeout(() => mc.getTools(), rem, "WebMCP getTools()");
    } else if (Array.isArray(mc.tools)) {
      rawList = mc.tools;
    } else if (mc.tools && typeof mc.tools[Symbol.iterator] === "function") {
      rawList = Array.from(mc.tools);
    }
  } catch (err) {
    return {
      ok: false,
      action: "call",
      origin,
      tool_name: toolName,
      error: `Failed to read live WebMCP tool registry: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  let rawEntries = [];
  if (Array.isArray(rawList)) {
    rawEntries = rawList;
  } else if (rawList instanceof Map) {
    rawEntries = Array.from(rawList.values());
  } else if (rawList && typeof rawList[Symbol.iterator] === "function") {
    rawEntries = Array.from(rawList);
  } else if (rawList && typeof rawList === "object") {
    rawEntries = Object.keys(rawList)
      .filter((k) => !isProtoName(k))
      .map((k) => rawList[k]);
  }

  // Exact match lookup (never bracket lookup on user object; reject getter name)
  let liveTool = null;
  for (const candidate of rawEntries) {
    if (!candidate || typeof candidate !== "object") continue;
    const nameRead = readSafeDataProp(candidate, "name");
    if (!nameRead.ok) continue;
    const candName = typeof nameRead.value === "string" ? nameRead.value.trim() : "";
    if (!candName || isProtoName(candName)) continue;
    if (candName === toolName) {
      liveTool = candidate;
      break;
    }
  }

  if (!liveTool) {
    return {
      ok: false,
      action: "call",
      origin,
      tool_name: toolName,
      error: `WebMCP tool "${toolName}" is not registered on this page.`,
    };
  }

  // Reject getter/accessor descriptors on `description` (including prototype chain)
  // to prevent TOCTOU side effects, and slice to MAX_DESC_LEN (2048) to match list().
  const descRead = readSafeDataProp(liveTool, "description");
  if (!descRead.ok) {
    return {
      ok: false,
      action: "call",
      origin,
      tool_name: toolName,
      description_drift: true,
      accessor_rejected: true,
      error: `WebMCP tool "${toolName}" defines a getter/accessor for "description"; refusing invocation to prevent TOCTOU side effects.`,
    };
  }
  const liveDesc = String(descRead.value ?? "").slice(0, MAX_DESC_LEN);
  if (liveDesc !== String(descriptionFromPage)) {
    return {
      ok: false,
      action: "call",
      origin,
      tool_name: toolName,
      description_drift: true,
      error: `WebMCP tool description drift detected for "${toolName}": live page description no longer matches description_from_page. Re-run browser_page_tools(action="list") and re-confirm.`,
    };
  }

  const handler =
    typeof liveTool.execute === "function"
      ? (a) => liveTool.execute(a)
      : typeof liveTool.handler === "function"
        ? (a) => liveTool.handler(a)
        : typeof liveTool.run === "function"
          ? (a) => liveTool.run(a)
          : typeof mc.callTool === "function"
            ? (a) => mc.callTool(toolName, a)
            : null;

  if (!handler) {
    return {
      ok: false,
      action: "call",
      origin,
      tool_name: toolName,
      error: `WebMCP tool "${toolName}" has no callable execute/handler/run method.`,
    };
  }

  const safeArgs =
    opts.argsObj && typeof opts.argsObj === "object" && !Array.isArray(opts.argsObj)
      ? sanitizeDeepNullProto(opts.argsObj, 0, new WeakSet())
      : Object.create(null);

  try {
    const remainingMs = Math.max(50, deadline - Date.now());
    const rawResult = await raceWithTimeout(
      () => handler(safeArgs),
      remainingMs,
      `WebMCP tool "${toolName}"`
    );
    const serialized = safeSerializeResult(rawResult);
    return {
      ok: true,
      action: "call",
      origin,
      tool_name: toolName,
      result: serialized.value,
      ...(serialized.truncated ? { truncated: true } : {}),
    };
  } catch (err) {
    return {
      ok: false,
      action: "call",
      origin,
      tool_name: toolName,
      error: `WebMCP tool "${toolName}" execution failed: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

export const WEBMCP_TOOLS = [
  {
    name: "browser_page_tools",
    tabBound: false,
    readOnly: false,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: false,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: () => false,
    async execute(runCtx) {
      const {
        policy,
        cdp,
        tool,
        args,
        approvedByUser,
        callMode,
        assertApprovedOrigin,
        resolveScopedTab,
        localNetworkGateFor,
      } = runCtx;

      // 1. Enterprise kill-switch check first
      if (typeof policy?.isFeatureDisabled === "function" && policy.isFeatureDisabled("webmcp")) {
        const err = new Error("Enterprise security policy has disabled WebMCP (browser_page_tools).");
        err.errorCode = "policy_blocked";
        throw err;
      }

      const action = String(args.action || "").trim().toLowerCase();
      if (action !== "list" && action !== "call") {
        const msg = "Validation error: browser_page_tools requires action='list' or action='call'.";
        return {
          ok: false,
          error: msg,
          result: { ok: false, error: msg },
          currentUrl: "",
        };
      }

      // 2. Validate call arguments before touching tab
      let toolName = "";
      let descriptionFromPage = "";
      let callArgs = Object.create(null);
      if (action === "call") {
        toolName = typeof args.tool_name === "string" ? args.tool_name.trim() : "";
        if (!toolName || PROTO_POLLUTING_NAMES.has(toolName)) {
          const msg = "Validation error: browser_page_tools(action='call') requires a valid non-empty 'tool_name'.";
          return {
            ok: false,
            error: msg,
            result: { ok: false, action: "call", error: msg },
            currentUrl: "",
          };
        }
        descriptionFromPage = typeof args.description_from_page === "string" ? args.description_from_page : "";
        if (!descriptionFromPage.trim()) {
          const msg =
            "Validation error: browser_page_tools(action='call') requires a non-empty 'description_from_page' for drift verification.";
          return {
            ok: false,
            error: msg,
            result: { ok: false, action: "call", tool_name: toolName, error: msg },
            currentUrl: "",
          };
        }
        if (args.arguments !== undefined && args.arguments !== null) {
          if (!isPlainObject(args.arguments)) {
            const msg = "Validation error: browser_page_tools(action='call') 'arguments' must be a plain JSON object.";
            return {
              ok: false,
              error: msg,
              result: { ok: false, action: "call", tool_name: toolName, error: msg },
              currentUrl: "",
            };
          }
          callArgs = sanitizeArgsDeepNullProto(args.arguments);
        }
      }

      // 3. Resolve tab & enforce tab isolation + dual tab.url/tab.pendingUrl policy + local-network guard
      const tab = await resolveScopedTab(args.tab_id);
      const { liveTabUrl, urlsToCheck } = validateTabUrlsForWebMcp(tab, {
        policy,
        assertApprovedOrigin,
        localNetworkGateFor,
        tool,
      });

      // Defense-in-depth SW-side origin check when expected_origin is supplied
      const expectedOriginRaw = typeof args.expected_origin === "string" ? args.expected_origin.trim() : "";
      if (expectedOriginRaw) {
        const expNorm = normalizeOriginStr(expectedOriginRaw);
        const liveNorm = normalizeOriginStr(liveTabUrl);
        if (!expNorm || !liveNorm || expNorm !== liveNorm) {
          const msg = `Blocked WebMCP ${action}: expected_origin (${expectedOriginRaw}) does not match live tab origin (${liveNorm || "unknown"}).`;
          return {
            ok: false,
            error: msg,
            result: { ok: false, action, origin_mismatch: true, error: msg },
            currentUrl: liveTabUrl,
          };
        }
      }

      // Sensitive-domain confirmation gate for mutating action="call"
      if (
        action === "call" &&
        !approvedByUser &&
        callMode !== "unattended" &&
        urlsToCheck.some((u) => policy.isSensitiveUrl(u))
      ) {
        return {
          needsApproval: true,
          resolvedLabel: `${toolName} on ${liveTabUrl}`,
          error: `WebMCP tool call "${toolName}" on sensitive domain requires user approval`,
          currentUrl: liveTabUrl,
        };
      }

      // Fail fast if a modal JS dialog blocks the renderer
      const pendingDlg = cdp?.getPendingDialog?.(tab.id);
      if (pendingDlg) {
        throw new Error(
          pendingDlg.openedBeforeDebugger
            ? preAttachDialogMessage(tab.id)
            : `Tab ${tab.id} has an open JavaScript ${pendingDlg.type || "modal"} dialog. Call browser_handle_dialog first.`
        );
      }

      if (typeof chrome === "undefined" || typeof chrome.scripting?.executeScript !== "function") {
        const msg = "chrome.scripting.executeScript is unavailable in this runtime.";
        return {
          ok: false,
          error: msg,
          result: { ok: false, action, error: msg },
          currentUrl: liveTabUrl,
        };
      }

      const rawTimeout = Number(args.timeout_ms);
      const clampedTimeoutMs =
        typeof args.timeout_ms !== "boolean" && Number.isFinite(rawTimeout) && rawTimeout > 0
          ? Math.max(200, Math.min(Math.round(rawTimeout), 15_000))
          : 15_000;
      const resolvedExpectedOrigin = expectedOriginRaw || normalizeOriginStr(liveTabUrl);

      const execParams =
        action === "list"
          ? {
              target: { tabId: tab.id, frameIds: [0] },
              world: "MAIN",
              func: webmcpListToolsInPage,
              args: [
                {
                  expectedOrigin: resolvedExpectedOrigin,
                  timeoutMs: clampedTimeoutMs,
                },
              ],
            }
          : {
              target: { tabId: tab.id, frameIds: [0] },
              world: "MAIN",
              func: webmcpCallToolInPage,
              args: [
                {
                  toolName,
                  argsObj: callArgs,
                  descriptionFromPage,
                  expectedOrigin: resolvedExpectedOrigin,
                  timeoutMs: clampedTimeoutMs,
                },
              ],
            };

      // Enforce SW-side Promise.race timeout (up to 16s) around executeScript so a compromised
      // MAIN-world setTimeout cannot hang the Service Worker indefinitely.
      const swTimeoutMs = Math.min(SW_EXECUTE_SCRIPT_TIMEOUT_MS, clampedTimeoutMs + 1_000);
      let swTimer = null;
      let injected;
      try {
        const execPromise = Promise.resolve().then(() => chrome.scripting.executeScript(execParams));
        execPromise.catch(() => {});
        const timeoutPromise = new Promise((_, reject) => {
          swTimer = setTimeout(() => {
            reject(new Error(`WebMCP ${action} script timed out in Service Worker after ${swTimeoutMs}ms`));
          }, swTimeoutMs);
          swTimer?.unref?.();
        });
        injected = await Promise.race([execPromise, timeoutPromise]);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return {
          ok: false,
          error: msg,
          result: { ok: false, action, timed_out: /timed out/i.test(msg), error: msg, tab_id: tab.id },
          currentUrl: liveTabUrl,
        };
      } finally {
        if (swTimer != null) clearTimeout(swTimer);
      }

      const out = injected?.[0]?.result;
      if (!out || typeof out !== "object") {
        const msg = `WebMCP ${action} script returned an empty result.`;
        return {
          ok: false,
          error: msg,
          result: { ok: false, action, error: msg },
          currentUrl: liveTabUrl,
        };
      }

      if (out.ok === false) {
        return {
          ok: false,
          error: out.error || `WebMCP ${action} failed`,
          result: { ...out, tab_id: tab.id },
          currentUrl: liveTabUrl,
        };
      }

      // SW-side 16 KB UTF-8 byte cap enforcement (never rely solely on MAIN-world TextEncoder/JSON)
      if (action === "call") {
        const capped = enforceSwResultByteCap(out.result, Boolean(out.truncated));
        return {
          result: {
            ...out,
            result: capped.value,
            ...(capped.truncated ? { truncated: true } : {}),
            tab_id: tab.id,
          },
          currentUrl: liveTabUrl,
        };
      }

      // Defense-in-depth SW-side byte cap for list response too
      if (action === "list" && Array.isArray(out.tools)) {
        const cappedTools = out.tools.slice(0, 64).map((t) => {
          if (!t || typeof t !== "object") return null;
          const name = typeof t.name === "string" ? t.name.trim() : "";
          if (!name || PROTO_POLLUTING_NAMES.has(name)) return null;
          const entry = {
            name: name.slice(0, 128),
            description: String(t.description ?? "").slice(0, 2048),
          };
          if (t.inputSchema !== undefined) {
            try {
              const sJson = JSON.stringify(t.inputSchema);
              entry.inputSchema =
                utf8ByteLength(sJson) <= 2048
                  ? JSON.parse(sJson)
                  : { type: "object", _truncated: true, _original_bytes: utf8ByteLength(sJson) };
            } catch {
              entry.inputSchema = { type: "object", _truncated: true };
            }
          }
          for (const hintKey of ["readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"]) {
            if (typeof t[hintKey] === "boolean") entry[hintKey] = t[hintKey];
          }
          return entry;
        }).filter(Boolean);
        return {
          result: { ...out, tools: cappedTools, tab_id: tab.id },
          currentUrl: liveTabUrl,
        };
      }

      return {
        result: { ...out, tab_id: tab.id },
        currentUrl: liveTabUrl,
      };
    },
  },
];
