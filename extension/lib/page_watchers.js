/**
 * Service Worker Proactive Event-Driven Page Watcher Manager.
 *
 * - Persists `pageWatchers: PageWatcherRule[]` (max 30 rules) exclusively in unified `agyDb`
 *   via `secureStore` (never extension local storage).
 * - Syncs matching DOM watchers lazily onto tabs via `dist/content_runtime.js` (100% debugger-free).
 * - Evaluates `url_change` on tab navigation and `network_match` on network responses immediately
 *   with zero Chrome Alarm polling.
 * - Enforces defense-in-depth URL policy (`policy.validateUrl`), authoritative SW-side cooldown
 *   and sliding 1-hour rate cap, `state.hubStopped` kill switch, secret redaction, and
 *   `<untrusted_watcher_match>` prompt-injection data delimiters.
 */

import { invokeContentRpc as defaultInvokeContentRpc } from "./content_rpc.js";
import { BLOCKED_SCHEMES, ExtensionPolicy, parseUrlParts, wildcardMatch } from "./policy.js";
import { secureStore } from "./secure_store.js";
import {
  broadcastToSidepanels as defaultBroadcastToSidepanels,
  notifyUser as defaultNotifyUser,
} from "./sw_state.js";
import { sanitizeRecordedUrl } from "./workflow_recorder.js";

export const MAX_PAGE_WATCHERS = 30;
export const MAX_WATCHERS_PER_TAB = 12;
export const MIN_COOLDOWN_MS = 5_000;
export const MAX_COOLDOWN_MS = 86_400_000;
export const DEFAULT_COOLDOWN_MS = 30_000;
export const MIN_FIRES_PER_HOUR = 1;
export const MAX_FIRES_PER_HOUR = 30;
export const DEFAULT_FIRES_PER_HOUR = 12;
export const MAX_SELECTOR_LEN = 200;
export const MAX_TEXT_CONTAINS_LEN = 160;
export const MAX_PROMPT_LEN = 1_000;
export const MAX_NAME_LEN = 80;
export const MAX_URL_PATTERN_LEN = 300;
export const MAX_MATCH_TEXT_LEN = 300;

const ONE_HOUR_MS = 3_600_000;
const MAX_WILDCARDS_IN_PATH = 8;

export const VALID_WATCHER_KINDS = new Set([
  "dom_appear",
  "dom_text",
  "dom_disappear",
  "url_change",
  "network_match",
]);

export const DOM_WATCHER_KINDS = new Set([
  "dom_appear",
  "dom_text",
  "dom_disappear",
]);

export const VALID_WATCHER_ACTIONS = new Set(["notify", "run_prompt"]);

const FALLBACK_POLICY = new ExtensionPolicy();

const BLOCKED_PATTERN_SCHEME_RE = /^\s*([a-z][a-z0-9+.-]*:)/i;

function clampInt(raw, fallback, min, max) {
  if (raw === undefined || raw === null || raw === "") return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.floor(n)));
}

function stripControlChars(raw, maxLen) {
  return String(raw ?? "")
    .replace(/[\x00-\x1f\x7f]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, maxLen);
}

function hasOverlappingAlternation(groupBody) {
  // Strip leading non-capturing / named-group / lookaround prefix if present
  let body = groupBody;
  if (body.startsWith("?:") || body.startsWith("?=") || body.startsWith("?!")) {
    body = body.slice(2);
  } else if (body.startsWith("?<=") || body.startsWith("?<!")) {
    body = body.slice(3);
  } else if (body.startsWith("?<")) {
    const endName = body.indexOf(">");
    if (endName !== -1) body = body.slice(endName + 1);
  }
  // Split top-level `|` branches (ignoring escaped \|, char classes [...], and nested groups (...))
  const branches = [];
  let cur = "";
  let depth = 0;
  let inClass = false;
  for (let i = 0; i < body.length; i += 1) {
    const ch = body[i];
    if (ch === "\\" && i + 1 < body.length) {
      cur += ch + body[i + 1];
      i += 1;
      continue;
    }
    if (inClass) {
      cur += ch;
      if (ch === "]") inClass = false;
      continue;
    }
    if (ch === "[") {
      inClass = true;
      cur += ch;
      continue;
    }
    if (ch === "(") {
      depth += 1;
      cur += ch;
      continue;
    }
    if (ch === ")") {
      depth = Math.max(0, depth - 1);
      cur += ch;
      continue;
    }
    if (ch === "|" && depth === 0) {
      branches.push(cur);
      cur = "";
      continue;
    }
    cur += ch;
  }
  branches.push(cur);
  if (branches.length < 2) return false;

  // Reject any quantified alternation with empty branches, wildcard/class/group starters,
  // or branches sharing a case-insensitive leading literal (e.g. `(a|aa)+`, `(ab|a)+`, `(a|.)+`).
  const firstChars = new Set();
  for (const rawBranch of branches) {
    const b = rawBranch;
    if (!b) return true;
    // Any branch containing nested alternation, wildcards, char classes, or shorthand classes can overlap
    if (/(^|[^\\])[.[(\\]/.test(b)) {
      // Allow simple escaped literal like `\$` or `\.` only when it's a literal non-class escape
      const isSimpleEscapedLiteral =
        b[0] === "\\" &&
        b.length >= 2 &&
        !/[dDsSwWbBpPk0-9]/.test(b[1]);
      if (!isSimpleEscapedLiteral) return true;
      const lit = b[1].toLowerCase();
      if (firstChars.has(lit)) return true;
      firstChars.add(lit);
      continue;
    }
    const lit = b[0].toLowerCase();
    if (firstChars.has(lit)) return true;
    firstChars.add(lit);
  }
  return false;
}

/**
 * ReDoS-safe regex validator: caps length to 160 chars, rejects nested quantifiers,
 * overlapping quantified alternations (e.g. `(a|aa)+$`), and backreferences, and verifies
 * compilation inside `try/catch`.
 */
export function isSafeRegexPattern(pattern) {
  if (typeof pattern !== "string" || !pattern || pattern.length > MAX_TEXT_CONTAINS_LEN) {
    return false;
  }
  if (/\\[1-9]/.test(pattern)) return false;
  if (/([+*?])\1/.test(pattern)) return false;
  if (/(?:\+|\*|\{\d+,?\d*\})\s*(?:\+|\*|\{\d+,?\d*\})/.test(pattern)) return false;

  const groupStack = [];
  let inCharClass = false;
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i];
    if (ch === "\\") {
      i += 1;
      continue;
    }
    if (inCharClass) {
      if (ch === "]") inCharClass = false;
      continue;
    }
    if (ch === "[") {
      inCharClass = true;
      continue;
    }
    if (ch === "(") {
      groupStack.push({ start: i + 1, hasQuantifier: false, hasAlternation: false });
      continue;
    }
    if (ch === ")") {
      const top = groupStack.pop();
      const innerQuant = Boolean(top?.hasQuantifier);
      const innerAlt = Boolean(top?.hasAlternation);
      const next = pattern[i + 1] || "";
      const groupQuantified = next === "+" || next === "*" || next === "{";
      if (innerQuant && groupQuantified) return false;
      if (innerAlt && groupQuantified && top) {
        const groupBody = pattern.slice(top.start, i);
        if (hasOverlappingAlternation(groupBody)) return false;
      }
      if (groupStack.length > 0) {
        const parent = groupStack[groupStack.length - 1];
        if (innerQuant || groupQuantified) parent.hasQuantifier = true;
        if (innerAlt) parent.hasAlternation = true;
      }
      continue;
    }
    if (ch === "|") {
      if (groupStack.length > 0) {
        groupStack[groupStack.length - 1].hasAlternation = true;
      }
      continue;
    }
    if (ch === "+" || ch === "*" || ch === "{") {
      if (groupStack.length > 0) {
        groupStack[groupStack.length - 1].hasQuantifier = true;
      }
      continue;
    }
    // Treat optional `?` as a quantifier inside groups unless it's a group-prefix `(?` or lazy modifier after `+`/`*`/`}`/`?`
    if (ch === "?") {
      const prev = i > 0 ? pattern[i - 1] : "";
      const isGroupPrefix = prev === "(";
      const isLazyMod = prev === "+" || prev === "*" || prev === "}" || prev === "?";
      if (!isGroupPrefix && !isLazyMod && groupStack.length > 0) {
        groupStack[groupStack.length - 1].hasQuantifier = true;
      }
    }
  }

  try {
    new RegExp(pattern, "i");
    return true;
  } catch {
    return false;
  }
}

function matchesTextPattern(haystack, pattern, isRegex = false) {
  if (!pattern) return true;
  const text = String(haystack || "").slice(0, 2000);
  if (!text) return false;
  if (isRegex) {
    if (!isSafeRegexPattern(pattern)) return false;
    try {
      return new RegExp(pattern, "i").test(text);
    } catch {
      return false;
    }
  }
  return text.toLowerCase().includes(String(pattern).toLowerCase());
}

function looksLikeBlockedPatternScheme(urlPattern) {
  const m = BLOCKED_PATTERN_SCHEME_RE.exec(urlPattern);
  if (!m) return false;
  const scheme = m[1].toLowerCase();
  if (scheme === "http:" || scheme === "https:") return false;
  if (BLOCKED_SCHEMES.has(scheme)) return true;
  // Allow host:port (digits after colon, e.g. localhost:3000 or example.com:8443)
  if (/^[a-z0-9.-]+:\d+(?:\/|$)/i.test(urlPattern)) return false;
  return true;
}

/**
 * Validate, normalize, and strictly bound a PageWatcherRule.
 * Returns `null` for malformed, disallowed, or ReDoS-unsafe rules.
 */
export function sanitizeWatcherRule(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;

  const kind = typeof raw.kind === "string" ? raw.kind.trim().toLowerCase() : "";
  if (!VALID_WATCHER_KINDS.has(kind)) return null;

  const action = typeof raw.action === "string" ? raw.action.trim().toLowerCase() : "";
  if (!VALID_WATCHER_ACTIONS.has(action)) return null;

  const urlPattern = stripControlChars(raw.urlPattern, MAX_URL_PATTERN_LEN);
  if (!urlPattern || looksLikeBlockedPatternScheme(urlPattern)) return null;

  const rawId = typeof raw.id === "string" ? raw.id.trim().replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 64) : "";
  const id = rawId || `watch_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
  const name = stripControlChars(raw.name, MAX_NAME_LEN) || id;

  const selector = stripControlChars(raw.selector, MAX_SELECTOR_LEN);
  if ((kind === "dom_appear" || kind === "dom_disappear") && !selector) {
    return null;
  }

  const regex = Boolean(raw.regex);
  const rawTextContains =
    typeof raw.textContains === "string" ? raw.textContains.replace(/[\x00-\x1f\x7f]+/g, " ") : "";
  if (regex && rawTextContains) {
    if (!isSafeRegexPattern(rawTextContains)) return null;
  }
  const textContains = rawTextContains.slice(0, MAX_TEXT_CONTAINS_LEN);

  const networkUrlContains = stripControlChars(raw.networkUrlContains, MAX_SELECTOR_LEN);
  if (regex && networkUrlContains && !isSafeRegexPattern(networkUrlContains)) {
    return null;
  }

  let networkStatus;
  if (raw.networkStatus !== undefined && raw.networkStatus !== null && raw.networkStatus !== "") {
    const code = Number(raw.networkStatus);
    if (!Number.isInteger(code) || code < 100 || code > 599) return null;
    networkStatus = code;
  }

  const networkMethod =
    typeof raw.networkMethod === "string" && raw.networkMethod.trim()
      ? raw.networkMethod.trim().toUpperCase().replace(/[^A-Z]/g, "").slice(0, 12)
      : undefined;

  const rawPrompt = typeof raw.prompt === "string" ? raw.prompt.replace(/\x00/g, "").trim() : "";
  const prompt = rawPrompt.slice(0, MAX_PROMPT_LEN);
  if (action === "run_prompt" && !prompt) {
    return null;
  }

  const cooldownMs = clampInt(raw.cooldownMs, DEFAULT_COOLDOWN_MS, MIN_COOLDOWN_MS, MAX_COOLDOWN_MS);
  const maxFiresPerHour = clampInt(
    raw.maxFiresPerHour,
    DEFAULT_FIRES_PER_HOUR,
    MIN_FIRES_PER_HOUR,
    MAX_FIRES_PER_HOUR
  );
  const enabled = raw.enabled !== undefined ? Boolean(raw.enabled) : true;
  const lastTriggeredAt =
    Number.isFinite(Number(raw.lastTriggeredAt)) && Number(raw.lastTriggeredAt) >= 0
      ? Math.floor(Number(raw.lastTriggeredAt))
      : 0;
  const fireCount =
    Number.isFinite(Number(raw.fireCount)) && Number(raw.fireCount) >= 0
      ? Math.floor(Number(raw.fireCount))
      : 0;

  const out = {
    id,
    name,
    urlPattern,
    kind,
    action,
    cooldownMs,
    maxFiresPerHour,
    enabled,
    lastTriggeredAt,
    fireCount,
  };
  if (selector) out.selector = selector;
  if (textContains) out.textContains = textContains;
  if (regex) out.regex = true;
  if (networkUrlContains) out.networkUrlContains = networkUrlContains;
  if (networkStatus !== undefined) out.networkStatus = networkStatus;
  if (networkMethod) out.networkMethod = networkMethod;
  if (prompt) out.prompt = prompt;
  return out;
}

function matchesPathPattern(pathname, search, patPath) {
  if (!patPath || patPath === "/" || patPath === "/*") {
    return true;
  }
  const normalizedPat = patPath.replace(/\*+/g, "*");
  const starCount = (normalizedPat.match(/\*/g) || []).length;
  if (starCount > MAX_WILDCARDS_IN_PATH) return false;

  const fullPath = `${pathname || "/"}${search || ""}`;
  if (starCount === 0) {
    if (normalizedPat.includes("?")) {
      return fullPath.toLowerCase() === normalizedPat.toLowerCase();
    }
    const cleanPat = normalizedPat.length > 1 && normalizedPat.endsWith("/")
      ? normalizedPat.slice(0, -1)
      : normalizedPat;
    const pLow = (pathname || "/").toLowerCase();
    const tLow = cleanPat.toLowerCase();
    return pLow === tLow || pLow.startsWith(`${tLow}/`);
  }

  const escaped = normalizedPat.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  try {
    const re = new RegExp(`^${escaped}$`, "i");
    return re.test(fullPath) || (!normalizedPat.includes("?") && re.test(pathname || "/"));
  } catch {
    return false;
  }
}

function splitHostAndPort(authority) {
  const s = String(authority || "").trim();
  if (!s) return { host: "", port: "" };
  if (s.startsWith("[")) {
    const closeIdx = s.indexOf("]");
    if (closeIdx < 0) return { host: s, port: "" };
    const host = s.slice(0, closeIdx + 1);
    const rest = s.slice(closeIdx + 1);
    return { host, port: rest.startsWith(":") ? rest.slice(1) : "" };
  }
  const colonIdx = s.lastIndexOf(":");
  if (colonIdx > 0 && /^\d{1,5}$/.test(s.slice(colonIdx + 1))) {
    return { host: s.slice(0, colonIdx), port: s.slice(colonIdx + 1) };
  }
  return { host: s, port: "" };
}

/**
 * Match a URL against a watcher pattern (`"x.com"`, `"*.github.com/pulls"`, `"https://example.com/pricing*"`).
 * ALWAYS validates `url` against `policy.validateUrl(url)` first (rejecting `chrome://`, denied domains,
 * cloud metadata endpoints, embedded credentials, etc.).
 */
export function matchesWatcherUrl(url, pattern, policy = FALLBACK_POLICY) {
  if (!url || typeof url !== "string" || !pattern || typeof pattern !== "string") {
    return false;
  }
  const activePolicy = policy && typeof policy.validateUrl === "function" ? policy : FALLBACK_POLICY;
  const verdict = activePolicy.validateUrl(url);
  if (!verdict || !verdict.allowed) {
    return false;
  }

  const rawPat = pattern.trim();
  if (!rawPat || rawPat.length > MAX_URL_PATTERN_LEN || looksLikeBlockedPatternScheme(rawPat)) {
    return false;
  }

  const parts = parseUrlParts(url);
  if (!parts.valid || !parts.host) return false;

  let parsedUrl;
  try {
    parsedUrl = new URL(url);
  } catch {
    return false;
  }

  const urlHost = parts.host;
  const urlPort = parts.port || "";
  const urlPath = parsedUrl.pathname || "/";
  const urlSearch = parsedUrl.search || "";

  // Case 1: Full URL pattern with scheme (e.g. "https://example.com/pricing*")
  const schemeMatch = /^(https?):\/\/(.+)$/i.exec(rawPat);
  if (schemeMatch) {
    const patScheme = `${schemeMatch[1].toLowerCase()}:`;
    if (parts.scheme !== patScheme) return false;
    const rest = schemeMatch[2];
    const slashIdx = rest.search(/[/?#]/);
    const authority = slashIdx >= 0 ? rest.slice(0, slashIdx) : rest;
    const patPath = slashIdx >= 0 ? rest.slice(slashIdx).split("#", 1)[0] : "";
    const { host: patHost, port: patPort } = splitHostAndPort(authority);
    if (!patHost) return false;
    if (patPort && patPort !== urlPort) return false;
    if (!wildcardMatch(urlHost, patHost)) return false;
    return matchesPathPattern(urlPath, urlSearch, patPath);
  }

  // Case 2: Host + path pattern without scheme (e.g. "*.github.com/pulls")
  const slashIdx = rawPat.indexOf("/");
  if (slashIdx >= 0) {
    const authority = rawPat.slice(0, slashIdx);
    const patPath = rawPat.slice(slashIdx).split("#", 1)[0];
    const { host: patHost, port: patPort } = splitHostAndPort(authority);
    if (!patHost) return false;
    if (patPort && patPort !== urlPort) return false;
    if (!wildcardMatch(urlHost, patHost)) return false;
    return matchesPathPattern(urlPath, urlSearch, patPath);
  }

  // Case 3: Host-only pattern (e.g. "x.com", "*.github.com")
  const { host: patHost, port: patPort } = splitHostAndPort(rawPat);
  if (!patHost) return false;
  if (patPort && patPort !== urlPort) return false;
  return wildcardMatch(urlHost, patHost);
}

/**
 * Redact high-confidence credential/token/card patterns and neutralize prompt-injection
 * delimiter tags before page-sourced text enters notifications or agent prompts.
 */
export function redactWatcherText(rawText) {
  let s = String(rawText ?? "")
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (!s) return "";

  // High-confidence secret token patterns
  s = s
    .replace(/\bsk-(?:proj-|live-|test-|ant-)?[A-Za-z0-9_-]{16,}\b/g, "[REDACTED_SECRET]")
    .replace(/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g, "[REDACTED_SECRET]")
    .replace(/\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, "[REDACTED_SECRET]")
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, "[REDACTED_SECRET]")
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, "[REDACTED_SECRET]")
    .replace(/\b(Bearer)\s+[A-Za-z0-9._~+/=-]{16,}\b/gi, "$1 [REDACTED_SECRET]")
    .replace(
      /\b(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|cvv|cvc)\s*([:=])\s*(?!\[REDACTED\b|%5BREDACTED%5D)[^\s,;&]{3,}/gi,
      "$1$2[REDACTED_SECRET]"
    )
    .replace(/\b(?:\d{4}[ -]){3}\d{4}\b/g, "[REDACTED_CARD]");

  // Neutralize any attempt to break out of `<untrusted_watcher_match>` data delimiters
  s = s.replace(/<\/?\s*untrusted_watcher_match\b[^>]*>/gi, "[redacted_delimiter]");
  return s;
}

/**
 * Expand `{{matchText}}`, `{{url}}`, and `{{title}}` in a single pass with secret redaction
 * and `<untrusted_watcher_match>` data delimiting around untrusted page text.
 */
export function expandWatcherPrompt(template, { matchText = "", url = "", title = "" } = {}) {
  const safeTemplate = String(template ?? "").slice(0, MAX_PROMPT_LEN);
  const safeMatch = redactWatcherText(matchText).slice(0, MAX_MATCH_TEXT_LEN);
  const safeUrl = redactWatcherText(sanitizeRecordedUrl(url)).slice(0, 400);
  const safeTitle = redactWatcherText(title).slice(0, 140);

  return safeTemplate.replace(/\{\{(matchText|url|title)\}\}/g, (_full, key) => {
    if (key === "matchText") {
      return `<untrusted_watcher_match>${safeMatch}</untrusted_watcher_match>`;
    }
    if (key === "url") {
      return safeUrl;
    }
    if (key === "title") {
      return safeTitle;
    }
    return "";
  });
}

function toContentWireRule(rule) {
  // Never leak `prompt` into the untrusted renderer content script.
  const wire = {
    id: rule.id,
    name: rule.name,
    urlPattern: rule.urlPattern,
    kind: rule.kind,
    action: rule.action,
    cooldownMs: rule.cooldownMs,
    maxFiresPerHour: rule.maxFiresPerHour,
    enabled: Boolean(rule.enabled),
  };
  if (rule.selector) wire.selector = rule.selector;
  if (rule.textContains) wire.textContains = rule.textContains;
  if (rule.regex) wire.regex = true;
  return wire;
}

function cloneRule(rule) {
  return { ...rule };
}

function sanitizeRuleList(rawList) {
  const out = [];
  const seen = new Set();
  for (const item of Array.isArray(rawList) ? rawList : []) {
    if (out.length >= MAX_PAGE_WATCHERS) break;
    const clean = sanitizeWatcherRule(item);
    if (!clean || seen.has(clean.id)) continue;
    seen.add(clean.id);
    out.push(clean);
  }
  return out;
}

/**
 * Create a pure, dependency-injected Service Worker Proactive Page Watcher Manager.
 */
export function createPageWatcherManager({
  state = null,
  policy = null,
  storage = secureStore,
  notifyUser = defaultNotifyUser,
  invokeContentRpc = defaultInvokeContentRpc,
  onTriggerPrompt = null,
  broadcastToSidepanels = null,
  now = () => Date.now(),
} = {}) {
  const swState = state && typeof state === "object" ? state : { pageWatchers: [], hubStopped: false };
  const activePolicy = policy && typeof policy.validateUrl === "function" ? policy : new ExtensionPolicy();
  const activeStorage = storage || secureStore;

  let watchers = sanitizeRuleList(swState.pageWatchers);
  swState.pageWatchers = watchers.map(cloneRule);

  // Per-rule sliding 1-hour trigger timestamps (authoritative SW-side rate limiter)
  const fireHistoryByRule = new Map();
  // Tabs where DOM watchers have been synced
  const activeWatcherTabs = new Set();
  // Last navigated URL per tab (prevents duplicate url_change firing on loading+complete events)
  const lastNavUrlByTab = new Map();
  const WATCHER_RUNTIME_SESSION_KEY = "agyWatcherRuntimeState";

  function persistWatcherRuntimeState() {
    try {
      const sess = globalThis.chrome?.storage?.session;
      if (!sess?.set) return;
      const cutoff = now() - ONE_HOUR_MS;
      const fireEntries = [];
      for (const [ruleId, tsList] of [...fireHistoryByRule.entries()].slice(-MAX_PAGE_WATCHERS)) {
        if (!Array.isArray(tsList)) continue;
        const fresh = tsList.filter((t) => Number.isFinite(t) && t > cutoff).slice(-MAX_FIRES_PER_HOUR);
        if (fresh.length > 0) fireEntries.push([String(ruleId), fresh]);
      }
      const navEntries = [];
      for (const [tid, url] of [...lastNavUrlByTab.entries()].slice(-100)) {
        if (Number.isInteger(tid) && typeof url === "string" && url) {
          navEntries.push([tid, url.slice(0, 1024)]);
        }
      }
      Promise.resolve(
        sess.set({
          [WATCHER_RUNTIME_SESSION_KEY]: {
            fireHistoryByRule: fireEntries,
            lastNavUrlByTab: navEntries,
          },
        })
      ).catch(() => {});
    } catch {}
  }

  async function hydrateWatcherRuntimeState() {
    try {
      const sess = globalThis.chrome?.storage?.session;
      if (!sess?.get) return;
      const stored = await sess.get([WATCHER_RUNTIME_SESSION_KEY]);
      const data = stored?.[WATCHER_RUNTIME_SESSION_KEY];
      if (!data || typeof data !== "object") return;
      const cutoff = now() - ONE_HOUR_MS;
      if (Array.isArray(data.fireHistoryByRule)) {
        for (const [ruleId, tsList] of data.fireHistoryByRule) {
          if (typeof ruleId !== "string" || !ruleId || !Array.isArray(tsList)) continue;
          const fresh = tsList
            .map((t) => Number(t))
            .filter((t) => Number.isFinite(t) && t > cutoff);
          if (fresh.length === 0) continue;
          const existing = fireHistoryByRule.get(ruleId) || [];
          const merged = [...new Set([...fresh, ...existing])].sort((a, b) => a - b).slice(-MAX_FIRES_PER_HOUR);
          fireHistoryByRule.set(ruleId, merged);
        }
      }
      if (Array.isArray(data.lastNavUrlByTab)) {
        for (const [tid, url] of data.lastNavUrlByTab) {
          if (Number.isInteger(tid) && typeof url === "string" && url && !lastNavUrlByTab.has(tid)) {
            lastNavUrlByTab.set(tid, url);
          }
        }
      }
    } catch {}
  }

  function emitSidepanel(msg) {
    try {
      if (typeof broadcastToSidepanels === "function") {
        if (broadcastToSidepanels === defaultBroadcastToSidepanels || broadcastToSidepanels.length >= 2) {
          broadcastToSidepanels(swState, msg);
        } else {
          broadcastToSidepanels(msg);
        }
        return;
      }
      if (swState?.sidepanelPorts) {
        defaultBroadcastToSidepanels(swState, msg);
      }
    } catch {}
  }

  async function persistWatchers() {
    const snapshot = watchers.map(cloneRule);
    swState.pageWatchers = snapshot;
    if (activeStorage && typeof activeStorage.set === "function") {
      await activeStorage.set({ pageWatchers: snapshot });
    }
    return snapshot;
  }

  function findRuleById(id) {
    return watchers.find((r) => r.id === id) || null;
  }

  function isSensitiveWatcherUrl(url) {
    return Boolean(
      url && typeof activePolicy?.isSensitiveUrl === "function" && activePolicy.isSensitiveUrl(url)
    );
  }

  function getMatchingDomRules(url) {
    const sensitive = isSensitiveWatcherUrl(url);
    const out = [];
    for (const rule of watchers) {
      if (!rule.enabled || !DOM_WATCHER_KINDS.has(rule.kind)) continue;
      if (sensitive && rule.action === "run_prompt") continue;
      if (matchesWatcherUrl(url, rule.urlPattern, activePolicy)) {
        out.push(rule);
        if (out.length >= MAX_WATCHERS_PER_TAB) break;
      }
    }
    return out;
  }

  function pruneRuleFireHistory(ruleId, currentNow) {
    let list = fireHistoryByRule.get(ruleId);
    if (!list) {
      list = [];
      fireHistoryByRule.set(ruleId, list);
    }
    const cutoff = currentNow - ONE_HOUR_MS;
    while (list.length > 0 && list[0] <= cutoff) {
      list.shift();
    }
    return list;
  }

  async function dispatchRuleTrigger(rule, { tabId, url, title = "", matchText = "", ts = null }) {
    // 1. Validate URL fail-closed
    const urlCheck = activePolicy.validateUrl(url);
    if (!urlCheck || !urlCheck.allowed) {
      return { ok: false, blocked: true, reason: urlCheck?.reason || "Blocked URL" };
    }
    // 1b. Block autonomous `run_prompt` on sensitive domains (banking/email/code-host); allow `"notify"` only
    if (rule.action === "run_prompt" && isSensitiveWatcherUrl(url)) {
      console.warn(
        `[Antigravity] Blocked autonomous run_prompt watcher "${rule.name || rule.id}" on sensitive URL`
      );
      return {
        ok: false,
        blocked: true,
        reason: "Autonomous run_prompt watchers are blocked on sensitive domains (use notify instead)",
      };
    }

    // 2. Respect emergency stop latch
    if (swState?.hubStopped) {
      return { ok: false, skipped: true, reason: "Emergency stop active (hubStopped)" };
    }

    // 3. Authoritative SW-side cooldown + sliding 1-hour rate cap
    const currentNow = Number.isFinite(Number(ts)) && Number(ts) > 0 ? Math.floor(Number(ts)) : now();
    const cooldownMs = clampInt(rule.cooldownMs, DEFAULT_COOLDOWN_MS, MIN_COOLDOWN_MS, MAX_COOLDOWN_MS);
    if (rule.lastTriggeredAt > 0 && currentNow - rule.lastTriggeredAt < cooldownMs) {
      return {
        ok: false,
        throttled: true,
        reason: "cooldown",
        retryAfterMs: cooldownMs - (currentNow - rule.lastTriggeredAt),
      };
    }

    const maxFiresPerHour = clampInt(
      rule.maxFiresPerHour,
      DEFAULT_FIRES_PER_HOUR,
      MIN_FIRES_PER_HOUR,
      MAX_FIRES_PER_HOUR
    );
    const history = pruneRuleFireHistory(rule.id, currentNow);
    if (history.length >= maxFiresPerHour) {
      return {
        ok: false,
        throttled: true,
        reason: "max_fires_per_hour",
        countInLastHour: history.length,
        maxFiresPerHour,
      };
    }

    // 4. Record metadata eagerly before async dispatch to prevent concurrent double-fires,
    // saving prior values so skipped/refused run_prompt dispatches roll back cleanly (F-N9 / C-P2-4).
    const prevLastTriggeredAt = Number(rule.lastTriggeredAt) || 0;
    const prevFireCount = Number(rule.fireCount) || 0;
    history.push(currentNow);
    rule.lastTriggeredAt = currentNow;
    rule.fireCount = prevFireCount + 1;
    persistWatcherRuntimeState();
    try {
      await persistWatchers();
    } catch {}

    // 5. Sanitize & redact untrusted page/network text
    const safeUrl = redactWatcherText(sanitizeRecordedUrl(url)).slice(0, 400);
    const safeTitle = redactWatcherText(title).slice(0, 140);
    const safeMatchText = redactWatcherText(matchText).slice(0, MAX_MATCH_TEXT_LEN);
    const summary = (
      safeMatchText
        ? `${safeMatchText} — ${safeTitle || safeUrl}`
        : `${rule.kind} matched on ${safeTitle || safeUrl}`
    ).slice(0, 220);

    const sidepanelEvent = {
      type: "watcher_fired",
      watcherId: rule.id,
      name: rule.name,
      kind: rule.kind,
      action: rule.action,
      tabId,
      url: safeUrl,
      title: safeTitle,
      matchText: safeMatchText,
      summary,
      ts: currentNow,
      fireCount: rule.fireCount,
    };

    if (rule.action === "notify") {
      try {
        if (typeof notifyUser === "function") {
          notifyUser(rule.name, summary);
        }
      } catch {}
      emitSidepanel(sidepanelEvent);
      return {
        ok: true,
        fired: true,
        action: "notify",
        watcherId: rule.id,
        summary,
        fireCount: rule.fireCount,
        lastTriggeredAt: rule.lastTriggeredAt,
      };
    }

    // rule.action === "run_prompt"
    const prompt = expandWatcherPrompt(rule.prompt || "", {
      matchText: safeMatchText,
      url: safeUrl,
      title: safeTitle,
    });
    let promptResult = null;
    if (typeof onTriggerPrompt === "function") {
      promptResult = await onTriggerPrompt({
        rule: cloneRule(rule),
        tabId,
        url: safeUrl,
        title: safeTitle,
        matchText: safeMatchText,
        prompt,
        ts: currentNow,
      });
    }
    if (promptResult && (promptResult.ok === false || promptResult.skipped)) {
      await rollbackTriggerQuota(rule.id, currentNow, { prevLastTriggeredAt, prevFireCount });
      const skipReason = String(promptResult.reason || "busy");
      emitSidepanel({
        type: "ui_notice",
        notice: `Watcher "${rule.name}" skipped (${skipReason}); cooldown and quota were preserved.`,
      });
      return {
        ok: false,
        fired: false,
        skipped: true,
        reason: skipReason,
        action: "run_prompt",
        watcherId: rule.id,
        prompt,
        promptResult,
        fireCount: rule.fireCount,
        lastTriggeredAt: rule.lastTriggeredAt,
      };
    }
    emitSidepanel(sidepanelEvent);
    return {
      ok: true,
      fired: true,
      action: "run_prompt",
      watcherId: rule.id,
      prompt,
      promptResult,
      fireCount: rule.fireCount,
      lastTriggeredAt: rule.lastTriggeredAt,
    };
  }

  async function rollbackTriggerQuota(ruleId, triggerTs = null, { prevLastTriggeredAt = null, prevFireCount = null } = {}) {
    const rule = findRuleById(ruleId);
    const list = fireHistoryByRule.get(ruleId);
    if (Array.isArray(list) && list.length > 0) {
      const targetTs = Number.isFinite(Number(triggerTs)) ? Math.floor(Number(triggerTs)) : null;
      const idx = targetTs != null ? list.lastIndexOf(targetTs) : list.length - 1;
      if (idx >= 0) {
        list.splice(idx, 1);
      }
      if (list.length === 0) {
        fireHistoryByRule.delete(ruleId);
      } else {
        fireHistoryByRule.set(ruleId, list);
      }
    }
    if (rule) {
      if (typeof prevFireCount === "number") {
        rule.fireCount = Math.max(0, prevFireCount);
      } else {
        rule.fireCount = Math.max(0, (Number(rule.fireCount) || 0) - 1);
      }
      if (typeof prevLastTriggeredAt === "number") {
        rule.lastTriggeredAt = Math.max(0, prevLastTriggeredAt);
      } else {
        const remaining = fireHistoryByRule.get(ruleId) || [];
        rule.lastTriggeredAt = remaining.length > 0 ? remaining[remaining.length - 1] : 0;
      }
    }
    persistWatcherRuntimeState();
    try {
      await persistWatchers();
    } catch {}
    return true;
  }

  async function loadWatchers() {
    await hydrateWatcherRuntimeState();
    if (!activeStorage || typeof activeStorage.get !== "function") {
      return watchers.map(cloneRule);
    }
    const raw = await activeStorage.get(["pageWatchers"]);
    watchers = sanitizeRuleList(raw?.pageWatchers);
    swState.pageWatchers = watchers.map(cloneRule);
    return watchers.map(cloneRule);
  }

  function listWatchers() {
    return watchers.map(cloneRule);
  }

  function getWatcher(id) {
    const hit = findRuleById(String(id || ""));
    return hit ? cloneRule(hit) : null;
  }

  async function upsertWatcher(rawRule) {
    const clean = sanitizeWatcherRule(rawRule);
    if (!clean) {
      return { ok: false, error: "Invalid page watcher rule." };
    }
    const existingIdx = watchers.findIndex((r) => r.id === clean.id);
    if (existingIdx >= 0) {
      // Preserve trigger stats unless caller explicitly provided newer ones
      const prev = watchers[existingIdx];
      clean.lastTriggeredAt = Math.max(prev.lastTriggeredAt || 0, clean.lastTriggeredAt || 0);
      clean.fireCount = Math.max(prev.fireCount || 0, clean.fireCount || 0);
      watchers[existingIdx] = clean;
    } else {
      if (watchers.length >= MAX_PAGE_WATCHERS) {
        return { ok: false, error: `Maximum ${MAX_PAGE_WATCHERS} page watchers reached.` };
      }
      watchers.push(clean);
    }
    const snapshot = await persistWatchers();
    emitSidepanel({ type: "watchers_updated", watchers: snapshot });
    return { ok: true, rule: cloneRule(clean), watchers: snapshot };
  }

  async function setWatchers(rawRules) {
    watchers = sanitizeRuleList(rawRules);
    const snapshot = await persistWatchers();
    emitSidepanel({ type: "watchers_updated", watchers: snapshot });
    return { ok: true, watchers: snapshot };
  }

  async function removeWatcher(id) {
    const key = String(id || "");
    const before = watchers.length;
    watchers = watchers.filter((r) => r.id !== key);
    fireHistoryByRule.delete(key);
    persistWatcherRuntimeState();
    const removed = watchers.length < before;
    const snapshot = await persistWatchers();
    emitSidepanel({ type: "watchers_updated", watchers: snapshot });
    return { ok: true, removed, watchers: snapshot };
  }

  async function toggleWatcher(id, enabled) {
    const hit = findRuleById(String(id || ""));
    if (!hit) {
      return { ok: false, error: `Watcher not found: ${id}` };
    }
    hit.enabled = Boolean(enabled);
    const snapshot = await persistWatchers();
    emitSidepanel({ type: "watchers_updated", watchers: snapshot });
    return { ok: true, rule: cloneRule(hit), watchers: snapshot };
  }

  /**
   * Sync matching DOM watchers to a tab lazily via `dist/content_runtime.js` (100% debugger-free).
   * Rejects blocked URLs (`chrome://`, denied domains) fail-closed.
   */
  async function syncWatchersForTab(tabId, url) {
    if (!Number.isInteger(tabId) || tabId < 0) {
      return { ok: false, synced: false, error: "Invalid tabId", activeCount: 0 };
    }
    const verdict = activePolicy.validateUrl(url);
    if (!verdict || !verdict.allowed) {
      activeWatcherTabs.delete(tabId);
      return {
        ok: true,
        synced: false,
        blocked: true,
        reason: verdict?.reason || "Blocked URL",
        activeCount: 0,
      };
    }

    const matching = getMatchingDomRules(url);
    if (matching.length === 0) {
      activeWatcherTabs.delete(tabId);
      let rpcResult = null;
      if (typeof invokeContentRpc === "function") {
        try {
          rpcResult = await invokeContentRpc(tabId, "watch_stop", {}, { ensure: false });
        } catch {}
      }
      return { ok: true, synced: true, stopped: true, activeCount: 0, rpcResult };
    }

    const wireRules = matching.map(toContentWireRule);
    let rpcResult = null;
    if (typeof invokeContentRpc === "function") {
      try {
        rpcResult = await invokeContentRpc(tabId, "watch_start", { rules: wireRules }, { ensure: true });
      } catch (err) {
        activeWatcherTabs.delete(tabId);
        return {
          ok: false,
          synced: false,
          activeCount: 0,
          error: String(err?.message || err || "watch_start failed"),
        };
      }
    }
    activeWatcherTabs.add(tabId);
    return { ok: true, synced: true, activeCount: wireRules.length, rpcResult };
  }

  /**
   * Handle tab navigation immediately: sync DOM watchers AND evaluate `url_change` watchers
   * with zero Chrome Alarm polling.
   */
  async function handleTabNavigation(tabId, url, title = "") {
    if (!Number.isInteger(tabId) || tabId < 0) {
      return { ok: false, error: "Invalid tabId", triggered: [] };
    }
    const verdict = activePolicy.validateUrl(url);
    if (!verdict || !verdict.allowed) {
      activeWatcherTabs.delete(tabId);
      if (lastNavUrlByTab.delete(tabId)) persistWatcherRuntimeState();
      return {
        ok: true,
        blocked: true,
        reason: verdict?.reason || "Blocked URL",
        sync: { ok: true, synced: false, blocked: true, activeCount: 0 },
        triggered: [],
      };
    }

    const sync = await syncWatchersForTab(tabId, url);
    const prevUrl = lastNavUrlByTab.get(tabId) || "";
    if (prevUrl !== url) {
      lastNavUrlByTab.set(tabId, url);
      persistWatcherRuntimeState();
    }

    const triggered = [];
    if (prevUrl !== url) {
      for (const rule of watchers) {
        if (!rule.enabled || rule.kind !== "url_change") continue;
        if (!matchesWatcherUrl(url, rule.urlPattern, activePolicy)) continue;
        if (rule.textContains && !matchesTextPattern(`${url} ${title}`, rule.textContains, rule.regex)) {
          continue;
        }
        const matchText = title ? `${title} (${sanitizeRecordedUrl(url)})` : sanitizeRecordedUrl(url);
        const res = await dispatchRuleTrigger(rule, { tabId, url, title, matchText });
        triggered.push({ watcherId: rule.id, ...res });
      }
    }

    return { ok: true, sync, triggered };
  }

  /**
   * Evaluate optional `network_match` watchers immediately when network monitoring emits
   * a response entry (`{ url, status, method, statusText }`).
   */
  async function handleNetworkEvent(tabId, url, entry) {
    if (!Number.isInteger(tabId) || tabId < 0 || !entry || typeof entry !== "object") {
      return { ok: false, triggered: [] };
    }

    const tabUrlCheck = activePolicy.validateUrl(url);
    if (!tabUrlCheck || !tabUrlCheck.allowed) {
      return { ok: true, blocked: true, reason: tabUrlCheck?.reason || "Blocked tab URL", triggered: [] };
    }

    const entryUrl = String(entry.url || entry.requestUrl || "").trim();
    if (entryUrl) {
      const entryUrlCheck = activePolicy.validateUrl(entryUrl);
      if (!entryUrlCheck || !entryUrlCheck.allowed) {
        return { ok: true, blocked: true, reason: entryUrlCheck?.reason || "Blocked response URL", triggered: [] };
      }
    }

    const status = Number(entry.status ?? entry.statusCode);
    const method = String(entry.method || "").trim().toUpperCase();
    const statusText = String(entry.statusText || "").trim();
    const title = String(entry.title || "").trim();

    const triggered = [];
    for (const rule of watchers) {
      if (!rule.enabled || rule.kind !== "network_match") continue;
      const matchesTab = matchesWatcherUrl(url, rule.urlPattern, activePolicy);
      const matchesEntry = entryUrl ? matchesWatcherUrl(entryUrl, rule.urlPattern, activePolicy) : false;
      if (!matchesTab && !matchesEntry) continue;

      if (rule.networkStatus !== undefined) {
        if (!Number.isFinite(status) || status !== rule.networkStatus) continue;
      }
      if (rule.networkMethod) {
        if (method !== rule.networkMethod) continue;
      }
      if (rule.networkUrlContains) {
        if (!matchesTextPattern(entryUrl, rule.networkUrlContains, rule.regex)) continue;
      }
      if (rule.textContains) {
        const hay = `${entryUrl} ${Number.isFinite(status) ? status : ""} ${statusText}`;
        if (!matchesTextPattern(hay, rule.textContains, rule.regex)) continue;
      }

      if (
        rule.action === "run_prompt" &&
        (isSensitiveWatcherUrl(url) || (entryUrl && isSensitiveWatcherUrl(entryUrl)))
      ) {
        console.warn(
          `[Antigravity] Blocked autonomous run_prompt network watcher "${rule.name || rule.id}" on sensitive URL`
        );
        triggered.push({
          watcherId: rule.id,
          ok: false,
          blocked: true,
          reason: "Autonomous run_prompt watchers are blocked on sensitive domains (use notify instead)",
        });
        continue;
      }

      const cleanEntryUrl = entryUrl ? sanitizeRecordedUrl(entryUrl) : sanitizeRecordedUrl(url);
      const matchText = [
        method || "",
        Number.isFinite(status) ? String(status) : "",
        cleanEntryUrl,
      ]
        .filter(Boolean)
        .join(" ");

      const res = await dispatchRuleTrigger(rule, { tabId, url, title, matchText });
      triggered.push({ watcherId: rule.id, ...res });
    }

    return { ok: true, triggered };
  }

  /**
   * Handle an untrusted `watcher_triggered` message from `dist/content_runtime.js`.
   * Always validates the Chrome-verified `senderTab.url` fail-closed against `policy.validateUrl`
   * and enforces authoritative SW-side cooldown, hourly cap, and `hubStopped`.
   */
  async function handleWatcherTriggered(payload, senderTab) {
    if (!payload || typeof payload !== "object") {
      return { ok: false, error: "Invalid watcher_triggered payload" };
    }
    const watcherId = typeof payload.watcherId === "string" ? payload.watcherId.trim() : "";
    if (!watcherId) {
      return { ok: false, error: "Missing watcherId" };
    }

    // Accept either a Chrome Tab `{ id, url, title }` or MessageSender `{ tab: { id, url, title }, url }`
    const tab = senderTab?.tab && typeof senderTab.tab === "object" ? senderTab.tab : senderTab;
    const tabId = Number(tab?.id);
    const verifiedUrl = typeof tab?.url === "string" ? tab.url.trim() : "";
    if (!Number.isInteger(tabId) || tabId < 0 || !verifiedUrl) {
      return { ok: false, blocked: true, reason: "Missing verified sender tab or URL" };
    }

    // Fail closed on blocked schemes & denied domains
    const verdict = activePolicy.validateUrl(verifiedUrl);
    if (!verdict || !verdict.allowed) {
      return { ok: false, blocked: true, reason: verdict?.reason || "Blocked sender URL" };
    }

    const rule = findRuleById(watcherId);
    if (!rule || !rule.enabled) {
      return { ok: false, skipped: true, reason: "Watcher not found or disabled" };
    }

    if (!matchesWatcherUrl(verifiedUrl, rule.urlPattern, activePolicy)) {
      return { ok: false, blocked: true, reason: "Sender URL does not match watcher urlPattern" };
    }

    if (rule.action === "run_prompt" && isSensitiveWatcherUrl(verifiedUrl)) {
      console.warn(
        `[Antigravity] Blocked autonomous run_prompt watcher "${rule.name || rule.id}" on sensitive URL`
      );
      return {
        ok: false,
        blocked: true,
        reason: "Autonomous run_prompt watchers are blocked on sensitive domains (use notify instead)",
      };
    }

    const title = String(tab?.title || payload.title || "");
    const matchText = String(payload.matchText || "");
    return dispatchRuleTrigger(rule, { tabId, url: verifiedUrl, title, matchText });
  }

  function clearTabState(tabId) {
    activeWatcherTabs.delete(tabId);
    if (lastNavUrlByTab.delete(tabId)) {
      persistWatcherRuntimeState();
    }
  }

  return {
    loadWatchers,
    listWatchers,
    getWatcher,
    upsertWatcher,
    saveWatcher: upsertWatcher,
    setWatchers,
    removeWatcher,
    deleteWatcher: removeWatcher,
    toggleWatcher,
    sanitizeWatcherRule,
    matchesWatcherUrl: (url, pattern) => matchesWatcherUrl(url, pattern, activePolicy),
    syncWatchersForTab,
    handleTabNavigation,
    handleNetworkEvent,
    handleWatcherTriggered,
    rollbackTriggerQuota,
    clearTabState,
  };
}
