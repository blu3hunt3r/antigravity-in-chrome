/**
 * In-Page Live DOM Watcher Engine (`Symbol.for("agy.watchers.v1")`).
 *
 * - Installs ONE shared debounced (>= 250 ms, default 300 ms) `MutationObserver` on
 *   `document.documentElement` (`childList`, `subtree`, `characterData`) plus an initial
 *   DOM check on install.
 * - Evaluates `dom_appear`, `dom_disappear`, and `dom_text` rules against visible,
 *   non-secret DOM elements only.
 * - Strictly enforces canonical `agySecretField` / `hasSecretAncestor` guards so passwords,
 *   card numbers, CVVs, OTPs, and secret containers are NEVER matched, read, or emitted.
 * - Enforces ReDoS-safe regex compilation (<= 160 chars), active watcher cap (<= 12/tab),
 *   local cooldown (>= 5000 ms), hourly rate cap (<= 30/hr), and dedupe signatures.
 */

import type {
  PageWatcherKind,
  PageWatcherRule,
  WatchListResponse,
  WatchStartArgs,
  WatchStartResponse,
  WatchStopArgs,
  WatchStopResponse,
  WatcherStatusItem,
  WatcherTriggeredMessage,
} from "../shared/protocol.js";
import { getCurrentLocationUrl } from "./ref_store.js";
import { agySecretField, hasSecretAncestor } from "./secret_field.js";
import {
  agyIsOwnHost,
  agyVisChildText,
  agyVisElementVisible,
  queryAllDeep,
  resetVisibilityCaches,
} from "./visibility.js";

export type { PageWatcherRule };

export const WATCHERS_STATE_KEY = Symbol.for("agy.watchers.v1");

const MAX_WATCHERS_PER_TAB = 12;
const MIN_DEBOUNCE_MS = 250;
const DEFAULT_DEBOUNCE_MS = 300;
const MAX_DEBOUNCE_MS = 5_000;
const MAX_SELECTOR_LEN = 200;
const MAX_REGEX_LEN = 160;
const MIN_COOLDOWN_MS = 5_000;
const DEFAULT_COOLDOWN_MS = 30_000;
const MAX_COOLDOWN_MS = 86_400_000;
const MIN_FIRES_PER_HOUR = 1;
const DEFAULT_FIRES_PER_HOUR = 12;
const MAX_FIRES_PER_HOUR = 30;
const MAX_MATCHED_NODES_PER_RULE = 40;
const MAX_MATCH_TEXT_CHARS = 300;
const MAX_SCAN_TEXT_CHARS = 2_000;
const ONE_HOUR_MS = 3_600_000;

const DOM_WATCHER_KINDS = new Set<PageWatcherKind>(["dom_appear", "dom_text", "dom_disappear"]);
const FORM_CONTROL_TAGS = new Set(["INPUT", "TEXTAREA", "SELECT"]);

interface CompiledWatcherEntry {
  rule: PageWatcherRule;
  selector: string;
  textContains: string;
  compiledRegex: RegExp | null;
  cooldownMs: number;
  maxFiresPerHour: number;
  signatureKey: string;
  present: boolean;
  initialized: boolean;
  lastText: string;
  lastEmittedSignature: string;
  lastFiredAt: number;
  fireCount: number;
  fireTimestamps: number[];
}

interface WatcherFrameState {
  watchers: Map<string, CompiledWatcherEntry>;
  observer: MutationObserver | null;
  debounceTimer: ReturnType<typeof setTimeout> | null;
  debounceMs: number;
  evaluating: boolean;
  pendingReeval: boolean;
  lifecycleAttached: boolean;
}

function getWatcherFrameState(): WatcherFrameState {
  const g = globalThis as Record<symbol, unknown>;
  const existing = g[WATCHERS_STATE_KEY];
  if (existing && typeof existing === "object" && (existing as WatcherFrameState).watchers instanceof Map) {
    return existing as WatcherFrameState;
  }
  const fresh: WatcherFrameState = {
    watchers: new Map<string, CompiledWatcherEntry>(),
    observer: null,
    debounceTimer: null,
    debounceMs: DEFAULT_DEBOUNCE_MS,
    evaluating: false,
    pendingReeval: false,
    lifecycleAttached: false,
  };
  g[WATCHERS_STATE_KEY] = fresh;
  return fresh;
}

function clampInt(raw: unknown, fallback: number, min: number, max: number): number {
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.floor(n)));
}

/**
 * Reject catastrophic backtracking patterns (nested quantifiers, repeated quantifiers,
 * backreferences) and enforce the 160-char ReDoS cap before compiling a RegExp.
 */
export function isSafeWatcherRegex(pattern: string): boolean {
  if (typeof pattern !== "string" || !pattern || pattern.length > MAX_REGEX_LEN) {
    return false;
  }
  // Reject backreferences (\1..\9)
  if (/\\[1-9]/.test(pattern)) return false;
  // Reject adjacent duplicate quantifiers (++, **, ??, +*, etc.)
  if (/([+*?])\1/.test(pattern)) return false;
  if (/(?:\+|\*|\{\d+,?\d*\})\s*(?:\+|\*|\{\d+,?\d*\})/.test(pattern)) return false;

  // Track parenthesis groups to detect any quantifier applied to a group that contains a quantifier.
  const groupHasQuantifier: boolean[] = [];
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
      groupHasQuantifier.push(false);
      continue;
    }
    if (ch === ")") {
      const innerQuant = groupHasQuantifier.pop() ?? false;
      const next = pattern[i + 1] || "";
      const groupQuantified = next === "+" || next === "*" || next === "{";
      if (innerQuant && groupQuantified) {
        return false;
      }
      if ((innerQuant || groupQuantified) && groupHasQuantifier.length > 0) {
        groupHasQuantifier[groupHasQuantifier.length - 1] = true;
      }
      continue;
    }
    if (ch === "+" || ch === "*" || ch === "{") {
      if (groupHasQuantifier.length > 0) {
        groupHasQuantifier[groupHasQuantifier.length - 1] = true;
      }
    }
  }
  return true;
}

function compileSafeRegex(pattern: string): { ok: true; regex: RegExp } | { ok: false; reason: string } {
  if (!pattern || pattern.length > MAX_REGEX_LEN) {
    return { ok: false, reason: `Regex pattern exceeds ${MAX_REGEX_LEN} character limit` };
  }
  if (!isSafeWatcherRegex(pattern)) {
    return { ok: false, reason: "Unsafe regex pattern rejected (nested quantifiers or backreference)" };
  }
  try {
    return { ok: true, regex: new RegExp(pattern, "i") };
  } catch (err) {
    return { ok: false, reason: `Invalid regex: ${err instanceof Error ? err.message : String(err)}` };
  }
}

function isSafeVisibleElement(el: Element | null | undefined): el is Element {
  if (!el || el.nodeType !== 1) return false;
  if (agyIsOwnHost(el)) return false;
  if (agySecretField(el).secret || hasSecretAncestor(el)) return false;
  if (!agyVisElementVisible(el)) return false;
  return true;
}

function extractSafeVisibleText(el: Element, maxChars = MAX_SCAN_TEXT_CHARS): string {
  if (!el || el.nodeType !== 1) return "";
  if (agyIsOwnHost(el) || agySecretField(el).secret || hasSecretAncestor(el)) return "";

  const tagUp = String(el.tagName || "").toUpperCase();
  // Never read .value from form controls; only read safe visible DOM text nodes.
  if (FORM_CONTROL_TAGS.has(tagUp)) {
    return "";
  }

  const childText = agyVisChildText(el, maxChars);
  if (childText) return childText;

  // Fallback for non-form icon/media elements with accessible labels.
  const attrText = String(
    el.getAttribute?.("aria-label") || el.getAttribute?.("title") || el.getAttribute?.("alt") || ""
  )
    .replace(/\s+/g, " ")
    .trim();
  return attrText.slice(0, maxChars);
}

function matchesTextConstraint(text: string, textContains: string, compiledRegex: RegExp | null): boolean {
  if (!textContains) return true;
  if (!text) return false;
  const bounded = text.slice(0, MAX_SCAN_TEXT_CHARS);
  if (compiledRegex) {
    try {
      compiledRegex.lastIndex = 0;
      return compiledRegex.test(bounded);
    } catch {
      return false;
    }
  }
  return bounded.toLowerCase().includes(textContains.toLowerCase());
}

function pruneFireTimestamps(timestamps: number[], now: number): void {
  const cutoff = now - ONE_HOUR_MS;
  while (timestamps.length > 0 && timestamps[0] <= cutoff) {
    timestamps.shift();
  }
}

function emitWatcherTriggered(entry: CompiledWatcherEntry, matchText: string, now: number): boolean {
  const clipped = String(matchText || "")
    .replace(/[\x00-\x1f\x7f]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, MAX_MATCH_TEXT_CHARS);

  const url = getCurrentLocationUrl();
  const dedupeSig = `${entry.rule.kind}|${url}|${clipped}`;

  // Enforce local cooldown + sliding 1-hour rate cap.
  if (entry.lastFiredAt > 0 && now - entry.lastFiredAt < entry.cooldownMs) {
    return false;
  }
  pruneFireTimestamps(entry.fireTimestamps, now);
  if (entry.fireTimestamps.length >= entry.maxFiresPerHour) {
    return false;
  }

  entry.lastFiredAt = now;
  entry.fireCount += 1;
  entry.fireTimestamps.push(now);
  entry.lastEmittedSignature = dedupeSig;

  const payload: WatcherTriggeredMessage = {
    type: "watcher_triggered",
    watcherId: entry.rule.id,
    name: entry.rule.name,
    kind: entry.rule.kind,
    url,
    title: typeof document?.title === "string" ? document.title.slice(0, 140) : "",
    matchText: clipped,
    ts: now,
  };

  try {
    const rt = (typeof chrome !== "undefined" ? chrome.runtime : undefined) as
      | { sendMessage?: (message: unknown) => unknown }
      | undefined;
    if (rt && typeof rt.sendMessage === "function") {
      const maybePromise = rt.sendMessage(payload);
      if (maybePromise && typeof (maybePromise as Promise<unknown>).catch === "function") {
        (maybePromise as Promise<unknown>).catch(() => {});
      }
    }
  } catch {}
  return true;
}

function evaluateSingleRule(entry: CompiledWatcherEntry, now: number): void {
  const { rule, selector, textContains, compiledRegex } = entry;
  if (!selector) return;

  let queried: Element[] = [];
  try {
    queried = queryAllDeep(document, selector, MAX_MATCHED_NODES_PER_RULE * 2);
  } catch {
    return;
  }

  const matchedTexts: string[] = [];
  let scanned = 0;
  for (const el of queried) {
    if (scanned >= MAX_MATCHED_NODES_PER_RULE) break;
    scanned += 1;
    if (!isSafeVisibleElement(el)) continue;

    const text = extractSafeVisibleText(el, MAX_SCAN_TEXT_CHARS);
    if (textContains) {
      if (!matchesTextConstraint(text, textContains, compiledRegex)) continue;
      matchedTexts.push(text);
    } else {
      matchedTexts.push(text);
    }
  }

  const isPresent = matchedTexts.length > 0;
  const combinedText = matchedTexts
    .filter(Boolean)
    .slice(0, 3)
    .join(" | ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, MAX_MATCH_TEXT_CHARS);

  if (rule.kind === "dom_appear") {
    const wasPresent = entry.present;
    entry.present = isPresent;
    entry.initialized = true;
    if (!isPresent) {
      entry.lastText = "";
      entry.lastEmittedSignature = "";
      return;
    }
    if (!wasPresent && isPresent) {
      const matchText = combinedText || selector.slice(0, MAX_MATCH_TEXT_CHARS);
      entry.lastText = matchText;
      emitWatcherTriggered(entry, matchText, now);
    }
    return;
  }

  if (rule.kind === "dom_disappear") {
    const wasPresent = entry.present;
    const prevText = entry.lastText;
    entry.present = isPresent;
    entry.initialized = true;
    if (isPresent) {
      if (combinedText) entry.lastText = combinedText;
      entry.lastEmittedSignature = "";
      return;
    }
    if (wasPresent && !isPresent) {
      const matchText = prevText || selector.slice(0, MAX_MATCH_TEXT_CHARS);
      entry.lastText = "";
      emitWatcherTriggered(entry, matchText, now);
    }
    return;
  }

  if (rule.kind === "dom_text") {
    entry.present = isPresent;
    const observedText = textContains ? (isPresent ? combinedText : "") : combinedText;
    if (!entry.initialized) {
      entry.initialized = true;
      entry.lastText = observedText;
      return;
    }
    const prevText = entry.lastText;
    entry.lastText = observedText;
    if (observedText && observedText !== prevText) {
      emitWatcherTriggered(entry, observedText, now);
    }
  }
}

function evaluateAllWatchers(state: WatcherFrameState): void {
  if (state.watchers.size === 0) return;
  if (state.evaluating) {
    state.pendingReeval = true;
    return;
  }
  state.evaluating = true;
  try {
    resetVisibilityCaches();
    const now = Date.now();
    for (const entry of state.watchers.values()) {
      try {
        evaluateSingleRule(entry, now);
      } catch {}
    }
  } finally {
    state.evaluating = false;
    if (state.pendingReeval && state.watchers.size > 0) {
      state.pendingReeval = false;
      scheduleDebouncedEvaluation(state);
    }
  }
}

function scheduleDebouncedEvaluation(state: WatcherFrameState): void {
  if (state.watchers.size === 0) return;
  if (state.debounceTimer != null) return;
  state.debounceTimer = setTimeout(() => {
    state.debounceTimer = null;
    evaluateAllWatchers(state);
  }, state.debounceMs);
}

function disconnectObserver(state: WatcherFrameState): void {
  if (state.debounceTimer != null) {
    clearTimeout(state.debounceTimer);
    state.debounceTimer = null;
  }
  if (state.observer) {
    try {
      state.observer.disconnect();
    } catch {}
    state.observer = null;
  }
}

function ensureObserver(state: WatcherFrameState): void {
  if (state.watchers.size === 0) {
    disconnectObserver(state);
    return;
  }
  if (state.observer) return;
  if (typeof MutationObserver !== "function") return;
  const root = document?.documentElement || document?.body;
  if (!root) return;

  try {
    const observer = new MutationObserver(() => {
      scheduleDebouncedEvaluation(state);
    });
    observer.observe(root, {
      childList: true,
      subtree: true,
      characterData: true,
      attributes: true,
      attributeFilter: ["class", "style", "hidden", "aria-hidden", "open"],
    });
    state.observer = observer;
  } catch {
    state.observer = null;
  }

  if (!state.lifecycleAttached && typeof window !== "undefined" && typeof window.addEventListener === "function") {
    state.lifecycleAttached = true;
    try {
      window.addEventListener("pagehide", () => {
        disconnectObserver(state);
      });
    } catch {}
  }
}

function compileRuleEntry(
  raw: PageWatcherRule,
  existing: CompiledWatcherEntry | undefined
): { ok: true; entry: CompiledWatcherEntry } | { ok: false; id: string; reason: string } {
  const id = String(raw?.id || "").trim().slice(0, 64);
  if (!id) {
    return { ok: false, id: "", reason: "Missing watcher id" };
  }
  if (raw.enabled === false) {
    return { ok: false, id, reason: "Watcher is disabled" };
  }
  if (!DOM_WATCHER_KINDS.has(raw.kind)) {
    return { ok: false, id, reason: `Non-DOM watcher kind: ${String(raw.kind)}` };
  }

  const rawSelector = typeof raw.selector === "string" ? raw.selector.trim().slice(0, MAX_SELECTOR_LEN) : "";
  const selector = rawSelector || (raw.kind === "dom_text" ? "body" : "");
  if (!selector) {
    return { ok: false, id, reason: `Selector is required for ${raw.kind}` };
  }
  // Validate CSS selector syntax eagerly so bad rules fail fast cleanly.
  try {
    document.querySelector(selector);
  } catch (err) {
    return {
      ok: false,
      id,
      reason: `Invalid selector (${selector}): ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  const rawTextContains = typeof raw.textContains === "string" ? raw.textContains : "";
  let compiledRegex: RegExp | null = null;
  if (raw.regex && rawTextContains) {
    const compiled = compileSafeRegex(rawTextContains);
    if (!compiled.ok) {
      return { ok: false, id, reason: compiled.reason };
    }
    compiledRegex = compiled.regex;
  }
  const textContains = rawTextContains.slice(0, MAX_REGEX_LEN);

  const cooldownMs = clampInt(raw.cooldownMs, DEFAULT_COOLDOWN_MS, MIN_COOLDOWN_MS, MAX_COOLDOWN_MS);
  const maxFiresPerHour = clampInt(raw.maxFiresPerHour, DEFAULT_FIRES_PER_HOUR, MIN_FIRES_PER_HOUR, MAX_FIRES_PER_HOUR);
  const name = String(raw.name || id).replace(/[\x00-\x1f\x7f]+/g, " ").trim().slice(0, 80) || id;
  const signatureKey = `${raw.kind}|${selector}|${textContains}|${Boolean(raw.regex)}`;

  const rule: PageWatcherRule = {
    ...raw,
    id,
    name,
    selector,
    textContains: textContains || undefined,
    regex: Boolean(raw.regex),
    cooldownMs,
    maxFiresPerHour,
    enabled: true,
  };

  if (existing && existing.signatureKey === signatureKey) {
    existing.rule = rule;
    existing.cooldownMs = cooldownMs;
    existing.maxFiresPerHour = maxFiresPerHour;
    existing.compiledRegex = compiledRegex;
    return { ok: true, entry: existing };
  }

  return {
    ok: true,
    entry: {
      rule,
      selector,
      textContains,
      compiledRegex,
      cooldownMs,
      maxFiresPerHour,
      signatureKey,
      present: false,
      initialized: false,
      lastText: "",
      lastEmittedSignature: "",
      lastFiredAt: 0,
      fireCount: 0,
      fireTimestamps: [],
    },
  };
}

export function startWatchers(input: readonly PageWatcherRule[] | WatchStartArgs): WatchStartResponse {
  const state = getWatcherFrameState();
  let rawRules: readonly PageWatcherRule[];
  let replace = true;
  if (Array.isArray(input)) {
    rawRules = input;
  } else {
    const opts = input as WatchStartArgs | undefined;
    rawRules = Array.isArray(opts?.rules) ? opts.rules : [];
    replace = opts?.replace !== false;
    if (opts?.debounceMs !== undefined) {
      state.debounceMs = clampInt(opts.debounceMs, DEFAULT_DEBOUNCE_MS, MIN_DEBOUNCE_MS, MAX_DEBOUNCE_MS);
    }
  }

  const skipped: Array<{ id: string; reason: string }> = [];
  const nextMap = replace ? new Map<string, CompiledWatcherEntry>() : new Map(state.watchers);

  for (const raw of rawRules) {
    if (!raw || typeof raw !== "object") continue;
    const rawId = String(raw.id || "").trim().slice(0, 64);
    if (!nextMap.has(rawId) && nextMap.size >= MAX_WATCHERS_PER_TAB) {
      skipped.push({ id: rawId || "(unnamed)", reason: `Exceeded max ${MAX_WATCHERS_PER_TAB} active watchers per tab` });
      continue;
    }
    const existing = state.watchers.get(rawId);
    const compiled = compileRuleEntry(raw, existing);
    if (!compiled.ok) {
      skipped.push({ id: compiled.id, reason: compiled.reason });
      continue;
    }
    nextMap.set(compiled.entry.rule.id, compiled.entry);
  }

  state.watchers = nextMap;

  if (state.watchers.size === 0) {
    disconnectObserver(state);
  } else {
    ensureObserver(state);
    // Check initial DOM state once synchronously on install.
    evaluateAllWatchers(state);
  }

  return {
    ok: true,
    activeCount: state.watchers.size,
    watcherIds: Array.from(state.watchers.keys()),
    observing: Boolean(state.observer),
    ...(skipped.length > 0 ? { skipped } : {}),
  };
}

export function stopWatchers(arg?: string | WatchStopArgs): WatchStopResponse {
  const state = getWatcherFrameState();
  const watcherId =
    typeof arg === "string"
      ? arg.trim()
      : String(arg?.watcherId ?? arg?.watcher_id ?? "").trim();

  if (watcherId) {
    state.watchers.delete(watcherId);
  } else {
    state.watchers.clear();
  }

  if (state.watchers.size === 0) {
    disconnectObserver(state);
  }

  return {
    ok: true,
    stoppedId: watcherId || null,
    activeCount: state.watchers.size,
    observing: Boolean(state.observer),
  };
}

export function listWatchers(): WatchListResponse {
  const state = getWatcherFrameState();
  const watchers: WatcherStatusItem[] = [];
  for (const entry of state.watchers.values()) {
    watchers.push({
      id: entry.rule.id,
      name: entry.rule.name,
      kind: entry.rule.kind,
      ...(entry.selector ? { selector: entry.selector } : {}),
      present: entry.present,
      fireCount: entry.fireCount,
      lastFiredAt: entry.lastFiredAt,
    });
  }
  return {
    ok: true,
    observing: Boolean(state.observer),
    activeCount: watchers.length,
    watchers,
  };
}
