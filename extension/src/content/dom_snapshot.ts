/**
 * Single Lazy Content Runtime — DOM Snapshot (`read_page`) handler.
 *
 * Improvements over legacy `snapshot.js`:
 * - Unified per-frame ref namespace: `ref_${framePrefix}_${n}` (`ref_f0_1`, `ref_f3_1`, ...).
 * - URL & pathname-bound ref entries in `globalThis[Symbol.for("agy.ref_map.v2")]` so SPA
 *   `pushState` route transitions never self-heal a detached ref across routes.
 * - Defaults `preserveExistingRefs: true` on same-URL snapshots for stable sequential refs.
 * - Emits `[canvas]` landmarks with bounding boxes and returns `visible_canvases` count.
 * - Imports ONE canonical `secret_field.ts`, `visibility.ts`, and `binding_facts.ts`.
 */

import type {
  ActionDeltaPayload,
  CanvasLandmarkInfo,
  CapturePostActionDeltaArgs,
  CapturePostActionDeltaResponse,
  ContentRpcErrorResponse,
  PointBox,
  ReadPageArgs,
  ReadPageResponse,
  SnapshotMatchItem,
} from "../shared/protocol.js";
import { describeElementFacts, inferRole, resolveAbsHref } from "./binding_facts.js";
import { checkForeignFrames } from "./foreign_frames.js";
import {
  buildElementToRefMap,
  getCurrentLocationUrl,
  getCurrentPathname,
  getLastSnapV2,
  getRefMapV2,
  getUrlOrigin,
  isRouteCompatible,
  isSameOriginAndPath,
  sanitizeFramePrefix,
  setLastSnapV2,
  setRefMapV2,
  type RefEntryV2,
} from "./ref_store.js";
import { agySecretField } from "./secret_field.js";
import {
  agyIsOwnHost,
  agyVisChain,
  agyVisElementVisible,
  agyVisIsSvg,
  agyVisName,
  agyVisTextNodeVisible,
  getDeepActiveElement,
  getShadowRoot,
  isObfuscatedTextStyle,
  isStaggeredObfuscatedSpan,
  MAX_DOM_DEPTH,
  resetVisibilityCaches,
} from "./visibility.js";

const CAPTCHA_HOST_RE = /(?:challenges\.cloudflare\.com|recaptcha|hcaptcha\.com|arkoselabs\.com|funcaptcha)/i;

const INTERACTIVE_TAGS = new Set(["A", "BUTTON", "INPUT", "TEXTAREA", "SELECT", "SUMMARY", "DETAILS"]);
const INTERACTIVE_ROLES = new Set([
  "button",
  "link",
  "textbox",
  "searchbox",
  "combobox",
  "listbox",
  "option",
  "checkbox",
  "radio",
  "switch",
  "tab",
  "menuitem",
  "menuitemcheckbox",
  "menuitemradio",
  "treeitem",
  "gridcell",
  "slider",
  "spinbutton",
]);
const LANDMARK_TAGS = new Set([
  "H1",
  "H2",
  "H3",
  "H4",
  "MAIN",
  "NAV",
  "HEADER",
  "FOOTER",
  "FORM",
  "DIALOG",
  "ARTICLE",
]);

interface AbsRect {
  left: number;
  top: number;
  right: number;
  bottom: number;
  width: number;
  height: number;
  inViewport: boolean;
}

interface RawLineCandidate {
  kind: "raw_line";
  inModal: boolean;
  inViewport: boolean;
  line: string;
}

interface NodeCandidate {
  kind: "node";
  node: Element;
  role: string;
  interactive: boolean;
  isCanvas: boolean;
  name: string;
  hiddenLabel: string;
  attrs: string[];
  rect: AbsRect;
  inViewport: boolean;
  inModal: boolean;
  semanticDepth: number;
  frameChain: WeakRef<HTMLIFrameElement>[];
  matchScore: number;
}

type SnapshotCandidate = RawLineCandidate | NodeCandidate;

function escapeRegexLiteral(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// Aligned with policy.js foldConfusables: strip soft-hyphen, CGJ, bidi, zero-width, variation selectors, and Unicode Tags (U+E0000..E007F).
const ZERO_WIDTH_AND_BIDI_RE =
  /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFE00-\uFE0F\uFEFF\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]+/gu;
const CONFUSABLE_MAP: Record<string, string> = {
  "\uFF3B": "[",
  "\uFF3D": "]",
  "\u3010": "[",
  "\u3011": "]",
  "\u27E6": "[",
  "\u27E7": "]",
  "\u0430": "a",
  "\u0410": "A",
  "\u0435": "e",
  "\u0415": "E",
  "\u043E": "o",
  "\u041E": "O",
  "\u0440": "p",
  "\u0420": "P",
  "\u0441": "c",
  "\u0421": "C",
  "\u0445": "x",
  "\u0425": "X",
  "\u0443": "y",
  "\u0423": "Y",
  "\u0456": "i",
  "\u0406": "I",
  "\u0455": "s",
  "\u0405": "S",
  "\u03B1": "a",
  "\u0391": "A",
  "\u03B5": "e",
  "\u0395": "E",
  "\u03BF": "o",
  "\u039F": "O",
  "\u03C1": "p",
  "\u03A1": "P",
  "\u03B9": "i",
  "\u0399": "I",
  "\u03C7": "x",
  "\u03A7": "X",
};
const SPOOFED_REF_TOKEN_RE = /\[\s*((?:ref_[a-z0-9_-]+|ax_[a-z0-9_-]+|r\d+))\s*\]/gi;

const SENSITIVE_QUERY_KEYS = new Set([
  "token",
  "access_token",
  "id_token",
  "refresh_token",
  "code",
  "api_key",
  "api-key",
  "apikey",
  "key",
  "sk",
  "secret",
  "client_secret",
  "private_key",
  "password",
  "pwd",
  "auth",
  "bearer",
  "session",
  "sid",
  "jwt",
  "sig",
  "signature",
  "otp",
  "credential",
  "credentials",
]);

function redactQueryString(search: string): string {
  if (!search || !search.startsWith("?")) return search;
  const params = search
    .slice(1)
    .split("&")
    .map((p) => {
      const eq = p.indexOf("=");
      if (eq < 0) return p;
      const k = p.slice(0, eq);
      let dk = k;
      try {
        dk = decodeURIComponent(k.replace(/\+/g, " "));
      } catch {}
      const low = dk.toLowerCase();
      if (
        SENSITIVE_QUERY_KEYS.has(low) ||
        /(?:^|[_-])(?:token|api[_-]?key|secret|password|passwd|auth|jwt|bearer|signature|private[_-]?key)$/.test(low)
      ) {
        return `${k}=[REDACTED]`;
      }
      return p;
    });
  return `?${params.join("&")}`;
}

function redactQuerySecrets(rawHref: string, baseHref: string): string {
  const s = String(rawHref || "").trim();
  if (!s) return "";
  try {
    const u = new URL(s, baseHref || "https://localhost/");
    if (!u.search) return s;
    const redactedSearch = redactQueryString(u.search);
    // Preserve relative form when caller passed a relative href
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(s) || s.startsWith("//")) {
      return `${u.protocol}//${u.host}${u.pathname}${redactedSearch}${u.hash || ""}`;
    }
    const qIdx = s.indexOf("?");
    if (qIdx >= 0) {
      const hIdx = s.indexOf("#", qIdx);
      const prefix = s.slice(0, qIdx);
      const hash = hIdx >= 0 ? s.slice(hIdx) : "";
      return `${prefix}${redactedSearch}${hash}`;
    }
    return `${u.pathname}${redactedSearch}${u.hash || ""}`;
  } catch {
    const qIdx = s.indexOf("?");
    if (qIdx < 0) return s;
    const hIdx = s.indexOf("#", qIdx);
    const search = hIdx >= 0 ? s.slice(qIdx, hIdx) : s.slice(qIdx);
    const hash = hIdx >= 0 ? s.slice(hIdx) : "";
    return `${s.slice(0, qIdx)}${redactQueryString(search)}${hash}`;
  }
}

/**
 * Sanitize element accessible names against invisible bidi/zero-width/tag-char spoofing and
 * homoglyph fake `[ref_...]` / `[ax_...]` / `[r123]` token injection (Claude gF/sF pattern).
 */
export function sanitizeAccessibleName(raw: unknown): string {
  const base = String(raw == null ? "" : raw)
    .replace(ZERO_WIDTH_AND_BIDI_RE, "")
    .normalize("NFKC")
    .replace(/\s+/g, " ")
    .trim();
  if (!base) return "";
  // Fold confusable brackets & common Cyrillic/Greek lookalikes to detect spoofed ref tags.
  let folded = "";
  for (const ch of base) {
    folded += CONFUSABLE_MAP[ch] || ch;
  }
  if (!SPOOFED_REF_TOKEN_RE.test(folded)) {
    return base;
  }
  SPOOFED_REF_TOKEN_RE.lastIndex = 0;
  return folded.replace(SPOOFED_REF_TOKEN_RE, "($1)");
}

function nowMs(): number {
  return typeof performance !== "undefined" && typeof performance.now === "function"
    ? performance.now()
    : Date.now();
}

function findNearestLandmarkTag(el: Element): string {
  let cur: Element | null = el.parentElement;
  for (let d = 0; cur && d < 8; d += 1) {
    const t = String(cur.tagName || "").toUpperCase();
    if (LANDMARK_TAGS.has(t)) return t.toLowerCase();
    const r = String(cur.getAttribute?.("role") || "").trim().toLowerCase();
    if (r === "main" || r === "navigation" || r === "dialog" || r === "banner" || r === "form" || r === "complementary") {
      return r;
    }
    cur = cur.parentElement;
  }
  return "";
}

function stripRefPrefix(line: string): string {
  return line.trimStart().replace(/^\[ref_[^\]]+\]\s*/, "");
}

const NON_HTML_TEXT_RE =
  /^(?:application\/(?:[\w.+-]+\+)?json|text\/plain|application\/xml|text\/xml)$/i;

function isDeltaControl(node: Element, tag: string, role: string): boolean {
  return (
    INTERACTIVE_TAGS.has(tag) ||
    INTERACTIVE_ROLES.has(role) ||
    Boolean((node as HTMLElement).isContentEditable) ||
    Boolean(node.hasAttribute?.("aria-haspopup")) ||
    Boolean(node.hasAttribute?.("aria-controls"))
  );
}

export function formatDeltaControl(node: Element, refId: string): { line: string; sig: string } {
  const tag = String(node.tagName || "").toUpperCase();
  const role = inferRole(node);
  const name = sanitizeAccessibleName(agyVisName(node).name).slice(0, 80);
  const secretInfo = agySecretField(node);
  const attrs: string[] = [];
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") {
    const inp = node as HTMLInputElement;
    const itype = String(node.getAttribute?.("type") || "text").toLowerCase();
    if (secretInfo.secret) attrs.push('value="[REDACTED]"');
    else if (itype === "checkbox" || itype === "radio") attrs.push(`checked=${Boolean(inp.checked)}`);
    else if (tag === "SELECT") {
      const sel = Array.from((node as HTMLSelectElement).options || []).find((o) => o.selected);
      if (sel) attrs.push(`selected=${JSON.stringify((sel.text || sel.value || "").trim().slice(0, 40))}`);
    } else if (inp.value) attrs.push(`value=${JSON.stringify(String(inp.value).slice(0, 50))}`);
  } else if ((node as HTMLElement).isContentEditable) {
    if (secretInfo.secret) attrs.push('value="[REDACTED]"');
    else {
      const tv = String((node as HTMLElement).innerText || node.textContent || "").replace(/\s+/g, " ").trim();
      if (tv) attrs.push(`value=${JSON.stringify(tv.slice(0, 50))}`);
    }
  }
  if ((node as HTMLInputElement).disabled || node.getAttribute?.("aria-disabled") === "true") attrs.push("disabled");
  const exp = node.getAttribute?.("aria-expanded");
  if (exp !== null && exp !== undefined) attrs.push(`expanded=${exp.slice(0, 16)}`);
  if (node.getAttribute?.("aria-selected") === "true") attrs.push("selected");
  if (node.getAttribute?.("aria-pressed") === "true") attrs.push("pressed");
  const chk = node.getAttribute?.("aria-checked");
  if (chk !== null && chk !== undefined) attrs.push(`checked=${chk.slice(0, 16)}`);
  if (node.getAttribute?.("aria-invalid") === "true") attrs.push("invalid");

  const refLabel = refId.startsWith("new_") ? "" : `[${refId}] `;
  const line = `${refLabel}${role}${name ? ` ${JSON.stringify(name)}` : ""}${attrs.length ? ` (${attrs.join(", ")})` : ""}`;
  const sig = `${tag}|${role}|${name}|${findNearestLandmarkTag(node)}`;
  return { line, sig };
}

function readNonHtmlDocumentText(): string {
  try {
    const xmlSource = document.getElementById?.("webkit-xml-viewer-source-xml") || null;
    if (xmlSource && !agyIsOwnHost(xmlSource)) {
      const xmlText = String(xmlSource.textContent || "").trim();
      if (xmlText) return xmlText;
    }
    const preEl = document.body?.querySelector?.("pre") || null;
    if (preEl && !agyIsOwnHost(preEl)) {
      return String(preEl.textContent || "").trim();
    }
    if (document.body) {
      const bodyTxt = String((document.body as HTMLElement).innerText || document.body.textContent || "").trim();
      if (bodyTxt) return bodyTxt;
    }
    if (document.documentElement) {
      return String(document.documentElement.textContent || "").trim();
    }
  } catch {}
  return "";
}

function boundedEditDistance(a: string, b: string, maxDist: number): number {
  const la = a.length;
  const lb = b.length;
  if (Math.abs(la - lb) > maxDist) return maxDist + 1;
  if (a === b) return 0;
  let prev = new Array<number>(lb + 1);
  let curr = new Array<number>(lb + 1);
  for (let j = 0; j <= lb; j += 1) prev[j] = j;
  for (let i = 1; i <= la; i += 1) {
    curr[0] = i;
    let rowMin = curr[0];
    const ca = a.charCodeAt(i - 1);
    for (let j = 1; j <= lb; j += 1) {
      const cost = ca === b.charCodeAt(j - 1) ? 0 : 1;
      const v = Math.min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost);
      curr[j] = v;
      if (v < rowMin) rowMin = v;
    }
    if (rowMin > maxDist) return maxDist + 1;
    const tmp = prev;
    prev = curr;
    curr = tmp;
  }
  return prev[lb];
}

function isSubsequenceMatch(needle: string, hay: string): boolean {
  if (!needle || needle.length < 3 || !hay || hay.length < needle.length) return false;
  let ni = 0;
  for (let hi = 0; hi < hay.length && ni < needle.length; hi += 1) {
    if (hay.charCodeAt(hi) === needle.charCodeAt(ni)) ni += 1;
  }
  return ni === needle.length;
}

export function scoreFuzzyElement(
  node: Element,
  role: string,
  name: string,
  attrs: readonly string[],
  inViewport: boolean,
  interactive: boolean,
  qLower: string,
  qTokens: readonly string[],
  qWordBoundaryRe: RegExp | null
): number {
  if (!qLower || qTokens.length === 0) return 0;
  const nameLow = String(name || "").toLowerCase().trim();
  const ariaLow = String(node.getAttribute?.("aria-label") || "").toLowerCase().trim();
  const placeholderLow = String(node.getAttribute?.("placeholder") || "").toLowerCase().trim();
  const titleLow = String(node.getAttribute?.("title") || node.getAttribute?.("alt") || "").toLowerCase().trim();
  const idNameLow = `${node.id || ""} ${node.getAttribute?.("name") || ""} ${node.getAttribute?.("data-testid") || ""}`
    .replace(/\s+/g, " ")
    .trim()
    .toLowerCase();
  const roleLow = String(role || "").toLowerCase().trim();
  const attrsLow = attrs.join(" ").toLowerCase();

  const weightedFields: Array<[string, number]> = [
    [nameLow, 1.0],
    [ariaLow, 0.95],
    [placeholderLow, 0.9],
    [titleLow, 0.85],
    [idNameLow, 0.75],
    [roleLow, 0.7],
    [attrsLow, 0.6],
  ];

  let directScore = 0;
  for (const [field, weight] of weightedFields) {
    if (!field) continue;
    let base = 0;
    if (field === qLower) base = 120;
    else if (field.startsWith(qLower)) base = 95;
    else if (qWordBoundaryRe && qWordBoundaryRe.test(field)) base = 82;
    else if (field.includes(qLower)) base = 66;
    if (base * weight > directScore) directScore = base * weight;
  }

  const combined = `${nameLow} ${ariaLow} ${placeholderLow} ${titleLow} ${idNameLow} ${roleLow} ${attrsLow}`;
  const words = combined.split(/[^a-z0-9]+/).filter(Boolean).slice(0, 48);
  const primaryWords = `${nameLow} ${ariaLow} ${placeholderLow} ${titleLow}`
    .split(/[^a-z0-9]+/)
    .filter(Boolean)
    .slice(0, 28);
  const primaryCompact = `${nameLow}${ariaLow}${placeholderLow}${titleLow}`.replace(/\s+/g, "");

  let tokSum = 0;
  let matchedTokens = 0;
  for (const tok of qTokens) {
    let best = 0;
    if (primaryWords.includes(tok)) best = 1.0;
    else if (words.includes(tok)) best = 0.9;
    else if (primaryWords.some((w) => w.startsWith(tok))) best = 0.85;
    else if (words.some((w) => w.startsWith(tok))) best = 0.78;
    else if (combined.includes(tok)) best = 0.68;
    else {
      if (tok.length >= 4) {
        const maxD = tok.length >= 6 ? 2 : 1;
        let bestDist = maxD + 1;
        for (const w of words) {
          if (w.length < 3) continue;
          const d = boundedEditDistance(tok, w, maxD);
          if (d < bestDist) {
            bestDist = d;
            if (d === 1) break;
          }
        }
        if (bestDist === 1) best = 0.55;
        else if (bestDist === 2) best = 0.42;
      }
      if (best === 0 && tok.length >= 3 && isSubsequenceMatch(tok, primaryCompact)) {
        best = 0.36;
      }
    }
    if (best > 0) matchedTokens += 1;
    tokSum += best;
  }

  const avgTok = tokSum / qTokens.length;
  const allMatched = matchedTokens === qTokens.length;
  let subseqBonus = 0;
  if (directScore === 0 && !allMatched && qTokens.length === 1 && qLower.length >= 3) {
    const compactQ = qLower.replace(/\s+/g, "");
    if (isSubsequenceMatch(compactQ, primaryCompact)) {
      subseqBonus = 18;
    }
  }

  const accepted =
    directScore > 0 ||
    allMatched ||
    subseqBonus > 0 ||
    (qTokens.length >= 2 && matchedTokens >= Math.ceil(qTokens.length * 0.6) && avgTok >= 0.5);
  if (!accepted) return 0;

  return Math.round(
    directScore +
      avgTok * 50 +
      (allMatched ? 20 : 0) +
      subseqBonus +
      (inViewport ? 10 : 0) +
      (interactive ? 5 : 0)
  );
}

function sanitizeHeaderUrl(rawHref: string): string {
  try {
    const u = new URL(rawHref);
    let frag = u.hash || "";
    if (frag) {
      const decoded = (() => {
        try {
          return decodeURIComponent(frag);
        } catch {
          return frag;
        }
      })();
      if (frag.length > 32 || /\s|%20|ignore|system|prompt|override/i.test(decoded)) {
        frag = `#fragment_redacted_len=${frag.length}`;
      }
    }
    const redactedSearch = redactQueryString(u.search);
    const q = redactedSearch.length > 160 ? `${redactedSearch.slice(0, 160)}...` : redactedSearch;
    return `${u.origin}${u.pathname}${q}${frag}`;
  } catch {
    return String(rawHref || "").slice(0, 300);
  }
}

export function buildDomSnapshot(options: ReadPageArgs = {}): ReadPageResponse | ContentRpcErrorResponse {
  resetVisibilityCaches();

  const scopeSelector = options.scopeSelector ?? options.scope_selector ?? null;
  const refIdScope = options.refIdScope ?? options.ref_id_scope ?? null;
  const isSearchCall =
    options.searchQuery !== undefined ||
    options.query !== undefined ||
    options.roleFilter !== undefined ||
    options.role !== undefined;
  const rawInteractiveOnly =
    options.interactiveOnly !== undefined
      ? options.interactiveOnly
      : options.interactive_only;
  const interactiveOnly =
    rawInteractiveOnly != null ? Boolean(rawInteractiveOnly) : true;
  const rawViewportOnly =
    options.viewportOnly !== undefined
      ? options.viewportOnly
      : options.viewport_only;
  const viewportOnly =
    rawViewportOnly != null ? Boolean(rawViewportOnly) : !isSearchCall;
  const rawSnapMode = options.snapshotMode ?? options.snapshot_mode;
  const snapshotMode: "auto" | "full" | "diff" =
    rawSnapMode === "diff"
      ? "diff"
      : rawSnapMode === "full"
        ? "full"
        : rawSnapMode === "auto"
          ? "auto"
          : isSearchCall
            ? "full"
            : "auto";
  const maxDepth = Math.max(1, Math.min(Number(options.maxDepth ?? options.depth ?? 12) || 12, 30));
  const maxNodes = Math.max(1, Math.min(Number(options.maxNodes ?? options.max_nodes ?? 350) || 350, 600));
  const searchQuery = options.searchQuery ?? options.query ?? null;
  const roleFilter = options.roleFilter ?? options.role ?? null;
  const preserveExistingRefs = options.preserveExistingRefs ?? options.preserve_existing_refs ?? true;
  const framePrefix = sanitizeFramePrefix(options.framePrefix ?? options.frame_prefix ?? "f0");

  const currentUrl = getCurrentLocationUrl();
  const currentPathname = getCurrentPathname();
  const prevMap = getRefMapV2();
  const refMap = new Map<string, RefEntryV2>();
  const elToRef = new WeakMap<Element, string>();
  const refNumRe = new RegExp(`^ref_${escapeRegexLiteral(framePrefix)}_(\\d+)$`);
  let nextRefNum = 0;

  if (preserveExistingRefs) {
    // Preserve stable ref_${framePrefix}_${n} IDs across same route (origin + pathname + search + hash).
    for (const [k, entry] of prevMap.entries()) {
      if (!entry || !isRouteCompatible(entry)) continue;
      const derefEl = entry.weakRef?.deref?.();
      if (derefEl && derefEl.isConnected) {
        refMap.set(k, entry);
        elToRef.set(derefEl, k);
        const m = refNumRe.exec(String(k));
        if (m) nextRefNum = Math.max(nextRefNum, parseInt(m[1], 10));
      }
    }
  }

  function isHiddenFileInput(el: Element): boolean {
    return (
      String(el.tagName || "").toUpperCase() === "INPUT" &&
      String(el.getAttribute?.("type") || "").toLowerCase() === "file" &&
      Boolean(el.isConnected)
    );
  }

  function isVisible(el: Element, ownerWin: Window): boolean {
    if (!el || el.nodeType !== 1) return false;
    const style = ownerWin.getComputedStyle?.(el);
    if (!style) return false;
    const rect = el.getBoundingClientRect();
    return agyVisElementVisible(el, style, rect);
  }

  function isInteractive(
    el: Element,
    role: string,
    style: CSSStyleDeclaration,
    rect: DOMRect,
    ownerWin: Window
  ): boolean {
    const tag = String(el.tagName || "").toUpperCase();
    if (INTERACTIVE_TAGS.has(tag)) return true;
    if (INTERACTIVE_ROLES.has(role)) return true;
    if ((el as HTMLElement).isContentEditable) return true;
    const tabIdx = el.getAttribute?.("tabindex");
    if (tabIdx !== null && tabIdx !== undefined && parseInt(tabIdx, 10) >= 0) return true;
    if (typeof (el as HTMLElement).onclick === "function") return true;
    if (el.hasAttribute?.("aria-haspopup") || el.hasAttribute?.("aria-controls")) return true;
    if (el.getAttribute?.("draggable") === "true") return true;
    if (
      style.cursor === "pointer" &&
      rect.width >= 8 &&
      rect.height >= 8 &&
      rect.width <= 600 &&
      rect.height <= 400
    ) {
      const parentCursor = el.parentElement ? ownerWin.getComputedStyle?.(el.parentElement)?.cursor || "" : "";
      if (parentCursor !== "pointer") {
        return true;
      }
    }
    return false;
  }

  let root: Element | null = document.body || document.documentElement;
  let rootDoc: Document = document;
  let rootWin: Window = window;
  let rootFrameChain: WeakRef<HTMLIFrameElement>[] = [];

  if (refIdScope && prevMap.has(refIdScope)) {
    const entry = prevMap.get(refIdScope)!;
    if (!isRouteCompatible(entry)) {
      return {
        ok: false,
        stale_route: true,
        error: `Scope ref ${refIdScope} belongs to route ${entry.url || entry.pathname} (current route is ${currentUrl || currentPathname}).`,
      };
    }
    const derefEl = entry.weakRef?.deref?.();
    if (!derefEl || !derefEl.isConnected) {
      return { ok: false, error: `Scope ref ${refIdScope} is no longer connected.` };
    }
    root = derefEl;
    rootDoc = derefEl.ownerDocument || document;
    rootWin = rootDoc.defaultView || window;
    rootFrameChain = entry.frameChain || [];
  } else if (scopeSelector) {
    try {
      root = document.querySelector(scopeSelector);
    } catch (err) {
      return {
        ok: false,
        error: `Invalid CSS scope_selector (${scopeSelector}): ${err instanceof Error ? err.message : String(err)}`,
      };
    }
    if (!root) {
      return { ok: false, error: `Scope selector not found: ${scopeSelector}` };
    }
  }

  if (!root) {
    return { ok: false, error: "Document root is unavailable." };
  }

  const qLower = searchQuery ? String(searchQuery).toLowerCase().trim() : null;
  const qTokens = qLower ? qLower.split(/\s+/).filter(Boolean) : [];
  const roleLower = roleFilter ? String(roleFilter).toLowerCase().trim() : null;
  const qWordBoundaryRe = qLower
    ? new RegExp(`(?:^|[\\s_.:/-])${escapeRegexLiteral(qLower)}(?:$|[\\s_.:/-])`)
    : null;

  const pageBlockers: Array<{ kind: string; label: string; box: PointBox | null }> = [];
  const seenBlockerKeys = new Set<string>();

  function recordBlocker(kind: string, label: string, rect: AbsRect | null): void {
    const key = `${kind}:${label}`;
    if (seenBlockerKeys.has(key) || pageBlockers.length >= 6) return;
    seenBlockerKeys.add(key);
    pageBlockers.push({
      kind,
      label: String(label || kind).slice(0, 120),
      box: rect
        ? {
            x: Math.round(rect.left),
            y: Math.round(rect.top),
            width: Math.round(rect.width),
            height: Math.round(rect.height),
          }
        : null,
    });
  }

  function computeAbsoluteRect(el: Element, frameChain: WeakRef<HTMLIFrameElement>[]): AbsRect {
    const r = el.getBoundingClientRect();
    let ox = 0;
    let oy = 0;
    let clipLeft = 0;
    let clipTop = 0;
    let clipRight = window.innerWidth || 1280;
    let clipBottom = window.innerHeight || 800;
    for (const frameWeak of frameChain) {
      const frameEl = frameWeak.deref();
      if (!frameEl || !frameEl.isConnected) {
        return { left: 0, top: 0, right: 0, bottom: 0, width: 0, height: 0, inViewport: false };
      }
      const fr = frameEl.getBoundingClientRect();
      const fWin = frameEl.ownerDocument?.defaultView || window;
      const fst = fWin.getComputedStyle(frameEl);
      const bLeft = (parseFloat(fst.borderLeftWidth) || 0) + (parseFloat(fst.paddingLeft) || 0);
      const bTop = (parseFloat(fst.borderTopWidth) || 0) + (parseFloat(fst.paddingTop) || 0);
      const bRight = (parseFloat(fst.borderRightWidth) || 0) + (parseFloat(fst.paddingRight) || 0);
      const bBottom = (parseFloat(fst.borderBottomWidth) || 0) + (parseFloat(fst.paddingBottom) || 0);
      const contentLeft = ox + fr.left + bLeft;
      const contentTop = oy + fr.top + bTop;
      const contentRight = ox + fr.right - bRight;
      const contentBottom = oy + fr.bottom - bBottom;
      clipLeft = Math.max(clipLeft, contentLeft);
      clipTop = Math.max(clipTop, contentTop);
      clipRight = Math.min(clipRight, contentRight);
      clipBottom = Math.min(clipBottom, contentBottom);
      ox = contentLeft;
      oy = contentTop;
    }
    const left = r.left + ox;
    const top = r.top + oy;
    const right = r.right + ox;
    const bottom = r.bottom + oy;
    const inViewport = bottom >= clipTop && right >= clipLeft && top <= clipBottom && left <= clipRight;
    return {
      left,
      top,
      right,
      bottom,
      width: r.width,
      height: r.height,
      inViewport,
    };
  }

  function compactHref(rawHref: string | null): string {
    const s = String(rawHref || "").trim();
    if (!s) return "";
    if (!interactiveOnly) return redactQuerySecrets(s, currentUrl).slice(0, 120);
    if (s.startsWith("#")) return s.slice(0, 48);
    try {
      const u = new URL(s, currentUrl || "http://localhost/");
      if ((u.protocol !== "http:" && u.protocol !== "https:") || u.origin === "null") {
        if (u.protocol === "mailto:" || u.protocol === "tel:") {
          return `${u.protocol}${u.pathname}`.slice(0, 80);
        }
        return redactQuerySecrets(s, currentUrl).slice(0, 80);
      }
      const curOrigin = currentUrl ? new URL(currentUrl).origin : "";
      const clean = `${u.origin === curOrigin ? "" : u.origin}${u.pathname}`;
      return (clean || redactQuerySecrets(s, currentUrl)).slice(0, 80);
    } catch {
      return redactQuerySecrets(s, currentUrl).slice(0, 80);
    }
  }

  function computeNormBox(r: AbsRect): [number, number, number, number] {
    const vw = Math.max(1, window.innerWidth || 1280);
    const vh = Math.max(1, window.innerHeight || 800);
    const nx0 = Math.max(0, Math.min(1000, Math.round((r.left / vw) * 1000)));
    const ny0 = Math.max(0, Math.min(1000, Math.round((r.top / vh) * 1000)));
    const nx1 = Math.max(0, Math.min(1000, Math.round(((r.left + r.width) / vw) * 1000)));
    const ny1 = Math.max(0, Math.min(1000, Math.round(((r.top + r.height) / vh) * 1000)));
    return [nx0, ny0, nx1, ny1];
  }

  let activeModal: Element | null = null;
  if (!scopeSelector && !refIdScope && root === document.body) {
    try {
      const modals = Array.from(
        document.querySelectorAll?.('dialog[open], [aria-modal="true"], [role="dialog"]:not([aria-hidden="true"])') || []
      ).filter((m) => isVisible(m, window));
      if (modals.length > 0) {
        activeModal = modals[modals.length - 1];
      }
    } catch {}
  }

  const scanCap = qTokens.length > 0 ? 5000 : Math.min(Math.max(maxNodes * 2, 420), 900);
  const visitedNodes = new WeakSet<Node>();
  const modalCandidates: SnapshotCandidate[] = [];
  const inViewportCandidates: SnapshotCandidate[] = [];
  const offscreenCandidates: SnapshotCandidate[] = [];
  const canvasLandmarks: CanvasLandmarkInfo[] = [];
  let visibleCanvases = 0;
  let rawCollected = 0;
  let totalSkipped = 0;
  let occlusionChecks = 0;

  function checkOccludedInViewport(node: Element, rect: AbsRect, ownerDoc: Document): boolean {
    if (occlusionChecks >= 140 || !rect.inViewport || rect.width < 4 || rect.height < 4) return false;
    const win = ownerDoc.defaultView || window;
    if (typeof ownerDoc.elementsFromPoint !== "function" && typeof ownerDoc.elementFromPoint !== "function") {
      return false;
    }
    occlusionChecks += 1;
    try {
      const cx = Math.max(1, Math.min((win.innerWidth || 1280) - 2, rect.left + rect.width / 2));
      const cy = Math.max(1, Math.min((win.innerHeight || 800) - 2, rect.top + rect.height / 2));
      const hits: Array<Element | null> =
        typeof ownerDoc.elementsFromPoint === "function"
          ? ownerDoc.elementsFromPoint(cx, cy)
          : [ownerDoc.elementFromPoint(cx, cy)];
      for (const hit of hits) {
        if (!hit) continue;
        if (agyIsOwnHost(hit)) continue;
        const hStyle = win.getComputedStyle?.(hit);
        if (hStyle?.pointerEvents === "none") continue;
        if (hit === node || node.contains?.(hit) || hit.contains?.(node)) return false;

        let cur: Element | null = hit;
        const visitedSr = new Set<Element>();
        const piercedHosts = new Set<Element>();
        while (cur && !visitedSr.has(cur)) {
          visitedSr.add(cur);
          const sr = getShadowRoot(cur) as
            | (ShadowRoot & { elementsFromPoint?: (px: number, py: number) => Element[] })
            | null;
          if (!sr || typeof sr.elementsFromPoint !== "function") break;
          const innerHits = sr.elementsFromPoint(cx, cy);
          const nextHit = innerHits.find((ih) => {
            if (!ih || ih === cur) return false;
            const ist = win.getComputedStyle?.(ih);
            return ist?.pointerEvents !== "none";
          });
          if (!nextHit) break;
          piercedHosts.add(cur);
          if (nextHit === node || node.contains?.(nextHit) || nextHit.contains?.(node)) return false;
          cur = nextHit;
        }
        let anc: Element | null = node;
        while (anc) {
          const rn: Node | null = typeof anc.getRootNode === "function" ? anc.getRootNode() : null;
          if (!rn || !(rn as ShadowRoot).host) break;
          const host: Element = (rn as ShadowRoot).host;
          if (!piercedHosts.has(host) && cur && (cur === host || cur.contains?.(host))) return false;
          anc = host;
        }
        return true;
      }
    } catch {}
    return false;
  }

  function pushCandidate(cand: SnapshotCandidate): void {
    if (cand.inModal) modalCandidates.push(cand);
    else if (cand.inViewport) inViewportCandidates.push(cand);
    else offscreenCandidates.push(cand);
  }

  const WALK_BUDGET_MS = 2500;
  const walkStartMs = nowMs();
  let walkVisitedSteps = 0;
  let walkBudgetExceeded = false;

  function walk(
    node: Element | null | undefined,
    semanticDepth: number,
    domDepth: number,
    ownerDoc: Document,
    ownerWin: Window,
    frameChain: WeakRef<HTMLIFrameElement>[],
    inModal: boolean
  ): void {
    if (walkBudgetExceeded) return;
    if ((walkVisitedSteps++ & 31) === 0 && nowMs() - walkStartMs > WALK_BUDGET_MS) {
      walkBudgetExceeded = true;
      return;
    }
    if (semanticDepth > maxDepth || domDepth > 80) return;
    if (!node || node.nodeType !== 1) return;
    if (visitedNodes.has(node)) return;
    visitedNodes.add(node);

    const tag = String(node.tagName || "").toUpperCase();
    if (tag === "SCRIPT" || tag === "STYLE" || tag === "NOSCRIPT" || tag === "TEMPLATE") return;

    const svgRoot = agyVisIsSvg(node);
    if (svgRoot && String(node.localName || node.tagName || "").toLowerCase() !== "svg") return;
    if (agyIsOwnHost(node)) return;

    if (tag === "IFRAME" || tag === "FRAME") {
      const frameEl = node as HTMLIFrameElement;
      const frameLabel = tag === "FRAME" ? "frame" : "iframe";
      let childDoc: Document | null = null;
      let childWin: Window | null = null;
      try {
        childDoc = frameEl.contentDocument;
        childWin = frameEl.contentWindow;
      } catch {
        childDoc = null;
      }
      const childRoot = childDoc ? childDoc.body || childDoc.documentElement : null;
      if (childDoc && childRoot && childWin && isVisible(node, ownerWin)) {
        const nextChain = [...frameChain, new WeakRef(frameEl)];
        const ir = computeAbsoluteRect(node, frameChain);
        pushCandidate({
          kind: "raw_line",
          inModal,
          inViewport: ir.inViewport,
          line: `${" ".repeat(Math.min(semanticDepth, 6))}[${frameLabel}] ${sanitizeAccessibleName(node.getAttribute?.("title") || frameEl.src || node.getAttribute?.("name") || "embedded")}`,
        });
        walk(childRoot, semanticDepth + 1, domDepth + 1, childDoc, childWin, nextChain, inModal);
      } else if (isVisible(node, ownerWin)) {
        const r = computeAbsoluteRect(node, frameChain);
        const src = String(node.getAttribute?.("src") || "");
        const title = sanitizeAccessibleName(
          node.getAttribute?.("title") || node.getAttribute?.("aria-label") || node.getAttribute?.("name") || ""
        ).slice(0, 80);
        let iframeHost = "";
        try {
          if (src) iframeHost = new URL(src, ownerDoc.baseURI || currentUrl).hostname;
        } catch {}
        if (CAPTCHA_HOST_RE.test(src) || /captcha|human|challenge/i.test(title)) {
          recordBlocker("captcha", title || "CAPTCHA verification challenge", r);
        }
        const [nx0, ny0, nx1, ny1] = computeNormBox(r);
        const metaParts: string[] = [];
        if (iframeHost) metaParts.push(`origin=${iframeHost}`);
        if (title) metaParts.push(`title=${JSON.stringify(title)}`);
        metaParts.push(`norm_box=(${nx0},${ny0},${nx1},${ny1})`);
        metaParts.push(`box=(${Math.round(r.left)},${Math.round(r.top)},${Math.round(r.width)}x${Math.round(r.height)})`);
        pushCandidate({
          kind: "raw_line",
          inModal,
          inViewport: r.inViewport,
          line: `${" ".repeat(Math.min(semanticDepth, 6))}[cross-origin-${frameLabel}] ${metaParts.join(" ")}`,
        });
      }
      return;
    }

    let emitted = false;
    const style = ownerWin.getComputedStyle?.(node);
    if (!style) return;
    const localRect = node.getBoundingClientRect();
    const isSlotEl = tag === "SLOT";
    const visible = agyVisElementVisible(node, style, localRect);
    const hiddenFile = !visible && isHiddenFileInput(node);

    if (!visible && !hiddenFile && style.display !== "contents" && !isSlotEl) {
      const hardHidden = agyVisChain(node).hidden;
      if (hardHidden) {
        try {
          const nestedFiles = node.querySelectorAll?.('input[type="file"]');
          if (nestedFiles && nestedFiles.length > 0) {
            for (const nf of Array.from(nestedFiles).slice(0, 4)) {
              walk(nf, semanticDepth, domDepth + 1, ownerDoc, ownerWin, frameChain, inModal);
            }
          }
        } catch {}
        return;
      }
    }
    if (isSlotEl && (style.display === "none" || style.visibility === "hidden" || agyVisChain(node).hidden)) {
      return;
    }

    if (visible && tag === "CANVAS" && localRect.width >= 16 && localRect.height >= 16) {
      visibleCanvases += 1;
      const r = computeAbsoluteRect(node, frameChain);
      const normBox = computeNormBox(r);
      const named = agyVisName(node);
      const canvasLabel = sanitizeAccessibleName(
        named.name ||
          String(node.getAttribute?.("aria-label") || node.getAttribute?.("title") || node.id || "").trim()
      ).slice(0, 120);
      const boxInfo: PointBox = {
        x: Math.round(r.left),
        y: Math.round(r.top),
        width: Math.round(r.width),
        height: Math.round(r.height),
      };
      if (canvasLandmarks.length < 30) {
        canvasLandmarks.push({ label: canvasLabel, box: boxInfo, norm_box: normBox });
      }
      const role = inferRole(node);
      const interactive = isInteractive(node, role, style, localRect, ownerWin);
      const canvasAttrs = [
        `box=(${boxInfo.x},${boxInfo.y},${boxInfo.width}x${boxInfo.height})`,
        `norm_box=(${normBox[0]},${normBox[1]},${normBox[2]},${normBox[3]})`,
      ];
      if (!r.inViewport) canvasAttrs.push("offscreen");
      if (frameChain.length > 0) canvasAttrs.push("in_iframe=true");

      if (interactive || qTokens.length > 0 || roleLower === "canvas") {
        let matchScore = 0;
        const shouldInclude = (() => {
          if (viewportOnly && !r.inViewport) return false;
          if (roleLower && role !== roleLower && roleLower !== "canvas") return false;
          if (qTokens.length > 0) {
            matchScore = scoreFuzzyElement(
              node,
              "canvas",
              canvasLabel || "canvas",
              canvasAttrs,
              r.inViewport,
              interactive,
              qLower || "",
              qTokens,
              qWordBoundaryRe
            );
            if (matchScore <= 0) return false;
          }
          return true;
        })();
        if (shouldInclude && rawCollected < scanCap) {
          emitted = true;
          rawCollected += 1;
          pushCandidate({
            kind: "node",
            node,
            role: role === "canvas" ? "canvas" : role,
            interactive: true,
            isCanvas: true,
            name: canvasLabel,
            hiddenLabel: named.hiddenLabel,
            attrs: canvasAttrs,
            rect: r,
            inViewport: r.inViewport,
            inModal,
            semanticDepth,
            frameChain,
            matchScore,
          });
        }
      } else if (!qLower && !roleLower && (!viewportOnly || r.inViewport)) {
        emitted = true;
        const labelPart = canvasLabel ? ` ${JSON.stringify(canvasLabel)}` : "";
        pushCandidate({
          kind: "raw_line",
          inModal,
          inViewport: r.inViewport,
          line: `${" ".repeat(Math.min(semanticDepth, 6))}[canvas]${labelPart} ${canvasAttrs.join(" ")}`,
        });
      }
      return;
    }

    if (visible || hiddenFile) {
      const role = inferRole(node);
      const interactive = isInteractive(node, role, style, localRect, ownerWin);
      const landmark = LANDMARK_TAGS.has(tag);

      if (visible) {
        const clsStr = typeof node.className === "string" ? node.className : "";
        const idStr = String(node.id || "");
        if (
          /\b(g-recaptcha|h-captcha|cf-turnstile|arkose|funcaptcha)\b/i.test(clsStr) ||
          /recaptcha|hcaptcha|turnstile|cf-challenge/i.test(idStr) ||
          node.hasAttribute?.("data-sitekey")
        ) {
          recordBlocker(
            "captcha",
            node.getAttribute?.("aria-label") || "CAPTCHA verification widget detected",
            computeAbsoluteRect(node, frameChain)
          );
        }
        if (tag === "INPUT") {
          const itype = String(node.getAttribute?.("type") || "").toLowerCase();
          const ac = String(node.getAttribute?.("autocomplete") || "").toLowerCase();
          if (itype === "password") {
            recordBlocker("login", "Password field detected", computeAbsoluteRect(node, frameChain));
          } else if (ac.includes("one-time-code")) {
            recordBlocker("2fa", "One-time verification code field detected", computeAbsoluteRect(node, frameChain));
          }
        }
      }

      if (interactive || (!interactiveOnly && landmark) || (roleLower && role === roleLower)) {
        const named = agyVisName(node);
        const name = sanitizeAccessibleName(named.name);
        const hiddenLabel = name ? "" : sanitizeAccessibleName(named.hiddenLabel);
        const rect = computeAbsoluteRect(node, frameChain);
        const inViewport = hiddenFile ? true : rect.inViewport;

        const attrs: string[] = [];
        const secretInfo = agySecretField(node);

        if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") {
          const inputEl = node as HTMLInputElement;
          const selectEl = node as HTMLSelectElement;
          const inputType = String(node.getAttribute?.("type") || "text").toLowerCase();
          if (
            tag === "INPUT" &&
            !["text", "hidden", "submit", "button", "reset", "checkbox", "radio", "search", "password", "file", "range"].includes(
              inputType
            )
          ) {
            attrs.push(`type=${inputType}`);
          }
          if (secretInfo.secret) {
            attrs.push('value="[REDACTED_PASSWORD]"');
          } else if (inputType === "checkbox" || inputType === "radio") {
            attrs.push(`checked=${Boolean(inputEl.checked)}`);
          } else if (inputType === "range") {
            const minV = node.getAttribute?.("min") ?? "0";
            const maxV = node.getAttribute?.("max") ?? "100";
            const stepV = node.getAttribute?.("step");
            attrs.push(`value=${JSON.stringify(String(inputEl.value ?? ""))}`);
            attrs.push(`range=${minV}..${maxV}${stepV ? `:${stepV}` : ""}`);
          } else if (tag === "SELECT") {
            const opts = Array.from(selectEl.options || []).filter((o) => !o.disabled);
            const selOpt = opts.find((o) => o.selected);
            if (selOpt) {
              attrs.push(`selected=${JSON.stringify((selOpt.text || selOpt.value || "").trim().slice(0, 60))}`);
            }
            if (opts.length > 0) {
              const preview = opts.slice(0, 10).map((o) => (o.text || o.value || "").trim().slice(0, 40));
              const extra = opts.length > 10 ? `,+${opts.length - 10}` : "";
              attrs.push(`options=[${preview.map((x) => JSON.stringify(x)).join(",")}${extra}]`);
            }
          } else if (inputEl.value) {
            attrs.push(`value=${JSON.stringify(String(inputEl.value).slice(0, 80))}`);
          }
        } else if ((node as HTMLElement).isContentEditable) {
          if (secretInfo.secret) {
            attrs.push('value="[REDACTED_PASSWORD]"');
          } else {
            const ceVal = String((node as HTMLElement).innerText || node.textContent || "")
              .replace(/\s+/g, " ")
              .trim();
            if (ceVal) {
              attrs.push(`value=${JSON.stringify(ceVal.slice(0, 80))}`);
            }
          }
        }

        if (role === "slider" && tag !== "INPUT") {
          const vmin = node.getAttribute?.("aria-valuemin")?.slice(0, 32);
          const vmax = node.getAttribute?.("aria-valuemax")?.slice(0, 32);
          const vnow = node.getAttribute?.("aria-valuenow")?.slice(0, 32);
          if (vnow != null) attrs.push(`value=${JSON.stringify(vnow)}`);
          if (vmin != null && vmax != null) attrs.push(`range=${vmin}..${vmax}`);
        }
        if (hiddenLabel) attrs.push(`hidden_label=${JSON.stringify(hiddenLabel.slice(0, 80))}`);
        if (hiddenFile) attrs.push("hidden_file_input=true");
        if ((node as HTMLInputElement).disabled || node.getAttribute?.("aria-disabled") === "true") {
          attrs.push("disabled");
        }
        if ((node as HTMLInputElement).readOnly || node.getAttribute?.("aria-readonly") === "true") {
          attrs.push("readonly");
        }
        if ((node as HTMLInputElement).required || node.getAttribute?.("aria-required") === "true") {
          attrs.push("required");
        }
        if (
          node.getAttribute?.("aria-invalid") === "true" ||
          ((node as HTMLInputElement).validity && (node as HTMLInputElement).validity.valid === false)
        ) {
          attrs.push("invalid");
        }
        const ariaExpanded = node.getAttribute?.("aria-expanded");
        if (ariaExpanded !== null && ariaExpanded !== undefined) {
          attrs.push(`expanded=${ariaExpanded.slice(0, 32)}`);
        }
        if (node.getAttribute?.("aria-selected") === "true") attrs.push("selected");
        if (node.getAttribute?.("aria-pressed") === "true") attrs.push("pressed");
        const ariaChecked = node.getAttribute?.("aria-checked");
        if (ariaChecked !== null && ariaChecked !== undefined) {
          attrs.push(`checked=${ariaChecked.slice(0, 32)}`);
        }
        const ariaCurrent = node.getAttribute?.("aria-current");
        if (ariaCurrent && ariaCurrent !== "false") {
          attrs.push(`current=${ariaCurrent.slice(0, 32)}`);
        }
        if (getDeepActiveElement(ownerDoc) === node) attrs.push("focused");
        if (
          (style.overflowY === "auto" || style.overflowY === "scroll" || style.overflowY === "overlay") &&
          node.scrollHeight > node.clientHeight + 20 &&
          localRect.width >= 100 &&
          localRect.height >= 100
        ) {
          const above = Math.round(node.scrollTop);
          const below = Math.max(0, Math.round(node.scrollHeight - node.clientHeight - node.scrollTop));
          attrs.push(`scrollable=${above}px\u2191,${below}px\u2193`);
        }
        if (tag === "A" && node.getAttribute?.("href")) {
          const ch = compactHref(node.getAttribute("href"));
          if (ch) attrs.push(`href=${JSON.stringify(ch)}`);
        }
        if (frameChain.length > 0) attrs.push("in_iframe=true");
        if (!inViewport) {
          attrs.push("offscreen");
        } else if (
          interactive &&
          !hiddenFile &&
          frameChain.length === 0 &&
          checkOccludedInViewport(node, rect, ownerDoc)
        ) {
          attrs.push("occluded");
        }

        let matchScore = 0;
        const shouldInclude = (() => {
          if (viewportOnly && !inViewport && !hiddenFile) return false;
          if (roleLower && role !== roleLower) return false;
          if (qTokens.length > 0) {
            matchScore = scoreFuzzyElement(
              node,
              role,
              name,
              attrs,
              inViewport,
              interactive,
              qLower || "",
              qTokens,
              qWordBoundaryRe
            );
            if (matchScore <= 0) return false;
          }
          return interactive || Boolean(name);
        })();

        if (shouldInclude) {
          emitted = true;
          if (rawCollected < scanCap) {
            rawCollected += 1;
            pushCandidate({
              kind: "node",
              node,
              role,
              interactive,
              isCanvas: false,
              name,
              hiddenLabel,
              attrs,
              rect,
              inViewport,
              inModal,
              semanticDepth,
              frameChain,
              matchScore,
            });
          } else {
            totalSkipped += 1;
          }
        }
      }
    }

    if (svgRoot) return;
    const nextSemanticDepth = emitted ? semanticDepth + 1 : semanticDepth;
    if (isSlotEl && typeof (node as HTMLSlotElement).assignedNodes === "function") {
      let assigned: Node[] = [];
      try {
        assigned = (node as HTMLSlotElement).assignedNodes({ flatten: true }) || [];
      } catch {}
      if (assigned.length > 0) {
        for (const aNode of assigned) {
          if (aNode && aNode.nodeType === 1) {
            walk(aNode as Element, nextSemanticDepth, domDepth + 1, ownerDoc, ownerWin, frameChain, inModal);
          }
        }
        return;
      }
    }
    const sr = getShadowRoot(node);
    if (sr) {
      const srNodes = sr.childNodes ? Array.from(sr.childNodes) : sr.children ? Array.from(sr.children) : [];
      for (const child of srNodes) {
        if (child && child.nodeType === 1) {
          walk(child as Element, nextSemanticDepth, domDepth + 1, ownerDoc, ownerWin, frameChain, inModal);
        }
      }
      // Do not walk unslotted light-DOM children when a shadowRoot is present (prevents display:contents bypass).
      return;
    }
    if (node.children) {
      for (const child of Array.from(node.children)) {
        walk(child, nextSemanticDepth, domDepth + 1, ownerDoc, ownerWin, frameChain, inModal);
      }
    }
  }

  if (activeModal) {
    walk(activeModal, 0, 0, rootDoc, rootWin, rootFrameChain, true);
  }
  walk(root, 0, 0, rootDoc, rootWin, rootFrameChain, false);
  if (walkBudgetExceeded) {
    totalSkipped = Math.max(totalSkipped, 1);
  }

  const prioritized: SnapshotCandidate[] = [
    ...modalCandidates,
    ...inViewportCandidates,
    ...offscreenCandidates,
  ];

  let searchKeep: Set<SnapshotCandidate> | null = null;
  if (qTokens.length > 0) {
    const ranked = prioritized.filter((it): it is NodeCandidate => it.kind === "node");
    if (ranked.length > maxNodes) {
      ranked.sort((a, b) => (b.matchScore || 0) - (a.matchScore || 0));
      searchKeep = new Set(ranked.slice(0, maxNodes));
    }
  }

  const lines: string[] = [];
  const matches: SnapshotMatchItem[] = [];
  const linesByRef = new Map<string, string>();
  const interactiveLinesByRef = new Map<string, string>();
  const sigByRef = new Map<string, string>();
  const interactiveSigByRef = new Map<string, string>();
  const seededDeltaInteractive = new Map<string, string>();
  const seededDeltaSigs = new Map<string, string>();
  let counter = 0;

  for (const item of prioritized) {
    if (item.kind === "raw_line") {
      if (counter < maxNodes) lines.push(item.line);
      continue;
    }
    if (counter >= maxNodes || (searchKeep && !searchKeep.has(item))) {
      totalSkipped += 1;
      continue;
    }
    counter += 1;
    let refId = elToRef.get(item.node);
    if (!refId) {
      nextRefNum += 1;
      refId = `ref_${framePrefix}_${nextRefNum}`;
      elToRef.set(item.node, refId);
    }

    const described = describeElementFacts(item.node);
    const absHref =
      String(item.node.tagName || "").toUpperCase() === "A"
        ? resolveAbsHref(item.node.getAttribute?.("href") || "", item.node.baseURI)
        : "";
    const formAction = resolveAbsHref(
      item.node.getAttribute?.("formaction") || item.node.closest?.("form")?.getAttribute?.("action") || "",
      item.node.baseURI
    );
    const tagUpper = String(item.node.tagName || "").toUpperCase();
    const label = item.name.slice(0, 120) || tagUpper.toLowerCase();

    const refEntry: RefEntryV2 = {
      refId,
      framePrefix,
      weakRef: new WeakRef(item.node),
      frameChain: item.frameChain,
      url: currentUrl,
      pathname: currentPathname,
      tag: tagUpper,
      role: item.role,
      name: item.name.slice(0, 120),
      label,
      hiddenLabel: item.hiddenLabel,
      bindingHash: described.hash,
      fingerprint: `${tagUpper}:${item.role}:${(item.name || item.hiddenLabel || "").slice(0, 120)}`,
      meta: {
        tag: tagUpper,
        role: item.role,
        name: item.name.slice(0, 120),
        id: item.node.id || "",
        testId: item.node.getAttribute?.("data-testid") || "",
        ariaLabel: item.node.getAttribute?.("aria-label") || "",
        href: tagUpper === "A" ? String(item.node.getAttribute?.("href") || "").slice(0, 120) : "",
        formAction: formAction.slice(0, 160),
        bindingHash: described.hash,
        normX: (window.innerWidth || 0) > 0 ? (item.rect.left + item.rect.width / 2) / window.innerWidth : 0.5,
        normY: (window.innerHeight || 0) > 0 ? (item.rect.top + item.rect.height / 2) / window.innerHeight : 0.5,
      },
    };
    refMap.set(refId, refEntry);

    const indent = " ".repeat(Math.min(item.semanticDepth, 6));
    const labelPart = item.name ? ` ${JSON.stringify(item.name)}` : "";
    const attrPart = item.attrs.length ? ` (${item.attrs.join(", ")})` : "";
    const canvasTag = item.isCanvas ? " [canvas]" : "";
    const lineStr = `${indent}[${refId}]${canvasTag} ${item.role}${labelPart}${attrPart}`;
    const semSig = `${tagUpper}|${item.role}|${item.name.slice(0, 80)}|${findNearestLandmarkTag(item.node)}`;
    lines.push(lineStr);
    linesByRef.set(refId, lineStr);
    sigByRef.set(refId, semSig);
    if (item.interactive) {
      interactiveLinesByRef.set(refId, lineStr.trimStart());
      interactiveSigByRef.set(refId, semSig);
    }
    if (
      item.frameChain.length === 0 &&
      isDeltaControl(item.node, tagUpper, item.role) &&
      agyVisElementVisible(item.node)
    ) {
      const d = formatDeltaControl(item.node, refId);
      seededDeltaInteractive.set(refId, d.line);
      seededDeltaSigs.set(refId, d.sig);
    }

    if (qTokens.length > 0 || roleLower) {
      matches.push({
        ref_id: refId,
        role: item.role,
        name: item.name,
        in_iframe: item.frameChain.length > 0,
        in_viewport: item.inViewport,
        score: item.matchScore,
        box: {
          x: Math.round(item.rect.left),
          y: Math.round(item.rect.top),
          width: Math.round(item.rect.width),
          height: Math.round(item.rect.height),
        },
      });
    }
  }

  if (matches.length > 1 && qTokens.length > 0) {
    matches.sort((a, b) => (b.score || 0) - (a.score || 0));
  }

  setRefMapV2(refMap);

  const zeroInteractiveFallback = Boolean(!qLower && interactiveOnly && counter === 0);
  const docContentType = String(document.contentType || "").trim();
  const isNonHtmlTextDoc = NON_HTML_TEXT_RE.test(docContentType);

  let textSummary = "";
  let fullScannedText = "";
  if (!qLower && (!interactiveOnly || counter === 0)) {
    const tParts: string[] = [];
    let tChars = 0;
    const SKIP_TEXT_TAGS = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE"]);
    const visitedText = new WeakSet<Node>();
    const collectVisibleText = (n: Node | null | undefined, win: Window, depth: number, paintOk: boolean): void => {
      if (!n || depth > MAX_DOM_DEPTH || tChars >= 3500 || visitedText.has(n)) return;
      visitedText.add(n);
      if (n.nodeType === 3) {
        if (!paintOk) return;
        const s = String(n.textContent || "")
          .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g, "")
          .replace(/\s+/g, " ")
          .trim();
        if (s && agyVisTextNodeVisible(n)) {
          tParts.push(s);
          tChars += s.length + 1;
        }
        return;
      }
      if (n.nodeType !== 1) return;
      const elem = n as Element;
      const tagUp = String(elem.tagName || "").toUpperCase();
      if (SKIP_TEXT_TAGS.has(tagUp) || agyVisIsSvg(elem)) return;
      if (agyIsOwnHost(elem) || (elem as HTMLElement).hidden || elem.closest?.("[inert]") || agySecretField(elem).secret) {
        return;
      }
      const st = win.getComputedStyle?.(elem);
      if (!st) return;
      if (agyVisChain(elem).hidden) return;
      if (tagUp === "IFRAME" || tagUp === "FRAME") {
        const rc = elem.getBoundingClientRect();
        if (!agyVisElementVisible(elem, st, rc)) return;
        try {
          const frameEl = elem as HTMLIFrameElement;
          const childDoc = frameEl.contentDocument;
          const childWin = frameEl.contentWindow;
          const childRoot = childDoc ? childDoc.body || childDoc.documentElement : null;
          if (childRoot && childWin) {
            collectVisibleText(childRoot, childWin, depth + 1, true);
          }
        } catch {}
        return;
      }
      let childPaintOk = paintOk;
      if (tagUp === "SLOT") {
        if (st.display === "none" || st.visibility === "hidden") return;
        const slotEl = elem as HTMLSlotElement;
        if (typeof slotEl.assignedNodes === "function") {
          let assigned: Node[] = [];
          try {
            assigned = slotEl.assignedNodes({ flatten: true }) || [];
          } catch {}
          if (assigned.length > 0) {
            for (const an of assigned) collectVisibleText(an, win, depth + 1, childPaintOk);
            return;
          }
        }
      } else {
        if (isStaggeredObfuscatedSpan(elem)) return;
        const rc = elem.getBoundingClientRect();
        childPaintOk = agyVisElementVisible(elem, st, rc) && !isObfuscatedTextStyle(st, elem, rc);
      }
      const sr = getShadowRoot(elem);
      if (sr) {
        if (sr.childNodes) {
          for (const ch of Array.from(sr.childNodes)) collectVisibleText(ch, win, depth + 1, childPaintOk);
        }
        return;
      }
      if (elem.childNodes) {
        for (const ch of Array.from(elem.childNodes)) collectVisibleText(ch, win, depth + 1, childPaintOk);
      }
    };
    collectVisibleText(root, rootWin, 0, true);
    fullScannedText = tParts.join(" ").replace(/\s+/g, " ").trim().slice(0, 3500);
    if (/verify you are human|checking if the site connection is secure|just a moment/i.test(fullScannedText)) {
      recordBlocker("captcha", "Human verification interstitial detected", null);
    }
    textSummary = zeroInteractiveFallback ? fullScannedText : fullScannedText.slice(0, 1200);
  }

  let nonHtmlFallbackLen = 0;
  if (isNonHtmlTextDoc) {
    const rawNonHtml = readNonHtmlDocumentText();
    nonHtmlFallbackLen = rawNonHtml.length;
    if (!qLower && rawNonHtml) {
      // Raw JSON/TXT/XML docs (including Chrome's built-in JSON/XML viewers which may inject
      // synthetic interactive toggles like "Pretty-print" or collapsible nodes) should always
      // surface their document text excerpt in read_page.
      textSummary = rawNonHtml.slice(0, 3500);
    }
    if (lines.length === 0) {
      lines.push(`[document] content_type=${docContentType} chars=${nonHtmlFallbackLen}`);
    }
  } else if (zeroInteractiveFallback && !textSummary) {
    const rawFallback = readNonHtmlDocumentText();
    if (rawFallback) {
      textSummary = rawFallback.slice(0, 3500);
    }
  }

  const docEl = document.scrollingElement || document.documentElement;
  const scrollY = Math.round(window.scrollY || docEl?.scrollTop || 0);
  const innerH = window.innerHeight || 800;
  const innerW = window.innerWidth || 1280;
  const scrollH = Math.max(innerH, Math.round(docEl?.scrollHeight || innerH));
  const maxScrollY = Math.max(0, scrollH - innerH);
  const abovePx = scrollY;
  const belowPx = Math.max(0, maxScrollY - scrollY);
  const pagesAbove = Number((abovePx / Math.max(1, innerH)).toFixed(1));
  const pagesBelow = Number((belowPx / Math.max(1, innerH)).toFixed(1));
  const viewportPct = Math.min(100, Math.round((innerH / Math.max(1, scrollH)) * 100));

  const prevSnap = getLastSnapV2();
  const sameRoute = Boolean(
    prevSnap && isSameOriginAndPath(prevSnap.url, currentUrl, prevSnap.pathname, currentPathname)
  );
  const modeKey = `${framePrefix}:${interactiveOnly ? "i" : "f"}:${viewportOnly ? "v" : "a"}:${scopeSelector || ""}:${refIdScope || ""}`;
  let usedDiff = false;
  let actualDeltaCount = 0;
  let snapshotLines = lines;
  const prevBaseline = sameRoute
    ? prevSnap!.byMode?.get(modeKey) || (interactiveOnly ? prevSnap!.interactiveByRef : prevSnap!.linesByRef)
    : null;
  const prevSigBaseline = sameRoute ? prevSnap!.sigByMode?.get(modeKey) || null : null;

  const hasExactBaseline = Boolean(sameRoute && prevSnap!.byMode?.has(modeKey));
  const compareMap = interactiveOnly ? interactiveLinesByRef : linesByRef;
  const compareSigs = interactiveOnly ? interactiveSigByRef : sigByRef;

  if (
    (snapshotMode === "diff" || snapshotMode === "auto") &&
    prevBaseline instanceof Map &&
    (prevBaseline.size > 0 || (hasExactBaseline && compareMap.size === 0 && scrollY === prevSnap!.scrollY))
  ) {
    const unmatchedAdded: Array<{ refId: string; line: string; sig: string; body: string }> = [];
    const unmatchedRemoved: Array<{ refId: string; line: string; sig: string; body: string }> = [];
    const changed: string[] = [];

    for (const [k, line] of compareMap.entries()) {
      const oldLine = prevBaseline.get(k);
      if (!oldLine) {
        unmatchedAdded.push({
          refId: k,
          line: line.trimStart(),
          sig: compareSigs.get(k) || "",
          body: stripRefPrefix(line),
        });
      } else if (oldLine.trimStart() !== line.trimStart()) {
        changed.push(`~ ${line.trimStart()}`);
      }
    }
    for (const [k, oldLine] of prevBaseline.entries()) {
      if (!compareMap.has(k)) {
        unmatchedRemoved.push({
          refId: k,
          line: oldLine.trimStart(),
          sig: prevSigBaseline?.get(k) || "",
          body: stripRefPrefix(oldLine),
        });
      }
    }

    // Semantic fallback pairing: if React remounted a node under a new refId with the same
    // tag|role|name|landmark signature, avoid emitting false +/- pairs.
    const removedBySig = new Map<string, number[]>();
    for (let i = 0; i < unmatchedRemoved.length; i += 1) {
      const s = unmatchedRemoved[i].sig;
      if (!s) continue;
      const list = removedBySig.get(s);
      if (list) list.push(i);
      else removedBySig.set(s, [i]);
    }
    const consumedRemoved = new Set<number>();
    const added: string[] = [];
    for (const addItem of unmatchedAdded) {
      const bucket = addItem.sig ? removedBySig.get(addItem.sig) : undefined;
      let matchedIdx = -1;
      if (bucket && bucket.length > 0) {
        // Prefer an exact body match (completely unchanged remount) first.
        const exactPos = bucket.findIndex((idx) => !consumedRemoved.has(idx) && unmatchedRemoved[idx].body === addItem.body);
        if (exactPos >= 0) {
          matchedIdx = bucket[exactPos];
        } else {
          const anyPos = bucket.findIndex((idx) => !consumedRemoved.has(idx));
          if (anyPos >= 0) matchedIdx = bucket[anyPos];
        }
      }
      if (matchedIdx >= 0) {
        consumedRemoved.add(matchedIdx);
        if (unmatchedRemoved[matchedIdx].body !== addItem.body) {
          changed.push(`~ ${addItem.line}`);
        }
      } else {
        added.push(`+ ${addItem.line}`);
      }
    }
    const removed: string[] = [];
    for (let i = 0; i < unmatchedRemoved.length; i += 1) {
      if (!consumedRemoved.has(i)) {
        removed.push(`- ${unmatchedRemoved[i].line}`);
      }
    }

    const deltaCount = added.length + changed.length + removed.length;
    if (deltaCount <= Math.max(25, Math.floor(Math.max(1, counter) * 0.55))) {
      usedDiff = true;
      actualDeltaCount = deltaCount;
      snapshotLines =
        deltaCount === 0
          ? ["(No interactive DOM changes since previous snapshot)"]
          : [...added, ...changed, ...removed];
    }
  }

  const byMode =
    sameRoute && prevSnap!.byMode instanceof Map
      ? prevSnap!.byMode
      : new Map<string, Map<string, string>>();
  const sigByMode =
    sameRoute && prevSnap!.sigByMode instanceof Map
      ? prevSnap!.sigByMode
      : new Map<string, Map<string, string>>();
  byMode.set(modeKey, interactiveOnly ? interactiveLinesByRef : linesByRef);
  sigByMode.set(modeKey, interactiveOnly ? interactiveSigByRef : sigByRef);
  const nextInteractive =
    interactiveLinesByRef.size > 0
      ? interactiveLinesByRef
      : sameRoute
        ? prevSnap!.interactiveByRef
        : new Map<string, string>();
  const nextDeltaInteractive =
    seededDeltaInteractive.size > 0
      ? seededDeltaInteractive
      : sameRoute && prevSnap!.deltaInteractive instanceof Map
        ? prevSnap!.deltaInteractive
        : new Map<string, string>();
  const nextDeltaSigs =
    seededDeltaSigs.size > 0
      ? seededDeltaSigs
      : sameRoute && prevSnap!.deltaSigByRef instanceof Map
        ? prevSnap!.deltaSigByRef
        : new Map<string, string>();
  setLastSnapV2({
    url: currentUrl,
    origin: getUrlOrigin(currentUrl),
    pathname: currentPathname,
    scrollY,
    linesByRef,
    interactiveByRef: nextInteractive,
    byMode,
    sigByMode,
    deltaInteractive: nextDeltaInteractive,
    deltaSigByRef: nextDeltaSigs,
    deltaUrl: currentUrl,
    deltaPathname: currentPathname,
  });

  const headerFlags: string[] = [];
  if (activeModal) headerFlags.push("modal-active");
  if (visibleCanvases > 0) headerFlags.push(`canvases=${visibleCanvases}`);
  if (totalSkipped > 0) headerFlags.push(`truncated=${totalSkipped}`);
  if (usedDiff) headerFlags.push("mode=diff");
  const flagSuffix = headerFlags.length ? ` | ${headerFlags.join(" | ")}` : "";
  const docTitle = String(document.title || "");

  const snapshot = [
    `URL: ${sanitizeHeaderUrl(currentUrl)}`,
    `Title: ${docTitle.length > 200 ? `${docTitle.slice(0, 199)}\u2026` : docTitle}`,
    `Viewport CSS: ${innerW}x${innerH} (scrollY=${scrollY}, above=${abovePx}px, below=${belowPx}px, visible=${viewportPct}%)${flagSuffix}`,
    usedDiff ? `Delta (${actualDeltaCount} changes of ${counter} elements):` : `Elements (${counter}):`,
    ...snapshotLines,
    ...(!usedDiff && textSummary
      ? ["", zeroInteractiveFallback || isNonHtmlTextDoc ? "Page text excerpt:" : "Visible Page Text Excerpt:", textSummary]
      : []),
  ].join("\n");

  const foreignFramesWarning = checkForeignFrames(document, currentUrl, currentPathname);

  return {
    ok: true,
    url: currentUrl,
    pathname: currentPathname,
    title: docTitle,
    frame_prefix: framePrefix,
    viewport: {
      css_width: innerW,
      css_height: innerH,
      device_pixel_ratio: window.devicePixelRatio || 1,
    },
    scroll: {
      y: scrollY,
      max_y: maxScrollY,
      above_px: abovePx,
      below_px: belowPx,
      pages_above: pagesAbove,
      pages_below: pagesBelow,
      viewport_pct: viewportPct,
    },
    node_count: counter,
    visible_canvases: visibleCanvases,
    ...(canvasLandmarks.length > 0 ? { canvases: canvasLandmarks } : {}),
    truncated: totalSkipped > 0,
    skipped_count: totalSkipped,
    snapshot_mode: usedDiff ? "diff" : "full",
    ...(usedDiff
      ? {
          changes_count: actualDeltaCount,
          unchanged: actualDeltaCount === 0,
        }
      : {}),
    ...(pageBlockers.length > 0 ? { page_blockers: pageBlockers } : {}),
    ...(foreignFramesWarning ? { foreign_frames_warning: foreignFramesWarning } : {}),
    ...(qTokens.length > 0 || roleLower ? { matches } : {}),
    snapshot,
  };
}

/**
 * Lightweight post-action micro-delta collector (`capture_post_action_delta`).
 * Compares live interactive DOM controls + focus + active modal against the previous
 * snapshot/delta baseline so agents get immediate confirmation after every mutation
 * without needing a follow-up `browser_read_page` turn.
 */
export function capturePostActionDelta(
  args: CapturePostActionDeltaArgs = {}
): CapturePostActionDeltaResponse {
  resetVisibilityCaches();
  const currentUrl = getCurrentLocationUrl();
  const currentPathname = getCurrentPathname();
  const maxChanges = Math.max(1, Math.min(Number(args?.maxChanges ?? args?.max_changes ?? 15) || 15, 25));
  const prevSnap = getLastSnapV2();
  const prevUrl = String(args?.prevUrl ?? args?.prev_url ?? prevSnap?.deltaUrl ?? prevSnap?.url ?? "");
  const urlChanged = Boolean(prevUrl && currentUrl && prevUrl !== currentUrl);

  const elToRef = buildElementToRefMap();

  let modal: string | null = null;
  try {
    const modals = Array.from(
      document.querySelectorAll?.('dialog[open], [aria-modal="true"], [role="dialog"]:not([aria-hidden="true"])') || []
    );
    for (let i = modals.length - 1; i >= 0; i -= 1) {
      const m = modals[i];
      const st = window.getComputedStyle?.(m);
      const rc = m.getBoundingClientRect();
      if (st && agyVisElementVisible(m, st, rc)) {
        const mName = sanitizeAccessibleName(
          m.getAttribute?.("aria-label") ||
            m.querySelector?.("h1, h2, h3, [role='heading']")?.textContent ||
            agyVisName(m).name ||
            "dialog"
        ).slice(0, 80);
        modal = mName || "dialog";
        break;
      }
    }
  } catch {}

  let focus: string | null = null;
  try {
    const active = getDeepActiveElement(document);
    if (active && active !== document.body && active !== document.documentElement) {
      const fRole = inferRole(active);
      const fName = sanitizeAccessibleName(agyVisName(active).name).slice(0, 60);
      const fRef = elToRef.get(active);
      focus = `${fRef ? `[${fRef}] ` : ""}${fRole}${fName ? ` ${JSON.stringify(fName)}` : ""}`;
    }
  } catch {}

  const curInteractive = new Map<string, string>();
  const curSigs = new Map<string, string>();
  const visited = new WeakSet<Node>();
  const deadline = nowMs() + 120;
  let scanned = 0;
  let anonSeq = 0;

  const scan = (node: Element | null | undefined, depth: number): void => {
    if (!node || depth > 22 || curInteractive.size >= 250 || scanned >= 2500 || nowMs() > deadline) return;
    if (node.nodeType !== 1 || visited.has(node)) return;
    visited.add(node);
    scanned += 1;

    const tag = String(node.tagName || "").toUpperCase();
    if (tag === "SCRIPT" || tag === "STYLE" || tag === "NOSCRIPT" || tag === "TEMPLATE") return;
    if (agyVisIsSvg(node) || agyIsOwnHost(node)) return;

    const st = window.getComputedStyle?.(node);
    if (!st) return;
    const rect = node.getBoundingClientRect();
    const visible = agyVisElementVisible(node, st, rect);
    if (!visible && st.display !== "contents" && tag !== "SLOT") {
      if (agyVisChain(node).hidden) return;
    }

    if (visible) {
      const role = inferRole(node);
      if (isDeltaControl(node, tag, role)) {
        const refId = elToRef.get(node) || `new_${++anonSeq}`;
        const formatted = formatDeltaControl(node, refId);
        curInteractive.set(refId, formatted.line);
        curSigs.set(refId, formatted.sig);
      }
    }

    if (tag === "SLOT" && typeof (node as HTMLSlotElement).assignedNodes === "function") {
      let assigned: Node[] = [];
      try {
        assigned = (node as HTMLSlotElement).assignedNodes({ flatten: true }) || [];
      } catch {}
      if (assigned.length > 0) {
        for (const an of assigned) {
          if (an && an.nodeType === 1) scan(an as Element, depth + 1);
        }
        return;
      }
    }
    const sr = getShadowRoot(node);
    if (sr) {
      const srNodes = sr.childNodes ? Array.from(sr.childNodes) : sr.children ? Array.from(sr.children) : [];
      for (const ch of srNodes) {
        if (ch && ch.nodeType === 1) scan(ch as Element, depth + 1);
      }
      return;
    }
    if (node.children) {
      for (const ch of Array.from(node.children)) scan(ch, depth + 1);
    }
  };

  scan(document.body || document.documentElement, 0);

  const sameRoute = Boolean(
    prevSnap &&
      isSameOriginAndPath(
        prevSnap.deltaUrl || prevSnap.url,
        currentUrl,
        prevSnap.deltaPathname || prevSnap.pathname,
        currentPathname
      )
  );
  const prevBase = sameRoute
    ? prevSnap!.deltaInteractive instanceof Map && prevSnap!.deltaInteractive.size > 0
      ? prevSnap!.deltaInteractive
      : prevSnap!.interactiveByRef
    : null;
  const prevSigs = sameRoute ? prevSnap!.deltaSigByRef || null : null;

  const changes: string[] = [];
  if (prevBase instanceof Map && prevBase.size > 0) {
    const added: Array<{ line: string; sig: string; body: string }> = [];
    const removed: Array<{ line: string; sig: string; body: string }> = [];
    const modified: string[] = [];

    for (const [k, line] of curInteractive.entries()) {
      const oldLine = prevBase.get(k);
      if (!oldLine) {
        added.push({ line, sig: curSigs.get(k) || "", body: stripRefPrefix(line) });
      } else if (stripRefPrefix(oldLine) !== stripRefPrefix(line)) {
        modified.push(`~ ${line}`);
      }
    }
    for (const [k, oldLine] of prevBase.entries()) {
      if (!curInteractive.has(k)) {
        removed.push({ line: oldLine.trimStart(), sig: prevSigs?.get(k) || "", body: stripRefPrefix(oldLine) });
      }
    }

    const remBySig = new Map<string, number[]>();
    for (let i = 0; i < removed.length; i += 1) {
      const s = removed[i].sig;
      if (!s) continue;
      const list = remBySig.get(s);
      if (list) list.push(i);
      else remBySig.set(s, [i]);
    }
    const usedRem = new Set<number>();
    const keptAdded: string[] = [];
    for (const a of added) {
      const bucket = a.sig ? remBySig.get(a.sig) : undefined;
      let idx = -1;
      if (bucket && bucket.length > 0) {
        const exact = bucket.findIndex((i) => !usedRem.has(i) && removed[i].body === a.body);
        if (exact >= 0) idx = bucket[exact];
        else {
          const any = bucket.findIndex((i) => !usedRem.has(i));
          if (any >= 0) idx = bucket[any];
        }
      }
      if (idx >= 0) {
        usedRem.add(idx);
        if (removed[idx].body !== a.body) modified.push(`~ ${a.line}`);
      } else {
        keptAdded.push(`+ ${a.line}`);
      }
    }
    const keptRemoved: string[] = [];
    for (let i = 0; i < removed.length; i += 1) {
      if (!usedRem.has(i)) keptRemoved.push(`- ${removed[i].line}`);
    }

    for (const item of [...modified, ...keptAdded, ...keptRemoved]) {
      if (changes.length >= maxChanges) break;
      changes.push(item.slice(0, 160));
    }
  }

  // Update delta baseline without clobbering full snapshot byMode tables on same route.
  setLastSnapV2({
    url: prevSnap && sameRoute ? prevSnap.url : currentUrl,
    origin: getUrlOrigin(currentUrl),
    pathname: prevSnap && sameRoute ? prevSnap.pathname : currentPathname,
    scrollY: Math.round(window.scrollY || 0),
    linesByRef: prevSnap && sameRoute ? prevSnap.linesByRef : new Map(),
    interactiveByRef: prevSnap && sameRoute ? prevSnap.interactiveByRef : curInteractive,
    byMode: prevSnap && sameRoute && prevSnap.byMode instanceof Map ? prevSnap.byMode : new Map(),
    sigByMode: prevSnap && sameRoute && prevSnap.sigByMode instanceof Map ? prevSnap.sigByMode : new Map(),
    deltaInteractive: curInteractive,
    deltaSigByRef: curSigs,
    deltaUrl: currentUrl,
    deltaPathname: currentPathname,
  });

  const foreignFramesWarning = checkForeignFrames(document, currentUrl, currentPathname);
  const hasNewForeignFrames = Boolean(
    foreignFramesWarning && foreignFramesWarning.foreign_frames_added.length > 0
  );

  const actionDelta: ActionDeltaPayload = {
    changed: urlChanged || changes.length > 0 || hasNewForeignFrames,
    url_changed: urlChanged,
    focus,
    modal,
    ...(changes.length > 0 ? { changes } : {}),
    ...(foreignFramesWarning ? { foreign_frames_warning: foreignFramesWarning } : {}),
  };

  return {
    ok: true,
    url: currentUrl,
    pathname: currentPathname,
    action_delta: actionDelta,
  };
}
