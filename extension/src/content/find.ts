/**
 * Single Lazy Content Runtime — `find_elements` & `find_text` handlers.
 *
 * - `findElements`: zero-LLM weighted fuzzy scoring via `buildDomSnapshot`.
 * - `findText`: visible page text search (substring + bounded safe regex + smooth scroll),
 *   piercing open & closed Shadow DOM + `<slot>`, masking ALL secrets via canonical `secret_field.ts`.
 */

import type {
  ContentRpcErrorResponse,
  FindElementsArgs,
  FindTextArgs,
  FindTextMatch,
  FindTextResponse,
  ReadPageResponse,
} from "../shared/protocol.js";
import { buildDomSnapshot } from "./dom_snapshot.js";
import { buildElementToRefMap } from "./ref_store.js";
import { agySecretField } from "./secret_field.js";
import {
  agyIsOwnHost,
  agyVisChain,
  agyVisIsSvg,
  agyVisTextNodeVisible,
  agyVisTextVisible,
  getShadowRoot,
  MAX_DOM_DEPTH,
  resetVisibilityCaches,
} from "./visibility.js";

const SKIP_TAGS = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE", "SVG"]);

export function findElements(args: FindElementsArgs = {}): ReadPageResponse | ContentRpcErrorResponse {
  const roleFilter = args.role ?? args.roleFilter ?? null;
  const query = args.query ?? args.searchQuery ?? "";
  const limit = Math.max(1, Math.min(Number(args.limit ?? args.maxNodes ?? 25) || 25, 100));
  const interactiveOnly = args.interactiveOnly ?? args.interactive_only ?? !roleFilter;
  const preserveExistingRefs = args.preserveExistingRefs ?? args.preserve_existing_refs ?? true;
  const framePrefix = args.framePrefix ?? args.frame_prefix;

  return buildDomSnapshot({
    searchQuery: query,
    roleFilter,
    maxNodes: limit,
    interactiveOnly,
    preserveExistingRefs,
    framePrefix,
  });
}

export function findText(args: FindTextArgs): FindTextResponse | ContentRpcErrorResponse {
  resetVisibilityCaches();

  const query = String(args?.query ?? "");
  const useRegex = Boolean(args?.regex);
  const caseSensitive = Boolean(args?.caseSensitive ?? args?.case_sensitive);
  const maxMatches = Math.max(1, Math.min(Number(args?.maxMatches ?? args?.max_matches ?? args?.limit ?? 25) || 25, 100));
  const rawScroll = args?.scrollToMatch ?? args?.scroll_to_match;
  const scrollToMatch =
    rawScroll != null && Number.isFinite(Number(rawScroll)) ? Math.floor(Number(rawScroll)) : null;

  if (!query) {
    return { ok: false, error: "query is required for browser_find_text" };
  }

  let regexObj: RegExp | null = null;
  if (useRegex) {
    if (query.length > 200) {
      return { ok: false, error: "Regex pattern exceeds 200 character limit" };
    }
    if (/(\([^)]*[+*][^)]*\))[+*]/.test(query) || /([+*?])\1/.test(query)) {
      return { ok: false, error: "Unsafe nested quantifier in regex pattern rejected" };
    }
    try {
      regexObj = new RegExp(query, caseSensitive ? "g" : "gi");
    } catch (err) {
      const msgProp = err && typeof err === "object" ? (err as { message?: unknown }).message : undefined;
      const rawMsg = typeof msgProp === "string" ? msgProp : String(err);
      const cleaned = rawMsg.replace(/^(?:SyntaxError:\s*)?Invalid regular expression:\s*/i, "");
      return {
        ok: false,
        error: `Invalid regular expression: ${cleaned}`,
      };
    }
  }

  const elToRef = buildElementToRefMap();

  function findNearestRefId(el: Element | null): string | null {
    let cur: Element | null = el;
    for (let d = 0; cur && d < 6; d += 1) {
      const hit = elToRef.get(cur);
      if (hit) return hit;
      const pNode = cur.parentNode;
      cur = cur.parentElement || (pNode && pNode.nodeType === 11 ? (pNode as ShadowRoot).host : null);
    }
    return null;
  }

  const visited = new WeakSet<Node>();
  const matches: FindTextMatch[] = [];
  let totalMatches = 0;
  let scrollTargetEl: Element | null = null;
  let scannedNodes = 0;
  let scannedChars = 0;
  const MAX_NODES = 8000;
  const MAX_SCAN_CHARS = 250_000;
  const nowMs = (): number =>
    typeof performance !== "undefined" && typeof performance.now === "function" ? performance.now() : Date.now();
  const deadline = nowMs() + 250;
  const needle = caseSensitive ? query : query.toLowerCase();

  function buildSnippet(text: string, startIdx: number, matchLen: number): string {
    const pre = Math.max(0, startIdx - 55);
    const post = Math.min(text.length, startIdx + matchLen + 55);
    let raw = text.slice(pre, post).replace(/\s+/g, " ").trim();
    if (pre > 0) raw = `...${raw}`;
    if (post < text.length) raw = `${raw}...`;
    return raw.slice(0, 220);
  }

  function scanTextNode(textNode: Node, parentEl: Element | null): void {
    const raw = String(textNode.textContent || "");
    if (!raw || !raw.trim()) return;
    if (!agyVisTextNodeVisible(textNode)) return;
    scannedChars += raw.length;

    if (useRegex && regexObj) {
      regexObj.lastIndex = 0;
      let perNode = 0;
      let m: RegExpExecArray | null;
      while ((m = regexObj.exec(raw)) !== null && perNode < 50 && nowMs() <= deadline) {
        perNode += 1;
        const matchedStr = m[0];
        if (!matchedStr) {
          regexObj.lastIndex += 1;
          continue;
        }
        totalMatches += 1;
        if (scrollToMatch != null && totalMatches === scrollToMatch) {
          scrollTargetEl = parentEl;
        }
        if (matches.length < maxMatches) {
          const refId = parentEl ? findNearestRefId(parentEl) : null;
          matches.push({
            index: totalMatches,
            match: matchedStr.slice(0, 160),
            snippet: buildSnippet(raw, m.index, matchedStr.length),
            tag: String(parentEl?.tagName || "text").toLowerCase(),
            ...(refId ? { ref_id: refId } : {}),
          });
        }
      }
      return;
    }

    const hay = caseSensitive ? raw : raw.toLowerCase();
    let pos = 0;
    let perNode = 0;
    while (pos <= hay.length - needle.length && perNode < 50 && nowMs() <= deadline) {
      const idx = hay.indexOf(needle, pos);
      if (idx < 0) break;
      perNode += 1;
      totalMatches += 1;
      if (scrollToMatch != null && totalMatches === scrollToMatch) {
        scrollTargetEl = parentEl;
      }
      if (matches.length < maxMatches) {
        const refId = parentEl ? findNearestRefId(parentEl) : null;
        matches.push({
          index: totalMatches,
          match: raw.slice(idx, idx + needle.length).slice(0, 160),
          snippet: buildSnippet(raw, idx, needle.length),
          tag: String(parentEl?.tagName || "text").toLowerCase(),
          ...(refId ? { ref_id: refId } : {}),
        });
      }
      pos = idx + Math.max(1, needle.length);
    }
  }

  function walk(node: Node | null | undefined, parentEl: Element | null, depth: number): void {
    if (
      !node ||
      depth > MAX_DOM_DEPTH ||
      visited.has(node) ||
      scannedNodes >= MAX_NODES ||
      scannedChars >= MAX_SCAN_CHARS ||
      nowMs() > deadline
    ) {
      return;
    }
    visited.add(node);
    scannedNodes += 1;
    if (node.nodeType === 3) {
      scanTextNode(node, parentEl);
      return;
    }
    if (node.nodeType !== 1) return;
    const elem = node as Element;
    const tagUp = String(elem.tagName || "").toUpperCase();
    if (SKIP_TAGS.has(tagUp) || agyVisIsSvg(elem)) return;
    if (agyIsOwnHost(elem) || agySecretField(elem).secret) return;

    if (tagUp === "SLOT") {
      const st = (elem.ownerDocument?.defaultView || window).getComputedStyle?.(elem);
      if (st && (st.display === "none" || st.visibility === "hidden" || agyVisChain(elem).hidden)) return;
      const slotEl = elem as HTMLSlotElement;
      if (typeof slotEl.assignedNodes === "function") {
        let assigned: Node[] = [];
        try {
          assigned = slotEl.assignedNodes({ flatten: true }) || [];
        } catch {}
        if (assigned.length > 0) {
          for (const an of assigned) walk(an, parentEl || elem, depth + 1);
          return;
        }
      }
    } else if (!agyVisTextVisible(elem)) {
      return;
    }

    const sr = getShadowRoot(elem);
    if (sr && sr.childNodes) {
      for (const ch of Array.from(sr.childNodes)) walk(ch, elem, depth + 1);
    }
    if (elem.childNodes) {
      for (const ch of Array.from(elem.childNodes)) walk(ch, elem, depth + 1);
    }
  }

  const root = document.body || document.documentElement;
  if (root) walk(root, root, 0);

  let scrolledTo: number | null = null;
  if (scrollToMatch != null && scrollTargetEl) {
    const target = scrollTargetEl as Element;
    if (typeof target.scrollIntoView === "function") {
      try {
        target.scrollIntoView({ behavior: "smooth", block: "center", inline: "nearest" });
        scrolledTo = scrollToMatch;
      } catch {
        try {
          target.scrollIntoView(true);
          scrolledTo = scrollToMatch;
        } catch {}
      }
    }
  }

  return {
    ok: true,
    total_matches: totalMatches,
    matches,
    scrolled_to: scrolledTo,
    truncated: totalMatches > matches.length,
  };
}
