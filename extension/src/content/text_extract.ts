/**
 * Single Lazy Content Runtime — Readable Page Text (`get_page_text`) handler.
 *
 * Pierces BOTH open and closed Shadow DOM + `<slot>` + same-origin iframes,
 * counts `visible_images` AND `visible_canvases`, and masks all secret fields
 * via canonical `secret_field.ts`.
 */

import type {
  ContentRpcErrorResponse,
  GetPageTextArgs,
  GetPageTextResponse,
} from "../shared/protocol.js";
import { getCurrentLocationUrl } from "./ref_store.js";
import { agySecretField } from "./secret_field.js";
import {
  agyIsOwnHost,
  agyVisChain,
  agyVisElementVisible,
  agyVisIsSvg,
  agyVisName,
  agyVisTextNodeVisible,
  getShadowRoot,
  isObfuscatedTextStyle,
  isStaggeredObfuscatedSpan,
  MAX_DOM_DEPTH,
  readTextAsShown,
  resetVisibilityCaches,
} from "./visibility.js";

const SKIP_TAGS = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE"]);
const INVISIBLE_CONTROL_CHARS_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;

export function extractPageText(
  options: GetPageTextArgs & { readonly earlyStop?: boolean } = {}
): GetPageTextResponse | ContentRpcErrorResponse {
  resetVisibilityCaches();

  const rawMax = Number(options.maxChars ?? options.max_chars);
  const maxChars =
    Number.isFinite(rawMax) && rawMax > 0
      ? Math.max(500, Math.min(Math.floor(rawMax), 36_000))
      : 8_000;
  const rawOffset = Number(options.offset);
  const offset = Number.isFinite(rawOffset) && rawOffset > 0 ? Math.floor(rawOffset) : 0;
  const rawQuery = typeof options.query === "string" ? options.query.trim() : "";
  const query = rawQuery.length > 0 ? rawQuery.slice(0, 200) : "";
  const scopeSelector = options.scopeSelector ?? options.scope_selector ?? null;

  let root: Element | null = document.body || document.documentElement;
  if (scopeSelector) {
    try {
      root = document.querySelector(scopeSelector);
    } catch (err) {
      return {
        ok: false,
        error: `Invalid scope_selector (${scopeSelector}): ${err instanceof Error ? err.message : String(err)}`,
      };
    }
    if (!root) {
      return { ok: false, error: `Scope selector not found: ${scopeSelector}` };
    }
  }
  if (!root) {
    return { ok: false, error: "Document root is unavailable." };
  }

  const blocks: string[] = [];
  let collectedChars = 0;
  let walkStoppedEarly = false;
  let visibleImages = 0;
  let visibleCanvases = 0;
  const walkLimit =
    options.earlyStop && !query && offset === 0
      ? Math.min(500_000, maxChars + 512)
      : Math.min(500_000, Math.max(200_000, offset + maxChars + 4_000));

  function pushBlock(chunk: string): void {
    if (!chunk) return;
    if (collectedChars >= walkLimit) {
      walkStoppedEarly = true;
      return;
    }
    blocks.push(chunk);
    collectedChars += chunk.length + 1;
  }

  function collectInlineVisibleText(el: Element, _ownerWin: Window, cap = 600): string {
    return readTextAsShown(el, cap);
  }

  function renderTableMarkdown(tableEl: Element, ownerWin: Window): string {
    const rows = Array.from(tableEl.querySelectorAll?.("tr") || []).slice(0, 80);
    const mdRows: string[] = [];
    let hasHeader = false;
    for (let rIdx = 0; rIdx < rows.length; rIdx += 1) {
      const tr = rows[rIdx];
      const trSt = ownerWin.getComputedStyle?.(tr);
      if (trSt && (trSt.display === "none" || trSt.visibility === "hidden")) continue;
      const cells = Array.from(tr.children || []).filter((c) => {
        const ct = String(c.tagName || "").toUpperCase();
        return ct === "TH" || ct === "TD";
      });
      if (cells.length === 0) continue;
      const texts = cells.map((c) => {
        const cSt = ownerWin.getComputedStyle?.(c);
        if (!cSt || (c as HTMLElement).hidden || agyVisChain(c).hidden) return "";
        return collectInlineVisibleText(c, ownerWin, 220).replace(/\|/g, "\\|");
      });
      if (texts.every((t) => !t)) continue;
      mdRows.push(`| ${texts.join(" | ")} |`);
      if (!hasHeader && (rIdx === 0 || cells.every((c) => String(c.tagName || "").toUpperCase() === "TH"))) {
        hasHeader = true;
        mdRows.push(`| ${texts.map(() => "---").join(" | ")} |`);
      }
    }
    return mdRows.length ? `\n${mdRows.join("\n")}\n` : "";
  }

  const visited = new WeakSet<Node>();
  function walkText(node: Node | null | undefined, ownerWin: Window, depth: number, paintOk: boolean): void {
    if (!node || depth > MAX_DOM_DEPTH || visited.has(node)) return;
    if (collectedChars >= walkLimit) {
      walkStoppedEarly = true;
      return;
    }
    visited.add(node);
    if (node.nodeType === 3) {
      if (!paintOk) return;
      const t = String(node.textContent || "")
        .replace(INVISIBLE_CONTROL_CHARS_RE, "")
        .replace(/\s+/g, " ")
        .trim();
      if (t && agyVisTextNodeVisible(node)) {
        pushBlock(t);
      }
      return;
    }
    if (node.nodeType !== 1) return;
    const elem = node as Element;
    const tagUp = String(elem.tagName || "").toUpperCase();
    if (SKIP_TAGS.has(tagUp) || agyVisIsSvg(elem)) return;
    if (agyIsOwnHost(elem) || (elem as HTMLElement).hidden || elem.closest?.("[inert]")) return;
    if (agySecretField(elem).secret) return;

    const style = ownerWin.getComputedStyle?.(elem);
    if (!style) return;

    // Prune only genuinely subtree-hiding ancestors (display:none, opacity:0, clip-path, overflow:hidden 1x1, etc.)
    // Never prune descendants solely because a container sets font-size:0 or color:transparent.
    if (agyVisChain(elem).hidden) return;

    let childPaintOk = paintOk;
    if (tagUp === "SLOT") {
      if (style.display === "none" || style.visibility === "hidden") return;
      const slotEl = elem as HTMLSlotElement;
      if (typeof slotEl.assignedNodes === "function") {
        let assigned: Node[] = [];
        try {
          assigned = slotEl.assignedNodes({ flatten: true }) || [];
        } catch {}
        if (assigned.length > 0) {
          for (const an of assigned) {
            if (collectedChars >= walkLimit) {
              walkStoppedEarly = true;
              break;
            }
            walkText(an, ownerWin, depth + 1, childPaintOk);
          }
          return;
        }
      }
    } else if (tagUp === "BR") {
      if (style.visibility !== "hidden" && collectedChars < walkLimit) {
        pushBlock("\n");
      }
      return;
    } else if (tagUp === "IMG" || tagUp === "CANVAS" || tagUp === "IFRAME" || tagUp === "FRAME") {
      if (!agyVisElementVisible(elem, style)) return;
    } else {
      if (isStaggeredObfuscatedSpan(elem)) return;
      const rc = elem.getBoundingClientRect();
      childPaintOk = agyVisElementVisible(elem, style, rc) && !isObfuscatedTextStyle(style, elem, rc);
    }

    if (tagUp === "IFRAME" || tagUp === "FRAME") {
      try {
        const frameEl = elem as HTMLIFrameElement;
        const childDoc = frameEl.contentDocument;
        const childRoot = childDoc?.body || childDoc?.documentElement;
        if (childRoot && frameEl.contentWindow) {
          walkText(childRoot, frameEl.contentWindow, depth + 1, true);
        }
      } catch {}
      return;
    }

    if (tagUp === "IMG") {
      const r = elem.getBoundingClientRect();
      if (r.width >= 90 && r.height >= 70) {
        visibleImages += 1;
        const alt = String(elem.getAttribute?.("alt") || "").trim();
        if (alt && alt.toLowerCase() !== "image") {
          pushBlock(`[Image: ${alt.slice(0, 140)}]`);
        } else {
          pushBlock("[Image]");
        }
      }
      return;
    }

    if (tagUp === "CANVAS") {
      const r = elem.getBoundingClientRect();
      if (r.width >= 16 && r.height >= 16) {
        visibleCanvases += 1;
        const lbl =
          agyVisName(elem).name ||
          String(elem.getAttribute?.("aria-label") || elem.getAttribute?.("title") || "").trim();
        const dims = `${Math.round(r.width)}x${Math.round(r.height)}`;
        pushBlock(lbl ? `[Canvas: ${lbl.slice(0, 120)} (${dims})]` : `[Canvas (${dims})]`);
      }
      return;
    }

    if (tagUp === "TABLE") {
      const md = renderTableMarkdown(elem, ownerWin);
      if (md) pushBlock(md);
      return;
    }

    if (/^H[1-6]$/.test(tagUp)) {
      const h = collectInlineVisibleText(elem, ownerWin, 300);
      if (h) pushBlock(`\n## ${h}\n`);
      return;
    }

    const sr = getShadowRoot(elem);
    if (sr && sr.childNodes) {
      for (const child of Array.from(sr.childNodes)) {
        if (collectedChars >= walkLimit) {
          walkStoppedEarly = true;
          break;
        }
        walkText(child, ownerWin, depth + 1, childPaintOk);
      }
    }
    if (elem.childNodes) {
      for (const child of Array.from(elem.childNodes)) {
        if (collectedChars >= walkLimit) {
          walkStoppedEarly = true;
          break;
        }
        walkText(child, ownerWin, depth + 1, childPaintOk);
      }
    }
    if (
      collectedChars < walkLimit &&
      ["P", "DIV", "LI", "TR", "SECTION", "ARTICLE", "BR"].includes(tagUp)
    ) {
      pushBlock("\n");
    }
  }

  walkText(root, window, 0, true);
  let raw = blocks
    .join(" ")
    .replace(/[ \t]+\n/g, "\n")
    .replace(/\n[ \t]+/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();

  if (
    raw.length === 0 &&
    /^(?:application\/(?:[\w.+-]+\+)?json|text\/plain|application\/xml|text\/xml)$/i.test(
      String(document.contentType || "").trim()
    )
  ) {
    const preEl = document.body?.querySelector?.("pre") || null;
    if (preEl && !agyIsOwnHost(preEl)) {
      raw = String(preEl.textContent || "").trim();
    } else if (document.body) {
      raw = String(
        (document.body as HTMLElement).innerText || document.body.textContent || ""
      ).trim();
    } else if (document.documentElement) {
      raw = String(document.documentElement.textContent || "").trim();
    }
  }

  let workingText = raw;
  let queryMatches: number | undefined;
  if (query) {
    const qLower = query.toLowerCase();
    const paragraphs = raw
      .split(/\n+/)
      .map((line) => line.trim())
      .filter(Boolean);
    const matchIndices: number[] = [];
    for (let i = 0; i < paragraphs.length; i += 1) {
      if (paragraphs[i].toLowerCase().includes(qLower)) {
        matchIndices.push(i);
      }
    }
    queryMatches = matchIndices.length;
    if (matchIndices.length === 0) {
      workingText = "";
    } else {
      const matchSet = new Set<number>(matchIndices);
      const keepSet = new Set<number>();
      for (const idx of matchIndices) {
        if (idx > 0) keepSet.add(idx - 1);
        keepSet.add(idx);
        if (idx + 1 < paragraphs.length) keepSet.add(idx + 1);
      }
      const keptSorted = Array.from(keepSet).sort((a, b) => a - b);
      // Fixed context cap (always < min maxChars=500) so query + offset pagination
      // produces an identical workingText regardless of per-page maxChars.
      const ctxCap = 280;
      const parts: string[] = [];
      let prevIdx = -1;
      for (const idx of keptSorted) {
        if (prevIdx >= 0 && idx > prevIdx + 1) {
          parts.push("...");
        }
        let para = paragraphs[idx];
        if (!matchSet.has(idx) && para.length > ctxCap) {
          const precedesMatch = matchSet.has(idx + 1);
          const followsMatch = matchSet.has(idx - 1);
          if (precedesMatch && !followsMatch) {
            const headLen = Math.max(20, Math.floor(ctxCap / 2));
            const tailLen = Math.max(20, ctxCap - headLen);
            para = `${para.slice(0, headLen).trimEnd()} ... ${para.slice(para.length - tailLen).trimStart()}`;
          } else {
            para = `${para.slice(0, ctxCap).trimEnd()}...`;
          }
        }
        parts.push(para);
        prevIdx = idx;
      }
      workingText = parts.join("\n");
    }
  }

  const totalChars = workingText.length;
  const outText = offset < totalChars ? workingText.slice(offset, offset + maxChars) : "";
  const returnedChars = outText.length;
  const hasMore = (walkStoppedEarly && !query) || offset + returnedChars < totalChars;
  const nextOffset = hasMore ? offset + returnedChars : null;
  const docEl = document.scrollingElement || document.documentElement;
  return {
    ok: true,
    url: getCurrentLocationUrl(),
    title: String(document.title || ""),
    char_count: returnedChars,
    total_chars: totalChars,
    offset,
    returned_chars: returnedChars,
    has_more: hasMore,
    next_offset: nextOffset,
    truncated: hasMore,
    ...(hasMore ? { total_char_count: totalChars } : {}),
    ...(queryMatches !== undefined ? { query_matches: queryMatches } : {}),
    visible_images: visibleImages,
    visible_canvases: visibleCanvases,
    scroll_y: Math.round(window.scrollY || docEl?.scrollTop || 0),
    scroll_height: Math.round(docEl?.scrollHeight || 0),
    viewport_height: Math.round(window.innerHeight || 0),
    text: outText,
  } as GetPageTextResponse;
}
