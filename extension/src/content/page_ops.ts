/**
 * Single Lazy Content Runtime — Canonical Page Operations (`page_ops.ts`).
 *
 * Ports every remaining in-page operation from the retired `extension/lib/snapshot.js`
 * using ONLY the canonical TS modules (`secret_field.ts`, `visibility.ts`,
 * `binding_facts.ts`, `ref_store.ts`) — ZERO duplicate inline helper blocks!
 */

import type {
  CollectSecretFieldValuesResponse,
  ContentRpcErrorResponse,
  EnsureRefFocusedArgs,
  EnsureRefFocusedResponse,
  FallbackDomScrollArgs,
  FallbackDomScrollResponse,
  FindAriaOptionArgs,
  FindAriaOptionResponse,
  HitTestPointArgs,
  HitTestPointResponse,
  InjectImageUploadArgs,
  InjectImageUploadResponse,
  IsActiveElementSensitiveResponse,
  MeasureScrollStateArgs,
  MeasureScrollStateResponse,
  PasteRichTextArgs,
  PasteRichTextResponse,
  ReadRefValueArgs,
  ReadRefValueResponse,
  RenderSomOverlayArgs,
  RenderSomOverlayResponse,
  ResolveSelectorBoxArgs,
  ResolveSelectorBoxResponse,
  SomLegendItem,
  TagFileInputArgs,
  TagFileInputResponse,
  WaitConditionArgs,
  WaitConditionResponse,
} from "../shared/protocol.js";
import { inferRole } from "./binding_facts.js";
import {
  getCurrentLocationUrl,
  getCurrentPathname,
  getRefMapV2,
  lookupRefEntryAny,
  type LegacyRefEntryLike,
  type RefEntryV2,
} from "./ref_store.js";
import { agySecretField } from "./secret_field.js";
import {
  agyIsOwnHost,
  agyVisElementVisible,
  agyVisName,
  getShadowRoot,
  resetVisibilityCaches,
} from "./visibility.js";

const SOM_HOST_KEY = Symbol.for("agy.som_host.v1");
const OWN_HOSTS_KEY = Symbol.for("agy.own_hosts.v1");
const UPLOAD_INPUT_KEY = Symbol.for("agy.last_upload_input.v1");

function nowMs(): number {
  return typeof performance !== "undefined" && typeof performance.now === "function"
    ? performance.now()
    : Date.now();
}

function frameContentOffset(frameEl: Element): [number, number] {
  const fr = frameEl.getBoundingClientRect();
  const fWin = frameEl.ownerDocument?.defaultView || window;
  let bl = Number((frameEl as HTMLElement).clientLeft) || 0;
  let bt = Number((frameEl as HTMLElement).clientTop) || 0;
  let pl = 0;
  let pt = 0;
  try {
    const fst = fWin.getComputedStyle(frameEl);
    if (!bl) bl = parseFloat(fst.borderLeftWidth) || 0;
    if (!bt) bt = parseFloat(fst.borderTopWidth) || 0;
    pl = parseFloat(fst.paddingLeft) || 0;
    pt = parseFloat(fst.paddingTop) || 0;
  } catch {}
  return [fr.left + bl + pl, fr.top + bt + pt];
}

function deepElementFromPoint(px: number, py: number, maxDepth = 12): { el: Element | null; doc: Document } {
  let doc: Document = document;
  let cx = Number(px);
  let cy = Number(py);
  let el: Element | null = typeof doc.elementFromPoint === "function" ? doc.elementFromPoint(cx, cy) : null;
  if (el && agyIsOwnHost(el)) {
    const list = typeof doc.elementsFromPoint === "function" ? doc.elementsFromPoint(cx, cy) : [];
    el = list.find((n) => !agyIsOwnHost(n)) || null;
  }
  for (let depth = 0; depth < maxDepth && el; depth += 1) {
    const sr = getShadowRoot(el);
    if (sr && typeof sr.elementFromPoint === "function") {
      const inner = sr.elementFromPoint(cx, cy);
      if (inner && inner !== el) {
        el = inner;
        continue;
      }
    }
    if (String(el.tagName || "").toUpperCase() === "IFRAME") {
      try {
        const cdoc = (el as HTMLIFrameElement).contentDocument;
        if (cdoc) {
          const [fx, fy] = frameContentOffset(el);
          cx -= fx;
          cy -= fy;
          doc = cdoc;
          el = typeof doc.elementFromPoint === "function" ? doc.elementFromPoint(cx, cy) : null;
          continue;
        }
      } catch {
        break;
      }
    }
    break;
  }
  return { el, doc };
}

function isInsideOwnHost(node: Node | null | undefined): boolean {
  let cur: Node | null | undefined = node;
  for (let d = 0; cur && d < 32; d += 1) {
    if (agyIsOwnHost(cur)) return true;
    const elem = cur as Element;
    const pn = cur.parentNode;
    cur = elem.parentElement || (pn && pn.nodeType === 11 ? (pn as ShadowRoot).host : null);
  }
  return false;
}

// ---------------------------------------------------------------------------
// 1. measureScrollState (`measure_scroll_state`)
// ---------------------------------------------------------------------------

export function measureScrollState(args: MeasureScrollStateArgs = {}): MeasureScrollStateResponse {
  const x = Number(args.x ?? 0);
  const y = Number(args.y ?? 0);
  const deltaX = Number(args.deltaX ?? args.delta_x ?? 0);
  const deltaY = Number(args.deltaY ?? args.delta_y ?? 650);
  const preferVertical = Math.abs(deltaY) >= Math.abs(deltaX);

  function findScrollableAt(px: number, py: number): Element | null {
    let el = deepElementFromPoint(px, py, 10).el;
    while (el && el !== el.ownerDocument?.documentElement) {
      const win = el.ownerDocument?.defaultView || window;
      const st = win.getComputedStyle(el);
      const oy = st.overflowY;
      const ox = st.overflowX;
      const canY = (oy === "auto" || oy === "scroll" || oy === "overlay") && el.scrollHeight > el.clientHeight + 8;
      const canX = (ox === "auto" || ox === "scroll" || ox === "overlay") && el.scrollWidth > el.clientWidth + 8;
      if (preferVertical ? canY : canX) return el;
      if (el === el.ownerDocument?.body) break;
      const rn = typeof el.getRootNode === "function" ? (el.getRootNode() as ShadowRoot | Document) : null;
      el = el.parentElement || (rn && "host" in rn ? rn.host : null) || null;
    }

    // Fallback for 100vh overflow:hidden SPAs (X, Jira, Notion, Gmail, Slack): largest visible scrollable pane
    const docEl = document.scrollingElement || document.documentElement;
    const windowCanScroll = preferVertical
      ? (docEl?.scrollHeight || 0) > window.innerHeight + 8
      : (docEl?.scrollWidth || 0) > window.innerWidth + 8;
    if (!windowCanScroll && typeof document.querySelectorAll === "function") {
      let best: Element | null = null;
      let bestArea = window.innerWidth * window.innerHeight * 0.2;
      const candidates = document.querySelectorAll("main, [role='main'], section, div");
      const limit = Math.min(candidates.length, 300);
      for (let i = 0; i < limit; i += 1) {
        const c = candidates[i];
        if (!c || agyIsOwnHost(c)) continue;
        const r = c.getBoundingClientRect();
        const area = r.width * r.height;
        if (area <= bestArea || r.width < 120 || r.height < 120) continue;
        const st = window.getComputedStyle(c);
        const canY =
          (st.overflowY === "auto" || st.overflowY === "scroll" || st.overflowY === "overlay") &&
          c.scrollHeight > c.clientHeight + 16;
        const canX =
          (st.overflowX === "auto" || st.overflowX === "scroll" || st.overflowX === "overlay") &&
          c.scrollWidth > c.clientWidth + 16;
        if (preferVertical ? canY : canX) {
          best = c;
          bestArea = area;
        }
      }
      if (best) return best;
    }
    return null;
  }

  const container = findScrollableAt(x, y);
  if (container) {
    const r = container.getBoundingClientRect();
    let ox = 0;
    let oy = 0;
    try {
      let w: Window | null | undefined = container.ownerDocument?.defaultView;
      for (let d = 0; w && w !== window && d < 10; d += 1) {
        const fe: Element | null = w.frameElement;
        if (!fe) break;
        const [fx, fy] = frameContentOffset(fe);
        ox += fx;
        oy += fy;
        w = fe.ownerDocument?.defaultView;
      }
    } catch {}
    const maxY = Math.max(0, container.scrollHeight - container.clientHeight);
    const maxX = Math.max(0, container.scrollWidth - container.clientWidth);
    const curY = Math.round(container.scrollTop);
    const belowY = Math.max(0, Math.round(maxY - curY));
    return {
      ok: true,
      container: `${String(container.tagName || "").toLowerCase()}${container.id ? `#${container.id}` : ""}`,
      container_point: {
        x: Math.round(Math.max(10, Math.min(window.innerWidth - 10, ox + r.left + r.width / 2))),
        y: Math.round(Math.max(10, Math.min(window.innerHeight - 10, oy + r.top + r.height / 2))),
      },
      x: Math.round(container.scrollLeft),
      y: curY,
      scroll_height: Math.round(container.scrollHeight),
      viewport_height: Math.round(container.clientHeight),
      scroll_width: Math.round(container.scrollWidth),
      viewport_width: Math.round(container.clientWidth),
      max_scroll_y: Math.round(maxY),
      max_scroll_x: Math.round(maxX),
      pixels_above: curY,
      pixels_below: belowY,
      pages_above: Number((curY / Math.max(1, container.clientHeight)).toFixed(1)),
      pages_below: Number((belowY / Math.max(1, container.clientHeight)).toFixed(1)),
    };
  }

  const docEl = document.scrollingElement || document.documentElement;
  const maxY = Math.max(0, (docEl?.scrollHeight || 0) - window.innerHeight);
  const maxX = Math.max(0, (docEl?.scrollWidth || 0) - window.innerWidth);
  const curY = Math.round(window.scrollY || docEl?.scrollTop || 0);
  const belowY = Math.max(0, Math.round(maxY - curY));
  return {
    ok: true,
    container: "window",
    x: Math.round(window.scrollX || docEl?.scrollLeft || 0),
    y: curY,
    scroll_height: Math.round(docEl?.scrollHeight || 0),
    viewport_height: Math.round(window.innerHeight || 0),
    scroll_width: Math.round(docEl?.scrollWidth || 0),
    viewport_width: Math.round(window.innerWidth || 0),
    max_scroll_y: Math.round(maxY),
    max_scroll_x: Math.round(maxX),
    pixels_above: curY,
    pixels_below: belowY,
    pages_above: Number((curY / Math.max(1, window.innerHeight)).toFixed(1)),
    pages_below: Number((belowY / Math.max(1, window.innerHeight)).toFixed(1)),
  };
}

// ---------------------------------------------------------------------------
// 2. fallbackDomScroll (`fallback_dom_scroll`)
// ---------------------------------------------------------------------------

export function fallbackDomScroll(
  args: FallbackDomScrollArgs = {}
): FallbackDomScrollResponse | Promise<FallbackDomScrollResponse> {
  const x = Number(args.x ?? 0);
  const y = Number(args.y ?? 0);
  const rawDx = Number(args.deltaX ?? args.delta_x ?? 0);
  const rawDy = Number(args.deltaY ?? args.delta_y ?? 0);
  const opts = (args.options && typeof args.options === "object" ? args.options : args) as Record<string, unknown>;
  const preferVertical = Math.abs(rawDy) >= Math.abs(rawDx);

  const hit = deepElementFromPoint(x, y, 10);
  let el = hit.el;
  const doc = hit.doc;

  let scrollTarget: { scrollBy: (o: ScrollToOptions) => void } | null = null;
  let targetKind: "container" | "window" | "iframe_window" = doc === document ? "window" : "iframe_window";
  while (el && el !== el.ownerDocument?.documentElement) {
    const win = el.ownerDocument?.defaultView || window;
    const st = win.getComputedStyle(el);
    const oy = st.overflowY;
    const ox = st.overflowX;
    const canY = (oy === "auto" || oy === "scroll" || oy === "overlay") && el.scrollHeight > el.clientHeight + 8;
    const canX = (ox === "auto" || ox === "scroll" || ox === "overlay") && el.scrollWidth > el.clientWidth + 8;
    if (preferVertical ? canY : canX) {
      scrollTarget = el;
      targetKind = "container";
      break;
    }
    if (el === el.ownerDocument?.body) break;
    const rn = typeof el.getRootNode === "function" ? (el.getRootNode() as ShadowRoot | Document) : null;
    el = el.parentElement || (rn && "host" in rn ? rn.host : null) || null;
  }
  if (!scrollTarget) {
    scrollTarget = doc.defaultView || window;
  }

  const isPositionJump = Math.abs(rawDx) >= 50000 || Math.abs(rawDy) >= 50000;
  let targetX = Math.round(rawDx);
  let targetY = Math.round(rawDy);
  if (opts.humanMotion === true && !opts.exact && !isPositionJump) {
    const vr = Math.min(
      0.12,
      Math.max(0, Number.isFinite(Number(opts.varianceRatio)) ? Number(opts.varianceRatio) : 0.06)
    );
    if (vr > 0) {
      const factor = 1 + (Math.random() * 2 - 1) * vr;
      targetX = Math.round(rawDx * factor);
      targetY = Math.round(rawDy * factor);
    }
  }

  const raf = typeof requestAnimationFrame === "function" ? requestAnimationFrame : null;
  const hidden = typeof document !== "undefined" && document.visibilityState === "hidden";
  const instant =
    Boolean(opts.instant) ||
    isPositionJump ||
    !raf ||
    hidden ||
    (Math.abs(targetX) < 2 && Math.abs(targetY) < 2);

  if (instant) {
    scrollTarget.scrollBy({ left: targetX, top: targetY, behavior: "instant" });
    return {
      ok: true,
      used_fallback: targetKind,
      animated: false,
      frames: 1,
      applied_dx: targetX,
      applied_dy: targetY,
    };
  }

  const minDur = Math.max(120, Math.round(Number(opts.minDurationMs) || 300));
  const maxDur = Math.max(minDur, Math.round(Number(opts.maxDurationMs) || 620));
  const maxAbs = Math.max(Math.abs(targetX), Math.abs(targetY));
  const distNorm = Math.min(1, Math.max(0, (maxAbs - 160) / 1000));
  const durationMs = Math.round(
    minDur + (maxDur - minDur) * Math.min(1, Math.max(0, distNorm * 0.72 + Math.random() * 0.28))
  );
  const targetFrames = Math.max(16, Math.min(28, Math.round(Number(opts.targetFrames) || durationMs / 20)));
  const caf = typeof cancelAnimationFrame === "function" ? cancelAnimationFrame : null;
  const target = scrollTarget;

  let startTs: number | null = null;
  let frameCount = 0;
  let prevT = 0;
  let appliedX = 0;
  let appliedY = 0;

  return new Promise<FallbackDomScrollResponse>((resolve) => {
    let settled = false;
    let rafId: number | null = null;
    let deadlineTimer: ReturnType<typeof setTimeout> | null = null;

    const cleanup = (): void => {
      if (rafId != null && caf) {
        try {
          caf(rafId);
        } catch {}
      }
      rafId = null;
      if (deadlineTimer != null) {
        clearTimeout(deadlineTimer);
        deadlineTimer = null;
      }
      if (typeof document !== "undefined" && typeof document.removeEventListener === "function") {
        try {
          document.removeEventListener("visibilitychange", onVisibilityChange);
        } catch {}
      }
    };

    const finish = (elapsedMs: number, interrupted = false): void => {
      if (settled) return;
      settled = true;
      cleanup();
      const remX = targetX - appliedX;
      const remY = targetY - appliedY;
      if (remX !== 0 || remY !== 0) {
        target.scrollBy({ left: remX, top: remY, behavior: "instant" });
        appliedX = targetX;
        appliedY = targetY;
      }
      resolve({
        ok: true,
        used_fallback: targetKind,
        animated: true,
        frames: frameCount,
        duration_ms: Math.round(Math.max(0, elapsedMs)),
        applied_dx: appliedX,
        applied_dy: appliedY,
        ...(interrupted ? { flushed_early: true } : {}),
      });
    };

    const onVisibilityChange = (): void => {
      if (typeof document !== "undefined" && document.visibilityState === "hidden") {
        const elapsed = startTs !== null ? nowMs() - startTs : 0;
        finish(elapsed, true);
      }
    };

    if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
      try {
        document.addEventListener("visibilitychange", onVisibilityChange);
      } catch {}
    }

    if (typeof setTimeout === "function") {
      deadlineTimer = setTimeout(() => {
        const elapsed = startTs !== null ? nowMs() - startTs : durationMs + 250;
        finish(elapsed, true);
      }, durationMs + 250);
    }

    const tick = (rafTs: number): void => {
      if (settled) return;
      rafId = null;
      const now = typeof rafTs === "number" && Number.isFinite(rafTs) ? rafTs : nowMs();
      if (startTs === null) startTs = now;
      frameCount += 1;
      const elapsed = Math.max(0, now - startTs);
      const timeProgress = durationMs > 0 ? elapsed / durationMs : 1;
      const frameProgress = frameCount / targetFrames;
      const rawT = elapsed > 0 ? Math.max(prevT, timeProgress) : Math.max(prevT, frameProgress);
      const t = Math.min(1, rawT);
      prevT = t;
      const eased = 1 - Math.pow(1 - t, 3);
      const nextX = t >= 1 ? targetX : Math.round(targetX * eased);
      const nextY = t >= 1 ? targetY : Math.round(targetY * eased);
      const stepDx = nextX - appliedX;
      const stepDy = nextY - appliedY;
      if (stepDx !== 0 || stepDy !== 0) {
        target.scrollBy({ left: stepDx, top: stepDy, behavior: "instant" });
        appliedX = nextX;
        appliedY = nextY;
      }
      if (t >= 1 || frameCount >= 90) {
        finish(elapsed, false);
        return;
      }
      rafId = raf(tick);
    };

    rafId = raf(tick);
  });
}

// ---------------------------------------------------------------------------
// 3. resolveSelectorBox (`resolve_selector_box`)
// ---------------------------------------------------------------------------

export function resolveSelectorBox(
  args: ResolveSelectorBoxArgs
): ResolveSelectorBoxResponse | ContentRpcErrorResponse {
  const selector = String(args?.selector || "");
  let el: Element | null = null;
  try {
    el = document.querySelector(selector);
  } catch (err) {
    return {
      ok: false,
      error: `Invalid CSS selector (${selector}): ${err instanceof Error ? err.message : String(err)}`,
    };
  }
  if (!el) return { ok: false, error: `No element matched selector: ${selector}` };
  try {
    el.scrollIntoView?.({ block: "center", inline: "center", behavior: "instant" });
  } catch {}
  const r = el.getBoundingClientRect();
  if (r.width === 0 || r.height === 0) {
    return { ok: false, error: `Matched element for ${selector} is not visible` };
  }
  return {
    ok: true,
    box: { left: r.left, top: r.top, width: r.width, height: r.height },
  };
}

// ---------------------------------------------------------------------------
// 4. pasteRichText (`paste_rich_text`)
// ---------------------------------------------------------------------------

export function pasteRichText(
  args: PasteRichTextArgs
): PasteRichTextResponse | ContentRpcErrorResponse | Promise<PasteRichTextResponse> {
  const refId = String(args?.refId ?? args?.ref_id ?? "").trim();
  const text = args?.text;
  const entry = lookupRefEntryAny(refId);
  const el = entry?.weakRef?.deref?.();
  if (!el || !el.isConnected) {
    return { ok: false, error: `Element ${refId} is detached.` };
  }

  const secretInfo = agySecretField(el);
  if (secretInfo.strong) {
    return {
      ok: false,
      error: "Blocked automated paste on password/sensitive input. Enter credentials manually.",
    };
  }

  const htmlEl = el as HTMLElement;
  const editorKind = (() => {
    if (el.closest?.(".ProseMirror") || el.classList?.contains("ProseMirror")) return "prosemirror";
    if (el.closest?.("[data-lexical-editor]") || el.hasAttribute?.("data-lexical-editor")) return "lexical";
    if (el.closest?.("[data-slate-editor]") || el.hasAttribute?.("data-slate-editor")) return "slate";
    if (el.closest?.(".public-DraftEditor-content") || el.classList?.contains("public-DraftEditor-content")) {
      return "draftjs";
    }
    if (el.closest?.(".cm-content") || el.classList?.contains("cm-content")) return "codemirror";
    if (el.closest?.(".monaco-editor")) return "monaco";
    if (el.closest?.(".ql-editor") || el.classList?.contains("ql-editor")) return "quill";
    return htmlEl.isContentEditable ? "contenteditable" : "native";
  })();

  const isRichText = editorKind !== "native";
  if (!isRichText) {
    return { ok: true, isRichText: false, editorKind, ingested: false };
  }

  const doc = el.ownerDocument || document;
  const win = (doc.defaultView || window) as Window & {
    DataTransfer?: typeof DataTransfer;
    ClipboardEvent?: typeof ClipboardEvent;
  };
  try {
    htmlEl.focus?.();
  } catch {}

  const beforeText = String(htmlEl.innerText || el.textContent || "");
  const textStr = String(text ?? "");
  let notCancelled = true;
  let dispatched = false;
  try {
    const DtCtor = win.DataTransfer || globalThis.DataTransfer;
    const ClipCtor = win.ClipboardEvent || globalThis.ClipboardEvent;
    const dt = new DtCtor();
    dt.setData("text/plain", textStr);
    const ev = new ClipCtor("paste", {
      bubbles: true,
      cancelable: true,
      clipboardData: dt,
    });
    notCancelled = el.dispatchEvent(ev);
    dispatched = true;
  } catch {
    dispatched = false;
  }

  const finish = (intercepted: boolean): PasteRichTextResponse => {
    const finalText = String(htmlEl.innerText || el.textContent || "");
    const changed =
      finalText.length > beforeText.length ||
      (textStr.length > 0 && finalText.includes(textStr.slice(0, 24)));
    const pasted = Boolean(dispatched && (changed || intercepted));
    return {
      ok: true,
      isRichText: true,
      editorKind,
      ingested: pasted,
      beforeLength: beforeText.length,
      afterLength: finalText.length,
      value: secretInfo.secret ? "[REDACTED]" : finalText.slice(0, 120),
    };
  };

  if (dispatched && !notCancelled) {
    const afterImmediate = String(htmlEl.innerText || el.textContent || "");
    const immediateChanged =
      afterImmediate.length > beforeText.length ||
      (textStr.length > 0 && afterImmediate.includes(textStr.slice(0, 24)));
    if (immediateChanged) {
      return finish(true);
    }
    return new Promise<PasteRichTextResponse>((resolve) => {
      setTimeout(() => resolve(finish(true)), 16);
    });
  }
  return finish(false);
}

// ---------------------------------------------------------------------------
// 5. hitTestPoint (`hit_test_point`)
// ---------------------------------------------------------------------------

export function hitTestPoint(args: HitTestPointArgs): HitTestPointResponse {
  const el = deepElementFromPoint(Number(args?.x), Number(args?.y), 12).el;
  if (!el || el.nodeType !== 1) {
    return { ok: true, found: false };
  }
  const target =
    el.closest?.(
      "button, a, input, select, textarea, [role='button'], [role='link'], [role='menuitem'], summary, label"
    ) || el;
  const inputType = String(target.getAttribute?.("type") || "text").toLowerCase();
  const isPassword = agySecretField(target).strong;
  const tagUpper = String(target.tagName || "").toUpperCase();
  const valStr =
    tagUpper === "INPUT" && (inputType === "submit" || inputType === "button" || inputType === "reset")
      ? String((target as HTMLInputElement).value || "").trim()
      : "";
  const capSource = (v: unknown): string => {
    const t = String(v || "").replace(/\s+/g, " ").trim();
    return t.length > 400 ? `${t.slice(0, 399)}\u2026` : t;
  };
  const visibleText = capSource((target as HTMLElement).innerText || target.textContent || "");
  const riskSources = [
    visibleText,
    capSource(target.getAttribute?.("aria-label")),
    capSource(valStr),
    capSource(target.getAttribute?.("title")),
    capSource(target.getAttribute?.("placeholder")),
  ].filter(Boolean);
  const riskText = riskSources.join(" | ");
  const shown = visibleText || capSource(valStr) || riskSources[0] || "";
  return {
    ok: true,
    found: true,
    tagName: target.tagName,
    label: (shown.length > 120 ? `${shown.slice(0, 119)}\u2026` : shown) || String(target.tagName || "").toLowerCase(),
    riskText,
    riskSources,
    isPassword,
  };
}

// ---------------------------------------------------------------------------
// 6. isActiveElementSensitive (`is_active_element_sensitive`)
// ---------------------------------------------------------------------------

export function isActiveElementSensitive(): IsActiveElementSensitiveResponse {
  let focused = false;
  try {
    focused = document.hasFocus();
  } catch {}

  let el: Element | null = document.activeElement;
  for (let depth = 0; depth < 10 && el; depth += 1) {
    const sr = getShadowRoot(el);
    if (sr && sr.activeElement) {
      el = sr.activeElement;
      continue;
    }
    const tagUpper = String(el.tagName || "").toUpperCase();
    if (tagUpper === "IFRAME" || tagUpper === "FRAME") {
      let childDoc: Document | null = null;
      try {
        childDoc = (el as HTMLIFrameElement).contentDocument;
      } catch {
        childDoc = null;
      }
      if (childDoc) {
        el = childDoc.activeElement;
        continue;
      }
      return {
        ok: true,
        isSensitive: false,
        inspected: false,
        focused,
        reason: "the focused field is inside a cross-origin frame",
      };
    }
    break;
  }
  if (!el || el.nodeType !== 1) {
    return { ok: true, isSensitive: false, inspected: true, focused };
  }
  const secret = agySecretField(el);
  if (secret.strong) {
    return { ok: true, isSensitive: true, inspected: true, focused, reason: secret.reason };
  }
  return { ok: true, isSensitive: false, inspected: true, focused };
}

// ---------------------------------------------------------------------------
// 7. tagFileInput (`tag_file_input`)
// ---------------------------------------------------------------------------

export function tagFileInput(args: TagFileInputArgs): TagFileInputResponse | ContentRpcErrorResponse {
  const attr = "data-agy-upload-token";
  const g = globalThis as Record<symbol | string, unknown>;
  const clear = Boolean(args?.clear);

  if (clear) {
    const prevRef = (g[UPLOAD_INPUT_KEY] || g.__agyLastUploadInput) as WeakRef<Element> | null | undefined;
    const prev = prevRef?.deref?.();
    if (prev && typeof prev.removeAttribute === "function") {
      try {
        prev.removeAttribute(attr);
      } catch {}
    }
    g[UPLOAD_INPUT_KEY] = null;
    g.__agyLastUploadInput = null;
    for (const el of Array.from(document.querySelectorAll?.(`[${attr}]`) || [])) {
      el.removeAttribute(attr);
    }
    return { ok: true };
  }

  const refId = String(args?.refId ?? args?.ref_id ?? "").trim();
  const tokenValue = String(args?.tokenValue ?? args?.token_value ?? "");
  const entry = lookupRefEntryAny(refId);
  let el: Element | null = entry?.weakRef?.deref?.() || null;
  if (!el || !el.isConnected) {
    return { ok: false, error: `${refId} is not a connected element.` };
  }

  const isFileInput = (n: Element | null): boolean =>
    Boolean(n && String(n.tagName || "").toUpperCase() === "INPUT" && String(n.getAttribute?.("type") || "").toLowerCase() === "file");

  if (!isFileInput(el)) {
    let nested: Element | null =
      el.querySelector?.('input[type="file"]') || getShadowRoot(el)?.querySelector?.('input[type="file"]') || null;
    if (!nested) {
      const lbl = el.closest?.("label");
      if (lbl) {
        const forId = lbl.getAttribute?.("for");
        if (forId) {
          const rn = (typeof el.getRootNode === "function" ? el.getRootNode() : null) || el.ownerDocument || document;
          const linked =
            (typeof (rn as Document).getElementById === "function" ? (rn as Document).getElementById(forId) : null) ||
            (el.ownerDocument || document).getElementById?.(forId) ||
            null;
          if (isFileInput(linked)) {
            nested = linked;
          }
        }
        nested = nested || lbl.querySelector?.('input[type="file"]') || null;
      }
    }
    if (
      !nested &&
      el.parentElement &&
      !["BODY", "HTML", "MAIN", "FORM"].includes(String(el.parentElement.tagName || "").toUpperCase())
    ) {
      nested = el.parentElement.querySelector?.('input[type="file"]') || null;
    }
    if (!nested) {
      const rn = typeof el.getRootNode === "function" ? el.getRootNode() : null;
      if (rn && rn !== document && typeof (rn as ShadowRoot).querySelector === "function") {
        nested = (rn as ShadowRoot).querySelector('input[type="file"]');
      }
    }
    el = nested;
  }

  if (!el || !el.isConnected || !isFileInput(el)) {
    return { ok: false, error: `${refId} is not a connected <input type="file"> element.` };
  }
  el.setAttribute(attr, tokenValue);
  const weak = new WeakRef(el);
  g[UPLOAD_INPUT_KEY] = weak;
  g.__agyLastUploadInput = weak;
  return { ok: true, attr, tokenValue };
}

// ---------------------------------------------------------------------------
// 8. waitCondition (`wait_condition`)
// ---------------------------------------------------------------------------

export function waitCondition(args: WaitConditionArgs = {}): WaitConditionResponse {
  const text = args?.text;
  const selector = args?.selector;
  const deadline = nowMs() + 250;

  function queryDeep(rootNode: ParentNode | null | undefined, sel: string): Element | null {
    if (!rootNode || nowMs() > deadline) return null;
    const direct = rootNode.querySelector?.(sel);
    if (direct) return direct;
    const elems = rootNode.querySelectorAll ? rootNode.querySelectorAll("*") : [];
    const cap = Math.min(elems.length, 4000);
    for (let i = 0; i < cap; i += 1) {
      if ((i & 63) === 63 && nowMs() > deadline) return null;
      const n = elems[i];
      const sr = getShadowRoot(n);
      if (sr) {
        const hit = queryDeep(sr, sel);
        if (hit) return hit;
      }
      if (String(n.tagName || "").toUpperCase() === "IFRAME") {
        try {
          const cdoc = (n as HTMLIFrameElement).contentDocument;
          if (cdoc) {
            const hit = queryDeep(cdoc, sel);
            if (hit) return hit;
          }
        } catch {}
      }
    }
    return null;
  }

  if (selector) {
    let matchedEl: Element | null = null;
    try {
      matchedEl = queryDeep(document, selector);
    } catch (err) {
      return {
        ok: true,
        matched: false,
        invalidSelector: true,
        error: `Invalid CSS selector (${selector}): ${err instanceof Error ? err.message : String(err)}`,
      };
    }
    if (matchedEl) {
      const win = matchedEl.ownerDocument?.defaultView || window;
      const st = win.getComputedStyle(matchedEl);
      const r = matchedEl.getBoundingClientRect();
      if (st.display !== "none" && st.visibility !== "hidden" && (r.width > 0 || r.height > 0)) {
        return { ok: true, matched: true, reason: `Selector matched: ${selector}` };
      }
    }
  }

  if (text) {
    const needle = String(text).toLowerCase();
    const hay = String((document.body as HTMLElement | null)?.innerText || "").toLowerCase();
    if (hay.includes(needle)) {
      return { ok: true, matched: true, reason: `Text found: ${text}` };
    }
    const SKIP_TAGS = new Set(["STYLE", "SCRIPT", "NOSCRIPT", "TEMPLATE"]);
    const isElementHidden = (el: Element | null | undefined): boolean => {
      if (!el || el.nodeType !== 1) return false;
      if ((el as HTMLElement).hidden) return true;
      try {
        const win = el.ownerDocument?.defaultView || window;
        if (typeof win?.getComputedStyle === "function") {
          const st = win.getComputedStyle(el);
          if (st) {
            if (st.display === "none" || st.visibility === "hidden" || st.visibility === "collapse") return true;
            if (st.opacity !== undefined && st.opacity !== "" && parseFloat(st.opacity) === 0) return true;
          }
        }
      } catch {}
      return false;
    };
    const shadowVisibleText = (sr: ShadowRoot): string => {
      if (!sr) return "";
      if (!sr.childNodes) return String(sr.textContent || "");
      const parts: string[] = [];
      const seen = new WeakSet<Node>();
      const walk = (node: Node | null | undefined): void => {
        if (!node || seen.has(node)) return;
        seen.add(node);
        if (node.nodeType === 3) {
          const t = node.textContent;
          if (t) parts.push(t);
          return;
        }
        if (node.nodeType !== 1) return;
        const elem = node as Element;
        const tagUp = String(elem.tagName || "").toUpperCase();
        if (SKIP_TAGS.has(tagUp)) return;
        if (isElementHidden(elem)) return;
        if (tagUp === "SLOT" && typeof (elem as HTMLSlotElement).assignedNodes === "function") {
          let assigned: Node[] = [];
          try {
            assigned = (elem as HTMLSlotElement).assignedNodes({ flatten: true }) || [];
          } catch {}
          if (assigned.length > 0) {
            for (const an of assigned) walk(an);
            return;
          }
        }
        if (elem.childNodes) {
          for (const ch of Array.from(elem.childNodes)) walk(ch);
        }
      };
      for (const ch of Array.from(sr.childNodes)) walk(ch);
      return parts.join(" ");
    };
    const searchTextDeep = (rootNode: ParentNode | null | undefined, depth = 0): boolean => {
      if (!rootNode || depth > 8 || nowMs() > deadline) return false;
      const elems = rootNode.querySelectorAll ? rootNode.querySelectorAll("*") : [];
      const cap = Math.min(elems.length, 4000);
      for (let i = 0; i < cap; i += 1) {
        if ((i & 63) === 63 && nowMs() > deadline) return false;
        const n = elems[i];
        const sr = getShadowRoot(n);
        if (sr && !isElementHidden(n)) {
          if (shadowVisibleText(sr).toLowerCase().includes(needle)) return true;
          if (searchTextDeep(sr, depth + 1)) return true;
        }
        if (String(n.tagName || "").toUpperCase() === "IFRAME") {
          try {
            const cdoc = (n as HTMLIFrameElement).contentDocument;
            if (String((cdoc?.body as HTMLElement | null)?.innerText || "").toLowerCase().includes(needle)) {
              return true;
            }
            if (cdoc && searchTextDeep(cdoc, depth + 1)) return true;
          } catch {}
        }
      }
      return false;
    };
    if (searchTextDeep(document, 0)) {
      return { ok: true, matched: true, reason: `Text found in Shadow DOM / iframe: ${text}` };
    }
  }
  return { ok: true, matched: false };
}

// ---------------------------------------------------------------------------
// 9. injectImageUpload (`inject_image_upload`)
// ---------------------------------------------------------------------------

export function injectImageUpload(
  args: InjectImageUploadArgs = {}
): InjectImageUploadResponse | ContentRpcErrorResponse {
  const refId = args.refId ?? args.ref_id ?? null;
  const x = args.x ?? null;
  const y = args.y ?? null;
  const imageBase64 = String(args.imageBase64 ?? args.image_base64 ?? "");
  const mimeType = String(args.mimeType ?? args.mime_type ?? "image/jpeg");
  const filename = String(args.filename ?? "screenshot.jpg");

  if (!imageBase64) {
    return { ok: false, error: "No image data available to upload" };
  }

  function findNestedFileInput(rootEl: Element | null): HTMLInputElement | null {
    if (!rootEl) return null;
    if (
      String(rootEl.tagName || "").toUpperCase() === "INPUT" &&
      String(rootEl.getAttribute?.("type") || "").toLowerCase() === "file"
    ) {
      return rootEl as HTMLInputElement;
    }
    const direct = rootEl.querySelector?.('input[type="file"]');
    if (direct) return direct as HTMLInputElement;
    const sr = getShadowRoot(rootEl);
    if (sr) {
      const sh = sr.querySelector?.('input[type="file"]');
      if (sh) return sh as HTMLInputElement;
    }
    const lbl = rootEl.closest?.("label");
    if (lbl) {
      const forId = lbl.getAttribute?.("for");
      if (forId) {
        const linked = (rootEl.ownerDocument || document).getElementById?.(forId);
        if (
          linked &&
          String(linked.tagName || "").toUpperCase() === "INPUT" &&
          String(linked.getAttribute?.("type") || "").toLowerCase() === "file"
        ) {
          return linked as HTMLInputElement;
        }
      }
      const inLbl = lbl.querySelector?.('input[type="file"]');
      if (inLbl) return inLbl as HTMLInputElement;
    }
    const isButtonTrigger =
      String(rootEl.tagName || "").toUpperCase() === "BUTTON" ||
      String(rootEl.getAttribute?.("role") || "").toLowerCase() === "button";
    const parent = isButtonTrigger ? rootEl.parentElement : null;
    if (parent && !["BODY", "HTML", "MAIN", "FORM"].includes(String(parent.tagName || "").toUpperCase())) {
      const sib = parent.querySelector?.('input[type="file"]');
      if (sib) return sib as HTMLInputElement;
    }
    return null;
  }

  let target: Element | null = null;
  if (refId) {
    target = lookupRefEntryAny(String(refId))?.weakRef?.deref?.() || null;
  }
  if ((!target || !target.isConnected) && x != null && y != null) {
    target = deepElementFromPoint(Number(x), Number(y), 12).el;
  }
  if (!target || !target.isConnected) {
    return { ok: false, error: "Could not locate upload target element on page" };
  }

  const targetWin = (target.ownerDocument?.defaultView || window) as Window & {
    File?: typeof File;
    DataTransfer?: typeof DataTransfer;
    Event?: typeof Event;
    DragEvent?: typeof DragEvent;
  };
  const binary = atob(imageBase64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  const safeName = String(filename || "screenshot.jpg").replace(/[^a-zA-Z0-9._-]/g, "_") || "screenshot.jpg";
  const FileCtor = targetWin.File || File;
  const DtCtor = targetWin.DataTransfer || DataTransfer;
  const EventCtor = targetWin.Event || Event;
  const DragCtor = targetWin.DragEvent || DragEvent;
  const file = new FileCtor([bytes], safeName, { type: mimeType || "image/jpeg", lastModified: Date.now() });
  const dt = new DtCtor();
  dt.items.add(file);

  const fileInput = findNestedFileInput(target);
  if (fileInput) {
    fileInput.files = dt.files;
    fileInput.dispatchEvent(new EventCtor("input", { bubbles: true }));
    fileInput.dispatchEvent(new EventCtor("change", { bubbles: true }));
    return {
      ok: true,
      mode: "file_input",
      filename: safeName,
      bytes: bytes.length,
      files_count: fileInput.files ? fileInput.files.length : 1,
    };
  }

  const dragOpts = { bubbles: true, cancelable: true, dataTransfer: dt };
  target.dispatchEvent(new DragCtor("dragenter", dragOpts));
  target.dispatchEvent(new DragCtor("dragover", dragOpts));
  target.dispatchEvent(new DragCtor("drop", dragOpts));
  return {
    ok: true,
    mode: "dropzone",
    tag: target.tagName,
    filename: safeName,
    bytes: bytes.length,
  };
}

// ---------------------------------------------------------------------------
// 10. ensureRefFocused (`ensure_ref_focused`)
// ---------------------------------------------------------------------------

export function ensureRefFocused(
  args: EnsureRefFocusedArgs
): EnsureRefFocusedResponse | ContentRpcErrorResponse {
  const refId = String(args?.refId ?? args?.ref_id ?? "").trim();
  const entry = lookupRefEntryAny(refId);
  const el = entry?.weakRef?.deref?.();
  if (!el || !el.isConnected) {
    return { ok: false, error: `Element ${refId} is not connected.` };
  }
  const doc = el.ownerDocument || document;
  const win = doc.defaultView || window;
  const deepActive = (): Element | null => {
    let a: Element | null = doc.activeElement;
    for (let d = 0; d < 12 && a; d += 1) {
      const sr = getShadowRoot(a);
      if (sr && sr.activeElement && sr.activeElement !== a) {
        a = sr.activeElement;
        continue;
      }
      break;
    }
    return a;
  };
  const isFocused = (): boolean => {
    const a = deepActive();
    return Boolean(a && (a === el || el.contains?.(a)));
  };
  const htmlEl = el as HTMLElement;
  if (!isFocused()) {
    try {
      htmlEl.focus?.();
    } catch {}
  }
  if (htmlEl.isContentEditable) {
    try {
      const root = (typeof el.getRootNode === "function" ? el.getRootNode() : null) as
        | (ShadowRoot & { getSelection?: () => Selection | null })
        | null;
      const sel = (typeof root?.getSelection === "function" ? root.getSelection() : null) || win.getSelection?.();
      if (sel && (!sel.anchorNode || !el.contains(sel.anchorNode))) {
        const range = doc.createRange();
        range.selectNodeContents(el);
        range.collapse(false);
        sel.removeAllRanges();
        sel.addRange(range);
      }
    } catch {}
  }
  return {
    ok: true,
    focused: isFocused(),
    isContentEditable: Boolean(htmlEl.isContentEditable),
    tagName: el.tagName,
  };
}

// ---------------------------------------------------------------------------
// 11. collectSecretFieldValues (`collect_secret_field_values`)
// ---------------------------------------------------------------------------

export function collectSecretFieldValues(): CollectSecretFieldValuesResponse {
  const values = new Set<string>();
  let checked = 0;
  const seenDocs = new Set<Document>();

  const visit = (root: ParentNode | null | undefined, depth: number): void => {
    if (!root || depth > 8 || checked > 4000) return;
    let all: ArrayLike<Element> = [];
    try {
      all = root.querySelectorAll("*");
    } catch {
      return;
    }
    for (let i = 0; i < all.length; i += 1) {
      if (checked > 4000) return;
      const el = all[i];
      const tag = String(el.tagName || "").toUpperCase();
      if (tag === "INPUT" || tag === "TEXTAREA" || (el as HTMLElement).isContentEditable) {
        checked += 1;
        if (agySecretField(el).secret) {
          const v =
            tag === "INPUT" || tag === "TEXTAREA"
              ? String((el as HTMLInputElement).value || "")
              : String(el.textContent || "");
          if (v) values.add(v.slice(0, 8000));
        }
      }
      const sr = getShadowRoot(el);
      if (sr) visit(sr, depth + 1);
      if (tag === "IFRAME" || tag === "FRAME") {
        let doc: Document | null = null;
        try {
          doc = (el as HTMLIFrameElement).contentDocument;
        } catch {}
        if (doc && !seenDocs.has(doc)) {
          seenDocs.add(doc);
          visit(doc, depth + 1);
        }
      }
    }
  };

  visit(document, 0);
  const origin = (() => {
    try {
      return String(location?.origin || "");
    } catch {
      return "";
    }
  })();
  return { ok: true, origin, values: Array.from(values).slice(0, 300) };
}

// ---------------------------------------------------------------------------
// 12. readRefValue (`read_ref_value`)
// ---------------------------------------------------------------------------

export function readRefValue(args: ReadRefValueArgs): ReadRefValueResponse | ContentRpcErrorResponse {
  const refId = String(args?.refId ?? args?.ref_id ?? "").trim();
  const entry = lookupRefEntryAny(refId);
  const el = entry?.weakRef?.deref?.();
  if (!el || !el.isConnected) {
    return { ok: false, error: `Element ${refId} is not connected.` };
  }
  const htmlEl = el as HTMLElement & { value?: string };
  // M3: a secret field's value never leaves the page, only its length.
  if (agySecretField(el).secret) {
    const val = htmlEl.isContentEditable ? String(htmlEl.innerText || "") : String(htmlEl.value ?? "");
    return { ok: true, length: val.length, sensitive: true };
  }
  const val = htmlEl.isContentEditable ? String(htmlEl.innerText || "") : String(htmlEl.value ?? "");
  const slice = val.slice(0, 120);
  return { ok: true, length: val.length, value: slice, preview: slice };
}

// ---------------------------------------------------------------------------
// 13. findAriaOption (`find_aria_option`)
// ---------------------------------------------------------------------------

export function findAriaOption(
  args: FindAriaOptionArgs
): FindAriaOptionResponse | ContentRpcErrorResponse {
  const valueOrLabel = String(args?.valueOrLabel ?? args?.value_or_label ?? "");
  const needle = valueOrLabel.trim().toLowerCase();
  if (!needle) return { ok: false, error: "Empty option label" };

  const OPT_SEL = '[role="option"], [role="menuitem"], [role="menuitemradio"], [role="menuitemcheckbox"]';
  const candidates: Array<{ el: Element; ownerWin: Window; ox: number; oy: number }> = [];
  const deadline = nowMs() + 250;

  function collectDeep(rootNode: ParentNode | null | undefined, ownerWin: Window, ox: number, oy: number, depth = 0): void {
    if (!rootNode || depth > 8 || candidates.length >= 200 || nowMs() > deadline) return;
    try {
      const hits = rootNode.querySelectorAll(OPT_SEL);
      for (const el of Array.from(hits)) {
        if (agyIsOwnHost(el) || isInsideOwnHost(el) || agySecretField(el).strong) continue;
        if (el.getAttribute?.("aria-disabled") === "true") continue;
        const st = ownerWin.getComputedStyle(el);
        if (st.display === "none" || st.visibility === "hidden" || parseFloat(st.opacity || "1") < 0.05) {
          continue;
        }
        const r = el.getBoundingClientRect();
        if (r.width > 0 && r.height > 0) {
          candidates.push({ el, ownerWin, ox, oy });
        }
      }
    } catch {}
    const elems = rootNode.querySelectorAll ? rootNode.querySelectorAll("*") : [];
    const cap = Math.min(elems.length, 4000);
    for (let i = 0; i < cap && candidates.length < 200; i += 1) {
      if ((i & 63) === 63 && nowMs() > deadline) return;
      const n = elems[i];
      if (agyIsOwnHost(n)) continue;
      const sr = getShadowRoot(n);
      if (sr) collectDeep(sr, ownerWin, ox, oy, depth + 1);
      if (String(n.tagName || "").toUpperCase() === "IFRAME") {
        try {
          const iframe = n as HTMLIFrameElement;
          if (iframe.contentDocument && iframe.contentWindow) {
            const fr = iframe.getBoundingClientRect();
            const fst = ownerWin.getComputedStyle(iframe);
            const nx = ox + fr.left + (parseFloat(fst.borderLeftWidth) || 0) + (parseFloat(fst.paddingLeft) || 0);
            const ny = oy + fr.top + (parseFloat(fst.borderTopWidth) || 0) + (parseFloat(fst.paddingTop) || 0);
            collectDeep(iframe.contentDocument, iframe.contentWindow, nx, ny, depth + 1);
          }
        } catch {}
      }
    }
  }

  collectDeep(document, window, 0, 0, 0);
  const textOf = (el: Element): string =>
    String((el as HTMLElement).innerText || el.textContent || el.getAttribute?.("aria-label") || "")
      .replace(/\s+/g, " ")
      .trim();
  const hit =
    candidates.find((c) => textOf(c.el).toLowerCase() === needle) ||
    candidates.find((c) => String(c.el.getAttribute?.("data-value") || "").toLowerCase() === needle) ||
    candidates.find((c) => textOf(c.el).toLowerCase().includes(needle));
  if (!hit) {
    return {
      ok: false,
      error: `Custom option ${JSON.stringify(valueOrLabel)} not found. Visible options: ${candidates
        .slice(0, 12)
        .map((c) => textOf(c.el))
        .join(", ")}`,
    };
  }
  try {
    hit.el.scrollIntoView?.({ block: "center", inline: "center", behavior: "instant" });
  } catch {}
  const r = hit.el.getBoundingClientRect();
  return {
    ok: true,
    x: r.left + hit.ox + r.width / 2,
    y: r.top + hit.oy + r.height / 2,
    label: textOf(hit.el).slice(0, 120),
    box: { left: r.left + hit.ox, top: r.top + hit.oy, width: r.width, height: r.height },
  };
}

// ---------------------------------------------------------------------------
// 14. renderSomOverlay (`render_som_overlay`)
// ---------------------------------------------------------------------------

export function renderSomOverlay(args: RenderSomOverlayArgs = {}): RenderSomOverlayResponse {
  resetVisibilityCaches();

  const action = args?.action === "hide" ? "hide" : "show";
  const maxTags = Math.max(1, Number(args?.maxTags ?? args?.max_tags ?? 80) || 80);

  const g = globalThis as Record<symbol | string, unknown>;
  let ownHosts = g[OWN_HOSTS_KEY];
  if (!(ownHosts instanceof WeakSet)) {
    ownHosts = new WeakSet<Node>();
    g[OWN_HOSTS_KEY] = ownHosts;
  }
  const ownSet = ownHosts as WeakSet<Node>;

  const existing = (g[SOM_HOST_KEY] as Element | null | undefined) || null;
  g[SOM_HOST_KEY] = null;
  if (action === "hide") {
    existing?.remove?.();
    return { ok: true, hidden: true };
  }
  existing?.remove?.();

  function isElementVisible(el: Element | null, win: Window): boolean {
    if (!el || !el.isConnected) return false;
    const st = win.getComputedStyle(el);
    if (st.display === "none" || st.visibility === "hidden" || parseFloat(st.opacity || "1") < 0.05) return false;
    const r = el.getBoundingClientRect();
    return r.width >= 6 && r.height >= 6;
  }

  // T7: existing refs are never renumbered or replaced. New controls get new ids after the highest
  // existing ref_N, so every ref the model already holds keeps pointing at the same element.
  const v2Map = getRefMapV2();
  const legacyMap = g.__agyRefMap instanceof Map ? (g.__agyRefMap as Map<string, LegacyRefEntryLike>) : null;
  const hasLegacyEntries = Boolean(legacyMap && legacyMap.size > 0);
  const usingV2Map = v2Map.size > 0 || !hasLegacyEntries;
  const map: Map<string, RefEntryV2 | LegacyRefEntryLike> = usingV2Map
    ? (v2Map as Map<string, RefEntryV2 | LegacyRefEntryLike>)
    : (legacyMap as Map<string, RefEntryV2 | LegacyRefEntryLike>);

  const curPathname = getCurrentPathname();
  const curUrl = getCurrentLocationUrl();
  let liveVisibleCount = 0;
  let seq = 0;
  let usesFramePrefix = usingV2Map;
  const knownEls = new Set<Element>();

  for (const [k, entry] of map.entries()) {
    if (entry?.pathname && typeof entry.pathname === "string" && entry.pathname !== curPathname) {
      continue;
    }
    const ks = String(k);
    if (/^ref_f0_\d+$/.test(ks)) usesFramePrefix = true;
    const m = /^ref_(?:f\d+_)?(\d+)$/.exec(ks);
    if (m) seq = Math.max(seq, parseInt(m[1], 10));
    const el = entry?.weakRef?.deref?.();
    if (el && el.isConnected) {
      knownEls.add(el);
      const r = el.getBoundingClientRect();
      if (
        r.width >= 6 &&
        r.height >= 6 &&
        r.bottom >= 0 &&
        r.top <= window.innerHeight &&
        r.right >= 0 &&
        r.left <= window.innerWidth
      ) {
        liveVisibleCount += 1;
      }
    }
  }

  if (liveVisibleCount === 0) {
    let added = 0;
    const deadline = nowMs() + 250;
    const INT_SEL =
      'a[href], button, input:not([type="hidden"]), select, textarea, summary, [contenteditable="true"], [role="button"], [role="link"], [role="textbox"], [role="combobox"], [role="checkbox"], [role="switch"], [role="radio"], [role="tab"], [role="menuitem"], [tabindex]:not([tabindex="-1"])';
    const scanAuto = (
      rn: ParentNode | null | undefined,
      win: Window,
      frameChain: WeakRef<HTMLIFrameElement>[],
      depth = 0
    ): void => {
      if (!rn || depth > 6 || added >= maxTags * 2 || nowMs() > deadline) return;
      try {
        for (const el of Array.from(rn.querySelectorAll(INT_SEL))) {
          if (added >= maxTags * 2 || nowMs() > deadline) break;
          if (knownEls.has(el)) continue;
          if (!isElementVisible(el, win) || !agyVisElementVisible(el)) continue;
          const r = el.getBoundingClientRect();
          if (r.bottom < 0 || r.right < 0 || r.top > win.innerHeight || r.left > win.innerWidth) continue;
          seq += 1;
          added += 1;
          const refId = `ref_${seq}`;
          const mapRefId = usesFramePrefix ? `ref_f0_${seq}` : refId;
          const role = inferRole(el);
          const named = agyVisName(el);
          const name = named.name.slice(0, 120);
          const tagUpper = String(el.tagName || "").toUpperCase();
          const label = name || tagUpper.toLowerCase();
          const entryObj: RefEntryV2 = {
            refId: mapRefId,
            framePrefix: "f0",
            url: curUrl,
            pathname: curPathname,
            tag: tagUpper,
            role,
            name,
            label,
            hiddenLabel: named.hiddenLabel || "",
            bindingHash: "",
            weakRef: new WeakRef(el),
            frameChain,
            fingerprint: `${el.tagName}:${role}:${(named.name || named.hiddenLabel).slice(0, 120)}`,
            meta: {
              tag: el.tagName,
              role,
              name,
              id: el.id || "",
              testId: el.getAttribute?.("data-testid") || "",
              ariaLabel: el.getAttribute?.("aria-label") || "",
              href: tagUpper === "A" ? String(el.getAttribute?.("href") || "").slice(0, 120) : "",
              formAction: "",
              bindingHash: "",
              normX: window.innerWidth > 0 ? (r.left + r.width / 2) / window.innerWidth : 0.5,
              normY: window.innerHeight > 0 ? (r.top + r.height / 2) / window.innerHeight : 0.5,
            },
          };
          map.set(mapRefId, entryObj);
          knownEls.add(el);
        }
      } catch {}
      const all = rn.querySelectorAll ? rn.querySelectorAll("*") : [];
      const lim = Math.min(all.length, 4000);
      for (let i = 0; i < lim && added < maxTags * 2; i += 1) {
        if ((i & 63) === 63 && nowMs() > deadline) return;
        const sr = getShadowRoot(all[i]);
        if (sr) scanAuto(sr, win, frameChain, depth + 1);
      }
    };
    scanAuto(document, window, [], 0);
  }

  if (map.size === 0) {
    return { ok: true, count: 0, legend: [], ref_legend: "" };
  }

  // Modal layer isolation: when a visible modal/dialog is open, suppress background badges
  let activeModal: Element | null = null;
  try {
    const modals = Array.from(
      document.querySelectorAll?.('dialog[open], [aria-modal="true"], [role="dialog"]:not([aria-hidden="true"])') || []
    ).filter((m) => isElementVisible(m, window));
    if (modals.length > 0) activeModal = modals[modals.length - 1];
  } catch {}

  const DESTRUCTIVE_RE =
    /\b(delete|remove|erase|destroy|pay|buy|purchase|checkout|transfer|wire|confirm|revoke|cancel order)\b/i;
  function roleColor(role: string, label: string): { bg: string; border: string } {
    if (DESTRUCTIVE_RE.test(label)) return { bg: "#B91C1C", border: "#EF4444" };
    if (["link", "tab"].includes(role)) return { bg: "#047857", border: "#10B981" };
    if (["textbox", "searchbox", "combobox", "spinbutton", "slider"].includes(role)) {
      return { bg: "#B45309", border: "#F59E0B" };
    }
    if (["checkbox", "switch", "radio"].includes(role)) return { bg: "#6D28D9", border: "#8B5CF6" };
    return { bg: "#1D4ED8", border: "#3B82F6" };
  }

  const vw = window.innerWidth || 1280;
  const vh = window.innerHeight || 800;
  const items: Array<{
    refId: string;
    role: string;
    label: string;
    left: number;
    top: number;
    right: number;
    bottom: number;
    width: number;
    height: number;
    area: number;
  }> = [];

  for (const [refId, entry] of map.entries()) {
    if (entry?.pathname && typeof entry.pathname === "string" && entry.pathname !== curPathname) {
      continue;
    }
    const el = entry?.weakRef?.deref?.();
    if (!el || !el.isConnected) continue;
    const fChain = entry.frameChain || [];
    if (activeModal && fChain.length === 0 && !activeModal.contains?.(el)) continue;

    let ox = 0;
    let oy = 0;
    let chainOk = true;
    for (const fw of fChain) {
      const f = fw?.deref?.();
      if (!f || !f.isConnected) {
        chainOk = false;
        break;
      }
      const fr = f.getBoundingClientRect();
      const fWin = f.ownerDocument?.defaultView || window;
      const fst = fWin.getComputedStyle(f);
      ox += fr.left + (parseFloat(fst.borderLeftWidth) || 0) + (parseFloat(fst.paddingLeft) || 0);
      oy += fr.top + (parseFloat(fst.borderTopWidth) || 0) + (parseFloat(fst.paddingTop) || 0);
    }
    if (!chainOk) continue;

    const lr = el.getBoundingClientRect();
    if (lr.width < 6 || lr.height < 6) continue;
    const left = lr.left + ox;
    const top = lr.top + oy;
    const right = left + lr.width;
    const bottom = top + lr.height;
    if (bottom < 0 || right < 0 || top > vh || left > vw) continue;

    const role = entry.meta?.role || entry.role || inferRole(el);
    const label = String(entry.meta?.name || entry.name || entry.fingerprint || "").slice(0, 60);
    items.push({
      refId,
      role,
      label,
      left,
      top,
      right,
      bottom,
      width: lr.width,
      height: lr.height,
      area: lr.width * lr.height,
    });
  }

  items.sort((a, b) => a.area - b.area);

  const host = document.createElement("div");
  host.style.cssText =
    "all:initial !important;display:block !important;position:fixed !important;inset:0 !important;" +
    "pointer-events:none !important;z-index:2147483646 !important;";
  ownSet.add(host);
  g[SOM_HOST_KEY] = host;
  const shadow = host.attachShadow({ mode: "closed" });

  const styleEl = document.createElement("style");
  styleEl.textContent = `
    :host { all: initial; }
    .som-box {
      position: fixed;
      pointer-events: none;
      border-width: 1.5px;
      border-style: solid;
      border-radius: 4px;
      box-sizing: border-box;
    }
    .som-tag {
      position: fixed;
      pointer-events: none;
      color: #ffffff;
      border: 1px solid rgba(255, 255, 255, 0.85);
      border-radius: 4px;
      font: 700 10px/12px ui-monospace, SFMono-Regular, Menlo, monospace;
      padding: 1px 4px;
      box-shadow: 0 1px 4px rgba(0, 0, 0, 0.48);
      white-space: nowrap;
    }
  `;
  shadow.appendChild(styleEl);

  const legendEntries: Array<{
    sortNum: number;
    shortNum: string;
    ref_item: SomLegendItem;
    line: string;
  }> = [];
  const placedBoxes: Array<{ x0: number; y0: number; x1: number; y1: number }> = [];
  let count = 0;

  function overlapsAny(x0: number, y0: number, w: number, h: number): boolean {
    const x1 = x0 + w;
    const y1 = y0 + h;
    for (const p of placedBoxes) {
      if (x0 < p.x1 + 2 && x1 > p.x0 - 2 && y0 < p.y1 + 2 && y1 > p.y0 - 2) return true;
    }
    return false;
  }

  for (const item of items) {
    if (count >= maxTags) break;
    const numMatch = /^ref_(?:f\d+_)?(\d+)$/.exec(String(item.refId));
    const shortNum = numMatch ? numMatch[1] : String(item.refId);
    const sortNum = numMatch ? Number(numMatch[1]) : Number.MAX_SAFE_INTEGER;
    const badgeW = Math.max(18, shortNum.length * 7 + 10);
    const badgeH = 15;

    const candidates: Array<[number, number]> = [
      [item.left, item.top - badgeH - 1],
      [item.right - badgeW, item.top - badgeH - 1],
      [item.left - badgeW - 2, item.top],
      [item.right + 2, item.top],
      [item.left, item.bottom + 1],
      [item.right - badgeW, item.bottom + 1],
      [item.left + 1, item.top + 1],
      [item.right - badgeW - 1, item.top + 1],
    ];

    let tagLeft: number | null = null;
    let tagTop: number | null = null;
    for (const [cx, cy] of candidates) {
      const clampedX = Math.max(2, Math.min(vw - badgeW - 2, Math.round(cx)));
      const clampedY = Math.max(2, Math.min(vh - badgeH - 2, Math.round(cy)));
      if (!overlapsAny(clampedX, clampedY, badgeW, badgeH)) {
        tagLeft = clampedX;
        tagTop = clampedY;
        break;
      }
    }
    if (tagLeft === null || tagTop === null) continue;
    placedBoxes.push({ x0: tagLeft, y0: tagTop, x1: tagLeft + badgeW, y1: tagTop + badgeH });

    const colors = roleColor(item.role, item.label);
    const box = document.createElement("div");
    box.className = "som-box";
    box.style.left = `${Math.round(item.left)}px`;
    box.style.top = `${Math.round(item.top)}px`;
    box.style.width = `${Math.round(item.width)}px`;
    box.style.height = `${Math.round(item.height)}px`;
    box.style.borderColor = colors.border;

    const tag = document.createElement("div");
    tag.className = "som-tag";
    tag.style.left = `${tagLeft}px`;
    tag.style.top = `${tagTop}px`;
    tag.style.background = colors.bg;
    tag.textContent = shortNum;

    shadow.append(box, tag);
    count += 1;
    const normX = Math.round(((item.left + item.width / 2) / Math.max(1, vw)) * 1000);
    const normY = Math.round(((item.top + item.height / 2) / Math.max(1, vh)) * 1000);
    legendEntries.push({
      sortNum,
      shortNum,
      ref_item: { ref_id: item.refId, role: item.role, label: item.label },
      line: `[${shortNum}=${item.refId}] ${item.role} ${JSON.stringify(item.label)} (${normX},${normY})`,
    });
  }

  legendEntries.sort((a, b) => {
    if (a.sortNum !== b.sortNum) return a.sortNum - b.sortNum;
    return String(a.shortNum).localeCompare(String(b.shortNum));
  });
  const legendItems = legendEntries.map((e) => e.ref_item);
  const legendLines = legendEntries.map((e) => e.line);

  (document.documentElement || document.body)?.appendChild(host);
  void host.offsetHeight;
  return { ok: true, count, legend: legendItems, ref_legend: legendLines.join("\n") };
}
