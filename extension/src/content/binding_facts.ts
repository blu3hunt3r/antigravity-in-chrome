/**
 * ONE canonical element binding facts, FNV-1a deterministic hash, and click-hit verification module.
 *
 * Ported from `agy:binding-facts` in `extension/lib/snapshot.js`.
 */

import type {
  CollectSecretRectsArgs,
  CollectSecretRectsResponse,
  ContentRpcErrorResponse,
  DescribeActionTargetsArgs,
  DescribeActionTargetsResponse,
  DescribedActionTarget,
  ElementBindingFacts,
  SecretFieldRect,
  VerifyRefAtomicArgs,
  VerifyRefAtomicResponse,
} from "../shared/protocol.js";
import { getCurrentLocationUrl, lookupRefEntryAny } from "./ref_store.js";
import { agySecretField } from "./secret_field.js";
import {
  agyIsOwnHost,
  agyVisElementVisible,
  agyVisWin,
  cssEscapeSafe,
  getShadowRoot,
  resetVisibilityCaches,
} from "./visibility.js";

export interface DescribedElementFacts {
  readonly facts: ElementBindingFacts;
  readonly hash: string;
  readonly riskSources: readonly string[];
}

export interface ClickReachResult {
  readonly ok: boolean;
  readonly own: boolean;
  readonly occluder: Element | null;
}

const NODE_TOKENS_KEY = Symbol.for("agy.node_tokens.v1");
let fallbackTokenSeq = 1;

export function agyClip(value: unknown, max: number): string {
  const s = String(value == null ? "" : value).replace(/\s+/g, " ").trim();
  return s.length > max ? `${s.slice(0, max - 1)}\u2026` : s;
}

export function fnv1aHex(str: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i += 1) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(16).padStart(8, "0");
}

export function computeBindingHash(str: string): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x811c9dc5;
  for (let i = 0; i < str.length; i += 1) {
    h1 = Math.imul(h1 ^ str.charCodeAt(i), 0x01000193);
    h2 = Math.imul(h2 ^ str.charCodeAt(str.length - 1 - i), 0x01000193);
  }
  return (h1 >>> 0).toString(16).padStart(8, "0") + (h2 >>> 0).toString(16).padStart(8, "0");
}

export function agyNodeToken(node: Element): string {
  const g = globalThis as Record<symbol, unknown>;
  let tokens = g[NODE_TOKENS_KEY];
  if (!(tokens instanceof WeakMap)) {
    tokens = new WeakMap<Element, string>();
    g[NODE_TOKENS_KEY] = tokens;
  }
  const map = tokens as WeakMap<Element, string>;
  let tok = map.get(node);
  if (!tok) {
    if (typeof globalThis.crypto?.getRandomValues === "function") {
      const buf = new Uint32Array(4);
      globalThis.crypto.getRandomValues(buf);
      tok = Array.from(buf, (v) => v.toString(16).padStart(8, "0")).join("");
    } else {
      fallbackTokenSeq += 1;
      tok = fnv1aHex(`node:${fallbackTokenSeq}:${Date.now()}:${Math.random()}`).repeat(4);
    }
    map.set(node, tok);
  }
  return tok;
}

export function inferRole(node: Element): string {
  const explicit = String(node.getAttribute?.("role") || "").trim().toLowerCase();
  if (explicit) return explicit.slice(0, 40);
  const tag = String(node.tagName || "").toUpperCase();
  if (tag === "A" && node.hasAttribute?.("href")) return "link";
  if (tag === "BUTTON") return "button";
  if (tag === "SELECT") return "combobox";
  if (tag === "TEXTAREA") return "textbox";
  if (tag === "INPUT") {
    const t = String(node.getAttribute?.("type") || "text").toLowerCase();
    if (t === "submit" || t === "button" || t === "reset" || t === "image") return "button";
    if (t === "checkbox") return "checkbox";
    if (t === "radio") return "radio";
    if (t === "search") return "searchbox";
    if (t === "password") return "password_input";
    if (t === "file") return "file_input";
    if (t === "range") return "slider";
    return "textbox";
  }
  if ((node as HTMLElement).isContentEditable) return "textbox";
  if (/^H[1-6]$/.test(tag)) return "heading";
  return tag.toLowerCase();
}

export function resolveAbsHref(raw: unknown, baseUri?: string): string {
  if (!raw) return "";
  try {
    return agyClip(new URL(String(raw), baseUri || location.href).href, 400);
  } catch {
    return agyClip(raw, 400);
  }
}

function collectVisibleTextSimple(node: Element, cap: number): string {
  const parts: string[] = [];
  let len = 0;
  const SKIP = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE"]);
  const seen = new WeakSet<Node>();
  const rec = (n: Node | null | undefined): void => {
    if (!n || len >= cap || seen.has(n)) return;
    seen.add(n);
    if (n.nodeType === 3) {
      const t = String(n.textContent || "").replace(/\s+/g, " ").trim();
      if (t) {
        parts.push(t);
        len += t.length + 1;
      }
      return;
    }
    if (n.nodeType !== 1) return;
    const elem = n as Element;
    const tagUp = String(elem.tagName || "").toUpperCase();
    if (SKIP.has(tagUp)) return;
    if (elem !== node) {
      const st = agyVisWin(elem).getComputedStyle?.(elem);
      if (
        st &&
        (st.display === "none" ||
          st.visibility === "hidden" ||
          st.visibility === "collapse" ||
          parseFloat(st.opacity || "1") < 0.05 ||
          parseFloat(st.fontSize || "12") < 4)
      ) {
        return;
      }
    }
    const sr = getShadowRoot(elem);
    if (sr && sr.childNodes) {
      for (const ch of Array.from(sr.childNodes)) rec(ch);
    }
    if (elem.childNodes) {
      for (const ch of Array.from(elem.childNodes)) rec(ch);
    }
  };
  rec(node);
  return agyClip(parts.join(" "), cap);
}

export function describeElementFacts(el: Element): DescribedElementFacts {
  const doc = el.ownerDocument || document;
  const root = (typeof el.getRootNode === "function" ? el.getRootNode() : doc) as Document | ShadowRoot | Node;
  const byId = (id: string): Element | null => {
    try {
      const hit = typeof (root as Document).getElementById === "function" ? (root as Document).getElementById(id) : null;
      return hit || doc?.getElementById?.(id) || null;
    } catch {
      return null;
    }
  };

  const tag = String(el.tagName || "").toUpperCase();
  const docLevel = tag === "BODY" || tag === "HTML";
  const inputType = tag === "INPUT" ? String(el.getAttribute?.("type") || "text").toLowerCase() : "";
  const isSecret = agySecretField(el).secret;
  const isFormControl =
    tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || Boolean((el as HTMLElement).isContentEditable);
  const visibleText = docLevel || isSecret ? "" : collectVisibleTextSimple(el, 400);
  const ariaLabel = agyClip(el.getAttribute?.("aria-label") || "", 400);
  const labelledBy = agyClip(
    String(el.getAttribute?.("aria-labelledby") || "")
      .split(/\s+/)
      .filter(Boolean)
      .slice(0, 8)
      .map((id) => {
        const ref = byId(id);
        return ref ? collectVisibleTextSimple(ref, 400) : "";
      })
      .filter(Boolean)
      .join(" "),
    400
  );

  let labelFor = "";
  if (el.id) {
    try {
      const sel = `label[for="${cssEscapeSafe(el.id)}"]`;
      const lbl =
        (typeof (root as ParentNode).querySelector === "function" ? (root as ParentNode).querySelector(sel) : null) ||
        doc?.querySelector?.(sel) ||
        null;
      if (lbl) labelFor = collectVisibleTextSimple(lbl, 400);
    } catch {}
  }

  const parentLabelEl = el.closest?.("label") || null;
  const parentLabel = parentLabelEl ? collectVisibleTextSimple(parentLabelEl, 400) : "";
  const buttonValue =
    tag === "INPUT" && (inputType === "submit" || inputType === "button" || inputType === "reset")
      ? agyClip((el as HTMLInputElement).value || "", 400)
      : "";
  const placeholder = agyClip(el.getAttribute?.("placeholder") || "", 400);
  const title = agyClip(el.getAttribute?.("title") || el.getAttribute?.("alt") || "", 400);
  const rawText = docLevel || isSecret ? "" : agyClip((el as HTMLElement).innerText || el.textContent || "", 400);
  const name = docLevel
    ? agyClip(doc?.title || "", 400)
    : agyClip(
        (!isFormControl && visibleText) ||
          ariaLabel ||
          labelledBy ||
          labelFor ||
          parentLabel ||
          buttonValue ||
          placeholder ||
          title ||
          rawText,
        400
      );

  const role = inferRole(el);
  const href = tag === "A" ? resolveAbsHref(el.getAttribute?.("href") || "", el.baseURI) : "";
  const formAction = resolveAbsHref(
    el.getAttribute?.("formaction") || el.closest?.("form")?.getAttribute?.("action") || "",
    el.baseURI
  );

  const facts: ElementBindingFacts = {
    tag,
    role,
    name,
    visibleText,
    ariaLabel,
    labelledBy,
    labelFor,
    parentLabel,
    buttonValue,
    placeholder,
    title,
    href,
    formAction,
    inputType,
  };

  const hash = computeBindingHash(
    [
      tag,
      role,
      name,
      visibleText,
      ariaLabel,
      labelledBy,
      labelFor,
      parentLabel,
      buttonValue,
      placeholder,
      title,
      href,
      formAction,
      inputType,
      agyNodeToken(el),
    ].join("\u241f")
  );

  const riskSources = [
    visibleText,
    name,
    ariaLabel,
    labelledBy,
    labelFor,
    parentLabel,
    buttonValue,
    title,
    placeholder,
    rawText,
  ].filter(Boolean);

  return { facts, hash, riskSources };
}

function agyTopHitIn(doc: Document, x: number, y: number, skipOwn: boolean): { el: Element | null; own: boolean } {
  const win = doc.defaultView || window;
  let hits: Array<Element | null> = [];
  try {
    hits =
      typeof doc.elementsFromPoint === "function"
        ? doc.elementsFromPoint(x, y)
        : typeof doc.elementFromPoint === "function"
          ? [doc.elementFromPoint(x, y)]
          : [];
  } catch {}

  let top: Element | null = null;
  for (const h of hits) {
    if (!h) continue;
    if (agyIsOwnHost(h)) {
      if (skipOwn) continue;
      return { el: h, own: true };
    }
    if (win.getComputedStyle?.(h)?.pointerEvents === "none") continue;
    top = h;
    break;
  }

  let cur: Element | null = top;
  const seen = new Set<Element>();
  for (let d = 0; d < 10 && cur && !seen.has(cur); d += 1) {
    seen.add(cur);
    const sr = getShadowRoot(cur) as (ShadowRoot & { elementsFromPoint?: (px: number, py: number) => Element[] }) | null;
    if (!sr || typeof sr.elementsFromPoint !== "function") break;
    let next: Element | null = null;
    for (const ih of sr.elementsFromPoint(x, y)) {
      if (!ih || ih === cur) continue;
      if (win.getComputedStyle?.(ih)?.pointerEvents === "none") continue;
      if (sr.contains(ih)) next = ih;
      break;
    }
    if (!next) break;
    cur = next;
  }
  return { el: cur, own: false };
}

function agySeeThrough(node: Node | null, stopAt: Node): boolean {
  let op = 1;
  let n: Node | null = node;
  for (let d = 0; n && n !== stopAt && d < 40; d += 1) {
    if (n.nodeType === 1) {
      const st = agyVisWin(n).getComputedStyle?.(n as Element);
      if (st) {
        op *= parseFloat(st.opacity || "1");
        const m = /opacity\(\s*([\d.]+)(%?)\s*\)/.exec(String(st.filter || ""));
        if (m) op *= m[2] ? parseFloat(m[1]) / 100 : parseFloat(m[1]);
        if (op < 0.05) return true;
      }
    }
    n = n.parentNode && n.parentNode.nodeType === 11 ? (n.parentNode as ShadowRoot).host : n.parentNode;
  }
  return false;
}

function agyHitIsTarget(el: Element, hitEl: Element | null): boolean {
  if (!hitEl) return false;
  if (hitEl === el) return true;
  let s: Element | null = el;
  for (let d = 0; s && d < 10; d += 1) {
    const rn: Node | null = typeof s.getRootNode === "function" ? s.getRootNode() : null;
    if (!rn || !(rn as ShadowRoot).host) break;
    const host: Element = (rn as ShadowRoot).host;
    if (host === hitEl) return true;
    s = host;
  }
  if (el.contains?.(hitEl)) return !agySeeThrough(hitEl, el);
  const lbl = el.closest?.("label") || null;
  if (lbl && (hitEl === lbl || lbl.contains?.(hitEl))) return !agySeeThrough(hitEl, lbl);
  return Boolean(hitEl.contains?.(el));
}

function agyFramePoint(frame: Element, x: number, y: number): [number, number] {
  const fr = frame.getBoundingClientRect();
  const fst = agyVisWin(frame).getComputedStyle(frame);
  return [
    x - (fr.left + (parseFloat(fst.borderLeftWidth) || 0) + (parseFloat(fst.paddingLeft) || 0)),
    y - (fr.top + (parseFloat(fst.borderTopWidth) || 0) + (parseFloat(fst.paddingTop) || 0)),
  ];
}

export function agyClickReaches(
  el: Element,
  frames: readonly HTMLIFrameElement[],
  absX: number,
  absY: number,
  skipOwn: boolean
): ClickReachResult {
  let doc: Document | null = document;
  let x = absX;
  let y = absY;
  for (const f of frames) {
    if (!doc) return { ok: false, own: false, occluder: f };
    const hit = agyTopHitIn(doc, x, y, skipOwn);
    if (hit.own || hit.el !== f) return { ok: false, own: hit.own, occluder: hit.el };
    [x, y] = agyFramePoint(f, x, y);
    doc = f.contentDocument;
    if (!doc) return { ok: false, own: false, occluder: f };
  }
  if (!doc) return { ok: false, own: false, occluder: null };
  const hit = agyTopHitIn(doc, x, y, skipOwn);
  if (hit.own) return { ok: false, own: true, occluder: hit.el };
  if (!hit.el) return { ok: false, own: false, occluder: null };
  return agyHitIsTarget(el, hit.el)
    ? { ok: true, own: false, occluder: null }
    : { ok: false, own: false, occluder: hit.el };
}

export function verifyRefAtomic(args: VerifyRefAtomicArgs): VerifyRefAtomicResponse | ContentRpcErrorResponse {
  const refId = String(args?.refId ?? args?.ref_id ?? "").trim();
  const expectedBindingHash = args?.expectedBindingHash ?? args?.expected_binding_hash ?? null;
  const rawX = args?.clickX ?? args?.click_x ?? null;
  const rawY = args?.clickY ?? args?.click_y ?? null;
  const clickX = rawX !== null && rawX !== undefined && Number.isFinite(Number(rawX)) ? Number(rawX) : null;
  const clickY = rawY !== null && rawY !== undefined && Number.isFinite(Number(rawY)) ? Number(rawY) : null;

  const entry = lookupRefEntryAny(refId);
  const el = entry?.weakRef?.deref?.();
  if (!el || !el.isConnected) {
    return {
      ok: false,
      toctou: true,
      error: `Anti-TOCTOU guard: ${refId} detached right before click. Re-run browser_read_page.`,
    };
  }

  const frameChain = entry?.frameChain || [];
  const liveFrames: HTMLIFrameElement[] = [];
  let ox = 0;
  let oy = 0;
  for (const fw of frameChain) {
    const f = fw?.deref?.();
    if (!f || !f.isConnected) {
      return {
        ok: false,
        toctou: true,
        error: `Anti-TOCTOU guard: parent iframe for ${refId} detached right before click.`,
      };
    }
    liveFrames.push(f);
    const fr = f.getBoundingClientRect();
    const fWin = f.ownerDocument?.defaultView || window;
    const fst = fWin.getComputedStyle(f);
    ox += fr.left + (parseFloat(fst.borderLeftWidth) || 0) + (parseFloat(fst.paddingLeft) || 0);
    oy += fr.top + (parseFloat(fst.borderTopWidth) || 0) + (parseFloat(fst.paddingTop) || 0);
  }

  const r = el.getBoundingClientRect();
  if (r.width <= 0 || r.height <= 0) {
    return {
      ok: false,
      toctou: true,
      error: `Anti-TOCTOU guard: ${refId} became hidden right before click.`,
    };
  }
  const absLeft = r.left + ox;
  const absTop = r.top + oy;
  const absRight = absLeft + r.width;
  const absBottom = absTop + r.height;
  if (clickX !== null && clickY !== null) {
    const pad = 12;
    if (clickX < absLeft - pad || clickX > absRight + pad || clickY < absTop - pad || clickY > absBottom + pad) {
      return {
        ok: false,
        toctou: true,
        error: `Anti-TOCTOU guard: ${refId} shifted position right before click. Re-run browser_read_page.`,
      };
    }
  }

  const live = describeElementFacts(el);
  const liveHash = live.hash;
  if (expectedBindingHash && liveHash !== expectedBindingHash) {
    return {
      ok: false,
      toctou: true,
      error: `Anti-TOCTOU guard: ${refId} target mutated (${JSON.stringify(live.facts.name)}) before click. Re-run browser_read_page.`,
      liveHash,
    };
  }

  if (clickX !== null && clickY !== null) {
    const reach = agyClickReaches(el, liveFrames, clickX, clickY, false);
    if (!reach.ok) {
      const who = reach.own
        ? "the extension's own on-page controls"
        : reach.occluder && reach.occluder.nodeType === 1
          ? reach.occluder.tagName.toLowerCase()
          : "another element";
      return {
        ok: false,
        toctou: true,
        occluded: true,
        error: `Anti-TOCTOU guard: ${refId} is occluded by ${who} right before click. Nothing was clicked.`,
      };
    }
  }

  return { ok: true, bindingHash: liveHash };
}

const ACTIONABLE_SELECTOR =
  "button, a, input, select, textarea, [role='button'], [role='link'], [role='menuitem'], summary, label";

function deepHitAt(x: number, y: number, skipOwn: boolean): { own: boolean; el: Element | null; frames: HTMLIFrameElement[] } {
  let doc: Document = document;
  let cx = x;
  let cy = y;
  const frames: HTMLIFrameElement[] = [];
  for (let depth = 0; depth < 8; depth += 1) {
    const hit = agyTopHitIn(doc, cx, cy, skipOwn);
    if (hit.own) return { own: true, el: hit.el, frames };
    const el = hit.el;
    if (el && String(el.tagName || "").toUpperCase() === "IFRAME") {
      let inner: Document | null = null;
      try {
        inner = (el as HTMLIFrameElement).contentDocument;
      } catch {}
      if (inner) {
        frames.push(el as HTMLIFrameElement);
        [cx, cy] = agyFramePoint(el, cx, cy);
        doc = inner;
        continue;
      }
    }
    return { own: false, el, frames };
  }
  return { own: false, el: null, frames };
}

function deepActiveElementAcrossFrames(): Element | null {
  let a: Element | null = document.activeElement;
  for (let d = 0; d < 12 && a; d += 1) {
    const sr = getShadowRoot(a);
    if (sr && sr.activeElement) {
      a = sr.activeElement;
      continue;
    }
    if (String(a.tagName || "").toUpperCase() === "IFRAME") {
      let inner: Document | null = null;
      try {
        inner = (a as HTMLIFrameElement).contentDocument;
      } catch {}
      if (inner && inner.activeElement) {
        a = inner.activeElement;
        continue;
      }
    }
    break;
  }
  return a || document.body || document.documentElement;
}

export function describeActionTargets(
  args: DescribeActionTargetsArgs = {}
): DescribeActionTargetsResponse | ContentRpcErrorResponse {
  const specs = Array.isArray(args?.specs) ? args.specs : [];
  const strictOwn = Boolean(args?.strictOwn ?? args?.options?.strictOwn ?? false);
  const targets: DescribedActionTarget[] = [];

  for (const spec of specs) {
    let el: Element | null = null;
    let inFrame = false;
    let refName = "";
    if (spec && spec.kind === "ref") {
      const refId = String(spec.ref || "");
      const entry = lookupRefEntryAny(refId);
      el = entry?.weakRef?.deref?.() || null;
      if (!el || !el.isConnected) {
        return { ok: false, error: `Element ${refId} not found or detached. Run browser_read_page again.` };
      }
      for (const fw of entry?.frameChain || []) {
        const f = fw?.deref?.();
        if (!f || !f.isConnected) {
          return { ok: false, error: `Parent iframe for ${refId} was detached. Run browser_read_page again.` };
        }
      }
      inFrame = (entry?.frameChain || []).length > 0;
      refName = refId;
    } else if (spec && spec.kind === "point") {
      const px = Number(spec.x);
      const py = Number(spec.y);
      const hit = deepHitAt(px, py, !strictOwn);
      if (hit.own) {
        return {
          ok: false,
          own: true,
          error: "The extension's own on-page controls are at this point. Nothing was clicked.",
        };
      }
      if (!hit.el) {
        return { ok: false, error: `Nothing found at (${Math.round(px)}, ${Math.round(py)}).` };
      }
      el = hit.el.closest?.(ACTIONABLE_SELECTOR) || hit.el;
      inFrame = hit.frames.length > 0;
      refName = `point(${Math.round(px)},${Math.round(py)})`;
    } else if (spec && spec.kind === "focused") {
      el = deepActiveElementAcrossFrames();
      if (!el) return { ok: false, error: "No focused element available." };
      inFrame = (el.ownerDocument || document) !== document;
      refName = "focused element";
    } else {
      return { ok: false, error: "Unknown target kind" };
    }

    const described = describeElementFacts(el);
    targets.push({
      ref: refName,
      frame: inFrame ? "iframe" : "top",
      tag: described.facts.tag.toLowerCase(),
      role: described.facts.role,
      name: described.facts.name,
      text: described.facts.visibleText,
      aria_label: described.facts.ariaLabel,
      value: described.facts.buttonValue,
      title: described.facts.title,
      href: described.facts.href,
      form_action: described.facts.formAction,
      input_type: described.facts.inputType,
      binding_hash: described.hash,
    });
  }

  return {
    ok: true,
    targets,
    url: getCurrentLocationUrl(),
    title: String(document.title || ""),
  };
}

const SECRET_CANDIDATE_SELECTOR = "input,textarea,select,[contenteditable],iframe";

function isFixedToViewport(el: Element, ownerWin: Window): boolean {
  let cur: Element | null = el;
  for (let d = 0; cur && d < 64; d += 1) {
    const st = ownerWin.getComputedStyle?.(cur);
    if (st && st.position === "fixed") return true;
    if (cur.parentElement) {
      cur = cur.parentElement;
    } else {
      const rn: Node | null = typeof cur.getRootNode === "function" ? cur.getRootNode() : null;
      cur = rn && (rn as ShadowRoot).host ? (rn as ShadowRoot).host : null;
    }
  }
  return false;
}

export function collectSecretRects(args: CollectSecretRectsArgs = {}): CollectSecretRectsResponse {
  resetVisibilityCaches();
  const fullPage = Boolean(args?.fullPage ?? args?.full_page ?? false);
  const vw = Math.max(1, window.innerWidth || document.documentElement?.clientWidth || 1280);
  const vh = Math.max(1, window.innerHeight || document.documentElement?.clientHeight || 800);
  const dpr = Number(window.devicePixelRatio || 1) || 1;
  const docEl = document.scrollingElement || document.documentElement;
  const scrollX = Math.round(window.scrollX || docEl?.scrollLeft || 0);
  const scrollY = Math.round(window.scrollY || docEl?.scrollTop || 0);
  const vv = (window as Window & { visualViewport?: VisualViewport }).visualViewport;
  const visualViewportOffset = {
    left: Number.isFinite(Number(vv?.offsetLeft)) ? Number(vv?.offsetLeft) : 0,
    top: Number.isFinite(Number(vv?.offsetTop)) ? Number(vv?.offsetTop) : 0,
    scale: Number.isFinite(Number(vv?.scale)) && Number(vv?.scale) > 0 ? Number(vv?.scale) : 1,
  };

  const rects: SecretFieldRect[] = [];
  const visitedElements = new WeakSet<Node>();
  const visitedRoots = new WeakSet<Node>();
  const now = (): number =>
    typeof performance !== "undefined" && typeof performance.now === "function" ? performance.now() : Date.now();
  const deadline = now() + 200;
  const MAX_RECTS = 256;

  const inspectCandidate = (
    el: Element,
    ownerWin: Window,
    ox: number,
    oy: number,
    frameDepth: number,
    inFixedTop: boolean
  ): void => {
    if (!el || rects.length >= MAX_RECTS || visitedElements.has(el)) return;
    visitedElements.add(el);
    if (agyIsOwnHost(el)) return;

    const tag = String(el.tagName || "").toUpperCase();
    if (tag === "SCRIPT" || tag === "STYLE" || tag === "NOSCRIPT" || tag === "TEMPLATE") return;

    if (tag === "IFRAME") {
      if (frameDepth >= 12) return;
      try {
        const iframe = el as HTMLIFrameElement;
        if (iframe.contentDocument && iframe.contentWindow) {
          const fr = iframe.getBoundingClientRect();
          const fst = ownerWin.getComputedStyle?.(iframe);
          const nx =
            ox + fr.left + (parseFloat(fst?.borderLeftWidth || "0") || 0) + (parseFloat(fst?.paddingLeft || "0") || 0);
          const ny =
            oy + fr.top + (parseFloat(fst?.borderTopWidth || "0") || 0) + (parseFloat(fst?.paddingTop || "0") || 0);
          const frameFixedTop = inFixedTop || (ownerWin === window && isFixedToViewport(iframe, window));
          scanRoot(iframe.contentDocument, iframe.contentWindow, nx, ny, frameDepth + 1, frameFixedTop);
        }
      } catch {}
      return;
    }

    const isCandidateControl =
      tag === "INPUT" ||
      tag === "TEXTAREA" ||
      tag === "SELECT" ||
      Boolean((el as HTMLElement).isContentEditable) ||
      (el.hasAttribute?.("contenteditable") &&
        String(el.getAttribute?.("contenteditable") || "").toLowerCase() !== "false");
    if (!isCandidateControl) return;

    if (!agySecretField(el).secret) return;
    const style = ownerWin.getComputedStyle?.(el);
    const r = el.getBoundingClientRect();
    if (!style || r.width <= 1 || r.height <= 1 || !agyVisElementVisible(el, style, r)) return;

    let left: number;
    let top: number;
    let right: number;
    let bottom: number;
    if (fullPage) {
      const elemFixedTop = inFixedTop || (ownerWin === window && isFixedToViewport(el, window));
      const dx = elemFixedTop ? ox : ox + scrollX;
      const dy = elemFixedTop ? oy : oy + scrollY;
      left = Math.max(0, r.left + dx);
      top = Math.max(0, r.top + dy);
      right = Math.max(0, r.right + dx);
      bottom = Math.max(0, r.bottom + dy);
    } else {
      left = Math.max(0, Math.min(vw, r.left + ox));
      top = Math.max(0, Math.min(vh, r.top + oy));
      right = Math.max(0, Math.min(vw, r.right + ox));
      bottom = Math.max(0, Math.min(vh, r.bottom + oy));
    }

    if (right - left >= 2 && bottom - top >= 2) {
      const rx = Math.round(left);
      const ry = Math.round(top);
      rects.push({
        x: rx,
        y: ry,
        left: rx,
        top: ry,
        width: Math.round(right - left),
        height: Math.round(bottom - top),
      });
    }
  };

  const scanRoot = (
    container: Document | ShadowRoot | Element | null | undefined,
    ownerWin: Window,
    ox: number,
    oy: number,
    depth: number,
    inFixedTop: boolean
  ): void => {
    if (!container || depth > 28 || rects.length >= MAX_RECTS || visitedRoots.has(container)) return;
    visitedRoots.add(container);

    // 1. Fast selector query first so large/deep SPAs never drop light-DOM secret inputs or iframes.
    if (typeof (container as ParentNode).querySelectorAll === "function") {
      let candidates: ArrayLike<Element> = [];
      try {
        candidates = (container as ParentNode).querySelectorAll(SECRET_CANDIDATE_SELECTOR) || [];
      } catch {}
      for (let i = 0; i < candidates.length && rects.length < MAX_RECTS; i += 1) {
        inspectCandidate(candidates[i], ownerWin, ox, oy, depth, inFixedTop);
      }
    }

    // 2. Traverse open and closed shadow roots (plus fallback candidate inspection for minimal mock DOMs).
    const doc = container.nodeType === 9 ? (container as Document) : container.ownerDocument || document;
    const startNode: Node | null =
      container.nodeType === 9 ? (container as Document).body || (container as Document).documentElement : container;
    if (!startNode) return;

    if (startNode.nodeType === 1) {
      const selfEl = startNode as Element;
      inspectCandidate(selfEl, ownerWin, ox, oy, depth, inFixedTop);
      const selfSr = getShadowRoot(selfEl);
      if (selfSr) scanRoot(selfSr, ownerWin, ox, oy, depth + 1, inFixedTop);
    }

    if (typeof doc?.createTreeWalker === "function") {
      try {
        const walker = doc.createTreeWalker(startNode, 1);
        let cur = walker.nextNode() as Element | null;
        let steps = 0;
        while (cur && rects.length < MAX_RECTS) {
          steps += 1;
          if ((steps & 255) === 0 && now() > deadline) break;
          if (!agyIsOwnHost(cur)) {
            const sr = getShadowRoot(cur);
            if (sr) {
              scanRoot(sr, ownerWin, ox, oy, depth + 1, inFixedTop);
            }
            if (!visitedElements.has(cur)) {
              inspectCandidate(cur, ownerWin, ox, oy, depth, inFixedTop);
            }
          }
          cur = walker.nextNode() as Element | null;
        }
        return;
      } catch {}
    }

    const stack: Element[] = [];
    const pushKids = (n: Node): void => {
      const kids = (n as ParentNode).children;
      if (kids && kids.length > 0) {
        for (let i = kids.length - 1; i >= 0; i -= 1) stack.push(kids[i]);
      } else if (n.childNodes && n.childNodes.length > 0) {
        for (let i = n.childNodes.length - 1; i >= 0; i -= 1) {
          const ch = n.childNodes[i];
          if (ch && ch.nodeType === 1) stack.push(ch as Element);
        }
      }
    };
    pushKids(startNode);
    let steps = 0;
    while (stack.length > 0 && rects.length < MAX_RECTS) {
      const cur = stack.pop()!;
      steps += 1;
      if ((steps & 255) === 0 && now() > deadline) break;
      if (agyIsOwnHost(cur)) continue;
      const tag = String(cur.tagName || "").toUpperCase();
      if (tag === "SCRIPT" || tag === "STYLE" || tag === "NOSCRIPT" || tag === "TEMPLATE") continue;
      if (!visitedElements.has(cur)) {
        inspectCandidate(cur, ownerWin, ox, oy, depth, inFixedTop);
      }
      const sr = getShadowRoot(cur);
      if (sr) {
        scanRoot(sr, ownerWin, ox, oy, depth + 1, inFixedTop);
      }
      if (tag !== "IFRAME") {
        pushKids(cur);
      }
    }
  };

  scanRoot(document, window, 0, 0, 0, false);

  return {
    ok: true,
    rects,
    scrollX,
    scrollY,
    viewportWidth: vw,
    viewportHeight: vh,
    viewport: { width: vw, height: vh, device_pixel_ratio: dpr },
    visualViewportOffset,
    ...(fullPage ? { fullPage: true } : {}),
  };
}
