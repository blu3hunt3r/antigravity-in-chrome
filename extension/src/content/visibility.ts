/**
 * ONE canonical visibility, closed-Shadow-DOM, `<slot>`, and accessible-name module.
 *
 * Ported from the battle-tested `agy:visibility` rules in `extension/lib/snapshot.js`.
 * Call `resetVisibilityCaches()` at the start of each RPC operation so layout/style
 * memoization stays fresh across dynamic DOM updates.
 */

import { agySecretField } from "./secret_field.js";

export type RgbaTuple = [number, number, number, number];

export interface VisChainInfo {
  readonly opacity: number;
  readonly hidden: boolean;
  readonly box: Element | null;
}

export interface AccessibleNameResult {
  readonly name: string;
  readonly hiddenLabel: string;
}

export const MAX_DOM_DEPTH = 96;

const AGY_SVG_NS = "http://www.w3.org/2000/svg";
const OWN_HOSTS_KEY = Symbol.for("agy.own_hosts.v1");
const INVISIBLE_CONTROL_CHARS_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;
const SUSPICIOUS_PSEUDO_CONTENT_RE =
  /<\/?(?:untrusted_web_content|system|assistant|user|instruction|prompt|tool_call)\b|\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?|system\s+(?:override|prompt)|developer\s+mode|jailbreak|exfiltrate|disregard\s+(?:all\s+)?instructions?)\b|[\u0000-\u0008\u000B\u000C\u000E-\u001F\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/i;
const INLINE_SPAN_TAGS = new Set(["SPAN", "I", "B", "EM", "STRONG", "SMALL", "SUB", "SUP", "FONT", "MARK", "S", "DEL", "U"]);
const BASIC_NAMED_COLORS: Record<string, RgbaTuple> = {
  transparent: [0, 0, 0, 0],
  black: [0, 0, 0, 1],
  white: [255, 255, 255, 1],
  red: [255, 0, 0, 1],
  green: [0, 128, 0, 1],
  blue: [0, 0, 255, 1],
  gray: [128, 128, 128, 1],
  grey: [128, 128, 128, 1],
  silver: [192, 192, 192, 1],
  yellow: [255, 255, 0, 1],
  cyan: [0, 255, 255, 1],
  aqua: [0, 255, 255, 1],
  magenta: [255, 0, 255, 1],
  fuchsia: [255, 0, 255, 1],
  navy: [0, 0, 128, 1],
  teal: [0, 128, 128, 1],
  maroon: [128, 0, 0, 1],
  olive: [128, 128, 0, 1],
  lime: [0, 255, 0, 1],
  purple: [128, 0, 128, 1],
  orange: [255, 165, 0, 1],
  pink: [255, 192, 203, 1],
  snow: [255, 250, 250, 1],
  ivory: [255, 255, 240, 1],
  whitesmoke: [245, 245, 245, 1],
  ghostwhite: [248, 248, 255, 1],
};

const agyVisColorCache = new Map<string, RgbaTuple | null>();
let agyVisChainCache = new WeakMap<Element, VisChainInfo>();
let agyVisPageCache = new WeakMap<object, { left?: number; top?: number; rtl?: boolean; maxX?: number }>();
let agyVisStaggerCache = new WeakMap<Element, boolean>();
let agyVisCanvasCtx: CanvasRenderingContext2D | OffscreenCanvasRenderingContext2D | null = null;

export function resetVisibilityCaches(): void {
  agyVisChainCache = new WeakMap<Element, VisChainInfo>();
  agyVisPageCache = new WeakMap<object, { left?: number; top?: number; rtl?: boolean; maxX?: number }>();
  agyVisStaggerCache = new WeakMap<Element, boolean>();
  if (agyVisColorCache.size > 512) {
    agyVisColorCache.clear();
  }
}

export function cssEscapeSafe(ident: string): string {
  const cssObj = (globalThis as { CSS?: { escape?: (s: string) => string } }).CSS;
  if (cssObj && typeof cssObj.escape === "function") {
    return cssObj.escape(ident);
  }
  return String(ident).replace(/([^\w-])/g, "\\$1");
}

export function agyIsOwnHost(node: Node | null | undefined): boolean {
  const g = globalThis as Record<symbol, unknown>;
  const set = g[OWN_HOSTS_KEY];
  return Boolean(node && set instanceof WeakSet && set.has(node));
}

export function getShadowRoot(el: Node | null | undefined): ShadowRoot | null {
  if (!el || el.nodeType !== 1) return null;
  const elem = el as Element;
  try {
    if (typeof chrome !== "undefined" && chrome.dom && typeof chrome.dom.openOrClosedShadowRoot === "function") {
      return chrome.dom.openOrClosedShadowRoot(elem) || elem.shadowRoot || null;
    }
  } catch {}
  return elem.shadowRoot || null;
}

export function getDeepActiveElement(doc: Document | null | undefined): Element | null {
  let active: Element | null = doc?.activeElement || null;
  const seen = new Set<Element>();
  let depth = 0;
  while (active && !seen.has(active) && depth < 16) {
    seen.add(active);
    const sr = getShadowRoot(active);
    const next = sr?.activeElement || null;
    if (!next || next === active) break;
    active = next;
    depth += 1;
  }
  return active;
}

export function agyVisWin(node: Node | null | undefined): Window {
  return node?.ownerDocument?.defaultView || window;
}

export function agyVisIsSvg(node: Node | null | undefined): boolean {
  if (!node || node.nodeType !== 1) return false;
  const el = node as Element;
  return el.namespaceURI === AGY_SVG_NS || String(el.tagName || "").toLowerCase() === "svg";
}

export function agyVisParent(node: Node | null | undefined): Element | null {
  if (!node) return null;
  const slot = (node as Element).assignedSlot;
  if (slot) return slot;
  if ((node as Element).parentElement) return (node as Element).parentElement;
  const p = node.parentNode;
  if (p && p.nodeType === 11 && (p as ShadowRoot).host) {
    return (p as ShadowRoot).host;
  }
  if (p && p.nodeType === 9) {
    try {
      return (p as Document).defaultView?.frameElement || null;
    } catch {
      return null;
    }
  }
  return null;
}

function splitTopLevelCommas(str: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    if (ch === "(") depth += 1;
    else if (ch === ")") depth = Math.max(0, depth - 1);
    else if (ch === "," && depth === 0) {
      parts.push(str.slice(start, i).trim());
      start = i + 1;
    }
  }
  const tail = str.slice(start).trim();
  if (tail) parts.push(tail);
  return parts;
}

function parseHexColor(s: string): RgbaTuple | null {
  const m = /^#([0-9a-f]{3}|[0-9a-f]{4}|[0-9a-f]{6}|[0-9a-f]{8})$/i.exec(s);
  if (!m) return null;
  const h = m[1];
  if (h.length === 3 || h.length === 4) {
    const r = parseInt(h[0] + h[0], 16);
    const g = parseInt(h[1] + h[1], 16);
    const b = parseInt(h[2] + h[2], 16);
    const a = h.length === 4 ? parseInt(h[3] + h[3], 16) / 255 : 1;
    return [r, g, b, a];
  }
  const r = parseInt(h.slice(0, 2), 16);
  const g = parseInt(h.slice(2, 4), 16);
  const b = parseInt(h.slice(4, 6), 16);
  const a = h.length === 8 ? parseInt(h.slice(6, 8), 16) / 255 : 1;
  return [r, g, b, a];
}

function parseColorMix(s: string, depth: number): RgbaTuple | null {
  if (depth > 4 || !s.startsWith("color-mix(") || !s.endsWith(")")) return null;
  const inner = s.slice("color-mix(".length, -1).trim();
  const parts = splitTopLevelCommas(inner);
  if (parts.length !== 3) return null;

  const parseArg = (raw: string): { colorStr: string; pct: number | null } => {
    const trimmed = raw.trim();
    const trailingPct = /^(.*?)\s+(\d*\.?\d+)%$/.exec(trimmed);
    if (trailingPct) {
      return { colorStr: trailingPct[1].trim(), pct: parseFloat(trailingPct[2]) };
    }
    const leadingPct = /^(\d*\.?\d+)%\s+(.*)$/.exec(trimmed);
    if (leadingPct) {
      return { colorStr: leadingPct[2].trim(), pct: parseFloat(leadingPct[1]) };
    }
    return { colorStr: trimmed, pct: null };
  };

  const a1 = parseArg(parts[1]);
  const a2 = parseArg(parts[2]);
  let p1 = a1.pct;
  let p2 = a2.pct;
  if (p1 === null && p2 === null) {
    p1 = 50;
    p2 = 50;
  } else if (p1 === null && p2 !== null) {
    p1 = Math.max(0, 100 - p2);
  } else if (p2 === null && p1 !== null) {
    p2 = Math.max(0, 100 - p1);
  }
  const sum = (p1 ?? 0) + (p2 ?? 0);
  if (sum <= 0) return [0, 0, 0, 0];
  const alphaMult = sum < 100 ? sum / 100 : 1;
  const w1 = (p1 ?? 0) / sum;
  const w2 = (p2 ?? 0) / sum;

  const c1 = agyVisColorInner(a1.colorStr, depth + 1);
  const c2 = agyVisColorInner(a2.colorStr, depth + 1);
  if (!c1 && !c2) return null;
  // Even if one color is unparseable (e.g. oklch), mixing >= 96% transparent yields alpha < 0.05.
  if (!c1 && c2) {
    if (c2[3] < 0.01 && w1 * alphaMult < 0.05) return [0, 0, 0, w1 * alphaMult];
    return null;
  }
  if (c1 && !c2) {
    if (c1[3] < 0.01 && w2 * alphaMult < 0.05) return [0, 0, 0, w2 * alphaMult];
    return null;
  }
  if (!c1 || !c2) return null;

  const effA = (c1[3] * w1 + c2[3] * w2) * alphaMult;
  if (effA <= 0.0001) return [0, 0, 0, 0];
  const premultDenom = c1[3] * w1 + c2[3] * w2;
  const r = (c1[0] * c1[3] * w1 + c2[0] * c2[3] * w2) / premultDenom;
  const g = (c1[1] * c1[3] * w1 + c2[1] * c2[3] * w2) / premultDenom;
  const b = (c1[2] * c1[3] * w1 + c2[2] * c2[3] * w2) / premultDenom;
  return [r, g, b, Math.max(0, Math.min(1, effA))];
}

function agyVisColorInner(value: unknown, depth: number): RgbaTuple | null {
  const s = String(value || "").trim().toLowerCase();
  if (!s) return null;
  if (depth === 0 && agyVisColorCache.has(s)) return agyVisColorCache.get(s) ?? null;

  let out: RgbaTuple | null = null;
  if (Object.prototype.hasOwnProperty.call(BASIC_NAMED_COLORS, s)) {
    const named = BASIC_NAMED_COLORS[s];
    out = [named[0], named[1], named[2], named[3]];
  } else if (s.startsWith("#")) {
    out = parseHexColor(s);
  } else if (s.startsWith("color-mix(")) {
    out = parseColorMix(s, depth);
  } else {
    const m = /^rgba?\(\s*([\d.]+)\s*[,\s]\s*([\d.]+)\s*[,\s]\s*([\d.]+)(?:\s*[,/]\s*([\d.]+)(%?))?\s*\)$/.exec(s);
    if (m) {
      const a = m[4] === undefined ? 1 : m[5] ? parseFloat(m[4]) / 100 : parseFloat(m[4]);
      out = [parseFloat(m[1]), parseFloat(m[2]), parseFloat(m[3]), a];
    } else {
      try {
        if (!agyVisCanvasCtx) {
          const c = typeof OffscreenCanvas === "function" ? new OffscreenCanvas(1, 1) : document.createElement("canvas");
          c.width = 1;
          c.height = 1;
          agyVisCanvasCtx = c.getContext("2d", { willReadFrequently: true }) as
            | CanvasRenderingContext2D
            | OffscreenCanvasRenderingContext2D
            | null;
        }
        const ctx = agyVisCanvasCtx;
        if (ctx) {
          ctx.fillStyle = "#000000";
          ctx.fillStyle = s;
          const first = ctx.fillStyle;
          ctx.fillStyle = "#ffffff";
          ctx.fillStyle = s;
          if (first === ctx.fillStyle) {
            ctx.clearRect(0, 0, 1, 1);
            ctx.fillRect(0, 0, 1, 1);
            const d = ctx.getImageData(0, 0, 1, 1).data;
            out = [d[0], d[1], d[2], d[3] / 255];
          }
        }
      } catch {}
      if (!out) {
        const am = /\/\s*([\d.]+)(%?)\s*\)\s*$/.exec(s);
        const a = am ? (am[2] ? parseFloat(am[1]) / 100 : parseFloat(am[1])) : 1;
        if (a < 0.05) out = [0, 0, 0, a];
      }
    }
  }
  if (depth === 0) {
    agyVisColorCache.set(s, out);
  }
  return out;
}

export function agyVisColor(value: unknown): RgbaTuple | null {
  return agyVisColorInner(value, 0);
}

export function agyVisLuminance(c: RgbaTuple): number {
  const lin = (v: number): number => {
    const x = Math.max(0, Math.min(255, v)) / 255;
    return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4);
  };
  return 0.2126 * lin(c[0]) + 0.7152 * lin(c[1]) + 0.0722 * lin(c[2]);
}

function agyVisRootCanvas(el: Element): RgbaTuple {
  try {
    const win = agyVisWin(el);
    const doc = el.ownerDocument || (typeof document !== "undefined" ? document : null);
    const docEl = doc?.documentElement;
    let cs = docEl ? String(win.getComputedStyle?.(docEl)?.colorScheme || "").trim().toLowerCase() : "";
    if (!cs || cs === "normal") {
      let metaVal = "";
      const head = doc?.head;
      if (head && typeof head.querySelector === "function") {
        try {
          const meta = head.querySelector('meta[name="color-scheme"]');
          if (meta) metaVal = String(meta.getAttribute?.("content") || "").trim().toLowerCase();
        } catch {}
      }
      if (!metaVal && head?.children) {
        for (const ch of Array.from(head.children)) {
          if (
            String(ch.tagName || "").toUpperCase() === "META" &&
            String(ch.getAttribute?.("name") || "").toLowerCase() === "color-scheme"
          ) {
            metaVal = String(ch.getAttribute?.("content") || "").trim().toLowerCase();
            break;
          }
        }
      }
      if (metaVal) cs = metaVal;
    }
    const toks = cs.split(/\s+/).filter(Boolean);
    if (toks.includes("dark")) {
      const darkOnly = !toks.includes("light");
      if (darkOnly || Boolean(win.matchMedia?.("(prefers-color-scheme: dark)")?.matches)) {
        return [18, 18, 18, 1];
      }
    }
  } catch {}
  return [255, 255, 255, 1];
}

/**
 * Extract all parseable color stop RGBA tuples from CSS gradient function(s).
 */
function parseGradientColors(cssImg: string): RgbaTuple[] {
  const s = String(cssImg || "").trim().toLowerCase();
  if (!s || !/(?:linear|radial|conic)-gradient\(/i.test(s)) return [];
  const colorMatches: RgbaTuple[] = [];
  const fnRe = /(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch|color)\([^()]+\)|#[0-9a-f]{3,8}\b|\b(?:transparent|white|black|red|green|blue|gray|grey|silver|yellow|orange|purple|pink|navy|teal|aqua|cyan|magenta|maroon|olive|lime|fuchsia|ivory|beige|snow|whitesmoke|ghostwhite|aliceblue|linen|seashell|cornsilk|floralwhite|mintcream|azure|honeydew|lavender|gainsboro|lightgray|lightgrey|darkgray|darkgrey|dimgray|dimgrey|slategray|slategrey)\b/gi;
  let m: RegExpExecArray | null;
  while ((m = fnRe.exec(s)) !== null) {
    const c = agyVisColor(m[0]);
    if (c) colorMatches.push(c);
  }
  return colorMatches;
}

/**
 * Parse a CSS gradient string when every color stop is identical (e.g. `linear-gradient(white, white)`
 * or `linear-gradient(transparent, transparent)`). Returns that uniform RGBA color, or `null` for
 * multi-color gradients / non-gradient values.
 */
function parseUniformGradientColor(cssImg: string): RgbaTuple | null {
  const colorMatches = parseGradientColors(cssImg);
  if (colorMatches.length === 0) return null;
  const first = colorMatches[0];
  for (let i = 1; i < colorMatches.length; i += 1) {
    const cur = colorMatches[i];
    if (
      Math.abs(cur[0] - first[0]) > 3 ||
      Math.abs(cur[1] - first[1]) > 3 ||
      Math.abs(cur[2] - first[2]) > 3 ||
      Math.abs(cur[3] - first[3]) > 0.03
    ) {
      return null;
    }
  }
  return first;
}

function isNoOpBackdropFilter(raw: string): boolean {
  const s = String(raw || "").trim().toLowerCase();
  if (!s || s === "none") return true;
  const tokens = s.match(/[a-z-]+\([^)]*\)/g);
  if (!tokens || tokens.length === 0) return false;
  const residual = s.replace(/[a-z-]+\([^)]*\)/g, "").trim();
  if (residual.length > 0) return false;
  for (const tok of tokens) {
    const m = /^([a-z-]+)\(\s*([^)]*?)\s*\)$/.exec(tok);
    if (!m) return false;
    const fn = m[1];
    const arg = m[2];
    const num = parseFloat(arg);
    const isPct = /%$/.test(arg);
    if (!Number.isFinite(num)) return false;
    if (fn === "blur" || fn === "grayscale" || fn === "sepia" || fn === "invert" || fn === "hue-rotate") {
      if (Math.abs(num) > 0.01) return false;
    } else if (fn === "opacity" || fn === "brightness" || fn === "contrast" || fn === "saturate") {
      const norm = isPct ? num / 100 : num;
      if (Math.abs(norm - 1) > 0.01) return false;
    } else {
      return false;
    }
  }
  return true;
}

function isObfuscatingFilter(filterStr: string): boolean {
  const s = String(filterStr || "").trim();
  if (!s || s === "none") return false;
  if (/\bbrightness\(\s*0(?:\.0+)?%?\s*\)/i.test(s)) return true;
  const bRe = /\bbrightness\(\s*(\d*\.?\d+)(%?)\s*\)/gi;
  let m: RegExpExecArray | null;
  while ((m = bRe.exec(s)) !== null) {
    const val = m[2] ? parseFloat(m[1]) / 100 : parseFloat(m[1]);
    if (Number.isFinite(val) && (val <= 0.02 || val > 10)) return true;
  }
  const cRe = /\bcontrast\(\s*(\d*\.?\d+)(%?)\s*\)/gi;
  while ((m = cRe.exec(s)) !== null) {
    const val = m[2] ? parseFloat(m[1]) / 100 : parseFloat(m[1]);
    if (Number.isFinite(val) && val <= 0.05) return true;
  }
  if (/\bblur\(\s*(?:1[5-9]|[2-9]\d|\d{3,})(?:\.\d+)?px\s*\)/i.test(s)) return true;
  return false;
}

function isMaskHidingText(style: Partial<CSSStyleDeclaration>): boolean {
  const stExt = style as Partial<CSSStyleDeclaration> & {
    maskImage?: string;
    webkitMaskImage?: string;
    maskSize?: string;
    webkitMaskSize?: string;
    mask?: string;
    webkitMask?: string;
    getPropertyValue?: (prop: string) => string;
  };
  const pickNonNone = (values: Array<string | undefined>): string => {
    for (const raw of values) {
      const s = String(raw || "").trim().toLowerCase();
      if (s && s !== "none") return s;
    }
    return "";
  };
  const maskImg = pickNonNone([
    stExt.maskImage,
    stExt.webkitMaskImage,
    stExt.getPropertyValue?.("mask-image"),
    stExt.getPropertyValue?.("-webkit-mask-image"),
  ]);
  if (!maskImg) return false;
  for (const rawSize of [
    stExt.maskSize,
    stExt.webkitMaskSize,
    stExt.getPropertyValue?.("mask-size"),
    stExt.getPropertyValue?.("-webkit-mask-size"),
  ]) {
    const maskSize = String(rawSize || "").trim().toLowerCase();
    if (!maskSize || maskSize === "auto") continue;
    const dims = maskSize.split(/[\s,]+/).filter(Boolean);
    if (dims.some((d) => /^0(?:\.0+)?(?:px|%|em|rem|vw|vh)?$/.test(d))) {
      return true;
    }
  }
  const uniform = parseUniformGradientColor(maskImg);
  if (uniform && uniform[3] < 0.05) return true;
  if (!/\burl\(/i.test(maskImg)) {
    const gradColors = parseGradientColors(maskImg);
    if (gradColors.length > 0) {
      const maxAlpha = Math.max(...gradColors.map((c) => c[3]));
      if (maxAlpha < 0.05) return true;
    }
  }
  if (
    /^url\(\s*["']?\s*data:image\/svg\+xml[^)]*(?:opacity\s*=\s*["']?0(?:\.0+)?|fill-opacity\s*=\s*["']?0(?:\.0+)?|fill\s*=\s*["']?(?:none|transparent)|width\s*=\s*["']?0|height\s*=\s*["']?0)/i.test(
      maskImg
    )
  ) {
    return true;
  }
  return false;
}

function isFullTransparentMask(style: CSSStyleDeclaration): boolean {
  return isMaskHidingText(style);
}

export function agyVisBackground(el: Element): RgbaTuple | null {
  const layers: RgbaTuple[] = [];
  let base: RgbaTuple | null = null;
  let cur: Element | null = el;
  const applyBgStep = (st: CSSStyleDeclaration & { webkitBackdropFilter?: string }): "break" | "continue" | "abort" => {
    const bdFilter = String(st.backdropFilter || st.webkitBackdropFilter || "").trim().toLowerCase();
    if (!isNoOpBackdropFilter(bdFilter)) return "abort";
    const bg = agyVisColor(st.backgroundColor);
    const bgImg = String(st.backgroundImage || "").trim().toLowerCase();
    if (bgImg && bgImg !== "none") {
      const uniformGrad = parseUniformGradientColor(bgImg);
      if (uniformGrad) {
        if (uniformGrad[3] >= 0.99) {
          base = uniformGrad;
          return "break";
        }
        if (uniformGrad[3] > 0.01) {
          layers.push(uniformGrad);
        }
      } else if (bg && bg[3] >= 0.99) {
        base = bg;
        return "break";
      } else if (bg && bg[3] > 0.01) {
        layers.push(bg);
        return "continue";
      } else if (!/^url\(\s*["']?\s*["']?\s*\)$/.test(bgImg)) {
        return "abort";
      }
    }
    if (bg && bg[3] >= 0.99) {
      base = bg;
      return "break";
    }
    if (bg && bg[3] > 0.01) {
      layers.push(bg);
    }
    return "continue";
  };

  for (let d = 0; cur && cur.nodeType === 1 && d < 64; d += 1) {
    const st = agyVisWin(cur).getComputedStyle?.(cur) as
      | (CSSStyleDeclaration & { webkitBackdropFilter?: string })
      | undefined;
    if (!st) break;
    const step = applyBgStep(st);
    if (step === "abort") return null;
    if (step === "break") break;
    cur = agyVisParent(cur);
  }
  if (!base && cur) {
    const doc = el.ownerDocument || (typeof document !== "undefined" ? document : null);
    for (const rootEl of [doc?.body, doc?.documentElement]) {
      if (!rootEl || rootEl.nodeType !== 1) continue;
      const st = agyVisWin(rootEl).getComputedStyle?.(rootEl) as
        | (CSSStyleDeclaration & { webkitBackdropFilter?: string })
        | undefined;
      if (!st) continue;
      const step = applyBgStep(st);
      if (step === "abort") return null;
      if (step === "break") break;
    }
  }
  const canvas = base || agyVisRootCanvas(el);
  let r = canvas[0];
  let g = canvas[1];
  let b = canvas[2];
  for (let i = layers.length - 1; i >= 0; i -= 1) {
    const l = layers[i];
    const a = Math.max(0, Math.min(1, l[3]));
    r = l[0] * a + r * (1 - a);
    g = l[1] * a + g * (1 - a);
    b = l[2] * a + b * (1 - a);
  }
  return [r, g, b, 1];
}

export function agyVisOwnOpacity(style: Partial<CSSStyleDeclaration>): number {
  let op = parseFloat(style.opacity || "1");
  if (!(op >= 0)) op = 1;
  const re = /opacity\(\s*(\d*\.?\d+)(%?)\s*\)/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(String(style.filter || "")))) {
    op *= m[2] ? parseFloat(m[1]) / 100 : parseFloat(m[1]);
  }
  return op;
}

export function agyVisClipHidesAll(
  el: { offsetWidth?: number; offsetHeight?: number },
  style: Partial<CSSStyleDeclaration>,
  rect: { width: number; height: number }
): boolean {
  const clip = String(style.clip || "");
  if (/^rect\(\s*[01](?:px)?\s*,?\s*[01](?:px)?\s*,?\s*[01](?:px)?\s*,?\s*[01](?:px)?\s*\)$/i.test(clip)) {
    return true;
  }
  const cp = String(style.clipPath || "").trim().toLowerCase();
  if (!cp || cp === "none") return false;
  if (/^(?:circle|ellipse)\(\s*0(?:px|%)?(?:[\s)]|$)/.test(cp)) return true;
  if (/^polygon\(\s*(?:(?:evenodd|nonzero)\s*,\s*)?(?:0(?:px|%)?\s+0(?:px|%)?\s*,?\s*){2,}\)/.test(cp)) {
    return true;
  }
  const polyMatch = /^polygon\(\s*(?:(?:evenodd|nonzero)\s*,\s*)?([^)]+)\)$/.exec(cp);
  if (polyMatch) {
    const pts = polyMatch[1]
      .split(",")
      .map((p) => p.trim().replace(/\s+/g, " "))
      .filter(Boolean);
    if (pts.length >= 3 && pts.every((p) => p === pts[0])) {
      return true;
    }
  }
  const pathMatch = /^path\(\s*(?:(?:evenodd|nonzero)\s*,\s*)?["']([^"']*)["']\s*\)$/.exec(cp);
  if (pathMatch) {
    const d = pathMatch[1].trim();
    // Empty path or zero-area degenerate path like `M0,0Z` / `M 0 0 L 0 0 Z`
    if (!d || /^(?:m[\s,]*0(?:\.0+)?[\s,]*0(?:\.0+)?[\s,]*(?:l[\s,]*0(?:\.0+)?[\s,]*0(?:\.0+)?[\s,]*)*z?\s*)+$/i.test(d)) {
      return true;
    }
  }
  if (/^inset\(\s*(?:5\d|[6-9]\d|100)(?:\.\d+)?%/.test(cp)) return true;
  const ins = /^inset\(([^)]*)\)/.exec(cp);
  if (!ins) return false;
  const vals = ins[1].split(/\s+round\s+/)[0].trim().split(/\s+/).filter(Boolean);
  if (vals.length < 1 || vals.length > 4) return false;
  if (vals.some((v) => /%$/.test(v) && parseFloat(v) >= 100)) return true;
  const [t, r = t, b = t, l = r] = vals;
  if (/%$/.test(t) && /%$/.test(b) && parseFloat(t) + parseFloat(b) >= 100) return true;
  if (/%$/.test(l) && /%$/.test(r) && parseFloat(l) + parseFloat(r) >= 100) return true;
  const ow = Number(el.offsetWidth || 0);
  const oh = Number(el.offsetHeight || 0);
  const w = ow > 0 ? ow : rect.width;
  const h = oh > 0 ? oh : rect.height;
  const px = (v: string, size: number): number => {
    const n = parseFloat(v);
    if (!Number.isFinite(n)) return 0;
    return /%$/.test(v) ? (n / 100) * size : n;
  };
  if (h > 0 && px(t, h) + px(b, h) >= h - 0.5) return true;
  if (w > 0 && px(l, w) + px(r, w) >= w - 0.5) return true;
  return false;
}

export function agyVisHidesSubtree(el: Element, style: CSSStyleDeclaration, rect: DOMRect): boolean {
  if (style.display === "none") return true;
  if (style.display === "contents") return false;
  const cv = (style as CSSStyleDeclaration & { contentVisibility?: string }).contentVisibility;
  if (cv === "hidden" || agyVisOwnOpacity(style) < 0.05) return true;
  if (isFullTransparentMask(style)) return true;
  const filterStr = String(style.filter || "");
  if (isObfuscatingFilter(filterStr)) return true;
  const doc = el.ownerDocument;
  const viewportOverflow =
    el === doc?.documentElement ||
    (el === doc?.body &&
      Boolean(doc.documentElement) &&
      agyVisWin(el).getComputedStyle?.(doc.documentElement)?.overflow === "visible");
  if (
    !viewportOverflow &&
    (rect.width <= 2 || rect.height <= 2) &&
    (style.overflow === "hidden" ||
      style.overflow === "clip" ||
      style.overflowX === "hidden" ||
      style.overflowY === "hidden")
  ) {
    return true;
  }
  if (agyVisClipHidesAll(el as HTMLElement, style, rect)) return true;
  return false;
}

function agyVisIsScroller(el: Element, style: CSSStyleDeclaration): boolean {
  const doc = el.ownerDocument;
  if (el === doc?.documentElement || el === doc?.body) return false;
  return /(?:auto|scroll|overlay)/.test(`${style.overflowX} ${style.overflowY}`) || el.scrollLeft > 0 || el.scrollTop > 0;
}

export function agyVisChain(el: Element | null | undefined, depth = 0): VisChainInfo {
  if (!el || el.nodeType !== 1 || depth >= MAX_DOM_DEPTH) return { opacity: 1, hidden: false, box: null };
  const hit = agyVisChainCache.get(el);
  if (hit) return hit;
  const style = agyVisWin(el).getComputedStyle?.(el);
  if (!style) return { opacity: 1, hidden: false, box: null };
  const parent = agyVisParent(el);
  const up = parent ? agyVisChain(parent, depth + 1) : { opacity: 1, hidden: false, box: null };
  const opacity = up.opacity * (style.display === "contents" ? 1 : agyVisOwnOpacity(style));
  const rect = el.getBoundingClientRect();
  const hidden = up.hidden || opacity < 0.05 || agyVisHidesSubtree(el, style, rect);
  const sameDoc = Boolean(parent && parent.ownerDocument === el.ownerDocument);
  const box = agyVisIsScroller(el, style) ? el : sameDoc ? up.box : null;
  const out: VisChainInfo = { opacity, hidden, box };
  agyVisChainCache.set(el, out);
  return out;
}

function agyVisBoxAround(el: Element): Element | null {
  const parent = agyVisParent(el);
  return parent && parent.ownerDocument === el.ownerDocument ? agyVisChain(parent).box : null;
}

function agyVisOffPage(rect: DOMRect, win: Window, box: Element | null): boolean {
  if (box) {
    let origin = agyVisPageCache.get(box);
    if (!origin) {
      const st = win.getComputedStyle(box);
      const br = box.getBoundingClientRect();
      origin = {
        left: br.left + (parseFloat(st.borderLeftWidth) || 0) - box.scrollLeft,
        top: br.top + (parseFloat(st.borderTopWidth) || 0) - box.scrollTop,
        rtl: st.direction === "rtl",
      };
      agyVisPageCache.set(box, origin);
    }
    return (!origin.rtl && rect.right <= (origin.left ?? 0)) || rect.bottom <= (origin.top ?? 0);
  }
  const sx = win.scrollX || 0;
  const sy = win.scrollY || 0;
  if (rect.right + sx <= 0 || rect.bottom + sy <= 0) return true;
  let page = agyVisPageCache.get(win);
  if (!page) {
    const doc = win.document;
    const docEl = doc?.scrollingElement || doc?.documentElement;
    const noSideScroll = [doc?.documentElement, doc?.body].some((n) => {
      if (!n) return false;
      const ox = win.getComputedStyle?.(n)?.overflowX;
      return ox === "hidden" || ox === "clip";
    });
    page = {
      maxX: noSideScroll
        ? (win.innerWidth || 0) + sx
        : Math.max(win.innerWidth || 0, docEl?.scrollWidth || 0),
    };
    agyVisPageCache.set(win, page);
  }
  return rect.left + sx >= (page.maxX ?? Infinity);
}

function agyVisScale(el: Element, rect: DOMRect): number {
  const htmlEl = el as HTMLElement;
  const w = Number(htmlEl.offsetWidth || 0);
  const h = Number(htmlEl.offsetHeight || 0);
  if (!(w > 0 && h > 0)) return 1;
  return Math.min(Math.max(0, rect.width) / w, Math.max(0, rect.height) / h);
}

export function agyVisElementVisible(
  el: Element | null | undefined,
  style: CSSStyleDeclaration | null = null,
  rect: DOMRect | null = null
): boolean {
  if (!el || el.nodeType !== 1) return false;
  if ((el as HTMLElement).hidden) return false;
  const win = agyVisWin(el);
  const st = style || win.getComputedStyle?.(el);
  if (!st) return false;
  const rc = rect || el.getBoundingClientRect();
  if (st.visibility === "hidden" || st.visibility === "collapse") return false;
  const chain = agyVisChain(el);
  if (chain.hidden) return false;
  if (el.closest?.("[inert]")) return false;
  if (st.display === "contents") return true;
  if (rc.width <= 0 || rc.height <= 0) return false;
  const checkVis = (el as Element & { checkVisibility?: (opts: Record<string, boolean>) => boolean }).checkVisibility;
  if (typeof checkVis === "function") {
    try {
      if (!checkVis.call(el, { opacityProperty: true, visibilityProperty: true, contentVisibilityAuto: true })) {
        return false;
      }
    } catch {}
  }
  if (agyVisScale(el, rc) < 0.1) return false;
  if (agyVisOffPage(rc, win, agyVisBoxAround(el))) return false;
  return true;
}

export function isSuspiciousPseudoContent(raw: unknown): boolean {
  const s = String(raw || "").trim();
  if (!s || s === "none" || s === "normal" || s === '""' || s === "''") return false;
  const unquoted = s.replace(/^["']|["']$/g, "");
  if (!unquoted) return false;
  return SUSPICIOUS_PSEUDO_CONTENT_RE.test(unquoted);
}

export function hasSuspiciousPseudoElement(el: Element | null | undefined): boolean {
  if (!el || el.nodeType !== 1) return false;
  const win = agyVisWin(el);
  if (typeof win?.getComputedStyle !== "function") return false;
  try {
    const base = win.getComputedStyle(el);
    for (const pseudo of ["::before", "::after"] as const) {
      const pst = win.getComputedStyle(el, pseudo);
      if (!pst || pst === base) continue;
      const content = String(pst.content || "").trim();
      if (isSuspiciousPseudoContent(content)) return true;
    }
  } catch {}
  return false;
}

/**
 * Canonical anti-obfuscation style guard (Claude 1.0.118 `readTextAsShown` pattern).
 * Returns `true` when computed CSS hides or obfuscates text (micro-font `<4px`, transparent/zero-sized
 * `mask-image`/`-webkit-mask-image`, near-zero-alpha `color`/`color-mix(...)`, identical opaque fg/bg
 * RGB with `delta < 8` per channel or low WCAG contrast, `clip-path: inset(100%)` / `polygon(0 0, ...)`,
 * huge off-screen `text-indent`, or near-zero opacity). Preserves normal visible text and strikethrough prices.
 */
function getActiveBlendMode(style: Partial<CSSStyleDeclaration>, el: Element | null): string {
  const own = String(style.mixBlendMode || "").trim().toLowerCase();
  if (own && own !== "normal") return own;
  let cur = el ? agyVisParent(el) : null;
  for (let d = 0; cur && d < 32; d += 1) {
    const st = agyVisWin(cur).getComputedStyle?.(cur);
    const bm = String(st?.mixBlendMode || "").trim().toLowerCase();
    if (bm && bm !== "normal") return bm;
    cur = agyVisParent(cur);
  }
  return "normal";
}

function isLowContrastPair(fg: RgbaTuple, bg: RgbaTuple, blendMode = "normal"): boolean {
  const fa = Math.max(0, Math.min(1, fg[3]));
  let effFg: RgbaTuple =
    fa < 0.99
      ? [fg[0] * fa + bg[0] * (1 - fa), fg[1] * fa + bg[1] * (1 - fa), fg[2] * fa + bg[2] * (1 - fa), 1]
      : [fg[0], fg[1], fg[2], 1];
  if (blendMode === "screen") {
    effFg = [
      255 - ((255 - effFg[0]) * (255 - bg[0])) / 255,
      255 - ((255 - effFg[1]) * (255 - bg[1])) / 255,
      255 - ((255 - effFg[2]) * (255 - bg[2])) / 255,
      1,
    ];
  } else if (blendMode === "lighten") {
    effFg = [
      Math.max(effFg[0], bg[0]),
      Math.max(effFg[1], bg[1]),
      Math.max(effFg[2], bg[2]),
      1,
    ];
  }
  // Identical opaque solid fg/bg RGB (delta < 8 per channel)
  if (
    bg[3] >= 0.95 &&
    Math.abs(effFg[0] - bg[0]) < 8 &&
    Math.abs(effFg[1] - bg[1]) < 8 &&
    Math.abs(effFg[2] - bg[2]) < 8
  ) {
    return true;
  }
  const l1 = agyVisLuminance(effFg);
  const l2 = agyVisLuminance(bg);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05) < 1.35;
}

export function isObfuscatedTextStyle(
  style: Partial<CSSStyleDeclaration> | null | undefined,
  el: Element | null = null,
  rect: DOMRect | { width: number; height: number } | null = null
): boolean {
  if (!style) return true;
  if (style.display === "none" || style.visibility === "hidden" || style.visibility === "collapse") return true;
  if (agyVisOwnOpacity(style) < 0.05) return true;
  if (isMaskHidingText(style)) return true;
  if (isObfuscatingFilter(String(style.filter || ""))) return true;

  const boxRect = rect || (el && typeof el.getBoundingClientRect === "function" ? el.getBoundingClientRect() : { width: 0, height: 0 });
  if (agyVisClipHidesAll((el as HTMLElement) || {}, style, boxRect)) return true;

  const fontPx = parseFloat(style.fontSize || "12");
  if (Number.isFinite(fontPx) && fontPx < 4) return true;
  if (el && style.display !== "contents" && Number.isFinite(fontPx) && fontPx * agyVisScale(el, boxRect as DOMRect) < 4) {
    return true;
  }
  if (Math.abs(parseFloat(style.textIndent || "0") || 0) > 500) return true;

  const stExt = style as Partial<CSSStyleDeclaration> & {
    webkitBackgroundClip?: string;
    webkitTextFillColor?: string;
  };
  const blendMode = getActiveBlendMode(style, el);
  const clipText = style.backgroundClip === "text" || stExt.webkitBackgroundClip === "text";
  const rawWebkitFill = agyVisColor(stExt.webkitTextFillColor);
  const rawColor = agyVisColor(style.color);

  if (clipText) {
    const effectiveFill = rawWebkitFill || rawColor;
    if (effectiveFill && effectiveFill[3] < 0.05) {
      // Text is painted solely through background-clip: text — verify backgroundImage/backgroundColor is non-transparent!
      const bgImg = String(style.backgroundImage || "").trim().toLowerCase();
      const ownBg = agyVisColor(style.backgroundColor);
      if (bgImg && bgImg !== "none") {
        if (/^url\(\s*["']?\s*["']?\s*\)$/.test(bgImg)) {
          if (!ownBg || ownBg[3] < 0.05) return true;
        } else if (!/\burl\(/i.test(bgImg)) {
          const gradColors = parseGradientColors(bgImg);
          if (gradColors.length > 0 && Math.max(...gradColors.map((c) => c[3])) < 0.05) {
            return true;
          }
          const uniformGrad = parseUniformGradientColor(bgImg);
          if (uniformGrad) {
            const parent = el ? agyVisParent(el) : null;
            const behind = parent ? agyVisBackground(parent) : el ? agyVisRootCanvas(el) : null;
            if (behind && isLowContrastPair(uniformGrad, behind, blendMode)) return true;
          }
        }
        return false;
      }
      if (!ownBg || ownBg[3] < 0.05) return true;
      const parent = el ? agyVisParent(el) : null;
      const behind = parent ? agyVisBackground(parent) : el ? agyVisRootCanvas(el) : null;
      if (behind && isLowContrastPair(ownBg, behind, blendMode)) return true;
      return false;
    }
  }

  const fill = rawWebkitFill;
  if (fill && fill[3] < 0.05) return true;
  const fg = fill || rawColor;
  if (fg) {
    if (fg[3] < 0.05) return true;
    let bg: RgbaTuple | null = null;
    if (el) {
      bg = agyVisBackground(el);
    } else if (style.backgroundColor) {
      const directBg = agyVisColor(style.backgroundColor);
      if (directBg && directBg[3] >= 0.95) bg = directBg;
    }
    if (!bg && (blendMode === "screen" || blendMode === "lighten")) {
      if (agyVisLuminance(fg) < 0.05) return true;
      if (!el) bg = [255, 255, 255, 1];
    }
    if (bg && isLowContrastPair(fg, bg, blendMode)) {
      return true;
    }
  }
  return false;
}

function isTinyInlineSpanCandidate(el: Element): boolean {
  if (!el || el.nodeType !== 1) return false;
  const tagUp = String(el.tagName || "").toUpperCase();
  if (!INLINE_SPAN_TAGS.has(tagUp)) return false;
  if (el.children && el.children.length > 0) return false;
  const raw = String(el.textContent || "").replace(INVISIBLE_CONTROL_CHARS_RE, "").trim();
  return raw.length >= 1 && raw.length <= 2;
}

const NARROW_PUNCTUATION_RE = /^[.,|:]+$/;

function isIndividuallySuspiciousMicroSpan(el: Element): boolean {
  if ((el as HTMLElement).hidden) return true;
  const st = agyVisWin(el).getComputedStyle?.(el);
  if (!st) return false;
  const rc = typeof el.getBoundingClientRect === "function" ? el.getBoundingClientRect() : null;
  if (isObfuscatedTextStyle(st, el, rc)) return true;
  const raw = String(el.textContent || "").replace(INVISIBLE_CONTROL_CHARS_RE, "").trim();
  const isNarrowPunct = NARROW_PUNCTUATION_RE.test(raw);
  if (isNarrowPunct) return false;
  const fontPx = parseFloat(st.fontSize || "12");
  if (Number.isFinite(fontPx) && fontPx < 6) return true;
  if (agyVisOwnOpacity(st) < 0.2) return true;
  const ls = parseFloat(st.letterSpacing || "0");
  if (Number.isFinite(ls) && ls <= -4) return true;
  const ml = parseFloat(st.marginLeft || "0");
  if (Number.isFinite(ml) && ml <= -6) return true;
  if (rc && (rc.width <= 2 || rc.height <= 2)) return true;
  if (rc && agyVisOffPage(rc, agyVisWin(el), agyVisBoxAround(el))) return true;
  return false;
}

/**
 * Detect staggered 1–2 char micro/hidden span runs designed to smuggle instructions across split
 * text nodes (e.g. interleaved hidden/visible 1–2 char spans or stacked absolute-positioned 1–2 char spans).
 * Never treats `aria-hidden="true"` or narrow punctuation (`.`, `,`, `|`, `:`) as adversarial micro-spans,
 * and drops ONLY the individually obfuscated/stacked spans rather than wiping valid visible sibling text.
 */
export function isStaggeredObfuscatedSpan(el: Element | null | undefined): boolean {
  if (!el || el.nodeType !== 1) return false;
  const cached = agyVisStaggerCache.get(el);
  if (cached !== undefined) return cached;

  if (!isTinyInlineSpanCandidate(el)) {
    agyVisStaggerCache.set(el, false);
    return false;
  }

  const parent = el.parentElement;
  if (!parent || !parent.children || parent.children.length < 4) {
    agyVisStaggerCache.set(el, false);
    return false;
  }

  const siblings = Array.from(parent.children);
  const idx = siblings.indexOf(el);
  if (idx < 0) {
    agyVisStaggerCache.set(el, false);
    return false;
  }

  // Expand to the maximal contiguous run of 1–2 char inline spans around `el`.
  let start = idx;
  while (start > 0 && isTinyInlineSpanCandidate(siblings[start - 1])) start -= 1;
  let end = idx;
  while (end + 1 < siblings.length && isTinyInlineSpanCandidate(siblings[end + 1])) end += 1;

  const run = siblings.slice(start, end + 1);
  if (run.length < 4) {
    for (const s of run) agyVisStaggerCache.set(s, false);
    return false;
  }

  const individuallySuspicious = new Set<Element>();
  const positionedCoords: Array<{ el: Element; left: number; top: number }> = [];

  for (const s of run) {
    if (isIndividuallySuspiciousMicroSpan(s)) {
      individuallySuspicious.add(s);
    }
    const st = agyVisWin(s).getComputedStyle?.(s);
    if (st && (st.position === "absolute" || st.position === "fixed") && typeof s.getBoundingClientRect === "function") {
      const r = s.getBoundingClientRect();
      positionedCoords.push({ el: s, left: r.left, top: r.top });
    }
  }

  const stackedSpans = new Set<Element>();
  for (let i = 0; i < positionedCoords.length; i += 1) {
    const a = positionedCoords[i];
    const cluster = positionedCoords.filter(
      (b) => Math.abs(b.left - a.left) <= 2 && Math.abs(b.top - a.top) <= 2
    );
    if (cluster.length >= 3) {
      for (const item of cluster) stackedSpans.add(item.el);
    }
  }

  const hasSuspiciousRun = individuallySuspicious.size >= 2;
  for (const s of run) {
    const isBad = (hasSuspiciousRun && individuallySuspicious.has(s)) || stackedSpans.has(s);
    agyVisStaggerCache.set(s, isBad);
  }
  return agyVisStaggerCache.get(el) === true;
}

export function agyVisTextPaintVisible(el: Element, style: CSSStyleDeclaration, rect: DOMRect): boolean {
  return !isObfuscatedTextStyle(style, el, rect);
}

export function agyVisTextVisible(
  el: Element | null | undefined,
  style: CSSStyleDeclaration | null = null,
  rect: DOMRect | null = null
): boolean {
  if (!el || el.nodeType !== 1) return false;
  const st = style || agyVisWin(el).getComputedStyle?.(el);
  if (!st) return false;
  const rc = rect || el.getBoundingClientRect();
  if (isStaggeredObfuscatedSpan(el)) return false;
  return agyVisElementVisible(el, st, rc) && agyVisTextPaintVisible(el, st, rc);
}

export function agyVisTextNodeVisible(textNode: Node): boolean {
  try {
    const doc = textNode.ownerDocument || document;
    if (typeof doc?.createRange !== "function") return true;
    const range = doc.createRange();
    range.selectNodeContents(textNode);
    const rr = range.getBoundingClientRect();
    if (rr.width <= 0 && rr.height <= 0) return false;
    const parent = (textNode as Text).parentElement;
    return !agyVisOffPage(rr, agyVisWin(textNode), parent ? agyVisChain(parent).box : null);
  } catch {
    return true;
  }
}

/**
 * Canonical visible text extraction (`readTextAsShown` — Claude `1.0.118` pattern).
 * Walks ONLY real visible DOM text nodes (piercing open/closed Shadow DOM + `<slot>`),
 * rejects micro-text/mask/zero-alpha/color-mix/same-color/clip-path/staggered-span obfuscation,
 * never promotes CSS `::before`/`::after` pseudo-element content, skips secret fields,
 * and preserves legitimate visible UI text including normal strikethrough prices (`<s>$99</s>`).
 */
export function readTextAsShown(el: Element | null | undefined, cap = 600): string {
  if (!el || el.nodeType !== 1) return "";
  const parts: string[] = [];
  let len = 0;
  const SKIP = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE"]);
  const seen = new WeakSet<Node>();
  const rec = (n: Node | null | undefined, paintOk: boolean, depth: number): void => {
    if (!n || len >= cap || depth > MAX_DOM_DEPTH || seen.has(n)) return;
    seen.add(n);
    if (n.nodeType === 3) {
      if (!paintOk) return;
      const t = String(n.textContent || "")
        .replace(INVISIBLE_CONTROL_CHARS_RE, "")
        .replace(/\s+/g, " ")
        .trim();
      if (t && agyVisTextNodeVisible(n)) {
        parts.push(t);
        len += t.length + 1;
      }
      return;
    }
    if (n.nodeType !== 1) return;
    const elem = n as Element;
    if (SKIP.has(String(elem.tagName || "").toUpperCase()) || agyVisIsSvg(elem)) return;
    if (agyIsOwnHost(elem) || agySecretField(elem).secret) return;
    const st = agyVisWin(elem).getComputedStyle?.(elem);
    if (!st) return;
    const rc = elem.getBoundingClientRect();
    const isSlot = String(elem.tagName || "").toUpperCase() === "SLOT";
    let ok = paintOk;
    if (isSlot) {
      if (st.display === "none" || st.visibility === "hidden" || agyVisChain(elem).hidden) return;
      const slotEl = elem as HTMLSlotElement;
      if (typeof slotEl.assignedNodes === "function") {
        let assigned: Node[] = [];
        try {
          assigned = slotEl.assignedNodes({ flatten: true }) || [];
        } catch {}
        if (assigned.length > 0) {
          for (const an of assigned) rec(an, ok, depth + 1);
          return;
        }
      }
    } else {
      // Subtree-hiding checks prune descendants; per-node text-paint checks (e.g. font-size:0, color:transparent)
      // only suppress this element's direct text nodes so visible child elements overriding font/color remain intact.
      if ((elem as HTMLElement).hidden || elem.closest?.("[inert]") || agyVisChain(elem).hidden || isStaggeredObfuscatedSpan(elem)) {
        return;
      }
      ok = agyVisElementVisible(elem, st, rc) && !isObfuscatedTextStyle(st, elem, rc);
    }
    const sr = getShadowRoot(elem);
    if (sr && sr.childNodes) {
      for (const ch of Array.from(sr.childNodes)) rec(ch, ok, depth + 1);
    }
    if (elem.childNodes) {
      for (const ch of Array.from(elem.childNodes)) rec(ch, ok, depth + 1);
    }
  };
  rec(el, true, 0);
  return parts.join(" ").replace(/\s+/g, " ").trim().slice(0, cap);
}

export function agyVisChildText(el: Element, cap: number): string {
  return readTextAsShown(el, cap);
}

export function agyVisName(el: Element): AccessibleNameResult {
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
  const isFormControl =
    tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || Boolean((el as HTMLElement).isContentEditable);
  const isLandmark = ["MAIN", "NAV", "HEADER", "FOOTER", "FORM", "DIALOG", "ARTICLE"].includes(tag);
  let hiddenLabel = "";
  const labelText = (lbl: Element | null): string => {
    if (!lbl || lbl.nodeType !== 1) return "";
    const shown = agyVisElementVisible(lbl) ? agyVisChildText(lbl, 140) : "";
    if (shown) return shown;
    if (!hiddenLabel) hiddenLabel = String(lbl.textContent || "").replace(/\s+/g, " ").trim().slice(0, 120);
    return "";
  };
  const visibleText = !isFormControl && !isLandmark ? agyVisChildText(el, 140) : "";
  if (visibleText) return { name: visibleText, hiddenLabel: "" };

  const ariaLabel = String(el.getAttribute?.("aria-label") || "").replace(/\s+/g, " ").trim();
  if (ariaLabel) return { name: ariaLabel.slice(0, 120), hiddenLabel: "" };

  const labelledBy = String(el.getAttribute?.("aria-labelledby") || "")
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 8)
    .map((id) => labelText(byId(id)))
    .filter(Boolean)
    .join(" ");
  if (labelledBy) return { name: labelledBy.slice(0, 140), hiddenLabel: "" };

  if (el.id) {
    try {
      const sel = `label[for="${cssEscapeSafe(el.id)}"]`;
      const lbl =
        (typeof (root as ParentNode).querySelector === "function" ? (root as ParentNode).querySelector(sel) : null) ||
        doc?.querySelector?.(sel) ||
        null;
      const lt = labelText(lbl);
      if (lt) return { name: lt.slice(0, 120), hiddenLabel: "" };
    } catch {}
  }

  const parentLabel = el.closest?.("label") || null;
  if (parentLabel) {
    const plt = labelText(parentLabel);
    if (plt) return { name: plt.slice(0, 120), hiddenLabel: "" };
  }

  if (tag === "INPUT") {
    const t = String(el.getAttribute?.("type") || "text").toLowerCase();
    const val = (el as HTMLInputElement).value;
    if ((t === "submit" || t === "button" || t === "reset") && val && String(val).trim()) {
      return { name: String(val).trim().slice(0, 140), hiddenLabel: "" };
    }
  }

  const placeholder = String(el.getAttribute?.("placeholder") || "").trim();
  if (placeholder) return { name: placeholder.slice(0, 140), hiddenLabel: "" };

  const title = String(el.getAttribute?.("title") || el.getAttribute?.("alt") || "").trim();
  if (title) return { name: title.slice(0, 120), hiddenLabel: "" };

  if (hiddenLabel) return { name: "", hiddenLabel };
  if (isLandmark) return { name: "", hiddenLabel: "" };

  try {
    const imgAlt = el.querySelector?.("img[alt]")?.getAttribute?.("alt")?.trim();
    if (imgAlt) return { name: imgAlt.slice(0, 100), hiddenLabel: "" };
    const svgAria = el.querySelector?.("svg[aria-label]")?.getAttribute?.("aria-label")?.trim();
    if (svgAria) return { name: svgAria.slice(0, 100), hiddenLabel: "" };
    const svgTitle = el.querySelector?.("svg title")?.textContent?.trim();
    if (svgTitle) return { name: svgTitle.slice(0, 100), hiddenLabel: "" };
  } catch {}

  const testId = String(el.getAttribute?.("data-testid") || "").trim();
  if (/^[A-Za-z0-9._:/-]{1,48}$/.test(testId)) return { name: testId, hiddenLabel: "" };

  const nameAttr = String(el.getAttribute?.("name") || "").trim();
  if (/^[A-Za-z0-9._:/-]{1,48}$/.test(nameAttr)) return { name: nameAttr, hiddenLabel: "" };

  return { name: "", hiddenLabel: "" };
}

/**
 * Pierces BOTH open and closed Shadow DOM (via `chrome.dom.openOrClosedShadowRoot`) and `<slot>`
 * elements to collect every matching element under `rootNode`.
 */
export function queryAllDeep(
  rootNode: ParentNode | null | undefined,
  selector: string,
  cap = 200,
  budgetMs = 250
): Element[] {
  const out: Element[] = [];
  const seen = new WeakSet<Element>();
  const now = (): number =>
    typeof performance !== "undefined" && typeof performance.now === "function" ? performance.now() : Date.now();
  const deadline = now() + budgetMs;

  const visitRoot = (rn: ParentNode | null | undefined, depth: number): void => {
    if (!rn || depth > MAX_DOM_DEPTH || out.length >= cap || now() > deadline) return;
    try {
      const hits = rn.querySelectorAll?.(selector) || [];
      for (const m of Array.from(hits)) {
        if (!seen.has(m)) {
          seen.add(m);
          out.push(m);
          if (out.length >= cap) return;
        }
      }
    } catch {}
    const all = rn.querySelectorAll ? Array.from(rn.querySelectorAll("*")) : [];
    const lim = Math.min(all.length, 4000);
    for (let i = 0; i < lim && out.length < cap; i += 1) {
      if ((i & 63) === 63 && now() > deadline) return;
      const el = all[i];
      if (agyIsOwnHost(el)) continue;
      const sr = getShadowRoot(el);
      if (sr) visitRoot(sr, depth + 1);
    }
  };

  visitRoot(rootNode, 0);
  return out;
}

/**
 * Walk every Element under `rootNode` piercing open & closed Shadow DOM + `<slot>`, calling `predicate`.
 * Works even in minimal mock DOMs where CSS selector engines are partial.
 */
export function collectElementsDeep(
  rootNode: Node | null | undefined,
  predicate: (el: Element) => boolean,
  cap = 200,
  budgetMs = 250
): Element[] {
  const out: Element[] = [];
  const visited = new WeakSet<Node>();
  const now = (): number =>
    typeof performance !== "undefined" && typeof performance.now === "function" ? performance.now() : Date.now();
  const deadline = now() + budgetMs;
  let scanned = 0;

  const walk = (n: Node | null | undefined, depth: number): void => {
    if (!n || depth > MAX_DOM_DEPTH || out.length >= cap || scanned >= 8000 || visited.has(n)) return;
    if ((scanned & 63) === 63 && now() > deadline) return;
    visited.add(n);
    scanned += 1;

    if (n.nodeType === 1) {
      const el = n as Element;
      if (agyIsOwnHost(el)) return;
      const tagUp = String(el.tagName || "").toUpperCase();
      if (tagUp === "SCRIPT" || tagUp === "STYLE" || tagUp === "NOSCRIPT" || tagUp === "TEMPLATE") return;
      if (predicate(el)) {
        out.push(el);
        if (out.length >= cap) return;
      }
      if (tagUp === "SLOT" && typeof (el as HTMLSlotElement).assignedNodes === "function") {
        let assigned: Node[] = [];
        try {
          assigned = (el as HTMLSlotElement).assignedNodes({ flatten: true }) || [];
        } catch {}
        for (const an of assigned) {
          walk(an, depth + 1);
          if (out.length >= cap) return;
        }
      }
      const sr = getShadowRoot(el);
      if (sr && sr.childNodes) {
        for (const ch of Array.from(sr.childNodes)) {
          walk(ch, depth + 1);
          if (out.length >= cap) return;
        }
      }
    }

    if (n.childNodes) {
      for (const ch of Array.from(n.childNodes)) {
        walk(ch, depth + 1);
        if (out.length >= cap) return;
      }
    }
  };

  walk(rootNode, 0);
  return out;
}
