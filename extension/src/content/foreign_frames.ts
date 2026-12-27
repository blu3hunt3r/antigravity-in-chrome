/**
 * Foreign-Frame Monitor (`foreign-frame-monitor` hygiene check).
 *
 * Tracks baseline cross-origin `<iframe>` / `<frame>` inventory per Document
 * (reset automatically on origin/pathname change). On subsequent `read_page`
 * and `capturePostActionDelta` calls, detects newly injected cross-origin frames
 * and suspicious hidden or zero-size cross-origin frames, returning `null`
 * (0 bytes attached) whenever the page is clean.
 */

import type {
  CheckForeignFramesArgs,
  CheckForeignFramesResponse,
  ForeignFrameDescriptor,
  ForeignFramesWarning,
} from "../shared/protocol.js";
import { getCurrentLocationUrl, getCurrentPathname, getUrlOrigin } from "./ref_store.js";
import { agyIsOwnHost, agyVisElementVisible, collectElementsDeep } from "./visibility.js";

interface ForeignFrameBaseline {
  readonly routeKey: string;
  readonly keys: Set<string>;
  readonly suspiciousKeys: Set<string>;
}

interface ScannedForeignFrame {
  readonly key: string;
  readonly descriptor: ForeignFrameDescriptor;
}

const MAX_SCAN_FRAMES = 128;
const MAX_REPORTED_FRAMES = 16;

const baselineByDoc = new WeakMap<Document, ForeignFrameBaseline>();

function safeParseSrcOrigin(rawSrc: string, baseUrl: string): string {
  if (!rawSrc) return "";
  if (/^(?:about:|javascript:)/i.test(rawSrc)) return "";
  try {
    const parsed = new URL(rawSrc, baseUrl || undefined);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.origin;
    }
    if (parsed.protocol === "data:" || parsed.protocol === "blob:") {
      return parsed.protocol;
    }
    return parsed.origin && parsed.origin !== "null" ? parsed.origin : parsed.protocol;
  } catch {
    return "";
  }
}

function scanForeignFrames(doc: Document, currentUrl: string): ScannedForeignFrame[] {
  const root = doc.body || doc.documentElement;
  if (!root) return [];

  const pageOrigin = getUrlOrigin(currentUrl);
  const baseUrl = String(doc.baseURI || currentUrl || "");
  const frameEls = collectElementsDeep(
    root,
    (el) => {
      const tag = String(el.tagName || "").toUpperCase();
      return tag === "IFRAME" || tag === "FRAME";
    },
    MAX_SCAN_FRAMES
  );

  const out: ScannedForeignFrame[] = [];
  const occCounts = new Map<string, number>();

  for (const el of frameEls) {
    if (agyIsOwnHost(el)) continue;

    const rawSrc = String(el.getAttribute?.("src") || "").trim();
    const srcOrigin = safeParseSrcOrigin(rawSrc, baseUrl);
    const sandboxAttr = el.getAttribute?.("sandbox");
    const opaqueSandbox = sandboxAttr != null && !/\ballow-same-origin\b/i.test(sandboxAttr);

    let contentDocCrossOrigin = false;
    let navigatedOrigin = "";
    try {
      const frameEl = el as HTMLIFrameElement;
      const cw = frameEl.contentWindow;
      const cd = frameEl.contentDocument;
      if (cw && !cd) {
        contentDocCrossOrigin = true;
      }
      if (cw) {
        // Probing contentWindow.location.href throws SecurityError for cross-origin frames in Chrome,
        // closing the navigated `about:blank` cross-origin blind spot.
        const cwHref = String(cw.location?.href || "");
        if (cwHref) {
          const parsedNavOrigin = safeParseSrcOrigin(cwHref, baseUrl);
          if (parsedNavOrigin) navigatedOrigin = parsedNavOrigin;
          if (
            parsedNavOrigin &&
            parsedNavOrigin !== "null" &&
            !parsedNavOrigin.endsWith(":") &&
            pageOrigin &&
            parsedNavOrigin !== pageOrigin
          ) {
            contentDocCrossOrigin = true;
          }
        }
      }
    } catch {
      contentDocCrossOrigin = true;
    }

    const effectiveSrcOrigin = srcOrigin || navigatedOrigin;
    const isHttpCrossOrigin = Boolean(
      effectiveSrcOrigin &&
        effectiveSrcOrigin !== "null" &&
        !effectiveSrcOrigin.endsWith(":") &&
        pageOrigin &&
        effectiveSrcOrigin !== pageOrigin
    );
    const isOpaqueScheme = effectiveSrcOrigin === "data:" || effectiveSrcOrigin === "blob:";
    const isOpaqueSandboxed = Boolean(opaqueSandbox && (rawSrc.length > 0 || el.hasAttribute?.("srcdoc")));
    const isCrossOrigin = isHttpCrossOrigin || contentDocCrossOrigin || isOpaqueScheme || isOpaqueSandboxed;

    if (!isCrossOrigin) continue;

    const resolvedOrigin =
      effectiveSrcOrigin && effectiveSrcOrigin !== "null"
        ? effectiveSrcOrigin
        : opaqueSandbox
          ? "opaque-sandbox"
          : "cross-origin";

    const win = el.ownerDocument?.defaultView || (typeof window !== "undefined" ? window : null);
    const rect =
      typeof el.getBoundingClientRect === "function"
        ? el.getBoundingClientRect()
        : ({ width: 0, height: 0, left: 0, top: 0, right: 0, bottom: 0 } as DOMRect);
    const width = Number(rect?.width) || 0;
    const height = Number(rect?.height) || 0;
    const zeroSize = width <= 2 || height <= 2;

    const style = win?.getComputedStyle?.(el) || null;
    let hidden = false;
    if (el.hasAttribute?.("hidden")) {
      hidden = true;
    } else if (style) {
      const disp = String(style.display || "").toLowerCase();
      const vis = String(style.visibility || "").toLowerCase();
      const rawOpacity = style.opacity;
      const opacityHidden =
        rawOpacity !== undefined &&
        rawOpacity !== null &&
        String(rawOpacity).trim() !== "" &&
        Number.isFinite(parseFloat(String(rawOpacity))) &&
        parseFloat(String(rawOpacity)) <= 0.05;
      if (disp === "none" || vis === "hidden" || vis === "collapse" || opacityHidden) {
        hidden = true;
      } else if (!agyVisElementVisible(el, style, rect)) {
        hidden = true;
      }
    } else if (zeroSize) {
      hidden = true;
    }

    const visible = !hidden && !zeroSize;
    const suspicious = !visible || zeroSize;

    const idAttr = String(el.id || "").slice(0, 64);
    const nameAttr = String(el.getAttribute?.("name") || "").slice(0, 64);
    const baseSig = `${resolvedOrigin}|${rawSrc.slice(0, 180)}|${idAttr}|${nameAttr}`;
    const occ = (occCounts.get(baseSig) || 0) + 1;
    occCounts.set(baseSig, occ);

    out.push({
      key: `${baseSig}#${occ}`,
      descriptor: {
        origin: resolvedOrigin,
        src_origin: srcOrigin || resolvedOrigin,
        visible,
        zero_size: zeroSize,
        suspicious,
      },
    });
  }

  return out;
}

function formatWarningSummary(addedCount: number, suspiciousCount: number): string {
  const parts: string[] = [];
  if (addedCount > 0) {
    parts.push(`${addedCount} new cross-origin iframe${addedCount === 1 ? "" : "s"} injected`);
  }
  if (suspiciousCount > 0) {
    parts.push(`${suspiciousCount} hidden/zero-size cross-origin iframe${suspiciousCount === 1 ? "" : "s"} detected`);
  }
  return parts.join("; ");
}

/**
 * Reset the tracked baseline for a specific Document (useful in tests or manual resets).
 */
export function resetForeignFrameBaseline(doc: Document = document): void {
  if (doc) baselineByDoc.delete(doc);
}

function buildRouteKey(currentUrl: string, currentPathname: string): string {
  const pageOrigin = getUrlOrigin(currentUrl);
  let search = "";
  let hash = "";
  try {
    if (currentUrl) {
      const parsed = new URL(currentUrl);
      search = parsed.search || "";
      hash = parsed.hash || "";
    } else if (typeof location !== "undefined") {
      search = String(location.search || "");
      hash = String(location.hash || "");
    }
  } catch {
    if (typeof location !== "undefined") {
      search = String(location.search || "");
      hash = String(location.hash || "");
    }
  }
  return `${pageOrigin}|${currentPathname}|${search}|${hash}`;
}

/**
 * Inspect cross-origin iframes in `doc` against the per-Document/route baseline.
 * Returns a compact `ForeignFramesWarning` ONLY when newly injected or newly-suspicious
 * hidden/zero-size cross-origin iframes appear relative to the per-route baseline;
 * returns `null` when clean.
 */
export function checkForeignFrames(
  doc: Document = document,
  currentUrl: string = getCurrentLocationUrl(),
  currentPathname: string = getCurrentPathname()
): ForeignFramesWarning | null {
  if (!doc) return null;

  const routeKey = buildRouteKey(currentUrl, currentPathname);
  const scanned = scanForeignFrames(doc, currentUrl);
  const currentKeys = new Set(scanned.map((s) => s.key));
  const currentSuspiciousKeys = new Set(scanned.filter((s) => s.descriptor.suspicious).map((s) => s.key));
  const prev = baselineByDoc.get(doc);

  if (!prev || prev.routeKey !== routeKey) {
    baselineByDoc.set(doc, {
      routeKey,
      keys: currentKeys,
      suspiciousKeys: currentSuspiciousKeys,
    });
    return null;
  }

  const added = scanned
    .filter((s) => !prev.keys.has(s.key))
    .map((s) => s.descriptor)
    .slice(0, MAX_REPORTED_FRAMES);

  const newlySuspicious = scanned
    .filter((s) => s.descriptor.suspicious && !prev.suspiciousKeys.has(s.key))
    .map((s) => s.descriptor)
    .slice(0, MAX_REPORTED_FRAMES);

  // Replace baseline with current snapshot sets so removed frames do not stick forever.
  baselineByDoc.set(doc, {
    routeKey,
    keys: currentKeys,
    suspiciousKeys: currentSuspiciousKeys,
  });

  if (added.length === 0 && newlySuspicious.length === 0) {
    return null;
  }

  return {
    foreign_frames_added: added,
    suspicious_foreign_frames: newlySuspicious,
    summary: formatWarningSummary(added.length, newlySuspicious.length),
  };
}

/**
 * Explicit content RPC handler (`check_foreign_frames`) for on-demand hygiene inspection.
 */
export function inspectForeignFramesRpc(args: CheckForeignFramesArgs = {}): CheckForeignFramesResponse {
  if (args?.reset_baseline) {
    resetForeignFrameBaseline(document);
  }
  const currentUrl = getCurrentLocationUrl();
  const currentPathname = getCurrentPathname();
  const warning = checkForeignFrames(document, currentUrl, currentPathname);
  return {
    ok: true,
    url: currentUrl,
    pathname: currentPathname,
    ...(warning ? { foreign_frames_warning: warning } : {}),
  };
}
