/**
 * Unified per-frame, URL/pathname-bound ref store (`Symbol.for("agy.ref_map.v2")`).
 *
 * Every ref minted in a frame uses the unified namespace `ref_${framePrefix}_${n}`
 * (e.g. `ref_f0_1` in the top frame, `ref_f3_1` inside cross-origin iframe `frameId=3`).
 * Storing `{ url, pathname }` on every ref prevents SPA `pushState` route transitions
 * from ever self-healing a detached ref from Route A onto a button on Route B.
 */

export const REF_MAP_KEY = Symbol.for("agy.ref_map.v2");
export const LAST_SNAP_KEY = Symbol.for("agy.last_snap.v2");

export interface RefMetaV2 {
  readonly tag: string;
  readonly role: string;
  readonly name: string;
  readonly id: string;
  readonly testId: string;
  readonly ariaLabel: string;
  readonly href: string;
  readonly formAction: string;
  readonly bindingHash: string;
  readonly normX: number;
  readonly normY: number;
}

export interface RefEntryV2 {
  readonly refId: string;
  readonly framePrefix: string;
  weakRef: WeakRef<Element>;
  readonly frameChain: WeakRef<HTMLIFrameElement>[];
  readonly url: string;
  readonly pathname: string;
  readonly tag: string;
  readonly role: string;
  readonly name: string;
  readonly label: string;
  readonly hiddenLabel: string;
  readonly bindingHash: string;
  readonly fingerprint: string;
  readonly meta: RefMetaV2;
}

export interface LastSnapStateV2 {
  readonly url: string;
  readonly origin?: string;
  readonly pathname: string;
  readonly scrollY: number;
  readonly linesByRef: Map<string, string>;
  readonly interactiveByRef: Map<string, string>;
  readonly byMode: Map<string, Map<string, string>>;
  readonly sigByMode?: Map<string, Map<string, string>>;
  readonly deltaInteractive?: Map<string, string>;
  readonly deltaSigByRef?: Map<string, string>;
  readonly deltaUrl?: string;
  readonly deltaPathname?: string;
}

export function getUrlOrigin(rawUrl: string): string {
  try {
    return new URL(rawUrl).origin;
  } catch {
    return "";
  }
}

export function isSameOriginAndPath(
  urlA: string,
  urlB: string,
  pathA: string,
  pathB: string
): boolean {
  if (pathA !== pathB) return false;
  if (urlA && urlB) {
    try {
      const a = new URL(urlA);
      const b = new URL(urlB);
      if (
        a.origin !== b.origin ||
        a.pathname !== b.pathname ||
        a.search !== b.search ||
        a.hash !== b.hash
      ) {
        return false;
      }
    } catch {
      const oA = getUrlOrigin(urlA);
      const oB = getUrlOrigin(urlB);
      if (oA && oB && oA !== oB) return false;
    }
  }
  return true;
}

export function sanitizeFramePrefix(raw: unknown): string {
  const cleaned = String(raw || "f0")
    .trim()
    .replace(/[^a-zA-Z0-9_-]/g, "")
    .slice(0, 16);
  return cleaned || "f0";
}

export function getCurrentLocationUrl(): string {
  try {
    return String(location?.href || "");
  } catch {
    return "";
  }
}

export function getCurrentPathname(): string {
  try {
    if (typeof location?.pathname === "string") return location.pathname;
    if (location?.href) return new URL(location.href).pathname;
  } catch {}
  return "/";
}

export function getRefMapV2(): Map<string, RefEntryV2> {
  const g = globalThis as Record<symbol, unknown>;
  const existing = g[REF_MAP_KEY];
  if (existing instanceof Map) {
    return existing as Map<string, RefEntryV2>;
  }
  const fresh = new Map<string, RefEntryV2>();
  g[REF_MAP_KEY] = fresh;
  return fresh;
}

export function setRefMapV2(map: Map<string, RefEntryV2>): void {
  const g = globalThis as Record<symbol, unknown>;
  g[REF_MAP_KEY] = map;
}

export function getLastSnapV2(): LastSnapStateV2 | null {
  const g = globalThis as Record<symbol, unknown>;
  const snap = g[LAST_SNAP_KEY];
  return snap && typeof snap === "object" ? (snap as LastSnapStateV2) : null;
}

export function setLastSnapV2(snap: LastSnapStateV2): void {
  const g = globalThis as Record<symbol, unknown>;
  g[LAST_SNAP_KEY] = snap;
}

/**
 * Build a reverse `WeakMap<Element, string>` only for connected refs on the current pathname.
 */
export function buildElementToRefMap(): WeakMap<Element, string> {
  const elToRef = new WeakMap<Element, string>();
  const map = getRefMapV2();
  for (const [refId, entry] of map.entries()) {
    if (!entry || !isRouteCompatible(entry)) continue;
    const el = entry.weakRef?.deref?.();
    if (el && el.isConnected) {
      elToRef.set(el, refId);
    }
  }
  return elToRef;
}

export function formatRouteForError(url: string, pathname?: string): string {
  const fallback = pathname || "/";
  if (url) {
    try {
      const u = new URL(url);
      const route = `${u.pathname}${u.search}${u.hash}`;
      return (route || fallback).slice(0, 160);
    } catch {}
  }
  return fallback.slice(0, 160);
}

export interface LegacyRefEntryLike {
  weakRef?: { deref?: () => Element | undefined };
  frameChain?: Array<{ deref?: () => HTMLIFrameElement | undefined }>;
  pathname?: string;
  url?: string;
  tag?: string;
  role?: string;
  name?: string;
  label?: string;
  hiddenLabel?: string;
  bindingHash?: string;
  fingerprint?: string;
  meta?: Partial<RefMetaV2>;
}

export function isRouteCompatible(entry: RefEntryV2): boolean {
  const curPath = getCurrentPathname();
  if (entry.pathname !== curPath) return false;
  const curUrl = getCurrentLocationUrl();
  if (entry.url && curUrl) {
    try {
      const a = new URL(entry.url);
      const b = new URL(curUrl);
      if (
        a.origin !== b.origin ||
        a.pathname !== b.pathname ||
        a.search !== b.search ||
        a.hash !== b.hash
      ) {
        return false;
      }
    } catch {}
  }
  return true;
}

export function isEntryRouteCompatible(entry: RefEntryV2 | LegacyRefEntryLike): boolean {
  if ("framePrefix" in entry && typeof entry.pathname === "string") {
    return isRouteCompatible(entry as RefEntryV2);
  }
  const curPath = getCurrentPathname();
  if (typeof entry.pathname === "string" && entry.pathname && entry.pathname !== curPath) {
    return false;
  }
  if (typeof entry.url === "string" && entry.url) {
    const curUrl = getCurrentLocationUrl();
    if (curUrl) {
      try {
        const a = new URL(entry.url);
        const b = new URL(curUrl);
        if (
          a.origin !== b.origin ||
          a.pathname !== b.pathname ||
          a.search !== b.search ||
          a.hash !== b.hash
        ) {
          return false;
        }
      } catch {}
    }
  }
  return true;
}

export function lookupRefEntryRaw(refId: string): RefEntryV2 | LegacyRefEntryLike | null {
  const v2 = getRefMapV2();
  const hitV2 = v2.get(refId);
  if (hitV2) return hitV2;
  const legacyMap = (globalThis as { __agyRefMap?: Map<string, LegacyRefEntryLike> }).__agyRefMap;
  if (legacyMap instanceof Map) {
    const hitLegacy = legacyMap.get(refId);
    if (hitLegacy) return hitLegacy;
  }
  return null;
}

export function lookupRefEntryAny(refId: string): RefEntryV2 | LegacyRefEntryLike | null {
  const entry = lookupRefEntryRaw(refId);
  if (!entry) return null;
  return isEntryRouteCompatible(entry) ? entry : null;
}

export function hasAnyRefEntries(): boolean {
  if (getRefMapV2().size > 0) return true;
  const legacyMap = (globalThis as { __agyRefMap?: Map<string, LegacyRefEntryLike> }).__agyRefMap;
  return legacyMap instanceof Map && legacyMap.size > 0;
}
