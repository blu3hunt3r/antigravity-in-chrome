/**
 * Tab favicon status badges with guaranteed clean restoration.
 *
 * Uses self-contained `chrome.scripting.executeScript({ target: { tabId, frameIds: [0] }, world: "ISOLATED" })`
 * page scripts that snapshot original `<link rel~="icon">` hrefs onto
 * `globalThis[Symbol.for("agy.orig_favicon_badge.v1")]`, render a crisp 32x32 canvas overlay badge
 * (`active`: emerald dot, `deliverable`: blue check badge, `handoff`: amber dot), register a
 * one-time `pagehide` cleanup listener, and cleanly restore all originals on demand.
 */

export const DELIVERABLE_AUTO_RESTORE_MS = 6_000;
export const VALID_FAVICON_BADGE_STATUSES = Object.freeze(["active", "deliverable", "handoff"]);

const _badgedTabIds = new Set();
const _deliverableTimers = new Map();
const _tabBadgeGen = new Map();

export function bumpTabBadgeGen(tabId) {
  const next = (_tabBadgeGen.get(tabId) || 0) + 1;
  _tabBadgeGen.set(tabId, next);
  return next;
}

export function getTabBadgeGen(tabId) {
  return _tabBadgeGen.get(tabId) || 0;
}

function clearDeliverableTimer(tabId) {
  const existing = _deliverableTimers.get(tabId);
  if (existing != null) {
    clearTimeout(existing);
    _deliverableTimers.delete(tabId);
  }
}

async function isHttpWebTab(tabId, policy = null) {
  if (typeof tabId !== "number" || !Number.isInteger(tabId) || tabId < 0) return false;
  if (typeof chrome === "undefined" || typeof chrome.tabs?.get !== "function") {
    return true;
  }
  try {
    const tab = await chrome.tabs.get(tabId);
    const url = String(tab?.pendingUrl || tab?.url || "");
    if (!/^https?:\/\//i.test(url)) return false;
    if (policy && typeof policy.validateUrl === "function") {
      return Boolean(policy.validateUrl(url)?.allowed);
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * Self-contained page function (zero outer references) injected into frame 0 (ISOLATED world)
 * to apply a 32x32 canvas overlay favicon badge (`"active" | "deliverable" | "handoff"`).
 */
export function applyFaviconBadgeInPage(status) {
  const KEY = Symbol.for("agy.orig_favicon_badge.v1");
  const normalized = String(status || "").toLowerCase();
  if (normalized !== "active" && normalized !== "deliverable" && normalized !== "handoff") {
    return { ok: false, error: "invalid_status" };
  }
  if (typeof document === "undefined") {
    return { ok: false, error: "no_document" };
  }
  const proto = String(globalThis.location?.protocol || "").toLowerCase();
  if (proto && proto !== "http:" && proto !== "https:") {
    return { ok: false, skipped: true, reason: "non_web_protocol" };
  }

  function restoreSnapshots(st) {
    if (!st) return;
    if (st.cspListener) {
      try {
        document.removeEventListener("securitypolicyviolation", st.cspListener, true);
      } catch {}
      st.cspListener = null;
    }
    if (st.pagehideListener) {
      try {
        globalThis.removeEventListener?.("pagehide", st.pagehideListener);
      } catch {}
      st.pagehideListener = null;
    }
    try {
      for (const badgeEl of Array.from(document.querySelectorAll?.('link[data-agy-badge="1"]') || [])) {
        badgeEl.remove?.();
      }
      for (const fbEl of Array.from(document.querySelectorAll?.('link[data-agy-restore-fallback="1"]') || [])) {
        fbEl.remove?.();
      }
    } catch {}
    const originals = Array.isArray(st.originals) ? st.originals : [];
    for (const entry of originals) {
      try {
        if (!entry?.el) continue;
        if (entry.hadHref) {
          entry.el.setAttribute("href", entry.href);
        } else {
          entry.el.removeAttribute("href");
        }
      } catch {}
    }
    if (originals.length === 0) {
      try {
        const fallbackLink = document.createElement?.("link");
        if (fallbackLink) {
          fallbackLink.setAttribute?.("rel", "icon");
          fallbackLink.setAttribute?.("href", "/favicon.ico");
          fallbackLink.setAttribute?.("data-agy-restore-fallback", "1");
          (document.head || document.documentElement)?.appendChild?.(fallbackLink);
          const t = setTimeout(() => {
            try {
              fallbackLink.remove?.();
            } catch {}
          }, 50);
          t?.unref?.();
        }
      } catch {}
    }
  }

  function buildFallbackSvgDataUrl(kind) {
    let badgeSvg = "";
    if (kind === "active") {
      badgeSvg = '<circle cx="23" cy="23" r="8" fill="#ffffff"/><circle cx="23" cy="23" r="6.5" fill="#10b981"/>';
    } else if (kind === "deliverable") {
      badgeSvg =
        '<circle cx="23" cy="23" r="8" fill="#ffffff"/>' +
        '<circle cx="23" cy="23" r="6.8" fill="#3b82f6"/>' +
        '<path d="M19.6 23.1L21.9 25.5L26.5 20.7" fill="none" stroke="#ffffff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>';
    } else {
      badgeSvg = '<circle cx="23" cy="23" r="8" fill="#ffffff"/><circle cx="23" cy="23" r="6.5" fill="#f59e0b"/>';
    }
    const svg =
      '<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32" viewBox="0 0 32 32">' +
      '<rect x="2" y="2" width="28" height="28" rx="7" fill="#0f172a" stroke="#334155" stroke-width="2"/>' +
      '<circle cx="14" cy="14" r="5" fill="#475569"/>' +
      badgeSvg +
      "</svg>";
    return `data:image/svg+xml,${encodeURIComponent(svg)}`;
  }

  function renderCanvasBadgeDataUrl(kind, baseImage) {
    try {
      const canvas = document.createElement?.("canvas");
      if (!canvas || typeof canvas.getContext !== "function") {
        return buildFallbackSvgDataUrl(kind);
      }
      canvas.width = 32;
      canvas.height = 32;
      const ctx = canvas.getContext("2d");
      if (!ctx) return buildFallbackSvgDataUrl(kind);

      ctx.clearRect(0, 0, 32, 32);
      if (baseImage && baseImage.width > 0 && baseImage.height > 0) {
        ctx.drawImage(baseImage, 0, 0, 32, 32);
      } else {
        ctx.fillStyle = "#0f172a";
        ctx.fillRect(2, 2, 28, 28);
        ctx.strokeStyle = "#334155";
        ctx.lineWidth = 2;
        ctx.strokeRect(2, 2, 28, 28);
      }

      // Outer contrast ring
      ctx.beginPath();
      ctx.arc(23, 23, 8, 0, Math.PI * 2);
      ctx.fillStyle = "#ffffff";
      ctx.fill();

      // Status dot / badge fill
      ctx.beginPath();
      ctx.arc(23, 23, 6.6, 0, Math.PI * 2);
      ctx.fillStyle = kind === "active" ? "#10b981" : kind === "deliverable" ? "#3b82f6" : "#f59e0b";
      ctx.fill();

      if (kind === "deliverable") {
        ctx.beginPath();
        ctx.moveTo(19.6, 23.1);
        ctx.lineTo(21.9, 25.5);
        ctx.lineTo(26.5, 20.7);
        ctx.strokeStyle = "#ffffff";
        ctx.lineWidth = 2;
        ctx.lineCap = "round";
        ctx.lineJoin = "round";
        ctx.stroke();
      }

      const out = canvas.toDataURL?.("image/png");
      return typeof out === "string" && out.startsWith("data:") ? out : buildFallbackSvgDataUrl(kind);
    } catch {
      return buildFallbackSvgDataUrl(kind);
    }
  }

  function queryNonBadgeIconLinks() {
    let links = Array.from(
      document.querySelectorAll?.('link[rel~="icon"]:not([data-agy-badge="1"]):not([data-agy-restore-fallback="1"])') || []
    );
    if (links.length === 0) {
      links = Array.from(
        document.querySelectorAll?.('link[rel*="icon"]:not([data-agy-badge="1"]):not([data-agy-restore-fallback="1"])') || []
      );
    }
    return links.filter(
      (el) =>
        el &&
        el.getAttribute?.("data-agy-badge") !== "1" &&
        el.getAttribute?.("data-agy-restore-fallback") !== "1"
    );
  }

  try {
    for (const fb of Array.from(document.querySelectorAll?.('link[data-agy-restore-fallback="1"]') || [])) {
      fb.remove?.();
    }
  } catch {}

  let st = globalThis[KEY];
  if (!st || typeof st !== "object") {
    const links = queryNonBadgeIconLinks();
    const originals = links.map((el) => ({
      el,
      hadHref: Boolean(el.hasAttribute?.("href") || el.getAttribute?.("href") != null),
      href: String(el.getAttribute?.("href") ?? el.href ?? ""),
    }));
    const onPageHide = () => {
      const cur = globalThis[KEY];
      restoreSnapshots(cur);
      delete globalThis[KEY];
    };
    try {
      globalThis.addEventListener?.("pagehide", onPageHide, { once: true });
    } catch {}
    st = {
      originals,
      origHref: originals[0]?.href || "",
      seq: 0,
      cspBlocked: false,
      cspListener: null,
      pagehideListener: onPageHide,
      activeBadgeUrls: new Set(),
    };
    globalThis[KEY] = st;
  } else {
    // Refresh non-badge <link> snapshot so SPA-inserted/replaced favicons are tracked cleanly.
    const liveLinks = queryNonBadgeIconLinks();
    const kept = (Array.isArray(st.originals) ? st.originals : []).filter(
      (entry) => entry?.el && entry.el.isConnected !== false
    );
    const knownEls = new Set(kept.map((entry) => entry.el));
    const activeBadgeUrls = st.activeBadgeUrls instanceof Set ? st.activeBadgeUrls : new Set();
    for (const el of liveLinks) {
      if (knownEls.has(el)) continue;
      const href = String(el.getAttribute?.("href") ?? el.href ?? "");
      if (href && activeBadgeUrls.has(href)) continue;
      kept.push({
        el,
        hadHref: Boolean(el.hasAttribute?.("href") || el.getAttribute?.("href") != null),
        href,
      });
      knownEls.add(el);
    }
    st.originals = kept;
    if (kept.length > 0 && kept[0]?.href) {
      st.origHref = kept[0].href;
    } else if (kept.length === 0) {
      st.origHref = "";
    }
    if (!(st.activeBadgeUrls instanceof Set)) {
      st.activeBadgeUrls = activeBadgeUrls;
    }
  }

  if (st.cspBlocked) {
    return { ok: true, status: normalized, cspBlocked: true };
  }

  st.seq = (Number(st.seq) || 0) + 1;
  const currentSeq = st.seq;

  function applyBadgeHref(hrefUrl) {
    if (typeof hrefUrl === "string" && hrefUrl) {
      st.activeBadgeUrls.add(hrefUrl);
    }
    for (const entry of st.originals || []) {
      try {
        entry.el?.setAttribute?.("href", hrefUrl);
      } catch {}
    }
    let badgeLink = document.querySelector?.('link[data-agy-badge="1"]') || null;
    if (!badgeLink) {
      badgeLink = document.createElement?.("link");
      if (badgeLink) {
        badgeLink.setAttribute?.("rel", "icon");
        badgeLink.setAttribute?.("data-agy-badge", "1");
        (document.head || document.documentElement)?.appendChild?.(badgeLink);
      }
    }
    try {
      badgeLink?.setAttribute?.("href", hrefUrl);
    } catch {}
  }

  const initialDataUrl = renderCanvasBadgeDataUrl(normalized, null);

  if (st.cspListener) {
    try {
      document.removeEventListener("securitypolicyviolation", st.cspListener, true);
    } catch {}
    st.cspListener = null;
  }
  const onCspViolation = (ev) => {
    const dir = String(ev?.effectiveDirective || ev?.violatedDirective || "").toLowerCase();
    const rawBlocked = String(ev?.blockedURI || "").trim();
    if (!dir.includes("img-src") || !rawBlocked) return;
    const blockedLower = rawBlocked.toLowerCase();
    let matchesBadge = false;
    for (const badgeUrl of st.activeBadgeUrls || []) {
      const badgeLower = String(badgeUrl || "").toLowerCase();
      if (!badgeLower) continue;
      if (
        blockedLower === badgeLower ||
        (blockedLower.length >= 24 && badgeLower.startsWith(blockedLower))
      ) {
        matchesBadge = true;
        break;
      }
    }
    if (matchesBadge) {
      st.cspBlocked = true;
      restoreSnapshots(st);
    }
  };
  st.cspListener = onCspViolation;
  try {
    document.addEventListener("securitypolicyviolation", onCspViolation, { capture: true });
  } catch {}

  applyBadgeHref(initialDataUrl);

  // Best-effort async composite over the page's original favicon when same-origin or data: URL
  if (st.origHref && typeof globalThis.Image === "function") {
    try {
      const resolvedUrl = new URL(st.origHref, globalThis.location?.href || "https://example.invalid");
      const resolvedHref = resolvedUrl.href;
      const sameOriginOrData =
        resolvedUrl.protocol === "data:" ||
        Boolean(globalThis.location?.origin && resolvedUrl.origin === globalThis.location.origin);
      if (sameOriginOrData) {
        const img = new globalThis.Image();
        img.crossOrigin = "anonymous";
        img.onload = () => {
          if (globalThis[KEY] !== st || st.seq !== currentSeq || st.cspBlocked) return;
          const overlaid = renderCanvasBadgeDataUrl(normalized, img);
          applyBadgeHref(overlaid);
        };
        img.src = resolvedHref;
      }
    } catch {}
  }

  return { ok: true, status: normalized, href: initialDataUrl, restored: false };
}

/**
 * Self-contained page function (zero outer references) injected into frame 0 (ISOLATED world)
 * to remove `[data-agy-badge="1"]` and restore every original `<link rel~="icon">` href.
 */
export function restoreFaviconBadgeInPage() {
  const KEY = Symbol.for("agy.orig_favicon_badge.v1");
  if (typeof document === "undefined") {
    return { ok: false, error: "no_document" };
  }
  const st = globalThis[KEY];
  const originals = st && typeof st === "object" && Array.isArray(st.originals) ? st.originals : [];
  if (st && typeof st === "object") {
    if (st.cspListener) {
      try {
        document.removeEventListener("securitypolicyviolation", st.cspListener, true);
      } catch {}
      st.cspListener = null;
    }
    if (st.pagehideListener) {
      try {
        globalThis.removeEventListener?.("pagehide", st.pagehideListener);
      } catch {}
      st.pagehideListener = null;
    }
    for (const entry of originals) {
      try {
        if (!entry?.el) continue;
        if (entry.hadHref) {
          entry.el.setAttribute("href", entry.href);
        } else {
          entry.el.removeAttribute("href");
        }
      } catch {}
    }
  }
  try {
    for (const badgeEl of Array.from(document.querySelectorAll?.('link[data-agy-badge="1"]') || [])) {
      badgeEl.remove?.();
    }
    for (const fbEl of Array.from(document.querySelectorAll?.('link[data-agy-restore-fallback="1"]') || [])) {
      fbEl.remove?.();
    }
  } catch {}
  if (originals.length === 0) {
    try {
      const fallbackLink = document.createElement?.("link");
      if (fallbackLink) {
        fallbackLink.setAttribute?.("rel", "icon");
        fallbackLink.setAttribute?.("href", "/favicon.ico");
        fallbackLink.setAttribute?.("data-agy-restore-fallback", "1");
        (document.head || document.documentElement)?.appendChild?.(fallbackLink);
        const t = setTimeout(() => {
          try {
            fallbackLink.remove?.();
          } catch {}
        }, 50);
        t?.unref?.();
      }
    } catch {}
  }
  delete globalThis[KEY];
  return { ok: true, restored: true };
}

/**
 * Set a status badge (`"active" | "deliverable" | "handoff"`) on a tab's favicon.
 * Gracefully no-ops on non-http/https tabs or when `chrome.scripting` is unavailable.
 */
export async function setTabFaviconBadge(
  tabId,
  status,
  { policy = null, autoRestoreMs = DELIVERABLE_AUTO_RESTORE_MS, onAutoRestore = null } = {}
) {
  const normalized = String(status || "").toLowerCase();
  if (normalized === "restore") {
    return restoreTabFaviconBadge(tabId, { policy });
  }
  if (!VALID_FAVICON_BADGE_STATUSES.includes(normalized)) {
    return { ok: false, skipped: true, reason: "invalid_status" };
  }
  if (
    typeof tabId !== "number" ||
    !Number.isInteger(tabId) ||
    tabId < 0 ||
    typeof chrome === "undefined" ||
    typeof chrome.scripting?.executeScript !== "function"
  ) {
    return { ok: false, skipped: true, reason: "unavailable" };
  }

  const gen = bumpTabBadgeGen(tabId);
  clearDeliverableTimer(tabId);
  const webOk = await isHttpWebTab(tabId, policy);
  if (getTabBadgeGen(tabId) !== gen) {
    return { ok: false, skipped: true, reason: "stale_generation" };
  }
  if (!webOk) {
    _badgedTabIds.delete(tabId);
    return { ok: false, skipped: true, reason: "non_web_tab" };
  }

  try {
    await chrome.scripting.executeScript({
      target: { tabId, frameIds: [0] },
      world: "ISOLATED",
      func: applyFaviconBadgeInPage,
      args: [normalized],
    });
    if (getTabBadgeGen(tabId) !== gen) {
      return { ok: false, skipped: true, reason: "stale_generation" };
    }
    _badgedTabIds.add(tabId);
    if (normalized === "deliverable" && Number.isFinite(autoRestoreMs) && autoRestoreMs > 0) {
      const timer = setTimeout(() => {
        _deliverableTimers.delete(tabId);
        if (getTabBadgeGen(tabId) !== gen) return;
        restoreTabFaviconBadge(tabId, { policy, expectedGen: gen })
          .then((res) => {
            if (!res?.ok || getTabBadgeGen(tabId) !== res.gen) return;
            try {
              onAutoRestore?.(tabId);
            } catch {}
          })
          .catch(() => {});
      }, autoRestoreMs);
      timer?.unref?.();
      _deliverableTimers.set(tabId, timer);
    }
    return { ok: true, tabId, status: normalized, gen };
  } catch {
    return { ok: false, skipped: true, reason: "execute_failed" };
  }
}

/**
 * Restore the original favicon on `tabId` and remove `[data-agy-badge="1"]`.
 */
export async function restoreTabFaviconBadge(tabId, { policy = null, expectedGen = null } = {}) {
  if (typeof tabId !== "number" || !Number.isInteger(tabId) || tabId < 0) {
    return { ok: false, skipped: true, reason: "invalid_tab_id" };
  }
  if (expectedGen != null && getTabBadgeGen(tabId) !== expectedGen) {
    return { ok: false, skipped: true, reason: "stale_generation" };
  }
  const gen = bumpTabBadgeGen(tabId);
  clearDeliverableTimer(tabId);
  _badgedTabIds.delete(tabId);

  if (typeof chrome === "undefined" || typeof chrome.scripting?.executeScript !== "function") {
    return { ok: false, skipped: true, reason: "unavailable" };
  }
  const webOk = await isHttpWebTab(tabId, policy);
  if (getTabBadgeGen(tabId) !== gen) {
    return { ok: false, skipped: true, reason: "stale_generation" };
  }
  if (!webOk) {
    return { ok: false, skipped: true, reason: "non_web_tab" };
  }

  try {
    await chrome.scripting.executeScript({
      target: { tabId, frameIds: [0] },
      world: "ISOLATED",
      func: restoreFaviconBadgeInPage,
      args: [],
    });
    if (getTabBadgeGen(tabId) !== gen) {
      return { ok: false, skipped: true, reason: "stale_generation" };
    }
    return { ok: true, tabId, restored: true, gen };
  } catch {
    return { ok: false, skipped: true, reason: "execute_failed" };
  }
}

/**
 * Restore favicons on all tracked badged tabs (plus any additional tab IDs passed in).
 */
export async function restoreAllFaviconBadges(extraTabIds = null, { policy = null } = {}) {
  const ids = new Set(_badgedTabIds);
  for (const tid of _deliverableTimers.keys()) {
    ids.add(tid);
  }
  if (typeof extraTabIds === "number" && Number.isInteger(extraTabIds)) {
    ids.add(extraTabIds);
  } else if (extraTabIds && typeof extraTabIds[Symbol.iterator] === "function") {
    for (const tid of extraTabIds) {
      if (typeof tid === "number" && Number.isInteger(tid)) ids.add(tid);
    }
  }
  for (const tid of ids) {
    clearDeliverableTimer(tid);
    _badgedTabIds.delete(tid);
  }
  await Promise.all([...ids].map((tid) => restoreTabFaviconBadge(tid, { policy }).catch(() => {})));
  return { ok: true, restoredCount: ids.size, tabIds: [...ids] };
}

export function getBadgedTabIds() {
  return [..._badgedTabIds];
}
