/**
 * Clean in-browser Agent Cursor, Click Ripple, Element Highlight, matching
 * 2px viewport perimeter frame, and minimalist frosted obsidian Status/Stop HUD —
 * all inside a closed ShadowRoot in Chrome's ISOLATED content-script world.
 *
 * The accent color automatically matches the active Chrome Tab Group's random
 * session color so the top tab strip and the page viewport clearly pair together.
 *
 * Tamper resistance (L8): the host has no id/class/data attribute, is tracked by
 * isolated-world reference, styled with inline !important (plus :host !important and
 * suppressed ::before/::after), kept as the last child of <html>, and re-attached /
 * restored by a MutationObserver (rate-limited). What a page can still do, and a content
 * script cannot prevent: style <html> itself (opacity, filter, clip-path, transform) which
 * applies to everything including this host; cover it with top-layer elements (modal
 * <dialog>, popover, fullscreen), and a modal dialog also makes the Stop button inert;
 * keep removing the host faster than the repair budget (40 repairs / 10 s) allows; see and
 * cancel clicks aimed at the host in its own capture-phase listeners (so the in-page Stop
 * button is best effort); and draw a fake HUD anywhere.
 * The side panel's Stop button is the control a page cannot reach.
 */

export function updateAgentOverlayInPage(payload = {}) {
  const {
    action = "status", // "move" | "click" | "hover" | "type" | "drag" | "highlight" | "status" | "hide" | "screenshot_hide" | "screenshot_show"
    x = null,
    y = null,
    avoidStart = null, // { x, y } — during drag, keep HUD clear of both drag start and end
    dragging = false,
    dragMs = 1500,
    box = null, // { left, top, width, height }
    label = "",
    statusText = "",
    accentColor = "#4c8df6",
  } = payload;

  // State lives under a Symbol key in the isolated world: element ids/names create only
  // string-named window properties, so a page cannot clobber or fake it (L8).
  const STATE_KEY = Symbol.for("agy.overlay_state.v1");
  const OWN_KEY = Symbol.for("agy.own_hosts.v1");
  const HIDE_COUNT_KEY = Symbol.for("agy.overlay_hide_count.v1");

  // Our hosts are recognised by isolated-world reference (this WeakSet), never by id/attribute (H3).
  function ownHostSet() {
    let set = globalThis[OWN_KEY];
    if (!(set instanceof WeakSet)) {
      set = new WeakSet();
      globalThis[OWN_KEY] = set;
    }
    return set;
  }

  function readState() {
    const st = globalThis[STATE_KEY];
    return st && typeof st === "object" && st.host && st.host.nodeType === 1 && ownHostSet().has(st.host) ? st : null;
  }

  // Inline !important declarations beat every page stylesheet rule (even !important ones) and
  // `all: initial` cuts inheritance, so page CSS cannot hide, move or restyle the host (L8).
  // In Top Layer (`popover="manual"`), screenshot_hide uses opacity:0 + animation-play-state:paused
  // instead of display:none so the host is never evicted from Chrome's top layer or reflowed.
  function hostCss(hidden, topLayer = false) {
    const displayVal = hidden && !topLayer ? "none" : "block";
    const opacityVal = hidden ? "0" : "1";
    const animState = hidden ? "paused" : "running";
    return (
      "all:initial !important;" +
      `display:${displayVal} !important;` +
      "position:fixed !important;inset:0 !important;margin:0 !important;padding:0 !important;" +
      "width:auto !important;height:auto !important;background:transparent !important;overflow:visible !important;" +
      "border:0 !important;pointer-events:none !important;z-index:2147483647 !important;" +
      "visibility:visible !important;" +
      `opacity:${opacityVal} !important;` +
      `animation-play-state:${animState} !important;` +
      "transform:none !important;" +
      "filter:none !important;clip-path:none !important;mask:none !important;" +
      "contain:layout style !important;"
    );
  }

  function applyHostStyle(st, hidden) {
    st.expectedStyle = hostCss(hidden, Boolean(st.topLayer));
    st.host.setAttribute("style", st.expectedStyle);
  }

  // Undo page tampering: only re-attach if `!host.isConnected` (unrelated SPA portal mounts on
  // <html> must not burn the repair budget), restore style/popover, and strip foreign attributes.
  // Rate-limited so a hostile page that keeps fighting cannot hang the tab.
  function guardHost(st) {
    const parent = document.documentElement;
    if (!parent || st.disposed) return false;
    const now = Date.now();
    st.repairTimes = (st.repairTimes || []).filter((t) => now - t < 10000);
    if (st.repairTimes.length >= 40) {
      st.gaveUp = true;
      return false;
    }
    let repaired = false;
    if (!st.host.isConnected) {
      parent.appendChild(st.host);
      if (st.topLayer && typeof st.host.showPopover === "function") {
        try {
          st.host.setAttribute("popover", "manual");
          st.host.showPopover();
        } catch {}
      }
      repaired = true;
    }
    if (st.topLayer && st.host.getAttribute("popover") !== "manual") {
      st.host.setAttribute("popover", "manual");
      if (typeof st.host.showPopover === "function") {
        try {
          st.host.showPopover();
        } catch {}
      }
      repaired = true;
    }
    if (st.host.getAttribute("style") !== st.expectedStyle) {
      st.host.setAttribute("style", st.expectedStyle);
      repaired = true;
    }
    for (const attr of Array.from(st.host.attributes)) {
      if (attr.name !== "style" && !(st.topLayer && attr.name === "popover")) {
        st.host.removeAttribute(attr.name);
        repaired = true;
      }
    }
    if (repaired) {
      st.tamperCount = (st.tamperCount || 0) + 1;
      st.repairTimes.push(now);
    }
    return repaired;
  }

  function watchHost(st) {
    st.observer?.disconnect();
    st.observer = new MutationObserver(() => guardHost(st));
    st.observer.observe(document, { childList: true });
    if (document.documentElement) st.observer.observe(document.documentElement, { childList: true });
    st.observer.observe(st.host, { attributes: true });
  }

  // What a content script cannot undo: effects on <html> itself apply to the whole page, our
  // host included. Reported so callers can tell the overlay may not be visible.
  function rootHidesOverlay() {
    try {
      const rs = getComputedStyle(document.documentElement);
      return (
        parseFloat(rs.opacity || "1") < 0.99 ||
        rs.visibility !== "visible" ||
        rs.display === "none" ||
        (rs.filter && rs.filter !== "none") ||
        (rs.clipPath && rs.clipPath !== "none") ||
        (rs.mask && rs.mask !== "none" && rs.mask !== "") ||
        (rs.transform && rs.transform !== "none") ||
        rs.contentVisibility === "hidden"
      );
    } catch {
      return false;
    }
  }

  function tamperReport(st) {
    let stopReachable = null;
    try {
      if (
        st.stopBtn &&
        !st.root.classList.contains("hidden") &&
        st.expectedStyle.includes("display:block") &&
        !st.expectedStyle.includes("opacity:0")
      ) {
        const r = st.stopBtn.getBoundingClientRect();
        if (r.width > 0 && r.height > 0) {
          stopReachable = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2) === st.host;
        }
      }
    } catch {}
    return {
      tamperCount: st.tamperCount || 0,
      gaveUp: Boolean(st.gaveUp),
      rootHidesOverlay: rootHidesOverlay(),
      stopReachable,
    };
  }

  function hexToRgba(hex, alpha) {
    const clean = String(hex || "#4c8df6").replace("#", "");
    if (clean.length !== 6) return `rgba(76, 141, 246, ${alpha})`;
    const r = parseInt(clean.slice(0, 2), 16);
    const g = parseInt(clean.slice(2, 4), 16);
    const b = parseInt(clean.slice(4, 6), 16);
    return `rgba(${r}, ${g}, ${b}, ${alpha})`;
  }

  function ensureOverlay() {
    let st = readState();
    if (st && !st.disposed) {
      // Removed or restyled by the page since the last call? Put it back (and count it).
      guardHost(st);
      if (st.host.isConnected) return st;
      st.observer?.disconnect();
    }

    // No id, class or data attribute: nothing a page could copy to look like us.
    const host = document.createElement("div");
    ownHostSet().add(host);

    const shadow = host.attachShadow({ mode: "closed" });

    const style = document.createElement("style");
    style.textContent = `
      :host {
        all: initial !important;
        display: block !important;
        position: fixed !important;
        inset: 0 !important;
        width: auto !important;
        height: auto !important;
        background: transparent !important;
        overflow: visible !important;
        pointer-events: none !important;
        z-index: 2147483647 !important;
      }
      :host::before,
      :host::after {
        content: none !important;
        display: none !important;
      }
      .root {
        position: fixed;
        inset: 0;
        pointer-events: none;
        font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
        transition: opacity 160ms ease;
        --agy-accent: #4c8df6;
        --agy-accent-soft: rgba(76, 141, 246, 0.16);
        --agy-accent-glow: rgba(76, 141, 246, 0.28);
      }
      .root.hidden {
        opacity: 0 !important;
        visibility: hidden;
        pointer-events: none !important;
        animation-play-state: paused !important;
      }
      .root.hidden .hud,
      .root.hidden *,
      .root.hidden *::before,
      .root.hidden *::after {
        pointer-events: none !important;
        animation-play-state: paused !important;
      }

      /* Architectural 2px viewport perimeter hairline with GPU-composited opacity breath */
      .frame-border {
        position: fixed;
        inset: 0;
        pointer-events: none;
        box-shadow:
          inset 0 0 0 2px var(--agy-accent),
          inset 0 0 14px var(--agy-accent-glow);
        opacity: 0.78;
        will-change: opacity;
        animation: agyFramePulse 3.2s ease-in-out infinite;
        transition: box-shadow 240ms ease;
      }
      @keyframes agyFramePulse {
        0%, 100% {
          opacity: 0.78;
        }
        50% {
          opacity: 1;
        }
      }

      /* Target element highlight box */
      .highlight {
        position: fixed;
        pointer-events: none;
        border: 2px solid var(--agy-accent);
        border-radius: 8px;
        background: var(--agy-accent-soft);
        box-shadow: 0 2px 12px rgba(0, 0, 0, 0.18);
        opacity: 0;
        transition: opacity 140ms ease, left 130ms ease, top 130ms ease, width 130ms ease, height 130ms ease;
      }
      .highlight.visible { opacity: 1; }
      .highlight.pulsing {
        border-width: 2.5px;
        box-shadow:
          0 0 0 3px var(--agy-accent-glow),
          0 0 16px var(--agy-accent-glow),
          0 4px 16px rgba(0, 0, 0, 0.24);
        animation: agyHighlightPulse 1.1s ease-in-out infinite;
      }
      @keyframes agyHighlightPulse {
        0%, 100% {
          box-shadow:
            0 0 0 2px var(--agy-accent-glow),
            0 0 12px var(--agy-accent-glow);
        }
        50% {
          box-shadow:
            0 0 0 5px var(--agy-accent-glow),
            0 0 22px var(--agy-accent-glow);
        }
      }
      .highlight-toast {
        position: fixed;
        top: 22px;
        left: 50%;
        transform: translateX(-50%);
        padding: 7px 14px;
        border-radius: 999px;
        background: rgba(15, 18, 24, 0.92);
        color: #f1f3f6;
        border: 1.5px solid var(--agy-accent);
        box-shadow:
          0 10px 28px rgba(0, 0, 0, 0.36),
          0 0 14px var(--agy-accent-glow),
          inset 0 1px 0 rgba(255, 255, 255, 0.08);
        -webkit-backdrop-filter: blur(16px) saturate(160%);
        backdrop-filter: blur(16px) saturate(160%);
        font-size: 12px;
        font-weight: 600;
        letter-spacing: -0.005em;
        white-space: nowrap;
        max-width: 82vw;
        overflow: hidden;
        text-overflow: ellipsis;
        pointer-events: none;
        opacity: 0;
        transition: opacity 160ms ease;
      }
      .highlight-toast.visible { opacity: 1; }
      .highlight-toast::before {
        content: attr(data-words);
      }
      .highlight-tag {
        position: absolute;
        top: -25px;
        left: -2px;
        background: rgba(15, 18, 24, 0.92);
        color: #f1f3f6;
        font-size: 10.5px;
        font-weight: 600;
        letter-spacing: 0.01em;
        line-height: 16px;
        padding: 2px 8px;
        border-radius: 6px;
        border: 1.5px solid var(--agy-accent);
        box-shadow:
          0 4px 14px rgba(0, 0, 0, 0.32),
          inset 0 1px 0 rgba(255, 255, 255, 0.08);
        white-space: nowrap;
        max-width: 240px;
        overflow: hidden;
        text-overflow: ellipsis;
        -webkit-backdrop-filter: blur(16px) saturate(160%);
        backdrop-filter: blur(16px) saturate(160%);
      }

      .highlight-tag::before {
        content: attr(data-words);
      }

      /* Always-visible silky-gliding Agent Cursor */
      .cursor-wrap {
        position: fixed;
        top: 0;
        left: 0;
        pointer-events: none;
        transform: translate3d(-120px, -120px, 0);
        transition: transform 300ms cubic-bezier(0.22, 1, 0.36, 1), opacity 180ms ease;
        will-change: transform;
        opacity: 0;
      }
      .cursor-wrap::before {
        content: "";
        position: absolute;
        left: -10px;
        top: -10px;
        width: 32px;
        height: 32px;
        border-radius: 50%;
        background: radial-gradient(circle, var(--agy-accent-glow) 0%, transparent 72%);
        pointer-events: none;
      }
      .cursor-wrap.visible { opacity: 1; }
      .cursor-wrap.pressing .cursor-svg {
        transform: scale(0.82);
      }
      .cursor-svg {
        display: block;
        width: 24px;
        height: 24px;
        filter: drop-shadow(0 2px 6px rgba(0, 0, 0, 0.36));
        transition: transform 110ms cubic-bezier(0.22, 1, 0.36, 1);
      }
      .cursor-badge {
        position: absolute;
        left: 17px;
        top: 16px;
        background: rgba(15, 18, 24, 0.90);
        color: #f1f3f6;
        border: 1px solid var(--agy-accent);
        -webkit-backdrop-filter: blur(10px);
        backdrop-filter: blur(10px);
        font-size: 10.5px;
        font-weight: 600;
        letter-spacing: 0.01em;
        padding: 2px 8px;
        border-radius: 999px;
        white-space: nowrap;
        box-shadow: 0 4px 14px rgba(0, 0, 0, 0.32), 0 0 0 1px rgba(255, 255, 255, 0.06) inset;
      }
      .cursor-badge::before {
        content: attr(data-words);
      }
      .cursor-wrap.flip-left .cursor-badge {
        left: auto;
        right: 8px;
      }
      .cursor-wrap.flip-top .cursor-badge {
        top: auto;
        bottom: 10px;
      }

      /* Expanding click ripple */
      .ripple {
        position: fixed;
        width: 16px;
        height: 16px;
        margin-left: -8px;
        margin-top: -8px;
        border-radius: 50%;
        border: 2px solid var(--agy-accent);
        background: var(--agy-accent-soft);
        pointer-events: none;
        animation: agyRipple 420ms cubic-bezier(0.16, 1, 0.3, 1) forwards;
      }
      @keyframes agyRipple {
        0% { transform: scale(0.5); opacity: 0.95; }
        100% { transform: scale(3.2); opacity: 0; }
      }

      /* DeepMind frosted obsidian HUD pill (auto-docks to top when target is near bottom) */
      .hud {
        position: fixed;
        bottom: 16px;
        left: 50%;
        transform: translateX(-50%);
        display: flex;
        align-items: center;
        gap: 10px;
        padding: 6px 8px 6px 13px;
        border-radius: 999px;
        background: rgba(15, 18, 24, 0.88);
        border: 1px solid rgba(255, 255, 255, 0.13);
        box-shadow:
          0 10px 32px rgba(0, 0, 0, 0.36),
          0 2px 6px rgba(0, 0, 0, 0.22),
          inset 0 1px 0 rgba(255, 255, 255, 0.08);
        -webkit-backdrop-filter: blur(18px) saturate(160%);
        backdrop-filter: blur(18px) saturate(160%);
        color: #f1f3f6;
        font-size: 12px;
        font-weight: 500;
        pointer-events: auto;
        max-width: 88vw;
        overflow: hidden;
        transition: top 220ms cubic-bezier(0.22, 1, 0.36, 1), bottom 220ms cubic-bezier(0.22, 1, 0.36, 1), opacity 180ms ease;
      }
      @media (prefers-reduced-motion: reduce) {
        .frame-border, .hud-dot, .highlight.pulsing, .ripple { animation: none !important; }
        .frame-border, .cursor-wrap, .cursor-svg, .highlight, .highlight-toast, .hud, .hud-stop, .root { transition: none !important; }
      }
      .hud.dock-top {
        bottom: auto;
        top: 16px;
      }
      .hud.dock-left {
        left: 16px;
        right: auto;
        transform: none;
      }
      .hud.dock-right {
        left: auto;
        right: 16px;
        transform: none;
      }
      .hud.passthrough,
      .hud.passthrough * {
        pointer-events: none !important;
      }
      /* M12: Stop is never click-through, not even during the post-action passthrough window */
      .hud.passthrough .hud-stop {
        pointer-events: auto !important;
      }
      /* M9: during an active drag gesture, suppress HUD/Stop pointer events so the drag path cannot self-click Stop */
      .hud.dragging,
      .hud.dragging *,
      .hud.dragging .hud-stop {
        pointer-events: none !important;
      }
      .hud-dot {
        width: 7px;
        height: 7px;
        border-radius: 50%;
        background: var(--agy-accent);
        box-shadow: 0 0 8px var(--agy-accent-glow);
        animation: agyDotPulse 1.8s ease-in-out infinite;
        flex-shrink: 0;
      }
      @keyframes agyDotPulse {
        0%, 100% { opacity: 1; transform: scale(1); }
        50% { opacity: 0.45; transform: scale(0.84); }
      }
      .hud-text {
        color: #f1f3f6;
        font-size: 12px;
        font-weight: 500;
        letter-spacing: -0.005em;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
        max-width: 320px;
      }
      .hud-text::before {
        content: attr(data-words);
      }
      .hud-stop {
        border: 1px solid rgba(255, 255, 255, 0.14);
        border-radius: 999px;
        background: rgba(255, 255, 255, 0.09);
        color: #f1f3f6;
        font-size: 11px;
        font-weight: 600;
        padding: 4px 11px;
        cursor: pointer;
        transition: background 140ms ease, border-color 140ms ease, color 140ms ease;
        flex-shrink: 0;
      }
      .hud-stop::before {
        content: attr(data-words);
      }
      .hud-stop:hover {
        background: #d93025;
        border-color: #d93025;
        color: #ffffff;
      }
    `;

    const root = document.createElement("div");
    root.className = "root";

    const frame = document.createElement("div");
    frame.className = "frame-border";

    const highlight = document.createElement("div");
    highlight.className = "highlight";
    const highlightTag = document.createElement("span");
    highlightTag.className = "highlight-tag";
    highlight.appendChild(highlightTag);

    const highlightToast = document.createElement("div");
    highlightToast.className = "highlight-toast";

    const cursorWrap = document.createElement("div");
    cursorWrap.className = "cursor-wrap";
    const svgNS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("class", "cursor-svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    const path = document.createElementNS(svgNS, "path");
    path.setAttribute("d", "M4 2.5L19.2 11.1L12.5 13L9.3 20L4 2.5Z");
    path.setAttribute("fill", "#111318");
    path.setAttribute("stroke", "#ffffff");
    path.setAttribute("stroke-width", "1.7");
    path.setAttribute("stroke-linejoin", "round");
    svg.appendChild(path);

    const badge = document.createElement("span");
    badge.className = "cursor-badge";
    badge.setAttribute("data-words", "Antigravity");
    cursorWrap.append(svg, badge);

    const hud = document.createElement("div");
    hud.className = "hud";
    const hudDot = document.createElement("span");
    hudDot.className = "hud-dot";
    const hudText = document.createElement("span");
    hudText.className = "hud-text";
    hudText.setAttribute("data-words", "Antigravity active");
    const stopBtn = document.createElement("button");
    stopBtn.type = "button";
    stopBtn.className = "hud-stop";
    stopBtn.setAttribute("data-words", "Stop");
    stopBtn.setAttribute("aria-label", "Stop Antigravity");
    stopBtn.addEventListener("click", (ev) => {
      ev.stopImmediatePropagation();
      ev.preventDefault();
      try {
        chrome.runtime.sendMessage({ type: "inpage_emergency_stop" });
      } catch {}
      root.classList.add("hidden");
    });
    hud.append(hudDot, hudText, stopBtn);

    root.append(frame, highlight, highlightToast, cursorWrap, hud);
    shadow.append(style, root);

    st = {
      host,
      root,
      hud,
      stopBtn,
      topLayer: false,
      expectedStyle: "",
      observer: null,
      tamperCount: 0,
      repairTimes: [],
      gaveUp: false,
      disposed: false,
      highlight,
      highlightTag,
      highlightToast,
      cursorWrap,
      cursorPath: path,
      cursorAnim: null,
      lastGlideMs: 0,
      badge,
      hudText,
      idleTimer: null,
      highlightTimer: null,
      highlightToastTimer: null,
      passthroughTimer: null,
      dragTimer: null,
      hideCount: Math.max(0, Number(globalThis[HIDE_COUNT_KEY]) || 0),
      wasHiddenBeforeShot: false,
      hasPositioned: false,
      lastX: Math.round(window.innerWidth * 0.68),
      lastY: Math.round(window.innerHeight * 0.24),
    };
    const initiallyHidden = st.hideCount > 0;
    if (initiallyHidden) {
      root.classList.add("hidden");
    }
    applyHostStyle(st, initiallyHidden);
    (document.documentElement || document.body).appendChild(host);
    // Upgrade to Chrome Top Layer (popover="manual" + showPopover) when supported;
    // non-Popover environments keep z-index: 2147483647 cleanly.
    if (typeof host.showPopover === "function") {
      try {
        host.setAttribute("popover", "manual");
        host.showPopover();
        st.topLayer = true;
        applyHostStyle(st, initiallyHidden);
      } catch {
        try {
          host.removeAttribute("popover");
        } catch {}
        st.topLayer = false;
      }
    }
    globalThis[STATE_KEY] = st;
    watchHost(st);
    return st;
  }

  if (action === "hide") {
    const st = readState();
    if (st) {
      if (st.idleTimer) clearTimeout(st.idleTimer);
      if (st.highlightTimer) clearTimeout(st.highlightTimer);
      if (st.highlightToastTimer) clearTimeout(st.highlightToastTimer);
      if (st.passthroughTimer) clearTimeout(st.passthroughTimer);
      if (st.dragTimer) clearTimeout(st.dragTimer);
      try {
        st.cursorAnim?.cancel?.();
      } catch {}
      st.disposed = true;
      st.observer?.disconnect();
      if (st.topLayer && typeof st.host?.hidePopover === "function") {
        try {
          st.host.hidePopover();
        } catch {}
      }
      st.host?.remove();
    }
    globalThis[STATE_KEY] = null;
    globalThis[HIDE_COUNT_KEY] = 0;
    return { ok: true, hidden: true };
  }

  if (action === "screenshot_hide") {
    const nextGlobalHide = Math.max(0, Number(globalThis[HIDE_COUNT_KEY]) || 0) + 1;
    globalThis[HIDE_COUNT_KEY] = nextGlobalHide;
    const st = readState();
    if (st) {
      if (!st.hideCount) {
        st.wasHiddenBeforeShot = st.root.classList.contains("hidden");
      }
      st.hideCount = Math.max((st.hideCount || 0) + 1, nextGlobalHide);
      applyHostStyle(st, true);
      st.root.classList.add("hidden");
      // Force synchronous layout flush; NEVER await rAF on background/minimized tabs (Chrome suspends rAF!)
      void st.host.offsetHeight;
      if (document.hidden || document.visibilityState !== "visible") {
        return { ok: true, immediate: true };
      }
      return new Promise((resolve) => {
        let done = false;
        const finish = () => {
          if (done) return;
          done = true;
          clearTimeout(timer);
          resolve({ ok: true });
        };
        const timer = setTimeout(finish, 60);
        requestAnimationFrame(() => requestAnimationFrame(finish));
      });
    }
    return { ok: true };
  }

  if (action === "screenshot_show") {
    const forceReset = Boolean(payload?.forceReset);
    const nextGlobalHide = forceReset ? 0 : Math.max(0, (Number(globalThis[HIDE_COUNT_KEY]) || 0) - 1);
    globalThis[HIDE_COUNT_KEY] = nextGlobalHide;
    const st = readState();
    if (st) {
      st.hideCount = forceReset ? 0 : Math.max(0, (st.hideCount || 1) - 1);
      if (st.hideCount === 0 && nextGlobalHide === 0) {
        applyHostStyle(st, false);
        if (!st.wasHiddenBeforeShot || forceReset) {
          st.root.classList.remove("hidden");
        }
      }
    }
    return { ok: true };
  }

  const st = ensureOverlay();
  const shotHidden = (st.hideCount || 0) > 0 || (Number(globalThis[HIDE_COUNT_KEY]) || 0) > 0;
  if (shotHidden) {
    // Keep host hidden while a screenshot capture is in flight; mark visible for when screenshot_show completes.
    st.wasHiddenBeforeShot = false;
    applyHostStyle(st, true);
    st.root.classList.add("hidden");
  } else {
    applyHostStyle(st, false);
    st.root.classList.remove("hidden");
  }

  // Sync accent CSS variables to the active Chrome Tab Group color
  st.root.style.setProperty("--agy-accent", accentColor);
  st.root.style.setProperty("--agy-accent-soft", hexToRgba(accentColor, 0.16));
  st.root.style.setProperty("--agy-accent-glow", hexToRgba(accentColor, 0.26));

  if (statusText) {
    st.hudText.setAttribute("data-words", statusText);
  }

  // Explicit `highlight` action: pulses a bright target ring around `box` with `label` for 3000ms
  // without moving/parking the agent cursor (or shows a toast if `box` is omitted).
  if (action === "highlight") {
    const durationMs = Math.max(500, Math.min(Number(payload.durationMs) || 3000, 10000));
    const hasBox = Boolean(
      box &&
        typeof box.left === "number" &&
        typeof box.top === "number" &&
        typeof box.width === "number" &&
        typeof box.height === "number"
    );
    if (hasBox) {
      st.highlight.style.left = `${Math.round(box.left)}px`;
      st.highlight.style.top = `${Math.round(box.top)}px`;
      st.highlight.style.width = `${Math.round(box.width)}px`;
      st.highlight.style.height = `${Math.round(box.height)}px`;
      st.highlightTag.setAttribute("data-words", label || "Target");
      st.highlight.classList.add("visible", "pulsing");
      if (st.highlightTimer) clearTimeout(st.highlightTimer);
      st.highlightTimer = setTimeout(() => {
        st.highlight.classList.remove("visible", "pulsing");
      }, durationMs);
    } else if (st.highlightToast) {
      const toastWords = String(label || statusText || "Highlighted target").slice(0, 160);
      st.highlightToast.setAttribute("data-words", toastWords);
      st.highlightToast.classList.add("visible");
      if (st.highlightToastTimer) clearTimeout(st.highlightToastTimer);
      st.highlightToastTimer = setTimeout(() => {
        st.highlightToast.classList.remove("visible");
      }, durationMs);
    }
    if (st.idleTimer) {
      clearTimeout(st.idleTimer);
      st.idleTimer = null;
    }
    return {
      ok: true,
      visible: !shotHidden,
      highlighted: true,
      mode: hasBox ? "box" : "toast",
      durationMs,
      x: st.lastX,
      y: st.lastY,
      accentColor,
      tamper: tamperReport(st),
    };
  }

  // Always show cursor on active tools — default to a visible resting point when no (x, y) passed.
  // Keep tight viewport clamping (2px margin) so clicks near right/bottom viewport edges visualize accurately.
  const vw = Math.max(1, window.innerWidth || 1280);
  const vh = Math.max(1, window.innerHeight || 800);
  const prevX = st.lastX;
  const prevY = st.lastY;
  const hadPrev = st.hasPositioned;
  let targetX = typeof x === "number" ? x : st.hasPositioned ? st.lastX : Math.round(vw * 0.68);
  let targetY = typeof y === "number" ? y : st.hasPositioned ? st.lastY : Math.round(vh * 0.24);
  targetX = Math.max(0, Math.min(targetX, Math.max(0, vw - 2)));
  targetY = Math.max(0, Math.min(targetY, Math.max(0, vh - 2)));
  const dist = hadPrev ? Math.hypot(targetX - prevX, targetY - prevY) : 0;
  const glideMs = Math.round(Math.max(140, Math.min(380, 80 + 70 * Math.log2(dist / 24 + 1))));
  st.lastGlideMs = glideMs;
  st.lastX = targetX;
  st.lastY = targetY;
  st.hasPositioned = true;
  st.cursorWrap.classList.add("visible");
  st.cursorWrap.classList.toggle("flip-left", targetX > vw - 110);
  st.cursorWrap.classList.toggle("flip-top", targetY > vh - 44);
  st.cursorWrap.style.transition = `transform ${glideMs}ms cubic-bezier(0.22, 1, 0.36, 1), opacity 180ms ease`;
  if (hadPrev && dist >= 28 && typeof st.cursorWrap.animate === "function") {
    const reducedMotion =
      typeof window !== "undefined" && typeof window.matchMedia === "function"
        ? Boolean(window.matchMedia("(prefers-reduced-motion: reduce)")?.matches)
        : false;
    if (!reducedMotion) {
      const dx = targetX - prevX;
      const dy = targetY - prevY;
      const bow = Math.min(28, Math.max(6, dist * 0.12));
      let nx = -dy / dist;
      let ny = dx / dist;
      if (ny > 0) {
        nx = -nx;
        ny = -ny;
      }
      const midX = (prevX + targetX) / 2 + nx * bow;
      const midY = (prevY + targetY) / 2 + ny * bow;
      try {
        st.cursorAnim?.cancel?.();
        st.cursorAnim = st.cursorWrap.animate(
          [
            { transform: `translate3d(${Math.round(prevX)}px, ${Math.round(prevY)}px, 0)` },
            { transform: `translate3d(${Math.round(midX)}px, ${Math.round(midY)}px, 0)`, offset: 0.52 },
            { transform: `translate3d(${Math.round(targetX)}px, ${Math.round(targetY)}px, 0)` },
          ],
          { duration: glideMs, easing: "cubic-bezier(0.22, 1, 0.36, 1)", fill: "none" }
        );
      } catch {}
    }
  }
  st.cursorWrap.style.transform = `translate3d(${Math.round(targetX)}px, ${Math.round(targetY)}px, 0)`;

  // Auto-dock HUD away from click/drag targets (both start & end for drags) and pass through pointer events during dispatch
  if (st.hud) {
    const avoidYs = [targetY];
    const avoidXs = [targetX];
    if (avoidStart && typeof avoidStart.y === "number") {
      avoidYs.push(avoidStart.y);
      if (typeof avoidStart.x === "number") avoidXs.push(avoidStart.x);
    }
    const nearBottom = avoidYs.some((py) => py > vh - 116);
    const nearTop = avoidYs.some((py) => py < 116);
    // C7/M10: Snap HUD dock position instantaneously (0ms transition) before click/drag
    // so the HUD/Stop button is never mid-glide under the target point during dispatch.
    const snapDock = action === "click" || action === "drag";
    if (snapDock && st.hud.style) {
      st.hud.style.transition = "none";
    }
    st.hud.classList.toggle("dock-top", nearBottom);
    if (nearBottom && nearTop) {
      // Both bottom and top edges are occupied (e.g. a full-height vertical drag): push HUD into the opposite corner
      const avgX = avoidXs.reduce((acc, v) => acc + v, 0) / avoidXs.length;
      st.hud.classList.toggle("dock-right", avgX < vw / 2);
      st.hud.classList.toggle("dock-left", avgX >= vw / 2);
    } else {
      st.hud.classList.remove("dock-left", "dock-right");
    }
    if (snapDock && st.hud.style) {
      void st.hud.offsetHeight;
      st.hud.style.transition = "";
    }

    const isDraggingNow = action === "drag" || Boolean(dragging);
    if (isDraggingNow) {
      st.hud.classList.add("dragging");
      if (st.dragTimer) clearTimeout(st.dragTimer);
      const holdMs = Math.max(800, Math.min(Number(dragMs) || 1500, 4000));
      st.dragTimer = setTimeout(() => {
        st.hud?.classList.remove("dragging");
      }, holdMs);
    } else {
      if (st.dragTimer) {
        clearTimeout(st.dragTimer);
        st.dragTimer = null;
      }
      st.hud.classList.remove("dragging");
    }

    if (
      action === "click" ||
      action === "drag" ||
      action === "hover" ||
      action === "type" ||
      action === "scroll"
    ) {
      st.hud.classList.add("passthrough");
      if (st.passthroughTimer) clearTimeout(st.passthroughTimer);
      st.passthroughTimer = setTimeout(() => {
        st.hud?.classList.remove("passthrough");
      }, 650);
    }
  }

  if (action === "click") {
    st.cursorWrap.classList.add("pressing");
    setTimeout(() => st.cursorWrap.classList.remove("pressing"), 140);
    const ripple = document.createElement("div");
    ripple.className = "ripple";
    ripple.style.left = `${Math.round(targetX)}px`;
    ripple.style.top = `${Math.round(targetY)}px`;
    st.root.appendChild(ripple);
    setTimeout(() => ripple.remove(), 440);
  }

  if (box && typeof box.left === "number" && typeof box.width === "number") {
    st.highlight.classList.remove("pulsing");
    st.highlight.style.left = `${Math.round(box.left)}px`;
    st.highlight.style.top = `${Math.round(box.top)}px`;
    st.highlight.style.width = `${Math.round(box.width)}px`;
    st.highlight.style.height = `${Math.round(box.height)}px`;
    st.highlightTag.setAttribute("data-words", label || action);
    st.highlight.classList.add("visible");
    if (st.highlightTimer) clearTimeout(st.highlightTimer);
    st.highlightTimer = setTimeout(() => {
      st.highlight.classList.remove("visible");
    }, 950);
  }

  // Keep the overlay & Stop button accessible while active until an explicit `hide` call.
  if (st.idleTimer) {
    clearTimeout(st.idleTimer);
    st.idleTimer = null;
  }

  return { ok: true, visible: !shotHidden, x: st.lastX, y: st.lastY, accentColor, tamper: tamperReport(st) };
}
