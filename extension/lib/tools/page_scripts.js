/**
 * Self-contained in-page functions serialized via chrome.scripting.executeScript.
 *
 * INVARIANT: Zero module imports and zero external free-variable references.
 * Every exported function must execute standalone inside a target tab world.
 */

/**
 * Self-contained ISOLATED-world smooth momentum DOM scroll (debugger-free).
 *
 * Uses asynchronous `requestAnimationFrame` ease-out-cubic deceleration over
 * 16–28 frames (300–620 ms by default, or profile-tuned via `options`) so
 * scrolling on virtualized SPAs like x.com feels like a smooth macOS trackpad
 * flick instead of a jarring 1-frame teleport.
 *
 * Falls back cleanly to a single instant `scrollBy` when `options.instant === true`,
 * the page is hidden, or `requestAnimationFrame` is unavailable (e.g. Node tests).
 */
export function fallbackDomScrollInPage(x, y, deltaX, deltaY, options = {}) {
  // The extension's own overlay hosts are recognised by isolated-world reference only,
  // never by id/attribute (a page can copy those to make its covers invisible to checks).
  const agyOwnHostSet = globalThis[Symbol.for("agy.own_hosts.v1")];
  const agyIsOwnHost = (n) => Boolean(n && agyOwnHostSet instanceof WeakSet && agyOwnHostSet.has(n));
  const opts = options && typeof options === "object" ? options : {};
  const rawDx = Number(deltaX || 0);
  const rawDy = Number(deltaY || 0);
  const preferVertical = Math.abs(rawDy) >= Math.abs(rawDx);

  function frameContentOffset(frameEl) {
    const fr = frameEl.getBoundingClientRect();
    const fWin = frameEl.ownerDocument?.defaultView || window;
    let bl = Number(frameEl.clientLeft) || 0;
    let bt = Number(frameEl.clientTop) || 0;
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

  let doc = document;
  let cx = x;
  let cy = y;
  let el = doc.elementFromPoint ? doc.elementFromPoint(cx, cy) : null;
  if (el && agyIsOwnHost(el)) {
    const list = doc.elementsFromPoint ? doc.elementsFromPoint(cx, cy) : [];
    el = list.find((n) => !agyIsOwnHost(n)) || null;
  }
  for (let depth = 0; depth < 10 && el; depth += 1) {
    let sr = null;
    try {
      sr = (typeof chrome !== "undefined" && chrome.dom?.openOrClosedShadowRoot?.(el)) || el.shadowRoot || null;
    } catch {
      sr = el.shadowRoot || null;
    }
    if (sr && typeof sr.elementFromPoint === "function") {
      const inner = sr.elementFromPoint(cx, cy);
      if (inner && inner !== el) {
        el = inner;
        continue;
      }
    }
    if (el.tagName === "IFRAME") {
      try {
        if (el.contentDocument) {
          const [fx, fy] = frameContentOffset(el);
          cx -= fx;
          cy -= fy;
          doc = el.contentDocument;
          el = doc.elementFromPoint(cx, cy);
          continue;
        }
      } catch {
        break;
      }
    }
    break;
  }

  let scrollTarget = null;
  let targetKind = doc === document ? "window" : "iframe_window";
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
    el = el.parentElement || el.getRootNode?.()?.host || null;
  }
  if (!scrollTarget) {
    scrollTarget = doc.defaultView || window;
  }

  // Subtle natural distance micro-variance (±6% when humanMotion is active)
  const isPositionJump = Math.abs(rawDx) >= 50000 || Math.abs(rawDy) >= 50000;
  let targetX = Math.round(rawDx);
  let targetY = Math.round(rawDy);
  if (opts.humanMotion === true && !opts.exact && !isPositionJump) {
    const vr = Math.min(0.12, Math.max(0, Number.isFinite(Number(opts.varianceRatio)) ? Number(opts.varianceRatio) : 0.06));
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
  const durationMs = Math.round(minDur + (maxDur - minDur) * Math.min(1, Math.max(0, distNorm * 0.72 + Math.random() * 0.28)));
  const targetFrames = Math.max(16, Math.min(28, Math.round(Number(opts.targetFrames) || durationMs / 20)));
  const nowFn = () =>
    typeof performance !== "undefined" && typeof performance.now === "function" ? performance.now() : Date.now();

  const caf = typeof cancelAnimationFrame === "function" ? cancelAnimationFrame : null;
  let startTs = null;
  let frameCount = 0;
  let prevT = 0;
  let appliedX = 0;
  let appliedY = 0;

  return new Promise((resolve) => {
    let settled = false;
    let rafId = null;
    let deadlineTimer = null;

    const cleanup = () => {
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

    const finish = (elapsedMs, interrupted = false) => {
      if (settled) return;
      settled = true;
      cleanup();
      const remX = targetX - appliedX;
      const remY = targetY - appliedY;
      if (remX !== 0 || remY !== 0) {
        scrollTarget.scrollBy({ left: remX, top: remY, behavior: "instant" });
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

    const onVisibilityChange = () => {
      if (typeof document !== "undefined" && document.visibilityState === "hidden") {
        const elapsed = startTs !== null ? nowFn() - startTs : 0;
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
        const elapsed = startTs !== null ? nowFn() - startTs : durationMs + 250;
        finish(elapsed, true);
      }, durationMs + 250);
    }

    const tick = (rafTs) => {
      if (settled) return;
      rafId = null;
      const now = typeof rafTs === "number" && Number.isFinite(rafTs) ? rafTs : nowFn();
      if (startTs === null) startTs = now;
      frameCount += 1;
      const elapsed = Math.max(0, now - startTs);
      const timeProgress = durationMs > 0 ? elapsed / durationMs : 1;
      const frameProgress = frameCount / targetFrames;
      const rawT = elapsed > 0 ? Math.max(prevT, timeProgress) : Math.max(prevT, frameProgress);
      const t = Math.min(1, rawT);
      prevT = t;
      // Ease-out cubic deceleration (macOS trackpad momentum feel)
      const eased = 1 - Math.pow(1 - t, 3);
      const nextX = t >= 1 ? targetX : Math.round(targetX * eased);
      const nextY = t >= 1 ? targetY : Math.round(targetY * eased);
      const stepDx = nextX - appliedX;
      const stepDy = nextY - appliedY;
      if (stepDx !== 0 || stepDy !== 0) {
        scrollTarget.scrollBy({ left: stepDx, top: stepDy, behavior: "instant" });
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

/**
 * Self-contained in-page probe (serialized by chrome.scripting): which kind of field will
 * receive the next key presses? Walks focus through shadow roots and same-origin iframes.
 * Textareas and contenteditable editors take line breaks as text; anything else
 * (single-line inputs, buttons, the page body, cross-origin frames) treats Enter as a submit.
 */
export function describeTypingTargetInPage() {
  let el = document.activeElement;
  for (let depth = 0; depth < 10 && el; depth += 1) {
    let sr = null;
    try {
      sr = (typeof chrome !== "undefined" && chrome.dom?.openOrClosedShadowRoot?.(el)) || el.shadowRoot || null;
    } catch {
      sr = el.shadowRoot || null;
    }
    if (sr && sr.activeElement) {
      el = sr.activeElement;
      continue;
    }
    if (el.tagName === "IFRAME") {
      try {
        if (el.contentDocument && el.contentDocument.activeElement) {
          el = el.contentDocument.activeElement;
          continue;
        }
      } catch {
        break;
      }
    }
    break;
  }
  if (!el || el.nodeType !== 1) return { kind: "none" };
  if (el.tagName === "TEXTAREA") return { kind: "textarea" };
  if (el.isContentEditable) return { kind: "contenteditable" };
  if (el.tagName === "INPUT") {
    return { kind: "input", inputType: String(el.getAttribute("type") || "text").toLowerCase() };
  }
  return { kind: "other", tagName: el.tagName };
}

/**
 * N4: self-contained in-page wait (serialized by chrome.scripting) until a ref's element stops moving on screen:
 * smooth scrolling (keyboard, wheel, scroll-behavior, scrollTo), layout shifts and slides all move its centre.
 * Bounded by options.maxMs. A hidden page paints no animation frames, so it answers at once.
 */
export function waitForRefSettledInPage(refId, options = {}) {
  const maxMs = Math.max(0, Math.min(Number(options.maxMs ?? 1000), 5000));
  const agyV2Map = globalThis[Symbol.for("agy.ref_map.v2")];
  const agyLegacyMap = globalThis.__agyRefMap;
  const rawEntry =
    (agyV2Map && typeof agyV2Map.get === "function" ? agyV2Map.get(refId) : null) ||
    (agyLegacyMap && typeof agyLegacyMap.get === "function" ? agyLegacyMap.get(refId) : null);
  const entry =
    rawEntry?.pathname &&
    typeof rawEntry.pathname === "string" &&
    typeof location?.pathname === "string" &&
    rawEntry.pathname !== location.pathname
      ? null
      : rawEntry;
  const el = entry?.weakRef?.deref?.();
  if (!el || !el.isConnected) return { ok: false, found: false };
  const frames = [];
  for (const w of entry.frameChain || []) {
    const f = w?.deref?.();
    if (!f || !f.isConnected) return { ok: false, found: false };
    frames.push(f);
  }
  const center = () => {
    let ox = 0;
    let oy = 0;
    for (const f of frames) {
      const fr = f.getBoundingClientRect();
      const st = (f.ownerDocument?.defaultView || window).getComputedStyle(f);
      ox += fr.left + (parseFloat(st.borderLeftWidth) || 0) + (parseFloat(st.paddingLeft) || 0);
      oy += fr.top + (parseFloat(st.borderTopWidth) || 0) + (parseFloat(st.paddingTop) || 0);
    }
    const r = el.getBoundingClientRect();
    return [r.left + ox + r.width / 2, r.top + oy + r.height / 2];
  };
  if (document.visibilityState !== "visible") return { ok: true, settled: true, waitedMs: 0, hidden: true };
  const start = performance.now();
  let last = center();
  let still = 0;
  let moved = 0;
  return new Promise((resolve) => {
    const tick = () => {
      if (!el.isConnected) return resolve({ ok: false, found: false });
      const cur = center();
      const step = Math.hypot(cur[0] - last[0], cur[1] - last[1]);
      last = cur;
      moved += step;
      still = step <= 0.5 ? still + 1 : 0;
      const waitedMs = Math.round(performance.now() - start);
      if (still >= 2) return resolve({ ok: true, settled: true, waitedMs, moved: Math.round(moved) });
      if (waitedMs >= maxMs) return resolve({ ok: true, settled: false, waitedMs, moved: Math.round(moved) });
      setTimeout(tick, 16);
    };
    setTimeout(tick, 16);
  });
}

/**
 * N4: self-contained in-page guard for the click that is about to be dispatched at top-viewport point (x, y).
 * 1. The point must still be inside the element and the element must be standing still (its centre moves at most
 *    1.5px in one frame); otherwise { ok:false, moving:true } and nothing is armed (the caller retries).
 * 2. Armed (unless options.checkOnly): one-shot capture listeners record where the press and the click really
 *    land and report it to the service worker with the caller's random token (chrome.runtime.sendMessage), so
 *    the answer survives a navigation the click starts. A press or click that lands on anything other than the
 *    element (its children, its <label> forwarding, an ancestor right under the element's own box, or the
 *    ancestor that gets the click after the element acted on the press and removed itself) is
 *    stopped and its default action prevented, so a click that missed never acts on another control. The
 *    extension's own on-page controls are never blocked.
 */
export function armClickReceiptInPage(refId, x, y, token, options = {}) {
  const checkOnly = Boolean(options.checkOnly);
  const finalType = ["click", "auxclick", "contextmenu"].includes(options.finalType) ? options.finalType : "click";
  const finalsWanted = Math.max(1, Math.min(Number(options.clickCount) || 1, 3));
  const disarmTimeoutMs = Math.min(20000, Math.max(3000, Number(options.timeoutMs) || 3000));
  const agyV2Map = globalThis[Symbol.for("agy.ref_map.v2")];
  const agyLegacyMap = globalThis.__agyRefMap;
  const rawEntry =
    (agyV2Map && typeof agyV2Map.get === "function" ? agyV2Map.get(refId) : null) ||
    (agyLegacyMap && typeof agyLegacyMap.get === "function" ? agyLegacyMap.get(refId) : null);
  const entry =
    rawEntry?.pathname &&
    typeof rawEntry.pathname === "string" &&
    typeof location?.pathname === "string" &&
    rawEntry.pathname !== location.pathname
      ? null
      : rawEntry;
  const el = entry?.weakRef?.deref?.();
  if (!el || !el.isConnected) return { ok: false, error: `${refId} is no longer on the page. Re-run browser_read_page.` };
  const frames = [];
  for (const w of entry.frameChain || []) {
    const f = w?.deref?.();
    if (!f || !f.isConnected) return { ok: false, error: `The frame holding ${refId} is gone. Re-run browser_read_page.` };
    frames.push(f);
  }
  const box = () => {
    let ox = 0;
    let oy = 0;
    for (const f of frames) {
      const fr = f.getBoundingClientRect();
      const st = (f.ownerDocument?.defaultView || window).getComputedStyle(f);
      ox += fr.left + (parseFloat(st.borderLeftWidth) || 0) + (parseFloat(st.paddingLeft) || 0);
      oy += fr.top + (parseFloat(st.borderTopWidth) || 0) + (parseFloat(st.paddingTop) || 0);
    }
    const r = el.getBoundingClientRect();
    return { left: r.left + ox, top: r.top + oy, width: r.width, height: r.height };
  };
  const inside = (b) =>
    b.width > 0 && b.height > 0 && x >= b.left + 0.5 && x <= b.left + b.width - 0.5 && y >= b.top + 0.5 && y <= b.top + b.height - 0.5;
  const b0 = box();
  const install = () => {
    const KEY = Symbol.for("agy.click_receipt.v1");
    try {
      globalThis[KEY]?.disarm?.();
    } catch {}
    const own = globalThis[Symbol.for("agy.own_hosts.v1")];
    const isOwn = (n) => Boolean(n && own instanceof WeakSet && own.has(n));
    const elWin = el.ownerDocument?.defaultView || window;
    const wins = elWin === window ? [window] : [elWin, window];
    // Events from other documents (a cross-origin frame element) are not visible here: only a stray is evidence
    const opaque = ["IFRAME", "FRAME", "OBJECT", "EMBED"].includes(el.tagName);
    const label = (n) =>
      n && n.nodeType === 1
        ? `${String(n.tagName).toLowerCase()}${n.id ? `#${String(n.id).slice(0, 40)}` : ""}`
        : "nothing";
    const onHostChain = (n) => {
      for (let s = el, d = 0; s && d < 12; d += 1) {
        const rn = s.getRootNode?.();
        if (!rn || !rn.host) return false;
        if (rn.host === n) return true;
        s = rn.host;
      }
      return false;
    };
    const flatContains = (anc, node) => {
      for (let n = node, d = 0; n && d < 400; d += 1) {
        if (n === anc) return true;
        n = n.parentNode && n.parentNode.nodeType === 11 ? n.parentNode.host : n.parentNode;
      }
      return false;
    };
    const send = (phase, verdict) => {
      try {
        const p = chrome.runtime.sendMessage({
          type: "agy_click_receipt",
          token,
          phase,
          reached: Boolean(verdict.reached),
          ambiguous: Boolean(verdict.ambiguous),
          stray: verdict.stray || null,
          blocked: Boolean(verdict.blocked),
        });
        if (p && typeof p.catch === "function") p.catch(() => {});
      } catch {}
    };
    // A <label> of el forwards its click to el (same rule as the pre-click hit test), and clicking
    // a <label for="id"> (or its child) forwards a trusted click synchronously to label.control (H5).
    const labels = new Set([...(el.labels || []), el.closest?.("label")].filter(Boolean));
    const resolveLabelControl = (lbl) => {
      if (!lbl) return null;
      if (lbl.control) return lbl.control;
      const forId = lbl.getAttribute?.("for");
      if (!forId) return null;
      try {
        const rn = lbl.getRootNode?.();
        return (
          (typeof rn?.getElementById === "function" ? rn.getElementById(forId) : null) ||
          (lbl.ownerDocument || document).getElementById?.(forId) ||
          null
        );
      } catch {
        return null;
      }
    };
    const ownLabel = el.tagName === "LABEL" ? el : el.closest?.("label") || null;
    const labelControl = resolveLabelControl(ownLabel);
    const classify = (ev, win) => {
      const path = typeof ev.composedPath === "function" ? ev.composedPath() : [];
      if (path.includes(el)) return { reached: true };
      if (path.some(isOwn)) return { own: true, stray: "the extension's own on-page controls" };
      if (labels.size && path.some((n) => labels.has(n))) return { reached: true, viaLabel: true };
      if (labelControl && (path.includes(labelControl) || ev.target === labelControl)) {
        return { reached: true, viaLabelControl: true };
      }
      // Inside a closed shadow root that holds el: only el's own listener can tell (see onEl)
      if (path.some((n) => n && n.nodeType === 1 && onHostChain(n))) return { ambiguous: true };
      // el acted on the press and removed itself: the click then goes to an ancestor, as it would for a person
      if (!PRESS.has(ev.type) && st.elPress && !el.isConnected) return { reached: true, removedAfterPress: true };
      const t = path[0] || ev.target;
      if (win === elWin && t && t.nodeType === 1 && flatContains(t, el)) {
        const r = el.getBoundingClientRect();
        if (ev.clientX >= r.left && ev.clientX <= r.right && ev.clientY >= r.top && ev.clientY <= r.bottom) {
          return { reached: true }; // e.g. el has pointer-events:none and its parent takes the click
        }
      }
      return { stray: label(t) };
    };
    const st = { pressSent: false, finals: 0, ups: 0, elPress: false, elFinal: false, listeners: [], timer: null };
    const PRESS = new Set(["pointerdown", "mousedown"]);
    const TYPES = ["pointerdown", "mousedown", "pointerup", "mouseup", "click", "auxclick", "dblclick", "contextmenu"];
    const disarm = () => {
      for (const [target, type, fn] of st.listeners) {
        try {
          target.removeEventListener(type, fn, true);
        } catch {}
      }
      st.listeners = [];
      if (st.timer) clearTimeout(st.timer);
      if (globalThis[KEY] === st) globalThis[KEY] = null;
    };
    st.disarm = disarm;
    const onWin = (win) => (ev) => {
      if (!ev.isTrusted) return;
      const verdict = classify(ev, win);
      if (!verdict.reached && !verdict.ambiguous && !verdict.own) {
        ev.preventDefault();
        ev.stopImmediatePropagation();
        verdict.blocked = true;
      }
      if (PRESS.has(ev.type) && !st.pressSent) {
        st.pressSent = true;
        send("press", verdict);
      } else if (ev.type === finalType) {
        st.finals += 1;
        if (st.finals === 1) send("final", verdict);
        if (st.finals >= finalsWanted) setTimeout(disarm, 0);
      }
      // The click event follows its mouseup in the same task: once the last release is through, stand down even
      // when the page fired no click (so a person's next click is never held up)
      if (ev.type === "mouseup" && ++st.ups >= finalsWanted) setTimeout(disarm, 50);
    };
    const onEl = (ev) => {
      if (!ev.isTrusted) return;
      if (PRESS.has(ev.type) && !st.elPress) {
        st.elPress = true;
        send("press", { reached: true });
      } else if (ev.type === finalType && !st.elFinal) {
        st.elFinal = true;
        send("final", { reached: true });
      }
    };
    for (const win of wins) {
      const fn = onWin(win);
      for (const type of TYPES) {
        win.addEventListener(type, fn, true);
        st.listeners.push([win, type, fn]);
      }
    }
    for (const type of [...PRESS, finalType]) {
      el.addEventListener(type, onEl, true);
      st.listeners.push([el, type, onEl]);
    }
    st.timer = setTimeout(disarm, disarmTimeoutMs);
    globalThis[KEY] = st;
    return { ok: true, armed: true, opaque };
  };
  const decide = (b1) => {
    const speed = Math.hypot(b1.left + b1.width / 2 - (b0.left + b0.width / 2), b1.top + b1.height / 2 - (b0.top + b0.height / 2));
    if (!inside(b1) || speed > 1.5) {
      return { ok: false, moving: true, inside: inside(b1), speed: Math.round(speed * 10) / 10 };
    }
    return checkOnly ? { ok: true, moving: false } : install();
  };
  if (document.visibilityState !== "visible") return decide(b0);
  return new Promise((resolve) => {
    setTimeout(() => {
      if (!el.isConnected) {
        resolve({ ok: false, error: `${refId} was removed from the page. Re-run browser_read_page.` });
        return;
      }
      resolve(decide(box()));
    }, 16);
  });
}

/**
 * N8: self-contained in-page tracker of the field that receives typed text. "mark" remembers the focused field
 * (through shadow roots and same-origin frames) under a random token; "check" answers whether that same field
 * still exists, in the same document, and still has focus. A new document has no mark, so it answers
 * page_changed: text meant for the old page is never typed into the next one.
 */
export function trackTypingTargetInPage(action, token) {
  const KEY = Symbol.for("agy.typing_target.v1");
  const deepFocus = () => {
    let el = document.activeElement;
    let inFrame = false;
    for (let depth = 0; depth < 10 && el; depth += 1) {
      let sr = null;
      try {
        sr = (typeof chrome !== "undefined" && chrome.dom?.openOrClosedShadowRoot?.(el)) || el.shadowRoot || null;
      } catch {
        sr = el.shadowRoot || null;
      }
      if (sr && sr.activeElement) {
        el = sr.activeElement;
        continue;
      }
      if (el.tagName === "IFRAME" || el.tagName === "FRAME") {
        inFrame = true;
        try {
          if (el.contentDocument && el.contentDocument.activeElement) {
            el = el.contentDocument.activeElement;
            continue;
          }
        } catch {}
        break;
      }
      break;
    }
    return { el: el || null, inFrame };
  };
  if (action === "mark") {
    const { el, inFrame } = deepFocus();
    globalThis[KEY] = { token, el };
    return { ok: true, inFrame, tag: el?.tagName || "" };
  }
  const mark = globalThis[KEY];
  if (!mark || mark.token !== token) return { ok: false, reason: "page_changed" };
  if (!mark.el || !mark.el.isConnected) return { ok: false, reason: "field_gone" };
  if (deepFocus().el !== mark.el) return { ok: false, reason: "focus_moved" };
  return { ok: true };
}

/**
 * Tiny read-only MAIN-world probe for YouTube watch pages: reads live caption tracks directly
 * from `movie_player.getPlayerResponse().captions` (accurate after SPA video navigation, never
 * stale `<script>` tags). Strictly restricted to YouTube hosts.
 */
export function readYoutubePlayerCaptionsMainWorld() {
  try {
    const h = String(location?.hostname || "").toLowerCase();
    if (h !== "youtube.com" && h !== "www.youtube.com" && h !== "m.youtube.com") return null;
    const player = document.getElementById?.("movie_player");
    const resp =
      (typeof player?.getPlayerResponse === "function" ? player.getPlayerResponse() : null) ||
      (typeof window?.ytInitialPlayerResponse === "object" ? window.ytInitialPlayerResponse : null);
    const tracks = resp?.captions?.playerCaptionsTracklistRenderer?.captionTracks;
    if (!Array.isArray(tracks) || tracks.length === 0) return null;
    return {
      videoId: String(resp?.videoDetails?.videoId || ""),
      tracks: tracks
        .slice(0, 20)
        .map((t) => ({
          languageCode: String(t?.languageCode || ""),
          kind: String(t?.kind || ""),
          baseUrl: String(t?.baseUrl || ""),
        }))
        .filter((t) => t.baseUrl),
    };
  } catch {
    return null;
  }
}

/**
 * Self-contained ISOLATED page script for `browser_find_text`.
 * Searches visible non-secret page text (including Shadow DOM / <slot>) via substring or bounded regex,
 * annotates matching `__agyRefMap` handles, and optionally smooth-scrolls to the Nth (1-based) match.
 */
export function findTextInPage(options = {}) {
  const query = String(options?.query ?? "");
  const useRegex = Boolean(options?.regex);
  const caseSensitive = Boolean(options?.caseSensitive);
  const maxMatches = Math.max(1, Math.min(Number(options?.maxMatches) || 25, 100));
  const scrollToMatch =
    options?.scrollToMatch != null && Number.isFinite(Number(options.scrollToMatch))
      ? Math.floor(Number(options.scrollToMatch))
      : null;

  if (!query) {
    return { ok: false, error: "query is required for browser_find_text" };
  }

  let regexObj = null;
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
      const rawMsg = typeof err?.message === "string" ? err.message : String(err);
      const cleaned = rawMsg.replace(/^(?:SyntaxError:\s*)?Invalid regular expression:\s*/i, "");
      return { ok: false, error: `Invalid regular expression: ${cleaned}` };
    }
  }

  const ownHosts = globalThis[Symbol.for("agy.own_hosts.v1")];
  const isOwnHost = (n) => Boolean(n && ownHosts instanceof WeakSet && ownHosts.has(n));
  const secretSeen = globalThis[Symbol.for("agy.secret_fields.v1")];
  const SECRET_AC = new Set([
    "current-password",
    "new-password",
    "password",
    "one-time-code",
    "cc-number",
    "cc-csc",
    "cc-exp",
    "cc-exp-month",
    "cc-exp-year",
    "cc-name",
    "cc-type",
  ]);
  const SECRET_JOINED = [
    "password", "passwd", "passcode", "passphrase", "pwd", "cardnumber", "cardnum", "cardno", "creditcard",
    "debitcard", "ccnumber", "ccnum", "cvv", "cvc", "securitycode", "cardcode", "cardverification",
    "onetimecode", "onetimepassword", "otpcode", "verificationcode", "2fa", "apikey", "secretkey",
    "clientsecret", "privatekey", "accesstoken", "authtoken", "routingnumber", "iban",
  ];
  const CARD_EXPIRY_RE = new RegExp(
    "(?:^| )(?:" +
      [
        "(?:cc|card) ?exp(?:iry|iration|ires)?(?: ?(?:date|month|year|mm|yy)){0,2}",
        "exp ?(?:date|month|year|mm|yy)",
        "expiry(?: ?(?:date|month|year))?",
        "expiration ?(?:month|year)",
        "valid ?thru",
        "verification ?value",
      ].join("|") +
      ")(?: |$)"
  );
  const SECRET_WORDS = new Set([
    "pin", "otp", "totp", "hotp", "mfa", "ssn", "csc", "secret", "token", "routing", "cvn", "cvd",
  ]);

  function isSecretEl(el) {
    if (!el || el.nodeType !== 1) return false;
    if (secretSeen instanceof WeakSet && secretSeen.has(el)) return true;
    const tag = String(el.tagName || "").toUpperCase();
    const attrType = String(el.getAttribute?.("type") || "").toLowerCase();
    if (tag === "INPUT" && (attrType === "password" || String(el.type || "").toLowerCase() === "password")) {
      return true;
    }
    try {
      const st = (el.ownerDocument?.defaultView || window).getComputedStyle?.(el);
      const masked = String(st?.webkitTextSecurity || st?.getPropertyValue?.("-webkit-text-security") || "").toLowerCase();
      if (masked && masked !== "none") return true;
    } catch {}
    const ac = String(el.getAttribute?.("autocomplete") || "")
      .toLowerCase()
      .split(/\s+/)
      .filter(Boolean);
    if (ac.some((t) => SECRET_AC.has(t))) return true;
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || el.isContentEditable) {
      const hints = [el.getAttribute?.("name"), el.id, el.getAttribute?.("aria-label"), el.getAttribute?.("placeholder")];
      try {
        for (const lbl of Array.from(el.labels || []).slice(0, 4)) hints.push(lbl.textContent);
        const doc = el.ownerDocument || document;
        const root = el.getRootNode?.() || doc;
        for (const id of String(el.getAttribute?.("aria-labelledby") || "").split(/\s+/).filter(Boolean).slice(0, 4)) {
          const ref = (typeof root.getElementById === "function" ? root.getElementById(id) : null) || doc.getElementById?.(id);
          if (ref) hints.push(ref.textContent);
        }
      } catch {}
      const words = hints
        .map((h) => String(h || "").slice(0, 200))
        .join(" ")
        .replace(/([a-z])([A-Z])/g, "$1 $2")
        .toLowerCase()
        .split(/[^a-z0-9]+/)
        .filter(Boolean);
      const joined = words.join("");
      if (SECRET_JOINED.some((w) => joined.includes(w))) return true;
      if (CARD_EXPIRY_RE.test(words.join(" "))) return true;
      if (
        !words.includes("dd") &&
        words.some((w, i) => /^mm(yy|aa|jj)$/.test(w) || (w === "mm" && /^(yy|aa|jj)$/.test(words[i + 1] || "")))
      ) {
        return true;
      }
      if (words.some((w) => SECRET_WORDS.has(w) || /^otp|otp$/.test(w))) return true;
    }
    return false;
  }

  function getShadowRoot(el) {
    if (!el || el.nodeType !== 1) return null;
    try {
      return (typeof chrome !== "undefined" && chrome.dom?.openOrClosedShadowRoot?.(el)) || el.shadowRoot || null;
    } catch {
      return el.shadowRoot || null;
    }
  }

  function isElHidden(el) {
    if (!el || el.nodeType !== 1) return false;
    if (el.hidden || el.closest?.("[inert]")) return true;
    const tag = String(el.tagName || "").toUpperCase();
    if (tag === "SLOT") {
      try {
        const st = (el.ownerDocument?.defaultView || window).getComputedStyle?.(el);
        return st?.display === "none" || st?.visibility === "hidden";
      } catch {
        return false;
      }
    }
    try {
      const st = (el.ownerDocument?.defaultView || window).getComputedStyle?.(el);
      if (!st) return false;
      if (st.display === "none" || st.visibility === "hidden" || st.visibility === "collapse") return true;
      if (st.display === "contents") return false;
      const op = parseFloat(st.opacity || "1");
      if (Number.isFinite(op) && op < 0.05) return true;
      const r = el.getBoundingClientRect?.();
      if (r && r.width <= 0 && r.height <= 0) return true;
    } catch {}
    return false;
  }

  const elToRef = new WeakMap();
  const curPathname = typeof location?.pathname === "string" ? location.pathname : null;
  const registerRefMap = (m) => {
    if (!(m instanceof Map)) return;
    for (const [refId, entry] of m.entries()) {
      if (entry?.pathname && typeof entry.pathname === "string" && curPathname !== null && entry.pathname !== curPathname) {
        continue;
      }
      const targetEl = entry?.weakRef?.deref?.();
      if (targetEl && targetEl.isConnected && !elToRef.has(targetEl)) {
        elToRef.set(targetEl, refId);
      }
    }
  };
  registerRefMap(globalThis[Symbol.for("agy.ref_map.v2")]);
  registerRefMap(globalThis.__agyRefMap);

  function findNearestRefId(el) {
    let cur = el;
    for (let d = 0; cur && d < 6; d += 1) {
      const hit = elToRef.get(cur);
      if (hit) return hit;
      cur = cur.parentElement || (cur.parentNode?.nodeType === 11 ? cur.parentNode.host : null);
    }
    return null;
  }

  const SKIP_TAGS = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE", "SVG"]);
  const visited = new WeakSet();
  const matches = [];
  let totalMatches = 0;
  let scrollTargetEl = null;
  let scannedNodes = 0;
  let scannedChars = 0;
  const MAX_NODES = 8000;
  const MAX_SCAN_CHARS = 250_000;
  const nowMs = () => (typeof performance !== "undefined" && typeof performance.now === "function" ? performance.now() : Date.now());
  const deadline = nowMs() + 250;
  const needle = caseSensitive ? query : query.toLowerCase();

  function buildSnippet(text, startIdx, matchLen) {
    const pre = Math.max(0, startIdx - 55);
    const post = Math.min(text.length, startIdx + matchLen + 55);
    let raw = text.slice(pre, post).replace(/\s+/g, " ").trim();
    if (pre > 0) raw = `...${raw}`;
    if (post < text.length) raw = `${raw}...`;
    return raw.slice(0, 220);
  }

  function scanTextNode(textNode, parentEl) {
    const raw = String(textNode.textContent || "");
    if (!raw || !raw.trim()) return;
    scannedChars += raw.length;
    if (useRegex && regexObj) {
      regexObj.lastIndex = 0;
      let perNode = 0;
      let m;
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

  function walk(node, parentEl) {
    if (!node || visited.has(node) || scannedNodes >= MAX_NODES || scannedChars >= MAX_SCAN_CHARS || nowMs() > deadline) {
      return;
    }
    visited.add(node);
    scannedNodes += 1;
    if (node.nodeType === 3) {
      scanTextNode(node, parentEl);
      return;
    }
    if (node.nodeType !== 1) return;
    const tagUp = String(node.tagName || "").toUpperCase();
    if (SKIP_TAGS.has(tagUp) || node.namespaceURI === "http://www.w3.org/2000/svg") return;
    if (isOwnHost(node) || isSecretEl(node) || isElHidden(node)) return;
    if (tagUp === "SLOT" && typeof node.assignedNodes === "function") {
      let assigned = [];
      try {
        assigned = node.assignedNodes({ flatten: true }) || [];
      } catch {}
      if (assigned.length > 0) {
        for (const an of assigned) walk(an, parentEl || node);
        return;
      }
    }
    const sr = getShadowRoot(node);
    if (sr && sr.childNodes) {
      for (const ch of sr.childNodes) walk(ch, node);
    }
    if (node.childNodes) {
      for (const ch of node.childNodes) walk(ch, node);
    }
  }

  const root = document.body || document.documentElement;
  if (root) walk(root, root);

  let scrolledTo = null;
  if (scrollToMatch != null && scrollTargetEl && typeof scrollTargetEl.scrollIntoView === "function") {
    try {
      scrollTargetEl.scrollIntoView({ behavior: "smooth", block: "center", inline: "nearest" });
      scrolledTo = scrollToMatch;
    } catch {
      try {
        scrollTargetEl.scrollIntoView(true);
        scrolledTo = scrollToMatch;
      } catch {}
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

/**
 * Self-contained async ISOLATED page script for `browser_extract_structured`.
 * Supports tables (JSON/CSV/Markdown), links, headings, metadata (OG/JSON-LD), PDF hints,
 * native Google Workspace export with DOM fallback, and YouTube transcripts via safe JSON parsing.
 */
export async function extractStructuredInPage(options = {}) {
  const kind = String(options?.kind || "auto").toLowerCase();
  const rawFormat = String(options?.format ?? "auto").trim().toLowerCase() || "auto";
  const format = ["json", "csv", "markdown"].includes(rawFormat)
    ? rawFormat
    : rawFormat === "md"
      ? "markdown"
      : "json";
  const scopeSelector = options?.scopeSelector ? String(options.scopeSelector) : null;
  const maxChars = Math.max(500, Math.min(Number(options?.maxChars) || 16_000, 36_000));
  const maxItems = Math.max(5, Math.min(Number(options?.maxItems) || 60, 200));

  const ownHosts = globalThis[Symbol.for("agy.own_hosts.v1")];
  const isOwnHost = (n) => Boolean(n && ownHosts instanceof WeakSet && ownHosts.has(n));
  const secretSeen = globalThis[Symbol.for("agy.secret_fields.v1")];
  const SECRET_AC = new Set([
    "current-password",
    "new-password",
    "password",
    "one-time-code",
    "cc-number",
    "cc-csc",
    "cc-exp",
    "cc-exp-month",
    "cc-exp-year",
    "cc-name",
    "cc-type",
  ]);
  const SECRET_JOINED = [
    "password", "passwd", "passcode", "passphrase", "pwd", "cardnumber", "cardnum", "cardno", "creditcard",
    "debitcard", "ccnumber", "ccnum", "cvv", "cvc", "securitycode", "cardcode", "cardverification",
    "onetimecode", "onetimepassword", "otpcode", "verificationcode", "2fa", "apikey", "secretkey",
    "clientsecret", "privatekey", "accesstoken", "authtoken", "routingnumber", "iban",
  ];
  const CARD_EXPIRY_RE = new RegExp(
    "(?:^| )(?:" +
      [
        "(?:cc|card) ?exp(?:iry|iration|ires)?(?: ?(?:date|month|year|mm|yy)){0,2}",
        "exp ?(?:date|month|year|mm|yy)",
        "expiry(?: ?(?:date|month|year))?",
        "expiration ?(?:month|year)",
        "valid ?thru",
        "verification ?value",
      ].join("|") +
      ")(?: |$)"
  );
  const SECRET_WORDS = new Set([
    "pin", "otp", "totp", "hotp", "mfa", "ssn", "csc", "secret", "token", "routing", "cvn", "cvd",
  ]);

  function isSecretEl(el) {
    if (!el || el.nodeType !== 1) return false;
    if (secretSeen instanceof WeakSet && secretSeen.has(el)) return true;
    const tag = String(el.tagName || "").toUpperCase();
    const attrType = String(el.getAttribute?.("type") || "").toLowerCase();
    if (tag === "INPUT" && (attrType === "password" || String(el.type || "").toLowerCase() === "password")) return true;
    try {
      const st = (el.ownerDocument?.defaultView || window).getComputedStyle?.(el);
      const masked = String(st?.webkitTextSecurity || st?.getPropertyValue?.("-webkit-text-security") || "").toLowerCase();
      if (masked && masked !== "none") return true;
    } catch {}
    const ac = String(el.getAttribute?.("autocomplete") || "")
      .toLowerCase()
      .split(/\s+/)
      .filter(Boolean);
    if (ac.some((t) => SECRET_AC.has(t))) return true;
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || el.isContentEditable) {
      const hints = [el.getAttribute?.("name"), el.id, el.getAttribute?.("aria-label"), el.getAttribute?.("placeholder")];
      try {
        for (const lbl of Array.from(el.labels || []).slice(0, 4)) hints.push(lbl.textContent);
        const doc = el.ownerDocument || document;
        const root = el.getRootNode?.() || doc;
        for (const id of String(el.getAttribute?.("aria-labelledby") || "").split(/\s+/).filter(Boolean).slice(0, 4)) {
          const ref = (typeof root.getElementById === "function" ? root.getElementById(id) : null) || doc.getElementById?.(id);
          if (ref) hints.push(ref.textContent);
        }
      } catch {}
      const words = hints
        .map((h) => String(h || "").slice(0, 200))
        .join(" ")
        .replace(/([a-z])([A-Z])/g, "$1 $2")
        .toLowerCase()
        .split(/[^a-z0-9]+/)
        .filter(Boolean);
      const joined = words.join("");
      if (SECRET_JOINED.some((w) => joined.includes(w))) return true;
      if (CARD_EXPIRY_RE.test(words.join(" "))) return true;
      if (
        !words.includes("dd") &&
        words.some((w, i) => /^mm(yy|aa|jj)$/.test(w) || (w === "mm" && /^(yy|aa|jj)$/.test(words[i + 1] || "")))
      ) {
        return true;
      }
      if (words.some((w) => SECRET_WORDS.has(w) || /^otp|otp$/.test(w))) return true;
    }
    return false;
  }

  function isElVisible(el) {
    if (!el || el.nodeType !== 1) return false;
    if (el.hidden || isOwnHost(el) || el.closest?.("[inert]")) return false;
    try {
      const st = (el.ownerDocument?.defaultView || window).getComputedStyle?.(el);
      if (st) {
        if (st.display === "none" || st.visibility === "hidden" || st.visibility === "collapse") return false;
        const op = parseFloat(st.opacity || "1");
        if (Number.isFinite(op) && op < 0.05) return false;
      }
      const r = el.getBoundingClientRect?.();
      if (r && st?.display !== "contents" && r.width <= 0 && r.height <= 0) return false;
    } catch {}
    return true;
  }

  function cleanText(el, cap = 500) {
    if (!el) return "";
    const parts = [];
    let len = 0;
    const seen = new WeakSet();
    const walk = (n) => {
      if (!n || len >= cap || seen.has(n)) return;
      seen.add(n);
      if (n.nodeType === 3) {
        const s = String(n.textContent || "").replace(/\s+/g, " ").trim();
        if (s) {
          parts.push(s);
          len += s.length + 1;
        }
        return;
      }
      if (n.nodeType !== 1) return;
      const tag = String(n.tagName || "").toUpperCase();
      if (tag === "SCRIPT" || tag === "STYLE" || tag === "NOSCRIPT" || tag === "TEMPLATE") return;
      if (isOwnHost(n) || isSecretEl(n)) return;
      if (n !== el && !isElVisible(n)) return;
      if (n.childNodes) {
        for (const ch of n.childNodes) walk(ch);
      }
    };
    walk(el);
    return parts.join(" ").replace(/\s+/g, " ").trim().slice(0, cap);
  }

  function redactQuerySecrets(rawHref) {
    try {
      const u = new URL(rawHref, location.href);
      if (u.protocol !== "http:" && u.protocol !== "https:") return "";
      const SENSITIVE = new Set([
        "token", "access_token", "id_token", "refresh_token", "code", "api_key", "apikey", "key", "secret", "password", "auth", "session", "sid", "jwt", "sig", "signature",
      ]);
      if (u.search) {
        const params = u.search.slice(1).split("&").map((p) => {
          const eq = p.indexOf("=");
          if (eq < 0) return p;
          const k = p.slice(0, eq);
          let dk = k;
          try {
            dk = decodeURIComponent(k.replace(/\+/g, " "));
          } catch {}
          return SENSITIVE.has(dk.toLowerCase()) ? `${k}=[REDACTED]` : p;
        });
        return `${u.protocol}//${u.host}${u.pathname}?${params.join("&")}${u.hash || ""}`;
      }
      return u.href;
    } catch {
      return "";
    }
  }

  let root = document.body || document.documentElement;
  if (scopeSelector) {
    try {
      root = document.querySelector(scopeSelector);
    } catch (err) {
      return { ok: false, error: `Invalid scope_selector (${scopeSelector}): ${err?.message || err}` };
    }
    if (!root) {
      return { ok: false, error: `Scope selector not found: ${scopeSelector}` };
    }
  }

  const href = String(location?.href || "");
  const pathname = String(location?.pathname || "");
  const host = String(location?.hostname || "").toLowerCase();

  // PDF viewer detection
  const pdfDetected = Boolean(
    String(document.contentType || "").toLowerCase() === "application/pdf" ||
      document.querySelector?.('embed[type="application/pdf"], object[type="application/pdf"]') ||
      /\.pdf(?:$|[?#])/i.test(pathname || href)
  );
  const pdfHint = pdfDetected
    ? "PDF document detected in Chrome's PDF viewer; DOM extraction may be limited. Use browser_take_screenshot to inspect pages or browser_downloads to check saved copies."
    : null;

  function extractMetadata() {
    const opengraph = {};
    const twitter = {};
    try {
      for (const m of document.querySelectorAll?.('meta[property^="og:"]') || []) {
        const prop = String(m.getAttribute?.("property") || "").trim();
        const val = String(m.getAttribute?.("content") || "").trim();
        if (prop && val && Object.keys(opengraph).length < 25) opengraph[prop] = val.slice(0, 400);
      }
      for (const m of document.querySelectorAll?.('meta[name^="twitter:"]') || []) {
        const name = String(m.getAttribute?.("name") || "").trim();
        const val = String(m.getAttribute?.("content") || "").trim();
        if (name && val && Object.keys(twitter).length < 15) twitter[name] = val.slice(0, 400);
      }
    } catch {}
    const jsonLd = [];
    let jsonLdChars = 0;
    try {
      for (const s of document.querySelectorAll?.('script[type="application/ld+json"]') || []) {
        if (jsonLd.length >= 5 || jsonLdChars >= 8000) break;
        const txt = String(s.textContent || "").trim();
        if (!txt) continue;
        try {
          const parsed = JSON.parse(txt);
          const ser = JSON.stringify(parsed);
          if (jsonLdChars + ser.length <= 8000) {
            jsonLd.push(parsed);
            jsonLdChars += ser.length;
          }
        } catch {}
      }
    } catch {}
    return {
      title: String(document.title || "").slice(0, 300),
      url: redactQuerySecrets(href) || href.slice(0, 400),
      canonical: String(document.querySelector?.('link[rel="canonical"]')?.getAttribute?.("href") || "").slice(0, 400),
      description: String(document.querySelector?.('meta[name="description"]')?.getAttribute?.("content") || "").slice(0, 500),
      language: String(document.documentElement?.getAttribute?.("lang") || "").slice(0, 32),
      opengraph,
      twitter,
      json_ld: jsonLd,
    };
  }

  function extractHeadings() {
    const out = [];
    try {
      const nodes = root?.querySelectorAll?.('h1, h2, h3, h4, h5, h6, [role="heading"]') || [];
      for (const el of nodes) {
        if (out.length >= maxItems) break;
        if (!isElVisible(el)) continue;
        const tag = String(el.tagName || "").toUpperCase();
        const level = /^H([1-6])$/.test(tag)
          ? Number(tag.slice(1))
          : Math.max(1, Math.min(6, Number(el.getAttribute?.("aria-level") || 2) || 2));
        const text = cleanText(el, 220);
        if (text) out.push({ level, text });
      }
    } catch {}
    return out;
  }

  function extractLinks() {
    const out = [];
    const seenHref = new Set();
    try {
      const nodes = root?.querySelectorAll?.("a[href]") || [];
      for (const a of nodes) {
        if (out.length >= maxItems) break;
        if (!isElVisible(a)) continue;
        const rawHref = String(a.getAttribute?.("href") || "").trim();
        if (!rawHref || /^(?:javascript|data|vbscript):/i.test(rawHref)) continue;
        const cleanHref = redactQuerySecrets(rawHref);
        if (!cleanHref || seenHref.has(cleanHref)) continue;
        seenHref.add(cleanHref);
        const text = cleanText(a, 180) || String(a.getAttribute?.("aria-label") || a.getAttribute?.("title") || "").trim().slice(0, 180);
        out.push({ text, href: cleanHref.slice(0, 400) });
      }
    } catch {}
    return out;
  }

  function csvCell(val) {
    const s = String(val ?? "");
    if (/[",\r\n]/.test(s)) {
      return `"${s.replace(/"/g, '""')}"`;
    }
    return s;
  }

  function extractTables() {
    const tables = [];
    let usedChars = 0;
    try {
      const tableEls = root?.querySelectorAll?.("table") || [];
      for (const tbl of tableEls) {
        if (tables.length >= 20 || usedChars >= maxChars) break;
        if (!isElVisible(tbl)) continue;
        const caption = tbl.caption ? cleanText(tbl.caption, 160) : "";
        const trs = Array.from(tbl.querySelectorAll?.("tr") || []).slice(0, 150);
        let headers = [];
        const rows = [];
        for (let i = 0; i < trs.length; i += 1) {
          const tr = trs[i];
          if (!isElVisible(tr)) continue;
          const cells = Array.from(tr.children || []).filter((c) => {
            const ct = String(c.tagName || "").toUpperCase();
            return ct === "TH" || ct === "TD";
          });
          if (cells.length === 0) continue;
          const texts = cells.map((c) => (isElVisible(c) ? cleanText(c, 220) : ""));
          if (texts.every((t) => !t)) continue;
          const allTh = cells.every((c) => String(c.tagName || "").toUpperCase() === "TH");
          if (headers.length === 0 && (allTh || (i === 0 && tr.parentElement?.tagName === "THEAD"))) {
            headers = texts;
          } else {
            rows.push(texts);
          }
        }
        if (headers.length === 0 && rows.length === 0) continue;
        if (format === "csv") {
          const allRows = headers.length > 0 ? [headers, ...rows] : rows;
          const csv = allRows.map((r) => r.map(csvCell).join(",")).join("\n");
          usedChars += csv.length;
          tables.push({ caption, format: "csv", row_count: rows.length, content: csv.slice(0, maxChars) });
        } else if (format === "markdown") {
          const hdr = headers.length > 0 ? headers : rows[0] || [];
          const body = headers.length > 0 ? rows : rows.slice(1);
          const escMd = (s) => String(s ?? "").replace(/\|/g, "\\|").replace(/\n/g, " ");
          const mdLines = [
            `| ${hdr.map(escMd).join(" | ")} |`,
            `| ${hdr.map(() => "---").join(" | ")} |`,
            ...body.map((r) => `| ${hdr.map((_, idx) => escMd(r[idx] ?? "")).join(" | ")} |`),
          ];
          const md = mdLines.join("\n");
          usedChars += md.length;
          tables.push({ caption, format: "markdown", row_count: body.length, content: md.slice(0, maxChars) });
        } else {
          const obj = { caption, headers, rows, row_count: rows.length };
          usedChars += JSON.stringify(obj).length;
          tables.push(obj);
        }
      }
    } catch {}
    return tables;
  }

  function stripGSuiteBase64BlobsLocal(raw) {
    const input = String(raw ?? "");
    let stripped = 0;
    const isBase64ContLine = (line) => {
      const t = line.trim();
      if (!t || !/^[A-Za-z0-9+/=]+$/.test(t)) return false;
      return t.length >= 16 || /[0-9+/=]/.test(t);
    };
    const lines = input.split(/\r?\n/);
    const keptLines = [];
    const footnoteStartRe =
      /^[ \t]*\[image\d+\]:[ \t]*(<)?data:image\/[a-z0-9.+-]+(?:;[ \t]*[^;,\s>)]+)*(?:;[ \t]*base64)?,/i;
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const m = footnoteStartRe.exec(line);
      if (!m) {
        keptLines.push(line);
        continue;
      }
      const isBracketed = m[1] === "<";
      stripped += 1;
      if (isBracketed) {
        if (line.indexOf(">", m[0].length) < 0) {
          while (i + 1 < lines.length) {
            const trimmed = lines[i + 1].trim();
            if (/^[A-Za-z0-9+/=]*[ \t]*>(?:[ \t]+"[^"]*")?[ \t]*$/.test(trimmed)) {
              i += 1;
              break;
            }
            if (trimmed && /^[A-Za-z0-9+/=]+$/.test(trimmed)) {
              i += 1;
              continue;
            }
            break;
          }
        }
      } else if (/;[ \t]*base64,/i.test(m[0])) {
        while (i + 1 < lines.length && isBase64ContLine(lines[i + 1])) {
          i += 1;
        }
      }
    }
    let cleaned = keptLines.join("\n");

    const inlineHeaderRe =
      /data:image\/[a-z0-9.+-]+(?:;[ \t]*[^;,\s)>'"]+)*;[ \t]*base64,[ \t]*/gi;
    let out = "";
    let cursor = 0;
    let match;
    while ((match = inlineHeaderRe.exec(cleaned)) !== null) {
      const start = match.index;
      const payloadStart = inlineHeaderRe.lastIndex;
      const prevCh = start > 0 ? cleaned[start - 1] : "";
      const closeDelim =
        prevCh === "(" ? ")" : prevCh === "<" ? ">" : prevCh === '"' ? '"' : prevCh === "'" ? "'" : "";

      let pos = payloadStart;
      let payloadChars = 0;
      while (pos < cleaned.length && /[A-Za-z0-9+/=]/.test(cleaned[pos])) {
        pos += 1;
        payloadChars += 1;
      }
      while (pos < cleaned.length) {
        let p = pos;
        while (p < cleaned.length && (cleaned[p] === " " || cleaned[p] === "\t")) p += 1;
        if (cleaned[p] === "\r") p += 1;
        if (cleaned[p] !== "\n") break;
        p += 1;
        while (p < cleaned.length && (cleaned[p] === " " || cleaned[p] === "\t")) p += 1;
        const lineStart = p;
        let lineEnd = lineStart;
        while (lineEnd < cleaned.length && cleaned[lineEnd] !== "\n" && cleaned[lineEnd] !== "\r") {
          lineEnd += 1;
        }
        const rawLine = cleaned.slice(lineStart, lineEnd);
        if (closeDelim) {
          const delimIdx = rawLine.indexOf(closeDelim);
          if (delimIdx >= 0) {
            const beforeDelim = rawLine.slice(0, delimIdx).trim();
            if (/^[A-Za-z0-9+/=]*$/.test(beforeDelim)) {
              payloadChars += beforeDelim.length;
              pos = lineStart + delimIdx;
            }
            break;
          }
          const t = rawLine.trim();
          if (t && /^[A-Za-z0-9+/=]+$/.test(t)) {
            payloadChars += t.length;
            pos = lineEnd;
            continue;
          }
          break;
        }
        if (isBase64ContLine(rawLine)) {
          payloadChars += rawLine.trim().length;
          pos = lineEnd;
          continue;
        }
        break;
      }

      if (payloadChars >= 64) {
        out += cleaned.slice(cursor, start) + "[image omitted]";
        cursor = pos;
        stripped += 1;
        inlineHeaderRe.lastIndex = pos;
      }
    }
    out += cleaned.slice(cursor);
    cleaned = out;

    if (stripped > 0) {
      cleaned = cleaned.replace(/\n{3,}/g, "\n\n").trim();
    }
    return { text: cleaned, stripped_base64_images: stripped };
  }

  async function extractGoogleWorkspace() {
    if (host !== "docs.google.com") return null;
    const docMatch = /^\/document\/(u\/\d+\/)?d\/([A-Za-z0-9_-]+)/.exec(pathname);
    const sheetMatch = /^\/spreadsheets\/(u\/\d+\/)?d\/([A-Za-z0-9_-]+)/.exec(pathname);
    const slideMatch = /^\/presentation\/(u\/\d+\/)?d\/([A-Za-z0-9_-]+)/.exec(pathname);
    if (!docMatch && !sheetMatch && !slideMatch) return null;

    let docType = "";
    let docId = "";
    let exportFmt = "txt";
    let exportUrl = "";
    const origin = String(location?.origin || "https://docs.google.com");

    if (docMatch) {
      const acctPrefix = docMatch[1] || "";
      docType = "google_docs";
      docId = docMatch[2];
      if (!docId || docId === "e") return null;
      exportFmt = rawFormat === "auto" || rawFormat === "markdown" || rawFormat === "md" ? "md" : "txt";
      exportUrl = `${origin}/document/${acctPrefix}d/${docId}/export?format=${exportFmt}`;
    } else if (sheetMatch) {
      const acctPrefix = sheetMatch[1] || "";
      docType = "google_sheets";
      docId = sheetMatch[2];
      if (!docId || docId === "e") return null;
      exportFmt = "csv";
      const gidMatch =
        /(?:^|[#?&])gid=(\d+)/.exec(String(location?.hash || "")) ||
        /(?:^|[#?&])gid=(\d+)/.exec(String(location?.search || ""));
      exportUrl = `${origin}/spreadsheets/${acctPrefix}d/${docId}/export?format=csv${gidMatch ? `&gid=${gidMatch[1]}` : ""}`;
    } else if (slideMatch) {
      const acctPrefix = slideMatch[1] || "";
      docType = "google_slides";
      docId = slideMatch[2];
      if (!docId || docId === "e") return null;
      exportFmt = "txt";
      exportUrl = `${origin}/presentation/${acctPrefix}d/${docId}/export?format=txt`;
    }

    let exportError = null;
    if (typeof fetch === "function") {
      try {
        const resp = await fetch(exportUrl, { credentials: "include" });
        if (resp && resp.ok) {
          const raw = String(await resp.text());
          const looksHtml = /^\s*(?:<!doctype\s+html|<html\b)/i.test(raw);
          if (!looksHtml && raw.trim().length > 0) {
            const cleaned = stripGSuiteBase64BlobsLocal(raw);
            return {
              detected: true,
              doc_type: docType,
              doc_id: docId,
              export_format: exportFmt,
              source: "export_endpoint",
              stripped_base64_images: cleaned.stripped_base64_images,
              truncated: cleaned.text.length > maxChars,
              text: cleaned.text.slice(0, maxChars),
            };
          }
          exportError = looksHtml ? "Export endpoint returned HTML login/error page" : "Export endpoint returned empty text";
        } else {
          exportError = `Export endpoint HTTP ${resp?.status || "error"}`;
        }
      } catch (err) {
        exportError = String(err?.message || err || "Export fetch failed");
      }
    } else {
      exportError = "fetch unavailable";
    }

    // Graceful DOM fallback when export is blocked or non-exportable
    const surface =
      document.querySelector?.(".kix-appview-editor") ||
      document.querySelector?.("#waffle-grid-container") ||
      document.querySelector?.(".punch-viewer-content") ||
      document.body;
    const domText = cleanText(surface, maxChars + 200);
    return {
      detected: true,
      doc_type: docType,
      doc_id: docId,
      export_format: exportFmt,
      source: "dom_fallback",
      export_error: exportError,
      truncated: domText.length > maxChars,
      text: domText.slice(0, maxChars),
    };
  }

  function extractBalancedJsonAfter(text, markerRe) {
    const m = markerRe.exec(text);
    if (!m) return null;
    const braceStart = text.indexOf("{", m.index + m[0].length - 1);
    if (braceStart < 0) return null;
    let depth = 0;
    let inStr = false;
    let esc = false;
    for (let i = braceStart; i < text.length && i - braceStart < 1_500_000; i += 1) {
      const ch = text[i];
      if (inStr) {
        if (esc) esc = false;
        else if (ch === "\\") esc = true;
        else if (ch === '"') inStr = false;
        continue;
      }
      if (ch === '"') {
        inStr = true;
      } else if (ch === "{") {
        depth += 1;
      } else if (ch === "}") {
        depth -= 1;
        if (depth === 0) {
          try {
            return JSON.parse(text.slice(braceStart, i + 1));
          } catch {
            return null;
          }
        }
      }
    }
    return null;
  }

  function formatTimestamp(ms) {
    const totalSec = Math.max(0, Math.floor(Number(ms || 0) / 1000));
    const mins = Math.floor(totalSec / 60);
    const secs = totalSec % 60;
    return `${mins}:${String(secs).padStart(2, "0")}`;
  }

  function decodeXmlEntities(str) {
    return String(str || "")
      .replace(/&amp;/g, "&")
      .replace(/&lt;/g, "<")
      .replace(/&gt;/g, ">")
      .replace(/&quot;/g, '"')
      .replace(/&#39;|&apos;/g, "'")
      .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)))
      .replace(/&#x([0-9a-fA-F]+);/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
  }

  async function extractYoutubeTranscript() {
    // Strictly guard non-YouTube pages by hostname so crafted pages cannot trigger credentialed fetches to youtube.com
    const isYt = host === "youtube.com" || host === "www.youtube.com" || host === "m.youtube.com";
    if (!isYt) return null;

    // 1. Visible transcript panel in DOM (supports both legacy ytd-transcript-segment-renderer
    //    and YouTube's newer transcript-segment-view-model custom element)
    const segNodes = Array.from(
      document.querySelectorAll?.("ytd-transcript-segment-renderer, transcript-segment-view-model") || []
    );
    if (segNodes.length > 0) {
      const lines = [];
      let totalChars = 0;
      for (const seg of segNodes) {
        const tsEl =
          seg.querySelector?.(".segment-timestamp") ||
          seg.querySelector?.(".ytwTranscriptSegmentViewModelTimestamp") ||
          seg.querySelector?.("[class*='timestamp']") ||
          null;
        const bodyEl =
          seg.querySelector?.(".segment-text") ||
          seg.querySelector?.(".ytwTranscriptSegmentViewModelText") ||
          seg.querySelector?.("yt-formatted-string") ||
          seg;
        const ts = cleanText(tsEl, 32);
        let body = cleanText(bodyEl, 300);
        if (ts && bodyEl === seg && body.startsWith(ts)) {
          body = body.slice(ts.length).trim();
        }
        if (!body) continue;
        const formatted = ts ? `[${ts}] ${body}` : body;
        if (totalChars + formatted.length > maxChars) break;
        lines.push({ time: ts, text: body });
        totalChars += formatted.length + 1;
      }
      if (lines.length > 0) {
        const text = lines.map((l) => (l.time ? `[${l.time}] ${l.text}` : l.text)).join("\n");
        return {
          detected: true,
          source: "dom_transcript_panel",
          line_count: lines.length,
          lines,
          truncated: segNodes.length > lines.length,
          text: text.slice(0, maxChars),
        };
      }
    }

    // 2. Prefer live caption tracks probed from movie_player.getPlayerResponse() in MAIN world
    //    (accurate after SPA video navigation); fall back to <script> ytInitialPlayerResponse scan.
    let tracks = Array.isArray(options?.liveCaptionTracks) && options.liveCaptionTracks.length > 0
      ? options.liveCaptionTracks
      : null;
    if (!tracks) {
      let playerResp = null;
      try {
        if (window?.ytInitialPlayerResponse && typeof window.ytInitialPlayerResponse === "object") {
          playerResp = window.ytInitialPlayerResponse;
        }
      } catch {}
      if (!playerResp) {
        try {
          for (const s of document.querySelectorAll?.("script") || []) {
            const txt = String(s.textContent || "");
            if (!txt.includes("ytInitialPlayerResponse")) continue;
            const parsed = extractBalancedJsonAfter(txt, /ytInitialPlayerResponse\s*=\s*\{/);
            if (parsed && typeof parsed === "object") {
              playerResp = parsed;
              break;
            }
          }
        } catch {}
      }
      tracks = playerResp?.captions?.playerCaptionsTracklistRenderer?.captionTracks || null;
    }
    if (Array.isArray(tracks) && tracks.length > 0) {
      const track =
        tracks.find((t) => String(t?.languageCode || "").toLowerCase().startsWith("en") && !t?.kind) ||
        tracks.find((t) => String(t?.languageCode || "").toLowerCase().startsWith("en")) ||
        tracks[0];
      const baseUrl = String(track?.baseUrl || "");
      const lang = String(track?.languageCode || "");
      let safeTrackUrl = "";
      try {
        const u = new URL(baseUrl, location.href);
        if ((u.protocol === "https:" || u.protocol === "http:") && /(?:^|\.)youtube\.com$/i.test(u.hostname)) {
          safeTrackUrl = u.href;
        }
      } catch {}

      if (safeTrackUrl && typeof fetch === "function") {
        try {
          const jsonUrl = safeTrackUrl.includes("fmt=") ? safeTrackUrl : `${safeTrackUrl}&fmt=json3`;
          const resp = await fetch(jsonUrl, { credentials: "include" });
          if (resp && resp.ok) {
            const raw = String(await resp.text());
            const lines = [];
            let totalChars = 0;
            let truncated = false;
            if (raw.trim().startsWith("{")) {
              const data = JSON.parse(raw);
              for (const ev of Array.isArray(data?.events) ? data.events : []) {
                const segText = (Array.isArray(ev?.segs) ? ev.segs : [])
                  .map((sg) => String(sg?.utf8 || ""))
                  .join("")
                  .replace(/\s+/g, " ")
                  .trim();
                if (!segText) continue;
                const time = formatTimestamp(ev.tStartMs);
                const formatted = `[${time}] ${segText}`;
                if (totalChars + formatted.length > maxChars) {
                  truncated = true;
                  break;
                }
                lines.push({ time, text: segText });
                totalChars += formatted.length + 1;
              }
            } else {
              const xmlRe = /<text\b[^>]*\bstart="([\d.]+)"[^>]*>([\s\S]*?)<\/text>/gi;
              let xm;
              while ((xm = xmlRe.exec(raw)) !== null) {
                const time = formatTimestamp(parseFloat(xm[1]) * 1000);
                const segText = decodeXmlEntities(xm[2]).replace(/\s+/g, " ").trim();
                if (!segText) continue;
                const formatted = `[${time}] ${segText}`;
                if (totalChars + formatted.length > maxChars) {
                  truncated = true;
                  break;
                }
                lines.push({ time, text: segText });
                totalChars += formatted.length + 1;
              }
            }
            if (lines.length > 0) {
              return {
                detected: true,
                source: "caption_tracks",
                language: lang,
                line_count: lines.length,
                lines,
                truncated,
                text: lines.map((l) => `[${l.time}] ${l.text}`).join("\n").slice(0, maxChars),
              };
            }
          }
        } catch {}
      }
      return {
        detected: true,
        source: "caption_tracks_metadata",
        language: lang,
        available_languages: tracks.map((t) => String(t?.languageCode || "")).filter(Boolean),
        lines: [],
        text: "",
      };
    }
    return {
      detected: true,
      source: "none",
      lines: [],
      text: "",
      reason: "No transcript panel or caption tracks found on this YouTube page.",
    };
  }

  if (kind === "tables") {
    return {
      ok: true,
      kind: "tables",
      format,
      pdf_detected: pdfDetected,
      ...(pdfHint ? { pdf_hint: pdfHint } : {}),
      tables: extractTables(),
    };
  }
  if (kind === "links") {
    return {
      ok: true,
      kind: "links",
      pdf_detected: pdfDetected,
      ...(pdfHint ? { pdf_hint: pdfHint } : {}),
      links: extractLinks(),
    };
  }
  if (kind === "headings") {
    return {
      ok: true,
      kind: "headings",
      pdf_detected: pdfDetected,
      ...(pdfHint ? { pdf_hint: pdfHint } : {}),
      headings: extractHeadings(),
    };
  }
  if (kind === "metadata") {
    return {
      ok: true,
      kind: "metadata",
      pdf_detected: pdfDetected,
      ...(pdfHint ? { pdf_hint: pdfHint } : {}),
      metadata: extractMetadata(),
    };
  }
  if (kind === "google_workspace") {
    const ws = await extractGoogleWorkspace();
    return {
      ok: true,
      kind: "google_workspace",
      pdf_detected: pdfDetected,
      ...(ws || { detected: false, reason: "Current page is not a Google Docs/Sheets/Slides document." }),
    };
  }
  if (kind === "youtube_transcript") {
    const yt = await extractYoutubeTranscript();
    return {
      ok: true,
      kind: "youtube_transcript",
      pdf_detected: pdfDetected,
      ...(yt || { detected: false, lines: [], text: "", reason: "Current page is not a YouTube watch page." }),
    };
  }

  // kind === "auto"
  const wsAuto = await extractGoogleWorkspace();
  if (wsAuto?.detected) {
    return {
      ok: true,
      kind: "auto",
      detected_kind: "google_workspace",
      pdf_detected: pdfDetected,
      metadata: extractMetadata(),
      google_workspace: wsAuto,
    };
  }
  if ((host === "youtube.com" || host === "www.youtube.com" || host === "m.youtube.com") && pathname.startsWith("/watch")) {
    const ytAuto = await extractYoutubeTranscript();
    return {
      ok: true,
      kind: "auto",
      detected_kind: "youtube_transcript",
      pdf_detected: pdfDetected,
      metadata: extractMetadata(),
      youtube_transcript: ytAuto,
    };
  }
  if (pdfDetected) {
    return {
      ok: true,
      kind: "auto",
      detected_kind: "pdf",
      pdf_detected: true,
      pdf_hint: pdfHint,
      metadata: extractMetadata(),
    };
  }
  return {
    ok: true,
    kind: "auto",
    detected_kind: "webpage",
    pdf_detected: false,
    metadata: extractMetadata(),
    headings: extractHeadings().slice(0, 40),
    tables: extractTables().slice(0, 10),
    links: extractLinks().slice(0, 40),
  };
}

export function readPerformanceResourcesInPage() {
  try {
    const entries = performance?.getEntriesByType?.("resource") || [];
    let latestEnd = 0;
    for (const e of entries) {
      const end = Number(e.responseEnd || e.startTime || 0);
      if (end > latestEnd) latestEnd = end;
    }
    return { count: entries.length, latestEnd: Math.round(latestEnd), now: Math.round(performance?.now?.() || 0) };
  } catch {
    return { count: 0, latestEnd: 0, now: 0 };
  }
}

export function isRefDraggableInPage(refId) {
  const agyV2Map = globalThis[Symbol.for("agy.ref_map.v2")];
  const agyLegacyMap = globalThis.__agyRefMap;
  const rawEntry =
    (agyV2Map && typeof agyV2Map.get === "function" ? agyV2Map.get(refId) : null) ||
    (agyLegacyMap && typeof agyLegacyMap.get === "function" ? agyLegacyMap.get(refId) : null);
  const entry =
    rawEntry?.pathname &&
    typeof rawEntry.pathname === "string" &&
    typeof location?.pathname === "string" &&
    rawEntry.pathname !== location.pathname
      ? null
      : rawEntry;
  const el = entry?.weakRef?.deref?.();
  if (!el || !el.isConnected) return false;
  let cur = el;
  for (let d = 0; cur && d < 6; d += 1) {
    if (cur.nodeType === 1 && (cur.getAttribute?.("draggable") === "true" || cur.draggable === true)) {
      return true;
    }
    cur = cur.parentElement;
  }
  return false;
}

/**
 * T6: a short fingerprint of what the page shows. The Hub compares the fingerprints left by
 * repeated identical actions: the same fingerprint after every repeat means the repeats changed
 * nothing (a real loop); ArrowDown that scrolls, "Load more" that adds items, or paging changes it.
 * Self-contained (serialized by chrome.scripting). It only reads the page.
 */
export function pageStateFingerprintInPage() {
  const MAX_ELEMENTS = 6000;
  const MAX_TEXT = 300000;
  const deadline = (typeof performance !== "undefined" ? performance.now() : Date.now()) + 120;
  const nowMs = () => (typeof performance !== "undefined" ? performance.now() : Date.now());
  let visited = 0;
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  const mix = (value) => {
    const s = String(value ?? "");
    for (let i = 0; i < s.length; i += 1) {
      const c = s.charCodeAt(i);
      h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
      h2 = Math.imul(h2 ^ c, 0x5bd1e995) >>> 0;
    }
    h1 = Math.imul(h1 ^ 0x1f, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ 0x1f, 0x5bd1e995) >>> 0;
  };
  // The extension's own overlay hosts are known only by isolated-world reference (H3)
  const ownHosts = globalThis[Symbol.for("agy.own_hosts.v1")];
  const isOwn = (n) => Boolean(n && ownHosts instanceof WeakSet && ownHosts.has(n));
  const getSr = (n) => {
    if (!n) return null;
    try {
      return (typeof chrome !== "undefined" && chrome.dom?.openOrClosedShadowRoot?.(n)) || n.shadowRoot || null;
    } catch {
      return n.shadowRoot || null;
    }
  };
  const STATE_ATTRS = [
    "aria-expanded",
    "aria-selected",
    "aria-checked",
    "aria-pressed",
    "aria-current",
    "aria-hidden",
    "aria-activedescendant",
    "open",
  ];
  const VOLATILE_STYLE_RE =
    /^(transform|opacity|transition|animation|will-change|filter|pointer-events|z-index|caret-color|--)/i;
  const sanitizeStyleAttr = (rawStyle) => {
    if (!rawStyle || typeof rawStyle !== "string") return "";
    const kept = [];
    for (const decl of rawStyle.split(";")) {
      const idx = decl.indexOf(":");
      if (idx <= 0) continue;
      const prop = decl.slice(0, idx).trim();
      if (!prop || VOLATILE_STYLE_RE.test(prop)) continue;
      kept.push(`${prop.toLowerCase()}:${decl.slice(idx + 1).trim()}`);
    }
    return kept.join(";");
  };
  const topActive = document.activeElement;
  if (topActive) {
    const activeTag = String(topActive.tagName || "").toUpperCase();
    if (activeTag === "CANVAS") return null;
    if (activeTag === "IFRAME" || activeTag === "FRAME") {
      let sameOrigin = false;
      try {
        sameOrigin = Boolean(topActive.contentDocument);
      } catch {
        sameOrigin = false;
      }
      if (!sameOrigin) return null;
    }
  }
  const describeRoot = (rootNode, active, depth, win) => {
    if (!rootNode || visited >= MAX_ELEMENTS || nowMs() > deadline) return;
    const text = rootNode.textContent || "";
    mix(text.length);
    mix(text.length > MAX_TEXT ? `${text.slice(0, MAX_TEXT / 2)}${text.slice(-MAX_TEXT / 2)}` : text);
    const all =
      typeof rootNode.getElementsByTagName === "function"
        ? rootNode.getElementsByTagName("*")
        : typeof rootNode.querySelectorAll === "function"
          ? rootNode.querySelectorAll("*")
          : [];
    mix(all.length);
    for (let i = 0; i < all.length && visited < MAX_ELEMENTS; i += 1) {
      if ((i & 127) === 0 && nowMs() > deadline) break;
      const el = all[i];
      if (!el || isOwn(el)) continue;
      visited += 1;
      mix(`${el.tagName}|${el.getAttribute?.("class") || ""}|${sanitizeStyleAttr(el.getAttribute?.("style"))}|${el.hidden ? 1 : 0}`);
      if (el === active) mix(`focus:${i}`);
      if (el.scrollTop || el.scrollLeft) mix(`scroll:${i}:${Math.round(el.scrollTop)},${Math.round(el.scrollLeft)}`);
      for (const a of STATE_ATTRS) {
        const v = el.getAttribute?.(a);
        if (v != null) mix(`${a}=${v}`);
      }
      const tag = el.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") {
        const type = String(el.type || "").toLowerCase();
        if (type === "checkbox" || type === "radio") mix(el.checked ? "on" : "off");
        else if (type === "password") mix(String(el.value || "").length);
        else mix(el.value ?? "");
      } else if ((tag === "IFRAME" || tag === "FRAME") && depth < 2) {
        let inner = null;
        try {
          inner = el.contentDocument;
        } catch {}
        if (inner && el.contentWindow) describe(inner, el.contentWindow, depth + 1);
        else mix(el.getAttribute?.("src") || "");
      }
      // M8: pierce open/closed Shadow DOM roots cleanly (skipping our own overlay hosts above)
      if (depth < 4) {
        const sr = getSr(el);
        if (sr) {
          mix(`shadow:${i}`);
          describeRoot(sr, sr.activeElement || null, depth + 1, win);
        }
      }
    }
  };
  const describe = (doc, win, depth) => {
    let href = "";
    try {
      href = win.location.href;
    } catch {}
    mix(href);
    mix(`${Math.round(win.scrollX || 0)},${Math.round(win.scrollY || 0)}`);
    const body = doc.body || doc.documentElement;
    if (!body) return;
    describeRoot(body, doc.activeElement || null, depth, win);
  };
  describe(document, window, 0);
  return `${h1.toString(16).padStart(8, "0")}${h2.toString(16).padStart(8, "0")}`;
}

