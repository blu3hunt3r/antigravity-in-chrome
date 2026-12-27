/**
 * CDP input dispatch (human-motion pointer glide, click, hover, drag, wheel scroll,
 * typing, keyboard chords), viewport emulation resize, and file upload helpers.
 */

import {
  generateBezierPointerPath,
  generateTypingSchedule,
  generateWheelMomentumTicks,
  pickNaturalViewportPoint,
  resolveHumanMotionMode,
} from "../human_motion.js";
import {
  MODIFIER_BITS,
  SPECIAL_KEYS,
  VIEWPORT_LIMITS,
  modifiersListToMask,
  parseKeyChord,
  resolveKeyDescriptor,
} from "./constants.js";

export async function sleepMotion(mgr, ms, { sleepFn = null, fast = false } = {}) {
  const dur = Math.max(0, Math.round(Number(ms) || 0));
  if (dur <= 0 || fast) return;
  const fn = typeof sleepFn === "function" ? sleepFn : mgr._motionSleepFn;
  if (fn) {
    await fn(dur);
  } else {
    await new Promise((r) => setTimeout(r, dur));
  }
}

export function resolveMotion(mgr, options = {}) {
  const opts = options && typeof options === "object" ? options : {};
  const sleepFn = typeof opts.sleepFn === "function" ? opts.sleepFn : mgr._motionSleepFn;
  const rng = typeof opts.rng === "function" ? opts.rng : mgr._motionRng;
  const mode = resolveHumanMotionMode({
    explicitHumanMotion: opts.humanMotion,
    fast: opts.fast,
    sleepFn,
  });
  return {
    ...mode,
    sleepFn,
    rng,
    profile: opts.siteProfile || null,
  };
}

export function recordPointer(mgr, tabId, x, y) {
  if (!Number.isFinite(Number(x)) || !Number.isFinite(Number(y))) return;
  const pt = { x: Math.round(Number(x)), y: Math.round(Number(y)) };
  mgr.lastPointerByTab.set(tabId, pt);
  mgr.motionPacer.setPointer(tabId, pt.x, pt.y);
}

export function randBetween(_mgr, lo, hi, rng) {
  const r = Number(typeof rng === "function" ? rng() : Math.random());
  const clamped = Number.isFinite(r) ? Math.min(1, Math.max(0, r)) : 0.5;
  return Math.round(lo + (hi - lo) * clamped);
}

export async function glidePointer(mgr, tabId, toX, toY, { modifiers = 0, motion } = {}) {
  const rx = Math.round(toX);
  const ry = Math.round(toY);
  const rng = motion?.rng || mgr._motionRng;
  let from = mgr.lastPointerByTab.get(tabId);
  const hadPrior = Boolean(from);
  if (!from) {
    // Natural approach vector when this is the first pointer gesture on the tab
    const angle = (Number(rng()) || 0.35) * Math.PI * 2;
    const dist = mgr._randBetween(95, 220, rng);
    from = {
      x: Math.max(8, Math.round(rx - Math.cos(angle) * dist)),
      y: Math.max(8, Math.round(ry - Math.sin(angle) * dist)),
    };
  }
  const ptrCfg = motion?.profile?.pointer || {};
  const path = generateBezierPointerPath(from, { x: rx, y: ry }, {
    rng,
    minSteps: ptrCfg.minSteps ?? 10,
    maxSteps: ptrCfg.maxSteps ?? 26,
    bowMin: ptrCfg.bowMin ?? 0.04,
    bowMax: ptrCfg.bowMax ?? 0.12,
  });
  const startIdx = hadPrior && path.length > 1 ? 1 : 0;
  for (let i = startIdx; i < path.length; i += 1) {
    const pt = path[i];
    if (pt.delayMs > 0) {
      await mgr._sleepMotion(pt.delayMs, motion);
    }
    const ev = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchMouseEvent", {
      type: "mouseMoved",
      x: Math.round(pt.x),
      y: Math.round(pt.y),
      ...(modifiers ? { modifiers } : {}),
    });
    if (ev.dialogOpened) return { dialogOpened: true, dialog: ev.dialog };
  }
  mgr._recordPointer(tabId, rx, ry);
  return { dialogOpened: false };
}

export async function dispatchHover(mgr, tabId, x, y, options = {}) {
  const rx = Math.round(x);
  const ry = Math.round(y);
  const motion = mgr._resolveMotion(options);
  if (motion.enabled) {
    const glide = await mgr._glidePointer(tabId, rx, ry, { motion });
    if (glide.dialogOpened) return glide;
    mgr.motionPacer.markAction(tabId);
    return { dialogOpened: false };
  }
  const r = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchMouseEvent", {
    type: "mouseMoved",
    x: rx,
    y: ry,
  });
  mgr._recordPointer(tabId, rx, ry);
  return r.dialogOpened ? { dialogOpened: true, dialog: r.dialog } : { dialogOpened: false };
}

export async function dispatchClick(
  mgr,
  tabId,
  x,
  y,
  { button = "left", clickCount = 1, modifiers = 0, holdMs = 0, signal = null, humanMotion, fast, sleepFn, rng, siteProfile, beforePress = null } = {}
) {
  mgr._assertNoBlockingDialog(tabId);
  const rx = Math.round(x);
  const ry = Math.round(y);
  const modMask = Array.isArray(modifiers) ? modifiersListToMask(modifiers) : Number(modifiers || 0);
  const buttonsMask = button === "right" ? 2 : button === "middle" ? 4 : 1;
  const rawHold = Number(holdMs);
  const requestedHoldMs =
    typeof holdMs !== "boolean" && Number.isFinite(rawHold) && rawHold > 0
      ? Math.min(Math.round(rawHold), 15_000)
      : 0;
  const requestedClickCount = Number(clickCount) || 1;
  const motion = mgr._resolveMotion({ humanMotion, fast, sleepFn, rng, siteProfile });

  if (requestedHoldMs > 0) {
    const effectiveClickMeta = requestedClickCount > 1 ? { effective_click_count: 1 } : {};
    const isTabAttached = () => Boolean(mgr.attachedTabs?.has?.(tabId));
    const pendingDialogFor = () => {
      const dlg = mgr.getPendingDialog?.(tabId) || null;
      if (dlg) return dlg;
      if (typeof mgr.isDialogOpen === "function" && mgr.isDialogOpen(tabId)) {
        return { type: "modal", message: "" };
      }
      return null;
    };
    const sleepHoldSlice = async (ms) => {
      const dur = Math.max(0, Math.round(Number(ms) || 0));
      if (dur <= 0 || signal?.aborted) return;
      const fn = typeof sleepFn === "function" ? sleepFn : mgr._motionSleepFn;
      if (fn) {
        await fn(dur);
        return;
      }
      await new Promise((resolve) => {
        if (signal?.aborted) {
          resolve();
          return;
        }
        const onAbort = () => {
          clearTimeout(t);
          resolve();
        };
        const t = setTimeout(() => {
          signal?.removeEventListener?.("abort", onAbort);
          resolve();
        }, dur);
        signal?.addEventListener?.("abort", onAbort, { once: true });
      });
    };

    if (signal?.aborted) {
      return { dialogOpened: false, held_ms: 0, aborted: true, ...effectiveClickMeta };
    }

    if (motion.enabled) {
      const glide = await mgr._glidePointer(tabId, rx, ry, { modifiers: modMask, motion });
      if (glide.dialogOpened) return { dialogOpened: true, dialog: glide.dialog, held_ms: 0, ...effectiveClickMeta };
      const ptrCfg = motion.profile?.pointer || {};
      const hoverPauseMs = mgr._randBetween(
        ptrCfg.hoverSettleMinMs ?? 40,
        ptrCfg.hoverSettleMaxMs ?? 100,
        motion.rng
      );
      await mgr._sleepMotion(hoverPauseMs, motion);
    } else {
      const mv = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchMouseEvent", {
        type: "mouseMoved",
        x: rx,
        y: ry,
        modifiers: modMask,
      });
      if (mv.dialogOpened) return { dialogOpened: true, dialog: mv.dialog, held_ms: 0, ...effectiveClickMeta };
    }

    if (typeof beforePress === "function") {
      await beforePress();
    }

    let mousePressedSent = false;
    let mouseReleasedSent = false;
    let actualHeldMs = 0;
    let abortedBySignal = false;
    let detachedMidHold = false;
    try {
      const p1 = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchMouseEvent", {
        type: "mousePressed",
        x: rx,
        y: ry,
        button,
        buttons: buttonsMask,
        clickCount: 1,
        modifiers: modMask,
      });
      if (p1.dialogOpened) return { dialogOpened: true, dialog: p1.dialog, held_ms: 0, ...effectiveClickMeta };
      mousePressedSent = true;

      let remaining = requestedHoldMs;
      while (remaining > 0) {
        const openBefore = pendingDialogFor();
        if (openBefore) {
          return { dialogOpened: true, dialog: openBefore, held_ms: actualHeldMs, ...effectiveClickMeta };
        }
        if (signal?.aborted) {
          abortedBySignal = true;
          break;
        }
        if (!isTabAttached()) {
          detachedMidHold = true;
          break;
        }
        const slice = Math.min(100, remaining);
        await sleepHoldSlice(slice);
        if (signal?.aborted) {
          abortedBySignal = true;
          break;
        }
        actualHeldMs += slice;
        remaining -= slice;
        const openAfter = pendingDialogFor();
        if (openAfter) {
          return { dialogOpened: true, dialog: openAfter, held_ms: actualHeldMs, ...effectiveClickMeta };
        }
        if (!isTabAttached()) {
          detachedMidHold = true;
          break;
        }
      }

      if (!isTabAttached()) {
        detachedMidHold = true;
        return {
          dialogOpened: false,
          held_ms: actualHeldMs,
          detached: true,
          ...(abortedBySignal ? { aborted: true } : {}),
          ...effectiveClickMeta,
        };
      }

      const p2 = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchMouseEvent", {
        type: "mouseReleased",
        x: rx,
        y: ry,
        button,
        buttons: 0,
        clickCount: 1,
        modifiers: modMask,
      });
      mouseReleasedSent = true;
      mgr._recordPointer(tabId, rx, ry);
      if (motion.enabled) mgr.motionPacer.markAction(tabId);
      if (p2.dialogOpened) {
        return {
          dialogOpened: true,
          dialog: p2.dialog,
          held_ms: actualHeldMs,
          ...(abortedBySignal ? { aborted: true } : {}),
          ...effectiveClickMeta,
        };
      }
      return {
        dialogOpened: false,
        held_ms: actualHeldMs,
        ...(abortedBySignal ? { aborted: true } : {}),
        ...(detachedMidHold ? { detached: true } : {}),
        ...effectiveClickMeta,
      };
    } finally {
      if (mousePressedSent && !mouseReleasedSent && !pendingDialogFor() && isTabAttached()) {
        mouseReleasedSent = true;
        await mgr
          .send(
            tabId,
            "Input.dispatchMouseEvent",
            {
              type: "mouseReleased",
              x: rx,
              y: ry,
              button,
              buttons: 0,
              clickCount: 1,
              modifiers: modMask,
            },
            { timeoutMs: 1500 }
          )
          .catch(() => {});
      }
    }
  }

  if (motion.enabled) {
    const glide = await mgr._glidePointer(tabId, rx, ry, { modifiers: modMask, motion });
    if (glide.dialogOpened) return glide;

    const ptrCfg = motion.profile?.pointer || {};
    const hoverPauseMs = mgr._randBetween(
      ptrCfg.hoverSettleMinMs ?? 40,
      ptrCfg.hoverSettleMaxMs ?? 100,
      motion.rng
    );
    await mgr._sleepMotion(hoverPauseMs, motion);

    // P1-10: Re-verify atomic binding right before mousePressed so hover menus/re-renders cannot cause TOCTOU click drift.
    if (typeof beforePress === "function") {
      await beforePress();
    }

    for (let i = 1; i <= clickCount; i++) {
      const p1 = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchMouseEvent", {
        type: "mousePressed",
        x: rx,
        y: ry,
        button,
        buttons: buttonsMask,
        clickCount: i,
        modifiers: modMask,
      });
      if (p1.dialogOpened) return { dialogOpened: true, dialog: p1.dialog };

      const holdMs = mgr._randBetween(
        ptrCfg.mouseHoldMinMs ?? 55,
        ptrCfg.mouseHoldMaxMs ?? 115,
        motion.rng
      );
      await mgr._sleepMotion(holdMs, motion);

      const p2 = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchMouseEvent", {
        type: "mouseReleased",
        x: rx,
        y: ry,
        button,
        buttons: 0,
        clickCount: i,
        modifiers: modMask,
      });
      if (p2.dialogOpened) return { dialogOpened: true, dialog: p2.dialog };

      if (i < clickCount) {
        await mgr._sleepMotion(mgr._randBetween(55, 95, motion.rng), motion);
      }
    }
    mgr._recordPointer(tabId, rx, ry);
    mgr.motionPacer.markAction(tabId);
    return { dialogOpened: false };
  }

  const mv = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchMouseEvent", {
    type: "mouseMoved",
    x: rx,
    y: ry,
    modifiers: modMask,
  });
  if (mv.dialogOpened) return { dialogOpened: true, dialog: mv.dialog };
  if (typeof beforePress === "function") {
    await beforePress();
  }
  for (let i = 1; i <= clickCount; i++) {
    const p1 = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchMouseEvent", {
      type: "mousePressed",
      x: rx,
      y: ry,
      button,
      buttons: buttonsMask,
      clickCount: i,
      modifiers: modMask,
    });
    if (p1.dialogOpened) return { dialogOpened: true, dialog: p1.dialog };
    const p2 = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchMouseEvent", {
      type: "mouseReleased",
      x: rx,
      y: ry,
      button,
      buttons: 0,
      clickCount: i,
      modifiers: modMask,
    });
    if (p2.dialogOpened) return { dialogOpened: true, dialog: p2.dialog };
  }
  mgr._recordPointer(tabId, rx, ry);
  return { dialogOpened: false };
}

const dragLocksByMgr = new WeakMap(); // CdpManager -> Map<tabId, Promise>

function withTabDragLock(mgr, tabId, fn) {
  let tabMap = dragLocksByMgr.get(mgr);
  if (!tabMap) {
    tabMap = new Map();
    dragLocksByMgr.set(mgr, tabMap);
  }
  const prev = tabMap.get(tabId) || Promise.resolve();
  const run = prev.catch(() => {}).then(fn);
  const tail = run.catch(() => {});
  tabMap.set(tabId, tail);
  tail.then(() => {
    if (tabMap.get(tabId) === tail) tabMap.delete(tabId);
  });
  return run;
}

export async function dispatchDrag(mgr, tabId, x1, y1, x2, y2, steps = 12, { html5Drag = false } = {}) {
  return withTabDragLock(mgr, tabId, async () => {
  mgr._assertNoBlockingDialog(tabId);
  const sx = Math.round(x1);
  const sy = Math.round(y1);
  const ex = Math.round(x2);
  const ey = Math.round(y2);
  const count = Math.max(2, Math.min(steps, 40));
  let mousePressedSent = false;
  let mouseReleasedSent = false;
  let lastX = sx;
  let lastY = sy;
  const releaseMouseIfStuck = async () => {
    if (!mousePressedSent || mouseReleasedSent) return;
    if (mgr.getPendingDialog?.(tabId)) return;
    mouseReleasedSent = true;
    await mgr
      .send(
        tabId,
        "Input.dispatchMouseEvent",
        {
          type: "mouseReleased",
          x: lastX,
          y: lastY,
          button: "left",
          buttons: 0,
          clickCount: 1,
        },
        { timeoutMs: 1500 }
      )
      .catch(() => {});
  };
  if (html5Drag) {
    let timer = null;
    let settled = false;
    let resolveIntercept = null;
    const interceptPromise = new Promise((resolve) => {
      resolveIntercept = (val) => {
        if (settled) return;
        settled = true;
        if (timer) {
          clearTimeout(timer);
          timer = null;
        }
        resolve(val);
      };
    });
    const waiterEntry = {
      resolve: (data) => resolveIntercept({ intercepted: true, data }),
      reject: (err) => resolveIntercept({ intercepted: false, data: null, error: err }),
    };
    try {
      await mgr.send(tabId, "Input.setInterceptDrags", { enabled: true }).catch(() => {});
      mgr.dragInterceptWaiters?.set?.(tabId, waiterEntry);

      const m0 = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchMouseEvent", {
        type: "mouseMoved",
        x: sx,
        y: sy,
      });
      if (m0.dialogOpened) return { dialogOpened: true, dialog: m0.dialog, html5Drag: false };
      const down = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchMouseEvent", {
        type: "mousePressed",
        x: sx,
        y: sy,
        button: "left",
        buttons: 1,
        clickCount: 1,
      });
      if (down.dialogOpened) return { dialogOpened: true, dialog: down.dialog, html5Drag: false };
      mousePressedSent = true;

      const totalDist = Math.hypot(ex - sx, ey - sy);
      const triggerDists = [8, 18, 30]
        .map((d) => (totalDist > 0 ? Math.min(d, totalDist) : 0))
        .filter((d, idx, arr) => d > 0 && (idx === 0 || d > arr[idx - 1]));
      let lastTriggerT = 0;
      let lastTriggerX = sx;
      let lastTriggerY = sy;
      for (const dist of triggerDists) {
        const t = dist / totalDist;
        lastTriggerT = t;
        lastTriggerX = Math.round(sx + (ex - sx) * t);
        lastTriggerY = Math.round(sy + (ey - sy) * t);
        lastX = lastTriggerX;
        lastY = lastTriggerY;
        const trigRes = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchMouseEvent", {
          type: "mouseMoved",
          x: lastTriggerX,
          y: lastTriggerY,
          button: "left",
          buttons: 1,
        });
        if (trigRes.dialogOpened) return { dialogOpened: true, dialog: trigRes.dialog, html5Drag: false };
        await mgr._sleepMotion(10);
      }

      if (!settled) {
        if (triggerDists.length === 0) {
          resolveIntercept({ intercepted: false, data: null });
        } else {
          timer = setTimeout(() => {
            if (mgr.dragInterceptWaiters?.get?.(tabId) === waiterEntry) {
              mgr.dragInterceptWaiters.delete(tabId);
            }
            resolveIntercept({ intercepted: false, data: null });
          }, 300);
        }
      }
      const interceptOut = await interceptPromise;
      if (interceptOut.error) {
        throw interceptOut.error;
      }

      if (interceptOut.intercepted && interceptOut.data) {
        const dragData = interceptOut.data;
        const enterStart = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchDragEvent", {
          type: "dragEnter",
          x: sx,
          y: sy,
          data: dragData,
        });
        if (enterStart.dialogOpened) return { dialogOpened: true, dialog: enterStart.dialog, html5Drag: true };
        const dragSteps = Math.max(2, Math.min(count, 10));
        for (let i = 1; i <= dragSteps; i++) {
          const t = i / dragSteps;
          lastX = Math.round(sx + (ex - sx) * t);
          lastY = Math.round(sy + (ey - sy) * t);
          const over = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchDragEvent", {
            type: "dragOver",
            x: lastX,
            y: lastY,
            data: dragData,
          });
          if (over.dialogOpened) return { dialogOpened: true, dialog: over.dialog, html5Drag: true };
          await mgr._sleepMotion(15);
        }
        lastX = ex;
        lastY = ey;
        const enterEnd = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchDragEvent", {
          type: "dragEnter",
          x: ex,
          y: ey,
          data: dragData,
        });
        if (enterEnd.dialogOpened) return { dialogOpened: true, dialog: enterEnd.dialog, html5Drag: true };
        const overEnd = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchDragEvent", {
          type: "dragOver",
          x: ex,
          y: ey,
          data: dragData,
        });
        if (overEnd.dialogOpened) return { dialogOpened: true, dialog: overEnd.dialog, html5Drag: true };
        const drop = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchDragEvent", {
          type: "drop",
          x: ex,
          y: ey,
          data: dragData,
        });
        if (drop.dialogOpened) return { dialogOpened: true, dialog: drop.dialog, html5Drag: true };
        const up = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchMouseEvent", {
          type: "mouseReleased",
          x: ex,
          y: ey,
          button: "left",
          buttons: 0,
          clickCount: 1,
        });
        mouseReleasedSent = true;
        mgr._recordPointer(tabId, ex, ey);
        if (up.dialogOpened) return { dialogOpened: true, dialog: up.dialog, html5Drag: true };
        return { dialogOpened: false, html5Drag: true };
      }

      // Non-HTML5 drag (or dragIntercepted never fired): continue pointer drag seamlessly.
      const remSteps = lastTriggerT < 1 ? Math.max(1, Math.round(count * (1 - lastTriggerT))) : 0;
      for (let i = 1; i <= remSteps; i++) {
        const t = lastTriggerT + ((1 - lastTriggerT) * i) / remSteps;
        lastX = Math.round(sx + (ex - sx) * t);
        lastY = Math.round(sy + (ey - sy) * t);
        const stepRes = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchMouseEvent", {
          type: "mouseMoved",
          x: lastX,
          y: lastY,
          button: "left",
          buttons: 1,
        });
        if (stepRes.dialogOpened) return { dialogOpened: true, dialog: stepRes.dialog, html5Drag: false };
        await mgr._sleepMotion(18);
      }
      if (remSteps === 0 && (lastTriggerX !== ex || lastTriggerY !== ey)) {
        lastX = ex;
        lastY = ey;
        const finalMove = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchMouseEvent", {
          type: "mouseMoved",
          x: ex,
          y: ey,
          button: "left",
          buttons: 1,
        });
        if (finalMove.dialogOpened) return { dialogOpened: true, dialog: finalMove.dialog, html5Drag: false };
      }
      lastX = ex;
      lastY = ey;
      const up = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchMouseEvent", {
        type: "mouseReleased",
        x: ex,
        y: ey,
        button: "left",
        buttons: 0,
        clickCount: 1,
      });
      mouseReleasedSent = true;
      mgr._recordPointer(tabId, ex, ey);
      if (up.dialogOpened) return { dialogOpened: true, dialog: up.dialog, html5Drag: false };
      return { dialogOpened: false, html5Drag: false };
    } catch (err) {
      await releaseMouseIfStuck();
      throw err;
    } finally {
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      if (mgr.dragInterceptWaiters?.get?.(tabId) === waiterEntry) {
        mgr.dragInterceptWaiters.delete(tabId);
      }
      if (!mgr.getPendingDialog?.(tabId)) {
        await mgr.send(tabId, "Input.setInterceptDrags", { enabled: false }, { timeoutMs: 1500 }).catch(() => {});
      }
    }
  }
  try {
    const m0 = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchMouseEvent", {
      type: "mouseMoved",
      x: sx,
      y: sy,
    });
    if (m0.dialogOpened) return { dialogOpened: true, dialog: m0.dialog };
    const down = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchMouseEvent", {
      type: "mousePressed",
      x: sx,
      y: sy,
      button: "left",
      buttons: 1,
      clickCount: 1,
    });
    if (down.dialogOpened) return { dialogOpened: true, dialog: down.dialog };
    mousePressedSent = true;
    for (let i = 1; i <= count; i++) {
      const t = i / count;
      lastX = Math.round(sx + (ex - sx) * t);
      lastY = Math.round(sy + (ey - sy) * t);
      const stepRes = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchMouseEvent", {
        type: "mouseMoved",
        x: lastX,
        y: lastY,
        button: "left",
        buttons: 1,
      });
      if (stepRes.dialogOpened) return { dialogOpened: true, dialog: stepRes.dialog };
      await mgr._sleepMotion(18);
    }
    lastX = ex;
    lastY = ey;
    const up = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchMouseEvent", {
      type: "mouseReleased",
      x: ex,
      y: ey,
      button: "left",
      buttons: 0,
      clickCount: 1,
    });
    mouseReleasedSent = true;
    mgr._recordPointer(tabId, ex, ey);
    if (up.dialogOpened) return { dialogOpened: true, dialog: up.dialog };
    return { dialogOpened: false };
  } catch (err) {
    await releaseMouseIfStuck();
    throw err;
  }
  });
}

export async function dispatchScroll(mgr, tabId, xOrDeltaX, yOrDeltaY, deltaXOrOpts = 0, deltaY = 650, options = {}) {
  mgr._assertNoBlockingDialog(tabId);
  let rawX = xOrDeltaX;
  let rawY = yOrDeltaY;
  let dx = Number(deltaXOrOpts || 0);
  let dy = Number(deltaY || 0);
  let opts = options && typeof options === "object" ? options : {};
  if (deltaXOrOpts && typeof deltaXOrOpts === "object") {
    // 4-arg convenience signature: dispatchScroll(tabId, deltaX, deltaY, options)
    dx = Number(xOrDeltaX || 0);
    dy = Number(yOrDeltaY || 0);
    opts = deltaXOrOpts;
    rawX = opts.x ?? null;
    rawY = opts.y ?? null;
  }

  const motion = mgr._resolveMotion(opts);
  let rx = rawX != null && Number.isFinite(Number(rawX)) ? Math.round(Number(rawX)) : null;
  let ry = rawY != null && Number.isFinite(Number(rawY)) ? Math.round(Number(rawY)) : null;

  if (motion.enabled) {
    const vpW = Number(opts.viewport?.cssWidth) || 1280;
    const vpH = Number(opts.viewport?.cssHeight) || 800;
    const isZeroOrigin = rx === 0 && ry === 0;
    const isDeadCenter =
      !opts.explicitPoint &&
      rx != null &&
      ry != null &&
      Math.abs(rx - vpW / 2) <= 2 &&
      Math.abs(ry - vpH / 2) <= 2;
    if (rx == null || ry == null || isZeroOrigin || isDeadCenter) {
      const picked = pickNaturalViewportPoint(vpW, vpH, {
        lastPointer: mgr.lastPointerByTab.get(tabId) || null,
        rng: motion.rng,
      });
      rx = picked.x;
      ry = picked.y;
    }

    const prevPt = mgr.lastPointerByTab.get(tabId);
    if (!prevPt || Math.hypot(rx - prevPt.x, ry - prevPt.y) > 24) {
      const mv = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchMouseEvent", {
        type: "mouseMoved",
        x: rx,
        y: ry,
      });
      if (mv.dialogOpened) return { dialogOpened: true, dialog: mv.dialog };
    }

    const scrollCfg = motion.profile?.scroll || {};
    const ticks = generateWheelMomentumTicks(dx, dy, {
      rng: motion.rng,
      minTicks: opts.minTicks ?? scrollCfg.minTicks ?? 8,
      maxTicks: opts.maxTicks ?? scrollCfg.maxTicks ?? 18,
      minDelayMs: scrollCfg.tickDelayMinMs ?? 14,
      maxDelayMs: scrollCfg.tickDelayMaxMs ?? 26,
    });

    for (let i = 0; i < ticks.length; i += 1) {
      const tick = ticks[i];
      const w = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchMouseEvent", {
        type: "mouseWheel",
        x: rx,
        y: ry,
        deltaX: tick.deltaX,
        deltaY: tick.deltaY,
      });
      if (w.dialogOpened) return { dialogOpened: true, dialog: w.dialog };
      if (i < ticks.length - 1) {
        await mgr._sleepMotion(tick.delayMs, motion);
      }
    }
    mgr._recordPointer(tabId, rx, ry);
    mgr.motionPacer.markAction(tabId);
    return { dialogOpened: false, ticks: ticks.length, point: { x: rx, y: ry } };
  }

  rx = rx ?? 640;
  ry = ry ?? 400;
  const maxAbs = Math.max(Math.abs(dx), Math.abs(dy));
  // Smooth multi-tick wheel burst triggers React/X.com virtualized feeds & lazy loading reliably
  const ticks = Math.min(8, Math.max(1, Math.ceil(maxAbs / 240)));
  const stepX = dx / ticks;
  const stepY = dy / ticks;
  const mv = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchMouseEvent", {
    type: "mouseMoved",
    x: rx,
    y: ry,
  });
  if (mv.dialogOpened) return { dialogOpened: true, dialog: mv.dialog };
  for (let i = 0; i < ticks; i++) {
    const w = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchMouseEvent", {
      type: "mouseWheel",
      x: rx,
      y: ry,
      deltaX: Math.round(stepX),
      deltaY: Math.round(stepY),
    });
    if (w.dialogOpened) return { dialogOpened: true, dialog: w.dialog };
    if (ticks > 1 && i < ticks - 1) {
      await mgr._sleepMotion(28, motion);
    }
  }
  mgr._recordPointer(tabId, rx, ry);
  return { dialogOpened: false };
}

export async function dispatchInsertText(mgr, tabId, text) {
  const r = await mgr._sendInputWithDialogGuard(tabId, "Input.insertText", { text });
  return r.dialogOpened ? { dialogOpened: true, dialog: r.dialog } : { dialogOpened: false };
}

/**
 * Human-paced typing into the currently focused field.
 * - When human motion is active and `text.length <= maxHumanChars` (default 360):
 *   dispatches authentic per-character `keyDown` + `keyUp` events (with natural
 *   log-normal inter-keystroke jitter, space/punctuation pauses, and cadence breaths)
 *   for printable ASCII, falling back to `Input.insertText` for non-ASCII / emoji.
 * - For long pastes (`> maxHumanChars`): inserts natural multi-word chunks via
 *   `Input.insertText` with brief cadence pauses.
 * - When human motion is disabled: delegates directly to `dispatchInsertText`.
 */
export async function typeText(mgr, tabId, text, options = {}) {
  mgr._assertNoBlockingDialog(tabId);
  const str = String(text ?? "");
  if (!str) return { dialogOpened: false, mode: "empty", steps: 0, typedChars: 0 };

  const motion = mgr._resolveMotion(options);
  if (!motion.enabled) {
    const ins = await mgr.dispatchInsertText(tabId, str);
    return { ...ins, typedChars: ins.dialogOpened ? 0 : str.length };
  }

  const typingCfg = motion.profile?.typing || {};
  const schedule = generateTypingSchedule(str, {
    rng: motion.rng,
    baseWpm: options.baseWpm ?? typingCfg.baseWpm ?? 68,
    maxHumanChars: options.maxHumanChars ?? typingCfg.maxHumanChars ?? 360,
  });

  const shiftEnter = Boolean(options.shiftEnterForNewline);
  let typedChars = 0;
  for (let i = 0; i < schedule.length; i += 1) {
    const step = schedule[i];
    if (step.isChunk) {
      const ins = await mgr.dispatchInsertText(tabId, step.char);
      if (ins.dialogOpened) return { ...ins, typedChars };
      typedChars += step.char.length;
      if (i < schedule.length - 1) {
        await mgr._sleepMotion(step.delayMs, motion);
      }
      continue;
    }

    const ch = step.char;
    let holdMs = 0;
    if (ch === "\n") {
      const kRes = await mgr.dispatchKey(tabId, "Enter", shiftEnter ? ["Shift"] : []);
      if (kRes.dialogOpened) return { ...kRes, typedChars };
      typedChars += 1;
    } else if (ch === "\t") {
      const kRes = await mgr.dispatchKey(tabId, "Tab", []);
      if (kRes.dialogOpened) return { ...kRes, typedChars };
      typedChars += 1;
    } else if (ch.length === 1 && ch.codePointAt(0) >= 32 && ch.codePointAt(0) <= 126) {
      const desc = resolveKeyDescriptor(ch);
      const modMask = desc.shifted ? MODIFIER_BITS.Shift : 0;
      const key = desc.key || ch;
      const code = desc.code || "";
      const keyCode = Number(desc.keyCode) || 0;
      const unmodifiedText = desc.base || ch;

      const k1 = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchKeyEvent", {
        type: "keyDown",
        key,
        code,
        windowsVirtualKeyCode: keyCode,
        nativeVirtualKeyCode: keyCode,
        modifiers: modMask,
        text: ch,
        unmodifiedText,
      });
      if (k1.dialogOpened) return { dialogOpened: true, dialog: k1.dialog, typedChars };
      typedChars += 1;

      holdMs = mgr._randBetween(12, 28, motion.rng);
      await mgr._sleepMotion(holdMs, motion);

      const k2 = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchKeyEvent", {
        type: "keyUp",
        key,
        code,
        windowsVirtualKeyCode: keyCode,
        nativeVirtualKeyCode: keyCode,
        modifiers: modMask,
      });
      if (k2.dialogOpened) return { dialogOpened: true, dialog: k2.dialog, typedChars };
    } else {
      // Non-ASCII / emoji / surrogate pairs go cleanly via Input.insertText
      const ins = await mgr.dispatchInsertText(tabId, ch);
      if (ins.dialogOpened) return { ...ins, typedChars };
      typedChars += ch.length;
    }

    if (i < schedule.length - 1) {
      const restMs = Math.max(8, step.delayMs - holdMs);
      await mgr._sleepMotion(restMs, motion);
    }
  }

  mgr.motionPacer.markAction(tabId);
  return {
    dialogOpened: false,
    mode: schedule[0]?.isChunk ? "chunked" : "keystrokes",
    steps: schedule.length,
    typedChars,
  };
}

export async function dispatchKey(mgr, tabId, keySpec, modifiersList = [], repeat = 1, opts = {}) {
  mgr._assertNoBlockingDialog(tabId);
  const parsed = parseKeyChord(keySpec, modifiersList);
  const keyName = parsed.keyName;
  const mods = new Set(parsed.modifiers);
  const desc = resolveKeyDescriptor(keyName);
  const isLetterKey =
    keyName.length === 1 && ((keyName >= "a" && keyName <= "z") || (keyName >= "A" && keyName <= "Z"));
  const hasCommandMod = mods.has("Control") || mods.has("Meta") || mods.has("Alt");
  // An uppercase letter asks for Shift only when it is typed as text ("Z" types "Z"). In a shortcut the
  // letter just names the key: "Control+Z" is Ctrl+Z (undo), and Shift must be asked for explicitly
  // ("Control+Shift+Z"), as on a real keyboard. Shifted punctuation ("Control++") still needs Shift.
  if (desc.shifted && !(isLetterKey && hasCommandMod)) {
    mods.add("Shift");
  }

  const modMask = modifiersListToMask([...mods]);
  const nonShiftMods = modMask & ~MODIFIER_BITS.Shift;
  const isShiftSingleLetter =
    mods.has("Shift") &&
    nonShiftMods === 0 &&
    keyName.length === 1 &&
    keyName >= "a" &&
    keyName <= "z";
  // KeyboardEvent.key of a letter follows the Shift state, as a real keyboard reports it.
  const key = isLetterKey ? (mods.has("Shift") ? keyName.toUpperCase() : keyName.toLowerCase()) : desc.key;
  const code = desc.code;
  const keyCode = desc.keyCode;

  // Route non-ASCII / surrogate-pair single graphemes (emoji, accented chars) via Input.insertText
  const codePoints = [...String(keyName || "")];
  const isNonAsciiChar =
    codePoints.length === 1 && codePoints[0].codePointAt(0) > 127 && nonShiftMods === 0;

  // Gate ALL printable text (including Enter/Space!) strictly on nonShiftMods === 0
  const text =
    nonShiftMods === 0
      ? desc.text !== undefined
        ? desc.text
        : isShiftSingleLetter
          ? keyName.toUpperCase()
          : codePoints.length === 1 && !SPECIAL_KEYS[keyName]
            ? keyName
            : undefined
      : undefined;
  const unmodifiedText = text !== undefined ? desc.base || (isShiftSingleLetter ? keyName : text) : undefined;

  // Cross-platform editing commands: Blink ignores Meta/Control+a/c/v/x/z editing chords
  // in many contexts (e.g. contenteditable/rich editors) unless CDP `commands` is populated,
  // and on macOS Chrome CDP bypasses AppKit keybindings for Meta/Option line/word navigation & deletion.
  const commands = [];
  const shift = mods.has("Shift");
  const hasPrimaryEditMod =
    (mods.has("Meta") || mods.has("Control")) && !(mods.has("Meta") && mods.has("Control")) && !mods.has("Alt");
  if (hasPrimaryEditMod) {
    // Same chords as Blink's native editing key bindings: Shift only changes the meaning of V and Z.
    // P1-1: Never emit OS clipboard Blink commands ("copy", "cut", "paste", "pasteAndMatchStyle")
    // unless explicitly opted-in via opts.allowOsClipboard === true (after user approval).
    const allowOsClipboard = Boolean(opts?.allowOsClipboard);
    const lowK = String(key).toLowerCase();
    if (lowK === "a" && !shift) commands.push("selectAll");
    else if (allowOsClipboard && lowK === "c" && !shift) commands.push("copy");
    else if (allowOsClipboard && lowK === "x" && !shift) commands.push("cut");
    else if (allowOsClipboard && lowK === "v") commands.push(shift ? "pasteAndMatchStyle" : "paste");
    else if (lowK === "z") commands.push(shift ? "redo" : "undo");
    else if (lowK === "y" && mods.has("Control") && !shift) commands.push("redo");
  }
  if (mods.has("Meta") && !mods.has("Control") && !mods.has("Alt")) {
    if (key === "Backspace" && !shift) commands.push("deleteToBeginningOfLine");
    else if (key === "Delete" && !shift) commands.push("deleteToEndOfLine");
    else if (key === "ArrowLeft") {
      commands.push(shift ? "moveToBeginningOfLineAndModifySelection" : "moveToBeginningOfLine");
    } else if (key === "ArrowRight") {
      commands.push(shift ? "moveToEndOfLineAndModifySelection" : "moveToEndOfLine");
    } else if (key === "ArrowUp") {
      commands.push(shift ? "moveToBeginningOfDocumentAndModifySelection" : "moveToBeginningOfDocument");
    } else if (key === "ArrowDown") {
      commands.push(shift ? "moveToEndOfDocumentAndModifySelection" : "moveToEndOfDocument");
    }
  } else if (mods.has("Control") && !mods.has("Meta") && !mods.has("Alt")) {
    // Linux / Windows word & document navigation/deletion chords
    if (key === "Backspace" && !shift) commands.push("deleteWordBackward");
    else if (key === "Delete" && !shift) commands.push("deleteWordForward");
    else if (key === "ArrowLeft") {
      commands.push(shift ? "moveWordBackwardAndModifySelection" : "moveWordBackward");
    } else if (key === "ArrowRight") {
      commands.push(shift ? "moveWordForwardAndModifySelection" : "moveWordForward");
    } else if (key === "Home") {
      commands.push(shift ? "moveToBeginningOfDocumentAndModifySelection" : "moveToBeginningOfDocument");
    } else if (key === "End") {
      commands.push(shift ? "moveToEndOfDocumentAndModifySelection" : "moveToEndOfDocument");
    }
  } else if (mods.has("Alt") && !mods.has("Control") && !mods.has("Meta")) {
    if (key === "Backspace" && !shift) commands.push("deleteWordBackward");
    else if (key === "Delete" && !shift) commands.push("deleteWordForward");
    else if (key === "ArrowLeft") {
      commands.push(shift ? "moveWordBackwardAndModifySelection" : "moveWordBackward");
    } else if (key === "ArrowRight") {
      commands.push(shift ? "moveWordForwardAndModifySelection" : "moveWordForward");
    }
  }

  const times = Math.max(1, Math.min(Number(repeat || 1), 50));
  for (let i = 0; i < times; i++) {
    if (isNonAsciiChar) {
      const ins = await mgr.dispatchInsertText(tabId, keyName);
      if (ins.dialogOpened) return ins;
      continue;
    }
    const k1 = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchKeyEvent", {
      type: text ? "keyDown" : "rawKeyDown",
      key,
      code,
      windowsVirtualKeyCode: keyCode,
      nativeVirtualKeyCode: keyCode,
      modifiers: modMask,
      ...(text ? { text, unmodifiedText } : {}),
      ...(commands.length ? { commands } : {}),
    });
    if (k1.dialogOpened) return { dialogOpened: true, dialog: k1.dialog };
    const k2 = await mgr._sendInputWithDialogGuard(tabId, "Input.dispatchKeyEvent", {
      type: "keyUp",
      key,
      code,
      windowsVirtualKeyCode: keyCode,
      nativeVirtualKeyCode: keyCode,
      modifiers: modMask,
    });
    if (k2.dialogOpened) return { dialogOpened: true, dialog: k2.dialog };
  }
  return { dialogOpened: false };
}

export async function resizeViewport(
  mgr,
  tabId,
  { width = 1280, height = 800, mobile = false, deviceScaleFactor = 0, reset = false } = {}
) {
  mgr._assertNoBlockingDialog(tabId); // the page cannot answer while a dialog is open
  // The device pixel ratio a screenshot learned for this tab no longer holds once the emulation changes (T3)
  mgr._shotDprHints?.delete(tabId);
  if (reset) {
    await mgr.send(tabId, "Emulation.clearDeviceMetricsOverride");
    return { reset: true };
  }
  // Every caller (MCP, browser_batch, raw IPC) is held to the same limits as the Hub (L3).
  // CDP Emulation.setDeviceMetricsOverride interprets deviceScaleFactor === 0 as "keep native Retina/HiDPI DPR".
  const L = VIEWPORT_LIMITS;
  const within = (val, lo, hi, dflt) => {
    const num = Number(val);
    return Number.isFinite(num) ? Math.min(hi, Math.max(lo, num)) : dflt;
  };
  const w = Math.round(within(width, L.minWidth, L.maxWidth, 1280));
  const h = Math.round(within(height, L.minHeight, L.maxHeight, 800));
  const useNativeDpr =
    deviceScaleFactor === 0 || (typeof deviceScaleFactor === "string" && deviceScaleFactor.trim() === "0");
  const dsf = useNativeDpr ? 0 : within(deviceScaleFactor, L.minScale, L.maxScale, 1);
  const clamped =
    w !== Math.round(Number(width)) ||
    h !== Math.round(Number(height)) ||
    (!useNativeDpr && dsf !== Number(deviceScaleFactor));
  await mgr.send(tabId, "Emulation.setDeviceMetricsOverride", {
    width: w,
    height: h,
    deviceScaleFactor: dsf,
    mobile: Boolean(mobile),
  });
  return {
    width: w,
    height: h,
    device_scale_factor: dsf,
    mobile: Boolean(mobile),
    ...(clamped ? { clamped: true, limits: { ...L } } : {}),
  };
}

export async function setFileInputByAttr(mgr, tabId, attrName, attrValue, filePaths) {
  await mgr._ensureDomain(tabId, "DOM");

  // Fast O(1) pierced search via DOM.performSearch (avoids serializing huge DOM trees)
  let matchedTarget = null;
  try {
    const safeAttr = String(attrName || "").replace(/[^a-zA-Z0-9_-]/g, "");
    const safeVal = String(attrValue || "").replace(/["\\\]]/g, "");
    if (safeAttr && safeVal) {
      const search = await mgr.send(tabId, "DOM.performSearch", {
        query: `input[type="file"][${safeAttr}="${safeVal}"]`,
        includeUserAgentShadowDOM: true,
      });
      if (search?.searchId) {
        try {
          const count = Math.min(Number(search.resultCount || 0), 10);
          if (count > 0) {
            const found = await mgr.send(tabId, "DOM.getSearchResults", {
              searchId: search.searchId,
              fromIndex: 0,
              toIndex: count,
            });
            for (const nid of found?.nodeIds || []) {
              const desc = await mgr.send(tabId, "DOM.describeNode", { nodeId: nid }).catch(() => null);
              const node = desc?.node;
              if (node && node.nodeName === "INPUT" && (node.backendNodeId || node.nodeId)) {
                matchedTarget = node.backendNodeId
                  ? { backendNodeId: node.backendNodeId }
                  : { nodeId: node.nodeId };
                break;
              }
            }
          }
        } finally {
          if (mgr.attachedTabs.has(tabId)) {
            await mgr.send(tabId, "DOM.discardSearchResults", { searchId: search.searchId }).catch(() => {});
          }
        }
      }
    }
  } catch {}

  // Fallback: walk full pierced CDP DOM tree (main DOM + Shadow DOM + same-origin iframes)
  if (!matchedTarget) {
    const doc = await mgr.send(tabId, "DOM.getDocument", { depth: -1, pierce: true });
    function findTaggedNode(node) {
      if (!node || typeof node !== "object") return null;
      if (node.nodeName === "INPUT" && Array.isArray(node.attributes)) {
        let matchedAttr = false;
        let isFileType = false;
        for (let i = 0; i < node.attributes.length; i += 2) {
          const k = node.attributes[i];
          const v = node.attributes[i + 1];
          if (k === attrName && v === attrValue) matchedAttr = true;
          if (k === "type" && String(v).toLowerCase() === "file") isFileType = true;
        }
        if (matchedAttr && isFileType) return node;
      }
      if (Array.isArray(node.shadowRoots)) {
        for (const sr of node.shadowRoots) {
          const hit = findTaggedNode(sr);
          if (hit) return hit;
        }
      }
      if (node.contentDocument) {
        const hit = findTaggedNode(node.contentDocument);
        if (hit) return hit;
      }
      if (Array.isArray(node.children)) {
        for (const ch of node.children) {
          const hit = findTaggedNode(ch);
          if (hit) return hit;
        }
      }
      return null;
    }

    const match = findTaggedNode(doc.root);
    if (!match || (!match.backendNodeId && !match.nodeId)) {
      throw new Error("Could not locate target <input type='file'> node via CDP (including Shadow DOM/iframes)");
    }
    matchedTarget = match.backendNodeId ? { backendNodeId: match.backendNodeId } : { nodeId: match.nodeId };
  }

  await mgr.send(tabId, "DOM.setFileInputFiles", {
    ...matchedTarget,
    files: filePaths,
  });
  return { uploaded_files: filePaths.length };
}

/**
 * Intercept native file chooser dialogs triggered by off-DOM upload buttons/dropzones
 * (React/Gmail/Figma), wait for Page.fileChooserOpened, set files via DOM.setFileInputFiles,
 * and always disable interception cleanly in finally.
 */
export async function uploadViaFileChooser(mgr, tabId, clickFn, filePaths, { timeoutMs = 5000 } = {}) {
  // H10: Serialize per-tab file chooser interception so concurrent uploads cannot clobber each other.
  const prev = mgr._fileChooserChains.get(tabId) || Promise.resolve();
  const run = async () => {
    mgr._assertNoBlockingDialog(tabId);
    await mgr._ensureDomain(tabId, "Page");
    await mgr._ensureDomain(tabId, "DOM");
    let waiter = null;
    let dialogWaiter = null;
    let timer = null;
    const chooserPromise = new Promise((resolve, reject) => {
      waiter = (params) => resolve({ kind: "chooser", params });
      let set = mgr._fileChooserWaiters.get(tabId);
      if (!set) {
        set = new Set();
        mgr._fileChooserWaiters.set(tabId, set);
      }
      set.add(waiter);
      dialogWaiter = (dlg) => resolve({ kind: "dialog", dialog: dlg });
      let dSet = mgr._dialogWaiters.get(tabId);
      if (!dSet) {
        dSet = new Set();
        mgr._dialogWaiters.set(tabId, dSet);
      }
      dSet.add(dialogWaiter);
      timer = setTimeout(() => {
        reject(new Error(`Timed out waiting for file chooser dialog after ${timeoutMs}ms`));
      }, Math.max(500, Number(timeoutMs) || 5000));
    });
    chooserPromise.catch(() => {});
    try {
      await mgr.send(tabId, "Page.setInterceptFileChooserDialog", { enabled: true });
      const clickRes = await clickFn();
      if (clickRes?.dialogOpened || mgr.pendingDialogs.get(tabId)) {
        return {
          dialogOpened: true,
          pendingDialog: clickRes?.dialog || clickRes?.pendingDialog || mgr.pendingDialogs.get(tabId) || null,
        };
      }
      const outcome = await chooserPromise;
      if (outcome?.kind === "dialog") {
        return {
          dialogOpened: true,
          pendingDialog: outcome.dialog || mgr.pendingDialogs.get(tabId) || null,
        };
      }
      const ev = outcome?.params;
      if (!ev || typeof ev.backendNodeId !== "number") {
        throw new Error("File chooser event did not provide a target backendNodeId");
      }
      await mgr.send(tabId, "DOM.setFileInputFiles", {
        backendNodeId: ev.backendNodeId,
        files: filePaths,
      });
      return { uploaded_files: filePaths.length, via_file_chooser: true };
    } finally {
      if (timer != null) clearTimeout(timer);
      const set = mgr._fileChooserWaiters.get(tabId);
      if (set && waiter) {
        set.delete(waiter);
        if (set.size === 0) mgr._fileChooserWaiters.delete(tabId);
      }
      const dSet = mgr._dialogWaiters.get(tabId);
      if (dSet && dialogWaiter) {
        dSet.delete(dialogWaiter);
        if (dSet.size === 0) mgr._dialogWaiters.delete(tabId);
      }
      if (mgr.attachedTabs.has(tabId)) {
        await mgr.send(tabId, "Page.setInterceptFileChooserDialog", { enabled: false }, { timeoutMs: 2500 }).catch(() => {});
      }
    }
  };
  const next = prev.then(run, run);
  const settled = next.then(
    () => {},
    () => {}
  );
  mgr._fileChooserChains.set(tabId, settled);
  settled.finally(() => {
    if (mgr._fileChooserChains.get(tabId) === settled) {
      mgr._fileChooserChains.delete(tabId);
    }
  });
  return next;
}
