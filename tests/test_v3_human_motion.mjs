/**
 * V3-Human-Motion tests: pure motion primitives, site profiles, per-tab pacing,
 * CDP Bézier click/hover/momentum-scroll/keystroke typing, and debugger-free
 * smooth RAF momentum scrolling in tool_executor.js.
 */

import assert from "node:assert/strict";
import test from "node:test";

import { CdpManager } from "../extension/lib/cdp.js";
import {
  createTabMotionPacer,
  generateBezierPointerPath,
  generateTypingSchedule,
  generateWheelMomentumTicks,
  getSiteMotionProfile,
  isSocialVirtualizedHost,
  pickNaturalViewportPoint,
  sampleNaturalClickPoint,
} from "../extension/lib/human_motion.js";
import { ExtensionPolicy } from "../extension/lib/policy.js";
import { createSwState } from "../extension/lib/sw_state.js";
import { executeTool, fallbackDomScrollInPage } from "../extension/lib/tool_executor.js";

// Deterministic Mulberry32 PRNG for reproducible tests
function mulberry32(seed = 0x51a7f3) {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

async function withGlobals(overrides, fn) {
  const prev = {};
  for (const [k, v] of Object.entries(overrides)) {
    prev[k] = Object.prototype.hasOwnProperty.call(globalThis, k) ? globalThis[k] : undefined;
    if (v === undefined) delete globalThis[k];
    else globalThis[k] = v;
  }
  try {
    return await fn();
  } finally {
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete globalThis[k];
      else globalThis[k] = v;
    }
  }
}

test("V3.1: sampleNaturalClickPoint stays inside safe inner 40% box bounds and avoids repeated dead-center", () => {
  const rng = mulberry32(101);
  const box = { x: 100, y: 200, width: 120, height: 48 };
  const cx = box.x + box.width / 2;
  const cy = box.y + box.height / 2;
  const minX = box.x + box.width * 0.3;
  const maxX = box.x + box.width * 0.7;
  const minY = box.y + box.height * 0.3;
  const maxY = box.y + box.height * 0.7;

  const seen = new Set();
  let exactCenterHits = 0;
  for (let i = 0; i < 20; i += 1) {
    const pt = sampleNaturalClickPoint(box, { rng });
    assert.ok(pt, "must return a point");
    assert.ok(pt.x >= minX && pt.x <= maxX, `x=${pt.x} outside safe inner [${minX}, ${maxX}]`);
    assert.ok(pt.y >= minY && pt.y <= maxY, `y=${pt.y} outside safe inner [${minY}, ${maxY}]`);
    assert.ok(pt.x >= box.x + 3 && pt.x <= box.x + box.width - 3, "must respect >=3px horizontal edge clamp");
    assert.ok(pt.y >= box.y + 3 && pt.y <= box.y + box.height - 3, "must respect >=3px vertical edge clamp");
    if (pt.x === cx && pt.y === cy) exactCenterHits += 1;
    seen.add(`${pt.x},${pt.y}`);
  }
  assert.equal(exactCenterHits, 0, "must never land on exact mathematical center across 20 samples");
  assert.ok(seen.size >= 8, `expected varied click points, got only ${seen.size} unique points`);

  // Also verify `{ left, top, width, height }` DOMRect format and tight 12x12 elements
  const domBox = { left: 20, top: 40, width: 12, height: 12 };
  for (let i = 0; i < 10; i += 1) {
    const pt = sampleNaturalClickPoint(domBox, { rng });
    assert.ok(pt.x >= domBox.left + 3 && pt.x <= domBox.left + domBox.width - 3, `tight box x=${pt.x}`);
    assert.ok(pt.y >= domBox.top + 3 && pt.y <= domBox.top + domBox.height - 3, `tight box y=${pt.y}`);
  }
});

test("V3.2: generateBezierPointerPath starts at from, ends at to, curves smoothly, and respects Fitts duration [110, 360]ms", () => {
  const rng = mulberry32(202);
  const cases = [
    { from: { x: 100, y: 120 }, to: { x: 140, y: 150 } }, // short
    { from: { x: 80, y: 140 }, to: { x: 520, y: 410 } }, // medium
    { from: { x: 40, y: 50 }, to: { x: 1180, y: 740 } }, // long
  ];

  let prevDuration = 0;
  for (const { from, to } of cases) {
    const path = generateBezierPointerPath(from, to, { rng });
    assert.ok(path.length >= 11 && path.length <= 27, `unexpected path length ${path.length}`);
    assert.deepEqual({ x: path[0].x, y: path[0].y }, from, "path must start exactly at from");
    assert.equal(path[0].delayMs, 0);
    const last = path[path.length - 1];
    assert.deepEqual({ x: last.x, y: last.y }, to, "path must end exactly at to");

    const totalMs = path.reduce((sum, p) => sum + p.delayMs, 0);
    assert.ok(totalMs >= 110 && totalMs <= 360, `Fitts duration ${totalMs}ms out of [110, 360]`);
    assert.ok(totalMs >= prevDuration, "longer distance should not produce shorter Fitts duration");
    prevDuration = totalMs;

    // Verify curve is genuinely non-collinear (maximum perpendicular deviation from line segment > 1px)
    const dx = to.x - from.x;
    const dy = to.y - from.y;
    const len = Math.hypot(dx, dy);
    let maxDev = 0;
    for (let i = 1; i < path.length - 1; i += 1) {
      const dev = Math.abs((path[i].x - from.x) * dy - (path[i].y - from.y) * dx) / len;
      if (dev > maxDev) maxDev = dev;
    }
    assert.ok(maxDev > 1.0, `expected smooth non-collinear curve bow, got maxDev=${maxDev.toFixed(2)}px`);
  }
});

test("V3.3: generateWheelMomentumTicks produces 8-18 decelerating ticks summing EXACTLY to (deltaX, deltaY)", () => {
  const rng = mulberry32(303);
  const cases = [
    { dx: 0, dy: 640 },
    { dx: 0, dy: -720 },
    { dx: 480, dy: 0 },
    { dx: -350, dy: 815 },
    { dx: 120, dy: -185 },
  ];

  for (const { dx, dy } of cases) {
    const ticks = generateWheelMomentumTicks(dx, dy, { rng });
    assert.ok(ticks.length >= 8 && ticks.length <= 18, `expected 8-18 ticks, got ${ticks.length}`);

    let sumX = 0;
    let sumY = 0;
    for (const t of ticks) {
      assert.equal(Number.isInteger(t.deltaX), true, "deltaX tick must be integer");
      assert.equal(Number.isInteger(t.deltaY), true, "deltaY tick must be integer");
      assert.ok(t.delayMs >= 14 && t.delayMs <= 26, `tick delayMs=${t.delayMs} outside [14, 26]`);
      sumX += t.deltaX;
      sumY += t.deltaY;
    }
    assert.equal(sumX, dx, `sumX=${sumX} must equal exact deltaX=${dx}`);
    assert.equal(sumY, dy, `sumY=${sumY} must equal exact deltaY=${dy}`);

    // Verify decelerating momentum: first third covers strictly more distance than final third
    const third = Math.max(2, Math.floor(ticks.length / 3));
    const mag = (slice) => slice.reduce((acc, t) => acc + Math.hypot(t.deltaX, t.deltaY), 0);
    const firstThird = mag(ticks.slice(0, third));
    const lastThird = mag(ticks.slice(ticks.length - third));
    assert.ok(
      firstThird > lastThird * 1.5,
      `expected ease-out cubic deceleration (firstThird=${firstThird.toFixed(1)} vs lastThird=${lastThird.toFixed(1)})`
    );
  }

  assert.deepEqual(generateWheelMomentumTicks(0, 0, { rng }), []);
});

test("V3.4: generateTypingSchedule creates log-normal jitter, space/punctuation pauses, breaths, and chunks >360 chars", () => {
  const rng = mulberry32(404);
  const sample = "Hello, world! This is a natural typing test; let us see how smoothly it flows across sentences.";
  const schedule = generateTypingSchedule(sample, { rng });

  assert.equal(schedule.length, sample.length);
  assert.equal(schedule.map((s) => s.char).join(""), sample);
  assert.equal(schedule.every((s) => s.isChunk === false), true);

  const letterDelays = [];
  const spaceDelays = [];
  const punctDelays = [];
  for (const step of schedule) {
    assert.ok(step.delayMs >= 35, `unexpectedly tiny delay ${step.delayMs}`);
    if (step.char === " ") spaceDelays.push(step.delayMs);
    else if (".!?,;:\n".includes(step.char)) punctDelays.push(step.delayMs);
    else if (/[a-zA-Z]/.test(step.char)) letterDelays.push(step.delayMs);
  }

  const avg = (arr) => arr.reduce((a, b) => a + b, 0) / Math.max(1, arr.length);
  const avgLetter = avg(letterDelays);
  const avgSpace = avg(spaceDelays);
  const avgPunct = avg(punctDelays);

  assert.ok(avgSpace > avgLetter + 12, `expected space avg (${avgSpace.toFixed(1)}) > letter avg (${avgLetter.toFixed(1)})`);
  assert.ok(avgPunct > avgSpace + 30, `expected punct avg (${avgPunct.toFixed(1)}) > space avg (${avgSpace.toFixed(1)})`);
  assert.ok(new Set(letterDelays).size >= 8, "letter delays must exhibit natural jitter");

  // Long block (>360 chars) switches to natural multi-word chunks and preserves exact string
  const longBlock = Array.from({ length: 18 }, (_, i) => `Paragraph ${i + 1}: smooth pacing keeps editors responsive.`).join(" ");
  assert.ok(longBlock.length > 360);
  const chunked = generateTypingSchedule(longBlock, { rng });
  assert.ok(chunked.length < longBlock.length / 15, `expected chunked schedule, got ${chunked.length} items`);
  assert.equal(chunked.every((s) => s.isChunk === true), true);
  assert.equal(chunked.map((s) => s.char).join(""), longBlock, "chunked text must reassemble losslessly");
});

test("V3.5: getSiteMotionProfile distinguishes x.com/social SPAs ('gentle') vs standard sites ('natural') and pacer enforces gaps", async () => {
  const xProfile = getSiteMotionProfile("https://x.com/home");
  assert.equal(xProfile.profile, "gentle");
  assert.equal(xProfile.isSocialVirtualized, true);
  assert.ok(xProfile.minActionGapMs >= 250, `expected minActionGapMs >= 250, got ${xProfile.minActionGapMs}`);
  assert.equal(xProfile.scroll.virtualizerSettle, true);
  assert.ok(xProfile.scroll.minTicks >= 16 && xProfile.scroll.maxTicks <= 24);
  assert.ok(xProfile.scroll.settleMinMs >= 220 && xProfile.scroll.settleMaxMs <= 400);

  for (const hostUrl of [
    "https://mobile.x.com/explore",
    "https://twitter.com/jack",
    "https://www.linkedin.com/feed/",
    "https://www.instagram.com/",
    "https://www.threads.net/",
    "https://old.reddit.com/r/programming",
    "https://www.tiktok.com/@creator",
    "https://m.facebook.com/",
  ]) {
    assert.equal(isSocialVirtualizedHost(hostUrl), true, `${hostUrl} should be social virtualized`);
    assert.equal(getSiteMotionProfile(hostUrl).profile, "gentle");
  }

  const stdProfile = getSiteMotionProfile("https://example.com/docs");
  assert.equal(stdProfile.profile, "natural");
  assert.equal(stdProfile.isSocialVirtualized, false);
  assert.equal(stdProfile.minActionGapMs, 80);
  assert.equal(stdProfile.scroll.virtualizerSettle, false);

  // Per-tab pacer enforces minActionGapMs cleanly and cleans up on clearTab
  let clock = 10_000;
  const sleeps = [];
  const pacer = createTabMotionPacer({
    nowFn: () => clock,
    sleepFn: async (ms) => {
      sleeps.push(ms);
      clock += ms;
    },
  });

  const first = await pacer.pace(42, xProfile.minActionGapMs);
  assert.equal(first.waitedMs, 0);
  clock += 80; // only 80ms elapsed -> needs 200ms more to reach 280ms
  const second = await pacer.pace(42, xProfile.minActionGapMs);
  assert.equal(second.waitedMs, 200);
  assert.deepEqual(sleeps, [200]);

  // Separate tab is independent and non-blocking
  const otherTab = await pacer.pace(99, xProfile.minActionGapMs);
  assert.equal(otherTab.waitedMs, 0);

  pacer.setPointer(42, 310, 420);
  assert.deepEqual(pacer.getPointer(42), { x: 310, y: 420 });
  pacer.clearTab(42);
  assert.equal(pacer.getPointer(42), null);
});

test("V3.6: cdp.js humanMotion click/hover/scroll/typeText and debugger-free smooth RAF fallbackDomScrollInPage", async () => {
  const rng = mulberry32(606);
  const sleeps = [];
  const sleepFn = async (ms) => {
    sleeps.push(ms);
  };
  const sent = [];

  const chromeMock = {
    runtime: { id: "test-ext-id" },
    debugger: {
      onEvent: { addListener: () => {} },
      onDetach: { addListener: () => {} },
      attach: async () => {},
      detach: async () => {},
      sendCommand: async (_target, method, params) => {
        sent.push({ method, params });
        return {};
      },
    },
    tabs: {
      onRemoved: { addListener: () => {} },
    },
  };

  await withGlobals({ chrome: chromeMock }, async () => {
    const cdp = new CdpManager({ sleepFn, rng });
    cdp.attachedTabs.add(7);
    cdp.lastPointerByTab.set(7, { x: 120, y: 180 });

    const xProfile = getSiteMotionProfile("https://x.com/home");

    // 1) dispatchClick with humanMotion: true -> multi-step Bézier mouseMoved + hover pause + realistic hold + release
    sent.length = 0;
    sleeps.length = 0;
    const clickRes = await cdp.dispatchClick(7, 460, 390, { humanMotion: true, siteProfile: xProfile });
    assert.equal(clickRes.dialogOpened, false);

    const moves = sent.filter((s) => s.method === "Input.dispatchMouseEvent" && s.params.type === "mouseMoved");
    const presses = sent.filter((s) => s.method === "Input.dispatchMouseEvent" && s.params.type === "mousePressed");
    const releases = sent.filter((s) => s.method === "Input.dispatchMouseEvent" && s.params.type === "mouseReleased");
    assert.ok(moves.length >= 12, `expected multi-step Bézier glide, got ${moves.length} mouseMoved events`);
    assert.equal(moves[moves.length - 1].params.x, 460);
    assert.equal(moves[moves.length - 1].params.y, 390);
    assert.equal(presses.length, 1);
    assert.equal(releases.length, 1);
    // Final sleep is the mousePressed -> mouseReleased hold (65..125 ms on gentle profile)
    const holdMs = sleeps[sleeps.length - 1];
    assert.ok(holdMs >= 65 && holdMs <= 125, `expected realistic mouse hold in [65, 125]ms, got ${holdMs}`);
    // Pre-click hover settle pause right before hold
    const hoverPauseMs = sleeps[sleeps.length - 2];
    assert.ok(hoverPauseMs >= 55 && hoverPauseMs <= 125, `expected hover settle in [55, 125]ms, got ${hoverPauseMs}`);
    assert.deepEqual(cdp.lastPointerByTab.get(7), { x: 460, y: 390 });

    // 2) dispatchHover with humanMotion: true -> smooth Bézier glide from lastPointerByTab
    sent.length = 0;
    sleeps.length = 0;
    await cdp.dispatchHover(7, 810, 260, { humanMotion: true });
    const hoverMoves = sent.filter((s) => s.method === "Input.dispatchMouseEvent" && s.params.type === "mouseMoved");
    assert.ok(hoverMoves.length >= 10, `expected Bézier hover glide, got ${hoverMoves.length} moves`);
    assert.deepEqual(cdp.lastPointerByTab.get(7), { x: 810, y: 260 });

    // 3) dispatchScroll with humanMotion: true -> realistic cursor point (not 0,0 or dead center) + exact-sum momentum ticks
    sent.length = 0;
    sleeps.length = 0;
    cdp.lastPointerByTab.delete(7);
    const scrollRes = await cdp.dispatchScroll(7, 0, 640, { humanMotion: true });
    assert.equal(scrollRes.dialogOpened, false);
    const wheels = sent.filter((s) => s.method === "Input.dispatchMouseEvent" && s.params.type === "mouseWheel");
    assert.ok(wheels.length >= 8 && wheels.length <= 18, `expected 8-18 wheel ticks, got ${wheels.length}`);
    const totalWheelX = wheels.reduce((acc, e) => acc + e.params.deltaX, 0);
    const totalWheelY = wheels.reduce((acc, e) => acc + e.params.deltaY, 0);
    assert.equal(totalWheelX, 0);
    assert.equal(totalWheelY, 640);
    assert.ok(wheels[0].params.x > 0 && wheels[0].params.y > 0, "scroll cursor must never be (0, 0)");
    assert.ok(
      wheels[0].params.x !== 640 || wheels[0].params.y !== 400,
      "scroll cursor should not default to dead viewport center"
    );

    // 4) typeText with humanMotion: true -> paced per-char keyDown/keyUp for ASCII + insertText for emoji
    sent.length = 0;
    sleeps.length = 0;
    const typeRes = await cdp.typeText(7, "Hi, X! 🚀", { humanMotion: true });
    assert.equal(typeRes.dialogOpened, false);
    assert.equal(typeRes.mode, "keystrokes");
    const keyDowns = sent.filter((s) => s.method === "Input.dispatchKeyEvent" && s.params.type === "keyDown");
    const keyUps = sent.filter((s) => s.method === "Input.dispatchKeyEvent" && s.params.type === "keyUp");
    const inserts = sent.filter((s) => s.method === "Input.insertText");
    assert.equal(keyDowns.length, 7, "expected 7 ASCII keyDown events for 'Hi, X! '");
    assert.equal(keyUps.length, 7, "expected 7 ASCII keyUp events");
    assert.equal(inserts.length, 1, "expected 1 Input.insertText for emoji");
    assert.equal(inserts[0].params.text, "🚀");
    assert.ok(sleeps.length >= 10, `expected paced typing delays, got ${sleeps.length}`);

    // 5) typeText long block (>360 chars) -> chunked Input.insertText fallback
    sent.length = 0;
    const bigText = "Smooth browser automation makes feeds feel responsive. ".repeat(10);
    assert.ok(bigText.length > 360);
    const chunkRes = await cdp.typeText(7, bigText, { humanMotion: true });
    assert.equal(chunkRes.mode, "chunked");
    const chunkInserts = sent.filter((s) => s.method === "Input.insertText");
    assert.ok(chunkInserts.length >= 4);
    assert.equal(chunkInserts.map((c) => c.params.text).join(""), bigText);

    // 6) detach cleans up lastPointerByTab & motionPacer
    await cdp.detach(7);
    assert.equal(cdp.lastPointerByTab.has(7), false);
    assert.equal(cdp.motionPacer.getPointer(7), null);
  });

  // 7) fallbackDomScrollInPage animates smoothly across multiple RAF frames with ease-out cubic momentum!
  const scrollCalls = [];
  let fakeNow = 1000;
  const fakeWindow = {
    scrollBy: ({ left, top }) => scrollCalls.push({ left, top }),
    getComputedStyle: () => ({ overflowY: "visible", overflowX: "visible" }),
  };
  const fakeDocument = {
    visibilityState: "visible",
    defaultView: fakeWindow,
    documentElement: {},
    body: {},
    elementFromPoint: () => null,
  };
  await withGlobals(
    {
      window: fakeWindow,
      document: fakeDocument,
      requestAnimationFrame: (cb) => {
        setTimeout(() => {
          fakeNow += 16;
          cb(fakeNow);
        }, 0);
        return 1;
      },
    },
    async () => {
      const animRes = await fallbackDomScrollInPage(400, 300, 0, 640, {
        humanMotion: true,
        exact: true,
        minDurationMs: 320,
        maxDurationMs: 380,
      });
      assert.equal(animRes.ok, true);
      assert.equal(animRes.animated, true);
      assert.ok(animRes.frames >= 16, `expected >= 16 RAF frames, got ${animRes.frames}`);
      assert.ok(scrollCalls.length >= 12, `expected multi-frame scrollBy calls, got ${scrollCalls.length}`);
      const totalDy = scrollCalls.reduce((sum, c) => sum + c.top, 0);
      assert.equal(totalDy, 640, `RAF smooth scroll must sum exactly to 640, got ${totalDy}`);
      // First quarter of frames scrolls more than final quarter (ease-out deceleration)
      const q = Math.max(2, Math.floor(scrollCalls.length / 4));
      const early = scrollCalls.slice(0, q).reduce((s, c) => s + c.top, 0);
      const late = scrollCalls.slice(scrollCalls.length - q).reduce((s, c) => s + c.top, 0);
      assert.ok(early > late * 1.5, `expected ease-out cubic deceleration (early=${early}, late=${late})`);

      // Instant fallback executes synchronously in 1 frame
      scrollCalls.length = 0;
      const instRes = fallbackDomScrollInPage(400, 300, 0, 500, { instant: true });
      assert.equal(instRes.animated, false);
      assert.equal(instRes.frames, 1);
      assert.equal(scrollCalls.length, 1);
      assert.equal(scrollCalls[0].top, 500);
    }
  );
});

test("V3.7: tool_executor wires gentle X.com profile (debugger-free RAF scroll + virtualizer settle) and natural click sampling", async () => {
  const rng = mulberry32(707);
  const sleeps = [];
  const scrollArgsSeen = [];
  const clickPoints = [];
  let attachCalls = 0;
  let scrollY = 0;

  const tab = {
    id: 33,
    windowId: 1,
    active: true,
    status: "complete",
    url: "https://x.com/home",
    title: "Home / X",
  };
  const listeners = { message: [] };
  const EXT_ID = "v3-human-motion-ext";

  const chromeMock = {
    runtime: {
      id: EXT_ID,
      onMessage: { addListener: (fn) => listeners.message.push(fn) },
    },
    tabs: {
      get: async () => ({ ...tab }),
      query: async () => [{ ...tab }],
    },
    scripting: {
      executeScript: async ({ func, args }) => {
        if (func.name === "measureScrollStateInPage") {
          return [{ result: { x: 0, y: scrollY, max_scroll_y: 4000, max_scroll_x: 0, scroll_height: 4800, viewport_height: 800, container: "window" } }];
        }
        if (func.name === "fallbackDomScrollInPage") {
          scrollArgsSeen.push(args);
          scrollY += Number(args[3] || 0);
          return [{ result: { ok: true, used_fallback: "window", animated: true, frames: 20 } }];
        }
        if (func.name === "waitForRefSettledInPage") {
          return [{ result: { ok: true, settled: true, waitedMs: 0 } }];
        }
        if (func.name === "resolveAndHighlightRefInPage") {
          return [
            {
              result: {
                ok: true,
                x: 260,
                y: 324,
                box: { left: 200, top: 300, width: 120, height: 48 },
                label: "Like",
                riskText: "Like",
                riskSources: ["Like"],
                bindingHash: "hash_like_1",
              },
            },
          ];
        }
        if (func.name === "verifyRefAtomicInPage") {
          return [{ result: { ok: true } }];
        }
        if (func.name === "armClickReceiptInPage") {
          const token = args[3];
          setTimeout(() => {
            for (const fn of listeners.message) {
              fn({ type: "agy_click_receipt", token, phase: "final", reached: true }, { id: EXT_ID, tab: { id: 33 } });
            }
          }, 0);
          return [{ result: { ok: true, armed: true, opaque: false } }];
        }
        return [{ result: { cssWidth: 1280, cssHeight: 800 } }];
      },
    },
  };

  let clock = 50_000;
  const cdp = {
    attachedTabs: new Set(),
    motionPacer: createTabMotionPacer({
      nowFn: () => clock,
      sleepFn: async (ms) => {
        sleeps.push({ kind: "pace", ms });
        clock += ms;
      },
    }),
    ensureAttached: async () => {
      attachCalls += 1;
      cdp.attachedTabs.add(33);
      return true;
    },
    getPendingDialog: () => null,
    dispatchClick: async (_tabId, x, y, opts) => {
      clickPoints.push({ x, y, opts });
      return { dialogOpened: false };
    },
    waitForActionSettle: async () => ({ settled: true }),
    localNetworkGuard: null,
  };

  await withGlobals({ chrome: chromeMock }, async () => {
    const state = createSwState();
    state.showAgentOverlay = false;
    state.autoGroupTabs = false;
    state.humanMotionEnabled = true;
    state.motionRng = rng;
    state.motionSleepFn = async (ms) => {
      sleeps.push({ kind: "sleep", ms });
      clock += ms;
    };
    const ctx = { state, policy: new ExtensionPolicy({ mode: "autonomous" }), cdp, hub: {} };

    // 1) browser_scroll on x.com stays 100% debugger-free, passes gentle RAF options, and awaits virtualizer settle (240-380ms)
    const scrollOut = await executeTool(ctx, "browser_scroll", { direction: "down", amount: 600 });
    assert.equal(attachCalls, 0, "x.com viewport scroll must stay 100% debugger-free");
    assert.equal(scrollOut.result.moved_y, 600);
    assert.equal(scrollArgsSeen.length, 1);
    const scrollOpts = scrollArgsSeen[0][4];
    assert.equal(scrollOpts.humanMotion, true);
    assert.equal(scrollOpts.instant, false);
    assert.equal(scrollOpts.minDurationMs, 380);
    assert.equal(scrollOpts.maxDurationMs, 680);
    const settleWait = sleeps.find((s) => s.kind === "sleep" && s.ms >= 240 && s.ms <= 380);
    assert.ok(settleWait, `expected x.com virtualizer settle wait in [240, 380]ms, got ${JSON.stringify(sleeps)}`);

    // 2a) Defense-in-depth P0 social-write floor: unapproved "Like" on x.com in autonomous mode MUST request approval
    const unapprovedOut = await executeTool(ctx, "browser_click_ref", { ref_id: "ref_like" });
    assert.equal(unapprovedOut.needsApproval, true, "unapproved social-write click on x.com must require approval");
    assert.equal(clickPoints.length, 0);

    // 2b) Once explicitly approved by the user, browser_click_ref on x.com samples a natural off-center point
    //     strictly inside the button's inner 40% box and enforces x.com's 280ms minActionGapMs pacing floor
    clock += 50; // simulate immediate follow-up
    const clickOut = await executeTool(
      ctx,
      "browser_click_ref",
      { ref_id: "ref_like", _expected_binding_hash: "hash_like_1" },
      { approvedByUser: true }
    );
    assert.equal(clickOut.result.clicked, "ref_like");
    assert.equal(clickPoints.length, 1);
    const clicked = clickPoints[0];
    assert.ok(clicked.x >= 236 && clicked.x <= 284, `natural click x=${clicked.x} outside safe inner 40% [236, 284]`);
    assert.ok(clicked.y >= 314 && clicked.y <= 334, `natural click y=${clicked.y} outside safe inner 40% [314, 334]`);
    assert.ok(clicked.x !== 260 || clicked.y !== 324, "natural click must avoid exact mathematical center (260, 324)");
    assert.equal(clicked.opts.humanMotion, true);
    assert.equal(clicked.opts.siteProfile?.profile, "gentle");

    // Verify natural viewport point helper avoids (0, 0) and dead center
    const vpPt = pickNaturalViewportPoint(1280, 800, { rng });
    assert.ok(vpPt.x > 100 && vpPt.x < 1180 && vpPt.y > 100 && vpPt.y < 700);
    assert.ok(vpPt.x !== 640 || vpPt.y !== 400);
  });
});
