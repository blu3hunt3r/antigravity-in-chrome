/**
 * Smooth, human-paced browser ergonomics & motion engine.
 *
 * Pure, deterministic-testable trajectory, wheel-momentum, typing-cadence,
 * and per-tab pacing generators tuned for modern virtualized SPAs (including
 * x.com, linkedin.com, reddit.com, etc.) and standard web apps.
 *
 * Every stochastic generator accepts an injectable `rng = Math.random` and
 * every timing consumer accepts an injectable `sleepFn` so unit tests stay
 * 100% deterministic and instant.
 */

export const SOCIAL_VIRTUALIZED_HOSTS = Object.freeze([
  "x.com",
  "twitter.com",
  "linkedin.com",
  "instagram.com",
  "threads.net",
  "reddit.com",
  "tiktok.com",
  "facebook.com",
]);

function clamp(val, min, max) {
  return Math.min(max, Math.max(min, val));
}

function lerp(a, b, t) {
  return a + (b - a) * t;
}

function easeInOutCubic(t) {
  const x = clamp(t, 0, 1);
  return x < 0.5 ? 4 * x * x * x : 1 - Math.pow(-2 * x + 2, 3) / 2;
}

function easeOutCubic(t) {
  const x = clamp(t, 0, 1);
  return 1 - Math.pow(1 - x, 3);
}

function nextRand(rng) {
  const r = Number(typeof rng === "function" ? rng() : Math.random());
  if (!Number.isFinite(r)) return 0.5;
  return clamp(r, 0, 1 - 1e-12);
}

/**
 * Bounded Box-Muller Gaussian sample N(0, 1), safe against rng() returning 0 or 1.
 */
function sampleGaussian(rng = Math.random) {
  const u1 = clamp(nextRand(rng), 1e-7, 1 - 1e-7);
  const u2 = nextRand(rng);
  const z = Math.sqrt(-2 * Math.log(u1)) * Math.cos(2 * Math.PI * u2);
  return clamp(Number.isFinite(z) ? z : 0, -2.6, 2.6);
}

function extractHostname(rawUrl) {
  const s = String(rawUrl || "").trim();
  if (!s) return "";
  try {
    const parsed = s.includes("://") ? new URL(s) : new URL(`https://${s}`);
    return String(parsed.hostname || "")
      .toLowerCase()
      .replace(/\.+$/, "");
  } catch {
    return "";
  }
}

/**
 * Resolve whether human motion trajectories and real wall-clock pacing should run.
 * - Real Chrome extension runtime: enabled by default unless explicitly disabled.
 * - Node.js unit test runtime: fast/off by default unless explicitly opted in
 *   (via `explicitHumanMotion: true` or `stateHumanMotionEnabled: true`) so
 *   existing mocked unit tests stay instant and deterministic.
 */
export function resolveHumanMotionMode({
  explicitHumanMotion,
  stateHumanMotionEnabled,
  fast,
  sleepFn,
} = {}) {
  const inNode = typeof process !== "undefined" && Boolean(process?.versions?.node);
  const isNodeTestEnv = inNode && process?.env?.NODE_ENV === "test";
  const hasRealBrowser = !inNode && typeof chrome !== "undefined" && Boolean(chrome?.runtime?.id);

  let enabled;
  if (typeof explicitHumanMotion === "boolean") {
    enabled = explicitHumanMotion;
  } else if (typeof stateHumanMotionEnabled === "boolean") {
    enabled = stateHumanMotionEnabled;
  } else {
    enabled = hasRealBrowser;
  }

  const isFast =
    fast === true ||
    (fast !== false && typeof sleepFn !== "function" && (inNode || isNodeTestEnv));

  return {
    enabled,
    fast: isFast,
    inNode,
    hasRealBrowser,
  };
}

/**
 * Returns true if the URL belongs to a virtualized social SPA host where
 * smooth momentum scrolling, virtualizer settle waits, and polite inter-action
 * pacing keep feeds and React/Draft.js/Lexical composers responsive.
 */
export function isSocialVirtualizedHost(url) {
  const host = extractHostname(url);
  if (!host) return false;
  return SOCIAL_VIRTUALIZED_HOSTS.some((domain) => host === domain || host.endsWith(`.${domain}`));
}

/**
 * Returns the motion & pacing profile tuned for a given page URL.
 * - Virtualized social SPAs -> "gentle" profile (richer momentum, virtualizer settle, 280ms pacing floor)
 * - Standard web apps       -> "natural" profile (crisp smooth glide & scroll, 80ms pacing floor)
 */
export function getSiteMotionProfile(url) {
  if (isSocialVirtualizedHost(url)) {
    return {
      profile: "gentle",
      isSocialVirtualized: true,
      minActionGapMs: 280,
      scroll: {
        minTicks: 16,
        maxTicks: 24,
        minDurationMs: 380,
        maxDurationMs: 680,
        tickDelayMinMs: 18,
        tickDelayMaxMs: 28,
        varianceRatio: 0.06,
        settleMinMs: 240,
        settleMaxMs: 380,
        virtualizerSettle: true,
      },
      pointer: {
        minSteps: 14,
        maxSteps: 26,
        bowMin: 0.05,
        bowMax: 0.12,
        hoverSettleMinMs: 55,
        hoverSettleMaxMs: 125,
        mouseHoldMinMs: 65,
        mouseHoldMaxMs: 125,
      },
      typing: {
        baseWpm: 64,
        maxHumanChars: 360,
      },
    };
  }

  return {
    profile: "natural",
    isSocialVirtualized: false,
    minActionGapMs: 80,
    scroll: {
      minTicks: 8,
      maxTicks: 14,
      minDurationMs: 180,
      maxDurationMs: 340,
      tickDelayMinMs: 14,
      tickDelayMaxMs: 24,
      varianceRatio: 0.04,
      settleMinMs: 60,
      settleMaxMs: 110,
      virtualizerSettle: false,
    },
    pointer: {
      minSteps: 10,
      maxSteps: 22,
      bowMin: 0.04,
      bowMax: 0.1,
      hoverSettleMinMs: 40,
      hoverSettleMaxMs: 95,
      mouseHoldMinMs: 55,
      mouseHoldMaxMs: 110,
    },
    typing: {
      baseWpm: 72,
      maxHumanChars: 360,
    },
  };
}

/**
 * Sample a Gaussian-like natural click point inside the safe inner 40% of an
 * element's CSS bounding box (accepts `{ x, y, width, height }` or
 * `{ left, top, width, height }`).
 *
 * Clamps at least `minEdgePad` (default 3px) inside edges when width > 10 /
 * height > 10 and avoids landing on the exact mathematical center repeatedly.
 */
export function sampleNaturalClickPoint(box, { rng = Math.random, innerRatio = 0.4, minEdgePad = 3 } = {}) {
  if (!box || typeof box !== "object") return null;
  const bx = Number.isFinite(Number(box.x)) ? Number(box.x) : Number(box.left);
  const by = Number.isFinite(Number(box.y)) ? Number(box.y) : Number(box.top);
  const bw = Number(box.width);
  const bh = Number(box.height);
  if (!Number.isFinite(bx) || !Number.isFinite(by) || !Number.isFinite(bw) || !Number.isFinite(bh) || bw <= 0 || bh <= 0) {
    return null;
  }

  const ratio = clamp(Number(innerRatio) || 0.4, 0.1, 0.85);
  const cx = bx + bw / 2;
  const cy = by + bh / 2;

  const naturalPadX = (bw * (1 - ratio)) / 2;
  const naturalPadY = (bh * (1 - ratio)) / 2;
  const edgePadX = bw > 10 ? Math.max(minEdgePad, naturalPadX) : Math.max(0.5, Math.min(bw * 0.35, naturalPadX));
  const edgePadY = bh > 10 ? Math.max(minEdgePad, naturalPadY) : Math.max(0.5, Math.min(bh * 0.35, naturalPadY));

  const minX = Math.min(cx, bx + edgePadX);
  const maxX = Math.max(cx, bx + bw - edgePadX);
  const minY = Math.min(cy, by + edgePadY);
  const maxY = Math.max(cy, by + bh - edgePadY);

  const spanX = maxX - minX;
  const spanY = maxY - minY;
  const sigmaX = spanX / 4.2;
  const sigmaY = spanY / 4.2;

  let px = clamp(cx + sampleGaussian(rng) * sigmaX, minX, maxX);
  let py = clamp(cy + sampleGaussian(rng) * sigmaY, minY, maxY);

  // Gently nudge off exact mathematical center when the safe inner region has room
  if ((spanX >= 2 || spanY >= 2) && Math.abs(px - cx) < 0.75 && Math.abs(py - cy) < 0.75) {
    if (spanX >= 2) {
      const dirX = nextRand(rng) < 0.5 ? -1 : 1;
      const offsetX = clamp(1 + nextRand(rng) * Math.min(3, spanX / 2), 1, spanX / 2);
      px = clamp(cx + dirX * offsetX, minX, maxX);
    }
    if (spanY >= 2) {
      const dirY = nextRand(rng) < 0.5 ? -1 : 1;
      const offsetY = clamp(0.8 + nextRand(rng) * Math.min(2.5, spanY / 2), 0.8, spanY / 2);
      py = clamp(cy + dirY * offsetY, minY, maxY);
    }
  }

  // Round to clean coordinates while guaranteeing we remain strictly inside [minX, maxX] x [minY, maxY]
  // For tiny boxes (<=10px), also keep rounded points inside [bx+1, bx+bw-1] x [by+1, by+bh-1] when the box is >=2px wide/tall.
  const effMinX = bw <= 10 && bw >= 2 ? Math.min(cx, Math.max(minX, bx + 1)) : minX;
  const effMaxX = bw <= 10 && bw >= 2 ? Math.max(cx, Math.min(maxX, bx + bw - 1)) : maxX;
  const effMinY = bh <= 10 && bh >= 2 ? Math.min(cy, Math.max(minY, by + 1)) : minY;
  const effMaxY = bh <= 10 && bh >= 2 ? Math.max(cy, Math.min(maxY, by + bh - 1)) : maxY;

  const intMinX = Math.ceil(effMinX);
  const intMaxX = Math.floor(effMaxX);
  const intMinY = Math.ceil(effMinY);
  const intMaxY = Math.floor(effMaxY);

  const roundInside = (val, lo, hi) => {
    const clamped = clamp(val, lo, hi);
    const rounded = Number(clamped.toFixed(1));
    return rounded >= lo && rounded <= hi ? rounded : clamped;
  };
  let finalX = intMinX <= intMaxX ? clamp(Math.round(px), intMinX, intMaxX) : roundInside(px, effMinX, effMaxX);
  let finalY = intMinY <= intMaxY ? clamp(Math.round(py), intMinY, intMaxY) : roundInside(py, effMinY, effMaxY);

  // If integer rounding snapped right onto exact center and another safe integer exists, step by 1px
  if (finalX === cx && finalY === cy) {
    if (intMaxX - intMinX >= 1) {
      const cand = nextRand(rng) < 0.5 ? finalX - 1 : finalX + 1;
      finalX = cand >= intMinX && cand <= intMaxX ? cand : finalX === intMinX ? finalX + 1 : finalX - 1;
    } else if (intMaxY - intMinY >= 1) {
      const cand = nextRand(rng) < 0.5 ? finalY - 1 : finalY + 1;
      finalY = cand >= intMinY && cand <= intMaxY ? cand : finalY === intMinY ? finalY + 1 : finalY - 1;
    }
  }

  return { x: finalX, y: finalY };
}

/**
 * Pick a realistic in-viewport cursor anchor point for wheel scrolling so
 * events never originate at (0, 0) or dead center repeatedly.
 */
export function pickNaturalViewportPoint(width = 1280, height = 800, { lastPointer = null, rng = Math.random } = {}) {
  const w = Math.max(120, Math.round(Number(width) || 1280));
  const h = Math.max(120, Math.round(Number(height) || 800));
  const safeMinX = Math.round(w * 0.14);
  const safeMaxX = Math.round(w * 0.86);
  const safeMinY = Math.round(h * 0.16);
  const safeMaxY = Math.round(h * 0.84);

  if (
    lastPointer &&
    Number.isFinite(Number(lastPointer.x)) &&
    Number.isFinite(Number(lastPointer.y)) &&
    lastPointer.x >= safeMinX &&
    lastPointer.x <= safeMaxX &&
    lastPointer.y >= safeMinY &&
    lastPointer.y <= safeMaxY
  ) {
    const dx = Math.round((nextRand(rng) * 2 - 1) * 10);
    const dy = Math.round((nextRand(rng) * 2 - 1) * 10);
    return {
      x: clamp(Math.round(lastPointer.x) + dx, safeMinX, safeMaxX),
      y: clamp(Math.round(lastPointer.y) + dy, safeMinY, safeMaxY),
    };
  }

  // Sample inside the comfortable reading band (avoiding exact viewport center)
  const readingBox = {
    x: Math.round(w * 0.22),
    y: Math.round(h * 0.22),
    width: Math.round(w * 0.56),
    height: Math.round(h * 0.54),
  };
  return sampleNaturalClickPoint(readingBox, { rng, innerRatio: 0.72, minEdgePad: 8 }) || {
    x: Math.round(w * 0.44),
    y: Math.round(h * 0.46),
  };
}

/**
 * Generate a smooth, curved cubic-Bézier pointer trajectory with Fitts's-Law
 * duration, perpendicular bow (4%-12% of distance), ease-in-out cubic velocity
 * profile, and tiny micro-settling near the target.
 *
 * Returns an array of `{ x, y, delayMs }` starting at `from` and ending at `to`.
 */
export function generateBezierPointerPath(
  from,
  to,
  { rng = Math.random, minSteps = 10, maxSteps = 26, bowMin = 0.04, bowMax = 0.12, durationScale = 1 } = {}
) {
  const sx = Number(from?.x ?? 0);
  const sy = Number(from?.y ?? 0);
  const ex = Number(to?.x ?? 0);
  const ey = Number(to?.y ?? 0);

  const dx = ex - sx;
  const dy = ey - sy;
  const dist = Math.hypot(dx, dy);

  const loSteps = Math.max(2, Math.round(Number(minSteps) || 10));
  const hiSteps = Math.max(loSteps, Math.round(Number(maxSteps) || 26));
  const scale = Number.isFinite(Number(durationScale)) && Number(durationScale) > 0 ? Number(durationScale) : 1;

  // Fitts's-Law duration clamped to [110, 360] ms
  const rawDuration = (70 + 65 * Math.log2(dist / 20 + 1)) * scale;
  const totalDurationMs = Math.round(clamp(rawDuration, 110, 360));

  const steps = clamp(
    Math.round(loSteps + (Math.min(dist, 900) / 900) * (hiSteps - loSteps)),
    loSteps,
    hiSteps
  );

  // Unit perpendicular normal for subtle organic bow
  const ux = dist > 1e-6 ? dx / dist : 1;
  const uy = dist > 1e-6 ? dy / dist : 0;
  const nx = -uy;
  const ny = ux;

  const side = nextRand(rng) < 0.5 ? 1 : -1;
  const bowFrac = lerp(clamp(bowMin, 0.01, 0.25), clamp(bowMax, 0.02, 0.3), nextRand(rng));
  const shortScale = dist < 45 ? clamp(dist / 45, 0.25, 1) : 1;
  const bowMag = dist > 2 ? Math.max(1.8, dist * bowFrac * shortScale) : 0;
  const bow = bowMag * side;

  const t1 = lerp(0.24, 0.38, nextRand(rng));
  const t2 = lerp(0.62, 0.78, nextRand(rng));
  const cp1x = sx + dx * t1 + nx * bow * lerp(0.85, 1.15, nextRand(rng));
  const cp1y = sy + dy * t1 + ny * bow * lerp(0.85, 1.15, nextRand(rng));
  const cp2x = sx + dx * t2 + nx * bow * lerp(0.65, 1.05, nextRand(rng));
  const cp2y = sy + dy * t2 + ny * bow * lerp(0.65, 1.05, nextRand(rng));

  // Distribute step delays with slightly gentler launch/settle cadence, summing EXACTLY to totalDurationMs
  const rawWeights = [];
  let weightSum = 0;
  for (let i = 1; i <= steps; i += 1) {
    const u = i / steps;
    const edgeWeight = 1 + 0.35 * Math.abs(2 * u - 1); // slightly slower start & target settle
    const jitter = lerp(0.88, 1.12, nextRand(rng));
    const w = edgeWeight * jitter;
    rawWeights.push(w);
    weightSum += w;
  }

  const delays = [];
  let accDelay = 0;
  for (let i = 0; i < steps; i += 1) {
    const isLast = i === steps - 1;
    const targetAcc = isLast ? totalDurationMs : Math.round((totalDurationMs * (accDelay + rawWeights[i])) / weightSum);
    accDelay += rawWeights[i];
    delays.push(targetAcc);
  }
  // Convert cumulative targets to positive integer per-step delays summing exactly to totalDurationMs
  const minStepMs = Math.max(1, Math.min(4, Math.floor(totalDurationMs / steps)));
  const stepDelays = [];
  let prevCum = 0;
  for (let i = 0; i < steps; i += 1) {
    const minRemaining = (steps - 1 - i) * minStepMs;
    const upper = Math.max(prevCum + minStepMs, totalDurationMs - minRemaining);
    const curCum = i === steps - 1 ? totalDurationMs : clamp(delays[i], prevCum + minStepMs, upper);
    stepDelays.push(Math.max(1, curCum - prevCum));
    prevCum = curCum;
  }
  // Exact residual reconciliation on final step
  const delayTotal = stepDelays.reduce((a, b) => a + b, 0);
  if (delayTotal !== totalDurationMs && stepDelays.length > 0) {
    stepDelays[stepDelays.length - 1] = Math.max(1, stepDelays[stepDelays.length - 1] + (totalDurationMs - delayTotal));
  }

  const path = [{ x: sx, y: sy, delayMs: 0 }];
  for (let i = 1; i <= steps; i += 1) {
    if (i === steps) {
      path.push({ x: ex, y: ey, delayMs: stepDelays[i - 1] });
      continue;
    }
    const u = i / steps;
    const s = easeInOutCubic(u);
    const mt = 1 - s;
    let bx = mt * mt * mt * sx + 3 * mt * mt * s * cp1x + 3 * mt * s * s * cp2x + s * s * s * ex;
    let by = mt * mt * mt * sy + 3 * mt * mt * s * cp1y + 3 * mt * s * s * cp2y + s * s * s * ey;

    // Tiny ±0.8px micro-settling tremor near the target
    if (u > 0.7 && dist > 6) {
      const fade = (1 - u) / 0.3;
      bx += (nextRand(rng) * 2 - 1) * 0.8 * Math.max(0.25, fade);
      by += (nextRand(rng) * 2 - 1) * 0.8 * Math.max(0.25, fade);
    }

    path.push({
      x: Number(bx.toFixed(2)),
      y: Number(by.toFixed(2)),
      delayMs: stepDelays[i - 1],
    });
  }

  return path;
}

/**
 * Break a scroll distance `(deltaX, deltaY)` into a realistic macOS trackpad
 * momentum burst (8–18 ticks by default) following an ease-out cubic
 * deceleration curve whose integer deltas sum EXACTLY to `(Math.round(deltaX), Math.round(deltaY))`.
 */
export function generateWheelMomentumTicks(
  deltaX = 0,
  deltaY = 0,
  { rng = Math.random, minTicks = 8, maxTicks = 18, minDelayMs = 14, maxDelayMs = 26 } = {}
) {
  const targetX = Math.round(Number(deltaX) || 0);
  const targetY = Math.round(Number(deltaY) || 0);
  if (targetX === 0 && targetY === 0) return [];

  const loTicks = Math.max(2, Math.round(Number(minTicks) || 8));
  const hiTicks = Math.max(loTicks, Math.round(Number(maxTicks) || 18));
  const loDelay = Math.max(4, Math.round(Number(minDelayMs) || 14));
  const hiDelay = Math.max(loDelay, Math.round(Number(maxDelayMs) || 26));

  const maxAbs = Math.max(Math.abs(targetX), Math.abs(targetY));
  const magRatio = clamp((maxAbs - 120) / 1100, 0, 1);
  const countJitter = (nextRand(rng) - 0.5) * 0.24;
  const ticks = clamp(Math.round(loTicks + (hiTicks - loTicks) * clamp(magRatio + countJitter, 0, 1)), loTicks, hiTicks);

  // Build ease-out cubic incremental weights with gentle natural variance while staying decelerating
  const incWeights = [];
  let sumW = 0;
  for (let i = 1; i <= ticks; i += 1) {
    const baseInc = easeOutCubic(i / ticks) - easeOutCubic((i - 1) / ticks);
    const variance = lerp(0.93, 1.07, nextRand(rng));
    const w = Math.max(1e-5, baseInc * variance);
    incWeights.push(w);
    sumW += w;
  }

  const cumulative = [];
  let runW = 0;
  for (let i = 0; i < ticks; i += 1) {
    runW += incWeights[i];
    cumulative.push(i === ticks - 1 ? 1 : runW / sumW);
  }

  const out = [];
  let accX = 0;
  let accY = 0;
  for (let i = 0; i < ticks; i += 1) {
    const isLast = i === ticks - 1;
    const nextAccX = isLast ? targetX : Math.round(targetX * cumulative[i]);
    const nextAccY = isLast ? targetY : Math.round(targetY * cumulative[i]);
    const stepX = nextAccX - accX;
    const stepY = nextAccY - accY;
    accX = nextAccX;
    accY = nextAccY;

    const progress = ticks > 1 ? i / (ticks - 1) : 0;
    const baseDelay = lerp(loDelay, hiDelay - 2, progress * 0.65);
    const delayMs = clamp(Math.round(baseDelay + nextRand(rng) * Math.max(2, (hiDelay - loDelay) * 0.45)), loDelay, hiDelay);

    out.push({
      deltaX: stepX,
      deltaY: stepY,
      delayMs,
    });
  }

  return out;
}

const SENTENCE_PUNCT_SET = new Set([".", "!", "?", ",", ";", ":", "\n"]);

/**
 * Generate a human typing schedule.
 * - For interactive strings `<= maxHumanChars` (default 360): per-character
 *   `{ char, delayMs }` with log-normal inter-keystroke jitter (35–105 ms at
 *   68 WPM), longer pauses after spaces (+20–55 ms) and punctuation (+65–140 ms),
 *   and brief cadence breaths every ~18–32 characters (+90–160 ms).
 * - For long blocks `> maxHumanChars`: splits cleanly on natural multi-word
 *   chunk boundaries so long inputs stay responsive while preserving exact text.
 */
export function generateTypingSchedule(text, { rng = Math.random, baseWpm = 68, maxHumanChars = 360 } = {}) {
  const str = String(text ?? "");
  if (!str) return [];

  const chars = Array.from(str);
  const limit = Math.max(16, Math.round(Number(maxHumanChars) || 360));
  const wpm = clamp(Number(baseWpm) || 68, 25, 160);
  const wpmScale = 68 / wpm;

  if (chars.length > limit) {
    // Natural multi-word chunking for long blocks (>360 chars)
    const chunks = [];
    let cursor = 0;
    while (cursor < chars.length) {
      const targetLen = Math.round(lerp(28, 62, nextRand(rng)));
      let end = Math.min(chars.length, cursor + targetLen);
      if (end < chars.length) {
        // Prefer breaking right after a newline or space within lookback window
        let breakAt = -1;
        const lookbackStart = Math.max(cursor + 12, end - 18);
        for (let j = end; j >= lookbackStart; j -= 1) {
          const c = chars[j - 1];
          if (c === "\n" || c === " " || c === "\t") {
            breakAt = j;
            break;
          }
        }
        if (breakAt > cursor) end = breakAt;
      }
      const chunkText = chars.slice(cursor, end).join("");
      const lastCh = chars[end - 1] || "";
      let delayMs = Math.round(lerp(45, 95, nextRand(rng)) * wpmScale);
      if (SENTENCE_PUNCT_SET.has(lastCh)) {
        delayMs += Math.round(lerp(30, 75, nextRand(rng)));
      }
      chunks.push({
        char: chunkText,
        text: chunkText,
        isChunk: true,
        delayMs,
      });
      cursor = end;
    }
    return chunks;
  }

  const minKeyMs = Math.max(20, Math.round(35 * wpmScale));
  const maxKeyMs = Math.max(minKeyMs + 10, Math.round(105 * wpmScale));
  const medianKeyMs = 62 * wpmScale;

  let nextBreathAt = Math.round(lerp(18, 32, nextRand(rng)));
  const schedule = [];

  for (let i = 0; i < chars.length; i += 1) {
    const ch = chars[i];
    const z = clamp(sampleGaussian(rng), -2.2, 2.2);
    let delayMs = clamp(Math.round(medianKeyMs * Math.exp(0.28 * z)), minKeyMs, maxKeyMs);

    if (ch === " ") {
      delayMs += Math.round(lerp(20, 55, nextRand(rng)));
    } else if (SENTENCE_PUNCT_SET.has(ch)) {
      delayMs += Math.round(lerp(65, 140, nextRand(rng)));
    }

    if (i > 0 && i >= nextBreathAt && i < chars.length - 1) {
      delayMs += Math.round(lerp(90, 160, nextRand(rng)));
      nextBreathAt = i + Math.round(lerp(18, 32, nextRand(rng)));
    }

    schedule.push({
      char: ch,
      delayMs,
      isChunk: false,
    });
  }

  return schedule;
}

/**
 * Per-tab non-blocking pacer tracking `lastActionAt` and `lastPointer` per tabId.
 * Enforces `minActionGapMs` between consecutive actions on the same tab and
 * cleans up state cleanly on tab close or debugger detach.
 */
export function createTabMotionPacer({ sleepFn = null, nowFn = () => Date.now() } = {}) {
  const defaultSleep =
    typeof sleepFn === "function"
      ? sleepFn
      : (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const tabState = new Map(); // tabId -> { lastActionAt: number, lastPointer: { x, y } | null, paceChain: Promise<void> }

  function ensureEntry(tabId) {
    let entry = tabState.get(tabId);
    if (!entry) {
      entry = { lastActionAt: 0, lastPointer: null, paceChain: Promise.resolve() };
      tabState.set(tabId, entry);
    }
    return entry;
  }

  return {
    pace(tabId, minActionGapMs = 0, { fast = false, sleepFn: overrideSleep = null } = {}) {
      const gap = Math.max(0, Math.round(Number(minActionGapMs) || 0));
      const entry = ensureEntry(tabId);
      const run = async () => {
        const now = Number(nowFn());
        const elapsed = entry.lastActionAt > 0 ? Math.max(0, now - entry.lastActionAt) : gap;
        const plannedWaitMs = Math.max(0, gap - elapsed);
        let waitedMs = 0;
        if (plannedWaitMs > 0 && !fast) {
          const sleeper = typeof overrideSleep === "function" ? overrideSleep : defaultSleep;
          await sleeper(plannedWaitMs);
          waitedMs = plannedWaitMs;
        }
        entry.lastActionAt = Number(nowFn());
        return { waitedMs, plannedWaitMs };
      };
      const next = entry.paceChain.then(run, run);
      entry.paceChain = next.then(
        () => {},
        () => {}
      );
      return next;
    },

    markAction(tabId) {
      const entry = ensureEntry(tabId);
      entry.lastActionAt = Number(nowFn());
    },

    getLastActionAt(tabId) {
      return tabState.get(tabId)?.lastActionAt || 0;
    },

    getPointer(tabId) {
      const p = tabState.get(tabId)?.lastPointer;
      return p ? { x: p.x, y: p.y } : null;
    },

    setPointer(tabId, x, y) {
      if (!Number.isFinite(Number(x)) || !Number.isFinite(Number(y))) return;
      const entry = ensureEntry(tabId);
      entry.lastPointer = { x: Math.round(Number(x)), y: Math.round(Number(y)) };
    },

    clearTab(tabId) {
      tabState.delete(tabId);
    },

    clearAll() {
      tabState.clear();
    },

    get size() {
      return tabState.size;
    },
  };
}
