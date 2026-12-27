/**
 * CDP viewport metrics, DPR hint caching, byte-budgeted scaled capture,
 * timeout diagnostics, and viewport / full-page / clipped-zoom screenshots.
 */

import {
  MAX_SCREENSHOT_SHRINKS,
  MIN_CAPTURE_ATTEMPT_MS,
  MIN_SCREENSHOT_SCALE,
  assertScreenshotFits,
  base64ImageDimensions,
  captureTimeoutMs,
  layoutDevicePixelRatio,
  sizeLimitFields,
} from "./constants.js";

export const PATCH_SIZE_PX = 28;
export const GEMINI_VISION_TILE_PX = 768;
export const DEFAULT_JPEG_MAX_BYTES = 1_048_576; // 1 MiB cap
export const JPEG_QUALITY_BACKOFF_LADDER = Object.freeze([78, 65, 50, 35, 22, 12]);

export const SCREENSHOT_DETAIL_PRESETS = Object.freeze({
  low: Object.freeze({
    detail: "low",
    targetMaxSide: 768,
    maxWidth: 768,
    maxBytes: 350_000,
    quality: 72,
    maxPatches: 784, // 28x28 patches (~1 Gemini 768x768 tile = 258 tokens)
  }),
  medium: Object.freeze({
    detail: "medium",
    targetMaxSide: 1024,
    maxWidth: 1024,
    maxBytes: 750_000,
    quality: 78,
    maxPatches: 1350, // fits ~1024x768 (~2 Gemini 768px tiles = 516 tokens)
  }),
  high: Object.freeze({
    detail: "high",
    targetMaxSide: 1280,
    maxWidth: 1280,
    maxBytes: 1_048_576, // 1 MiB cap
    quality: 84,
    maxPatches: 2100, // fits ~1280x960 (~4 Gemini 768px tiles / crisp SoM)
  }),
});

export function resolveScreenshotDetailPreset(detail) {
  const key = typeof detail === "string" ? detail.trim().toLowerCase() : "";
  if (key === "low") return SCREENSHOT_DETAIL_PRESETS.low;
  if (key === "high") return SCREENSHOT_DETAIL_PRESETS.high;
  return SCREENSHOT_DETAIL_PRESETS.medium;
}

export function estimateGeminiVisionTiles(width, height) {
  const w = Math.max(1, Math.round(Number(width) || 1));
  const h = Math.max(1, Math.round(Number(height) || 1));
  return Math.max(1, Math.ceil(w / GEMINI_VISION_TILE_PX) * Math.ceil(h / GEMINI_VISION_TILE_PX));
}

/**
 * Pure Claude-style 28px-aligned patch/tile budget downscaler with adaptive detail presets.
 * Preserves aspect ratio, never upscales beyond CSS dimensions, and aligns downscaled dimensions
 * to 28px patch boundaries while keeping original CSS viewport dimensions intact for coordinate mapping.
 */
export function computePatchBudgetDimensions(cssWidth, cssHeight, opts = {}) {
  const cssW = Math.max(1, Math.round(Number(cssWidth) || 1280));
  const cssH = Math.max(1, Math.round(Number(cssHeight) || 800));
  const preset = resolveScreenshotDetailPreset(opts?.detail);
  const patchSize = Math.max(1, Math.round(Number(opts?.patchSize) || PATCH_SIZE_PX));
  const fullPage = Boolean(opts?.fullPage);
  const alignToPatch = opts?.alignToPatch !== false;

  const explicitMaxWidth =
    opts?.maxWidth != null && Number.isFinite(Number(opts.maxWidth)) && Number(opts.maxWidth) > 0
      ? Math.max(64, Math.round(Number(opts.maxWidth)))
      : null;
  const explicitQuality =
    opts?.quality != null && Number.isFinite(Number(opts.quality)) && Number(opts.quality) > 0
      ? Math.max(12, Math.min(Math.round(Number(opts.quality)), 95))
      : null;
  const explicitMaxBytes =
    opts?.maxBytes != null && Number.isFinite(Number(opts.maxBytes)) && Number(opts.maxBytes) > 0
      ? Math.round(Number(opts.maxBytes))
      : null;

  const targetMaxSide =
    opts?.targetMaxSide != null && Number.isFinite(Number(opts.targetMaxSide)) && Number(opts.targetMaxSide) > 0
      ? Math.max(64, Math.round(Number(opts.targetMaxSide)))
      : preset.targetMaxSide;
  const maxPatches =
    opts?.maxPatches != null && Number.isFinite(Number(opts.maxPatches)) && Number(opts.maxPatches) > 0
      ? Math.round(Number(opts.maxPatches))
      : preset.maxPatches;

  let scale = 1.0;
  if (explicitMaxWidth != null) {
    if (cssW > explicitMaxWidth) {
      scale = explicitMaxWidth / cssW;
    }
  } else if (fullPage) {
    if (cssW > targetMaxSide) {
      scale = targetMaxSide / cssW;
    }
  } else {
    const longestSide = Math.max(cssW, cssH);
    if (longestSide > targetMaxSide) {
      scale = Math.min(scale, targetMaxSide / longestSide);
    }
    const estW = Math.max(1, Math.round(cssW * scale));
    const estH = Math.max(1, Math.round(cssH * scale));
    const estPatches = Math.ceil(estW / patchSize) * Math.ceil(estH / patchSize);
    if (estPatches > maxPatches) {
      scale = Math.min(scale, scale * Math.sqrt(maxPatches / estPatches));
    }
  }

  let targetW = Math.max(1, Math.round(cssW * scale));
  let targetH = Math.max(1, Math.round(cssH * scale));

  if (scale < 1.0 && alignToPatch && explicitMaxWidth == null && targetW >= patchSize && targetH >= patchSize) {
    const landscape = cssW >= cssH;
    if (landscape || fullPage) {
      const alignedW = Math.max(patchSize, Math.floor(targetW / patchSize) * patchSize);
      scale = alignedW / cssW;
      targetW = alignedW;
      targetH = Math.max(1, Math.round(cssH * scale));
    } else {
      const alignedH = Math.max(patchSize, Math.floor(targetH / patchSize) * patchSize);
      scale = alignedH / cssH;
      targetH = alignedH;
      targetW = Math.max(1, Math.round(cssW * scale));
    }
    if (!fullPage) {
      while (
        Math.ceil(targetW / patchSize) * Math.ceil(targetH / patchSize) > maxPatches &&
        targetW > patchSize &&
        targetH > patchSize
      ) {
        if (cssW >= cssH) {
          targetW = Math.max(patchSize, targetW - patchSize);
          scale = targetW / cssW;
          targetH = Math.max(1, Math.round(cssH * scale));
        } else {
          targetH = Math.max(patchSize, targetH - patchSize);
          scale = targetH / cssH;
          targetW = Math.max(1, Math.round(cssW * scale));
        }
      }
    }
  }

  const resolvedMaxBytes =
    explicitMaxBytes != null ? Math.min(explicitMaxBytes, preset.maxBytes) : preset.maxBytes;

  return {
    detail: preset.detail,
    width: targetW,
    height: targetH,
    scale: Number(scale.toFixed(6)),
    targetMaxSide,
    maxWidth: explicitMaxWidth ?? targetW,
    maxBytes: resolvedMaxBytes,
    quality: explicitQuality ?? preset.quality,
    patchSize,
    patchCount: Math.ceil(targetW / patchSize) * Math.ceil(targetH / patchSize),
    estimatedVisionTiles: estimateGeminiVisionTiles(targetW, targetH),
    cssWidth: cssW,
    cssHeight: cssH,
  };
}

export async function getViewportCss(mgr, tabId) {
  mgr._assertNoBlockingDialog(tabId); // the page cannot answer while a dialog is open
  const metrics = await mgr.send(tabId, "Page.getLayoutMetrics");
  const lv = metrics.cssLayoutViewport || metrics.layoutViewport || {};
  const vv = metrics.cssVisualViewport || metrics.visualViewport || null;
  const pinchScale = Number(vv?.scale);
  const isPinchZoomed =
    Number.isFinite(pinchScale) && pinchScale > 1.01 && Number(vv?.clientWidth) > 0 && Number(vv?.clientHeight) > 0;
  const vp = isPinchZoomed ? vv : lv;
  let layoutDpr = layoutDevicePixelRatio(metrics);
  // P1-10: On macOS Retina Chrome, layoutViewport.clientWidth often equals cssLayoutViewport.clientWidth
  // (ratio === 1) while window.devicePixelRatio is 2. Probe window.devicePixelRatio once when ratio === 1
  // and no DPR hint is cached yet so the very first screenshot uses the exact DPR.
  if (layoutDpr === 1 && !mgr._shotDprHints?.has(tabId)) {
    try {
      const ev = await mgr.send(
        tabId,
        "Runtime.evaluate",
        { expression: "Number(window.devicePixelRatio) || 1", returnByValue: true, silent: true },
        { timeoutMs: 1000 }
      );
      const runtimeDpr = Number(ev?.result?.value);
      if (Number.isFinite(runtimeDpr) && runtimeDpr >= 0.25 && runtimeDpr <= 8) {
        layoutDpr = layoutDevicePixelRatio(metrics, runtimeDpr);
      }
    } catch {}
  }
  return {
    cssWidth: Math.round(vp.clientWidth || 1280),
    cssHeight: Math.round(vp.clientHeight || 800),
    pageX: Math.round(vp.pageX ?? lv.pageX ?? 0),
    pageY: Math.round(vp.pageY ?? lv.pageY ?? 0),
    layoutDpr,
    ...(isPinchZoomed ? { visualScale: Math.round(pinchScale * 1000) / 1000 } : {}),
  };
}

// The device pixel ratio to divide clip.scale by: the one an earlier capture of this tab measured, while the
// layout ratio it was measured at still holds (an emulated deviceScaleFactor), else the layout ratio (T3).
export function screenshotDprHint(mgr, tabId, layoutDpr) {
  const hint = mgr._shotDprHints?.get(tabId);
  return hint && hint.layoutDpr === layoutDpr ? hint.dpr : layoutDpr;
}

export function rememberScreenshotDpr(mgr, tabId, layoutDpr, dpr) {
  if (!mgr._shotDprHints) mgr._shotDprHints = new Map();
  if (dpr === layoutDpr) mgr._shotDprHints.delete(tabId);
  else mgr._shotDprHints.set(tabId, { layoutDpr, dpr });
}

/**
 * Capture `clip` (CSS px) at `scale` image pixels per CSS pixel, whatever the device pixel ratio (T3), and at
 * a smaller scale when the base64 would be longer than `maxBytes` (T4). Chrome multiplies clip.scale by the
 * device pixel ratio, so clip.scale = scale / dpr. When the decoded width shows that Chrome used another ratio
 * than `dprHint` (an emulated deviceScaleFactor), it captures once more with the measured ratio.
 */
export async function captureScaled(
  mgr,
  tabId,
  params,
  clip,
  { scale, dprHint = 1, maxBytes = undefined, deadline = Infinity } = {}
) {
  const isJpeg = String(params?.format || "jpeg").toLowerCase() !== "png";
  const effectiveMaxBytes =
    maxBytes === Infinity
      ? Infinity
      : Number(maxBytes) > 0
        ? Number(maxBytes)
        : isJpeg
          ? DEFAULT_JPEG_MAX_BYTES
          : Infinity;
  let dpr = dprHint > 0 ? dprHint : 1;
  let cur = scale;
  let curQuality = isJpeg
    ? Math.max(12, Math.min(95, Math.round(Number(params?.quality ?? 78) || 78)))
    : null;
  let dprChecked = false;
  let shrinks = 0;
  let qualitySteps = 0;
  for (;;) {
    // A5: a time limit that fits this image, inside the caller's deadline
    const fitted = captureTimeoutMs(clip.width * cur, clip.height * cur);
    const left = deadline - Date.now();
    if (left < MIN_CAPTURE_ATTEMPT_MS) {
      throw await mgr._captureTimeoutError(tabId, clip, cur, null);
    }
    const timeoutMs = Math.min(fitted, left);
    const sendParams = isJpeg
      ? { ...params, quality: curQuality, clip: { ...clip, scale: cur / dpr } }
      : { ...params, clip: { ...clip, scale: cur / dpr } };
    let shot;
    try {
      shot = await mgr.send(tabId, "Page.captureScreenshot", sendParams, { timeoutMs });
    } catch (err) {
      if (/timed out after/i.test(String(err?.message || ""))) {
        throw await mgr._captureTimeoutError(tabId, clip, cur, timeoutMs);
      }
      throw err;
    }
    const b64 = shot?.data || "";
    const dims = base64ImageDimensions(b64);
    if (!dprChecked) {
      dprChecked = true;
      const wantW = Math.max(1, Math.round(clip.width * cur));
      if (dims && Math.abs(dims.width - wantW) > 2) {
        const measured = dims.width / (clip.width * (cur / dpr));
        if (Number.isFinite(measured) && measured >= 0.25 && measured <= 8 && Math.abs(measured - dpr) > 0.01) {
          dpr = Math.round(measured * 1000) / 1000;
          continue;
        }
      }
    }
    if (b64.length > effectiveMaxBytes) {
      if (isJpeg) {
        const nextQuality = JPEG_QUALITY_BACKOFF_LADDER.find((q) => q < curQuality);
        if (nextQuality !== undefined) {
          curQuality = nextQuality;
          qualitySteps += 1;
          continue;
        }
      }
      if (shrinks < MAX_SCREENSHOT_SHRINKS && cur > MIN_SCREENSHOT_SCALE) {
        shrinks += 1;
        cur = Math.max(MIN_SCREENSHOT_SCALE, cur * Math.sqrt(effectiveMaxBytes / b64.length) * 0.9);
        continue;
      }
    }
    return {
      b64,
      dims,
      scale: cur,
      dpr,
      shrinks,
      ...(isJpeg ? { quality: curQuality, qualitySteps } : {}),
    };
  }
}

/**
 * A5: the error for a screenshot that ran out of time (timeoutMs) or out of the caller's time budget (null). It names
 * the image and, for a tab that is not the visible tab of its window, says so: Chrome draws a background tab only
 * now and then, so capturing one can take seconds or longer whatever its size.
 */
export async function captureTimeoutError(_mgr, tabId, clip, scale, timeoutMs) {
  let background = false;
  try {
    const tab = await chrome.tabs.get(tabId);
    background = tab?.active === false;
    if (!background && typeof tab?.windowId === "number" && chrome.windows?.get) {
      background = (await chrome.windows.get(tab.windowId))?.state === "minimized";
    }
  } catch {}
  const what = `${Math.round(clip.width)}x${Math.round(clip.height)} CSS px at scale ${Number(scale).toFixed(2)}`;
  const when =
    timeoutMs == null
      ? "before the time left for this tool call ran out"
      : `within ${Math.round(timeoutMs / 1000)} s`;
  return new Error(
    `The screenshot (${what}) did not finish ${when}. ` +
      (background
        ? "This tab is not the visible tab of its window, and Chrome draws background tabs only now and then, so " +
          "capturing them can be slow: switch to it with browser_switch_tab and retry. "
        : "The page may be busy: retry. ") +
      "A smaller scale, format='jpeg' or a viewport screenshot (not full_page) is faster."
  );
}

export async function captureScreenshot(
  mgr,
  tabId,
  {
    quality = null,
    maxWidth = null,
    detail = null,
    explicitDetail = undefined,
    fullPage = false,
    clipBox = null,
    scale = null,
    format = "jpeg",
    maxBytes = null,
    timeBudgetMs = null,
  } = {}
) {
  mgr._assertNoBlockingDialog(tabId); // the page cannot answer while a dialog is open
  const deadline = Number(timeBudgetMs) > 0 ? Date.now() + Number(timeBudgetMs) : Infinity;
  const metrics = await mgr.send(tabId, "Page.getLayoutMetrics");
  const lv = metrics.cssLayoutViewport || metrics.layoutViewport || {};
  const vv = metrics.cssVisualViewport || metrics.visualViewport || null;
  const cs = metrics.cssContentSize || metrics.contentSize || {};
  const pinchScale = Number(vv?.scale);
  const isPinchZoomed =
    Number.isFinite(pinchScale) && pinchScale > 1.01 && Number(vv?.clientWidth) > 0 && Number(vv?.clientHeight) > 0;
  const cssWidth = Math.round(lv.clientWidth || 1280);
  const cssHeight = Math.round(lv.clientHeight || 800);
  const pageX = Math.round(lv.pageX || 0);
  const pageY = Math.round(lv.pageY || 0);
  const layoutDpr = layoutDevicePixelRatio(metrics);

  const userScale =
    typeof scale === "number" && Number.isFinite(scale) && scale > 0
      ? Math.max(0.1, Math.min(scale, 1.0))
      : null;
  const fmt = String(format || "jpeg").toLowerCase() === "png" ? "png" : "jpeg";
  const mimeType = fmt === "png" ? "image/png" : "image/jpeg";
  const rawDetail = typeof detail === "string" ? detail.trim().toLowerCase() : "";
  const normalizedDetail =
    rawDetail === "low" || rawDetail === "medium" || rawDetail === "high" ? rawDetail : null;

  // Scale directly in Blink/Skia via CDP `clip.scale` so the MV3 SW avoids decoding huge RGBA bitmaps
  let targetCssW = cssWidth;
  let targetCssH = cssHeight;
  let clipX = pageX;
  let clipY = pageY;
  let captureBeyondViewport = false;
  let clampedClipCss = null;
  if (clipBox && clipBox.width > 4 && clipBox.height > 4) {
    const rawLeft = Number(clipBox.left ?? clipBox.x) || 0;
    const rawTop = Number(clipBox.top ?? clipBox.y) || 0;
    const rawRight = rawLeft + Number(clipBox.width);
    const rawBottom = rawTop + Number(clipBox.height);
    const visLeft = Math.max(0, Math.min(Math.max(0, cssWidth - 4), rawLeft));
    const visTop = Math.max(0, Math.min(Math.max(0, cssHeight - 4), rawTop));
    const visRight = Math.max(visLeft + 4, Math.min(cssWidth, rawRight));
    const visBottom = Math.max(visTop + 4, Math.min(cssHeight, rawBottom));
    clipX = Math.max(0, pageX + visLeft);
    clipY = Math.max(0, pageY + visTop);
    targetCssW = Math.max(4, visRight - visLeft);
    targetCssH = Math.max(4, visBottom - visTop);
    clampedClipCss = {
      x: visLeft,
      y: visTop,
      width: targetCssW,
      height: targetCssH,
    };
  } else if (fullPage) {
    clipX = 0;
    clipY = 0;
    targetCssW = Math.max(cssWidth, Math.round(cs.width || cssWidth));
    targetCssH = Math.min(16000, Math.max(cssHeight, Math.round(cs.height || cssHeight)));
    captureBeyondViewport = true;
  } else if (isPinchZoomed) {
    clipX = Math.max(0, Math.round(vv.pageX ?? pageX));
    clipY = Math.max(0, Math.round(vv.pageY ?? pageY));
    targetCssW = Math.max(4, Math.round(vv.clientWidth));
    targetCssH = Math.max(4, Math.round(vv.clientHeight));
  }

  let capScale;
  let clampedQuality;
  let budget;
  const isExplicitDetail =
    explicitDetail !== undefined ? Boolean(explicitDetail) : Boolean(normalizedDetail);
  if (normalizedDetail) {
    const patchPlan = computePatchBudgetDimensions(targetCssW, targetCssH, {
      detail: normalizedDetail,
      maxWidth: maxWidth != null ? Number(maxWidth) : undefined,
      quality: quality != null ? Number(quality) : undefined,
      maxBytes: Number(maxBytes) > 0 ? Number(maxBytes) : undefined,
      fullPage: Boolean(fullPage),
    });
    capScale = patchPlan.scale;
    clampedQuality = patchPlan.quality;
    const applyPresetCap = isExplicitDetail || (fmt === "jpeg" && !fullPage);
    budget = applyPresetCap
      ? patchPlan.maxBytes
      : Number(maxBytes) > 0
        ? Number(maxBytes)
        : Infinity;
  } else {
    const capW = Math.max(64, Number(maxWidth || 1440));
    capScale = targetCssW > capW ? capW / targetCssW : 1.0;
    clampedQuality = Math.max(12, Math.min(Number(quality || 85), 95));
    budget =
      Number(maxBytes) > 0
        ? Number(maxBytes)
        : fmt === "jpeg" && !fullPage
          ? DEFAULT_JPEG_MAX_BYTES
          : Infinity;
  }

  const captureParams = {
    format: fmt,
    ...(fmt === "jpeg" ? { quality: clampedQuality } : {}),
    fromSurface: true,
    ...(captureBeyondViewport ? { captureBeyondViewport: true } : {}),
  };

  const requestedScale = userScale != null ? Math.min(userScale, capScale) : capScale;
  // Chrome renders the clip at clip.scale x device pixel ratio; _captureScaled divides the ratio out (T3),
  // backs off JPEG quality and shrinks scale until the image fits the byte budget (T4).
  const cap = await mgr._captureScaled(
    tabId,
    captureParams,
    { x: clipX, y: clipY, width: targetCssW, height: targetCssH },
    { scale: requestedScale, dprHint: mgr._screenshotDprHint(tabId, layoutDpr), maxBytes: budget, deadline }
  );
  mgr._rememberScreenshotDpr(tabId, layoutDpr, cap.dpr);
  let b64 = cap.b64;
  const wantW = Math.max(1, Math.round(targetCssW * cap.scale));
  let outW = cap.dims ? cap.dims.width : wantW;
  let outH = cap.dims ? cap.dims.height : Math.max(1, Math.round(targetCssH * cap.scale));
  const finalQuality = cap.quality ?? clampedQuality;

  // Chrome still returned more pixels than asked for: downscale in the worker (needs a full decode).
  if (b64) {
    const needsDownscale = outW > wantW + 2;
    if (
      needsDownscale &&
      typeof createImageBitmap === "function" &&
      typeof OffscreenCanvas === "function"
    ) {
      let bitmap = null;
      try {
        const binary = atob(b64);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
        const blob = new Blob([bytes], { type: mimeType });
        bitmap = await createImageBitmap(blob);
        outW = bitmap.width;
        outH = bitmap.height;
        const postCap = outW > wantW ? wantW / outW : 1.0;
        if (postCap < 0.98) {
          const nextW = Math.max(1, Math.round(outW * postCap));
          const nextH = Math.max(1, Math.round(outH * postCap));
          const canvas = new OffscreenCanvas(nextW, nextH);
          const ctx = canvas.getContext("2d");
          ctx.drawImage(bitmap, 0, 0, nextW, nextH);
          const scaledBlob = await canvas.convertToBlob(
            fmt === "png" ? { type: "image/png" } : { type: "image/jpeg", quality: finalQuality / 100 }
          );
          const buf = new Uint8Array(await scaledBlob.arrayBuffer());
          let str = "";
          const chunk = 8192;
          for (let i = 0; i < buf.length; i += chunk) {
            str += String.fromCharCode(...buf.subarray(i, i + chunk));
          }
          b64 = btoa(str);
          outW = nextW;
          outH = nextH;
        }
      } catch {
        // Keep CDP-captured image & header-parsed dimensions if SW canvas fails
      } finally {
        try {
          bitmap?.close();
        } catch {}
      }
    }
  }

  assertScreenshotFits(b64, budget);
  // Image pixels per CSS pixel as delivered, so a point read off the image maps back to the page (T3)
  const appliedScale = outW / Math.max(1, targetCssW);
  const reportedVpW = isPinchZoomed ? Math.round(vv.clientWidth) : cssWidth;
  const reportedVpH = isPinchZoomed ? Math.round(vv.clientHeight) : cssHeight;
  return {
    image_base64: b64,
    mime_type: mimeType,
    full_page: Boolean(fullPage),
    scale: Number(appliedScale.toFixed(3)),
    device_pixel_ratio: cap.dpr,
    viewport: { css_width: reportedVpW, css_height: reportedVpH },
    image_size: { width: outW, height: outH },
    ...(clampedClipCss ? { clip_css: clampedClipCss } : {}),
    ...(normalizedDetail ? { detail: normalizedDetail } : {}),
    estimated_vision_tiles: estimateGeminiVisionTiles(outW, outH),
    ...(cap.qualitySteps > 0 ? { quality: finalQuality } : {}),
    ...(cap.shrinks > 0 ? sizeLimitFields(requestedScale, appliedScale, b64.length, budget) : {}),
  };
}

export async function captureZoomScreenshot(
  mgr,
  tabId,
  {
    x0,
    y0,
    x1,
    y1,
    coordinateSpace = "normalized_1000",
    scale = 2.0,
    format = "jpeg",
    maxWidth = 1440,
    maxBytes = null,
    timeBudgetMs = null,
  } = {}
) {
  const deadline = Number(timeBudgetMs) > 0 ? Date.now() + Number(timeBudgetMs) : Infinity;
  const { cssWidth, cssHeight, pageX, pageY, layoutDpr } = await mgr.getViewportCss(tabId);
  const budget = Number(maxBytes) > 0 ? Number(maxBytes) : Infinity;
  let left = Number(x0);
  let top = Number(y0);
  let right = Number(x1);
  let bottom = Number(y1);

  if (coordinateSpace !== "css_pixels") {
    left = (left / 1000) * cssWidth;
    right = (right / 1000) * cssWidth;
    top = (top / 1000) * cssHeight;
    bottom = (bottom / 1000) * cssHeight;
  }

  const clipX = Math.max(0, Math.min(cssWidth - 1, Math.min(left, right)));
  const clipY = Math.max(0, Math.min(cssHeight - 1, Math.min(top, bottom)));
  const maxW = Math.max(1, cssWidth - clipX);
  const maxH = Math.max(1, cssHeight - clipY);
  const clipW = Math.min(maxW, Math.max(20, Math.abs(right - left)));
  const clipH = Math.min(maxH, Math.max(20, Math.abs(bottom - top)));
  const capW = Math.max(256, Number(maxWidth || 1440));
  const clampedScale = Math.max(1.0, Math.min(Number(scale || 2.0), 3.0, capW / Math.max(1, clipW)));
  const fmt = String(format || "jpeg").toLowerCase() === "png" ? "png" : "jpeg";
  const mimeType = fmt === "png" ? "image/png" : "image/jpeg";

  // Same device pixel ratio correction (T3) and byte budget (T4) as captureScreenshot
  const cap = await mgr._captureScaled(
    tabId,
    { format: fmt, ...(fmt === "jpeg" ? { quality: 90 } : {}), fromSurface: true },
    { x: pageX + clipX, y: pageY + clipY, width: clipW, height: clipH },
    { scale: clampedScale, dprHint: mgr._screenshotDprHint(tabId, layoutDpr), maxBytes: budget, deadline }
  );
  mgr._rememberScreenshotDpr(tabId, layoutDpr, cap.dpr);
  let b64 = cap.b64;
  // A crop wider than maxWidth stays at scale 1.0 in Chrome and is narrowed to maxWidth here
  const wantW = Math.max(1, Math.min(capW, Math.round(clipW * cap.scale)));
  let outW = cap.dims ? cap.dims.width : wantW;
  let outH = cap.dims ? cap.dims.height : Math.max(1, Math.round(clipH * cap.scale));
  if (b64) {
    if (outW > wantW + 2 && typeof createImageBitmap === "function" && typeof OffscreenCanvas === "function") {
      let bitmap = null;
      try {
        const binary = atob(b64);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
        bitmap = await createImageBitmap(new Blob([bytes], { type: mimeType }));
        const postCap = wantW / Math.max(1, bitmap.width);
        const nextW = Math.max(1, Math.round(bitmap.width * postCap));
        const nextH = Math.max(1, Math.round(bitmap.height * postCap));
        const canvas = new OffscreenCanvas(nextW, nextH);
        canvas.getContext("2d").drawImage(bitmap, 0, 0, nextW, nextH);
        const scaledBlob = await canvas.convertToBlob(
          fmt === "png" ? { type: "image/png" } : { type: "image/jpeg", quality: 0.9 }
        );
        const buf = new Uint8Array(await scaledBlob.arrayBuffer());
        let str = "";
        for (let i = 0; i < buf.length; i += 8192) {
          str += String.fromCharCode(...buf.subarray(i, i + 8192));
        }
        b64 = btoa(str);
        outW = nextW;
        outH = nextH;
      } catch {
      } finally {
        try {
          bitmap?.close();
        } catch {}
      }
    }
  }

  assertScreenshotFits(b64, budget);
  const appliedScale = outW / Math.max(1, clipW);

  const normX0 = Math.round((clipX / Math.max(1, cssWidth)) * 1000);
  const normY0 = Math.round((clipY / Math.max(1, cssHeight)) * 1000);
  const normX1 = Math.round(((clipX + clipW) / Math.max(1, cssWidth)) * 1000);
  const normY1 = Math.round(((clipY + clipH) / Math.max(1, cssHeight)) * 1000);

  return {
    image_base64: b64,
    mime_type: mimeType,
    region_css: {
      x: Math.round(clipX),
      y: Math.round(clipY),
      width: Math.round(clipW),
      height: Math.round(clipH),
    },
    region_normalized_1000: {
      x0: normX0,
      y0: normY0,
      x1: normX1,
      y1: normY1,
    },
    viewport: { css_width: cssWidth, css_height: cssHeight },
    image_size: { width: outW, height: outH },
    scale: Number(appliedScale.toFixed(3)),
    device_pixel_ratio: cap.dpr,
    ...(cap.shrinks > 0 ? sizeLimitFields(clampedScale, appliedScale, b64.length, budget) : {}),
  };
}
