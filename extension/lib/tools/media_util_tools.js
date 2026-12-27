/**
 * Screenshots, uploads, diagnostics, emulation, dialogs, waits, downloads, clipboard, and JS eval tools.
 */

import { base64ImageDimensions, listOwnHostsInPage, parseKeyChord, preAttachDialogMessage } from "../cdp.js";
import { sizeLimitFields } from "../cdp/constants.js";
import {
  JPEG_QUALITY_BACKOFF_LADDER,
  computePatchBudgetDimensions,
  estimateGeminiVisionTiles,
  resolveScreenshotDetailPreset,
} from "../cdp/screenshots.js";
import {
  createTab,
  createWindow,
  focusWindow,
  groupTabs,
  navigateTabHistory,
  removeTabs,
  resolvePreferredWindowId,
  shouldEmulateBackgroundFocus,
  ungroupTabs,
  updateTab,
  updateTabGroup,
} from "../chrome_tab_guard.js";
import {
  MAX_OOPIF_FRAMES,
  discoverTabFrames,
  dispatchUnifiedRefAction,
  getTabFrameMeta,
  invokeContentRpc,
  isContentRuntimeAvailable,
  parseFrameRefId,
  readUnifiedMultiFrameSnapshot,
} from "../content_rpc.js";
import {
  createTabMotionPacer,
  getSiteMotionProfile,
  resolveHumanMotionMode,
  sampleNaturalClickPoint,
} from "../human_motion.js";
import { updateAgentOverlayInPage } from "../overlay.js";
import { readPageSelectionInPage } from "../page_picker.js";
import { READ_ONLY_TOOLS, localNetworkVerdict, matchesRiskyAction, matchesSocialWriteAction } from "../policy.js";
import { DEFAULT_HUB_TOOL_TIMEOUT_SECONDS, DEFAULT_MAX_FRAME_BYTES, utf8ByteLength } from "../protocol.js";
import {
  injectImageUploadInPage,
  renderSomOverlayInPage,
  resolveSelectorBoxInPage,
  tagFileInputInPage,
  waitConditionInPage,
} from "../snapshot.js";
import {
  MAX_EVAL_RESULT_CHARS,
  addTurnCreatedTab,
  broadcastToSessionSidepanels,
  broadcastToSidepanels,
  findSessionKeyForChatId,
  persistSessionState,
} from "../sw_state.js";
import {
  CHROME_GROUP_PALETTE,
  broadcastGroupedTabs,
  findSessionKeyByGroupId,
  findWorkspaceScopeByGroupId,
  findWorkspaceScopeByTabId,
  getGroupedTabsContext,
  getSessionTheme,
  highlightWorkingTab,
  isExternalWorkspaceScope,
  rememberOwnedGroup,
  resolveTargetTab,
  resolveWindowAntigravityGroup,
  waitForTabComplete,
} from "../tab_manager.js";
import { getTabRegistry } from "../tab_registry.js";
import {
  APPROVAL_BOUND_TOOLS,
  EMULATION_NETWORK_PRESETS,
  MAX_CLIPBOARD_CHARS,
  MAX_CLIPBOARD_SLOTS,
  approvalTargetSpecs,
  buildGoogleWorkspaceExportTarget,
  clickReceiptVerdict,
  ensureClickReceiptListener,
  expectedApprovalBindings,
  inspectFocusedFieldForTyping,
  isPrintableKeyPress,
  localNavigationStop,
  localNetworkStopError,
  prepareEvaluateExpression,
  randomToken,
  readAxTreeWithoutSecrets,
  refLineBreakSubmits,
  resetTabEmulation,
  sanitizeTabUrlForListing,
  screenshotByteBudget,
  screenshotTimeBudgetMs,
  waitForBlankCommit,
  waitForClickReceipt,
  waitForLoadOrDialog,
} from "./context.js";
import {
  armClickReceiptInPage,
  describeTypingTargetInPage,
  extractStructuredInPage,
  fallbackDomScrollInPage,
  findTextInPage,
  isRefDraggableInPage,
  readPerformanceResourcesInPage,
  readYoutubePlayerCaptionsMainWorld,
  trackTypingTargetInPage,
  waitForRefSettledInPage,
} from "./page_scripts.js";

// C6: Non-mutating pixel redaction layer for browser_take_screenshot,
// browser_zoom_screenshot, and browser_upload_image (no DOM-mutating mask_secrets RPCs).
const withSecretMask = async (_targetTabId, fn) => fn();

export const applyVisualSecretRectMask = async (
  targetTabId,
  shot,
  { clipBox = null, fullPage = false, quality = 85, policy = null } = {}
) => {
  if (
    !shot?.image_base64 ||
    !isContentRuntimeAvailable() ||
    typeof OffscreenCanvas !== "function" ||
    typeof createImageBitmap !== "function"
  ) {
    return shot;
  }
  let foundSecretRects = 0;
  try {
    const [secretInfo, discoveredFrames] = await Promise.all([
      invokeContentRpc(
        targetTabId,
        "collect_secret_rects",
        { fullPage: Boolean(fullPage) },
        { frameId: 0, ensure: true, timeoutMs: 800 }
      ).catch(() => null),
      discoverTabFrames(targetTabId, policy).catch(() => []),
    ]);

    const topScrollX = Number(secretInfo?.scrollX || 0);
    const topScrollY = Number(secretInfo?.scrollY || 0);
    const topAlreadyDocCoords = Boolean(fullPage && secretInfo?.fullPage === true);

    const allRects = [];
    const topRects = Array.isArray(secretInfo?.rects) ? secretInfo.rects : [];
    for (const r of topRects) {
      if (!r || typeof r !== "object") continue;
      if (fullPage && !topAlreadyDocCoords) {
        const rx = Number(r.x ?? r.left);
        const ry = Number(r.y ?? r.top);
        const rw = Number(r.width);
        const rh = Number(r.height);
        if (!Number.isFinite(rx) || !Number.isFinite(ry) || !Number.isFinite(rw) || !Number.isFinite(rh)) {
          continue;
        }
        allRects.push({
          ...r,
          x: rx + topScrollX,
          y: ry + topScrollY,
          left: rx + topScrollX,
          top: ry + topScrollY,
        });
      } else {
        allRects.push(r);
      }
    }

    // Collect secret rects from allowed cross-origin OOPIF child frames and translate them
    // using FRESH `frame_rects` (never stale cached pre-scroll offsets!), injecting OOPIFs
    // with `ensure: true` and consuming each matched iframe rect index once so multiple
    // same-origin iframes (e.g. Stripe card/exp/CVC) never collide on the first rect.
    const topFrame = discoveredFrames.find((f) => f && f.frameId === 0) || null;
    const topOrigin = topFrame?.origin || getTabFrameMeta(targetTabId, 0)?.origin || "";
    const oopifChildren = discoveredFrames
      .filter((f) => {
        if (!f || !Number.isInteger(f.frameId) || f.frameId <= 0) return false;
        if (topOrigin && f.origin && f.origin === topOrigin) return false;
        return true;
      })
      .slice(0, MAX_OOPIF_FRAMES);

    if (oopifChildren.length > 0) {
      const [frRes, childResults] = await Promise.all([
        invokeContentRpc(
          targetTabId,
          "frame_rects",
          { includeOffscreen: Boolean(fullPage) },
          { frameId: 0, ensure: false, timeoutMs: 500 }
        ).catch(() => null),
        Promise.all(
          oopifChildren.map(async (frame) => {
            const childInfo = await invokeContentRpc(
              targetTabId,
              "collect_secret_rects",
              {},
              { frameId: frame.frameId, ensure: true, timeoutMs: 800 }
            ).catch(() => null);
            return { frame, childInfo };
          })
        ),
      ]);
      const topFrameRects = Array.isArray(frRes?.frames) ? frRes.frames : [];
      const usedIdx = new Set();

      for (const { frame, childInfo } of childResults) {
        const childRects = Array.isArray(childInfo?.rects) ? childInfo.rects : [];
        // Always consume matching frame rect slot in discovery order so same-origin
        // siblings stay aligned even if an earlier sibling has no secret fields.
        let matchIdx = -1;
        if (frame.url) {
          matchIdx = topFrameRects.findIndex(
            (fr, idx) => !usedIdx.has(idx) && fr && (fr.src === frame.url || fr.url === frame.url)
          );
        }
        if (matchIdx === -1 && frame.origin) {
          matchIdx = topFrameRects.findIndex(
            (fr, idx) => !usedIdx.has(idx) && fr && fr.origin === frame.origin
          );
        }
        if (matchIdx === -1) continue;
        usedIdx.add(matchIdx);
        if (childRects.length === 0) continue;

        const matched = topFrameRects[matchIdx];
        const rawFx = Number(matched.x ?? matched.left ?? 0);
        const rawFy = Number(matched.y ?? matched.top ?? 0);
        const fw = Number(matched.width ?? 0);
        const fh = Number(matched.height ?? 0);
        if (!Number.isFinite(rawFx) || !Number.isFinite(rawFy)) continue;

        // `frame_rects` are top-frame viewport-relative; translate to document coords when fullPage=true.
        const fx = fullPage ? rawFx + topScrollX : rawFx;
        const fy = fullPage ? rawFy + topScrollY : rawFy;
        for (const cr of childRects) {
          if (!cr || typeof cr !== "object") continue;
          const cx = Number(cr.x ?? cr.left);
          const cy = Number(cr.y ?? cr.top);
          const cw = Number(cr.width);
          const ch = Number(cr.height);
          if (!Number.isFinite(cx) || !Number.isFinite(cy) || !Number.isFinite(cw) || !Number.isFinite(ch)) {
            continue;
          }
          if (cw <= 0 || ch <= 0) continue;
          let left = fx + cx;
          let top = fy + cy;
          let right = left + cw;
          let bottom = top + ch;
          if (fw > 0 && fh > 0) {
            left = Math.max(fx, Math.min(fx + fw, left));
            top = Math.max(fy, Math.min(fy + fh, top));
            right = Math.max(fx, Math.min(fx + fw, right));
            bottom = Math.max(fy, Math.min(fy + fh, bottom));
          }
          if (right - left >= 2 && bottom - top >= 2) {
            allRects.push({
              x: left,
              y: top,
              left,
              top,
              width: right - left,
              height: bottom - top,
            });
          }
        }
      }
    }

    foundSecretRects = allRects.length;
    if (foundSecretRects === 0) return shot;
    const mime = shot.mime_type || "image/jpeg";
    const bin = atob(shot.image_base64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
    let bmp = null;
    try {
      bmp = await createImageBitmap(new Blob([bytes], { type: mime }));
      const canvas = new OffscreenCanvas(bmp.width, bmp.height);
      const g2d = canvas.getContext("2d");
      g2d.drawImage(bmp, 0, 0);
      const clampedClip =
        shot.clip_css && typeof shot.clip_css === "object"
          ? {
              left: Number(shot.clip_css.x ?? shot.clip_css.left ?? 0),
              top: Number(shot.clip_css.y ?? shot.clip_css.top ?? 0),
              width: Number(shot.clip_css.width || 0),
              height: Number(shot.clip_css.height || 0),
            }
          : null;
      const crop =
        shot.region_css && typeof shot.region_css === "object"
          ? shot.region_css
          : shot.crop_css && typeof shot.crop_css === "object"
            ? shot.crop_css
            : null;
      const isZoomRegion = Boolean(!clampedClip && crop && shot.region_css);
      const regionBox =
        clampedClip ||
        (crop
          ? {
              left: Number(crop.x ?? crop.left ?? 0),
              top: Number(crop.y ?? crop.top ?? 0),
              width: Number(crop.width || 0),
              height: Number(crop.height || 0),
            }
          : null) ||
        clipBox;
      const vvOff = secretInfo?.visualViewportOffset;
      const vvScale = Number(vvOff?.scale);
      const hasPinchVvOffset =
        Boolean(vvOff && typeof vvOff === "object") &&
        ((Number.isFinite(vvScale) && vvScale > 1.01) ||
          (vvOff?.scale == null &&
            ((Number.isFinite(Number(vvOff?.left)) && Number(vvOff.left) !== 0) ||
              (Number.isFinite(Number(vvOff?.top)) && Number(vvOff.top) !== 0))));
      const vvOffsetX =
        hasPinchVvOffset && Number.isFinite(Number(vvOff?.left)) ? Number(vvOff.left) : 0;
      const vvOffsetY =
        hasPinchVvOffset && Number.isFinite(Number(vvOff?.top)) ? Number(vvOff.top) : 0;
      const cssOriginX = fullPage
        ? 0
        : regionBox
          ? Number(regionBox.left || 0) + (isZoomRegion ? vvOffsetX : 0)
          : vvOffsetX;
      const cssOriginY = fullPage
        ? 0
        : regionBox
          ? Number(regionBox.top || 0) + (isZoomRegion ? vvOffsetY : 0)
          : vvOffsetY;
      const vpW = Number(
        regionBox?.width ||
          shot.viewport?.css_width ||
          secretInfo?.viewportWidth ||
          secretInfo?.viewport?.width ||
          bmp.width
      );
      const vpH = Number(
        regionBox?.height ||
          shot.viewport?.css_height ||
          secretInfo?.viewportHeight ||
          secretInfo?.viewport?.height ||
          bmp.height
      );
      const scaleX = Number(shot.scale) > 0 ? Number(shot.scale) : bmp.width / Math.max(1, vpW);
      const scaleY =
        Number(shot.scale) > 0 ? Number(shot.scale) : fullPage ? scaleX : bmp.height / Math.max(1, vpH);
      g2d.fillStyle = "#808080";
      let painted = 0;
      for (const r of allRects) {
        const rxCss = Number(r.x ?? r.left);
        const ryCss = Number(r.y ?? r.top);
        const rwCss = Number(r.width);
        const rhCss = Number(r.height);
        if (!Number.isFinite(rxCss) || !Number.isFinite(ryCss) || !Number.isFinite(rwCss) || !Number.isFinite(rhCss)) {
          continue;
        }
        const rx = Math.floor((rxCss - cssOriginX - 2) * scaleX);
        const ry = Math.floor((ryCss - cssOriginY - 2) * scaleY);
        const rw = Math.ceil((rwCss + 4) * scaleX);
        const rh = Math.ceil((rhCss + 4) * scaleY);
        if (rx + rw > 0 && ry + rh > 0 && rx < bmp.width && ry < bmp.height && rw > 0 && rh > 0) {
          const drawX = Math.max(0, rx);
          const drawY = Math.max(0, ry);
          const drawW = Math.min(bmp.width - drawX, rx + rw - drawX);
          const drawH = Math.min(bmp.height - drawY, ry + rh - drawY);
          if (drawW > 0 && drawH > 0) {
            g2d.fillRect(drawX, drawY, drawW, drawH);
            painted += 1;
          }
        }
      }
      if (painted > 0) {
        const isPng = mime === "image/png";
        const maskedBlob = await canvas.convertToBlob(
          isPng
            ? { type: "image/png" }
            : { type: "image/jpeg", quality: Math.max(0.3, Math.min(0.95, Number(quality || 85) / 100)) }
        );
        const buf = new Uint8Array(await maskedBlob.arrayBuffer());
        let outStr = "";
        for (let i = 0; i < buf.length; i += 8192) {
          outStr += String.fromCharCode(...buf.subarray(i, i + 8192));
        }
        shot.image_base64 = btoa(outStr);
        shot.masked_secret_fields = painted;
        shot.redacted_secret_regions = painted;
      }
    } finally {
      try {
        bmp?.close?.();
      } catch {}
    }
  } catch (maskErr) {
    if (foundSecretRects > 0 && shot && typeof shot === "object") {
      shot.secret_redaction_warning = `Failed to apply visual secret redaction to ${foundSecretRects} detected secret field(s): ${
        maskErr instanceof Error ? maskErr.message : String(maskErr)
      }`;
    }
  }
  return shot;
};

export const MEDIA_UTIL_TOOLS = [
  {
    name: "browser_downloads",
    tabBound: false,
    readOnly: false,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: true,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: () => false,
    async execute(runCtx) {
    const { policy, cdp, args } = runCtx;
    if (typeof chrome === "undefined" || !chrome.downloads?.search) {
      return {
        result: {
          ok: false,
          error: "chrome.downloads API is unavailable in this browser context. Ensure the extension has the downloads permission.",
          downloads: [],
        },
        currentUrl: "",
      };
    }
    const action = String(args.action || "list").toLowerCase();
    const searchDownloads = (query) =>
      new Promise((resolve, reject) => {
        try {
          if (chrome.downloads.search.length >= 2) {
            chrome.downloads.search(query, (items) => {
              if (chrome.runtime?.lastError) reject(new Error(chrome.runtime.lastError.message));
              else resolve(Array.isArray(items) ? items : []);
            });
          } else {
            const p = chrome.downloads.search(query);
            if (p && typeof p.then === "function") {
              p.then((items) => resolve(Array.isArray(items) ? items : []), reject);
            } else {
              resolve(Array.isArray(p) ? p : []);
            }
          }
        } catch (err) {
          reject(err);
        }
      });
    const localGuard = cdp?.localNetworkGuard || null;
    const isUrlAllowedForDownload = (u) => {
      if (!u) return true;
      if (!/^https?:\/\//i.test(u) || !policy.validateUrl(u).allowed) return false;
      const lv = localGuard?.verdictFor
        ? localGuard.verdictFor(null, u)
        : localNetworkVerdict(u, {
            isPermitted: (hp) => Boolean(policy?.localNetworkAllowlist?.has?.(hp)),
            blockedPorts: policy?.blockedLoopbackPorts,
          });
      if (lv?.local && (lv.hardBlocked || !lv.permitted)) return false;
      return true;
    };
    const sanitizeDownload = (item) => {
      const rawFile = String(item?.filename || "");
      const basename = rawFile.replace(/\\/g, "/").split("/").filter(Boolean).pop() || "";
      const finalUrl = String(item?.finalUrl || "");
      const initialUrl = String(item?.url || "");
      const rawUrl = finalUrl || initialUrl;
      let safeUrl = "";
      let isRestrictedOrigin = false;
      if (rawUrl) {
        const bothAllowed =
          isUrlAllowedForDownload(rawUrl) &&
          (!initialUrl || initialUrl === rawUrl || isUrlAllowedForDownload(initialUrl));
        if (bothAllowed) {
          safeUrl = sanitizeTabUrlForListing(rawUrl);
        } else {
          safeUrl = "[restricted]";
          isRestrictedOrigin = true;
        }
      }
      const safeFilename = isRestrictedOrigin ? "[restricted]" : basename;
      return {
        id: item?.id,
        filename: safeFilename,
        state: String(item?.state || ""),
        bytesReceived: Number(item?.bytesReceived || 0),
        totalBytes: Number(item?.totalBytes ?? -1),
        mime: String(item?.mime || ""),
        startTime: item?.startTime || null,
        endTime: item?.endTime || null,
        danger: String(item?.danger || "safe"),
        url: safeUrl,
        ...(item?.error ? { error: String(item.error) } : {}),
      };
    };

    if (action === "status") {
      const targetId = args.download_id != null ? Number(args.download_id) : args.id != null ? Number(args.id) : null;
      const items = await searchDownloads(
        Number.isFinite(targetId) ? { id: targetId } : { orderBy: ["-startTime"], limit: 1 }
      );
      return {
        result: {
          ok: true,
          action: "status",
          download: items[0] ? sanitizeDownload(items[0]) : null,
        },
        currentUrl: "",
      };
    }

    if (action === "wait") {
      const timeoutMs = Math.max(200, Math.min(Number(args.timeout_ms ?? args.ms) || 15_000, 60_000));
      const targetId = args.download_id != null ? Number(args.download_id) : args.id != null ? Number(args.id) : null;
      const nameFilter = String(args.filename_contains || "").toLowerCase();
      const matchesItem = (item) => {
        if (!item) return false;
        if (Number.isFinite(targetId) && item.id !== targetId) return false;
        if (nameFilter) {
          const san = sanitizeDownload(item);
          if (!String(san.filename || "").toLowerCase().includes(nameFilter)) return false;
        }
        return true;
      };
      const initial = await searchDownloads(
        Number.isFinite(targetId) ? { id: targetId } : { orderBy: ["-startTime"], limit: 10 }
      );
      const alreadyFinished = initial.find((it) => matchesItem(it) && (it.state === "complete" || it.state === "interrupted"));
      if (Number.isFinite(targetId) && alreadyFinished) {
        return {
          result: {
            ok: true,
            action: "wait",
            completed: alreadyFinished.state === "complete",
            timed_out: false,
            download: sanitizeDownload(alreadyFinished),
          },
          currentUrl: "",
        };
      }
      const inProgress = initial.find((it) => matchesItem(it) && it.state === "in_progress");
      const watchId = Number.isFinite(targetId) ? targetId : inProgress?.id ?? null;
      const seenBeforeDone = new Set(
        initial.filter((it) => it.state === "complete" || it.state === "interrupted").map((it) => it.id)
      );

      let resolvedItem = null;
      let listener = null;
      let pollTimer = null;
      let timeoutTimer = null;
      try {
        resolvedItem = await new Promise((resolve) => {
          let settled = false;
          const finish = (item) => {
            if (settled) return;
            settled = true;
            resolve(item);
          };
          const checkId = async (id) => {
            try {
              const found = await searchDownloads({ id });
              const item = found[0];
              if (item && matchesItem(item) && (item.state === "complete" || item.state === "interrupted")) {
                finish(item);
              }
            } catch {}
          };
          if (chrome.downloads?.onChanged?.addListener) {
            listener = (delta) => {
              const st = delta?.state?.current;
              if (st !== "complete" && st !== "interrupted") return;
              if (watchId != null && delta.id !== watchId) return;
              checkId(delta.id);
            };
            chrome.downloads.onChanged.addListener(listener);
          }
          const poll = async () => {
            if (settled) return;
            try {
              const list = await searchDownloads(
                watchId != null ? { id: watchId } : { orderBy: ["-startTime"], limit: 10 }
              );
              for (const item of list) {
                if (!matchesItem(item)) continue;
                if (item.state === "complete" || item.state === "interrupted") {
                  if (watchId != null || !seenBeforeDone.has(item.id)) {
                    finish(item);
                    return;
                  }
                }
              }
            } catch {}
            if (!settled) {
              pollTimer = setTimeout(poll, 200);
            }
          };
          pollTimer = setTimeout(poll, 200);
          timeoutTimer = setTimeout(() => finish(null), timeoutMs);
        });
      } finally {
        if (pollTimer != null) clearTimeout(pollTimer);
        if (timeoutTimer != null) clearTimeout(timeoutTimer);
        if (listener && chrome.downloads?.onChanged?.removeListener) {
          try {
            chrome.downloads.onChanged.removeListener(listener);
          } catch {}
        }
      }
      return {
        result: {
          ok: true,
          action: "wait",
          completed: Boolean(resolvedItem && resolvedItem.state === "complete"),
          timed_out: !resolvedItem,
          download: resolvedItem ? sanitizeDownload(resolvedItem) : null,
        },
        currentUrl: "",
      };
    }

    // default action === "list"
    // Security [HIGH-2]: NEVER pass caller args.query directly to chrome.downloads.search (prevents
    // raw filesystem path & secret-URL boolean oracle!). Fetch recent entries, sanitize FIRST,
    // and filter strictly against sanitized fields.
    const limit = Math.max(1, Math.min(Number(args.limit) || 20, 100));
    const q = {
      orderBy: ["-startTime"],
      limit: 100,
      ...(args.state ? { state: String(args.state) } : {}),
    };
    const items = await searchDownloads(q);
    let downloads = items.map(sanitizeDownload);
    if (args.query) {
      const terms = String(args.query)
        .trim()
        .toLowerCase()
        .split(/\s+/)
        .filter(Boolean);
      if (terms.length > 0) {
        downloads = downloads.filter((d) => {
          const hay = `${d.filename} ${d.url} ${d.mime} ${d.state}`.toLowerCase();
          return terms.every((t) => hay.includes(t));
        });
      }
    }
    if (args.filename_contains) {
      const needle = String(args.filename_contains).toLowerCase();
      downloads = downloads.filter((d) => String(d.filename || "").toLowerCase().includes(needle));
    }
    downloads = downloads.slice(0, limit);
    return {
      result: {
        ok: true,
        action: "list",
        count: downloads.length,
        downloads,
      },
      currentUrl: "",
    };
    },
  },
  {
    name: "browser_clipboard",
    tabBound: false,
    readOnly: false,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: true,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: () => false,
    async execute(runCtx) {
    const { state, args } = runCtx;
    if (!(state.agentClipboards instanceof Map)) state.agentClipboards = new Map();
    const rawScope =
      runCtx.callerPrincipal?.scope ||
      (runCtx.callerPrincipal?.chatId ? `sidepanel:${runCtx.callerPrincipal.chatId}` : null) ||
      runCtx.callerPrincipal?.id ||
      args._session_scope ||
      "default";
    const scope = String(rawScope);
    const slot = String(args.slot || "default");
    // Unambiguous collision-free key (zero JSON.stringify calls) preserving `${scope}:` prefix for clearAgentClipboardScopes().
    const encClipPart = (s) =>
      String(s).replace(/[%:\u001f]/g, (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0")}`);
    const key = `${scope}:\u001f${encClipPart(scope)}:${encClipPart(slot)}`;
    const extractScope = (k) => {
      if (typeof k !== "string") return "";
      const lastColon = k.lastIndexOf(":");
      const sep = lastColon > 0 ? k.lastIndexOf(":\u001f", lastColon - 1) : -1;
      if (sep > 0) return k.slice(0, sep);
      const colon = k.indexOf(":");
      return colon > 0 ? k.slice(0, colon) : "";
    };
    const MAX_CLIPBOARD_SLOTS_PER_SCOPE = 16;
    const action = String(args.action || "read").toLowerCase();
    if (action === "write") {
      const raw = String(args.text ?? "");
      const text = raw.slice(0, MAX_CLIPBOARD_CHARS);
      const truncated = raw.length > MAX_CLIPBOARD_CHARS;
      if (state.agentClipboards.has(key)) {
        state.agentClipboards.delete(key);
      } else {
        const sameScopeKeys = [];
        const scopeBuckets = new Map();
        for (const k of state.agentClipboards.keys()) {
          const kScope = extractScope(k);
          if (kScope === scope) sameScopeKeys.push(k);
          let list = scopeBuckets.get(kScope);
          if (!list) {
            list = [];
            scopeBuckets.set(kScope, list);
          }
          list.push(k);
        }
        while (sameScopeKeys.length >= MAX_CLIPBOARD_SLOTS_PER_SCOPE) {
          const dropKey = sameScopeKeys.shift();
          state.agentClipboards.delete(dropKey);
        }
        while (state.agentClipboards.size >= MAX_CLIPBOARD_SLOTS) {
          if (sameScopeKeys.length > 0) {
            state.agentClipboards.delete(sameScopeKeys.shift());
            continue;
          }
          let largestBucket = null;
          for (const bucket of scopeBuckets.values()) {
            if (bucket.length > 0 && (!largestBucket || bucket.length > largestBucket.length)) {
              largestBucket = bucket;
            }
          }
          if (largestBucket && largestBucket.length > 0) {
            state.agentClipboards.delete(largestBucket.shift());
          } else {
            const oldestKey = state.agentClipboards.keys().next().value;
            if (oldestKey === undefined) break;
            state.agentClipboards.delete(oldestKey);
          }
        }
      }
      state.agentClipboards.set(key, { text, updatedAt: Date.now(), length: text.length });
      persistSessionState(state);
      return {
        result: { ok: true, action: "write", slot, length: text.length, truncated },
        currentUrl: "",
      };
    }
    if (action === "clear") {
      const cleared = state.agentClipboards.delete(key);
      if (cleared) persistSessionState(state);
      return {
        result: { ok: true, action: "clear", slot, cleared },
        currentUrl: "",
      };
    }
    const entry = state.agentClipboards.get(key) || null;
    return {
      result: {
        ok: true,
        action: "read",
        slot,
        exists: Boolean(entry),
        text: entry ? entry.text : "",
        length: entry ? entry.length : 0,
        updated_at: entry ? entry.updatedAt : null,
      },
      currentUrl: "",
    };
    },
  },
  {
    name: "browser_emulate",
    tabBound: true,
    readOnly: false,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: false,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: () => true,
    async execute(runCtx, tabCtx) {
    const { state, cdp, args } = runCtx;
    const { tab } = tabCtx;
    await cdp.ensureAttached(tab.id);
    if (!(state.emulatedTabs instanceof Set)) state.emulatedTabs = new Set();
    if (args.reset === true) {
      await cdp.send(tab.id, "Emulation.setEmulatedMedia", { features: [] });
      await cdp.send(tab.id, "Network.emulateNetworkConditions", EMULATION_NETWORK_PRESETS.online);
      await cdp.send(tab.id, "Emulation.setTimezoneOverride", { timezoneId: "" }).catch(() => {});
      await cdp.send(tab.id, "Emulation.setLocaleOverride", { locale: "" }).catch(() => {});
      await cdp.send(tab.id, "Emulation.clearGeolocationOverride", {}).catch(() => {});
      state.emulatedTabs.delete(tab.id);
      persistSessionState(state);
      return {
        result: { applied: { reset: true }, reset: true, tab_id: tab.id },
        currentUrl: tab.url || "",
      };
    }
    const applied = {};
    const mediaFeatures = [];
    if (args.color_scheme) {
      const cs = String(args.color_scheme);
      mediaFeatures.push({ name: "prefers-color-scheme", value: cs });
      applied.color_scheme = cs;
    }
    if (args.reduced_motion) {
      const rm = String(args.reduced_motion);
      mediaFeatures.push({ name: "prefers-reduced-motion", value: rm });
      applied.reduced_motion = rm;
    }
    if (mediaFeatures.length > 0) {
      await cdp.send(tab.id, "Emulation.setEmulatedMedia", { features: mediaFeatures });
    }
    if (args.network_preset) {
      const presetName = String(args.network_preset).toLowerCase();
      const preset = EMULATION_NETWORK_PRESETS[presetName];
      if (!preset) {
        throw new Error(
          `Unknown network_preset ${JSON.stringify(args.network_preset)}. Expected one of: ${Object.keys(EMULATION_NETWORK_PRESETS).join(", ")}`
        );
      }
      // Preserve NETWORK_MAX_TOTAL_BUFFER_BYTES / NETWORK_MAX_RESOURCE_BUFFER_BYTES (never pass empty {})
      if (typeof cdp.ensureNetworkEnabled === "function") {
        await cdp.ensureNetworkEnabled(tab.id);
      } else {
        await cdp.send(tab.id, "Network.enable", {
          maxTotalBufferSize: 10 * 1024 * 1024,
          maxResourceBufferSize: 2 * 1024 * 1024,
        });
      }
      await cdp.send(tab.id, "Network.emulateNetworkConditions", preset);
      applied.network_preset = presetName;
    }
    if (args.timezone) {
      const tz = String(args.timezone);
      await cdp.send(tab.id, "Emulation.setTimezoneOverride", { timezoneId: tz });
      applied.timezone = tz;
    }
    if (args.locale) {
      const loc = String(args.locale);
      await cdp.send(tab.id, "Emulation.setLocaleOverride", { locale: loc });
      applied.locale = loc;
    }
    if (args.latitude != null && args.longitude != null) {
      const lat = Math.max(-90, Math.min(Number(args.latitude), 90));
      const lon = Math.max(-180, Math.min(Number(args.longitude), 180));
      const acc = Math.max(1, Math.min(Number(args.accuracy) || 100, 100_000));
      if (!Number.isFinite(lat) || !Number.isFinite(lon)) {
        throw new Error("Invalid geolocation coordinates for browser_emulate");
      }
      await cdp.send(tab.id, "Emulation.setGeolocationOverride", {
        latitude: lat,
        longitude: lon,
        accuracy: acc,
      });
      applied.geolocation = { latitude: lat, longitude: lon, accuracy: acc };
    }
    if (Object.keys(applied).length > 0) {
      state.emulatedTabs.add(tab.id);
      persistSessionState(state);
    }
    return {
      result: { applied, reset: false, tab_id: tab.id },
      currentUrl: tab.url || "",
    };
    },
  },
  {
    name: "browser_handle_dialog",
    tabBound: true,
    readOnly: false,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: false,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: () => false,
    async execute(runCtx, tabCtx) {
    const { cdp, args, overlay } = runCtx;
    const { tab } = tabCtx;
    const promptVal = args.prompt_text !== undefined ? args.prompt_text : undefined;
    const res = await cdp.handleDialog(tab.id, args.accept !== false, promptVal);
    await overlay(tab.id, { action: "screenshot_show", forceReset: true });
    return { result: res, currentUrl: tab.url || "" };
    },
  },
  {
    name: "browser_resize_viewport",
    tabBound: true,
    readOnly: false,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: false,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: () => true,
    async execute(runCtx, tabCtx) {
    const { state, cdp, args } = runCtx;
    const { tab } = tabCtx;
    const res = await cdp.resizeViewport(tab.id, {
      width: args.width || 1280,
      height: args.height || 800,
      mobile: Boolean(args.mobile),
      deviceScaleFactor: args.device_scale_factor ?? 0,
      reset: Boolean(args.reset),
    });
    if (!(state.emulatedTabs instanceof Set)) state.emulatedTabs = new Set();
    if (args.reset) {
      state.emulatedTabs.delete(tab.id);
    } else {
      state.emulatedTabs.add(tab.id);
    }
    persistSessionState(state);
    return { result: res, currentUrl: tab.url || "" };
    },
  },
  {
    name: "browser_upload_file",
    tabBound: true,
    readOnly: false,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: false,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: () => true,
    async execute(runCtx, tabCtx) {
    const { policy, cdp, args, runIso, pointFor } = runCtx;
    const { tab } = tabCtx;
    const tokenVal = `u_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
    const useRpc = isContentRuntimeAvailable();
    const parsedUploadRef = parseFrameRefId(String(args.ref_id || ""));
    const tagRes = useRpc
      ? parsedUploadRef
        ? await dispatchUnifiedRefAction(tab.id, policy, "tag_file_input", String(args.ref_id), {
            tokenValue: tokenVal,
            clear: false,
          })
        : await invokeContentRpc(
            tab.id,
            "tag_file_input",
            { refId: String(args.ref_id || ""), tokenValue: tokenVal, clear: false },
            { frameId: 0 }
          )
      : await runIso(tab.id, tagFileInputInPage, [args.ref_id, tokenVal, false]);
    if (tagRes && tagRes.ok) {
      try {
        const upRes = await cdp.setFileInputByAttr(tab.id, tagRes.attr, tagRes.tokenValue, args.file_paths || []);
        return { result: upRes, currentUrl: tab.url || "" };
      } finally {
        if (useRpc) {
          await invokeContentRpc(
            tab.id,
            "tag_file_input",
            { clear: true },
            { frameId: parsedUploadRef?.frameId ?? 0 }
          ).catch(() => {});
        } else {
          await runIso(tab.id, tagFileInputInPage, [null, null, true]).catch(() => {});
        }
      }
    }
    // Off-DOM file chooser fallback (React/Gmail/Figma button or dropzone that opens native file chooser on click)
    if (args.ref_id && typeof cdp.uploadViaFileChooser === "function") {
      let pt = null;
      try {
        pt = await pointFor(tab.id, { ref_id: args.ref_id }, "upload");
      } catch {
        pt = null;
      }
      if (pt) {
        const upRes = await cdp.uploadViaFileChooser(
          tab.id,
          () => cdp.dispatchClick(tab.id, pt.x, pt.y, { clickCount: 1 }),
          args.file_paths || []
        );
        if (upRes?.dialogOpened) {
          return {
            result: {
              ok: false,
              dialog_opened: true,
              pending_dialog: upRes.pendingDialog || cdp.getPendingDialog(tab.id),
            },
            currentUrl: tab.url || "",
          };
        }
        return { result: upRes, currentUrl: tab.url || "" };
      }
    }
    throw new Error(tagRes?.error || "Target ref is not a file input");
    },
  },
  {
    name: "browser_upload_image",
    tabBound: true,
    readOnly: false,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: false,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: () => true,
    async execute(runCtx, tabCtx) {
    const { ctx, policy, cdp, tool, args, assertCanAccessTab, runIso, overlay, pointFor, localNetworkGateFor } = runCtx;
    const { tab } = tabCtx;
    const sourceTab =
      typeof args.source_tab_id === "number" ? await resolveTargetTab(args.source_tab_id) : tab;
    if (sourceTab.id !== tab.id) {
      assertCanAccessTab(sourceTab);
    }
    const srcUrl = sourceTab.pendingUrl || sourceTab.url || "";
    const srcCheck = policy.validateUrl(srcUrl);
    if (!srcCheck.allowed) {
      throw new Error(`Blocked source tab for screenshot upload: ${srcCheck.reason}`);
    }
    // H2: enforce the local-network gate on source_tab_id too so cross-tab uploads cannot exfiltrate unpermitted local pages
    if (sourceTab.id !== tab.id) {
      const srcLocalGate = localNetworkGateFor(sourceTab, srcUrl);
      if (srcLocalGate) throw localNetworkStopError(srcLocalGate.block, { phase: "before", tool });
    }
    await overlay(sourceTab.id, { action: "screenshot_hide" });
    let shot;
    try {
      shot = await withSecretMask(sourceTab.id, async () => {
        if (Array.isArray(args.region) && args.region.length === 4) {
          return cdp.captureZoomScreenshot(sourceTab.id, {
            x0: args.region[0],
            y0: args.region[1],
            x1: args.region[2],
            y1: args.region[3],
            coordinateSpace: args.coordinate_space || "normalized_1000",
            scale: 1.5,
            maxBytes: screenshotByteBudget(ctx.hub),
            timeBudgetMs: screenshotTimeBudgetMs(ctx.hub),
          });
        }
        return cdp.captureScreenshot(sourceTab.id, {
          quality: 85,
          maxWidth: 1440,
          maxBytes: screenshotByteBudget(ctx.hub),
          timeBudgetMs: screenshotTimeBudgetMs(ctx.hub),
        });
      });
      await applyVisualSecretRectMask(sourceTab.id, shot, { quality: 85, policy });
    } finally {
      await overlay(sourceTab.id, { action: "screenshot_show" });
    }
    if (!shot?.image_base64) {
      throw new Error("Failed to capture screenshot for browser_upload_image");
    }
    let dropX = null;
    let dropY = null;
    if (!args.ref_id && args.x != null && args.y != null) {
      const pt = await pointFor(
        tab.id,
        { x: args.x, y: args.y, coordinate_space: args.coordinate_space },
        "upload_image"
      );
      dropX = pt.x;
      dropY = pt.y;
    }
    const uploadPayload = {
      refId: args.ref_id || null,
      x: dropX,
      y: dropY,
      imageBase64: shot.image_base64,
      mimeType: shot.mime_type || "image/jpeg",
      filename: args.filename || "screenshot.jpg",
    };
    const upRes = isContentRuntimeAvailable()
      ? args.ref_id && parseFrameRefId(String(args.ref_id))
        ? await dispatchUnifiedRefAction(tab.id, policy, "inject_image_upload", String(args.ref_id), uploadPayload)
        : await invokeContentRpc(tab.id, "inject_image_upload", uploadPayload, { frameId: 0 })
      : await runIso(tab.id, injectImageUploadInPage, [uploadPayload]);
    if (!upRes || !upRes.ok) {
      throw new Error(upRes?.error || "Failed to upload screenshot to target element");
    }
    return { result: upRes, currentUrl: tab.url || "" };
    },
  },
  {
    name: "browser_take_screenshot",
    tabBound: true,
    readOnly: true,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: false,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: (args, tab, runCtx) => Boolean(args.full_page || args.ref_id || args.selector || args.annotate_refs || !tab.active || typeof chrome.tabs?.captureVisibleTab !== "function") || Boolean(runCtx.cdp?.attachedTabs?.has?.(tab.id)),
    async execute(runCtx, tabCtx) {
    const { ctx, state, policy, cdp, args, isExternalMcpCall, callChatId, resolveCallSessionKey, runIso, overlay, pointFor } = runCtx;
    const { tab } = tabCtx;
    const shotDlg = cdp.getPendingDialog(tab.id);
    if (shotDlg) {
      throw new Error(
        shotDlg.openedBeforeDebugger
          ? preAttachDialogMessage(tab.id)
          : `Tab ${tab.id} has an open JavaScript ${shotDlg.type || "modal"} dialog ("${String(shotDlg.message || "").slice(0, 120)}"). Call browser_handle_dialog first.`
      );
    }
    let clipBox = null;
    if (args.ref_id) {
      const pt = await pointFor(tab.id, { ref_id: args.ref_id }, "screenshot");
      if (!pt?.loc?.box) {
        throw new Error(`Unable to resolve ref_id ${args.ref_id} for screenshot crop`);
      }
      clipBox = pt.loc.box;
    } else if (args.selector) {
      const loc = isContentRuntimeAvailable()
        ? await invokeContentRpc(tab.id, "resolve_selector_box", { selector: args.selector }, { frameId: 0 })
        : await runIso(tab.id, resolveSelectorBoxInPage, [args.selector]);
      if (!loc || !loc.ok || !loc.box) {
        throw new Error(loc?.error || `No visible element matched selector ${args.selector} for screenshot crop`);
      }
      clipBox = loc.box;
    }
    // ALWAYS hide the floating agent HUD before vision capture (even during GIF recording)
    // so our own overlay never leaks into or occludes Gemini's screenshot frame.
    await overlay(tab.id, { action: "screenshot_hide" });
    let somLegend = null;
    let somOk = false;
    let somCount = 0;
    const annotateRefs = Boolean(args.annotate_refs) && !args.full_page && !clipBox;
    try {
      if (annotateRefs) {
        const somRes = (
          isContentRuntimeAvailable()
            ? await invokeContentRpc(tab.id, "render_som_overlay", { action: "show", maxTags: 60 }, { frameId: 0 }).catch(() => null)
            : await runIso(tab.id, renderSomOverlayInPage, [{ action: "show", maxTags: 60 }]).catch(() => null)
        );
        if (somRes?.ok) {
          somOk = true;
          const legendArr = Array.isArray(somRes.legend) ? somRes.legend : [];
          somCount = Number.isFinite(Number(somRes.count)) ? Number(somRes.count) : legendArr.length;
          if (typeof somRes.ref_legend === "string" && somRes.ref_legend.trim()) {
            somLegend = somRes.ref_legend.trim();
          } else if (legendArr.length > 0) {
            somLegend = legendArr
              .map((item) => {
                if (typeof item === "string") return item;
                if (item && typeof item === "object") {
                  const id = item.ref_id || item.ref || "";
                  const role = item.role || "";
                  const lbl = item.label ? ` "${String(item.label).slice(0, 60)}"` : "";
                  return `[${id}] ${role}${lbl}`.trim();
                }
                return "";
              })
              .filter(Boolean)
              .join("\n");
          }
        }
      }
      const fmt = String(args.format || "jpeg").toLowerCase() === "png" ? "png" : "jpeg";
      const rawDetail = typeof args.detail === "string" ? args.detail.trim().toLowerCase() : "";
      const explicitDetail =
        rawDetail === "low" || rawDetail === "medium" || rawDetail === "high" ? rawDetail : null;
      const resolvedDetail =
        explicitDetail || (annotateRefs || fmt === "png" || Boolean(args.full_page) ? "high" : "medium");
      const detailPreset = resolveScreenshotDetailPreset(resolvedDetail);
      const explicitMaxWidth =
        args.max_width != null && Number.isFinite(Number(args.max_width)) && Number(args.max_width) > 0
          ? Math.max(64, Math.round(Number(args.max_width)))
          : null;
      const explicitQuality =
        args.quality != null && Number.isFinite(Number(args.quality)) && Number(args.quality) > 0
          ? Math.max(12, Math.min(Math.round(Number(args.quality)), 95))
          : null;
      const resolvedQuality = explicitQuality ?? detailPreset.quality;
      const hubByteBudget = screenshotByteBudget(ctx.hub);
      // Only enforce detailPreset.maxBytes on viewport JPEG captures or explicit args.detail requests;
      // lossless PNG and full_page captures without explicit detail use the Hub transport budget.
      const applyPresetMaxBytes = Boolean(explicitDetail) || (fmt === "jpeg" && !args.full_page);
      const resolvedMaxBytes = applyPresetMaxBytes
        ? Math.min(hubByteBudget, detailPreset.maxBytes)
        : hubByteBudget;
      const shot = await withSecretMask(tab.id, async () => {
        let captured = null;
        const canUseCaptureVisibleTab =
          !args.full_page &&
          !clipBox &&
          !annotateRefs &&
          Boolean(tab.active) &&
          !cdp.attachedTabs?.has?.(tab.id) &&
          typeof chrome.tabs?.captureVisibleTab === "function";
        if (canUseCaptureVisibleTab) {
          try {
            // P0-8: Re-verify live active tab in this window right before captureVisibleTab
            // so a concurrent user tab switch can never capture a different tab's screen!
            let activeTabStillMatches = false;
            if (typeof chrome.tabs?.query === "function") {
              const activeTabs = await chrome.tabs.query({ active: true, windowId: tab.windowId });
              const liveActive = Array.isArray(activeTabs) ? activeTabs[0] : null;
              const liveActiveUrl = liveActive?.pendingUrl || liveActive?.url || "";
              activeTabStillMatches = Boolean(
                liveActive &&
                  liveActive.id === tab.id &&
                  liveActiveUrl &&
                  policy.validateUrl(liveActiveUrl).allowed
              );
            }
            if (activeTabStillMatches) {
              const vpInfo =
                (await runIso(
                  tab.id,
                  () => {
                    const clientWidth = document.documentElement?.clientWidth || 0;
                    const clientHeight = document.documentElement?.clientHeight || 0;
                    const innerWidth = window.innerWidth || clientWidth || 1280;
                    const innerHeight = window.innerHeight || clientHeight || 800;
                    const visualScale = Number(window.visualViewport?.scale) || 1;
                    return {
                      cssWidth: clientWidth || innerWidth,
                      cssHeight: clientHeight || innerHeight,
                      clientWidth,
                      clientHeight,
                      innerWidth,
                      innerHeight,
                      visualScale,
                      dpr: window.devicePixelRatio || 1,
                    };
                  },
                  [],
                  { timeoutMs: 1200 }
                ).catch(() => null)) || { cssWidth: 1280, cssHeight: 800, dpr: 1 };
              const isPinchZoomed =
                Number.isFinite(Number(vpInfo?.visualScale)) && Number(vpInfo.visualScale) > 1.01;
              const hasScrollbarMismatch =
                (Number(vpInfo?.innerWidth) > 0 &&
                  Number(vpInfo?.clientWidth) > 0 &&
                  vpInfo.innerWidth !== vpInfo.clientWidth) ||
                (Number(vpInfo?.innerHeight) > 0 &&
                  Number(vpInfo?.clientHeight) > 0 &&
                  vpInfo.innerHeight !== vpInfo.clientHeight);
              if (!isPinchZoomed && !hasScrollbarMismatch) {
                const clampedQuality = resolvedQuality;
                const maxBytes = resolvedMaxBytes;
                const dataUrl = await chrome.tabs.captureVisibleTab(
                  tab.windowId,
                  fmt === "png" ? { format: "png" } : { format: "jpeg", quality: clampedQuality }
                );
                const match = typeof dataUrl === "string" ? /^data:([^;,]+);base64,(.+)$/i.exec(dataUrl) : null;
                if (match && match[2]) {
                  let b64 = match[2];
                  const mimeType = match[1] || (fmt === "png" ? "image/png" : "image/jpeg");
                  const dims = base64ImageDimensions(b64);
                  let outW = dims?.width || Math.round(vpInfo.cssWidth * vpInfo.dpr);
                  let outH = dims?.height || Math.round(vpInfo.cssHeight * vpInfo.dpr);
                  const patchPlan = computePatchBudgetDimensions(vpInfo.cssWidth, vpInfo.cssHeight, {
                    detail: resolvedDetail,
                    maxWidth: explicitMaxWidth ?? undefined,
                    quality: clampedQuality,
                    maxBytes,
                  });
                  const userScale =
                    typeof args.scale === "number" && Number.isFinite(args.scale) && args.scale > 0
                      ? Math.max(0.1, Math.min(args.scale, 1.0))
                      : null;
                  const wantW = Math.max(
                    1,
                    Math.round(
                      userScale != null
                        ? Math.min(patchPlan.width, vpInfo.cssWidth * userScale)
                        : patchPlan.width
                    )
                  );
                  const requestedScale = wantW / Math.max(1, vpInfo.cssWidth);
                  let curQ = clampedQuality;
                  let qualitySteps = 0;
                  let shrinkStep = 0;
                  if (
                    (outW > wantW + 2 || b64.length > maxBytes) &&
                    typeof createImageBitmap === "function" &&
                    typeof OffscreenCanvas === "function"
                  ) {
                    let bitmap = null;
                    try {
                      const binary = atob(b64);
                      const bytes = new Uint8Array(binary.length);
                      for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
                      bitmap = await createImageBitmap(new Blob([bytes], { type: mimeType }));
                      const encodeCanvas = async (w, h, q) => {
                        const canvas = new OffscreenCanvas(w, h);
                        canvas.getContext("2d").drawImage(bitmap, 0, 0, w, h);
                        const scaledBlob = await canvas.convertToBlob(
                          fmt === "png" ? { type: "image/png" } : { type: "image/jpeg", quality: q / 100 }
                        );
                        const buf = new Uint8Array(await scaledBlob.arrayBuffer());
                        let str = "";
                        for (let i = 0; i < buf.length; i += 8192) {
                          str += String.fromCharCode(...buf.subarray(i, i + 8192));
                        }
                        return btoa(str);
                      };
                      let targetW = bitmap.width > wantW ? wantW : bitmap.width;
                      let targetH = Math.max(
                        1,
                        Math.round(bitmap.height * (targetW / Math.max(1, bitmap.width)))
                      );
                      if (targetW < bitmap.width || b64.length > maxBytes) {
                        b64 = await encodeCanvas(targetW, targetH, curQ);
                        outW = targetW;
                        outH = targetH;
                      }
                      if (fmt === "jpeg" && b64.length > maxBytes) {
                        for (const nextQ of JPEG_QUALITY_BACKOFF_LADDER) {
                          if (nextQ >= curQ) continue;
                          curQ = nextQ;
                          qualitySteps += 1;
                          b64 = await encodeCanvas(targetW, targetH, curQ);
                          if (b64.length <= maxBytes) break;
                        }
                      }
                      while (b64.length > maxBytes && shrinkStep < 4 && targetW > 64) {
                        shrinkStep += 1;
                        const byteRatio = Math.sqrt(maxBytes / b64.length) * 0.9;
                        targetW = Math.max(64, Math.round(targetW * byteRatio));
                        targetH = Math.max(
                          1,
                          Math.round(bitmap.height * (targetW / Math.max(1, bitmap.width)))
                        );
                        b64 = await encodeCanvas(targetW, targetH, curQ);
                        outW = targetW;
                        outH = targetH;
                      }
                    } catch {
                    } finally {
                      try {
                        bitmap?.close?.();
                      } catch {}
                    }
                  }
                  if (b64.length <= maxBytes) {
                    const appliedScale = outW / Math.max(1, vpInfo.cssWidth);
                    captured = {
                      image_base64: b64,
                      mime_type: mimeType,
                      full_page: false,
                      scale: Number(appliedScale.toFixed(3)),
                      device_pixel_ratio: vpInfo.dpr,
                      viewport: { css_width: vpInfo.cssWidth, css_height: vpInfo.cssHeight },
                      image_size: { width: outW, height: outH },
                      detail: resolvedDetail,
                      estimated_vision_tiles: estimateGeminiVisionTiles(outW, outH),
                      ...(qualitySteps > 0 ? { quality: curQ } : {}),
                      ...(shrinkStep > 0
                        ? sizeLimitFields(requestedScale, appliedScale, b64.length, maxBytes)
                        : {}),
                    };
                  }
                }
              }
            }
          } catch {
            captured = null;
          }
        }
        if (!captured) {
          captured = await cdp.captureScreenshot(tab.id, {
            detail: resolvedDetail,
            explicitDetail: Boolean(explicitDetail),
            quality: resolvedQuality,
            maxWidth: explicitMaxWidth ?? undefined,
            fullPage: Boolean(args.full_page),
            clipBox,
            scale: typeof args.scale === "number" ? args.scale : null,
            format: fmt,
            maxBytes: resolvedMaxBytes,
            timeBudgetMs: screenshotTimeBudgetMs(ctx.hub),
          });
        }
        return captured;
      });
      if (shot && typeof shot === "object") {
        if (!shot.detail) shot.detail = resolvedDetail;
        if (typeof shot.estimated_vision_tiles !== "number") {
          const imgW = shot.image_size?.width || shot.viewport?.css_width || detailPreset.targetMaxSide;
          const imgH =
            shot.image_size?.height ||
            shot.viewport?.css_height ||
            Math.round(detailPreset.targetMaxSide * 0.625);
          shot.estimated_vision_tiles = estimateGeminiVisionTiles(imgW, imgH);
        }
      }
      // Visual screenshot masking (Claude $b/Ab pattern): paint #808080 boxes over visible
      // password/CC/OTP/SSN inputs when OffscreenCanvas is available.
      await applyVisualSecretRectMask(tab.id, shot, {
        clipBox,
        fullPage: Boolean(args.full_page),
        quality: resolvedQuality,
        policy,
      });
      if (annotateRefs && somOk) {
        shot.annotated = true;
        shot.annotated_count = somCount;
        shot.ref_legend = somLegend || [];
      } else if (somLegend) {
        shot.ref_legend = somLegend;
        shot.annotated = true;
      }
      if (shot?.image_base64 && !isExternalMcpCall) {
        const previewChatId = callChatId || state.activeTurnChatId || state.activeChatId || null;
        const strictCallSessionKey = callChatId
          ? findSessionKeyForChatId(state, callChatId) ||
            [...(state.activeTurns?.values?.() || [])].find((t) => t?.chatId === callChatId && t.sessionKey)?.sessionKey ||
            null
          : resolveCallSessionKey(tab);
        const previewSessionKey = callChatId
          ? strictCallSessionKey || callChatId
          : strictCallSessionKey || state.activeTurnSessionKey || previewChatId;
        broadcastToSessionSidepanels(
          state,
          previewSessionKey,
          {
            type: "screenshot_preview",
            chat_id: previewChatId,
            image_base64: shot.image_base64,
            mime_type: shot.mime_type || "image/jpeg",
            url: tab.url || "",
            full_page: Boolean(args.full_page),
          },
          { targetChatId: previewChatId }
        );
      }
      return { result: shot, currentUrl: tab.url || "" };
    } finally {
      if (annotateRefs) {
        if (isContentRuntimeAvailable()) {
          await invokeContentRpc(tab.id, "render_som_overlay", { action: "hide" }, { frameId: 0 }).catch(() => {});
        } else {
          await runIso(tab.id, renderSomOverlayInPage, [{ action: "hide" }]).catch(() => {});
        }
      }
      await overlay(tab.id, { action: "screenshot_show" });
    }
    },
  },
  {
    name: "browser_zoom_screenshot",
    tabBound: true,
    readOnly: true,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: false,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: () => true,
    async execute(runCtx, tabCtx) {
    const { ctx, state, policy, cdp, args, isExternalMcpCall, callChatId, resolveCallSessionKey, overlay } = runCtx;
    const { tab } = tabCtx;
    await overlay(tab.id, { action: "screenshot_hide" });
    try {
      const shot = await withSecretMask(tab.id, () =>
        cdp.captureZoomScreenshot(tab.id, {
          x0: args.x0,
          y0: args.y0,
          x1: args.x1,
          y1: args.y1,
          coordinateSpace: args.coordinate_space || "normalized_1000",
          scale: args.scale || 2.0,
          format: args.format || "jpeg",
          maxBytes: screenshotByteBudget(ctx.hub),
          timeBudgetMs: screenshotTimeBudgetMs(ctx.hub),
        })
      );
      await applyVisualSecretRectMask(tab.id, shot, { quality: 85, policy });
      if (shot?.image_base64 && !isExternalMcpCall) {
        const previewChatId = callChatId || state.activeTurnChatId || state.activeChatId || null;
        const strictCallSessionKey = callChatId
          ? findSessionKeyForChatId(state, callChatId) ||
            [...(state.activeTurns?.values?.() || [])].find((t) => t?.chatId === callChatId && t.sessionKey)?.sessionKey ||
            null
          : resolveCallSessionKey(tab);
        const previewSessionKey = callChatId
          ? strictCallSessionKey || callChatId
          : strictCallSessionKey || state.activeTurnSessionKey || previewChatId;
        broadcastToSessionSidepanels(
          state,
          previewSessionKey,
          {
            type: "screenshot_preview",
            chat_id: previewChatId,
            image_base64: shot.image_base64,
            mime_type: shot.mime_type || "image/jpeg",
            url: tab.url || "",
            full_page: false,
          },
          { targetChatId: previewChatId }
        );
      }
      // The Hub ties the crop_id it issues to this tab (it used to guess the tab).
      return { result: { ...shot, tab_id: tab.id }, currentUrl: tab.url || "" };
    } finally {
      await overlay(tab.id, { action: "screenshot_show" });
    }
    },
  },
  {
    name: "browser_read_console",
    tabBound: true,
    readOnly: true,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: false,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: () => false,
    async execute(runCtx, tabCtx) {
    const { cdp, args } = runCtx;
    const { tab } = tabCtx;
    const newlyAttached = await cdp.ensureAttached(tab.id);
    if (newlyAttached) {
      await new Promise((r) => setTimeout(r, 40));
    }
    const entries = cdp.getConsoleEntries(tab.id, args.level || "all", args.limit || 50, {
      pattern: args.pattern || null,
      clear: Boolean(args.clear),
    });
    return {
      result: {
        count: entries.length,
        entries,
        ...(newlyAttached && entries.length === 0
          ? {
              freshly_attached: true,
              hint: "Debugger just attached; only console messages logged from now on are captured. Reload or re-trigger the action to observe earlier logs.",
            }
          : {}),
      },
      currentUrl: tab.url || "",
    };
    },
  },
  {
    name: "browser_read_network",
    tabBound: true,
    readOnly: true,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: false,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: () => false,
    async execute(runCtx, tabCtx) {
    const { cdp, args } = runCtx;
    const { tab } = tabCtx;
    const newlyAttached = await cdp.ensureAttached(tab.id);
    const entries = cdp.getNetworkEntries(tab.id, {
      onlyErrors: Boolean(args.only_errors),
      urlContains: args.url_contains || "",
      limit: args.limit || 50,
      clear: Boolean(args.clear),
      includeHeaders: Boolean(args.include_headers),
    });
    return {
      result: {
        count: entries.length,
        entries,
        ...(newlyAttached && entries.length === 0
          ? {
              freshly_attached: true,
              hint: "Debugger just attached; only network requests issued from now on are captured. Reload or re-trigger the action to observe earlier requests.",
            }
          : {}),
      },
      currentUrl: tab.url || "",
    };
    },
  },
  {
    name: "browser_read_network_body",
    tabBound: true,
    readOnly: true,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: false,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: () => true,
    async execute(runCtx, tabCtx) {
    const { cdp, args, approvedByUser, callMode } = runCtx;
    const { tab } = tabCtx;
    const netDlg = cdp.getPendingDialog(tab.id);
    if (netDlg) {
      throw new Error(
        netDlg.openedBeforeDebugger
          ? preAttachDialogMessage(tab.id)
          : `Tab ${tab.id} has an open JavaScript ${netDlg.type || "modal"} dialog ("${String(netDlg.message || "").slice(0, 120)}"). Call browser_handle_dialog first.`
      );
    }
    const bodyRes = await cdp.getNetworkResponseBody(tab.id, String(args.request_id || ""), {
      approvedByUser: Boolean(approvedByUser),
      tabUrl: tab.url || "",
      mode: callMode,
    });
    if (bodyRes?.needsApproval) {
      return {
        needsApproval: true,
        resolvedLabel: bodyRes.requestUrl || String(args.request_id || ""),
        error: bodyRes.reason || "Cross-origin network response body requires user confirmation",
        currentUrl: tab.url || "",
      };
    }
    return { result: bodyRes, currentUrl: tab.url || "" };
    },
  },
  {
    name: "browser_wait",
    tabBound: true,
    readOnly: true,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: false,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: (_args, tab, runCtx) => Boolean(runCtx.cdp?.attachedTabs?.has?.(tab.id)),
    async execute(runCtx, tabCtx) {
    const { policy, cdp, tool, args, runIso, localNetworkGateFor } = runCtx;
    const { tab } = tabCtx;
    const hasCondition = Boolean(args.text || args.selector || args.network_idle || args.url_contains);
    const delayMs = Math.min(Math.max(Number(args.ms ?? 800), 100), 15000);
    if (!hasCondition) {
      await new Promise((r) => setTimeout(r, delayMs));
      return { result: { waited_ms: delayMs }, currentUrl: tab.url || "" };
    }
    const condRawMs =
      args.timeout_ms != null
        ? Number(args.timeout_ms)
        : args.ms != null
          ? Number(args.ms)
          : 10000;
    const ms = Math.min(Math.max(Number.isFinite(condRawMs) ? condRawMs : 10000, 100), 15000);
    const disappear = Boolean(args.disappear);
    const started = Date.now();
    const deadline = started + ms;
    const QUIET_MS = 500;
    let netIdleSince = null;
    let lastPerfKey = "";
    let lastPerfChangeAt = started;

    while (Date.now() < deadline) {
      const dlg = cdp.getPendingDialog(tab.id);
      if (dlg) {
        return {
          result: {
            matched: false,
            pending_dialog: dlg,
            reason: "Blocked by open JavaScript modal dialog. Call browser_handle_dialog first.",
          },
          currentUrl: tab.url || "",
        };
      }
      let freshTab;
      try {
        freshTab = await chrome.tabs.get(tab.id);
      } catch {
        throw new Error(`Target tab ${tab.id} was closed while waiting`);
      }
      // H13: Re-validate URL on every poll iteration so redirects to denied origins abort immediately.
      const freshLiveUrl = freshTab.pendingUrl || freshTab.url || "";
      if (freshLiveUrl) {
        const waitUrlCheck = policy.validateUrl(freshLiveUrl);
        if (!waitUrlCheck.allowed) {
          await (cdp.detachForDeniedNavigation
            ? cdp.detachForDeniedNavigation(tab.id)
            : cdp.detach(tab.id)
          ).catch(() => {});
          throw new Error(`Extension policy blocked tab destination during browser_wait: ${waitUrlCheck.reason}`);
        }
        const waitLocalGate = localNetworkGateFor?.(freshTab, freshLiveUrl);
        if (waitLocalGate) {
          throw localNetworkStopError(waitLocalGate.block, { phase: "before", tool });
        }
      }

      let allSatisfied = true;
      let matchDetail = {};

      if (args.url_contains) {
        const needle = String(args.url_contains);
        const curUrl = String(freshTab.url || "");
        const contains = curUrl.includes(needle);
        const urlOk = disappear ? !contains : contains;
        if (!urlOk) {
          allSatisfied = false;
        } else {
          matchDetail.url = curUrl;
          matchDetail.reason = disappear ? `URL no longer contains: ${needle}` : `URL matched: ${needle}`;
        }
      }

      if (allSatisfied && (args.text || args.selector)) {
        try {
          const waitPayload = { text: args.text || null, selector: args.selector || null };
          const res = isContentRuntimeAvailable()
            ? await invokeContentRpc(tab.id, "wait_condition", waitPayload, { frameId: 0 })
            : await runIso(tab.id, waitConditionInPage, [waitPayload]);
          if (res?.invalidSelector) {
            throw new Error(res.error || `Invalid CSS selector: ${args.selector}`);
          }
          const present = Boolean(res?.matched);
          const condOk = disappear ? !present : present;
          if (!condOk) {
            allSatisfied = false;
          } else {
            matchDetail = {
              ...matchDetail,
              ...(res || {}),
              matched: true,
              ...(disappear
                ? {
                    disappeared: true,
                    reason: args.selector
                      ? `Selector disappeared: ${args.selector}`
                      : `Text disappeared: ${args.text}`,
                  }
                : {}),
            };
          }
        } catch (err) {
          if (/Invalid CSS selector|open JavaScript .* dialog/i.test(err?.message || "")) {
            throw err;
          }
          allSatisfied = false;
        }
      }

      if (allSatisfied && args.network_idle) {
        const now = Date.now();
        let isIdle = false;
        if (cdp.attachedTabs?.has?.(tab.id)) {
          const inflight = cdp.inflightRequests?.get?.(tab.id);
          let activeCount = 0;
          if (inflight) {
            for (const [reqId, ts] of inflight.entries()) {
              if (now - ts > 5000) inflight.delete(reqId);
              else activeCount += 1;
            }
          }
          const navigating = Boolean(
            typeof cdp.isTabNavigating === "function"
              ? cdp.isTabNavigating(tab.id)
              : cdp.navigatingTabs?.has?.(tab.id)
          );
          if (activeCount === 0 && !navigating) {
            const lastAct = Number(cdp.lastNetActivity?.get?.(tab.id) || 0);
            if (lastAct > 0 && now - lastAct >= QUIET_MS) {
              isIdle = true;
            } else {
              if (netIdleSince == null) netIdleSince = now;
              if (now - netIdleSince >= QUIET_MS) isIdle = true;
            }
          } else {
            netIdleSince = null;
          }
        } else {
          // PerformanceResourceTiming fallback when CDP is not attached
          const perf = await runIso(tab.id, readPerformanceResourcesInPage, []).catch(() => null);
          const perfKey = perf ? `${perf.count}:${perf.latestEnd}` : "";
          if (perfKey !== lastPerfKey) {
            lastPerfKey = perfKey;
            lastPerfChangeAt = now;
          } else if (now - lastPerfChangeAt >= QUIET_MS) {
            isIdle = true;
          }
        }
        if (!isIdle) {
          allSatisfied = false;
        } else {
          matchDetail.network_idle = true;
          matchDetail.waited_ms = now - started;
          if (!matchDetail.reason) matchDetail.reason = "Network idle";
        }
      }

      if (allSatisfied) {
        return {
          result: { matched: true, ...matchDetail },
          currentUrl: freshTab.url || tab.url || "",
        };
      }
      await new Promise((r) => setTimeout(r, Math.min(120, Math.max(20, deadline - Date.now()))));
    }
    return { result: { matched: false, timed_out_ms: ms }, currentUrl: tab.url || "" };
    },
  },
  {
    name: "browser_evaluate_js",
    tabBound: true,
    readOnly: false,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: false,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: () => true,
    async execute(runCtx, tabCtx) {
    const { policy, cdp, tool, args, localNetworkGateFor } = runCtx;
    const { tab, liveTabUrl } = tabCtx;
    if (!policy.allowEvaluateJs) {
      throw new Error("browser_evaluate_js is disabled in security settings");
    }
    const evalDlg = cdp.getPendingDialog(tab.id);
    if (evalDlg) {
      throw new Error(
        evalDlg.openedBeforeDebugger
          ? preAttachDialogMessage(tab.id)
          : `Tab ${tab.id} has an open JavaScript ${evalDlg.type || "modal"} dialog ("${String(evalDlg.message || "").slice(0, 120)}"). Call browser_handle_dialog first.`
      );
    }
    // Anti-TOCTOU origin verification immediately before Runtime.evaluate
    let validatedOrigin = "";
    try {
      validatedOrigin = new URL(liveTabUrl).origin.toLowerCase();
    } catch {
      validatedOrigin = "";
    }
    const freshTab = await chrome.tabs.get(tab.id);
    const freshUrl = freshTab?.pendingUrl || freshTab?.url || "";
    const freshCheck = policy.validateUrl(freshUrl);
    if (!freshCheck.allowed) {
      throw new Error(`Anti-TOCTOU policy check blocked browser_evaluate_js: ${freshCheck.reason}`);
    }
    let freshOrigin = "";
    try {
      freshOrigin = new URL(freshUrl).origin.toLowerCase();
    } catch {
      freshOrigin = "";
    }
    if (!validatedOrigin || !freshOrigin || freshOrigin === "null" || freshOrigin !== validatedOrigin) {
      throw new Error(
        `Anti-TOCTOU origin mismatch before browser_evaluate_js: tab navigated from ${validatedOrigin || "unknown"} to ${freshOrigin || "unknown"}`
      );
    }
    const freshLocalGate = localNetworkGateFor(freshTab, freshUrl);
    if (freshLocalGate) throw localNetworkStopError(freshLocalGate.block, { phase: "before", tool });

    const preparedExpr = prepareEvaluateExpression(args.expression || "");
    const evalRes = await cdp.send(tab.id, "Runtime.evaluate", {
      expression: preparedExpr,
      returnByValue: true,
      awaitPromise: true,
      timeout: 5000,
    });
    if (evalRes.exceptionDetails) {
      throw new Error(
        evalRes.exceptionDetails.exception?.description ||
          evalRes.exceptionDetails.text ||
          "JavaScript evaluation threw an exception"
      );
    }
    let val = evalRes.result?.value ?? evalRes.result?.description ?? null;
    let truncated = false;
    try {
      const serialized = typeof val === "string" ? val : JSON.stringify(val);
      if (typeof serialized === "string" && serialized.length > MAX_EVAL_RESULT_CHARS) {
        truncated = true;
        val = serialized.slice(0, MAX_EVAL_RESULT_CHARS) + "\n...[truncated at 128 KiB]";
      }
    } catch {
      val = String(val ?? "").slice(0, MAX_EVAL_RESULT_CHARS);
    }
    return {
      result: { value: val, ...(truncated ? { truncated: true } : {}) },
      currentUrl: freshTab.url || tab.url || "",
    };
    },
  },
];
