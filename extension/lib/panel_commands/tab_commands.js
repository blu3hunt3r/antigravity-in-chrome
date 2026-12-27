/**
 * Side Panel tab-strip, debugger attach, tab preview, mention candidates,
 * selection reader, and interactive element/region picker commands.
 */

import { focusWindow, updateTab } from "../chrome_tab_guard.js";
import {
  readPageSelectionInPage,
  startElementPickerInPage,
  startRegionSelectInPage,
} from "../page_picker.js";
import { broadcastToSidepanels } from "../sw_state.js";
import {
  addTabToActiveSessionGroup,
  closeAgentCreatedTabs,
  removeTabFromSessionGroup,
  resolveTargetTab,
  ungroupAgentTabs,
} from "../tab_manager.js";
import { pushOverlay } from "../tool_executor.js";
import { extractHostname } from "./port_session.js";

const MAX_MENTION_CANDIDATES = 25;
const MAX_SELECTION_CHARS = 24_000;
const MAX_FAVICON_BYTES = 8 * 1024;
const SAFE_DATA_IMAGE_RE =
  /^data:image\/(?:png|jpeg|jpg|gif|webp|x-icon|vnd\.microsoft\.icon|ico|bmp|avif|svg\+xml)(?:;charset=[a-z0-9._-]+)?(?:;base64)?,/i;
const VALID_TAB_GROUP_COLORS = new Set([
  "grey",
  "blue",
  "red",
  "yellow",
  "green",
  "pink",
  "purple",
  "cyan",
  "orange",
]);

function utf8ByteLength(str) {
  if (typeof TextEncoder === "function") {
    return new TextEncoder().encode(str).length;
  }
  return str.length;
}

export function sanitizeSafeFaviconUrl(raw) {
  if (typeof raw !== "string") return "";
  const trimmed = raw.trim();
  if (!trimmed || /[\x00-\x1f\x7f]/.test(trimmed)) return "";
  if (/^data:/i.test(trimmed)) {
    if (trimmed.length > MAX_FAVICON_BYTES || utf8ByteLength(trimmed) > MAX_FAVICON_BYTES) {
      return "";
    }
    if (!SAFE_DATA_IMAGE_RE.test(trimmed)) return "";
    if (/^data:image\/svg\+xml/i.test(trimmed)) {
      let inspect = trimmed;
      const commaIdx = trimmed.indexOf(",");
      const payload = commaIdx >= 0 ? trimmed.slice(commaIdx + 1) : "";
      if (/;base64,/i.test(trimmed) && typeof atob === "function") {
        try {
          inspect = atob(payload);
        } catch {
          return "";
        }
      } else {
        try {
          inspect = decodeURIComponent(payload);
        } catch {
          inspect = payload;
        }
      }
      if (/<script\b|javascript:|on[a-z]+\s*=/i.test(inspect)) return "";
    }
    return trimmed;
  }
  if (/^https?:\/\//i.test(trimmed)) {
    if (trimmed.length > MAX_FAVICON_BYTES) return "";
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
      if (parsed.username || parsed.password) return "";
      return parsed.href;
    } catch {
      return "";
    }
  }
  return "";
}

function normalizeTabGroupColor(color) {
  const c = String(color || "").trim().toLowerCase();
  return VALID_TAB_GROUP_COLORS.has(c) ? c : "";
}

async function resolveTabGroupMetadataMap(tabs) {
  const groupIds = new Set();
  for (const t of tabs) {
    if (typeof t?.groupId === "number" && t.groupId >= 0) {
      groupIds.add(t.groupId);
    }
  }
  const map = new Map();
  if (groupIds.size === 0 || typeof chrome === "undefined" || !chrome.tabGroups) {
    return map;
  }
  if (typeof chrome.tabGroups.query === "function") {
    try {
      const groups = await chrome.tabGroups.query({}).catch(() => []);
      for (const g of Array.isArray(groups) ? groups : []) {
        if (g && typeof g.id === "number" && groupIds.has(g.id)) {
          map.set(g.id, {
            title: String(g.title || "").trim().slice(0, 60),
            color: normalizeTabGroupColor(g.color),
          });
        }
      }
    } catch {}
  }
  const missingIds = [...groupIds].filter((gid) => !map.has(gid));
  if (missingIds.length > 0 && typeof chrome.tabGroups.get === "function") {
    await Promise.all(
      missingIds.map(async (gid) => {
        try {
          const g = await chrome.tabGroups.get(gid).catch(() => null);
          if (g && typeof g === "object") {
            map.set(gid, {
              title: String(g.title || "").trim().slice(0, 60),
              color: normalizeTabGroupColor(g.color),
            });
          } else {
            map.set(gid, { title: "", color: "" });
          }
        } catch {
          map.set(gid, { title: "", color: "" });
        }
      })
    );
  }
  return map;
}

async function captureVisibleTabPreview(tab, policy = null) {
  if (!tab?.active || typeof chrome.tabs?.captureVisibleTab !== "function") return null;
  try {
    // P0-8: Re-verify live active tab & URL policy immediately before window-scoped captureVisibleTab
    // so switching tabs mid-picker or during overlay-hide never captures an unrelated tab.
    if (typeof chrome.tabs?.query === "function" && typeof tab.windowId === "number") {
      const [liveActive] = await chrome.tabs.query({ active: true, windowId: tab.windowId }).catch(() => []);
      if (!liveActive || liveActive.id !== tab.id) {
        return null;
      }
      const liveUrl = liveActive.pendingUrl || liveActive.url || "";
      if (!/^https?:\/\//i.test(liveUrl)) return null;
      if (policy && typeof policy.validateUrl === "function" && !policy.validateUrl(liveUrl)?.allowed) {
        return null;
      }
    }
    const dataUrl = await chrome.tabs.captureVisibleTab(tab.windowId, {
      format: "jpeg",
      quality: 82,
    });
    if (typeof dataUrl === "string" && dataUrl.length > 0) {
      const match = /^data:([^;,]+);base64,(.+)$/i.exec(dataUrl);
      if (match) {
        return {
          image_base64: match[2],
          mime_type: match[1] || "image/jpeg",
        };
      }
    }
  } catch {}
  return null;
}

async function cropVisibleTabRegion(tab, box, policy = null) {
  if (
    !tab?.active ||
    !box ||
    typeof chrome.tabs?.captureVisibleTab !== "function" ||
    typeof OffscreenCanvas !== "function" ||
    typeof createImageBitmap !== "function"
  ) {
    return null;
  }
  const full = await captureVisibleTabPreview(tab, policy);
  if (!full?.image_base64) return null;
  let bitmap = null;
  try {
    const binary = atob(full.image_base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
    const blob = new Blob([bytes], { type: full.mime_type || "image/jpeg" });
    bitmap = await createImageBitmap(blob);
    const vw = Number(box.viewportWidth) > 0 ? Number(box.viewportWidth) : null;
    const vh = Number(box.viewportHeight) > 0 ? Number(box.viewportHeight) : null;
    const dprX = vw ? bitmap.width / vw : Number(box.dpr) > 0 ? Number(box.dpr) : 1;
    const dprY = vh ? bitmap.height / vh : Number(box.dpr) > 0 ? Number(box.dpr) : 1;
    const bx = Number(box.x ?? box.left ?? box.x0 ?? 0);
    const by = Number(box.y ?? box.top ?? box.y0 ?? 0);
    const bw = Number(box.width ?? (box.x1 != null ? Number(box.x1) - bx : 0));
    const bh = Number(box.height ?? (box.y1 != null ? Number(box.y1) - by : 0));
    const sx = Math.max(0, Math.min(bitmap.width - 1, Math.round(bx * dprX)));
    const sy = Math.max(0, Math.min(bitmap.height - 1, Math.round(by * dprY)));
    const sw = Math.max(1, Math.min(bitmap.width - sx, Math.round(bw * dprX)));
    const sh = Math.max(1, Math.min(bitmap.height - sy, Math.round(bh * dprY)));
    const canvas = new OffscreenCanvas(sw, sh);
    const ctx2d = canvas.getContext("2d");
    if (!ctx2d) return null;
    ctx2d.drawImage(bitmap, sx, sy, sw, sh, 0, 0, sw, sh);
    const croppedBlob = await canvas.convertToBlob({ type: "image/jpeg", quality: 0.88 });
    const buf = new Uint8Array(await croppedBlob.arrayBuffer());
    let str = "";
    for (let i = 0; i < buf.length; i += 8192) {
      str += String.fromCharCode(...buf.subarray(i, i + 8192));
    }
    return {
      image_base64: btoa(str),
      mime_type: "image/jpeg",
    };
  } catch {
    return null;
  } finally {
    try {
      bitmap?.close?.();
    } catch {}
  }
}

export async function handleUngroupAgentTabs(ctx, pctx) {
  await ungroupAgentTabs(ctx.state, ctx.policy, { sessionKey: pctx.getSessionKey() });
}

export async function handleSwitchTab(_ctx, _pctx, msg) {
  const tid = Number(msg.tabId);
  if (Number.isInteger(tid)) {
    const target = await chrome.tabs.get(tid).catch(() => null);
    if (target) {
      await updateTab(tid, { active: true }, { reason: "user_gesture", userGesture: true }).catch(() => {});
      if (target.windowId != null) {
        await focusWindow(target.windowId, { reason: "user_gesture", userGesture: true }).catch(() => {});
      }
    }
  }
}

export async function handleAddTabToGroup(ctx, pctx, msg) {
  const tid = Number(msg.tabId);
  if (Number.isInteger(tid)) {
    const portSessionKey = await pctx.resolveSessionKey();
    await addTabToActiveSessionGroup(ctx.state, ctx.policy, tid, { sessionKey: portSessionKey });
  }
}

export async function handleRemoveTabFromGroup(ctx, _pctx, msg) {
  const tid = Number(msg.tabId);
  if (Number.isInteger(tid)) {
    await removeTabFromSessionGroup(ctx.state, ctx.policy, ctx.cdp, tid, {
      closeIfAgent: msg.closeIfAgent !== false,
    });
  }
}

export async function handleCloseAgentTabs(ctx, pctx) {
  await closeAgentCreatedTabs(ctx.state, ctx.policy, ctx.cdp, {
    onlyTurnTabs: false,
    sessionKey: pctx.getSessionKey(),
  });
}

export async function handleToggleAttachActive(ctx, pctx) {
  const { state, policy, cdp } = ctx;
  const { port } = pctx;
  const portTabId = pctx.getTabId();
  const tab = await resolveTargetTab(portTabId, { windowId: pctx.getWindowId() }).catch(() => null);
  if (!tab) return;
  if (cdp.attachedTabs.has(tab.id)) {
    await cdp.detach(tab.id);
  } else {
    const check = policy.validateUrl(tab.pendingUrl || tab.url || "");
    if (!check.allowed) {
      port.postMessage({
        type: "ui_error",
        error: "Chrome internal pages cannot be attached. Switch to any website tab.",
      });
      return;
    }
    try {
      await cdp.ensureAttached(tab.id);
    } catch (attachErr) {
      port.postMessage({
        type: "ui_error",
        error: `Debugger attach failed: ${attachErr?.message || attachErr}`,
      });
      return;
    }
  }
  broadcastToSidepanels(state, {
    type: "active_tab_update",
    windowId: tab.windowId,
    tabId: tab.id,
    anyTabAttached: (cdp.attachedTabs?.size || 0) > 0,
    activeTab: {
      id: tab.id,
      windowId: tab.windowId,
      title: tab.title || "",
      url: tab.url || "",
      attached: cdp.attachedTabs.has(tab.id),
    },
  });
}

export async function handleCaptureTabPreview(ctx, pctx) {
  const { state, policy, cdp } = ctx;
  const { port } = pctx;
  const portTabId = pctx.getTabId();
  const tab = await resolveTargetTab(portTabId, { windowId: pctx.getWindowId() }).catch(() => null);
  if (!tab || !/^https?:\/\//i.test(tab.url || "")) {
    port.postMessage({
      type: "tab_screenshot_attached",
      ok: false,
      error: "Switch to any http/https website tab to attach a screenshot.",
    });
    return;
  }
  const check = policy.validateUrl(tab.url || "");
  if (!check.allowed) {
    port.postMessage({
      type: "tab_screenshot_attached",
      ok: false,
      error: check.reason,
    });
    return;
  }
  const hadOverlay = Boolean(state.overlayTabs?.has(tab.id));
  if (hadOverlay) {
    await pushOverlay(state, cdp, tab.id, { action: "screenshot_hide" }).catch(() => {});
  }
  try {
    // Prefer debugger-free captureVisibleTab for active tabs so taking a preview never
    // attaches chrome.debugger or pops Chrome's debugging infobar!
    let shot = await captureVisibleTabPreview(tab, policy);
    if (!shot) {
      const liveTab = chrome.tabs?.get ? await chrome.tabs.get(tab.id).catch(() => null) : tab;
      const liveUrl = liveTab?.pendingUrl || liveTab?.url || "";
      if (!liveTab || !/^https?:\/\//i.test(liveUrl) || !policy.validateUrl(liveUrl).allowed) {
        throw new Error("Target tab navigated to a disallowed page before screenshot capture.");
      }
      shot = await cdp.captureScreenshot(tab.id, { quality: 82, maxWidth: 1280 });
    }
    const host = extractHostname(tab.url || "");
    port.postMessage({
      type: "tab_screenshot_attached",
      ok: true,
      image_base64: shot.image_base64,
      mime_type: shot.mime_type || "image/jpeg",
      host,
      title: tab.title || "",
    });
  } catch (shotErr) {
    port.postMessage({
      type: "tab_screenshot_attached",
      ok: false,
      error: shotErr?.message || "Failed to capture tab screenshot.",
    });
  } finally {
    if (hadOverlay) {
      await pushOverlay(state, cdp, tab.id, { action: "screenshot_show" }).catch(() => {});
    }
  }
}

export async function handleGetMentionCandidates(ctx, pctx) {
  const { policy } = ctx;
  const { port } = pctx;
  const portTabId = pctx.getTabId();
  const portWinId = pctx.getWindowId();
  let allTabs = [];
  try {
    if (chrome.tabs?.query) {
      allTabs = await chrome.tabs.query({}).catch(() => []);
    }
  } catch {
    allTabs = [];
  }
  const allowed = [];
  for (const t of Array.isArray(allTabs) ? allTabs : []) {
    if (!t || typeof t.id !== "number") continue;
    if (t.windowType && t.windowType !== "normal") continue;
    const url = String(t.pendingUrl || t.url || "");
    const urlCheck = /^https?:\/\//i.test(url) ? policy.validateUrl(url) : { allowed: false };
    if (!urlCheck?.allowed) continue;
    const groupId = typeof t.groupId === "number" && t.groupId >= 0 ? t.groupId : -1;
    allowed.push({
      id: t.id,
      title: String(t.title || "").slice(0, 120),
      url: url.slice(0, 400),
      host: extractHostname(url),
      active: Boolean(portTabId != null ? t.id === portTabId : t.active),
      windowId: t.windowId,
      favIconUrl: sanitizeSafeFaviconUrl(t.favIconUrl),
      groupId,
      groupTitle: "",
      groupColor: "",
      discarded: Boolean(t.discarded),
      status: t.status === "loading" ? "loading" : "complete",
      scriptable: Boolean(/^https?:\/\//i.test(url) && urlCheck.allowed),
    });
  }
  allowed.sort((a, b) => {
    if (a.id === portTabId && b.id !== portTabId) return -1;
    if (b.id === portTabId && a.id !== portTabId) return 1;
    if (portWinId != null) {
      const aWin = a.windowId === portWinId ? 0 : 1;
      const bWin = b.windowId === portWinId ? 0 : 1;
      if (aWin !== bWin) return aWin - bWin;
    }
    if (a.active !== b.active) return a.active ? -1 : 1;
    return 0;
  });
  const topTabs = allowed.slice(0, MAX_MENTION_CANDIDATES);
  const groupMetaById = await resolveTabGroupMetadataMap(topTabs);
  for (const item of topTabs) {
    if (item.groupId >= 0) {
      const meta = groupMetaById.get(item.groupId);
      if (meta) {
        item.groupTitle = meta.title;
        item.groupColor = meta.color;
      }
    }
  }
  port.postMessage({
    type: "mention_candidates",
    tabs: topTabs,
    activeTabId: portTabId,
  });
}

export async function handleReadTabSelection(ctx, pctx) {
  const { policy } = ctx;
  const { port } = pctx;
  const portTabId = pctx.getTabId();
  const tab = await resolveTargetTab(portTabId, { windowId: pctx.getWindowId() }).catch(() => null);
  const tabUrl = tab?.pendingUrl || tab?.url || "";
  if (!tab || typeof tab.id !== "number" || !/^https?:\/\//i.test(tabUrl)) {
    port.postMessage({
      type: "tab_selection_result",
      ok: false,
      text: "",
      isGoogleDocs: false,
      title: tab?.title || "",
      url: tabUrl,
      error: "Switch to any http/https website tab to read the page selection.",
    });
    return;
  }
  const check = policy.validateUrl(tabUrl);
  if (!check.allowed) {
    port.postMessage({
      type: "tab_selection_result",
      ok: false,
      text: "",
      isGoogleDocs: false,
      title: "",
      url: "",
      error: check.reason || "Selection reading is blocked on this domain.",
    });
    return;
  }
  try {
    const results = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      world: "ISOLATED",
      func: readPageSelectionInPage,
    });
    const res = results?.[0]?.result || {};
    const text = typeof res?.text === "string" ? res.text.slice(0, MAX_SELECTION_CHARS) : "";
    const ok = res?.ok !== undefined ? Boolean(res.ok) : Boolean(text);
    port.postMessage({
      type: "tab_selection_result",
      ok,
      text,
      truncated: Boolean(res?.truncated || (typeof res?.text === "string" && res.text.length > MAX_SELECTION_CHARS)),
      isGoogleDocs: Boolean(res?.isGoogleDocs),
      title: tab.title || "",
      url: tabUrl,
      ...(res?.error ? { error: String(res.error) } : {}),
    });
  } catch (selErr) {
    port.postMessage({
      type: "tab_selection_result",
      ok: false,
      text: "",
      isGoogleDocs: false,
      title: tab.title || "",
      url: tabUrl,
      error: selErr?.message || "Failed to read page selection.",
    });
  }
}

export async function handlePickPageElement(ctx, pctx) {
  const { policy } = ctx;
  const { port } = pctx;
  const portTabId = pctx.getTabId();
  const tab = await resolveTargetTab(portTabId, { windowId: pctx.getWindowId() }).catch(() => null);
  const tabUrl = tab?.pendingUrl || tab?.url || "";
  if (!tab || typeof tab.id !== "number" || !/^https?:\/\//i.test(tabUrl)) {
    port.postMessage({
      type: "page_element_picked",
      ok: false,
      error: "Switch to any http/https website tab to pick an element.",
    });
    return;
  }
  const check = policy.validateUrl(tabUrl);
  if (!check.allowed) {
    port.postMessage({
      type: "page_element_picked",
      ok: false,
      error: check.reason || "Element picking is blocked on this domain.",
    });
    return;
  }
  try {
    const results = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      world: "ISOLATED",
      func: startElementPickerInPage,
    });
    const res = results?.[0]?.result || { ok: false, canceled: true };
    if (!res?.ok) {
      port.postMessage({
        type: "page_element_picked",
        ok: false,
        canceled: Boolean(res?.canceled),
        ...(res?.error ? { error: String(res.error) } : {}),
      });
      return;
    }
    const liveTab = chrome.tabs?.get ? await chrome.tabs.get(tab.id).catch(() => null) : tab;
    const liveUrl = liveTab?.pendingUrl || liveTab?.url || tabUrl;
    if (!liveTab || !/^https?:\/\//i.test(liveUrl) || !policy.validateUrl(liveUrl).allowed) {
      port.postMessage({
        type: "page_element_picked",
        ok: false,
        error: "Target tab navigated to a disallowed page during element picking.",
      });
      return;
    }
    const shot = await captureVisibleTabPreview(liveTab, policy);
    const host = extractHostname(liveUrl);
    port.postMessage({
      type: "page_element_picked",
      ...res,
      ok: true,
      image_base64: shot?.image_base64 || null,
      mime_type: shot?.mime_type || "image/jpeg",
      host,
      tabTitle: liveTab.title || tab.title || "",
      tabUrl: liveUrl,
    });
  } catch (pickErr) {
    port.postMessage({
      type: "page_element_picked",
      ok: false,
      error: pickErr?.message || "Failed to pick page element.",
    });
  }
}

export async function handlePickPageRegion(ctx, pctx) {
  const { state, policy, cdp } = ctx;
  const { port } = pctx;
  const portTabId = pctx.getTabId();
  const tab = await resolveTargetTab(portTabId, { windowId: pctx.getWindowId() }).catch(() => null);
  const tabUrl = tab?.pendingUrl || tab?.url || "";
  if (!tab || typeof tab.id !== "number" || !/^https?:\/\//i.test(tabUrl)) {
    port.postMessage({
      type: "tab_screenshot_attached",
      ok: false,
      error: "Switch to any http/https website tab to capture a region.",
    });
    return;
  }
  const check = policy.validateUrl(tabUrl);
  if (!check.allowed) {
    port.postMessage({
      type: "tab_screenshot_attached",
      ok: false,
      error: check.reason || "Region capture is blocked on this domain.",
    });
    return;
  }
  try {
    const results = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      world: "ISOLATED",
      func: startRegionSelectInPage,
    });
    const res = results?.[0]?.result || { ok: false, canceled: true };
    if (!res?.ok) {
      port.postMessage({
        type: "tab_screenshot_attached",
        ok: false,
        canceled: Boolean(res?.canceled),
        ...(res?.error ? { error: String(res.error) } : {}),
      });
      return;
    }
    const hadOverlay = Boolean(state.overlayTabs?.has(tab.id));
    if (hadOverlay) {
      await pushOverlay(state, cdp, tab.id, { action: "screenshot_hide" }).catch(() => {});
    }
    try {
      const box = res.box || null;
      const bx = Number(box?.x ?? box?.left ?? box?.x0 ?? 0);
      const by = Number(box?.y ?? box?.top ?? box?.y0 ?? 0);
      const bw = Number(box?.width ?? (box?.x1 != null ? Number(box.x1) - bx : 0));
      const bh = Number(box?.height ?? (box?.y1 != null ? Number(box.y1) - by : 0));
      const useFullView =
        Boolean(res.fullView) ||
        !box ||
        !Number.isFinite(bw) ||
        !Number.isFinite(bh) ||
        bw < 8 ||
        bh < 8;
      const liveTab = chrome.tabs?.get ? await chrome.tabs.get(tab.id).catch(() => null) : tab;
      const liveUrl = liveTab?.pendingUrl || liveTab?.url || "";
      if (!liveTab || !/^https?:\/\//i.test(liveUrl) || !policy.validateUrl(liveUrl).allowed) {
        port.postMessage({
          type: "tab_screenshot_attached",
          ok: false,
          error: "Target tab navigated to a disallowed page during region capture.",
        });
        return;
      }
      let shot = null;
      if (useFullView) {
        shot = await captureVisibleTabPreview(liveTab, policy);
        if (!shot && typeof cdp?.captureScreenshot === "function") {
          shot = await cdp.captureScreenshot(tab.id, { quality: 82, maxWidth: 1280 });
        }
      } else {
        if (liveTab.active) {
          shot = await cropVisibleTabRegion(liveTab, box, policy);
        }
        if (!shot?.image_base64 && typeof cdp?.captureZoomScreenshot === "function") {
          try {
            shot = await cdp.captureZoomScreenshot(tab.id, {
              x0: bx,
              y0: by,
              x1: bx + bw,
              y1: by + bh,
              coordinateSpace: "css_pixels",
              scale: 1.5,
            });
          } catch {
            shot = null;
          }
        }
        if (!shot?.image_base64) {
          shot = await captureVisibleTabPreview(liveTab, policy);
        }
        if (!shot?.image_base64 && typeof cdp?.captureScreenshot === "function") {
          shot = await cdp.captureScreenshot(tab.id, { quality: 82, maxWidth: 1280 });
        }
      }
      if (!shot?.image_base64) {
        port.postMessage({
          type: "tab_screenshot_attached",
          ok: false,
          error: "Failed to capture selected region.",
        });
        return;
      }
      const host = extractHostname(tabUrl);
      port.postMessage({
        type: "tab_screenshot_attached",
        ok: true,
        image_base64: shot.image_base64,
        mime_type: shot.mime_type || "image/jpeg",
        host,
        title: "Selected region",
      });
    } finally {
      if (hadOverlay) {
        await pushOverlay(state, cdp, tab.id, { action: "screenshot_show" }).catch(() => {});
      }
    }
  } catch (regionErr) {
    port.postMessage({
      type: "tab_screenshot_attached",
      ok: false,
      error: regionErr?.message || "Failed to capture region.",
    });
  }
}

export const TAB_COMMAND_HANDLERS = {
  ungroup_agent_tabs: handleUngroupAgentTabs,
  switch_tab: handleSwitchTab,
  add_tab_to_group: handleAddTabToGroup,
  remove_tab_from_group: handleRemoveTabFromGroup,
  close_agent_tabs: handleCloseAgentTabs,
  toggle_attach_active: handleToggleAttachActive,
  capture_tab_preview: handleCaptureTabPreview,
  get_mention_candidates: handleGetMentionCandidates,
  read_tab_selection: handleReadTabSelection,
  pick_page_element: handlePickPageElement,
  pick_page_region: handlePickPageRegion,
};
