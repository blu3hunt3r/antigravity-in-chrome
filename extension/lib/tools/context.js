/**
 * Shared execution context, isolated-script helpers, target/approval binding helpers,
 * and tab-bound pre-execution stage for extension browser tools.
 */

import { base64ImageDimensions, listOwnHostsInPage, parseKeyChord, preAttachDialogMessage } from "../cdp.js";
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
  dispatchUnifiedRefAction,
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
  buildPageSnapshotInPage,
  collectSecretFieldValuesInPage,
  describeActionTargetsInPage,
  isActiveElementSensitiveInPage,
  resolveAndHighlightRefInPage,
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
import { getTurnRegistry } from "../turn_registry.js";
import {
  describeTypingTargetInPage,
} from "./page_scripts.js";

export const DEFAULT_SCRIPT_TIMEOUT_MS = 12_000;
export const fallbackMotionPacer = createTabMotionPacer();
const SENSITIVE_TAB_URL_PARAMS = new Set([
  "sk",
  "token",
  "access_token",
  "id_token",
  "refresh_token",
  "code",
  "api_key",
  "apikey",
  "key",
  "secret",
  "password",
  "passwd",
  "pwd",
  "auth",
  "session",
  "sid",
  "jwt",
  "bearer",
  "sig",
  "signature",
]);

function redactSensitivePathSegments(pathname) {
  if (!pathname || !pathname.includes("=")) return pathname;
  return pathname
    .split("/")
    .map((seg) =>
      seg
        .split(";")
        .map((part) => {
          const eq = part.indexOf("=");
          if (eq < 0) return part;
          const rawKey = part.slice(0, eq);
          let decodedKey = rawKey;
          try {
            decodedKey = decodeURIComponent(rawKey.replace(/\+/g, " "));
          } catch {}
          return SENSITIVE_TAB_URL_PARAMS.has(decodedKey.trim().toLowerCase()) ? `${rawKey}=[REDACTED]` : part;
        })
        .join(";")
    )
    .join("/");
}

function redactUrlParamList(raw) {
  if (!raw) return raw;
  return raw
    .split("&")
    .map((part) => {
      const eq = part.indexOf("=");
      if (eq < 0) return part;
      const rawKey = part.slice(0, eq);
      let decodedKey = rawKey;
      try {
        decodedKey = decodeURIComponent(rawKey.replace(/\+/g, " "));
      } catch {}
      if (SENSITIVE_TAB_URL_PARAMS.has(decodedKey.trim().toLowerCase())) {
        return `${rawKey}=[REDACTED]`;
      }
      return part;
    })
    .join("&");
}

/**
 * Strip sensitive query and hash parameters (OAuth codes, tokens, API keys, passwords, signatures)
 * before returning tab URLs to the model in browser_list_tabs / spawned_tab metadata.
 */
export function sanitizeTabUrlForListing(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return "";
  let u;
  try {
    u = new URL(rawUrl);
  } catch {
    return rawUrl;
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    return rawUrl;
  }
  const base = `${u.protocol}//${u.host}${redactSensitivePathSegments(u.pathname)}`;
  const search = u.search ? `?${redactUrlParamList(u.search.slice(1))}` : "";
  let hash = u.hash || "";
  if (hash.length > 1) {
    const body = hash.slice(1);
    const qIdx = body.indexOf("?");
    if (qIdx >= 0) {
      hash = `#${body.slice(0, qIdx + 1)}${redactUrlParamList(body.slice(qIdx + 1))}`;
    } else if (body.includes("=")) {
      hash = `#${redactUrlParamList(body)}`;
    }
  }
  return `${base}${search}${hash}`;
}

// T4: the Hub's frame limit (auth_ok.max_frame_bytes, kept by HubSocketClient). A screenshot may use 70% of it
// as base64; the rest is room for the JSON around it and for the Hub's IPC reply that carries the same result.
// A whole tool_result frame may use 90% of it.
export function hubFrameLimit(hub) {
  const n = Number(hub?.maxFrameBytes);
  return Number.isFinite(n) && n > 0 ? n : DEFAULT_MAX_FRAME_BYTES;
}

export function screenshotByteBudget(hub) {
  return Math.floor(hubFrameLimit(hub) * 0.7);
}

// A5: how long a screenshot may take: the Hub's tool timeout (auth_ok.tool_timeout_seconds, kept by HubSocketClient)
// less a margin for the rest of the call, so a slow capture ends with the extension's own clear error and never with
// the Hub's timeout.
const CAPTURE_TIME_MARGIN_MS = 8_000;
const MIN_CAPTURE_TIME_MS = 5_000;
export function screenshotTimeBudgetMs(hub) {
  const s = Number(hub?.toolTimeoutSeconds);
  const hubMs = (Number.isFinite(s) && s > 0 ? s : DEFAULT_HUB_TOOL_TIMEOUT_SECONDS) * 1000;
  return Math.max(MIN_CAPTURE_TIME_MS, hubMs - CAPTURE_TIME_MARGIN_MS);
}

export async function runIsolatedScript(
  cdp,
  tabId,
  func,
  args = [],
  opts = {}
) {
  const { ignoreDialog = false, timeoutMs = DEFAULT_SCRIPT_TIMEOUT_MS, allFrames = false } = opts || {};
  const openDialogError = (dlg) =>
    dlg?.openedBeforeDebugger
      ? new Error(preAttachDialogMessage(tabId))
      : new Error(
          `Tab ${tabId} has an open JavaScript ${dlg?.type || "modal"} dialog ("${String(dlg?.message || "").slice(0, 120)}"). Call browser_handle_dialog first.`
        );
  if (!ignoreDialog) {
    const dlg = cdp.getPendingDialog(tabId);
    if (dlg) {
      throw openDialogError(dlg);
    }
  }
  const limit = Math.max(1000, Number(timeoutMs || DEFAULT_SCRIPT_TIMEOUT_MS));
  let timer = null;
  // A dialog that opens while the script runs blocks the script, so stop waiting as soon as CDP reports one.
  const dialogWait = !ignoreDialog && typeof cdp.onceDialogOpened === "function" ? cdp.onceDialogOpened(tabId) : null;
  try {
    const execPromise = chrome.scripting.executeScript({
      target: allFrames ? { tabId, allFrames: true } : { tabId },
      world: "ISOLATED",
      func,
      args,
    });
    execPromise.catch(() => {});
    const timeoutPromise = new Promise((_, reject) => {
      timer = setTimeout(() => {
        reject(
          new Error(
            `Isolated script timed out after ${limit}ms on tab ${tabId}. A JavaScript modal dialog (alert/confirm/prompt) or frozen page may be blocking execution — try browser_handle_dialog.`
          )
        );
      }, limit);
    });
    const racers = [execPromise, timeoutPromise];
    if (dialogWait) {
      racers.push(
        dialogWait.promise.then((dlg) => {
          throw openDialogError(dlg);
        })
      );
    }
    const results = await Promise.race(racers);
    // allFrames: every frame's { frameId, result } (frames the extension may not script are absent)
    if (allFrames) return Array.isArray(results) ? results : [];
    return results?.[0]?.result;
  } finally {
    if (timer != null) clearTimeout(timer);
    dialogWait?.cancel();
  }
}

async function invokeAllFramesContentRpc(tabId, op, args = {}, { timeoutMs = 2500 } = {}) {
  let frameIds = [0];
  try {
    if (typeof chrome !== "undefined" && typeof chrome.webNavigation?.getAllFrames === "function") {
      const rawFrames = await chrome.webNavigation.getAllFrames({ tabId }).catch(() => null);
      if (Array.isArray(rawFrames) && rawFrames.length > 0) {
        const seen = new Set();
        frameIds = [];
        for (const f of rawFrames) {
          const fid = Number(f?.frameId);
          if (Number.isInteger(fid) && fid >= 0 && !seen.has(fid)) {
            seen.add(fid);
            frameIds.push(fid);
          }
        }
        if (!seen.has(0)) frameIds.unshift(0);
      }
    }
  } catch {}
  return Promise.all(
    frameIds.map(async (frameId) => {
      try {
        const result = await invokeContentRpc(tabId, op, args, {
          frameId,
          ensure: true,
          timeoutMs,
        });
        return { frameId, result };
      } catch {
        return { frameId, result: null };
      }
    })
  );
}

// M5: the password-typing guard must look at the field that will receive the keys, also when it
// sits in a cross-origin frame (the top frame cannot read into it). Then the same check runs in
// every frame, and the frame that holds focus and could see the field answers. A check that fails
// or never reaches the focused field returns inspected:false, never "not sensitive".
export async function inspectFocusedFieldForTyping(cdp, tabId) {
  const unchecked = (why) => ({ isSensitive: false, inspected: false, reason: why });
  const useRpc = isContentRuntimeAvailable();
  let res;
  try {
    res = useRpc
      ? await invokeContentRpc(tabId, "is_active_element_sensitive", {}, { frameId: 0 })
      : await runIsolatedScript(cdp, tabId, isActiveElementSensitiveInPage, []);
  } catch (err) {
    return unchecked(`the focused field could not be inspected (${err?.message || err})`);
  }
  if (!res || typeof res !== "object") return unchecked("the focused field could not be inspected");
  if (res.isSensitive || res.inspected !== false) return res;
  let frames;
  try {
    frames = useRpc
      ? await invokeAllFramesContentRpc(tabId, "is_active_element_sensitive", {})
      : await runIsolatedScript(cdp, tabId, isActiveElementSensitiveInPage, [], { allFrames: true });
  } catch (err) {
    return unchecked(`the focused field is inside a cross-origin frame that could not be inspected (${err?.message || err})`);
  }
  // Only frames on the focus path report focused:true; the leaf of that path saw the field.
  const onFocusPath = frames.map((f) => f?.result).filter((r) => r && typeof r === "object" && r.focused === true);
  const secret = onFocusPath.find((r) => r.isSensitive);
  if (secret) return { isSensitive: true, inspected: true, reason: secret.reason };
  if (onFocusPath.some((r) => r.inspected === true)) return { isSensitive: false, inspected: true };
  return unchecked(res.reason || "the focused field could not be inspected");
}

// M3: the CDP accessibility tree (read_page use_cdp_ax_tree) reads field values from the browser,
// so the shared secret-field check never sees them. Every frame reports the values of its secret
// fields (collectSecretFieldValuesInPage); each one is removed from the tree text wherever it is a
// whole quoted string (a textbox value="..." or the field's inner StaticText "..."). Fail closed:
// without the top frame's answer the tree is withheld, and a cross-origin frame section whose
// origin did not answer is withheld.
export const AX_TREE_UNCHECKED_NOTICE =
  "(accessibility tree withheld: its field values could not be checked for passwords, card numbers or codes)";
const AX_FRAME_HEADER = /^# \[cross-origin-iframe session=\S+ origin=("(?:[^"\\]|\\.)*")\]$/;

export function redactSecretValuesInAxTree(axText, frames) {
  const answers = (Array.isArray(frames) ? frames : []).map((f) => f?.result).filter((r) => r && r.ok === true);
  const top = (Array.isArray(frames) ? frames : []).find((f) => f?.frameId === 0)?.result;
  if (!top || top.ok !== true) return AX_TREE_UNCHECKED_NOTICE;
  const okOrigins = new Set(answers.map((r) => String(r.origin || "")));
  const needles = new Set();
  for (const r of answers) {
    for (const raw of Array.isArray(r.values) ? r.values : []) {
      const v = String(raw || "");
      if (!v) continue;
      // read_page prints values cut to 80 chars and names to 140; a textarea shows one StaticText per line
      for (const piece of [v, ...v.split(/\r?\n/).filter((line) => line.trim().length >= 4)]) {
        for (const cut of [80, 140]) needles.add(JSON.stringify(piece.slice(0, cut)));
      }
    }
  }
  const out = [];
  let skipping = false;
  for (const line of String(axText || "").split("\n")) {
    const header = AX_FRAME_HEADER.exec(line);
    if (header) {
      let origin = "";
      try {
        origin = JSON.parse(header[1]);
      } catch {}
      skipping = !okOrigins.has(origin);
      out.push(skipping ? `${line} ${AX_TREE_UNCHECKED_NOTICE}` : line);
      continue;
    }
    if (skipping) continue;
    let redacted = line;
    for (const needle of needles) {
      if (redacted.includes(needle)) redacted = redacted.split(needle).join('"[REDACTED_PASSWORD]"');
    }
    out.push(redacted);
  }
  return out.join("\n");
}

// N5: the AX tree leaves out the extension's own overlay hosts (cdp.readCompactAxTree finds them through the
// extension's isolated world). Fail closed: when the page holds more own hosts than were found and left out,
// the tree is withheld and its ax_ refs are dropped, so the model never sees or targets the extension's UI.
export const AX_TREE_OWN_UI_NOTICE =
  "(accessibility tree withheld: the extension's own on-page controls could not be told apart from the page; use the snapshot)";

export async function readAxTreeWithoutSecrets(cdp, tabId, maxNodes) {
  // Values are collected before and after the tree read, so a field edited meanwhile is covered too
  const collect = () =>
    isContentRuntimeAvailable()
      ? invokeAllFramesContentRpc(tabId, "collect_secret_field_values", {}).catch(() => [])
      : runIsolatedScript(cdp, tabId, collectSecretFieldValuesInPage, [], { allFrames: true }).catch(() => []);
  const before = await collect();
  const ax = await cdp.readCompactAxTree(tabId, maxNodes);
  const after = await collect();
  const ownOnPage = await runIsolatedScript(cdp, tabId, listOwnHostsInPage, [true]).catch(() => null);
  const topOk = (list) => list.some((f) => f?.frameId === 0 && f?.result?.ok === true);
  if (typeof ownOnPage !== "number" || ownOnPage > (ax?.ownHosts || 0)) {
    cdp.axNodeMap?.delete?.(tabId);
    return AX_TREE_OWN_UI_NOTICE;
  }
  if (!topOk(before) || !topOk(after)) return AX_TREE_UNCHECKED_NOTICE;
  return redactSecretValuesInAxTree(ax?.text || "", [...before, ...after]);
}

// A tab created on about:blank must have committed it before the debugger attaches: about: URLs are outside the
// policy, and a policy-denied commit detaches the debugger again.
export async function waitForBlankCommit(tabId, timeoutMs = 2000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const t = await chrome.tabs.get(tabId);
      if (t.url === "about:blank" && t.status === "complete") return true;
    } catch {
      return false;
    }
    await new Promise((r) => setTimeout(r, 20));
  }
  return false;
}

// A dialog in the page's inline scripts or onload handler keeps the tab "loading" until it is closed, so stop
// waiting for the load as soon as CDP reports a dialog. N6: also stop waiting when the local-network guard
// stopped the main frame (an aborted load may never report "complete" with a new URL).
export async function waitForLoadOrDialog(tabId, timeoutMs, waitOpts, dialogWait, blockWait = null) {
  const loaded = waitForTabComplete(tabId, timeoutMs, waitOpts);
  if (!dialogWait && !blockWait) return loaded;
  const racers = [loaded.then((t) => ({ t }))];
  if (dialogWait) racers.push(dialogWait.promise.then(() => null));
  if (blockWait) {
    racers.push(blockWait.promise.then(() => new Promise((r) => setTimeout(() => r(null), 150))));
  }
  const winner = await Promise.race(racers);
  return winner ? winner.t : chrome.tabs.get(tabId);
}

// --- N6: local-network stops (see local_network_guard.js) ---
const LOCAL_STOP_STAGE_TEXT = {
  request: "The request was not sent.",
  response: "Its response was discarded before the page loaded.",
  committed: "Loading was stopped and the page is withheld.",
  unguarded: "The page is withheld.",
  gate: "Nothing was read from it.",
};

export function localStopFacts(block) {
  return {
    ...(Number.isInteger(block.tab_id) ? { tab_id: block.tab_id } : {}),
    url: String(block.url || ""),
    host_port: String(block.host_port || ""),
    ip: String(block.ip || ""),
    address_space: String(block.address_space || ""),
    why: String(block.why || ""),
    hard_blocked: Boolean(block.hard_blocked),
    frame: block.frame === "sub" ? "sub" : "main",
    stage: String(block.stage || ""),
    from_url: String(block.from_url || ""),
    error_page: Boolean(block.error_page),
  };
}

/** Error thrown when a navigation tool ended on (or a tool would act on) an unpermitted local address. */
export function localNetworkStopError(block, { phase = "navigation", tool = "" } = {}) {
  const facts = { ...localStopFacts(block), phase };
  let text;
  if (phase === "before") {
    text = facts.error_page
      ? `${tool || "This tool"} was not run: the tab shows Chrome's blocked page for ${facts.url}. The page tried ` +
        `to open a local network address that was not approved (${facts.why}). To open it, call browser_navigate ` +
        "with that URL; the user is asked first."
      : `${tool || "This tool"} was not run: the tab shows ${facts.url}, a local network address that was not ` +
        `approved (${facts.why}). ${LOCAL_STOP_STAGE_TEXT.gate}`;
  } else {
    const from = facts.from_url && facts.from_url !== facts.url ? `${facts.from_url} tried to open` : "The navigation reached";
    text =
      `Navigation stopped: ${from} ${facts.url}, a local network address that was not approved (${facts.why}). ` +
      (LOCAL_STOP_STAGE_TEXT[facts.stage] || "");
  }
  const err = new Error(text.trim());
  err.localNetworkBlock = facts;
  return err;
}

// The main-frame stop of a navigation tool, or (for a load the guard did not see) the gate's verdict on where
// the tab ended. Marks the tab's stops as reported: the tool's error carries them.
export function localNavigationStop(guard, tabId, sinceSeq, finalUrl) {
  let stop = guard.blocksSince(tabId, sinceSeq).find((b) => b.frame === "main") || null;
  if (!stop) {
    const gate = guard.gateCheck(tabId, finalUrl);
    if (gate) stop = { ...gate.block, stage: gate.kind === "blocked_page" ? "request" : "unguarded" };
  }
  if (stop) guard.takeUnreported(tabId);
  return stop;
}

export function localStopNotices(blocks) {
  return blocks.slice(-5).map((b) => {
    const f = localStopFacts(b);
    return { url: f.url, host_port: f.host_port, why: f.why, frame: f.frame, from_url: f.from_url };
  });
}

export async function pushOverlay(state, cdp, tabId, payload, opts = {}) {
  const isHideOrShot =
    payload.action === "hide" || payload.action === "screenshot_hide" || payload.action === "screenshot_show";
  if (opts?.abortSignal?.aborted && !isHideOrShot) return;
  if (!state.showAgentOverlay && !isHideOrShot) return;
  if (cdp.getPendingDialog(tabId)) return;
  try {
    const theme = getSessionTheme(state, opts?.sessionKey || null);
    await runIsolatedScript(
      cdp,
      tabId,
      updateAgentOverlayInPage,
      [{ accentColor: theme.hex, ...payload }],
      { timeoutMs: 1500 }
    );
    const hadOverlay = state.overlayTabs.has(tabId);
    if (payload.action === "hide") {
      state.overlayTabs.delete(tabId);
    } else if (state.showAgentOverlay && payload.action !== "screenshot_hide" && payload.action !== "screenshot_show") {
      state.overlayTabs.add(tabId);
    }
    if (hadOverlay !== state.overlayTabs.has(tabId)) {
      persistSessionState(state);
    }
  } catch {}
}

export async function clearAllOverlays(state, cdp) {
  const ids = [...state.overlayTabs];
  state.overlayTabs.clear();
  await Promise.allSettled(ids.map((id) => pushOverlay(state, cdp, id, { action: "hide" })));
}

export async function maybeInlineSnapshot(
  cdp,
  policy,
  tabId,
  enabled,
  { mode = "diff" } = {}
) {
  if (!enabled) return null;
  if (cdp.getPendingDialog(tabId)) return null;
  try {
    const freshTab = await chrome.tabs.get(tabId);
    const check = policy.validateUrl(freshTab.pendingUrl || freshTab.url || "");
    if (!check.allowed) return null;
    const isDiff = mode === "diff";
    let snap = null;
    if (isContentRuntimeAvailable()) {
      snap = await readUnifiedMultiFrameSnapshot(tabId, policy, {
        interactive_only: true,
        depth: 12,
        max_nodes: 200,
        snapshot_mode: isDiff ? "diff" : "full",
      }).catch(() => null);
    } else {
      snap = await runIsolatedScript(cdp, tabId, buildPageSnapshotInPage, [
        {
          interactiveOnly: true,
          maxDepth: 12,
          maxNodes: 200,
          preserveExistingRefs: true,
          snapshotMode: isDiff ? "diff" : "full",
        },
      ]);
    }
    return snap && snap.ok ? snap.snapshot : null;
  } catch {
    return null;
  }
}

export async function resolvePoint(
  cdp,
  tabId,
  { ref_id, x, y, coordinate_space },
  actionLabel,
  { scrollIntoView = true, policy = null } = {}
) {
  if (ref_id) {
    if (String(ref_id).startsWith("ax_")) {
      const loc = await cdp.resolveAxNodeBox(tabId, String(ref_id));
      return { x: loc.x, y: loc.y, label: loc.label, riskText: loc.riskText || loc.label, loc };
    }
    if (isContentRuntimeAvailable()) {
      const refStr = String(ref_id);
      const parsedRef = parseFrameRefId(refStr);
      const loc = parsedRef
        ? await dispatchUnifiedRefAction(tabId, policy, "resolve_ref", refStr, {
            actionLabel,
            scrollIntoView,
          })
        : await invokeContentRpc(
            tabId,
            "resolve_ref",
            { refId: refStr, actionLabel, scrollIntoView },
            { frameId: 0 }
          );
      if (!loc || !loc.ok) {
        throw new Error(loc?.error || `Unable to resolve ${ref_id}`);
      }
      return { x: loc.x, y: loc.y, label: loc.label, riskText: loc.riskText || loc.label, loc };
    }
    const loc = await runIsolatedScript(cdp, tabId, resolveAndHighlightRefInPage, [
      ref_id,
      actionLabel,
      scrollIntoView,
    ]);
    if (!loc || !loc.ok) {
      throw new Error(loc?.error || `Unable to resolve ${ref_id}`);
    }
    return { x: loc.x, y: loc.y, label: loc.label, riskText: loc.riskText || loc.label, loc };
  }
  if (x == null || y == null) {
    throw new Error("Provide either ref_id or (x, y) coordinates");
  }
  const rawX = Number(x);
  const rawY = Number(y);
  if (!Number.isFinite(rawX) || !Number.isFinite(rawY)) {
    throw new Error(`Invalid coordinates (${x}, ${y}): x and y must be finite numbers.`);
  }
  const { cssWidth, cssHeight } = cdp?.attachedTabs?.has?.(tabId)
    ? await cdp.getViewportCss(tabId)
    : (await runIsolatedScript(cdp, tabId, () => ({
        cssWidth: document.documentElement?.clientWidth || window.innerWidth || 1280,
        cssHeight: document.documentElement?.clientHeight || window.innerHeight || 800,
      })).catch(() => null)) || { cssWidth: 1280, cssHeight: 800 };
  let px = rawX;
  let py = rawY;
  if (coordinate_space !== "css_pixels") {
    if (rawX < 0 || rawX > 1000 || rawY < 0 || rawY > 1000) {
      throw new Error(
        `Coordinates (${rawX}, ${rawY}) out of bounds for normalized_1000 space (must be within [0, 1000]).`
      );
    }
    px = Math.round((rawX / 1000) * cssWidth);
    py = Math.round((rawY / 1000) * cssHeight);
  } else if (rawX < 0 || rawX > cssWidth || rawY < 0 || rawY > cssHeight) {
    throw new Error(
      `Coordinates (${rawX}, ${rawY}) out of bounds for viewport (${cssWidth}x${cssHeight} css_pixels).`
    );
  }
  return { x: px, y: py, label: `(${px},${py})`, riskText: "", loc: null };
}

// Element tools whose approval is bound to the exact element the user saw on the approval card (H1).
// The Hub reads the target(s) with __internal_describe_target before asking, then sends the binding
// hash(es) back with the approved call; the action is refused if the live element no longer matches.
export const APPROVAL_BOUND_TOOLS = new Set([
  "browser_click_ref",
  "browser_click_at",
  "browser_press_and_hold",
  "browser_type_text",
  "browser_select_option",
  "browser_form_input",
  "browser_press_key",
]);

export async function approvalTargetSpecs(cdp, tabId, tool, args = {}) {
  if (tool === "browser_click_ref") {
    const ref = String(args.ref_id || "");
    if (ref.startsWith("ax_")) {
      const loc = await cdp.resolveAxNodeBox(tabId, ref);
      return [{ kind: "point", x: loc.x, y: loc.y }];
    }
    return [{ kind: "ref", ref }];
  }
  if (tool === "browser_click_at") {
    const pt = await resolvePoint(cdp, tabId, { x: args.x, y: args.y, coordinate_space: args.coordinate_space }, "click");
    return [{ kind: "point", x: pt.x, y: pt.y }];
  }
  if (tool === "browser_press_and_hold") {
    if (args.ref_id) {
      const ref = String(args.ref_id);
      if (ref.startsWith("ax_")) {
        const loc = await cdp.resolveAxNodeBox(tabId, ref);
        return [{ kind: "point", x: loc.x, y: loc.y }];
      }
      return [{ kind: "ref", ref }];
    }
    const pt = await resolvePoint(
      cdp,
      tabId,
      { x: args.x, y: args.y, coordinate_space: args.coordinate_space || "css_pixels" },
      "click"
    );
    return [{ kind: "point", x: pt.x, y: pt.y }];
  }
  if (tool === "browser_type_text") {
    if (args.ref_id) {
      const ref = String(args.ref_id);
      if (ref.startsWith("ax_")) {
        const loc = await cdp.resolveAxNodeBox(tabId, ref);
        return [{ kind: "point", x: loc.x, y: loc.y }];
      }
      return [{ kind: "ref", ref }];
    }
    return [{ kind: "focused" }];
  }
  if (tool === "browser_select_option") return [{ kind: "ref", ref: String(args.ref_id || "") }];
  if (tool === "browser_form_input") {
    const fields = Array.isArray(args.fields) ? args.fields : [];
    return fields.map((f) => ({ kind: "ref", ref: String(f?.ref_id || "") }));
  }
  if (tool === "browser_press_key") {
    if (args.ref_id) {
      const ref = String(args.ref_id);
      if (ref.startsWith("ax_")) {
        const loc = await cdp.resolveAxNodeBox(tabId, ref);
        return [{ kind: "point", x: loc.x, y: loc.y }];
      }
      return [{ kind: "ref", ref }];
    }
    return [{ kind: "focused" }];
  }
  return [];
}

export function expectedApprovalBindings(args = {}) {
  if (Array.isArray(args._expected_bindings)) return args._expected_bindings.map((h) => String(h || ""));
  return args._expected_binding_hash ? [String(args._expected_binding_hash)] : [];
}

/**
 * A6: will a line break typed into this ref press Enter where Enter submits? Judged from the ref's own element
 * (resolvePoint's loc) before anything is clicked, with the same rule as describeTypingTargetInPage uses after the
 * click: a textarea or a contenteditable editor takes line breaks as text. Focus inside a cross-origin frame cannot
 * be read after the click either, so an accessibility ref in such a frame counts as submitting.
 */
export function refLineBreakSubmits(loc, refId) {
  if (!loc) return true;
  if (loc.tagName === "TEXTAREA" || loc.isContentEditable) return false;
  if (String(refId || "").startsWith("ax_") && !loc.inIframe && (loc.multiline || loc.editable === "richtext")) {
    return false;
  }
  return true;
}
const CLICK_RECEIPT_MSG = "agy_click_receipt";
export const clickReceipts = new Map(); // token -> { tabId, messages: [] }
let clickReceiptEvent = null;

export function noteClickReceipt(msg, sender) {
  if (!msg || msg.type !== CLICK_RECEIPT_MSG) return false;
  if (typeof chrome === "undefined" || sender?.id !== chrome.runtime?.id) return false;
  const rec = clickReceipts.get(String(msg.token || ""));
  if (!rec || (sender?.tab?.id != null && sender.tab.id !== rec.tabId)) return false;
  rec.messages.push({
    phase: msg.phase === "press" ? "press" : msg.phase === "final" ? "final" : "other",
    reached: msg.reached === true,
    ambiguous: msg.ambiguous === true,
    stray: typeof msg.stray === "string" ? msg.stray.slice(0, 120) : null,
    blocked: msg.blocked === true,
  });
  return true;
}

export function ensureClickReceiptListener() {
  const ev = typeof chrome !== "undefined" ? chrome?.runtime?.onMessage : null;
  if (!ev || clickReceiptEvent === ev) return;
  ev.addListener((msg, sender) => {
    noteClickReceipt(msg, sender);
  });
  clickReceiptEvent = ev;
}

/**
 * Did the click land on the element? A click event decides when one was seen; otherwise a press that reached the
 * element (a control that acts on mousedown and goes away). An "opaque" element (a frame) only fails on a stray.
 */
export function clickReceiptVerdict(messages, { opaque = false } = {}) {
  const finals = messages.filter((m) => m.phase === "final");
  const presses = messages.filter((m) => m.phase === "press");
  const stray = [...finals, ...presses].find((m) => !m.reached && !m.ambiguous && m.stray);
  if (finals.length) {
    const landed = finals.some((m) => m.reached);
    return { landed, stray: landed ? null : finals.find((m) => m.stray)?.stray || stray?.stray || null, blocked: finals.some((m) => m.blocked) };
  }
  if (presses.some((m) => m.reached)) return { landed: true, stray: null, blocked: false };
  if (opaque) return { landed: !stray, stray: stray?.stray || null, blocked: Boolean(stray?.blocked) };
  return { landed: false, stray: stray?.stray || null, blocked: Boolean(stray?.blocked) };
}

export async function waitForClickReceipt(token, { timeoutMs = 400 } = {}) {
  const rec = clickReceipts.get(token);
  const deadline = Date.now() + timeoutMs;
  // An "ambiguous" final (the click went into a closed shadow root that holds the element) is settled only by the
  // element's own listener, whose message comes second
  const decided = () => rec.messages.some((m) => m.phase === "final" && (m.reached || !m.ambiguous));
  while (rec && !decided() && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 10));
  }
  clickReceipts.delete(token);
  return rec ? rec.messages : [];
}

export function randomToken() {
  const buf = new Uint32Array(4);
  crypto.getRandomValues(buf);
  return Array.from(buf, (v) => v.toString(16).padStart(8, "0")).join("");
}

const CALL_MODES = new Set(["strict", "balanced", "autonomous", "unattended"]);

/**
 * H4: determine whether a key chord (including inline chords like "Shift+a" or "Shift+Space")
 * emits printable text that must be checked by the password-field typing guard.
 */
export function isPrintableKeyPress(keyStr, modifiers = []) {
  const parsed = parseKeyChord(keyStr, modifiers);
  const hasCmdMod = parsed.modifiers.some((m) => m === "Control" || m === "Meta" || m === "Alt");
  if (hasCmdMod) return false;
  const baseKey = String(parsed.keyName || "");
  return [...baseKey].length === 1 || /^space(bar)?$/i.test(baseKey);
}

/**
 * The permission mode for this call's own approval checks. The Hub sends the mode it evaluated the
 * call in (tool_invoke.call_mode: the side-panel mode, or the terminal sessions mode for agy and other
 * MCP clients). An older Hub sends none, and an unknown value is not trusted: then the global mode.
 */
export function callModeFor(policy, hubCallMode) {
  const requested = CALL_MODES.has(hubCallMode) ? hubCallMode : policy?.mode || "strict";
  if (policy?._terminalModeKnown && typeof policy?.clampCallMode === "function") {
    return policy.clampCallMode(requested);
  }
  return requested;
}

export const ORIGIN_BIND_EXEMPT_TOOLS = new Set([
  "browser_navigate",
  "browser_navigate_history",
  "browser_switch_tab",
  "browser_list_tabs",
  "browser_get_active_tab",
  "browser_tab_group",
  "browser_downloads",
  "browser_clipboard",
  "browser_session_tabs",
  "browser_user_context",
  "__internal_get_tab_url",
  "__internal_describe_target",
]);

export const EMULATION_NETWORK_PRESETS = Object.freeze({
  online: { offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1 },
  offline: { offline: true, latency: 0, downloadThroughput: 0, uploadThroughput: 0 },
  slow_3g: { offline: false, latency: 2000, downloadThroughput: 50 * 1024, uploadThroughput: 50 * 1024 },
  fast_3g: { offline: false, latency: 562, downloadThroughput: 180 * 1024, uploadThroughput: 84 * 1024 },
  "4g": { offline: false, latency: 150, downloadThroughput: 512 * 1024, uploadThroughput: 384 * 1024 },
});

/**
 * Reset active CDP emulation overrides on a single tab so tabs are never left permanently
 * offline, geo-spoofed, or timezone-overridden after a turn ends or stops.
 */
export async function resetTabEmulation(state, cdp, tabId) {
  if (!Number.isInteger(tabId)) return false;
  state?.emulatedTabs?.delete?.(tabId);
  if (!cdp?.attachedTabs?.has?.(tabId) || typeof cdp?.send !== "function") return false;
  await Promise.allSettled([
    cdp.send(tabId, "Emulation.setEmulatedMedia", { features: [] }),
    cdp.send(tabId, "Network.emulateNetworkConditions", EMULATION_NETWORK_PRESETS.online),
    cdp.send(tabId, "Emulation.setTimezoneOverride", { timezoneId: "" }),
    cdp.send(tabId, "Emulation.setLocaleOverride", { locale: "" }),
    cdp.send(tabId, "Emulation.clearGeolocationOverride", {}),
    cdp.send(tabId, "Emulation.clearDeviceMetricsOverride", {}),
  ]);
  return true;
}

export async function resetEmulatedTabs(state, cdp, onlyTabIds = null) {
  if (!(state?.emulatedTabs instanceof Set) || state.emulatedTabs.size === 0) return [];
  const targets =
    Array.isArray(onlyTabIds) && onlyTabIds.length > 0
      ? onlyTabIds.filter((id) => Number.isInteger(id) && state.emulatedTabs.has(id))
      : [...state.emulatedTabs];
  if (targets.length === 0) return [];
  await Promise.allSettled(targets.map((tid) => resetTabEmulation(state, cdp, tid)));
  persistSessionState(state);
  return targets;
}

/**
 * Strip Google Docs Markdown image footnote blobs and inline base64 data:image URIs
 * so exported documents stay compact and readable without megabytes of raw base64.
 */
export function stripGSuiteBase64Blobs(raw) {
  const input = String(raw ?? "");
  let stripped = 0;

  // Continuation line helper for unbracketed multiline base64:
  // strictly base64 alphabet AND either >= 16 chars or contains digit/symbol/padding
  // so short prose words (e.g. "Summary", "Notes") on the following line are never consumed.
  const isBase64ContLine = (line) => {
    const t = line.trim();
    if (!t || !/^[A-Za-z0-9+/=]+$/.test(t)) return false;
    return t.length >= 16 || /[0-9+/=]/.test(t);
  };

  // Pass 1: Markdown reference-style image footnotes (supports multi-param MIME like
  // data:image/svg+xml;charset=utf-8;base64,... and wrapped multiline base64 payloads).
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

  // Pass 2: Inline data:image/...;base64,... URIs (linear-time scan supporting
  // multi-param MIME and wrapped multiline base64 >= 64 payload chars).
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

/**
 * Parse a Google Docs/Sheets/Slides URL into its authenticated export target, preserving
 * multi-account `/u/N/` prefixes (e.g. `/document/u/1/d/<id>/export?format=md`).
 */
export function buildGoogleWorkspaceExportTarget(rawUrl, format = "auto") {
  let u;
  try {
    u = new URL(String(rawUrl || ""));
  } catch {
    return null;
  }
  if ((u.protocol !== "https:" && u.protocol !== "http:") || u.hostname.toLowerCase() !== "docs.google.com") {
    return null;
  }
  const pathname = u.pathname || "";
  const docMatch = /^\/document\/(u\/\d+\/)?d\/([A-Za-z0-9_-]+)/.exec(pathname);
  const sheetMatch = /^\/spreadsheets\/(u\/\d+\/)?d\/([A-Za-z0-9_-]+)/.exec(pathname);
  const slideMatch = /^\/presentation\/(u\/\d+\/)?d\/([A-Za-z0-9_-]+)/.exec(pathname);
  if (!docMatch && !sheetMatch && !slideMatch) return null;

  const origin = u.origin;
  if (docMatch) {
    const acctPrefix = docMatch[1] || "";
    const docId = docMatch[2];
    if (!docId || docId === "e") return null;
    const fmt = String(format || "auto").toLowerCase();
    const exportFmt = fmt === "markdown" || fmt === "md" || fmt === "auto" ? "md" : "txt";
    return {
      docType: "google_docs",
      docId,
      exportFmt,
      exportUrl: `${origin}/document/${acctPrefix}d/${docId}/export?format=${exportFmt}`,
    };
  }
  if (sheetMatch) {
    const acctPrefix = sheetMatch[1] || "";
    const docId = sheetMatch[2];
    if (!docId || docId === "e") return null;
    const gidMatch =
      /(?:^|[#?&])gid=(\d+)/.exec(String(u.hash || "")) ||
      /(?:^|[#?&])gid=(\d+)/.exec(String(u.search || ""));
    return {
      docType: "google_sheets",
      docId,
      exportFmt: "csv",
      exportUrl: `${origin}/spreadsheets/${acctPrefix}d/${docId}/export?format=csv${gidMatch ? `&gid=${gidMatch[1]}` : ""}`,
    };
  }
  const acctPrefix = slideMatch[1] || "";
  const docId = slideMatch[2];
  if (!docId || docId === "e") return null;
  return {
    docType: "google_slides",
    docId,
    exportFmt: "txt",
    exportUrl: `${origin}/presentation/${acctPrefix}d/${docId}/export?format=txt`,
  };
}
export const MAX_CLIPBOARD_CHARS = 32_000;
export const MAX_CLIPBOARD_SLOTS = 64;

/**
 * Auto-wrap top-level `await` or `return` expressions inside an async IIFE without
 * touching nested functions, comments, or string literals (pure lexical scan).
 */
export function prepareEvaluateExpression(rawExpr) {
  const src = String(rawExpr ?? "");
  const trimmed = src.trim();
  if (!trimmed) return "";
  if (/^\(\s*async\s*(?:\(|function\b)/.test(trimmed)) {
    return trimmed;
  }
  const STATEMENT_KEYWORDS = new Set([
    "const",
    "let",
    "var",
    "for",
    "while",
    "do",
    "if",
    "switch",
    "try",
    "throw",
    "class",
    "function",
  ]);
  let braceDepth = 0;
  let parenDepth = 0;
  let hasTopLevelAwait = false;
  let hasTopLevelReturn = false;
  let hasTopLevelStatement = false;
  let state = "code"; // code | sq | dq | tmpl | line_comment | block_comment
  const tmplBraceStack = [];
  const isIdentStart = (ch) => /[A-Za-z_$]/.test(ch);
  const isIdentPart = (ch) => /[A-Za-z0-9_$]/.test(ch);

  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i];
    const next = trimmed[i + 1] || "";
    if (state === "line_comment") {
      if (ch === "\n") state = "code";
      continue;
    }
    if (state === "block_comment") {
      if (ch === "*" && next === "/") {
        i += 1;
        state = "code";
      }
      continue;
    }
    if (state === "sq") {
      if (ch === "\\") i += 1;
      else if (ch === "'") state = "code";
      continue;
    }
    if (state === "dq") {
      if (ch === "\\") i += 1;
      else if (ch === '"') state = "code";
      continue;
    }
    if (state === "tmpl") {
      if (ch === "\\") {
        i += 1;
      } else if (ch === "`") {
        state = "code";
      } else if (ch === "$" && next === "{") {
        tmplBraceStack.push(braceDepth);
        braceDepth += 1;
        i += 1;
        state = "code";
      }
      continue;
    }
    // state === "code"
    if (ch === "/" && next === "/") {
      i += 1;
      state = "line_comment";
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 1;
      state = "block_comment";
      continue;
    }
    if (ch === "'") {
      state = "sq";
      continue;
    }
    if (ch === '"') {
      state = "dq";
      continue;
    }
    if (ch === "`") {
      state = "tmpl";
      continue;
    }
    if (ch === "{") {
      braceDepth += 1;
      continue;
    }
    if (ch === "}") {
      braceDepth = Math.max(0, braceDepth - 1);
      if (tmplBraceStack.length > 0 && tmplBraceStack[tmplBraceStack.length - 1] === braceDepth) {
        tmplBraceStack.pop();
        state = "tmpl";
      }
      continue;
    }
    if (ch === "(") {
      parenDepth += 1;
      continue;
    }
    if (ch === ")") {
      parenDepth = Math.max(0, parenDepth - 1);
      continue;
    }
    if (braceDepth === 0 && parenDepth === 0 && ch === ";") {
      if (i < trimmed.length - 1 && trimmed.slice(i + 1).trim().length > 0) {
        hasTopLevelStatement = true;
      }
      continue;
    }
    if (isIdentStart(ch)) {
      const prev = i > 0 ? trimmed[i - 1] : "";
      let j = i + 1;
      while (j < trimmed.length && isIdentPart(trimmed[j])) j += 1;
      const word = trimmed.slice(i, j);
      if (braceDepth === 0 && prev !== ".") {
        if (word === "await") hasTopLevelAwait = true;
        else if (word === "return") hasTopLevelReturn = true;
        else if (parenDepth === 0 && STATEMENT_KEYWORDS.has(word)) hasTopLevelStatement = true;
      }
      i = j - 1;
    }
  }

  if (hasTopLevelReturn) {
    return `(async () => {\n${trimmed}\n})()`;
  }
  if (hasTopLevelAwait) {
    if (hasTopLevelStatement) {
      return `(async () => {\n${trimmed}\n})()`;
    }
    const noSemi = trimmed.replace(/;\s*$/, "");
    return `(async () => (\n${noSemi}\n))()`;
  }
  return src;
}

// T6: the actions the Hub watches for loops (same set as the Hub's _LOOP_TRACKED_TOOLS) + form_input
export const PAGE_STATE_TOOLS = new Set([
  "browser_click_ref",
  "browser_click_at",
  "browser_press_and_hold",
  "browser_hover",
  "browser_drag",
  "browser_type_text",
  "browser_scroll",
  "browser_select_option",
  "browser_press_key",
  "browser_form_input",
]);

export function createToolRunContext(ctx, tool, args = {}, opts = {}) {
  const { state, policy, cdp } = ctx;
  const approvedByUser = Boolean(opts.approvedByUser);
  // External terminal / CLI / SDK MCP callers must stay strictly isolated from Side Panel chats:
  // they never join a Side Panel chat's Chrome tab group, never overwrite activeTurnTabId, and
  // never have their tabs tracked in a Side Panel turn's auto-close list.
  const callSource =
    opts.source === "sidepanel" || opts.source === "mcp" || opts.source === "sdk" ? opts.source : null;
  const isExternalMcpCall = callSource === "mcp" || callSource === "sdk";
  const callChatId =
    !isExternalMcpCall && typeof opts.chatId === "string" && opts.chatId.trim() ? opts.chatId.trim() : null;
  const callerScope =
    typeof args._session_scope === "string" && args._session_scope.trim() ? args._session_scope.trim() : null;
  const tabRegistry = getTabRegistry(state);
  if (callerScope && (isExternalMcpCall || isExternalWorkspaceScope(callerScope))) {
    tabRegistry?.touchWorkspace?.(callerScope);
  }
  const resolvedCallerSessionKey = isExternalMcpCall
    ? null
    : (callChatId && findSessionKeyForChatId(state, callChatId)) ||
      (callChatId && getTurnRegistry(state).find({ chatId: callChatId })?.sessionKey) ||
      (!callChatId ? state.activeTurnSessionKey || state.sessionKey : null);
  const callerPrincipal = tabRegistry.resolvePrincipal({
    scope: callerScope,
    source: callSource,
    chatId: callChatId,
    sessionKey: resolvedCallerSessionKey,
  });
  const findOtherWorkspaceOwner = (tabId, tabGroupId = -1) =>
    tabRegistry.findOtherWorkspaceOwner(callerPrincipal, tabId, tabGroupId);
  const isOwnedByOtherActiveSidepanelChat = (tabId) =>
    tabRegistry.isOwnedByOtherActiveSidepanelChat(callerPrincipal, tabId);
  const isOwnedByActiveSidepanelTurn = (tabId) => tabRegistry.isOwnedByActiveSidepanelTurn(tabId);
  const isOwnedBySidepanelSession = (tabId, tabGroupId = -1) =>
    tabRegistry.isOwnedBySidepanelSession(tabId, tabGroupId);
  const assertCanAccessTab = (tabObj, { destructiveOrGroup = false } = {}) => {
    const op = destructiveOrGroup ? "destructive" : READ_ONLY_TOOLS.has(tool) ? "read" : "act";
    const verdict = tabRegistry.canAccess(callerPrincipal, tabObj, op, tool);
    if (!verdict.allowed) {
      const err = new Error(verdict.message);
      err.errorCode = verdict.code;
      throw err;
    }
  };
  const pickDistinctWorkspaceColor = async (excludeExtra = []) => {
    const used = new Set(excludeExtra.filter(Boolean));
    if (state.sessionWorkspaces instanceof Map) {
      for (const rec of state.sessionWorkspaces.values()) {
        if (rec?.color) used.add(rec.color);
      }
    }
    if (state.sessionGroups instanceof Map) {
      for (const rec of state.sessionGroups.values()) {
        if (rec?.color) used.add(rec.color);
      }
    }
    if (typeof chrome.tabGroups?.query === "function") {
      try {
        const liveGroups = await chrome.tabGroups.query({});
        for (const g of liveGroups || []) {
          if (g?.color) used.add(g.color);
        }
      } catch {}
    }
    const unused = CHROME_GROUP_PALETTE.find((c) => !used.has(c.name));
    if (unused) return unused.name;
    const count = state.sessionWorkspaces instanceof Map ? state.sessionWorkspaces.size : 0;
    return (CHROME_GROUP_PALETTE[count % CHROME_GROUP_PALETTE.length] || { name: "blue" }).name;
  };
  const getOrCreateWorkspace = async (scopeKey) => {
    const prev = state._workspaceCreateLock || Promise.resolve();
    let release;
    const next = new Promise((r) => {
      release = r;
    });
    const chain = prev.then(() => next, () => next);
    state._workspaceCreateLock = chain;
    await prev.catch(() => {});
    try {
      let ws = tabRegistry.getWorkspace(scopeKey);
      if (!ws) {
        const color = await pickDistinctWorkspaceColor();
        ws = tabRegistry.ensureWorkspace(scopeKey, { color, title: "Antigravity" });
      }
      return ws;
    } finally {
      if (state._workspaceCreateLock === chain) {
        state._workspaceCreateLock = null;
      }
      release();
    }
  };
  const getWorkspaceGroupIdForWindow = (ws, winId) => {
    if (!ws) return null;
    if (winId != null && ws.groupsByWindow && typeof ws.groupsByWindow[winId] === "number" && ws.groupsByWindow[winId] !== -1) {
      return ws.groupsByWindow[winId];
    }
    if (
      typeof ws.groupId === "number" &&
      ws.groupId !== -1 &&
      (winId == null || ws.windowId == null || ws.windowId === winId)
    ) {
      return ws.groupId;
    }
    return null;
  };
  const isThisWorkspaceGroup = (ws, gid) => {
    if (!ws || typeof gid !== "number" || gid === -1) return false;
    if (ws.groupId === gid) return true;
    if (ws.groupsByWindow && typeof ws.groupsByWindow === "object") {
      return Object.values(ws.groupsByWindow).includes(gid);
    }
    return false;
  };
  const resolveCallSessionKey = (tabObj = null) => {
    if (isExternalMcpCall) return null;
    if (callChatId) {
      const byChat = findSessionKeyForChatId(state, callChatId);
      if (byChat) return byChat;
      if (state.activeTurns instanceof Map) {
        for (const t of state.activeTurns.values()) {
          if (t?.chatId === callChatId && t.sessionKey) return t.sessionKey;
        }
      }
    }
    if (tabObj && typeof tabObj.id === "number") {
      const tabOwner = state.tabSessionKeys?.get?.(tabObj.id) || null;
      if (tabOwner) return tabOwner;
    }
    return callChatId ? callChatId : state.activeTurnSessionKey || state.sessionKey;
  };
  const focusOrHighlightTab = async (tabObj, { focus = false } = {}) => {
    if (!tabObj || typeof tabObj.id !== "number") return false;
    if (isExternalMcpCall) {
      if (focus) {
        try {
          await updateTab(tabObj.id, { active: true }, { reason: "explicit_switch_tab" });
        } catch {}
      }
      return false;
    }
    return highlightWorkingTab(state, policy, tabObj.id, {
      focus,
      sessionKey: resolveCallSessionKey(tabObj),
    });
  };
  // Never read from args: only the Hub's tool_invoke.call_mode field (handleToolInvoke) sets it
  const callMode = callModeFor(policy, opts.callMode);
  const expectedOrigin =
    typeof opts.expectedOrigin === "string" && opts.expectedOrigin.trim()
      ? opts.expectedOrigin.trim().toLowerCase()
      : null;
  const assertApprovedOrigin = (urlToCheck) => {
    if (!approvedByUser || !expectedOrigin || ORIGIN_BIND_EXEMPT_TOOLS.has(tool)) return;
    let liveOrigin = "";
    try {
      liveOrigin = new URL(String(urlToCheck || "")).origin.toLowerCase();
    } catch {
      liveOrigin = "";
    }
    if (!liveOrigin || liveOrigin === "null" || liveOrigin !== expectedOrigin) {
      throw new Error(
        `Approval origin mismatch for ${tool}: tab navigated away from ${expectedOrigin} (now ${liveOrigin || "unknown origin"}). Nothing was done; ask again.`
      );
    }
  };
  // The Hub decides the target tab once, checks policy against that tab's URL, and pins the
  // call to its id. With a pin the extension acts on exactly that tab and refuses any other.
  const pinnedTabId = Number.isInteger(opts.pinnedTabId) ? opts.pinnedTabId : null;
  const abortSignal = opts?.abortSignal || ctx?.abortSignal || null;
  const runIso = (tabId, func, fnArgs = [], isoOpts = {}) =>
    runIsolatedScript(cdp, tabId, func, fnArgs, isoOpts);
  const overlay = (tabId, payload) => {
    if (abortSignal?.aborted && payload?.action !== "hide") return Promise.resolve();
    const effectiveSessionKey = !isExternalMcpCall ? resolveCallSessionKey({ id: tabId }) || state.sessionKey : null;
    return pushOverlay(state, cdp, tabId, payload, { abortSignal, sessionKey: effectiveSessionKey });
  };
  const overlayGlide = (ms = 65) =>
    state.showAgentOverlay && !abortSignal?.aborted ? new Promise((r) => setTimeout(r, ms)) : Promise.resolve();
  const inlineSnapFor = (tabId, enabled, snapOpts = {}) =>
    maybeInlineSnapshot(cdp, policy, tabId, enabled, snapOpts);
  const pointFor = (tabId, spec, label, ptOpts) =>
    resolvePoint(cdp, tabId, spec, label, { ...(ptOpts || {}), policy });
  const describeLocalTargets = async (tabId, specs, strictOwn) => {
    if (isContentRuntimeAvailable()) {
      return invokeContentRpc(
        tabId,
        "describe_action_targets",
        { specs, strictOwn },
        { frameId: 0 }
      ).catch(() => null);
    }
    return runIso(tabId, describeActionTargetsInPage, [specs, { strictOwn }]);
  };
  const describeTargetSpecs = async (tabId, specs, { strictOwn = false } = {}) => {
    const list = Array.isArray(specs) ? specs : [];
    const oopifIndices = [];
    const localIndices = [];
    const localSpecs = [];
    for (let i = 0; i < list.length; i += 1) {
      const spec = list[i];
      const parsed = spec?.kind === "ref" ? parseFrameRefId(String(spec.ref || "")) : null;
      if (parsed?.isMultiFrame && parsed.frameId > 0 && isContentRuntimeAvailable()) {
        oopifIndices.push(i);
      } else {
        localIndices.push(i);
        localSpecs.push(spec);
      }
    }
    if (oopifIndices.length === 0) {
      return describeLocalTargets(tabId, list, strictOwn);
    }
    const merged = new Array(list.length);
    let url = "";
    let title = "";
    if (localSpecs.length > 0) {
      const localRes = await describeLocalTargets(tabId, localSpecs, strictOwn);
      if (!localRes || !localRes.ok || !Array.isArray(localRes.targets) || localRes.targets.length !== localSpecs.length) {
        return localRes || { ok: false, error: "Could not read the target element from the page" };
      }
      url = localRes.url || "";
      title = localRes.title || "";
      localIndices.forEach((origIdx, k) => {
        merged[origIdx] = localRes.targets[k];
      });
    }
    for (const origIdx of oopifIndices) {
      const spec = list[origIdx];
      const loc = await dispatchUnifiedRefAction(tabId, policy, "resolve_ref", String(spec.ref), {
        scrollIntoView: false,
      });
      if (!loc || !loc.ok) {
        return { ok: false, error: loc?.error || `Element ${spec.ref} not found or detached. Run browser_read_page again.` };
      }
      const f = loc.facts && typeof loc.facts === "object" ? loc.facts : {};
      merged[origIdx] = {
        ref: String(spec.ref),
        frame: "iframe",
        tag: String(f.tag || loc.tagName || "").toLowerCase(),
        role: String(f.role || ""),
        name: String(f.name || loc.label || ""),
        text: String(f.visibleText || ""),
        aria_label: String(f.ariaLabel || ""),
        value: String(f.buttonValue || ""),
        title: String(f.title || ""),
        href: String(f.href || loc.href || ""),
        form_action: String(f.formAction || loc.formAction || ""),
        input_type: String(f.inputType || ""),
        binding_hash: String(loc.bindingHash || ""),
      };
    }
    return { ok: true, targets: merged, url, title };
  };
  // H1: an approved element action must still target the exact element(s) shown on the approval
  // card. The binding hashes come from the Hub (read before the user was asked); a missing or
  // different hash refuses the action. There is no fallback to "act anyway".
  const assertApprovedTargets = async (tabId, specs, { strictOwn = false } = {}) => {
    const expected = expectedApprovalBindings(args);
    if (!expected.length || expected.length !== specs.length || expected.some((h) => !h)) {
      throw new Error(`Approval for ${tool} is not bound to the page element the user saw. Nothing was done; ask again.`);
    }
    const res = await describeTargetSpecs(tabId, specs, { strictOwn });
    if (!res || !res.ok || !Array.isArray(res.targets) || res.targets.length !== specs.length) {
      throw new Error(`${res?.error || "Could not re-read the approved element."} Nothing was done.`);
    }
    res.targets.forEach((t, i) => {
      if (t.binding_hash !== expected[i]) {
        throw new Error(
          `The approved element changed before ${tool} ran (now ${JSON.stringify(String(t.name || t.tag || "").slice(0, 80))} at ${t.ref}). Nothing was done; ask again.`
        );
      }
    });
    return res.targets;
  };
  const resolveScopedTab = async (explicitTabId) => {
    let resolved;
    if (pinnedTabId != null) {
      if (explicitTabId != null && explicitTabId !== pinnedTabId) {
        throw new Error(
          `Refusing to act on tab ${explicitTabId}: the Hub checked policy for tab ${pinnedTabId}`
        );
      }
      resolved = await chrome.tabs.get(pinnedTabId);
    } else if (explicitTabId != null) {
      resolved = await resolveTargetTab(explicitTabId);
    } else if (!isExternalMcpCall && state.activeTurnRunning) {
      const turnRec = getTurnRegistry(state).find(callChatId ? { chatId: callChatId } : {});
      const preferredTabId =
        typeof turnRec?.tabId === "number" ? turnRec.tabId : callChatId ? null : state.activeTurnTabId;
      if (typeof preferredTabId === "number") {
        try {
          resolved = await chrome.tabs.get(preferredTabId);
        } catch {
          getTurnRegistry(state).clearTabId(preferredTabId);
        }
      }
      if (!resolved) {
        resolved = await resolveTargetTab(undefined);
      }
    } else if (isExternalMcpCall && callerScope && state.sessionWorkspaces instanceof Map) {
      const ws = state.sessionWorkspaces.get(callerScope);
      if (ws?.tabIds instanceof Set && ws.tabIds.size > 0) {
        const candidates = [...ws.tabIds].reverse();
        for (const tid of candidates) {
          try {
            const live = await chrome.tabs.get(tid);
            if (live && typeof live.id === "number") {
              resolved = live;
              break;
            }
          } catch {
            tabRegistry.unregisterWorkspaceTab(callerScope, tid);
          }
        }
      }
      if (!resolved) {
        resolved = await resolveTargetTab(undefined);
      }
    } else {
      resolved = await resolveTargetTab(undefined);
    }
    assertCanAccessTab(resolved);
    return resolved;
  };

  // N6: first contact with a tab, Hub approvals carried by this call, then the gate's verdict on the tab
  const localNetworkGateFor = (tabObj, url) => {
    const guard = cdp.localNetworkGuard;
    if (!guard || !tabObj || !Number.isInteger(tabObj.id)) return null;
    guard.noteContact(tabObj.id, url, {
      agentCreated: state.agentCreatedTabs.has(tabObj.id),
      openerTabId: tabObj.openerTabId,
    });
    guard.addTabPermits(tabObj.id, args._local_network_permit);
    return guard.gateCheck(tabObj.id, url);
  };

  return {
    ctx,
    state,
    policy,
    cdp,
    hub: ctx.hub,
    tool,
    args,
    opts,
    approvedByUser,
    callSource,
    isExternalMcpCall,
    callChatId,
    callerScope,
    tabRegistry,
    callerPrincipal,
    findOtherWorkspaceOwner,
    isOwnedByOtherActiveSidepanelChat,
    isOwnedByActiveSidepanelTurn,
    isOwnedBySidepanelSession,
    assertCanAccessTab,
    pickDistinctWorkspaceColor,
    getOrCreateWorkspace,
    getWorkspaceGroupIdForWindow,
    isThisWorkspaceGroup,
    resolveCallSessionKey,
    focusOrHighlightTab,
    callMode,
    expectedOrigin,
    assertApprovedOrigin,
    pinnedTabId,
    abortSignal,
    runIso,
    overlay,
    overlayGlide,
    inlineSnapFor,
    pointFor,
    describeLocalTargets,
    describeTargetSpecs,
    assertApprovedTargets,
    resolveScopedTab,
    localNetworkGateFor,
  };
}

const DIALOG_TOLERANT_TOOLS = new Set([
  "browser_read_page",
  "browser_handle_dialog",
  "browser_navigate",
  "browser_navigate_history",
  "browser_wait",
  "browser_read_console",
  "browser_read_network",
  "browser_read_network_body",
  "browser_emulate",
  "browser_resize_viewport",
  "browser_evaluate_js",
  "browser_recording",
]);

function throwIfPendingDialogBlocksTool(cdp, tabId, tool) {
  if (DIALOG_TOLERANT_TOOLS.has(tool)) return;
  const dlg = cdp?.getPendingDialog?.(tabId);
  if (!dlg) return;
  throw new Error(
    dlg.openedBeforeDebugger
      ? preAttachDialogMessage(tabId)
      : `Tab ${tabId} has an open JavaScript ${dlg.type || "modal"} dialog ("${String(dlg.message || "").slice(0, 120)}"). Call browser_handle_dialog first.`
  );
}

export async function prepareTabExecution(runCtx, descriptor) {
  const {
    state,
    policy,
    cdp,
    tool,
    args,
    approvedByUser,
    callMode,
    assertApprovedOrigin,
    assertApprovedTargets,
    resolveScopedTab,
    localNetworkGateFor,
    focusOrHighlightTab,
  } = runCtx;

  // Page-scoped tools — enforce extension policy independently!
  const tab = await resolveScopedTab(args.tab_id);
  const liveTabUrl = tab.pendingUrl || tab.url || "";
  assertApprovedOrigin(liveTabUrl);
  const policyCheck = policy.canExecuteTool(tool, args, liveTabUrl);
  if (!policyCheck.allowed) {
    const err = new Error(`Extension security policy denied ${tool}: ${policyCheck.reason}`);
    err.errorCode = "policy_blocked";
    throw err;
  }
  // N6: never read or act on a page that sits on an unapproved local address (reached by a redirect, a
  // script navigation or DNS rebinding the guard could not stop, or Chrome's blocked page for one).
  const localGate = localNetworkGateFor(tab, liveTabUrl);
  if (localGate) throw localNetworkStopError(localGate.block, { phase: "before", tool });
  if (
    !READ_ONLY_TOOLS.has(tool) &&
    !approvedByUser &&
    callMode !== "unattended" &&
    policy.isSensitiveUrl(liveTabUrl)
  ) {
    return {
      earlyReturn: {
        needsApproval: true,
        resolvedLabel: liveTabUrl,
        error: `Mutating tool ${tool} on sensitive domain requires user approval`,
        currentUrl: liveTabUrl,
      },
    };
  }

  // Fail fast before attaching or touching DOM when a modal JS dialog is already blocking this tab.
  throwIfPendingDialogBlocksTool(cdp, tab.id, tool);

  const needsBackgroundFocusEmulation = Boolean(descriptor.needsBackgroundFocusEmulation);
  // Never steal Chrome's active tab away from the user's working tab.
  // Highlight/group stays non-disruptive (`focus: false`); background-tab interactions
  // use CDP focus emulation below instead of activating the tab on screen.
  const highlightPromise = focusOrHighlightTab(tab, { focus: false });

  // Dynamic debugger predicate keeps pure read-only Side Panel turns 100% debugger-free
  // while preserving attached sessions and dialog handling.
  const shouldAttachDebugger =
    typeof descriptor.needsDebugger === "function"
      ? Boolean(descriptor.needsDebugger(args, tab, runCtx))
      : Boolean(descriptor.needsDebugger);
  if (shouldAttachDebugger) {
    await cdp.ensureAttached(tab.id).catch(() => {});
  }
  throwIfPendingDialogBlocksTool(cdp, tab.id, tool);
  if (
    needsBackgroundFocusEmulation &&
    cdp.attachedTabs?.has?.(tab.id) &&
    typeof cdp.setFocusEmulation === "function" &&
    (await shouldEmulateBackgroundFocus(tab))
  ) {
    await cdp.setFocusEmulation(tab.id, true).catch(() => {});
  }

  // H1: approved type/select/fill/key actions re-read their target right before acting.
  // (click_ref checks inside resolve + the atomic pre-click verify; click_at right before dispatch.)
  if (approvedByUser && descriptor.approvalBound && !descriptor.selfVerifiesApproval) {
    await assertApprovedTargets(tab.id, await approvalTargetSpecs(cdp, tab.id, tool, args));
  }

  // V3 human-motion profile & non-blocking per-tab pacer (respects state.humanMotionEnabled !== false in real Chrome)
  const siteProfile = getSiteMotionProfile(liveTabUrl);
  const motionRng = typeof state?.motionRng === "function" ? state.motionRng : Math.random;
  const motionSleepFn = typeof state?.motionSleepFn === "function" ? state.motionSleepFn : undefined;
  const motionMode = resolveHumanMotionMode({
    stateHumanMotionEnabled: state?.humanMotionEnabled,
    fast: state?.fastMotion === true ? true : undefined,
    sleepFn: motionSleepFn,
  });
  const motionPacer = cdp?.motionPacer || fallbackMotionPacer;
  const paceTabAction = async () => {
    if (!motionMode.enabled) return;
    await motionPacer.pace(tab.id, siteProfile.minActionGapMs, {
      fast: motionMode.fast,
      sleepFn: motionSleepFn,
    });
  };
  const sleepHuman = async (ms) => {
    const dur = Math.max(0, Math.round(Number(ms) || 0));
    if (!motionMode.enabled || motionMode.fast || dur <= 0) return;
    if (motionSleepFn) {
      await motionSleepFn(dur);
    } else {
      await new Promise((r) => setTimeout(r, dur));
    }
  };
  const motionDispatchOpts = motionMode.enabled
    ? {
        humanMotion: true,
        fast: motionMode.fast,
        siteProfile,
        ...(motionSleepFn ? { sleepFn: motionSleepFn } : {}),
        ...(typeof state?.motionRng === "function" ? { rng: motionRng } : {}),
      }
    : { humanMotion: false, fast: true };

  return {
    tabCtx: {
      tab,
      liveTabUrl,
      policyCheck,
      localGate,
      highlightPromise,
      siteProfile,
      motionRng,
      motionSleepFn,
      motionMode,
      motionPacer,
      paceTabAction,
      sleepHuman,
      motionDispatchOpts,
    },
  };
}
