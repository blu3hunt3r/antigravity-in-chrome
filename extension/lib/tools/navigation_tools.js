/**
 * Browser navigation and history tools (browser_navigate, browser_navigate_history).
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


export const NAVIGATION_TOOLS = [
  {
    name: "browser_navigate",
    tabBound: false,
    readOnly: false,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: true,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: () => false,
    async execute(runCtx) {
    const { state, policy, cdp, args, isExternalMcpCall, callChatId, callerScope, getOrCreateWorkspace, getWorkspaceGroupIdForWindow, resolveCallSessionKey, focusOrHighlightTab, overlay, inlineSnapFor, resolveScopedTab } = runCtx;
    const check = policy.validateUrl(args.url);
    if (!check.allowed) {
      throw new Error(`Extension policy blocked navigation: ${check.reason}`);
    }
    let tab;
    let prevUrl = "";
    let navStartedAt = Date.now();
    // The debugger attaches before the page loads, so CDP reports a dialog from the page's inline scripts or
    // onload handler. A dialog that opens before the debugger attaches can only be dismissed, never accepted.
    let dialogWait = null;
    let beforeUnloadGuard = null;
    // N6: the local-network guard sees every document load of this navigation (30x, meta refresh, script
    // navigation, DNS rebinding) and stops the ones that reach a local address the Hub did not approve.
    // _local_network_permit comes only from the Hub (the approved or allowlisted host:port of args.url).
    const guard = cdp.localNetworkGuard || null;
    const guardSeq = guard ? guard.seq : 0;
    let guardTabId = null;
    let blockWait = null;
    const guardStart = (tabId, currentUrl, agentCreated, openerTabId = null) => {
      if (!guard) return;
      guard.noteContact(tabId, currentUrl, { agentCreated, openerTabId });
      guard.setTabPermits(tabId, args._local_network_permit);
      guard.beginAgentNavigation(tabId);
      guardTabId = tabId;
      blockWait = guard.onceMainFrameBlock(tabId);
    };
    const wantActive = args.active === true;
    try {
      if (args.new_tab) {
        // Open the tab on about:blank, attach, then load the page. The about:blank entry is removed from the
        // tab's history once the page has committed (see below).
        // H3: on macOS Chrome can stay running with zero open browser windows; chrome.tabs.create then throws
        // "No current window", so fall back to chrome.windows.create({ url: "about:blank", focused: true }).
        let hasNormalWindow = true;
        if (typeof chrome.windows?.getAll === "function") {
          try {
            const wins = await chrome.windows.getAll({ windowTypes: ["normal"] });
            hasNormalWindow = Array.isArray(wins) && wins.length > 0;
          } catch {}
        }
        const openInNewWindow = async () => {
          const win = await createWindow(
            { url: "about:blank", focused: false },
            { reason: "zero_window_fallback" }
          );
          const created = win?.tabs?.[0] || (await chrome.tabs.query({ windowId: win?.id, active: true }))?.[0];
          if (!created) throw new Error("Failed to open a new browser window for navigation");
          return created;
        };
        const targetWindowId = await resolvePreferredWindowId(state, callerScope);
        if (!hasNormalWindow && typeof chrome.windows?.create === "function") {
          tab = await openInNewWindow();
        } else {
          try {
            tab = await createTab(
              { url: "about:blank", active: wantActive, ...(targetWindowId != null ? { windowId: targetWindowId } : {}) },
              { reason: wantActive ? "explicit_navigate_active" : "navigate_new_tab" }
            );
          } catch (err) {
            if (
              /no current window|no window/i.test(String(err?.message || err || "")) &&
              typeof chrome.windows?.create === "function"
            ) {
              tab = await openInNewWindow();
            } else {
              throw err;
            }
          }
        }
        if (!isExternalMcpCall) {
          state.agentCreatedTabs.add(tab.id);
          addTurnCreatedTab(state, tab.id, callChatId || state.activeTurnChatId);
          const ownerSk = resolveCallSessionKey(tab);
          if (ownerSk) getTabRegistry(state).bindTabSession(tab.id, ownerSk);
        } else {
          state.agentCreatedTabs.add(tab.id);
        }
        // Track newly created tabs under the caller's workspace scope so concurrent AGY sessions
        // stay strictly isolated. Only join an existing Chrome group if this workspace already has
        // one in the same window (never auto-create a group or yank tabs across windows).
        if (callerScope) {
          const tabRegistry = getTabRegistry(state);
          const ws = isExternalMcpCall
            ? await getOrCreateWorkspace(callerScope)
            : tabRegistry.getWorkspace(callerScope);
          if (ws) {
            const tabWinId = typeof tab.windowId === "number" ? tab.windowId : null;
            tabRegistry.registerWorkspaceTab(callerScope, tab.id, { created: true, windowId: tabWinId });
            const existingGid = getWorkspaceGroupIdForWindow(ws, tabWinId);
            if (typeof existingGid === "number" && existingGid !== -1 && chrome.tabs?.group) {
              try {
                let canJoin = true;
                if (typeof chrome.tabGroups?.get === "function") {
                  const g = await chrome.tabGroups.get(existingGid);
                  if (!g || (tabWinId != null && g.windowId != null && g.windowId !== tabWinId)) {
                    canJoin = false;
                  }
                }
                if (canJoin) {
                  await groupTabs(state, [tab.id], { groupId: existingGid, windowId: tabWinId });
                }
              } catch {}
            }
          }
        }
        persistSessionState(state);
        prevUrl = "about:blank";
        guardStart(tab.id, "about:blank", true);
        if (await waitForBlankCommit(tab.id)) {
          await cdp.ensureAttached(tab.id).catch(() => {});
        }
        if (args.force === true && typeof cdp.armBeforeUnloadAutoAccept === "function") {
          beforeUnloadGuard = cdp.armBeforeUnloadAutoAccept(tab.id);
        }
        dialogWait = cdp.onceDialogOpened(tab.id);
        navStartedAt = Date.now();
        tab = await updateTab(
          tab.id,
          wantActive ? { url: args.url, active: true } : { url: args.url },
          { reason: wantActive ? "explicit_navigate_active" : "navigate" }
        );
      } else {
        const target = await resolveScopedTab(args.tab_id);
        prevUrl = target.url || "";
        if (/^https?:\/\//i.test(prevUrl) && !policy.validateUrl(prevUrl).allowed) {
          throw new Error(
            `Extension policy blocked navigating restricted tab (${prevUrl}). Open a new_tab=true instead.`
          );
        }
        guardStart(target.id, target.pendingUrl || prevUrl, state.agentCreatedTabs.has(target.id), target.openerTabId);
        // chrome:// pages cannot be attached; a dialog on the next page then needs the dismiss-only path.
        if (prevUrl === "about:blank" || (/^https?:\/\//i.test(prevUrl) && policy.validateUrl(prevUrl).allowed)) {
          await cdp.ensureAttached(target.id).catch(() => {});
        } else if (guard) {
          // N6: without the debugger the guard cannot see where this load goes (a redirect, or a name that
          // resolves to a local address). Load about:blank first and attach there, like the new_tab path.
          try {
            await updateTab(target.id, { url: "about:blank" }, { reason: "navigate_blank_prep" });
            if (await waitForBlankCommit(target.id)) {
              await cdp.ensureAttached(target.id).catch(() => {});
              prevUrl = "about:blank";
            }
          } catch {}
        }
        if (args.force === true && typeof cdp.armBeforeUnloadAutoAccept === "function") {
          beforeUnloadGuard = cdp.armBeforeUnloadAutoAccept(target.id);
        }
        dialogWait = cdp.onceDialogOpened(target.id);
        navStartedAt = Date.now();
        tab = await updateTab(
          target.id,
          wantActive ? { url: args.url, active: true } : { url: args.url },
          { reason: wantActive ? "explicit_navigate_active" : "navigate" }
        );
      }
      if (!isExternalMcpCall && state.activeTurnRunning) {
        getTurnRegistry(state).setTabId(tab.id, { chatId: callChatId || null });
      }
      await focusOrHighlightTab(tab, { focus: false });
      if (args.wait_until_loaded !== false) {
        tab = await waitForLoadOrDialog(
          tab.id,
          12000,
          { expectChange: true, previousUrl: prevUrl },
          dialogWait,
          blockWait
        );
      }
    } finally {
      beforeUnloadGuard?.cancel();
      dialogWait?.cancel();
      blockWait?.cancel();
      if (guardTabId != null) {
        if (args.wait_until_loaded === false && typeof guard.endAgentNavigationDeferred === "function") {
          guard.endAgentNavigationDeferred(guardTabId, 8000);
        } else {
          guard.endAgentNavigation(guardTabId);
        }
      }
    }
    let navHistory = null;
    if (cdp.attachedTabs.has(tab.id)) {
      try {
        navHistory = await cdp.send(tab.id, "Page.getNavigationHistory", {}, { timeoutMs: 1500 });
        if (args.new_tab) {
          const entries = Array.isArray(navHistory?.entries) ? navHistory.entries : [];
          if (entries.length > 1 && entries[0].url === "about:blank" && navHistory.currentIndex === entries.length - 1) {
            await cdp.send(tab.id, "Page.resetNavigationHistory", {}, { timeoutMs: 1500 });
          }
        }
      } catch {}
    }
    // Our own about:blank placeholder is not a destination (it stays when the load never commits, e.g. a download).
    const placeholderLeft = Boolean(args.new_tab) && !tab.pendingUrl && tab.url === "about:blank";
    const rawFinalUrl = placeholderLeft ? args.url : tab.pendingUrl || tab.url || args.url;
    // H2: Detect Chrome error pages (DNS failure, refused connection, TLS error) before postCheck
    // only for chrome-error:// itself; otherwise run policy/local-network checks first.
    const findRecentNetNavError = () => {
      const raw = cdp.networkLogs?.get?.(tab.id);
      const entries = raw instanceof Map ? [...raw.values()] : Array.isArray(raw) ? raw : [];
      if (entries.length === 0) return null;
      for (let i = entries.length - 1; i >= 0; i -= 1) {
        const e = entries[i];
        const ts = Number(e?.timestamp || e?.startedAt || 0);
        if (!e || (ts > 0 && ts < navStartedAt - 250)) continue;
        const errText = String(e.errorText || "").trim();
        if (e.navigationMarker && e.statusText === "navigation failed") {
          if (errText && !/^net::ERR_ABORTED$/i.test(errText)) return errText;
          if (!errText) return "net::ERR_FAILED";
        }
        if (
          e.type === "Document" &&
          e.isMainFrame !== false &&
          !e.frameSessionId &&
          /^net::ERR_/i.test(errText) &&
          !/^net::ERR_ABORTED$/i.test(errText)
        ) {
          return errText;
        }
      }
      return null;
    };
    const makeNavErrorResult = (reason, urlOut) => {
      const msg = `Navigation failed: ${reason}`;
      return {
        ok: false,
        error: msg,
        result: {
          ok: false,
          error: msg,
          navigation_error: true,
          tab_id: tab.id,
          url: urlOut,
          title: tab.title || "",
        },
        currentUrl: urlOut,
      };
    };
    if (/^chrome-error:/i.test(rawFinalUrl)) {
      const netErr = findRecentNetNavError();
      const titleErr = /\bnet::ERR_[A-Z0-9_]+\b/i.exec(tab.title || "")?.[0] || null;
      return makeNavErrorResult(netErr || titleErr || "Chrome error page (chrome-error://)", args.url);
    }
    const finalUrl = rawFinalUrl;
    const postCheck = policy.validateUrl(finalUrl);
    if (!postCheck.allowed) {
      await (cdp.detachForDeniedNavigation
        ? cdp.detachForDeniedNavigation(tab.id)
        : cdp.detach(tab.id)
      ).catch(() => {});
      throw new Error(`Extension policy blocked post-redirect destination: ${postCheck.reason}`);
    }
    // N6: a main-frame load stopped by the guard ends the navigation; nothing from that page is returned.
    // A load the guard could not see (no debugger) is judged by where it ended.
    const navStop = guard ? localNavigationStop(guard, tab.id, guardSeq, finalUrl) : null;
    if (navStop) throw localNetworkStopError(navStop, { phase: "navigation" });
    if (args.wait_until_loaded !== false) {
      let navFailureReason = null;
      const titleErr = /\bnet::ERR_[A-Z0-9_]+\b/i.exec(tab.title || "")?.[0] || null;
      const netErr = findRecentNetNavError();
      if (titleErr) {
        navFailureReason = titleErr;
      } else if (netErr) {
        navFailureReason = netErr;
      } else if (navHistory && Array.isArray(navHistory.entries)) {
        const curEntry = navHistory.entries[navHistory.currentIndex];
        if (curEntry && /^chrome-error:/i.test(String(curEntry.url || ""))) {
          navFailureReason = /\bnet::ERR_[A-Z0-9_]+\b/i.exec(curEntry.title || "")?.[0] || "Chrome error page (chrome-error://)";
        }
      }
      if (!navFailureReason && cdp.attachedTabs.has(tab.id)) {
        try {
          const ft = await cdp.send(tab.id, "Page.getFrameTree", {}, { timeoutMs: 1200 });
          const mainFrame = ft?.frameTree?.frame;
          if (mainFrame?.unreachableUrl || /^chrome-error:/i.test(String(mainFrame?.url || ""))) {
            navFailureReason =
              netErr ||
              (mainFrame?.unreachableUrl ? `unreachable URL (${mainFrame.unreachableUrl})` : "Chrome error page (chrome-error://)");
          }
        } catch {}
      }
      if (navFailureReason) {
        return makeNavErrorResult(navFailureReason, finalUrl);
      }
    }
    let hostLabel = "";
    try {
      hostLabel = new URL(finalUrl).hostname;
    } catch {}
    await overlay(tab.id, {
      action: "status",
      statusText: hostLabel ? `Opened ${hostLabel}` : "Opened page",
    });
    const inlineSnap = await inlineSnapFor(tab.id, Boolean(args.return_snapshot), { mode: "full" });
    const pendingDialog = cdp.getPendingDialog(tab.id);
    return {
      result: {
        tab_id: tab.id,
        url: tab.url || args.url,
        title: tab.title || "",
        ...(inlineSnap ? { snapshot: inlineSnap } : {}),
        ...(pendingDialog ? { pending_dialog: pendingDialog } : {}),
      },
      currentUrl: tab.url || args.url,
    };
    },
  },
  {
    name: "browser_navigate_history",
    tabBound: false,
    readOnly: false,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: true,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: () => false,
    async execute(runCtx) {
    const { state, policy, cdp, args, resolveScopedTab } = runCtx;
    const tab = await resolveScopedTab(args.tab_id);
    const prevUrl = tab.url || "";
    const preCheck = policy.canExecuteTool("browser_navigate_history", args, tab.pendingUrl || prevUrl);
    if (!preCheck.allowed) {
      throw new Error(`Extension security policy denied browser_navigate_history: ${preCheck.reason}`);
    }
    const act = args.action;
    // N6: back / forward / reload go through the local-network guard like browser_navigate
    const guard = cdp.localNetworkGuard || null;
    const guardSeq = guard ? guard.seq : 0;
    guard?.noteContact(tab.id, tab.pendingUrl || prevUrl, {
      agentCreated: state.agentCreatedTabs.has(tab.id),
      openerTabId: tab.openerTabId,
    });
    guard?.beginAgentNavigation(tab.id);
    const blockWait = guard ? guard.onceMainFrameBlock(tab.id) : null;
    // Attach before the page changes, so CDP reports a dialog from the next page's scripts or onload handler.
    await cdp.ensureAttached(tab.id).catch(() => {});
    const dialogWait = cdp.onceDialogOpened(tab.id);
    let updated;
    try {
      if (act === "back") {
        await navigateTabHistory(tab.id, "back");
      } else if (act === "forward") {
        await navigateTabHistory(tab.id, "forward");
      } else if (act === "hard_reload") {
        await cdp.send(tab.id, "Page.reload", { ignoreCache: true });
      } else {
        await navigateTabHistory(tab.id, "reload");
      }
      updated = await waitForLoadOrDialog(
        tab.id,
        10000,
        { expectChange: true, previousUrl: prevUrl },
        dialogWait,
        blockWait
      );
    } finally {
      dialogWait.cancel();
      blockWait?.cancel();
      guard?.endAgentNavigation(tab.id);
    }
    const postCheck = policy.validateUrl(updated.pendingUrl || updated.url || "");
    if (!postCheck.allowed) {
      await (cdp.detachForDeniedNavigation
        ? cdp.detachForDeniedNavigation(tab.id)
        : cdp.detach(tab.id)
      ).catch(() => {});
      throw new Error(`Extension policy blocked destination after history navigation: ${postCheck.reason}`);
    }
    // N6: a page restored from the back/forward cache makes no request, so where it ended is checked too
    const histStop = guard ? localNavigationStop(guard, tab.id, guardSeq, updated.pendingUrl || updated.url || "") : null;
    if (histStop) throw localNetworkStopError(histStop, { phase: "navigation" });
    const pendingDialog = cdp.getPendingDialog(updated.id);
    return {
      result: {
        action: act,
        tab_id: updated.id,
        url: updated.url || "",
        title: updated.title || "",
        ...(pendingDialog ? { pending_dialog: pendingDialog } : {}),
      },
      currentUrl: updated.url || "",
    };
    },
  },
];
