/**
 * Tab, window, group, and isolated session workspace tools.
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
import { isExplicitExternalPrefix } from "../scope.js";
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
  localStopNotices,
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


async function withWindowGroupLock(state, windowId, tabIds, fn) {
  const lockKey = typeof windowId === "number" ? windowId : null;
  const tracking = state?.groupingTabIds instanceof Set ? state.groupingTabIds : null;
  const ids = (Array.isArray(tabIds) ? tabIds : []).filter((id) => typeof id === "number");
  const runBody = async () => {
    try {
      return await fn();
    } finally {
      if (tracking) {
        for (const id of ids) tracking.delete(id);
      }
    }
  };
  if (lockKey == null || !(state?.windowGroupLocks instanceof Map)) {
    return await runBody();
  }
  const prev = state.windowGroupLocks.get(lockKey) || Promise.resolve();
  let result;
  let failure;
  let failed = false;
  const next = prev
    .catch(() => {})
    .then(async () => {
      try {
        result = await runBody();
      } catch (err) {
        failure = err;
        failed = true;
      }
    });
  state.windowGroupLocks.set(lockKey, next);
  await next;
  if (state.windowGroupLocks.get(lockKey) === next) {
    state.windowGroupLocks.delete(lockKey);
  }
  if (failed) throw failure;
  return result;
}

export const TAB_TOOLS = [
  {
    name: "browser_list_tabs",
    tabBound: false,
    readOnly: true,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: true,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: () => false,
    async execute(runCtx) {
    const { state, policy, cdp, args, callSource, isExternalMcpCall, callerScope, findOtherWorkspaceOwner, isOwnedByOtherActiveSidepanelChat, isOwnedByActiveSidepanelTurn, resolveCallSessionKey } = runCtx;
    const clipListingText = (value, maxLen) => {
      const s = String(value || "");
      return s.length > maxLen ? `${s.slice(0, maxLen - 1).trimEnd()}…` : s;
    };
    const allTabs = await chrome.tabs.query({});
    let allGroups = [];
    try {
      allGroups = await chrome.tabGroups.query({});
    } catch {}
    const isTabHiddenFromCaller = (t) => {
      if (!t || typeof t.id !== "number") return true;
      if (findOtherWorkspaceOwner(t.id, t.groupId)) return true;
      if (isExternalMcpCall && isOwnedByActiveSidepanelTurn(t.id)) return true;
      if (!isExternalMcpCall && isOwnedByOtherActiveSidepanelChat(t.id)) return true;
      return false;
    };
    const tabs = allTabs.filter((t) => !isTabHiddenFromCaller(t));
    const isGroupHiddenFromCaller = (g) => {
      if (!g || typeof g.id !== "number") return true;
      const wsOwner = findWorkspaceScopeByGroupId(state, g.id);
      if (wsOwner) {
        if (callerScope) return !getTabRegistry(state).areScopesEquivalent(wsOwner, callerScope);
        if (callSource === "sidepanel") return isExternalWorkspaceScope(wsOwner);
        if (isExternalMcpCall) return isExplicitExternalPrefix(wsOwner);
      }
      if (isExternalMcpCall && findSessionKeyByGroupId(state, g.id)) {
        if (allTabs.some((t) => t.groupId === g.id && isOwnedByActiveSidepanelTurn(t.id))) return true;
      }
      return false;
    };
    const groups = allGroups.filter((g) => !isGroupHiddenFromCaller(g));
    const activeTab = tabs.find((t) => t.active);
    const activeWindowId = activeTab?.windowId ?? null;
    const activeRawUrl = activeTab ? activeTab.pendingUrl || activeTab.url || "" : "";
    const safeCurrentUrl =
      activeRawUrl && policy.validateUrl(activeRawUrl).allowed ? sanitizeTabUrlForListing(activeRawUrl) : "";

    const currentWindowOnly = Boolean(args?.current_window_only);
    const agentOnly = Boolean(args?.agent_only);
    const queryStr = typeof args?.query === "string" ? args.query.trim().toLowerCase() : "";
    const rawLimit = args?.limit;
    const limit = Number.isInteger(rawLimit) ? Math.max(1, Math.min(rawLimit, 200)) : 10;
    const anyFilter = currentWindowOnly || agentOnly || Boolean(queryStr);
    const callerWs =
      callerScope && state.sessionWorkspaces instanceof Map ? state.sessionWorkspaces.get(callerScope) : null;
    const isAgentCreatedForCaller = (tabId) => {
      if (isExternalMcpCall && callerScope) {
        return Boolean(callerWs?.createdTabIds?.has?.(tabId) || callerWs?.tabIds?.has?.(tabId));
      }
      return state.agentCreatedTabs.has(tabId);
    };

    const prepared = tabs.map((t, idx) => {
      const rawUrl = t.pendingUrl || t.url || "";
      const allowed = Boolean(rawUrl) && policy.validateUrl(rawUrl).allowed;
      const agentCreated = isAgentCreatedForCaller(t.id);
      if (!allowed) {
        return {
          idx,
          haystack: "",
          entry: {
            id: t.id,
            title: "[restricted]",
            url: "[restricted_url]",
            active: Boolean(t.active),
            windowId: t.windowId,
            groupId: t.groupId,
            agent_created: agentCreated,
          },
        };
      }
      const sanitizedUrl = sanitizeTabUrlForListing(rawUrl);
      // N6: no title from a page on an unapproved local address
      const visibleTitle = cdp.localNetworkGuard?.hidesTitle(t.id, rawUrl) ? "" : t.title || "";
      return {
        idx,
        // Match query only against sanitized URL + visible title (never leaks restricted or N6-hidden titles)
        haystack: `${sanitizedUrl}\n${visibleTitle}`.toLowerCase(),
        entry: {
          id: t.id,
          title: clipListingText(visibleTitle, 80),
          url: clipListingText(sanitizedUrl, 140),
          active: Boolean(t.active),
          windowId: t.windowId,
          groupId: t.groupId,
          agent_created: agentCreated,
        },
      };
    });

    let filtered = prepared;
    if (currentWindowOnly && activeWindowId !== null) {
      filtered = filtered.filter((row) => row.entry.windowId === activeWindowId);
    }
    if (agentOnly) {
      filtered = filtered.filter((row) => row.entry.agent_created);
    }
    if (queryStr) {
      filtered = filtered.filter((row) => row.haystack && row.haystack.includes(queryStr));
    }

    let kept = filtered;
    let omittedTabs = 0;
    if (filtered.length > limit) {
      const callerGroupIds = new Set();
      if (isExternalMcpCall && callerWs) {
        if (typeof callerWs.groupId === "number" && callerWs.groupId !== -1) callerGroupIds.add(callerWs.groupId);
        if (callerWs.groupsByWindow && typeof callerWs.groupsByWindow === "object") {
          for (const gid of Object.values(callerWs.groupsByWindow)) {
            if (typeof gid === "number" && gid !== -1) callerGroupIds.add(gid);
          }
        }
      } else if (!isExternalMcpCall && state.sessionGroups instanceof Map) {
        const sk = resolveCallSessionKey();
        const rec = sk ? state.sessionGroups.get(sk) : null;
        if (rec) {
          if (typeof rec.groupId === "number" && rec.groupId !== -1) callerGroupIds.add(rec.groupId);
          if (rec.groupsByWindow && typeof rec.groupsByWindow === "object") {
            for (const gid of Object.values(rec.groupsByWindow)) {
              if (typeof gid === "number" && gid !== -1) callerGroupIds.add(gid);
            }
          }
        }
      }
      const priority = (row) => {
        if (row.entry.active) return 0;
        if (row.entry.groupId != null && row.entry.groupId !== -1 && callerGroupIds.has(row.entry.groupId)) return 1;
        if (row.entry.agent_created) return 2;
        if (activeWindowId !== null && row.entry.windowId === activeWindowId) return 3;
        return 4;
      };
      kept = [...filtered]
        .sort((a, b) => priority(a) - priority(b) || a.idx - b.idx)
        .slice(0, limit);
      omittedTabs = filtered.length - kept.length;
    }

    const keptTabs = kept.map((row) => row.entry);
    const filterGroups = omittedTabs > 0 || anyFilter;
    const keptGroupIds = filterGroups
      ? new Set(keptTabs.map((t) => t.groupId).filter((gid) => gid != null && gid !== -1))
      : null;

    const resultPayload = {
      tabs: keptTabs,
      groups: groups
        .filter((g) => !filterGroups || keptGroupIds.has(g.id))
        .map((g) => ({
          id: g.id,
          title: g.title || "",
          color: g.color,
          collapsed: Boolean(g.collapsed),
        })),
    };
    if (omittedTabs > 0 || anyFilter) {
      resultPayload.total_tabs = tabs.length;
    }
    if (omittedTabs > 0) {
      resultPayload.omitted_tabs = omittedTabs;
    }
    return {
      result: resultPayload,
      currentUrl: safeCurrentUrl,
    };
    },
  },
  {
    name: "browser_get_active_tab",
    tabBound: false,
    readOnly: true,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: true,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: () => false,
    async execute(runCtx) {
    const { policy, cdp, args, runIso, isExternalMcpCall, assertCanAccessTab, resolveScopedTab, localNetworkGateFor } = runCtx;
    let tab;
    if (args.tab_id == null && isExternalMcpCall) {
      tab = await resolveTargetTab(undefined);
      assertCanAccessTab(tab);
    } else {
      tab = await resolveScopedTab(args.tab_id);
    }
    const activeRawUrl = tab.pendingUrl || tab.url || "";
    const urlCheck = policy.validateUrl(activeRawUrl);
    const activeLocalGate = urlCheck.allowed ? localNetworkGateFor(tab, activeRawUrl) : null;
    const isAttached = Boolean(cdp.attachedTabs?.has?.(tab.id));
    // Stay 100% debugger-free on read-only turns: inspect pendingDialogs when attached or flagged pre-attach.
    const rawPending = cdp.pendingDialogs?.get?.(tab.id) ?? cdp.getPendingDialog?.(tab.id) ?? null;
    let pendingDialog = isAttached || rawPending?.openedBeforeDebugger ? rawPending : null;
    let viewport = null;
    if (urlCheck.allowed && !activeLocalGate && (!pendingDialog || pendingDialog.openedBeforeDebugger)) {
      try {
        viewport = await runIso(
          tab.id,
          () => ({
            css_width: window.innerWidth,
            css_height: window.innerHeight,
            device_pixel_ratio: window.devicePixelRatio || 1,
          }),
          [],
          { timeoutMs: 1200, ignoreDialog: Boolean(pendingDialog?.openedBeforeDebugger) }
        );
        if (pendingDialog?.openedBeforeDebugger) {
          cdp.pendingDialogs?.delete?.(tab.id);
          pendingDialog = null;
        }
      } catch (err) {
        if (/timed out/i.test(String(err?.message || err || ""))) {
          pendingDialog = {
            type: "unknown",
            message: "",
            defaultPrompt: "",
            url: "",
            openedBeforeDebugger: true,
            note: preAttachDialogMessage(tab.id),
          };
          cdp.pendingDialogs?.set?.(tab.id, pendingDialog);
        }
      }
    }
    const activeGate = localNetworkGateFor(tab, tab.pendingUrl || tab.url || "");
    return {
      result: {
        id: tab.id,
        // N6: the tab is on an unapproved local address: no title, and say why
        title: activeGate ? "" : tab.title || "",
        ...(activeGate ? { local_network_blocked: localStopNotices([activeGate.block]) } : {}),
        url: tab.url || "",
        status: tab.status,
        debugger_attached: isAttached,
        pending_dialog: pendingDialog,
        viewport,
      },
      currentUrl: tab.url || "",
    };
    },
  },
  {
    name: "browser_switch_tab",
    tabBound: false,
    readOnly: false,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: true,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: () => false,
    async execute(runCtx) {
    const { state, policy, args, isExternalMcpCall, callChatId, assertCanAccessTab, pinnedTabId, localNetworkGateFor } = runCtx;
    if (pinnedTabId != null && args.tab_id !== pinnedTabId) {
      throw new Error(
        `Refusing to switch to tab ${args.tab_id}: the Hub checked policy for tab ${pinnedTabId}`
      );
    }
    const target = await chrome.tabs.get(args.tab_id);
    assertCanAccessTab(target);
    const targetUrl = target.pendingUrl || target.url || "";
    const switchCheck = policy.validateUrl(targetUrl);
    if (!switchCheck.allowed) {
      throw new Error(`Extension policy blocked switching to restricted tab: ${switchCheck.reason}`);
    }
    const tab = await updateTab(args.tab_id, { active: true }, { reason: "explicit_switch_tab" });
    if (!isExternalMcpCall && state.activeTurnRunning) {
      getTurnRegistry(state).setTabId(tab.id, { chatId: callChatId || null });
    }
    if (tab.windowId != null && args.focus_window === true) {
      await focusWindow(tab.windowId, { reason: "explicit_focus_window" }).catch(() => {});
    }
    const switchGate = localNetworkGateFor(tab, tab.pendingUrl || tab.url || "");
    return {
      result: {
        tab_id: tab.id,
        url: tab.url || "",
        title: switchGate ? "" : tab.title || "",
        ...(switchGate ? { local_network_blocked: localStopNotices([switchGate.block]) } : {}),
      },
      currentUrl: tab.url || "",
    };
    },
  },
  {
    name: "browser_close_tab",
    tabBound: false,
    readOnly: false,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: false,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: () => false,
    async execute(runCtx) {
    const { state, policy, cdp, args, assertCanAccessTab, assertApprovedOrigin, resolveScopedTab } = runCtx;
    const tab = await resolveScopedTab(args.tab_id);
    assertCanAccessTab(tab, { destructiveOrGroup: true });
    const tabUrl = tab.pendingUrl || tab.url || "";
    assertApprovedOrigin(tabUrl);
    const isClosableScheme =
      /^https?:\/\//i.test(tabUrl) ||
      /^about:blank(?:$|[?#])/i.test(tabUrl) ||
      /^chrome-error:/i.test(tabUrl);
    if (!tabUrl || !isClosableScheme || (/^https?:\/\//i.test(tabUrl) && !policy.validateUrl(tabUrl).allowed)) {
      throw new Error(`Extension policy blocked closing restricted tab: ${tabUrl || "[empty]"}`);
    }
    await removeTabs(tab.id, { cdp, reason: "browser_close_tab" });
    getTabRegistry(state).onTabRemoved(tab.id);
    persistSessionState(state);
    return { result: { closed_tab_id: tab.id }, currentUrl: tab.url || "" };
    },
  },
  {
    name: "browser_tab_group",
    tabBound: false,
    readOnly: false,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: true,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: () => false,
    async execute(runCtx) {
    const { state, policy, cdp, args, approvedByUser, isExternalMcpCall, callerScope, findOtherWorkspaceOwner, isOwnedBySidepanelSession, assertCanAccessTab, pickDistinctWorkspaceColor, getOrCreateWorkspace, getWorkspaceGroupIdForWindow, resolveCallSessionKey, resolveScopedTab } = runCtx;
    const act = args.action;
    if (act === "cleanup") {
      if (isExternalMcpCall) {
        const tabRegistry = getTabRegistry(state);
        const ws = callerScope ? tabRegistry.getWorkspace(callerScope) : null;
        const closed = [];
        if (ws) {
          for (const id of [...ws.createdTabIds]) {
            const wsOwner = findWorkspaceScopeByTabId(state, id);
            if (wsOwner && !tabRegistry.areScopesEquivalent(wsOwner, callerScope)) continue;
            let removed = false;
            try {
              await removeTabs(id, { cdp, reason: "browser_tab_group_cleanup" });
              closed.push(id);
              removed = true;
            } catch {
              // Confirm whether the tab is already gone before forgetting ownership
              if (typeof chrome !== "undefined" && typeof chrome.tabs?.get === "function") {
                removed = await chrome.tabs.get(id).then(() => false, () => true);
              }
            }
            if (removed) {
              tabRegistry.onTabRemoved(id);
            }
          }
          persistSessionState(state);
        }
        return {
          result: { ok: true, closed: closed.length, cleaned_up_tabs: closed },
          currentUrl: "",
        };
      }
      const effectiveSessionKey = resolveCallSessionKey() || state.sessionKey;
      // Never close the sole remaining tab inside ANY active session group (across all windows),
      // or Chrome will immediately slam that Side Panel shut while the user is reading!
      const remainingByGroup = new Map();
      const effectiveGroupIds = new Set();
      const allSessionGroupIds = new Set();
      const collectGroupIdsFromRec = (rec, targetSet) => {
        if (!rec || typeof rec !== "object") return;
        if (typeof rec.groupId === "number" && rec.groupId !== -1) {
          targetSet.add(rec.groupId);
        }
        if (rec.groupsByWindow && typeof rec.groupsByWindow === "object") {
          for (const gid of Object.values(rec.groupsByWindow)) {
            if (typeof gid === "number" && gid !== -1) targetSet.add(gid);
          }
        }
      };
      collectGroupIdsFromRec(state.sessionGroups?.get(effectiveSessionKey), effectiveGroupIds);
      if (state.sessionGroups instanceof Map) {
        for (const rec of state.sessionGroups.values()) {
          collectGroupIdsFromRec(rec, allSessionGroupIds);
        }
      }
      const effectiveGroupTabs = new Set();
      if (allSessionGroupIds.size > 0 && chrome.tabs?.query) {
        for (const gid of allSessionGroupIds) {
          const groupTabs = await chrome.tabs.query({ groupId: gid }).catch(() => []);
          const set = new Set();
          for (const t of groupTabs) {
            if (typeof t.id === "number") {
              set.add(t.id);
              if (effectiveGroupIds.has(gid)) effectiveGroupTabs.add(t.id);
            }
          }
          if (set.size > 0) remainingByGroup.set(gid, set);
        }
      }

      const closed = [];
      const keptSole = [];
      for (const id of [...state.agentCreatedTabs]) {
        // Never close tabs owned by an independent external AGY/MCP session workspace!
        if (isExternalWorkspaceScope(findWorkspaceScopeByTabId(state, id))) continue;
        const tabOwner = state.tabSessionKeys?.get?.(id) || null;
        const inEffectiveGroup = effectiveGroupTabs.has(id);
        let inOtherSessionGroup = false;
        for (const [gid, set] of remainingByGroup.entries()) {
          if (!effectiveGroupIds.has(gid) && set.has(id)) {
            inOtherSessionGroup = true;
            break;
          }
        }
        const ownedByEffective = tabOwner
          ? tabOwner === effectiveSessionKey
          : inEffectiveGroup || (!inOtherSessionGroup && effectiveSessionKey === state.sessionKey);
        if (!ownedByEffective) continue;

        let isSoleInActiveGroup = false;
        for (const set of remainingByGroup.values()) {
          if (set.has(id) && set.size <= 1) {
            isSoleInActiveGroup = true;
            break;
          }
        }
        if (isSoleInActiveGroup) {
          keptSole.push(id);
          continue;
        }
        let removed = false;
        try {
          await removeTabs(id, { cdp, reason: "browser_tab_group_cleanup" });
          closed.push(id);
          for (const set of remainingByGroup.values()) set.delete(id);
          removed = true;
        } catch {
          if (typeof chrome !== "undefined" && typeof chrome.tabs?.get === "function") {
            removed = await chrome.tabs.get(id).then(() => false, () => true);
          }
        }
        if (removed) {
          getTabRegistry(state).onTabRemoved(id);
        }
      }
      persistSessionState(state);
      await broadcastGroupedTabs(state, policy);
      return {
        result: {
          cleaned_up_tabs: closed,
          ...(keptSole.length > 0 ? { kept_sole_group_tabs: keptSole } : {}),
        },
        currentUrl: "",
      };
    }
    if (isExternalMcpCall && act !== "ungroup" && (!Array.isArray(args.tab_ids) || args.tab_ids.length === 0)) {
      throw new Error("External MCP browser_tab_group requires explicit tab_ids.");
    }
    const rawTabIds = args.tab_ids?.length ? args.tab_ids : [(await resolveScopedTab()).id];
    if (act === "ungroup") {
      const eligibleTabIds = [];
      const toUngroupInChrome = [];
      const skippedUserGroup = [];
      const skippedOtherSession = [];
      for (const tid of rawTabIds) {
        let t;
        try {
          t = await chrome.tabs.get(tid);
        } catch {
          continue;
        }
        const tabCheck = policy.validateUrl(t.pendingUrl || t.url || "");
        if (!tabCheck.allowed) {
          throw new Error(`Extension policy blocked ungrouping restricted tab ${tid}: ${tabCheck.reason}`);
        }
        if (findOtherWorkspaceOwner(tid, t.groupId)) {
          skippedOtherSession.push(tid);
          continue;
        }
        if (isExternalMcpCall && (isOwnedBySidepanelSession(tid, t.groupId) || state.agentGroupedTabs?.has?.(tid))) {
          skippedOtherSession.push(tid);
          continue;
        }
        const inGroup = typeof t.groupId === "number" && t.groupId !== -1;
        if (inGroup && !state.ownedGroupIds?.has(t.groupId)) {
          skippedUserGroup.push(tid);
          continue;
        }
        eligibleTabIds.push(tid);
        if (inGroup) toUngroupInChrome.push(tid);
      }
      const skippedUnowned = [...skippedOtherSession, ...skippedUserGroup];
      if (eligibleTabIds.length === 0) {
        if (skippedOtherSession.length > 0) {
          const err = new Error(
            `Refused to ungroup tab(s) ${skippedOtherSession.join(", ")}: they belong to another session.`
          );
          err.errorCode = "session_isolation_denied";
          throw err;
        }
        if (skippedUserGroup.length > 0) {
          throw new Error(
            `Refused to ungroup tab(s) ${skippedUserGroup.join(", ")}: they belong to a user tab group not owned by Antigravity or to another session.`
          );
        }
        throw new Error("No eligible tabs to ungroup.");
      }
      if (toUngroupInChrome.length > 0) {
        await ungroupTabs(toUngroupInChrome);
      }
      if (!isExternalMcpCall) {
        for (const id of eligibleTabIds) {
          state.agentGroupedTabs.delete(id);
          // Later page tools must not put the tab back into a group (T9)
          state.keepUngroupedTabs?.add(id);
        }
        persistSessionState(state);
        await broadcastGroupedTabs(state, policy);
      }
      return {
        result: {
          ungrouped: eligibleTabIds,
          ...(skippedUnowned.length > 0 ? { skipped_unowned: skippedUnowned } : {}),
        },
        currentUrl: "",
      };
    }
    const byWindow = new Map();
    const allowedTabIds = [];
    for (const tid of rawTabIds) {
      try {
        const t = await chrome.tabs.get(tid);
        assertCanAccessTab(t, { destructiveOrGroup: true });
        const inGroup = typeof t.groupId === "number" && t.groupId !== -1;
        if (inGroup && !state.ownedGroupIds?.has(t.groupId)) {
          throw new Error(
            `Extension policy blocked grouping tab ${tid}: tab belongs to a user tab group not owned by Antigravity`
          );
        }
        const rawUrl = t.pendingUrl || t.url || "";
        const tabCheck = policy.validateUrl(rawUrl);
        if (!tabCheck.allowed) {
          throw new Error(`Extension policy blocked grouping restricted tab ${tid}: ${tabCheck.reason}`);
        }
        if (!approvedByUser && policy.isSensitiveUrl(rawUrl)) {
          throw new Error(`Extension policy blocked grouping sensitive-domain tab ${tid}`);
        }
        if (!byWindow.has(t.windowId)) byWindow.set(t.windowId, []);
        byWindow.get(t.windowId).push(tid);
        allowedTabIds.push(tid);
      } catch (err) {
        if (/Extension policy blocked grouping|Session isolation blocked/i.test(err?.message || "")) throw err;
      }
    }
    if (allowedTabIds.length === 0) {
      throw new Error("No eligible tabs to group.");
    }
    if (isExternalMcpCall) {
      // External MCP grouping acts strictly on explicit tab_ids without mutating Side Panel state.
      const ws = callerScope ? await getOrCreateWorkspace(callerScope) : null;
      const chosenColorName = args.color
        ? (CHROME_GROUP_PALETTE.find((c) => c.name === args.color) || CHROME_GROUP_PALETTE[0]).name
        : ws?.color || (await pickDistinctWorkspaceColor());
      const groupTitle = args.title || ws?.title || "Antigravity";
      let lastGroupId = null;
      for (const [wid, wTabs] of byWindow.entries()) {
        const widNum = typeof wid === "number" ? wid : null;
        await withWindowGroupLock(state, widNum, wTabs, async () => {
          let existingGid = getWorkspaceGroupIdForWindow(ws, widNum);
          if (existingGid != null && typeof chrome.tabGroups?.get === "function") {
            try {
              const g = await chrome.tabGroups.get(existingGid);
              if (!g || (widNum != null && g.windowId != null && g.windowId !== widNum)) {
                existingGid = null;
              }
            } catch {
              existingGid = null;
            }
          }
          const gid = await groupTabs(state, wTabs, {
            groupId: existingGid,
            windowId: widNum,
            _alreadyLocked: true,
          });
          lastGroupId = gid;
          if (ws && callerScope) {
            const tabRegistry = getTabRegistry(state);
            rememberOwnedGroup(state, gid);
            tabRegistry.setWorkspaceGroup(callerScope, gid, {
              windowId: widNum,
              title: groupTitle,
              color: chosenColorName,
            });
            for (const tid of wTabs) {
              tabRegistry.registerWorkspaceTab(callerScope, tid, { created: false, windowId: widNum, groupId: gid });
            }
          }
          await updateTabGroup(gid, {
            title: groupTitle,
            color: chosenColorName,
          });
        });
      }
      if (ws) persistSessionState(state);
      return {
        result: {
          group_id: lastGroupId,
          tab_ids: allowedTabIds,
          title: groupTitle,
          color: chosenColorName,
        },
        currentUrl: "",
      };
    }
    const effectiveSessionKey = resolveCallSessionKey() || state.sessionKey;
    const chosenTheme = args.color
      ? CHROME_GROUP_PALETTE.find((c) => c.name === args.color) || getSessionTheme(state, effectiveSessionKey)
      : getSessionTheme(state, effectiveSessionKey);
    if (effectiveSessionKey === state.sessionKey) {
      state.sessionGroupColor = chosenTheme;
    }
    let lastGroupId = null;
    for (const [wid, wTabs] of byWindow.entries()) {
      await withWindowGroupLock(state, wid, wTabs, async () => {
        const prevRec = state.sessionGroups.get(effectiveSessionKey);
        const mergedGroupsByWindow =
          prevRec?.groupsByWindow && typeof prevRec.groupsByWindow === "object"
            ? { ...prevRec.groupsByWindow }
            : {};
        if (prevRec?.windowId != null && typeof prevRec.groupId === "number" && prevRec.groupId !== -1) {
          mergedGroupsByWindow[prevRec.windowId] = prevRec.groupId;
        }
        const existingGid = await resolveWindowAntigravityGroup(state, wid, effectiveSessionKey);
        const gid = await groupTabs(state, wTabs, {
          groupId: existingGid,
          windowId: wid,
          _alreadyLocked: true,
        });
        rememberOwnedGroup(state, gid); // E4: the extension created or reused its own group
        for (const tid of wTabs) state.keepUngroupedTabs?.delete(tid); // T9: grouped again on request
        if (effectiveSessionKey === state.sessionKey) {
          state.antigravityGroupsByWindow.set(wid, gid);
        }
        if (wid != null && typeof gid === "number" && gid !== -1) {
          mergedGroupsByWindow[wid] = gid;
        }
        const groupTitle = args.title || "Antigravity";
        state.sessionGroups.set(effectiveSessionKey, {
          groupId: gid,
          windowId: wid,
          groupsByWindow: { ...mergedGroupsByWindow },
          title: groupTitle,
          baseTitle: groupTitle.replace(/^✓\s*/, ""),
          color: chosenTheme.name,
          hex: chosenTheme.hex,
          done: false,
        });
        lastGroupId = gid;
        const tabRegistry = getTabRegistry(state);
        for (const tid of wTabs) {
          state.agentGroupedTabs.add(tid);
          tabRegistry.bindTabSession(tid, effectiveSessionKey);
        }
        await updateTabGroup(gid, {
          title: groupTitle,
          color: chosenTheme.name,
        });
      });
    }
    persistSessionState(state);
    await broadcastGroupedTabs(state, policy);
    return {
      result: {
        group_id: lastGroupId,
        tab_ids: allowedTabIds,
        title: args.title || "Antigravity",
        color: chosenTheme.name,
      },
      currentUrl: "",
    };
    },
  },
  {
    name: "browser_session_tabs",
    tabBound: false,
    readOnly: false,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: true,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: () => false,
    async execute(runCtx) {
    const { state, policy, cdp, args, approvedByUser, isExternalMcpCall, callChatId, callerPrincipal, isOwnedBySidepanelSession, getOrCreateWorkspace, getWorkspaceGroupIdForWindow, isThisWorkspaceGroup, resolveCallSessionKey } = runCtx;
    const tabRegistry = getTabRegistry(state);
    const scope = String(args._session_scope || "default");
    const ws = await getOrCreateWorkspace(scope);
    const action = String(args.action || "list").toLowerCase();

    const isTabOwnedByOtherSession = (tid, tabGroupId = -1) =>
      tabRegistry.findOtherWorkspaceOwner(callerPrincipal, tid, tabGroupId) != null;

    const pruneLiveTabs = async () => {
      const live = [];
      for (const tid of [...ws.tabIds]) {
        try {
          const t = await chrome.tabs.get(tid);
          if (t && typeof t.id === "number") live.push(t);
          else tabRegistry.unregisterWorkspaceTab(scope, tid);
        } catch {
          tabRegistry.unregisterWorkspaceTab(scope, tid);
        }
      }
      return live;
    };

    const formatWsTab = (t) => {
      const rawUrl = t.pendingUrl || t.url || "";
      const allowed = Boolean(rawUrl) && policy.validateUrl(rawUrl).allowed;
      if (!allowed) {
        return {
          id: t.id,
          title: "[restricted]",
          url: "[restricted_url]",
          active: Boolean(t.active),
          windowId: t.windowId,
          groupId: t.groupId ?? -1,
        };
      }
      return {
        id: t.id,
        title: cdp.localNetworkGuard?.hidesTitle(t.id, rawUrl) ? "" : t.title || "",
        url: sanitizeTabUrlForListing(rawUrl),
        active: Boolean(t.active),
        windowId: t.windowId,
        groupId: t.groupId ?? -1,
      };
    };

    const ensureGroupForIds = async (tabIdsToGroup, title, color) => {
      if (!tabIdsToGroup.length || !chrome.tabs?.group) return ws.groupId;
      const byWindow = new Map();
      for (const tid of tabIdsToGroup) {
        let winKey = "default";
        try {
          const t = await chrome.tabs.get(tid);
          if (typeof t?.windowId === "number") winKey = t.windowId;
        } catch {}
        if (!byWindow.has(winKey)) byWindow.set(winKey, []);
        byWindow.get(winKey).push(tid);
      }
      let lastGid = ws.groupId;
      for (const [winKey, winTabIds] of byWindow.entries()) {
        const winNum = typeof winKey === "number" ? winKey : null;
        await withWindowGroupLock(state, winNum, winTabIds, async () => {
          let existingGid = getWorkspaceGroupIdForWindow(ws, winNum);
          if (existingGid != null && typeof chrome.tabGroups?.get === "function") {
            try {
              const g = await chrome.tabGroups.get(existingGid);
              if (!g || typeof g.id !== "number" || (winNum != null && g.windowId != null && g.windowId !== winNum)) {
                existingGid = null;
              }
            } catch {
              existingGid = null;
            }
          }
          const gid = await groupTabs(state, winTabIds, {
            groupId: existingGid,
            windowId: winNum,
            _alreadyLocked: true,
          });
          rememberOwnedGroup(state, gid);
          tabRegistry.setWorkspaceGroup(scope, gid, {
            windowId: winNum,
            ...(title ? { title } : {}),
            ...(color ? { color } : {}),
          });
          try {
            await updateTabGroup(gid, { title: ws.title, color: ws.color });
          } catch {}
          lastGid = gid;
        });
      }
      return lastGid;
    };

    if (action === "list") {
      const liveTabs = await pruneLiveTabs();
      return {
        result: {
          ok: true,
          action: "list",
          scope,
          group_id: ws.groupId,
          title: ws.title,
          color: ws.color,
          tabs: liveTabs.map(formatWsTab),
        },
        currentUrl: "",
      };
    }

    if (action === "ensure_group") {
      const nextTitle = args.title ? String(args.title).slice(0, 60) : ws.title;
      const nextColor =
        args.color && CHROME_GROUP_PALETTE.some((c) => c.name === args.color) ? String(args.color) : ws.color;
      if (Array.isArray(args.tab_ids)) {
        const validatedTabs = [];
        for (const tid of args.tab_ids) {
          if (!Number.isInteger(tid)) continue;
          if (isTabOwnedByOtherSession(tid)) {
            throw new Error(`Extension policy blocked adopting tab ${tid}: owned by another session workspace`);
          }
          let t;
          try {
            t = await chrome.tabs.get(tid);
          } catch {
            throw new Error(`Extension policy blocked adopting unresolvable tab ${tid} into session group`);
          }
          if (isTabOwnedByOtherSession(tid, t?.groupId)) {
            throw new Error(`Extension policy blocked adopting tab ${tid}: owned by another session workspace`);
          }
          if (isExternalMcpCall && isOwnedBySidepanelSession(tid, t?.groupId)) {
            throw new Error(`Extension policy blocked adopting tab ${tid}: owned by a Side Panel session`);
          }
          const rawUrl = t?.pendingUrl || t?.url || "";
          if (!rawUrl || !String(rawUrl).trim()) {
            throw new Error(`Extension policy blocked adopting tab ${tid} with an unverified URL into session group`);
          }
          const check = policy.validateUrl(rawUrl);
          if (!check.allowed) {
            throw new Error(`Extension policy blocked adding restricted tab ${tid} to session group: ${check.reason}`);
          }
          if (!approvedByUser && policy.isSensitiveUrl(rawUrl)) {
            throw new Error(`Extension policy blocked adopting sensitive-domain tab ${tid} into session group`);
          }
          if (
            !ws.createdTabIds.has(tid) &&
            !ws.tabIds.has(tid) &&
            !state.agentCreatedTabs.has(tid) &&
            typeof t.groupId === "number" &&
            t.groupId !== -1 &&
            !isThisWorkspaceGroup(ws, t.groupId)
          ) {
            throw new Error(`Extension policy blocked adopting user-grouped tab ${tid} into session group`);
          }
          validatedTabs.push({
            tid,
            windowId: typeof t.windowId === "number" ? t.windowId : null,
          });
        }
        for (const { tid, windowId } of validatedTabs) {
          tabRegistry.registerWorkspaceTab(scope, tid, { created: false, windowId });
        }
      }
      const liveTabs = await pruneLiveTabs();
      ws.title = nextTitle;
      ws.color = nextColor;
      if (liveTabs.length > 0) {
        await ensureGroupForIds(
          liveTabs.map((t) => t.id),
          ws.title,
          ws.color
        );
      }
      persistSessionState(state);
      return {
        result: {
          ok: true,
          action: "ensure_group",
          scope,
          group_id: ws.groupId,
          title: ws.title,
          color: ws.color,
          tab_ids: [...ws.tabIds],
        },
        currentUrl: "",
      };
    }

    if (action === "open") {
      const urlCheck = policy.validateUrl(args.url);
      if (!urlCheck.allowed) {
        throw new Error(`Extension policy blocked session tab URL: ${urlCheck.reason}`);
      }
      // Security [CRITICAL-2]: block local/private/loopback URLs unless explicitly permitted
      const guard = cdp.localNetworkGuard || null;
      const permits = new Set(
        (Array.isArray(args._local_network_permit) ? args._local_network_permit : [])
          .map((e) => String(e || "").trim().toLowerCase())
          .filter(Boolean)
      );
      const isAllowedLocal = (hp) =>
        Boolean(
          (typeof policy.isLocalHostAllowed === "function" && policy.isLocalHostAllowed(hp)) ||
            policy.localNetworkAllowlist?.has?.(hp) ||
            permits.has(hp)
        );
      const preLocalVerdict = localNetworkVerdict(args.url, {
        knownLocal: (hp) => guard?.knownLocal?.get?.(hp) || null,
        isPermitted: isAllowedLocal,
        blockedPorts: policy.blockedLoopbackPorts,
      });
      if (preLocalVerdict.local && (preLocalVerdict.hardBlocked || !preLocalVerdict.permitted)) {
        throw new Error(
          `Extension policy blocked local/private session tab URL (${preLocalVerdict.hostPort || args.url}): ${preLocalVerdict.hardBlocked || preLocalVerdict.why}`
        );
      }
      const active = args.active === true;
      const canRouteViaBlank = Boolean(guard && typeof chrome.tabs?.update === "function");
      const guardSeq = guard ? guard.seq : 0;
      const wsWindowId = await resolvePreferredWindowId(state, scope);
      let created;
      let blockWait = null;
      let guardStarted = false;
      try {
        if (canRouteViaBlank) {
          created = await createTab(
            { url: "about:blank", active, ...(wsWindowId != null ? { windowId: wsWindowId } : {}) },
            { reason: active ? "explicit_navigate_active" : "session_tab_open" }
          );
          guard.noteContact(created.id, "about:blank", { agentCreated: true });
          guard.setTabPermits(created.id, args._local_network_permit);
          guard.beginAgentNavigation(created.id);
          guardStarted = true;
          blockWait = guard.onceMainFrameBlock(created.id);
          if (await waitForBlankCommit(created.id)) {
            await cdp.ensureAttached?.(created.id)?.catch?.(() => {});
          }
          created =
            (await updateTab(
              created.id,
              active ? { url: args.url, active: true } : { url: args.url },
              { reason: active ? "explicit_navigate_active" : "session_tab_open" }
            )) || created;
        } else {
          created = await createTab(
            { url: args.url, active, ...(wsWindowId != null ? { windowId: wsWindowId } : {}) },
            { reason: active ? "explicit_navigate_active" : "session_tab_open" }
          );
          if (guard) {
            guard.noteContact(created.id, args.url, { agentCreated: true });
            guard.setTabPermits(created.id, args._local_network_permit);
          }
        }
        tabRegistry.registerWorkspaceTab(scope, created.id, {
          created: true,
          windowId: typeof created.windowId === "number" ? created.windowId : null,
        });
        if (!isExternalMcpCall) {
          addTurnCreatedTab(state, created.id, callChatId || state.activeTurnChatId);
          const targetKey = resolveCallSessionKey(created);
          if (targetKey) tabRegistry.bindTabSession(created.id, targetKey);
        }
        const nextTitle = args.title ? String(args.title).slice(0, 60) : ws.title;
        const nextColor =
          args.color && CHROME_GROUP_PALETTE.some((c) => c.name === args.color) ? String(args.color) : ws.color;
        try {
          await ensureGroupForIds([created.id], nextTitle, nextColor);
          if (!isExternalMcpCall) {
            state.agentGroupedTabs.add(created.id);
          }
        } catch {}
        let finalTab = created;
        if (args.wait_until_loaded === true) {
          finalTab = await waitForLoadOrDialog(created.id, 10000, {}, null, blockWait).catch(() => created);
        } else if (typeof chrome.tabs?.get === "function") {
          finalTab = await chrome.tabs.get(created.id).catch(() => created);
        }
        if (guardStarted) {
          if (args.wait_until_loaded !== true && typeof guard.endAgentNavigationDeferred === "function") {
            guard.endAgentNavigationDeferred(created.id, 8000);
          } else {
            guard.endAgentNavigation(created.id);
          }
          guardStarted = false;
        }
        blockWait?.cancel?.();
        blockWait = null;

        const placeholderLeft = canRouteViaBlank && !finalTab.pendingUrl && finalTab.url === "about:blank";
        const resolvedFinalUrl = placeholderLeft ? args.url : finalTab.pendingUrl || finalTab.url || args.url;
        const postCheck = policy.validateUrl(resolvedFinalUrl);
        if (!postCheck.allowed) {
          await (cdp.detachForDeniedNavigation
            ? cdp.detachForDeniedNavigation(finalTab.id)
            : cdp.detach?.(finalTab.id)
          )?.catch?.(() => {});
          persistSessionState(state);
          return {
            result: {
              ok: false,
              action: "open",
              scope,
              tab_id: finalTab.id,
              group_id: ws.groupId,
              url: "[restricted_url]",
              title: "[restricted]",
              blocked_by_policy: true,
              error: `Extension policy blocked post-redirect destination: ${postCheck.reason}`,
              active,
            },
            currentUrl: "",
          };
        }
        const navStop = guard ? localNavigationStop(guard, finalTab.id, guardSeq, resolvedFinalUrl) : null;
        if (navStop) {
          persistSessionState(state);
          throw localNetworkStopError(navStop, { phase: "navigation" });
        }
        persistSessionState(state);
        const safeUrl = sanitizeTabUrlForListing(resolvedFinalUrl);
        return {
          result: {
            ok: true,
            action: "open",
            scope,
            tab_id: finalTab.id,
            group_id: ws.groupId,
            url: safeUrl,
            title: guard?.hidesTitle(finalTab.id, resolvedFinalUrl) ? "" : finalTab.title || "",
            active,
          },
          currentUrl: safeUrl,
        };
      } finally {
        blockWait?.cancel?.();
        if (guardStarted && created?.id != null) {
          guard?.endAgentNavigation?.(created.id);
        }
      }
    }

    if (action === "close_session_tabs") {
      // Security [CRITICAL-2]: strictly close ONLY tabs created by THIS session's workspace (`ws.createdTabIds`).
      // Adopted user tabs in `ws.tabIds` are never closed.
      const closed = [];
      const skipped = [];
      for (const tid of [...ws.createdTabIds]) {
        if (isTabOwnedByOtherSession(tid)) {
          skipped.push(tid);
          continue;
        }
        try {
          await removeTabs(tid, { cdp, reason: "close_session_tabs" });
          closed.push(tid);
        } catch {}
        tabRegistry.onTabRemoved(tid);
      }
      persistSessionState(state);
      return {
        result: {
          ok: true,
          action: "close_session_tabs",
          scope,
          closed_tab_ids: closed,
          ...(skipped.length > 0 ? { skipped_tab_ids: skipped } : {}),
        },
        currentUrl: "",
      };
    }

    throw new Error(`Unsupported browser_session_tabs action: ${action}`);
    },
  },
];
