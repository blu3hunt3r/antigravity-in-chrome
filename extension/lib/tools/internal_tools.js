/**
 * Internal Hub-to-extension probe tools (__internal_get_tab_url, __internal_describe_target).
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


export const INTERNAL_TOOLS = [
  {
    name: "__internal_get_tab_url",
    tabBound: false,
    readOnly: true,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: true,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: () => false,
    async execute(runCtx) {
    const { args, resolveScopedTab } = runCtx;
    const tab = await resolveScopedTab(args.tab_id);
    const liveUrl = tab.pendingUrl || tab.url || "";
    return {
      result: { id: tab.id, url: liveUrl, title: tab.title || "" },
      currentUrl: liveUrl,
    };
    },
  },
  {
    name: "__internal_describe_target",
    tabBound: false,
    readOnly: true,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: true,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: () => false,
    async execute(runCtx) {
    const { policy, cdp, tool, args, describeTargetSpecs, resolveScopedTab } = runCtx;
    const innerTool = String(args.tool || "");
    const innerArgs = args.args && typeof args.args === "object" ? args.args : {};
    if (!APPROVAL_BOUND_TOOLS.has(innerTool)) {
      throw new Error(`No page element to describe for ${innerTool}`);
    }
    const tab = await resolveScopedTab(innerArgs.tab_id);
    const liveUrl = tab.pendingUrl || tab.url || "";
    const check = policy.canExecuteTool(innerTool, innerArgs, liveUrl);
    if (!check.allowed) {
      const err = new Error(`Extension security policy denied ${innerTool}: ${check.reason}`);
      err.errorCode = "policy_blocked";
      throw err;
    }
    if (cdp.getPendingDialog(tab.id)) {
      throw new Error("A JavaScript dialog is blocking the page. Call browser_handle_dialog first.");
    }
    const specs = await approvalTargetSpecs(cdp, tab.id, innerTool, innerArgs);
    const res = await describeTargetSpecs(tab.id, specs, {});
    if (!res || !res.ok || !Array.isArray(res.targets) || res.targets.length !== specs.length) {
      throw new Error(res?.error || "Could not read the target element from the page");
    }
    return {
      result: { targets: res.targets, url: res.url || liveUrl, title: res.title || tab.title || "" },
      currentUrl: res.url || liveUrl,
    };
    },
  },
];
