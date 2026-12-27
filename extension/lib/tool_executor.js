/**
 * Extension-side browser tool executor orchestrator and public export facade.
 *
 * Delegates all 39 tool implementations (37 public + 2 internal) to descriptor
 * modules under ./tools/*.js while preserving 100% of legacy named exports.
 */

import { invokeContentRpc, isContentRuntimeAvailable, parseFrameRefId } from "./content_rpc.js";
import { utf8ByteLength } from "./protocol.js";
import { getTabRegistry } from "./tab_registry.js";
import { findSessionKeyForChatId } from "./sw_state.js";
import {
  PAGE_STATE_TOOLS,
  createToolRunContext,
  hubFrameLimit,
  localStopNotices,
  prepareTabExecution,
  runIsolatedScript,
} from "./tools/context.js";
import { pageStateFingerprintInPage } from "./tools/page_scripts.js";
import { TOOL_DESCRIPTORS } from "./tools/registry.js";

export {
  APPROVAL_BOUND_TOOLS,
  AX_TREE_OWN_UI_NOTICE,
  AX_TREE_UNCHECKED_NOTICE,
  ORIGIN_BIND_EXEMPT_TOOLS,
  PAGE_STATE_TOOLS,
  approvalTargetSpecs,
  buildGoogleWorkspaceExportTarget,
  callModeFor,
  clearAllOverlays,
  clickReceiptVerdict,
  expectedApprovalBindings,
  hubFrameLimit,
  inspectFocusedFieldForTyping,
  isPrintableKeyPress,
  localNetworkStopError,
  maybeInlineSnapshot,
  noteClickReceipt,
  prepareEvaluateExpression,
  pushOverlay,
  redactSecretValuesInAxTree,
  refLineBreakSubmits,
  resetEmulatedTabs,
  resetTabEmulation,
  resolvePoint,
  runIsolatedScript,
  sanitizeTabUrlForListing,
  screenshotByteBudget,
  screenshotTimeBudgetMs,
} from "./tools/context.js";

export {
  armClickReceiptInPage,
  describeTypingTargetInPage,
  extractStructuredInPage,
  fallbackDomScrollInPage,
  findTextInPage,
  pageStateFingerprintInPage,
  readYoutubePlayerCaptionsMainWorld,
  trackTypingTargetInPage,
  waitForRefSettledInPage,
} from "./tools/page_scripts.js";

export { TOOL_DESCRIPTORS, TOOL_DESCRIPTOR_LIST } from "./tools/registry.js";

export async function executeTool(ctx, tool, args = {}, opts = {}) {
  const descriptor = TOOL_DESCRIPTORS.get(tool);
  if (!descriptor) {
    throw new Error(`Unsupported browser tool: ${tool}`);
  }
  const runCtx = createToolRunContext(ctx, tool, args, opts);
  if (!descriptor.tabBound) {
    return await descriptor.execute(runCtx);
  }
  const prepared = await prepareTabExecution(runCtx, descriptor);
  if (prepared.earlyReturn) {
    return prepared.earlyReturn;
  }
  return await descriptor.execute(runCtx, prepared.tabCtx);
}

async function attachPageState(ctx, msg, out) {
  if (!PAGE_STATE_TOOLS.has(msg.tool) || !out?.result || typeof out.result !== "object") return;
  const tabId = Number.isInteger(msg.pinned_tab_id)
    ? msg.pinned_tab_id
    : Number.isInteger(msg.args?.tab_id)
      ? msg.args.tab_id
      : null;
  if (!Number.isInteger(tabId) || out.result.pending_dialog || out.result.dialog_opened) return;
  // H14: Skip top-document loop fingerprinting on OOPIF interactions where DOM state lives cross-origin.
  const refArg = typeof msg.args?.ref_id === "string" ? msg.args.ref_id : "";
  const isOopifInteraction =
    Boolean(out.result.in_iframe) ||
    /^ax_s\d+_/i.test(refArg) ||
    Boolean(parseFrameRefId(refArg)?.isMultiFrame);
  const wantDelta =
    !msg.args?.return_snapshot &&
    msg.args?.snapshot !== "none" &&
    !out.result.snapshot &&
    isContentRuntimeAvailable();
  try {
    if (ctx.cdp?.getPendingDialog?.(tabId)) return;
    const fpTask = isOopifInteraction
      ? Promise.resolve(null)
      : runIsolatedScript(ctx.cdp, tabId, pageStateFingerprintInPage, [], { timeoutMs: 1500 }).catch(() => null);
    const deltaTask = wantDelta
      ? invokeContentRpc(tabId, "capture_post_action_delta", {}, { frameId: 0, ensure: false, timeoutMs: 1200 }).catch(
          () => null
        )
      : Promise.resolve(null);
    const [fp, deltaRes] = await Promise.all([fpTask, deltaTask]);
    if (typeof fp === "string" && /^[0-9a-f]{16}$/.test(fp)) out.result.page_state = fp;
    if (deltaRes?.ok && deltaRes.action_delta && typeof deltaRes.action_delta === "object") {
      out.result.action_delta = deltaRes.action_delta;
    }
  } catch {
    // No fingerprint/delta: graceful fallback
  }
}

// N6: stops on this tab the agent was not told about yet (an iframe, or a page that navigated itself after the
// last tool call) travel with the result; the Hub turns them into a notice.
function attachLocalNetworkNotices(ctx, msg, out) {
  const guard = ctx.cdp?.localNetworkGuard;
  if (!guard || !out?.result || typeof out.result !== "object" || Array.isArray(out.result)) return;
  const tabId = Number.isInteger(out.result.tab_id) ? out.result.tab_id : msg.pinned_tab_id;
  if (!Number.isInteger(tabId)) return;
  const fresh = localStopNotices(guard.takeUnreported(tabId));
  if (!fresh.length) return;
  const earlier = Array.isArray(out.result.local_network_blocked) ? out.result.local_network_blocked : [];
  out.result.local_network_blocked = [...earlier, ...fresh].slice(-5);
}

export async function handleToolInvoke(ctx, msg, opts = {}) {
  const { hub } = ctx;
  const started = Date.now();
  const abortSignal = opts?.abortSignal || ctx?.abortSignal || null;
  const sendHubResult = (payload, kind) => {
    const delivered = hub.send(payload);
    if (delivered === false) {
      console.warn(
        `[Antigravity] Failed to deliver ${kind} tool_result for ${msg.tool} (request_id=${msg.request_id}); Hub transport may be closed or unauthenticated.`
      );
    }
    return delivered;
  };
  const guard = ctx.cdp?.localNetworkGuard || null;
  const isExternalCall = Boolean(msg.source && msg.source !== "sidepanel");
  let externalGuardEntered = false;
  const tabRegistry = getTabRegistry(ctx.state);
  const toolDesc = TOOL_DESCRIPTORS.get(msg.tool);
  const trackOpener = Boolean(toolDesc && !toolDesc.readOnly);
  const openerTabId =
    trackOpener && Number.isInteger(msg.args?.tab_id)
      ? msg.args.tab_id
      : trackOpener && Number.isInteger(msg.pinned_tab_id)
        ? msg.pinned_tab_id
        : null;
  const openerSessionKey = isExternalCall
    ? null
    : (msg.chat_id && findSessionKeyForChatId(ctx.state, msg.chat_id)) ||
      (!msg.chat_id ? ctx.state?.activeTurnSessionKey || ctx.state?.sessionKey || null : null);
  const openerPrincipal =
    openerTabId != null
      ? tabRegistry.resolvePrincipal({
          scope: typeof msg.args?._session_scope === "string" ? msg.args._session_scope : null,
          source: msg.source || null,
          chatId: msg.chat_id || null,
          sessionKey: openerSessionKey,
        })
      : null;
  const openerToken =
    openerTabId != null && openerPrincipal ? tabRegistry.trackInFlightOpener(openerTabId, openerPrincipal) : null;
  try {
    if (isExternalCall && guard && typeof guard.beginExternalTool === "function") {
      let allTabs = [];
      try {
        if (typeof chrome?.tabs?.query === "function") {
          allTabs = (await chrome.tabs.query({})) || [];
        }
      } catch {}
      guard.beginExternalTool(allTabs);
      externalGuardEntered = true;
    }
    const out = await executeTool(ctx, msg.tool, msg.args || {}, {
      approvedByUser: Boolean(msg.approved_by_user),
      pinnedTabId: msg.pinned_tab_id,
      // W5_MODES: the mode the Hub evaluated this call in (a message field, never a tool arg)
      callMode: msg.call_mode,
      expectedOrigin: msg.expected_origin || null,
      source: msg.source || null,
      chatId: msg.chat_id || null,
      abortSignal,
    });
    if (!out?.needsApproval) await attachPageState(ctx, msg, out);
    if (!out?.needsApproval) attachLocalNetworkNotices(ctx, msg, out);
    if (out?.needsApproval) {
      sendHubResult(
        {
          type: "tool_result",
          request_id: msg.request_id,
          ok: false,
          needs_approval: true,
          resolved_label: out.resolvedLabel || null,
          binding_hash: out.bindingHash || null,
          error: out.error || "High-risk page element requires approval",
          current_url: out.currentUrl || "",
          duration_ms: Date.now() - started,
        },
        "needs_approval"
      );
      return;
    }
    if (out?.ok === false) {
      sendHubResult(
        {
          type: "tool_result",
          request_id: msg.request_id,
          ok: false,
          error: out.error || out.result?.error || `${msg.tool} failed`,
          result: out.result,
          current_url: out.currentUrl || "",
          duration_ms: Date.now() - started,
        },
        "tool_failed"
      );
      return;
    }
    const frame = {
      type: "tool_result",
      request_id: msg.request_id,
      ok: true,
      result: out.result,
      current_url: out.currentUrl,
      duration_ms: Date.now() - started,
    };
    // T4 + [HIGH-3]: serialize ONCE, enforce the Hub's frame byte cap, and send the pre-serialized
    // string via hub.sendRaw() to eliminate double JSON.stringify on large tool responses.
    const serialized = JSON.stringify(frame);
    const frameBytes = utf8ByteLength(serialized);
    const allowed = Math.floor(hubFrameLimit(hub) * 0.9);
    if (frameBytes > allowed) {
      sendHubResult(
        {
          type: "tool_result",
          request_id: msg.request_id,
          ok: false,
          error:
            `The ${msg.tool} result is ${frameBytes} bytes, over the ${allowed} bytes that fit in one message to ` +
            "the Hub, so it was not sent. Ask for less (a smaller scale or region, a limit, or a selector).",
          current_url: out.currentUrl || "",
          duration_ms: Date.now() - started,
        },
        "oversized_error"
      );
      return;
    }
    const delivered =
      typeof hub.sendRaw === "function"
        ? hub.sendRaw(serialized, { typeLabel: frame.type, byteLength: frameBytes })
        : hub.send(frame);
    if (delivered === false) {
      console.warn(
        `[Antigravity] Failed to deliver tool_result for ${msg.tool} (request_id=${msg.request_id}, bytes=${frameBytes}); Hub transport may be closed or frame exceeded limit.`
      );
    }
  } catch (err) {
    sendHubResult(
      {
        type: "tool_result",
        request_id: msg.request_id,
        ok: false,
        error: err?.message || String(err),
        ...(err?.errorCode ? { error_code: err.errorCode } : {}),
        // N6: the facts of a local-network stop, so the Hub can ask the user (or refuse when unattended)
        ...(err?.localNetworkBlock ? { local_network_block: err.localNetworkBlock } : {}),
        duration_ms: Date.now() - started,
      },
      "error"
    );
  } finally {
    if (openerToken != null && openerTabId != null) {
      tabRegistry.releaseInFlightOpener(openerTabId, openerToken);
    }
    if (externalGuardEntered && guard && typeof guard.endExternalTool === "function") {
      guard.endExternalTool();
    }
  }
}
