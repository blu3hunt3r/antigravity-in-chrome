/**
 * Side Panel approval command handlers: `approval_decision` and `locate_approval_target`.
 *
 * Enforces:
 * - Local `approval_decision` resolves through the shared `resolveApprovalEntry` helper
 *   in `hub_events/approvals.js` so tab favicon and session group badge are restored using
 *   the approval's exact `tabId` and `sessionKey` (closing M4-7).
 * - Signed `msg.control` is forwarded opaquely through `buildApprovalDecision`.
 */

import { focusWindow, updateTab } from "../chrome_tab_guard.js";
import {
  dispatchUnifiedRefAction,
  invokeContentRpc,
  isContentRuntimeAvailable,
  parseFrameRefId,
} from "../content_rpc.js";
import { resolveApprovalEntry } from "../hub_events/approvals.js";
import { resolveAndHighlightRefInPage } from "../snapshot.js";
import { resolveTargetTab } from "../tab_manager.js";
import { pushOverlay, runIsolatedScript } from "../tool_executor.js";
import { buildApprovalDecision } from "./outbound.js";
import { extractHostname } from "./port_session.js";

export function handleApprovalDecision(ctx, pctx, msg) {
  const { state, hub } = ctx;
  const { port } = pctx;
  // `control` is the Side Panel's signature; the Hub acts only on the signed body inside it
  const sent = hub.send(
    buildApprovalDecision({
      approvalId: msg.approval_id,
      decision: msg.decision,
      host: msg.host || null,
      tool: msg.tool || null,
      control: msg.control,
    })
  );
  if (sent === false) {
    port.postMessage({
      type: "ui_error",
      code: "approval_send_failed",
      error: "Could not deliver approval decision — Local Hub is disconnected. Please retry once reconnected.",
    });
    const existing = state.pendingApprovals.get(msg.approval_id);
    if (existing) {
      port.postMessage(existing);
    }
    return;
  }
  // M4-7: Use shared resolveApprovalEntry so exact tabId/sessionKey restore favicon & group status
  // instead of deleting `state.pendingApprovals` before Hub's `approval_resolved` arrives.
  resolveApprovalEntry(ctx, msg.approval_id, {
    wirePayload: {
      type: "approval_resolved",
      approval_id: msg.approval_id,
      decision: msg.decision,
    },
    excludePort: port,
  });
}

export async function handleLocateApprovalTarget(ctx, pctx, msg) {
  const { state, policy, cdp } = ctx;
  const { port } = pctx;
  const explicitTabId = typeof msg.tab_id === "number" ? msg.tab_id : null;
  const tab =
    (explicitTabId != null && chrome.tabs?.get
      ? await chrome.tabs.get(explicitTabId).catch(() => null)
      : null) ||
    (await resolveTargetTab(pctx.getTabId(), {
      windowId: pctx.getWindowId(),
    }).catch(() => null));
  const tabUrl = tab?.pendingUrl || tab?.url || "";
  if (!tab || typeof tab.id !== "number" || !/^https?:\/\//i.test(tabUrl) || !policy.validateUrl(tabUrl).allowed) {
    port.postMessage({
      type: "ui_notice",
      notice: "Cannot locate target on this page.",
    });
    return;
  }
  await updateTab(tab.id, { active: true }, { reason: "user_gesture", userGesture: true }).catch(() => {});
  if (tab.windowId != null) {
    await focusWindow(tab.windowId, { reason: "user_gesture", userGesture: true }).catch(() => {});
  }
  const refId = String(msg.ref_id || msg.target?.ref || "").trim();
  const label = String(msg.target?.text || msg.target?.name || msg.target?.role || "Approval target").slice(0, 80);
  let loc = null;
  if (refId && !refId.startsWith("ax_")) {
    if (isContentRuntimeAvailable()) {
      const parsedRef = parseFrameRefId(refId);
      loc = parsedRef
        ? await dispatchUnifiedRefAction(tab.id, policy, "resolve_ref", refId, {
            actionLabel: "locate",
            scrollIntoView: true,
            highlight: true,
          }).catch(() => null)
        : await invokeContentRpc(
            tab.id,
            "resolve_ref",
            { refId, actionLabel: "locate", scrollIntoView: true },
            { frameId: 0 }
          ).catch(() => null);
    } else {
      loc = await runIsolatedScript(cdp, tab.id, resolveAndHighlightRefInPage, [
        refId,
        label,
        true,
      ]).catch(() => null);
    }
  } else if (refId && refId.startsWith("ax_") && typeof cdp?.resolveAxNodeBox === "function") {
    loc = await cdp.resolveAxNodeBox(tab.id, refId).catch(() => null);
  }
  if (loc && loc.ok !== false && (loc.box || (typeof loc.x === "number" && typeof loc.y === "number"))) {
    const box = loc.box || {
      left: Math.max(0, loc.x - 24),
      top: Math.max(0, loc.y - 16),
      width: 48,
      height: 32,
    };
    await pushOverlay(state, cdp, tab.id, {
      action: "highlight",
      x: typeof loc.x === "number" ? loc.x : box.left + box.width / 2,
      y: typeof loc.y === "number" ? loc.y : box.top + box.height / 2,
      box,
      label: loc.label || label,
      statusText: `Approval target: ${loc.label || label}`,
    });
  } else if (msg.target?.box && typeof msg.target.box.left === "number") {
    const b = msg.target.box;
    await pushOverlay(state, cdp, tab.id, {
      action: "highlight",
      x: b.left + (b.width || 0) / 2,
      y: b.top + (b.height || 0) / 2,
      box: b,
      label,
      statusText: `Approval target: ${label}`,
    });
  } else {
    await pushOverlay(state, cdp, tab.id, {
      action: "highlight",
      label,
      statusText: `Approval target on ${extractHostname(tabUrl) || "tab"}: ${label}`,
    });
  }
}

export const APPROVAL_COMMAND_HANDLERS = {
  approval_decision: handleApprovalDecision,
  locate_approval_target: handleLocateApprovalTarget,
};
