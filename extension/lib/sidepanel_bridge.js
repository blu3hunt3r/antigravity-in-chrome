/**
 * Chrome runtime Port bridge composition root between the Background Service Worker
 * and Side Panel instances.
 *
 * Delegates all message handling, outbound Hub frame construction, and per-port lifecycle
 * to `extension/lib/panel_commands/*` while keeping `chrome.runtime.onConnect` registration
 * synchronous at top level for MV3 cold-wake reliability.
 */

import { isTrustedSidepanelSender } from "./control_auth.js";
import { getPendingApprovalsForPort } from "./hub_events/approvals.js";
import { createPageWatcherManager } from "./page_watchers.js";
import {
  createPortContext,
  handlePortDisconnect,
  reportSidepanelPresence,
  runPortConnectInit,
} from "./panel_commands/port_session.js";
import {
  DEFAULT_PORT_MSG_TIMEOUT_MS,
  PANEL_ROUTES,
  URGENT_PORT_MESSAGES,
  attachPortMessageRouter,
} from "./panel_commands/router.js";
import { runWorkflowWithDeterministicFallback } from "./schedules_workflows.js";
import { secureStore } from "./secure_store.js";
import { broadcastToSidepanels, parseTabIdFromSenderUrl } from "./sw_state.js";

export { PANEL_ROUTES, URGENT_PORT_MESSAGES, getPendingApprovalsForPort, reportSidepanelPresence };

export function registerSidepanelBridge(
  ctx,
  {
    performEmergencyStopCleanup,
    messageTimeoutMs = DEFAULT_PORT_MSG_TIMEOUT_MS,
    runWorkflowFn = runWorkflowWithDeterministicFallback,
  }
) {
  const { state, policy } = ctx;
  let fallbackWatcherManager = null;

  function getWatcherManager() {
    if (ctx.watcherManager) return ctx.watcherManager;
    if (!fallbackWatcherManager) {
      fallbackWatcherManager = createPageWatcherManager({
        state,
        policy,
        storage: secureStore,
        broadcastToSidepanels: (msg) => broadcastToSidepanels(state, msg),
      });
    }
    return fallbackWatcherManager;
  }

  chrome.runtime.onConnect.addListener((port) => {
    if (port.name !== "sidepanel") return;
    if (!isTrustedSidepanelSender(port.sender)) {
      // Only our own sidepanel.html may drive the worker (content scripts and other pages may not)
      try {
        port.disconnect();
      } catch {}
      return;
    }

    state.sidepanelPorts.add(port);
    const senderTabId = parseTabIdFromSenderUrl(port.sender?.url);
    if (senderTabId != null) {
      state.portTabIds?.set(port, senderTabId);
    }
    reportSidepanelPresence(ctx);

    const pctx = createPortContext(ctx, port, {
      getWatcherManager,
      performEmergencyStopCleanup,
      runWorkflowFn,
    });

    runPortConnectInit(ctx, pctx);
    attachPortMessageRouter(ctx, pctx, { messageTimeoutMs });

    port.onDisconnect.addListener(() => {
      handlePortDisconnect(ctx, pctx);
    });
  });
}
