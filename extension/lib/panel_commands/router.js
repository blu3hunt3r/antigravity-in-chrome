/**
 * Declarative Side Panel Port command router and 3-lane per-port queue.
 *
 * Enforces:
 * - Every Side Panel -> Background message type is declared in `PANEL_ROUTES` with its
 *   execution lane (`serial`, `urgent`, `interactive`, or `cancel_wait`).
 * - Interactive picker messages bypass the serial queue with an extended timeout.
 * - Urgent/read-only controls bypass the serial queue so a hung Chrome API never stalls Stop/Approve.
 * - `chat_cancel` waits briefly for an in-flight `chat_send` without deadlocking.
 * - Unknown message types log a warning instead of being silently dropped.
 */

import { APPROVAL_COMMAND_HANDLERS } from "./approval_commands.js";
import { AUTOMATION_COMMAND_HANDLERS } from "./automation_commands.js";
import { CHAT_COMMAND_HANDLERS } from "./chat_commands.js";
import { CONTROL_COMMAND_HANDLERS } from "./control_commands.js";
import { handlePortHello, withTimeout } from "./port_session.js";
import { SEND_LIFECYCLE_HANDLERS } from "./send_lifecycle.js";
import { SETTINGS_COMMAND_HANDLERS } from "./settings_commands.js";
import { TAB_COMMAND_HANDLERS } from "./tab_commands.js";
import { VOICE_COMMAND_HANDLERS } from "./voice_commands.js";

export const DEFAULT_PORT_MSG_TIMEOUT_MS = 12_000;
export const INTERACTIVE_PICKER_TIMEOUT_MS = 95_000;
export const WORKFLOW_REPLAY_TIMEOUT_MS = 45_000;
export const CANCEL_QUEUE_WAIT_MS = 1_500;

export const URGENT_PORT_MESSAGES = new Set([
  "resume",
  "emergency_stop",
  "approval_decision",
  "policy_update",
  "save_site_instructions",
  "get_audit",
  "get_diagnostics",
  "get_history",
  "search_history",
  "get_mention_candidates",
  "get_site_instructions",
  "get_watchers",
  "get_memories",
  "locate_approval_target",
  "recording_control",
  "voice_prewarm",
  "voice_model_download",
]);

export const INTERACTIVE_PORT_MESSAGES = new Set(["pick_page_element", "pick_page_region"]);

const ALL_HANDLERS = {
  port_hello: handlePortHello,
  ...SEND_LIFECYCLE_HANDLERS,
  ...CHAT_COMMAND_HANDLERS,
  ...APPROVAL_COMMAND_HANDLERS,
  ...CONTROL_COMMAND_HANDLERS,
  ...SETTINGS_COMMAND_HANDLERS,
  ...TAB_COMMAND_HANDLERS,
  ...AUTOMATION_COMMAND_HANDLERS,
  ...VOICE_COMMAND_HANDLERS,
};

function laneForType(type) {
  if (INTERACTIVE_PORT_MESSAGES.has(type)) return "interactive";
  if (URGENT_PORT_MESSAGES.has(type)) return "urgent";
  if (type === "chat_cancel") return "cancel_wait";
  return "serial";
}

const _panelRoutes = Object.create(null);
for (const [type, handler] of Object.entries(ALL_HANDLERS)) {
  _panelRoutes[type] = Object.freeze({
    handler,
    lane: laneForType(type),
    ...(type === "run_workflow_shortcut" ? { timeoutMs: WORKFLOW_REPLAY_TIMEOUT_MS } : {}),
    ...(INTERACTIVE_PORT_MESSAGES.has(type) ? { timeoutMs: INTERACTIVE_PICKER_TIMEOUT_MS } : {}),
  });
}
export const PANEL_ROUTES = Object.freeze(_panelRoutes);

function getPanelRoute(type) {
  return typeof type === "string" && Object.prototype.hasOwnProperty.call(PANEL_ROUTES, type)
    ? PANEL_ROUTES[type]
    : null;
}

/**
 * Dispatch a single Side Panel message after awaiting `state.bootstrapReady`.
 */
export async function dispatchPanelMessage(ctx, pctx, msg, signal = null) {
  const { state } = ctx;
  const { port } = pctx;
  try {
    await state.bootstrapReady;
    if (signal?.aborted) return false;
    const type = msg?.type;
    const route = getPanelRoute(type);
    if (!route) {
      console.warn("[sidepanel_bridge] Unknown panel message type:", type);
      return false;
    }
    await route.handler(ctx, pctx, msg, signal);
    return true;
  } catch (err) {
    try {
      port.postMessage({ type: "ui_error", error: err?.message || String(err) });
    } catch {}
    return false;
  }
}

/**
 * Attach the per-port 3-lane bounded message dispatcher to `port.onMessage`.
 */
export function attachPortMessageRouter(
  ctx,
  pctx,
  { messageTimeoutMs = DEFAULT_PORT_MSG_TIMEOUT_MS } = {}
) {
  const { port, safePost } = pctx;
  let portMsgQueue = Promise.resolve();

  const runBounded = (msg, timeoutMs = messageTimeoutMs) => {
    const ac = new AbortController();
    return withTimeout(
      dispatchPanelMessage(ctx, pctx, msg, ac.signal),
      timeoutMs,
      msg?.type || "sidepanel_message"
    ).catch((err) => {
      try {
        ac.abort(err?.message || "timeout");
      } catch {}
      safePost({ type: "ui_error", error: err?.message || String(err) });
    });
  };

  port.onMessage.addListener((msg) => {
    const type = msg?.type;
    const route = getPanelRoute(type);
    const lane = route?.lane || (INTERACTIVE_PORT_MESSAGES.has(type) ? "interactive" : URGENT_PORT_MESSAGES.has(type) ? "urgent" : "serial");
    if (lane === "interactive") {
      return runBounded(msg, Math.max(messageTimeoutMs, INTERACTIVE_PICKER_TIMEOUT_MS));
    }
    if (lane === "urgent") {
      // Urgent/read-only controls (resume, emergency_stop, diagnostics, history) must never stall
      // behind an earlier hung Chrome API call on portMsgQueue.
      return runBounded(msg);
    }
    if (lane === "cancel_wait") {
      // Wait briefly for an in-flight chat_send so cancel does not overtake it, but never deadlock.
      const waitMs = Math.min(CANCEL_QUEUE_WAIT_MS, messageTimeoutMs);
      return withTimeout(portMsgQueue.catch(() => {}), waitMs, "cancel_wait")
        .catch(() => {})
        .then(() => runBounded(msg));
    }
    const msgTimeout = route?.timeoutMs
      ? Math.max(messageTimeoutMs, route.timeoutMs)
      : messageTimeoutMs;
    const next = portMsgQueue.catch(() => {}).then(() => runBounded(msg, msgTimeout));
    portMsgQueue = next;
    return next;
  });
}
