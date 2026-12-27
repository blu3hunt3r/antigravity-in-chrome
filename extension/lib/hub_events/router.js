/**
 * Declarative Hub -> Extension message router (`HUB_ROUTES`).
 *
 * Mirrors `hub/ws_routes/__init__.py` so Hub <-> Extension message parity is statically verified.
 * Dispatches synchronously into the route handler (preserving `chat_started` -> `tool_invoke`
 * synchronous TurnRegistry/TabRegistry setup ordering before any `await`).
 */

import {
  handleApprovalRequest,
  handleApprovalResolved,
  handleApprovalsCleared,
} from "./approvals.js";
import { handleAuthOk, handleEmergencyStop } from "./session_events.js";
import {
  handleAgentNotice,
  handleBroadcastPassthrough,
  handleChatLoaded,
  handleChatRecord,
  handleError,
  handleHistorySearchResults,
  handleHistoryUpdated,
  handleMemoriesUpdated,
  handleModels,
  handleNoopHubEvent,
  handlePlanUpdate,
  handlePolicyState,
  handleRecordingState,
  handleSiteInstructionsUpdated,
  handleStopState,
  handleUiError,
  handleVoiceModelStatus,
  handleVoiceTranscript,
} from "./state_sync_events.js";
import { handleToolCancelRoute, handleToolInvokeRoute } from "./tool_invocations.js";
import {
  handleChatCancelIgnored,
  handleChatCanceled,
  handleChatError,
  handleChatInit,
  handleChatResult,
  handleChatStarted,
  handleChatStreamChunk,
  handleChatTool,
} from "./turn_lifecycle.js";

/**
 * Exhaustive map of every Hub -> Extension WS message `type` to its handler `(ctx, msg)`.
 */
export const HUB_ROUTES = Object.freeze({
  // Session / auth / transport control
  auth_ok: handleAuthOk,
  emergency_stop: handleEmergencyStop,
  stop_state: handleStopState,
  extension_status: handleNoopHubEvent,
  pong: handleNoopHubEvent,

  // Approvals (per-chat routed)
  approval_request: handleApprovalRequest,
  approval_resolved: handleApprovalResolved,
  approvals_cleared: handleApprovalsCleared,

  // Browser tool execution
  tool_invoke: handleToolInvokeRoute,
  tool_cancel: handleToolCancelRoute,

  // Chat turn lifecycle
  chat_started: handleChatStarted,
  chat_init: handleChatInit,
  chat_delta: handleChatStreamChunk,
  chat_stderr: handleChatStreamChunk,
  chat_tool: handleChatTool,
  chat_result: handleChatResult,
  chat_canceled: handleChatCanceled,
  chat_error: handleChatError,
  chat_cancel_ignored: handleChatCancelIgnored,
  chat_log: handleNoopHubEvent,

  // State sync, history, voice, diagnostics & notices
  policy_state: handlePolicyState,
  models: handleModels,
  plan_update: handlePlanUpdate,
  recording_state: handleRecordingState,
  site_instructions_updated: handleSiteInstructionsUpdated,
  memories_updated: handleMemoriesUpdated,
  history_updated: handleHistoryUpdated,
  history_search_results: handleHistorySearchResults,
  chat_record: handleChatRecord,
  chat_loaded: handleChatLoaded,
  voice_model_status: handleVoiceModelStatus,
  voice_transcript: handleVoiceTranscript,
  agent_notice: handleAgentNotice,
  ui_error: handleUiError,
  error: handleError,
  audit_log: handleBroadcastPassthrough,
  diagnostics_report: handleBroadcastPassthrough,
});

/**
 * Synchronously dispatch a validated Hub message to its declared route handler.
 * Returns whatever value or Promise the handler returns.
 */
export function dispatchHubMessage(ctx, msg) {
  const msgType = typeof msg?.type === "string" ? msg.type : "";
  const handler = Object.prototype.hasOwnProperty.call(HUB_ROUTES, msgType) ? HUB_ROUTES[msgType] : null;
  if (typeof handler !== "function") {
    console.warn("Antigravity: ignoring unknown Hub message type:", msgType || msg);
    return undefined;
  }
  return handler(ctx, msg);
}
