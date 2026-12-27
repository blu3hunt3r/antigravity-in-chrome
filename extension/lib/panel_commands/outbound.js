/**
 * Typed Extension -> Hub outbound WebSocket frame builders.
 *
 * Every non-transport Hub route in `hub/ws_routes/__init__.py` has a canonical builder here.
 * Signed `control` envelopes are ALWAYS forwarded opaquely without rebuilding or reordering keys.
 */

import { buildManagedPolicySyncPayload } from "../managed_policy.js";

export function buildSidepanelPresence({ open }) {
  return { type: "sidepanel_presence", open: Boolean(open) };
}

export function buildPrewarmAgent({ chatId = null, model = null } = {}) {
  return {
    type: "prewarm_agent",
    chat_id: chatId || null,
    model: model || null,
  };
}

export function buildChatSend({
  prompt,
  displayPrompt = null,
  model = null,
  activeTabId = null,
  activeTabUrl = null,
  activeTabTitle = null,
  groupedTabs = [],
  newConversation = false,
  chatId = null,
  resumeConversationId = null,
  editUserIndex = null,
  attachedImageBase64 = null,
  attachedFiles = null,
  mentionedTabs = null,
  scheduledTask = null,
  scheduledRunId = null,
  clientSendId = null,
  allowConcurrent = false,
  workflowHeal = null,
} = {}) {
  return {
    type: "chat_send",
    prompt,
    display_prompt: displayPrompt ?? prompt,
    model: model || null,
    active_tab_id: activeTabId ?? null,
    active_tab_url: activeTabUrl ?? null,
    active_tab_title: activeTabTitle ?? null,
    grouped_tabs: Array.isArray(groupedTabs) ? groupedTabs : [],
    new_conversation: Boolean(newConversation),
    chat_id: chatId || null,
    resume_conversation_id: resumeConversationId || null,
    ...(typeof editUserIndex === "number" && editUserIndex >= 0 ? { edit_user_index: editUserIndex } : {}),
    ...(attachedImageBase64 !== undefined ? { attached_image_base64: attachedImageBase64 || null } : {}),
    ...(attachedFiles ? { attached_files: attachedFiles } : {}),
    ...(mentionedTabs ? { mentioned_tabs: mentionedTabs } : {}),
    ...(scheduledTask ? { scheduled_task: scheduledTask } : {}),
    ...(scheduledRunId ? { scheduled_run_id: scheduledRunId } : {}),
    ...(clientSendId ? { client_send_id: clientSendId } : {}),
    ...(allowConcurrent ? { allow_concurrent: true } : {}),
    ...(workflowHeal ? { workflow_heal: workflowHeal } : {}),
  };
}

export function buildChatCancel({ turnId = null, chatId = null, clientSendId = null } = {}) {
  return {
    type: "chat_cancel",
    turn_id: turnId || null,
    ...(chatId ? { chat_id: chatId } : {}),
    ...(clientSendId ? { client_send_id: clientSendId } : {}),
  };
}

/**
 * Always requires an explicit non-empty `chatId` so Hub clears ONLY the requesting panel's chat
 * and never resets a sibling chat's policy scope or ACP session (M3-8 / F-N5 / C-P1-4).
 */
export function buildClearChat({ chatId } = {}) {
  const cleanChatId = typeof chatId === "string" ? chatId.trim() : "";
  if (!cleanChatId) {
    throw new TypeError("buildClearChat requires a non-empty chatId");
  }
  return {
    type: "clear_chat",
    chatId: cleanChatId,
  };
}

export function buildLoadChat({ chatId }) {
  return { type: "load_chat", chatId };
}

export function buildDeleteChat({ chatId }) {
  return { type: "delete_chat", chatId };
}

export function buildPinChat({ chatId, pinned }) {
  return { type: "pin_chat", chatId, pinned: Boolean(pinned) };
}

export function buildRenameChat({ chatId, title }) {
  return { type: "rename_chat", chatId, title };
}

export function buildGetHistory() {
  return { type: "get_history" };
}

export function buildSearchHistory({ query, limit = null }) {
  return {
    type: "search_history",
    query,
    ...(limit != null ? { limit } : {}),
  };
}

export function buildApprovalDecision({ approvalId, decision, host = null, tool = null, control }) {
  return {
    type: "approval_decision",
    approval_id: approvalId,
    decision,
    host: host || null,
    ...(tool ? { tool: String(tool) } : {}),
    control,
  };
}

export function buildGetSiteInstructions() {
  return { type: "get_site_instructions" };
}

export function buildSaveSiteInstructions({ instructions, control }) {
  return {
    type: "save_site_instructions",
    instructions,
    ...(control !== undefined ? { control } : {}),
  };
}

export function buildResume({ reason = "", control }) {
  return {
    type: "resume",
    reason: reason || "",
    control,
  };
}

/**
 * Forward signed `policy_update` payloads intact without rebuilding or reordering fields.
 */
export function buildPolicyUpdate(msg) {
  return msg;
}

export function buildManagedPolicySyncMessage(managed) {
  return {
    type: "managed_policy_sync",
    managed: buildManagedPolicySyncPayload(managed),
  };
}

export function buildEmergencyStop() {
  return { type: "emergency_stop" };
}

export function buildRecordingControl({
  action,
  format = null,
  filenamePrefix = null,
  clear,
  annotate,
  frameDelayMs = null,
  quality = null,
} = {}) {
  return {
    type: "recording_control",
    action,
    ...(format ? { format } : {}),
    ...(filenamePrefix ? { filename_prefix: filenamePrefix } : {}),
    ...(typeof clear === "boolean" ? { clear } : {}),
    ...(typeof annotate === "boolean" ? { annotate } : {}),
    ...(Number.isFinite(frameDelayMs) && frameDelayMs > 0
      ? { frame_delay_ms: Math.round(frameDelayMs) }
      : {}),
    ...(Number.isFinite(quality) && quality > 0 ? { quality: Math.round(quality) } : {}),
  };
}

export function buildGetMemories({ scope = null, limit = null } = {}) {
  return {
    type: "get_memories",
    ...(scope ? { scope } : {}),
    ...(Number.isFinite(limit) && limit > 0 ? { limit: Math.min(200, Math.floor(limit)) } : {}),
  };
}

export function buildAddMemory({ scope, summary, category }) {
  return {
    type: "add_memory",
    scope,
    summary,
    category,
  };
}

export function buildDeleteMemory({ id }) {
  return {
    type: "delete_memory",
    id,
    memory_id: id,
  };
}

export function buildClearMemories({ scope = null } = {}) {
  return {
    type: "clear_memories",
    ...(scope ? { scope } : {}),
  };
}

export function buildSetMemoryEnabled({ enabled }) {
  return {
    type: "set_memory_enabled",
    enabled: Boolean(enabled),
  };
}

export function buildGetAudit() {
  return { type: "get_audit" };
}

export function buildGetDiagnostics() {
  return { type: "get_diagnostics" };
}

export function buildRefreshModels() {
  return { type: "refresh_models" };
}

export function buildVoicePrewarm() {
  return { type: "voice_prewarm" };
}

export function buildVoiceModelDownload() {
  return { type: "voice_model_download" };
}

export function buildVoiceTranscribe({ requestId, audioBase64 = "", mimeType = "audio/webm", partial = false }) {
  return {
    type: "voice_transcribe",
    request_id: requestId,
    audio_base64: audioBase64 || "",
    mime_type: mimeType || "audio/webm",
    partial: Boolean(partial),
  };
}

/**
 * Canonical map of non-transport Hub route type -> outbound builder function.
 * Used by contract tests to assert 100% Extension -> Hub wire parity.
 */
export const OUTBOUND_HUB_BUILDERS = Object.freeze({
  sidepanel_presence: buildSidepanelPresence,
  prewarm_agent: buildPrewarmAgent,
  chat_send: buildChatSend,
  chat_cancel: buildChatCancel,
  clear_chat: buildClearChat,
  load_chat: buildLoadChat,
  delete_chat: buildDeleteChat,
  pin_chat: buildPinChat,
  rename_chat: buildRenameChat,
  get_history: buildGetHistory,
  search_history: buildSearchHistory,
  approval_decision: buildApprovalDecision,
  get_site_instructions: buildGetSiteInstructions,
  save_site_instructions: buildSaveSiteInstructions,
  resume: buildResume,
  policy_update: buildPolicyUpdate,
  managed_policy_sync: buildManagedPolicySyncMessage,
  emergency_stop: buildEmergencyStop,
  recording_control: buildRecordingControl,
  get_memories: buildGetMemories,
  add_memory: buildAddMemory,
  delete_memory: buildDeleteMemory,
  clear_memories: buildClearMemories,
  set_memory_enabled: buildSetMemoryEnabled,
  get_audit: buildGetAudit,
  get_diagnostics: buildGetDiagnostics,
  refresh_models: buildRefreshModels,
  voice_prewarm: buildVoicePrewarm,
  voice_model_download: buildVoiceModelDownload,
  voice_transcribe: buildVoiceTranscribe,
});
