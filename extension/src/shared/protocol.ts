/**
 * Strict TypeScript discriminated-union protocol contracts shared across:
 * - Side Panel <-> Service Worker (`PortToBgMsg` / `BgToPortMsg`)
 * - Local Hub <-> Chrome Extension (`HubToExtMsg` / `ExtToHubMsg`)
 * - In-Page Agent Overlay (`OverlayAction` / `OverlayPayload`)
 * - Single Lazy Content Runtime RPC (`ContentRpcOp` / `ContentRpcRequest` / `ContentRpcResponse`)
 */

import type { BrowserToolName } from "./security_constants.js";

// ---------------------------------------------------------------------------
// Shared Domain Primitives
// ---------------------------------------------------------------------------

export type PermissionMode = "strict" | "balanced" | "autonomous" | "unattended";
export type TerminalMode = "inherit" | PermissionMode;
export type ApprovalDecision =
  | "approve_once"
  | "approve_tool_host_session"
  | "allow_domain_session"
  | "deny";
export type RiskLevel = "low" | "medium" | "high" | "critical";
export type ToolSource = "sidepanel" | "mcp" | "sdk";
export type UiTheme = "system" | "light" | "dark";

export interface ControlSignature {
  readonly v: number;
  readonly nonce?: string;
  readonly ts?: number;
  readonly sig?: string;
}

export interface TabInfoSummary {
  readonly id: number;
  readonly windowId?: number;
  readonly title?: string;
  readonly url?: string;
  readonly host?: string;
  readonly active?: boolean;
  readonly groupId?: number;
  readonly pinned?: boolean;
}

export interface SiteInstructionRule {
  readonly id: string;
  readonly pattern: string;
  readonly instructions: string;
  readonly enabled: boolean;
}

export interface ShortcutEntry {
  readonly name: string;
  readonly prompt: string;
}

export interface PlanStep {
  readonly id?: string;
  readonly text: string;
  readonly status: "pending" | "in_progress" | "done" | "skipped" | string;
}

export interface ScheduledTaskEntry {
  readonly id: string;
  readonly name: string;
  readonly prompt: string;
  readonly cadence: string;
  readonly timeOfDay?: string;
  readonly dayOfWeek?: number;
  readonly dayOfMonth?: number;
  readonly runAt?: number;
  readonly isolatedTab?: boolean;
  readonly startUrl?: string;
  readonly enabled: boolean;
  readonly lastRunAt?: number;
}

export type PageWatcherKind =
  | "dom_appear"
  | "dom_text"
  | "dom_disappear"
  | "url_change"
  | "network_match";

export type PageWatcherAction = "notify" | "run_prompt";

export interface PageWatcherRule {
  id: string;
  name: string;
  urlPattern: string;
  kind: PageWatcherKind;
  selector?: string;
  textContains?: string;
  regex?: boolean;
  networkUrlContains?: string;
  networkStatus?: number;
  networkMethod?: string;
  action: PageWatcherAction;
  prompt?: string;
  cooldownMs?: number;
  maxFiresPerHour?: number;
  enabled: boolean;
  lastTriggeredAt?: number;
  fireCount?: number;
}

export interface WatcherTriggeredMessage {
  readonly type: "watcher_triggered";
  readonly watcherId: string;
  readonly name: string;
  readonly kind?: PageWatcherKind;
  readonly url: string;
  readonly title: string;
  readonly matchText: string;
  readonly ts: number;
}

export interface PolicySnapshot {
  readonly mode: PermissionMode;
  readonly terminal_mode?: PermissionMode | null;
  readonly allow_evaluate_js: boolean;
  readonly denied_domains: readonly string[];
  readonly sensitive_domains: readonly string[];
  readonly allowed_domains: readonly string[];
  readonly local_network_allowlist?: readonly string[];
  readonly session_allowed_hosts?: readonly string[];
  readonly session_allowed_tool_hosts?: ReadonlyArray<{ readonly tool: string; readonly host: string }>;
}

export interface ApprovalTargetFact {
  readonly ref?: string;
  readonly tag?: string;
  readonly role?: string;
  readonly name?: string;
  readonly text?: string;
  readonly href?: string;
  readonly formAction?: string;
  readonly binding_hash?: string;
}

export interface ApprovalRequestPayload {
  readonly approval_id: string;
  readonly tool: BrowserToolName | string;
  readonly args: Record<string, unknown>;
  readonly host: string;
  readonly tab_id?: number | null;
  readonly reason: string;
  readonly risk_level: RiskLevel | string;
  readonly allow_domain_session_eligible?: boolean;
  readonly allow_tool_host_session_eligible?: boolean;
  readonly timeout_seconds?: number;
  readonly expires_at_ms?: number;
  readonly taint_summary?: string;
  readonly targets?: readonly ApprovalTargetFact[];
  readonly agent_summary?: string;
  readonly input_preview?: ReadonlyArray<Record<string, unknown>>;
}

export interface RecordingStatePayload {
  readonly recording: boolean;
  readonly frames: number;
  readonly last_export?: { readonly ok?: boolean; readonly path?: string; readonly format?: string } | null;
  readonly recordings?: ReadonlyArray<Record<string, unknown>>;
}

export interface ChatHistorySummaryItem {
  readonly id: string;
  readonly title: string;
  readonly updatedAt: number;
  readonly messageCount: number;
  readonly pinned?: boolean;
}

export interface CssBox {
  readonly left: number;
  readonly top: number;
  readonly width: number;
  readonly height: number;
}

export interface PointBox {
  readonly x: number;
  readonly y: number;
  readonly width: number;
  readonly height: number;
}

// ---------------------------------------------------------------------------
// In-Page Overlay Contracts
// ---------------------------------------------------------------------------

export type OverlayAction =
  | "move"
  | "click"
  | "hover"
  | "type"
  | "drag"
  | "highlight"
  | "status"
  | "cursor"
  | "screenshot_hide"
  | "screenshot_show"
  | "hide";

export interface OverlayPayload {
  readonly action: OverlayAction;
  readonly x?: number | null;
  readonly y?: number | null;
  readonly avoidStart?: { readonly x: number; readonly y: number } | null;
  readonly dragging?: boolean;
  readonly dragMs?: number;
  readonly box?: CssBox | null;
  readonly label?: string;
  readonly statusText?: string;
  readonly accentColor?: string;
}

// ---------------------------------------------------------------------------
// Side Panel -> Service Worker Port Messages (`PortToBgMsg`)
// ---------------------------------------------------------------------------

export type PortToBgMsg =
  | { readonly type: "port_hello"; readonly tabId?: number | null; readonly windowId?: number | null; readonly sessionKey?: string }
  | { readonly type: "save_connection"; readonly hubUrl?: string; readonly token?: string }
  | { readonly type: "save_shortcuts"; readonly shortcuts: readonly ShortcutEntry[] }
  | { readonly type: "native_autopair" }
  | {
      readonly type: "chat_send";
      readonly prompt: string;
      readonly display_prompt?: string | null;
      readonly model?: string | null;
      readonly chat_id?: string | null;
      readonly new_conversation?: boolean;
      readonly resume_conversation_id?: string | null;
      readonly edit_user_index?: number | null;
      readonly attached_image_base64?: string | null;
      readonly attached_files?: ReadonlyArray<Record<string, unknown>> | null;
      readonly mentioned_tabs?: ReadonlyArray<Record<string, unknown>> | null;
      readonly active_tab_id?: number | null;
    }
  | { readonly type: "chat_cancel"; readonly turn_id?: string | null; readonly chat_id?: string | null; readonly client_send_id?: string | null }
  | { readonly type: "clear_chat"; readonly chat_id?: string | null }
  | { readonly type: "load_chat"; readonly chatId: string }
  | { readonly type: "delete_chat"; readonly chatId: string }
  | { readonly type: "pin_chat"; readonly chatId: string; readonly pinned: boolean }
  | { readonly type: "rename_chat"; readonly chatId: string; readonly title: string }
  | { readonly type: "get_history" }
  | { readonly type: "search_history"; readonly query: string; readonly limit?: number | null }
  | { readonly type: "get_audit" }
  | { readonly type: "get_diagnostics" }
  | { readonly type: "get_mention_candidates" }
  | { readonly type: "get_site_instructions" }
  | { readonly type: "save_site_instructions"; readonly instructions: readonly SiteInstructionRule[] }
  | { readonly type: "get_memories"; readonly scope?: string | null; readonly limit?: number | null }
  | { readonly type: "add_memory"; readonly scope?: string | null; readonly summary: string; readonly category?: string }
  | { readonly type: "delete_memory"; readonly id: string; readonly memory_id?: string }
  | { readonly type: "clear_memories"; readonly scope?: string | null }
  | { readonly type: "set_memory_enabled"; readonly enabled: boolean }
  | {
      readonly type: "policy_update";
      readonly mode?: PermissionMode | null;
      readonly terminal_mode?: TerminalMode | null;
      readonly allow_evaluate_js?: boolean | null;
      readonly denied_domains?: readonly string[] | null;
      readonly sensitive_domains?: readonly string[] | null;
      readonly allowed_domains?: readonly string[] | null;
      readonly clear_session_grants?: boolean;
      readonly revoke_session_host?: string | null;
      readonly revoke_session_tool_host?: { readonly tool: string; readonly host: string } | null;
      readonly local_network_allowlist?: readonly string[] | null;
      readonly control?: ControlSignature;
    }
  | {
      readonly type: "approval_decision";
      readonly approval_id: string;
      readonly decision: ApprovalDecision;
      readonly host?: string | null;
      readonly tool?: string | null;
      readonly control?: ControlSignature;
    }
  | {
      readonly type: "locate_approval_target";
      readonly tab_id?: number | null;
      readonly ref_id?: string | null;
      readonly target?: ApprovalTargetFact | null;
    }
  | { readonly type: "emergency_stop"; readonly reason?: string; readonly control?: ControlSignature }
  | { readonly type: "resume"; readonly reason?: string; readonly control?: ControlSignature }
  | { readonly type: "set_model"; readonly model: string }
  | { readonly type: "set_overlay_enabled"; readonly enabled: boolean }
  | { readonly type: "set_human_motion"; readonly enabled: boolean }
  | { readonly type: "set_auto_group"; readonly enabled: boolean }
  | { readonly type: "set_auto_close_tabs"; readonly enabled: boolean }
  | { readonly type: "set_ui_theme"; readonly theme: UiTheme }
  | { readonly type: "toggle_attach_active"; readonly tabId?: number | null }
  | { readonly type: "switch_tab"; readonly tabId: number }
  | { readonly type: "add_tab_to_group"; readonly tabId: number }
  | { readonly type: "remove_tab_from_group"; readonly tabId: number }
  | { readonly type: "close_agent_tabs" }
  | { readonly type: "ungroup_agent_tabs" }
  | { readonly type: "capture_tab_preview"; readonly tabId?: number | null }
  | { readonly type: "read_tab_selection"; readonly tabId?: number | null }
  | { readonly type: "pick_page_element"; readonly tabId?: number | null }
  | { readonly type: "pick_page_region"; readonly tabId?: number | null }
  | {
      readonly type: "recording_control";
      readonly action: "start" | "stop" | "export" | "status" | "clear" | "list" | string;
      readonly format?: "gif" | "mp4" | "webm" | "html" | string;
      readonly filename_prefix?: string;
      readonly clear?: boolean;
      readonly annotate?: boolean;
      readonly frame_delay_ms?: number;
      readonly quality?: number;
    }
  | { readonly type: "start_workflow_record"; readonly tabId?: number | null; readonly name?: string }
  | { readonly type: "stop_workflow_record"; readonly name?: string; readonly save?: boolean }
  | { readonly type: "get_workflows_state" }
  | {
      readonly type: "run_workflow_shortcut";
      readonly shortcutName?: string;
      readonly name?: string;
      readonly shortcut?: Record<string, unknown>;
      readonly variables?: Record<string, string>;
      readonly model?: string | null;
      readonly chat_id?: string | null;
    }
  | { readonly type: "get_watchers" }
  | { readonly type: "save_watcher"; readonly watcher?: PageWatcherRule; readonly rule?: PageWatcherRule }
  | { readonly type: "toggle_watcher"; readonly id: string; readonly enabled: boolean }
  | { readonly type: "delete_watcher"; readonly id: string }
  | { readonly type: "save_schedule"; readonly task: ScheduledTaskEntry }
  | { readonly type: "toggle_schedule"; readonly id: string; readonly enabled: boolean }
  | { readonly type: "delete_schedule"; readonly id: string }
  | { readonly type: "run_schedule_now"; readonly id: string }
  | { readonly type: "voice_prewarm" }
  | { readonly type: "voice_model_download" }
  | { readonly type: "voice_transcribe"; readonly audio_base64: string; readonly mime_type?: string; readonly request_id?: string };

// ---------------------------------------------------------------------------
// Service Worker -> Side Panel Port Messages (`BgToPortMsg`)
// ---------------------------------------------------------------------------

export type BgToPortMsg =
  | {
      readonly type: "init_state";
      readonly hubStatus?: { readonly state: string; readonly detail?: string; readonly authenticated?: boolean };
      readonly policy?: PolicySnapshot;
      readonly models?: ReadonlyArray<{ readonly id: string; readonly label?: string }>;
      readonly selectedModel?: string;
      readonly activeTab?: TabInfoSummary | null;
      readonly history?: readonly ChatHistorySummaryItem[];
      readonly shortcuts?: readonly ShortcutEntry[];
      readonly scheduledTasks?: readonly ScheduledTaskEntry[];
      readonly siteInstructions?: readonly SiteInstructionRule[];
      readonly recordingState?: RecordingStatePayload;
      readonly pendingApprovals?: readonly ApprovalRequestPayload[];
      readonly plan?: readonly PlanStep[];
      readonly stopped?: boolean;
      readonly uiTheme?: UiTheme;
      readonly showAgentOverlay?: boolean;
      readonly autoGroupTabs?: boolean;
      readonly autoCloseTabs?: boolean;
    }
  | { readonly type: "hub_status"; readonly state?: string; readonly status?: { readonly state: string; readonly detail?: string; readonly authenticated?: boolean }; readonly detail?: string; readonly authenticated?: boolean }
  | {
      readonly type: "auth_ok";
      readonly models?: ReadonlyArray<{ readonly id: string; readonly label?: string }>;
      readonly policy_mode?: PermissionMode;
      readonly allow_evaluate_js?: boolean;
      readonly recording?: boolean;
      readonly recording_frames?: number;
      readonly recordingState?: RecordingStatePayload;
      readonly site_instructions?: readonly SiteInstructionRule[];
      readonly semantic_memory_enabled?: boolean;
      readonly semantic_memories?: ReadonlyArray<Record<string, unknown>>;
      readonly plan?: readonly PlanStep[];
      readonly plan_chat_id?: string | null;
      readonly turn_running?: boolean;
      readonly active_turn_id?: string | null;
      readonly active_chat_id?: string | null;
      readonly max_concurrent_turns?: number;
      readonly running_turns?: ReadonlyArray<Record<string, unknown>>;
    }
  | { readonly type: "close_side_panel"; readonly tabId?: number | null }
  | { readonly type: "active_tab_update"; readonly tab: TabInfoSummary | null }
  | { readonly type: "grouped_tabs_update"; readonly tabs: readonly TabInfoSummary[]; readonly groupId?: number | null; readonly sessionKey?: string | null; readonly autoGroupTabs?: boolean }
  | { readonly type: "debugger_state_update"; readonly anyTabAttached: boolean; readonly attachedTabIds?: readonly number[] }
  | { readonly type: "tab_state_sync"; readonly tabs?: readonly TabInfoSummary[]; readonly sessionGroup?: Record<string, unknown> | null }
  | { readonly type: "policy_state"; readonly policy: PolicySnapshot; readonly audit?: ReadonlyArray<Record<string, unknown>>; readonly notice?: string }
  | { readonly type: "policy_update_failed"; readonly error: string; readonly policy?: PolicySnapshot | null }
  | { readonly type: "control_rejected"; readonly rejected_type?: string; readonly error?: string; readonly code?: string }
  | { readonly type: "models"; readonly models: ReadonlyArray<{ readonly id: string; readonly label?: string }>; readonly policy_mode?: PermissionMode }
  | {
      readonly type: "turn_state";
      readonly running: boolean;
      readonly turnId?: string | null;
      readonly chatId?: string | null;
      readonly scheduledTaskName?: string | null;
      readonly otherTabRunning?: boolean;
      readonly runningTurns?: ReadonlyArray<Record<string, unknown>>;
    }
  | { readonly type: "stop_state"; readonly stopped: boolean; readonly reason?: string }
  | { readonly type: "emergency_stop_ack"; readonly ok?: boolean }
  | {
      readonly type: "chat_init";
      readonly chat_id?: string | null;
      readonly turn_id?: string | null;
      readonly client_send_id?: string | null;
      readonly scheduled_task?: string | null;
      readonly scheduled_run_id?: string | null;
      readonly conversation_id?: string | null;
      readonly model?: string | null;
      readonly tools_count?: number;
      readonly prewarm?: boolean;
      readonly reused_prewarm?: boolean;
    }
  | {
      readonly type: "chat_started";
      readonly chat_id?: string | null;
      readonly turn_id?: string | null;
      readonly client_send_id?: string | null;
      readonly scheduled_task?: string | null;
      readonly scheduled_run_id?: string | null;
      readonly model?: string | null;
    }
  | { readonly type: "chat_user_message"; readonly chat_id?: string | null; readonly text: string }
  | {
      readonly type: "chat_delta";
      readonly chat_id?: string | null;
      readonly turn_id?: string | null;
      readonly client_send_id?: string | null;
      readonly scheduled_task?: string | null;
      readonly scheduled_run_id?: string | null;
      readonly delta?: string;
      readonly text?: string;
    }
  | {
      readonly type: "chat_thought";
      readonly chat_id?: string | null;
      readonly turn_id?: string | null;
      readonly client_send_id?: string | null;
      readonly scheduled_task?: string | null;
      readonly scheduled_run_id?: string | null;
      readonly thought?: string;
      readonly text?: string;
    }
  | {
      readonly type: "chat_tool";
      readonly chat_id?: string | null;
      readonly turn_id?: string | null;
      readonly client_send_id?: string | null;
      readonly scheduled_task?: string | null;
      readonly scheduled_run_id?: string | null;
      readonly tool?: string;
      readonly tool_name?: string;
      readonly status?: string;
      readonly state?: string;
      readonly step_index?: number;
      readonly label?: string;
      readonly result?: unknown;
      readonly error?: string | null;
    }
  | {
      readonly type: "chat_result";
      readonly chat_id?: string | null;
      readonly turn_id?: string | null;
      readonly client_send_id?: string | null;
      readonly scheduled_task?: string | null;
      readonly scheduled_run_id?: string | null;
      readonly conversation_id?: string | null;
      readonly status?: string;
      readonly response?: string;
      readonly text?: string;
      readonly error?: string | null;
      readonly duration_seconds?: number | null;
      readonly num_turns?: number | null;
      readonly usage?: unknown;
    }
  | {
      readonly type: "chat_error";
      readonly chat_id?: string | null;
      readonly turn_id?: string | null;
      readonly client_send_id?: string | null;
      readonly scheduled_task?: string | null;
      readonly scheduled_run_id?: string | null;
      readonly error: string;
      readonly rejected?: string | null;
      readonly rejected_busy?: boolean;
      readonly rejected_chat_id?: string | null;
      readonly running_turn_id?: string | null;
      readonly running_chat_id?: string | null;
      readonly running_turns?: ReadonlyArray<Record<string, unknown>>;
      readonly edit_user_index?: number | null;
    }
  | {
      readonly type: "chat_canceled";
      readonly chat_id?: string | null;
      readonly turn_id?: string | null;
      readonly client_send_id?: string | null;
      readonly scheduled_task?: string | null;
      readonly scheduled_run_id?: string | null;
      readonly conversation_id?: string | null;
      readonly message?: string;
    }
  | { readonly type: "chat_send_rejected"; readonly reason?: string; readonly error?: string; readonly restorePrompt?: string; readonly rollbackOptimistic?: boolean }
  | { readonly type: "chat_cleared"; readonly chat_id?: string | null; readonly chatId?: string | null; readonly turnRunning?: boolean; readonly scheduledTaskName?: string | null }
  | { readonly type: "chat_loaded"; readonly chat: Record<string, unknown>; readonly refresh?: boolean; readonly history?: readonly ChatHistorySummaryItem[] }
  | { readonly type: "chat_deleted"; readonly chatId: string; readonly conversationId?: string | null; readonly notice?: string }
  | { readonly type: "history_updated"; readonly history: readonly ChatHistorySummaryItem[] }
  | { readonly type: "history_search_results"; readonly query: string; readonly results: ReadonlyArray<Record<string, unknown>> }
  | { readonly type: "plan_update"; readonly steps: readonly PlanStep[]; readonly chat_id?: string | null }
  | {
      readonly type: "screenshot_preview";
      readonly image_base64: string;
      readonly mime_type?: string;
      readonly url?: string;
      readonly full_page?: boolean;
      readonly chat_id?: string | null;
      readonly turn_id?: string | null;
    }
  | ({ readonly type: "approval_request" } & ApprovalRequestPayload)
  | { readonly type: "approval_resolved"; readonly approval_id: string; readonly decision?: ApprovalDecision }
  | { readonly type: "approvals_sync"; readonly pending: readonly ApprovalRequestPayload[] }
  | { readonly type: "approvals_cleared" }
  | { readonly type: "audit_log"; readonly entries: ReadonlyArray<Record<string, unknown>> }
  | { readonly type: "diagnostics_report"; readonly report: Record<string, unknown> }
  | { readonly type: "diagnostics_offline"; readonly reason?: string }
  | { readonly type: "mention_candidates"; readonly tabs: readonly TabInfoSummary[]; readonly activeTabId?: number | null }
  | { readonly type: "site_instructions_updated"; readonly instructions: readonly SiteInstructionRule[]; readonly site_instructions?: readonly SiteInstructionRule[] }
  | {
      readonly type: "memories_updated";
      readonly enabled?: boolean;
      readonly semantic_memory_enabled?: boolean;
      readonly memories?: ReadonlyArray<Record<string, unknown>>;
      readonly semantic_memories?: ReadonlyArray<Record<string, unknown>>;
      readonly error?: string;
      readonly notice?: string;
    }
  | { readonly type: "memory_feedback"; readonly ok?: boolean; readonly error?: string; readonly notice?: string; readonly message?: string }
  | { readonly type: "recording_state"; readonly state?: RecordingStatePayload; readonly recordingState?: RecordingStatePayload }
  | { readonly type: "workflow_record_state"; readonly active?: boolean; readonly recording?: boolean; readonly name?: string; readonly stepCount?: number; readonly steps?: ReadonlyArray<Record<string, unknown>>; readonly capped?: boolean; readonly discarded?: boolean; readonly savedShortcut?: ShortcutEntry | null }
  | {
      readonly type: "workflow_replay_progress";
      readonly workflow: string;
      readonly stepIndex?: number;
      readonly totalSteps?: number;
      readonly status?: string;
      readonly chat_id?: string | null;
      readonly tab_id?: number | null;
    }
  | {
      readonly type: "workflow_replay_handoff";
      readonly workflow: string;
      readonly status?: string;
      readonly completedSteps?: number;
      readonly failedStepIndex?: number | null;
      readonly notice?: string;
    }
  | {
      readonly type: "workflow_replay_result";
      readonly workflow: string;
      readonly status: string;
      readonly chat_id?: string | null;
      readonly tab_id?: number | null;
      readonly completedSteps?: number;
      readonly totalSteps?: number;
      readonly failedStepIndex?: number | null;
      readonly durationMs?: number;
      readonly llmTokensUsed?: number;
      readonly llmDispatched?: boolean;
      readonly aborted?: boolean;
      readonly reason?: string;
      readonly error?: string;
      readonly notice?: string;
      readonly step?: Record<string, unknown> | null;
    }
  | {
      readonly type: "workflow_replay_complete";
      readonly workflow: string;
      readonly status: string;
      readonly completedSteps?: number;
      readonly durationMs?: number;
      readonly llmTokensUsed?: number;
      readonly failedStepIndex?: number | null;
      readonly step?: Record<string, unknown> | null;
      readonly message?: string;
    }
  | { readonly type: "schedules_updated"; readonly scheduledTasks: readonly ScheduledTaskEntry[] }
  | { readonly type: "schedule_feedback"; readonly warning?: string; readonly notice?: string }
  | { readonly type: "watchers_updated"; readonly watchers: readonly PageWatcherRule[] }
  | { readonly type: "watcher_feedback"; readonly ok?: boolean; readonly warning?: string; readonly notice?: string; readonly error?: string; readonly message?: string }
  | {
      readonly type: "watcher_fired";
      readonly watcherId: string;
      readonly name: string;
      readonly kind?: PageWatcherKind;
      readonly action?: PageWatcherAction;
      readonly tabId?: number;
      readonly url: string;
      readonly title?: string;
      readonly matchText?: string;
      readonly summary?: string;
      readonly ts: number;
      readonly fireCount?: number;
    }
  | { readonly type: "shortcuts_updated"; readonly shortcuts: readonly ShortcutEntry[] }
  | { readonly type: "settings_updated"; readonly settings: Record<string, unknown> }
  | { readonly type: "ui_theme_updated"; readonly theme: UiTheme }
  | { readonly type: "native_pair_result"; readonly ok: boolean; readonly hubUrl?: string; readonly error?: string }
  | {
      readonly type: "tab_screenshot_attached";
      readonly ok: boolean;
      readonly canceled?: boolean;
      readonly data_url?: string;
      readonly image_base64?: string;
      readonly mime_type?: string;
      readonly host?: string;
      readonly error?: string;
      readonly label?: string;
    }
  | { readonly type: "tab_selection_result"; readonly ok: boolean; readonly text?: string; readonly error?: string }
  | { readonly type: "page_element_picked"; readonly ok: boolean; readonly element?: Record<string, unknown>; readonly canceled?: boolean; readonly error?: string }
  | { readonly type: "context_menu_prefill"; readonly prompt?: string; readonly selection?: string; readonly url?: string }
  | { readonly type: "voice_model_status"; readonly status: string; readonly detail?: string; readonly progress?: number }
  | { readonly type: "voice_transcript"; readonly ok: boolean; readonly text?: string; readonly error?: string; readonly request_id?: string }
  | { readonly type: "agent_notice"; readonly code: string; readonly level?: string; readonly text?: string; readonly message?: string }
  | { readonly type: "ui_notice"; readonly notice: string }
  | { readonly type: "ui_error"; readonly error: string };

// ---------------------------------------------------------------------------
// Local Hub <-> Chrome Extension WebSocket Messages (`HubToExtMsg` / `ExtToHubMsg`)
// ---------------------------------------------------------------------------

export type HubToExtMsg =
  | { readonly type: "auth_challenge"; readonly nonce: string; readonly hub_version: string }
  | {
      readonly type: "auth_ok";
      readonly session_id: string;
      readonly policy_mode: PermissionMode;
      readonly allow_evaluate_js: boolean;
      readonly server_proof: string;
      readonly models?: ReadonlyArray<{ readonly id: string; readonly label?: string }>;
      readonly recording?: RecordingStatePayload | boolean;
      readonly recording_frames?: number;
      readonly site_instructions?: readonly SiteInstructionRule[];
      readonly plan?: readonly PlanStep[];
      readonly turn_running?: boolean;
      readonly active_turn_id?: string | null;
      readonly active_chat_id?: string | null;
      readonly running_turns?: ReadonlyArray<Record<string, unknown>>;
      readonly max_concurrent_turns?: number;
      readonly control_status?: "proven" | "claimed" | "none" | string;
      readonly pending_approvals?: readonly ApprovalRequestPayload[];
      readonly stopped?: boolean;
      readonly max_frame_bytes?: number;
      readonly tool_timeout_seconds?: number;
      readonly terminal_mode?: PermissionMode | null;
      readonly policy_reset?: boolean;
    }
  | { readonly type: "pong" }
  | {
      readonly type: "tool_invoke";
      readonly request_id: string;
      readonly tool: BrowserToolName | string;
      readonly args: Record<string, unknown>;
      readonly source?: ToolSource;
      readonly require_approval?: boolean;
      readonly approved_by_user?: boolean;
      readonly approval_reason?: string;
      readonly risk_level?: RiskLevel | string;
      readonly pinned_tab_id?: number | null;
      readonly expected_origin?: string | null;
      readonly call_mode?: PermissionMode | null;
      readonly chat_id?: string | null;
    }
  | { readonly type: "tool_cancel"; readonly request_id: string; readonly reason?: string }
  | ({ readonly type: "approval_request" } & ApprovalRequestPayload)
  | { readonly type: "approval_resolved"; readonly approval_id: string; readonly decision?: ApprovalDecision; readonly chat_id?: string | null }
  | { readonly type: "approvals_cleared" }
  | { readonly type: "emergency_stop"; readonly reason?: string }
  | { readonly type: "policy_state"; readonly policy: PolicySnapshot; readonly notice?: string; readonly auto_downgraded?: string }
  | { readonly type: "models"; readonly models: ReadonlyArray<{ readonly id: string; readonly label?: string }>; readonly policy_mode?: PermissionMode }
  | { readonly type: "history_updated"; readonly history: readonly ChatHistorySummaryItem[] }
  | { readonly type: "history_search_results"; readonly query: string; readonly results: ReadonlyArray<Record<string, unknown>> }
  | { readonly type: "chat_loaded"; readonly chat: Record<string, unknown> }
  | { readonly type: "chat_record"; readonly chat: Record<string, unknown> }
  | {
      readonly type: "chat_init";
      readonly chat_id?: string | null;
      readonly turn_id?: string | null;
      readonly client_send_id?: string | null;
      readonly scheduled_task?: string | null;
      readonly scheduled_run_id?: string | null;
      readonly conversation_id?: string | null;
      readonly model?: string | null;
      readonly tools_count?: number;
      readonly prewarm?: boolean;
      readonly reused_prewarm?: boolean;
    }
  | {
      readonly type: "chat_started";
      readonly chat_id?: string | null;
      readonly turn_id?: string | null;
      readonly client_send_id?: string | null;
      readonly scheduled_task?: string | null;
      readonly scheduled_run_id?: string | null;
      readonly model?: string | null;
    }
  | {
      readonly type: "chat_delta";
      readonly chat_id?: string | null;
      readonly turn_id?: string | null;
      readonly client_send_id?: string | null;
      readonly scheduled_task?: string | null;
      readonly scheduled_run_id?: string | null;
      readonly delta?: string;
      readonly text?: string;
    }
  | {
      readonly type: "chat_thought";
      readonly chat_id?: string | null;
      readonly turn_id?: string | null;
      readonly client_send_id?: string | null;
      readonly scheduled_task?: string | null;
      readonly scheduled_run_id?: string | null;
      readonly thought?: string;
      readonly text?: string;
    }
  | {
      readonly type: "chat_tool";
      readonly chat_id?: string | null;
      readonly turn_id?: string | null;
      readonly client_send_id?: string | null;
      readonly scheduled_task?: string | null;
      readonly scheduled_run_id?: string | null;
      readonly tool?: string;
      readonly tool_name?: string;
      readonly status?: string;
      readonly state?: string;
      readonly step_index?: number;
      readonly result?: unknown;
      readonly error?: string | null;
    }
  | {
      readonly type: "chat_result";
      readonly chat_id?: string | null;
      readonly turn_id?: string | null;
      readonly client_send_id?: string | null;
      readonly scheduled_task?: string | null;
      readonly scheduled_run_id?: string | null;
      readonly conversation_id?: string | null;
      readonly status?: string;
      readonly response?: string;
      readonly text?: string;
      readonly error?: string | null;
      readonly duration_seconds?: number | null;
      readonly num_turns?: number | null;
      readonly usage?: unknown;
    }
  | {
      readonly type: "chat_error";
      readonly chat_id?: string | null;
      readonly turn_id?: string | null;
      readonly client_send_id?: string | null;
      readonly scheduled_task?: string | null;
      readonly scheduled_run_id?: string | null;
      readonly error: string;
      readonly rejected?: string | null;
      readonly rejected_busy?: boolean;
      readonly rejected_chat_id?: string | null;
      readonly running_turn_id?: string | null;
      readonly running_chat_id?: string | null;
      readonly running_turns?: ReadonlyArray<Record<string, unknown>>;
      readonly edit_user_index?: number | null;
    }
  | {
      readonly type: "chat_canceled";
      readonly chat_id?: string | null;
      readonly turn_id?: string | null;
      readonly client_send_id?: string | null;
      readonly scheduled_task?: string | null;
      readonly scheduled_run_id?: string | null;
      readonly conversation_id?: string | null;
      readonly message?: string;
    }
  | {
      readonly type: "chat_cancel_ignored";
      readonly turn_id?: string | null;
      readonly chat_id?: string | null;
      readonly client_send_id?: string | null;
      readonly turn_running?: boolean;
      readonly running_turn_id?: string | null;
      readonly running_turns?: ReadonlyArray<Record<string, unknown>>;
      readonly reason?: string;
    }
  | {
      readonly type: "chat_stderr";
      readonly chat_id?: string | null;
      readonly turn_id?: string | null;
      readonly client_send_id?: string | null;
      readonly scheduled_task?: string | null;
      readonly scheduled_run_id?: string | null;
      readonly message?: string;
      readonly delta?: string;
      readonly text?: string;
    }
  | {
      readonly type: "chat_log";
      readonly chat_id?: string | null;
      readonly turn_id?: string | null;
      readonly client_send_id?: string | null;
      readonly scheduled_task?: string | null;
      readonly scheduled_run_id?: string | null;
      readonly message?: string;
    }
  | { readonly type: "plan_update"; readonly steps: readonly PlanStep[]; readonly chat_id?: string | null }
  | { readonly type: "recording_state"; readonly state?: RecordingStatePayload; readonly recording?: boolean; readonly frames?: number }
  | { readonly type: "site_instructions_updated"; readonly instructions: readonly SiteInstructionRule[] }
  | {
      readonly type: "memories_updated";
      readonly enabled?: boolean;
      readonly semantic_memory_enabled?: boolean;
      readonly memories?: ReadonlyArray<Record<string, unknown>>;
      readonly semantic_memories?: ReadonlyArray<Record<string, unknown>>;
      readonly error?: string;
      readonly notice?: string;
    }
  | { readonly type: "stop_state"; readonly stopped: boolean; readonly reason?: string }
  | { readonly type: "audit_log"; readonly entries: ReadonlyArray<Record<string, unknown>> }
  | { readonly type: "diagnostics_report"; readonly report: Record<string, unknown> }
  | { readonly type: "voice_model_status"; readonly status: string; readonly detail?: string; readonly progress?: number }
  | { readonly type: "voice_transcript"; readonly ok: boolean; readonly text?: string; readonly error?: string; readonly request_id?: string }
  | { readonly type: "agent_notice"; readonly code: string; readonly level?: string; readonly text?: string; readonly message?: string }
  | { readonly type: "extension_status"; readonly connected: boolean }
  | { readonly type: "ui_error"; readonly error: string; readonly code?: string }
  | {
      readonly type: "error";
      readonly error: string;
      readonly code?: string;
      readonly rejected_type?: string;
      readonly policy?: PolicySnapshot;
      readonly stopped?: boolean;
      readonly instructions?: readonly SiteInstructionRule[];
      readonly approval_request?: ApprovalRequestPayload;
    };

export type NativeBridgeToExtMsg =
  | { readonly type: "bridge_ready"; readonly hub_version?: string; readonly control_key?: string }
  | { readonly type: "bridge_control_challenge"; readonly nonce: string }
  | { readonly type: "bridge_pong" }
  | { readonly type: "bridge_disconnected"; readonly reason?: string }
  | { readonly type: "bridge_error"; readonly error: string; readonly code?: string };

export type ExtToHubMsg =
  | {
      readonly type: "auth_response";
      readonly nonce: string;
      readonly client_nonce: string;
      readonly client_id: string;
      readonly proof: string;
      readonly extension_version: string;
      readonly control_proof?: string;
      readonly control_claim?: string;
    }
  | { readonly type: "ping" }
  | {
      readonly type: "tab_state_sync";
      readonly epoch: string;
      readonly seq: number;
      readonly tabs?: readonly TabInfoSummary[];
      readonly tab_owners?: Record<string, string | null>;
      readonly active_tab_id?: number | null;
      readonly full_replace?: boolean;
      readonly removed_tab_ids?: readonly number[];
      readonly group_id?: number | null;
    }
  | {
      readonly type: "tool_result";
      readonly request_id: string;
      readonly ok: boolean;
      readonly result?: unknown;
      readonly error?: string | null;
      readonly denied_by_user?: boolean;
      readonly needs_approval?: boolean;
      readonly resolved_label?: string | null;
      readonly binding_hash?: string | null;
      readonly current_url?: string | null;
      readonly duration_ms?: number;
      readonly local_network_block?: Record<string, unknown> | null;
    }
  | {
      readonly type: "approval_decision";
      readonly approval_id: string;
      readonly decision: ApprovalDecision;
      readonly host?: string | null;
      readonly tool?: string | null;
    }
  | {
      readonly type: "chat_send";
      readonly prompt: string;
      readonly display_prompt?: string | null;
      readonly model?: string | null;
      readonly active_tab_id?: number | null;
      readonly active_tab_url?: string | null;
      readonly active_tab_title?: string | null;
      readonly new_conversation?: boolean;
      readonly resume_conversation_id?: string | null;
      readonly chat_id?: string | null;
      readonly edit_user_index?: number | null;
      readonly attached_image_base64?: string | null;
      readonly attached_files?: ReadonlyArray<Record<string, unknown>> | null;
      readonly mentioned_tabs?: ReadonlyArray<Record<string, unknown>> | null;
      readonly grouped_tabs?: ReadonlyArray<Record<string, unknown>>;
      readonly scheduled_task?: string | null;
      readonly scheduled_run_id?: string | null;
      readonly client_send_id?: string | null;
      readonly allow_concurrent?: boolean;
      readonly workflow_heal?: Record<string, unknown> | null;
    }
  | { readonly type: "chat_cancel"; readonly turn_id?: string | null; readonly chat_id?: string | null; readonly client_send_id?: string | null }
  | { readonly type: "clear_chat"; readonly chatId?: string }
  | { readonly type: "load_chat"; readonly chatId: string }
  | { readonly type: "delete_chat"; readonly chatId: string }
  | { readonly type: "pin_chat"; readonly chatId: string; readonly pinned: boolean }
  | { readonly type: "rename_chat"; readonly chatId: string; readonly title: string }
  | { readonly type: "get_history" }
  | { readonly type: "search_history"; readonly query: string; readonly limit?: number | null }
  | { readonly type: "get_audit" }
  | { readonly type: "get_diagnostics" }
  | { readonly type: "refresh_models" }
  | { readonly type: "get_site_instructions" }
  | { readonly type: "managed_policy_sync"; readonly managed: Record<string, unknown> }
  | { readonly type: "save_site_instructions"; readonly instructions: readonly SiteInstructionRule[]; readonly control?: ControlSignature }
  | { readonly type: "get_memories"; readonly scope?: string | null; readonly limit?: number | null }
  | { readonly type: "add_memory"; readonly scope: string; readonly summary: string; readonly category: string }
  | { readonly type: "delete_memory"; readonly id: string; readonly memory_id?: string }
  | { readonly type: "clear_memories"; readonly scope?: string | null }
  | { readonly type: "set_memory_enabled"; readonly enabled: boolean }
  | {
      readonly type: "policy_update";
      readonly mode?: PermissionMode | null;
      readonly terminal_mode?: TerminalMode | null;
      readonly allow_evaluate_js?: boolean | null;
      readonly denied_domains?: readonly string[] | null;
      readonly sensitive_domains?: readonly string[] | null;
      readonly allowed_domains?: readonly string[] | null;
      readonly clear_session_grants?: boolean;
      readonly revoke_session_host?: string | null;
      readonly revoke_session_tool_host?: { readonly tool: string; readonly host: string } | null;
      readonly local_network_allowlist?: readonly string[] | null;
    }
  | { readonly type: "emergency_stop"; readonly reason?: string }
  | { readonly type: "resume"; readonly reason?: string }
  | {
      readonly type: "recording_control";
      readonly action: string;
      readonly format?: string;
      readonly filename_prefix?: string;
      readonly clear?: boolean;
      readonly annotate?: boolean;
      readonly frame_delay_ms?: number;
      readonly quality?: number;
    }
  | { readonly type: "prewarm_agent"; readonly chat_id?: string | null; readonly model?: string | null }
  | { readonly type: "sidepanel_presence"; readonly open: boolean }
  | { readonly type: "voice_prewarm" }
  | { readonly type: "voice_model_download" }
  | { readonly type: "voice_transcribe"; readonly audio_base64: string; readonly mime_type?: string; readonly request_id?: string };

// ---------------------------------------------------------------------------
// Single Lazy `allFrames: true` Content Runtime RPC Contracts
// ---------------------------------------------------------------------------

export const CONTENT_RPC_OPS = [
  "ping",
  "read_page",
  "get_page_text",
  "find_elements",
  "find_text",
  "extract_structured",
  "get_selection",
  "resolve_ref",
  "verify_ref_atomic",
  "describe_action_targets",
  "capture_post_action_delta",
  "collect_secret_rects",
  "form_input",
  "select_option",
  "frame_rects",
  "measure_scroll_state",
  "fallback_dom_scroll",
  "resolve_selector_box",
  "paste_rich_text",
  "hit_test_point",
  "is_active_element_sensitive",
  "tag_file_input",
  "wait_condition",
  "inject_image_upload",
  "ensure_ref_focused",
  "collect_secret_field_values",
  "read_ref_value",
  "find_aria_option",
  "render_som_overlay",
  "watch_start",
  "watch_stop",
  "watch_list",
] as const;

export type ContentRpcOp = (typeof CONTENT_RPC_OPS)[number];

export interface ReadPageArgs {
  readonly scopeSelector?: string | null;
  readonly scope_selector?: string | null;
  readonly refIdScope?: string | null;
  readonly ref_id_scope?: string | null;
  readonly interactiveOnly?: boolean;
  readonly interactive_only?: boolean;
  readonly viewportOnly?: boolean;
  readonly viewport_only?: boolean;
  readonly snapshotMode?: "auto" | "full" | "diff";
  readonly snapshot_mode?: "auto" | "full" | "diff";
  readonly maxDepth?: number;
  readonly depth?: number;
  readonly maxNodes?: number;
  readonly max_nodes?: number;
  readonly searchQuery?: string | null;
  readonly query?: string | null;
  readonly roleFilter?: string | null;
  readonly role?: string | null;
  readonly preserveExistingRefs?: boolean;
  readonly preserve_existing_refs?: boolean;
  readonly framePrefix?: string;
  readonly frame_prefix?: string;
}

export interface GetPageTextArgs {
  readonly maxChars?: number;
  readonly max_chars?: number;
  readonly scopeSelector?: string | null;
  readonly scope_selector?: string | null;
  readonly offset?: number;
  readonly query?: string;
}

export interface FindElementsArgs {
  readonly query?: string;
  readonly searchQuery?: string;
  readonly role?: string | null;
  readonly roleFilter?: string | null;
  readonly limit?: number;
  readonly maxNodes?: number;
  readonly interactiveOnly?: boolean;
  readonly interactive_only?: boolean;
  readonly preserveExistingRefs?: boolean;
  readonly preserve_existing_refs?: boolean;
  readonly framePrefix?: string;
  readonly frame_prefix?: string;
}

export interface FindTextArgs {
  readonly query: string;
  readonly regex?: boolean;
  readonly caseSensitive?: boolean;
  readonly case_sensitive?: boolean;
  readonly maxMatches?: number;
  readonly max_matches?: number;
  readonly limit?: number;
  readonly scrollToMatch?: number | null;
  readonly scroll_to_match?: number | null;
}

export interface ExtractStructuredArgs {
  readonly kind?:
    | "auto"
    | "tables"
    | "links"
    | "headings"
    | "metadata"
    | "google_workspace"
    | "youtube_transcript"
    | string;
  readonly format?: "json" | "csv" | "markdown" | string;
  readonly scopeSelector?: string | null;
  readonly scope_selector?: string | null;
  readonly maxChars?: number;
  readonly max_chars?: number;
  readonly maxItems?: number;
  readonly max_items?: number;
  readonly liveCaptionTracks?: ReadonlyArray<Record<string, unknown>> | null;
}

export interface GetSelectionArgs {
  readonly maxChars?: number;
  readonly max_chars?: number;
}

export interface ResolveRefArgs {
  readonly refId?: string;
  readonly ref_id?: string;
  readonly actionLabel?: string;
  readonly action_label?: string;
  readonly scrollIntoView?: boolean;
  readonly scroll_into_view?: boolean;
  readonly expectedBindingHash?: string | null;
  readonly expected_binding_hash?: string | null;
}

export interface FormInputFieldSpec {
  readonly ref_id?: string;
  readonly refId?: string;
  readonly value: string | number | boolean | null;
  readonly blur?: boolean;
}

export interface FormInputArgs {
  readonly fields: readonly FormInputFieldSpec[];
  readonly approvedByUser?: boolean;
  readonly approved_by_user?: boolean;
}

export interface VerifyRefAtomicArgs {
  readonly refId?: string;
  readonly ref_id?: string;
  readonly expectedBindingHash?: string | null;
  readonly expected_binding_hash?: string | null;
  readonly clickX?: number | null;
  readonly click_x?: number | null;
  readonly clickY?: number | null;
  readonly click_y?: number | null;
}

export interface ActionTargetSpec {
  readonly kind: "ref" | "point" | "focused";
  readonly ref?: string;
  readonly x?: number;
  readonly y?: number;
}

export interface DescribeActionTargetsArgs {
  readonly specs?: readonly ActionTargetSpec[];
  readonly options?: { readonly strictOwn?: boolean };
  readonly strictOwn?: boolean;
}

export interface CapturePostActionDeltaArgs {
  readonly prevUrl?: string | null;
  readonly prev_url?: string | null;
  readonly maxChanges?: number;
  readonly max_changes?: number;
  readonly framePrefix?: string;
  readonly frame_prefix?: string;
}

export interface CollectSecretRectsArgs {
  readonly fullPage?: boolean;
  readonly full_page?: boolean;
}

export interface SelectOptionArgs {
  readonly refId?: string;
  readonly ref_id?: string;
  readonly valueOrLabel?: string;
  readonly value_or_label?: string;
  readonly value?: string;
  readonly option?: string;
  readonly dispatchClick?: boolean;
  readonly dispatch_click?: boolean;
}

export interface FrameRectsArgs {
  readonly includeOffscreen?: boolean;
}

export interface MeasureScrollStateArgs {
  readonly x?: number;
  readonly y?: number;
  readonly deltaX?: number;
  readonly delta_x?: number;
  readonly deltaY?: number;
  readonly delta_y?: number;
}

export interface FallbackDomScrollArgs {
  readonly x?: number;
  readonly y?: number;
  readonly deltaX?: number;
  readonly delta_x?: number;
  readonly deltaY?: number;
  readonly delta_y?: number;
  readonly options?: Record<string, unknown>;
  readonly instant?: boolean;
  readonly humanMotion?: boolean;
  readonly exact?: boolean;
  readonly varianceRatio?: number;
  readonly minDurationMs?: number;
  readonly maxDurationMs?: number;
  readonly targetFrames?: number;
}

export interface ResolveSelectorBoxArgs {
  readonly selector: string;
}

export interface PasteRichTextArgs {
  readonly refId?: string;
  readonly ref_id?: string;
  readonly text: string;
}

export interface HitTestPointArgs {
  readonly x: number;
  readonly y: number;
}

export type IsActiveElementSensitiveArgs = Record<string, never>;

export interface TagFileInputArgs {
  readonly refId?: string;
  readonly ref_id?: string;
  readonly tokenValue?: string;
  readonly token_value?: string;
  readonly clear?: boolean;
}

export interface WaitConditionArgs {
  readonly text?: string | null;
  readonly selector?: string | null;
}

export interface InjectImageUploadArgs {
  readonly refId?: string | null;
  readonly ref_id?: string | null;
  readonly x?: number | null;
  readonly y?: number | null;
  readonly imageBase64?: string;
  readonly image_base64?: string;
  readonly mimeType?: string;
  readonly mime_type?: string;
  readonly filename?: string;
}

export interface EnsureRefFocusedArgs {
  readonly refId?: string;
  readonly ref_id?: string;
}

export type CollectSecretFieldValuesArgs = Record<string, never>;

export interface ReadRefValueArgs {
  readonly refId?: string;
  readonly ref_id?: string;
}

export interface FindAriaOptionArgs {
  readonly valueOrLabel?: string;
  readonly value_or_label?: string;
}

export interface RenderSomOverlayArgs {
  readonly action?: "show" | "hide" | string;
  readonly maxTags?: number;
  readonly max_tags?: number;
}

export interface WatchStartArgs {
  readonly rules: readonly PageWatcherRule[];
  readonly debounceMs?: number;
  readonly replace?: boolean;
}

export interface WatchStopArgs {
  readonly watcherId?: string;
  readonly watcher_id?: string;
}

export type WatchListArgs = Record<string, never>;

export interface CheckForeignFramesArgs {
  readonly reset_baseline?: boolean;
}

export interface ContentRpcBaseEnvelope {
  readonly __agyRuntime: 1;
  readonly framePrefix?: string;
}

export type ContentRpcRequest =
  | (ContentRpcBaseEnvelope & { readonly op: "ping"; readonly args?: Record<string, never> })
  | (ContentRpcBaseEnvelope & { readonly op: "read_page"; readonly args?: ReadPageArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "get_page_text"; readonly args?: GetPageTextArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "find_elements"; readonly args?: FindElementsArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "find_text"; readonly args: FindTextArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "extract_structured"; readonly args?: ExtractStructuredArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "get_selection"; readonly args?: GetSelectionArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "resolve_ref"; readonly args: ResolveRefArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "verify_ref_atomic"; readonly args: VerifyRefAtomicArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "describe_action_targets"; readonly args?: DescribeActionTargetsArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "capture_post_action_delta"; readonly args?: CapturePostActionDeltaArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "collect_secret_rects"; readonly args?: CollectSecretRectsArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "form_input"; readonly args: FormInputArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "select_option"; readonly args: SelectOptionArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "frame_rects"; readonly args?: FrameRectsArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "measure_scroll_state"; readonly args?: MeasureScrollStateArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "fallback_dom_scroll"; readonly args?: FallbackDomScrollArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "resolve_selector_box"; readonly args: ResolveSelectorBoxArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "paste_rich_text"; readonly args: PasteRichTextArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "hit_test_point"; readonly args: HitTestPointArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "is_active_element_sensitive"; readonly args?: IsActiveElementSensitiveArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "tag_file_input"; readonly args: TagFileInputArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "wait_condition"; readonly args?: WaitConditionArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "inject_image_upload"; readonly args?: InjectImageUploadArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "ensure_ref_focused"; readonly args: EnsureRefFocusedArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "collect_secret_field_values"; readonly args?: CollectSecretFieldValuesArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "read_ref_value"; readonly args: ReadRefValueArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "find_aria_option"; readonly args: FindAriaOptionArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "render_som_overlay"; readonly args?: RenderSomOverlayArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "watch_start"; readonly args: WatchStartArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "watch_stop"; readonly args?: WatchStopArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "watch_list"; readonly args?: WatchListArgs })
  | (ContentRpcBaseEnvelope & { readonly op: "check_foreign_frames"; readonly args?: CheckForeignFramesArgs });

export interface ContentRpcErrorResponse {
  readonly ok: false;
  readonly error: string;
  readonly stale_route?: boolean;
  readonly notNativeSelect?: boolean;
  readonly needsOpen?: boolean;
  readonly needsApproval?: boolean;
  readonly secretHint?: boolean;
  readonly toctou?: boolean;
  readonly occluded?: boolean;
  readonly own?: boolean;
  readonly liveHash?: string;
}

export interface PingResponse {
  readonly ok: true;
  readonly pong: true;
  readonly version: 2;
  readonly url: string;
  readonly pathname: string;
  readonly is_top: boolean;
  readonly frame_prefix: string;
}

export interface CanvasLandmarkInfo {
  readonly ref_id?: string;
  readonly label: string;
  readonly box: PointBox;
  readonly norm_box: readonly [number, number, number, number];
}

export interface SnapshotMatchItem {
  readonly ref_id: string;
  readonly role: string;
  readonly name: string;
  readonly in_iframe: boolean;
  readonly in_viewport: boolean;
  readonly score: number;
  readonly box: PointBox;
}

export interface ForeignFrameDescriptor {
  readonly origin: string;
  readonly src_origin: string;
  readonly visible: boolean;
  readonly zero_size: boolean;
  readonly suspicious: boolean;
}

export interface ForeignFramesWarning {
  readonly foreign_frames_added: readonly ForeignFrameDescriptor[];
  readonly suspicious_foreign_frames: readonly ForeignFrameDescriptor[];
  readonly summary: string;
}

export interface CheckForeignFramesResponse {
  readonly ok: true;
  readonly url: string;
  readonly pathname: string;
  readonly foreign_frames_warning?: ForeignFramesWarning;
}

export interface ReadPageResponse {
  readonly ok: true;
  readonly url: string;
  readonly pathname: string;
  readonly title: string;
  readonly frame_prefix: string;
  readonly viewport: {
    readonly css_width: number;
    readonly css_height: number;
    readonly device_pixel_ratio: number;
  };
  readonly scroll: {
    readonly y: number;
    readonly max_y: number;
    readonly above_px: number;
    readonly below_px: number;
    readonly pages_above: number;
    readonly pages_below: number;
    readonly viewport_pct: number;
  };
  readonly node_count: number;
  readonly visible_canvases: number;
  readonly canvases?: readonly CanvasLandmarkInfo[];
  readonly truncated: boolean;
  readonly skipped_count: number;
  readonly snapshot_mode: "full" | "diff";
  readonly unchanged?: boolean;
  readonly changes_count?: number;
  readonly page_blockers?: ReadonlyArray<{ readonly kind: string; readonly label: string; readonly box: PointBox | null }>;
  readonly foreign_frames_warning?: ForeignFramesWarning;
  readonly matches?: readonly SnapshotMatchItem[];
  readonly snapshot: string;
}

export interface GetPageTextResponse {
  readonly ok: true;
  readonly url: string;
  readonly title: string;
  readonly char_count: number;
  readonly total_chars?: number;
  readonly offset?: number;
  readonly returned_chars?: number;
  readonly has_more?: boolean;
  readonly next_offset?: number | null;
  readonly query_matches?: number;
  readonly truncated?: boolean;
  readonly total_char_count?: number;
  readonly visible_images: number;
  readonly visible_canvases: number;
  readonly scroll_y: number;
  readonly scroll_height: number;
  readonly viewport_height: number;
  readonly text: string;
}

export interface FindTextMatch {
  readonly index: number;
  readonly match: string;
  readonly snippet: string;
  readonly tag: string;
  readonly ref_id?: string;
}

export interface FindTextResponse {
  readonly ok: true;
  readonly total_matches: number;
  readonly matches: readonly FindTextMatch[];
  readonly scrolled_to: number | null;
  readonly truncated: boolean;
}

export interface GetSelectionResponse {
  readonly ok: true;
  readonly text: string;
  readonly truncated: boolean;
  readonly isGoogleDocs: boolean;
  readonly length: number;
  readonly url: string;
  readonly title: string;
}

export interface ElementBindingFacts {
  readonly tag: string;
  readonly role: string;
  readonly name: string;
  readonly visibleText: string;
  readonly ariaLabel: string;
  readonly labelledBy: string;
  readonly labelFor: string;
  readonly parentLabel: string;
  readonly buttonValue: string;
  readonly placeholder: string;
  readonly title: string;
  readonly href: string;
  readonly formAction: string;
  readonly inputType: string;
}

export interface ResolveRefResponse {
  readonly ok: true;
  readonly ref_id: string;
  readonly frame_prefix: string;
  readonly url: string;
  readonly x: number;
  readonly y: number;
  readonly box: CssBox;
  readonly width: number;
  readonly height: number;
  readonly tagName: string;
  readonly isContentEditable: boolean;
  readonly isPassword: boolean;
  readonly inIframe: boolean;
  readonly healed: boolean;
  readonly nudgedScroll: boolean;
  readonly href: string;
  readonly formAction: string;
  readonly bindingHash: string;
  readonly label: string;
  readonly riskText: string;
  readonly riskSources: readonly string[];
  readonly facts: ElementBindingFacts;
}

export interface FormInputFieldResult {
  readonly ref_id: string;
  readonly ok: boolean;
  readonly error?: string;
  readonly checked?: boolean;
  readonly value?: string;
  readonly selected?: string;
  readonly value_length?: number;
  readonly contenteditable?: boolean;
  readonly pasted?: boolean;
  readonly needsApproval?: boolean;
  readonly secretHint?: boolean;
}

export interface FormInputResponse {
  readonly ok: boolean;
  readonly url: string;
  readonly results: readonly FormInputFieldResult[];
  readonly error?: string;
  readonly needsApproval?: boolean;
  readonly secretHint?: boolean;
}

export interface VerifyRefAtomicResponse {
  readonly ok: true;
  readonly bindingHash: string;
}

export interface DescribedActionTarget {
  readonly ref: string;
  readonly frame: "top" | "iframe";
  readonly tag: string;
  readonly role: string;
  readonly name: string;
  readonly text: string;
  readonly aria_label: string;
  readonly value: string;
  readonly title: string;
  readonly href: string;
  readonly form_action: string;
  readonly input_type: string;
  readonly binding_hash: string;
}

export interface DescribeActionTargetsResponse {
  readonly ok: true;
  readonly targets: readonly DescribedActionTarget[];
  readonly url: string;
  readonly title: string;
}

export interface ActionDeltaPayload {
  readonly changed: boolean;
  readonly url_changed: boolean;
  readonly focus: string | null;
  readonly modal: string | null;
  readonly changes?: readonly string[];
  readonly foreign_frames_warning?: ForeignFramesWarning;
}

export interface CapturePostActionDeltaResponse {
  readonly ok: true;
  readonly url: string;
  readonly pathname: string;
  readonly action_delta: ActionDeltaPayload;
}

export interface SecretFieldRect {
  readonly x: number;
  readonly y: number;
  readonly left: number;
  readonly top: number;
  readonly width: number;
  readonly height: number;
}

export interface CollectSecretRectsResponse {
  readonly ok: true;
  readonly rects: readonly SecretFieldRect[];
  readonly scrollX: number;
  readonly scrollY: number;
  readonly viewportWidth: number;
  readonly viewportHeight: number;
  readonly viewport: {
    readonly width: number;
    readonly height: number;
    readonly device_pixel_ratio: number;
  };
  readonly visualViewportOffset: {
    readonly left: number;
    readonly top: number;
    readonly scale: number;
  };
  readonly fullPage?: boolean;
}

export interface SelectOptionResponse {
  readonly ok: true;
  readonly url: string;
  readonly mode: "native_select" | "aria_option";
  readonly selected_value?: string;
  readonly selected_label: string;
  readonly label?: string;
  readonly x?: number;
  readonly y?: number;
  readonly box?: CssBox;
  readonly clicked?: boolean;
}

export interface FrameRectInfo {
  readonly src: string;
  readonly origin: string;
  readonly x: number;
  readonly y: number;
  readonly width: number;
  readonly height: number;
  readonly title?: string;
  readonly name?: string;
  readonly in_viewport: boolean;
}

export interface FrameRectsResponse {
  readonly ok: true;
  readonly url: string;
  readonly origin: string;
  readonly viewport: { readonly width: number; readonly height: number };
  readonly frames: readonly FrameRectInfo[];
}

export interface WatcherStatusItem {
  readonly id: string;
  readonly name: string;
  readonly kind: PageWatcherKind;
  readonly selector?: string;
  readonly present: boolean;
  readonly fireCount: number;
  readonly lastFiredAt: number;
}

export interface WatchStartResponse {
  readonly ok: true;
  readonly activeCount: number;
  readonly watcherIds: readonly string[];
  readonly observing: boolean;
  readonly skipped?: ReadonlyArray<{ readonly id: string; readonly reason: string }>;
}

export interface WatchStopResponse {
  readonly ok: true;
  readonly stoppedId: string | null;
  readonly activeCount: number;
  readonly observing: boolean;
}

export interface WatchListResponse {
  readonly ok: true;
  readonly observing: boolean;
  readonly activeCount: number;
  readonly watchers: readonly WatcherStatusItem[];
}

export type ExtractStructuredResponse =
  | ({
      readonly ok: true;
      readonly kind: string;
      readonly detected_kind?: string;
      readonly format?: string;
      readonly pdf_detected: boolean;
      readonly pdf_hint?: string | null;
      readonly [key: string]: unknown;
    })
  | ContentRpcErrorResponse;

export interface MeasureScrollStateResponse {
  readonly ok: true;
  readonly container: string;
  readonly container_point?: { readonly x: number; readonly y: number };
  readonly x: number;
  readonly y: number;
  readonly scroll_height: number;
  readonly viewport_height: number;
  readonly scroll_width: number;
  readonly viewport_width: number;
  readonly max_scroll_y: number;
  readonly max_scroll_x: number;
  readonly pixels_above: number;
  readonly pixels_below: number;
  readonly pages_above: number;
  readonly pages_below: number;
}

export interface FallbackDomScrollResponse {
  readonly ok: true;
  readonly used_fallback: "container" | "window" | "iframe_window";
  readonly animated: boolean;
  readonly frames: number;
  readonly duration_ms?: number;
  readonly applied_dx: number;
  readonly applied_dy: number;
  readonly flushed_early?: boolean;
}

export interface ResolveSelectorBoxResponse {
  readonly ok: true;
  readonly box: { readonly left: number; readonly top: number; readonly width: number; readonly height: number };
}

export interface PasteRichTextResponse {
  readonly ok: true;
  readonly isRichText: boolean;
  readonly editorKind: string;
  readonly ingested: boolean;
  readonly beforeLength?: number;
  readonly afterLength?: number;
  readonly value?: string;
}

export interface HitTestPointResponse {
  readonly ok: true;
  readonly found: boolean;
  readonly tagName?: string;
  readonly label?: string;
  readonly riskText?: string;
  readonly riskSources?: readonly string[];
  readonly isPassword?: boolean;
}

export interface IsActiveElementSensitiveResponse {
  readonly ok: true;
  readonly isSensitive: boolean;
  readonly inspected: boolean;
  readonly focused: boolean;
  readonly reason?: string;
}

export interface TagFileInputResponse {
  readonly ok: true;
  readonly attr?: string;
  readonly tokenValue?: string;
}

export interface WaitConditionResponse {
  readonly ok: true;
  readonly matched: boolean;
  readonly reason?: string;
  readonly invalidSelector?: boolean;
  readonly error?: string;
}

export interface InjectImageUploadResponse {
  readonly ok: true;
  readonly mode: "file_input" | "dropzone";
  readonly filename: string;
  readonly bytes: number;
  readonly files_count?: number;
  readonly tag?: string;
}

export interface EnsureRefFocusedResponse {
  readonly ok: true;
  readonly focused: boolean;
  readonly isContentEditable: boolean;
  readonly tagName: string;
}

export interface CollectSecretFieldValuesResponse {
  readonly ok: true;
  readonly origin: string;
  readonly values: readonly string[];
}

export interface ReadRefValueResponse {
  readonly ok: true;
  readonly length: number;
  readonly sensitive?: boolean;
  readonly value?: string;
  readonly preview?: string;
}

export interface FindAriaOptionResponse {
  readonly ok: true;
  readonly x: number;
  readonly y: number;
  readonly label: string;
  readonly box: { readonly left: number; readonly top: number; readonly width: number; readonly height: number };
}

export interface SomLegendItem {
  readonly ref_id: string;
  readonly role: string;
  readonly label: string;
}

export interface RenderSomOverlayResponse {
  readonly ok: true;
  readonly hidden?: boolean;
  readonly count?: number;
  readonly legend?: readonly SomLegendItem[];
  readonly ref_legend?: string;
}

export type ContentRpcResponse =
  | PingResponse
  | ReadPageResponse
  | GetPageTextResponse
  | FindTextResponse
  | ExtractStructuredResponse
  | GetSelectionResponse
  | ResolveRefResponse
  | VerifyRefAtomicResponse
  | DescribeActionTargetsResponse
  | CapturePostActionDeltaResponse
  | CollectSecretRectsResponse
  | FormInputResponse
  | SelectOptionResponse
  | FrameRectsResponse
  | MeasureScrollStateResponse
  | FallbackDomScrollResponse
  | ResolveSelectorBoxResponse
  | PasteRichTextResponse
  | HitTestPointResponse
  | IsActiveElementSensitiveResponse
  | TagFileInputResponse
  | WaitConditionResponse
  | InjectImageUploadResponse
  | EnsureRefFocusedResponse
  | CollectSecretFieldValuesResponse
  | ReadRefValueResponse
  | FindAriaOptionResponse
  | RenderSomOverlayResponse
  | WatchStartResponse
  | WatchStopResponse
  | WatchListResponse
  | CheckForeignFramesResponse
  | ContentRpcErrorResponse;
