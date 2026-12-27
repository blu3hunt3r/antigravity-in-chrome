"""Typed message schemas for Hub <-> Extension <-> MCP <-> SidePanel communication."""

from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field


class AuthChallengeMsg(BaseModel):
    type: Literal["auth_challenge"] = "auth_challenge"
    nonce: str
    hub_version: str


class AuthResponseMsg(BaseModel):
    type: Literal["auth_response"] = "auth_response"
    nonce: str
    client_id: str
    proof: str
    client_nonce: str = ""
    extension_version: str = "0.1.0"
    # Extension only: proof of the in-memory control key it already holds, and a fresh
    # key it offers in case the Hub has none (see hub/security.py ControlKeyAuthority).
    control_proof: str = ""
    control_claim: str = ""


class AuthOkMsg(BaseModel):
    type: Literal["auth_ok"] = "auth_ok"
    session_id: str
    policy_mode: str
    allow_evaluate_js: bool
    server_proof: str = ""
    models: list[dict[str, str]] = Field(default_factory=list)
    recording: dict[str, Any] | bool = Field(default_factory=dict)
    recording_frames: int = 0
    site_instructions: list[dict[str, Any]] = Field(default_factory=list)
    plan: list[dict[str, str]] = Field(default_factory=list)
    turn_running: bool = False
    active_turn_id: str | None = None
    active_chat_id: str | None = None
    # Active concurrent turns across pooled Side Panel workers: [{"turn_id", "chat_id", "scheduled_task"}]
    running_turns: list[dict[str, Any]] = Field(default_factory=list)
    max_concurrent_turns: int = 2
    # "proven" / "claimed": this connection holds the control key; "none": it does not
    control_status: str = "none"
    # Approval requests the Hub is still waiting on, so a restarted worker can re-sync
    pending_approvals: list[dict[str, Any]] = Field(default_factory=list)
    # True while the emergency-stop latch refuses new tool calls
    stopped: bool = False
    # Largest WebSocket frame the Hub accepts (HubConfig.max_frame_bytes); a bigger one closes the socket
    # with code 1009, so the extension keeps every frame, screenshots included, under it (T4)
    max_frame_bytes: int = 0
    # How long the Hub waits for a tool result (HubConfig.tool_timeout_seconds). The extension ends a slow
    # screenshot with its own clear error before this runs out (A5)
    tool_timeout_seconds: float = 0
    # Mode for terminal sessions (MCP / SDK / IPC callers that are not the side panel); None = same as policy_mode
    terminal_mode: str | None = None
    # True when this connection's new control key replaced another one and the Hub therefore reset the
    # permission modes and session grants. The extension then restores the user's saved modes (W5_MODES).
    policy_reset: bool = False
    semantic_memory_enabled: bool = True
    semantic_memories: list[dict[str, Any]] = Field(default_factory=list)


class ToolInvokeRequest(BaseModel):
    """Sent from Hub (or MCP client via Hub) to Chrome Extension."""

    type: Literal["tool_invoke"] = "tool_invoke"
    request_id: str
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    source: Literal["sidepanel", "mcp", "sdk"] = "mcp"
    require_approval: bool = False
    approved_by_user: bool = False
    approval_reason: str = ""
    risk_level: str = "low"
    # Tab the Hub checked policy against; the extension must act on exactly this tab
    pinned_tab_id: int | None = None
    # Origin the Hub checked policy/approval against; the extension verifies the tab still matches it
    expected_origin: str | None = None
    # Permission mode the Hub evaluated this call in (side-panel or terminal sessions mode). Set only by
    # the Hub, never from the caller's args; the extension uses it for its own approval checks
    call_mode: Literal["strict", "balanced", "autonomous", "unattended"] | None = None
    # Side Panel chat ID derived from a verified sidepanel:<chat_id> bearer/session scope (None for
    # external terminal/CLI MCP callers so their tabs never mix into a Side Panel chat's tab group).
    chat_id: str | None = None


class ToolInvokeResult(BaseModel):
    """Sent from Chrome Extension back to Hub after executing (or denying) a tool."""

    type: Literal["tool_result"] = "tool_result"
    request_id: str
    ok: bool
    result: Any = None
    error: str | None = None
    error_code: str | None = None
    denied_by_user: bool = False
    needs_approval: bool = False
    resolved_label: str | None = None
    binding_hash: str | None = None
    current_url: str | None = None
    duration_ms: int = 0
    # N6: facts of a load the extension stopped because it reached an unapproved local address
    # (url, host_port, ip, address_space, why, frame, stage, phase, from_url, error_page, hard_blocked)
    local_network_block: dict[str, Any] | None = None


class ApprovalRequestMsg(BaseModel):
    """Sent from Hub to Extension/Side Panel when a tool call requires user confirmation."""

    type: Literal["approval_request"] = "approval_request"
    approval_id: str
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    host: str = ""
    tab_id: int | None = None
    reason: str = ""
    risk_level: str = "medium"
    allow_domain_session_eligible: bool = False
    allow_tool_host_session_eligible: bool = False
    timeout_seconds: int = 120
    expires_at_ms: int = 0
    taint_summary: str = ""
    targets: list[dict[str, Any]] = Field(default_factory=list)
    agent_summary: str = ""
    input_preview: list[dict[str, Any]] = Field(default_factory=list)
    # Verified caller metadata so the extension routes approval cards to the right Side Panel chat
    # without leaking across concurrent chats or terminal MCP sessions (P2-10).
    source: Literal["sidepanel", "mcp", "sdk"] | None = None
    chat_id: str | None = None


class ApprovalDecisionMsg(BaseModel):
    """User clicks Approve / Allow Tool on Site / Allow Site / Deny in Side Panel."""

    type: Literal["approval_decision"] = "approval_decision"
    approval_id: str
    decision: Literal["approve_once", "approve_tool_host_session", "allow_domain_session", "deny"]
    host: str | None = None
    tool: str | None = None


class ChatSendMsg(BaseModel):
    """User sends a chat message from the Chrome Side Panel."""

    type: Literal["chat_send"] = "chat_send"
    prompt: str
    display_prompt: str | None = None
    model: str | None = None
    active_tab_id: int | None = None
    active_tab_url: str | None = None
    active_tab_title: str | None = None
    new_conversation: bool = False
    resume_conversation_id: str | None = None
    # The chat the Side Panel is showing (None = an empty new-chat view). Required for edits.
    chat_id: str | None = Field(default=None, max_length=128)
    edit_user_index: int | None = None
    attached_image_base64: str | None = None
    attached_files: list[dict[str, Any]] | None = None
    mentioned_tabs: list[dict[str, Any]] | None = None
    grouped_tabs: list[dict[str, Any]] = Field(default_factory=list)
    # Set by the worker for a scheduled run: the turn runs in its own chat and its events carry it (E2)
    scheduled_task: str | None = Field(default=None, max_length=64)
    # Unique client-generated run ID for scheduled runs so concurrent/same-named runs bind unambiguously
    scheduled_run_id: str | None = Field(default=None, max_length=64)
    # Client-generated correlation ID echoed on chat_started and chat_error rejections (M4-4)
    client_send_id: str | None = Field(default=None, max_length=64)
    # When True, a scheduled_task may run concurrently alongside an active user turn (up to max_concurrent)
    allow_concurrent: bool = False
    # Optional deterministic workflow self-heal handoff metadata (F-N7)
    workflow_heal: dict[str, Any] | None = None


class ChatCancelMsg(BaseModel):
    type: Literal["chat_cancel"] = "chat_cancel"
    # The turn to stop. A cancel for a turn that is not running changes nothing (C6).
    turn_id: str | None = Field(default=None, max_length=64)
    # Optional chat_id target for cancelling a specific chat's running turn in multi-chat mode.
    chat_id: str | None = Field(default=None, max_length=128)
    # Optional client_send_id target for cancelling a reserved/starting new-chat turn before chat_started.
    client_send_id: str | None = Field(default=None, max_length=64)


class ResumeMsg(BaseModel):
    """User resumes tool calls after an emergency stop (signed by the Side Panel)."""

    type: Literal["resume"] = "resume"
    reason: str = Field(default="", max_length=64)


class PolicyUpdateMsg(BaseModel):
    type: Literal["policy_update"] = "policy_update"
    mode: Literal["strict", "balanced", "autonomous", "unattended"] | None = None
    # Mode for terminal sessions; "inherit" means "same as the side-panel mode". None: no change
    terminal_mode: Literal["inherit", "strict", "balanced", "autonomous", "unattended"] | None = None
    allow_evaluate_js: bool | None = None
    denied_domains: list[str] | None = None
    sensitive_domains: list[str] | None = None
    allowed_domains: list[str] | None = None
    clear_session_grants: bool = False
    revoke_session_host: str | None = None
    revoke_session_tool_host: dict[str, str] | None = None
    local_network_allowlist: list[str] | None = None
