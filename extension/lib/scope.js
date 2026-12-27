/**
 * Canonical JavaScript scope-key classifier and builder (leaf module).
 *
 * Mirrors `hub/policy.py` via generated constants in `../dist/security_constants.js`.
 * Zero imports from other `extension/lib/*` modules so every extension module can depend
 * on a single authoritative scope grammar without circular dependencies.
 */

import {
  EXTERNAL_SCOPE_PREFIXES,
  SCHEDULED_SCOPE_PREFIX,
  SIDEPANEL_CHAT_PREFIX,
  SIDEPANEL_SCOPED_PREFIXES,
  SIDEPANEL_SOURCE_KEY,
} from "../dist/security_constants.js";

const LEGACY_SESSION_PREFIX = "sess_";
const MCP_SCOPE_PREFIX = "mcp:";
const SDK_SCOPE_PREFIX = "sdk:";

/**
 * Build the canonical per-chat sidepanel scope key matching `hub.policy.sidepanel_chat_source_key`.
 */
export function sidepanelChatScopeKey(chatId) {
  if (typeof chatId !== "string") return SIDEPANEL_SOURCE_KEY;
  const cid = chatId.trim();
  if (!cid) return SIDEPANEL_SOURCE_KEY;
  if (cid.startsWith("chat_") || cid.startsWith("conv_")) {
    return `${SIDEPANEL_SOURCE_KEY}:${cid}`;
  }
  return `${SIDEPANEL_CHAT_PREFIX}${cid}`;
}

/**
 * Build the canonical isolated scheduled workspace scope key (`scheduled:<id>`).
 */
export function scheduledScopeKey(id) {
  if (typeof id !== "string") return "";
  const clean = id.trim();
  if (!clean) return "";
  if (clean.startsWith(SCHEDULED_SCOPE_PREFIX)) return clean;
  return `${SCHEDULED_SCOPE_PREFIX}${clean}`;
}

/**
 * True for verified legacy `"sidepanel"` and canonical `"sidepanel:<chat_id>"` scopes.
 */
export function isSidepanelScopeKey(scope) {
  if (typeof scope !== "string") return false;
  const s = scope.trim();
  if (!s) return false;
  if (s === SIDEPANEL_SOURCE_KEY) return true;
  return SIDEPANEL_SCOPED_PREFIXES.some((prefix) => s.startsWith(prefix));
}

/**
 * Extract the chat or conversation identifier from a canonical sidepanel scope key
 * (`sidepanel:chat_...`, `sidepanel:conv_...`, or `sidepanel:chat:...`), matching
 * `hub.policy.sidepanel_chat_id`. Returns `null` for bare `"sidepanel"` or non-sidepanel scopes.
 */
export function sidepanelScopeChatId(scope) {
  if (!isSidepanelScopeKey(scope)) return null;
  const s = scope.trim();
  if (s === SIDEPANEL_SOURCE_KEY) return null;
  if (s.startsWith(SIDEPANEL_CHAT_PREFIX)) {
    return s.slice(SIDEPANEL_CHAT_PREFIX.length) || null;
  }
  if (s.startsWith(`${SIDEPANEL_SOURCE_KEY}:chat/`)) {
    return s.slice(`${SIDEPANEL_SOURCE_KEY}:chat/`.length) || null;
  }
  const colonIdx = s.indexOf(":");
  return colonIdx >= 0 ? s.slice(colonIdx + 1) || null : null;
}

/**
 * True for isolated scheduled workspace scopes (`scheduled:<task_or_run_id>`).
 */
export function isScheduledScopeKey(scope) {
  if (typeof scope !== "string") return false;
  const s = scope.trim();
  return s.startsWith(SCHEDULED_SCOPE_PREFIX) && s.length > SCHEDULED_SCOPE_PREFIX.length;
}

/**
 * Extract the `<task_or_run_id>` suffix from a `scheduled:<id>` scope key, or null.
 */
export function scheduledScopeSuffix(scope) {
  if (!isScheduledScopeKey(scope)) return null;
  return scope.trim().slice(SCHEDULED_SCOPE_PREFIX.length);
}

/**
 * True for any non-sidepanel scope (external MCP/SDK/IPC/CLI or scheduled).
 */
export function isExternalScopeKey(scope) {
  if (typeof scope !== "string") return false;
  const s = scope.trim();
  if (!s) return false;
  return !isSidepanelScopeKey(s);
}

/**
 * True for legacy Side Panel session keys (`sess_...`).
 */
export function isLegacySessionKey(scope) {
  if (typeof scope !== "string") return false;
  return scope.trim().startsWith(LEGACY_SESSION_PREFIX);
}

/**
 * True for explicit external-client prefixes (`mcp:`, `sdk:`, `ipc:`, `cli:`).
 */
export function isExplicitExternalPrefix(scope) {
  if (typeof scope !== "string") return false;
  const s = scope.trim();
  if (!s) return false;
  return EXTERNAL_SCOPE_PREFIXES.some((prefix) => s.startsWith(prefix));
}

/**
 * Derive principal kind (`"sidepanel" | "scheduled" | "mcp" | "sdk" | "external"`)
 * from wire source + canonical scope key.
 */
export function principalKindFromScope(scope, source = "") {
  const cleanSource = source === "sidepanel" || source === "mcp" || source === "sdk" ? source : null;
  const cleanScope = typeof scope === "string" && scope.trim() ? scope.trim() : null;
  const scopeKind = classifyScopeKey(cleanScope);
  if (scopeKind === "scheduled") return "scheduled";
  if (scopeKind === "sidepanel") return "sidepanel";
  if (cleanScope?.startsWith(MCP_SCOPE_PREFIX)) return "mcp";
  if (cleanScope?.startsWith(SDK_SCOPE_PREFIX)) return "sdk";
  if (cleanSource === "mcp") return "mcp";
  if (cleanSource === "sdk") return "sdk";
  if (cleanSource === "sidepanel" && !cleanScope) return "sidepanel";
  if (scopeKind === "external" && isExplicitExternalPrefix(cleanScope)) return "external";
  return "unknown";
}

/**
 * Classify a scope key into `"sidepanel" | "scheduled" | "external" | "unknown"`.
 */
export function classifyScopeKey(scope) {
  if (typeof scope !== "string") return "unknown";
  const s = scope.trim();
  if (!s) return "unknown";
  if (isSidepanelScopeKey(s)) return "sidepanel";
  if (isScheduledScopeKey(s)) return "scheduled";
  return "external";
}
