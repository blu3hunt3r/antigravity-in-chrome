/**
 * Side Panel security control, policy, recording, site instructions, and diagnostics commands.
 *
 * Enforces:
 * - Signed `control` envelopes (`resume`, `policy_update`, `save_site_instructions`) are forwarded
 *   opaquely through `outbound.js` without rebuilding or reordering fields.
 */

import { utf8ByteLength } from "../protocol.js";
import { secureStore } from "../secure_store.js";
import { broadcastToSidepanels } from "../sw_state.js";
import {
  buildEmergencyStop,
  buildGetAudit,
  buildGetDiagnostics,
  buildGetSiteInstructions,
  buildPolicyUpdate,
  buildRecordingControl,
  buildResume,
  buildSaveSiteInstructions,
} from "./outbound.js";
import { abortAllWorkflowReplays, withTimeout } from "./port_session.js";

const MAX_SITE_INSTRUCTIONS_BYTES = 60_000;
const EMERGENCY_STOP_CLEANUP_TIMEOUT_MS = 4_000;

export function handleGetSiteInstructions(ctx, pctx) {
  const { state, hub } = ctx;
  const { port } = pctx;
  const sent = hub.send(buildGetSiteInstructions());
  if (!sent) {
    const cached = Array.isArray(state.siteInstructions) ? state.siteInstructions : [];
    port.postMessage({
      type: "site_instructions_updated",
      instructions: cached,
      site_instructions: cached,
    });
    port.postMessage({
      type: "ui_notice",
      notice: "Not connected to Local Hub — showing cached site instructions.",
    });
  }
}

export function handleSaveSiteInstructions(ctx, pctx, msg) {
  const { state, hub } = ctx;
  const { safePost } = pctx;
  const rawRules = Array.isArray(msg.instructions)
    ? msg.instructions
    : Array.isArray(msg.site_instructions)
      ? msg.site_instructions
      : Array.isArray(msg.rules)
        ? msg.rules
        : [];
  const cleanRules = rawRules
    .filter((r) => r && typeof r === "object" && String(r.pattern || "").trim())
    .slice(0, 100)
    .map((r) => ({
      id: String(r.id || `si_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`).slice(0, 64),
      pattern: String(r.pattern || "").trim().slice(0, 160),
      instructions: String(r.instructions ?? r.text ?? "").trim().slice(0, 2000),
      enabled: r.enabled !== false,
    }))
    .filter((r) => r.pattern && r.instructions);
  const cleanBytes = utf8ByteLength(
    JSON.stringify({ type: "save_site_instructions", instructions: cleanRules })
  );
  const signedBodyBytes = typeof msg.control?.body === "string" ? utf8ByteLength(msg.control.body) : 0;
  const totalBytes = Math.max(cleanBytes, signedBodyBytes);
  if (totalBytes > MAX_SITE_INSTRUCTIONS_BYTES) {
    const cached = Array.isArray(state.siteInstructions) ? state.siteInstructions : [];
    safePost({
      type: "site_instructions_updated",
      instructions: cached,
      site_instructions: cached,
    });
    safePost({
      type: "ui_error",
      code: "site_instructions_too_large",
      error: `Site instructions exceed the 60 KB limit (${totalBytes.toLocaleString()} bytes). Shorten or remove some rules and try again.`,
    });
    return;
  }
  const sent = hub.send(
    buildSaveSiteInstructions({
      instructions: cleanRules,
      control: msg.control,
    })
  );
  if (!sent) {
    const cached = Array.isArray(state.siteInstructions) ? state.siteInstructions : [];
    safePost({
      type: "site_instructions_updated",
      instructions: cached,
      site_instructions: cached,
    });
    safePost({
      type: "ui_notice",
      notice: "Not connected to Local Hub — site instructions were not saved.",
    });
  }
}

export function handleRecordingControl(ctx, pctx, msg) {
  const { hub } = ctx;
  const { port } = pctx;
  const allowedActions = new Set(["start", "stop", "export", "clear", "status", "list"]);
  const action = String(msg.action || "").trim().toLowerCase();
  if (!allowedActions.has(action)) return;
  const rawDelay = msg.frame_delay_ms != null && msg.frame_delay_ms !== "" ? Number(msg.frame_delay_ms) : null;
  const rawQuality = msg.quality != null && msg.quality !== "" ? Number(msg.quality) : null;
  const sent = hub.send(
    buildRecordingControl({
      action,
      format: msg.format ? String(msg.format).trim().toLowerCase() : null,
      filenamePrefix: msg.filename_prefix ? String(msg.filename_prefix).trim().slice(0, 40) : null,
      clear: typeof msg.clear === "boolean" ? msg.clear : undefined,
      annotate: typeof msg.annotate === "boolean" ? msg.annotate : undefined,
      frameDelayMs: Number.isFinite(rawDelay) ? rawDelay : null,
      quality: Number.isFinite(rawQuality) ? rawQuality : null,
    })
  );
  if (!sent) {
    port.postMessage({
      type: "ui_notice",
      notice: "Not connected to Local Hub — session recording requires an active Hub connection.",
    });
  }
}

export function handleResume(ctx, _pctx, msg) {
  ctx.hub.send(buildResume({ reason: msg.reason || "", control: msg.control }));
}

export async function handlePolicyUpdate(ctx, pctx, msg) {
  const { state, policy, hub } = ctx;
  const { port } = pctx;
  const sent = hub.send(buildPolicyUpdate(msg));
  if (!sent) {
    const currentPolicy = state.latestPolicyState || {
      mode: policy.mode,
      allow_evaluate_js: policy.allowEvaluateJs,
      denied_domains: policy.deniedDomains,
      sensitive_domains: policy.sensitiveDomains,
      allowed_domains: policy.allowedDomains,
      session_allowed_hosts: [],
      session_allowed_tool_hosts: [],
      local_network_allowlist: [...(policy.localNetworkAllowlist || [])],
    };
    const errMsg = "Not connected to Local Hub — permission change was not saved.";
    port.postMessage({ type: "policy_update_failed", error: errMsg, policy: currentPolicy });
    port.postMessage({ type: "ui_error", error: errMsg });
    return;
  }
  // W5_MODES: a mode the user picks here is saved once the Hub confirms it (lib/mode_memory.js)
  ctx.modeMemory?.noteUserChange(msg);
  if (typeof msg.allow_evaluate_js === "boolean") {
    state.prevLocalAllowEvaluateJs = state.localAllowEvaluateJs;
    state.localAllowEvaluateJs = msg.allow_evaluate_js;
    policy.allowEvaluateJs = state.localAllowEvaluateJs;
    await secureStore.set({ localAllowEvaluateJs: state.localAllowEvaluateJs }).catch(() => {});
  }
}

export async function handleEmergencyStop(ctx, pctx) {
  const { state, hub } = ctx;
  abortAllWorkflowReplays(state, "emergency_stop");
  pctx.abortActiveWorkflowReplay("emergency_stop");
  // Notify Hub first so the stop latch engages immediately even if local tab cleanup stalls
  hub.send(buildEmergencyStop());
  await withTimeout(
    pctx.performEmergencyStopCleanup(),
    EMERGENCY_STOP_CLEANUP_TIMEOUT_MS,
    "emergency_stop_cleanup"
  ).catch(() => {});
  broadcastToSidepanels(state, { type: "emergency_stop_ack" });
}

export function handleGetAudit(ctx, pctx) {
  if (!ctx.hub.send(buildGetAudit())) {
    pctx.port.postMessage({
      type: "diagnostics_offline",
      error: "Local Hub is disconnected. Start the Local Hub to view live diagnostics and audit logs.",
    });
  }
}

export function handleGetDiagnostics(ctx, pctx) {
  if (!ctx.hub.send(buildGetDiagnostics())) {
    pctx.port.postMessage({
      type: "diagnostics_offline",
      error: "Local Hub is disconnected. Start the Local Hub to view live diagnostics and audit logs.",
    });
  }
}

export const CONTROL_COMMAND_HANDLERS = {
  get_site_instructions: handleGetSiteInstructions,
  save_site_instructions: handleSaveSiteInstructions,
  recording_control: handleRecordingControl,
  resume: handleResume,
  policy_update: handlePolicyUpdate,
  emergency_stop: handleEmergencyStop,
  get_audit: handleGetAudit,
  get_diagnostics: handleGetDiagnostics,
};
