/**
 * Side Panel connection, settings, preferences, shortcuts, and semantic memory commands.
 */

import { fetchNativePairingInfo } from "../protocol.js";
import { secureStore } from "../secure_store.js";
import {
  broadcastToOtherSidepanels,
  broadcastToSidepanels,
  persistSessionState,
} from "../sw_state.js";
import { ungroupAgentTabs } from "../tab_manager.js";
import { clearAllOverlays } from "../tool_executor.js";
import {
  buildAddMemory,
  buildClearMemories,
  buildDeleteMemory,
  buildGetMemories,
  buildSetMemoryEnabled,
} from "./outbound.js";

function formatNativePairError(rawErr) {
  const msg = String(rawErr || "").trim();
  if (!msg) {
    return "Native Messaging Host not installed. Run scripts/install_native_host.py or paste the token manually.";
  }
  if (/not found/i.test(msg)) {
    return `Native Messaging Host not installed (${msg}). Run scripts/install_native_host.py or paste the token manually.`;
  }
  if (/forbidden|access/i.test(msg)) {
    return `Native Messaging Host denied this extension ID (${msg}). Re-run scripts/install_native_host.py for this extension ID.`;
  }
  if (/exited|broken|eperm|operation not permitted|permission/i.test(msg)) {
    return `Native Messaging Host error (${msg}). Check script permissions and macOS Privacy & Security settings, or paste the token manually.`;
  }
  return `Native Auto-Pair failed: ${msg}`;
}

export async function handleSaveConnection(ctx, _pctx, msg, signal) {
  const { hub } = ctx;
  // Preserve existing saved token when user clicks Save & Connect with an empty token input!
  const prev = await secureStore.get(["hubToken"]).catch(() => ({}));
  if (signal?.aborted) return;
  const nextUrl = msg.hubUrl || "ws://127.0.0.1:18765/ws/extension";
  const incomingToken = (msg.hubToken || "").trim();
  const nextToken = incomingToken || String(prev.hubToken || "").trim();
  await chrome.storage.local.set({ hubUrl: nextUrl });
  await secureStore.set({ hubToken: nextToken });
  if (signal?.aborted) return;
  hub.disconnect();
  hub.configure(nextUrl, nextToken);
  hub.connect();
}

export async function handleSaveShortcuts(ctx, pctx, msg) {
  const nextShortcuts = Array.isArray(msg.shortcuts) ? msg.shortcuts : [];
  await secureStore.set({ shortcuts: nextShortcuts });
  broadcastToOtherSidepanels(ctx.state, pctx.port, { type: "shortcuts_updated", shortcuts: nextShortcuts });
}

export async function handleNativeAutopair(ctx, pctx, _msg, signal) {
  const { hub } = ctx;
  const { safePost } = pctx;
  const pair = await fetchNativePairingInfo({ detailed: true });
  if (signal?.aborted) return;
  if (!pair || !pair.ok) {
    safePost({
      type: "native_pair_result",
      ok: false,
      error: formatNativePairError(pair?.error),
    });
    return;
  }
  await chrome.storage.local.set({ hubUrl: pair.hubUrl });
  await secureStore.set({ hubToken: pair.token });
  if (signal?.aborted) return;
  hub.disconnect();
  hub.configure(pair.hubUrl, pair.token);
  hub.connect({ prefetchedNativeInfo: pair });
  safePost({ type: "native_pair_result", ok: true, hubUrl: pair.hubUrl });
}

export async function handleSetOverlayEnabled(ctx, pctx, msg) {
  const { state, cdp } = ctx;
  state.showAgentOverlay = Boolean(msg.enabled);
  await chrome.storage.local.set({ showAgentOverlay: state.showAgentOverlay });
  if (!state.showAgentOverlay) {
    await clearAllOverlays(state, cdp);
  }
  broadcastToOtherSidepanels(state, pctx.port, {
    type: "settings_updated",
    showAgentOverlay: state.showAgentOverlay,
  });
}

export async function handleSetAutoGroup(ctx, pctx, msg) {
  const { state, policy } = ctx;
  state.autoGroupTabs = Boolean(msg.enabled);
  await chrome.storage.local.set({ autoGroupTabs: state.autoGroupTabs });
  if (!state.autoGroupTabs) {
    await ungroupAgentTabs(state, policy, { sessionKey: pctx.getSessionKey() });
  }
  broadcastToOtherSidepanels(state, pctx.port, {
    type: "settings_updated",
    autoGroupTabs: state.autoGroupTabs,
  });
}

export async function handleSetAutoCloseTabs(ctx, pctx, msg) {
  const { state } = ctx;
  state.autoCloseAgentTabs = Boolean(msg.enabled);
  await chrome.storage.local.set({ autoCloseAgentTabs: state.autoCloseAgentTabs });
  broadcastToOtherSidepanels(state, pctx.port, {
    type: "settings_updated",
    autoCloseAgentTabs: state.autoCloseAgentTabs,
  });
}

export async function handleSetHumanMotion(ctx, pctx, msg) {
  const { state } = ctx;
  state.humanMotionEnabled = Boolean(msg.enabled);
  await chrome.storage.local.set({ humanMotionEnabled: state.humanMotionEnabled });
  persistSessionState(state);
  broadcastToOtherSidepanels(state, pctx.port, {
    type: "settings_updated",
    humanMotionEnabled: state.humanMotionEnabled,
  });
}

export function handleGetMemories(ctx, pctx, msg) {
  const { state, hub } = ctx;
  const { port } = pctx;
  const scope = typeof msg.scope === "string" && msg.scope.trim() ? msg.scope.trim().slice(0, 160) : null;
  const rawLimit = msg.limit != null && msg.limit !== "" ? Number(msg.limit) : null;
  const limit = Number.isFinite(rawLimit) && rawLimit > 0 ? Math.min(200, Math.floor(rawLimit)) : null;
  const sent = hub.send(buildGetMemories({ scope, limit }));
  if (!sent) {
    port.postMessage({
      type: "memories_updated",
      enabled: state.semanticMemoryEnabled !== false,
      memories: Array.isArray(state.semanticMemories) ? state.semanticMemories : [],
    });
    port.postMessage({
      type: "ui_notice",
      notice: "Not connected to Local Hub — showing cached browsing memories.",
    });
  }
}

export function handleAddMemory(ctx, pctx, msg) {
  const { hub } = ctx;
  const { port } = pctx;
  const scope = String(msg.scope || "global").trim().slice(0, 160) || "global";
  const summary = String(msg.summary || "").trim().slice(0, 320);
  const category = String(msg.category || "preference").trim().toLowerCase().slice(0, 32) || "preference";
  if (!summary) {
    port.postMessage({ type: "memory_feedback", ok: false, error: "Enter a browsing memory to save." });
    return;
  }
  const sent = hub.send(buildAddMemory({ scope, summary, category }));
  if (!sent) {
    const notice = "Not connected to Local Hub — browsing memory was not saved.";
    port.postMessage({ type: "memory_feedback", ok: false, error: notice });
    port.postMessage({ type: "ui_notice", notice });
  }
}

export function handleDeleteMemory(ctx, pctx, msg) {
  const { hub } = ctx;
  const { port } = pctx;
  const id = String(msg.id || msg.memory_id || "").trim().slice(0, 64);
  if (!id) return;
  const sent = hub.send(buildDeleteMemory({ id }));
  if (!sent) {
    port.postMessage({
      type: "ui_notice",
      notice: "Not connected to Local Hub — browsing memory could not be deleted.",
    });
  }
}

export function handleClearMemories(ctx, pctx, msg) {
  const { hub } = ctx;
  const { port } = pctx;
  const scope = typeof msg.scope === "string" && msg.scope.trim() ? msg.scope.trim().slice(0, 160) : null;
  const sent = hub.send(buildClearMemories({ scope }));
  if (!sent) {
    port.postMessage({
      type: "ui_notice",
      notice: "Not connected to Local Hub — browsing memories could not be cleared.",
    });
  }
}

export function handleSetMemoryEnabled(ctx, pctx, msg) {
  const { state, hub } = ctx;
  const { port } = pctx;
  const enabled = Boolean(msg.enabled);
  const sent = hub.send(buildSetMemoryEnabled({ enabled }));
  if (!sent) {
    port.postMessage({
      type: "memories_updated",
      enabled: state.semanticMemoryEnabled !== false,
      memories: Array.isArray(state.semanticMemories) ? state.semanticMemories : [],
    });
    port.postMessage({
      type: "ui_notice",
      notice: "Not connected to Local Hub — browsing memory setting was not changed.",
    });
    return;
  }
  state.semanticMemoryEnabled = enabled;
  persistSessionState(state);
  broadcastToOtherSidepanels(state, port, {
    type: "memories_updated",
    enabled: state.semanticMemoryEnabled,
    memories: Array.isArray(state.semanticMemories) ? state.semanticMemories : [],
  });
}

export async function handleSetModel(ctx, pctx, msg) {
  const { state } = ctx;
  // The user picked a model: remember it across panel reopen and worker restart (C5)
  const model = typeof msg.model === "string" ? msg.model.trim() : "";
  if (!model || model.length > 128 || !/^[A-Za-z0-9][A-Za-z0-9._:@-]*$/.test(model) || model.includes("..")) return;
  state.selectedModel = model;
  await chrome.storage.local.set({ selectedModel: model });
  broadcastToOtherSidepanels(state, pctx.port, { type: "settings_updated", selectedModel: model });
}

export async function handleSetUiTheme(ctx, _pctx, msg) {
  const { state } = ctx;
  const nextTheme = ["dark", "light", "system"].includes(msg.theme) ? msg.theme : "dark";
  state.uiTheme = nextTheme;
  await chrome.storage.local.set({ uiTheme: state.uiTheme });
  broadcastToSidepanels(state, { type: "ui_theme_updated", uiTheme: state.uiTheme });
}

export const SETTINGS_COMMAND_HANDLERS = {
  save_connection: handleSaveConnection,
  save_shortcuts: handleSaveShortcuts,
  native_autopair: handleNativeAutopair,
  set_overlay_enabled: handleSetOverlayEnabled,
  set_auto_group: handleSetAutoGroup,
  set_auto_close_tabs: handleSetAutoCloseTabs,
  set_human_motion: handleSetHumanMotion,
  get_memories: handleGetMemories,
  add_memory: handleAddMemory,
  delete_memory: handleDeleteMemory,
  clear_memories: handleClearMemories,
  set_memory_enabled: handleSetMemoryEnabled,
  set_model: handleSetModel,
  set_ui_theme: handleSetUiTheme,
};
