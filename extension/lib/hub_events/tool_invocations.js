/**
 * Hub -> Extension `tool_invoke` and `tool_cancel` execution coordinator.
 *
 * Holds per-tab serialization queues and in-flight AbortControllers on an instance
 * created by `createToolInvocationRunner(ctx)` (zero module-level mutable state).
 */

import { sidepanelScopeChatId } from "../scope.js";
import { countActiveTurns, getTurnRegistry } from "../sw_state.js";
import { getTabRegistry } from "../tab_registry.js";
import { handleToolInvoke } from "../tool_executor.js";

export function createToolInvocationRunner(ctx) {
  const tabActionQueues = new Map();
  const inFlightToolControllers = new Map();
  let inFlightToolInvokes = 0;

  function serializeForTab(tabKey, fn, abortSignal = null) {
    const prev = tabActionQueues.get(tabKey) || Promise.resolve();
    const run = prev
      .catch(() => {})
      .then(() => {
        if (abortSignal?.aborted) return undefined;
        return fn();
      });
    const settled = run.catch(() => {});
    tabActionQueues.set(tabKey, settled);
    settled.finally(() => {
      if (tabActionQueues.get(tabKey) === settled) {
        tabActionQueues.delete(tabKey);
      }
    });
    return run;
  }

  function abortInFlightTools(reason = "aborted", { requestId = null, tabId = null } = {}) {
    let aborted = 0;
    for (const [reqKey, entry] of [...inFlightToolControllers.entries()]) {
      if (requestId && reqKey !== requestId) continue;
      if (typeof tabId === "number" && entry.tabId !== tabId) continue;
      try {
        entry.controller.abort(reason);
        aborted += 1;
      } catch {}
    }
    return aborted;
  }

  function handleToolCancelMessage(msg) {
    const reqId = typeof msg.request_id === "string" && msg.request_id ? msg.request_id : null;
    if (reqId) {
      abortInFlightTools(msg.reason || "tool_cancel", { requestId: reqId });
    }
  }

  function resolveSyncScopeTabId(scope) {
    if (typeof scope !== "string" || !scope) return null;
    const chatId = sidepanelScopeChatId(scope);
    if (chatId) {
      const turn = getTurnRegistry(ctx.state).find({ chatId });
      if (typeof turn?.tabId === "number") return turn.tabId;
      const cached = ctx.state?.chatTurnTabIds?.get?.(chatId);
      if (typeof cached === "number") return cached;
    }
    const ws = getTabRegistry(ctx.state).getWorkspace(scope);
    if (ws?.tabIds instanceof Set && ws.tabIds.size > 0) {
      const ids = [...ws.tabIds].filter((id) => typeof id === "number");
      if (ids.length > 0) return ids[ids.length - 1];
    }
    return null;
  }

  async function handleToolInvokeMessage(msg) {
    const { state, hub, idle } = ctx;
    const invokeImpl = ctx.handleToolInvokeImpl || handleToolInvoke;

    inFlightToolInvokes += 1;
    idle?.cancelOverlayHide?.();
    idle?.cancelCdpDetach?.();
    const ac = new AbortController();
    const reqKey =
      typeof msg.request_id === "string" && msg.request_id
        ? msg.request_id
        : `tool_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
    const source = typeof msg.source === "string" ? msg.source : "";
    const callerScope =
      typeof msg.session_scope === "string" && msg.session_scope
        ? msg.session_scope
        : typeof msg.args?._session_scope === "string" && msg.args._session_scope
          ? msg.args._session_scope
          : "";
    let controllerEntry = null;
    let executed = false;
    try {
      // Compute queue key synchronously (zero await before enqueue) so tab-less invokes
      // preserve arrival order and never serialize on an unrelated user's active tab (M4-10).
      const effectiveTabId =
        typeof msg.pinned_tab_id === "number"
          ? msg.pinned_tab_id
          : typeof msg.args?.tab_id === "number"
            ? msg.args.tab_id
            : resolveSyncScopeTabId(callerScope);
      controllerEntry = { controller: ac, tabId: effectiveTabId, source };
      inFlightToolControllers.set(reqKey, controllerEntry);
      const tabKey =
        typeof effectiveTabId === "number"
          ? effectiveTabId
          : callerScope
            ? `scope:${callerScope}`
            : "default";
      await serializeForTab(
        tabKey,
        async () => {
          executed = true;
          await invokeImpl({ ...ctx, abortSignal: ac.signal }, msg, { abortSignal: ac.signal });
        },
        ac.signal
      );
      if (!executed && ac.signal.aborted && msg.request_id) {
        hub.send({
          type: "tool_result",
          request_id: msg.request_id,
          ok: false,
          error: "Tool call canceled before execution.",
        });
      }
    } catch (err) {
      if (msg.request_id) {
        hub.send({
          type: "tool_result",
          request_id: msg.request_id,
          ok: false,
          error: `Tool dispatch failed: ${err?.message || String(err)}`,
        });
      }
      console.warn?.("[Antigravity] tool_invoke dispatch failed:", err?.message || err);
    } finally {
      if (controllerEntry && inFlightToolControllers.get(reqKey) === controllerEntry) {
        inFlightToolControllers.delete(reqKey);
      }
      inFlightToolInvokes = Math.max(0, inFlightToolInvokes - 1);
      if (inFlightToolInvokes === 0 && countActiveTurns(state) === 0) {
        idle?.scheduleOverlayHide?.();
        idle?.scheduleCdpDetach?.();
      }
    }
  }

  return {
    serializeForTab,
    abortInFlightTools,
    handleToolInvokeMessage,
    handleToolCancelMessage,
    getInFlightCount: () => inFlightToolInvokes,
  };
}

export function handleToolInvokeRoute(ctx, msg) {
  return ctx.toolRunner.handleToolInvokeMessage(msg);
}

export function handleToolCancelRoute(ctx, msg) {
  ctx.toolRunner.handleToolCancelMessage(msg);
}
