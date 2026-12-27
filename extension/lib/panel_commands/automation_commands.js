/**
 * Side Panel workflow recording/replay, page watchers CRUD, and scheduled tasks CRUD commands.
 *
 * Enforces:
 * - Workflow LLM self-heal handoff registers pending send & optimistic turn synchronously
 *   BEFORE `hub.send` via `send_tracker.js` + `buildChatSend` (closing M4-4, M4-6).
 * - Zero reads of legacy `state.activeTurn*` or `state.activeScheduledTaskName`.
 */

import { cancelLocalTurn } from "../hub_events/turn_lifecycle.js";
import {
  parseTimeOfDay,
  persistScheduledTasks,
  runScheduledTask,
  startWorkflowRecording,
  stopWorkflowRecording,
  waitForHubAuth,
} from "../schedules_workflows.js";
import { secureStore } from "../secure_store.js";
import { beginPendingSend, createClientSendId, hasPendingSend, resolvePendingSend } from "../send_tracker.js";
import {
  SCHEDULE_CADENCE_MINUTES,
  VALID_SCHEDULE_CADENCES,
  broadcastToSessionSidepanels,
  broadcastToSidepanels,
  findActiveTurnForSession,
  getSessionChatSnapshot,
  getTurnRegistry,
  persistSessionState,
  preferredModel,
  upsertActiveTurn,
} from "../sw_state.js";
import { getGroupedTabsContext, resolveTargetTab } from "../tab_manager.js";
import { buildChatSend } from "./outbound.js";
import { triggerLocalGuardTurnStart } from "./send_lifecycle.js";

async function syncWatchersAcrossOpenTabs(watcherManager, policy) {
  if (!watcherManager?.syncWatchersForTab || typeof chrome === "undefined" || !chrome.tabs?.query) {
    return;
  }
  try {
    const tabs = await chrome.tabs.query({}).catch(() => []);
    for (const tab of Array.isArray(tabs) ? tabs : []) {
      if (!tab || !Number.isInteger(tab.id)) continue;
      const url = tab.pendingUrl || tab.url || "";
      if (!/^https?:\/\//i.test(url)) continue;
      if (policy && typeof policy.validateUrl === "function" && !policy.validateUrl(url)?.allowed) {
        continue;
      }
      await watcherManager.syncWatchersForTab(tab.id, url).catch(() => {});
    }
  } catch {}
}

export async function handleRunWorkflowShortcut(ctx, pctx, msg, signal) {
  const { state, policy, hub } = ctx;
  const { port, safePost } = pctx;
  const turns = getTurnRegistry(state);

  const rawName = String(msg.shortcutName || msg.name || "")
    .trim()
    .replace(/^\/+/, "");
  const stored = await secureStore.get(["shortcuts"]).catch(() => ({}));
  if (signal?.aborted) return;
  const savedList = Array.isArray(stored.shortcuts) ? stored.shortcuts : [];
  const shortcut =
    savedList.find((s) => s && String(s.name || "").toLowerCase() === rawName.toLowerCase()) ||
    (msg.shortcut && typeof msg.shortcut === "object" ? msg.shortcut : null);
  if (!shortcut) {
    const errMsg = rawName ? `Playbook "/${rawName}" was not found.` : "Playbook shortcut name is required.";
    safePost({
      type: "workflow_replay_complete",
      workflow: rawName || "workflow",
      status: "not_found",
      message: errMsg,
    });
    safePost({ type: "ui_error", error: errMsg });
    return;
  }

  const portTabId = pctx.getTabId();
  const portWinId = pctx.getWindowId();
  const tab =
    portTabId != null && chrome.tabs?.get
      ? await chrome.tabs.get(portTabId).catch(() => null)
      : await resolveTargetTab(null, { windowId: portWinId }).catch(() => null);
  if (signal?.aborted) return;
  const effectiveTabId = portTabId ?? tab?.id ?? null;
  const portSessionKey = await pctx.resolveSessionKey();
  if (signal?.aborted) return;
  const snap = getSessionChatSnapshot(state, portSessionKey);
  const chatId = typeof msg.chat_id === "string" && msg.chat_id ? msg.chat_id : snap.chatId || null;
  const variables =
    msg.variables && typeof msg.variables === "object" && !Array.isArray(msg.variables) ? msg.variables : {};
  const model = typeof msg.model === "string" && msg.model.trim() ? msg.model.trim() : preferredModel(state);

  pctx.abortActiveWorkflowReplay("superseded");
  const replayAc = new AbortController();
  pctx.setActiveWorkflowReplayController(replayAc);
  const onHandlerAbort = () => {
    try {
      replayAc.abort("timeout");
    } catch {}
  };
  signal?.addEventListener?.("abort", onHandlerAbort, { once: true });

  let res;
  try {
    res = await pctx.runWorkflowFn(ctx, {
      shortcut,
      tabId: effectiveTabId,
      variables,
      port,
      sessionKey: portSessionKey,
      chatId,
      model,
      signal: replayAc.signal,
      deferHubDispatch: true,
      isStopped: () => Boolean(state.hubStopped || replayAc.signal.aborted),
    });
  } finally {
    signal?.removeEventListener?.("abort", onHandlerAbort);
    pctx.clearActiveWorkflowReplayController(replayAc);
  }
  if (signal?.aborted) return;
  const wfName = String(res?.workflow || shortcut.name || rawName || "workflow").replace(/^\/+/, "");

  if (res?.status === "completed") {
    const stepsN = Math.max(0, Number(res.completedSteps ?? shortcut.steps?.length ?? 0));
    const durMs = Math.max(0, Math.round(Number(res.durationMs || 0)));
    const completionText = `⚡ Replayed /${wfName} deterministically (${stepsN} step${stepsN === 1 ? "" : "s"} in ${durMs}ms · 0 LLM tokens).`;
    safePost({
      type: "workflow_replay_complete",
      workflow: wfName,
      status: "completed",
      completedSteps: stepsN,
      durationMs: durMs,
      llmTokensUsed: 0,
      message: completionText,
    });
  } else if (res?.status === "needs_manual_input") {
    const stepLabel = res.step?.label || "password";
    const manualMsg =
      res.notice || `Paused /${wfName}: please enter the ${stepLabel} manually on the page, then continue.`;
    safePost({
      type: "workflow_replay_complete",
      workflow: wfName,
      status: "needs_manual_input",
      completedSteps: Number(res.completedSteps || 0),
      failedStepIndex: res.failedStepIndex ?? null,
      step: res.step || null,
      message: manualMsg,
    });
  } else if (res?.status === "needs_llm_heal" || res?.status === "dispatched_llm") {
    let dispatched = Boolean(res.llmDispatched);
    let registeredLocally = false;
    let rejectedSynchronously = false;
    let effectiveNotice = res.notice || "";

    if (res.status === "needs_llm_heal" && res.llmDispatched === undefined && res.healPrompt) {
      if (state.hubStopped) {
        effectiveNotice = `Workflow "/${wfName}" paused while Antigravity is stopped. Click Resume to continue.`;
        if (portSessionKey || chatId) {
          broadcastToSessionSidepanels(
            state,
            portSessionKey || null,
            { type: "ui_notice", notice: effectiveNotice },
            { targetChatId: chatId || null }
          );
        } else {
          broadcastToSidepanels(state, { type: "ui_notice", notice: effectiveNotice });
        }
      } else if (!hub || typeof hub.send !== "function") {
        effectiveNotice = "Local Hub is unavailable for LLM self-healing.";
      } else {
        if (hub.authenticated === false && hub.token) {
          await waitForHubAuth(hub, 4000).catch(() => false);
        }
        if (signal?.aborted || replayAc.signal.aborted) return;
        const latestTab =
          effectiveTabId != null && chrome.tabs?.get
            ? await chrome.tabs.get(effectiveTabId).catch(() => tab)
            : tab;
        if (signal?.aborted || replayAc.signal.aborted) return;
        const groupedTabs = await getGroupedTabsContext(state, policy, portWinId ?? latestTab?.windowId ?? null, {
          sessionKey: portSessionKey,
          tabId: effectiveTabId,
        });
        if (signal?.aborted || replayAc.signal.aborted) return;

        const latestSnap = getSessionChatSnapshot(state, portSessionKey);
        const targetChatId =
          typeof msg.chat_id === "string" && msg.chat_id ? msg.chat_id : latestSnap.chatId || chatId || null;
        const clientSendId = createClientSendId();
        const primaryBefore = turns.getPrimary();
        const existingTurn = findActiveTurnForSession(state, {
          sessionKey: portSessionKey,
          chatId: targetChatId,
        });
        const createdTurn = !existingTurn;
        const optimisticSessionKey = createdTurn ? portSessionKey || clientSendId : null;

        // F-N7 / C-P1-3: Register SendTracker + optimistic TurnRegistry synchronously BEFORE hub.send.
        const pendingRecord = beginPendingSend(state, {
          clientSendId,
          port,
          sessionKey: portSessionKey,
          prompt: `/${wfName}`,
          chatId: targetChatId,
          rollbackChatId: latestSnap.chatId || null,
          conversationId: latestSnap.conversationId || null,
          transcript: [...latestSnap.transcript],
          turnTabId: primaryBefore?.tabId ?? null,
          tabId: latestTab?.id ?? effectiveTabId ?? null,
          turnCreatedTabs: [...state.turnCreatedTabs],
          createdOptimisticTurn: createdTurn,
          optimisticTurnSessionKey: optimisticSessionKey,
          onTimeout: (rec) => {
            if (rec?.createdOptimisticTurn) {
              cancelLocalTurn(ctx, {
                chatId: rec.chatId || null,
                sessionKey: rec.optimisticTurnSessionKey || rec.sessionKey || null,
              });
              persistSessionState(state);
            }
            safePost({
              type: "chat_send_rejected",
              reason: "timeout",
              error: `Timed out waiting for Local Hub to start workflow "/${wfName}".`,
              restorePrompt: "",
            });
          },
        });
        if (createdTurn) {
          upsertActiveTurn(state, {
            chatId: targetChatId || null,
            sessionKey: optimisticSessionKey,
            tabId: latestTab?.id ?? effectiveTabId ?? null,
          });
        }

        dispatched = Boolean(
          hub.send(
            buildChatSend({
              prompt: res.healPrompt,
              displayPrompt: res.healDisplayPrompt || `[Workflow /${wfName} · self-healing]`,
              model: model || null,
              activeTabId: latestTab?.id ?? effectiveTabId ?? null,
              activeTabUrl: latestTab?.url ?? null,
              activeTabTitle: latestTab?.title ?? null,
              groupedTabs,
              newConversation: !targetChatId,
              chatId: targetChatId || null,
              resumeConversationId: null,
              clientSendId,
              workflowHeal: res.healMeta || null,
            })
          )
        );

        if (!dispatched) {
          resolvePendingSend(state, { key: clientSendId, pending: pendingRecord });
          if (createdTurn) {
            cancelLocalTurn(ctx, { chatId: targetChatId || null, sessionKey: optimisticSessionKey });
          }
        } else {
          registeredLocally = true;
          // If hub.send synchronously delivered a rejection (e.g. rejected_busy), SendTracker already
          // cleared the pending record AND rolled back our optimistic turn; do not emit handoff success.
          const stillPending = hasPendingSend(state, clientSendId);
          const turnAfter = findActiveTurnForSession(state, {
            sessionKey: portSessionKey,
            chatId: targetChatId,
          });
          if (!stillPending && createdTurn && !turnAfter) {
            rejectedSynchronously = true;
          } else {
            triggerLocalGuardTurnStart(ctx);
            persistSessionState(state);
          }
        }

        if (res.totalSteps > 0 || res.healMeta) {
          const replayResultMsg = {
            type: "workflow_replay_result",
            workflow: wfName,
            chat_id: targetChatId || null,
            tab_id: latestTab?.id ?? effectiveTabId ?? null,
            status: "needs_llm_heal",
            completedSteps: Number(res.completedSteps || 0),
            totalSteps: Number(res.totalSteps || 0),
            failedStepIndex: res.failedStepIndex ?? null,
            reason: res.reason || "",
            llmDispatched: dispatched && !rejectedSynchronously,
            notice: effectiveNotice,
          };
          if (portSessionKey || targetChatId) {
            broadcastToSessionSidepanels(state, portSessionKey || null, replayResultMsg, {
              targetChatId: targetChatId || null,
            });
            if (effectiveNotice) {
              broadcastToSessionSidepanels(
                state,
                portSessionKey || null,
                { type: "ui_notice", notice: effectiveNotice },
                { targetChatId: targetChatId || null }
              );
            }
          } else {
            broadcastToSidepanels(state, replayResultMsg);
            if (effectiveNotice) {
              broadcastToSidepanels(state, { type: "ui_notice", notice: effectiveNotice });
            }
          }
        }
      }
    }
    if (dispatched && !rejectedSynchronously) {
      if (!registeredLocally && !findActiveTurnForSession(state, { sessionKey: portSessionKey, chatId })) {
        const clientSendId = createClientSendId();
        const primaryBefore = turns.getPrimary();
        beginPendingSend(state, {
          clientSendId,
          port,
          sessionKey: portSessionKey,
          prompt: `/${wfName}`,
          chatId,
          rollbackChatId: snap.chatId || null,
          conversationId: snap.conversationId || null,
          transcript: [...snap.transcript],
          turnTabId: primaryBefore?.tabId ?? null,
          tabId: effectiveTabId,
          turnCreatedTabs: [...state.turnCreatedTabs],
          createdOptimisticTurn: true,
          optimisticTurnSessionKey: portSessionKey || clientSendId,
        });
        upsertActiveTurn(state, {
          chatId: chatId || null,
          sessionKey: portSessionKey || clientSendId,
          tabId: effectiveTabId,
        });
        triggerLocalGuardTurnStart(ctx);
        persistSessionState(state);
      }
      safePost({
        type: "workflow_replay_handoff",
        workflow: wfName,
        status: res.status,
        completedSteps: Number(res.completedSteps || 0),
        failedStepIndex: res.failedStepIndex ?? null,
        notice: effectiveNotice || `Handing remaining steps of /${wfName} to agent to self-heal.`,
      });
    } else if (!rejectedSynchronously) {
      safePost({
        type: "workflow_replay_complete",
        workflow: wfName,
        status: "heal_unavailable",
        message:
          effectiveNotice || `Playbook /${wfName} needed LLM self-healing, but the Local Hub is unavailable.`,
      });
    }
  } else {
    safePost({
      type: "workflow_replay_complete",
      workflow: wfName,
      status: res?.status || "error",
      message: res?.notice || res?.reason || `Playbook /${wfName} could not complete.`,
    });
  }
}

export async function handleStartWorkflowRecord(ctx, pctx, msg) {
  await startWorkflowRecording(ctx, msg.name, {
    windowId: pctx.getWindowId(),
    tabId: pctx.getTabId(),
  });
}

export async function handleStopWorkflowRecord(ctx, _pctx, msg) {
  await stopWorkflowRecording(ctx, { save: msg.save !== false, name: msg.name });
}

export function handleGetWorkflowsState(ctx, pctx) {
  const { state } = ctx;
  const { port } = pctx;
  port.postMessage({
    type: "workflow_record_state",
    active: state.workflowRecordingActive,
    name: state.workflowRecordingName,
    steps: state.recordedWorkflowSteps,
    capped: state.workflowStepLimitReached,
  });
  port.postMessage({ type: "schedules_updated", scheduledTasks: state.scheduledTasks });
  const wm = ctx.watcherManager;
  port.postMessage({
    type: "watchers_updated",
    watchers: wm ? wm.listWatchers() : Array.isArray(state.pageWatchers) ? state.pageWatchers : [],
  });
}

export function handleGetWatchers(ctx, pctx) {
  const wm = pctx.getWatcherManager();
  pctx.port.postMessage({
    type: "watchers_updated",
    watchers: wm ? wm.listWatchers() : Array.isArray(ctx.state.pageWatchers) ? ctx.state.pageWatchers : [],
  });
}

export async function handleSaveWatcher(ctx, pctx, msg) {
  const { state, policy } = ctx;
  const { port } = pctx;
  const wm = pctx.getWatcherManager();
  const rawRule =
    msg.rule && typeof msg.rule === "object"
      ? msg.rule
      : msg.watcher && typeof msg.watcher === "object"
        ? msg.watcher
        : msg;
  const normalizedRule = rawRule && typeof rawRule === "object" ? { ...rawRule } : rawRule;
  if (normalizedRule && typeof normalizedRule === "object") {
    const netUrlContains =
      normalizedRule.networkUrlContains ??
      normalizedRule.network_url_contains ??
      msg.networkUrlContains ??
      msg.network_url_contains;
    if (netUrlContains !== undefined && netUrlContains !== null && String(netUrlContains).trim()) {
      normalizedRule.networkUrlContains = String(netUrlContains).trim();
    }
    const netStatus =
      normalizedRule.networkStatus ??
      normalizedRule.network_status ??
      msg.networkStatus ??
      msg.network_status;
    if (netStatus !== undefined && netStatus !== null && String(netStatus).trim() !== "") {
      normalizedRule.networkStatus = Number(netStatus);
    }
    const netMethod =
      normalizedRule.networkMethod ??
      normalizedRule.network_method ??
      msg.networkMethod ??
      msg.network_method;
    if (netMethod !== undefined && netMethod !== null && String(netMethod).trim()) {
      normalizedRule.networkMethod = String(netMethod).trim().toUpperCase();
    }
  }
  const saveFn = wm?.saveWatcher || wm?.upsertWatcher;
  const res =
    typeof saveFn === "function"
      ? await saveFn(normalizedRule)
      : { ok: false, error: "Page watchers unavailable." };
  if (!res?.ok) {
    const errMsg = res?.error || "Invalid page watcher rule.";
    port.postMessage({ type: "watcher_feedback", ok: false, error: errMsg });
    port.postMessage({ type: "ui_notice", notice: errMsg });
  } else {
    if (Array.isArray(res.watchers)) {
      state.pageWatchers = res.watchers;
    }
    await syncWatchersAcrossOpenTabs(wm, policy);
    port.postMessage({
      type: "watcher_feedback",
      ok: true,
      message: `Saved watcher "${res.rule?.name || "rule"}".`,
      rule: res.rule || null,
    });
  }
}

export async function handleToggleWatcher(ctx, pctx, msg) {
  const { state, policy } = ctx;
  const { port } = pctx;
  const wm = pctx.getWatcherManager();
  const res =
    typeof wm?.toggleWatcher === "function"
      ? await wm.toggleWatcher(msg.id, Boolean(msg.enabled))
      : { ok: false, error: "Page watchers unavailable." };
  if (!res?.ok) {
    const errMsg = res?.error || "Could not update page watcher.";
    port.postMessage({ type: "watcher_feedback", ok: false, error: errMsg });
    port.postMessage({ type: "ui_notice", notice: errMsg });
  } else {
    if (Array.isArray(res.watchers)) {
      state.pageWatchers = res.watchers;
    }
    await syncWatchersAcrossOpenTabs(wm, policy);
  }
}

export async function handleDeleteWatcher(ctx, pctx, msg) {
  const { state, policy } = ctx;
  const { port } = pctx;
  const wm = pctx.getWatcherManager();
  const delFn = wm?.deleteWatcher || wm?.removeWatcher;
  const res =
    typeof delFn === "function"
      ? await delFn(msg.id)
      : { ok: false, error: "Page watchers unavailable." };
  if (!res?.ok) {
    const errMsg = res?.error || "Could not delete page watcher.";
    port.postMessage({ type: "watcher_feedback", ok: false, error: errMsg });
    port.postMessage({ type: "ui_notice", notice: errMsg });
  } else {
    if (Array.isArray(res.watchers)) {
      state.pageWatchers = res.watchers;
    }
    await syncWatchersAcrossOpenTabs(wm, policy);
  }
}

export async function handleSaveSchedule(ctx, pctx, msg) {
  const { state, policy } = ctx;
  const { port } = pctx;
  const rawName = String(msg.name || "").trim();
  const rawPrompt = String(msg.prompt || "").trim();
  const name = rawName.slice(0, 64);
  const prompt = rawPrompt.slice(0, 1000);
  const cadence = VALID_SCHEDULE_CADENCES.has(msg.cadence) ? msg.cadence : "hourly";
  const rawStartUrl = typeof msg.startUrl === "string" ? msg.startUrl.trim().slice(0, 500) : "";
  if (rawStartUrl) {
    const validScheme = /^https?:\/\//i.test(rawStartUrl);
    const urlCheck = validScheme
      ? policy.validateUrl(rawStartUrl)
      : { allowed: false, reason: "Start URL must use http:// or https://" };
    if (!urlCheck.allowed) {
      const errMsg = `Schedule not saved: ${urlCheck.reason || "Start URL is blocked by security policy"}.`;
      port.postMessage({ type: "schedule_feedback", warning: errMsg });
      port.postMessage({ type: "ui_notice", notice: errMsg });
      return;
    }
  }
  const tod = parseTimeOfDay(msg.timeOfDay) ? String(msg.timeOfDay).trim() : null;
  const rawDow =
    msg.dayOfWeek !== undefined && msg.dayOfWeek !== null && msg.dayOfWeek !== "" ? Number(msg.dayOfWeek) : null;
  const dayOfWeek = Number.isInteger(rawDow) && rawDow >= 0 && rawDow <= 6 ? rawDow : null;
  const rawDom =
    msg.dayOfMonth !== undefined && msg.dayOfMonth !== null && msg.dayOfMonth !== "" ? Number(msg.dayOfMonth) : null;
  const dayOfMonth = Number.isFinite(rawDom) && rawDom >= 1 ? Math.min(28, Math.floor(rawDom)) : null;
  const rawRunAt =
    msg.runAt !== undefined && msg.runAt !== null && msg.runAt !== "" ? Number(msg.runAt) : null;
  const runAt = Number.isFinite(rawRunAt) && rawRunAt > 0 ? Math.floor(rawRunAt) : null;
  const isolatedTab = Boolean(msg.isolatedTab);
  if (name && prompt) {
    const warnings = [];
    if (rawPrompt.length > 1000) {
      warnings.push("Prompt exceeded 1,000 characters and was truncated.");
    }
    const editId = typeof msg.id === "string" && msg.id.trim() ? msg.id.trim() : null;
    const existingIdx = editId ? state.scheduledTasks.findIndex((t) => t.id === editId) : -1;
    const periodMinutes = SCHEDULE_CADENCE_MINUTES[cadence] ?? 60;
    const extraFields = {
      ...(tod ? { timeOfDay: tod } : {}),
      ...(cadence === "weekly" && dayOfWeek !== null ? { dayOfWeek } : {}),
      ...(cadence === "monthly" && dayOfMonth !== null ? { dayOfMonth } : {}),
      ...(cadence === "once" && runAt !== null ? { runAt } : {}),
      ...(isolatedTab ? { isolatedTab: true } : {}),
      ...(rawStartUrl ? { startUrl: rawStartUrl } : {}),
    };
    if (existingIdx >= 0) {
      const prev = state.scheduledTasks[existingIdx];
      state.scheduledTasks[existingIdx] = {
        id: prev.id,
        name,
        prompt,
        cadence,
        periodMinutes,
        enabled: prev.enabled !== false,
        lastRunAt: prev.lastRunAt ?? null,
        createdAt: prev.createdAt || Date.now(),
        ...extraFields,
      };
    } else {
      if (state.scheduledTasks.length >= 25) {
        warnings.push("Maximum of 25 scheduled tasks reached; the oldest schedule was removed.");
      }
      const item = {
        id: `sch_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
        name,
        prompt,
        cadence,
        periodMinutes,
        enabled: true,
        lastRunAt: null,
        createdAt: Date.now(),
        ...extraFields,
      };
      state.scheduledTasks.unshift(item);
      if (state.scheduledTasks.length > 25) state.scheduledTasks = state.scheduledTasks.slice(0, 25);
    }
    await persistScheduledTasks(state);
    if (warnings.length > 0) {
      const warningText = warnings.join(" ");
      port.postMessage({ type: "schedule_feedback", warning: warningText });
      port.postMessage({ type: "ui_notice", notice: warningText });
    }
  }
}

export async function handleToggleSchedule(ctx, _pctx, msg) {
  const found = ctx.state.scheduledTasks.find((t) => t.id === msg.id);
  if (found) {
    found.enabled = Boolean(msg.enabled);
    await persistScheduledTasks(ctx.state);
  }
}

export async function handleDeleteSchedule(ctx, _pctx, msg) {
  ctx.state.scheduledTasks = ctx.state.scheduledTasks.filter((t) => t.id !== msg.id);
  await persistScheduledTasks(ctx.state);
}

export async function handleRunScheduleNow(ctx, _pctx, msg) {
  const found = ctx.state.scheduledTasks.find((t) => t.id === msg.id);
  if (found) {
    await runScheduledTask(ctx, found);
  }
}

export const AUTOMATION_COMMAND_HANDLERS = {
  run_workflow_shortcut: handleRunWorkflowShortcut,
  start_workflow_record: handleStartWorkflowRecord,
  stop_workflow_record: handleStopWorkflowRecord,
  get_workflows_state: handleGetWorkflowsState,
  get_watchers: handleGetWatchers,
  save_watcher: handleSaveWatcher,
  toggle_watcher: handleToggleWatcher,
  delete_watcher: handleDeleteWatcher,
  save_schedule: handleSaveSchedule,
  toggle_schedule: handleToggleSchedule,
  delete_schedule: handleDeleteSchedule,
  run_schedule_now: handleRunScheduleNow,
};
