/**
 * Scheduled tasks (Chrome Alarms) and Teach-by-Doing Workflow Recorder orchestration.
 */

import {
  createTab,
  groupTabs,
  removeTabs,
  updateTabGroup,
} from "./chrome_tab_guard.js";
import {
  beginScheduledRun,
  hasPendingScheduledClaim,
  isScheduledClaimActive,
  markScheduledRunSent,
  refuseScheduledRun,
  releaseScheduledClaim,
  takeUnsentScheduledClaim,
} from "./hub_events/scheduled_runs.js";
import { buildChatSend } from "./panel_commands/outbound.js";
import { createClientSendId } from "./send_tracker.js";
import { getTabRegistry } from "./tab_registry.js";
import { secureStore } from "./secure_store.js";
import {
  BUILTIN_SHORTCUTS,
  MAX_WORKFLOW_STEPS,
  SCHEDULE_CADENCE_MINUTES,
  broadcastToSessionSidepanels,
  broadcastToSidepanels,
  countActiveTurns,
  getTurnRegistry,
  notifyUser,
  persistSessionState,
  preferredModel,
  updateBadge,
  upsertActiveTurn,
} from "./sw_state.js";
import { getGroupedTabsContext, rememberOwnedGroup, resolveTargetTab } from "./tab_manager.js";
import { runIsolatedScript } from "./tool_executor.js";
import {
  applyTemplateVariables,
  compileWorkflowStepsToPrompt,
  installWorkflowRecorderInPage,
  looksLikeSecretValue,
  sanitizeRecordedUrl,
  uninstallWorkflowRecorderInPage,
} from "./workflow_recorder.js";
import {
  createChromeStepExecutor,
  replayWorkflowDeterministic,
} from "./workflow_replayer.js";

const ALLOWED_WORKFLOW_STEP_KINDS = new Set(["click", "input", "toggle", "select", "navigate", "key"]);
const ALLOWED_WORKFLOW_LOCATOR_KINDS = new Set(["testid", "aria", "placeholder", "name", "css"]);
const MAX_WORKFLOW_LOCATORS = 6;
const MAX_WORKFLOW_LOCATOR_LEN = 160;
const UNSAFE_LOCATOR_SCHEME_RE = /^\s*(?:javascript|vbscript|data)\s*:/i;
const WALL_CLOCK_RE = /^([01]?\d|2[0-3]):([0-5]\d)$/;
const WALL_CLOCK_CADENCES = new Set(["daily", "weekdays", "weekly", "monthly"]);

export function parseTimeOfDay(raw) {
  if (typeof raw !== "string") return null;
  const m = WALL_CLOCK_RE.exec(raw.trim());
  if (!m) return null;
  return { hours: parseInt(m[1], 10), minutes: parseInt(m[2], 10) };
}

export function isWallClockOrOnceSchedule(task) {
  if (!task || typeof task !== "object") return false;
  if (task.cadence === "once") return true;
  return Boolean(WALL_CLOCK_CADENCES.has(task.cadence) && parseTimeOfDay(task.timeOfDay));
}

export function isIsolatedScheduledTask(task) {
  if (!task || typeof task !== "object") return false;
  return Boolean(task.isolatedTab === true || (typeof task.startUrl === "string" && task.startUrl.trim()));
}

function cleanLocatorString(raw, maxLen = MAX_WORKFLOW_LOCATOR_LEN) {
  if (typeof raw !== "string") return "";
  const cleaned = raw.replace(/[\r\n\x00-\x1f\x7f]+/g, " ").trim().slice(0, maxLen);
  if (!cleaned || UNSAFE_LOCATOR_SCHEME_RE.test(cleaned) || looksLikeSecretValue(cleaned)) {
    return "";
  }
  return cleaned;
}

/** Validate, sanitize, deduplicate, and bound untrusted multi-locator entries. */
export function sanitizeWorkflowLocators(rawLocators, { redacted = false } = {}) {
  if (!Array.isArray(rawLocators) || rawLocators.length === 0) return [];
  const out = [];
  const seen = new Set();
  for (const item of rawLocators) {
    if (out.length >= MAX_WORKFLOW_LOCATORS) break;
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const kind = typeof item.kind === "string" ? item.kind.trim().toLowerCase() : "";
    if (!ALLOWED_WORKFLOW_LOCATOR_KINDS.has(kind)) continue;
    if (kind === "aria") {
      // Never persist aria text on redacted/secret steps
      if (redacted) continue;
      const role = cleanLocatorString(item.role || "", 40)
        .toLowerCase()
        .replace(/[^a-z0-9_-]/g, "");
      const name = cleanLocatorString(item.name || "", MAX_WORKFLOW_LOCATOR_LEN);
      if (!name) continue;
      const key = `aria:${role}:${name}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ kind: "aria", role, name });
      continue;
    }
    if (kind === "name") {
      const value = cleanLocatorString(item.value || "", MAX_WORKFLOW_LOCATOR_LEN);
      if (!value) continue;
      const tag = cleanLocatorString(item.tag || "", 32)
        .toLowerCase()
        .replace(/[^a-z0-9_-]/g, "");
      const key = `name:${tag}:${value}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(tag ? { kind: "name", tag, value } : { kind: "name", value });
      continue;
    }
    const value = cleanLocatorString(item.value || "", MAX_WORKFLOW_LOCATOR_LEN);
    if (!value) continue;
    const key = `${kind}:${value}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ kind, value });
  }
  return out;
}

/** Validate, sanitize, and bound an untrusted workflow step received from a content script. */
export function sanitizeWorkflowStep(rawStep) {
  if (!rawStep || typeof rawStep !== "object" || Array.isArray(rawStep)) return null;
  const kind = typeof rawStep.kind === "string" ? rawStep.kind.trim().toLowerCase() : "";
  if (!ALLOWED_WORKFLOW_STEP_KINDS.has(kind)) return null;
  const rawUrl = typeof rawStep.url === "string" ? rawStep.url.trim().slice(0, 600) : "";
  const url = /^https?:\/\//i.test(rawUrl)
    ? sanitizeRecordedUrl(rawUrl)
        .replace(/%7B%7B([a-zA-Z_][a-zA-Z0-9_-]{0,47})%7D%7D/gi, "{{$1}}")
        .slice(0, 600)
    : "";
  const ts = Number.isFinite(rawStep.ts) && rawStep.ts > 0 ? Math.floor(rawStep.ts) : Date.now();
  const rawVal = typeof rawStep.value === "string" ? rawStep.value : "";
  const redacted = Boolean(
    rawStep.redacted ||
      rawVal === "[ENTER_PASSWORD_MANUALLY]" ||
      (kind === "input" && looksLikeSecretValue(rawVal))
  );
  const locators = sanitizeWorkflowLocators(rawStep.locators, { redacted });
  return {
    kind,
    label: typeof rawStep.label === "string" ? rawStep.label.slice(0, 120) : "",
    role: typeof rawStep.role === "string" ? rawStep.role.slice(0, 40) : "",
    selector: typeof rawStep.selector === "string" ? rawStep.selector.slice(0, 200) : "",
    locators,
    value: redacted ? "[ENTER_PASSWORD_MANUALLY]" : rawVal.slice(0, 200),
    redacted,
    url,
    ts,
  };
}

const WALL_CLOCK_CATCHUP_WINDOW_MS = 12 * 60 * 60 * 1000;
const WALL_CLOCK_MIN_AFTER_LAST_RUN_MS = 60_000;

/**
 * Find the most recent local wall-clock slot strictly <= `now` for wall-clock cadences
 * (`daily`, `weekdays`, `weekly`, `monthly`), or `null` if not a wall-clock cadence.
 */
function previousWallClockSlot(task, now = Date.now()) {
  const tod = parseTimeOfDay(task?.timeOfDay);
  if (!tod || !WALL_CLOCK_CADENCES.has(task?.cadence)) return null;
  const base = new Date(now);
  const y = base.getFullYear();
  const m = base.getMonth();
  const day = base.getDate();
  const { hours, minutes } = tod;
  if (task.cadence === "daily") {
    const todayTs = new Date(y, m, day, hours, minutes, 0, 0).getTime();
    if (todayTs <= now) return todayTs;
    return new Date(y, m, day - 1, hours, minutes, 0, 0).getTime();
  }
  if (task.cadence === "weekdays") {
    for (let d = 0; d <= 7; d += 1) {
      const dt = new Date(y, m, day - d, hours, minutes, 0, 0);
      const dow = dt.getDay();
      if (dow >= 1 && dow <= 5 && dt.getTime() <= now) return dt.getTime();
    }
    return null;
  }
  if (task.cadence === "weekly") {
    const rawDow = task.dayOfWeek;
    const parsedDow = rawDow !== undefined && rawDow !== null && rawDow !== "" ? Number(rawDow) : NaN;
    const targetDow =
      Number.isInteger(parsedDow) && parsedDow >= 0 && parsedDow <= 6 ? parsedDow : base.getDay();
    for (let d = 0; d <= 14; d += 1) {
      const dt = new Date(y, m, day - d, hours, minutes, 0, 0);
      if (dt.getDay() === targetDow && dt.getTime() <= now) return dt.getTime();
    }
    return null;
  }
  if (task.cadence === "monthly") {
    const rawDom = task.dayOfMonth;
    const parsedDom = rawDom !== undefined && rawDom !== null && rawDom !== "" ? Number(rawDom) : NaN;
    const targetDom =
      Number.isFinite(parsedDom) && parsedDom >= 1 ? Math.min(28, Math.floor(parsedDom)) : Math.min(28, day);
    const thisMonth = new Date(y, m, targetDom, hours, minutes, 0, 0).getTime();
    if (thisMonth <= now) return thisMonth;
    return new Date(y, m - 1, targetDom, hours, minutes, 0, 0).getTime();
  }
  return null;
}

/**
 * Compute the next fire timestamp for a schedule:
 * - `once`: `Math.max(runAt, now + 1000)`
 * - Wall-clock `timeOfDay` ("HH:MM") for `daily`, `weekdays` (Mon–Fri), `weekly` (`dayOfWeek`),
 *   and `monthly` (`dayOfMonth` 1..28): exact next local wall-clock occurrence strictly after
 *   `Math.max(now, lastRunAt + 60_000)` so an alarm firing 50ms early never double-fires the same minute.
 * - Legacy interval schedules (`every_15m`, `hourly`, `daily`, `weekly` without `timeOfDay`):
 *   one period after the last run (or creation), capped to at most one immediate catch-up (E2).
 */
export function nextScheduleRunAt(task, periodMinutes, now = Date.now()) {
  if (task?.cadence === "once" && Number.isFinite(Number(task.runAt)) && Number(task.runAt) > 0) {
    return Math.max(Number(task.runAt), now + 1000);
  }
  const tod = parseTimeOfDay(task?.timeOfDay);
  if (tod && WALL_CLOCK_CADENCES.has(task?.cadence)) {
    const lastRunAt = Number(task?.lastRunAt) || 0;
    const minTs = lastRunAt > 0 ? Math.max(now, lastRunAt + WALL_CLOCK_MIN_AFTER_LAST_RUN_MS) : now;
    const base = new Date(minTs);
    const y = base.getFullYear();
    const m = base.getMonth();
    const day = base.getDate();
    const { hours, minutes } = tod;
    if (task.cadence === "daily") {
      const todayTs = new Date(y, m, day, hours, minutes, 0, 0).getTime();
      if (todayTs > minTs) return todayTs;
      return new Date(y, m, day + 1, hours, minutes, 0, 0).getTime();
    }
    if (task.cadence === "weekdays") {
      for (let d = 0; d <= 7; d += 1) {
        const dt = new Date(y, m, day + d, hours, minutes, 0, 0);
        const dow = dt.getDay();
        if (dow >= 1 && dow <= 5 && dt.getTime() > minTs) return dt.getTime();
      }
    }
    if (task.cadence === "weekly") {
      const rawDow = task.dayOfWeek;
      const parsedDow = rawDow !== undefined && rawDow !== null && rawDow !== "" ? Number(rawDow) : NaN;
      const targetDow =
        Number.isInteger(parsedDow) && parsedDow >= 0 && parsedDow <= 6 ? parsedDow : base.getDay();
      for (let d = 0; d <= 14; d += 1) {
        const dt = new Date(y, m, day + d, hours, minutes, 0, 0);
        if (dt.getDay() === targetDow && dt.getTime() > minTs) return dt.getTime();
      }
    }
    if (task.cadence === "monthly") {
      const rawDom = task.dayOfMonth;
      const parsedDom = rawDom !== undefined && rawDom !== null && rawDom !== "" ? Number(rawDom) : NaN;
      const targetDom =
        Number.isFinite(parsedDom) && parsedDom >= 1 ? Math.min(28, Math.floor(parsedDom)) : Math.min(28, day);
      const thisMonth = new Date(y, m, targetDom, hours, minutes, 0, 0).getTime();
      if (thisMonth > minTs) return thisMonth;
      return new Date(y, m + 1, targetDom, hours, minutes, 0, 0).getTime();
    }
  }
  const periodMs = periodMinutes * 60000;
  const last = Number(task?.lastRunAt) || Number(task?.createdAt) || 0;
  if (!last) return now + periodMs;
  return Math.min(Math.max(last + periodMs, now + 1000), now + periodMs);
}

/**
 * catchUp (startup only): a missing alarm is timed from the task's lastRunAt instead of a full new
 * period, so a missed run is made up once (wall-clock schedules catch up if the most recent slot
 * passed within the last 12h after lastRunAt). User edits (save, enable) keep a full first period.
 * Wall-clock & one-time schedules use exact `{ when }` alarms and are re-armed after each run.
 */
export async function syncScheduleAlarms(state, { catchUp = false } = {}) {
  try {
    // Diff existing alarms instead of unconditionally clearing so daily/weekly alarms NEVER starve
    const existing = await chrome.alarms.getAll();
    const existingSched = new Map();
    for (const a of existing) {
      if (a.name.startsWith("sched:")) {
        existingSched.set(a.name, a);
      }
    }
    const now = Date.now();
    const desired = new Map();
    const tasksByAlarm = new Map();
    for (const task of state.scheduledTasks) {
      if (!task.enabled) continue;
      if (isWallClockOrOnceSchedule(task)) {
        const fallbackPeriod = Math.max(1, Number(task.periodMinutes || SCHEDULE_CADENCE_MINUTES[task.cadence] || 1440));
        let when = nextScheduleRunAt(task, fallbackPeriod, now);
        if (catchUp && WALL_CLOCK_CADENCES.has(task.cadence)) {
          const prevSlot = previousWallClockSlot(task, now);
          if (prevSlot != null && now - prevSlot <= WALL_CLOCK_CATCHUP_WINDOW_MS) {
            const lastRunAt = Number(task.lastRunAt) || 0;
            const createdAt = Number(task.createdAt) || 0;
            const alreadyRanForSlot =
              lastRunAt > 0 && lastRunAt + WALL_CLOCK_MIN_AFTER_LAST_RUN_MS >= prevSlot;
            const existedBeforeSlot = lastRunAt > 0 ? !alreadyRanForSlot : createdAt === 0 || createdAt < prevSlot;
            if (!alreadyRanForSlot && existedBeforeSlot) {
              when = now + 1000;
            }
          }
        }
        desired.set(`sched:${task.id}`, {
          wallClock: true,
          when,
        });
      } else {
        const period = Math.max(1, Number(task.periodMinutes || SCHEDULE_CADENCE_MINUTES[task.cadence] || 60));
        desired.set(`sched:${task.id}`, { wallClock: false, period });
      }
      tasksByAlarm.set(`sched:${task.id}`, task);
    }
    for (const [name, alarm] of existingSched.entries()) {
      const want = desired.get(name);
      if (!want) {
        await chrome.alarms.clear(name);
        existingSched.delete(name);
      } else if (want.wallClock) {
        const hasPeriod = alarm.periodInMinutes != null && alarm.periodInMinutes > 0;
        const drift = Math.abs(Number(alarm.scheduledTime || 0) - want.when);
        if (hasPeriod || drift > 60_000) {
          await chrome.alarms.clear(name);
          existingSched.delete(name);
        }
      } else if (Math.round(alarm.periodInMinutes || 0) !== Math.round(want.period)) {
        await chrome.alarms.clear(name);
        existingSched.delete(name);
      }
    }
    for (const [name, want] of desired.entries()) {
      if (!existingSched.has(name)) {
        if (want.wallClock) {
          chrome.alarms.create(name, { when: want.when });
        } else {
          chrome.alarms.create(
            name,
            catchUp
              ? { when: nextScheduleRunAt(tasksByAlarm.get(name), want.period, now), periodInMinutes: want.period }
              : { delayInMinutes: want.period, periodInMinutes: want.period }
          );
        }
      }
    }
  } catch {}
}

export async function persistScheduledTasks(state, { syncAlarms = true } = {}) {
  try {
    await secureStore.set({ scheduledTasks: state.scheduledTasks });
  } catch {}
  if (syncAlarms) {
    await syncScheduleAlarms(state);
  }
  broadcastToSidepanels(state, { type: "schedules_updated", scheduledTasks: state.scheduledTasks });
}

export async function expandShortcutFromStorage(rawPrompt) {
  const trimmed = String(rawPrompt || "").trim();
  if (!trimmed.startsWith("/")) return trimmed;
  const parts = trimmed.slice(1).split(/\s+/);
  const cmd = (parts.shift() || "").toLowerCase();
  const extra = parts.join(" ").trim();
  const stored = await secureStore.get(["shortcuts"]).catch(() => ({}));
  const list = Array.isArray(stored.shortcuts) ? stored.shortcuts : BUILTIN_SHORTCUTS;
  const match = list.find((s) => String(s.name || "").toLowerCase() === cmd);
  if (!match) return trimmed;
  return extra ? `${match.prompt}\n\nAdditional details: ${extra}` : match.prompt;
}

export async function waitForHubAuth(hub, timeoutMs = 8000) {
  if (hub.authenticated) return true;
  if (hub.token) hub.connect();
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (hub.authenticated) return true;
    await new Promise((r) => setTimeout(r, 150));
  }
  return hub.authenticated;
}

/**
 * A schedule that fires while a turn runs waits for that turn (B4), and one that fires while the
 * Local Hub is away waits for it (E2: e.g. the catch-up right after Chrome starts). At most one
 * waiting run per schedule.
 */
function queueScheduledTask(state, task, notice = `Scheduled task "${task.name}" will run when the current turn ends.`) {
  if (!state.queuedScheduleIds.includes(task.id)) state.queuedScheduleIds.push(task.id);
  persistSessionState(state);
  broadcastToSidepanels(state, { type: "ui_notice", notice });
}

function queueUntilHubConnects(state, task) {
  const notice = `Scheduled task "${task.name}" will run when the Local Hub connects.`;
  queueScheduledTask(state, task, notice);
  notifyUser("Scheduled task waiting", notice);
}

/**
 * Run the next waiting scheduled task once capacity is available. Called when a turn ends and after
 * every connect to the Hub (B4, E2).
 */
export async function runQueuedScheduledTasks(ctx) {
  const { state } = ctx;
  if (state.hubStopped || hasPendingScheduledClaim(state)) return;
  const maxConc = Math.max(1, Number(state.maxConcurrentTurns || 2));
  const attempted = new Set();
  let launched = 0;
  for (let i = 0; i < state.queuedScheduleIds.length; i += 1) {
    if (state.hubStopped || hasPendingScheduledClaim(state)) return;
    if (countActiveTurns(state) >= maxConc || launched >= maxConc) break;
    const id = state.queuedScheduleIds[i];
    if (attempted.has(id)) continue;
    const task = state.scheduledTasks.find((t) => t.id === id && t.enabled);
    if (!task) {
      state.queuedScheduleIds.splice(i, 1);
      i -= 1;
      persistSessionState(state);
      continue;
    }
    const isolated = isIsolatedScheduledTask(task);
    const canRun = isolated ? countActiveTurns(state) < maxConc : countActiveTurns(state) === 0;
    if (!canRun) continue;
    attempted.add(id);
    state.queuedScheduleIds.splice(i, 1);
    i -= 1;
    persistSessionState(state);
    const started = await runScheduledTask(ctx, task);
    if (started) {
      launched += 1;
    }
  }
}

/** Stop drops the runs that were waiting for the turn, and tells the user (B4). */
export function dropQueuedScheduledTasks(state, reason) {
  const ids = [...state.queuedScheduleIds];
  const unsentClaim = takeUnsentScheduledClaim(state);
  if (unsentClaim?.taskId) ids.push(unsentClaim.taskId);
  state.queuedScheduleIds = [];
  persistSessionState(state);
  for (const id of ids) {
    const task = state.scheduledTasks.find((t) => t.id === id);
    if (task) notifyUser("Scheduled task skipped", `"${task.name}" did not run: ${reason}.`);
  }
}

/**
 * The Hub refused the scheduled send because another turn runs (the worker had not seen it): that
 * turn goes on, so reconcile with Hub's active turns, clean up only the refused run's optimistic
 * record + isolated tab, and requeue this task (B4).
 */
export function requeueRefusedScheduledRun(state, msg, { onRollbackWatcherQuota = null, onWatcherRefused = null } = {}) {
  return refuseScheduledRun(state, msg, {
    isIsolatedTask: isIsolatedScheduledTask,
    queueTask: queueScheduledTask,
    onReenableTask: () => {
      persistScheduledTasks(state, { syncAlarms: true }).catch(() => {});
    },
    onRollbackWatcherQuota,
    onWatcherRefused,
  });
}

export async function runScheduledTask(ctx, task) {
  const { state, policy, hub } = ctx;
  if (!task) return false;
  if (state.hubStopped) {
    const notice = `Scheduled task "${task.name}" skipped while Antigravity is stopped. Click Resume to re-enable schedules.`;
    broadcastToSidepanels(state, { type: "ui_notice", notice });
    notifyUser("Scheduled task skipped", `"${task.name}" did not run because Antigravity is stopped.`);
    return false;
  }
  const useIsolated = isIsolatedScheduledTask(task);
  const rawStartUrl = typeof task.startUrl === "string" ? task.startUrl.trim() : "";
  if (rawStartUrl) {
    const validScheme = /^https?:\/\//i.test(rawStartUrl);
    const urlCheck = validScheme ? policy.validateUrl(rawStartUrl) : { allowed: false, reason: "Start URL must use http:// or https://" };
    if (!urlCheck?.allowed) {
      const notice = `Scheduled task "${task.name}" blocked: ${urlCheck?.reason || "URL is not allowed by security policy"}.`;
      broadcastToSidepanels(state, { type: "ui_notice", notice });
      notifyUser("Scheduled task blocked", notice);
      return false;
    }
  }
  const maxConc = Math.max(1, Number(state.maxConcurrentTurns || 2));
  const atCapacity = useIsolated
    ? countActiveTurns(state) >= maxConc || hasPendingScheduledClaim(state)
    : countActiveTurns(state) > 0 || hasPendingScheduledClaim(state);
  if (atCapacity) {
    // B4: never send while a turn runs (or at concurrency limit for isolated schedules).
    queueScheduledTask(state, task);
    return false;
  }
  // Claim the turn slot now, so a second schedule waits while this one is being prepared
  const { runId, claim } = beginScheduledRun(state, task);
  const release = () => releaseScheduledClaim(state, claim);
  const ready = await waitForHubAuth(hub, 8000);
  if (!isScheduledClaimActive(state, claim)) return false; // dropped by Stop meanwhile
  if (state.hubStopped) {
    release();
    const notice = `Scheduled task "${task.name}" skipped while Antigravity is stopped. Click Resume to re-enable schedules.`;
    broadcastToSidepanels(state, { type: "ui_notice", notice });
    notifyUser("Scheduled task skipped", `"${task.name}" did not run because Antigravity is stopped.`);
    return false;
  }
  if (!ready) {
    release();
    queueUntilHubConnects(state, task);
    return false;
  }
  let tab = null;
  let groupedTabs = [];
  let createdTabId = null;
  let createdGroupId = null;
  const cleanupIsolatedTab = async () => {
    if (createdTabId == null) return;
    const tid = createdTabId;
    createdTabId = null;
    try {
      await removeTabs(tid, { reason: "scheduled_cleanup" });
    } catch {}
    getTabRegistry(state).unregisterScheduledTab(runId, tid);
    if (createdGroupId != null) {
      state.ownedGroupIds?.delete?.(createdGroupId);
      createdGroupId = null;
    }
  };
  if (useIsolated) {
    const createUrl = rawStartUrl || "about:blank";
    try {
      let targetWindowId = null;
      if (typeof chrome !== "undefined" && typeof chrome.windows?.getAll === "function") {
        try {
          const wins = await chrome.windows.getAll({ windowTypes: ["normal"] });
          const bgWin = (wins || []).find((w) => !w.focused) || (wins || [])[0];
          if (typeof bgWin?.id === "number") targetWindowId = bgWin.id;
        } catch {}
      }
      tab = await createTab(
        { url: createUrl, active: false, ...(targetWindowId != null ? { windowId: targetWindowId } : {}) },
        { reason: "scheduled_task" }
      );
      if (tab?.id != null) {
        createdTabId = tab.id;
        let groupTitle = `Scheduled · ${String(task.name || "Task").slice(0, 20)}`;
        if (chrome.tabs?.group) {
          try {
            const gid = await groupTabs(state, [tab.id], {
              windowId: tab.windowId,
              reason: "scheduled_task",
            });
            if (typeof gid === "number" && gid !== -1) {
              createdGroupId = gid;
              rememberOwnedGroup(state, gid);
              await updateTabGroup(gid, { title: groupTitle, color: "purple" }).catch(() => {});
            }
          } catch {}
        }
        getTabRegistry(state).registerScheduledTab(task.id, tab.id, {
          groupId: createdGroupId,
          windowId: tab.windowId,
          title: groupTitle,
          runId,
        });
      }
    } catch (err) {
      release();
      await cleanupIsolatedTab();
      const notice = `Scheduled task "${task.name}" could not open background tab: ${err?.message || err}`;
      broadcastToSidepanels(state, { type: "ui_notice", notice });
      return false;
    }
  } else {
    tab = await resolveTargetTab().catch(() => null);
    groupedTabs = await getGroupedTabsContext(state, policy);
  }
  let expanded;
  try {
    expanded = await expandShortcutFromStorage(task.prompt);
  } catch (err) {
    release();
    await cleanupIsolatedTab();
    const notice = `Scheduled task "${task.name}" failed to expand prompt: ${err?.message || err}`;
    broadcastToSidepanels(state, { type: "ui_notice", notice });
    return false;
  }
  if (!isScheduledClaimActive(state, claim)) {
    await cleanupIsolatedTab();
    return false;
  }
  if (state.hubStopped) {
    release();
    await cleanupIsolatedTab();
    const notice = `Scheduled task "${task.name}" skipped while Antigravity is stopped. Click Resume to re-enable schedules.`;
    broadcastToSidepanels(state, { type: "ui_notice", notice });
    notifyUser("Scheduled task skipped", `"${task.name}" did not run because Antigravity is stopped.`);
    return false;
  }
  const stillBusy = useIsolated ? countActiveTurns(state) >= maxConc : countActiveTurns(state) > 0;
  if (stillBusy) {
    // A Side Panel prompt went out while this run was being prepared: run after that turn
    release();
    await cleanupIsolatedTab();
    queueScheduledTask(state, task);
    return false;
  }
  const labelPrompt = `[Scheduled: ${task.name}] ${task.prompt}`;
  // E2: the run always gets its own new chat (chat_id null). The chat open in the Side Panel, its
  // conversation and its transcript stay exactly as they are; the Hub tags the turn's events with
  // scheduled_task so no panel draws them into the open chat.
  const sent = hub.send(
    buildChatSend({
      prompt: expanded,
      displayPrompt: labelPrompt,
      model: preferredModel(state),
      activeTabId: tab?.id ?? null,
      activeTabUrl: rawStartUrl || tab?.url || null,
      activeTabTitle: tab?.title ?? null,
      groupedTabs,
      newConversation: true,
      chatId: null,
      resumeConversationId: null,
      scheduledTask: String(task.name || "").slice(0, 64) || "Scheduled task",
      scheduledRunId: runId,
      allowConcurrent: useIsolated,
    })
  );
  if (!sent) {
    release();
    await cleanupIsolatedTab();
    queueUntilHubConnects(state, task);
    return false;
  }
  const runTs = Date.now();
  const wasOnceEnabled = task.cadence === "once" && task.enabled !== false;
  markScheduledRunSent(state, claim, {
    task,
    tabId: tab?.id ?? null,
    groupId: createdGroupId,
    isolated: useIsolated,
    sentAtMs: runTs,
    disabledOnce: wasOnceEnabled,
  });
  task.lastRunAt = runTs;
  const shouldResyncAlarms = isWallClockOrOnceSchedule(task);
  if (task.cadence === "once") {
    task.enabled = false;
  }
  if (useIsolated) {
    // Always track isolated background schedules via TurnRegistry without locking unrelated Side Panels
    upsertActiveTurn(state, {
      turnId: null,
      chatId: null,
      sessionKey: runId,
      tabId: tab?.id ?? null,
      scheduledRunId: runId,
      scheduledTaskId: task.id,
      scheduledTaskName: task.name,
      startedAtMs: runTs,
    });
    // Slot is now tracked in activeTurns; release pendingScheduledRun so concurrent queued isolated tasks can launch up to maxConc
    release();
  } else {
    upsertActiveTurn(state, {
      turnId: null,
      chatId: null,
      sessionKey: runId,
      tabId: tab?.id ?? null,
      scheduledRunId: runId,
      scheduledTaskId: task.id,
      scheduledTaskName: task.name,
      startedAtMs: runTs,
    });
    state.turnStartedAtMs = runTs;
    state.lastTurnPrompt = labelPrompt;
    state.turnCreatedTabs.clear();
  }
  try {
    if (ctx.localGuard?.notifyTurnStart) {
      await ctx.localGuard.notifyTurnStart(countActiveTurns(state));
    } else {
      const guard = ctx.cdp?.localNetworkGuard;
      if (guard) {
        if (typeof guard.seedExistingTabs === "function" && chrome.tabs?.query) {
          const allTabs = await chrome.tabs.query({}).catch(() => []);
          guard.seedExistingTabs(allTabs.map((t) => t?.id).filter((id) => Number.isInteger(id)));
        }
        guard.setTurnActive?.(true);
      }
    }
  } catch {}
  persistSessionState(state);
  if (!useIsolated) {
    broadcastToSidepanels(state, {
      type: "chat_started",
      scheduled_task: task.name,
    });
  }
  await persistScheduledTasks(state, { syncAlarms: shouldResyncAlarms });
  return true;
}

export async function startWorkflowRecording(ctx, name, { windowId = null, tabId = null } = {}) {
  const { state, policy, cdp } = ctx;
  state.workflowRecordingActive = true;
  state.workflowStepLimitReached = false;
  state.workflowRecordingName =
    String(name || "recorded-workflow")
      .trim()
      .replace(/^\/+/, "")
      .replace(/\s+/g, "-") || "recorded-workflow";
  state.recordedWorkflowSteps = [];
  state.workflowRecordedTabs.clear();
  const tab = await resolveTargetTab(tabId, { windowId }).catch(() => null);
  let warning = "";
  if (!tab) {
    warning = "No active website tab found. Switch to any http/https tab to capture steps.";
  } else if (!/^https?:\/\//i.test(tab.url || "")) {
    warning = `Cannot record on browser internal page (${tab.url || "chrome://"}). Switch to a website tab to capture steps.`;
  } else {
    const check = policy.validateUrl(tab.url || "");
    if (!check.allowed) {
      warning = `Cannot record on restricted site (${check.reason || "blocked by policy"}). Switch to an allowed website tab.`;
    } else {
      try {
        await runIsolatedScript(cdp, tab.id, installWorkflowRecorderInPage, [], { allFrames: true });
        state.workflowRecordedTabs.add(tab.id);
      } catch (err) {
        warning = `Could not attach workflow recorder to this tab (${err?.message || "access denied"}). Switch to another website tab.`;
      }
    }
  }
  updateBadge(state);
  persistSessionState(state);
  broadcastToSidepanels(state, {
    type: "workflow_record_state",
    active: state.workflowRecordingActive,
    name: state.workflowRecordingName,
    steps: state.recordedWorkflowSteps,
    capped: false,
    ...(warning ? { warning } : {}),
  });
}

export async function stopWorkflowRecording(ctx, { save = true, name = null } = {}) {
  const { state, cdp } = ctx;
  const tabIds = [...state.workflowRecordedTabs];
  state.workflowRecordedTabs.clear();
  const settled = await Promise.allSettled(
    tabIds.map((tid) =>
      runIsolatedScript(cdp, tid, uninstallWorkflowRecorderInPage, [], { allFrames: true })
    )
  );
  // Collect any synchronously flushed pending input steps across all frames before snapshotting!
  const flushedSteps = [];
  for (const res of settled) {
    if (res.status !== "fulfilled" || !res.value) continue;
    const frames = Array.isArray(res.value) ? res.value : [{ result: res.value }];
    for (const frame of frames) {
      const raw = frame?.result?.flushedStep || frame?.flushedStep || null;
      const step = sanitizeWorkflowStep(raw);
      if (step) {
        flushedSteps.push(step);
      }
    }
  }
  flushedSteps.sort((a, b) => (a.ts || 0) - (b.ts || 0));
  for (const step of flushedSteps) {
    if (state.recordedWorkflowSteps.length < MAX_WORKFLOW_STEPS) {
      state.recordedWorkflowSteps.push(step);
    } else {
      state.workflowStepLimitReached = true;
    }
  }

  const stepsCopy = [...state.recordedWorkflowSteps];
  const finalName =
    String(name || state.workflowRecordingName || "recorded-workflow")
      .trim()
      .replace(/^\/+/, "")
      .replace(/\s+/g, "-") || "recorded-workflow";
  state.workflowRecordingActive = false;
  state.workflowStepLimitReached = false;
  updateBadge(state);

  let savedShortcut = null;
  if (save && stepsCopy.length > 0) {
    const sanitizedSteps = stepsCopy
      .map((s) => sanitizeWorkflowStep(s))
      .filter(Boolean)
      .slice(0, MAX_WORKFLOW_STEPS);
    if (sanitizedSteps.length > 0) {
      const prompt = compileWorkflowStepsToPrompt(finalName, sanitizedSteps);
      const stored = await secureStore.get(["shortcuts"]).catch(() => ({}));
      const existing = Array.isArray(stored.shortcuts) ? stored.shortcuts : [...BUILTIN_SHORTCUTS];
      const overwroteExisting = existing.some(
        (s) => String(s.name || "").toLowerCase() === finalName.toLowerCase()
      );
      const next = existing.filter((s) => String(s.name || "").toLowerCase() !== finalName.toLowerCase());
      savedShortcut = {
        name: finalName,
        prompt,
        recordedSteps: sanitizedSteps.length,
        steps: sanitizedSteps,
        ...(overwroteExisting ? { overwroteExisting: true } : {}),
      };
      next.push({
        name: finalName,
        prompt,
        recordedSteps: sanitizedSteps.length,
        steps: sanitizedSteps,
      });
      await secureStore.set({ shortcuts: next });
      broadcastToSidepanels(state, { type: "shortcuts_updated", shortcuts: next });
    }
  }
  state.recordedWorkflowSteps = [];
  persistSessionState(state);
  broadcastToSidepanels(state, {
    type: "workflow_record_state",
    active: false,
    name: finalName,
    steps: [],
    capped: false,
    discarded: !save,
    savedShortcut,
  });
  return savedShortcut;
}

/**
 * Execute a recorded workflow shortcut deterministically FIRST (0 LLM tokens, <2s), pausing
 * cleanly on secret fields (`needs_manual_input`), failing closed on blocked policy domains,
 * and automatically handing ONLY drifted remaining steps (`healPrompt`) to the Hub LLM turn.
 */
export async function runWorkflowWithDeterministicFallback(
  ctx,
  {
    shortcut,
    tabId = null,
    variables = {},
    executeStepFn = null,
    getTabUrlFn = null,
    stepTimeoutMs = 4000,
    pollIntervalMs = 150,
    onProgress = null,
    port = null,
    sessionKey = null,
    chatId = null,
    model = null,
    signal = null,
    isStopped = null,
    deferHubDispatch = false,
  } = {}
) {
  const { state = null, policy = null, cdp = null, hub = null } = ctx || {};
  if (!shortcut || typeof shortcut !== "object") {
    return { ok: false, status: "invalid_shortcut", reason: "Shortcut is required", llmDispatched: false };
  }
  const workflowName =
    String(shortcut.name || "workflow")
      .trim()
      .replace(/^\/+/, "")
      .replace(/\s+/g, "-") || "workflow";

  const sanitizedSteps = Array.isArray(shortcut.steps)
    ? shortcut.steps
        .map((s) => sanitizeWorkflowStep(s))
        .filter(Boolean)
        .slice(0, MAX_WORKFLOW_STEPS)
    : [];

  let targetTab = null;
  if (tabId != null && typeof chrome !== "undefined" && chrome.tabs?.get) {
    targetTab = await chrome.tabs.get(tabId).catch(() => null);
  } else if (tabId == null) {
    targetTab = await resolveTargetTab().catch(() => null);
  }
  const effectiveTabId = tabId ?? targetTab?.id ?? null;
  const effectiveSessionKey =
    sessionKey ||
    (port && state?.portSessionKeys?.get?.(port)) ||
    (effectiveTabId != null ? state?.tabSessionKeys?.get?.(effectiveTabId) || null : null);

  function emitWorkflowEvent(msg) {
    if (!state) return;
    if (effectiveSessionKey || chatId) {
      broadcastToSessionSidepanels(state, effectiveSessionKey || null, msg, {
        targetChatId: chatId || null,
      });
    } else {
      broadcastToSidepanels(state, msg);
    }
  }

  async function dispatchToHub({ prompt, displayPrompt, healMeta = null }) {
    if (state?.hubStopped) {
      const notice = `Workflow "/${workflowName}" paused while Antigravity is stopped. Click Resume to continue.`;
      emitWorkflowEvent({ type: "ui_notice", notice });
      return { sent: false, notice };
    }
    if (!hub || typeof hub.send !== "function") {
      return { sent: false, notice: "Local Hub is unavailable for LLM self-healing." };
    }
    if (hub.authenticated === false && hub.token) {
      await waitForHubAuth(hub, 4000).catch(() => false);
    }
    const latestTab =
      effectiveTabId != null && typeof chrome !== "undefined" && chrome.tabs?.get
        ? await chrome.tabs.get(effectiveTabId).catch(() => targetTab)
        : targetTab;
    const groupedTabs =
      state && policy ? await getGroupedTabsContext(state, policy).catch(() => []) : [];
    const sent = Boolean(
      hub.send(
        buildChatSend({
          prompt,
          displayPrompt,
          model: model || (state ? preferredModel(state) : null),
          activeTabId: latestTab?.id ?? effectiveTabId ?? null,
          activeTabUrl: latestTab?.url ?? null,
          activeTabTitle: latestTab?.title ?? null,
          groupedTabs,
          newConversation: !chatId,
          chatId: chatId || null,
          resumeConversationId: null,
          clientSendId: createClientSendId(),
          workflowHeal: healMeta || null,
        })
      )
    );
    return { sent, notice: "" };
  }

  // Fallback for prompt-only shortcuts without structured steps
  if (sanitizedSteps.length === 0) {
    const prompt = applyTemplateVariables(String(shortcut.prompt || ""), variables);
    if (deferHubDispatch) {
      return {
        ok: false,
        status: "needs_llm_heal",
        workflow: workflowName,
        completedSteps: 0,
        totalSteps: 0,
        failedStepIndex: 0,
        healPrompt: prompt,
        healDisplayPrompt: `/${workflowName}`,
        healMeta: null,
        notice: "",
        tabId: effectiveTabId ?? null,
        llmDispatched: undefined,
      };
    }
    const { sent } = await dispatchToHub({
      prompt,
      displayPrompt: `/${workflowName}`,
    });
    return {
      ok: sent,
      status: sent ? "dispatched_llm" : "hub_unavailable",
      workflow: workflowName,
      completedSteps: 0,
      llmDispatched: sent,
    };
  }

  // Pre-flight policy check on active tab if it is currently on a denied http(s) domain
  const activeUrl =
    typeof getTabUrlFn === "function"
      ? await Promise.resolve(getTabUrlFn(effectiveTabId)).catch(() => targetTab?.url || "")
      : targetTab?.url || "";
  if (policy && typeof policy.validateUrl === "function" && activeUrl) {
    const isBlankOrNewTab =
      activeUrl === "about:blank" || activeUrl.startsWith("chrome://newtab");
    const firstIsNavigate = sanitizedSteps[0]?.kind === "navigate";
    if (!(firstIsNavigate && isBlankOrNewTab)) {
      const activeCheck = policy.validateUrl(activeUrl);
      if (!activeCheck?.allowed) {
        const reason = activeCheck?.reason || "Blocked by extension security policy";
        const notice = `Workflow "/${workflowName}" blocked by security policy: ${reason}`;
        if (state) {
          emitWorkflowEvent({
            type: "workflow_replay_result",
            workflow: workflowName,
            chat_id: chatId || null,
            tab_id: effectiveTabId ?? null,
            status: "blocked_by_policy",
            completedSteps: 0,
            totalSteps: sanitizedSteps.length,
            failedStepIndex: 0,
            reason,
            notice,
          });
          emitWorkflowEvent({ type: "ui_notice", notice });
        }
        return {
          ok: false,
          status: "blocked_by_policy",
          workflow: workflowName,
          completedSteps: 0,
          failedStepIndex: 0,
          failedStep: sanitizedSteps[0],
          reason,
          notice,
          llmTokensUsed: 0,
          llmDispatched: false,
        };
      }
    }
  }

  const executor =
    typeof executeStepFn === "function"
      ? executeStepFn
      : createChromeStepExecutor({ cdp, runScriptFn: runIsolatedScript });

  const tabUrlGetter =
    typeof getTabUrlFn === "function"
      ? getTabUrlFn
      : async (tid) => {
          if (tid != null && typeof chrome !== "undefined" && chrome.tabs?.get) {
            const t = await chrome.tabs.get(tid).catch(() => null);
            return t?.url || "";
          }
          return activeUrl || "";
        };

  const result = await replayWorkflowDeterministic({
    tabId: effectiveTabId,
    steps: sanitizedSteps,
    variables,
    policy,
    workflowName,
    initialUrl: activeUrl || "",
    executeStepFn: executor,
    getTabUrlFn: tabUrlGetter,
    stepTimeoutMs,
    pollIntervalMs,
    signal,
    isStopped: typeof isStopped === "function" ? isStopped : () => Boolean(state?.hubStopped),
    state,
    ctx,
    onProgress: (ev) => {
      onProgress?.(ev);
      if (state) {
        emitWorkflowEvent({
          type: "workflow_replay_progress",
          workflow: workflowName,
          ...ev,
          chat_id: chatId || null,
          tab_id: effectiveTabId ?? null,
        });
      }
    },
  });

  if (result.status === "completed") {
    const secs = (Math.max(1, Number(result.durationMs || 0)) / 1000).toFixed(2);
    const notice = `Workflow "/${workflowName}" completed deterministically (${result.completedSteps}/${sanitizedSteps.length} steps in ${secs}s · 0 LLM tokens).`;
    if (state) {
      emitWorkflowEvent({
        type: "workflow_replay_result",
        workflow: workflowName,
        chat_id: chatId || null,
        tab_id: effectiveTabId ?? null,
        status: "completed",
        completedSteps: result.completedSteps,
        totalSteps: sanitizedSteps.length,
        durationMs: result.durationMs,
        llmTokensUsed: 0,
        notice,
      });
      emitWorkflowEvent({ type: "ui_notice", notice });
    }
    return { ...result, workflow: workflowName, notice, llmDispatched: false };
  }

  if (result.status === "needs_manual_input") {
    const stepLabel = result.step?.label || "secret field";
    const notice =
      result.message ||
      `Workflow "/${workflowName}" paused at step ${result.failedStepIndex + 1} ("${stepLabel}") — enter manually to continue.`;
    if (state) {
      emitWorkflowEvent({
        type: "workflow_replay_result",
        workflow: workflowName,
        chat_id: chatId || null,
        tab_id: effectiveTabId ?? null,
        status: "needs_manual_input",
        completedSteps: result.completedSteps,
        totalSteps: sanitizedSteps.length,
        failedStepIndex: result.failedStepIndex,
        step: result.step,
        notice,
      });
      emitWorkflowEvent({ type: "ui_notice", notice });
    }
    notifyUser("Manual input required", notice);
    return { ...result, workflow: workflowName, notice, llmDispatched: false };
  }

  if (result.aborted || result.status === "aborted") {
    const notice = `Workflow "/${workflowName}" canceled after ${result.completedSteps}/${sanitizedSteps.length} steps.`;
    if (state) {
      emitWorkflowEvent({
        type: "workflow_replay_result",
        workflow: workflowName,
        chat_id: chatId || null,
        tab_id: effectiveTabId ?? null,
        status: "aborted",
        aborted: true,
        completedSteps: result.completedSteps,
        totalSteps: sanitizedSteps.length,
        error: result.error || "Workflow replay canceled",
        notice,
      });
      emitWorkflowEvent({ type: "ui_notice", notice });
    }
    return { ...result, workflow: workflowName, notice, llmDispatched: false };
  }

  if (result.status === "blocked_by_policy") {
    const notice = `Workflow "/${workflowName}" blocked by security policy: ${result.reason}`;
    if (state) {
      emitWorkflowEvent({
        type: "workflow_replay_result",
        workflow: workflowName,
        chat_id: chatId || null,
        tab_id: effectiveTabId ?? null,
        status: "blocked_by_policy",
        completedSteps: result.completedSteps,
        totalSteps: sanitizedSteps.length,
        failedStepIndex: result.failedStepIndex,
        reason: result.reason,
        notice,
      });
      emitWorkflowEvent({ type: "ui_notice", notice });
    }
    return { ...result, workflow: workflowName, notice, llmDispatched: false };
  }

  // status === "needs_llm_heal": hand ONLY the concise healPrompt for remaining steps to the Hub chat turn
  const stepNum = result.failedStepIndex + 1;
  const displayPrompt = result.requiresApproval
    ? `[Workflow /${workflowName} · approval required at step ${stepNum}/${sanitizedSteps.length}]`
    : `[Workflow /${workflowName} · self-healing from step ${stepNum}/${sanitizedSteps.length}]`;
  const healMeta = {
    workflow: workflowName,
    completed_steps: result.completedSteps,
    failed_step_index: result.failedStepIndex,
    total_steps: sanitizedSteps.length,
    reason: result.reason || "",
    requires_approval: Boolean(result.requiresApproval),
  };
  const baseNotice =
    result.completedSteps > 0
      ? `Workflow "/${workflowName}": steps 1..${result.completedSteps} succeeded deterministically; handing steps ${stepNum}..${sanitizedSteps.length} to agent to self-heal.`
      : `Workflow "/${workflowName}": handing steps ${stepNum}..${sanitizedSteps.length} to agent.`;

  // F-N7 / C-P1-3: When invoked via Side Panel command handler (`deferHubDispatch: true`), return
  // the heal payload without sending raw frames so `automation_commands.js` registers SendTracker +
  // optimistic TurnRegistry synchronously BEFORE `hub.send(buildChatSend(...))`.
  if (deferHubDispatch) {
    return {
      ...result,
      workflow: workflowName,
      totalSteps: sanitizedSteps.length,
      tabId: effectiveTabId ?? null,
      healDisplayPrompt: displayPrompt,
      healMeta,
      notice: baseNotice,
      llmDispatched: undefined,
    };
  }

  const { sent, notice: dispatchNotice } = await dispatchToHub({
    prompt: result.healPrompt,
    displayPrompt,
    healMeta,
  });
  const notice = dispatchNotice || baseNotice;
  if (state) {
    emitWorkflowEvent({
      type: "workflow_replay_result",
      workflow: workflowName,
      chat_id: chatId || null,
      tab_id: effectiveTabId ?? null,
      status: "needs_llm_heal",
      completedSteps: result.completedSteps,
      totalSteps: sanitizedSteps.length,
      failedStepIndex: result.failedStepIndex,
      reason: result.reason,
      llmDispatched: sent,
      notice,
    });
    emitWorkflowEvent({ type: "ui_notice", notice });
  }
  return { ...result, workflow: workflowName, notice, llmDispatched: sent };
}
