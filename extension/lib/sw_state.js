/**
 * Service Worker session state, chrome.storage.session persistence, Chrome action badge,
 * notifications, and local chat history cache helpers.
 */

import { MAX_IDB_CHATS, secureStore, unifiedDb } from "./secure_store.js";
import { TabRegistry, getTabRegistry } from "./tab_registry.js";
import { TurnRegistry, attachLegacyTurnAccessors, getTurnRegistry } from "./turn_registry.js";

export { TurnRegistry, getTurnRegistry };

export const MAX_WORKFLOW_STEPS = 60;
export const MAX_EVAL_RESULT_CHARS = 128 * 1024;
export const MAX_SW_SESSION_CLIPBOARD_BYTES = 256 * 1024;

const LRU_CAPS = Object.freeze({
  sessionGroups: 50,
  sessionChats: 50,
  chatTurnTabIds: 32,
  plansByChat: 16,
  inFlightStepsByChat: 16,
  turnCreatedTabsByChat: 16,
  agentClipboards: 64,
  pendingContextPrefills: 32,
});

const swTextEncoder = new TextEncoder();
function approxUtf8Bytes(text) {
  const s = String(text ?? "");
  return /[^\x00-\x7f]/.test(s) ? swTextEncoder.encode(s).length : s.length;
}

class BoundedLruMap extends Map {
  constructor(maxSize) {
    super();
    this.maxSize = Math.max(1, Number(maxSize) || 1);
  }

  set(key, value) {
    if (this.has(key)) {
      this.delete(key);
    }
    super.set(key, value);
    while (this.size > this.maxSize) {
      const oldest = this.keys().next().value;
      this.delete(oldest);
    }
    return this;
  }
}

function pruneMapLru(map, maxSize) {
  if (!(map instanceof Map) || map.size <= maxSize) return;
  while (map.size > maxSize) {
    const oldest = map.keys().next().value;
    map.delete(oldest);
  }
}

function lruMapSet(map, key, value, maxSize) {
  if (!(map instanceof Map)) return;
  if (map.has(key)) map.delete(key);
  map.set(key, value);
  pruneMapLru(map, maxSize);
}

export const SCHEDULE_CADENCE_MINUTES = {
  every_15m: 15,
  hourly: 60,
  daily: 1440,
  weekdays: 1440,
  weekly: 10080,
  monthly: 43200,
  once: 0,
};

export const VALID_SCHEDULE_CADENCES = new Set([
  "every_15m",
  "hourly",
  "daily",
  "weekdays",
  "weekly",
  "monthly",
  "once",
]);

export const BUILTIN_SHORTCUTS = [
  {
    name: "inspect",
    prompt: "Call browser_read_page on the active tab and summarize its key controls, forms, and state.",
  },
  {
    name: "debug",
    prompt:
      "Inspect browser_read_console (errors) and browser_read_network (only_errors=true), inspect any failing response body with browser_read_network_body, and explain the exact root cause.",
  },
  {
    name: "visual",
    prompt:
      "Call browser_take_screenshot on the active tab and inspect layout alignment, contrast, overflow, or broken UI components.",
  },
  {
    name: "forms",
    prompt:
      "Call browser_read_page(interactive_only=true) and list all form fields, validation states, and required inputs without submitting anything.",
  },
  {
    name: "text",
    prompt: "Call browser_get_page_text and give me a concise structured summary of the main content.",
  },
];

export function createSessionKey() {
  return `sess_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
}

export function createSwState() {
  const tabSyncEpoch =
    typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
      ? crypto.randomUUID()
      : `ep_${Date.now()}_${Math.random().toString(36).slice(2, 10)}`;
  const state = {
    tabSyncEpoch,
    tabSyncSeq: 0,
    sidepanelPorts: new Set(),
    portWindowIds: new Map(), // port -> windowId (multi-window targeting)
    portTabIds: new Map(), // port -> tabId (tab-scoped Side Panel isolation)
    portSessionKeys: new Map(), // port -> sessionKey (per-tab/group chat & tab strip scope)
    tabSessionKeys: new Map(), // tabId -> sessionKey (survives panel close & SW restart)
    sessionChats: new BoundedLruMap(LRU_CAPS.sessionChats), // sessionKey -> { chatId, conversationId }
    activeTurnSessionKey: null,
    pendingLoadSessionKeys: new Map(), // chatId -> sessionKey (race-free concurrent history loads)
    pendingTabInitPromises: new Map(), // tabId -> Promise (prevents cold-wake action.onClicked vs onConnect race)
    actionClickedTabs: new Set(), // tabIds mid-action.onClicked init (kept enabled during syncSidepanelScope)
    pendingContextPrefills: new BoundedLruMap(LRU_CAPS.pendingContextPrefills), // tabId -> { prompt, displayPrompt, autoSubmit, source, ts }
    faviconBadgedTabs: new Set(), // tabIds currently showing an injected favicon badge
    audioKeepaliveTabs: new Set(), // tabIds currently running silent background audio keepalive
    emulatedTabs: new Set(), // tabIds with active browser_emulate overrides (auto-reset on turn end)
    autoMutedTabs: new Set(), // synced with cdp.autoMutedTabs for MV3 SW restart survival
    localNetworkGuard: null,
    pendingVoicePorts: new Map(), // request_id -> { port, timer }
    windowGroupLocks: new Map(), // windowId -> Promise chain
    groupingTabIds: new Set(), // tabIds currently mid-chrome.tabs.group() (prevents scope race)
    sidepanelSyncChain: Promise.resolve(),
    hubStatus: { state: "unpaired", detail: "Enter Hub pairing token in Settings", authenticated: false },
    availableModels: [],
    latestPolicyState: null,
    localAllowEvaluateJs: false,
    prevLocalAllowEvaluateJs: undefined,
    pendingApprovals: new Map(),
    hubStopped: false, // Hub emergency-stop latch, synced from auth_ok / stop_state
    agentNotices: new Map(), // code -> latest Hub agent_notice (missing browser tools, no agy sandbox)
    chatTranscript: [],
    chatHistory: [],
    hubHistorySummary: [],
    // Chats deleted here that the Hub has not confirmed yet (sent again after every reconnect)
    pendingChatDeletes: new Set(),
    // Re-check the shown chat against the Hub once after each (re)connect
    reconcileAfterConnect: false,
    refreshChatId: null,
    // The Side Panel port and local state to restore if the Hub refuses the last chat_send
    pendingSend: null,
    pendingSends: new Map(), // sessionKey -> pendingSend snapshot (concurrent multi-tab sends)
    // Wave 3: virtual extension-side clipboard slots & per-session tab workspaces
    agentClipboards: new BoundedLruMap(LRU_CAPS.agentClipboards), // `${scope}:${slot}` -> { text, updatedAt, length }
    sessionWorkspaces: new Map(), // scope -> { groupId, tabIds: Set<number>, createdTabIds: Set<number>, title, color }
    // Wave 3: per-chat concurrent active turns (synced with legacy activeTurn* fields below)
    activeTurns: new Map(), // key (chatId || turnId || sessionKey) -> { turnId, chatId, sessionKey, tabId, scheduledTaskName, startedAtMs }
    chatTurnTabIds: new BoundedLruMap(LRU_CAPS.chatTurnTabIds), // chatId -> last known tabId (survives transient WS reconnects)
    maxConcurrentTurns: 2,
    // The model the user picked (chrome.storage.local "selectedModel"), kept across panel reopen
    // and worker restart (C5)
    selectedModel: null,
    // Scheduled task ids that fired during a running turn and run when it ends (B4)
    queuedScheduleIds: [],
    // A scheduled run being prepared or sent, not yet started by the Hub (B4)
    pendingScheduledRun: null,
    // Sent scheduled runs keyed by unique `runId` until terminal event (survives concurrent/same-named runs & reconnects)
    scheduledRunsInFlight: new Map(),
    activeChatId: null,
    activeConversationId: null,
    activeTurnRunning: false,
    activeTurnId: null,
    activeTurnChatId: null,
    activeTurnTabId: null,
    lastTurnPrompt: "",
    bootstrapDone: false,
    bootstrapReady: Promise.resolve(),
    inFlightSteps: new Map(),
    inFlightStepsByChat: new BoundedLruMap(LRU_CAPS.inFlightStepsByChat), // chatId -> Map<stepKey, stepObj>
    currentPlan: [],
    plansByChat: new BoundedLruMap(LRU_CAPS.plansByChat), // chatId -> Array<planStep>
    recordingActive: false,
    recordingState: { recording: false, frames: 0, last_export: null, recordings: [] },
    siteInstructions: [],
    pageWatchers: [],
    // Enabled by default in real Chrome; left undefined in bare Node unit tests unless explicitly set
    // so resolveHumanMotionMode() keeps existing mocked coordinate tests deterministic.
    humanMotionEnabled:
      typeof process !== "undefined" && Boolean(process?.versions?.node) ? undefined : true,
    semanticMemoryEnabled: true,
    semanticMemories: [],
    workflowRecordingActive: false,
    workflowRecordingName: "",
    recordedWorkflowSteps: [],
    workflowStepLimitReached: false,
    workflowRecordedTabs: new Set(),
    scheduledTasks: [],
    turnStartedAtMs: 0,
    activeScheduledTaskName: null,
    showAgentOverlay: true,
    autoGroupTabs: true,
    autoCloseAgentTabs: true,
    uiTheme: "dark",
    sessionKey: createSessionKey(),
    sessionGroups: new BoundedLruMap(LRU_CAPS.sessionGroups), // sessionKey -> { groupId, windowId, title, color, hex, done }
    sidepanelEnabledTabs: new Set(), // tabIds with tab-scoped Side Panel enabled
    pinnedNonWebSidepanelTabs: new Set(), // non-http(s) tabs (e.g. chrome://) explicitly opened via icon
    antigravityGroupsByWindow: new Map(), // active session windowId -> groupId
    sessionGroupColor: null,
    agentCreatedTabs: new Set(),
    turnCreatedTabs: new Set(),
    turnCreatedTabsByChat: new BoundedLruMap(LRU_CAPS.turnCreatedTabsByChat), // chatId -> Set<tabId>
    agentGroupedTabs: new Set(),
    overlayTabs: new Set(),
    // Chrome tab group ids this extension created. Only these are adopted, ungrouped by STOP / Ungroup, or
    // renamed; a user's own group is never touched, whatever its title (E4). Kept in chrome.storage.local.
    ownedGroupIds: new Set(),
    // Tabs taken out of a group on purpose (browser_tab_group ungroup, Side Panel remove). Auto-grouping
    // leaves them alone until they are grouped again explicitly (T9).
    keepUngroupedTabs: new Set(),
  };
  state.tabRegistry = new TabRegistry(state);
  attachLegacyTurnAccessors(state);
  state.turnRegistry = getTurnRegistry(state);
  return state;
}

const OWNED_GROUP_IDS_KEY = "ownedTabGroupIds";
const MAX_OWNED_GROUP_IDS = 50;

/** Store the ids of the tab groups this extension created (survives a worker restart and an extension reload). */
export function persistOwnedGroupIds(state) {
  try {
    if (!state.ownedGroupIds) return;
    const ids = [...state.ownedGroupIds].slice(-MAX_OWNED_GROUP_IDS);
    if (ids.length < state.ownedGroupIds.size) state.ownedGroupIds = new Set(ids);
    secureStore.set({ [OWNED_GROUP_IDS_KEY]: ids }).catch(() => {});
  } catch {}
}

const PERSIST_COALESCE_MS = 50;
const persistSchedulers = new WeakMap();

function serializeSwSession(state) {
  // Enforce in-memory LRU bounds even if a caller replaced a Map with a plain Map
  pruneMapLru(state.sessionGroups, LRU_CAPS.sessionGroups);
  pruneMapLru(state.sessionChats, LRU_CAPS.sessionChats);
  pruneMapLru(state.chatTurnTabIds, LRU_CAPS.chatTurnTabIds);
  pruneMapLru(state.plansByChat, LRU_CAPS.plansByChat);
  pruneMapLru(state.inFlightStepsByChat, LRU_CAPS.inFlightStepsByChat);
  pruneMapLru(state.turnCreatedTabsByChat, LRU_CAPS.turnCreatedTabsByChat);
  pruneMapLru(state.agentClipboards, LRU_CAPS.agentClipboards);
  pruneMapLru(state.pendingContextPrefills, LRU_CAPS.pendingContextPrefills);

  const autoMutedSource = state.cdp?.autoMutedTabs || state.autoMutedTabs || [];
  const agentClipboards = [];
  let clipboardTotalBytes = 0;
  const rawClipEntries = [...(state.agentClipboards?.entries?.() || [])].slice(-LRU_CAPS.agentClipboards);
  for (let i = rawClipEntries.length - 1; i >= 0; i--) {
    const [k, rec] = rawClipEntries[i];
    if (typeof k !== "string" || !k || !rec || typeof rec !== "object") continue;
    const text = typeof rec.text === "string" ? rec.text.slice(0, 32_000) : "";
    const entry = [
      k,
      {
        text,
        updatedAt: Number(rec.updatedAt || Date.now()),
        length: text.length,
      },
    ];
    const entryBytes = approxUtf8Bytes(k) + approxUtf8Bytes(text) + 64;
    if (clipboardTotalBytes + entryBytes > MAX_SW_SESSION_CLIPBOARD_BYTES) {
      if (agentClipboards.length > 0) break;
      const avail = Math.max(0, MAX_SW_SESSION_CLIPBOARD_BYTES - approxUtf8Bytes(k) - 64);
      if (avail <= 0) continue;
      entry[1].text = text.slice(0, avail);
      entry[1].length = entry[1].text.length;
      clipboardTotalBytes += approxUtf8Bytes(k) + approxUtf8Bytes(entry[1].text) + 64;
      agentClipboards.push(entry);
      break;
    }
    clipboardTotalBytes += entryBytes;
    agentClipboards.push(entry);
  }
  agentClipboards.reverse();
  const sessionWorkspaces = [];
  for (const [scope, ws] of [...(state.sessionWorkspaces?.entries?.() || [])].slice(-32)) {
    if (typeof scope !== "string" || !scope || !ws || typeof ws !== "object") continue;
    const tabIds = [...(ws.tabIds || [])].filter((id) => Number.isInteger(id)).slice(-100);
    const createdTabIds = [...(ws.createdTabIds || [])].filter((id) => Number.isInteger(id)).slice(-100);
    const groupsByWindow = {};
    if (ws.groupsByWindow && typeof ws.groupsByWindow === "object") {
      for (const [wid, gid] of Object.entries(ws.groupsByWindow)) {
        if (Number.isInteger(Number(wid)) && typeof gid === "number" && gid !== -1) {
          groupsByWindow[wid] = gid;
        }
      }
    }
    sessionWorkspaces.push([
      scope,
      {
        groupId: typeof ws.groupId === "number" ? ws.groupId : null,
        windowId: typeof ws.windowId === "number" ? ws.windowId : null,
        groupsByWindow,
        tabIds,
        createdTabIds,
        title: typeof ws.title === "string" ? ws.title.slice(0, 60) : "Antigravity",
        color: typeof ws.color === "string" ? ws.color.slice(0, 32) : "blue",
        ...(typeof ws.lastActivityAt === "number" && Number.isFinite(ws.lastActivityAt)
          ? { lastActivityAt: ws.lastActivityAt }
          : {}),
      },
    ]);
  }
  const inFlightStepsByChat = [];
  for (const [cid, stepMap] of [...(state.inFlightStepsByChat?.entries?.() || [])].slice(-16)) {
    if (typeof cid !== "string" || !cid || !(stepMap instanceof Map)) continue;
    inFlightStepsByChat.push([cid, [...stepMap.entries()].slice(-40)]);
  }
  const plansByChat = [];
  for (const [cid, steps] of [...(state.plansByChat?.entries?.() || [])].slice(-16)) {
    if (typeof cid !== "string" || !cid || !Array.isArray(steps)) continue;
    plansByChat.push([cid, steps.slice(0, 50)]);
  }
  const turnCreatedTabsByChat = [];
  for (const [cid, tabSet] of [...(state.turnCreatedTabsByChat?.entries?.() || [])].slice(-16)) {
    if (typeof cid !== "string" || !cid) continue;
    const ids = [...(tabSet || [])].filter((id) => Number.isInteger(id)).slice(-50);
    if (ids.length > 0) turnCreatedTabsByChat.push([cid, ids]);
  }
  const chatTurnTabIds = [];
  for (const [cid, tid] of [...(state.chatTurnTabIds?.entries?.() || [])].slice(-32)) {
    if (typeof cid === "string" && cid && Number.isInteger(tid)) {
      chatTurnTabIds.push([cid, tid]);
    }
  }
  return {
    sessionKey: state.sessionKey,
    sessionGroups: [...state.sessionGroups.entries()],
    tabSessionKeys: [...(state.tabSessionKeys?.entries?.() || [])].slice(-100),
    sessionChats: [...(state.sessionChats?.entries?.() || [])].slice(-50),
    activeTurnSessionKey: state.activeTurnSessionKey || null,
    sidepanelEnabledTabs: [...state.sidepanelEnabledTabs],
    pinnedNonWebSidepanelTabs: [...state.pinnedNonWebSidepanelTabs],
    antigravityGroupsByWindow: [...state.antigravityGroupsByWindow.entries()],
    sessionGroupColor: state.sessionGroupColor,
    agentCreatedTabs: [...state.agentCreatedTabs],
    turnCreatedTabs: [...state.turnCreatedTabs],
    turnCreatedTabsByChat,
    agentGroupedTabs: [...state.agentGroupedTabs],
    overlayTabs: [...state.overlayTabs],
    keepUngroupedTabs: [...(state.keepUngroupedTabs || [])].slice(-200),
    faviconBadgedTabs: [...(state.faviconBadgedTabs || [])].filter((id) => Number.isInteger(id)).slice(-100),
    audioKeepaliveTabs: [...(state.audioKeepaliveTabs || [])].filter((id) => Number.isInteger(id)).slice(-100),
    emulatedTabs: [...(state.emulatedTabs || [])].filter((id) => Number.isInteger(id)).slice(-100),
    autoMutedTabs: [...autoMutedSource].filter((id) => Number.isInteger(id)).slice(-100),
    agentClipboards,
    sessionWorkspaces,
    workflowRecordingActive: state.workflowRecordingActive,
    workflowRecordingName: state.workflowRecordingName,
    recordedWorkflowSteps: state.recordedWorkflowSteps.slice(0, MAX_WORKFLOW_STEPS),
    workflowStepLimitReached: state.workflowStepLimitReached,
    workflowRecordedTabs: [...state.workflowRecordedTabs],
    activeChatId: state.activeChatId,
    activeConversationId: state.activeConversationId,
    activeTurnRunning: state.activeTurnRunning,
    activeTurnId: state.activeTurnId,
    activeTurnChatId: state.activeTurnChatId,
    activeTurnTabId: state.activeTurnTabId,
    activeTurns: getTurnRegistry(state).exportForStorage(),
    turnReconnectSnapshot: getTurnRegistry(state).exportReconnectSnapshotForStorage(),
    chatTurnTabIds,
    maxConcurrentTurns: Number(state.maxConcurrentTurns || 2),
    turnStartedAtMs: Number(state.turnStartedAtMs || 0),
    currentPlan: Array.isArray(state.currentPlan) ? state.currentPlan.slice(0, 50) : [],
    plansByChat,
    hubStopped: Boolean(state.hubStopped),
    lastTurnPrompt: state.lastTurnPrompt,
    activeScheduledTaskName: state.activeScheduledTaskName,
    queuedScheduleIds: state.queuedScheduleIds.slice(0, 25),
    scheduledRunsInFlight:
      state.scheduledRunsInFlight instanceof Map ? [...state.scheduledRunsInFlight.entries()].slice(-16) : [],
    inFlightSteps: [...state.inFlightSteps.entries()].slice(-40),
    inFlightStepsByChat,
    recordingActive: Boolean(state.recordingActive),
    recordingState: {
      ...(state.recordingState || { frames: 0, last_export: null, recordings: [] }),
      recording: Boolean(state.recordingActive || state.recordingState?.recording),
    },
    siteInstructions: Array.isArray(state.siteInstructions) ? state.siteInstructions.slice(0, 100) : [],
    ...(typeof state.humanMotionEnabled === "boolean"
      ? { humanMotionEnabled: state.humanMotionEnabled }
      : {}),
    semanticMemoryEnabled: state.semanticMemoryEnabled !== false,
    semanticMemories: Array.isArray(state.semanticMemories) ? state.semanticMemories.slice(0, 200) : [],
    ...(state.localNetworkGuard?.exportSnapshot
      ? { localNetworkGuard: state.localNetworkGuard.exportSnapshot() }
      : {}),
    tabRegistryAliases: getTabRegistry(state).exportAliases(),
  };
}

function writeSessionSnapshotToArea(area, state) {
  const swSession = serializeSwSession(state);
  const transcript = Array.isArray(state.chatTranscript) ? state.chatTranscript : [];
  const callSet = (obj) => {
    try {
      return Promise.resolve(area.set(obj));
    } catch (err) {
      return Promise.reject(err);
    }
  };
  // Single atomic storage.session.set in the normal path; on quota failure, fall back to
  // saving compact swSession alone so a huge transcript can never wipe turn/tab metadata.
  return callSet({ swSession, swChatTranscript: transcript.slice(-100) }).catch(() =>
    callSet({ swSession, swChatTranscript: transcript.slice(-20) }).catch(() =>
      callSet({ swSession }).catch(() => {})
    )
  );
}

/**
 * Leading-edge coalescing sequential session writer:
 * - First write when idle (or `{ immediate: true }`) invokes `storage.session.set` synchronously on
 *   entry so callers & unit tests observe persisted state immediately.
 * - Rapid fire-and-forget bursts while a write is in flight are strictly serialized and coalesced
 *   into a single trailing 50ms debounced snapshot write (eliminating last-writer-wins races).
 */
export function persistSessionState(state, { immediate = false } = {}) {
  try {
    const area = chrome.storage?.session;
    if (!area?.set || !state || typeof state !== "object") return Promise.resolve();
    let sched = persistSchedulers.get(state);
    if (!sched || sched.area !== area || sched.setFn !== area.set) {
      if (sched?.timer != null) clearTimeout(sched.timer);
      sched = {
        inFlight: false,
        dirty: false,
        flushImmediate: false,
        timer: null,
        latestState: state,
        area,
        setFn: area.set,
        waiters: [],
      };
      persistSchedulers.set(state, sched);
    }
    sched.latestState = state;
    sched.area = area;
    sched.setFn = area.set;

    const resolveWaiters = (list) => {
      for (const fn of list) {
        try {
          fn();
        } catch {}
      }
    };

    const runFlush = () => {
      if (sched.timer != null) {
        clearTimeout(sched.timer);
        sched.timer = null;
      }
      sched.dirty = false;
      sched.flushImmediate = false;
      sched.inFlight = true;
      const batchWaiters = sched.waiters.splice(0, sched.waiters.length);
      const targetState = sched.latestState;
      const targetArea = sched.area;
      return writeSessionSnapshotToArea(targetArea, targetState).finally(() => {
        sched.inFlight = false;
        resolveWaiters(batchWaiters);
        if (sched.dirty) {
          if (sched.flushImmediate) {
            runFlush();
          } else {
            if (sched.timer != null) clearTimeout(sched.timer);
            sched.timer = setTimeout(() => {
              sched.timer = null;
              if (sched.dirty && !sched.inFlight) runFlush();
            }, PERSIST_COALESCE_MS);
            sched.timer?.unref?.();
          }
        }
      });
    };

    if (immediate) {
      if (!sched.inFlight) {
        return runFlush();
      }
      sched.dirty = true;
      sched.flushImmediate = true;
      return new Promise((resolve) => {
        sched.waiters.push(resolve);
      });
    }

    if (!sched.inFlight && sched.timer == null) {
      return runFlush();
    }

    sched.dirty = true;
    if (!sched.inFlight && sched.timer == null) {
      sched.timer = setTimeout(() => {
        sched.timer = null;
        if (sched.dirty && !sched.inFlight) runFlush();
      }, PERSIST_COALESCE_MS);
      sched.timer?.unref?.();
    }
    return new Promise((resolve) => {
      sched.waiters.push(resolve);
    });
  } catch {
    return Promise.resolve();
  }
}

export async function hydrateSessionState(state, { reconcile = false } = {}) {
  // Owned group ids live in extension-origin IndexedDB (secureStore), so they are known again before
  // any adoption check, even after an extension reload cleared chrome.storage.session (E4)
  try {
    if (state.ownedGroupIds) {
      const stored = await secureStore.get([OWNED_GROUP_IDS_KEY]);
      for (const id of Array.isArray(stored?.[OWNED_GROUP_IDS_KEY]) ? stored[OWNED_GROUP_IDS_KEY] : []) {
        if (Number.isInteger(id) && id !== -1) state.ownedGroupIds.add(id);
      }
    }
  } catch {}
  try {
    if (!chrome.storage?.session?.get) return;
    const res = await chrome.storage.session.get(["swSession", "swChatTranscript"]);
    const s = res?.swSession;
    const storedTranscript = Array.isArray(res?.swChatTranscript)
      ? res.swChatTranscript
      : Array.isArray(s?.chatTranscript)
        ? s.chatTranscript
        : null;
    if (storedTranscript && storedTranscript.length > 0) {
      state.chatTranscript = storedTranscript;
    }
    if (!s || typeof s !== "object") {
      if (reconcile) {
        await getTabRegistry(state).reconcileWithChrome();
      }
      return;
    }
    if (typeof s.sessionKey === "string" && s.sessionKey) {
      state.sessionKey = s.sessionKey;
    }
    if (Array.isArray(s.sessionGroups)) {
      state.sessionGroups.clear();
      for (const [k, rec] of s.sessionGroups) {
        if (typeof k === "string" && rec && typeof rec === "object") {
          state.sessionGroups.set(k, {
            ...rec,
            lastActivityAt:
              typeof rec.lastActivityAt === "number" && Number.isFinite(rec.lastActivityAt)
                ? rec.lastActivityAt
                : Date.now(),
          });
        }
      }
    }
    if (Array.isArray(s.tabSessionKeys) && state.tabSessionKeys) {
      for (const [tid, key] of s.tabSessionKeys) {
        if (typeof tid === "number" && typeof key === "string" && key && !state.tabSessionKeys.has(tid)) {
          state.tabSessionKeys.set(tid, key);
        }
      }
    }
    if (Array.isArray(s.sessionChats) && state.sessionChats) {
      for (const [key, binding] of s.sessionChats) {
        if (typeof key === "string" && key && binding && typeof binding === "object" && !state.sessionChats.has(key)) {
          state.sessionChats.set(key, {
            chatId: typeof binding.chatId === "string" && binding.chatId ? binding.chatId : null,
            conversationId:
              typeof binding.conversationId === "string" && binding.conversationId ? binding.conversationId : null,
          });
        }
      }
    }
    if (Array.isArray(s.sidepanelEnabledTabs)) {
      // Merge rather than clear so synchronous chrome.action.onClicked additions during cold wake are never wiped
      for (const id of s.sidepanelEnabledTabs) state.sidepanelEnabledTabs.add(id);
    }
    if (Array.isArray(s.pinnedNonWebSidepanelTabs)) {
      for (const id of s.pinnedNonWebSidepanelTabs) state.pinnedNonWebSidepanelTabs.add(id);
    }
    if (Array.isArray(s.antigravityGroupsByWindow)) {
      state.antigravityGroupsByWindow.clear();
      for (const [wid, gid] of s.antigravityGroupsByWindow) {
        if (typeof wid === "number" && typeof gid === "number") {
          state.antigravityGroupsByWindow.set(wid, gid);
        }
      }
    }
    if (s.sessionGroupColor && s.sessionGroupColor.name) {
      state.sessionGroupColor = s.sessionGroupColor;
    }
    if (Array.isArray(s.agentCreatedTabs)) {
      state.agentCreatedTabs.clear();
      for (const id of s.agentCreatedTabs) state.agentCreatedTabs.add(id);
    }
    if (Array.isArray(s.turnCreatedTabs)) {
      state.turnCreatedTabs.clear();
      for (const id of s.turnCreatedTabs) state.turnCreatedTabs.add(id);
    }
    if (Array.isArray(s.agentGroupedTabs)) {
      state.agentGroupedTabs.clear();
      for (const id of s.agentGroupedTabs) state.agentGroupedTabs.add(id);
    }
    if (Array.isArray(s.overlayTabs)) {
      state.overlayTabs.clear();
      for (const id of s.overlayTabs) state.overlayTabs.add(id);
    }
    if (Array.isArray(s.keepUngroupedTabs) && state.keepUngroupedTabs) {
      for (const id of s.keepUngroupedTabs) {
        if (Number.isInteger(id)) state.keepUngroupedTabs.add(id);
      }
    }
    if (Array.isArray(s.faviconBadgedTabs) && state.faviconBadgedTabs) {
      state.faviconBadgedTabs.clear();
      for (const id of s.faviconBadgedTabs) {
        if (Number.isInteger(id)) state.faviconBadgedTabs.add(id);
      }
    }
    if (Array.isArray(s.audioKeepaliveTabs) && state.audioKeepaliveTabs) {
      state.audioKeepaliveTabs.clear();
      for (const id of s.audioKeepaliveTabs) {
        if (Number.isInteger(id)) state.audioKeepaliveTabs.add(id);
      }
    }
    if (Array.isArray(s.emulatedTabs) && state.emulatedTabs) {
      state.emulatedTabs.clear();
      for (const id of s.emulatedTabs) {
        if (Number.isInteger(id)) state.emulatedTabs.add(id);
      }
    }
    if (Array.isArray(s.autoMutedTabs)) {
      if (state.autoMutedTabs instanceof Set) state.autoMutedTabs.clear();
      if (state.cdp?.autoMutedTabs instanceof Set) state.cdp.autoMutedTabs.clear();
      for (const id of s.autoMutedTabs) {
        if (Number.isInteger(id)) {
          state.autoMutedTabs?.add?.(id);
          state.cdp?.autoMutedTabs?.add?.(id);
        }
      }
    }
    if (Array.isArray(s.agentClipboards) && state.agentClipboards instanceof Map) {
      state.agentClipboards.clear();
      for (const entry of s.agentClipboards.slice(-64)) {
        if (!Array.isArray(entry) || entry.length < 2) continue;
        const [k, rec] = entry;
        if (typeof k !== "string" || !k || !rec || typeof rec !== "object") continue;
        const text = typeof rec.text === "string" ? rec.text.slice(0, 32_000) : "";
        state.agentClipboards.set(k, {
          text,
          updatedAt: Number(rec.updatedAt || Date.now()),
          length: text.length,
        });
      }
    }
    if (Array.isArray(s.sessionWorkspaces) && state.sessionWorkspaces instanceof Map) {
      state.sessionWorkspaces.clear();
      for (const entry of s.sessionWorkspaces.slice(-32)) {
        if (!Array.isArray(entry) || entry.length < 2) continue;
        const [scope, ws] = entry;
        if (typeof scope !== "string" || !scope || !ws || typeof ws !== "object") continue;
        const tabIds = new Set(
          (Array.isArray(ws.tabIds) ? ws.tabIds : []).filter((id) => Number.isInteger(id))
        );
        const createdTabIds = new Set(
          (Array.isArray(ws.createdTabIds) ? ws.createdTabIds : []).filter((id) => Number.isInteger(id))
        );
        const groupsByWindow = {};
        if (ws.groupsByWindow && typeof ws.groupsByWindow === "object") {
          for (const [wid, gid] of Object.entries(ws.groupsByWindow)) {
            if (Number.isInteger(Number(wid)) && typeof gid === "number" && gid !== -1) {
              groupsByWindow[wid] = gid;
            }
          }
        }
        state.sessionWorkspaces.set(scope, {
          groupId: typeof ws.groupId === "number" ? ws.groupId : null,
          windowId: typeof ws.windowId === "number" ? ws.windowId : null,
          groupsByWindow,
          tabIds,
          createdTabIds,
          title: typeof ws.title === "string" ? ws.title.slice(0, 60) : "Antigravity",
          color: typeof ws.color === "string" ? ws.color.slice(0, 32) : "blue",
          lastActivityAt:
            typeof ws.lastActivityAt === "number" && Number.isFinite(ws.lastActivityAt)
              ? ws.lastActivityAt
              : Date.now(),
        });
      }
    }
    if (Array.isArray(s.turnCreatedTabsByChat) && state.turnCreatedTabsByChat instanceof Map) {
      state.turnCreatedTabsByChat.clear();
      for (const entry of s.turnCreatedTabsByChat.slice(-16)) {
        if (!Array.isArray(entry) || entry.length < 2) continue;
        const [cid, ids] = entry;
        if (typeof cid !== "string" || !cid || !Array.isArray(ids)) continue;
        state.turnCreatedTabsByChat.set(
          cid,
          new Set(ids.filter((id) => Number.isInteger(id)))
        );
      }
    }
    if (Array.isArray(s.chatTurnTabIds) && state.chatTurnTabIds instanceof Map) {
      state.chatTurnTabIds.clear();
      for (const entry of s.chatTurnTabIds.slice(-32)) {
        if (!Array.isArray(entry) || entry.length < 2) continue;
        const [cid, tid] = entry;
        if (typeof cid === "string" && cid && Number.isInteger(tid)) {
          state.chatTurnTabIds.set(cid, tid);
        }
      }
    }
    if (typeof s.workflowRecordingActive === "boolean") {
      state.workflowRecordingActive = s.workflowRecordingActive;
    }
    if (typeof s.workflowRecordingName === "string") {
      state.workflowRecordingName = s.workflowRecordingName;
    }
    if (Array.isArray(s.recordedWorkflowSteps)) {
      state.recordedWorkflowSteps = s.recordedWorkflowSteps.slice(0, MAX_WORKFLOW_STEPS);
    }
    if (typeof s.workflowStepLimitReached === "boolean") {
      state.workflowStepLimitReached = s.workflowStepLimitReached;
    }
    if (Array.isArray(s.workflowRecordedTabs)) {
      state.workflowRecordedTabs.clear();
      for (const id of s.workflowRecordedTabs) state.workflowRecordedTabs.add(id);
    }
    // Pending approvals are deliberately NOT restored: the Hub fails every pending approval when
    // the worker's WebSocket drops (which a worker restart always does), so a stored copy can only
    // be stale. The Hub's auth_ok.pending_approvals list is the only source of truth.
    if (s.activeChatId) state.activeChatId = s.activeChatId;
    if (s.activeConversationId) state.activeConversationId = s.activeConversationId;
    if (typeof s.maxConcurrentTurns === "number" && s.maxConcurrentTurns >= 1) {
      state.maxConcurrentTurns = Math.floor(s.maxConcurrentTurns);
    }
    getTurnRegistry(state).importFromStorage(s);
    if (typeof s.turnStartedAtMs === "number" && Number.isFinite(s.turnStartedAtMs) && state.activeTurnRunning) {
      state.turnStartedAtMs = s.turnStartedAtMs;
    }
    if (Array.isArray(s.currentPlan)) {
      state.currentPlan = s.currentPlan.slice(0, 50);
    }
    if (Array.isArray(s.plansByChat) && state.plansByChat instanceof Map) {
      state.plansByChat.clear();
      for (const entry of s.plansByChat.slice(-16)) {
        if (!Array.isArray(entry) || entry.length < 2) continue;
        const [cid, steps] = entry;
        if (typeof cid === "string" && cid && Array.isArray(steps)) {
          state.plansByChat.set(cid, steps.slice(0, 50));
        }
      }
    }
    if (typeof s.hubStopped === "boolean") {
      state.hubStopped = s.hubStopped;
    }
    if (typeof s.lastTurnPrompt === "string") state.lastTurnPrompt = s.lastTurnPrompt;
    if (Array.isArray(s.queuedScheduleIds)) {
      state.queuedScheduleIds = s.queuedScheduleIds.filter((id) => typeof id === "string" && id).slice(0, 25);
    }
    if (Array.isArray(s.scheduledRunsInFlight)) {
      if (!(state.scheduledRunsInFlight instanceof Map)) {
        state.scheduledRunsInFlight = new Map();
      }
      for (const entry of s.scheduledRunsInFlight.slice(-16)) {
        if (!Array.isArray(entry) || entry.length < 2) continue;
        const [rid, rec] = entry;
        if (typeof rid === "string" && rid && rec && typeof rec === "object" && !state.scheduledRunsInFlight.has(rid)) {
          state.scheduledRunsInFlight.set(rid, { ...rec, runId: rid });
        }
      }
    }
    if (Array.isArray(s.inFlightSteps) && state.activeTurnRunning) {
      state.inFlightSteps = new Map(s.inFlightSteps);
    }
    if (Array.isArray(s.inFlightStepsByChat) && state.inFlightStepsByChat instanceof Map && state.activeTurnRunning) {
      state.inFlightStepsByChat.clear();
      for (const entry of s.inFlightStepsByChat.slice(-16)) {
        if (!Array.isArray(entry) || entry.length < 2) continue;
        const [cid, pairs] = entry;
        if (typeof cid === "string" && cid && Array.isArray(pairs)) {
          state.inFlightStepsByChat.set(cid, new Map(pairs.slice(-40)));
        }
      }
    }
    if (typeof s.recordingActive === "boolean") state.recordingActive = s.recordingActive;
    if (s.recordingState && typeof s.recordingState === "object") {
      const rec = Boolean(s.recordingState.recording || s.recordingActive);
      state.recordingState = {
        recording: rec,
        frames: Number(s.recordingState.frames || 0),
        last_export: s.recordingState.last_export || null,
        recordings: Array.isArray(s.recordingState.recordings) ? s.recordingState.recordings.slice(0, 30) : [],
      };
      state.recordingActive = rec;
    }
    if (Array.isArray(s.siteInstructions)) {
      state.siteInstructions = s.siteInstructions.slice(0, 100);
    }
    if (typeof s.humanMotionEnabled === "boolean") {
      state.humanMotionEnabled = s.humanMotionEnabled;
    }
    if (typeof s.semanticMemoryEnabled === "boolean") {
      state.semanticMemoryEnabled = s.semanticMemoryEnabled;
    }
    if (Array.isArray(s.semanticMemories)) {
      state.semanticMemories = s.semanticMemories.slice(0, 200);
    }
    if (s.localNetworkGuard && state.localNetworkGuard?.importSnapshot) {
      state.localNetworkGuard.importSnapshot(s.localNetworkGuard);
    }
    if (Array.isArray(s.tabRegistryAliases)) {
      getTabRegistry(state).importAliases(s.tabRegistryAliases);
    }
    if (reconcile) {
      await getTabRegistry(state).reconcileWithChrome();
    }
  } catch {}
}

export function notifyUser(title, message, id = null, { requireInteraction = false } = {}) {
  try {
    if (!chrome.notifications?.create) return;
    const notifId = id || `agy_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
    const opts = {
      type: "basic",
      iconUrl: chrome.runtime?.getURL ? chrome.runtime.getURL("icons/icon128.png") : "icons/icon128.png",
      title: String(title || "Antigravity in Chrome").slice(0, 80),
      message: String(message || "").slice(0, 220),
    };
    if (requireInteraction) {
      opts.requireInteraction = true;
    }
    const res = chrome.notifications.create(notifId, opts, () => {
      void chrome.runtime?.lastError;
    });
    if (res && typeof res.catch === "function") {
      res.catch(() => {});
    }
  } catch {}
}

export function clearApprovalNotification(approvalId) {
  try {
    chrome.notifications?.clear?.(`approval_${approvalId}`);
  } catch {}
}

export function clearAllPendingApprovals(state) {
  const hadAny = state.pendingApprovals.size > 0;
  for (const id of state.pendingApprovals.keys()) {
    clearApprovalNotification(id);
  }
  state.pendingApprovals.clear();
  return hadAny;
}

/** Replace the worker's approvals with the Hub's list (auth_ok.pending_approvals), preserving local tab/session metadata. */
export function replacePendingApprovalsFromHub(state, approvals) {
  const next = new Map();
  const turns = getTurnRegistry(state);
  for (const req of Array.isArray(approvals) ? approvals : []) {
    if (req && typeof req.approval_id === "string" && req.approval_id) {
      const prev = state.pendingApprovals?.get?.(req.approval_id) || null;
      const merged = { ...req };
      const turnForChat = req.chat_id ? turns.find({ chatId: req.chat_id }) : null;
      const derivedTabId =
        typeof merged.tab_id === "number"
          ? merged.tab_id
          : typeof prev?.tabId === "number"
            ? prev.tabId
            : typeof prev?.tab_id === "number"
              ? prev.tab_id
              : typeof turnForChat?.tabId === "number"
                ? turnForChat.tabId
                : null;
      const derivedSessionKey =
        (typeof merged.sessionKey === "string" && merged.sessionKey) ||
        (typeof prev?.sessionKey === "string" && prev.sessionKey) ||
        (req.chat_id ? findSessionKeyForChatId(state, req.chat_id) : null) ||
        null;
      if (merged.tab_id == null && typeof derivedTabId === "number") merged.tab_id = derivedTabId;
      if (typeof derivedTabId === "number") merged.tabId = derivedTabId;
      if (derivedSessionKey) merged.sessionKey = derivedSessionKey;
      next.set(req.approval_id, merged);
    }
  }
  const dropped = [];
  for (const id of state.pendingApprovals.keys()) {
    if (!next.has(id)) {
      dropped.push(id);
      clearApprovalNotification(id);
    }
  }
  state.pendingApprovals = next;
  return { dropped, approvals: [...next.values()] };
}

export function parseTabIdFromSenderUrl(url) {
  if (typeof url !== "string" || !url) return null;
  try {
    const parsed = new URL(url);
    const raw = parsed.searchParams.get("tabId");
    if (raw == null || raw === "") return null;
    const num = Number(raw);
    return Number.isInteger(num) && num >= 0 ? num : null;
  } catch {
    return null;
  }
}

export function setSessionChatBinding(state, sessionKey, { chatId = null, conversationId = null } = {}) {
  if (!sessionKey || !state.sessionChats) return;
  lruMapSet(
    state.sessionChats,
    sessionKey,
    {
      chatId: typeof chatId === "string" && chatId ? chatId : null,
      conversationId: typeof conversationId === "string" && conversationId ? conversationId : null,
    },
    LRU_CAPS.sessionChats
  );
}

export function findSessionKeyForChatId(state, chatId) {
  return getTurnRegistry(state).findSessionKeyForChatId(chatId);
}

export function syncLegacyActiveTurnFields(state) {
  const desc = Object.getOwnPropertyDescriptor(state, "activeTurnRunning");
  if (desc && typeof desc.get === "function") return;
  const reg = getTurnRegistry(state);
  const chosen = reg.getPrimary();
  state.activeTurnRunning = reg.hasAny();
  state.activeTurnId = chosen?.turnId || null;
  state.activeTurnChatId = chosen?.chatId || null;
  state.activeTurnSessionKey = chosen?.sessionKey || null;
  state.activeTurnTabId = typeof chosen?.tabId === "number" ? chosen.tabId : null;
  state.activeScheduledTaskName = chosen?.scheduledTaskName || null;
}

export function upsertActiveTurn(state, entry = {}) {
  const merged = getTurnRegistry(state).upsert(entry);
  syncLegacyActiveTurnFields(state);
  return merged;
}

export function clearAgentClipboardScopes(state, scopes = null) {
  if (!(state?.agentClipboards instanceof Map)) return 0;
  if (scopes == null) {
    const n = state.agentClipboards.size;
    state.agentClipboards.clear();
    return n;
  }
  const prefixes = new Set(
    (Array.isArray(scopes) ? scopes : [scopes])
      .filter((s) => typeof s === "string" && s.trim())
      .map((s) => `${s.trim()}:`)
  );
  if (prefixes.size === 0) return 0;
  let removed = 0;
  for (const k of [...state.agentClipboards.keys()]) {
    for (const pre of prefixes) {
      if (k.startsWith(pre)) {
        state.agentClipboards.delete(k);
        removed += 1;
        break;
      }
    }
  }
  return removed;
}

export function setInFlightStepForChat(state, chatId, key, step) {
  const cid = typeof chatId === "string" && chatId ? chatId : null;
  if (cid) {
    if (!(state.inFlightStepsByChat instanceof Map)) {
      state.inFlightStepsByChat = new BoundedLruMap(LRU_CAPS.inFlightStepsByChat);
    }
    let map = state.inFlightStepsByChat.get(cid);
    if (!map) {
      map = new Map();
    }
    map.set(key, step);
    lruMapSet(state.inFlightStepsByChat, cid, map, LRU_CAPS.inFlightStepsByChat);
  }
  if (!cid || cid === state.activeTurnChatId || cid === state.activeChatId || (state.activeTurns?.size || 0) <= 1) {
    state.inFlightSteps.set(key, step);
  }
}

export function getInFlightStepsForChat(state, chatId) {
  const cid = typeof chatId === "string" && chatId ? chatId : null;
  if (cid && state.inFlightStepsByChat instanceof Map && state.inFlightStepsByChat.has(cid)) {
    return [...state.inFlightStepsByChat.get(cid).values()];
  }
  if (!cid || cid === state.activeTurnChatId || cid === state.activeChatId) {
    return [...(state.inFlightSteps?.values?.() || [])];
  }
  return [];
}

export function clearInFlightStepsForChat(state, chatId = null) {
  const cid = typeof chatId === "string" && chatId ? chatId : null;
  if (!cid) {
    state.inFlightSteps?.clear?.();
    state.inFlightStepsByChat?.clear?.();
    return;
  }
  state.inFlightStepsByChat?.delete?.(cid);
  if (!state.activeTurnRunning || cid === state.activeTurnChatId || cid === state.activeChatId) {
    state.inFlightSteps?.clear?.();
  }
}

export function setPlanForChat(state, chatId, steps) {
  const arr = Array.isArray(steps) ? steps.slice(0, 50) : [];
  const cid = typeof chatId === "string" && chatId ? chatId : null;
  if (cid) {
    if (!(state.plansByChat instanceof Map)) {
      state.plansByChat = new BoundedLruMap(LRU_CAPS.plansByChat);
    }
    lruMapSet(state.plansByChat, cid, arr, LRU_CAPS.plansByChat);
  }
  if (!cid || cid === state.activeChatId || cid === state.activeTurnChatId || (state.plansByChat?.size || 0) <= 1) {
    state.currentPlan = arr;
  }
}

export function getPlanForChat(state, chatId) {
  const cid = typeof chatId === "string" && chatId ? chatId : null;
  if (cid && state.plansByChat instanceof Map && state.plansByChat.has(cid)) {
    return state.plansByChat.get(cid) || [];
  }
  if (!cid || cid === state.activeChatId) {
    return Array.isArray(state.currentPlan) ? state.currentPlan : [];
  }
  return [];
}

export function addTurnCreatedTab(state, tabId, chatId = null) {
  if (!Number.isInteger(tabId)) return;
  state.turnCreatedTabs?.add?.(tabId);
  const cid = typeof chatId === "string" && chatId ? chatId : state.activeTurnChatId || null;
  if (cid) {
    if (!(state.turnCreatedTabsByChat instanceof Map)) {
      state.turnCreatedTabsByChat = new BoundedLruMap(LRU_CAPS.turnCreatedTabsByChat);
    }
    let set = state.turnCreatedTabsByChat.get(cid);
    if (!set) {
      set = new Set();
    }
    set.add(tabId);
    lruMapSet(state.turnCreatedTabsByChat, cid, set, LRU_CAPS.turnCreatedTabsByChat);
  }
}

export function clearTurnCreatedTabsForChat(state, chatId = null) {
  const cid = typeof chatId === "string" && chatId ? chatId : null;
  if (!cid) {
    state.turnCreatedTabs?.clear?.();
    state.turnCreatedTabsByChat?.clear?.();
    return;
  }
  const set = state.turnCreatedTabsByChat?.get?.(cid);
  if (set) {
    for (const tid of set) state.turnCreatedTabs?.delete?.(tid);
    state.turnCreatedTabsByChat.delete(cid);
  }
  if (!state.activeTurnRunning) {
    state.turnCreatedTabs?.clear?.();
  }
}

export function removeActiveTurn(
  state,
  { turnId = null, chatId = null, scheduledRunId = null, sessionKey = null, scheduledTaskId = null } = {}
) {
  const removed = getTurnRegistry(state).remove({
    turnId,
    chatId,
    scheduledRunId,
    sessionKey,
    scheduledTaskId,
  });
  syncLegacyActiveTurnFields(state);
  return removed;
}

export function findActiveTurnForSession(
  state,
  { sessionKey = null, chatId = null, turnId = null, scheduledRunId = null } = {}
) {
  const found = getTurnRegistry(state).find({ sessionKey, chatId, turnId, scheduledRunId });
  if (found) return found;
  if (state.activeTurnRunning && (!state.activeTurns || state.activeTurns.size === 0)) {
    const legacy = {
      turnId: state.activeTurnId || null,
      chatId: state.activeTurnChatId || null,
      sessionKey: state.activeTurnSessionKey || null,
      tabId: typeof state.activeTurnTabId === "number" ? state.activeTurnTabId : null,
      scheduledTaskName: state.activeScheduledTaskName || null,
    };
    if (!sessionKey && !chatId) return legacy;
    if (chatId && legacy.chatId && legacy.chatId === chatId) return legacy;
    if (sessionKey && legacy.sessionKey && legacy.sessionKey === sessionKey) return legacy;
    if (!legacy.sessionKey && !legacy.chatId) return legacy;
  }
  return null;
}

export function countActiveTurns(state) {
  const n = getTurnRegistry(state).count();
  if (n > 0) return n;
  return state.activeTurnRunning ? 1 : 0;
}

export function migrateSessionKey(state, oldKey, newKey) {
  if (!oldKey || !newKey || oldKey === newKey) return;
  getTabRegistry(state).alias(oldKey, newKey);
  if (state.sessionChats?.has(oldKey)) {
    const prev = state.sessionChats.get(oldKey);
    if (!state.sessionChats.has(newKey)) {
      state.sessionChats.set(newKey, prev);
    }
    state.sessionChats.delete(oldKey);
  }
  if (state.tabSessionKeys) {
    const reg = getTabRegistry(state);
    for (const [tid, key] of [...state.tabSessionKeys.entries()]) {
      if (key === oldKey) reg.bindTabSession(tid, newKey);
    }
  }
  if (state.portSessionKeys) {
    for (const [port, key] of state.portSessionKeys.entries()) {
      if (key === oldKey) state.portSessionKeys.set(port, newKey);
    }
  }
  getTurnRegistry(state).migrateSessionKey(oldKey, newKey);
  if (state.pendingSends instanceof Map) {
    for (const [k, p] of [...state.pendingSends.entries()]) {
      if (!p) continue;
      if (k === oldKey || p.sessionKey === oldKey) {
        const updated = { ...p, sessionKey: newKey };
        if (k === oldKey) {
          state.pendingSends.delete(oldKey);
          state.pendingSends.set(updated.clientSendId || newKey, updated);
        } else {
          state.pendingSends.set(k, updated);
        }
        if (state.pendingSend === p) {
          state.pendingSend = updated;
        }
      }
    }
  }
  if (state.pendingSend?.sessionKey === oldKey) {
    state.pendingSend = { ...state.pendingSend, sessionKey: newKey };
  }
  if (state.pendingLoadSessionKeys) {
    for (const [cid, key] of state.pendingLoadSessionKeys.entries()) {
      if (key === oldKey) state.pendingLoadSessionKeys.set(cid, newKey);
    }
  }
}

export function getSessionChatSnapshot(state, sessionKey) {
  if (!sessionKey) {
    return {
      chatId: state.activeChatId || null,
      conversationId: state.activeConversationId || null,
      transcript: Array.isArray(state.chatTranscript) ? [...state.chatTranscript] : [],
    };
  }
  const bound = state.sessionChats?.get(sessionKey);
  let chatId = null;
  if (bound !== undefined) {
    chatId = bound?.chatId || null;
  } else if (state.chatHistory?.some?.((c) => c && c.id === sessionKey)) {
    chatId = sessionKey;
  }
  if (chatId && state.pendingChatDeletes?.has(chatId)) {
    chatId = null;
  }
  if (!chatId) {
    const hasOptimisticFirstTurn =
      state.activeTurnRunning &&
      state.activeTurnSessionKey === sessionKey &&
      !state.activeTurnChatId &&
      Array.isArray(state.chatTranscript) &&
      state.chatTranscript.length > 0;
    return {
      chatId: null,
      conversationId: null,
      transcript: hasOptimisticFirstTurn ? [...state.chatTranscript] : [],
    };
  }
  const rec = state.chatHistory?.find?.((c) => c && c.id === chatId) || null;
  const conversationId =
    rec?.conversationId ||
    bound?.conversationId ||
    (state.activeChatId === chatId ? state.activeConversationId : null) ||
    null;
  const recMsgs = Array.isArray(rec?.messages) ? rec.messages : [];
  const activeMatches = state.activeChatId === chatId && Array.isArray(state.chatTranscript);
  const transcript =
    activeMatches && state.chatTranscript.length >= recMsgs.length ? [...state.chatTranscript] : [...recMsgs];
  return { chatId, conversationId, transcript };
}

export function portMatchesSession(state, port, targetSessionKey, { targetChatId = null } = {}) {
  const pKey = state.portSessionKeys?.get(port) || null;
  if (!targetSessionKey && !targetChatId) return true;
  // Unscoped ports (no ?tabId= query param, e.g. legacy global panel or unit tests) follow all sessions.
  if (!pKey) return true;
  if (targetSessionKey && pKey === targetSessionKey) return true;
  if (targetChatId) {
    const pBound = state.sessionChats?.get(pKey);
    if (pBound?.chatId === targetChatId || pKey === targetChatId) return true;
  }
  return false;
}

function dropDeadPort(state, port) {
  state.sidepanelPorts.delete(port);
  state.portWindowIds?.delete(port);
  state.portTabIds?.delete(port);
  state.portSessionKeys?.delete(port);
}

export function broadcastToSessionSidepanels(
  state,
  targetSessionKey,
  msg,
  { excludePort = null, targetChatId = null, otherPortMsg = null } = {}
) {
  for (const port of [...state.sidepanelPorts]) {
    if (port === excludePort) continue;
    const matched = portMatchesSession(state, port, targetSessionKey, { targetChatId });
    const payload = matched ? msg : otherPortMsg;
    if (!payload) continue;
    try {
      port.postMessage(payload);
    } catch {
      dropDeadPort(state, port);
    }
  }
}

export function broadcastToSidepanels(state, msg) {
  for (const port of [...state.sidepanelPorts]) {
    try {
      port.postMessage(msg);
    } catch {
      dropDeadPort(state, port);
    }
  }
}

export function broadcastToOtherSidepanels(state, excludePort, msg) {
  for (const port of [...state.sidepanelPorts]) {
    if (port === excludePort) continue;
    try {
      port.postMessage(msg);
    } catch {
      dropDeadPort(state, port);
    }
  }
}

export function updateBadge(state) {
  if (state.pendingApprovals.size > 0) {
    chrome.action.setBadgeText({ text: String(state.pendingApprovals.size) });
    chrome.action.setBadgeBackgroundColor({ color: "#f59e0b" });
  } else if (state.recordingActive || state.workflowRecordingActive) {
    chrome.action.setBadgeText({ text: "REC" });
    chrome.action.setBadgeBackgroundColor({ color: "#f43f5e" });
  } else if (state.hubStatus.authenticated) {
    chrome.action.setBadgeText({ text: "" });
  } else {
    chrome.action.setBadgeText({ text: "OFF" });
    chrome.action.setBadgeBackgroundColor({ color: "#64748b" });
  }
}

export function getHistorySummary(state) {
  const byId = new Map();
  const seenConvIds = new Set();
  for (const h of state.hubHistorySummary) {
    if (!h || !h.id || state.pendingChatDeletes.has(h.id)) continue;
    byId.set(h.id, h);
    if (h.conversationId) seenConvIds.add(h.conversationId);
  }
  for (const c of state.chatHistory) {
    if (!c || !c.id || byId.has(c.id) || state.pendingChatDeletes.has(c.id)) continue;
    if (c.conversationId && seenConvIds.has(c.conversationId)) continue;
    byId.set(c.id, {
      id: c.id,
      title: c.title || "Untitled chat",
      host: c.host || "",
      conversationId: c.conversationId || null,
      updatedAt: c.updatedAt || c.createdAt || Date.now(),
      messageCount: Array.isArray(c.messages) ? c.messages.length : 0,
      pinned: Boolean(c.pinned),
    });
  }
  return [...byId.values()].sort((a, b) => {
    const ap = Boolean(a.pinned);
    const bp = Boolean(b.pinned);
    if (ap !== bp) return ap ? -1 : 1;
    return (b.updatedAt || 0) - (a.updatedAt || 0);
  });
}

export const MAX_CACHED_CHATS = 50;
export const MAX_IDB_CACHED_CHATS = MAX_IDB_CHATS;

export async function persistChatHistory(state) {
  if (!state.bootstrapDone) await state.bootstrapReady;
  const useIdb = unifiedDb.isIndexedDbBackend();
  const cap = useIdb ? MAX_IDB_CACHED_CHATS : MAX_CACHED_CHATS;
  state.chatHistory.sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
  if (state.chatHistory.length > cap) state.chatHistory = state.chatHistory.slice(0, cap);
  try {
    // Small keys first, so a full cache can never stop deletes or the shown chat from being saved
    await chrome.storage.local.set({
      hubHistorySummary: state.hubHistorySummary.slice(0, 80),
      activeChatId: state.activeChatId,
      pendingChatDeletes: [...state.pendingChatDeletes],
    });
  } catch {}
  if (useIdb) {
    // Real Chrome: store full offline chat history (up to 80 chats) in unified agyDb "chats" store
    // so large transcripts never hit Chrome's 10 MiB chrome.storage.local quota eviction cliff.
    let wroteIdb = false;
    try {
      await unifiedDb.setChatHistory(state.chatHistory);
      wroteIdb = true;
      if (chrome.storage?.local?.remove) {
        await chrome.storage.local.remove("chatHistory").catch(() => {});
      }
    } catch {}
    if (!wroteIdb) {
      let keep = Math.min(state.chatHistory.length, MAX_CACHED_CHATS);
      for (;;) {
        try {
          await chrome.storage.local.set({ chatHistory: state.chatHistory.slice(0, keep) });
          if (keep < state.chatHistory.length) state.chatHistory = state.chatHistory.slice(0, keep);
          break;
        } catch {
          if (keep === 0) break;
          keep = Math.floor(keep / 2);
        }
      }
    }
  } else {
    // Node tests / no-IDB fallback: keep exact chrome.storage.local quota-halving behavior
    let keep = state.chatHistory.length;
    for (;;) {
      try {
        await chrome.storage.local.set({ chatHistory: state.chatHistory.slice(0, keep) });
        if (keep < state.chatHistory.length) state.chatHistory = state.chatHistory.slice(0, keep);
        break;
      } catch {
        if (keep === 0) break;
        keep = Math.floor(keep / 2);
      }
    }
  }
  broadcastToSidepanels(state, {
    type: "history_updated",
    history: getHistorySummary(state),
    activeChatId: state.activeChatId,
  });
}

/**
 * Hydrate offline chat history from unified agyDb `"chats"` store (real Chrome) or
 * `chrome.storage.local` (Node tests / legacy migration). One-shot migrates any legacy
 * `chrome.storage.local.chatHistory` blob into `agyDb` and deletes the local blob.
 */
export async function hydrateChatHistory(state) {
  let stored = {};
  try {
    if (chrome.storage?.local?.get) {
      stored =
        (await chrome.storage.local.get([
          "hubHistorySummary",
          "activeChatId",
          "pendingChatDeletes",
          "chatHistory",
        ])) || {};
    }
  } catch {}

  if (Array.isArray(stored.pendingChatDeletes)) {
    for (const id of stored.pendingChatDeletes) {
      if (typeof id === "string" && id) state.pendingChatDeletes.add(id);
    }
  }
  if (Array.isArray(stored.hubHistorySummary)) {
    state.hubHistorySummary = stored.hubHistorySummary;
  }

  let chats = [];
  if (unifiedDb.isIndexedDbBackend()) {
    try {
      chats = await unifiedDb.getChatHistory();
    } catch {
      chats = [];
    }
    if (chats.length === 0 && Array.isArray(stored.chatHistory) && stored.chatHistory.length > 0) {
      chats = stored.chatHistory.filter((c) => c && typeof c.id === "string" && !state.pendingChatDeletes.has(c.id));
      try {
        await unifiedDb.setChatHistory(chats);
        if (chrome.storage?.local?.remove) {
          await chrome.storage.local.remove("chatHistory").catch(() => {});
        }
      } catch {}
    }
  } else if (Array.isArray(stored.chatHistory)) {
    chats = stored.chatHistory;
  }

  state.chatHistory = chats.filter((c) => c && typeof c.id === "string" && !state.pendingChatDeletes.has(c.id));

  if (stored.activeChatId && state.chatTranscript.length === 0) {
    const found = state.chatHistory.find((c) => c.id === stored.activeChatId);
    if (found) {
      state.activeChatId = found.id;
      state.activeConversationId = found.conversationId || null;
      state.chatTranscript = Array.isArray(found.messages) ? [...found.messages] : [];
    } else {
      state.activeChatId = stored.activeChatId;
    }
  }
  return state.chatHistory;
}

export function upsertLocalChatCache(state, chatObj) {
  if (!chatObj || !chatObj.id) return;
  const idx = state.chatHistory.findIndex((c) => c.id === chatObj.id);
  if (idx >= 0) {
    state.chatHistory[idx] = chatObj;
  } else {
    state.chatHistory.unshift(chatObj);
  }
}

/**
 * Store a chat record pushed by the Hub (chat_record / chat_loaded). The Hub's chats.json is the
 * source of truth: the local cache keeps an exact copy, including paused and streamed-only replies,
 * and the transcript of the shown chat follows it. Returns false for chats deleted here.
 */
export function applyHubChatRecord(state, chat) {
  if (!chat || typeof chat.id !== "string" || !chat.id) return false;
  if (state.pendingChatDeletes.has(chat.id)) return false;
  upsertLocalChatCache(state, chat);
  if (state.sessionChats) {
    for (const [sKey, binding] of state.sessionChats.entries()) {
      if (binding?.chatId === chat.id) {
        state.sessionChats.set(sKey, {
          chatId: chat.id,
          conversationId: chat.conversationId || null,
        });
      }
    }
  }
  if (chat.id === state.activeChatId) {
    state.chatTranscript = Array.isArray(chat.messages) ? [...chat.messages] : [];
    state.activeConversationId = chat.conversationId || null;
  }
  return true;
}

function summaryMatchesRecord(summary, rec) {
  return (
    (summary.updatedAt || 0) === (rec.updatedAt || rec.createdAt || 0) &&
    (summary.messageCount || 0) === (Array.isArray(rec.messages) ? rec.messages.length : 0) &&
    (summary.conversationId || null) === (rec.conversationId || null) &&
    (summary.title || "Untitled chat") === (rec.title || "Untitled chat") &&
    Boolean(summary.pinned) === Boolean(rec.pinned)
  );
}

/**
 * Apply a Hub history list: confirm deletes the Hub has done, hide the ones it has not done yet,
 * and drop cached chats the Hub no longer has or that changed without this cache seeing it.
 * The Hub's own "active chat" is ignored on purpose: it is not the chat the Side Panel shows (C1).
 * Returns the summary of the shown chat when the transcript here is out of date, else null.
 */
export function applyHubHistory(state, history) {
  const list = (Array.isArray(history) ? history : []).filter((h) => h && h.id);
  const hubById = new Map(list.map((h) => [h.id, h]));
  for (const id of [...state.pendingChatDeletes]) {
    if (!hubById.has(id)) state.pendingChatDeletes.delete(id);
  }
  state.hubHistorySummary = list.filter((h) => !state.pendingChatDeletes.has(h.id));
  const hubConvs = new Set(list.map((h) => h.conversationId).filter(Boolean));
  state.chatHistory = state.chatHistory.filter((c) => {
    if (!c || !c.id || state.pendingChatDeletes.has(c.id)) return false;
    const summary = hubById.get(c.id);
    if (summary) return summaryMatchesRecord(summary, c);
    return Boolean(c.conversationId && hubConvs.has(c.conversationId));
  });
  const shown = state.activeChatId ? hubById.get(state.activeChatId) : null;
  if (
    shown &&
    ((shown.messageCount || 0) !== state.chatTranscript.length ||
      (shown.conversationId || null) !== (state.activeConversationId || null))
  ) {
    return shown;
  }
  return null;
}

/**
 * The model the next turn uses, the way the Side Panel picker shows it: the remembered choice if
 * agy still offers it, else the first offered model (C5). Prewarm and scheduled runs use it too, so
 * neither starts agy with another model than the next prompt (which would restart agy).
 */
export function preferredModel(state) {
  const ids = (Array.isArray(state.availableModels) ? state.availableModels : [])
    .map((m) => (m && typeof m.id === "string" ? m.id : ""))
    .filter(Boolean);
  if (state.selectedModel && (ids.length === 0 || ids.includes(state.selectedModel))) return state.selectedModel;
  return ids[0] || null;
}
