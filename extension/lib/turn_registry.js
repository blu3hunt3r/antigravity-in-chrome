/**
 * Single authoritative TurnRegistry for Side Panel & scheduled turns.
 *
 * Eliminates dual-write drift between `state.activeTurns` (Map) and the legacy
 * `activeTurnRunning` / `activeTurnId` / `activeTurnChatId` / `activeTurnSessionKey` /
 * `activeTurnTabId` / `activeScheduledTaskName` fields on SW state:
 * - Production code mutates turns exclusively through `getTurnRegistry(state)`.
 * - Legacy `state.activeTurn*` properties are live derived getters (with safe
 *   compatibility setters for existing unit tests) backed directly by `TurnRegistry`.
 */

const _registries = new WeakMap();
const _accessorsAttached = new WeakSet();

const LEGACY_FIELDS = [
  "activeTurnRunning",
  "activeTurnId",
  "activeTurnChatId",
  "activeTurnSessionKey",
  "activeTurnTabId",
  "activeScheduledTaskName",
];

function cleanStr(v, maxLen = 0) {
  if (typeof v !== "string") return null;
  const trimmed = v.trim();
  if (!trimmed) return null;
  return maxLen > 0 ? trimmed.slice(0, maxLen) : trimmed;
}

function cleanTabId(v) {
  return typeof v === "number" && Number.isInteger(v) ? v : null;
}

function canonicalTurnKey(rec) {
  return rec.chatId || rec.turnId || rec.sessionKey || "__default__";
}

function recordChatTabId(state, chatId, tabId) {
  if (!chatId || !Number.isInteger(tabId) || !(state?.chatTurnTabIds instanceof Map)) return;
  if (state.chatTurnTabIds.has(chatId)) state.chatTurnTabIds.delete(chatId);
  state.chatTurnTabIds.set(chatId, tabId);
  while (state.chatTurnTabIds.size > 32) {
    const oldest = state.chatTurnTabIds.keys().next().value;
    state.chatTurnTabIds.delete(oldest);
  }
}

export class TurnRegistry {
  constructor(state) {
    this.state = state;
    if (!(state.activeTurns instanceof Map)) {
      state.activeTurns = new Map();
    }
    this._legacyDraft = null;
    this._reconnectSnapshot = [];
    this._changeListener = null;
  }

  setChangeListener(fn) {
    this._changeListener = typeof fn === "function" ? fn : null;
  }

  _notifyChange({ tabIds = null, full = false, reason = "" } = {}) {
    if (typeof this._changeListener !== "function") return;
    try {
      this._changeListener({ tabIds, full, reason });
    } catch {}
  }

  get map() {
    if (!(this.state.activeTurns instanceof Map)) {
      this.state.activeTurns = new Map();
    }
    return this.state.activeTurns;
  }

  get size() {
    return this.map.size;
  }

  count() {
    return this.map.size;
  }

  hasAny() {
    return this.map.size > 0;
  }

  list() {
    return [...this.map.values()];
  }

  /**
   * Deterministically derive the primary active turn for single-turn legacy views.
   * Prefers the currently viewed `activeChatId`, then `sessionKey`, else most recent entry.
   */
  getPrimary() {
    const m = this.map;
    if (m.size === 0) return null;
    const entries = [...m.values()];
    const activeChatId = this.state?.activeChatId || null;
    const sessionKey = this.state?.sessionKey || null;
    return (
      (activeChatId && entries.find((e) => e?.chatId === activeChatId)) ||
      (sessionKey && entries.find((e) => e?.sessionKey === sessionKey)) ||
      entries[entries.length - 1] ||
      null
    );
  }

  find({ chatId = null, turnId = null, scheduledRunId = null, sessionKey = null, tabId = null } = {}) {
    const m = this.map;
    if (m.size === 0) return null;
    if (chatId) {
      const byChat = m.get(chatId) || [...m.values()].find((r) => r?.chatId === chatId);
      if (byChat) return byChat;
    }
    if (turnId) {
      const byTurn = m.get(turnId) || [...m.values()].find((r) => r?.turnId === turnId);
      if (byTurn) return byTurn;
    }
    if (scheduledRunId) {
      const byRun = m.get(scheduledRunId) || [...m.values()].find((r) => r?.scheduledRunId === scheduledRunId);
      if (byRun) return byRun;
    }
    if (sessionKey) {
      const bySess = m.get(sessionKey) || [...m.values()].find((r) => r?.sessionKey === sessionKey);
      if (bySess) return bySess;
    }
    if (typeof tabId === "number") {
      const byTab = [...m.values()].find((r) => r?.tabId === tabId);
      if (byTab) return byTab;
    }
    if (!chatId && !turnId && !scheduledRunId && !sessionKey && typeof tabId !== "number") {
      return this.getPrimary();
    }
    return null;
  }

  findSessionKeyForChatId(chatId) {
    if (!chatId) return null;
    if (this.state?.sessionChats instanceof Map) {
      for (const [sKey, binding] of this.state.sessionChats.entries()) {
        if (binding?.chatId === chatId) return sKey;
      }
    }
    for (const rec of this.map.values()) {
      if (rec?.chatId === chatId && rec.sessionKey) return rec.sessionKey;
    }
    return null;
  }

  isTabOwned(tabId) {
    if (typeof tabId !== "number") return false;
    for (const rec of this.map.values()) {
      if (rec?.tabId === tabId) return true;
    }
    return false;
  }

  isTabOwnedByOtherChat(tabId, chatId = null) {
    if (typeof tabId !== "number") return false;
    for (const rec of this.map.values()) {
      if (rec?.tabId === tabId && rec?.chatId && rec.chatId !== chatId) return true;
    }
    return false;
  }

  /**
   * Insert or upgrade/merge an active turn record cleanly.
   * Rekeys optimistic `sched_*` / `pending_*` entries into `chatId` once Hub assigns one.
   */
  upsert(entry = {}) {
    const m = this.map;
    const turnId = cleanStr(entry.turnId);
    const chatId = cleanStr(entry.chatId);
    const sessionKey = cleanStr(entry.sessionKey);
    const tabId = cleanTabId(entry.tabId);
    const scheduledRunId = cleanStr(entry.scheduledRunId);
    const scheduledTaskId = cleanStr(entry.scheduledTaskId);
    const scheduledTaskName = cleanStr(entry.scheduledTaskName);
    const startedAtMs = Number(entry.startedAtMs || Date.now());

    let existing = null;
    const affectedTabs = new Set();
    for (const [k, rec] of [...m.entries()]) {
      const matches =
        (turnId && rec?.turnId === turnId) ||
        (chatId && (k === chatId || rec?.chatId === chatId)) ||
        (scheduledRunId && (k === scheduledRunId || rec?.scheduledRunId === scheduledRunId)) ||
        (sessionKey && rec?.sessionKey === sessionKey && (!rec?.chatId || !chatId || rec.chatId === chatId));
      if (matches) {
        if (cleanTabId(rec?.tabId) != null) affectedTabs.add(rec.tabId);
        existing = existing
          ? {
              turnId: existing.turnId || rec?.turnId || null,
              chatId: existing.chatId || rec?.chatId || null,
              sessionKey: existing.sessionKey || rec?.sessionKey || null,
              tabId: cleanTabId(existing.tabId) ?? cleanTabId(rec?.tabId),
              scheduledRunId: existing.scheduledRunId || rec?.scheduledRunId || null,
              scheduledTaskId: existing.scheduledTaskId || rec?.scheduledTaskId || null,
              scheduledTaskName: existing.scheduledTaskName || rec?.scheduledTaskName || null,
              startedAtMs: existing.startedAtMs || rec?.startedAtMs || startedAtMs,
            }
          : rec;
        m.delete(k);
      }
    }

    const merged = {
      turnId: turnId || existing?.turnId || null,
      chatId: chatId || existing?.chatId || null,
      sessionKey: sessionKey || existing?.sessionKey || null,
      tabId: tabId ?? cleanTabId(existing?.tabId),
      scheduledRunId: scheduledRunId || existing?.scheduledRunId || null,
      scheduledTaskId: scheduledTaskId || existing?.scheduledTaskId || null,
      scheduledTaskName: scheduledTaskName || existing?.scheduledTaskName || null,
      startedAtMs: existing?.startedAtMs || startedAtMs,
    };

    this._legacyDraft = null;
    const key = canonicalTurnKey(merged);
    m.set(key, merged);
    if (merged.chatId && merged.tabId != null) {
      recordChatTabId(this.state, merged.chatId, merged.tabId);
    }
    if (merged.tabId != null) affectedTabs.add(merged.tabId);
    if (affectedTabs.size > 0) {
      this._notifyChange({ tabIds: [...affectedTabs], reason: "turn_upsert" });
    }
    return merged;
  }

  /**
   * Remove a finished/canceled turn by explicit identifiers.
   * Never falls back to removing an unrelated turn by `sessionKey` when `turnId`/`chatId`/`scheduledRunId`
   * were supplied and matched nothing.
   */
  remove({ turnId = null, chatId = null, scheduledRunId = null, sessionKey = null, scheduledTaskId = null } = {}) {
    const m = this.map;
    const hasExplicitId = Boolean(turnId || chatId || scheduledRunId);
    let removed = null;
    const affectedTabs = new Set();
    for (const [k, rec] of [...m.entries()]) {
      const match =
        (turnId && rec?.turnId === turnId) ||
        (chatId && (k === chatId || rec?.chatId === chatId)) ||
        (scheduledRunId && (k === scheduledRunId || rec?.scheduledRunId === scheduledRunId)) ||
        (!hasExplicitId && sessionKey && (k === sessionKey || rec?.sessionKey === sessionKey)) ||
        (!hasExplicitId && scheduledTaskId && rec?.scheduledTaskId === scheduledTaskId && !rec?.chatId);
      if (match) {
        if (cleanTabId(rec?.tabId) != null) affectedTabs.add(rec.tabId);
        removed = rec;
        m.delete(k);
      }
    }
    if (m.size === 0) {
      this._legacyDraft = null;
    }
    if (affectedTabs.size > 0) {
      this._notifyChange({ tabIds: [...affectedTabs], reason: "turn_remove" });
    }
    return removed;
  }

  clear({ preserveReconnectCache = false } = {}) {
    const prevTabs = [];
    if (preserveReconnectCache && this.map.size > 0) {
      this._reconnectSnapshot = [...this.map.values()].map((r) => ({ ...r }));
    } else if (!preserveReconnectCache) {
      this._reconnectSnapshot = [];
    }
    for (const rec of this.map.values()) {
      if (cleanTabId(rec?.tabId) != null) prevTabs.push(rec.tabId);
    }
    this.map.clear();
    this._legacyDraft = null;
    if (prevTabs.length > 0) {
      this._notifyChange({ tabIds: prevTabs, reason: "turn_clear" });
    }
  }

  /**
   * Reconcile the authoritative turn set from Hub `auth_ok` / `chat_busy` `running_turns`
   * (or legacy boolean `turn_running`) while preserving local `tabId` and `scheduledTaskId`.
   */
  reconcileFromHub(
    runningTurns,
    {
      turnRunning = null,
      activeChatId = null,
      activeTurnId = null,
      activeTabId = null,
      findSessionKey = null,
      findScheduledRun = null,
    } = {}
  ) {
    const prevTurns = [...this.map.values(), ...this._reconnectSnapshot];
    const prevPrimary = this.getPrimary() || this._reconnectSnapshot[this._reconnectSnapshot.length - 1] || null;
    const prevTabId = cleanTabId(prevPrimary?.tabId);
    const prevChatId = prevPrimary?.chatId || null;
    const prevSessionKey = prevPrimary?.sessionKey || null;
    const resolveSk =
      typeof findSessionKey === "function"
        ? findSessionKey
        : (cid) => this.findSessionKeyForChatId(cid);

    const matchPrev = (tId, cId, schedRunId) =>
      prevTurns.find(
        (p) =>
          (tId && p?.turnId === tId) ||
          (cId && p?.chatId === cId) ||
          (schedRunId && p?.scheduledRunId === schedRunId)
      ) || null;

    this.clear();

    if (Array.isArray(runningTurns)) {
      for (const rt of runningTurns) {
        if (!rt || typeof rt !== "object") continue;
        const cId = cleanStr(rt.chat_id || rt.chatId);
        const tId = cleanStr(rt.turn_id || rt.turnId);
        const schedRunId = cleanStr(rt.scheduled_run_id || rt.scheduledRunId);
        const schedName = cleanStr(rt.scheduled_task || rt.scheduledTaskName);
        const existingTurn = matchPrev(tId, cId, schedRunId);
        const inFlightSched =
          schedRunId && typeof findScheduledRun === "function"
            ? findScheduledRun(schedRunId) || null
            : null;
        const resolvedTabId =
          cleanTabId(rt.tab_id ?? rt.tabId) ??
          cleanTabId(existingTurn?.tabId) ??
          cleanTabId(inFlightSched?.tabId) ??
          (cId && cleanTabId(this.state?.chatTurnTabIds?.get?.(cId))) ??
          (prevTabId != null && (!cId || !prevChatId || prevChatId === cId) ? prevTabId : null);
        this.upsert({
          turnId: tId,
          chatId: cId,
          sessionKey: existingTurn?.sessionKey || resolveSk(cId) || cId || null,
          tabId: resolvedTabId,
          scheduledRunId: schedRunId || existingTurn?.scheduledRunId || null,
          scheduledTaskId:
            existingTurn?.scheduledTaskId ||
            cleanStr(inFlightSched?.taskId) ||
            cleanStr(rt.scheduled_task_id || rt.scheduledTaskId),
          scheduledTaskName: schedName || existingTurn?.scheduledTaskName || cleanStr(inFlightSched?.name) || null,
          startedAtMs: existingTurn?.startedAtMs || Date.now(),
        });
      }
      return this.hasAny();
    }

    if (turnRunning === true) {
      const cId = cleanStr(activeChatId);
      const tId = cleanStr(activeTurnId);
      const existingTurn = matchPrev(tId, cId, null);
      const resolvedTabId =
        cleanTabId(activeTabId) ??
        cleanTabId(existingTurn?.tabId) ??
        (cId && cleanTabId(this.state?.chatTurnTabIds?.get?.(cId))) ??
        prevTabId;
      this.upsert({
        turnId: tId,
        chatId: cId,
        sessionKey: existingTurn?.sessionKey || resolveSk(cId) || prevSessionKey || null,
        tabId: resolvedTabId,
        scheduledRunId: existingTurn?.scheduledRunId || null,
        scheduledTaskId: existingTurn?.scheduledTaskId || null,
        scheduledTaskName: existingTurn?.scheduledTaskName || null,
        startedAtMs: existingTurn?.startedAtMs || Date.now(),
      });
      return true;
    }

    return false;
  }

  /**
   * Update the active tabId for a running turn (or the primary turn when no chatId is supplied).
   */
  setTabId(tabId, { chatId = null, sessionKey = null } = {}) {
    const clean = cleanTabId(tabId);
    const m = this.map;
    if (m.size === 0) return false;
    let updated = false;
    const affectedTabs = new Set();
    if (clean != null) affectedTabs.add(clean);
    if (chatId) {
      const direct = m.get(chatId);
      if (direct) {
        if (cleanTabId(direct.tabId) != null) affectedTabs.add(direct.tabId);
        direct.tabId = clean;
        updated = true;
      }
      for (const rec of m.values()) {
        if (rec?.chatId === chatId) {
          if (cleanTabId(rec.tabId) != null) affectedTabs.add(rec.tabId);
          rec.tabId = clean;
          updated = true;
        }
      }
      if (clean != null) recordChatTabId(this.state, chatId, clean);
      if (updated && affectedTabs.size > 0) {
        this._notifyChange({ tabIds: [...affectedTabs], reason: "turn_set_tab" });
      }
      return updated;
    }
    if (sessionKey) {
      for (const rec of m.values()) {
        if (rec?.sessionKey === sessionKey) {
          if (cleanTabId(rec.tabId) != null) affectedTabs.add(rec.tabId);
          rec.tabId = clean;
          updated = true;
        }
      }
      if (updated) {
        if (affectedTabs.size > 0) {
          this._notifyChange({ tabIds: [...affectedTabs], reason: "turn_set_tab" });
        }
        return true;
      }
    }
    const primary = this.getPrimary();
    if (primary) {
      if (cleanTabId(primary.tabId) != null) affectedTabs.add(primary.tabId);
      primary.tabId = clean;
      if (primary.chatId && clean != null) recordChatTabId(this.state, primary.chatId, clean);
      if (affectedTabs.size > 0) {
        this._notifyChange({ tabIds: [...affectedTabs], reason: "turn_set_tab" });
      }
      return true;
    }
    return false;
  }

  clearTabId(tabId) {
    if (typeof tabId !== "number") return false;
    let cleared = false;
    for (const rec of this.map.values()) {
      if (rec?.tabId === tabId) {
        rec.tabId = null;
        cleared = true;
      }
    }
    if (this._legacyDraft?.tabId === tabId) {
      this._legacyDraft.tabId = null;
      cleared = true;
    }
    if (cleared) {
      this._notifyChange({ tabIds: [tabId], reason: "turn_clear_tab" });
    }
    return cleared;
  }

  replaceTabId(removedTabId, addedTabId) {
    if (typeof removedTabId !== "number" || typeof addedTabId !== "number") return false;
    let replaced = false;
    for (const rec of this.map.values()) {
      if (rec?.tabId === removedTabId) {
        rec.tabId = addedTabId;
        if (rec.chatId) recordChatTabId(this.state, rec.chatId, addedTabId);
        replaced = true;
      }
    }
    if (this._legacyDraft?.tabId === removedTabId) {
      this._legacyDraft.tabId = addedTabId;
      replaced = true;
    }
    if (replaced) {
      this._notifyChange({ tabIds: [removedTabId, addedTabId], reason: "turn_replace_tab" });
    }
    return replaced;
  }

  migrateSessionKey(oldKey, newKey) {
    if (!oldKey || !newKey || oldKey === newKey) return;
    const touchedTabIds = [];
    for (const [k, rec] of [...this.map.entries()]) {
      if (rec && rec.sessionKey === oldKey) {
        const updated = { ...rec, sessionKey: newKey };
        if (typeof updated.tabId === "number") touchedTabIds.push(updated.tabId);
        if (k === oldKey) {
          this.map.delete(oldKey);
          this.map.set(canonicalTurnKey(updated), updated);
        } else {
          this.map.set(k, updated);
        }
      }
    }
    if (this._legacyDraft?.sessionKey === oldKey) {
      this._legacyDraft.sessionKey = newKey;
    }
    if (touchedTabIds.length > 0) {
      this._notifyChange({ tabIds: touchedTabIds, reason: "turn_migrate_session" });
    }
  }

  toHubRunningList() {
    return this.list().map((t) => ({
      turn_id: t.turnId || null,
      chat_id: t.chatId || null,
      tab_id: typeof t.tabId === "number" ? t.tabId : null,
      scheduled_task: t.scheduledTaskName || null,
      scheduled_run_id: t.scheduledRunId || null,
    }));
  }

  exportForStorage() {
    return [...this.map.entries()].slice(-16);
  }

  exportReconnectSnapshotForStorage() {
    if (!Array.isArray(this._reconnectSnapshot) || this._reconnectSnapshot.length === 0) return [];
    return this._reconnectSnapshot.slice(-16).map((rec) => ({
      turnId: cleanStr(rec?.turnId),
      chatId: cleanStr(rec?.chatId),
      sessionKey: cleanStr(rec?.sessionKey),
      tabId: cleanTabId(rec?.tabId),
      scheduledRunId: cleanStr(rec?.scheduledRunId),
      scheduledTaskId: cleanStr(rec?.scheduledTaskId),
      scheduledTaskName: cleanStr(rec?.scheduledTaskName, 64),
      startedAtMs: Number(rec?.startedAtMs || Date.now()),
    }));
  }

  importFromStorage(s) {
    this.clear();
    if (!s || typeof s !== "object") return;
    if (Array.isArray(s.turnReconnectSnapshot) && s.turnReconnectSnapshot.length > 0) {
      this._reconnectSnapshot = s.turnReconnectSnapshot
        .filter((rec) => rec && typeof rec === "object")
        .slice(-16)
        .map((rec) => ({
          turnId: cleanStr(rec.turnId),
          chatId: cleanStr(rec.chatId),
          sessionKey: cleanStr(rec.sessionKey),
          tabId: cleanTabId(rec.tabId),
          scheduledRunId: cleanStr(rec.scheduledRunId),
          scheduledTaskId: cleanStr(rec.scheduledTaskId),
          scheduledTaskName: cleanStr(rec.scheduledTaskName, 64),
          startedAtMs: Number(rec.startedAtMs || Date.now()),
        }));
    }
    if (Array.isArray(s.activeTurns) && s.activeTurns.length > 0) {
      for (const entry of s.activeTurns) {
        if (!Array.isArray(entry) || entry.length < 2) continue;
        const [k, rec] = entry;
        if (typeof k === "string" && k && rec && typeof rec === "object") {
          this.map.set(k, {
            turnId: cleanStr(rec.turnId),
            chatId: cleanStr(rec.chatId),
            sessionKey: cleanStr(rec.sessionKey),
            tabId: cleanTabId(rec.tabId),
            scheduledRunId: cleanStr(rec.scheduledRunId),
            scheduledTaskId: cleanStr(rec.scheduledTaskId),
            scheduledTaskName: cleanStr(rec.scheduledTaskName, 64),
            startedAtMs: Number(rec.startedAtMs || Date.now()),
          });
        }
      }
      return;
    }
    // Backwards-compatible hydration from legacy snapshots without `activeTurns`
    if (s.activeTurnRunning === true) {
      this.upsert({
        turnId: cleanStr(s.activeTurnId),
        chatId: cleanStr(s.activeTurnChatId),
        sessionKey: cleanStr(s.activeTurnSessionKey),
        tabId: cleanTabId(s.activeTurnTabId),
        scheduledTaskName: cleanStr(s.activeScheduledTaskName, 64),
        startedAtMs: Number(s.turnStartedAtMs || Date.now()),
      });
    }
  }

  /**
   * Internal helper used ONLY by legacy compatibility setters on `state.activeTurn*`.
   */
  _setLegacyField(field, value) {
    if (field === "activeTurnRunning") {
      if (!value) {
        this.clear();
      } else if (this.map.size === 0) {
        const draft = this._legacyDraft ? { ...this._legacyDraft } : {};
        this._legacyDraft = null;
        this.upsert(draft);
      }
      return;
    }
    const propMap = {
      activeTurnId: "turnId",
      activeTurnChatId: "chatId",
      activeTurnSessionKey: "sessionKey",
      activeTurnTabId: "tabId",
      activeScheduledTaskName: "scheduledTaskName",
    };
    const prop = propMap[field];
    if (!prop) return;
    const normalized =
      prop === "tabId"
        ? cleanTabId(value)
        : prop === "scheduledTaskName"
          ? cleanStr(value, 64)
          : cleanStr(value);

    const primary = this.getPrimary();
    if (!primary) {
      if (normalized == null) {
        if (this._legacyDraft) delete this._legacyDraft[prop];
      } else {
        this._legacyDraft = { ...(this._legacyDraft || {}), [prop]: normalized };
      }
      return;
    }
    const oldKey = [...this.map.entries()].find(([, rec]) => rec === primary)?.[0] ?? null;
    primary[prop] = normalized;
    const newKey = canonicalTurnKey(primary);
    if (oldKey && oldKey !== newKey) {
      this.map.delete(oldKey);
      this.map.set(newKey, primary);
    }
    if (primary.chatId && primary.tabId != null) {
      recordChatTabId(this.state, primary.chatId, primary.tabId);
    }
    if (prop === "tabId" || prop === "chatId") {
      this._notifyChange({
        ...(typeof primary.tabId === "number" ? { tabIds: [primary.tabId] } : { full: true }),
        reason: `turn_legacy_${field}`,
      });
    }
  }

  _getLegacyField(field) {
    const primary = this.getPrimary();
    if (field === "activeTurnRunning") return this.map.size > 0;
    if (field === "activeTurnId") return primary?.turnId ?? this._legacyDraft?.turnId ?? null;
    if (field === "activeTurnChatId") return primary?.chatId ?? this._legacyDraft?.chatId ?? null;
    if (field === "activeTurnSessionKey") return primary?.sessionKey ?? this._legacyDraft?.sessionKey ?? null;
    if (field === "activeTurnTabId") {
      return typeof primary?.tabId === "number"
        ? primary.tabId
        : typeof this._legacyDraft?.tabId === "number"
          ? this._legacyDraft.tabId
          : null;
    }
    if (field === "activeScheduledTaskName") {
      return primary?.scheduledTaskName ?? this._legacyDraft?.scheduledTaskName ?? null;
    }
    return null;
  }
}

export function attachLegacyTurnAccessors(state) {
  if (!state || typeof state !== "object" || _accessorsAttached.has(state)) return state;
  const reg = getTurnRegistry(state);
  // Seed from any plain fields that existed before attaching accessors
  const preRunning = Boolean(state.activeTurnRunning);
  const preFields = {
    turnId: state.activeTurnId ?? null,
    chatId: state.activeTurnChatId ?? null,
    sessionKey: state.activeTurnSessionKey ?? null,
    tabId: state.activeTurnTabId ?? null,
    scheduledTaskName: state.activeScheduledTaskName ?? null,
  };
  for (const field of LEGACY_FIELDS) {
    Object.defineProperty(state, field, {
      enumerable: true,
      configurable: true,
      get() {
        return getTurnRegistry(this)._getLegacyField(field);
      },
      set(val) {
        getTurnRegistry(this)._setLegacyField(field, val);
      },
    });
  }
  _accessorsAttached.add(state);
  if (preRunning && reg.size === 0) {
    reg.upsert(preFields);
  }
  return state;
}

export function getTurnRegistry(state) {
  if (!state || typeof state !== "object") {
    return new TurnRegistry({ activeTurns: new Map() });
  }
  let reg = _registries.get(state);
  if (!reg) {
    reg = new TurnRegistry(state);
    _registries.set(state, reg);
  }
  return reg;
}
