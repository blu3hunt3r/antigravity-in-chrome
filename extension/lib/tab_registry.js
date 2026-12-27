/**
 * TabRegistry — single canonical encapsulation layer over extension tab/group ownership state.
 *
 * Design principles:
 *   1. Encapsulation (ZERO dual-write): wraps `sw_state` collections directly so there is
 *      strictly ONE source of truth with 100% persistence compatibility.
 *   2. Principals with aliases: Hub's `policy_source_key` (`args._session_scope`) remains the
 *      sole scope producer. Mid-life rebindings (`sidepanel` -> `sidepanel:chat_<id>`,
 *      `rekeySession`, `migrateSessionKey`, scheduled task runs) are tracked via `alias()`.
 *   3. Table-driven access control: `canAccess(principal, tabObj, op)` with `op` in
 *      `"read" | "act" | "destructive" | "group"` and structured `code: "session_isolation_denied"`.
 *   4. Full Chrome lifecycle hooks (`onTabCreated`, `onTabReplaced`, `onTabWindowChanged`,
 *      `onTabRemoved`, `onGroupRemoved`) + live `reconcileWithChrome()` on Service Worker wake.
 */

import {
  SCHEDULED_SCOPE_PREFIX,
  SIDEPANEL_SOURCE_KEY,
} from "../dist/security_constants.js";
import {
  classifyScopeKey,
  isExternalScopeKey,
  isLegacySessionKey,
  isScheduledScopeKey,
  isSidepanelScopeKey,
  principalKindFromScope,
  scheduledScopeKey,
  sidepanelChatScopeKey,
} from "./scope.js";
import { getTurnRegistry } from "./turn_registry.js";

export {
  classifyScopeKey,
  isExternalScopeKey,
  isLegacySessionKey,
  isScheduledScopeKey,
  isSidepanelScopeKey,
  scheduledScopeKey,
  sidepanelChatScopeKey,
};

function normalizeWorkspaceRecord(rec) {
  if (!rec || typeof rec !== "object") return null;
  if (!(rec.tabIds instanceof Set)) {
    rec.tabIds = new Set(Array.isArray(rec.tabIds) ? rec.tabIds.filter((id) => Number.isInteger(id)) : []);
  }
  if (!(rec.createdTabIds instanceof Set)) {
    rec.createdTabIds = new Set(
      Array.isArray(rec.createdTabIds) ? rec.createdTabIds.filter((id) => Number.isInteger(id)) : []
    );
  }
  if (!rec.groupsByWindow || typeof rec.groupsByWindow !== "object") {
    rec.groupsByWindow = {};
  }
  if (typeof rec.windowId === "number" && typeof rec.groupId === "number" && rec.groupId !== -1) {
    if (rec.groupsByWindow[rec.windowId] == null) {
      rec.groupsByWindow[rec.windowId] = rec.groupId;
    }
  }
  if (typeof rec.lastActivityAt !== "number" || !Number.isFinite(rec.lastActivityAt)) {
    rec.lastActivityAt = Date.now();
  }
  return rec;
}

export class TabRegistry {
  constructor(state) {
    this.state = state;
    /** @type {Map<string, Set<string>>} canonical key -> alias group */
    this.aliasGroups = new Map();
    /** @type {Map<number, Array<{ token: symbol, principal: object, startedAt: number }>>} */
    this.inFlightOpeners = new Map();
    /** @type {((ev: { tabIds?: number[] | null, full?: boolean, reason?: string }) => void) | null} */
    this._ownershipChangeListener = null;
    /** @type {Map<number, number>} tabId -> last known Chrome tabGroupId (for delta owner export) */
    this.tabGroupIds = new Map();
  }

  recordTabGroup(tabId, groupId) {
    if (!Number.isInteger(tabId)) return;
    if (typeof groupId === "number" && groupId !== -1) {
      this.tabGroupIds.set(tabId, groupId);
    } else {
      this.tabGroupIds.delete(tabId);
    }
  }

  /**
   * Register a single listener invoked whenever tab ownership, workspace membership,
   * or principal aliases mutate — so `tab_state_sync` reaches the Hub even when no
   * Chrome `tabs.onUpdated`/`onCreated` event fires.
   */
  setOwnershipChangeListener(fn) {
    this._ownershipChangeListener = typeof fn === "function" ? fn : null;
  }

  _notifyOwnershipChange({ tabIds = null, full = false, reason = "" } = {}) {
    if (typeof this._ownershipChangeListener !== "function") return;
    try {
      this._ownershipChangeListener({ tabIds, full, reason });
    } catch {}
  }

  getWorkspace(scope) {
    if (!scope || !(this.state?.sessionWorkspaces instanceof Map)) return null;
    return normalizeWorkspaceRecord(this.state.sessionWorkspaces.get(scope));
  }

  ensureWorkspace(scope, { color = "blue", title = "Antigravity", windowId = null, groupId = null } = {}) {
    if (!scope) return null;
    if (!(this.state.sessionWorkspaces instanceof Map)) {
      this.state.sessionWorkspaces = new Map();
    }
    let ws = normalizeWorkspaceRecord(this.state.sessionWorkspaces.get(scope));
    if (!ws) {
      ws = {
        groupId: typeof groupId === "number" && groupId !== -1 ? groupId : null,
        windowId: typeof windowId === "number" ? windowId : null,
        groupsByWindow:
          typeof windowId === "number" && typeof groupId === "number" && groupId !== -1
            ? { [windowId]: groupId }
            : {},
        tabIds: new Set(),
        createdTabIds: new Set(),
        title: typeof title === "string" && title ? title.slice(0, 60) : "Antigravity",
        color: typeof color === "string" && color ? color.slice(0, 32) : "blue",
        lastActivityAt: Date.now(),
      };
      this.state.sessionWorkspaces.set(scope, ws);
    }
    return ws;
  }

  touchWorkspace(scopeKey, now = Date.now()) {
    if (typeof scopeKey !== "string" || !scopeKey.trim()) return null;
    const clean = scopeKey.trim();
    const ts = typeof now === "number" && Number.isFinite(now) ? now : Date.now();
    let touched = false;
    const touchScope = (k) => {
      if (this.state?.sessionWorkspaces instanceof Map) {
        const ws = this.getWorkspace(k);
        if (ws) {
          ws.lastActivityAt = ts;
          touched = true;
        }
      }
      if (this.state?.sessionGroups instanceof Map) {
        const sg = this.state.sessionGroups.get(k);
        if (sg && typeof sg === "object") {
          sg.lastActivityAt = ts;
          touched = true;
        }
      }
    };
    touchScope(clean);
    const aliases = this.aliasGroups.get(clean);
    if (aliases instanceof Set) {
      for (const aliasKey of aliases) {
        if (aliasKey === clean) continue;
        touchScope(aliasKey);
      }
    }
    return touched ? ts : null;
  }

  registerWorkspaceTab(
    scope,
    tabId,
    { created = false, windowId = null, groupId = null, color = null, title = null } = {}
  ) {
    if (!scope || !Number.isInteger(tabId)) return null;
    const ws = this.ensureWorkspace(scope, {
      ...(color ? { color } : {}),
      ...(title ? { title } : {}),
      windowId,
      groupId,
    });
    if (!ws) return null;
    ws.tabIds.add(tabId);
    ws.lastActivityAt = Date.now();
    if (created) {
      ws.createdTabIds.add(tabId);
      this.state.agentCreatedTabs?.add?.(tabId);
    }
    if (typeof windowId === "number") ws.windowId = windowId;
    if (typeof groupId === "number" && groupId !== -1) {
      ws.groupId = groupId;
      if (typeof windowId === "number") ws.groupsByWindow[windowId] = groupId;
      this.state.ownedGroupIds?.add?.(groupId);
    }
    this._notifyOwnershipChange({ tabIds: [tabId], reason: "register_workspace_tab" });
    return ws;
  }

  unregisterWorkspaceTab(scope, tabId) {
    if (!scope || !Number.isInteger(tabId)) return false;
    const ws = this.getWorkspace(scope);
    if (!ws) return false;
    const hadTab = ws.tabIds.delete(tabId);
    const hadCreated = ws.createdTabIds.delete(tabId);
    const had = hadTab || hadCreated;
    if (ws.tabIds.size === 0) {
      ws.groupId = null;
      ws.windowId = null;
      ws.groupsByWindow = {};
    }
    if (had) {
      this._notifyOwnershipChange({ tabIds: [tabId], reason: "unregister_workspace_tab" });
    }
    return had;
  }

  setWorkspaceGroup(scope, groupId, { windowId = null, title = null, color = null } = {}) {
    if (!scope || typeof groupId !== "number" || groupId === -1) return null;
    const ws = this.ensureWorkspace(scope, { windowId, groupId, ...(title ? { title } : {}), ...(color ? { color } : {}) });
    if (!ws) return null;
    ws.groupId = groupId;
    ws.lastActivityAt = Date.now();
    if (typeof windowId === "number") {
      ws.windowId = windowId;
      ws.groupsByWindow[windowId] = groupId;
    }
    if (typeof title === "string" && title) ws.title = title.slice(0, 60);
    if (typeof color === "string" && color) ws.color = color.slice(0, 32);
    this.state.ownedGroupIds?.add?.(groupId);
    this._notifyOwnershipChange({ tabIds: [...ws.tabIds], full: ws.tabIds.size === 0, reason: "set_workspace_group" });
    return ws;
  }

  bindTabSession(tabId, sessionKey) {
    if (!Number.isInteger(tabId) || typeof sessionKey !== "string" || !sessionKey.trim()) return false;
    if (!(this.state.tabSessionKeys instanceof Map)) {
      this.state.tabSessionKeys = new Map();
    }
    const clean = sessionKey.trim();
    const prev = this.state.tabSessionKeys.get(tabId);
    if (prev === clean) return false;
    this.state.tabSessionKeys.set(tabId, clean);
    this._notifyOwnershipChange({ tabIds: [tabId], reason: "bind_tab_session" });
    return true;
  }

  unbindTabSession(tabId) {
    if (!Number.isInteger(tabId) || !(this.state.tabSessionKeys instanceof Map)) return false;
    const removed = this.state.tabSessionKeys.delete(tabId);
    if (removed) {
      this._notifyOwnershipChange({ tabIds: [tabId], reason: "unbind_tab_session" });
    }
    return removed;
  }

  /**
   * Link two scope/session keys as aliases of the same logical principal
   * (e.g. session rekey, sidepanel -> sidepanel:chat_<id>, or scheduled task binding).
   */
  alias(keyA, keyB) {
    const a = typeof keyA === "string" ? keyA.trim() : "";
    const b = typeof keyB === "string" ? keyB.trim() : "";
    if (!a || !b || a === b) return;
    const setA = this.aliasGroups.get(a);
    const setB = this.aliasGroups.get(b);
    if (setA && setB) {
      if (setA === setB) return;
      for (const k of setB) {
        setA.add(k);
        this.aliasGroups.set(k, setA);
      }
      this._notifyOwnershipChange({ full: true, reason: "alias" });
      return;
    }
    const merged = setA || setB || new Set();
    merged.add(a);
    merged.add(b);
    this.aliasGroups.set(a, merged);
    this.aliasGroups.set(b, merged);
    this._notifyOwnershipChange({ full: true, reason: "alias" });
  }

  /**
   * Remove a scope/session key from its alias group (e.g. when a scheduled run finishes)
   * so past runs do not accumulate unboundedly or retain equivalence with future runs.
   */
  unalias(key) {
    const k = typeof key === "string" ? key.trim() : "";
    if (!k) return false;
    const set = this.aliasGroups.get(k);
    if (!set) return false;
    set.delete(k);
    this.aliasGroups.delete(k);
    if (set.size <= 1) {
      for (const rem of set) {
        this.aliasGroups.delete(rem);
      }
    }
    this._notifyOwnershipChange({ full: true, reason: "unalias" });
    return true;
  }

  exportAliases() {
    const seen = new Set();
    const groups = [];
    for (const set of this.aliasGroups.values()) {
      if (seen.has(set) || set.size < 2) continue;
      seen.add(set);
      groups.push([...set]);
    }
    return groups.slice(-64);
  }

  importAliases(groups) {
    if (!Array.isArray(groups)) return;
    for (const group of groups.slice(-64)) {
      if (!Array.isArray(group) || group.length < 2) continue;
      const first = typeof group[0] === "string" ? group[0].trim() : "";
      if (!first) continue;
      for (let i = 1; i < group.length; i += 1) {
        this.alias(first, group[i]);
      }
    }
  }

  areScopesEquivalent(scopeA, scopeB) {
    if (!scopeA || !scopeB) return false;
    if (scopeA === scopeB) return true;
    const setA = this.aliasGroups.get(scopeA);
    return Boolean(setA && setA.has(scopeB));
  }

  /**
   * Build a Principal view from Hub-resolved `scope` (`args._session_scope`) + call metadata.
   * Does NOT invent a second scope parser; consumes Hub's scope string verbatim.
   */
  resolvePrincipal({ scope = null, source = null, chatId = null, sessionKey = null } = {}) {
    const cleanScope = typeof scope === "string" && scope.trim() ? scope.trim() : null;
    const cleanSource = source === "sidepanel" || source === "mcp" || source === "sdk" ? source : null;
    const isExternal = cleanSource === "mcp" || cleanSource === "sdk";
    const cleanChatId = !isExternal && typeof chatId === "string" && chatId.trim() ? chatId.trim() : null;
    const cleanSessionKey = typeof sessionKey === "string" && sessionKey.trim() ? sessionKey.trim() : null;

    const kind = principalKindFromScope(cleanScope, cleanSource);

    const aliases = new Set();
    for (const k of [cleanScope, cleanSessionKey]) {
      if (!k) continue;
      aliases.add(k);
      const grp = this.aliasGroups.get(k);
      if (grp) {
        for (const a of grp) aliases.add(a);
      }
    }

    return {
      id: cleanScope || cleanSessionKey || cleanSource || "anonymous",
      kind,
      source: cleanSource,
      isExternal,
      scope: cleanScope,
      chatId: cleanChatId,
      sessionKey: cleanSessionKey,
      aliases,
    };
  }

  findWorkspaceScopeByTabId(tabId) {
    if (!Number.isInteger(tabId) || !(this.state?.sessionWorkspaces instanceof Map)) return null;
    for (const [scope, rec] of this.state.sessionWorkspaces.entries()) {
      if (!rec) continue;
      if (rec.tabIds instanceof Set && rec.tabIds.has(tabId)) return scope;
      if (rec.createdTabIds instanceof Set && rec.createdTabIds.has(tabId)) return scope;
    }
    return null;
  }

  findWorkspaceScopeByGroupId(groupId) {
    if (typeof groupId !== "number" || groupId === -1 || !(this.state?.sessionWorkspaces instanceof Map)) {
      return null;
    }
    for (const [scope, rec] of this.state.sessionWorkspaces.entries()) {
      if (!rec) continue;
      if (rec.groupId === groupId) return scope;
      if (rec.groupsByWindow && typeof rec.groupsByWindow === "object") {
        for (const gid of Object.values(rec.groupsByWindow)) {
          if (gid === groupId) return scope;
        }
      }
    }
    return null;
  }

  findSessionKeyByGroupId(groupId) {
    if (typeof groupId !== "number" || groupId === -1 || !(this.state?.sessionGroups instanceof Map)) {
      return null;
    }
    for (const [sKey, rec] of this.state.sessionGroups.entries()) {
      if (!rec) continue;
      if (rec.groupId === groupId) return sKey;
      if (rec.groupsByWindow && typeof rec.groupsByWindow === "object") {
        for (const gid of Object.values(rec.groupsByWindow)) {
          if (gid === groupId) return sKey;
        }
      }
    }
    return null;
  }

  isOwnedByActiveSidepanelTurn(tabId) {
    if (!Number.isInteger(tabId) || !this.state) return false;
    if (this.state.activeTurnRunning && this.state.activeTurnTabId === tabId) return true;
    if (this.state.turnCreatedTabs?.has?.(tabId)) return true;
    if (this.state.activeTurns instanceof Map) {
      for (const t of this.state.activeTurns.values()) {
        if (t && t.tabId === tabId) return true;
      }
    }
    if (this.state.turnCreatedTabsByChat instanceof Map) {
      for (const set of this.state.turnCreatedTabsByChat.values()) {
        if (set?.has?.(tabId)) return true;
      }
    }
    return false;
  }

  isOwnedByOtherActiveSidepanelChat(principal, tabId) {
    if (!principal || principal.isExternal || !principal.chatId || !Number.isInteger(tabId)) return false;
    if (this.state?.activeTurns instanceof Map) {
      for (const t of this.state.activeTurns.values()) {
        if (t && t.chatId && t.chatId !== principal.chatId && t.tabId === tabId) return true;
      }
    }
    if (this.state?.turnCreatedTabsByChat instanceof Map) {
      for (const [cid, set] of this.state.turnCreatedTabsByChat.entries()) {
        if (cid && cid !== principal.chatId && set?.has?.(tabId)) return true;
      }
    }
    return false;
  }

  isOwnedBySidepanelSession(tabId, tabGroupId = -1) {
    if (!Number.isInteger(tabId) || !this.state) return false;
    if (this.state.tabSessionKeys?.has?.(tabId)) return true;
    if (typeof tabGroupId === "number" && tabGroupId !== -1 && this.findSessionKeyByGroupId(tabGroupId)) {
      return true;
    }
    return this.isOwnedByActiveSidepanelTurn(tabId);
  }

  findOtherWorkspaceOwner(principal, tabId, tabGroupId = -1) {
    const wsOwner = this.findWorkspaceScopeByTabId(tabId) || this.findWorkspaceScopeByGroupId(tabGroupId) || null;
    if (!wsOwner) return null;
    if (principal?.scope) {
      return this.areScopesEquivalent(wsOwner, principal.scope) ? null : wsOwner;
    }
    if (principal?.aliases?.has(wsOwner)) return null;
    if (principal?.source === "sidepanel") {
      return isExternalScopeKey(wsOwner) ? wsOwner : null;
    }
    if (principal?.isExternal) {
      return isExternalScopeKey(wsOwner) ? wsOwner : null;
    }
    return null;
  }

  /**
   * Table-driven access check matching the Phase 0 characterization matrix.
   *
   * @param {object} principal - Result of `resolvePrincipal(...)`
   * @param {{ id: number, groupId?: number } | null} tabObj
   * @param {"read" | "act" | "destructive" | "group"} op
   * @param {string} [toolName]
   * @returns {{ allowed: true } | { allowed: false, code: string, owner?: string, message: string }}
   */
  canAccess(principal, tabObj, op = "read", toolName = "tool") {
    if (!tabObj || typeof tabObj.id !== "number") return { allowed: true };
    const destructiveOrGroup = op === "destructive" || op === "group";
    const otherWs = this.findOtherWorkspaceOwner(principal, tabObj.id, tabObj.groupId);
    if (otherWs) {
      return {
        allowed: false,
        code: "session_isolation_denied",
        owner: otherWs,
        message: `Session isolation blocked ${toolName} on tab ${tabObj.id}: tab belongs to another Antigravity session (${otherWs}).`,
      };
    }
    if (principal?.isExternal) {
      const blockedBySidepanel = destructiveOrGroup
        ? this.isOwnedBySidepanelSession(tabObj.id, tabObj.groupId)
        : this.isOwnedByActiveSidepanelTurn(tabObj.id);
      if (blockedBySidepanel) {
        return {
          allowed: false,
          code: "session_isolation_denied",
          owner: "sidepanel",
          message: `Session isolation blocked ${toolName} on tab ${tabObj.id}: tab belongs to a Side Panel session.`,
        };
      }
    } else if (this.isOwnedByOtherActiveSidepanelChat(principal, tabObj.id)) {
      return {
        allowed: false,
        code: "session_isolation_denied",
        owner: "sidepanel:other_chat",
        message: `Session isolation blocked ${toolName} on tab ${tabObj.id}: tab belongs to another active Side Panel chat.`,
      };
    }
    return { allowed: true };
  }

  /**
   * Return the canonical extension-authoritative owner scope string for a tab
   * (used by `tab_state_sync` so the Hub cache always knows who owns each tab).
   */
  getTabOwnerScope(tabId, tabGroupId = -1) {
    const effectiveGroupId =
      typeof tabGroupId === "number" && tabGroupId !== -1
        ? tabGroupId
        : (this.tabGroupIds.get(tabId) ?? -1);
    const wsOwner = this.findWorkspaceScopeByTabId(tabId) || this.findWorkspaceScopeByGroupId(effectiveGroupId);
    if (wsOwner) {
      if (isScheduledScopeKey(wsOwner)) {
        const suffix = wsOwner.slice(SCHEDULED_SCOPE_PREFIX.length);
        // Prefer the active turn matching this exact tabId first, then exact scheduledRunId,
        // then legacy taskId (so two concurrent runs of one task never steal each other's owner).
        if (this.state?.activeTurns instanceof Map) {
          const turns = [...this.state.activeTurns.values()];
          const byTab = turns.find((t) => t && t.tabId === tabId && t.chatId);
          if (byTab) return sidepanelChatScopeKey(byTab.chatId);
          const byRun = turns.find((t) => t && t.scheduledRunId === suffix && t.chatId);
          if (byRun) return sidepanelChatScopeKey(byRun.chatId);
          for (const t of turns.reverse()) {
            if (t && t.scheduledTaskId === suffix && t.chatId) {
              return sidepanelChatScopeKey(t.chatId);
            }
          }
        }
        const grp = this.aliasGroups.get(wsOwner);
        if (grp) {
          const candidates = [...grp].filter((a) => isSidepanelScopeKey(a) && a !== SIDEPANEL_SOURCE_KEY);
          if (candidates.length > 0) return candidates[candidates.length - 1];
        }
      }
      return wsOwner;
    }
    if (this.state?.activeTurns instanceof Map) {
      for (const t of this.state.activeTurns.values()) {
        if (t && t.tabId === tabId && t.chatId) return sidepanelChatScopeKey(t.chatId);
      }
    }
    const sk = this.state?.tabSessionKeys?.get?.(tabId) || this.findSessionKeyByGroupId(effectiveGroupId);
    if (sk) {
      if (isLegacySessionKey(sk)) {
        const boundChatId = this.state?.sessionChats?.get?.(sk)?.chatId || null;
        return boundChatId ? sidepanelChatScopeKey(boundChatId) : sk;
      }
      return sidepanelChatScopeKey(sk);
    }
    return null;
  }

  /**
   * Export `{ [tabId]: ownerScope | null }` for Hub `tab_state_sync`.
   * When `tabIds` is supplied, emits exact deltas (including `null` for unowned tabs so Hub clears stale pins).
   */
  exportTabOwners(tabIds = null) {
    const out = {};
    if (Array.isArray(tabIds)) {
      for (const tid of tabIds) {
        if (!Number.isInteger(tid)) continue;
        out[tid] = this.getTabOwnerScope(tid) ?? null;
      }
      return out;
    }
    const seen = new Set();
    if (this.state?.sessionWorkspaces instanceof Map) {
      for (const ws of this.state.sessionWorkspaces.values()) {
        if (!ws) continue;
        if (ws.tabIds instanceof Set) for (const tid of ws.tabIds) if (Number.isInteger(tid)) seen.add(tid);
        if (ws.createdTabIds instanceof Set) for (const tid of ws.createdTabIds) if (Number.isInteger(tid)) seen.add(tid);
      }
    }
    if (this.state?.tabSessionKeys instanceof Map) {
      for (const tid of this.state.tabSessionKeys.keys()) if (Number.isInteger(tid)) seen.add(tid);
    }
    if (this.state?.activeTurns instanceof Map) {
      for (const t of this.state.activeTurns.values()) if (Number.isInteger(t?.tabId)) seen.add(t.tabId);
    }
    if (this.tabGroupIds instanceof Map) {
      for (const tid of this.tabGroupIds.keys()) if (Number.isInteger(tid)) seen.add(tid);
    }
    for (const tid of seen) {
      const owner = this.getTabOwnerScope(tid);
      if (owner) out[tid] = owner;
    }
    return out;
  }

  /**
   * Record an in-flight tool execution on `openerTabId` so `onTabCreated` only
   * inherits ownership for tabs genuinely spawned during that principal's action.
   */
  trackInFlightOpener(openerTabId, principal) {
    if (!Number.isInteger(openerTabId) || !principal) return null;
    const token = Symbol("inflight_opener");
    let list = this.inFlightOpeners.get(openerTabId);
    if (!list) {
      list = [];
      this.inFlightOpeners.set(openerTabId, list);
    }
    list.push({ token, principal, startedAt: Date.now() });
    return token;
  }

  releaseInFlightOpener(openerTabId, token) {
    if (!Number.isInteger(openerTabId) || !token) return;
    const list = this.inFlightOpeners.get(openerTabId);
    if (!list) return;
    const next = list.filter((e) => e.token !== token);
    if (next.length === 0) this.inFlightOpeners.delete(openerTabId);
    else this.inFlightOpeners.set(openerTabId, next);
  }

  /**
   * Register a scheduled task's isolated tab in `sessionWorkspaces` under `scheduled:<taskId>`
   * and alias it to the scheduled run's execution scope/chatId so the task owns its tab
   * exclusively while never locking itself out.
   */
  registerScheduledTab(taskId, tabId, { groupId = null, windowId = null, title = "", runScope = null, runId = null } = {}) {
    const scopeId = runId || taskId;
    if (!scopeId || !Number.isInteger(tabId)) return null;
    const scope = scheduledScopeKey(scopeId);
    this.registerWorkspaceTab(scope, tabId, {
      created: true,
      windowId,
      groupId,
      title: title || `Scheduled · ${String(taskId || scopeId).slice(0, 16)}`,
      color: "purple",
    });
    if (runScope) this.alias(scope, runScope);
    return scope;
  }

  unregisterScheduledTab(taskOrRunId, tabId) {
    if (!taskOrRunId) return;
    const scope = scheduledScopeKey(taskOrRunId);
    if (Number.isInteger(tabId)) {
      this.unregisterWorkspaceTab(scope, tabId);
    }
    const ws = this.getWorkspace(scope);
    if (ws && (ws.tabIds?.size || 0) === 0 && (ws.createdTabIds?.size || 0) === 0) {
      this.removeScheduledWorkspace(scope);
    }
    if (Number.isInteger(tabId)) {
      this.onTabRemoved(tabId);
    }
  }

  /**
   * Unalias and remove a scheduled workspace scope once its run ends or is swept.
   */
  removeScheduledWorkspace(taskOrRunId) {
    if (!taskOrRunId) return false;
    const scope = scheduledScopeKey(taskOrRunId);
    const ws = this.getWorkspace(scope);
    const affectedTabIds = ws
      ? [...new Set([...(ws.tabIds || []), ...(ws.createdTabIds || [])])].filter((id) => Number.isInteger(id))
      : [];
    const existed = Boolean(this.state.sessionWorkspaces?.delete?.(scope));
    this.unalias(scope);
    if (existed) {
      this._notifyOwnershipChange({
        ...(affectedTabIds.length > 0 ? { tabIds: affectedTabIds } : {}),
        full: true,
        reason: "remove_scheduled_workspace",
      });
    }
    return existed;
  }

  /**
   * Lifecycle hook: `chrome.tabs.onCreated`.
   * Inherits ownership ONLY when `tab.openerTabId` has an active in-flight principal call.
   */
  onTabCreated(tab) {
    if (!tab || !Number.isInteger(tab.id) || !Number.isInteger(tab.openerTabId)) return false;
    const list = this.inFlightOpeners.get(tab.openerTabId);
    if (!list || list.length === 0) return false;
    // Prune stale entries older than 30s
    const now = Date.now();
    const fresh = list.filter((e) => now - e.startedAt < 30_000);
    if (fresh.length === 0) {
      this.inFlightOpeners.delete(tab.openerTabId);
      return false;
    }
    const { principal } = fresh[fresh.length - 1];
    const openerWsScope = this.findWorkspaceScopeByTabId(tab.openerTabId);
    const scheduledScope =
      (principal.scope && isScheduledScopeKey(principal.scope) ? principal.scope : null) ||
      (openerWsScope && isScheduledScopeKey(openerWsScope) ? openerWsScope : null);
    if (scheduledScope) {
      this.registerWorkspaceTab(scheduledScope, tab.id, {
        created: true,
        windowId: typeof tab.windowId === "number" ? tab.windowId : null,
      });
      return true;
    }
    if (principal.isExternal && principal.scope) {
      this.registerWorkspaceTab(principal.scope, tab.id, {
        created: true,
        windowId: typeof tab.windowId === "number" ? tab.windowId : null,
      });
      return true;
    }
    if (!principal.isExternal) {
      this.state.agentCreatedTabs?.add?.(tab.id);
      this.state.turnCreatedTabs?.add?.(tab.id);
      const cid = principal.chatId || this.state.activeTurnChatId;
      if (cid && this.state.turnCreatedTabsByChat instanceof Map) {
        let set = this.state.turnCreatedTabsByChat.get(cid);
        if (!set) {
          set = new Set();
          this.state.turnCreatedTabsByChat.set(cid, set);
        }
        set.add(tab.id);
      }
      const ownerSk = this.state.tabSessionKeys?.get?.(tab.openerTabId) || principal.sessionKey || this.state.sessionKey;
      if (ownerSk) {
        this.bindTabSession(tab.id, ownerSk);
      }
      return true;
    }
    return false;
  }

  /**
   * Lifecycle hook: `chrome.tabs.onReplaced(addedTabId, removedTabId)` (prerender swap / discard replace).
   * Transfers all ownership, turn, and workspace bindings atomically from `removedTabId` to `addedTabId`.
   */
  onTabReplaced(addedTabId, removedTabId) {
    if (!Number.isInteger(addedTabId) || !Number.isInteger(removedTabId) || addedTabId === removedTabId) return;
    const s = this.state;
    if (!s) return;
    const swapSet = (set) => {
      if (set instanceof Set && set.has(removedTabId)) {
        set.delete(removedTabId);
        set.add(addedTabId);
      }
    };
    swapSet(s.agentCreatedTabs);
    swapSet(s.agentGroupedTabs);
    swapSet(s.turnCreatedTabs);
    swapSet(s.keepUngroupedTabs);
    swapSet(s.pinnedNonWebSidepanelTabs);
    swapSet(s.overlayTabs);
    swapSet(s.emulatedTabs);
    if (s.turnCreatedTabsByChat instanceof Map) {
      for (const set of s.turnCreatedTabsByChat.values()) swapSet(set);
    }
    if (s.tabSessionKeys instanceof Map && s.tabSessionKeys.has(removedTabId)) {
      const sk = s.tabSessionKeys.get(removedTabId);
      this.unbindTabSession(removedTabId);
      if (sk) this.bindTabSession(addedTabId, sk);
    }
    if (this.tabGroupIds.has(removedTabId)) {
      const gid = this.tabGroupIds.get(removedTabId);
      this.tabGroupIds.delete(removedTabId);
      if (typeof gid === "number" && gid !== -1) this.tabGroupIds.set(addedTabId, gid);
    }
    if (s.sessionWorkspaces instanceof Map) {
      for (const ws of s.sessionWorkspaces.values()) {
        if (!ws) continue;
        swapSet(ws.tabIds);
        swapSet(ws.createdTabIds);
      }
    }
    getTurnRegistry(s).replaceTabId(removedTabId, addedTabId);
    if (s.portTabIds instanceof Map) {
      for (const [port, tid] of s.portTabIds.entries()) {
        if (tid === removedTabId) s.portTabIds.set(port, addedTabId);
      }
    }
    this._notifyOwnershipChange({ tabIds: [removedTabId, addedTabId], reason: "tab_replaced" });
  }

  /**
   * Lifecycle hook: `chrome.tabs.onAttached` / `onDetached` (tab dragged across Chrome windows).
   */
  onTabWindowChanged(tabId, newWindowId) {
    if (!Number.isInteger(tabId) || typeof newWindowId !== "number") return;
    const wsScope = this.findWorkspaceScopeByTabId(tabId);
    if (wsScope && this.state?.sessionWorkspaces instanceof Map) {
      const ws = normalizeWorkspaceRecord(this.state.sessionWorkspaces.get(wsScope));
      if (ws) {
        ws.windowId = newWindowId;
      }
    }
  }

  /**
   * Lifecycle hook: `chrome.tabs.onRemoved`.
   * Single atomic pruner across every tab-keyed collection in `sw_state`.
   */
  onTabRemoved(tabId) {
    if (!Number.isInteger(tabId) || !this.state) return;
    const s = this.state;
    this.inFlightOpeners.delete(tabId);
    this.tabGroupIds.delete(tabId);
    s.agentCreatedTabs?.delete?.(tabId);
    s.agentGroupedTabs?.delete?.(tabId);
    s.turnCreatedTabs?.delete?.(tabId);
    s.keepUngroupedTabs?.delete?.(tabId);
    s.pinnedNonWebSidepanelTabs?.delete?.(tabId);
    s.overlayTabs?.delete?.(tabId);
    s.emulatedTabs?.delete?.(tabId);
    s.tabSessionKeys?.delete?.(tabId);
    if (s.turnCreatedTabsByChat instanceof Map) {
      for (const set of s.turnCreatedTabsByChat.values()) set?.delete?.(tabId);
    }
    if (s.sessionWorkspaces instanceof Map) {
      for (const ws of s.sessionWorkspaces.values()) {
        if (!ws) continue;
        ws.tabIds?.delete?.(tabId);
        ws.createdTabIds?.delete?.(tabId);
        if (ws.tabIds instanceof Set && ws.tabIds.size === 0) {
          ws.groupId = null;
          ws.windowId = null;
          ws.groupsByWindow = {};
        }
      }
    }
    getTurnRegistry(s).clearTabId(tabId);
    this._notifyOwnershipChange({ tabIds: [tabId], reason: "tab_removed" });
  }

  /**
   * Lifecycle hook: `chrome.tabGroups.onRemoved`.
   */
  onGroupRemoved(groupId) {
    if (typeof groupId !== "number" || groupId === -1 || !this.state) return;
    const s = this.state;
    s.ownedGroupIds?.delete?.(groupId);
    if (s.antigravityGroupsByWindow instanceof Map) {
      for (const [wid, gid] of s.antigravityGroupsByWindow.entries()) {
        if (gid === groupId) s.antigravityGroupsByWindow.delete(wid);
      }
    }
    if (s.sessionGroups instanceof Map) {
      for (const rec of s.sessionGroups.values()) {
        if (!rec) continue;
        if (rec.groupId === groupId) rec.groupId = null;
        if (rec.groupsByWindow && typeof rec.groupsByWindow === "object") {
          for (const [wid, gid] of Object.entries(rec.groupsByWindow)) {
            if (gid === groupId) delete rec.groupsByWindow[wid];
          }
          if (rec.groupId == null) {
            const first = Object.entries(rec.groupsByWindow)[0];
            if (first) {
              rec.windowId = Number(first[0]);
              rec.groupId = Number(first[1]);
            }
          }
        }
      }
    }
    if (s.sessionWorkspaces instanceof Map) {
      for (const ws of s.sessionWorkspaces.values()) {
        if (!ws) continue;
        if (ws.groupId === groupId) ws.groupId = null;
        if (ws.groupsByWindow && typeof ws.groupsByWindow === "object") {
          for (const [wid, gid] of Object.entries(ws.groupsByWindow)) {
            if (gid === groupId) delete ws.groupsByWindow[wid];
          }
          if (ws.groupId == null) {
            const first = Object.entries(ws.groupsByWindow)[0];
            if (first) {
              ws.windowId = Number(first[0]);
              ws.groupId = Number(first[1]);
            }
          }
        }
      }
    }
    for (const [tid, gid] of [...this.tabGroupIds.entries()]) {
      if (gid === groupId) this.tabGroupIds.delete(tid);
    }
    this._notifyOwnershipChange({ full: true, reason: "group_removed" });
  }

  /**
   * Return workspaces whose `lastActivityAt` is older than `idleMs` AND whose scope
   * is NOT currently running any turn in `TurnRegistry` (or listed in `activeScopeKeys`).
   */
  findIdleWorkspaces(idleMs, activeScopeKeys = null, now = Date.now()) {
    if (!Number.isFinite(idleMs) || idleMs <= 0) return [];
    if (!(this.state?.sessionWorkspaces instanceof Map)) return [];

    const active = new Set();
    if (activeScopeKeys && typeof activeScopeKeys[Symbol.iterator] === "function") {
      for (const k of activeScopeKeys) {
        if (typeof k === "string" && k.trim()) active.add(k.trim());
      }
    }
    const turns = getTurnRegistry(this.state).list();
    for (const t of turns) {
      if (!t) continue;
      if (t.sessionKey) active.add(t.sessionKey);
      if (t.chatId) {
        active.add(t.chatId);
        active.add(sidepanelChatScopeKey(t.chatId));
      }
      if (t.scheduledRunId) {
        active.add(t.scheduledRunId);
        active.add(scheduledScopeKey(t.scheduledRunId));
      }
      if (t.scheduledTaskId) {
        active.add(t.scheduledTaskId);
        active.add(scheduledScopeKey(t.scheduledTaskId));
      }
      if (typeof t.tabId === "number") {
        const owner = this.findWorkspaceScopeByTabId(t.tabId);
        if (owner) active.add(owner);
      }
    }

    const activeArr = [...active];
    const idle = [];
    for (const [scope, rawWs] of this.state.sessionWorkspaces.entries()) {
      const ws = normalizeWorkspaceRecord(rawWs);
      if (!ws) continue;
      const isRunning =
        active.has(scope) || activeArr.some((ak) => this.areScopesEquivalent(scope, ak));
      if (isRunning) continue;
      const ageMs = now - Number(ws.lastActivityAt || 0);
      if (ageMs <= idleMs) continue;
      const groupIdSet = new Set();
      if (typeof ws.groupId === "number" && ws.groupId !== -1) {
        groupIdSet.add(ws.groupId);
      }
      if (ws.groupsByWindow && typeof ws.groupsByWindow === "object") {
        for (const gid of Object.values(ws.groupsByWindow)) {
          if (typeof gid === "number" && gid !== -1) groupIdSet.add(gid);
        }
      }
      idle.push({
        scope,
        workspace: ws,
        tabIds: [...ws.tabIds],
        groupIds: [...groupIdSet],
        lastActivityAt: ws.lastActivityAt,
        idleMs: ageMs,
      });
    }
    return idle;
  }

  /**
   * Clear stale or ungrouped tab-group IDs for `scopeKey` without closing or dropping user tabs.
   */
  clearWorkspaceGroups(scopeKey) {
    if (typeof scopeKey !== "string" || !scopeKey.trim()) return [];
    const ws = this.getWorkspace(scopeKey.trim());
    if (!ws) return [];
    const clearedGroupIds = new Set();
    if (typeof ws.groupId === "number" && ws.groupId !== -1) {
      clearedGroupIds.add(ws.groupId);
    }
    if (ws.groupsByWindow && typeof ws.groupsByWindow === "object") {
      for (const gid of Object.values(ws.groupsByWindow)) {
        if (typeof gid === "number" && gid !== -1) clearedGroupIds.add(gid);
      }
    }
    ws.groupId = null;
    ws.groupsByWindow = {};
    for (const gid of clearedGroupIds) {
      this.onGroupRemoved(gid);
    }
    if (ws.tabIds.size === 0) {
      this.state.sessionWorkspaces.delete(scopeKey.trim());
    }
    return [...clearedGroupIds];
  }

  /**
   * Return idle `state.sessionGroups` entries whose `lastActivityAt` is older than `idleMs`
   * AND whose sessionKey is NOT currently running any active turn.
   */
  findIdleSessionGroups(idleMs, activeScopeKeys = null, now = Date.now()) {
    if (!Number.isFinite(idleMs) || idleMs <= 0) return [];
    if (!(this.state?.sessionGroups instanceof Map)) return [];

    const active = new Set();
    if (activeScopeKeys && typeof activeScopeKeys[Symbol.iterator] === "function") {
      for (const k of activeScopeKeys) {
        if (typeof k === "string" && k.trim()) active.add(k.trim());
      }
    }
    const turns = getTurnRegistry(this.state).list();
    for (const t of turns) {
      if (!t) continue;
      if (t.sessionKey) active.add(t.sessionKey);
      if (t.chatId) {
        active.add(t.chatId);
        active.add(sidepanelChatScopeKey(t.chatId));
      }
      if (t.scheduledRunId) {
        active.add(t.scheduledRunId);
        active.add(scheduledScopeKey(t.scheduledRunId));
      }
      if (t.scheduledTaskId) {
        active.add(t.scheduledTaskId);
        active.add(scheduledScopeKey(t.scheduledTaskId));
      }
      if (typeof t.tabId === "number") {
        const tabSession = this.state.tabSessionKeys?.get?.(t.tabId);
        if (tabSession) active.add(tabSession);
        const owner = this.findWorkspaceScopeByTabId(t.tabId);
        if (owner) active.add(owner);
      }
    }

    const activeArr = [...active];
    const idle = [];
    for (const [sessionKey, rec] of this.state.sessionGroups.entries()) {
      if (!rec || typeof rec !== "object") continue;
      const isRunning =
        active.has(sessionKey) || activeArr.some((ak) => this.areScopesEquivalent(sessionKey, ak));
      if (isRunning) continue;
      if (typeof rec.lastActivityAt !== "number" || !Number.isFinite(rec.lastActivityAt)) {
        rec.lastActivityAt = now;
        continue;
      }
      const ageMs = now - rec.lastActivityAt;
      if (ageMs <= idleMs) continue;
      const groupId = typeof rec.groupId === "number" && rec.groupId !== -1 ? rec.groupId : null;
      const tabIds = [];
      if (this.state.tabSessionKeys instanceof Map) {
        for (const [tid, sk] of this.state.tabSessionKeys.entries()) {
          if (sk === sessionKey && Number.isInteger(tid)) tabIds.push(tid);
        }
      }
      idle.push({
        sessionKey,
        groupId,
        windowId: typeof rec.windowId === "number" ? rec.windowId : null,
        tabIds,
        lastActivityAt: rec.lastActivityAt,
        idleMs: ageMs,
      });
    }
    return idle;
  }

  /**
   * Remove an idle `sessionGroups` entry and clear its group bookkeeping without closing tabs.
   */
  clearSessionGroup(sessionKey) {
    if (typeof sessionKey !== "string" || !sessionKey.trim()) return [];
    if (!(this.state?.sessionGroups instanceof Map)) return [];
    const clean = sessionKey.trim();
    const rec = this.state.sessionGroups.get(clean);
    if (!rec) return [];
    const cleared = [];
    if (typeof rec.groupId === "number" && rec.groupId !== -1) {
      cleared.push(rec.groupId);
    }
    this.state.sessionGroups.delete(clean);
    for (const gid of cleared) {
      this.onGroupRemoved(gid);
    }
    return cleared;
  }

  /**
   * Cold-wake reconciliation against live Chrome tabs & tabGroups.
   * Prunes dead tab IDs and stale group IDs restored from `chrome.storage.session`
   * and repairs live `windowId`/`groupId` mappings.
   */
  async reconcileWithChrome() {
    if (typeof chrome === "undefined" || typeof chrome.tabs?.query !== "function") {
      return { prunedTabs: 0, prunedGroups: 0 };
    }
    let liveTabs = [];
    let liveGroups = [];
    try {
      liveTabs = (await chrome.tabs.query({})) || [];
    } catch {
      return { prunedTabs: 0, prunedGroups: 0 };
    }
    if (typeof chrome.tabGroups?.query === "function") {
      try {
        liveGroups = (await chrome.tabGroups.query({})) || [];
      } catch {}
    }
    const liveTabById = new Map();
    for (const t of liveTabs) {
      if (Number.isInteger(t?.id)) liveTabById.set(t.id, t);
    }
    const liveGroupById = new Map();
    for (const g of liveGroups) {
      if (typeof g?.id === "number" && g.id !== -1) liveGroupById.set(g.id, g);
    }

    const s = this.state;
    let prunedTabs = 0;
    let prunedGroups = 0;

    // Collect every tracked tab ID across all stores and prune any no longer open in Chrome
    const trackedTabIds = new Set();
    for (const set of [
      s.agentCreatedTabs,
      s.agentGroupedTabs,
      s.turnCreatedTabs,
      s.keepUngroupedTabs,
      s.pinnedNonWebSidepanelTabs,
    ]) {
      if (set instanceof Set) {
        for (const id of set) if (Number.isInteger(id)) trackedTabIds.add(id);
      }
    }
    if (s.tabSessionKeys instanceof Map) {
      for (const id of s.tabSessionKeys.keys()) if (Number.isInteger(id)) trackedTabIds.add(id);
    }
    if (s.turnCreatedTabsByChat instanceof Map) {
      for (const set of s.turnCreatedTabsByChat.values()) {
        if (set instanceof Set) {
          for (const id of set) if (Number.isInteger(id)) trackedTabIds.add(id);
        }
      }
    }
    if (s.sessionWorkspaces instanceof Map) {
      for (const ws of s.sessionWorkspaces.values()) {
        if (!ws) continue;
        if (ws.tabIds instanceof Set) for (const id of ws.tabIds) trackedTabIds.add(id);
        if (ws.createdTabIds instanceof Set) for (const id of ws.createdTabIds) trackedTabIds.add(id);
      }
    }
    for (const id of trackedTabIds) {
      if (!liveTabById.has(id)) {
        this.onTabRemoved(id);
        prunedTabs += 1;
      }
    }

    // Prune dead groups if chrome.tabGroups.query was available
    if (typeof chrome.tabGroups?.query === "function") {
      const trackedGroupIds = new Set();
      if (s.ownedGroupIds instanceof Set) {
        for (const gid of s.ownedGroupIds) if (typeof gid === "number") trackedGroupIds.add(gid);
      }
      if (s.sessionGroups instanceof Map) {
        for (const rec of s.sessionGroups.values()) {
          if (typeof rec?.groupId === "number") trackedGroupIds.add(rec.groupId);
          if (rec?.groupsByWindow && typeof rec.groupsByWindow === "object") {
            for (const gid of Object.values(rec.groupsByWindow)) {
              if (typeof gid === "number") trackedGroupIds.add(gid);
            }
          }
        }
      }
      if (s.sessionWorkspaces instanceof Map) {
        for (const ws of s.sessionWorkspaces.values()) {
          if (typeof ws?.groupId === "number") trackedGroupIds.add(ws.groupId);
          if (ws?.groupsByWindow && typeof ws.groupsByWindow === "object") {
            for (const gid of Object.values(ws.groupsByWindow)) {
              if (typeof gid === "number") trackedGroupIds.add(gid);
            }
          }
        }
      }
      for (const gid of trackedGroupIds) {
        if (!liveGroupById.has(gid)) {
          this.onGroupRemoved(gid);
          prunedGroups += 1;
        }
      }
    }

    // Re-sync live windowId / groupId for surviving workspace tabs
    if (s.sessionWorkspaces instanceof Map) {
      for (const ws of s.sessionWorkspaces.values()) {
        if (!ws) continue;
        normalizeWorkspaceRecord(ws);
        for (const tid of ws.tabIds) {
          const t = liveTabById.get(tid);
          if (!t) continue;
          if (typeof t.windowId === "number") {
            if (ws.windowId == null) ws.windowId = t.windowId;
            if (typeof t.groupId === "number" && t.groupId !== -1 && s.ownedGroupIds?.has?.(t.groupId)) {
              ws.groupsByWindow[t.windowId] = t.groupId;
              if (ws.groupId == null) ws.groupId = t.groupId;
            }
          }
        }
      }
    }

    return { prunedTabs, prunedGroups };
  }
}

export function getTabRegistry(state) {
  if (!state) return new TabRegistry({});
  if (!(state.tabRegistry instanceof TabRegistry)) {
    state.tabRegistry = new TabRegistry(state);
  }
  return state.tabRegistry;
}
