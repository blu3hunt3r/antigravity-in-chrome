/**
 * Undoable Browser Management & User Context tool (`browser_user_context`).
 *
 * Read actions (filtered against `policy.validateUrl`, checking optional Chrome permissions):
 * - `bookmarks`: search or bounded flattened tree, <= limit (1..100)
 * - `history`: `chrome.history.search`, <= limit (1..100)
 * - `sessions`: `chrome.sessions.getRecentlyClosed`, <= min(limit, 25)
 * - `top_sites`: `chrome.topSites.get`, <= limit (1..100)
 * - `audit_log`: bounded `chrome.storage.local` `agy_user_context_audit_v1` (max 25 entries)
 *
 * Undoable mutating actions (EVERY one records a complete `before` snapshot in
 * `agy_user_context_audit_v1` BEFORE mutating and returns `audit_id` + `undo_available: true`):
 * - `create_bookmark`, `move_bookmark`, `remove_bookmark` (leaf bookmarks only!),
 * - `organize_tabs` (strictly via `chromeTabGuard.groupTabs` / `updateTabGroup` — zero raw Chrome mutations!),
 * - `undo` (deterministically restores `before` state, including `ungroupTabs`/`groupTabs`/`updateTabGroup`).
 */

import { groupTabs, ungroupTabs, updateTabGroup } from "../chrome_tab_guard.js";
import { randomToken, sanitizeTabUrlForListing } from "./context.js";

export const USER_CONTEXT_AUDIT_KEY = "agy_user_context_audit_v1";
export const MAX_USER_CONTEXT_AUDIT_ENTRIES = 25;

const VALID_TAB_GROUP_COLORS = new Set([
  "grey",
  "blue",
  "red",
  "yellow",
  "green",
  "pink",
  "purple",
  "cyan",
  "orange",
]);

/** @type {Array<Record<string, any>>} */
let memoryAuditFallback = [];
let auditQueue = Promise.resolve();

function withAuditLock(fn) {
  const run = auditQueue.catch(() => {}).then(fn);
  auditQueue = run.catch(() => {});
  return run;
}

function clampLimit(raw, min = 1, max = 100, fallback = 25) {
  if (typeof raw === "boolean" || raw == null) return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(Math.floor(n), max));
}

function clipText(raw, maxLen = 160) {
  const s = String(raw || "").trim();
  return s.length > maxLen ? `${s.slice(0, maxLen - 1)}…` : s;
}

function isUrlAllowed(policy, rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) return false;
  if (!policy || typeof policy.validateUrl !== "function") return false;
  return Boolean(policy.validateUrl(rawUrl)?.allowed);
}

async function readAuditEntries() {
  if (typeof chrome !== "undefined" && typeof chrome.storage?.local?.get === "function") {
    try {
      const data = await chrome.storage.local.get(USER_CONTEXT_AUDIT_KEY);
      const list = data?.[USER_CONTEXT_AUDIT_KEY];
      return Array.isArray(list) ? list.slice(-MAX_USER_CONTEXT_AUDIT_ENTRIES) : [];
    } catch {}
  }
  return memoryAuditFallback.slice(-MAX_USER_CONTEXT_AUDIT_ENTRIES);
}

async function writeAuditEntries(entries) {
  const bounded = (Array.isArray(entries) ? entries : []).slice(-MAX_USER_CONTEXT_AUDIT_ENTRIES);
  if (typeof chrome !== "undefined" && typeof chrome.storage?.local?.set === "function") {
    try {
      await chrome.storage.local.set({ [USER_CONTEXT_AUDIT_KEY]: bounded });
      return bounded;
    } catch {}
  }
  memoryAuditFallback = bounded;
  return bounded;
}

async function appendAuditEntry(entry) {
  return withAuditLock(async () => {
    const entries = await readAuditEntries();
    entries.push(entry);
    await writeAuditEntries(entries);
    return entry;
  });
}

async function removeAuditEntryById(auditId) {
  return withAuditLock(async () => {
    const entries = await readAuditEntries();
    const filtered = entries.filter((e) => e && e.audit_id !== auditId);
    await writeAuditEntries(filtered);
  });
}

async function updateAuditEntryById(auditId, patchFn) {
  return withAuditLock(async () => {
    const entries = await readAuditEntries();
    let updated = null;
    const next = entries.map((e) => {
      if (e && e.audit_id === auditId) {
        updated = patchFn({ ...e });
        return updated;
      }
      return e;
    });
    if (updated) {
      await writeAuditEntries(next);
    }
    return updated;
  });
}

async function checkOptionalPermission(apiObj, methodName, permName, action) {
  const missingResult = () => {
    const msg = `Optional Chrome permission "${permName}" is required for browser_user_context(action="${action}").`;
    return {
      ok: false,
      error: msg,
      result: {
        ok: false,
        action,
        permission_required: permName,
        hint: `Grant the optional "${permName}" permission in Antigravity extension settings to enable "${action}".`,
        error: msg,
      },
      currentUrl: "",
    };
  };

  if (typeof chrome === "undefined" || !apiObj || typeof apiObj[methodName] !== "function") {
    return missingResult();
  }
  if (typeof chrome.permissions?.contains === "function") {
    try {
      const granted = await chrome.permissions.contains({ permissions: [permName] });
      if (granted === false) return missingResult();
    } catch {}
  }
  return null;
}

async function safeBookmarksGet(bookmarkId) {
  try {
    const res = await chrome.bookmarks.get(bookmarkId);
    return Array.isArray(res) ? res : res ? [res] : [];
  } catch {
    return [];
  }
}

async function createBookmarkWithFallback(before) {
  const base = {
    title: String(before.title || ""),
    url: String(before.url || ""),
  };
  const candidates = [];
  const hasParent = before.parentId != null && String(before.parentId).trim() !== "";
  const hasIndex = typeof before.index === "number" && before.index >= 0;

  if (hasParent && hasIndex) {
    candidates.push({ ...base, parentId: String(before.parentId), index: before.index });
    candidates.push({ ...base, parentId: String(before.parentId) });
  } else if (hasParent) {
    candidates.push({ ...base, parentId: String(before.parentId) });
  } else if (hasIndex) {
    candidates.push({ ...base, index: before.index });
  }

  for (const fallbackParent of ["1", "2"]) {
    if (!hasParent || String(before.parentId) !== fallbackParent) {
      candidates.push({ ...base, parentId: fallbackParent });
    }
  }
  candidates.push({ ...base });

  let lastErr = null;
  for (const props of candidates) {
    try {
      return await chrome.bookmarks.create(props);
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error("Failed to recreate removed bookmark.");
}

async function claimUndoTarget(requestedId, normalizedScope) {
  return withAuditLock(async () => {
    const entries = await readAuditEntries();
    let idx = -1;
    if (requestedId) {
      idx = entries.findIndex((e) => e && e.audit_id === requestedId);
      if (idx === -1) {
        return { error: `Audit entry "${requestedId}" not found in user context audit log.` };
      }
      const match = entries[idx];
      if ((match.callerScope ?? null) !== normalizedScope) {
        return {
          error: `Audit entry "${requestedId}" does not belong to the active session scope.`,
        };
      }
      if (match.undone) {
        return { error: `Audit entry "${requestedId}" has already been undone.` };
      }
      if (match.undoInFlight) {
        return { error: `Audit entry "${requestedId}" is already being undone.` };
      }
    } else {
      for (let i = entries.length - 1; i >= 0; i -= 1) {
        const e = entries[i];
        if (e && (e.callerScope ?? null) === normalizedScope && !e.undone && !e.undoInFlight) {
          idx = i;
          break;
        }
      }
      if (idx === -1) {
        return { error: "No undoable user context action found in audit log." };
      }
    }

    const claimed = { ...entries[idx], undoInFlight: true };
    entries[idx] = claimed;
    await writeAuditEntries(entries);
    return { target: claimed };
  });
}

function makeAuditId() {
  return `uc_${Date.now()}_${randomToken().slice(0, 8)}`;
}

function flattenBookmarkTree(nodes, policy, limit) {
  const results = [];
  const stack = Array.isArray(nodes) ? [...nodes].reverse() : [];
  let visited = 0;
  const MAX_VISITED = 2_500;
  let truncated = false;

  while (stack.length > 0 && visited < MAX_VISITED) {
    const node = stack.pop();
    if (!node || typeof node !== "object") continue;
    visited += 1;

    if (typeof node.url === "string" && node.url) {
      if (isUrlAllowed(policy, node.url)) {
        if (results.length < limit) {
          results.push({
            id: String(node.id || ""),
            parentId: node.parentId != null ? String(node.parentId) : null,
            index: typeof node.index === "number" ? node.index : null,
            title: clipText(node.title || "", 120),
            url: sanitizeTabUrlForListing(node.url),
            ...(typeof node.dateAdded === "number" ? { dateAdded: node.dateAdded } : {}),
          });
        } else {
          truncated = true;
          break;
        }
      }
    }
    if (Array.isArray(node.children) && node.children.length > 0) {
      for (let i = node.children.length - 1; i >= 0; i -= 1) {
        stack.push(node.children[i]);
      }
    }
  }
  if (stack.length > 0 && visited >= MAX_VISITED) truncated = true;
  return { bookmarks: results, truncated };
}

export const USER_CONTEXT_TOOLS = [
  {
    name: "browser_user_context",
    tabBound: false,
    readOnly: false,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: true,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: () => false,
    async execute(runCtx) {
      const { state, policy, args, callerScope, assertCanAccessTab } = runCtx;
      const normalizedScope = callerScope ?? null;
      const p =
        args.payload && typeof args.payload === "object" && !Array.isArray(args.payload)
          ? { ...args, ...args.payload }
          : args;
      const action = String(args.action || "").trim().toLowerCase();
      const limit = clampLimit(p.limit, 1, 100, 25);

      switch (action) {
        case "bookmarks": {
          const query = typeof p.query === "string" ? p.query.trim() : "";
          const permErr = await checkOptionalPermission(
            chrome?.bookmarks,
            query ? "search" : "getTree",
            "bookmarks",
            action
          );
          if (permErr) return permErr;

          if (query) {
            const raw = (await chrome.bookmarks.search(query)) || [];
            const filtered = [];
            let truncated = false;
            for (const b of Array.isArray(raw) ? raw : []) {
              if (!b || typeof b.url !== "string" || !isUrlAllowed(policy, b.url)) continue;
              if (filtered.length >= limit) {
                truncated = true;
                break;
              }
              filtered.push({
                id: String(b.id || ""),
                parentId: b.parentId != null ? String(b.parentId) : null,
                index: typeof b.index === "number" ? b.index : null,
                title: clipText(b.title || "", 120),
                url: sanitizeTabUrlForListing(b.url),
                ...(typeof b.dateAdded === "number" ? { dateAdded: b.dateAdded } : {}),
              });
            }
            return {
              result: {
                ok: true,
                action,
                count: filtered.length,
                bookmarks: filtered,
                truncated,
              },
              currentUrl: "",
            };
          }

          const tree = (await chrome.bookmarks.getTree()) || [];
          const { bookmarks, truncated } = flattenBookmarkTree(tree, policy, limit);
          return {
            result: {
              ok: true,
              action,
              count: bookmarks.length,
              bookmarks,
              truncated,
            },
            currentUrl: "",
          };
        }

        case "history": {
          const permErr = await checkOptionalPermission(chrome?.history, "search", "history", action);
          if (permErr) return permErr;

          const query = typeof p.query === "string" ? p.query.trim() : "";
          const searchOpts = {
            text: query,
            maxResults: Math.min(limit * 2, 200),
          };
          const rawStartTime = p.start_time ?? p.startTime;
          if (rawStartTime != null && typeof rawStartTime !== "boolean") {
            const parsedStart = Number(rawStartTime);
            if (Number.isFinite(parsedStart) && parsedStart > 0) {
              searchOpts.startTime = parsedStart;
            }
          }
          const raw = (await chrome.history.search(searchOpts)) || [];
          const filtered = [];
          let truncated = false;
          for (const item of Array.isArray(raw) ? raw : []) {
            if (!item || typeof item.url !== "string" || !isUrlAllowed(policy, item.url)) continue;
            if (filtered.length >= limit) {
              truncated = true;
              break;
            }
            filtered.push({
              id: item.id != null ? String(item.id) : "",
              title: clipText(item.title || "", 120),
              url: sanitizeTabUrlForListing(item.url),
              ...(typeof item.visitCount === "number" ? { visitCount: item.visitCount } : {}),
              ...(typeof item.lastVisitTime === "number" ? { lastVisitTime: item.lastVisitTime } : {}),
            });
          }
          return {
            result: {
              ok: true,
              action,
              count: filtered.length,
              history: filtered,
              truncated,
            },
            currentUrl: "",
          };
        }

        case "sessions": {
          const permErr = await checkOptionalPermission(
            chrome?.sessions,
            "getRecentlyClosed",
            "sessions",
            action
          );
          if (permErr) return permErr;

          const maxResults = Math.min(limit, 25);
          const raw = (await chrome.sessions.getRecentlyClosed({ maxResults })) || [];
          const sessions = [];
          for (const entry of Array.isArray(raw) ? raw : []) {
            if (!entry || typeof entry !== "object") continue;
            if (entry.tab && typeof entry.tab.url === "string") {
              if (!isUrlAllowed(policy, entry.tab.url)) continue;
              sessions.push({
                type: "tab",
                lastModified: entry.lastModified || null,
                sessionId: entry.tab.sessionId || null,
                title: clipText(entry.tab.title || "", 120),
                url: sanitizeTabUrlForListing(entry.tab.url),
              });
            } else if (entry.window && Array.isArray(entry.window.tabs)) {
              const allowedTabs = entry.window.tabs
                .filter((t) => t && typeof t.url === "string" && isUrlAllowed(policy, t.url))
                .map((t) => ({
                  title: clipText(t.title || "", 120),
                  url: sanitizeTabUrlForListing(t.url),
                }));
              if (allowedTabs.length === 0) continue;
              sessions.push({
                type: "window",
                lastModified: entry.lastModified || null,
                sessionId: entry.window.sessionId || null,
                tab_count: allowedTabs.length,
                tabs: allowedTabs,
              });
            }
            if (sessions.length >= maxResults) break;
          }
          return {
            result: {
              ok: true,
              action,
              count: sessions.length,
              sessions,
            },
            currentUrl: "",
          };
        }

        case "top_sites": {
          const permErr = await checkOptionalPermission(chrome?.topSites, "get", "topSites", action);
          if (permErr) return permErr;

          const raw = (await chrome.topSites.get()) || [];
          const sites = [];
          for (const s of Array.isArray(raw) ? raw : []) {
            if (!s || typeof s.url !== "string" || !isUrlAllowed(policy, s.url)) continue;
            if (sites.length >= limit) break;
            sites.push({
              title: clipText(s.title || "", 120),
              url: sanitizeTabUrlForListing(s.url),
            });
          }
          return {
            result: {
              ok: true,
              action,
              count: sites.length,
              top_sites: sites,
            },
            currentUrl: "",
          };
        }

        case "audit_log": {
          const entries = await readAuditEntries();
          const scopedEntries = entries.filter((e) => e && (e.callerScope ?? null) === normalizedScope);
          const summaries = scopedEntries
            .slice(-Math.min(limit, MAX_USER_CONTEXT_AUDIT_ENTRIES))
            .map((e) => ({
              audit_id: e.audit_id,
              action: e.action,
              timestamp: e.timestamp,
              summary: e.summary,
              undone: Boolean(e.undone),
              ...(e.partial ? { partial: true } : {}),
            }));
          return {
            result: {
              ok: true,
              action,
              count: summaries.length,
              entries: summaries,
            },
            currentUrl: "",
          };
        }

        case "create_bookmark": {
          const permErr = await checkOptionalPermission(chrome?.bookmarks, "create", "bookmarks", action);
          if (permErr) return permErr;

          const url = typeof p.url === "string" ? p.url.trim() : "";
          const urlCheck = policy.validateUrl(url);
          if (!urlCheck?.allowed) {
            const err = new Error(
              `Extension security policy denied create_bookmark URL: ${urlCheck?.reason || "invalid URL"}`
            );
            err.errorCode = "policy_blocked";
            throw err;
          }
          const title = clipText(p.title || urlCheck.host || url, 160);
          const createProps = { title, url };
          if (p.parent_id != null || p.parentId != null) {
            createProps.parentId = String(p.parent_id ?? p.parentId);
          }
          if (Number.isInteger(p.index) && p.index >= 0) {
            createProps.index = p.index;
          }

          const auditId = makeAuditId();
          const timestamp = Date.now();
          const summary = `Created bookmark "${title}" (${sanitizeTabUrlForListing(url)})`;
          // Record pre-mutation audit intent BEFORE creating; patch createdId immediately after
          await appendAuditEntry({
            audit_id: auditId,
            callerScope: normalizedScope,
            action: "create_bookmark",
            timestamp,
            summary,
            undone: false,
            before: { createdId: null },
          });

          let created;
          try {
            created = await chrome.bookmarks.create(createProps);
          } catch (err) {
            await removeAuditEntryById(auditId);
            throw err;
          }

          await updateAuditEntryById(auditId, (rec) => ({
            ...rec,
            before: { createdId: String(created.id) },
          }));

          return {
            result: {
              ok: true,
              action,
              audit_id: auditId,
              undo_available: true,
              bookmark: {
                id: String(created.id),
                parentId: created.parentId != null ? String(created.parentId) : null,
                index: typeof created.index === "number" ? created.index : null,
                title: created.title || title,
                url: sanitizeTabUrlForListing(created.url || url),
              },
            },
            currentUrl: "",
          };
        }

        case "move_bookmark": {
          const permErr =
            (await checkOptionalPermission(chrome?.bookmarks, "get", "bookmarks", action)) ||
            (await checkOptionalPermission(chrome?.bookmarks, "move", "bookmarks", action));
          if (permErr) return permErr;

          const bookmarkId = String(p.bookmark_id ?? p.id ?? "").trim();
          if (!bookmarkId) {
            const msg = "Validation error: move_bookmark requires 'bookmark_id'.";
            return { ok: false, error: msg, result: { ok: false, action, error: msg }, currentUrl: "" };
          }
          const found = await safeBookmarksGet(bookmarkId);
          const existing = found[0];
          if (!existing || !existing.id) {
            const msg = `Bookmark "${bookmarkId}" not found.`;
            return { ok: false, error: msg, result: { ok: false, action, error: msg }, currentUrl: "" };
          }
          if (existing.url && !isUrlAllowed(policy, existing.url)) {
            const err = new Error("Extension security policy denied moving bookmark for a restricted domain.");
            err.errorCode = "policy_blocked";
            throw err;
          }

          const dest = {};
          if (p.parent_id != null || p.parentId != null) {
            dest.parentId = String(p.parent_id ?? p.parentId);
          }
          if (Number.isInteger(p.index) && p.index >= 0) {
            dest.index = p.index;
          }
          if (dest.parentId == null && dest.index == null) {
            const msg = "Validation error: move_bookmark requires 'parent_id' and/or 'index'.";
            return { ok: false, error: msg, result: { ok: false, action, error: msg }, currentUrl: "" };
          }

          const before = {
            id: String(existing.id),
            parentId: existing.parentId != null ? String(existing.parentId) : undefined,
            index: typeof existing.index === "number" ? existing.index : undefined,
          };
          const auditId = makeAuditId();
          await appendAuditEntry({
            audit_id: auditId,
            callerScope: normalizedScope,
            action: "move_bookmark",
            timestamp: Date.now(),
            summary: `Moved bookmark "${clipText(existing.title || existing.id, 80)}"`,
            undone: false,
            before,
          });

          let moved;
          try {
            moved = await chrome.bookmarks.move(before.id, dest);
          } catch (err) {
            await removeAuditEntryById(auditId);
            throw err;
          }

          return {
            result: {
              ok: true,
              action,
              audit_id: auditId,
              undo_available: true,
              before,
              bookmark: {
                id: String(moved?.id || before.id),
                parentId: moved?.parentId != null ? String(moved.parentId) : null,
                index: typeof moved?.index === "number" ? moved.index : null,
                title: moved?.title || existing.title || "",
                ...(moved?.url ? { url: sanitizeTabUrlForListing(moved.url) } : {}),
              },
            },
            currentUrl: "",
          };
        }

        case "remove_bookmark": {
          const permErr =
            (await checkOptionalPermission(chrome?.bookmarks, "get", "bookmarks", action)) ||
            (await checkOptionalPermission(chrome?.bookmarks, "remove", "bookmarks", action));
          if (permErr) return permErr;

          const bookmarkId = String(p.bookmark_id ?? p.id ?? "").trim();
          if (!bookmarkId) {
            const msg = "Validation error: remove_bookmark requires 'bookmark_id'.";
            return { ok: false, error: msg, result: { ok: false, action, error: msg }, currentUrl: "" };
          }
          const found = await safeBookmarksGet(bookmarkId);
          const existing = found[0];
          if (!existing || !existing.id) {
            const msg = `Bookmark "${bookmarkId}" not found.`;
            return { ok: false, error: msg, result: { ok: false, action, error: msg }, currentUrl: "" };
          }
          // Safety guard: refuse folder deletion — only leaf bookmarks with a URL may be removed!
          if (typeof existing.url !== "string" || !existing.url.trim()) {
            const msg =
              "Refusing to delete bookmark folder: remove_bookmark only permits removing individual leaf bookmarks.";
            return {
              ok: false,
              error: msg,
              result: { ok: false, action, folder_deletion_blocked: true, error: msg },
              currentUrl: "",
            };
          }
          if (!isUrlAllowed(policy, existing.url)) {
            const err = new Error("Extension security policy denied removing bookmark for a restricted domain.");
            err.errorCode = "policy_blocked";
            throw err;
          }

          const before = {
            id: String(existing.id),
            parentId: existing.parentId != null ? String(existing.parentId) : undefined,
            index: typeof existing.index === "number" ? existing.index : undefined,
            title: String(existing.title || ""),
            url: existing.url,
          };
          const auditId = makeAuditId();
          await appendAuditEntry({
            audit_id: auditId,
            callerScope: normalizedScope,
            action: "remove_bookmark",
            timestamp: Date.now(),
            summary: `Removed bookmark "${clipText(before.title || before.url, 80)}"`,
            undone: false,
            before,
          });

          try {
            await chrome.bookmarks.remove(before.id);
          } catch (err) {
            await removeAuditEntryById(auditId);
            throw err;
          }

          return {
            result: {
              ok: true,
              action,
              audit_id: auditId,
              undo_available: true,
              removed: {
                id: before.id,
                parentId: before.parentId ?? null,
                index: before.index ?? null,
                title: before.title,
                url: sanitizeTabUrlForListing(before.url),
              },
            },
            currentUrl: "",
          };
        }

        case "organize_tabs": {
          const rawIds = Array.isArray(p.tab_ids) ? p.tab_ids : [];
          const uniqueIds = [...new Set(rawIds.filter((id) => Number.isInteger(id)))];
          if (uniqueIds.length === 0) {
            const msg = "Validation error: organize_tabs requires a non-empty 'tab_ids' integer array.";
            return { ok: false, error: msg, result: { ok: false, action, error: msg }, currentUrl: "" };
          }
          if (typeof chrome === "undefined" || typeof chrome.tabs?.get !== "function") {
            const msg = "chrome.tabs API is unavailable.";
            return { ok: false, error: msg, result: { ok: false, action, error: msg }, currentUrl: "" };
          }

          const groupTitle = p.title != null ? clipText(String(p.title), 64) : undefined;
          const rawColor = typeof p.color === "string" ? p.color.trim().toLowerCase() : "";
          const groupColor = VALID_TAB_GROUP_COLORS.has(rawColor) ? rawColor : undefined;

          // Fetch live tabs, enforce session access + URL policy
          const accessibleTabs = [];
          const skippedTabIds = [];
          for (const tid of uniqueIds) {
            let tabObj;
            try {
              tabObj = await chrome.tabs.get(tid);
            } catch {
              skippedTabIds.push(tid);
              continue;
            }
            // Session isolation: throws immediately if tab belongs to another session!
            assertCanAccessTab(tabObj, { destructiveOrGroup: true });
            const tabUrl = tabObj.pendingUrl || tabObj.url || "";
            if (!isUrlAllowed(policy, tabUrl)) {
              skippedTabIds.push(tid);
              continue;
            }
            accessibleTabs.push(tabObj);
          }

          if (accessibleTabs.length === 0) {
            const err = new Error("Extension security policy denied organize_tabs: no policy-accessible tabs provided.");
            err.errorCode = "policy_blocked";
            throw err;
          }

          // Snapshot prior group metadata (including collapsed state) for EVERY tab BEFORE mutating
          const priorGroupMeta = new Map();
          if (typeof chrome.tabGroups?.query === "function") {
            try {
              const allGroups = (await chrome.tabGroups.query({})) || [];
              for (const g of allGroups) {
                if (g && typeof g.id === "number") {
                  priorGroupMeta.set(g.id, {
                    title: typeof g.title === "string" ? g.title : "",
                    color: typeof g.color === "string" ? g.color : null,
                    collapsed: typeof g.collapsed === "boolean" ? g.collapsed : null,
                  });
                }
              }
            } catch {}
          }
          for (const t of accessibleTabs) {
            if (
              typeof t.groupId === "number" &&
              t.groupId !== -1 &&
              !priorGroupMeta.has(t.groupId) &&
              typeof chrome.tabGroups?.get === "function"
            ) {
              try {
                const g = await chrome.tabGroups.get(t.groupId);
                if (g) {
                  priorGroupMeta.set(t.groupId, {
                    title: typeof g.title === "string" ? g.title : "",
                    color: typeof g.color === "string" ? g.color : null,
                    collapsed: typeof g.collapsed === "boolean" ? g.collapsed : null,
                  });
                }
              } catch {}
            }
          }

          const beforeTabs = accessibleTabs.map((t) => {
            const gid = typeof t.groupId === "number" ? t.groupId : -1;
            const meta = gid !== -1 ? priorGroupMeta.get(gid) || null : null;
            return {
              tabId: t.id,
              windowId: typeof t.windowId === "number" ? t.windowId : null,
              groupId: gid,
              groupTitle: meta ? meta.title : null,
              groupColor: meta ? meta.color : null,
              groupCollapsed: meta ? meta.collapsed : null,
            };
          });
          const beforeGroups = Array.from(priorGroupMeta.entries()).map(([id, meta]) => ({
            id,
            title: meta.title,
            color: meta.color,
            collapsed: meta.collapsed,
          }));

          const auditId = makeAuditId();
          await appendAuditEntry({
            audit_id: auditId,
            callerScope: normalizedScope,
            action: "organize_tabs",
            timestamp: Date.now(),
            summary: `Organized ${accessibleTabs.length} tab${accessibleTabs.length === 1 ? "" : "s"}${groupTitle ? ` into "${groupTitle}"` : ""}`,
            undone: false,
            before: { tabs: beforeTabs, beforeGroups },
          });

          // Group per window via ChromeTabGuard (never raw chrome.tabs/tabGroups mutations!)
          const byWindow = new Map();
          for (const t of accessibleTabs) {
            const wKey = typeof t.windowId === "number" ? t.windowId : -1;
            const list = byWindow.get(wKey) || [];
            list.push(t.id);
            byWindow.set(wKey, list);
          }

          const createdGroupIds = [];
          try {
            for (const [wKey, winTabIds] of byWindow.entries()) {
              const gid = await groupTabs(state, winTabIds, {
                windowId: wKey !== -1 ? wKey : null,
              });
              if (typeof gid === "number") {
                createdGroupIds.push(gid);
                const updateProps = {};
                if (groupTitle !== undefined) updateProps.title = groupTitle;
                if (groupColor !== undefined) updateProps.color = groupColor;
                if (Object.keys(updateProps).length > 0) {
                  await updateTabGroup(gid, updateProps);
                }
              }
            }
          } catch (err) {
            if (createdGroupIds.length === 0) {
              await removeAuditEntryById(auditId);
            } else {
              await updateAuditEntryById(auditId, (rec) => ({
                ...rec,
                partial: true,
                created_group_ids: createdGroupIds,
                error: err instanceof Error ? err.message : String(err),
              }));
            }
            throw err;
          }

          return {
            result: {
              ok: true,
              action,
              audit_id: auditId,
              undo_available: true,
              group_id: createdGroupIds[0] ?? null,
              group_ids: createdGroupIds,
              tab_ids: accessibleTabs.map((t) => t.id),
              ...(skippedTabIds.length > 0 ? { skipped_tab_ids: skippedTabIds } : {}),
              ...(groupTitle !== undefined ? { title: groupTitle } : {}),
              ...(groupColor !== undefined ? { color: groupColor } : {}),
            },
            currentUrl: "",
          };
        }

        case "undo": {
          const requestedId = typeof p.audit_id === "string" ? p.audit_id.trim() : "";
          const claim = await claimUndoTarget(requestedId, normalizedScope);
          if (claim.error || !claim.target) {
            const msg = claim.error || "No undoable user context action found in audit log.";
            return { ok: false, error: msg, result: { ok: false, action, error: msg }, currentUrl: "" };
          }
          const target = claim.target;

          const releaseClaim = async () => {
            await updateAuditEntryById(target.audit_id, (rec) => ({
              ...rec,
              undoInFlight: false,
            }));
          };

          const before = target.before || {};
          let restoreSummary = "";

          try {
            if (target.action === "create_bookmark") {
              const permErr = await checkOptionalPermission(chrome?.bookmarks, "remove", "bookmarks", action);
              if (permErr) {
                await releaseClaim();
                return permErr;
              }
              if (!before.createdId) {
                await releaseClaim();
                const msg = `Cannot undo ${target.audit_id}: missing created bookmark ID.`;
                return { ok: false, error: msg, result: { ok: false, action, error: msg }, currentUrl: "" };
              }
              await chrome.bookmarks.remove(String(before.createdId));
              restoreSummary = `Removed bookmark ${before.createdId}`;
            } else if (target.action === "move_bookmark") {
              const permErr = await checkOptionalPermission(chrome?.bookmarks, "move", "bookmarks", action);
              if (permErr) {
                await releaseClaim();
                return permErr;
              }
              const dest = {};
              if (before.parentId != null) dest.parentId = String(before.parentId);
              if (typeof before.index === "number") dest.index = before.index;
              try {
                await chrome.bookmarks.move(String(before.id), dest);
              } catch (moveErr) {
                if (dest.index != null && dest.parentId != null) {
                  await chrome.bookmarks.move(String(before.id), { parentId: dest.parentId });
                } else {
                  throw moveErr;
                }
              }
              restoreSummary = `Restored bookmark ${before.id} to previous folder/index`;
            } else if (target.action === "remove_bookmark") {
              const permErr = await checkOptionalPermission(chrome?.bookmarks, "create", "bookmarks", action);
              if (permErr) {
                await releaseClaim();
                return permErr;
              }
              await createBookmarkWithFallback(before);
              restoreSummary = `Recreated removed bookmark "${clipText(before.title || before.url, 80)}"`;
            } else if (target.action === "organize_tabs") {
              const savedTabs = Array.isArray(before.tabs) ? before.tabs : [];
              const savedGroupsById = new Map();
              if (Array.isArray(before.beforeGroups)) {
                for (const g of before.beforeGroups) {
                  if (g && typeof g.id === "number") savedGroupsById.set(g.id, g);
                }
              }
              const toUngroup = [];
              const skippedUndoTabIds = [];
              /** @type {Map<string, { oldGroupId: number, origWindowId: number | null, windowId: number | null, groupTitle: string | null, groupColor: string | null, groupCollapsed: boolean | null, tabIds: number[] }>} */
              const priorGroups = new Map();

              for (const rec of savedTabs) {
                if (!rec || !Number.isInteger(rec.tabId)) continue;
                let liveTab = null;
                if (typeof chrome?.tabs?.get === "function") {
                  try {
                    liveTab = await chrome.tabs.get(rec.tabId);
                  } catch {
                    continue;
                  }
                }
                if (!liveTab) continue;

                // Re-verify session ownership + URL policy on EVERY live tab before mutating!
                assertCanAccessTab(liveTab, { destructiveOrGroup: true });
                const liveTabUrl = liveTab.pendingUrl || liveTab.url || "";
                if (!isUrlAllowed(policy, liveTabUrl)) {
                  skippedUndoTabIds.push(rec.tabId);
                  continue;
                }

                if (rec.groupId == null || rec.groupId === -1) {
                  toUngroup.push(rec.tabId);
                } else {
                  // Bucket strictly by LIVE windowId so moved tabs never cross-window group!
                  const liveWinId = typeof liveTab.windowId === "number" ? liveTab.windowId : null;
                  const origWinId = typeof rec.windowId === "number" ? rec.windowId : null;
                  const key = `${liveWinId ?? "any"}:${rec.groupId}`;
                  let bucket = priorGroups.get(key);
                  if (!bucket) {
                    const savedGrp = savedGroupsById.get(rec.groupId);
                    bucket = {
                      oldGroupId: rec.groupId,
                      origWindowId: origWinId,
                      windowId: liveWinId,
                      groupTitle: rec.groupTitle ?? savedGrp?.title ?? null,
                      groupColor: rec.groupColor ?? savedGrp?.color ?? null,
                      groupCollapsed:
                        typeof rec.groupCollapsed === "boolean"
                          ? rec.groupCollapsed
                          : typeof savedGrp?.collapsed === "boolean"
                            ? savedGrp.collapsed
                            : null,
                      tabIds: [],
                    };
                    priorGroups.set(key, bucket);
                  }
                  bucket.tabIds.push(rec.tabId);
                }
              }

              if (toUngroup.length > 0) {
                await ungroupTabs(toUngroup);
              }

              for (const bucket of priorGroups.values()) {
                let restoredGid = null;
                const canReuseOldGroupId =
                  bucket.origWindowId == null ||
                  bucket.windowId == null ||
                  bucket.windowId === bucket.origWindowId;
                if (canReuseOldGroupId) {
                  try {
                    restoredGid = await groupTabs(state, bucket.tabIds, {
                      groupId: bucket.oldGroupId,
                      windowId: bucket.windowId,
                    });
                  } catch {
                    restoredGid = await groupTabs(state, bucket.tabIds, {
                      windowId: bucket.windowId,
                    });
                  }
                } else {
                  restoredGid = await groupTabs(state, bucket.tabIds, {
                    windowId: bucket.windowId,
                  });
                }
                if (typeof restoredGid === "number") {
                  const props = {};
                  if (bucket.groupTitle != null) props.title = bucket.groupTitle;
                  if (bucket.groupColor != null && VALID_TAB_GROUP_COLORS.has(bucket.groupColor)) {
                    props.color = bucket.groupColor;
                  }
                  if (typeof bucket.groupCollapsed === "boolean") {
                    props.collapsed = bucket.groupCollapsed;
                  }
                  if (Object.keys(props).length > 0) {
                    await updateTabGroup(restoredGid, props);
                  }
                }
              }
              const restoredCount = savedTabs.length - skippedUndoTabIds.length;
              restoreSummary = `Restored prior tab group state for ${restoredCount} tab${restoredCount === 1 ? "" : "s"}${
                skippedUndoTabIds.length > 0 ? ` (skipped ${skippedUndoTabIds.length} policy-restricted)` : ""
              }`;
            } else {
              await releaseClaim();
              const msg = `Unsupported undo action type "${target.action}".`;
              return { ok: false, error: msg, result: { ok: false, action, error: msg }, currentUrl: "" };
            }
          } catch (err) {
            await releaseClaim();
            throw err;
          }

          await updateAuditEntryById(target.audit_id, (rec) => ({
            ...rec,
            undone: true,
            undoInFlight: false,
            undone_at: Date.now(),
          }));

          return {
            result: {
              ok: true,
              action: "undo",
              restored_audit_id: target.audit_id,
              restored_action: target.action,
              summary: restoreSummary,
            },
            currentUrl: "",
          };
        }

        default: {
          const msg =
            `Validation error: unsupported browser_user_context action "${action}". ` +
            "Expected one of: bookmarks, history, sessions, top_sites, audit_log, create_bookmark, move_bookmark, remove_bookmark, organize_tabs, undo.";
          return {
            ok: false,
            error: msg,
            result: { ok: false, error: msg },
            currentUrl: "",
          };
        }
      }
    },
  },
];
