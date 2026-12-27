/**
 * Unified extension-origin IndexedDB ("agyDb") for security-sensitive extension settings,
 * saved permission modes, and offline chat history cache.
 *
 * Why IndexedDB instead of chrome.storage.local:
 * 1. Security: Content scripts injected via chrome.scripting.executeScript run in the web page's
 *    renderer process, where chrome.storage.local is accessible. IndexedDB opened from the service
 *    worker belongs strictly to the extension origin (`chrome-extension://<id>`).
 * 2. Capacity: chrome.storage.local enforces a 10 MiB quota cliff. Storing the offline chat cache
 *    (up to 80 full chats) in `agyDb`'s `"chats"` object store eliminates quota evictions while
 *    keeping only compact metadata (`hubHistorySummary`, `activeChatId`) in chrome.storage.local.
 *
 * Migration & Compatibility:
 * - On first open of `"agyDb"` in Chrome (where `indexedDB.databases()` is available), any
 *   existing records from legacy `"agySecureStore"` (`"kv"`) and legacy `"agyModeMemory"`
 *   (`"kv"` / `"modes"`) are transparently migrated into `"agyDb"`'s `"kv"` store once without
 *   overwriting newer values.
 * - On first read of sensitive keys in `secureStore`, any key absent from IndexedDB is migrated
 *   once from `chrome.storage.local` and deleted from `chrome.storage.local`.
 * - When `indexedDB` is unavailable (e.g., Node unit tests mocking `chrome.storage.local`),
 *   `secureStore` and `unifiedDb` transparently fall back to `chrome.storage.local`.
 */

export const UNIFIED_DB_NAME = "agyDb";
export const UNIFIED_DB_VERSION = 1;
export const UNIFIED_KV_STORE = "kv";
export const UNIFIED_CHATS_STORE = "chats";

export const LEGACY_SECURE_DB_NAME = "agySecureStore";
export const LEGACY_MODE_DB_NAME = "agyModeMemory";

// Backwards-compatible aliases (now backed by unified "agyDb")
export const SECURE_DB_NAME = UNIFIED_DB_NAME;
export const SECURE_DB_VERSION = UNIFIED_DB_VERSION;
export const SECURE_DB_STORE = UNIFIED_KV_STORE;
export const MAX_IDB_CHATS = 80;

export const SECURE_KEYS = [
  "hubToken",
  "localAllowEvaluateJs",
  "scheduledTasks",
  "shortcuts",
  "ownedTabGroupIds",
];

const MIGRATED_META_KEY = "__agySecureMigrated";
const LEGACY_DB_MIGRATED_META_KEY = "__agyLegacyDbMigrated";
const CHAT_INDEX_KEY = "__chatIndex";
const INTERNAL_META_KEYS = new Set([MIGRATED_META_KEY, LEGACY_DB_MIGRATED_META_KEY]);
const KNOWN_LEGACY_KEYS = [...SECURE_KEYS, MIGRATED_META_KEY, "savedPermissionModes"];

// WeakMap<IDBFactory, Map<dbName, { dbPromise, migratedDone, migratedPromise }>>
const idbPoolMap = new WeakMap();

function getPoolEntry(idb, dbName) {
  let byName = idbPoolMap.get(idb);
  if (!byName) {
    byName = new Map();
    idbPoolMap.set(idb, byName);
  }
  let entry = byName.get(dbName);
  if (!entry) {
    entry = { dbPromise: null, migratedDone: false, migratedPromise: null };
    byName.set(dbName, entry);
  }
  return entry;
}

function normalizeKeys(keys) {
  return (Array.isArray(keys) ? keys : [keys])
    .map(String)
    .filter((k) => k && !INTERNAL_META_KEYS.has(k));
}

function runTxOnDb(db, storeName, mode, fill, onInvalidState = null) {
  return new Promise((resolve, reject) => {
    let tx;
    try {
      tx = db.transaction(storeName, mode);
    } catch (err) {
      if (onInvalidState) onInvalidState();
      reject(err);
      return;
    }
    const out = {};
    tx.oncomplete = () => resolve(out);
    tx.onerror = () => reject(tx.error || new Error("IndexedDB transaction failed"));
    tx.onabort = () => reject(tx.error || new Error("IndexedDB transaction aborted"));
    try {
      fill(tx.objectStore(storeName), out);
    } catch (err) {
      try {
        tx.abort();
      } catch {}
      reject(err);
    }
  });
}

function openRawExistingDb(idb, name) {
  return new Promise((resolve, reject) => {
    let req;
    try {
      req = idb.open(name);
    } catch (err) {
      reject(err);
      return;
    }
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error(`Failed to open legacy DB ${name}`));
    req.onblocked = () => reject(new Error(`Legacy DB ${name} open blocked`));
  });
}

async function readStoreEntries(legacyDb, storeName) {
  if (!legacyDb?.objectStoreNames?.contains?.(storeName)) return [];
  const entries = [];
  // Try getAllKeys() + batch get() first (standard IndexedDB v2, supported in Chrome 48+)
  try {
    const keysRes = await runTxOnDb(legacyDb, storeName, "readonly", (store, out) => {
      if (typeof store.getAllKeys === "function") {
        const req = store.getAllKeys();
        req.onsuccess = () => {
          out.keys = Array.isArray(req.result) ? req.result : [];
        };
      } else {
        out.unsupported = true;
      }
    });
    if (!keysRes.unsupported) {
      const keys = (keysRes.keys || []).filter((k) => typeof k === "string" && k);
      if (keys.length === 0) return [];
      const vals = await runTxOnDb(legacyDb, storeName, "readonly", (store, out) => {
        for (const k of keys) {
          const req = store.get(k);
          req.onsuccess = () => {
            if (req.result !== undefined) out[k] = req.result;
          };
        }
      });
      for (const k of keys) {
        if (k in vals) entries.push([k, vals[k]]);
      }
      return entries;
    }
  } catch {}

  // Fallback 1: openCursor()
  try {
    const cursorRes = await runTxOnDb(legacyDb, storeName, "readonly", (store, out) => {
      if (typeof store.openCursor === "function") {
        out.pairs = [];
        const req = store.openCursor();
        req.onsuccess = () => {
          const cur = req.result;
          if (cur) {
            if (typeof cur.key === "string") out.pairs.push([cur.key, cur.value]);
            cur.continue();
          }
        };
      } else {
        out.unsupported = true;
      }
    });
    if (!cursorRes.unsupported) {
      return cursorRes.pairs || [];
    }
  } catch {}

  // Fallback 2: probe known keys directly via store.get()
  try {
    const vals = await runTxOnDb(legacyDb, storeName, "readonly", (store, out) => {
      for (const k of KNOWN_LEGACY_KEYS) {
        const req = store.get(k);
        req.onsuccess = () => {
          if (req.result !== undefined) out[k] = req.result;
        };
      }
    });
    for (const [k, v] of Object.entries(vals)) {
      entries.push([k, v]);
    }
  } catch {}
  return entries;
}

async function readLegacyDbRecords(idb, legacyDbName, candidateStores) {
  let legacyDb = null;
  try {
    legacyDb = await openRawExistingDb(idb, legacyDbName);
    const collected = [];
    for (const storeName of candidateStores) {
      const pairs = await readStoreEntries(legacyDb, storeName);
      for (const pair of pairs) collected.push(pair);
    }
    return collected;
  } catch {
    return [];
  } finally {
    try {
      legacyDb?.close?.();
    } catch {}
  }
}

async function migrateLegacyDatabasesOnce(idb, db, dbName, entry) {
  if (entry.migratedDone) return;
  if (dbName !== UNIFIED_DB_NAME || typeof idb.databases !== "function") {
    entry.migratedDone = true;
    return;
  }
  if (entry.migratedPromise) return entry.migratedPromise;

  entry.migratedPromise = (async () => {
    try {
      const check = await runTxOnDb(db, UNIFIED_KV_STORE, "readonly", (store, out) => {
        const req = store.get(LEGACY_DB_MIGRATED_META_KEY);
        req.onsuccess = () => {
          out.done = Boolean(req.result);
        };
      }).catch(() => ({ done: false }));
      if (check.done) {
        entry.migratedDone = true;
        return;
      }

      let dbList = [];
      try {
        dbList = (await idb.databases()) || [];
      } catch {
        dbList = [];
      }
      const names = new Set(dbList.map((d) => String(d?.name || "")));
      const hasLegacySecure = names.has(LEGACY_SECURE_DB_NAME);
      const hasLegacyMode = names.has(LEGACY_MODE_DB_NAME);

      const merged = new Map();
      const legacyMigratedKeys = new Set();

      if (hasLegacySecure) {
        const pairs = await readLegacyDbRecords(idb, LEGACY_SECURE_DB_NAME, ["kv"]);
        for (const [k, v] of pairs) {
          if (k === MIGRATED_META_KEY && Array.isArray(v)) {
            for (const mk of v) {
              if (typeof mk === "string" && mk) legacyMigratedKeys.add(mk);
            }
          } else if (k && !INTERNAL_META_KEYS.has(k)) {
            merged.set(k, v);
            if (SECURE_KEYS.includes(k)) legacyMigratedKeys.add(k);
          }
        }
      }

      if (hasLegacyMode) {
        // Legacy agyModeMemory used "kv" in v1 and may use "modes" in older/custom builds
        const pairs = await readLegacyDbRecords(idb, LEGACY_MODE_DB_NAME, ["kv", "modes"]);
        for (const [k, v] of pairs) {
          if (k && !INTERNAL_META_KEYS.has(k) && !merged.has(k)) {
            merged.set(k, v);
          }
        }
      }

      await runTxOnDb(db, UNIFIED_KV_STORE, "readwrite", (store) => {
        if (legacyMigratedKeys.size > 0) {
          const metaReq = store.get(MIGRATED_META_KEY);
          metaReq.onsuccess = () => {
            const cur = new Set(Array.isArray(metaReq.result) ? metaReq.result : []);
            for (const k of legacyMigratedKeys) cur.add(k);
            store.put([...cur], MIGRATED_META_KEY);
          };
        }
        for (const [k, v] of merged.entries()) {
          const existingReq = store.get(k);
          existingReq.onsuccess = () => {
            if (existingReq.result === undefined) {
              store.put(v, k);
            }
          };
        }
        store.put(true, LEGACY_DB_MIGRATED_META_KEY);
      });

      entry.migratedDone = true;

      // Best-effort cleanup of migrated legacy DBs so only unified "agyDb" remains
      if (typeof idb.deleteDatabase === "function") {
        if (hasLegacySecure) {
          try {
            idb.deleteDatabase(LEGACY_SECURE_DB_NAME);
          } catch {}
        }
        if (hasLegacyMode) {
          try {
            idb.deleteDatabase(LEGACY_MODE_DB_NAME);
          } catch {}
        }
      }
    } catch {
      // Never block normal DB operations if migration probing encounters an unexpected error
      entry.migratedDone = true;
    } finally {
      entry.migratedPromise = null;
    }
  })();

  return entry.migratedPromise;
}

/**
 * Open (and cache per IDBFactory + dbName) the unified extension-origin IndexedDB ("agyDb")
 * with both `"kv"` and `"chats"` object stores.
 */
export async function openUnifiedDb(
  idb,
  {
    dbName = UNIFIED_DB_NAME,
    version = UNIFIED_DB_VERSION,
    extraStores = [],
    migrateLegacy = true,
  } = {}
) {
  if (!idb?.open) {
    throw new Error("IndexedDB is not available");
  }
  const entry = getPoolEntry(idb, dbName);
  if (!entry.dbPromise) {
    entry.dbPromise = new Promise((resolve, reject) => {
      let req;
      try {
        req = idb.open(dbName, version);
      } catch (err) {
        reject(err);
        return;
      }
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(UNIFIED_KV_STORE)) {
          db.createObjectStore(UNIFIED_KV_STORE);
        }
        if (!db.objectStoreNames.contains(UNIFIED_CHATS_STORE)) {
          db.createObjectStore(UNIFIED_CHATS_STORE);
        }
        for (const extra of extraStores) {
          if (extra && !db.objectStoreNames.contains(extra)) {
            db.createObjectStore(extra);
          }
        }
      };
      req.onsuccess = () => {
        const db = req.result;
        db.onversionchange = () => {
          try {
            db.close();
          } catch {}
          entry.dbPromise = null;
        };
        db.onclose = () => {
          entry.dbPromise = null;
        };
        resolve(db);
      };
      req.onerror = () => reject(req.error || new Error("IndexedDB open failed"));
      req.onblocked = () => reject(new Error("IndexedDB open was blocked"));
    }).catch((err) => {
      entry.dbPromise = null;
      throw err;
    });
  }
  const db = await entry.dbPromise;
  if (migrateLegacy) {
    await migrateLegacyDatabasesOnce(idb, db, dbName, entry);
  }
  return db;
}

function isInvalidStateError(err) {
  return err?.name === "InvalidStateError" || /InvalidStateError/i.test(String(err?.message || ""));
}

/** Run a single IndexedDB transaction against the unified DB (reopening and retrying once if closed). */
export async function transactUnifiedDb(
  idb,
  storeName,
  mode,
  fill,
  { dbName = UNIFIED_DB_NAME, version = UNIFIED_DB_VERSION, migrateLegacy = true } = {}
) {
  const entry = idb?.open ? getPoolEntry(idb, dbName) : null;
  const extraStores =
    storeName && storeName !== UNIFIED_KV_STORE && storeName !== UNIFIED_CHATS_STORE ? [storeName] : [];
  for (let attempt = 0; attempt < 2; attempt++) {
    const db = await openUnifiedDb(idb, { dbName, version, extraStores, migrateLegacy });
    try {
      return await runTxOnDb(db, storeName, mode, fill, () => {
        if (entry) entry.dbPromise = null;
      });
    } catch (err) {
      if (attempt === 0 && isInvalidStateError(err)) {
        if (entry) entry.dbPromise = null;
        continue;
      }
      throw err;
    }
  }
}

export function createSecureStore({
  indexedDB: explicitIdb = undefined,
  fallbackArea: explicitFallback = undefined,
  dbName = UNIFIED_DB_NAME,
  storeName = UNIFIED_KV_STORE,
} = {}) {
  function resolveIdb() {
    return explicitIdb !== undefined ? explicitIdb : globalThis.indexedDB;
  }

  function resolveFallback() {
    return explicitFallback !== undefined ? explicitFallback : globalThis.chrome?.storage?.local;
  }

  async function transact(idb, mode, fill) {
    return transactUnifiedDb(idb, storeName, mode, fill, { dbName, migrateLegacy: true });
  }

  const storeApi = {
    isIndexedDbBackend() {
      return Boolean(resolveIdb()?.open);
    },

    async get(keys) {
      const list = normalizeKeys(keys);
      if (list.length === 0) return {};
      const idb = resolveIdb();
      const localArea = resolveFallback();
      if (!idb?.open) {
        if (!localArea?.get) return {};
        const raw = await localArea.get(list);
        const out = {};
        if (raw && typeof raw === "object") {
          for (const k of list) {
            if (raw[k] !== undefined) out[k] = raw[k];
          }
        }
        return out;
      }

      const readKeys = [...list, MIGRATED_META_KEY];
      const rawIdb = await transact(idb, "readonly", (store, out) => {
        for (const key of readKeys) {
          const req = store.get(key);
          req.onsuccess = () => {
            if (req.result !== undefined) out[key] = req.result;
          };
        }
      });

      const migratedSet = new Set(
        Array.isArray(rawIdb[MIGRATED_META_KEY])
          ? rawIdb[MIGRATED_META_KEY].filter((k) => typeof k === "string")
          : []
      );
      const out = {};
      const toCheckLegacy = [];
      for (const k of list) {
        if (k in rawIdb) {
          out[k] = rawIdb[k];
        } else if (!migratedSet.has(k)) {
          toCheckLegacy.push(k);
        }
      }

      if (toCheckLegacy.length > 0 && localArea?.get) {
        let legacy = {};
        try {
          legacy = (await localArea.get(toCheckLegacy)) || {};
        } catch {
          legacy = {};
        }
        const migratedValues = {};
        const migratedKeys = [];
        for (const k of toCheckLegacy) {
          if (legacy[k] !== undefined) {
            migratedValues[k] = legacy[k];
            migratedKeys.push(k);
          }
          migratedSet.add(k);
        }
        // Write migrated values only if not concurrently written by set(), and mark keys checked.
        const resolvedDuringWrite = await transact(idb, "readwrite", (store, written) => {
          const metaReq = store.get(MIGRATED_META_KEY);
          metaReq.onsuccess = () => {
            const cur = new Set(Array.isArray(metaReq.result) ? metaReq.result : []);
            for (const k of toCheckLegacy) cur.add(k);
            store.put([...cur], MIGRATED_META_KEY);
          };
          for (const k of migratedKeys) {
            const checkReq = store.get(k);
            checkReq.onsuccess = () => {
              if (checkReq.result === undefined) {
                store.put(migratedValues[k], k);
                written[k] = migratedValues[k];
              } else {
                written[k] = checkReq.result;
              }
            };
          }
        });
        for (const k of migratedKeys) {
          out[k] = k in resolvedDuringWrite ? resolvedDuringWrite[k] : migratedValues[k];
        }
        if (migratedKeys.length > 0 && localArea?.remove) {
          try {
            await localArea.remove(migratedKeys);
          } catch {}
        }
      }

      return out;
    },

    async set(items) {
      const entries = Object.entries(items || {}).filter(([k]) => k && !INTERNAL_META_KEYS.has(k));
      if (entries.length === 0) return;
      const idb = resolveIdb();
      const localArea = resolveFallback();
      if (!idb?.open) {
        if (!localArea?.set) return;
        await localArea.set(Object.fromEntries(entries));
        return;
      }

      const keys = entries.map(([k]) => k);
      await transact(idb, "readwrite", (store) => {
        const metaReq = store.get(MIGRATED_META_KEY);
        metaReq.onsuccess = () => {
          const cur = new Set(Array.isArray(metaReq.result) ? metaReq.result : []);
          for (const k of keys) cur.add(k);
          store.put([...cur], MIGRATED_META_KEY);
        };
        for (const [k, v] of entries) {
          store.put(v, k);
        }
      });

      if (localArea?.remove) {
        try {
          await localArea.remove(keys);
        } catch {}
      }
    },

    async remove(keys) {
      const list = normalizeKeys(keys);
      if (list.length === 0) return;
      const idb = resolveIdb();
      const localArea = resolveFallback();
      if (!idb?.open) {
        if (localArea?.remove) await localArea.remove(list);
        return;
      }

      await transact(idb, "readwrite", (store) => {
        const metaReq = store.get(MIGRATED_META_KEY);
        metaReq.onsuccess = () => {
          const cur = new Set(Array.isArray(metaReq.result) ? metaReq.result : []);
          for (const k of list) cur.add(k);
          store.put([...cur], MIGRATED_META_KEY);
        };
        for (const k of list) {
          store.delete(k);
        }
      });

      if (localArea?.remove) {
        try {
          await localArea.remove(list);
        } catch {}
      }
    },

    async migrateKeys(keys = SECURE_KEYS) {
      return storeApi.get(keys);
    },
  };

  return storeApi;
}

function normalizeChatList(chats, limit = MAX_IDB_CHATS) {
  const seen = new Set();
  const valid = [];
  for (const c of Array.isArray(chats) ? chats : []) {
    if (!c || typeof c !== "object" || typeof c.id !== "string" || !c.id || c.id === CHAT_INDEX_KEY) {
      continue;
    }
    if (seen.has(c.id)) continue;
    seen.add(c.id);
    valid.push(c);
  }
  valid.sort((a, b) => (b.updatedAt || b.createdAt || 0) - (a.updatedAt || a.createdAt || 0));
  return valid.slice(0, Math.max(0, Number(limit) || MAX_IDB_CHATS));
}

/**
 * Create a unified IndexedDB facade over `"agyDb"` providing both `"kv"` key-value access
 * and `"chats"` offline chat history persistence (up to 80 full chats without chrome.storage.local quota).
 */
export function createUnifiedDb({
  indexedDB: explicitIdb = undefined,
  fallbackArea: explicitFallback = undefined,
  dbName = UNIFIED_DB_NAME,
  kvStoreName = UNIFIED_KV_STORE,
  chatsStoreName = UNIFIED_CHATS_STORE,
} = {}) {
  const kv = createSecureStore({
    indexedDB: explicitIdb,
    fallbackArea: explicitFallback,
    dbName,
    storeName: kvStoreName,
  });

  function resolveIdb() {
    return explicitIdb !== undefined ? explicitIdb : globalThis.indexedDB;
  }

  function resolveFallback() {
    return explicitFallback !== undefined ? explicitFallback : globalThis.chrome?.storage?.local;
  }

  return {
    isIndexedDbBackend() {
      return kv.isIndexedDbBackend();
    },

    get(keys) {
      return kv.get(keys);
    },

    set(items) {
      return kv.set(items);
    },

    remove(keys) {
      return kv.remove(keys);
    },

    migrateKeys(keys = SECURE_KEYS) {
      return kv.migrateKeys(keys);
    },

    async getChatHistory() {
      const idb = resolveIdb();
      const localArea = resolveFallback();
      if (!idb?.open) {
        if (!localArea?.get) return [];
        const raw = await localArea.get(["chatHistory"]).catch(() => ({}));
        return Array.isArray(raw?.chatHistory) ? raw.chatHistory : [];
      }

      const idxRes = await transactUnifiedDb(
        idb,
        chatsStoreName,
        "readonly",
        (store, out) => {
          const req = store.get(CHAT_INDEX_KEY);
          req.onsuccess = () => {
            out.ids = Array.isArray(req.result) ? req.result : null;
          };
        },
        { dbName, migrateLegacy: true }
      );

      if (Array.isArray(idxRes.ids)) {
        const ids = idxRes.ids.filter((id) => typeof id === "string" && id && id !== CHAT_INDEX_KEY);
        if (ids.length === 0) return [];
        const loaded = await transactUnifiedDb(
          idb,
          chatsStoreName,
          "readonly",
          (store, out) => {
            for (const id of ids) {
              const r = store.get(id);
              r.onsuccess = () => {
                if (r.result && typeof r.result === "object") out[id] = r.result;
              };
            }
          },
          { dbName, migrateLegacy: false }
        );
        const ordered = [];
        for (const id of ids) {
          if (id in loaded) ordered.push(loaded[id]);
        }
        return normalizeChatList(ordered, MAX_IDB_CHATS);
      }

      // Fallback when store was populated without __chatIndex (e.g. external writer)
      const allRes = await transactUnifiedDb(
        idb,
        chatsStoreName,
        "readonly",
        (store, out) => {
          if (typeof store.getAll === "function") {
            const req = store.getAll();
            req.onsuccess = () => {
              out.items = Array.isArray(req.result) ? req.result : [];
            };
          }
        },
        { dbName, migrateLegacy: false }
      );
      return normalizeChatList(allRes.items || [], MAX_IDB_CHATS);
    },

    async setChatHistory(chats) {
      const list = normalizeChatList(chats, MAX_IDB_CHATS);
      const idb = resolveIdb();
      const localArea = resolveFallback();
      if (!idb?.open) {
        if (localArea?.set) {
          await localArea.set({ chatHistory: list });
        }
        return { ok: true, backend: "storage.local", count: list.length };
      }

      const nextIds = list.map((c) => c.id);
      const nextIdSet = new Set(nextIds);
      await transactUnifiedDb(
        idb,
        chatsStoreName,
        "readwrite",
        (store) => {
          const idxReq = store.get(CHAT_INDEX_KEY);
          idxReq.onsuccess = () => {
            const prevIds = Array.isArray(idxReq.result) ? idxReq.result : [];
            for (const oldId of prevIds) {
              if (typeof oldId === "string" && oldId && !nextIdSet.has(oldId)) {
                store.delete(oldId);
              }
            }
            for (const chat of list) {
              store.put(chat, chat.id);
            }
            store.put(nextIds, CHAT_INDEX_KEY);
          };
        },
        { dbName, migrateLegacy: true }
      );

      return { ok: true, backend: "indexeddb", count: list.length };
    },
  };
}

export const secureStore = createSecureStore();
export const unifiedDb = createUnifiedDb();
