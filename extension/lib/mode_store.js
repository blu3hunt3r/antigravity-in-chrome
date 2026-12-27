/**
 * Where the user's saved permission modes live (W5_MODES): the unified extension-origin
 * IndexedDB (`agyDb`, store `"kv"`) opened from the service worker via `secure_store.js`.
 *
 * Not chrome.storage.local: the extension injects ISOLATED-world scripts into web pages
 * (chrome.scripting.executeScript), and those run in the page's renderer process, where
 * chrome.storage.local is readable and writable. A compromised renderer could plant relaxed modes
 * there for the next restore. IndexedDB opened here belongs to the extension origin
 * (chrome-extension://<id>); content scripts only reach the web page origin's IndexedDB.
 *
 * Security invariants preserved:
 * - Modes are NEVER read from or migrated from chrome.storage.local.
 * - Without IndexedDB, get/set/remove reject cleanly (no chrome.storage.local fallback).
 * - Legacy records in `"agyModeMemory"` are migrated transparently into `"agyDb"` by
 *   `secure_store.js` on first open in Chrome.
 *
 * The adapter has the { get(keys), set(items), remove(keys) } shape createModeMemory expects.
 */

import {
  UNIFIED_DB_NAME,
  UNIFIED_DB_VERSION,
  UNIFIED_KV_STORE,
  transactUnifiedDb,
} from "./secure_store.js";

export const MODE_DB_NAME = UNIFIED_DB_NAME;
export const MODE_DB_VERSION = UNIFIED_DB_VERSION;
export const MODE_DB_STORE = UNIFIED_KV_STORE;
// Where an earlier build of this batch kept the saved modes. Never read; removed on sight.
export const LEGACY_SAVED_MODES_KEY = "savedPermissionModes";

export function createIdbStorage({
  indexedDB = globalThis.indexedDB,
  dbName = MODE_DB_NAME,
  storeName = MODE_DB_STORE,
} = {}) {
  const keyList = (keys) => (Array.isArray(keys) ? keys : [keys]).map(String);

  function transact(mode, fill) {
    if (!indexedDB?.open) return Promise.reject(new Error("IndexedDB is not available"));
    return transactUnifiedDb(indexedDB, storeName, mode, fill, {
      dbName,
      version: MODE_DB_VERSION,
      migrateLegacy: true,
    });
  }

  return {
    get(keys) {
      return transact("readonly", (store, out) => {
        for (const key of keyList(keys)) {
          const req = store.get(key);
          req.onsuccess = () => {
            if (req.result !== undefined) out[key] = req.result;
          };
        }
      });
    },
    async set(items) {
      await transact("readwrite", (store) => {
        for (const [key, value] of Object.entries(items || {})) store.put(value, key);
      });
    },
    async remove(keys) {
      await transact("readwrite", (store) => {
        for (const key of keyList(keys)) store.delete(key);
      });
    },
  };
}

/** Remove what an earlier build saved in chrome.storage.local. It is never read or migrated. */
export async function dropLegacySavedModes(area = globalThis.chrome?.storage?.local) {
  try {
    await area?.remove?.(LEGACY_SAVED_MODES_KEY);
    return true;
  } catch {
    return false;
  }
}
