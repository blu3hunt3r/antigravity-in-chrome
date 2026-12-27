/**
 * Coalesced `tab_state_sync` ownership-change scheduler.
 *
 * Batches synchronous bursts of TabRegistry / TurnRegistry mutations into a single
 * microtask `tab_state_sync` frame, preserving exact tab deltas alongside full replaces.
 */

import { emitTabStateSync } from "./tab_manager.js";
import { getTabRegistry } from "./tab_registry.js";

export function createOwnerSyncScheduler(state, hub) {
  let pendingOwnerSyncTabIds = new Set();
  let pendingOwnerSyncFull = false;
  let ownerSyncScheduled = false;

  const scheduleOwnerSync = ({ tabIds = null, full = false } = {}) => {
    if (!hub?.authenticated) return;
    if (full) {
      pendingOwnerSyncFull = true;
    }
    if (Array.isArray(tabIds) && tabIds.length > 0) {
      for (const tid of tabIds) {
        if (Number.isInteger(tid)) pendingOwnerSyncTabIds.add(tid);
      }
    } else if (!full) {
      pendingOwnerSyncFull = true;
    }
    if (ownerSyncScheduled) return;
    ownerSyncScheduled = true;
    queueMicrotask(() => {
      ownerSyncScheduled = false;
      const isFull = pendingOwnerSyncFull;
      const ids = [...pendingOwnerSyncTabIds];
      pendingOwnerSyncFull = false;
      pendingOwnerSyncTabIds.clear();
      if (!hub?.authenticated) return;
      const reg = getTabRegistry(state);
      const tabOwners = isFull
        ? { ...reg.exportTabOwners(), ...(ids.length > 0 ? reg.exportTabOwners(ids) : {}) }
        : reg.exportTabOwners(ids);
      if (isFull || Object.keys(tabOwners).length > 0) {
        emitTabStateSync(state, hub, {
          tab_owners: tabOwners,
          ...(isFull ? { tab_owners_full_replace: true } : {}),
        });
      }
    });
  };

  return scheduleOwnerSync;
}
