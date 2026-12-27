/**
 * CDP session attachment, detachment, target reconciliation, focus emulation,
 * hidden-tab wakeup, bounded CDP command transport, and JS dialog handling.
 */

import {
  createTab,
  removeTabs,
  setTabMuted,
  updateTab,
} from "../chrome_tab_guard.js";
import { GUARD_FETCH_PATTERNS } from "../local_network_guard.js";
import {
  CDP_VERSION,
  DEFAULT_CDP_TIMEOUT_MS,
  DIALOG_COMMAND_TIMEOUT_MS,
  NETWORK_MAX_RESOURCE_BUFFER_BYTES,
  NETWORK_MAX_TOTAL_BUFFER_BYTES,
  OWNERSHIP_PROBE_TIMEOUT_MS,
  PRE_ATTACH_DIALOG_NOTE,
  RENDERER_PROBE_TIMEOUT_MS,
  TAB_HIDE_DWELL_MS,
  preAttachDialogMessage,
  stripForeignExtensionIframesInPage,
} from "./constants.js";

export function clearTabTransientState(mgr, tabId, { includeLogs = false } = {}) {
  mgr.enabledDomains.delete(tabId);
  mgr.childSessions.delete(tabId);
  mgr._sessionCounters.delete(tabId);
  mgr.inflightRequests.delete(tabId);
  mgr.lastNetActivity.delete(tabId);
  mgr.navigatingTabs.delete(tabId);
  mgr.mainFrameIds.delete(tabId);
  mgr.axNodeMap.delete(tabId);
  mgr.ownWorlds.delete(tabId);
  mgr.pendingDialogs.delete(tabId);
  mgr._dialogWaiters.delete(tabId);
  mgr._autoAcceptBeforeUnload.delete(tabId);
  mgr._fileChooserWaiters.delete(tabId);
  mgr._fileChooserChains.delete(tabId);
  const dragWaiter = mgr.dragInterceptWaiters?.get?.(tabId);
  if (dragWaiter) {
    mgr.dragInterceptWaiters.delete(tabId);
    try {
      dragWaiter.reject?.(new Error("CDP detached while waiting for drag intercept"));
    } catch {}
  }
  mgr._shotDprHints?.delete(tabId);
  mgr.lastPointerByTab.delete(tabId);
  mgr.motionPacer.clearTab(tabId);
  if (includeLogs) {
    mgr.navRequests.delete(tabId);
    mgr.consoleLogs.delete(tabId);
    mgr.networkLogs.delete(tabId);
    mgr.tabHosts.delete(tabId);
  }
}

export function isUrlAllowedByPolicy(mgr, rawUrl) {
  if (!mgr.policy || !rawUrl) return true;
  const check = mgr.policy.validateUrl(rawUrl);
  return Boolean(check && check.allowed);
}

export function notifyDialogWaiters(mgr, tabId, dlg) {
  const waiters = mgr._dialogWaiters.get(tabId);
  if (!waiters) return;
  mgr._dialogWaiters.delete(tabId);
  for (const resolve of waiters) {
    try {
      resolve(dlg);
    } catch {}
  }
}

/**
 * Resolves with the dialog when a JavaScript dialog opens on the tab from now on. Call cancel() when done.
 */
export function onceDialogOpened(mgr, tabId) {
  let waiter = null;
  const promise = new Promise((resolve) => {
    waiter = resolve;
    let set = mgr._dialogWaiters.get(tabId);
    if (!set) {
      set = new Set();
      mgr._dialogWaiters.set(tabId, set);
    }
    set.add(waiter);
  });
  const cancel = () => {
    const set = mgr._dialogWaiters.get(tabId);
    if (set && waiter) {
      set.delete(waiter);
      if (set.size === 0) mgr._dialogWaiters.delete(tabId);
    }
  };
  return { promise, cancel };
}

/**
 * Auto-accept `beforeunload` dialogs on this tab while a forced navigation is in progress.
 */
export function armBeforeUnloadAutoAccept(mgr, tabId) {
  mgr._autoAcceptBeforeUnload.add(tabId);
  return {
    cancel: () => {
      mgr._autoAcceptBeforeUnload.delete(tabId);
    },
  };
}

export function notifyFileChooserWaiters(mgr, tabId, params) {
  const waiters = mgr._fileChooserWaiters.get(tabId);
  if (!waiters) return;
  mgr._fileChooserWaiters.delete(tabId);
  for (const resolve of waiters) {
    try {
      resolve(params);
    } catch {}
  }
}

// A dialog that opened before the debugger attached produces no Page.javascriptDialogOpening event. We only
// see that the page stops answering, so record a placeholder that tools can report (see ensureAttached).
export function notePreAttachDialog(mgr, tabId) {
  if (mgr.pendingDialogs.has(tabId)) return;
  mgr.pendingDialogs.set(tabId, {
    type: "unknown",
    message: "",
    defaultPrompt: "",
    url: "",
    openedAt: Date.now(),
    openedBeforeDebugger: true,
    note: PRE_ATTACH_DIALOG_NOTE,
  });
}

export function clearPreAttachDialog(mgr, tabId) {
  if (mgr.pendingDialogs.get(tabId)?.openedBeforeDebugger) {
    mgr.pendingDialogs.delete(tabId);
  }
}

export function assertNoBlockingDialog(mgr, tabId) {
  const dlg = mgr.pendingDialogs.get(tabId);
  if (dlg?.openedBeforeDebugger) {
    throw new Error(preAttachDialogMessage(tabId));
  }
  if (dlg) {
    throw new Error(
      `A JavaScript ${dlg.type || "modal"} dialog is open (${String(dlg.message || "").slice(0, 120)}). Call browser_handle_dialog first.`
    );
  }
}

export async function sendInputWithDialogGuard(mgr, tabId, method, params) {
  mgr._assertNoBlockingDialog(tabId);
  let resolveWaiter = null;
  const dialogPromise = new Promise((resolve) => {
    resolveWaiter = (dlg) => resolve({ __dialogOpened: true, dialog: dlg });
    let set = mgr._dialogWaiters.get(tabId);
    if (!set) {
      set = new Set();
      mgr._dialogWaiters.set(tabId, set);
    }
    set.add(resolveWaiter);
  });
  const sendPromise = mgr.send(tabId, method, params);
  // Prevent unhandled rejection if dialogPromise wins the race and the tab later detaches
  sendPromise.catch(() => {});
  try {
    const res = await Promise.race([sendPromise, dialogPromise]);
    if (res && res.__dialogOpened) {
      return { dialogOpened: true, dialog: res.dialog };
    }
    return { dialogOpened: false, result: res };
  } finally {
    const set = mgr._dialogWaiters.get(tabId);
    if (set && resolveWaiter) {
      set.delete(resolveWaiter);
      if (set.size === 0) mgr._dialogWaiters.delete(tabId);
    }
  }
}

export async function isOwnedByThisExtension(_mgr, tabId) {
  // chrome.debugger.getTargets() cannot answer this: tab targets carry no extensionId, so any outside debugger
  // (DevTools, another extension, a remote CDP client) looked like ours. chrome.debugger.sendCommand only
  // reaches a tab through a session that THIS extension holds, so ask the tab something cheap. The browser
  // answers Target.getTargetInfo itself, so it works even while a dialog blocks the page.
  if (!chrome?.debugger?.sendCommand) return false;
  let timer = null;
  try {
    return await Promise.race([
      chrome.debugger.sendCommand({ tabId }, "Target.getTargetInfo", {}).then(
        () => true,
        () => false
      ),
      new Promise((resolve) => {
        timer = setTimeout(() => resolve(false), OWNERSHIP_PROBE_TIMEOUT_MS);
      }),
    ]);
  } catch {
    return false;
  } finally {
    if (timer != null) clearTimeout(timer);
  }
}

export async function ensureAttached(mgr, tabId) {
  if (mgr.attachedTabs.has(tabId)) return false;
  const inflight = mgr._attachPromises.get(tabId);
  if (inflight) return inflight;

  const task = (async () => {
    mgr._attachSeq += 1;
    const generation = mgr._attachSeq;
    mgr._attachGeneration.set(tabId, generation);
    let recoveredSelf = false;
    try {
      await chrome.debugger.attach({ tabId }, CDP_VERSION);
    } catch (err) {
      const msg = String(err?.message || err || "");
      // Chrome reports "Another debugger is already attached to the tab with id: N." when THIS extension still
      // holds a session on the tab, typically after the service worker restarted (the session survives, our
      // in-memory state does not). An outside debugger does not make chrome.debugger.attach fail. Adopt the
      // session only after it has answered us.
      if (!/already attached/i.test(msg)) {
        const isForeignExtInterference =
          /(?:chrome-extension:\/\/|different extension|another extension|extension.*iframe|iframe.*extension)/i.test(
            msg
          );
        if (mgr.stripForeignExtensionIframes && isForeignExtInterference && chrome?.scripting?.executeScript) {
          let removedCount = 0;
          try {
            const ownId = chrome?.runtime?.id || "";
            const res = await chrome.scripting.executeScript({
              target: { tabId },
              func: stripForeignExtensionIframesInPage,
              args: [ownId],
            });
            removedCount = Number(res?.[0]?.result?.removed || 0);
          } catch {}
          if (removedCount > 0 && mgr._attachGeneration.get(tabId) === generation) {
            try {
              await chrome.debugger.attach({ tabId }, CDP_VERSION);
            } catch (retryErr) {
              if (mgr._attachGeneration.get(tabId) === generation) mgr._attachGeneration.delete(tabId);
              throw retryErr;
            }
          } else {
            if (mgr._attachGeneration.get(tabId) === generation) mgr._attachGeneration.delete(tabId);
            throw err;
          }
        } else {
          if (mgr._attachGeneration.get(tabId) === generation) mgr._attachGeneration.delete(tabId);
          throw err;
        }
      } else {
        if (!(await mgr._isOwnedByThisExtension(tabId))) {
          if (mgr._attachGeneration.get(tabId) === generation) mgr._attachGeneration.delete(tabId);
          throw new Error(
            `${msg} The existing debugger session does not answer this extension. Close Chrome DevTools or any other debugger on this tab and retry.`
          );
        }
        recoveredSelf = true;
      }
    }
    if (mgr._attachGeneration.get(tabId) !== generation) {
      // H3: detach() or onDetach invalidated this attach attempt while chrome.debugger.attach was in flight
      try {
        await chrome.debugger.detach({ tabId });
      } catch {}
      throw new Error(`Debugger session for tab ${tabId} was detached while attaching.`);
    }
    // C2 / P1-4: Always sync tabHosts from live tab/root-frame origin on attach so a tab that
    // navigated cross-origin while detached never stamps its stale prior origin onto new events
    // or leaks prior-origin console/network buffers.
    const syncOriginOnAttach = (liveOrigin) => {
      if (!liveOrigin) return;
      const prevOrigin = mgr.tabHosts.get(tabId) || "";
      if (prevOrigin && prevOrigin !== liveOrigin) {
        const conBuf = mgr.consoleLogs.get(tabId);
        if (conBuf) {
          mgr.consoleLogs.set(
            tabId,
            conBuf.filter((e) => e.origin === liveOrigin)
          );
        }
        const netMap = mgr.networkLogs.get(tabId);
        if (netMap) {
          for (const [k, v] of [...netMap.entries()]) {
            if (v.origin !== liveOrigin) netMap.delete(k);
          }
        }
        mgr.pendingDialogs.delete(tabId);
      }
      mgr.tabHosts.set(tabId, liveOrigin);
    };
    if (typeof chrome !== "undefined" && chrome?.tabs?.get) {
      try {
        const liveTab = await chrome.tabs.get(tabId);
        const seedOrigin = mgr._originOf(liveTab?.url || liveTab?.pendingUrl || "");
        syncOriginOnAttach(seedOrigin);
      } catch {}
    }
    const applyFrameTree = (results) => {
      const frameTreeRes = results?.[4]?.status === "fulfilled" ? results[4].value : null;
      const rootFrameId = frameTreeRes?.frameTree?.frame?.id;
      if (rootFrameId) {
        mgr.mainFrameIds.set(tabId, rootFrameId);
      }
      const frame = frameTreeRes?.frameTree?.frame;
      const rawFrameUrl = String(frame?.url || "");
      const rootFrameUrl = /^chrome-error:/i.test(rawFrameUrl)
        ? String(frame?.unreachableUrl || "")
        : rawFrameUrl;
      if (rootFrameUrl) {
        const ftOrigin = mgr._originOf(rootFrameUrl);
        syncOriginOnAttach(ftOrigin);
      }
    };
    // H9: Only record each domain in enabledDomains once its CDP enable command actually resolves,
    // never unconditionally after attachInitTimeoutMs expires.
    const markDomainEnabled = (domainName) => {
      if (mgr._attachGeneration.get(tabId) !== generation) return;
      let set = mgr.enabledDomains.get(tabId);
      if (!set) {
        set = new Set();
        mgr.enabledDomains.set(tabId, set);
      }
      set.add(domainName);
    };
    const enableCoreDomain = (domainName, promise) =>
      promise.then((val) => {
        markDomainEnabled(domainName);
        return val;
      });
    // Enable core low-overhead domains immediately with bounded Network buffers;
    // DOM and Accessibility are lazily enabled on first demand via _ensureDomain().
    // N5: a session adopted after a service-worker restart already has Runtime enabled, and a second enable
    // reports nothing, so this instance would never learn its own isolated worlds. Disable first: the enable
    // then reports every live context again (and replays the console messages this fresh instance lost).
    const runtimeEnable = enableCoreDomain(
      "Runtime",
      recoveredSelf
        ? chrome.debugger
            .sendCommand({ tabId }, "Runtime.disable", {})
            .catch(() => {})
            .then(() => chrome.debugger.sendCommand({ tabId }, "Runtime.enable", {}))
        : chrome.debugger.sendCommand({ tabId }, "Runtime.enable", {})
    );
    const initPromise = Promise.allSettled([
      runtimeEnable,
      enableCoreDomain("Log", chrome.debugger.sendCommand({ tabId }, "Log.enable", {})),
      enableCoreDomain(
        "Network",
        chrome.debugger.sendCommand({ tabId }, "Network.enable", {
          maxTotalBufferSize: NETWORK_MAX_TOTAL_BUFFER_BYTES,
          maxResourceBufferSize: NETWORK_MAX_RESOURCE_BUFFER_BYTES,
        })
      ),
      enableCoreDomain("Page", chrome.debugger.sendCommand({ tabId }, "Page.enable", {})),
      chrome.debugger.sendCommand({ tabId }, "Page.getFrameTree", {}),
      chrome.debugger.sendCommand({ tabId }, "Target.setAutoAttach", {
        autoAttach: true,
        waitForDebuggerOnStart: true,
        flatten: true,
        filter: [{ type: "iframe", exclude: false }],
      }),
      // N6: every main-frame / iframe document request pauses for the local-network guard
      chrome.debugger.sendCommand({ tabId }, "Fetch.enable", { patterns: GUARD_FETCH_PATTERNS }),
    ]);
    // These commands need the page itself. A JavaScript dialog that opened before we attached freezes it
    // (and Chrome sends no event for that dialog), so never wait on them unbounded: that hung every tool,
    // browser_handle_dialog included, until the Hub's 120 s timeout.
    let initTimer = null;
    const outcome = await Promise.race([
      initPromise.then((results) => ({ results })),
      new Promise((resolve) => {
        initTimer = setTimeout(() => resolve({ timedOut: true }), mgr.attachInitTimeoutMs);
      }),
    ]);
    if (initTimer != null) clearTimeout(initTimer);
    // H3: re-check generation after awaiting init commands so a concurrent detach never leaves attachedTabs poisoned
    if (mgr._attachGeneration.get(tabId) !== generation) {
      throw new Error(`Debugger session for tab ${tabId} was detached while attaching.`);
    }
    if (outcome.timedOut) {
      mgr._notePreAttachDialog(tabId);
      initPromise.then((results) => {
        if (mgr._attachGeneration.get(tabId) !== generation || !mgr.attachedTabs.has(tabId)) return;
        applyFrameTree(results);
        // The page answers again: the dialog was closed (or the page stopped being busy).
        mgr._clearPreAttachDialog(tabId);
      });
    } else {
      applyFrameTree(outcome.results);
    }
    mgr.attachedTabs.add(tabId);
    if (!mgr.enabledDomains.has(tabId)) {
      mgr.enabledDomains.set(tabId, new Set());
    }
    return !recoveredSelf;
  })();

  mgr._attachPromises.set(tabId, task);
  try {
    return await task;
  } finally {
    if (mgr._attachPromises.get(tabId) === task) {
      mgr._attachPromises.delete(tabId);
    }
  }
}

export async function ensureNetworkEnabled(mgr, tabId, sessionId = null) {
  await mgr.ensureAttached(tabId);
  const key = sessionId ? `Network@${sessionId}` : "Network";
  let set = mgr.enabledDomains.get(tabId);
  if (!set) {
    set = new Set();
    mgr.enabledDomains.set(tabId, set);
  }
  if (set.has(key)) return;
  await mgr.send(
    tabId,
    "Network.enable",
    {
      maxTotalBufferSize: sessionId ? 2 * 1024 * 1024 : NETWORK_MAX_TOTAL_BUFFER_BYTES,
      maxResourceBufferSize: sessionId ? 512 * 1024 : NETWORK_MAX_RESOURCE_BUFFER_BYTES,
    },
    { sessionId }
  );
  set.add(key);
}

export async function ensureDomain(mgr, tabId, domain, sessionId = null) {
  if (domain === "Network") {
    return mgr.ensureNetworkEnabled(tabId, sessionId);
  }
  await mgr.ensureAttached(tabId);
  const key = sessionId ? `${domain}@${sessionId}` : domain;
  let set = mgr.enabledDomains.get(tabId);
  if (!set) {
    set = new Set();
    mgr.enabledDomains.set(tabId, set);
  }
  if (set.has(key)) return;
  await mgr.send(tabId, `${domain}.enable`, {}, { sessionId });
  set.add(key);
}

export async function restoreAutoMutedTab(mgr, tabId) {
  if (!mgr.autoMutedTabs.has(tabId)) return false;
  mgr.autoMutedTabs.delete(tabId);
  try {
    mgr.onAutoMutedChange?.();
  } catch {}
  if (await setTabMuted(tabId, false)) {
    return true;
  }
  return false;
}

/**
 * Toggle CDP focus emulation for a tab. When enabling on an unmuted background tab,
 * preemptively mutes the tab (tracked in `autoMutedTabs`) and unmutes cleanly on
 * `enabled === false` or `detach(tabId)` so background video/audio never blasts unexpectedly.
 */
export async function setFocusEmulation(mgr, tabId, enabled) {
  const want = Boolean(enabled);
  if (want) {
    let didAutoMute = false;
    if (typeof chrome !== "undefined" && chrome?.tabs?.get && chrome?.tabs?.update) {
      try {
        const tab = await chrome.tabs.get(tabId);
        const isBackground = Boolean(tab && tab.active === false);
        const alreadyMuted = Boolean(tab?.mutedInfo?.muted);
        if (isBackground && !alreadyMuted) {
          if (await setTabMuted(tabId, true)) {
            mgr.autoMutedTabs.add(tabId);
            didAutoMute = true;
            try {
              mgr.onAutoMutedChange?.();
            } catch {}
          }
        }
      } catch {}
    }
    try {
      await mgr.send(tabId, "Emulation.setFocusEmulationEnabled", { enabled: true });
    } catch (err) {
      // H11: If enabling focus emulation throws after preemptive mute, unmute cleanly so tab isn't stuck muted.
      if (didAutoMute) {
        await mgr._restoreAutoMutedTab(tabId);
      }
      throw err;
    }
    mgr.focusEmulatedTabs.add(tabId);
    return { ok: true, enabled: true, autoMuted: mgr.autoMutedTabs.has(tabId) };
  }
  if (mgr.attachedTabs.has(tabId)) {
    try {
      await mgr.send(tabId, "Emulation.setFocusEmulationEnabled", { enabled: false });
    } catch {}
  }
  mgr.focusEmulatedTabs.delete(tabId);
  const unmuted = await mgr._restoreAutoMutedTab(tabId);
  return { ok: true, enabled: false, unmuted };
}

/**
 * Wake a throttled/stalled Chromium background compositor with a throwaway 1%-quality JPEG screenshot.
 */
export async function wakeHiddenTab(mgr, tabId, { timeoutMs = 4_000 } = {}) {
  try {
    await mgr.send(
      tabId,
      "Page.captureScreenshot",
      { format: "jpeg", quality: 1, fromSurface: true },
      { timeoutMs }
    );
    return { ok: true };
  } catch (err) {
    return { ok: false, error: String(err?.message || err || "wake_failed") };
  }
}

export async function detach(mgr, tabId) {
  mgr._attachPromises.delete(tabId);
  mgr._attachGeneration.delete(tabId);
  mgr.attachedTabs.delete(tabId);
  mgr.focusEmulatedTabs.delete(tabId);
  mgr._clearTabTransientState(tabId, { includeLogs: false });
  await mgr._restoreAutoMutedTab(tabId);
  try {
    await chrome.debugger.detach({ tabId });
  } catch {}
}

/**
 * A1: a tab that leaves for a restricted or denied URL loses its console and network logs and its debugger. It is
 * treated the same way whichever event reports it first: Page.frameNavigated, chrome.tabs.onUpdated
 * (background.js calls noteTabDestination) or Chrome's own detach (onDetach). A plain detach keeps the logs (T5).
 */
export async function detachForDeniedNavigation(mgr, tabId, { onlyIfAttached = false } = {}) {
  mgr.networkLogs.delete(tabId);
  mgr.consoleLogs.delete(tabId);
  mgr.pendingDialogs.delete(tabId);
  mgr.tabHosts.delete(tabId);
  mgr.navRequests.delete(tabId);
  if (onlyIfAttached && !mgr.attachedTabs.has(tabId) && !mgr._attachPromises.has(tabId)) {
    // H9: after an MV3 SW restart, attachedTabs is empty even if Chrome still has our debugger attached
    let surviving = false;
    if (chrome?.debugger?.getTargets) {
      try {
        const targets = await chrome.debugger.getTargets();
        const match = (targets || []).some(
          (t) =>
            t?.attached &&
            t.tabId === tabId &&
            (!t.extensionId || !chrome?.runtime?.id || t.extensionId === chrome.runtime.id)
        );
        if (match) {
          surviving = await mgr._isOwnedByThisExtension(tabId);
        }
      } catch {}
    }
    if (!surviving) return;
  }
  await mgr.detach(tabId);
}

/**
 * H9: reconcile surviving chrome.debugger sessions after an MV3 Service Worker wake/restart.
 * Adopts sessions owned by this extension and detaches any tab that moved onto a policy-denied URL.
 */
export async function reconcileAttachedTargets(mgr) {
  if (!chrome?.debugger?.getTargets) return [];
  let targets = [];
  try {
    targets = await chrome.debugger.getTargets();
  } catch {
    return [];
  }
  const liveTabIds = new Set();
  const adopted = [];
  for (const t of targets || []) {
    if (!t?.attached || typeof t.tabId !== "number") continue;
    if (t.extensionId && chrome?.runtime?.id && t.extensionId !== chrome.runtime.id) continue;
    if (!(await mgr._isOwnedByThisExtension(t.tabId))) continue;
    liveTabIds.add(t.tabId);
    if (mgr.attachedTabs.has(t.tabId)) continue;
    let tabUrl = String(t.url || "");
    try {
      if (chrome?.tabs?.get) {
        const tab = await chrome.tabs.get(t.tabId);
        tabUrl = String(tab?.pendingUrl || tab?.url || tabUrl);
      }
    } catch {}
    if (mgr.policy && tabUrl && !mgr._isUrlAllowedByPolicy(tabUrl)) {
      liveTabIds.delete(t.tabId);
      await mgr.detachForDeniedNavigation(t.tabId).catch(() => {});
      continue;
    }
    try {
      await mgr.ensureAttached(t.tabId);
      adopted.push(t.tabId);
    } catch {}
  }
  for (const id of [...mgr.attachedTabs]) {
    if (!liveTabIds.has(id) && !mgr._attachPromises.has(id)) {
      mgr.attachedTabs.delete(id);
      mgr._attachGeneration.delete(id);
      mgr.focusEmulatedTabs.delete(id);
      mgr._clearTabTransientState(id, { includeLogs: false });
      await mgr._restoreAutoMutedTab(id);
    }
  }
  for (const id of [...mgr.focusEmulatedTabs]) {
    if (!liveTabIds.has(id) && !mgr.attachedTabs.has(id) && !mgr._attachPromises.has(id)) {
      mgr.focusEmulatedTabs.delete(id);
    }
  }
  for (const id of [...mgr.autoMutedTabs]) {
    if (!liveTabIds.has(id) && !mgr.attachedTabs.has(id) && !mgr._attachPromises.has(id)) {
      await mgr._restoreAutoMutedTab(id);
    }
  }
  return adopted;
}

/**
 * chrome.tabs.onUpdated reports the tab's new or pending URL. Returns true when it is restricted or denied and the
 * tab's logs and debugger were dropped (also when Chrome had already detached the debugger itself).
 */
export async function noteTabDestination(mgr, tabId, url) {
  if (!url || mgr._isUrlAllowedByPolicy(url)) return false;
  await mgr.detachForDeniedNavigation(tabId, { onlyIfAttached: true });
  return true;
}

export async function wipeLogsIfTabLeftForDeniedUrl(mgr, tabId) {
  let tab = null;
  try {
    tab = await chrome.tabs.get(tabId);
  } catch {
    return false; // the tab was closed: chrome.tabs.onRemoved drops its logs
  }
  return mgr.noteTabDestination(tabId, tab?.pendingUrl || tab?.url || "");
}

export async function detachAll(mgr) {
  const ids = new Set(mgr.attachedTabs);
  if (chrome?.debugger?.getTargets) {
    try {
      const targets = await chrome.debugger.getTargets();
      for (const t of targets) {
        if (
          t.attached &&
          typeof t.tabId === "number" &&
          (!t.extensionId || t.extensionId === chrome.runtime.id)
        ) {
          ids.add(t.tabId);
        }
      }
    } catch {}
  }
  await Promise.allSettled([...ids].map((id) => mgr.detach(id)));
}

export async function send(
  mgr,
  tabId,
  method,
  params = {},
  { timeoutMs = DEFAULT_CDP_TIMEOUT_MS, sessionId = null } = {}
) {
  await mgr.ensureAttached(tabId);
  const limit = Math.max(500, Number(timeoutMs || DEFAULT_CDP_TIMEOUT_MS));
  const target = sessionId ? { tabId, sessionId } : { tabId };
  let timer = null;
  try {
    const cmdPromise = chrome.debugger.sendCommand(target, method, params);
    // Prevent unhandled rejection if timeoutPromise wins the race and Chrome later rejects cmdPromise
    cmdPromise?.catch?.(() => {});
    const timeoutPromise = new Promise((_, reject) => {
      timer = setTimeout(() => {
        reject(
          new Error(
            `CDP command ${method} timed out after ${limit}ms (renderer may be unresponsive or blocked by a modal dialog)`
          )
        );
      }, limit);
    });
    return await Promise.race([cmdPromise, timeoutPromise]);
  } finally {
    if (timer != null) clearTimeout(timer);
  }
}

export function getPendingDialog(mgr, tabId) {
  return mgr.pendingDialogs.get(tabId) || null;
}

export async function handleDialog(mgr, tabId, accept = true, promptText = undefined) {
  // ensureAttached is bounded, so a page frozen by a dialog cannot hang this call any more.
  await mgr.ensureAttached(tabId);
  const info = mgr.pendingDialogs.get(tabId) || null;
  try {
    await mgr.send(
      tabId,
      "Page.handleJavaScriptDialog",
      {
        accept: Boolean(accept),
        ...(promptText !== undefined && promptText !== null ? { promptText: String(promptText) } : {}),
      },
      { timeoutMs: DIALOG_COMMAND_TIMEOUT_MS }
    );
  } catch (err) {
    // Chrome only knows dialogs that opened while a session of ours was listening. For any other dialog it
    // answers "No dialog is showing", even though the dialog is on screen and blocks the page.
    if (!/no dialog is showing/i.test(String(err?.message || err || ""))) throw err;
    return await mgr._handleUnannouncedDialog(tabId, Boolean(accept), info);
  }
  mgr.pendingDialogs.delete(tabId);
  return { handled: true, accept: Boolean(accept), dialog: info };
}

export async function isRendererBlocked(mgr, tabId) {
  // The placeholder stays only while the attach-time commands are still unanswered.
  if (mgr.pendingDialogs.get(tabId)?.openedBeforeDebugger) return true;
  try {
    await mgr.send(
      tabId,
      "Runtime.evaluate",
      { expression: "0", returnByValue: true },
      { timeoutMs: RENDERER_PROBE_TIMEOUT_MS }
    );
    return false;
  } catch (err) {
    return /timed out/i.test(String(err?.message || err || ""));
  }
}

export async function handleUnannouncedDialog(mgr, tabId, accept, info) {
  if (!(await mgr._isRendererBlocked(tabId))) {
    mgr.pendingDialogs.delete(tabId);
    throw new Error("No dialog is showing: Chrome reports no JavaScript dialog on this tab and the page responds.");
  }
  if (accept) {
    throw new Error(
      "This JavaScript dialog opened before the debugger attached to the tab. Chrome cannot accept such a " +
        "dialog, it can only dismiss it. Call browser_handle_dialog with accept=false to dismiss it (confirm() " +
        "then returns false and prompt() returns null), then repeat the action if it must be accepted: the " +
        "debugger stays attached, so a dialog that opens again can be accepted."
    );
  }
  return await mgr._dismissPreAttachDialog(tabId, info);
}

/**
 * Dismisses a dialog that Chrome will not handle through CDP. Chrome closes a JavaScript dialog when its tab is
 * hidden, but only while no debugger is attached to the tab, so: detach, hide the tab and show it again, then
 * attach again and check that the page answers.
 */
const DIALOG_BOUNCE_WINDOW_COUNTS = new WeakMap();

export async function dismissPreAttachDialog(mgr, tabId, info) {
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const tab = await chrome.tabs.get(tabId);
  await mgr.detach(tabId);
  if (!(mgr._dialogBounceTabs instanceof Set)) {
    Object.defineProperty(mgr, "_dialogBounceTabs", {
      value: new Set(),
      enumerable: false,
      writable: true,
      configurable: true,
    });
  }
  const trackedBounceTabs = new Set([tabId]);
  mgr._dialogBounceTabs.add(tabId);
  const winKey = typeof tab?.windowId === "number" ? `window:${tab.windowId}` : null;
  let winCounts = DIALOG_BOUNCE_WINDOW_COUNTS.get(mgr);
  if (winKey) {
    if (!winCounts) {
      winCounts = new Map();
      DIALOG_BOUNCE_WINDOW_COUNTS.set(mgr, winCounts);
    }
    winCounts.set(winKey, (winCounts.get(winKey) || 0) + 1);
    mgr._dialogBounceTabs.add(winKey);
  }
  const trackBounceTab = (id) => {
    if (typeof id === "number") {
      trackedBounceTabs.add(id);
      mgr._dialogBounceTabs.add(id);
    }
  };
  let tempTabId = null;
  try {
    if (tab.active) {
      const others = typeof chrome.tabs?.query === "function"
        ? await chrome.tabs.query({ windowId: tab.windowId }).catch(() => [])
        : [];
      const hasGroup = typeof tab.groupId === "number" && tab.groupId !== -1;
      const sameGroupOther = hasGroup
        ? (others || []).find((t) => t.id !== tabId && t.groupId === tab.groupId)
        : null;
      if (sameGroupOther) {
        trackBounceTab(sameGroupOther.id);
        await updateTab(sameGroupOther.id, { active: true }, { reason: "dialog_dismiss_bounce" });
      } else {
        try {
          const temp = await createTab(
            { windowId: tab.windowId, url: "about:blank", active: true },
            { reason: "dialog_dismiss_bounce" }
          );
          tempTabId = temp.id;
          trackBounceTab(tempTabId);
        } catch {
          const fallbackOther = (others || []).find((t) => t.id !== tabId);
          if (fallbackOther) {
            trackBounceTab(fallbackOther.id);
            await updateTab(fallbackOther.id, { active: true }, { reason: "dialog_dismiss_bounce" });
          } else {
            throw new Error(`Cannot hide tab ${tabId} to close its dialog: no other tab in its window.`);
          }
        }
      }
      await sleep(TAB_HIDE_DWELL_MS);
      await updateTab(tabId, { active: true }, { reason: "dialog_dismiss_bounce" });
    } else {
      // A background tab shows its dialog once it is shown; hiding it again closes the dialog.
      // Switches strictly within tab.windowId (never focusing the OS window) and restores previous active tab.
      const [previous] = await chrome.tabs.query({ active: true, windowId: tab.windowId });
      if (previous?.id != null) trackBounceTab(previous.id);
      try {
        await updateTab(tabId, { active: true }, { reason: "dialog_dismiss_bounce" });
        await sleep(TAB_HIDE_DWELL_MS);
      } finally {
        if (previous && previous.id !== tabId) {
          await updateTab(previous.id, { active: true }, { reason: "dialog_dismiss_bounce" }).catch(() => {});
        }
      }
    }
  } finally {
    if (tempTabId != null) {
      await removeTabs(tempTabId, { reason: "dialog_dismiss_bounce_cleanup" }).catch(() => {});
    }
    for (const id of trackedBounceTabs) {
      mgr._dialogBounceTabs.delete(id);
    }
    if (winKey && winCounts) {
      const remaining = (winCounts.get(winKey) || 1) - 1;
      if (remaining <= 0) {
        winCounts.delete(winKey);
        mgr._dialogBounceTabs.delete(winKey);
      } else {
        winCounts.set(winKey, remaining);
      }
    }
  }
  await mgr.ensureAttached(tabId);
  if (await mgr._isRendererBlocked(tabId)) {
    throw new Error(
      `The page on tab ${tabId} still does not answer after Chrome was asked to close its dialog. Close the ` +
        "dialog in the browser window, or the page may be busy: wait and retry."
    );
  }
  return {
    handled: true,
    accept: false,
    dialog: info,
    opened_before_debugger: true,
    note:
      "This dialog opened before the debugger attached, so Chrome could only dismiss it (confirm() returned " +
      "false, prompt() returned null). It was closed by hiding the tab for a moment. The debugger is attached " +
      "now, so a dialog that opens again can be accepted.",
  };
}
