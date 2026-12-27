/**
 * CDP event handling, navigation/in-flight tracking, isolated-world tracking,
 * local-network Fetch interception, and console/network log ring buffers & queries.
 */

import { GUARD_FETCH_PATTERNS } from "../local_network_guard.js";
import { isBlockedIpHost, localNetworkVerdict } from "../policy.js";
import {
  MAX_CONSOLE_ENTRIES,
  MAX_NETWORK_BODY_CHARS,
  MAX_NETWORK_ENTRIES,
  OWN_HOSTS_EXPRESSION,
  OWN_HOSTS_OBJECT_GROUP,
  SETTLE_RESOURCE_TYPES,
  formatRemoteObject,
  mergeBoundedHeaders,
  redactPostDataPreview,
  stripSensitiveHeaders,
} from "./constants.js";

export function setupListeners(mgr) {
  if (typeof chrome === "undefined" || !chrome?.debugger?.onEvent) return;
  chrome.debugger.onEvent.addListener((source, method, params) => {
    const tabId = source.tabId;
    if (tabId == null) return;
    mgr._handleCdpEvent(tabId, method, params || {}, source.sessionId || null);
  });

  chrome.debugger.onDetach.addListener((source, reason) => {
    if (source.tabId != null) {
      mgr.attachedTabs.delete(source.tabId);
      mgr._attachGeneration.delete(source.tabId);
      mgr.focusEmulatedTabs.delete(source.tabId);
      mgr._clearTabTransientState(source.tabId, { includeLogs: false });
      mgr._restoreAutoMutedTab(source.tabId).catch(() => {});
      // A1: Chrome itself detaches an extension from a tab that goes to a page extensions may not debug
      // (chrome://, the Web Store). It does so before chrome.tabs.onUpdated and Page.frameNavigated report the
      // new URL, so check where the tab is going. Any other detach keeps the logs (T5).
      if (reason === "target_closed") mgr._wipeLogsIfTabLeftForDeniedUrl(source.tabId).catch(() => {});
      try {
        mgr.onDetachCallback?.(source.tabId, reason);
      } catch {}
    }
  });

  chrome.tabs?.onRemoved?.addListener((tabId) => {
    mgr.attachedTabs.delete(tabId);
    mgr._attachGeneration.delete(tabId);
    const wasAutoMuted = mgr.autoMutedTabs.delete(tabId);
    mgr.focusEmulatedTabs.delete(tabId);
    mgr._clearTabTransientState(tabId, { includeLogs: true });
    mgr.localNetworkGuard?.clearTab(tabId);
    if (wasAutoMuted) {
      try {
        mgr.onAutoMutedChange?.();
      } catch {}
    }
  });
}

export function onTabReplaced(mgr, addedTabId, removedTabId) {
  if (removedTabId == null || addedTabId === removedTabId) return;
  mgr.attachedTabs.delete(removedTabId);
  mgr._attachPromises.delete(removedTabId);
  mgr._attachGeneration.delete(removedTabId);
  const wasAutoMuted = mgr.autoMutedTabs.delete(removedTabId);
  mgr.focusEmulatedTabs.delete(removedTabId);
  mgr._clearTabTransientState(removedTabId, { includeLogs: true });
  mgr.localNetworkGuard?.onTabReplaced?.(addedTabId, removedTabId);
  if (wasAutoMuted) {
    try {
      mgr.onAutoMutedChange?.();
    } catch {}
  }
}

export function getInflightMap(mgr, tabId) {
  let map = mgr.inflightRequests.get(tabId);
  if (!map) {
    map = new Map();
    mgr.inflightRequests.set(tabId, map);
  }
  return map;
}

export function trackInflightStart(mgr, tabId, requestId, resourceType) {
  if (!requestId) return;
  if (resourceType && !SETTLE_RESOURCE_TYPES.has(resourceType)) return;
  const inflight = mgr._getInflightMap(tabId);
  const now = Date.now();
  inflight.set(requestId, now);
  mgr.lastNetActivity.set(tabId, now);
  if (inflight.size > 100) {
    const oldestKey = inflight.keys().next().value;
    inflight.delete(oldestKey);
  }
}

export function trackInflightDone(mgr, tabId, requestId) {
  const inflight = mgr.inflightRequests.get(tabId);
  if (inflight && inflight.delete(requestId)) {
    mgr.lastNetActivity.set(tabId, Date.now());
  }
}

export function originOf(_mgr, rawUrl) {
  if (!rawUrl) return "";
  try {
    const origin = new URL(String(rawUrl)).origin.toLowerCase();
    return origin && origin !== "null" ? origin : "";
  } catch {
    return "";
  }
}

export function deleteChildSessionDomains(mgr, tabId, childSid) {
  if (!childSid) return;
  const set = mgr.enabledDomains.get(tabId);
  if (!set) return;
  const suffix = `@${childSid}`;
  for (const key of [...set]) {
    if (key.endsWith(suffix)) set.delete(key);
  }
}

export function pushConsole(mgr, tabId, entry) {
  let buf = mgr.consoleLogs.get(tabId);
  if (!buf) {
    buf = [];
    mgr.consoleLogs.set(tabId, buf);
  }
  buf.push({
    ...entry,
    origin: entry.origin !== undefined ? entry.origin : mgr.tabHosts.get(tabId) || "",
  });
  if (buf.length > MAX_CONSOLE_ENTRIES) {
    buf.splice(0, buf.length - MAX_CONSOLE_ENTRIES);
  }
}

export function getNetMap(mgr, tabId) {
  let map = mgr.networkLogs.get(tabId);
  if (!map) {
    map = new Map();
    mgr.networkLogs.set(tabId, map);
  }
  return map;
}

/**
 * Marks a main-frame navigation in both logs instead of wiping them. The network marker goes in front of the
 * new document's own request (CDP gives a navigation request the loaderId as its requestId).
 */
export function markNavigation(mgr, tabId, url, { failed = false, loaderId = "" } = {}) {
  const now = Date.now();
  const origin = mgr._originOf(url) || mgr.tabHosts.get(tabId) || "";
  const text = failed
    ? `Navigation to ${url} failed: Chrome shows its error page. Entries above this line belong to the previous page.`
    : `Navigated to ${url}. Entries above this line belong to the previous page.`;
  mgr._pushConsole(tabId, {
    level: "navigation",
    text: text.slice(0, 2000),
    url,
    origin,
    line: null,
    stack: null,
    timestamp: now,
  });
  mgr._navMarkerSeq += 1;
  const markerId = `navigation:${mgr._navMarkerSeq}`;
  const marker = {
    requestId: markerId,
    method: "",
    url,
    origin,
    type: "Navigation",
    status: null,
    statusText: failed ? "navigation failed" : "navigation",
    mimeType: "",
    remoteIPAddress: "",
    finished: true,
    errorText: null,
    startedAt: now,
    durationMs: null,
    timestamp: now,
    navigationMarker: true,
  };
  const map = mgr._getNetMap(tabId);
  const docKey = loaderId
    ? [...map.keys()].find((k) => k === loaderId || String(k).startsWith(`${loaderId}:redirect:`))
    : undefined;
  if (docKey === undefined) {
    map.set(markerId, marker);
  } else {
    const entries = [...map.entries()];
    map.clear();
    for (const [key, value] of entries) {
      if (key === docKey) map.set(markerId, marker);
      map.set(key, value);
    }
  }
  if (map.size > MAX_NETWORK_ENTRIES) {
    const oldestKey = map.keys().next().value;
    map.delete(oldestKey);
  }
}

export function handleCdpEvent(mgr, tabId, method, params, sourceSessionId = null) {
  if (method === "Fetch.requestPaused") {
    mgr._answerGuardedRequest(tabId, params, sourceSessionId);
    return;
  }
  if (mgr.localNetworkGuard) {
    try {
      const out = sourceSessionId
        ? mgr.localNetworkGuard.observe(tabId, method, params, sourceSessionId)
        : mgr.localNetworkGuard.observe(tabId, method, params, {
            mainFrameId: mgr.mainFrameIds.get(tabId),
            sessionId: "",
          });
      if (out?.stopLoading) {
        const stopTarget = sourceSessionId ? { tabId, sessionId: sourceSessionId } : { tabId };
        chrome.debugger?.sendCommand?.(stopTarget, "Page.stopLoading", {})?.catch?.(() => {});
      }
    } catch {}
  }
  if (
    method === "Page.frameRequestedNavigation" ||
    method === "Page.frameStartedNavigating" ||
    method === "Page.frameStartedLoading"
  ) {
    // N8: Chrome reports frameRequestedNavigation while the key or click that caused it is still being handled
    const mainId = mgr.mainFrameIds.get(tabId);
    mgr._noteNavigationRequest(tabId, !sourceSessionId && (!mainId || !params.frameId || params.frameId === mainId));
    if (method === "Page.frameRequestedNavigation") return;
  }
  if (
    method === "Runtime.executionContextCreated" ||
    method === "Runtime.executionContextDestroyed" ||
    method === "Runtime.executionContextsCleared"
  ) {
    if (!sourceSessionId) mgr._trackOwnWorld(tabId, method, params);
    return;
  }
  if (method === "Target.attachedToTarget") {
    const childSid = params.sessionId;
    const info = params.targetInfo || {};
    let resumed = false;
    const resumeIfWaiting = () => {
      if (!childSid || !params.waitingForDebugger || resumed) return;
      resumed = true;
      try {
        chrome.debugger
          ?.sendCommand?.({ tabId, sessionId: childSid }, "Runtime.runIfWaitingForDebugger", {})
          ?.catch?.(() => {});
      } catch {}
    };
    if (!childSid) return;
    if (info.type !== "iframe" && info.type !== "page") {
      // H9: Never leave non-iframe/page waiting targets (e.g. workers) frozen paused on debugger!
      resumeIfWaiting();
      return;
    }
    const childUrl = String(info.url || "");
    if (mgr.policy && childUrl && !mgr._isUrlAllowedByPolicy(childUrl)) {
      // Never track or expose denied-origin OOPIF targets; detach immediately (resumes if paused).
      try {
        const detachPromise = chrome.debugger?.sendCommand?.(
          sourceSessionId ? { tabId, sessionId: sourceSessionId } : { tabId },
          "Target.detachFromTarget",
          { sessionId: childSid }
        );
        if (detachPromise && typeof detachPromise.catch === "function") {
          detachPromise.catch(() => resumeIfWaiting());
        }
      } catch {
        resumeIfWaiting();
      }
      return;
    }
    let map = mgr.childSessions.get(tabId);
    if (!map) {
      map = new Map();
      mgr.childSessions.set(tabId, map);
    }
    const idx = (mgr._sessionCounters.get(tabId) || 0) + 1;
    mgr._sessionCounters.set(tabId, idx);
    map.set(childSid, {
      sessionId: childSid,
      targetId: info.targetId || "",
      parentSessionId: sourceSessionId || null,
      url: childUrl,
      origin: mgr._originOf(childUrl),
      type: info.type || "iframe",
      index: idx,
    });
    // P1-2 & H9/M12: Enable Network + Fetch + Page + recursive auto-attach BEFORE resuming a paused child target
    // so initial OOPIF navigations cannot race past Fetch.enable and post-navigation denied OOPIFs fire Page.frameNavigated.
    // Bound setup with a 1.5s timeout and unconditionally call Runtime.runIfWaitingForDebugger in finally so iframes never freeze blank.
    const safeCmd = (m, p) => {
      try {
        const res = chrome.debugger?.sendCommand?.({ tabId, sessionId: childSid }, m, p);
        return res && typeof res.then === "function" ? res.catch(() => {}) : Promise.resolve();
      } catch {
        return Promise.resolve();
      }
    };
    let childInitTimer = null;
    const setupAll = Promise.allSettled([
      safeCmd("Network.enable", {
        maxTotalBufferSize: 2 * 1024 * 1024,
        maxResourceBufferSize: 512 * 1024,
      }),
      safeCmd("Fetch.enable", { patterns: GUARD_FETCH_PATTERNS }),
      safeCmd("Page.enable", {}),
      safeCmd("Target.setAutoAttach", {
        autoAttach: true,
        waitForDebuggerOnStart: true,
        flatten: true,
        filter: [{ type: "iframe", exclude: false }],
      }),
    ]);
    const bounded = params.waitingForDebugger
      ? Promise.race([
          setupAll,
          new Promise((resolve) => {
            childInitTimer = setTimeout(resolve, 1500);
          }),
        ])
      : setupAll;
    bounded.finally(() => {
      if (childInitTimer != null) clearTimeout(childInitTimer);
      resumeIfWaiting();
    });
    return;
  }
  if (method === "Target.detachedFromTarget") {
    const childSid = params.sessionId;
    if (childSid) {
      mgr.childSessions.get(tabId)?.delete(childSid);
      mgr._deleteChildSessionDomains(tabId, childSid);
    }
    return;
  }
  if (method === "Inspector.targetCrashed") {
    if (!sourceSessionId) {
      mgr._clearTabTransientState(tabId, { includeLogs: false });
    }
    return;
  }
  if (method === "Page.frameStartedLoading" || method === "Page.frameStartedNavigating") {
    if (sourceSessionId) return; // Never let cross-origin ad/widget OOPIFs stall top-level settle!
    const mainId = mgr.mainFrameIds.get(tabId);
    if (!mainId || !params.frameId || params.frameId === mainId) {
      mgr.navigatingTabs.set(tabId, Date.now());
      mgr.lastNetActivity.set(tabId, Date.now());
    }
    return;
  }
  if (method === "Page.downloadWillBegin") {
    if (!sourceSessionId) {
      mgr.navigatingTabs.delete(tabId);
      mgr.lastNetActivity.set(tabId, Date.now());
    }
    return;
  }
  if (method === "Page.frameStoppedLoading" || method === "Page.loadEventFired") {
    if (sourceSessionId) return;
    const mainId = mgr.mainFrameIds.get(tabId);
    if (!params.frameId || !mainId || params.frameId === mainId) {
      mgr.navigatingTabs.delete(tabId);
      mgr.lastNetActivity.set(tabId, Date.now());
      mgr.localNetworkGuard?.cancelDeferredAgentNavigation?.(tabId);
    }
    return;
  }
  if (method === "Page.frameNavigated") {
    if (sourceSessionId) {
      const entry = mgr.childSessions.get(tabId)?.get(sourceSessionId);
      if (entry && params.frame?.url) {
        entry.url = String(params.frame.url);
        entry.origin = mgr._originOf(entry.url);
        if (mgr.policy && !mgr._isUrlAllowedByPolicy(entry.url)) {
          // P1-5: Detach from denied OOPIF session instead of leaving it streaming events.
          try {
            const parentTarget = entry.parentSessionId
              ? { tabId, sessionId: entry.parentSessionId }
              : { tabId };
            chrome.debugger
              ?.sendCommand?.(parentTarget, "Target.detachFromTarget", { sessionId: sourceSessionId })
              ?.catch?.(() => {});
          } catch {}
          mgr.childSessions.get(tabId)?.delete(sourceSessionId);
          mgr._deleteChildSessionDomains(tabId, sourceSessionId);
        }
      }
      return;
    }
    if (!params.frame?.parentId && params.frame?.url) {
      if (params.frame.id) mgr.mainFrameIds.set(tabId, params.frame.id);
      mgr.navigatingTabs.delete(tabId);
      mgr.axNodeMap.delete(tabId);
      mgr.inflightRequests.delete(tabId);
      // H9: Purge child-session domain entries (Domain@<childSid>) before dropping childSessions!
      const prevChildren = mgr.childSessions.get(tabId);
      if (prevChildren) {
        for (const childSid of prevChildren.keys()) {
          mgr._deleteChildSessionDomains(tabId, childSid);
        }
      }
      mgr.childSessions.delete(tabId);
      const committedUrl = String(params.frame.url);
      // A load that fails at the network level commits Chrome's own error page (chrome-error://chromewebdata/).
      // Judge it by the address that could not be loaded (frame.unreachableUrl), not by the error page's URL.
      const failedUrl = /^chrome-error:/i.test(committedUrl) ? String(params.frame.unreachableUrl || "") : "";
      const navUrl = failedUrl || committedUrl;
      // Auto-detach CDP immediately if a tab navigates onto a denied/blocked domain
      if (mgr.policy && !mgr._isUrlAllowedByPolicy(navUrl)) {
        mgr.detachForDeniedNavigation(tabId).catch(() => {});
        return;
      }
      // A new document committed, so a dialog we could only infer (see ensureAttached) is gone.
      mgr._clearPreAttachDialog(tabId);
      const loaderId = String(params.frame.loaderId || "");
      try {
        const nextOrigin = mgr._originOf(navUrl);
        const prevOrigin = mgr.tabHosts.get(tabId) || "";
        // C2: Clear console & network buffers whenever origin changes, INCLUDING when prevOrigin was ""!
        if (nextOrigin && prevOrigin !== nextOrigin) {
          mgr.pendingDialogs.delete(tabId);
          // P1-5: Partition/clear prior-origin console & network logs on cross-origin navigation
          // so secrets/tokens from an earlier origin do not bleed into the new origin's reads.
          const conBuf = mgr.consoleLogs.get(tabId);
          if (conBuf) {
            mgr.consoleLogs.set(
              tabId,
              conBuf.filter((e) => e.origin === nextOrigin)
            );
          }
          const netMap = mgr.networkLogs.get(tabId);
          if (netMap) {
            for (const [k, v] of [...netMap.entries()]) {
              const isNewDoc =
                Boolean(loaderId) && (k === loaderId || String(k).startsWith(`${loaderId}:redirect:`));
              if (isNewDoc) {
                v.origin = nextOrigin;
              } else if (v.origin !== nextOrigin) {
                netMap.delete(k);
              }
            }
          }
        }
        if (nextOrigin) mgr.tabHosts.set(tabId, nextOrigin);
      } catch {}
      mgr._markNavigation(tabId, navUrl, {
        failed: Boolean(failedUrl),
        loaderId,
      });
    }
    return;
  }
  if (method === "Page.javascriptDialogOpening") {
    const dlg = {
      type: params.type || "alert",
      message: String(params.message || "").slice(0, 1000),
      defaultPrompt: String(params.defaultPrompt || "").slice(0, 300),
      url: params.url || "",
      openedAt: Date.now(),
    };
    if (params.type === "beforeunload" && mgr._autoAcceptBeforeUnload.has(tabId)) {
      mgr._autoAcceptBeforeUnload.delete(tabId);
      try {
        const p = chrome.debugger?.sendCommand?.({ tabId }, "Page.handleJavaScriptDialog", { accept: true });
        if (p && typeof p.catch === "function") {
          p.catch(() => {
            // H10: If beforeunload auto-accept fails, record pendingDialog so tools know the tab is blocked.
            if (mgr.attachedTabs.has(tabId)) {
              mgr.pendingDialogs.set(tabId, dlg);
              mgr._notifyDialogWaiters(tabId, dlg);
            }
          });
        } else if (!p) {
          mgr.pendingDialogs.set(tabId, dlg);
          mgr._notifyDialogWaiters(tabId, dlg);
        }
      } catch {
        mgr.pendingDialogs.set(tabId, dlg);
        mgr._notifyDialogWaiters(tabId, dlg);
      }
      return;
    }
    mgr.pendingDialogs.set(tabId, dlg);
    mgr._notifyDialogWaiters(tabId, dlg);
  } else if (method === "Page.fileChooserOpened") {
    mgr._notifyFileChooserWaiters(tabId, params);
  } else if (method === "Input.dragIntercepted") {
    const waiter = mgr.dragInterceptWaiters?.get?.(tabId);
    if (waiter) {
      mgr.dragInterceptWaiters.delete(tabId);
      try {
        waiter.resolve?.(params?.data ?? null);
      } catch {}
    }
  } else if (method === "Page.javascriptDialogClosed") {
    mgr.pendingDialogs.delete(tabId);
  } else if (method === "Runtime.consoleAPICalled") {
    const frame = params.stackTrace?.callFrames?.[0];
    const entryUrl = frame?.url || null;
    const childEntry = sourceSessionId ? mgr.childSessions.get(tabId)?.get(sourceSessionId) : null;
    if (mgr.policy && entryUrl && !mgr._isUrlAllowedByPolicy(entryUrl)) return;
    if (mgr.policy && childEntry?.url && !mgr._isUrlAllowedByPolicy(childEntry.url)) return;
    const text = (params.args || []).map(formatRemoteObject).join(" ");
    // C2: Tag child-session (OOPIF) console entries with childSession.origin instead of top-frame tabHosts.
    const childOrigin = sourceSessionId
      ? childEntry?.origin || mgr._originOf(childEntry?.url || "") || mgr._originOf(entryUrl || "") || ""
      : undefined;
    mgr._pushConsole(tabId, {
      level: params.type || "log",
      text: text.slice(0, 2000),
      url: entryUrl,
      line: frame?.lineNumber ?? null,
      stack: null,
      timestamp: Date.now(),
      ...(sourceSessionId ? { origin: childOrigin, frameSessionId: sourceSessionId } : {}),
    });
  } else if (method === "Runtime.exceptionThrown") {
    const details = params.exceptionDetails || {};
    const entryUrl = details.url || null;
    const childEntry = sourceSessionId ? mgr.childSessions.get(tabId)?.get(sourceSessionId) : null;
    if (mgr.policy && entryUrl && !mgr._isUrlAllowedByPolicy(entryUrl)) return;
    if (mgr.policy && childEntry?.url && !mgr._isUrlAllowedByPolicy(childEntry.url)) return;
    const childOrigin = sourceSessionId
      ? childEntry?.origin || mgr._originOf(childEntry?.url || "") || mgr._originOf(entryUrl || "") || ""
      : undefined;
    const exText =
      details.exception?.description ||
      details.text ||
      "Uncaught JavaScript exception";
    const stackFrames = (details.stackTrace?.callFrames || [])
      .slice(0, 8)
      .map((f) => `  at ${f.functionName || "<anonymous>"} (${f.url}:${f.lineNumber}:${f.columnNumber})`)
      .join("\n");
    mgr._pushConsole(tabId, {
      level: "error",
      text: exText.slice(0, 2000),
      url: entryUrl,
      line: details.lineNumber ?? null,
      stack: stackFrames || null,
      timestamp: Date.now(),
      ...(sourceSessionId ? { origin: childOrigin, frameSessionId: sourceSessionId } : {}),
    });
  } else if (method === "Log.entryAdded") {
    const entry = params.entry || {};
    const entryUrl = entry.url || null;
    const childEntry = sourceSessionId ? mgr.childSessions.get(tabId)?.get(sourceSessionId) : null;
    if (mgr.policy && entryUrl && !mgr._isUrlAllowedByPolicy(entryUrl)) return;
    if (mgr.policy && childEntry?.url && !mgr._isUrlAllowedByPolicy(childEntry.url)) return;
    const childOrigin = sourceSessionId
      ? childEntry?.origin || mgr._originOf(childEntry?.url || "") || mgr._originOf(entryUrl || "") || ""
      : undefined;
    mgr._pushConsole(tabId, {
      level: entry.level || "info",
      text: String(entry.text || "").slice(0, 2000),
      url: entryUrl,
      line: entry.lineNumber ?? null,
      stack: null,
      timestamp: Date.now(),
      ...(sourceSessionId ? { origin: childOrigin, frameSessionId: sourceSessionId } : {}),
    });
  } else if (method === "Network.requestWillBeSentExtraInfo") {
    if (params.requestId && params.headers) {
      const netKey = sourceSessionId ? `${sourceSessionId}:${params.requestId}` : params.requestId;
      const existing = mgr.networkLogs.get(tabId)?.get(netKey);
      if (existing) {
        existing.requestHeaders = mergeBoundedHeaders(existing.requestHeaders, params.headers);
      }
    }
  } else if (method === "Network.responseReceivedExtraInfo") {
    if (params.requestId) {
      const netKey = sourceSessionId ? `${sourceSessionId}:${params.requestId}` : params.requestId;
      const existing = mgr.networkLogs.get(tabId)?.get(netKey);
      if (existing) {
        if (params.resourceIPAddressSpace) {
          existing.addressSpace = String(params.resourceIPAddressSpace);
        }
        if (params.headers) {
          existing.responseHeaders = mergeBoundedHeaders(existing.responseHeaders, params.headers);
        }
      }
    }
  } else if (method === "Network.requestWillBeSent") {
    if (!params.requestId) return;
    const netKey = sourceSessionId ? `${sourceSessionId}:${params.requestId}` : params.requestId;
    const map = mgr._getNetMap(tabId);
    const req = params.request || {};
    const reqUrl = String(req.url || "");
    // Filter subresource/iframe requests through policy to prevent below-SOP metadata/denylist leaks
    if (mgr.policy && reqUrl && !mgr._isUrlAllowedByPolicy(reqUrl)) {
      map.delete(netKey);
      return;
    }
    const reqLocal = reqUrl ? mgr._localVerdictForEntry(tabId, { requestId: netKey, url: reqUrl }) : null;
    if (reqLocal?.hardBlocked) {
      map.delete(netKey);
      return;
    }
    // Preserve redirect chain under distinct keys instead of overwriting earlier hop
    if (params.redirectResponse && map.has(netKey)) {
      const prev = map.get(netKey);
      prev.status = params.redirectResponse.status;
      prev.statusText = params.redirectResponse.statusText || "";
      prev.responseHeaders = stripSensitiveHeaders(params.redirectResponse.headers);
      let hop = 1;
      while (map.has(`${netKey}:redirect:${hop}`)) hop += 1;
      map.set(`${netKey}:redirect:${hop}`, prev);
    }
    if (!sourceSessionId) {
      mgr._trackInflightStart(tabId, params.requestId, params.type || "");
    }
    const mainId = mgr.mainFrameIds.get(tabId);
    const isMainFrame = !sourceSessionId && (!mainId || !params.frameId || params.frameId === mainId);
    const postDataPreview =
      typeof req.postData === "string" && req.postData.length > 0
        ? redactPostDataPreview(req.postData)
        : "";
    map.set(netKey, {
      requestId: netKey,
      ...(sourceSessionId ? { frameSessionId: sourceSessionId } : {}),
      frameId: params.frameId || "",
      isMainFrame,
      origin: mgr.tabHosts.get(tabId) || "",
      method: req.method || "GET",
      url: reqUrl,
      type: params.type || "",
      status: null,
      statusText: "",
      mimeType: "",
      remoteIPAddress: "",
      addressSpace: "",
      finished: false,
      errorText: null,
      requestHeaders: stripSensitiveHeaders(req.headers),
      ...(postDataPreview ? { postDataPreview } : {}),
      startedAt: Date.now(),
      durationMs: null,
      timestamp: Date.now(),
    });
    if (map.size > MAX_NETWORK_ENTRIES) {
      const oldestKey = map.keys().next().value;
      map.delete(oldestKey);
    }
  } else if (method === "Network.responseReceived") {
    if (!params.requestId) return;
    const netKey = sourceSessionId ? `${sourceSessionId}:${params.requestId}` : params.requestId;
    const map = mgr._getNetMap(tabId);
    const existing = map.get(netKey);
    const res = params.response || {};
    const remoteIp = String(res.remoteIPAddress || "");
    // Drop entries whose resolved IP is cloud metadata/link-local/unspecified (anti-DNS-rebinding!)
    if (remoteIp && isBlockedIpHost(remoteIp)) {
      map.delete(netKey);
      if (!sourceSessionId) mgr._trackInflightDone(tabId, params.requestId);
      return;
    }
    const resUrl = String(res.url || existing?.url || "");
    if (mgr.policy && resUrl && !mgr._isUrlAllowedByPolicy(resUrl)) {
      map.delete(netKey);
      if (!sourceSessionId) mgr._trackInflightDone(tabId, params.requestId);
      return;
    }
    const resLocal = resUrl
      ? mgr._localVerdictForEntry(tabId, {
          requestId: netKey,
          url: resUrl,
          remoteIPAddress: remoteIp,
          addressSpace: existing?.addressSpace || "",
        })
      : null;
    if (resLocal?.hardBlocked) {
      map.delete(netKey);
      if (!sourceSessionId) mgr._trackInflightDone(tabId, params.requestId);
      return;
    }
    if (existing) {
      existing.status = res.status;
      existing.statusText = res.statusText || "";
      existing.mimeType = String(res.mimeType || "");
      existing.remoteIPAddress = remoteIp;
      existing.responseHeaders = stripSensitiveHeaders(res.headers);
      existing.durationMs = Date.now() - existing.startedAt;
    }
    if (mgr._networkResponseListener && resUrl) {
      try {
        mgr._networkResponseListener(tabId, {
          url: resUrl,
          status: res.status,
          statusText: res.statusText || "",
          method: existing?.method || "",
          mimeType: String(res.mimeType || ""),
          ts: Date.now(),
        });
      } catch {}
    }
  } else if (method === "Network.loadingFinished") {
    if (!params.requestId) return;
    const netKey = sourceSessionId ? `${sourceSessionId}:${params.requestId}` : params.requestId;
    if (!sourceSessionId) mgr._trackInflightDone(tabId, params.requestId);
    const map = mgr._getNetMap(tabId);
    const existing = map.get(netKey);
    if (existing) {
      existing.finished = true;
      existing.durationMs = Date.now() - existing.startedAt;
    }
  } else if (method === "Network.loadingFailed") {
    if (!params.requestId) return;
    const netKey = sourceSessionId ? `${sourceSessionId}:${params.requestId}` : params.requestId;
    if (!sourceSessionId) mgr._trackInflightDone(tabId, params.requestId);
    const map = mgr._getNetMap(tabId);
    const existing = map.get(netKey);
    const isMainDocFail = existing ? existing.isMainFrame !== false : !sourceSessionId;
    if (isMainDocFail && (params.type === "Document" || existing?.type === "Document")) {
      mgr.navigatingTabs.delete(tabId);
    }
    if (existing) {
      existing.errorText = params.errorText || "Network error";
      existing.finished = true;
      existing.durationMs = Date.now() - existing.startedAt;
    }
  }
}

export function noteNavigationRequest(mgr, tabId, isMain) {
  const cur = mgr.navRequests.get(tabId) || { main: 0, sub: 0 };
  mgr.navRequests.set(tabId, isMain ? { main: cur.main + 1, sub: cur.sub } : { main: cur.main, sub: cur.sub + 1 });
}

/**
 * N8: how many navigations the tab's frames have requested so far ({ main, sub }). Compare two readings to
 * learn whether a key press or click started one.
 */
export function navigationRequests(mgr, tabId) {
  const cur = mgr.navRequests.get(tabId);
  return { main: cur?.main || 0, sub: cur?.sub || 0 };
}

export function ownWorldOrigin(_mgr) {
  const id = typeof chrome !== "undefined" ? chrome?.runtime?.id : "";
  return id ? `chrome-extension://${id}` : "";
}

export function trackOwnWorld(mgr, tabId, method, params) {
  if (method === "Runtime.executionContextsCleared") {
    mgr.ownWorlds.delete(tabId);
    return;
  }
  if (method === "Runtime.executionContextDestroyed") {
    const worlds = mgr.ownWorlds.get(tabId);
    if (!worlds) return;
    for (const [cid, w] of worlds) {
      if (cid === params.executionContextId || (params.executionContextUniqueId && w.uniqueId === params.executionContextUniqueId)) {
        worlds.delete(cid);
      }
    }
    return;
  }
  const ctx = params.context || {};
  const origin = mgr._ownWorldOrigin();
  // Only Chrome assigns a context's origin and type: an extension's isolated world carries the extension's origin
  if (!origin || ctx.origin !== origin || ctx.auxData?.type !== "isolated" || typeof ctx.id !== "number") return;
  let worlds = mgr.ownWorlds.get(tabId);
  if (!worlds) {
    worlds = new Map();
    mgr.ownWorlds.set(tabId, worlds);
  }
  worlds.set(ctx.id, { id: ctx.id, uniqueId: ctx.uniqueId || "", frameId: ctx.auxData?.frameId || "" });
}

/**
 * N5: backend node ids of the extension's own on-page hosts and everything inside them (closed shadow roots
 * included). The hosts are read from the extension's own isolated world, so a page element that copies their
 * text, attributes or shape is never among them.
 */
export async function ownHostNodeIds(mgr, tabId) {
  const ids = new Set();
  let hosts = 0;
  const worlds = [...(mgr.ownWorlds.get(tabId)?.values() || [])];
  if (!worlds.length) return { ids, hosts };
  try {
    await mgr._ensureDomain(tabId, "DOM");
    for (const w of worlds) {
      // A context that went away is skipped; the caller's count check catches any host it held
      try {
        const ev = await mgr.send(
          tabId,
          "Runtime.evaluate",
          {
            expression: OWN_HOSTS_EXPRESSION,
            ...(w.uniqueId ? { uniqueContextId: w.uniqueId } : { contextId: w.id }),
            objectGroup: OWN_HOSTS_OBJECT_GROUP,
            returnByValue: false,
            silent: true,
          },
          { timeoutMs: 2500 }
        );
        if (!ev || ev.exceptionDetails || !ev.result?.objectId) continue;
        const props = await mgr.send(
          tabId,
          "Runtime.getProperties",
          { objectId: ev.result.objectId, ownProperties: true },
          { timeoutMs: 2500 }
        );
        for (const p of props?.result || []) {
          if (!/^\d+$/.test(String(p?.name)) || !p?.value?.objectId) continue;
          const desc = await mgr.send(
            tabId,
            "DOM.describeNode",
            { objectId: p.value.objectId, depth: -1, pierce: true },
            { timeoutMs: 2500 }
          );
          if (!desc?.node) continue;
          hosts += 1;
          const stack = [desc.node];
          while (stack.length) {
            const n = stack.pop();
            if (typeof n?.backendNodeId === "number") ids.add(n.backendNodeId);
            for (const list of [n?.children, n?.shadowRoots, n?.pseudoElements]) {
              if (Array.isArray(list)) stack.push(...list);
            }
            if (n?.contentDocument) stack.push(n.contentDocument);
            if (n?.templateContent) stack.push(n.templateContent);
          }
        }
      } catch {}
    }
  } finally {
    if (mgr.attachedTabs.has(tabId)) {
      await mgr.send(tabId, "Runtime.releaseObjectGroup", { objectGroup: OWN_HOSTS_OBJECT_GROUP }, { timeoutMs: 1500 }).catch(() => {});
    }
  }
  return { ids, hosts };
}

// N6: every paused document request is answered exactly once (continue unless the guard stops it).
export function answerGuardedRequest(mgr, tabId, params, sourceSessionId = null) {
  const finish = () => {
    const target = sourceSessionId ? { tabId, sessionId: sourceSessionId } : { tabId };
    let answer = { method: "Fetch.continueRequest", params: { requestId: params.requestId } };
    try {
      if (mgr.localNetworkGuard && params.resourceType === "Document") {
        const mainId = mgr.mainFrameIds.get(tabId);
        const isMainFrame = !sourceSessionId && (!mainId || !params.frameId || params.frameId === mainId);
        answer =
          mgr.localNetworkGuard.decidePaused(tabId, params, {
            isMainFrame,
            sessionId: sourceSessionId || "",
          }) || answer;
      }
    } catch {
      // Security M-6: fail closed if the local-network guard throws while deciding a Document request
      if (params.resourceType === "Document") {
        answer = {
          method: "Fetch.failRequest",
          params: { requestId: params.requestId, errorReason: "BlockedByClient" },
        };
      }
    }
    const send = (cmd) => chrome.debugger?.sendCommand?.(target, cmd.method, cmd.params);
    try {
      const p = send(answer);
      // Fail closed: a stop that Chrome did not take is retried as a plain failure, never continued
      p?.catch?.(() => {
        if (answer.method === "Fetch.failRequest") {
          send({ method: "Fetch.failRequest", params: { requestId: params.requestId, errorReason: "Failed" } })?.catch?.(() => {});
        }
      });
    } catch {}
  };

  // Cold-wake race protection: await SW bootstrap hydration (bounded to 4000ms) so
  // Fetch.requestPaused never decides against empty tabPermits / knownLocal after SW wake.
  if (mgr._bootstrapReady && !mgr._bootstrapSettled && params.resourceType === "Document") {
    let timer = null;
    Promise.race([
      mgr._bootstrapReady.catch(() => {}),
      new Promise((resolve) => {
        timer = setTimeout(resolve, 4000);
        timer?.unref?.();
      }),
    ]).finally(() => {
      if (timer != null) clearTimeout(timer);
      finish();
    });
    return;
  }
  finish();
}

export async function waitForActionSettle(mgr, tabId, { minWaitMs = 45, quietMs = 150, maxWaitMs = 1600 } = {}) {
  if (mgr.pendingDialogs.get(tabId)) {
    return { settled: true, dialogOpened: true };
  }
  const sleepOrDialog = (ms) =>
    new Promise((resolve) => {
      if (mgr.pendingDialogs.get(tabId)) {
        resolve({ dialogOpened: true });
        return;
      }
      let timer = null;
      const onDialog = () => {
        if (timer != null) clearTimeout(timer);
        resolve({ dialogOpened: true });
      };
      let waiters = mgr._dialogWaiters.get(tabId);
      if (!waiters) {
        waiters = new Set();
        mgr._dialogWaiters.set(tabId, waiters);
      }
      waiters.add(onDialog);
      timer = setTimeout(() => {
        const set = mgr._dialogWaiters.get(tabId);
        if (set) {
          set.delete(onDialog);
          if (set.size === 0) mgr._dialogWaiters.delete(tabId);
        }
        resolve({ dialogOpened: false });
      }, ms);
    });

  const started = Date.now();
  const initWait = await sleepOrDialog(minWaitMs);
  if (initWait.dialogOpened || mgr.pendingDialogs.get(tabId)) {
    return { settled: true, dialogOpened: true };
  }
  if (!mgr.attachedTabs.has(tabId)) {
    return { settled: true, dialogOpened: false };
  }

  const deadline = started + Math.max(minWaitMs, maxWaitMs);
  while (Date.now() < deadline) {
    if (mgr.pendingDialogs.get(tabId)) {
      return { settled: true, dialogOpened: true };
    }
    const now = Date.now();
    const inflight = mgr.inflightRequests.get(tabId);
    let activeCount = 0;
    if (inflight) {
      for (const [reqId, ts] of inflight.entries()) {
        // Prune stale long-poll/SSE requests older than 5s AND ignore requests that
        // started before this action so pre-existing streams never stall settle!
        if (now - ts > 5000) {
          inflight.delete(reqId);
        } else if (ts >= started - 50) {
          activeCount += 1;
        }
      }
    }
    const lastAct = mgr.lastNetActivity.get(tabId) || 0;
    const hadActivitySinceAction = lastAct >= started - 20;
    if (!mgr.isTabNavigating(tabId) && activeCount === 0) {
      if (!hadActivitySinceAction || now - lastAct >= quietMs) {
        return { settled: true, dialogOpened: false, waitedMs: now - started };
      }
    }
    const stepWait = await sleepOrDialog(Math.min(40, Math.max(10, deadline - Date.now())));
    if (stepWait.dialogOpened || mgr.pendingDialogs.get(tabId)) {
      return { settled: true, dialogOpened: true };
    }
  }
  return { settled: false, timedOut: true, dialogOpened: false, waitedMs: Date.now() - started };
}

export function isTabNavigating(mgr, tabId, ttlMs = 15_000) {
  const startedAt = mgr.navigatingTabs.get(tabId);
  if (typeof startedAt !== "number") return false;
  if (Date.now() - startedAt > ttlMs) {
    mgr.navigatingTabs.delete(tabId);
    return false;
  }
  return true;
}

export function getConsoleEntries(
  mgr,
  tabId,
  level = "all",
  limit = 50,
  { pattern = null, clear = false, includeAllOrigins = false } = {}
) {
  const all = mgr.consoleLogs.get(tabId) || [];
  const safeLimit = Math.max(1, Math.min(Number(limit) || 50, 200));
  const curOrigin = !includeAllOrigins ? mgr.tabHosts.get(tabId) || "" : "";
  let filtered = all.filter((e) => {
    // C2: Fail closed when curOrigin is known so untagged or cross-origin entries never leak.
    if (curOrigin && (!e.origin || e.origin !== curOrigin)) return false;
    if (mgr.policy && e.url && !mgr._isUrlAllowedByPolicy(e.url)) return false;
    if (level === "all") return true;
    if (level === "warning") return e.level === "warning" || e.level === "warn";
    return e.level === level;
  });
  if (pattern) {
    const patStr = String(pattern).slice(0, 120);
    // Avoid nested-quantifier ReDoS patterns in single-threaded SW
    const unsafeQuantifier = /(\([^)]*[+*][^)]*\))[+*]/.test(patStr);
    let re = null;
    if (!unsafeQuantifier) {
      try {
        re = new RegExp(patStr, "i");
      } catch {
        re = null;
      }
    }
    const lower = patStr.toLowerCase();
    filtered = filtered.filter((e) => {
      const hay = `${e.text || ""} ${e.url || ""}`;
      return re ? re.test(hay) : hay.toLowerCase().includes(lower);
    });
  }
  const out = filtered.slice(-safeLimit);
  if (clear) {
    mgr.consoleLogs.set(tabId, []);
  }
  return out;
}

export function localVerdictForEntry(mgr, tabId, entry) {
  const url = String(entry?.url || "");
  if (!url) return { local: false, hostPort: "" };
  const ip = String(entry?.remoteIPAddress || "");
  const addressSpace = String(
    entry?.addressSpace || mgr.localNetworkGuard?.addressSpaces?.get?.(entry?.requestId) || ""
  );
  if (mgr.localNetworkGuard) {
    return mgr.localNetworkGuard.verdictFor(tabId, url, { ip, addressSpace });
  }
  return localNetworkVerdict(url, {
    ip,
    addressSpace,
    isPermitted: (hp) => Boolean(mgr.policy?.localNetworkAllowlist?.has?.(hp)),
    blockedPorts: mgr.policy?.blockedLoopbackPorts,
  });
}

export function getNetworkEntries(
  mgr,
  tabId,
  { onlyErrors = false, urlContains = "", limit = 50, clear = false, includeHeaders = false, includeAllOrigins = false } = {}
) {
  const map = mgr.networkLogs.get(tabId);
  if (!map) return [];
  const safeLimit = Math.max(1, Math.min(Number(limit) || 50, 200));
  const curOrigin = !includeAllOrigins ? mgr.tabHosts.get(tabId) || "" : "";
  let list = [...map.values()].filter((e) => {
    // C2: Fail closed when curOrigin is known so untagged or cross-origin entries never leak.
    if (curOrigin && (!e.origin || e.origin !== curOrigin)) return false;
    if (mgr.policy && e.url && !mgr._isUrlAllowedByPolicy(e.url)) return false;
    if (e.url) {
      const lv = mgr._localVerdictForEntry(tabId, e);
      if (lv.hardBlocked) return false;
      // Security H-2: filter unpermitted local/private/Bonjour subresource URLs regardless of mode
      if (!e.navigationMarker && e.type !== "Document" && lv.local && !lv.permitted) {
        return false;
      }
    }
    return true;
  });
  if (onlyErrors) {
    list = list.filter((e) => e.errorText || (typeof e.status === "number" && e.status >= 400));
  }
  if (urlContains) {
    const needle = urlContains.toLowerCase();
    list = list.filter((e) => (e.url || "").toLowerCase().includes(needle));
  }
  const out = list.slice(-safeLimit).map((entry) => {
    if (includeHeaders) {
      return {
        ...entry,
        requestHeaders: stripSensitiveHeaders(entry.requestHeaders),
        responseHeaders: stripSensitiveHeaders(entry.responseHeaders),
      };
    }
    const { requestHeaders: _reqH, responseHeaders: _resH, ...rest } = entry;
    return rest;
  });
  if (clear) {
    mgr.networkLogs.delete(tabId);
  }
  return out;
}

// mode: the permission mode of this call (tool_invoke.call_mode); without it, the global policy mode
export async function getNetworkResponseBody(
  mgr,
  tabId,
  requestId,
  { approvedByUser = false, tabUrl = "", mode = null } = {}
) {
  const map = mgr.networkLogs.get(tabId);
  const entry = map?.get(requestId) || null;
  if (!entry) {
    throw new Error(
      `Request ${requestId} is unavailable or was filtered by security policy.`
    );
  }
  if (entry.navigationMarker) {
    throw new Error(`${requestId} marks a page navigation in the log; it is not a request and has no body.`);
  }
  if (mgr.policy && entry.url && !mgr._isUrlAllowedByPolicy(entry.url)) {
    throw new Error(`Security policy blocked reading network body from denied URL: ${entry.url}`);
  }
  if (entry.remoteIPAddress && isBlockedIpHost(entry.remoteIPAddress)) {
    throw new Error(`Security policy blocked reading network body from restricted IP: ${entry.remoteIPAddress}`);
  }
  // Security H-2: enforce local-network boundary on response bodies (NEVER exempting local/private/Bonjour in unattended mode!)
  const localVerdict = mgr._localVerdictForEntry(tabId, entry);
  if (localVerdict.local && (localVerdict.hardBlocked || !localVerdict.permitted)) {
    throw new Error(
      `Security policy blocked reading network body from unpermitted local network address ${localVerdict.hostPort || entry.url}: ${localVerdict.hardBlocked || localVerdict.why}`
    );
  }
  // P1-5: Enforce cross-origin SOP & sensitive-domain boundary EVEN in unattended mode
  if (!approvedByUser) {
    if (entry.url && mgr.policy?.isSensitiveUrl?.(entry.url)) {
      return {
        needsApproval: true,
        requestUrl: entry.url,
        reason: `Sensitive-domain network response body from ${entry.url} requires explicit user confirmation`,
      };
    }
    if (tabUrl && entry.url) {
      try {
        const tabOrigin = new URL(tabUrl).origin.toLowerCase();
        const reqOrigin = new URL(entry.url).origin.toLowerCase();
        if (tabOrigin !== reqOrigin) {
          return {
            needsApproval: true,
            requestUrl: entry.url,
            reason: `Cross-origin network response body from ${reqOrigin} requires user confirmation`,
          };
        }
      } catch {}
    }
  }

  const cdpReqId =
    entry.frameSessionId && String(requestId).startsWith(`${entry.frameSessionId}:`)
      ? String(requestId).slice(entry.frameSessionId.length + 1)
      : requestId;
  const res = await mgr.send(
    tabId,
    "Network.getResponseBody",
    { requestId: cdpReqId },
    entry.frameSessionId ? { sessionId: entry.frameSessionId } : {}
  );
  let rawBody = "";
  const isTextMime =
    /^(text\/|application\/(json|javascript|xml|x-www-form-urlencoded)|.*\+(json|xml))/i.test(
      entry.mimeType || ""
    );
  if (res.base64Encoded) {
    if (isTextMime && typeof res.body === "string" && res.body.length <= MAX_NETWORK_BODY_CHARS * 2) {
      try {
        const bin = atob(res.body);
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        rawBody = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
      } catch {
        rawBody = "[binary base64 body omitted]";
      }
    } else {
      rawBody = "[binary base64 body omitted]";
    }
  } else {
    rawBody = String(res.body || "");
  }
  const truncated = rawBody.length > MAX_NETWORK_BODY_CHARS;
  return {
    request_id: requestId,
    url: entry.url || "",
    base64_encoded: Boolean(res.base64Encoded),
    truncated,
    total_chars: rawBody.length,
    body: truncated ? rawBody.slice(0, MAX_NETWORK_BODY_CHARS) : rawBody,
  };
}
