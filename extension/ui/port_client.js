/**
 * Resilient Chrome runtime.Port client for the Side Panel UI.
 *
 * Handles auto-reconnection with exponential backoff on MV3 Service Worker sleep,
 * extension context invalidation detection, stale-port disconnect guards,
 * and current Chrome window ID resolution + `port_hello` registration for multi-window sessions.
 */

const INITIAL_RECONNECT_MS = 400;
const MAX_RECONNECT_MS = 15_000;
const MAX_PENDING_QUEUE = 64;
const EPHEMERAL_PORT_TYPES = new Set([
  "port_hello",
  "voice_prewarm",
  "locate_approval_element",
]);

function isEphemeralPayload(payload) {
  if (!payload || typeof payload !== "object") return true;
  if (EPHEMERAL_PORT_TYPES.has(payload.type)) return true;
  if (payload.type === "voice_transcribe" && payload.partial) return true;
  return false;
}

function parseCurrentTabId() {
  try {
    const search = globalThis.location?.search;
    if (!search) return null;
    const raw = new URLSearchParams(search).get("tabId");
    if (raw == null || raw === "") return null;
    const num = Number(raw);
    return Number.isInteger(num) && num >= 0 ? num : null;
  } catch {
    return null;
  }
}

export function createPortClient({ onMessage, onDisconnect = null, onReconnect = null }) {
  let port = null;
  let portReconnectTimer = null;
  let reconnectDelayMs = INITIAL_RECONNECT_MS;
  let currentWindowId = null;
  const currentTabId = parseCurrentTabId();
  let lastHelloPort = null;
  let lastHelloWindowId = null;
  let helloPending = false;
  let helloFallbackTimer = null;
  const pendingQueue = [];
  let stopped = false;
  let disconnectedSinceConnect = false;
  const hadRuntimeId = Boolean(typeof chrome !== "undefined" && chrome?.runtime?.id);

  function enqueuePending(payload, { allowEphemeral = false } = {}) {
    if (!allowEphemeral && isEphemeralPayload(payload)) return false;
    if (pendingQueue.length >= MAX_PENDING_QUEUE) {
      pendingQueue.shift();
    }
    pendingQueue.push(payload);
    return true;
  }

  function isContextInvalidated(err = null) {
    if (stopped) return true;
    if (hadRuntimeId && !chrome?.runtime?.id) return true;
    if (err && /context invalidated/i.test(String(err?.message || err))) return true;
    return false;
  }

  function clearHelloFallbackTimer() {
    if (helloFallbackTimer != null) {
      clearTimeout(helloFallbackTimer);
      helloFallbackTimer = null;
    }
  }

  function postHelloIfCurrent(targetPort, windowId) {
    if (!targetPort || port !== targetPort || typeof windowId !== "number") return false;
    if (lastHelloPort === targetPort && lastHelloWindowId === windowId) return true;
    lastHelloPort = targetPort;
    lastHelloWindowId = windowId;
    try {
      targetPort.postMessage({
        type: "port_hello",
        windowId,
        ...(currentTabId != null ? { tabId: currentTabId } : {}),
      });
      return true;
    } catch {
      return false;
    }
  }

  function flushPendingQueue(targetPort = null) {
    const activePort = targetPort || port;
    if (!activePort || port !== activePort) return;
    if (typeof currentWindowId === "number") {
      postHelloIfCurrent(activePort, currentWindowId);
    }
    while (pendingQueue.length > 0 && port === activePort) {
      const nextPayload = pendingQueue.shift();
      try {
        activePort.postMessage(nextPayload);
      } catch (err) {
        if (isContextInvalidated(err)) {
          stopped = true;
          port = null;
          pendingQueue.length = 0;
          return;
        }
        pendingQueue.unshift(nextPayload);
        break;
      }
    }
  }

  function refreshCurrentWindowId(targetPort = null) {
    try {
      if (typeof chrome === "undefined" || typeof chrome.windows?.getCurrent !== "function") {
        helloPending = false;
        clearHelloFallbackTimer();
        return;
      }
      if (typeof currentWindowId !== "number") {
        helloPending = true;
      }
      chrome.windows.getCurrent((win) => {
        helloPending = false;
        clearHelloFallbackTimer();
        if (win && typeof win.id === "number") {
          currentWindowId = win.id;
          const activePort = targetPort || port;
          if (activePort && port === activePort) {
            postHelloIfCurrent(activePort, currentWindowId);
            flushPendingQueue(activePort);
          }
        } else {
          flushPendingQueue(targetPort || port);
        }
      });
    } catch {
      helloPending = false;
      clearHelloFallbackTimer();
    }
  }

  refreshCurrentWindowId();

  function clearReconnectTimer() {
    if (portReconnectTimer != null) {
      clearTimeout(portReconnectTimer);
      portReconnectTimer = null;
    }
  }

  function schedulePortReconnect(err = null) {
    if (isContextInvalidated(err)) {
      stopped = true;
      clearReconnectTimer();
      return;
    }
    if (portReconnectTimer != null) return;
    const wait = reconnectDelayMs;
    reconnectDelayMs = Math.min(MAX_RECONNECT_MS, Math.round(reconnectDelayMs * 2));
    portReconnectTimer = setTimeout(() => {
      portReconnectTimer = null;
      if (isContextInvalidated()) {
        stopped = true;
        return;
      }
      if (!port) connect();
    }, wait);
    portReconnectTimer?.unref?.();
  }

  function notifyDisconnected() {
    if (disconnectedSinceConnect) return;
    disconnectedSinceConnect = true;
    try {
      onDisconnect?.();
    } catch {}
  }

  function connect() {
    if (isContextInvalidated()) {
      stopped = true;
      clearReconnectTimer();
      return;
    }
    clearReconnectTimer();
    try {
      const p = chrome.runtime.connect({ name: "sidepanel" });
      port = p;
      const wasReconnect = disconnectedSinceConnect;
      disconnectedSinceConnect = false;
      p.onMessage.addListener((msg) => {
        if (port !== p) return;
        reconnectDelayMs = INITIAL_RECONNECT_MS;
        onMessage?.(msg);
      });
      p.onDisconnect.addListener(() => {
        if (port !== p) return;
        port = null;
        lastHelloPort = null;
        lastHelloWindowId = null;
        clearHelloFallbackTimer();
        notifyDisconnected();
        schedulePortReconnect();
      });
      // Send port_hello synchronously before any queued port messages whenever windowId is known;
      // if chrome.windows.getCurrent is async, briefly queue messages until it resolves (250ms cap).
      refreshCurrentWindowId(p);
      if (typeof currentWindowId === "number") {
        postHelloIfCurrent(p, currentWindowId);
        flushPendingQueue(p);
      } else if (helloPending && helloFallbackTimer == null) {
        helloFallbackTimer = setTimeout(() => {
          helloFallbackTimer = null;
          helloPending = false;
          flushPendingQueue(p);
        }, 250);
        helloFallbackTimer?.unref?.();
      } else if (!helloPending) {
        flushPendingQueue(p);
      }
      if (wasReconnect) {
        try {
          onReconnect?.();
        } catch {}
      }
    } catch (err) {
      port = null;
      schedulePortReconnect(err);
    }
  }

  function send(payload) {
    if (isContextInvalidated()) {
      stopped = true;
      return false;
    }
    if (!port) connect();
    if (!port) {
      enqueuePending(payload);
      return false;
    }
    if (helloPending && typeof currentWindowId !== "number") {
      enqueuePending(payload, { allowEphemeral: true });
      return true;
    }
    if (typeof currentWindowId === "number") {
      postHelloIfCurrent(port, currentWindowId);
    }
    try {
      port.postMessage(payload);
      return true;
    } catch (err) {
      if (isContextInvalidated(err)) {
        stopped = true;
        port = null;
        return false;
      }
      port = null;
      lastHelloPort = null;
      lastHelloWindowId = null;
      notifyDisconnected();
      connect();
      if (!port) {
        enqueuePending(payload);
        return false;
      }
      if (helloPending && typeof currentWindowId !== "number") {
        enqueuePending(payload);
        return false;
      }
      if (typeof currentWindowId === "number") {
        postHelloIfCurrent(port, currentWindowId);
      }
      try {
        port.postMessage(payload);
        return true;
      } catch (retryErr) {
        if (isContextInvalidated(retryErr)) {
          stopped = true;
          port = null;
          return false;
        }
        port = null;
        lastHelloPort = null;
        lastHelloWindowId = null;
        notifyDisconnected();
        enqueuePending(payload);
        schedulePortReconnect(retryErr);
        return false;
      }
    }
  }

  function getCurrentWindowId() {
    return currentWindowId;
  }

  function getCurrentTabId() {
    return currentTabId;
  }

  return {
    connect,
    send,
    getCurrentWindowId,
    getCurrentTabId,
  };
}
