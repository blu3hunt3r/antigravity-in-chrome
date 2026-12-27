/**
 * MV3 Offscreen Sandbox Host (`extension/offscreen_sandbox.js`).
 *
 * Bridges Service Worker `chrome.runtime` messages (`__agyOffscreenKernel: 1`) to a
 * fresh, per-run opaque-origin sandboxed `<iframe src="sandbox/js_kernel.html" sandbox="allow-scripts">`
 * using an isolated `MessageChannel` (with a strict `event.source === frame.contentWindow`
 * fallback) and destroys the iframe in `finally` when the run settles or times out.
 * Relays read-only RPC calls (`__agyKernelRpc: 1`) back to the Service Worker
 * (`__agyOffscreenKernelRpc: 1`).
 */

(function initOffscreenSandboxHost() {
  "use strict";

  const SANDBOX_IFRAME_SRC = "sandbox/js_kernel.html";
  const DEFAULT_TIMEOUT_MS = 8_000;

  // Never reuse any static/stale `#kernelFrame` across runs.
  try {
    const staticFrame = typeof document !== "undefined" ? document.getElementById("kernelFrame") : null;
    if (staticFrame) {
      if (typeof staticFrame.remove === "function") {
        staticFrame.remove();
      } else if (staticFrame.parentNode) {
        staticFrame.parentNode.removeChild(staticFrame);
      }
    }
  } catch {}

  function createIsolatedRun(msg, sendResponse) {
    const runId = msg.runId;
    const rawTimeout = Number(msg.timeoutMs);
    const timeoutMs =
      Number.isFinite(rawTimeout) && rawTimeout > 0
        ? Math.max(500, Math.min(Math.round(rawTimeout), 15_000))
        : DEFAULT_TIMEOUT_MS;

    let settled = false;
    let cleanedUp = false;
    let dispatched = false;
    let frame = null;
    let timer = null;
    let readyFallbackTimer = null;
    let channel = null;
    let hostPort = null;

    function destroyFrame() {
      if (!frame) return;
      const f = frame;
      frame = null;
      try {
        f.src = "about:blank";
      } catch {}
      try {
        if (typeof f.remove === "function") {
          f.remove();
        } else if (f.parentNode) {
          f.parentNode.removeChild(f);
        }
      } catch {}
    }

    function cleanup() {
      if (cleanedUp) return;
      cleanedUp = true;
      if (timer != null) {
        clearTimeout(timer);
        timer = null;
      }
      if (readyFallbackTimer != null) {
        clearTimeout(readyFallbackTimer);
        readyFallbackTimer = null;
      }
      try {
        window.removeEventListener("message", onWindowMessage);
      } catch {}
      if (hostPort) {
        try {
          hostPort.onmessage = null;
          hostPort.close?.();
        } catch {}
        hostPort = null;
      }
      channel = null;
      destroyFrame();
    }

    function finish(payload) {
      if (settled) return;
      settled = true;
      try {
        sendResponse(payload);
      } finally {
        cleanup();
      }
    }

    function handleKernelMessage(data, replyFn) {
      if (settled || !data || typeof data !== "object") return;

      if (data.__agyKernelRpc === 1 && data.runId === runId && data.callId != null) {
        const { callId, op, args } = data;
        const sendRpcResult = (ok, payload, errMsg) => {
          if (settled) return;
          try {
            replyFn({
              __agyKernelRpcRes: 1,
              runId,
              callId,
              ok: Boolean(ok),
              ...(ok ? { data: payload } : { error: String(errMsg || "Kernel RPC failed") }),
            });
          } catch {}
        };

        Promise.resolve()
          .then(() =>
            chrome.runtime.sendMessage({
              __agyOffscreenKernelRpc: 1,
              runId,
              callId,
              op,
              args: args && typeof args === "object" ? args : {},
            })
          )
          .then((res) => {
            if (res && res.ok === true) {
              sendRpcResult(true, res.data, null);
            } else {
              sendRpcResult(false, null, res?.error || "Service worker rejected kernel RPC.");
            }
          })
          .catch((err) => {
            sendRpcResult(false, null, err instanceof Error ? err.message : String(err));
          });
        return;
      }

      if (data.__agyKernelResult === 1 && data.runId === runId) {
        finish({
          ok: Boolean(data.ok),
          result: data.result,
          truncated: Boolean(data.truncated),
          error: data.error || null,
          duration_ms: Number(data.duration_ms) || 0,
        });
      }
    }

    function dispatchExec() {
      if (dispatched || settled) return;
      dispatched = true;
      if (readyFallbackTimer != null) {
        clearTimeout(readyFallbackTimer);
        readyFallbackTimer = null;
      }
      const win = frame ? /** @type {HTMLIFrameElement} */ (frame).contentWindow : null;
      if (!win) {
        finish({ ok: false, error: "Sandboxed kernel iframe is unavailable." });
        return;
      }
      try {
        if (typeof MessageChannel === "function") {
          channel = new MessageChannel();
          hostPort = channel.port1;
          hostPort.onmessage = (ev) => {
            handleKernelMessage(ev?.data, (reply) => hostPort?.postMessage(reply));
          };
          hostPort.start?.();
          win.postMessage(
            {
              __agyKernel: 1,
              runId,
              code: msg.code,
              timeoutMs,
            },
            "*",
            [channel.port2]
          );
        } else {
          win.postMessage(
            {
              __agyKernel: 1,
              runId,
              code: msg.code,
              timeoutMs,
            },
            "*"
          );
        }
      } catch (err) {
        finish({
          ok: false,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }

    function onWindowMessage(event) {
      if (settled || !frame) return;
      const win = /** @type {HTMLIFrameElement} */ (frame).contentWindow;
      if (!win || event.source !== win) return;
      const data = event.data;
      if (!data || typeof data !== "object") return;

      if (data.__agyKernelReady === 1) {
        dispatchExec();
        return;
      }

      // When a private MessageChannel was transferred, ignore untrusted window messages
      // after boot so user code cannot spoof RPC/result envelopes via parent.postMessage.
      if (hostPort) return;

      handleKernelMessage(data, (reply) => {
        try {
          frame?.contentWindow?.postMessage(reply, "*");
        } catch {}
      });
    }

    try {
      const mountParent = document.body || document.documentElement;
      if (!mountParent || typeof document.createElement !== "function") {
        finish({ ok: false, error: "Offscreen sandbox DOM host is unavailable." });
        return;
      }

      window.addEventListener("message", onWindowMessage);

      timer = setTimeout(() => {
        finish({
          ok: false,
          error: `Offscreen kernel host timed out after ${timeoutMs + 1000}ms`,
        });
      }, timeoutMs + 1000);

      frame = document.createElement("iframe");
      frame.setAttribute("sandbox", "allow-scripts");
      if (frame.style) frame.style.display = "none";
      frame.addEventListener("load", () => {
        if (dispatched || settled) return;
        // Allow a brief tick for js_kernel.js ready postMessage; fallback to dispatch on load.
        readyFallbackTimer = setTimeout(dispatchExec, 15);
      });
      frame.src = SANDBOX_IFRAME_SRC;
      mountParent.appendChild(frame);
    } catch (err) {
      finish({
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  if (typeof chrome !== "undefined" && chrome.runtime?.onMessage?.addListener) {
    chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
      if (sender?.id && chrome.runtime?.id && sender.id !== chrome.runtime.id) return false;
      if (!msg || typeof msg !== "object" || msg.__agyOffscreenKernel !== 1) return false;

      if (msg.action === "ping") {
        sendResponse({ ok: true, ready: true });
        return false;
      }

      if (msg.action !== "exec" || typeof msg.runId !== "string" || !msg.runId) {
        sendResponse({ ok: false, error: "Invalid offscreen kernel request." });
        return false;
      }

      createIsolatedRun(msg, sendResponse);
      return true;
    });
  }
})();
