/**
 * WebCrypto HMAC-SHA256 challenge-response protocol and local Hub client.
 *
 * Tokens are NEVER placed in WebSocket URLs or query parameters. Instead, the
 * Hub sends a single-use cryptographic nonce and this client responds with
 * HMAC-SHA256(token, `${nonce}:${clientId}`) computed via SubtleCrypto.
 *
 * The background worker additionally proves (or claims) the in-memory control key during the
 * handshake; see ./control_auth.js. Only a key-verified worker gets the extension slot, and only
 * Side Panel messages signed with that key can approve actions or change the permission mode.
 */

import { computeControlProof, generateControlKeyHex, isValidControlKey } from "./control_auth.js";
import {
  NATIVE_HOST_NAME,
  NativeBridgeClient,
  utf8ByteLength,
} from "./native_transport.js";
import { secureStore } from "./secure_store.js";

export { NATIVE_HOST_NAME, NativeBridgeClient, utf8ByteLength };

export async function computeHmacHex(token, nonce, clientId) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(token),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign(
    "HMAC",
    key,
    enc.encode(`${nonce}:${clientId}`)
  );
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function computeServerHmacHex(token, nonce, clientNonce, clientId) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(token),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign(
    "HMAC",
    key,
    enc.encode(`server:${nonce}:${clientNonce}:${clientId}`)
  );
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function timingSafeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length || a.length === 0) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function randomHex(byteLen = 24) {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function validateLoopbackHubUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    const okProto = u.protocol === "ws:";
    const okHost = u.hostname === "127.0.0.1" || u.hostname === "localhost";
    if (!okProto || !okHost) {
      return {
        valid: false,
        reason: "Hub URL must use ws://127.0.0.1:<port>/ws/extension",
      };
    }
    // Canonicalize localhost -> 127.0.0.1 so connections stay compatible with strict MV3 CSP
    // (`connect-src 'self' ws://127.0.0.1:*;`, which intentionally excludes DNS-resolvable localhost).
    if (u.hostname === "localhost") {
      u.hostname = "127.0.0.1";
    }
    return { valid: true, url: u.toString() };
  } catch {
    return { valid: false, reason: "Invalid Hub WebSocket URL" };
  }
}

let lastNativePairingError = "";

export function getLastNativePairingError() {
  return lastNativePairingError;
}

export async function fetchNativePairingInfo({ timeoutMs = 10_000, detailed = false } = {}) {
  const fail = (errMsg) => {
    lastNativePairingError = String(errMsg || "Native Messaging Host unavailable");
    return detailed ? { ok: false, error: lastNativePairingError } : null;
  };
  if (typeof chrome === "undefined" || !chrome?.runtime?.sendNativeMessage) {
    return fail("chrome.runtime.sendNativeMessage is unavailable.");
  }
  return new Promise((resolve) => {
    let settled = false;
    const finish = (val) => {
      if (settled) return;
      settled = true;
      if (timer != null) clearTimeout(timer);
      resolve(val);
    };
    const timer = setTimeout(
      () => finish(fail("Native Messaging Host timed out.")),
      Math.max(500, Number(timeoutMs || 10_000))
    );
    timer?.unref?.();
    try {
      chrome.runtime.sendNativeMessage(
        NATIVE_HOST_NAME,
        { action: "check_hub", request_id: "pair-1" },
        (resp) => {
          const lastErr = chrome.runtime?.lastError?.message || "";
          if (lastErr) {
            finish(fail(lastErr));
            return;
          }
          if (!resp) {
            finish(fail("Native Messaging Host returned an empty response."));
            return;
          }
          if (!resp.ok) {
            finish(fail(resp.error || "Native Messaging Host reported an error."));
            return;
          }
          lastNativePairingError = "";
          finish({
            ok: true,
            hubUrl: resp.hub_url,
            token: resp.token,
            hubOnline: Boolean(resp.hub_online),
          });
        }
      );
    } catch (err) {
      finish(fail(err?.message || String(err)));
    }
  });
}

const HEX_NONCE_RE = /^[0-9a-f]{32,128}$/i;

// The Hub closes the socket (code 1009) on a frame larger than HubConfig.max_frame_bytes (hub/config.py). The Hub
// sends its value in auth_ok; this default is the same number, for the time before auth_ok (T4).
export const DEFAULT_MAX_FRAME_BYTES = 10 * 1024 * 1024;
// How long the Hub waits for a tool result (HubConfig.tool_timeout_seconds), until auth_ok says otherwise (A5)
export const DEFAULT_HUB_TOOL_TIMEOUT_SECONDS = 120;

export class HubSocketClient {
  constructor({
    rolePrefix,
    onMessage,
    onStatus,
    controlKeyStore = null,
    tokenStore = secureStore,
    preferNativeBridge = false,
    allowNativeFallback = true,
    connectNative = null,
  } = {}) {
    this.rolePrefix = rolePrefix; // "bg" or "sp"
    this.onMessage = onMessage;
    this.onStatus = onStatus;
    // { load(), save(keyHex) } backed by chrome.storage.session; null for clients without control rights
    this.controlKeyStore = controlKeyStore;
    // Extension-origin IndexedDB store for hubToken (never writes hubToken to chrome.storage.local)
    this.tokenStore = tokenStore || secureStore;
    // Optional persistent chunked Native Messaging transport (`chrome.runtime.connectNative`)
    this.preferNativeBridge = Boolean(preferNativeBridge);
    this.allowNativeFallback = Boolean(allowNativeFallback);
    this._connectNative = connectNative;
    this.nativeBridge = null;
    this.transportMode = "websocket";
    this._nativeFallbackAttempted = false;
    this.controlStatus = "none";
    this._pendingControlClaim = "";
    // Largest frame the Hub accepts; replaced by auth_ok.max_frame_bytes (T4)
    this.maxFrameBytes = DEFAULT_MAX_FRAME_BYTES;
    // How long the Hub waits for a tool result; replaced by auth_ok.tool_timeout_seconds (A5)
    this.toolTimeoutSeconds = DEFAULT_HUB_TOOL_TIMEOUT_SECONDS;
    this.ws = null;
    this.authenticated = false;
    this.hubUrl = "ws://127.0.0.1:18765/ws/extension";
    this.token = "";
    this.clientId = `${rolePrefix}:${crypto.randomUUID()}`;
    this._reconnectTimer = null;
    this._reconnectDueAt = 0;
    this._heartbeatTimer = null;
    this._shouldReconnect = false;
    this._connectingGuard = false;
    this._connectGen = 0;
    this._backoffMs = 1000;
    this._consecutivePreOpenFails = 0;
    this._pendingServerNonce = "";
    this._pendingClientNonce = "";
    this._challengeSeen = false;
    this._lastPongAt = 0;
    this._lastHeartbeatTickAt = 0;
    this._wakeGraceUntil = 0;
    this._msgChain = Promise.resolve();
  }

  configure(hubUrl, token, options = null) {
    const nextUrl = hubUrl || "ws://127.0.0.1:18765/ws/extension";
    const nextToken = (token || "").trim();
    const nextPreferNative =
      options && typeof options === "object" && "preferNativeBridge" in options
        ? Boolean(options.preferNativeBridge)
        : this.preferNativeBridge;
    const changed =
      nextUrl !== this.hubUrl ||
      nextToken !== this.token ||
      nextPreferNative !== this.preferNativeBridge;

    this.hubUrl = nextUrl;
    this.token = nextToken;
    this.preferNativeBridge = nextPreferNative;

    if (!changed) {
      return;
    }

    this._connectGen += 1;
    this._connectingGuard = false;
    this._nativeFallbackAttempted = false;
    this._clearReconnect();
    this._stopHeartbeat();

    if (this.nativeBridge) {
      const staleBridge = this.nativeBridge;
      this.nativeBridge = null;
      try {
        staleBridge.disconnect();
      } catch {}
    }
    if (this.ws) {
      const staleWs = this.ws;
      this.ws = null;
      try {
        staleWs.close(1000, "Reconfiguring Hub client");
      } catch {}
    }
    this.authenticated = false;
    this.transportMode = "websocket";
    this._challengeSeen = false;
    this._pendingServerNonce = "";
    this._pendingClientNonce = "";
    this._pendingControlClaim = "";
  }

  _canUseNativeBridge() {
    return (
      typeof this._connectNative === "function" ||
      (typeof chrome !== "undefined" && typeof chrome?.runtime?.connectNative === "function")
    );
  }

  _hasActiveNativeBridge() {
    return Boolean(this.nativeBridge && (this.nativeBridge.connected || this.nativeBridge.connecting));
  }

  _connectViaNativeBridge({ allowWsFallback = false } = {}) {
    const myGen = ++this._connectGen;
    this._connectingGuard = false;
    this._stopHeartbeat();

    if (this.ws) {
      const staleWs = this.ws;
      this.ws = null;
      try {
        staleWs.close(1000, "Switching to native bridge");
      } catch {}
    }
    if (this.nativeBridge) {
      const staleBridge = this.nativeBridge;
      this.nativeBridge = null;
      try {
        staleBridge.disconnect();
      } catch {}
    }

    this.authenticated = false;
    this.transportMode = "native";

    const bridge = new NativeBridgeClient({
      clientId: this.clientId,
      controlKeyStore: this.controlKeyStore,
      autoReconnect: false,
      connectNative: this._connectNative,
      onStatus: (status) => {
        if (this.nativeBridge !== bridge || myGen !== this._connectGen) return;
        if (status.state === "connecting") {
          this._emitStatus("connecting", status.detail || "Connecting via Native Messaging bridge...");
        }
      },
      onReady: (meta) => {
        if (this.nativeBridge !== bridge || myGen !== this._connectGen) return;
        this.authenticated = true;
        this.transportMode = "native";
        this.controlStatus =
          typeof meta?.control_status === "string"
            ? meta.control_status
            : bridge.controlStatus || "none";
        if (Number.isInteger(meta?.max_frame_bytes) && meta.max_frame_bytes > 0) {
          const maxTotal =
            Number.isInteger(meta?.max_total_bytes) && meta.max_total_bytes > 0
              ? meta.max_total_bytes
              : bridge.framer?.maxTotalBytes || meta.max_frame_bytes;
          this.maxFrameBytes = Math.min(meta.max_frame_bytes, maxTotal);
        }
        if (Number.isFinite(meta?.tool_timeout_seconds) && meta.tool_timeout_seconds > 0) {
          this.toolTimeoutSeconds = meta.tool_timeout_seconds;
        }
        this._backoffMs = 1000;
        this._consecutivePreOpenFails = 0;
        this._nativeFallbackAttempted = false;
        this._emitStatus(
          "connected",
          this.controlKeyStore && this.controlStatus === "none"
            ? "Connected via Native Bridge, but the Hub did not grant approval rights to this browser session"
            : "Connected (Native Messaging Bridge)"
        );
      },
      onError: (err, rawMsg) => {
        if (this.nativeBridge !== bridge || myGen !== this._connectGen) return;
        console.error("NativeBridgeClient error:", err?.message || err, rawMsg || "");
        if (err?.name === "ChunkProtocolError") {
          this._emitStatus("error", err.message);
        }
      },
      onMessage: (msg) => {
        if (this.nativeBridge !== bridge || myGen !== this._connectGen) return;
        if (msg?.type === "auth_ok") {
          if (typeof msg.control_status === "string") {
            this.controlStatus = msg.control_status;
          }
          if (Number.isInteger(msg.max_frame_bytes) && msg.max_frame_bytes > 0) {
            const maxTotal =
              Number.isInteger(msg.max_total_bytes) && msg.max_total_bytes > 0
                ? msg.max_total_bytes
                : bridge.framer?.maxTotalBytes || msg.max_frame_bytes;
            this.maxFrameBytes = Math.min(msg.max_frame_bytes, maxTotal);
          }
          if (Number.isFinite(msg.tool_timeout_seconds) && msg.tool_timeout_seconds > 0) {
            this.toolTimeoutSeconds = msg.tool_timeout_seconds;
          }
        }
        if (this.onMessage) {
          try {
            Promise.resolve(this.onMessage(msg)).catch((err) => {
              console.error("HubSocketClient onMessage async error:", err);
            });
          } catch (err) {
            console.error("HubSocketClient onMessage sync error:", err);
          }
        }
      },
      onDisconnected: ({ code, reason, hubOnline } = {}) => {
        if (this.nativeBridge !== bridge || myGen !== this._connectGen) return;
        const wasAuthenticated = this.authenticated;
        this.authenticated = false;
        this.nativeBridge = null;
        this.transportMode = "websocket";

        if (code === 4401) {
          this._emitStatus("auth_failed", reason || "Invalid Hub pairing token");
          this._shouldReconnect = false;
          return;
        }
        if (code === 4402) {
          this._emitStatus("auth_failed", reason || "Hub mutual authentication failed");
          this._shouldReconnect = false;
          return;
        }
        if (code === 4403) {
          this._emitStatus("forbidden", reason || "Origin rejected by Hub");
          this._shouldReconnect = false;
          return;
        }
        if (code === 4409) {
          this._backoffMs = Math.max(this._backoffMs, 15000);
          this._emitStatus(
            "disconnected",
            reason ? `${reason}; retrying after backoff...` : "Session superseded; retrying after backoff..."
          );
          if (this._shouldReconnect) {
            this._scheduleReconnect();
          }
          return;
        }
        if (
          !wasAuthenticated &&
          allowWsFallback &&
          hubOnline !== false &&
          this.token &&
          this._shouldReconnect
        ) {
          this._connectWebSocket({ skipNativeProbe: true, fromNativeFallback: true });
          return;
        }
        this._emitStatus("disconnected", reason || "Disconnected from local Hub");
        if (this._shouldReconnect) {
          this._scheduleReconnect();
        }
      },
    });

    this.nativeBridge = bridge;
    bridge.connect();
  }

  async connect({ skipNativeProbe = false, prefetchedNativeInfo = null } = {}) {
    this._shouldReconnect = true;
    this._clearReconnect();

    // Do not tear down an active or already-connecting Native Bridge port or WebSocket fallback
    if (
      this._hasActiveNativeBridge() ||
      this._connectingGuard ||
      (this.ws &&
        (this.ws.readyState === WebSocket.OPEN || this.ws.readyState === WebSocket.CONNECTING))
    ) {
      return;
    }

    if (this.preferNativeBridge && this._canUseNativeBridge()) {
      this._connectViaNativeBridge({ allowWsFallback: Boolean(this.token) });
      return;
    }

    if (!this.token) {
      this._emitStatus("unpaired", "Enter Hub pairing token in Settings");
      return;
    }

    await this._connectWebSocket({ skipNativeProbe, prefetchedNativeInfo });
  }

  async _connectWebSocket({
    skipNativeProbe = false,
    prefetchedNativeInfo = null,
    fromNativeFallback = false,
  } = {}) {
    // Do not tear down an active or already-connecting WebSocket
    if (
      this._connectingGuard ||
      (this.ws &&
        (this.ws.readyState === WebSocket.OPEN || this.ws.readyState === WebSocket.CONNECTING))
    ) {
      return;
    }

    const check = validateLoopbackHubUrl(this.hubUrl);
    if (!check.valid) {
      this._emitStatus("error", check.reason);
      return;
    }

    const myGen = ++this._connectGen;
    this._connectingGuard = true;
    try {
      // Probe Hub readiness silently via Native Messaging Host first so Chrome
      // never logs red net::ERR_CONNECTION_REFUSED errors while Hub restarts.
      const nativeInfo = skipNativeProbe
        ? null
        : prefetchedNativeInfo || (await fetchNativePairingInfo());
      if (myGen !== this._connectGen || !this._shouldReconnect) {
        return;
      }
      if (nativeInfo && nativeInfo.hubUrl === check.url) {
        if (nativeInfo.token && nativeInfo.token !== this.token) {
          this.token = nativeInfo.token;
          try {
            await (this.tokenStore || secureStore).set({ hubToken: nativeInfo.token });
          } catch {}
        }
        if (!nativeInfo.hubOnline) {
          this.authenticated = false;
          this._emitStatus("disconnected", "Waiting for Local Hub...");
          if (this._shouldReconnect && myGen === this._connectGen) {
            this._scheduleReconnect();
          }
          return;
        }
      }
    } finally {
      if (myGen === this._connectGen) {
        this._connectingGuard = false;
      }
    }

    if (myGen !== this._connectGen || !this._shouldReconnect) return;

    // Re-validate URL in case configure() updated it cleanly
    const finalCheck = validateLoopbackHubUrl(this.hubUrl);
    if (!finalCheck.valid) {
      this._emitStatus("error", finalCheck.reason);
      return;
    }

    const attemptToken = this.token;
    this.transportMode = "websocket";
    this.authenticated = false;
    this._challengeSeen = false;
    this._pendingServerNonce = "";
    this._pendingClientNonce = "";
    this._msgChain = Promise.resolve();
    this._emitStatus("connecting", "Connecting to local Hub...");

    let ws;
    try {
      ws = new WebSocket(finalCheck.url);
    } catch (err) {
      if (
        !fromNativeFallback &&
        this._shouldReconnect &&
        this.allowNativeFallback &&
        !this._nativeFallbackAttempted &&
        this._canUseNativeBridge()
      ) {
        this._nativeFallbackAttempted = true;
        this._connectViaNativeBridge({ allowWsFallback: false });
        return;
      }
      this._emitStatus("error", `WebSocket error: ${err.message}`);
      this._scheduleReconnect();
      return;
    }
    this.ws = ws;
    let opened = false;

    ws.onopen = () => {
      if (this.ws !== ws) return;
      opened = true;
      this._consecutivePreOpenFails = 0;
      this._nativeFallbackAttempted = false;
      this._lastPongAt = Date.now();
      this._emitStatus("authenticating", "Verifying mutual HMAC handshake...");
    };

    const handleFrame = async (rawData) => {
      if (this.ws !== ws) return;
      let msg;
      try {
        msg = JSON.parse(rawData);
      } catch {
        return;
      }

      if (msg.type === "pong") {
        this._lastPongAt = Date.now();
        return;
      }

      if (msg.type === "auth_challenge") {
        const rawNonce = typeof msg.nonce === "string" ? msg.nonce.trim() : "";
        // Reject duplicate, post-auth, or malformed nonces (defeats server:-prefix signing oracle!)
        if (this.authenticated || this._challengeSeen || !HEX_NONCE_RE.test(rawNonce)) {
          this._emitStatus("auth_failed", "Hub sent invalid or unexpected authentication challenge");
          this._shouldReconnect = false;
          ws.close(4402, "Invalid auth challenge");
          return;
        }
        this._challengeSeen = true;
        try {
          const clientNonce = randomHex(24);
          this._pendingServerNonce = rawNonce;
          this._pendingClientNonce = clientNonce;
          const proof = await computeHmacHex(attemptToken, rawNonce, this.clientId);
          const controlFields = await this._buildControlFields(rawNonce, clientNonce);
          if (this.ws !== ws || ws.readyState !== WebSocket.OPEN) return;
          ws.send(
            JSON.stringify({
              type: "auth_response",
              nonce: rawNonce,
              client_nonce: clientNonce,
              client_id: this.clientId,
              proof,
              extension_version: globalThis.chrome?.runtime?.getManifest?.()?.version || "0.1.0",
              ...controlFields,
            })
          );
        } catch (err) {
          this._emitStatus("error", `HMAC failure: ${err.message}`);
          ws.close();
        }
        return;
      }

      if (msg.type === "auth_ok") {
        // Mutual authentication: verify the Hub knows the shared secret too!
        const serverProof = typeof msg.server_proof === "string" ? msg.server_proof.trim().toLowerCase() : "";
        if (!serverProof || !this._pendingServerNonce || !this._pendingClientNonce) {
          this._emitStatus("auth_failed", "Hub failed mutual authentication (missing server proof)");
          this._shouldReconnect = false;
          ws.close(4402, "Missing Hub server proof");
          return;
        }
        const expectedServerProof = await computeServerHmacHex(
          attemptToken,
          this._pendingServerNonce,
          this._pendingClientNonce,
          this.clientId
        );
        this._pendingServerNonce = "";
        this._pendingClientNonce = "";
        if (this.ws !== ws) return;
        if (!timingSafeEqualHex(serverProof, expectedServerProof)) {
          this._emitStatus("auth_failed", "Hub server proof mismatch — possible local impersonation");
          this._shouldReconnect = false;
          ws.close(4402, "Invalid Hub server proof");
          return;
        }
        // Keep a newly claimed control key only after the Hub proved it knows the token, and
        // store it before any frame can make the Side Panel sign with it.
        const claim = this._pendingControlClaim;
        this._pendingControlClaim = "";
        const nextControlStatus = typeof msg.control_status === "string" ? msg.control_status : "none";
        if (nextControlStatus === "claimed" && claim && this.controlKeyStore) {
          let saved = false;
          let saveErr = null;
          try {
            await this.controlKeyStore.save(claim);
            saved = true;
          } catch (err) {
            saveErr = err;
            // Evict bulky session caches and retry once before aborting auth
            try {
              await globalThis.chrome?.storage?.session?.remove?.(["swChatTranscript", "swSession"]);
            } catch {}
            if (this.ws !== ws) return;
            try {
              await this.controlKeyStore.save(claim);
              saved = true;
            } catch (retryErr) {
              saveErr = retryErr;
            }
          }
          if (this.ws !== ws) return;
          if (!saved) {
            const reason = `Failed to persist control key: ${saveErr?.message || saveErr || "storage error"}`;
            this._emitStatus("error", reason);
            try {
              ws.close(4400, "Control key persistence failed");
            } catch {}
            return;
          }
        }
        this.controlStatus = nextControlStatus;
        if (Number.isInteger(msg.max_frame_bytes) && msg.max_frame_bytes > 0) {
          const maxTotal =
            Number.isInteger(msg.max_total_bytes) && msg.max_total_bytes > 0
              ? msg.max_total_bytes
              : msg.max_frame_bytes;
          this.maxFrameBytes = Math.min(msg.max_frame_bytes, maxTotal);
        }
        if (Number.isFinite(msg.tool_timeout_seconds) && msg.tool_timeout_seconds > 0) {
          this.toolTimeoutSeconds = msg.tool_timeout_seconds;
        }
        this.authenticated = true;
        this._backoffMs = 1000;
        this._lastPongAt = Date.now();
        this._startHeartbeat();
        this._emitStatus(
          "connected",
          this.controlKeyStore && this.controlStatus === "none"
            ? "Connected, but the Hub did not grant approval rights to this browser session"
            : "Connected (Mutual HMAC verified)"
        );
      }

      // Drop any non-auth frames received before mutual auth completes
      if (!this.authenticated) {
        return;
      }

      if (this.onMessage) {
        try {
          Promise.resolve(this.onMessage(msg)).catch((err) => {
            console.error("HubSocketClient onMessage async error:", err);
          });
        } catch (err) {
          console.error("HubSocketClient onMessage sync error:", err);
        }
      }
    };

    // Serialize incoming frames strictly in arrival order so post-auth_ok frames
    // (policy_state, history_updated) wait for async SubtleCrypto verification!
    ws.onmessage = (event) => {
      if (this.ws !== ws) return;
      const rawData = event.data;
      this._msgChain = this._msgChain.then(() => handleFrame(rawData)).catch(() => {});
    };

    ws.onclose = (ev) => {
      if (this.ws !== ws) return;
      this.authenticated = false;
      this.ws = null;
      this._pendingControlClaim = "";
      this._challengeSeen = false;
      this._pendingServerNonce = "";
      this._pendingClientNonce = "";
      this._stopHeartbeat();
      if (ev.code === 4401) {
        this._emitStatus("auth_failed", "Invalid Hub pairing token");
        this._shouldReconnect = false;
        return;
      }
      if (ev.code === 4402) {
        this._emitStatus("auth_failed", ev.reason || "Hub mutual authentication failed");
        this._shouldReconnect = false;
        return;
      }
      if (ev.code === 4403) {
        this._emitStatus("forbidden", ev.reason || "Origin rejected by Hub");
        this._shouldReconnect = false;
        return;
      }
      if (ev.code === 4409) {
        // Superseded by another session, or the extension slot is held by another key-verified
        // browser session: back off significantly to avoid reconnect storms
        this._backoffMs = Math.max(this._backoffMs, 15000);
        this._emitStatus(
          "disconnected",
          ev.reason ? `${ev.reason}; retrying after backoff...` : "Session superseded; retrying after backoff..."
        );
      } else if (!opened) {
        if (
          !fromNativeFallback &&
          this._shouldReconnect &&
          this.allowNativeFallback &&
          !this._nativeFallbackAttempted &&
          this._canUseNativeBridge()
        ) {
          this._nativeFallbackAttempted = true;
          this._connectViaNativeBridge({ allowWsFallback: false });
          return;
        }
        this._consecutivePreOpenFails += 1;
        this._backoffMs = Math.min(Math.max(this._backoffMs * 2, 2000), 60000);
        if (this._consecutivePreOpenFails >= 2) {
          this._emitStatus(
            "disconnected",
            "Hub rejected or refused connection (check Hub status or extension ID pinning)"
          );
        } else {
          this._emitStatus("disconnected", "Disconnected from local Hub");
        }
      } else {
        this._emitStatus("disconnected", "Disconnected from local Hub");
      }
      if (this._shouldReconnect) {
        this._scheduleReconnect();
      }
    };

    ws.onerror = () => {
      if (this.ws !== ws) return;
      // onclose handles reconnect cleanly
    };
  }

  disconnect() {
    this._connectGen += 1;
    this._connectingGuard = false;
    this._shouldReconnect = false;
    this._nativeFallbackAttempted = false;
    this._clearReconnect();
    this._stopHeartbeat();
    if (this.nativeBridge) {
      const bridge = this.nativeBridge;
      this.nativeBridge = null;
      try {
        bridge.disconnect();
      } catch {}
    }
    if (this.ws) {
      try {
        this.ws.close(1000, "Client disconnect");
      } catch {}
      this.ws = null;
    }
    this.transportMode = "websocket";
    this.authenticated = false;
    this._challengeSeen = false;
    this._pendingServerNonce = "";
    this._pendingClientNonce = "";
    this._emitStatus("disconnected", "Disconnected");
  }

  async _buildControlFields(nonce, clientNonce) {
    this._pendingControlClaim = "";
    if (!this.controlKeyStore) return {};
    const fields = {};
    let existing = null;
    try {
      existing = await this.controlKeyStore.load();
    } catch {
      existing = null;
    }
    if (isValidControlKey(existing)) {
      fields.control_proof = await computeControlProof(existing, nonce, clientNonce, this.clientId);
    }
    // Offer a fresh key every time; the Hub installs it only when no key-verified extension is
    // connected, so a fake Hub can only ever collect throwaway keys, never the current one.
    this._pendingControlClaim = generateControlKeyHex();
    fields.control_claim = this._pendingControlClaim;
    return fields;
  }

  sendRaw(
    serialized,
    { typeLabel = "frame", maxBytes = this.maxFrameBytes, byteLength = null, originalObject = null } = {}
  ) {
    if (this.transportMode === "native" && this.nativeBridge && this.nativeBridge.connected && this.authenticated) {
      return this.nativeBridge.sendRaw(serialized, { typeLabel, maxBytes, byteLength, originalObject });
    }
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN || !this.authenticated) {
      return false;
    }
    const text = String(serialized ?? "");
    const limit = Number.isFinite(maxBytes) && maxBytes > 0 ? maxBytes : this.maxFrameBytes;
    // A frame over the Hub's limit would close this socket and fail every call in flight (T4): never send one
    const bytes = typeof byteLength === "number" && byteLength >= 0 ? byteLength : utf8ByteLength(text);
    if (bytes > limit) {
      console.warn(`Not sending a ${typeLabel} of ${bytes} bytes: over the Hub's ${limit}-byte frame limit`);
      return false;
    }
    this.ws.send(text);
    return true;
  }

  send(payload, { maxBytes = this.maxFrameBytes } = {}) {
    if (this.transportMode === "native" && this.nativeBridge && this.nativeBridge.connected && this.authenticated) {
      return this.nativeBridge.send(payload, { maxBytes });
    }
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN || !this.authenticated) {
      return false;
    }
    const text = JSON.stringify(payload);
    return this.sendRaw(text, { typeLabel: payload?.type || "frame", maxBytes });
  }

  ping() {
    return this.send({ type: "ping" });
  }

  /**
   * Handle the periodic MV3 `hub_keepalive` alarm cleanly:
   * - Pings when authenticated.
   * - Respects `_shouldReconnect === false` (auth/origin failures 4401/4402/4403 or explicit disconnect).
   * - Respects active exponential backoff timers instead of probing the native host every 30s on battery.
   */
  handleKeepaliveAlarm() {
    if (this.authenticated) {
      this.ping();
      return "ping";
    }
    const canNativeWithoutToken = this.preferNativeBridge && this._canUseNativeBridge();
    if ((!this.token && !canNativeWithoutToken) || !this._shouldReconnect) {
      return "stopped";
    }
    if (
      this._connectingGuard ||
      this._hasActiveNativeBridge() ||
      (this.ws &&
        (this.ws.readyState === WebSocket.OPEN || this.ws.readyState === WebSocket.CONNECTING))
    ) {
      return "busy";
    }
    if (this._reconnectTimer && Date.now() < this._reconnectDueAt) {
      return "backoff";
    }
    this.connect();
    return "connect";
  }

  _startHeartbeat() {
    this._stopHeartbeat();
    const heartbeatMs = 20000;
    const pongTimeoutMs = 55000;
    this._lastHeartbeatTickAt = Date.now();
    this._wakeGraceUntil = 0;
    // 20s WebSocket keepalive keeps Chrome 116+ MV3 service workers awake & detects half-open sockets
    this._heartbeatTimer = setInterval(() => {
      if (!this.authenticated || !this.ws) return;
      const now = Date.now();
      const tickDelta = now - (this._lastHeartbeatTickAt || now);
      this._lastHeartbeatTickAt = now;
      if (tickDelta > heartbeatMs * 2) {
        // System sleep / DarkWake / Chrome SW timer throttle: grant a 15s grace window
        // and send an immediate probe ping instead of killing a healthy connection.
        this._wakeGraceUntil = now + 15_000;
        this.ping();
        return;
      }
      if (this._lastPongAt && now - this._lastPongAt > pongTimeoutMs && now >= this._wakeGraceUntil) {
        try {
          this.ws.close(4000, "Heartbeat pong timeout");
        } catch {}
        return;
      }
      this.ping();
    }, heartbeatMs);
  }

  _stopHeartbeat() {
    if (this._heartbeatTimer) {
      clearInterval(this._heartbeatTimer);
      this._heartbeatTimer = null;
    }
    this._lastHeartbeatTickAt = 0;
    this._wakeGraceUntil = 0;
  }

  _emitStatus(state, detail) {
    if (this.onStatus) {
      this.onStatus({ state, detail, authenticated: this.authenticated });
    }
  }

  _clearReconnect() {
    if (this._reconnectTimer) {
      clearTimeout(this._reconnectTimer);
      this._reconnectTimer = null;
    }
    this._reconnectDueAt = 0;
  }

  _scheduleReconnect() {
    this._clearReconnect();
    const jitter = 0.8 + Math.random() * 0.4;
    const wait = Math.round(this._backoffMs * jitter);
    this._backoffMs = Math.min(Math.round(this._backoffMs * 1.6), 60000);
    this._reconnectDueAt = Date.now() + wait;
    this._reconnectTimer = setTimeout(() => {
      this._reconnectTimer = null;
      this._reconnectDueAt = 0;
      this._nativeFallbackAttempted = false;
      if (this._shouldReconnect) {
        this.connect();
      }
    }, wait);
  }
}
