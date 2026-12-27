/**
 * Symmetric Chunked Persistent Native Messaging Transport (`chrome.runtime.connectNative`).
 *
 * Wire-compatible byte-for-byte with `hub/native_bridge.py`:
 * - Messages <= 700,000 UTF-8 bytes pass through as plain JSON objects (zero overhead).
 * - Messages > 700,000 UTF-8 bytes (up to 16 MiB) are split on Unicode code-point
 *   boundaries into chunk envelopes whose serialized wire size stays strictly under
 *   768 KiB (786,432 bytes), safely beneath Chrome's 1 MiB host->extension hard cap.
 * - `ChunkReassembler` enforces anti-DoS limits (max inflight transfers, max total
 *   bytes, per-chunk bounds, TTL expiry, and stale/duplicate chunk_id rejection).
 * - `NativeBridgeClient` keeps the MV3 Service Worker natively alive while connected
 *   and mirrors `HubSocketClient`'s `send()` / `sendRaw()` interface.
 */

import { computeControlProof, generateControlKeyHex, isValidControlKey } from "./control_auth.js";

export const NATIVE_HOST_NAME = "com.antigravity.chrome_bridge";
export const CHUNK_PROTOCOL_VERSION = 1;
export const CHUNK_ENVELOPE_KEY = "__agy_chunk";
export const MAX_CHUNK_PAYLOAD_BYTES = 700_000;
export const MAX_WIRE_MESSAGE_BYTES = 768 * 1024; // 786,432 bytes — safely under Chrome's 1 MiB cap
export const MAX_REASSEMBLED_BYTES = 16 * 1024 * 1024; // 16 MiB max reconstructed payload
export const DEFAULT_MAX_INFLIGHT = 16;
export const DEFAULT_REASSEMBLY_TTL_S = 30.0;
export const MAX_CHUNKS_PER_MESSAGE = 4096;
export const MAX_SINGLE_CHUNK_BYTES = 1024 * 1024;

const ENVELOPE_OVERHEAD_BYTES = 128;
const MAX_TOMBSTONES = 512;
const CHUNK_ID_RE = /^[0-9a-f]{12,64}$/;
const HEX_NONCE_RE = /^[0-9a-f]{16,128}$/i;
const textEncoder = new TextEncoder();

export class ChunkProtocolError extends Error {
  constructor(message) {
    super(message);
    this.name = "ChunkProtocolError";
  }
}

/** UTF-8 size of a string (ASCII strings avoid TextEncoder allocation). */
export function utf8ByteLength(text) {
  const s = String(text ?? "");
  return /[^\x00-\x7f]/.test(s) ? textEncoder.encode(s).length : s.length;
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function isChunkEnvelope(message) {
  return isPlainObject(message) && CHUNK_ENVELOPE_KEY in message;
}

function defaultChunkIdHex() {
  const bytes = new Uint8Array(6);
  crypto.getRandomValues(bytes);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function isHighSurrogate(code) {
  return code >= 0xd800 && code <= 0xdbff;
}

export class ChunkFramer {
  constructor({
    maxChunkBytes = MAX_CHUNK_PAYLOAD_BYTES,
    maxWireBytes = MAX_WIRE_MESSAGE_BYTES,
    maxTotalBytes = MAX_REASSEMBLED_BYTES,
    idGenerator = null,
  } = {}) {
    if (!Number.isInteger(maxChunkBytes) || maxChunkBytes < 16) {
      throw new Error("maxChunkBytes must be an integer >= 16");
    }
    if (!Number.isInteger(maxWireBytes) || maxWireBytes < 256) {
      throw new Error("maxWireBytes must be an integer >= 256");
    }
    if (!Number.isInteger(maxTotalBytes) || maxTotalBytes < maxChunkBytes) {
      throw new Error("maxTotalBytes must be >= maxChunkBytes");
    }
    this.maxChunkBytes = maxChunkBytes;
    this.maxWireBytes = maxWireBytes;
    this.maxTotalBytes = maxTotalBytes;
    this._idGenerator = idGenerator || defaultChunkIdHex;
  }

  _sliceFits(chunkSlice) {
    if (utf8ByteLength(chunkSlice) > this.maxChunkBytes) {
      return false;
    }
    const escapedLen = utf8ByteLength(JSON.stringify(chunkSlice));
    return escapedLen + ENVELOPE_OVERHEAD_BYTES <= this.maxWireBytes;
  }

  _splitSerialized(serialized) {
    const slices = [];
    const n = serialized.length;
    let offset = 0;

    while (offset < n) {
      let hi = Math.min(n, offset + this.maxChunkBytes);
      if (hi < n && hi > offset && isHighSurrogate(serialized.charCodeAt(hi - 1))) {
        hi = hi - 1 > offset ? hi - 1 : Math.min(n, hi + 1);
      }

      const candidate = serialized.slice(offset, hi);
      if (this._sliceFits(candidate)) {
        slices.push(candidate);
        offset = hi;
        continue;
      }

      const minEnd =
        offset + 1 < n && isHighSurrogate(serialized.charCodeAt(offset))
          ? Math.min(n, offset + 2)
          : offset + 1;
      let lo = minEnd;
      let best = minEnd;

      while (lo <= hi) {
        const rawMid = (lo + hi) >> 1;
        let mid = rawMid;
        if (mid < n && mid > offset && isHighSurrogate(serialized.charCodeAt(mid - 1))) {
          mid = mid + 1 <= hi ? mid + 1 : mid - 1;
        }
        if (mid < lo || mid > hi) {
          break;
        }
        if (this._sliceFits(serialized.slice(offset, mid))) {
          best = mid;
          lo = Math.max(rawMid + 1, mid + 1);
        } else {
          hi = Math.min(rawMid - 1, mid - 1);
        }
      }

      const finalSlice = serialized.slice(offset, best);
      if (!this._sliceFits(finalSlice)) {
        throw new ChunkProtocolError(
          "Unable to fit single code point within configured chunk/wire limits"
        );
      }
      slices.push(finalSlice);
      offset = best;
    }

    return slices;
  }

  frameSerialized(serialized, { originalObject = null } = {}) {
    if (typeof serialized !== "string") {
      throw new ChunkProtocolError("Serialized payload must be a string");
    }
    const totalBytes = utf8ByteLength(serialized);
    if (totalBytes > this.maxTotalBytes) {
      throw new ChunkProtocolError(
        `Payload size ${totalBytes} bytes exceeds maxTotalBytes (${this.maxTotalBytes})`
      );
    }
    if (totalBytes <= this.maxChunkBytes) {
      if (originalObject !== null && isPlainObject(originalObject) && !isChunkEnvelope(originalObject)) {
        return [originalObject];
      }
      let parsed;
      try {
        parsed = JSON.parse(serialized);
      } catch (err) {
        throw new ChunkProtocolError(`Invalid JSON payload: ${err.message}`);
      }
      if (!isPlainObject(parsed)) {
        throw new ChunkProtocolError("Top-level framed JSON payload must be an object");
      }
      if (!isChunkEnvelope(parsed)) {
        return [parsed];
      }
    }

    const slices = this._splitSerialized(serialized);
    if (slices.length > MAX_CHUNKS_PER_MESSAGE) {
      throw new ChunkProtocolError(
        `Payload requires ${slices.length} chunks, exceeding limit (${MAX_CHUNKS_PER_MESSAGE})`
      );
    }
    const chunkId = String(this._idGenerator()).trim().toLowerCase();
    if (!CHUNK_ID_RE.test(chunkId)) {
      throw new ChunkProtocolError(`Invalid generated chunk_id: ${chunkId}`);
    }
    const total = slices.length;
    return slices.map((data, seq) => ({
      [CHUNK_ENVELOPE_KEY]: CHUNK_PROTOCOL_VERSION,
      chunk_id: chunkId,
      seq,
      total,
      data,
    }));
  }

  frame(payload) {
    if (!isPlainObject(payload)) {
      throw new ChunkProtocolError("Payload must be a plain JSON object");
    }
    const serialized = JSON.stringify(payload);
    return this.frameSerialized(serialized, {
      originalObject: isChunkEnvelope(payload) ? null : payload,
    });
  }
}

export class ChunkReassembler {
  constructor({
    maxInflight = DEFAULT_MAX_INFLIGHT,
    maxTotalBytes = MAX_REASSEMBLED_BYTES,
    ttlS = DEFAULT_REASSEMBLY_TTL_S,
    maxChunks = MAX_CHUNKS_PER_MESSAGE,
    maxSingleChunkBytes = MAX_SINGLE_CHUNK_BYTES,
    clock = () => Date.now() / 1000,
  } = {}) {
    if (!Number.isInteger(maxInflight) || maxInflight < 1) {
      throw new Error("maxInflight must be >= 1");
    }
    if (!Number.isInteger(maxTotalBytes) || maxTotalBytes < 1) {
      throw new Error("maxTotalBytes must be >= 1");
    }
    if (!Number.isFinite(ttlS) || ttlS <= 0) {
      throw new Error("ttlS must be > 0");
    }
    this.maxInflight = maxInflight;
    this.maxTotalBytes = maxTotalBytes;
    this.ttlS = Number(ttlS);
    this.maxChunks = Math.max(1, Math.floor(maxChunks));
    this.maxSingleChunkBytes = Math.max(1, Math.floor(maxSingleChunkBytes));
    this.maxGlobalBytes = Math.max(this.maxTotalBytes * 2, 32 * 1024 * 1024);
    this._clock = clock;
    this._inflight = new Map();
    this._inflightBytes = 0;
    this._tombstones = new Map();
    this._expiryTimer = null;
  }

  get inflightCount() {
    this.purgeExpired();
    return this._inflight.size;
  }

  _clearExpiryTimer() {
    if (this._expiryTimer) {
      clearTimeout(this._expiryTimer);
      this._expiryTimer = null;
    }
  }

  _scheduleExpiryTimer() {
    if (this._expiryTimer || this._inflight.size === 0) return;
    const delayMs = Math.max(50, Math.min(Math.ceil(this.ttlS * 1000) + 15, 60_000));
    this._expiryTimer = setTimeout(() => {
      this._expiryTimer = null;
      this.purgeExpired();
      if (this._inflight.size > 0) {
        this._scheduleExpiryTimer();
      }
    }, delayMs);
    this._expiryTimer?.unref?.();
  }

  reset() {
    this._clearExpiryTimer();
    this._inflight.clear();
    this._inflightBytes = 0;
    this._tombstones.clear();
  }

  _recordTombstone(chunkId, now) {
    if (this._tombstones.has(chunkId)) {
      this._tombstones.delete(chunkId);
    }
    this._tombstones.set(chunkId, now);
    while (this._tombstones.size > MAX_TOMBSTONES) {
      const oldestKey = this._tombstones.keys().next().value;
      this._tombstones.delete(oldestKey);
    }
  }

  _dropInflight(chunkId, now, { tombstone = true } = {}) {
    const entry = this._inflight.get(chunkId);
    if (entry) {
      this._inflight.delete(chunkId);
      this._inflightBytes = Math.max(0, this._inflightBytes - entry.totalBytes);
    }
    if (this._inflight.size === 0) {
      this._clearExpiryTimer();
    }
    if (tombstone) {
      this._recordTombstone(chunkId, now);
    }
  }

  purgeExpired(now = this._clock()) {
    const expiredIds = [];
    for (const [cid, entry] of this._inflight.entries()) {
      if (now - entry.createdAt > this.ttlS) {
        expiredIds.push(cid);
      }
    }
    for (const cid of expiredIds) {
      this._dropInflight(cid, now, { tombstone: true });
    }

    const tombstoneTtl = Math.max(this.ttlS * 4, 120);
    for (const [cid, recordedAt] of this._tombstones.entries()) {
      if (now - recordedAt > tombstoneTtl) {
        this._tombstones.delete(cid);
      }
    }
    return expiredIds.length;
  }

  feed(frame) {
    if (!isPlainObject(frame)) {
      throw new ChunkProtocolError("Incoming frame must be a plain JSON object");
    }

    const now = this._clock();
    this.purgeExpired(now);

    if (!isChunkEnvelope(frame)) {
      return frame;
    }

    const version = frame[CHUNK_ENVELOPE_KEY];
    if (version !== CHUNK_PROTOCOL_VERSION) {
      throw new ChunkProtocolError(`Unsupported chunk protocol version: ${String(version)}`);
    }

    const chunkId = frame.chunk_id;
    if (typeof chunkId !== "string" || !CHUNK_ID_RE.test(chunkId)) {
      throw new ChunkProtocolError("Invalid chunk_id format");
    }

    const { seq, total, data } = frame;
    if (!Number.isInteger(seq) || !Number.isInteger(total)) {
      throw new ChunkProtocolError("Chunk seq and total must be integers");
    }
    if (total < 1 || total > this.maxChunks) {
      throw new ChunkProtocolError(`Chunk total out of bounds: ${total}`);
    }
    if (seq < 0 || seq >= total) {
      throw new ChunkProtocolError(`Chunk seq ${seq} out of bounds for total ${total}`);
    }
    if (typeof data !== "string") {
      throw new ChunkProtocolError("Chunk data must be a string");
    }

    const dataBytes = utf8ByteLength(data);
    if (dataBytes > Math.min(this.maxTotalBytes, this.maxSingleChunkBytes)) {
      this._dropInflight(chunkId, now, { tombstone: true });
      throw new ChunkProtocolError(`Single chunk data size ${dataBytes} exceeds limit`);
    }

    if (this._tombstones.has(chunkId)) {
      throw new ChunkProtocolError(`Stale or duplicate chunk_id: ${chunkId}`);
    }

    let entry = this._inflight.get(chunkId);
    if (!entry) {
      if (this._inflight.size >= this.maxInflight) {
        throw new ChunkProtocolError(
          `Too many inflight chunked messages (maxInflight=${this.maxInflight})`
        );
      }
      entry = { total, createdAt: now, chunks: new Map(), totalBytes: 0 };
      this._inflight.set(chunkId, entry);
    } else {
      if (entry.total !== total) {
        this._dropInflight(chunkId, now, { tombstone: true });
        throw new ChunkProtocolError(
          `Mismatched total ${total} for inflight chunk_id ${chunkId} (expected ${entry.total})`
        );
      }
      if (entry.chunks.has(seq)) {
        throw new ChunkProtocolError(`Duplicate chunk seq ${seq} for chunk_id ${chunkId}`);
      }
    }

    if (entry.totalBytes + dataBytes > this.maxTotalBytes) {
      this._dropInflight(chunkId, now, { tombstone: true });
      throw new ChunkProtocolError(
        `Reassembled payload exceeds maxTotalBytes (${this.maxTotalBytes})`
      );
    }
    if (this._inflightBytes + dataBytes > this.maxGlobalBytes) {
      this._dropInflight(chunkId, now, { tombstone: true });
      throw new ChunkProtocolError("Global inflight reassembly budget exceeded");
    }

    entry.chunks.set(seq, data);
    entry.totalBytes += dataBytes;
    this._inflightBytes += dataBytes;

    if (entry.chunks.size < entry.total) {
      this._scheduleExpiryTimer();
      return null;
    }

    this._dropInflight(chunkId, now, { tombstone: true });
    const parts = [];
    for (let i = 0; i < entry.total; i += 1) {
      parts.push(entry.chunks.get(i));
    }
    let assembled;
    try {
      assembled = JSON.parse(parts.join(""));
    } catch (err) {
      throw new ChunkProtocolError(`Reassembled payload is not valid JSON: ${err.message}`);
    }
    if (!isPlainObject(assembled)) {
      throw new ChunkProtocolError("Reassembled JSON payload must be a plain object");
    }
    return assembled;
  }
}

export class NativeBridgeClient {
  constructor({
    hostName = NATIVE_HOST_NAME,
    clientId = `bg:${crypto.randomUUID()}`,
    extensionId = null,
    extensionVersion = null,
    controlKeyStore = null,
    onMessage = null,
    onStatus = null,
    onReady = null,
    onDisconnected = null,
    onError = null,
    autoReconnect = true,
    maxChunkBytes = MAX_CHUNK_PAYLOAD_BYTES,
    maxTotalBytes = MAX_REASSEMBLED_BYTES,
    heartbeatMs = 20_000,
    pongTimeoutMs = 55_000,
    initialBackoffMs = 1000,
    maxBackoffMs = 60_000,
    connectNative = null,
  } = {}) {
    this.hostName = hostName || NATIVE_HOST_NAME;
    this.clientId = clientId;
    this.extensionId = extensionId;
    this.extensionVersion = extensionVersion;
    this.controlKeyStore = controlKeyStore;
    this.onMessage = onMessage;
    this.onStatus = onStatus;
    this.onReady = onReady;
    this.onDisconnected = onDisconnected;
    this.onError = onError;
    this.autoReconnect = Boolean(autoReconnect);
    this._connectNativeFn = connectNative;

    this.framer = new ChunkFramer({ maxChunkBytes, maxTotalBytes });
    this.reassembler = new ChunkReassembler({ maxTotalBytes });

    this.port = null;
    this.connecting = false;
    this.connected = false;
    this.authenticated = false;
    this.sessionId = "";
    this.controlStatus = "none";
    this.maxFrameBytes = maxTotalBytes;
    this.toolTimeoutSeconds = 120;

    this._shouldReconnect = false;
    this._initialBackoffMs = Math.max(50, Number(initialBackoffMs || 1000));
    this._maxBackoffMs = Math.max(this._initialBackoffMs, Number(maxBackoffMs || 60_000));
    this._backoffMs = this._initialBackoffMs;
    this._reconnectTimer = null;
    this._reconnectDueAt = 0;
    this._heartbeatMs = Number(heartbeatMs || 20_000);
    this._pongTimeoutMs = Number(pongTimeoutMs || 55_000);
    this._heartbeatTimer = null;
    this._lastPongAt = 0;
    this._lastHeartbeatTickAt = 0;
    this._wakeGraceUntil = 0;
    this._msgChain = Promise.resolve();
    this._pendingControlClaim = "";
    this._challengeSeen = false;
  }

  _resolveConnectNative() {
    if (typeof this._connectNativeFn === "function") {
      return this._connectNativeFn;
    }
    if (typeof chrome !== "undefined" && typeof chrome?.runtime?.connectNative === "function") {
      return (name) => chrome.runtime.connectNative(name);
    }
    return null;
  }

  isAvailable() {
    return this._resolveConnectNative() !== null;
  }

  connect() {
    this._shouldReconnect = this.autoReconnect;
    this._clearReconnect();

    if (this.port && (this.connecting || this.connected)) {
      return true;
    }

    const connectFn = this._resolveConnectNative();
    if (!connectFn) {
      this._emitStatus("error", "chrome.runtime.connectNative is unavailable");
      return false;
    }

    this.connecting = true;
    this.connected = false;
    this.authenticated = false;
    this._pendingControlClaim = "";
    this._challengeSeen = false;
    this._msgChain = Promise.resolve();
    this.reassembler.reset();
    this._emitStatus("connecting", "Connecting via Native Messaging bridge...");

    let port;
    try {
      port = connectFn(this.hostName);
    } catch (err) {
      this.connecting = false;
      const reason = err?.message || String(err);
      this._emitStatus("disconnected", `Native bridge unavailable: ${reason}`);
      this.onDisconnected?.({ code: 1006, reason, lastError: reason });
      if (this._shouldReconnect) {
        this._scheduleReconnect();
      }
      return false;
    }

    if (!port || typeof port.postMessage !== "function") {
      this.connecting = false;
      const reason = "connectNative returned an invalid Port";
      this._emitStatus("disconnected", reason);
      this.onDisconnected?.({ code: 1006, reason, lastError: reason });
      if (this._shouldReconnect) {
        this._scheduleReconnect();
      }
      return false;
    }

    this.port = port;

    port.onMessage?.addListener?.((rawFrame) => {
      if (this.port !== port) return;
      this._msgChain = this._msgChain
        .then(() => this._handleIncoming(port, rawFrame))
        .catch((err) => {
          this.onError?.(err);
        });
    });

    port.onDisconnect?.addListener?.(() => {
      if (this.port !== port) return;
      this._handlePortDisconnect(port, null);
    });

    const hello = {
      action: "open_bridge",
      client_id: this.clientId,
      extension_version:
        this.extensionVersion || globalThis.chrome?.runtime?.getManifest?.()?.version || "0.1.0",
    };
    const extId = this.extensionId || globalThis.chrome?.runtime?.id || "";
    if (extId) {
      hello.extension_id = extId;
    }
    if (this.controlKeyStore) {
      hello.request_control_challenge = true;
    }

    try {
      port.postMessage(hello);
      return true;
    } catch (err) {
      this._handlePortDisconnect(port, {
        code: 1006,
        reason: err?.message || String(err),
      });
      return false;
    }
  }

  async _buildControlFields(nonce, clientNonce, clientId) {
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
      fields.control_proof = await computeControlProof(existing, nonce, clientNonce, clientId);
    }
    this._pendingControlClaim = generateControlKeyHex();
    fields.control_claim = this._pendingControlClaim;
    return fields;
  }

  async _handleIncoming(port, rawFrame) {
    if (this.port !== port) return;

    let msg;
    try {
      msg = this.reassembler.feed(rawFrame);
    } catch (err) {
      this.onError?.(err);
      return;
    }
    if (msg === null) {
      return;
    }

    if (msg.type === "bridge_pong" || msg.type === "pong") {
      this._lastPongAt = Date.now();
      return;
    }

    if (msg.type === "bridge_control_challenge") {
      // Strictly reject/ignore duplicate, post-auth, or malformed challenges (defeats signing oracle)
      if (this.connected || this.authenticated || this._challengeSeen) {
        this.onError?.(new Error("Unexpected or duplicate bridge_control_challenge"));
        return;
      }
      const nonce = typeof msg.nonce === "string" ? msg.nonce.trim() : "";
      const clientNonce = typeof msg.client_nonce === "string" ? msg.client_nonce.trim() : "";
      if (!HEX_NONCE_RE.test(nonce) || !HEX_NONCE_RE.test(clientNonce)) {
        const err = new Error("Malformed bridge_control_challenge nonce");
        this.onError?.(err);
        this._handlePortDisconnect(port, {
          code: 4402,
          reason: err.message,
        });
        return;
      }
      this._challengeSeen = true;
      try {
        // Always bind HMAC proof strictly to this.clientId (NEVER msg.client_id)
        const fields = await this._buildControlFields(nonce, clientNonce, this.clientId);
        if (this.port !== port) return;
        port.postMessage({
          type: "bridge_control_response",
          ...fields,
        });
      } catch (err) {
        this.onError?.(err);
      }
      return;
    }

    if (msg.type === "bridge_ready") {
      // Strictly ignore duplicate bridge_ready after auth so controlKeyStore can never be overwritten
      if (this.connected || this.authenticated) {
        this.onError?.(new Error("Unexpected duplicate bridge_ready after authentication"));
        return;
      }
      const nextSessionId = typeof msg.session_id === "string" ? msg.session_id : "";
      const nextControlStatus = typeof msg.control_status === "string" ? msg.control_status : "none";
      const claim = this._pendingControlClaim;
      this._pendingControlClaim = "";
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
          if (this.port !== port) return;
          try {
            await this.controlKeyStore.save(claim);
            saved = true;
          } catch (retryErr) {
            saveErr = retryErr;
          }
        }
        if (this.port !== port) return;
        if (!saved) {
          const reason = `Failed to persist control key: ${saveErr?.message || saveErr || "storage error"}`;
          this.onError?.(saveErr instanceof Error ? saveErr : new Error(reason));
          this._handlePortDisconnect(port, { code: 4400, reason });
          return;
        }
      }
      this.sessionId = nextSessionId;
      this.controlStatus = nextControlStatus;
      if (Number.isInteger(msg.max_frame_bytes) && msg.max_frame_bytes > 0) {
        const maxTotal =
          Number.isInteger(msg.max_total_bytes) && msg.max_total_bytes > 0
            ? msg.max_total_bytes
            : this.framer.maxTotalBytes;
        this.maxFrameBytes = Math.min(msg.max_frame_bytes, maxTotal);
      }
      if (Number.isFinite(msg.tool_timeout_seconds) && msg.tool_timeout_seconds > 0) {
        this.toolTimeoutSeconds = msg.tool_timeout_seconds;
      }
      this.connecting = false;
      this.connected = true;
      this.authenticated = true;
      this._backoffMs = this._initialBackoffMs;
      this._lastPongAt = Date.now();
      this._startHeartbeat();
      this._emitStatus("connected", "Connected (Native Messaging Bridge)");
      this.onReady?.(msg);
      return;
    }

    if (msg.type === "bridge_disconnected") {
      this._handlePortDisconnect(port, {
        code: Number.isInteger(msg.code) ? msg.code : 1006,
        reason: typeof msg.reason === "string" ? msg.reason : "Native bridge disconnected",
        hubOnline: msg.hub_online,
      });
      return;
    }

    if (msg.type === "bridge_error") {
      this.onError?.(new Error(msg.error || "Native bridge error"), msg);
      if (msg.fatal) {
        this._handlePortDisconnect(port, {
          code: Number.isInteger(msg.code) ? msg.code : 4400,
          reason: msg.error || "Fatal native bridge error",
          hubOnline: msg.hub_online,
        });
      }
      return;
    }

    if (!this.connected) {
      return;
    }

    if (msg.type === "auth_ok") {
      if (Number.isInteger(msg.max_frame_bytes) && msg.max_frame_bytes > 0) {
        const maxTotal =
          Number.isInteger(msg.max_total_bytes) && msg.max_total_bytes > 0
            ? msg.max_total_bytes
            : this.framer.maxTotalBytes;
        this.maxFrameBytes = Math.min(msg.max_frame_bytes, maxTotal);
      }
      if (Number.isFinite(msg.tool_timeout_seconds) && msg.tool_timeout_seconds > 0) {
        this.toolTimeoutSeconds = msg.tool_timeout_seconds;
      }
      if (typeof msg.control_status === "string") {
        this.controlStatus = msg.control_status;
      }
    }

    if (this.onMessage) {
      try {
        Promise.resolve(this.onMessage(msg)).catch((err) => {
          this.onError?.(err);
        });
      } catch (err) {
        this.onError?.(err);
      }
    }
  }

  _handlePortDisconnect(port, meta) {
    if (this.port !== port) return;
    this.port = null;
    this.connecting = false;
    this.connected = false;
    this.authenticated = false;
    this._pendingControlClaim = "";
    this._challengeSeen = false;
    this.reassembler.reset();
    this._stopHeartbeat();
    try {
      port.disconnect?.();
    } catch {}

    const lastErr = globalThis.chrome?.runtime?.lastError?.message || "";
    const code = Number.isInteger(meta?.code) ? meta.code : 1006;
    const reason = meta?.reason || lastErr || "Native bridge disconnected";

    if (code === 4401 || code === 4402) {
      this._shouldReconnect = false;
      this._emitStatus("auth_failed", reason);
    } else if (code === 4403) {
      this._shouldReconnect = false;
      this._emitStatus("forbidden", reason);
    } else if (code === 4409) {
      this._backoffMs = Math.max(this._backoffMs, 15_000);
      this._emitStatus("disconnected", `${reason}; retrying after backoff...`);
    } else {
      this._emitStatus("disconnected", reason);
    }

    this.onDisconnected?.({ code, reason, lastError: lastErr, hubOnline: meta?.hubOnline });

    if (this._shouldReconnect) {
      this._scheduleReconnect();
    }
  }

  disconnect() {
    this._shouldReconnect = false;
    this._clearReconnect();
    this._stopHeartbeat();
    const port = this.port;
    this.port = null;
    if (port) {
      try {
        port.postMessage?.({ type: "bridge_close" });
      } catch {}
      try {
        port.disconnect?.();
      } catch {}
    }
    this.connecting = false;
    this.connected = false;
    this.authenticated = false;
    this._pendingControlClaim = "";
    this._challengeSeen = false;
    this.reassembler.reset();
    this._emitStatus("disconnected", "Disconnected");
  }

  sendRaw(serialized, optsOrObj = {}) {
    if (!this.port || !this.connected || !this.authenticated) {
      return false;
    }
    let typeLabel = "frame";
    let maxBytes = this.maxFrameBytes;
    let byteLength = null;
    let originalObject = null;
    if (optsOrObj && typeof optsOrObj === "object") {
      if (
        "typeLabel" in optsOrObj ||
        "maxBytes" in optsOrObj ||
        "byteLength" in optsOrObj ||
        "originalObject" in optsOrObj
      ) {
        if (optsOrObj.typeLabel !== undefined) typeLabel = optsOrObj.typeLabel;
        if (optsOrObj.maxBytes !== undefined) maxBytes = optsOrObj.maxBytes;
        if (optsOrObj.byteLength !== undefined) byteLength = optsOrObj.byteLength;
        if (optsOrObj.originalObject !== undefined) originalObject = optsOrObj.originalObject;
      } else {
        originalObject = optsOrObj;
        if (typeof optsOrObj.type === "string" && optsOrObj.type) {
          typeLabel = optsOrObj.type;
        }
      }
    }
    const text = String(serialized ?? "");
    const limit = Number.isFinite(maxBytes) && maxBytes > 0 ? maxBytes : this.maxFrameBytes;
    const hardLimit = Math.min(limit, this.framer.maxTotalBytes);
    const bytes =
      typeof byteLength === "number" && byteLength >= 0 ? byteLength : utf8ByteLength(text);
    if (bytes > hardLimit) {
      console.warn(
        `Not sending a ${typeLabel} of ${bytes} bytes: over the ${hardLimit}-byte native bridge limit`
      );
      return false;
    }
    let frames;
    try {
      frames = this.framer.frameSerialized(text, {
        originalObject:
          originalObject && isPlainObject(originalObject) && !isChunkEnvelope(originalObject)
            ? originalObject
            : null,
      });
    } catch (err) {
      this.onError?.(err);
      return false;
    }
    const port = this.port;
    try {
      for (const frame of frames) {
        port.postMessage(frame);
      }
      return true;
    } catch (err) {
      this.onError?.(err);
      this._handlePortDisconnect(port, {
        code: 1006,
        reason: err?.message || "postMessage failed",
      });
      return false;
    }
  }

  send(payload, { maxBytes = this.maxFrameBytes } = {}) {
    if (!this.port || !this.connected || !this.authenticated) {
      return false;
    }
    const text = JSON.stringify(payload);
    const bytes = utf8ByteLength(text);
    return this.sendRaw(text, {
      typeLabel: payload?.type || "frame",
      maxBytes,
      byteLength: bytes,
      originalObject: payload,
    });
  }

  ping() {
    if (!this.port || !this.connected) {
      return false;
    }
    try {
      this.port.postMessage({ type: "bridge_ping", ts: Date.now() });
      return true;
    } catch {
      return false;
    }
  }

  _startHeartbeat() {
    this._stopHeartbeat();
    if (!Number.isFinite(this._heartbeatMs) || this._heartbeatMs <= 0) {
      return;
    }
    this._lastHeartbeatTickAt = Date.now();
    this._wakeGraceUntil = 0;
    this._heartbeatTimer = setInterval(() => {
      if (!this.connected || !this.port) return;
      const now = Date.now();
      const tickDelta = now - (this._lastHeartbeatTickAt || now);
      this._lastHeartbeatTickAt = now;
      if (tickDelta > this._heartbeatMs * 2) {
        // System sleep / DarkWake / Chrome SW timer throttle: grant a 15s grace window
        // and send an immediate probe ping instead of killing a healthy connection.
        this._wakeGraceUntil = now + 15_000;
        this.ping();
        return;
      }
      if (
        this._lastPongAt &&
        now - this._lastPongAt > this._pongTimeoutMs &&
        now >= this._wakeGraceUntil
      ) {
        this._handlePortDisconnect(this.port, {
          code: 4000,
          reason: "Native bridge heartbeat pong timeout",
        });
        return;
      }
      this.ping();
    }, this._heartbeatMs);
    this._heartbeatTimer?.unref?.();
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
    this.onStatus?.({
      state,
      detail,
      authenticated: this.authenticated,
      transport: "native",
    });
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
    this._backoffMs = Math.min(Math.round(this._backoffMs * 1.6), this._maxBackoffMs);
    this._reconnectDueAt = Date.now() + wait;
    this._reconnectTimer = setTimeout(() => {
      this._reconnectTimer = null;
      this._reconnectDueAt = 0;
      if (this._shouldReconnect) {
        this.connect();
      }
    }, wait);
    this._reconnectTimer?.unref?.();
  }
}
