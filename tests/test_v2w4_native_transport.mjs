// v2-Wave 4 Part B: Symmetric Chunked Persistent Native Messaging Transport tests
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  CHUNK_ENVELOPE_KEY,
  CHUNK_PROTOCOL_VERSION,
  ChunkFramer,
  ChunkProtocolError,
  ChunkReassembler,
  MAX_CHUNK_PAYLOAD_BYTES,
  MAX_REASSEMBLED_BYTES,
  MAX_WIRE_MESSAGE_BYTES,
  NATIVE_HOST_NAME,
  NativeBridgeClient,
  isChunkEnvelope,
  utf8ByteLength,
} from "../extension/lib/native_transport.js";
import { HubSocketClient, computeServerHmacHex } from "../extension/lib/protocol.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const VENV_PYTHON = path.join(ROOT, ".venv", "bin", "python");

const tick = (ms = 10) => new Promise((r) => setTimeout(r, ms));

function wireSize(obj) {
  return utf8ByteLength(JSON.stringify(obj));
}

function hasLoneSurrogate(str) {
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= str.length) return true;
      const next = str.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) return true;
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

function createFakeNativePort() {
  const msgListeners = [];
  const discListeners = [];
  const posted = [];
  let disconnected = false;
  return {
    posted,
    get disconnected() {
      return disconnected;
    },
    postMessage(msg) {
      if (disconnected) throw new Error("Attempting to use a disconnected port object");
      posted.push(msg);
    },
    disconnect() {
      disconnected = true;
    },
    onMessage: {
      addListener(fn) {
        msgListeners.push(fn);
      },
    },
    onDisconnect: {
      addListener(fn) {
        discListeners.push(fn);
      },
    },
    _emitMessage(msg) {
      for (const fn of [...msgListeners]) fn(msg);
    },
    _emitDisconnect() {
      disconnected = true;
      for (const fn of [...discListeners]) fn();
    },
  };
}

async function withGlobals(overrides, fn) {
  const saved = new Map();
  for (const [k, v] of Object.entries(overrides)) {
    saved.set(k, Object.getOwnPropertyDescriptor(globalThis, k) || null);
    Object.defineProperty(globalThis, k, {
      value: v,
      configurable: true,
      writable: true,
      enumerable: true,
    });
  }
  try {
    return await fn();
  } finally {
    for (const [k, desc] of saved.entries()) {
      if (desc) Object.defineProperty(globalThis, k, desc);
      else delete globalThis[k];
    }
  }
}

// ---------------------------------------------------------------------------
// 1. Cross-language Python <-> JS Chunk Framing & Reassembly Parity
// ---------------------------------------------------------------------------

test("V2W4.1: Cross-language parity — Python-framed chunks reassemble cleanly in JS and JS-framed 4 MB payload reassembles in JS & Python under 768 KiB", () => {
  // Part A: Python ChunkFramer -> JS ChunkReassembler (2.2 MB mixed base64 + Unicode + quotes)
  const pyEmitScript = `
import json
from hub.native_bridge import ChunkFramer
msg = {
    "type": "tool_result",
    "request_id": "py_to_js_1",
    "ok": True,
    "meta": {"note": 'quoted "text" \\\\ slash 🚀日本語'},
    "blob": ("AbCd0123+/==" * 185_000)[:2_200_000],
}
chunks = ChunkFramer().frame(msg)
print(json.dumps({"expected_len": len(msg["blob"]), "meta": msg["meta"], "chunks": chunks}, ensure_ascii=False))
`;
  const pyOut = spawnSync(VENV_PYTHON, ["-c", pyEmitScript], {
    cwd: ROOT,
    encoding: "utf8",
    maxBuffer: 25 * 1024 * 1024,
  });
  assert.equal(pyOut.status, 0, pyOut.stderr);
  const { expected_len, meta, chunks: pyChunks } = JSON.parse(pyOut.stdout);
  assert.ok(pyChunks.length >= 4, `Expected >=4 chunks from Python, got ${pyChunks.length}`);

  const jsReassembler = new ChunkReassembler();
  let jsAssembled = null;
  for (const env of pyChunks) {
    assert.equal(env[CHUNK_ENVELOPE_KEY], CHUNK_PROTOCOL_VERSION);
    assert.ok(wireSize(env) < MAX_WIRE_MESSAGE_BYTES, "Every Python chunk envelope must be < 768 KiB");
    jsAssembled = jsReassembler.feed(env);
  }
  assert.ok(jsAssembled, "JS ChunkReassembler must emit full message on final Python chunk");
  assert.equal(jsAssembled.request_id, "py_to_js_1");
  assert.equal(jsAssembled.blob.length, expected_len);
  assert.deepEqual(jsAssembled.meta, meta);
  assert.equal(jsReassembler.inflightCount, 0);

  // Part B: JS ChunkFramer (4 MB payload) -> JS ChunkReassembler (out-of-order) AND Python ChunkReassembler
  const jsFramer = new ChunkFramer();
  const payload4mb = {
    type: "tool_result",
    request_id: "js_to_py_4mb",
    ok: true,
    note: 'emoji 🚀🔥 and "quotes" \\ backslash 日本語',
    image_base64: "WXYZ9876abcd+/==".repeat(262_144), // 4,194,304 bytes
  };
  const jsChunks = jsFramer.frame(payload4mb);
  assert.ok(jsChunks.length >= 6, `Expected >=6 chunks for 4 MB payload, got ${jsChunks.length}`);
  for (let i = 0; i < jsChunks.length; i += 1) {
    const env = jsChunks[i];
    assert.equal(env[CHUNK_ENVELOPE_KEY], 1);
    assert.equal(env.seq, i);
    assert.equal(env.total, jsChunks.length);
    assert.match(env.chunk_id, /^[0-9a-f]{12}$/);
    assert.ok(utf8ByteLength(env.data) <= MAX_CHUNK_PAYLOAD_BYTES);
    assert.ok(wireSize(env) < MAX_WIRE_MESSAGE_BYTES, `Chunk ${i} wire size ${wireSize(env)} must be < 768 KiB`);
    assert.equal(hasLoneSurrogate(env.data), false, `Chunk ${i} must never split a UTF-16 surrogate pair`);
  }

  // Reassemble out-of-order in JS
  const jsReassembler2 = new ChunkReassembler();
  const reversed = [...jsChunks].reverse();
  let reassembledJs = null;
  for (const env of reversed) {
    reassembledJs = jsReassembler2.feed(env);
  }
  assert.deepEqual(reassembledJs, payload4mb);

  // Reassemble JS-framed chunks in Python ChunkReassembler
  const pyVerifyScript = `
import json, sys
from hub.native_bridge import ChunkReassembler
chunks = json.loads(sys.stdin.read())
r = ChunkReassembler()
out = None
for c in chunks:
    out = r.feed(c)
assert out is not None
print(json.dumps({
    "request_id": out["request_id"],
    "note": out["note"],
    "image_len": len(out["image_base64"]),
    "head": out["image_base64"][:32],
    "tail": out["image_base64"][-32:],
}, ensure_ascii=False))
`;
  const pyCheck = spawnSync(VENV_PYTHON, ["-c", pyVerifyScript], {
    cwd: ROOT,
    input: JSON.stringify(jsChunks),
    encoding: "utf8",
    maxBuffer: 25 * 1024 * 1024,
  });
  assert.equal(pyCheck.status, 0, pyCheck.stderr);
  const pyRes = JSON.parse(pyCheck.stdout);
  assert.equal(pyRes.request_id, "js_to_py_4mb");
  assert.equal(pyRes.note, payload4mb.note);
  assert.equal(pyRes.image_len, payload4mb.image_base64.length);
  assert.equal(pyRes.head, payload4mb.image_base64.slice(0, 32));
  assert.equal(pyRes.tail, payload4mb.image_base64.slice(-32));
});

// ---------------------------------------------------------------------------
// 2. Exact Boundaries, Surrogate Pairs, Adversarial Escaping & Anti-DoS
// ---------------------------------------------------------------------------

test("V2W4.2: Exact 700,000-byte boundary, surrogate-pair preservation, and adversarial escaping cap", () => {
  const framer = new ChunkFramer();
  const reassembler = new ChunkReassembler();

  // Exact 700,000 bytes stays unchunked
  const prefix = '{"type":"x","d":"';
  const suffix = '"}';
  const fillLen = MAX_CHUNK_PAYLOAD_BYTES - prefix.length - suffix.length;
  const exactMsg = { type: "x", d: "a".repeat(fillLen) };
  assert.equal(wireSize(exactMsg), MAX_CHUNK_PAYLOAD_BYTES);
  const exactOut = framer.frame(exactMsg);
  assert.equal(exactOut.length, 1);
  assert.equal(isChunkEnvelope(exactOut[0]), false);
  assert.deepEqual(reassembler.feed(exactOut[0]), exactMsg);

  // 700,001 bytes chunks cleanly
  const overMsg = { type: "x", d: "a".repeat(fillLen + 1) };
  assert.equal(wireSize(overMsg), MAX_CHUNK_PAYLOAD_BYTES + 1);
  const overOut = framer.frame(overMsg);
  assert.equal(overOut.length, 2);
  assert.equal(reassembler.feed(overOut[0]), null);
  assert.deepEqual(reassembler.feed(overOut[1]), overMsg);

  // Surrogate-pair emojis straddling tight chunk boundaries never split a surrogate pair
  const smallFramer = new ChunkFramer({ maxChunkBytes: 31, maxWireBytes: 512, maxTotalBytes: 65536 });
  const emojiMsg = { type: "emoji", text: "🚀🔥🧪✨".repeat(40) };
  const emojiChunks = smallFramer.frame(emojiMsg);
  assert.ok(emojiChunks.length > 10);
  let assembledEmoji = null;
  for (const env of emojiChunks) {
    assert.equal(hasLoneSurrogate(env.data), false, "Must never emit an unpaired surrogate");
    assert.ok(utf8ByteLength(env.data) <= 31);
    assembledEmoji = reassembler.feed(env);
  }
  assert.deepEqual(assembledEmoji, emojiMsg);

  // Adversarial quotes/backslashes never exceed 768 KiB on the wire
  const quoteHeavy = { type: "quoted", text: '"\\'.repeat(550_000) };
  const qChunks = framer.frame(quoteHeavy);
  assert.ok(qChunks.length >= 3);
  let assembledQuotes = null;
  for (const env of qChunks) {
    assert.ok(wireSize(env) <= MAX_WIRE_MESSAGE_BYTES, `Quote-heavy chunk exceeded 768 KiB: ${wireSize(env)}`);
    assembledQuotes = reassembler.feed(env);
  }
  assert.deepEqual(assembledQuotes, quoteHeavy);
});

test("V2W4.3: Anti-DoS checks — >16 MiB rejected, invalid seq/total, duplicates, stale chunk_id, 30s TTL expiry, maxInflight=16", () => {
  const framer = new ChunkFramer();
  assert.throws(
    () => framer.frame({ type: "big", data: "x".repeat(MAX_REASSEMBLED_BYTES + 5) }),
    ChunkProtocolError
  );

  let nowSec = 500;
  const r = new ChunkReassembler({
    maxInflight: 16,
    maxTotalBytes: MAX_REASSEMBLED_BYTES,
    ttlS: 30,
    clock: () => nowSec,
  });

  // 1. Cumulative > 16 MiB rejected & tombstoned
  const bigCid = "abcdef012345";
  const bigSlice = "q".repeat(700_000);
  for (let seq = 0; seq < 23; seq += 1) {
    assert.equal(r.feed({ [CHUNK_ENVELOPE_KEY]: 1, chunk_id: bigCid, seq, total: 25, data: bigSlice }), null);
  }
  assert.throws(
    () => r.feed({ [CHUNK_ENVELOPE_KEY]: 1, chunk_id: bigCid, seq: 23, total: 25, data: bigSlice }),
    /maxTotalBytes/i
  );
  assert.equal(r.inflightCount, 0);
  assert.throws(
    () => r.feed({ [CHUNK_ENVELOPE_KEY]: 1, chunk_id: bigCid, seq: 24, total: 25, data: "tail" }),
    /Stale or duplicate/i
  );

  // 2. Out-of-bounds & malformed fields
  const malformed = [
    { [CHUNK_ENVELOPE_KEY]: 2, chunk_id: "0123456789ab", seq: 0, total: 2, data: "a" },
    { [CHUNK_ENVELOPE_KEY]: 1, chunk_id: "bad-id", seq: 0, total: 2, data: "a" },
    { [CHUNK_ENVELOPE_KEY]: 1, chunk_id: "0123456789ab", seq: -1, total: 2, data: "a" },
    { [CHUNK_ENVELOPE_KEY]: 1, chunk_id: "0123456789ab", seq: 2, total: 2, data: "a" },
    { [CHUNK_ENVELOPE_KEY]: 1, chunk_id: "0123456789ab", seq: 0, total: 0, data: "a" },
    { [CHUNK_ENVELOPE_KEY]: 1, chunk_id: "0123456789ab", seq: 0, total: 999999, data: "a" },
    { [CHUNK_ENVELOPE_KEY]: 1, chunk_id: "0123456789ab", seq: 0.5, total: 2, data: "a" },
    { [CHUNK_ENVELOPE_KEY]: 1, chunk_id: "0123456789ab", seq: 0, total: 2, data: 42 },
  ];
  for (const frame of malformed) {
    assert.throws(() => r.feed(frame), ChunkProtocolError);
  }

  // 3. Duplicate seq & stale completed chunk_id
  assert.equal(
    r.feed({ [CHUNK_ENVELOPE_KEY]: 1, chunk_id: "111111111111", seq: 0, total: 2, data: '{"x":' }),
    null
  );
  assert.throws(
    () => r.feed({ [CHUNK_ENVELOPE_KEY]: 1, chunk_id: "111111111111", seq: 0, total: 2, data: '{"x":' }),
    /Duplicate chunk seq/i
  );
  assert.deepEqual(
    r.feed({ [CHUNK_ENVELOPE_KEY]: 1, chunk_id: "111111111111", seq: 1, total: 2, data: "7}" }),
    { x: 7 }
  );
  assert.throws(
    () => r.feed({ [CHUNK_ENVELOPE_KEY]: 1, chunk_id: "111111111111", seq: 0, total: 1, data: '{"x":7}' }),
    /Stale or duplicate/i
  );

  // 4. maxInflight=16 cap and 30s TTL expiry
  for (let i = 0; i < 16; i += 1) {
    const cid = i.toString(16).padStart(12, "0");
    assert.equal(r.feed({ [CHUNK_ENVELOPE_KEY]: 1, chunk_id: cid, seq: 0, total: 2, data: '{"i":' }), null);
  }
  assert.equal(r.inflightCount, 16);
  assert.throws(
    () => r.feed({ [CHUNK_ENVELOPE_KEY]: 1, chunk_id: "ffffffffffff", seq: 0, total: 2, data: '{"i":' }),
    /Too many inflight/i
  );

  nowSec += 29.5;
  assert.equal(r.inflightCount, 16);
  nowSec += 1.0; // > 30s TTL
  assert.equal(r.inflightCount, 0);
  // Late chunk from expired transfer is rejected as stale
  assert.throws(
    () => r.feed({ [CHUNK_ENVELOPE_KEY]: 1, chunk_id: "000000000000", seq: 1, total: 2, data: "0}" }),
    /Stale or duplicate/i
  );
  // New transfer now succeeds
  assert.deepEqual(
    r.feed({ [CHUNK_ENVELOPE_KEY]: 1, chunk_id: "ffffffffffff", seq: 0, total: 1, data: '{"ok":true}' }),
    { ok: true }
  );
});

// ---------------------------------------------------------------------------
// 3. NativeBridgeClient Mock connectNative Lifecycle & Reconnect
// ---------------------------------------------------------------------------

test("V2W4.4: NativeBridgeClient connectNative lifecycle, control-key claim, chunked send/recv, and backoff reconnect", async () => {
  const ports = [];
  const connectNames = [];
  let savedControlKey = null;
  const controlKeyStore = {
    load: async () => savedControlKey,
    save: async (k) => {
      savedControlKey = k;
    },
  };
  const received = [];
  const statuses = [];

  const client = new NativeBridgeClient({
    clientId: "bg:test-native",
    extensionId: "a".repeat(32),
    controlKeyStore,
    autoReconnect: true,
    initialBackoffMs: 40,
    maxBackoffMs: 120,
    heartbeatMs: 0,
    connectNative: (name) => {
      connectNames.push(name);
      const p = createFakeNativePort();
      ports.push(p);
      return p;
    },
    onMessage: (m) => received.push(m),
    onStatus: (s) => statuses.push(s),
  });

  assert.equal(client.isAvailable(), true);
  assert.equal(client.connect(), true);
  assert.deepEqual(connectNames, [NATIVE_HOST_NAME]);
  assert.equal(ports.length, 1);

  const p1 = ports[0];
  assert.equal(p1.posted[0].action, "open_bridge");
  assert.equal(p1.posted[0].extension_id, "a".repeat(32));
  assert.equal(p1.posted[0].request_control_challenge, true);
  assert.equal("token" in p1.posted[0], false, "Native bridge handshake must never send hub_token");

  // Messages arriving before bridge_ready are dropped fail-closed
  p1._emitMessage({ type: "policy_state", policy: { mode: "strict" } });
  await tick(15);
  assert.equal(received.length, 0);

  // Control challenge -> control response -> bridge_ready saves claimed key
  p1._emitMessage({
    type: "bridge_control_challenge",
    nonce: "a".repeat(48),
    client_nonce: "b".repeat(48),
    client_id: "bg:test-native",
  });
  await tick(20);
  const ctrlResp = p1.posted.find((m) => m.type === "bridge_control_response");
  assert.ok(ctrlResp && /^[0-9a-f]{64}$/.test(ctrlResp.control_claim));
  assert.equal(savedControlKey, null, "Claimed key must NOT be saved before bridge_ready confirms it");

  p1._emitMessage({
    type: "bridge_ready",
    session_id: "sess_1",
    control_status: "claimed",
    max_frame_bytes: 10 * 1024 * 1024,
    tool_timeout_seconds: 95,
  });
  await tick(20);
  assert.equal(client.connected, true);
  assert.equal(client.authenticated, true);
  assert.equal(savedControlKey, ctrlResp.control_claim);
  assert.equal(client.toolTimeoutSeconds, 95);

  // Internal bridge_pong is absorbed without firing onMessage
  p1._emitMessage({ type: "bridge_pong", keepalive: true, ts: Date.now() });
  await tick(10);
  assert.equal(received.length, 0);

  // Outbound small send goes unchunked; outbound 2.2 MB sendRaw chunks cleanly under 768 KiB
  assert.equal(client.send({ type: "ping" }), true);
  assert.deepEqual(p1.posted[p1.posted.length - 1], { type: "ping" });

  const prevCount = p1.posted.length;
  const bigOutbound = { type: "tool_result", request_id: "r_out", ok: true, blob: "B".repeat(2_200_000) };
  assert.equal(client.sendRaw(JSON.stringify(bigOutbound)), true);
  const sentChunks = p1.posted.slice(prevCount);
  assert.ok(sentChunks.length >= 4);
  const checkReassembler = new ChunkReassembler();
  let reconstructedOut = null;
  for (const env of sentChunks) {
    assert.ok(wireSize(env) < MAX_WIRE_MESSAGE_BYTES);
    reconstructedOut = checkReassembler.feed(env);
  }
  assert.deepEqual(reconstructedOut, bigOutbound);

  // Inbound chunked 1.6 MB message reassembles and fires onMessage once
  const inboundBig = { type: "history_updated", data: "H".repeat(1_600_000) };
  const inboundChunks = new ChunkFramer().frame(inboundBig);
  assert.ok(inboundChunks.length >= 3);
  for (const env of inboundChunks) {
    p1._emitMessage(env);
  }
  await tick(25);
  assert.equal(received.length, 1);
  assert.deepEqual(received[0], inboundBig);

  // bridge_disconnected triggers automatic exponential-backoff reconnect (port #2)
  p1._emitMessage({ type: "bridge_disconnected", code: 1006, reason: "Hub restarted" });
  await tick(15);
  assert.equal(client.connected, false);
  await tick(90);
  assert.equal(ports.length, 2, "NativeBridgeClient must reconnect automatically after transient disconnect");

  // Reconnect sends control_proof proving the saved control key!
  const p2 = ports[1];
  p2._emitMessage({
    type: "bridge_control_challenge",
    nonce: "c".repeat(48),
    client_nonce: "d".repeat(48),
    client_id: "bg:test-native",
  });
  await tick(20);
  const ctrlResp2 = p2.posted.find((m) => m.type === "bridge_control_response");
  assert.ok(ctrlResp2 && /^[0-9a-f]{64}$/.test(ctrlResp2.control_proof));

  // Permanent auth error 4402 stops reconnect permanently
  p2._emitMessage({ type: "bridge_disconnected", code: 4402, reason: "Server proof mismatch" });
  await tick(120);
  assert.equal(ports.length, 2, "Permanent 4402 error must stop automatic reconnect");
  assert.equal(statuses[statuses.length - 1].state, "auth_failed");

  client.disconnect();
});

// ---------------------------------------------------------------------------
// 4. HubSocketClient Native Bridge Routing & WebSocket Fallback Integration
// ---------------------------------------------------------------------------

test("V2W4.5: HubSocketClient preferNativeBridge routes send/sendRaw without hub_token, WS, or sendNativeMessage probes", async () => {
  let wsConstructed = 0;
  let sendNativeMsgCalls = 0;
  const ports = [];

  class SpyWS {
    static OPEN = 1;
    static CONNECTING = 0;
    constructor() {
      wsConstructed += 1;
      throw new Error("WebSocket should not be constructed in preferNativeBridge mode");
    }
  }

  await withGlobals(
    {
      WebSocket: SpyWS,
      chrome: {
        runtime: {
          id: "b".repeat(32),
          getManifest: () => ({ version: "0.2.0" }),
          sendNativeMessage: () => {
            sendNativeMsgCalls += 1;
          },
          connectNative: () => {
            const p = createFakeNativePort();
            ports.push(p);
            return p;
          },
        },
      },
    },
    async () => {
      const received = [];
      const client = new HubSocketClient({
        rolePrefix: "bg",
        preferNativeBridge: true,
        onMessage: (m) => received.push(m),
        onStatus: () => {},
      });
      // Intentionally NO hub_token configured!
      await client.connect();

      assert.equal(wsConstructed, 0, "Must NOT open TCP WebSocket when preferNativeBridge succeeds");
      assert.equal(sendNativeMsgCalls, 0, "Must NOT spawn per-reconnect sendNativeMessage probes");
      assert.equal(ports.length, 1);
      assert.equal(client.transportMode, "native");
      assert.equal(client.handleKeepaliveAlarm(), "busy");

      // Native host completes handshake and emits bridge_ready + auth_ok
      ports[0]._emitMessage({
        type: "bridge_ready",
        session_id: "nat_sess",
        control_status: "none",
        max_frame_bytes: 10 * 1024 * 1024,
        tool_timeout_seconds: 120,
      });
      ports[0]._emitMessage({ type: "auth_ok", session_id: "nat_sess", models: [] });
      await tick(20);

      assert.equal(client.authenticated, true);
      assert.equal(client.handleKeepaliveAlarm(), "ping");

      // Large 1.5 MB sendRaw transparently chunks over the native port!
      const before = ports[0].posted.length;
      const big = { type: "tool_result", request_id: "nat_1", ok: true, payload: "Z".repeat(1_500_000) };
      assert.equal(client.sendRaw(JSON.stringify(big)), true);
      const emitted = ports[0].posted.slice(before);
      assert.ok(emitted.length >= 3);
      for (const env of emitted) {
        assert.ok(wireSize(env) < MAX_WIRE_MESSAGE_BYTES);
      }
      assert.equal(received[0].type, "auth_ok");

      client.disconnect();
      assert.equal(ports[0].disconnected, true);
    }
  );
});

test("V2W4.6: HubSocketClient automatically falls back to Native Bridge when WS port is unreachable, and falls back to WS when preferNativeBridge host is missing", async () => {
  // Scenario A: WS port unreachable (!opened close) -> automatic fallback to Native Bridge
  const nativePorts = [];
  let wsAttempts = 0;

  class FailingWS {
    static OPEN = 1;
    static CONNECTING = 0;
    constructor() {
      wsAttempts += 1;
      this.readyState = 0;
      setTimeout(() => {
        this.readyState = 3;
        this.onclose?.({ code: 1006, reason: "" });
      }, 5);
    }
    close() {
      this.readyState = 3;
    }
  }

  await withGlobals(
    {
      WebSocket: FailingWS,
      chrome: {
        runtime: {
          id: "c".repeat(32),
          connectNative: () => {
            const p = createFakeNativePort();
            nativePorts.push(p);
            return p;
          },
        },
      },
    },
    async () => {
      const client = new HubSocketClient({
        rolePrefix: "bg",
        preferNativeBridge: false,
        onMessage: () => {},
        onStatus: () => {},
      });
      client.configure("ws://127.0.0.1:18765/ws/extension", "tok-fallback-123");
      await client.connect({ skipNativeProbe: true });
      await tick(25);

      assert.equal(wsAttempts, 1);
      assert.equal(nativePorts.length, 1, "Must automatically fall back to connectNative when WS fails pre-open");
      nativePorts[0]._emitMessage({ type: "bridge_ready", session_id: "fb_sess", control_status: "none" });
      await tick(15);
      assert.equal(client.authenticated, true);
      assert.equal(client.transportMode, "native");
      assert.equal(client.send({ type: "hello_via_fallback" }), true);
      assert.deepEqual(nativePorts[0].posted[nativePorts[0].posted.length - 1], { type: "hello_via_fallback" });
      client.disconnect();
    }
  );

  // Scenario B: preferNativeBridge: true, but native host unavailable -> clean fallback to WebSocket
  const token = "deadbeef".repeat(8);
  const wsReceived = [];
  let wsFallbackCount = 0;

  class WorkingWS {
    static OPEN = 1;
    static CONNECTING = 0;
    constructor() {
      wsFallbackCount += 1;
      this.readyState = 1;
      this._nonce = "0123456789abcdef0123456789abcdef";
      setTimeout(() => {
        this.onopen?.();
        this.onmessage?.({ data: JSON.stringify({ type: "auth_challenge", nonce: this._nonce }) });
      }, 5);
    }
    send(raw) {
      const msg = JSON.parse(raw);
      if (msg.type === "auth_response") {
        (async () => {
          const proof = await computeServerHmacHex(token, this._nonce, msg.client_nonce, msg.client_id);
          this.onmessage?.({ data: JSON.stringify({ type: "auth_ok", server_proof: proof, models: [] }) });
        })();
      }
    }
    close() {
      this.readyState = 3;
    }
  }

  await withGlobals(
    {
      WebSocket: WorkingWS,
      chrome: {
        runtime: {
          id: "d".repeat(32),
          connectNative: () => {
            throw new Error("Specified native messaging host not found.");
          },
        },
      },
    },
    async () => {
      const client = new HubSocketClient({
        rolePrefix: "bg",
        preferNativeBridge: true,
        onMessage: (m) => wsReceived.push(m.type),
        onStatus: () => {},
      });
      client.configure("ws://127.0.0.1:18765/ws/extension", token);
      await client.connect();
      await tick(40);

      assert.equal(wsFallbackCount, 1, "Must cleanly fall back to WS when native host fails and token is present");
      assert.equal(client.authenticated, true);
      assert.equal(client.transportMode, "websocket");
      assert.deepEqual(wsReceived, ["auth_ok"]);
      client.disconnect();
    }
  );
});

// ---------------------------------------------------------------------------
// 5. Security Invariant Check (Zero Unsafe DOM/Eval Primitives)
// ---------------------------------------------------------------------------

test("V2W4.7: native_transport.js and protocol.js contain ZERO innerHTML/outerHTML/insertAdjacentHTML/eval/new Function", () => {
  const forbidden = /\b(innerHTML|outerHTML|insertAdjacentHTML|eval)\b|new\s+Function\b/;
  for (const rel of ["extension/lib/native_transport.js", "extension/lib/protocol.js"]) {
    const src = readFileSync(path.join(ROOT, rel), "utf8");
    assert.equal(forbidden.test(src), false, `Forbidden API found in ${rel}`);
  }
});
