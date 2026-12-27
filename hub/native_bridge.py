"""Symmetric chunked framing and persistent Native Messaging <-> Hub bridge.

Chrome Native Messaging hard-caps host->extension frames at 1 MiB (1,048,576 bytes).
This module implements:
1. A symmetric chunking protocol (`ChunkFramer` / `ChunkReassembler`) shared
   byte-for-byte with `extension/lib/native_transport.js`:
   - Payloads <= 700,000 UTF-8 bytes pass through as plain JSON objects (zero overhead).
   - Payloads > 700,000 UTF-8 bytes (up to 16 MiB) are split on Unicode code-point
     boundaries into chunk envelopes whose serialized wire size stays strictly under
     768 KiB (786,432 bytes).
   - `ChunkReassembler` enforces strict anti-DoS bounds (max inflight transfers,
     max total reassembled bytes, per-chunk bounds, TTL expiry, and stale/duplicate
     chunk_id rejection).
2. `run_persistent_bridge`: an asyncio bidirectional bridge between Chrome's stdio
   Native Messaging port and the local Hub WebSocket (`ws://127.0.0.1:<port>/ws/extension`).
   The native host loads the 0600 on-disk `hub_token` and completes the mutual HMAC-SHA256
   handshake locally so Chrome never needs `hub_token` in extension storage.
"""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
import hmac
import inspect
import json
import os
import re
import secrets
import struct
import sys
import threading
import time
from typing import Any, BinaryIO

import websockets
from websockets.exceptions import ConnectionClosed, WebSocketException

from hub.config import HubConfig
from hub.security import (
    CHROME_EXT_ID_RE,
    compute_hmac_proof,
    compute_server_hmac_proof,
    validate_nonce_format,
)

CHUNK_PROTOCOL_VERSION = 1
CHUNK_ENVELOPE_KEY = "__agy_chunk"
MAX_CHUNK_PAYLOAD_BYTES = 700_000
MAX_WIRE_MESSAGE_BYTES = 768 * 1024  # 786,432 bytes — safely under Chrome's 1 MiB cap
MAX_REASSEMBLED_BYTES = 16 * 1024 * 1024  # 16 MiB max reconstructed payload
DEFAULT_MAX_INFLIGHT = 16
DEFAULT_REASSEMBLY_TTL_S = 30.0
MAX_CHUNKS_PER_MESSAGE = 4096
MAX_SINGLE_CHUNK_BYTES = 1024 * 1024
MAX_NATIVE_STDIN_BYTES = 16 * 1024 * 1024
_ENVELOPE_OVERHEAD_BYTES = 128
_MAX_TOMBSTONES = 512
_CHUNK_ID_RE = re.compile(r"^[0-9a-f]{12,64}$")
_ARGV_EXT_ORIGIN_RE = re.compile(r"^chrome-extension://([a-p]{32})/?$")


class ChunkProtocolError(ValueError):
    """Raised when a chunked transport frame violates framing or anti-DoS limits."""


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def is_chunk_envelope(message: Any) -> bool:
    """Return True if `message` is a dict carrying the chunk envelope marker."""
    return isinstance(message, dict) and CHUNK_ENVELOPE_KEY in message


def _json_dumps_compact(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def _utf8_len(text: str) -> int:
    return len(text.encode("utf-8"))


class ChunkFramer:
    """Split large JSON messages into Chrome-safe (<768 KiB) symmetric chunk envelopes."""

    def __init__(
        self,
        *,
        max_chunk_bytes: int = MAX_CHUNK_PAYLOAD_BYTES,
        max_wire_bytes: int = MAX_WIRE_MESSAGE_BYTES,
        max_total_bytes: int = MAX_REASSEMBLED_BYTES,
        id_generator: Callable[[], str] | None = None,
    ) -> None:
        if not _is_strict_int(max_chunk_bytes) or max_chunk_bytes < 16:
            raise ValueError("max_chunk_bytes must be an integer >= 16")
        if not _is_strict_int(max_wire_bytes) or max_wire_bytes < 256:
            raise ValueError("max_wire_bytes must be an integer >= 256")
        if not _is_strict_int(max_total_bytes) or max_total_bytes < max_chunk_bytes:
            raise ValueError("max_total_bytes must be >= max_chunk_bytes")
        self.max_chunk_bytes = max_chunk_bytes
        self.max_wire_bytes = max_wire_bytes
        self.max_total_bytes = max_total_bytes
        self._id_generator = id_generator or (lambda: secrets.token_hex(6))

    def _slice_fits(self, chunk_slice: str) -> bool:
        if _utf8_len(chunk_slice) > self.max_chunk_bytes:
            return False
        # Account for JSON escaping of quotes/backslashes/control chars inside `"data":"..."`
        escaped_len = _utf8_len(json.dumps(chunk_slice, ensure_ascii=False))
        return escaped_len + _ENVELOPE_OVERHEAD_BYTES <= self.max_wire_bytes

    def _split_serialized(self, serialized: str) -> list[str]:
        slices: list[str] = []
        n = len(serialized)
        offset = 0
        while offset < n:
            hi = min(n, offset + self.max_chunk_bytes)
            candidate = serialized[offset:hi]
            if self._slice_fits(candidate):
                slices.append(candidate)
                offset = hi
                continue
            # Binary search largest code-point slice that fits both payload & wire caps
            lo = offset + 1
            best = lo
            while lo <= hi:
                mid = (lo + hi) // 2
                if self._slice_fits(serialized[offset:mid]):
                    best = mid
                    lo = mid + 1
                else:
                    hi = mid - 1
            if not self._slice_fits(serialized[offset:best]):
                raise ChunkProtocolError(
                    "Unable to fit single character within configured chunk/wire limits"
                )
            slices.append(serialized[offset:best])
            offset = best
        return slices

    def frame_serialized(
        self,
        serialized: str,
        *,
        original_object: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Frame a pre-serialized JSON object string into 1 plain dict or N chunk envelopes."""
        if not isinstance(serialized, str):
            raise ChunkProtocolError("Serialized payload must be a string")
        total_bytes = _utf8_len(serialized)
        if total_bytes > self.max_total_bytes:
            raise ChunkProtocolError(
                f"Payload size {total_bytes} bytes exceeds max_total_bytes ({self.max_total_bytes})"
            )
        if total_bytes <= self.max_chunk_bytes:
            if original_object is not None and not is_chunk_envelope(original_object):
                return [original_object]
            try:
                parsed = json.loads(serialized)
            except json.JSONDecodeError as exc:
                raise ChunkProtocolError(f"Invalid JSON payload: {exc}") from exc
            if not isinstance(parsed, dict):
                raise ChunkProtocolError("Top-level framed JSON payload must be an object")
            if not is_chunk_envelope(parsed):
                return [parsed]

        slices = self._split_serialized(serialized)
        if len(slices) > MAX_CHUNKS_PER_MESSAGE:
            raise ChunkProtocolError(
                f"Payload requires {len(slices)} chunks, exceeding limit ({MAX_CHUNKS_PER_MESSAGE})"
            )
        chunk_id = str(self._id_generator()).strip().lower()
        if not _CHUNK_ID_RE.match(chunk_id):
            raise ChunkProtocolError(f"Invalid generated chunk_id: {chunk_id!r}")
        total = len(slices)
        return [
            {
                CHUNK_ENVELOPE_KEY: CHUNK_PROTOCOL_VERSION,
                "chunk_id": chunk_id,
                "seq": seq,
                "total": total,
                "data": data_slice,
            }
            for seq, data_slice in enumerate(slices)
        ]

    def frame(self, payload: dict[str, Any]) -> list[dict[str, Any]]:
        """Frame a JSON dict into `[payload]` if <= 700,000 UTF-8 bytes, else chunk envelopes."""
        if not isinstance(payload, dict):
            raise ChunkProtocolError("Payload must be a JSON object (dict)")
        serialized = _json_dumps_compact(payload)
        return self.frame_serialized(
            serialized,
            original_object=None if is_chunk_envelope(payload) else payload,
        )


@dataclass
class _InflightAssembly:
    total: int
    created_at: float
    chunks: dict[int, str] = field(default_factory=dict)
    total_bytes: int = 0


class ChunkReassembler:
    """Bounded, anti-DoS reassembler for symmetric chunk envelopes."""

    def __init__(
        self,
        *,
        max_inflight: int = DEFAULT_MAX_INFLIGHT,
        max_total_bytes: int = MAX_REASSEMBLED_BYTES,
        ttl_s: float = DEFAULT_REASSEMBLY_TTL_S,
        max_chunks: int = MAX_CHUNKS_PER_MESSAGE,
        max_single_chunk_bytes: int = MAX_SINGLE_CHUNK_BYTES,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not _is_strict_int(max_inflight) or max_inflight < 1:
            raise ValueError("max_inflight must be >= 1")
        if not _is_strict_int(max_total_bytes) or max_total_bytes < 1:
            raise ValueError("max_total_bytes must be >= 1")
        if ttl_s <= 0:
            raise ValueError("ttl_s must be > 0")
        self.max_inflight = max_inflight
        self.max_total_bytes = max_total_bytes
        self.ttl_s = float(ttl_s)
        self.max_chunks = max(1, int(max_chunks))
        self.max_single_chunk_bytes = max(1, int(max_single_chunk_bytes))
        self.max_global_bytes = max(self.max_total_bytes * 2, 32 * 1024 * 1024)
        self._clock = clock
        self._inflight: dict[str, _InflightAssembly] = {}
        self._inflight_bytes: int = 0
        self._tombstones: OrderedDict[str, float] = OrderedDict()

    @property
    def inflight_count(self) -> int:
        self.purge_expired()
        return len(self._inflight)

    def reset(self) -> None:
        self._inflight.clear()
        self._inflight_bytes = 0
        self._tombstones.clear()

    def _record_tombstone(self, chunk_id: str, now: float) -> None:
        self._tombstones[chunk_id] = now
        self._tombstones.move_to_end(chunk_id)
        while len(self._tombstones) > _MAX_TOMBSTONES:
            self._tombstones.popitem(last=False)

    def _drop_inflight(self, chunk_id: str, now: float, *, tombstone: bool = True) -> None:
        entry = self._inflight.pop(chunk_id, None)
        if entry is not None:
            self._inflight_bytes = max(0, self._inflight_bytes - entry.total_bytes)
        if tombstone:
            self._record_tombstone(chunk_id, now)

    def purge_expired(self, now: float | None = None) -> int:
        """Expire incomplete chunk assemblies older than `ttl_s` and prune old tombstones."""
        ts = self._clock() if now is None else now
        expired_ids = [
            cid
            for cid, entry in self._inflight.items()
            if (ts - entry.created_at) > self.ttl_s
        ]
        for cid in expired_ids:
            self._drop_inflight(cid, ts, tombstone=True)

        tombstone_ttl = max(self.ttl_s * 4.0, 120.0)
        stale_tombstones = [
            cid
            for cid, recorded_at in self._tombstones.items()
            if (ts - recorded_at) > tombstone_ttl
        ]
        for cid in stale_tombstones:
            self._tombstones.pop(cid, None)
        return len(expired_ids)

    def _feed_chunk_raw(self, frame: dict[str, Any]) -> str | None:
        """Validate and accumulate a chunk envelope; return raw reassembled JSON string when complete."""
        now = self._clock()
        self.purge_expired(now)

        version = frame.get(CHUNK_ENVELOPE_KEY)
        if not _is_strict_int(version) or version != CHUNK_PROTOCOL_VERSION:
            raise ChunkProtocolError(f"Unsupported chunk protocol version: {version!r}")

        chunk_id = frame.get("chunk_id")
        if not isinstance(chunk_id, str) or not _CHUNK_ID_RE.match(chunk_id):
            raise ChunkProtocolError("Invalid chunk_id format")

        seq = frame.get("seq")
        total = frame.get("total")
        if not _is_strict_int(seq) or not _is_strict_int(total):
            raise ChunkProtocolError("Chunk seq and total must be integers")
        if total < 1 or total > self.max_chunks:
            raise ChunkProtocolError(f"Chunk total out of bounds: {total}")
        if seq < 0 or seq >= total:
            raise ChunkProtocolError(f"Chunk seq {seq} out of bounds for total {total}")

        data = frame.get("data")
        if not isinstance(data, str):
            raise ChunkProtocolError("Chunk data must be a string")

        data_bytes = _utf8_len(data)
        if data_bytes > min(self.max_total_bytes, self.max_single_chunk_bytes):
            self._drop_inflight(chunk_id, now, tombstone=True)
            raise ChunkProtocolError(f"Single chunk data size {data_bytes} exceeds limit")

        if chunk_id in self._tombstones:
            raise ChunkProtocolError(f"Stale or duplicate chunk_id: {chunk_id}")

        entry = self._inflight.get(chunk_id)
        if entry is None:
            if len(self._inflight) >= self.max_inflight:
                raise ChunkProtocolError(
                    f"Too many inflight chunked messages (max_inflight={self.max_inflight})"
                )
            entry = _InflightAssembly(total=total, created_at=now)
            self._inflight[chunk_id] = entry
        else:
            if entry.total != total:
                self._drop_inflight(chunk_id, now, tombstone=True)
                raise ChunkProtocolError(
                    f"Mismatched total {total} for inflight chunk_id {chunk_id} (expected {entry.total})"
                )
            if seq in entry.chunks:
                raise ChunkProtocolError(
                    f"Duplicate chunk seq {seq} for chunk_id {chunk_id}"
                )

        if entry.total_bytes + data_bytes > self.max_total_bytes:
            self._drop_inflight(chunk_id, now, tombstone=True)
            raise ChunkProtocolError(
                f"Reassembled payload exceeds max_total_bytes ({self.max_total_bytes})"
            )
        if self._inflight_bytes + data_bytes > self.max_global_bytes:
            self._drop_inflight(chunk_id, now, tombstone=True)
            raise ChunkProtocolError("Global inflight reassembly budget exceeded")

        entry.chunks[seq] = data
        entry.total_bytes += data_bytes
        self._inflight_bytes += data_bytes

        if len(entry.chunks) < entry.total:
            return None

        self._drop_inflight(chunk_id, now, tombstone=True)
        return "".join(entry.chunks[i] for i in range(entry.total))

    def feed_raw(self, frame: dict[str, Any]) -> tuple[str | None, dict[str, Any] | None]:
        """Fast-path frame ingestion avoiding redundant json.loads -> json.dumps on large chunks.

        Returns `(raw_json, parsed_dict)`:
          - `(None, frame)` for unchunked plain JSON dicts.
          - `(None, None)` for an incomplete chunk.
          - `(None, parsed)` for tiny reassembled bridge control frames (`bridge_ping`/`bridge_close`).
          - `(raw_json, None)` for completed chunked payloads ready to forward verbatim to Hub WS.
        """
        if not isinstance(frame, dict):
            raise ChunkProtocolError("Incoming frame must be a JSON object (dict)")
        if not is_chunk_envelope(frame):
            self.purge_expired()
            return None, frame
        raw_json = self._feed_chunk_raw(frame)
        if raw_json is None:
            return None, None
        stripped = raw_json.strip()
        if not (stripped.startswith("{") and stripped.endswith("}")):
            raise ChunkProtocolError("Reassembled JSON payload must be an object (dict)")
        if len(raw_json) <= 512 and ('"bridge_ping"' in raw_json or '"bridge_close"' in raw_json):
            try:
                assembled = json.loads(raw_json)
            except json.JSONDecodeError as exc:
                raise ChunkProtocolError(f"Reassembled payload is not valid JSON: {exc}") from exc
            if not isinstance(assembled, dict):
                raise ChunkProtocolError("Reassembled JSON payload must be an object (dict)")
            return None, assembled
        return raw_json, None

    def feed(self, frame: dict[str, Any]) -> dict[str, Any] | None:
        """Process one incoming frame.

        Returns:
          - `frame` directly if it is an unchunked plain JSON dict.
          - `None` if it is a valid chunk of an incomplete transfer.
          - The reconstructed JSON dict once all `total` chunks have arrived.
        Raises `ChunkProtocolError` on malformed envelopes or anti-DoS violations.
        """
        if not isinstance(frame, dict):
            raise ChunkProtocolError("Incoming frame must be a JSON object (dict)")

        if not is_chunk_envelope(frame):
            self.purge_expired()
            return frame

        raw_json = self._feed_chunk_raw(frame)
        if raw_json is None:
            return None
        try:
            assembled = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            raise ChunkProtocolError(f"Reassembled payload is not valid JSON: {exc}") from exc
        if not isinstance(assembled, dict):
            raise ChunkProtocolError("Reassembled JSON payload must be an object (dict)")
        return assembled


def _read_exact(stream: BinaryIO, count: int) -> bytes:
    """Read exact `count` bytes from a binary stream, looping over short pipe reads."""
    if count <= 0:
        return b""
    chunks: list[bytes] = []
    remaining = count
    while remaining > 0:
        part = stream.read(remaining)
        if not part:
            break
        chunks.append(part)
        remaining -= len(part)
    return b"".join(chunks)


def read_native_message_from(
    stream: BinaryIO, *, max_bytes: int = MAX_NATIVE_STDIN_BYTES
) -> dict[str, Any] | None:
    """Read one 32-bit LE length-prefixed JSON dict from `stream` (returns None on EOF/invalid)."""
    raw_len = _read_exact(stream, 4)
    if len(raw_len) < 4:
        return None
    msg_len = struct.unpack("<I", raw_len)[0]
    if msg_len == 0 or msg_len > max_bytes:
        return None
    body = _read_exact(stream, msg_len)
    if len(body) < msg_len:
        return None
    try:
        parsed = json.loads(body.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else None
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None


def write_native_message_to(
    stream: BinaryIO,
    payload: dict[str, Any],
    *,
    max_bytes: int = 1024 * 1024,
) -> None:
    """Write one 32-bit LE length-prefixed compact UTF-8 JSON dict to `stream`."""
    encoded = _json_dumps_compact(payload).encode("utf-8")
    if len(encoded) > max_bytes:
        fallback: dict[str, Any] = {
            "ok": False,
            "type": "error",
            "error": "Native response exceeded Chrome 1 MiB limit",
        }
        if payload.get("request_id") is not None:
            fallback["request_id"] = payload["request_id"]
        encoded = _json_dumps_compact(fallback).encode("utf-8")
    stream.write(struct.pack("<I", len(encoded)))
    stream.write(encoded)
    stream.flush()


def _extract_extension_id(
    hello_msg: dict[str, Any],
    argv: Sequence[str] | None,
    config: HubConfig,
) -> tuple[str | None, str | None]:
    """Validate and resolve the Chrome extension ID from Chrome argv and/or hello_msg.

    Returns `(extension_id, error_reason)`.
    """
    argv_ext_id: str | None = None
    for arg in list(argv or ())[1:]:
        match = _ARGV_EXT_ORIGIN_RE.match(str(arg).strip().lower())
        if match:
            argv_ext_id = match.group(1)
            break

    raw_hello_id = str(hello_msg.get("extension_id") or "").strip().lower()
    hello_ext_id: str | None = None
    if raw_hello_id:
        if not CHROME_EXT_ID_RE.match(raw_hello_id):
            return None, "Invalid extension_id format (expected 32 lowercase [a-p] chars)"
        hello_ext_id = raw_hello_id

    if argv_ext_id is not None:
        if hello_ext_id is not None and hello_ext_id != argv_ext_id:
            return None, "extension_id mismatch with Chrome native host origin"
        return argv_ext_id, None

    # Production native_host.py always passes sys.argv; Chrome supplies chrome-extension://<id>/
    # as an OS argument. Refuse spoofable hello_msg fallback unless explicitly opted in for tests.
    if argv is not None and os.environ.get("AGY_CHROME_ALLOW_TEST_NATIVE_ORIGIN", "").strip() != "1":
        return None, "Missing Chrome extension origin in native host argv"

    if hello_ext_id is not None:
        return hello_ext_id, None

    if config.allowed_extension_ids:
        candidate = str(config.allowed_extension_ids[0]).strip().lower()
        if CHROME_EXT_ID_RE.match(candidate):
            return candidate, None

    return None, "Missing extension_id in open_bridge handshake"


async def _maybe_await(result: Any) -> Any:
    if inspect.isawaitable(result):
        return await result
    return result


def _start_stdin_reader_queue(
    loop: asyncio.AbstractEventLoop,
    stdin_stream: BinaryIO,
) -> asyncio.Queue[dict[str, Any] | None]:
    """Spawn a daemon reader thread feeding native messages into an asyncio.Queue.

    Because the thread is marked `daemon=True`, exiting after Hub disconnect never
    blocks process shutdown if Chrome has not yet closed stdin.
    """
    queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue(maxsize=64)

    def _put_safe(item: dict[str, Any] | None) -> None:
        if loop.is_closed():
            return
        try:
            asyncio.run_coroutine_threadsafe(queue.put(item), loop).result()
        except Exception:
            pass

    def _reader() -> None:
        try:
            while True:
                msg = read_native_message_from(stdin_stream)
                _put_safe(msg)
                if msg is None:
                    break
        except Exception:
            _put_safe(None)

    thread = threading.Thread(target=_reader, name="agy-native-stdin-reader", daemon=True)
    thread.start()
    return queue


async def _default_ws_connect(url: str, *, origin: str, max_size: int) -> Any:
    return await websockets.connect(
        url,
        origin=origin,
        max_size=max_size,
        ping_interval=20.0,
        ping_timeout=35.0,
        open_timeout=10.0,
        proxy=None,
    )


async def run_persistent_bridge(
    config: HubConfig,
    hello_msg: dict[str, Any],
    *,
    read_frame: Callable[[], Awaitable[dict[str, Any] | None]] | None = None,
    write_frame: Callable[[dict[str, Any]], Awaitable[None] | None] | None = None,
    ws_connect: Callable[..., Awaitable[Any]] | None = None,
    argv: Sequence[str] | None = None,
    stdin_stream: BinaryIO | None = None,
    stdout_stream: BinaryIO | None = None,
    keepalive_interval_s: float = 20.0,
    hub_liveness_timeout_s: float = 55.0,
    max_chunk_bytes: int = MAX_CHUNK_PAYLOAD_BYTES,
    max_total_bytes: int = MAX_REASSEMBLED_BYTES,
) -> int:
    """Run a bidirectional persistent Native Messaging <-> local Hub WebSocket bridge.

    Authenticates to the local Hub using the 0600 on-disk `hub_token` inside this
    trusted native host process (mutual HMAC-SHA256) so Chrome never needs `hub_token`
    in extension storage. Automatically chunks Hub->Chrome frames > 700,000 bytes and
    reassembles Chrome->Hub chunked frames up to 16 MiB.

    Exits cleanly when Chrome closes stdin (EOF) or the Hub WebSocket closes.
    Returns 0 on clean EOF/close, non-zero on handshake/connection failure.
    """
    loop = asyncio.get_running_loop()

    if read_frame is None:
        in_stream = stdin_stream if stdin_stream is not None else sys.stdin.buffer
        stdin_queue = _start_stdin_reader_queue(loop, in_stream)

        async def _read_from_queue() -> dict[str, Any] | None:
            return await stdin_queue.get()

        read_frame = _read_from_queue

    if write_frame is None:
        out_stream = stdout_stream if stdout_stream is not None else sys.stdout.buffer

        async def _write_to_stdout(payload: dict[str, Any]) -> None:
            await asyncio.to_thread(write_native_message_to, out_stream, payload)

        write_frame = _write_to_stdout

    # Align bridge reassembly limit strictly to the Hub WebSocket frame cap (default 10 MiB)
    # so oversized chunked payloads are rejected cleanly instead of tripping Hub 1009 closes.
    effective_max_total = min(int(max_total_bytes), int(config.max_frame_bytes))
    framer = ChunkFramer(
        max_chunk_bytes=max_chunk_bytes,
        max_total_bytes=effective_max_total,
    )
    reassembler = ChunkReassembler(max_total_bytes=effective_max_total)
    write_lock = asyncio.Lock()
    stdout_broken = False

    async def _send_chrome_obj(payload: dict[str, Any]) -> bool:
        nonlocal stdout_broken
        if stdout_broken:
            return False
        async with write_lock:
            if stdout_broken:
                return False
            try:
                for envelope in framer.frame(payload):
                    await _maybe_await(write_frame(envelope))
                return True
            except (BrokenPipeError, OSError):
                stdout_broken = True
                return False

    async def _send_chrome_raw(raw_json: str) -> bool:
        nonlocal stdout_broken
        if stdout_broken:
            return False
        async with write_lock:
            if stdout_broken:
                return False
            try:
                for envelope in framer.frame_serialized(raw_json):
                    await _maybe_await(write_frame(envelope))
                return True
            except (BrokenPipeError, OSError):
                stdout_broken = True
                return False

    ext_id, ext_err = _extract_extension_id(hello_msg, argv, config)
    if ext_id is None:
        await _send_chrome_obj(
            {
                "type": "bridge_disconnected",
                "code": 4403,
                "reason": ext_err or "Invalid extension_id",
            }
        )
        return 1

    client_id = str(hello_msg.get("client_id") or "").strip()
    if not client_id:
        client_id = f"bg:native-{secrets.token_hex(8)}"
    elif len(client_id) > 128:
        await _send_chrome_obj(
            {
                "type": "bridge_disconnected",
                "code": 4400,
                "reason": "Invalid client_id length",
            }
        )
        return 1

    extension_version = str(hello_msg.get("extension_version") or "0.1.0").strip()[:64] or "0.1.0"

    try:
        token = config.load_token()
    except Exception as exc:
        await _send_chrome_obj(
            {
                "type": "bridge_disconnected",
                "code": 4401,
                "reason": f"Unable to load local Hub token: {exc}",
            }
        )
        return 1

    ws_host = f"[{config.host}]" if ":" in config.host else config.host
    ws_url = f"ws://{ws_host}:{config.port}/ws/extension"
    origin = f"chrome-extension://{ext_id}"
    max_ws_size = int(config.max_frame_bytes)
    connector = ws_connect or _default_ws_connect

    try:
        ws = await connector(ws_url, origin=origin, max_size=max_ws_size)
    except Exception as exc:
        await _send_chrome_obj(
            {
                "type": "bridge_disconnected",
                "code": 1006,
                "hub_online": False,
                "reason": f"Failed to connect to local Hub: {exc}",
            }
        )
        return 1

    close_code = 1000
    close_reason = "Bridge closed"
    chrome_eof = False
    ws_closed_by_hub = False

    try:
        # 1. Receive Hub auth_challenge
        raw_challenge = await asyncio.wait_for(ws.recv(), timeout=10.0)
        if isinstance(raw_challenge, bytes):
            raw_challenge = raw_challenge.decode("utf-8")
        challenge_msg = json.loads(raw_challenge)
        if not isinstance(challenge_msg, dict) or challenge_msg.get("type") != "auth_challenge":
            await ws.close(4402, "Expected auth_challenge")
            await _send_chrome_obj(
                {
                    "type": "bridge_disconnected",
                    "code": 4402,
                    "reason": "Hub did not send a valid auth_challenge",
                }
            )
            return 1

        nonce = str(challenge_msg.get("nonce") or "").strip().lower()
        if not validate_nonce_format(nonce):
            await ws.close(4402, "Invalid challenge nonce")
            await _send_chrome_obj(
                {
                    "type": "bridge_disconnected",
                    "code": 4402,
                    "reason": "Hub sent malformed authentication nonce",
                }
            )
            return 1

        client_nonce = secrets.token_hex(24)
        proof = compute_hmac_proof(token, nonce, client_id)

        control_proof = str(hello_msg.get("control_proof") or "").strip()
        control_claim = str(hello_msg.get("control_claim") or "").strip()

        # Optional interactive control-key challenge so the extension keeps its
        # in-memory control key in chrome.storage.session without ever touching hub_token.
        if hello_msg.get("request_control_challenge"):
            sent_ctrl = await _send_chrome_obj(
                {
                    "type": "bridge_control_challenge",
                    "nonce": nonce,
                    "client_nonce": client_nonce,
                    "client_id": client_id,
                }
            )
            if not sent_ctrl:
                return 0
            while True:
                ctrl_raw = await asyncio.wait_for(read_frame(), timeout=10.0)
                if ctrl_raw is None:
                    chrome_eof = True
                    return 0
                try:
                    ctrl_msg = reassembler.feed(ctrl_raw)
                except ChunkProtocolError as exc:
                    try:
                        await ws.close(4400, "Invalid chunk frame during handshake")
                    except Exception:
                        pass
                    await _send_chrome_obj(
                        {
                            "type": "bridge_disconnected",
                            "code": 4400,
                            "reason": f"Invalid chunk frame during handshake: {exc}",
                        }
                    )
                    return 1
                if ctrl_msg is None:
                    continue
                if ctrl_msg.get("type") == "bridge_control_response":
                    control_proof = str(ctrl_msg.get("control_proof") or "").strip()
                    control_claim = str(ctrl_msg.get("control_claim") or "").strip()
                    break
                if ctrl_msg.get("type") == "bridge_close":
                    chrome_eof = True
                    return 0

        auth_resp: dict[str, Any] = {
            "type": "auth_response",
            "nonce": nonce,
            "client_nonce": client_nonce,
            "client_id": client_id,
            "proof": proof,
            "extension_version": extension_version,
        }
        if control_proof:
            auth_resp["control_proof"] = control_proof
        if control_claim:
            auth_resp["control_claim"] = control_claim
        await ws.send(_json_dumps_compact(auth_resp))

        # 2. Receive auth_ok and verify Hub's mutual HMAC server_proof inside native host
        raw_auth_ok = await asyncio.wait_for(ws.recv(), timeout=10.0)
        if isinstance(raw_auth_ok, bytes):
            raw_auth_ok = raw_auth_ok.decode("utf-8")
        auth_ok_msg = json.loads(raw_auth_ok)
        if not isinstance(auth_ok_msg, dict) or auth_ok_msg.get("type") != "auth_ok":
            await ws.close(4402, "Expected auth_ok")
            await _send_chrome_obj(
                {
                    "type": "bridge_disconnected",
                    "code": 4402,
                    "reason": "Hub failed to return auth_ok",
                }
            )
            return 1

        server_proof = str(auth_ok_msg.get("server_proof") or "").strip().lower()
        expected_server_proof = compute_server_hmac_proof(token, nonce, client_nonce, client_id)
        if not server_proof or not hmac.compare_digest(server_proof, expected_server_proof):
            await ws.close(4402, "Invalid Hub server proof")
            await _send_chrome_obj(
                {
                    "type": "bridge_disconnected",
                    "code": 4402,
                    "reason": "Hub server proof mismatch — possible local impersonation",
                }
            )
            return 1

        # 3. Notify Chrome that native bridge is authenticated & forward auth_ok
        ready_sent = await _send_chrome_obj(
            {
                "type": "bridge_ready",
                "bridge_version": CHUNK_PROTOCOL_VERSION,
                "session_id": auth_ok_msg.get("session_id", ""),
                "client_id": client_id,
                "control_status": auth_ok_msg.get("control_status", "none"),
                "max_frame_bytes": auth_ok_msg.get("max_frame_bytes", config.max_frame_bytes),
                "tool_timeout_seconds": auth_ok_msg.get(
                    "tool_timeout_seconds", config.tool_timeout_seconds
                ),
                "max_chunk_bytes": max_chunk_bytes,
                "max_total_bytes": effective_max_total,
            }
        )
        if not ready_sent:
            return 0
        if not await _send_chrome_raw(raw_auth_ok):
            return 0

        # 4. Run bidirectional forwarding + periodic keepalive until EOF or Hub close
        last_hub_rx = time.monotonic()

        async def _chrome_to_hub() -> None:
            nonlocal chrome_eof, close_code, close_reason, ws_closed_by_hub
            try:
                while True:
                    incoming = await read_frame()
                    if incoming is None:
                        chrome_eof = True
                        return
                    try:
                        raw_json, msg = reassembler.feed_raw(incoming)
                    except ChunkProtocolError as exc:
                        await _send_chrome_obj(
                            {
                                "type": "bridge_error",
                                "code": "chunk_error",
                                "error": str(exc),
                            }
                        )
                        continue
                    if raw_json is not None:
                        try:
                            chunk_obj = json.loads(raw_json)
                        except json.JSONDecodeError:
                            continue
                        if isinstance(chunk_obj, dict):
                            chunk_type = chunk_obj.get("type")
                            if isinstance(chunk_type, str) and chunk_type.startswith("bridge_"):
                                continue
                        await ws.send(raw_json)
                        continue
                    if msg is None:
                        continue
                    msg_type = msg.get("type")
                    if msg_type == "bridge_ping":
                        await _send_chrome_obj(
                            {
                                "type": "bridge_pong",
                                "ts": msg.get("ts"),
                            }
                        )
                        continue
                    if msg_type == "bridge_close":
                        chrome_eof = True
                        return
                    if isinstance(msg_type, str) and msg_type.startswith("bridge_"):
                        # C1: Drop post-handshake bridge_* control frames (including bridge_control_response)
                        continue
                    await ws.send(_json_dumps_compact(msg))
            except ConnectionClosed as exc:
                ws_closed_by_hub = True
                if exc.rcvd is not None:
                    close_code = exc.rcvd.code
                    close_reason = exc.rcvd.reason or "Hub closed connection"
                else:
                    close_code = 1006
                    close_reason = "Hub connection closed unexpectedly"

        async def _hub_to_chrome() -> None:
            nonlocal close_code, close_reason, ws_closed_by_hub, last_hub_rx
            try:
                while True:
                    raw = await ws.recv()
                    last_hub_rx = time.monotonic()
                    if isinstance(raw, bytes):
                        try:
                            raw = raw.decode("utf-8")
                        except UnicodeDecodeError:
                            continue
                    if not isinstance(raw, str):
                        continue
                    # C1: Strictly inspect incoming Hub WS frame and drop any bridge_* control message
                    try:
                        parsed_hub = json.loads(raw)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(parsed_hub, dict):
                        continue
                    hub_msg_type = parsed_hub.get("type")
                    if isinstance(hub_msg_type, str) and hub_msg_type.startswith("bridge_"):
                        continue
                    try:
                        ok = await _send_chrome_raw(raw)
                    except ChunkProtocolError as exc:
                        await _send_chrome_obj(
                            {
                                "type": "bridge_error",
                                "code": "chunk_error",
                                "error": str(exc),
                            }
                        )
                        continue
                    if not ok:
                        return
            except ConnectionClosed as exc:
                ws_closed_by_hub = True
                if exc.rcvd is not None:
                    close_code = exc.rcvd.code
                    close_reason = exc.rcvd.reason or "Hub closed connection"
                else:
                    close_code = 1006
                    close_reason = "Hub connection closed unexpectedly"
            except (StopAsyncIteration, EOFError):
                ws_closed_by_hub = True
                close_code = 1000
                close_reason = "Hub closed connection"

        async def _keepalive_loop() -> None:
            nonlocal ws_closed_by_hub, close_code, close_reason
            while True:
                await asyncio.sleep(keepalive_interval_s)
                if hub_liveness_timeout_s > 0 and (time.monotonic() - last_hub_rx) > hub_liveness_timeout_s:
                    ws_closed_by_hub = True
                    close_code = 1006
                    close_reason = "Hub keepalive liveness timeout (no pong/frame received)"
                    try:
                        await ws.close(code=1001, reason="Hub keepalive timeout")
                    except Exception:
                        pass
                    return
                try:
                    await ws.send('{"type":"ping"}')
                except ConnectionClosed as exc:
                    ws_closed_by_hub = True
                    if exc.rcvd is not None:
                        close_code = exc.rcvd.code
                        close_reason = exc.rcvd.reason or "Hub closed connection"
                    else:
                        close_code = 1006
                        close_reason = "Hub connection closed unexpectedly"
                    return
                except Exception as exc:
                    ws_closed_by_hub = True
                    close_code = 1006
                    close_reason = f"Hub keepalive failed: {exc}"
                    return

        tasks: list[asyncio.Task[Any]] = [
            asyncio.create_task(_chrome_to_hub(), name="native-chrome-to-hub"),
            asyncio.create_task(_hub_to_chrome(), name="native-hub-to-chrome"),
        ]
        if keepalive_interval_s > 0:
            tasks.append(asyncio.create_task(_keepalive_loop(), name="native-keepalive"))

        try:
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            for task in done:
                exc = task.exception()
                if exc is not None and not isinstance(exc, (ConnectionClosed, asyncio.CancelledError)):
                    close_code = 1011
                    close_reason = str(exc) or "Native bridge transport error"
                    ws_closed_by_hub = True
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()

        if ws_closed_by_hub and not chrome_eof and not stdout_broken:
            await _send_chrome_obj(
                {
                    "type": "bridge_disconnected",
                    "code": close_code,
                    "reason": close_reason,
                }
            )
        return 0

    except ConnectionClosed as exc:
        code = exc.rcvd.code if exc.rcvd is not None else 1006
        reason = (exc.rcvd.reason if exc.rcvd is not None else "") or "Hub closed connection"
        if not chrome_eof and not stdout_broken:
            await _send_chrome_obj(
                {
                    "type": "bridge_disconnected",
                    "code": code,
                    "reason": reason,
                }
            )
        return 1
    except (asyncio.TimeoutError, WebSocketException, OSError, json.JSONDecodeError) as exc:
        if not chrome_eof and not stdout_broken:
            await _send_chrome_obj(
                {
                    "type": "bridge_disconnected",
                    "code": 1006,
                    "reason": f"Bridge handshake/transport error: {exc}",
                }
            )
        return 1
    finally:
        try:
            await ws.close(1000, "Chrome native bridge closed")
        except Exception:
            pass
