"""Tests for v2-Wave 4 Part B: Symmetric Chunked Persistent Native Messaging Transport."""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import uvicorn

from hub.config import HubConfig
from hub.native_bridge import (
    CHUNK_ENVELOPE_KEY,
    CHUNK_PROTOCOL_VERSION,
    MAX_CHUNK_PAYLOAD_BYTES,
    MAX_REASSEMBLED_BYTES,
    MAX_WIRE_MESSAGE_BYTES,
    ChunkFramer,
    ChunkProtocolError,
    ChunkReassembler,
    is_chunk_envelope,
    read_native_message_from,
    run_persistent_bridge,
    write_native_message_to,
)
from hub.security import compute_control_proof
from hub.server import create_app
from tests._helpers import free_port, wait_until

ROOT = Path(__file__).resolve().parent.parent
EXT_ID = "abcdefghijklmnopabcdefghijklmnop"


def _wire_size(obj: dict[str, Any]) -> int:
    return len(json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


# ---------------------------------------------------------------------------
# 1. Symmetric Chunked Framing & Reassembly Unit Tests
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_small_messages_pass_unchunked_and_exact_700k_boundary() -> None:
    framer = ChunkFramer()
    reassembler = ChunkReassembler()

    # Tiny message: zero chunking overhead
    tiny = {"type": "ping", "ts": 12345}
    frames = framer.frame(tiny)
    assert len(frames) == 1
    assert frames[0] == tiny
    assert not is_chunk_envelope(frames[0])
    assert reassembler.feed(frames[0]) == tiny

    # Exact 700,000-byte JSON message stays unchunked
    prefix = '{"type":"blob","data":"'
    suffix = '"}'
    exact_fill = MAX_CHUNK_PAYLOAD_BYTES - len(prefix) - len(suffix)
    exact_msg = {"type": "blob", "data": "a" * exact_fill}
    assert _wire_size(exact_msg) == MAX_CHUNK_PAYLOAD_BYTES
    exact_frames = framer.frame(exact_msg)
    assert len(exact_frames) == 1
    assert not is_chunk_envelope(exact_frames[0])
    assert reassembler.feed(exact_frames[0]) == exact_msg

    # 700,001-byte JSON message splits into 2 valid chunk envelopes
    over_msg = {"type": "blob", "data": "a" * (exact_fill + 1)}
    assert _wire_size(over_msg) == MAX_CHUNK_PAYLOAD_BYTES + 1
    over_frames = framer.frame(over_msg)
    assert len(over_frames) == 2
    for idx, env in enumerate(over_frames):
        assert env[CHUNK_ENVELOPE_KEY] == CHUNK_PROTOCOL_VERSION
        assert len(env["chunk_id"]) == 12
        assert env["seq"] == idx
        assert env["total"] == 2
        assert len(env["data"].encode("utf-8")) <= MAX_CHUNK_PAYLOAD_BYTES
        assert _wire_size(env) < MAX_WIRE_MESSAGE_BYTES
    assert reassembler.feed(over_frames[0]) is None
    assert reassembler.feed(over_frames[1]) == over_msg


@pytest.mark.unit
def test_6mb_screenshot_chunks_under_768kib_and_reassembles_identically() -> None:
    framer = ChunkFramer()
    # ~6.2 MB realistic base64 screenshot tool_result payload
    b64_payload = ("ABCD1234efgh5678+/==" * 310_000)[: 6_200_000]
    original = {
        "type": "tool_result",
        "request_id": "req_6mb_shot",
        "ok": True,
        "result": {
            "mime_type": "image/jpeg",
            "width": 2560,
            "height": 1600,
            "image_base64": b64_payload,
        },
    }

    chunks = framer.frame(original)
    assert len(chunks) == 9
    chunk_ids = {c["chunk_id"] for c in chunks}
    assert len(chunk_ids) == 1
    for seq, env in enumerate(chunks):
        assert env[CHUNK_ENVELOPE_KEY] == 1
        assert env["seq"] == seq
        assert env["total"] == len(chunks)
        assert len(env["data"].encode("utf-8")) <= MAX_CHUNK_PAYLOAD_BYTES
        assert _wire_size(env) < MAX_WIRE_MESSAGE_BYTES

    # Normal in-order reassembly
    reassembler = ChunkReassembler()
    assembled = None
    for env in chunks:
        assembled = reassembler.feed(env)
    assert assembled == original
    assert reassembler.inflight_count == 0

    # Out-of-order reassembly with fresh reassembler
    reassembler_ooo = ChunkReassembler()
    reordered = [chunks[4], chunks[0], chunks[8], chunks[2], chunks[6], chunks[1], chunks[7], chunks[3], chunks[5]]
    out = None
    for env in reordered:
        out = reassembler_ooo.feed(env)
    assert out == original
    assert reassembler_ooo.inflight_count == 0


@pytest.mark.unit
def test_adversarial_json_escaping_and_multibyte_utf8_boundaries() -> None:
    framer = ChunkFramer()
    reassembler = ChunkReassembler()

    # Heavy quotes & backslashes expand 2x when JSON-escaped inside chunk.data
    quoted = {"type": "dom_dump", "text": ('"\\' * 600_000)}
    q_chunks = framer.frame(quoted)
    assert len(q_chunks) >= 3
    for env in q_chunks:
        assert len(env["data"].encode("utf-8")) <= MAX_CHUNK_PAYLOAD_BYTES
        assert _wire_size(env) <= MAX_WIRE_MESSAGE_BYTES
    res_q = None
    for env in q_chunks:
        res_q = reassembler.feed(env)
    assert res_q == quoted

    # Multi-byte UTF-8 emojis (4 bytes each) & CJK (3 bytes each) crossing chunk boundaries
    utf8_msg = {"type": "chat_history", "text": ("🚀🔥日本語テスト" * 90_000)}
    u_chunks = framer.frame(utf8_msg)
    assert len(u_chunks) >= 3
    for env in u_chunks:
        assert len(env["data"].encode("utf-8")) <= MAX_CHUNK_PAYLOAD_BYTES
        assert _wire_size(env) <= MAX_WIRE_MESSAGE_BYTES
    res_u = None
    for env in u_chunks:
        res_u = reassembler.feed(env)
    assert res_u == utf8_msg


@pytest.mark.unit
def test_anti_dos_oversize_bounds_duplicates_ttl_and_inflight_cap() -> None:
    # 1. Framer rejects > 16 MiB
    framer = ChunkFramer()
    oversized = {"type": "tool_result", "blob": "x" * (MAX_REASSEMBLED_BYTES + 10)}
    with pytest.raises(ChunkProtocolError, match="exceeds max_total_bytes"):
        framer.frame(oversized)

    # 2. Reassembler rejects > 16 MiB cumulative payload and tombstones chunk_id
    now = [100.0]
    r = ChunkReassembler(max_inflight=16, max_total_bytes=MAX_REASSEMBLED_BYTES, ttl_s=30.0, clock=lambda: now[0])
    big_cid = "aabbccddeeff"
    big_chunk = "z" * 700_000
    # 24 * 700,000 = 16,800,000 > 16,777,216 (16 MiB)
    for seq in range(23):
        assert r.feed({CHUNK_ENVELOPE_KEY: 1, "chunk_id": big_cid, "seq": seq, "total": 25, "data": big_chunk}) is None
    with pytest.raises(ChunkProtocolError, match="exceeds max_total_bytes"):
        r.feed({CHUNK_ENVELOPE_KEY: 1, "chunk_id": big_cid, "seq": 23, "total": 25, "data": big_chunk})
    assert r.inflight_count == 0
    # Late chunk for aborted oversized chunk_id is rejected as stale
    with pytest.raises(ChunkProtocolError, match="Stale or duplicate chunk_id"):
        r.feed({CHUNK_ENVELOPE_KEY: 1, "chunk_id": big_cid, "seq": 24, "total": 25, "data": "tail"})

    # 3. Invalid seq, total, version, chunk_id, bool-as-int, non-string data
    bad_frames: list[dict[str, Any]] = [
        {CHUNK_ENVELOPE_KEY: 2, "chunk_id": "0123456789ab", "seq": 0, "total": 2, "data": "a"},
        {CHUNK_ENVELOPE_KEY: True, "chunk_id": "0123456789ab", "seq": 0, "total": 2, "data": "a"},
        {CHUNK_ENVELOPE_KEY: 1, "chunk_id": "bad", "seq": 0, "total": 2, "data": "a"},
        {CHUNK_ENVELOPE_KEY: 1, "chunk_id": "0123456789ab", "seq": -1, "total": 2, "data": "a"},
        {CHUNK_ENVELOPE_KEY: 1, "chunk_id": "0123456789ab", "seq": 2, "total": 2, "data": "a"},
        {CHUNK_ENVELOPE_KEY: 1, "chunk_id": "0123456789ab", "seq": 0, "total": 0, "data": "a"},
        {CHUNK_ENVELOPE_KEY: 1, "chunk_id": "0123456789ab", "seq": 0, "total": 999999, "data": "a"},
        {CHUNK_ENVELOPE_KEY: 1, "chunk_id": "0123456789ab", "seq": False, "total": 2, "data": "a"},
        {CHUNK_ENVELOPE_KEY: 1, "chunk_id": "0123456789ab", "seq": 0, "total": True, "data": "a"},
        {CHUNK_ENVELOPE_KEY: 1, "chunk_id": "0123456789ab", "seq": 0, "total": 2, "data": 12345},
    ]
    for bad in bad_frames:
        with pytest.raises(ChunkProtocolError):
            r.feed(bad)

    # 4. Duplicate seq & mismatched total & stale completed chunk_id
    cid_dup = "111122223333"
    assert r.feed({CHUNK_ENVELOPE_KEY: 1, "chunk_id": cid_dup, "seq": 0, "total": 2, "data": '{"a":'}) is None
    with pytest.raises(ChunkProtocolError, match="Duplicate chunk seq"):
        r.feed({CHUNK_ENVELOPE_KEY: 1, "chunk_id": cid_dup, "seq": 0, "total": 2, "data": '{"a":'})
    assert r.feed({CHUNK_ENVELOPE_KEY: 1, "chunk_id": cid_dup, "seq": 1, "total": 2, "data": "1}"}) == {"a": 1}
    # Replaying completed chunk_id must fail
    with pytest.raises(ChunkProtocolError, match="Stale or duplicate chunk_id"):
        r.feed({CHUNK_ENVELOPE_KEY: 1, "chunk_id": cid_dup, "seq": 0, "total": 1, "data": '{"a":1}'})

    cid_mismatch = "444455556666"
    assert r.feed({CHUNK_ENVELOPE_KEY: 1, "chunk_id": cid_mismatch, "seq": 0, "total": 3, "data": '{"x":'}) is None
    with pytest.raises(ChunkProtocolError, match="Mismatched total"):
        r.feed({CHUNK_ENVELOPE_KEY: 1, "chunk_id": cid_mismatch, "seq": 1, "total": 4, "data": "1}"})
    assert r.inflight_count == 0

    # 5. TTL expiry (30s) & max_inflight=16 cap
    for i in range(16):
        cid = f"{i:012x}"
        assert r.feed({CHUNK_ENVELOPE_KEY: 1, "chunk_id": cid, "seq": 0, "total": 2, "data": '{"k":'}) is None
    assert r.inflight_count == 16
    with pytest.raises(ChunkProtocolError, match="Too many inflight"):
        r.feed({CHUNK_ENVELOPE_KEY: 1, "chunk_id": "fedcba987654", "seq": 0, "total": 2, "data": '{"k":'})

    # Still alive at t + 29.5s
    now[0] += 29.5
    assert r.inflight_count == 16
    # Expired past 30.0s
    now[0] += 1.0
    assert r.inflight_count == 0
    # Late chunk for expired transfer is rejected as stale
    with pytest.raises(ChunkProtocolError, match="Stale or duplicate chunk_id"):
        r.feed({CHUNK_ENVELOPE_KEY: 1, "chunk_id": f"{0:012x}", "seq": 1, "total": 2, "data": "1}"})
    # Fresh chunk_id now succeeds because slots were freed
    assert r.feed({CHUNK_ENVELOPE_KEY: 1, "chunk_id": "fedcba987654", "seq": 0, "total": 1, "data": '{"ok":true}'}) == {
        "ok": True
    }


# ---------------------------------------------------------------------------
# 2. Persistent Native Bridge Integration Tests (Real Hub WebSocket)
# ---------------------------------------------------------------------------


@pytest.mark.integration
async def test_persistent_bridge_bidirectional_small_and_3mb_chunked_and_clean_eof(tmp_path: Path) -> None:
    cfg = HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        allowed_extension_ids=(EXT_ID,),
        allow_unpacked_extension_origin=False,
        agy_binary="nonexistent-agy",
    )
    app, state = create_app(cfg)
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host=cfg.host,
            port=cfg.port,
            log_level="warning",
            ws_max_size=cfg.max_frame_bytes,
        )
    )
    server_task = asyncio.create_task(server.serve())
    await wait_until(lambda: server.started, timeout=5.0, desc="hub started")

    chrome_to_host: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
    host_to_chrome: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    chrome_framer = ChunkFramer()
    chrome_reassembler = ChunkReassembler()

    async def _recv_chrome(timeout: float = 5.0) -> dict[str, Any]:
        while True:
            raw = await asyncio.wait_for(host_to_chrome.get(), timeout=timeout)
            assert _wire_size(raw) < MAX_WIRE_MESSAGE_BYTES
            assembled = chrome_reassembler.feed(raw)
            if assembled is not None:
                return assembled

    async def _recv_until(pred: Any, timeout: float = 5.0) -> dict[str, Any]:
        deadline = asyncio.get_running_loop().time() + timeout
        while True:
            rem = deadline - asyncio.get_running_loop().time()
            assert rem > 0, "Timed out waiting for matching frame"
            msg = await _recv_chrome(timeout=rem)
            if pred(msg):
                return msg

    claim_key = secrets.token_hex(32)
    bridge_task = asyncio.create_task(
        run_persistent_bridge(
            cfg,
            {
                "action": "open_bridge",
                "extension_id": EXT_ID,
                "client_id": "bg:native-bridge-test",
                "control_claim": claim_key,
            },
            read_frame=chrome_to_host.get,
            write_frame=host_to_chrome.put,
            keepalive_interval_s=0.15,
        )
    )

    try:
        # 1. Mutual HMAC happens inside native host -> bridge_ready never leaks hub_token
        ready = await _recv_until(lambda m: m.get("type") == "bridge_ready")
        assert "token" not in ready
        assert ready["control_status"] == "claimed"

        auth_ok = await _recv_until(lambda m: m.get("type") == "auth_ok")
        assert auth_ok["control_status"] == "claimed"
        await wait_until(lambda: state.extension_ws is not None, timeout=3.0, desc="extension_ws registered")

        # 2. Local bridge_ping -> bridge_pong + real Hub pong from periodic keepalive
        await chrome_to_host.put({"type": "bridge_ping", "ts": 98765})
        bpong = await _recv_until(lambda m: m.get("type") == "bridge_pong" and m.get("ts") == 98765)
        assert bpong["type"] == "bridge_pong"

        keepalive_pong = await _recv_until(lambda m: m.get("type") == "pong")
        assert keepalive_pong["type"] == "pong"

        # 3. Small Chrome -> Hub -> Chrome roundtrip (ping -> pong)
        await chrome_to_host.put({"type": "ping"})
        hub_pong = await _recv_until(lambda m: m.get("type") == "pong")
        assert hub_pong["type"] == "pong"

        # 4. Hub -> Chrome 3 MB frame automatically chunked under 768 KiB & reassembled
        hub_3mb = {
            "type": "custom_large_hub_frame",
            "payload": "H" * (3 * 1024 * 1024),
        }
        assert state.extension_ws is not None
        await state.extension_ws.send_json(hub_3mb)
        saw_chunk_envelopes = 0
        got_large = None
        deadline = asyncio.get_running_loop().time() + 8.0
        while got_large is None:
            rem = deadline - asyncio.get_running_loop().time()
            assert rem > 0, "Timed out waiting for 3 MB Hub->Chrome frame"
            raw = await asyncio.wait_for(host_to_chrome.get(), timeout=rem)
            assert _wire_size(raw) < MAX_WIRE_MESSAGE_BYTES
            if is_chunk_envelope(raw):
                saw_chunk_envelopes += 1
            assembled = chrome_reassembler.feed(raw)
            if assembled and assembled.get("type") == "custom_large_hub_frame":
                got_large = assembled
        assert saw_chunk_envelopes >= 5, f"Expected >=5 chunks for 3 MB payload, got {saw_chunk_envelopes}"
        assert got_large == hub_3mb

        # 5. End-to-end Hub tool_invoke -> Chrome -> 3 MB chunked tool_result -> Hub
        invoke_task = asyncio.create_task(state.invoke_browser_tool("browser_get_active_tab", {}))
        invoke_msg = await _recv_until(lambda m: m.get("type") == "tool_invoke")
        if invoke_msg.get("tool") == "__internal_get_tab_url":
            await chrome_to_host.put(
                {
                    "type": "tool_result",
                    "request_id": invoke_msg["request_id"],
                    "ok": True,
                    "result": {"tab_id": 1, "url": "https://example.com/"},
                }
            )
            invoke_msg = await _recv_until(lambda m: m.get("type") == "tool_invoke")
        assert invoke_msg.get("tool") == "browser_get_active_tab"
        req_id = invoke_msg["request_id"]
        large_result = {
            "type": "tool_result",
            "request_id": req_id,
            "ok": True,
            "result": {"image_base64": "S" * (3 * 1024 * 1024), "mime_type": "image/jpeg"},
        }
        out_chunks = chrome_framer.frame(large_result)
        assert len(out_chunks) >= 5
        for env in out_chunks:
            assert _wire_size(env) < MAX_WIRE_MESSAGE_BYTES
            await chrome_to_host.put(env)

        hub_got = await asyncio.wait_for(invoke_task, timeout=8.0)
        assert hub_got["ok"] is True
        assert len(hub_got["result"]["image_base64"]) == 3 * 1024 * 1024
        assert hub_got["result"]["image_base64"] == large_result["result"]["image_base64"]

        # 6. Clean stdin EOF shuts down bridge and Hub extension slot cleanly
        await chrome_to_host.put(None)
        rc = await asyncio.wait_for(bridge_task, timeout=4.0)
        assert rc == 0
        await wait_until(lambda: state.extension_ws is None, timeout=3.0, desc="extension_ws closed on EOF")
    finally:
        if not bridge_task.done():
            await chrome_to_host.put(None)
            await asyncio.wait_for(bridge_task, timeout=4.0)
        server.should_exit = True
        await server_task


@pytest.mark.integration
async def test_persistent_bridge_control_challenge_and_forged_hub_rejection(tmp_path: Path) -> None:
    cfg = HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        allowed_extension_ids=(EXT_ID,),
        allow_unpacked_extension_origin=False,
        agy_binary="nonexistent-agy",
    )
    app, state = create_app(cfg)
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host=cfg.host,
            port=cfg.port,
            log_level="warning",
            ws_max_size=cfg.max_frame_bytes,
        )
    )
    server_task = asyncio.create_task(server.serve())
    await wait_until(lambda: server.started, timeout=5.0, desc="hub started")

    session_control_key = secrets.token_hex(32)

    async def _run_interactive_session(*, prove_existing: bool) -> dict[str, Any]:
        in_q: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
        out_q: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        task = asyncio.create_task(
            run_persistent_bridge(
                cfg,
                {
                    "action": "open_bridge",
                    "extension_id": EXT_ID,
                    "client_id": "bg:ctrl-test",
                    "request_control_challenge": True,
                },
                read_frame=in_q.get,
                write_frame=out_q.put,
                keepalive_interval_s=0,
            )
        )
        try:
            challenge = await asyncio.wait_for(out_q.get(), timeout=4.0)
            assert challenge["type"] == "bridge_control_challenge"
            assert "token" not in challenge
            resp: dict[str, Any] = {"type": "bridge_control_response"}
            if prove_existing:
                resp["control_proof"] = compute_control_proof(
                    session_control_key,
                    challenge["nonce"],
                    challenge["client_nonce"],
                    challenge["client_id"],
                )
            else:
                resp["control_claim"] = session_control_key
            await in_q.put(resp)

            ready = await asyncio.wait_for(out_q.get(), timeout=4.0)
            assert ready["type"] == "bridge_ready"
            return ready
        finally:
            await in_q.put(None)
            assert await asyncio.wait_for(task, timeout=4.0) == 0

    try:
        first_ready = await _run_interactive_session(prove_existing=False)
        assert first_ready["control_status"] == "claimed"
        await wait_until(lambda: state.extension_ws is None, timeout=3.0, desc="first bridge closed")

        second_ready = await _run_interactive_session(prove_existing=True)
        assert second_ready["control_status"] == "proven"
    finally:
        server.should_exit = True
        await server_task

    # Forged Hub server_proof MUST be rejected inside native host with code 4402
    class FakeEvilHubWS:
        def __init__(self) -> None:
            self.closed_with: tuple[int, str] | None = None
            self._step = 0

        async def recv(self) -> str:
            self._step += 1
            if self._step == 1:
                return json.dumps({"type": "auth_challenge", "nonce": "a" * 48, "hub_version": "0.1.0"})
            return json.dumps(
                {
                    "type": "auth_ok",
                    "session_id": "evil",
                    "policy_mode": "strict",
                    "allow_evaluate_js": False,
                    "server_proof": "0" * 64,
                }
            )

        async def send(self, _text: str) -> None:
            return None

        async def close(self, code: int = 1000, reason: str = "") -> None:
            if self.closed_with is None:
                self.closed_with = (code, reason)

    evil_ws = FakeEvilHubWS()
    in_q2: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
    out_q2: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    rc = await run_persistent_bridge(
        cfg,
        {"action": "open_bridge", "extension_id": EXT_ID},
        read_frame=in_q2.get,
        write_frame=out_q2.put,
        ws_connect=lambda *_a, **_kw: asyncio.sleep(0, result=evil_ws),
        keepalive_interval_s=0,
    )
    assert rc == 1
    assert evil_ws.closed_with is not None and evil_ws.closed_with[0] == 4402
    disc = await asyncio.wait_for(out_q2.get(), timeout=2.0)
    assert disc["type"] == "bridge_disconnected"
    assert disc["code"] == 4402


# ---------------------------------------------------------------------------
# 3. Subprocess Tests: One-Shot get_pairing_info + Persistent bridge_hello EOF
# ---------------------------------------------------------------------------


@pytest.mark.integration
async def test_native_host_subprocess_preserves_one_shot_and_exits_cleanly_on_bridge_eof(tmp_path: Path) -> None:
    cfg = HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        allowed_extension_ids=(EXT_ID,),
        allow_unpacked_extension_origin=False,
        agy_binary="nonexistent-agy",
    )
    token = cfg.load_token()
    env = {
        **os.environ,
        "PYTHONPATH": str(ROOT),
        "AGY_CHROME_CONFIG_DIR": str(cfg.config_dir),
        "AGY_CHROME_RUNTIME_DIR": str(cfg.runtime_dir),
        "AGY_CHROME_PORT": str(cfg.port),
    }

    # 1. Existing one-shot get_pairing_info works 100% unchanged
    req_bytes = json.dumps({"action": "get_pairing_info", "request_id": "pair-99"}).encode("utf-8")
    proc_one = subprocess.run(
        [sys.executable, "-m", "hub.native_host"],
        input=struct.pack("<I", len(req_bytes)) + req_bytes,
        env=env,
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert proc_one.returncode == 0, proc_one.stderr.decode("utf-8", errors="replace")
    resp_len = struct.unpack("<I", proc_one.stdout[:4])[0]
    pair_resp = json.loads(proc_one.stdout[4 : 4 + resp_len].decode("utf-8"))
    assert pair_resp == {
        "request_id": "pair-99",
        "ok": True,
        "hub_online": False,
        "hub_url": f"ws://127.0.0.1:{cfg.port}/ws/extension",
        "token": token,
    }

    # 2. Persistent bridge_hello mode against live Hub exits cleanly on stdin EOF (zero orphans)
    app, state = create_app(cfg)
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host=cfg.host,
            port=cfg.port,
            log_level="warning",
            ws_max_size=cfg.max_frame_bytes,
        )
    )
    server_task = asyncio.create_task(server.serve())
    await wait_until(lambda: server.started, timeout=5.0, desc="hub started")

    proc = subprocess.Popen(
        [sys.executable, "-m", "hub.native_host", f"chrome-extension://{EXT_ID}/"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    try:
        assert proc.stdin is not None and proc.stdout is not None
        write_native_message_to(proc.stdin, {"action": "bridge_hello", "client_id": "bg:subproc-1"})
        ready = await asyncio.wait_for(asyncio.to_thread(read_native_message_from, proc.stdout), timeout=5.0)
        assert ready is not None and ready["type"] == "bridge_ready"
        assert "token" not in ready

        auth_ok = await asyncio.wait_for(asyncio.to_thread(read_native_message_from, proc.stdout), timeout=5.0)
        assert auth_ok is not None and auth_ok["type"] == "auth_ok"

        write_native_message_to(proc.stdin, {"type": "bridge_ping", "ts": 555})
        got_pong = None
        for _ in range(10):
            nxt = await asyncio.wait_for(asyncio.to_thread(read_native_message_from, proc.stdout), timeout=5.0)
            assert nxt is not None
            if nxt.get("type") == "bridge_pong" and nxt.get("ts") == 555:
                got_pong = nxt
                break
        assert got_pong is not None

        # Close stdin (EOF) -> native_host subprocess must terminate promptly with rc=0
        proc.stdin.close()
        rc = await asyncio.wait_for(asyncio.to_thread(proc.wait, 5), timeout=6.0)
        assert rc == 0, proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        server.should_exit = True
        await server_task


@pytest.mark.unit
async def test_handshake_invalid_chunk_emits_bridge_disconnected_4400(tmp_path: Path) -> None:
    cfg = HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        allowed_extension_ids=(EXT_ID,),
        allow_unpacked_extension_origin=False,
        agy_binary="nonexistent-agy",
    )
    cfg.load_token()

    class _FakeChallengeWS:
        def __init__(self) -> None:
            self.closed_with: tuple[int, str] | None = None

        async def recv(self) -> str:
            return json.dumps({"type": "auth_challenge", "nonce": "a" * 48, "hub_version": "0.1.0"})

        async def send(self, _text: str) -> None:
            return None

        async def close(self, code: int = 1000, reason: str = "") -> None:
            if self.closed_with is None:
                self.closed_with = (code, reason)

    fake_ws = _FakeChallengeWS()
    in_q: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
    out_q: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    # Feed a malformed chunk envelope during the control-challenge handshake
    await in_q.put(
        {
            CHUNK_ENVELOPE_KEY: 99,  # unsupported chunk version -> ChunkProtocolError
            "chunk_id": "0123456789ab",
            "seq": 0,
            "total": 2,
            "data": "bad",
        }
    )

    rc = await run_persistent_bridge(
        cfg,
        {
            "action": "open_bridge",
            "extension_id": EXT_ID,
            "client_id": "bg:bad-chunk-handshake",
            "request_control_challenge": True,
        },
        read_frame=in_q.get,
        write_frame=out_q.put,
        ws_connect=lambda *_a, **_kw: asyncio.sleep(0, result=fake_ws),
        keepalive_interval_s=0,
    )
    assert rc == 1
    assert fake_ws.closed_with is not None and fake_ws.closed_with[0] == 4400
    challenge = await asyncio.wait_for(out_q.get(), timeout=2.0)
    assert challenge["type"] == "bridge_control_challenge"
    disc = await asyncio.wait_for(out_q.get(), timeout=2.0)
    assert disc["type"] == "bridge_disconnected"
    assert disc["code"] == 4400


@pytest.mark.unit
async def test_keepalive_hub_failure_emits_bridge_disconnected_without_fake_pong(tmp_path: Path) -> None:
    from hub.security import compute_server_hmac_proof

    cfg = HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        allowed_extension_ids=(EXT_ID,),
        allow_unpacked_extension_origin=False,
        agy_binary="nonexistent-agy",
    )
    token = cfg.load_token()
    nonce = "b" * 48

    class _DroppingKeepaliveWS:
        def __init__(self) -> None:
            self._recv_step = 0
            self._client_nonce = ""
            self._client_id = ""
            self._auth_ready = asyncio.Event()

        async def recv(self) -> str:
            self._recv_step += 1
            if self._recv_step == 1:
                return json.dumps({"type": "auth_challenge", "nonce": nonce, "hub_version": "0.1.0"})
            if self._recv_step == 2:
                await self._auth_ready.wait()
                sp = compute_server_hmac_proof(token, nonce, self._client_nonce, self._client_id)
                return json.dumps(
                    {
                        "type": "auth_ok",
                        "session_id": "sess-ka",
                        "policy_mode": "strict",
                        "allow_evaluate_js": False,
                        "server_proof": sp,
                    }
                )
            # Stall forever waiting for Hub messages so keepalive send failure triggers shutdown
            await asyncio.Future()
            return ""

        async def send(self, text: str) -> None:
            msg = json.loads(text)
            if msg.get("type") == "auth_response":
                self._client_nonce = msg["client_nonce"]
                self._client_id = msg["client_id"]
                self._auth_ready.set()
                return
            if msg.get("type") == "ping":
                raise OSError("broken hub socket during keepalive")

        async def close(self, code: int = 1000, reason: str = "") -> None:
            return None

    in_q: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
    out_q: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    rc = await run_persistent_bridge(
        cfg,
        {"action": "open_bridge", "extension_id": EXT_ID, "client_id": "bg:ka-drop"},
        read_frame=in_q.get,
        write_frame=out_q.put,
        ws_connect=lambda *_a, **_kw: asyncio.sleep(0, result=_DroppingKeepaliveWS()),
        keepalive_interval_s=0.05,
    )
    assert rc == 0
    emitted: list[dict[str, Any]] = []
    while not out_q.empty():
        emitted.append(out_q.get_nowait())
    assert not any(m.get("type") == "bridge_pong" for m in emitted), f"must not emit fake bridge_pong: {emitted}"
    disc = [m for m in emitted if m.get("type") == "bridge_disconnected"]
    assert len(disc) == 1 and disc[0]["code"] == 1006


@pytest.mark.unit
async def test_ws_disconnect_telemetry_records_real_code_and_reason(tmp_path: Path) -> None:
    from fastapi import WebSocketDisconnect
    from hub.security import compute_hmac_proof
    from hub.server import HubState
    from hub.ws_handler import handle_extension_websocket

    cfg = HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        allowed_extension_ids=(EXT_ID,),
        allow_unpacked_extension_origin=False,
        agy_binary="nonexistent-agy",
    )
    token = cfg.load_token()
    state = HubState(cfg)
    recorded_transport: list[dict[str, Any]] = []
    orig_record = state.telemetry.record_transport_event

    def _capture_transport(*, event_kind: str, detail: str = "", ok: bool = True, **kw: Any) -> None:
        recorded_transport.append({"event_kind": event_kind, "detail": detail, "ok": ok})
        orig_record(event_kind=event_kind, detail=detail, ok=ok, **kw)

    state.telemetry.record_transport_event = _capture_transport  # type: ignore[method-assign]

    class _FakeWS:
        def __init__(self, disconnect_code: int, disconnect_reason: str) -> None:
            self.headers = {"origin": f"chrome-extension://{EXT_ID}"}
            self._disconnect_code = disconnect_code
            self._disconnect_reason = disconnect_reason
            self._nonce = ""

        async def accept(self) -> None:
            return None

        async def send_json(self, data: dict[str, Any]) -> None:
            if data.get("type") == "auth_challenge":
                self._nonce = data["nonce"]

        async def receive_text(self) -> str:
            cid = "bg:telemetry-test"
            return json.dumps(
                {
                    "type": "auth_response",
                    "nonce": self._nonce,
                    "client_nonce": secrets.token_hex(24),
                    "client_id": cid,
                    "proof": compute_hmac_proof(token, self._nonce, cid),
                    "control_claim": secrets.token_hex(32),
                }
            )

        async def receive(self) -> dict[str, Any]:
            return {
                "type": "websocket.disconnect",
                "code": self._disconnect_code,
                "reason": self._disconnect_reason,
            }

        async def close(self, code: int = 1000, reason: str = "") -> None:
            return None

    # Abnormal close 1006 -> ok=False and records real code/reason
    await handle_extension_websocket(state, _FakeWS(1006, "network drop"))  # type: ignore[arg-type]
    disc_events = [e for e in recorded_transport if e["event_kind"] == "ws_disconnect"]
    assert disc_events and disc_events[-1]["ok"] is False
    assert "1006" in disc_events[-1]["detail"] and "network drop" in disc_events[-1]["detail"]

    # Clean close 1000 -> ok=True
    await handle_extension_websocket(state, _FakeWS(1000, "normal"))  # type: ignore[arg-type]
    disc_events = [e for e in recorded_transport if e["event_kind"] == "ws_disconnect"]
    assert disc_events[-1]["ok"] is True
    assert "1000" in disc_events[-1]["detail"]
    await state.shutdown()
