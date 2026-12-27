#!/usr/bin/env python3
"""Chrome Native Messaging Host (32-bit length-prefixed JSON over stdin/stdout).

Provides an OS-pipe alternative to WebSockets when installed via
scripts/install_native_host.py. Chrome strictly enforces `allowed_origins` in
the NativeMessagingHosts manifest so only your pinned extension ID can spawn
this process.
"""

from __future__ import annotations

import asyncio
import json
import socket
import struct
import sys
from typing import Any

from hub.config import HubConfig, resolve_connect_socket_path
from hub.native_bridge import (
    read_native_message_from,
    run_persistent_bridge,
    write_native_message_to,
)

MAX_NATIVE_MESSAGE_BYTES = 1024 * 1024  # Chrome native messaging 1 MiB host->ext limit


def is_hub_tcp_listening(host: str, port: int, timeout: float = 0.35) -> bool:
    """Check locally whether the Hub loopback port is accepting connections."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def read_native_message() -> dict[str, Any] | None:
    """Read a single 32-bit little-endian length-prefixed JSON message from stdin."""
    return read_native_message_from(sys.stdin.buffer, max_bytes=10 * 1024 * 1024)


def write_native_message(payload: dict[str, Any]) -> None:
    """Write a 32-bit little-endian length-prefixed JSON message to stdout."""
    write_native_message_to(sys.stdout.buffer, payload, max_bytes=MAX_NATIVE_MESSAGE_BYTES)


async def _forward_to_hub(config: HubConfig, message: dict[str, Any]) -> dict[str, Any]:
    """Forward a native request to the local Hub Unix socket with token auth."""
    token = config.load_token()
    sock_path = resolve_connect_socket_path(config.socket_path)
    if not sock_path.exists():
        return {
            "ok": False,
            "error": (
                f"Local Hub socket not found at {sock_path}. "
                "Start the hub with ./start_hub.sh first."
            ),
        }

    writer: asyncio.StreamWriter | None = None
    try:
        reader, writer = await asyncio.open_unix_connection(
            str(sock_path), limit=config.max_frame_bytes + 512 * 1024
        )
        req = dict(message)
        req["token"] = token
        writer.write((json.dumps(req) + "\n").encode("utf-8"))
        await writer.drain()
        line = await asyncio.wait_for(
            reader.readline(),
            timeout=config.tool_timeout_seconds + config.approval_timeout_seconds + 15.0,
        )
        if not line:
            return {"ok": False, "error": "Hub closed connection"}
        parsed = json.loads(line.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else {"ok": False, "error": "Invalid Hub response"}
    except asyncio.TimeoutError:
        return {"ok": False, "error": "Timed out waiting for local Hub response"}
    except Exception as exc:
        return {"ok": False, "error": f"Failed to reach local Hub: {exc}"}
    finally:
        if writer is not None:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


def main() -> None:
    config = HubConfig()
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        while True:
            msg = read_native_message()
            if msg is None:
                break
            req_id = msg.get("request_id")
            if msg.get("action") in ("open_bridge", "bridge_hello"):
                loop.run_until_complete(
                    run_persistent_bridge(
                        config,
                        msg,
                        argv=sys.argv,
                        stdin_stream=sys.stdin.buffer,
                        stdout_stream=sys.stdout.buffer,
                    )
                )
                break
            if msg.get("action") in ("get_pairing_info", "check_hub"):
                # Because Chrome already authenticated our extension ID via
                # NativeMessagingHosts allowed_origins, we can safely check Hub
                # readiness in Python (avoiding noisy ERR_CONNECTION_REFUSED in
                # Chrome's Extensions error panel). Only return raw `token` for
                # explicit legacy `get_pairing_info`; `check_hub` is a readiness
                # probe and does not expose `hub_token`.
                hub_online = is_hub_tcp_listening(config.host, config.port)
                ws_host = f"[{config.host}]" if ":" in config.host else config.host
                resp_payload: dict[str, Any] = {
                    "request_id": req_id,
                    "ok": True,
                    "hub_online": hub_online,
                    "hub_url": f"ws://{ws_host}:{config.port}/ws/extension",
                }
                if msg.get("action") == "get_pairing_info":
                    resp_payload["token"] = config.load_token()
                write_native_message(resp_payload)
                continue
            resp = loop.run_until_complete(_forward_to_hub(config, msg))
            if req_id is not None:
                resp["request_id"] = req_id
            write_native_message(resp)
    finally:
        loop.close()


if __name__ == "__main__":
    main()
