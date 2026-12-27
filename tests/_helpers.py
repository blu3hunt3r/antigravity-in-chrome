"""Shared deterministic test helpers (condition polling, free ports, clean HTTP teardown)."""

from __future__ import annotations

import asyncio
import inspect
import json
import socket
import threading
import time
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, TypeVar

from hub.security import CONTROL_MESSAGE_TYPES, build_control_envelope, compute_control_proof

T = TypeVar("T")

# Fixed in-memory control key used by mock extensions in tests (the real extension generates a
# random one per browser session and keeps it in chrome.storage.session).
TEST_CONTROL_KEY = "5a" * 32


def control_auth_fields(
    nonce: str, client_nonce: str, client_id: str, control_key: str = TEST_CONTROL_KEY
) -> dict[str, str]:
    """auth_response fields a mock extension sends: proof of its key, plus the same key as a claim.

    The first connection to a Hub installs the claim; later connections prove the key, exactly like
    a restarted service worker that still has the key in chrome.storage.session.
    """
    return {
        "control_proof": compute_control_proof(control_key, nonce, client_nonce, client_id),
        "control_claim": control_key,
    }


class ControlSigningSocket:
    """websockets client wrapper that signs control messages the way the real Side Panel does."""

    def __init__(self, ws: Any, control_key: str = TEST_CONTROL_KEY) -> None:
        self._ws = ws
        self._control_key = control_key

    async def send(self, message: Any) -> None:
        if isinstance(message, str):
            try:
                data = json.loads(message)
            except ValueError:
                data = None
            if isinstance(data, dict) and data.get("type") in CONTROL_MESSAGE_TYPES and "control" not in data:
                message = json.dumps(build_control_envelope(self._control_key, data))
        await self._ws.send(message)

    def __aiter__(self) -> Any:
        return self._ws.__aiter__()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._ws, name)


def free_port() -> int:
    """Return an unused localhost TCP port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


async def wait_until(
    predicate: Callable[[], T | Awaitable[T]],
    *,
    timeout: float = 5.0,
    interval: float = 0.04,
    desc: str = "condition",
) -> T:
    """Poll a sync or async predicate until truthy or raise TimeoutError."""
    deadline = time.monotonic() + timeout
    last_val: object = None
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            res = predicate()
            if inspect.isawaitable(res):
                res = await res
            last_val = res
            if res:
                return res  # type: ignore[return-value]
        except Exception as exc:  # noqa: BLE001 - retry transient readiness errors
            last_err = exc
        await asyncio.sleep(interval)
    detail = f"last_err={last_err!r}" if last_err is not None else f"last_val={last_val!r}"
    raise TimeoutError(f"Timed out after {timeout:.2f}s waiting for {desc} ({detail})")


@contextmanager
def serve_local_http(handler_cls: type[BaseHTTPRequestHandler]) -> Iterator[tuple[int, ThreadingHTTPServer]]:
    """Start a localhost ThreadingHTTPServer and guarantee shutdown() + server_close()."""
    port = free_port()
    httpd = ThreadingHTTPServer(("127.0.0.1", port), handler_cls)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield port, httpd
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2.0)
