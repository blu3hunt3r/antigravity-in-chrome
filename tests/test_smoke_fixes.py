"""Regressions for issues found by the agy end-to-end smoke test (wave 4, extension batch).

A5  The Hub tells the extension its tool timeout (HubConfig.tool_timeout_seconds) in auth_ok, so a slow screenshot
    ends with the extension's own clear error before the Hub's timeout. The extension side (size-fitted capture
    limits, the time budget) is covered by tests/test_smoke_fixes_logic.mjs and tests/test_live_smoke_fixes.py.
A1, A6, A7, A9 are extension logic: tests/test_smoke_fixes_logic.mjs (Node) and tests/test_live_smoke_fixes.py.
"""

from __future__ import annotations

import asyncio
import json
import secrets
import shutil
import subprocess
from pathlib import Path

import pytest
import uvicorn
import websockets

from hub.config import HubConfig
from hub.protocol import AuthOkMsg
from hub.security import compute_hmac_proof
from hub.server import create_app
from tests._helpers import control_auth_fields, free_port, wait_until

ROOT = Path(__file__).resolve().parent.parent
EXT_ORIGIN = "chrome-extension://abcdefghijklmnopabcdefghijklmnop"


async def test_a5_auth_ok_carries_the_hubs_tool_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert AuthOkMsg.model_fields["tool_timeout_seconds"].default == 0  # an older extension ignores the field
    cfg = HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        allowed_extension_ids=(),
        allow_unpacked_extension_origin=True,
        agy_binary="nonexistent-test-agy-binary",
        tool_timeout_seconds=37.5,
    )
    monkeypatch.setenv("AGY_CHROME_CONFIG_DIR", str(cfg.config_dir))
    monkeypatch.setenv("AGY_CHROME_RUNTIME_DIR", str(cfg.runtime_dir))
    monkeypatch.setenv("AGY_CHROME_SOCKET", str(cfg.socket_path))
    app, _state = create_app(cfg)
    server = uvicorn.Server(uvicorn.Config(app, host=cfg.host, port=cfg.port, log_level="warning"))
    task = asyncio.create_task(server.serve())
    await wait_until(lambda: server.started, timeout=5.0, desc="uvicorn start")
    try:
        ws = await websockets.connect(f"ws://{cfg.host}:{cfg.port}/ws/extension", origin=EXT_ORIGIN)
        try:
            challenge = json.loads(await ws.recv())
            client_id, client_nonce = "bg:smokefixes", secrets.token_hex(16)
            await ws.send(
                json.dumps(
                    {
                        "type": "auth_response",
                        "nonce": challenge["nonce"],
                        "client_nonce": client_nonce,
                        "client_id": client_id,
                        "proof": compute_hmac_proof(cfg.load_token(), challenge["nonce"], client_id),
                        **control_auth_fields(challenge["nonce"], client_nonce, client_id),
                    }
                )
            )
            auth_ok = json.loads(await ws.recv())
            assert auth_ok["type"] == "auth_ok"
            assert auth_ok["tool_timeout_seconds"] == cfg.tool_timeout_seconds == 37.5
            # The frame limit (T4) is still sent next to it
            assert auth_ok["max_frame_bytes"] == cfg.max_frame_bytes
        finally:
            await ws.close()
    finally:
        server.should_exit = True
        await task


@pytest.mark.unit
@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_smoke_fixes_node_suite_passes() -> None:
    proc = subprocess.run(
        ["node", "--test", str(ROOT / "tests" / "test_smoke_fixes_logic.mjs")],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    assert proc.returncode == 0, f"Smoke-fix Node tests failed:\n{proc.stdout}\n{proc.stderr}"
