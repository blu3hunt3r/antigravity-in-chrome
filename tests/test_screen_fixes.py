"""Regressions for W2_SCREEN: viewport limits at every layer (L3) and the shared frame limit (T4).

L3  browser_resize_viewport limits live in hub/tool_registry.py and bound the MCP input schema,
    clamp_tool_args (every caller: MCP, browser_batch, raw IPC) and extension/lib/cdp.js.
T4  The Hub tells the extension its frame limit (HubConfig.max_frame_bytes) in auth_ok, so both sides
    use one value. The extension side is covered by tests/test_extension_logic.mjs and the live test
    tests/test_live_screen_fixes.py.
"""

from __future__ import annotations

import asyncio
import json
import math
import re
import secrets
from pathlib import Path
from typing import Any

import pytest
import uvicorn
import websockets

import hub.mcp_server as mcp_server
from hub.config import HubConfig
from hub.mcp_server import HubIpcClient
from hub.protocol import PolicyUpdateMsg
from hub.security import compute_hmac_proof
from hub.server import create_app
from hub.tool_registry import (
    VIEWPORT_HEIGHT_RANGE,
    VIEWPORT_SCALE_RANGE,
    VIEWPORT_WIDTH_RANGE,
    clamp_tool_args,
)
from tests._helpers import ControlSigningSocket, control_auth_fields, free_port, wait_until

ROOT = Path(__file__).resolve().parent.parent
EXT_ORIGIN = "chrome-extension://abcdefghijklmnopabcdefghijklmnop"
PAGE_URL = "https://app.example.com/"


def test_l3_clamp_tool_args_bounds_resize_viewport() -> None:
    clamp = lambda args: clamp_tool_args("browser_resize_viewport", args)  # noqa: E731
    assert clamp({"width": 100000, "height": 100000, "device_scale_factor": 50.0}) == {
        "width": 3840,
        "height": 2160,
        "device_scale_factor": 3.0,
    }
    assert clamp({"width": 10, "height": -50, "device_scale_factor": 0.1}) == {
        "width": 240,
        "height": 240,
        "device_scale_factor": 1.0,
    }
    # Junk falls back to the defaults, never to an unbounded value
    assert clamp({"width": "abc", "height": None, "device_scale_factor": math.nan}) == {
        "width": 1280,
        "height": 800,
        "device_scale_factor": 1.0,
    }
    assert clamp({"width": True, "device_scale_factor": math.inf}) == {"width": 1280, "device_scale_factor": 1.0}
    # Values inside the limits and other arguments are untouched
    assert clamp({"width": 390, "height": 844, "device_scale_factor": 2, "mobile": True, "tab_id": 7}) == {
        "width": 390,
        "height": 844,
        "device_scale_factor": 2.0,
        "mobile": True,
        "tab_id": 7,
    }
    assert clamp({"reset": True}) == {"reset": True}


async def test_l3_mcp_schema_states_and_enforces_the_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    tools = await mcp_server.mcp.list_tools()
    props = next(t for t in tools if t.name == "browser_resize_viewport").input_schema["properties"]
    assert (props["width"]["minimum"], props["width"]["maximum"]) == VIEWPORT_WIDTH_RANGE
    assert (props["height"]["minimum"], props["height"]["maximum"]) == VIEWPORT_HEIGHT_RANGE
    assert (props["device_scale_factor"]["minimum"], props["device_scale_factor"]["maximum"]) == VIEWPORT_SCALE_RANGE

    sent: list[dict[str, Any]] = []

    class _FakeIpc:
        async def call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
            sent.append(args)
            return {"ok": True, "result": {}}

    monkeypatch.setattr(mcp_server, "_ipc", _FakeIpc())
    # An MCP call outside the limits is refused before it reaches the Hub, naming the limit
    with pytest.raises(Exception, match="less than or equal to 3840"):
        await mcp_server.mcp.call_tool("browser_resize_viewport", {"width": 100000, "height": 100000})
    assert sent == []
    await mcp_server.mcp.call_tool("browser_resize_viewport", {"width": 390, "height": 844, "device_scale_factor": 2})
    assert sent[-1]["width"] == 390 and sent[-1]["height"] == 844 and sent[-1]["device_scale_factor"] == 2.0
    # A direct Python call (no schema validation) is still clamped in the function body
    await mcp_server.browser_resize_viewport(width=100000, height=100000, device_scale_factor=50.0)
    assert (sent[-1]["width"], sent[-1]["height"], sent[-1]["device_scale_factor"]) == (3840, 2160, 3.0)


def test_l3_extension_viewport_limits_match_the_hub() -> None:
    constants_src = (ROOT / "extension" / "lib" / "cdp" / "constants.js").read_text(encoding="utf-8")
    input_src = (ROOT / "extension" / "lib" / "cdp" / "input.js").read_text(encoding="utf-8")
    facade_src = (ROOT / "extension" / "lib" / "cdp.js").read_text(encoding="utf-8")
    block = re.search(r"export const VIEWPORT_LIMITS = Object\.freeze\(\{(.*?)\}\);", constants_src, re.S)
    assert block, "VIEWPORT_LIMITS not found in extension/lib/cdp/constants.js"
    assert "VIEWPORT_LIMITS" in facade_src, "VIEWPORT_LIMITS not re-exported by extension/lib/cdp.js"
    js = {k: float(v) for k, v in re.findall(r"(\w+):\s*([\d.]+)", block.group(1))}
    assert (js["minWidth"], js["maxWidth"]) == VIEWPORT_WIDTH_RANGE
    assert (js["minHeight"], js["maxHeight"]) == VIEWPORT_HEIGHT_RANGE
    assert (js["minScale"], js["maxScale"]) == VIEWPORT_SCALE_RANGE
    # resizeViewport clamps with them before Emulation.setDeviceMetricsOverride
    start = input_src.index("async function resizeViewport(")
    body = input_src[start : input_src.index('"Emulation.setDeviceMetricsOverride"', start)]
    assert "VIEWPORT_LIMITS" in body


async def test_t4_auth_ok_carries_max_frame_bytes_and_raw_ipc_resize_is_clamped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        allowed_extension_ids=(),
        allow_unpacked_extension_origin=True,
        agy_binary="nonexistent-test-agy-binary",
        max_frame_bytes=3_000_000,
    )
    monkeypatch.setenv("AGY_CHROME_CONFIG_DIR", str(cfg.config_dir))
    monkeypatch.setenv("AGY_CHROME_RUNTIME_DIR", str(cfg.runtime_dir))
    monkeypatch.setenv("AGY_CHROME_SOCKET", str(cfg.socket_path))
    app, state = create_app(cfg)
    state.apply_policy_update(PolicyUpdateMsg(mode="unattended"))
    server = uvicorn.Server(
        uvicorn.Config(app, host=cfg.host, port=cfg.port, log_level="warning", ws_max_size=cfg.max_frame_bytes)
    )
    task = asyncio.create_task(server.serve())
    await wait_until(lambda: server.started, timeout=5.0, desc="uvicorn start")
    ipc = HubIpcClient(cfg)
    loop_task: asyncio.Task[None] | None = None
    try:
        raw_ws = await websockets.connect(f"ws://{cfg.host}:{cfg.port}/ws/extension", origin=EXT_ORIGIN)
        challenge = json.loads(await raw_ws.recv())
        client_id, client_nonce = "bg:w2screen", secrets.token_hex(16)
        await raw_ws.send(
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
        ws = ControlSigningSocket(raw_ws)
        auth_ok = json.loads(await ws.recv())
        assert auth_ok["type"] == "auth_ok"
        # One shared value: the frame limit uvicorn enforces is the one the extension is told (T4)
        assert auth_ok["max_frame_bytes"] == cfg.max_frame_bytes == 3_000_000

        resize_args: list[dict[str, Any]] = []

        async def mock_extension() -> None:
            while True:
                msg = json.loads(await ws.recv())
                if msg.get("type") != "tool_invoke":
                    continue
                tool, rid = msg["tool"], msg["request_id"]
                if tool == "__internal_get_tab_url":
                    result: dict[str, Any] = {"url": PAGE_URL, "id": 7}
                elif tool == "browser_resize_viewport":
                    resize_args.append(msg["args"])
                    result = {"width": msg["args"]["width"], "height": msg["args"]["height"]}
                else:
                    result = {}
                await ws.send(
                    json.dumps(
                        {"type": "tool_result", "request_id": rid, "ok": True, "result": result, "current_url": PAGE_URL}
                    )
                )

        loop_task = asyncio.create_task(mock_extension())
        await ws.send(json.dumps({"type": "tab_state_sync", "full_replace": True, "active_tab_id": 7, "tabs": {"7": PAGE_URL}}))
        await asyncio.sleep(0.1)
        # A raw IPC call bypasses mcp_server.py; the Hub still clamps it (L3)
        resp = await ipc.call_tool(
            "browser_resize_viewport", {"width": 100000, "height": 100000, "device_scale_factor": 50.0, "tab_id": 7}
        )
        assert resp["ok"] is True, resp
        assert len(resize_args) == 1
        sent = resize_args[0]
        assert (sent["width"], sent["height"], sent["device_scale_factor"]) == (3840, 2160, 3.0)
        await ws.close()
    finally:
        if loop_task is not None:
            loop_task.cancel()
        try:
            await ipc._close_conn()
        except Exception:
            pass
        server.should_exit = True
        await task
