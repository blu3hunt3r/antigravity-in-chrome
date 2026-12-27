"""Live regressions for W2_SCREEN: T3 (HiDPI screenshots), T4 (frame budget), T9 (sticky ungroup), E4 (own groups only).

Each test boots its own zero-mock stack: a real Hub on a free port (config and runtime dirs under tmp_path,
uvicorn ws_max_size = HubConfig.max_frame_bytes as in production), Chrome for Testing with a fresh profile and
this repo's unpacked extension, paired through the real side panel, and a local HTTP fixture site that is on
local_network_allowlist. Tools are called through the Hub's IPC socket, the path the MCP server uses.
"""

from __future__ import annotations

import asyncio
import base64
import io
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
import websockets
from PIL import Image

from hub.config import HubConfig
from hub.mcp_server import HubIpcClient
from hub.protocol import PolicyUpdateMsg
from hub.server import create_app
from tests._helpers import free_port, wait_until
from tests._live_ext_harness import MiniCdp, find_chrome_for_testing, start_http_server

pytestmark = pytest.mark.live_chrome

PROJECT_ROOT = Path(__file__).resolve().parent.parent
EXTENSION_DIR = PROJECT_ROOT / "extension"
CFT_BIN = find_chrome_for_testing()
needs_cft = pytest.mark.skipif(not CFT_BIN, reason="Chrome for Testing binary not found")

# Three solid targets at known CSS positions; a click records the target's id
TARGETS_HTML = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>T3 targets</title>
<style>
  html, body { margin: 0; height: 100%; overflow: hidden; background: #ffffff; }
  .t { position: absolute; border: 0; padding: 0; }
</style></head>
<body>
  <button class="t" id="red" style="left:100px; top:120px; width:160px; height:80px; background:#ff0000"></button>
  <button class="t" id="green" style="left:620px; top:300px; width:120px; height:90px; background:#00ff00"></button>
  <button class="t" id="blue" style="left:900px; top:470px; width:140px; height:100px; background:#0000ff"></button>
  <script>
    window.__hits = [];
    for (const b of document.querySelectorAll(".t")) b.addEventListener("click", () => window.__hits.push(b.id));
  </script>
</body></html>
"""
TARGET_COLORS = {"red": (255, 0, 0), "green": (0, 255, 0), "blue": (0, 0, 255)}

# The verification page for T4: 16000 CSS px tall; the top 3400 px are incompressible noise (~17 MB as PNG base64)
NOISY_TALL_HTML = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>T4 tall noisy page</title></head>
<body style="margin:0; padding:0; background:#000;">
  <canvas id="noise" width="1260" height="3400" style="display:block;"></canvas>
  <div style="width:1260px; height:12600px; background:#000;"></div>
  <script>
    const c = document.getElementById('noise');
    const ctx = c.getContext('2d');
    const img = ctx.createImageData(1260, 3400);
    const u32 = new Uint32Array(img.data.buffer);
    let x = 0x12345678 | 0;
    for (let i = 0; i < u32.length; i++) { x ^= x << 13; x ^= x >>> 17; x ^= x << 5; u32[i] = (x | 0xff000000); }
    ctx.putImageData(img, 0, 0);
    window.__T4_READY = document.documentElement.scrollHeight;
  </script>
</body></html>
"""

PLAIN_HTML = """<!DOCTYPE html><html><head><meta charset="utf-8"><title>Plain</title></head>
<body><h1>Tab group test</h1><p>Some page text.</p><button id="b">Button</button></body></html>"""


class _ScreenStack:
    """Real Hub + Chrome for Testing + the unpacked extension, paired through the real side panel."""

    def __init__(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        routes: dict[str, str],
        *,
        chrome_args: tuple[str, ...] = (),
        max_frame_bytes: int | None = None,
    ) -> None:
        self.tmp_path = tmp_path
        self.monkeypatch = monkeypatch
        self.routes = routes
        self.chrome_args = chrome_args
        self.max_frame_bytes = max_frame_bytes
        self.cdp_port = free_port()
        self.httpd: Any = None
        self.site = ""
        self.cfg: HubConfig | None = None
        self.state: Any = None
        self.server: uvicorn.Server | None = None
        self.task: asyncio.Task[Any] | None = None
        self.chrome: subprocess.Popen[bytes] | None = None
        self.profile = ""
        self.sw: MiniCdp | None = None
        self.sp: MiniCdp | None = None
        self.ipc: HubIpcClient | None = None
        self.disconnects: list[dict[str, Any]] = []

    async def __aenter__(self) -> _ScreenStack:
        try:
            await self._start()
        except BaseException:
            await self.__aexit__(None, None, None)
            raise
        return self

    async def _start(self) -> None:
        self.httpd, port = start_http_server(self.routes)
        self.site = f"http://127.0.0.1:{port}"
        extra = {} if self.max_frame_bytes is None else {"max_frame_bytes": self.max_frame_bytes}
        self.cfg = HubConfig(
            host="127.0.0.1",
            port=free_port(),
            config_dir=self.tmp_path / "conf",
            runtime_dir=self.tmp_path / "run",
            allowed_extension_ids=(),
            allow_unpacked_extension_origin=True,
            agy_binary="nonexistent-test-agy-binary",
            tool_timeout_seconds=60.0,
            max_actions_per_minute=1000,
            local_network_allowlist=(f"127.0.0.1:{port}",),
            **extra,
        )
        self.monkeypatch.setenv("AGY_CHROME_CONFIG_DIR", str(self.cfg.config_dir))
        self.monkeypatch.setenv("AGY_CHROME_RUNTIME_DIR", str(self.cfg.runtime_dir))
        self.monkeypatch.setenv("AGY_CHROME_SOCKET", str(self.cfg.socket_path))
        app, self.state = create_app(self.cfg)
        self.state.apply_policy_update(PolicyUpdateMsg(mode="unattended"))

        async def observed(scope: dict[str, Any], receive: Any, send: Any) -> None:
            """Record WebSocket close codes (1009 = frame too big) without changing anything."""
            if scope.get("type") != "websocket":
                await app(scope, receive, send)
                return

            async def watch() -> dict[str, Any]:
                ev = await receive()
                if ev.get("type") == "websocket.disconnect":
                    self.disconnects.append({"path": scope.get("path"), "code": ev.get("code")})
                return ev

            await app(scope, watch, send)

        # As in production (hub/server.py main): the socket's frame limit is HubConfig.max_frame_bytes
        self.server = uvicorn.Server(
            uvicorn.Config(
                observed, host=self.cfg.host, port=self.cfg.port, log_level="warning", ws_max_size=self.cfg.max_frame_bytes
            )
        )
        self.task = asyncio.create_task(self.server.serve())
        await wait_until(lambda: self.server.started, timeout=10.0, desc="hub startup")

        assert CFT_BIN is not None
        self.profile = tempfile.mkdtemp(prefix="agy_screen_")
        self.chrome = subprocess.Popen(
            [
                CFT_BIN,
                "--headless=new",
                "--no-sandbox",
                "--disable-gpu",
                "--disable-dev-shm-usage",
                f"--user-data-dir={self.profile}",
                f"--remote-debugging-port={self.cdp_port}",
                f"--disable-extensions-except={EXTENSION_DIR}",
                f"--load-extension={EXTENSION_DIR}",
                "--window-size=1280,860",
                *self.chrome_args,
                f"{self.site}/",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        async with httpx.AsyncClient(trust_env=False) as client:

            async def targets() -> list[dict[str, Any]]:
                try:
                    return (await client.get(f"http://127.0.0.1:{self.cdp_port}/json/list", timeout=1.5)).json()
                except Exception:
                    return []

            ext_id = ""
            for _ in range(150):
                for t in await targets():
                    url = str(t.get("url", ""))
                    if t.get("type") == "service_worker" and url.startswith("chrome-extension://") and url.endswith("/background.js"):
                        probe = MiniCdp(await websockets.connect(t["webSocketDebuggerUrl"], max_size=50 * 1024 * 1024))
                        try:
                            if await probe.eval_val("chrome.runtime?.getManifest?.()?.name || ''") == "Antigravity in Chrome":
                                ext_id, self.sw = url.split("/")[2], probe
                        except Exception:
                            pass
                        if self.sw is not probe:
                            await probe.close()
                if self.sw is not None:
                    break
                await asyncio.sleep(0.15)
            assert self.sw is not None and ext_id, "extension service worker did not boot"
            ver = (await client.get(f"http://127.0.0.1:{self.cdp_port}/json/version", timeout=2.0)).json()
            browser = MiniCdp(await websockets.connect(ver["webSocketDebuggerUrl"], max_size=20 * 1024 * 1024))
            try:
                await browser.send("Target.createTarget", {"url": f"chrome-extension://{ext_id}/sidepanel.html"})
            finally:
                await browser.close()
            sp_url = None
            for _ in range(60):
                for t in await targets():
                    if t.get("type") == "page" and f"chrome-extension://{ext_id}/sidepanel.html" in str(t.get("url", "")):
                        sp_url = t.get("webSocketDebuggerUrl")
                if sp_url:
                    break
                await asyncio.sleep(0.1)
        assert sp_url, "side panel did not open"
        self.sp = MiniCdp(await websockets.connect(sp_url, max_size=20 * 1024 * 1024))
        await wait_until(
            lambda: self.sp.eval_val("document.readyState === 'complete' && Boolean(document.getElementById('saveConnBtn'))"),
            timeout=10.0,
            desc="side panel ready",
        )
        hub_url = json.dumps(f"ws://127.0.0.1:{self.cfg.port}/ws/extension")
        token = json.dumps(self.cfg.load_token())
        await self.sp.eval_val(
            f"""(() => {{
              document.getElementById('hubUrlInput').value = {hub_url};
              document.getElementById('hubTokenInput').value = {token};
              document.getElementById('saveConnBtn').click();
              return true;
            }})()"""
        )
        await wait_until(
            lambda: self.state.extension_ws is not None and len(self.state._tab_urls) > 0,
            timeout=15.0,
            desc="extension paired with the hub",
        )
        self.ipc = HubIpcClient(self.cfg)

    async def call(self, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        assert self.ipc is not None
        return await self.ipc.call_tool(tool, args)

    async def tab_id_for(self, url_part: str) -> int:
        resp = await self.call("browser_list_tabs", {})
        assert resp["ok"] is True, resp
        return next(t["id"] for t in resp["result"]["tabs"] if url_part in t.get("url", ""))

    async def in_page(self, tab_id: int, func_src: str) -> Any:
        assert self.sw is not None
        return await self.sw.eval_val(
            f"""(async () => {{
              const r = await chrome.scripting.executeScript({{ target: {{ tabId: {tab_id} }}, world: "MAIN", func: {func_src} }});
              return r[0].result;
            }})()"""
        )

    async def group_of(self, tab_id: int) -> int:
        assert self.sw is not None
        return int(await self.sw.eval_val(f"(async () => (await chrome.tabs.get({tab_id})).groupId)()"))

    async def __aexit__(self, *exc: Any) -> None:
        if self.ipc is not None:
            try:
                await self.ipc._close_conn()
            except Exception:
                pass
        for c in (self.sp, self.sw):
            if c is not None:
                await c.close()
        if self.chrome is not None:
            self.chrome.terminate()
            try:
                self.chrome.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.chrome.kill()
                self.chrome.wait(timeout=5)
        if self.server is not None:
            self.server.should_exit = True
        if self.task is not None:
            try:
                await asyncio.wait_for(self.task, timeout=8.0)
            except BaseException:
                pass
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd.server_close()
        if self.profile:
            shutil.rmtree(self.profile, ignore_errors=True)


def _decode(result: dict[str, Any]) -> Image.Image:
    return Image.open(io.BytesIO(base64.b64decode(result["image_base64"]))).convert("RGB")


def _color_centers(img: Image.Image) -> dict[str, tuple[float, float]]:
    """Center (image px) of each solid target color in a PNG screenshot."""
    boxes: dict[str, list[int]] = {}
    w = img.width
    data = img.tobytes()
    for i in range(0, len(data), 3):
        px = data[i : i + 3]
        for name, col in TARGET_COLORS.items():
            if all(abs(px[k] - col[k]) < 40 for k in range(3)):
                x, y = (i // 3) % w, (i // 3) // w
                b = boxes.setdefault(name, [x, y, x, y])
                b[0], b[1], b[2], b[3] = min(b[0], x), min(b[1], y), max(b[2], x), max(b[3], y)
    return {n: ((b[0] + b[2]) / 2, (b[1] + b[3]) / 2) for n, b in boxes.items()}


async def _click_targets_read_off(stack: _ScreenStack, tab_id: int, shot: dict[str, Any], space: str) -> list[str]:
    """Click each target at the point the screenshot shows it, converted the way the result says."""
    img = _decode(shot)
    centers = _color_centers(img)
    assert set(centers) == set(TARGET_COLORS), centers
    await stack.in_page(tab_id, "() => { window.__hits = []; return true; }")
    for name in ("red", "green", "blue"):
        cx, cy = centers[name]
        if space == "css_pixels":
            args = {"x": cx / shot["scale"], "y": cy / shot["scale"], "coordinate_space": "css_pixels"}
        else:
            args = {"x": cx / img.width * 1000, "y": cy / img.height * 1000, "coordinate_space": "normalized_1000"}
        resp = await stack.call("browser_click_at", {**args, "tab_id": tab_id})
        assert resp["ok"] is True, resp
    return await stack.in_page(tab_id, "() => window.__hits")


@needs_cft
@pytest.mark.parametrize("dsf", ["2", "1.5"])
async def test_t3_hidpi_screenshot_points_click_the_element_drawn_there(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, dsf: str
) -> None:
    async with _ScreenStack(tmp_path, monkeypatch, {"/": TARGETS_HTML}, chrome_args=(f"--force-device-scale-factor={dsf}",)) as stack:
        tab = await stack.tab_id_for(stack.site)
        dpr = await stack.in_page(tab, "() => window.devicePixelRatio")
        assert dpr == float(dsf)
        for args in ({}, {"scale": 0.5}):
            resp = await stack.call("browser_take_screenshot", {"tab_id": tab, "format": "png", **args})
            assert resp["ok"] is True, resp
            shot = resp["result"]
            img = _decode(shot)
            css_w, css_h = shot["viewport"]["css_width"], shot["viewport"]["css_height"]
            want = args.get("scale", 1.0)
            # The image has `scale` px per CSS px (it had dpr x that before the fix) and says so
            assert abs(img.width - css_w * want) <= 2 and abs(img.height - css_h * want) <= 2, (img.size, shot)
            assert (img.width, img.height) == (shot["image_size"]["width"], shot["image_size"]["height"])
            assert abs(shot["scale"] - want) < 0.01, shot
            assert shot["device_pixel_ratio"] == float(dsf)
            for space in ("css_pixels", "normalized_1000"):
                hits = await _click_targets_read_off(stack, tab, shot, space)
                assert hits == ["red", "green", "blue"], (args, space, hits)


@needs_cft
async def test_t3_emulated_device_scale_factor_screenshot_maps_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async with _ScreenStack(tmp_path, monkeypatch, {"/": TARGETS_HTML}) as stack:
        tab = await stack.tab_id_for(stack.site)
        resp = await stack.call(
            "browser_resize_viewport", {"tab_id": tab, "width": 1100, "height": 700, "device_scale_factor": 2}
        )
        assert resp["ok"] is True, resp
        assert await stack.in_page(tab, "() => window.devicePixelRatio") == 2
        for _ in range(2):  # the second capture uses the ratio the first one measured
            shot = (await stack.call("browser_take_screenshot", {"tab_id": tab, "format": "png"}))["result"]
            img = _decode(shot)
            assert abs(img.width - shot["viewport"]["css_width"]) <= 2, (img.size, shot)
            assert shot["device_pixel_ratio"] == 2 and abs(shot["scale"] - 1.0) < 0.01
            assert await _click_targets_read_off(stack, tab, shot, "css_pixels") == ["red", "green", "blue"]
        assert (await stack.call("browser_resize_viewport", {"tab_id": tab, "reset": True}))["ok"] is True


@needs_cft
async def test_t4_full_page_capture_of_16000px_page_keeps_the_socket_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _ScreenStack(tmp_path, monkeypatch, {"/": NOISY_TALL_HTML}) as stack:
        assert stack.cfg is not None and stack.cfg.max_frame_bytes == 10 * 1024 * 1024
        tab = await stack.tab_id_for(stack.site)
        await wait_until(
            lambda: stack.in_page(tab, "() => (window.__T4_READY || 0) >= 16000"), timeout=10.0, desc="noisy page"
        )
        ws_before = stack.state.extension_ws
        # A call in flight while the big capture is sent: it used to fail with "disconnected mid-request"
        wait_task = asyncio.create_task(stack.call("browser_wait", {"tab_id": tab, "ms": 3000}))
        await asyncio.sleep(0.3)
        shot_resp = await stack.call("browser_take_screenshot", {"tab_id": tab, "full_page": True, "format": "png"})
        wait_resp = await wait_task
        assert shot_resp["ok"] is True, json.dumps(shot_resp)[:400]
        assert wait_resp["ok"] is True, wait_resp
        shot = shot_resp["result"]
        assert len(shot["image_base64"]) <= int(stack.cfg.max_frame_bytes * 0.7)
        assert shot["size_limited"] is True and shot["requested_scale"] == 1.0
        assert "fits in one message to the Hub" in shot["size_note"]
        img = _decode(shot)
        # The whole 16000 px page, at the reported scale (rounded to 3 decimals)
        assert abs(img.height / 16000 - shot["scale"]) < 0.002 and img.width == shot["image_size"]["width"]
        # Same socket, nothing closed, and the next call works
        assert stack.state.extension_ws is ws_before
        assert not [d for d in stack.disconnects if d["path"] == "/ws/extension"], stack.disconnects
        assert (await stack.call("browser_get_page_text", {"tab_id": tab}))["ok"] is True


@needs_cft
async def test_t4_extension_budget_follows_the_hubs_max_frame_bytes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    limit = 2_000_000
    async with _ScreenStack(tmp_path, monkeypatch, {"/": NOISY_TALL_HTML}, max_frame_bytes=limit) as stack:
        tab = await stack.tab_id_for(stack.site)
        await wait_until(
            lambda: stack.in_page(tab, "() => (window.__T4_READY || 0) >= 16000"), timeout=10.0, desc="noisy page"
        )
        # A viewport PNG of noise is ~3.6 MB as base64: over 70% of this Hub's 2 MB limit, so it is made smaller
        resp = await stack.call("browser_take_screenshot", {"tab_id": tab, "format": "png"})
        assert resp["ok"] is True, json.dumps(resp)[:400]
        assert len(resp["result"]["image_base64"]) <= int(limit * 0.7)
        assert resp["result"]["size_limited"] is True
        assert not [d for d in stack.disconnects if d["path"] == "/ws/extension"], stack.disconnects


@needs_cft
async def test_t9_ungroup_sticks_across_later_page_tools(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async with _ScreenStack(tmp_path, monkeypatch, {"/": PLAIN_HTML}) as stack:
        tab = await stack.tab_id_for(stack.site)
        assert (await stack.call("browser_read_page", {"tab_id": tab}))["ok"] is True
        assert await stack.group_of(tab) == -1  # external MCP reads skip auto-grouping
        grp = await stack.call("browser_tab_group", {"action": "group", "tab_ids": [tab]})
        assert grp["ok"] is True, grp
        assert await stack.group_of(tab) == grp["result"]["group_id"]
        resp = await stack.call("browser_tab_group", {"action": "ungroup", "tab_ids": [tab]})
        assert resp["ok"] is True, resp
        assert await stack.group_of(tab) == -1
        for tool, args in (
            ("browser_get_page_text", {}),
            ("browser_take_screenshot", {}),
            ("browser_read_page", {}),
            ("browser_click_at", {"x": 5, "y": 5}),
        ):
            assert (await stack.call(tool, {"tab_id": tab, **args}))["ok"] is True
            await asyncio.sleep(0.2)
            assert await stack.group_of(tab) == -1, f"{tool} put the tab back into a group"
        # An explicit group request is still honoured
        resp = await stack.call("browser_tab_group", {"action": "group", "tab_ids": [tab]})
        assert resp["ok"] is True, resp
        assert await stack.group_of(tab) == resp["result"]["group_id"]


@needs_cft
async def test_e4_user_groups_are_never_adopted_or_ungrouped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async with _ScreenStack(tmp_path, monkeypatch, {"/": PLAIN_HTML}) as stack:
        assert stack.sw is not None and stack.sp is not None
        site_tab = await stack.tab_id_for(stack.site)

        async def user_group(title: str, color: str) -> dict[str, int]:
            return await stack.sw.eval_val(
                f"""(async () => {{
                  const a = await chrome.tabs.create({{ url: {json.dumps(stack.site + "/?u=" + color)}, active: false }});
                  const b = await chrome.tabs.create({{ url: {json.dumps(stack.site + "/?v=" + color)}, active: false }});
                  const gid = await chrome.tabs.group({{ tabIds: [a.id, b.id] }});
                  await chrome.tabGroups.update(gid, {{ title: {json.dumps(title)}, color: {json.dumps(color)} }});
                  await chrome.tabs.update(a.id, {{ active: true }});
                  return {{ gid, a: a.id, b: b.id }};
                }})()"""
            )

        async def session_group_ids() -> list[int]:
            sess = await stack.sw.eval_val("(async () => (await chrome.storage.session.get(['swSession'])).swSession || {})()")
            ids = [rec.get("groupId") for _, rec in (sess.get("sessionGroups") or []) if isinstance(rec, dict)]
            for _, ws in (sess.get("sessionWorkspaces") or []):
                if isinstance(ws, dict):
                    if isinstance(ws.get("groupId"), int):
                        ids.append(ws["groupId"])
                    for gid in (ws.get("groupsByWindow") or {}).values():
                        if isinstance(gid, int):
                            ids.append(gid)
            return ids

        notes = await user_group("Antigravity notes", "purple")
        await asyncio.sleep(0.5)
        assert notes["gid"] not in await session_group_ids()
        await stack.state.emergency_stop()
        await asyncio.sleep(0.5)
        assert await stack.group_of(notes["a"]) == notes["gid"]
        assert await stack.group_of(notes["b"]) == notes["gid"]
        await stack.state.resume_after_stop(reason="test")
        await asyncio.sleep(0.2)

        reading = await user_group("✓ Reading", "green")
        await asyncio.sleep(0.5)
        assert reading["gid"] not in await session_group_ids()
        await stack.sp.eval_val("document.getElementById('ungroupBtn').click(); true")
        await asyncio.sleep(0.5)
        assert await stack.group_of(reading["a"]) == reading["gid"]

        # External MCP workspace group is isolated from Side Panel STOP (tab_manager.js isExternalWorkspaceScope),
        # and is still cleanly managed via its own explicit browser_tab_group ungroup command.
        await stack.sw.eval_val(f"chrome.tabs.update({site_tab}, {{ active: true }})")
        await asyncio.sleep(0.2)
        assert (await stack.call("browser_read_page", {"tab_id": site_tab}))["ok"] is True
        assert await stack.group_of(site_tab) == -1
        grp = await stack.call("browser_tab_group", {"action": "group", "tab_ids": [site_tab]})
        assert grp["ok"] is True, grp
        own = await stack.group_of(site_tab)
        assert own not in (-1, notes["gid"], reading["gid"])
        assert own in await session_group_ids()
        await stack.state.emergency_stop()
        await asyncio.sleep(0.5)
        assert await stack.group_of(site_tab) == own
        assert await stack.group_of(notes["a"]) == notes["gid"]
        assert await stack.group_of(reading["a"]) == reading["gid"]
        await stack.state.resume_after_stop(reason="test")
        await asyncio.sleep(0.2)
        ungrp = await stack.call("browser_tab_group", {"action": "ungroup", "tab_ids": [site_tab]})
        assert ungrp["ok"] is True, ungrp
        assert await stack.group_of(site_tab) == -1
        assert await stack.group_of(notes["a"]) == notes["gid"]
        assert await stack.group_of(reading["a"]) == reading["gid"]
