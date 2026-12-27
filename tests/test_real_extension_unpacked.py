"""ZERO-MOCK REAL UNPACKED EXTENSION E2E SUITE (Chrome for Testing).

Loads the ACTUAL unpacked `<repo>/extension` directory into
real Chrome for Testing (`--load-extension`) wired to a real ephemeral Hub on
127.0.0.1 and verifies the ENTIRE real stack end-to-end with ZERO mocks:
  1. Real MV3 service worker boots with zero uncaught errors
  2. Real WebCrypto HMAC-SHA256 handshake with real Hub WebSocket
  3. Real `tab_state_sync` O(1) cache population
  4. Real `browser_read_page`, `browser_click_ref(return_snapshot=True)`,
     `browser_batch`, `browser_scroll(direction="down")` on a real webpage
  5. Real automatic random-color `"Antigravity"` Chrome Tab Group + real
     closed-ShadowRoot gliding cursor overlay in the live tab
  6. Real `chrome-extension://<real_id>/sidepanel.html`:
     - Hides `#attachBtn` on `chrome://extensions` (cannot hit `chrome:` error!)
     - Shows `#attachBtn` on real `http://` website
     - Real `getUserMedia` + `MediaRecorder` -> real WebSocket `voice_transcribe`
       -> real Hub `ffmpeg` + local `faster-whisper` -> `voice_transcript` with
       ZERO permission popup loops and ZERO console errors!
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
import websockets

from hub.config import HubConfig
from hub.mcp_server import HubIpcClient
from hub.protocol import PolicyUpdateMsg
from hub.server import create_app
from tests._helpers import wait_until
from tests._live_ext_harness import find_chrome_for_testing as _find_chrome_for_testing

pytestmark = pytest.mark.live_chrome

PROJECT_ROOT = Path(__file__).resolve().parent.parent
EXTENSION_DIR = PROJECT_ROOT / "extension"

CFT_BIN = _find_chrome_for_testing()


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


TEST_PAGE_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8" /><title>Real Extension E2E Page</title></head>
<body style="min-height: 2800px; font-family: sans-serif; padding: 24px;">
  <main>
    <h1>Real Extension Verification Target</h1>
    <p>This page is driven by the real unpacked Antigravity MV3 extension.</p>
    <input id="q" type="text" aria-label="Search Box" />
    <input id="pwd-field" type="password" aria-label="Secret Password" />
    <button id="go" type="button">Run Action</button>
    <div id="out">status=idle</div>

    <!-- Real file input + dropzone for browser_upload_image verification -->
    <input id="img-upload" type="file" aria-label="Image Upload" />
    <div id="dropzone" style="width:180px;height:60px;border:1px dashed #888;margin-top:8px;padding:8px;">Drop Image Here</div>

    <!-- Multiple <article> cards simulating X.com timeline feeds! -->
    <article><p>Post One: Wan 2.2 motion benchmark</p></article>
    <article><p>Post Two: GLM-5.4 SWE-bench Verified chart</p></article>
    <article><p>Post Three: LTX-2 real-time storyboard</p></article>

    <!-- Visible SVG/PNG image to test visible_images detection -->
    <img id="chart-img" alt="GLM benchmark chart" width="160" height="100"
      src="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='160' height='100'%3E%3Crect width='160' height='100' fill='%233b82f6'/%3E%3C/svg%3E" />

    <!-- Inner scrollable pane (like Slack / Notion / Gmail) -->
    <div id="inner-scroll" style="height:120px;width:280px;overflow-y:auto;border:1px solid #999;margin-top:16px;">
      <div style="height:900px;padding:8px;">Inner scrollable container content</div>
    </div>
  </main>
  <script>
    document.getElementById('go').addEventListener('click', () => {
      document.getElementById('out').textContent = 'status=clicked:' + document.getElementById('q').value;
      console.log('AGY_MATCH_TOKEN_123');
      console.log('UNRELATED_NOISE_999');
      fetch('/ping').catch(() => {});
    });
    const dz = document.getElementById('dropzone');
    dz.addEventListener('dragover', (e) => e.preventDefault());
    dz.addEventListener('drop', (e) => {
      e.preventDefault();
      const f = e.dataTransfer?.files?.[0];
      if (f) dz.dataset.dropped = f.name + ':' + f.type + ':' + f.size;
    });
  </script>
</body>
</html>
"""


class _SiteHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        raw = TEST_PAGE_HTML.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format: str, *args: Any) -> None:
        pass


class _MiniCdp:
    def __init__(self, ws: websockets.ClientConnection) -> None:
        self.ws = ws
        self._id = 0
        self._pending: dict[int, asyncio.Future[dict[str, Any]]] = {}
        self.exceptions: list[dict[str, Any]] = []
        self.console_errors: list[str] = []
        self._reader = asyncio.create_task(self._loop())

    async def _loop(self) -> None:
        try:
            async for raw in self.ws:
                msg = json.loads(raw)
                if "id" in msg:
                    fut = self._pending.pop(msg["id"], None)
                    if fut and not fut.done():
                        fut.set_result(msg)
                elif msg.get("method") == "Runtime.exceptionThrown":
                    self.exceptions.append(msg.get("params") or {})
                elif msg.get("method") == "Runtime.consoleAPICalled":
                    p = msg.get("params") or {}
                    if p.get("type") == "error":
                        txt = " ".join(str(a.get("value", a.get("description", ""))) for a in p.get("args", []))
                        self.console_errors.append(txt)
        except Exception:
            pass

    async def send(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._id += 1
        cid = self._id
        fut: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
        self._pending[cid] = fut
        await self.ws.send(json.dumps({"id": cid, "method": method, "params": params or {}}))
        res = await asyncio.wait_for(fut, timeout=15.0)
        if "error" in res:
            raise RuntimeError(f"CDP {method} failed: {res['error']}")
        return res.get("result") or {}

    async def eval_val(self, expr: str, *, await_promise: bool = True) -> Any:
        res = await self.send(
            "Runtime.evaluate",
            {"expression": expr, "returnByValue": True, "awaitPromise": await_promise},
        )
        if "exceptionDetails" in res:
            raise RuntimeError(f"JS eval exception: {res['exceptionDetails']}")
        return res.get("result", {}).get("value")

    async def close(self) -> None:
        self._reader.cancel()
        await self.ws.close()


@pytest.mark.skipif(not CFT_BIN, reason="Chrome for Testing binary not found")
async def test_real_unpacked_extension_full_stack_zero_mocks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Boot the REAL unpacked extension in Chrome for Testing connected to a REAL Hub."""
    site_port = _free_port()
    hub_port = _free_port()
    cdp_port = _free_port()

    httpd = ThreadingHTTPServer(("127.0.0.1", site_port), _SiteHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    # 1. Start real ephemeral Hub (accepts our unpacked extension origin)
    cfg = HubConfig(
        host="127.0.0.1",
        port=hub_port,
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        allowed_extension_ids=(),
        allow_unpacked_extension_origin=True,
        agy_binary="nonexistent-test-agy-binary",
    )
    monkeypatch.setenv("AGY_CHROME_CONFIG_DIR", str(cfg.config_dir))
    monkeypatch.setenv("AGY_CHROME_RUNTIME_DIR", str(cfg.runtime_dir))
    monkeypatch.setenv("AGY_CHROME_SOCKET", str(cfg.socket_path))

    app, state = create_app(cfg)
    state.apply_policy_update(PolicyUpdateMsg(mode="unattended"))
    hub_server = uvicorn.Server(uvicorn.Config(app, host=cfg.host, port=cfg.port, log_level="warning"))
    hub_task = asyncio.create_task(hub_server.serve())
    await wait_until(lambda: hub_server.started, timeout=5.0, desc="unpacked test hub startup")
    assert hub_server.started

    profile_dir = tempfile.mkdtemp(prefix="agy_cft_ext_")
    chrome_proc = subprocess.Popen(
        [
            CFT_BIN,
            "--headless=new",
            "--no-sandbox",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            f"--user-data-dir={profile_dir}",
            f"--remote-debugging-port={cdp_port}",
            f"--disable-extensions-except={EXTENSION_DIR}",
            f"--load-extension={EXTENSION_DIR}",
            "--use-fake-device-for-media-stream",
            "--use-fake-ui-for-media-stream",
            "--window-size=1280,860",
            f"http://127.0.0.1:{site_port}/",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    sw_cdp: _MiniCdp | None = None
    sp_cdp: _MiniCdp | None = None
    ipc = HubIpcClient(cfg)
    try:
        # 2. Discover OUR REAL loaded extension's service worker (verify manifest name!)
        ext_id = None
        async with httpx.AsyncClient() as client:
            for _ in range(80):
                try:
                    targets = (await client.get(f"http://127.0.0.1:{cdp_port}/json/list", timeout=1.0)).json()
                    for t in targets:
                        url_str = str(t.get("url", ""))
                        if t.get("type") == "service_worker" and url_str.startswith("chrome-extension://") and url_str.endswith("/background.js"):
                            cand_ws = t.get("webSocketDebuggerUrl")
                            if not cand_ws:
                                continue
                            probe = _MiniCdp(await websockets.connect(cand_ws, max_size=20 * 1024 * 1024))
                            try:
                                name = await probe.eval_val("chrome.runtime?.getManifest?.()?.name || ''")
                                if name == "Antigravity in Chrome":
                                    ext_id = url_str.split("/")[2]
                                    sw_cdp = probe
                                    break
                            except Exception:
                                pass
                            await probe.close()
                    if sw_cdp is not None:
                        break
                except Exception:
                    pass
                await asyncio.sleep(0.15)
        assert sw_cdp is not None and ext_id, "Real Antigravity in Chrome service worker failed to boot!"
        await sw_cdp.send("Runtime.enable")

        # 3. Open the REAL extension Side Panel page (`chrome-extension://<real_id>/sidepanel.html`)
        #    and connect to our ephemeral Hub via the real Settings UI (saveConnBtn)!
        hub_ws_url = f"ws://127.0.0.1:{hub_port}/ws/extension"
        hub_tok = cfg.load_token()
        # Open chrome-extension://<ext_id>/sidepanel.html via browser-level CDP Target.createTarget
        async with httpx.AsyncClient() as client:
            ver = (await client.get(f"http://127.0.0.1:{cdp_port}/json/version", timeout=2.0)).json()
            browser_ws = await websockets.connect(ver["webSocketDebuggerUrl"], max_size=20 * 1024 * 1024)
            b_cdp = _MiniCdp(browser_ws)
            try:
                await b_cdp.send("Target.createTarget", {"url": f"chrome-extension://{ext_id}/sidepanel.html"})
            finally:
                await b_cdp.close()

            sp_ws_url = None
            for _ in range(40):
                targets = (await client.get(f"http://127.0.0.1:{cdp_port}/json/list", timeout=1.0)).json()
                for t in targets:
                    if t.get("type") == "page" and f"chrome-extension://{ext_id}/sidepanel.html" in str(t.get("url", "")):
                        sp_ws_url = t.get("webSocketDebuggerUrl")
                        break
                if sp_ws_url:
                    break
                await asyncio.sleep(0.1)
        assert sp_ws_url, "Failed to open chrome-extension sidepanel.html target!"

        sp_cdp = _MiniCdp(await websockets.connect(sp_ws_url, max_size=20 * 1024 * 1024))
        await sp_cdp.send("Runtime.enable")
        loaded = False
        for _ in range(40):
            loaded = await sp_cdp.eval_val("document.readyState === 'complete' && Boolean(document.getElementById('saveConnBtn'))")
            if loaded is True:
                break
            await asyncio.sleep(0.1)
        assert loaded is True

        # Connect REAL Side Panel -> REAL Background Worker -> REAL Hub via HMAC-SHA256!
        await sp_cdp.eval_val(
            f"""(() => {{
              document.getElementById('hubUrlInput').value = {hub_ws_url!r};
              document.getElementById('hubTokenInput').value = {hub_tok!r};
              document.getElementById('saveConnBtn').click();
              return true;
            }})()"""
        )
        for _ in range(60):
            if state.extension_ws is not None and len(state._tab_urls) > 0:
                break
            await asyncio.sleep(0.1)
        assert state.extension_ws is not None, "Real extension failed HMAC handshake with Hub!"
        assert state.extension_id == ext_id
        assert len(state._tab_urls) >= 1  # Real tab_state_sync populated O(1) cache!

        # 4. Find the real http://127.0.0.1:<site_port>/ tab via REAL browser_list_tabs!
        tabs_resp = await ipc.call_tool("browser_list_tabs", {})
        assert tabs_resp["ok"] is True
        site_tab = next(t for t in tabs_resp["result"]["tabs"] if f"127.0.0.1:{site_port}" in t["url"])
        site_tab_id = site_tab["id"]

        # 5. Run REAL browser_read_page -> verifies real isolated-world refs, real random-color tab group, and real cursor overlay!
        read_resp = await ipc.call_tool("browser_read_page", {"tab_id": site_tab_id})
        assert read_resp["ok"] is True
        snap = read_resp["result"]["snapshot"]
        assert "Search Box" in snap
        assert "Run Action" in snap

        import re
        q_ref = re.search(r"\[(ref_(?:f\d+_)?\d+)\][^\n]*Search Box", snap).group(1)
        go_ref = re.search(r"\[(ref_(?:f\d+_)?\d+)\][^\n]*Run Action", snap).group(1)

        # Verify REAL Chrome Tab Group ("Antigravity" with random palette color) was auto-created!
        tabs_after = await ipc.call_tool("browser_list_tabs", {})
        groups = tabs_after["result"].get("groups", [])
        assert any(g["title"] == "Antigravity" for g in groups), f"Expected Antigravity group, got {groups}"

        # 6. Run REAL browser_batch (type + click + scroll down with BOTH direction & delta_y=1200!)
        batch_resp = await ipc.call_tool(
            "browser_batch",
            {
                "tab_id": site_tab_id,
                "actions": [
                    {"tool": "browser_type_text", "args": {"ref_id": q_ref, "text": "real-cft-ok"}},
                    {"tool": "browser_click_ref", "args": {"ref_id": go_ref, "ref_label": "Run Action"}},
                    {"tool": "browser_scroll", "args": {"direction": "down", "delta_y": 1200}},
                ],
                "return_snapshot": True,
            },
        )
        assert batch_resp["ok"] is True
        assert batch_resp["result"]["steps_completed"] == 3
        scroll_step_res = batch_resp["result"]["steps"][2]["result"]
        assert scroll_step_res["scrolled"]["delta_y"] == 1200  # Must NOT crush delta_y to 600!
        assert scroll_step_res["moved_px"] >= 800, f"Expected real scroll >=800px, got {scroll_step_res}"
        assert scroll_step_res["scroll_height"] >= 2500

        # 6b. Verify multi-<article> feed extraction returns ALL 3 posts + visible_images >= 1!
        text_resp = await ipc.call_tool("browser_get_page_text", {"tab_id": site_tab_id})
        assert text_resp["ok"] is True
        page_txt = text_resp["result"]["text"]
        assert "status=clicked:real-cft-ok" in page_txt
        assert "Post One" in page_txt and "Post Two" in page_txt and "Post Three" in page_txt
        assert text_resp["result"]["visible_images"] >= 1
        assert "GLM benchmark chart" in page_txt

        # 6c. Verify REAL viewport, element-cropped, AND full_page=True tab image capture!
        import base64 as _b64, io as _io
        from PIL import Image as _Image

        shot_vp = await ipc.call_tool("browser_take_screenshot", {"tab_id": site_tab_id})
        assert shot_vp["ok"] is True
        img_vp = _Image.open(_io.BytesIO(_b64.b64decode(shot_vp["result"]["image_base64"])))
        assert img_vp.width >= 600 and img_vp.height >= 400

        shot_el = await ipc.call_tool("browser_take_screenshot", {"tab_id": site_tab_id, "selector": "#chart-img"})
        assert shot_el["ok"] is True
        img_el = _Image.open(_io.BytesIO(_b64.b64decode(shot_el["result"]["image_base64"])))
        assert img_el.width < img_vp.width and img_el.height < img_vp.height

        shot_full = await ipc.call_tool("browser_take_screenshot", {"tab_id": site_tab_id, "full_page": True})
        assert shot_full["ok"] is True
        img_full = _Image.open(_io.BytesIO(_b64.b64decode(shot_full["result"]["image_base64"])))
        assert img_full.height > img_vp.height * 2, f"Expected full_page taller than 2x viewport, got {img_full.size}"

        # 6c2. Verify scale=0.5 token-saving resize + save_to_disk=True (0600 file on disk)!
        shot_half = await ipc.call_tool(
            "browser_take_screenshot",
            {"tab_id": site_tab_id, "scale": 0.5, "save_to_disk": True},
        )
        assert shot_half["ok"] is True
        img_half = _Image.open(_io.BytesIO(_b64.b64decode(shot_half["result"]["image_base64"])))
        assert img_half.width <= int(img_vp.width * 0.6), f"Expected scaled width ~50%, got {img_half.size} vs {img_vp.size}"
        saved_shot = Path(shot_half["result"]["saved_path"])
        assert saved_shot.exists() and saved_shot.stat().st_size > 200
        assert (saved_shot.stat().st_mode & 0o777) == 0o600

        # 6c3. Verify REAL browser_upload_image into BOTH <input type="file"> AND drag-and-drop #dropzone!
        read_fresh = await ipc.call_tool(
            "browser_read_page",
            {"tab_id": site_tab_id, "viewport_only": False, "snapshot_mode": "full"},
        )
        assert read_fresh["ok"] is True
        upload_ref = re.search(r"\[(ref_(?:f\d+_)?\d+)\][^\n]*Image Upload", read_fresh["result"]["snapshot"]).group(1)
        up_input = await ipc.call_tool(
            "browser_upload_image",
            {"tab_id": site_tab_id, "ref_id": upload_ref, "filename": "captured.jpg"},
        )
        assert up_input["ok"] is True
        assert up_input["result"]["mode"] == "file_input"
        assert up_input["result"]["files_count"] == 1

        # Verify dropzone by CSS coordinates of #dropzone
        dz_pt = await ipc.call_tool("browser_scroll", {"tab_id": site_tab_id, "direction": "up", "delta_y": 2000})
        assert dz_pt["ok"] is True
        # Grab dropzone center from page via browser_find_elements / isolate check in SW
        dz_rect = await sw_cdp.eval_val(
            f"""(async () => {{
              const r = await chrome.scripting.executeScript({{
                target: {{ tabId: {site_tab_id} }},
                func: () => {{
                  const b = document.getElementById('dropzone').getBoundingClientRect();
                  return {{ x: Math.round(b.left + b.width / 2), y: Math.round(b.top + b.height / 2) }};
                }}
              }});
              return r[0].result;
            }})()"""
        )
        up_drop = await ipc.call_tool(
            "browser_upload_image",
            {
                "tab_id": site_tab_id,
                "x": dz_rect["x"],
                "y": dz_rect["y"],
                "coordinate_space": "css_pixels",
                "filename": "chart.jpg",
            },
        )
        assert up_drop["ok"] is True
        assert up_drop["result"]["mode"] == "dropzone"
        dropped_meta = await sw_cdp.eval_val(
            f"""(async () => {{
              const r = await chrome.scripting.executeScript({{
                target: {{ tabId: {site_tab_id} }},
                func: () => document.getElementById('dropzone').dataset.dropped || ''
              }});
              return r[0].result;
            }})()"""
        )
        assert dropped_meta.startswith("chart.jpg:image/jpeg:"), f"Dropzone did not receive real File: {dropped_meta!r}"

        # 6c4. Verify REAL browser_read_console(pattern=..., clear=True) & browser_read_network(clear=True)
        # AND C7: zero duplicate unfenced raw `entries` array (only nonce-fenced `fenced_summary`)!
        con_filtered = await ipc.call_tool(
            "browser_read_console",
            {"tab_id": site_tab_id, "pattern": "AGY_MATCH_TOKEN_\\d+", "clear": True},
        )
        assert con_filtered["ok"] is True
        assert "entries" not in con_filtered["result"], "Unfenced raw console entries must be omitted"
        con_fenced = con_filtered["result"]["fenced_summary"]
        assert con_fenced.startswith("<untrusted_web_content")
        assert "AGY_MATCH_TOKEN_123" in con_fenced, f"Missing regex match in {con_fenced}"
        assert "UNRELATED_NOISE" not in con_fenced
        con_after_clear = await ipc.call_tool("browser_read_console", {"tab_id": site_tab_id})
        assert con_after_clear["result"]["count"] == 0

        net_res = await ipc.call_tool("browser_read_network", {"tab_id": site_tab_id, "clear": True})
        assert net_res["ok"] is True
        assert "entries" not in net_res["result"], "Unfenced raw network entries must be omitted"
        assert net_res["result"]["count"] >= 1
        assert net_res["result"]["fenced_summary"].startswith("<untrusted_web_content")
        net_after_clear = await ipc.call_tool("browser_read_network", {"tab_id": site_tab_id})
        assert net_after_clear["result"]["count"] == 0

        # 6c4b. H1 Hard Security Floor: password typing MUST stay blocked even in unattended mode!
        pwd_ref = re.search(r"\[(ref_(?:f\d+_)?\d+)\][^\n]*Secret Password", read_fresh["result"]["snapshot"]).group(1)
        pwd_block = await ipc.call_tool(
            "browser_type_text",
            {"tab_id": site_tab_id, "ref_id": pwd_ref, "text": "ShouldNeverType"},
        )
        assert pwd_block["ok"] is False
        assert "password" in pwd_block["error"].lower()

        # 6c5. Verify REAL annotated GIF recording (click ring + caption + progress bar + clear)!
        rec_s = await ipc.call_tool("browser_recording", {"action": "start"})
        assert rec_s["ok"] is True
        click_rec = await ipc.call_tool(
            "browser_click_ref",
            {"tab_id": site_tab_id, "ref_id": go_ref, "action_summary": "Clicks Run Action button"},
        )
        assert click_rec["ok"] is True
        rec_e = await ipc.call_tool(
            "browser_recording",
            {"action": "export", "filename_prefix": "real_cft", "annotate": True, "quality": 12},
        )
        assert rec_e["ok"] is True and rec_e["result"]["annotated"] is True
        assert Path(rec_e["result"]["path"]).read_bytes().startswith(b"GIF89a")
        rec_c = await ipc.call_tool("browser_recording", {"action": "clear"})
        assert rec_c["result"]["frames"] == 0
        await ipc.call_tool("browser_recording", {"action": "stop"})

        # 6c6. Verify REAL Multi-Tab Group Awareness (2 tabs in Antigravity group -> Side Panel badge shows "2 tabs in group")!
        tab2_id = await sw_cdp.eval_val(
            f"""(async () => {{
              const t2 = await chrome.tabs.create({{ url: 'http://127.0.0.1:{site_port}/?tab=2', active: false }});
              const groups = await chrome.tabGroups.query({{ title: 'Antigravity' }});
              if (groups.length > 0) await chrome.tabs.group({{ tabIds: [t2.id], groupId: groups[0].id }});
              return t2.id;
            }})()"""
        )
        badge_txt = ""
        for _ in range(30):
            badge_txt = str(await sp_cdp.eval_val("document.getElementById('groupTabsBadge').textContent.trim()") or "")
            if "2 tabs" in badge_txt:
                break
            await asyncio.sleep(0.1)
        assert "2 tabs in group" in badge_txt, f"Expected multi-tab group badge, got {badge_txt!r}"
        chip_count = int(await sp_cdp.eval_val("document.querySelectorAll('#sessionTabRail .tab-chip').length") or 0)
        assert chip_count == 2, f"Expected 2 interactive tab chips in real Side Panel, got {chip_count}"
        dot_visible = bool(await sp_cdp.eval_val("!document.getElementById('sessionGroupDot').classList.contains('hidden')"))
        assert dot_visible is True, "Expected colored sessionGroupDot visible for active tab group"
        # Verify real MV3 Side Panel tab-group scoping: enabled on grouped tab, disabled globally & on unrelated ungrouped tab!
        sp_scope = await sw_cdp.eval_val(
            f"""(async () => {{
              const globalOpts = await chrome.sidePanel.getOptions({{}});
              const groupedOpts = await chrome.sidePanel.getOptions({{ tabId: {site_tab_id} }});
              const unrelated = await chrome.tabs.create({{ url: 'http://127.0.0.1:{site_port}/?unrelated=1', active: false }});
              await new Promise(r => setTimeout(r, 150));
              const unrelatedOpts = await chrome.sidePanel.getOptions({{ tabId: unrelated.id }});
              await chrome.tabs.remove(unrelated.id);
              return {{
                globalEnabled: Boolean(globalOpts?.enabled),
                groupedEnabled: Boolean(groupedOpts?.enabled),
                unrelatedEnabled: Boolean(unrelatedOpts?.enabled),
              }};
            }})()"""
        )
        assert sp_scope["globalEnabled"] is False, f"Global Side Panel must be disabled: {sp_scope}"
        assert sp_scope["groupedEnabled"] is True, f"Grouped session tab must enable Side Panel: {sp_scope}"
        assert sp_scope["unrelatedEnabled"] is False, f"Unrelated ungrouped tab must NOT inherit Side Panel: {sp_scope}"
        await sw_cdp.eval_val(f"chrome.tabs.remove({tab2_id})")
        await asyncio.sleep(0.15)

        # 6c7. Verify REAL Scheduled Tasks (chrome.alarms) & Teach-by-Doing Workflow Recorder (password redacted!)
        await sw_cdp.eval_val(f"chrome.tabs.update({site_tab_id}, {{ active: true }})")
        await asyncio.sleep(0.15)
        await sp_cdp.eval_val("document.querySelector('[data-tab=\"workflows\"]').click(); true")
        await asyncio.sleep(0.15)

        # Create real hourly schedule -> verify real Chrome alarm is registered -> delete cleans alarm
        await sp_cdp.eval_val(
            """(() => {
              document.getElementById('schedNameInput').value = 'Hourly Triage';
              document.getElementById('schedPromptInput').value = '/debug';
              document.getElementById('schedCadenceSelect').value = 'hourly';
              document.getElementById('addSchedBtn').click();
              return true;
            })()"""
        )
        sched_alarm = None
        for _ in range(25):
            sched_alarm = await sw_cdp.eval_val(
                "(async () => (await chrome.alarms.getAll()).find(a => a.name.startsWith('sched:')) || null)()"
            )
            if sched_alarm:
                break
            await asyncio.sleep(0.1)
        assert sched_alarm is not None and sched_alarm["periodInMinutes"] == 60, f"Missing chrome.alarm: {sched_alarm}"

        await sp_cdp.eval_val("document.querySelector('#schedList .history-del').click(); true")
        await asyncio.sleep(0.2)
        sched_alarm_after = await sw_cdp.eval_val(
            "(async () => (await chrome.alarms.getAll()).find(a => a.name.startsWith('sched:')) || null)()"
        )
        assert sched_alarm_after is None

        # Start real Teach-by-Doing Workflow Recording -> perform REAL trusted CDP input (fill text + password + click) -> Stop & Save /recorded-demo
        await sp_cdp.eval_val(
            """(() => {
              document.getElementById('wfNameInput').value = 'recorded-demo';
              document.getElementById('wfToggleBtn').click();
              return true;
            })()"""
        )
        await asyncio.sleep(0.25)
        await sw_cdp.eval_val(
            f"""(async () => {{
              const tabId = {site_tab_id};
              // 1. Verify untrusted synthetic JS events are IGNORED by workflow recorder (H9)
              await chrome.scripting.executeScript({{
                target: {{ tabId }},
                func: () => {{
                  const q = document.getElementById('q');
                  q.value = 'SYNTHETIC_FAKE_INJECTION';
                  q.dispatchEvent(new Event('change', {{ bubbles: true }}));
                  q.value = '';
                }}
              }});
              // 2. Dispatch REAL trusted browser input via chrome.debugger CDP!
              const coordsRes = await chrome.scripting.executeScript({{
                target: {{ tabId }},
                func: () => {{
                  window.scrollTo(0, 0);
                  const rectOf = (id) => {{
                    const r = document.getElementById(id).getBoundingClientRect();
                    return {{ x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2) }};
                  }};
                  return {{ q: rectOf('q'), pwd: rectOf('pwd-field'), go: rectOf('go') }};
                }}
              }});
              const pts = coordsRes[0].result;
              const clickPt = async (pt) => {{
                await chrome.debugger.sendCommand({{ tabId }}, 'Input.dispatchMouseEvent', {{ type: 'mouseMoved', x: pt.x, y: pt.y }});
                await chrome.debugger.sendCommand({{ tabId }}, 'Input.dispatchMouseEvent', {{ type: 'mousePressed', x: pt.x, y: pt.y, button: 'left', buttons: 1, clickCount: 1 }});
                await chrome.debugger.sendCommand({{ tabId }}, 'Input.dispatchMouseEvent', {{ type: 'mouseReleased', x: pt.x, y: pt.y, button: 'left', buttons: 0, clickCount: 1 }});
              }};
              await clickPt(pts.q);
              await chrome.debugger.sendCommand({{ tabId }}, 'Input.insertText', {{ text: 'demo-query' }});
              await clickPt(pts.pwd);
              await chrome.debugger.sendCommand({{ tabId }}, 'Input.insertText', {{ text: 'SuperSecretPass99' }});
              await clickPt(pts.go);
              return true;
            }})()"""
        )
        await asyncio.sleep(0.35)
        await sp_cdp.eval_val("document.getElementById('wfToggleBtn').click(); true")
        await asyncio.sleep(0.25)
        saved_shortcuts = await sw_cdp.eval_val(
            "(async () => (await chrome.storage.local.get(['shortcuts'])).shortcuts || [])()"
        )
        rec_sc = next((s for s in saved_shortcuts if s["name"] == "recorded-demo"), None)
        assert rec_sc is not None, f"Recorded shortcut missing in chrome.storage.local: {saved_shortcuts}"
        assert "SYNTHETIC_FAKE_INJECTION" not in rec_sc["prompt"], "Untrusted synthetic DOM event leaked into recorder!"
        assert "demo-query" in rec_sc["prompt"]
        assert "SuperSecretPass99" not in rec_sc["prompt"], "PASSWORD LEAKED INTO WORKFLOW SHORTCUT!"
        assert "manually" in rec_sc["prompt"].lower()
        assert any(s["name"] == "inspect" for s in saved_shortcuts), "Built-in /inspect shortcut must be preserved!"
        await sp_cdp.eval_val("document.querySelector('#view-workflows .back-chat-btn').click(); true")
        await asyncio.sleep(0.1)

        # 6d. Verify 1-click Camera (#snapTabBtn) in REAL Side Panel attaches live tab thumbnail!
        await sw_cdp.eval_val(f"chrome.tabs.update({site_tab_id}, {{ active: true }})")
        await asyncio.sleep(0.15)
        await sp_cdp.eval_val("document.getElementById('snapTabBtn').click(); true")
        attached_ok = False
        for _ in range(30):
            attached_ok = await sp_cdp.eval_val(
                "(() => { const img = document.getElementById('attachPreviewImg'); "
                "return !document.getElementById('attachPreviewBar').classList.contains('hidden') && "
                "(img.src.startsWith('blob:') || img.src.startsWith('data:image/')) && img.naturalWidth > 0; })()"
            )
            if attached_ok:
                break
            await asyncio.sleep(0.1)
        assert attached_ok is True, "Camera button failed to attach live tab screenshot preview!"
        await sp_cdp.eval_val("document.getElementById('clearAttachBtn').click(); true")

        # 7. Verify REAL Side Panel hides #attachBtn on chrome://extensions (NEVER lets user hit chrome: error!)
        await sw_cdp.eval_val("chrome.tabs.create({ url: 'chrome://extensions', active: true })")
        await asyncio.sleep(0.35)
        attach_hidden_on_chrome = await sp_cdp.eval_val(
            "document.getElementById('attachBtn').classList.contains('hidden')"
        )
        assert attach_hidden_on_chrome is True

        # Switch back to real http:// tab -> #attachBtn becomes visible cleanly!
        await sw_cdp.eval_val(f"chrome.tabs.update({site_tab_id}, {{ active: true }})")
        await asyncio.sleep(0.25)
        attach_visible_on_web = await sp_cdp.eval_val(
            "!document.getElementById('attachBtn').classList.contains('hidden')"
        )
        assert attach_visible_on_web is True

        # 8. REAL Past Chats History + visible "+ New" test inside REAL chrome-extension:// storage!
        new_btn_text = await sp_cdp.eval_val("document.getElementById('newChatBtn').textContent.trim()")
        assert new_btn_text == "New"

        # Seed two realistic saved conversations directly via real background chrome.storage.local
        # and trigger a real `chat_send` + `clear_chat` + `load_chat` + `delete_chat` cycle!
        await sp_cdp.eval_val(
            """(() => {
              document.getElementById('promptInput').value = 'First saved chat about Wan 2.2';
              document.getElementById('chatForm').requestSubmit();
              return true;
            })()"""
        )
        await asyncio.sleep(0.25)
        # Click "+ New" -> archives First chat in History and resets to clean welcome view!
        await sp_cdp.eval_val("document.getElementById('newChatBtn').click(); true")
        await asyncio.sleep(0.25)
        empty_visible_after_new = await sp_cdp.eval_val(
            "!document.getElementById('emptyState').classList.contains('hidden')"
        )
        assert empty_visible_after_new is True

        # Open Past Chats History view -> verify First saved chat survived "+ New" AND persisted to Hub chats.json (0600)!
        chats_file = cfg.runtime_dir / "chats.json"
        assert chats_file.exists(), "Hub failed to persist chats.json on chat_send!"
        assert (chats_file.stat().st_mode & 0o777) == 0o600
        await sp_cdp.eval_val("document.querySelector('[data-tab=\"history\"]').click(); true")
        await asyncio.sleep(0.25)
        hist_titles = await sp_cdp.eval_val(
            "[...document.querySelectorAll('#historyList .history-title')].map(e => e.textContent)"
        )
        assert any("Wan 2.2" in t for t in hist_titles), f"Expected saved chat in history, got {hist_titles}"

        # Simulate full Side Panel reload -> Past Chats MUST still load from Hub chats.json with zero race!
        await sp_cdp.eval_val("location.reload(); true")
        await asyncio.sleep(0.5)
        for _ in range(30):
            ready = await sp_cdp.eval_val("document.readyState === 'complete' && Boolean(document.getElementById('historyList'))")
            if ready:
                break
            await asyncio.sleep(0.1)
        await sp_cdp.eval_val("document.querySelector('[data-tab=\"history\"]').click(); true")
        await asyncio.sleep(0.35)
        hist_titles_after_reload = await sp_cdp.eval_val(
            "[...document.querySelectorAll('#historyList .history-title')].map(e => e.textContent)"
        )
        assert any("Wan 2.2" in t for t in hist_titles_after_reload), (
            f"Expected saved chat to survive Side Panel reload, got {hist_titles_after_reload}"
        )

        # Click the saved chat -> switches back to Chat view & restores the prompt from Hub!
        await sp_cdp.eval_val("document.querySelector('#historyList .history-item').click(); true")
        await asyncio.sleep(0.35)
        restored_msgs = await sp_cdp.eval_val(
            "[...document.querySelectorAll('#messages .msg.user')].map(e => e.textContent)"
        )
        assert any("Wan 2.2" in m for m in restored_msgs), f"Expected restored message, got {restored_msgs}"

        # Open History and delete the chat -> verifies clean persistence cleanup on BOTH Extension & Hub!
        await sp_cdp.eval_val("document.querySelector('[data-tab=\"history\"]').click(); true")
        await asyncio.sleep(0.2)
        await sp_cdp.eval_val("document.querySelector('#historyList .history-del').click(); true")
        await asyncio.sleep(0.25)
        remaining_hist = await sp_cdp.eval_val("document.querySelectorAll('#historyList .history-item').length")
        assert remaining_hist == 0
        assert state.chat_store.list_summaries() == []
        await sp_cdp.eval_val("document.querySelector('#view-history .back-chat-btn').click(); true")
        await asyncio.sleep(0.1)

        # 8b. REAL Steps Drawer Toggle & Scrollability Regression Test (20+ steps must NEVER squish/stick!)
        await sp_cdp.send(
            "Emulation.setDeviceMetricsOverride",
            {"width": 420, "height": 680, "deviceScaleFactor": 1, "mobile": False},
        )
        # Seed a real 22-step conversation via Hub chat_store, load it in Side Panel, expand Show steps, and scroll!
        long_steps = [
            {
                "tool_name": "browser_get_page_text",
                "state": "DONE",
                "step_index": i + 1,
                "duration_seconds": 0.4,
                "parameters": {"tab_id": site_tab_id, "step": i + 1},
            }
            for i in range(22)
        ]
        long_rec = state.chat_store.record_user_message(
            prompt="Inspect TradingView 22 steps",
            display_prompt="Inspect TradingView 22 steps",
            active_tab_url="https://www.tradingview.com/chart/",
            new_conversation=True,
        )
        for st in long_steps:
            state.chat_store.record_tool_step(st)
        state.chat_store.record_assistant_result(
            "## Summary\n" + "\n".join(f"- Level {i}: 80,{i:02d}0" for i in range(1, 20)),
            conversation_id="conv-steps-scroll-test",
        )
        await sp_cdp.eval_val("document.querySelector('[data-tab=\"history\"]').click(); true")
        await asyncio.sleep(0.3)
        await sp_cdp.eval_val("document.querySelector('#historyList .history-item').click(); true")
        await asyncio.sleep(0.35)

        toggle_before = await sp_cdp.eval_val(
            "document.querySelector('.steps-group .steps-toggle-pill')?.textContent?.trim() || ''"
        )
        assert "Show steps" in toggle_before, f"Missing Show steps toggle pill: {toggle_before!r}"

        # Click summary to expand steps -> verify pill flips to Hide steps & steps-list is ACTUALLY scrollable!
        await sp_cdp.eval_val("document.querySelector('.steps-group > summary').click(); true")
        await asyncio.sleep(0.15)
        scroll_check = await sp_cdp.eval_val(
            """(() => {
              const grp = document.querySelector('.steps-group');
              const list = grp.querySelector('.steps-list');
              const msgs = document.getElementById('messages');
              const pill = grp.querySelector('.steps-toggle-pill')?.textContent?.trim() || '';
              list.scrollTop = 220;
              const listMoved = list.scrollTop;
              msgs.scrollTop = 0;
              const msgsTop = msgs.scrollTop;
              msgs.scrollTop = 200;
              const msgsMoved = msgs.scrollTop;
              return {
                open: grp.open,
                pill,
                grpHeight: Math.round(grp.getBoundingClientRect().height),
                listScrollHeight: list.scrollHeight,
                listClientHeight: list.clientHeight,
                listMoved,
                msgsScrollHeight: msgs.scrollHeight,
                msgsClientHeight: msgs.clientHeight,
                msgsTop,
                msgsMoved,
              };
            })()"""
        )
        assert scroll_check["open"] is True
        assert "Hide steps" in scroll_check["pill"]
        assert scroll_check["grpHeight"] >= 200, f"steps-group was squished by flexbox: {scroll_check}"
        assert scroll_check["listMoved"] >= 100, f"steps-list failed to scroll: {scroll_check}"
        assert scroll_check["msgsMoved"] >= 50, f"messages canvas failed to scroll: {scroll_check}"

        # Click Hide steps -> collapses cleanly back to Show steps
        await sp_cdp.eval_val("document.querySelector('.steps-group > summary').click(); true")
        await asyncio.sleep(0.1)
        toggle_after = await sp_cdp.eval_val(
            "({ open: document.querySelector('.steps-group').open, pill: document.querySelector('.steps-toggle-pill')?.textContent?.trim() })"
        )
        assert toggle_after["open"] is False and "Show steps" in toggle_after["pill"]
        # Clean up test chat from store
        state.chat_store.delete_chat(long_rec["id"])

        # 8c. REAL UI/UX Overhaul & Audit Regression Checks: theme toggle, 4 mode cards (incl. balanced),
        #     320px active topbar (with Stop + REC visible!) & 360px zero horizontal overflow!
        await sp_cdp.send(
            "Emulation.setDeviceMetricsOverride",
            {"width": 320, "height": 680, "deviceScaleFactor": 1, "mobile": False},
        )
        await asyncio.sleep(0.1)
        narrow_320 = await sp_cdp.eval_val(
            """(() => {
              const stop = document.getElementById('stopBtn');
              const rec = document.getElementById('recBadge');
              const prevStop = stop.classList.contains('hidden');
              const prevRec = rec.classList.contains('hidden');
              stop.classList.remove('hidden');
              rec.classList.remove('hidden');
              const scrollW = document.documentElement.scrollWidth;
              const stopRect = stop.getBoundingClientRect();
              if (prevStop) stop.classList.add('hidden');
              if (prevRec) rec.classList.add('hidden');
              return { scrollW, stopRight: Math.round(stopRect.right), stopWidth: Math.round(stopRect.width) };
            })()"""
        )
        assert narrow_320["scrollW"] <= 320, f"Side Panel overflowed at 320px: {narrow_320}"
        assert narrow_320["stopRight"] <= 320 and narrow_320["stopWidth"] >= 28, (
            f"Kill Switch Stop button clipped at 320px: {narrow_320}"
        )

        await sp_cdp.send(
            "Emulation.setDeviceMetricsOverride",
            {"width": 360, "height": 680, "deviceScaleFactor": 1, "mobile": False},
        )
        await asyncio.sleep(0.1)
        overflow_360 = await sp_cdp.eval_val("document.documentElement.scrollWidth <= 360")
        assert overflow_360 is True, "Side Panel overflowed horizontally at 360px!"

        await sp_cdp.eval_val("document.querySelector('[data-tab=\"settings\"]').click(); true")
        await asyncio.sleep(0.15)
        mode_card_modes = await sp_cdp.eval_val(
            "[...document.querySelectorAll('#modeCards .mode-card')].map(e => e.dataset.mode)"
        )
        assert mode_card_modes == ["strict", "balanced", "autonomous", "unattended"]
        await sp_cdp.eval_val("document.querySelector('[data-theme-choice=\"light\"]').click(); true")
        await asyncio.sleep(0.15)
        light_bg = await sp_cdp.eval_val("getComputedStyle(document.body).backgroundColor")
        # UI redesign: the light theme background is now the neutral #fafafa (was warm #faf9f5)
        assert light_bg == "rgb(250, 250, 250)", f"Expected neutral light theme bg, got {light_bg}"
        await sp_cdp.eval_val("document.querySelector('[data-theme-choice=\"dark\"]').click(); true")
        await asyncio.sleep(0.15)
        dark_bg = await sp_cdp.eval_val("getComputedStyle(document.body).backgroundColor")
        assert dark_bg == "rgb(25, 25, 25)", f"Expected warm dark theme bg, got {dark_bg}"
        # Test visual mode card click -> updates Hub policy cleanly (including balanced!)
        await sp_cdp.eval_val("document.querySelector('.mode-card[data-mode=\"balanced\"]').click(); true")
        await wait_until(lambda: state.policy.mode.value == "balanced", timeout=3.0, desc="mode balanced")
        await sp_cdp.eval_val("document.querySelector('.mode-card[data-mode=\"strict\"]').click(); true")
        await wait_until(lambda: state.policy.mode.value == "strict", timeout=3.0, desc="mode strict")
        await sp_cdp.eval_val("document.querySelector('.mode-card[data-mode=\"unattended\"]').click(); true")
        await wait_until(lambda: state.policy.mode.value == "unattended", timeout=3.0, desc="mode unattended")
        await sp_cdp.eval_val("document.querySelector('#view-settings .back-chat-btn').click(); true")

        # 9. REAL Mic test inside REAL `chrome-extension://<real_id>/sidepanel.html`:
        #    Record ~1.2s fake mic stream -> send voice_transcribe over REAL Hub WS -> REAL Whisper!
        windows_before = await sw_cdp.eval_val("(async () => (await chrome.windows.getAll()).length)()")
        voice_errors_before = await sp_cdp.eval_val("document.querySelectorAll('.msg.error').length")
        await sp_cdp.eval_val("document.getElementById('micBtn').click(); true")
        await wait_until(
            lambda: sp_cdp.eval_val("document.getElementById('micBtn').classList.contains('listening')"),
            timeout=5.0,
            desc="MediaRecorder listening state",
        )
        # Allow MediaRecorder to capture >256 bytes of real audio frames before stopping
        await asyncio.sleep(1.1)

        # Stop recording -> triggers real WebSocket voice_transcribe -> Hub local Whisper!
        await sp_cdp.eval_val("document.getElementById('micBtn').click(); true")

        async def _voice_finished() -> str:
            txt = str(await sp_cdp.eval_val("document.getElementById('turnState').textContent") or "")
            return txt if (txt != "Transcribing..." and not txt.startswith("Listening")) else ""

        st_txt = await wait_until(_voice_finished, timeout=36.0, interval=0.15, desc="Whisper voice transcript")
        # Strictly reject false-green Whisper errors (ok: false appends .msg.error!)
        voice_errors_after = await sp_cdp.eval_val("document.querySelectorAll('.msg.error').length")
        assert voice_errors_after == voice_errors_before, (
            f"Voice transcription produced an error message in Side Panel (turnState={st_txt!r})"
        )
        assert st_txt in ("Idle", "No speech detected", "Mic recorded silence"), (
            f"Unexpected post-voice turnState={st_txt!r}"
        )
        voice_bar_hidden = await sp_cdp.eval_val(
            "document.getElementById('voiceBar').classList.contains('hidden')"
        )
        assert voice_bar_hidden is True, "Voice bar stayed open after transcription completed!"
        windows_after = await sw_cdp.eval_val("(async () => (await chrome.windows.getAll()).length)()")
        assert windows_after == windows_before, "Unexpected permission popup opened during real mic test!"
        assert sw_cdp.exceptions == [], f"Service Worker uncaught exceptions: {sw_cdp.exceptions}"
        assert sp_cdp.exceptions == [], f"Side Panel uncaught exceptions: {sp_cdp.exceptions}"
        assert sp_cdp.console_errors == [], f"Side Panel console errors: {sp_cdp.console_errors}"
    finally:
        await ipc._close_conn()
        if sp_cdp:
            await sp_cdp.close()
        if sw_cdp:
            await sw_cdp.close()
        chrome_proc.terminate()
        try:
            chrome_proc.wait(timeout=5)
        except Exception:
            chrome_proc.kill()
        hub_server.should_exit = True
        await hub_task
        httpd.shutdown()
        httpd.server_close()
        shutil.rmtree(profile_dir, ignore_errors=True)
