"""Real Chrome for Testing + real unpacked extension + real Hub, for click-guard live tests.

Every run uses a private temp profile, an explicit free Hub port and explicit config/runtime
dirs under the given work dir. Nothing touches a user profile or a running Hub.
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest
import uvicorn
import websockets

from hub.config import HubConfig
from hub.mcp_server import HubIpcClient
from hub.protocol import ApprovalDecisionMsg, PolicyUpdateMsg
from hub.server import create_app
from tests._helpers import free_port

PROJECT_ROOT = Path(__file__).resolve().parent.parent
EXTENSION_DIR = PROJECT_ROOT / "extension"


def find_chrome_for_testing() -> str | None:
    env_bin = os.environ.get("CHROME_FOR_TESTING_BIN")
    if env_bin:
        p = Path(env_bin).expanduser()
        if p.exists() and os.access(p, os.X_OK):
            return str(p)
    home = Path.home()
    mac_app = "Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing"
    candidates: list[Path] = [
        # macOS (Apple Silicon & Intel) Chrome for Testing caches
        *sorted((home / ".cache" / "chrome-for-testing").glob(f"**/chrome-mac-arm64/{mac_app}"), reverse=True),
        *sorted((home / ".cache" / "chrome-for-testing").glob(f"**/chrome-mac-x64/{mac_app}"), reverse=True),
        *sorted((home / ".cache" / "puppeteer" / "chrome").glob(f"*/chrome-mac-arm64/{mac_app}"), reverse=True),
        *sorted((home / ".cache" / "puppeteer" / "chrome").glob(f"*/chrome-mac-x64/{mac_app}"), reverse=True),
        *sorted((home / ".cache" / "ms-playwright").glob(f"chromium-*/chrome-mac*/{mac_app}"), reverse=True),
        # Linux Chrome for Testing caches
        home / ".cache" / "chrome-for-testing" / "chrome-linux64" / "chrome",
        *sorted((home / ".cache" / "puppeteer" / "chrome").glob("*/chrome-linux64/chrome"), reverse=True),
    ]
    for p in candidates:
        if p.exists() and os.access(p, os.X_OK):
            return str(p)
    return None


def require_chrome_for_testing() -> str:
    """Return the Chrome for Testing binary path, or fail/skip per REQUIRE_LIVE_CHROME."""
    chrome_bin = find_chrome_for_testing()
    if chrome_bin:
        return chrome_bin
    msg = (
        "Chrome for Testing binary not found. Install isolated CfT with: "
        "npx --yes @puppeteer/browsers install chrome@stable --path ~/.cache/puppeteer"
    )
    if os.environ.get("REQUIRE_LIVE_CHROME") == "1":
        pytest.fail(msg)
    pytest.skip(msg)


def start_http_server(routes: dict[str, str]) -> tuple[ThreadingHTTPServer, int]:
    """Serve ``{path: html}`` on a free loopback port."""

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = routes.get(self.path.split("?")[0])
            raw = (body if body is not None else "not found").encode("utf-8")
            self.send_response(200 if body is not None else 404)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", free_port()), _Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, httpd.server_address[1]


class MiniCdp:
    def __init__(self, ws: Any) -> None:
        self.ws = ws
        self._id = 0
        self._pending: dict[int, asyncio.Future[dict[str, Any]]] = {}
        self._reader = asyncio.create_task(self._loop())

    async def _loop(self) -> None:
        try:
            async for raw in self.ws:
                msg = json.loads(raw)
                fut = self._pending.pop(msg.get("id"), None) if "id" in msg else None
                if fut and not fut.done():
                    fut.set_result(msg)
        except Exception:
            pass

    async def send(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._id += 1
        cid = self._id
        fut: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
        self._pending[cid] = fut
        await self.ws.send(json.dumps({"id": cid, "method": method, "params": params or {}}))
        res = await asyncio.wait_for(fut, timeout=20.0)
        if "error" in res:
            raise RuntimeError(f"CDP {method} failed: {res['error']}")
        return res.get("result") or {}

    async def eval_val(self, expr: str) -> Any:
        res = await self.send("Runtime.evaluate", {"expression": expr, "returnByValue": True, "awaitPromise": True})
        if res.get("exceptionDetails"):
            raise RuntimeError(f"JS exception: {res['exceptionDetails']}")
        return res.get("result", {}).get("value")

    async def close(self) -> None:
        self._reader.cancel()
        try:
            await self.ws.close()
        except Exception:
            pass


async def _until(pred: Any, timeout: float = 10.0, interval: float = 0.05) -> bool:
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    while loop.time() < end:
        if pred():
            return True
        await asyncio.sleep(interval)
    return bool(pred())


class LiveSession:
    """Starts Hub + Chrome (unpacked extension) + side panel, paired over the real WebSocket."""

    def __init__(
        self, *, work_dir: Path, initial_url: str, policy_mode: str, chrome_bin: str,
        local_network_allowlist: tuple[str, ...] | None = None,
        extra_chrome_args: tuple[str, ...] = (),
        headless: bool = True,
        sidepanel_background: bool = False,
    ) -> None:
        self.work_dir = work_dir
        self.extra_chrome_args = tuple(extra_chrome_args)
        self.headless = headless
        self.sidepanel_background = sidepanel_background
        # W1_POLICY (M10): local addresses ask, or are blocked in unattended mode, unless the exact
        # host:port is on local_network_allowlist. The fixture server is allowed the way a user would.
        if local_network_allowlist is None:
            netloc = urlsplit(initial_url).netloc
            local_network_allowlist = (netloc,) if netloc else ()
        self.local_network_allowlist = tuple(local_network_allowlist)
        self.initial_url = initial_url
        self.policy_mode = policy_mode
        self.chrome_bin = chrome_bin
        self.state: Any = None
        self.cfg: HubConfig | None = None
        self.ext_id: str | None = None
        self.cdp_port: int = 0
        self.ipc: HubIpcClient | None = None
        self._extra_ipcs: list[HubIpcClient] = []
        self.sw_cdp: MiniCdp | None = None
        self.sp_cdp: MiniCdp | None = None
        self.ui_events: list[dict[str, Any]] = []
        self.invokes: list[dict[str, Any]] = []
        self._server: uvicorn.Server | None = None
        self._task: asyncio.Task[Any] | None = None
        self._chrome: subprocess.Popen[Any] | None = None
        self._env_backup: dict[str, str | None] = {}

    async def __aenter__(self) -> "LiveSession":
        tmp = Path(tempfile.mkdtemp(prefix="clickguard_", dir=str(self.work_dir)))
        hub_port, cdp_port = free_port(), free_port()
        self.cdp_port = cdp_port
        cfg = HubConfig(
            host="127.0.0.1",
            port=hub_port,
            config_dir=tmp / "conf",
            runtime_dir=tmp / "run",
            allowed_extension_ids=(),
            allow_unpacked_extension_origin=True,
            approval_timeout_seconds=20,
            agy_binary="nonexistent-test-agy-binary",
            local_network_allowlist=self.local_network_allowlist,
        )
        self.cfg = cfg
        for key, val in (
            ("AGY_CHROME_CONFIG_DIR", str(cfg.config_dir)),
            ("AGY_CHROME_RUNTIME_DIR", str(cfg.runtime_dir)),
            ("AGY_CHROME_SOCKET", str(cfg.socket_path)),
        ):
            self._env_backup[key] = os.environ.get(key)
            os.environ[key] = val
        app, self.state = create_app(cfg)
        self.state.apply_policy_update(PolicyUpdateMsg(mode=self.policy_mode))

        orig_broadcast = self.state.broadcast_to_ui

        async def _spy_broadcast(payload: dict[str, Any]) -> None:
            self.ui_events.append(payload)
            await orig_broadcast(payload)

        self.state.broadcast_to_ui = _spy_broadcast

        self._server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=hub_port, log_level="warning"))
        self._task = asyncio.create_task(self._server.serve())
        assert await _until(lambda: self._server.started, 10.0), "Hub failed to start"

        profile = tmp / "profile"
        profile.mkdir()
        chrome_args = [
            self.chrome_bin,
            *(["--headless=new"] if self.headless else []),
            "--no-sandbox",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            "--no-first-run",
            "--no-default-browser-check",
            f"--user-data-dir={profile}",
            f"--remote-debugging-port={cdp_port}",
            f"--disable-extensions-except={EXTENSION_DIR}",
            f"--load-extension={EXTENSION_DIR}",
            "--window-size=1280,860",
            *self.extra_chrome_args,
            self.initial_url,
        ]
        self._chrome = subprocess.Popen(
            chrome_args,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        ext_id = None
        async with httpx.AsyncClient(trust_env=False) as client:
            for _ in range(120):
                try:
                    targets = (await client.get(f"http://127.0.0.1:{cdp_port}/json/list", timeout=1.0)).json()
                except Exception:
                    targets = []
                for t in targets:
                    url = str(t.get("url", ""))
                    if t.get("type") == "service_worker" and url.startswith("chrome-extension://") and url.endswith("/background.js"):
                        probe = MiniCdp(await websockets.connect(t["webSocketDebuggerUrl"], max_size=20 * 1024 * 1024))
                        try:
                            if await probe.eval_val("chrome.runtime?.getManifest?.()?.name || ''") == "Antigravity in Chrome":
                                ext_id, self.sw_cdp = url.split("/")[2], probe
                        except Exception:
                            pass
                        if self.sw_cdp is not probe:
                            await probe.close()
                if self.sw_cdp is not None:
                    break
                await asyncio.sleep(0.15)
            assert self.sw_cdp is not None and ext_id, "extension service worker did not boot"
            self.ext_id = ext_id
            ver = (await client.get(f"http://127.0.0.1:{cdp_port}/json/version", timeout=2.0)).json()
            browser = MiniCdp(await websockets.connect(ver["webSocketDebuggerUrl"], max_size=20 * 1024 * 1024))
            try:
                target_params: dict[str, Any] = {"url": f"chrome-extension://{ext_id}/sidepanel.html"}
                if self.sidepanel_background:
                    target_params["background"] = True
                await browser.send("Target.createTarget", target_params)
            finally:
                await browser.close()
            sp_url = None
            for _ in range(60):
                for t in (await client.get(f"http://127.0.0.1:{cdp_port}/json/list", timeout=1.0)).json():
                    if t.get("type") == "page" and f"chrome-extension://{ext_id}/sidepanel.html" in str(t.get("url", "")):
                        sp_url = t.get("webSocketDebuggerUrl")
                if sp_url:
                    break
                await asyncio.sleep(0.1)
        assert sp_url, "side panel did not open"
        self.sp_cdp = MiniCdp(await websockets.connect(sp_url, max_size=20 * 1024 * 1024))
        for _ in range(60):
            if await self.sp_cdp.eval_val("document.readyState === 'complete' && Boolean(document.getElementById('saveConnBtn'))"):
                break
            await asyncio.sleep(0.1)
        await self.sp_cdp.eval_val(
            f"""(() => {{
              document.getElementById('hubUrlInput').value = {f"ws://127.0.0.1:{hub_port}/ws/extension"!r};
              document.getElementById('hubTokenInput').value = {cfg.load_token()!r};
              document.getElementById('saveConnBtn').click();
              return true;
            }})()"""
        )
        assert await _until(lambda: self.state.extension_ws is not None and len(self.state._tab_urls) > 0, 15.0), (
            "extension did not pair with the Hub"
        )
        # Record every tool_invoke frame the Hub sends to the extension.
        ws = self.state.extension_ws
        orig_send = ws.send_json

        async def _spy_send(data: Any, *a: Any, **kw: Any) -> Any:
            if isinstance(data, dict) and data.get("type") == "tool_invoke":
                self.invokes.append(data)
            return await orig_send(data, *a, **kw)

        ws.send_json = _spy_send
        self.ipc = HubIpcClient(cfg)
        await asyncio.sleep(0.3)
        return self

    async def __aexit__(self, *exc: Any) -> None:
        for c in (self.sp_cdp, self.sw_cdp):
            if c is not None:
                await c.close()
        for ipc in [self.ipc, *self._extra_ipcs]:
            if ipc is not None:
                try:
                    await ipc._close_conn()
                except Exception:
                    pass
        self._extra_ipcs.clear()
        if self._chrome is not None:
            self._chrome.terminate()
            try:
                self._chrome.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._chrome.kill()
                self._chrome.wait(timeout=5)
        if self._server is not None:
            self._server.should_exit = True
        if self._task is not None:
            try:
                await asyncio.wait_for(self._task, timeout=8.0)
            except BaseException:
                pass
        for key, val in self._env_backup.items():
            if val is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = val

    async def set_mode(self, mode: str) -> None:
        snap = self.state.apply_policy_update(PolicyUpdateMsg(mode=mode))
        await self.state.broadcast_to_ui({"type": "policy_state", "policy": snap})
        await asyncio.sleep(0.15)

    async def tab_id(self, url_part: str) -> int:
        res = await self.ipc.call_tool("browser_list_tabs", {})
        return int(next(t["id"] for t in res["result"]["tabs"] if url_part in t["url"]))

    async def run_js(self, tab_id: int, func_src: str, world: str = "MAIN") -> Any:
        return await self.sw_cdp.eval_val(
            f"""(async () => {{
              const r = await chrome.scripting.executeScript({{ target: {{ tabId: {tab_id} }}, world: {world!r}, func: {func_src} }});
              return r?.[0]?.result;
            }})()"""
        )

    async def next_approval(self, start: int, timeout: float = 10.0) -> dict[str, Any]:
        def _found() -> bool:
            return any(e.get("type") == "approval_request" for e in self.ui_events[start:])

        assert await _until(_found, timeout), "no approval_request was broadcast"
        return next(e for e in self.ui_events[start:] if e.get("type") == "approval_request")

    def decide(self, req: dict[str, Any], decision: str) -> None:
        assert self.state.resolve_approval(
            ApprovalDecisionMsg(approval_id=req["approval_id"], decision=decision, host=req.get("host"))
        )

    def open_mcp_client(self, client_session: str) -> HubIpcClient:
        """Create an additional MCP IPC client with an explicit client_session identifier."""
        assert self.cfg is not None, "LiveSession is not started"
        client = HubIpcClient(self.cfg)
        client.client_session = client_session
        self._extra_ipcs.append(client)
        return client

    async def get_window_and_tab_state(self) -> dict[str, Any]:
        """Inspect live Chrome windows, active tabs per window, tab groups, and tabs via SW CDP."""
        assert self.sw_cdp is not None
        return await self.sw_cdp.eval_val(
            """(async () => {
              const wins = await chrome.windows.getAll({ populate: false });
              const tabs = await chrome.tabs.query({});
              const groups = chrome.tabGroups?.query ? await chrome.tabGroups.query({}) : [];
              const activeTabsByWindow = {};
              for (const t of tabs) {
                if (t.active) activeTabsByWindow[String(t.windowId)] = t.id;
              }
              return {
                windows: wins.map((w) => ({ id: w.id, focused: w.focused, state: w.state, type: w.type })),
                activeTabsByWindow,
                tabGroups: groups.map((g) => ({ id: g.id, windowId: g.windowId, title: g.title, color: g.color })),
                tabs: tabs.map((t) => ({ id: t.id, windowId: t.windowId, url: t.url, active: t.active, groupId: t.groupId })),
              };
            })()"""
        )

    async def restart_service_worker(self) -> None:
        """Terminate and respawn the extension Service Worker without wiping chrome.storage.session."""
        assert self.ext_id and self.cdp_port
        prev_ws = self.state.extension_ws
        if self.sw_cdp is not None:
            await self.sw_cdp.close()
            self.sw_cdp = None
        async with httpx.AsyncClient(trust_env=False) as client:
            ver = (await client.get(f"http://127.0.0.1:{self.cdp_port}/json/version", timeout=2.0)).json()
            targets = (await client.get(f"http://127.0.0.1:{self.cdp_port}/json/list", timeout=2.0)).json()
            sw_target = next(
                (
                    t
                    for t in targets
                    if t.get("type") == "service_worker"
                    and str(t.get("url", "")) == f"chrome-extension://{self.ext_id}/background.js"
                ),
                None,
            )
            if sw_target is not None:
                browser = MiniCdp(await websockets.connect(ver["webSocketDebuggerUrl"], max_size=20 * 1024 * 1024))
                try:
                    await browser.send("Target.closeTarget", {"targetId": sw_target["id"]})
                finally:
                    await browser.close()
                await asyncio.sleep(0.3)
            # Wake the service worker via a benign runtime message from the sidepanel page
            assert self.sp_cdp is not None
            await self.sp_cdp.eval_val("chrome.runtime.sendMessage({ type: 'ping' }).catch(() => null)")
            for _ in range(80):
                targets = (await client.get(f"http://127.0.0.1:{self.cdp_port}/json/list", timeout=1.0)).json()
                for t in targets:
                    if (
                        t.get("type") == "service_worker"
                        and str(t.get("url", "")) == f"chrome-extension://{self.ext_id}/background.js"
                    ):
                        self.sw_cdp = MiniCdp(
                            await websockets.connect(t["webSocketDebuggerUrl"], max_size=20 * 1024 * 1024)
                        )
                        break
                if self.sw_cdp is not None:
                    break
                await asyncio.sleep(0.15)
        assert self.sw_cdp is not None, "extension service worker did not respawn"
        assert await _until(
            lambda: self.state.extension_ws is not None and self.state.extension_ws is not prev_ws,
            15.0,
        ), "extension did not establish a fresh WebSocket connection to Hub after SW restart"

    async def card_text(self) -> str:
        for _ in range(80):
            txt = await self.sp_cdp.eval_val(
                "(() => { const c = document.querySelector('#approvalTray .approval-card'); return c ? c.innerText : ''; })()"
            )
            if txt:
                return str(txt)
            await asyncio.sleep(0.1)
        return ""
