"""Live regressions for the CDP fixes B2, B3, T5, T8 and T10 (Chrome for Testing + unpacked extension).

Each test boots its own zero-mock stack, built like test_real_extension_unpacked.py: a real Hub on a free
port (config and runtime dirs under tmp_path), Chrome for Testing with a fresh profile and this repo's
unpacked extension, paired through the real side panel, and local HTTP sites. Tools are called through the
Hub's IPC socket, the path the MCP server uses. Page state is read with chrome.scripting from the service
worker, so the checks themselves never attach a debugger.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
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
from tests._helpers import free_port, wait_until
from tests._live_ext_harness import find_chrome_for_testing as _find_chrome_for_testing

pytestmark = pytest.mark.live_chrome

PROJECT_ROOT = Path(__file__).resolve().parent.parent
EXTENSION_DIR = PROJECT_ROOT / "extension"
HTML = "text/html; charset=utf-8"

CFT_BIN = _find_chrome_for_testing()
needs_cft = pytest.mark.skipif(not CFT_BIN, reason="Chrome for Testing binary not found")


class _Site:
    """A local HTTP site. routes: path -> (status, content type, body)."""

    def __init__(self, routes: dict[str, tuple[int, str, str]]) -> None:
        site_routes = routes

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - http.server API
                status, ctype, body = site_routes.get(
                    self.path.split("?", 1)[0], (404, "text/plain; charset=utf-8", "not found")
                )
                raw = body.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args: Any) -> None:
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self.httpd.server_address[1])
        self.base = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self._thread.join(timeout=2.0)


class _Cdp:
    """A small CDP client over one WebSocket. Events are kept (the T8 test reads ServiceWorker events)."""

    def __init__(self, ws: Any) -> None:
        self.ws = ws
        self._id = 0
        self._pending: dict[int, asyncio.Future[dict[str, Any]]] = {}
        self.events: list[dict[str, Any]] = []
        self._reader = asyncio.create_task(self._loop())

    @classmethod
    async def connect(cls, ws_url: str) -> _Cdp:
        return cls(await websockets.connect(ws_url, max_size=20 * 1024 * 1024))

    async def _loop(self) -> None:
        try:
            async for raw in self.ws:
                msg = json.loads(raw)
                if "id" in msg:
                    fut = self._pending.pop(msg["id"], None)
                    if fut and not fut.done():
                        fut.set_result(msg)
                else:
                    self.events.append(msg)
        except Exception:
            pass

    async def send(self, method: str, params: dict[str, Any] | None = None, *, timeout: float = 20.0) -> dict[str, Any]:
        self._id += 1
        cid = self._id
        fut: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
        self._pending[cid] = fut
        await self.ws.send(json.dumps({"id": cid, "method": method, "params": params or {}}))
        res = await asyncio.wait_for(fut, timeout=timeout)
        if "error" in res:
            raise RuntimeError(f"CDP {method} failed: {res['error']}")
        return res.get("result") or {}

    async def eval_val(self, expr: str, *, timeout: float = 20.0) -> Any:
        res = await self.send(
            "Runtime.evaluate", {"expression": expr, "returnByValue": True, "awaitPromise": True}, timeout=timeout
        )
        if "exceptionDetails" in res:
            raise RuntimeError(f"JS eval exception: {res['exceptionDetails']}")
        return res.get("result", {}).get("value")

    async def close(self) -> None:
        self._reader.cancel()
        try:
            await self.ws.close()
        except Exception:
            pass


class _Stack:
    """Real Hub + Chrome for Testing + the unpacked extension, paired through the real side panel."""

    def __init__(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, start_url: str, extra_local: tuple[str, ...] = ()
    ) -> None:
        self.tmp_path = tmp_path
        self.monkeypatch = monkeypatch
        self.start_url = start_url
        # W1_POLICY (M10): unattended mode blocks local addresses unless the exact host:port is on
        # local_network_allowlist. The fixture servers are allowed the way a user would allow them.
        self.local_network_allowlist = (urlsplit(start_url).netloc, *extra_local)
        self.cdp_port = free_port()
        self.ext_id = ""
        self.cfg: HubConfig | None = None
        self.state: Any = None
        self.hub_server: uvicorn.Server | None = None
        self.hub_task: asyncio.Task[Any] | None = None
        self.chrome: subprocess.Popen[bytes] | None = None
        self.profile_dir: str | None = None
        self.sw: _Cdp | None = None
        self.sp: _Cdp | None = None
        self.ipc: HubIpcClient | None = None

    async def __aenter__(self) -> _Stack:
        try:
            await self._start()
        except BaseException:
            await self.__aexit__(None, None, None)
            raise
        return self

    async def _start(self) -> None:
        self.cfg = HubConfig(
            host="127.0.0.1",
            port=free_port(),
            config_dir=self.tmp_path / "conf",
            runtime_dir=self.tmp_path / "run",
            allowed_extension_ids=(),
            allow_unpacked_extension_origin=True,
            agy_binary="nonexistent-test-agy-binary",
            tool_timeout_seconds=30.0,  # a hang fails in 30 s instead of the 120 s default
            max_actions_per_minute=1000,  # the log tests poll read tools; rate limiting is not under test here
            local_network_allowlist=self.local_network_allowlist,
        )
        self.monkeypatch.setenv("AGY_CHROME_CONFIG_DIR", str(self.cfg.config_dir))
        self.monkeypatch.setenv("AGY_CHROME_RUNTIME_DIR", str(self.cfg.runtime_dir))
        self.monkeypatch.setenv("AGY_CHROME_SOCKET", str(self.cfg.socket_path))
        app, self.state = create_app(self.cfg)
        self.state.apply_policy_update(PolicyUpdateMsg(mode="unattended"))
        self.hub_server = uvicorn.Server(uvicorn.Config(app, host=self.cfg.host, port=self.cfg.port, log_level="warning"))
        self.hub_task = asyncio.create_task(self.hub_server.serve())
        await wait_until(lambda: self.hub_server.started, timeout=10.0, desc="hub startup")

        assert CFT_BIN is not None
        self.profile_dir = tempfile.mkdtemp(prefix="agy_cdpfix_")
        self.chrome = subprocess.Popen(
            [
                CFT_BIN,
                "--headless=new",
                "--no-sandbox",
                "--disable-gpu",
                "--disable-dev-shm-usage",
                f"--user-data-dir={self.profile_dir}",
                f"--remote-debugging-port={self.cdp_port}",
                f"--disable-extensions-except={EXTENSION_DIR}",
                f"--load-extension={EXTENSION_DIR}",
                "--window-size=1280,860",
                self.start_url,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.sw = await self.connect_service_worker(timeout=25.0)

        # Pair through the real side panel, as a user does.
        await self.browser_cdp("Target.createTarget", {"url": f"chrome-extension://{self.ext_id}/sidepanel.html"})

        async def side_panel_ws() -> str | None:
            for t in await self.targets():
                if t.get("type") == "page" and f"chrome-extension://{self.ext_id}/sidepanel.html" in str(t.get("url", "")):
                    return t.get("webSocketDebuggerUrl")
            return None

        self.sp = await _Cdp.connect(await wait_until(side_panel_ws, timeout=10.0, desc="side panel target"))
        await self.sp.send("Runtime.enable")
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

    async def targets(self) -> list[dict[str, Any]]:
        async with httpx.AsyncClient(trust_env=False) as client:
            return (await client.get(f"http://127.0.0.1:{self.cdp_port}/json/list", timeout=2.0)).json()

    async def browser_cdp(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        async with httpx.AsyncClient(trust_env=False) as client:
            ver = (await client.get(f"http://127.0.0.1:{self.cdp_port}/json/version", timeout=2.0)).json()
        browser = await _Cdp.connect(ver["webSocketDebuggerUrl"])
        try:
            return await browser.send(method, params)
        finally:
            await browser.close()

    async def connect_service_worker(self, timeout: float) -> _Cdp:
        async def find() -> _Cdp | None:
            for t in await self.targets():
                url = str(t.get("url", ""))
                if not (
                    t.get("type") == "service_worker"
                    and url.startswith("chrome-extension://")
                    and url.endswith("/background.js")
                    and t.get("webSocketDebuggerUrl")
                ):
                    continue
                probe = await _Cdp.connect(t["webSocketDebuggerUrl"])
                try:
                    if await probe.eval_val("chrome.runtime?.getManifest?.()?.name || ''", timeout=5.0) == "Antigravity in Chrome":
                        self.ext_id = url.split("/")[2]
                        await probe.send("Runtime.enable")
                        return probe
                except Exception:
                    pass
                await probe.close()
            return None

        return await wait_until(find, timeout=timeout, interval=0.15, desc="extension service worker")

    async def call(self, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        assert self.ipc is not None
        return await self.ipc.call_tool(tool, args)

    async def timed(self, tool: str, args: dict[str, Any]) -> tuple[float, dict[str, Any]]:
        t0 = time.monotonic()
        resp = await self.call(tool, args)
        return time.monotonic() - t0, resp

    async def tab_id_for(self, url_part: str) -> int:
        resp = await self.call("browser_list_tabs", {})
        assert resp["ok"] is True, resp
        return next(t["id"] for t in resp["result"]["tabs"] if url_part in t.get("url", ""))

    async def in_page(self, tab_id: int, func_src: str) -> Any:
        """Run func_src in the page's main world with chrome.scripting (no debugger involved)."""
        assert self.sw is not None
        return await self.sw.eval_val(
            f"""(async () => {{
              const r = await chrome.scripting.executeScript({{
                target: {{ tabId: {tab_id} }}, world: "MAIN", func: {func_src},
              }});
              return r[0].result;
            }})()"""
        )

    async def title(self, tab_id: int) -> str:
        assert self.sw is not None
        return await self.sw.eval_val(f"(async () => (await chrome.tabs.get({tab_id})).title)()")

    async def attached(self, tab_id: int, via: _Cdp | None = None) -> bool:
        cdp = via or self.sw
        assert cdp is not None
        targets = await cdp.eval_val("(async () => await chrome.debugger.getTargets())()")
        return any(t.get("tabId") == tab_id and t.get("attached") is True for t in targets)

    async def open_tab_outside_tools(self, url: str, *, active: bool, via: _Cdp | None = None) -> int:
        """Open a tab with chrome.tabs.create, so no tool (and no debugger) has touched it."""
        cdp = via or self.sw
        assert cdp is not None
        return await cdp.eval_val(
            f"(async () => (await chrome.tabs.create({{ url: {json.dumps(url)}, active: {json.dumps(active)} }})).id)()"
        )

    async def __aexit__(self, *exc: Any) -> None:
        if self.ipc is not None:
            try:
                await self.ipc._close_conn()
            except Exception:
                pass
        for cdp in (self.sp, self.sw):
            if cdp is not None:
                await cdp.close()
        if self.chrome is not None:
            self.chrome.terminate()
            try:
                self.chrome.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.chrome.kill()
                self.chrome.wait(timeout=5)
        if self.hub_server is not None:
            self.hub_server.should_exit = True
        if self.hub_task is not None:
            try:
                await asyncio.wait_for(self.hub_task, timeout=5.0)
            except Exception:
                self.hub_task.cancel()
        if self.profile_dir:
            shutil.rmtree(self.profile_dir, ignore_errors=True)


def _fenced_json(fenced: str) -> Any:
    """The JSON payload inside a Hub <untrusted_web_content> fence."""
    body = [
        ln
        for ln in fenced.splitlines()
        if not ln.startswith(("<untrusted_web_content", "</untrusted_web_content", "SECURITY NOTICE:", "[meta] "))
    ]
    return json.loads("\n".join(body))


# ---------------------------------------------------------------------------------------------------------
# B2: editing shortcuts through browser_press_key
# ---------------------------------------------------------------------------------------------------------

EDIT_PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8" /><title>Edit keys</title></head>
<body style="font-family: sans-serif; padding: 24px;">
  <textarea id="ta" aria-label="Notes Box" rows="4" cols="40"></textarea>
  <div id="ce" contenteditable="true" role="textbox" aria-label="Rich Box"
       style="border: 1px solid #888; min-height: 40px; width: 300px; margin-top: 12px;"></div>
  <script>
    window.__keys = [];
    window.addEventListener('keydown', (e) => {
      window.__keys.push({ key: e.key, ctrl: e.ctrlKey, shift: e.shiftKey });
    }, true);
  </script>
</body></html>
"""


@needs_cft
async def test_b2_press_key_undo_redo_and_clipboard_shortcuts_in_textarea_and_contenteditable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = _Site({"/": (200, HTML, EDIT_PAGE)})
    try:
        async with _Stack(tmp_path, monkeypatch, f"{site.base}/") as st:
            # OS clipboard chords (Control+C/V/X) intentionally ask for approval even in unattended mode;
            # verify the prompt fires and approve it so the real shortcut execution is tested end-to-end.
            clip_approvals: list[str] = []
            orig_broadcast = st.state.broadcast_to_ui

            async def _auto_approve_clip(payload: dict[str, Any]) -> None:
                if payload.get("type") == "approval_request" and "OS clipboard keyboard shortcut" in str(payload.get("reason") or ""):
                    clip_approvals.append(str(payload.get("reason") or ""))
                    st.state.resolve_approval(
                        ApprovalDecisionMsg(
                            approval_id=payload["approval_id"],
                            decision="approve_once",
                            host=payload.get("host"),
                        )
                    )
                await orig_broadcast(payload)

            st.state.broadcast_to_ui = _auto_approve_clip
            tab = await st.tab_id_for(f"127.0.0.1:{site.port}")
            snap_resp = await st.call("browser_read_page", {"tab_id": tab})
            assert snap_resp["ok"] is True, snap_resp
            snap = snap_resp["result"]["snapshot"]
            refs = {
                "ta": re.search(r"\[(ref_(?:f\d+_)?\d+)\][^\n]*Notes Box", snap).group(1),
                "ce": re.search(r"\[(ref_(?:f\d+_)?\d+)\][^\n]*Rich Box", snap).group(1),
            }

            async def page_state(el_id: str) -> dict[str, Any]:
                return await st.in_page(
                    tab,
                    f"""() => {{
                      const el = document.getElementById({json.dumps(el_id)});
                      const isTa = el.tagName === 'TEXTAREA';
                      return {{
                        value: isTa ? el.value : el.innerText.replace(/\\n$/, ''),
                        selected: isTa ? el.value.slice(el.selectionStart, el.selectionEnd) : String(window.getSelection()),
                        lastKey: window.__keys[window.__keys.length - 1] || null,
                      }};
                    }}""",
                )

            async def press(el_id: str, key: str, expect_value: str) -> dict[str, Any]:
                resp = await st.call("browser_press_key", {"tab_id": tab, "key": key})
                assert resp["ok"] is True, resp
                state = await page_state(el_id)
                assert state["value"] == expect_value, (el_id, key, state)
                return state

            async def type_text(el_id: str, text: str, *, with_ref: bool) -> None:
                args: dict[str, Any] = {"tab_id": tab, "text": text}
                if with_ref:
                    args["ref_id"] = refs[el_id]
                resp = await st.call("browser_type_text", args)
                assert resp["ok"] is True, resp

            for el_id in ("ta", "ce"):
                # Two undo steps: "abc" typed, then replaced by "xyz". One undo gives "abc"; a double undo gives "".
                await type_text(el_id, "abc", with_ref=True)
                state = await press(el_id, "Control+A", "abc")
                assert state["selected"] == "abc", state
                assert state["lastKey"] == {"key": "a", "ctrl": True, "shift": False}, "Control+A must not add Shift"
                await type_text(el_id, "xyz", with_ref=False)
                state = await press(el_id, "Control+Z", "abc")  # undo, once (it used to run redo)
                assert state["lastKey"] == {"key": "z", "ctrl": True, "shift": False}, state
                state = await press(el_id, "Control+Shift+Z", "xyz")  # redo
                assert state["lastKey"]["shift"] is True, state
                await press(el_id, "Control+Z", "abc")
                await press(el_id, "Control+Y", "xyz")  # redo
                state = await press(el_id, "Control+A", "xyz")
                assert state["selected"] == "xyz", state
                await press(el_id, "Control+C", "xyz")  # copy keeps the text
                await press(el_id, "End", "xyz")
                await press(el_id, "Control+V", "xyzxyz")  # paste
                await press(el_id, "Control+A", "xyzxyz")
                await press(el_id, "Control+X", "")  # cut
                await press(el_id, "Control+V", "xyzxyz")  # paste the cut text
            assert len(clip_approvals) == 8, clip_approvals
    finally:
        site.close()


# ---------------------------------------------------------------------------------------------------------
# B3: JavaScript dialogs, including one that opened before the debugger attached
# ---------------------------------------------------------------------------------------------------------

DELAYED_CONFIRM = """<!DOCTYPE html><html><head><title>Delayed</title></head><body><h1 id="s">before</h1>
<script>setTimeout(() => { document.title = 'asking'; const r = confirm('pre-attach confirm');
document.title = 'after:' + r; document.getElementById('s').textContent = 'after:' + r; }, 300);</script>
</body></html>"""

ONLOAD_CONFIRM = """<!DOCTYPE html><html><head><title>Onload</title></head><body><h1>onload page</h1>
<script>window.addEventListener('load', () => { const r = confirm('onload confirm'); document.title = 'after:' + r; });
</script></body></html>"""


@needs_cft
async def test_b3_dialog_opened_before_the_debugger_attached_fails_fast_and_can_be_dismissed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = _Site(
        {
            "/": (200, HTML, "<!DOCTYPE html><title>Landing</title><h1>Landing</h1>"),
            "/delayed_confirm": (200, HTML, DELAYED_CONFIRM),
            "/onload_confirm": (200, HTML, ONLOAD_CONFIRM),
        }
    )
    try:
        async with _Stack(tmp_path, monkeypatch, f"{site.base}/") as st:
            tab = await st.open_tab_outside_tools(f"{site.base}/delayed_confirm", active=True)

            async def asking() -> bool:
                return await st.title(tab) == "asking"

            await wait_until(asking, timeout=10.0, desc="confirm() called")
            await asyncio.sleep(0.5)  # let the confirm() IPC reach the browser
            assert await st.attached(tab) is False, "the dialog must have opened before any debugger attached"

            # Before the fix: browser_handle_dialog hung until the Hub timeout and DOM tools for 12 s.
            el, r = await st.timed("browser_get_active_tab", {"tab_id": tab})
            assert r["ok"] is True and el < 8.0, (el, r)
            assert (r["result"].get("pending_dialog") or {}).get("openedBeforeDebugger") is True, r

            el, r = await st.timed("browser_read_page", {"tab_id": tab})
            assert r["ok"] is True and el < 5.0, (el, r)
            assert "browser_handle_dialog" in str(r["result"].get("notice")), r

            for tool, args in (
                ("browser_get_page_text", {}),
                ("browser_find_elements", {"query": "before"}),
                ("browser_click_at", {"x": 500, "y": 500}),
                ("browser_take_screenshot", {}),
            ):
                el, r = await st.timed(tool, {"tab_id": tab, **args})
                assert r["ok"] is False and el < 5.0, (tool, el, r)
                assert "browser_handle_dialog" in str(r.get("error")), (tool, r)

            # Chrome can only dismiss a dialog it did not announce; accept=true is refused with instructions.
            el, r = await st.timed("browser_handle_dialog", {"tab_id": tab, "accept": True})
            assert r["ok"] is False and el < 5.0, (el, r)
            assert "accept=false" in str(r.get("error")), r
            assert await st.title(tab) == "asking"

            el, r = await st.timed("browser_handle_dialog", {"tab_id": tab, "accept": False})
            assert r["ok"] is True and el < 6.0, (el, r)
            assert r["result"]["handled"] is True and r["result"]["accept"] is False, r
            assert r["result"].get("opened_before_debugger") is True, r

            async def dismissed() -> bool:
                return await st.title(tab) == "after:false"

            await wait_until(dismissed, timeout=5.0, desc="confirm() returned false")
            assert await st.attached(tab) is True, "the debugger stays attached for the next dialog"
            el, r = await st.timed("browser_get_page_text", {"tab_id": tab})
            assert r["ok"] is True and "after:false" in r["result"]["text"], (el, r)

            el, r = await st.timed("browser_handle_dialog", {"tab_id": tab, "accept": True})
            assert r["ok"] is False and el < 5.0, (el, r)
            assert "No dialog is showing" in str(r.get("error")), r

            # An onload dialog right after browser_navigate is seen by CDP and can be accepted.
            el, r = await st.timed("browser_navigate", {"tab_id": tab, "url": f"{site.base}/onload_confirm"})
            assert r["ok"] is True and el < 8.0, (el, r)
            assert (r["result"].get("pending_dialog") or {}).get("type") == "confirm", r
            el, r = await st.timed("browser_handle_dialog", {"tab_id": tab, "accept": True})
            assert r["ok"] is True and el < 5.0, (el, r)

            async def accepted() -> bool:
                return await st.title(tab) == "after:true"

            await wait_until(accepted, timeout=5.0, desc="confirm() returned true")
    finally:
        site.close()


# ---------------------------------------------------------------------------------------------------------
# T5: console and network logs across navigations
# ---------------------------------------------------------------------------------------------------------


@needs_cft
async def test_t5_logs_survive_cross_origin_and_failed_navigation_with_markers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site_a = _Site(
        {
            "/": (200, HTML, "<!DOCTYPE html><title>A landing</title><h1>A landing</h1>"),
            "/pageA": (
                200,
                HTML,
                "<!DOCTYPE html><title>A</title><h1>A</h1>"
                "<script>console.log('T5_A_LOG'); fetch('/a-sub').catch(() => {});</script>",
            ),
            "/a-sub": (200, "application/json", '{"origin":"A"}'),
        }
    )
    site_b = _Site(
        {
            "/pageB": (
                200,
                HTML,
                "<!DOCTYPE html><title>B</title><h1>B</h1>"
                "<script>console.log('T5_B_LOG'); fetch('/b-sub').catch(() => {});</script>",
            ),
            "/b-sub": (200, "application/json", '{"origin":"B"}'),
        }
    )
    url_b = f"{site_b.base}/pageB"
    url_refused = f"http://127.0.0.1:{free_port()}/refused"  # nothing listens there
    try:
        extra = (f"127.0.0.1:{site_b.port}", urlsplit(url_refused).netloc)
        async with _Stack(tmp_path, monkeypatch, f"{site_a.base}/", extra_local=extra) as st:
            tab = await st.tab_id_for(f"127.0.0.1:{site_a.port}")

            async def logs() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
                net = await st.call("browser_read_network", {"tab_id": tab})
                con = await st.call("browser_read_console", {"tab_id": tab})
                assert net["ok"] is True and con["ok"] is True, (net, con)
                return _fenced_json(net["result"]["fenced_summary"]), _fenced_json(con["result"]["fenced_summary"])

            async def logs_when(pred: Any, desc: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
                async def ready() -> Any:
                    net, con = await logs()
                    return (net, con) if pred(net, con) else None

                return await wait_until(ready, timeout=8.0, interval=0.3, desc=desc)

            def has_text(con: list[dict[str, Any]], text: str) -> bool:
                return any(e.get("text") == text for e in con)

            def has_url(net: list[dict[str, Any]], url_end: str) -> bool:
                return any(str(e.get("url", "")).endswith(url_end) for e in net)

            # A read tool attaches the debugger first, so page A's logs are captured on old and new code alike.
            r = await st.call("browser_read_console", {"tab_id": tab})
            assert r["ok"] is True, r
            r = await st.call("browser_navigate", {"tab_id": tab, "url": f"{site_a.base}/pageA"})
            assert r["ok"] is True, r
            await logs_when(lambda n, c: has_text(c, "T5_A_LOG") and has_url(n, "/a-sub"), "page A logs")

            # Cross-origin A -> B: C2 isolates/purges origin A's logs; B's own document request and marker are kept.
            r = await st.call("browser_navigate", {"tab_id": tab, "url": url_b})
            assert r["ok"] is True, r
            net, con = await logs_when(lambda n, c: has_text(c, "T5_B_LOG") and has_url(n, "/b-sub"), "page B logs")
            assert not has_text(con, "T5_A_LOG") and not has_url(net, "/a-sub"), (net, con)
            doc_b = next(i for i, e in enumerate(net) if e.get("type") == "Document" and e.get("url") == url_b)
            mark_b = next(i for i, e in enumerate(net) if e.get("type") == "Navigation" and e.get("url") == url_b)
            assert net[mark_b]["statusText"] == "navigation" and mark_b < doc_b, net
            texts = [str(e.get("text")) for e in con]
            nav_b = next(i for i, e in enumerate(con) if e.get("level") == "navigation" and url_b in str(e.get("text")))
            assert nav_b < texts.index("T5_B_LOG"), con

            # A failed load (refused port) commits chrome-error://. It stays attached, records the failed
            # navigation marker and error, and does not leak prior origin logs (C2).
            r = await st.call("browser_navigate", {"tab_id": tab, "url": url_refused})
            net, con = await logs_when(
                lambda n, c: any(e.get("type") == "Navigation" and e.get("url") == url_refused for e in n),
                "failed navigation marker",
            )
            assert await st.attached(tab) is True, ("the debugger must stay attached", r)
            mark_f = next(e for e in net if e.get("type") == "Navigation" and e.get("url") == url_refused)
            assert mark_f["statusText"] == "navigation failed", net
            assert any(
                e.get("type") == "Document" and e.get("url") == url_refused and "ERR_CONNECTION_REFUSED" in str(e.get("errorText"))
                for e in net
            ), net
            assert not has_url(net, "/a-sub") and not has_url(net, "/b-sub"), net
            assert not any(e.get("type") == "Document" and e.get("url") == url_b for e in net), net
            assert not has_text(con, "T5_A_LOG") and not has_text(con, "T5_B_LOG"), con
            assert any(
                e.get("level") == "navigation" and str(e.get("text")).startswith(f"Navigation to {url_refused} failed")
                for e in con
            ), con
    finally:
        site_a.close()
        site_b.close()


# ---------------------------------------------------------------------------------------------------------
# T8: debugger session recovery after a service-worker restart, and outside debuggers
# ---------------------------------------------------------------------------------------------------------


@needs_cft
async def test_t8_debugger_session_is_recovered_after_a_service_worker_restart_and_outside_ones_are_not_ours(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = _Site({"/": (200, HTML, "<!DOCTYPE html><title>T8</title><h1>T8</h1><button>Button</button>")})
    try:
        async with _Stack(tmp_path, monkeypatch, f"{site.base}/") as st:
            assert st.sp is not None
            tab = await st.tab_id_for(f"127.0.0.1:{site.port}")

            # An outside debugger on another tab is not taken for this extension's session.
            tab2 = await st.open_tab_outside_tools(f"{site.base}/?outside", active=False)
            target2 = await wait_until(
                lambda: st.sw.eval_val(
                    f"(async () => ((await chrome.debugger.getTargets()).find((t) => t.tabId === {tab2}) || {{}}).id || null)()"
                ),
                timeout=5.0,
                desc="tab2 target",
            )
            ws2 = next(t["webSocketDebuggerUrl"] for t in await st.targets() if t.get("id") == target2)
            outside = await _Cdp.connect(ws2)
            try:
                await outside.send("Runtime.enable")
                owned_js = f"""(async () => {{
                  const {{ CdpManager }} = await import(chrome.runtime.getURL("lib/cdp.js"));
                  return await new CdpManager({{}})._isOwnedByThisExtension({tab2});
                }})()"""
                assert await st.attached(tab2) is True, "the outside debugger is attached"
                assert await st.sp.eval_val(owned_js) is False, "an outside debugger is not ours"
                r = await st.call("browser_take_screenshot", {"tab_id": tab2})
                assert r["ok"] is True, r  # attaching next to an outside debugger works
                assert await st.sp.eval_val(owned_js) is True
            finally:
                await outside.close()

            # This extension's own session survives a service-worker restart and is adopted again.
            r = await st.call("browser_take_screenshot", {"tab_id": tab})
            assert r["ok"] is True, r
            assert await st.attached(tab) is True
            assert st.sw is not None
            await st.sw.close()  # an open DevTools session would keep the worker alive
            st.sw = None
            await st.sp.send("ServiceWorker.enable")

            def running_versions() -> list[str]:
                ids: dict[str, str] = {}
                for ev in st.sp.events:
                    if ev.get("method") != "ServiceWorker.workerVersionUpdated":
                        continue
                    for v in (ev.get("params") or {}).get("versions", []):
                        if str(v.get("scriptURL", "")).startswith(f"chrome-extension://{st.ext_id}/"):
                            ids[v["versionId"]] = v.get("runningStatus", "")
                return [vid for vid, status in ids.items() if status == "running"]

            versions = await wait_until(running_versions, timeout=5.0, desc="running service worker version")
            for vid in versions:
                await st.sp.send("ServiceWorker.stopWorker", {"versionId": vid})

            async def worker_gone() -> bool:
                alive = [
                    t
                    for t in await st.targets()
                    if t.get("type") == "service_worker" and st.ext_id in str(t.get("url", ""))
                ]
                return not alive and st.state.extension_ws is None

            await wait_until(worker_gone, timeout=10.0, desc="service worker stopped")
            assert await st.attached(tab, via=st.sp) is True, "Chrome keeps the debugger session while the worker is stopped"

            await st.sp.eval_val("(async () => { await chrome.runtime.sendMessage({ type: 'get_state' }).catch(() => null); return true; })()")
            await wait_until(lambda: st.state.extension_ws is not None, timeout=20.0, desc="restarted worker back on the hub")
            st.sw = await st.connect_service_worker(timeout=10.0)

            # Before the fix: "Another debugger is already attached to the tab with id: N."
            r = await st.call("browser_take_screenshot", {"tab_id": tab})
            assert r["ok"] is True and r["result"].get("image_base64"), r
            r = await st.call("browser_click_at", {"tab_id": tab, "x": 500, "y": 500})
            assert r["ok"] is True, r
    finally:
        site.close()


# ---------------------------------------------------------------------------------------------------------
# T10: find_elements ranking and HTML5 drag
# ---------------------------------------------------------------------------------------------------------

PARTIAL_BUTTONS = "\n".join(
    f'<button style="font-size:11px;padding:2px 4px;margin:2px;">Do not submit item {i}</button>' for i in range(1, 31)
)
FIND_PAGE = f"""<!DOCTYPE html><html><head><meta charset="utf-8" /><title>Find</title></head>
<body style="margin:8px; font-family:sans-serif;"><div style="display:flex; flex-wrap:wrap; max-width:1200px;">
{PARTIAL_BUTTONS}
<button style="font-size:11px;padding:2px 6px;margin:2px;">Submit</button>
</div></body></html>"""


@needs_cft
async def test_t10a_find_elements_ranks_every_match_before_applying_the_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = _Site({"/": (200, HTML, FIND_PAGE)})
    try:
        async with _Stack(tmp_path, monkeypatch, f"{site.base}/") as st:
            tab = await st.tab_id_for(f"127.0.0.1:{site.port}")
            for limit, expected_count in ((5, 5), (None, 25)):
                args: dict[str, Any] = {"tab_id": tab, "query": "Submit"}
                if limit is not None:
                    args["limit"] = limit
                r = await st.call("browser_find_elements", args)
                assert r["ok"] is True, r
                matches = _fenced_json(r["result"]["fenced_matches"])
                assert len(matches) == expected_count, (limit, matches)
                # 30 partial matches come first on the page; the exact match must still rank first.
                assert matches[0]["name"] == "Submit", (limit, [m["name"] for m in matches])
                assert matches[0]["score"] > matches[1]["score"], matches[:2]
    finally:
        site.close()


DRAG_PAGE = """<!DOCTYPE html><html><head><meta charset="utf-8" /><title>Drag</title></head>
<body style="margin:0; font-family:sans-serif;">
  <div id="src1" draggable="true" style="position:fixed; left:80px; top:100px; width:140px; height:80px; background:#3b82f6;">Drag Source</div>
  <div id="dst1" style="position:fixed; left:420px; top:100px; width:180px; height:120px; border:3px dashed #10b981;">Drop Target</div>
  <img id="src2" draggable="true" alt="Logo" width="120" height="60" style="position:fixed; left:80px; top:300px;"
       src="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='120' height='60'%3E%3Crect width='120' height='60' fill='%23ef4444'/%3E%3C/svg%3E" />
  <div id="dst2" style="position:fixed; left:420px; top:300px; width:180px; height:100px; border:3px dashed #f59e0b;">Image Target</div>
  <div id="swap-a" role="button" aria-label="Swap Slot A" draggable="true"
       style="position:fixed; left:80px; top:450px; width:150px; height:70px; background:#ddd6fe;"><b>Item Alpha</b></div>
  <div id="swap-b" role="button" aria-label="Swap Slot B" draggable="true"
       style="position:fixed; left:420px; top:450px; width:150px; height:70px; background:#fde68a;"><b>Item Beta</b></div>
  <script>
    window.__drag = {};
    function wire(name, srcId, dstId, payload) {
      const rec = { events: [], data: null };
      window.__drag[name] = rec;
      const src = document.getElementById(srcId);
      const dst = document.getElementById(dstId);
      src.addEventListener('dragstart', (e) => { e.dataTransfer.setData('text/plain', payload); rec.events.push('dragstart'); });
      src.addEventListener('dragend', () => rec.events.push('dragend'));
      dst.addEventListener('dragenter', (e) => { e.preventDefault(); rec.events.push('dragenter'); });
      dst.addEventListener('dragover', (e) => { e.preventDefault(); if (!rec.events.includes('dragover')) rec.events.push('dragover'); });
      dst.addEventListener('drop', (e) => { e.preventDefault(); rec.data = e.dataTransfer.getData('text/plain'); rec.events.push('drop'); });
    }
    wire('div', 'src1', 'dst1', 'DIV_PAYLOAD');
    wire('img', 'src2', 'dst2', 'IMG_PAYLOAD');
    window.__swapHtml = [];
    let draggedEl = null;
    for (const id of ['swap-a', 'swap-b']) {
      const el = document.getElementById(id);
      el.addEventListener('dragstart', (e) => {
        draggedEl = el;
        e.dataTransfer.setData('text/html', el.innerHTML);
        e.dataTransfer.setData('text/plain', el.id);
      });
      el.addEventListener('dragenter', (e) => e.preventDefault());
      el.addEventListener('dragover', (e) => e.preventDefault());
      el.addEventListener('drop', (e) => {
        e.preventDefault();
        const incoming = e.dataTransfer.getData('text/html');
        window.__swapHtml.push({ target: el.id, html: incoming, from: e.dataTransfer.getData('text/plain') });
        if (draggedEl && draggedEl !== el) {
          const prev = el.innerHTML;
          el.innerHTML = incoming;
          draggedEl.innerHTML = prev;
        }
        draggedEl = null;
      });
    }
  </script>
</body></html>"""


@needs_cft
async def test_t10b_drag_delivers_native_html5_drag_and_drop_with_data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    site = _Site({"/": (200, HTML, DRAG_PAGE)})
    try:
        async with _Stack(tmp_path, monkeypatch, f"{site.base}/") as st:
            tab = await st.tab_id_for(f"127.0.0.1:{site.port}")
            for start, end in (((150, 140), (510, 160)), ((140, 330), (510, 350))):
                r = await st.call(
                    "browser_drag",
                    {
                        "tab_id": tab,
                        "start_x": start[0],
                        "start_y": start[1],
                        "end_x": end[0],
                        "end_y": end[1],
                        "coordinate_space": "css_pixels",
                    },
                )
                assert r["ok"] is True, r
                assert r["result"].get("html5_drag") is True, r
            drag = await st.in_page(tab, "() => window.__drag")
            for name, payload in (("div", "DIV_PAYLOAD"), ("img", "IMG_PAYLOAD")):
                rec = drag[name]
                for ev in ("dragstart", "dragenter", "dragover", "drop", "dragend"):
                    assert ev in rec["events"], (name, rec)
                assert rec["data"] == payload, (name, rec)

            # Coordinate-based HTML5 text/html swap: swap-a -> swap-b
            r_coord = await st.call(
                "browser_drag",
                {
                    "tab_id": tab,
                    "start_x": 155,
                    "start_y": 485,
                    "end_x": 495,
                    "end_y": 485,
                    "coordinate_space": "css_pixels",
                },
            )
            assert r_coord["ok"] is True and r_coord["result"].get("html5_drag") is True, r_coord
            slots = await st.in_page(tab, "() => ({ a: document.getElementById('swap-a').textContent, b: document.getElementById('swap-b').textContent, log: window.__swapHtml })")
            assert slots["a"] == "Item Beta" and slots["b"] == "Item Alpha", slots
            assert slots["log"][-1]["html"] == "<b>Item Alpha</b>" and slots["log"][-1]["target"] == "swap-b", slots

            # Ref-based HTML5 text/html swap: start_ref/end_ref swaps back (after coord swap, swap-a holds "Item Beta" and swap-b holds "Item Alpha")
            snap_resp = await st.call("browser_read_page", {"tab_id": tab})
            assert snap_resp["ok"] is True, snap_resp
            snap = snap_resp["result"]["snapshot"]
            ref_a = re.search(r"\[(ref_(?:f\d+_)?\d+)\][^\n]*(?:Swap Slot A|Item Beta)", snap).group(1)
            ref_b = re.search(r"\[(ref_(?:f\d+_)?\d+)\][^\n]*(?:Swap Slot B|Item Alpha)", snap).group(1)
            r_ref = await st.call(
                "browser_drag",
                {"tab_id": tab, "start_ref": ref_a, "end_ref": ref_b},
            )
            assert r_ref["ok"] is True and r_ref["result"].get("html5_drag") is True, r_ref
            slots2 = await st.in_page(tab, "() => ({ a: document.getElementById('swap-a').textContent, b: document.getElementById('swap-b').textContent, log: window.__swapHtml })")
            assert slots2["a"] == "Item Alpha" and slots2["b"] == "Item Beta", slots2
            assert slots2["log"][-1]["html"] == "<b>Item Beta</b>" and slots2["log"][-1]["target"] == "swap-b", slots2
    finally:
        site.close()
