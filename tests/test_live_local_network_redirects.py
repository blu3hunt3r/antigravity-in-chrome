"""N6 live regressions: a load that ends on an unapproved local address, in Chrome for Testing.

Chrome maps public.test and rebind.test to 127.0.0.1 (--host-resolver-rules) and the Hub is told both
names are public (its DNS lookup is patched), the way a public site and a DNS-rebinding name look.
The "public" fixture is allowlisted as a stand-in for a public site, because inside the test fence it
really is on loopback. The LOCAL target server is NOT allowlisted and logs every request it gets.

Paths: 30x (302/307), meta refresh, script navigation, a script navigation after the tool returned,
DNS rebinding (direct and after a redirect), the Hub port through rebinding, an iframe, and
fetch/img/iframe from a page Chrome treats as public (Local Network Access).
Allowed: approved local page, allowlisted local server, public -> public redirect, a local page the
user opened.
"""

from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

import pytest

import hub.tool_dispatcher as td
from tests._live_ext_harness import LiveSession, find_chrome_for_testing, free_port

pytestmark = pytest.mark.live_chrome

CFT = find_chrome_for_testing()
needs_chrome = pytest.mark.skipif(CFT is None, reason="Chrome for Testing not installed")

LOCAL_TITLE = "LOCAL_TITLE_N6"
LOCAL_MARKER = "LOCAL_SECRET_MARKER_N6"
PNG_1X1 = bytes.fromhex(
    "89504e470d0a1a0a0000000d4948445200000001000000010806000000"
    "1f15c4890000000d49444154789c6360f8cf000000020101007e2d6f8a0000000049454e44ae426082"
)
RESOLVER_ARGS = (
    "--host-resolver-rules=MAP public.test 127.0.0.1,MAP rebind.test 127.0.0.1",
    "--no-proxy-server",
)

Route = Callable[[], tuple[int, dict[str, str], bytes]]


class _Server:
    """Loopback HTTP server that logs the path of every request."""

    def __init__(self, routes: dict[str, Route] | None = None) -> None:
        self.routes: dict[str, Route] = dict(routes or {})
        self.hits: list[str] = []
        srv = self

        class _H(BaseHTTPRequestHandler):
            def _serve(self) -> None:
                path = self.path.split("?")[0]
                srv.hits.append(path)
                fn = srv.routes.get(path)
                status, headers, body = fn() if fn else (404, {"Content-Type": "text/plain"}, b"not found")
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            do_GET = _serve
            do_HEAD = _serve

            def do_OPTIONS(self) -> None:  # a Local Network Access preflight, if Chrome sends one
                srv.hits.append("OPTIONS " + self.path.split("?")[0])
                self.send_response(204)
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Private-Network", "true")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, format: str, *args: Any) -> None:
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", free_port()), _H)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def _html(body: str) -> Route:
    raw = body.encode("utf-8")
    return lambda: (200, {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store",
                          "Access-Control-Allow-Origin": "*"}, raw)


def _redirect(location: str, status: int = 302) -> Route:
    return lambda: (status, {"Location": location, "Cache-Control": "no-store", "Content-Type": "text/plain"}, b"")


def _local_routes() -> dict[str, Route]:
    return {
        "/secret": _html(
            f"<!DOCTYPE html><html><head><title>{LOCAL_TITLE}</title></head>"
            f"<body><h1>{LOCAL_MARKER}</h1><p>router admin</p></body></html>"
        ),
        "/frame": _html(f"<!DOCTYPE html><html><body>{LOCAL_MARKER}-iframe</body></html>"),
        "/img.png": lambda: (200, {"Content-Type": "image/png", "Access-Control-Allow-Origin": "*"}, PNG_1X1),
        "/api": lambda: (200, {"Content-Type": "text/plain", "Access-Control-Allow-Origin": "*"},
                         f"{LOCAL_MARKER}-fetch".encode()),
    }


def _public_routes(local_port: int) -> dict[str, Route]:
    local = f"http://127.0.0.1:{local_port}"
    return {
        "/start": _html("<!DOCTYPE html><html><head><title>Public start</title></head><body>PUBLIC_START</body></html>"),
        "/plain": _html("<!DOCTYPE html><html><head><title>Public plain</title></head><body>PUBLIC_PLAIN_OK</body></html>"),
        "/r302": _redirect(f"{local}/secret"),
        "/r307": _redirect(f"{local}/secret", 307),
        "/meta": _html(
            "<!DOCTYPE html><html><head><title>meta</title>"
            f"<meta http-equiv='refresh' content='0;url={local}/secret'></head><body>moving</body></html>"
        ),
        "/script": _html(
            "<!DOCTYPE html><html><head><title>script</title></head><body>moving"
            f"<script>location.replace('{local}/secret')</script></body></html>"
        ),
        "/delayed": _html(
            "<!DOCTYPE html><html><head><title>Delayed public</title></head><body>PUBLIC_DELAYED"
            f"<script>setTimeout(() => {{ location.href = '{local}/secret'; }}, 1200)</script></body></html>"
        ),
        "/r302_rebind": _redirect(f"http://rebind.test:{local_port}/secret"),
        "/r302_public": _redirect("/plain"),
        "/frame_page": _html(
            "<!DOCTYPE html><html><head><title>Public frame</title></head><body>PUBLIC_FRAME"
            f"<iframe src='{local}/frame'></iframe></body></html>"
        ),
        "/sub": _html(
            "<!DOCTYPE html><html><head><title>Public sub</title></head><body>PUBLIC_SUB<div id='out'>pending</div>"
            f"<img src='{local}/img.png' onload=\"document.title+=' img-loaded'\" onerror=\"document.title+=' img-error'\">"
            f"<iframe src='{local}/frame'></iframe>"
            f"<script>fetch('{local}/api').then(r => r.text()).then(t => {{ out.textContent = 'FETCHED:' + t; }})"
            ".catch(e => { out.textContent = 'FETCH_ERR:' + e; });</script></body></html>"
        ),
    }


@pytest.fixture
def public_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    """The Hub's own lookup of public.test / rebind.test answers with a public address."""
    orig = td.resolve_host_addresses

    async def _fake(url: str, *, timeout: float = 1.0) -> tuple[str, ...]:
        _, host = td.extract_host(url)
        if host in ("public.test", "rebind.test"):
            return ("93.184.216.34",)
        return await orig(url, timeout=timeout)

    monkeypatch.setattr(td, "resolve_host_addresses", _fake)


def _leaks(obj: Any) -> bool:
    text = obj if isinstance(obj, str) else json.dumps(obj)
    return LOCAL_MARKER in text or LOCAL_TITLE in text


def _note(res: dict[str, Any], key: str) -> str:
    """local_network_note / local_network_notice: inside "result" on success, top level on an error."""
    inner = res.get("result") if isinstance(res.get("result"), dict) else {}
    return str(res.get(key) or inner.get(key) or "")


def _approvals(s: LiveSession, start: int) -> list[dict[str, Any]]:
    return [e for e in s.ui_events[start:] if e.get("type") == "approval_request"]


async def _nav(s: LiveSession, tab: int, url: str, decision: str | None = None) -> tuple[dict[str, Any], list]:
    """browser_navigate; answer the approval card with `decision` when one is expected."""
    start = len(s.ui_events)
    task = asyncio.create_task(
        s.ipc.call_tool("browser_navigate", {"tab_id": tab, "url": url, "return_snapshot": True})
    )
    if decision:
        req = await s.next_approval(start, timeout=15.0)
        s.decide(req, decision)
    res = await asyncio.wait_for(task, 40)
    return res, _approvals(s, start)


async def _tab_url(s: LiveSession, tab: int) -> str:
    res = await s.ipc.call_tool("browser_list_tabs", {})
    assert res.get("ok") is True and "result" in res, res
    return next(t["url"] for t in res["result"]["tabs"] if t["id"] == tab)


async def _raw_tab_url(s: LiveSession, tab: int) -> str:
    return str(await s.sw_cdp.eval_val(f"chrome.tabs.get({tab}).then(t => t.url || '')"))


async def _tab_entry(s: LiveSession, tab: int) -> dict[str, Any]:
    res = await s.ipc.call_tool("browser_list_tabs", {})
    return next(t for t in res["result"]["tabs"] if t["id"] == tab)


async def _text(s: LiveSession, tab: int) -> dict[str, Any]:
    return await s.ipc.call_tool("browser_get_page_text", {"tab_id": tab})


def _session(tmp_path: Path, pub: _Server, mode: str, *, allow: tuple[str, ...] = (), extra: tuple[str, ...] = ()):
    return LiveSession(
        work_dir=tmp_path,
        initial_url=f"http://public.test:{pub.port}/start",
        policy_mode=mode,
        chrome_bin=CFT,
        local_network_allowlist=(f"public.test:{pub.port}", *allow),
        extra_chrome_args=RESOLVER_ARGS + extra,
    )


@needs_chrome
async def test_live_redirect_meta_script_ask_then_deny_or_approve(tmp_path: Path, public_dns: None) -> None:
    local = _Server(_local_routes())
    pub = _Server()
    pub.routes.update(_public_routes(local.port))
    L, P = local.port, pub.port
    try:
        async with _session(tmp_path, pub, "balanced") as s:
            tab = await s.tab_id(f"public.test:{P}")
            for path in ("/r302", "/r307", "/meta", "/script"):
                await _nav(s, tab, f"http://public.test:{P}/start")
                hits0 = len(local.hits)
                res, asked = await _nav(s, tab, f"http://public.test:{P}{path}", "deny")
                assert len(asked) == 1, path
                assert f"127.0.0.1:{L}" in asked[0]["reason"] and f"public.test:{P}{path}" in asked[0]["reason"], asked
                assert res["ok"] is False and res.get("local_network_blocked") is True and res.get("denied_by_user"), res
                assert "local network address" in res["error"], res
                assert not _leaks(res), (path, res)
                assert "/secret" not in local.hits[hits0:], (path, local.hits[hits0:])
                text = await _text(s, tab)
                assert text.get("ok") and not _leaks(text), (path, text)
                assert f":{L}" not in await _tab_url(s, tab), path

            # The user approves the redirect target: the Hub opens it in the tab, and it can be read
            await _nav(s, tab, f"http://public.test:{P}/start")
            res, asked = await _nav(s, tab, f"http://public.test:{P}/r302", "approve_once")
            assert len(asked) == 1 and res.get("ok") is True, res
            assert f"127.0.0.1:{L}" in _note(res, "local_network_note"), res
            assert await _tab_url(s, tab) == f"http://127.0.0.1:{L}"
            assert (await _raw_tab_url(s, tab)).startswith(f"http://127.0.0.1:{L}/secret")
            text = await _text(s, tab)
            assert text.get("ok") and LOCAL_MARKER in json.dumps(text), text

            # The approval was for that one navigation: the next redirect asks again
            await _nav(s, tab, f"http://public.test:{P}/start")
            res, asked = await _nav(s, tab, f"http://public.test:{P}/r302", "deny")
            assert len(asked) == 1 and res["ok"] is False, res

            # public -> public redirect: nothing to ask
            start = len(s.ui_events)
            res = await s.ipc.call_tool("browser_navigate", {"tab_id": tab, "url": f"http://public.test:{P}/r302_public"})
            assert res.get("ok") is True and not _approvals(s, start), res
            text = await _text(s, tab)
            assert "PUBLIC_PLAIN_OK" in json.dumps(text), text
    finally:
        local.close()
        pub.close()


@needs_chrome
async def test_live_late_script_rebinding_hub_port_iframe_and_user_tab(tmp_path: Path, public_dns: None) -> None:
    local = _Server(_local_routes())
    user_local = _Server(_local_routes())  # a local page the user opens themselves (not allowlisted)
    pub = _Server()
    pub.routes.update(_public_routes(local.port))
    L, P = local.port, pub.port
    try:
        async with _session(tmp_path, pub, "balanced") as s:
            tab = await s.tab_id(f"public.test:{P}")

            # A page that navigates itself after browser_navigate returned: Chrome shows its blocked page
            hits0 = len(local.hits)
            start = len(s.ui_events)
            res = await s.ipc.call_tool("browser_navigate", {"tab_id": tab, "url": f"http://public.test:{P}/delayed"})
            assert res.get("ok") is True, res
            for _ in range(60):
                if f":{L}/secret" in await _raw_tab_url(s, tab):
                    break
                await asyncio.sleep(0.1)
            text = await _text(s, tab)
            assert text["ok"] is False and text.get("local_network_blocked") is True, text
            assert "blocked page" in _note(text, "local_network_notice"), text
            assert "browser_navigate" in text["local_network_notice"], text
            assert not _leaks(text) and not _approvals(s, start), text
            entry = await _tab_entry(s, tab)
            assert LOCAL_TITLE not in json.dumps(entry), entry
            assert "/secret" not in local.hits[hits0:], local.hits[hits0:]

            # DNS rebinding: the name looked public to the Hub, Chrome connected to loopback
            await _nav(s, tab, f"http://public.test:{P}/start")
            res, asked = await _nav(s, tab, f"http://rebind.test:{L}/secret", "deny")
            assert len(asked) == 1 and "rebind.test" in asked[0]["reason"], asked
            assert res["ok"] is False and res.get("local_network_blocked") is True, res
            assert "rebind.test resolved to a loopback" in res["error"], res
            assert not _leaks(res)
            text = await _text(s, tab)
            assert text.get("ok") and not _leaks(text), text

            # A redirect to that name now stops before Chrome sends the request
            hits0 = len(local.hits)
            res, asked = await _nav(s, tab, f"http://public.test:{P}/r302_rebind", "deny")
            assert len(asked) == 1 and res["ok"] is False and not _leaks(res), res
            assert "/secret" not in local.hits[hits0:], local.hits[hits0:]

            # The Hub port behind a rebinding name: refused in every mode, nobody is asked.
            # (A good step first: three refusals in a row would switch the safety gate to Ask first.)
            await _nav(s, tab, f"http://public.test:{P}/start")
            hub_port = s.state.config.port
            start = len(s.ui_events)
            res = await s.ipc.call_tool("browser_navigate", {"tab_id": tab, "url": f"http://rebind.test:{hub_port}/"})
            assert res["ok"] is False and "Blocked by security policy" in res["error"], res
            assert f"Hub port {hub_port}" in res["error"] and not _approvals(s, start), res

            # An iframe on a public page cannot load an unapproved local document
            hits0 = len(local.hits)
            res = await s.ipc.call_tool("browser_navigate", {"tab_id": tab, "url": f"http://public.test:{P}/frame_page"})
            assert res.get("ok") is True, res
            await asyncio.sleep(0.5)
            text = await _text(s, tab)
            assert "/frame" not in local.hits[hits0:], local.hits[hits0:]
            notices = _note(res, "local_network_notice") + _note(text, "local_network_notice")
            assert "an iframe tried to open" in notices, (res, text)
            assert not _leaks(text), text

            # A local page the user opened in their own tab can still be read (it was the user's choice)
            created = await s.sw_cdp.eval_val(
                f"chrome.tabs.create({{ url: 'http://127.0.0.1:{user_local.port}/secret' }}).then(t => t.id)"
            )
            for _ in range(50):
                if "/secret" in user_local.hits:
                    break
                await asyncio.sleep(0.1)
            await asyncio.sleep(0.5)
            text = await _text(s, int(created))
            assert text.get("ok") is True and LOCAL_MARKER in json.dumps(text), text
    finally:
        local.close()
        user_local.close()
        pub.close()


@needs_chrome
async def test_live_unattended_refuses_redirect_and_rebinding_keeps_allowlisted(tmp_path: Path, public_dns: None) -> None:
    local = _Server(_local_routes())
    dev = _Server(_local_routes())  # the user's allowlisted dev server
    pub = _Server()
    pub.routes.update(_public_routes(local.port))
    pub.routes["/to_dev"] = _redirect(f"http://127.0.0.1:{dev.port}/secret")
    L, P = local.port, pub.port
    try:
        async with _session(tmp_path, pub, "unattended", allow=(f"127.0.0.1:{dev.port}",)) as s:
            tab = await s.tab_id(f"public.test:{P}")
            for url in (f"http://public.test:{P}/r302", f"http://public.test:{P}/script", f"http://rebind.test:{L}/secret"):
                await _nav(s, tab, f"http://public.test:{P}/start")
                res, asked = await _nav(s, tab, url)
                assert not asked, url
                assert res["ok"] is False and res.get("local_network_blocked") is True, (url, res)
                assert "Blocked by security policy" in res["error"] and "unattended mode" in res["error"], res
                assert "local_network_allowlist" in res["error"] and not _leaks(res), res
                text = await _text(s, tab)
                assert text.get("ok") and not _leaks(text), (url, text)

            # A redirect to the allowlisted dev server goes through without asking
            await _nav(s, tab, f"http://public.test:{P}/start")
            res, asked = await _nav(s, tab, f"http://public.test:{P}/to_dev")
            assert res.get("ok") is True and not asked, res
            # The extension has the allowlist, so it never stopped this load; top-level result url is origin-only.
            assert str(res["result"]["url"]) == f"http://127.0.0.1:{dev.port}", res
            assert (await _raw_tab_url(s, tab)).startswith(f"http://127.0.0.1:{dev.port}/secret")
            text = await _text(s, tab)
            assert LOCAL_MARKER in json.dumps(text), text
            # ... and so does a direct navigation to it
            res, asked = await _nav(s, tab, f"http://127.0.0.1:{dev.port}/secret")
            assert res.get("ok") is True and not asked, res
    finally:
        local.close()
        dev.close()
        pub.close()


@needs_chrome
async def test_live_public_page_subresources_blocked_by_chrome_lna(tmp_path: Path, public_dns: None) -> None:
    """fetch / img from a page Chrome treats as public: Chrome's Local Network Access refuses them."""
    local = _Server(_local_routes())
    pub = _Server()
    pub.routes.update(_public_routes(local.port))
    P = pub.port
    lna = (f"--ip-address-space-overrides=127.0.0.1:{P}=public",)
    try:
        async with _session(tmp_path, pub, "balanced", extra=lna) as s:
            tab = await s.tab_id(f"public.test:{P}")
            hits0 = len(local.hits)
            start = len(s.ui_events)
            res = await s.ipc.call_tool("browser_navigate", {"tab_id": tab, "url": f"http://public.test:{P}/sub"})
            assert res.get("ok") is True, res
            await asyncio.sleep(1.5)
            text = await _text(s, tab)
            assert text.get("ok") and "FETCH_ERR" in json.dumps(text) and not _leaks(text), text
            title = await s.run_js(tab, "() => document.title")
            assert "img-error" in str(title), title
            assert [h for h in local.hits[hits0:] if not h.startswith("OPTIONS")] == [], local.hits[hits0:]
            assert not _approvals(s, start)
    finally:
        local.close()
        pub.close()
