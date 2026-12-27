"""Live: real Chrome for Testing, the real unpacked extension and a real Hub.

E1/M14  the Hub's warnings (no browser tools, no agy terminal sandbox) reach the Side Panel as a
        system message, once each, and come back after the panel is reopened
E5      the mic permission popup is styled under the extension CSP (style-src 'self')
"""

from __future__ import annotations

import asyncio
import json
import subprocess
from pathlib import Path

import pytest

from hub.agy_environment import check_agent_environment
from tests._live_ext_harness import LiveSession, find_chrome_for_testing, start_http_server
from tests.test_agent_environment import _fake_proc, fake_agy_that_logs_no_sandbox

pytestmark = pytest.mark.live_chrome

CFT = find_chrome_for_testing()
needs_chrome = pytest.mark.skipif(CFT is None, reason="Chrome for Testing not installed")

PAGE = '<!DOCTYPE html><html><head><meta charset="utf-8"><title>Notice</title></head><body><p>hello</p></body></html>'
SYSTEM_TEXTS = "Array.from(document.querySelectorAll('#messages .msg.system')).map((n) => n.innerText)"


async def _wait_js(cdp: object, expr: str, timeout: float = 15.0) -> object:
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    val = None
    while loop.time() < end:
        try:
            val = await cdp.eval_val(expr)  # type: ignore[attr-defined]
        except Exception:
            val = None
        if val:
            return val
        await asyncio.sleep(0.15)
    return val


@needs_chrome
async def test_live_agent_notices_reach_the_side_panel_and_mic_popup_is_styled(tmp_path: Path) -> None:
    httpd, port = start_http_server({"/n": PAGE})
    try:
        async with LiveSession(work_dir=tmp_path, initial_url=f"http://127.0.0.1:{port}/n",
                               policy_mode="strict", chrome_bin=CFT) as s:
            # A home with no antigravity-chrome MCP entry, where agy has already run once and logged
            # "Terminal sandbox unavailable" (the fake agy writes that line like agy 1.5.23 does).
            home = tmp_path / "agyhome"
            home.mkdir()
            fake = fake_agy_that_logs_no_sandbox(tmp_path, home)
            subprocess.run([str(fake)], stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=True)
            runner = s.state.agent_runner
            runner.config.agy_binary = str(fake)
            runner.environment_check = lambda: check_agent_environment(
                home=home, proc_root=_fake_proc(tmp_path / "proc", "0"))

            await runner.prewarm()  # what the Side Panel's prewarm_agent does
            texts = await _wait_js(
                s.sp_cdp,
                f"(() => {{ const t = {SYSTEM_TEXTS}; "
                "return t.some((x) => x.includes('no browser tools')) && t.some((x) => x.includes('terminal sandbox')) ? t : null; })()",
            )
            assert texts, f"warnings did not reach the Side Panel: {await s.sp_cdp.eval_val(SYSTEM_TEXTS)}"
            tools_msg = next(t for t in texts if "no browser tools" in t)
            assert "scripts/register_mcp.py --apply" in tools_msg
            sandbox_msg = next(t for t in texts if "terminal sandbox" in t)
            assert "AppArmor restricts unprivileged user namespaces" in sandbox_msg

            # A second agy start sends the same warnings again; the panel shows each only once
            await runner.stop()
            await runner.prewarm()
            await asyncio.sleep(1.0)
            again = await s.sp_cdp.eval_val(SYSTEM_TEXTS)
            assert sum("no browser tools" in t for t in again) == 1
            assert sum("terminal sandbox" in t for t in again) == 1

            # A reopened panel still gets them from the service worker
            await s.sp_cdp.eval_val("location.reload(), true")
            reopened = await _wait_js(
                s.sp_cdp,
                f"(() => {{ const t = {SYSTEM_TEXTS}; "
                "return t.some((x) => x.includes('no browser tools')) && t.some((x) => x.includes('terminal sandbox')) ? t : null; })()",
            )
            assert reopened, f"reopened panel lost the warnings: {await s.sp_cdp.eval_val(SYSTEM_TEXTS)}"

            # The Hub status carries the same warnings
            status = await s.state.agent_environment_status()
            assert {n["code"] for n in status["notices"]} == {"browser_tools_missing", "terminal_sandbox_unavailable"}

            # E5: the mic popup's stylesheet loads under the extension CSP
            ext_id = await s.sp_cdp.eval_val("chrome.runtime.id")
            await s.sp_cdp.send("Page.enable")
            await s.sp_cdp.send("Page.addScriptToEvaluateOnNewDocument", {"source": (
                "window.__cspv = []; document.addEventListener('securitypolicyviolation', "
                "(e) => window.__cspv.push(e.effectiveDirective + ' ' + e.blockedURI));")})
            await s.sp_cdp.send("Page.navigate", {"url": f"chrome-extension://{ext_id}/mic-permission.html"})
            ready = await _wait_js(
                s.sp_cdp,
                "location.pathname === '/mic-permission.html' && document.readyState === 'complete'",
            )
            assert ready, "mic-permission.html did not load"
            look = await s.sp_cdp.eval_val(
                "JSON.stringify({ sheets: document.styleSheets.length, inline: document.querySelectorAll('style').length,"
                " bg: getComputedStyle(document.body).backgroundColor, pad: getComputedStyle(document.body).paddingTop,"
                " theme: document.documentElement.dataset.theme, csp: window.__cspv || null })"
            )
            got = json.loads(look)
            assert got["inline"] == 0 and got["sheets"] == 1, got
            # Before E5 the inline <style> was blocked: transparent background, no padding
            # UI redesign: the light theme background is now the neutral #fafafa (was warm #faf9f5)
            want_bg = {"dark": "rgb(25, 25, 25)", "light": "rgb(250, 250, 250)"}[got["theme"]]
            assert got["bg"] == want_bg and got["pad"] == "24px", got
            assert got["csp"] is not None, "the CSP violation listener did not run"
            assert not [v for v in got["csp"] if v.startswith("style-src")], got
            await runner.stop()
    finally:
        httpd.shutdown()
