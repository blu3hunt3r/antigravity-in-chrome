"""Live regressions for the agy smoke-test issues A1, A6 and A7 (Chrome for Testing + unpacked extension + Hub).

A1  A tab that leaves for chrome://settings (Chrome detaches the debugger before tabs.onUpdated) or about:blank
    (Page.frameNavigated first) loses the earlier page's console and network logs. An allowed navigation keeps
    them (T5).
A6  browser_type_text with a line break into a single-line field asks first, and nothing reaches the page (no
    click, no focus, no key) before the user answers. Approved, it types and presses Enter as before. A textarea
    types line breaks without asking (M6).
A7  An alert opened by the Enter stops the typing: the result counts what was typed and what was not, and says a
    dialog is open.
A5 and A9 are covered by tests/test_smoke_fixes_logic.mjs, test_t4 and the notes' repro scripts.
"""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path

import pytest

from tests._live_ext_harness import LiveSession, find_chrome_for_testing, start_http_server

pytestmark = pytest.mark.live_chrome

CFT = find_chrome_for_testing()
needs_chrome = pytest.mark.skipif(CFT is None, reason="Chrome for Testing not installed")

LOG_PAGES = {
    "/pageA": "<!doctype html><title>A</title><body><script>console.log('SENSITIVE_A_LOG'); fetch('/secret_api').catch(()=>{});</script></body>",
    "/secret_api": "{}",
    "/pageB": "<!doctype html><title>B</title><body><h1>Clean Page B</h1></body>",
}

TYPE_PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>A6 A7</title></head><body>
<form id="f" onsubmit="event.preventDefault(); window.__hits.formSubmit++;">
  <label for="in">Search Box</label>
  <input id="in" type="text" onfocus="window.__hits.focus++" onclick="window.__hits.click++"
    onpointerdown="window.__hits.pointer++" onkeydown="window.__hits.key++">
  <button type="submit">Go</button>
</form>
<label for="ta">Notes Box</label><textarea id="ta"></textarea>
<label for="dlg">Dialog On Enter Input</label>
<input id="dlg" type="text" onkeydown="if(event.key==='Enter'){ event.preventDefault(); alert('ENTER_ALERT'); }">
<script>window.__hits = { formSubmit: 0, focus: 0, click: 0, pointer: 0, key: 0 };</script>
</body></html>"""

RESET = "() => { for (const k of Object.keys(window.__hits)) window.__hits[k] = 0; document.getElementById('in').value = ''; document.activeElement?.blur?.(); return true; }"
HITS = "() => ({ ...window.__hits, value: document.getElementById('in').value, active: document.activeElement?.id || '' })"


def _ref(snapshot: str, label: str) -> str:
    m = re.search(r"\[(ref_(?:f\d+_)?\d+)\][^\n]*" + re.escape(label), snapshot)
    assert m, f"{label!r} not in snapshot:\n{snapshot}"
    return m.group(1)


async def _logs(s: LiveSession, tab: int) -> str:
    con = await s.ipc.call_tool("browser_read_console", {"tab_id": tab})
    net = await s.ipc.call_tool("browser_read_network", {"tab_id": tab})
    return json.dumps(con) + json.dumps(net)


async def _until_logged(s: LiveSession, tab: int) -> None:
    for _ in range(50):
        text = await _logs(s, tab)
        if "SENSITIVE_A_LOG" in text and "/secret_api" in text:
            return
        await asyncio.sleep(0.1)
    raise AssertionError("page A's console line and request were not recorded")


@needs_chrome
async def test_live_a1_restricted_or_denied_destination_wipes_the_logs(tmp_path: Path) -> None:
    httpd, port = start_http_server(LOG_PAGES)
    origin = f"http://127.0.0.1:{port}"
    try:
        async with LiveSession(work_dir=tmp_path, initial_url=f"{origin}/pageA", policy_mode="unattended", chrome_bin=CFT) as s:
            tab = await s.tab_id(f"127.0.0.1:{port}")
            await s.ipc.call_tool("browser_read_console", {"tab_id": tab})  # attach
            await s.ipc.call_tool("browser_navigate", {"tab_id": tab, "url": f"{origin}/pageA"})
            await _until_logged(s, tab)

            # T5: an allowed navigation keeps the logs
            await s.ipc.call_tool("browser_navigate", {"tab_id": tab, "url": f"{origin}/pageB"})
            assert "SENSITIVE_A_LOG" in await _logs(s, tab)

            for destination in ("chrome://settings", "about:blank"):
                await s.ipc.call_tool("browser_navigate", {"tab_id": tab, "url": f"{origin}/pageA"})
                await _until_logged(s, tab)
                # The user (not the agent) sends the tab away, then back to a clean page
                await s.sw_cdp.eval_val(f"chrome.tabs.update({tab}, {{ url: {destination!r} }})")
                await asyncio.sleep(0.8)
                await s.sw_cdp.eval_val(f"chrome.tabs.update({tab}, {{ url: {origin + '/pageB'!r} }})")
                await asyncio.sleep(0.8)
                text = await _logs(s, tab)
                assert "SENSITIVE_A_LOG" not in text, f"console line survived {destination}"
                assert "/secret_api" not in text, f"request survived {destination}"
    finally:
        httpd.shutdown()


@needs_chrome
async def test_live_a6_nothing_reaches_the_page_before_approval_and_a7_dialog_counts(tmp_path: Path) -> None:
    httpd, port = start_http_server({"/a6": TYPE_PAGE})
    try:
        async with LiveSession(work_dir=tmp_path, initial_url=f"http://127.0.0.1:{port}/a6", policy_mode="balanced", chrome_bin=CFT) as s:
            tab = await s.tab_id(f"127.0.0.1:{port}")
            snap = (await s.ipc.call_tool("browser_read_page", {"tab_id": tab, "viewport_only": False}))["result"]["snapshot"]
            field, notes = _ref(snap, "Search Box"), _ref(snap, "Notes Box")

            # Denied: the page saw nothing before the card was answered, and nothing after
            await s.run_js(tab, RESET)
            start = len(s.ui_events)
            task = asyncio.create_task(s.ipc.call_tool("browser_type_text", {"tab_id": tab, "ref_id": field, "text": "hello\nworld"}))
            req = await s.next_approval(start)
            assert "presses Enter" in (await s.card_text()) or "presses Enter" in str(req.get("reason")), req
            hits = await s.run_js(tab, HITS)
            assert hits == {"formSubmit": 0, "focus": 0, "click": 0, "pointer": 0, "key": 0, "value": "", "active": ""}, hits
            s.decide(req, "deny")
            assert (await task)["ok"] is False
            hits = await s.run_js(tab, HITS)
            assert hits["click"] == hits["focus"] == hits["key"] == hits["formSubmit"] == 0 and hits["value"] == "", hits

            # Approved: the normal flow, clicked, typed and submitted with Enter
            await s.run_js(tab, RESET)
            start = len(s.ui_events)
            task = asyncio.create_task(s.ipc.call_tool("browser_type_text", {"tab_id": tab, "ref_id": field, "text": "approved\n"}))
            req = await s.next_approval(start)
            assert (await s.run_js(tab, HITS))["click"] == 0
            s.decide(req, "approve_once")
            res = await task
            assert res["ok"] is True, res
            assert res["result"]["submitted"] is True
            hits = await s.run_js(tab, HITS)
            assert hits["click"] >= 1 and hits["focus"] >= 1 and hits["formSubmit"] == 1 and hits["value"] == "approved", hits

            # M6: a textarea takes the line break as text, without asking
            start = len(s.ui_events)
            res = await s.ipc.call_tool("browser_type_text", {"tab_id": tab, "ref_id": notes, "text": "line1\nline2"})
            assert res["ok"] is True, res
            assert await s.run_js(tab, "() => document.getElementById('ta').value") == "line1\nline2"
            assert not any(e.get("type") == "approval_request" for e in s.ui_events[start:])

            # A7: the Enter opens an alert; the rest is not typed, and the result says so
            await s.set_mode("unattended")
            dlg = _ref(snap, "Dialog On Enter Input")
            text = "hi\nNEVER_TYPED_TAIL"
            res = await s.ipc.call_tool("browser_type_text", {"tab_id": tab, "ref_id": dlg, "text": text})
            assert res["ok"] is True, res
            r = res["result"]
            assert (r["typed_chars"], r["not_typed_chars"]) == (3, 16), r
            assert r["dialog_opened"] is True and r["submitted"] is False, r
            assert "browser_handle_dialog" in r["not_typed_reason"], r
            assert (await s.ipc.call_tool("browser_handle_dialog", {"tab_id": tab, "accept": True}))["ok"] is True
            assert await s.run_js(tab, "() => document.getElementById('dlg').value") == "hi"
    finally:
        httpd.shutdown()
