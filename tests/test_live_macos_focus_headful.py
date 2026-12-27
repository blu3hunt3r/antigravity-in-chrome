"""Tier B opt-in headful macOS OS-focus regression gate.

Verifies that when a user is working in another macOS application (e.g. Terminal / Editor / Finder),
running a full background Chrome workflow via MCP — navigate(new_tab), read_page, scroll, click_ref,
type_text, take_screenshot, browser_switch_tab(focus_window=false), and close — NEVER flashes
`Google Chrome for Testing` to the macOS foreground (0 frontmost-app steals across 50ms polls).

Run explicitly on macOS with:
  RUN_HEADFUL_MACOS_FOCUS=1 REQUIRE_LIVE_CHROME=1 .venv/bin/pytest -q tests/test_live_macos_focus_headful.py
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from tests._live_ext_harness import (
    LiveSession,
    require_chrome_for_testing,
    start_http_server,
)

pytestmark = [
    pytest.mark.live_chrome,
    pytest.mark.skipif(sys.platform != "darwin", reason="macOS WindowServer OS-focus gate"),
    pytest.mark.skipif(
        os.environ.get("RUN_HEADFUL_MACOS_FOCUS") != "1",
        reason="Opt-in headful macOS focus test (set RUN_HEADFUL_MACOS_FOCUS=1)",
    ),
]

USER_HTML = """<!doctype html>
<html>
<head><meta charset="utf-8"><title>User Tab</title></head>
<body><h1>User Active Tab</h1></body>
</html>
"""

BG_HTML = """<!doctype html>
<html>
<head><meta charset="utf-8"><title>Background Work Tab</title></head>
<body style="min-height: 2400px; font-family: sans-serif; padding: 24px;">
  <h1>Background Work</h1>
  <button id="work-btn" onclick="document.getElementById('out').textContent = 'clicked'">Run Action</button>
  <input id="work-input" type="text" aria-label="Work Input" />
  <div id="out">ready</div>
  <div style="margin-top: 1800px;" id="tail">Tail</div>
</body>
</html>
"""

_NAME_RE = re.compile(r'"([^"]+)"')


def _extract_ref(snap_result: dict, label: str) -> str | None:
    """Parse a [ref_...] token from browser_read_page's text snapshot lines."""
    snapshot_text = str(snap_result.get("snapshot") or "")
    for line in snapshot_text.splitlines():
        if label in line:
            m = re.search(r"\[(ref_[^\]]+)\]", line)
            if m:
                return m.group(1)
    return None


def _frontmost_app_name() -> str:
    """Query macOS LaunchServices for the current frontmost application name (~3ms, no Accessibility prompt)."""
    front = subprocess.run(
        ["lsappinfo", "front"],
        capture_output=True,
        text=True,
        check=False,
        timeout=2,
    )
    asn = front.stdout.strip()
    if not asn:
        return ""
    info = subprocess.run(
        ["lsappinfo", "info", "-only", "name", "-app", asn],
        capture_output=True,
        text=True,
        check=False,
        timeout=2,
    )
    first_line = info.stdout.splitlines()[0] if info.stdout else ""
    m = _NAME_RE.search(first_line)
    return m.group(1) if m else first_line.strip()


def _activate_app(app_name: str) -> None:
    target = app_name if app_name and "chrome for testing" not in app_name.lower() else "Finder"
    subprocess.run(["open", "-a", target], capture_output=True, check=False, timeout=3)


class _FocusObserver:
    """Out-of-process 50ms macOS frontmost-app observer."""

    def __init__(self) -> None:
        self._stop = threading.Event()
        self.samples: list[tuple[float, str]] = []
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        while not self._stop.is_set():
            name = _frontmost_app_name()
            self.samples.append((time.monotonic(), name))
            self._stop.wait(0.05)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> list[tuple[float, str]]:
        self._stop.set()
        self._thread.join(timeout=2.0)
        return self.samples


@pytest.mark.asyncio
async def test_headful_macos_background_workflow_never_flashes_chrome_to_foreground(
    tmp_path: Path,
) -> None:
    """Headful macOS Chrome for Testing: background MCP workflow must steal OS focus 0 times."""
    chrome_bin = require_chrome_for_testing()
    initial_front_app = _frontmost_app_name() or "Finder"
    if "chrome for testing" in initial_front_app.lower():
        initial_front_app = "Finder"

    httpd, port = start_http_server({"/user": USER_HTML, "/bg": BG_HTML})
    base = f"http://127.0.0.1:{port}"
    try:
        async with LiveSession(
            work_dir=tmp_path,
            initial_url=f"{base}/user",
            policy_mode="unattended",
            chrome_bin=chrome_bin,
            headless=False,
            sidepanel_background=True,
        ) as sess:
            # Return OS focus to the user's app (non-Chrome for Testing) and verify it settled
            _activate_app(initial_front_app)
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                if "chrome for testing" not in _frontmost_app_name().lower():
                    break
                time.sleep(0.05)
            pre_app = _frontmost_app_name()
            assert "chrome for testing" not in pre_app.lower(), (
                f"Failed to move OS focus away from Chrome for Testing before test (front={pre_app!r})"
            )

            observer = _FocusObserver()
            observer.start()
            try:
                client = sess.open_mcp_client("mcp-headful-focus")
                before = await sess.get_window_and_tab_state()
                user_tab = next(t for t in before["tabs"] if "/user" in t["url"])

                # 1. Open background tab
                nav = await client.call_tool("browser_navigate", {"url": f"{base}/bg", "new_tab": True})
                assert nav.get("ok"), f"navigate failed: {nav}"
                bg_tab_id = int(nav["result"]["tab_id"])

                # 2. Read page snapshot and extract real refs (fail loudly if missing!)
                snap = await client.call_tool("browser_read_page", {"tab_id": bg_tab_id, "interactive_only": True})
                assert snap.get("ok"), f"read_page failed: {snap}"
                btn_ref = _extract_ref(snap["result"], "Run Action")
                inp_ref = _extract_ref(snap["result"], "Work Input")
                assert btn_ref is not None, f"Failed to extract button ref from snapshot: {snap['result']}"
                assert inp_ref is not None, f"Failed to extract input ref from snapshot: {snap['result']}"

                # 3. Scroll background tab
                scr = await client.call_tool("browser_scroll", {"tab_id": bg_tab_id, "direction": "down", "amount": 500})
                assert scr.get("ok"), f"scroll failed: {scr}"

                # 4. Click + type on background tab (unconditional + DOM verified)
                clk = await client.call_tool("browser_click_ref", {"tab_id": bg_tab_id, "ref_id": btn_ref})
                assert clk.get("ok"), f"click_ref failed: {clk}"
                out_text = await sess.run_js(bg_tab_id, "() => document.getElementById('out')?.textContent")
                assert out_text == "clicked", f"click_ref did not mutate DOM in background: {out_text!r}"

                typ = await client.call_tool(
                    "browser_type_text",
                    {"tab_id": bg_tab_id, "ref_id": inp_ref, "text": "zero-flash"},
                )
                assert typ.get("ok"), f"type_text failed: {typ}"
                inp_val = await sess.run_js(bg_tab_id, "() => document.getElementById('work-input')?.value")
                assert inp_val == "zero-flash", f"type_text did not update input in background: {inp_val!r}"

                # 5. Screenshot background tab (CDP background capture)
                shot = await client.call_tool("browser_take_screenshot", {"tab_id": bg_tab_id})
                assert shot.get("ok"), f"screenshot failed: {shot}"

                # 6. browser_switch_tab(focus_window=false) must NOT steal OS window focus!
                sw = await client.call_tool(
                    "browser_switch_tab",
                    {"tab_id": bg_tab_id, "focus_window": False},
                )
                assert sw.get("ok"), f"switch_tab failed: {sw}"

                # 7. Switch back to user tab silently and close session tabs
                sw_back = await client.call_tool(
                    "browser_switch_tab",
                    {"tab_id": user_tab["id"], "focus_window": False},
                )
                assert sw_back.get("ok"), f"switch_tab back failed: {sw_back}"
                closed = await client.call_tool("browser_session_tabs", {"action": "close_session_tabs"})
                assert closed.get("ok"), f"close_session_tabs failed: {closed}"

                # Brief settle window to catch any delayed focus bounce
                time.sleep(0.25)
            finally:
                samples = observer.stop()

            assert len(samples) >= 5, f"Focus observer collected too few samples: {len(samples)}"
            steals = [app for _, app in samples if "chrome for testing" in app.lower()]
            assert steals == [], (
                f"Background workflow stole macOS OS focus to Google Chrome for Testing "
                f"({len(steals)}/{len(samples)} samples): {steals[:5]}"
            )
    finally:
        httpd.shutdown()
