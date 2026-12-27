"""Tier A real Chrome for Testing E2E suite: background focus, multi-session isolation,
Service Worker restart recovery, and Hands-free mode restoration across reconnects.

Uses isolated Chrome for Testing + real unpacked extension + real Hub on loopback.
Set REQUIRE_LIVE_CHROME=1 to fail instead of skipping when CfT is unavailable.
"""

from __future__ import annotations

import asyncio
import re
from pathlib import Path

import pytest

from tests._live_ext_harness import (
    LiveSession,
    require_chrome_for_testing,
    start_http_server,
)

pytestmark = pytest.mark.live_chrome


USER_HTML = """<!doctype html>
<html>
<head><meta charset="utf-8"><title>User Working Tab</title></head>
<body>
  <h1>User Active Tab</h1>
  <script>
    window.__blurCount = 0;
    window.__visChanges = 0;
    window.addEventListener("blur", () => { window.__blurCount += 1; });
    document.addEventListener("visibilitychange", () => { window.__visChanges += 1; });
  </script>
</body>
</html>
"""

BG_APP_HTML = """<!doctype html>
<html>
<head><meta charset="utf-8"><title>Background App</title></head>
<body style="min-height: 2400px; font-family: sans-serif; padding: 24px;">
  <h1>Background Work Page</h1>
  <button id="go-btn" onclick="document.getElementById('status').textContent = 'clicked'">Click Me</button>
  <input id="note-input" type="text" aria-label="Note Box" />
  <div id="status">idle</div>
  <div style="margin-top: 1800px;" id="bottom-marker">Bottom</div>
</body>
</html>
"""

SESSION_A_HTML = "<!doctype html><html><head><title>Session A Page</title></head><body><h1>Session A Secret</h1></body></html>"
SESSION_B_HTML = "<!doctype html><html><head><title>Session B Page</title></head><body><h1>Session B Secret</h1></body></html>"


def _extract_ref(snap_result: dict, label: str) -> str | None:
    """Parse a [ref_...] token from browser_read_page's text snapshot lines."""
    snapshot_text = str(snap_result.get("snapshot") or "")
    for line in snapshot_text.splitlines():
        if label in line:
            m = re.search(r"\[(ref_[^\]]+)\]", line)
            if m:
                return m.group(1)
    return None


@pytest.mark.asyncio
async def test_live_background_workflow_never_steals_user_tab_focus(tmp_path: Path) -> None:
    """Real Chrome: navigate/read/scroll/click/type/screenshot/close on a background tab keep user tab active."""
    chrome_bin = require_chrome_for_testing()
    httpd, port = start_http_server({"/user": USER_HTML, "/bg": BG_APP_HTML})
    base = f"http://127.0.0.1:{port}"
    try:
        async with LiveSession(
            work_dir=tmp_path,
            initial_url=f"{base}/user",
            policy_mode="unattended",
            chrome_bin=chrome_bin,
            sidepanel_background=True,
        ) as sess:
            client = sess.open_mcp_client("mcp-bg-focus")
            before = await sess.get_window_and_tab_state()
            user_tab = next(t for t in before["tabs"] if "/user" in t["url"])
            assert user_tab["active"] is True

            # 1. Open background tab via browser_navigate(new_tab=true)
            nav = await client.call_tool("browser_navigate", {"url": f"{base}/bg", "new_tab": True})
            assert nav.get("ok"), f"navigate failed: {nav}"
            bg_tab_id = int(nav["result"]["tab_id"])
            assert bg_tab_id != user_tab["id"]

            # 2. Read page snapshot on background tab
            snap = await client.call_tool("browser_read_page", {"tab_id": bg_tab_id, "interactive_only": True})
            assert snap.get("ok"), f"read_page failed: {snap}"
            snap_text = str(snap["result"])
            assert "Click Me" in snap_text

            # Extract button and input refs from text snapshot (fail loudly if missing!)
            btn_ref = _extract_ref(snap["result"], "Click Me")
            inp_ref = _extract_ref(snap["result"], "Note Box")
            assert btn_ref is not None, f"Failed to extract button ref from snapshot: {snap['result']}"
            assert inp_ref is not None, f"Failed to extract input ref from snapshot: {snap['result']}"

            # 3. Scroll background tab
            sc = await client.call_tool("browser_scroll", {"tab_id": bg_tab_id, "direction": "down", "amount": 400})
            assert sc.get("ok"), f"scroll failed: {sc}"

            # 4. Click button & type into input on background tab (unconditional)
            clk = await client.call_tool("browser_click_ref", {"tab_id": bg_tab_id, "ref_id": btn_ref})
            assert clk.get("ok"), f"click_ref failed: {clk}"
            status_text = await sess.run_js(bg_tab_id, "() => document.getElementById('status')?.textContent")
            assert status_text == "clicked", f"click_ref did not mutate DOM: {status_text!r}"

            typ = await client.call_tool(
                "browser_type_text", {"tab_id": bg_tab_id, "ref_id": inp_ref, "text": "hello-bg"}
            )
            assert typ.get("ok"), f"type_text failed: {typ}"
            inp_val = await sess.run_js(bg_tab_id, "() => document.getElementById('note-input')?.value")
            assert inp_val == "hello-bg", f"type_text did not update input: {inp_val!r}"

            # 5. Screenshot background tab
            shot = await client.call_tool("browser_take_screenshot", {"tab_id": bg_tab_id})
            assert shot.get("ok"), f"screenshot failed: {shot}"

            # 6. Verify user foreground tab NEVER lost active state, visibility, or focus
            mid = await sess.get_window_and_tab_state()
            user_now = next(t for t in mid["tabs"] if t["id"] == user_tab["id"])
            assert user_now["active"] is True, f"user tab lost active state: {mid['tabs']}"
            user_events = await sess.run_js(
                user_tab["id"],
                "() => ({ blur: window.__blurCount, vis: window.__visChanges, state: document.visibilityState })",
            )
            assert user_events["state"] == "visible", f"user tab visibility changed: {user_events}"
            assert user_events["vis"] == 0, f"unexpected visibilitychange on user tab: {user_events}"
            assert user_events["blur"] == 0, f"unexpected blur event on user tab: {user_events}"

            # 7. Close background tab cleanly
            cls = await client.call_tool("browser_close_tab", {"tab_id": bg_tab_id})
            assert cls.get("ok"), f"close_tab failed: {cls}"
    finally:
        httpd.shutdown()


@pytest.mark.asyncio
async def test_live_concurrent_mcp_sessions_isolated_and_survive_sw_restart(tmp_path: Path) -> None:
    """Real Chrome: two concurrent MCP sessions get separate groups/colors, cannot touch each other's tabs,
    and preserve isolation after a real Service Worker termination & respawn."""
    chrome_bin = require_chrome_for_testing()
    httpd, port = start_http_server({"/user": USER_HTML, "/a": SESSION_A_HTML, "/b": SESSION_B_HTML})
    base = f"http://127.0.0.1:{port}"
    try:
        async with LiveSession(
            work_dir=tmp_path,
            initial_url=f"{base}/user",
            policy_mode="unattended",
            chrome_bin=chrome_bin,
            sidepanel_background=True,
        ) as sess:
            client_a = sess.open_mcp_client("mcp-iso-alpha")
            client_b = sess.open_mcp_client("mcp-iso-beta")

            nav_a = await client_a.call_tool("browser_navigate", {"url": f"{base}/a", "new_tab": True})
            nav_b = await client_b.call_tool("browser_navigate", {"url": f"{base}/b", "new_tab": True})
            assert nav_a.get("ok") and nav_b.get("ok")
            tab_a = int(nav_a["result"]["tab_id"])
            tab_b = int(nav_b["result"]["tab_id"])

            # Put each session into its own tab group and verify distinct groups + colors
            grp_a = await client_a.call_tool("browser_session_tabs", {"action": "ensure_group"})
            grp_b = await client_b.call_tool("browser_session_tabs", {"action": "ensure_group"})
            assert grp_a.get("ok") and grp_b.get("ok")
            live_state = await sess.get_window_and_tab_state()
            by_id = {t["id"]: t for t in live_state["tabs"]}
            assert by_id[tab_a]["groupId"] != -1
            assert by_id[tab_b]["groupId"] != -1
            assert by_id[tab_a]["groupId"] != by_id[tab_b]["groupId"]
            groups_by_id = {g["id"]: g for g in live_state["tabGroups"]}
            assert groups_by_id[by_id[tab_a]["groupId"]]["color"] != groups_by_id[by_id[tab_b]["groupId"]]["color"]

            # Listing & cross-session access checks
            list_a = await client_a.call_tool("browser_list_tabs", {})
            assert list_a.get("ok")
            ids_a = [t["id"] for t in list_a["result"]["tabs"]]
            assert tab_a in ids_a and tab_b not in ids_a

            cross_read = await client_a.call_tool("browser_get_page_text", {"tab_id": tab_b})
            assert not cross_read.get("ok"), f"Session A unexpectedly read Session B tab: {cross_read}"
            assert cross_read.get("error_code") == "session_isolation_denied", f"Expected session_isolation_denied: {cross_read}"
            cross_close = await client_a.call_tool("browser_close_tab", {"tab_id": tab_b})
            assert not cross_close.get("ok"), f"Session A unexpectedly closed Session B tab: {cross_close}"
            assert cross_close.get("error_code") == "session_isolation_denied", f"Expected session_isolation_denied: {cross_close}"

            # Real Service Worker restart (target close + respawn, preserving chrome.storage.session)
            await sess.restart_service_worker()
            await asyncio.sleep(0.4)

            # Isolation must STILL hold after SW cold wake!
            cross_after_wake = await client_a.call_tool("browser_close_tab", {"tab_id": tab_b})
            assert not cross_after_wake.get("ok"), f"Isolation broke after SW restart: {cross_after_wake}"
            assert cross_after_wake.get("error_code") == "session_isolation_denied", (
                f"Expected session_isolation_denied after SW restart: {cross_after_wake}"
            )

            # Session A cleanup must close ONLY Session A's tab, leaving Session B intact
            cleanup_a = await client_a.call_tool("browser_session_tabs", {"action": "close_session_tabs"})
            assert cleanup_a.get("ok"), f"cleanup A failed: {cleanup_a}"
            after_cleanup = await sess.get_window_and_tab_state()
            remaining_ids = {t["id"] for t in after_cleanup["tabs"]}
            assert tab_a not in remaining_ids
            assert tab_b in remaining_ids

            # Clean up Session B
            await client_b.call_tool("browser_close_tab", {"tab_id": tab_b})
    finally:
        httpd.shutdown()


@pytest.mark.asyncio
async def test_live_hands_free_mode_survives_sw_restart(tmp_path: Path) -> None:
    """Real Chrome: Hands-free (unattended) mode persists across a real SW restart and WS reconnect."""
    chrome_bin = require_chrome_for_testing()
    httpd, port = start_http_server({"/user": USER_HTML, "/bg": BG_APP_HTML})
    base = f"http://127.0.0.1:{port}"
    try:
        async with LiveSession(
            work_dir=tmp_path,
            initial_url=f"{base}/user",
            policy_mode="unattended",
            chrome_bin=chrome_bin,
            sidepanel_background=True,
        ) as sess:
            client = sess.open_mcp_client("mcp-hf-reconnect")
            assert sess.state.policy.mode.value == "unattended"

            # Real SW termination + respawn + WS reconnect
            await sess.restart_service_worker()
            await asyncio.sleep(0.4)

            assert sess.state.policy.mode.value == "unattended"
            nav = await client.call_tool("browser_navigate", {"url": f"{base}/bg", "new_tab": True})
            assert nav.get("ok"), f"Hands-free navigation failed after SW restart: {nav}"
            await client.call_tool("browser_close_tab", {"tab_id": int(nav["result"]["tab_id"])})
    finally:
        httpd.shutdown()
