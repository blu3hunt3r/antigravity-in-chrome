"""Live W5_MODES: terminal sessions get their own mode, and the user's modes survive a new control key.

Real Chrome for Testing + the unpacked extension + a real Hub (tests/_live_ext_harness.py):

1. The side panel page sets its own mode to Ask first and "Terminal sessions" to Hands-free.
2. An IPC (MCP path) browser_navigate to the fixture page then runs without asking, as Hands-free.
3. A new control key (the worker's session key removed, then a reconnect, as after an extension
   reload): the Hub resets both modes to Ask first, the extension puts the saved choices back with one
   signed policy_update, and the side panel says both things. The choices live in the extension
   origin's IndexedDB: a script injected into the web page cannot read them.
4. With nothing saved, a new key leaves Ask first, and terminal sessions ask again. Relaxed modes that
   a page-renderer script planted under the old chrome.storage.local key are ignored and removed.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from hub.protocol import PolicyUpdateMsg
from hub.ws_handler import KEY_RESET_NOTICE
from tests._live_ext_harness import LiveSession, find_chrome_for_testing, start_http_server

pytestmark = pytest.mark.live_chrome

CFT = find_chrome_for_testing()
needs_chrome = pytest.mark.skipif(CFT is None, reason="Chrome for Testing not installed")

PAGE_A = "<!DOCTYPE html><html><head><title>Mode page A</title></head><body><p>Page A</p></body></html>"
PAGE_B = "<!DOCTYPE html><html><head><title>Mode page B</title></head><body><p>Page B</p></body></html>"
RESTORED = "Restored your saved modes: side panel Ask first, terminal sessions Hands-free."


async def _wait(pred: Any, timeout: float = 15.0, interval: float = 0.1) -> bool:
    end = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < end:
        if await pred() if asyncio.iscoroutinefunction(pred) else pred():
            return True
        await asyncio.sleep(interval)
    return bool(await pred() if asyncio.iscoroutinefunction(pred) else pred())


# The worker keeps the saved modes in the extension origin's IndexedDB (extension/lib/mode_store.js)
_IDB = """
  const db = await new Promise((resolve, reject) => {
    const r = indexedDB.open('agyModeMemory', 1);
    r.onupgradeneeded = () => { if (!r.result.objectStoreNames.contains('kv')) r.result.createObjectStore('kv'); };
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
  const run = (mode, fn) => new Promise((resolve, reject) => {
    const tx = db.transaction('kv', mode);
    const req = fn(tx.objectStore('kv'));
    tx.oncomplete = () => resolve(req.result);
    tx.onerror = () => reject(tx.error);
  });
"""


async def _saved_modes(s: LiveSession) -> Any:
    """What the worker saved, read from its IndexedDB (JSON text; "null" when nothing is saved)."""
    return await s.sw_cdp.eval_val(
        f"""(async () => {{ {_IDB}
          const val = await run('readonly', (st) => st.get('savedPermissionModes'));
          db.close();
          return JSON.stringify(val ?? null);
        }})()"""
    )


async def _clear_saved_modes(s: LiveSession) -> None:
    assert await s.sw_cdp.eval_val(
        f"""(async () => {{ {_IDB}
          await run('readwrite', (st) => st.delete('savedPermissionModes'));
          db.close();
          return true;
        }})()"""
    )


async def _legacy_local(s: LiveSession) -> Any:
    """The old chrome.storage.local key (an earlier build kept the modes there)."""
    return await s.sw_cdp.eval_val(
        "(async () => JSON.stringify((await chrome.storage.local.get(['savedPermissionModes'])).savedPermissionModes ?? null))()"
    )


async def _panel_text(s: LiveSession) -> str:
    return str(await s.sp_cdp.eval_val("document.body.textContent || ''"))


def _spy_invokes(s: LiveSession) -> list[dict[str, Any]]:
    """Record the tool_invoke frames the Hub sends on the current extension connection."""
    seen: list[dict[str, Any]] = []
    ws = s.state.extension_ws
    orig = ws.send_json

    async def _send(data: Any, *a: Any, **kw: Any) -> Any:
        if isinstance(data, dict) and data.get("type") == "tool_invoke":
            seen.append(data)
        return await orig(data, *a, **kw)

    ws.send_json = _send
    return seen


def _resets(s: LiveSession) -> list[dict[str, Any]]:
    return [
        e for e in s.state._audit_ring
        if e.get("tool") == "control_key" and e.get("decision") == "replaced"
        and "permission modes reset to strict" in str(e.get("detail", ""))
    ]


async def _force_new_key(s: LiveSession) -> None:
    """Drop the worker's control key and its connection: it reconnects and claims a new key."""
    old = s.state.extension_ws
    assert await s.sw_cdp.eval_val("(async () => { await chrome.storage.session.remove('agyControlKey'); return true; })()")
    await old.close(code=1000)
    assert await _wait(lambda: s.state.extension_ws is not None and s.state.extension_ws is not old, 30.0), (
        "the extension did not reconnect with a new key"
    )


async def _navigate(s: LiveSession, tab: int, url: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    start = len(s.ui_events)
    res = await asyncio.wait_for(s.ipc.call_tool("browser_navigate", {"tab_id": tab, "url": url}), 30.0)
    return res, [e for e in s.ui_events[start:] if e.get("type") == "approval_request"]


@needs_chrome
async def test_live_terminal_mode_and_saved_modes_survive_new_key(tmp_path: Path) -> None:
    httpd, port = start_http_server({"/a": PAGE_A, "/b": PAGE_B})
    origin = f"http://127.0.0.1:{port}"
    try:
        async with LiveSession(work_dir=tmp_path, initial_url=f"{origin}/a", policy_mode="balanced", chrome_bin=CFT) as s:
            tab = await s.tab_id(f"127.0.0.1:{port}")
            assert await _saved_modes(s) == "null"

            # 1. From the side panel page: its own mode Ask first, terminal sessions Hands-free.
            await s.sp_cdp.eval_val("document.querySelector('#modeCards .mode-card[data-mode=\"strict\"]').click(), true")
            assert await _wait(lambda: s.state.policy.mode.value == "strict")
            await s.sp_cdp.eval_val(
                """(() => { const sel = document.getElementById('terminalModeSelect');
                  sel.value = 'unattended'; sel.dispatchEvent(new Event('change', { bubbles: true })); return true; })()"""
            )
            assert await _wait(lambda: s.state.policy.terminal_mode is not None
                               and s.state.policy.terminal_mode.value == "unattended")
            assert s.state.policy.mode.value == "strict"

            async def _both_saved() -> bool:
                raw = json.loads(await _saved_modes(s))
                return bool(raw) and raw.get("mode") == "strict" and raw.get("terminal_mode") == "unattended"

            assert await _wait(_both_saved), await _saved_modes(s)
            assert await _legacy_local(s) == "null", "never written to chrome.storage.local"
            # A script injected into the web page (ISOLATED world, the page's renderer) reaches only the
            # page origin's IndexedDB: it cannot read the saved modes.
            seen_by_page = await s.run_js(tab, """async () => {
                const db = await new Promise((res, rej) => { const r = indexedDB.open('agyModeMemory');
                  r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
                if (!db.objectStoreNames.contains('kv')) { db.close(); return 'no store'; }
                const v = await new Promise((res) => { const g = db.transaction('kv').objectStore('kv').get('savedPermissionModes');
                  g.onsuccess = () => res(g.result); g.onerror = () => res('error'); });
                db.close();
                return JSON.stringify(v ?? null);
            }""", world="ISOLATED")
            assert seen_by_page in ("no store", "null"), seen_by_page
            hint = await s.sp_cdp.eval_val("document.getElementById('terminalModeHint').textContent")
            assert "more relaxed than this panel: Hands-free vs Ask first" in hint, hint

            # 2. The terminal (IPC/MCP) session navigates without asking; the extension is told Hands-free.
            invokes = _spy_invokes(s)
            res, asked = await _navigate(s, tab, f"{origin}/b")
            assert res["ok"] is True, res
            assert asked == []
            nav = [m for m in invokes if m["tool"] == "browser_navigate"]
            assert nav and nav[-1].get("call_mode") == "unattended", nav

            # 3. New control key: the Hub resets both modes, the extension restores both, the panel says so.
            await _force_new_key(s)
            assert await _wait(lambda: len(_resets(s)) == 1, 15.0), s.state._audit_ring[-5:]
            assert await _wait(lambda: s.state.policy.mode.value == "strict" and s.state.policy.terminal_mode is not None
                               and s.state.policy.terminal_mode.value == "unattended", 15.0), s.state.policy_snapshot()

            async def _both_notices() -> bool:
                text = await _panel_text(s)
                return KEY_RESET_NOTICE in text and RESTORED in text

            assert await _wait(_both_notices, 15.0), (await _panel_text(s))[-1500:]
            text = await _panel_text(s)
            assert text.index(KEY_RESET_NOTICE) < text.index(RESTORED)
            assert await s.sp_cdp.eval_val("document.getElementById('terminalModeSelect').value") == "unattended"
            assert json.loads(await _saved_modes(s))["terminal_mode"] == "unattended"

            invokes = _spy_invokes(s)
            res, asked = await _navigate(s, tab, f"{origin}/a")
            assert res["ok"] is True and asked == [], res
            nav = [m for m in invokes if m["tool"] == "browser_navigate"]
            assert nav and nav[-1].get("call_mode") == "unattended", nav

            # 4. Nothing saved: a mode set only on the Hub is not remembered, so a new key leaves Ask first.
            #    Relaxed modes planted under the old chrome.storage.local key, from a script running in the
            #    web page's renderer (ISOLATED world), are ignored and removed.
            await _clear_saved_modes(s)
            planted = await s.run_js(tab, """async () => {
                await chrome.storage.local.set({ savedPermissionModes: { mode: 'unattended', terminal_mode: 'unattended', saved_at: 1 } });
                return true;
            }""", world="ISOLATED")
            assert planted is True
            assert json.loads(await _legacy_local(s))["mode"] == "unattended"
            snap = s.state.apply_policy_update(PolicyUpdateMsg(terminal_mode="balanced"))
            await s.state.broadcast_to_ui({"type": "policy_state", "policy": snap})
            await asyncio.sleep(0.5)
            assert await _saved_modes(s) == "null"
            await _force_new_key(s)
            assert await _wait(lambda: len(_resets(s)) == 2, 15.0), s.state._audit_ring[-5:]
            await asyncio.sleep(3.0)  # time for a restore, if one were (wrongly) sent
            assert s.state.policy.mode.value == "strict"
            assert s.state.policy.terminal_mode is None
            text = await _panel_text(s)
            assert text.count(KEY_RESET_NOTICE) == 2
            assert text.count("Restored your saved modes") == 1
            assert "Could not restore" not in text
            assert await s.sp_cdp.eval_val("document.getElementById('terminalModeSelect').value") == "inherit"
            assert await _legacy_local(s) == "null", "the old key was removed"
            assert await _saved_modes(s) == "null"

            # The terminal session asks again; a real Deny keeps its own wording.
            invokes = _spy_invokes(s)
            start = len(s.ui_events)
            task = asyncio.create_task(s.ipc.call_tool("browser_navigate", {"tab_id": tab, "url": f"{origin}/b"}))
            req = await s.next_approval(start, 15.0)
            s.decide(req, "deny")
            res = await asyncio.wait_for(task, 15.0)
            assert res["ok"] is False and "Action denied by user" in res["error"], res
            assert "approval_timeout" not in res["error"]
            assert not [m for m in invokes if m["tool"] == "browser_navigate"]
    finally:
        httpd.shutdown()
