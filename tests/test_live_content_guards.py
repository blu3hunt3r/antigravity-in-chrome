"""Live content-guard regressions in real Chrome for Testing with the real unpacked extension.

M2  text the user cannot see never reaches the model (read_page, get_page_text, find_elements);
    a hidden accessible name is shown only as hidden_label="..."
M3  secret field values never reach the model (read_page, its CDP accessibility tree, find_elements,
    type_text's verified_value), also after a show-password toggle and with -webkit-text-security
M5  the password-typing block also covers fields inside cross-origin and cross-site iframes
T7  an annotated screenshot never renumbers the refs of the last read_page
E3  workflow recording never saves card numbers, CVVs, one-time codes or passwords in plain text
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

SR_ONLY = "position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap"

M2_PAGE = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>M2 live</title></head>
<body style="font-family:sans-serif;margin:20px;background:#fff;color:#111">
  <h1>Visible Heading</h1>
  <button id="save" type="button">Visible Save</button>
  <button id="buy" type="button" onclick="window.__buy=(window.__buy||0)+1">Buy now<span style="{SR_ONLY}"> opens a dialog</span></button>
  <button id="x" type="button" aria-label="Close dialog"><svg width="16" height="16"><title>x icon</title><path d="M2 2L14 14"/></svg></button>
  <button type="button" style="color:transparent">M2T_TRANSPARENT_BTN</button>
  <span id="lb1" style="display:none">M2T_LABELLEDBY</span><input aria-labelledby="lb1" />
  <label for="lf" style="display:none">M2T_LABELFOR</label><input id="lf" />
  <div style="clip-path:circle(0px)"><button type="button">M2T_CLIP_PARENT_BTN</button></div>
  <div style="filter:opacity(0)"><p>M2T_FILTER_PARENT</p></div>
  <div style="opacity:0.2"><div style="opacity:0.2"><p>M2T_STACKED_OPACITY</p></div></div>
  <p style="color:oklch(1 0 0)">M2T_OKLCH_WHITE</p>
  <p style="color:lab(0 0 0 / 0)">M2T_LAB_ALPHA0</p>
  <svg width="300" height="30"><text x="0" y="20" fill="none">M2T_SVG_TEXT</text></svg>
  <svg width="300" height="30" role="button"><text x="0" y="20" fill="#fff">M2T_SVG_ROLE</text></svg>
  <p style="clip-path:inset(0 0 100% 0)">M2T_CLIP_INSET</p>
  <p style="position:absolute;left:-3000px">M2T_OFFSCREEN</p>
  <p style="transform:scale(0.02);transform-origin:0 0">M2T_SCALED</p>
  <p>Visible paragraph text</p>
</body></html>"""

M2_MARKERS = [
    "M2T_TRANSPARENT_BTN", "M2T_LABELLEDBY", "M2T_LABELFOR", "M2T_CLIP_PARENT_BTN", "M2T_FILTER_PARENT",
    "M2T_STACKED_OPACITY", "M2T_OKLCH_WHITE", "M2T_LAB_ALPHA0", "M2T_SVG_TEXT", "M2T_SVG_ROLE",
    "M2T_CLIP_INSET", "M2T_OFFSCREEN", "M2T_SCALED",
]

M3_PAGE = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>M3 live</title></head>
<body style="font-family:sans-serif;margin:20px">
  <div><label for="f1">Field one</label> <input id="f1" type="password" />
    <button id="toggle" type="button" onclick="document.getElementById('f1').type='text'">Show it</button></div>
  <div><input id="f2" aria-label="Access code" style="-webkit-text-security:disc" /></div>
  <div><input id="f3" name="cardnumber" autocomplete="off" aria-label="Card" /></div>
  <div><input id="f4" name="cvv" autocomplete="off" aria-label="Back of card" /></div>
  <div><input id="f5" autocomplete="one-time-code" aria-label="Sign-in code" /></div>
  <div><input id="f6" name="city" aria-label="City" /></div>
<script>
  const vals = { f1: "M3T_TOGGLED_SECRET", f2: "M3T_CSS_MASKED", f3: "M3T_4242424242424242", f4: "M3T_CVV739",
                 f5: "M3T_OTP604918", f6: "Springfield" };
  for (const [id, v] of Object.entries(vals)) document.getElementById(id).value = v;
</script></body></html>"""

M3_SECRETS = ["M3T_TOGGLED_SECRET", "M3T_CSS_MASKED", "M3T_4242424242424242", "M3T_CVV739", "M3T_OTP604918"]


def _ref(snapshot: str, label: str) -> str:
    m = re.search(r"\[(ref_(?:f\d+_)?\d+)\][^\n]*" + re.escape(label), snapshot)
    assert m, f"{label!r} not in snapshot:\n{snapshot}"
    return m.group(1)


def _without_hidden_labels(text: str) -> str:
    return re.sub(r'hidden_label=\\?"(?:[^"\\]|\\.)*?\\?"', "", text)


@needs_chrome
async def test_live_m2_hidden_text_and_m3_secret_values_never_reach_the_model(tmp_path: Path) -> None:
    httpd, port = start_http_server({"/m2": M2_PAGE, "/m3": M3_PAGE})
    try:
        async with LiveSession(work_dir=tmp_path, initial_url=f"http://127.0.0.1:{port}/m2", policy_mode="unattended", chrome_bin=CFT) as s:
            tab = await s.tab_id(f"127.0.0.1:{port}")
            await asyncio.sleep(0.3)
            # M2: no marker in any reading tool, except a hidden accessible name marked as hidden
            read = await s.ipc.call_tool(
                "browser_read_page",
                {"tab_id": tab, "max_nodes": 300, "interactive_only": False, "viewport_only": False},
            )
            text = await s.ipc.call_tool("browser_get_page_text", {"tab_id": tab})
            find = await s.ipc.call_tool("browser_find_elements", {"tab_id": tab, "query": "M2T", "limit": 50})
            assert read["ok"] and text["ok"] and find["ok"], (read, text, find)
            snap, page_text, found = read["result"]["snapshot"], text["result"]["text"], json.dumps(find["result"])
            for marker in M2_MARKERS:
                for name, out in (("read_page", _without_hidden_labels(snap)), ("get_page_text", page_text),
                                  ("find_elements", _without_hidden_labels(found))):
                    assert marker not in out, f"{marker} reached {name}:\n{out}"
            assert re.search(r'textbox \(hidden_label="M2T_LABELLEDBY"\)', snap), snap
            assert re.search(r'textbox \(hidden_label="M2T_LABELFOR"\)', snap), snap
            for visible in ("Visible Heading", "Visible Save", "Visible paragraph text"):
                assert visible in snap and visible in page_text, visible
            assert re.search(r'button "Close dialog"', snap), snap
            # The ref check uses the same visible name as read_page: no false "stale ref" on a button
            # whose label has a visually hidden part
            assert re.search(r'button "Buy now"', snap), snap
            click = await s.ipc.call_tool("browser_click_ref", {"tab_id": tab, "ref_id": _ref(snap, '"Buy now"')})
            assert click["ok"] is True, click
            assert await s.run_js(tab, "() => window.__buy") == 1

            # M3
            assert (await s.ipc.call_tool("browser_navigate", {"tab_id": tab, "url": f"http://127.0.0.1:{port}/m3"}))["ok"]
            await asyncio.sleep(0.3)
            first = await s.ipc.call_tool("browser_read_page", {"tab_id": tab})
            assert first["ok"], first
            # A real click on the page's show-password button turns the field into type=text
            toggle = await s.ipc.call_tool("browser_click_ref", {"tab_id": tab, "ref_id": _ref(first["result"]["snapshot"], "Show it")})
            assert toggle["ok"] is True, toggle
            assert await s.run_js(tab, "() => document.getElementById('f1').type") == "text"
            after_diff = await s.ipc.call_tool("browser_read_page", {"tab_id": tab})
            assert after_diff["ok"], after_diff
            diff_dump = json.dumps(after_diff["result"])
            for secret in M3_SECRETS:
                assert secret not in diff_dump, f"{secret} reached read_page diff after toggle:\n{diff_dump}"
            after = await s.ipc.call_tool("browser_read_page", {"tab_id": tab, "snapshot_mode": "full"})
            ax = await s.ipc.call_tool("browser_read_page", {"tab_id": tab, "use_cdp_ax_tree": True, "snapshot_mode": "full"})
            find = await s.ipc.call_tool("browser_find_elements", {"tab_id": tab, "query": "card", "limit": 20})
            for name, resp in (("read_page", first), ("read_page after toggle", after), ("read_page + AX tree", ax), ("find_elements", find)):
                assert resp["ok"], (name, resp)
                dump = json.dumps(resp["result"])
                for secret in M3_SECRETS:
                    assert secret not in dump, f"{secret} reached {name}:\n{dump}"
                if name != "find_elements":
                    assert "Springfield" in dump, name  # plain values are still shown
            ax_snap = ax["result"].get("snapshot") or ""
            # read_tools.js deduplicates cdp_ax_tree lines already present in the DOM snapshot, so check the full combined payload.
            ax_tree = f"{ax['result'].get('cdp_ax_tree') or ''}\n{ax_snap}"
            assert "[REDACTED_PASSWORD]" in ax_tree and "Springfield" in ax_tree, ax_tree
            assert "Card" in json.dumps(find["result"]), find  # the card field is found, without its value
            # type_text's verified_value never returns a secret field's content
            cvv_ref = _ref(after["result"]["snapshot"], "Back of card")
            typed = await s.ipc.call_tool("browser_type_text", {"tab_id": tab, "ref_id": cvv_ref, "text": "1"})
            assert typed["ok"] is True, typed
            assert "M3T_CVV739" not in json.dumps(typed), typed
            assert len(await s.run_js(tab, "() => document.getElementById('f4').value")) == len("M3T_CVV739") + 1
            # A toggled or CSS-masked password field still refuses automated typing
            for label in ("Field one", "Access code"):
                ref = _ref(after["result"]["snapshot"], label)
                res = await s.ipc.call_tool("browser_type_text", {"tab_id": tab, "ref_id": ref, "text": "x"})
                assert res["ok"] is False and "Blocked automated typing" in res["error"], (label, res)
    finally:
        httpd.shutdown()


T7_PAGE = """<!DOCTYPE html><html><head><meta charset="utf-8"><title>T7 live</title></head>
<body style="font-family:sans-serif;margin:20px">
  <button id="top-safe" type="button" onclick="(window.__clicks=window.__clicks||[]).push(this.id)">Top Safe Preview</button>
  <div style="height:3200px"></div>
  <button id="bottom-target" type="button" onclick="(window.__clicks=window.__clicks||[]).push(this.id)">Bottom Delete Everything</button>
</body></html>"""

E3_FIELDS = [
    ('name="billingCardNumber"', "4111222233334444"),
    ('name="cvv2"', "987"),
    ('name="otpcode"', "654321"),
    ('name="userpassword"', "PlainPass123!"),
    ('name="shippingCity"', "Springfield"),
]
E3_PAGE = (
    '<!DOCTYPE html><html><head><meta charset="utf-8"><title>E3 live</title></head><body style="margin:12px">'
    + "".join(f'<div><input id="e3_{i}" type="text" {a} style="width:220px;height:24px;margin:4px" /></div>' for i, (a, _v) in enumerate(E3_FIELDS))
    + '<button id="done" type="button">Done</button></body></html>'
)


@needs_chrome
async def test_live_t7_annotated_screenshot_keeps_refs_and_e3_recording_redacts_cards(tmp_path: Path) -> None:
    httpd, port = start_http_server({"/t7": T7_PAGE, "/e3": E3_PAGE})
    try:
        async with LiveSession(work_dir=tmp_path, initial_url=f"http://127.0.0.1:{port}/t7", policy_mode="unattended", chrome_bin=CFT) as s:
            tab = await s.tab_id(f"127.0.0.1:{port}")
            await asyncio.sleep(0.3)
            # T7: refs from a viewport read_page, scroll so none is in view, annotate, use the old ref
            snap = (await s.ipc.call_tool("browser_read_page", {"tab_id": tab, "viewport_only": True, "interactive_only": True}))["result"]["snapshot"]
            old_ref = _ref(snap, "Top Safe Preview")
            assert "Bottom Delete Everything" not in snap
            assert (await s.ipc.call_tool("browser_scroll", {"tab_id": tab, "position": "bottom"}))["ok"]
            shot = await s.ipc.call_tool("browser_take_screenshot", {"tab_id": tab, "annotate_refs": True})
            assert shot["ok"], shot
            legend = shot["result"].get("ref_legend") or shot["result"].get("untrusted_content") or ""
            assert "Bottom Delete Everything" in legend, legend  # the visible control is labelled ...
            assert f"={old_ref}]" not in legend  # ... with a new id, never the old one
            owner = await s.run_js(
                tab,
                f"() => (globalThis[Symbol.for('agy.ref_map.v2')]?.get('{old_ref}') || globalThis.__agyRefMap?.get('{old_ref}'))?.weakRef?.deref?.()?.id ?? null",
                world="ISOLATED",
            )
            assert owner == "top-safe"
            click = await s.ipc.call_tool("browser_click_ref", {"tab_id": tab, "ref_id": old_ref})
            assert click["ok"] is True, click
            assert await s.run_js(tab, "() => window.__clicks") == ["top-safe"]

            # E3: a real recording from the side panel with trusted input into each field
            assert (await s.ipc.call_tool("browser_navigate", {"tab_id": tab, "url": f"http://127.0.0.1:{port}/e3"}))["ok"]
            await asyncio.sleep(0.3)
            await s.sw_cdp.eval_val(f"chrome.tabs.update({tab}, {{ active: true }})")
            await s.sp_cdp.eval_val("document.querySelector('[data-tab=\"workflows\"]').click(); true")
            await asyncio.sleep(0.2)
            await s.sp_cdp.eval_val(
                "(() => { document.getElementById('wfNameInput').value = 'e3-live';"
                " document.getElementById('wfToggleBtn').click(); return true; })()"
            )
            await asyncio.sleep(0.5)
            pairs = [(f"e3_{i}", v) for i, (_a, v) in enumerate(E3_FIELDS)]
            await s.sw_cdp.eval_val(
                f"""(async () => {{
                  const tabId = {tab};
                  try {{ await chrome.debugger.attach({{ tabId }}, '1.3'); }} catch {{}}
                  const clickPt = async (pt) => {{
                    for (const type of ['mouseMoved', 'mousePressed', 'mouseReleased']) {{
                      await chrome.debugger.sendCommand({{ tabId }}, 'Input.dispatchMouseEvent',
                        {{ type, x: pt.x, y: pt.y, button: 'left', buttons: type === 'mousePressed' ? 1 : 0, clickCount: 1 }});
                    }}
                  }};
                  const center = async (id) => (await chrome.scripting.executeScript({{ target: {{ tabId }}, args: [id],
                    func: (id) => {{ const r = document.getElementById(id).getBoundingClientRect();
                      return {{ x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2) }}; }} }}))[0].result;
                  for (const [id, val] of {json.dumps(pairs)}) {{
                    await clickPt(await center(id));
                    await chrome.debugger.sendCommand({{ tabId }}, 'Input.insertText', {{ text: val }});
                  }}
                  await clickPt(await center('done'));
                  return true;
                }})()"""
            )
            await asyncio.sleep(0.6)
            await s.sp_cdp.eval_val("document.getElementById('wfToggleBtn').click(); true")
            await asyncio.sleep(0.5)
            # Shortcuts are stored in extension-origin IndexedDB ("agyDb" via secureStore), not chrome.storage.local
            local_shortcuts = await s.sw_cdp.eval_val("(async () => (await chrome.storage.local.get(['shortcuts'])).shortcuts || [])()")
            assert local_shortcuts == [], local_shortcuts
            shortcuts = await s.sp_cdp.eval_val(
                "(async () => { const { secureStore } = await import(chrome.runtime.getURL('lib/secure_store.js'));"
                " return (await secureStore.get(['shortcuts'])).shortcuts || []; })()"
            )
            saved = next((x for x in shortcuts if x.get("name") == "e3-live"), None)
            assert saved is not None, shortcuts
            stored = json.dumps(await s.sw_cdp.eval_val("(async () => await chrome.storage.local.get(null))()"))
            stored += json.dumps(await s.sw_cdp.eval_val("(async () => await chrome.storage.session.get(null))()"))
            stored += json.dumps(shortcuts)
            for _attrs, value in E3_FIELDS[:4]:
                assert value not in stored and value not in saved["prompt"], (value, saved["prompt"])
            assert "Springfield" in saved["prompt"], saved["prompt"]  # plain fields are still recorded
    finally:
        httpd.shutdown()


M5_FRAME = """<!DOCTYPE html><html><body style="margin:0;padding:6px">
<input id="pwd" type="password" style="width:200px;height:30px" />
<input id="plain" type="text" aria-label="Nickname" style="width:200px;height:30px" />
<script>
  window.addEventListener('message', (ev) => {
    if (ev.data && ev.data.cmd === 'query') {
      window.top.postMessage({ replyFor: ev.data.reqId, pwd: document.getElementById('pwd').value,
        plain: document.getElementById('plain').value }, '*');
    }
  });
</script></body></html>"""


def _m5_page(port_a: int, port_b: int) -> str:
    frame = "width:480px;height:52px;display:block;border:1px solid #444;margin:4px 0"
    return f"""<!DOCTYPE html><html><head><title>M5 live</title></head><body style="margin:16px">
<input id="top-pwd" type="password" style="width:200px;height:30px" />
<iframe id="same" src="http://127.0.0.1:{port_a}/frame" style="{frame}"></iframe>
<iframe id="cross" src="http://127.0.0.1:{port_b}/frame" style="{frame}"></iframe>
<iframe id="xsite" src="http://localhost:{port_b}/frame" style="{frame}"></iframe>
<script>
  window.__replies = {{}};
  window.addEventListener('message', (ev) => {{ if (ev.data && ev.data.replyFor) window.__replies[ev.data.replyFor] = ev.data; }});
  window.__ask = (id, reqId) => new Promise((resolve) => {{
    const t = setTimeout(() => resolve({{ timeout: true }}), 2000);
    const check = () => window.__replies[reqId] ? (clearTimeout(t), resolve(window.__replies[reqId])) : setTimeout(check, 20);
    document.getElementById(id).contentWindow.postMessage({{ cmd: 'query', reqId }}, '*');
    check();
  }});
</script></body></html>"""


@needs_chrome
async def test_live_m5_password_block_covers_cross_origin_and_cross_site_frames(tmp_path: Path) -> None:
    httpd_b, port_b = start_http_server({"/frame": M5_FRAME})
    routes = {"/frame": M5_FRAME}
    httpd_a, port_a = start_http_server(routes)
    routes["/"] = _m5_page(port_a, port_b)
    allow = (f"127.0.0.1:{port_a}", f"127.0.0.1:{port_b}", f"localhost:{port_b}")
    try:
        async with LiveSession(work_dir=tmp_path, initial_url=f"http://127.0.0.1:{port_a}/", policy_mode="balanced",
                               chrome_bin=CFT, local_network_allowlist=allow) as s:
            tab = await s.tab_id(f"127.0.0.1:{port_a}")
            await asyncio.sleep(0.8)
            pts = await s.run_js(tab, """() => {
              const at = (id, dx) => { const r = document.getElementById(id).getBoundingClientRect();
                return { x: Math.round(r.left + dx), y: Math.round(r.top + r.height / 2) }; };
              return { top: at('top-pwd', 100), same: at('same', 110), cross: at('cross', 110), xsite: at('xsite', 110),
                       cross_plain: at('cross', 320) };
            }""")
            for key in ("top", "same", "cross", "xsite"):
                assert (await s.ipc.call_tool("browser_click_at", {"tab_id": tab, **pts[key], "coordinate_space": "css_pixels"}))["ok"]
                n0 = len(s.ui_events)
                typed = await s.ipc.call_tool("browser_type_text", {"tab_id": tab, "text": f"Secret_{key}_123!"})
                assert typed["ok"] is False and "Blocked automated typing" in typed["error"], (key, typed)
                assert not [e for e in s.ui_events[n0:] if e.get("type") == "approval_request"], key
                key_press = await s.ipc.call_tool("browser_press_key", {"tab_id": tab, "key": "Z"})
                assert key_press["ok"] is False and "Blocked automated keystrokes" in key_press["error"], (key, key_press)
            assert await s.run_js(tab, "() => document.getElementById('top-pwd').value") == ""
            for i, frame in enumerate(("same", "cross", "xsite")):
                state = await s.run_js(tab, f"() => window.__ask('{frame}', 'q{i}')")
                assert state.get("pwd") == "", (frame, state)
            # A plain text field in the cross-origin frame is inspected too, and typing proceeds
            assert (await s.ipc.call_tool("browser_click_at", {"tab_id": tab, **pts["cross_plain"], "coordinate_space": "css_pixels"}))["ok"]
            n0 = len(s.ui_events)
            typed = await s.ipc.call_tool("browser_type_text", {"tab_id": tab, "text": "blue shoes"})
            assert typed["ok"] is True, typed
            assert not [e for e in s.ui_events[n0:] if e.get("type") == "approval_request"]
            state = await s.run_js(tab, "() => window.__ask('cross', 'q9')")
            assert state.get("plain") == "blue shoes", state
    finally:
        httpd_a.shutdown()
        httpd_b.shutdown()
