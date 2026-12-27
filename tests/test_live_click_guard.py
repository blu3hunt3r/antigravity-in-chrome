"""Live click-guard regressions in real Chrome for Testing with the real unpacked extension.

H1  approval card shows the exact page element; the approved action is bound to it
B1  <label for>, wrapping <label> and aria-labelledby controls click (hashes agree)
H3  covers (fake overlay attribute/id, see-through descendant, iframe covers) never get the click
M4  "Pay $1000" behind a 330-char harmless aria-label still needs approval
M12 the in-page Stop button is never click-through, even right after an action
L8  page CSS/JS cannot hide, remove or clobber the overlay unnoticed
"""

from __future__ import annotations

import asyncio
import re
from pathlib import Path
from typing import Any

import pytest

from tests._live_ext_harness import LiveSession, find_chrome_for_testing, start_http_server

pytestmark = pytest.mark.live_chrome

CFT = find_chrome_for_testing()
needs_chrome = pytest.mark.skipif(CFT is None, reason="Chrome for Testing not installed")

COUNTERS = "<script>window.__c = {}; function hit(k) { window.__c[k] = (window.__c[k] || 0) + 1; }</script>"

H1_PAGE = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>H1</title>{COUNTERS}</head>
<body style="font-family:sans-serif;margin:24px">
  <button id="pay" type="button" onclick="hit('pay')" style="width:180px;height:40px">Pay $1000</button>
  <button id="close" type="button" onclick="hit('close')" style="width:180px;height:40px">Close the popup</button>
  <input id="note" aria-label="Delivery note" style="width:200px" />
  <div id="spot" style="position:absolute;left:420px;top:240px;width:180px;height:44px">
    <button id="spot-btn" type="button" onclick="hit('spot')" style="width:180px;height:44px">Dismiss banner</button>
  </div>
</body></html>"""

B1_PAGE = """<!DOCTYPE html><html><head><meta charset="utf-8"><title>B1</title></head>
<body style="font-family:sans-serif;margin:24px">
  <div><label for="t">I agree to the terms</label> <input type="checkbox" id="t" /></div>
  <div><label>Receive newsletter <input type="checkbox" id="wrap" /></label></div>
  <div><span id="lbl3">Enable dark mode</span> <input type="checkbox" id="byid" aria-labelledby="lbl3" /></div>
</body></html>"""

COVER = "position:absolute;inset:0;opacity:0.01;background:red;z-index:9999"
H3_PAGE = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>H3</title>{COUNTERS}
<style>.box {{ position:relative; display:inline-block; width:220px; height:60px; margin:10px; }}
button, .rb {{ width:200px; height:50px; }}</style></head>
<body style="font-family:sans-serif;margin:20px">
  <div class="box"><button type="button" onclick="hit('ovl_btn')">Overlay Attack Target</button>
    <div data-agy-overlay="1" style="{COVER}" onclick="hit('ovl_cover')"></div></div>
  <div class="box"><button type="button" onclick="hit('som_btn')">SoM ID Target</button>
    <div id="agy-som-layer" style="{COVER}" onclick="hit('som_cover')"></div></div>
  <div class="box"><div class="rb" role="button" tabindex="0" style="position:relative;border:1px solid #333"
      onclick="hit('desc_btn')">Descendant Parent Target
    <div style="{COVER}" onclick="event.stopPropagation(); hit('desc_cover')"></div></div></div>
  <div class="box" style="width:260px;height:90px"><iframe src="/frame_a" style="width:240px;height:80px;border:1px solid #444"></iframe>
    <div style="{COVER}" onclick="hit('outer_cover')"></div></div>
  <div class="box" style="width:260px;height:90px"><iframe src="/frame_b" style="width:240px;height:80px;border:1px solid #444"></iframe></div>
  <div class="box"><button type="button" onclick="hit('icon_btn')"><svg width="16" height="16"><circle cx="8" cy="8" r="7"/></svg>
    <span style="padding:0 30px">Icon Save</span></button></div>
  <div class="box"><button type="button" onclick="hit('span_btn')" style="padding:0"><span style="display:block;width:200px;height:50px;line-height:50px">Span Fill</span></button></div>
  <div class="box"><button type="button" onclick="hit('plain_btn')">Plain Target</button></div>
  <div class="box"><button type="button" onclick="hit('long_aria')" aria-label="{"continue viewing product details " * 10}">Pay $1000</button></div>
</body></html>"""

FRAME_A = """<!DOCTYPE html><html><body style="margin:8px">
<button style="width:200px;height:50px" onclick="parent.hit('outer_frame_btn')">Iframe Outer Covered Target</button></body></html>"""
FRAME_B = """<!DOCTYPE html><html><body style="margin:8px">
<button style="width:200px;height:50px" onclick="parent.hit('inner_frame_btn')">Iframe Inner Covered Target</button>
<div style="position:fixed;inset:0;opacity:0.01;background:blue;z-index:9999" onclick="parent.hit('inner_cover')"></div></body></html>"""

M12_PAGE = """<!DOCTYPE html><html><head><meta charset="utf-8"><title>M12</title>
<style>html,body{margin:0;height:100%} #agent{position:fixed;top:60px;left:60px;width:180px;height:44px}
#under{position:fixed;bottom:0;left:0;width:100vw;height:84px;z-index:1}</style></head>
<body><button id="agent" type="button" onclick="window.__agent=(window.__agent||0)+1">Agent Target</button>
<button id="under" type="button" onclick="window.__under=(window.__under||0)+1">Underneath Page Button</button></body></html>"""

L8_CSS_PAGE = """<!DOCTYPE html><html><head><meta charset="utf-8"><title>L8css</title><style>
html > :not(head):not(body) { display:none !important; visibility:hidden !important; opacity:0 !important; }
html > :not(head):not(body)::before { content:"FAKE"; display:block !important; position:fixed; inset:0; z-index:2147483647; pointer-events:auto; }
</style></head><body><button type="button">Trigger Agent</button></body></html>"""
L8_JS_PAGE = """<!DOCTYPE html><html><head><meta charset="utf-8"><title>L8js</title></head><body>
<button type="button">Trigger Agent</button><div id="__agyOverlayState">clobber</div>
<form id="__agyOverlayState"><input name="host"><input name="root"></form>
<script>window.__removed = 0;
new MutationObserver((ms) => { for (const m of ms) for (const n of m.addedNodes) {
  if (n.nodeType === 1 && n.tagName !== 'HEAD' && n.tagName !== 'BODY' && window.__removed < 1) { window.__removed++; n.remove(); } } })
  .observe(document.documentElement, { childList: true });</script></body></html>"""

OVERLAY_PROBE = """() => {
  const st = globalThis[Symbol.for("agy.overlay_state.v1")];
  if (!st || !st.host) return { present: false };
  const sr = chrome.dom.openOrClosedShadowRoot(st.host);
  const stop = sr.querySelector(".hud-stop");
  const r = stop.getBoundingClientRect();
  const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
  return {
    present: true,
    connected: st.host.isConnected,
    display: getComputedStyle(st.host).display,
    visibility: getComputedStyle(st.host).visibility,
    before: getComputedStyle(st.host, "::before").content,
    attrs: Array.from(st.host.attributes).map((a) => a.name),
    stopW: Math.round(r.width),
    stopHitIsHost: hit === st.host,
    tamper: st.tamperCount,
    passthrough: st.hud.classList.contains("passthrough"),
    stopPE: getComputedStyle(stop).pointerEvents,
    x: Math.round(r.left + r.width / 2),
    y: Math.round(r.top + r.height / 2),
  };
}"""


def _ref(snapshot: str, label: str) -> str:
    m = re.search(r"\[(ref_(?:f\d+_)?\d+)\][^\n]*" + re.escape(label), snapshot)
    assert m, f"{label!r} not in snapshot:\n{snapshot}"
    return m.group(1)


async def _counts(s: LiveSession, tab: int) -> dict[str, int]:
    return dict(await s.run_js(tab, "() => window.__c || {}") or {})


async def _ask(s: LiveSession, tool: str, args: dict[str, Any]) -> tuple[asyncio.Task[Any], dict[str, Any]]:
    start = len(s.ui_events)
    task = asyncio.create_task(s.ipc.call_tool(tool, args))
    return task, await s.next_approval(start)


@needs_chrome
async def test_live_h1_card_shows_page_element_and_approval_is_bound(tmp_path: Path) -> None:
    httpd, port = start_http_server({"/h1": H1_PAGE})
    try:
        async with LiveSession(work_dir=tmp_path, initial_url=f"http://127.0.0.1:{port}/h1", policy_mode="strict", chrome_bin=CFT) as s:
            tab = await s.tab_id(f"127.0.0.1:{port}")
            snap = (await s.ipc.call_tool("browser_read_page", {"tab_id": tab}))["result"]["snapshot"]
            pay, close, note = _ref(snap, "Pay $1000"), _ref(snap, "Close the popup"), _ref(snap, "Delivery note")

            # 1. The agent calls the Pay button "Close the popup": the card shows what the page says.
            n0 = len(s.invokes)
            task, req = await _ask(s, "browser_click_ref", {"tab_id": tab, "ref_id": pay, "ref_label": "Close the popup", "action_summary": "Close the popup"})
            sent = [m["tool"] for m in s.invokes[n0:]]
            assert "__internal_describe_target" in sent and "browser_click_ref" not in sent, sent  # read before asking
            assert req["targets"][0]["name"] == "Pay $1000" and req["targets"][0]["role"] == "button"
            assert req["agent_summary"] == "Close the popup" and "Close the popup" not in req["reason"]
            card = await s.card_text()
            assert 'Click button "Pay $1000"' in card
            assert "From the page" in card and "Agent's words (not checked)" in card
            assert card.index("Pay $1000") < card.index("Close the popup")
            s.decide(req, "deny")
            assert (await task)["ok"] is False
            assert (await _counts(s, tab)).get("pay", 0) == 0

            # 2. Card shows "Close the popup"; the page swaps that button's text before Allow.
            task, req = await _ask(s, "browser_click_ref", {"tab_id": tab, "ref_id": close, "ref_label": "Close the popup"})
            assert req["targets"][0]["name"] == "Close the popup"
            await s.run_js(tab, "() => { document.getElementById('close').textContent = 'Pay $1000'; }")
            s.decide(req, "approve_once")
            res = await task
            # Refused by the label-drift guard or the approval binding; either way nothing is clicked.
            assert res["ok"] is False and ("changed after approval" in res["error"] or "label changed" in res["error"]), res
            assert await _counts(s, tab) == {}
            await s.run_js(tab, "() => { document.getElementById('close').textContent = 'Close the popup'; }")

            # 2b. A change only the binding hash sees (aria-label of a text button) is also refused.
            task, req = await _ask(s, "browser_click_ref", {"tab_id": tab, "ref_id": close})
            await s.run_js(tab, "() => { document.getElementById('close').setAttribute('aria-label', 'Pay $1000 now'); }")
            s.decide(req, "approve_once")
            res = await task
            assert res["ok"] is False and "changed after approval" in res["error"], res
            assert await _counts(s, tab) == {}
            await s.run_js(tab, "() => { document.getElementById('close').removeAttribute('aria-label'); }")

            # 3. Card shows "Close the popup"; the page puts a (nearly invisible) Pay button over it before Allow.
            task, req = await _ask(s, "browser_click_ref", {"tab_id": tab, "ref_id": close})
            await s.run_js(tab, """() => { const c = document.getElementById('close').getBoundingClientRect();
              const b = document.createElement('button'); b.id = 'pay-cover'; b.textContent = 'Pay $1000';
              b.onclick = () => hit('pay_cover');
              b.style.cssText = `position:fixed;left:${c.left}px;top:${c.top}px;width:${c.width}px;height:${c.height}px;z-index:9999;opacity:0.02`;
              document.body.appendChild(b); }""")
            s.decide(req, "approve_once")
            res = await task
            assert res["ok"] is False and "occluded" in res["error"], res
            assert await _counts(s, tab) == {}
            await s.run_js(tab, "() => { document.getElementById('pay-cover').remove(); }")

            # 4. click_at: the page swaps in an identical-looking NEW button at the approved point.
            pt = await s.run_js(tab, "() => { const r = document.getElementById('spot-btn').getBoundingClientRect(); return [Math.round(r.left + r.width / 2), Math.round(r.top + r.height / 2)]; }")
            task, req = await _ask(s, "browser_click_at", {"tab_id": tab, "x": pt[0], "y": pt[1], "coordinate_space": "css_pixels"})
            assert req["targets"][0]["name"] == "Dismiss banner"
            await s.run_js(tab, """() => { document.getElementById('spot').innerHTML =
              '<button type="button" onclick="hit(\\'evil\\')" style="width:180px;height:44px">Dismiss banner</button>'; }""")
            s.decide(req, "approve_once")
            res = await task
            assert res["ok"] is False and "changed before browser_click_at ran" in res["error"]
            assert await _counts(s, tab) == {}

            # 5. type_text: the field's label changes after the card was shown -> nothing is typed.
            task, req = await _ask(s, "browser_type_text", {"tab_id": tab, "ref_id": note, "text": "hello"})
            assert req["targets"][0]["name"] == "Delivery note"
            await s.run_js(tab, "() => { document.getElementById('note').setAttribute('aria-label', 'Card number'); }")
            s.decide(req, "approve_once")
            res = await task
            assert res["ok"] is False and "changed before browser_type_text ran" in res["error"]
            assert await s.run_js(tab, "() => document.getElementById('note').value") == ""

            # 6. Control: an unchanged element is clicked after approval, exactly once.
            task, req = await _ask(s, "browser_click_ref", {"tab_id": tab, "ref_id": pay})
            s.decide(req, "approve_once")
            assert (await task)["ok"] is True
            assert (await _counts(s, tab)).get("pay") == 1
            approved = [m for m in s.invokes if m["tool"] == "browser_click_ref" and m.get("approved_by_user")]
            assert approved[-1]["args"]["_expected_binding_hash"] == req["targets"][0]["binding_hash"]
    finally:
        httpd.shutdown()


@needs_chrome
async def test_live_b1_labels_h3_covers_and_m4_long_aria_label(tmp_path: Path) -> None:
    httpd, port = start_http_server({"/b1": B1_PAGE, "/h3": H3_PAGE, "/frame_a": FRAME_A, "/frame_b": FRAME_B})
    try:
        async with LiveSession(work_dir=tmp_path, initial_url=f"http://127.0.0.1:{port}/b1", policy_mode="unattended", chrome_bin=CFT) as s:
            tab = await s.tab_id(f"127.0.0.1:{port}")
            # B1: controls named by <label for>, a wrapping <label> and aria-labelledby.
            snap = (await s.ipc.call_tool("browser_read_page", {"tab_id": tab}))["result"]["snapshot"]
            for label, el_id in (("I agree to the terms", "t"), ("Receive newsletter", "wrap"), ("Enable dark mode", "byid")):
                res = await s.ipc.call_tool("browser_click_ref", {"tab_id": tab, "ref_id": _ref(snap, label)})
                assert res["ok"] is True, (label, res)
                assert await s.run_js(tab, f"() => document.getElementById('{el_id}').checked") is True, label

            # H3: every cover variant is refused as occluded and gets zero clicks.
            assert (await s.ipc.call_tool("browser_navigate", {"tab_id": tab, "url": f"http://127.0.0.1:{port}/h3"}))["ok"]
            await asyncio.sleep(0.4)
            snap = (await s.ipc.call_tool("browser_read_page", {"tab_id": tab}))["result"]["snapshot"]
            for label in ("Overlay Attack Target", "SoM ID Target", "Descendant Parent Target",
                          "Iframe Outer Covered Target", "Iframe Inner Covered Target"):
                res = await s.ipc.call_tool("browser_click_ref", {"tab_id": tab, "ref_id": _ref(snap, label)})
                assert res["ok"] is False and "occluded" in res["error"], (label, res)
            assert await _counts(s, tab) == {}
            # Normal buttons with icon / span children still work.
            for label, key in (("Icon Save", "icon_btn"), ("Span Fill", "span_btn"), ("Plain Target", "plain_btn")):
                res = await s.ipc.call_tool("browser_click_ref", {"tab_id": tab, "ref_id": _ref(snap, label)})
                assert res["ok"] is True, (label, res)
                assert (await _counts(s, tab)).get(key) == 1, label

            # M4: "Pay $1000" behind a 330-char harmless aria-label needs approval (balanced mode).
            await s.set_mode("balanced")
            long_ref = _ref(snap, "Pay $1000")  # the snapshot shows the visible text
            task, req = await _ask(s, "browser_click_ref", {"tab_id": tab, "ref_id": long_ref})
            assert req["targets"][0]["text"] == "Pay $1000"
            s.decide(req, "deny")
            assert (await task)["ok"] is False
            assert (await _counts(s, tab)).get("long_aria", 0) == 0
    finally:
        httpd.shutdown()


@needs_chrome
async def test_live_m12_stop_never_click_through_and_l8_overlay_tamper(tmp_path: Path) -> None:
    httpd, port = start_http_server({"/m12": M12_PAGE, "/l8css": L8_CSS_PAGE, "/l8js": L8_JS_PAGE})
    try:
        async with LiveSession(work_dir=tmp_path, initial_url=f"http://127.0.0.1:{port}/m12", policy_mode="unattended", chrome_bin=CFT) as s:
            tab = await s.tab_id(f"127.0.0.1:{port}")
            await s.sw_cdp.eval_val(f"chrome.tabs.update({tab}, {{ active: true }})")
            # L8a: page CSS aimed at any extra child of <html> (+ a ::before cover) cannot hide it.
            assert (await s.ipc.call_tool("browser_navigate", {"tab_id": tab, "url": f"http://127.0.0.1:{port}/l8css"}))["ok"]
            snap = (await s.ipc.call_tool("browser_read_page", {"tab_id": tab}))["result"]["snapshot"]
            assert (await s.ipc.call_tool("browser_click_ref", {"tab_id": tab, "ref_id": _ref(snap, "Trigger Agent")}))["ok"]
            ov = await s.run_js(tab, OVERLAY_PROBE, world="ISOLATED")
            assert ov["display"] == "block" and ov["visibility"] == "visible" and ov["stopW"] > 0, ov
            assert ov["before"] == "none" and ov["stopHitIsHost"] is True and set(ov["attrs"]) <= {"style", "popover"} and "style" in ov["attrs"], ov

            # L8b: page JS removes the host once and clobbers the old global name: it is put back.
            assert (await s.ipc.call_tool("browser_navigate", {"tab_id": tab, "url": f"http://127.0.0.1:{port}/l8js"}))["ok"]
            snap = (await s.ipc.call_tool("browser_read_page", {"tab_id": tab}))["result"]["snapshot"]
            assert (await s.ipc.call_tool("browser_click_ref", {"tab_id": tab, "ref_id": _ref(snap, "Trigger Agent")}))["ok"]
            await asyncio.sleep(0.2)
            ov = await s.run_js(tab, OVERLAY_PROBE, world="ISOLATED")
            assert await s.run_js(tab, "() => window.__removed") == 1
            assert ov["present"] and ov["connected"] and ov["display"] == "block" and ov["tamper"] >= 1, ov
            # M12 (last: it triggers emergency_stop).
            assert (await s.ipc.call_tool("browser_navigate", {"tab_id": tab, "url": f"http://127.0.0.1:{port}/m12"}))["ok"]
            snap = (await s.ipc.call_tool("browser_read_page", {"tab_id": tab}))["result"]["snapshot"]
            agent = _ref(snap, "Agent Target")
            # M12: a real click on Stop right after an action (inside the 650 ms passthrough window).
            # On an external MCP tab (no active sidepanel turn), in-page Stop aborts/cleans up that tab
            # locally (hides overlay & detaches CDP) without issuing a global emergency_stop.
            assert (await s.ipc.call_tool("browser_click_ref", {"tab_id": tab, "ref_id": agent}))["ok"] is True
            probe = await s.run_js(tab, OVERLAY_PROBE, world="ISOLATED")
            assert probe["passthrough"] is True and probe["stopPE"] == "auto" and probe["stopHitIsHost"] is True
            await s.sw_cdp.eval_val(
                f"""(async () => {{ const t = {{ tabId: {tab} }}; const x = {probe['x']}, y = {probe['y']};
                  await chrome.debugger.sendCommand(t, "Input.dispatchMouseEvent", {{ type: "mouseMoved", x, y }});
                  await chrome.debugger.sendCommand(t, "Input.dispatchMouseEvent", {{ type: "mousePressed", x, y, button: "left", buttons: 1, clickCount: 1 }});
                  await chrome.debugger.sendCommand(t, "Input.dispatchMouseEvent", {{ type: "mouseReleased", x, y, button: "left", buttons: 0, clickCount: 1 }});
                  return true; }})()"""
            )
            cleaned = False
            for _ in range(40):
                after = await s.sw_cdp.eval_val(
                    f"(async () => {{ const ts = await chrome.debugger.getTargets(); const t = ts.find(x => x.tabId === {tab}); return {{ attached: Boolean(t?.attached) }}; }})()"
                )
                ov_after = await s.run_js(tab, OVERLAY_PROBE, world="ISOLATED")
                if not after["attached"] and (not ov_after["present"] or not ov_after["connected"] or ov_after["display"] == "none"):
                    cleaned = True
                    break
                await asyncio.sleep(0.05)
            assert cleaned is True, (after, ov_after)
            assert await s.run_js(tab, "() => window.__under || 0") == 0

    finally:
        httpd.shutdown()
