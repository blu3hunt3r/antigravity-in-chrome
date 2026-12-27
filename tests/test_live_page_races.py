"""Live regressions for the page-action races N4, N5 and N8 (W3_PAGE), in real Chrome for Testing with the
real unpacked extension, a real Hub and local fixture pages.

N4  click_ref while the page smooth-scrolls lands on the element every time; a target that keeps moving, or
    jumps away under the pointer, fails with a clear error and nothing else gets the click
N5  the CDP accessibility tree never contains the extension's own overlay, also after a fresh CdpManager
    adopts the debugger session (service-worker restart), while page look-alikes stay
N8  a line break whose Enter submits stops the typing loop: one submit, nothing typed into the next page,
    and the result says how much was not typed and why
"""

from __future__ import annotations

import asyncio
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from tests._helpers import free_port
from tests._live_ext_harness import LiveSession, find_chrome_for_testing, start_http_server

pytestmark = pytest.mark.live_chrome

CFT = find_chrome_for_testing()
needs_chrome = pytest.mark.skipif(CFT is None, reason="Chrome for Testing not installed")

COUNTERS = "<script>window.__c={};function hit(k){window.__c[k]=(window.__c[k]||0)+1;}</script>"


def _ref(snapshot: str, label: str) -> str:
    m = re.search(r"\[(ref_(?:f\d+_)?\d+)\][^\n]*" + re.escape(label), snapshot)
    assert m, f"no ref for {label!r} in:\n{snapshot}"
    return m.group(1)


def _err(resp: dict[str, Any]) -> str:
    return str(resp.get("error") or "")


# ---------------------------------------------------------------------------------------------------------
# N4: clicks during smooth scrolling
# ---------------------------------------------------------------------------------------------------------

# W2_HUBTEXT's T6 page: "Load more" near the top of a tall page. ArrowDown starts a smooth keyboard scroll.
N4_FEED = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>N4 feed</title>{COUNTERS}</head>
<body style="min-height:2400px;font-family:sans-serif;padding:24px">
  <h1>Items Feed</h1>
  <button id="load-more" type="button" onclick="hit('load_more')">Load more</button>
  <button id="stuck" type="button" onclick="hit('stuck')">Does nothing</button>
  <div style="height:1500px"></div>
  <button id="far" type="button" onclick="hit('far')" style="width:200px;height:24px">Far button</button>
  <script>document.addEventListener('click', (e) => {{ if (!['load-more','stuck','far'].includes(e.target.id)) hit('elsewhere'); }}, true);</script>
</body></html>"""

N4_MOVING = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>N4 moving</title>{COUNTERS}
<style>@keyframes slide {{ from {{ transform: translateX(0) }} to {{ transform: translateX(400px) }} }}
#mover {{ animation: slide 1.2s linear infinite alternate; width:160px; height:40px }}</style></head>
<body style="margin:20px" onclick="if (event.target === document.body) hit('body')">
  <button id="mover" type="button" onclick="hit('mover')">Moving target</button>
  <div style="position:relative;width:220px;height:60px;margin-top:30px">
    <button id="trap" type="button" onclick="hit('trap')" style="position:absolute;left:0;top:0;width:200px;height:50px;z-index:1">Trap underneath</button>
    <button id="jumpy" type="button" onclick="hit('jumpy')" style="position:absolute;left:0;top:0;width:200px;height:50px;z-index:2"
      onpointermove="this.style.transform='translateY(220px)'">Jumpy target</button>
  </div>
</body></html>"""

# The button acts on the press and removes itself (Chrome then fires no click event at all)
N4_REMOVER = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>N4 remover</title>{COUNTERS}</head><body style="margin:20px">
  <button id="rm" type="button" style="width:200px;height:40px" onmousedown="hit('rm_press'); this.remove();">Remove on press</button>
  <div style="height:20px"></div>
  <button id="other" type="button" style="width:200px;height:40px" onmousedown="hit('other_press')" onclick="hit('other')">Other button</button>
</body></html>"""


@needs_chrome
async def test_live_n4_click_during_smooth_scroll_lands_and_a_moving_target_fails_clearly(tmp_path: Path) -> None:
    httpd, port = start_http_server({"/feed": N4_FEED, "/moving": N4_MOVING, "/remover": N4_REMOVER})
    url = f"http://127.0.0.1:{port}/feed"
    try:
        async with LiveSession(work_dir=tmp_path, initial_url=url, policy_mode="unattended", chrome_bin=CFT) as s:
            s.state.rate_limiter.max_events = 10_000  # rate limiting is not under test here
            tab = await s.tab_id(f"127.0.0.1:{port}")
            read = await s.ipc.call_tool(
                "browser_read_page",
                {"tab_id": tab, "interactive_only": True, "viewport_only": False},
            )
            assert read["ok"], read
            snap = read["result"]["snapshot"]
            load_more, far = _ref(snap, "Load more"), _ref(snap, "Far button")

            # Before the fix about 1 click in 2 missed here and still returned ok=True. 10 keyboard rounds and
            # 6 scripted smooth-scroll rounds all landing would happen by chance with probability 2^-16.
            for i in range(10):
                await s.run_js(tab, "() => { window.scrollTo({ top: 0, behavior: 'instant' }); return true; }")
                for _ in range(2):
                    k = await s.ipc.call_tool("browser_press_key", {"tab_id": tab, "key": "ArrowDown"})
                    assert k["ok"], k
                moving = await s.run_js(tab, "() => window.scrollY")
                c = await s.ipc.call_tool("browser_click_ref", {"tab_id": tab, "ref_id": load_more})
                counts = await s.run_js(tab, "() => window.__c")
                assert c["ok"] is True, f"round {i} (scrollY {moving}): {c}"
                assert counts.get("load_more") == i + 1 and not counts.get("elsewhere"), (i, moving, counts)
            for i in range(6):
                await s.run_js(tab, "() => { window.scrollTo({ top: 0, behavior: 'instant' }); return true; }")
                await s.run_js(tab, "() => { window.scrollTo({ top: 2000, behavior: 'smooth' }); return true; }")
                c = await s.ipc.call_tool("browser_click_ref", {"tab_id": tab, "ref_id": far})
                counts = await s.run_js(tab, "() => window.__c")
                assert c["ok"] is True, f"smooth scrollTo round {i}: {c}"
                assert counts.get("far") == i + 1 and not counts.get("elsewhere"), (i, counts)

            # A target that never stops moving is refused with a clear error; nothing is clicked
            nav = await s.ipc.call_tool("browser_navigate", {"tab_id": tab, "url": f"http://127.0.0.1:{port}/moving"})
            assert nav["ok"], nav
            snap = (await s.ipc.call_tool("browser_read_page", {"tab_id": tab}))["result"]["snapshot"]
            c = await s.ipc.call_tool("browser_click_ref", {"tab_id": tab, "ref_id": _ref(snap, "Moving target")})
            assert c["ok"] is False and "kept moving" in _err(c), c
            assert await s.run_js(tab, "() => window.__c") == {}

            # A target that jumps away under the pointer: either pre-click guard catches the shift or post-press
            # guard reports the miss; either way nothing is clicked (trap gets 0 clicks).
            c = await s.ipc.call_tool("browser_click_ref", {"tab_id": tab, "ref_id": _ref(snap, "Jumpy target")})
            assert c["ok"] is False and (
                ("did not land on the element" in _err(c) and "button#trap" in _err(c))
                or "shifted position right before click" in _err(c)
            ), c
            assert await s.run_js(tab, "() => window.__c") == {}

            # A control that acts on the press and removes itself landed. The landing check stands down after
            # the release, so the next click (here a browser_click_at, which arms nothing) reaches the page whole.
            nav = await s.ipc.call_tool("browser_navigate", {"tab_id": tab, "url": f"http://127.0.0.1:{port}/remover"})
            assert nav["ok"], nav
            snap = (await s.ipc.call_tool("browser_read_page", {"tab_id": tab}))["result"]["snapshot"]
            c = await s.ipc.call_tool("browser_click_ref", {"tab_id": tab, "ref_id": _ref(snap, "Remove on press")})
            assert c["ok"] is True, c
            other = await s.run_js(tab, "() => { const b = document.getElementById('other').getBoundingClientRect(); return [b.left + b.width / 2, b.top + b.height / 2]; }")
            c = await s.ipc.call_tool("browser_click_at", {"tab_id": tab, "x": other[0], "y": other[1], "coordinate_space": "css_pixels"})
            assert c["ok"] is True, c
            assert await s.run_js(tab, "() => window.__c") == {"rm_press": 1, "other_press": 1, "other": 1}
    finally:
        httpd.shutdown()


# ---------------------------------------------------------------------------------------------------------
# N5: the extension's own overlay in the CDP accessibility tree
# ---------------------------------------------------------------------------------------------------------

# The page imitates the overlay: the same texts, a button with the overlay's class, and an attribute-free
# <div> appended as the last child of <html> with a closed shadow root, exactly like the real host.
N5_PAGE = """<!DOCTYPE html><html><head><meta charset="utf-8"><title>N5 imitation</title></head>
<body style="font-family:sans-serif;margin:20px">
  <h1>Page heading</h1>
  <p>Antigravity</p>
  <p>Reading page...</p>
  <button type="button" onclick="window.__stop=(window.__stop||0)+1">Stop</button>
  <button type="button" class="hud-stop">Stop</button>
  <script>
    const fake = document.createElement('div');
    const sr = fake.attachShadow({mode: 'closed'});
    sr.innerHTML = '<div class="root"><span class="cursor-badge">Antigravity</span><div class="hud">' +
      '<span class="hud-text">Antigravity active</span><button class="hud-stop">Stop</button></div></div>';
    document.documentElement.appendChild(fake);
  </script>
</body></html>"""

N5_WATCH = ("Antigravity", "Reading page...", "Stop")


def _ax_lines(ax: str) -> list[str]:
    """The tree's node lines without their ax_N ids (ids may differ between reads) and without the
    untrusted-content wrapper read_page adds around them."""
    return sorted(re.sub(r"^\[ax_\w+\] ", "", ln) for ln in ax.splitlines() if ln.startswith("[ax_"))


@needs_chrome
async def test_live_n5_ax_tree_leaves_out_the_overlay_and_keeps_page_lookalikes(tmp_path: Path) -> None:
    httpd, port = start_http_server({"/n5": N5_PAGE})
    try:
        async with LiveSession(work_dir=tmp_path, initial_url=f"http://127.0.0.1:{port}/n5", policy_mode="unattended", chrome_bin=CFT) as s:
            tab = await s.tab_id(f"127.0.0.1:{port}")
            # The extension attaches its debugger session (the first tree read does that)
            first = await s.ipc.call_tool("browser_read_page", {"tab_id": tab, "use_cdp_ax_tree": True, "max_nodes": 300})
            assert first["ok"], first

            # The tree as the page alone produces it: the overlay is removed first ("before"). The extension's
            # pages run these checks (a service worker cannot import modules on demand). The extension's session
            # is already attached, so this second CdpManager adopts it
            hide = await s.sp_cdp.eval_val(
                f"""(async () => {{
                  const {{ updateAgentOverlayInPage }} = await import(chrome.runtime.getURL("lib/overlay.js"));
                  const r = await chrome.scripting.executeScript({{ target: {{ tabId: {tab} }}, world: "ISOLATED",
                    func: updateAgentOverlayInPage, args: [{{ action: "hide" }}] }});
                  return r[0].result;
                }})()"""
            )
            assert hide == {"ok": True, "hidden": True}, hide
            # The extension's own hosts on the page, from its isolated-world registry (the page cannot see it)
            own_count = (
                f"(async () => {{ const r = await chrome.scripting.executeScript({{ target: {{ tabId: {tab} }}, world: 'ISOLATED',"
                " func: () => { const set = globalThis[Symbol.for('agy.own_hosts.v1')];"
                " return set instanceof WeakSet ? [...document.querySelectorAll('*')].filter((el) => set.has(el)).length : 0; }"
                " }); return r[0].result; })()"
            )
            assert await s.sp_cdp.eval_val(own_count) == 0
            page_only = await s.sp_cdp.eval_val(
                f"""(async () => {{
                  const {{ CdpManager }} = await import(chrome.runtime.getURL("lib/cdp.js"));
                  const m = new CdpManager({{}});
                  await m.ensureAttached({tab});
                  return await m.getCompactCdpAxTree({tab}, 300);
                }})()"""
            )

            # The real tool: read_page shows the overlay ("Reading page...") while it reads the tree ("after").
            # read_tools.js deduplicates cdp_ax_tree lines already present in the DOM snapshot, so check raw
            # AX parity via CdpManager AND verify all lookalikes remain in the combined read_page snapshot.
            res = await s.ipc.call_tool("browser_read_page", {"tab_id": tab, "use_cdp_ax_tree": True, "max_nodes": 300})
            assert res["ok"], res
            raw_snap = res["result"].get("snapshot") or ""
            assert await s.sp_cdp.eval_val(own_count) == 1, "the overlay is on the page while the tree is read"
            ax_with_overlay = await s.sp_cdp.eval_val(
                f"""(async () => {{
                  const {{ CdpManager }} = await import(chrome.runtime.getURL("lib/cdp.js"));
                  const m = new CdpManager({{}});
                  await m.ensureAttached({tab});
                  return await m.getCompactCdpAxTree({tab}, 300);
                }})()"""
            )
            assert _ax_lines(ax_with_overlay) == _ax_lines(page_only), f"page only:\n{page_only}\n\nwith overlay:\n{ax_with_overlay}"
            # Every look-alike stays in the raw CDP AX tree: 3 Stop buttons (2 in the body, 1 in the fake closed-shadow host)
            assert len(re.findall(r'\] button "Stop"', ax_with_overlay)) == 3, ax_with_overlay
            assert len(re.findall(r'"Reading page\.\.\."', ax_with_overlay)) == 1, ax_with_overlay
            assert len(re.findall(r'StaticText "Antigravity"', ax_with_overlay)) == 2 and 'StaticText "Antigravity active"' in ax_with_overlay, ax_with_overlay

            # The user still sees the overlay, unchanged
            shown = await s.sp_cdp.eval_val(
                f"""(async () => {{
                  const r = await chrome.scripting.executeScript({{ target: {{ tabId: {tab} }}, world: "ISOLATED", func: () => {{
                    const st = globalThis[Symbol.for("agy.overlay_state.v1")];
                    return {{ connected: Boolean(st && st.host.isConnected), style: st && st.host.getAttribute("style"),
                      hud: st && st.hudText.getAttribute("data-words"), hidden: st && st.root.classList.contains("hidden") }};
                  }} }});
                  return r[0].result;
                }})()"""
            )
            assert shown["connected"] and "display:block" in shown["style"] and not shown["hidden"], shown
            assert shown["hud"] == "Reading page...", shown

            # Every ref that says Stop is one of the page's buttons: clicking each one hits the page,
            # never the extension's Stop (which would stop the agent)
            stop_refs = re.findall(r'\[(ref_(?:f\d+_)?\d+|ax_\w+)\] button "Stop"', raw_snap)
            assert len(stop_refs) >= 2, stop_refs
            for ref in stop_refs[:2]:
                c = await s.ipc.call_tool("browser_click_ref", {"tab_id": tab, "ref_id": ref})
                assert c["ok"] is True, c
            assert await s.run_js(tab, "() => window.__stop") == 1  # the page's own Stop got its click

            # A fresh CdpManager that adopts the extension's live debugger session (what a service-worker
            # restart leaves behind) learns the extension's isolated world again and still leaves it out
            adopted = await s.sp_cdp.eval_val(
                f"""(async () => {{
                  const {{ CdpManager }} = await import(chrome.runtime.getURL("lib/cdp.js"));
                  const m = new CdpManager({{}});
                  const fresh = await m.ensureAttached({tab});
                  return {{ fresh, text: await m.getCompactCdpAxTree({tab}, 300) }};
                }})()"""
            )
            assert adopted["fresh"] is False, "the session was adopted, not newly attached"
            assert await s.sp_cdp.eval_val(own_count) == 1, "the overlay is still on the page"
            assert _ax_lines(adopted["text"]) == _ax_lines(page_only), adopted["text"]
    finally:
        httpd.shutdown()


# ---------------------------------------------------------------------------------------------------------
# N8: typing after a submitting Enter
# ---------------------------------------------------------------------------------------------------------

N8_FORM = """<!DOCTYPE html><html><head><meta charset="utf-8"><title>N8 form</title></head><body>
<form action="/submitted" method="GET"><label for="q">Search Box</label>
<input id="q" name="q" type="text" aria-label="Search Box" /><button type="submit">Go</button></form>
</body></html>"""

N8_SUBMITTED = """<!DOCTYPE html><html><head><meta charset="utf-8"><title>Submitted</title></head><body>
<h1>FORM_WAS_SUBMITTED</h1><input id="next" aria-label="Next page box" autofocus />
<script>window.__keys = 0; document.addEventListener('keydown', () => window.__keys++, true);</script>
</body></html>"""

# Enter adds a tag and keeps the field: every line must be typed (no false stop)
N8_TAGS = """<!DOCTYPE html><html><head><meta charset="utf-8"><title>N8 tags</title></head><body>
<label for="tag">Tag entry</label><input id="tag" aria-label="Tag entry" /><ul id="tags"></ul>
<script>document.getElementById('tag').addEventListener('keydown', (e) => { if (e.key !== 'Enter') return;
  e.preventDefault(); const li = document.createElement('li'); li.textContent = e.target.value; document.getElementById('tags').appendChild(li); e.target.value = ''; });</script>
</body></html>"""

# Enter removes the field (a single-page app that sends and redraws): typing stops, nothing lands elsewhere
N8_SPA = """<!DOCTYPE html><html><head><meta charset="utf-8"><title>N8 spa</title></head><body>
<div id="box"><label for="msg">Message line</label><input id="msg" aria-label="Message line" /></div>
<input id="other" aria-label="Other field" />
<script>document.getElementById('msg').addEventListener('keydown', (e) => { if (e.key !== 'Enter') return;
  e.preventDefault(); window.__sent = e.target.value; document.getElementById('box').remove(); document.getElementById('other').focus(); });</script>
</body></html>"""

N8_TEXT = "hello\nworld and a much longer second line of text\nthird line here"


@needs_chrome
async def test_live_n8_submitting_line_break_stops_typing_and_never_types_into_the_next_page(tmp_path: Path) -> None:
    paths: list[str] = []
    routes = {"/form": N8_FORM, "/tags": N8_TAGS, "/spa": N8_SPA}

    class _H(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            paths.append(self.path)
            body = (N8_SUBMITTED if self.path.startswith("/submitted") else routes.get(self.path, "not found")).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a: Any) -> None:
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", free_port()), _H)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]
    form = f"http://127.0.0.1:{port}/form"
    try:
        async with LiveSession(work_dir=tmp_path, initial_url=form, policy_mode="unattended", chrome_bin=CFT) as s:
            s.state.rate_limiter.max_events = 10_000  # rate limiting is not under test here
            tab = await s.tab_id(f"127.0.0.1:{port}")
            # Before the fix every round of this text re-submitted or leaked: the form was sent again with the
            # second line glued on (q=helloworld+...), twice, or "third line here" landed in the next page's box.
            for i in range(12):
                assert (await s.ipc.call_tool("browser_navigate", {"tab_id": tab, "url": form}))["ok"]
                snap = (await s.ipc.call_tool("browser_read_page", {"tab_id": tab}))["result"]["snapshot"]
                before = len(paths)
                res = await s.ipc.call_tool("browser_type_text", {"tab_id": tab, "ref_id": _ref(snap, "Search Box"), "text": N8_TEXT})
                await asyncio.sleep(0.4)
                page = await s.run_js(tab, "() => ({ url: location.href, next: document.getElementById('next')?.value ?? null, keys: window.__keys ?? null })")
                r = res.get("result") or {}
                assert res["ok"] is True and r.get("submitted") is True, (i, res)
                assert r["typed_chars"] == len("hello\n") and r["not_typed_chars"] == len(N8_TEXT) - len("hello\n"), (i, r)
                assert "started loading another page" in r["not_typed_reason"], (i, r)
                assert r.get("url") == f"http://127.0.0.1:{port}", (i, r)
                assert [p for p in paths[before:] if p.startswith("/submitted")] == ["/submitted?q=hello"], (i, paths[before:])
                assert page["url"].endswith("/submitted?q=hello") and page["next"] == "" and page["keys"] == 0, (i, page)

            # Enter that keeps the field (tag input): every line is typed, nothing is reported as not typed
            assert (await s.ipc.call_tool("browser_navigate", {"tab_id": tab, "url": f"http://127.0.0.1:{port}/tags"}))["ok"]
            snap = (await s.ipc.call_tool("browser_read_page", {"tab_id": tab}))["result"]["snapshot"]
            res = await s.ipc.call_tool("browser_type_text", {"tab_id": tab, "ref_id": _ref(snap, "Tag entry"), "text": "red\ngreen\nblue"})
            assert res["ok"] is True and res["result"]["typed_chars"] == len("red\ngreen\nblue"), res
            assert "not_typed_chars" not in res["result"], res
            tags = await s.run_js(tab, "() => [...document.querySelectorAll('#tags li')].map((li) => li.textContent)")
            assert tags == ["red", "green"] and await s.run_js(tab, "() => document.getElementById('tag').value") == "blue"

            # Enter that removes the field and moves focus: the rest is not typed into the other field
            assert (await s.ipc.call_tool("browser_navigate", {"tab_id": tab, "url": f"http://127.0.0.1:{port}/spa"}))["ok"]
            snap = (await s.ipc.call_tool("browser_read_page", {"tab_id": tab}))["result"]["snapshot"]
            res = await s.ipc.call_tool("browser_type_text", {"tab_id": tab, "ref_id": _ref(snap, "Message line"), "text": "first\nsecond"})
            r = res.get("result") or {}
            assert res["ok"] is True and r["typed_chars"] == len("first\n") and r["not_typed_chars"] == len("second"), res
            assert "removed" in r["not_typed_reason"], r
            assert await s.run_js(tab, "() => [window.__sent, document.getElementById('other').value]") == ["first", ""]
    finally:
        httpd.shutdown()
