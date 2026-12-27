"""Live regression in real Chrome for Testing with the real unpacked extension, a real Hub and a fake
agy subprocess: a reopened past chat keeps its conversation (N1), the panel's prewarm runs its
follow-up (C4), and the model choice survives a panel reopen and a worker restart (C5).

The old code: the reopened panel's prewarm started an empty conversation, its chat_init went out
with prewarm=false, the panel and the worker adopted that conversation for the past chat, the
follow-up named it, agy started a second time, and the next panel showed the first model again.
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
import websockets

import hub.ws_handler as ws_handler
from hub.config import HubConfig
from hub.server import create_app
from tests._helpers import free_port
from tests._live_ext_harness import EXTENSION_DIR, MiniCdp, _until, find_chrome_for_testing, start_http_server
from tests.test_turn_lifecycle import FAKE_AGY, PAST_CHAT

pytestmark = pytest.mark.live_chrome

CFT = find_chrome_for_testing()
CHOSEN = "claude-opus-5-5-high"  # not the first model in the list


class Stack:
    def __init__(self, tmp: Path, chrome_bin: str) -> None:
        self.tmp = tmp
        self.chrome_bin = chrome_bin
        self.ctl = tmp / "agyctl"
        self.ui_events: list[dict[str, Any]] = []
        self.sends: list[dict[str, Any]] = []
        self.sw: MiniCdp | None = None
        self.ext_id = ""
        self.cdp_port = free_port()
        self._chrome: subprocess.Popen[Any] | None = None

    def spawns(self) -> list[dict[str, Any]]:
        path = self.ctl / "agy_log.jsonl"
        if not path.exists():
            return []
        return [e for e in map(json.loads, path.read_text(encoding="utf-8").splitlines()) if e["event"] == "spawn"]

    async def start_hub(self, site: str) -> None:
        self.ctl.mkdir()
        fake = self.tmp / "fake_agy.py"
        fake.write_text(FAKE_AGY.replace("__CTL__", repr(str(self.ctl))), encoding="utf-8")
        os.chmod(fake, 0o700)
        self.cfg = HubConfig(
            host="127.0.0.1",
            port=free_port(),
            config_dir=self.tmp / "conf",
            runtime_dir=self.tmp / "run",
            allowed_extension_ids=(),
            allow_unpacked_extension_origin=True,
            agy_binary=str(fake),
            local_network_allowlist=(site,),
        )
        self.cfg.runtime_dir.mkdir(parents=True)
        (self.cfg.runtime_dir / "chats.json").write_text(
            json.dumps({"version": 1, "active_chat_id": None, "deleted_conversation_ids": [], "chats": [PAST_CHAT]}),
            encoding="utf-8",
        )
        app, self.state = create_app(self.cfg)
        orig = self.state.broadcast_to_ui

        async def _spy(payload: dict[str, Any]) -> None:
            self.ui_events.append(payload)
            await orig(payload)

        self.state.broadcast_to_ui = _spy
        self.server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=self.cfg.port, log_level="warning"))
        self.server_task = asyncio.create_task(self.server.serve())
        assert await _until(lambda: self.server.started, 10.0)

    async def _targets(self) -> list[dict[str, Any]]:
        async with httpx.AsyncClient(trust_env=False) as client:
            try:
                return (await client.get(f"http://127.0.0.1:{self.cdp_port}/json/list", timeout=1.0)).json()
            except Exception:
                return []

    async def attach_worker(self) -> None:
        for _ in range(150):
            for t in await self._targets():
                url = str(t.get("url", ""))
                if t.get("type") == "service_worker" and url.startswith("chrome-extension://") and url.endswith("/background.js"):
                    probe = MiniCdp(await websockets.connect(t["webSocketDebuggerUrl"], max_size=20 * 1024 * 1024))
                    try:
                        if await probe.eval_val("chrome.runtime?.getManifest?.()?.name || ''") == "Antigravity in Chrome":
                            self.ext_id, self.sw = url.split("/")[2], probe
                            return
                    except Exception:
                        pass
                    await probe.close()
            await asyncio.sleep(0.15)
        raise AssertionError("extension service worker did not boot")

    async def start_chrome(self, url: str) -> None:
        profile = self.tmp / "profile"
        profile.mkdir()
        self._chrome = subprocess.Popen(
            [
                self.chrome_bin, "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
                f"--user-data-dir={profile}", f"--remote-debugging-port={self.cdp_port}",
                f"--disable-extensions-except={EXTENSION_DIR}", f"--load-extension={EXTENSION_DIR}",
                "--window-size=1280,860", url,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        await self.attach_worker()

    async def open_panel(self) -> tuple[MiniCdp, str]:
        async with httpx.AsyncClient(trust_env=False) as client:
            ver = (await client.get(f"http://127.0.0.1:{self.cdp_port}/json/version", timeout=2.0)).json()
        browser = MiniCdp(await websockets.connect(ver["webSocketDebuggerUrl"], max_size=20 * 1024 * 1024))
        try:
            res = await browser.send("Target.createTarget", {"url": f"chrome-extension://{self.ext_id}/sidepanel.html"})
        finally:
            await browser.close()
        target_id = res["targetId"]
        for _ in range(80):
            t = next((t for t in await self._targets() if t.get("id") == target_id), None)
            if t and t.get("webSocketDebuggerUrl"):
                sp = MiniCdp(await websockets.connect(t["webSocketDebuggerUrl"], max_size=20 * 1024 * 1024))
                for _ in range(80):
                    try:
                        if await sp.eval_val("document.readyState === 'complete' && Boolean(document.getElementById('modelSelect'))"):
                            return sp, target_id
                    except Exception:
                        pass
                    await asyncio.sleep(0.1)
            await asyncio.sleep(0.1)
        raise AssertionError("side panel did not open")

    async def close_panel(self, sp: MiniCdp, target_id: str) -> None:
        await sp.close()
        async with httpx.AsyncClient(trust_env=False) as client:
            await client.get(f"http://127.0.0.1:{self.cdp_port}/json/close/{target_id}", timeout=2.0)
        await asyncio.sleep(0.4)

    async def close(self) -> None:
        if self.sw is not None:
            await self.sw.close()
        if self._chrome is not None:
            self._chrome.terminate()
            try:
                self._chrome.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._chrome.kill()
                self._chrome.wait(timeout=5)
        self.server.should_exit = True
        try:
            await asyncio.wait_for(self.server_task, timeout=8.0)
        except BaseException:
            pass


@pytest.mark.skipif(CFT is None, reason="Chrome for Testing not installed")
async def test_live_reopened_past_chat_keeps_its_conversation_and_model(tmp_path: Path, monkeypatch) -> None:
    for key, sub in (("AGY_CHROME_CONFIG_DIR", "conf"), ("AGY_CHROME_RUNTIME_DIR", "run")):
        monkeypatch.setenv(key, str(tmp_path / sub))
    monkeypatch.setenv("AGY_CHROME_SOCKET", str(tmp_path / "run" / "hub.sock"))
    httpd, site_port = start_http_server({"/": "<!DOCTYPE html><title>Site</title><p>hello</p>"})
    stack = Stack(tmp_path, CFT)
    orig_send = ws_handler.safe_send_chat

    async def _spy_send(state: Any, req: Any) -> None:
        stack.sends.append(req.model_dump())
        await orig_send(state, req)

    monkeypatch.setattr(ws_handler, "safe_send_chat", _spy_send)
    try:
        await stack.start_hub(f"127.0.0.1:{site_port}")
        await stack.start_chrome(f"http://127.0.0.1:{site_port}/")
        sp1, sp1_id = await stack.open_panel()
        await sp1.eval_val(
            f"""(() => {{
              document.getElementById('hubUrlInput').value = {f"ws://127.0.0.1:{stack.cfg.port}/ws/extension"!r};
              document.getElementById('hubTokenInput').value = {stack.cfg.load_token()!r};
              document.getElementById('saveConnBtn').click();
              return true;
            }})()"""
        )
        assert await _until(lambda: stack.state.extension_ws is not None, 15.0), "extension did not pair"

        # Pick a model that is not the first one (C5)
        async def _has_chosen() -> bool:
            return bool(await sp1.eval_val(f"[...document.getElementById('modelSelect').options].some(o => o.value === {CHOSEN!r})"))

        for _ in range(100):
            if await _has_chosen():
                break
            await asyncio.sleep(0.1)
        await sp1.eval_val(
            f"""(() => {{ const s = document.getElementById('modelSelect'); s.value = {CHOSEN!r};
              s.dispatchEvent(new Event('change', {{ bubbles: true }})); return s.value; }})()"""
        )
        # Open the past chat from History
        await sp1.eval_val("document.querySelector('.nav-btn[data-tab=\"history\"]').click(); true")
        for _ in range(100):
            if await sp1.eval_val("Boolean(document.querySelector('.history-main'))"):
                break
            await asyncio.sleep(0.1)
        await sp1.eval_val("document.querySelector('.history-main').click(); true")
        for _ in range(100):
            if await sp1.eval_val(
                "document.getElementById('view-chat').classList.contains('active') && document.querySelectorAll('#messages .msg').length >= 2"
            ):
                break
            await asyncio.sleep(0.1)
        await asyncio.sleep(0.3)
        assert stack.spawns() == []  # nothing prewarmed yet (the panel opened before pairing)

        # Close the panel and open it again: its prewarm runs, and its init arrives before the follow-up
        await stack.close_panel(sp1, sp1_id)
        start = len(stack.ui_events)
        sp2, _ = await stack.open_panel()
        assert await _until(lambda: any(e.get("type") == "chat_init" for e in stack.ui_events[start:]), 15.0)
        init = next(e for e in stack.ui_events[start:] if e.get("type") == "chat_init")
        assert init["prewarm"] is True, init
        assert init["conversation_id"] == "hist-conv-42", init
        await asyncio.sleep(0.5)
        assert await sp2.eval_val("document.getElementById('modelSelect').value") == CHOSEN

        await sp2.eval_val(
            """(() => { document.getElementById('promptInput').value = 'Follow-up in the past chat';
              document.getElementById('chatForm').requestSubmit(); return true; })()"""
        )
        assert await _until(lambda: any(e.get("type") == "chat_result" for e in stack.ui_events[start:]), 15.0)
        res = next(e for e in stack.ui_events[start:] if e.get("type") == "chat_result")
        send = stack.sends[-1]
        # N1: the follow-up stays in the past chat and its conversation
        assert send["chat_id"] == PAST_CHAT["id"], send
        assert send["resume_conversation_id"] == "hist-conv-42", send
        assert res["conversation_id"] == "hist-conv-42" and res["chat_id"] == PAST_CHAT["id"]
        await stack.state.chat_store.aflush()
        stored = json.loads((stack.cfg.runtime_dir / "chats.json").read_text(encoding="utf-8"))
        assert next(c for c in stored["chats"] if c["id"] == PAST_CHAT["id"])["conversationId"] == "hist-conv-42"
        # C4 + C5: one agy process, started by the prewarm in the past chat's conversation, with the chosen model
        spawns = stack.spawns()
        assert [(s["passed"], s["model"]) for s in spawns] == [("hist-conv-42", CHOSEN)], spawns
        assert send["model"] == CHOSEN
        worker = await stack.sw.eval_val("(async () => (await chrome.storage.session.get(['swSession'])).swSession || {})()")
        assert worker.get("activeChatId") == PAST_CHAT["id"]
        assert worker.get("activeConversationId") == "hist-conv-42"

        # C5: a worker restart (Chrome stops an idle MV3 worker) keeps the choice too
        old_ws = stack.state.extension_ws
        await sp2.send("ServiceWorker.enable")
        await sp2.send("ServiceWorker.stopAllWorkers")
        await sp2.close()
        await stack.sw.close()
        stack.sw = None
        assert await _until(lambda: stack.state.extension_ws is not old_ws, 15.0), "worker did not stop"
        sp3, _ = await stack.open_panel()
        assert await _until(lambda: stack.state.extension_ws not in (None, old_ws), 15.0), "worker did not restart"
        for _ in range(100):
            if await sp3.eval_val(f"document.getElementById('modelSelect').value === {CHOSEN!r}"):
                break
            await asyncio.sleep(0.1)
        assert await sp3.eval_val("document.getElementById('modelSelect').value") == CHOSEN
        await sp3.close()
    finally:
        await stack.close()
        httpd.shutdown()
        httpd.server_close()
