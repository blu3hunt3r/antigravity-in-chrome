"""E5: one voice timeout, a clear missing-extra message, no silent model download, CSP-safe mic popup."""

from __future__ import annotations

import asyncio
import base64
import importlib.machinery
import json
import re
import shutil
import subprocess
import sys
import types
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
import uvicorn
import websockets

import hub.voice as voice_mod
from hub.config import HubConfig
from hub.security import compute_hmac_proof
from hub.server import HubState, create_app
from hub.voice import LocalVoiceTranscriber
from tests._helpers import control_auth_fields, free_port, wait_until

ROOT = Path(__file__).resolve().parent.parent
EXT_ID = "abcdefghijklmnopabcdefghijklmnop"
AUDIO_B64 = base64.b64encode(b"A" * 512).decode()


# --- one timeout ----------------------------------------------------------------------------------


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_e5_panel_waits_longer_than_the_hub() -> None:
    proc = subprocess.run(
        ["node", "--input-type=module", "-e",
         "import * as t from './extension/lib/voice_timeouts.js'; console.log(JSON.stringify(t));"],
        cwd=str(ROOT), capture_output=True, text=True, timeout=30, check=True,
    )
    t = json.loads(proc.stdout)
    assert t["VOICE_HUB_TIMEOUT_MS"] == int(voice_mod.VOICE_TRANSCRIBE_TIMEOUT_S * 1000)
    assert t["VOICE_PANEL_WATCHDOG_MS"] > t["VOICE_HUB_TIMEOUT_MS"]
    assert t["VOICE_ROUTE_TTL_MS"] > t["VOICE_PANEL_WATCHDOG_MS"]
    # No other hard-coded voice timeouts left in the panel controller, the worker route or the Hub
    assert "30000" not in (ROOT / "extension/ui/voice_controller.js").read_text(encoding="utf-8")
    assert "60000" not in (ROOT / "extension/lib/sidepanel_bridge.js").read_text(encoding="utf-8")
    assert "timeout=45.0" not in (ROOT / "hub/ws_handler.py").read_text(encoding="utf-8")


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_e5_voice_controller_node_suite() -> None:
    proc = subprocess.run(
        ["node", "--test", str(ROOT / "tests" / "test_voice_controller.mjs")],
        cwd=str(ROOT), capture_output=True, text=True, timeout=120, check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


# --- missing extra, model consent -------------------------------------------------------------


async def test_e5_missing_voice_extra_says_how_to_install(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "faster_whisper", None)  # as on a fresh `.[dev]` install
    tr = LocalVoiceTranscriber(runtime_dir=tmp_path)
    res = await tr.transcribe_base64(AUDIO_B64)
    assert res["ok"] is False and res["code"] == "voice_extra_missing"
    assert "voice extra" in res["error"]
    assert "uv pip install" in res["error"] and "[voice]" in res["error"] and sys.executable in res["error"]
    assert (await tr.download_model())["code"] == "voice_extra_missing"


def _spy_faster_whisper(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    fake = types.ModuleType("faster_whisper")
    fake.__spec__ = importlib.machinery.ModuleSpec("faster_whisper", None)

    class SpyWhisperModel:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            calls.append({"args": args, "kwargs": kwargs})

    fake.WhisperModel = SpyWhisperModel  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "faster_whisper", fake)
    return calls


async def test_e5_no_cached_model_asks_before_any_download(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _spy_faster_whisper(monkeypatch)
    empty_cache = tmp_path / "hf"
    empty_cache.mkdir()
    monkeypatch.setenv("HF_HUB_CACHE", str(empty_cache))
    monkeypatch.delenv("AGY_CHROME_WHISPER_MODEL", raising=False)

    tr = LocalVoiceTranscriber(runtime_dir=tmp_path / "run")
    assert tr.model_name == "base.en" and tr.needs_download_consent is True
    await tr.prewarm()  # the mic button prewarms: it must not fetch anything
    res = await tr.transcribe_base64(AUDIO_B64)
    assert calls == [], "no WhisperModel (no download) before the user agrees"
    assert res["ok"] is False and res["code"] == "voice_model_download_required"
    assert res["model"] == "base.en" and res["approx_mb"] == 145
    assert res["repo"] == "Systran/faster-whisper-base.en"
    assert "huggingface.co" in res["error"] and "about 145 MB" in res["error"] and "Click the mic again" in res["error"]
    assert not (tmp_path / "run" / "voice_tmp").exists() or list((tmp_path / "run" / "voice_tmp").iterdir()) == []

    ok = await tr.download_model()  # the user agreed in the side panel
    assert ok == {"ok": True, "model": "base.en"}
    assert calls == [{"args": ("base.en",), "kwargs": {
        "device": "cpu", "compute_type": "int8", "cpu_threads": tr.cpu_threads, "local_files_only": False}}]
    assert tr.needs_download_consent is False


async def test_e5_failed_download_goes_back_to_asking(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _spy_faster_whisper(monkeypatch)

    def _offline(*args: Any, **kwargs: Any) -> None:
        calls.append({"args": args, "kwargs": kwargs})
        raise OSError("network unreachable")

    sys.modules["faster_whisper"].WhisperModel = _offline  # type: ignore[attr-defined]
    monkeypatch.setenv("HF_HUB_CACHE", str(tmp_path / "empty"))
    monkeypatch.delenv("AGY_CHROME_WHISPER_MODEL", raising=False)
    tr = LocalVoiceTranscriber(runtime_dir=tmp_path / "run")
    res = await tr.download_model()
    assert res["ok"] is False and res["code"] == "voice_model_download_failed" and "network unreachable" in res["error"]
    assert tr.needs_download_consent is True, "a later recording must not start a download by itself"
    assert (await tr.transcribe_base64(AUDIO_B64))["code"] == "voice_model_download_required"
    assert len(calls) == 1


async def test_e5_cached_or_explicitly_chosen_models_need_no_consent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _spy_faster_whisper(monkeypatch)
    cache = tmp_path / "hf"
    (cache / "models--Systran--faster-whisper-small" / "snapshots" / "abc").mkdir(parents=True)
    monkeypatch.setenv("HF_HUB_CACHE", str(cache))
    monkeypatch.delenv("AGY_CHROME_WHISPER_MODEL", raising=False)
    cached = LocalVoiceTranscriber(runtime_dir=tmp_path)
    assert cached.model_name == "small" and cached._local_only is True and cached.needs_download_consent is False

    monkeypatch.setenv("AGY_CHROME_WHISPER_MODEL", "tiny.en")
    chosen = LocalVoiceTranscriber(runtime_dir=tmp_path)
    assert chosen.model_name == "tiny.en" and chosen.needs_download_consent is False


# --- Hub WebSocket: timeout code and the consented download -----------------------------------------


@asynccontextmanager
async def _hub(tmp_path: Path) -> AsyncIterator[tuple[HubConfig, HubState, str]]:
    port = free_port()
    cfg = HubConfig(
        host="127.0.0.1", port=port, config_dir=tmp_path / "conf", runtime_dir=tmp_path / "run",
        allowed_extension_ids=(EXT_ID,), allow_unpacked_extension_origin=False, agy_binary="nonexistent-agy",
    )
    app, state = create_app(cfg)
    server = uvicorn.Server(uvicorn.Config(app, host=cfg.host, port=port, log_level="warning"))
    task = asyncio.create_task(server.serve())
    await wait_until(lambda: server.started, timeout=5.0, desc="hub start")
    try:
        yield cfg, state, f"ws://127.0.0.1:{port}/ws/extension"
    finally:
        server.should_exit = True
        await task


async def _connect(ws_url: str, token: str) -> Any:
    ws = await websockets.connect(ws_url, origin=f"chrome-extension://{EXT_ID}")
    ch = json.loads(await ws.recv())
    cid, cnonce = "bg:voice", "ab" * 16
    await ws.send(json.dumps({
        "type": "auth_response", "nonce": ch["nonce"], "client_nonce": cnonce, "client_id": cid,
        "proof": compute_hmac_proof(token, ch["nonce"], cid), **control_auth_fields(ch["nonce"], cnonce, cid),
    }))
    for _ in range(3):  # auth_ok, policy_state, history_updated
        json.loads(await ws.recv())
    return ws


async def _next_of(ws: Any, mtype: str) -> dict[str, Any]:
    while True:
        msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=5.0))
        if msg.get("type") == mtype:
            return msg


@pytest.mark.integration
async def test_e5_hub_answers_its_own_timeout_with_a_code(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import hub.ws_handler as ws_handler

    monkeypatch.setattr(ws_handler, "VOICE_TRANSCRIBE_TIMEOUT_S", 0.3)
    async with _hub(tmp_path) as (cfg, state, url):
        async def _slow(*_a: Any, **_kw: Any) -> dict[str, Any]:
            await asyncio.sleep(5)
            return {"ok": True, "text": "too late"}

        state.voice.transcribe_base64 = _slow  # type: ignore[method-assign]
        ws = await _connect(url, cfg.load_token())
        try:
            await ws.send(json.dumps({"type": "voice_transcribe", "request_id": "v1", "audio_base64": AUDIO_B64}))
            reply = await _next_of(ws, "voice_transcript")
            assert reply["request_id"] == "v1" and reply["ok"] is False
            assert reply["code"] == "voice_timeout" and "timed out" in reply["error"]
        finally:
            await ws.close()


@pytest.mark.integration
async def test_e5_model_download_runs_only_on_request_and_reports_progress(tmp_path: Path) -> None:
    async with _hub(tmp_path) as (cfg, state, url):
        requested: list[bool] = []

        async def _download() -> dict[str, Any]:
            requested.append(True)
            return {"ok": True, "model": "base.en"}

        async def _prewarm() -> None:  # the real prewarm could load a cached model; keep this test light
            return None

        state.voice.download_model = _download  # type: ignore[method-assign]
        state.voice.prewarm = _prewarm  # type: ignore[method-assign]
        state.voice.model_info = lambda: {  # type: ignore[method-assign]
            "model": "base.en", "repo": "Systran/faster-whisper-base.en", "approx_mb": 145}
        ws = await _connect(url, cfg.load_token())
        try:
            await ws.send(json.dumps({"type": "voice_prewarm"}))
            await asyncio.sleep(0.2)
            assert requested == [], "prewarm never downloads"
            await ws.send(json.dumps({"type": "voice_model_download"}))
            first = await _next_of(ws, "voice_model_status")
            second = await _next_of(ws, "voice_model_status")
            assert first["state"] == "downloading" and first["approx_mb"] == 145
            assert second["state"] == "ready" and second["model"] == "base.en"
            assert requested == [True]
            entry = next(e for e in state._audit_ring if e["tool"] == "voice_model_download")
            assert entry["origin"] == "Systran/faster-whisper-base.en" and entry["ok"] is True
        finally:
            await ws.close()


# --- mic popup under the extension CSP -------------------------------------------------------------


def test_e5_extension_pages_have_no_inline_style_or_script() -> None:
    """The CSP (style-src 'self'; script-src 'self') blocks inline <style>, style="" and inline <script>."""
    csp = json.loads((ROOT / "extension/manifest.json").read_text(encoding="utf-8"))["content_security_policy"]
    assert "style-src 'self'" in csp["extension_pages"]
    for page in sorted((ROOT / "extension").glob("*.html")):
        html = page.read_text(encoding="utf-8")
        assert not re.search(r"<style[\s>]", html, re.I), f"{page.name} has an inline <style>"
        assert not re.search(r"\sstyle\s*=", html, re.I), f"{page.name} has a style attribute"
        for m in re.finditer(r"<script\b([^>]*)>(.*?)</script>", html, re.I | re.S):
            assert "src=" in m.group(1) and not m.group(2).strip(), f"{page.name} has an inline script"
        for href in re.findall(r'<link[^>]+href="([^"]+)"', html):
            assert (ROOT / "extension" / href).is_file(), f"{page.name} links a missing file {href}"
    assert '<link rel="stylesheet" href="mic-permission.css" />' in (ROOT / "extension/mic-permission.html").read_text(
        encoding="utf-8"
    )
