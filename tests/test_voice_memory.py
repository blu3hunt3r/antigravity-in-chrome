"""W6_VOICE: the speech model is freed after idle minutes, and freed heap memory goes back to the system.

On 2026-12-04 one dictation loaded faster-whisper medium into the live Hub, which then held about
1.9 GB of process memory (3.4 GB systemd memory peak) for two idle days until a restart.
"""

from __future__ import annotations

import asyncio
import base64
import importlib.machinery
import sys
import time
import types
import weakref
from pathlib import Path
from typing import Any

import pytest

import hub.voice as voice_mod
from hub.voice import DEFAULT_MODEL_IDLE_UNLOAD_S, LocalVoiceTranscriber

AUDIO_B64 = base64.b64encode(b"A" * 512).decode()


class _FakeModel:
    pass


def _fake_faster_whisper(monkeypatch: pytest.MonkeyPatch) -> list[weakref.ref[_FakeModel]]:
    """A WhisperModel that loads instantly; returns weak references to every model it made."""
    made: list[weakref.ref[_FakeModel]] = []
    fake = types.ModuleType("faster_whisper")
    fake.__spec__ = importlib.machinery.ModuleSpec("faster_whisper", None)

    def _whisper_model(*_args: Any, **_kwargs: Any) -> _FakeModel:
        model = _FakeModel()
        made.append(weakref.ref(model))
        return model

    fake.WhisperModel = _whisper_model  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "faster_whisper", fake)
    return made


def _transcriber(tmp_path: Path, idle: float, *, decode_s: float = 0.0) -> LocalVoiceTranscriber:
    tr = LocalVoiceTranscriber(runtime_dir=tmp_path / "run", model_name="tiny.en", idle_unload_s=idle)

    def _fake_decode(model: Any, _path: Path, *, partial: bool = False) -> dict[str, Any]:
        assert isinstance(model, _FakeModel)
        if decode_s:
            time.sleep(decode_s)
        return {"text": "hello", "audio_secs": 1.0, "peak": 0.5, "rms": 0.1, "vad_secs": 1.0,
                "silent_input": False}

    tr._transcribe_file_sync = _fake_decode  # type: ignore[method-assign]
    return tr


async def _wait_for(cond: Any, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if cond():
            return True
        await asyncio.sleep(0.02)
    return bool(cond())


async def test_w6_model_is_freed_after_idle_and_nothing_keeps_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    made = _fake_faster_whisper(monkeypatch)
    tr = _transcriber(tmp_path, idle=0.3)
    await tr.prewarm()
    assert tr.model_loaded and tr.loads == 1
    await asyncio.sleep(0.1)
    assert tr.model_loaded, "freed too early"
    assert await _wait_for(lambda: not tr.model_loaded)
    assert tr.unloads == 1
    assert await _wait_for(lambda: made[0]() is None), "something still holds the freed model"


async def test_w6_never_freed_while_a_transcription_runs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_faster_whisper(monkeypatch)
    tr = _transcriber(tmp_path, idle=0.2, decode_s=0.8)
    call = asyncio.create_task(tr.transcribe_base64(AUDIO_B64))
    await asyncio.sleep(0.6)  # three idle periods into a decode that takes 0.8 s
    assert tr.model_loaded and tr.unloads == 0
    res = await call
    assert res["ok"] is True and res["text"] == "hello"
    ended = time.monotonic()
    assert tr.model_loaded, "the idle clock restarts when a call ends"
    assert await _wait_for(lambda: not tr.model_loaded)
    assert time.monotonic() - ended >= 0.18
    assert tr.unloads == 1


async def test_w6_dictation_after_a_free_loads_the_model_again(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_faster_whisper(monkeypatch)
    tr = _transcriber(tmp_path, idle=0.15)
    assert (await tr.transcribe_base64(AUDIO_B64))["ok"] is True
    assert await _wait_for(lambda: not tr.model_loaded)
    res = await tr.transcribe_base64(AUDIO_B64)
    assert res["ok"] is True and res["text"] == "hello"
    assert tr.loads == 2 and tr.model_loaded
    await tr.aclose()


async def test_w6_idle_zero_keeps_the_model_loaded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_faster_whisper(monkeypatch)
    tr = _transcriber(tmp_path, idle=0)
    await tr.prewarm()
    assert (await tr.transcribe_base64(AUDIO_B64))["ok"] is True
    await asyncio.sleep(0.3)
    assert tr.model_loaded and tr.unloads == 0 and tr._idle_task is None


def test_w6_idle_setting_from_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AGY_CHROME_WHISPER_IDLE_UNLOAD_S", raising=False)
    assert DEFAULT_MODEL_IDLE_UNLOAD_S == 300.0
    assert LocalVoiceTranscriber(runtime_dir=tmp_path).idle_unload_s == 300.0
    for raw, expected in (("45", 45.0), ("0", 0.0), ("abc", 300.0), ("-5", 300.0), ("nan", 300.0), (" ", 300.0)):
        monkeypatch.setenv("AGY_CHROME_WHISPER_IDLE_UNLOAD_S", raw)
        assert LocalVoiceTranscriber(runtime_dir=tmp_path).idle_unload_s == expected, raw
    # An explicit argument wins over the environment
    assert LocalVoiceTranscriber(runtime_dir=tmp_path, idle_unload_s=7).idle_unload_s == 7


async def test_w6_freed_memory_goes_back_after_load_each_call_and_unload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_faster_whisper(monkeypatch)
    trims: list[float] = []
    monkeypatch.setattr(voice_mod, "release_free_memory", lambda: trims.append(time.monotonic()) or True)
    tr = _transcriber(tmp_path, idle=0.3)
    await tr.prewarm()
    assert len(trims) == 1, "after the load"
    assert (await tr.transcribe_base64(AUDIO_B64))["ok"] is True
    assert (await tr.transcribe_base64(AUDIO_B64, partial=True))["ok"] is True
    assert len(trims) == 3, "after each transcription"
    assert await _wait_for(lambda: not tr.model_loaded)
    assert await _wait_for(lambda: len(trims) == 4), "after the model is freed"


async def test_w6_a_failed_transcription_still_restarts_the_idle_clock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_faster_whisper(monkeypatch)
    tr = _transcriber(tmp_path, idle=0.2)

    def _broken(_model: Any, _path: Path, *, partial: bool = False) -> dict[str, Any]:
        raise RuntimeError("ffmpeg failed to decode audio: bad file")

    tr._transcribe_file_sync = _broken  # type: ignore[method-assign]
    res = await tr.transcribe_base64(AUDIO_B64)
    assert res["ok"] is False and "bad file" in res["error"]
    assert tr._active_calls == 0
    assert await _wait_for(lambda: not tr.model_loaded)


def test_w6_release_free_memory_is_harmless_where_unsupported(monkeypatch: pytest.MonkeyPatch) -> None:
    if sys.platform.startswith("linux"):
        assert voice_mod.release_free_memory() in (True, False)  # glibc: True; musl: False

    def _no_libc(*_a: Any, **_k: Any) -> Any:
        raise OSError("libc.so.6: cannot open shared object file")

    monkeypatch.setattr(voice_mod.ctypes, "CDLL", _no_libc)
    assert voice_mod.release_free_memory() is False
    monkeypatch.setattr(voice_mod.sys, "platform", "darwin")
    assert voice_mod.release_free_memory() is False


async def test_w6_aclose_stops_the_idle_timer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_faster_whisper(monkeypatch)
    tr = _transcriber(tmp_path, idle=30)
    await tr.prewarm()
    task = tr._idle_task
    assert task is not None and not task.done()
    await tr.aclose()
    assert task.done() and tr._idle_task is None


def test_w6_model_loads_under_a_small_mmap_threshold_and_decodes_under_a_large_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    events: list[Any] = []
    monkeypatch.setattr(voice_mod, "_set_mmap_threshold", lambda v: events.append(("threshold", v)) or True)
    monkeypatch.setattr(voice_mod, "release_free_memory", lambda: events.append("trim") or True)
    fake = types.ModuleType("faster_whisper")
    fake.__spec__ = importlib.machinery.ModuleSpec("faster_whisper", None)
    fake.WhisperModel = lambda *a, **k: events.append("load") or _FakeModel()  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "faster_whisper", fake)
    tr = LocalVoiceTranscriber(runtime_dir=tmp_path, model_name="tiny.en", idle_unload_s=0)
    tr._load_model_sync()
    assert events == [("threshold", 128 * 1024), "load", ("threshold", 32 * 1024 * 1024), "trim"]

    # A failed load still puts the large threshold back, so later decoding stays fast
    events.clear()

    def _offline(*_a: Any, **_k: Any) -> Any:
        events.append("load")
        raise OSError("model files missing")

    fake.WhisperModel = _offline  # type: ignore[attr-defined]
    tr2 = LocalVoiceTranscriber(runtime_dir=tmp_path, model_name="tiny.en", idle_unload_s=0)
    with pytest.raises(OSError):
        tr2._load_model_sync()
    assert events == [("threshold", 128 * 1024), "load", ("threshold", 32 * 1024 * 1024)]


def test_w6_set_mmap_threshold_is_harmless_where_unsupported(monkeypatch: pytest.MonkeyPatch) -> None:
    def _no_libc(*_a: Any, **_k: Any) -> Any:
        raise OSError("libc.so.6: cannot open shared object file")

    monkeypatch.setattr(voice_mod.ctypes, "CDLL", _no_libc)
    assert voice_mod._set_mmap_threshold(128 * 1024) is False
    monkeypatch.setattr(voice_mod.sys, "platform", "darwin")
    assert voice_mod._set_mmap_threshold(128 * 1024) is False
