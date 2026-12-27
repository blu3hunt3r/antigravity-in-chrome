"""Tests for 100% local faster-whisper voice transcription (hub/voice.py)."""

from __future__ import annotations

import base64
import shutil
import subprocess
from pathlib import Path

import pytest

from hub.voice import LocalVoiceTranscriber, normalize_quiet_audio

pytestmark = pytest.mark.integration


def test_normalize_quiet_audio_boosts_quiet_mic_and_preserves_silence() -> None:
    import numpy as np

    silent = np.zeros(1600, dtype=np.float32)
    norm_s, peak_s, rms_s = normalize_quiet_audio(silent)
    assert peak_s == 0.0 and rms_s == 0.0 and float(np.max(np.abs(norm_s))) == 0.0

    quiet = (np.sin(np.linspace(0, 40, 1600, dtype=np.float32)) * 0.04).astype(np.float32)
    norm_q, peak_q, _ = normalize_quiet_audio(quiet)
    assert 0.03 < peak_q < 0.05
    assert float(np.max(np.abs(norm_q))) >= 0.70


async def test_voice_rejects_invalid_and_oversized_payloads(tmp_path: Path) -> None:
    transcriber = LocalVoiceTranscriber(runtime_dir=tmp_path)

    r_empty = await transcriber.transcribe_base64("")
    assert r_empty["ok"] is False

    r_bad = await transcriber.transcribe_base64("not!!valid!!base64")
    assert r_bad["ok"] is False

    r_short = await transcriber.transcribe_base64(base64.b64encode(b"tiny").decode())
    assert r_short["ok"] is False

    r_huge = await transcriber.transcribe_base64("A" * (12 * 1024 * 1024))
    assert r_huge["ok"] is False
    assert "8 MB" in r_huge["error"]


@pytest.mark.skipif(not shutil.which("ffmpeg"), reason="ffmpeg not installed")
async def test_voice_transcribes_real_webm_and_cleans_temp_file(tmp_path: Path) -> None:
    """Generate a real Opus .webm file via ffmpeg and verify full local pipeline + temp cleanup."""
    webm_path = tmp_path / "sample.webm"
    subprocess.run(
        [
            "ffmpeg",
            "-y",
            "-f",
            "lavfi",
            "-i",
            "anullsrc=r=16000:cl=mono",
            "-t",
            "1.2",
            "-c:a",
            "libopus",
            str(webm_path),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=True,
    )
    b64 = base64.b64encode(webm_path.read_bytes()).decode("ascii")
    transcriber = LocalVoiceTranscriber(runtime_dir=tmp_path / "run")
    # Since E5 an uncached model waits for the user's consent; this pipeline test gives it up front
    transcriber.allow_model_download()
    res = await transcriber.transcribe_base64(b64, mime_type="audio/webm;codecs=opus")
    assert res["ok"] is True
    assert res["text"] == ""  # Silence filtered cleanly without hallucinated text!
    assert res["silent_input"] is True
    assert res["peak"] == 0.0
    assert bool(res["model"])
    assert isinstance(res["duration_ms"], int)
    # Zero leftover temporary audio files on disk!
    assert list((tmp_path / "run" / "voice_tmp").glob("*")) == []
