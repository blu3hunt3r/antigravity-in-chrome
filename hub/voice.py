"""100% local, zero-cloud-block voice transcription for the Chrome Side Panel.

Uses `faster-whisper` (CTranslate2 int8 on CPU) + `ffmpeg` PCM decoding to
transcribe Chrome MediaRecorder `audio/webm` clips locally on loopback without
relying on Chrome's restricted `webkitSpeechRecognition` inside MV3 Side Panels.

Features:
- Prefers locally cached Whisper models (`local_files_only=True`) so it works
  100% offline with zero external network requests.
- Never downloads a model on its own: with no cached model it answers
  `voice_model_download_required` (model, source, size), and downloads only after
  the user agrees in the Side Panel (`download_model()`).
- A missing `faster-whisper` (the optional "voice" extra) gets a clear
  `voice_extra_missing` answer with the exact install command.
- Auto-normalizes quiet laptop microphone audio before VAD/Whisper.
- Detects true digital silence (e.g. muted/wrong mic) and surfaces an explicit
  actionable diagnostic instead of silently returning empty text.
- Uses `language="en"` by default (configurable via `AGY_CHROME_WHISPER_LANG`)
  to avoid multi-second language-detection overhead on short voice prompts.
- Strict 8 MB cap, 0700 temp directory, 0600 temp files deleted in `finally:`.
- Frees the loaded model after `AGY_CHROME_WHISPER_IDLE_UNLOAD_S` idle seconds (default 300) and
  hands freed heap memory back to the system after each load and each transcription (W6_VOICE).
"""

from __future__ import annotations

import asyncio
import base64
import ctypes
import gc
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import numpy as np

MAX_AUDIO_BYTES = 8 * 1024 * 1024  # 8 MB (~15 minutes of Opus webm)

# How long the Hub waits for one transcription before it answers with a timeout error.
# extension/lib/voice_timeouts.js VOICE_HUB_TIMEOUT_MS mirrors it; the side panel waits longer.
VOICE_TRANSCRIBE_TIMEOUT_S = 45.0
# A consented model download runs in the background, outside the transcription timeout.
VOICE_MODEL_DOWNLOAD_TIMEOUT_S = 900.0
PROJECT_ROOT = Path(__file__).resolve().parent.parent

# A loaded model holds memory for as long as it stays loaded (medium int8: about 0.9 GB, measured on
# 2026-12-06). After this many seconds without dictation the Hub frees it; the next dictation loads it
# again (about 4.5 s for medium). AGY_CHROME_WHISPER_IDLE_UNLOAD_S overrides it; 0 keeps it loaded.
DEFAULT_MODEL_IDLE_UNLOAD_S = 300.0

# glibc mallopt(M_MMAP_THRESHOLD). While the model loads, a small threshold gives the weights and the
# float16 load buffers their own mappings, so freeing the model hands all of it back. glibc's default
# threshold rises after the first big free, and then every reload kept about 350 MB more (1,300 MB
# instead of 950 MB, measured). After the load a 32 MB threshold (glibc's own upper limit) keeps decode
# buffers on the heap: a small threshold during decoding made each dictation 40% slower (5.6 s, not 4.0 s).
M_MMAP_THRESHOLD = -3
LOAD_MMAP_THRESHOLD = 128 * 1024
RUN_MMAP_THRESHOLD = 32 * 1024 * 1024

# Approximate download sizes (float16 CTranslate2 weights; medium measured at 1.53 GB).
APPROX_MODEL_MB = {
    "tiny.en": 75,
    "tiny": 75,
    "base.en": 145,
    "base": 145,
    "small.en": 485,
    "small": 485,
    "medium.en": 1530,
    "medium": 1530,
    "large-v3-turbo": 1620,
}

PREFERRED_LOCAL_MODELS = (
    "base.en",
    "base",
    "small.en",
    "small",
    "medium.en",
    "medium",
    "tiny.en",
    "tiny",
    "large-v3-turbo",
)


# Where ffmpeg lives when it is not on PATH: a user install, Homebrew on Apple Silicon, Homebrew on Intel
FFMPEG_FALLBACK_DIRS: tuple[str, ...] = ("~/.local/bin", "/opt/homebrew/bin", "/usr/local/bin")


def _find_ffmpeg() -> str | None:
    found = shutil.which("ffmpeg")
    if found:
        return found
    for d in FFMPEG_FALLBACK_DIRS:
        candidate = Path(d).expanduser() / "ffmpeg"
        if candidate.exists() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


# Models whose canonical Hugging Face org is not Systran (matches faster_whisper.utils._MODELS).
_KNOWN_MODEL_REPOS: dict[str, str] = {
    "large-v3-turbo": "mobiuslabsgmbh/faster-whisper-large-v3-turbo",
    "turbo": "mobiuslabsgmbh/faster-whisper-large-v3-turbo",
}


def _hf_hub_cache_dir() -> Path:
    explicit = os.environ.get("HF_HUB_CACHE", "").strip()
    if explicit:
        return Path(explicit).expanduser()
    hf_home = os.environ.get("HF_HOME", "").strip()
    if hf_home:
        return Path(hf_home).expanduser() / "hub"
    return Path.home() / ".cache" / "huggingface" / "hub"


def _snapshot_is_usable(repo_dir: Path, snap: Path) -> bool:
    """Return True if a cached snapshot is usable and not an interrupted partial download.

    Rejects snapshots with `.incomplete` blobs, partial snapshots missing `model.bin`,
    broken symlinks, or 0-byte `model.bin` files so huggingface-hub>=2.6 never fails
    permanently with IncompleteSnapshotError when `local_files_only=True`.
    """
    if not snap.is_dir():
        return False
    blobs_dir = repo_dir / "blobs"
    try:
        if blobs_dir.is_dir() and any(blobs_dir.glob("*.incomplete")):
            return False
    except OSError:
        return False
    model_bin = snap / "model.bin"
    try:
        if model_bin.is_file() and model_bin.stat().st_size > 0:
            return True
        entries = list(snap.iterdir())
    except OSError:
        return False
    # Any snapshot containing files (e.g. config.json/tokenizer.json) or broken/empty model.bin
    # without a valid model.bin is a partial download and must be rejected.
    if entries:
        return False
    # A real HF cache repo has blobs/ or refs/ created alongside snapshots/; an empty snapshot dir
    # next to blobs/ or refs/ means download stopped before linking model.bin.
    if blobs_dir.exists() or (repo_dir / "refs").exists():
        return False
    # Minimal stub dir with no HF metadata (legacy unit-test layout)
    return True


def _detect_local_whisper_model() -> tuple[str, bool]:
    """Return (model_name, local_only) preferring already-cached local models."""
    override = os.environ.get("AGY_CHROME_WHISPER_MODEL", "").strip()
    if override:
        return override, False

    hf_hub_cache = _hf_hub_cache_dir()
    if hf_hub_cache.exists():
        for name in PREFERRED_LOCAL_MODELS:
            repo = _model_repo(name)
            candidate_dirs = [hf_hub_cache / f"models--{repo.replace('/', '--')}"]
            systran_dir = hf_hub_cache / f"models--Systran--faster-whisper-{name}"
            if systran_dir not in candidate_dirs:
                candidate_dirs.append(systran_dir)
            for repo_dir in candidate_dirs:
                snaps = repo_dir / "snapshots"
                if not snaps.is_dir():
                    continue
                try:
                    if any(_snapshot_is_usable(repo_dir, snap) for snap in snaps.iterdir()):
                        return name, True
                except OSError:
                    continue
    return "base.en", False


def _idle_unload_seconds_from_env() -> float:
    raw = os.environ.get("AGY_CHROME_WHISPER_IDLE_UNLOAD_S", "").strip()
    if not raw:
        return DEFAULT_MODEL_IDLE_UNLOAD_S
    try:
        value = float(raw)
    except ValueError:
        return DEFAULT_MODEL_IDLE_UNLOAD_S
    if value != value or value < 0:  # NaN or negative
        return DEFAULT_MODEL_IDLE_UNLOAD_S
    return value


def release_free_memory() -> bool:
    """Hand heap memory that is already freed back to the system (glibc malloc_trim).

    Loading the model and each transcription free large temporary buffers that glibc keeps for
    reuse (about 1 GB after one dictation with medium). Returns False where malloc_trim does not
    exist (macOS, musl); nothing else changes there.
    """
    if not sys.platform.startswith("linux"):
        return False
    try:
        trim = ctypes.CDLL("libc.so.6").malloc_trim
    except (OSError, AttributeError):
        return False
    trim.argtypes = [ctypes.c_size_t]
    trim.restype = ctypes.c_int
    try:
        trim(0)
    except Exception:
        return False
    return True


def _set_mmap_threshold(value: int) -> bool:
    """glibc mallopt(M_MMAP_THRESHOLD, value). False where it does not exist or refuses."""
    if not sys.platform.startswith("linux"):
        return False
    try:
        mallopt = ctypes.CDLL("libc.so.6").mallopt
    except (OSError, AttributeError):
        return False
    mallopt.argtypes = [ctypes.c_int, ctypes.c_int]
    mallopt.restype = ctypes.c_int
    try:
        return mallopt(M_MMAP_THRESHOLD, value) == 1
    except Exception:
        return False


def _free_model(box: list[Any]) -> None:
    """Drop the last reference to a model (held only by box), then give its memory back."""
    box.clear()
    gc.collect()
    release_free_memory()


def _faster_whisper_installed() -> bool:
    """True when the optional "voice" extra (faster-whisper) can be imported."""
    try:
        return importlib.util.find_spec("faster_whisper") is not None
    except (ImportError, ValueError):
        return False


def voice_extra_install_command() -> str:
    return f'uv pip install --python "{sys.executable}" -e "{PROJECT_ROOT}[voice]"'


def voice_extra_missing_result() -> dict[str, Any]:
    return {
        "ok": False,
        "code": "voice_extra_missing",
        "error": (
            "Voice dictation needs the optional voice extra (faster-whisper), which is not "
            f"installed in this Hub's Python. Install it with: {voice_extra_install_command()} "
            "and then restart the Hub."
        ),
    }


def _model_repo(model_name: str) -> str:
    try:
        from faster_whisper.utils import _MODELS  # static name -> Hugging Face repo map

        repo = _MODELS.get(model_name)
        if isinstance(repo, str) and repo:
            return repo
    except ImportError:
        pass  # faster-whisper missing or renamed its map: fall back to known repos / Systran convention
    if model_name in _KNOWN_MODEL_REPOS:
        return _KNOWN_MODEL_REPOS[model_name]
    return model_name if "/" in model_name else f"Systran/faster-whisper-{model_name}"


def _decode_to_float32_16k(audio_path: Path) -> np.ndarray:
    """Decode any browser audio container (webm/opus, ogg, wav, m4a) to 16kHz mono float32."""
    ffmpeg = _find_ffmpeg()
    if not ffmpeg:
        if sys.platform == "darwin":
            os_hint = " Install it on macOS with: brew install ffmpeg"
        elif sys.platform.startswith("linux"):
            os_hint = (
                " Install it on Linux with: sudo apt install ffmpeg (Debian/Ubuntu), "
                "sudo dnf install ffmpeg (Fedora), or sudo pacman -S ffmpeg (Arch)."
            )
        else:
            os_hint = ""
        raise RuntimeError(
            f"ffmpeg binary not found in PATH, ~/.local/bin, /opt/homebrew/bin or /usr/local/bin.{os_hint}"
        )
    proc = subprocess.run(
        [
            ffmpeg,
            "-nostdin",
            "-hide_banner",
            "-loglevel",
            "error",
            "-i",
            str(audio_path),
            "-t",
            "180",
            "-ar",
            "16000",
            "-ac",
            "1",
            "-f",
            "s16le",
            "-",
        ],
        capture_output=True,
        timeout=20,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"ffmpeg failed to decode audio: {err or 'empty output'}")
    return np.frombuffer(proc.stdout, dtype=np.int16).astype(np.float32) / 32768.0


def normalize_quiet_audio(audio_np: np.ndarray) -> tuple[np.ndarray, float, float]:
    """Measure (peak, rms) and boost quiet real microphone audio safely."""
    if audio_np.size == 0:
        return audio_np, 0.0, 0.0
    # Remove DC offset so silent bias never fools peak detection
    centered = audio_np - float(np.mean(audio_np))
    peak = float(np.max(np.abs(centered)))
    rms = float(np.sqrt(np.mean(centered * centered)))
    if 0.002 < peak < 0.40:
        gain = min(0.75 / peak, 25.0)
        return np.clip(centered * gain, -1.0, 1.0).astype(np.float32), peak, rms
    return centered.astype(np.float32), peak, rms


class LocalVoiceTranscriber:
    """Thread-safe lazy local Whisper transcriber."""

    def __init__(
        self,
        runtime_dir: Path,
        *,
        model_name: str | None = None,
        cpu_threads: int | None = None,
        idle_unload_s: float | None = None,
    ) -> None:
        self.runtime_dir = runtime_dir
        if model_name:
            self.model_name = model_name
            self._local_only = False
            # The caller chose this model on purpose, so fetching it is expected
            self._download_allowed = True
        else:
            self.model_name, self._local_only = _detect_local_whisper_model()
            # AGY_CHROME_WHISPER_MODEL names a model on purpose too; the built-in fallback does not
            self._download_allowed = bool(os.environ.get("AGY_CHROME_WHISPER_MODEL", "").strip())
        self.cpu_threads = cpu_threads if cpu_threads is not None else min(4, max(1, os.cpu_count() or 4))
        lang_env = os.environ.get("AGY_CHROME_WHISPER_LANG", "en").strip().lower()
        self.language: str | None = None if lang_env in ("auto", "") else lang_env
        self._model: Any = None
        self._load_lock = asyncio.Lock()
        self._transcribe_sem = asyncio.Semaphore(1)
        # Idle unload (W6_VOICE): 0 keeps the model loaded until the Hub stops
        self.idle_unload_s = max(0.0, idle_unload_s) if idle_unload_s is not None else _idle_unload_seconds_from_env()
        self._last_used = 0.0
        self._active_calls = 0
        self._idle_task: asyncio.Task[None] | None = None
        self._inflight_jobs: set[asyncio.Task[Any]] = set()
        self.loads = 0
        self.unloads = 0

    def _load_model_sync(self) -> Any:
        if self._model is not None:
            return self._model
        from faster_whisper import WhisperModel

        _set_mmap_threshold(LOAD_MMAP_THRESHOLD)
        try:
            self._model = WhisperModel(
                self.model_name,
                device="cpu",
                compute_type="int8",
                cpu_threads=self.cpu_threads,
                local_files_only=self._local_only,
            )
        finally:
            _set_mmap_threshold(RUN_MMAP_THRESHOLD)
        self.loads += 1
        # Loading reads float16 weights and converts them to int8; give the freed buffers back
        release_free_memory()
        return self._model

    async def _ensure_model(self) -> Any:
        model = self._model
        if model is None:
            async with self._load_lock:
                model = self._model
                if model is None:
                    model = await asyncio.to_thread(self._load_model_sync)
        self._mark_used()
        return model

    @property
    def model_loaded(self) -> bool:
        return self._model is not None

    def _mark_used(self) -> None:
        """Restart the idle clock and make sure a timer will free the model once it goes unused."""
        self._last_used = time.monotonic()
        if self.idle_unload_s <= 0 or self._model is None:
            return
        if self._idle_task is None or self._idle_task.done():
            self._idle_task = asyncio.get_running_loop().create_task(self._unload_when_idle())

    async def _unload_when_idle(self) -> None:
        """Free the model after idle_unload_s seconds without use. Never while a transcription runs."""
        while self._model is not None:
            wait = self._last_used + self.idle_unload_s - time.monotonic()
            if wait > 0:
                await asyncio.sleep(wait)
                continue
            if self._active_calls:
                await asyncio.sleep(min(self.idle_unload_s, 1.0))
                continue
            if await self._unload_model():
                return

    async def _unload_model(self) -> bool:
        async with self._load_lock:
            if self._model is None:
                return True
            if self._active_calls or time.monotonic() - self._last_used < self.idle_unload_s:
                return False
            box = [self._model]
            self._model = None
            self.unloads += 1
        await asyncio.to_thread(_free_model, box)
        return True

    async def aclose(self) -> None:
        """Stop the idle timer, cancel in-flight transcription jobs, and unload Whisper (Hub shutdown)."""
        task, self._idle_task = self._idle_task, None
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
        jobs = list(self._inflight_jobs)
        for job in jobs:
            if not job.done():
                job.cancel()
        if jobs:
            await asyncio.gather(*jobs, return_exceptions=True)
        async with self._load_lock:
            if self._model is not None:
                box = [self._model]
                self._model = None
                self.unloads += 1
            else:
                box = None
        if box is not None:
            await asyncio.to_thread(_free_model, box)

    @property
    def needs_download_consent(self) -> bool:
        """True when loading the model would download it and the user has not agreed yet."""
        return self._model is None and not self._local_only and not self._download_allowed

    def allow_model_download(self) -> None:
        """Record that the user (or the test harness) agreed to fetch the model if it is not cached."""
        self._download_allowed = True

    def model_info(self) -> dict[str, Any]:
        return {
            "model": self.model_name,
            "repo": _model_repo(self.model_name),
            "approx_mb": APPROX_MODEL_MB.get(self.model_name),
        }

    def download_required_result(self) -> dict[str, Any]:
        info = self.model_info()
        size = f"about {info['approx_mb']} MB" if info["approx_mb"] else "size unknown"
        return {
            "ok": False,
            "code": "voice_model_download_required",
            **info,
            "error": (
                f"Voice dictation needs a one-time download of the Whisper speech model "
                f"'{info['model']}' ({size}) from huggingface.co ({info['repo']}). Nothing has been "
                "downloaded. Click the mic again to download it; after that, dictation works offline."
            ),
        }

    async def prewarm(self) -> None:
        """Preload Whisper model into RAM in the background while the user begins speaking.

        Never downloads: a model that is not cached waits for the user's consent (download_model).
        """
        if not _faster_whisper_installed() or self.needs_download_consent:
            return
        try:
            await self._ensure_model()
        except Exception:
            pass

    async def download_model(self) -> dict[str, Any]:
        """Download (once) and load the speech model after the user agreed in the Side Panel."""
        if not _faster_whisper_installed():
            return voice_extra_missing_result()
        allowed_before = self._download_allowed
        self.allow_model_download()
        try:
            await asyncio.wait_for(self._ensure_model(), timeout=VOICE_MODEL_DOWNLOAD_TIMEOUT_S)
        except asyncio.TimeoutError:
            # A failed attempt goes back to asking, so a later recording never starts a download by itself
            self._download_allowed = allowed_before
            return {
                "ok": False,
                "code": "voice_model_download_failed",
                "model": self.model_name,
                "error": (
                    f"Downloading the speech model '{self.model_name}' did not finish within "
                    f"{int(VOICE_MODEL_DOWNLOAD_TIMEOUT_S // 60)} minutes. Check the network and try again."
                ),
            }
        except Exception as exc:
            self._download_allowed = allowed_before
            return {
                "ok": False,
                "code": "voice_model_download_failed",
                "model": self.model_name,
                "error": f"Could not download the speech model '{self.model_name}': {exc}",
            }
        # Once downloaded and cached locally, reload offline after idle unloads.
        self._local_only = True
        return {"ok": True, "model": self.model_name}

    def _transcribe_file_sync(self, model: Any, audio_path: Path, *, partial: bool = False) -> dict[str, Any]:
        raw_np = _decode_to_float32_16k(audio_path)
        audio_secs = round(raw_np.size / 16000.0, 2)
        if raw_np.size < 1600:  # < 0.1s
            return {
                "text": "",
                "audio_secs": audio_secs,
                "peak": 0.0,
                "rms": 0.0,
                "vad_secs": 0.0,
                "silent_input": True,
            }

        audio_np, peak, rms = normalize_quiet_audio(raw_np)
        if peak < 0.001:
            return {
                "text": "",
                "audio_secs": audio_secs,
                "peak": round(peak, 5),
                "rms": round(rms, 5),
                "vad_secs": 0.0,
                "silent_input": True,
            }

        # Fast low-latency settings for live partial previews; full fallback on final pass
        segments, info = model.transcribe(
            audio_np,
            language=self.language,
            beam_size=1,
            without_timestamps=True,
            condition_on_previous_text=False,
            max_new_tokens=96 if partial else 224,
            vad_filter=True,
            vad_parameters={
                "threshold": 0.25,
                "min_speech_duration_ms": 120,
                "min_silence_duration_ms": 500,
            },
        )
        parts = [seg.text.strip() for seg in segments if getattr(seg, "text", "").strip()]
        text = " ".join(parts).strip()
        vad_secs = round(float(getattr(info, "duration_after_vad", 0.0) or 0.0), 2)

        if not text and not partial and peak >= 0.01:
            segments2, _ = model.transcribe(
                audio_np,
                language=self.language,
                beam_size=1,
                without_timestamps=True,
                condition_on_previous_text=False,
                vad_filter=False,
            )
            parts2 = [seg.text.strip() for seg in segments2 if getattr(seg, "text", "").strip()]
            text = " ".join(parts2).strip()

        return {
            "text": text,
            "audio_secs": audio_secs,
            "peak": round(peak, 4),
            "rms": round(rms, 4),
            "vad_secs": vad_secs,
            "silent_input": False,
        }

    async def transcribe_base64(
        self,
        audio_base64: str,
        mime_type: str = "audio/webm",
        *,
        partial: bool = False,
    ) -> dict[str, Any]:
        started = time.monotonic()
        if not audio_base64 or not isinstance(audio_base64, str):
            return {"ok": False, "error": "Empty audio payload"}

        raw_b64 = audio_base64.split(",", 1)[1] if "," in audio_base64[:64] else audio_base64
        if len(raw_b64) > int(MAX_AUDIO_BYTES * 1.4):
            return {"ok": False, "error": "Audio recording exceeds 8 MB limit"}

        try:
            audio_bytes = await asyncio.to_thread(base64.b64decode, raw_b64, validate=True)
        except Exception:
            return {"ok": False, "error": "Invalid base64 audio payload"}

        if len(audio_bytes) < 256:
            return {"ok": False, "error": "Recording was too short. Speak for at least 1 second."}
        if len(audio_bytes) > MAX_AUDIO_BYTES:
            return {"ok": False, "error": "Audio recording exceeds 8 MB limit"}

        if not _faster_whisper_installed():
            return voice_extra_missing_result()
        if self.needs_download_consent:
            return {**self.download_required_result(), "partial": partial}

        suffix = ".webm"
        low_mime = (mime_type or "").lower()
        if "ogg" in low_mime:
            suffix = ".ogg"
        elif "wav" in low_mime:
            suffix = ".wav"
        elif "mp4" in low_mime or "m4a" in low_mime:
            suffix = ".m4a"

        tmp_dir = self.runtime_dir / "voice_tmp"

        # Drop redundant live partial requests if a Whisper decode is already in flight
        if partial and self._transcribe_sem.locked():
            return {
                "ok": True,
                "partial": True,
                "skipped": True,
                "text": "",
                "duration_ms": 0,
                "model": self.model_name,
            }

        # Run transcription inside a shielded task so an external wait_for timeout never releases
        # _transcribe_sem, decrements _active_calls, or deletes tmp_path while the worker thread is
        # still decoding audio or holding the CTranslate2 model.
        job = asyncio.create_task(
            self._run_transcription_job(
                tmp_dir=tmp_dir,
                suffix=suffix,
                audio_bytes=audio_bytes,
                partial=partial,
                started=started,
            )
        )
        self._inflight_jobs.add(job)
        job.add_done_callback(self._inflight_jobs.discard)
        return await asyncio.shield(job)

    @staticmethod
    def _write_temp_audio(tmp_dir: Path, suffix: str, audio_bytes: bytes) -> Path:
        tmp_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(tmp_dir, 0o700)
        except OSError:
            pass
        fd, raw_path = tempfile.mkstemp(prefix="agy_voice_", suffix=suffix, dir=str(tmp_dir))
        tmp_path = Path(raw_path)
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "wb") as fh:
            fh.write(audio_bytes)
        return tmp_path

    async def _run_transcription_job(
        self,
        *,
        tmp_dir: Path,
        suffix: str,
        audio_bytes: bytes,
        partial: bool,
        started: float,
    ) -> dict[str, Any]:
        tmp_path: Path | None = None
        # Counted from here, so the idle timer never frees the model under a call that waits or runs
        self._active_calls += 1
        try:
            async with self._transcribe_sem:
                tmp_path = await asyncio.to_thread(
                    self._write_temp_audio, tmp_dir, suffix, audio_bytes
                )
                model = await self._ensure_model()
                inner_timeout = max(5.0, float(VOICE_TRANSCRIBE_TIMEOUT_S) + 15.0)
                meta = await asyncio.wait_for(
                    asyncio.to_thread(self._transcribe_file_sync, model, tmp_path, partial=partial),
                    timeout=inner_timeout,
                )
                del model
                elapsed_ms = int((time.monotonic() - started) * 1000)
                await asyncio.to_thread(release_free_memory)
                return {
                    "ok": True,
                    "partial": partial,
                    "text": meta["text"],
                    "audio_secs": meta["audio_secs"],
                    "peak": meta["peak"],
                    "rms": meta["rms"],
                    "vad_secs": meta["vad_secs"],
                    "silent_input": meta["silent_input"],
                    "duration_ms": elapsed_ms,
                    "model": self.model_name,
                }
        except asyncio.TimeoutError:
            return {"ok": False, "error": "Voice transcription timed out"}
        except ImportError:
            return voice_extra_missing_result()
        except Exception as exc:
            return {"ok": False, "error": f"Transcription failed: {exc}"}
        finally:
            self._active_calls -= 1
            if self._model is not None:
                self._mark_used()
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
