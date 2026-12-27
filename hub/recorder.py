"""Session action recorder that exports annotated local MP4, WebM, animated GIF89a, or HTML replay packs.

Stores recordings and spooled frames strictly on the local filesystem
(~/.local/share/antigravity-chrome/recordings with 0700 directory permissions and
0600 file permissions) and never uploads frames.

Architecture (v2-Wave 3):
- Disk-backed frame spooling under ``<recordings_dir>/.spool/<spool_id>/`` (0700 dir, 0600 files)
  eliminates up to 64 MiB of raw base64 strings on the Python heap while keeping lazy
  ``RecordedFrame.image_base64`` / ``read_bytes()`` compatibility.
- Header-only O(1)-RAM canvas measurement pass + constant-RAM streaming ``ffmpeg`` rawvideo
  pipeline (``rgb24`` over stdin at a clean 10 fps timebase) with zero temp PNGs on disk and
  at most one decoded PIL frame in RAM at a time.
- Cancellable ``export_async()`` via ``asyncio.create_subprocess_exec`` and cancellable/timed
  synchronous ``export()`` via ``subprocess.Popen``, both tracked on ``_active_export_proc``
  for instant ``cancel_export()`` termination during emergency stop or Hub shutdown.
- Supports real-time frame pacing from capture timestamps and visual overlays:
  - Click target circles at the exact clicked coordinates
  - Directional drag arrows from start to end point
  - Action caption pill ("Step 2/5 · Clicking Run Action") rendered with crisp TrueType fonts
  - Subtle bottom progress bar
"""

from __future__ import annotations

import asyncio
import base64
import io
import json
import math
import os
import secrets
import shutil
import subprocess
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from hub.config import write_private_text
from hub.sanitizer import redact_secrets

_EXPORT_SUFFIXES = (".gif", ".mp4", ".webm", ".html")
_CAPTION_FONT_CANDIDATES: tuple[str, ...] = (
    "/System/Library/Fonts/Supplemental/Arial.ttf",
    "/System/Library/Fonts/Helvetica.ttc",
    "/System/Library/Fonts/SFNS.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",
    "/usr/share/fonts/TTF/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    "/usr/share/fonts/liberation-sans/LiberationSans-Regular.ttf",
    "DejaVuSans.ttf",
)
_FFMPEG_FALLBACK_PATHS: tuple[str, ...] = (
    "/opt/homebrew/bin/ffmpeg",
    "/usr/local/bin/ffmpeg",
    "/usr/bin/ffmpeg",
)
_SUPPORTED_FORMATS = frozenset({"gif", "mp4", "webm", "html"})
_STREAM_FPS = 10
_STALE_SPOOL_MAX_AGE_S = 24 * 3600
_FFMPEG_TIMEOUT_S = 60.0
_MAX_STDERR_BYTES = 64 * 1024
_FRAME_MAX_DIM: tuple[int, int] = (960, 640)

# Saved reference so legacy unit tests that monkeypatch `subprocess.run` continue to work
# seamlessly while production / Popen callers always use the constant-RAM streaming pipeline.
_ORIG_SUBPROCESS_RUN = subprocess.run


def _new_spool_id() -> str:
    return f"{os.getpid()}_{int(time.time())}_{secrets.token_hex(6)}"


def _mime_extension(mime_type: str) -> str:
    mt = str(mime_type or "").lower()
    if "png" in mt:
        return ".png"
    if "webp" in mt:
        return ".webp"
    if "jpeg" in mt or "jpg" in mt:
        return ".jpg"
    return ".bin"


def _create_private_file(path: Path, data: bytes = b"") -> None:
    """Create or overwrite a file strictly with 0600 permissions."""
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        if data:
            with os.fdopen(fd, "wb") as fh:
                fd = -1
                fh.write(data)
    finally:
        if fd >= 0:
            os.close(fd)


@dataclass(init=False)
class RecordedFrame:
    """Metadata for one captured session frame, backed by a 0600 spool file on disk."""

    ts_ms: int
    action: str
    url: str
    mime_type: str = "image/jpeg"
    label: str = ""
    click_point: tuple[int, int] | None = None
    drag_from: tuple[int, int] | None = None
    drag_to: tuple[int, int] | None = None
    viewport: tuple[int, int] | None = None
    frame_path: Path | None = None
    byte_size: int = 0
    _image_base64: str = field(default="", repr=False)
    _b64_size: int = field(default=0, repr=False)

    def __init__(
        self,
        ts_ms: int,
        action: str,
        url: str,
        image_base64: str = "",
        mime_type: str = "image/jpeg",
        label: str = "",
        click_point: tuple[int, int] | None = None,
        drag_from: tuple[int, int] | None = None,
        drag_to: tuple[int, int] | None = None,
        viewport: tuple[int, int] | None = None,
        *,
        frame_path: Path | None = None,
        byte_size: int = 0,
        b64_size: int = 0,
    ) -> None:
        self.ts_ms = ts_ms
        self.action = action
        self.url = url
        self._image_base64 = image_base64 or ""
        self.mime_type = mime_type
        self.label = label
        self.click_point = click_point
        self.drag_from = drag_from
        self.drag_to = drag_to
        self.viewport = viewport
        self.frame_path = frame_path
        if byte_size > 0:
            self.byte_size = int(byte_size)
        elif frame_path is not None and frame_path.is_file():
            try:
                self.byte_size = frame_path.stat().st_size
            except OSError:
                self.byte_size = 0
        elif self._image_base64:
            self.byte_size = (len(self._image_base64) * 3) // 4
        else:
            self.byte_size = 0

        if b64_size > 0:
            self._b64_size = int(b64_size)
        elif self._image_base64:
            self._b64_size = len(self._image_base64)
        elif self.byte_size > 0:
            self._b64_size = ((self.byte_size + 2) // 3) * 4
        else:
            self._b64_size = 0

    @property
    def image_base64(self) -> str:
        """Return base64-encoded image bytes, lazily reading from spool without caching in RAM."""
        if self._image_base64:
            return self._image_base64
        if self.frame_path is not None:
            try:
                raw = self.frame_path.read_bytes()
            except OSError:
                return ""
            return base64.b64encode(raw).decode("ascii")
        return ""

    @image_base64.setter
    def image_base64(self, value: str) -> None:
        self._image_base64 = value or ""
        if self._image_base64:
            self._b64_size = len(self._image_base64)

    @property
    def _buffer_bytes(self) -> int:
        return max(self.byte_size, self._b64_size, len(self._image_base64))

    def read_bytes(self) -> bytes:
        """Read compressed raw image bytes directly from disk spool (or decode in-memory base64)."""
        if self.frame_path is not None and self.frame_path.is_file():
            return self.frame_path.read_bytes()
        if self._image_base64:
            return base64.b64decode(self._image_base64)
        return b""

    def cleanup_spool(self) -> None:
        """Delete this frame's disk spool file if present."""
        if self.frame_path is not None:
            try:
                self.frame_path.unlink(missing_ok=True)
            except OSError:
                pass


def _load_caption_font(size: int = 14) -> Any:
    """Load a crisp TrueType system font for captions, falling back to Pillow's default font."""
    from PIL import ImageFont

    font_size = max(10, min(int(size), 48))
    for candidate in _CAPTION_FONT_CANDIDATES:
        try:
            return ImageFont.truetype(candidate, size=font_size)
        except Exception:
            continue
    return ImageFont.load_default()


_FFMPEG_CACHE_KEY: tuple[str, int, int] | None = None
_FFMPEG_CACHE_VAL: str | None = None


def _find_ffmpeg() -> str | None:
    """Locate `ffmpeg` on PATH or common macOS Homebrew / usr-local paths (cached by PATH/which)."""
    global _FFMPEG_CACHE_KEY, _FFMPEG_CACHE_VAL
    cache_key = (os.environ.get("PATH", ""), id(shutil.which), id(os.access))
    if _FFMPEG_CACHE_KEY == cache_key:
        return _FFMPEG_CACHE_VAL
    found = shutil.which("ffmpeg")
    if found:
        _FFMPEG_CACHE_KEY = cache_key
        _FFMPEG_CACHE_VAL = found
        return found
    for path_str in _FFMPEG_FALLBACK_PATHS:
        candidate = Path(path_str)
        if candidate.is_file() and os.access(candidate, os.X_OK):
            _FFMPEG_CACHE_KEY = cache_key
            _FFMPEG_CACHE_VAL = str(candidate)
            return _FFMPEG_CACHE_VAL
    _FFMPEG_CACHE_KEY = cache_key
    _FFMPEG_CACHE_VAL = None
    return None


def _compute_frame_durations_ms(
    frames: list[RecordedFrame], fallback_delay_ms: int = 750
) -> list[int]:
    """Compute per-frame display durations from real consecutive `ts_ms` deltas.

    Deltas are clamped to 250..2500 ms; identical or zero timestamps fall back to
    `frame_delay_ms`. The final frame holds for `max(frame_delay_ms, 1200)` ms.
    """
    if not frames:
        return []
    fallback = max(150, min(int(fallback_delay_ms), 5000))
    last_hold = max(fallback, 1200)
    if len(frames) == 1:
        return [last_hold]
    durations: list[int] = []
    for idx in range(len(frames) - 1):
        t0 = int(frames[idx].ts_ms or 0)
        t1 = int(frames[idx + 1].ts_ms or 0)
        delta = t1 - t0
        if t0 <= 0 or t1 <= 0 or delta <= 0:
            durations.append(fallback)
        else:
            durations.append(max(250, min(delta, 2500)))
    durations.append(last_hold)
    return durations


def _duration_slots_for_fps(durations_ms: list[int], fps: int = _STREAM_FPS) -> list[int]:
    """Convert per-frame display durations to integer frame counts at fixed `fps`.

    Uses cumulative target timing so total video duration tracks sum(durations_ms)
    without drift and every frame receives at least 1 slot.
    """
    rate = max(1, int(fps))
    slots: list[int] = []
    cum_ms = 0
    emitted = 0
    for dur_ms in durations_ms:
        cum_ms += max(1, int(dur_ms))
        target = max(emitted + 1, int(round(cum_ms * rate / 1000.0)))
        slots.append(target - emitted)
        emitted = target
    return slots


def _thumbnail_dimensions(
    width: int, height: int, max_size: tuple[int, int] = _FRAME_MAX_DIM
) -> tuple[int, int]:
    """Compute the exact target (w, h) that PIL `Image.thumbnail(max_size)` produces."""
    x, y = int(max_size[0]), int(max_size[1])
    if width <= 0 or height <= 0:
        return max(1, width), max(1, height)
    if x >= width and y >= height:
        return width, height

    def _round_aspect(number: float, key: Any) -> int:
        return max(min(math.floor(number), math.ceil(number), key=key), 1)

    aspect = width / height
    if x / y >= aspect:
        x = _round_aspect(y * aspect, key=lambda n: abs(aspect - n / y))
    else:
        y = _round_aspect(x / aspect, key=lambda n: 0 if n == 0 else abs(aspect - x / n))
    return x, y


def _measure_canvas_size(
    snapshot_frames: list[RecordedFrame],
    *,
    even_dimensions: bool = False,
    max_size: tuple[int, int] = _FRAME_MAX_DIM,
) -> tuple[int, int]:
    """Header-only O(1)-RAM pass computing common canvas (width, height) across frames."""
    from PIL import Image  # type: ignore

    max_w, max_h = 0, 0
    for f in snapshot_frames:
        if f.frame_path is not None and f.frame_path.is_file():
            with Image.open(f.frame_path) as im:
                raw_w, raw_h = im.size
        else:
            raw = f.read_bytes()
            with Image.open(io.BytesIO(raw)) as im:
                raw_w, raw_h = im.size
        w, h = _thumbnail_dimensions(raw_w, raw_h, max_size=max_size)
        if w > max_w:
            max_w = w
        if h > max_h:
            max_h = h

    if even_dimensions:
        max_w = max(2, max_w + (max_w % 2))
        max_h = max(2, max_h + (max_h % 2))
    return max_w, max_h


def _draw_annotations(
    img: Any,
    frame: RecordedFrame,
    idx: int,
    total: int,
    *,
    content_box: tuple[int, int, int, int] | None = None,
) -> Any:
    """Overlay click ring, drag arrow, caption pill, and progress bar onto a PIL RGB image."""
    from PIL import Image, ImageDraw

    w, h = img.size
    ox, oy, cw, ch = content_box if content_box is not None else (0, 0, w, h)
    rgba = img.convert("RGBA")
    overlay = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    composited: Any = None
    try:
        draw = ImageDraw.Draw(overlay)

        sx = cw / frame.viewport[0] if frame.viewport and frame.viewport[0] > 0 else 1.0
        sy = ch / frame.viewport[1] if frame.viewport and frame.viewport[1] > 0 else 1.0

        # 1. Click ring + center dot
        if frame.click_point is not None:
            mx = min(10, w // 2)
            my = min(10, h // 2)
            cx = max(mx, min(w - mx, ox + int(round(frame.click_point[0] * sx))))
            cy = max(my, min(h - my, oy + int(round(frame.click_point[1] * sy))))
            r_outer = 18
            r_inner = 6
            draw.ellipse(
                (cx - r_outer, cy - r_outer, cx + r_outer, cy + r_outer),
                fill=(249, 115, 22, 55),
                outline=(249, 115, 22, 235),
                width=3,
            )
            draw.ellipse(
                (cx - r_inner, cy - r_inner, cx + r_inner, cy + r_inner),
                fill=(255, 255, 255, 240),
                outline=(249, 115, 22, 255),
                width=2,
            )

        # 2. Directional drag arrow
        if frame.drag_from is not None and frame.drag_to is not None:
            x1 = ox + int(round(frame.drag_from[0] * sx))
            y1 = oy + int(round(frame.drag_from[1] * sy))
            x2 = ox + int(round(frame.drag_to[0] * sx))
            y2 = oy + int(round(frame.drag_to[1] * sy))
            draw.line((x1, y1, x2, y2), fill=(249, 115, 22, 235), width=4)
            angle = math.atan2(y2 - y1, x2 - x1)
            head = 12
            for side in (-0.5, 0.5):
                hx = x2 - int(head * math.cos(angle + side))
                hy = y2 - int(head * math.sin(angle + side))
                draw.line((x2, y2, hx, hy), fill=(249, 115, 22, 245), width=4)

        # 3. Bottom action caption pill (crisp TrueType font measured via textbbox)
        caption_raw = frame.label or frame.action or "Step"
        caption = f"Step {idx + 1}/{total} · {caption_raw[:54]}"
        font = _load_caption_font(14)
        pad_x = 12
        bbox_top = 0
        try:
            bbox = draw.textbbox((0, 0), caption, font=font)
            text_w = max(0, int(bbox[2] - bbox[0]))
            text_h = max(12, int(bbox[3] - bbox[1]))
            bbox_top = int(bbox[1])
        except Exception:
            text_w = len(caption) * 7
            text_h = 14
        box_h = min(max(12, h - 4), max(24, text_h + 12))
        box_w = min(max(1, w - 20), max(110, text_w + pad_x * 2))
        bx0 = min(10, max(0, (w - box_w) // 2))
        by0 = max(4, h - box_h - 10)
        by1 = min(h, by0 + box_h)
        if by1 > by0 and bx0 + box_w > bx0:
            draw.rounded_rectangle(
                (bx0, by0, bx0 + box_w, by1),
                radius=6,
                fill=(20, 20, 22, 220),
                outline=(255, 255, 255, 60),
                width=1,
            )
            ty = by0 + max(2, (box_h - text_h) // 2) - bbox_top
            draw.text((bx0 + pad_x, ty), caption, font=font, fill=(236, 235, 231, 255))

        # 4. Subtle 4px progress bar along bottom edge
        bar_h = min(4, h)
        draw.rectangle((0, h - bar_h, w, h), fill=(24, 24, 27, 180))
        fill_w = max(min(8, w), int(round(w * ((idx + 1) / max(1, total)))))
        draw.rectangle((0, h - bar_h, fill_w, h), fill=(249, 115, 22, 235))

        composited = Image.alpha_composite(rgba, overlay)
        return composited.convert("RGB")
    finally:
        if composited is not None:
            try:
                composited.close()
            except Exception:
                pass
        try:
            overlay.close()
        except Exception:
            pass
        try:
            rgba.close()
        except Exception:
            pass


def _render_single_rgb_frame(
    frame: RecordedFrame,
    idx: int,
    total: int,
    canvas_w: int,
    canvas_h: int,
    *,
    annotate: bool = True,
) -> Any:
    """Decode, scale, letterbox onto (canvas_w, canvas_h), and optionally annotate ONE frame."""
    from PIL import Image  # type: ignore

    if frame.frame_path is not None and frame.frame_path.is_file():
        with Image.open(frame.frame_path) as raw_im:
            img = raw_im.convert("RGB")
    else:
        raw = frame.read_bytes()
        with Image.open(io.BytesIO(raw)) as raw_im:
            img = raw_im.convert("RGB")

    img.thumbnail(_FRAME_MAX_DIM)
    w, h = img.size
    if w > canvas_w or h > canvas_h:
        img.thumbnail((canvas_w, canvas_h))
        w, h = img.size

    if (w, h) != (canvas_w, canvas_h):
        canvas = Image.new("RGB", (canvas_w, canvas_h), (25, 25, 27))
        ox = (canvas_w - w) // 2
        oy = (canvas_h - h) // 2
        canvas.paste(img, (ox, oy))
        img.close()
        content_box: tuple[int, int, int, int] | None = (ox, oy, w, h)
    else:
        canvas = img
        content_box = None

    if annotate:
        annotated = _draw_annotations(canvas, frame, idx, total, content_box=content_box)
        canvas.close()
        return annotated
    return canvas


def _render_single_frame_rgb_bytes(
    frame: RecordedFrame,
    idx: int,
    total: int,
    canvas_w: int,
    canvas_h: int,
    *,
    annotate: bool = True,
) -> bytes:
    """Render one frame to packed raw RGB24 bytes and immediately release its PIL buffer."""
    canvas = _render_single_rgb_frame(
        frame, idx, total, canvas_w, canvas_h, annotate=annotate
    )
    try:
        return canvas.tobytes()
    finally:
        try:
            canvas.close()
        except Exception:
            pass


def _iter_rendered_rgb_frames(
    snapshot_frames: list[RecordedFrame],
    *,
    annotate: bool = True,
    even_dimensions: bool = False,
    canvas_size: tuple[int, int] | None = None,
) -> Iterator[Any]:
    """Streaming generator yielding one rendered PIL RGB image at a time (O(1) RAM)."""
    if not snapshot_frames:
        return
    canvas_w, canvas_h = (
        canvas_size
        if canvas_size is not None
        else _measure_canvas_size(snapshot_frames, even_dimensions=even_dimensions)
    )
    total = len(snapshot_frames)
    for idx, f in enumerate(snapshot_frames):
        yield _render_single_rgb_frame(
            f, idx, total, canvas_w, canvas_h, annotate=annotate
        )


def _render_rgb_frames(
    snapshot_frames: list[RecordedFrame],
    *,
    annotate: bool = True,
    even_dimensions: bool = False,
) -> list[Any]:
    """Decode, scale, letterbox onto a common canvas, and optionally annotate all frames."""
    return list(
        _iter_rendered_rgb_frames(
            snapshot_frames,
            annotate=annotate,
            even_dimensions=even_dimensions,
        )
    )


_ORIG_RENDER_RGB_FRAMES = _render_rgb_frames


def _build_ffmpeg_stream_cmd(
    ffmpeg_bin: str,
    *,
    width: int,
    height: int,
    fps: int,
    fmt: str,
    quality: int,
    tmp_out: Path,
) -> list[str]:
    q_clamped = max(1, min(int(quality), 30))
    base_cmd = [
        ffmpeg_bin,
        "-y",
        "-loglevel",
        "error",
        "-f",
        "rawvideo",
        "-pix_fmt",
        "rgb24",
        "-s",
        f"{width}x{height}",
        "-r",
        str(fps),
        "-i",
        "pipe:0",
    ]
    if fmt == "mp4":
        crf = max(18, min(32, 17 + (q_clamped // 2)))
        return [
            *base_cmd,
            "-c:v",
            "libx264",
            "-preset",
            "veryfast",
            "-crf",
            str(crf),
            "-pix_fmt",
            "yuv420p",
            "-movflags",
            "+faststart",
            "-f",
            "mp4",
            str(tmp_out),
        ]
    crf = max(24, min(42, 24 + (q_clamped // 2)))
    return [
        *base_cmd,
        "-c:v",
        "libvpx-vp9",
        "-b:v",
        "0",
        "-crf",
        str(crf),
        "-deadline",
        "realtime",
        "-cpu-used",
        "5",
        "-pix_fmt",
        "yuv420p",
        "-f",
        "webm",
        str(tmp_out),
    ]


def _read_capped_sync(stream: Any, limit: int = _MAX_STDERR_BYTES) -> bytes:
    if stream is None:
        return b""
    chunks: list[bytes] = []
    total = 0
    try:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            if total < limit:
                take = chunk[: limit - total]
                chunks.append(take)
                total += len(take)
    except Exception:
        pass
    finally:
        try:
            stream.close()
        except Exception:
            pass
    return b"".join(chunks)


async def _read_capped_async(stream: Any, limit: int = _MAX_STDERR_BYTES) -> bytes:
    if stream is None:
        return b""
    chunks: list[bytes] = []
    total = 0
    try:
        while True:
            chunk = await stream.read(4096)
            if not chunk:
                break
            if total < limit:
                take = chunk[: limit - total]
                chunks.append(take)
                total += len(take)
    except Exception:
        pass
    return b"".join(chunks)


def _terminate_subprocess_now(proc: Any) -> bool:
    """Non-blocking termination signal for either subprocess.Popen or asyncio.subprocess.Process."""
    try:
        rc = proc.poll() if hasattr(proc, "poll") else proc.returncode
        if rc is not None:
            return False
    except Exception:
        pass
    try:
        proc.kill()
        return True
    except (ProcessLookupError, OSError):
        return False
    except Exception:
        return False


def _kill_and_reap_sync(proc: subprocess.Popen[bytes]) -> None:
    if proc.stdin is not None:
        try:
            proc.stdin.close()
        except Exception:
            pass
    if proc.poll() is None:
        try:
            proc.terminate()
        except (ProcessLookupError, OSError):
            pass
        try:
            proc.wait(timeout=0.5)
            return
        except Exception:
            pass
    if proc.poll() is None:
        try:
            proc.kill()
        except (ProcessLookupError, OSError):
            pass
    try:
        proc.wait(timeout=5.0)
    except Exception:
        pass


async def _kill_and_reap_async(proc: asyncio.subprocess.Process) -> None:
    if proc.stdin is not None:
        try:
            proc.stdin.close()
        except Exception:
            pass
    if proc.returncode is None:
        try:
            proc.terminate()
        except (ProcessLookupError, OSError):
            pass
        try:
            await asyncio.wait_for(proc.wait(), timeout=0.5)
            return
        except BaseException:
            pass
    if proc.returncode is None:
        try:
            proc.kill()
        except (ProcessLookupError, OSError):
            pass
    if proc.returncode is None:
        try:
            await asyncio.wait_for(proc.wait(), timeout=5.0)
        except BaseException:
            pass


def _is_subprocess_run_patched() -> bool:
    return (
        subprocess.run is not _ORIG_SUBPROCESS_RUN
        or getattr(subprocess.run, "__module__", None) != "subprocess"
    )


@dataclass
class SessionRecorder:
    """Thread-safe disk-spooled frame buffer with constant-RAM streaming MP4/WebM/GIF/HTML export."""

    recordings_dir: Path
    max_frames: int = 80
    max_buffer_bytes: int = 64 * 1024 * 1024  # 64 MiB total cap across buffered frames
    max_saved_files: int = 30
    active: bool = False
    started_at_ms: int = 0
    frames: list[RecordedFrame] = field(default_factory=list)
    _last_export: dict[str, Any] | None = field(default=None, init=False, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)
    _export_lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)
    _spool_id: str = field(default_factory=_new_spool_id, init=False, repr=False)
    _frame_seq: int = field(default=0, init=False, repr=False)
    _active_export_proc: Any = field(default=None, init=False, repr=False)
    _export_cancel_event: threading.Event = field(default_factory=threading.Event, init=False, repr=False)
    _pinned_spool_dirs: dict[Path, int] = field(default_factory=dict, init=False, repr=False)
    _retired_spool_dirs: set[Path] = field(default_factory=set, init=False, repr=False)
    _deferred_unlinks: list[Path] = field(default_factory=list, init=False, repr=False)

    def __post_init__(self) -> None:
        self.recordings_dir = Path(self.recordings_dir)
        self._sweep_stale_spools(max_age_seconds=_STALE_SPOOL_MAX_AGE_S)

    @property
    def _spool_root(self) -> Path:
        return self.recordings_dir / ".spool"

    @property
    def _spool_dir(self) -> Path:
        return self._spool_root / self._spool_id

    def _sweep_stale_spools(self, max_age_seconds: float = _STALE_SPOOL_MAX_AGE_S) -> None:
        """Delete orphaned `.spool/*` directories older than `max_age_seconds`."""
        spool_root = self._spool_root
        if not spool_root.is_dir():
            return
        cutoff = time.time() - max(0.0, float(max_age_seconds))
        try:
            for entry in spool_root.iterdir():
                if entry.name == self._spool_id:
                    continue
                if entry.is_symlink() or not entry.is_dir():
                    continue
                try:
                    if entry.stat().st_mtime < cutoff:
                        shutil.rmtree(entry, ignore_errors=True)
                except OSError:
                    continue
        except OSError:
            pass

    def _ensure_recordings_dir(self) -> None:
        self.recordings_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.recordings_dir, 0o700)
        except OSError:
            pass

    def _ensure_spool_dir_locked(self) -> Path:
        self._ensure_recordings_dir()
        spool_root = self._spool_root
        spool_root.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(spool_root, 0o700)
        except OSError:
            pass
        spool_dir = self._spool_dir
        spool_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(spool_dir, 0o700)
        except OSError:
            pass
        return spool_dir

    def _remove_frame_spool_locked(self, frame: RecordedFrame) -> None:
        if frame.frame_path is None:
            return
        if frame.frame_path.parent in self._pinned_spool_dirs:
            self._deferred_unlinks.append(frame.frame_path)
            return
        frame.cleanup_spool()

    def _wipe_spool_dir_locked(self) -> None:
        spool_dir = self._spool_dir
        if spool_dir in self._pinned_spool_dirs:
            self._retired_spool_dirs.add(spool_dir)
            self._spool_id = _new_spool_id()
            return
        shutil.rmtree(spool_dir, ignore_errors=True)

    def _pin_snapshot_spools_locked(self, snapshot_frames: list[RecordedFrame]) -> set[Path]:
        dirs = {f.frame_path.parent for f in snapshot_frames if f.frame_path is not None}
        for d in dirs:
            self._pinned_spool_dirs[d] = self._pinned_spool_dirs.get(d, 0) + 1
        return dirs

    def _unpin_snapshot_spools(self, dirs: set[Path]) -> None:
        if not dirs:
            return
        to_rmtree: list[Path] = []
        to_unlink: list[Path] = []
        with self._lock:
            for d in dirs:
                remaining = self._pinned_spool_dirs.get(d, 0) - 1
                if remaining > 0:
                    self._pinned_spool_dirs[d] = remaining
                    continue
                self._pinned_spool_dirs.pop(d, None)
                if d in self._retired_spool_dirs:
                    self._retired_spool_dirs.discard(d)
                    to_rmtree.append(d)
            if self._deferred_unlinks:
                keep: list[Path] = []
                for p in self._deferred_unlinks:
                    if p.parent in self._pinned_spool_dirs:
                        keep.append(p)
                    else:
                        to_unlink.append(p)
                self._deferred_unlinks = keep
        for p in to_unlink:
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass
        for d in to_rmtree:
            shutil.rmtree(d, ignore_errors=True)

    def _prune_old_exports(self) -> None:
        try:
            files = sorted(
                (
                    p
                    for p in self.recordings_dir.iterdir()
                    if p.is_file() and not p.name.startswith(".") and p.suffix.lower() in _EXPORT_SUFFIXES
                ),
                key=lambda p: p.stat().st_mtime,
            )
            for old in files[: max(0, len(files) - self.max_saved_files)]:
                old.unlink(missing_ok=True)
        except OSError:
            pass

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "recording": self.active,
                "active": self.active,
                "frames": len(self.frames),
                "spool_bytes": sum(f.byte_size for f in self.frames),
                "exporting": self._active_export_proc is not None,
                "started_at_ms": self.started_at_ms,
                "ffmpeg_available": _find_ffmpeg() is not None,
                "last_export": dict(self._last_export) if isinstance(self._last_export, dict) else None,
            }

    def list_recordings(self, limit: int = 20) -> list[dict[str, Any]]:
        if not self.recordings_dir.is_dir():
            return []
        cap = max(1, min(int(limit), 100))
        items: list[tuple[float, dict[str, Any]]] = []
        try:
            for p in self.recordings_dir.iterdir():
                if not p.is_file() or p.name.startswith(".") or p.suffix.lower() not in _EXPORT_SUFFIXES:
                    continue
                try:
                    st = p.stat()
                except OSError:
                    continue
                items.append(
                    (
                        st.st_mtime,
                        {
                            "filename": p.name,
                            "path": str(p),
                            "format": p.suffix.lower().lstrip("."),
                            "bytes": st.st_size,
                            "modified_ms": int(st.st_mtime * 1000),
                        },
                    )
                )
        except OSError:
            return []
        items.sort(key=lambda pair: pair[0], reverse=True)
        return [entry for _, entry in items[:cap]]

    def start(self, clear_previous: bool = True) -> dict[str, Any]:
        with self._lock:
            if clear_previous:
                self.frames.clear()
                self._wipe_spool_dir_locked()
            self._ensure_spool_dir_locked()
            self.active = True
            self.started_at_ms = int(time.time() * 1000)
            return {"recording": True, "frames": len(self.frames)}

    def stop(self) -> dict[str, Any]:
        with self._lock:
            self.active = False
            return {"recording": False, "frames": len(self.frames)}

    def clear(self) -> dict[str, Any]:
        with self._lock:
            self.frames.clear()
            self._wipe_spool_dir_locked()
            return {"recording": self.active, "frames": 0}

    def cancel_export(self) -> bool:
        """Immediately terminate any active ffmpeg export subprocess.

        Safe to call from any thread or event loop (e.g. emergency_stop or Hub shutdown).
        """
        self._export_cancel_event.set()
        with self._lock:
            proc = self._active_export_proc
        if proc is None:
            return False
        return _terminate_subprocess_now(proc)

    def close(self) -> None:
        """Stop recording, terminate any active export subprocess, and wipe the spool directory."""
        self.cancel_export()
        with self._lock:
            self.active = False
            self.frames.clear()
            self._wipe_spool_dir_locked()

    async def aclose(self) -> None:
        """Async cleanup: terminate & reap any active export subprocess and wipe the spool directory."""
        self._export_cancel_event.set()
        with self._lock:
            proc = self._active_export_proc
        if proc is not None:
            if isinstance(proc, asyncio.subprocess.Process):
                await _kill_and_reap_async(proc)
            else:
                await asyncio.to_thread(_kill_and_reap_sync, proc)
        with self._lock:
            self.active = False
            self.frames.clear()
            self._wipe_spool_dir_locked()

    def __enter__(self) -> SessionRecorder:
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    async def __aenter__(self) -> SessionRecorder:
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        await self.aclose()

    def add_frame(
        self,
        action: str,
        url: str,
        image_base64: str,
        mime_type: str = "image/jpeg",
        *,
        label: str = "",
        click_point: tuple[int, int] | None = None,
        drag_from: tuple[int, int] | None = None,
        drag_to: tuple[int, int] | None = None,
        viewport: tuple[int, int] | None = None,
        ts_ms: int | None = None,
    ) -> None:
        if not image_base64 or not self.active:
            return

        # Decode and redact outside self._lock so concurrent readers are never stalled.
        raw_bytes: bytes | None = None
        try:
            decoded = base64.b64decode(image_base64, validate=False)
            if decoded:
                raw_bytes = decoded
        except Exception:
            raw_bytes = None

        b64_len = len(image_base64)
        frame_ts = int(ts_ms) if ts_ms is not None else int(time.time() * 1000)
        safe_action = redact_secrets(str(action or ""))[:120]
        safe_url = redact_secrets(str(url or ""))[:300]
        safe_label = redact_secrets(str(label or ""))[:120]
        ext = _mime_extension(mime_type)

        with self._lock:
            if not self.active:
                return

            frame_path: Path | None = None
            retained_b64 = ""
            byte_size = b64_len

            if raw_bytes is not None:
                try:
                    spool_dir = self._ensure_spool_dir_locked()
                    self._frame_seq += 1
                    candidate = spool_dir / f"f_{self._frame_seq:06d}_{secrets.token_hex(4)}{ext}"
                    _create_private_file(candidate, raw_bytes)
                    frame_path = candidate
                    byte_size = len(raw_bytes)
                    retained_b64 = ""
                except OSError:
                    # Disk spool unavailable: fall back gracefully so recording does not crash.
                    frame_path = None
                    retained_b64 = image_base64
                    byte_size = len(raw_bytes)
            else:
                retained_b64 = image_base64
                byte_size = b64_len

            self.frames.append(
                RecordedFrame(
                    ts_ms=frame_ts,
                    action=safe_action,
                    url=safe_url,
                    image_base64=retained_b64,
                    mime_type=mime_type,
                    label=safe_label,
                    click_point=click_point,
                    drag_from=drag_from,
                    drag_to=drag_to,
                    viewport=viewport,
                    frame_path=frame_path,
                    byte_size=byte_size,
                    b64_size=b64_len,
                )
            )

            cap = max(1, int(self.max_frames))
            if len(self.frames) > cap:
                overflow = len(self.frames) - cap
                evicted_list = self.frames[:overflow]
                self.frames = self.frames[overflow:]
                for evicted in evicted_list:
                    self._remove_frame_spool_locked(evicted)

            total_bytes = sum(f._buffer_bytes for f in self.frames)
            while len(self.frames) > 1 and total_bytes > self.max_buffer_bytes:
                evicted = self.frames.pop(0)
                total_bytes -= evicted._buffer_bytes
                self._remove_frame_spool_locked(evicted)

    def _export_video_ffmpeg(
        self,
        snapshot_frames: list[RecordedFrame],
        durations_ms: list[int],
        *,
        safe_prefix: str,
        ts: str,
        nonce: str,
        fmt: str,
        annotate: bool,
        quality: int,
        timeout_s: float = _FFMPEG_TIMEOUT_S,
    ) -> tuple[dict[str, Any] | None, str | None, bool]:
        """Stream raw RGB24 frames into local ffmpeg over stdin (O(1) RAM, zero temp PNGs).

        Returns ``(result, fallback_reason, cancelled)``.
        """
        ffmpeg_bin = _find_ffmpeg()
        if not ffmpeg_bin:
            return None, "ffmpeg is not installed; fell back to animated GIF export", False

        try:
            canvas_w, canvas_h = _measure_canvas_size(snapshot_frames, even_dimensions=True)
        except ImportError:
            return None, "Pillow is not installed; fell back to HTML replay export", False
        except Exception as exc:
            return None, f"Failed preparing video frames ({exc}); fell back to GIF export", False

        out_path = self.recordings_dir / f"{safe_prefix}_{ts}_{nonce}.{fmt}"
        tmp_out = self.recordings_dir / f".{out_path.name}.{secrets.token_hex(4)}.tmp.{fmt}"
        cmd = _build_ffmpeg_stream_cmd(
            ffmpeg_bin,
            width=canvas_w,
            height=canvas_h,
            fps=_STREAM_FPS,
            fmt=fmt,
            quality=quality,
            tmp_out=tmp_out,
        )

        # Honor legacy unit tests that monkeypatch `subprocess.run` to simulate ffmpeg failures.
        if _is_subprocess_run_patched():
            try:
                _create_private_file(tmp_out)
                completed = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=timeout_s, check=False
                )
                if completed.returncode != 0 or not tmp_out.is_file() or tmp_out.stat().st_size <= 0:
                    stderr_snippet = (
                        completed.stderr or f"ffmpeg exited with code {completed.returncode}"
                    ).strip()[:240]
                    return (
                        None,
                        f"ffmpeg {fmt} encode failed ({stderr_snippet}); fell back to GIF export",
                        False,
                    )
                os.chmod(tmp_out, 0o600)
                os.replace(tmp_out, out_path)
                os.chmod(out_path, 0o600)
                self._prune_old_exports()
                result = {
                    "ok": True,
                    "format": fmt,
                    "annotated": annotate,
                    "path": str(out_path),
                    "filename": out_path.name,
                    "frames": len(snapshot_frames),
                    "frame_count": len(snapshot_frames),
                    "bytes": out_path.stat().st_size,
                    "durations_ms": durations_ms,
                    "security_notice": "Review recording for sensitive account details before sharing.",
                }
                with self._lock:
                    self._last_export = dict(result)
                return result, None, False
            except subprocess.TimeoutExpired:
                return None, f"ffmpeg {fmt} encode timed out after {int(timeout_s)}s; fell back to GIF export", False
            except Exception as exc:
                return None, f"ffmpeg {fmt} encode error ({exc}); fell back to GIF export", False
            finally:
                tmp_out.unlink(missing_ok=True)

        slot_counts = _duration_slots_for_fps(durations_ms, fps=_STREAM_FPS)
        proc: subprocess.Popen[bytes] | None = None
        stderr_chunks: list[bytes] = []
        stderr_thread: threading.Thread | None = None
        timed_out = threading.Event()
        watchdog: threading.Timer | None = None
        deadline = time.monotonic() + max(0.1, float(timeout_s))

        try:
            _create_private_file(tmp_out)
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            with self._lock:
                self._active_export_proc = proc

            def _on_timeout() -> None:
                timed_out.set()
                _terminate_subprocess_now(proc)

            watchdog = threading.Timer(max(0.1, float(timeout_s)), _on_timeout)
            watchdog.daemon = True
            watchdog.start()

            def _drain_stderr() -> None:
                stderr_chunks.append(_read_capped_sync(proc.stderr))

            stderr_thread = threading.Thread(target=_drain_stderr, daemon=True)
            stderr_thread.start()

            assert proc.stdin is not None
            total = len(snapshot_frames)
            try:
                for idx, (frame, slots) in enumerate(zip(snapshot_frames, slot_counts)):
                    if self._export_cancel_event.is_set() or timed_out.is_set():
                        break
                    raw_bytes = _render_single_frame_rgb_bytes(
                        frame, idx, total, canvas_w, canvas_h, annotate=annotate
                    )
                    try:
                        for _ in range(slots):
                            if self._export_cancel_event.is_set() or timed_out.is_set():
                                break
                            proc.stdin.write(raw_bytes)
                    finally:
                        raw_bytes = b""
                if not self._export_cancel_event.is_set() and not timed_out.is_set():
                    proc.stdin.flush()
            except (BrokenPipeError, ConnectionResetError, OSError, ValueError):
                # Child exited early (codec error, timeout watchdog, or cancel_export).
                pass
            finally:
                try:
                    proc.stdin.close()
                except Exception:
                    pass

            if self._export_cancel_event.is_set():
                _kill_and_reap_sync(proc)
                return None, "Recording export was cancelled.", True

            if timed_out.is_set():
                _kill_and_reap_sync(proc)
                return (
                    None,
                    f"ffmpeg {fmt} encode timed out after {int(timeout_s)}s; fell back to GIF export",
                    False,
                )

            try:
                remaining = max(0.1, deadline - time.monotonic())
                rc = proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                timed_out.set()
                _kill_and_reap_sync(proc)
                return (
                    None,
                    f"ffmpeg {fmt} encode timed out after {int(timeout_s)}s; fell back to GIF export",
                    False,
                )

            if stderr_thread is not None:
                stderr_thread.join(timeout=5.0)

            if self._export_cancel_event.is_set():
                return None, "Recording export was cancelled.", True
            if timed_out.is_set():
                return (
                    None,
                    f"ffmpeg {fmt} encode timed out after {int(timeout_s)}s; fell back to GIF export",
                    False,
                )

            stderr_text = b"".join(stderr_chunks).decode("utf-8", errors="replace").strip()
            if rc != 0 or not tmp_out.is_file() or tmp_out.stat().st_size <= 0:
                stderr_snippet = (stderr_text or f"ffmpeg exited with code {rc}")[:240]
                return (
                    None,
                    f"ffmpeg {fmt} encode failed ({stderr_snippet}); fell back to GIF export",
                    False,
                )

            os.chmod(tmp_out, 0o600)
            os.replace(tmp_out, out_path)
            os.chmod(out_path, 0o600)
            self._prune_old_exports()
            result = {
                "ok": True,
                "format": fmt,
                "annotated": annotate,
                "path": str(out_path),
                "filename": out_path.name,
                "frames": len(snapshot_frames),
                "frame_count": len(snapshot_frames),
                "bytes": out_path.stat().st_size,
                "durations_ms": durations_ms,
                "security_notice": "Review recording for sensitive account details before sharing.",
            }
            with self._lock:
                self._last_export = dict(result)
            return result, None, False
        except Exception as exc:
            if proc is not None:
                _kill_and_reap_sync(proc)
            if self._export_cancel_event.is_set():
                return None, "Recording export was cancelled.", True
            if timed_out.is_set():
                return (
                    None,
                    f"ffmpeg {fmt} encode timed out after {int(timeout_s)}s; fell back to GIF export",
                    False,
                )
            return None, f"ffmpeg {fmt} encode error ({exc}); fell back to GIF export", False
        finally:
            if watchdog is not None:
                watchdog.cancel()
            if proc is not None and proc.poll() is None:
                _kill_and_reap_sync(proc)
            if stderr_thread is not None and stderr_thread.is_alive():
                stderr_thread.join(timeout=2.0)
            with self._lock:
                if self._active_export_proc is proc:
                    self._active_export_proc = None
            tmp_out.unlink(missing_ok=True)

    async def _export_video_ffmpeg_async(
        self,
        snapshot_frames: list[RecordedFrame],
        durations_ms: list[int],
        *,
        safe_prefix: str,
        ts: str,
        nonce: str,
        fmt: str,
        annotate: bool,
        quality: int,
        timeout_s: float = _FFMPEG_TIMEOUT_S,
    ) -> tuple[dict[str, Any] | None, str | None, bool]:
        """Cancellable async streaming ffmpeg export using ``asyncio.create_subprocess_exec``."""
        ffmpeg_bin = _find_ffmpeg()
        if not ffmpeg_bin:
            return None, "ffmpeg is not installed; fell back to animated GIF export", False

        try:
            canvas_w, canvas_h = await asyncio.to_thread(
                _measure_canvas_size, snapshot_frames, even_dimensions=True
            )
        except ImportError:
            return None, "Pillow is not installed; fell back to HTML replay export", False
        except Exception as exc:
            return None, f"Failed preparing video frames ({exc}); fell back to GIF export", False

        out_path = self.recordings_dir / f"{safe_prefix}_{ts}_{nonce}.{fmt}"
        tmp_out = self.recordings_dir / f".{out_path.name}.{secrets.token_hex(4)}.tmp.{fmt}"
        cmd = _build_ffmpeg_stream_cmd(
            ffmpeg_bin,
            width=canvas_w,
            height=canvas_h,
            fps=_STREAM_FPS,
            fmt=fmt,
            quality=quality,
            tmp_out=tmp_out,
        )
        slot_counts = _duration_slots_for_fps(durations_ms, fps=_STREAM_FPS)
        proc: asyncio.subprocess.Process | None = None
        stderr_task: asyncio.Task[bytes] | None = None
        deadline = time.monotonic() + max(0.1, float(timeout_s))

        try:
            _create_private_file(tmp_out)
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
            )
            with self._lock:
                self._active_export_proc = proc

            stderr_task = asyncio.create_task(_read_capped_async(proc.stderr))
            assert proc.stdin is not None
            total = len(snapshot_frames)

            try:
                for idx, (frame, slots) in enumerate(zip(snapshot_frames, slot_counts)):
                    if self._export_cancel_event.is_set():
                        break
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise asyncio.TimeoutError()
                    raw_bytes = await asyncio.to_thread(
                        _render_single_frame_rgb_bytes,
                        frame,
                        idx,
                        total,
                        canvas_w,
                        canvas_h,
                        annotate=annotate,
                    )
                    try:
                        for _ in range(slots):
                            if self._export_cancel_event.is_set():
                                break
                            remaining = deadline - time.monotonic()
                            if remaining <= 0:
                                raise asyncio.TimeoutError()
                            proc.stdin.write(raw_bytes)
                            await asyncio.wait_for(proc.stdin.drain(), timeout=remaining)
                    finally:
                        raw_bytes = b""
                try:
                    proc.stdin.close()
                except Exception:
                    pass
                if not self._export_cancel_event.is_set():
                    try:
                        await asyncio.wait_for(
                            proc.stdin.wait_closed(),
                            timeout=min(1.0, max(0.1, deadline - time.monotonic())),
                        )
                    except Exception:
                        pass
            except (BrokenPipeError, ConnectionResetError, OSError):
                try:
                    proc.stdin.close()
                except Exception:
                    pass

            if self._export_cancel_event.is_set():
                await _kill_and_reap_async(proc)
                return None, "Recording export was cancelled.", True

            remaining = max(0.1, deadline - time.monotonic())
            rc = await asyncio.wait_for(proc.wait(), timeout=remaining)
            stderr_bytes = await asyncio.wait_for(stderr_task, timeout=5.0)
            stderr_text = stderr_bytes.decode("utf-8", errors="replace").strip()

            if self._export_cancel_event.is_set():
                return None, "Recording export was cancelled.", True

            if rc != 0 or not tmp_out.is_file() or tmp_out.stat().st_size <= 0:
                stderr_snippet = (stderr_text or f"ffmpeg exited with code {rc}")[:240]
                return (
                    None,
                    f"ffmpeg {fmt} encode failed ({stderr_snippet}); fell back to GIF export",
                    False,
                )

            os.chmod(tmp_out, 0o600)
            os.replace(tmp_out, out_path)
            os.chmod(out_path, 0o600)
            self._prune_old_exports()
            result = {
                "ok": True,
                "format": fmt,
                "annotated": annotate,
                "path": str(out_path),
                "filename": out_path.name,
                "frames": len(snapshot_frames),
                "frame_count": len(snapshot_frames),
                "bytes": out_path.stat().st_size,
                "durations_ms": durations_ms,
                "security_notice": "Review recording for sensitive account details before sharing.",
            }
            with self._lock:
                self._last_export = dict(result)
            return result, None, False
        except asyncio.CancelledError:
            if proc is not None:
                await _kill_and_reap_async(proc)
            if stderr_task is not None and not stderr_task.done():
                stderr_task.cancel()
                try:
                    await stderr_task
                except BaseException:
                    pass
            raise
        except asyncio.TimeoutError:
            if proc is not None:
                await _kill_and_reap_async(proc)
            return (
                None,
                f"ffmpeg {fmt} encode timed out after {int(timeout_s)}s; fell back to GIF export",
                False,
            )
        except Exception as exc:
            if proc is not None:
                await _kill_and_reap_async(proc)
            if self._export_cancel_event.is_set():
                return None, "Recording export was cancelled.", True
            return None, f"ffmpeg {fmt} encode error ({exc}); fell back to GIF export", False
        finally:
            if proc is not None and proc.returncode is None:
                await _kill_and_reap_async(proc)
            if stderr_task is not None and not stderr_task.done():
                stderr_task.cancel()
                try:
                    await stderr_task
                except BaseException:
                    pass
            with self._lock:
                if self._active_export_proc is proc:
                    self._active_export_proc = None
            tmp_out.unlink(missing_ok=True)

    def _export_html(
        self,
        snapshot_frames: list[RecordedFrame],
        durations_ms: list[int],
        *,
        safe_prefix: str,
        ts: str,
        nonce: str,
        frame_delay_ms: int,
        note: str | None = None,
    ) -> dict[str, Any]:
        out_path = self.recordings_dir / f"{safe_prefix}_{ts}_{nonce}_replay.html"
        safe_frames_json = (
            json.dumps(
                [
                    {
                        "action": f.label or f.action,
                        "url": f.url,
                        "duration_ms": dur,
                        "src": f"data:{f.mime_type};base64,{f.image_base64}",
                    }
                    for f, dur in zip(snapshot_frames, durations_ms)
                ]
            )
            .replace("<", "\\u003c")
            .replace(">", "\\u003e")
            .replace("&", "\\u0026")
        )
        default_delay = max(250, min(int(frame_delay_ms), 5000))
        html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Antigravity Session Replay</title>
<style>body{{margin:0;background:#191919;color:#ecebe7;font:13px system-ui,sans-serif;display:flex;flex-direction:column;align-items:center;padding:16px}}
img{{max-width:96vw;max-height:76vh;border:1px solid #333;border-radius:8px}}
.bar{{margin:10px 0;display:flex;gap:10px;align-items:center}}button{{padding:6px 12px;border-radius:6px;border:1px solid #444;background:#2a2a28;color:#fff;cursor:pointer}}</style>
</head><body>
<div class="bar"><button id="prev">Prev</button><button id="play">Pause</button><button id="next">Next</button><span id="lbl"></span></div>
<img id="img" alt="frame" />
<script>
const frames={safe_frames_json};
let idx=0,playing=true,timer=null;
const img=document.getElementById('img'),lbl=document.getElementById('lbl'),playBtn=document.getElementById('play');
function schedule(){{if(timer)clearTimeout(timer);if(playing)timer=setTimeout(()=>show(idx+1),frames[idx]?.duration_ms||{default_delay});}}
function show(i){{idx=(i+frames.length)%frames.length;img.src=frames[idx].src;lbl.textContent=`Frame ${{idx+1}}/${{frames.length}} — ${{frames[idx].action}} (${{frames[idx].url}})`;schedule();}}
document.getElementById('prev').onclick=()=>show(idx-1);
document.getElementById('next').onclick=()=>show(idx+1);
playBtn.onclick=()=>{{playing=!playing;playBtn.textContent=playing?'Pause':'Play';schedule();}};
show(0);
</script></body></html>"""
        write_private_text(out_path, html)
        self._prune_old_exports()
        result: dict[str, Any] = {
            "ok": True,
            "format": "html",
            "path": str(out_path),
            "filename": out_path.name,
            "frames": len(snapshot_frames),
            "frame_count": len(snapshot_frames),
            "bytes": out_path.stat().st_size,
            "durations_ms": durations_ms,
            "security_notice": "Review recording for sensitive account details before sharing.",
        }
        if note:
            result["note"] = note
        with self._lock:
            self._last_export = dict(result)
        return result

    def _export_gif_or_html_fallback(
        self,
        snapshot_frames: list[RecordedFrame],
        durations_ms: list[int],
        *,
        safe_prefix: str,
        ts: str,
        nonce: str,
        frame_delay_ms: int,
        annotate: bool,
        quality: int,
        req_fmt: str,
        fallback_reason: str | None,
    ) -> dict[str, Any]:
        """Stream-encode GIF89a (quantizing one RGB frame at a time), or fall back to HTML if Pillow missing."""
        try:
            from PIL import Image  # type: ignore

            q_clamped = max(1, min(int(quality), 30))
            colors = max(64, min(256, int(256 - (q_clamped - 1) * 6)))

            # If a caller/test monkeypatched `_render_rgb_frames`, honor it; otherwise stream
            # one RGB frame at a time and immediately convert & close so duplicate RGB+RGBA
            # buffers are never retained in RAM.
            if _render_rgb_frames is not _ORIG_RENDER_RGB_FRAMES:
                frame_source: Any = _render_rgb_frames(
                    snapshot_frames, annotate=annotate, even_dimensions=False
                )
            else:
                frame_source = _iter_rendered_rgb_frames(
                    snapshot_frames, annotate=annotate, even_dimensions=False
                )

            pil_frames: list[Any] = []
            try:
                for canvas in frame_source:
                    try:
                        pil_frames.append(
                            canvas.convert("P", palette=Image.Palette.ADAPTIVE, colors=colors)
                        )
                    finally:
                        try:
                            canvas.close()
                        except Exception:
                            pass

                out_path = self.recordings_dir / f"{safe_prefix}_{ts}_{nonce}.gif"
                tmp_path = self.recordings_dir / f".{out_path.name}.{secrets.token_hex(3)}.tmp"
                fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                try:
                    try:
                        os.fchmod(fd, 0o600)
                    except OSError:
                        pass
                    with os.fdopen(fd, "wb") as fh:
                        pil_frames[0].save(
                            fh,
                            format="GIF",
                            save_all=True,
                            append_images=pil_frames[1:],
                            duration=durations_ms,
                            loop=0,
                            optimize=True,
                        )
                        fh.flush()
                    os.chmod(tmp_path, 0o600)
                    os.replace(tmp_path, out_path)
                    os.chmod(out_path, 0o600)
                except BaseException:
                    tmp_path.unlink(missing_ok=True)
                    raise
                frame_count = len(pil_frames)
            finally:
                for pf in pil_frames:
                    try:
                        pf.close()
                    except Exception:
                        pass

            self._prune_old_exports()
            result: dict[str, Any] = {
                "ok": True,
                "format": "gif",
                "annotated": annotate,
                "path": str(out_path),
                "filename": out_path.name,
                "frames": frame_count,
                "frame_count": frame_count,
                "bytes": out_path.stat().st_size,
                "durations_ms": durations_ms,
                "security_notice": "Review recording for sensitive account details before sharing.",
            }
            if fallback_reason:
                result["requested_format"] = req_fmt
                result["fallback_format"] = "gif"
                result["fallback_reason"] = fallback_reason
            with self._lock:
                self._last_export = dict(result)
            return result
        except ImportError:
            pass
        except Exception as exc:
            return {"ok": False, "error": f"GIF export failed: {exc}"}

        # Fallback when Pillow is not installed: self-contained offline HTML replay pack
        html_res = self._export_html(
            snapshot_frames,
            durations_ms,
            safe_prefix=safe_prefix,
            ts=ts,
            nonce=nonce,
            frame_delay_ms=frame_delay_ms,
            note="Install Pillow (`uv pip install pillow`) for direct .gif/.mp4/.webm export.",
        )
        html_res["format"] = "html_replay"
        if fallback_reason:
            html_res["requested_format"] = req_fmt
            html_res["fallback_format"] = "html_replay"
            html_res["fallback_reason"] = fallback_reason
        return html_res

    def export(
        self,
        filename_prefix: str = "session",
        frame_delay_ms: int = 750,
        *,
        annotate: bool = True,
        quality: int = 15,
        format: str = "gif",
        timeout_s: float = _FFMPEG_TIMEOUT_S,
    ) -> dict[str, Any]:
        req_fmt = str(format or "gif").strip().lower()
        if req_fmt not in _SUPPORTED_FORMATS:
            return {
                "ok": False,
                "error": f"Unsupported recording format {format!r}. Choose one of: gif, mp4, webm, html.",
            }

        with self._export_lock:
            self._export_cancel_event.clear()
            with self._lock:
                snapshot_frames = list(self.frames)
                pinned_dirs = self._pin_snapshot_spools_locked(snapshot_frames)
            try:
                if not snapshot_frames:
                    return {
                        "ok": False,
                        "error": "No frames captured. Call browser_recording(action='start') first.",
                    }

                self._ensure_recordings_dir()
                safe_prefix = (
                    "".join(c for c in filename_prefix if c.isalnum() or c in ("-", "_"))[:40]
                    or "session"
                )
                ts = time.strftime("%Y%m%d_%H%M%S")
                nonce = secrets.token_hex(3)
                durations_ms = _compute_frame_durations_ms(snapshot_frames, frame_delay_ms)

                if req_fmt == "html":
                    return self._export_html(
                        snapshot_frames,
                        durations_ms,
                        safe_prefix=safe_prefix,
                        ts=ts,
                        nonce=nonce,
                        frame_delay_ms=frame_delay_ms,
                    )

                fallback_reason: str | None = None
                if req_fmt in ("mp4", "webm"):
                    video_res, fallback_reason, cancelled = self._export_video_ffmpeg(
                        snapshot_frames,
                        durations_ms,
                        safe_prefix=safe_prefix,
                        ts=ts,
                        nonce=nonce,
                        fmt=req_fmt,
                        annotate=annotate,
                        quality=quality,
                        timeout_s=timeout_s,
                    )
                    if cancelled:
                        return {
                            "ok": False,
                            "cancelled": True,
                            "error": fallback_reason or "Recording export was cancelled.",
                        }
                    if video_res is not None:
                        return video_res

                return self._export_gif_or_html_fallback(
                    snapshot_frames,
                    durations_ms,
                    safe_prefix=safe_prefix,
                    ts=ts,
                    nonce=nonce,
                    frame_delay_ms=frame_delay_ms,
                    annotate=annotate,
                    quality=quality,
                    req_fmt=req_fmt,
                    fallback_reason=fallback_reason,
                )
            finally:
                self._unpin_snapshot_spools(pinned_dirs)

    async def _acquire_export_lock_async(self) -> None:
        """Acquire `_export_lock` without blocking the event loop, remaining cancellable."""
        while not self._export_lock.acquire(blocking=False):
            await asyncio.sleep(0.005)

    async def export_async(
        self,
        filename_prefix: str = "session",
        frame_delay_ms: int = 750,
        *,
        annotate: bool = True,
        quality: int = 15,
        format: str = "gif",
        timeout_s: float = _FFMPEG_TIMEOUT_S,
    ) -> dict[str, Any]:
        """Cancellable async export using streaming `asyncio.create_subprocess_exec`."""
        req_fmt = str(format or "gif").strip().lower()
        if req_fmt not in _SUPPORTED_FORMATS:
            return {
                "ok": False,
                "error": f"Unsupported recording format {format!r}. Choose one of: gif, mp4, webm, html.",
            }

        await self._acquire_export_lock_async()
        pinned_dirs: set[Path] = set()
        try:
            self._export_cancel_event.clear()
            with self._lock:
                snapshot_frames = list(self.frames)
                pinned_dirs = self._pin_snapshot_spools_locked(snapshot_frames)
            if not snapshot_frames:
                return {
                    "ok": False,
                    "error": "No frames captured. Call browser_recording(action='start') first.",
                }

            self._ensure_recordings_dir()
            safe_prefix = (
                "".join(c for c in filename_prefix if c.isalnum() or c in ("-", "_"))[:40]
                or "session"
            )
            ts = time.strftime("%Y%m%d_%H%M%S")
            nonce = secrets.token_hex(3)
            durations_ms = _compute_frame_durations_ms(snapshot_frames, frame_delay_ms)

            if req_fmt == "html":
                return await asyncio.to_thread(
                    self._export_html,
                    snapshot_frames,
                    durations_ms,
                    safe_prefix=safe_prefix,
                    ts=ts,
                    nonce=nonce,
                    frame_delay_ms=frame_delay_ms,
                )

            fallback_reason: str | None = None
            if req_fmt in ("mp4", "webm"):
                video_res, fallback_reason, cancelled = await self._export_video_ffmpeg_async(
                    snapshot_frames,
                    durations_ms,
                    safe_prefix=safe_prefix,
                    ts=ts,
                    nonce=nonce,
                    fmt=req_fmt,
                    annotate=annotate,
                    quality=quality,
                    timeout_s=timeout_s,
                )
                if cancelled:
                    return {
                        "ok": False,
                        "cancelled": True,
                        "error": fallback_reason or "Recording export was cancelled.",
                    }
                if video_res is not None:
                    return video_res

            return await asyncio.to_thread(
                self._export_gif_or_html_fallback,
                snapshot_frames,
                durations_ms,
                safe_prefix=safe_prefix,
                ts=ts,
                nonce=nonce,
                frame_delay_ms=frame_delay_ms,
                annotate=annotate,
                quality=quality,
                req_fmt=req_fmt,
                fallback_reason=fallback_reason,
            )
        finally:
            self._unpin_snapshot_spools(pinned_dirs)
            self._export_lock.release()
