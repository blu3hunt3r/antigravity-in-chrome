"""v2-Wave 3 Part B tests: Disk-backed spooling & constant-RAM streaming ffmpeg SessionRecorder."""

from __future__ import annotations

import asyncio
import base64
import io
import os
import shutil
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from PIL import Image

import hub.recorder as recorder_mod
from hub.recorder import (
    RecordedFrame,
    SessionRecorder,
    _compute_frame_durations_ms,
    _duration_slots_for_fps,
    _find_ffmpeg,
    _measure_canvas_size,
)


def _jpeg_b64(size: tuple[int, int] = (96, 64), color: tuple[int, int, int] = (40, 120, 210)) -> str:
    buf = io.BytesIO()
    Image.new("RGB", size, color=color).save(buf, format="JPEG", quality=85)
    return base64.b64encode(buf.getvalue()).decode("ascii")


def _png_b64(size: tuple[int, int] = (95, 63), color: tuple[int, int, int] = (200, 80, 40)) -> str:
    buf = io.BytesIO()
    Image.new("RGB", size, color=color).save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode("ascii")


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _write_fake_ffmpeg_script(path: Path, body: str) -> str:
    script = f"#!{sys.executable}\n{body}\n"
    path.write_text(script, encoding="utf-8")
    os.chmod(path, 0o700)
    return str(path)


def _ffprobe_duration_and_dims(video_path: Path) -> tuple[float, int, int] | None:
    ffprobe = shutil.which("ffprobe")
    if not ffprobe:
        for candidate in ("/opt/homebrew/bin/ffprobe", "/usr/local/bin/ffprobe"):
            if Path(candidate).is_file():
                ffprobe = candidate
                break
    if not ffprobe:
        return None
    proc = subprocess.run(
        [
            ffprobe,
            "-v",
            "error",
            "-show_entries",
            "format=duration:stream=width,height",
            "-of",
            "default=noprint_wrappers=1",
            str(video_path),
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        return None
    kv: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()
    return float(kv["duration"]), int(kv["width"]), int(kv["height"])


# ---------------------------------------------------------------------------------------------
# Test 1: Disk-Backed Frame Spooling, Permissions, Lazy Read, Eviction, Clear/Close & Stale Sweep
# ---------------------------------------------------------------------------------------------


@pytest.mark.unit
async def test_disk_backed_spooling_permissions_eviction_cleanup_and_stale_sweep(tmp_path: Path) -> None:
    recs_dir = tmp_path / "recs"

    # Pre-seed an orphaned stale (>24h) spool dir and a recent (<24h) spool dir before __init__
    stale_dir = recs_dir / ".spool" / "orphan_stale_old"
    fresh_dir = recs_dir / ".spool" / "orphan_recent_live"
    stale_dir.mkdir(parents=True)
    fresh_dir.mkdir(parents=True)
    (stale_dir / "old_frame.jpg").write_bytes(b"stale")
    (fresh_dir / "new_frame.jpg").write_bytes(b"fresh")
    old_ts = time.time() - (25 * 3600)
    os.utime(stale_dir, (old_ts, old_ts))

    rec = SessionRecorder(recordings_dir=recs_dir, max_frames=3, max_buffer_bytes=10 * 1024 * 1024)
    # __init__ sweeps >24h orphan spools and preserves recent ones
    assert not stale_dir.exists()
    assert fresh_dir.exists()
    # Spool dir for this recorder is created lazily (not yet created before start())
    assert not rec._spool_dir.exists()

    rec.start()
    assert rec._spool_dir.is_dir()
    assert (recs_dir.stat().st_mode & 0o777) == 0o700
    assert ((recs_dir / ".spool").stat().st_mode & 0o777) == 0o700
    assert (rec._spool_dir.stat().st_mode & 0o777) == 0o700

    b64_a = _jpeg_b64((80, 60), (20, 90, 200))
    raw_a = base64.b64decode(b64_a)
    rec.add_frame("browser_navigate", "https://example.com/1", b64_a, label="Step 1", ts_ms=1000)
    assert len(rec.frames) == 1
    f0 = rec.frames[0]
    assert isinstance(f0, RecordedFrame)
    assert f0.frame_path is not None and f0.frame_path.is_file()
    assert f0.frame_path.parent == rec._spool_dir
    assert (f0.frame_path.stat().st_mode & 0o777) == 0o600
    assert f0.byte_size == len(raw_a) == f0.frame_path.stat().st_size
    # Heap base64 is dropped immediately!
    assert f0._image_base64 == ""
    # Lazy read works seamlessly WITHOUT caching base64 back into heap RAM!
    assert f0.read_bytes() == raw_a
    assert f0.image_base64 == b64_a
    assert f0._image_base64 == ""

    # Eviction via max_frames immediately deletes evicted spool files from disk
    f0_path = f0.frame_path
    rec.add_frame("click", "https://example.com/2", _jpeg_b64((80, 60), (200, 80, 20)), ts_ms=1500)
    f1_path = rec.frames[1].frame_path
    rec.add_frame("click", "https://example.com/3", _jpeg_b64((80, 60), (40, 180, 60)), ts_ms=2000)
    rec.add_frame("click", "https://example.com/4", _jpeg_b64((80, 60), (160, 40, 160)), ts_ms=2500)
    assert len(rec.frames) == 3
    assert not f0_path.exists(), "evicted frame spool file must be unlinked immediately"
    assert f1_path is not None and f1_path.exists()
    assert len(list(rec._spool_dir.iterdir())) == 3

    # Eviction via max_buffer_bytes immediately deletes evicted spool files
    rec_cap = SessionRecorder(recordings_dir=tmp_path / "cap_recs", max_frames=20, max_buffer_bytes=1024)
    rec_cap.start()
    paths_seen: list[Path] = []
    for i in range(5):
        rec_cap.add_frame(f"s_{i}", "https://example.com/", "A" * 400, ts_ms=1000 + i * 500)
        assert rec_cap.frames[-1].frame_path is not None
        assert rec_cap.frames[-1]._image_base64 == ""
        paths_seen.append(rec_cap.frames[-1].frame_path)
    assert [f.action for f in rec_cap.frames] == ["s_3", "s_4"]
    for evicted_p in paths_seen[:3]:
        assert not evicted_p.exists()
    for kept_p in paths_seen[3:]:
        assert kept_p.exists()
    rec_cap.close()
    assert not rec_cap._spool_dir.exists()

    # clear() wipes spool dir cleanly and subsequent add_frame recreates it lazily
    spool_before_clear = rec._spool_dir
    rec.clear()
    assert len(rec.frames) == 0
    assert not spool_before_clear.exists()

    rec.add_frame("after_clear", "https://example.com/5", _png_b64(), mime_type="image/png", ts_ms=3000)
    assert len(rec.frames) == 1
    assert rec.frames[0].frame_path is not None and rec.frames[0].frame_path.suffix == ".png"
    assert rec.frames[0].frame_path.exists()
    first_after_clear_path = rec.frames[0].frame_path

    # start(clear_previous=True) wipes previous spool files
    rec.start(clear_previous=True)
    assert len(rec.frames) == 0
    assert not first_after_clear_path.exists()
    assert rec._spool_dir.is_dir()

    # aclose() stops recording and wipes spool dir
    rec.add_frame("before_aclose", "https://example.com/6", b64_a, ts_ms=4000)
    spool_before_aclose = rec._spool_dir
    assert len(list(spool_before_aclose.iterdir())) == 1
    await rec.aclose()
    assert rec.active is False
    assert len(rec.frames) == 0
    assert not spool_before_aclose.exists()


# ---------------------------------------------------------------------------------------------
# Test 2: Streaming Real ffmpeg MP4 & WebM Export (Sync & Async, Real ts_ms Pacing, Zero Temp PNGs)
# ---------------------------------------------------------------------------------------------


@pytest.mark.unit
async def test_streaming_ffmpeg_mp4_and_webm_export_real_pacing_and_zero_temp_pngs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if _find_ffmpeg() is None:
        pytest.skip("ffmpeg not installed in test environment")

    recs_dir = tmp_path / "recs"
    rec = SessionRecorder(recordings_dir=recs_dir)
    rec.start()
    # Odd and mixed dimensions test header-only even-dimension canvas calculation & letterboxing!
    rec.add_frame(
        "browser_navigate",
        "https://example.com/",
        _jpeg_b64((95, 63), (30, 100, 200)),
        label="Open Home",
        ts_ms=1000,
    )
    rec.add_frame(
        "browser_click_ref",
        "https://example.com/go",
        _jpeg_b64((71, 49), (200, 100, 30)),
        label="Click Launch",
        click_point=(35, 24),
        viewport=(71, 49),
        ts_ms=1500,  # +500 ms -> 5 slots @ 10 fps
    )
    rec.add_frame(
        "browser_scroll",
        "https://example.com/go",
        _jpeg_b64((95, 63), (40, 180, 90)),
        label="Scroll results",
        ts_ms=3500,  # +2000 ms -> 20 slots @ 10 fps; final hold -> 1200 ms -> 12 slots
    )

    assert _measure_canvas_size(rec.frames, even_dimensions=True) == (96, 64)
    assert _compute_frame_durations_ms(rec.frames) == [500, 2000, 1200]
    assert _duration_slots_for_fps([500, 2000, 1200], fps=10) == [5, 20, 12]

    # Ensure full-list materializer `_render_rgb_frames` is NEVER called during streaming ffmpeg export
    def _forbid_full_list(*_a: Any, **_kw: Any) -> list[Any]:
        raise AssertionError("Streaming ffmpeg export must not materialize full _render_rgb_frames list!")

    monkeypatch.setattr(recorder_mod, "_render_rgb_frames", _forbid_full_list)

    # 1. Sync streaming MP4 & WebM
    mp4_sync = rec.export(filename_prefix="stream_sync", format="mp4", annotate=True)
    assert mp4_sync["ok"] is True, mp4_sync
    assert mp4_sync["format"] == "mp4"
    assert mp4_sync["frames"] == 3 and mp4_sync["durations_ms"] == [500, 2000, 1200]
    mp4_path = Path(mp4_sync["path"])
    assert mp4_path.exists() and (mp4_path.stat().st_mode & 0o777) == 0o600
    assert b"ftyp" in mp4_path.read_bytes()[:32]

    webm_sync = rec.export(filename_prefix="stream_sync", format="webm", annotate=True)
    assert webm_sync["ok"] is True, webm_sync
    assert webm_sync["format"] == "webm"
    webm_path = Path(webm_sync["path"])
    assert webm_path.exists() and (webm_path.stat().st_mode & 0o777) == 0o600
    assert webm_path.read_bytes().startswith(b"\x1a\x45\xdf\xa3")

    # 2. Async streaming MP4 & WebM
    mp4_async = await rec.export_async(filename_prefix="stream_async", format="mp4", annotate=True)
    assert mp4_async["ok"] is True, mp4_async
    assert mp4_async["format"] == "mp4"
    mp4_async_path = Path(mp4_async["path"])
    assert mp4_async_path.exists() and (mp4_async_path.stat().st_mode & 0o777) == 0o600
    assert b"ftyp" in mp4_async_path.read_bytes()[:32]

    webm_async = await rec.export_async(filename_prefix="stream_async", format="webm", annotate=False)
    assert webm_async["ok"] is True, webm_async
    assert webm_async["format"] == "webm"
    webm_async_path = Path(webm_async["path"])
    assert webm_async_path.exists() and (webm_async_path.stat().st_mode & 0o777) == 0o600
    assert webm_async_path.read_bytes().startswith(b"\x1a\x45\xdf\xa3")

    # 3. Verify real ts_ms pacing (~3.70s) and even dimensions via ffprobe if installed
    for vp in (mp4_path, webm_path, mp4_async_path, webm_async_path):
        probe = _ffprobe_duration_and_dims(vp)
        if probe is not None:
            dur, w, h = probe
            assert 3.4 <= dur <= 4.0, f"{vp.name}: unexpected duration {dur}s"
            assert (w, h) == (96, 64), f"{vp.name}: unexpected dims {(w, h)}"

    # 4. Verify ZERO leftover temp PNGs, ffconcat manifests, or temp dirs/files
    all_entries = [p for p in recs_dir.rglob("*") if ".spool" not in p.parts]
    assert not any(p.suffix.lower() == ".png" for p in all_entries)
    assert not any(p.suffix.lower() == ".ffconcat" for p in all_entries)
    assert not any(p.name.startswith(".rec_tmp_") or ".tmp" in p.name for p in all_entries)
    rec.close()


# ---------------------------------------------------------------------------------------------
# Test 3: Cancellable export_async() & cancel_export() Terminate ffmpeg With 0 Orphans
# ---------------------------------------------------------------------------------------------


@pytest.mark.unit
async def test_export_async_cancellation_and_cancel_export_kill_ffmpeg_with_zero_orphans(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recs_dir = tmp_path / "recs"
    rec = SessionRecorder(recordings_dir=recs_dir)
    rec.start()
    rec.add_frame("step1", "https://example.com/", _jpeg_b64((64, 48)), ts_ms=1000)
    rec.add_frame("step2", "https://example.com/", _jpeg_b64((64, 48), (180, 50, 50)), ts_ms=2000)

    pid_file = tmp_path / "fake_ffmpeg.pid"
    slow_ffmpeg = _write_fake_ffmpeg_script(
        tmp_path / "slow_ffmpeg.py",
        f"""
import os, sys, time
with open({str(pid_file)!r}, "w", encoding="utf-8") as f:
    f.write(str(os.getpid()))
    f.flush()
# Drain stdin slowly / stall like a heavy ffmpeg encode
try:
    while True:
        chunk = sys.stdin.buffer.read(4096)
        if not chunk:
            break
        time.sleep(0.05)
    time.sleep(30.0)
except Exception:
    time.sleep(30.0)
""",
    )
    monkeypatch.setattr(recorder_mod, "_find_ffmpeg", lambda: slow_ffmpeg)

    # 1. Cancel export_async() via asyncio task cancellation
    task = asyncio.create_task(rec.export_async(filename_prefix="cancel_async", format="mp4"))
    deadline = time.monotonic() + 5.0
    while not pid_file.exists() and time.monotonic() < deadline:
        await asyncio.sleep(0.02)
    assert pid_file.exists(), "fake ffmpeg child did not start"
    child_pid = int(pid_file.read_text(encoding="utf-8").strip())
    assert _pid_alive(child_pid)
    assert rec._active_export_proc is not None

    t0 = time.monotonic()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    elapsed = time.monotonic() - t0
    assert elapsed < 2.0, f"cancellation took too long: {elapsed:.2f}s"

    # Child process MUST be terminated and reaped (0 orphans / zombies)
    assert not _pid_alive(child_pid), f"orphan ffmpeg child pid={child_pid} still alive!"
    assert rec._active_export_proc is None
    assert not rec._export_lock.locked()
    assert not any(".tmp" in p.name for p in recs_dir.iterdir() if p.is_file())

    # 2. External cancel_export() during synchronous export() running in a thread
    pid_file.unlink(missing_ok=True)
    sync_result: dict[str, Any] = {}

    def _run_sync() -> None:
        sync_result.update(rec.export(filename_prefix="cancel_sync", format="mp4"))

    worker = threading.Thread(target=_run_sync, daemon=True)
    worker.start()

    deadline = time.monotonic() + 5.0
    while (not pid_file.exists() or rec._active_export_proc is None) and time.monotonic() < deadline:
        await asyncio.sleep(0.02)
    assert pid_file.exists()
    sync_pid = int(pid_file.read_text(encoding="utf-8").strip())
    assert _pid_alive(sync_pid)

    signalled = rec.cancel_export()
    assert signalled is True
    worker.join(timeout=3.0)
    assert not worker.is_alive()
    assert sync_result.get("ok") is False
    assert sync_result.get("cancelled") is True
    assert not _pid_alive(sync_pid), f"orphan sync ffmpeg pid={sync_pid} still alive!"
    assert rec._active_export_proc is None
    assert not rec._export_lock.locked()
    assert not any(".tmp" in p.name for p in recs_dir.iterdir() if p.is_file())
    rec.close()


# ---------------------------------------------------------------------------------------------
# Test 4: Missing / Failing / Timed-Out ffmpeg Falls Back Cleanly to GIF89a With Real Durations
# ---------------------------------------------------------------------------------------------


@pytest.mark.unit
async def test_ffmpeg_missing_failing_and_timeout_fallback_to_gif89a_with_real_durations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recs_dir = tmp_path / "recs"
    rec = SessionRecorder(recordings_dir=recs_dir)
    rec.start()
    rec.add_frame("open", "https://example.com/", _jpeg_b64((95, 63), (30, 100, 200)), label="Open", ts_ms=1000)
    rec.add_frame("click", "https://example.com/", _jpeg_b64((95, 63), (200, 90, 30)), label="Click", ts_ms=1450)
    rec.add_frame("done", "https://example.com/", _jpeg_b64((95, 63), (40, 180, 90)), label="Done", ts_ms=9450)

    def _assert_valid_gif_fallback(res: dict[str, Any], req_fmt: str, reason_substr: str) -> None:
        assert res["ok"] is True, res
        assert res["format"] == "gif"
        assert res["requested_format"] == req_fmt
        assert res["fallback_format"] == "gif"
        assert reason_substr in res["fallback_reason"].lower()
        assert res["durations_ms"] == [450, 2500, 1200]
        p = Path(res["path"])
        assert p.exists() and (p.stat().st_mode & 0o777) == 0o600
        assert p.read_bytes().startswith(b"GIF89a")
        with Image.open(p) as im:
            assert getattr(im, "n_frames", 1) == 3
            im.seek(0)
            assert im.info.get("duration") == 450
            im.seek(1)
            assert im.info.get("duration") == 2500
            im.seek(2)
            assert im.info.get("duration") == 1200

    # A. Missing ffmpeg (sync + async)
    monkeypatch.setattr(recorder_mod, "_find_ffmpeg", lambda: None)
    _assert_valid_gif_fallback(rec.export(filename_prefix="miss_sync", format="mp4"), "mp4", "ffmpeg")
    _assert_valid_gif_fallback(
        await rec.export_async(filename_prefix="miss_async", format="webm"), "webm", "ffmpeg"
    )

    # B. Failing real streaming subprocess (exits non-zero with stderr over Popen / create_subprocess_exec)
    failing_ffmpeg = _write_fake_ffmpeg_script(
        tmp_path / "fail_ffmpeg.py",
        """
import sys
sys.stderr.write("libx264 encoder unavailable\\n")
sys.stderr.flush()
sys.exit(2)
""",
    )
    monkeypatch.setattr(recorder_mod, "_find_ffmpeg", lambda: failing_ffmpeg)
    _assert_valid_gif_fallback(
        rec.export(filename_prefix="fail_sync", format="mp4"), "mp4", "encoder unavailable"
    )
    _assert_valid_gif_fallback(
        await rec.export_async(filename_prefix="fail_async", format="webm"), "webm", "encoder unavailable"
    )

    # C. Timed-out streaming subprocess terminates child cleanly and falls back to GIF89a
    pid_file = tmp_path / "hang_ffmpeg.pid"
    hanging_ffmpeg = _write_fake_ffmpeg_script(
        tmp_path / "hang_ffmpeg.py",
        f"""
import os, time
with open({str(pid_file)!r}, "w", encoding="utf-8") as f:
    f.write(str(os.getpid()))
    f.flush()
time.sleep(30.0)
""",
    )
    monkeypatch.setattr(recorder_mod, "_find_ffmpeg", lambda: hanging_ffmpeg)
    res_to_sync = rec.export(filename_prefix="to_sync", format="mp4", timeout_s=0.35)
    _assert_valid_gif_fallback(res_to_sync, "mp4", "timed out")
    assert not _pid_alive(int(pid_file.read_text(encoding="utf-8").strip()))

    pid_file.unlink(missing_ok=True)
    res_to_async = await rec.export_async(filename_prefix="to_async", format="mp4", timeout_s=0.35)
    _assert_valid_gif_fallback(res_to_async, "mp4", "timed out")
    assert not _pid_alive(int(pid_file.read_text(encoding="utf-8").strip()))

    assert not any(".tmp" in p.name for p in recs_dir.iterdir() if p.is_file())
    rec.close()


# ---------------------------------------------------------------------------------------------
# Test 5: Concurrent export() & export_async() Serialization + Clear-During-Export Spool Safety
# ---------------------------------------------------------------------------------------------


@pytest.mark.unit
async def test_concurrent_exports_serialize_under_export_lock_and_survive_clear(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recs_dir = tmp_path / "recs"
    rec = SessionRecorder(recordings_dir=recs_dir)
    rec.start()
    rec.add_frame("a", "https://example.com/", _jpeg_b64((64, 48), (40, 110, 200)), ts_ms=1000)
    rec.add_frame("b", "https://example.com/", _jpeg_b64((64, 48), (200, 80, 40)), ts_ms=1500)

    # 1. Sync concurrent export() calls strictly serialize via _export_lock
    active = 0
    max_active = 0
    guard = threading.Lock()
    real_iter = recorder_mod._iter_rendered_rgb_frames

    def _tracking_iter(*args: Any, **kwargs: Any) -> Any:
        nonlocal active, max_active
        with guard:
            active += 1
            if active > max_active:
                max_active = active
        time.sleep(0.06)
        try:
            yield from real_iter(*args, **kwargs)
        finally:
            with guard:
                active -= 1

    monkeypatch.setattr(recorder_mod, "_iter_rendered_rgb_frames", _tracking_iter)

    with ThreadPoolExecutor(max_workers=3) as pool:
        futs = [pool.submit(rec.export, filename_prefix=f"sync_{i}", format="gif") for i in range(3)]
        results = [f.result() for f in futs]

    assert all(r["ok"] is True for r in results)
    assert len({r["path"] for r in results}) == 3
    assert max_active == 1

    # 2. Async concurrent export_async() calls strictly serialize via _export_lock without deadlocking loop
    active = 0
    max_active = 0
    async_results = await asyncio.gather(
        rec.export_async(filename_prefix="async_0", format="gif"),
        rec.export_async(filename_prefix="async_1", format="gif"),
        rec.export_async(filename_prefix="async_2", format="gif"),
    )
    assert all(r["ok"] is True for r in async_results)
    assert len({r["path"] for r in async_results}) == 3
    assert max_active == 1

    # 3. Calling clear() mid-export does not break the in-flight export and cleans up retired spool afterward
    started_evt = threading.Event()
    proceed_evt = threading.Event()

    def _paused_iter(*args: Any, **kwargs: Any) -> Any:
        started_evt.set()
        proceed_evt.wait(timeout=3.0)
        yield from real_iter(*args, **kwargs)

    monkeypatch.setattr(recorder_mod, "_iter_rendered_rgb_frames", _paused_iter)
    old_spool_dir = rec._spool_dir
    assert old_spool_dir.is_dir()

    export_task = asyncio.create_task(rec.export_async(filename_prefix="midclear", format="gif"))
    while not started_evt.is_set():
        await asyncio.sleep(0.01)

    # Clear while export is actively reading from old_spool_dir
    rec.clear()
    assert len(rec.frames) == 0
    assert old_spool_dir.is_dir(), "pinned spool dir stays intact until in-flight export finishes"

    proceed_evt.set()
    mid_res = await export_task
    assert mid_res["ok"] is True, mid_res
    assert Path(mid_res["path"]).read_bytes().startswith(b"GIF89a")
    assert not old_spool_dir.exists(), "retired spool dir must be deleted as soon as export finishes"
    rec.close()
