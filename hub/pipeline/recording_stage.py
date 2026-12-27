"""Session recording, annotated action frame capture, and full-resolution screenshot diffing.

Cohesive pipeline stage helpers extracted from `hub/tool_dispatcher.py` with zero circular imports.
"""

from __future__ import annotations

import asyncio
import base64
import inspect
import io
import os
import secrets
import time
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any

from hub.pipeline.invoke_request import build_tool_invoke, resolve_caller, send_tool_invoke
from hub.pipeline.target_stage import (
    _resolve_source_key,
    register_zoom_crop,
    resolve_target_tab,
)
from hub.policy import _matches_any_pattern, extract_host
from hub.sanitizer import redact_secrets, sanitize_single_line
from hub.tool_registry import clamp_int, is_strict_int

if TYPE_CHECKING:
    from hub.server import HubState

_AUTO_RECORD_ACTION_TOOLS = frozenset(
    {
        "browser_navigate",
        "browser_navigate_history",
        "browser_click_ref",
        "browser_click_at",
        "browser_drag",
        "browser_type_text",
        "browser_form_input",
        "browser_select_option",
        "browser_press_key",
        "browser_scroll",
        "browser_hover",
    }
)

# T2: screenshots are "unchanged" only when every pixel matches (within JPEG rounding noise)
_SCREENSHOT_FRAMES_KEPT = 8
_SCREENSHOT_PIXEL_TOLERANCE = 16


async def broadcast_recording_state(
    state: HubState,
    *,
    last_export: dict[str, Any] | None = None,
    include_recordings: bool = False,
) -> dict[str, Any] | None:
    """Broadcast current SessionRecorder state to all connected UI sockets."""
    fn = getattr(state, "broadcast_recording_state", None)
    if callable(fn):
        return await fn(last_export=last_export, include_recordings=include_recordings)
    st = state.recorder.status()
    payload: dict[str, Any] = {
        "type": "recording_state",
        "recording": st["recording"],
        "active": st["active"],
        "frames": st["frames"],
        "ffmpeg_available": st["ffmpeg_available"],
        "last_export": last_export if last_export is not None else st["last_export"],
    }
    if include_recordings:
        payload["recordings"] = state.recorder.list_recordings()
    await state.broadcast_to_ui(payload)
    return payload


_notify_recording_state = broadcast_recording_state


def _is_sensitive_recording_url(state: HubState, url: str | None) -> bool:
    """Recordings never keep frames of sensitive or denied sites (automatic & manual capture)."""
    _, host = extract_host(str(url or "")) if url else ("", "")
    if not host:
        return False
    return _matches_any_pattern(host, state.policy.sensitive_domains) or _matches_any_pattern(
        host, state.policy.denied_domains
    )


def _cached_recording_tab_url(state: HubState, tab_id: int | None) -> str:
    tab_urls = getattr(state, "_tab_urls", None)
    if not isinstance(tab_urls, dict):
        return ""
    tid = tab_id if is_strict_int(tab_id) else getattr(state, "_active_tab_id", None)
    if is_strict_int(tid):
        return str(tab_urls.get(tid) or "")
    return ""


def _sensitive_capture_skipped(state: HubState, url: str | None) -> dict[str, Any]:
    _, host = extract_host(str(url or "")) if url else ("", "")
    return {
        "ok": True,
        "result": {
            "recording": state.recorder.active,
            "frames": len(state.recorder.frames),
            "captured": False,
            "skipped_reason": "sensitive_site",
            "notice": (
                f"No frame was captured: {sanitize_single_line(host, max_len=120)} is a sensitive site, and "
                "recordings never include frames from sensitive sites."
            ),
        },
    }


async def _capture_recording_screenshot(
    state: HubState,
    tab_id: int | None,
    *,
    timeout: float = 6.0,
    source: str | None = None,
    source_key: str | None = None,
) -> tuple[str, str, tuple[int, int] | None, str] | None:
    """Capture a lightweight screenshot for recording, returning (b64, mime, viewport, url) or None."""
    if getattr(state, "stopped_by_user", False) or state.extension_ws is None or not state.recorder.active:
        return None
    cached_url = _cached_recording_tab_url(state, tab_id)
    if cached_url and _is_sensitive_recording_url(state, cached_url):
        return None
    eff_source = source or "mcp"
    caller = resolve_caller(
        state,
        source=eff_source,
        source_key=source_key,
        resolve_scope=(eff_source != "sidepanel"),
    )
    req = build_tool_invoke(
        caller,
        tool="browser_take_screenshot",
        args={"tab_id": tab_id, "quality": 70, "max_width": 960},
        request_id=secrets.token_hex(10),
        inject_session_scope=True,
    )
    try:
        shot_res = await send_tool_invoke(
            state,
            req,
            timeout=timeout,
            source_key=caller.source_key,
            check_stopped=False,
            cancel_on_abort=True,
        )
    except asyncio.CancelledError:
        raise
    except Exception:
        return None
    if getattr(state, "stopped_by_user", False) or not state.recorder.active:
        return None
    if not shot_res.ok or not isinstance(shot_res.result, dict):
        return None
    effective_url = shot_res.current_url or cached_url or ""
    if _is_sensitive_recording_url(state, effective_url):
        return None
    b64 = shot_res.result.get("image_base64")
    if not b64:
        return None
    vp = shot_res.result.get("viewport") or {}
    vp_tuple = (
        (int(vp["css_width"]), int(vp["css_height"]))
        if vp.get("css_width") and vp.get("css_height")
        else None
    )
    mime = str(shot_res.result.get("mime_type") or "image/jpeg")
    return str(b64), mime, vp_tuple, str(effective_url)


def _extract_click_point(result: dict[str, Any] | None) -> tuple[int, int] | None:
    if not isinstance(result, dict):
        return None
    pt = result.get("css_point") or result.get("clicked_css")
    if isinstance(pt, dict) and "x" in pt and "y" in pt:
        try:
            return (int(pt["x"]), int(pt["y"]))
        except (TypeError, ValueError):
            return None
    return None


async def capture_annotated_action_frame(
    state: HubState,
    *,
    tab_id: int | None,
    tool: str,
    args: dict[str, Any],
    result: dict[str, Any],
    url: str,
    label: str | None = None,
    source: str | None = None,
    source_key: str | None = None,
) -> None:
    """Capture a fresh frame annotated with click target ring or drag arrow while recording."""
    shot = await _capture_recording_screenshot(state, tab_id, source=source, source_key=source_key)
    if shot is None:
        return
    b64, mime, vp_tuple, shot_url = shot
    effective_url = shot_url or url
    if _is_sensitive_recording_url(state, effective_url):
        return
    click_pt: tuple[int, int] | None = None
    drag_from: tuple[int, int] | None = None
    drag_to: tuple[int, int] | None = None
    if tool in ("browser_click_ref", "browser_click_at"):
        click_pt = _extract_click_point(result)
    elif tool == "browser_drag":
        frm = result.get("from")
        to = result.get("to")
        if isinstance(frm, dict) and isinstance(to, dict):
            drag_from = (int(frm["x"]), int(frm["y"]))
            drag_to = (int(to["x"]), int(to["y"]))
    if label is not None and label.strip():
        caption = sanitize_single_line(label, max_len=120)
    else:
        raw_res_label = str(result.get("label") or "")
        if raw_res_label.lstrip().startswith("<untrusted_web_content"):
            raw_res_label = ""
        caption = sanitize_single_line(
            str(args.get("action_summary") or "").strip()
            or raw_res_label
            or str(args.get("ref_label") or tool),
            max_len=120,
        )
    await asyncio.to_thread(
        state.recorder.add_frame,
        action=tool,
        url=redact_secrets(effective_url or ""),
        image_base64=b64,
        mime_type=mime,
        label=caption,
        click_point=click_pt,
        drag_from=drag_from,
        drag_to=drag_to,
        viewport=vp_tuple,
    )
    await broadcast_recording_state(state)


def compute_image_dhash(image_base64: str) -> int | None:
    """Compute a 64-bit perceptual difference hash (dHash) of a JPEG/PNG screenshot."""
    if not image_base64:
        return None
    try:
        from PIL import Image  # type: ignore[import-untyped]

        raw = base64.b64decode(image_base64)
        with Image.open(io.BytesIO(raw)) as img:
            gray = img.convert("L").resize((9, 8), Image.Resampling.BILINEAR)
            pixels = list(gray.tobytes())
        bits = 0
        for row in range(8):
            base = row * 9
            for col in range(8):
                bits = (bits << 1) | (1 if pixels[base + col] > pixels[base + col + 1] else 0)
        return bits
    except Exception:
        return None


def screenshots_match(prev_b64: str, new_b64: str, *, tolerance: int = _SCREENSHOT_PIXEL_TOLERANCE) -> bool | None:
    """True only when two screenshots show the same picture, checked at full resolution.

    Identical encoded bytes match at once. Otherwise both frames are decoded and compared pixel by
    pixel: any pixel whose red, green or blue value differs by more than ``tolerance`` (out of 255)
    means the page changed, so a few changed pixels anywhere (one typed letter, a tick in a
    checkbox, a one-line error message) are enough. Different sizes never match. None when a frame
    cannot be decoded.
    """
    if not prev_b64 or not new_b64:
        return None
    try:
        raw_a = base64.b64decode(prev_b64)
        raw_b = base64.b64decode(new_b64)
        if raw_a == raw_b:
            return True
        from PIL import Image, ImageChops  # type: ignore[import-untyped]

        with Image.open(io.BytesIO(raw_a)) as img_a, Image.open(io.BytesIO(raw_b)) as img_b:
            if img_a.size != img_b.size:
                return False
            rgb_a = img_a.convert("RGB")
            rgb_b = img_b.convert("RGB")
        diff = ImageChops.difference(rgb_a, rgb_b)
        return max(high for _low, high in diff.getextrema()) <= tolerance
    except Exception:
        return None


def _save_screenshot_to_disk(state: HubState, sanitized: dict[str, Any]) -> None:
    try:
        shots_dir = state.config.runtime_dir / "screenshots"
        shots_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(shots_dir, 0o700)
        existing_shots = sorted(
            [*shots_dir.glob("shot_*.jpg"), *shots_dir.glob("shot_*.png")],
            key=lambda p: p.name,
        )
        for old_shot in existing_shots[:-49]:
            old_shot.unlink(missing_ok=True)
        ext = "png" if sanitized.get("mime_type") == "image/png" else "jpg"
        shot_path = shots_dir / f"shot_{int(time.time() * 1000)}_{secrets.token_hex(2)}.{ext}"
        raw_bytes = base64.b64decode(sanitized["image_base64"])
        fd = os.open(str(shot_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, raw_bytes)
        finally:
            os.close(fd)
        os.chmod(shot_path, 0o600)
        sanitized["saved_path"] = str(shot_path)
    except Exception:
        pass


async def _handle_recording(
    state: HubState,
    args: dict[str, Any],
    source: str,
    client_session: str | None = None,
    *,
    invoke_fn: Callable[..., Awaitable[dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    rec_action = str(args.get("action", "status"))
    if rec_action == "start":
        res_rec = state.recorder.start(clear_previous=bool(args.get("clear", True)))
        await broadcast_recording_state(state)
        state.record_audit(source=source, tool="browser_recording", origin="local", decision="allowed", ok=True, detail="start")
        return {"ok": True, "result": res_rec}
    if rec_action == "stop":
        res_rec = state.recorder.stop()
        await broadcast_recording_state(state)
        state.record_audit(source=source, tool="browser_recording", origin="local", decision="allowed", ok=True, detail="stop")
        return {"ok": True, "result": res_rec}
    if rec_action == "clear":
        res_rec = state.recorder.clear()
        await broadcast_recording_state(state)
        state.record_audit(source=source, tool="browser_recording", origin="local", decision="allowed", ok=True, detail="clear")
        return {"ok": True, "result": res_rec}
    if rec_action == "export":
        delay_ms = clamp_int(args.get("frame_delay_ms", 750), 150, 5000, 750)
        qual = clamp_int(args.get("quality", 15), 1, 30, 15)
        rec_fmt = str(args.get("format", "gif") or "gif").strip().lower()
        export_lock = getattr(state, "_recording_export_lock", None)
        export_kwargs = dict(
            filename_prefix=str(args.get("filename_prefix", "session")),
            frame_delay_ms=delay_ms,
            annotate=bool(args.get("annotate", True)),
            quality=qual,
            format=rec_fmt,
        )
        export_async_fn = getattr(state.recorder, "export_async", None)
        if export_lock is not None:
            async with export_lock:
                if callable(export_async_fn):
                    exp = await export_async_fn(**export_kwargs)
                else:
                    exp = await asyncio.to_thread(state.recorder.export, **export_kwargs)
        elif callable(export_async_fn):
            exp = await export_async_fn(**export_kwargs)
        else:
            exp = await asyncio.to_thread(state.recorder.export, **export_kwargs)
        await broadcast_recording_state(state, last_export=exp, include_recordings=True)
        state.record_audit(
            source=source,
            tool="browser_recording",
            origin="local",
            decision="allowed" if exp.get("ok") else "error",
            ok=bool(exp.get("ok")),
            detail=str(exp.get("error") or f"export:{exp.get('format', rec_fmt)}"),
        )
        return {"ok": bool(exp.get("ok")), "result": exp, "error": exp.get("error")}
    if rec_action == "capture":
        if not state.recorder.active:
            return {
                "ok": False,
                "error": "Recording is not active. Call browser_recording(action='start') before capturing frames.",
                "result": {
                    "recording": False,
                    "frames": len(state.recorder.frames),
                    "recorded": False,
                },
            }
        if state.extension_ws is None:
            return {"ok": False, "error": "Chrome extension is not connected"}
        # E6: a manual capture goes through the same sensitive-site filter as automatic capture.
        # Check the tab before taking the screenshot, and the page it really showed afterwards.
        cap_tid = args.get("tab_id") if is_strict_int(args.get("tab_id")) else None
        rec_source_key = _resolve_source_key(state, source, client_session)
        _, pre_url, _ = await resolve_target_tab(state, cap_tid, source_key=rec_source_key)
        if _is_sensitive_recording_url(state, pre_url):
            return _sensitive_capture_skipped(state, pre_url)
        invoke = invoke_fn if invoke_fn is not None else state.invoke_browser_tool
        shot_resp = await invoke(
            "browser_take_screenshot",
            {"tab_id": args.get("tab_id"), "quality": 70, "max_width": 960},
            source=source,
            client_session=client_session,
            _skip_auto_record=True,
        )
        if not shot_resp.get("ok"):
            return {
                "ok": False,
                "error": shot_resp.get("error") or "Failed to capture recording frame",
            }
        if _is_sensitive_recording_url(state, shot_resp.get("current_url")):
            return _sensitive_capture_skipped(state, shot_resp.get("current_url"))
        if isinstance(shot_resp.get("result"), dict):
            b64 = shot_resp["result"].get("image_base64")
            vp = shot_resp["result"].get("viewport") or {}
            vp_tuple = (
                (int(vp["css_width"]), int(vp["css_height"]))
                if vp.get("css_width") and vp.get("css_height")
                else None
            )
            if b64:
                await asyncio.to_thread(
                    state.recorder.add_frame,
                    action=str(args.get("label", "capture")),
                    url=shot_resp.get("current_url") or "",
                    image_base64=b64,
                    label=str(args.get("label", "capture")),
                    viewport=vp_tuple,
                )
                await broadcast_recording_state(state)
        return {"ok": True, "result": {"recording": state.recorder.active, "frames": len(state.recorder.frames)}}
    return {"ok": True, "result": {"recording": state.recorder.active, "frames": len(state.recorder.frames)}}


async def maybe_capture_pre_click_shot(
    state: HubState,
    *,
    tool: str,
    args: dict[str, Any],
    pinned_tab_id: int | None,
    current_url: str | None,
    skip_auto_record: bool,
    source: str | None = None,
    source_key: str | None = None,
) -> tuple[str, str, tuple[int, int] | None, str] | None:
    """Capture a pre-click recording frame before executing click actions while recording."""
    if (
        tool in ("browser_click_ref", "browser_click_at")
        and state.recorder.active
        and not skip_auto_record
        and not _is_sensitive_recording_url(state, current_url)
    ):
        pre_tid = (
            pinned_tab_id
            if is_strict_int(pinned_tab_id)
            else (args.get("tab_id") if is_strict_int(args.get("tab_id")) else None)
        )
        return await _capture_recording_screenshot(
            state, pre_tid, timeout=1.5, source=source, source_key=source_key
        )
    return None


async def apply_screenshot_postprocessing(
    state: HubState,
    *,
    tool: str,
    args: dict[str, Any],
    sanitized: Any,
    res_tab_id: int | None,
    res_current_url: str | None,
) -> None:
    """Register zoom crops, flag visually identical consecutive screenshots, and persist optional disk shots."""
    if tool == "browser_zoom_screenshot" and isinstance(sanitized, dict):
        register_zoom_crop(state, sanitized, res_tab_id, res_current_url)

    if (
        tool == "browser_take_screenshot"
        and isinstance(sanitized, dict)
        and sanitized.get("image_base64")
        and not args.get("full_page")
        and not args.get("ref_id")
        and not args.get("selector")
    ):
        # T2: compare with this tab's previous screenshot at full resolution. A 64-bit dHash of a 9x8
        # thumbnail could not see typed text, a ticked box or an inline error message.
        frames = getattr(state, "_last_screenshot_frames", None)
        if frames is None:
            frames = {}
            state._last_screenshot_frames = frames
        tab_key = res_tab_id if res_tab_id is not None else -1
        new_b64 = str(sanitized["image_base64"])
        prev_b64 = frames.pop(tab_key, None)
        frames[tab_key] = new_b64
        while len(frames) > _SCREENSHOT_FRAMES_KEPT:
            frames.pop(next(iter(frames)))
        if prev_b64 is not None and await asyncio.to_thread(screenshots_match, prev_b64, new_b64) is True:
            sanitized["screenshot_unchanged"] = True
            sanitized["unchanged_hint"] = (
                "Frame is visually identical to your previous screenshot. "
                "Change strategy: inspect DOM via browser_read_page(), scroll, or click a different element."
            )

    if (
        tool == "browser_take_screenshot"
        and bool(args.get("save_to_disk"))
        and isinstance(sanitized, dict)
        and sanitized.get("image_base64")
    ):
        await asyncio.to_thread(_save_screenshot_to_disk, state, sanitized)


def _invoke_capture_annotated_coro(
    state: HubState,
    *,
    tab_id: int | None,
    tool: str,
    args: dict[str, Any],
    result: dict[str, Any],
    url: str,
    label: str | None,
    source: str | None,
    source_key: str | None,
) -> Awaitable[None]:
    fn = state._capture_annotated_action_frame
    kwargs: dict[str, Any] = {
        "tab_id": tab_id,
        "tool": tool,
        "args": args,
        "result": result,
        "url": url,
        "label": label,
    }
    try:
        params = inspect.signature(fn).parameters
        has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        if source is not None and (has_varkw or "source" in params):
            kwargs["source"] = source
        if source_key is not None and (has_varkw or "source_key" in params):
            kwargs["source_key"] = source_key
    except (TypeError, ValueError):
        pass
    return fn(**kwargs)


async def maybe_record_post_action(
    state: HubState,
    *,
    tool: str,
    args: dict[str, Any],
    sanitized: Any,
    raw_res_dict: dict[str, Any],
    raw_action_label: str,
    res_tab_id: int | None,
    final_url: str | None,
    final_host: str,
    pre_click_shot: tuple[str, str, tuple[int, int] | None, str] | None,
    skip_auto_record: bool,
    source: str | None = None,
    source_key: str | None = None,
) -> None:
    """Append or schedule an annotated post-action recording frame when session recording is active."""
    is_final_sensitive = _is_sensitive_recording_url(state, final_url)
    if not (
        state.recorder.active
        and not skip_auto_record
        and not is_final_sensitive
        and isinstance(sanitized, dict)
    ):
        return

    rec_tab_id = res_tab_id if is_strict_int(res_tab_id) else args.get("tab_id")
    if tool in ("browser_take_screenshot", "browser_zoom_screenshot") and sanitized.get("image_base64"):
        vp = sanitized.get("viewport") or {}
        vp_tuple = (
            (int(vp["css_width"]), int(vp["css_height"]))
            if vp.get("css_width") and vp.get("css_height")
            else None
        )
        await asyncio.to_thread(
            state.recorder.add_frame,
            action=tool,
            url=redact_secrets(final_url or ""),
            image_base64=sanitized["image_base64"],
            mime_type=sanitized.get("mime_type", "image/jpeg"),
            label=sanitize_single_line(str(args.get("action_summary") or tool), max_len=120),
            viewport=vp_tuple,
        )
        await broadcast_recording_state(state)
    elif tool in ("browser_click_ref", "browser_click_at"):
        click_pt = _extract_click_point(sanitized) or _extract_click_point(raw_res_dict)
        if pre_click_shot is not None:
            pre_b64, pre_mime, pre_vp, pre_url = pre_click_shot
            await asyncio.to_thread(
                state.recorder.add_frame,
                action=tool,
                url=redact_secrets(pre_url or final_url or ""),
                image_base64=pre_b64,
                mime_type=pre_mime,
                label=raw_action_label,
                click_point=click_pt,
                viewport=pre_vp,
            )
            await broadcast_recording_state(state)
            if pre_url and final_url and pre_url != final_url:
                post_rec_task = state._spawn_bg(
                    _invoke_capture_annotated_coro(
                        state,
                        tab_id=rec_tab_id,
                        tool="browser_navigate",
                        args=args,
                        result=sanitized,
                        url=redact_secrets(final_url),
                        label=f"Loaded {final_host or final_url[:60]}",
                        source=source,
                        source_key=source_key,
                    )
                )
                if getattr(state, "_sync_record_capture", False):
                    await post_rec_task
                else:
                    for _ in range(3):
                        if post_rec_task.done():
                            break
                        await asyncio.sleep(0)
        else:
            post_rec_task = state._spawn_bg(
                _invoke_capture_annotated_coro(
                    state,
                    tab_id=rec_tab_id,
                    tool=tool,
                    args=args,
                    result=sanitized,
                    url=redact_secrets(final_url or ""),
                    label=raw_action_label,
                    source=source,
                    source_key=source_key,
                )
            )
            if getattr(state, "_sync_record_capture", False):
                await post_rec_task
            else:
                for _ in range(3):
                    if post_rec_task.done():
                        break
                    await asyncio.sleep(0)
    elif tool in _AUTO_RECORD_ACTION_TOOLS:
        post_rec_task = state._spawn_bg(
            _invoke_capture_annotated_coro(
                state,
                tab_id=rec_tab_id,
                tool=tool,
                args=args,
                result=sanitized,
                url=redact_secrets(final_url or ""),
                label=raw_action_label,
                source=source,
                source_key=source_key,
            )
        )
        if getattr(state, "_sync_record_capture", False):
            await post_rec_task
        else:
            for _ in range(3):
                if post_rec_task.done():
                    break
                await asyncio.sleep(0)
