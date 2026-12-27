"""Recording control, audit log, diagnostics report, and model refresh WebSocket routes."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from hub.agent_runner import discover_agy_models
from hub.tool_registry import clamp_int

if TYPE_CHECKING:
    from fastapi import WebSocket

    from hub.server import HubState


async def handle_recording_control(state: HubState, websocket: WebSocket, data: dict[str, Any]) -> None:
    del websocket
    rec_action = str(data.get("action") or "status").strip().lower()
    if rec_action not in ("start", "stop", "export", "clear", "status", "list"):
        raise ValueError(f"Unsupported recording_control action: {rec_action!r}")
    if rec_action == "start":
        state.recorder.start(clear_previous=bool(data.get("clear", True)))
        state.record_audit(
            source="sidepanel",
            tool="recording_control",
            origin="local",
            decision="allowed",
            ok=True,
            detail="start",
        )
        await state.broadcast_recording_state(include_recordings=True)
    elif rec_action == "stop":
        state.recorder.stop()
        state.record_audit(
            source="sidepanel",
            tool="recording_control",
            origin="local",
            decision="allowed",
            ok=True,
            detail="stop",
        )
        await state.broadcast_recording_state(include_recordings=True)
    elif rec_action == "clear":
        state.recorder.clear()
        state.record_audit(
            source="sidepanel",
            tool="recording_control",
            origin="local",
            decision="allowed",
            ok=True,
            detail="clear",
        )
        await state.broadcast_recording_state(include_recordings=True)
    elif rec_action in ("status", "list"):
        await state.broadcast_recording_state(include_recordings=True)
    elif rec_action == "export":
        rec_format = str(data.get("format") or "gif").strip().lower()
        if rec_format not in ("gif", "mp4", "webm", "html"):
            raise ValueError(f"Unsupported recording export format: {rec_format!r}")
        prefix = str(data.get("filename_prefix") or "session")
        annotate = bool(data.get("annotate", True))
        delay_ms = clamp_int(data.get("frame_delay_ms", 750), 150, 5000, 750)
        quality = clamp_int(data.get("quality", 15), 1, 30, 15)

        async def _run_export(
            _prefix: str = prefix,
            _delay: int = delay_ms,
            _annotate: bool = annotate,
            _quality: int = quality,
            _fmt: str = rec_format,
        ) -> None:
            async with state._recording_export_lock:
                exp = await state.recorder.export_async(
                    filename_prefix=_prefix,
                    frame_delay_ms=_delay,
                    annotate=_annotate,
                    quality=_quality,
                    format=_fmt,
                )
            state.record_audit(
                source="sidepanel",
                tool="recording_control",
                origin="local",
                decision="allowed" if exp.get("ok") else "error",
                ok=bool(exp.get("ok")),
                detail=str(exp.get("error") or f"export:{exp.get('format', _fmt)}"),
            )
            await state.broadcast_recording_state(last_export=exp, include_recordings=True)

        state._spawn_bg(_run_export())


async def handle_get_audit(state: HubState, websocket: WebSocket, data: dict[str, Any]) -> None:
    del data
    await websocket.send_json(
        {
            "type": "audit_log",
            "entries": state._audit_ring[-100:],
            "diagnostics": state.telemetry.get_diagnostics_snapshot(),
        }
    )


async def handle_get_diagnostics(state: HubState, websocket: WebSocket, data: dict[str, Any]) -> None:
    del data
    await websocket.send_json(
        {
            "type": "diagnostics_report",
            "diagnostics": state.telemetry.get_diagnostics_snapshot(),
            "audit": state._audit_ring[-100:],
        }
    )


async def handle_refresh_models(state: HubState, websocket: WebSocket, data: dict[str, Any]) -> None:
    del websocket, data
    cfg = state.config
    if not state._refreshing_models:
        state._refreshing_models = True

        async def _refresh_models_bg() -> None:
            try:
                cached = state.runners.cached_models()
                if cached:
                    models = cached
                else:
                    models = await discover_agy_models(cfg.agy_binary, app_data_dir=cfg.agy_app_data_dir)
                state._models = models
                await state.broadcast_to_ui({"type": "models", "models": models})
            finally:
                state._refreshing_models = False

        state._spawn_bg(_refresh_models_bg())
