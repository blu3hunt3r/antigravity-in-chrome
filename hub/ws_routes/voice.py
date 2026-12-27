"""Voice prewarm, model download, and transcription WebSocket routes."""

from __future__ import annotations

import asyncio
import logging
import time
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from fastapi import WebSocket

    from hub.server import HubState

logger = logging.getLogger(__name__)


async def handle_voice_prewarm(state: HubState, websocket: WebSocket, data: dict[str, Any]) -> None:
    del websocket, data
    state._spawn_bg(state.voice.prewarm())


async def handle_voice_model_download(state: HubState, websocket: WebSocket, data: dict[str, Any]) -> None:
    del data

    # The user agreed in the side panel to the one-time speech model download (E5)
    async def _download_voice_model(_ws: WebSocket = websocket) -> None:
        info = state.voice.model_info()
        try:
            await _ws.send_json({"type": "voice_model_status", "state": "downloading", **info})
        except Exception as send_exc:
            logger.debug("Not downloading the speech model: the panel's socket closed: %r", send_exc)
            return
        started = time.monotonic()
        res = await state.voice.download_model()
        state.record_audit(
            source="sidepanel",
            tool="voice_model_download",
            origin=str(info.get("repo") or ""),
            decision="allowed" if res.get("ok") else "error",
            ok=bool(res.get("ok")),
            duration_ms=int((time.monotonic() - started) * 1000),
            detail=str(res.get("error") or info.get("model") or ""),
        )
        frame: dict[str, Any] = {
            "type": "voice_model_status",
            "state": "ready" if res.get("ok") else "error",
            **info,
        }
        for key in ("code", "error"):
            if res.get(key):
                frame[key] = res[key]
        try:
            await _ws.send_json(frame)
        except Exception as send_exc:
            logger.debug("Could not send voice_model_status %s: %r", frame["state"], send_exc)

    state._spawn_bg(_download_voice_model())


async def handle_voice_transcribe(state: HubState, websocket: WebSocket, data: dict[str, Any]) -> None:
    # Read timeout from `hub.ws_handler` at call time so test monkeypatches apply.
    import hub.ws_handler as ws_handler

    req_id = str(data.get("request_id") or "")
    audio_b64 = str(data.get("audio_base64") or "")
    mime = str(data.get("mime_type") or "audio/webm")
    is_partial = bool(data.get("partial", False))

    async def _run_voice(
        _ws: WebSocket = websocket,
        _rid: str = req_id,
        _b64: str = audio_b64,
        _mime: str = mime,
        _partial: bool = is_partial,
    ) -> None:
        timeout_s = ws_handler.VOICE_TRANSCRIBE_TIMEOUT_S
        try:
            # One timeout for Hub and side panel (E5): the panel waits longer than this
            res = await asyncio.wait_for(
                state.voice.transcribe_base64(_b64, mime_type=_mime, partial=_partial),
                timeout=timeout_s,
            )
        except asyncio.TimeoutError:
            res = {
                "ok": False,
                "code": "voice_timeout",
                "error": f"Voice transcription timed out after {int(timeout_s)}s",
            }
        if not _partial:
            diag_detail = (
                f"secs={res.get('audio_secs', 0)} peak={res.get('peak', 0)} "
                f"vad={res.get('vad_secs', 0)} chars={len(str(res.get('text', '')))}"
                if res.get("ok")
                else str(res.get("error") or "")
            )
            state.telemetry.record_hub_tool(
                source="sidepanel",
                tool="voice_transcribe",
                origin="local",
                decision="allowed" if res.get("ok") else "error",
                ok=bool(res.get("ok")),
                duration_ms=int(res.get("duration_ms") or 0),
                error="" if res.get("ok") else diag_detail,
                args={"voice_meta": diag_detail},
            )
            state.record_audit(
                source="sidepanel",
                tool="voice_transcribe",
                origin="local",
                decision="silent" if res.get("silent_input") else ("allowed" if res.get("ok") else "error"),
                ok=bool(res.get("ok")),
                duration_ms=int(res.get("duration_ms") or 0),
                detail=diag_detail,
            )
        try:
            await _ws.send_json(
                {
                    "type": "voice_transcript",
                    "request_id": _rid,
                    "partial": _partial,
                    **res,
                }
            )
        except Exception as send_exc:
            logger.debug(
                "Could not deliver voice_transcript (request_id=%s); client socket is gone: %r",
                _rid,
                send_exc,
            )

    state._spawn_bg(_run_voice())
