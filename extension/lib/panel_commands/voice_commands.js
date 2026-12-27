/**
 * Side Panel local voice dictation commands: `voice_prewarm`, `voice_model_download`, `voice_transcribe`.
 */

import { VOICE_ROUTE_TTL_MS } from "../voice_timeouts.js";
import {
  buildVoiceModelDownload,
  buildVoicePrewarm,
  buildVoiceTranscribe,
} from "./outbound.js";

export function handleVoicePrewarm(ctx) {
  ctx.hub.send(buildVoicePrewarm());
}

export function handleVoiceModelDownload(ctx, pctx) {
  // The user agreed to the one-time speech model download (E5)
  if (!ctx.hub.send(buildVoiceModelDownload())) {
    pctx.port.postMessage({
      type: "voice_model_status",
      state: "error",
      error: "Not connected to Local Hub. Start Hub to download the speech model.",
    });
  }
}

export function handleVoiceTranscribe(ctx, pctx, msg) {
  const { state, hub } = ctx;
  const { port } = pctx;
  const reqId = String(msg.request_id || "");
  if (reqId) {
    const prev = state.pendingVoicePorts.get(reqId);
    if (prev?.timer) clearTimeout(prev.timer);
    // Outlives the side panel's own wait, which outlives the Hub's (lib/voice_timeouts.js)
    const timer = setTimeout(() => {
      state.pendingVoicePorts.delete(reqId);
    }, VOICE_ROUTE_TTL_MS);
    state.pendingVoicePorts.set(reqId, { port, timer });
  }
  const sent = hub.send(
    buildVoiceTranscribe({
      requestId: reqId,
      audioBase64: msg.audio_base64 || "",
      mimeType: msg.mime_type || "audio/webm",
      partial: Boolean(msg.partial),
    })
  );
  if (!sent) {
    if (reqId) {
      const entry = state.pendingVoicePorts.get(reqId);
      if (entry?.timer) clearTimeout(entry.timer);
      state.pendingVoicePorts.delete(reqId);
    }
    const tooLarge = Boolean(hub.authenticated);
    port.postMessage({
      type: "voice_transcript",
      request_id: reqId,
      partial: Boolean(msg.partial),
      ok: false,
      code: tooLarge ? "voice_too_large" : "hub_disconnected",
      error: tooLarge
        ? "Recording too long — audio exceeded the Hub message size limit. Try a shorter clip."
        : "Not connected to Local Hub. Start Hub to use local voice dictation.",
    });
  }
}

export const VOICE_COMMAND_HANDLERS = {
  voice_prewarm: handleVoicePrewarm,
  voice_model_download: handleVoiceModelDownload,
  voice_transcribe: handleVoiceTranscribe,
};
