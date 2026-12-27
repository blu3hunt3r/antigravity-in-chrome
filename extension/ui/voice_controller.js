/**
 * Local Voice Dictation controller for the Side Panel UI.
 *
 * Captures microphone audio via MediaRecorder -> Local Hub Whisper transcription,
 * drives the live inline equalizer bar, opens the one-shot mic-permission popup on
 * NotAllowedError, enforces a transcription watchdog that outlasts the Hub's own timeout
 * (lib/voice_timeouts.js), asks before the one-time speech model download, and tears down
 * tracks on pagehide.
 */

import { VOICE_PANEL_WATCHDOG_MS } from "../lib/voice_timeouts.js";
import { syncStatusLine } from "./views_renderer.js";

// Keep raw audio safely under 6.5 MB (~8.67 MB base64) so the JSON WebSocket frame stays below Hub's 10 MB cap.
const MAX_VOICE_AUDIO_BYTES = Math.floor(6.5 * 1024 * 1024);
// Cap cumulative partial-transcription blobs to 2 MB (~2.67 MB base64) to avoid multi-MB IPC storms every 1.6s.
const MAX_PARTIAL_AUDIO_BYTES = 2 * 1024 * 1024;
const VOICE_MODEL_DOWNLOAD_WATCHDOG_MS = 300_000;
const PARTIAL_INFLIGHT_TIMEOUT_MS = 8_000;
const POPUP_RETRY_COOLDOWN_MS = 3_000;

function isMacOs() {
  return /Mac|iPhone|iPad|iPod/i.test(
    globalThis.navigator?.platform || globalThis.navigator?.userAgent || ""
  );
}

function isSystemMicDenial(err) {
  return /permission denied by system|system permission/i.test(String(err?.message || ""));
}

function blobToBase64(blob) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onloadend = () => {
      const res = String(reader.result || "");
      const idx = res.indexOf(",");
      resolve(idx >= 0 ? res.slice(idx + 1) : res);
    };
    reader.onerror = () => reject(new Error("Failed to read recorded audio"));
    reader.readAsDataURL(blob);
  });
}

export function createVoiceController({
  els,
  sendToBg,
  autoGrowTextarea,
  showTransientNotice,
  appendMessage,
  onSubmitPrompt,
  getIsTurnRunning,
}) {
  let mediaStream = null;
  let mediaRecorder = null;
  let audioChunks = [];
  let recordedAudioBytes = 0;
  let recordTimer = null;
  let recordStartMs = 0;
  let audioCtx = null;
  let audioAnalyser = null;
  let audioMeterBuf = null;
  let partialTimer = null;
  let partialInFlight = false;
  let partialInFlightTimer = null;
  let lastPartialChunkCount = 0;
  let heardAudioSignal = false;
  let voiceBaseText = "";
  let listening = false;
  let isStartingMic = false;
  let recordingSessionId = 0;
  let transcribing = false;
  let pendingVoiceRequestId = null;
  let voiceTimeoutTimer = null;
  let waitingForMicGrant = false;
  let popupOpenedThisAttempt = false;
  let popupCreateInFlight = false;
  let popupWindowId = null;
  let popupOpenedAtMs = 0;
  let submitAfterVoice = false;
  // The Hub has no cached speech model and asked first (E5): the next mic click agrees to download
  let modelDownloadOffer = null;
  let downloadingModel = false;
  let modelDownloadTimer = null;

  function setTurnStateText(text) {
    if (els.turnState) els.turnState.textContent = text;
    syncStatusLine(els);
  }

  function clearVoiceTimeout() {
    if (voiceTimeoutTimer) {
      clearTimeout(voiceTimeoutTimer);
      voiceTimeoutTimer = null;
    }
  }

  function clearModelDownloadTimeout() {
    if (modelDownloadTimer) {
      clearTimeout(modelDownloadTimer);
      modelDownloadTimer = null;
    }
  }

  function clearPartialInFlightTimeout() {
    if (partialInFlightTimer) {
      clearTimeout(partialInFlightTimer);
      partialInFlightTimer = null;
    }
  }

  function updateVoiceEqBars(level01) {
    if (!els.voiceEq) return;
    const bars = els.voiceEq.children;
    const weights = [0.55, 0.9, 1.0, 0.85, 0.5];
    for (let i = 0; i < bars.length; i += 1) {
      const jitter = 0.75 + Math.random() * 0.5;
      const h = Math.round(4 + Math.min(1, level01 * weights[i] * jitter) * 14);
      bars[i].style.height = `${h}px`;
    }
  }

  function setMicVisual(nextListening, hintText = "") {
    listening = nextListening;
    els.micBtn.classList.toggle("listening", nextListening);
    els.micBtn.setAttribute("aria-pressed", String(nextListening));
    els.micBtn.title = nextListening
      ? "Click to stop and transcribe"
      : "Voice input (local Whisper dictation)";

    const showVoiceBar = nextListening || transcribing;
    if (els.voiceBar) {
      els.voiceBar.classList.toggle("hidden", !showVoiceBar);
    }
    if (els.voiceBarLabel && hintText) {
      els.voiceBarLabel.textContent = hintText;
    }
    if (els.voiceDoneBtn) {
      els.voiceDoneBtn.classList.toggle("hidden", !nextListening);
    }

    if (hintText) {
      setTurnStateText(hintText);
    } else if (!getIsTurnRunning() && !transcribing) {
      setTurnStateText(nextListening ? "Listening..." : "Idle");
    }
  }

  function cleanupMicStream() {
    if (recordTimer) {
      clearInterval(recordTimer);
      recordTimer = null;
    }
    if (partialTimer) {
      clearInterval(partialTimer);
      partialTimer = null;
    }
    clearPartialInFlightTimeout();
    partialInFlight = false;
    lastPartialChunkCount = 0;
    if (audioCtx) {
      try {
        const closePromise = audioCtx.close?.();
        if (closePromise && typeof closePromise.catch === "function") {
          closePromise.catch(() => {});
        }
      } catch {}
      audioCtx = null;
      audioAnalyser = null;
      audioMeterBuf = null;
    }
    if (mediaStream) {
      for (const track of mediaStream.getTracks()) {
        try {
          track.stop();
        } catch {}
      }
      mediaStream = null;
    }
    mediaRecorder = null;
    updateVoiceEqBars(0);
  }

  function resetVoiceState({ errorNotice = "" } = {}) {
    recordingSessionId += 1;
    isStartingMic = false;
    clearVoiceTimeout();
    clearModelDownloadTimeout();
    pendingVoiceRequestId = null;
    transcribing = false;
    downloadingModel = false;
    submitAfterVoice = false;
    recordedAudioBytes = 0;
    cleanupMicStream();
    setMicVisual(false);
    if (errorNotice) {
      showTransientNotice(errorNotice, 4500);
    }
  }

  function stopVoiceInput({ transcribe = true } = {}) {
    if (!transcribe) {
      recordingSessionId += 1;
      isStartingMic = false;
    }
    const rec = mediaRecorder;
    if (!rec) {
      cleanupMicStream();
      transcribing = false;
      setMicVisual(false);
      return;
    }
    if (!transcribe) {
      rec.onstop = null;
      try {
        if (rec.state !== "inactive") rec.stop();
      } catch {}
      cleanupMicStream();
      audioChunks = [];
      recordedAudioBytes = 0;
      transcribing = false;
      setMicVisual(false);
      return;
    }
    transcribing = true;
    setMicVisual(false, "Transcribing...");
    try {
      if (rec.state !== "inactive") {
        rec.stop();
      } else {
        cleanupMicStream();
        transcribing = false;
        setMicVisual(false);
      }
    } catch {
      cleanupMicStream();
      transcribing = false;
      setMicVisual(false);
    }
  }

  function openMicPermissionHelperOnce() {
    if (popupOpenedThisAttempt && Date.now() - popupOpenedAtMs >= POPUP_RETRY_COOLDOWN_MS) {
      popupOpenedThisAttempt = false;
      popupCreateInFlight = false;
      popupWindowId = null;
    }
    if (popupOpenedThisAttempt) {
      if (popupWindowId != null && typeof chrome?.windows?.update === "function") {
        setMicVisual(false, "Allow mic in popup...");
        try {
          const upd = chrome.windows.update(popupWindowId, { focused: true });
          if (upd && typeof upd.catch === "function") {
            upd.catch(() => {
              popupWindowId = null;
              popupOpenedThisAttempt = false;
            });
          }
        } catch {
          popupWindowId = null;
        }
        return;
      }
      if (popupCreateInFlight || popupWindowId != null) {
        setMicVisual(false, "Allow mic in popup...");
        return;
      }
      setMicVisual(false, "Mic blocked");
      appendMessage(
        "error",
        isMacOs()
          ? "Microphone access is still blocked. Allow microphone access in chrome://settings/content/microphone. On macOS, also open System Settings → Privacy & Security → Microphone, enable Google Chrome, and restart Chrome."
          : "Microphone access is still blocked by Chrome. Open chrome://settings/content/microphone, allow microphone access, then click the mic button again."
      );
      return;
    }
    popupOpenedThisAttempt = true;
    popupOpenedAtMs = Date.now();
    waitingForMicGrant = true;
    setMicVisual(false, "Allow mic in popup...");
    try {
      const url = chrome.runtime.getURL("mic-permission.html");
      popupCreateInFlight = true;
      const created = chrome.windows.create({ url, type: "popup", width: 420, height: 300 });
      if (created && typeof created.then === "function") {
        created
          .then((win) => {
            if (win && typeof win.id === "number") popupWindowId = win.id;
          })
          .catch(() => {
            popupOpenedThisAttempt = false;
            waitingForMicGrant = false;
          })
          .finally(() => {
            popupCreateInFlight = false;
          });
      } else {
        popupCreateInFlight = false;
        if (created && typeof created.id === "number") {
          popupWindowId = created.id;
        }
      }
    } catch {
      popupCreateInFlight = false;
      waitingForMicGrant = false;
      popupOpenedThisAttempt = false;
      popupWindowId = null;
      appendMessage("error", "Microphone permission is required in Chrome settings.");
    }
  }

  async function startVoiceInput({ allowPopup = true } = {}) {
    if (isStartingMic || listening || transcribing) return;
    if (!navigator.mediaDevices?.getUserMedia || typeof MediaRecorder === "undefined") {
      appendMessage("error", "Microphone recording is not available in this browser context.");
      return;
    }

    isStartingMic = true;
    recordingSessionId += 1;
    const mySessionId = recordingSessionId;
    let stream;
    try {
      stream = await navigator.mediaDevices.getUserMedia({
        audio: {
          channelCount: 1,
          echoCancellation: false,
          noiseSuppression: false,
          autoGainControl: true,
        },
      });
    } catch (err) {
      isStartingMic = false;
      if (mySessionId !== recordingSessionId) return;
      const name = err?.name || "";
      if (name === "NotAllowedError" || name === "PermissionDeniedError") {
        if (isMacOs() && isSystemMicDenial(err)) {
          setMicVisual(false, "Mic blocked by macOS");
          appendMessage(
            "error",
            "macOS denied microphone access to Chrome. Open System Settings → Privacy & Security → Microphone, enable Google Chrome, then restart Chrome and try again."
          );
          return;
        }
        if (allowPopup) {
          openMicPermissionHelperOnce();
        } else {
          setMicVisual(false, "Tap mic to start");
        }
        return;
      }
      if (name === "NotFoundError" || name === "DevicesNotFoundError") {
        setMicVisual(false, "No mic found");
        appendMessage("error", "No microphone device was detected.");
        return;
      }
      setMicVisual(false, "Mic blocked");
      appendMessage("error", `Microphone unavailable (${name || err?.message || "permission denied"}).`);
      return;
    }
    isStartingMic = false;
    if (mySessionId !== recordingSessionId) {
      // Canceled or reset while awaiting getUserMedia: stop resolved tracks immediately!
      for (const track of stream.getTracks()) {
        try {
          track.stop();
        } catch {}
      }
      return;
    }

    popupOpenedThisAttempt = false;
    popupWindowId = null;
    waitingForMicGrant = false;
    voiceBaseText = els.promptInput.value.trim();
    heardAudioSignal = false;
    partialInFlight = false;
    lastPartialChunkCount = 0;
    mediaStream = stream;
    audioChunks = [];
    recordedAudioBytes = 0;

    sendToBg({ type: "voice_prewarm" });

    let rec;
    try {
      const preferredMime = MediaRecorder.isTypeSupported?.("audio/webm;codecs=opus")
        ? "audio/webm;codecs=opus"
        : MediaRecorder.isTypeSupported?.("audio/webm")
          ? "audio/webm"
          : "";
      rec = preferredMime
        ? new MediaRecorder(stream, { mimeType: preferredMime })
        : new MediaRecorder(stream);
      mediaRecorder = rec;

      rec.ondataavailable = (ev) => {
        if (mySessionId !== recordingSessionId) return;
        if (ev.data && ev.data.size > 0) {
          // Guard against overflowing MAX_VOICE_AUDIO_BYTES on the final stop() flush chunk
          if (recordedAudioBytes + ev.data.size <= MAX_VOICE_AUDIO_BYTES) {
            audioChunks.push(ev.data);
            recordedAudioBytes += ev.data.size;
          }
          if (listening && recordedAudioBytes >= Math.floor(MAX_VOICE_AUDIO_BYTES * 0.95)) {
            showTransientNotice("Reached audio clip limit — transcribing recorded speech...", 3500);
            stopVoiceInput({ transcribe: true });
          }
        }
      };

      rec.onstop = async () => {
        if (mySessionId !== recordingSessionId) {
          audioChunks = [];
          recordedAudioBytes = 0;
          cleanupMicStream();
          return;
        }
        const mime = rec.mimeType || preferredMime || "audio/webm";
        const blob = new Blob(audioChunks, { type: mime });
        audioChunks = [];
        recordedAudioBytes = 0;
        cleanupMicStream();

        if (blob.size < 256) {
          clearVoiceTimeout();
          transcribing = false;
          submitAfterVoice = false;
          setMicVisual(false);
          return;
        }
        if (blob.size > MAX_VOICE_AUDIO_BYTES) {
          clearVoiceTimeout();
          transcribing = false;
          submitAfterVoice = false;
          setMicVisual(false, "Recording too long");
          showTransientNotice("Recording too long to transcribe in one message. Try a shorter clip.", 5000);
          appendMessage("error", "Voice recording too long (exceeds 6.5 MB audio limit). Try a shorter recording.");
          return;
        }
        try {
          const b64 = await blobToBase64(blob);
          if (mySessionId !== recordingSessionId) {
            clearVoiceTimeout();
            return;
          }
          pendingVoiceRequestId = `v_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
          const expectedReqId = pendingVoiceRequestId;
          clearVoiceTimeout();
          // The Hub answers with its own timeout first; this only fires when no answer comes at all
          voiceTimeoutTimer = setTimeout(() => {
            if (pendingVoiceRequestId === expectedReqId) {
              resetVoiceState({
                errorNotice: "Voice transcription timed out. Tap mic to try again.",
              });
              appendMessage(
                "error",
                `Voice transcription got no reply from the Local Hub within ${Math.round(
                  VOICE_PANEL_WATCHDOG_MS / 1000
                )}s. Check that the Local Hub is running.`
              );
            }
          }, VOICE_PANEL_WATCHDOG_MS);
          sendToBg({
            type: "voice_transcribe",
            request_id: pendingVoiceRequestId,
            audio_base64: b64,
            mime_type: mime,
            partial: false,
          });
        } catch (err) {
          if (mySessionId !== recordingSessionId) return;
          clearVoiceTimeout();
          transcribing = false;
          submitAfterVoice = false;
          setMicVisual(false);
          appendMessage("error", err?.message || "Failed to encode audio recording.");
        }
      };

      try {
        const AudioCtx = window.AudioContext || window.webkitAudioContext;
        if (AudioCtx) {
          audioCtx = new AudioCtx();
          audioCtx.resume?.().catch?.(() => {});
          const src = audioCtx.createMediaStreamSource(stream);
          audioAnalyser = audioCtx.createAnalyser();
          audioAnalyser.fftSize = 256;
          src.connect(audioAnalyser);
          audioMeterBuf = new Uint8Array(audioAnalyser.fftSize);
        }
      } catch {
        audioCtx = null;
        audioAnalyser = null;
      }

      rec.start(250);
    } catch (err) {
      resetVoiceState({ errorNotice: "Could not start audio recording." });
      appendMessage("error", `Microphone recorder failed: ${err?.message || String(err)}`);
      return;
    }

    const activeMime = rec.mimeType || "audio/webm";
    recordStartMs = Date.now();
    setMicVisual(true, "Listening 0:00");
    recordTimer = setInterval(() => {
      const secs = Math.floor((Date.now() - recordStartMs) / 1000);
      const m = Math.floor(secs / 60);
      const s = String(secs % 60).padStart(2, "0");
      let norm = 0.12;
      if (audioAnalyser && audioMeterBuf) {
        audioAnalyser.getByteTimeDomainData(audioMeterBuf);
        let maxDev = 0;
        for (let i = 0; i < audioMeterBuf.length; i += 1) {
          const d = Math.abs(audioMeterBuf[i] - 128);
          if (d > maxDev) maxDev = d;
        }
        if (maxDev >= 3) heardAudioSignal = true;
        norm = Math.min(1, maxDev / 34);
      }
      updateVoiceEqBars(norm);
      const lbl = `Listening ${m}:${s}`;
      setTurnStateText(lbl);
      if (els.voiceBarLabel) els.voiceBarLabel.textContent = lbl;
      if (secs >= 120) stopVoiceInput({ transcribe: true });
    }, 150);

    partialTimer = setInterval(async () => {
      if (!listening || partialInFlight || audioChunks.length === 0) return;
      if (audioChunks.length === lastPartialChunkCount) return;
      if (audioAnalyser && !heardAudioSignal) return;
      if (recordedAudioBytes > MAX_PARTIAL_AUDIO_BYTES) return;
      const snapChunks = [...audioChunks];
      lastPartialChunkCount = snapChunks.length;
      const snapBlob = new Blob(snapChunks, { type: activeMime });
      if (snapBlob.size < 512 || snapBlob.size > MAX_PARTIAL_AUDIO_BYTES) return;
      partialInFlight = true;
      clearPartialInFlightTimeout();
      partialInFlightTimer = setTimeout(() => {
        partialInFlightTimer = null;
        partialInFlight = false;
      }, PARTIAL_INFLIGHT_TIMEOUT_MS);
      try {
        const b64 = await blobToBase64(snapBlob);
        if (!listening || mySessionId !== recordingSessionId) {
          clearPartialInFlightTimeout();
          partialInFlight = false;
          return;
        }
        sendToBg({
          type: "voice_transcribe",
          request_id: `vp_${mySessionId}_${Date.now()}`,
          audio_base64: b64,
          mime_type: activeMime,
          partial: true,
        });
      } catch {
        clearPartialInFlightTimeout();
        partialInFlight = false;
      }
    }, 1600);
  }

  function handleVoiceTranscript(msg) {
    if (msg.partial) {
      // Guard against late partial transcripts arriving from a canceled or prior recording session
      const reqIdStr = typeof msg.request_id === "string" ? msg.request_id : "";
      const sessMatch = /^vp_(\d+)_/.exec(reqIdStr);
      if (sessMatch && Number(sessMatch[1]) !== recordingSessionId) {
        return;
      }
      if (!listening) {
        clearPartialInFlightTimeout();
        partialInFlight = false;
        return;
      }
      clearPartialInFlightTimeout();
      partialInFlight = false;
      if (!msg.ok && (msg.code === "voice_model_download_required" || msg.code === "voice_extra_missing")) {
        stopVoiceInput({ transcribe: false });
        submitAfterVoice = false;
        if (msg.code === "voice_model_download_required") {
          modelDownloadOffer = { model: msg.model || "", approx_mb: msg.approx_mb || null };
          els.micBtn.title = "Download the speech model (one time), then dictate";
          setTurnStateText("Speech model needed");
          appendMessage("system", msg.error || "Voice dictation needs a one-time speech model download.");
        } else {
          setTurnStateText("Voice unavailable");
          appendMessage("error", msg.error || "Voice dictation dependencies are not installed.");
        }
        return;
      }
      if (!msg.ok && msg.code === "voice_too_large") {
        stopVoiceInput({ transcribe: false });
        submitAfterVoice = false;
        setTurnStateText("Recording too long");
        showTransientNotice(msg.error || "Recording too long. Try a shorter clip.", 4500);
        return;
      }
      if (listening && msg.ok && !msg.skipped) {
        const liveText = String(msg.text || "").trim();
        if (liveText) {
          els.promptInput.value = voiceBaseText ? `${voiceBaseText} ${liveText}` : liveText;
          autoGrowTextarea();
        }
      }
      return;
    }
    if (!pendingVoiceRequestId || msg.request_id !== pendingVoiceRequestId) {
      return;
    }
    clearVoiceTimeout();
    pendingVoiceRequestId = null;
    transcribing = false;
    setMicVisual(false);
    if (msg.ok) {
      const spoken = String(msg.text || "").trim();
      if (spoken) {
        showTransientNotice("");
        els.promptInput.value = voiceBaseText ? `${voiceBaseText} ${spoken}` : spoken;
        voiceBaseText = "";
        autoGrowTextarea();
        els.promptInput.focus();
        if (submitAfterVoice) {
          submitAfterVoice = false;
          onSubmitPrompt();
        }
      } else if (msg.silent_input) {
        submitAfterVoice = false;
        setTurnStateText("Mic recorded silence");
        showTransientNotice("Mic recorded silence — check Chrome mic input.", 4500);
        appendMessage(
          "system",
          "Microphone recorded silence (0% audio level). Check Chrome's microphone input device or system mic volume."
        );
      } else {
        submitAfterVoice = false;
        setTurnStateText("No speech detected");
        showTransientNotice("No speech detected. Try speaking closer to your mic.", 3500);
      }
    } else if (msg.code === "voice_model_download_required") {
      // Nothing was downloaded: explain what the download is and let the next mic click agree to it
      submitAfterVoice = false;
      modelDownloadOffer = { model: msg.model || "", approx_mb: msg.approx_mb || null };
      els.micBtn.title = "Download the speech model (one time), then dictate";
      setTurnStateText("Speech model needed");
      appendMessage("system", msg.error || "Voice dictation needs a one-time speech model download.");
    } else {
      submitAfterVoice = false;
      appendMessage("error", msg.error || "Voice transcription failed.");
    }
  }

  function requestModelDownload() {
    if (!modelDownloadOffer || downloadingModel) return;
    downloadingModel = true;
    clearModelDownloadTimeout();
    modelDownloadTimer = setTimeout(() => {
      if (!downloadingModel) return;
      downloadingModel = false;
      modelDownloadTimer = null;
      setTurnStateText("Speech model download timed out");
      appendMessage(
        "error",
        "Speech model download timed out with no reply from the Local Hub. Click the mic to retry."
      );
    }, VOICE_MODEL_DOWNLOAD_WATCHDOG_MS);
    const label = "Downloading speech model...";
    setTurnStateText(label);
    showTransientNotice(label, 4500);
    appendMessage(
      "system",
      `Downloading the speech model '${modelDownloadOffer.model}' from huggingface.co. This happens once.`
    );
    sendToBg({ type: "voice_model_download" });
  }

  function handleVoiceModelStatus(msg) {
    if (msg.state === "downloading") {
      downloadingModel = true;
      setTurnStateText("Downloading speech model...");
      return;
    }
    clearModelDownloadTimeout();
    downloadingModel = false;
    if (msg.state === "ready") {
      modelDownloadOffer = null;
      els.micBtn.title = "Voice input (local Whisper dictation)";
      setTurnStateText("Speech model ready");
      appendMessage("system", "Speech model ready. Click the mic to dictate.");
    } else {
      setTurnStateText("Speech model download failed");
      appendMessage("error", msg.error || "Could not download the speech model.");
    }
  }

  function bindEvents() {
    els.micBtn.addEventListener("click", () => {
      if (listening) {
        stopVoiceInput({ transcribe: true });
      } else if (downloadingModel) {
        showTransientNotice("The speech model is still downloading.", 3500);
      } else if (modelDownloadOffer) {
        requestModelDownload();
      } else {
        startVoiceInput({ allowPopup: true });
      }
    });

    els.voiceCancelBtn?.addEventListener("click", () => {
      const wasActive = isStartingMic || listening || transcribing || Boolean(pendingVoiceRequestId);
      submitAfterVoice = false;
      clearVoiceTimeout();
      pendingVoiceRequestId = null;
      stopVoiceInput({ transcribe: false });
      if (wasActive) {
        els.promptInput.value = voiceBaseText;
        voiceBaseText = "";
        autoGrowTextarea();
      }
    });

    els.voiceDoneBtn?.addEventListener("click", () => {
      stopVoiceInput({ transcribe: true });
    });

    try {
      chrome.windows?.onRemoved?.addListener((winId) => {
        if (popupWindowId != null && winId === popupWindowId) {
          popupWindowId = null;
          popupOpenedThisAttempt = false;
          waitingForMicGrant = false;
        }
      });
    } catch {}

    try {
      chrome.runtime?.onMessage?.addListener((msg, sender) => {
        if (chrome.runtime?.id && sender?.id !== chrome.runtime.id) return;
        const expectedUrl = chrome.runtime?.getURL?.("mic-permission.html") || "";
        const senderUrl = typeof sender?.url === "string" ? sender.url : "";
        const fromMicPopup =
          Boolean(expectedUrl) &&
          senderUrl.startsWith(expectedUrl) &&
          (senderUrl.length === expectedUrl.length ||
            senderUrl[expectedUrl.length] === "?" ||
            senderUrl[expectedUrl.length] === "#");
        if (!fromMicPopup) return;
        if (msg?.type === "mic_permission_granted" && waitingForMicGrant) {
          waitingForMicGrant = false;
          popupOpenedThisAttempt = false;
          popupWindowId = null;
          startVoiceInput({ allowPopup: false });
        }
      });
    } catch {}
  }

  function handlePageHide() {
    submitAfterVoice = false;
    clearVoiceTimeout();
    clearModelDownloadTimeout();
    stopVoiceInput({ transcribe: false });
  }

  function requestSubmitAfterVoice() {
    submitAfterVoice = true;
    stopVoiceInput({ transcribe: true });
  }

  return {
    bindEvents,
    startVoiceInput,
    stopVoiceInput,
    resetVoiceState,
    handleVoiceTranscript,
    handleVoiceModelStatus,
    requestModelDownload,
    handlePageHide,
    requestSubmitAfterVoice,
    isListening: () => listening,
    isTranscribing: () => transcribing,
    isDownloadingModel: () => downloadingModel,
    hasPendingVoice: () => Boolean(pendingVoiceRequestId),
  };
}
