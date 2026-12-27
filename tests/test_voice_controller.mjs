// E5: the real extension/ui/voice_controller.js with fake browser APIs (run by tests/test_voice_setup.py).
import assert from "node:assert/strict";
import test from "node:test";

import {
  VOICE_HUB_TIMEOUT_MS,
  VOICE_PANEL_WATCHDOG_MS,
  VOICE_ROUTE_TTL_MS,
} from "../extension/lib/voice_timeouts.js";
import { createVoiceController } from "../extension/ui/voice_controller.js";

function installFakes() {
  const timers = [];
  globalThis.setTimeout = (fn, ms) => {
    const handle = { fn, ms, cleared: false };
    timers.push(handle);
    return handle;
  };
  globalThis.clearTimeout = (h) => {
    if (h) h.cleared = true;
  };
  globalThis.setInterval = () => 1;
  globalThis.clearInterval = () => {};
  globalThis.window = {};
  globalThis.FileReader = class {
    readAsDataURL() {
      this.result = "data:audio/webm;base64," + "A".repeat(400);
      setImmediate(() => this.onloadend());
    }
  };
  globalThis.MediaRecorder = class {
    static isTypeSupported() {
      return true;
    }
    constructor(_s, opts) {
      this.mimeType = opts?.mimeType || "audio/webm";
      this.state = "inactive";
    }
    start() {
      this.state = "recording";
    }
    stop() {
      this.state = "inactive";
      this.ondataavailable?.({ data: new Blob([new Uint8Array(512).fill(65)], { type: this.mimeType }) });
      this.onstop?.();
    }
  };
  const media = { calls: 0 };
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      mediaDevices: {
        getUserMedia: async () => {
          media.calls += 1;
          return { getTracks: () => [{ stop() {} }] };
        },
      },
    },
  });
  globalThis.chrome = { runtime: { onMessage: { addListener() {} }, getURL: (p) => p } };
  return { timers, media };
}

function makeController() {
  const fakes = installFakes();
  const sent = [];
  const messages = [];
  const notices = [];
  let micClick = null;
  const fakeEl = (extra = {}) => ({
    classList: { toggle() {}, add() {}, remove() {} },
    setAttribute() {},
    removeAttribute() {},
    addEventListener() {},
    title: "",
    textContent: "",
    children: [],
    ...extra,
  });
  const els = {
    micBtn: fakeEl({
      addEventListener: (ev, fn) => {
        if (ev === "click") micClick = fn;
      },
    }),
    voiceBar: fakeEl(),
    voiceBarLabel: fakeEl(),
    voiceCancelBtn: fakeEl(),
    voiceDoneBtn: fakeEl(),
    turnState: fakeEl(),
    promptInput: fakeEl({ value: "", focus() {} }),
    voiceEq: fakeEl(),
  };
  const vc = createVoiceController({
    els,
    sendToBg: (m) => sent.push(m),
    autoGrowTextarea: () => {},
    showTransientNotice: (msg) => notices.push(msg),
    appendMessage: (role, text) => messages.push({ role, text }),
    onSubmitPrompt: () => {},
    getIsTurnRunning: () => false,
  });
  vc.bindEvents();
  return { vc, els, sent, messages, notices, fakes, click: () => micClick() };
}

async function recordAndSend(ctx) {
  await ctx.vc.startVoiceInput();
  ctx.vc.stopVoiceInput({ transcribe: true });
  await new Promise((r) => setImmediate(r));
  const req = ctx.sent.find((m) => m.type === "voice_transcribe" && !m.partial);
  assert.ok(req, "a final voice_transcribe request was sent");
  return req;
}

test("one voice timeout: the panel waits longer than the Hub, the worker route longer than the panel", () => {
  assert.equal(VOICE_HUB_TIMEOUT_MS, 45000);
  assert.ok(VOICE_PANEL_WATCHDOG_MS > VOICE_HUB_TIMEOUT_MS);
  assert.ok(VOICE_ROUTE_TTL_MS > VOICE_PANEL_WATCHDOG_MS);
});

test("a Hub reply that arrives after 30 s (before the Hub's 45 s limit) is used, not dropped", async () => {
  const ctx = makeController();
  const req = await recordAndSend(ctx);
  const watchdog = ctx.fakes.timers.find((t) => t.ms >= 10000);
  assert.equal(watchdog.ms, VOICE_PANEL_WATCHDOG_MS);
  // The Hub answers at ~35 s: the watchdog has not fired, so the text lands in the composer
  ctx.vc.handleVoiceTranscript({ type: "voice_transcript", request_id: req.request_id, partial: false, ok: true, text: "late transcript" });
  assert.equal(ctx.els.promptInput.value, "late transcript");
  assert.equal(watchdog.cleared, true);
  assert.deepEqual(ctx.messages.filter((m) => m.role === "error"), []);
});

test("the Hub's own timeout answer is shown; the panel watchdog only covers a silent Hub", async () => {
  const ctx = makeController();
  const req = await recordAndSend(ctx);
  ctx.vc.handleVoiceTranscript({
    type: "voice_transcript",
    request_id: req.request_id,
    partial: false,
    ok: false,
    code: "voice_timeout",
    error: "Voice transcription timed out after 45s",
  });
  assert.deepEqual(ctx.messages, [{ role: "error", text: "Voice transcription timed out after 45s" }]);

  const silent = makeController();
  await recordAndSend(silent);
  silent.fakes.timers.find((t) => t.ms === VOICE_PANEL_WATCHDOG_MS).fn();
  assert.match(silent.messages.at(-1).text, /no reply from the Local Hub within 60s/);
});

test("no cached speech model: the panel explains the download and downloads only after the next mic click", async () => {
  const ctx = makeController();
  const req = await recordAndSend(ctx);
  const callsAfterFirstRecording = ctx.fakes.media.calls;
  ctx.vc.handleVoiceTranscript({
    type: "voice_transcript",
    request_id: req.request_id,
    partial: false,
    ok: false,
    code: "voice_model_download_required",
    model: "base.en",
    approx_mb: 145,
    error: "Voice dictation needs a one-time download of the Whisper speech model 'base.en' (about 145 MB) from huggingface.co.",
  });
  assert.equal(ctx.messages.at(-1).role, "system");
  assert.match(ctx.messages.at(-1).text, /one-time download/);
  assert.equal(ctx.sent.some((m) => m.type === "voice_model_download"), false, "nothing downloads before consent");

  ctx.click(); // the user agrees
  assert.equal(ctx.sent.filter((m) => m.type === "voice_model_download").length, 1);
  assert.equal(ctx.fakes.media.calls, callsAfterFirstRecording, "the consent click does not record");
  ctx.click(); // a second click while downloading does not send again
  assert.equal(ctx.sent.filter((m) => m.type === "voice_model_download").length, 1);

  ctx.vc.handleVoiceModelStatus({ type: "voice_model_status", state: "ready", model: "base.en" });
  assert.match(ctx.messages.at(-1).text, /Speech model ready/);
  ctx.click(); // now the mic records again
  await new Promise((r) => setImmediate(r));
  assert.equal(ctx.fakes.media.calls, callsAfterFirstRecording + 1);
});

test("a failed model download is reported and can be retried", async () => {
  const ctx = makeController();
  const req = await recordAndSend(ctx);
  ctx.vc.handleVoiceTranscript({
    type: "voice_transcript", request_id: req.request_id, partial: false, ok: false,
    code: "voice_model_download_required", model: "base.en", error: "needs download",
  });
  ctx.click();
  ctx.vc.handleVoiceModelStatus({ type: "voice_model_status", state: "error", error: "network down" });
  assert.deepEqual(ctx.messages.at(-1), { role: "error", text: "network down" });
  ctx.click();
  assert.equal(ctx.sent.filter((m) => m.type === "voice_model_download").length, 2);
});
