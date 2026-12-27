/**
 * Dedicated extension window used once to obtain Chrome's native microphone
 * permission for the chrome-extension://<id> origin (Chrome MV3 suppresses
 * permission prompts initiated directly inside Side Panel views).
 */

const titleEl = document.getElementById("title");
const statusEl = document.getElementById("status");
const retryBtn = document.getElementById("retryBtn");

// Match the user's configured Side Panel theme (Dark / Light / System)
async function syncTheme() {
  try {
    const stored = await chrome.storage?.local?.get?.(["uiTheme"]);
    const choice = stored?.uiTheme || "system";
    const resolved =
      choice === "system"
        ? window.matchMedia?.("(prefers-color-scheme: light)")?.matches
          ? "light"
          : "dark"
        : choice;
    document.documentElement.dataset.theme = resolved === "light" ? "light" : "dark";
  } catch {}
}

let requestingMic = false;

async function requestMic() {
  if (requestingMic) return;
  requestingMic = true;
  retryBtn.hidden = true;
  titleEl.textContent = "Allow microphone for voice input";
  statusEl.textContent = "Click Allow in Chrome's prompt to enable dictation in the Side Panel.";
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    for (const track of stream.getTracks()) track.stop();
    titleEl.textContent = "Microphone enabled";
    statusEl.textContent = "Returning to the Antigravity Side Panel...";
    try {
      const p = chrome.runtime.sendMessage({ type: "mic_permission_granted" });
      if (p && typeof p.catch === "function") p.catch(() => {});
    } catch {}
    setTimeout(() => window.close(), 650);
  } catch (err) {
    requestingMic = false;
    const isMac = /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent || "");
    const errMsg = String(err?.message || "");
    const isSystemDenied = /permission denied by system|system permission/i.test(errMsg);
    if (err?.name === "NotFoundError" || err?.name === "DevicesNotFoundError") {
      titleEl.textContent = "No microphone detected";
      statusEl.textContent = "No microphone device was detected on this machine.";
    } else if (isMac && isSystemDenied) {
      titleEl.textContent = "Microphone blocked by macOS";
      statusEl.textContent =
        "macOS denied microphone access to Chrome. Open System Settings → Privacy & Security → Microphone, enable Google Chrome, then quit and reopen Chrome.";
    } else if (isMac) {
      titleEl.textContent = "Microphone access blocked";
      statusEl.textContent =
        "Permission was dismissed or blocked. Allow microphone in Chrome site settings — or in System Settings → Privacy & Security → Microphone for Google Chrome (then restart Chrome) — and click Try again.";
    } else {
      titleEl.textContent = "Microphone access blocked";
      statusEl.textContent =
        "Permission was dismissed or blocked. Allow microphone access in Chrome site settings and click Try again.";
    }
    retryBtn.hidden = false;
  }
}

retryBtn.addEventListener("click", requestMic);
syncTheme();
requestMic();
