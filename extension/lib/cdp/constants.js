/**
 * Shared CDP constants, image/viewport helpers, keyboard chord descriptors,
 * and header/postData/console redaction utilities.
 */

export const CDP_VERSION = "1.3";
export const MAX_CONSOLE_ENTRIES = 200;
export const MAX_NETWORK_ENTRIES = 200;
export const MAX_NETWORK_BODY_CHARS = 256 * 1024;
export const DEFAULT_CDP_TIMEOUT_MS = 12_000;
export const NETWORK_MAX_TOTAL_BUFFER_BYTES = 10 * 1024 * 1024;
export const NETWORK_MAX_RESOURCE_BUFFER_BYTES = 2 * 1024 * 1024;
export const SETTLE_RESOURCE_TYPES = new Set(["Document", "XHR", "Fetch", "Script"]);
// The page answers the attach-time enable commands within milliseconds unless something blocks it, usually a
// JavaScript dialog that opened before the debugger attached (Chrome sends no event for such a dialog).
export const ATTACH_INIT_TIMEOUT_MS = 2_000;
export const OWNERSHIP_PROBE_TIMEOUT_MS = 2_000;
export const DIALOG_COMMAND_TIMEOUT_MS = 5_000;
export const RENDERER_PROBE_TIMEOUT_MS = 1_200;
// How long a tab stays hidden so that Chrome closes its JavaScript dialog (see _dismissPreAttachDialog).
export const TAB_HIDE_DWELL_MS = 400;

export const PRE_ATTACH_DIALOG_NOTE =
  "The page stopped answering the debugger. A JavaScript dialog (alert/confirm/prompt) most likely opened " +
  "before the debugger attached, so its type and text are unknown. Call browser_handle_dialog with " +
  "accept=false to dismiss it.";

// N5: the extension's own on-page hosts (agent overlay, SoM tags) are known only inside the extension's isolated
// world, as members of a WeakSet under a Symbol key. Self-contained so it runs both through chrome.scripting
// (countOnly=true: how many are on the page) and as a CDP Runtime.evaluate in that same world (the elements).
export function listOwnHostsInPage(countOnly = false) {
  const set = globalThis[Symbol.for("agy.own_hosts.v1")];
  const found = new Set();
  if (set instanceof WeakSet) {
    const overlay = globalThis[Symbol.for("agy.overlay_state.v1")];
    if (overlay && overlay.host && set.has(overlay.host)) found.add(overlay.host);
    const som = globalThis[Symbol.for("agy.som_host.v1")];
    if (som && set.has(som)) found.add(som);
    for (const el of document.querySelectorAll("*")) {
      if (set.has(el)) found.add(el);
    }
  }
  const hosts = [...found].filter((el) => el.isConnected);
  return countOnly ? hosts.length : hosts;
}
export const OWN_HOSTS_EXPRESSION = `(${listOwnHostsInPage.toString()})(false)`;
export const OWN_HOSTS_OBJECT_GROUP = "agy-own-hosts";

// Self-contained content-script helper to strip foreign chrome-extension:// iframes
// (excluding this extension's own runtime ID) that can block chrome.debugger.attach.
export function stripForeignExtensionIframesInPage(ownExtId) {
  const ownPrefix = ownExtId ? `chrome-extension://${String(ownExtId).toLowerCase()}/` : "";
  let removed = 0;
  const roots = [document];
  const seen = new Set();
  while (roots.length > 0 && seen.size < 200) {
    const root = roots.shift();
    if (!root || seen.has(root)) continue;
    seen.add(root);
    try {
      const frames = root.querySelectorAll ? root.querySelectorAll("iframe") : [];
      for (const frame of frames) {
        const src = String(frame.getAttribute?.("src") || frame.src || "").trim();
        const lower = src.toLowerCase();
        if (!lower.startsWith("chrome-extension://")) continue;
        if (ownPrefix && lower.startsWith(ownPrefix)) continue;
        try {
          frame.remove();
          removed += 1;
        } catch {}
      }
      if (root.querySelectorAll) {
        const all = root.querySelectorAll("*");
        const limit = Math.min(all.length, 500);
        for (let idx = 0; idx < limit; idx += 1) {
          const el = all[idx];
          if (el && el.shadowRoot && !seen.has(el.shadowRoot)) {
            roots.push(el.shadowRoot);
          }
        }
      }
    } catch {}
  }
  return { removed };
}

/**
 * Error text for a tab that is blocked by a dialog we could only infer (it opened before the debugger attached).
 */
export function preAttachDialogMessage(tabId) {
  return (
    `Tab ${tabId} is blocked: the page stopped answering, most likely because a JavaScript dialog ` +
    "(alert/confirm/prompt) opened before the debugger attached, so its text is unknown. Call " +
    "browser_handle_dialog with accept=false to dismiss it. If no dialog is open, the page may just be busy: " +
    "wait and retry."
  );
}

/**
 * Pure-JS image dimension parser for PNG (IHDR) and JPEG (SOF0..SOF15).
 * Allows exact HiDPI downscaling decisions without blindly decoding every image.
 */
export function parseImageDimensions(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 24) return null;
  // PNG: 8-byte signature + IHDR chunk (width @ 16..19, height @ 20..23)
  if (
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  ) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const width = view.getUint32(16, false);
    const height = view.getUint32(20, false);
    if (width > 0 && height > 0) return { width, height, format: "png" };
    return null;
  }
  // JPEG: SOI (FF D8) -> scan markers until SOF0..SOF15 (excluding DHT=C4, JPG=C8, DAC=CC)
  if (bytes[0] === 0xff && bytes[1] === 0xd8) {
    let pos = 2;
    while (pos + 9 < bytes.length) {
      if (bytes[pos] !== 0xff) {
        pos += 1;
        continue;
      }
      while (pos < bytes.length && bytes[pos] === 0xff) pos += 1;
      if (pos >= bytes.length) break;
      const marker = bytes[pos];
      pos += 1;
      if (marker === 0xd9 || marker === 0xda) break; // EOI or SOS
      if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) continue; // standalone
      if (pos + 1 >= bytes.length) break;
      const segLen = (bytes[pos] << 8) | bytes[pos + 1];
      if (segLen < 2 || pos + segLen > bytes.length) break;
      if (
        marker >= 0xc0 &&
        marker <= 0xcf &&
        marker !== 0xc4 &&
        marker !== 0xc8 &&
        marker !== 0xcc &&
        pos + 7 <= bytes.length
      ) {
        const height = (bytes[pos + 3] << 8) | bytes[pos + 4];
        const width = (bytes[pos + 5] << 8) | bytes[pos + 6];
        if (width > 0 && height > 0) return { width, height, format: "jpeg" };
        return null;
      }
      pos += segLen;
    }
  }
  return null;
}

/** Width and height of a base64 PNG/JPEG, read from its first 16 KB only (no full decode). */
export function base64ImageDimensions(b64) {
  if (!b64) return null;
  try {
    const hdrChars = Math.min(b64.length, 16384);
    const alignedLen = hdrChars - (hdrChars % 4);
    if (alignedLen < 32) return null;
    const hdrBin = atob(b64.slice(0, alignedLen));
    const hdrBytes = new Uint8Array(hdrBin.length);
    for (let i = 0; i < hdrBin.length; i++) hdrBytes[i] = hdrBin.charCodeAt(i);
    return parseImageDimensions(hdrBytes);
  } catch {
    return null;
  }
}

/**
 * Device pixels per CSS pixel, from Page.getLayoutMetrics: layoutViewport is in device pixels and
 * cssLayoutViewport in CSS pixels. Chrome multiplies Page.captureScreenshot clip.scale by this ratio (T3).
 * It does not include a deviceScaleFactor set with Emulation.setDeviceMetricsOverride, so a capture still
 * checks the decoded image size (CdpManager._captureScaled).
 */
export function layoutDevicePixelRatio(metrics, fallbackDpr = 1) {
  const device = Number(metrics?.layoutViewport?.clientWidth);
  const css = Number(metrics?.cssLayoutViewport?.clientWidth);
  if (device > 0 && css > 0) {
    const ratio = device / css;
    if (Number.isFinite(ratio) && ratio >= 0.25 && ratio <= 8) {
      if (Math.abs(ratio - 1) > 0.01) {
        return Math.round(ratio * 1000) / 1000;
      }
      const fb = Number(fallbackDpr);
      if (Number.isFinite(fb) && fb >= 0.25 && fb <= 8) {
        return Math.round(fb * 1000) / 1000;
      }
      return 1;
    }
  }
  const fb = Number(fallbackDpr);
  if (Number.isFinite(fb) && fb >= 0.25 && fb <= 8 && Math.abs(fb - 1) > 0.01) {
    return Math.round(fb * 1000) / 1000;
  }
  return 1;
}

// browser_resize_viewport limits (L3). Same numbers as hub/tool_registry.py VIEWPORT_*_RANGE and the MCP schema.
export const VIEWPORT_LIMITS = Object.freeze({
  minWidth: 240,
  maxWidth: 3840,
  minHeight: 240,
  maxHeight: 2160,
  minScale: 1,
  maxScale: 3,
});

// A screenshot that would not fit the byte budget is captured again at a smaller scale, at most this often (T4).
export const MAX_SCREENSHOT_SHRINKS = 4;
export const MIN_SCREENSHOT_SCALE = 0.05;

// A5: Page.captureScreenshot gets a time limit that fits the image it renders: the usual CDP limit for a viewport,
// plus CAPTURE_MS_PER_MEGAPIXEL for every million image pixels, at most CAPTURE_TIMEOUT_MAX_MS. A 16,000 px full page
// at scale 1 (20 megapixels) gets 52 s. The whole capture also ends by the caller's deadline (timeBudgetMs).
export const CAPTURE_MS_PER_MEGAPIXEL = 2_000;
export const CAPTURE_TIMEOUT_MAX_MS = 90_000;
export const MIN_CAPTURE_ATTEMPT_MS = 1_000;

export function captureTimeoutMs(imageWidth, imageHeight) {
  const megapixels = (Math.max(0, Number(imageWidth) || 0) * Math.max(0, Number(imageHeight) || 0)) / 1e6;
  return Math.round(Math.min(CAPTURE_TIMEOUT_MAX_MS, DEFAULT_CDP_TIMEOUT_MS + megapixels * CAPTURE_MS_PER_MEGAPIXEL));
}

export const toMb = (n) => (n / (1024 * 1024)).toFixed(1);

/** Result fields that say a screenshot was made smaller to fit the byte budget (T4). */
export function sizeLimitFields(requestedScale, appliedScale, b64Length, budget) {
  return {
    size_limited: true,
    requested_scale: Number(requestedScale.toFixed(3)),
    size_note:
      `Captured at scale ${appliedScale.toFixed(3)} instead of ${requestedScale.toFixed(3)} so the image ` +
      `(${toMb(b64Length)} MB as base64) fits in one message to the Hub (image budget ${toMb(budget)} MB).`,
  };
}

/** A screenshot that still does not fit is refused here, so it never reaches the Hub socket (T4). */
export function assertScreenshotFits(b64, budget) {
  if (b64 && b64.length > budget) {
    throw new Error(
      `Screenshot is ${toMb(b64.length)} MB as base64, over the ${toMb(budget)} MB that fits in one message ` +
        "to the Hub. Use a smaller scale, a ref_id/selector crop, or format='jpeg'."
    );
  }
}

const SENSITIVE_HEADER_KEYS = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "x-auth-token",
  "x-csrf-token",
  "x-xsrf-token",
  "x-access-token",
  "api-key",
]);

export const MODIFIER_BITS = {
  Alt: 1,
  Control: 2,
  Meta: 4,
  Shift: 8,
};

const MODIFIER_ALIASES = {
  alt: "Alt",
  option: "Alt",
  opt: "Alt",
  control: "Control",
  ctrl: "Control",
  meta: "Meta",
  cmd: "Meta",
  command: "Meta",
  super: "Meta",
  win: "Meta",
  shift: "Shift",
};

const KEY_ALIASES = {
  esc: "Escape",
  escape: "Escape",
  return: "Enter",
  enter: "Enter",
  del: "Delete",
  delete: "Delete",
  bksp: "Backspace",
  backspace: "Backspace",
  space: "Space",
  spacebar: "Space",
  tab: "Tab",
  up: "ArrowUp",
  down: "ArrowDown",
  left: "ArrowLeft",
  right: "ArrowRight",
  arrowup: "ArrowUp",
  arrowdown: "ArrowDown",
  arrowleft: "ArrowLeft",
  arrowright: "ArrowRight",
  pageup: "PageUp",
  pagedown: "PageDown",
  pgup: "PageUp",
  pgdn: "PageDown",
  home: "Home",
  end: "End",
  insert: "Insert",
};

export const SPECIAL_KEYS = {
  Enter: { key: "Enter", code: "Enter", keyCode: 13, text: "\r" },
  Tab: { key: "Tab", code: "Tab", keyCode: 9 },
  Escape: { key: "Escape", code: "Escape", keyCode: 27 },
  Backspace: { key: "Backspace", code: "Backspace", keyCode: 8 },
  Delete: { key: "Delete", code: "Delete", keyCode: 46 },
  Insert: { key: "Insert", code: "Insert", keyCode: 45 },
  ArrowUp: { key: "ArrowUp", code: "ArrowUp", keyCode: 38 },
  ArrowDown: { key: "ArrowDown", code: "ArrowDown", keyCode: 40 },
  ArrowLeft: { key: "ArrowLeft", code: "ArrowLeft", keyCode: 37 },
  ArrowRight: { key: "ArrowRight", code: "ArrowRight", keyCode: 39 },
  Home: { key: "Home", code: "Home", keyCode: 36 },
  End: { key: "End", code: "End", keyCode: 35 },
  PageUp: { key: "PageUp", code: "PageUp", keyCode: 33 },
  PageDown: { key: "PageDown", code: "PageDown", keyCode: 34 },
  Space: { key: " ", code: "Space", keyCode: 32, text: " " },
  " ": { key: " ", code: "Space", keyCode: 32, text: " " },
  Control: { key: "Control", code: "ControlLeft", keyCode: 17 },
  Shift: { key: "Shift", code: "ShiftLeft", keyCode: 16 },
  Alt: { key: "Alt", code: "AltLeft", keyCode: 18 },
  Meta: { key: "Meta", code: "MetaLeft", keyCode: 91 },
  F1: { key: "F1", code: "F1", keyCode: 112 },
  F2: { key: "F2", code: "F2", keyCode: 113 },
  F3: { key: "F3", code: "F3", keyCode: 114 },
  F4: { key: "F4", code: "F4", keyCode: 115 },
  F5: { key: "F5", code: "F5", keyCode: 116 },
  F6: { key: "F6", code: "F6", keyCode: 117 },
  F7: { key: "F7", code: "F7", keyCode: 118 },
  F8: { key: "F8", code: "F8", keyCode: 119 },
  F9: { key: "F9", code: "F9", keyCode: 120 },
  F10: { key: "F10", code: "F10", keyCode: 121 },
  F11: { key: "F11", code: "F11", keyCode: 122 },
  F12: { key: "F12", code: "F12", keyCode: 123 },
};

// Accurate US-ANSI virtual key codes & KeyboardEvent.code mappings (prevents "." -> VK_DELETE, "-" -> VK_INSERT)
const CHAR_KEY_MAP = {
  "-": { code: "Minus", keyCode: 189 },
  _: { code: "Minus", keyCode: 189, base: "-", shifted: true },
  "=": { code: "Equal", keyCode: 187 },
  "+": { code: "Equal", keyCode: 187, base: "=", shifted: true },
  "[": { code: "BracketLeft", keyCode: 219 },
  "{": { code: "BracketLeft", keyCode: 219, base: "[", shifted: true },
  "]": { code: "BracketRight", keyCode: 221 },
  "}": { code: "BracketRight", keyCode: 221, base: "]", shifted: true },
  "\\": { code: "Backslash", keyCode: 220 },
  "|": { code: "Backslash", keyCode: 220, base: "\\", shifted: true },
  ";": { code: "Semicolon", keyCode: 186 },
  ":": { code: "Semicolon", keyCode: 186, base: ";", shifted: true },
  "'": { code: "Quote", keyCode: 222 },
  '"': { code: "Quote", keyCode: 222, base: "'", shifted: true },
  ",": { code: "Comma", keyCode: 188 },
  "<": { code: "Comma", keyCode: 188, base: ",", shifted: true },
  ".": { code: "Period", keyCode: 190 },
  ">": { code: "Period", keyCode: 190, base: ".", shifted: true },
  "/": { code: "Slash", keyCode: 191 },
  "?": { code: "Slash", keyCode: 191, base: "/", shifted: true },
  "`": { code: "Backquote", keyCode: 192 },
  "~": { code: "Backquote", keyCode: 192, base: "`", shifted: true },
  "!": { code: "Digit1", keyCode: 49, base: "1", shifted: true },
  "@": { code: "Digit2", keyCode: 50, base: "2", shifted: true },
  "#": { code: "Digit3", keyCode: 51, base: "3", shifted: true },
  $: { code: "Digit4", keyCode: 52, base: "4", shifted: true },
  "%": { code: "Digit5", keyCode: 53, base: "5", shifted: true },
  "^": { code: "Digit6", keyCode: 54, base: "6", shifted: true },
  "&": { code: "Digit7", keyCode: 55, base: "7", shifted: true },
  "*": { code: "Digit8", keyCode: 56, base: "8", shifted: true },
  "(": { code: "Digit9", keyCode: 57, base: "9", shifted: true },
  ")": { code: "Digit0", keyCode: 48, base: "0", shifted: true },
};

export function normalizeModifierName(mod) {
  return MODIFIER_ALIASES[String(mod || "").trim().toLowerCase()] || null;
}

export function parseKeyChord(keySpec, extraModifiers = []) {
  const mods = new Set();
  for (const m of extraModifiers || []) {
    const norm = normalizeModifierName(m);
    if (norm) mods.add(norm);
  }
  const raw = String(keySpec || "");
  if (raw === "+" || !raw.includes("+") || raw.length === 1) {
    return { keyName: raw, modifiers: [...mods] };
  }
  // Preserve trailing `+` in chords like "Control++" or "Control+Shift++"
  let rest = raw;
  let keyName = "";
  if (rest.endsWith("++")) {
    keyName = "+";
    rest = rest.slice(0, -2);
  }
  const parts = rest.split("+").filter((p) => p.length > 0);
  if (!keyName && parts.length > 0) {
    keyName = parts.pop();
  }
  for (const p of parts) {
    const norm = normalizeModifierName(p);
    if (norm) mods.add(norm);
  }
  return { keyName, modifiers: [...mods] };
}

export function resolveKeyDescriptor(keyName) {
  const raw = String(keyName || "");
  if (SPECIAL_KEYS[raw]) return SPECIAL_KEYS[raw];
  const alias = KEY_ALIASES[raw.toLowerCase()];
  if (alias && SPECIAL_KEYS[alias]) return SPECIAL_KEYS[alias];
  const modAlias = normalizeModifierName(raw);
  if (modAlias && SPECIAL_KEYS[modAlias]) return SPECIAL_KEYS[modAlias];
  if (CHAR_KEY_MAP[raw]) {
    return { key: raw, ...CHAR_KEY_MAP[raw] };
  }
  if (raw.length === 1) {
    if (raw >= "0" && raw <= "9") {
      return { key: raw, code: `Digit${raw}`, keyCode: raw.charCodeAt(0) };
    }
    if ((raw >= "a" && raw <= "z") || (raw >= "A" && raw <= "Z")) {
      const up = raw.toUpperCase();
      if (raw >= "A" && raw <= "Z") {
        return {
          key: raw,
          code: `Key${up}`,
          keyCode: up.charCodeAt(0),
          base: raw.toLowerCase(),
          shifted: true,
        };
      }
      return { key: raw, code: `Key${up}`, keyCode: up.charCodeAt(0) };
    }
  }
  return { key: raw, code: raw, keyCode: 0 };
}

export function modifiersListToMask(modifiersList = []) {
  let mask = 0;
  for (const m of modifiersList || []) {
    const norm = normalizeModifierName(m) || m;
    mask |= MODIFIER_BITS[norm] || 0;
  }
  return mask;
}

const MAX_CAPTURED_HEADERS = 30;
const MAX_HEADER_VALUE_CHARS = 200;

export function stripSensitiveHeaders(headers) {
  if (!headers || typeof headers !== "object") return {};
  const out = {};
  let count = 0;
  for (const [k, v] of Object.entries(headers)) {
    if (count >= MAX_CAPTURED_HEADERS) break;
    count += 1;
    const kl = k.toLowerCase();
    if (
      SENSITIVE_HEADER_KEYS.has(kl) ||
      kl.includes("token") ||
      kl.includes("secret") ||
      kl.includes("key") ||
      kl.includes("auth") ||
      kl.includes("cookie") ||
      kl.includes("session") ||
      kl.includes("credential") ||
      kl.includes("signature")
    ) {
      out[k] = "[REDACTED_HEADER]";
    } else {
      out[k] = String(v).slice(0, MAX_HEADER_VALUE_CHARS);
    }
  }
  return out;
}

export function mergeBoundedHeaders(existingHeaders, incomingHeaders) {
  const merged = { ...(existingHeaders || {}) };
  const cleaned = stripSensitiveHeaders(incomingHeaders);
  for (const [k, v] of Object.entries(cleaned)) {
    if (Object.keys(merged).length >= MAX_CAPTURED_HEADERS && !(k in merged)) break;
    if (!(k in merged) || merged[k] === "" || v === "[REDACTED_HEADER]") {
      merged[k] = v;
    }
  }
  return merged;
}

export const MAX_POST_DATA_PREVIEW_CHARS = 512;
const SENSITIVE_POST_KEY_RE =
  /(?:^|[_-])(?:pass(?:word|wd|code|phrase)?|pwd|secret|token|auth(?:orization)?|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|cookie|session(?:[_-]?id)?|sid|jwt|bearer|cred(?:ential)?s?|cv[vc]|card[_-]?(?:number|num|no)|credit[_-]?card|ssn|otp|pin|csrf|xsrf)(?:$|[_-])|password|passwd|secret|token|authorization|apikey|api_key|api-key|access_token|refresh_token|id_token|client_secret|private_key/i;

function isSensitivePostKey(key) {
  const norm = String(key || "")
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/[\s.-]+/g, "_")
    .toLowerCase()
    .trim();
  if (!norm) return false;
  return SENSITIVE_POST_KEY_RE.test(norm);
}

function redactJsonValue(val, depth = 0) {
  if (depth > 8 || val == null) return val;
  if (typeof val === "string") {
    return /^bearer\s+\S+/i.test(val.trim()) ? "Bearer [REDACTED]" : val;
  }
  if (Array.isArray(val)) {
    return val.slice(0, 50).map((item) => redactJsonValue(item, depth + 1));
  }
  if (typeof val === "object") {
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      out[k] = isSensitivePostKey(k) ? "[REDACTED]" : redactJsonValue(v, depth + 1);
    }
    return out;
  }
  return val;
}

export function redactPostDataPreview(rawPostData, maxChars = MAX_POST_DATA_PREVIEW_CHARS) {
  if (typeof rawPostData !== "string" || !rawPostData) return "";
  const limit = Math.max(32, Number(maxChars || MAX_POST_DATA_PREVIEW_CHARS));
  const trimmed = rawPostData.trim();
  let redacted = "";

  // 1. Structured JSON body (bounded size to avoid SW CPU spikes on huge uploads)
  if (rawPostData.length <= 16384 && (trimmed.startsWith("{") || trimmed.startsWith("["))) {
    try {
      const parsed = JSON.parse(trimmed);
      redacted = JSON.stringify(redactJsonValue(parsed));
    } catch {}
  }

  // 2. application/x-www-form-urlencoded body
  if (!redacted && !trimmed.startsWith("{") && !trimmed.startsWith("[") && !trimmed.includes("\n") && trimmed.includes("=")) {
    const sample = rawPostData.slice(0, 4096);
    const parts = sample.split("&");
    if (parts.every((p) => p === "" || p.includes("="))) {
      redacted = parts
        .map((part) => {
          const eq = part.indexOf("=");
          if (eq < 0) return part;
          const rawKey = part.slice(0, eq);
          let decodedKey = rawKey;
          try {
            decodedKey = decodeURIComponent(rawKey.replace(/\+/g, " "));
          } catch {}
          if (isSensitivePostKey(decodedKey)) {
            return `${rawKey}=[REDACTED]`;
          }
          const rawVal = part.slice(eq + 1);
          if (/^bearer(?:%20|\+|\s)+/i.test(rawVal)) {
            return `${rawKey}=Bearer+[REDACTED]`;
          }
          return part;
        })
        .join("&");
    }
  }

  // 3. Fallback for truncated/invalid JSON, multipart/form-data, or raw text
  if (!redacted) {
    let text = rawPostData.slice(0, 4096);
    // JSON-like "key": "value" | number | boolean | unclosed truncated string
    text = text.replace(
      /("([^"\\]{1,64})"\s*:\s*)(?:"(?:[^"\\]|\\.)*(?:"|$)|true|false|null|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/g,
      (full, prefix, key) => (isSensitivePostKey(key) ? `${prefix}"[REDACTED]"` : full)
    );
    // multipart/form-data parts
    text = text.replace(
      /(name="([^"]{1,64})"[^\r\n]*\r?\n(?:[^\r\n]+\r?\n)*\r?\n)([\s\S]*?)(?=\r?\n--|$)/gi,
      (full, header, key) => (isSensitivePostKey(key) ? `${header}[REDACTED]` : full)
    );
    // Inline key=value pairs (form or header-like)
    text = text.replace(
      /(^|[&;\s])([A-Za-z0-9_.-]{1,64})(=)([^&\r\n]*)/g,
      (full, sep, key, eq) => (isSensitivePostKey(key) ? `${sep}${key}${eq}[REDACTED]` : full)
    );
    // Authorization headers and Bearer tokens
    text = text.replace(
      /(authorization\s*[:=]\s*)(?:bearer\s+)?[^\s,&;"'}\]]+/gi,
      "$1[REDACTED]"
    );
    text = text.replace(/\bbearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, "Bearer [REDACTED]");
    redacted = text;
  }

  if (redacted.length > limit) {
    return `${redacted.slice(0, limit - 3)}...`;
  }
  return redacted;
}

function formatPreviewPropValue(prop) {
  if (!prop) return "undefined";
  if (prop.type === "string") return JSON.stringify(String(prop.value ?? ""));
  if (prop.subtype === "null") return "null";
  if (prop.type === "undefined") return "undefined";
  if (prop.value !== undefined) return String(prop.value);
  if (prop.valuePreview && Array.isArray(prop.valuePreview.properties)) {
    return prop.valuePreview.subtype === "array" ? "[...]" : "{...}";
  }
  return prop.subtype || prop.type || "";
}

export function formatRemoteObject(arg) {
  if (!arg) return "";
  if (arg.value !== undefined) {
    return typeof arg.value === "string" ? arg.value : JSON.stringify(arg.value);
  }
  if (arg.subtype === "error" && arg.description && arg.description.includes("\n")) {
    return arg.description;
  }
  const preview = arg.preview;
  if (preview && Array.isArray(preview.properties)) {
    const isArray = arg.subtype === "array" || preview.subtype === "array";
    if (preview.properties.length > 0) {
      const MAX_PROPS = 6;
      const MAX_CHARS = 240;
      const shown = preview.properties.slice(0, MAX_PROPS);
      const parts = shown.map((p) => {
        const val = formatPreviewPropValue(p);
        return isArray ? val : `${p.name}: ${val}`;
      });
      if (preview.overflow || preview.properties.length > MAX_PROPS) {
        parts.push("...");
      }
      const open = isArray ? "[" : "{";
      const close = isArray ? "]" : "}";
      let formatted = `${open}${parts.join(", ")}${close}`;
      if (formatted.length > MAX_CHARS) {
        formatted = `${formatted.slice(0, MAX_CHARS - 4)}...${close}`;
      }
      return formatted;
    }
    if (!Array.isArray(preview.entries) || preview.entries.length === 0) {
      if (isArray) return "[]";
      if (!arg.description || arg.description === "Object") return "{}";
    }
  }
  if (arg.description) return arg.description;
  if (arg.unserializableValue) return arg.unserializableValue;
  return arg.type || "";
}
