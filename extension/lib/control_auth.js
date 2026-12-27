/**
 * In-memory control key shared by the extension's trusted pages and the local Hub.
 *
 * hub_token lives on disk, so any local process of this user can read it. It is enough to talk
 * to the Hub, but NOT to approve actions, change the permission mode, or resume after Stop.
 * Those control messages must be signed with a second key that is never written to disk:
 * - the service worker offers a fresh key to the Hub during the WebSocket handshake and keeps
 *   the accepted one in chrome.storage.session (memory only, trusted extension pages only);
 * - the Hub keeps it in process memory (hub/security.py ControlKeyAuthority);
 * - the Side Panel signs each control message with it, and the Hub acts only on the signed body.
 */

export const CONTROL_KEY_STORAGE_KEY = "agyControlKey";
export const CONTROL_MESSAGE_TYPES = new Set([
  "approval_decision",
  "policy_update",
  "resume",
  "save_site_instructions",
]);

const CONTROL_KEY_RE = /^[0-9a-f]{64}$/;
const HEX_RE = /^[0-9a-f]*$/i;
const PROOF_LABEL = "agy-control-proof:v1";
const MSG_LABEL = "agy-control-msg:v1";

export function isValidControlKey(value) {
  return typeof value === "string" && CONTROL_KEY_RE.test(value);
}

export function bytesToHex(bytes) {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function hexToBytes(hex) {
  const clean = String(hex || "");
  if (clean.length % 2 !== 0 || !HEX_RE.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function randomHex(byteLen) {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

export function generateControlKeyHex() {
  return randomHex(32);
}

async function hmacHex(keyHex, message) {
  const key = await crypto.subtle.importKey(
    "raw",
    hexToBytes(keyHex),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message));
  return bytesToHex(new Uint8Array(sig));
}

/** Proof that a reconnecting worker still holds the key it claimed (key itself is never re-sent). */
export function computeControlProof(keyHex, nonce, clientNonce, clientId) {
  return hmacHex(keyHex, `${PROOF_LABEL}:${nonce}:${clientNonce}:${clientId}`);
}

/** Sign one control message. The Hub verifies `control.sig` over `control.body` and acts on the body. */
export async function signControlPayload(keyHex, payload, { now = Date.now(), nonce = randomHex(16) } = {}) {
  const body = JSON.stringify(payload);
  const ts = Math.floor(Number(now));
  const sig = await hmacHex(keyHex, `${MSG_LABEL}\n${ts}\n${nonce}\n${body}`);
  return { ...payload, control: { v: 1, body, ts, nonce, sig } };
}

function sessionArea() {
  return globalThis.chrome?.storage?.session || null;
}

export async function loadControlKey(area = sessionArea()) {
  if (!area?.get) return null;
  try {
    const res = await area.get([CONTROL_KEY_STORAGE_KEY]);
    const key = res?.[CONTROL_KEY_STORAGE_KEY];
    return isValidControlKey(key) ? key : null;
  } catch {
    return null;
  }
}

export async function storeControlKey(keyHex, area = sessionArea()) {
  if (!area?.set || !isValidControlKey(keyHex)) return false;
  await area.set({ [CONTROL_KEY_STORAGE_KEY]: keyHex });
  return true;
}

/** Key store for HubSocketClient, backed by chrome.storage.session (never chrome.storage.local). */
export function createSessionControlKeyStore(area) {
  const pick = () => (area === undefined ? sessionArea() : area);
  return {
    load: () => loadControlKey(pick()),
    save: (keyHex) => storeControlKey(keyHex, pick()),
  };
}

/** Only the extension's own Side Panel page may open the "sidepanel" Port to the worker. */
export function isTrustedSidepanelSender(sender, runtime = globalThis.chrome?.runtime) {
  if (!sender || !runtime?.id || sender.id !== runtime.id) return false;
  let base = "";
  try {
    base = runtime.getURL("sidepanel.html");
  } catch {
    return false;
  }
  const url = String(sender.url || "");
  return url === base || url.startsWith(`${base}?`) || url.startsWith(`${base}#`);
}

function defaultCanSign() {
  return Boolean(globalThis.crypto?.subtle && globalThis.chrome?.storage?.session?.get);
}

/**
 * Ordered sender for the Side Panel. Control messages are signed (async WebCrypto); every other
 * message keeps its original order behind them, and is posted synchronously when nothing is queued.
 * Without a key the message goes out unsigned: the Hub rejects it and the worker restores the
 * approval card or mode and tells the user, so nothing is silently lost.
 */
export function createControlSender({ post, loadKey = loadControlKey, canSign = defaultCanSign }) {
  let pending = 0;
  let chain = Promise.resolve();

  async function deliver(payload) {
    if (!CONTROL_MESSAGE_TYPES.has(payload?.type)) {
      post(payload);
      return;
    }
    let key = null;
    try {
      key = await loadKey();
    } catch {
      key = null;
    }
    if (!key) {
      post(payload);
      return;
    }
    let signed = null;
    try {
      signed = await signControlPayload(key, payload);
    } catch {
      signed = null;
    }
    post(signed || payload);
  }

  function send(payload) {
    const isControl = CONTROL_MESSAGE_TYPES.has(payload?.type);
    if (pending === 0 && (!isControl || !canSign())) {
      post(payload);
      return;
    }
    pending += 1;
    chain = chain
      .then(() => deliver(payload))
      .catch(() => {})
      .finally(() => {
        pending -= 1;
      });
  }

  return {
    send,
    get pendingCount() {
      return pending;
    },
  };
}
