/**
 * The user's own permission-mode choices, kept across extension reloads and Chrome restarts (W5_MODES).
 *
 * The Hub resets the side-panel mode and the terminal sessions mode to Ask first whenever a new
 * browser session claims a new control key: whoever held the previous key (an earlier session, or a
 * local process that raced for the extension slot) may have relaxed them. The control key lives in
 * chrome.storage.session, so every extension reload and Chrome restart claims a new one. The real
 * extension then puts back what the user chose:
 *
 * - Stored in the extension origin's IndexedDB (lib/mode_store.js), not chrome.storage.local.
 * - Saved: only the user's explicit changes made in this extension's side panel, and only once the Hub
 *   confirmed them (the policy_state that answers the change). A value merely reported by the Hub is
 *   never saved. One exception, which only ever tightens: when the Hub's safety gate downgrades a mode
 *   to Ask first (policy_state.auto_downgraded), the saved choice for that setting follows, so a
 *   restore never undoes the safety gate.
 * - Restored: after auth_ok shows control_status "claimed" AND policy_reset true (the Hub really reset
 *   the policy for this new key), with one policy_update signed exactly like the side panel's own
 *   control messages (lib/control_auth.js). A refusal is reported once and never retried.
 */

export const SAVED_MODES_KEY = "savedPermissionModes";
export const PERMISSION_MODES = Object.freeze(["strict", "balanced", "autonomous", "unattended"]);
export const TERMINAL_INHERIT = "inherit";
export const MODE_LABELS = Object.freeze({
  strict: "Ask first",
  balanced: "Balanced",
  autonomous: "Smart auto",
  unattended: "Hands-free",
});
export const TERMINAL_MODE_HINT = "For agy or other MCP clients started outside this panel.";
const MODE_RANK = { strict: 0, balanced: 1, autonomous: 2, unattended: 3 };
// A side-panel change the Hub has not confirmed within this time is forgotten (never saved later)
const PENDING_TTL_MS = 30_000;

export function isPermissionMode(value) {
  return PERMISSION_MODES.includes(value);
}

export function isTerminalChoice(value) {
  return value === TERMINAL_INHERIT || isPermissionMode(value);
}

/** The Hub snapshot's terminal_mode (null = same as the side panel) as a select value. */
export function terminalChoiceOf(policy) {
  const value = policy?.terminal_mode;
  return isPermissionMode(value) ? value : TERMINAL_INHERIT;
}

export function modeLabel(mode) {
  return MODE_LABELS[mode] || MODE_LABELS.strict;
}

export function terminalLabel(choice) {
  return isPermissionMode(choice) ? MODE_LABELS[choice] : "Same as side panel";
}

/** The one-line hint under "Terminal sessions"; says so plainly when they are more relaxed than this panel. */
export function terminalModeHint(terminalChoice, sidepanelMode) {
  if (
    isPermissionMode(terminalChoice) &&
    isPermissionMode(sidepanelMode) &&
    MODE_RANK[terminalChoice] > MODE_RANK[sidepanelMode]
  ) {
    return `${TERMINAL_MODE_HINT} Terminal sessions are more relaxed than this panel: ${MODE_LABELS[terminalChoice]} vs ${MODE_LABELS[sidepanelMode]}.`;
  }
  return TERMINAL_MODE_HINT;
}

/** Saved values, validated: {mode?, terminal_mode?} or null when nothing usable is saved. */
export function normalizeSavedModes(raw) {
  if (!raw || typeof raw !== "object") return null;
  const out = {};
  if (isPermissionMode(raw.mode)) out.mode = raw.mode;
  if (isTerminalChoice(raw.terminal_mode)) out.terminal_mode = raw.terminal_mode;
  return Object.keys(out).length ? out : null;
}

function modeFields(update) {
  const out = {};
  if (isPermissionMode(update?.mode)) out.mode = update.mode;
  if (isTerminalChoice(update?.terminal_mode)) out.terminal_mode = update.terminal_mode;
  return out;
}

function policyMatches(policy, wanted) {
  if (!policy || typeof policy !== "object") return false;
  if (wanted.mode !== undefined && policy.mode !== wanted.mode) return false;
  if (wanted.terminal_mode !== undefined && terminalChoiceOf(policy) !== wanted.terminal_mode) return false;
  return true;
}

function describeSaved(saved) {
  const parts = [];
  if (saved.mode) parts.push(`side panel ${modeLabel(saved.mode)}`);
  if (saved.terminal_mode) parts.push(`terminal sessions ${terminalLabel(saved.terminal_mode)}`);
  return parts.join(", ");
}

export function restoredNotice(policy) {
  return `Restored your saved modes: side panel ${modeLabel(policy?.mode)}, terminal sessions ${terminalLabel(terminalChoiceOf(policy))}.`;
}

export function restoreFailedNotice(saved, reason) {
  return (
    `Could not restore your saved modes (${describeSaved(saved)}): ${reason}. ` +
    "The side panel and terminal sessions stay on Ask first until you set them again in Settings."
  );
}

/**
 * storage: { get(keys) -> Promise<object>, set(obj) -> Promise }: the worker's IndexedDB adapter
 * (lib/mode_store.js), never chrome.storage.local, which page renderers can reach.
 * onPolicyState / onControlRejected decide synchronously; storage writes run in order behind flush().
 */
export function createModeMemory({ storage, now = () => Date.now() } = {}) {
  let pendingMode = null; // { value, at }
  let pendingTerminalMode = null; // { value, at }
  let pendingRestore = null; // { wanted: {mode?, terminal_mode?}, at }
  let writes = Promise.resolve();

  const fresh = (entry) => entry && now() - entry.at <= PENDING_TTL_MS;
  const queue = (fn) => {
    writes = writes.then(fn).catch(() => {});
    return writes;
  };

  async function load() {
    try {
      const got = await storage.get([SAVED_MODES_KEY]);
      return normalizeSavedModes(got?.[SAVED_MODES_KEY]);
    } catch {
      return null;
    }
  }

  function merge(change) {
    return queue(async () => {
      const current = (await load()) || {};
      await storage.set({ [SAVED_MODES_KEY]: { ...current, ...change, saved_at: now() } });
    });
  }

  return {
    load,
    /** Wait until every queued storage write has finished. */
    flush: () => writes,

    /** The side panel sent a policy_update: remember its mode choices per field until the Hub confirms them. */
    noteUserChange(update) {
      const change = modeFields(update);
      if (!Object.keys(change).length) return false;
      const ts = now();
      if (change.mode !== undefined) pendingMode = { value: change.mode, at: ts };
      if (change.terminal_mode !== undefined) pendingTerminalMode = { value: change.terminal_mode, at: ts };
      return true;
    },

    /** A policy_state from the Hub. Returns { notice } when it is the answer to a restore. */
    onPolicyState(msg) {
      const policy = msg?.policy;
      const out = {};
      const confirmed = {};
      if (fresh(pendingMode)) {
        if (policy && typeof policy === "object" && policy.mode === pendingMode.value) {
          confirmed.mode = pendingMode.value;
          pendingMode = null;
        }
      } else if (pendingMode) {
        pendingMode = null;
      }
      if (fresh(pendingTerminalMode)) {
        if (policy && typeof policy === "object" && terminalChoiceOf(policy) === pendingTerminalMode.value) {
          confirmed.terminal_mode = pendingTerminalMode.value;
          pendingTerminalMode = null;
        }
      } else if (pendingTerminalMode) {
        pendingTerminalMode = null;
      }
      if (Object.keys(confirmed).length) {
        merge(confirmed);
      }
      if (msg?.auto_downgraded === "mode" || msg?.auto_downgraded === "terminal_mode") {
        const slot = msg.auto_downgraded;
        queue(async () => {
          const current = await load();
          // Respect the user's explicit Hands-free ("unattended") choice: never silently overwrite it.
          if (current && current[slot] !== "unattended") {
            await storage.set({ [SAVED_MODES_KEY]: { ...current, [slot]: "strict", saved_at: now() } });
          }
        });
      }
      // The reset (and every other Hub notice) carries a notice; the answer to the restore does not
      if (pendingRestore && !msg?.notice) {
        if (!fresh(pendingRestore)) {
          pendingRestore = null;
        } else if (policyMatches(policy, pendingRestore.wanted)) {
          pendingRestore = null;
          out.notice = restoredNotice(policy);
        }
      }
      return out;
    },

    /** The Hub refused a policy_update (control_rejected). Returns { notice } if it was the restore. */
    onControlRejected(msg) {
      if (msg?.rejected_type !== "policy_update") return {};
      if (msg?.rejected_field === "mode") {
        pendingMode = null;
      } else if (msg?.rejected_field === "terminal_mode") {
        pendingTerminalMode = null;
      } else {
        pendingMode = null;
        pendingTerminalMode = null;
      }
      if (!pendingRestore) return {};
      const { wanted } = pendingRestore;
      pendingRestore = null;
      const reason = String(msg.error || "the Local Hub refused it").slice(0, 200);
      return { notice: restoreFailedNotice(wanted, `the Local Hub refused it (${reason})`) };
    },

    expectRestore(wanted) {
      pendingRestore = { wanted: { ...wanted }, at: now() };
    },

    cancelRestore() {
      pendingRestore = null;
    },
  };
}

/**
 * After auth_ok: put the user's saved modes back when the Hub reset them for this new key.
 * Returns { status: "skipped" | "nothing_saved" | "sent" | "failed", notice? }.
 */
export async function restoreSavedModes({ authOk, memory, hub, loadKey, sign }) {
  if (authOk?.control_status !== "claimed" || authOk?.policy_reset !== true) return { status: "skipped" };
  const saved = await memory.load();
  if (!saved) return { status: "nothing_saved" };
  const payload = { type: "policy_update", ...saved };
  let key = null;
  try {
    key = await loadKey();
  } catch {
    key = null;
  }
  if (!key) {
    return { status: "failed", notice: restoreFailedNotice(saved, "this browser session has no approval key to sign with") };
  }
  let signed = null;
  try {
    signed = await sign(key, payload);
  } catch (err) {
    return { status: "failed", notice: restoreFailedNotice(saved, `signing failed (${err?.message || err})`) };
  }
  memory.expectRestore(saved);
  if (!hub.send(signed)) {
    memory.cancelRestore();
    return { status: "failed", notice: restoreFailedNotice(saved, "the Local Hub connection closed") };
  }
  return { status: "sent", payload };
}
