/**
 * Zero-Network Sandboxed Code-Mode tool (`browser_run_script`).
 *
 * Executes short JavaScript data-processing scripts inside an MV3 offscreen
 * document hosting an opaque-origin `sandbox/js_kernel.html` iframe (`connect-src 'none'`).
 * Scripts may invoke ONLY strict read-only silent RPC operations (`READ_ONLY_KERNEL_OPS`,
 * max 12 calls per run), with `assertCanAccessTab`, `policy.validateUrl`, and
 * `localNetworkGateFor` re-verified on every single RPC call.
 */

import { preAttachDialogMessage } from "../cdp.js";
import { createToolRunContext, localNetworkStopError, randomToken } from "./context.js";
import { MEDIA_UTIL_TOOLS } from "./media_util_tools.js";
import { READ_TOOLS } from "./read_tools.js";
import { TAB_TOOLS } from "./tab_tools.js";

export const OFFSCREEN_SANDBOX_URL = "offscreen_sandbox.html";
export const MAX_KERNEL_RPC_CALLS = 12;
export const MAX_KERNEL_RESULT_CHARS = 16_000;
export const MAX_CODE_CHARS = 16_000;
export const MAX_KERNEL_CODE_CHARS = MAX_CODE_CHARS;
export const DEFAULT_TIMEOUT_MS = 8_000;

const SENSITIVE_NETWORK_KEYS = Object.freeze(
  new Set([
    "requestheaders",
    "responseheaders",
    "headers",
    "cookies",
    "cookie",
    "set-cookie",
    "authorization",
    "proxy-authorization",
  ])
);

export const READ_ONLY_KERNEL_OPS = Object.freeze(
  new Set([
    "read_page",
    "get_page_text",
    "extract_structured",
    "find_elements",
    "find_text",
    "list_tabs",
    "read_console",
    "read_network",
    "get_selection",
  ])
);

const OP_TO_TOOL_NAME = Object.freeze({
  read_page: "browser_read_page",
  get_page_text: "browser_get_page_text",
  extract_structured: "browser_extract_structured",
  find_elements: "browser_find_elements",
  find_text: "browser_find_text",
  list_tabs: "browser_list_tabs",
  read_console: "browser_read_console",
  read_network: "browser_read_network",
  get_selection: "browser_get_selection",
});

const READ_ONLY_DESCRIPTOR_BY_NAME = new Map();
for (const desc of [...READ_TOOLS, ...TAB_TOOLS, ...MEDIA_UTIL_TOOLS]) {
  if (Object.values(OP_TO_TOOL_NAME).includes(desc.name)) {
    READ_ONLY_DESCRIPTOR_BY_NAME.set(desc.name, desc);
  }
}

/** @type {Map<string, (op: string, args: Record<string, any>) => Promise<any>>} */
const activeKernelRuns = new Map();
let kernelRpcListenerTarget = null;
/** @type {Promise<boolean> | null} */
let inflightOffscreenCreate = null;

function ensureKernelRpcListener() {
  const ev = typeof chrome !== "undefined" ? chrome?.runtime?.onMessage : null;
  if (!ev || typeof ev.addListener !== "function" || kernelRpcListenerTarget === ev) return;
  ev.addListener((msg, sender, sendResponse) => {
    if (sender?.id && chrome.runtime?.id && sender.id !== chrome.runtime.id) return false;
    if (!msg || typeof msg !== "object" || msg.__agyOffscreenKernelRpc !== 1) return false;
    const handler = activeKernelRuns.get(String(msg.runId || ""));
    if (!handler) {
      sendResponse({ ok: false, error: "Unknown or completed kernel runId." });
      return false;
    }
    Promise.resolve()
      .then(() => handler(String(msg.op || ""), msg.args && typeof msg.args === "object" ? msg.args : {}))
      .then((data) => sendResponse({ ok: true, data }))
      .catch((err) => sendResponse({ ok: false, error: err instanceof Error ? err.message : String(err) }));
    return true;
  });
  kernelRpcListenerTarget = ev;
}

async function hasExistingOffscreenSandbox() {
  if (typeof chrome === "undefined") return false;
  if (typeof chrome.runtime?.getContexts === "function" && typeof chrome.runtime?.getURL === "function") {
    try {
      const targetUrl = chrome.runtime.getURL(OFFSCREEN_SANDBOX_URL);
      const contexts = await chrome.runtime.getContexts({
        contextTypes: ["OFFSCREEN_DOCUMENT"],
        documentUrls: [targetUrl],
      });
      if (Array.isArray(contexts) && contexts.length > 0) return true;
    } catch {}
  }
  if (typeof chrome.offscreen?.hasDocument === "function") {
    try {
      const exists = await chrome.offscreen.hasDocument();
      if (exists) return true;
    } catch {}
  }
  return false;
}

export async function ensureOffscreenSandbox() {
  if (await hasExistingOffscreenSandbox()) return true;
  if (typeof chrome === "undefined" || typeof chrome.offscreen?.createDocument !== "function") {
    return false;
  }
  if (inflightOffscreenCreate) return inflightOffscreenCreate;
  const task = (async () => {
    try {
      await chrome.offscreen.createDocument({
        url: OFFSCREEN_SANDBOX_URL,
        reasons: ["IFRAME_SCRIPTING"],
        justification: "Zero-network JS data processing sandbox",
      });
      return true;
    } catch (err) {
      const msg = String(err?.message || err || "");
      if (/single offscreen document|already exists/i.test(msg)) {
        return true;
      }
      throw err;
    }
  })().finally(() => {
    if (inflightOffscreenCreate === task) inflightOffscreenCreate = null;
  });
  inflightOffscreenCreate = task;
  return task;
}

function sanitizeRpcArgs(raw, callerScope) {
  const out = {};
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    for (const k of Object.keys(raw)) {
      if (
        k === "__proto__" ||
        k === "constructor" ||
        k === "prototype" ||
        k === "call_mode" ||
        k.startsWith("_")
      ) {
        continue;
      }
      out[k] = raw[k];
    }
  }
  if (callerScope !== undefined) {
    out._session_scope = callerScope;
  }
  return out;
}

function stripNetworkSensitiveFields(value, seen = new WeakSet()) {
  if (!value || typeof value !== "object") return value;
  if (seen.has(value)) return "[Circular]";
  seen.add(value);
  if (Array.isArray(value)) {
    return value.map((item) => stripNetworkSensitiveFields(item, seen));
  }
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (SENSITIVE_NETWORK_KEYS.has(k.toLowerCase())) continue;
    out[k] = stripNetworkSensitiveFields(v, seen);
  }
  return out;
}

function parseStrictOrigin(rawUrl) {
  try {
    const u = new URL(String(rawUrl || ""));
    return u.origin && u.origin !== "null" ? u.origin : "";
  } catch {
    return "";
  }
}

function validateTabUrlsFailClosed(tab, { policy, assertApprovedOrigin, localNetworkGateFor, toolLabel }) {
  const committedUrl = typeof tab?.url === "string" ? tab.url.trim() : "";
  const pendingUrl = typeof tab?.pendingUrl === "string" ? tab.pendingUrl.trim() : "";
  const urlsToCheck = [];
  if (committedUrl) urlsToCheck.push(committedUrl);
  if (pendingUrl && pendingUrl !== committedUrl) urlsToCheck.push(pendingUrl);

  if (urlsToCheck.length === 0) {
    const err = new Error(`Extension security policy denied ${toolLabel}: tab has no verified http/https URL`);
    err.errorCode = "policy_blocked";
    throw err;
  }

  for (const candidateUrl of urlsToCheck) {
    if (typeof assertApprovedOrigin === "function") {
      assertApprovedOrigin(candidateUrl);
    }
    const urlCheck = policy.validateUrl(candidateUrl);
    if (!urlCheck?.allowed) {
      const err = new Error(
        `Extension security policy denied ${toolLabel}: ${urlCheck?.reason || "URL denied"}`
      );
      err.errorCode = "policy_blocked";
      throw err;
    }
    const localGate = localNetworkGateFor(tab, candidateUrl);
    if (localGate) {
      throw localNetworkStopError(localGate.block, { phase: "before", tool: toolLabel });
    }
  }

  if (committedUrl && pendingUrl && committedUrl !== pendingUrl) {
    const committedOrigin = parseStrictOrigin(committedUrl);
    const pendingOrigin = parseStrictOrigin(pendingUrl);
    if (!committedOrigin || !pendingOrigin || committedOrigin !== pendingOrigin) {
      const err = new Error(
        `Extension security policy denied ${toolLabel}: tab is mid-navigation across origins (${committedOrigin || "invalid"} -> ${pendingOrigin || "invalid"}).`
      );
      err.errorCode = "policy_blocked";
      throw err;
    }
  }

  return pendingUrl || committedUrl;
}

function teardownOffscreenDocumentBestEffort() {
  try {
    const res = chrome?.offscreen?.closeDocument?.();
    if (res && typeof res.catch === "function") {
      res.catch(() => {});
    }
  } catch {}
}

function capKernelResult(rawVal, alreadyTruncated = false) {
  if (rawVal === undefined) {
    return { value: null, truncated: Boolean(alreadyTruncated) };
  }
  if (typeof rawVal === "string") {
    if (rawVal.length <= MAX_KERNEL_RESULT_CHARS) {
      return { value: rawVal, truncated: Boolean(alreadyTruncated) };
    }
    return { value: rawVal.slice(0, MAX_KERNEL_RESULT_CHARS), truncated: true };
  }
  const seen = new WeakSet();
  let serialized = "";
  try {
    serialized = JSON.stringify(rawVal, (key, v) => {
      if (key === "__proto__" || key === "constructor" || key === "prototype") return undefined;
      if (typeof v === "bigint") return v.toString();
      if (typeof v === "object" && v !== null) {
        if (seen.has(v)) return "[Circular]";
        seen.add(v);
      }
      return v;
    });
  } catch {
    serialized = String(rawVal);
  }
  if (typeof serialized !== "string") {
    return { value: null, truncated: Boolean(alreadyTruncated) };
  }
  if (serialized.length <= MAX_KERNEL_RESULT_CHARS) {
    try {
      return { value: JSON.parse(serialized), truncated: Boolean(alreadyTruncated) };
    } catch {
      return { value: serialized, truncated: Boolean(alreadyTruncated) };
    }
  }
  return { value: serialized.slice(0, MAX_KERNEL_RESULT_CHARS), truncated: true };
}

async function runViaOffscreenHost({ runId, code, timeoutMs }) {
  const ready = await ensureOffscreenSandbox();
  if (!ready) {
    throw new Error("chrome.offscreen API is unavailable; zero-network JS kernel sandbox cannot start.");
  }
  if (typeof chrome === "undefined" || typeof chrome.runtime?.sendMessage !== "function") {
    throw new Error("chrome.runtime.sendMessage is unavailable.");
  }
  let timer = null;
  const outerLimit = timeoutMs + 2_000;
  try {
    const reqPromise = Promise.resolve().then(() =>
      chrome.runtime.sendMessage({
        __agyOffscreenKernel: 1,
        action: "exec",
        runId,
        code,
        timeoutMs,
      })
    );
    reqPromise.catch(() => {});
    const timeoutPromise = new Promise((_, reject) => {
      timer = setTimeout(() => {
        // Tear down potentially wedged offscreen host (e.g. synchronous while(true){})
        // so subsequent sandbox runs start cleanly.
        teardownOffscreenDocumentBestEffort();
        reject(new Error(`Zero-network sandbox kernel timed out after ${timeoutMs}ms`));
      }, outerLimit);
      timer?.unref?.();
    });
    const res = await Promise.race([reqPromise, timeoutPromise]);
    if (!res || typeof res !== "object") {
      throw new Error("Offscreen sandbox returned an empty response.");
    }
    if (res.ok === false && /offscreen kernel host timed out/i.test(String(res.error || ""))) {
      teardownOffscreenDocumentBestEffort();
    }
    return res;
  } finally {
    if (timer != null) clearTimeout(timer);
  }
}

export const CODEMODE_TOOLS = [
  {
    name: "browser_run_script",
    tabBound: false,
    readOnly: true,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: false,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: () => false,
    async execute(runCtx) {
      const {
        ctx,
        policy,
        cdp,
        tool,
        args,
        opts,
        callerScope,
        assertApprovedOrigin,
        resolveScopedTab,
        localNetworkGateFor,
      } = runCtx;

      // 1. Enterprise feature-flag kill-switch
      if (typeof policy?.isFeatureDisabled === "function" && policy.isFeatureDisabled("code_mode")) {
        const err = new Error("Enterprise security policy has disabled Code-Mode (browser_run_script).");
        err.errorCode = "policy_blocked";
        throw err;
      }

      const code = typeof args.code === "string" ? args.code : "";
      if (!code.trim()) {
        const msg = "Validation error: browser_run_script requires a non-empty 'code' string.";
        return {
          ok: false,
          error: msg,
          result: { ok: false, error: msg },
          currentUrl: "",
        };
      }
      if (code.length > MAX_KERNEL_CODE_CHARS) {
        const msg = `Validation error: browser_run_script code exceeds maximum length of ${MAX_KERNEL_CODE_CHARS} characters.`;
        return {
          ok: false,
          error: msg,
          result: { ok: false, error: msg },
          currentUrl: "",
        };
      }

      const rawTimeout = Number(args.timeout_ms ?? args.timeoutMs ?? DEFAULT_TIMEOUT_MS);
      const timeoutMs =
        typeof (args.timeout_ms ?? args.timeoutMs) !== "boolean" && Number.isFinite(rawTimeout) && rawTimeout > 0
          ? Math.max(500, Math.min(Math.round(rawTimeout), 15_000))
          : DEFAULT_TIMEOUT_MS;

      // 2. Resolve tab & enforce tab isolation + dual URL/pendingUrl policy + local-network gate
      const tab = await resolveScopedTab(args.tab_id);
      const liveTabUrl = validateTabUrlsFailClosed(tab, {
        policy,
        assertApprovedOrigin,
        localNetworkGateFor,
        toolLabel: tool,
      });
      const pinnedOrigin = parseStrictOrigin(liveTabUrl);

      const pendingDlg = cdp?.getPendingDialog?.(tab.id);
      if (pendingDlg) {
        throw new Error(
          pendingDlg.openedBeforeDebugger
            ? preAttachDialogMessage(tab.id)
            : `Tab ${tab.id} has an open JavaScript ${pendingDlg.type || "modal"} dialog. Call browser_handle_dialog first.`
        );
      }

      // 3. Build strictly allowlisted silent read-only RPC dispatcher (max 12 calls/run)
      let rpcCalls = 0;
      const dispatchKernelRpc = async (rawOp, rawArgs = {}) => {
        const op = typeof rawOp === "string" ? rawOp.trim() : "";
        if (!READ_ONLY_KERNEL_OPS.has(op)) {
          throw new Error(
            `Blocked disallowed kernel RPC op "${op || "<empty>"}": only read-only operations are permitted.`
          );
        }
        if (rpcCalls >= MAX_KERNEL_RPC_CALLS) {
          throw new Error(
            `Kernel script exceeded maximum of ${MAX_KERNEL_RPC_CALLS} silent RPC calls per run.`
          );
        }
        rpcCalls += 1;

        const mappedTool = OP_TO_TOOL_NAME[op];
        const desc = READ_ONLY_DESCRIPTOR_BY_NAME.get(mappedTool);
        if (!desc) {
          throw new Error(`Read-only kernel RPC handler unavailable for "${op}".`);
        }

        const safeArgs = sanitizeRpcArgs(rawArgs, callerScope);

        // Pin silent RPCs strictly to the single Hub-evaluated tab.id so untrusted script
        // code cannot silently read arbitrary sensitive user tabs.
        const explicitTabArg =
          rawArgs && typeof rawArgs === "object"
            ? (rawArgs.tab_id ?? rawArgs.tabId)
            : undefined;
        if (explicitTabArg !== undefined && explicitTabArg !== null) {
          const requestedTabId = Number(explicitTabArg);
          if (!Number.isInteger(requestedTabId) || requestedTabId !== tab.id) {
            const err = new Error(
              `Kernel RPC "${op}" denied by extension security policy: scripts are pinned to tab ${tab.id} and cannot access tab ${String(explicitTabArg)}.`
            );
            err.errorCode = "policy_blocked";
            throw err;
          }
        }
        safeArgs.tab_id = tab.id;
        delete safeArgs.tabId;

        if (op === "list_tabs") {
          const subRunCtx = createToolRunContext(ctx, mappedTool, safeArgs, opts);
          const out = await desc.execute(subRunCtx);
          return out?.result ?? out;
        }

        // Re-verify pinned tab access + live url/pendingUrl policy + origin + local-network guard on EVERY RPC!
        const rpcTab = await resolveScopedTab(tab.id);
        const rpcUrl = validateTabUrlsFailClosed(rpcTab, {
          policy,
          assertApprovedOrigin,
          localNetworkGateFor,
          toolLabel: `Kernel RPC "${op}"`,
        });
        const rpcOrigin = parseStrictOrigin(rpcUrl);
        if (pinnedOrigin && rpcOrigin && rpcOrigin !== pinnedOrigin) {
          const err = new Error(
            `Kernel RPC "${op}" denied by extension security policy: pinned tab ${tab.id} navigated to a different origin (${pinnedOrigin} -> ${rpcOrigin}).`
          );
          err.errorCode = "policy_blocked";
          throw err;
        }

        const subRunCtx = createToolRunContext(
          ctx,
          mappedTool,
          { ...safeArgs, tab_id: tab.id },
          { ...opts, pinnedTabId: tab.id }
        );
        const out = await desc.execute(subRunCtx, {
          tab: rpcTab,
          liveTabUrl: rpcUrl,
          highlightPromise: Promise.resolve(),
        });
        const payload = out?.result ?? out;
        if (op === "read_network") {
          return stripNetworkSensitiveFields(payload);
        }
        return payload;
      };

      const runId = `kern_${Date.now()}_${randomToken().slice(0, 12)}`;
      const started = Date.now();
      const customExecutor =
        typeof ctx?.kernelExecutor === "function"
          ? ctx.kernelExecutor
          : typeof opts?.kernelExecutor === "function"
            ? opts.kernelExecutor
            : null;

      activeKernelRuns.set(runId, dispatchKernelRpc);
      if (!customExecutor) {
        ensureKernelRpcListener();
      }

      try {
        const execOut = customExecutor
          ? await customExecutor({ runId, code, timeoutMs, rpc: dispatchKernelRpc, tab })
          : await runViaOffscreenHost({ runId, code, timeoutMs });

        const durationMs = Math.max(0, Date.now() - started);
        if (execOut && typeof execOut === "object" && execOut.ok === false) {
          const errMsg = String(execOut.error || "Kernel script execution failed.");
          return {
            ok: false,
            error: errMsg,
            result: {
              ok: false,
              error: errMsg,
              rpc_calls: rpcCalls,
              duration_ms: durationMs,
              tab_id: tab.id,
            },
            currentUrl: liveTabUrl,
          };
        }

        const rawResult =
          execOut && typeof execOut === "object" && "result" in execOut ? execOut.result : execOut;
        const capped = capKernelResult(rawResult, Boolean(execOut?.truncated));
        return {
          result: {
            ok: true,
            result: capped.value,
            rpc_calls: rpcCalls,
            duration_ms: durationMs,
            truncated: capped.truncated,
            tab_id: tab.id,
          },
          currentUrl: liveTabUrl,
        };
      } catch (err) {
        const durationMs = Math.max(0, Date.now() - started);
        const errMsg = err instanceof Error ? err.message : String(err);
        return {
          ok: false,
          error: errMsg,
          result: {
            ok: false,
            error: errMsg,
            rpc_calls: rpcCalls,
            duration_ms: durationMs,
            tab_id: tab.id,
          },
          currentUrl: liveTabUrl,
        };
      } finally {
        activeKernelRuns.delete(runId);
      }
    },
  },
];
