/**
 * Zero-Network MV3 Sandboxed JavaScript Kernel (`extension/sandbox/js_kernel.js`).
 *
 * Runs inside an opaque-origin MV3 `sandbox` page (`connect-src 'none'; default-src 'none'`).
 * Receives `{ __agyKernel: 1, runId, code, timeoutMs }` via `window.addEventListener("message")`
 * (with optional dedicated `MessageChannel` port in `event.ports[0]`), executes `code` inside
 * a shadowed async scope with network/WebRTC globals disabled and frozen host intrinsics,
 * exposes ONLY the read-only `agy` RPC proxy back to the parent offscreen host, enforces
 * `timeoutMs` (`500..15_000`, default `8_000`), and returns a JSON-serialized result capped
 * at `16_000` chars.
 */

(function initAgyZeroNetworkKernel() {
  "use strict";

  const MAX_RESULT_CHARS = 16_000;
  const MIN_TIMEOUT_MS = 500;
  const MAX_TIMEOUT_MS = 15_000;
  const DEFAULT_TIMEOUT_MS = 8_000;
  const MAX_CODE_CHARS = 16_000;

  // Capture all host intrinsics BEFORE user code ever executes so mutating
  // Map.prototype / Promise.prototype / JSON / setTimeout / Function.prototype
  // cannot hijack RPC state, timeouts, or result delivery.
  const _FunctionCall = Function.prototype.call;
  const uncurry = (fn) => _FunctionCall.bind(fn);

  const _ObjectDefineProperty = Object.defineProperty;
  const _ObjectGetOwnPropertyDescriptor = Object.getOwnPropertyDescriptor;
  const _ObjectFreeze = Object.freeze;
  const _ObjectKeys = Object.keys;
  const _ObjectCreate = Object.create;
  const _ObjectGetPrototypeOf = Object.getPrototypeOf;

  const _Promise = Promise;
  const _PromiseResolve = Promise.resolve.bind(Promise);
  const _PromiseReject = Promise.reject.bind(Promise);
  const _promiseThen = uncurry(Promise.prototype.then);

  const _Map = Map;
  const _mapGet = uncurry(Map.prototype.get);
  const _mapSet = uncurry(Map.prototype.set);
  const _mapDelete = uncurry(Map.prototype.delete);
  const _mapForEach = uncurry(Map.prototype.forEach);

  const _WeakSet = WeakSet;
  const _weakSetHas = uncurry(WeakSet.prototype.has);
  const _weakSetAdd = uncurry(WeakSet.prototype.add);

  const _JSONStringify = JSON.stringify;
  const _JSONParse = JSON.parse;
  const _DateNow = Date.now;
  const _MathMax = Math.max;
  const _MathMin = Math.min;
  const _MathRound = Math.round;
  const _Number = Number;
  const _NumberIsFinite = Number.isFinite;
  const _String = String;
  const _Error = Error;
  const _ArrayIsArray = Array.isArray;
  const _strSlice = uncurry(String.prototype.slice);
  const _strTrim = uncurry(String.prototype.trim);

  const _setTimeout = setTimeout;
  const _clearTimeout = clearTimeout;

  const _MessagePortPostMessage =
    typeof MessagePort !== "undefined" &&
    MessagePort.prototype &&
    typeof MessagePort.prototype.postMessage === "function"
      ? uncurry(MessagePort.prototype.postMessage)
      : null;
  const _MessagePortStart =
    typeof MessagePort !== "undefined" &&
    MessagePort.prototype &&
    typeof MessagePort.prototype.start === "function"
      ? uncurry(MessagePort.prototype.start)
      : null;
  const _MessagePortClose =
    typeof MessagePort !== "undefined" &&
    MessagePort.prototype &&
    typeof MessagePort.prototype.close === "function"
      ? uncurry(MessagePort.prototype.close)
      : null;

  const parentWin = typeof window !== "undefined" ? window.parent : null;
  const _windowPostMessage =
    typeof window !== "undefined" && typeof window.postMessage === "function"
      ? window.postMessage.bind(window)
      : () => {};
  const postToParent =
    parentWin && typeof parentWin.postMessage === "function"
      ? parentWin.postMessage.bind(parentWin)
      : _windowPostMessage;

  const AsyncFunction = _ObjectGetPrototypeOf(async function () {}).constructor;

  // Frozen bundle of captured intrinsics kept strictly inside closure scope.
  const INTRINSICS = _ObjectFreeze({
    mapGet: _mapGet,
    mapSet: _mapSet,
    mapDelete: _mapDelete,
    mapForEach: _mapForEach,
    jsonStringify: _JSONStringify,
    jsonParse: _JSONParse,
    Promise: _Promise,
    setTimeout: _setTimeout,
    clearTimeout: _clearTimeout,
    defineProperty: _ObjectDefineProperty,
    postToParent,
  });

  function blockedStub(name) {
    return function blockedApi() {
      throw new _Error(`API "${name}" is disabled inside the zero-network JS kernel sandbox.`);
    };
  }

  function defineBlockedProperty(target, prop, message) {
    if (!target || (typeof target !== "object" && typeof target !== "function")) return;
    try {
      const desc = _ObjectGetOwnPropertyDescriptor(target, prop);
      if (desc && desc.configurable === false) return;
      _ObjectDefineProperty(target, prop, {
        value: function blockedNetworkApi() {
          throw new _Error(message);
        },
        writable: false,
        configurable: false,
      });
    } catch {}
  }

  // Defensively neutralize network + WebRTC constructors on globalThis.
  const BLOCKED_NET_GLOBALS = [
    "fetch",
    "XMLHttpRequest",
    "WebSocket",
    "EventSource",
    "RTCPeerConnection",
    "webkitRTCPeerConnection",
    "RTCDataChannel",
  ];
  for (let i = 0; i < BLOCKED_NET_GLOBALS.length; i += 1) {
    const netGlobal = BLOCKED_NET_GLOBALS[i];
    defineBlockedProperty(
      globalThis,
      netGlobal,
      `Network API "${netGlobal}" is disabled in zero-network sandbox.`
    );
  }

  // Neutralize navigator.sendBeacon on both navigator instance and Navigator.prototype (where configurable).
  try {
    if (typeof navigator !== "undefined" && navigator) {
      defineBlockedProperty(
        navigator,
        "sendBeacon",
        'Network API "navigator.sendBeacon" is disabled in zero-network sandbox.'
      );
      const navProto = _ObjectGetPrototypeOf(navigator);
      if (navProto && navProto !== Object.prototype) {
        defineBlockedProperty(
          navProto,
          "sendBeacon",
          'Network API "navigator.sendBeacon" is disabled in zero-network sandbox.'
        );
      }
    }
  } catch {}

  /** @type {Map<string, { resolve: (v: any) => void, reject: (e: Error) => void, runId: string, timer: any }>} */
  const pendingRpcs = new _Map();

  function sanitizePlainArgs(raw) {
    if (!raw || typeof raw !== "object" || _ArrayIsArray(raw)) return {};
    const out = {};
    const keys = _ObjectKeys(raw);
    for (let i = 0; i < keys.length; i += 1) {
      const k = keys[i];
      if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
      _ObjectDefineProperty(out, k, {
        value: raw[k],
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return out;
  }

  function serializeBoundedResult(val) {
    if (val === undefined) return { result: null, truncated: false };
    if (typeof val === "string") {
      if (val.length <= MAX_RESULT_CHARS) return { result: val, truncated: false };
      return { result: _strSlice(val, 0, MAX_RESULT_CHARS), truncated: true };
    }
    const seen = new _WeakSet();
    let jsonStr = "";
    try {
      jsonStr = INTRINSICS.jsonStringify(val, (key, v) => {
        if (key === "__proto__" || key === "constructor" || key === "prototype") return undefined;
        if (typeof v === "bigint") return _String(v);
        if (typeof v === "object" && v !== null) {
          if (_weakSetHas(seen, v)) return "[Circular]";
          _weakSetAdd(seen, v);
        }
        return v;
      });
    } catch {
      try {
        jsonStr = _String(val);
      } catch {
        jsonStr = "[Unserializable]";
      }
    }
    if (typeof jsonStr !== "string") return { result: null, truncated: false };
    if (jsonStr.length <= MAX_RESULT_CHARS) {
      try {
        return { result: INTRINSICS.jsonParse(jsonStr), truncated: false };
      } catch {
        return { result: jsonStr, truncated: false };
      }
    }
    return { result: _strSlice(jsonStr, 0, MAX_RESULT_CHARS), truncated: true };
  }

  function cancelPendingRpcsForRun(runId, reason) {
    const toCancel = [];
    INTRINSICS.mapForEach(pendingRpcs, (entry, key) => {
      if (entry.runId === runId) {
        toCancel[toCancel.length] = { key, entry };
      }
    });
    for (let i = 0; i < toCancel.length; i += 1) {
      const { key, entry } = toCancel[i];
      INTRINSICS.mapDelete(pendingRpcs, key);
      if (entry.timer != null) INTRINSICS.clearTimeout(entry.timer);
      entry.reject(new _Error(reason));
    }
  }

  function handleRpcResponse(data) {
    if (!data || typeof data !== "object" || data.__agyKernelRpcRes !== 1) return;
    const rpcKey = `${_String(data.runId || "")}:${_String(data.callId || "")}`;
    const pending = INTRINSICS.mapGet(pendingRpcs, rpcKey);
    if (!pending) return;
    INTRINSICS.mapDelete(pendingRpcs, rpcKey);
    if (pending.timer != null) INTRINSICS.clearTimeout(pending.timer);
    if (data.ok === true) {
      pending.resolve(data.data);
    } else {
      pending.reject(new _Error(_String(data.error || "Kernel RPC failed")));
    }
  }

  function createReadOnlyAgyProxy(runId, deadlineAt, isAborted, sendRpcMsg) {
    let callSeq = 0;

    const invokeRpc = (op, rawArgs) => {
      if (isAborted()) {
        return _PromiseReject(new _Error("Kernel script run has already terminated or timed out."));
      }
      const remainingMs = deadlineAt - _DateNow();
      if (remainingMs <= 0) {
        return _PromiseReject(new _Error("Kernel script run timed out."));
      }
      callSeq += 1;
      const callId = callSeq;
      const rpcKey = `${runId}:${callId}`;
      return new INTRINSICS.Promise((resolve, reject) => {
        const timer = INTRINSICS.setTimeout(() => {
          if (INTRINSICS.mapDelete(pendingRpcs, rpcKey)) {
            reject(new _Error(`Kernel RPC "${op}" timed out.`));
          }
        }, remainingMs);
        INTRINSICS.mapSet(pendingRpcs, rpcKey, { resolve, reject, runId, timer });
        sendRpcMsg({
          __agyKernelRpc: 1,
          runId,
          callId,
          op,
          args: sanitizePlainArgs(rawArgs),
        });
      });
    };

    return _ObjectFreeze({
      readPage: (args = {}) => invokeRpc("read_page", args),
      getPageText: (args = {}) => invokeRpc("get_page_text", args),
      extractStructured: (args = {}) => invokeRpc("extract_structured", args),
      findElements: (args = {}) => invokeRpc("find_elements", args),
      findText: (args = {}) => invokeRpc("find_text", args),
      listTabs: (args = {}) => invokeRpc("list_tabs", args),
      readConsole: (args = {}) => invokeRpc("read_console", args),
      readNetwork: (args = {}) => invokeRpc("read_network", args),
      getSelection: (args = {}) => invokeRpc("get_selection", args),
    });
  }

  function runKernelCode({ runId, code, timeoutMs, sendMessage, onDone }) {
    const started = _DateNow();
    const rawTimeout = _Number(timeoutMs);
    const clampedTimeout =
      _NumberIsFinite(rawTimeout) && rawTimeout > 0
        ? _MathMax(MIN_TIMEOUT_MS, _MathMin(_MathRound(rawTimeout), MAX_TIMEOUT_MS))
        : DEFAULT_TIMEOUT_MS;

    const finish = (payload) => {
      try {
        sendMessage(payload);
      } finally {
        if (typeof onDone === "function") {
          try {
            onDone();
          } catch {}
        }
      }
    };

    if (typeof code !== "string" || !_strTrim(code)) {
      finish({
        __agyKernelResult: 1,
        runId,
        ok: false,
        error: "Kernel code must be a non-empty string.",
        duration_ms: _DateNow() - started,
      });
      return;
    }
    if (code.length > MAX_CODE_CHARS) {
      finish({
        __agyKernelResult: 1,
        runId,
        ok: false,
        error: `Kernel code exceeds maximum length of ${MAX_CODE_CHARS} characters.`,
        duration_ms: _DateNow() - started,
      });
      return;
    }

    let aborted = false;
    const deadlineAt = started + clampedTimeout;
    const agy = createReadOnlyAgyProxy(runId, deadlineAt, () => aborted, sendMessage);

    let compiledFn;
    try {
      compiledFn = new AsyncFunction(
        "agy",
        "fetch",
        "XMLHttpRequest",
        "WebSocket",
        "EventSource",
        "RTCPeerConnection",
        "webkitRTCPeerConnection",
        "RTCDataChannel",
        "navigator",
        "importScripts",
        "window",
        "self",
        "globalThis",
        "parent",
        "top",
        "frames",
        "opener",
        "document",
        "location",
        "localStorage",
        "sessionStorage",
        "indexedDB",
        "caches",
        "BroadcastChannel",
        "Worker",
        "SharedWorker",
        "postMessage",
        `"use strict";\n${code}`
      );
    } catch (compileErr) {
      finish({
        __agyKernelResult: 1,
        runId,
        ok: false,
        error: `Syntax error in script: ${compileErr instanceof _Error ? compileErr.message : _String(compileErr)}`,
        duration_ms: _DateNow() - started,
      });
      return;
    }

    let settled = false;
    let timer = null;

    const complete = (ok, valueOrErr) => {
      if (settled) return;
      settled = true;
      aborted = true;
      if (timer != null) {
        INTRINSICS.clearTimeout(timer);
        timer = null;
      }
      cancelPendingRpcsForRun(runId, ok ? "Kernel run ended" : "Kernel run failed");
      if (ok) {
        const serialized = serializeBoundedResult(valueOrErr);
        finish({
          __agyKernelResult: 1,
          runId,
          ok: true,
          result: serialized.result,
          truncated: serialized.truncated,
          duration_ms: _DateNow() - started,
        });
      } else {
        const errMsg =
          valueOrErr && typeof valueOrErr === "object" && typeof valueOrErr.message === "string"
            ? valueOrErr.message
            : _String(valueOrErr);
        finish({
          __agyKernelResult: 1,
          runId,
          ok: false,
          error: errMsg,
          duration_ms: _DateNow() - started,
        });
      }
    };

    timer = INTRINSICS.setTimeout(() => {
      const msg = `Kernel script timed out after ${clampedTimeout}ms`;
      aborted = true;
      cancelPendingRpcsForRun(runId, msg);
      complete(false, new _Error(msg));
    }, clampedTimeout);

    let execPromise;
    try {
      execPromise = compiledFn(
        agy,
        blockedStub("fetch"),
        blockedStub("XMLHttpRequest"),
        blockedStub("WebSocket"),
        blockedStub("EventSource"),
        blockedStub("RTCPeerConnection"),
        blockedStub("webkitRTCPeerConnection"),
        blockedStub("RTCDataChannel"),
        undefined,
        blockedStub("importScripts"),
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        blockedStub("postMessage")
      );
    } catch (syncErr) {
      complete(false, syncErr);
      return;
    }

    // Use captured native Promise.prototype.then so user mutations to Promise.prototype
    // or Object.prototype.then cannot hijack completion.
    _promiseThen(
      _PromiseResolve(execPromise),
      (val) => complete(true, val),
      (err) => complete(false, err)
    );
  }

  window.addEventListener("message", (event) => {
    if (event && event.source && parentWin && event.source !== parentWin) return;
    const data = event && event.data;
    if (!data || typeof data !== "object") return;

    if (data.__agyKernelRpcRes === 1) {
      handleRpcResponse(data);
      return;
    }

    if (data.__agyKernel === 1 && typeof data.runId === "string" && data.runId) {
      const port = event && event.ports && event.ports[0] ? event.ports[0] : null;
      let sendMessage;
      let onDone = null;
      if (port) {
        const portPost = _MessagePortPostMessage
          ? (m) => _MessagePortPostMessage(port, m)
          : typeof port.postMessage === "function"
            ? port.postMessage.bind(port)
            : (m) => INTRINSICS.postToParent(m, "*");
        sendMessage = portPost;
        port.onmessage = (ev) => handleRpcResponse(ev && ev.data);
        if (_MessagePortStart) {
          try {
            _MessagePortStart(port);
          } catch {}
        } else if (typeof port.start === "function") {
          try {
            port.start();
          } catch {}
        }
        onDone = () => {
          try {
            port.onmessage = null;
            if (_MessagePortClose) _MessagePortClose(port);
            else if (typeof port.close === "function") port.close();
          } catch {}
        };
      } else {
        sendMessage = (m) => INTRINSICS.postToParent(m, "*");
      }

      runKernelCode({
        runId: data.runId,
        code: data.code,
        timeoutMs: data.timeoutMs,
        sendMessage,
        onDone,
      });
    }
  });

  // Notify parent offscreen host that kernel listener is ready
  INTRINSICS.postToParent({ __agyKernelReady: 1 }, "*");
})();
