/**
 * Single Lazy `allFrames: true` Content Runtime entrypoint (`extension/dist/content_runtime.js`).
 *
 * - Idempotently registers ONE `chrome.runtime.onMessage` listener guarded by
 *   `Symbol.for("agy.content_runtime.v2")` handling `{ __agyRuntime: 1, op, args, framePrefix }`.
 * - Dispatches ALL 14 agreed RPC ops:
 *   `ping`, `read_page`, `get_page_text`, `find_elements`, `find_text`, `extract_structured`,
 *   `get_selection`, `resolve_ref`, `form_input`, `select_option`, `frame_rects`,
 *   `watch_start`, `watch_stop`, `watch_list`.
 * - Exposes `globalThis[Symbol.for("agy.content_runtime_dispatch.v2")] = dispatchContentRpc`
 *   for clean direct Node/VM testing.
 */

import type {
  CapturePostActionDeltaArgs,
  CheckForeignFramesArgs,
  CollectSecretRectsArgs,
  ContentRpcRequest,
  ContentRpcResponse,
  DescribeActionTargetsArgs,
  EnsureRefFocusedArgs,
  ExtractStructuredArgs,
  FallbackDomScrollArgs,
  FindAriaOptionArgs,
  FindElementsArgs,
  FindTextArgs,
  FormInputArgs,
  FrameRectsArgs,
  GetPageTextArgs,
  GetSelectionArgs,
  HitTestPointArgs,
  InjectImageUploadArgs,
  MeasureScrollStateArgs,
  PasteRichTextArgs,
  ReadPageArgs,
  ReadRefValueArgs,
  RenderSomOverlayArgs,
  ResolveRefArgs,
  ResolveSelectorBoxArgs,
  SelectOptionArgs,
  TagFileInputArgs,
  VerifyRefAtomicArgs,
  WaitConditionArgs,
  WatchStartArgs,
  WatchStopArgs,
} from "../shared/protocol.js";
import { collectSecretRects, describeActionTargets, verifyRefAtomic } from "./binding_facts.js";
import { buildDomSnapshot, capturePostActionDelta } from "./dom_snapshot.js";
import { findElements, findText } from "./find.js";
import { inspectForeignFramesRpc } from "./foreign_frames.js";
import { applyFormInput, getFrameRects, resolveRef, selectOption } from "./form_actions.js";
import {
  collectSecretFieldValues,
  ensureRefFocused,
  fallbackDomScroll,
  findAriaOption,
  hitTestPoint,
  injectImageUpload,
  isActiveElementSensitive,
  measureScrollState,
  pasteRichText,
  readRefValue,
  renderSomOverlay,
  resolveSelectorBox,
  tagFileInput,
  waitCondition,
} from "./page_ops.js";
import { getCurrentLocationUrl, getCurrentPathname, sanitizeFramePrefix } from "./ref_store.js";
import { readSelection } from "./selection.js";
import { extractStructured } from "./structured.js";
import { extractPageText } from "./text_extract.js";
import { listWatchers, startWatchers, stopWatchers } from "./watchers.js";

const RUNTIME_GUARD_KEY = Symbol.for("agy.content_runtime.v2");
const DISPATCH_KEY = Symbol.for("agy.content_runtime_dispatch.v2");

function isTopFrame(): boolean {
  try {
    return window.top === window.self;
  } catch {
    return false;
  }
}

function isRuntimeRequest(msg: unknown): msg is ContentRpcRequest {
  if (!msg || typeof msg !== "object") return false;
  const rec = msg as Record<string, unknown>;
  return rec.__agyRuntime === 1 && typeof rec.op === "string";
}

export async function dispatchContentRpc(msg: unknown): Promise<ContentRpcResponse> {
  if (!isRuntimeRequest(msg)) {
    return { ok: false, error: "Invalid content runtime RPC envelope." };
  }

  const rawArgs = (msg.args && typeof msg.args === "object" ? msg.args : {}) as Record<string, unknown>;
  const framePrefix = sanitizeFramePrefix(
    msg.framePrefix ?? rawArgs.framePrefix ?? rawArgs.frame_prefix ?? "f0"
  );

  try {
    switch (msg.op) {
      case "ping":
        return {
          ok: true,
          pong: true,
          version: 2,
          url: getCurrentLocationUrl(),
          pathname: getCurrentPathname(),
          is_top: isTopFrame(),
          frame_prefix: framePrefix,
        };

      case "read_page":
        return buildDomSnapshot({ ...(rawArgs as ReadPageArgs), framePrefix });

      case "get_page_text":
        return extractPageText(rawArgs as GetPageTextArgs);

      case "find_elements":
        return findElements({ ...(rawArgs as FindElementsArgs), framePrefix });

      case "find_text":
        return findText(rawArgs as unknown as FindTextArgs);

      case "extract_structured":
        return await extractStructured(rawArgs as ExtractStructuredArgs);

      case "get_selection":
        return readSelection(rawArgs as GetSelectionArgs);

      case "resolve_ref":
        return resolveRef(rawArgs as ResolveRefArgs);

      case "verify_ref_atomic":
        return verifyRefAtomic(rawArgs as VerifyRefAtomicArgs);

      case "describe_action_targets":
        return describeActionTargets(rawArgs as DescribeActionTargetsArgs);

      case "capture_post_action_delta":
        return capturePostActionDelta({ ...(rawArgs as CapturePostActionDeltaArgs), framePrefix });

      case "collect_secret_rects":
        return collectSecretRects(rawArgs as CollectSecretRectsArgs);

      case "form_input":
        return await applyFormInput(rawArgs as unknown as FormInputArgs);

      case "select_option":
        return selectOption(rawArgs as SelectOptionArgs);

      case "frame_rects":
        return getFrameRects(rawArgs as FrameRectsArgs);

      case "measure_scroll_state":
        return measureScrollState(rawArgs as MeasureScrollStateArgs);

      case "fallback_dom_scroll":
        return await fallbackDomScroll(rawArgs as FallbackDomScrollArgs);

      case "resolve_selector_box":
        return resolveSelectorBox(rawArgs as unknown as ResolveSelectorBoxArgs);

      case "paste_rich_text":
        return await pasteRichText(rawArgs as unknown as PasteRichTextArgs);

      case "hit_test_point":
        return hitTestPoint(rawArgs as unknown as HitTestPointArgs);

      case "is_active_element_sensitive":
        return isActiveElementSensitive();

      case "tag_file_input":
        return tagFileInput(rawArgs as TagFileInputArgs);

      case "wait_condition":
        return waitCondition(rawArgs as WaitConditionArgs);

      case "inject_image_upload":
        return injectImageUpload(rawArgs as InjectImageUploadArgs);

      case "ensure_ref_focused":
        return ensureRefFocused(rawArgs as EnsureRefFocusedArgs);

      case "collect_secret_field_values":
        return collectSecretFieldValues();

      case "read_ref_value":
        return readRefValue(rawArgs as ReadRefValueArgs);

      case "find_aria_option":
        return findAriaOption(rawArgs as FindAriaOptionArgs);

      case "render_som_overlay":
        return renderSomOverlay(rawArgs as RenderSomOverlayArgs);

      case "watch_start":
        return startWatchers(rawArgs as unknown as WatchStartArgs);

      case "watch_stop":
        return stopWatchers(rawArgs as WatchStopArgs);

      case "watch_list":
        return listWatchers();

      case "check_foreign_frames":
        return inspectForeignFramesRpc(rawArgs as CheckForeignFramesArgs);

      default:
        return { ok: false, error: `Unknown content runtime op: ${String((msg as { op?: unknown }).op)}` };
    }
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

function installContentRuntime(): void {
  const g = globalThis as Record<symbol, unknown>;
  if (g[RUNTIME_GUARD_KEY]) {
    // Already installed in this frame; never duplicate onMessage listeners.
    return;
  }
  g[RUNTIME_GUARD_KEY] = true;
  g[DISPATCH_KEY] = dispatchContentRpc;

  if (typeof chrome !== "undefined" && chrome.runtime?.onMessage?.addListener) {
    chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
      if (sender?.id && sender.id !== chrome.runtime.id) return false;
      if (!isRuntimeRequest(message)) return false;
      Promise.resolve()
        .then(() => dispatchContentRpc(message))
        .then((res) => sendResponse(res))
        .catch((err) =>
          sendResponse({
            ok: false,
            error: err instanceof Error ? err.message : String(err),
          })
        );
      return true;
    });
  }
}

installContentRuntime();
