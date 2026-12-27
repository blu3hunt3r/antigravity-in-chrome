/**
 * Compatibility ESM export entrypoint built to `extension/dist/snapshot_compat.js`
 * and re-exported by the thin `extension/lib/snapshot.js` facade.
 *
 * Delegates all 21 `*InPage` operations directly to the canonical TS implementations
 * so zero duplicated DOM/visibility/secret/binding helper code exists anywhere in the repo.
 */

import type {
  ActionTargetSpec,
  FormInputFieldSpec,
  GetPageTextArgs,
  InjectImageUploadArgs,
  ReadPageArgs,
  RenderSomOverlayArgs,
  WaitConditionArgs,
} from "../shared/protocol.js";
import { collectSecretRects, describeActionTargets, verifyRefAtomic } from "./binding_facts.js";
import { buildDomSnapshot } from "./dom_snapshot.js";
import { applyFormInput, resolveRef, selectOption } from "./form_actions.js";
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
import { agySecretField, agySecretHint } from "./secret_field.js";
import { stripGSuiteBase64Blobs } from "./structured.js";
import { extractPageText } from "./text_extract.js";
import {
  agyVisBackground,
  agyVisClipHidesAll,
  agyVisColor,
  agyVisIsSvg,
  agyVisOwnOpacity,
  agyVisTextPaintVisible,
  hasSuspiciousPseudoElement,
  isObfuscatedTextStyle,
  isStaggeredObfuscatedSpan,
  isSuspiciousPseudoContent,
  readTextAsShown,
  resetVisibilityCaches,
} from "./visibility.js";

export function buildPageSnapshotInPage(options: ReadPageArgs = {}) {
  return buildDomSnapshot(options);
}

export function extractReadablePageTextInPage(
  options: GetPageTextArgs & { readonly earlyStop?: boolean } = {}
) {
  const opts = options && typeof options === "object" ? options : {};
  return extractPageText(opts);
}

export function measureScrollStateInPage(x: number, y: number, deltaX = 0, deltaY = 650) {
  return measureScrollState({ x, y, deltaX, deltaY });
}

export function fallbackDomScrollInPage(
  x: number,
  y: number,
  deltaX: number,
  deltaY: number,
  options: Record<string, unknown> = {}
) {
  return fallbackDomScroll({ x, y, deltaX, deltaY, options });
}

export function resolveSelectorBoxInPage(selector: string) {
  return resolveSelectorBox({ selector });
}

export function resolveAndHighlightRefInPage(
  refId: string,
  actionLabel = "click",
  scrollIntoView = true,
  expectedBindingHash: string | null = null
) {
  return resolveRef({ refId, actionLabel, scrollIntoView, expectedBindingHash });
}

export function verifyRefAtomicInPage(
  refId: string,
  expectedBindingHash: string | null = null,
  clickX: number | null = null,
  clickY: number | null = null
) {
  return verifyRefAtomic({ refId, expectedBindingHash, clickX, clickY });
}

export function describeActionTargetsInPage(
  specs: readonly ActionTargetSpec[] = [],
  options: { readonly strictOwn?: boolean } = {}
) {
  return describeActionTargets({ specs, options });
}

export function pasteRichTextInPage(refId: string, text: string) {
  return pasteRichText({ refId, text });
}

export function hitTestPointInPage(x: number, y: number) {
  return hitTestPoint({ x, y });
}

export function isActiveElementSensitiveInPage() {
  return isActiveElementSensitive();
}

export function applyFormInputInPage(
  fields: readonly FormInputFieldSpec[] = [],
  opts: boolean | { readonly approvedByUser?: boolean; readonly approved_by_user?: boolean } = {}
) {
  const approvedByUser =
    typeof opts === "boolean"
      ? opts
      : Boolean(opts?.approvedByUser ?? opts?.approved_by_user ?? false);
  return applyFormInput({
    fields,
    approvedByUser,
  });
}

export function tagFileInputInPage(refId: string, tokenValue: string, clear = false) {
  return tagFileInput({ refId, tokenValue, clear });
}

export function selectOptionInPage(refId: string, valueOrLabel: string) {
  return selectOption({ refId, valueOrLabel });
}

export function waitConditionInPage(args: WaitConditionArgs = {}) {
  return waitCondition(args);
}

export function injectImageUploadInPage(args: InjectImageUploadArgs = {}) {
  return injectImageUpload(args);
}

export function ensureRefFocusedInPage(refId: string) {
  return ensureRefFocused({ refId });
}

export function collectSecretFieldValuesInPage() {
  return collectSecretFieldValues();
}

export function readRefValueInPage(refId: string) {
  return readRefValue({ refId });
}

export function findAriaOptionInPage(valueOrLabel: string) {
  return findAriaOption({ valueOrLabel });
}

export function renderSomOverlayInPage(args: RenderSomOverlayArgs = {}) {
  return renderSomOverlay(args);
}

export {
  agySecretField,
  agySecretHint,
  agyVisBackground,
  agyVisClipHidesAll,
  agyVisColor,
  agyVisIsSvg,
  agyVisOwnOpacity,
  agyVisTextPaintVisible,
  collectSecretRects,
  hasSuspiciousPseudoElement,
  isObfuscatedTextStyle,
  isStaggeredObfuscatedSpan,
  isSuspiciousPseudoContent,
  readTextAsShown,
  resetVisibilityCaches,
  stripGSuiteBase64Blobs,
};
