/**
 * Thin ESM compatibility facade over `extension/dist/snapshot_compat.js`.
 *
 * Canonical implementations live in `extension/src/content/*` and run in Chrome via
 * `invokeContentRpc` against `extension/dist/content_runtime.js`. These re-exports
 * remain strictly for direct Node unit tests and bare fallback realms where
 * `isContentRuntimeAvailable()` is false.
 */

export {
  applyFormInputInPage,
  buildPageSnapshotInPage,
  collectSecretFieldValuesInPage,
  describeActionTargetsInPage,
  ensureRefFocusedInPage,
  extractReadablePageTextInPage,
  fallbackDomScrollInPage,
  findAriaOptionInPage,
  hitTestPointInPage,
  injectImageUploadInPage,
  isActiveElementSensitiveInPage,
  measureScrollStateInPage,
  pasteRichTextInPage,
  readRefValueInPage,
  renderSomOverlayInPage,
  resolveAndHighlightRefInPage,
  resolveSelectorBoxInPage,
  selectOptionInPage,
  tagFileInputInPage,
  verifyRefAtomicInPage,
  waitConditionInPage,
} from "../dist/snapshot_compat.js";
