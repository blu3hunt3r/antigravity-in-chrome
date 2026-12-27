/**
 * Chrome DevTools Protocol (CDP) controller built on `chrome.debugger`.
 *
 * Slim backwards-compatible facade delegating to cohesive submodules under
 * `extension/lib/cdp/`:
 * - `constants.js`: shared constants, image/viewport helpers, keyboard chords, redactors
 * - `events.js`: CDP event listeners/dispatch, navigation/inflight tracking, console/network logs
 * - `lifecycle.js`: attach/detach/reconcile, focus emulation, wake, transport, dialog handling
 * - `ax_tree.js`: compact Accessibility tree & OOPIF bounding-box resolution
 * - `input.js`: human-motion mouse/keyboard/scroll/drag, viewport resize, file uploads
 * - `screenshots.js`: viewport metrics, DPR caching, scaled & zoom screenshot capture
 */

import { createTabMotionPacer } from "./human_motion.js";
import { LocalNetworkGuard } from "./local_network_guard.js";
import { ATTACH_INIT_TIMEOUT_MS } from "./cdp/constants.js";
import * as axTree from "./cdp/ax_tree.js";
import * as events from "./cdp/events.js";
import * as input from "./cdp/input.js";
import * as lifecycle from "./cdp/lifecycle.js";
import * as screenshots from "./cdp/screenshots.js";

export {
  MODIFIER_BITS,
  VIEWPORT_LIMITS,
  base64ImageDimensions,
  captureTimeoutMs,
  formatRemoteObject,
  layoutDevicePixelRatio,
  listOwnHostsInPage,
  modifiersListToMask,
  normalizeModifierName,
  parseImageDimensions,
  parseKeyChord,
  preAttachDialogMessage,
  redactPostDataPreview,
  resolveKeyDescriptor,
  stripSensitiveHeaders,
} from "./cdp/constants.js";

export class CdpManager {
  constructor({
    policy = null,
    attachInitTimeoutMs = ATTACH_INIT_TIMEOUT_MS,
    bootstrapReady = null,
    sleepFn = null,
    rng = null,
    stripForeignExtensionIframes = true,
  } = {}) {
    this.policy = policy;
    this.attachInitTimeoutMs = attachInitTimeoutMs;
    this.stripForeignExtensionIframes = Boolean(stripForeignExtensionIframes);
    this._motionSleepFn = typeof sleepFn === "function" ? sleepFn : null;
    this._motionRng = typeof rng === "function" ? rng : Math.random;
    this._bootstrapReady = null;
    this._bootstrapSettled = true;
    this.onAutoMutedChange = null;
    this.attachedTabs = new Set();
    this._attachPromises = new Map(); // tabId -> Promise<boolean>
    this.enabledDomains = new Map(); // tabId -> Set<string>
    this.childSessions = new Map(); // tabId -> Map<sessionId, { targetId, parentSessionId, url, index }>
    this._sessionCounters = new Map(); // tabId -> number
    this.consoleLogs = new Map(); // tabId -> []
    this.networkLogs = new Map(); // tabId -> Map(requestId -> entry)
    this.inflightRequests = new Map(); // tabId -> Map(requestId -> startedAt)
    this.lastNetActivity = new Map(); // tabId -> timestamp
    this.navigatingTabs = new Map(); // tabId -> startedAt timestamp
    this._fileChooserChains = new Map(); // tabId -> Promise chain to serialize file chooser interception
    this.mainFrameIds = new Map(); // tabId -> frameId
    this.axNodeMap = new Map(); // tabId -> Map("ax_N" | "ax_sK_N" -> { backendNodeId, sessionId, role, name, isPassword, multiline, editable })
    // N5: this extension's isolated-world execution contexts on the tab's own session, as Chrome reports them
    // (origin chrome-extension://<our id>, type "isolated"). A page cannot create or fake such a context.
    this.ownWorlds = new Map(); // tabId -> Map(contextId -> { id, uniqueId, frameId })
    // N8: navigations requested since the debugger attached (monotonic; compared before/after an Enter press)
    this.navRequests = new Map(); // tabId -> { main, sub }
    this.tabHosts = new Map(); // tabId -> last top-level origin
    this.pendingDialogs = new Map(); // tabId -> { type, message, defaultPrompt, url }
    this._dialogWaiters = new Map(); // tabId -> Set<(dlg) => void>
    this._autoAcceptBeforeUnload = new Set(); // tabIds with one-shot force-navigate beforeunload auto-accept
    this._fileChooserWaiters = new Map(); // tabId -> Set<(params) => void>
    this._attachSeq = 0;
    this._attachGeneration = new Map(); // tabId -> attach number, so a late answer from an older session is ignored
    this._navMarkerSeq = 0;
    this.autoMutedTabs = new Set(); // tabId — background tabs muted preemptively during focus emulation
    this.focusEmulatedTabs = new Set(); // tabId
    // V3 human-motion pointer tracking & per-tab non-blocking pacer
    this.lastPointerByTab = new Map(); // tabId -> { x, y }
    this.motionPacer = createTabMotionPacer({
      sleepFn: (ms) => this._sleepMotion(ms),
    });
    // Optional callback invoked on chrome.debugger.onDetach(tabId, reason) so background.js can refresh UI immediately
    this.onDetachCallback = null;
    // Optional listener invoked on policy-allowed Network.responseReceived events (e.g. network_match page watchers)
    this._networkResponseListener = null;
    // N6: keeps document loads in attached (agent) tabs off unapproved local-network addresses
    this.localNetworkGuard = new LocalNetworkGuard({ policy });
    Object.defineProperties(this, {
      _dialogBounceTabs: { value: new Set(), enumerable: false, writable: true, configurable: true },
      dragInterceptWaiters: { value: new Map(), enumerable: false, writable: true, configurable: true },
      onTabReplaced: {
        value(addedTabId, removedTabId) {
          return events.onTabReplaced(this, addedTabId, removedTabId);
        },
        enumerable: false,
        writable: true,
        configurable: true,
      },
    });
    if (bootstrapReady) this.setBootstrapReady(bootstrapReady);
    this._setupListeners();
  }

  /**
   * Wire the MV3 Service Worker `bootstrapReady` Promise so cold-wake `Fetch.requestPaused`
   * waits (bounded to 4000ms) for `hydrateSessionState` before consulting `tabPermits`.
   */
  setBootstrapReady(promise) {
    if (!promise || typeof promise.then !== "function") {
      this._bootstrapReady = null;
      this._bootstrapSettled = true;
      return;
    }
    this._bootstrapReady = promise;
    this._bootstrapSettled = false;
    promise.then(
      () => {
        if (this._bootstrapReady === promise) this._bootstrapSettled = true;
      },
      () => {
        if (this._bootstrapReady === promise) this._bootstrapSettled = true;
      }
    );
  }

  /**
   * Register a listener called on policy-allowed CDP `Network.responseReceived` events
   * with `(tabId, { url, status, statusText, method, mimeType, ts })`.
   */
  setNetworkResponseListener(fn) {
    this._networkResponseListener = typeof fn === "function" ? fn : null;
  }

  setPolicy(policy) {
    this.policy = policy;
    this.localNetworkGuard?.setPolicy(policy);
  }

  // --- Lifecycle, session management, transport, and dialogs ---

  _clearTabTransientState(tabId, opts) {
    return lifecycle.clearTabTransientState(this, tabId, opts);
  }

  _isUrlAllowedByPolicy(rawUrl) {
    return lifecycle.isUrlAllowedByPolicy(this, rawUrl);
  }

  _notifyDialogWaiters(tabId, dlg) {
    return lifecycle.notifyDialogWaiters(this, tabId, dlg);
  }

  onceDialogOpened(tabId) {
    return lifecycle.onceDialogOpened(this, tabId);
  }

  armBeforeUnloadAutoAccept(tabId) {
    return lifecycle.armBeforeUnloadAutoAccept(this, tabId);
  }

  _notifyFileChooserWaiters(tabId, params) {
    return lifecycle.notifyFileChooserWaiters(this, tabId, params);
  }

  _notePreAttachDialog(tabId) {
    return lifecycle.notePreAttachDialog(this, tabId);
  }

  _clearPreAttachDialog(tabId) {
    return lifecycle.clearPreAttachDialog(this, tabId);
  }

  _assertNoBlockingDialog(tabId) {
    return lifecycle.assertNoBlockingDialog(this, tabId);
  }

  async _sendInputWithDialogGuard(tabId, method, params) {
    return lifecycle.sendInputWithDialogGuard(this, tabId, method, params);
  }

  async _isOwnedByThisExtension(tabId) {
    return lifecycle.isOwnedByThisExtension(this, tabId);
  }

  async ensureAttached(tabId) {
    return lifecycle.ensureAttached(this, tabId);
  }

  async ensureNetworkEnabled(tabId, sessionId) {
    return lifecycle.ensureNetworkEnabled(this, tabId, sessionId);
  }

  async _ensureDomain(tabId, domain, sessionId) {
    return lifecycle.ensureDomain(this, tabId, domain, sessionId);
  }

  async _restoreAutoMutedTab(tabId) {
    return lifecycle.restoreAutoMutedTab(this, tabId);
  }

  async setFocusEmulation(tabId, enabled) {
    return lifecycle.setFocusEmulation(this, tabId, enabled);
  }

  async wakeHiddenTab(tabId, opts) {
    return lifecycle.wakeHiddenTab(this, tabId, opts);
  }

  async detach(tabId) {
    return lifecycle.detach(this, tabId);
  }

  async detachForDeniedNavigation(tabId, opts) {
    return lifecycle.detachForDeniedNavigation(this, tabId, opts);
  }

  async reconcileAttachedTargets() {
    return lifecycle.reconcileAttachedTargets(this);
  }

  async noteTabDestination(tabId, url) {
    return lifecycle.noteTabDestination(this, tabId, url);
  }

  async _wipeLogsIfTabLeftForDeniedUrl(tabId) {
    return lifecycle.wipeLogsIfTabLeftForDeniedUrl(this, tabId);
  }

  async detachAll() {
    return lifecycle.detachAll(this);
  }

  async send(tabId, method, params, opts) {
    return lifecycle.send(this, tabId, method, params, opts);
  }

  getPendingDialog(tabId) {
    return lifecycle.getPendingDialog(this, tabId);
  }

  async handleDialog(tabId, accept, promptText) {
    return lifecycle.handleDialog(this, tabId, accept, promptText);
  }

  async _isRendererBlocked(tabId) {
    return lifecycle.isRendererBlocked(this, tabId);
  }

  async _handleUnannouncedDialog(tabId, accept, info) {
    return lifecycle.handleUnannouncedDialog(this, tabId, accept, info);
  }

  async _dismissPreAttachDialog(tabId, info) {
    return lifecycle.dismissPreAttachDialog(this, tabId, info);
  }

  // --- Events, navigation/inflight tracking, own worlds, console/network logs ---

  _setupListeners() {
    return events.setupListeners(this);
  }

  _getInflightMap(tabId) {
    return events.getInflightMap(this, tabId);
  }

  _trackInflightStart(tabId, requestId, resourceType) {
    return events.trackInflightStart(this, tabId, requestId, resourceType);
  }

  _trackInflightDone(tabId, requestId) {
    return events.trackInflightDone(this, tabId, requestId);
  }

  _originOf(rawUrl) {
    return events.originOf(this, rawUrl);
  }

  _deleteChildSessionDomains(tabId, childSid) {
    return events.deleteChildSessionDomains(this, tabId, childSid);
  }

  _pushConsole(tabId, entry) {
    return events.pushConsole(this, tabId, entry);
  }

  _getNetMap(tabId) {
    return events.getNetMap(this, tabId);
  }

  _markNavigation(tabId, url, opts) {
    return events.markNavigation(this, tabId, url, opts);
  }

  _handleCdpEvent(tabId, method, params, sourceSessionId) {
    return events.handleCdpEvent(this, tabId, method, params, sourceSessionId);
  }

  _noteNavigationRequest(tabId, isMain) {
    return events.noteNavigationRequest(this, tabId, isMain);
  }

  navigationRequests(tabId) {
    return events.navigationRequests(this, tabId);
  }

  _ownWorldOrigin() {
    return events.ownWorldOrigin(this);
  }

  _trackOwnWorld(tabId, method, params) {
    return events.trackOwnWorld(this, tabId, method, params);
  }

  async _ownHostNodeIds(tabId) {
    return events.ownHostNodeIds(this, tabId);
  }

  _answerGuardedRequest(tabId, params, sourceSessionId) {
    return events.answerGuardedRequest(this, tabId, params, sourceSessionId);
  }

  async waitForActionSettle(tabId, opts) {
    return events.waitForActionSettle(this, tabId, opts);
  }

  isTabNavigating(tabId, ttlMs) {
    return events.isTabNavigating(this, tabId, ttlMs);
  }

  getConsoleEntries(tabId, level, limit, opts) {
    return events.getConsoleEntries(this, tabId, level, limit, opts);
  }

  _localVerdictForEntry(tabId, entry) {
    return events.localVerdictForEntry(this, tabId, entry);
  }

  getNetworkEntries(tabId, opts) {
    return events.getNetworkEntries(this, tabId, opts);
  }

  async getNetworkResponseBody(tabId, requestId, opts) {
    return events.getNetworkResponseBody(this, tabId, requestId, opts);
  }

  // --- Accessibility tree & OOPIF bounding-box resolution ---

  _isSensitiveAxNode(node, role) {
    return axTree.isSensitiveAxNode(this, node, role);
  }

  async getCompactCdpAxTree(tabId, maxNodes) {
    return axTree.getCompactCdpAxTree(this, tabId, maxNodes);
  }

  async readCompactAxTree(tabId, maxNodes) {
    return axTree.readCompactAxTree(this, tabId, maxNodes);
  }

  async resolveAxNodeBox(tabId, axRefId) {
    return axTree.resolveAxNodeBox(this, tabId, axRefId);
  }

  async waitForAxNodeSettled(tabId, axRefId, opts) {
    return axTree.waitForAxNodeSettled(this, tabId, axRefId, opts);
  }

  async axNodeStillAt(tabId, axRefId, x, y) {
    return axTree.axNodeStillAt(this, tabId, axRefId, x, y);
  }

  // --- Human-motion input, viewport resize, and file uploads ---

  async _sleepMotion(ms, opts) {
    return input.sleepMotion(this, ms, opts);
  }

  _resolveMotion(options) {
    return input.resolveMotion(this, options);
  }

  _recordPointer(tabId, x, y) {
    return input.recordPointer(this, tabId, x, y);
  }

  _randBetween(lo, hi, rng) {
    return input.randBetween(this, lo, hi, rng);
  }

  async _glidePointer(tabId, toX, toY, opts) {
    return input.glidePointer(this, tabId, toX, toY, opts);
  }

  async dispatchHover(tabId, x, y, options) {
    return input.dispatchHover(this, tabId, x, y, options);
  }

  async dispatchClick(tabId, x, y, opts) {
    return input.dispatchClick(this, tabId, x, y, opts);
  }

  async dispatchDrag(tabId, x1, y1, x2, y2, steps, opts) {
    return input.dispatchDrag(this, tabId, x1, y1, x2, y2, steps, opts);
  }

  async dispatchScroll(tabId, xOrDeltaX, yOrDeltaY, deltaXOrOpts, deltaY, options) {
    return input.dispatchScroll(this, tabId, xOrDeltaX, yOrDeltaY, deltaXOrOpts, deltaY, options);
  }

  async dispatchInsertText(tabId, text) {
    return input.dispatchInsertText(this, tabId, text);
  }

  async typeText(tabId, text, options) {
    return input.typeText(this, tabId, text, options);
  }

  async dispatchKey(tabId, keySpec, modifiersList, repeat, opts) {
    return input.dispatchKey(this, tabId, keySpec, modifiersList, repeat, opts);
  }

  async resizeViewport(tabId, opts) {
    return input.resizeViewport(this, tabId, opts);
  }

  async setFileInputByAttr(tabId, attrName, attrValue, filePaths) {
    return input.setFileInputByAttr(this, tabId, attrName, attrValue, filePaths);
  }

  async uploadViaFileChooser(tabId, clickFn, filePaths, opts) {
    return input.uploadViaFileChooser(this, tabId, clickFn, filePaths, opts);
  }

  // --- Viewport metrics & screenshots ---

  async getViewportCss(tabId) {
    return screenshots.getViewportCss(this, tabId);
  }

  _screenshotDprHint(tabId, layoutDpr) {
    return screenshots.screenshotDprHint(this, tabId, layoutDpr);
  }

  _rememberScreenshotDpr(tabId, layoutDpr, dpr) {
    return screenshots.rememberScreenshotDpr(this, tabId, layoutDpr, dpr);
  }

  async _captureScaled(tabId, params, clip, opts) {
    return screenshots.captureScaled(this, tabId, params, clip, opts);
  }

  async _captureTimeoutError(tabId, clip, scale, timeoutMs) {
    return screenshots.captureTimeoutError(this, tabId, clip, scale, timeoutMs);
  }

  async captureScreenshot(tabId, opts) {
    return screenshots.captureScreenshot(this, tabId, opts);
  }

  async captureZoomScreenshot(tabId, opts) {
    return screenshots.captureZoomScreenshot(this, tabId, opts);
  }
}
