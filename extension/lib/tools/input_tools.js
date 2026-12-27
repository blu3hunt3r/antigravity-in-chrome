/**
 * DOM and CDP user interaction tools (click, hover, drag, type, form input, keys, select, scroll).
 */

import { base64ImageDimensions, listOwnHostsInPage, parseKeyChord, preAttachDialogMessage } from "../cdp.js";
import {
  createTab,
  createWindow,
  focusWindow,
  groupTabs,
  navigateTabHistory,
  removeTabs,
  resolvePreferredWindowId,
  shouldEmulateBackgroundFocus,
  ungroupTabs,
  updateTab,
  updateTabGroup,
} from "../chrome_tab_guard.js";
import {
  dispatchUnifiedRefAction,
  getTabFrameMeta,
  invokeContentRpc,
  isContentRuntimeAvailable,
  parseFrameRefId,
  readUnifiedMultiFrameSnapshot,
} from "../content_rpc.js";
import {
  createTabMotionPacer,
  getSiteMotionProfile,
  resolveHumanMotionMode,
  sampleNaturalClickPoint,
} from "../human_motion.js";
import { updateAgentOverlayInPage } from "../overlay.js";
import { readPageSelectionInPage } from "../page_picker.js";
import { READ_ONLY_TOOLS, localNetworkVerdict, matchesRiskyAction, matchesSocialWriteAction } from "../policy.js";
import { DEFAULT_HUB_TOOL_TIMEOUT_SECONDS, DEFAULT_MAX_FRAME_BYTES, utf8ByteLength } from "../protocol.js";
import {
  applyFormInputInPage,
  ensureRefFocusedInPage,
  findAriaOptionInPage,
  hitTestPointInPage,
  measureScrollStateInPage,
  pasteRichTextInPage,
  readRefValueInPage,
  selectOptionInPage,
  verifyRefAtomicInPage,
} from "../snapshot.js";
import {
  MAX_EVAL_RESULT_CHARS,
  addTurnCreatedTab,
  broadcastToSessionSidepanels,
  broadcastToSidepanels,
  findSessionKeyForChatId,
  persistSessionState,
} from "../sw_state.js";
import {
  CHROME_GROUP_PALETTE,
  broadcastGroupedTabs,
  findSessionKeyByGroupId,
  findWorkspaceScopeByGroupId,
  findWorkspaceScopeByTabId,
  getGroupedTabsContext,
  getSessionTheme,
  highlightWorkingTab,
  isExternalWorkspaceScope,
  rememberOwnedGroup,
  resolveTargetTab,
  resolveWindowAntigravityGroup,
  waitForTabComplete,
} from "../tab_manager.js";
import { getTabRegistry, isScheduledScopeKey } from "../tab_registry.js";
import {
  APPROVAL_BOUND_TOOLS,
  EMULATION_NETWORK_PRESETS,
  MAX_CLIPBOARD_CHARS,
  MAX_CLIPBOARD_SLOTS,
  approvalTargetSpecs,
  buildGoogleWorkspaceExportTarget,
  clickReceipts,
  clickReceiptVerdict,
  ensureClickReceiptListener,
  expectedApprovalBindings,
  inspectFocusedFieldForTyping,
  isPrintableKeyPress,
  localNavigationStop,
  localNetworkStopError,
  prepareEvaluateExpression,
  randomToken,
  readAxTreeWithoutSecrets,
  refLineBreakSubmits,
  resetTabEmulation,
  sanitizeTabUrlForListing,
  screenshotByteBudget,
  screenshotTimeBudgetMs,
  waitForBlankCommit,
  waitForClickReceipt,
  waitForLoadOrDialog,
} from "./context.js";
import {
  armClickReceiptInPage,
  describeTypingTargetInPage,
  extractStructuredInPage,
  fallbackDomScrollInPage,
  findTextInPage,
  isRefDraggableInPage,
  readPerformanceResourcesInPage,
  readYoutubePlayerCaptionsMainWorld,
  trackTypingTargetInPage,
  waitForRefSettledInPage,
} from "./page_scripts.js";

function createSpawnedTabHelpers(runCtx) {
  const { state, policy, isExternalMcpCall, callChatId, callerScope, getOrCreateWorkspace, resolveCallSessionKey } = runCtx;
  const snapshotTabIds = async () => {
    try {
      const all = await chrome.tabs.query({});
      return new Set(all.map((t) => t.id));
    } catch {
      return null;
    }
  };
  const detectSpawnedTab = async (openerId, beforeIds) => {
    if (!beforeIds) return null;
    try {
      const after = await chrome.tabs.query({});
      // Strictly correlate spawned tabs by openerTabId so unrelated user tabs opened concurrently
      // are never hijacked or auto-closed by the agent.
      const spawned = after.find((t) => !beforeIds.has(t.id) && t.openerTabId === openerId);
      if (!spawned) return null;
      const spawnedUrl = spawned.pendingUrl || spawned.url || "";
      if (spawnedUrl && !policy.validateUrl(spawnedUrl).allowed) {
        return {
          tab_id: spawned.id,
          url: "[restricted_url]",
          title: "[restricted]",
          blocked_by_policy: true,
        };
      }
      const tabRegistry = getTabRegistry(state);
      const openerWsScope = tabRegistry.findWorkspaceScopeByTabId(openerId);
      const scheduledScope =
        (callerScope && isScheduledScopeKey(callerScope) ? callerScope : null) ||
        (openerWsScope && isScheduledScopeKey(openerWsScope) ? openerWsScope : null);
      if (scheduledScope) {
        await getOrCreateWorkspace(scheduledScope);
        tabRegistry.registerWorkspaceTab(scheduledScope, spawned.id, {
          created: true,
          windowId: typeof spawned.windowId === "number" ? spawned.windowId : null,
        });
        persistSessionState(state);
      } else if (!isExternalMcpCall) {
        state.agentCreatedTabs.add(spawned.id);
        addTurnCreatedTab(state, spawned.id, callChatId || state.activeTurnChatId);
        const ownerSk = resolveCallSessionKey(spawned);
        if (ownerSk) tabRegistry.bindTabSession(spawned.id, ownerSk);
        persistSessionState(state);
      } else if (callerScope) {
        await getOrCreateWorkspace(callerScope);
        tabRegistry.registerWorkspaceTab(callerScope, spawned.id, {
          created: true,
          windowId: typeof spawned.windowId === "number" ? spawned.windowId : null,
        });
        persistSessionState(state);
      }
      return {
        tab_id: spawned.id,
        url: sanitizeTabUrlForListing(spawnedUrl),
        title: spawned.title || "",
      };
    } catch {
      return null;
    }
  };
  return { snapshotTabIds, detectSpawnedTab };
}

const SECRET_FIELD_LABEL_RE =
  /\b(passw(?:or)?d|passcode|passphrase|pin\s*code|cvv|cvc|csc|cvn|ssn|social\s*security|tax\s*id|routing\s*number|account\s*number|card\s*number|credit\s*card|iban|otp|one[- ]?time\s*(?:code|password)|totp|hotp|2fa|mfa|verification\s*code|api[- _]?key|secret[- _]?key|access[- _]?token|auth[- _]?token|refresh[- _]?token|bearer[- _]?token|client[- _]?secret|private[- _]?key|signing[- _]?secret|webhook[- _]?secret|recovery\s*(?:phrase|code)|seed\s*phrase|mnemonic|secret)\b/i;

function isSecretFieldTarget({ loc = null, activeCheck = null, resultItem = null, label = "", name = "", type = "", explicit = false } = {}) {
  if (explicit) return true;
  if (
    loc?.isPassword ||
    loc?.isSecret ||
    loc?.secret ||
    loc?.secretField ||
    loc?.secret_field ||
    loc?.secretHint ||
    String(loc?.facts?.inputType || "").toLowerCase() === "password"
  ) {
    return true;
  }
  if (
    activeCheck?.isSensitive ||
    activeCheck?.isSecret ||
    activeCheck?.secret ||
    activeCheck?.secretField ||
    activeCheck?.secret_field ||
    activeCheck?.secretHint
  ) {
    return true;
  }
  if (
    resultItem?.secret_field ||
    resultItem?.secretField ||
    resultItem?.is_secret ||
    resultItem?.secret ||
    resultItem?.secretHint
  ) {
    return true;
  }
  if (String(type || "").trim().toLowerCase() === "password") return true;
  const candidates = [
    label,
    name,
    loc?.label,
    loc?.riskText,
    loc?.facts?.name,
    loc?.facts?.ariaLabel,
    loc?.facts?.placeholder,
    loc?.facts?.labelFor,
    loc?.facts?.parentLabel,
    ...(Array.isArray(loc?.riskSources) ? loc.riskSources : []),
  ];
  for (const c of candidates) {
    if (typeof c === "string" && c.trim() && SECRET_FIELD_LABEL_RE.test(c)) {
      return true;
    }
  }
  return false;
}

function parseOptionalHoldMs(raw) {
  if (typeof raw === "boolean" || raw == null) return 0;
  if (typeof raw === "string" && raw.trim() === "") return 0;
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return Math.min(Math.round(n), 15_000);
}

function parseRequiredHoldMs(raw) {
  if (typeof raw === "boolean" || raw == null) return 1500;
  if (typeof raw === "string" && raw.trim() === "") return 1500;
  const n = Number(raw);
  if (!Number.isFinite(n)) return 1500;
  return Math.max(100, Math.min(Math.round(n), 15_000));
}

async function executeClickRef(runCtx, tabCtx, { forcedHoldMs = null } = {}) {
    const { policy, cdp, tool, args, approvedByUser, callMode, runIso, overlay, overlayGlide, inlineSnapFor, pointFor, assertApprovedTargets } = runCtx;
    const { tab, motionRng, motionMode, paceTabAction, motionDispatchOpts } = tabCtx;
    const { snapshotTabIds, detectSpawnedTab } = createSpawnedTabHelpers(runCtx);
    const holdMs = forcedHoldMs != null ? forcedHoldMs : parseOptionalHoldMs(args.hold_ms);
    const clickCount = holdMs > 0 ? 1 : args.click_count || 1;
    const isDomRef = !String(args.ref_id || "").startsWith("ax_");
    const parsedClickRef = isDomRef ? parseFrameRefId(String(args.ref_id || "")) : null;
    const isOopifRef = Boolean(
      parsedClickRef?.isMultiFrame && parsedClickRef.frameId > 0 && isContentRuntimeAvailable()
    );
    // H1: an approved click needs the binding hash of the element shown on the approval card.
    const approvedBindings = approvedByUser ? expectedApprovalBindings(args) : [];
    if (approvedByUser && (approvedBindings.length !== 1 || !approvedBindings[0])) {
      throw new Error(`Approval for ${tool} is not bound to the page element the user saw. Nothing was clicked; ask again.`);
    }
    const expectedHash = approvedByUser ? approvedBindings[0] : args._expected_binding_hash || null;
    // N4: a click aimed while the page still scrolls (smooth keyboard/wheel scroll, scroll-behavior, layout
    // shift) used to land beside the element and still report ok. Now each attempt waits until the element
    // stands still (bounded), resolves it, and right before the click checks that it has not moved off the
    // point; a moving element is retried a few times and then refused, never clicked blind. After the click,
    // the page reports where the press and the click really landed; a miss is an error, never ok=True.
    const MAX_CLICK_ATTEMPTS = 3;
    const keptMovingError = () =>
      new Error(
        `${args.ref_id} kept moving (the page is still scrolling or animating), so it was not clicked. Wait for the page to settle, re-run browser_read_page and try again.`
      );
    const finalType = args.button === "right" ? "contextmenu" : args.button === "middle" ? "auxclick" : "click";
    await paceTabAction();
    let pt = null;
    let armed = null;
    let receiptToken = null;
    for (let attempt = 1; ; attempt += 1) {
      if (isDomRef && !isOopifRef) {
        await runIso(tab.id, waitForRefSettledInPage, [args.ref_id, { maxMs: 1000 }]).catch(() => null);
      } else if (!isDomRef) {
        await cdp.waitForAxNodeSettled?.(tab.id, String(args.ref_id), { maxMs: 1000 })?.catch?.(() => null);
      }
      pt = await pointFor(tab.id, { ref_id: args.ref_id }, "click");
      const resolvedOrigin = { x: pt.x, y: pt.y };
      let sampledOffset = null;
      if (motionMode.enabled && pt.loc?.box) {
        const b = pt.loc.box;
        const bLeft = Number.isFinite(Number(b.x)) ? Number(b.x) : Number(b.left);
        const bTop = Number.isFinite(Number(b.y)) ? Number(b.y) : Number(b.top);
        const bW = Number(b.width);
        const bH = Number(b.height);
        if (Number.isFinite(bLeft) && Number.isFinite(bTop) && bW > 0 && bH > 0) {
          const nearCenter =
            Math.abs(pt.x - (bLeft + bW / 2)) <= Math.max(4, bW * 0.25) &&
            Math.abs(pt.y - (bTop + bH / 2)) <= Math.max(4, bH * 0.25);
          if (nearCenter) {
            const sampled = sampleNaturalClickPoint(b, { rng: motionRng });
            if (
              sampled &&
              sampled.x >= bLeft + 0.5 &&
              sampled.x <= bLeft + bW - 0.5 &&
              sampled.y >= bTop + 0.5 &&
              sampled.y <= bTop + bH - 0.5
            ) {
              sampledOffset = { dx: sampled.x - resolvedOrigin.x, dy: sampled.y - resolvedOrigin.y };
              pt = { ...pt, x: sampled.x, y: sampled.y };
            }
          }
        }
      }
      // M4: every name source (visible text, accessible name, aria-label, value, title...) is checked on its own.
      const riskSources = Array.isArray(pt.loc?.riskSources) && pt.loc.riskSources.length
        ? pt.loc.riskSources
        : [pt.riskText || pt.label || ""];
      if (isDomRef && expectedHash && pt.loc?.bindingHash !== expectedHash) {
        throw new Error(
          `Anti-TOCTOU approval guard: ${args.ref_id} changed after approval (${JSON.stringify(pt.label)}). Nothing was clicked. Re-run browser_read_page.`
        );
      }
      if (!isDomRef && approvedByUser) {
        await assertApprovedTargets(tab.id, [{ kind: "point", x: pt.x, y: pt.y }]);
      }
      const clickUrl = tab.pendingUrl || tab.url || "";
      const isRiskyClick = riskSources.some((src) => matchesRiskyAction(src));
      const isSocialWriteClick = !isRiskyClick && riskSources.some((src) => matchesSocialWriteAction(src, clickUrl));
      if (!approvedByUser && callMode !== "unattended" && (isRiskyClick || isSocialWriteClick)) {
        // Prefer what the user actually sees on screen (visible text / button value) as the label.
        const shown = pt.loc?.facts?.visibleText || pt.loc?.facts?.buttonValue || pt.label || riskSources[0] || "";
        return {
          needsApproval: true,
          resolvedLabel: shown.slice(0, 160),
          bindingHash: pt.loc?.bindingHash || null,
          error: isSocialWriteClick
            ? `Social write action on ${JSON.stringify(shown.slice(0, 80))} requires explicit approval`
            : `Resolved DOM element ${JSON.stringify(shown.slice(0, 80))} requires explicit approval`,
          currentUrl: tab.url || "",
        };
      }
      await overlay(tab.id, {
        action: "move",
        x: pt.x,
        y: pt.y,
        box: pt.loc?.box || null,
        label: `${args.ref_id} · ${pt.label}`,
        statusText: `Clicking "${pt.label}"`,
      });
      await overlayGlide(65);
      // PUSV 0ms pre-click atomic TOCTOU verification right after overlayGlide
      if (isOopifRef) {
        const wantHash = expectedHash || pt.loc?.bindingHash || null;
        const recheck = await dispatchUnifiedRefAction(tab.id, policy, "resolve_ref", String(args.ref_id), {
          actionLabel: "click",
          scrollIntoView: false,
          ...(wantHash ? { expectedBindingHash: wantHash } : {}),
        });
        if (!recheck || !recheck.ok) {
          throw new Error(recheck?.error || `Anti-TOCTOU guard aborted click on ${args.ref_id}`);
        }
        if (wantHash && recheck.bindingHash && recheck.bindingHash !== wantHash) {
          throw new Error(
            `Anti-TOCTOU approval guard: ${args.ref_id} changed before click (${JSON.stringify(recheck.label || pt.label)}). Nothing was clicked. Re-run browser_read_page.`
          );
        }
        if (Math.hypot(recheck.x - resolvedOrigin.x, recheck.y - resolvedOrigin.y) > 12) {
          if (attempt < MAX_CLICK_ATTEMPTS) continue;
          throw keptMovingError();
        }
        let finalX = recheck.x;
        let finalY = recheck.y;
        if (sampledOffset && recheck.box) {
          const rb = recheck.box;
          const rbL = Number.isFinite(Number(rb.x)) ? Number(rb.x) : Number(rb.left);
          const rbT = Number.isFinite(Number(rb.y)) ? Number(rb.y) : Number(rb.top);
          const candX = Math.round(recheck.x + sampledOffset.dx);
          const candY = Math.round(recheck.y + sampledOffset.dy);
          if (
            Number.isFinite(rbL) &&
            Number.isFinite(rbT) &&
            candX >= rbL + 0.5 &&
            candX <= rbL + Number(rb.width) - 0.5 &&
            candY >= rbT + 0.5 &&
            candY <= rbT + Number(rb.height) - 0.5
          ) {
            finalX = candX;
            finalY = candY;
          }
        }
        pt = {
          ...pt,
          x: finalX,
          y: finalY,
          loc: recheck,
        };
      } else if (isDomRef) {
        const verifyDomRefAtomic = async (refIdArg, hashArg, xArg, yArg) => {
          if (isContentRuntimeAvailable()) {
            const refStr = String(refIdArg || "");
            if (parseFrameRefId(refStr)) {
              return dispatchUnifiedRefAction(tab.id, policy, "verify_ref_atomic", refStr, {
                expectedBindingHash: hashArg,
                clickX: xArg,
                clickY: yArg,
              }).catch(() => null);
            }
            return invokeContentRpc(
              tab.id,
              "verify_ref_atomic",
              { refId: refStr, expectedBindingHash: hashArg, clickX: xArg, clickY: yArg },
              { frameId: 0 }
            ).catch(() => null);
          }
          return runIso(tab.id, verifyRefAtomicInPage, [refIdArg, hashArg, xArg, yArg]);
        };
        let atomic = await verifyDomRefAtomic(
          args.ref_id,
          expectedHash || pt.loc?.bindingHash || null,
          pt.x,
          pt.y
        );
        if ((!atomic || !atomic.ok) && atomic?.occluded && sampledOffset) {
          // If the sampled inner offset happened to touch a partial occluder, fall back cleanly to the verified point
          const fallbackAtomic = await verifyDomRefAtomic(
            args.ref_id,
            expectedHash || pt.loc?.bindingHash || null,
            resolvedOrigin.x,
            resolvedOrigin.y
          );
          if (fallbackAtomic?.ok) {
            pt = { ...pt, x: resolvedOrigin.x, y: resolvedOrigin.y };
            atomic = fallbackAtomic;
          }
        }
        if (!atomic || !atomic.ok) {
          // A refusal caused by motion (e.g. "shifted position") is retried after the element settles
          const motion = await runIso(tab.id, armClickReceiptInPage, [args.ref_id, pt.x, pt.y, "", { checkOnly: true }]).catch(() => null);
          if (motion?.moving && attempt < MAX_CLICK_ATTEMPTS) continue;
          if (motion?.moving) throw keptMovingError();
          throw new Error(atomic?.error || `Anti-TOCTOU guard aborted click on ${args.ref_id}`);
        }
      } else {
        if (approvedByUser) {
          await assertApprovedTargets(tab.id, [{ kind: "point", x: pt.x, y: pt.y }], { strictOwn: true });
        }
        // No DOM ref to arm a receipt on: at least refuse an accessibility node that moved off the point
        const still = await cdp.axNodeStillAt?.(tab.id, String(args.ref_id), pt.x, pt.y)?.catch?.(() => null);
        if (still && !still.ok) {
          if (attempt < MAX_CLICK_ATTEMPTS) continue;
          throw keptMovingError();
        }
      }
      await overlay(tab.id, {
        action: "click",
        x: pt.x,
        y: pt.y,
        box: pt.loc?.box || null,
        label: `${args.ref_id} · ${pt.label}`,
        statusText: `Clicked "${pt.label}"`,
      });
      if (!isDomRef || isOopifRef) break;
      // Armed last, right before the click: the element must still be under the point and standing still
      ensureClickReceiptListener();
      receiptToken = randomToken();
      clickReceipts.set(receiptToken, { tabId: tab.id, messages: [] });
      armed = await runIso(tab.id, armClickReceiptInPage, [
        args.ref_id,
        pt.x,
        pt.y,
        receiptToken,
        { finalType, clickCount, timeoutMs: Math.max(3000, holdMs + 3000) },
      ]).catch((err) => ({ ok: false, error: err?.message || String(err) }));
      if (armed?.ok) break;
      clickReceipts.delete(receiptToken);
      receiptToken = null;
      if (armed?.moving && attempt < MAX_CLICK_ATTEMPTS) continue;
      if (armed?.moving) throw keptMovingError();
      throw new Error(`${armed?.error || `Could not prepare the click on ${args.ref_id}.`} Nothing was clicked.`);
    }
    const tabsBefore = await snapshotTabIds();
    const navBeforeClick = cdp.navigationRequests?.(tab.id) || { main: 0, sub: 0 };
    const beforePressHook =
      motionMode.enabled && isDomRef && !isOopifRef
        ? async () => {
            const refStr = String(args.ref_id || "");
            const prePressAtomic = isContentRuntimeAvailable()
              ? parseFrameRefId(refStr)
                ? await dispatchUnifiedRefAction(tab.id, policy, "verify_ref_atomic", refStr, {
                    expectedBindingHash: expectedHash || pt.loc?.bindingHash || null,
                    clickX: pt.x,
                    clickY: pt.y,
                  }).catch(() => null)
                : await invokeContentRpc(
                    tab.id,
                    "verify_ref_atomic",
                    {
                      refId: refStr,
                      expectedBindingHash: expectedHash || pt.loc?.bindingHash || null,
                      clickX: pt.x,
                      clickY: pt.y,
                    },
                    { frameId: 0 }
                  ).catch(() => null)
              : await runIso(tab.id, verifyRefAtomicInPage, [
                  args.ref_id,
                  expectedHash || pt.loc?.bindingHash || null,
                  pt.x,
                  pt.y,
                ]);
            if (!prePressAtomic || !prePressAtomic.ok) {
              throw new Error(
                prePressAtomic?.error || `Anti-TOCTOU post-hover guard aborted click on ${args.ref_id}`
              );
            }
          }
        : null;
    let clickRes;
    try {
      clickRes = await cdp.dispatchClick(tab.id, pt.x, pt.y, {
        button: args.button || "left",
        clickCount,
        modifiers: args.modifiers || [],
        ...(holdMs > 0 ? { holdMs } : {}),
        ...motionDispatchOpts,
        ...(beforePressHook ? { beforePress: beforePressHook } : {}),
      });
    } catch (err) {
      if (receiptToken) clickReceipts.delete(receiptToken);
      throw err;
    }
    if (receiptToken) {
      const receipt = clickReceiptVerdict(await waitForClickReceipt(receiptToken), { opaque: Boolean(armed?.opaque) });
      // A dialog opened by the press or an immediate page navigation/unload blocks the page before the click
      // event can be reported back: without evidence of a stray hit that is not a miss.
      const dialogBlocked = Boolean(clickRes?.dialogOpened || cdp.getPendingDialog(tab.id));
      const navAfterClick = cdp.navigationRequests?.(tab.id) || { main: 0, sub: 0 };
      const liveClickTab = !receipt.landed && !receipt.stray ? await chrome.tabs.get(tab.id).catch(() => null) : null;
      const unloadedByNav = Boolean(
        (typeof cdp.isTabNavigating === "function"
          ? cdp.isTabNavigating(tab.id)
          : cdp.navigatingTabs?.has?.(tab.id)) ||
          navAfterClick.main > navBeforeClick.main ||
          (liveClickTab?.pendingUrl && liveClickTab.pendingUrl !== tab.url) ||
          (liveClickTab?.url && tab.url && liveClickTab.url !== tab.url)
      );
      if (!receipt.landed && (receipt.stray || (!dialogBlocked && !unloadedByNav))) {
        const where = receipt.stray ? `it reached ${receipt.stray} instead` : "no part of the click reached it";
        throw new Error(
          `The click on ${args.ref_id} (${JSON.stringify(pt.label)}) did not land on the element: ${where}` +
            `${receipt.blocked ? ", and that stray click was stopped before the page acted on it" : ""}. ` +
            "The page probably moved during the click. Re-run browser_read_page and try again."
        );
      }
    }
    let settleRes = null;
    if (!clickRes?.dialogOpened) {
      settleRes = await cdp.waitForActionSettle(tab.id, { minWaitMs: 45, quietMs: 140, maxWaitMs: 1400 });
    }
    const spawnedTab = await detectSpawnedTab(tab.id, tabsBefore);
    const updatedTab = await chrome.tabs.get(tab.id).catch(() => tab);
    const urlChanged = Boolean(updatedTab.url && tab.url && updatedTab.url !== tab.url);
    const dialogNow = cdp.getPendingDialog(tab.id);
    const inlineSnap =
      clickRes?.dialogOpened || settleRes?.dialogOpened || dialogNow
        ? null
        : await inlineSnapFor(tab.id, Boolean(args.return_snapshot), {
            mode: args.snapshot === "full" || urlChanged ? "full" : "diff",
          });
    const clickCountClamped = holdMs > 0 && (Number(args.click_count) > 1 || clickRes?.effective_click_count === 1);
    return {
      result: {
        clicked: args.ref_id,
        label: pt.label,
        in_iframe: Boolean(pt.loc?.inIframe),
        ...(clickRes?.held_ms > 0 ? { held_ms: clickRes.held_ms } : {}),
        ...(clickCountClamped ? { effective_click_count: 1 } : {}),
        ...(pt.loc?.healed ? { healed: true } : {}),
        ...(pt.loc?.nudgedScroll ? { nudged_scroll: true } : {}),
        ...(spawnedTab ? { spawned_tab: spawnedTab } : {}),
        css_point: { x: Math.round(pt.x), y: Math.round(pt.y) },
        pending_dialog: dialogNow,
        url: updatedTab.url || "",
        ...(inlineSnap ? { snapshot: inlineSnap } : {}),
      },
      currentUrl: updatedTab.url || "",
    };
}

async function executeClickAt(runCtx, tabCtx, { forcedHoldMs = null, defaultCoordinateSpace = null } = {}) {
    const { cdp, args, approvedByUser, callMode, runIso, overlay, overlayGlide, inlineSnapFor, pointFor, assertApprovedTargets } = runCtx;
    const { tab, motionMode, paceTabAction, motionDispatchOpts } = tabCtx;
    const { snapshotTabIds, detectSpawnedTab } = createSpawnedTabHelpers(runCtx);
    const holdMs = forcedHoldMs != null ? forcedHoldMs : parseOptionalHoldMs(args.hold_ms);
    const clickCount = holdMs > 0 ? 1 : args.click_count || 1;
    const coordSpace = args.coordinate_space ?? defaultCoordinateSpace ?? undefined;
    await paceTabAction();
    const pt = await pointFor(
      tab.id,
      { x: args.x, y: args.y, coordinate_space: coordSpace },
      "click"
    );
    const hit = isContentRuntimeAvailable()
      ? await invokeContentRpc(tab.id, "hit_test_point", { x: pt.x, y: pt.y }, { frameId: 0 }).catch(() => null)
      : await runIso(tab.id, hitTestPointInPage, [pt.x, pt.y]).catch(() => null);
    const hitRisk = hit?.riskText || hit?.label || "";
    // M4: each name source of the hit element is checked separately.
    const hitSources = Array.isArray(hit?.riskSources) && hit.riskSources.length ? hit.riskSources : [hitRisk];
    const hitUrl = tab.pendingUrl || tab.url || "";
    const isRiskyHit = hit?.found && hitSources.some((src) => matchesRiskyAction(src));
    const isSocialWriteHit = !isRiskyHit && hit?.found && hitSources.some((src) => matchesSocialWriteAction(src, hitUrl));
    if (!approvedByUser && callMode !== "unattended" && (isRiskyHit || isSocialWriteHit)) {
      return {
        needsApproval: true,
        resolvedLabel: hit.label || hitRisk.slice(0, 120),
        error: isSocialWriteHit
          ? `Coordinate click targets social write element ${JSON.stringify(hit.label || hitRisk.slice(0, 80))}`
          : `Coordinate click targets high-risk element ${JSON.stringify(hit.label || hitRisk.slice(0, 80))}`,
        currentUrl: tab.url || "",
      };
    }
    await overlay(tab.id, {
      action: "move",
      x: pt.x,
      y: pt.y,
      statusText: `Clicking ${args.ref_label || hit?.label || pt.label}`,
    });
    await overlayGlide(65);
    if (approvedByUser) {
      // H1: right before dispatch, the element at the point must still be the approved one,
      // and the extension's own controls must not be the thing under the pointer.
      await assertApprovedTargets(tab.id, [{ kind: "point", x: pt.x, y: pt.y }], { strictOwn: true });
    }
    await overlay(tab.id, {
      action: "click",
      x: pt.x,
      y: pt.y,
      statusText: `Clicked ${args.ref_label || hit?.label || pt.label}`,
    });
    const tabsBefore = await snapshotTabIds();
    const clickAtBeforePress = motionMode.enabled
      ? async () => {
          if (approvedByUser) {
            await assertApprovedTargets(tab.id, [{ kind: "point", x: pt.x, y: pt.y }], { strictOwn: true });
          } else {
            const liveHit = isContentRuntimeAvailable()
              ? await invokeContentRpc(tab.id, "hit_test_point", { x: pt.x, y: pt.y }, { frameId: 0 }).catch(() => null)
              : await runIso(tab.id, hitTestPointInPage, [pt.x, pt.y]).catch(() => null);
            const liveRisk = liveHit?.riskText || liveHit?.label || "";
            const liveSources =
              Array.isArray(liveHit?.riskSources) && liveHit.riskSources.length ? liveHit.riskSources : [liveRisk];
            const liveIsRisky = liveHit?.found && liveSources.some((src) => matchesRiskyAction(src));
            const liveIsSocial =
              !liveIsRisky && liveHit?.found && liveSources.some((src) => matchesSocialWriteAction(src, hitUrl));
            if (callMode !== "unattended" && (liveIsRisky || liveIsSocial)) {
              throw new Error(
                `Anti-TOCTOU post-hover guard aborted coordinate click: element under (${Math.round(pt.x)}, ${Math.round(pt.y)}) changed to high-risk target ${JSON.stringify(liveHit.label || liveRisk.slice(0, 80))}`
              );
            }
          }
        }
      : null;
    const clickRes = await cdp.dispatchClick(tab.id, pt.x, pt.y, {
      button: args.button || "left",
      clickCount,
      modifiers: args.modifiers || [],
      ...(holdMs > 0 ? { holdMs } : {}),
      ...motionDispatchOpts,
      ...(clickAtBeforePress ? { beforePress: clickAtBeforePress } : {}),
    });
    let settleRes = null;
    if (!clickRes?.dialogOpened) {
      settleRes = await cdp.waitForActionSettle(tab.id, { minWaitMs: 45, quietMs: 140, maxWaitMs: 1400 });
    }
    const spawnedTab = await detectSpawnedTab(tab.id, tabsBefore);
    const updatedTab = await chrome.tabs.get(tab.id).catch(() => tab);
    const urlChanged = Boolean(updatedTab.url && tab.url && updatedTab.url !== tab.url);
    const dialogNow = cdp.getPendingDialog(tab.id);
    const inlineSnap =
      clickRes?.dialogOpened || settleRes?.dialogOpened || dialogNow
        ? null
        : await inlineSnapFor(tab.id, Boolean(args.return_snapshot), {
            mode: args.snapshot === "full" || urlChanged ? "full" : "diff",
          });
    const clickCountClamped = holdMs > 0 && (Number(args.click_count) > 1 || clickRes?.effective_click_count === 1);
    return {
      result: {
        clicked_css: { x: Math.round(pt.x), y: Math.round(pt.y) },
        hit_label: hit?.label || null,
        ...(clickRes?.held_ms > 0 ? { held_ms: clickRes.held_ms } : {}),
        ...(clickCountClamped ? { effective_click_count: 1 } : {}),
        ...(spawnedTab ? { spawned_tab: spawnedTab } : {}),
        pending_dialog: dialogNow,
        url: updatedTab.url || "",
        ...(inlineSnap ? { snapshot: inlineSnap } : {}),
      },
      currentUrl: updatedTab.url || "",
    };
}

export const INPUT_TOOLS = [
  {
    name: "browser_click_ref",
    tabBound: true,
    readOnly: false,
    approvalBound: true,
    selfVerifiesApproval: true,
    originBindExempt: false,
    needsBackgroundFocusEmulation: true,
    attachPageState: true,
    needsDebugger: () => true,
    async execute(runCtx, tabCtx) {
      return await executeClickRef(runCtx, tabCtx);
    },
  },
  {
    name: "browser_click_at",
    tabBound: true,
    readOnly: false,
    approvalBound: true,
    selfVerifiesApproval: true,
    originBindExempt: false,
    needsBackgroundFocusEmulation: true,
    attachPageState: true,
    needsDebugger: () => true,
    async execute(runCtx, tabCtx) {
      return await executeClickAt(runCtx, tabCtx);
    },
  },
  {
    name: "browser_press_and_hold",
    tabBound: true,
    readOnly: false,
    approvalBound: true,
    selfVerifiesApproval: true,
    originBindExempt: false,
    needsBackgroundFocusEmulation: true,
    attachPageState: true,
    needsDebugger: () => true,
    async execute(runCtx, tabCtx) {
      const { args } = runCtx;
      const holdMs = parseRequiredHoldMs(args.hold_ms);
      if (typeof args.ref_id === "string" && args.ref_id.trim()) {
        const out = await executeClickRef(runCtx, tabCtx, { forcedHoldMs: holdMs });
        if (out?.needsApproval || !out?.result) return out;
        return {
          ...out,
          result: {
            ...out.result,
            held_ms: out.result.held_ms ?? holdMs,
            pressed_and_held: args.ref_id,
          },
        };
      }
      if (args.x != null && args.y != null) {
        const out = await executeClickAt(runCtx, tabCtx, {
          forcedHoldMs: holdMs,
          defaultCoordinateSpace: "normalized_1000",
        });
        if (out?.needsApproval || !out?.result) return out;
        return {
          ...out,
          result: {
            ...out.result,
            held_ms: out.result.held_ms ?? holdMs,
            pressed_and_held_css: out.result.clicked_css,
          },
        };
      }
      throw new Error("browser_press_and_hold requires either ref_id or (x, y) coordinates.");
    },
  },
  {
    name: "browser_hover",
    tabBound: true,
    readOnly: false,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: false,
    needsBackgroundFocusEmulation: true,
    attachPageState: true,
    needsDebugger: () => true,
    async execute(runCtx, tabCtx) {
    const { cdp, args, overlay, overlayGlide, pointFor } = runCtx;
    const { tab, paceTabAction, motionDispatchOpts } = tabCtx;
    await paceTabAction();
    const pt = await pointFor(tab.id, args, "hover");
    await overlay(tab.id, {
      action: "hover",
      x: pt.x,
      y: pt.y,
      box: pt.loc?.box || null,
      label: `hover · ${pt.label}`,
      statusText: `Hovering "${pt.label}"`,
    });
    await overlayGlide(55);
    const hoverRes = await cdp.dispatchHover(tab.id, pt.x, pt.y, motionDispatchOpts);
    if (!hoverRes?.dialogOpened) {
      await cdp.waitForActionSettle(tab.id, { minWaitMs: 50, quietMs: 120, maxWaitMs: 600 });
    }
    const hoverDialog = cdp.getPendingDialog(tab.id);
    return {
      result: {
        hovered: pt.label,
        css_point: { x: Math.round(pt.x), y: Math.round(pt.y) },
        pending_dialog: hoverDialog,
        ...(hoverRes?.dialogOpened ? { dialog_opened: true } : {}),
      },
      currentUrl: tab.url || "",
    };
    },
  },
  {
    name: "browser_drag",
    tabBound: true,
    readOnly: false,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: false,
    needsBackgroundFocusEmulation: true,
    attachPageState: true,
    needsDebugger: () => true,
    async execute(runCtx, tabCtx) {
    const { cdp, args, approvedByUser, callMode, runIso, overlay, overlayGlide, pointFor } = runCtx;
    const { tab, paceTabAction, motionDispatchOpts } = tabCtx;
    await paceTabAction();
    let startPt = await pointFor(
      tab.id,
      { ref_id: args.start_ref, x: args.start_x, y: args.start_y, coordinate_space: args.coordinate_space },
      "drag start",
      { scrollIntoView: true }
    );
    let endPt = await pointFor(
      tab.id,
      { ref_id: args.end_ref, x: args.end_x, y: args.end_y, coordinate_space: args.coordinate_space },
      "drag end",
      { scrollIntoView: false }
    );
    // H14: If end_ref resolved offscreen, try scrolling it into view and re-resolving start_ref.
    // If start_ref then moved offscreen, restore start_ref and clamp endPt to the visible viewport edge.
    if (args.end_ref) {
      const vp = cdp?.attachedTabs?.has?.(tab.id)
        ? await cdp.getViewportCss(tab.id).catch(() => ({ cssWidth: 1280, cssHeight: 800 }))
        : (await runIso(tab.id, () => ({
            cssWidth: document.documentElement?.clientWidth || window.innerWidth || 1280,
            cssHeight: document.documentElement?.clientHeight || window.innerHeight || 800,
          })).catch(() => null)) || { cssWidth: 1280, cssHeight: 800 };
      const isOutsideVp = (p) =>
        p.x < 1 || p.y < 1 || p.x > vp.cssWidth - 1 || p.y > vp.cssHeight - 1;
      if (isOutsideVp(endPt)) {
        const scrolledEnd = await pointFor(tab.id, { ref_id: args.end_ref }, "drag end", {
          scrollIntoView: true,
        }).catch(() => null);
        if (scrolledEnd) {
          if (args.start_ref) {
            const reStart = await pointFor(tab.id, { ref_id: args.start_ref }, "drag start", {
              scrollIntoView: false,
            }).catch(() => null);
            if (reStart && !isOutsideVp(reStart)) {
              startPt = reStart;
              endPt = scrolledEnd;
            } else {
              // Both cannot fit simultaneously: bring start back into view and clamp end toward its direction.
              startPt = await pointFor(tab.id, { ref_id: args.start_ref }, "drag start", {
                scrollIntoView: true,
              });
              const clampedEnd = await pointFor(tab.id, { ref_id: args.end_ref }, "drag end", {
                scrollIntoView: false,
              }).catch(() => endPt);
              endPt = {
                ...clampedEnd,
                x: Math.max(4, Math.min(vp.cssWidth - 4, clampedEnd.x)),
                y: Math.max(4, Math.min(vp.cssHeight - 4, clampedEnd.y)),
              };
            }
          } else {
            endPt = scrolledEnd;
          }
        }
      }
    }
    const dragRisk = `${startPt.riskText || startPt.label || ""} ${endPt.riskText || endPt.label || ""}`.trim();
    if (!approvedByUser && callMode !== "unattended" && matchesRiskyAction(dragRisk)) {
      return {
        needsApproval: true,
        resolvedLabel: `${startPt.label} -> ${endPt.label}`.slice(0, 120),
        error: `Drag gesture involving high-risk element (${dragRisk.slice(0, 80)}) requires explicit approval`,
        currentUrl: tab.url || "",
      };
    }
    const steps = Math.max(2, Math.min(Number(args.steps || 12), 40));
    let html5Drag = args.html5_drag === true;
    if (args.html5_drag == null) {
      if (args.start_ref && !String(args.start_ref).startsWith("ax_")) {
        html5Drag = Boolean(await runIso(tab.id, isRefDraggableInPage, [args.start_ref]).catch(() => false));
      } else {
        let axChecked = false;
        if (args.start_ref && String(args.start_ref).startsWith("ax_")) {
          const meta = cdp.axNodeMap?.get?.(tab.id)?.get?.(args.start_ref);
          if (meta?.backendNodeId && typeof cdp.send === "function") {
            const sendOpts = { sessionId: meta.sessionId || null, timeoutMs: 1200 };
            const parseAttrMap = (attrs) => {
              const out = new Map();
              if (!Array.isArray(attrs)) return out;
              for (let i = 0; i + 1 < attrs.length; i += 2) {
                out.set(String(attrs[i]).toLowerCase(), String(attrs[i + 1]));
              }
              return out;
            };
            const evalAttrs = (nodeName, attrs) => {
              const attrMap = parseAttrMap(attrs);
              const dv = attrMap.has("draggable") ? attrMap.get("draggable").trim().toLowerCase() : null;
              if (dv === "true") return true;
              if (dv === "false") return false;
              const upper = String(nodeName || "").toUpperCase();
              if (upper === "IMG" || (upper === "A" && attrMap.has("href"))) return true;
              return null;
            };
            try {
              const desc = await cdp.send(
                tab.id,
                "DOM.describeNode",
                { backendNodeId: meta.backendNodeId, depth: 0 },
                sendOpts
              );
              let curNode = desc?.node || null;
              if (curNode) {
                let attrs = Array.isArray(curNode.attributes) ? curNode.attributes : null;
                if (!attrs && Number.isInteger(curNode.nodeId) && curNode.nodeId > 0) {
                  const attrRes = await cdp
                    .send(tab.id, "DOM.getAttributes", { nodeId: curNode.nodeId }, sendOpts)
                    .catch(() => null);
                  if (Array.isArray(attrRes?.attributes)) attrs = attrRes.attributes;
                }
                if (attrs) {
                  let verdict = evalAttrs(curNode.nodeName, attrs);
                  let parentId = Number.isInteger(curNode.parentId) && curNode.parentId > 0 ? curNode.parentId : 0;
                  for (let d = 1; verdict == null && parentId > 0 && d < 6; d += 1) {
                    const pDesc = await cdp
                      .send(tab.id, "DOM.describeNode", { nodeId: parentId, depth: 0 }, sendOpts)
                      .catch(() => null);
                    const pNode = pDesc?.node || null;
                    if (!pNode) break;
                    let pAttrs = Array.isArray(pNode.attributes) ? pNode.attributes : null;
                    if (!pAttrs && Number.isInteger(pNode.nodeId) && pNode.nodeId > 0) {
                      const pAttrRes = await cdp
                        .send(tab.id, "DOM.getAttributes", { nodeId: pNode.nodeId }, sendOpts)
                        .catch(() => null);
                      if (Array.isArray(pAttrRes?.attributes)) pAttrs = pAttrRes.attributes;
                    }
                    if (!pAttrs) break;
                    verdict = evalAttrs(pNode.nodeName, pAttrs);
                    parentId = Number.isInteger(pNode.parentId) && pNode.parentId > 0 ? pNode.parentId : 0;
                  }
                  html5Drag = verdict === true;
                  axChecked = true;
                }
              }
            } catch {
              axChecked = false;
            }
          }
        }
        if (!axChecked) {
          html5Drag = Boolean(
            await runIso(
              tab.id,
              (x, y) => {
                const el = document.elementFromPoint(x, y);
                let cur = el;
                for (let d = 0; cur && d < 6; d += 1) {
                  if (cur.nodeType === 1 && (cur.getAttribute?.("draggable") === "true" || cur.draggable === true)) {
                    return true;
                  }
                  cur = cur.parentElement;
                }
                return false;
              },
              [startPt.x, startPt.y]
            ).catch(() => false)
          );
        }
      }
    }
    const dragMs = Math.max(1000, steps * 25 + 600);
    await overlay(tab.id, {
      action: "move",
      x: startPt.x,
      y: startPt.y,
      avoidStart: { x: endPt.x, y: endPt.y },
      dragging: true,
      dragMs,
      statusText: `Dragging to ${endPt.label}`,
    });
    await overlayGlide(65);
    await overlay(tab.id, {
      action: "drag",
      x: endPt.x,
      y: endPt.y,
      avoidStart: { x: startPt.x, y: startPt.y },
      dragging: true,
      dragMs,
      statusText: `Dragging to ${endPt.label}`,
    });
    let dragRes;
    try {
      dragRes = await cdp.dispatchDrag(tab.id, startPt.x, startPt.y, endPt.x, endPt.y, steps, {
        ...motionDispatchOpts,
        html5Drag,
      });
    } finally {
      if (!cdp.getPendingDialog(tab.id)) {
        await overlay(tab.id, {
          action: "status",
          x: endPt.x,
          y: endPt.y,
          dragging: false,
          statusText: `Dragged to ${endPt.label}`,
        });
      }
    }
    return {
      result: {
        from: { x: Math.round(startPt.x), y: Math.round(startPt.y) },
        to: { x: Math.round(endPt.x), y: Math.round(endPt.y) },
        pending_dialog: cdp.getPendingDialog(tab.id),
        ...(dragRes?.html5Drag ? { html5_drag: true } : {}),
        ...(dragRes?.dialogOpened ? { dialog_opened: true } : {}),
      },
      currentUrl: tab.url || "",
    };
    },
  },
  {
    name: "browser_type_text",
    tabBound: true,
    readOnly: false,
    approvalBound: true,
    selfVerifiesApproval: false,
    originBindExempt: false,
    needsBackgroundFocusEmulation: true,
    attachPageState: true,
    needsDebugger: () => true,
    async execute(runCtx, tabCtx) {
    const { policy, cdp, args, approvedByUser, callMode, runIso, overlay, overlayGlide, inlineSnapFor, pointFor } = runCtx;
    const { tab, motionMode, paceTabAction, motionDispatchOpts } = tabCtx;
    let targetIsContentEditable = false;
    let resolvedTypePt = null;
    const rawText = String(args.text ?? "");
    // Each line break (\r\n, \r, or \n) is typed as an Enter key press unless the field takes line breaks as text
    const hasLineBreak = /\r|\n/.test(rawText);
    // M6: would a submit ask here? The Hub always sets _newline_submit_needs_approval (never trusted from the caller).
    const newlineSubmitAsks = () => {
      const hint = args._newline_submit_needs_approval;
      return typeof hint === "boolean" ? hint : callMode === "strict" || callMode === "balanced";
    };
    // No resolvedLabel: the Hub then shows this error (not a risky-label notice) on the card
    const newlineSubmitApproval = (label) => ({
      needsApproval: true,
      resolvedLabel: null,
      error: `Typing a line break into ${label ? JSON.stringify(label) : "this field"} presses Enter, which can submit the form; approval required`,
      currentUrl: tab.url || "",
    });
    if (args.ref_id) {
      const pt = await pointFor(tab.id, { ref_id: args.ref_id }, "type");
      resolvedTypePt = pt;
      targetIsContentEditable = Boolean(pt.loc?.isContentEditable);
      if (pt.loc?.isPassword) {
        throw new Error(
          "Blocked automated typing into <input type='password'> or sensitive credential field. Enter credentials manually."
        );
      }
      // Enter in anything but a textarea or contenteditable editor submits: same check as submit
      const refNewlineSubmits = hasLineBreak && refLineBreakSubmits(pt.loc, args.ref_id);
      const typeUrl = tab.pendingUrl || tab.url || "";
      const typeSources =
        Array.isArray(pt.loc?.riskSources) && pt.loc.riskSources.length
          ? pt.loc.riskSources
          : [pt.riskText || pt.label || ""];
      if (
        (args.submit || refNewlineSubmits) &&
        !approvedByUser &&
        callMode !== "unattended" &&
        matchesRiskyAction(pt.riskText || pt.label || "")
      ) {
        return {
          needsApproval: true,
          resolvedLabel: pt.label || (pt.riskText || "").slice(0, 120),
          bindingHash: pt.loc?.bindingHash || null,
          error: `Submitting text into high-risk control ${JSON.stringify(pt.label)} requires explicit approval`,
          currentUrl: tab.url || "",
        };
      }
      if (
        !approvedByUser &&
        callMode !== "unattended" &&
        typeSources.some((src) => matchesSocialWriteAction(src, typeUrl))
      ) {
        const shown = pt.loc?.facts?.visibleText || pt.label || typeSources[0] || "";
        return {
          needsApproval: true,
          resolvedLabel: String(shown).slice(0, 160),
          bindingHash: pt.loc?.bindingHash || null,
          error: `Typing into social write control ${JSON.stringify(String(shown).slice(0, 80))} requires explicit approval`,
          currentUrl: tab.url || "",
        };
      }
      // A6: when the line break will press Enter where Enter submits and a submit asks here, ask before the click,
      // so the page gets no click and no focus until the user approves. The check after the click (below) still
      // covers focus that lands somewhere else.
      if (hasLineBreak && !args.submit && !approvedByUser && refLineBreakSubmits(pt.loc, args.ref_id) && newlineSubmitAsks()) {
        return newlineSubmitApproval(pt.label);
      }
      await overlay(tab.id, {
        action: "click",
        x: pt.x,
        y: pt.y,
        box: pt.loc?.box || null,
        label: `type · ${pt.label}`,
        statusText: `Typing into "${pt.label}"`,
      });
      await overlayGlide(55);
      await paceTabAction();
      const isDomTypeRef = !String(args.ref_id).startsWith("ax_");
      const isOopifTypeRef = Boolean(parseFrameRefId(String(args.ref_id))?.isMultiFrame);
      const typeExpectedHash = approvedByUser ? expectedApprovalBindings(args)[0] || null : null;
      const typeBeforePress =
        motionMode.enabled && isDomTypeRef && !isOopifTypeRef
          ? async () => {
              const refStr = String(args.ref_id || "");
              const prePressAtomic = isContentRuntimeAvailable()
                ? parseFrameRefId(refStr)
                  ? await dispatchUnifiedRefAction(tab.id, policy, "verify_ref_atomic", refStr, {
                      expectedBindingHash: typeExpectedHash || pt.loc?.bindingHash || null,
                      clickX: pt.x,
                      clickY: pt.y,
                    }).catch(() => null)
                  : await invokeContentRpc(
                      tab.id,
                      "verify_ref_atomic",
                      {
                        refId: refStr,
                        expectedBindingHash: typeExpectedHash || pt.loc?.bindingHash || null,
                        clickX: pt.x,
                        clickY: pt.y,
                      },
                      { frameId: 0 }
                    ).catch(() => null)
                : await runIso(tab.id, verifyRefAtomicInPage, [
                    args.ref_id,
                    typeExpectedHash || pt.loc?.bindingHash || null,
                    pt.x,
                    pt.y,
                  ]);
              if (!prePressAtomic || !prePressAtomic.ok) {
                throw new Error(
                  prePressAtomic?.error || `Anti-TOCTOU post-hover guard aborted click on ${args.ref_id}`
                );
              }
            }
          : null;
      const clickRes = await cdp.dispatchClick(tab.id, pt.x, pt.y, {
        clickCount: 1,
        ...motionDispatchOpts,
        ...(typeBeforePress ? { beforePress: typeBeforePress } : {}),
      });
      if (clickRes?.dialogOpened) {
        return {
          result: {
            typed_chars: 0,
            submitted: false,
            dialog_opened: true,
            pending_dialog: cdp.getPendingDialog(tab.id),
          },
          currentUrl: tab.url || "",
        };
      }
      const focusRefStr = String(args.ref_id || "");
      const focusRes = isContentRuntimeAvailable()
        ? parseFrameRefId(focusRefStr)
          ? await dispatchUnifiedRefAction(tab.id, policy, "ensure_ref_focused", focusRefStr).catch(() => null)
          : await invokeContentRpc(tab.id, "ensure_ref_focused", { refId: focusRefStr }, { frameId: 0 }).catch(() => null)
        : await runIso(tab.id, ensureRefFocusedInPage, [args.ref_id]).catch(() => null);
      if (focusRes?.isContentEditable) targetIsContentEditable = true;
    } else {
      const typeUrl = tab.pendingUrl || tab.url || "";
      if (
        !approvedByUser &&
        callMode !== "unattended" &&
        args.ref_label &&
        matchesSocialWriteAction(args.ref_label, typeUrl)
      ) {
        return {
          needsApproval: true,
          resolvedLabel: String(args.ref_label).slice(0, 160),
          error: `Typing into social write control ${JSON.stringify(String(args.ref_label).slice(0, 80))} requires explicit approval`,
          currentUrl: tab.url || "",
        };
      }
      await overlay(tab.id, { action: "status", statusText: "Typing text..." });
      await paceTabAction();
    }
    const activeCheck = await inspectFocusedFieldForTyping(cdp, tab.id);
    if (activeCheck?.isSensitive) {
      throw new Error(`Blocked automated typing: ${activeCheck.reason}. Enter credentials manually.`);
    }
    // M5: never type into a field nobody could inspect (a frame the extension cannot read, or a
    // failed check) without asking. A password field that was inspected stays blocked above.
    if (activeCheck?.inspected === false && !approvedByUser && callMode !== "unattended") {
      return {
        needsApproval: true,
        resolvedLabel: null,
        error: `Typing needs approval: ${activeCheck.reason}, so it could not be checked for a password field`,
        currentUrl: tab.url || "",
      };
    }
    // A line break pressed as Enter in a field where Enter submits (single-line input, button,
    // page body, unknown or cross-origin focus) can submit the form, so it counts as a submit
    // and asks wherever submit asks. The Hub sends _newline_submit_needs_approval (would
    // submit=true ask here?). Textareas get the text with its line breaks inserted directly
    // and contenteditable editors get Shift+Enter, so neither presses a plain Enter.
    let focusKind = "";
    if (hasLineBreak) {
      const focusInfo = await runIso(tab.id, describeTypingTargetInPage, []).catch(() => null);
      focusKind = String(focusInfo?.kind || "unknown");
      if (focusKind === "contenteditable") targetIsContentEditable = true;
    }
    const newlineSubmits =
      hasLineBreak && !args.submit && focusKind !== "textarea" && focusKind !== "contenteditable";
    if (newlineSubmits && !approvedByUser && newlineSubmitAsks()) {
      return newlineSubmitApproval(resolvedTypePt?.label);
    }
    if (args.clear_first) {
      const platformHint =
        typeof navigator !== "undefined"
          ? [navigator.userAgentData?.platform, navigator.platform, navigator.userAgent].filter(Boolean).join(" ")
          : "";
      const isMac = /\bmac\b|macintel|macintosh|macos|darwin/i.test(platformHint);
      const selRes = await cdp.dispatchKey(tab.id, "a", [isMac ? "Meta" : "Control"]);
      if (selRes?.dialogOpened) {
        return {
          result: { typed_chars: 0, submitted: false, dialog_opened: true, pending_dialog: cdp.getPendingDialog(tab.id) },
          currentUrl: tab.url || "",
        };
      }
      const bsRes = await cdp.dispatchKey(tab.id, "Backspace", []);
      if (bsRes?.dialogOpened) {
        return {
          result: { typed_chars: 0, submitted: false, dialog_opened: true, pending_dialog: cdp.getPendingDialog(tab.id) },
          currentUrl: tab.url || "",
        };
      }
    }
    let insRes = { dialogOpened: false };
    let usedRichPaste = null;
    // N8: how far into rawText the typing loop got, and why it stopped early (null: it did not)
    let typedUpTo = null;
    let stoppedAfterEnter = null;
    // 5-tier rich-text editor paste (ProseMirror / Lexical / Slate / Draft.js / Quill / Monaco)
    if (
      targetIsContentEditable &&
      args.ref_id &&
      !String(args.ref_id).startsWith("ax_") &&
      (rawText.includes("\n") || rawText.length >= 8)
    ) {
      const pasteRefStr = String(args.ref_id || "");
      const pasteRes = isContentRuntimeAvailable()
        ? parseFrameRefId(pasteRefStr)
          ? await dispatchUnifiedRefAction(tab.id, policy, "paste_rich_text", pasteRefStr, { text: rawText }).catch(() => null)
          : await invokeContentRpc(tab.id, "paste_rich_text", { refId: pasteRefStr, text: rawText }, { frameId: 0 }).catch(() => null)
        : await runIso(tab.id, pasteRichTextInPage, [args.ref_id, rawText]).catch(() => null);
      if (pasteRes?.ok && pasteRes.ingested) {
        usedRichPaste = pasteRes.editorKind || "contenteditable";
      }
    }
    if (!usedRichPaste) {
      const dispatchHumanText = (chunk) =>
        motionMode.enabled && typeof cdp.typeText === "function"
          ? cdp.typeText(tab.id, chunk, motionDispatchOpts)
          : cdp.dispatchInsertText(tab.id, chunk);
      if (hasLineBreak && focusKind === "textarea") {
        if (motionMode.enabled && typeof cdp.typeText === "function") {
          // Type each line with human cadence and insert literal "\n" via Input.insertText
          // so line breaks never dispatch an Enter key press (no accidental form submit).
          const lineBreakRe = /\r\n|\r|\n/g;
          const parts = [];
          let pos = 0;
          for (let m = lineBreakRe.exec(rawText); m; m = lineBreakRe.exec(rawText)) {
            parts.push({ text: rawText.slice(pos, m.index), sepLen: m[0].length });
            pos = m.index + m[0].length;
          }
          parts.push({ text: rawText.slice(pos), sepLen: 0 });
          let consumed = 0;
          for (let idx = 0; idx < parts.length; idx += 1) {
            if (parts[idx].text.length > 0) {
              insRes = await cdp.typeText(tab.id, parts[idx].text, motionDispatchOpts);
              const delta = Number.isFinite(insRes?.typedChars)
                ? insRes.typedChars
                : parts[idx].text.length;
              consumed += delta;
              if (insRes?.dialogOpened) {
                typedUpTo = consumed;
                break;
              }
            }
            if (parts[idx].sepLen > 0) {
              insRes = await cdp.dispatchInsertText(tab.id, "\n");
              if (insRes?.dialogOpened) {
                typedUpTo = consumed;
                break;
              }
              consumed += parts[idx].sepLen;
            }
          }
        } else {
          // Inserted as text: the line breaks never fire an Enter key press (no form submit)
          insRes = await cdp.dispatchInsertText(tab.id, rawText.replace(/\r\n|\r/g, "\n"));
          if (insRes?.dialogOpened && Number.isFinite(insRes?.typedChars)) typedUpTo = insRes.typedChars;
        }
      } else if (hasLineBreak) {
        // N8: an Enter that submits starts a navigation (or removes the field) while this loop still has text to
        // type. The rest used to go into the old page's field (re-submitting it), into the next page, or fail
        // mid-navigation. After every Enter the loop now checks that no navigation started and that the same
        // field, in the same document, still has focus; otherwise it stops and reports what was not typed.
        const marker = randomToken();
        const mark = await runIso(tab.id, trackTypingTargetInPage, ["mark", marker]).catch(() => null);
        const navNow = () => cdp.navigationRequests?.(tab.id) || { main: 0, sub: 0 };
        const segments = [];
        const lineBreak = /\r\n|\r|\n/g;
        let segStart = 0;
        for (let m = lineBreak.exec(rawText); m; m = lineBreak.exec(rawText)) {
          segments.push({ start: segStart, text: rawText.slice(segStart, m.index), end: m.index + m[0].length });
          segStart = m.index + m[0].length;
        }
        segments.push({ start: segStart, text: rawText.slice(segStart), end: rawText.length });
        typedUpTo = 0;
        for (let idx = 0; idx < segments.length; idx++) {
          if (segments[idx].text.length > 0) {
            insRes = await dispatchHumanText(segments[idx].text);
            const segTyped = Number.isFinite(insRes?.typedChars)
              ? insRes.typedChars
              : segments[idx].text.length;
            typedUpTo = segments[idx].start + segTyped;
            if (insRes?.dialogOpened) break;
          }
          if (idx < segments.length - 1) {
            const navBefore = navNow();
            const navStarted = () => {
              const n = navNow();
              return n.main !== navBefore.main || (Boolean(mark?.inFrame) && n.sub !== navBefore.sub);
            };
            // Use Shift+Enter inside contenteditable chat/rich editors so newlines don't prematurely submit
            const shiftEnter = targetIsContentEditable;
            try {
              insRes = await cdp.dispatchKey(tab.id, "Enter", shiftEnter ? ["Shift"] : []);
            } catch (err) {
              // The Enter's own key-up can fail once its navigation is under way; the Enter itself was pressed
              if (!navStarted()) throw err;
              insRes = { dialogOpened: false };
            }
            typedUpTo = segments[idx].end;
            if (insRes?.dialogOpened) break;
            if (navStarted()) {
              stoppedAfterEnter = "navigation";
              break;
            }
            if (!shiftEnter) {
              const settle = await cdp.waitForActionSettle(tab.id, { minWaitMs: 40, quietMs: 120, maxWaitMs: 800 });
              if (settle?.dialogOpened) {
                insRes = { dialogOpened: true };
                break;
              }
              if (navStarted()) {
                stoppedAfterEnter = "navigation";
                break;
              }
              const still = await runIso(tab.id, trackTypingTargetInPage, ["check", marker]).catch(() => null);
              if (navStarted()) {
                stoppedAfterEnter = "navigation";
                break;
              }
              if (!still?.ok) {
                stoppedAfterEnter = still?.reason || "page_changed";
                break;
              }
            }
          }
        }
      } else {
        insRes = await dispatchHumanText(rawText);
        if (insRes?.dialogOpened && Number.isFinite(insRes?.typedChars)) {
          typedUpTo = insRes.typedChars;
        }
      }
    }
    let loadTimedOut = false;
    if (stoppedAfterEnter === "navigation" && !insRes?.dialogOpened) {
      // Wait (bounded) for the page the Enter opened, like browser_navigate does
      const dialogWait = typeof cdp.onceDialogOpened === "function" ? cdp.onceDialogOpened(tab.id) : null;
      try {
        const loaded = await waitForLoadOrDialog(tab.id, 10000, { expectChange: true, previousUrl: tab.url || "" }, dialogWait);
        loadTimedOut = loaded?.status === "loading";
      } catch {
      } finally {
        dialogWait?.cancel();
      }
    } else if (stoppedAfterEnter) {
      // The field went away or lost focus: the page acts on the Enter; nothing more is typed or pressed
    } else if (!insRes?.dialogOpened && args.submit) {
      const keyRes = await cdp.dispatchKey(tab.id, "Enter", []);
      if (!keyRes?.dialogOpened) {
        await cdp.waitForActionSettle(tab.id, { minWaitMs: 60, quietMs: 160, maxWaitMs: 1800 });
      }
    } else if (!insRes?.dialogOpened && newlineSubmits) {
      await cdp.waitForActionSettle(tab.id, { minWaitMs: 60, quietMs: 160, maxWaitMs: 1800 });
    }
    const actedAsSubmit = Boolean(args.submit) || newlineSubmits || stoppedAfterEnter === "navigation";
    const updatedTab = await chrome.tabs.get(tab.id).catch(() => tab);
    const pendingDialog = cdp.getPendingDialog(tab.id);
    let verifiedValue = null;
    if (!pendingDialog && !actedAsSubmit && !stoppedAfterEnter && args.ref_id && !String(args.ref_id).startsWith("ax_")) {
      const readRefStr = String(args.ref_id || "");
      const readBack = isContentRuntimeAvailable()
        ? parseFrameRefId(readRefStr)
          ? await dispatchUnifiedRefAction(tab.id, policy, "read_ref_value", readRefStr).catch(() => null)
          : await invokeContentRpc(tab.id, "read_ref_value", { refId: readRefStr }, { frameId: 0 }).catch(() => null)
        : await runIso(tab.id, readRefValueInPage, [args.ref_id]).catch(() => null);
      const valStr = typeof readBack?.value === "string" ? readBack.value : readBack?.preview;
      if (readBack?.ok && typeof valStr === "string") {
        verifiedValue = valStr.slice(0, 120);
      }
    }
    const urlChanged = Boolean(updatedTab.url && tab.url && updatedTab.url !== tab.url);
    const inlineSnap = pendingDialog
      ? null
      : await inlineSnapFor(tab.id, Boolean(args.return_snapshot), {
          mode: args.snapshot === "full" || urlChanged ? "full" : "diff",
        });
    const typedTargetIsSecret = isSecretFieldTarget({
      loc: resolvedTypePt?.loc,
      activeCheck,
      label: args.ref_label || resolvedTypePt?.label || "",
      explicit: Boolean(args.secret_field || args.secret || args.is_secret || args.sensitive),
    });
    const NOT_TYPED_REASONS = {
      navigation:
        "the line break's Enter submitted and the page started loading another page, so the rest was not typed (it would have gone into the next page)",
      field_gone: "the field was removed after the line break's Enter (the page acted on it), so the rest was not typed",
      focus_moved: "focus left the field after the line break's Enter, so the rest was not typed into another element",
      page_changed: "the field could not be found again after the line break's Enter (the page changed), so the rest was not typed",
    };
    const stopped = Boolean(stoppedAfterEnter) && !insRes?.dialogOpened;
    // A7: a JavaScript dialog that opened during the line-by-line loop (from the Enter or from the page's own key or
    // input handler) stops the typing too. Report what was typed, what was not, and that the dialog is open.
    const dialogStopped = Boolean(insRes?.dialogOpened) && typedUpTo !== null && typedUpTo < rawText.length;
    const dialogKind = pendingDialog?.type && pendingDialog.type !== "unknown" ? `${pendingDialog.type} ` : "";
    return {
      result: {
        typed_chars: stopped || dialogStopped ? typedUpTo : rawText.length,
        submitted: Boolean(actedAsSubmit && !insRes?.dialogOpened),
        ...(stopped
          ? {
              not_typed_chars: rawText.length - typedUpTo,
              not_typed_reason: NOT_TYPED_REASONS[stoppedAfterEnter] || NOT_TYPED_REASONS.page_changed,
              ...(stoppedAfterEnter === "navigation" ? { url: updatedTab.url || "" } : {}),
              ...(loadTimedOut ? { page_still_loading: true } : {}),
            }
          : {}),
        ...(dialogStopped
          ? {
              not_typed_chars: rawText.length - typedUpTo,
              not_typed_reason: `a JavaScript ${dialogKind}dialog opened while typing, so the rest was not typed. Call browser_handle_dialog first, then type the rest if it is still wanted`,
            }
          : {}),
        ...(insRes?.dialogOpened ? { dialog_opened: true } : {}),
        ...(usedRichPaste ? { rich_text_paste: usedRichPaste } : {}),
        ...(resolvedTypePt?.loc?.nudgedScroll ? { nudged_scroll: true } : {}),
        ...(verifiedValue !== null ? { verified_value: verifiedValue } : {}),
        ...(typedTargetIsSecret ? { secret_field: true } : {}),
        pending_dialog: pendingDialog,
        ...(inlineSnap ? { snapshot: inlineSnap } : {}),
      },
      currentUrl: updatedTab.url || "",
    };
    },
  },
  {
    name: "browser_form_input",
    tabBound: true,
    readOnly: false,
    approvalBound: true,
    selfVerifiesApproval: false,
    originBindExempt: false,
    needsBackgroundFocusEmulation: true,
    attachPageState: true,
    needsDebugger: () => true,
    async execute(runCtx, tabCtx) {
    const { policy, args, approvedByUser, callMode, runIso, overlay, inlineSnapFor, pointFor } = runCtx;
    const { tab } = tabCtx;
    const fields = Array.isArray(args.fields) ? args.fields : [];
    const resolvedFieldPts = new Map();
    if (!approvedByUser && callMode !== "unattended" && fields.length > 0) {
      for (let i = 0; i < fields.length; i += 1) {
        const f = fields[i];
        if (!f?.ref_id) continue;
        const pt = await pointFor(tab.id, { ref_id: f.ref_id }, "fill", { scrollIntoView: false }).catch(() => null);
        if (pt) resolvedFieldPts.set(i, pt);
        const fSources =
          Array.isArray(pt?.loc?.riskSources) && pt.loc.riskSources.length
            ? pt.loc.riskSources
            : [pt?.riskText || pt?.label || ""];
        const formUrl = tab.pendingUrl || tab.url || "";
        const isRiskyField = fSources.some((src) => src && matchesRiskyAction(src));
        const isSocialWriteField = !isRiskyField && fSources.some((src) => src && matchesSocialWriteAction(src, formUrl));
        if (isRiskyField || isSocialWriteField) {
          return {
            needsApproval: true,
            resolvedLabel: pt?.label || String(fSources[0] || f.ref_id).slice(0, 120),
            bindingHash: pt?.loc?.bindingHash || null,
            error: isSocialWriteField
              ? `Form field ${JSON.stringify(pt?.label || f.ref_id)} targets a social write action and requires explicit approval`
              : `Form field ${JSON.stringify(pt?.label || f.ref_id)} matches high-risk action and requires explicit approval`,
            currentUrl: tab.url || "",
          };
        }
      }
    }
    if (fields.length > 0 && fields[0]?.ref_id) {
      const pt = await pointFor(tab.id, { ref_id: fields[0].ref_id }, "fill").catch(() => null);
      if (pt) {
        if (!resolvedFieldPts.has(0)) resolvedFieldPts.set(0, pt);
        await overlay(tab.id, {
          action: "move",
          x: pt.x,
          y: pt.y,
          box: pt.loc?.box || null,
          statusText: `Filling ${fields.length} form field(s)...`,
        });
      }
    } else {
      await overlay(tab.id, {
        action: "status",
        statusText: `Filling ${fields.length} form field(s)...`,
      });
    }
    // Resolve any remaining fields (e.g. approvedByUser/unattended calls) so DOM secret detection
    // reliably flags secret targets for Hub's URL exfil guard.
    if (fields.length > 0 && fields.length <= 30) {
      for (let i = 0; i < fields.length; i += 1) {
        if (resolvedFieldPts.has(i) || !fields[i]?.ref_id) continue;
        const pt = await pointFor(tab.id, { ref_id: fields[i].ref_id }, "fill", { scrollIntoView: false }).catch(() => null);
        if (pt) resolvedFieldPts.set(i, pt);
      }
    }
    let res;
    if (isContentRuntimeAvailable()) {
      const byFrame = new Map();
      fields.forEach((f, idx) => {
        const parsed = parseFrameRefId(String(f?.ref_id || ""));
        const fid = parsed ? parsed.frameId : 0;
        if (!byFrame.has(fid)) byFrame.set(fid, []);
        byFrame.get(fid).push({ field: f, index: idx });
      });

      const mergedResults = new Array(fields.length);
      let anyGroupFailed = false;
      let firstError = "";

      for (const [fid, group] of byFrame.entries()) {
        const groupFields = group.map((g) => g.field);
        const anchorRef =
          group.find((g) => parseFrameRefId(String(g.field?.ref_id || "")))?.field?.ref_id ||
          `ref_f${fid}_0`;
        const groupRes = await dispatchUnifiedRefAction(tab.id, policy, "form_input", String(anchorRef), {
          fields: groupFields,
          approvedByUser,
        });
        if (groupRes?.needsApproval) {
          return {
            needsApproval: true,
            resolvedLabel: String(groupRes.error || "Sensitive form field").slice(0, 160),
            error: groupRes.error || "Filling a sensitive form field requires explicit user approval",
            currentUrl: tab.url || "",
          };
        }
        if (!groupRes || !groupRes.ok) {
          anyGroupFailed = true;
          if (!firstError && groupRes?.error) firstError = groupRes.error;
        }
        if (Array.isArray(groupRes?.results)) {
          group.forEach((g, localIdx) => {
            mergedResults[g.index] = groupRes.results[localIdx] || {
              ref_id: g.field?.ref_id || "",
              ok: Boolean(groupRes.ok),
              ...(groupRes?.error ? { error: groupRes.error } : {}),
            };
          });
        } else {
          group.forEach((g) => {
            mergedResults[g.index] = {
              ref_id: g.field?.ref_id || "",
              ok: Boolean(groupRes?.ok),
              ...(groupRes?.error ? { error: groupRes.error } : { error: "Form input failed" }),
            };
          });
        }
      }

      const compactResults = mergedResults.filter(Boolean);
      const allOk = !anyGroupFailed && compactResults.every((r) => r.ok);
      res = {
        ok: allOk,
        filled: compactResults.filter((r) => r.ok).length,
        results: compactResults,
        ...(allOk ? {} : { error: firstError || "Form input failed" }),
      };
    } else {
      res = await runIso(tab.id, applyFormInputInPage, [fields, { approvedByUser }]);
    }
    if (!res || !res.ok) {
      const approvalItem = Array.isArray(res?.results) ? res.results.find((r) => r?.needsApproval) : null;
      if (res?.needsApproval || approvalItem) {
        return {
          needsApproval: true,
          resolvedLabel: String(approvalItem?.ref_id || res?.error || "Sensitive form field").slice(0, 160),
          error: approvalItem?.error || res?.error || "Filling a sensitive form field requires explicit user approval",
          currentUrl: tab.url || "",
        };
      }
      if (Array.isArray(res?.results)) {
        const succeeded = res.results.filter((r) => r.ok).map((r) => r.ref_id);
        const failed = res.results.filter((r) => !r.ok).map((r) => `${r.ref_id}: ${r.error}`);
        const prefix =
          succeeded.length > 0 ? `Partial form fill (succeeded: ${succeeded.join(", ")}). Failed: ` : "";
        throw new Error(`${prefix}${failed.join("; ")}` || "Form input failed");
      }
      throw new Error(res?.error || "Form input failed");
    }
    const secretFieldRefs = [];
    if (Array.isArray(res?.results)) {
      res.results = res.results.map((item, idx) => {
        const f = fields[idx] || {};
        const pt = resolvedFieldPts.get(idx) || null;
        const isSecret = isSecretFieldTarget({
          loc: pt?.loc,
          resultItem: item,
          label: f.ref_label || f.label || pt?.label || "",
          name: f.name || "",
          type: f.type || "",
          explicit: Boolean(f.secret_field || f.secret || f.is_secret || f.sensitive),
        });
        if (isSecret) {
          const rid = String(item?.ref_id || f.ref_id || "").trim();
          if (rid) secretFieldRefs.push(rid);
          return item && typeof item === "object" ? { ...item, secret_field: true } : item;
        }
        return item;
      });
    }
    const anySecretField =
      secretFieldRefs.length > 0 ||
      Boolean(res?.secret_field || res?.secretField || res?.secretHint) ||
      fields.some((f, idx) =>
        isSecretFieldTarget({
          loc: resolvedFieldPts.get(idx)?.loc,
          label: f?.ref_label || f?.label || "",
          name: f?.name || "",
          type: f?.type || "",
          explicit: Boolean(f?.secret_field || f?.secret || f?.is_secret || f?.sensitive),
        })
      );
    const enrichedRes = anySecretField
      ? {
          ...res,
          secret_field: true,
          ...(secretFieldRefs.length > 0 ? { secret_fields: secretFieldRefs } : {}),
        }
      : res;
    const inlineSnap = await inlineSnapFor(tab.id, Boolean(args.return_snapshot), {
      mode: args.snapshot === "full" ? "full" : "diff",
    });
    return {
      result: inlineSnap ? { ...enrichedRes, snapshot: inlineSnap } : enrichedRes,
      currentUrl: tab.url || "",
    };
    },
  },
  {
    name: "browser_press_key",
    tabBound: true,
    readOnly: false,
    approvalBound: true,
    selfVerifiesApproval: false,
    originBindExempt: false,
    needsBackgroundFocusEmulation: true,
    attachPageState: true,
    needsDebugger: () => true,
    async execute(runCtx, tabCtx) {
    const { policy, cdp, args, approvedByUser, callMode, runIso, overlay, pointFor, describeTargetSpecs } = runCtx;
    const { tab, paceTabAction, motionDispatchOpts } = tabCtx;
    const keyStr = String(args.key || "Enter");
    const mods = Array.isArray(args.modifiers) ? args.modifiers : [];
    const parsedChord = parseKeyChord(keyStr, mods);
    const chordMods = new Set(parsedChord.modifiers || []);
    const chordKeyLower = String(parsedChord.keyName || keyStr).toLowerCase();
    // P1-1: Gate primary OS clipboard shortcuts (Meta/Control + v/c/x) behind explicit user approval.
    const isOsClipboardChord =
      (chordMods.has("Meta") || chordMods.has("Control")) &&
      !chordMods.has("Alt") &&
      (chordKeyLower === "v" || chordKeyLower === "c" || chordKeyLower === "x");
    if (isOsClipboardChord && !approvedByUser) {
      return {
        needsApproval: true,
        resolvedLabel: [...chordMods, parsedChord.keyName || keyStr].join("+"),
        error:
          "OS clipboard keyboard shortcut requires explicit user approval (use browser_clipboard for isolated virtual clipboard)",
        currentUrl: tab.url || "",
      };
    }
    const isPrintableSingle = isPrintableKeyPress(keyStr, mods);
    const keyUrl = tab.pendingUrl || tab.url || "";
    const isSubmitOrActivateKey =
      chordKeyLower === "enter" || chordKeyLower === "return" || keyStr === " " || chordKeyLower === "space";
    if (args.ref_id) {
      const refStr = String(args.ref_id);
      const isAxRef = refStr.startsWith("ax_");
      const parsedKeyRef = !isAxRef ? parseFrameRefId(refStr) : null;
      const isOopifKeyRef = Boolean(
        parsedKeyRef?.isMultiFrame && parsedKeyRef.frameId > 0 && isContentRuntimeAvailable()
      );
      const pt = await pointFor(tab.id, { ref_id: refStr }, "type");
      if (pt.loc?.isPassword) {
        throw new Error(
          "Blocked automated keystrokes into <input type='password'> or sensitive credential field. Enter credentials manually."
        );
      }
      const keySources =
        Array.isArray(pt.loc?.riskSources) && pt.loc.riskSources.length
          ? pt.loc.riskSources
          : [pt.riskText || pt.label || ""];
      if (
        !approvedByUser &&
        callMode !== "unattended" &&
        isSubmitOrActivateKey &&
        keySources.some((src) => matchesRiskyAction(src) || matchesSocialWriteAction(src, keyUrl))
      ) {
        const shown = pt.loc?.facts?.visibleText || pt.label || keySources[0] || "";
        return {
          needsApproval: true,
          resolvedLabel: String(shown).slice(0, 160),
          bindingHash: pt.loc?.bindingHash || null,
          error: `Pressing ${keyStr} on ${JSON.stringify(String(shown).slice(0, 80))} requires explicit approval`,
          currentUrl: tab.url || "",
        };
      }
      let focusRes = null;
      const focusRefOp = () =>
        isContentRuntimeAvailable()
          ? parseFrameRefId(refStr)
            ? dispatchUnifiedRefAction(tab.id, policy, "ensure_ref_focused", refStr)
            : invokeContentRpc(tab.id, "ensure_ref_focused", { refId: refStr }, { frameId: 0 })
          : runIso(tab.id, ensureRefFocusedInPage, [refStr]);
      if (!isAxRef && !isOopifKeyRef) {
        focusRes = await focusRefOp().catch(() => null);
      }
      const needsClickFocus =
        isAxRef ||
        isOopifKeyRef ||
        (!focusRes?.focused &&
          (Boolean(pt.loc?.isContentEditable) || pt.loc?.tagName === "INPUT" || pt.loc?.tagName === "TEXTAREA"));
      if (needsClickFocus && typeof cdp.dispatchClick === "function") {
        await paceTabAction();
        const focusClickRes = await cdp.dispatchClick(tab.id, pt.x, pt.y, { clickCount: 1, ...motionDispatchOpts });
        if (focusClickRes?.dialogOpened) {
          return {
            result: {
              key: keyStr,
              modifiers: mods,
              repeat: args.repeat || 1,
              dialog_opened: true,
              pending_dialog: cdp.getPendingDialog(tab.id),
            },
            currentUrl: tab.url || "",
          };
        }
        if (!isAxRef && !isOopifKeyRef) {
          await focusRefOp().catch(() => null);
        }
      }
    } else if (isSubmitOrActivateKey && !approvedByUser && callMode !== "unattended") {
      // P1-1: Inspect document.activeElement on Enter/Space without ref_id so risky/social submit controls cannot be activated unapproved.
      const focusedDesc = await describeTargetSpecs(tab.id, [{ kind: "focused" }]).catch(() => null);
      const focusedTarget = focusedDesc?.ok && Array.isArray(focusedDesc.targets) ? focusedDesc.targets[0] : null;
      if (focusedTarget) {
        const focusedSources = [
          focusedTarget.text,
          focusedTarget.name,
          focusedTarget.aria_label,
          focusedTarget.value,
          focusedTarget.title,
          focusedTarget.form_action,
        ].filter(Boolean);
        if (focusedSources.some((src) => matchesRiskyAction(src) || matchesSocialWriteAction(src, keyUrl))) {
          const shown = focusedTarget.text || focusedTarget.name || focusedTarget.aria_label || focusedTarget.tag || "";
          return {
            needsApproval: true,
            resolvedLabel: String(shown).slice(0, 160),
            bindingHash: focusedTarget.binding_hash || null,
            error: `Pressing ${keyStr} on focused element ${JSON.stringify(String(shown).slice(0, 80))} requires explicit approval`,
            currentUrl: tab.url || "",
          };
        }
      }
    }
    // P1-1: Always inspect focused field unconditionally (never bypass sensitive-field block on non-printable keys).
    const activeCheck = await inspectFocusedFieldForTyping(cdp, tab.id);
    if (activeCheck?.isSensitive) {
      throw new Error(
        `Blocked automated keystrokes into sensitive field: ${activeCheck.reason}. Enter credentials manually.`
      );
    }
    const isNavOnlyKey =
      chordMods.size === 0 &&
      /^(tab|escape|esc|arrow(up|down|left|right)|page(up|down)|home|end|f\d{1,2})$/i.test(chordKeyLower);
    if (!isNavOnlyKey && activeCheck?.inspected === false && !approvedByUser && callMode !== "unattended") {
      return {
        needsApproval: true,
        resolvedLabel: null,
        error: `Key press needs approval: ${activeCheck.reason}, so it could not be checked for a password field`,
        currentUrl: tab.url || "",
      };
    }
    await overlay(tab.id, { action: "status", statusText: `Pressing ${keyStr}...` });
    const keyRes = await cdp.dispatchKey(tab.id, keyStr, mods, args.repeat || 1, {
      allowOsClipboard: Boolean(approvedByUser),
    });
    if (!keyRes?.dialogOpened) {
      await cdp.waitForActionSettle(tab.id, { minWaitMs: 45, quietMs: 120, maxWaitMs: 900 });
    }
    const updatedTab = await chrome.tabs.get(tab.id).catch(() => tab);
    return {
      result: {
        key: keyStr,
        modifiers: mods,
        repeat: args.repeat || 1,
        pending_dialog: cdp.getPendingDialog(tab.id),
        ...(keyRes?.dialogOpened ? { dialog_opened: true } : {}),
      },
      currentUrl: updatedTab.url || "",
    };
    },
  },
  {
    name: "browser_select_option",
    tabBound: true,
    readOnly: false,
    approvalBound: true,
    selfVerifiesApproval: false,
    originBindExempt: false,
    needsBackgroundFocusEmulation: true,
    attachPageState: true,
    needsDebugger: () => true,
    async execute(runCtx, tabCtx) {
    const { policy, cdp, args, approvedByUser, callMode, runIso, overlay, pointFor } = runCtx;
    const { tab } = tabCtx;
    const pt = args.ref_id ? await pointFor(tab.id, { ref_id: args.ref_id }, "select").catch(() => null) : null;
    const selRisk = `${pt?.riskText || pt?.label || ""} ${args.value_or_label || ""}`.trim();
    if (!approvedByUser && callMode !== "unattended" && matchesRiskyAction(selRisk)) {
      return {
        needsApproval: true,
        resolvedLabel: `${pt?.label || args.ref_id}: ${args.value_or_label || ""}`.slice(0, 120),
        error: `Selecting high-risk option (${selRisk.slice(0, 80)}) requires explicit approval`,
        currentUrl: tab.url || "",
      };
    }
    await overlay(tab.id, {
      action: pt ? "move" : "status",
      ...(pt ? { x: pt.x, y: pt.y, box: pt.loc?.box || null } : {}),
      statusText: `Selecting "${args.value_or_label || ""}"...`,
    });
    const selRefStr = String(args.ref_id || "");
    const parsedSelectRef = parseFrameRefId(selRefStr);
    const res = isContentRuntimeAvailable()
      ? parsedSelectRef
        ? await dispatchUnifiedRefAction(tab.id, policy, "select_option", selRefStr, {
            valueOrLabel: args.value_or_label,
          })
        : await invokeContentRpc(
            tab.id,
            "select_option",
            { refId: selRefStr, valueOrLabel: args.value_or_label },
            { frameId: 0 }
          )
      : await runIso(tab.id, selectOptionInPage, [args.ref_id, args.value_or_label]);
    if (res && res.ok) {
      return { result: { ...res, pending_dialog: cdp.getPendingDialog(tab.id) }, currentUrl: tab.url || "" };
    }
    // P0-3: Custom ARIA combobox/dropdown fallback (Radix, MUI, Headless UI, AntD)
    if (pt && (res?.notNativeSelect || res?.needsOpen || /not a .*<select>/i.test(res?.error || ""))) {
      const openClick = await cdp.dispatchClick(tab.id, pt.x, pt.y, { clickCount: 1 });
      if (openClick?.dialogOpened) {
        return {
          result: {
            ok: false,
            custom_aria_select: true,
            dialog_opened: true,
            pending_dialog: cdp.getPendingDialog(tab.id),
          },
          currentUrl: tab.url || "",
        };
      }
      await cdp.waitForActionSettle(tab.id, { minWaitMs: 80, quietMs: 140, maxWaitMs: 700 });
      if (cdp.getPendingDialog(tab.id)) {
        return {
          result: {
            ok: false,
            custom_aria_select: true,
            dialog_opened: true,
            pending_dialog: cdp.getPendingDialog(tab.id),
          },
          currentUrl: tab.url || "",
        };
      }
      const selectFrameId = parsedSelectRef?.frameId ?? 0;
      const optHit = isContentRuntimeAvailable()
        ? await invokeContentRpc(
            tab.id,
            "find_aria_option",
            { valueOrLabel: args.value_or_label },
            { frameId: selectFrameId }
          ).catch(() => null)
        : await runIso(tab.id, findAriaOptionInPage, [args.value_or_label]).catch(() => null);
      if (optHit?.ok) {
        let pickX = Number(optHit.x);
        let pickY = Number(optHit.y);
        if (selectFrameId > 0) {
          const meta = getTabFrameMeta(tab.id, selectFrameId);
          const ox = Number(meta?.x ?? meta?.left);
          const oy = Number(meta?.y ?? meta?.top);
          if (Number.isFinite(ox) && Number.isFinite(oy)) {
            pickX += ox;
            pickY += oy;
          }
        }
        const pickClick = await cdp.dispatchClick(tab.id, pickX, pickY, { clickCount: 1 });
        if (!pickClick?.dialogOpened) {
          await cdp.waitForActionSettle(tab.id, { minWaitMs: 45, quietMs: 120, maxWaitMs: 600 });
        }
        return {
          result: {
            ok: true,
            custom_aria_select: true,
            selected_value: optHit.label,
            selected_label: optHit.label,
            pending_dialog: cdp.getPendingDialog(tab.id),
            ...(pickClick?.dialogOpened ? { dialog_opened: true } : {}),
          },
          currentUrl: tab.url || "",
        };
      }
    }
    throw new Error(res?.error || "Failed to select option");
    },
  },
  {
    name: "browser_scroll",
    tabBound: true,
    readOnly: false,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: false,
    needsBackgroundFocusEmulation: true,
    attachPageState: true,
    needsDebugger: (args, tab, runCtx) => Boolean(args.container_ref) || Boolean(args.ref_id && String(args.ref_id).startsWith("ax_")) || Boolean(runCtx.cdp?.attachedTabs?.has?.(tab.id)),
    async execute(runCtx, tabCtx) {
    const { cdp, args, runIso, overlay, inlineSnapFor, pointFor } = runCtx;
    const { tab, siteProfile, motionRng, motionMode, paceTabAction, sleepHuman, motionDispatchOpts } = tabCtx;
    const alreadyAttached = Boolean(cdp.attachedTabs?.has?.(tab.id));
    const needsWheelCdp = alreadyAttached || Boolean(args.container_ref);
    const targetRef = args.ref_id || args.container_ref || null;
    const measureScroll = (mx, my, mdx, mdy) =>
      isContentRuntimeAvailable()
        ? invokeContentRpc(
            tab.id,
            "measure_scroll_state",
            { x: mx, y: my, deltaX: mdx, deltaY: mdy },
            { frameId: 0 }
          ).catch(() => null)
        : runIso(tab.id, measureScrollStateInPage, [mx, my, mdx, mdy]).catch(() => null);
    const domScroll = (sx, sy, sdx, sdy, scrollOpts) =>
      isContentRuntimeAvailable()
        ? invokeContentRpc(
            tab.id,
            "fallback_dom_scroll",
            { x: sx, y: sy, deltaX: sdx, deltaY: sdy, options: scrollOpts },
            { frameId: 0 }
          ).catch(() => null)
        : runIso(tab.id, fallbackDomScrollInPage, [sx, sy, sdx, sdy, scrollOpts]).catch(() => null);
    if (args.scroll_to_ref && targetRef) {
      const before = await measureScroll(0, 0, 0, 0);
      const pt = await pointFor(tab.id, { ref_id: targetRef }, "scroll_to", { scrollIntoView: true });
      const after = await measureScroll(pt.x, pt.y, 0, 0);
      await overlay(tab.id, {
        action: "move",
        x: pt.x,
        y: pt.y,
        box: pt.loc?.box || null,
        statusText: `Scrolled to "${pt.label}"`,
      });
      const movedYSigned = before && after ? Math.round(after.y - before.y) : 0;
      const maxY = after?.max_scroll_y ?? 0;
      const inlineSnap = await inlineSnapFor(tab.id, Boolean(args.return_snapshot), {
        mode: args.snapshot === "full" ? "full" : "diff",
      });
      return {
        result: {
          scrolled_to: targetRef,
          css_point: { x: Math.round(pt.x), y: Math.round(pt.y) },
          moved_y: movedYSigned,
          pixels_above: after?.pixels_above ?? (after ? Math.max(0, Math.round(after.y)) : null),
          pixels_below: after?.pixels_below ?? (after ? Math.max(0, Math.round(maxY - after.y)) : null),
          pages_above: after?.pages_above ?? null,
          pages_below: after?.pages_below ?? null,
          after: after ?? null,
          pending_dialog: cdp.getPendingDialog(tab.id),
          ...(inlineSnap ? { snapshot: inlineSnap } : {}),
        },
        currentUrl: tab.url || "",
      };
    }

    const vp = alreadyAttached
      ? await cdp.getViewportCss(tab.id).catch(() => ({ cssWidth: 1280, cssHeight: 800 }))
      : (await runIso(tab.id, () => ({
          cssWidth: document.documentElement?.clientWidth || window.innerWidth || 1280,
          cssHeight: document.documentElement?.clientHeight || window.innerHeight || 800,
        })).catch(() => null)) || { cssWidth: 1280, cssHeight: 800 };
    let x = Math.round(vp.cssWidth / 2);
    let y = Math.round(vp.cssHeight / 2);
    let explicitPoint = false;
    if (targetRef) {
      const pt = await pointFor(tab.id, { ref_id: targetRef }, "scroll", { scrollIntoView: false }).catch(() => null);
      if (pt) {
        x = pt.x;
        y = pt.y;
        explicitPoint = true;
      }
    } else if (args.x != null && args.y != null) {
      const pt = await pointFor(
        tab.id,
        { x: args.x, y: args.y, coordinate_space: args.coordinate_space },
        "scroll"
      );
      x = pt.x;
      y = pt.y;
      explicitPoint = true;
    }

    let dx = Number(args.delta_x ?? 0);
    let dy = Number(args.delta_y ?? 650);
    if (args.position === "top") {
      dx = 0;
      dy = -100000;
    } else if (args.position === "bottom") {
      dx = 0;
      dy = 100000;
    } else if (typeof args.pages === "number" && Number.isFinite(args.pages) && args.pages !== 0) {
      const dirSign = args.direction === "up" ? -1 : 1;
      const pagePx = Math.round(Math.min(Math.abs(args.pages), 10) * Math.max(300, vp.cssHeight * 0.85));
      dx = 0;
      dy = (args.pages < 0 ? -1 : dirSign) * pagePx;
    } else if (args.direction) {
      const ticksPx = args.scroll_amount != null ? Math.abs(Number(args.scroll_amount)) * 140 : null;
      const isHoriz = args.direction === "left" || args.direction === "right";
      const explicitAmt =
        args.amount != null
          ? Math.abs(Number(args.amount))
          : ticksPx != null
            ? ticksPx
            : isHoriz && args.delta_x != null && Number(args.delta_x) !== 0
              ? Math.abs(Number(args.delta_x))
              : !isHoriz && args.delta_y != null && Math.abs(Number(args.delta_y)) !== 650
                ? Math.abs(Number(args.delta_y))
                : 700;
      const step = Math.max(80, Math.min(explicitAmt || 700, 6000));
      if (args.direction === "down") {
        dx = 0;
        dy = step;
      } else if (args.direction === "up") {
        dx = 0;
        dy = -step;
      } else if (args.direction === "right") {
        dx = step;
        dy = 0;
      } else if (args.direction === "left") {
        dx = -step;
        dy = 0;
      }
    }

    const before = await measureScroll(x, y, dx, dy);
    // Auto-target detected inner SPA scroll container when caller did not specify coordinates
    if (!explicitPoint && before?.container_point && before.container && before.container !== "window") {
      x = before.container_point.x;
      y = before.container_point.y;
    }
    await overlay(tab.id, { action: "move", x, y, statusText: `Scrolling ${args.position || args.direction || "page"}...` });
    await paceTabAction();
    const isPositionJump = args.position === "top" || args.position === "bottom";
    const domScrollOptions = {
      instant: isPositionJump || !motionMode.enabled || motionMode.fast,
      humanMotion: motionMode.enabled && !isPositionJump,
      minDurationMs: siteProfile.scroll.minDurationMs,
      maxDurationMs: siteProfile.scroll.maxDurationMs,
      targetFrames: Math.round((siteProfile.scroll.minTicks + siteProfile.scroll.maxTicks) / 2),
      varianceRatio: siteProfile.scroll.varianceRatio,
    };
    const settleRandMs = (lo, hi) => {
      const r = Number(motionRng());
      const c = Number.isFinite(r) ? Math.min(1, Math.max(0, r)) : 0.5;
      return Math.round(lo + (hi - lo) * c);
    };
    let usedFallback = null;
    let scrollDialogOpened = false;
    if (isPositionJump) {
      const fb = await domScroll(x, y, dx, dy, domScrollOptions);
      usedFallback = fb?.used_fallback || `position_${args.position}`;
      if (alreadyAttached) {
        const sr = await cdp.waitForActionSettle(tab.id, { minWaitMs: 60, quietMs: 140, maxWaitMs: 700 });
        scrollDialogOpened = Boolean(sr?.dialogOpened || cdp.getPendingDialog(tab.id));
      } else if (motionMode.enabled) {
        await sleepHuman(settleRandMs(siteProfile.scroll.settleMinMs, siteProfile.scroll.settleMaxMs));
      } else {
        await new Promise((r) => setTimeout(r, 60));
      }
    } else if (!needsWheelCdp) {
      // Debugger-free smooth RAF momentum DOM scroll on unattached tabs (keeps read-only turns free of Chrome's debugger banner)
      const fb = await domScroll(x, y, dx, dy, domScrollOptions);
      usedFallback = fb?.used_fallback || "dom_scroll";
      if (motionMode.enabled) {
        // Allow virtualized feeds (e.g. x.com article[data-testid="tweet"] cards) to finish hydrating before reading
        await sleepHuman(settleRandMs(siteProfile.scroll.settleMinMs, siteProfile.scroll.settleMaxMs));
      } else {
        await new Promise((r) => setTimeout(r, 70));
      }
    } else {
      const dr = await cdp.dispatchScroll(tab.id, x, y, dx, dy, {
        ...motionDispatchOpts,
        explicitPoint,
        viewport: vp,
      });
      if (dr?.dialogOpened) {
        scrollDialogOpened = true;
      } else {
        const sr = await cdp.waitForActionSettle(tab.id, { minWaitMs: 70, quietMs: 140, maxWaitMs: 700 });
        scrollDialogOpened = Boolean(sr?.dialogOpened || cdp.getPendingDialog(tab.id));
        if (!scrollDialogOpened && motionMode.enabled && siteProfile.scroll.virtualizerSettle) {
          await sleepHuman(settleRandMs(siteProfile.scroll.settleMinMs, siteProfile.scroll.settleMaxMs));
        }
      }
    }
    let after = scrollDialogOpened
      ? null
      : await measureScroll(x, y, dx, dy);

    if (!scrollDialogOpened && !usedFallback && before && after) {
      const movedY = Math.abs(after.y - before.y);
      const movedX = Math.abs(after.x - before.x);
      const wantsDown = dy > 0 && before.y < before.max_scroll_y - 4;
      const wantsUp = dy < 0 && before.y > 4;
      const wantsRight = dx > 0 && before.x < (before.max_scroll_x ?? 0) - 4;
      const wantsLeft = dx < 0 && before.x > 4;
      if (movedY < 15 && movedX < 15 && (wantsDown || wantsUp || wantsRight || wantsLeft)) {
        const fb = await domScroll(x, y, dx, dy, domScrollOptions);
        usedFallback = fb?.used_fallback || null;
        await cdp.waitForActionSettle(tab.id, { minWaitMs: 50, quietMs: 120, maxWaitMs: 500 });
        if (motionMode.enabled && siteProfile.scroll.virtualizerSettle) {
          await sleepHuman(settleRandMs(siteProfile.scroll.settleMinMs, siteProfile.scroll.settleMaxMs));
        }
        after = cdp.getPendingDialog(tab.id)
          ? null
          : (await measureScroll(x, y, dx, dy)) ?? after;
      }
    }

    const isHorizontalPrimary = Math.abs(dx) > Math.abs(dy);
    const movedXSigned = before && after ? Math.round(after.x - before.x) : 0;
    const movedYSigned = before && after ? Math.round(after.y - before.y) : 0;
    const movedPx = isHorizontalPrimary ? movedXSigned : movedYSigned;
    const maxY = after?.max_scroll_y ?? 0;
    const maxX = after?.max_scroll_x ?? 0;
    const pct = isHorizontalPrimary
      ? maxX > 0
        ? Math.min(100, Math.round(((after?.x || 0) / maxX) * 100))
        : 100
      : maxY > 0
        ? Math.min(100, Math.round(((after?.y || 0) / maxY) * 100))
        : 100;
    const scrollPendingDialog = cdp.getPendingDialog(tab.id);
    const inlineSnap = scrollPendingDialog
      ? null
      : await inlineSnapFor(tab.id, Boolean(args.return_snapshot), {
          mode: args.snapshot === "full" ? "full" : "diff",
        });
    return {
      result: {
        ok: true,
        moved_x: movedXSigned,
        moved_y: movedYSigned,
        scroll_y: after ? Math.round(after.y) : null,
        pixels_above: after?.pixels_above ?? (after ? Math.max(0, Math.round(after.y)) : null),
        pixels_below: after?.pixels_below ?? (after ? Math.max(0, Math.round(maxY - after.y)) : null),
        pages_above: after?.pages_above ?? null,
        pages_below: after?.pages_below ?? null,
        at_top: after ? after.y <= 2 : null,
        at_bottom: after ? after.y >= maxY - 4 : null,
        scroll_height_grew: Boolean(
          before && after && typeof before.scroll_height === "number" && after.scroll_height > before.scroll_height + 20
        ),
        pending_dialog: scrollPendingDialog,
        ...(scrollDialogOpened ? { dialog_opened: true } : {}),
        ...(after?.container && after.container !== "window" ? { container: after.container } : {}),
        ...(usedFallback ? { fallback: usedFallback } : {}),
        ...(inlineSnap ? { snapshot: inlineSnap } : {}),
      },
      currentUrl: tab.url || "",
    };
    },
  },
];
