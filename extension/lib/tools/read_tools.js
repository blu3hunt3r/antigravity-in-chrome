/**
 * Page reading, DOM inspection, search, selection, and structured extraction tools.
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
  buildPageSnapshotInPage,
  extractReadablePageTextInPage,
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
import { getTabRegistry } from "../tab_registry.js";
import {
  APPROVAL_BOUND_TOOLS,
  EMULATION_NETWORK_PRESETS,
  MAX_CLIPBOARD_CHARS,
  MAX_CLIPBOARD_SLOTS,
  approvalTargetSpecs,
  buildGoogleWorkspaceExportTarget,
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
  stripGSuiteBase64Blobs,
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


function paginateExportedPageText({
  rawText,
  url,
  title,
  maxChars,
  offset,
  query,
  docType,
  exportFormat,
  source,
  strippedBase64Images = 0,
}) {
  let workingText = String(rawText || "");
  let queryMatches;
  if (query) {
    const qLower = query.toLowerCase();
    const paragraphs = workingText
      .split(/\n+/)
      .map((line) => line.trim())
      .filter(Boolean);
    const matchIndices = [];
    for (let i = 0; i < paragraphs.length; i += 1) {
      if (paragraphs[i].toLowerCase().includes(qLower)) {
        matchIndices.push(i);
      }
    }
    queryMatches = matchIndices.length;
    if (matchIndices.length === 0) {
      workingText = "";
    } else {
      const keepSet = new Set();
      for (const idx of matchIndices) {
        if (idx > 0) keepSet.add(idx - 1);
        keepSet.add(idx);
        if (idx + 1 < paragraphs.length) keepSet.add(idx + 1);
      }
      const matchSet = new Set(matchIndices);
      const ctxCap = Math.max(80, Math.min(200, Math.floor(maxChars / 4)));
      const keptSorted = Array.from(keepSet).sort((a, b) => a - b);
      const parts = [];
      let prevIdx = -1;
      for (const idx of keptSorted) {
        if (prevIdx >= 0 && idx > prevIdx + 1) {
          parts.push("...");
        }
        let para = paragraphs[idx];
        if (!matchSet.has(idx) && para.length > ctxCap) {
          para = matchSet.has(idx + 1)
            ? `...${para.slice(para.length - ctxCap)}`
            : `${para.slice(0, ctxCap)}...`;
        }
        parts.push(para);
        prevIdx = idx;
      }
      workingText = parts.join("\n");
    }
  }
  const totalChars = workingText.length;
  const outText = offset < totalChars ? workingText.slice(offset, offset + maxChars) : "";
  const returnedChars = outText.length;
  const hasMore = offset + returnedChars < totalChars;
  const nextOffset = hasMore ? offset + returnedChars : null;
  return {
    ok: true,
    url,
    title,
    source,
    doc_type: docType,
    export_format: exportFormat,
    stripped_base64_images: strippedBase64Images,
    char_count: returnedChars,
    total_chars: totalChars,
    offset,
    returned_chars: returnedChars,
    has_more: hasMore,
    next_offset: nextOffset,
    truncated: hasMore,
    ...(hasMore ? { total_char_count: totalChars } : {}),
    ...(queryMatches !== undefined ? { query_matches: queryMatches } : {}),
    text: outText,
  };
}

export const READ_TOOLS = [
  {
    name: "browser_read_page",
    tabBound: true,
    readOnly: true,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: false,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: (args, tab, runCtx) => Boolean(args.use_cdp_ax_tree) || Boolean(runCtx.cdp?.attachedTabs?.has?.(tab.id)),
    async execute(runCtx, tabCtx) {
    const { policy, cdp, args, runIso, overlay } = runCtx;
    const { tab, highlightPromise } = tabCtx;
    const pendingDialog = cdp.getPendingDialog(tab.id);
    if (pendingDialog) {
      return {
        result: {
          ok: true,
          url: tab.url || "",
          title: tab.title || "",
          pending_dialog: pendingDialog,
          notice:
            "A JavaScript modal dialog is blocking page DOM access. Call browser_handle_dialog first.",
          snapshot: "",
        },
        currentUrl: tab.url || "",
      };
    }
    const mode =
      args.snapshot_mode === "full"
        ? "full"
        : args.snapshot_mode === "diff"
          ? "diff"
          : "auto";
    const interactiveOnly =
      args.interactive_only != null ? Boolean(args.interactive_only) : true;
    const viewportOnly =
      args.viewport_only != null ? Boolean(args.viewport_only) : true;
    const attachTask = args.use_cdp_ax_tree ? cdp.ensureAttached(tab.id) : Promise.resolve(false);
    const snapshotOpts = {
      scopeSelector: args.scope_selector || null,
      refIdScope: args.ref_id || null,
      interactiveOnly,
      viewportOnly,
      snapshotMode: mode,
      preserveExistingRefs: true,
      maxDepth: args.depth || 12,
      maxNodes: args.max_nodes || 180,
    };
    const readTask =
      isContentRuntimeAvailable()
        ? readUnifiedMultiFrameSnapshot(tab.id, policy, {
            ...args,
            interactive_only: interactiveOnly,
            viewport_only: viewportOnly,
            snapshot_mode: mode,
          })
        : runIso(tab.id, buildPageSnapshotInPage, [snapshotOpts]);
    const [, snap] = await Promise.all([
      attachTask,
      readTask,
      overlay(tab.id, { action: "status", statusText: "Reading page..." }),
      highlightPromise,
    ]);
    if (!snap || !snap.ok) {
      throw new Error(snap?.error || "Failed to snapshot page");
    }
    if (args.use_cdp_ax_tree) {
      try {
        const rawAx = await readAxTreeWithoutSecrets(cdp, tab.id, args.max_nodes || 180);
        // P1-7: When combined with a DOM snapshot, avoid duplicating top-frame nodes already covered
        // by the DOM tree; prioritize cross-origin iframe subtrees, canvas, and uncaptured controls.
        if (typeof rawAx === "string" && rawAx && typeof snap.snapshot === "string" && snap.snapshot.length > 40) {
          const unquoteJson = (raw) => {
            try {
              return JSON.parse(`"${raw}"`);
            } catch {
              return raw;
            }
          };
          const domRoleNameCounts = new Map();
          const domLineRe = /^\s*\[ref_[^\]]+\]\s+(?:\[canvas\]\s+)?([a-z][a-z0-9_-]*)(?:\s+"((?:[^"\\]|\\.)*)")?/i;
          for (const domLine of snap.snapshot.split("\n")) {
            const dm = domLineRe.exec(domLine);
            if (!dm || dm[2] == null) continue;
            const dKey = `${dm[1].toLowerCase()}\0${unquoteJson(dm[2]).trim().toLowerCase()}`;
            domRoleNameCounts.set(dKey, (domRoleNameCounts.get(dKey) || 0) + 1);
          }
          const alwaysKeepRoleRe = /^(?:canvas|dialog|alertdialog|iframe|img|graphics|image)$/i;
          const axLineRe = /^\[ax_\d+\]\s+([^\s]+)(?:\s+"((?:[^"\\]|\\.)*)")?/;
          const axLines = rawAx.split("\n");
          const filteredAx = [];
          let inChildFrame = false;
          for (const line of axLines) {
            const trimmed = line.trim();
            if (
              /^#\s*\[(?:cross-origin-iframe|frame)\b/i.test(trimmed) ||
              /^---\s*iframe\b/i.test(trimmed) ||
              /\[ax_(?:s|f)\d+_/.test(line)
            ) {
              inChildFrame = true;
              filteredAx.push(line);
              continue;
            }
            if (inChildFrame) {
              if (/^\[ax_\d+\]/.test(trimmed)) {
                inChildFrame = false;
              } else {
                filteredAx.push(line);
                continue;
              }
            }
            const am = axLineRe.exec(trimmed);
            if (!am) {
              filteredAx.push(line);
              continue;
            }
            const axRole = am[1];
            if (alwaysKeepRoleRe.test(axRole)) {
              filteredAx.push(line);
              continue;
            }
            if (am[2] == null) {
              filteredAx.push(line);
              continue;
            }
            const axKey = `${axRole.toLowerCase()}\0${unquoteJson(am[2]).trim().toLowerCase()}`;
            const remaining = domRoleNameCounts.get(axKey) || 0;
            if (remaining > 0) {
              domRoleNameCounts.set(axKey, remaining - 1);
            } else {
              filteredAx.push(line);
            }
          }
          snap.cdp_ax_tree = filteredAx.join("\n").trim();
        } else {
          snap.cdp_ax_tree = rawAx;
        }
      } catch {}
    }
    snap.pending_dialog = cdp.getPendingDialog(tab.id);
    return { result: snap, currentUrl: tab.url || "" };
    },
  },
  {
    name: "browser_get_page_text",
    tabBound: true,
    readOnly: true,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: false,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: (_args, tab, runCtx) => Boolean(runCtx.cdp?.attachedTabs?.has?.(tab.id)),
    async execute(runCtx, tabCtx) {
    const { args, runIso, overlay } = runCtx;
    const { tab, liveTabUrl, highlightPromise } = tabCtx;
    const rawMax = Number(args.max_chars);
    const maxChars =
      Number.isFinite(rawMax) && rawMax > 0
        ? Math.max(500, Math.min(Math.floor(rawMax), 36_000))
        : 8_000;
    const rawOffset = Number(args.offset);
    const offset = Number.isFinite(rawOffset) && rawOffset > 0 ? Math.floor(rawOffset) : 0;
    const rawQuery = typeof args.query === "string" ? args.query.trim() : "";
    const query = rawQuery.length > 0 ? rawQuery.slice(0, 200) : undefined;

    // Google Docs/Sheets/Slides: attempt authenticated Markdown/CSV/TXT export first
    // (stripping base64 image blobs and applying offset/query pagination), falling back
    // seamlessly to DOM `get_page_text` if export fails or returns HTML.
    if (!args.scope_selector) {
      const wsTarget = buildGoogleWorkspaceExportTarget(liveTabUrl, "auto");
      if (wsTarget) {
        let wsRawText = null;
        let wsSource = null;
        let wsStripped = 0;
        if (typeof fetch === "function") {
          let timer = null;
          try {
            const ctrl = typeof AbortController === "function" ? new AbortController() : null;
            if (ctrl) {
              timer = setTimeout(() => ctrl.abort(), 10_000);
              timer?.unref?.();
            }
            const resp = await fetch(wsTarget.exportUrl, {
              credentials: "include",
              ...(ctrl ? { signal: ctrl.signal } : {}),
            });
            if (resp && resp.ok) {
              const raw = String(await resp.text());
              const looksHtml = /^\s*(?:<!doctype\s+html|<html\b)/i.test(raw);
              if (!looksHtml && raw.trim().length > 0) {
                const cleaned = stripGSuiteBase64Blobs(raw);
                wsRawText = cleaned.text;
                wsStripped = cleaned.stripped_base64_images;
                wsSource = "sw_export_endpoint";
              }
            }
          } catch {
            // Fall through to content RPC extract_structured / DOM fallback
          } finally {
            if (timer != null) clearTimeout(timer);
          }
        }
        if (wsRawText == null && isContentRuntimeAvailable()) {
          try {
            const rpcWs = await invokeContentRpc(
              tab.id,
              "extract_structured",
              { kind: "google_workspace", format: "auto", maxChars: 200_000 },
              { frameId: 0 }
            );
            const wsPayload = rpcWs?.google_workspace || rpcWs;
            if (
              rpcWs?.ok &&
              wsPayload &&
              wsPayload.source !== "dom_fallback" &&
              typeof wsPayload.text === "string" &&
              wsPayload.text.trim().length > 0 &&
              !/^\s*(?:<!doctype\s+html|<html\b)/i.test(wsPayload.text)
            ) {
              const cleaned = stripGSuiteBase64Blobs(wsPayload.text);
              wsRawText = cleaned.text;
              wsStripped =
                (Number(wsPayload.stripped_base64_images) || 0) + cleaned.stripped_base64_images;
              wsSource = String(wsPayload.source || "export_endpoint");
            }
          } catch {}
        }
        if (wsRawText != null) {
          await Promise.all([
            overlay(tab.id, { action: "status", statusText: "Reading page text..." }),
            highlightPromise,
          ]);
          return {
            result: paginateExportedPageText({
              rawText: wsRawText,
              url: sanitizeTabUrlForListing(liveTabUrl || tab.url || ""),
              title: String(tab.title || ""),
              maxChars,
              offset,
              query,
              docType: wsTarget.docType,
              exportFormat: wsTarget.exportFmt,
              source: wsSource,
              strippedBase64Images: wsStripped,
            }),
            currentUrl: tab.url || "",
          };
        }
      }
    }

    const textOpts = {
      scopeSelector: args.scope_selector || null,
      maxChars,
      ...(args.offset != null ? { offset } : {}),
      ...(query !== undefined ? { query } : {}),
    };
    const textTask = isContentRuntimeAvailable()
      ? invokeContentRpc(tab.id, "get_page_text", textOpts, { frameId: 0 })
      : runIso(tab.id, extractReadablePageTextInPage, [textOpts]);
    const [res] = await Promise.all([
      textTask,
      overlay(tab.id, { action: "status", statusText: "Reading page text..." }),
      highlightPromise,
    ]);
    if (!res || !res.ok) {
      throw new Error(res?.error || "Failed to extract page text");
    }
    return { result: res, currentUrl: tab.url || "" };
    },
  },
  {
    name: "browser_find_elements",
    tabBound: true,
    readOnly: true,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: false,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: (_args, tab, runCtx) => Boolean(runCtx.cdp?.attachedTabs?.has?.(tab.id)),
    async execute(runCtx, tabCtx) {
    const { args, runIso, overlay } = runCtx;
    const { tab, highlightPromise } = tabCtx;
    const findOpts = {
      searchQuery: args.query || "",
      roleFilter: args.role || null,
      maxNodes: args.limit || 25,
      interactiveOnly: !args.role,
      preserveExistingRefs: true,
    };
    const findTask = isContentRuntimeAvailable()
      ? invokeContentRpc(tab.id, "find_elements", findOpts, { frameId: 0 })
      : runIso(tab.id, buildPageSnapshotInPage, [findOpts]);
    const [snap] = await Promise.all([
      findTask,
      overlay(tab.id, { action: "status", statusText: `Finding "${args.query || ""}"...` }),
      highlightPromise,
    ]);
    if (!snap || !snap.ok) {
      throw new Error(snap?.error || "Failed to search elements");
    }
    return { result: snap, currentUrl: tab.url || "" };
    },
  },
  {
    name: "browser_get_selection",
    tabBound: true,
    readOnly: true,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: false,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: (_args, tab, runCtx) => Boolean(runCtx.cdp?.attachedTabs?.has?.(tab.id)),
    async execute(runCtx, tabCtx) {
    const { args, runIso } = runCtx;
    const { tab } = tabCtx;
    const rawMax = Number(args.max_chars);
    const maxChars = Number.isFinite(rawMax) && rawMax > 0 ? Math.max(200, Math.min(rawMax, 24_000)) : 12_000;
    let res = null;
    if (isContentRuntimeAvailable()) {
      res = await invokeContentRpc(tab.id, "get_selection", { maxChars }, { frameId: 0 });
    }
    if (!res) {
      res = await runIso(tab.id, readPageSelectionInPage, []);
    }
    const rawText = String(res?.text || "");
    const text = rawText.slice(0, maxChars);
    const truncated = Boolean(res?.truncated) || rawText.length > maxChars;
    return {
      result: {
        text,
        truncated,
        isGoogleDocs: Boolean(res?.isGoogleDocs),
        length: text.length,
        tab_id: tab.id,
      },
      currentUrl: tab.url || "",
    };
    },
  },
  {
    name: "browser_find_text",
    tabBound: true,
    readOnly: true,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: false,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: (_args, tab, runCtx) => Boolean(runCtx.cdp?.attachedTabs?.has?.(tab.id)),
    async execute(runCtx, tabCtx) {
    const { args, runIso } = runCtx;
    const { tab } = tabCtx;
    const findTextOpts = {
      query: args.query ?? "",
      regex: Boolean(args.regex),
      caseSensitive: Boolean(args.case_sensitive),
      maxMatches: args.max_matches ?? args.limit ?? 25,
      scrollToMatch: args.scroll_to_match ?? null,
    };
    let res = null;
    if (isContentRuntimeAvailable()) {
      res = await invokeContentRpc(tab.id, "find_text", findTextOpts, { frameId: 0 });
    }
    if (!res) {
      res = await runIso(tab.id, findTextInPage, [findTextOpts]);
    }
    if (!res || !res.ok) {
      throw new Error(res?.error || "Failed to search page text");
    }
    return {
      result: {
        total_matches: res.total_matches,
        matches: res.matches,
        scrolled_to: res.scrolled_to ?? null,
        ...(res.truncated ? { truncated: true } : {}),
        tab_id: tab.id,
      },
      currentUrl: tab.url || "",
    };
    },
  },
  {
    name: "browser_extract_structured",
    tabBound: true,
    readOnly: true,
    approvalBound: false,
    selfVerifiesApproval: false,
    originBindExempt: false,
    needsBackgroundFocusEmulation: false,
    attachPageState: false,
    needsDebugger: (_args, tab, runCtx) => Boolean(runCtx.cdp?.attachedTabs?.has?.(tab.id)),
    async execute(runCtx, tabCtx) {
    const { args, runIso } = runCtx;
    const { tab, liveTabUrl } = tabCtx;
    const reqKind = String(args.kind || "auto").toLowerCase();
    const reqFormat = String(args.format || "json").toLowerCase();
    const maxChars = Math.max(500, Math.min(Number(args.max_chars) || 16_000, 36_000));

    // Google Docs / Sheets / Slides: perform authenticated export from the MV3 Service Worker
    // (host_permissions bypasses page-origin CORS on 302 redirects to *.googleusercontent.com)
    // while preserving multi-account /u/N/ prefixes!
    if ((reqKind === "auto" || reqKind === "google_workspace") && typeof fetch === "function") {
      const wsTarget = buildGoogleWorkspaceExportTarget(liveTabUrl, reqFormat);
      if (wsTarget) {
        let timer = null;
        try {
          const ctrl = typeof AbortController === "function" ? new AbortController() : null;
          if (ctrl) {
            timer = setTimeout(() => ctrl.abort(), 10_000);
            timer?.unref?.();
          }
          const resp = await fetch(wsTarget.exportUrl, {
            credentials: "include",
            ...(ctrl ? { signal: ctrl.signal } : {}),
          });
          if (resp && resp.ok) {
            const raw = String(await resp.text());
            const looksHtml = /^\s*(?:<!doctype\s+html|<html\b)/i.test(raw);
            if (!looksHtml && raw.trim().length > 0) {
              const cleaned = stripGSuiteBase64Blobs(raw);
              const wsResult = {
                detected: true,
                doc_type: wsTarget.docType,
                doc_id: wsTarget.docId,
                export_format: wsTarget.exportFmt,
                export_url: wsTarget.exportUrl,
                source: "sw_export_endpoint",
                stripped_base64_images: cleaned.stripped_base64_images,
                truncated: cleaned.text.length > maxChars,
                text: cleaned.text.slice(0, maxChars),
              };
              if (reqKind === "google_workspace") {
                return {
                  result: {
                    ok: true,
                    kind: "google_workspace",
                    pdf_detected: false,
                    ...wsResult,
                    tab_id: tab.id,
                  },
                  currentUrl: tab.url || "",
                };
              }
              return {
                result: {
                  ok: true,
                  kind: "auto",
                  detected_kind: "google_workspace",
                  pdf_detected: false,
                  metadata: {
                    title: String(tab.title || "").slice(0, 300),
                    url: sanitizeTabUrlForListing(liveTabUrl),
                  },
                  google_workspace: wsResult,
                  tab_id: tab.id,
                },
                currentUrl: tab.url || "",
              };
            }
          }
        } catch {
          // Fall through to in-page extractor + DOM fallback
        } finally {
          if (timer != null) clearTimeout(timer);
        }
      }
    }

    // YouTube watch pages: run a tiny read-only MAIN-world probe against movie_player.getPlayerResponse()
    // so SPA navigation always sees the current video's live caption tracks (never stale <script> tags).
    let liveCaptionTracks = null;
    if (reqKind === "youtube_transcript" || reqKind === "auto") {
      try {
        const parsed = new URL(liveTabUrl);
        const h = parsed.hostname.toLowerCase();
        const isYtHost = h === "youtube.com" || h === "www.youtube.com" || h === "m.youtube.com";
        const shouldProbe = isYtHost && (reqKind === "youtube_transcript" || parsed.pathname.startsWith("/watch"));
        if (shouldProbe && typeof chrome.scripting?.executeScript === "function") {
          const probeRes = await chrome.scripting
            .executeScript({
              target: { tabId: tab.id },
              world: "MAIN",
              func: readYoutubePlayerCaptionsMainWorld,
            })
            .catch(() => null);
          const probed = probeRes?.[0]?.result;
          if (Array.isArray(probed?.tracks) && probed.tracks.length > 0) {
            liveCaptionTracks = probed.tracks;
          }
        }
      } catch {}
    }

    const extractOpts = {
      kind: args.kind || "auto",
      format: args.format || "json",
      scopeSelector: args.scope_selector || null,
      maxChars: args.max_chars || 16_000,
      maxItems: args.max_items || 60,
      ...(liveCaptionTracks ? { liveCaptionTracks } : {}),
    };
    let res = null;
    if (isContentRuntimeAvailable()) {
      res = await invokeContentRpc(tab.id, "extract_structured", extractOpts, { frameId: 0 });
    }
    if (!res) {
      res = await runIso(tab.id, extractStructuredInPage, [extractOpts]);
    }
    if (!res || !res.ok) {
      throw new Error(res?.error || "Failed to extract structured page data");
    }
    return {
      result: { ...res, tab_id: tab.id },
      currentUrl: tab.url || "",
    };
    },
  },
];
