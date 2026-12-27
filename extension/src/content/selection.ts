/**
 * Single Lazy Content Runtime — Active Selection (`get_selection`) handler.
 *
 * Pierces BOTH open and closed Shadow DOM (via `chrome.dom.openOrClosedShadowRoot`),
 * supports Google Docs / Slides / Sheets safe synthetic copy-event fallback,
 * and skips all secret fields/ancestors via canonical `secret_field.ts`.
 */

import type { GetSelectionArgs, GetSelectionResponse } from "../shared/protocol.js";
import { getCurrentLocationUrl } from "./ref_store.js";
import { agySecretField, hasSecretAncestor } from "./secret_field.js";
import { getShadowRoot } from "./visibility.js";

function findDeepestActiveAndShadows(): { active: Element | null; shadowRoots: ShadowRoot[] } {
  let active: Element | null = document.activeElement || null;
  const shadowRoots: ShadowRoot[] = [];
  const seen = new Set<Element>();
  let depth = 0;

  while (active && !seen.has(active) && depth < 12) {
    seen.add(active);
    const sr = getShadowRoot(active);
    if (!sr) break;
    shadowRoots.push(sr);
    if (!sr.activeElement || sr.activeElement === active) break;
    active = sr.activeElement;
    depth += 1;
  }

  return { active, shadowRoots };
}

function readSelectionFromObject(sel: Selection | null | undefined): string {
  if (!sel) return "";
  const anchorSecret = sel.anchorNode ? hasSecretAncestor(sel.anchorNode) : false;
  const focusSecret = sel.focusNode ? hasSecretAncestor(sel.focusNode) : false;
  if (anchorSecret || focusSecret) return "";
  return String(sel.toString?.() || "").trim();
}

export function readSelection(args: GetSelectionArgs = {}): GetSelectionResponse {
  const rawMax = Number(args?.maxChars ?? args?.max_chars ?? 24_000);
  const maxChars = Number.isFinite(rawMax) && rawMax > 0 ? Math.max(200, Math.min(rawMax, 24_000)) : 24_000;

  const { active, shadowRoots } = findDeepestActiveAndShadows();
  const activeIsSecret = Boolean(active && (agySecretField(active).secret || hasSecretAncestor(active)));

  let text = "";

  // 1. Check active <input> / <textarea> selection first (works inside BOTH open & closed Shadow DOM!).
  if (active && !activeIsSecret) {
    const tag = String(active.tagName || "").toUpperCase();
    const inputEl = active as HTMLInputElement | HTMLTextAreaElement;
    if ((tag === "INPUT" || tag === "TEXTAREA") && typeof inputEl.value === "string") {
      const start = Number(inputEl.selectionStart);
      const end = Number(inputEl.selectionEnd);
      if (Number.isFinite(start) && Number.isFinite(end) && end > start) {
        text = inputEl.value.slice(start, end).trim();
      }
    }
  }

  // 2. Check deepest ShadowRoot.getSelection() (open OR closed Shadow DOM in Chromium).
  if (!text && !activeIsSecret) {
    for (let i = shadowRoots.length - 1; i >= 0; i -= 1) {
      const sr = shadowRoots[i] as ShadowRoot & { getSelection?: () => Selection | null };
      if (typeof sr.getSelection === "function") {
        try {
          const srText = readSelectionFromObject(sr.getSelection());
          if (srText) {
            text = srText;
            break;
          }
        } catch {}
      }
    }
  }

  // 3. Standard window.getSelection() (guarded against secret fields/ancestors).
  if (!text && !activeIsSecret) {
    try {
      const sel = window.getSelection?.();
      text = readSelectionFromObject(sel);
    } catch {}
  }

  // 4. Google Docs / Slides / Sheets safe synthetic copy-event recovery when DOM selection is empty.
  const host = (() => {
    try {
      return String(location?.hostname || "").toLowerCase();
    } catch {
      return "";
    }
  })();
  const docsSurface =
    document.querySelector?.(".kix-appview-editor") ||
    document.querySelector?.(".punch-viewer-content") ||
    document.querySelector?.("#waffle-grid-container") ||
    null;
  const isGoogleDocs = Boolean((host === "docs.google.com" || host.endsWith(".docs.google.com")) && docsSurface);

  if (isGoogleDocs && !text && !activeIsSecret) {
    try {
      const DT = (globalThis as unknown as { DataTransfer?: typeof DataTransfer }).DataTransfer || window.DataTransfer;
      const CE =
        (globalThis as unknown as { ClipboardEvent?: typeof ClipboardEvent }).ClipboardEvent || window.ClipboardEvent;
      if (typeof DT === "function" && typeof CE === "function") {
        const targets: EventTarget[] = [];
        try {
          const textEventIframe = document.querySelector?.(".docs-texteventtarget-iframe") as HTMLIFrameElement | null;
          const iframeDoc = textEventIframe?.contentDocument;
          if (iframeDoc?.activeElement) targets.push(iframeDoc.activeElement);
          if (iframeDoc?.body) targets.push(iframeDoc.body);
          if (iframeDoc) targets.push(iframeDoc);
        } catch {}
        if (active) targets.push(active);
        if (docsSurface) targets.push(docsSurface);
        targets.push(document);

        for (const target of targets) {
          if (!target || typeof target.dispatchEvent !== "function") continue;
          const dt = new DT();
          const copyEv = new CE("copy", { clipboardData: dt, bubbles: true, cancelable: true });
          target.dispatchEvent(copyEv);
          const recovered = String(dt.getData?.("text/plain") || "").trim();
          if (recovered) {
            text = recovered;
            break;
          }
        }
      }
    } catch {}
  }

  const truncated = text.length > maxChars;
  const clipped = text.slice(0, maxChars);
  return {
    ok: true,
    text: clipped,
    truncated,
    isGoogleDocs,
    length: clipped.length,
    url: getCurrentLocationUrl(),
    title: String(document?.title || ""),
  };
}
