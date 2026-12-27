/**
 * Single Lazy Content Runtime — Structured Extraction (`extract_structured`) handler.
 *
 * Pierces BOTH open and closed Shadow DOM + `<slot>` when extracting tables, links,
 * headings, and cell/heading/link text, and masks ALL secret fields via canonical `secret_field.ts`.
 */

import type { ExtractStructuredArgs, ExtractStructuredResponse } from "../shared/protocol.js";
import { getCurrentLocationUrl, getCurrentPathname } from "./ref_store.js";
import { agySecretField } from "./secret_field.js";
import {
  agyIsOwnHost,
  agyVisChain,
  agyVisElementVisible,
  agyVisIsSvg,
  collectElementsDeep,
  getShadowRoot,
  MAX_DOM_DEPTH,
  resetVisibilityCaches,
} from "./visibility.js";

const SENSITIVE_QUERY_KEYS = new Set([
  "token",
  "access_token",
  "id_token",
  "refresh_token",
  "code",
  "api_key",
  "apikey",
  "key",
  "secret",
  "password",
  "auth",
  "session",
  "sid",
  "jwt",
  "sig",
  "signature",
]);

function redactQuerySecrets(rawHref: string, baseHref: string): string {
  try {
    const u = new URL(rawHref, baseHref || "https://localhost/");
    if (u.protocol !== "http:" && u.protocol !== "https:") return "";
    if (u.search) {
      const params = u.search
        .slice(1)
        .split("&")
        .map((p) => {
          const eq = p.indexOf("=");
          if (eq < 0) return p;
          const k = p.slice(0, eq);
          let dk = k;
          try {
            dk = decodeURIComponent(k.replace(/\+/g, " "));
          } catch {}
          return SENSITIVE_QUERY_KEYS.has(dk.toLowerCase()) ? `${k}=[REDACTED]` : p;
        });
      return `${u.protocol}//${u.host}${u.pathname}?${params.join("&")}${u.hash || ""}`;
    }
    return u.href;
  } catch {
    return "";
  }
}

function csvCell(val: unknown): string {
  const s = String(val ?? "");
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

function extractBalancedJsonAfter(text: string, markerRe: RegExp): Record<string, unknown> | null {
  const m = markerRe.exec(text);
  if (!m) return null;
  const braceStart = text.indexOf("{", m.index + m[0].length - 1);
  if (braceStart < 0) return null;
  let depth = 0;
  let inStr = false;
  let esc = false;
  for (let i = braceStart; i < text.length && i - braceStart < 1_500_000; i += 1) {
    const ch = text[i];
    if (inStr) {
      if (esc) esc = false;
      else if (ch === "\\") esc = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') {
      inStr = true;
    } else if (ch === "{") {
      depth += 1;
    } else if (ch === "}") {
      depth -= 1;
      if (depth === 0) {
        try {
          const parsed: unknown = JSON.parse(text.slice(braceStart, i + 1));
          return parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : null;
        } catch {
          return null;
        }
      }
    }
  }
  return null;
}

function formatTimestamp(ms: unknown): string {
  const totalSec = Math.max(0, Math.floor(Number(ms || 0) / 1000));
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  return `${mins}:${String(secs).padStart(2, "0")}`;
}

function decodeXmlEntities(str: string): string {
  return String(str || "")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)))
    .replace(/&#x([0-9a-fA-F]+);/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
}

export interface StripGSuiteBase64Result {
  text: string;
  stripped_base64_images: number;
}

/**
 * Strip Google Docs Markdown image footnote blobs and inline base64 data:image URIs
 * so exported documents stay compact and readable without megabytes of raw base64.
 */
export function stripGSuiteBase64Blobs(raw: string): StripGSuiteBase64Result {
  const input = String(raw ?? "");
  let stripped = 0;
  // 1. Angle-bracketed Markdown image footnote definitions (supports multi-param MIME headers and multiline wrapped base64)
  let cleaned = input.replace(
    /^[ \t]*\[image\d+\]:[ \t]*<data:image\/[a-z0-9.+-]+(?:;[^;\s>]+)*;base64,[A-Za-z0-9+/=\r\n \t]+>[ \t]*(?:\r?\n|$)/gim,
    () => {
      stripped += 1;
      return "";
    }
  );
  // 2. Unbracketed Markdown image footnote definitions (supports multi-param MIME headers and multiline wrapped base64)
  cleaned = cleaned.replace(
    /^[ \t]*\[image\d+\]:[ \t]*<?data:image\/[a-z0-9.+-]+(?:;[^;\s>]+)*(?:;base64,[A-Za-z0-9+/=]+(?:[ \t]*\r?\n[ \t]*(?:[A-Za-z0-9+/]{16,}=*|[A-Za-z0-9+/]*=+|(?=[A-Za-z0-9+/]*[0-9+/])[A-Za-z0-9+/]{4,})(?=[ \t]*(?:\r?\n|$)))*|,[^>\r\n\s]+)>?[ \t]*(?:\r?\n|$)/gim,
    () => {
      stripped += 1;
      return "";
    }
  );
  // 3. Inline data:image/...;base64,... blobs (supports multi-param MIME headers like charset=utf-8 and multiline wrapped payloads)
  cleaned = cleaned.replace(
    /data:image\/[a-z0-9.+-]+(?:;[^;\s)>'"]+)*;base64,([A-Za-z0-9+/=]+(?:[ \t]*\r?\n[ \t]*(?:[A-Za-z0-9+/]{16,}=*|[A-Za-z0-9+/]*=+|(?=[A-Za-z0-9+/]*[0-9+/])[A-Za-z0-9+/]{4,})(?=[ \t]*(?:\r?\n|[)"'>]|$)))*)/gi,
    (fullMatch, payload: string) => {
      if (String(payload || "").replace(/\s+/g, "").length < 64) {
        return fullMatch;
      }
      stripped += 1;
      return "[image omitted]";
    }
  );
  if (stripped > 0) {
    cleaned = cleaned.replace(/\n{3,}/g, "\n\n").trim();
  }
  return { text: cleaned, stripped_base64_images: stripped };
}

export async function extractStructured(options: ExtractStructuredArgs = {}): Promise<ExtractStructuredResponse> {
  resetVisibilityCaches();

  const kind = String(options?.kind || "auto").toLowerCase();
  const rawFormat = String(options?.format || "auto").toLowerCase();
  const format = rawFormat === "csv" || rawFormat === "markdown" ? rawFormat : "json";
  const scopeSelector = options?.scopeSelector ?? options?.scope_selector ?? null;
  const requestedMaxChars = Number(options?.maxChars ?? options?.max_chars ?? 16_000) || 16_000;
  const maxChars = Math.max(500, Math.min(requestedMaxChars, 36_000));
  const wsMaxChars = Math.max(500, Math.min(requestedMaxChars, 200_000));
  const maxItems = Math.max(5, Math.min(Number(options?.maxItems ?? options?.max_items ?? 60) || 60, 200));

  const href = getCurrentLocationUrl();
  const pathname = getCurrentPathname();
  const host = (() => {
    try {
      return String(location?.hostname || new URL(href).hostname || "").toLowerCase();
    } catch {
      return "";
    }
  })();

  function isElVisible(el: Element | null | undefined): boolean {
    if (!el || el.nodeType !== 1) return false;
    if (agyIsOwnHost(el)) return false;
    return agyVisElementVisible(el);
  }

  /**
   * Clean visible text collector piercing BOTH open & closed Shadow DOM + `<slot>`
   * while skipping ALL secret fields via canonical `agySecretField`.
   */
  function cleanText(el: Element | null | undefined, cap = 500): string {
    if (!el) return "";
    const parts: string[] = [];
    let len = 0;
    const seen = new WeakSet<Node>();
    const walk = (n: Node | null | undefined, depth: number): void => {
      if (!n || depth > MAX_DOM_DEPTH || len >= cap || seen.has(n)) return;
      seen.add(n);
      if (n.nodeType === 3) {
        const s = String(n.textContent || "").replace(/\s+/g, " ").trim();
        if (s) {
          parts.push(s);
          len += s.length + 1;
        }
        return;
      }
      if (n.nodeType !== 1) return;
      const elem = n as Element;
      const tag = String(elem.tagName || "").toUpperCase();
      if (tag === "SCRIPT" || tag === "STYLE" || tag === "NOSCRIPT" || tag === "TEMPLATE" || agyVisIsSvg(elem)) {
        return;
      }
      if (agyIsOwnHost(elem) || agySecretField(elem).secret) return;
      if (tag === "SLOT") {
        const st = (elem.ownerDocument?.defaultView || window).getComputedStyle?.(elem);
        if (st && (st.display === "none" || st.visibility === "hidden" || agyVisChain(elem).hidden)) return;
        const slotEl = elem as HTMLSlotElement;
        if (typeof slotEl.assignedNodes === "function") {
          let assigned: Node[] = [];
          try {
            assigned = slotEl.assignedNodes({ flatten: true }) || [];
          } catch {}
          if (assigned.length > 0) {
            for (const an of assigned) walk(an, depth + 1);
            return;
          }
        }
      } else if (elem !== el && !isElVisible(elem)) {
        return;
      }
      const sr = getShadowRoot(elem);
      if (sr && sr.childNodes) {
        for (const ch of Array.from(sr.childNodes)) walk(ch, depth + 1);
      }
      if (elem.childNodes) {
        for (const ch of Array.from(elem.childNodes)) walk(ch, depth + 1);
      }
    };
    walk(el, 0);
    return parts.join(" ").replace(/\s+/g, " ").trim().slice(0, cap);
  }

  let root: Element | null = document.body || document.documentElement;
  if (scopeSelector) {
    try {
      root = document.querySelector(scopeSelector);
    } catch (err) {
      return {
        ok: false,
        error: `Invalid scope_selector (${scopeSelector}): ${err instanceof Error ? err.message : String(err)}`,
      };
    }
    if (!root) {
      return { ok: false, error: `Scope selector not found: ${scopeSelector}` };
    }
  }

  const pdfDetected = Boolean(
    String(document.contentType || "").toLowerCase() === "application/pdf" ||
      document.querySelector?.('embed[type="application/pdf"], object[type="application/pdf"]') ||
      /\.pdf(?:$|[?#])/i.test(pathname || href)
  );
  const pdfHint = pdfDetected
    ? "PDF document detected in Chrome's PDF viewer; DOM extraction may be limited. Use browser_take_screenshot to inspect pages or browser_downloads to check saved copies."
    : null;

  function extractMetadata(): Record<string, unknown> {
    const opengraph: Record<string, string> = {};
    const twitter: Record<string, string> = {};
    try {
      for (const m of Array.from(document.querySelectorAll?.('meta[property^="og:"]') || [])) {
        const prop = String(m.getAttribute?.("property") || "").trim();
        const val = String(m.getAttribute?.("content") || "").trim();
        if (prop && val && Object.keys(opengraph).length < 25) opengraph[prop] = val.slice(0, 400);
      }
      for (const m of Array.from(document.querySelectorAll?.('meta[name^="twitter:"]') || [])) {
        const name = String(m.getAttribute?.("name") || "").trim();
        const val = String(m.getAttribute?.("content") || "").trim();
        if (name && val && Object.keys(twitter).length < 15) twitter[name] = val.slice(0, 400);
      }
    } catch {}
    const jsonLd: unknown[] = [];
    let jsonLdChars = 0;
    try {
      for (const s of Array.from(document.querySelectorAll?.('script[type="application/ld+json"]') || [])) {
        if (jsonLd.length >= 5 || jsonLdChars >= 8000) break;
        const txt = String(s.textContent || "").trim();
        if (!txt) continue;
        try {
          const parsed: unknown = JSON.parse(txt);
          const ser = JSON.stringify(parsed);
          if (jsonLdChars + ser.length <= 8000) {
            jsonLd.push(parsed);
            jsonLdChars += ser.length;
          }
        } catch {}
      }
    } catch {}
    return {
      title: String(document.title || "").slice(0, 300),
      url: redactQuerySecrets(href, href) || href.slice(0, 400),
      canonical: String(document.querySelector?.('link[rel="canonical"]')?.getAttribute?.("href") || "").slice(0, 400),
      description: String(document.querySelector?.('meta[name="description"]')?.getAttribute?.("content") || "").slice(
        0,
        500
      ),
      language: String(document.documentElement?.getAttribute?.("lang") || "").slice(0, 32),
      opengraph,
      twitter,
      json_ld: jsonLd,
    };
  }

  function extractHeadings(): Array<{ level: number; text: string }> {
    const out: Array<{ level: number; text: string }> = [];
    const nodes = collectElementsDeep(
      root,
      (el) => {
        const tag = String(el.tagName || "").toUpperCase();
        return /^H[1-6]$/.test(tag) || String(el.getAttribute?.("role") || "").toLowerCase() === "heading";
      },
      maxItems * 2
    );
    for (const el of nodes) {
      if (out.length >= maxItems) break;
      if (!isElVisible(el)) continue;
      const tag = String(el.tagName || "").toUpperCase();
      const level = /^H([1-6])$/.test(tag)
        ? Number(tag.slice(1))
        : Math.max(1, Math.min(6, Number(el.getAttribute?.("aria-level") || 2) || 2));
      const text = cleanText(el, 220);
      if (text) out.push({ level, text });
    }
    return out;
  }

  function extractLinks(): Array<{ text: string; href: string }> {
    const out: Array<{ text: string; href: string }> = [];
    const seenHref = new Set<string>();
    const nodes = collectElementsDeep(
      root,
      (el) => String(el.tagName || "").toUpperCase() === "A" && Boolean(el.getAttribute?.("href")),
      maxItems * 3
    );
    for (const a of nodes) {
      if (out.length >= maxItems) break;
      if (!isElVisible(a)) continue;
      const rawHref = String(a.getAttribute?.("href") || "").trim();
      if (!rawHref || /^(?:javascript|data|vbscript):/i.test(rawHref)) continue;
      const cleanHref = redactQuerySecrets(rawHref, href);
      if (!cleanHref || seenHref.has(cleanHref)) continue;
      seenHref.add(cleanHref);
      const text =
        cleanText(a, 180) ||
        String(a.getAttribute?.("aria-label") || a.getAttribute?.("title") || "")
          .trim()
          .slice(0, 180);
      out.push({ text, href: cleanHref.slice(0, 400) });
    }
    return out;
  }

  function extractTables(): Array<Record<string, unknown>> {
    const tables: Array<Record<string, unknown>> = [];
    let usedChars = 0;
    const tableEls = collectElementsDeep(
      root,
      (el) => String(el.tagName || "").toUpperCase() === "TABLE",
      30
    );
    for (const tbl of tableEls) {
      if (tables.length >= 20 || usedChars >= maxChars) break;
      if (!isElVisible(tbl)) continue;
      const htmlTbl = tbl as HTMLTableElement;
      const caption = htmlTbl.caption ? cleanText(htmlTbl.caption, 160) : "";
      const trs = collectElementsDeep(tbl, (el) => String(el.tagName || "").toUpperCase() === "TR", 150);
      let headers: string[] = [];
      const rows: string[][] = [];
      for (let i = 0; i < trs.length; i += 1) {
        const tr = trs[i];
        if (!isElVisible(tr)) continue;
        const cells = Array.from(tr.children || []).filter((c) => {
          const ct = String(c.tagName || "").toUpperCase();
          return ct === "TH" || ct === "TD";
        });
        if (cells.length === 0) continue;
        const texts = cells.map((c) => (isElVisible(c) ? cleanText(c, 220) : ""));
        if (texts.every((t) => !t)) continue;
        const allTh = cells.every((c) => String(c.tagName || "").toUpperCase() === "TH");
        if (headers.length === 0 && (allTh || (i === 0 && tr.parentElement?.tagName === "THEAD"))) {
          headers = texts;
        } else {
          rows.push(texts);
        }
      }
      if (headers.length === 0 && rows.length === 0) continue;
      if (format === "csv") {
        const allRows = headers.length > 0 ? [headers, ...rows] : rows;
        const csv = allRows.map((r) => r.map(csvCell).join(",")).join("\n");
        usedChars += csv.length;
        tables.push({ caption, format: "csv", row_count: rows.length, content: csv.slice(0, maxChars) });
      } else if (format === "markdown") {
        const hdr = headers.length > 0 ? headers : rows[0] || [];
        const body = headers.length > 0 ? rows : rows.slice(1);
        const escMd = (s: unknown): string => String(s ?? "").replace(/\|/g, "\\|").replace(/\n/g, " ");
        const mdLines = [
          `| ${hdr.map(escMd).join(" | ")} |`,
          `| ${hdr.map(() => "---").join(" | ")} |`,
          ...body.map((r) => `| ${hdr.map((_, idx) => escMd(r[idx] ?? "")).join(" | ")} |`),
        ];
        const md = mdLines.join("\n");
        usedChars += md.length;
        tables.push({ caption, format: "markdown", row_count: body.length, content: md.slice(0, maxChars) });
      } else {
        const obj = { caption, headers, rows, row_count: rows.length };
        usedChars += JSON.stringify(obj).length;
        tables.push(obj);
      }
    }
    return tables;
  }

  async function extractGoogleWorkspace(): Promise<Record<string, unknown> | null> {
    if (host !== "docs.google.com") return null;
    const docMatch = /^\/document\/(u\/\d+\/)?d\/([A-Za-z0-9_-]+)/.exec(pathname);
    const sheetMatch = /^\/spreadsheets\/(u\/\d+\/)?d\/([A-Za-z0-9_-]+)/.exec(pathname);
    const slideMatch = /^\/presentation\/(u\/\d+\/)?d\/([A-Za-z0-9_-]+)/.exec(pathname);
    if (!docMatch && !sheetMatch && !slideMatch) return null;

    let docType = "";
    let docId = "";
    let exportFmt = "txt";
    let exportUrl = "";
    const origin = String(location?.origin || "https://docs.google.com");

    if (docMatch) {
      const acctPrefix = docMatch[1] || "";
      docType = "google_docs";
      docId = docMatch[2];
      if (!docId || docId === "e") return null;
      exportFmt = rawFormat === "markdown" || rawFormat === "md" || rawFormat === "auto" ? "md" : "txt";
      exportUrl = `${origin}/document/${acctPrefix}d/${docId}/export?format=${exportFmt}`;
    } else if (sheetMatch) {
      const acctPrefix = sheetMatch[1] || "";
      docType = "google_sheets";
      docId = sheetMatch[2];
      if (!docId || docId === "e") return null;
      exportFmt = "csv";
      const gidMatch =
        /(?:^|[#?&])gid=(\d+)/.exec(String(location?.hash || "")) ||
        /(?:^|[#?&])gid=(\d+)/.exec(String(location?.search || ""));
      exportUrl = `${origin}/spreadsheets/${acctPrefix}d/${docId}/export?format=csv${gidMatch ? `&gid=${gidMatch[1]}` : ""}`;
    } else if (slideMatch) {
      const acctPrefix = slideMatch[1] || "";
      docType = "google_slides";
      docId = slideMatch[2];
      if (!docId || docId === "e") return null;
      exportFmt = "txt";
      exportUrl = `${origin}/presentation/${acctPrefix}d/${docId}/export?format=txt`;
    }

    let exportError: string | null = null;
    if (typeof fetch === "function") {
      try {
        const resp = await fetch(exportUrl, { credentials: "include" });
        if (resp && resp.ok) {
          const raw = String(await resp.text());
          const looksHtml = /^\s*(?:<!doctype\s+html|<html\b)/i.test(raw);
          if (!looksHtml && raw.trim().length > 0) {
            const cleaned = stripGSuiteBase64Blobs(raw);
            return {
              detected: true,
              doc_type: docType,
              doc_id: docId,
              export_format: exportFmt,
              source: "export_endpoint",
              stripped_base64_images: cleaned.stripped_base64_images,
              truncated: cleaned.text.length > wsMaxChars,
              text: cleaned.text.slice(0, wsMaxChars),
            };
          }
          exportError = looksHtml
            ? "Export endpoint returned HTML login/error page"
            : "Export endpoint returned empty text";
        } else {
          exportError = `Export endpoint HTTP ${resp?.status || "error"}`;
        }
      } catch (err) {
        exportError = err instanceof Error ? err.message : String(err || "Export fetch failed");
      }
    } else {
      exportError = "fetch unavailable";
    }

    const surface =
      document.querySelector?.(".kix-appview-editor") ||
      document.querySelector?.("#waffle-grid-container") ||
      document.querySelector?.(".punch-viewer-content") ||
      document.body;
    const domText = cleanText(surface, maxChars + 200);
    return {
      detected: true,
      doc_type: docType,
      doc_id: docId,
      export_format: exportFmt,
      source: "dom_fallback",
      export_error: exportError,
      truncated: domText.length > maxChars,
      text: domText.slice(0, maxChars),
    };
  }

  async function extractYoutubeTranscript(): Promise<Record<string, unknown> | null> {
    const isYt = host === "youtube.com" || host === "www.youtube.com" || host === "m.youtube.com";
    if (!isYt) return null;

    const segNodes = collectElementsDeep(
      document.body || document.documentElement,
      (el) => {
        const t = String(el.tagName || "").toLowerCase();
        return t === "ytd-transcript-segment-renderer" || t === "transcript-segment-view-model";
      },
      2000
    );
    if (segNodes.length > 0) {
      const lines: Array<{ time: string; text: string }> = [];
      let totalChars = 0;
      for (const seg of segNodes) {
        const tsEl =
          seg.querySelector?.(".segment-timestamp") ||
          seg.querySelector?.(".ytwTranscriptSegmentViewModelTimestamp") ||
          seg.querySelector?.("[class*='timestamp']") ||
          null;
        const bodyEl =
          seg.querySelector?.(".segment-text") ||
          seg.querySelector?.(".ytwTranscriptSegmentViewModelText") ||
          seg.querySelector?.("yt-formatted-string") ||
          seg;
        const ts = cleanText(tsEl, 32);
        let body = cleanText(bodyEl, 300);
        if (ts && bodyEl === seg && body.startsWith(ts)) {
          body = body.slice(ts.length).trim();
        }
        if (!body) continue;
        const formatted = ts ? `[${ts}] ${body}` : body;
        if (totalChars + formatted.length > maxChars) break;
        lines.push({ time: ts, text: body });
        totalChars += formatted.length + 1;
      }
      if (lines.length > 0) {
        const text = lines.map((l) => (l.time ? `[${l.time}] ${l.text}` : l.text)).join("\n");
        return {
          detected: true,
          source: "dom_transcript_panel",
          line_count: lines.length,
          lines,
          truncated: segNodes.length > lines.length,
          text: text.slice(0, maxChars),
        };
      }
    }

    let tracks: ReadonlyArray<Record<string, unknown>> | null =
      Array.isArray(options?.liveCaptionTracks) && options.liveCaptionTracks.length > 0
        ? options.liveCaptionTracks
        : null;
    if (!tracks) {
      let playerResp: Record<string, unknown> | null = null;
      try {
        const winAny = window as unknown as { ytInitialPlayerResponse?: Record<string, unknown> };
        if (winAny.ytInitialPlayerResponse && typeof winAny.ytInitialPlayerResponse === "object") {
          playerResp = winAny.ytInitialPlayerResponse;
        }
      } catch {}
      if (!playerResp) {
        try {
          for (const s of Array.from(document.querySelectorAll?.("script") || [])) {
            const txt = String(s.textContent || "");
            if (!txt.includes("ytInitialPlayerResponse")) continue;
            const parsed = extractBalancedJsonAfter(txt, /ytInitialPlayerResponse\s*=\s*\{/);
            if (parsed) {
              playerResp = parsed;
              break;
            }
          }
        } catch {}
      }
      const captions = playerResp?.captions as
        | { playerCaptionsTracklistRenderer?: { captionTracks?: ReadonlyArray<Record<string, unknown>> } }
        | undefined;
      tracks = captions?.playerCaptionsTracklistRenderer?.captionTracks || null;
    }

    if (Array.isArray(tracks) && tracks.length > 0) {
      const track =
        tracks.find((t) => String(t?.languageCode || "").toLowerCase().startsWith("en") && !t?.kind) ||
        tracks.find((t) => String(t?.languageCode || "").toLowerCase().startsWith("en")) ||
        tracks[0];
      const baseUrl = String(track?.baseUrl || "");
      const lang = String(track?.languageCode || "");
      let safeTrackUrl = "";
      try {
        const u = new URL(baseUrl, href);
        if ((u.protocol === "https:" || u.protocol === "http:") && /(?:^|\.)youtube\.com$/i.test(u.hostname)) {
          safeTrackUrl = u.href;
        }
      } catch {}

      if (safeTrackUrl && typeof fetch === "function") {
        try {
          const jsonUrl = safeTrackUrl.includes("fmt=") ? safeTrackUrl : `${safeTrackUrl}&fmt=json3`;
          const resp = await fetch(jsonUrl, { credentials: "include" });
          if (resp && resp.ok) {
            const raw = String(await resp.text());
            const lines: Array<{ time: string; text: string }> = [];
            let totalChars = 0;
            let truncated = false;
            if (raw.trim().startsWith("{")) {
              const data = JSON.parse(raw) as { events?: Array<{ tStartMs?: number; segs?: Array<{ utf8?: string }> }> };
              for (const ev of Array.isArray(data?.events) ? data.events : []) {
                const segText = (Array.isArray(ev?.segs) ? ev.segs : [])
                  .map((sg) => String(sg?.utf8 || ""))
                  .join("")
                  .replace(/\s+/g, " ")
                  .trim();
                if (!segText) continue;
                const time = formatTimestamp(ev.tStartMs);
                const formatted = `[${time}] ${segText}`;
                if (totalChars + formatted.length > maxChars) {
                  truncated = true;
                  break;
                }
                lines.push({ time, text: segText });
                totalChars += formatted.length + 1;
              }
            } else {
              const xmlRe = /<text\b[^>]*\bstart="([\d.]+)"[^>]*>([\s\S]*?)<\/text>/gi;
              let xm: RegExpExecArray | null;
              while ((xm = xmlRe.exec(raw)) !== null) {
                const time = formatTimestamp(parseFloat(xm[1]) * 1000);
                const segText = decodeXmlEntities(xm[2]).replace(/\s+/g, " ").trim();
                if (!segText) continue;
                const formatted = `[${time}] ${segText}`;
                if (totalChars + formatted.length > maxChars) {
                  truncated = true;
                  break;
                }
                lines.push({ time, text: segText });
                totalChars += formatted.length + 1;
              }
            }
            if (lines.length > 0) {
              return {
                detected: true,
                source: "caption_tracks",
                language: lang,
                line_count: lines.length,
                lines,
                truncated,
                text: lines.map((l) => `[${l.time}] ${l.text}`).join("\n").slice(0, maxChars),
              };
            }
          }
        } catch {}
      }
      return {
        detected: true,
        source: "caption_tracks_metadata",
        language: lang,
        available_languages: tracks.map((t) => String(t?.languageCode || "")).filter(Boolean),
        lines: [],
        text: "",
      };
    }

    return {
      detected: true,
      source: "none",
      lines: [],
      text: "",
      reason: "No transcript panel or caption tracks found on this YouTube page.",
    };
  }

  if (kind === "tables") {
    return {
      ok: true,
      kind: "tables",
      format,
      pdf_detected: pdfDetected,
      ...(pdfHint ? { pdf_hint: pdfHint } : {}),
      tables: extractTables(),
    };
  }
  if (kind === "links") {
    return {
      ok: true,
      kind: "links",
      pdf_detected: pdfDetected,
      ...(pdfHint ? { pdf_hint: pdfHint } : {}),
      links: extractLinks(),
    };
  }
  if (kind === "headings") {
    return {
      ok: true,
      kind: "headings",
      pdf_detected: pdfDetected,
      ...(pdfHint ? { pdf_hint: pdfHint } : {}),
      headings: extractHeadings(),
    };
  }
  if (kind === "metadata") {
    return {
      ok: true,
      kind: "metadata",
      pdf_detected: pdfDetected,
      ...(pdfHint ? { pdf_hint: pdfHint } : {}),
      metadata: extractMetadata(),
    };
  }
  if (kind === "google_workspace") {
    const ws = await extractGoogleWorkspace();
    return {
      ok: true,
      kind: "google_workspace",
      pdf_detected: pdfDetected,
      ...(ws || { detected: false, reason: "Current page is not a Google Docs/Sheets/Slides document." }),
    };
  }
  if (kind === "youtube_transcript") {
    const yt = await extractYoutubeTranscript();
    return {
      ok: true,
      kind: "youtube_transcript",
      pdf_detected: pdfDetected,
      ...(yt || { detected: false, lines: [], text: "", reason: "Current page is not a YouTube watch page." }),
    };
  }

  // kind === "auto"
  const wsAuto = await extractGoogleWorkspace();
  if (wsAuto?.detected) {
    return {
      ok: true,
      kind: "auto",
      detected_kind: "google_workspace",
      pdf_detected: pdfDetected,
      metadata: extractMetadata(),
      google_workspace: wsAuto,
    };
  }
  if ((host === "youtube.com" || host === "www.youtube.com" || host === "m.youtube.com") && pathname.startsWith("/watch")) {
    const ytAuto = await extractYoutubeTranscript();
    return {
      ok: true,
      kind: "auto",
      detected_kind: "youtube_transcript",
      pdf_detected: pdfDetected,
      metadata: extractMetadata(),
      youtube_transcript: ytAuto,
    };
  }
  if (pdfDetected) {
    return {
      ok: true,
      kind: "auto",
      detected_kind: "pdf",
      pdf_detected: true,
      pdf_hint: pdfHint,
      metadata: extractMetadata(),
    };
  }
  return {
    ok: true,
    kind: "auto",
    detected_kind: "webpage",
    pdf_detected: false,
    metadata: extractMetadata(),
    headings: extractHeadings().slice(0, 40),
    tables: extractTables().slice(0, 10),
    links: extractLinks().slice(0, 40),
  };
}
