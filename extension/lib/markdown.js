/**
 * Zero-innerHTML, XSS-safe, strictly O(n) linear-time (zero ReDoS) Markdown DOM renderer.
 *
 * Security & performance guarantees:
 * - Strictly builds DOM nodes with document.createElement() and .textContent.
 * - Zero innerHTML / outerHTML / insertAdjacentHTML usage anywhere.
 * - Links ONLY permit http:// and https:// schemes; javascript:/data:/file: are
 *   rendered harmlessly as plain text.
 * - Strict O(n) amortized inline scanner with precomputed balanced-bracket & balanced-paren
 *   tables and monotonic failure cursors (handles 15k+ `"[a](".repeat(15000)` in < 15ms).
 * - Supports CommonMark flanking emphasis (`*`, `_`, `**`, `__`, `***`, `___`) including
 *   multi-line emphasis within a paragraph, backslash escapes, exact multi-backtick spans,
 *   bracketed link labels (`[Fix [123]](url)`), safe image references (`![alt](url)`),
 *   bare URL autolinking, link titles, recursive nested inline formatting (bounded depth 4),
 *   nested `ul`/`ol` lists (with `<ol start>`), GFM task lists, GFM 1-dash/2-dash tables
 *   with column alignment + Copy CSV button, and H1–H6.
 * - WeakMap block signature reconciliation + in-place streaming code patching preserve
 *   text selection and avoid giant `data-md-sig` DOM attributes.
 */

const ESCAPABLE_PUNCT_RE = /^[\\`*_{}[\]()#+\-.!~|<>]$/;
const SPACE_RE = /^[\s]$/;
const PUNCT_RE = /^[^\w\s]$/;
const MAX_INLINE_DEPTH = 4;

const blockSigMap = new WeakMap();
const blockMetaMap = new WeakMap(); // el -> { type, lang, codeEl, getCode }

export async function copyTextWithFallback(text) {
  const str = String(text ?? "");
  try {
    if (typeof window !== "undefined" && typeof window.focus === "function") {
      window.focus();
    }
  } catch {}
  try {
    if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(str);
      return true;
    }
  } catch {}
  try {
    if (typeof document !== "undefined" && typeof document.execCommand === "function" && document.body) {
      const ta = document.createElement("textarea");
      ta.value = str;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      ta.style.pointerEvents = "none";
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      ta.remove();
      if (ok) return true;
    }
  } catch {}
  return false;
}

export function sanitizeHref(rawUrl) {
  const s = String(rawUrl || "").trim();
  if (!s) return null;
  try {
    const parsed = new URL(s);
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return parsed.href;
    }
  } catch {}
  return null;
}

function isSpaceOrEdge(src, idx) {
  if (idx < 0 || idx >= src.length) return true;
  return SPACE_RE.test(src[idx]);
}

function isPunct(src, idx) {
  if (idx < 0 || idx >= src.length) return false;
  return PUNCT_RE.test(src[idx]);
}

function isLeftFlanking(src, start, len) {
  const after = start + len;
  if (isSpaceOrEdge(src, after)) return false;
  if (!isPunct(src, after)) return true;
  return isSpaceOrEdge(src, start - 1) || isPunct(src, start - 1);
}

function isRightFlanking(src, start, len) {
  const before = start - 1;
  if (isSpaceOrEdge(src, before)) return false;
  if (!isPunct(src, before)) return true;
  return isSpaceOrEdge(src, start + len) || isPunct(src, start + len);
}

function canOpenDelimiter(src, start, len, ch) {
  const left = isLeftFlanking(src, start, len);
  if (!left) return false;
  if (ch === "_") {
    const right = isRightFlanking(src, start, len);
    return !right || isPunct(src, start - 1);
  }
  return true;
}

function canCloseDelimiter(src, start, len, ch) {
  const right = isRightFlanking(src, start, len);
  if (!right) return false;
  if (ch === "_") {
    const left = isLeftFlanking(src, start, len);
    return !left || isPunct(src, start + len);
  }
  return true;
}

/**
 * Find exact-length closing backtick run (neither preceded nor followed by `` ` ``).
 */
function findExactBackticks(src, fromIdx, ticks) {
  const n = src.length;
  let pos = fromIdx;
  while (pos < n) {
    const idx = src.indexOf("`", pos);
    if (idx === -1) return -1;
    let run = 1;
    while (idx + run < n && src[idx + run] === "`") run += 1;
    if (run === ticks) return idx;
    pos = idx + run;
  }
  return -1;
}

/**
 * Find a valid closing emphasis delimiter of exact length `len` within `limit`
 * (allowing multi-line emphasis within the same paragraph), skipping backslash escapes
 * and inline backtick code spans in strict O(n) amortized time.
 */
function findClosingEmphasis(src, fromIdx, ch, len, limit, noCloseBacktickByLen) {
  let pos = fromIdx;
  while (pos < limit) {
    const c = src[pos];
    if (c === "\\" && pos + 1 < limit) {
      pos += 2;
      continue;
    }
    if (c === "`") {
      let ticks = 1;
      while (pos + ticks < limit && src[pos + ticks] === "`") ticks += 1;
      if (pos >= (noCloseBacktickByLen?.get(ticks) ?? -1)) {
        const closeTick = findExactBackticks(src, pos + ticks, ticks);
        if (closeTick !== -1 && closeTick < limit) {
          pos = closeTick + ticks;
          continue;
        }
        noCloseBacktickByLen?.set(ticks, src.length);
      }
      pos += ticks;
      continue;
    }
    if (c === ch) {
      let run = 1;
      while (pos + run < limit && src[pos + run] === ch) run += 1;
      if (run >= len) {
        // Match exact run or trailing `len` chars of a longer run when closing
        const closePos = run === len ? pos : pos + run - len;
        if (closePos > fromIdx && canCloseDelimiter(src, closePos, len, ch)) {
          return closePos;
        }
      }
      pos += run;
      continue;
    }
    pos += 1;
  }
  return -1;
}

const BARE_URL_TRAIL_PUNCT = new Set([".", ",", ";", ":", "!", "?", "'", '"']);

function trimBareUrlCandidate(raw) {
  let end = raw.length;
  let openParen = 0;
  let closeParen = 0;
  let openBracket = 0;
  let closeBracket = 0;
  let openBrace = 0;
  let closeBrace = 0;
  for (let k = 0; k < end; k += 1) {
    const c = raw[k];
    if (c === "(") openParen += 1;
    else if (c === ")") closeParen += 1;
    else if (c === "[") openBracket += 1;
    else if (c === "]") closeBracket += 1;
    else if (c === "{") openBrace += 1;
    else if (c === "}") closeBrace += 1;
  }
  while (end > 0) {
    const last = raw[end - 1];
    if (last === ")" && closeParen > openParen) {
      closeParen -= 1;
      end -= 1;
    } else if (last === "]" && closeBracket > openBracket) {
      closeBracket -= 1;
      end -= 1;
    } else if (last === "}" && closeBrace > openBrace) {
      closeBrace -= 1;
      end -= 1;
    } else if (BARE_URL_TRAIL_PUNCT.has(last)) {
      end -= 1;
    } else {
      break;
    }
  }
  return raw.slice(0, end);
}

/**
 * Parse inline markdown (code, bold, italic, bold+italic, strikethrough, links,
 * bracketed link labels, safe image references, bare URL autolinks, backslash escapes,
 * and multi-line emphasis within a paragraph) in strict O(n) worst-case time.
 * Pure function — unit-testable in Node without DOM!
 */
export function tokenizeInline(text, depth = 0, inLink = false) {
  const src = String(text || "");
  const n = src.length;
  if (n === 0) return [];
  const tokens = [];
  let i = 0;
  let plainStart = 0;

  // Monotonic failure cursors per delimiter class guarantee O(n) worst-case time!
  const lastCloseBracket = src.lastIndexOf("]");
  const lastCloseParen = src.lastIndexOf(")");
  const noCloseBacktickByLen = new Map(); // ticks -> index past which no exact run exists
  const noCloseDelimPos = new Map(); // key ("**", "*", "__", "_", "~~", "***", "___") -> limit
  let noTitleLinkUntil = -1;
  let noBareUrlUntil = -1;

  function lineEndFrom(pos) {
    const nl = src.indexOf("\n", pos);
    return nl === -1 ? n : nl;
  }

  // Lazy O(n) balanced-bracket map for link/image labels: open `[` -> matching `]` on same line,
  // supporting nested brackets like `[Fix [123]](https://example.com)` while skipping escapes & code spans.
  let bracketMapBuilt = false;
  let bracketMatch = null;
  function getBracketMatch(openIdx) {
    if (!bracketMapBuilt) {
      bracketMapBuilt = true;
      bracketMatch = new Map();
      const stack = [];
      let k = 0;
      while (k < n) {
        const c = src[k];
        if (c === "\n") {
          stack.length = 0;
          k += 1;
          continue;
        }
        if (c === "\\" && k + 1 < n) {
          k += 2;
          continue;
        }
        if (c === "`") {
          let ticks = 1;
          while (k + ticks < n && src[k + ticks] === "`") ticks += 1;
          if (k >= (noCloseBacktickByLen.get(ticks) ?? -1)) {
            const ct = findExactBackticks(src, k + ticks, ticks);
            const le = lineEndFrom(k + ticks);
            if (ct !== -1 && ct < le) {
              k = ct + ticks;
              continue;
            }
            if (ct === -1) noCloseBacktickByLen.set(ticks, n);
          }
          k += ticks;
          continue;
        }
        if (c === "[") {
          stack.push(k);
        } else if (c === "]") {
          if (stack.length > 0) {
            const o = stack.pop();
            bracketMatch.set(o, k);
          }
        }
        k += 1;
      }
    }
    return bracketMatch.get(openIdx);
  }

  // Lazy O(n) balanced-paren map for link URLs: open `(` -> matching `)` with no whitespace inside.
  let parenMapBuilt = false;
  let parenMatch = null;
  function getParenMatch(openIdx) {
    if (!parenMapBuilt) {
      parenMapBuilt = true;
      parenMatch = new Map();
      const stack = [];
      for (let k = 0; k < n; k += 1) {
        const c = src[k];
        if (c === " " || c === "\t" || c === "\n" || c === "\r") {
          stack.length = 0;
        } else if (c === "(") {
          stack.push(k);
        } else if (c === ")") {
          if (stack.length > 0) {
            const o = stack.pop();
            parenMatch.set(o, k);
          }
        }
      }
    }
    return parenMatch.get(openIdx);
  }

  function flushPlain(end) {
    if (end > plainStart) {
      tokens.push({ type: "text", text: src.slice(plainStart, end) });
    }
  }

  function parseChildren(inner, childInLink = inLink) {
    if (depth + 1 >= MAX_INLINE_DEPTH) return null;
    const kids = tokenizeInline(inner, depth + 1, childInLink);
    if (kids.length === 1 && kids[0].type === "text" && kids[0].text === inner) {
      return null;
    }
    return kids;
  }

  function parseLinkDestination(openParen, lineEnd) {
    let rawHref = null;
    let titleText = "";
    let endParen = -1;

    // Fast O(1) lookup via precomputed balanced-paren map (handles Wikipedia parens & defeats "[a](".repeat(15000)!)
    const directClose = getParenMatch(openParen);
    if (directClose !== undefined && directClose > openParen + 1 && directClose < lineEnd) {
      rawHref = src.slice(openParen + 1, directClose);
      endParen = directClose;
    } else if (openParen >= noTitleLinkUntil) {
      // Optional link title: [label](https://example.com "Title") or 'Title'
      let urlEnd = openParen + 1;
      while (urlEnd < lineEnd && src[urlEnd] !== " " && src[urlEnd] !== "\t" && src[urlEnd] !== ")") {
        urlEnd += 1;
      }
      if (urlEnd > openParen + 1 && urlEnd < lineEnd && (src[urlEnd] === " " || src[urlEnd] === "\t")) {
        let tStart = urlEnd;
        while (tStart < lineEnd && (src[tStart] === " " || src[tStart] === "\t")) tStart += 1;
        const q = src[tStart];
        if (q === '"' || q === "'") {
          let tEnd = tStart + 1;
          while (tEnd < lineEnd && src[tEnd] !== q) {
            if (src[tEnd] === "\\" && tEnd + 1 < lineEnd) tEnd += 2;
            else tEnd += 1;
          }
          if (tEnd < lineEnd && src[tEnd] === q) {
            let afterQ = tEnd + 1;
            while (afterQ < lineEnd && (src[afterQ] === " " || src[afterQ] === "\t")) afterQ += 1;
            if (afterQ < lineEnd && src[afterQ] === ")") {
              rawHref = src.slice(openParen + 1, urlEnd);
              titleText = src.slice(tStart + 1, tEnd);
              endParen = afterQ;
            }
          } else {
            // No closing quote before EOL; skip title scans for the rest of this line
            noTitleLinkUntil = lineEnd;
          }
        } else {
          noTitleLinkUntil = tStart;
        }
      } else {
        // No whitespace found up to `urlEnd`; no inner `(` before `urlEnd` can have a link title either!
        noTitleLinkUntil = Math.max(noTitleLinkUntil, urlEnd);
      }
    }
    return { rawHref, titleText, endParen };
  }

  while (i < n) {
    const ch = src[i];

    // 0. Backslash escape of ASCII punctuation (\*, \_, \`, \[, \], \\, etc.)
    if (ch === "\\" && i + 1 < n && ESCAPABLE_PUNCT_RE.test(src[i + 1])) {
      flushPlain(i);
      tokens.push({ type: "text", text: src[i + 1] });
      i += 2;
      plainStart = i;
      continue;
    }

    // 1. Inline code span (`code` or ``code with `tick` ``) with exact tick-run matching
    if (ch === "`") {
      let ticks = 1;
      while (i + ticks < n && src[i + ticks] === "`") ticks += 1;
      if (i >= (noCloseBacktickByLen.get(ticks) ?? -1)) {
        const closeIdx = findExactBackticks(src, i + ticks, ticks);
        if (closeIdx !== -1 && closeIdx > i + ticks) {
          let inner = src.slice(i + ticks, closeIdx);
          if (inner.length >= 2 && inner.startsWith(" ") && inner.endsWith(" ") && inner.trim().length > 0) {
            inner = inner.slice(1, -1);
          }
          flushPlain(i);
          tokens.push({ type: "code", text: inner });
          i = closeIdx + ticks;
          plainStart = i;
          continue;
        }
        noCloseBacktickByLen.set(ticks, n);
      }
      // Advance past the entire backtick run in O(1)
      i += ticks;
      continue;
    }

    // 2a. Clean Markdown image reference: ![alt](url) -> safe badge/link [Image: alt] (never stray `!`, never remote <img>)
    if (ch === "!" && i + 1 < n && src[i + 1] === "[" && i + 1 < lastCloseBracket && i + 1 < lastCloseParen) {
      const openBracket = i + 1;
      const lineEnd = lineEndFrom(openBracket + 1);
      const closeBracket = getBracketMatch(openBracket);
      if (
        closeBracket !== undefined &&
        closeBracket >= openBracket + 1 &&
        closeBracket + 1 < lineEnd &&
        src[closeBracket + 1] === "("
      ) {
        const openParen = closeBracket + 1;
        const { rawHref, titleText, endParen } = parseLinkDestination(openParen, lineEnd);
        if (rawHref && endParen > openParen) {
          const alt = src.slice(openBracket + 1, closeBracket).trim();
          const badgeText = alt ? `[Image: ${alt}]` : "[Image]";
          flushPlain(i);
          const safe = sanitizeHref(rawHref);
          if (safe && !inLink) {
            const tok = { type: "image", alt, text: badgeText, href: safe };
            if (titleText) tok.title = titleText;
            tokens.push(tok);
          } else {
            tokens.push({ type: "text", text: badgeText });
          }
          i = endParen + 1;
          plainStart = i;
          continue;
        }
      }
    }

    // 2b. Link: [label](url) or [label](url "title"), including bracketed labels like [Fix [123]](url), in strict O(n)!
    if (ch === "[" && !inLink && i < lastCloseBracket && i < lastCloseParen) {
      const lineEnd = lineEndFrom(i + 1);
      const closeBracket = getBracketMatch(i);
      if (
        closeBracket !== undefined &&
        closeBracket > i + 1 &&
        closeBracket + 1 < lineEnd &&
        src[closeBracket + 1] === "("
      ) {
        const openParen = closeBracket + 1;
        const { rawHref, titleText, endParen } = parseLinkDestination(openParen, lineEnd);
        if (rawHref && endParen > openParen) {
          const label = src.slice(i + 1, closeBracket);
          flushPlain(i);
          const safe = sanitizeHref(rawHref);
          const children = parseChildren(label, true);
          if (safe) {
            const tok = { type: "link", text: label, href: safe };
            if (titleText) tok.title = titleText;
            if (children) tok.children = children;
            tokens.push(tok);
          } else if (children) {
            for (const c of children) tokens.push(c);
          } else {
            tokens.push({ type: "text", text: label });
          }
          i = endParen + 1;
          plainStart = i;
          continue;
        }
      }
    }

    // 2c. Bare URL autolinking (https://... / http://...) outside code spans & links in strict O(n)!
    if (
      !inLink &&
      ch === "h" &&
      i >= noBareUrlUntil &&
      (i === 0 || !/[A-Za-z0-9/]/.test(src[i - 1])) &&
      (src.startsWith("https://", i) || src.startsWith("http://", i))
    ) {
      let end = i;
      while (end < n) {
        const uc = src[end];
        if (
          uc === " " ||
          uc === "\t" ||
          uc === "\n" ||
          uc === "\r" ||
          uc === "<" ||
          uc === ">" ||
          uc === '"' ||
          uc === "'" ||
          uc === "`"
        ) {
          break;
        }
        end += 1;
      }
      const rawUrl = src.slice(i, end);
      const candidate = trimBareUrlCandidate(rawUrl);
      const minSchemeLen = candidate.startsWith("https://") ? 8 : 7;
      const safe = candidate.length > minSchemeLen ? sanitizeHref(candidate) : null;
      if (safe) {
        flushPlain(i);
        tokens.push({ type: "link", text: candidate, href: safe });
        i += candidate.length;
        plainStart = i;
        continue;
      }
      // Monotonic failure cursor ensures adversarial `"https://".repeat(15000)` stays strict O(n)!
      noBareUrlUntil = Math.max(noBareUrlUntil, end);
      i += 1;
      continue;
    }

    // 3. Emphasis & Strikethrough (`***`, `___`, `**`, `__`, `~~`, `*`, `_`) — supports multi-line within paragraph!
    if (ch === "*" || ch === "_" || ch === "~") {
      let run = 1;
      while (i + run < n && src[i + run] === ch) run += 1;

      if (ch === "~") {
        if (run === 2 && canOpenDelimiter(src, i, 2, "~") && i >= (noCloseDelimPos.get("~~") ?? -1)) {
          const closeIdx = findClosingEmphasis(src, i + 2, "~", 2, n, noCloseBacktickByLen);
          if (closeIdx !== -1) {
            const inner = src.slice(i + 2, closeIdx);
            flushPlain(i);
            const tok = { type: "del", text: inner };
            const children = parseChildren(inner, inLink);
            if (children) tok.children = children;
            tokens.push(tok);
            i = closeIdx + 2;
            plainStart = i;
            continue;
          }
          noCloseDelimPos.set("~~", n);
        }
        i += run;
        continue;
      }

      // Try 3 (bold+italic), 2 (bold), 1 (italic) matching the run length
      const tryLens = run >= 3 ? [3, 2, 1] : run === 2 ? [2, 1] : [1];
      let matched = false;
      for (const len of tryLens) {
        if (run !== len && !(run >= 3 && len === 3)) continue;
        const key = ch.repeat(len);
        if (i < (noCloseDelimPos.get(key) ?? -1)) continue;
        if (!canOpenDelimiter(src, i, len, ch)) continue;
        const closeIdx = findClosingEmphasis(src, i + len, ch, len, n, noCloseBacktickByLen);
        if (closeIdx !== -1) {
          const inner = src.slice(i + len, closeIdx);
          flushPlain(i);
          const children = parseChildren(inner, inLink);
          if (len === 3) {
            const emTok = { type: "em", text: inner };
            if (children) emTok.children = children;
            tokens.push({ type: "strong", text: inner, children: [emTok] });
          } else if (len === 2) {
            const tok = { type: "strong", text: inner };
            if (children) tok.children = children;
            tokens.push(tok);
          } else {
            const tok = { type: "em", text: inner };
            if (children) tok.children = children;
            tokens.push(tok);
          }
          i = closeIdx + len;
          plainStart = i;
          matched = true;
          break;
        }
        noCloseDelimPos.set(key, n);
      }
      if (matched) continue;
      i += run;
      continue;
    }

    i += 1;
  }

  flushPlain(n);
  return tokens;
}

function isTableSeparator(line) {
  const trimmed = String(line || "").trim();
  if (!trimmed.includes("-")) return false;
  // GFM permits 1 or more dashes per column (e.g. `| - | -- |` or `| --- | :---: |`)
  return (
    /^\|?(\s*:?-{1,}:?\s*\|)+\s*:?-{1,}:?\s*\|?$/.test(trimmed) ||
    /^\|\s*:?-{1,}:?\s*\|$/.test(trimmed)
  );
}

function parseTableAlignments(separatorLine) {
  return splitTableRow(separatorLine).map((cell) => {
    const c = cell.trim();
    const left = c.startsWith(":");
    const right = c.endsWith(":");
    if (left && right) return "center";
    if (right) return "right";
    if (left) return "left";
    return null;
  });
}

function escapeCsvCell(val) {
  let s = String(val ?? "");
  // Prevent spreadsheet formula / DDE injection when pasting into Excel, Sheets, or Calc
  if (/^[ \f\v]*[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
  }
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

export function formatTableCsv(headers, rows, colCount) {
  const allRows = [headers, ...rows];
  return allRows
    .map((r) => {
      const cells = [];
      for (let ci = 0; ci < colCount; ci += 1) {
        cells.push(escapeCsvCell(Array.isArray(r) ? r[ci] ?? "" : ""));
      }
      return cells.join(",");
    })
    .join("\n");
}

function countIndent(ws) {
  let n = 0;
  for (let k = 0; k < ws.length; k += 1) {
    n += ws[k] === "\t" ? 2 : 1;
  }
  return n;
}

function parseListLine(line) {
  const raw = String(line || "");
  let type = null;
  let indent = 0;
  let start = 1;
  let content = "";

  const ulMatch = raw.match(/^([ \t]*)([-*•])\s+(.*)$/);
  if (ulMatch) {
    type = "ul";
    indent = countIndent(ulMatch[1]);
    content = ulMatch[3].trim();
  } else {
    const olMatch = raw.match(/^([ \t]*)(\d+)[.)]\s+(.*)$/);
    if (!olMatch) return null;
    type = "ol";
    indent = countIndent(olMatch[1]);
    start = Number(olMatch[2]) || 1;
    content = olMatch[3].trim();
  }

  let task = null;
  const taskMatch = content.match(/^\[([ xX])\]\s+(.*)$/);
  if (taskMatch) {
    task = taskMatch[1].toLowerCase() === "x" ? "checked" : "unchecked";
    content = taskMatch[2];
  }
  return { type, indent, start, text: content, task };
}

/**
 * Split a Markdown table row on unescaped `|` OUTSIDE backtick code spans so
 * cells like `` | `a || b` | OR | `` never drop or corrupt data.
 */
export function splitTableRow(line) {
  let s = String(line || "").trim();
  if (s.startsWith("|")) s = s.slice(1);
  if (s.endsWith("|") && !s.endsWith("\\|")) s = s.slice(0, -1);

  const cells = [];
  let cur = "";
  let inCodeTicks = 0;

  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i];
    if (ch === "\\" && inCodeTicks === 0 && i + 1 < s.length && s[i + 1] === "|") {
      cur += "|";
      i += 1;
      continue;
    }
    if (ch === "`") {
      let run = 1;
      while (i + run < s.length && s[i + run] === "`") run += 1;
      if (inCodeTicks === 0) {
        inCodeTicks = run;
      } else if (inCodeTicks === run) {
        inCodeTicks = 0;
      }
      cur += "`".repeat(run);
      i += run - 1;
      continue;
    }
    if (ch === "|" && inCodeTicks === 0) {
      cells.push(cur.trim());
      cur = "";
      continue;
    }
    cur += ch;
  }
  cells.push(cur.trim());
  return cells;
}

function matchOpeningFence(line) {
  const m = String(line || "").match(/^\s*(`{3,}|~{3,})(.*)$/);
  if (!m) return null;
  const fence = m[1];
  const info = (m[2] || "").trim();
  // CommonMark rule: backtick info strings cannot contain backticks
  if (fence[0] === "`" && info.includes("`")) return null;
  const lang = info ? info.split(/\s+/)[0] : "";
  return { fenceChar: fence[0], fenceLen: fence.length, lang };
}

function isClosingFence(line, fenceChar, fenceLen) {
  const trimmed = String(line || "").trim();
  if (trimmed.length < fenceLen) return false;
  for (let i = 0; i < trimmed.length; i += 1) {
    if (trimmed[i] !== fenceChar) return false;
  }
  return true;
}

/**
 * Parse block-level markdown into an AST array.
 * Pure function — unit-testable in Node without DOM!
 */
function parseMarkdownBlocksWithSpans(normalized) {
  const lines = normalized.split("\n");
  const lineStarts = new Array(lines.length);
  let pos = 0;
  for (let li = 0; li < lines.length; li += 1) {
    lineStarts[li] = pos;
    pos += lines[li].length + 1;
  }
  const blocks = [];
  const startOffsets = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];

    // Blank line
    if (!line.trim()) {
      i += 1;
      continue;
    }

    const blockStartOffset = lineStarts[i];

    // Fenced code block (``` or ~~~ with optional info string metadata like ```js title=app)
    const fenceOpen = matchOpeningFence(line);
    if (fenceOpen) {
      const codeLines = [];
      i += 1;
      while (i < lines.length && !isClosingFence(lines[i], fenceOpen.fenceChar, fenceOpen.fenceLen)) {
        codeLines.push(lines[i]);
        i += 1;
      }
      if (i < lines.length) i += 1; // consume closing fence
      blocks.push({ type: "code", lang: fenceOpen.lang, code: codeLines.join("\n") });
      startOffsets.push(blockStartOffset);
      continue;
    }

    // Horizontal rule (---, ***, ___, or unicode ━━━━━)
    if (/^\s*([-*_]{3,}|━{4,})\s*$/.test(line)) {
      blocks.push({ type: "hr" });
      startOffsets.push(blockStartOffset);
      i += 1;
      continue;
    }

    // Heading (# through ######)
    const hMatch = line.match(/^\s*(#{1,6})\s+(.+)$/);
    if (hMatch) {
      blocks.push({ type: "heading", level: hMatch[1].length, text: hMatch[2].trim() });
      startOffsets.push(blockStartOffset);
      i += 1;
      continue;
    }

    // GitHub-style table (header + separator row with optional column alignments)
    if (line.includes("|") && i + 1 < lines.length && isTableSeparator(lines[i + 1])) {
      const headers = splitTableRow(line);
      const alignments = parseTableAlignments(lines[i + 1]);
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].trim() && lines[i].includes("|")) {
        rows.push(splitTableRow(lines[i]));
        i += 1;
      }
      blocks.push({ type: "table", headers, alignments, rows });
      startOffsets.push(blockStartOffset);
      continue;
    }

    // Blockquote (> ...)
    if (/^\s*>\s?/.test(line)) {
      const qLines = [];
      while (i < lines.length && /^\s*>\s?/.test(lines[i])) {
        qLines.push(lines[i].replace(/^\s*>\s?/, ""));
        i += 1;
      }
      blocks.push({ type: "blockquote", text: qLines.join("\n") });
      startOffsets.push(blockStartOffset);
      continue;
    }

    // Nested unordered / ordered lists (indent-based) + GFM task lists (- [x] / - [ ])
    const firstList = parseListLine(line);
    if (firstList) {
      const rootList =
        firstList.type === "ol"
          ? { type: "ol", start: firstList.start, items: [] }
          : { type: "ul", items: [] };
      const stack = [{ indent: firstList.indent, list: rootList }];
      const pushListItem = (targetList, parsed) => {
        const item = { text: parsed.text };
        if (parsed.task) item.task = parsed.task;
        targetList.items.push(item);
        return item;
      };
      pushListItem(rootList, firstList);
      i += 1;
      while (i < lines.length) {
        const next = parseListLine(lines[i]);
        if (!next) break;
        while (stack.length > 1 && next.indent < stack[stack.length - 1].indent) {
          stack.pop();
        }
        const top = stack[stack.length - 1];
        if (next.indent > top.indent && top.list.items.length > 0) {
          const parentItem = top.list.items[top.list.items.length - 1];
          if (!parentItem.children) parentItem.children = [];
          const childList =
            next.type === "ol"
              ? { type: "ol", start: next.start, items: [] }
              : { type: "ul", items: [] };
          parentItem.children.push(childList);
          stack.push({ indent: next.indent, list: childList });
          pushListItem(childList, next);
          i += 1;
        } else if (next.type === top.list.type) {
          pushListItem(top.list, next);
          i += 1;
        } else if (stack.length > 1) {
          stack.pop();
          const parentTop = stack[stack.length - 1];
          const parentItem = parentTop.list.items[parentTop.list.items.length - 1];
          if (!parentItem.children) parentItem.children = [];
          const childList =
            next.type === "ol"
              ? { type: "ol", start: next.start, items: [] }
              : { type: "ul", items: [] };
          parentItem.children.push(childList);
          stack.push({ indent: next.indent, list: childList });
          pushListItem(childList, next);
          i += 1;
        } else {
          break;
        }
      }
      blocks.push(rootList);
      startOffsets.push(blockStartOffset);
      continue;
    }

    // Paragraph (gather consecutive plain lines until next block starter)
    const pLines = [];
    while (
      i < lines.length &&
      lines[i].trim() &&
      !matchOpeningFence(lines[i]) &&
      !/^\s*(#{1,6}\s+|[-*•]\s+|\d+[.)]\s+|>\s?|[-*_]{3,}\s*$|━{4,}\s*$)/.test(lines[i]) &&
      !(lines[i].includes("|") && i + 1 < lines.length && isTableSeparator(lines[i + 1]))
    ) {
      pLines.push(lines[i]);
      i += 1;
    }
    if (pLines.length > 0) {
      blocks.push({ type: "paragraph", text: pLines.join("\n") });
      startOffsets.push(blockStartOffset);
    } else {
      blocks.push({ type: "paragraph", text: line });
      startOffsets.push(blockStartOffset);
      i += 1;
    }
  }

  return { blocks, startOffsets };
}

export function parseMarkdownBlocks(markdown) {
  const normalized = String(markdown || "").replace(/\r\n/g, "\n");
  return parseMarkdownBlocksWithSpans(normalized).blocks;
}

function appendTextWithBreaks(parent, text, doc) {
  const str = String(text ?? "");
  if (!str.includes("\n")) {
    if (str) parent.appendChild(doc.createTextNode(str));
    return;
  }
  const parts = str.split("\n");
  for (let idx = 0; idx < parts.length; idx += 1) {
    if (idx > 0) parent.appendChild(doc.createElement("br"));
    if (parts[idx]) parent.appendChild(doc.createTextNode(parts[idx]));
  }
}

function appendTokenNodes(parent, tokens, doc) {
  for (const tok of tokens) {
    if (tok.type === "text") {
      appendTextWithBreaks(parent, tok.text, doc);
    } else if (tok.type === "code") {
      const el = doc.createElement("code");
      el.className = "md-inline-code";
      el.textContent = tok.text;
      parent.appendChild(el);
    } else if (tok.type === "strong" || tok.type === "em" || tok.type === "del") {
      const el = doc.createElement(tok.type);
      if (Array.isArray(tok.children) && tok.children.length > 0) {
        appendTokenNodes(el, tok.children, doc);
      } else {
        appendTextWithBreaks(el, tok.text, doc);
      }
      parent.appendChild(el);
    } else if (tok.type === "link") {
      const a = doc.createElement("a");
      a.className = "md-link";
      a.href = tok.href;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      if (tok.title) a.title = tok.title;
      if (Array.isArray(tok.children) && tok.children.length > 0) {
        appendTokenNodes(a, tok.children, doc);
      } else {
        appendTextWithBreaks(a, tok.text, doc);
      }
      parent.appendChild(a);
    } else if (tok.type === "image") {
      const a = doc.createElement("a");
      a.className = "md-link md-image-ref";
      a.href = tok.href;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      if (tok.title) a.title = tok.title;
      a.textContent = tok.text;
      parent.appendChild(a);
    }
  }
}

function appendInlineNodes(parent, text, doc) {
  appendTokenNodes(parent, tokenizeInline(String(text || "")), doc);
}

function buildListElement(blk, doc) {
  const list = doc.createElement(blk.type);
  list.className = "md-list";
  if (blk.type === "ol" && blk.start && blk.start !== 1) {
    list.start = blk.start;
  }
  for (const rawItem of blk.items) {
    const item = typeof rawItem === "string" ? { text: rawItem } : rawItem;
    const li = doc.createElement("li");
    if (item.task === "checked" || item.task === "unchecked") {
      li.className = "md-task-item";
      const cb = doc.createElement("input");
      cb.type = "checkbox";
      cb.className = "md-task-checkbox";
      cb.disabled = true;
      cb.setAttribute("disabled", "");
      cb.checked = item.task === "checked";
      if (cb.checked) cb.setAttribute("checked", "");
      const labelSpan = doc.createElement("span");
      labelSpan.className = "md-task-label";
      appendInlineNodes(labelSpan, item.text, doc);
      li.append(cb, labelSpan);
    } else {
      appendInlineNodes(li, item.text, doc);
    }
    if (Array.isArray(item.children) && item.children.length > 0) {
      for (const subList of item.children) {
        li.appendChild(buildListElement(subList, doc));
      }
    }
    list.appendChild(li);
  }
  return list;
}

function blockSignature(blk) {
  return JSON.stringify(blk);
}

function buildBlockElement(blk, doc) {
  if (blk.type === "heading") {
    const lvl = Math.min(6, Math.max(1, blk.level));
    const h = doc.createElement(`h${lvl}`);
    h.className = `md-h md-h${lvl}`;
    appendInlineNodes(h, blk.text, doc);
    return h;
  }
  if (blk.type === "hr") {
    const hr = doc.createElement("hr");
    hr.className = "md-hr";
    return hr;
  }
  if (blk.type === "paragraph") {
    const p = doc.createElement("p");
    p.className = "md-p";
    appendInlineNodes(p, blk.text, doc);
    return p;
  }
  if (blk.type === "blockquote") {
    const bq = doc.createElement("blockquote");
    bq.className = "md-quote";
    appendInlineNodes(bq, blk.text, doc);
    return bq;
  }
  if (blk.type === "ul" || blk.type === "ol") {
    return buildListElement(blk, doc);
  }
  if (blk.type === "code") {
    const wrap = doc.createElement("div");
    wrap.className = "md-code-block";

    const bar = doc.createElement("div");
    bar.className = "md-code-bar";
    const lang = doc.createElement("span");
    lang.className = "md-code-lang";
    lang.textContent = blk.lang || "text";
    const copyBtn = doc.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "md-code-copy";
    copyBtn.textContent = "Copy";

    const pre = doc.createElement("pre");
    const code = doc.createElement("code");
    code.textContent = blk.code;
    pre.appendChild(code);

    const meta = { type: "code", lang: blk.lang || "", codeEl: code, codeText: blk.code };
    blockMetaMap.set(wrap, meta);

    copyBtn.addEventListener("click", async () => {
      const ok = await copyTextWithFallback(meta.codeText);
      copyBtn.textContent = ok ? "Copied" : "Copy failed";
      setTimeout(() => {
        copyBtn.textContent = "Copy";
      }, ok ? 1200 : 1800);
    });
    bar.append(lang, copyBtn);

    wrap.append(bar, pre);
    return wrap;
  }
  if (blk.type === "table") {
    const scroll = doc.createElement("div");
    scroll.className = "md-table-wrap";
    const table = doc.createElement("table");
    table.className = "md-table";

    const colCount = Math.max(
      blk.headers.length,
      ...blk.rows.map((r) => (Array.isArray(r) ? r.length : 0))
    );
    const alignments = Array.isArray(blk.alignments) ? blk.alignments : [];

    const bar = doc.createElement("div");
    bar.className = "md-table-bar";
    const copyCsvBtn = doc.createElement("button");
    copyCsvBtn.type = "button";
    copyCsvBtn.className = "md-table-copy";
    copyCsvBtn.textContent = "Copy CSV";
    const csvText = formatTableCsv(blk.headers, blk.rows, colCount);
    copyCsvBtn.addEventListener("click", async () => {
      const ok = await copyTextWithFallback(csvText);
      copyCsvBtn.textContent = ok ? "Copied CSV" : "Copy failed";
      setTimeout(() => {
        copyCsvBtn.textContent = "Copy CSV";
      }, ok ? 1200 : 1800);
    });
    bar.appendChild(copyCsvBtn);

    const thead = doc.createElement("thead");
    const headTr = doc.createElement("tr");
    for (let ci = 0; ci < colCount; ci += 1) {
      const th = doc.createElement("th");
      const align = alignments[ci] || null;
      if (align) {
        th.style.textAlign = align;
        th.setAttribute("data-align", align);
      }
      appendInlineNodes(th, blk.headers[ci] || "", doc);
      headTr.appendChild(th);
    }
    thead.appendChild(headTr);

    const tbody = doc.createElement("tbody");
    for (const r of blk.rows) {
      const tr = doc.createElement("tr");
      for (let ci = 0; ci < colCount; ci += 1) {
        const td = doc.createElement("td");
        const align = alignments[ci] || null;
        if (align) {
          td.style.textAlign = align;
          td.setAttribute("data-align", align);
        }
        appendInlineNodes(td, r[ci] || "", doc);
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
    }
    table.append(thead, tbody);
    scroll.append(bar, table);
    return scroll;
  }
  const fallback = doc.createElement("p");
  fallback.className = "md-p";
  fallback.textContent = String(blk.text || "");
  return fallback;
}

const streamRenderCache = new WeakMap();

/**
 * Render Markdown safely into a container DOM element using strictly DOM APIs.
 * Reconciles top-level blocks incrementally via WeakMap signatures, skips re-parsing
 * finalized streaming prefix blocks when only the trailing block changes, and patches
 * streaming code blocks in place so selection and scroll position are preserved!
 */
export function renderMarkdownInto(container, markdown) {
  const doc = container.ownerDocument || document;
  const normalized = String(markdown || "").replace(/\r\n/g, "\n");
  const existing = container.children;
  const cached = streamRenderCache.get(container);

  if (
    cached &&
    cached.raw === normalized &&
    existing.length === cached.totalBlocks &&
    (cached.totalBlocks === 0 || existing[cached.totalBlocks - 1] === cached.lastEl)
  ) {
    return;
  }

  let baseBlockIdx = 0;
  let baseTextOffset = 0;
  if (
    cached &&
    cached.frozenBlockCount > 0 &&
    cached.frozenPrefix.length > 0 &&
    normalized.startsWith(cached.frozenPrefix) &&
    existing.length >= cached.frozenBlockCount &&
    existing[cached.frozenBlockCount - 1] === cached.lastFrozenEl
  ) {
    baseBlockIdx = cached.frozenBlockCount;
    baseTextOffset = cached.frozenPrefix.length;
  }

  const sliceText = baseTextOffset > 0 ? normalized.slice(baseTextOffset) : normalized;
  const { blocks, startOffsets } = parseMarkdownBlocksWithSpans(sliceText);
  const totalBlocks = baseBlockIdx + blocks.length;

  let localIdx = 0;
  while (localIdx < blocks.length && baseBlockIdx + localIdx < existing.length) {
    const blk = blocks[localIdx];
    const sig = blockSignature(blk);
    const curEl = existing[baseBlockIdx + localIdx];
    if (blockSigMap.get(curEl) === sig) {
      localIdx += 1;
      continue;
    }
    // In-place patch for streaming fenced code blocks (preserves selection & scrollLeft!)
    if (blk.type === "code") {
      const meta = blockMetaMap.get(curEl);
      if (meta && meta.type === "code" && meta.lang === (blk.lang || "")) {
        meta.codeText = blk.code;
        meta.codeEl.textContent = blk.code;
        blockSigMap.set(curEl, sig);
        localIdx += 1;
        continue;
      }
    }
    const nextEl = buildBlockElement(blk, doc);
    blockSigMap.set(nextEl, sig);
    container.replaceChild(nextEl, curEl);
    localIdx += 1;
  }

  while (existing.length > totalBlocks) {
    container.removeChild(container.lastElementChild);
  }

  if (localIdx < blocks.length) {
    const frag = doc.createDocumentFragment();
    for (; localIdx < blocks.length; localIdx += 1) {
      const el = buildBlockElement(blocks[localIdx], doc);
      blockSigMap.set(el, blockSignature(blocks[localIdx]));
      frag.appendChild(el);
    }
    container.appendChild(frag);
  }

  let nextFrozenBlockCount = baseBlockIdx;
  let nextFrozenPrefix = baseTextOffset > 0 ? normalized.slice(0, baseTextOffset) : "";
  if (blocks.length > 1) {
    const lastStartRel = startOffsets[blocks.length - 1];
    nextFrozenBlockCount = baseBlockIdx + blocks.length - 1;
    nextFrozenPrefix = normalized.slice(0, baseTextOffset + lastStartRel);
  }
  streamRenderCache.set(container, {
    raw: normalized,
    totalBlocks,
    lastEl: totalBlocks > 0 ? existing[totalBlocks - 1] : null,
    frozenBlockCount: nextFrozenBlockCount,
    frozenPrefix: nextFrozenPrefix,
    lastFrozenEl: nextFrozenBlockCount > 0 ? existing[nextFrozenBlockCount - 1] : null,
  });
}
