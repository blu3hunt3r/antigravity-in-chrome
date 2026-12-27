/**
 * Enterprise Chrome MV3 managed storage policy loader, watcher, and ReDoS-safe URL matcher.
 *
 * Reads administrator-deployed policies from `chrome.storage.managed` (declared via
 * `manifest.json` -> `storage.managed_schema: "managed_schema.json"`). Gracefully degrades
 * to an inactive default object when unmanaged or running in Node tests.
 */

const MAX_PATTERN_COUNT = 2000;
const MAX_PATTERN_LENGTH = 512;
const MAX_URL_LENGTH = 8192;

export const DEFAULT_MANAGED_POLICY = Object.freeze({
  active: false,
  blocked_url_patterns: Object.freeze([]),
  allowed_url_patterns: Object.freeze([]),
  strict_site_check_enabled: false,
  disable_evaluate_js: false,
  disable_webmcp: false,
  disable_code_mode: false,
  idle_group_cleanup_minutes: null,
});

function normalizePatternList(rawList) {
  if (!Array.isArray(rawList)) return [];
  const seen = new Set();
  const out = [];
  for (const item of rawList) {
    if (typeof item !== "string") continue;
    const trimmed = item.trim();
    if (!trimmed || trimmed.length > MAX_PATTERN_LENGTH || /[\x00-\x1f\x7f]/.test(trimmed)) {
      continue;
    }
    const key = trimmed.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(trimmed);
    if (out.length >= MAX_PATTERN_COUNT) break;
  }
  return out;
}

function normalizeIdleMinutes(rawVal) {
  if (rawVal === undefined || rawVal === null || rawVal === "") return null;
  if (typeof rawVal === "boolean") return null;
  const n = Number(rawVal);
  if (!Number.isFinite(n)) return null;
  return Math.min(1440, Math.max(0, Math.floor(n)));
}

/**
 * Normalize raw `chrome.storage.managed` or already-normalized snake_case policy objects.
 */
export function normalizeManagedPolicy(raw) {
  if (!raw || typeof raw !== "object" || raw.active === false) {
    return {
      active: false,
      blocked_url_patterns: [],
      allowed_url_patterns: [],
      strict_site_check_enabled: false,
      disable_evaluate_js: false,
      disable_webmcp: false,
      disable_code_mode: false,
      idle_group_cleanup_minutes: null,
    };
  }

  const blocked = normalizePatternList(raw.blockedUrlPatterns ?? raw.blocked_url_patterns);
  const allowed = normalizePatternList(raw.allowedUrlPatterns ?? raw.allowed_url_patterns);
  const strictSiteCheck = Boolean(raw.strictSiteCheckEnabled ?? raw.strict_site_check_enabled);
  const disableEvaluateJs = Boolean(raw.disableEvaluateJs ?? raw.disable_evaluate_js);
  const disableWebMcp = Boolean(raw.disableWebMcp ?? raw.disable_webmcp);
  const disableCodeMode = Boolean(raw.disableCodeMode ?? raw.disable_code_mode);
  const idleMinutes = normalizeIdleMinutes(
    raw.idleGroupCleanupMinutes !== undefined
      ? raw.idleGroupCleanupMinutes
      : raw.idle_group_cleanup_minutes
  );

  const hasConfiguredPolicy =
    blocked.length > 0 ||
    allowed.length > 0 ||
    strictSiteCheck ||
    disableEvaluateJs ||
    disableWebMcp ||
    disableCodeMode ||
    idleMinutes !== null;

  const active = Boolean(hasConfiguredPolicy || raw.active === true);

  return {
    active,
    blocked_url_patterns: blocked,
    allowed_url_patterns: allowed,
    strict_site_check_enabled: strictSiteCheck,
    disable_evaluate_js: disableEvaluateJs,
    disable_webmcp: disableWebMcp,
    disable_code_mode: disableCodeMode,
    idle_group_cleanup_minutes: idleMinutes,
  };
}

/**
 * Linear two-pointer `*` glob matcher — zero RegExp, strictly immune to ReDoS.
 */
function globMatch(text, pattern) {
  // Collapse consecutive `*` runs so matching stays fast even on adversarial inputs.
  let pat = "";
  let prevStar = false;
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i];
    if (ch === "*") {
      if (!prevStar) pat += "*";
      prevStar = true;
    } else {
      pat += ch;
      prevStar = false;
    }
  }

  let s = 0;
  let p = 0;
  let starIdx = -1;
  let matchIdx = 0;
  while (s < text.length) {
    if (p < pat.length && pat[p] === text[s]) {
      s += 1;
      p += 1;
    } else if (p < pat.length && pat[p] === "*") {
      starIdx = p;
      matchIdx = s;
      p += 1;
    } else if (starIdx !== -1) {
      p = starIdx + 1;
      matchIdx += 1;
      s = matchIdx;
    } else {
      return false;
    }
  }
  while (p < pat.length && pat[p] === "*") {
    p += 1;
  }
  return p === pat.length;
}

function safeDecodeComponent(str) {
  if (!str) return "";
  // Decode valid percent-encoded UTF-8 sequences token-by-token so a malformed `%ZZ`
  // sequence can NEVER abort decoding valid `%61` tokens elsewhere in the path/query.
  return String(str).replace(/(?:%[0-9a-fA-F]{2})+/g, (seq) => {
    try {
      return decodeURIComponent(seq);
    } catch {
      return seq.replace(/%[0-9a-fA-F]{2}/g, (tok) => {
        const code = parseInt(tok.slice(1), 16);
        return Number.isFinite(code) && code >= 0x20 && code <= 0x7e
          ? String.fromCharCode(code)
          : tok;
      });
    }
  });
}

function normalizeUrlPath(rawPath) {
  const decoded = safeDecodeComponent(String(rawPath || "/")).replace(/\\/g, "/");
  const hadTrailingSlash = decoded.length > 1 && decoded.endsWith("/");
  const out = [];
  for (const seg of decoded.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      out.pop();
      continue;
    }
    out.push(seg);
  }
  const joined = "/" + out.join("/");
  return (hadTrailingSlash && joined !== "/" ? joined + "/" : joined).toLowerCase();
}

function isIpLiteralHost(h) {
  return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(h) || h.includes(":");
}

function canonicalizeHost(rawHost) {
  let h = String(rawHost || "").trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (!h || h.includes("*")) return h;
  if (h.includes(":")) {
    try {
      const parsed = new URL(`http://[${h}]/`);
      h = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
    } catch {
      // Keep raw IPv6 string if unparseable
    }
    const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(h);
    if (mappedHex) {
      const hi = parseInt(mappedHex[1], 16);
      const lo = parseInt(mappedHex[2], 16);
      return `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
    }
    const mappedDot = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(h);
    if (mappedDot) {
      return mappedDot[1];
    }
    return h;
  }
  try {
    const parsed = new URL(`http://${h}/`);
    return parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  } catch {
    return h;
  }
}

function parseAuthority(rawAuthority) {
  const auth = String(rawAuthority || "").trim().toLowerCase();
  if (!auth) return { host: "", port: "" };
  // Bracketed IPv6 literal: [::1] or [::1]:8443 or [::ffff:10.0.0.1]
  if (auth.startsWith("[")) {
    const closeIdx = auth.indexOf("]");
    if (closeIdx < 0) return { host: "", port: "" };
    const host = canonicalizeHost(auth.slice(1, closeIdx));
    const rest = auth.slice(closeIdx + 1);
    const port = rest.startsWith(":") ? rest.slice(1) : "";
    return { host, port };
  }
  const colonIdx = auth.lastIndexOf(":");
  if (colonIdx > 0 && auth.indexOf(":") === colonIdx) {
    return {
      host: canonicalizeHost(auth.slice(0, colonIdx)),
      port: auth.slice(colonIdx + 1),
    };
  }
  return { host: canonicalizeHost(auth), port: "" };
}

function matchHostGlob(host, patHost) {
  if (!host || !patHost) return false;
  if (patHost === "*") return true;
  if (patHost.startsWith("*.")) {
    const base = patHost.slice(2);
    if (!base) return false;
    if (!base.includes("*")) {
      return host === base || host.endsWith("." + base);
    }
    if (globMatch(host, base)) return true;
  }
  return globMatch(host, patHost);
}

function matchPathAndQuery(normPath, normSearch, rawPatPath, rawPatQuery) {
  if (rawPatPath && rawPatPath !== "/" && rawPatPath !== "/*") {
    const patPath = safeDecodeComponent(rawPatPath).replace(/\\/g, "/").replace(/\/+/g, "/").toLowerCase();
    if (patPath.includes("*")) {
      let matched = globMatch(normPath, patPath);
      // Match exact `/admin` against `/admin/*` (and `/*/admin` against `/*/admin/*`)
      if (!matched && patPath.length > 2 && patPath.endsWith("/*")) {
        const prefix = patPath.slice(0, -2);
        if (prefix && globMatch(normPath, prefix)) {
          matched = true;
        }
      }
      if (!matched) return false;
    } else {
      const cleanPat = patPath.length > 1 && patPath.endsWith("/") ? patPath.slice(0, -1) : patPath;
      if (normPath !== cleanPat && !normPath.startsWith(cleanPat + "/")) {
        return false;
      }
    }
  }
  if (rawPatQuery) {
    const patQuery = safeDecodeComponent(rawPatQuery).toLowerCase();
    if (patQuery.includes("*")) {
      if (!globMatch(normSearch, patQuery)) return false;
    } else if (normSearch !== patQuery) {
      return false;
    }
  }
  return true;
}

/**
 * Match a URL against an enterprise managed policy pattern.
 *
 * Supported pattern forms (case-insensitive, ReDoS-safe):
 * - Bare domain: `evil.com` (matches `evil.com` and subdomains like `sub.evil.com`, any scheme/path)
 * - Subdomain wildcard: `*.evil.com` (matches `sub.evil.com`, `a.b.evil.com`, and apex `evil.com`)
 * - Exact origin: `https://app.example.com` or `https://app.example.com:8443` (exact scheme, host, port)
 * - Scheme/host/path globs: `https://*.corp.internal/admin/*`, `*://*.example.com/secret/*`
 */
export function matchesEnterpriseUrlPattern(rawUrl, pattern) {
  if (typeof rawUrl !== "string" || typeof pattern !== "string") return false;
  const trimmedUrl = rawUrl.trim();
  const trimmedPat = pattern.trim();
  if (
    !trimmedUrl ||
    !trimmedPat ||
    trimmedUrl.length > MAX_URL_LENGTH ||
    trimmedPat.length > MAX_PATTERN_LENGTH ||
    /[\x00-\x1f\x7f]/.test(trimmedUrl) ||
    /[\x00-\x1f\x7f]/.test(trimmedPat)
  ) {
    return false;
  }

  let u;
  try {
    u = new URL(trimmedUrl);
  } catch {
    return false;
  }
  const scheme = u.protocol.toLowerCase();
  if (scheme !== "http:" && scheme !== "https:") return false;
  const schemeName = scheme.slice(0, -1);
  const host = canonicalizeHost(u.hostname);
  if (!host) return false;
  const defaultPort = scheme === "https:" ? "443" : "80";
  const effectivePort = u.port || defaultPort;
  const normPath = normalizeUrlPath(u.pathname || "/");
  const normSearch = safeDecodeComponent(u.search || "").toLowerCase();

  const pat = trimmedPat.toLowerCase();
  if (pat === "*" || pat === "*://*" || pat === "*://*/*") return true;

  const schemeSep = pat.indexOf("://");
  const hasScheme = schemeSep >= 0;
  let patScheme = "*";
  let rest = pat;
  if (hasScheme) {
    patScheme = pat.slice(0, schemeSep);
    rest = pat.slice(schemeSep + 3);
    if (!patScheme || !rest) return false;
    if (patScheme !== "*" && patScheme !== schemeName) return false;
  }

  // Strip fragment from pattern
  const hashIdx = rest.indexOf("#");
  if (hashIdx >= 0) rest = rest.slice(0, hashIdx);

  // Split authority from path and query
  const pathStart = rest.search(/[/?]/);
  const rawAuthority = pathStart >= 0 ? rest.slice(0, pathStart) : rest;
  const pathAndQuery = pathStart >= 0 ? rest.slice(pathStart) : "";
  const qIdx = pathAndQuery.indexOf("?");
  const rawPatPath = qIdx >= 0 ? pathAndQuery.slice(0, qIdx) : pathAndQuery;
  const rawPatQuery = qIdx >= 0 ? pathAndQuery.slice(qIdx) : "";

  const { host: patHost, port: patPort } = parseAuthority(rawAuthority);
  if (!patHost) return false;

  if (patHost.includes("*")) {
    if (!matchHostGlob(host, patHost)) return false;
  } else if (hasScheme) {
    // Explicit scheme without wildcard host (e.g. `https://app.example.com` or `https://app.example.com/admin/*`)
    if (host !== patHost) return false;
  } else if (isIpLiteralHost(patHost)) {
    if (host !== patHost) return false;
  } else {
    // Bare domain (`evil.com` or `evil.com/admin/*`) matches apex and subdomains, never `notevil.com`
    if (host !== patHost && !host.endsWith("." + patHost)) return false;
  }

  if (patPort) {
    if (patPort !== "*" && patPort !== effectivePort) return false;
  } else if (
    hasScheme &&
    patScheme !== "*" &&
    !patHost.includes("*") &&
    (!rawPatPath || rawPatPath === "/") &&
    !rawPatQuery
  ) {
    // Exact origin match (e.g. `https://app.example.com`): enforce default port for the declared scheme.
    const expectedDefaultPort = patScheme === "https" ? "443" : patScheme === "http" ? "80" : "";
    if (expectedDefaultPort && effectivePort !== expectedDefaultPort) return false;
  }

  return matchPathAndQuery(normPath, normSearch, rawPatPath, rawPatQuery);
}

/**
 * Safely read and normalize `chrome.storage.managed`.
 * Returns `{ active: false, ... }` when unmanaged, unavailable, or in Node tests.
 */
export async function loadManagedPolicy() {
  if (typeof chrome === "undefined" || typeof chrome.storage?.managed?.get !== "function") {
    return normalizeManagedPolicy(null);
  }
  try {
    const raw = await new Promise((resolve) => {
      let settled = false;
      const done = (val) => {
        if (settled) return;
        settled = true;
        resolve(val);
      };
      try {
        const maybePromise = chrome.storage.managed.get(null, (items) => {
          if (chrome.runtime?.lastError) {
            done(null);
            return;
          }
          done(items ?? null);
        });
        if (maybePromise && typeof maybePromise.then === "function") {
          maybePromise.then(
            (items) => done(items ?? null),
            () => done(null)
          );
        }
      } catch {
        done(null);
      }
    });
    return normalizeManagedPolicy(raw);
  } catch {
    return normalizeManagedPolicy(null);
  }
}

/**
 * Subscribe to `chrome.storage.onChanged` for `areaName === "managed"`.
 * Returns an unsubscribe function.
 */
export function watchManagedPolicy(onChange) {
  if (
    typeof onChange !== "function" ||
    typeof chrome === "undefined" ||
    typeof chrome.storage?.onChanged?.addListener !== "function"
  ) {
    return () => {};
  }

  const listener = async (changes, areaName) => {
    if (areaName !== "managed") return;
    let next;
    if (typeof chrome.storage?.managed?.get === "function") {
      next = await loadManagedPolicy();
    } else {
      const merged = {};
      for (const [k, delta] of Object.entries(changes || {})) {
        if (delta && "newValue" in delta && delta.newValue !== undefined) {
          merged[k] = delta.newValue;
        }
      }
      next = normalizeManagedPolicy(merged);
    }
    try {
      onChange(next, changes);
    } catch {}
  };

  try {
    chrome.storage.onChanged.addListener(listener);
  } catch {
    return () => {};
  }

  return () => {
    try {
      chrome.storage?.onChanged?.removeListener?.(listener);
    } catch {}
  };
}

/**
 * Build the wire-safe managed policy payload synced to Hub (`managed_policy_sync.managed`).
 */
export function buildManagedPolicySyncPayload(managed) {
  const norm = normalizeManagedPolicy(managed);
  return {
    active: Boolean(norm.active),
    blocked_url_patterns: [...norm.blocked_url_patterns],
    allowed_url_patterns: [...norm.allowed_url_patterns],
    strict_site_check_enabled: Boolean(norm.strict_site_check_enabled),
    disable_evaluate_js: Boolean(norm.disable_evaluate_js),
    disable_webmcp: Boolean(norm.disable_webmcp),
    disable_code_mode: Boolean(norm.disable_code_mode),
    idle_group_cleanup_minutes: norm.idle_group_cleanup_minutes,
  };
}
