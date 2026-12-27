/**
 * Extension-side defense-in-depth security policy and audit manager.
 *
 * Independently enforces blocked schemes, sensitive domains, password-field
 * protection, and JS evaluation opt-in even if the local Hub policy were altered.
 */

import {
  BLOCKED_SCHEMES,
  BLOCKED_UPLOAD_EXTENSIONS,
  BLOCKED_UPLOAD_FILENAMES,
  BLOCKED_UPLOAD_PATH_PARTS,
  DEFAULT_DENIED_DOMAINS,
  DEFAULT_SENSITIVE_DOMAINS,
  READ_ONLY_TOOLS,
  URL_EXEMPT_TOOLS,
} from "../dist/security_constants.js";
import { matchesEnterpriseUrlPattern, normalizeManagedPolicy } from "./managed_policy.js";

export {
  BLOCKED_SCHEMES,
  DEFAULT_DENIED_DOMAINS,
  DEFAULT_SENSITIVE_DOMAINS,
  READ_ONLY_TOOLS,
};

export const RISKY_ACTION_RE =
  /\b(pay|purchase|buy now|checkout|place order|transfer|wire|delete|remove|destroy|terminate|publish|deploy|send|submit|confirm|authorize|grant|oauth|approve|sign in|log in|login|password|token|secret|revoke|disconnect|download|upload|trade|place bet|wager|captcha)\b/i;

const CONFUSABLES_MAP = {
  "\u0430": "a", "\u0410": "A", "\u0435": "e", "\u0415": "E",
  "\u043e": "o", "\u041e": "O", "\u0440": "p", "\u0420": "P",
  "\u0441": "c", "\u0421": "C", "\u0443": "y", "\u0423": "Y",
  "\u0445": "x", "\u0425": "X", "\u0456": "i", "\u0406": "I",
  "\u0458": "j", "\u0408": "J", "\u04bb": "h", "\u041d": "H",
  "\u041c": "M", "\u0422": "T", "\u0412": "B", "\u041a": "K",
  "\u0455": "s", "\u0405": "S", "\u0432": "b", "\u043c": "m",
  "\u03b1": "a", "\u0391": "A", "\u03b5": "e", "\u0395": "E",
  "\u03bf": "o", "\u039f": "O", "\u03c1": "p", "\u03a1": "P",
  "\u03b9": "i", "\u0399": "I", "\u03ba": "k", "\u039a": "K",
  "\u03bd": "v", "\u039d": "N", "\u03c4": "t", "\u03a4": "T",
  "\u03c7": "x", "\u03a7": "X", "\u03c5": "u", "\u03a5": "Y",
  "\u03b2": "b", "\u0392": "B", "\u039c": "M", "\u0397": "H",
};

export function foldConfusables(text) {
  if (!text) return "";
  // Strip zero-width, bidi, soft-hyphen, BMP/SMP variation selectors, and Unicode Tags (U+E0000..E007F)
  let s = String(text).replace(
    /[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]+/gu,
    ""
  );
  s = s.normalize("NFKC");
  let out = "";
  for (const ch of s) {
    out += CONFUSABLES_MAP[ch] || ch;
  }
  return out;
}

export function matchesRiskyAction(text) {
  if (!text) return false;
  return RISKY_ACTION_RE.test(foldConfusables(text));
}

export const SOCIAL_ACCOUNT_HOST_RE = /(?:^|\.)(?:x\.com|twitter\.com)$/i;

export const SOCIAL_WRITE_ACTION_RE =
  /\b(?:post|publish|reply|repost|retweet|quote(?:\s+post|\s+tweet)?|tweet|follow|unfollow|like|unlike|bookmark|direct\s*message|send(?:\s*(?:dm|message))?|block|mute|report|delete\s+(?:post|tweet|reply))\b/i;

const SOCIAL_BENIGN_NAV_RE =
  /^(?:search|explore|home|notifications|profile|messages|grok|lists|communities|bookmarks|premium|more|settings(?:\s+and\s+privacy)?|back|close|cancel|next|previous|show\s+more|view\s+more|search\s+query)$/i;

export function isSocialAccountUrl(rawUrl) {
  const { host, valid } = parseUrlParts(rawUrl);
  if (!valid || !host) return false;
  return SOCIAL_ACCOUNT_HOST_RE.test(host);
}

export function matchesSocialWriteAction(text, url) {
  if (!text || !isSocialAccountUrl(url)) return false;
  const folded = foldConfusables(text).replace(/\s+/g, " ").trim();
  if (!folded) return false;
  if (SOCIAL_BENIGN_NAV_RE.test(folded)) return false;
  return SOCIAL_WRITE_ACTION_RE.test(folded);
}

const BLOCKED_UPLOAD_ROOTS = [
  "/etc",
  "/proc",
  "/sys",
  "/dev",
  "/root",
  "/run",
  "/var/run",
  "/boot",
  "/var/lib",
  "/var/log",
  "/var/db",
  "/var/root",
  "/private/etc",
  "/private/var/run",
  "/private/var/lib",
  "/private/var/log",
  "/private/var/db",
  "/private/var/root",
  "/library/keychains",
  "/library/preferences",
  "/library/application support/com.apple.tcc",
  "/system",
  "/system/volumes/data/private/etc",
  "/system/volumes/data/private/var/log",
  "/system/volumes/data/private/var/run",
  "/system/volumes/data/private/var/lib",
  "/system/volumes/data/private/var/db",
  "/system/volumes/data/private/var/root",
];

const BLOCKED_UPLOAD_HOME_PREFIXES = [
  ".var/app",
  "snap/firefox",
  "snap/chromium",
  "snap/brave",
  "library/application support/google/chrome",
  "library/application support/google/chrome beta",
  "library/application support/google/chrome canary",
  "library/application support/chromium",
  "library/application support/bravesoftware",
  "library/application support/microsoft edge",
  "library/application support/microsoft edge beta",
  "library/application support/microsoft edge dev",
  "library/application support/microsoft edge canary",
  "library/application support/vivaldi",
  "library/application support/com.operasoftware.opera",
  "library/application support/firefox",
  "library/application support/arc",
  "library/application support/orion",
  "library/application support/zen",
  "library/application support/1password",
  "library/application support/bitwarden",
  "library/application support/slack",
  "library/application support/discord",
  "library/application support/signal",
  "library/application support/telegram desktop",
  "library/application support/code",
  "library/application support/cursor",
  "library/application support/addressbook",
  "library/application support/com.apple.tcc",
  "library/safari",
  "library/cookies",
  "library/keychains",
  "library/messages",
  "library/mail",
  "library/group containers",
  "library/containers",
  "library/httpstorages",
  "library/webkit",
  "library/accounts",
  "library/preferences",
  "library/calendars",
  "library/contacts",
  "appdata/local/google/chrome",
  "appdata/local/google/chrome beta",
  "appdata/local/google/chrome canary",
  "appdata/local/google/chrome sxs",
  "appdata/local/chromium",
  "appdata/local/bravesoftware",
  "appdata/local/microsoft/edge",
  "appdata/local/microsoft/edge beta",
  "appdata/local/microsoft/edge dev",
  "appdata/local/microsoft/edge canary",
  "appdata/local/vivaldi",
  "appdata/local/1password",
  "appdata/local/bitwarden",
  "appdata/local/microsoft/credentials",
  "appdata/local/microsoft/vault",
  "appdata/roaming/mozilla",
  "appdata/roaming/opera software",
  "appdata/roaming/1password",
  "appdata/roaming/bitwarden",
  "appdata/roaming/slack",
  "appdata/roaming/discord",
  "appdata/roaming/signal",
  "appdata/roaming/code",
  "appdata/roaming/cursor",
  "appdata/roaming/microsoft/credentials",
  "appdata/roaming/microsoft/protect",
];

const BLOCKED_UPLOAD_PARTS = new Set([
  ...BLOCKED_UPLOAD_PATH_PARTS,
  ...BLOCKED_UPLOAD_FILENAMES,
]);

const BLOCKED_UPLOAD_EXTS = [...BLOCKED_UPLOAD_EXTENSIONS];

export function validateUploadFilePaths(filePaths) {
  if (!Array.isArray(filePaths) || filePaths.length === 0) {
    return { allowed: false, reason: "No file paths provided" };
  }
  for (const raw of filePaths) {
    if (typeof raw !== "string" || !raw.trim() || raw.includes("\0")) {
      return { allowed: false, reason: "Invalid or empty upload file path" };
    }
    // Normalize NFC, collapse repeated slashes and remove `/./` segments so `//etc/passwd` & `/./etc/passwd` never bypass!
    let norm = raw.trim().normalize("NFC").replace(/\\/g, "/").replace(/\/+/g, "/");
    while (norm.includes("/./")) {
      norm = norm.replace(/\/\.\//g, "/");
    }
    if (norm.startsWith("./")) norm = norm.slice(2);
    const rawLow = norm.toLowerCase();
    // Strip macOS APFS Data volume firmlink prefix so `/System/Volumes/Data/Users/.../Library/...`
    // and `/System/Volumes/Data/etc/...` match the exact same sensitive root & home-prefix guards.
    const low = rawLow.startsWith("/system/volumes/data/")
      ? rawLow.slice("/system/volumes/data".length)
      : rawLow;
    const parts = low.split("/").filter(Boolean);
    if (parts.includes("..")) {
      return { allowed: false, reason: "Parent directory traversal in upload path is blocked" };
    }
    for (const root of BLOCKED_UPLOAD_ROOTS) {
      if (low === root || low.startsWith(root + "/")) {
        return { allowed: false, reason: `Extension policy blocked sensitive system path: ${raw}` };
      }
    }
    // Block sensitive Windows system roots (C:\Windows\... and DPAPI/crypto machine keys)
    if (
      /^[a-z]:\/(?:windows|programdata\/microsoft\/crypto)(?:\/|$)/.test(low)
    ) {
      return { allowed: false, reason: `Extension policy blocked sensitive system path: ${raw}` };
    }
    for (let i = 0; i < parts.length; i += 1) {
      const part = parts[i];
      if (part === ".git" && parts[i + 1] === "config") {
        return {
          allowed: false,
          reason: "Extension policy blocked sensitive credential/config file: .git/config",
        };
      }
      if (
        BLOCKED_UPLOAD_PARTS.has(part) ||
        part.startsWith(".env") ||
        part.startsWith("kubeconfig.") ||
        BLOCKED_UPLOAD_EXTS.some((ext) => part.endsWith(ext))
      ) {
        return {
          allowed: false,
          reason: `Extension policy blocked sensitive credential/config file: ${part}`,
        };
      }
    }
    // Match sensitive macOS/Linux/Windows user-home prefixes (~/..., /users/<any>/..., /home/<any>/..., C:\Users\<any>\...)
    let userRel = "";
    if (low.startsWith("~/")) {
      userRel = low.slice(2);
    } else if ((parts[0] === "users" || parts[0] === "home") && parts.length >= 3) {
      userRel = parts.slice(2).join("/");
    } else if (/^[a-z]:$/.test(parts[0] || "") && parts[1] === "users" && parts.length >= 4) {
      userRel = parts.slice(3).join("/");
    }
    if (
      userRel &&
      BLOCKED_UPLOAD_HOME_PREFIXES.some((prefix) => userRel === prefix || userRel.startsWith(prefix + "/"))
    ) {
      return {
        allowed: false,
        reason: `Extension policy blocked sensitive browser profile/keychain path: ${raw}`,
      };
    }
  }
  return { allowed: true, reason: "OK" };
}

function parseLegacyIpv4Number(part) {
  if (!part) return null;
  if (/^0x[0-9a-f]+$/i.test(part)) {
    const n = Number.parseInt(part, 16);
    return Number.isSafeInteger(n) ? n : null;
  }
  if (/^0[0-7]+$/.test(part)) {
    const n = Number.parseInt(part, 8);
    return Number.isSafeInteger(n) ? n : null;
  }
  if (/^(?:0|[1-9][0-9]*)$/.test(part)) {
    const n = Number.parseInt(part, 10);
    return Number.isSafeInteger(n) ? n : null;
  }
  return null;
}

function canonicalizeLegacyIpv4Host(h) {
  if (!h || h.includes(":")) return null;
  const parts = h.split(".");
  if (parts.length < 1 || parts.length > 4 || parts.some((p) => !p)) return null;
  const vals = [];
  for (const p of parts) {
    const n = parseLegacyIpv4Number(p);
    if (n === null) return null;
    vals.push(n);
  }
  let ipInt = -1;
  if (vals.length === 1) {
    if (vals[0] >= 0 && vals[0] <= 0xffffffff) ipInt = vals[0];
  } else if (vals.length === 2) {
    if (vals[0] >= 0 && vals[0] <= 0xff && vals[1] >= 0 && vals[1] <= 0xffffff) {
      ipInt = vals[0] * 0x1000000 + vals[1];
    }
  } else if (vals.length === 3) {
    if (
      vals[0] >= 0 && vals[0] <= 0xff &&
      vals[1] >= 0 && vals[1] <= 0xff &&
      vals[2] >= 0 && vals[2] <= 0xffff
    ) {
      ipInt = vals[0] * 0x1000000 + vals[1] * 0x10000 + vals[2];
    }
  } else if (vals.length === 4) {
    if (vals.every((v) => v >= 0 && v <= 0xff)) {
      ipInt = vals[0] * 0x1000000 + vals[1] * 0x10000 + vals[2] * 0x100 + vals[3];
    }
  }
  if (ipInt < 0 || ipInt > 0xffffffff) return null;
  return `${(ipInt >>> 24) & 255}.${(ipInt >>> 16) & 255}.${(ipInt >>> 8) & 255}.${ipInt & 255}`;
}

function parseIpv4Octets(str) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(str);
  if (!m) return null;
  const nums = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return nums;
}

/**
 * Parse any valid 128-bit IPv6 literal (compressed `::`, expanded `0:0:0:0:0:0:0:1`,
 * IPv4-embedded `0:0:0:0:0:ffff:127.0.0.1`, NAT64 `64:ff9b::169.254.169.254`) into 8 16-bit words.
 */
function parseIpv6ToWords(raw) {
  if (!raw || !raw.includes(":")) return null;
  let addr = raw;
  // Convert trailing embedded dotted-quad IPv4 into two 16-bit hex words.
  const lastColon = addr.lastIndexOf(":");
  const tail = addr.slice(lastColon + 1);
  if (tail.includes(".")) {
    const octets = parseIpv4Octets(tail);
    if (!octets) return null;
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const dblIdx = addr.indexOf("::");
  if (dblIdx !== -1 && addr.indexOf("::", dblIdx + 2) !== -1) {
    return null; // Multiple `::` compressions are invalid
  }

  let leftParts = [];
  let rightParts = [];
  if (dblIdx !== -1) {
    const leftRaw = addr.slice(0, dblIdx);
    const rightRaw = addr.slice(dblIdx + 2);
    leftParts = leftRaw ? leftRaw.split(":") : [];
    rightParts = rightRaw ? rightRaw.split(":") : [];
    if (leftParts.length + rightParts.length > 7) return null;
  } else {
    leftParts = addr.split(":");
    if (leftParts.length !== 8) return null;
  }

  const parseHextet = (part) => {
    if (!/^[0-9a-f]{1,4}$/i.test(part)) return -1;
    return parseInt(part, 16);
  };

  const words = new Uint16Array(8);
  let pos = 0;
  for (const p of leftParts) {
    const v = parseHextet(p);
    if (v < 0) return null;
    words[pos++] = v;
  }
  if (dblIdx !== -1) {
    const zeroCount = 8 - leftParts.length - rightParts.length;
    pos += zeroCount;
    for (const p of rightParts) {
      const v = parseHextet(p);
      if (v < 0) return null;
      words[pos++] = v;
    }
  }
  return pos === 8 ? words : null;
}

function wordsToIpv4(w6, w7) {
  return `${(w6 >> 8) & 255}.${w6 & 255}.${(w7 >> 8) & 255}.${w7 & 255}`;
}

function formatCanonicalIpv6(words) {
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i += 1) {
    if (words[i] === 0) {
      if (curStart === -1) {
        curStart = i;
        curLen = 1;
      } else {
        curLen += 1;
      }
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) bestStart = -1;
  const parts = [];
  for (let i = 0; i < 8; i += 1) {
    if (i === bestStart) {
      parts.push("");
      if (i === 0) parts.push("");
      i += bestLen - 1;
      if (i === 7) parts.push("");
    } else {
      parts.push(words[i].toString(16));
    }
  }
  return parts.join(":");
}

function canonicalizeIpv6Host(h) {
  const words = parseIpv6ToWords(h);
  if (!words) return null;
  const allZeroPrefix5 =
    words[0] === 0 && words[1] === 0 && words[2] === 0 && words[3] === 0 && words[4] === 0;
  // IPv4-mapped IPv6 (::ffff:0:0/96) — covers expanded `0:0:0:0:0:ffff:127.0.0.1` & hex forms
  if (allZeroPrefix5 && words[5] === 0xffff) {
    return wordsToIpv4(words[6], words[7]);
  }
  // NAT64 well-known prefix (64:ff9b::/96) & full local-use NAT64 (64:ff9b:1::/48)
  if (
    words[0] === 0x0064 &&
    words[1] === 0xff9b &&
    ((words[2] === 0 && words[3] === 0 && words[4] === 0 && words[5] === 0) ||
      words[2] === 0x0001)
  ) {
    return wordsToIpv4(words[6], words[7]);
  }
  // RFC 3056 6to4 IPv6 (2002::/16) — embedded IPv4 is in words[1] & words[2]
  if (words[0] === 0x2002) {
    return wordsToIpv4(words[1], words[2]);
  }
  // Deprecated IPv4-compatible IPv6 (::a.b.c.d where not :: or ::1)
  if (allZeroPrefix5 && words[5] === 0 && (words[6] !== 0 || words[7] > 1)) {
    return wordsToIpv4(words[6], words[7]);
  }
  return formatCanonicalIpv6(words);
}

function unwrapCanonicalHost(rawHost) {
  let h = String(rawHost || "").trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  // Strip IPv6 %scope zone IDs (e.g. fe80::1%en0, fd00:ec2::254%en0)
  if (h.includes(":") && h.includes("%")) {
    h = h.split("%", 1)[0];
  }
  if (h.includes(":")) {
    const canonical = canonicalizeIpv6Host(h);
    if (canonical) return canonical;
  } else {
    const canonicalV4 = canonicalizeLegacyIpv4Host(h);
    if (canonicalV4) return canonicalV4;
  }
  return h;
}

export function isBlockedIpHost(host) {
  const h = unwrapCanonicalHost(host);
  if (!h) return null;
  if (
    h === "169.254.169.254" ||
    h === "169.254.170.2" ||
    h === "100.100.100.200" ||
    h === "192.0.0.192" ||
    h === "fd00:ec2::254"
  ) {
    return `Cloud metadata IP ${h} is blocked by extension security policy`;
  }
  if (/^169\.254\.\d{1,3}\.\d{1,3}$/.test(h) || /^fe[89ab][0-9a-f]:/i.test(h)) {
    return `Link-local IP ${h} is blocked by extension security policy`;
  }
  if (h === "::" || /^0\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h)) {
    return `Unspecified/zero-network IP ${h} is blocked by extension security policy`;
  }
  return null;
}

// Mirrors hub/policy.py classify_local_destination (without DNS answers) and the Chrome /
// Node remote-debugging endpoint rule, which is enforced in every mode.
const LOCAL_ONLY_SUFFIXES = [
  ".localhost",
  ".local",
  ".localdomain",
  ".home.arpa",
  ".internal",
  ".intranet",
  ".lan",
  ".home",
  ".corp",
];
const DEVTOOLS_DEBUG_PORTS = new Set(["9222", "9229"]);
const DEVTOOLS_HTTP_PATHS = new Set(["/json", "/json/list", "/json/version", "/json/protocol", "/json/new"]);
const DEVTOOLS_HTTP_PREFIXES = ["/json/new", "/json/activate/", "/json/close/", "/devtools/"];

export function isLocalNetworkHost(host) {
  const h = unwrapCanonicalHost(host);
  if (!h) return false;
  const v4 = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const a = Number(v4[1]);
    const b = Number(v4[2]);
    return (
      a === 0 ||
      a === 127 ||
      a === 10 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254)
    );
  }
  if (h.includes(":")) {
    return h === "::" || h === "::1" || /^f[cd][0-9a-f]{2}:/.test(h) || /^fe[89ab][0-9a-f]:/.test(h);
  }
  if (h === "localhost" || !h.includes(".")) return true;
  return LOCAL_ONLY_SUFFIXES.some((sfx) => h.endsWith(sfx));
}

function normalizeUrlPath(rawPath) {
  let p = String(rawPath || "/");
  try {
    p = decodeURIComponent(p);
  } catch {}
  const out = [];
  for (const seg of p.replace(/\\/g, "/").split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      out.pop();
      continue;
    }
    out.push(seg);
  }
  return ("/" + out.join("/")).toLowerCase();
}

export function devtoolsEndpointReason(host, port, path) {
  if (!isLocalNetworkHost(host)) return null;
  return devtoolsReasonForLocal(port, path);
}

function devtoolsReasonForLocal(port, path) {
  if (DEVTOOLS_DEBUG_PORTS.has(String(port || ""))) {
    return `Remote debugging port ${port} on a local address is blocked by extension security policy`;
  }
  const norm = normalizeUrlPath(path);
  if (DEVTOOLS_HTTP_PATHS.has(norm) || DEVTOOLS_HTTP_PREFIXES.some((pre) => norm.startsWith(pre))) {
    return `Chrome remote debugging endpoint ${norm} on a local address is blocked by extension security policy`;
  }
  return null;
}

// --- N6: where a document load really went (redirects, script navigation, DNS rebinding) ---
// Chrome's own classification of the address it connected to (CDP Network.responseReceivedExtraInfo
// resourceIPAddressSpace). Chrome 136+ reports Loopback / Local / Public; older versions reported
// Local (loopback) / Private / Public. Anything but Public / Unknown is the local network.
const LOCAL_ADDRESS_SPACES = new Set(["Loopback", "Local", "Private"]);

export function isLocalAddressSpace(space) {
  return LOCAL_ADDRESS_SPACES.has(String(space || ""));
}

function isIpLiteral(h) {
  return /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h) || h.includes(":");
}

/** True for a literal IP (the address Chrome connected to) in the M10 local ranges. */
export function isLocalNetworkIp(ip) {
  const h = unwrapCanonicalHost(ip);
  return Boolean(h) && isIpLiteral(h) && isLocalNetworkHost(h);
}

function isLoopbackHost(h) {
  return (
    /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h) ||
    /^0\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h) ||
    h === "::1" ||
    h === "::" ||
    h === "localhost" ||
    h.endsWith(".localhost")
  );
}

/** "host:port" as hub/policy.py normalize_host_port writes it ("[v6]:port"), default port filled in. */
export function urlHostPort(rawUrl) {
  const { scheme, host, port, valid } = parseUrlParts(rawUrl);
  if (!valid || (scheme !== "http:" && scheme !== "https:") || !host) return "";
  const p = port || (scheme === "https:" ? "443" : "80");
  return host.includes(":") ? `[${host}]:${p}` : `${host}:${p}`;
}

/**
 * Is this document load a local-network destination, and may it go there?
 * The host decides first (loopback / private literal, localhost, LAN-only names). For a public-looking
 * name the address Chrome really connected to decides: `ip` (Network.responseReceived remoteIPAddress)
 * or `addressSpace` (Chrome's classification of that address, known before the page commits), or an
 * earlier observation of the same host:port (`knownLocal(hostPort)` -> { ip, space, loopback }).
 * The Hub port and remote-debugging endpoints are hard-blocked even when the host:port is permitted.
 */
export function localNetworkVerdict(
  rawUrl,
  { ip = "", addressSpace = "", knownLocal = null, isPermitted = null, blockedPorts = null } = {}
) {
  const parts = parseUrlParts(rawUrl);
  if (!parts.valid || (parts.scheme !== "http:" && parts.scheme !== "https:") || !parts.host) {
    return { local: false, hostPort: "" };
  }
  const host = parts.host;
  const port = parts.port || (parts.scheme === "https:" ? "443" : "80");
  const hostPort = host.includes(":") ? `[${host}]:${port}` : `${host}:${port}`;
  let why = "";
  let loopback = false;
  let source = "";
  let factIp = "";
  let factSpace = "";
  const connectedIp = unwrapCanonicalHost(ip);
  if (isLocalNetworkHost(host)) {
    loopback = isLoopbackHost(host);
    why = isIpLiteral(host)
      ? `local network address ${host}`
      : loopback
        ? "loopback hostname"
        : "local-only hostname";
    source = "url";
  } else if (connectedIp && isLocalNetworkIp(connectedIp)) {
    loopback = isLoopbackHost(connectedIp);
    why = `${host} resolved to local network address ${connectedIp} when Chrome connected`;
    source = "ip";
    factIp = connectedIp;
  } else if (isLocalAddressSpace(addressSpace)) {
    loopback = addressSpace !== "Private";
    why = `${host} resolved to a ${String(addressSpace).toLowerCase()} network address when Chrome connected`;
    source = "address_space";
    factSpace = String(addressSpace);
  } else {
    const known = typeof knownLocal === "function" ? knownLocal(hostPort) : null;
    if (known) {
      loopback = Boolean(known.loopback);
      const where = known.ip
        ? `local network address ${known.ip}`
        : `a ${String(known.space || "local").toLowerCase()} network address`;
      why = `${host} resolved to ${where} earlier in this browser session`;
      source = "known";
      factIp = String(known.ip || "");
      factSpace = String(known.space || "");
    }
  }
  // Independently check connectedIp/addressSpace for loopback even when host is already a
  // .local or single-label name so `.local -> 127.0.0.1:18765` always triggers blocked_loopback_ports.
  if (connectedIp && isLoopbackHost(connectedIp)) {
    loopback = true;
    if (!factIp) factIp = connectedIp;
  } else if (addressSpace === "Loopback") {
    loopback = true;
  }
  // Cloud metadata, link-local and 0.0.0.0 / :: (which reaches this computer) stay hard-blocked.
  // Exception for macOS Bonjour (.local): when the .local host:port is explicitly permitted, allow
  // IPv6 link-local fe80::/10 while ALWAYS hard-blocking IPv4 169.254/16, IMDS, and literal [fe80::].
  const hostIpBlock = isBlockedIpHost(host);
  const connIpBlock = connectedIp && isIpLiteral(connectedIp) ? isBlockedIpHost(connectedIp) : null;
  const callerPermitted = typeof isPermitted === "function" ? Boolean(isPermitted(hostPort)) : false;
  const allowBonjourIpv6LinkLocal =
    !hostIpBlock &&
    host.endsWith(".local") &&
    callerPermitted &&
    Boolean(connectedIp) &&
    /^fe[89ab][0-9a-f]:/i.test(connectedIp);
  const ipBlock = hostIpBlock || (allowBonjourIpv6LinkLocal ? null : connIpBlock);
  if (ipBlock) {
    return {
      local: true,
      hostPort,
      host,
      port,
      why: why || `${host} reaches a blocked address`,
      loopback: true,
      source: source || "ip",
      hardBlocked: ipBlock,
      permitted: false,
      ip: connectedIp && isIpLiteral(connectedIp) ? connectedIp : "",
      addressSpace: "",
    };
  }
  if (!why) return { local: false, hostPort };
  const ports = blockedPorts instanceof Set ? blockedPorts : new Set(["18765"]);
  let hardBlocked = "";
  if (loopback && ports.has(String(port))) {
    hardBlocked = `Access to local Hub port ${port} is blocked by extension security policy`;
  } else {
    hardBlocked = devtoolsReasonForLocal(port, parts.path) || "";
  }
  const permitted = !hardBlocked && callerPermitted;
  return { local: true, hostPort, host, port, why, loopback, source, hardBlocked, permitted, ip: factIp, addressSpace: factSpace };
}

export function parseUrlParts(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") {
    return { scheme: "", host: "", port: "", valid: false, reason: "Empty URL" };
  }
  const trimmed = rawUrl.trim();
  if (/[\x00-\x1f\x7f\\]/.test(trimmed)) {
    return { scheme: "", host: "", port: "", valid: false, reason: "URL contains disallowed characters" };
  }
  try {
    const u = new URL(trimmed);
    const schemeEnd = trimmed.indexOf("://");
    let rawHasAtInAuthority = false;
    if (schemeEnd >= 0) {
      const rest = trimmed.slice(schemeEnd + 3);
      const authEnd = rest.search(/[/?#]/);
      const rawAuthority = authEnd >= 0 ? rest.slice(0, authEnd) : rest;
      rawHasAtInAuthority = rawAuthority.includes("@");
    }
    if (u.username || u.password || rawHasAtInAuthority) {
      return { scheme: u.protocol.toLowerCase(), host: "", port: "", valid: false, reason: "Embedded credentials or '@' userinfo in URL are blocked" };
    }
    return {
      scheme: u.protocol.toLowerCase(),
      host: unwrapCanonicalHost(u.hostname),
      port: u.port || "",
      path: u.pathname || "/",
      valid: true,
    };
  } catch {
    return { scheme: "", host: "", port: "", valid: false, reason: "Malformed URL" };
  }
}

export function wildcardMatch(host, pattern) {
  if (!host || !pattern) return false;
  const h = unwrapCanonicalHost(host);
  const p = unwrapCanonicalHost(pattern);
  if (!h || !p) return false;
  if (p.startsWith("*.") && h === p.slice(2)) return true;
  const escaped = p.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  return new RegExp(`^${escaped}$`, "i").test(h);
}

export function matchesAnyDomain(host, patterns) {
  if (!host || !Array.isArray(patterns)) return false;
  return patterns.some((pat) => wildcardMatch(host, pat));
}

const VALID_POLICY_MODES = new Set(["strict", "balanced", "autonomous", "unattended"]);

export class ExtensionPolicy {
  constructor(initial = {}) {
    this.mode = VALID_POLICY_MODES.has(initial.mode) ? initial.mode : "strict";
    this._terminalModeKnown = VALID_POLICY_MODES.has(initial.terminalMode);
    this.terminalMode = this._terminalModeKnown ? initial.terminalMode : "strict";
    this.allowEvaluateJs = Boolean(initial.allowEvaluateJs);
    this.blockedLoopbackPorts = new Set(initial.blockedLoopbackPorts || ["18765"]);
    this.deniedDomains = Array.from(
      new Set([
        ...DEFAULT_DENIED_DOMAINS,
        ...(Array.isArray(initial.deniedDomains) ? initial.deniedDomains : []),
      ])
    );
    this.sensitiveDomains = Array.isArray(initial.sensitiveDomains)
      ? [...initial.sensitiveDomains]
      : [...DEFAULT_SENSITIVE_DOMAINS];
    this.allowedDomains = Array.isArray(initial.allowedDomains)
      ? [...initial.allowedDomains]
      : [];
    // N6: exact "host:port" entries of the Hub's local_network_allowlist (sent in policy_state)
    this.localNetworkAllowlist = new Set();
    this.setLocalNetworkAllowlist(initial.localNetworkAllowlist);
    // Enterprise Chrome managed storage policy (immutable overrides)
    this.managedPolicy = normalizeManagedPolicy(initial.managedPolicy || null);
    if (this.isFeatureDisabled("evaluate_js")) {
      this.allowEvaluateJs = false;
    }
  }

  setManagedPolicy(managed) {
    this.managedPolicy = normalizeManagedPolicy(managed);
    if (this.isFeatureDisabled("evaluate_js")) {
      this.allowEvaluateJs = false;
    }
    return this.getManagedPolicy();
  }

  getManagedPolicy() {
    const mp = this.managedPolicy || normalizeManagedPolicy(null);
    return {
      ...mp,
      blocked_url_patterns: [...mp.blocked_url_patterns],
      allowed_url_patterns: [...mp.allowed_url_patterns],
    };
  }

  isFeatureDisabled(feature) {
    const mp = this.managedPolicy;
    if (!mp || !mp.active) return false;
    if (feature === "evaluate_js") return Boolean(mp.disable_evaluate_js);
    if (feature === "webmcp") return Boolean(mp.disable_webmcp);
    if (feature === "code_mode") return Boolean(mp.disable_code_mode);
    return false;
  }

  isStrictSiteCheckEnabled() {
    return Boolean(this.managedPolicy?.active && this.managedPolicy.strict_site_check_enabled);
  }

  /** Sync Hub policy_state snapshot fields into this local defense-in-depth policy. */
  updateFromHub(policy, { localAllowEvaluateJs } = {}) {
    if (!policy || typeof policy !== "object") return;
    if (VALID_POLICY_MODES.has(policy.mode)) {
      this.mode = policy.mode;
    }
    if ("terminal_mode" in policy) {
      this._terminalModeKnown = true;
      this.terminalMode = VALID_POLICY_MODES.has(policy.terminal_mode) ? policy.terminal_mode : "strict";
    }
    if (typeof localAllowEvaluateJs === "boolean" && typeof policy.allow_evaluate_js === "boolean") {
      this.allowEvaluateJs =
        Boolean(localAllowEvaluateJs && policy.allow_evaluate_js) &&
        !this.isFeatureDisabled("evaluate_js");
    }
    if (Array.isArray(policy.denied_domains)) {
      this.setDeniedDomains(policy.denied_domains);
    }
    if (Array.isArray(policy.sensitive_domains)) {
      this.sensitiveDomains = Array.from(
        new Set([...DEFAULT_SENSITIVE_DOMAINS, ...policy.sensitive_domains])
      );
    }
    if (Array.isArray(policy.allowed_domains)) {
      this.allowedDomains = [...policy.allowed_domains];
    }
    if (Array.isArray(policy.local_network_allowlist)) {
      this.setLocalNetworkAllowlist(policy.local_network_allowlist);
    }
    if (Array.isArray(policy.blocked_loopback_ports)) {
      this.setBlockedLoopbackPorts(policy.blocked_loopback_ports);
    }
  }

  /**
   * Clamp a per-call mode to the modes currently configured by the user (side-panel mode or
   * terminal mode), falling back to "strict" to prevent untrusted call_mode escalation.
   */
  clampCallMode(requestedMode) {
    if (this.isStrictSiteCheckEnabled()) {
      return "strict";
    }
    if (
      VALID_POLICY_MODES.has(requestedMode) &&
      (requestedMode === this.mode || requestedMode === this.terminalMode)
    ) {
      return requestedMode;
    }
    return "strict";
  }

  setLocalNetworkAllowlist(entries) {
    const out = new Set();
    for (const raw of Array.isArray(entries) ? entries : []) {
      const e = String(raw || "").trim().toLowerCase();
      if (/^(\[[0-9a-f:.]+\]|[^\s/:[\]]+):\d{1,5}$/.test(e)) out.add(e);
    }
    this.localNetworkAllowlist = out;
  }

  setBlockedLoopbackPorts(ports) {
    const out = new Set(["18765"]);
    for (const p of Array.isArray(ports) ? ports : []) {
      const n = Number(p);
      if (Number.isInteger(n) && n > 0 && n < 65536) out.add(String(n));
    }
    this.blockedLoopbackPorts = out;
  }

  setDeniedDomains(domains) {
    this.deniedDomains = Array.from(
      new Set([...DEFAULT_DENIED_DOMAINS, ...(Array.isArray(domains) ? domains : [])])
    );
  }

  isSensitiveUrl(rawUrl) {
    const { scheme, host, valid } = parseUrlParts(rawUrl);
    if (!valid || !host) return false;
    if (this.isStrictSiteCheckEnabled() && (scheme === "http:" || scheme === "https:")) {
      return true;
    }
    return matchesAnyDomain(host, this.sensitiveDomains);
  }

  validateUrl(rawUrl) {
    const { scheme, host, port, path, valid, reason } = parseUrlParts(rawUrl);
    if (!valid || !scheme || BLOCKED_SCHEMES.has(scheme)) {
      return {
        allowed: false,
        reason: reason || `Blocked or invalid URL scheme: ${scheme || "<empty>"}`,
      };
    }
    if (scheme !== "http:" && scheme !== "https:") {
      return {
        allowed: false,
        reason: `Only http/https URLs are permitted (got ${scheme})`,
      };
    }
    if (!host) {
      return { allowed: false, reason: "URL missing hostname" };
    }
    // Immutable enterprise managed policy enforcement (cannot be bypassed by user allowlists)
    if (this.managedPolicy?.active) {
      const blockedPatterns = this.managedPolicy.blocked_url_patterns || [];
      for (const pat of blockedPatterns) {
        if (matchesEnterpriseUrlPattern(rawUrl, pat)) {
          return {
            allowed: false,
            enterpriseBlocked: true,
            reason: `URL on ${host} is blocked by enterprise managed policy`,
          };
        }
      }
      const allowedPatterns = this.managedPolicy.allowed_url_patterns || [];
      if (
        allowedPatterns.length > 0 &&
        !allowedPatterns.some((pat) => matchesEnterpriseUrlPattern(rawUrl, pat))
      ) {
        return {
          allowed: false,
          enterpriseBlocked: true,
          reason: `URL on ${host} is outside enterprise managed policy allowlist`,
        };
      }
    }
    const ipReason = isBlockedIpHost(host);
    if (ipReason) {
      return { allowed: false, reason: ipReason };
    }
    const effectivePort = port || (scheme === "https:" ? "443" : "80");
    if (
      this.blockedLoopbackPorts.has(String(effectivePort)) &&
      (/^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host) || host === "localhost" || host === "::1" || host.endsWith(".localhost"))
    ) {
      return {
        allowed: false,
        reason: `Access to local Hub port ${effectivePort} is blocked by extension security policy`,
      };
    }
    const devtoolsReason = devtoolsEndpointReason(host, effectivePort, path);
    if (devtoolsReason) {
      return { allowed: false, reason: devtoolsReason };
    }
    if (
      matchesAnyDomain(host, DEFAULT_DENIED_DOMAINS) ||
      matchesAnyDomain(host, this.deniedDomains)
    ) {
      return {
        allowed: false,
        reason: `Domain ${host} is blocked by extension security denylist`,
      };
    }
    if (
      this.allowedDomains.length > 0 &&
      !matchesAnyDomain(host, this.allowedDomains)
    ) {
      return {
        allowed: false,
        reason: `Domain ${host} is outside configured extension allowlist`,
      };
    }
    if (this.isStrictSiteCheckEnabled()) {
      return {
        allowed: true,
        host,
        requiresApproval: true,
        strictSiteCheck: true,
        reason: "OK (strict enterprise site check active)",
      };
    }
    return { allowed: true, host, reason: "OK" };
  }

  canExecuteTool(toolName, args = {}, activeUrl = "") {
    if (toolName === "browser_evaluate_js") {
      if (this.isFeatureDisabled("evaluate_js")) {
        return {
          allowed: false,
          enterpriseBlocked: true,
          reason: "browser_evaluate_js is disabled by enterprise managed policy",
        };
      }
      if (!this.allowEvaluateJs) {
        return {
          allowed: false,
          reason: "browser_evaluate_js is disabled in extension security settings",
        };
      }
    }

    if (
      (toolName === "browser_page_tools" ||
        toolName === "browser_webmcp_discover" ||
        toolName === "browser_webmcp_call" ||
        String(toolName || "").startsWith("browser_webmcp")) &&
      this.isFeatureDisabled("webmcp")
    ) {
      return {
        allowed: false,
        enterpriseBlocked: true,
        reason: `${toolName} is disabled by enterprise managed policy`,
      };
    }

    if (
      (toolName === "browser_run_script" ||
        toolName === "browser_code_mode" ||
        toolName === "browser_run_code" ||
        toolName === "browser_execute_code") &&
      this.isFeatureDisabled("code_mode")
    ) {
      return {
        allowed: false,
        enterpriseBlocked: true,
        reason: `${toolName} is disabled by enterprise managed policy`,
      };
    }

    if (toolName === "browser_upload_file") {
      const pathCheck = validateUploadFilePaths(args.file_paths);
      if (!pathCheck.allowed) {
        return pathCheck;
      }
    }

    if (toolName === "browser_navigate") {
      return this.validateUrl(args.url);
    }

    if (toolName === "browser_session_tabs" && args.action === "open") {
      return this.validateUrl(args.url);
    }

    if (URL_EXEMPT_TOOLS.has(toolName)) {
      return { allowed: true, reason: "Metadata/local tool allowed" };
    }

    // Fail CLOSED on empty activeUrl for page-scoped tools
    if (!activeUrl || !String(activeUrl).trim()) {
      return {
        allowed: false,
        reason: `Cannot execute ${toolName} without a verified http/https tab URL`,
      };
    }

    const check = this.validateUrl(activeUrl);
    if (!check.allowed) {
      return check;
    }

    if (this.isStrictSiteCheckEnabled() && !READ_ONLY_TOOLS.has(toolName)) {
      return {
        allowed: true,
        requiresApproval: true,
        strictSiteCheck: true,
        reason: "Strict enterprise site check requires explicit user approval",
      };
    }

    return { allowed: true, reason: "Allowed" };
  }
}
