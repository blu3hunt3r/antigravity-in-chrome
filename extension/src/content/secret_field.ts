/**
 * ONE canonical secret-field classifier for the entire content runtime.
 *
 * Ported verbatim from the battle-tested `agy:secret-field` guard in `extension/lib/snapshot.js`.
 * Imported by every handler (`dom_snapshot`, `text_extract`, `find`, `structured`,
 * `selection`, `form_actions`) so there is ZERO duplication and ZERO drift.
 */

export interface SecretFieldCheck {
  readonly secret: boolean;
  readonly strong: boolean;
  readonly reason: string;
}

const SECRET_FIELDS_KEY = Symbol.for("agy.secret_fields.v1");

const AGY_SECRET_AUTOCOMPLETE = new Set<string>([
  "current-password",
  "new-password",
  "password",
  "one-time-code",
  "cc-number",
  "cc-csc",
  "cc-exp",
  "cc-exp-month",
  "cc-exp-year",
]);

const AGY_SECRET_HINT_AUTOCOMPLETE = new Set<string>(["cc-name", "cc-type"]);

// Matched anywhere in the hint with separators removed ("billingCardNumber" -> "billingcardnumber").
const AGY_SECRET_JOINED: readonly string[] = [
  "password",
  "passwd",
  "passcode",
  "passphrase",
  "pwd",
  "cardnumber",
  "cardnum",
  "cardno",
  "creditcard",
  "debitcard",
  "ccnumber",
  "ccnum",
  "cvv",
  "cvc",
  "securitycode",
  "cardcode",
  "cardverification",
  "onetimecode",
  "onetimepassword",
  "otpcode",
  "verificationcode",
  "2fa",
  "apikey",
  "secretkey",
  "clientsecret",
  "privatekey",
  "accesstoken",
  "authtoken",
  "routingnumber",
  "iban",
  "seedphrase",
  "mnemonic",
  "recoveryphrase",
];

// Card expiry or verification value in whole words ("cc-exp", "cardExpiry", "exp_month", "Expiry date",
// "expirationYear", "Valid thru"). Does not match "accExpenses" or "exp_years".
const AGY_CARD_EXPIRY_RE = new RegExp(
  "(?:^| )(?:" +
    [
      "(?:cc|card) ?exp(?:iry|iration|ires)?(?: ?(?:date|month|year|mm|yy)){0,2}",
      "exp ?(?:date|month|year|mm|yy)",
      "expiry(?: ?(?:date|month|year))?",
      "expiration ?(?:month|year)",
      "valid ?thru",
      "verification ?value",
    ].join("|") +
    ")(?: |$)"
);

// Matched as whole words only (so "shipping" never matches "pin").
const AGY_SECRET_WORDS = new Set<string>([
  "pin",
  "otp",
  "totp",
  "hotp",
  "mfa",
  "ssn",
  "csc",
  "secret",
  "token",
  "routing",
  "cvn",
  "cvd",
  "mnemonic",
  "jwt",
  "bearer",
]);

function getSeenSecretSet(): WeakSet<Element> {
  const g = globalThis as Record<symbol, unknown>;
  let seen = g[SECRET_FIELDS_KEY];
  if (!(seen instanceof WeakSet)) {
    seen = new WeakSet<Element>();
    g[SECRET_FIELDS_KEY] = seen;
  }
  return seen as WeakSet<Element>;
}

export function agySecretHint(text: unknown): boolean {
  const words = String(text ?? "")
    .replace(/([a-z])([A-Z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  const joined = words.join("");
  if (AGY_SECRET_JOINED.some((w) => joined.includes(w))) return true;
  if (AGY_CARD_EXPIRY_RE.test(words.join(" "))) return true;
  // Card expiry placeholder: month and two-digit year ("MM/YY", "MM / YY", "MMYY", "MM/AA", "MM/JJ").
  // Dates with a day ("DD/MM/YYYY") or four-digit year ("MM/YYYY") are excluded.
  if (
    !words.includes("dd") &&
    words.some((w, i) => /^mm(yy|aa|jj)$/.test(w) || (w === "mm" && /^(yy|aa|jj)$/.test(words[i + 1] || "")))
  ) {
    return true;
  }
  return words.some((w) => AGY_SECRET_WORDS.has(w) || /^otp|otp$/.test(w));
}

export function agySecretField(el: Element | null | undefined): SecretFieldCheck {
  const none: SecretFieldCheck = { secret: false, strong: false, reason: "" };
  if (!el || el.nodeType !== 1) return none;

  const seen = getSeenSecretSet();
  const htmlEl = el as HTMLElement & { type?: string; labels?: NodeListOf<HTMLLabelElement> | ArrayLike<{ textContent?: string | null }> };
  const tag = String(el.tagName || "").toUpperCase();
  const attrType = String(el.getAttribute?.("type") || "").toLowerCase();
  const propType = String(htmlEl.type || "").toLowerCase();

  if (tag === "INPUT" && (attrType === "password" || propType === "password")) {
    seen.add(el);
    return { secret: true, strong: true, reason: "Active element is <input type='password'>" };
  }
  if (seen.has(el)) {
    return { secret: true, strong: true, reason: "Active element was a password field (show-password toggle)" };
  }

  let masked = "";
  try {
    const win = el.ownerDocument?.defaultView || window;
    const st = win?.getComputedStyle?.(el) as (CSSStyleDeclaration & { webkitTextSecurity?: string }) | undefined;
    if (st) {
      masked = String(st.webkitTextSecurity || st.getPropertyValue?.("-webkit-text-security") || "").toLowerCase();
    }
  } catch {}
  if (masked && masked !== "none") {
    seen.add(el);
    return { secret: true, strong: true, reason: "Active element is masked like a password (-webkit-text-security)" };
  }

  const ac = String(el.getAttribute?.("autocomplete") || "")
    .toLowerCase()
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  if (ac.some((t) => AGY_SECRET_AUTOCOMPLETE.has(t))) {
    seen.add(el);
    return { secret: true, strong: true, reason: "Active element has sensitive credential/payment autocomplete" };
  }
  if (ac.some((t) => AGY_SECRET_HINT_AUTOCOMPLETE.has(t))) {
    return { secret: true, strong: false, reason: "Field has payment card autocomplete" };
  }

  const role = String(el.getAttribute?.("role") || "").trim().toLowerCase();
  if (tag !== "INPUT" && tag !== "TEXTAREA" && tag !== "SELECT" && !htmlEl.isContentEditable && role !== "textbox") {
    return none;
  }

  const hints: Array<string | null | undefined> = [
    el.getAttribute?.("name"),
    el.id,
    el.getAttribute?.("aria-label"),
    el.getAttribute?.("placeholder"),
    el.getAttribute?.("data-testid"),
    el.getAttribute?.("title"),
  ];
  try {
    const labels = htmlEl.labels;
    if (labels) {
      for (const lbl of Array.from(labels).slice(0, 4)) {
        hints.push(lbl?.textContent);
      }
    }
    const doc = el.ownerDocument || document;
    const root = (typeof el.getRootNode === "function" ? el.getRootNode() : doc) as Document | ShadowRoot | Node;
    const labelledBy = String(el.getAttribute?.("aria-labelledby") || "")
      .split(/\s+/)
      .filter(Boolean)
      .slice(0, 4);
    for (const id of labelledBy) {
      const rootById = typeof (root as Document).getElementById === "function" ? (root as Document).getElementById(id) : null;
      const ref = rootById || doc?.getElementById?.(id) || null;
      if (ref) hints.push(ref.textContent);
    }
  } catch {}

  if (agySecretHint(hints.map((h) => String(h || "").slice(0, 200)).join(" "))) {
    return {
      secret: true,
      strong: false,
      reason: "Field name or label marks it as a password, card, CVV or one-time code",
    };
  }
  return none;
}

export function hasSecretAncestor(node: Node | null | undefined, maxHops = 12): boolean {
  let cur: Node | null = node && node.nodeType === 1 ? node : node?.parentElement || node?.parentNode || null;
  let hops = 0;
  while (cur && hops < maxHops) {
    if (cur.nodeType === 1 && agySecretField(cur as Element).secret) {
      return true;
    }
    if (cur.nodeType === 11 && (cur as ShadowRoot).host) {
      cur = (cur as ShadowRoot).host;
    } else {
      cur = (cur as Element).parentElement || cur.parentNode || null;
    }
    hops += 1;
  }
  return false;
}
