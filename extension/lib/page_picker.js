/**
 * Self-contained in-page helpers for Wave 2 presence & capture ergonomics.
 *
 * Every exported function is intentionally 100% self-contained (zero shared module
 * helpers or top-level constants) so `background.js` and `sidepanel_bridge.js` can
 * pass any export directly to `chrome.scripting.executeScript({ target, func })`.
 *
 * Security invariants:
 * - Zero innerHTML / outerHTML / insertAdjacentHTML / eval / new Function anywhere.
 * - Closed Shadow DOM hosts registered in `Symbol.for("agy.own_hosts.v1")` WeakSet
 *   with no id/class/data-agy-* attributes on the host element.
 * - Strict secret-field masking (never captures password, OTP, CVV, or card values).
 */

export function startElementPickerInPage() {
  const SESSION_KEY = Symbol.for("agy.element_picker.v1");
  const OWN_KEY = Symbol.for("agy.own_hosts.v1");
  const SECRET_SEEN_KEY = Symbol.for("agy.secret_fields.v1");

  // Cancel any prior active picker cleanly before starting a new one.
  try {
    globalThis[SESSION_KEY]?.cancel?.();
  } catch {}

  let ownHosts = globalThis[OWN_KEY];
  if (!(ownHosts instanceof WeakSet)) {
    ownHosts = new WeakSet();
    globalThis[OWN_KEY] = ownHosts;
  }

  const SECRET_AUTOCOMPLETE = new Set([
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
  const SECRET_JOINED = [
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
  ];
  const SECRET_WORDS = new Set([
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
  ]);

  function hasSecretHint(raw) {
    const words = String(raw || "")
      .replace(/([a-z])([A-Z])/g, "$1 $2")
      .toLowerCase()
      .split(/[^a-z0-9]+/)
      .filter(Boolean);
    const joined = words.join("");
    if (SECRET_JOINED.some((w) => joined.includes(w))) return true;
    return words.some((w) => SECRET_WORDS.has(w) || /^otp|otp$/.test(w));
  }

  function isSecretElement(el) {
    if (!el || el.nodeType !== 1) return false;
    const seen = globalThis[SECRET_SEEN_KEY];
    if (seen instanceof WeakSet && seen.has(el)) return true;
    const tag = String(el.tagName || "").toUpperCase();
    const attrType = String(el.getAttribute?.("type") || "").toLowerCase();
    const propType = String(el.type || "").toLowerCase();
    if (tag === "INPUT" && (attrType === "password" || propType === "password")) {
      return true;
    }
    try {
      const cs = (el.ownerDocument?.defaultView || window).getComputedStyle?.(el);
      const masked = String(cs?.webkitTextSecurity || cs?.getPropertyValue?.("-webkit-text-security") || "").toLowerCase();
      if (masked && masked !== "none") return true;
    } catch {}
    const ac = String(el.getAttribute?.("autocomplete") || "")
      .toLowerCase()
      .trim()
      .split(/\s+/)
      .filter(Boolean);
    if (ac.some((t) => SECRET_AUTOCOMPLETE.has(t))) return true;
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || el.isContentEditable) {
      const hints = [
        el.getAttribute?.("name"),
        el.id,
        el.getAttribute?.("aria-label"),
        el.getAttribute?.("placeholder"),
      ];
      try {
        for (const lbl of Array.from(el.labels || []).slice(0, 4)) {
          hints.push(lbl?.textContent || "");
        }
      } catch {}
      if (hasSecretHint(hints.map((h) => String(h || "").slice(0, 200)).join(" "))) return true;
    }
    return false;
  }

  function cssEsc(val) {
    const s = String(val || "");
    if (typeof CSS !== "undefined" && typeof CSS.escape === "function") {
      return CSS.escape(s);
    }
    return s.replace(/([^\w-])/g, "\\$1");
  }

  function isOwnNode(node) {
    let cur = node;
    let steps = 0;
    while (cur && steps < 40) {
      if (cur === host || ownHosts.has(cur)) return true;
      if (cur.parentNode) {
        cur = cur.parentNode;
      } else if (cur.host) {
        cur = cur.host;
      } else {
        break;
      }
      steps += 1;
    }
    return false;
  }

  function inferRole(el) {
    const explicit = String(el.getAttribute?.("role") || "").trim();
    if (explicit) return explicit;
    const tag = String(el.tagName || "").toLowerCase();
    if (tag === "a" && el.getAttribute?.("href") != null) return "link";
    if (tag === "button") return "button";
    if (tag === "textarea") return "textbox";
    if (tag === "select") return "combobox";
    if (tag === "img") return "img";
    if (/^h[1-6]$/.test(tag)) return "heading";
    if (tag === "input") {
      const t = String(el.getAttribute?.("type") || el.type || "text").toLowerCase();
      if (t === "checkbox") return "checkbox";
      if (t === "radio") return "radio";
      if (t === "submit" || t === "button" || t === "reset") return "button";
      return "textbox";
    }
    return "";
  }

  function computeLabel(el, secret) {
    const aria = String(el.getAttribute?.("aria-label") || "").trim();
    if (aria) return aria.slice(0, 200);
    const labelledBy = String(el.getAttribute?.("aria-labelledby") || "").trim();
    if (labelledBy) {
      const doc = el.ownerDocument || document;
      const parts = labelledBy
        .split(/\s+/)
        .slice(0, 4)
        .map((id) => doc.getElementById?.(id)?.textContent?.trim() || "")
        .filter(Boolean);
      if (parts.length) return parts.join(" ").slice(0, 200);
    }
    try {
      const lbls = Array.from(el.labels || [])
        .slice(0, 3)
        .map((l) => String(l?.textContent || "").trim())
        .filter(Boolean);
      if (lbls.length) return lbls.join(" ").slice(0, 200);
    } catch {}
    for (const attr of ["placeholder", "title", "alt", "name"]) {
      const v = String(el.getAttribute?.(attr) || "").trim();
      if (v) return v.slice(0, 200);
    }
    if (!secret) {
      const txt = String(el.textContent || "").replace(/\s+/g, " ").trim();
      if (txt) return txt.slice(0, 120);
    }
    return "";
  }

  function buildSelector(el) {
    const doc = el.ownerDocument || document;
    const isUnique = (sel) => {
      try {
        return Boolean(doc.querySelectorAll) && doc.querySelectorAll(sel).length === 1;
      } catch {
        return false;
      }
    };
    const id = String(el.id || el.getAttribute?.("id") || "").trim();
    if (id) {
      const s = `#${cssEsc(id)}`;
      if (isUnique(s)) return s;
    }
    const tag = String(el.tagName || "div").toLowerCase();
    for (const attr of ["data-testid", "name", "aria-label"]) {
      const val = String(el.getAttribute?.(attr) || "").trim();
      if (val && val.length <= 80 && !val.includes('"') && !val.includes("\n")) {
        const s = `${tag}[${attr}="${val.replace(/\\/g, "\\\\")}"]`;
        if (isUnique(s)) return s;
      }
    }
    const parts = [];
    let cur = el;
    let depth = 0;
    while (cur && cur.nodeType === 1 && depth < 5) {
      const t = String(cur.tagName || "div").toLowerCase();
      if (t === "html" || t === "body") {
        parts.unshift(t);
        break;
      }
      const cid = String(cur.id || cur.getAttribute?.("id") || "").trim();
      if (cid) {
        const idSel = `#${cssEsc(cid)}`;
        parts.unshift(idSel);
        if (isUnique(parts.join(" > "))) return parts.join(" > ");
        break;
      }
      let seg = t;
      const parent = cur.parentElement || cur.parentNode;
      if (parent && parent.children) {
        const sameTag = Array.from(parent.children).filter(
          (c) => String(c.tagName || "").toLowerCase() === t
        );
        if (sameTag.length > 1) {
          const idx = sameTag.indexOf(cur);
          if (idx >= 0) seg += `:nth-of-type(${idx + 1})`;
        }
      }
      parts.unshift(seg);
      if (isUnique(parts.join(" > "))) return parts.join(" > ");
      cur = parent && parent.nodeType === 1 ? parent : null;
      depth += 1;
    }
    return parts.join(" > ") || tag;
  }

  // Construct a safe compact tag preview without touching outerHTML or innerHTML or secret values.
  function buildSafeHtmlPreview(el, secret) {
    const tag = String(el.tagName || "div").toLowerCase();
    const safeAttrs = ["id", "class", "role", "type", "name", "aria-label", "placeholder", "data-testid"];
    const parts = [`<${tag}`];
    for (const name of safeAttrs) {
      const val = el.getAttribute?.(name);
      if (val == null || val === "") continue;
      const cleaned = String(val).replace(/\s+/g, " ").trim().slice(0, 60);
      if (cleaned) parts.push(`${name}="${cleaned}"`);
    }
    const href = el.getAttribute?.("href");
    if (href && /^https?:\/\//i.test(String(href).trim())) {
      parts.push(`href="${String(href).trim().slice(0, 80)}"`);
    }
    let out = `${parts.join(" ")}>`;
    if (!secret && tag !== "input" && tag !== "textarea" && tag !== "img") {
      const snippet = String(el.textContent || "").replace(/\s+/g, " ").trim().slice(0, 80);
      if (snippet) out += `${snippet}</${tag}>`;
    }
    return out.slice(0, 300);
  }

  function readElementText(el, secret) {
    if (secret) return "";
    const tag = String(el.tagName || "").toUpperCase();
    if (tag === "INPUT" || tag === "TEXTAREA") {
      return String(el.value || "").trim().slice(0, 500);
    }
    // Check if container contains any secret input/editable; avoid leaking inner secret text
    try {
      if (el.querySelectorAll) {
        const inputs = el.querySelectorAll("input, textarea, [contenteditable]");
        for (const child of inputs) {
          if (isSecretElement(child)) {
            return String(el.getAttribute?.("aria-label") || "").trim().slice(0, 200);
          }
        }
      }
    } catch {}
    return String(el.innerText ?? el.textContent ?? "")
      .replace(/\s+/g, " ")
      .trim()
      .slice(0, 500);
  }

  function resolveElementAtPoint(clientX, clientY, fallbackTarget) {
    let target = null;
    try {
      if (typeof document.elementFromPoint === "function") {
        target = document.elementFromPoint(clientX, clientY);
      }
    } catch {}
    if (!target || isOwnNode(target)) {
      if (fallbackTarget && fallbackTarget.nodeType === 1 && !isOwnNode(fallbackTarget)) {
        target = fallbackTarget;
      } else {
        target = null;
      }
    }
    // Pierce open shadow roots if available
    let guard = 0;
    while (target && target.shadowRoot && typeof target.shadowRoot.elementFromPoint === "function" && guard < 8) {
      const inner = target.shadowRoot.elementFromPoint(clientX, clientY);
      if (!inner || inner === target || isOwnNode(inner)) break;
      target = inner;
      guard += 1;
    }
    return target;
  }

  const host = document.createElement("div");
  ownHosts.add(host);
  host.setAttribute(
    "style",
    "all:initial !important;display:block !important;position:fixed !important;inset:0 !important;" +
      "margin:0 !important;padding:0 !important;border:0 !important;width:auto !important;height:auto !important;" +
      "background:transparent !important;overflow:visible !important;pointer-events:none !important;" +
      "z-index:2147483647 !important;"
  );

  const shadow = host.attachShadow({ mode: "closed" });
  const style = document.createElement("style");
  style.textContent = `
    :host {
      all: initial !important;
      display: block !important;
      position: fixed !important;
      inset: 0 !important;
      pointer-events: none !important;
      z-index: 2147483647 !important;
      background: transparent !important;
    }
    .pill {
      position: fixed;
      top: 14px;
      left: 50%;
      transform: translateX(-50%);
      padding: 7px 14px;
      border-radius: 999px;
      background: rgba(17, 24, 39, 0.94);
      color: #f9fafb;
      border: 1px solid rgba(99, 102, 241, 0.7);
      box-shadow: 0 8px 24px rgba(0, 0, 0, 0.35);
      font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif;
      font-size: 12px;
      font-weight: 600;
      letter-spacing: 0.1px;
      white-space: nowrap;
      pointer-events: none;
    }
    .box {
      position: fixed;
      border: 2px solid #6366f1;
      border-radius: 5px;
      background: rgba(99, 102, 241, 0.14);
      box-shadow: 0 0 0 1px rgba(255, 255, 255, 0.55), 0 4px 16px rgba(99, 102, 241, 0.25);
      pointer-events: none;
      opacity: 0;
      transition: left 45ms ease, top 45ms ease, width 45ms ease, height 45ms ease, opacity 80ms ease;
    }
    .box.visible {
      opacity: 1;
    }
    .badge {
      position: absolute;
      left: -2px;
      top: -24px;
      padding: 2px 7px;
      border-radius: 4px;
      background: #4f46e5;
      color: #ffffff;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 11px;
      font-weight: 600;
      line-height: 15px;
      white-space: nowrap;
      max-width: 280px;
      overflow: hidden;
      text-overflow: ellipsis;
      box-shadow: 0 2px 8px rgba(0, 0, 0, 0.28);
    }
    .badge.inside {
      top: 4px;
      left: 4px;
    }
  `;

  const pill = document.createElement("div");
  pill.className = "pill";
  pill.textContent = "Click any element to ask Antigravity · Esc to cancel";

  const boxEl = document.createElement("div");
  boxEl.className = "box";
  const badgeEl = document.createElement("span");
  badgeEl.className = "badge";
  boxEl.appendChild(badgeEl);

  shadow.append(style, boxEl, pill);
  (document.documentElement || document.body).appendChild(host);

  let usedPopover = false;
  if (typeof host.showPopover === "function") {
    try {
      host.setAttribute("popover", "manual");
      host.showPopover();
      usedPopover = true;
    } catch {
      try {
        host.removeAttribute("popover");
      } catch {}
    }
  }

  return new Promise((resolve) => {
    let settled = false;
    let hovered = null;
    let timeoutId = null;

    function cleanup() {
      if (timeoutId != null) {
        clearTimeout(timeoutId);
        timeoutId = null;
      }
      window.removeEventListener("mousemove", onMouseMove, true);
      window.removeEventListener("pointerdown", swallowMouse, true);
      window.removeEventListener("mousedown", swallowMouse, true);
      window.removeEventListener("mouseup", swallowMouse, true);
      window.removeEventListener("click", onClick, true);
      window.removeEventListener("keydown", onKeyDown, true);
      if (usedPopover && typeof host.hidePopover === "function") {
        try {
          host.hidePopover();
        } catch {}
      }
      try {
        host.remove();
      } catch {}
      if (globalThis[SESSION_KEY]?.cleanup === cleanup) {
        delete globalThis[SESSION_KEY];
      }
    }

    function finish(result) {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(result);
    }

    function updateHover(el) {
      if (!el || el.nodeType !== 1 || isOwnNode(el)) {
        hovered = null;
        boxEl.classList.remove("visible");
        return;
      }
      hovered = el;
      const rect = el.getBoundingClientRect ? el.getBoundingClientRect() : { left: 0, top: 0, width: 0, height: 0 };
      boxEl.style.left = `${Math.round(rect.left)}px`;
      boxEl.style.top = `${Math.round(rect.top)}px`;
      boxEl.style.width = `${Math.max(0, Math.round(rect.width))}px`;
      boxEl.style.height = `${Math.max(0, Math.round(rect.height))}px`;
      const tag = String(el.tagName || "element").toLowerCase();
      const role = inferRole(el);
      const rolePart = role && role !== tag ? `[${role}]` : "";
      badgeEl.textContent = `${tag}${rolePart} · ${Math.round(rect.width)}×${Math.round(rect.height)}`;
      badgeEl.classList.toggle("inside", rect.top < 28);
      boxEl.classList.add("visible");
    }

    function onMouseMove(ev) {
      const target = resolveElementAtPoint(ev.clientX, ev.clientY, ev.target);
      updateHover(target);
    }

    function swallowMouse(ev) {
      ev.preventDefault?.();
      ev.stopImmediatePropagation?.();
    }

    function onClick(ev) {
      ev.preventDefault?.();
      ev.stopImmediatePropagation?.();
      const target = resolveElementAtPoint(ev.clientX, ev.clientY, ev.target) || hovered;
      if (!target || target.nodeType !== 1 || isOwnNode(target)) {
        finish({ ok: false, canceled: true });
        return;
      }
      const secret = isSecretElement(target);
      const rect = target.getBoundingClientRect
        ? target.getBoundingClientRect()
        : { left: 0, top: 0, width: 0, height: 0 };
      finish({
        ok: true,
        selector: buildSelector(target),
        tagName: String(target.tagName || "").toLowerCase(),
        role: inferRole(target),
        label: computeLabel(target, secret),
        text: readElementText(target, secret),
        htmlPreview: buildSafeHtmlPreview(target, secret),
        box: {
          x: Math.round(rect.left),
          y: Math.round(rect.top),
          width: Math.round(rect.width),
          height: Math.round(rect.height),
          dpr: Number(window.devicePixelRatio || 1),
          viewportWidth: Math.round(window.innerWidth || 0),
          viewportHeight: Math.round(window.innerHeight || 0),
        },
      });
    }

    function onKeyDown(ev) {
      if (ev.key === "Escape") {
        ev.preventDefault?.();
        ev.stopImmediatePropagation?.();
        finish({ ok: false, canceled: true });
      }
    }

    window.addEventListener("mousemove", onMouseMove, true);
    window.addEventListener("pointerdown", swallowMouse, true);
    window.addEventListener("mousedown", swallowMouse, true);
    window.addEventListener("mouseup", swallowMouse, true);
    window.addEventListener("click", onClick, true);
    window.addEventListener("keydown", onKeyDown, true);
    timeoutId = setTimeout(() => finish({ ok: false, canceled: true }), 60000);

    globalThis[SESSION_KEY] = {
      cleanup,
      cancel: () => finish({ ok: false, canceled: true }),
    };
  });
}

export function startRegionSelectInPage() {
  const SESSION_KEY = Symbol.for("agy.region_select.v1");
  const OWN_KEY = Symbol.for("agy.own_hosts.v1");

  try {
    globalThis[SESSION_KEY]?.cancel?.();
  } catch {}

  let ownHosts = globalThis[OWN_KEY];
  if (!(ownHosts instanceof WeakSet)) {
    ownHosts = new WeakSet();
    globalThis[OWN_KEY] = ownHosts;
  }

  const host = document.createElement("div");
  ownHosts.add(host);
  host.setAttribute(
    "style",
    "all:initial !important;display:block !important;position:fixed !important;inset:0 !important;" +
      "margin:0 !important;padding:0 !important;border:0 !important;width:auto !important;height:auto !important;" +
      "background:transparent !important;overflow:hidden !important;pointer-events:auto !important;" +
      "cursor:crosshair !important;user-select:none !important;z-index:2147483647 !important;"
  );

  const shadow = host.attachShadow({ mode: "closed" });
  const style = document.createElement("style");
  style.textContent = `
    :host {
      all: initial !important;
      display: block !important;
      position: fixed !important;
      inset: 0 !important;
      cursor: crosshair !important;
      user-select: none !important;
      pointer-events: auto !important;
      z-index: 2147483647 !important;
      background: transparent !important;
    }
    .backdrop {
      position: fixed;
      inset: 0;
      cursor: crosshair;
      background: rgba(15, 23, 42, 0.34);
    }
    .backdrop.dragging {
      background: transparent;
    }
    .pill {
      position: fixed;
      top: 14px;
      left: 50%;
      transform: translateX(-50%);
      padding: 7px 14px;
      border-radius: 999px;
      background: rgba(17, 24, 39, 0.94);
      color: #f9fafb;
      border: 1px solid rgba(99, 102, 241, 0.7);
      box-shadow: 0 8px 24px rgba(0, 0, 0, 0.35);
      font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif;
      font-size: 12px;
      font-weight: 600;
      white-space: nowrap;
      pointer-events: none;
    }
    .selection {
      position: fixed;
      display: none;
      border: 2px solid #6366f1;
      background: rgba(99, 102, 241, 0.08);
      box-shadow: 0 0 0 99999px rgba(15, 23, 42, 0.38);
      pointer-events: none;
    }
    .selection.active {
      display: block;
    }
    .dims {
      position: absolute;
      right: 0;
      bottom: -24px;
      padding: 2px 7px;
      border-radius: 4px;
      background: #4f46e5;
      color: #ffffff;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 11px;
      font-weight: 600;
      white-space: nowrap;
    }
  `;

  const backdrop = document.createElement("div");
  backdrop.className = "backdrop";
  const selectionEl = document.createElement("div");
  selectionEl.className = "selection";
  const dimsEl = document.createElement("span");
  dimsEl.className = "dims";
  selectionEl.appendChild(dimsEl);
  const pill = document.createElement("div");
  pill.className = "pill";
  pill.textContent = "Drag to select region (or click for full view) · Esc to cancel";

  shadow.append(style, backdrop, selectionEl, pill);
  (document.documentElement || document.body).appendChild(host);

  let usedPopover = false;
  if (typeof host.showPopover === "function") {
    try {
      host.setAttribute("popover", "manual");
      host.showPopover();
      usedPopover = true;
    } catch {
      try {
        host.removeAttribute("popover");
      } catch {}
    }
  }

  return new Promise((resolve) => {
    let settled = false;
    let dragging = false;
    let startX = 0;
    let startY = 0;
    let curX = 0;
    let curY = 0;
    let timeoutId = null;

    function cleanup() {
      if (timeoutId != null) {
        clearTimeout(timeoutId);
        timeoutId = null;
      }
      window.removeEventListener("mousedown", onMouseDown, true);
      window.removeEventListener("mousemove", onMouseMove, true);
      window.removeEventListener("mouseup", onMouseUp, true);
      window.removeEventListener("pointercancel", onAbortDrag, true);
      window.removeEventListener("blur", onAbortDrag, true);
      window.removeEventListener("keydown", onKeyDown, true);
      if (usedPopover && typeof host.hidePopover === "function") {
        try {
          host.hidePopover();
        } catch {}
      }
      try {
        host.remove();
      } catch {}
      if (globalThis[SESSION_KEY]?.cleanup === cleanup) {
        delete globalThis[SESSION_KEY];
      }
    }

    function finish(result) {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(result);
    }

    function renderSelection() {
      const x = Math.min(startX, curX);
      const y = Math.min(startY, curY);
      const width = Math.abs(curX - startX);
      const height = Math.abs(curY - startY);
      selectionEl.style.left = `${Math.round(x)}px`;
      selectionEl.style.top = `${Math.round(y)}px`;
      selectionEl.style.width = `${Math.round(width)}px`;
      selectionEl.style.height = `${Math.round(height)}px`;
      dimsEl.textContent = `${Math.round(width)}×${Math.round(height)}`;
    }

    function onMouseDown(ev) {
      if (typeof ev.button === "number" && ev.button !== 0) return;
      ev.preventDefault?.();
      ev.stopImmediatePropagation?.();
      dragging = true;
      startX = Number(ev.clientX || 0);
      startY = Number(ev.clientY || 0);
      curX = startX;
      curY = startY;
      backdrop.classList.add("dragging");
      selectionEl.classList.add("active");
      renderSelection();
    }

    function onMouseMove(ev) {
      if (!dragging) return;
      ev.preventDefault?.();
      ev.stopImmediatePropagation?.();
      curX = Number(ev.clientX || 0);
      curY = Number(ev.clientY || 0);
      renderSelection();
    }

    function onMouseUp(ev) {
      if (!dragging) return;
      ev.preventDefault?.();
      ev.stopImmediatePropagation?.();
      dragging = false;
      curX = Number(ev.clientX ?? curX);
      curY = Number(ev.clientY ?? curY);
      const vw = Math.max(1, Math.round(window.innerWidth || 0));
      const vh = Math.max(1, Math.round(window.innerHeight || 0));
      const dpr = Number(window.devicePixelRatio || 1);
      const x1 = Math.max(0, Math.min(vw, Math.min(startX, curX)));
      const y1 = Math.max(0, Math.min(vh, Math.min(startY, curY)));
      const x2 = Math.max(0, Math.min(vw, Math.max(startX, curX)));
      const y2 = Math.max(0, Math.min(vh, Math.max(startY, curY)));
      const width = Math.round(x2 - x1);
      const height = Math.round(y2 - y1);
      const fullView = width < 8 && height < 8;
      finish({
        ok: true,
        fullView,
        box: fullView
          ? { x: 0, y: 0, width: vw, height: vh, dpr, viewportWidth: vw, viewportHeight: vh }
          : { x: Math.round(x1), y: Math.round(y1), width, height, dpr, viewportWidth: vw, viewportHeight: vh },
      });
    }

    function onAbortDrag() {
      if (!dragging) return;
      dragging = false;
      backdrop.classList.remove("dragging");
      selectionEl.classList.remove("active");
      finish({ ok: false, canceled: true });
    }

    function onKeyDown(ev) {
      if (ev.key === "Escape") {
        ev.preventDefault?.();
        ev.stopImmediatePropagation?.();
        finish({ ok: false, canceled: true });
      }
    }

    window.addEventListener("mousedown", onMouseDown, true);
    window.addEventListener("mousemove", onMouseMove, true);
    window.addEventListener("mouseup", onMouseUp, true);
    window.addEventListener("pointercancel", onAbortDrag, true);
    window.addEventListener("blur", onAbortDrag, true);
    window.addEventListener("keydown", onKeyDown, true);
    timeoutId = setTimeout(() => finish({ ok: false, canceled: true }), 60000);

    globalThis[SESSION_KEY] = {
      cleanup,
      cancel: () => finish({ ok: false, canceled: true }),
    };
  });
}

export function readPageSelectionInPage() {
  const MAX_CHARS = 24000;
  const SECRET_SEEN_KEY = Symbol.for("agy.secret_fields.v1");
  const SECRET_AUTOCOMPLETE = new Set([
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
  const SECRET_JOINED = [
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
  ];
  const SECRET_WORDS = new Set([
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
  ]);

  function isSecretField(el) {
    if (!el || el.nodeType !== 1) return false;
    const seen = globalThis[SECRET_SEEN_KEY];
    if (seen instanceof WeakSet && seen.has(el)) return true;
    const tag = String(el.tagName || "").toUpperCase();
    const attrType = String(el.getAttribute?.("type") || "").toLowerCase();
    const propType = String(el.type || "").toLowerCase();
    if (tag === "INPUT" && (attrType === "password" || propType === "password")) return true;
    try {
      const cs = (el.ownerDocument?.defaultView || window).getComputedStyle?.(el);
      const masked = String(cs?.webkitTextSecurity || cs?.getPropertyValue?.("-webkit-text-security") || "").toLowerCase();
      if (masked && masked !== "none") return true;
    } catch {}
    const ac = String(el.getAttribute?.("autocomplete") || "")
      .toLowerCase()
      .trim()
      .split(/\s+/)
      .filter(Boolean);
    if (ac.some((t) => SECRET_AUTOCOMPLETE.has(t))) return true;
    if (tag === "INPUT" || tag === "TEXTAREA" || el.isContentEditable) {
      const hints = [
        el.getAttribute?.("name"),
        el.id,
        el.getAttribute?.("aria-label"),
        el.getAttribute?.("placeholder"),
      ];
      try {
        for (const lbl of Array.from(el.labels || []).slice(0, 4)) {
          hints.push(lbl?.textContent || "");
        }
      } catch {}
      const words = hints
        .map((h) => String(h || "").slice(0, 200))
        .join(" ")
        .replace(/([a-z])([A-Z])/g, "$1 $2")
        .toLowerCase()
        .split(/[^a-z0-9]+/)
        .filter(Boolean);
      const joined = words.join("");
      if (SECRET_JOINED.some((w) => joined.includes(w))) return true;
      if (words.some((w) => SECRET_WORDS.has(w) || /^otp|otp$/.test(w))) return true;
    }
    return false;
  }

  function hasSecretAncestor(node) {
    let cur = node && node.nodeType === 1 ? node : node?.parentElement || node?.parentNode || null;
    let hops = 0;
    while (cur && hops < 12) {
      if (cur.nodeType === 1 && isSecretField(cur)) return true;
      cur = cur.parentElement || cur.parentNode || null;
      hops += 1;
    }
    return false;
  }

  // Follow nested open shadow roots to find the deepest activeElement.
  let active = document.activeElement || null;
  let shadowDepth = 0;
  while (active && active.shadowRoot && active.shadowRoot.activeElement && shadowDepth < 8) {
    active = active.shadowRoot.activeElement;
    shadowDepth += 1;
  }

  let text = "";
  const activeIsSecret = Boolean(active && isSecretField(active));

  // 1. Check active <input> / <textarea> selection first (never reading password/secret inputs!).
  if (active && !activeIsSecret) {
    const tag = String(active.tagName || "").toUpperCase();
    if ((tag === "INPUT" || tag === "TEXTAREA") && typeof active.value === "string") {
      const start = Number(active.selectionStart);
      const end = Number(active.selectionEnd);
      if (Number.isFinite(start) && Number.isFinite(end) && end > start) {
        text = active.value.slice(start, end).trim();
      }
    }
  }

  // 2. Standard window.getSelection() (guarded against secret fields / contenteditable secrets).
  if (!text && !activeIsSecret) {
    try {
      const sel = window.getSelection?.();
      if (sel) {
        const anchorSecret = sel.anchorNode ? hasSecretAncestor(sel.anchorNode) : false;
        const focusSecret = sel.focusNode ? hasSecretAncestor(sel.focusNode) : false;
        if (!anchorSecret && !focusSecret) {
          text = String(sel.toString?.() || "").trim();
        }
      }
    } catch {}
  }

  // 3. Google Docs / Slides / Sheets detection + safe synthetic copy-event recovery when selection is empty.
  const host = String(location?.hostname || "").toLowerCase();
  const docsSurface =
    document.querySelector?.(".kix-appview-editor") ||
    document.querySelector?.(".punch-viewer-content") ||
    document.querySelector?.("#waffle-grid-container") ||
    null;
  const isGoogleDocs = Boolean((host === "docs.google.com" || host.endsWith(".docs.google.com")) && docsSurface);

  if (isGoogleDocs && !text) {
    try {
      const DT = globalThis.DataTransfer || window.DataTransfer;
      const CE = globalThis.ClipboardEvent || window.ClipboardEvent;
      if (typeof DT === "function" && typeof CE === "function") {
        const targets = [];
        try {
          const textEventIframe = document.querySelector?.(".docs-texteventtarget-iframe");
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

  const truncated = text.length > MAX_CHARS;
  return {
    ok: true,
    text: text.slice(0, MAX_CHARS),
    truncated,
    isGoogleDocs,
    url: String(location?.href || ""),
    title: String(document?.title || ""),
  };
}

export function updateTabFaviconBadgeInPage(mode) {
  const KEY = Symbol.for("agy.orig_favicon.v1");
  const normalizedMode = String(mode || "restore").toLowerCase();

  function restoreOriginal(st) {
    if (!st) return;
    if (st.cspListener) {
      try {
        document.removeEventListener("securitypolicyviolation", st.cspListener, true);
      } catch {}
      st.cspListener = null;
    }
    for (const entry of st.entries || []) {
      try {
        if (!entry.el) continue;
        if (entry.hadHref) {
          entry.el.setAttribute("href", entry.href);
        } else {
          entry.el.removeAttribute("href");
        }
      } catch {}
    }
    if (st.createdEl) {
      try {
        st.createdEl.remove();
      } catch {}
      st.createdEl = null;
    }
  }

  if (normalizedMode === "restore") {
    const existing = globalThis[KEY];
    restoreOriginal(existing);
    delete globalThis[KEY];
    return { ok: true, mode: "restore", restored: true };
  }

  let state = globalThis[KEY];
  if (!state || typeof state !== "object") {
    const links = Array.from(document.querySelectorAll?.('link[rel*="icon"]') || []);
    const entries = links.map((el) => ({
      el,
      hadHref: Boolean(el.hasAttribute?.("href") || el.getAttribute?.("href") != null),
      href: String(el.getAttribute?.("href") ?? el.href ?? ""),
    }));
    let createdEl = null;
    if (entries.length === 0) {
      createdEl = document.createElement("link");
      createdEl.setAttribute("rel", "icon");
      (document.head || document.documentElement)?.appendChild(createdEl);
    }
    state = {
      entries,
      createdEl,
      origHref: entries[0]?.href || "",
      cspBlocked: false,
      cspListener: null,
    };
    globalThis[KEY] = state;
  }

  if (state.cspBlocked) {
    return { ok: true, mode: normalizedMode, cspBlocked: true, restored: false };
  }

  let svg = "";
  if (normalizedMode === "active") {
    svg =
      '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">' +
      '<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1">' +
      '<stop offset="0%" stop-color="#6366f1"/><stop offset="100%" stop-color="#06b6d4"/>' +
      "</linearGradient></defs>" +
      '<circle cx="16" cy="16" r="13.5" fill="#0f172a" stroke="url(#g)" stroke-width="3"/>' +
      '<path d="M11 8.5L23 15.6L16.7 17.5L14 23.5L11 8.5Z" fill="#06b6d4" stroke="#ffffff" stroke-width="1.4" stroke-linejoin="round"/>' +
      "</svg>";
  } else if (normalizedMode === "deliverable") {
    svg =
      '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">' +
      '<circle cx="16" cy="16" r="13" fill="#052e16" stroke="#22c55e" stroke-width="3"/>' +
      '<circle cx="16" cy="16" r="6.5" fill="#22c55e"/>' +
      "</svg>";
  } else if (normalizedMode === "handoff") {
    svg =
      '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">' +
      '<circle cx="16" cy="16" r="13" fill="#422006" stroke="#facc15" stroke-width="3"/>' +
      '<circle cx="16" cy="16" r="6.5" fill="#facc15"/>' +
      "</svg>";
  } else {
    return { ok: false, mode: normalizedMode, error: "unknown_mode" };
  }

  const dataUrl = `data:image/svg+xml,${encodeURIComponent(svg)}`;

  // Register a one-shot CSP violation listener so strict `img-src` policies fall back cleanly.
  if (state.cspListener) {
    try {
      document.removeEventListener("securitypolicyviolation", state.cspListener, true);
    } catch {}
    state.cspListener = null;
  }
  const onCspViolation = (ev) => {
    const dir = String(ev?.effectiveDirective || ev?.violatedDirective || "").toLowerCase();
    const blocked = String(ev?.blockedURI || "").toLowerCase();
    const isOurFavicon =
      blocked === "data" || blocked === dataUrl.toLowerCase() || blocked.startsWith("data:image/svg+xml");
    if (dir.includes("img-src") && isOurFavicon) {
      state.cspBlocked = true;
      restoreOriginal(state);
    }
  };
  state.cspListener = onCspViolation;
  try {
    document.addEventListener("securitypolicyviolation", onCspViolation, { capture: true });
  } catch {}

  const targets = state.entries.length > 0 ? state.entries.map((e) => e.el) : state.createdEl ? [state.createdEl] : [];
  for (const linkEl of targets) {
    try {
      linkEl.setAttribute("href", dataUrl);
    } catch {}
  }

  return { ok: true, mode: normalizedMode, href: dataUrl, restored: false };
}
