/**
 * Single Lazy Content Runtime — Action & Frame-Geometry handlers:
 * - `resolve_ref`: resolves ref in `agy.ref_map.v2` with SPA pathname guard, deterministic same-route
 *   self-healing, 5-point unoccluded hit-point selection, canonical binding facts, and viewport-local CSS box.
 * - `form_input`: React/Vue realm-safe batch setter with hard block on `agySecretField(el).strong` (OOPIF-ready).
 * - `select_option`: native `<select>` + ARIA listbox option selector (OOPIF-ready).
 * - `frame_rects`: visible `<iframe>` content-box geometry for SW OOPIF coordinate projection.
 */

import type {
  ContentRpcErrorResponse,
  FormInputArgs,
  FormInputFieldResult,
  FormInputResponse,
  FrameRectInfo,
  FrameRectsArgs,
  FrameRectsResponse,
  ResolveRefArgs,
  ResolveRefResponse,
  SelectOptionArgs,
  SelectOptionResponse,
} from "../shared/protocol.js";
import { agyClickReaches, describeElementFacts, inferRole, resolveAbsHref } from "./binding_facts.js";
import {
  formatRouteForError,
  getCurrentLocationUrl,
  getCurrentPathname,
  hasAnyRefEntries,
  isEntryRouteCompatible,
  lookupRefEntryRaw,
} from "./ref_store.js";
import { agySecretField } from "./secret_field.js";
import {
  agyVisElementVisible,
  agyVisName,
  collectElementsDeep,
  cssEscapeSafe,
  getShadowRoot,
  queryAllDeep,
  resetVisibilityCaches,
} from "./visibility.js";

const RISKY_HEAL_RE =
  /\b(pay|buy|purchase|checkout|delete|remove|erase|destroy|transfer|wire|send|submit|confirm|approve|authorize|password)\b/i;
const RISKY_LABEL_RE =
  /\b(pay|buy|purchase|checkout|delete|remove|erase|transfer|wire|send|confirm|approve|authorize|password|order)\b/i;

function stripCounts(s: string): string {
  return s
    .replace(/\(\s*\d[\d,.]*\s*\)|\b\d[\d,.]*\b/g, "#")
    .replace(/\s+/g, " ")
    .trim();
}

function parseCheckboxBool(val: unknown): boolean {
  if (typeof val === "boolean") return val;
  if (typeof val === "number") return val !== 0;
  const s = String(val ?? "").trim().toLowerCase();
  if (["false", "0", "no", "off", "unchecked", ""].includes(s)) return false;
  return true;
}

export function resolveRef(args: ResolveRefArgs): ResolveRefResponse | ContentRpcErrorResponse {
  resetVisibilityCaches();

  const refId = String(args?.refId ?? args?.ref_id ?? "").trim();
  const actionLabel = String(args?.actionLabel ?? args?.action_label ?? "click");
  const scrollIntoView = args?.scrollIntoView ?? args?.scroll_into_view ?? true;
  const expectedBindingHash = args?.expectedBindingHash ?? args?.expected_binding_hash ?? null;

  if (!refId) {
    return { ok: false, error: "ref_id is required for resolve_ref." };
  }

  const entry = lookupRefEntryRaw(refId);
  if (!entry) {
    return {
      ok: false,
      error: `Element ${refId} not found. Run browser_read_page again to refresh refs.`,
    };
  }

  // CRITICAL SPA ROUTE GUARD: never resolve or self-heal a ref from Route A onto Route B!
  if (!isEntryRouteCompatible(entry)) {
    return {
      ok: false,
      stale_route: true,
      error: `Stale ref safety guard: ${refId} belongs to route ${formatRouteForError(entry.url || "", entry.pathname)} (current route is ${formatRouteForError(getCurrentLocationUrl(), getCurrentPathname())}). Re-run browser_read_page.`,
    };
  }

  let el: Element | undefined = entry.weakRef?.deref?.();
  let healed = false;
  const frameChain = entry.frameChain || [];

  // Deterministic zero-LLM same-route self-healing when React/Vue remounted the exact same control.
  if ((!el || !el.isConnected) && entry.meta && frameChain.length === 0) {
    const meta = entry.meta;
    if (!RISKY_HEAL_RE.test(meta.name || "")) {
      let best: Element | null = null;
      let bestScore = 0;
      let secondScore = 0;
      const selector = meta.id
        ? `#${cssEscapeSafe(meta.id)}`
        : meta.testId
          ? `[data-testid="${cssEscapeSafe(meta.testId)}"]`
          : meta.tag
            ? meta.tag.toLowerCase()
            : "button, a, input, select, textarea, [role]";
      const pool = queryAllDeep(document, selector, 140);
      for (const cand of pool) {
        if (!cand.isConnected) continue;
        const r = cand.getBoundingClientRect();
        if (r.width <= 0 || r.height <= 0) continue;
        let score = 0;
        if (meta.id && cand.id === meta.id) score += 100;
        if (meta.testId && cand.getAttribute?.("data-testid") === meta.testId) score += 100;
        const cName = agyVisName(cand).name.trim().slice(0, 120);
        if (meta.name && cName && cName.toLowerCase() === meta.name.toLowerCase()) score += 70;
        if (meta.ariaLabel && cand.getAttribute?.("aria-label") === meta.ariaLabel) score += 40;
        if (meta.href && cand.getAttribute?.("href") === meta.href) score += 40;
        if ((window.innerWidth || 0) > 0 && (window.innerHeight || 0) > 0) {
          const dx = (r.left + r.width / 2) / window.innerWidth - (meta.normX ?? 0.5);
          const dy = (r.top + r.height / 2) / window.innerHeight - (meta.normY ?? 0.5);
          if (Math.hypot(dx, dy) < 0.12) score += 20;
        }
        if (score > bestScore) {
          secondScore = bestScore;
          bestScore = score;
          best = cand;
        } else if (score > secondScore) {
          secondScore = score;
        }
      }
      if (best && bestScore >= 80 && bestScore - secondScore >= 30) {
        el = best;
        healed = true;
        entry.weakRef = new WeakRef(best);
      }
    }
  }

  if (!el || !el.isConnected) {
    return {
      ok: false,
      error: `Element ${refId} is detached from the DOM. Run browser_read_page again.`,
    };
  }

  const liveFrames: HTMLIFrameElement[] = [];
  for (const frameWeak of frameChain) {
    const f = frameWeak?.deref?.();
    if (!f || !f.isConnected) {
      return {
        ok: false,
        error: `Parent iframe for ${refId} was detached. Run browser_read_page again.`,
      };
    }
    liveFrames.push(f);
  }

  if (scrollIntoView) {
    for (const f of liveFrames) {
      try {
        f.scrollIntoView?.({ block: "center", inline: "center", behavior: "instant" });
      } catch {}
    }
    try {
      el.scrollIntoView?.({ block: "center", inline: "center", behavior: "instant" });
    } catch {}
  }

  let localRect = el.getBoundingClientRect();
  if (localRect.width <= 0 || localRect.height <= 0) {
    return { ok: false, error: `Element ${refId} is not visible (0-sized box).` };
  }
  if (
    (actionLabel === "click" || actionLabel === "type" || actionLabel === "select") &&
    ((el as HTMLInputElement).disabled || el.getAttribute?.("aria-disabled") === "true")
  ) {
    return { ok: false, error: `Element ${refId} is disabled and cannot be interacted with.` };
  }

  function computeOffsets(): [number, number] {
    let xOff = 0;
    let yOff = 0;
    for (const f of liveFrames) {
      const fr = f.getBoundingClientRect();
      const fWin = f.ownerDocument?.defaultView || window;
      const fst = fWin.getComputedStyle(f);
      xOff += fr.left + (parseFloat(fst.borderLeftWidth) || 0) + (parseFloat(fst.paddingLeft) || 0);
      yOff += fr.top + (parseFloat(fst.borderTopWidth) || 0) + (parseFloat(fst.paddingTop) || 0);
    }
    return [xOff, yOff];
  }

  const ownerDoc = el.ownerDocument || document;
  const ownerWin = ownerDoc.defaultView || window;
  const tagUpper = String(el.tagName || "").toUpperCase();
  const inputType = String(el.getAttribute?.("type") || "text").toLowerCase();

  const named = agyVisName(el);
  const curName = (named.name || named.hiddenLabel).slice(0, 120);
  const bindingFacts = describeElementFacts(el);
  const riskSources = bindingFacts.riskSources;
  const riskText = riskSources.join(" | ");

  const fpParts = String(entry.fingerprint || "").split(":");
  const expectedTag = fpParts[0] || "";
  const expectedRole = fpParts[1] || "";
  const expectedName = fpParts.slice(2).join(":");
  if (expectedTag && tagUpper !== expectedTag) {
    return {
      ok: false,
      error: `Stale ref safety guard: ${refId} changed from ${expectedTag} to ${tagUpper}. Re-run browser_read_page.`,
    };
  }

  const curRole = inferRole(el);
  const isClickableGuard =
    tagUpper === "BUTTON" ||
    tagUpper === "A" ||
    (tagUpper === "INPUT" && (inputType === "submit" || inputType === "button" || inputType === "reset")) ||
    ["button", "link", "menuitem", "tab"].includes(curRole) ||
    ["button", "link", "menuitem", "tab"].includes(expectedRole);
  const normExpected = expectedName.replace(/\s+/g, " ").trim().toLowerCase();
  const normCurrent = curName.replace(/\s+/g, " ").trim().toLowerCase();
  const labelDrifted =
    Boolean(normExpected) &&
    Boolean(normCurrent) &&
    normCurrent !== normExpected &&
    (RISKY_LABEL_RE.test(normExpected) ||
      RISKY_LABEL_RE.test(normCurrent) ||
      RISKY_LABEL_RE.test(riskText) ||
      stripCounts(normCurrent) !== stripCounts(normExpected));

  if (isClickableGuard && labelDrifted) {
    return {
      ok: false,
      error: `Stale ref safety guard: ${refId} label changed from ${JSON.stringify(expectedName)} to ${JSON.stringify(curName)}. Re-run browser_read_page.`,
    };
  }

  if (expectedBindingHash && bindingFacts.hash !== expectedBindingHash) {
    return {
      ok: false,
      error: `Binding hash mismatch for ${refId}. Element changed after approval; re-run browser_read_page.`,
    };
  }

  function findStickyBarAncestor(node: Element): { el: Element; rect: DOMRect } | null {
    let cur: Element | null = node;
    for (let d = 0; d < 8 && cur && cur.nodeType === 1; d += 1) {
      const roleAttr = String(cur.getAttribute?.("role") || "").toLowerCase();
      if (
        String(cur.tagName || "").toUpperCase() === "DIALOG" ||
        roleAttr === "dialog" ||
        roleAttr === "alertdialog" ||
        cur.getAttribute?.("aria-modal") === "true"
      ) {
        return null;
      }
      const st = ownerWin.getComputedStyle?.(cur);
      if (st && (st.position === "fixed" || st.position === "sticky")) {
        const r = cur.getBoundingClientRect();
        if (r.height > 0 && r.height < (ownerWin.innerHeight || 800) * 0.45) {
          return { el: cur, rect: r };
        }
        return null;
      }
      const rn: Node | null = typeof cur.getRootNode === "function" ? cur.getRootNode() : null;
      cur = cur.parentElement || (rn && (rn as ShadowRoot).host) || null;
    }
    return null;
  }

  function findScrollableAncestor(node: Element): Element | null {
    const rn0: Node | null = typeof node.getRootNode === "function" ? node.getRootNode() : null;
    let cur: Element | null = node.parentElement || (rn0 && (rn0 as ShadowRoot).host) || null;
    while (cur && cur !== ownerDoc.documentElement && cur !== ownerDoc.body) {
      const st = ownerWin.getComputedStyle?.(cur);
      if (
        st &&
        (st.overflowY === "auto" || st.overflowY === "scroll" || st.overflowY === "overlay") &&
        cur.scrollHeight > cur.clientHeight + 8
      ) {
        return cur;
      }
      const rn: Node | null = typeof cur.getRootNode === "function" ? cur.getRootNode() : null;
      cur = cur.parentElement || (rn && (rn as ShadowRoot).host) || null;
    }
    return null;
  }

  let [ox, oy] = computeOffsets();
  let absLeft = localRect.left + ox;
  let absTop = localRect.top + oy;
  let clickX = absLeft + localRect.width / 2;
  let clickY = absTop + localRect.height / 2;
  let nudgedScroll = false;

  const canHitTest =
    typeof ownerDoc.elementsFromPoint === "function" || typeof ownerDoc.elementFromPoint === "function";

  if ((actionLabel === "click" || actionLabel === "type") && canHitTest) {
    let hitFound = false;
    let occluderLabel = "";
    for (let attempt = 0; attempt < 3; attempt += 1) {
      localRect = el.getBoundingClientRect();
      [ox, oy] = computeOffsets();
      absLeft = localRect.left + ox;
      absTop = localRect.top + oy;
      const insetX = Math.min(8, localRect.width * 0.18);
      const insetY = Math.min(8, localRect.height * 0.18);
      const pts: Array<[number, number]> = [
        [localRect.left + localRect.width / 2, localRect.top + localRect.height / 2],
        [localRect.left + insetX, localRect.top + insetY],
        [localRect.right - insetX, localRect.top + insetY],
        [localRect.left + insetX, localRect.bottom - insetY],
        [localRect.right - insetX, localRect.bottom - insetY],
      ];
      let firstOccluder: Element | null = null;
      occluderLabel = "";
      for (const [px, py] of pts) {
        if (px < 0 || py < 0 || px > (ownerWin.innerWidth || 1280) || py > (ownerWin.innerHeight || 800)) continue;
        if (px + ox < 0 || py + oy < 0 || px + ox > (window.innerWidth || 1280) || py + oy > (window.innerHeight || 800)) {
          continue;
        }
        const reach = agyClickReaches(el, liveFrames, px + ox, py + oy, true);
        if (reach.ok) {
          clickX = px + ox;
          clickY = py + oy;
          hitFound = true;
          break;
        }
        const topHit = reach.occluder;
        if (!firstOccluder && topHit && topHit.nodeType === 1) {
          firstOccluder = topHit;
          const rAttr = topHit.getAttribute?.("role");
          occluderLabel = `${String(topHit.tagName || "").toLowerCase()}${rAttr ? `[role=${rAttr}]` : ""}`;
        }
      }
      if (hitFound) break;
      if (scrollIntoView && attempt < 2 && firstOccluder) {
        const sticky = findStickyBarAncestor(firstOccluder);
        if (sticky) {
          const isTopBar = sticky.rect.top + sticky.rect.height / 2 < (ownerWin.innerHeight || 800) / 2;
          const delta = isTopBar ? -(sticky.rect.height + 28) : sticky.rect.height + 28;
          const scrollParent = findScrollableAncestor(el);
          if (scrollParent && typeof scrollParent.scrollBy === "function") {
            scrollParent.scrollBy({ top: delta, behavior: "instant" });
          } else {
            ownerWin.scrollBy?.({ top: delta, behavior: "instant" });
          }
          nudgedScroll = true;
          continue;
        }
      }
      break;
    }
    if (!hitFound && occluderLabel) {
      return {
        ok: false,
        error: `Element ${refId} is occluded by ${occluderLabel}. Dismiss the modal/overlay or scroll first.`,
      };
    }
  }

  const isPassword = agySecretField(el).strong;
  const absHref = tagUpper === "A" ? resolveAbsHref(el.getAttribute?.("href") || "", el.baseURI) : "";
  const formAction = resolveAbsHref(
    el.getAttribute?.("formaction") || el.closest?.("form")?.getAttribute?.("action") || "",
    el.baseURI
  );
  const label = named.name.slice(0, 120) || tagUpper.toLowerCase();

  return {
    ok: true,
    ref_id: refId,
    frame_prefix: "framePrefix" in entry && typeof entry.framePrefix === "string" ? entry.framePrefix : "f0",
    url: getCurrentLocationUrl(),
    x: clickX,
    y: clickY,
    box: {
      left: absLeft,
      top: absTop,
      width: localRect.width,
      height: localRect.height,
    },
    width: localRect.width,
    height: localRect.height,
    tagName: tagUpper,
    isContentEditable: Boolean((el as HTMLElement).isContentEditable),
    isPassword,
    inIframe: liveFrames.length > 0,
    healed,
    nudgedScroll,
    href: absHref,
    formAction,
    bindingHash: bindingFacts.hash,
    label,
    riskText,
    riskSources,
    facts: bindingFacts.facts,
  };
}

export async function applyFormInput(args: FormInputArgs): Promise<FormInputResponse> {
  const fields = Array.isArray(args?.fields) ? args.fields : [];
  const approvedByUser = Boolean(args?.approvedByUser ?? args?.approved_by_user ?? false);
  if (!hasAnyRefEntries()) {
    return { ok: false, url: getCurrentLocationUrl(), results: [], error: "No ref map available. Run browser_read_page first." };
  }

  const results: FormInputFieldResult[] = [];

  for (const field of fields) {
    const refId = String(field?.ref_id ?? field?.refId ?? "").trim();
    const entry = lookupRefEntryRaw(refId);
    if (!entry) {
      results.push({ ref_id: refId, ok: false, error: "Element detached or not found" });
      continue;
    }
    if (!isEntryRouteCompatible(entry)) {
      results.push({
        ref_id: refId,
        ok: false,
        error: `Stale ref safety guard: ${refId} belongs to route ${formatRouteForError(entry.url || "", entry.pathname)} (current route is ${formatRouteForError(getCurrentLocationUrl(), getCurrentPathname())}).`,
      });
      continue;
    }

    const el = entry.weakRef?.deref?.();
    if (!el || !el.isConnected) {
      results.push({ ref_id: refId, ok: false, error: "Element detached or not found" });
      continue;
    }

    const htmlEl = el as HTMLElement & {
      value?: string;
      checked?: boolean;
      disabled?: boolean;
      min?: string;
      max?: string;
      options?: HTMLOptionsCollection;
      _valueTracker?: { setValue?: (v: string) => void };
    };
    const tag = String(el.tagName || "").toUpperCase();
    const type = String(el.getAttribute?.("type") || "text").toLowerCase();
    const role = String(el.getAttribute?.("role") || "").trim().toLowerCase();

    // Hard block on `agySecretField(el).strong` (password, show-password toggle, -webkit-text-security, cc-*/otp autocomplete).
    // Weak secret fields (API Key, SSN, Private Key, CVV, recovery phrase) require explicit user approval.
    const secretInfo = agySecretField(el);
    if (secretInfo.strong) {
      results.push({
        ref_id: refId,
        ok: false,
        error: "Blocked automated fill on password/sensitive input. Enter credentials manually.",
      });
      continue;
    }
    if (secretInfo.secret && !approvedByUser) {
      results.push({
        ref_id: refId,
        ok: false,
        needsApproval: true,
        secretHint: true,
        error: "Sensitive field (API key, SSN, CVV, card, or secret token) requires explicit user approval before automated fill.",
      });
      continue;
    }
    if (htmlEl.disabled || el.getAttribute?.("aria-disabled") === "true") {
      results.push({ ref_id: refId, ok: false, error: "Element is disabled" });
      continue;
    }

    try {
      el.scrollIntoView?.({ block: "center", inline: "center", behavior: "instant" });
    } catch {}
    try {
      htmlEl.focus?.();
    } catch {}

    const elWin = (el.ownerDocument?.defaultView || window) as Window & {
      HTMLInputElement?: typeof HTMLInputElement;
      HTMLTextAreaElement?: typeof HTMLTextAreaElement;
      HTMLSelectElement?: typeof HTMLSelectElement;
      InputEvent?: typeof InputEvent;
      Event: typeof Event;
      DataTransfer?: typeof DataTransfer;
      ClipboardEvent?: typeof ClipboardEvent;
    };
    const elDoc = el.ownerDocument || document;
    const EvCtor = elWin.Event || Event;
    const InputEvCtor = elWin.InputEvent || EvCtor;

    try {
      if (tag === "INPUT" && (type === "checkbox" || type === "radio")) {
        const wantChecked = parseCheckboxBool(field.value);
        if (Boolean(htmlEl.checked) !== wantChecked) {
          htmlEl.click?.();
        }
        results.push({ ref_id: refId, ok: true, checked: Boolean(htmlEl.checked) });
      } else if (role === "switch" || role === "checkbox" || role === "radio") {
        const wantChecked = parseCheckboxBool(field.value);
        const curChecked = el.getAttribute?.("aria-checked") === "true";
        if (curChecked !== wantChecked) {
          htmlEl.click?.();
        }
        results.push({ ref_id: refId, ok: true, checked: el.getAttribute?.("aria-checked") === "true" });
      } else if (tag === "INPUT" && type === "range") {
        const num = Number(field.value);
        if (!Number.isFinite(num)) {
          results.push({ ref_id: refId, ok: false, error: `Invalid numeric range value: ${field.value}` });
        } else {
          const min = htmlEl.min !== undefined && htmlEl.min !== "" ? Number(htmlEl.min) : -Infinity;
          const max = htmlEl.max !== undefined && htmlEl.max !== "" ? Number(htmlEl.max) : Infinity;
          const clamped = Math.min(max, Math.max(min, num));
          const setter = elWin.HTMLInputElement?.prototype
            ? Object.getOwnPropertyDescriptor(elWin.HTMLInputElement.prototype, "value")?.set
            : undefined;
          const prevVal = String(htmlEl.value ?? "");
          const nextStr = String(clamped);
          if (setter) setter.call(el, nextStr);
          else htmlEl.value = nextStr;
          try {
            htmlEl._valueTracker?.setValue?.(prevVal === nextStr ? "" : prevVal);
          } catch {}
          el.dispatchEvent(new EvCtor("input", { bubbles: true }));
          el.dispatchEvent(new EvCtor("change", { bubbles: true }));
          results.push({ ref_id: refId, ok: true, value: String(htmlEl.value ?? nextStr) });
        }
      } else if (role === "slider") {
        const num = Number(field.value);
        if (!Number.isFinite(num)) {
          results.push({ ref_id: refId, ok: false, error: `Invalid slider value: ${field.value}` });
        } else {
          const minAttr = el.getAttribute?.("aria-valuemin");
          const maxAttr = el.getAttribute?.("aria-valuemax");
          const min = minAttr != null ? Number(minAttr) : -Infinity;
          const max = maxAttr != null ? Number(maxAttr) : Infinity;
          const clamped = Math.min(max, Math.max(min, num));
          el.setAttribute("aria-valuenow", String(clamped));
          el.dispatchEvent(new EvCtor("input", { bubbles: true }));
          el.dispatchEvent(new EvCtor("change", { bubbles: true }));
          results.push({ ref_id: refId, ok: true, value: String(clamped) });
        }
      } else if (tag === "SELECT") {
        const needle = String(field.value ?? "").trim().toLowerCase();
        const enabledOpts = Array.from(htmlEl.options || []).filter((o) => !o.disabled);
        const opt =
          enabledOpts.find((o) => String(o.value || "").toLowerCase() === needle) ||
          enabledOpts.find((o) => String(o.text || "").trim().toLowerCase() === needle) ||
          (needle ? enabledOpts.find((o) => String(o.text || "").trim().toLowerCase().includes(needle)) : null);
        if (!opt) {
          results.push({ ref_id: refId, ok: false, error: `Option not found: ${field.value}` });
        } else {
          const selectSetter = elWin.HTMLSelectElement?.prototype
            ? Object.getOwnPropertyDescriptor(elWin.HTMLSelectElement.prototype, "value")?.set
            : undefined;
          if (selectSetter) selectSetter.call(el, opt.value);
          else htmlEl.value = opt.value;
          el.dispatchEvent(new EvCtor("input", { bubbles: true }));
          el.dispatchEvent(new EvCtor("change", { bubbles: true }));
          el.dispatchEvent(new EvCtor("blur", { bubbles: true }));
          results.push({ ref_id: refId, ok: true, selected: opt.value });
        }
      } else if (tag === "INPUT" || tag === "TEXTAREA") {
        const proto =
          tag === "TEXTAREA" ? elWin.HTMLTextAreaElement?.prototype : elWin.HTMLInputElement?.prototype;
        const setter = proto ? Object.getOwnPropertyDescriptor(proto, "value")?.set : undefined;
        let nextVal = String(field.value ?? "");
        const isTemporal =
          tag === "INPUT" && (type === "date" || type === "time" || type === "datetime-local" || type === "month");
        if (isTemporal && nextVal) nextVal = nextVal.trim();
        const prevVal = String(htmlEl.value ?? "");
        if (setter) setter.call(el, nextVal);
        else htmlEl.value = nextVal;
        if (isTemporal && nextVal && !htmlEl.value) {
          const hint =
            type === "date"
              ? "YYYY-MM-DD"
              : type === "time"
                ? "HH:MM"
                : type === "month"
                  ? "YYYY-MM"
                  : "YYYY-MM-DDTHH:MM";
          results.push({
            ref_id: refId,
            ok: false,
            error: `Invalid ${type} format ${JSON.stringify(nextVal)}. Expected ISO format ${hint}.`,
          });
          continue;
        }
        try {
          htmlEl._valueTracker?.setValue?.(prevVal === nextVal ? "" : prevVal);
        } catch {}
        el.dispatchEvent(
          new InputEvCtor("input", { bubbles: true, inputType: "insertText", data: nextVal } as InputEventInit)
        );
        el.dispatchEvent(new EvCtor("change", { bubbles: true }));
        const isComboboxLike =
          role === "combobox" ||
          role === "searchbox" ||
          el.hasAttribute?.("aria-autocomplete") ||
          el.hasAttribute?.("aria-controls") ||
          el.hasAttribute?.("list");
        const shouldBlur = typeof field.blur === "boolean" ? field.blur : !isComboboxLike;
        if (shouldBlur) {
          el.dispatchEvent(new EvCtor("blur", { bubbles: true }));
        }
        results.push({
          ref_id: refId,
          ok: true,
          value_length: String(htmlEl.value ?? nextVal).length,
          ...(isTemporal ? { value: String(htmlEl.value ?? "") } : {}),
        });
      } else if (htmlEl.isContentEditable) {
        const nextVal = String(field.value ?? "");
        let inserted = false;
        let interceptedPaste = false;
        try {
          const sel = elWin.getSelection?.();
          if (sel && typeof elDoc.createRange === "function") {
            const range = elDoc.createRange();
            range.selectNodeContents(el);
            sel.removeAllRanges();
            sel.addRange(range);
          }
          const DtCtor = elWin.DataTransfer || globalThis.DataTransfer;
          const ClipCtor = elWin.ClipboardEvent || globalThis.ClipboardEvent;
          if (typeof DtCtor === "function" && typeof ClipCtor === "function") {
            const dt = new DtCtor();
            dt.setData("text/plain", nextVal);
            const beforeLen = String(htmlEl.innerText || "").length;
            const ev = new ClipCtor("paste", { bubbles: true, cancelable: true, clipboardData: dt });
            const notCancelled = el.dispatchEvent(ev);
            interceptedPaste = !notCancelled;
            if (interceptedPaste) {
              await new Promise((resolve) => setTimeout(resolve, 16));
              inserted = true;
            } else {
              const afterPaste = String(htmlEl.innerText || "");
              if (afterPaste.length !== beforeLen && afterPaste.includes(nextVal.slice(0, 24))) {
                inserted = true;
              }
            }
          }
        } catch {}
        if (!inserted && typeof elDoc.execCommand === "function") {
          try {
            inserted = Boolean(elDoc.execCommand("insertText", false, nextVal));
          } catch {
            inserted = false;
          }
        }
        if (!inserted) {
          try {
            el.dispatchEvent(
              new InputEvCtor("beforeinput", {
                bubbles: true,
                cancelable: true,
                inputType: "insertText",
                data: nextVal,
              } as InputEventInit)
            );
          } catch {}
          htmlEl.textContent = nextVal;
          el.dispatchEvent(
            new InputEvCtor("input", { bubbles: true, inputType: "insertText", data: nextVal } as InputEventInit)
          );
        }
        results.push({
          ref_id: refId,
          ok: true,
          contenteditable: true,
          ...(interceptedPaste ? { pasted: true } : {}),
        });
      } else {
        results.push({ ref_id: refId, ok: false, error: `Unsupported control tag: ${tag}` });
      }
    } catch (err) {
      results.push({ ref_id: refId, ok: false, error: err instanceof Error ? err.message : String(err) });
    }
  }

  const needsApproval = results.some((r) => Boolean(r.needsApproval));
  const secretHint = results.some((r) => Boolean(r.secretHint));
  return {
    ok: results.every((r) => r.ok),
    url: getCurrentLocationUrl(),
    results,
    ...(needsApproval ? { needsApproval: true, secretHint } : {}),
  };
}

export function selectOption(args: SelectOptionArgs): SelectOptionResponse | ContentRpcErrorResponse {
  resetVisibilityCaches();

  const refId = String(args?.refId ?? args?.ref_id ?? "").trim();
  const valueOrLabel = String(args?.valueOrLabel ?? args?.value_or_label ?? args?.value ?? args?.option ?? "");
  const dispatchClick = args?.dispatchClick ?? args?.dispatch_click ?? true;
  const needle = valueOrLabel.trim().toLowerCase();

  if (!needle) {
    return { ok: false, error: "Empty option label or value." };
  }

  let targetEl: Element | null = null;
  if (refId) {
    const entry = lookupRefEntryRaw(refId);
    if (!entry) {
      return { ok: false, error: `Element ${refId} not found. Run browser_read_page again.` };
    }
    if (!isEntryRouteCompatible(entry)) {
      return {
        ok: false,
        stale_route: true,
        error: `Stale ref safety guard: ${refId} belongs to route ${formatRouteForError(entry.url || "", entry.pathname)} (current route is ${formatRouteForError(getCurrentLocationUrl(), getCurrentPathname())}).`,
      };
    }
    targetEl = entry.weakRef?.deref?.() || null;
    if (!targetEl || !targetEl.isConnected) {
      return { ok: false, error: `Element ${refId} is no longer connected.` };
    }
  }

  // 1. Native <select> element
  if (targetEl && String(targetEl.tagName || "").toUpperCase() === "SELECT") {
    const selectEl = targetEl as HTMLSelectElement;
    if (selectEl.disabled || selectEl.getAttribute?.("aria-disabled") === "true") {
      return { ok: false, error: `Select element ${refId} is disabled.` };
    }
    const enabledOpts = Array.from(selectEl.options || []).filter((o) => !o.disabled);
    const opt =
      enabledOpts.find((o) => String(o.value || "").toLowerCase() === needle) ||
      enabledOpts.find((o) => String(o.text || "").trim().toLowerCase() === needle) ||
      enabledOpts.find((o) => String(o.text || "").trim().toLowerCase().includes(needle));
    if (!opt) {
      return {
        ok: false,
        error: `Option ${JSON.stringify(valueOrLabel)} not found. Available: ${enabledOpts
          .slice(0, 15)
          .map((o) => String(o.text || "").trim())
          .join(", ")}`,
      };
    }
    const elWin = (selectEl.ownerDocument?.defaultView || window) as Window & {
      HTMLSelectElement?: typeof HTMLSelectElement;
      Event: typeof Event;
    };
    const setter = elWin.HTMLSelectElement?.prototype
      ? Object.getOwnPropertyDescriptor(elWin.HTMLSelectElement.prototype, "value")?.set
      : undefined;
    if (setter) setter.call(selectEl, opt.value);
    else selectEl.value = opt.value;
    const EvCtor = elWin.Event || Event;
    selectEl.dispatchEvent(new EvCtor("input", { bubbles: true }));
    selectEl.dispatchEvent(new EvCtor("change", { bubbles: true }));
    selectEl.dispatchEvent(new EvCtor("blur", { bubbles: true }));
    return {
      ok: true,
      url: getCurrentLocationUrl(),
      mode: "native_select",
      selected_value: opt.value,
      selected_label: String(opt.text || opt.value || "").trim(),
    };
  }

  // 2. ARIA listbox / custom combobox options (pierces open & closed Shadow DOM + same-origin iframes)
  const OPTION_ROLES = new Set(["option", "menuitem", "menuitemradio", "menuitemcheckbox"]);
  const searchRoots: Array<{ node: Node; win: Window; ox: number; oy: number }> = [];

  // Prefer controlled/owned listbox popup first if `refId` points to an ARIA combobox/listbox
  if (targetEl) {
    const targetRole = String(targetEl.getAttribute?.("role") || "").toLowerCase();
    if (targetRole === "listbox" || targetRole === "menu") {
      searchRoots.push({ node: targetEl, win: targetEl.ownerDocument?.defaultView || window, ox: 0, oy: 0 });
    }
    const linkedIds = `${targetEl.getAttribute?.("aria-controls") || ""} ${targetEl.getAttribute?.("aria-owns") || ""}`
      .split(/\s+/)
      .filter(Boolean);
    const rootNode = (typeof targetEl.getRootNode === "function" ? targetEl.getRootNode() : document) as
      | Document
      | ShadowRoot;
    for (const id of linkedIds) {
      const popup =
        (typeof (rootNode as Document).getElementById === "function" ? (rootNode as Document).getElementById(id) : null) ||
        document.getElementById?.(id) ||
        null;
      if (popup) {
        searchRoots.push({ node: popup, win: popup.ownerDocument?.defaultView || window, ox: 0, oy: 0 });
      }
    }
  }
  searchRoots.push({ node: document.body || document.documentElement, win: window, ox: 0, oy: 0 });

  interface AriaCandidate {
    el: Element;
    ox: number;
    oy: number;
  }
  const candidates: AriaCandidate[] = [];
  const seenEls = new WeakSet<Element>();

  function collectAriaOptions(rootNode: Node | null | undefined, ownerWin: Window, ox: number, oy: number, depth: number): void {
    if (!rootNode || depth > 8 || candidates.length >= 200) return;
    const found = collectElementsDeep(
      rootNode,
      (el) => {
        const r = String(el.getAttribute?.("role") || "").trim().toLowerCase();
        return OPTION_ROLES.has(r) || String(el.tagName || "").toUpperCase() === "IFRAME";
      },
      300
    );
    for (const el of found) {
      if (candidates.length >= 200) break;
      if (String(el.tagName || "").toUpperCase() === "IFRAME") {
        try {
          const iframe = el as HTMLIFrameElement;
          if (iframe.contentDocument?.body && iframe.contentWindow) {
            const fr = iframe.getBoundingClientRect();
            const fst = ownerWin.getComputedStyle(iframe);
            const nx = ox + fr.left + (parseFloat(fst.borderLeftWidth) || 0) + (parseFloat(fst.paddingLeft) || 0);
            const ny = oy + fr.top + (parseFloat(fst.borderTopWidth) || 0) + (parseFloat(fst.paddingTop) || 0);
            collectAriaOptions(iframe.contentDocument.body, iframe.contentWindow, nx, ny, depth + 1);
          }
        } catch {}
        continue;
      }
      if (seenEls.has(el)) continue;
      if (el.getAttribute?.("aria-disabled") === "true") continue;
      if (!agyVisElementVisible(el)) continue;
      seenEls.add(el);
      candidates.push({ el, ox, oy });
    }
  }

  for (const sr of searchRoots) {
    collectAriaOptions(sr.node, sr.win, sr.ox, sr.oy, 0);
  }

  const textOf = (el: Element): string =>
    String((el as HTMLElement).innerText || el.textContent || el.getAttribute?.("aria-label") || "")
      .replace(/\s+/g, " ")
      .trim();

  const hit =
    candidates.find((c) => textOf(c.el).toLowerCase() === needle) ||
    candidates.find((c) => String(c.el.getAttribute?.("data-value") || "").toLowerCase() === needle) ||
    candidates.find((c) => textOf(c.el).toLowerCase().includes(needle));

  if (!hit) {
    const isNonNativeTarget = Boolean(targetEl && String(targetEl.tagName || "").toUpperCase() !== "SELECT");
    return {
      ok: false,
      ...(isNonNativeTarget ? { notNativeSelect: true, needsOpen: true } : {}),
      error: `Custom option ${JSON.stringify(valueOrLabel)} not found. Visible options: ${candidates
        .slice(0, 12)
        .map((c) => textOf(c.el))
        .join(", ")}`,
    };
  }

  try {
    hit.el.scrollIntoView?.({ block: "center", inline: "center", behavior: "instant" });
  } catch {}
  const r = hit.el.getBoundingClientRect();
  let clicked = false;
  if (dispatchClick && typeof (hit.el as HTMLElement).click === "function") {
    try {
      (hit.el as HTMLElement).click();
      clicked = true;
    } catch {}
  }
  const label = textOf(hit.el).slice(0, 120);
  return {
    ok: true,
    url: getCurrentLocationUrl(),
    mode: "aria_option",
    selected_label: label,
    label,
    x: r.left + hit.ox + r.width / 2,
    y: r.top + hit.oy + r.height / 2,
    box: { left: r.left + hit.ox, top: r.top + hit.oy, width: r.width, height: r.height },
    clicked,
  };
}

export function getFrameRects(args: FrameRectsArgs = {}): FrameRectsResponse {
  resetVisibilityCaches();

  const includeOffscreen = Boolean(args?.includeOffscreen ?? true);
  const currentUrl = getCurrentLocationUrl();
  const currentOrigin = (() => {
    try {
      return String(location?.origin || new URL(currentUrl).origin || "");
    } catch {
      return "";
    }
  })();

  const vw = window.innerWidth || 1280;
  const vh = window.innerHeight || 800;
  const frames: FrameRectInfo[] = [];
  const MAX_FRAMES = 100;
  const MAX_IFRAME_DEPTH = 4;
  const visitedDocs = new WeakSet<Document>();

  const collectFromDoc = (
    doc: Document | null | undefined,
    baseUrl: string,
    offsetX: number,
    offsetY: number,
    depth: number
  ): void => {
    if (!doc || depth > MAX_IFRAME_DEPTH || frames.length >= MAX_FRAMES || visitedDocs.has(doc)) return;
    visitedDocs.add(doc);

    const iframes = collectElementsDeep(
      doc.body || doc.documentElement,
      (el) => {
        const t = String(el.tagName || "").toUpperCase();
        return t === "IFRAME" || t === "FRAME";
      },
      MAX_FRAMES - frames.length
    );

    for (const el of iframes) {
      if (frames.length >= MAX_FRAMES) break;
      if (!agyVisElementVisible(el)) continue;
      const fr = el.getBoundingClientRect();
      if (fr.width <= 0 || fr.height <= 0) continue;

      const st = (el.ownerDocument?.defaultView || window).getComputedStyle?.(el);
      const bLeft = (parseFloat(st?.borderLeftWidth || "0") || 0) + (parseFloat(st?.paddingLeft || "0") || 0);
      const bTop = (parseFloat(st?.borderTopWidth || "0") || 0) + (parseFloat(st?.paddingTop || "0") || 0);
      const bRight = (parseFloat(st?.borderRightWidth || "0") || 0) + (parseFloat(st?.paddingRight || "0") || 0);
      const bBottom = (parseFloat(st?.borderBottomWidth || "0") || 0) + (parseFloat(st?.paddingBottom || "0") || 0);

      const x = Math.round((offsetX + fr.left + bLeft) * 100) / 100;
      const y = Math.round((offsetY + fr.top + bTop) * 100) / 100;
      const width = Math.max(0, Math.round((fr.width - bLeft - bRight) * 100) / 100);
      const height = Math.max(0, Math.round((fr.height - bTop - bBottom) * 100) / 100);
      const inViewport = y + height >= 0 && x + width >= 0 && y <= vh && x <= vw;
      if (!includeOffscreen && !inViewport) continue;

      const rawSrc = String(el.getAttribute?.("src") || (el as HTMLIFrameElement).src || "").trim();
      let src = "";
      let origin = "";
      if (rawSrc && !/^about:/i.test(rawSrc)) {
        try {
          const u = new URL(rawSrc, baseUrl || "https://localhost/");
          src = u.href;
          origin = u.origin === "null" ? "" : u.origin;
        } catch {
          src = rawSrc;
        }
      }

      const title = String(el.getAttribute?.("title") || "").trim().slice(0, 120);
      const name = String(el.getAttribute?.("name") || "").trim().slice(0, 120);

      frames.push({
        src,
        origin,
        x,
        y,
        width,
        height,
        ...(title ? { title } : {}),
        ...(name ? { name } : {}),
        in_viewport: inViewport,
      });

      // Recurse into accessible same-origin child documents so nested OOPIFs inherit accurate viewport offsets.
      if (depth < MAX_IFRAME_DEPTH && frames.length < MAX_FRAMES) {
        let childDoc: Document | null = null;
        try {
          childDoc = (el as HTMLIFrameElement).contentDocument || null;
        } catch {
          childDoc = null;
        }
        if (childDoc && childDoc !== doc) {
          let childBaseUrl = src || baseUrl;
          try {
            if (childDoc.location?.href && !/^about:/i.test(childDoc.location.href)) {
              childBaseUrl = childDoc.location.href;
            }
          } catch {}
          collectFromDoc(childDoc, childBaseUrl, x, y, depth + 1);
        }
      }
    }
  };

  collectFromDoc(document, currentUrl, 0, 0, 0);

  return {
    ok: true,
    url: currentUrl,
    origin: currentOrigin,
    viewport: { width: vw, height: vh },
    frames,
  };
}
