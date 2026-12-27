/**
 * Side Panel DOM element registry and reusable UI widgets:
 * - querySidepanelElements(): central DOM handle map
 * - createThemeController(): Dark / Light / Auto theme toggle with ARIA radio state
 * - createLightboxController(): accessible modal with inert background, Tab focus trap & 1-click download
 * - createSlashMenuController(): keyboard-navigable ARIA combobox/listbox slash autocomplete
 * - createMentionMenuController(): keyboard-navigable ARIA combobox/listbox `@` context mentions
 */

function isNodeInside(container, target) {
  if (!container || !target) return false;
  if (container === target) return true;
  if (typeof container.contains === "function") {
    try {
      if (container.contains(target)) return true;
    } catch {}
  }
  let cur = target.parentNode || target.parentElement || null;
  while (cur) {
    if (cur === container) return true;
    cur = cur.parentNode || cur.parentElement || null;
  }
  return false;
}

function parseMentionHost(url) {
  try {
    return new URL(String(url || "")).hostname.replace(/^www\./, "");
  } catch {
    return "";
  }
}

export function inferImageExtension(src, mimeType = "") {
  const m = String(mimeType || "").toLowerCase().trim();
  if (m.includes("jpeg") || m.includes("jpg")) return "jpg";
  if (m.includes("webp")) return "webp";
  if (m.includes("gif")) return "gif";
  if (m.includes("png")) return "png";
  const s = String(src || "").toLowerCase();
  if (s.startsWith("data:image/png")) return "png";
  if (s.startsWith("data:image/webp")) return "webp";
  if (s.startsWith("data:image/gif")) return "gif";
  if (s.startsWith("data:image/jpeg") || s.startsWith("data:image/jpg")) return "jpg";
  return "png";
}

function sanitizeDownloadStem(caption) {
  const stem = String(caption || "")
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 40);
  return stem || "antigravity-screenshot";
}

export function querySidepanelElements() {
  return {
    statusDot: document.getElementById("statusDot"),
    statusText: document.getElementById("statusText"),
    statusLine: document.getElementById("statusLine"),
    recBadge: document.getElementById("recBadge"),
    stopBtn: document.getElementById("stopBtn"),
    moreMenuBtn: document.getElementById("moreMenuBtn"),
    moreMenu: document.getElementById("moreMenu"),
    menuRecToggleBtn: document.getElementById("menuRecToggleBtn"),
    menuRecToggleLabel: document.getElementById("menuRecToggleLabel"),
    exportChatMdBtn: document.getElementById("exportChatMdBtn"),
    exportChatJsonBtn: document.getElementById("exportChatJsonBtn"),
    tabDock: document.getElementById("tabDock"),
    sessionGroupPill: document.getElementById("sessionGroupPill"),
    sessionGroupName: document.getElementById("sessionGroupName"),
    activeTabLabel: document.getElementById("activeTabLabel"),
    sessionGroupDot: document.getElementById("sessionGroupDot"),
    groupTabsBadge: document.getElementById("groupTabsBadge"),
    addTabBtn: document.getElementById("addTabBtn"),
    sessionTabRail: document.getElementById("sessionTabRail"),
    groupTabsDrawer: document.getElementById("groupTabsDrawer"),
    groupDrawerTitle: document.getElementById("groupDrawerTitle"),
    closeAiTabsBtn: document.getElementById("closeAiTabsBtn"),
    groupTabsList: document.getElementById("groupTabsList"),
    addTabPicker: document.getElementById("addTabPicker"),
    addTabList: document.getElementById("addTabList"),
    ungroupBtn: document.getElementById("ungroupBtn"),
    attachBtn: document.getElementById("attachBtn"),
    connBanner: document.getElementById("connBanner"),
    connBannerText: document.getElementById("connBannerText"),
    connAutoPairBtn: document.getElementById("connAutoPairBtn"),
    connBannerBtn: document.getElementById("connBannerBtn"),
    stopBanner: document.getElementById("stopBanner"),
    stopBannerText: document.getElementById("stopBannerText"),
    resumeBtn: document.getElementById("resumeBtn"),
    modelSelect: document.getElementById("modelSelect"),
    modeSelect: document.getElementById("modeSelect"),
    settingsModeSelect: document.getElementById("settingsModeSelect"),
    modeCards: document.getElementById("modeCards"),
    terminalModeSelect: document.getElementById("terminalModeSelect"),
    terminalModeHint: document.getElementById("terminalModeHint"),
    themeSegmented: document.getElementById("themeSegmented"),
    newChatBtn: document.getElementById("newChatBtn"),
    historyNewChatBtn: document.getElementById("historyNewChatBtn"),
    historySearchInput: document.getElementById("historySearchInput"),
    historyList: document.getElementById("historyList"),
    wfNameInput: document.getElementById("wfNameInput"),
    wfToggleBtn: document.getElementById("wfToggleBtn"),
    wfCancelBtn: document.getElementById("wfCancelBtn"),
    wfFeedback: document.getElementById("wfFeedback"),
    wfStepsList: document.getElementById("wfStepsList"),
    wfSessionRecFormatSelect: document.getElementById("wfSessionRecFormatSelect"),
    wfSessionRecToggleBtn: document.getElementById("wfSessionRecToggleBtn"),
    wfSessionRecExportBtn: document.getElementById("wfSessionRecExportBtn"),
    wfSessionRecStatus: document.getElementById("wfSessionRecStatus"),
    schedList: document.getElementById("schedList"),
    schedNameInput: document.getElementById("schedNameInput"),
    schedPromptInput: document.getElementById("schedPromptInput"),
    schedCadenceSelect: document.getElementById("schedCadenceSelect"),
    schedWallClockRow: document.getElementById("schedWallClockRow"),
    schedTimeField: document.getElementById("schedTimeField"),
    schedTimeInput: document.getElementById("schedTimeInput"),
    schedDowField: document.getElementById("schedDowField"),
    schedDayOfWeekSelect: document.getElementById("schedDayOfWeekSelect"),
    schedDomField: document.getElementById("schedDomField"),
    schedDayOfMonthInput: document.getElementById("schedDayOfMonthInput"),
    schedRunAtField: document.getElementById("schedRunAtField"),
    schedRunAtInput: document.getElementById("schedRunAtInput"),
    schedStartUrlInput: document.getElementById("schedStartUrlInput"),
    schedIsolatedTabToggle: document.getElementById("schedIsolatedTabToggle"),
    addSchedBtn: document.getElementById("addSchedBtn"),
    cancelSchedEditBtn: document.getElementById("cancelSchedEditBtn"),
    schedFeedback: document.getElementById("schedFeedback"),
    watchersList: document.getElementById("watchersList"),
    watcherNameInput: document.getElementById("watcherNameInput"),
    watcherUrlInput: document.getElementById("watcherUrlInput"),
    watcherKindSelect: document.getElementById("watcherKindSelect"),
    watcherSelectorField: document.getElementById("watcherSelectorField"),
    watcherSelectorInput: document.getElementById("watcherSelectorInput"),
    watcherTextField: document.getElementById("watcherTextField"),
    watcherTextLabel: document.getElementById("watcherTextLabel"),
    watcherTextInput: document.getElementById("watcherTextInput"),
    watcherNetRow: document.getElementById("watcherNetRow"),
    watcherNetStatusField: document.getElementById("watcherNetStatusField"),
    watcherNetStatus: document.getElementById("watcherNetStatus"),
    watcherNetMethodField: document.getElementById("watcherNetMethodField"),
    watcherNetMethod: document.getElementById("watcherNetMethod"),
    watcherActionSelect: document.getElementById("watcherActionSelect"),
    watcherPromptField: document.getElementById("watcherPromptField"),
    watcherPromptInput: document.getElementById("watcherPromptInput"),
    addWatcherBtn: document.getElementById("addWatcherBtn"),
    watcherFeedback: document.getElementById("watcherFeedback"),
    planTray: document.getElementById("planTray"),
    approvalTray: document.getElementById("approvalTray"),
    approvalTrayBar: document.getElementById("approvalTrayBar"),
    approvalTrayCount: document.getElementById("approvalTrayCount"),
    denyAllApprovalsBtn: document.getElementById("denyAllApprovalsBtn"),
    recordingBar: document.getElementById("recordingBar"),
    sessionRecStatus: document.getElementById("sessionRecStatus"),
    sessionRecFormatSelect: document.getElementById("sessionRecFormatSelect"),
    sessionRecToggleBtn: document.getElementById("sessionRecToggleBtn"),
    sessionRecExportBtn: document.getElementById("sessionRecExportBtn"),
    sessionRecCopyPathBtn: document.getElementById("sessionRecCopyPathBtn"),
    messages: document.getElementById("messages"),
    emptyState: document.getElementById("emptyState"),
    emptyTitle: document.getElementById("emptyTitle"),
    copyStartHubBtn: document.getElementById("copyStartHubBtn"),
    offlineAutoPairBtn: document.getElementById("offlineAutoPairBtn"),
    offlineOpenSettingsBtn: document.getElementById("offlineOpenSettingsBtn"),
    starterGrid: document.getElementById("starterGrid"),
    recentChatsPeek: document.getElementById("recentChatsPeek"),
    recentChatsList: document.getElementById("recentChatsList"),
    jumpBottomBtn: document.getElementById("jumpBottomBtn"),
    srStatusLive: document.getElementById("srStatusLive"),
    transientNotice: document.getElementById("transientNotice"),
    slashMenu: document.getElementById("slashMenu"),
    mentionMenu: document.getElementById("mentionMenu"),
    contextChipsBar: document.getElementById("contextChipsBar"),
    chatForm: document.getElementById("chatForm"),
    promptInput: document.getElementById("promptInput"),
    turnState: document.getElementById("turnState"),
    voiceBar: document.getElementById("voiceBar"),
    voiceEq: document.getElementById("voiceEq"),
    voiceBarLabel: document.getElementById("voiceBarLabel"),
    voiceCancelBtn: document.getElementById("voiceCancelBtn"),
    voiceDoneBtn: document.getElementById("voiceDoneBtn"),
    attachMenuBtn: document.getElementById("attachMenuBtn"),
    attachMenu: document.getElementById("attachMenu"),
    pickElementBtn: document.getElementById("pickElementBtn"),
    pickRegionBtn: document.getElementById("pickRegionBtn"),
    snapTabBtn: document.getElementById("snapTabBtn"),
    attachPreviewBar: document.getElementById("attachPreviewBar"),
    attachPreviewBtn: document.getElementById("attachPreviewBtn"),
    attachPreviewImg: document.getElementById("attachPreviewImg"),
    attachPreviewLabel: document.getElementById("attachPreviewLabel"),
    clearAttachBtn: document.getElementById("clearAttachBtn"),
    micBtn: document.getElementById("micBtn"),
    cancelTurnBtn: document.getElementById("cancelTurnBtn"),
    sendBtn: document.getElementById("sendBtn"),
    hubUrlInput: document.getElementById("hubUrlInput"),
    hubTokenInput: document.getElementById("hubTokenInput"),
    saveConnBtn: document.getElementById("saveConnBtn"),
    autoPairBtn: document.getElementById("autoPairBtn"),
    pairFeedback: document.getElementById("pairFeedback"),
    devFeedback: document.getElementById("devFeedback"),
    policyFeedback: document.getElementById("policyFeedback"),
    overlayToggle: document.getElementById("overlayToggle"),
    autoGroupToggle: document.getElementById("autoGroupToggle"),
    autoCloseTabsToggle: document.getElementById("autoCloseTabsToggle"),
    humanMotionToggle: document.getElementById("humanMotionToggle"),
    semanticMemoryToggle: document.getElementById("semanticMemoryToggle"),
    memoriesList: document.getElementById("memoriesList"),
    memoryScopeInput: document.getElementById("memoryScopeInput"),
    memorySummaryInput: document.getElementById("memorySummaryInput"),
    addMemoryBtn: document.getElementById("addMemoryBtn"),
    clearMemoriesBtn: document.getElementById("clearMemoriesBtn"),
    memoryFeedback: document.getElementById("memoryFeedback"),
    advancedSettings: document.getElementById("advancedSettings"),
    evalJsToggle: document.getElementById("evalJsToggle"),
    deniedDomainsInput: document.getElementById("deniedDomainsInput"),
    sensitiveDomainsInput: document.getElementById("sensitiveDomainsInput"),
    allowedDomainsInput: document.getElementById("allowedDomainsInput"),
    localNetworkAllowlistInput: document.getElementById("localNetworkAllowlistInput"),
    savePolicyBtn: document.getElementById("savePolicyBtn"),
    clearSessionGrantsBtn: document.getElementById("clearSessionGrantsBtn"),
    sessionGrantsRow: document.getElementById("sessionGrantsRow"),
    siteInstrList: document.getElementById("siteInstrList"),
    siteInstrPatternInput: document.getElementById("siteInstrPatternInput"),
    siteInstrTextInput: document.getElementById("siteInstrTextInput"),
    addSiteInstrBtn: document.getElementById("addSiteInstrBtn"),
    cancelSiteInstrEditBtn: document.getElementById("cancelSiteInstrEditBtn"),
    siteInstrFeedback: document.getElementById("siteInstrFeedback"),
    shortcutsList: document.getElementById("shortcutsList"),
    shortcutNameInput: document.getElementById("shortcutNameInput"),
    shortcutPromptInput: document.getElementById("shortcutPromptInput"),
    addShortcutBtn: document.getElementById("addShortcutBtn"),
    cancelShortcutEditBtn: document.getElementById("cancelShortcutEditBtn"),
    shortcutFeedback: document.getElementById("shortcutFeedback"),
    refreshAuditBtn: document.getElementById("refreshAuditBtn"),
    copyDiagBtn: document.getElementById("copyDiagBtn"),
    diagSummary: document.getElementById("diagSummary"),
    diagIssuesList: document.getElementById("diagIssuesList"),
    diagTurnsList: document.getElementById("diagTurnsList"),
    auditList: document.getElementById("auditList"),
    dropOverlay: document.getElementById("dropOverlay"),
    lightbox: document.getElementById("lightbox"),
    lightboxCaption: document.getElementById("lightboxCaption"),
    lightboxImg: document.getElementById("lightboxImg"),
    lightboxDownloadBtn: document.getElementById("lightboxDownloadBtn"),
    lightboxCloseBtn: document.getElementById("lightboxCloseBtn"),
    templateVarModal: document.getElementById("templateVarModal"),
    templateVarForm: document.getElementById("templateVarForm"),
    templateVarTitle: document.getElementById("templateVarTitle"),
    templateVarCloseBtn: document.getElementById("templateVarCloseBtn"),
    templateVarFields: document.getElementById("templateVarFields"),
    templateVarCancelBtn: document.getElementById("templateVarCancelBtn"),
    templateVarSubmitBtn: document.getElementById("templateVarSubmitBtn"),
  };
}

export function createThemeController({ els, sendToBg }) {
  let currentThemeChoice = "dark";
  const systemThemeMq = window.matchMedia?.("(prefers-color-scheme: light)") || null;

  function applyThemeChoice(choice) {
    currentThemeChoice = ["dark", "light", "system"].includes(choice) ? choice : "dark";
    const resolved =
      currentThemeChoice === "system"
        ? systemThemeMq?.matches
          ? "light"
          : "dark"
        : currentThemeChoice;
    document.documentElement.dataset.theme = resolved;
    if (els.themeSegmented) {
      for (const btn of els.themeSegmented.querySelectorAll(".seg-btn")) {
        const isAct = btn.dataset.themeChoice === currentThemeChoice;
        btn.classList.toggle("active", isAct);
        btn.setAttribute("role", "radio");
        btn.setAttribute("aria-checked", String(isAct));
        btn.setAttribute("tabindex", isAct ? "0" : "-1");
      }
    }
  }

  function bindEvents() {
    systemThemeMq?.addEventListener?.("change", () => {
      if (currentThemeChoice === "system") applyThemeChoice("system");
    });

    els.themeSegmented?.addEventListener("click", (ev) => {
      const btn = ev.target.closest?.(".seg-btn");
      if (!btn) return;
      const choice = btn.dataset.themeChoice;
      applyThemeChoice(choice);
      sendToBg({ type: "set_ui_theme", theme: choice });
    });

    els.themeSegmented?.addEventListener("keydown", (ev) => {
      const buttons = [...els.themeSegmented.querySelectorAll(".seg-btn")];
      if (buttons.length === 0) return;
      const curIdx = Math.max(
        0,
        buttons.findIndex((b) => b === document.activeElement || b.classList.contains("active"))
      );
      let nextIdx = -1;
      if (ev.key === "ArrowRight" || ev.key === "ArrowDown") {
        nextIdx = (curIdx + 1) % buttons.length;
      } else if (ev.key === "ArrowLeft" || ev.key === "ArrowUp") {
        nextIdx = (curIdx - 1 + buttons.length) % buttons.length;
      } else if (ev.key === "Home") {
        nextIdx = 0;
      } else if (ev.key === "End") {
        nextIdx = buttons.length - 1;
      }
      if (nextIdx < 0) return;
      ev.preventDefault();
      const target = buttons[nextIdx];
      const choice = target?.dataset?.themeChoice;
      if (!choice) return;
      applyThemeChoice(choice);
      sendToBg({ type: "set_ui_theme", theme: choice });
      target.focus?.();
    });
  }

  return { applyThemeChoice, bindEvents };
}

export function createLightboxController({ els, appRootEl }) {
  let lightboxPrevFocus = null;
  let currentSrc = "";
  let currentCaption = "Screenshot";
  let currentMimeType = "";

  function open(src, caption = "Screenshot", mimeType = "") {
    if (!els.lightbox || !els.lightboxImg || !src) return;
    lightboxPrevFocus =
      typeof HTMLElement !== "undefined" && document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null;
    currentSrc = String(src);
    currentCaption = caption || "Screenshot";
    currentMimeType = String(mimeType || "");
    els.lightboxImg.src = currentSrc;
    if (els.lightboxCaption) els.lightboxCaption.textContent = currentCaption;
    if (appRootEl) appRootEl.inert = true;
    els.lightbox.classList.remove("hidden");
    els.lightboxCloseBtn?.focus?.();
  }

  function close() {
    if (!els.lightbox) return;
    els.lightbox.classList.add("hidden");
    if (appRootEl) appRootEl.inert = false;
    currentSrc = "";
    currentCaption = "Screenshot";
    currentMimeType = "";
    if (els.lightboxImg) els.lightboxImg.removeAttribute?.("src");
    if (lightboxPrevFocus && lightboxPrevFocus.isConnected) {
      try {
        lightboxPrevFocus.focus();
      } catch {}
    }
    lightboxPrevFocus = null;
  }

  function download() {
    const src = currentSrc || els.lightboxImg?.src || "";
    if (!src) return;
    const ext = inferImageExtension(src, currentMimeType);
    const filename = `${sanitizeDownloadStem(currentCaption)}.${ext}`;
    const link = document.createElement("a");
    link.href = src;
    link.download = filename;
    link.setAttribute("download", filename);
    link.rel = "noopener";
    if (document.body?.appendChild) {
      document.body.appendChild(link);
    }
    try {
      link.click?.();
    } finally {
      link.remove?.();
    }
  }

  function bindEvents() {
    els.lightboxDownloadBtn?.addEventListener("click", download);
    els.lightboxCloseBtn?.addEventListener("click", close);
    els.lightbox?.addEventListener("click", (ev) => {
      if (ev.target === els.lightbox) close();
    });
    document.addEventListener("keydown", (ev) => {
      if (!els.lightbox || els.lightbox.classList.contains("hidden")) return;
      if (ev.key === "Escape") {
        ev.preventDefault();
        close();
      } else if (ev.key === "Tab") {
        const focusables = [
          ...els.lightbox.querySelectorAll("button, [href], [tabindex]:not([tabindex='-1'])"),
        ];
        if (focusables.length === 0) return;
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (ev.shiftKey && document.activeElement === first) {
          ev.preventDefault();
          last.focus();
        } else if (!ev.shiftKey && document.activeElement === last) {
          ev.preventDefault();
          first.focus();
        }
      }
    });
  }

  return { open, close, download, bindEvents };
}

export function createSlashMenuController({ els, autoGrowTextarea, getShortcuts }) {
  let slashActiveIndex = 0;
  let slashMatches = [];

  function isOpen() {
    return Boolean(els.slashMenu && !els.slashMenu.classList.contains("hidden"));
  }

  function expandShortcut(rawText) {
    const trimmed = rawText.trim();
    if (!trimmed.startsWith("/")) return trimmed;
    const parts = trimmed.slice(1).split(/\s+/);
    const cmd = (parts.shift() || "").toLowerCase();
    const extra = parts.join(" ").trim();
    const match = getShortcuts().find((s) => s.name.toLowerCase() === cmd);
    if (!match) return trimmed;
    return extra ? `${match.prompt}\n\nAdditional details: ${extra}` : match.prompt;
  }

  function updateHighlight() {
    const buttons = els.slashMenu.querySelectorAll(".slash-item");
    let activeId = "";
    buttons.forEach((btn, idx) => {
      const isAct = idx === slashActiveIndex;
      btn.classList.toggle("active", isAct);
      btn.setAttribute("aria-selected", String(isAct));
      if (isAct) {
        activeId = btn.id;
        btn.scrollIntoView?.({ block: "nearest" });
      }
    });
    if (activeId) {
      els.promptInput.setAttribute("aria-activedescendant", activeId);
    } else {
      els.promptInput.removeAttribute?.("aria-activedescendant");
    }
  }

  function close() {
    els.slashMenu.classList.add("hidden");
    slashMatches = [];
    slashActiveIndex = 0;
    const mentionOpen = Boolean(els.mentionMenu && !els.mentionMenu.classList.contains("hidden"));
    if (!mentionOpen) {
      els.promptInput.setAttribute("aria-expanded", "false");
      els.promptInput.removeAttribute?.("aria-activedescendant");
    }
  }

  function selectMatch(match) {
    if (!match) return;
    els.promptInput.value = `/${match.name} `;
    close();
    autoGrowTextarea?.();
    els.promptInput.focus?.();
  }

  function render(filterText) {
    els.slashMenu.textContent = "";
    slashMatches = [];
    slashActiveIndex = 0;
    const text = String(filterText ?? "");
    if (!text.startsWith("/") || text.includes(" ")) {
      close();
      return;
    }
    const needle = text.slice(1).toLowerCase();
    const matches = getShortcuts().filter((s) => s.name.toLowerCase().startsWith(needle));
    if (matches.length === 0) {
      close();
      return;
    }
    slashMatches = matches;
    els.slashMenu.classList.remove("hidden");
    els.promptInput.setAttribute("aria-controls", "slashMenu");
    els.promptInput.setAttribute("aria-expanded", "true");
    matches.forEach((s, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.id = `slashOpt-${idx}`;
      btn.className = `slash-item${idx === 0 ? " active" : ""}`;
      btn.setAttribute("role", "option");
      btn.setAttribute("aria-selected", String(idx === 0));
      const nameSpan = document.createElement("span");
      nameSpan.className = "slash-item-name";
      nameSpan.textContent = `/${s.name}`;
      const descSpan = document.createElement("span");
      descSpan.textContent = s.prompt.slice(0, 68);
      btn.append(nameSpan, descSpan);
      btn.addEventListener("click", () => selectMatch(s));
      els.slashMenu.appendChild(btn);
    });
    els.promptInput.setAttribute("aria-activedescendant", "slashOpt-0");
  }

  function handleKeyDown(ev) {
    const menuOpen = isOpen() && slashMatches.length > 0;
    if (!menuOpen) return false;
    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      slashActiveIndex = (slashActiveIndex + 1) % slashMatches.length;
      updateHighlight();
      return true;
    }
    if (ev.key === "ArrowUp") {
      ev.preventDefault();
      slashActiveIndex = (slashActiveIndex - 1 + slashMatches.length) % slashMatches.length;
      updateHighlight();
      return true;
    }
    if ((ev.key === "Enter" && !ev.shiftKey) || ev.key === "Tab") {
      ev.preventDefault();
      selectMatch(slashMatches[slashActiveIndex] || slashMatches[0]);
      return true;
    }
    if (ev.key === "Escape") {
      ev.preventDefault();
      close();
      return true;
    }
    return false;
  }

  function handleOutsideInteraction(ev) {
    if (!isOpen()) return;
    const target = ev?.target;
    if (isNodeInside(els.slashMenu, target) || isNodeInside(els.promptInput, target)) return;
    close();
  }

  if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
    document.addEventListener("mousedown", handleOutsideInteraction);
    document.addEventListener("click", handleOutsideInteraction);
  }

  function destroy() {
    if (typeof document !== "undefined" && typeof document.removeEventListener === "function") {
      document.removeEventListener("mousedown", handleOutsideInteraction);
      document.removeEventListener("click", handleOutsideInteraction);
    }
  }

  return {
    expandShortcut,
    render,
    close,
    handleKeyDown,
    isOpen,
    destroy,
  };
}

const BUILTIN_MENTIONS = [
  {
    kind: "selection",
    id: "builtin:selection",
    token: "@selection",
    label: "@selection",
    description: "Highlighted text on this tab",
  },
  {
    kind: "page",
    id: "builtin:page",
    token: "@page",
    label: "@page",
    description: "Current page summary context",
  },
];

const MENTION_TRIGGER_RE = /(?:^|\s)@([^\s@\n]+(?: [^\s@\n]+){0,3})?$/;
const MAX_MENTION_QUERY_CHARS = 60;
const CANDIDATE_REFRESH_TTL_MS = 1500;
const MAX_FAVICON_BYTES = 8 * 1024;
const SAFE_DATA_IMAGE_RE =
  /^data:image\/(?:png|jpeg|jpg|gif|webp|x-icon|vnd\.microsoft\.icon|ico|bmp|avif|svg\+xml)(?:;charset=[a-z0-9._-]+)?(?:;base64)?,/i;

export const CHROME_GROUP_COLOR_HEX = Object.freeze({
  grey: "#94a3b8",
  blue: "#3b82f6",
  red: "#ef4444",
  yellow: "#ca8a04",
  green: "#10b981",
  pink: "#ec4899",
  purple: "#8b5cf6",
  cyan: "#06b6d4",
  orange: "#f97316",
});

function utf8ByteLength(str) {
  if (typeof TextEncoder === "function") {
    return new TextEncoder().encode(str).length;
  }
  return str.length;
}

export function normalizeTabGroupColor(color) {
  const c = String(color || "").trim().toLowerCase();
  return Object.prototype.hasOwnProperty.call(CHROME_GROUP_COLOR_HEX, c) ? c : "";
}

export function getTabGroupColorHex(color) {
  const c = normalizeTabGroupColor(color);
  return c ? CHROME_GROUP_COLOR_HEX[c] : CHROME_GROUP_COLOR_HEX.grey;
}

export function sanitizeSafeFaviconUrl(raw) {
  if (typeof raw !== "string") return "";
  const trimmed = raw.trim();
  if (!trimmed || /[\x00-\x1f\x7f]/.test(trimmed)) return "";
  if (/^data:/i.test(trimmed)) {
    if (trimmed.length > MAX_FAVICON_BYTES || utf8ByteLength(trimmed) > MAX_FAVICON_BYTES) {
      return "";
    }
    if (!SAFE_DATA_IMAGE_RE.test(trimmed)) return "";
    if (/^data:image\/svg\+xml/i.test(trimmed)) {
      let inspect = trimmed;
      const commaIdx = trimmed.indexOf(",");
      const payload = commaIdx >= 0 ? trimmed.slice(commaIdx + 1) : "";
      if (/;base64,/i.test(trimmed) && typeof atob === "function") {
        try {
          inspect = atob(payload);
        } catch {
          return "";
        }
      } else {
        try {
          inspect = decodeURIComponent(payload);
        } catch {
          inspect = payload;
        }
      }
      if (/<script\b|javascript:|on[a-z]+\s*=/i.test(inspect)) return "";
    }
    return trimmed;
  }
  if (/^https?:\/\//i.test(trimmed)) {
    if (trimmed.length > MAX_FAVICON_BYTES) return "";
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
      if (parsed.username || parsed.password) return "";
      return parsed.href;
    } catch {
      return "";
    }
  }
  return "";
}

function createFaviconFallbackBadge(item, fallbackClass) {
  const badge = document.createElement("span");
  badge.className = fallbackClass;
  badge.setAttribute("aria-hidden", "true");
  if (badge.dataset) badge.dataset.fallback = "true";
  const source = String(item?.host || item?.title || "").replace(/^[^a-zA-Z0-9]+/, "");
  badge.textContent = source ? source[0].toUpperCase() : "🌐";
  return badge;
}

function extractSafeOrigin(urlStr, base = undefined) {
  if (typeof urlStr !== "string" || !urlStr) return "";
  try {
    const parsed = base ? new URL(urlStr, base) : new URL(urlStr);
    if (parsed.origin && parsed.origin !== "null") return parsed.origin;
    if (parsed.protocol === "chrome-extension:" && parsed.host) {
      return `chrome-extension://${parsed.host}`;
    }
    return "";
  } catch {
    return "";
  }
}

function getExtensionBaseHref() {
  if (typeof globalThis.location?.href === "string" && globalThis.location.href) {
    return globalThis.location.href;
  }
  const getURL = typeof chrome !== "undefined" ? chrome?.runtime?.getURL : null;
  if (typeof getURL === "function") {
    try {
      return getURL("/") || "";
    } catch {}
  }
  return "";
}

function isSameOriginNonHttpUrl(urlStr) {
  if (typeof urlStr !== "string" || !urlStr || /[\x00-\x1f\x7f]/.test(urlStr)) return false;
  if (urlStr.length > MAX_FAVICON_BYTES) return false;
  try {
    const base = getExtensionBaseHref();
    if (!base) return false;
    const baseOrigin = extractSafeOrigin(base);
    if (!baseOrigin) return false;
    const parsed = new URL(urlStr, base);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") return false;
    const targetOrigin = extractSafeOrigin(parsed.href);
    return Boolean(targetOrigin && targetOrigin === baseOrigin);
  } catch {
    return false;
  }
}

function isSafeBlobFaviconUrl(raw) {
  if (typeof raw !== "string" || !/^blob:/i.test(raw)) return false;
  if (raw.length > MAX_FAVICON_BYTES || /[\x00-\x1f\x7f]/.test(raw)) return false;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== "blob:") return false;
    const innerHref = raw.slice(5);
    const blobOrigin = extractSafeOrigin(innerHref);
    if (!blobOrigin) return false;
    const base = getExtensionBaseHref();
    if (base) {
      const baseOrigin = extractSafeOrigin(base);
      if (baseOrigin) {
        return blobOrigin === baseOrigin;
      }
    }
    return /^blob:(?:chrome-extension|https?):\/\/[^/\s]+\/[^\s]+$/i.test(raw);
  } catch {
    return false;
  }
}

export function resolveRenderFaviconSrc(item) {
  const rawFav = typeof item?.favIconUrl === "string" ? item.favIconUrl.trim() : "";
  if (rawFav) {
    if (/^blob:/i.test(rawFav)) {
      return isSafeBlobFaviconUrl(rawFav) ? rawFav : "";
    }
    if (
      !/^(?:data|https?|javascript|vbscript|file):/i.test(rawFav) &&
      isSameOriginNonHttpUrl(rawFav)
    ) {
      return rawFav;
    }
  }

  const safeFav = rawFav ? sanitizeSafeFaviconUrl(rawFav) : "";
  // If a non-empty favIconUrl was explicitly provided and failed validation, refuse to render <img>.
  if (rawFav && !safeFav) return "";
  if (safeFav.startsWith("data:")) return safeFav;

  const pageUrl = String(item?.url || "");
  const getURL = typeof chrome !== "undefined" ? chrome?.runtime?.getURL : null;
  if (/^https?:\/\//i.test(pageUrl) && typeof getURL === "function") {
    try {
      const extFav = getURL(`/_favicon/?pageUrl=${encodeURIComponent(pageUrl)}&size=32`);
      if (extFav) return extFav;
    } catch {}
  }
  // MV3 CSP (img-src 'self' data: blob:) forbids http:/https: image loads in extension pages.
  // Never fall back to raw http:/https: URLs; let caller render the fallback badge instead.
  return "";
}

export function createMentionFaviconElement(
  item,
  {
    imgClass = "mention-item-favicon",
    fallbackClass = "mention-item-favicon mention-item-favicon-fallback",
  } = {}
) {
  const src = resolveRenderFaviconSrc(item);
  if (!src) {
    return createFaviconFallbackBadge(item, fallbackClass);
  }
  const img = document.createElement("img");
  img.className = imgClass;
  img.alt = "";
  img.referrerPolicy = "no-referrer";
  img.setAttribute("referrerpolicy", "no-referrer");
  img.setAttribute("aria-hidden", "true");
  img.src = src;
  let swapped = false;
  const swapToFallback = () => {
    if (swapped) return;
    swapped = true;
    const parent = img.parentNode || img.parentElement;
    if (!parent) return;
    const fallback = createFaviconFallbackBadge(item, fallbackClass);
    if (typeof parent.replaceChild === "function") {
      parent.replaceChild(fallback, img);
    } else {
      img.remove?.();
      parent.appendChild?.(fallback);
    }
  };
  img.onerror = swapToFallback;
  img.addEventListener?.("error", swapToFallback);
  return img;
}

export function getMentionStatusMeta(item) {
  if (!item || item.kind !== "tab") return null;
  if (item.scriptable === false) return { kind: "restricted", label: "Restricted" };
  if (item.discarded) return { kind: "sleeping", label: "Sleeping" };
  if (item.status === "loading") return { kind: "loading", label: "Loading" };
  if (item.active) return { kind: "active", label: "Active" };
  return null;
}

function tokenizeMentionQuery(query) {
  return String(query || "")
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);
}

function splitFieldWords(field) {
  return field.split(/[\s/._:+#?&=-]+/).filter(Boolean);
}

function isOrderedSubsequence(haystack, needle) {
  if (!needle || needle.length > haystack.length) return false;
  let j = 0;
  for (let i = 0; i < haystack.length && j < needle.length; i += 1) {
    if (haystack[i] === needle[j]) j += 1;
  }
  return j === needle.length;
}

function scoreTokenInField(field, tok, weights, { allowInitials = false, allowWordSubseq = false } = {}) {
  if (!field || !tok) return { score: 0, isPrefix: false };
  if (field === tok) return { score: weights.exact, isPrefix: true };
  if (field.startsWith(tok)) return { score: weights.prefix, isPrefix: true };
  const words = splitFieldWords(field);
  for (const w of words) {
    if (w.startsWith(tok)) {
      return { score: weights.wordPrefix, isPrefix: true };
    }
  }
  if (field.includes(tok)) {
    return { score: weights.substring, isPrefix: false };
  }
  if (allowInitials && tok.length >= 2 && words.length >= 2) {
    const initials = words.map((w) => w[0]).join("");
    if (initials.startsWith(tok)) {
      return { score: weights.initials, isPrefix: false };
    }
    if (initials.includes(tok)) {
      return { score: Math.max(1, weights.initials - 4), isPrefix: false };
    }
  }
  if (allowWordSubseq && tok.length >= 3) {
    for (const w of words) {
      if (w.length > tok.length && w[0] === tok[0] && isOrderedSubsequence(w, tok)) {
        return { score: weights.subseq, isPrefix: false };
      }
    }
  }
  return { score: 0, isPrefix: false };
}

const HOST_WEIGHTS = { exact: 120, prefix: 100, wordPrefix: 85, substring: 60, initials: 48, subseq: 40 };
const GROUP_WEIGHTS = { exact: 115, prefix: 95, wordPrefix: 80, substring: 55, initials: 44, subseq: 38 };
const TITLE_WEIGHTS = { exact: 110, prefix: 92, wordPrefix: 78, substring: 52, initials: 46, subseq: 34 };
const URL_WEIGHTS = { exact: 90, prefix: 80, wordPrefix: 68, substring: 42, initials: 0, subseq: 0 };

export function scoreMentionTab(tab, tokens) {
  if (!tab) return 0;
  const activeBoost = tab.active ? 50 : 0;
  const availabilityAdj =
    (tab.scriptable === false ? -15 : 0) + (tab.discarded ? -8 : 0);

  if (!Array.isArray(tokens) || tokens.length === 0) {
    return 100 + activeBoost + availabilityAdj;
  }

  const host = String(tab.host || "").toLowerCase();
  const groupTitle = String(tab.groupTitle || "").toLowerCase();
  const title = String(tab.title || "").toLowerCase();
  const url = String(tab.url || "").toLowerCase();

  let total = 0;
  let allPrefix = true;
  const matchedFields = new Set();

  for (const tok of tokens) {
    const candidates = [
      { field: "host", ...scoreTokenInField(host, tok, HOST_WEIGHTS, { allowWordSubseq: true }) },
      {
        field: "groupTitle",
        ...scoreTokenInField(groupTitle, tok, GROUP_WEIGHTS, {
          allowInitials: true,
          allowWordSubseq: true,
        }),
      },
      {
        field: "title",
        ...scoreTokenInField(title, tok, TITLE_WEIGHTS, {
          allowInitials: true,
          allowWordSubseq: true,
        }),
      },
      { field: "url", ...scoreTokenInField(url, tok, URL_WEIGHTS) },
    ];
    let best = candidates[0];
    for (let i = 1; i < candidates.length; i += 1) {
      if (candidates[i].score > best.score) best = candidates[i];
    }
    if (best.score <= 0) return 0;
    total += best.score;
    if (!best.isPrefix) allPrefix = false;
    matchedFields.add(best.field);
  }

  const prefixBonus = allPrefix ? 20 : 0;
  const multiFieldBonus = tokens.length > 1 && matchedFields.size > 1 ? 10 : 0;
  return total + activeBoost + prefixBonus + multiFieldBonus + availabilityAdj;
}

export function filterAndRankMentionTabs(tabs, query, limit = 12) {
  const list = Array.isArray(tabs) ? tabs : [];
  const tokens = tokenizeMentionQuery(query);
  const scored = [];
  for (let idx = 0; idx < list.length; idx += 1) {
    const tab = list[idx];
    const score = scoreMentionTab(tab, tokens);
    if (score > 0) {
      scored.push({ tab, score, idx });
    }
  }
  scored.sort((a, b) => b.score - a.score || a.idx - b.idx);
  return scored.slice(0, limit).map((entry) => entry.tab);
}

export function findMentionTrigger(value, caretPos = null) {
  const text = String(value ?? "");
  const end =
    typeof caretPos === "number" && caretPos >= 0 && caretPos <= text.length ? caretPos : text.length;
  const before = text.slice(0, end);
  const match = MENTION_TRIGGER_RE.exec(before);
  if (!match) return null;
  const query = match[1] || "";
  if (query.length > MAX_MENTION_QUERY_CHARS) return null;
  const start = end - query.length - 1;
  return { query, start, end };
}

export function createMentionMenuController({ els, requestCandidates, onSelectMention }) {
  let activeIndex = 0;
  let visibleItems = [];
  let candidateTabs = [];
  let activeTrigger = null;
  let lastRequestTs = 0;
  let closedBecauseEmpty = false;

  function isOpen() {
    return Boolean(els.mentionMenu && !els.mentionMenu.classList.contains("hidden"));
  }

  function buildFilteredItems(query) {
    const tokens = tokenizeMentionQuery(query);
    const builtins = BUILTIN_MENTIONS.filter((item) => {
      if (tokens.length === 0) return true;
      const haystack = `${item.label} ${item.kind} ${item.description}`.toLowerCase();
      return tokens.every((tok) => haystack.includes(tok));
    });

    const tabs = filterAndRankMentionTabs(candidateTabs, query, 12);
    return [...builtins, ...tabs];
  }

  function updateHighlight() {
    if (!els.mentionMenu) return;
    const buttons = els.mentionMenu.querySelectorAll(".mention-item");
    let activeId = "";
    buttons.forEach((btn, idx) => {
      const isAct = idx === activeIndex;
      btn.classList.toggle("active", isAct);
      btn.setAttribute("aria-selected", String(isAct));
      if (isAct) {
        activeId = btn.id;
        btn.scrollIntoView?.({ block: "nearest" });
      }
    });
    if (activeId) {
      els.promptInput?.setAttribute("aria-activedescendant", activeId);
    } else {
      els.promptInput?.removeAttribute?.("aria-activedescendant");
    }
  }

  function close({ preservePendingReopen = false } = {}) {
    if (!els.mentionMenu) return;
    els.mentionMenu.classList.add("hidden");
    visibleItems = [];
    activeIndex = 0;
    activeTrigger = null;
    if (!preservePendingReopen) {
      closedBecauseEmpty = false;
    }
    const slashOpen = Boolean(els.slashMenu && !els.slashMenu.classList.contains("hidden"));
    if (!slashOpen) {
      els.promptInput?.setAttribute("aria-expanded", "false");
      els.promptInput?.removeAttribute?.("aria-activedescendant");
    }
  }

  function selectItem(item) {
    if (!item) return;
    if (els.promptInput && activeTrigger) {
      const val = String(els.promptInput.value ?? "");
      const before = val.slice(0, activeTrigger.start);
      const after = val.slice(activeTrigger.end);
      const trimmedAfter =
        !before || before.endsWith(" ") || before.endsWith("\n")
          ? after.replace(/^[ \t]+/, "")
          : after;
      els.promptInput.value = `${before}${trimmedAfter}`;
      const nextCaret = before.length;
      els.promptInput.setSelectionRange?.(nextCaret, nextCaret);
    }
    close();
    onSelectMention?.(item);
    els.promptInput?.focus?.();
  }

  function buildTabTooltip(item, statusMeta) {
    const parts = [];
    if (item.groupTitle) parts.push(`[${item.groupTitle}]`);
    if (item.title) parts.push(item.title);
    if (statusMeta?.label) parts.push(`(${statusMeta.label})`);
    const header = parts.join(" ");
    if (header && item.url) return `${header}\n${item.url}`;
    return header || item.url || "";
  }

  function paintList(items, { allowReopenOnCandidates = false } = {}) {
    if (!els.mentionMenu) return;
    els.mentionMenu.textContent = "";
    visibleItems = items;
    if (items.length === 0) {
      closedBecauseEmpty = Boolean(allowReopenOnCandidates);
      close({ preservePendingReopen: closedBecauseEmpty });
      return;
    }
    closedBecauseEmpty = false;
    if (activeIndex >= items.length) activeIndex = 0;
    els.mentionMenu.classList.remove("hidden");
    els.promptInput?.setAttribute("aria-controls", "mentionMenu");
    els.promptInput?.setAttribute("aria-expanded", "true");
    items.forEach((item, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.id = `mentionOpt-${idx}`;
      const isAct = idx === activeIndex;
      btn.className = `slash-item mention-item mention-item-${item.kind === "tab" ? "tab" : "builtin"}${isAct ? " active" : ""}`;
      btn.setAttribute("role", "option");
      btn.setAttribute("aria-selected", String(isAct));
      btn.setAttribute("data-idx", String(idx));
      if (btn.dataset) btn.dataset.idx = String(idx);
      if (item.kind === "tab" && item.tabId != null) {
        btn.setAttribute("data-tab-id", String(item.tabId));
        if (btn.dataset) btn.dataset.tabId = String(item.tabId);
      }

      if (item.kind === "tab") {
        const statusMeta = getMentionStatusMeta(item);
        btn.title = buildTabTooltip(item, statusMeta);

        const faviconEl = createMentionFaviconElement(item, {
          imgClass: "mention-item-favicon",
          fallbackClass: "mention-item-favicon mention-item-favicon-fallback",
        });

        const mainSpan = document.createElement("span");
        mainSpan.className = "mention-item-main";

        const nameSpan = document.createElement("span");
        nameSpan.className = "slash-item-name mention-item-name";
        nameSpan.textContent = `@${item.host || item.title || "tab"}`;

        const descSpan = document.createElement("span");
        descSpan.className = "mention-item-desc";
        descSpan.textContent = String(item.title || item.url || "").slice(0, 80);

        mainSpan.append(nameSpan, descSpan);

        const hasGroup = Boolean(item.groupTitle || item.groupColor);
        if (hasGroup || statusMeta) {
          const metaSpan = document.createElement("span");
          metaSpan.className = "mention-item-meta";

          if (hasGroup) {
            const colorName = normalizeTabGroupColor(item.groupColor) || "grey";
            const groupPill = document.createElement("span");
            groupPill.className = "mention-item-group";
            if (groupPill.dataset) groupPill.dataset.groupColor = colorName;

            const dot = document.createElement("span");
            dot.className = "mention-item-group-dot";
            dot.setAttribute("aria-hidden", "true");
            if (dot.style) dot.style.backgroundColor = getTabGroupColorHex(colorName);

            const groupLbl = document.createElement("span");
            groupLbl.className = "mention-item-group-label";
            groupLbl.textContent = item.groupTitle || "Group";

            groupPill.append(dot, groupLbl);
            metaSpan.appendChild(groupPill);
          }

          if (statusMeta) {
            const statusSpan = document.createElement("span");
            statusSpan.className = `mention-item-status mention-item-status-${statusMeta.kind}`;
            statusSpan.textContent = statusMeta.label;
            metaSpan.appendChild(statusSpan);
          }

          btn.append(faviconEl, mainSpan, metaSpan);
        } else {
          btn.append(faviconEl, mainSpan);
        }
      } else {
        const iconSpan = document.createElement("span");
        iconSpan.className = "mention-item-builtin-icon";
        iconSpan.setAttribute("aria-hidden", "true");
        iconSpan.textContent = item.kind === "selection" ? "S" : "@";

        const nameSpan = document.createElement("span");
        nameSpan.className = "slash-item-name mention-item-name";
        nameSpan.textContent = item.label;

        const descSpan = document.createElement("span");
        descSpan.className = "mention-item-desc";
        descSpan.textContent = item.description || "";

        btn.append(iconSpan, nameSpan, descSpan);
      }

      els.mentionMenu.appendChild(btn);
    });
    els.promptInput?.setAttribute("aria-activedescendant", `mentionOpt-${activeIndex}`);
  }

  function render(value, caretPos = null) {
    if (!els.mentionMenu) return;
    const text = value !== undefined ? String(value) : String(els.promptInput?.value ?? "");
    const pos =
      caretPos !== null && caretPos !== undefined
        ? caretPos
        : typeof els.promptInput?.selectionStart === "number"
          ? els.promptInput.selectionStart
          : text.length;
    const trigger = findMentionTrigger(text, pos);
    if (!trigger) {
      close();
      return;
    }
    const wasOpen = isOpen();
    activeTrigger = trigger;
    activeIndex = 0;
    const now = Date.now();
    if (!wasOpen || now - lastRequestTs >= CANDIDATE_REFRESH_TTL_MS) {
      lastRequestTs = now;
      requestCandidates?.();
    }
    paintList(buildFilteredItems(trigger.query), { allowReopenOnCandidates: true });
  }

  function setCandidates(tabs, activeTabId = null) {
    const raw = Array.isArray(tabs) ? tabs : [];
    candidateTabs = raw
      .filter((t) => t && t.id != null)
      .map((t) => {
        const url = String(t.url || "");
        const host = t.host || parseMentionHost(url);
        const title = String(t.title || host || url || "Tab");
        const groupId = typeof t.groupId === "number" && t.groupId >= 0 ? t.groupId : -1;
        const groupTitle = typeof t.groupTitle === "string" ? t.groupTitle.trim().slice(0, 60) : "";
        const groupColor = normalizeTabGroupColor(t.groupColor);
        const rawFav = typeof t.favIconUrl === "string" ? t.favIconUrl.trim() : "";
        const favIconUrl = sanitizeSafeFaviconUrl(rawFav);
        const scriptable =
          t.scriptable !== undefined ? Boolean(t.scriptable) : /^https?:\/\//i.test(url);
        return {
          kind: "tab",
          id: t.id,
          tabId: t.id,
          title,
          url,
          host,
          active: Boolean(t.active || (activeTabId != null && t.id === activeTabId)),
          windowId: t.windowId ?? null,
          favIconUrl,
          groupId,
          groupTitle,
          groupColor,
          discarded: Boolean(t.discarded),
          status: t.status === "loading" ? "loading" : "complete",
          scriptable,
          label: `@${host || title}`,
          description: title,
        };
      });
    if (isOpen() && activeTrigger) {
      paintList(buildFilteredItems(activeTrigger.query));
    } else if (closedBecauseEmpty && els.promptInput) {
      const text = String(els.promptInput.value ?? "");
      const pos =
        typeof els.promptInput.selectionStart === "number"
          ? els.promptInput.selectionStart
          : text.length;
      const trigger = findMentionTrigger(text, pos);
      if (trigger) {
        activeTrigger = trigger;
        activeIndex = 0;
        paintList(buildFilteredItems(trigger.query));
      } else {
        closedBecauseEmpty = false;
      }
    }
  }

  function handleKeyDown(ev) {
    const menuOpen = isOpen() && visibleItems.length > 0;
    if (!menuOpen) return false;
    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      activeIndex = (activeIndex + 1) % visibleItems.length;
      updateHighlight();
      return true;
    }
    if (ev.key === "ArrowUp") {
      ev.preventDefault();
      activeIndex = (activeIndex - 1 + visibleItems.length) % visibleItems.length;
      updateHighlight();
      return true;
    }
    if ((ev.key === "Enter" && !ev.shiftKey) || ev.key === "Tab") {
      ev.preventDefault();
      selectItem(visibleItems[activeIndex] || visibleItems[0]);
      return true;
    }
    if (ev.key === "Escape") {
      ev.preventDefault();
      close();
      return true;
    }
    return false;
  }

  function findMentionButton(target) {
    if (!target || !els.mentionMenu) return null;
    if (typeof target.closest === "function") {
      return target.closest(".mention-item");
    }
    let cur = target;
    let depth = 0;
    while (cur && depth < 32) {
      if (cur.classList?.contains?.("mention-item")) return cur;
      if (cur === els.mentionMenu) return null;
      cur = cur.parentNode || cur.parentElement || null;
      depth += 1;
    }
    return null;
  }

  function resolveMentionItemFromButton(btn) {
    if (!btn) return null;
    const tabIdAttr = btn.getAttribute?.("data-tab-id") ?? btn.dataset?.tabId ?? "";
    if (tabIdAttr !== "") {
      const byTabId = visibleItems.find(
        (it) => it && it.kind === "tab" && String(it.tabId) === String(tabIdAttr)
      );
      if (byTabId) return byTabId;
    }
    const idxAttr = btn.getAttribute?.("data-idx") ?? btn.dataset?.idx ?? "";
    if (idxAttr !== "") {
      const idx = Number(idxAttr);
      if (Number.isInteger(idx) && idx >= 0 && idx < visibleItems.length) {
        return visibleItems[idx];
      }
    }
    return null;
  }

  function handleMenuMouseDown(ev) {
    if (ev && typeof ev.button === "number" && ev.button !== 0) return;
    const btn = findMentionButton(ev?.target);
    if (!btn) return;
    ev?.preventDefault?.();
    const item = resolveMentionItemFromButton(btn);
    if (item) selectItem(item);
  }

  function handleMenuClick(ev) {
    if (!isOpen()) return;
    const btn = findMentionButton(ev?.target);
    if (!btn) return;
    const item = resolveMentionItemFromButton(btn);
    if (item) selectItem(item);
  }

  function handleOutsideInteraction(ev) {
    if (!isOpen()) return;
    const target = ev?.target;
    if (isNodeInside(els.mentionMenu, target) || isNodeInside(els.promptInput, target)) return;
    close();
  }

  if (els.mentionMenu && typeof els.mentionMenu.addEventListener === "function") {
    els.mentionMenu.addEventListener("mousedown", handleMenuMouseDown);
    els.mentionMenu.addEventListener("click", handleMenuClick);
  }

  if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
    document.addEventListener("mousedown", handleOutsideInteraction);
    document.addEventListener("click", handleOutsideInteraction);
  }

  function destroy() {
    if (els.mentionMenu && typeof els.mentionMenu.removeEventListener === "function") {
      els.mentionMenu.removeEventListener("mousedown", handleMenuMouseDown);
      els.mentionMenu.removeEventListener("click", handleMenuClick);
    }
    if (typeof document !== "undefined" && typeof document.removeEventListener === "function") {
      document.removeEventListener("mousedown", handleOutsideInteraction);
      document.removeEventListener("click", handleOutsideInteraction);
    }
  }

  return {
    render,
    close,
    handleKeyDown,
    setCandidates,
    isOpen,
    getItems: () => [...visibleItems],
    destroy,
  };
}
