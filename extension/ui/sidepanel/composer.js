/**
 * Side Panel composer controller.
 *
 * Owns prompt input sizing, attachments/screenshots/drag-drop/paste/attach-menu, context chips,
 * mentions/prefills, template-variable modal, workflow shortcut matching, chat submission,
 * and inline prompt editing.
 */

import { applyTemplateVariables, extractTemplateVariables } from "../../lib/workflow_recorder.js";
import {
  createMentionFaviconElement,
  getMentionStatusMeta,
  getTabGroupColorHex,
  normalizeTabGroupColor,
  sanitizeSafeFaviconUrl,
} from "../dom_controls.js";
import {
  ALLOWED_IMAGE_MIMES,
  ALLOWED_TEXT_EXT_RE,
  ALLOWED_TEXT_MIMES,
  MAX_IMAGE_BYTES,
  MAX_TEXT_FILES,
  MAX_TEXT_FILE_BYTES,
} from "./state.js";

export const MAX_MENTIONED_TABS = 6;

export function createComposerController({
  els,
  st,
  chat,
  voice,
  lightbox,
  slashMenu,
  mentionMenu,
  appRootEl,
  sendToBg,
  showTransientNotice,
  setTurnStateText,
  setRunningState,
  switchView,
}) {
  function autoGrowTextarea() {
    if (!els.promptInput) return;
    els.promptInput.style.height = "auto";
    els.promptInput.style.height = `${Math.min(els.promptInput.scrollHeight, 130)}px`;
  }

  function parseUrlHost(url) {
    try {
      return new URL(String(url || "")).hostname.replace(/^www\./, "");
    } catch {
      return "";
    }
  }

  function clearAttachedScreenshot() {
    st.pendingAttachedImage = null;
    st.pendingAttachedImageMime = "image/jpeg";
    st.pendingAttachedImageLabel = "Tab screenshot";
    if (st.pendingAttachedPreviewUrl) {
      if (st.pendingAttachedPreviewUrl.startsWith("blob:")) {
        try {
          URL.revokeObjectURL(st.pendingAttachedPreviewUrl);
        } catch {}
      }
      st.pendingAttachedPreviewUrl = null;
    }
    if (els.attachPreviewBar) els.attachPreviewBar.classList.add("hidden");
    if (els.attachPreviewImg) els.attachPreviewImg.removeAttribute("src");
  }

  function attachImageBase64(base64Data, mimeType = "image/png", label = "Attached image") {
    clearAttachedScreenshot();
    st.pendingAttachedImage = String(base64Data || "");
    st.pendingAttachedImageMime = String(mimeType || "image/png");
    st.pendingAttachedImageLabel = String(label || "Attached image");
    st.pendingAttachedPreviewUrl = chat.createScreenshotSrc(
      st.pendingAttachedImage,
      st.pendingAttachedImageMime,
      { track: false }
    );
    if (els.attachPreviewImg) {
      els.attachPreviewImg.src = st.pendingAttachedPreviewUrl;
    }
    if (els.attachPreviewLabel) {
      els.attachPreviewLabel.textContent = st.pendingAttachedImageLabel;
    }
    if (els.attachPreviewBar) els.attachPreviewBar.classList.remove("hidden");
  }

  function chipBadgeText(chip) {
    if (chip.kind === "selection") return "SEL";
    if (chip.kind === "page") return "@PAGE";
    if (chip.kind === "element") return "</>";
    if (chip.kind === "file") {
      const ext = String(chip.name || "").split(".").pop() || "TXT";
      return ext.slice(0, 4).toUpperCase();
    }
    return "@";
  }

  function chipLabelText(chip) {
    if (chip.kind === "selection") {
      const len = String(chip.text || "").length;
      return `Selection (${len} chars)`;
    }
    if (chip.kind === "page") {
      return chip.host ? `Page · ${chip.host}` : "Current page";
    }
    if (chip.kind === "element") {
      const tag = chip.tagName ? `<${chip.tagName.toLowerCase()}>` : "";
      const detail = chip.label || chip.selector || chip.text || "Element";
      return tag ? `${tag} ${detail}`.slice(0, 42) : String(detail).slice(0, 42);
    }
    if (chip.kind === "file") {
      return chip.name || "file.txt";
    }
    return chip.host || chip.title || "Tab";
  }

  function chipTooltipText(chip) {
    if (chip.kind === "selection") return String(chip.text || "").slice(0, 240);
    if (chip.kind === "page") return chip.url || chip.title || "Current page context";
    if (chip.kind === "element") {
      return [chip.selector, chip.role, chip.label, chip.text].filter(Boolean).join(" · ").slice(0, 240);
    }
    if (chip.kind === "file") {
      return `${chip.name} (${chip.text?.length || 0} chars)`;
    }
    const lines = [];
    if (chip.title) lines.push(chip.title);
    if (chip.groupTitle) lines.push(`Group: ${chip.groupTitle}`);
    const statusMeta = getMentionStatusMeta(chip);
    if (statusMeta && statusMeta.kind !== "active") {
      lines.push(`Status: ${statusMeta.label}`);
    }
    if (chip.url) lines.push(chip.url);
    return lines.join("\n");
  }

  function renderContextChipsBar() {
    if (!els.contextChipsBar) return;
    els.contextChipsBar.textContent = "";
    const tabChips = st.pendingContextChips.filter((c) => c.kind === "tab");
    const tabCount = tabChips.length;
    if (els.contextChipsBar.dataset) {
      els.contextChipsBar.dataset.tabCount = String(tabCount);
    }
    const allEntries = [
      ...st.pendingContextChips.map((c) => ({ source: "context", item: c })),
      ...st.pendingAttachedFiles.map((f) => ({ source: "file", item: { ...f, kind: "file" } })),
    ];
    if (allEntries.length === 0) {
      els.contextChipsBar.classList.add("hidden");
      return;
    }
    els.contextChipsBar.classList.remove("hidden");

    if (tabCount >= 2) {
      const summaryEl = document.createElement("span");
      summaryEl.className = "context-chips-count";
      summaryEl.setAttribute("role", "status");
      summaryEl.setAttribute("aria-label", `${tabCount} of ${MAX_MENTIONED_TABS} tabs attached`);
      summaryEl.textContent = `${tabCount}/${MAX_MENTIONED_TABS} tabs`;
      summaryEl.title = tabChips
        .map((t, idx) => {
          const grp = t.groupTitle ? ` [${t.groupTitle}]` : "";
          return `${idx + 1}. ${t.title || t.host || "Tab"}${grp}`;
        })
        .join("\n");
      els.contextChipsBar.appendChild(summaryEl);
    }

    for (const { source, item } of allEntries) {
      const chipEl = document.createElement("div");
      chipEl.className = `context-chip context-chip-${item.kind || "tab"}`;
      chipEl.setAttribute("role", "listitem");
      chipEl.title = chipTooltipText(item);

      const label = document.createElement("span");
      label.className = "context-chip-label";
      label.textContent = chipLabelText(item);

      const rm = document.createElement("button");
      rm.type = "button";
      rm.className = "context-chip-remove";
      rm.textContent = "×";
      rm.title = "Remove context";
      rm.setAttribute("aria-label", `Remove ${chipLabelText(item)}`);
      rm.addEventListener("click", () => {
        if (source === "file") {
          st.pendingAttachedFiles = st.pendingAttachedFiles.filter((f) => f.id !== item.id);
        } else {
          st.pendingContextChips = st.pendingContextChips.filter((c) => c.id !== item.id);
        }
        renderContextChipsBar();
      });

      if (item.kind === "tab") {
        const leading = [];
        const hasGroup = Boolean(item.groupTitle || item.groupColor);
        if (hasGroup) {
          const colorName = normalizeTabGroupColor(item.groupColor) || "grey";
          if (chipEl.dataset) chipEl.dataset.groupColor = colorName;
          const dot = document.createElement("span");
          dot.className = "context-chip-group-dot";
          dot.setAttribute("aria-hidden", "true");
          if (dot.dataset) dot.dataset.groupColor = colorName;
          if (dot.style) dot.style.backgroundColor = getTabGroupColorHex(colorName);
          leading.push(dot);
        }
        const favEl = createMentionFaviconElement(item, {
          imgClass: "context-chip-favicon",
          fallbackClass: "context-chip-favicon context-chip-favicon-fallback",
        });
        leading.push(favEl);
        chipEl.append(...leading, label, rm);
      } else {
        const badge = document.createElement("span");
        badge.className = "context-chip-badge";
        badge.setAttribute("aria-hidden", "true");
        badge.textContent = chipBadgeText(item);
        chipEl.append(badge, label, rm);
      }

      els.contextChipsBar.appendChild(chipEl);
    }
  }

  function addContextChip(chip) {
    if (!chip || typeof chip !== "object") return false;
    const id = `chip_${st.nextChipSeq++}`;
    let normalized = { ...chip, id };
    if (chip.kind === "selection" || chip.kind === "page") {
      st.pendingContextChips = st.pendingContextChips.filter((c) => c.kind !== chip.kind);
    } else if (chip.kind === "tab") {
      const existingIdx = st.pendingContextChips.findIndex(
        (c) => c.kind === "tab" && c.tabId === chip.tabId
      );
      if (existingIdx < 0) {
        const attachedTabCount = st.pendingContextChips.filter((c) => c.kind === "tab").length;
        if (attachedTabCount >= MAX_MENTIONED_TABS) {
          showTransientNotice?.(
            `You can attach up to ${MAX_MENTIONED_TABS} @mentioned tabs at once.`,
            4500
          );
          return false;
        }
      } else {
        st.pendingContextChips = st.pendingContextChips.filter(
          (c) => !(c.kind === "tab" && c.tabId === chip.tabId)
        );
      }
      normalized = {
        ...normalized,
        favIconUrl: sanitizeSafeFaviconUrl(chip.favIconUrl),
        groupId: typeof chip.groupId === "number" && chip.groupId >= 0 ? chip.groupId : -1,
        groupTitle: typeof chip.groupTitle === "string" ? chip.groupTitle.trim().slice(0, 60) : "",
        groupColor: normalizeTabGroupColor(chip.groupColor),
        discarded: Boolean(chip.discarded),
        status: chip.status === "loading" ? "loading" : "complete",
        scriptable: chip.scriptable !== undefined ? Boolean(chip.scriptable) : true,
      };
    } else if (chip.kind === "element" && chip.selector) {
      st.pendingContextChips = st.pendingContextChips.filter(
        (c) => !(c.kind === "element" && c.selector === chip.selector && c.host === chip.host)
      );
    }
    st.pendingContextChips.push(normalized);
    renderContextChipsBar();
    return true;
  }

  function clearAllPendingContext() {
    st.pendingContextChips = [];
    st.pendingAttachedFiles = [];
    renderContextChipsBar();
  }

  function handleSelectMention(item) {
    if (!item) return;
    autoGrowTextarea();
    if (item.kind === "selection") {
      showTransientNotice("Reading highlighted text on this tab...", 4000);
      sendToBg({ type: "read_tab_selection" });
      return;
    }
    if (item.kind === "page") {
      addContextChip({
        kind: "page",
        title: st.lastActiveTabInfo?.title || "Current page",
        url: st.lastActiveTabInfo?.url || "",
        host: parseUrlHost(st.lastActiveTabInfo?.url || ""),
      });
      return;
    }
    if (item.kind === "tab") {
      addContextChip({
        kind: "tab",
        tabId: item.tabId ?? item.id,
        title: item.title || item.host || item.url || "Tab",
        url: item.url || "",
        host: item.host || parseUrlHost(item.url || ""),
        favIconUrl: item.favIconUrl || "",
        groupId: typeof item.groupId === "number" ? item.groupId : -1,
        groupTitle: item.groupTitle || "",
        groupColor: item.groupColor || "",
        discarded: Boolean(item.discarded),
        status: item.status === "loading" ? "loading" : "complete",
        scriptable: item.scriptable !== undefined ? Boolean(item.scriptable) : true,
      });
    }
  }

  function sanitizeUntrustedDelimitedText(raw, maxLen = 12000) {
    return String(raw || "")
      .slice(0, maxLen)
      .replace(/"""/g, '\\"\\"\\"')
      .replace(/<\/?untrusted_web_content\b[^>]*>/gi, (m) => m.replace(/</g, "&lt;").replace(/>/g, "&gt;"));
  }

  function buildPromptWithContext(baseExpandedPrompt, chips) {
    const sections = [];
    for (const chip of chips) {
      if (chip.kind === "selection" && chip.text) {
        const safeTitle = sanitizeUntrustedDelimitedText(chip.title || "", 200).replace(/[\r\n"]+/g, " ");
        const safeUrl = String(chip.url || "").replace(/[\r\n<>"]+/g, "");
        const header = safeTitle || safeUrl ? ` from "${safeTitle}" (${safeUrl})` : "";
        const safeText = sanitizeUntrustedDelimitedText(chip.text, 12000);
        sections.push(
          `[Highlighted Text Context${header}]:\n<untrusted_web_content source="selection">\n"""\n${safeText}\n"""\n</untrusted_web_content>`
        );
      } else if (chip.kind === "page") {
        const where = chip.url ? ` (${String(chip.url).replace(/[\r\n<>"]+/g, "")})` : "";
        sections.push(
          `[Page Context Request]: Inspect and summarize the current active page${where} to answer the request below.`
        );
      } else if (chip.kind === "element") {
        const details = [];
        if (chip.host) details.push(`- Host: ${sanitizeUntrustedDelimitedText(chip.host, 200)}`);
        const metaParts = [
          chip.tagName ? `Tag: ${sanitizeUntrustedDelimitedText(chip.tagName, 40)}` : "",
          chip.role ? `Role: ${sanitizeUntrustedDelimitedText(chip.role, 40)}` : "",
          chip.label ? `Label: ${sanitizeUntrustedDelimitedText(chip.label, 200)}` : "",
        ].filter(Boolean);
        if (metaParts.length > 0) details.push(`- ${metaParts.join(" | ")}`);
        if (chip.selector) details.push(`- Selector: ${sanitizeUntrustedDelimitedText(chip.selector, 200)}`);
        if (chip.text) details.push(`- Visible Text: ${sanitizeUntrustedDelimitedText(chip.text, 2000)}`);
        if (chip.htmlPreview) details.push(`- HTML Preview: ${sanitizeUntrustedDelimitedText(chip.htmlPreview, 2000)}`);
        if (details.length > 0) {
          sections.push(
            `[Picked Page Element Context]:\n<untrusted_web_content source="picked_element">\n${details.join("\n")}\n</untrusted_web_content>`
          );
        }
      }
    }
    if (sections.length === 0) return baseExpandedPrompt;
    return `${sections.join("\n\n")}\n\n${baseExpandedPrompt}`;
  }

  function isSupportedTextFile(file) {
    const mime = String(file?.type || "").toLowerCase();
    if (mime.startsWith("text/") || ALLOWED_TEXT_MIMES.has(mime)) return true;
    return ALLOWED_TEXT_EXT_RE.test(String(file?.name || ""));
  }

  function readFileAsDataUrl(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result || ""));
      reader.onerror = () => reject(reader.error || new Error("Failed to read file"));
      reader.readAsDataURL(file);
    });
  }

  async function handleIncomingFiles(fileList) {
    const files = Array.from(fileList || []).filter(Boolean);
    if (files.length === 0) return;
    let attachedSomething = false;

    for (const file of files) {
      const mime = String(file.type || "").toLowerCase();
      if (ALLOWED_IMAGE_MIMES.has(mime)) {
        if (file.size > MAX_IMAGE_BYTES) {
          showTransientNotice(`Image "${file.name || "image"}" exceeds the 6 MB limit.`, 4500);
          continue;
        }
        try {
          const dataUrl = await readFileAsDataUrl(file);
          const match = /^data:([^;,]+);base64,(.+)$/i.exec(dataUrl);
          if (!match) {
            showTransientNotice("Could not decode attached image.", 4000);
            continue;
          }
          attachImageBase64(match[2], match[1] || mime, file.name || "Pasted image");
          attachedSomething = true;
        } catch {
          showTransientNotice("Could not read image attachment.", 4000);
        }
        continue;
      }

      if (isSupportedTextFile(file)) {
        if (file.size > MAX_TEXT_FILE_BYTES) {
          showTransientNotice(`File "${file.name || "file"}" exceeds the 120 KB limit.`, 4500);
          continue;
        }
        const fname = file.name || `snippet-${st.pendingAttachedFiles.length + 1}.txt`;
        const existingIdx = st.pendingAttachedFiles.findIndex((f) => f.name === fname);
        if (existingIdx < 0 && st.pendingAttachedFiles.length >= MAX_TEXT_FILES) {
          showTransientNotice(`You can attach up to ${MAX_TEXT_FILES} text/code files at once.`, 4500);
          continue;
        }
        try {
          const text = await file.text();
          const entry = {
            id: `file_${st.nextChipSeq++}`,
            name: fname,
            mime_type: mime || "text/plain",
            text,
          };
          if (existingIdx >= 0) {
            st.pendingAttachedFiles[existingIdx] = entry;
          } else {
            st.pendingAttachedFiles.push(entry);
          }
          renderContextChipsBar();
          attachedSomething = true;
        } catch {
          showTransientNotice(`Could not read "${fname}".`, 4000);
        }
        continue;
      }

      showTransientNotice(
        `Unsupported file "${file.name || "attachment"}". Drop PNG/JPEG/WebP/GIF images or text/code files.`,
        4500
      );
    }

    if (attachedSomething) {
      switchView("chat");
      els.promptInput?.focus();
    }
  }

  function hasDraggedFiles(ev) {
    const types = ev?.dataTransfer?.types;
    if (!types) return false;
    return Array.from(types).includes("Files");
  }

  function setDropOverlayVisible(visible) {
    if (!els.dropOverlay) return;
    els.dropOverlay.classList.toggle("hidden", !visible);
    els.dropOverlay.setAttribute("aria-hidden", String(!visible));
  }

  function isAttachMenuOpen() {
    return Boolean(els.attachMenu && !els.attachMenu.classList.contains("hidden"));
  }

  function closeAttachMenu({ restoreFocus = false } = {}) {
    if (!els.attachMenu) return;
    els.attachMenu.classList.add("hidden");
    els.attachMenuBtn?.setAttribute("aria-expanded", "false");
    if (restoreFocus) els.attachMenuBtn?.focus?.();
  }

  function toggleAttachMenu() {
    if (!els.attachMenu) return;
    const willOpen = els.attachMenu.classList.contains("hidden");
    els.attachMenu.classList.toggle("hidden", !willOpen);
    els.attachMenuBtn?.setAttribute("aria-expanded", String(willOpen));
  }

  function applyContextPrefill(prefill) {
    if (!prefill || typeof prefill !== "object") return;
    const promptText = String(prefill.prompt || prefill.displayPrompt || "").trim();
    if (!promptText) return;
    const dedupeKey =
      prefill.id != null || prefill.ts != null
        ? `${prefill.id ?? ""}|${prefill.ts ?? ""}|${promptText}`
        : null;
    if (dedupeKey && dedupeKey === st.lastAppliedPrefillKey) return;
    if (dedupeKey) st.lastAppliedPrefillKey = dedupeKey;

    switchView("chat");
    els.promptInput.value = promptText;
    autoGrowTextarea();
    slashMenu.close();
    mentionMenu.close();
    els.promptInput.focus();
    if (prefill.displayPrompt && String(prefill.displayPrompt).trim() !== promptText) {
      st.pendingPrefillOverride = {
        prompt: promptText,
        displayPrompt: String(prefill.displayPrompt).trim(),
      };
    } else {
      st.pendingPrefillOverride = null;
    }
    if (prefill.autoSubmit === true) {
      if (!st.isTurnRunning) {
        els.chatForm.requestSubmit();
      } else {
        showTransientNotice("Prompt prefilled in composer — wait for the current turn or stop it to send.", 5000);
      }
    }
  }

  function openAttachedScreenshotPreview() {
    if (els.attachPreviewImg?.src) {
      lightbox.open(
        els.attachPreviewImg.src,
        els.attachPreviewLabel?.textContent || "Attached screenshot",
        st.pendingAttachedImageMime || "image/jpeg"
      );
    }
  }

  function getTemplateVarFocusables() {
    if (!els.templateVarModal) return [];
    return [
      ...els.templateVarModal.querySelectorAll(
        "button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [href], [tabindex]:not([tabindex='-1'])"
      ),
    ].filter((el) => !el.classList?.contains("hidden") && !el.hasAttribute?.("hidden"));
  }

  function closeTemplateVarModal({ restoreFocus = true } = {}) {
    st.pendingTemplateSubmit = null;
    if (els.templateVarModal) els.templateVarModal.classList.add("hidden");
    if (els.templateVarFields) els.templateVarFields.textContent = "";
    if (appRootEl) appRootEl.inert = false;
    const prev = st.templateVarPrevFocus;
    st.templateVarPrevFocus = null;
    if (restoreFocus) {
      if (prev && prev.isConnected) {
        try {
          prev.focus?.();
        } catch {}
      } else {
        els.promptInput?.focus?.();
      }
    }
  }

  function openTemplateVarModal(vars, pendingCtx) {
    if (!els.templateVarModal || !els.templateVarFields) {
      return false;
    }
    st.templateVarPrevFocus =
      document.activeElement && document.activeElement.nodeType === 1
        ? document.activeElement
        : null;
    st.pendingTemplateSubmit = pendingCtx;
    els.templateVarFields.textContent = "";
    if (els.templateVarTitle) {
      els.templateVarTitle.textContent =
        vars.length === 1 ? `Fill {{${vars[0]}}}` : `Fill ${vars.length} template variables`;
    }
    let firstInput = null;
    for (const v of vars) {
      const lbl = document.createElement("label");
      lbl.className = "field";
      const span = document.createElement("span");
      span.textContent = v;
      const inp = document.createElement("input");
      inp.type = "text";
      inp.className = "input";
      inp.dataset.templateVar = v;
      inp.placeholder = `Enter ${v}`;
      inp.required = true;
      lbl.append(span, inp);
      els.templateVarFields.appendChild(lbl);
      if (!firstInput) firstInput = inp;
    }
    if (appRootEl) appRootEl.inert = true;
    els.templateVarModal.classList.remove("hidden");
    (firstInput || els.templateVarCloseBtn)?.focus?.();
    return true;
  }

  function findStructuredShortcutForRawInput(rawInput, hasAttachments) {
    if (hasAttachments) return null;
    const trimmed = String(rawInput || "").trim();
    if (!trimmed.startsWith("/") || /\s/.test(trimmed)) return null;
    const cmd = trimmed.slice(1).toLowerCase();
    if (!cmd) return null;
    const match = st.shortcuts.find((s) => s && String(s.name || "").toLowerCase() === cmd);
    if (!match || !Array.isArray(match.steps) || match.steps.length === 0) return null;
    return match;
  }

  function collectShortcutTemplateVars(shortcut, expandedSlash) {
    const seen = new Set();
    const out = [];
    const addFrom = (txt) => {
      for (const v of extractTemplateVariables(txt)) {
        if (!seen.has(v)) {
          seen.add(v);
          out.push(v);
        }
      }
    };
    addFrom(expandedSlash);
    if (Array.isArray(shortcut?.steps)) {
      for (const step of shortcut.steps) {
        if (step?.value && !step.redacted) addFrom(step.value);
        if (step?.url) addFrom(step.url);
      }
    }
    return out;
  }

  function dispatchChatSubmission({
    rawInput,
    raw,
    prefillDisplay,
    expandedSlash,
    attachedB64,
    attachedImgLabel,
    attachedFilesSnapshot,
    contextChipsSnapshot,
    matchedWorkflowShortcut = null,
    templateValues = null,
    resolvedFromTemplate = false,
  }) {
    closeAttachMenu();
    if (matchedWorkflowShortcut) {
      const wfName = matchedWorkflowShortcut.name;
      const shownCmd = rawInput || `/${wfName}`;
      chat.setLastUserPromptText(shownCmd);
      st.ignoreStreamUntilNextStart = false;
      chat.pinAutoScroll();
      chat.appendMessage("user", shownCmd, { optimistic: true });
      chat.scrollToBottom({ force: true });
      els.promptInput.value = "";
      autoGrowTextarea();
      slashMenu.close();
      mentionMenu.close();
      chat.resetActiveTurnBuffers({ resetSteps: true });
      st.otherTabTurnRunning = false;
      st.backgroundTurnName = null;
      st.currentTurnChatId = st.startNewNextTurn ? null : st.activeChatId;
      setRunningState(true);
      setTurnStateText(`Replaying /${wfName}...`);
      showTransientNotice("");
      chat.beginThinkingTurn(`Replaying /${wfName}...`);
      sendToBg({
        type: "run_workflow_shortcut",
        shortcutName: wfName,
        variables: templateValues && typeof templateValues === "object" ? templateValues : {},
        model: els.modelSelect.value || null,
        chat_id: st.startNewNextTurn ? null : st.activeChatId,
      });
      st.startNewNextTurn = false;
      return;
    }

    const expanded = buildPromptWithContext(expandedSlash, contextChipsSnapshot);

    const mentionedTabsPayload = contextChipsSnapshot
      .filter((c) => c.kind === "tab" && c.tabId != null)
      .slice(0, MAX_MENTIONED_TABS)
      .map((c) => ({ id: c.tabId, title: c.title || "", url: c.url || "" }));
    const attachedFilesPayload = attachedFilesSnapshot.map((f) => ({
      name: f.name,
      mime_type: f.mime_type,
      text: f.text,
    }));

    let displayPrompt = prefillDisplay || raw;
    if (!prefillDisplay) {
      const prefixes = [];
      if (attachedB64) {
        prefixes.push(
          attachedImgLabel.toLowerCase().includes("screenshot") ? "[Tab Screenshot]" : "[Image]"
        );
      }
      for (const c of contextChipsSnapshot) {
        if (c.kind === "selection") prefixes.push("[@selection]");
        else if (c.kind === "page") prefixes.push("[@page]");
        else if (c.kind === "tab") prefixes.push(`[@${c.host || c.title || "tab"}]`);
        else if (c.kind === "element") prefixes.push(`[Element: ${chipLabelText(c)}]`);
      }
      if (attachedFilesPayload.length === 1) {
        prefixes.push(`[File: ${attachedFilesPayload[0].name}]`);
      } else if (attachedFilesPayload.length > 1) {
        prefixes.push(`[${attachedFilesPayload.length} files]`);
      }
      if (prefixes.length > 0) {
        displayPrompt = `${prefixes.join(" ")} ${raw}`;
      }
    }

    chat.setLastUserPromptText(resolvedFromTemplate ? raw : rawInput || raw);
    st.ignoreStreamUntilNextStart = false;
    chat.pinAutoScroll();
    chat.appendMessage("user", prefillDisplay || (rawInput ? raw : displayPrompt), { optimistic: true });
    chat.scrollToBottom({ force: true });
    els.promptInput.value = "";
    autoGrowTextarea();
    slashMenu.close();
    mentionMenu.close();
    chat.resetActiveTurnBuffers({ resetSteps: true });
    st.otherTabTurnRunning = false;
    st.backgroundTurnName = null;
    st.currentTurnChatId = st.startNewNextTurn ? null : st.activeChatId;
    setRunningState(true);
    showTransientNotice("");
    chat.beginThinkingTurn("Thinking...");
    clearAttachedScreenshot();
    clearAllPendingContext();
    const payload = {
      type: "chat_send",
      prompt: expanded,
      displayPrompt,
      model: els.modelSelect.value || null,
      new_conversation: st.startNewNextTurn,
      resume_conversation_id: st.startNewNextTurn ? null : st.activeConversationId,
      chat_id: st.startNewNextTurn ? null : st.activeChatId,
      attached_image_base64: attachedB64,
      ...(attachedFilesPayload.length > 0 ? { attached_files: attachedFilesPayload } : {}),
      ...(mentionedTabsPayload.length > 0 ? { mentioned_tabs: mentionedTabsPayload } : {}),
    };
    sendToBg(payload);
    st.startNewNextTurn = false;
  }

  function submitEditedPrompt(userIndex, rawText) {
    const raw = String(rawText || "").trim();
    if (!raw || st.isTurnRunning) return;
    if (!st.hubConnected) {
      chat.restoreLastRewind?.();
      showTransientNotice("Not connected to Local Hub.", 4500);
      return;
    }
    const expanded = slashMenu.expandShortcut(raw);
    chat.setLastUserPromptText(raw);
    st.ignoreStreamUntilNextStart = false;
    chat.pinAutoScroll();
    chat.resetActiveTurnBuffers({ resetSteps: true });
    st.otherTabTurnRunning = false;
    st.backgroundTurnName = null;
    st.activeConversationId = null;
    st.currentTurnChatId = st.activeChatId;
    st.startNewNextTurn = false;
    setRunningState(true);
    showTransientNotice("");
    chat.beginThinkingTurn("Thinking...");
    sendToBg({
      type: "chat_send",
      prompt: expanded,
      displayPrompt: raw,
      model: els.modelSelect.value || null,
      new_conversation: false,
      resume_conversation_id: null,
      // The chat on screen: the Hub edits only this chat and refuses an edit without it (C1)
      chat_id: st.activeChatId,
      edit_user_index: userIndex,
      attached_image_base64: null,
    });
  }

  function bindEvents() {
    const syncMentionMenuForCaret = () => {
      if (slashMenu.isOpen?.()) {
        mentionMenu.close();
      } else {
        mentionMenu.render(els.promptInput.value, els.promptInput.selectionStart);
      }
    };

    const MENTION_KEYUP_IGNORE = new Set([
      "Escape",
      "Enter",
      "Tab",
      "Shift",
      "Control",
      "Alt",
      "Meta",
      "CapsLock",
    ]);

    els.promptInput.addEventListener("input", () => {
      st.pendingPrefillOverride = null;
      autoGrowTextarea();
      slashMenu.render(els.promptInput.value);
      syncMentionMenuForCaret();
    });

    els.promptInput.addEventListener("click", () => {
      syncMentionMenuForCaret();
    });

    els.promptInput.addEventListener("keyup", (ev) => {
      if (ev.isComposing || ev.keyCode === 229) return;
      if (MENTION_KEYUP_IGNORE.has(ev.key)) return;
      if ((ev.key === "ArrowUp" || ev.key === "ArrowDown") && mentionMenu.isOpen?.()) return;
      syncMentionMenuForCaret();
    });

    els.promptInput.addEventListener("keydown", (ev) => {
      if (ev.isComposing || ev.keyCode === 229) return;
      if (
        ev.key === "ArrowUp" &&
        !els.promptInput.value.trim() &&
        !slashMenu.isOpen?.() &&
        !mentionMenu.isOpen?.()
      ) {
        const prev = chat.getLastUserPromptText();
        if (prev) {
          ev.preventDefault();
          els.promptInput.value = prev;
          autoGrowTextarea();
          els.promptInput.setSelectionRange?.(prev.length, prev.length);
        }
      }
    });

    els.promptInput.addEventListener("keydown", (ev) => {
      if (ev.isComposing || ev.keyCode === 229) return;
      if (mentionMenu.handleKeyDown(ev)) return;
      if (slashMenu.handleKeyDown(ev)) return;
      if (ev.key === "Enter" && !ev.shiftKey) {
        ev.preventDefault();
        if (st.isTurnRunning) return;
        els.chatForm.requestSubmit();
      } else if (ev.key === "Escape") {
        if (mentionMenu.isOpen?.()) {
          ev.preventDefault();
          mentionMenu.close();
        } else if (slashMenu.isOpen?.()) {
          ev.preventDefault();
          slashMenu.close();
        }
      }
    });

    document.addEventListener("dragenter", (ev) => {
      if (!hasDraggedFiles(ev)) return;
      ev.preventDefault();
      st.dragDepth += 1;
      setDropOverlayVisible(true);
    });

    document.addEventListener("dragover", (ev) => {
      if (!hasDraggedFiles(ev)) return;
      ev.preventDefault();
      if (ev.dataTransfer) ev.dataTransfer.dropEffect = "copy";
      setDropOverlayVisible(true);
    });

    document.addEventListener("dragleave", (ev) => {
      if (st.dragDepth <= 0) return;
      st.dragDepth = Math.max(0, st.dragDepth - 1);
      if (st.dragDepth === 0 || !ev.relatedTarget) {
        st.dragDepth = 0;
        setDropOverlayVisible(false);
      }
    });

    document.addEventListener("drop", (ev) => {
      const isFileDrop = hasDraggedFiles(ev) || (ev.dataTransfer?.files?.length || 0) > 0;
      st.dragDepth = 0;
      setDropOverlayVisible(false);
      if (!isFileDrop) return;
      ev.preventDefault();
      handleIncomingFiles(ev.dataTransfer?.files);
    });

    document.addEventListener("paste", (ev) => {
      const target = ev.target;
      const isOtherEditable =
        target &&
        target !== els.promptInput &&
        (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.isContentEditable);
      if (isOtherEditable) return;
      if (target !== els.promptInput && st.activeView !== "chat") return;

      const cd = ev.clipboardData;
      if (!cd) return;
      const files = [];
      if (cd.items && cd.items.length > 0) {
        for (const item of cd.items) {
          if (item.kind === "file") {
            const f = item.getAsFile?.();
            if (f) files.push(f);
          }
        }
      } else if (cd.files && cd.files.length > 0) {
        files.push(...cd.files);
      }
      if (files.length === 0) return;
      ev.preventDefault();
      handleIncomingFiles(files);
    });

    els.attachMenuBtn?.addEventListener("click", (ev) => {
      ev.stopPropagation();
      toggleAttachMenu();
    });

    document.addEventListener("click", (ev) => {
      if (!isAttachMenuOpen()) return;
      const target = ev.target;
      if (els.attachMenu?.contains?.(target) || els.attachMenuBtn?.contains?.(target)) return;
      closeAttachMenu();
    });

    els.pickElementBtn?.addEventListener("click", () => {
      closeAttachMenu();
      setTurnStateText("Click an element on the page (Esc to cancel)...");
      showTransientNotice("Click an element on the page (Esc to cancel)...", 8000);
      sendToBg({ type: "pick_page_element" });
    });

    els.pickRegionBtn?.addEventListener("click", () => {
      closeAttachMenu();
      setTurnStateText("Drag a region on the page (Esc to cancel)...");
      showTransientNotice("Drag a region on the page (Esc to cancel)...", 8000);
      sendToBg({ type: "pick_page_region" });
    });

    els.snapTabBtn?.addEventListener("click", () => {
      closeAttachMenu();
      setTurnStateText("Capturing tab...");
      showTransientNotice("Capturing active tab screenshot...", 4000);
      sendToBg({ type: "capture_tab_preview" });
    });

    els.attachPreviewBtn?.addEventListener("click", openAttachedScreenshotPreview);
    if (!els.attachPreviewBtn) {
      els.attachPreviewImg?.addEventListener("click", openAttachedScreenshotPreview);
    }
    els.clearAttachBtn?.addEventListener("click", clearAttachedScreenshot);

    document.addEventListener("keydown", (ev) => {
      if (!els.templateVarModal || els.templateVarModal.classList.contains("hidden")) return;
      if (ev.key !== "Tab") return;
      const focusables = getTemplateVarFocusables();
      if (focusables.length === 0) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      const active = document.activeElement;
      const insideModal = Boolean(active && els.templateVarModal.contains?.(active));
      if (ev.shiftKey) {
        if (!insideModal || active === first) {
          ev.preventDefault();
          last.focus?.();
        }
      } else if (!insideModal || active === last) {
        ev.preventDefault();
        first.focus?.();
      }
    });

    els.templateVarCancelBtn?.addEventListener("click", () => closeTemplateVarModal());
    els.templateVarCloseBtn?.addEventListener("click", () => closeTemplateVarModal());
    els.templateVarModal?.addEventListener("click", (ev) => {
      if (ev.target === els.templateVarModal) closeTemplateVarModal();
    });
    els.templateVarForm?.addEventListener("submit", (ev) => {
      ev.preventDefault();
      if (st.isTurnRunning) return;
      if (!st.pendingTemplateSubmit) {
        closeTemplateVarModal();
        return;
      }
      const values = {};
      for (const inp of els.templateVarFields?.querySelectorAll?.("input[data-template-var]") || []) {
        const key = inp.dataset.templateVar;
        if (key) values[key] = inp.value;
      }
      const ctx = st.pendingTemplateSubmit;
      closeTemplateVarModal({ restoreFocus: false });
      const resolvedSlash = applyTemplateVariables(ctx.expandedSlash, values);
      const resolvedDisplay = applyTemplateVariables(ctx.raw, values);
      dispatchChatSubmission({
        ...ctx,
        raw: resolvedDisplay,
        expandedSlash: resolvedSlash,
        templateValues: values,
        resolvedFromTemplate: true,
      });
    });

    els.chatForm.addEventListener("submit", (ev) => {
      ev.preventDefault();
      if (st.isTurnRunning) return;
      if (voice.isListening()) {
        voice.requestSubmitAfterVoice();
        return;
      }
      const rawInput = els.promptInput.value.trim();
      const hasAttachments = Boolean(
        st.pendingAttachedImage || st.pendingAttachedFiles.length > 0 || st.pendingContextChips.length > 0
      );
      if (!rawInput && !hasAttachments) return;

      const raw = rawInput || "Analyze the attached content.";
      const prefillDisplay =
        st.pendingPrefillOverride && st.pendingPrefillOverride.prompt === raw
          ? st.pendingPrefillOverride.displayPrompt
          : null;
      st.pendingPrefillOverride = null;

      const attachedB64 = st.pendingAttachedImage;
      const attachedImgLabel = st.pendingAttachedImageLabel;
      const attachedFilesSnapshot = [...st.pendingAttachedFiles];
      const contextChipsSnapshot = [...st.pendingContextChips];
      const expandedSlash = slashMenu.expandShortcut(raw);
      const matchedWorkflowShortcut = findStructuredShortcutForRawInput(rawInput, hasAttachments);

      const templateVars = matchedWorkflowShortcut
        ? collectShortcutTemplateVars(matchedWorkflowShortcut, expandedSlash)
        : extractTemplateVariables(expandedSlash);
      if (
        templateVars.length > 0 &&
        openTemplateVarModal(templateVars, {
          rawInput,
          raw,
          prefillDisplay,
          expandedSlash,
          attachedB64,
          attachedImgLabel,
          attachedFilesSnapshot,
          contextChipsSnapshot,
          matchedWorkflowShortcut,
        })
      ) {
        return;
      }

      dispatchChatSubmission({
        rawInput,
        raw,
        prefillDisplay,
        expandedSlash,
        attachedB64,
        attachedImgLabel,
        attachedFilesSnapshot,
        contextChipsSnapshot,
        matchedWorkflowShortcut,
      });
    });
  }

  return {
    autoGrowTextarea,
    clearAttachedScreenshot,
    attachImageBase64,
    addContextChip,
    clearAllPendingContext,
    handleSelectMention,
    isAttachMenuOpen,
    closeAttachMenu,
    toggleAttachMenu,
    applyContextPrefill,
    closeTemplateVarModal,
    dispatchChatSubmission,
    submitEditedPrompt,
    bindEvents,
  };
}
