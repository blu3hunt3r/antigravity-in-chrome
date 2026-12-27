/**
 * Side Panel Chat Canvas, Streaming Markdown, Collapsed Steps Accordion, and
 * bounded Screenshot Blob-URL Cache controller.
 *
 * Security guarantee: zero `innerHTML` anywhere (all Markdown rendered via DOM-only lib/markdown.js).
 */

import { formatStepLabel, isInternalNoiseStep, unwrapToolCall } from "../lib/formatters.js";
import { copyTextWithFallback, renderMarkdownInto } from "../lib/markdown.js";

const MAX_TRACKED_OBJECT_URLS = 40;
const ALLOWED_SCREENSHOT_MIMES = new Set(["image/jpeg", "image/png", "image/webp", "image/gif"]);

export function buildChatExportFilename(title, ext = "md") {
  const safeExt = String(ext || "md").replace(/[^a-z0-9]/gi, "").toLowerCase() || "md";
  const slug = String(title || "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48);
  return `${slug || "antigravity-chat"}.${safeExt}`;
}

export function exportChatMarkdown(
  messages,
  { title = "Antigravity Chat", chatId = null, exportedAt = new Date().toISOString(), url = "" } = {}
) {
  const list = Array.isArray(messages) ? messages : [];
  const heading = String(title || "Antigravity Chat").replace(/[\r\n]+/g, " ").trim() || "Antigravity Chat";
  const lines = [`# ${heading}`, "", `- Exported: ${exportedAt}`];
  if (chatId) lines.push(`- Chat ID: ${chatId}`);
  if (url) lines.push(`- Source: ${url}`);
  lines.push("", "---");

  for (const item of list) {
    if (!item) continue;
    const role = String(item.role || "assistant").toLowerCase();
    const text = String(item.text ?? "").trim();
    if (!text) continue;
    if (role === "user") {
      lines.push("", "## You", "", text);
    } else if (role === "assistant") {
      lines.push("", "## Antigravity", "", text);
    } else if (role === "error") {
      lines.push("", `> **Error:** ${text.replace(/\r?\n/g, "\n> ")}`);
    } else {
      lines.push("", `> **System:** ${text.replace(/\r?\n/g, "\n> ")}`);
    }
  }
  lines.push("");
  return lines.join("\n");
}

export function exportChatJson(
  messages,
  { title = "Antigravity Chat", chatId = null, exportedAt = new Date().toISOString(), url = "" } = {}
) {
  const list = Array.isArray(messages)
    ? messages
        .filter((item) => item && String(item.text ?? "").trim())
        .map((item) => ({
          role: String(item.role || "assistant"),
          text: String(item.text ?? ""),
          ...(item.ts ? { ts: item.ts } : {}),
          ...(Array.isArray(item.steps) && item.steps.length > 0 ? { steps: item.steps } : {}),
        }))
    : [];
  return JSON.stringify(
    {
      version: 1,
      title: String(title || "Antigravity Chat"),
      ...(chatId ? { chatId } : {}),
      ...(url ? { url } : {}),
      exportedAt,
      messageCount: list.length,
      messages: list,
    },
    null,
    2
  );
}

export function createChatRenderer({
  els,
  openLightbox,
  autoGrowTextarea,
  onSubmitPrompt,
  onEditPrompt,
  canStartEdit = null,
  onShowEmptyState,
  getIsTurnRunning,
}) {
  const trackedObjectUrls = [];
  const messageRecords = new WeakMap();
  let autoScrollPinned = true;
  let lastUserPromptText = "";
  let activeStreamWrap = null;
  let activeStreamBody = null;
  let activeStreamRaw = "";
  let lastDeltaStepIndex = null;
  let streamRenderTimer = null;
  let activeStepsGroup = null;
  let stepsTickerTimer = null;
  let lastRewindSnapshot = null;
  let lastOptimisticUserEl = null;

  function stopStepsTicker() {
    if (stepsTickerTimer != null) {
      clearInterval(stepsTickerTimer);
      stepsTickerTimer = null;
    }
  }

  function startStepsTicker() {
    if (stepsTickerTimer != null) return;
    stepsTickerTimer = setInterval(() => {
      if (!activeStepsGroup || activeStepsGroup.finished) {
        stopStepsTicker();
        return;
      }
      updateStepsSummary(activeStepsGroup);
    }, 500);
    stepsTickerTimer?.unref?.();
  }

  function collectLiveImgSrcs() {
    const live = new Set();
    const scanRoot = (root) => {
      if (!root || typeof root.querySelectorAll !== "function") return;
      try {
        const imgs = root.querySelectorAll("img");
        for (const img of imgs) {
          const s = img?.src || img?.getAttribute?.("src") || "";
          if (s && s.startsWith("blob:")) live.add(s);
        }
      } catch {}
    };
    if (els.chatLog) {
      scanRoot(els.chatLog);
    } else if (typeof document !== "undefined") {
      scanRoot(document);
    }
    if (els.lightboxImg) {
      const lbSrc = els.lightboxImg.src || els.lightboxImg.getAttribute?.("src") || "";
      if (lbSrc && lbSrc.startsWith("blob:")) live.add(lbSrc);
    }
    return live;
  }

  function pruneDetachedObjectUrls() {
    if (trackedObjectUrls.length <= MAX_TRACKED_OBJECT_URLS) return;
    const liveSrcs = collectLiveImgSrcs();
    let i = 0;
    while (trackedObjectUrls.length > MAX_TRACKED_OBJECT_URLS && i < trackedObjectUrls.length) {
      const candidate = trackedObjectUrls[i];
      if (liveSrcs.has(candidate)) {
        i += 1;
        continue;
      }
      trackedObjectUrls.splice(i, 1);
      try {
        URL.revokeObjectURL(candidate);
      } catch {}
    }
  }

  function createScreenshotSrc(base64Data, mimeType = "image/jpeg", { track = true } = {}) {
    const normalizedMime = String(mimeType || "").trim().toLowerCase();
    const safeMime = ALLOWED_SCREENSHOT_MIMES.has(normalizedMime) ? normalizedMime : "image/jpeg";
    try {
      if (typeof URL?.createObjectURL === "function" && typeof atob === "function") {
        const bin = atob(base64Data);
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
        const blob = new Blob([bytes], { type: safeMime });
        const objUrl = URL.createObjectURL(blob);
        if (track) {
          trackedObjectUrls.push(objUrl);
          pruneDetachedObjectUrls();
        }
        return objUrl;
      }
    } catch {}
    return `data:${safeMime};base64,${base64Data}`;
  }

  function revokeAllScreenshotUrls() {
    stopStepsTicker();
    while (trackedObjectUrls.length > 0) {
      const u = trackedObjectUrls.shift();
      try {
        URL.revokeObjectURL(u);
      } catch {}
    }
  }

  function hideEmptyState() {
    if (els.emptyState) els.emptyState.classList.add("hidden");
  }

  function showEmptyState() {
    if (els.emptyState) els.emptyState.classList.remove("hidden");
    onShowEmptyState?.();
  }

  function updateJumpBottomVisibility() {
    if (!els.jumpBottomBtn) return;
    const dist = els.messages.scrollHeight - els.messages.scrollTop - els.messages.clientHeight;
    els.jumpBottomBtn.classList.toggle("hidden", dist < 140);
  }

  function scrollToBottom({ force = false } = {}) {
    if (!force && !autoScrollPinned) {
      updateJumpBottomVisibility();
      return;
    }
    els.messages.scrollTop = els.messages.scrollHeight;
    updateJumpBottomVisibility();
  }

  function pinAutoScroll() {
    autoScrollPinned = true;
  }

  function clearMessageCanvas() {
    stopStepsTicker();
    if (streamRenderTimer) {
      clearTimeout(streamRenderTimer);
      streamRenderTimer = null;
    }
    revokeAllScreenshotUrls();
    lastRewindSnapshot = null;
    lastOptimisticUserEl = null;
    for (const child of [...els.messages.children]) {
      if (child !== els.emptyState) child.remove();
    }
    activeStreamWrap = null;
    activeStreamBody = null;
    activeStreamRaw = "";
    lastDeltaStepIndex = null;
    activeStepsGroup = null;
    lastUserPromptText = "";
  }

  // The streaming caret (CSS) shows only while a reply is still arriving.
  function endStreamCaret() {
    activeStreamWrap?.classList?.remove?.("is-streaming");
  }

  function resetActiveTurnBuffers({ resetSteps = false } = {}) {
    if (streamRenderTimer) {
      clearTimeout(streamRenderTimer);
      streamRenderTimer = null;
    }
    endStreamCaret();
    activeStreamWrap = null;
    activeStreamBody = null;
    activeStreamRaw = "";
    lastDeltaStepIndex = null;
    if (resetSteps) {
      stopStepsTicker();
      activeStepsGroup = null;
    }
  }

  function getUserMessageElements() {
    return [...els.messages.children].filter(
      (el) => el.classList && el.classList.contains("msg") && el.classList.contains("user")
    );
  }

  function rewindFromUserMessage(userEl, nextText) {
    if (!userEl || userEl.parentElement !== els.messages) return -1;
    const userEls = getUserMessageElements();
    const userIndex = userEls.indexOf(userEl);
    if (userIndex < 0) return -1;

    const prevText =
      userEl.dataset?.rawPrompt || userEl.querySelector?.(".user-msg-text")?.textContent || "";
    const prevRecord = messageRecords.get(userEl) || null;
    const prevLastUserPrompt = lastUserPromptText;
    const detachedNodes = [];

    // Remove every message / steps accordion / note AFTER this user message in place
    while (userEl.nextElementSibling) {
      const sib = userEl.nextElementSibling;
      detachedNodes.push(sib);
      sib.remove();
    }
    resetActiveTurnBuffers({ resetSteps: true });

    const updated = String(nextText || "").trim();
    userEl.classList.remove("is-editing");
    userEl.dataset.rawPrompt = updated;
    messageRecords.set(userEl, { role: "user", text: updated, ts: Date.now() });
    userEl.textContent = "";
    const textSpan = document.createElement("span");
    textSpan.className = "user-msg-text";
    textSpan.textContent = updated;
    userEl.appendChild(textSpan);
    if (updated) {
      attachUserEditAction(userEl);
    }
    lastUserPromptText = updated;
    lastRewindSnapshot = {
      userEl,
      prevText,
      prevRecord,
      prevLastUserPrompt,
      detachedNodes,
    };
    scrollToBottom({ force: true });
    return userIndex;
  }

  function restoreLastRewind() {
    if (!lastRewindSnapshot) return false;
    const snap = lastRewindSnapshot;
    lastRewindSnapshot = null;
    if (!snap.userEl || snap.userEl.parentElement !== els.messages) return false;
    while (snap.userEl.nextElementSibling) {
      snap.userEl.nextElementSibling.remove();
    }
    resetActiveTurnBuffers({ resetSteps: true });
    snap.userEl.classList.remove("is-editing");
    snap.userEl.dataset.rawPrompt = snap.prevText;
    if (snap.prevRecord) {
      messageRecords.set(snap.userEl, snap.prevRecord);
    } else {
      messageRecords.set(snap.userEl, { role: "user", text: snap.prevText, ts: Date.now() });
    }
    snap.userEl.textContent = "";
    const textSpan = document.createElement("span");
    textSpan.className = "user-msg-text";
    textSpan.textContent = snap.prevText;
    snap.userEl.appendChild(textSpan);
    if (snap.prevText) {
      attachUserEditAction(snap.userEl);
    }
    for (const node of snap.detachedNodes) {
      els.messages.appendChild(node);
    }
    lastUserPromptText = snap.prevLastUserPrompt;
    scrollToBottom({ force: true });
    return true;
  }

  function clearRewindSnapshot() {
    lastRewindSnapshot = null;
    lastOptimisticUserEl = null;
  }

  function clearOptimisticUserMessage() {
    lastOptimisticUserEl = null;
  }

  function removeLastOptimisticUserMessage() {
    if (!lastOptimisticUserEl) return false;
    const el = lastOptimisticUserEl;
    lastOptimisticUserEl = null;
    const children = [...(els.messages?.children || [])];
    const idx = children.indexOf(el);
    if (idx < 0 && el.parentElement !== els.messages) return false;
    if (idx >= 0) {
      for (let i = children.length - 1; i > idx; i -= 1) {
        if (children[i] !== els.emptyState) children[i].remove?.();
      }
    } else {
      while (el.nextElementSibling) {
        if (el.nextElementSibling === els.emptyState) break;
        el.nextElementSibling.remove();
      }
    }
    el.remove?.();
    messageRecords.delete(el);
    resetActiveTurnBuffers({ resetSteps: true });
    const remainingUsers = getUserMessageElements();
    const prevUser = remainingUsers[remainingUsers.length - 1] || null;
    lastUserPromptText = prevUser
      ? prevUser.dataset?.rawPrompt || prevUser.querySelector?.(".user-msg-text")?.textContent || ""
      : "";
    const remainingMsgCount = [...(els.messages?.children || [])].filter(
      (c) => c.classList && c.classList.contains("msg")
    ).length;
    if (remainingMsgCount === 0) {
      showEmptyState();
    }
    return true;
  }

  function rewindToUserIndex(userIndex, nextText) {
    const userEls = getUserMessageElements();
    const target = userEls[userIndex];
    if (!target) {
      if (nextText) appendMessage("user", nextText);
      return -1;
    }
    return rewindFromUserMessage(target, nextText);
  }

  function findPrecedingUserMessage(el) {
    let cur = el?.previousElementSibling || null;
    while (cur) {
      if (cur.classList?.contains("msg") && cur.classList?.contains("user")) {
        return cur;
      }
      cur = cur.previousElementSibling;
    }
    return null;
  }

  function attachAssistantActions(msgEl, getText, retryPrompt = "") {
    if (msgEl.querySelector(".msg-actions")) return;
    const bar = document.createElement("div");
    bar.className = "msg-actions";

    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "msg-action-btn";
    copyBtn.textContent = "Copy";
    copyBtn.addEventListener("click", async () => {
      const ok = await copyTextWithFallback(getText());
      copyBtn.textContent = ok ? "Copied" : "Copy failed";
      setTimeout(() => {
        copyBtn.textContent = "Copy";
      }, ok ? 1200 : 1800);
    });
    bar.appendChild(copyBtn);

    const promptForRetry = retryPrompt || lastUserPromptText;
    if (promptForRetry) {
      const retryBtn = document.createElement("button");
      retryBtn.type = "button";
      retryBtn.className = "msg-action-btn";
      retryBtn.textContent = "Retry";
      retryBtn.addEventListener("click", () => {
        if (getIsTurnRunning()) return;
        if (canStartEdit && !canStartEdit()) return;
        const prevUser = findPrecedingUserMessage(msgEl);
        if (prevUser && onEditPrompt) {
          const promptText = prevUser.dataset?.rawPrompt || promptForRetry;
          const idx = rewindFromUserMessage(prevUser, promptText);
          if (idx >= 0) {
            onEditPrompt(idx, promptText);
            return;
          }
        }
        els.promptInput.value = promptForRetry;
        onSubmitPrompt();
      });
      bar.appendChild(retryBtn);
    }
    msgEl.appendChild(bar);
  }

  function openInlineUserEditor(msgEl) {
    if (getIsTurnRunning() || msgEl.classList.contains("is-editing")) return;
    const original = msgEl.dataset?.rawPrompt || msgEl.querySelector(".user-msg-text")?.textContent || "";
    msgEl.classList.add("is-editing");
    msgEl.textContent = "";

    const wrap = document.createElement("div");
    wrap.className = "inline-edit-wrap";

    const ta = document.createElement("textarea");
    ta.className = "inline-edit-input";
    ta.value = original;
    ta.rows = Math.min(6, Math.max(2, original.split("\n").length));
    ta.setAttribute("aria-label", "Edit message");

    const fit = () => {
      ta.style.height = "auto";
      ta.style.height = `${Math.min(180, Math.max(44, ta.scrollHeight))}px`;
    };
    ta.addEventListener("input", fit);

    const actions = document.createElement("div");
    actions.className = "inline-edit-actions";

    const restoreView = () => {
      msgEl.classList.remove("is-editing");
      msgEl.textContent = "";
      const textSpan = document.createElement("span");
      textSpan.className = "user-msg-text";
      textSpan.textContent = original;
      msgEl.appendChild(textSpan);
      if (original) attachUserEditAction(msgEl);
    };

    const commitEdit = () => {
      const nextText = ta.value.trim();
      if (!nextText) {
        restoreView();
        return;
      }
      if (canStartEdit && !canStartEdit()) {
        restoreView();
        return;
      }
      if (onEditPrompt) {
        const idx = rewindFromUserMessage(msgEl, nextText);
        if (idx >= 0) {
          onEditPrompt(idx, nextText);
          return;
        }
      }
      restoreView();
      els.promptInput.value = nextText;
      autoGrowTextarea();
      els.promptInput.focus();
    };

    const cancelBtn = document.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.className = "inline-edit-cancel";
    cancelBtn.textContent = "Cancel";
    cancelBtn.addEventListener("click", restoreView);

    const saveBtn = document.createElement("button");
    saveBtn.type = "button";
    saveBtn.className = "inline-edit-save";
    saveBtn.textContent = "Save & Send";
    saveBtn.addEventListener("click", commitEdit);

    ta.addEventListener("keydown", (ev) => {
      if (ev.isComposing || ev.keyCode === 229) return;
      if (ev.key === "Escape") {
        ev.preventDefault();
        restoreView();
      } else if (ev.key === "Enter" && !ev.shiftKey) {
        ev.preventDefault();
        commitEdit();
      }
    });

    actions.append(cancelBtn, saveBtn);
    wrap.append(ta, actions);
    msgEl.appendChild(wrap);
    if (typeof requestAnimationFrame === "function") {
      requestAnimationFrame(() => {
        fit();
        ta.focus();
        ta.setSelectionRange?.(ta.value.length, ta.value.length);
      });
    } else {
      ta.focus?.();
    }
  }

  function attachUserEditAction(msgEl) {
    const bar = document.createElement("div");
    bar.className = "msg-actions";
    const editBtn = document.createElement("button");
    editBtn.type = "button";
    editBtn.className = "msg-action-btn";
    editBtn.textContent = "Edit";
    editBtn.addEventListener("click", () => openInlineUserEditor(msgEl));

    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "msg-action-btn";
    copyBtn.textContent = "Copy";
    copyBtn.addEventListener("click", async () => {
      const raw = msgEl.dataset?.rawPrompt || msgEl.querySelector(".user-msg-text")?.textContent || "";
      const ok = await copyTextWithFallback(raw);
      copyBtn.textContent = ok ? "Copied" : "Copy failed";
      setTimeout(() => {
        copyBtn.textContent = "Copy";
      }, ok ? 1200 : 1800);
    });

    bar.append(editBtn, copyBtn);
    msgEl.appendChild(bar);
  }

  function appendMessage(
    role,
    text,
    { isMarkdown = false, retryPrompt = "", ts = null, steps = null, optimistic = false } = {}
  ) {
    hideEmptyState();
    const div = document.createElement("div");
    div.className = `msg ${role}`;
    if (role === "user" && optimistic) {
      lastOptimisticUserEl = div;
    } else {
      lastOptimisticUserEl = null;
    }
    messageRecords.set(div, {
      role,
      text: String(text ?? ""),
      ts: ts || Date.now(),
      ...(Array.isArray(steps) && steps.length > 0 ? { steps } : {}),
    });
    if (role === "assistant" || isMarkdown) {
      const body = document.createElement("div");
      body.className = "md-body";
      if (text) renderMarkdownInto(body, text);
      div.appendChild(body);
      if (text) attachAssistantActions(div, () => text, retryPrompt);
      els.messages.appendChild(div);
      scrollToBottom();
      return { wrap: div, body };
    }
    const textSpan = document.createElement("span");
    textSpan.className = role === "user" ? "user-msg-text" : "";
    textSpan.textContent = text;
    div.appendChild(textSpan);
    if (role === "user" && text) {
      if (div.dataset) div.dataset.rawPrompt = text;
      attachUserEditAction(div);
    }
    els.messages.appendChild(div);
    scrollToBottom();
    return { wrap: div, body: div };
  }

  // Hub warnings about the agent itself (agent_notice). Same banner look as the other warnings:
  // icon, a short title for the code, then the Hub's message as plain text.
  const NOTICE_TITLES = {
    browser_tools_missing: "Browser tools missing",
    terminal_sandbox_unavailable: "Terminal sandbox unavailable",
    tool_permission_pin_invalid: "Tool permission setting not valid",
    tool_permission_always_proceed: "Agent runs its tools without asking",
  };

  function appendNotice({ level = "warning", code = "", text = "" } = {}) {
    const lvl = level === "error" || level === "danger" ? "error" : level === "info" ? "info" : "warn";
    const div = document.createElement("div");
    div.className = `msg system notice notice-${lvl}`;
    const body = document.createElement("div");
    body.className = "notice-body";
    const title = document.createElement("span");
    title.className = "notice-title";
    title.textContent = NOTICE_TITLES[code] || "Agent notice";
    const message = document.createElement("span");
    message.className = "notice-text";
    message.textContent = String(text);
    body.append(title, message);
    div.appendChild(body);
    // Keep the welcome view and starter chips visible when no conversation messages exist yet
    if (
      els.emptyState &&
      !els.emptyState.classList.contains("hidden") &&
      els.emptyState.parentElement === els.messages &&
      typeof els.messages.insertBefore === "function"
    ) {
      els.messages.insertBefore(div, els.emptyState);
    } else {
      els.messages.appendChild(div);
      scrollToBottom();
    }
    return { wrap: div, body };
  }

  // --- Smooth Live Activity Card & Collapsed Tool Steps Accordion ---

  function ensureStepsGroup(initialLabel = "Working...") {
    if (activeStepsGroup) return activeStepsGroup;
    hideEmptyState();

    const details = document.createElement("details");
    details.className = "steps-group is-running";
    details.open = false;

    const summary = document.createElement("summary");
    summary.className = "steps-summary";

    const left = document.createElement("span");
    left.className = "steps-summary-left";
    const dot = document.createElement("span");
    dot.className = "steps-dot running";
    const label = document.createElement("span");
    label.className = "steps-summary-text";
    label.textContent = initialLabel;
    left.append(dot, label);

    const meta = document.createElement("span");
    meta.className = "steps-summary-meta";
    const metaText = document.createElement("span");
    const togglePill = document.createElement("span");
    togglePill.className = "steps-toggle-pill";
    const toggleLabel = document.createElement("span");
    toggleLabel.textContent = "Show steps";
    const chevron = document.createElement("span");
    chevron.className = "steps-chevron";
    chevron.setAttribute("aria-hidden", "true");
    chevron.textContent = "";
    togglePill.append(toggleLabel, chevron);
    meta.append(metaText, togglePill);

    summary.append(left, meta);

    const liveNote = document.createElement("div");
    liveNote.className = "steps-live-note hidden";

    const list = document.createElement("div");
    list.className = "steps-list";

    details.append(summary, liveNote, list);
    if (activeStreamWrap && activeStreamWrap.parentElement === els.messages) {
      els.messages.insertBefore(details, activeStreamWrap);
    } else {
      els.messages.appendChild(details);
    }

    const grpObj = {
      el: details,
      dot,
      label,
      metaText,
      toggleLabel,
      liveNote,
      list,
      rowsByKey: new Map(),
      stepCount: 0,
      noteCount: 0,
      errorCount: 0,
      totalSeconds: 0,
      lastLabel: initialLabel,
      startedAt: Date.now(),
      finished: false,
      userToggled: false,
    };

    summary.addEventListener("click", () => {
      grpObj.userToggled = true;
    });
    details.addEventListener("toggle", () => {
      toggleLabel.textContent = details.open ? "Hide steps" : "Show steps";
    });

    activeStepsGroup = grpObj;
    startStepsTicker();
    scrollToBottom();
    return activeStepsGroup;
  }

  function appendStepNote(grp, rawText) {
    const clean = String(rawText || "").replace(/\s+/g, " ").trim();
    if (!clean) return;
    const note = document.createElement("div");
    note.className = "step-note";
    note.textContent = clean;
    grp.list.appendChild(note);
    grp.noteCount += 1;
    if (!grp.finished && grp.liveNote) {
      grp.liveNote.textContent = clean.length > 140 ? `${clean.slice(0, 139).trim()}…` : clean;
      grp.liveNote.classList.remove("hidden");
    }
  }

  function absorbPreToolStreamIntoSteps(grp) {
    if (!activeStreamWrap) return;
    const pending = activeStreamRaw.trim();
    if (streamRenderTimer) {
      clearTimeout(streamRenderTimer);
      streamRenderTimer = null;
    }
    if (pending) {
      appendStepNote(grp, pending);
    }
    activeStreamWrap.remove();
    activeStreamWrap = null;
    activeStreamBody = null;
    activeStreamRaw = "";
    lastDeltaStepIndex = null;
  }

  function beginThinkingTurn(labelText = "Thinking...") {
    const grp = ensureStepsGroup(labelText);
    grp.lastLabel = labelText;
    updateStepsSummary(grp);
    return grp;
  }

  function updateStepsSummary(grp) {
    const n = grp.stepCount;
    const stepWord = n === 1 ? "step" : "steps";
    if (!grp.finished) {
      grp.el.classList.add("is-running");
      grp.dot.className = "steps-dot running";
      grp.label.textContent = grp.lastLabel;
      const liveSec = Math.max(0, (Date.now() - grp.startedAt) / 1000);
      const secPart = liveSec >= 0.5 ? `${liveSec.toFixed(1)}s` : "";
      if (n > 0 && secPart) {
        grp.metaText.textContent = `${n} ${stepWord} · ${secPart}`;
      } else if (n > 0) {
        grp.metaText.textContent = `${n} ${stepWord}`;
      } else {
        grp.metaText.textContent = secPart;
      }
      return;
    }
    grp.el.classList.remove("is-running");
    grp.liveNote?.classList.add("hidden");
    const elapsed = grp.totalSeconds > 0 ? grp.totalSeconds : (Date.now() - grp.startedAt) / 1000;
    grp.dot.className = grp.errorCount > 0 ? "steps-dot warn" : "steps-dot done";
    grp.label.textContent =
      grp.errorCount > 0
        ? `Used ${n} ${stepWord} · ${grp.errorCount} ${grp.errorCount === 1 ? "issue" : "issues"}`
        : `Used ${n} ${stepWord}`;
    grp.metaText.textContent = `${elapsed.toFixed(1)}s`;
  }

  function recordToolStep({ tool_name, state, step_index, duration_seconds, parameters, error }) {
    // Filter internal MCP JSON schema reads out of user-facing chat timeline
    if (isInternalNoiseStep(tool_name, parameters, error)) return;

    const grp = ensureStepsGroup();
    // Any text streamed BEFORE a tool call is intermediate progress narration, NOT the final answer:
    // move it cleanly into the Activity Card so text never cramps together during searching!
    absorbPreToolStreamIntoSteps(grp);

    const { name, args } = unwrapToolCall(tool_name, parameters);
    const friendly = formatStepLabel(tool_name, parameters);
    const key = step_index != null ? `step:${step_index}` : `anon:${grp.stepCount + 1}`;
    const hasError = Boolean(error);

    let entry = grp.rowsByKey.get(key);
    if (!entry) {
      const row = document.createElement("details");
      row.className = "step-row";

      const sum = document.createElement("summary");
      const left = document.createElement("span");
      left.className = "step-row-left";
      const sdot = document.createElement("span");
      sdot.className = "steps-dot running";
      const slabel = document.createElement("span");
      slabel.className = "step-label";
      left.append(sdot, slabel);

      const dur = document.createElement("span");
      dur.className = "step-dur";
      sum.append(left, dur);
      row.appendChild(sum);

      const detail = document.createElement("div");
      detail.className = "step-detail";
      row.appendChild(detail);

      grp.list.appendChild(row);
      grp.stepCount += 1;
      entry = { row, sdot, slabel, dur, detail, countedError: false, countedDur: 0 };
      grp.rowsByKey.set(key, entry);
    }

    entry.slabel.textContent = friendly;
    grp.lastLabel = friendly;

    const st = String(state || "").toUpperCase();
    if (hasError) {
      entry.row.classList.add("has-error");
      entry.sdot.className = "steps-dot warn";
      if (!entry.countedError) {
        entry.countedError = true;
        grp.errorCount += 1;
      }
    } else if (st === "DONE") {
      entry.sdot.className = "steps-dot done";
    } else {
      entry.sdot.className = "steps-dot running";
    }

    if (typeof duration_seconds === "number") {
      entry.dur.textContent = `${duration_seconds.toFixed(2)}s`;
      grp.totalSeconds += Math.max(0, duration_seconds - entry.countedDur);
      entry.countedDur = duration_seconds;
    } else {
      entry.dur.textContent = st === "ACTIVE" ? "…" : st.toLowerCase();
    }

    entry.detail.textContent = hasError
      ? `${name}\nError: ${typeof error === "string" ? error : JSON.stringify(error)}`
      : `${name}\n${JSON.stringify(args || {}, null, 2)}`;

    updateStepsSummary(grp);
    scrollToBottom();
  }

  function finalizeActiveSteps() {
    stopStepsTicker();
    if (!activeStepsGroup) return;
    if (activeStepsGroup.stepCount === 0 && activeStepsGroup.noteCount === 0) {
      activeStepsGroup.el.remove();
      activeStepsGroup = null;
      return;
    }
    activeStepsGroup.finished = true;
    updateStepsSummary(activeStepsGroup);
    if (!activeStepsGroup.userToggled) {
      activeStepsGroup.el.open = false;
    }
    activeStepsGroup = null;
  }

  function flushStreamMarkdown(final = false) {
    if (streamRenderTimer) {
      clearTimeout(streamRenderTimer);
      streamRenderTimer = null;
    }
    if (!activeStreamBody) return;
    renderMarkdownInto(activeStreamBody, activeStreamRaw);
    if (activeStreamWrap) {
      messageRecords.set(activeStreamWrap, {
        role: "assistant",
        text: String(activeStreamRaw || ""),
        ts: Date.now(),
      });
    }
    if (final) endStreamCaret();
    if (final && activeStreamWrap && activeStreamRaw.trim()) {
      const finalCopy = activeStreamRaw;
      attachAssistantActions(activeStreamWrap, () => finalCopy, lastUserPromptText);
    }
    scrollToBottom();
  }

  function scheduleStreamRender() {
    if (streamRenderTimer) return;
    streamRenderTimer = setTimeout(() => {
      streamRenderTimer = null;
      if (activeStreamBody) {
        renderMarkdownInto(activeStreamBody, activeStreamRaw);
        scrollToBottom();
      }
    }, 45);
  }

  function appendStreamDelta(deltaText, { stepIndex = null } = {}) {
    const chunk = String(deltaText || "");
    if (!chunk) return;
    if (!activeStreamBody) {
      const created = appendMessage("assistant", "", { isMarkdown: true });
      activeStreamWrap = created.wrap;
      activeStreamWrap.classList?.add?.("is-streaming");
      activeStreamBody = created.body;
      activeStreamRaw = "";
      lastDeltaStepIndex = stepIndex;
    } else if (
      stepIndex != null &&
      lastDeltaStepIndex != null &&
      stepIndex !== lastDeltaStepIndex
    ) {
      // Separate distinct model response steps cleanly so narration never mashes together
      if (activeStreamRaw.trim() && !/\n\s*\n$/.test(activeStreamRaw)) {
        activeStreamRaw = activeStreamRaw.replace(/[ \t]+$/, "") + "\n\n";
      }
      lastDeltaStepIndex = stepIndex;
    } else if (lastDeltaStepIndex == null && stepIndex != null) {
      lastDeltaStepIndex = stepIndex;
    }
    activeStreamRaw += chunk;
    scheduleStreamRender();
  }

  function appendScreenshotPreview(msg) {
    if (!activeStepsGroup || !msg?.image_base64) return;
    const src = createScreenshotSrc(msg.image_base64, msg.mime_type || "image/jpeg");
    const shotBtn = document.createElement("button");
    shotBtn.type = "button";
    shotBtn.className = "step-shot-btn";
    shotBtn.title = "Click to inspect full size";
    shotBtn.setAttribute(
      "aria-label",
      msg.full_page ? "Inspect full-page tab screenshot" : "Inspect captured tab screenshot"
    );
    const img = document.createElement("img");
    img.className = "step-shot-thumb";
    img.alt = msg.full_page ? "Full-page tab capture" : "Tab capture";
    img.src = src;
    shotBtn.appendChild(img);
    shotBtn.addEventListener("click", () => {
      openLightbox(src, msg.url || "Captured tab screenshot", msg.mime_type || "image/jpeg");
    });
    activeStepsGroup.list.appendChild(shotBtn);
    scrollToBottom();
  }

  function renderSavedTranscript(messages) {
    clearMessageCanvas();
    if (!Array.isArray(messages) || messages.length === 0) {
      showEmptyState();
      return;
    }
    hideEmptyState();
    autoScrollPinned = true;
    for (const item of messages) {
      if (item.role === "user") {
        lastUserPromptText = item.text || "";
      }
      if (item.role === "assistant" && Array.isArray(item.steps) && item.steps.length > 0) {
        activeStepsGroup = null;
        for (const st of item.steps) {
          recordToolStep(st);
        }
        finalizeActiveSteps();
      }
      appendMessage(item.role, item.text, {
        isMarkdown: item.role === "assistant",
        retryPrompt: item.role === "assistant" ? lastUserPromptText : "",
        ts: item.ts || null,
        steps: Array.isArray(item.steps) ? item.steps : null,
      });
    }
    scrollToBottom({ force: true });
  }

  function getTranscriptMessages() {
    const out = [];
    for (const el of [...els.messages.children]) {
      if (!el.classList || !el.classList.contains("msg")) continue;
      if (el.classList.contains("notice")) continue;
      const rec = messageRecords.get(el);
      if (rec && String(rec.text || "").trim()) {
        out.push({ ...rec });
        continue;
      }
      const role = el.classList.contains("user")
        ? "user"
        : el.classList.contains("assistant")
          ? "assistant"
          : el.classList.contains("error")
            ? "error"
            : "system";
      const fallbackText =
        role === "user"
          ? el.dataset?.rawPrompt || el.querySelector?.(".user-msg-text")?.textContent || ""
          : el.querySelector?.(".md-body")?.textContent || el.textContent || "";
      if (String(fallbackText).trim()) {
        out.push({ role, text: String(fallbackText).trim() });
      }
    }
    return out;
  }

  function bindEvents() {
    els.messages.addEventListener(
      "scroll",
      () => {
        const dist = els.messages.scrollHeight - els.messages.scrollTop - els.messages.clientHeight;
        autoScrollPinned = dist < 72;
        updateJumpBottomVisibility();
      },
      { passive: true }
    );

    els.jumpBottomBtn?.addEventListener("click", () => {
      autoScrollPinned = true;
      els.messages.scrollTo({ top: els.messages.scrollHeight, behavior: "smooth" });
    });
  }

  return {
    bindEvents,
    createScreenshotSrc,
    revokeAllScreenshotUrls,
    hideEmptyState,
    showEmptyState,
    scrollToBottom,
    pinAutoScroll,
    clearMessageCanvas,
    resetActiveTurnBuffers,
    appendMessage,
    appendNotice,
    rewindFromUserMessage,
    rewindToUserIndex,
    restoreLastRewind,
    clearRewindSnapshot,
    clearOptimisticUserMessage,
    removeLastOptimisticUserMessage,
    restoreStreamBuffer: (rawText) => {
      const text = String(rawText || "");
      beginThinkingTurn("Thinking...");
      if (text) {
        activeStreamRaw = text;
        if (activeStreamWrap) {
          activeStreamWrap.classList.remove("thinking");
          activeStreamWrap.classList.add("is-streaming");
        }
        flushStreamMarkdown(false);
      }
    },
    beginThinkingTurn,
    recordToolStep,
    finalizeActiveSteps,
    appendStreamDelta,
    flushStreamMarkdown,
    appendScreenshotPreview,
    renderSavedTranscript,
    getTranscriptMessages,
    getRenderedMessageCount: () =>
      [...els.messages.children].filter(
        (el) =>
          el.classList &&
          el.classList.contains("msg") &&
          (el.classList.contains("user") ||
            (el.classList.contains("assistant") && Boolean(el.textContent?.trim())))
      ).length,
    getLastUserPromptText: () => lastUserPromptText,
    setLastUserPromptText: (t) => {
      lastUserPromptText = t;
    },
    hasActiveStream: () => Boolean(activeStreamBody),
    getActiveStreamRaw: () => activeStreamRaw,
    setActiveStreamRaw: (raw) => {
      activeStreamRaw = raw;
    },
  };
}
