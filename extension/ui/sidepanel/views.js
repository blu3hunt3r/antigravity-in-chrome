/**
 * Side Panel non-chat views & forms controller.
 *
 * Owns History + FTS5 search + Chat export, Shortcuts CRUD, Policy & Site Instructions CRUD,
 * Session Recording controls, Semantic Memories CRUD, Schedules CRUD, Page Watchers CRUD,
 * Tab Strip + Add-Tab picker, Subtabs & View switching, and Connection Settings / Auto-Pair.
 */

import {
  loadManagedPolicy,
  normalizeManagedPolicy,
  watchManagedPolicy,
} from "../../lib/managed_policy.js";
import { copyTextWithFallback } from "../../lib/markdown.js";
import {
  buildChatExportFilename,
  exportChatJson,
  exportChatMarkdown,
} from "../chat_renderer.js";
import {
  hydratePolicy,
  renderDiagnosticsOffline,
  renderHistoryList,
  renderPageWatchers,
  renderPlan,
  renderRecentChatsPeek,
  renderScheduledTasks,
  renderSemanticMemories,
  renderSessionRecordingState,
  renderShortcutsSettings,
  renderSiteInstructions,
  setModeUI,
  setTerminalModeUI,
  updateGroupTabsBadge,
} from "../views_renderer.js";

const OPTIONAL_BROWSER_PERMISSIONS = Object.freeze([
  {
    permission: "bookmarks",
    label: "Bookmarks",
    description: "Search and inspect browser bookmarks.",
  },
  {
    permission: "history",
    label: "History",
    description: "Search recent browsing history.",
  },
  {
    permission: "sessions",
    label: "Sessions",
    description: "Inspect recently closed tabs and synced devices.",
  },
  {
    permission: "topSites",
    label: "Top Sites",
    description: "Read frequently visited sites.",
  },
]);

function callChromePermissionApi(method, permName) {
  const permsApi = typeof chrome !== "undefined" ? chrome.permissions : null;
  if (!permsApi || typeof permsApi[method] !== "function") {
    return Promise.resolve(false);
  }
  return new Promise((resolve) => {
    let settled = false;
    const finish = (val) => {
      if (settled) return;
      settled = true;
      resolve(Boolean(val));
    };
    try {
      const maybePromise = permsApi[method]({ permissions: [permName] }, (res) => {
        if (chrome.runtime?.lastError) {
          finish(false);
          return;
        }
        finish(res);
      });
      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then(finish, () => finish(false));
      }
    } catch {
      finish(false);
    }
  });
}

export function createViewsController({
  els,
  st,
  chat,
  sendToBg,
  controlSender,
  showTransientNotice,
  setTurnStateText,
  setRunningState,
  syncStopButtonVisibility,
  clearApprovalCardsForChat,
  closeAttachMenu,
  onLoadChat,
  onPickStarter,
}) {
  function renderHistoryView() {
    renderRecentChatsPeek(els, st.chatHistoryList, { onLoadChat });
    const currentQuery = (els.historySearchInput?.value || "").trim();
    const useFtsResults =
      Array.isArray(st.activeHistorySearchResults) &&
      currentQuery.length >= 2 &&
      currentQuery === st.activeHistorySearchQuery;
    const sourceList = useFtsResults ? st.activeHistorySearchResults : st.chatHistoryList;
    renderHistoryList(els, sourceList, st.activeChatId, {
      preFiltered: useFtsResults,
      skipRecentPeek: true,
      onLoadChat,
      onPinChat: (chatId, pinned) => {
        st.chatHistoryList = st.chatHistoryList.map((c) =>
          c.id === chatId ? { ...c, pinned: Boolean(pinned) } : c
        );
        if (Array.isArray(st.activeHistorySearchResults)) {
          st.activeHistorySearchResults = st.activeHistorySearchResults.map((c) =>
            c.id === chatId ? { ...c, pinned: Boolean(pinned) } : c
          );
        }
        renderHistoryView();
        sendToBg({ type: "pin_chat", chatId, pinned: Boolean(pinned) });
      },
      onRenameChat: (chatId, title) => {
        const clean = String(title || "").trim().slice(0, 120);
        if (!clean) return;
        st.chatHistoryList = st.chatHistoryList.map((c) => (c.id === chatId ? { ...c, title: clean } : c));
        if (Array.isArray(st.activeHistorySearchResults)) {
          st.activeHistorySearchResults = st.activeHistorySearchResults.map((c) =>
            c.id === chatId ? { ...c, title: clean } : c
          );
        }
        renderHistoryView();
        sendToBg({ type: "rename_chat", chatId, title: clean });
      },
      onDeleteChat: (chatId) => {
        if (Array.isArray(st.activeHistorySearchResults)) {
          st.activeHistorySearchResults = st.activeHistorySearchResults.filter((c) => c.id !== chatId);
        }
        st.perChatStreams.delete(chatId);
        const deletedTrackedOtherTurn = Boolean(
          st.otherTabTurnRunning && st.currentTurnChatId === chatId
        );
        if (chatId === st.activeChatId) {
          const keepBackgroundRun = st.isTurnRunning && Boolean(st.backgroundTurnName);
          const keepOtherTabRun =
            st.isTurnRunning && Boolean(st.otherTabTurnRunning) && !deletedTrackedOtherTurn;
          if (st.isTurnRunning && !keepBackgroundRun && !keepOtherTabRun) {
            // The Hub stops this chat's turn; a scheduled run or another tab's turn goes on (E2)
            st.ignoreStreamUntilNextStart = true;
            st.otherTabTurnRunning = false;
            st.currentTurnChatId = null;
            setRunningState(false);
          } else if (!keepBackgroundRun && !keepOtherTabRun) {
            st.otherTabTurnRunning = false;
            st.currentTurnChatId = null;
          }
          clearApprovalCardsForChat(chatId);
          st.activeChatId = null;
          st.activeConversationId = null;
          st.startNewNextTurn = true;
          chat.clearMessageCanvas();
          chat.showEmptyState();
          renderPlan(els, []);
        } else if (deletedTrackedOtherTurn) {
          clearApprovalCardsForChat(chatId);
          st.otherTabTurnRunning = false;
          st.currentTurnChatId = null;
          setRunningState(false);
        }
        sendToBg({ type: "delete_chat", chatId });
      },
    });
  }

  function handleHistorySearchInput() {
    const query = (els.historySearchInput?.value || "").trim();
    if (st.historySearchTimer) {
      clearTimeout(st.historySearchTimer);
      st.historySearchTimer = null;
    }
    if (query !== st.activeHistorySearchQuery) {
      st.activeHistorySearchResults = null;
    }
    renderHistoryView();
    if (query.length < 2) {
      st.activeHistorySearchQuery = query;
      st.activeHistorySearchResults = null;
      return;
    }
    if (!st.hubConnected) return;
    st.activeHistorySearchQuery = query;
    st.historySearchTimer = setTimeout(() => {
      st.historySearchTimer = null;
      const latest = (els.historySearchInput?.value || "").trim();
      if (latest.length >= 2 && st.hubConnected) {
        st.activeHistorySearchQuery = latest;
        sendToBg({ type: "search_history", query: latest });
      }
    }, 180);
  }

  function resetShortcutForm() {
    st.editingShortcutName = null;
    if (els.shortcutNameInput) els.shortcutNameInput.value = "";
    if (els.shortcutPromptInput) els.shortcutPromptInput.value = "";
    if (els.addShortcutBtn) els.addShortcutBtn.textContent = "Save Shortcut";
    els.cancelShortcutEditBtn?.classList.add("hidden");
  }

  function renderShortcutsView() {
    renderShortcutsSettings(els, st.shortcuts, {
      onRunShortcut: (s) => {
        if (!s?.name || st.isTurnRunning) return;
        switchView("chat");
        els.promptInput.value = `/${s.name}`;
        els.chatForm.requestSubmit();
      },
      onEditShortcut: (s) => {
        if (!s) return;
        setSubtab("settings", "advanced");
        const adv = els.advancedSettings || document.getElementById("advancedSettings");
        if (adv) adv.open = true;
        st.editingShortcutName = s.name;
        if (els.shortcutNameInput) els.shortcutNameInput.value = s.name || "";
        if (els.shortcutPromptInput) els.shortcutPromptInput.value = s.prompt || "";
        if (els.addShortcutBtn) els.addShortcutBtn.textContent = "Update Shortcut";
        els.cancelShortcutEditBtn?.classList.remove("hidden");
        els.shortcutPromptInput?.scrollIntoView?.({ block: "nearest" });
        els.shortcutPromptInput?.focus();
      },
      onRemoveShortcut: (name) => {
        if (st.editingShortcutName && st.editingShortcutName.toLowerCase() === String(name || "").toLowerCase()) {
          resetShortcutForm();
        }
        st.shortcuts = st.shortcuts.filter((item) => item.name !== name);
        sendToBg({ type: "save_shortcuts", shortcuts: st.shortcuts });
        renderShortcutsView();
      },
    });
  }

  function renderEnterprisePolicyBanner(rawManaged) {
    const bannerEl = els.enterprisePolicyBanner || document.getElementById("enterprisePolicyBanner");
    const summaryEl = els.enterprisePolicySummary || document.getElementById("enterprisePolicySummary");
    const listEl = els.enterprisePolicyList || document.getElementById("enterprisePolicyList");
    const managed = normalizeManagedPolicy(rawManaged);
    st.managedPolicy = managed;

    if (els.evalJsToggle) {
      if (managed.active && managed.disable_evaluate_js) {
        els.evalJsToggle.checked = false;
        els.evalJsToggle.disabled = true;
        els.evalJsToggle.title = "Disabled by enterprise managed policy";
      } else {
        els.evalJsToggle.disabled = false;
        els.evalJsToggle.removeAttribute?.("title");
      }
    }

    if (!bannerEl) return managed;
    if (!managed.active) {
      bannerEl.classList.add("hidden");
      if (summaryEl) summaryEl.textContent = "";
      if (listEl) listEl.textContent = "";
      return managed;
    }

    bannerEl.classList.remove("hidden");
    if (summaryEl) {
      summaryEl.textContent =
        "Managed by your organization. Enterprise restrictions cannot be overridden locally.";
    }
    if (listEl) {
      listEl.textContent = "";
      const items = [];
      if (managed.blocked_url_patterns.length > 0) {
        const preview = managed.blocked_url_patterns.slice(0, 4).join(", ");
        const extra =
          managed.blocked_url_patterns.length > 4
            ? ` (+${managed.blocked_url_patterns.length - 4} more)`
            : "";
        items.push(`Blocked URLs (${managed.blocked_url_patterns.length}): ${preview}${extra}`);
      }
      if (managed.allowed_url_patterns.length > 0) {
        const preview = managed.allowed_url_patterns.slice(0, 4).join(", ");
        const extra =
          managed.allowed_url_patterns.length > 4
            ? ` (+${managed.allowed_url_patterns.length - 4} more)`
            : "";
        items.push(`Allowed URLs only (${managed.allowed_url_patterns.length}): ${preview}${extra}`);
      }
      if (managed.strict_site_check_enabled) {
        items.push("Strict site verification enforced");
      }
      if (managed.disable_evaluate_js) {
        items.push("JavaScript evaluation (browser_evaluate_js) disabled");
      }
      if (managed.disable_webmcp) {
        items.push("WebMCP page tools disabled");
      }
      if (managed.disable_code_mode) {
        items.push("Code Mode sandbox disabled");
      }
      if (managed.idle_group_cleanup_minutes !== null) {
        items.push(
          managed.idle_group_cleanup_minutes === 0
            ? "Idle tab-group auto-cleanup disabled"
            : `Idle tab-group auto-cleanup: ${managed.idle_group_cleanup_minutes} min`
        );
      }
      if (items.length === 0) {
        items.push("Organization managed profile active");
      }
      for (const text of items) {
        const li = document.createElement("li");
        li.textContent = text;
        listEl.appendChild(li);
      }
    }
    return managed;
  }

  async function refreshEnterprisePolicyBanner() {
    const loaded = await loadManagedPolicy().catch(() => normalizeManagedPolicy(null));
    if (loaded.active || !st.managedPolicy?.active) {
      return renderEnterprisePolicyBanner(loaded);
    }
    return st.managedPolicy;
  }

  let permRenderSeq = 0;

  async function renderOptionalPermissionsView(options) {
    const seq = ++permRenderSeq;
    const opts =
      options && typeof options === "object" && typeof options.restoreFocusId === "string"
        ? options
        : {};
    const listEl = els.optionalPermissionsList || document.getElementById("optionalPermissionsList");
    const feedbackEl =
      els.optionalPermissionsFeedback || document.getElementById("optionalPermissionsFeedback");
    if (!listEl) return;

    const activeEl = typeof document !== "undefined" ? document.activeElement : null;
    const focusedId =
      opts.restoreFocusId ||
      (activeEl && typeof activeEl.getAttribute === "function"
        ? activeEl.getAttribute("data-perm-id") || ""
        : "");

    const states = await Promise.all(
      OPTIONAL_BROWSER_PERMISSIONS.map(async (item) => ({
        ...item,
        granted: await callChromePermissionApi("contains", item.permission),
      }))
    );
    if (seq !== permRenderSeq) return;

    listEl.textContent = "";
    for (const entry of states) {
      const row = document.createElement("div");
      row.className = "optional-perm-row";
      row.dataset.permission = entry.permission;

      const info = document.createElement("div");
      info.className = "optional-perm-info";

      const head = document.createElement("div");
      head.className = "optional-perm-head";

      const title = document.createElement("span");
      title.className = "optional-perm-title";
      title.textContent = entry.label;
      head.appendChild(title);

      const statusPill = document.createElement("span");
      statusPill.className = entry.granted
        ? "optional-perm-pill granted"
        : "optional-perm-pill";
      statusPill.textContent = entry.granted ? "Granted" : "Off";
      head.appendChild(statusPill);

      const desc = document.createElement("span");
      desc.className = "optional-perm-desc";
      desc.textContent = entry.description;

      info.appendChild(head);
      info.appendChild(desc);

      const actionBtn = document.createElement("button");
      actionBtn.type = "button";
      actionBtn.className = entry.granted ? "btn-ghost optional-perm-btn" : "btn-primary optional-perm-btn";
      actionBtn.textContent = entry.granted ? "Revoke" : "Grant";
      actionBtn.setAttribute("data-perm-id", entry.permission);
      actionBtn.setAttribute(
        "aria-label",
        entry.granted ? `Revoke ${entry.label} access` : `Grant ${entry.label} access`
      );
      actionBtn.addEventListener("click", async () => {
        const wasFocused =
          typeof document !== "undefined" && document.activeElement === actionBtn;
        actionBtn.disabled = true;
        try {
          if (entry.granted) {
            const removed = await callChromePermissionApi("remove", entry.permission);
            if (feedbackEl) {
              feedbackEl.textContent = removed
                ? `Revoked ${entry.label} access.`
                : `Could not revoke ${entry.label} access.`;
            }
          } else {
            const granted = await callChromePermissionApi("request", entry.permission);
            if (feedbackEl) {
              feedbackEl.textContent = granted
                ? `Granted ${entry.label} access.`
                : `${entry.label} permission request was declined.`;
            }
          }
        } finally {
          await renderOptionalPermissionsView({
            restoreFocusId: wasFocused ? entry.permission : "",
          });
        }
      });

      row.appendChild(info);
      row.appendChild(actionBtn);
      listEl.appendChild(row);
    }

    if (focusedId) {
      const safeId = focusedId.replace(/["\\]/g, "\\$&");
      const targetBtn =
        typeof listEl.querySelector === "function"
          ? listEl.querySelector(`[data-perm-id="${safeId}"]`)
          : null;
      if (targetBtn && typeof targetBtn.focus === "function") {
        targetBtn.focus();
      }
    }
  }

  function hydratePolicyView(pol) {
    hydratePolicy(els, pol, {
      onRevokeHost: (host) => {
        if (!st.hubConnected) {
          showTransientNotice("Not connected to Local Hub — grant could not be revoked.", 4000);
          return;
        }
        st.pendingPolicyFeedback = {
          el: els.devFeedback || els.pairFeedback,
          successText: `Revoked grant for ${host}.`,
        };
        sendToBg({ type: "policy_update", revoke_session_host: host });
      },
      onRevokeToolHost: (tool, host) => {
        if (!st.hubConnected) {
          showTransientNotice("Not connected to Local Hub — grant could not be revoked.", 4000);
          return;
        }
        st.pendingPolicyFeedback = {
          el: els.devFeedback || els.pairFeedback,
          successText: `Revoked ${tool} on ${host}.`,
        };
        sendToBg({ type: "policy_update", revoke_session_tool_host: { tool, host } });
      },
    });
    const managedPayload =
      pol && typeof pol === "object"
        ? (pol.managed_policy && typeof pol.managed_policy === "object"
            ? pol.managed_policy
            : pol.managed && typeof pol.managed === "object"
              ? pol.managed
              : null)
        : null;
    if (managedPayload) {
      renderEnterprisePolicyBanner(managedPayload);
    } else if (st.managedPolicy?.active) {
      renderEnterprisePolicyBanner(st.managedPolicy);
    }
  }

  function updatePermissionMode(nextMode) {
    setModeUI(els, nextMode);
    sendToBg({ type: "policy_update", mode: nextMode });
  }

  function resetSiteInstrForm() {
    st.editingSiteInstrId = null;
    if (els.siteInstrPatternInput) els.siteInstrPatternInput.value = "";
    if (els.siteInstrTextInput) els.siteInstrTextInput.value = "";
    if (els.addSiteInstrBtn) els.addSiteInstrBtn.textContent = "Save Rule";
    els.cancelSiteInstrEditBtn?.classList.add("hidden");
  }

  function saveSiteInstructionsList(nextRules, successMsg = "") {
    if (!st.hubConnected) {
      if (els.siteInstrFeedback) {
        els.siteInstrFeedback.textContent = "Not connected to Local Hub — site instructions were not saved.";
      }
      showTransientNotice("Not connected to Local Hub — site instructions were not saved.", 4000);
      renderSiteInstructionsView();
      return false;
    }
    st.siteInstructionsList = nextRules;
    renderSiteInstructionsView();
    if (els.siteInstrFeedback && successMsg) els.siteInstrFeedback.textContent = successMsg;
    controlSender.send({ type: "save_site_instructions", instructions: nextRules });
    return true;
  }

  function renderSiteInstructionsView() {
    renderSiteInstructions(els, st.siteInstructionsList, {
      onToggle: (id, enabled) => {
        const next = st.siteInstructionsList.map((r) => (r.id === id ? { ...r, enabled: Boolean(enabled) } : r));
        saveSiteInstructionsList(next, enabled ? "Site rule enabled." : "Site rule disabled.");
      },
      onEdit: (rule) => {
        if (!rule) return;
        setSubtab("settings", "sites");
        st.editingSiteInstrId = rule.id;
        if (els.siteInstrPatternInput) els.siteInstrPatternInput.value = rule.pattern || "";
        if (els.siteInstrTextInput) els.siteInstrTextInput.value = rule.instructions ?? rule.text ?? "";
        if (els.addSiteInstrBtn) els.addSiteInstrBtn.textContent = "Update Rule";
        els.cancelSiteInstrEditBtn?.classList.remove("hidden");
        els.siteInstrTextInput?.scrollIntoView?.({ block: "nearest" });
        els.siteInstrTextInput?.focus();
      },
      onDelete: (id) => {
        if (st.editingSiteInstrId === id) resetSiteInstrForm();
        const next = st.siteInstructionsList.filter((r) => r.id !== id);
        saveSiteInstructionsList(next, "Deleted site rule.");
      },
    });
  }

  function applyRecordingState(nextState) {
    if (nextState && typeof nextState === "object") {
      st.recordingState = {
        recording: Boolean(nextState.recording),
        frames: Number(nextState.frames || 0),
        last_export:
          nextState.last_export !== undefined ? nextState.last_export : st.recordingState.last_export || null,
        recordings: Array.isArray(nextState.recordings)
          ? nextState.recordings
          : st.recordingState.recordings || [],
      };
    }
    st.gifRecordingActive = Boolean(st.recordingState.recording);
    renderSessionRecordingState(els, st.recordingState, { workflowRecordActive: st.workflowRecordActive });
    syncStopButtonVisibility();
  }

  function triggerSessionRecordingToggle() {
    if (!st.hubConnected) {
      showTransientNotice("Not connected to Local Hub — session recording requires an active Hub connection.", 4000);
      return;
    }
    const action = st.recordingState.recording ? "stop" : "start";
    sendToBg({ type: "recording_control", action });
  }

  function triggerSessionRecordingExport() {
    if (!st.hubConnected) {
      showTransientNotice("Not connected to Local Hub — cannot export recording while disconnected.", 4000);
      return;
    }
    const format = els.sessionRecFormatSelect?.value || els.wfSessionRecFormatSelect?.value || "mp4";
    showTransientNotice(`Exporting recording (${format.toUpperCase()})...`, 4000);
    sendToBg({ type: "recording_control", action: "export", format });
  }

  function renderSemanticMemoriesView() {
    renderSemanticMemories(els, st.semanticMemoriesList, st.semanticMemoryEnabled, {
      onDelete: (id) => {
        if (!st.hubConnected) {
          if (els.memoryFeedback) {
            els.memoryFeedback.textContent = "Not connected to Local Hub — memory could not be deleted.";
          }
          showTransientNotice("Not connected to Local Hub — memory could not be deleted.", 4000);
          return;
        }
        sendToBg({ type: "delete_memory", id });
      },
    });
  }

  function syncScheduleFormVisibility() {
    const cadence = els.schedCadenceSelect?.value || "hourly";
    const showTime = ["daily", "weekdays", "weekly", "monthly"].includes(cadence);
    const showDow = cadence === "weekly";
    const showDom = cadence === "monthly";
    const showRunAt = cadence === "once";
    const anyExtra = showTime || showDow || showDom || showRunAt;
    els.schedWallClockRow?.classList.toggle("hidden", !anyExtra);
    els.schedTimeField?.classList.toggle("hidden", !showTime);
    els.schedDowField?.classList.toggle("hidden", !showDow);
    els.schedDomField?.classList.toggle("hidden", !showDom);
    els.schedRunAtField?.classList.toggle("hidden", !showRunAt);
  }

  function resetScheduleForm() {
    st.pendingClearSchedForm = false;
    st.editingScheduleId = null;
    if (els.schedNameInput) els.schedNameInput.value = "";
    if (els.schedPromptInput) els.schedPromptInput.value = "";
    if (els.schedCadenceSelect) els.schedCadenceSelect.value = "hourly";
    if (els.schedTimeInput) els.schedTimeInput.value = "";
    if (els.schedDayOfWeekSelect) els.schedDayOfWeekSelect.value = "1";
    if (els.schedDayOfMonthInput) els.schedDayOfMonthInput.value = "1";
    if (els.schedRunAtInput) els.schedRunAtInput.value = "";
    if (els.schedStartUrlInput) els.schedStartUrlInput.value = "";
    if (els.schedIsolatedTabToggle) els.schedIsolatedTabToggle.checked = false;
    if (els.addSchedBtn) els.addSchedBtn.textContent = "Save Schedule";
    els.cancelSchedEditBtn?.classList.add("hidden");
    syncScheduleFormVisibility();
  }

  function formatDatetimeLocal(ts) {
    if (!ts || !Number.isFinite(Number(ts))) return "";
    const d = new Date(Number(ts));
    const pad = (n) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  const scheduleCallbacks = {
    onToggle: (id, enabled) => sendToBg({ type: "toggle_schedule", id, enabled }),
    onRunNow: (id) => {
      const found = st.scheduledTasksList.find((t) => t.id === id);
      const label = found?.name ? `Starting ${found.name}...` : "Starting scheduled task...";
      setTurnStateText(label);
      showTransientNotice(label, 5000);
      sendToBg({ type: "run_schedule_now", id });
      switchView("chat");
    },
    onEdit: (task) => {
      if (!task) return;
      st.pendingClearSchedForm = false;
      setSubtab("workflows", "schedules");
      st.editingScheduleId = task.id;
      if (els.schedNameInput) els.schedNameInput.value = task.name || "";
      if (els.schedPromptInput) els.schedPromptInput.value = task.prompt || "";
      if (els.schedCadenceSelect) els.schedCadenceSelect.value = task.cadence || "hourly";
      syncScheduleFormVisibility();
      if (els.schedTimeInput) els.schedTimeInput.value = task.timeOfDay || "";
      if (els.schedDayOfWeekSelect && task.dayOfWeek != null) {
        els.schedDayOfWeekSelect.value = String(task.dayOfWeek);
      }
      if (els.schedDayOfMonthInput && task.dayOfMonth != null) {
        els.schedDayOfMonthInput.value = String(task.dayOfMonth);
      }
      if (els.schedRunAtInput) els.schedRunAtInput.value = formatDatetimeLocal(task.runAt);
      if (els.schedStartUrlInput) els.schedStartUrlInput.value = task.startUrl || "";
      if (els.schedIsolatedTabToggle) els.schedIsolatedTabToggle.checked = Boolean(task.isolatedTab);
      if (els.addSchedBtn) els.addSchedBtn.textContent = "Update Schedule";
      els.cancelSchedEditBtn?.classList.remove("hidden");
      els.schedNameInput?.scrollIntoView?.({ block: "nearest" });
      els.schedNameInput?.focus();
    },
    onDelete: (id) => {
      if (st.editingScheduleId === id) resetScheduleForm();
      sendToBg({ type: "delete_schedule", id });
    },
  };

  function renderSchedulesView() {
    renderScheduledTasks(els, st.scheduledTasksList, scheduleCallbacks);
  }

  function syncWatcherFormVisibility() {
    const kind = els.watcherKindSelect?.value || "dom_appear";
    const action = els.watcherActionSelect?.value || "notify";
    const showSelector = kind === "dom_appear" || kind === "dom_text" || kind === "dom_disappear";
    const isNetwork = kind === "network_match";
    const showPrompt = action === "run_prompt";
    els.watcherSelectorField?.classList.toggle("hidden", !showSelector);
    els.watcherNetRow?.classList.toggle("hidden", !isNetwork);
    if (els.watcherTextLabel) {
      els.watcherTextLabel.textContent = isNetwork
        ? "Request URL substring (optional)"
        : "Text match (optional)";
    }
    if (els.watcherTextInput) {
      els.watcherTextInput.placeholder = isNetwork
        ? "URL substring to match (e.g. /api/orders)"
        : "e.g. Build succeeded or Out of stock";
    }
    els.watcherPromptField?.classList.toggle("hidden", !showPrompt);
  }

  function resetWatcherForm() {
    st.pendingClearWatcherForm = false;
    if (els.watcherNameInput) els.watcherNameInput.value = "";
    if (els.watcherUrlInput) els.watcherUrlInput.value = "";
    if (els.watcherKindSelect) els.watcherKindSelect.value = "dom_appear";
    if (els.watcherSelectorInput) els.watcherSelectorInput.value = "";
    if (els.watcherTextInput) els.watcherTextInput.value = "";
    if (els.watcherNetStatus) els.watcherNetStatus.value = "";
    if (els.watcherNetMethod) els.watcherNetMethod.value = "";
    if (els.watcherActionSelect) els.watcherActionSelect.value = "notify";
    if (els.watcherPromptInput) els.watcherPromptInput.value = "";
    syncWatcherFormVisibility();
  }

  const watcherCallbacks = {
    onToggle: (id, enabled) => sendToBg({ type: "toggle_watcher", id, enabled }),
    onDelete: (id) => sendToBg({ type: "delete_watcher", id }),
  };

  function renderPageWatchersView() {
    renderPageWatchers(els, st.pageWatchersList, watcherCallbacks);
  }

  function toggleAddTabPicker() {
    const pickerWasHidden = els.addTabPicker?.classList.contains("hidden");
    if (pickerWasHidden) {
      els.groupTabsDrawer?.classList.remove("hidden");
      els.addTabPicker?.classList.remove("hidden");
      els.groupTabsBadge?.setAttribute("aria-expanded", "true");
      els.addTabBtn?.setAttribute("aria-expanded", "true");
    } else {
      els.addTabPicker?.classList.add("hidden");
      els.addTabBtn?.setAttribute("aria-expanded", "false");
    }
  }

  const tabStripCallbacks = {
    onSwitchTab: (tabId) => sendToBg({ type: "switch_tab", tabId }),
    onRemoveTab: (tabId, isAgent) =>
      sendToBg({ type: "remove_tab_from_group", tabId, closeIfAgent: Boolean(isAgent) }),
    onAddTab: (tabId) => {
      sendToBg({ type: "add_tab_to_group", tabId });
      els.addTabPicker?.classList.add("hidden");
      els.addTabBtn?.setAttribute("aria-expanded", "false");
    },
    onOpenAddPicker: toggleAddTabPicker,
  };

  function renderTabStrip(groupedTabs, sessionGroup = null, availableTabs = []) {
    st.lastGroupedTabs = Array.isArray(groupedTabs) ? groupedTabs : [];
    st.lastSessionGroup = sessionGroup || null;
    st.lastAvailableTabs = Array.isArray(availableTabs) ? availableTabs : [];
    updateGroupTabsBadge(els, st.lastGroupedTabs, {
      sessionGroup: st.lastSessionGroup,
      availableTabs: st.lastAvailableTabs,
      activeTab: st.lastActiveTabInfo,
      ...tabStripCallbacks,
    });
  }

  function setSubtab(groupName, tabName) {
    const bar = document.querySelector(`.subtabs[data-subtab-group="${groupName}"]`);
    if (!bar) return;
    const view = bar.closest?.(".view") || document.getElementById(`view-${groupName}`);
    const buttons = [...bar.querySelectorAll(".subtab-btn")];
    if (buttons.length === 0) return;
    const targetTab = buttons.some((b) => b.dataset.subtab === tabName)
      ? tabName
      : buttons[0].dataset.subtab;
    for (const btn of buttons) {
      const isAct = btn.dataset.subtab === targetTab;
      btn.classList.toggle("active", isAct);
      btn.setAttribute("aria-selected", String(isAct));
      btn.setAttribute("tabindex", isAct ? "0" : "-1");
    }
    if (view) {
      for (const panel of view.querySelectorAll(".subtab-panel[data-subtab-panel]")) {
        const isVisible = panel.dataset.subtabPanel === targetTab;
        panel.classList.toggle("subtab-hidden", !isVisible);
      }
    }
  }

  function switchView(name) {
    closeAttachMenu();
    st.activeView = name;
    for (const v of document.querySelectorAll(".view")) v.classList.remove("active");
    for (const b of document.querySelectorAll(".nav-btn")) {
      const isAct = b.dataset.tab === name;
      b.classList.toggle("active", isAct);
      if (isAct) b.setAttribute("aria-current", "page");
      else b.removeAttribute("aria-current");
    }
    const target = document.getElementById(`view-${name}`);
    if (target) target.classList.add("active");
    if (name === "audit") {
      if (!st.hubConnected) {
        renderDiagnosticsOffline(els);
      } else {
        sendToBg({ type: "get_audit" });
      }
    } else if (name === "history") {
      sendToBg({ type: "get_history" });
      renderHistoryView();
    } else if (name === "workflows") {
      sendToBg({ type: "get_workflows_state" });
      sendToBg({ type: "get_watchers" });
      renderPageWatchersView();
    } else if (name === "settings") {
      if (st.hubConnected) {
        sendToBg({ type: "get_site_instructions" });
        sendToBg({ type: "get_memories" });
      }
      renderSiteInstructionsView();
      renderSemanticMemoriesView();
      renderOptionalPermissionsView().catch(() => {});
      refreshEnterprisePolicyBanner().catch(() => {});
    }
  }

  function openConnectionSettings() {
    switchView("settings");
    setSubtab("settings", "advanced");
    const adv = els.advancedSettings || document.getElementById("advancedSettings");
    if (adv) adv.open = true;
    els.hubTokenInput?.scrollIntoView?.({ block: "nearest" });
    els.hubTokenInput?.focus?.();
  }

  function triggerAutoPair() {
    if (els.pairFeedback) els.pairFeedback.textContent = "Pairing via Native Messaging Host...";
    showTransientNotice("Pairing via Native Messaging Host...", 4000);
    sendToBg({ type: "native_autopair" });
  }

  function downloadTextArtifact(content, filename, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    link.setAttribute("download", filename);
    link.rel = "noopener";
    document.body?.appendChild(link);
    try {
      link.click();
    } finally {
      link.remove();
      setTimeout(() => {
        try {
          URL.revokeObjectURL(url);
        } catch {}
      }, 1000);
    }
  }

  function exportActiveChat(format) {
    const transcript = chat.getTranscriptMessages();
    if (transcript.length === 0) {
      showTransientNotice("No chat messages to export yet.", 3000);
      return;
    }
    const activeEntry = st.activeChatId ? st.chatHistoryList.find((c) => c.id === st.activeChatId) : null;
    const firstUser = transcript.find((m) => m.role === "user")?.text || "";
    const title = activeEntry?.title || firstUser.slice(0, 60) || "Antigravity Chat";
    const meta = {
      title,
      chatId: st.activeChatId,
      exportedAt: new Date().toISOString(),
      url: st.lastActiveTabInfo?.url || "",
    };
    if (format === "json") {
      const filename = buildChatExportFilename(title, "json");
      downloadTextArtifact(exportChatJson(transcript, meta), filename, "application/json;charset=utf-8");
      showTransientNotice(`Exported ${filename}`, 2800);
    } else {
      const filename = buildChatExportFilename(title, "md");
      downloadTextArtifact(exportChatMarkdown(transcript, meta), filename, "text/markdown;charset=utf-8");
      showTransientNotice(`Exported ${filename}`, 2800);
    }
  }

  function bindEvents() {
    // Session recording controls
    els.sessionRecToggleBtn?.addEventListener("click", triggerSessionRecordingToggle);
    els.wfSessionRecToggleBtn?.addEventListener("click", triggerSessionRecordingToggle);
    els.menuRecToggleBtn?.addEventListener("click", triggerSessionRecordingToggle);
    els.sessionRecExportBtn?.addEventListener("click", triggerSessionRecordingExport);
    els.wfSessionRecExportBtn?.addEventListener("click", triggerSessionRecordingExport);
    els.sessionRecFormatSelect?.addEventListener("change", () => {
      if (els.wfSessionRecFormatSelect) els.wfSessionRecFormatSelect.value = els.sessionRecFormatSelect.value;
    });
    els.wfSessionRecFormatSelect?.addEventListener("change", () => {
      if (els.sessionRecFormatSelect) els.sessionRecFormatSelect.value = els.wfSessionRecFormatSelect.value;
    });
    els.sessionRecCopyPathBtn?.addEventListener("click", async () => {
      const path =
        typeof st.recordingState.last_export === "string"
          ? st.recordingState.last_export
          : st.recordingState.last_export?.path || "";
      if (!path) return;
      const ok = await copyTextWithFallback(path);
      showTransientNotice(ok ? "Copied recording path." : "Could not copy path.", 2500);
    });
    els.recBadge?.addEventListener("click", () => {
      if (st.workflowRecordActive && !st.recordingState.recording) {
        switchView("workflows");
        setSubtab("workflows", "playbooks");
        els.wfToggleBtn?.focus();
        return;
      }
      if (els.recordingBar && !els.recordingBar.classList.contains("hidden")) {
        if (st.activeView === "workflows") setSubtab("workflows", "video");
        els.sessionRecToggleBtn?.focus();
      } else {
        triggerSessionRecordingToggle();
      }
    });

    // Navigation & subtabs
    for (const btn of document.querySelectorAll(".nav-btn")) {
      btn.addEventListener("click", () => {
        const tab = btn.dataset.tab;
        switchView(st.activeView === tab ? "chat" : tab);
      });
    }
    for (const btn of document.querySelectorAll(".back-chat-btn")) {
      btn.addEventListener("click", () => {
        switchView("chat");
        els.promptInput?.focus();
      });
    }
    for (const btn of document.querySelectorAll(".starter-btn")) {
      btn.addEventListener("click", () => onPickStarter(btn.dataset.prompt || ""));
    }

    for (const bar of document.querySelectorAll(".subtabs[data-subtab-group]")) {
      const groupName = bar.dataset.subtabGroup;
      bar.addEventListener("click", (ev) => {
        const btn = ev.target?.closest?.(".subtab-btn");
        if (!btn || !bar.contains(btn)) return;
        const tab = btn.dataset.subtab;
        if (tab) setSubtab(groupName, tab);
      });
      bar.addEventListener("keydown", (ev) => {
        const buttons = [...bar.querySelectorAll(".subtab-btn")];
        if (buttons.length === 0) return;
        const curIdx = Math.max(
          0,
          buttons.findIndex((b) => b === document.activeElement || b.classList.contains("active"))
        );
        let nextIdx = -1;
        if (ev.key === "ArrowRight") {
          nextIdx = (curIdx + 1) % buttons.length;
        } else if (ev.key === "ArrowLeft") {
          nextIdx = (curIdx - 1 + buttons.length) % buttons.length;
        } else if (ev.key === "Home") {
          nextIdx = 0;
        } else if (ev.key === "End") {
          nextIdx = buttons.length - 1;
        }
        if (nextIdx < 0) return;
        ev.preventDefault();
        const target = buttons[nextIdx];
        const tab = target?.dataset?.subtab;
        if (!tab) return;
        setSubtab(groupName, tab);
        target.focus?.();
      });
    }

    // Connection settings & Auto-Pair
    els.connBannerBtn?.addEventListener("click", openConnectionSettings);
    els.offlineOpenSettingsBtn?.addEventListener("click", openConnectionSettings);
    els.copyStartHubBtn?.addEventListener("click", async () => {
      const ok = await copyTextWithFallback("./start_hub.sh");
      const tag = els.copyStartHubBtn.querySelector(".cmd-copy-tag");
      if (tag) {
        tag.textContent = ok ? "Copied" : "Copy failed";
        setTimeout(() => {
          tag.textContent = "Copy";
        }, ok ? 1400 : 1800);
      }
      if (!ok) showTransientNotice("Could not copy command to clipboard.", 3000);
    });
    els.connAutoPairBtn?.addEventListener("click", triggerAutoPair);
    els.offlineAutoPairBtn?.addEventListener("click", triggerAutoPair);

    // Chat export
    els.exportChatMdBtn?.addEventListener("click", () => exportActiveChat("md"));
    els.exportChatJsonBtn?.addEventListener("click", () => exportActiveChat("json"));

    // Tab strip
    els.groupTabsBadge?.addEventListener("click", () => {
      const isNowHidden = els.groupTabsDrawer?.classList.toggle("hidden");
      els.groupTabsBadge.setAttribute("aria-expanded", String(!isNowHidden));
      if (isNowHidden) {
        els.addTabPicker?.classList.add("hidden");
        els.addTabBtn?.setAttribute("aria-expanded", "false");
      }
    });
    els.addTabBtn?.addEventListener("click", toggleAddTabPicker);
    els.closeAiTabsBtn?.addEventListener("click", () => {
      sendToBg({ type: "close_agent_tabs" });
    });
    els.ungroupBtn.addEventListener("click", () => {
      els.groupTabsDrawer?.classList.add("hidden");
      els.groupTabsBadge?.setAttribute("aria-expanded", "false");
      sendToBg({ type: "ungroup_agent_tabs" });
    });

    // History search
    els.historySearchInput?.addEventListener("input", handleHistorySearchInput);

    // Permission modes & settings toggles
    els.modeSelect.addEventListener("change", () => updatePermissionMode(els.modeSelect.value));
    els.settingsModeSelect.addEventListener("change", () =>
      updatePermissionMode(els.settingsModeSelect.value)
    );
    els.modeCards?.addEventListener("click", (ev) => {
      const card = ev.target.closest?.(".mode-card");
      if (!card?.dataset.mode) return;
      updatePermissionMode(card.dataset.mode);
    });
    els.modeCards?.addEventListener("keydown", (ev) => {
      const cards = [...els.modeCards.querySelectorAll(".mode-card")];
      if (cards.length === 0) return;
      const curIdx = Math.max(
        0,
        cards.findIndex((c) => c === document.activeElement || c.classList.contains("active"))
      );
      let nextIdx = -1;
      if (ev.key === "ArrowDown" || ev.key === "ArrowRight") {
        nextIdx = (curIdx + 1) % cards.length;
      } else if (ev.key === "ArrowUp" || ev.key === "ArrowLeft") {
        nextIdx = (curIdx - 1 + cards.length) % cards.length;
      } else if (ev.key === "Home") {
        nextIdx = 0;
      } else if (ev.key === "End") {
        nextIdx = cards.length - 1;
      }
      if (nextIdx < 0) return;
      ev.preventDefault();
      const target = cards[nextIdx];
      if (!target?.dataset?.mode) return;
      updatePermissionMode(target.dataset.mode);
      target.focus?.();
    });
    // W5_MODES: the mode for agy or other MCP clients started outside this panel (signed like the mode)
    els.terminalModeSelect?.addEventListener("change", () => {
      const choice = els.terminalModeSelect.value;
      setTerminalModeUI(els, choice);
      sendToBg({ type: "policy_update", terminal_mode: choice });
    });

    els.overlayToggle.addEventListener("change", () =>
      sendToBg({ type: "set_overlay_enabled", enabled: els.overlayToggle.checked })
    );
    els.autoGroupToggle.addEventListener("change", () =>
      sendToBg({ type: "set_auto_group", enabled: els.autoGroupToggle.checked })
    );
    els.autoCloseTabsToggle?.addEventListener("change", () =>
      sendToBg({ type: "set_auto_close_tabs", enabled: els.autoCloseTabsToggle.checked })
    );
    els.humanMotionToggle?.addEventListener("change", () =>
      sendToBg({ type: "set_human_motion", enabled: els.humanMotionToggle.checked })
    );
    els.evalJsToggle.addEventListener("change", () =>
      sendToBg({ type: "policy_update", allow_evaluate_js: els.evalJsToggle.checked })
    );

    // Workflows, Settings & Diagnostics actions
    els.saveConnBtn.addEventListener("click", () => {
      els.pairFeedback.textContent = "Connecting...";
      sendToBg({
        type: "save_connection",
        hubUrl: els.hubUrlInput.value.trim(),
        hubToken: els.hubTokenInput.value.trim(),
      });
    });

    els.autoPairBtn.addEventListener("click", () => {
      els.pairFeedback.textContent = "Pairing via Native Messaging Host...";
      sendToBg({ type: "native_autopair" });
    });

    els.savePolicyBtn.addEventListener("click", () => {
      const splitLines = (v) =>
        v
          .split("\n")
          .map((s) => s.trim())
          .filter(Boolean);
      const feedbackEl = els.policyFeedback || els.pairFeedback;
      if (!st.hubConnected) {
        if (feedbackEl) feedbackEl.textContent = "Not connected to Local Hub — rules were not saved.";
        return;
      }
      st.pendingPolicyFeedback = { el: feedbackEl, successText: "Saved policy rules." };
      if (feedbackEl) feedbackEl.textContent = "Saving policy rules...";
      sendToBg({
        type: "policy_update",
        mode: els.settingsModeSelect.value,
        allow_evaluate_js: els.evalJsToggle.checked,
        denied_domains: splitLines(els.deniedDomainsInput.value),
        sensitive_domains: splitLines(els.sensitiveDomainsInput.value),
        allowed_domains: splitLines(els.allowedDomainsInput.value),
        local_network_allowlist: splitLines(els.localNetworkAllowlistInput?.value || ""),
      });
    });

    els.addSiteInstrBtn?.addEventListener("click", () => {
      const pattern = (els.siteInstrPatternInput?.value || "").trim();
      const instructions = (els.siteInstrTextInput?.value || "").trim();
      if (!pattern || !instructions) {
        if (els.siteInstrFeedback) {
          els.siteInstrFeedback.textContent = "Enter both a domain pattern and instructions.";
        }
        return;
      }
      let nextRules;
      let verb = "Saved";
      if (st.editingSiteInstrId) {
        verb = "Updated";
        nextRules = st.siteInstructionsList.map((r) =>
          r.id === st.editingSiteInstrId ? { ...r, pattern, instructions } : r
        );
      } else {
        const newRule = {
          id: `si_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
          pattern,
          instructions,
          enabled: true,
        };
        nextRules = [newRule, ...st.siteInstructionsList];
      }
      if (saveSiteInstructionsList(nextRules, `${verb} rule for ${pattern}.`)) {
        resetSiteInstrForm();
      }
    });

    els.cancelSiteInstrEditBtn?.addEventListener("click", () => {
      resetSiteInstrForm();
      if (els.siteInstrFeedback) els.siteInstrFeedback.textContent = "";
    });

    els.semanticMemoryToggle?.addEventListener("change", () => {
      if (!st.hubConnected) {
        els.semanticMemoryToggle.checked = st.semanticMemoryEnabled;
        if (els.memoryFeedback) {
          els.memoryFeedback.textContent = "Not connected to Local Hub — browsing memory setting was not changed.";
        }
        showTransientNotice("Not connected to Local Hub — browsing memory setting was not changed.", 4000);
        return;
      }
      st.semanticMemoryEnabled = Boolean(els.semanticMemoryToggle.checked);
      if (els.memoryFeedback) {
        els.memoryFeedback.textContent = st.semanticMemoryEnabled
          ? "Cross-session browsing memory enabled."
          : "Cross-session browsing memory paused.";
      }
      sendToBg({ type: "set_memory_enabled", enabled: st.semanticMemoryEnabled });
      renderSemanticMemoriesView();
    });

    els.addMemoryBtn?.addEventListener("click", () => {
      const scope = (els.memoryScopeInput?.value || "").trim() || "global";
      const summary = (els.memorySummaryInput?.value || "").trim();
      if (!summary) {
        if (els.memoryFeedback) {
          els.memoryFeedback.textContent = "Enter a browsing preference or note to remember.";
        }
        return;
      }
      if (!st.hubConnected) {
        if (els.memoryFeedback) {
          els.memoryFeedback.textContent = "Not connected to Local Hub — browsing memory was not saved.";
        }
        showTransientNotice("Not connected to Local Hub — browsing memory was not saved.", 4000);
        return;
      }
      if (els.memoryFeedback) els.memoryFeedback.textContent = "Saving memory...";
      st.pendingClearMemoryForm = true;
      sendToBg({ type: "add_memory", scope, summary, category: "preference" });
    });

    els.clearMemoriesBtn?.addEventListener("click", () => {
      if (!st.hubConnected) {
        if (els.memoryFeedback) {
          els.memoryFeedback.textContent = "Not connected to Local Hub — browsing memories could not be cleared.";
        }
        showTransientNotice("Not connected to Local Hub — browsing memories could not be cleared.", 4000);
        return;
      }
      if (els.memoryFeedback) els.memoryFeedback.textContent = "Clearing memories...";
      sendToBg({ type: "clear_memories" });
    });

    els.clearSessionGrantsBtn.addEventListener("click", () => {
      const feedbackEl = els.devFeedback || els.pairFeedback;
      if (!st.hubConnected) {
        if (feedbackEl) feedbackEl.textContent = "Not connected to Local Hub — site grants could not be cleared.";
        return;
      }
      st.pendingPolicyFeedback = { el: feedbackEl, successText: "Cleared temporary site grants." };
      if (feedbackEl) feedbackEl.textContent = "Clearing temporary site grants...";
      sendToBg({ type: "policy_update", clear_session_grants: true });
    });

    els.wfToggleBtn?.addEventListener("click", () => {
      if (st.workflowRecordActive) {
        sendToBg({
          type: "stop_workflow_record",
          save: true,
          name: els.wfNameInput?.value.trim() || "recorded-workflow",
        });
      } else {
        if (els.wfFeedback) els.wfFeedback.textContent = "";
        sendToBg({
          type: "start_workflow_record",
          name: els.wfNameInput?.value.trim() || "recorded-workflow",
        });
      }
    });

    els.wfCancelBtn?.addEventListener("click", () => {
      sendToBg({ type: "stop_workflow_record", save: false });
      if (els.wfFeedback) els.wfFeedback.textContent = "Recording discarded.";
    });

    els.schedCadenceSelect?.addEventListener("change", syncScheduleFormVisibility);
    syncScheduleFormVisibility();

    els.cancelSchedEditBtn?.addEventListener("click", () => {
      resetScheduleForm();
      if (els.schedFeedback) els.schedFeedback.textContent = "";
    });

    els.addSchedBtn?.addEventListener("click", () => {
      const name = (els.schedNameInput?.value || "").trim();
      const prompt = (els.schedPromptInput?.value || "").trim();
      const cadence = els.schedCadenceSelect?.value || "hourly";
      if (!name || !prompt) return;
      const timeOfDay = (els.schedTimeInput?.value || "").trim() || null;
      const dayOfWeek = cadence === "weekly" ? Number(els.schedDayOfWeekSelect?.value ?? 1) : null;
      const dayOfMonth = cadence === "monthly" ? Number(els.schedDayOfMonthInput?.value ?? 1) : null;
      const rawRunAt = cadence === "once" ? (els.schedRunAtInput?.value || "").trim() : "";
      const runAt = rawRunAt ? Date.parse(rawRunAt) : null;
      const startUrl = (els.schedStartUrlInput?.value || "").trim();
      const isolatedTab = Boolean(els.schedIsolatedTabToggle?.checked);
      if (els.schedFeedback) {
        const warns = [];
        if (prompt.length > 1000) warns.push("Prompt exceeded 1,000 characters and was truncated.");
        if (!st.editingScheduleId && st.scheduledTasksList.length >= 25) {
          warns.push("Maximum of 25 schedules reached; the oldest schedule will be replaced.");
        }
        els.schedFeedback.textContent = warns.join(" ");
      }
      st.pendingClearSchedForm = true;
      sendToBg({
        type: "save_schedule",
        ...(st.editingScheduleId ? { id: st.editingScheduleId } : {}),
        name,
        prompt,
        cadence,
        ...(timeOfDay ? { timeOfDay } : {}),
        ...(dayOfWeek !== null ? { dayOfWeek } : {}),
        ...(dayOfMonth !== null ? { dayOfMonth } : {}),
        ...(Number.isFinite(runAt) ? { runAt } : {}),
        ...(startUrl ? { startUrl } : {}),
        isolatedTab,
      });
    });

    els.watcherKindSelect?.addEventListener("change", syncWatcherFormVisibility);
    els.watcherActionSelect?.addEventListener("change", syncWatcherFormVisibility);
    syncWatcherFormVisibility();

    els.addWatcherBtn?.addEventListener("click", () => {
      const name = (els.watcherNameInput?.value || "").trim();
      const urlPattern = (els.watcherUrlInput?.value || "").trim();
      const kind = els.watcherKindSelect?.value || "dom_appear";
      const isNetwork = kind === "network_match";
      const selector = (els.watcherSelectorInput?.value || "").trim();
      const textVal = (els.watcherTextInput?.value || "").trim();
      const rawNetStatus = isNetwork ? (els.watcherNetStatus?.value || "").trim() : "";
      const networkMethod = isNetwork ? (els.watcherNetMethod?.value || "").trim().toUpperCase() : "";
      const action = els.watcherActionSelect?.value || "notify";
      const prompt = (els.watcherPromptInput?.value || "").trim();

      if (!urlPattern) {
        if (els.watcherFeedback) {
          els.watcherFeedback.textContent = "Enter a URL pattern (e.g. x.com or *.github.com/pulls).";
        }
        return;
      }
      if ((kind === "dom_appear" || kind === "dom_disappear") && !selector) {
        if (els.watcherFeedback) {
          els.watcherFeedback.textContent = "Enter a CSS selector for DOM appear/disappear watchers.";
        }
        return;
      }
      let networkStatus;
      if (isNetwork && rawNetStatus) {
        const parsedStatus = Number(rawNetStatus);
        if (!Number.isInteger(parsedStatus) || parsedStatus < 100 || parsedStatus > 599) {
          if (els.watcherFeedback) {
            els.watcherFeedback.textContent = "HTTP status must be an integer between 100 and 599.";
          }
          return;
        }
        networkStatus = parsedStatus;
      }
      if (action === "run_prompt" && !prompt) {
        if (els.watcherFeedback) {
          els.watcherFeedback.textContent = "Enter an agent prompt to run when this watcher triggers.";
        }
        return;
      }
      if (els.watcherFeedback) els.watcherFeedback.textContent = "Saving watcher...";
      st.pendingClearWatcherForm = true;
      sendToBg({
        type: "save_watcher",
        rule: {
          name: name || urlPattern,
          urlPattern,
          kind,
          ...(selector && !isNetwork ? { selector } : {}),
          ...(isNetwork
            ? {
                ...(textVal ? { networkUrlContains: textVal } : {}),
                ...(networkStatus !== undefined ? { networkStatus } : {}),
                ...(networkMethod ? { networkMethod } : {}),
              }
            : textVal
              ? { textContains: textVal }
              : {}),
          action,
          ...(action === "run_prompt" ? { prompt } : {}),
          enabled: true,
        },
      });
    });

    els.cancelShortcutEditBtn?.addEventListener("click", () => {
      resetShortcutForm();
      if (els.shortcutFeedback) els.shortcutFeedback.textContent = "";
    });

    els.addShortcutBtn.addEventListener("click", () => {
      const name = els.shortcutNameInput.value.trim().replace(/^\/+/, "").replace(/\s+/g, "-");
      const prompt = els.shortcutPromptInput.value.trim();
      if (!name || !prompt) return;
      const prevEdit = st.editingShortcutName;
      const existingItem =
        (prevEdit && st.shortcuts.find((s) => s.name.toLowerCase() === prevEdit.toLowerCase())) ||
        st.shortcuts.find((s) => s.name.toLowerCase() === name.toLowerCase()) ||
        null;
      const existed = Boolean(prevEdit || existingItem);
      st.shortcuts = st.shortcuts.filter(
        (s) =>
          s.name.toLowerCase() !== name.toLowerCase() &&
          (!prevEdit || s.name.toLowerCase() !== prevEdit.toLowerCase())
      );
      const nextEntry = { name, prompt };
      if (
        existingItem &&
        Array.isArray(existingItem.steps) &&
        existingItem.steps.length > 0 &&
        existingItem.prompt === prompt
      ) {
        nextEntry.steps = existingItem.steps;
        nextEntry.recordedSteps = existingItem.recordedSteps || existingItem.steps.length;
      }
      st.shortcuts.push(nextEntry);
      sendToBg({ type: "save_shortcuts", shortcuts: st.shortcuts });
      resetShortcutForm();
      if (els.shortcutFeedback) {
        els.shortcutFeedback.textContent = existed
          ? `Updated existing /${name} shortcut.`
          : `Saved /${name} shortcut.`;
      }
      renderShortcutsView();
    });

    els.refreshAuditBtn.addEventListener("click", () => {
      if (!st.hubConnected) {
        renderDiagnosticsOffline(els);
        return;
      }
      sendToBg({ type: "get_audit" });
    });

    els.copyDiagBtn.addEventListener("click", async () => {
      const payload = st.latestDiagnostics || { note: "No diagnostics loaded yet" };
      const ok = await copyTextWithFallback(JSON.stringify(payload, null, 2));
      const orig = els.copyDiagBtn.textContent;
      els.copyDiagBtn.textContent = ok ? "Copied" : "Copy failed";
      if (!ok) showTransientNotice("Could not copy diagnostics to clipboard.", 3000);
      setTimeout(() => {
        els.copyDiagBtn.textContent = orig;
      }, 1400);
    });

    // Optional browser permissions & enterprise managed policy banner
    renderOptionalPermissionsView().catch(() => {});
    refreshEnterprisePolicyBanner().catch(() => {});
    watchManagedPolicy((nextManaged) => {
      renderEnterprisePolicyBanner(nextManaged);
    });
    if (typeof chrome !== "undefined") {
      try {
        chrome.permissions?.onAdded?.addListener?.(() => {
          renderOptionalPermissionsView().catch(() => {});
        });
        chrome.permissions?.onRemoved?.addListener?.(() => {
          renderOptionalPermissionsView().catch(() => {});
        });
      } catch {}
    }
  }

  return {
    renderHistoryView,
    handleHistorySearchInput,
    resetShortcutForm,
    renderShortcutsView,
    renderEnterprisePolicyBanner,
    refreshEnterprisePolicyBanner,
    renderOptionalPermissionsView,
    hydratePolicyView,
    updatePermissionMode,
    resetSiteInstrForm,
    saveSiteInstructionsList,
    renderSiteInstructionsView,
    applyRecordingState,
    triggerSessionRecordingToggle,
    triggerSessionRecordingExport,
    renderSemanticMemoriesView,
    syncScheduleFormVisibility,
    resetScheduleForm,
    scheduleCallbacks,
    renderSchedulesView,
    syncWatcherFormVisibility,
    resetWatcherForm,
    watcherCallbacks,
    renderPageWatchersView,
    toggleAddTabPicker,
    renderTabStrip,
    setSubtab,
    switchView,
    openConnectionSettings,
    triggerAutoPair,
    exportActiveChat,
    bindEvents,
  };
}
