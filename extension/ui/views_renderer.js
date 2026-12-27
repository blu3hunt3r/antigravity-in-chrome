/**
 * Pure DOM view renderers for the Side Panel UI.
 *
 * Covers History, Welcome Starters, Plan tray, Approval cards, Shortcuts, Workflows,
 * Scheduled Tasks, Diagnostics, Audit Log, Tab Groups, Active Tab header, Models, Policy,
 * and Hub status banner. Zero `innerHTML` anywhere.
 */

import { formatShortModelLabel, formatStepLabel, getContextStarterChips } from "../lib/formatters.js";
import { isTerminalChoice, terminalChoiceOf, terminalModeHint } from "../lib/mode_memory.js";

const VALID_PLAN_STATUSES = new Set([
  "pending",
  "in_progress",
  "done",
  "completed",
  "skipped",
  "failed",
]);

const CADENCE_LABELS = {
  every_15m: "Every 15m",
  hourly: "Hourly",
  daily: "Daily",
  weekdays: "Weekdays",
  weekly: "Weekly",
  monthly: "Monthly",
  once: "One-time",
};

const WATCHER_KIND_LABELS = {
  dom_appear: "DOM Appears",
  dom_text: "DOM Text",
  dom_disappear: "DOM Disappears",
  url_change: "URL Changes",
  network_match: "Network Match",
};

const MEMORY_CATEGORY_LABELS = {
  preference: "Preference",
  site_fact: "Site fact",
  workflow_habit: "Workflow",
  context: "Context",
};

const SHORT_TOOL_LABELS = {
  browser_click_ref: "click",
  browser_click_at: "click",
  browser_type_text: "typing",
  browser_form_input: "form input",
  browser_select_option: "select",
  browser_press_key: "key press",
  browser_navigate: "navigation",
  browser_navigate_history: "history",
  browser_scroll: "scroll",
  browser_hover: "hover",
  browser_drag: "drag",
  browser_handle_dialog: "dialogs",
  browser_switch_tab: "tab switch",
  browser_close_tab: "tab close",
  browser_tab_group: "tab group",
  browser_resize_viewport: "resize",
  browser_emulate: "emulation",
  browser_session_tabs: "session tabs",
};

const HIGH_RISK_NO_GRANT_TOOLS = new Set([
  "browser_evaluate_js",
  "browser_upload_file",
  "browser_upload_image",
]);

export function formatShortToolLabel(tool) {
  const t = String(tool || "").trim();
  if (!t) return "action";
  if (SHORT_TOOL_LABELS[t]) return SHORT_TOOL_LABELS[t];
  return t.replace(/^browser_/, "").replace(/_/g, " ");
}

export function formatRelativeTime(ts) {
  if (!ts) return "";
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diffSec < 60) return "Just now";
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  if (days === 1) return "Yesterday";
  if (days < 7) return `${days}d ago`;
  return new Date(ts).toLocaleDateString();
}

export function historyDateBucket(ts) {
  if (!ts) return "Earlier";
  const now = new Date();
  const startToday = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
  const startYesterday = startToday - 86400000;
  if (ts >= startToday) return "Today";
  if (ts >= startYesterday) return "Yesterday";
  return "Earlier";
}

export function renderPlan(els, steps) {
  els.planTray.textContent = "";
  if (!Array.isArray(steps) || steps.length === 0) {
    els.planTray.classList.add("hidden");
    return;
  }
  els.planTray.classList.remove("hidden");
  for (const s of steps) {
    const row = document.createElement("div");
    const rawSt = String(s.status || "pending").trim().toLowerCase();
    const st = VALID_PLAN_STATUSES.has(rawSt) ? rawSt : "pending";
    row.className = `plan-item ${st}`;
    const icon = st === "done" || st === "completed" ? "✓" : st === "in_progress" ? "→" : "·";
    row.textContent = `${icon} ${s.step || ""}`;
    els.planTray.appendChild(row);
  }
}

export function renderRecentChatsPeek(els) {
  if (!els?.recentChatsPeek || !els?.recentChatsList) return;
  els.recentChatsList.textContent = "";
  els.recentChatsPeek.classList.add("hidden");
}

export function renderWelcomeStarters(els, url, { onPickStarter }) {
  if (!els.starterGrid) return;
  const { title, chips } = getContextStarterChips(url);
  if (els.emptyTitle) {
    els.emptyTitle.textContent = title;
    els.emptyTitle.classList.toggle("hidden", !title);
  }
  els.starterGrid.textContent = "";
  els.starterGrid.classList.toggle("hidden", chips.length === 0);
  for (const c of chips) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "starter-btn";
    btn.textContent = c.label;
    btn.dataset.prompt = c.prompt;
    btn.addEventListener("click", () => onPickStarter(c.prompt));
    els.starterGrid.appendChild(btn);
  }
}

export function renderHistoryList(
  els,
  chatHistoryList,
  activeChatId,
  { onLoadChat, onDeleteChat, onPinChat, onRenameChat, preFiltered = false, skipRecentPeek = false } = {}
) {
  if (!skipRecentPeek) {
    renderRecentChatsPeek(els, chatHistoryList, { onLoadChat });
  }
  if (!els.historyList) return;
  els.historyList.textContent = "";
  const needle = (els.historySearchInput?.value || "").trim().toLowerCase();
  const items = (Array.isArray(chatHistoryList) ? chatHistoryList : [])
    .filter((c) => {
      if (!needle || preFiltered) return true;
      return (
        String(c.title || "").toLowerCase().includes(needle) ||
        String(c.host || "").toLowerCase().includes(needle) ||
        String(c.matchSnippet ?? c.snippet ?? "").toLowerCase().includes(needle)
      );
    })
    .sort((a, b) => {
      const ap = Boolean(a?.pinned);
      const bp = Boolean(b?.pinned);
      if (ap !== bp) return ap ? -1 : 1;
      if (preFiltered && needle) return 0;
      return (b?.updatedAt || 0) - (a?.updatedAt || 0);
    });
  if (items.length === 0) {
    const empty = document.createElement("div");
    empty.className = "hint";
    empty.textContent = needle ? "No matching past chats." : "No past chats saved yet.";
    els.historyList.appendChild(empty);
    return;
  }

  let currentBucket = "";
  for (const chat of items) {
    const bucket = chat.pinned
      ? "Pinned"
      : preFiltered && needle
        ? "Matches"
        : historyDateBucket(chat.updatedAt);
    if (bucket !== currentBucket) {
      currentBucket = bucket;
      const lbl = document.createElement("div");
      lbl.className = "history-group-lbl";
      lbl.textContent = bucket;
      els.historyList.appendChild(lbl);
    }

    const row = document.createElement("div");
    row.className = `history-item${chat.id === activeChatId ? " active" : ""}${chat.pinned ? " pinned" : ""}`;

    const main = document.createElement("button");
    main.type = "button";
    main.className = "history-main";
    const title = document.createElement("div");
    title.className = "history-title";
    title.textContent = chat.title || "Untitled chat";
    const meta = document.createElement("div");
    meta.className = "history-meta";
    const parts = [];
    if (chat.host && chat.host !== "extensions") parts.push(chat.host);
    parts.push(`${chat.messageCount || 0} msg`);
    parts.push(formatRelativeTime(chat.updatedAt));
    meta.textContent = parts.join(" · ");
    main.append(title, meta);
    const rawSnippet = String(chat.matchSnippet ?? chat.snippet ?? "").trim();
    if (rawSnippet) {
      const snippet = document.createElement("div");
      snippet.className = "history-snippet";
      snippet.textContent = rawSnippet;
      main.appendChild(snippet);
    }

    const actionsWrap = document.createElement("div");
    actionsWrap.className = "history-actions";

    const pinBtn = document.createElement("button");
    pinBtn.type = "button";
    pinBtn.className = `history-action history-pin${chat.pinned ? " pinned" : ""}`;
    pinBtn.title = chat.pinned ? "Unpin chat" : "Pin chat";
    pinBtn.setAttribute("aria-label", `${chat.pinned ? "Unpin" : "Pin"} ${chat.title || "chat"}`);
    pinBtn.setAttribute("aria-pressed", String(Boolean(chat.pinned)));
    pinBtn.textContent = "";
    pinBtn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      onPinChat?.(chat.id, !chat.pinned);
    });

    let editingRename = false;
    const renameBtn = document.createElement("button");
    renameBtn.type = "button";
    renameBtn.className = "history-action history-rename";
    renameBtn.title = "Rename chat";
    renameBtn.setAttribute("aria-label", `Rename ${chat.title || "chat"}`);
    renameBtn.textContent = "";
    renameBtn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      if (editingRename) return;
      editingRename = true;
      const origTitle = chat.title || "Untitled chat";
      const input = document.createElement("input");
      input.type = "text";
      input.className = "inline-edit-input history-rename-input";
      input.value = origTitle;
      input.setAttribute("aria-label", "New chat title");

      let finished = false;
      const finish = (commit) => {
        if (finished) return;
        finished = true;
        editingRename = false;
        const nextTitle = String(input.value || "").trim().slice(0, 120);
        if (typeof main.replaceChild === "function") {
          try {
            main.replaceChild(title, input);
          } catch {
            input.remove?.();
            main.insertBefore?.(title, meta);
          }
        } else {
          input.remove?.();
        }
        if (commit && nextTitle && nextTitle !== origTitle) {
          title.textContent = nextTitle;
          onRenameChat?.(chat.id, nextTitle);
        }
      };

      input.addEventListener("click", (e) => e.stopPropagation());
      input.addEventListener("keydown", (e) => {
        e.stopPropagation();
        if (e.key === "Enter") {
          e.preventDefault();
          finish(true);
        } else if (e.key === "Escape") {
          e.preventDefault();
          finish(false);
        }
      });
      input.addEventListener("blur", () => finish(true));

      if (typeof main.replaceChild === "function") {
        main.replaceChild(input, title);
      } else {
        title.remove?.();
        main.appendChild(input);
      }
      input.focus?.();
      input.select?.();
    });

    const del = document.createElement("button");
    del.type = "button";
    del.className = "history-del";
    del.title = "Delete chat";
    del.setAttribute("aria-label", `Delete ${chat.title || "chat"}`);
    del.textContent = "×";
    del.addEventListener("click", (ev) => {
      ev.stopPropagation();
      onDeleteChat?.(chat.id);
    });

    actionsWrap.append(pinBtn, renameBtn, del);

    const loadThisChat = () => {
      if (editingRename) return;
      onLoadChat?.(chat.id);
    };
    main.addEventListener("click", (ev) => {
      ev.stopPropagation();
      loadThisChat();
    });
    row.addEventListener("click", loadThisChat);

    row.append(main, actionsWrap);
    els.historyList.appendChild(row);
  }
}

export function renderShortcutsSettings(els, shortcuts, { onRemoveShortcut, onEditShortcut, onRunShortcut } = {}) {
  els.shortcutsList.textContent = "";
  for (const s of shortcuts) {
    const row = document.createElement("div");
    row.className = "shortcut-row";

    const info = document.createElement("div");
    info.className = "shortcut-info";
    const txt = document.createElement("span");
    txt.className = "shortcut-label";
    txt.textContent = `/${s.name} · ${String(s.prompt || "").slice(0, 48)}`;
    info.appendChild(txt);

    const hasSteps = Array.isArray(s.steps) && s.steps.length > 0;
    if (hasSteps) {
      const badge = document.createElement("span");
      badge.className = "shortcut-fast-badge";
      badge.textContent = "⚡ Fast replay";
      badge.title = `${s.steps.length} recorded step${s.steps.length === 1 ? "" : "s"} · 0-token deterministic replay with LLM self-healing`;
      info.appendChild(badge);
    }

    const actions = document.createElement("div");
    actions.className = "shortcut-actions";

    if (hasSteps) {
      const runBtn = document.createElement("button");
      runBtn.type = "button";
      runBtn.className = "icon-btn text-btn shortcut-run-btn";
      runBtn.setAttribute("aria-label", `Run /${s.name} playbook`);
      runBtn.textContent = "Run";
      runBtn.addEventListener("click", () => onRunShortcut?.(s));
      actions.appendChild(runBtn);
    }

    const editBtn = document.createElement("button");
    editBtn.type = "button";
    editBtn.className = "icon-btn text-btn shortcut-edit-btn";
    editBtn.setAttribute("aria-label", `Edit /${s.name} shortcut`);
    editBtn.textContent = "Edit";
    editBtn.addEventListener("click", () => onEditShortcut?.(s));

    const del = document.createElement("button");
    del.type = "button";
    del.className = "icon-btn text-btn";
    del.setAttribute("aria-label", `Remove /${s.name} shortcut`);
    del.textContent = "Remove";
    del.addEventListener("click", () => onRemoveShortcut?.(s.name));

    actions.append(editBtn, del);
    row.append(info, actions);
    els.shortcutsList.appendChild(row);
  }
}

export function renderSiteInstructions(els, rules, { onToggle, onEdit, onDelete } = {}) {
  const list = Array.isArray(rules) ? rules : [];
  if (!els?.siteInstrList) return list;
  els.siteInstrList.textContent = "";
  if (list.length === 0) {
    const empty = document.createElement("div");
    empty.className = "hint";
    empty.textContent = "No per-site instructions saved yet.";
    els.siteInstrList.appendChild(empty);
    return list;
  }
  for (const r of list) {
    if (!r || typeof r !== "object") continue;
    const row = document.createElement("div");
    row.className = "site-instr-row";

    const chk = document.createElement("input");
    chk.type = "checkbox";
    chk.checked = r.enabled !== false;
    chk.title = chk.checked ? "Disable site rule" : "Enable site rule";
    chk.setAttribute("aria-label", `${chk.checked ? "Disable" : "Enable"} rule for ${r.pattern || "site"}`);
    chk.addEventListener("change", () => onToggle?.(r.id, chk.checked));

    const main = document.createElement("div");
    main.className = "site-instr-main";
    const pat = document.createElement("div");
    pat.className = "site-instr-pattern";
    pat.textContent = String(r.pattern || "");
    const text = document.createElement("div");
    text.className = "site-instr-text";
    text.textContent = String(r.instructions ?? r.text ?? "");
    main.append(pat, text);

    const actions = document.createElement("div");
    actions.className = "site-instr-actions";

    const editBtn = document.createElement("button");
    editBtn.type = "button";
    editBtn.className = "pill-btn site-instr-edit";
    editBtn.textContent = "Edit";
    editBtn.setAttribute("aria-label", `Edit rule for ${r.pattern || "site"}`);
    editBtn.addEventListener("click", () => onEdit?.(r));

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "history-del site-instr-del";
    delBtn.textContent = "×";
    delBtn.title = "Delete rule";
    delBtn.setAttribute("aria-label", `Delete rule for ${r.pattern || "site"}`);
    delBtn.addEventListener("click", () => onDelete?.(r.id));

    actions.append(editBtn, delBtn);
    row.append(chk, main, actions);
    els.siteInstrList.appendChild(row);
  }
  return list;
}

export function renderSemanticMemories(els, memories, enabled = true, { onDelete } = {}) {
  const list = Array.isArray(memories) ? memories : [];
  if (els?.semanticMemoryToggle) {
    els.semanticMemoryToggle.checked = Boolean(enabled);
  }
  if (els?.clearMemoriesBtn) {
    els.clearMemoriesBtn.disabled = list.length === 0;
  }
  if (!els?.memoriesList) return list;
  els.memoriesList.textContent = "";
  if (list.length === 0) {
    const empty = document.createElement("div");
    empty.className = "hint";
    empty.textContent = enabled
      ? "No browsing memories saved yet. Preferences learned on non-sensitive sites appear here."
      : "Cross-session browsing memory is paused.";
    els.memoriesList.appendChild(empty);
    return list;
  }
  for (const m of list) {
    if (!m || typeof m !== "object") continue;
    const row = document.createElement("div");
    row.className = "memory-row";

    const main = document.createElement("div");
    main.className = "memory-main";

    const head = document.createElement("div");
    head.className = "memory-head";

    const scopeBadge = document.createElement("span");
    scopeBadge.className = "memory-scope-badge";
    scopeBadge.textContent = String(m.scope || "global");

    const catKey = String(m.category || "context").toLowerCase();
    const catBadge = document.createElement("span");
    catBadge.className = "memory-cat-badge";
    catBadge.textContent = MEMORY_CATEGORY_LABELS[catKey] || catKey || "Context";

    head.append(scopeBadge, catBadge);

    const metaParts = [];
    const uses = Number(m.use_count ?? m.useCount ?? 0);
    if (Number.isFinite(uses) && uses > 0) {
      metaParts.push(`Recalled ${Math.floor(uses)}×`);
    }
    const ts = Number(m.updated_at ?? m.updatedAt ?? m.created_at ?? m.createdAt ?? 0);
    if (Number.isFinite(ts) && ts > 0) {
      metaParts.push(formatRelativeTime(ts));
    }
    if (metaParts.length > 0) {
      const meta = document.createElement("span");
      meta.className = "memory-meta";
      meta.textContent = metaParts.join(" · ");
      head.appendChild(meta);
    }

    const summary = document.createElement("div");
    summary.className = "memory-summary";
    summary.textContent = String(m.summary || "");

    main.append(head, summary);

    const actions = document.createElement("div");
    actions.className = "memory-actions";
    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "history-del memory-del";
    delBtn.textContent = "×";
    delBtn.title = "Delete memory";
    delBtn.setAttribute("aria-label", `Delete memory for ${m.scope || "global"}`);
    delBtn.addEventListener("click", () => onDelete?.(m.id));
    actions.appendChild(delBtn);

    row.append(main, actions);
    els.memoriesList.appendChild(row);
  }
  return list;
}

export function syncStatusLine(els) {
  if (!els?.statusLine) return;
  const turn = String(els.turnState?.textContent || "").trim();
  const status = String(els.statusText?.textContent || "").trim();
  const turnNotable = Boolean(turn) && turn.toLowerCase() !== "idle";
  const statusNotable =
    Boolean(status) &&
    status !== "Connected (Mutual HMAC verified)" &&
    status !== "Connected (Native Messaging Bridge)" &&
    status !== "Connected" &&
    status !== "Unpaired";
  els.statusLine.classList.toggle("hidden", !turnNotable && !statusNotable);
}

export function setHubStatus(els, status) {
  if (!status) return;
  els.statusDot.className = "status-dot";
  const isOk = status.state === "connected";
  const isConnecting = status.state === "connecting" || status.state === "authenticating";
  const isAuthProblem = status.state === "auth_failed" || status.state === "forbidden";
  if (isOk) {
    els.statusDot.classList.add("connected");
    els.statusDot.title = "Connected to Local Hub";
  } else if (isConnecting) {
    els.statusDot.classList.add("connecting");
    els.statusDot.title = "Connecting...";
  } else if (status.state === "error" || isAuthProblem) {
    els.statusDot.classList.add("error");
    els.statusDot.title = status.detail || "Disconnected";
  }
  // The dot also changes shape per state (CSS); say the state in words for screen readers too.
  els.statusDot.setAttribute?.("aria-label", isOk || isConnecting ? els.statusDot.title : status.detail || status.state);
  els.statusText.textContent = status.detail || status.state;
  syncStatusLine(els);
  // Markup hook: the empty chat shows a "not connected" block instead of the starters (CSS only).
  els.statusDot.closest?.(".app")?.setAttribute("data-hub", String(status.state || ""));
  if (els.connBanner) {
    const showBanner = !isOk && !isConnecting;
    els.connBanner.classList.toggle("hidden", !showBanner);
    // Banner level: a rejected token or origin is an error; unpaired / Hub not running is a warning.
    els.connBanner.classList.toggle("banner-danger", isAuthProblem);
    els.connBanner.classList.toggle("banner-warn", !isAuthProblem);
    if (els.connBannerText) {
      els.connBannerText.textContent = status.detail || "Local Hub disconnected";
    }
  }
}

function parseHostOf(url) {
  try {
    return new URL(String(url || "")).hostname.replace(/^www\./, "");
  } catch {
    return "";
  }
}

const SITE_BADGE_COLORS = [
  "#2563eb",
  "#0891b2",
  "#059669",
  "#7c3aed",
  "#db2777",
  "#ea580c",
  "#ca8a04",
  "#0d9488",
];

function siteColorFor(key) {
  let h = 0;
  const s = String(key || "");
  for (let i = 0; i < s.length; i++) {
    h = (h * 31 + s.charCodeAt(i)) >>> 0;
  }
  return SITE_BADGE_COLORS[h % SITE_BADGE_COLORS.length];
}

function createSiteMonogram(host, title) {
  const badge = document.createElement("span");
  badge.className = "tab-chip-fallback";
  badge.setAttribute("aria-hidden", "true");
  const source = (host || title || "?").replace(/^[^a-zA-Z0-9]+/, "");
  badge.textContent = (source[0] || "•").toUpperCase();
  if (badge.style) {
    badge.style.backgroundColor = siteColorFor(host || title);
  }
  return badge;
}

function createSiteIcon(url, host, title) {
  const safeUrl = String(url || "");
  const getURL = typeof chrome !== "undefined" ? chrome?.runtime?.getURL : null;
  if (/^https?:\/\//i.test(safeUrl) && typeof getURL === "function") {
    try {
      const favSrc = getURL(`/_favicon/?pageUrl=${encodeURIComponent(safeUrl)}&size=32`);
      if (favSrc) {
        const img = document.createElement("img");
        img.className = "tab-chip-fav";
        img.alt = "";
        img.setAttribute("aria-hidden", "true");
        img.src = favSrc;
        let swapped = false;
        const swapToMonogram = () => {
          if (swapped) return;
          swapped = true;
          const parent = img.parentNode || img.parentElement;
          if (!parent) return;
          const mono = createSiteMonogram(host, title);
          if (typeof parent.replaceChild === "function") {
            parent.replaceChild(mono, img);
          } else {
            img.remove?.();
            parent.appendChild?.(mono);
          }
        };
        img.onerror = swapToMonogram;
        img.addEventListener?.("error", swapToMonogram);
        return img;
      }
    } catch {}
  }
  return createSiteMonogram(host, title);
}

export function updateGroupTabsBadge(
  els,
  groupedTabs,
  {
    sessionGroup = null,
    availableTabs = [],
    activeTab = null,
    onSwitchTab = null,
    onRemoveTab = null,
    onAddTab = null,
    onOpenAddPicker = null,
  } = {}
) {
  const list = Array.isArray(groupedTabs) ? groupedTabs : [];
  const avail = Array.isArray(availableTabs) ? availableTabs : [];
  const count = list.length;
  const accentHex = sessionGroup?.hex || "#3b82f6";
  const hasGroup = Boolean(sessionGroup && count > 0);

  if (typeof document !== "undefined" && document.documentElement?.style?.setProperty) {
    document.documentElement.style.setProperty("--tab-group-accent", accentHex);
  }
  if (els.tabDock) {
    if (els.tabDock.dataset) {
      els.tabDock.dataset.grouped = hasGroup ? "true" : "false";
    }
    if (els.tabDock.style?.setProperty) {
      els.tabDock.style.setProperty("--tab-group-accent", accentHex);
    }
  }

  // Sync colored session dot, group pill title & CSS accent variable for tab strip
  if (els.sessionGroupDot) {
    if (hasGroup) {
      els.sessionGroupDot.classList.remove("hidden");
      els.sessionGroupDot.style.backgroundColor = accentHex;
      els.sessionGroupDot.title = sessionGroup.title || "Session tab group";
    } else {
      els.sessionGroupDot.classList.add("hidden");
    }
  }
  if (els.sessionGroupName) {
    els.sessionGroupName.textContent = hasGroup
      ? sessionGroup.title || "Antigravity"
      : "Active tab";
  }
  if (els.sessionTabRail?.style?.setProperty) {
    els.sessionTabRail.style.setProperty("--tab-group-accent", accentHex);
  }
  if (els.groupTabsDrawer?.style?.setProperty) {
    els.groupTabsDrawer.style.setProperty("--tab-group-accent", accentHex);
  }
  if (els.groupDrawerTitle) {
    const title = sessionGroup?.title || "Session tabs";
    els.groupDrawerTitle.textContent = count > 0 ? `${title} · ${count}` : title;
  }

  // Toggle Close AI tabs button based on whether any tab was opened by the agent
  const aiCount = list.filter((t) => Boolean(t.agentCreated)).length;
  if (els.closeAiTabsBtn) {
    els.closeAiTabsBtn.classList.toggle("hidden", aiCount === 0);
    els.closeAiTabsBtn.textContent = aiCount === 1 ? "Close 1 AI tab" : `Close ${aiCount} AI tabs`;
  }

  // Show + Tab button whenever other safe open tabs exist in the window
  if (els.addTabBtn) {
    els.addTabBtn.classList.toggle("hidden", avail.length === 0);
  }

  // Build rail tab list: ALWAYS show grouped tabs (even 1 tab!), or fallback to active web tab
  const fallbackActive =
    count === 0 && activeTab && /^https?:\/\//i.test(String(activeTab.url || ""))
      ? [
          {
            id: activeTab.id,
            title: activeTab.title || "",
            url: activeTab.url || "",
            active: true,
            agentCreated: false,
            _ephemeralActive: true,
          },
        ]
      : [];
  const railTabs = count >= 1 ? list : fallbackActive;

  // Render interactive horizontal tab chip rail whenever at least 1 tab is active or grouped
  if (els.sessionTabRail) {
    els.sessionTabRail.textContent = "";
    if (railTabs.length >= 1) {
      els.sessionTabRail.classList.remove("hidden");
      for (const t of railTabs) {
        const host = parseHostOf(t.url);
        const chip = document.createElement("div");
        chip.className = `tab-chip${t.active ? " active" : ""}`;
        chip.setAttribute("role", "listitem");

        const mainBtn = document.createElement("button");
        mainBtn.type = "button";
        mainBtn.className = "tab-chip-main";
        if (t.active) mainBtn.setAttribute("aria-current", "page");
        mainBtn.title = t.title ? `${t.title}\n${t.url}` : t.url || "";
        mainBtn.appendChild(createSiteIcon(t.url, host, t.title));

        const lbl = document.createElement("span");
        lbl.className = "tab-chip-label";
        lbl.textContent = host || t.title || "Tab";
        mainBtn.appendChild(lbl);

        if (t.agentCreated) {
          const aiTag = document.createElement("span");
          aiTag.className = "tab-chip-ai";
          aiTag.textContent = "AI";
          mainBtn.appendChild(aiTag);
        }
        mainBtn.addEventListener("click", () => {
          if (t.id != null) onSwitchTab?.(t.id);
        });

        chip.appendChild(mainBtn);

        if (!t._ephemeralActive) {
          const closeBtn = document.createElement("button");
          closeBtn.type = "button";
          closeBtn.className = "tab-chip-close";
          closeBtn.textContent = "×";
          closeBtn.title = t.agentCreated ? "Close AI-opened tab" : "Remove tab from session group";
          closeBtn.setAttribute(
            "aria-label",
            t.agentCreated ? `Close ${t.title || host || "tab"}` : `Remove ${t.title || host || "tab"} from session`
          );
          closeBtn.addEventListener("click", (ev) => {
            ev.stopPropagation();
            onRemoveTab?.(t.id, Boolean(t.agentCreated));
          });
          chip.appendChild(closeBtn);
        }

        els.sessionTabRail.appendChild(chip);
      }
      if (avail.length > 0 && onOpenAddPicker) {
        const quickAdd = document.createElement("button");
        quickAdd.type = "button";
        quickAdd.className = "tab-rail-add";
        quickAdd.textContent = "+";
        quickAdd.title = "Attach another open tab to this session";
        quickAdd.setAttribute("aria-label", "Attach another open tab");
        quickAdd.addEventListener("click", () => onOpenAddPicker());
        els.sessionTabRail.appendChild(quickAdd);
      }
    } else {
      els.sessionTabRail.classList.add("hidden");
    }
  }

  // Render expandable drawer tab list
  if (els.groupTabsList) {
    els.groupTabsList.textContent = "";
    if (count === 0) {
      const empty = document.createElement("div");
      empty.className = "hint";
      empty.textContent = "No tabs grouped in this session yet.";
      els.groupTabsList.appendChild(empty);
    } else {
      for (const t of list) {
        const host = parseHostOf(t.url);
        const row = document.createElement("div");
        row.className = `group-tab-row${t.active ? " active" : ""}`;

        const mainBtn = document.createElement("button");
        mainBtn.type = "button";
        mainBtn.className = "group-tab-main";
        mainBtn.title = `Switch to ${t.title || t.url}`;
        mainBtn.appendChild(createSiteIcon(t.url, host, t.title));

        const info = document.createElement("span");
        info.className = "group-tab-info";
        const titleEl = document.createElement("span");
        titleEl.className = "group-tab-title";
        titleEl.textContent = t.title || host || t.url || "Untitled tab";
        const hostEl = document.createElement("span");
        hostEl.className = "group-tab-host";
        hostEl.textContent = host || t.url || "";
        info.append(titleEl, hostEl);
        mainBtn.appendChild(info);

        if (t.agentCreated) {
          const aiTag = document.createElement("span");
          aiTag.className = "group-tab-ai";
          aiTag.textContent = "AI";
          mainBtn.appendChild(aiTag);
        }
        mainBtn.addEventListener("click", () => onSwitchTab?.(t.id));

        const rmBtn = document.createElement("button");
        rmBtn.type = "button";
        rmBtn.className = "group-tab-remove";
        rmBtn.textContent = "×";
        rmBtn.title = t.agentCreated ? "Close AI-opened tab" : "Remove tab from group";
        rmBtn.setAttribute(
          "aria-label",
          t.agentCreated ? `Close ${t.title || host || "tab"}` : `Remove ${t.title || host || "tab"} from group`
        );
        rmBtn.addEventListener("click", (ev) => {
          ev.stopPropagation();
          onRemoveTab?.(t.id, Boolean(t.agentCreated));
        });

        row.append(mainBtn, rmBtn);
        els.groupTabsList.appendChild(row);
      }
    }
  }

  // Render inline "+ Attach another open tab" picker
  if (els.addTabList) {
    els.addTabList.textContent = "";
    if (avail.length === 0) {
      els.addTabPicker?.classList.add("hidden");
    } else {
      for (const t of avail) {
        const host = parseHostOf(t.url);
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "add-tab-row";
        btn.title = t.url || "";
        const plus = document.createElement("span");
        plus.className = "add-tab-plus";
        plus.textContent = "+";
        const label = document.createElement("span");
        label.className = "tab-chip-label";
        label.textContent = host ? `${host} · ${t.title || t.url}` : t.title || t.url;
        btn.append(plus, label);
        btn.addEventListener("click", () => onAddTab?.(t.id));
        els.addTabList.appendChild(btn);
      }
    }
  }

  // Update the top pill badge (show cleanly for 1+ grouped tabs!)
  if (els.groupTabsBadge) {
    if (count >= 1) {
      els.groupTabsBadge.textContent =
        count === 1 ? "1 tab ▾" : `${count} tabs in group ▾`;
      els.groupTabsBadge.title = list.map((t) => t.title || t.url).join("\n");
      els.groupTabsBadge.classList.remove("hidden");
    } else {
      els.groupTabsBadge.classList.add("hidden");
      els.groupTabsBadge.textContent = "";
      if (els.addTabPicker?.classList.contains("hidden")) {
        els.groupTabsDrawer?.classList.add("hidden");
      }
    }
  }
  return list;
}

export function renderWorkflowRecorderState(
  els,
  { active, name, steps, capped = false, discarded = false, warning = "", savedShortcut } = {},
  { wasActive, gifRecordingActive }
) {
  const nextActive = Boolean(active);
  const nextSteps = Array.isArray(steps) ? steps : [];
  if (els.recBadge) {
    els.recBadge.classList.toggle("hidden", !nextActive && !gifRecordingActive);
  }
  if (els.wfToggleBtn) {
    els.wfToggleBtn.textContent = nextActive ? "Stop & Save /shortcut" : "Start Recording";
    els.wfToggleBtn.classList.toggle("btn-record-active", nextActive);
  }
  if (els.wfCancelBtn) {
    els.wfCancelBtn.classList.toggle("hidden", !nextActive);
  }
  if (els.wfNameInput && name && nextActive && !els.wfNameInput.value) {
    els.wfNameInput.value = name;
  }
  if (els.wfFeedback) {
    if (savedShortcut) {
      const verb = savedShortcut.overwroteExisting ? "Updated existing" : "Saved";
      els.wfFeedback.textContent = `${verb} /${savedShortcut.name} (${savedShortcut.recordedSteps || 0} steps). Type /${savedShortcut.name} in chat to replay.`;
    } else if (discarded) {
      els.wfFeedback.textContent = "Recording discarded.";
    } else if (nextActive) {
      els.wfFeedback.textContent = warning
        ? warning
        : capped
          ? `Reached ${nextSteps.length}-step limit. Click Stop & Save to keep your workflow.`
          : `Recording on active tab (${nextSteps.length} step${nextSteps.length === 1 ? "" : "s"} captured)...`;
    } else if (wasActive) {
      els.wfFeedback.textContent = nextSteps.length === 0 ? "Recording stopped (no steps captured)." : "";
    }
  }
  if (els.wfStepsList) {
    els.wfStepsList.textContent = "";
    for (let i = 0; i < nextSteps.length; i += 1) {
      const st = nextSteps[i];
      const row = document.createElement("div");
      row.className = "wf-step-row";
      if (st.kind === "input") {
        row.textContent = `${i + 1}. Fill "${st.label}" → ${st.redacted ? "[redacted]" : st.value}`;
      } else if (st.kind === "select") {
        row.textContent = `${i + 1}. Select "${st.value}" in "${st.label}"`;
      } else if (st.kind === "toggle") {
        row.textContent = `${i + 1}. Toggle "${st.label}" (${st.value})`;
      } else if (st.kind === "key") {
        row.textContent = `${i + 1}. Press ${st.value} in "${st.label}"`;
      } else if (st.kind === "navigate") {
        row.textContent = `${i + 1}. Navigate to ${st.url || st.label}`;
      } else {
        row.textContent = `${i + 1}. Click "${st.label}"`;
      }
      els.wfStepsList.appendChild(row);
    }
  }
  return { active: nextActive, steps: nextSteps };
}

export function renderSessionRecordingState(els, recState = {}, { workflowRecordActive = false } = {}) {
  const recording = Boolean(recState?.recording);
  const frames = Math.max(0, Number(recState?.frames || 0));
  const lastExport = recState?.last_export || null;
  const exportPath =
    typeof lastExport === "string"
      ? lastExport
      : lastExport && typeof lastExport === "object" && lastExport.ok !== false
        ? String(lastExport.path || "")
        : "";
  const exportBase = exportPath ? exportPath.split(/[\\/]/).pop() || exportPath : "";

  if (els.recBadge) {
    els.recBadge.classList.toggle("hidden", !recording && !workflowRecordActive);
  }
  const showBar = recording || frames > 0 || Boolean(exportPath);
  if (els.recordingBar) {
    els.recordingBar.classList.toggle("hidden", !showBar);
  }
  let statusLabel = "Ready";
  if (recording) {
    statusLabel = `● REC · ${frames} frame${frames === 1 ? "" : "s"}`;
  } else if (exportBase) {
    statusLabel = `Saved ${exportBase}`;
  } else if (frames > 0) {
    statusLabel = `${frames} frame${frames === 1 ? "" : "s"} captured`;
  }
  if (els.sessionRecStatus) {
    els.sessionRecStatus.textContent = statusLabel;
    els.sessionRecStatus.classList.toggle("is-recording", recording);
    if (exportPath) els.sessionRecStatus.title = exportPath;
  }
  if (els.sessionRecToggleBtn) {
    els.sessionRecToggleBtn.textContent = recording ? "Stop" : "Record";
    els.sessionRecToggleBtn.classList.toggle("is-recording", recording);
  }
  if (els.sessionRecExportBtn) {
    els.sessionRecExportBtn.classList.toggle("hidden", frames === 0);
  }
  if (els.sessionRecCopyPathBtn) {
    els.sessionRecCopyPathBtn.classList.toggle("hidden", !exportPath);
  }
  if (els.menuRecToggleLabel) {
    els.menuRecToggleLabel.textContent = recording ? "Stop recording" : "Record session";
  }
  if (els.wfSessionRecToggleBtn) {
    els.wfSessionRecToggleBtn.textContent = recording ? "Stop Recording" : "Start Recording";
    els.wfSessionRecToggleBtn.classList.toggle("btn-record-active", recording);
  }
  if (els.wfSessionRecExportBtn) {
    els.wfSessionRecExportBtn.classList.toggle("hidden", frames === 0);
  }
  if (els.wfSessionRecStatus) {
    els.wfSessionRecStatus.textContent = showBar ? statusLabel : "";
  }
  return { recording, frames, exportPath };
}

export function renderScheduledTasks(els, tasks, { onToggle, onRunNow, onEdit, onDelete } = {}) {
  const list = Array.isArray(tasks) ? tasks : [];
  if (!els.schedList) return list;
  els.schedList.textContent = "";
  if (list.length === 0) {
    const empty = document.createElement("div");
    empty.className = "hint";
    empty.textContent = "No scheduled tasks yet.";
    els.schedList.appendChild(empty);
    return list;
  }
  for (const t of list) {
    const row = document.createElement("div");
    row.className = "sched-row";

    const chk = document.createElement("input");
    chk.type = "checkbox";
    chk.checked = Boolean(t.enabled);
    chk.title = t.enabled ? "Disable schedule" : "Enable schedule";
    chk.setAttribute("aria-label", `${t.enabled ? "Disable" : "Enable"} schedule ${t.name || "task"}`);
    chk.addEventListener("change", () => onToggle?.(t.id, chk.checked));

    const main = document.createElement("div");
    main.className = "sched-main";
    const title = document.createElement("div");
    title.className = "sched-title";
    title.textContent = t.name || "Scheduled task";
    const meta = document.createElement("div");
    meta.className = "sched-meta";
    const parts = [CADENCE_LABELS[t.cadence] || t.cadence || "Hourly"];
    if (t.timeOfDay) parts.push(`at ${t.timeOfDay}`);
    if (t.isolatedTab || t.startUrl) parts.push("bg tab");
    if (t.lastRunAt) parts.push(`Last ${formatRelativeTime(t.lastRunAt)}`);
    parts.push(String(t.prompt || "").slice(0, 44));
    meta.textContent = parts.join(" · ");
    main.append(title, meta);

    const actions = document.createElement("div");
    actions.className = "sched-actions";

    const runBtn = document.createElement("button");
    runBtn.type = "button";
    runBtn.className = "pill-btn";
    runBtn.setAttribute("aria-label", `Run schedule ${t.name || "task"} now`);
    runBtn.textContent = "Run";
    runBtn.addEventListener("click", () => onRunNow?.(t.id));

    const editBtn = document.createElement("button");
    editBtn.type = "button";
    editBtn.className = "pill-btn sched-edit-btn";
    editBtn.setAttribute("aria-label", `Edit schedule ${t.name || "task"}`);
    editBtn.textContent = "Edit";
    editBtn.addEventListener("click", () => onEdit?.(t));

    const del = document.createElement("button");
    del.type = "button";
    del.className = "history-del";
    del.textContent = "×";
    del.title = "Delete schedule";
    del.setAttribute("aria-label", `Delete schedule ${t.name || "task"}`);
    del.addEventListener("click", () => onDelete?.(t.id));

    actions.append(runBtn, editBtn, del);
    row.append(chk, main, actions);
    els.schedList.appendChild(row);
  }
  return list;
}

export function renderPageWatchers(els, watchers, { onToggle, onDelete } = {}) {
  const list = Array.isArray(watchers) ? watchers : [];
  if (!els?.watchersList) return list;
  els.watchersList.textContent = "";
  if (list.length === 0) {
    const empty = document.createElement("div");
    empty.className = "hint";
    empty.textContent = "No live page watchers saved yet.";
    els.watchersList.appendChild(empty);
    return list;
  }
  for (const w of list) {
    if (!w || typeof w !== "object") continue;
    const isEnabled = Boolean(w.enabled);
    const row = document.createElement("div");
    row.className = `watcher-row${isEnabled ? "" : " watcher-disabled"}`;

    const chk = document.createElement("input");
    chk.type = "checkbox";
    chk.className = "watcher-toggle";
    chk.checked = isEnabled;
    chk.title = isEnabled ? "Pause watcher" : "Enable watcher";
    chk.setAttribute("aria-label", `${isEnabled ? "Pause" : "Enable"} watcher ${w.name || w.id || "rule"}`);
    chk.addEventListener("change", () => onToggle?.(w.id, chk.checked));

    const main = document.createElement("div");
    main.className = "watcher-main";

    const head = document.createElement("div");
    head.className = "watcher-head";

    const nameEl = document.createElement("span");
    nameEl.className = "watcher-name";
    nameEl.textContent = String(w.name || w.id || "Watcher");

    const kindBadge = document.createElement("span");
    kindBadge.className = "watcher-kind-badge";
    kindBadge.textContent = WATCHER_KIND_LABELS[w.kind] || String(w.kind || "DOM");

    const statusBadge = document.createElement("span");
    statusBadge.className = `watcher-status-badge ${isEnabled ? "is-active" : "is-paused"}`;
    statusBadge.textContent = isEnabled ? "Active" : "Paused";

    head.append(nameEl, kindBadge, statusBadge);

    const meta = document.createElement("div");
    meta.className = "watcher-meta";
    const fireCount = Math.max(0, Math.floor(Number(w.fireCount || 0)));
    const parts = [String(w.urlPattern || "")].filter(Boolean);
    if (w.selector) parts.push(String(w.selector).slice(0, 48));
    if (w.textContains) parts.push(`"${String(w.textContains).slice(0, 36)}"`);
    parts.push(w.action === "run_prompt" ? "Run prompt" : "Notify");
    parts.push(`${fireCount} fire${fireCount === 1 ? "" : "s"}`);
    if (w.lastTriggeredAt) parts.push(`Last ${formatRelativeTime(w.lastTriggeredAt)}`);
    meta.textContent = parts.join(" · ");

    main.append(head, meta);

    const actions = document.createElement("div");
    actions.className = "watcher-actions";
    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "history-del watcher-del";
    delBtn.textContent = "×";
    delBtn.title = "Delete watcher";
    delBtn.setAttribute("aria-label", `Delete watcher ${w.name || w.id || "rule"}`);
    delBtn.addEventListener("click", () => onDelete?.(w.id));
    actions.appendChild(delBtn);

    row.append(chk, main, actions);
    els.watchersList.appendChild(row);
  }
  return list;
}

export function updateActiveTab(
  els,
  tab,
  { isTurnRunning, anyTabAttached = false, recordingActive = false, onPickStarter }
) {
  const keepStopVisible = Boolean(isTurnRunning || anyTabAttached || recordingActive);
  if (!tab) {
    els.activeTabLabel.textContent = "No active tab";
    els.attachBtn.classList.add("hidden");
    els.attachBtn.classList.remove("attached");
    els.stopBtn.classList.toggle("hidden", !keepStopVisible);
    renderWelcomeStarters(els, "", { onPickStarter });
    return false;
  }
  const url = String(tab.url || "");
  const isWebTab = /^https?:\/\//i.test(url);
  renderWelcomeStarters(els, url, { onPickStarter });

  if (!isWebTab) {
    let schemeLabel = "Chrome page";
    try {
      const parsed = new URL(url);
      schemeLabel = parsed.protocol === "chrome:" ? `chrome://${parsed.host || "page"}` : parsed.protocol;
    } catch {}
    els.activeTabLabel.textContent = `${schemeLabel} · switch to a website tab`;
    els.attachBtn.classList.add("hidden");
    els.attachBtn.classList.remove("attached");
    els.stopBtn.classList.toggle("hidden", !keepStopVisible);
    return false;
  }
  let host = "";
  try {
    host = new URL(url).hostname.replace(/^www\./, "");
  } catch {}
  const attached = Boolean(tab.attached);
  els.activeTabLabel.textContent = host ? `${host} · ${tab.title}` : tab.title || url;
  els.attachBtn.classList.remove("hidden");
  els.attachBtn.textContent = attached ? "Detach Debugger" : "Attach Debugger";
  els.attachBtn.classList.toggle("attached", attached);
  els.stopBtn.classList.toggle("hidden", !keepStopVisible && !attached);
  return attached;
}

/**
 * Fill the model picker. `preferred` is the model the user picked last time (C5): it is selected
 * whenever it is in the list, so a reopened panel or a restarted worker keeps the choice instead of
 * falling back to the first model. Returns the selected id and whether the preferred one is missing
 * from the Hub's list.
 */
const AUTO_MODEL_OPTION = {
  id: "auto",
  label: "Auto (Fast Q&A · Deep Actions)",
};

export function populateModels(els, models, preferred = null) {
  const prev = els.modelSelect.value;
  els.modelSelect.textContent = "";
  const fromHub = Array.isArray(models) && models.length > 0;
  const list = fromHub
    ? [...models]
    : [
        { id: "gemini-4-neon-low", label: "Gemini 4 Neon (Low)" },
        { id: "gemini-4-neon-medium", label: "Gemini 4 Neon (Medium)" },
        { id: "gemini-4-neon-high", label: "Gemini 4 Neon (High)" },
        { id: "gemini-4-hydrogen-low", label: "Gemini 4 Hydrogen (Low)" },
      ];
  if (!list.some((m) => String(m?.id || "").toLowerCase() === "auto")) {
    list.push(AUTO_MODEL_OPTION);
  }
  if (!fromHub && preferred && !list.some((m) => m.id === preferred)) {
    // No list from the Hub yet: keep showing the remembered choice rather than a default
    list.unshift({ id: preferred, label: preferred });
  }
  for (const m of list) {
    const opt = document.createElement("option");
    opt.value = m.id;
    const isAuto = String(m.id || "").toLowerCase() === "auto";
    opt.textContent = isAuto ? "Auto · Adaptive" : formatShortModelLabel(m.id, m.label);
    opt.title = m.label || m.id;
    els.modelSelect.appendChild(opt);
  }
  if (preferred && list.some((m) => m.id === preferred)) {
    els.modelSelect.value = preferred;
  } else if (prev && list.some((m) => m.id === prev)) {
    els.modelSelect.value = prev;
  }
  return {
    selected: els.modelSelect.value || null,
    missing: Boolean(preferred) && !list.some((m) => m.id === preferred),
  };
}

export function setModeUI(els, mode) {
  if (!mode) return;
  els.modeSelect.value = mode;
  els.settingsModeSelect.value = mode;
  if (els.modeCards) {
    for (const card of els.modeCards.querySelectorAll(".mode-card")) {
      const isAct = card.dataset.mode === mode;
      card.classList.toggle("active", isAct);
      card.setAttribute("aria-checked", String(isAct));
      card.setAttribute("tabindex", isAct ? "0" : "-1");
    }
  }
  // The Terminal sessions hint compares with the side-panel mode
  refreshTerminalModeHint(els);
}

/** W5_MODES: the Terminal sessions select ("inherit" = same as side panel) and its hint. */
export function setTerminalModeUI(els, choice) {
  if (!els.terminalModeSelect || !isTerminalChoice(choice)) return;
  els.terminalModeSelect.value = choice;
  refreshTerminalModeHint(els);
}

function refreshTerminalModeHint(els) {
  if (!els.terminalModeHint || !els.terminalModeSelect) return;
  els.terminalModeHint.textContent = terminalModeHint(els.terminalModeSelect.value, els.settingsModeSelect?.value);
}

export function hydratePolicy(els, pol, { onRevokeHost, onRevokeToolHost } = {}) {
  if (!pol) return;
  if (pol.mode) setModeUI(els, pol.mode);
  // null (or a Hub that does not know terminal sessions yet) = same as side panel
  setTerminalModeUI(els, terminalChoiceOf(pol));
  if (els.evalJsToggle) els.evalJsToggle.checked = Boolean(pol.allow_evaluate_js);
  if (els.deniedDomainsInput && Array.isArray(pol.denied_domains)) {
    els.deniedDomainsInput.value = pol.denied_domains.join("\n");
  }
  if (els.sensitiveDomainsInput && Array.isArray(pol.sensitive_domains)) {
    els.sensitiveDomainsInput.value = pol.sensitive_domains.join("\n");
  }
  if (els.allowedDomainsInput && Array.isArray(pol.allowed_domains)) {
    els.allowedDomainsInput.value = pol.allowed_domains.join("\n");
  }
  if (els.localNetworkAllowlistInput && Array.isArray(pol.local_network_allowlist)) {
    els.localNetworkAllowlistInput.value = pol.local_network_allowlist.join("\n");
  }
  if (els.sessionGrantsRow) {
    els.sessionGrantsRow.textContent = "";
    const hostGrants = Array.isArray(pol.session_allowed_hosts) ? pol.session_allowed_hosts : [];
    const toolHostGrants = Array.isArray(pol.session_allowed_tool_hosts) ? pol.session_allowed_tool_hosts : [];
    if (hostGrants.length === 0 && toolHostGrants.length === 0) {
      els.sessionGrantsRow.classList.add("hidden");
    } else {
      els.sessionGrantsRow.classList.remove("hidden");
      const lbl = document.createElement("span");
      lbl.className = "site-grant-label";
      lbl.textContent = "Session grants:";
      els.sessionGrantsRow.appendChild(lbl);
      for (const rawHost of hostGrants.slice(0, 12)) {
        const host = String(rawHost || "").trim();
        if (!host) continue;
        const chip = document.createElement("span");
        chip.className = "site-grant-chip";
        const textSpan = document.createElement("span");
        textSpan.textContent = host;
        chip.appendChild(textSpan);
        const revokeBtn = document.createElement("button");
        revokeBtn.type = "button";
        revokeBtn.className = "site-grant-revoke";
        revokeBtn.textContent = "×";
        revokeBtn.title = `Revoke grant for ${host}`;
        revokeBtn.setAttribute("aria-label", `Revoke session grant for ${host}`);
        revokeBtn.addEventListener("click", () => onRevokeHost?.(host));
        chip.appendChild(revokeBtn);
        els.sessionGrantsRow.appendChild(chip);
      }
      for (const entry of toolHostGrants.slice(0, 12)) {
        let tool = "";
        let host = "";
        if (entry && typeof entry === "object") {
          tool = String(entry.tool || "").trim();
          host = String(entry.host || "").trim();
        } else if (typeof entry === "string" && entry.includes("@")) {
          const idx = entry.indexOf("@");
          tool = entry.slice(0, idx).trim();
          host = entry.slice(idx + 1).trim();
        }
        if (!tool || !host) continue;
        const chip = document.createElement("span");
        chip.className = "site-grant-chip site-grant-tool-chip";
        chip.title = `${tool} on ${host}`;
        const textSpan = document.createElement("span");
        textSpan.textContent = `${formatShortToolLabel(tool)} · ${host}`;
        chip.appendChild(textSpan);
        const revokeBtn = document.createElement("button");
        revokeBtn.type = "button";
        revokeBtn.className = "site-grant-revoke";
        revokeBtn.textContent = "×";
        revokeBtn.title = `Revoke ${tool} on ${host}`;
        revokeBtn.setAttribute("aria-label", `Revoke ${tool} on ${host}`);
        revokeBtn.addEventListener("click", () => onRevokeToolHost?.(tool, host));
        chip.appendChild(revokeBtn);
        els.sessionGrantsRow.appendChild(chip);
      }
    }
  }
}

// Long page/agent text is cut with an ellipsis, never dropped (H1).
function clipCardText(text, max) {
  const s = String(text == null ? "" : text).replace(/\s+/g, " ").trim();
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

function normForMatch(text) {
  return String(text || "")
    .toLowerCase()
    .replace(/[^\p{L}\p{N}$€£¥%]+/gu, " ")
    .trim();
}

// What the action does, built only from facts the extension read from the page (never agent text).
function pageActionSummary(tool, args, targets) {
  const t = targets[0] || {};
  // Prefer what the user can see on screen (visible text / button value) over the accessible name (M4).
  const what = `${t.role || t.tag || "element"} "${clipCardText(t.text || t.value || t.name || "", 60)}"`;
  switch (tool) {
    case "browser_click_ref":
    case "browser_click_at":
      return `Click ${what}`;
    case "browser_type_text":
      return `Type into ${what}${args.submit ? " and press Enter" : ""}`;
    case "browser_select_option":
      return `Choose an option in ${what}`;
    case "browser_press_key":
      return `Press ${clipCardText(args.key || "a key", 30)} in ${what}`;
    case "browser_form_input":
      return targets.length > 1 ? `Fill ${targets.length} fields, starting with ${what}` : `Fill ${what}`;
    default:
      return `${tool} on ${what}`;
  }
}

function targetFactRows(t, index) {
  const rows = [];
  const suffix = index ? ` ${index}` : "";
  rows.push([`Element${suffix}`, `${t.role || t.tag || "element"}${t.frame === "iframe" ? " (inside a frame)" : ""}`]);
  const name = clipCardText(t.name, 160);
  rows.push(["Name", name ? `"${name}"` : "(none)"]);
  const shows = clipCardText(t.text || t.value, 200);
  if (shows && shows !== name) rows.push(["Shows on screen", `"${shows}"`]);
  const aria = clipCardText(t.aria_label, 160);
  if (aria && aria !== name) rows.push(["aria-label", `"${aria}"`]);
  if (t.href) rows.push(["Link", clipCardText(t.href, 200)]);
  if (t.form_action) rows.push(["Form sends to", clipCardText(t.form_action, 200)]);
  return rows;
}

// M13: the text that will be typed / the values that will be set. The Hub sends them in clear and
// masks only real secrets (password fields, credential-looking values), always with their length.
function inputPreviewTitle(tool, rows) {
  if (tool === "browser_form_input") return `Values it will set (${rows.length} field${rows.length === 1 ? "" : "s"}):`;
  if (tool === "browser_handle_dialog") return "Text it will enter in the dialog:";
  const p = rows[0] || {};
  const extras = [p.clear_first ? "after clearing the field" : "", p.submit ? "then press Enter" : ""].filter(Boolean);
  return `Text it will type${extras.length ? ` (${extras.join(", ")})` : ""}:`;
}

function inputPreviewRowText(p, withField) {
  const field = withField && p.field ? `${clipCardText(p.field, 80)}: ` : "";
  const n = Math.max(0, Number(p.chars) || 0);
  const count = `${n} character${n === 1 ? "" : "s"}`;
  if (p.hidden) {
    return `${field}${"•".repeat(Math.min(Math.max(n, 1), 12))} (${count}, hidden: ${clipCardText(p.why || "secret", 60)})`;
  }
  const more = Number(p.more_chars) > 0 ? ` …and ${Number(p.more_chars)} more characters` : "";
  return `${field}"${String(p.value ?? "")}"${more}${n === 0 ? " (empty)" : ""}`;
}

function escapeRegex(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function factMatchesClaim(claim, fact) {
  if (!claim || !fact) return false;
  if (fact === claim) return true;
  if (fact.includes(claim)) {
    if (claim.length >= 4) return true;
    return new RegExp(`(?:^|[^a-z0-9])${escapeRegex(claim)}(?:$|[^a-z0-9])`).test(fact);
  }
  // Never let short (<4 char) page labels like "ok", "go", or "x" suppress spoofing warnings
  // via substring matching inside a longer unrelated agent claim; require >=4 chars + word boundary.
  if (fact.length < 4) return false;
  if (!claim.includes(fact)) return false;
  return new RegExp(`(?:^|[^a-z0-9])${escapeRegex(fact)}(?:$|[^a-z0-9])`).test(claim);
}

// True when the agent's claimed label appears nowhere in what the page says about the element.
function agentLabelMismatch(refLabel, targets) {
  const claim = normForMatch(refLabel);
  if (!claim || targets.length !== 1) return false;
  const t = targets[0];
  const facts = [t.name, t.text, t.value, t.aria_label, t.title].map(normForMatch).filter(Boolean);
  if (!facts.length) return true;
  return !facts.some((f) => factMatchesClaim(claim, f));
}

// A span with a class and text. Approval cards are built from elements only (no text nodes), so the
// card's textContent stays exactly the same sentence the tests and the live checks read.
function cardSpan(className, text) {
  const el = document.createElement("span");
  if (className) el.className = className;
  el.textContent = text;
  return el;
}

export function syncApprovalTrayBar(els, approvalCards) {
  if (!els?.approvalTrayBar) return;
  const n = approvalCards?.size || 0;
  els.approvalTrayBar.classList.toggle("hidden", n < 2);
  if (els.approvalTrayCount) {
    els.approvalTrayCount.textContent = `${n} pending approvals`;
  }
}

export function renderApprovalCard(
  els,
  approvalCards,
  req,
  { onDecision, onLocate, criticalCooldownMs = 1000, awaitResolution = false, expireGraceMs = 3000 } = {}
) {
  if (approvalCards.has(req.approval_id)) {
    approvalCards.get(req.approval_id)?._reEnable?.();
    return;
  }
  els.approvalTray.classList.remove("hidden");

  const rawRisk = String(req.risk_level || "high").toLowerCase();
  const riskClass = rawRisk === "critical" ? "risk-critical" : rawRisk === "high" ? "risk-high" : "risk-medium";
  const card = document.createElement("div");
  card.className = `approval-card ${riskClass}`;

  let countdownTimer = null;
  let cooldownTimer = null;
  let expireGraceTimer = null;
  let isExpired = false;
  let isSending = false;
  let inCriticalCooldown = false;
  const allDecisionButtons = [];
  const approveButtons = [];

  const disableAllDecisionButtons = () => {
    for (const btn of allDecisionButtons) {
      btn.disabled = true;
    }
  };

  const markExpired = (countdownEl) => {
    if (isExpired) return;
    isExpired = true;
    if (countdownEl) countdownEl.textContent = "Expired";
    card.classList.add("approval-expired");
    card.setAttribute("data-expired", "1");
    disableAllDecisionButtons();
  };

  const cleanup = () => {
    if (countdownTimer != null) {
      clearInterval(countdownTimer);
      countdownTimer = null;
    }
    if (cooldownTimer != null) {
      clearTimeout(cooldownTimer);
      cooldownTimer = null;
    }
    if (expireGraceTimer != null) {
      clearTimeout(expireGraceTimer);
      expireGraceTimer = null;
    }
  };
  card._cleanup = cleanup;

  const header = document.createElement("div");
  header.className = "approval-header";
  const badge = document.createElement("span");
  badge.className = "approval-badge";
  badge.textContent = rawRisk === "critical" ? "Critical" : rawRisk === "high" ? "Confirm" : "Review";
  header.appendChild(badge);

  const expiresAtMs = Number(req.expires_at_ms || 0);
  const timeoutSec = Number(req.timeout_seconds || 0);
  const deadlineMs =
    Number.isFinite(expiresAtMs) && expiresAtMs > 0
      ? expiresAtMs
      : Number.isFinite(timeoutSec) && timeoutSec > 0
        ? Date.now() + timeoutSec * 1000
        : 0;
  let countdownEl = null;
  if (deadlineMs > 0) {
    countdownEl = document.createElement("span");
    countdownEl.className = "approval-countdown";
    const renderRemaining = () => {
      const diffMs = deadlineMs - Date.now();
      const rem = Math.max(0, Math.ceil(diffMs / 1000));
      const m = Math.floor(rem / 60);
      const s = String(rem % 60).padStart(2, "0");
      countdownEl.textContent = rem > 0 ? `Expires in ${m}:${s}` : "Expiring...";
      if (rem <= 0) {
        if (countdownTimer != null) {
          clearInterval(countdownTimer);
          countdownTimer = null;
        }
        const graceDelay = Math.max(0, Number(expireGraceMs) + diffMs);
        if (graceDelay <= 0) {
          markExpired(countdownEl);
        } else if (expireGraceTimer == null) {
          expireGraceTimer = setTimeout(() => {
            expireGraceTimer = null;
            markExpired(countdownEl);
          }, graceDelay);
          expireGraceTimer?.unref?.();
        }
      }
    };
    renderRemaining();
    if (deadlineMs > Date.now()) {
      countdownTimer = setInterval(renderRemaining, 1000);
      countdownTimer?.unref?.();
    }
    header.appendChild(countdownEl);
  }

  // ALWAYS render the real tool name & host prominently — never let untrusted action_summary replace it
  const title = document.createElement("div");
  title.className = "approval-title";
  const hostLabel = req.host || "active-tab";
  // Same text as before ("Allow <tool> on <host>?"), with the tool name in mono and the host in bold.
  title.append(
    cardSpan("", "Allow "),
    cardSpan("approval-tool", req.tool || "browser action"),
    cardSpan("", " on "),
    cardSpan("approval-host", hostLabel),
    cardSpan("", "?")
  );

  // H1: the summary and the "From the page" facts come only from what the extension read on the
  // page about the exact target element. The agent's own words are shown separately, labelled.
  const targets = Array.isArray(req.targets) ? req.targets.filter((t) => t && typeof t === "object") : [];
  const reqArgs = req.args || {};
  const summaryText = targets.length
    ? pageActionSummary(req.tool || "", reqArgs, targets)
    : formatStepLabel(req.tool || "", { ...reqArgs, action_summary: "", ref_label: "" });
  const summaryEl = document.createElement("div");
  summaryEl.className = "approval-summary";
  summaryEl.textContent = summaryText;

  let inputEl = null;
  const inputRows = Array.isArray(req.input_preview) ? req.input_preview.filter((p) => p && typeof p === "object") : [];
  if (inputRows.length) {
    inputEl = document.createElement("div");
    inputEl.className = "approval-input";
    const inputTitle = document.createElement("div");
    inputTitle.className = "approval-input-title";
    inputTitle.textContent = inputPreviewTitle(req.tool || "", inputRows);
    inputEl.appendChild(inputTitle);
    const withField = inputRows.length > 1 || req.tool === "browser_form_input";
    for (const p of inputRows.slice(0, 30)) {
      const row = document.createElement("div");
      row.className = p.hidden ? "approval-input-row approval-input-hidden" : "approval-input-row";
      row.textContent = inputPreviewRowText(p, withField);
      inputEl.appendChild(row);
    }
  }

  let factsEl = null;
  if (targets.length) {
    factsEl = document.createElement("div");
    factsEl.className = "approval-facts";
    const factsTitle = document.createElement("div");
    factsTitle.className = "approval-facts-title";
    factsTitle.textContent = "From the page (read by the extension, not the agent):";
    factsEl.appendChild(factsTitle);
    const shown = targets.slice(0, 5);
    shown.forEach((t, i) => {
      for (const [label, value] of targetFactRows(t, targets.length > 1 ? i + 1 : 0)) {
        // Label = the extension's words; value = text read from the page (styled apart, mono on a tint).
        const row = document.createElement("div");
        row.className = "approval-fact";
        row.append(cardSpan("approval-fact-label", `${label}: `), cardSpan("approval-fact-value", value));
        factsEl.appendChild(row);
      }
    });
    if (targets.length > shown.length) {
      const more = document.createElement("div");
      more.className = "approval-fact";
      more.textContent = `…and ${targets.length - shown.length} more`;
      factsEl.appendChild(more);
    }
    const pageRow = document.createElement("div");
    pageRow.className = "approval-fact";
    pageRow.append(
      cardSpan("approval-fact-label", "Page: "),
      cardSpan("approval-fact-value", clipCardText(req.host || "active tab", 120))
    );
    factsEl.appendChild(pageRow);
  }

  let mismatchEl = null;
  if (targets.length && agentLabelMismatch(reqArgs.ref_label, targets)) {
    mismatchEl = document.createElement("div");
    mismatchEl.className = "approval-mismatch";
    mismatchEl.textContent = `Warning: the agent called this "${clipCardText(reqArgs.ref_label, 80)}", but the page element above does not say that.`;
  }

  let agentEl = null;
  const agentWords = clipCardText(req.agent_summary || reqArgs.action_summary || "", 300);
  const agentLabel = clipCardText(reqArgs.ref_label || "", 120);
  if (agentWords || agentLabel) {
    agentEl = document.createElement("div");
    agentEl.className = "approval-agent-words";
    const parts = [];
    if (agentWords) parts.push(`"${agentWords}"`);
    if (agentLabel) parts.push(`label it gave: "${agentLabel}"`);
    agentEl.append(
      cardSpan("approval-agent-label", "Agent's words (not checked): "),
      cardSpan("approval-agent-text", parts.join(" · "))
    );
  }

  const taintSummary = String(req.taint_summary || "").trim();
  let taintEl = null;
  if (taintSummary) {
    taintEl = document.createElement("div");
    taintEl.className = "approval-taint";
    taintEl.textContent = `Context: ${taintSummary}`;
  }

  const meta = document.createElement("div");
  meta.className = "approval-meta";
  const reasonText = clipCardText(req.reason || "", 300);
  if (reasonText) meta.append(cardSpan("approval-reason-label", "Why: "), cardSpan("approval-reason", reasonText));

  const details = document.createElement("details");
  details.className = "approval-details";
  const argsSummary = document.createElement("summary");
  argsSummary.textContent = "Inspect arguments";
  const argsPre = document.createElement("div");
  argsPre.className = "approval-args";
  argsPre.textContent = JSON.stringify(req.args || {}, null, 2);
  details.append(argsSummary, argsPre);

  // Sticky action bar. Deny comes first (left, first in Tab order, solid); Allow is second (outline,
  // check icon). Neither button takes focus on its own. "Allow <host>" is a quiet text button below.
  const actions = document.createElement("div");
  actions.className = "approval-actions";
  const mainRow = document.createElement("div");
  mainRow.className = "approval-actions-main";
  actions.appendChild(mainRow);

  const reEnableCard = () => {
    isSending = false;
    card.classList.remove("approval-sending");
    card.removeAttribute("data-sending");
    for (const btn of allDecisionButtons) {
      if (typeof btn._origLabel === "string") {
        btn.textContent = btn._origLabel;
      }
      if (isExpired) {
        btn.disabled = true;
      } else if (inCriticalCooldown && approveButtons.includes(btn)) {
        btn.disabled = true;
      } else {
        btn.disabled = false;
      }
    }
  };

  function decide(decision, ev, clickedBtn = null) {
    if (ev && ev.isTrusted === false) return;
    if (isExpired || isSending) return;
    const res = onDecision?.(req.approval_id, decision, req.host, req.tool);
    if (awaitResolution || res?.pending === true) {
      isSending = true;
      card.classList.add("approval-sending");
      card.setAttribute("data-sending", "1");
      for (const btn of allDecisionButtons) {
        if (typeof btn._origLabel !== "string") btn._origLabel = btn.textContent;
        btn.disabled = true;
      }
      const targetBtn = clickedBtn || (decision === "deny" ? deny : approveOnce);
      if (targetBtn) {
        targetBtn.textContent = "Sending...";
      }
      return;
    }
    cleanup();
    card.remove();
    approvalCards.delete(req.approval_id);
    syncApprovalTrayBar(els, approvalCards);
    if (approvalCards.size === 0) {
      els.approvalTray.classList.add("hidden");
    }
  }
  card._deny = () => decide("deny", null, deny);
  card._reEnable = reEnableCard;
  card._isSending = () => isSending;
  card._req = req;

  const approveOnce = document.createElement("button");
  approveOnce.type = "button";
  approveOnce.className = "btn-allow";
  approveOnce.textContent = "Allow";
  approveOnce._origLabel = "Allow";
  approveOnce.addEventListener("click", (ev) => {
    if (approveOnce.disabled) return;
    decide("approve_once", ev, approveOnce);
  });
  approveButtons.push(approveOnce);
  allDecisionButtons.push(approveOnce);

  const deny = document.createElement("button");
  deny.type = "button";
  deny.className = "btn-deny";
  deny.textContent = "Deny";
  deny._origLabel = "Deny";
  deny.addEventListener("click", (ev) => {
    if (deny.disabled) return;
    decide("deny", ev, deny);
  });
  allDecisionButtons.push(deny);

  mainRow.append(deny, approveOnce);

  const isSensitive = Boolean(req.is_sensitive || /sensitive domain/i.test(String(req.reason || "")));
  const isHighRiskBlocked =
    rawRisk === "critical" ||
    HIGH_RISK_NO_GRANT_TOOLS.has(String(req.tool || "")) ||
    req.allow_domain_session_eligible === false ||
    req.session_grant_eligible === false;

  const allowHostEligible = Boolean(
    req.host &&
      !isSensitive &&
      !isHighRiskBlocked &&
      req.session_grant_eligible !== false &&
      req.allow_domain_session_eligible !== false
  );
  const allowToolHostEligible = Boolean(
    req.host &&
      req.tool &&
      req.session_grant_eligible !== false &&
      req.allow_tool_host_session_eligible !== false &&
      !isSensitive &&
      !isHighRiskBlocked
  );
  const canLocate =
    typeof onLocate === "function" && (targets.length > 0 || req.tab_id != null || Boolean(reqArgs.ref_id));

  // Only offer "Allow <host>" / "Allow <tool> on <host>" when eligible (never for sensitive domains,
  // file/image uploads, or evaluate_js). Never offer one-click global Hands-free escalation (Security M4).
  if (allowHostEligible || allowToolHostEligible || canLocate) {
    const siteRow = document.createElement("div");
    siteRow.className = "approval-actions-site";
    if (allowHostEligible || allowToolHostEligible) {
      const grantGroup = document.createElement("div");
      grantGroup.className = "approval-grant-group";
      if (allowHostEligible) {
        const allowSite = document.createElement("button");
        allowSite.type = "button";
        allowSite.className = "btn-allow-site";
        allowSite.textContent = `Allow ${req.host || "site"}`;
        allowSite._origLabel = allowSite.textContent;
        allowSite.addEventListener("click", (ev) => {
          if (allowSite.disabled) return;
          decide("allow_domain_session", ev, allowSite);
        });
        approveButtons.push(allowSite);
        allDecisionButtons.push(allowSite);
        grantGroup.append(allowSite);
      }
      if (allowToolHostEligible) {
        const allowToolHost = document.createElement("button");
        allowToolHost.type = "button";
        allowToolHost.className = "btn-allow-tool-host";
        allowToolHost.textContent = `Allow ${formatShortToolLabel(req.tool)} on ${req.host}`;
        allowToolHost._origLabel = allowToolHost.textContent;
        allowToolHost.addEventListener("click", (ev) => {
          if (allowToolHost.disabled) return;
          decide("approve_tool_host_session", ev, allowToolHost);
        });
        approveButtons.push(allowToolHost);
        allDecisionButtons.push(allowToolHost);
        grantGroup.append(allowToolHost);
      }
      grantGroup.append(cardSpan("approval-site-note", "for this session"));
      siteRow.appendChild(grantGroup);
    }
    if (canLocate) {
      const locateBtn = document.createElement("button");
      locateBtn.type = "button";
      locateBtn.className = "btn-locate-target";
      locateBtn.textContent = "Locate on page";
      locateBtn.title = "Highlight target element on the browser tab";
      locateBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        onLocate(req);
      });
      siteRow.append(locateBtn);
    }
    actions.appendChild(siteRow);
  }

  // Anti-click-fatigue / anti-double-click cooldown on CRITICAL risk approvals:
  // disable ALL approve buttons during the 1s safety delay.
  if (rawRisk === "critical" && Number(criticalCooldownMs) > 0) {
    inCriticalCooldown = true;
    for (const btn of approveButtons) {
      btn.disabled = true;
      btn.setAttribute("data-cooldown", "1");
      btn.title = "Brief 1s safety delay before allowing critical action";
    }
    cooldownTimer = setTimeout(() => {
      cooldownTimer = null;
      inCriticalCooldown = false;
      for (const btn of approveButtons) {
        if (!isExpired && !isSending) {
          btn.disabled = false;
        }
        btn.removeAttribute("data-cooldown");
        btn.title = "";
      }
    }, Number(criticalCooldownMs));
    cooldownTimer?.unref?.();
  }

  if (isExpired) {
    disableAllDecisionButtons();
  }

  // Reading order: what it does (page facts), a label mismatch warning right under it (so it is never
  // below the sticky buttons), why it asks, the exact text, the element facts, the context warning, the
  // agent's own (unchecked) words, then the raw arguments and the actions.
  card.append(
    ...[header, title, summaryEl, mismatchEl, meta, inputEl, factsEl, taintEl, agentEl, details, actions].filter(Boolean)
  );
  els.approvalTray.appendChild(card);
  approvalCards.set(req.approval_id, card);
  syncApprovalTrayBar(els, approvalCards);
}

export function renderDiagnosticsOffline(
  els,
  message = "Local Hub is disconnected. Start the Local Hub to view live diagnostics and audit logs."
) {
  const msg = String(message || "Local Hub is disconnected.");
  if (els.diagSummary) {
    els.diagSummary.textContent = "";
    for (const lbl of ["Turns", "Errors / Blocks", "p95 Latency"]) {
      const box = document.createElement("div");
      box.className = "diag-stat";
      const v = document.createElement("span");
      v.className = "diag-stat-val";
      v.textContent = "—";
      const l = document.createElement("span");
      l.className = "diag-stat-lbl";
      l.textContent = lbl;
      box.append(v, l);
      els.diagSummary.appendChild(box);
    }
  }
  for (const listEl of [els.diagIssuesList, els.diagTurnsList, els.auditList]) {
    if (!listEl) continue;
    listEl.textContent = "";
    const hint = document.createElement("div");
    hint.className = "hint";
    hint.textContent = msg;
    listEl.appendChild(hint);
  }
}

export function renderDiagnostics(els, diag) {
  if (!diag) return null;
  const sum = diag.summary || {};

  els.diagSummary.textContent = "";
  const stats = [
    { lbl: "Turns", val: String(sum.total_turns ?? 0), bad: false },
    { lbl: "Errors / Blocks", val: String(sum.total_issues ?? 0), bad: (sum.total_issues || 0) > 0 },
    {
      lbl: "p95 Latency",
      val: sum.p95_turn_ms ? `${(sum.p95_turn_ms / 1000).toFixed(1)}s` : "—",
      bad: (sum.p95_turn_ms || 0) >= 20000,
    },
  ];
  for (const s of stats) {
    const box = document.createElement("div");
    box.className = "diag-stat";
    const v = document.createElement("span");
    v.className = `diag-stat-val${s.bad ? " has-issues" : ""}`;
    v.textContent = s.val;
    const l = document.createElement("span");
    l.className = "diag-stat-lbl";
    l.textContent = s.lbl;
    box.append(v, l);
    els.diagSummary.appendChild(box);
  }

  els.diagIssuesList.textContent = "";
  const issues = Array.isArray(diag.recent_issues) ? diag.recent_issues : [];
  if (issues.length === 0) {
    const okEl = document.createElement("div");
    okEl.className = "hint";
    okEl.textContent = "Zero errors or blocks detected.";
    els.diagIssuesList.appendChild(okEl);
  } else {
    for (const iss of issues.slice(0, 20)) {
      const row = document.createElement("div");
      row.className = `audit-row ${iss.severity === "error" ? "fail" : "warn"}`;

      const top = document.createElement("div");
      top.className = "audit-row-top";
      const left = document.createElement("span");
      left.textContent = `[${iss.category || "ERROR"}] ${iss.tool || ""}`;
      const ts = document.createElement("span");
      ts.textContent = iss.ts ? new Date(iss.ts).toLocaleTimeString() : "";
      top.append(left, ts);

      const detail = document.createElement("div");
      detail.className = "hint";
      detail.textContent = String(iss.message || "").slice(0, 200);

      row.append(top, detail);
      if (iss.hint) {
        const hintEl = document.createElement("div");
        hintEl.className = "diag-hint";
        hintEl.textContent = `Fix: ${iss.hint}`;
        row.appendChild(hintEl);
      }
      els.diagIssuesList.appendChild(row);
    }
  }

  els.diagTurnsList.textContent = "";
  const turns = Array.isArray(diag.recent_turns) ? diag.recent_turns : [];
  if (turns.length === 0) {
    const empty = document.createElement("div");
    empty.className = "hint";
    empty.textContent = sum.log_dir
      ? `No sessions yet. Logs save to ${sum.log_dir}`
      : "No sessions recorded yet.";
    els.diagTurnsList.appendChild(empty);
  } else {
    for (const t of turns.slice(0, 12)) {
      const hasErr = (t.error_count || 0) > 0 || t.status === "ERROR";
      const row = document.createElement("div");
      row.className = `audit-row ${hasErr ? "fail" : "ok"}`;

      const top = document.createElement("div");
      top.className = "audit-row-top";
      const left = document.createElement("span");
      left.textContent = `${t.model || "?"} · ${((t.wall_ms || 0) / 1000).toFixed(1)}s`;
      const right = document.createElement("span");
      right.textContent = `${t.tool_calls || 0} tools · ${t.error_count || 0} err`;
      top.append(left, right);

      const sub = document.createElement("div");
      sub.className = "hint";
      sub.textContent = `${t.host || "browser"} · ${t.prompt_preview || ""}`;

      row.append(top, sub);
      if (Array.isArray(t.anomalies) && t.anomalies.length > 0) {
        const anom = document.createElement("div");
        anom.className = "diag-anom";
        anom.textContent = t.anomalies.join(" · ");
        row.appendChild(anom);
      }
      els.diagTurnsList.appendChild(row);
    }
  }
  return diag;
}

export function renderAuditEntries(els, entries) {
  els.auditList.textContent = "";
  const list = Array.isArray(entries) ? [...entries].reverse() : [];
  if (list.length === 0) {
    const empty = document.createElement("div");
    empty.className = "hint";
    empty.textContent = "No browser actions recorded yet.";
    els.auditList.appendChild(empty);
    return;
  }
  for (const e of list) {
    const row = document.createElement("div");
    row.className = `audit-row ${e.ok ? "ok" : "fail"}`;

    const top = document.createElement("div");
    top.className = "audit-row-top";
    const name = document.createElement("span");
    name.textContent = `${e.tool} · ${e.decision}`;
    const ts = document.createElement("span");
    ts.textContent = e.ts ? new Date(e.ts).toLocaleTimeString() : "";
    top.append(name, ts);

    const sub = document.createElement("div");
    sub.className = "hint";
    sub.textContent = `${e.origin || "local"} · ${e.duration_ms || 0}ms${
      e.detail ? ` · ${e.detail}` : ""
    }`;

    row.append(top, sub);
    els.auditList.appendChild(row);
  }
}
