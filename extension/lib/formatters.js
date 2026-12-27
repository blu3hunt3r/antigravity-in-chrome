/**
 * Human-friendly step label formatters for Claude-in-Chrome-style collapsed tool drawers.
 * Pure module — zero DOM dependencies, unit-testable in Node.
 */

function hostOf(url) {
  try {
    return new URL(String(url || "")).hostname.replace(/^www\./, "");
  } catch {
    return "";
  }
}

function basenameOf(path) {
  const s = String(path || "");
  const parts = s.split("/").filter(Boolean);
  return parts.length ? parts[parts.length - 1] : s;
}

function clip(text, max = 44) {
  const s = String(text || "").replace(/\s+/g, " ").trim();
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

export function unwrapToolCall(toolName, parameters) {
  if (toolName === "call_mcp_tool" && parameters && typeof parameters === "object" && parameters.ToolName) {
    const rawArgs = parameters.Arguments;
    return {
      name: String(parameters.ToolName),
      args: rawArgs && typeof rawArgs === "object" && !Array.isArray(rawArgs) ? rawArgs : {},
    };
  }
  return {
    name: String(toolName || "tool"),
    args: parameters && typeof parameters === "object" && !Array.isArray(parameters) ? parameters : {},
  };
}

export function formatStepLabel(toolName, parameters) {
  const { name, args } = unwrapToolCall(toolName, parameters);
  if (args.action_summary && String(args.action_summary).trim()) {
    return clip(args.action_summary, 44);
  }

  switch (name) {
    case "browser_tabs": {
      const action = String(args.action || "").trim().toLowerCase();
      if (action === "list") return "Checking open tabs";
      if (action === "active") return "Inspecting active tab";
      if (action === "open") {
        const host = hostOf(args.url);
        return host ? `Opening ${host}` : "Opening tab";
      }
      if (action === "switch") return "Switching browser tab";
      if (action === "close") return "Closing tab";
      if (action === "cleanup") return "Cleaning up agent tabs";
      if (action === "ungroup") return "Ungrouping tabs";
      return "Organizing tab group";
    }
    case "browser_list_tabs":
      return "Checking open tabs";
    case "browser_get_active_tab":
      return "Inspecting active tab";
    case "browser_navigate": {
      if (args.history) {
        return args.history === "back"
          ? "Going back"
          : args.history === "forward"
            ? "Going forward"
            : args.history === "hard_reload"
              ? "Hard reloading page"
              : "Reloading page";
      }
      const host = hostOf(args.url);
      return host ? `Opening ${host}` : "Navigating page";
    }
    case "browser_navigate_history":
      return args.action === "back"
        ? "Going back"
        : args.action === "forward"
          ? "Going forward"
          : args.action === "hard_reload"
            ? "Hard reloading page"
            : "Reloading page";
    case "browser_switch_tab":
      return "Switching browser tab";
    case "browser_close_tab":
      return "Closing tab";
    case "browser_tab_group":
      return args.action === "cleanup"
        ? "Cleaning up agent tabs"
        : args.action === "ungroup"
          ? "Ungrouping tabs"
          : "Organizing tab group";
    case "browser_read_page":
      if (args.mode === "text") return "Reading page text";
      if (args.mode === "structured") {
        return args.kind && args.kind !== "auto"
          ? `Extracting ${String(args.kind).replace(/_/g, " ")}`
          : "Extracting structured page data";
      }
      return args.scope_selector ? `Reading ${clip(args.scope_selector, 28)}` : "Reading page structure";
    case "browser_get_page_text":
      return "Reading page text";
    case "browser_find":
      if (args.mode === "text") {
        return args.query ? `Finding text "${clip(args.query, 28)}"` : "Searching page text";
      }
      return args.query ? `Finding "${clip(args.query, 30)}"` : "Searching page elements";
    case "browser_find_elements":
      return args.query ? `Finding "${clip(args.query, 30)}"` : "Searching page elements";
    case "browser_screenshot":
      return args.region ? "Zooming into page region" : "Capturing screenshot";
    case "browser_take_screenshot":
      return "Capturing screenshot";
    case "browser_zoom_screenshot":
      return "Zooming into page region";
    case "browser_click":
    case "browser_click_ref":
    case "browser_click_at":
      return args.ref_label ? `Clicking "${clip(args.ref_label, 30)}"` : "Clicking element";
    case "browser_press_and_hold":
      return args.ref_label ? `Holding "${clip(args.ref_label, 30)}"` : "Pressing and holding element";
    case "browser_hover":
      return args.ref_label ? `Hovering "${clip(args.ref_label, 30)}"` : "Hovering element";
    case "browser_drag":
      if (args.start_label && args.end_label) {
        return clip(`Dragging "${args.start_label}" to "${args.end_label}"`, 44);
      }
      if (args.start_label) return `Dragging "${clip(args.start_label, 30)}"`;
      return "Dragging element";
    case "browser_type":
    case "browser_type_text":
      return args.ref_label ? `Typing in "${clip(args.ref_label, 28)}"` : "Typing text";
    case "browser_form_input": {
      const n = Array.isArray(args.fields) ? args.fields.length : 1;
      return `Filling ${n} form field${n === 1 ? "" : "s"}`;
    }
    case "browser_batch": {
      const n = Array.isArray(args.actions) ? args.actions.length : 0;
      return n ? `Running ${n} browser action${n === 1 ? "" : "s"}` : "Running batch actions";
    }
    case "browser_press_key": {
      const mods = Array.isArray(args.modifiers) && args.modifiers.length > 0
        ? `${args.modifiers.join("+")}+`
        : "";
      return args.key ? `Pressing ${mods}${args.key}` : "Pressing key";
    }
    case "browser_select_option":
      return args.value_or_label ? `Selecting "${clip(args.value_or_label, 28)}"` : "Selecting option";
    case "browser_scroll":
      if (args.scroll_to_ref) return "Scrolling to element";
      if (args.direction) return `Scrolling ${args.direction}`;
      if (typeof args.delta_x === "number" && args.delta_x !== 0 && (!args.delta_y || Math.abs(args.delta_x) > Math.abs(args.delta_y))) {
        return args.delta_x < 0 ? "Scrolling left" : "Scrolling right";
      }
      if (typeof args.delta_y === "number") return args.delta_y < 0 ? "Scrolling up" : "Scrolling down";
      return "Scrolling page";
    case "browser_handle_dialog":
      return args.accept === false ? "Dismissing dialog" : "Accepting dialog";
    case "browser_resize_viewport":
      return args.reset ? "Resetting viewport" : `Resizing viewport`;
    case "browser_upload":
      return args.from_tab_screenshot ? "Uploading screenshot to page" : "Uploading file";
    case "browser_upload_file":
      return "Uploading file";
    case "browser_upload_image":
      return "Uploading screenshot to page";
    case "browser_inspect": {
      const target = String(args.target || "").trim().toLowerCase();
      if (target === "console") return "Reading console logs";
      if (target === "network") {
        return args.only_errors ? "Checking failed network requests" : "Inspecting network traffic";
      }
      if (target === "network_body") return "Inspecting response body";
      if (target === "downloads") {
        return args.action === "wait" ? "Waiting for download" : "Checking downloads";
      }
      return "Inspecting browser telemetry";
    }
    case "browser_read_console":
      return "Reading console logs";
    case "browser_read_network":
      return args.only_errors ? "Checking failed network requests" : "Inspecting network traffic";
    case "browser_read_network_body":
      return "Inspecting response body";
    case "browser_wait":
      if (args.network_idle) return "Waiting for network idle";
      if (args.url_contains) return `Waiting for URL "${clip(args.url_contains, 24)}"`;
      if (args.text) {
        return args.disappear ? `Waiting for "${clip(args.text, 22)}" to disappear` : `Waiting for "${clip(args.text, 26)}"`;
      }
      if (args.selector) {
        return args.disappear ? `Waiting for ${clip(args.selector, 22)} to disappear` : `Waiting for ${clip(args.selector, 28)}`;
      }
      return "Waiting for page";
    case "browser_update_plan":
      return "Updating task plan";
    case "browser_recording":
      return `Recording: ${args.action || "status"}`;
    case "browser_evaluate_js":
      return "Running page script";
    case "browser_page_tools": {
      const act = String(args.action || "").trim().toLowerCase();
      if (act === "call") {
        return args.tool_name ? `Calling page tool "${clip(args.tool_name, 24)}"` : "Calling page tool";
      }
      return "Listing page tools";
    }
    case "browser_run_script":
      return "Running sandboxed script";
    case "browser_user_context": {
      const act = String(args.action || "").trim().toLowerCase();
      if (act === "bookmarks") return "Reading bookmarks";
      if (act === "history") return "Reading browsing history";
      if (act === "sessions") return "Reading recent sessions";
      if (act === "top_sites") return "Reading top sites";
      if (act === "audit_log") return "Reading user context audit log";
      if (act === "create_bookmark") return "Creating bookmark";
      if (act === "move_bookmark") return "Moving bookmark";
      if (act === "remove_bookmark") return "Removing bookmark";
      if (act === "organize_tabs") return "Organizing browser tabs";
      if (act === "undo") return "Undoing browser change";
      return "Managing browser context";
    }
    case "browser_get_selection":
      return "Reading selected text";
    case "browser_downloads":
      return args.action === "wait" ? "Waiting for download" : "Checking downloads";
    case "browser_find_text":
      return args.query ? `Finding text "${clip(args.query, 28)}"` : "Searching page text";
    case "browser_emulate":
      return args.reset ? "Resetting emulation" : "Emulating browser environment";
    case "browser_extract_structured":
      return args.kind && args.kind !== "auto"
        ? `Extracting ${String(args.kind).replace(/_/g, " ")}`
        : "Extracting structured page data";
    case "browser_clipboard":
      return args.action === "write"
        ? "Saving to agent clipboard"
        : args.action === "clear"
          ? "Clearing agent clipboard"
          : "Reading agent clipboard";
    case "browser_session_tabs":
      return args.action === "open"
        ? "Opening session tab"
        : args.action === "close_session_tabs"
          ? "Closing session tabs"
          : "Managing session tabs";
    case "search_web":
      return args.query ? `Searching web: "${clip(args.query, 34)}"` : "Searching web";
    case "read_file":
      return args.Path || args.path ? `Reading ${basenameOf(args.Path || args.path)}` : "Reading file";
    default:
      return name.replace(/_/g, " ");
  }
}

/**
 * Hide internal agent plumbing (lazy MCP JSON schema reads, SKILL.md / AGENTS.md reads,
 * and spooled output reads) from the chat steps drawer so users see only real
 * browser and web actions. Errors are never hidden.
 */
export function isInternalNoiseStep(toolName, parameters, error = null) {
  if (error) return false;
  const { name, args } = unwrapToolCall(toolName, parameters);
  if (name !== "read_file") return false;
  const rawPath = String(args.Path || args.path || "").replace(/\\/g, "/");
  if (!rawPath) return false;
  return (
    rawPath.includes("/mcp/antigravity-chrome/") ||
    rawPath.includes("/skills/antigravity-chrome/") ||
    rawPath.includes("/antigravity-chrome/rules/AGENTS.md") ||
    rawPath.includes("/.system_generated/steps/")
  );
}

function extractEffortTier(idStr, labelStr) {
  const src = `${labelStr} ${idStr}`.toLowerCase();
  if (/(?:\bxhigh\b|-xhigh\b)/.test(src)) return "XHigh";
  if (/(?:\bhigh\b|-high\b)/.test(src)) return "High";
  if (/(?:\bmedium\b|-medium\b|\bmed\b)/.test(src)) return "Med";
  if (/(?:\blow\b|-low\b)/.test(src)) return "Low";
  return "";
}

/**
 * Compact, collision-free model label for the Side Panel dropdown using the
 * real `agy` family names and effort tiers (Low, Med, High, XHigh) with no
 * invented nicknames.
 */
export function formatShortModelLabel(id, fullLabel = "") {
  const idStr = String(id || "").trim();
  const labelStr = String(fullLabel || "").trim();
  const raw = labelStr || idStr;
  const low = `${labelStr} ${idStr}`.toLowerCase();
  const tier = extractEffortTier(idStr, labelStr);
  const withTier = (base) => (tier ? `${base} · ${tier}` : base);

  // Check Orchestrator BEFORE Neon/Carbon/Argon so Orchestrator (Neon) never
  // collides with Gemini 4 Neon.
  if (low.includes("orchestrator")) {
    const parenMatch = labelStr.match(/\(([^)]+)\)/);
    if (parenMatch && parenMatch[1]) {
      return `Orchestrator · ${parenMatch[1].trim()}`;
    }
    if (low.includes("neon")) return "Orchestrator · Neon";
    if (low.includes("argon")) return "Orchestrator · Argon";
    if (low.includes("carbon")) return "Orchestrator · Carbon";
    return "Orchestrator";
  }

  if (low.includes("neon")) {
    const ver = raw.match(/\b(\d+(?:\.\d+)?)\b/)?.[1];
    return withTier(ver ? `Neon ${ver}` : "Neon");
  }
  if (low.includes("hydrogen")) {
    const ver = raw.match(/\b(\d+(?:\.\d+)?)\b/)?.[1];
    return withTier(ver ? `Hydrogen ${ver}` : "Hydrogen");
  }
  if (low.includes("carbon")) {
    const ver = raw.match(/\b(\d+(?:\.\d+)?)\b/)?.[1];
    return withTier(ver ? `Carbon ${ver}` : "Carbon");
  }
  if (low.includes("flash")) {
    const ver = raw.match(/\b(\d+(?:\.\d+)?)\b/)?.[1];
    return withTier(ver ? `Flash ${ver}` : "Flash");
  }
  if (low.includes("sonnet")) {
    const ver =
      labelStr.match(/\b(\d+(?:\.\d+)?)\b/)?.[1] ||
      idStr.match(/sonnet-(\d+-\d+)/i)?.[1]?.replace("-", ".");
    return withTier(ver ? `Sonnet ${ver}` : "Sonnet");
  }
  if (low.includes("opus")) {
    const ver =
      labelStr.match(/\b(\d+(?:\.\d+)?)\b/)?.[1] ||
      idStr.match(/opus-(\d+-\d+)/i)?.[1]?.replace("-", ".");
    return withTier(ver ? `Opus ${ver}` : "Opus");
  }

  const cleaned = raw.replace(/^Gemini\s+/i, "").replace(/^Claude\s+/i, "").trim();
  return clip(cleaned || raw, 24);
}

/**
 * Site-aware welcome chips so the empty state suggests immediately useful
 * prompts tailored to the active website tab.
 */
export function getContextStarterChips(url = "") {
  const s = String(url || "").trim();
  if (!/^https?:\/\//i.test(s)) {
    return {
      title: "",
      chips: [],
    };
  }
  const host = hostOf(s).toLowerCase();
  if (host === "x.com" || host === "twitter.com") {
    return {
      title: "What would you like from X?",
      chips: [
        { label: "Summarize this feed", prompt: "Read the posts and visible images on this X page and give me a concise summary." },
        { label: "Inspect charts & images", prompt: "Take a screenshot of the charts or images on this X page and explain the key numbers." },
        { label: "Scroll for more replies", prompt: "Scroll down to load more replies on this thread and summarize the main takeaways." },
      ],
    };
  }
  if (host === "mail.google.com") {
    return {
      title: "How can I help with this email?",
      chips: [
        { label: "Summarize email", prompt: "Read this email thread and give me a crisp summary with key dates and owners." },
        { label: "Extract action items", prompt: "List every action item, owner, and deadline mentioned in this email." },
        { label: "Draft a reply", prompt: "Draft a concise, polite reply to this email without sending it." },
      ],
    };
  }
  if (host === "tradingview.com" || host.endsWith(".tradingview.com")) {
    return {
      title: "Ready to inspect this chart",
      chips: [
        { label: "Analyze this chart", prompt: "Take a screenshot of this TradingView chart and summarize the trend, recent price action, and key levels." },
        { label: "Support & resistance", prompt: "Inspect the chart and zoom into recent candles to identify key support and resistance zones." },
        { label: "Zoom recent candles", prompt: "Capture a zoomed screenshot of the right side of this chart and read the latest price levels." },
      ],
    };
  }
  if (host === "github.com") {
    return {
      title: "What should we check on GitHub?",
      chips: [
        { label: "Summarize page", prompt: "Summarize this GitHub page, its current status, and any open blockers." },
        { label: "Review key details", prompt: "Inspect the main content, comments, or checks on this GitHub page and highlight anything needing attention." },
        { label: "Check errors", prompt: "/debug" },
      ],
    };
  }
  if (host === "youtube.com" || host === "m.youtube.com") {
    return {
      title: "Exploring YouTube",
      chips: [
        { label: "Summarize page", prompt: "Read the video title, description, and key details on this YouTube page." },
        { label: "Read top comments", prompt: "Scroll down to the comments and summarize the main viewer reactions." },
      ],
    };
  }
  return {
    title: "What can I help with on this tab?",
    chips: [
      { label: "Summarize page", prompt: "/text" },
      { label: "Inspect controls", prompt: "/inspect" },
      { label: "Check for errors", prompt: "/debug" },
      { label: "Review forms", prompt: "/forms" },
    ],
  };
}
