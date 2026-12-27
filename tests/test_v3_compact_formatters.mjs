import assert from "node:assert/strict";
import test from "node:test";

import { formatStepLabel } from "../extension/lib/formatters.js";

const COMPACT_27_TOOLS = [
  "browser_tabs",
  "browser_navigate",
  "browser_read_page",
  "browser_find",
  "browser_screenshot",
  "browser_click",
  "browser_type",
  "browser_form_input",
  "browser_select_option",
  "browser_press_key",
  "browser_hover",
  "browser_drag",
  "browser_scroll",
  "browser_wait",
  "browser_get_selection",
  "browser_upload",
  "browser_handle_dialog",
  "browser_inspect",
  "browser_emulate",
  "browser_clipboard",
  "browser_batch",
  "browser_update_plan",
  "browser_recording",
  "browser_evaluate_js",
  "browser_page_tools",
  "browser_run_script",
  "browser_user_context",
];

const FULL_44_TOOLS = [
  "browser_list_tabs",
  "browser_get_active_tab",
  "browser_read_page",
  "browser_get_page_text",
  "browser_find_elements",
  "browser_take_screenshot",
  "browser_zoom_screenshot",
  "browser_read_console",
  "browser_read_network",
  "browser_read_network_body",
  "browser_wait",
  "browser_update_plan",
  "browser_get_selection",
  "browser_downloads",
  "browser_find_text",
  "browser_extract_structured",
  "browser_navigate",
  "browser_navigate_history",
  "browser_switch_tab",
  "browser_close_tab",
  "browser_tab_group",
  "browser_session_tabs",
  "browser_click_ref",
  "browser_click_at",
  "browser_press_and_hold",
  "browser_hover",
  "browser_drag",
  "browser_type_text",
  "browser_form_input",
  "browser_press_key",
  "browser_select_option",
  "browser_scroll",
  "browser_handle_dialog",
  "browser_resize_viewport",
  "browser_emulate",
  "browser_clipboard",
  "browser_upload_file",
  "browser_upload_image",
  "browser_batch",
  "browser_recording",
  "browser_evaluate_js",
  "browser_page_tools",
  "browser_run_script",
  "browser_user_context",
];

test("every one of the 27 compact MCP tools produces a custom human-readable label (never raw fallback)", () => {
  assert.equal(COMPACT_27_TOOLS.length, 27);
  for (const tool of COMPACT_27_TOOLS) {
    const label = formatStepLabel(tool, {});
    const rawFallback = tool.replace(/_/g, " ");
    assert.ok(label && typeof label === "string", `Expected non-empty label for ${tool}`);
    assert.notEqual(label, rawFallback, `Compact tool ${tool} fell through to raw fallback "${rawFallback}"`);
  }
});

test("browser_tabs compact tool formats all action variants cleanly", () => {
  assert.equal(formatStepLabel("browser_tabs", { action: "list" }), "Checking open tabs");
  assert.equal(formatStepLabel("browser_tabs", { action: "active" }), "Inspecting active tab");
  assert.equal(
    formatStepLabel("browser_tabs", { action: "open", url: "https://www.github.com/org/repo" }),
    "Opening github.com"
  );
  assert.equal(formatStepLabel("browser_tabs", { action: "open" }), "Opening tab");
  assert.equal(formatStepLabel("browser_tabs", { action: "switch", tab_id: 5 }), "Switching browser tab");
  assert.equal(formatStepLabel("browser_tabs", { action: "close", tab_id: 5 }), "Closing tab");
  assert.equal(formatStepLabel("browser_tabs", { action: "cleanup" }), "Cleaning up agent tabs");
  assert.equal(formatStepLabel("browser_tabs", { action: "ungroup" }), "Ungrouping tabs");
  assert.equal(formatStepLabel("browser_tabs", { action: "group", title: "Work" }), "Organizing tab group");
  assert.equal(formatStepLabel("browser_tabs", {}), "Organizing tab group");
});

test("browser_find, browser_screenshot, browser_click, browser_type, and browser_upload compact variants", () => {
  // browser_find
  assert.equal(formatStepLabel("browser_find", { mode: "text", query: "Total due" }), 'Finding text "Total due"');
  assert.equal(formatStepLabel("browser_find", { mode: "text" }), "Searching page text");
  assert.equal(formatStepLabel("browser_find", { mode: "elements", query: "Sign in" }), 'Finding "Sign in"');
  assert.equal(formatStepLabel("browser_find", { query: "Checkout" }), 'Finding "Checkout"');
  assert.equal(formatStepLabel("browser_find", {}), "Searching page elements");

  // browser_screenshot
  assert.equal(formatStepLabel("browser_screenshot", { region: [100, 100, 500, 500] }), "Zooming into page region");
  assert.equal(formatStepLabel("browser_screenshot", {}), "Capturing screenshot");

  // browser_click
  assert.equal(formatStepLabel("browser_click", { ref_id: "ref_3", ref_label: "Submit order" }), 'Clicking "Submit order"');
  assert.equal(formatStepLabel("browser_click", { x: 420, y: 310 }), "Clicking element");
  assert.equal(
    formatStepLabel("call_mcp_tool", { ToolName: "browser_click", Arguments: { ref_label: "Next" } }),
    'Clicking "Next"'
  );

  // browser_type
  assert.equal(formatStepLabel("browser_type", { ref_label: "Search box", text: "cats" }), 'Typing in "Search box"');
  assert.equal(formatStepLabel("browser_type", { text: "hello" }), "Typing text");

  // browser_upload
  assert.equal(formatStepLabel("browser_upload", { from_tab_screenshot: true }), "Uploading screenshot to page");
  assert.equal(formatStepLabel("browser_upload", { file_paths: ["/tmp/a.pdf"] }), "Uploading file");
  assert.equal(formatStepLabel("browser_upload", {}), "Uploading file");
});

test("browser_inspect compact tool formats all telemetry targets cleanly", () => {
  assert.equal(formatStepLabel("browser_inspect", { target: "console" }), "Reading console logs");
  assert.equal(formatStepLabel("browser_inspect", { target: "network" }), "Inspecting network traffic");
  assert.equal(
    formatStepLabel("browser_inspect", { target: "network", only_errors: true }),
    "Checking failed network requests"
  );
  assert.equal(formatStepLabel("browser_inspect", { target: "network_body", request_id: "r1" }), "Inspecting response body");
  assert.equal(formatStepLabel("browser_inspect", { target: "downloads" }), "Checking downloads");
  assert.equal(formatStepLabel("browser_inspect", { target: "downloads", action: "wait" }), "Waiting for download");
  assert.equal(formatStepLabel("browser_inspect", {}), "Inspecting browser telemetry");
});

test("browser_read_page and browser_navigate support compact modes while preserving full-mode labels", () => {
  // browser_read_page compact modes + preserved default/scope
  assert.equal(formatStepLabel("browser_read_page", { mode: "text" }), "Reading page text");
  assert.equal(formatStepLabel("browser_read_page", { mode: "structured" }), "Extracting structured page data");
  assert.equal(formatStepLabel("browser_read_page", { mode: "structured", kind: "auto" }), "Extracting structured page data");
  assert.equal(
    formatStepLabel("browser_read_page", { mode: "structured", kind: "youtube_transcript" }),
    "Extracting youtube transcript"
  );
  assert.equal(formatStepLabel("browser_read_page", { mode: "structured", kind: "tables" }), "Extracting tables");
  assert.equal(formatStepLabel("browser_read_page", { scope_selector: "main#content" }), "Reading main#content");
  assert.equal(formatStepLabel("browser_read_page", { mode: "tree" }), "Reading page structure");
  assert.equal(formatStepLabel("browser_read_page", {}), "Reading page structure");

  // browser_navigate compact history + preserved URL navigation
  assert.equal(formatStepLabel("browser_navigate", { history: "back" }), "Going back");
  assert.equal(formatStepLabel("browser_navigate", { history: "forward" }), "Going forward");
  assert.equal(formatStepLabel("browser_navigate", { history: "reload" }), "Reloading page");
  assert.equal(formatStepLabel("browser_navigate", { history: "hard_reload" }), "Hard reloading page");
  assert.equal(formatStepLabel("browser_navigate", { url: "https://docs.python.org/3/" }), "Opening docs.python.org");
  assert.equal(formatStepLabel("browser_navigate", {}), "Navigating page");

  // action_summary override always wins
  assert.equal(
    formatStepLabel("browser_tabs", { action: "open", url: "https://example.com", action_summary: "Open docs tab" }),
    "Open docs tab"
  );
});

test("all 44 full browser tools remain supported with custom human-readable labels", () => {
  assert.equal(FULL_44_TOOLS.length, 44);
  for (const tool of FULL_44_TOOLS) {
    const label = formatStepLabel(tool, {});
    const rawFallback = tool.replace(/_/g, " ");
    assert.ok(label && typeof label === "string", `Expected non-empty label for ${tool}`);
    assert.notEqual(label, rawFallback, `Full tool ${tool} fell through to raw fallback "${rawFallback}"`);
  }

  // Spot-check Wave 2B / Wave 3 tool labels
  assert.equal(formatStepLabel("browser_press_and_hold", {}), "Pressing and holding element");
  assert.equal(formatStepLabel("browser_press_and_hold", { ref_label: "Hold to confirm" }), 'Holding "Hold to confirm"');
  assert.equal(formatStepLabel("browser_page_tools", { action: "list" }), "Listing page tools");
  assert.equal(formatStepLabel("browser_page_tools", { action: "call", tool_name: "addToCart" }), 'Calling page tool "addToCart"');
  assert.equal(formatStepLabel("browser_run_script", {}), "Running sandboxed script");
  assert.equal(formatStepLabel("browser_user_context", { action: "bookmarks" }), "Reading bookmarks");
  assert.equal(formatStepLabel("browser_user_context", { action: "organize_tabs" }), "Organizing browser tabs");
  assert.equal(formatStepLabel("browser_user_context", { action: "undo" }), "Undoing browser change");

  // Spot-check preserved full-tool labels
  assert.equal(formatStepLabel("browser_list_tabs", {}), "Checking open tabs");
  assert.equal(formatStepLabel("browser_get_active_tab", {}), "Inspecting active tab");
  assert.equal(formatStepLabel("browser_navigate_history", { action: "back" }), "Going back");
  assert.equal(formatStepLabel("browser_get_page_text", {}), "Reading page text");
  assert.equal(formatStepLabel("browser_find_elements", { query: "Save" }), 'Finding "Save"');
  assert.equal(formatStepLabel("browser_find_text", { query: "invoice" }), 'Finding text "invoice"');
  assert.equal(formatStepLabel("browser_take_screenshot", {}), "Capturing screenshot");
  assert.equal(formatStepLabel("browser_zoom_screenshot", {}), "Zooming into page region");
  assert.equal(formatStepLabel("browser_upload_file", {}), "Uploading file");
  assert.equal(formatStepLabel("browser_upload_image", {}), "Uploading screenshot to page");
  assert.equal(formatStepLabel("browser_read_console", {}), "Reading console logs");
  assert.equal(formatStepLabel("browser_read_network", { only_errors: true }), "Checking failed network requests");
  assert.equal(formatStepLabel("browser_read_network_body", {}), "Inspecting response body");
  assert.equal(formatStepLabel("browser_downloads", { action: "wait" }), "Waiting for download");
  assert.equal(
    formatStepLabel("browser_extract_structured", { kind: "google_workspace" }),
    "Extracting google workspace"
  );
  assert.equal(formatStepLabel("browser_clipboard", { action: "write" }), "Saving to agent clipboard");
  assert.equal(formatStepLabel("browser_session_tabs", { action: "open" }), "Opening session tab");
});
