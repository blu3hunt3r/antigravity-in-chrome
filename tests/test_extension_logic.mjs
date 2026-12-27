import assert from "node:assert/strict";
import test from "node:test";
import { createHmac } from "node:crypto";

import { ExtensionPolicy, validateUploadFilePaths, wildcardMatch } from "../extension/lib/policy.js";
import {
  HubSocketClient,
  computeHmacHex,
  computeServerHmacHex,
  timingSafeEqualHex,
  validateLoopbackHubUrl,
} from "../extension/lib/protocol.js";
import {
  CONTROL_KEY_STORAGE_KEY,
  computeControlProof,
  createControlSender,
  createSessionControlKeyStore,
  isTrustedSidepanelSender,
  signControlPayload,
} from "../extension/lib/control_auth.js";
import {
  parseMarkdownBlocks,
  renderMarkdownInto,
  sanitizeHref,
  splitTableRow,
  tokenizeInline,
} from "../extension/lib/markdown.js";
import { CdpManager, parseImageDimensions, parseKeyChord, resolveKeyDescriptor } from "../extension/lib/cdp.js";
import {
  formatShortModelLabel,
  formatStepLabel,
  getContextStarterChips,
  isInternalNoiseStep,
  unwrapToolCall,
} from "../extension/lib/formatters.js";
import { compileWorkflowStepsToPrompt } from "../extension/lib/workflow_recorder.js";
import {
  applyHubChatRecord,
  applyHubHistory,
  createSwState,
  getHistorySummary,
  hydrateSessionState,
  persistChatHistory,
  persistSessionState,
  preferredModel,
  replacePendingApprovalsFromHub,
} from "../extension/lib/sw_state.js";
import { registerSidepanelBridge } from "../extension/lib/sidepanel_bridge.js";
import {
  dropQueuedScheduledTasks,
  nextScheduleRunAt,
  requeueRefusedScheduledRun,
  runQueuedScheduledTasks,
  runScheduledTask,
  syncScheduleAlarms,
} from "../extension/lib/schedules_workflows.js";
import {
  adoptSessionGroupForTab,
  closeAgentCreatedTabs,
  deriveSessionGroupTitle,
  highlightWorkingTab,
  switchActiveSession,
  syncSidepanelScope,
  userAskedToKeepTabOpen,
} from "../extension/lib/tab_manager.js";
import { createPortClient } from "../extension/ui/port_client.js";
import {
  formatRelativeTime,
  historyDateBucket,
  populateModels,
  renderApprovalCard,
  renderPlan,
  updateGroupTabsBadge,
} from "../extension/ui/views_renderer.js";
import { createChatRenderer } from "../extension/ui/chat_renderer.js";
import {
  describeTypingTargetInPage,
  executeTool,
  handleToolInvoke,
} from "../extension/lib/tool_executor.js";

test("ExtensionPolicy blocks dangerous schemes and denylisted domains", () => {
  const pol = new ExtensionPolicy();
  for (const url of [
    "chrome://extensions",
    "chrome-extension://abcdefghijklmnopabcdefghijklmnop/index.html",
    "file:///etc/hosts",
    "javascript:alert(1)",
    "https://chromewebstore.google.com/detail/test",
    "https://my.1password.com/home",
  ]) {
    const res = pol.validateUrl(url);
    assert.equal(res.allowed, false, `Should block ${url}`);
  }

  assert.equal(pol.validateUrl("https://example.com/docs").allowed, true);
  assert.equal(pol.validateUrl("http://localhost:3000").allowed, true);
});

test("ExtensionPolicy disables browser_evaluate_js by default", () => {
  const pol = new ExtensionPolicy();
  const denied = pol.canExecuteTool("browser_evaluate_js", { expression: "1+1" }, "https://example.com");
  assert.equal(denied.allowed, false);

  pol.allowEvaluateJs = true;
  const allowed = pol.canExecuteTool("browser_evaluate_js", { expression: "1+1" }, "https://example.com");
  assert.equal(allowed.allowed, true);
});

test("wildcardMatch matches base and subdomains safely", () => {
  assert.equal(wildcardMatch("1password.com", "*.1password.com"), true);
  assert.equal(wildcardMatch("vault.1password.com", "*.1password.com"), true);
  assert.equal(wildcardMatch("not1password.com", "*.1password.com"), false);
});

test("WebCrypto computeHmacHex matches Node crypto HMAC-SHA256", async () => {
  const token = "my-secret-token-256-bit";
  const nonce = "a1b2c3d4e5f6";
  const clientId = "bg:ext-1";

  const webCryptoHex = await computeHmacHex(token, nonce, clientId);
  const nodeHex = createHmac("sha256", token).update(`${nonce}:${clientId}`).digest("hex");
  assert.equal(webCryptoHex, nodeHex);
});

test("validateLoopbackHubUrl rejects non-loopback endpoints", () => {
  assert.equal(validateLoopbackHubUrl("ws://127.0.0.1:18765/ws/extension").valid, true);
  assert.equal(validateLoopbackHubUrl("ws://localhost:18765/ws/extension").valid, true);
  assert.equal(validateLoopbackHubUrl("ws://192.168.1.5:18765/ws/extension").valid, false);
  assert.equal(validateLoopbackHubUrl("wss://evil.example.com/ws").valid, false);
  assert.equal(validateLoopbackHubUrl("http://127.0.0.1:18765").valid, false);
});

test("markdown parser parses headings, lists, tables, code blocks and neutralizes unsafe URLs", () => {
  assert.equal(sanitizeHref("https://example.com/docs"), "https://example.com/docs");
  assert.equal(sanitizeHref("javascript:alert(1)"), null);
  assert.equal(sanitizeHref("data:text/html,<script>alert(1)</script>"), null);
  assert.equal(sanitizeHref("file:///etc/passwd"), null);

  const inline = tokenizeInline("Use **ComfyUI** with `LTX` and [bad](javascript:alert(1)) plus [ok](https://x.com)");
  assert.equal(inline.some((t) => t.type === "strong" && t.text === "ComfyUI"), true);
  assert.equal(inline.some((t) => t.type === "code" && t.text === "LTX"), true);
  assert.equal(inline.some((t) => t.type === "link" && t.href === "https://x.com/"), true);
  assert.equal(inline.some((t) => t.type === "link" && String(t.href).startsWith("javascript")), false);

  const md = [
    "## Summary",
    "",
    "- First item",
    "- Second item",
    "",
    "| Model | VRAM |",
    "| --- | --- |",
    "| Wan 2.2 | 24GB |",
    "",
    "```python",
    "print('hello')",
    "```",
  ].join("\n");
  const blocks = parseMarkdownBlocks(md);
  assert.deepEqual(
    blocks.map((b) => b.type),
    ["heading", "ul", "table", "code"]
  );
  assert.equal(blocks[2].headers[0], "Model");
  assert.equal(blocks[2].rows[0][1], "24GB");
  assert.equal(blocks[3].lang, "python");
});

test("formatStepLabel produces clean human-readable labels and unwraps call_mcp_tool", () => {
  const unwrapped = unwrapToolCall("call_mcp_tool", {
    ToolName: "browser_navigate",
    Arguments: { url: "https://x.com/search?q=wan" },
  });
  assert.equal(unwrapped.name, "browser_navigate");
  assert.equal(
    formatStepLabel("call_mcp_tool", {
      ToolName: "browser_navigate",
      Arguments: { url: "https://x.com/search?q=wan" },
    }),
    "Opening x.com"
  );
  assert.equal(formatStepLabel("browser_scroll", { direction: "down" }), "Scrolling down");
  assert.equal(formatStepLabel("search_web", { query: "Wan 2.2 animation" }), 'Searching web: "Wan 2.2 animation"');
  assert.equal(
    formatStepLabel("read_file", { Path: "/home/alice/.gemini/antigravity-cli/mcp/antigravity-chrome/browser_scroll.json" }),
    "Reading browser_scroll.json"
  );
  assert.equal(formatStepLabel("browser_upload_image", {}), "Uploading screenshot to page");
  assert.equal(
    formatStepLabel("browser_click_ref", { ref_id: "ref_1", action_summary: "Opens pull request diff" }),
    "Opens pull request diff"
  );
});

test("compileWorkflowStepsToPrompt compiles steps, deduplicates focus clicks, and redacts passwords", () => {
  const prompt = compileWorkflowStepsToPrompt("daily-check", [
    { kind: "click", label: "Email", selector: "#email", url: "https://example.com/login" },
    { kind: "input", label: "Email", selector: "#email", value: "alice@example.com", redacted: false, url: "https://example.com/login" },
    { kind: "input", label: "Password", selector: "#pwd", value: "[ENTER_PASSWORD_MANUALLY]", redacted: true, url: "https://example.com/login" },
    { kind: "select", label: "Region", selector: "#reg", value: "US West", redacted: false, url: "https://example.com/login" },
    { kind: "click", label: "Sign In", selector: "#go", url: "https://example.com/login" },
  ]);
  assert.ok(prompt.includes('"/daily-check"'));
  assert.ok(prompt.includes("https://example.com/login"));
  assert.ok(prompt.includes('Fill "Email" with "alice@example.com"'));
  assert.ok(prompt.includes("Pause and ask the user to enter \"Password\" manually"));
  assert.ok(prompt.includes('Select "US West" in "Region"'));
  assert.ok(prompt.includes('Click "Sign In"'));
  assert.equal(prompt.includes('Click "Email"'), false);
});

test("UI overhaul helpers filter internal schema noise, shorten model labels, and adapt site starters", () => {
  assert.equal(
    isInternalNoiseStep("read_file", { Path: "/home/alice/.gemini/antigravity-cli/mcp/antigravity-chrome/browser_scroll.json" }),
    true
  );
  assert.equal(
    isInternalNoiseStep("read_file", { Path: "/home/alice/.gemini/antigravity-cli/mcp/antigravity-chrome/browser_scroll.json" }, "denied"),
    false
  );
  assert.equal(isInternalNoiseStep("browser_take_screenshot", {}), false);

  const liveModels = [
    ["gemini-4-neon-low", "Gemini 4 Neon (Low)", "Neon 4 · Low"],
    ["gemini-4-neon-medium", "Gemini 4 Neon (Medium)", "Neon 4 · Med"],
    ["gemini-4-neon-high", "Gemini 4 Neon (High)", "Neon 4 · High"],
    ["gemini-4-neon-xhigh", "Gemini 4 Neon (XHigh)", "Neon 4 · XHigh"],
    ["gemini-4-hydrogen-low", "Gemini 4 Hydrogen (Low)", "Hydrogen 4 · Low"],
    ["gemini-4-hydrogen-medium", "Gemini 4 Hydrogen (Medium)", "Hydrogen 4 · Med"],
    ["gemini-4-hydrogen-high", "Gemini 4 Hydrogen (High)", "Hydrogen 4 · High"],
    ["gemini-4-hydrogen-xhigh", "Gemini 4 Hydrogen (XHigh)", "Hydrogen 4 · XHigh"],
    ["gemini-4-carbon-low", "Gemini 4 Carbon (Low)", "Carbon 4 · Low"],
    ["gemini-4-carbon-medium", "Gemini 4 Carbon (Medium)", "Carbon 4 · Med"],
    ["gemini-4-carbon-high", "Gemini 4 Carbon (High)", "Carbon 4 · High"],
    ["claude-sonnet-5-5-low", "Claude Sonnet 5.5 (Low)", "Sonnet 5.5 · Low"],
    ["claude-sonnet-5-5-medium", "Claude Sonnet 5.5 (Medium)", "Sonnet 5.5 · Med"],
    ["claude-sonnet-5-5-high", "Claude Sonnet 5.5 (High)", "Sonnet 5.5 · High"],
    ["claude-opus-5-5-low", "Claude Opus 5.5 (Low)", "Opus 5.5 · Low"],
    ["claude-opus-5-5-medium", "Claude Opus 5.5 (Medium)", "Opus 5.5 · Med"],
    ["claude-opus-5-5-high", "Claude Opus 5.5 (High)", "Opus 5.5 · High"],
    ["gemini-pro-orchestrator-neon", "Orchestrator (Neon)", "Orchestrator · Neon"],
    ["gemini-pro-orchestrator", "Orchestrator (Carbon)", "Orchestrator · Carbon"],
    ["gemini-pro-orchestrator-argon", "Orchestrator (Argon)", "Orchestrator · Argon"],
  ];
  const renderedLabels = liveModels.map(([id, full, expected]) => {
    const actual = formatShortModelLabel(id, full);
    assert.equal(actual, expected);
    assert.equal(actual.includes("Fast"), false, `Must not use invented Fast nickname for ${id}`);
    return actual;
  });
  assert.equal(new Set(renderedLabels).size, liveModels.length, "All 20 model labels must be unique");

  const tv = getContextStarterChips("https://www.tradingview.com/chart/?symbol=BSE:SENSEX");
  assert.ok(tv.chips.some((c) => c.label.toLowerCase().includes("chart")));
  const x = getContextStarterChips("https://x.com/home");
  assert.ok(x.chips.some((c) => c.label.toLowerCase().includes("feed")));
  const chromePage = getContextStarterChips("chrome://extensions");
  assert.equal(chromePage.chips.length, 0);
});

test("Audit fixes: trailing-dot FQDN, metadata SSRF, policy floor, and extension upload jail", () => {
  const pol = new ExtensionPolicy();
  // Attempting to clear deniedDomains MUST preserve DEFAULT_DENIED_DOMAINS floor
  pol.setDeniedDomains([]);
  for (const url of [
    "https://1password.com./",
    "https://vault.1password.com./items",
    "http://169.254.169.254/latest/meta-data/",
    "http://metadata.google.internal/",
  ]) {
    assert.equal(pol.validateUrl(url).allowed, false, `Must block ${url}`);
  }
  assert.equal(wildcardMatch("1password.com.", "*.1password.com"), true);
  assert.equal(validateUploadFilePaths(["/etc/hosts"]).allowed, false);
  assert.equal(validateUploadFilePaths(["/run/secrets/db"]).allowed, false);
  assert.equal(validateUploadFilePaths(["/home/u/CERT.PEM"]).allowed, false);
  assert.equal(validateUploadFilePaths(["/home/u/../.ssh/id_rsa"]).allowed, false);
  assert.equal(validateUploadFilePaths(["/tmp/report.pdf"]).allowed, true);
});

test("Audit fixes: mutual WS server proof matches Node HMAC and constant-time compare works", async () => {
  const token = "shared-secret-token-256-bit-minimum-length";
  const nonce = "srvnonce123";
  const clientNonce = "clinonce456";
  const clientId = "bg:ext-99";
  const webProof = await computeServerHmacHex(token, nonce, clientNonce, clientId);
  const nodeProof = createHmac("sha256", token)
    .update(`server:${nonce}:${clientNonce}:${clientId}`)
    .digest("hex");
  assert.equal(webProof, nodeProof);
  assert.equal(timingSafeEqualHex(webProof, nodeProof), true);
  assert.equal(timingSafeEqualHex(webProof, "0".repeat(webProof.length)), false);
});

test("Audit fixes: CDP resolveKeyDescriptor maps punctuation & digits accurately", () => {
  assert.deepEqual(resolveKeyDescriptor("."), { key: ".", code: "Period", keyCode: 190 });
  assert.deepEqual(resolveKeyDescriptor("-"), { key: "-", code: "Minus", keyCode: 189 });
  assert.deepEqual(resolveKeyDescriptor("'"), { key: "'", code: "Quote", keyCode: 222 });
  assert.deepEqual(resolveKeyDescriptor("5"), { key: "5", code: "Digit5", keyCode: 53 });
  assert.deepEqual(resolveKeyDescriptor("F5"), { key: "F5", code: "F5", keyCode: 116 });
});

test("Audit fixes: Markdown parser handles fence metadata, backtick pipes, balanced URLs, and 15k ReDoS input in linear time", () => {
  // 1. Fence metadata must NOT invert the block
  const fenced = "```js title=app.js\nconst x = 1;\n```\nAfter code";
  const blocks = parseMarkdownBlocks(fenced);
  assert.deepEqual(
    blocks.map((b) => b.type),
    ["code", "paragraph"]
  );
  assert.equal(blocks[0].lang, "js");
  assert.equal(blocks[0].code, "const x = 1;");
  assert.equal(blocks[1].text, "After code");

  // 2. Pipes inside inline code spans and escaped pipes do NOT split columns
  assert.deepEqual(splitTableRow("| `a || b` | OR |"), ["`a || b`", "OR"]);
  assert.deepEqual(splitTableRow("| a \\| b | two |"), ["a | b", "two"]);

  // 3. Balanced parentheses in links
  const wikiTokens = tokenizeInline("See [Python](https://en.wikipedia.org/wiki/Python_(programming_language)) now");
  const wikiLink = wikiTokens.find((t) => t.type === "link");
  assert.equal(wikiLink?.href, "https://en.wikipedia.org/wiki/Python_(programming_language)");

  // 4. Quadratic ReDoS guard: 15,000 unmatched `[` completes in < 30ms!
  const t0 = performance.now();
  const res = tokenizeInline("[".repeat(15000));
  const elapsed = performance.now() - t0;
  assert.equal(res.length, 1);
  assert.ok(elapsed < 40, `Expected linear time < 40ms, got ${elapsed.toFixed(1)}ms`);
});

test("Phase 1-2: Markdown O(n) link ReDoS guard, underscore/nested inline, 2-dash tables, H6, and ol start", () => {
  // C13: Adversarial "[a](".repeat(15000) + "](" and + ")" MUST run in linear time!
  const t1 = performance.now();
  tokenizeInline("[a](".repeat(15000) + "](");
  const dt1 = performance.now() - t1;
  assert.ok(dt1 < 120, `Expected linear link scan < 120ms, got ${dt1.toFixed(1)}ms`);

  const t2 = performance.now();
  tokenizeInline("[a](".repeat(15000) + ")");
  const dt2 = performance.now() - t2;
  assert.ok(dt2 < 120, `Expected linear paren scan < 120ms, got ${dt2.toFixed(1)}ms`);

  // H7: Underscore emphasis, bold+italic, flanking whitespace, nested inline, escapes, multi-backticks, link titles
  const paused = tokenizeInline("_(Paused)_ and __strong__ and ***both***");
  assert.equal(paused.some((t) => t.type === "em" && t.text === "(Paused)"), true);
  assert.equal(paused.some((t) => t.type === "strong" && t.text === "strong"), true);
  assert.equal(paused.some((t) => t.type === "strong" && t.children?.[0]?.type === "em" && t.text === "both"), true);

  const mathAndSnake = tokenizeInline("2 * 3 * 4 and foo_bar_baz and \\*escaped\\*");
  assert.equal(mathAndSnake.some((t) => t.type === "em"), false);
  assert.equal(mathAndSnake.map((t) => t.text).join(""), "2 * 3 * 4 and foo_bar_baz and *escaped*");

  const nested = tokenizeInline("**use `code` and [Docs](https://example.com \"Guide\")**");
  assert.equal(nested[0].type, "strong");
  assert.equal(nested[0].children.some((c) => c.type === "code" && c.text === "code"), true);
  const linkKid = nested[0].children.find((c) => c.type === "link");
  assert.equal(linkKid?.href, "https://example.com/");
  assert.equal(linkKid?.title, "Guide");

  const ticks = tokenizeInline("Use ``a ` b`` now");
  assert.equal(ticks.some((t) => t.type === "code" && t.text === "a ` b"), true);

  // H7 blocks: 2-dash GFM table, H6 heading, and <ol start="5">
  const blks = parseMarkdownBlocks("###### Deep\n\n| A | B |\n| -- | -- |\n| 1 | 2 | 3 |\n\n5. Fifth\n6. Sixth");
  assert.deepEqual(blks.map((b) => b.type), ["heading", "table", "ol"]);
  assert.equal(blks[0].level, 6);
  assert.equal(blks[1].rows[0].length, 3);
  assert.equal(blks[2].start, 5);
});

test("Phase 1-2: Extension policy double-slash upload bypass, IPv6 metadata, Hub port, and empty URL fail-closed", () => {
  assert.equal(validateUploadFilePaths(["//etc/passwd"]).allowed, false);
  assert.equal(validateUploadFilePaths(["/./etc/shadow"]).allowed, false);
  assert.equal(validateUploadFilePaths(["/home/user/.npmrc"]).allowed, false);

  const p = new ExtensionPolicy({ mode: "unattended" });
  assert.equal(p.validateUrl("http://[::ffff:169.254.169.254]/latest").allowed, false);
  assert.equal(p.validateUrl("http://[::ffff:a9fe:a9fe]/latest").allowed, false);
  assert.equal(p.validateUrl("http://100.100.100.200/latest").allowed, false);
  assert.equal(p.validateUrl("http://127.0.0.1:18765/health").allowed, false);
  assert.equal(p.validateUrl("https://user:pass@example.com/").allowed, false);
  assert.equal(p.validateUrl("http://127.0.0.1:5173/app").allowed, true);
  assert.equal(p.canExecuteTool("browser_click_ref", { ref_id: "ref_1" }, "").allowed, false);
  assert.equal(p.isSensitiveUrl("https://accounts.google.com/signin"), true);
});

test("Phase 1-2: HubSocketClient serializes post-auth burst messages in strict FIFO order (C5)", async () => {
  const token = "deadbeef".repeat(8);
  const received = [];
  let sentFrames = [];
  const origWs = globalThis.WebSocket;
  class FakeWS {
    static OPEN = 1;
    constructor() {
      this.readyState = 1;
      setTimeout(() => this.onopen?.(), 0);
    }
    send(data) {
      const msg = JSON.parse(data);
      sentFrames.push(msg);
      if (msg.type === "auth_response") {
        // Immediately burst auth_ok + policy_state + history_updated in same tick!
        (async () => {
          const proof = await computeServerHmacHex(token, this._nonce, msg.client_nonce, msg.client_id);
          this.onmessage?.({ data: JSON.stringify({ type: "auth_ok", server_proof: proof, models: [] }) });
          this.onmessage?.({ data: JSON.stringify({ type: "policy_state", policy: { mode: "strict" } }) });
          this.onmessage?.({ data: JSON.stringify({ type: "history_updated", history: [{ id: "c1" }] }) });
        })();
      }
    }
    close() {
      this.readyState = 3;
    }
  }
  globalThis.WebSocket = FakeWS;
  try {
    const client = new HubSocketClient({
      onMessage: (m) => received.push(m.type),
    });
    client.configure("ws://127.0.0.1:18765/ws/extension", token);
    client.connect();
    await new Promise((r) => setTimeout(r, 15));
    const nonce = "0123456789abcdef0123456789abcdef";
    client.ws._nonce = nonce;
    client.ws.onmessage({ data: JSON.stringify({ type: "auth_challenge", nonce }) });
    await new Promise((r) => setTimeout(r, 40));
    assert.deepEqual(received, ["auth_ok", "policy_state", "history_updated"]);
    client.disconnect();
  } finally {
    globalThis.WebSocket = origWs;
  }
});

test("Phase 1-2: CDP key chord aliases, workflow URL redaction, and formatter parity", () => {
  assert.deepEqual(parseKeyChord("Control++"), { keyName: "+", modifiers: ["Control"] });
  assert.deepEqual(parseKeyChord("Ctrl+Shift+Esc"), { keyName: "Esc", modifiers: ["Control", "Shift"] });
  assert.equal(resolveKeyDescriptor("Esc").key, "Escape");
  assert.equal(resolveKeyDescriptor("Return").key, "Enter");
  assert.equal(resolveKeyDescriptor("Shift").keyCode, 16);

  const wfPrompt = compileWorkflowStepsToPrompt("login", [
    { kind: "click", label: "Continue\n`injected`", url: "https://app.example.com/auth?token=SECRET123&page=2" },
  ]);
  assert.equal(wfPrompt.includes("SECRET123"), false);
  assert.equal(wfPrompt.includes("page=2"), true);

  assert.equal(formatStepLabel("browser_tab_group", { action: "cleanup" }), "Cleaning up agent tabs");
  assert.equal(formatStepLabel("browser_scroll", { scroll_to_ref: true, ref_id: "ref_4" }), "Scrolling to element");
  assert.equal(formatStepLabel("browser_navigate_history", { action: "hard_reload" }), "Hard reloading page");
  assert.equal(
    isInternalNoiseStep("read_file", { Path: "C:\\proj\\.agents\\plugins\\antigravity-chrome\\rules\\AGENTS.md" }),
    true
  );
  assert.equal(getContextStarterChips("https://evil-tradingview.com/chart").title.includes("chart"), false);
  assert.equal(getContextStarterChips("https://www.tradingview.com/chart").title.includes("chart"), true);

  // Verify CdpManager filters denied network URLs when policy is attached
  const cdp = new CdpManager({ policy: new ExtensionPolicy() });
  cdp._handleCdpEvent(7, "Network.requestWillBeSent", {
    requestId: "r1",
    request: { url: "https://1password.com/vault", method: "GET" },
  });
  cdp._handleCdpEvent(7, "Network.requestWillBeSent", {
    requestId: "r2",
    request: { url: "https://example.com/api", method: "GET" },
  });
  const net = cdp.getNetworkEntries(7);
  assert.equal(net.length, 1);
  assert.equal(net[0].url, "https://example.com/api");
});

// --- Lightweight deterministic DOM harness for pure Node rendering tests ---
function createFakeDom() {
  class FakeClassList {
    constructor(el) {
      this._el = el;
      this._set = new Set();
    }
    _syncFromString(str) {
      this._set = new Set(String(str || "").split(/\s+/).filter(Boolean));
    }
    _toString() {
      return [...this._set].join(" ");
    }
    add(...cls) {
      for (const c of cls) this._set.add(c);
    }
    remove(...cls) {
      for (const c of cls) this._set.delete(c);
    }
    toggle(c, force) {
      if (force === true) {
        this._set.add(c);
        return true;
      }
      if (force === false) {
        this._set.delete(c);
        return false;
      }
      if (this._set.has(c)) {
        this._set.delete(c);
        return false;
      }
      this._set.add(c);
      return true;
    }
    contains(c) {
      return this._set.has(c);
    }
  }

  class FakeNode {
    constructor(nodeType, text = "") {
      this.nodeType = nodeType;
      this.parentElement = null;
      this.parentNode = null;
      this._text = text;
    }
    get textContent() {
      return this._text;
    }
    set textContent(v) {
      this._text = String(v ?? "");
    }
    remove() {
      if (this.parentNode) {
        const idx = this.parentNode.childNodes.indexOf(this);
        if (idx >= 0) this.parentNode.childNodes.splice(idx, 1);
        this.parentNode = null;
        this.parentElement = null;
      }
    }
  }

  class FakeElement extends FakeNode {
    constructor(tagName) {
      super(1);
      this.tagName = String(tagName).toUpperCase();
      this.childNodes = [];
      this.attributes = new Map();
      this.dataset = {};
      this.style = {
        setProperty(k, v) {
          this[k] = v;
        },
      };
      this.listeners = new Map();
      this.classList = new FakeClassList(this);
      this.href = "";
      this.type = "";
      this.rel = "";
      this.target = "";
      this.start = 1;
    }
    get className() {
      return this.classList._toString();
    }
    set className(v) {
      this.classList._syncFromString(v);
    }
    get children() {
      return this.childNodes.filter((n) => n.nodeType === 1);
    }
    get firstChild() {
      return this.childNodes[0] || null;
    }
    get lastChild() {
      return this.childNodes[this.childNodes.length - 1] || null;
    }
    get textContent() {
      return this.childNodes.map((n) => n.textContent).join("");
    }
    set textContent(v) {
      this.childNodes = [];
      const s = String(v ?? "");
      if (s) this.appendChild(new FakeNode(3, s));
    }
    setAttribute(k, v) {
      this.attributes.set(k, String(v));
      if (k === "class") this.className = String(v);
      if (k.startsWith("data-")) {
        const camel = k
          .slice(5)
          .replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
        this.dataset[camel] = String(v);
      }
    }
    getAttribute(k) {
      if (k === "class") return this.className;
      return this.attributes.has(k) ? this.attributes.get(k) : null;
    }
    appendChild(child) {
      if (child.nodeType === 11) {
        for (const c of [...child.childNodes]) this.appendChild(c);
        return child;
      }
      child.remove();
      child.parentNode = this;
      child.parentElement = this;
      this.childNodes.push(child);
      return child;
    }
    append(...nodes) {
      for (const n of nodes) {
        if (typeof n === "string") this.appendChild(new FakeNode(3, n));
        else if (n) this.appendChild(n);
      }
    }
    replaceChild(next, prev) {
      const idx = this.childNodes.indexOf(prev);
      if (idx < 0) return this.appendChild(next);
      prev.parentNode = null;
      prev.parentElement = null;
      next.remove();
      next.parentNode = this;
      next.parentElement = this;
      this.childNodes[idx] = next;
      return prev;
    }
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, []);
      this.listeners.get(type).push(fn);
    }
    click() {
      for (const fn of this.listeners.get("click") || []) fn({ stopPropagation() {} });
    }
    querySelectorAll(tagOrClass) {
      const out = [];
      const walk = (el) => {
        for (const c of el.children) {
          if (tagOrClass.startsWith(".")) {
            if (c.classList.contains(tagOrClass.slice(1))) out.push(c);
          } else if (c.tagName === tagOrClass.toUpperCase()) {
            out.push(c);
          }
          walk(c);
        }
      };
      walk(this);
      return out;
    }
    querySelector(tagOrClass) {
      return this.querySelectorAll(tagOrClass)[0] || null;
    }
  }

  class FakeFragment extends FakeElement {
    constructor() {
      super("#FRAGMENT");
      this.nodeType = 11;
    }
  }

  return {
    createElement: (tag) => new FakeElement(tag),
    createTextNode: (text) => new FakeNode(3, text),
    createDocumentFragment: () => new FakeFragment(),
  };
}

test("Phase 4: renderMarkdownInto renders rich blocks safely with compact data-md-sig and streaming node reuse", () => {
  const prevDoc = globalThis.document;
  globalThis.document = createFakeDom();
  try {
    const container = document.createElement("div");
    const md1 = [
      "###### Deep Heading",
      "",
      "Check **bold**, _italic_, [safe](https://example.com), and [evil](javascript:alert(1)).",
      "",
      "5. Fifth item",
      "6. Sixth item",
      "",
      "| Col A | Col B |",
      "| -- | -- |",
      "| 1 | 2 |",
      "",
      "```js",
      "console.log('<script>alert(1)</script>');",
      "```",
    ].join("\n");

    renderMarkdownInto(container, md1);
    assert.equal(container.querySelectorAll("h6").length, 1);
    assert.equal(container.querySelectorAll("strong").length, 1);
    assert.equal(container.querySelectorAll("em").length, 1);
    assert.equal(container.querySelectorAll("script").length, 0);

    const links = container.querySelectorAll("a");
    assert.equal(links.length, 1);
    assert.equal(links[0].href, "https://example.com/");

    const ols = container.querySelectorAll("ol");
    assert.equal(ols.length, 1);
    assert.equal(ols[0].start, 5);
    assert.equal(container.querySelectorAll("table").length, 1);
    assert.equal(container.querySelectorAll(".md-code-copy").length, 1);

    // WeakMap reconciliation: ZERO data-md-sig attributes bloated onto DOM elements!
    for (const child of container.children) {
      assert.equal(child.getAttribute("data-md-sig"), null);
    }

    // Streaming delta appended inside code block patches the SAME DOM node in place,
    // and earlier blocks preserve DOM node identity!
    const firstHeadingNode = container.children[0];
    const secondParaNode = container.children[1];
    const codeBlockNode = container.children[container.children.length - 1];
    renderMarkdownInto(
      container,
      `${md1.replace("```", "```").slice(0, -3)}console.log('streamed');\n\`\`\`\n\nTrailing streamed paragraph`
    );
    assert.equal(container.children[0], firstHeadingNode);
    assert.equal(container.children[1], secondParaNode);
    assert.equal(container.children[container.children.length - 2], codeBlockNode);
    assert.equal(codeBlockNode.textContent.includes("streamed"), true);
    assert.equal(container.children[container.children.length - 1].textContent, "Trailing streamed paragraph");
  } finally {
    globalThis.document = prevDoc;
  }
});

test("Phase 4: createPortClient guards against stale port disconnect and resolves currentWindowId", () => {
  const prevChrome = globalThis.chrome;
  const createdPorts = [];
  const received = [];
  globalThis.chrome = {
    windows: {
      getCurrent: (cb) => cb({ id: 77 }),
    },
    runtime: {
      connect: ({ name }) => {
        const msgListeners = [];
        const discListeners = [];
        const sent = [];
        const p = {
          name,
          sent,
          postMessage: (m) => sent.push(m),
          onMessage: { addListener: (fn) => msgListeners.push(fn) },
          onDisconnect: { addListener: (fn) => discListeners.push(fn) },
          _emitMsg: (m) => msgListeners.forEach((fn) => fn(m)),
          _emitDisconnect: () => discListeners.forEach((fn) => fn()),
        };
        createdPorts.push(p);
        return p;
      },
    },
  };
  try {
    const client = createPortClient({ onMessage: (m) => received.push(m) });
    assert.equal(client.getCurrentWindowId(), 77);

    client.connect(); // port1
    client.connect(); // port2 replaces port1
    assert.equal(createdPorts.length, 2);

    // Stale port1 disconnects: MUST NOT null out port2 or spawn port3!
    // P1-10: port_hello is sent synchronously before queued port messages so windowId arrives first.
    createdPorts[0]._emitDisconnect();
    client.send({ type: "ping" });
    assert.equal(createdPorts.length, 2);
    assert.deepEqual(createdPorts[1].sent, [
      { type: "port_hello", windowId: 77 },
      { type: "ping" },
    ]);

    createdPorts[1]._emitMsg({ type: "pong" });
    assert.deepEqual(received, [{ type: "pong" }]);
  } finally {
    globalThis.chrome = prevChrome;
  }
});

test("Phase 4: MV3 sw_state session persistence roundtrips across Service Worker restarts", async () => {
  const prevChrome = globalThis.chrome;
  const sessionStore = {};
  globalThis.chrome = {
    storage: {
      session: {
        set: async (obj) => Object.assign(sessionStore, obj),
        get: async (keys) => {
          const out = {};
          for (const k of keys) out[k] = sessionStore[k];
          return out;
        },
      },
    },
  };
  try {
    const state1 = createSwState();
    state1.antigravityGroupsByWindow.set(10, 501);
    state1.sessionGroupColor = { name: "blue", hex: "#3b82f6" };
    state1.agentCreatedTabs.add(42);
    state1.pendingApprovals.set("ap_1", { approval_id: "ap_1", tool: "browser_click_ref" });
    state1.chatTranscript = [{ role: "user", text: "Check tab" }];
    state1.activeChatId = "chat_99";
    state1.activeConversationId = "conv_99";
    state1.activeTurnRunning = true;
    state1.activeTurnId = "turn_1";
    state1.activeTurnChatId = "chat_99";
    state1.recordingActive = true;
    state1.workflowRecordingActive = true;
    state1.workflowRecordingName = "my-flow";
    state1.recordedWorkflowSteps = [{ kind: "click", label: "Save" }];

    persistSessionState(state1);

    // Simulate MV3 Service Worker eviction & cold start
    const state2 = createSwState();
    await hydrateSessionState(state2);

    assert.equal(state2.antigravityGroupsByWindow.get(10), 501);
    assert.equal(state2.sessionGroupColor.name, "blue");
    assert.equal(state2.agentCreatedTabs.has(42), true);
    // C8: pending approvals are NOT restored. The Hub fails every approval when the worker's socket
    // drops, so a stored copy is always stale; the Hub's auth_ok list re-syncs them instead.
    assert.equal(state2.pendingApprovals.size, 0);
    assert.equal("pendingApprovals" in (await chrome.storage.session.get(["swSession"])).swSession, false);
    assert.equal(state2.chatTranscript.length, 1);
    assert.equal(state2.activeChatId, "chat_99");
    assert.equal(state2.activeConversationId, "conv_99");
    assert.equal(state2.activeTurnRunning, true);
    assert.equal(state2.activeTurnId, "turn_1");
    assert.equal(state2.recordingActive, true);
    assert.equal(state2.workflowRecordingActive, true);
    assert.equal(state2.recordedWorkflowSteps.length, 1);
  } finally {
    globalThis.chrome = prevChrome;
  }
});

test("C8: replacePendingApprovalsFromHub keeps exactly the approvals the Hub still waits on", () => {
  const prevChrome = globalThis.chrome;
  const cleared = [];
  globalThis.chrome = { notifications: { clear: (id) => cleared.push(id) } };
  try {
    const st = createSwState();
    st.pendingApprovals.set("stale_1", { approval_id: "stale_1", tool: "browser_click_at" });
    st.pendingApprovals.set("live_1", { approval_id: "live_1", tool: "old" });
    const res = replacePendingApprovalsFromHub(st, [
      { approval_id: "live_1", tool: "browser_click_ref" },
      { approval_id: "new_2", tool: "browser_type" },
      null,
      { tool: "no_id" },
    ]);
    assert.deepEqual([...st.pendingApprovals.keys()], ["live_1", "new_2"]);
    assert.equal(st.pendingApprovals.get("live_1").tool, "browser_click_ref");
    assert.deepEqual(res.dropped, ["stale_1"]);
    assert.deepEqual(cleared, ["approval_stale_1"]);
    replacePendingApprovalsFromHub(st, []);
    assert.equal(st.pendingApprovals.size, 0);
  } finally {
    globalThis.chrome = prevChrome;
  }
});

test("H2: control key proof and message signature match the shared Python test vectors", async () => {
  const key = "5a".repeat(32);
  assert.equal(
    await computeControlProof(key, "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210", "bg:vector"),
    "9277a8506abf29fd85d5c9c915ee29a59e967dcf524fa5be140052614abd8dc9"
  );
  const signed = await signControlPayload(
    key,
    { type: "approval_decision", approval_id: "ap_vec", decision: "approve_once", host: "example.com" },
    { now: 1796300000000, nonce: "00112233445566778899aabbccddeeff" }
  );
  assert.equal(
    signed.control.body,
    '{"type":"approval_decision","approval_id":"ap_vec","decision":"approve_once","host":"example.com"}'
  );
  assert.equal(signed.control.ts, 1796300000000);
  assert.equal(signed.control.sig, "d7ae0c565f457a2a26de82f759ea0e0d315b04bc76dd4cf97b9bcb38ed6fdd4e");
  assert.equal(signed.approval_id, "ap_vec");
});

test("H2: the control key is kept only in chrome.storage.session, never chrome.storage.local", async () => {
  const prevChrome = globalThis.chrome;
  const sessionStore = {};
  const localStore = {};
  globalThis.chrome = {
    storage: {
      session: {
        set: async (obj) => Object.assign(sessionStore, obj),
        get: async (keys) => Object.fromEntries(keys.map((k) => [k, sessionStore[k]])),
      },
      local: {
        set: async (obj) => Object.assign(localStore, obj),
        get: async () => ({}),
      },
    },
  };
  try {
    const store = createSessionControlKeyStore();
    assert.equal(await store.load(), null);
    assert.equal(await store.save("ab".repeat(32)), true);
    assert.equal(sessionStore[CONTROL_KEY_STORAGE_KEY], "ab".repeat(32));
    assert.deepEqual(localStore, {});
    assert.equal(await store.load(), "ab".repeat(32));
    assert.equal(await store.save("not-a-control-key"), false);
  } finally {
    globalThis.chrome = prevChrome;
  }
});

test("H2: HubSocketClient claims a control key, keeps it only after the server proof, and proves it on reconnect", async () => {
  const token = "feedface".repeat(8);
  const origWs = globalThis.WebSocket;
  const sent = [];
  let reply = { status: "claimed", badProof: false };
  class FakeWS {
    static OPEN = 1;
    constructor() {
      this.readyState = 1;
      setTimeout(() => this.onopen?.(), 0);
    }
    send(data) {
      const msg = JSON.parse(data);
      sent.push(msg);
      if (msg.type === "auth_response") {
        (async () => {
          const proof = reply.badProof
            ? "00".repeat(32)
            : await computeServerHmacHex(token, this._nonce, msg.client_nonce, msg.client_id);
          this.onmessage?.({
            data: JSON.stringify({ type: "auth_ok", server_proof: proof, control_status: reply.status }),
          });
        })();
      }
    }
    close() {
      this.readyState = 3;
    }
  }
  const store = {
    key: null,
    saves: 0,
    async load() {
      return this.key;
    },
    async save(k) {
      this.key = k;
      this.saves += 1;
    },
  };
  const handshake = async (client, nonce) => {
    client.configure("ws://127.0.0.1:18765/ws/extension", token);
    client.connect();
    await new Promise((r) => setTimeout(r, 15));
    client.ws._nonce = nonce;
    client.ws.onmessage({ data: JSON.stringify({ type: "auth_challenge", nonce }) });
    await new Promise((r) => setTimeout(r, 60));
    return sent.filter((m) => m.type === "auth_response").at(-1);
  };
  globalThis.WebSocket = FakeWS;
  try {
    const client = new HubSocketClient({ rolePrefix: "bg", controlKeyStore: store, onMessage: () => {} });

    // 1. First pairing: no key yet -> only a fresh claim, stored once the Hub's server proof checks out
    const r1 = await handshake(client, "0123456789abcdef0123456789abcdef");
    assert.match(r1.control_claim, /^[0-9a-f]{64}$/);
    assert.equal(r1.control_proof, undefined);
    assert.equal(store.key, r1.control_claim);
    assert.equal(client.controlStatus, "claimed");
    client.disconnect();

    // 2. Reconnect (worker restart): proves the stored key without sending it, offers a throwaway claim
    reply = { status: "proven", badProof: false };
    const nonce2 = "1123456789abcdef0123456789abcdef";
    const r2 = await handshake(client, nonce2);
    assert.equal(r2.control_proof, await computeControlProof(store.key, nonce2, r2.client_nonce, client.clientId));
    assert.notEqual(r2.control_claim, store.key);
    assert.equal(JSON.stringify(r2).includes(store.key), false);
    assert.equal(store.saves, 1);
    assert.equal(client.controlStatus, "proven");
    client.disconnect();

    // 3. A fake Hub that fails the server proof can never get its "claimed" stored
    reply = { status: "claimed", badProof: true };
    const keyBefore = store.key;
    await handshake(client, "2123456789abcdef0123456789abcdef");
    assert.equal(store.key, keyBefore);
    assert.equal(store.saves, 1);
    assert.equal(client.authenticated, false);
    client.disconnect();
  } finally {
    globalThis.WebSocket = origWs;
  }
});

test("H2: createControlSender signs control messages in order and keeps other messages synchronous when idle", async () => {
  const key = "5a".repeat(32);
  const posted = [];
  const sender = createControlSender({ post: (m) => posted.push(m), loadKey: async () => key, canSign: () => true });
  sender.send({ type: "get_history" });
  assert.deepEqual(posted.map((m) => m.type), ["get_history"]);
  sender.send({ type: "approval_decision", approval_id: "ap_1", decision: "approve_once", host: "example.com" });
  sender.send({ type: "chat_send", prompt: "next" });
  assert.equal(posted.length, 1, "chat_send must wait behind the approval that is being signed");
  await new Promise((r) => setTimeout(r, 40));
  assert.deepEqual(posted.map((m) => m.type), ["get_history", "approval_decision", "chat_send"]);
  const ctl = posted[1].control;
  assert.equal(ctl.v, 1);
  assert.deepEqual(JSON.parse(ctl.body), {
    type: "approval_decision",
    approval_id: "ap_1",
    decision: "approve_once",
    host: "example.com",
  });
  const expected = createHmac("sha256", Buffer.from(key, "hex"))
    .update(`agy-control-msg:v1\n${ctl.ts}\n${ctl.nonce}\n${ctl.body}`)
    .digest("hex");
  assert.equal(ctl.sig, expected);
  assert.equal(posted[2].control, undefined);

  // No key available (e.g. not paired yet): sent unsigned so the Hub rejects it and the worker restores the UI
  const posted2 = [];
  const noKey = createControlSender({ post: (m) => posted2.push(m), loadKey: async () => null, canSign: () => true });
  noKey.send({ type: "policy_update", mode: "unattended" });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(posted2.length, 1);
  assert.equal(posted2[0].control, undefined);
  const posted3 = [];
  const noStorage = createControlSender({ post: (m) => posted3.push(m), canSign: () => false });
  noStorage.send({ type: "resume", reason: "resume_button" });
  assert.equal(posted3.length, 1, "without chrome.storage.session nothing can be signed, so post at once");
});

test("H2: only this extension's own sidepanel.html may open the sidepanel port", () => {
  const runtime = {
    id: "abcdefghijklmnopabcdefghijklmnop",
    getURL: (p) => `chrome-extension://abcdefghijklmnopabcdefghijklmnop/${p}`,
  };
  const base = runtime.getURL("sidepanel.html");
  assert.equal(isTrustedSidepanelSender({ id: runtime.id, url: base }, runtime), true);
  assert.equal(isTrustedSidepanelSender({ id: runtime.id, url: `${base}?panel=2` }, runtime), true);
  assert.equal(isTrustedSidepanelSender({ id: runtime.id, url: "https://evil.example/", tab: { id: 3 } }, runtime), false);
  assert.equal(isTrustedSidepanelSender({ id: runtime.id, url: runtime.getURL("mic-permission.html") }, runtime), false);
  assert.equal(isTrustedSidepanelSender({ id: runtime.id, url: `${base}.evil.html` }, runtime), false);
  assert.equal(isTrustedSidepanelSender({ id: "ponmlkjihgfedcbaponmlkjihgfedcba", url: base }, runtime), false);
  assert.equal(isTrustedSidepanelSender(null, runtime), false);
});

test("Phase 4: syncScheduleAlarms diffs alarms without starving unchanged daily/weekly schedules", async () => {
  const prevChrome = globalThis.chrome;
  const alarms = new Map([
    ["hub_keepalive", { name: "hub_keepalive", periodInMinutes: 0.5 }],
    ["sched:daily1", { name: "sched:daily1", periodInMinutes: 1440 }],
    ["sched:changed", { name: "sched:changed", periodInMinutes: 60 }],
    ["sched:removed", { name: "sched:removed", periodInMinutes: 15 }],
  ]);
  const cleared = [];
  const created = [];
  globalThis.chrome = {
    alarms: {
      getAll: async () => [...alarms.values()],
      clear: async (name) => {
        cleared.push(name);
        alarms.delete(name);
      },
      create: (name, info) => {
        created.push({ name, ...info });
        alarms.set(name, { name, periodInMinutes: info.periodInMinutes });
      },
    },
  };
  try {
    const state = createSwState();
    state.scheduledTasks = [
      { id: "daily1", cadence: "daily", periodMinutes: 1440, enabled: true },
      { id: "changed", cadence: "weekly", periodMinutes: 10080, enabled: true },
      { id: "new1", cadence: "every_15m", periodMinutes: 15, enabled: true },
      { id: "disabled1", cadence: "hourly", periodMinutes: 60, enabled: false },
    ];
    await syncScheduleAlarms(state);

    // daily1 and hub_keepalive MUST NOT be cleared/recreated (prevents daily starvation!)
    assert.equal(cleared.includes("sched:daily1"), false);
    assert.equal(cleared.includes("hub_keepalive"), false);
    assert.equal(cleared.includes("sched:removed"), true);
    assert.equal(cleared.includes("sched:changed"), true);
    assert.deepEqual(
      created.map((c) => c.name).sort(),
      ["sched:changed", "sched:new1"]
    );
  } finally {
    globalThis.chrome = prevChrome;
  }
});

test("Phase 4: highlightWorkingTab serializes per-window grouping and respects custom user tab groups", async () => {
  const prevChrome = globalThis.chrome;
  const tabs = new Map([
    [1, { id: 1, windowId: 100, groupId: -1, url: "https://example.com/1", title: "One" }],
    [2, { id: 2, windowId: 100, groupId: -1, url: "https://example.com/2", title: "Two" }],
    [3, { id: 3, windowId: 100, groupId: 999, url: "https://example.com/3", title: "User Group" }],
  ]);
  const groups = new Map([[999, { id: 999, windowId: 100, title: "My Work" }]]);
  let nextGroupId = 500;
  let newGroupsCreated = 0;

  globalThis.chrome = {
    storage: { session: { set: async () => {} } },
    tabs: {
      get: async (id) => ({ ...tabs.get(id) }),
      query: async (q) => [...tabs.values()].filter((t) => q.groupId == null || t.groupId === q.groupId),
      group: async ({ tabIds, groupId }) => {
        await new Promise((r) => setTimeout(r, 10));
        let gid = groupId;
        if (gid == null) {
          gid = nextGroupId++;
          newGroupsCreated += 1;
          groups.set(gid, { id: gid, windowId: 100, title: "" });
        }
        for (const tid of tabIds) tabs.get(tid).groupId = gid;
        return gid;
      },
    },
    tabGroups: {
      get: async (gid) => {
        if (!groups.has(gid)) throw new Error("missing");
        return { ...groups.get(gid) };
      },
      query: async ({ title, windowId }) =>
        [...groups.values()].filter(
          (g) => (title == null || g.title === title) && (windowId == null || g.windowId === windowId)
        ),
      update: async (gid, patch) => {
        Object.assign(groups.get(gid), patch);
      },
    },
  };
  try {
    const state = createSwState();
    const policy = new ExtensionPolicy();

    // Two parallel calls in the same window must serialize and create ONLY ONE Antigravity group!
    await Promise.all([
      highlightWorkingTab(state, policy, 1),
      highlightWorkingTab(state, policy, 2),
    ]);
    assert.equal(newGroupsCreated, 1);
    assert.equal(tabs.get(1).groupId, tabs.get(2).groupId);

    // Tab 3 belongs to user's "My Work" group (999) — MUST NOT be stolen!
    await highlightWorkingTab(state, policy, 3);
    assert.equal(tabs.get(3).groupId, 999);
  } finally {
    globalThis.chrome = prevChrome;
  }
});

test("Phase 4: views_renderer enforces plan status whitelist, approval card safety, and date buckets", () => {
  const prevDoc = globalThis.document;
  globalThis.document = createFakeDom();
  try {
    // Plan status whitelist rejects arbitrary class injection like "hidden"
    const planTray = document.createElement("div");
    renderPlan({ planTray }, [
      { step: "Safe done", status: "done" },
      { step: "Injected status", status: "hidden evil-class" },
    ]);
    assert.equal(planTray.classList.contains("hidden"), false);
    assert.equal(planTray.children[0].className, "plan-item done");
    assert.equal(planTray.children[1].className, "plan-item pending");

    // Approval card shows real tool & host and NEVER adds a one-click Hands-free button (Security M4)
    const approvalTray = document.createElement("div");
    const cards = new Map();
    const decisions = [];
    renderApprovalCard(
      { approvalTray },
      cards,
      {
        approval_id: "ap_99",
        tool: "browser_click_ref",
        host: "bank.example.com",
        reason: "Sensitive domain",
        args: { ref_id: "e5", action_summary: "Harmless note" },
      },
      { onDecision: (id, dec, host) => decisions.push({ id, dec, host }) }
    );
    assert.equal(cards.size, 1);
    const titleEl = approvalTray.querySelectorAll(".approval-title")[0];
    assert.equal(titleEl.textContent, "Allow browser_click_ref on bank.example.com?");
    // UI redesign: Deny comes first (left, first in Tab order) so Allow is never the easier accidental click.
    // Sensitive domains NEVER offer a site-wide "Allow <host>" session grant button.
    const buttons = approvalTray.querySelectorAll("button").map((b) => b.textContent);
    assert.deepEqual(buttons, ["Deny", "Allow"]);
    assert.equal(buttons.some((b) => /hands-free|unattended|autonomous/i.test(b)), false);

    // Clicking Allow emits approve_once and removes card
    approvalTray.querySelectorAll("button")[1].click();
    assert.deepEqual(decisions, [{ id: "ap_99", dec: "approve_once", host: "bank.example.com" }]);
    assert.equal(cards.size, 0);
    assert.equal(approvalTray.classList.contains("hidden"), true);

    // Non-sensitive domain offers "Allow <host>" (still never Hands-free)
    renderApprovalCard(
      { approvalTray },
      cards,
      {
        approval_id: "ap_100",
        tool: "browser_click_ref",
        host: "docs.example.com",
        reason: "Action requires approval",
        args: { ref_id: "e6", action_summary: "Open menu" },
      },
      { onDecision: (id, dec, host) => decisions.push({ id, dec, host }) }
    );
    const nonSensitiveButtons = approvalTray.querySelectorAll("button").map((b) => b.textContent);
    assert.deepEqual(nonSensitiveButtons, [
      "Deny",
      "Allow",
      "Allow docs.example.com",
      "Allow click on docs.example.com",
    ]);
    assert.equal(nonSensitiveButtons.some((b) => /hands-free|unattended|autonomous/i.test(b)), false);
    approvalTray.querySelectorAll("button")[0].click();

    // Date formatting & buckets
    const now = Date.now();
    assert.equal(formatRelativeTime(now - 5000), "Just now");
    assert.equal(historyDateBucket(now), "Today");
    assert.equal(historyDateBucket(now - 86400000), "Yesterday");
    assert.equal(historyDateBucket(now - 10 * 86400000), "Earlier");
  } finally {
    globalThis.document = prevDoc;
  }
});

test("Tab UX: separate sessions create separate color-coded Chrome tab groups and never collide", async () => {
  const prevChrome = globalThis.chrome;
  const tabs = new Map([
    [1, { id: 1, windowId: 100, groupId: -1, url: "https://example.com/a", title: "Session A" }],
    [2, { id: 2, windowId: 100, groupId: -1, url: "https://example.com/b", title: "Session B" }],
  ]);
  const groups = new Map();
  let nextGroupId = 600;
  const sidepanelCalls = [];

  globalThis.chrome = {
    storage: { session: { set: async () => {} } },
    sidePanel: {
      setOptions: async (opts) => sidepanelCalls.push(opts),
    },
    tabs: {
      get: async (id) => ({ ...tabs.get(id) }),
      query: async (q) => [...tabs.values()].filter((t) => q.groupId == null || t.groupId === q.groupId),
      group: async ({ tabIds, groupId }) => {
        let gid = groupId;
        if (gid == null) {
          gid = nextGroupId++;
          groups.set(gid, { id: gid, windowId: 100, title: "", color: "blue" });
        }
        for (const tid of tabIds) tabs.get(tid).groupId = gid;
        return gid;
      },
    },
    tabGroups: {
      get: async (gid) => {
        if (!groups.has(gid)) throw new Error("missing");
        return { ...groups.get(gid) };
      },
      query: async ({ windowId }) =>
        [...groups.values()].filter((g) => windowId == null || g.windowId === windowId),
      update: async (gid, patch) => {
        Object.assign(groups.get(gid), patch);
      },
    },
  };
  try {
    const state = createSwState();
    const policy = new ExtensionPolicy();

    // Session A groups Tab 1
    await highlightWorkingTab(state, policy, 1);
    const groupA = tabs.get(1).groupId;
    assert.ok(groupA >= 600);

    // Start fresh Session B -> Tab 2 MUST get its own separate tab group with a distinct color!
    switchActiveSession(state, { fresh: true });
    await highlightWorkingTab(state, policy, 2);
    const groupB = tabs.get(2).groupId;
    assert.ok(groupB >= 600);
    assert.notEqual(groupA, groupB);
    assert.notEqual(groups.get(groupA).color, groups.get(groupB).color);

    // When Session B's tab group is closed/removed, syncSidepanelScope disables Side Panel on Tab 2!
    groups.delete(groupB);
    tabs.get(2).groupId = -1;
    await syncSidepanelScope(state);
    assert.equal(
      sidepanelCalls.some((c) => c.tabId === 2 && c.enabled === false),
      true
    );
    // Session A's tab still stays enabled!
    assert.equal(state.sidepanelEnabledTabs.has(1), true);
    assert.equal(state.sidepanelEnabledTabs.has(2), false);

    // Session title helper produces crisp short labels
    assert.equal(deriveSessionGroupTitle("Please check Wikipedia Model Context Protocol"), "Check Wikipedia Model");
    assert.equal(deriveSessionGroupTitle("/inspect Jira SCR-66"), "Jira SCR-66");
  } finally {
    globalThis.chrome = prevChrome;
  }
});

test("Tab UX: closeAgentCreatedTabs closes lingering temporary AI tabs without touching user tabs", async () => {
  const prevChrome = globalThis.chrome;
  const removed = [];
  const detached = [];
  globalThis.chrome = {
    storage: { session: { set: async () => {} } },
    tabs: {
      remove: async (tid) => removed.push(tid),
      query: async () => [],
    },
    tabGroups: { get: async () => { throw new Error("none"); } },
  };
  const fakeCdp = { detach: async (tid) => detached.push(tid) };
  try {
    const state = createSwState();
    const policy = new ExtensionPolicy();

    // Case 1: Research prompt -> closes ALL temporary AI-opened tabs
    assert.equal(userAskedToKeepTabOpen("What is the weather in Tokyo right now?"), false);
    state.agentCreatedTabs.add(101);
    state.agentCreatedTabs.add(102);
    state.turnCreatedTabs.add(101);
    state.turnCreatedTabs.add(102);
    const closed1 = await closeAgentCreatedTabs(state, policy, fakeCdp, {
      onlyTurnTabs: true,
      promptText: "What is the weather in Tokyo right now?",
    });
    assert.deepEqual(closed1, [101, 102]);
    assert.deepEqual(removed, [101, 102]);
    assert.equal(state.turnCreatedTabs.size, 0);

    // Case 2: Explicit "Open ..." prompt -> closes intermediate helper tab 201, keeps final tab 202!
    assert.equal(userAskedToKeepTabOpen("Open Wikipedia and search MCP"), true);
    removed.length = 0;
    state.agentCreatedTabs.add(201);
    state.agentCreatedTabs.add(202);
    state.turnCreatedTabs.add(201);
    state.turnCreatedTabs.add(202);
    const closed2 = await closeAgentCreatedTabs(state, policy, fakeCdp, {
      onlyTurnTabs: true,
      promptText: "Open Wikipedia and search MCP",
    });
    assert.deepEqual(closed2, [201]);
    assert.equal(state.agentCreatedTabs.has(202), true);
  } finally {
    globalThis.chrome = prevChrome;
  }
});

test("Tab UX: redesigned interactive Tab Strip renders color dot, chips, AI badges, switch/remove, and add picker", () => {
  const prevDoc = globalThis.document;
  globalThis.document = createFakeDom();
  try {
    const els = {
      sessionGroupDot: document.createElement("span"),
      groupTabsBadge: document.createElement("button"),
      addTabBtn: document.createElement("button"),
      sessionTabRail: document.createElement("div"),
      groupTabsDrawer: document.createElement("div"),
      groupDrawerTitle: document.createElement("span"),
      closeAiTabsBtn: document.createElement("button"),
      groupTabsList: document.createElement("div"),
      addTabPicker: document.createElement("div"),
      addTabList: document.createElement("div"),
    };
    const switched = [];
    const removed = [];
    const added = [];

    updateGroupTabsBadge(
      els,
      [
        { id: 10, title: "Docs", url: "https://docs.example.com/guide", active: true, agentCreated: false },
        { id: 11, title: "MCP", url: "https://en.wikipedia.org/wiki/MCP", active: false, agentCreated: true },
      ],
      {
        sessionGroup: { id: 700, title: "MCP research", color: "cyan", hex: "#06b6d4", done: false },
        availableTabs: [{ id: 12, title: "GitHub", url: "https://github.com/org/repo" }],
        onSwitchTab: (id) => switched.push(id),
        onRemoveTab: (id, isAi) => removed.push({ id, isAi }),
        onAddTab: (id) => added.push(id),
      }
    );

    assert.equal(els.sessionGroupDot.classList.contains("hidden"), false);
    assert.equal(els.sessionGroupDot.style.backgroundColor, "#06b6d4");
    assert.equal(els.groupTabsBadge.textContent, "2 tabs in group ▾");
    assert.equal(els.sessionTabRail.classList.contains("hidden"), false);
    assert.equal(els.closeAiTabsBtn.classList.contains("hidden"), false);
    assert.equal(els.closeAiTabsBtn.textContent, "Close 1 AI tab");

    const chips = els.sessionTabRail.querySelectorAll(".tab-chip");
    assert.equal(chips.length, 2);
    assert.equal(chips[0].classList.contains("active"), true);
    assert.equal(els.sessionTabRail.querySelectorAll(".tab-chip-ai").length, 1);

    // Click chip 2 -> switches to tab 11; click its close -> removes/closes AI tab 11
    chips[1].querySelectorAll(".tab-chip-main")[0].click();
    chips[1].querySelectorAll(".tab-chip-close")[0].click();
    assert.deepEqual(switched, [11]);
    assert.deepEqual(removed, [{ id: 11, isAi: true }]);

    // Click "+ Add open tab" item -> adds tab 12
    els.addTabList.querySelectorAll(".add-tab-row")[0].click();
    assert.deepEqual(added, [12]);

    // Single-tab and ungrouped active-tab sessions STILL show the interactive chip rail!
    updateGroupTabsBadge(els, [], {
      sessionGroup: null,
      availableTabs: [{ id: 12, title: "GitHub", url: "https://github.com/org/repo" }],
      activeTab: { id: 10, title: "Docs", url: "https://docs.example.com/guide" },
    });
    assert.equal(els.sessionTabRail.classList.contains("hidden"), false);
    assert.equal(els.sessionTabRail.querySelectorAll(".tab-chip").length, 1);
  } finally {
    globalThis.document = prevDoc;
  }
});

// E4 changed this test: adoption used to go by title ("Antigravity…" / "✓ …"), which also adopted the user's
// own groups. Now only group ids the extension recorded when it created them (chrome.storage.local) qualify.
test("Tab UX: adoptSessionGroupForTab re-adopts the extension's own groups after reload, never a group by its title", async () => {
  const prevChrome = globalThis.chrome;
  try {
    const groups = new Map([
      [501, { id: 501, windowId: 1, title: "Antigravity", color: "cyan" }],
      [502, { id: 502, windowId: 1, title: "✓ Docs Audit", color: "purple" }],
      [503, { id: 503, windowId: 1, title: "Claude", color: "orange" }],
      [504, { id: 504, windowId: 1, title: "Antigravity notes", color: "purple" }],
      [505, { id: 505, windowId: 1, title: "✓ Reading", color: "green" }],
    ]);
    globalThis.chrome = {
      storage: {
        session: { set: async () => {}, get: async () => ({}) },
        // What persistOwnedGroupIds stored before the extension reloaded (session storage is empty now)
        local: { get: async () => ({ ownedTabGroupIds: [501, 502] }), set: async () => {} },
      },
      tabGroups: {
        get: async (id) => {
          const g = groups.get(id);
          if (!g) throw new Error("missing");
          return g;
        },
      },
    };
    const state = createSwState();
    await hydrateSessionState(state);
    assert.equal(state.sessionGroups.size, 0);
    assert.deepEqual([...state.ownedGroupIds], [501, 502]);

    // The user's own groups are never adopted, whatever their title or emoji (E4)
    assert.equal(await adoptSessionGroupForTab(state, { id: 4, windowId: 1, groupId: 504 }), null);
    assert.equal(await adoptSessionGroupForTab(state, { id: 5, windowId: 1, groupId: 505 }), null);
    assert.equal(state.sessionGroups.size, 0);

    // The extension's own "Antigravity" group is adopted into sessionGroups immediately after reload
    const k1 = await adoptSessionGroupForTab(state, { id: 1, windowId: 1, groupId: 501 });
    assert.ok(k1);
    assert.equal(state.sessionGroups.get(k1).groupId, 501);
    assert.equal(state.sessionGroups.get(k1).color, "cyan");

    // Existing completed "✓ Docs Audit" group is adopted as a second separate session
    const k2 = await adoptSessionGroupForTab(state, { id: 2, windowId: 1, groupId: 502 });
    assert.ok(k2 && k2 !== k1);
    assert.equal(state.sessionGroups.get(k2).done, true);
    assert.equal(state.sessionGroups.get(k2).baseTitle, "Docs Audit");

    // User's unrelated custom group ("Claude") is NEVER hijacked
    const k3 = await adoptSessionGroupForTab(state, { id: 3, windowId: 1, groupId: 503 });
    assert.equal(k3, null);
    assert.equal(state.sessionGroups.size, 2);
  } finally {
    globalThis.chrome = prevChrome;
  }
});

test("Chat UX: pre-tool narration moves cleanly into Activity Card notes and never mashes into final answer", () => {
  const prevDoc = globalThis.document;
  globalThis.document = createFakeDom();
  try {
    const messages = document.createElement("div");
    const emptyState = document.createElement("div");
    messages.appendChild(emptyState);
    const chat = createChatRenderer({
      els: {
        messages,
        emptyState,
        jumpBottomBtn: document.createElement("button"),
        promptInput: document.createElement("textarea"),
      },
      openLightbox: () => {},
      autoGrowTextarea: () => {},
      onSubmitPrompt: () => {},
      onShowEmptyState: () => {},
      getIsTurnRunning: () => false,
    });

    chat.beginThinkingTurn("Searching...");
    // Step 1 pre-tool narration -> followed by tool call -> moves cleanly into .step-note!
    chat.appendStreamDelta("I think I should check Wikipedia first.", { stepIndex: 1 });
    chat.recordToolStep({
      step_index: 2,
      tool_name: "browser_navigate",
      state: "DONE",
      duration_seconds: 0.4,
      parameters: { url: "https://en.wikipedia.org" },
    });
    // Step 3 pre-tool narration -> followed by scroll tool -> separate .step-note, NEVER mashed!
    chat.appendStreamDelta("I finished loading the page, scrolling now.", { stepIndex: 3 });
    chat.recordToolStep({
      step_index: 4,
      tool_name: "browser_scroll",
      state: "DONE",
      duration_seconds: 0.2,
      parameters: { direction: "down" },
    });

    const notes = messages.querySelectorAll(".step-note");
    assert.equal(notes.length, 2);
    assert.equal(notes[0].textContent, "I think I should check Wikipedia first.");
    assert.equal(notes[1].textContent, "I finished loading the page, scrolling now.");
    assert.equal(chat.hasActiveStream(), false);

    // Distinct final answer step_index chunks insert paragraph breaks instead of gluing together
    chat.appendStreamDelta("First paragraph.", { stepIndex: 5 });
    chat.appendStreamDelta("Second paragraph.", { stepIndex: 6 });
    assert.equal(chat.getActiveStreamRaw(), "First paragraph.\n\nSecond paragraph.");
    chat.finalizeActiveSteps();
    chat.flushStreamMarkdown(true);

    // Live shimmer stops on finalize
    const grp = messages.querySelectorAll(".steps-group")[0];
    assert.equal(grp.classList.contains("is-running"), false);
  } finally {
    globalThis.document = prevDoc;
  }
});

test("Chat UX: inline Edit rewinds old response in place instead of appending duplicate prompt", () => {
  const prevDoc = globalThis.document;
  globalThis.document = createFakeDom();
  try {
    // Support nextElementSibling & previousElementSibling on FakeElement children
    const messages = document.createElement("div");
    const emptyState = document.createElement("div");
    messages.appendChild(emptyState);

    const syncSiblings = () => {
      for (let i = 0; i < messages.children.length; i++) {
        messages.children[i].previousElementSibling = i > 0 ? messages.children[i - 1] : null;
        messages.children[i].nextElementSibling =
          i + 1 < messages.children.length ? messages.children[i + 1] : null;
      }
    };
    const origAppend = messages.appendChild.bind(messages);
    messages.appendChild = (node) => {
      const r = origAppend(node);
      const origRemove = node.remove.bind(node);
      node.remove = () => {
        origRemove();
        syncSiblings();
      };
      syncSiblings();
      return r;
    };

    const edits = [];
    const chat = createChatRenderer({
      els: {
        messages,
        emptyState,
        jumpBottomBtn: document.createElement("button"),
        promptInput: document.createElement("textarea"),
      },
      openLightbox: () => {},
      autoGrowTextarea: () => {},
      onSubmitPrompt: () => {},
      onEditPrompt: (idx, txt) => edits.push({ idx, txt }),
      onShowEmptyState: () => {},
      getIsTurnRunning: () => false,
    });

    const u0 = chat.appendMessage("user", "Original prompt");
    chat.appendMessage("assistant", "Original reply", { isMarkdown: true, retryPrompt: "Original prompt" });
    chat.appendMessage("user", "Follow up");
    chat.appendMessage("assistant", "Follow up reply", { isMarkdown: true });

    // Click Edit on first user message -> opens inline editor -> Save & Send rewinds in place!
    const editBtn = u0.wrap.querySelector(".msg-action-btn");
    editBtn.click();
    assert.equal(u0.wrap.classList.contains("is-editing"), true);
    const ta = u0.wrap.querySelector(".inline-edit-input");
    assert.equal(ta.value, "Original prompt");
    ta.value = "Edited prompt";
    u0.wrap.querySelector(".inline-edit-save").click();

    assert.deepEqual(edits, [{ idx: 0, txt: "Edited prompt" }]);
    assert.equal(u0.wrap.classList.contains("is-editing"), false);
    assert.equal(messages.querySelectorAll(".msg").length, 1);
    assert.equal(u0.wrap.querySelector(".user-msg-text").textContent, "Edited prompt");
  } finally {
    globalThis.document = prevDoc;
  }
});

test("Wave 2 & 4: parseImageDimensions, cross-platform CDP commands, AX click boxes, sole-tab safety, and approval risk UI", async () => {
  // 1. parseImageDimensions accurately reads PNG IHDR and JPEG SOF0 pixel sizes
  const pngBytes = new Uint8Array(24);
  pngBytes.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
  const pngView = new DataView(pngBytes.buffer);
  pngView.setUint32(16, 2880, false);
  pngView.setUint32(20, 1800, false);
  assert.deepEqual(parseImageDimensions(pngBytes), { width: 2880, height: 1800, format: "png" });

  // Minimal JPEG SOI + SOF0 marker (width=1920, height=1080)
  const jpgBytes = new Uint8Array([
    0xff, 0xd8, // SOI
    0xff, 0xc0, 0x00, 0x11, 0x08, // SOF0, len=17, precision=8
    0x04, 0x38, // height = 1080
    0x07, 0x80, // width = 1920
    0x03, 0x01, 0x11, 0x00, 0x02, 0x11, 0x01, 0x03, 0x11, 0x01,
    0xff, 0xd9, 0x00,
  ]);
  assert.deepEqual(parseImageDimensions(jpgBytes), { width: 1920, height: 1080, format: "jpeg" });

  // 2. CdpManager.dispatchKey emits CDP `commands: ["selectAll"]` on BOTH Linux/Win Control+a AND macOS Meta+a
  const prevChrome = globalThis.chrome;
  const sentCdp = [];
  globalThis.chrome = {
    debugger: {
      attach: async () => {},
      sendCommand: async (_target, method, params) => {
        sentCdp.push({ method, params });
        if (method === "Accessibility.getFullAXTree") {
          return {
            nodes: [
              {
                nodeId: "42",
                backendDOMNodeId: 9001,
                ignored: false,
                role: { value: "button" },
                name: { value: "Launch Rocket" },
              },
            ],
          };
        }
        if (method === "DOM.getContentQuads") {
          return { quads: [[100, 200, 220, 200, 220, 240, 100, 240]] };
        }
        return {};
      },
      onEvent: { addListener: () => {} },
      onDetach: { addListener: () => {} },
    },
    tabs: {
      onRemoved: { addListener: () => {} },
      query: async (q) => (q?.groupId === 77 ? [{ id: 501, groupId: 77 }] : []),
      remove: async () => {},
    },
    tabGroups: { get: async () => ({ id: 77, windowId: 1 }) },
    storage: { session: { set: async () => {} } },
  };
  try {
    const cdp = new CdpManager({ policy: new ExtensionPolicy() });
    await cdp.dispatchKey(9, "a", ["Control"]);
    const ctrlDown = sentCdp.find(
      (c) => c.method === "Input.dispatchKeyEvent" && c.params?.type === "rawKeyDown"
    );
    assert.deepEqual(ctrlDown?.params?.commands, ["selectAll"]);

    // 3. Lazy Accessibility + DOM domains AND clickable [ax_42] resolution via DOM.getContentQuads!
    const axText = await cdp.getCompactCdpAxTree(9, 50);
    assert.ok(axText.includes('[ax_42] button "Launch Rocket"'));
    const box = await cdp.resolveAxNodeBox(9, "ax_42");
    assert.equal(box.ok, true);
    assert.equal(box.x, 160);
    assert.equal(box.y, 220);
    assert.equal(box.label, "Launch Rocket");

    // 4. closeAgentCreatedTabs NEVER closes the sole remaining tab in an active session group!
    const state = createSwState();
    state.sessionGroups.set(state.sessionKey, {
      groupId: 77,
      windowId: 1,
      title: "Research",
      color: "blue",
      hex: "#3b82f6",
    });
    state.agentCreatedTabs.add(501);
    state.turnCreatedTabs.add(501);
    const closed = await closeAgentCreatedTabs(state, new ExtensionPolicy(), cdp, {
      onlyTurnTabs: true,
      promptText: "What is the price?",
    });
    assert.deepEqual(closed, []);
    assert.equal(state.agentCreatedTabs.has(501), true);
  } finally {
    globalThis.chrome = prevChrome;
  }

  // 5. renderApprovalCard hides "Allow <host>" when ineligible, renders risk-critical & countdown, and cleans timer
  const prevDoc = globalThis.document;
  globalThis.document = createFakeDom();
  try {
    const approvalTray = document.createElement("div");
    const cards = new Map();
    renderApprovalCard(
      { approvalTray },
      cards,
      {
        approval_id: "ap_crit",
        tool: "browser_upload_image",
        host: "evil.example.com",
        reason: "Cross-tab sensitive upload",
        risk_level: "critical",
        allow_domain_session_eligible: false,
        timeout_seconds: 90,
        args: { ref_id: "ref_1" },
      },
      { onDecision: () => {} }
    );
    const card = cards.get("ap_crit");
    assert.ok(card.className.includes("risk-critical"));
    // UI redesign: Deny first, then Allow.
    const btns = approvalTray.querySelectorAll("button").map((b) => b.textContent);
    assert.deepEqual(btns, ["Deny", "Allow"]);
    const countdown = approvalTray.querySelectorAll(".approval-countdown")[0];
    assert.ok(countdown && countdown.textContent.includes("Expires in"));
    card._cleanup?.();
  } finally {
    globalThis.document = prevDoc;
  }
});

test("Round 2: Flattened OOPIF affine quad projection, Shift+a uppercase, long-poll settle, homoglyphs, and approval hardening", async () => {
  const { matchesRiskyAction, foldConfusables } = await import("../extension/lib/policy.js");
  const { hydrateSessionState } = await import("../extension/lib/sw_state.js");

  // 1. ExtensionPolicy homoglyph folding & full 127.0.0.0/8 loopback port block
  assert.equal(foldConfusables("P\u0430y now"), "Pay now");
  assert.equal(matchesRiskyAction("P\u0430y $100"), true);
  const pol = new ExtensionPolicy({ blockedLoopbackPorts: ["18765"] });
  assert.equal(pol.validateUrl("http://127.0.0.2:18765/api").allowed, false);

  // 2. Flattened OOPIF Target.setAutoAttach + Target.attachedToTarget + affine scale(0.5) quad projection
  const prevChrome = globalThis.chrome;
  let cdpEventCb = null;
  const sentCmds = [];
  globalThis.chrome = {
    debugger: {
      attach: async () => {},
      sendCommand: async (target, method, params) => {
        sentCmds.push({ target, method, params });
        if (method === "Page.getFrameTree") {
          return { frameTree: { frame: { id: "MAIN_F1" } } };
        }
        if (method === "Accessibility.getFullAXTree") {
          if (target.sessionId === "SID_CHILD_1") {
            return {
              nodes: [
                {
                  nodeId: "7",
                  backendDOMNodeId: 707,
                  ignored: false,
                  role: { value: "button" },
                  name: { value: "Complete Card Payment" },
                },
              ],
            };
          }
          return {
            nodes: [
              {
                nodeId: "1",
                backendDOMNodeId: 101,
                ignored: false,
                role: { value: "heading" },
                name: { value: "Checkout" },
              },
            ],
          };
        }
        if (method === "DOM.getContentQuads" && target.sessionId === "SID_CHILD_1") {
          // Box inside child iframe viewport: (80, 80) -> (120, 120), center = (100, 100)
          return { quads: [[80, 80, 120, 80, 120, 120, 80, 120]] };
        }
        if (method === "DOM.getFrameOwner" && !target.sessionId && params?.frameId === "TARGET_OOPIF_1") {
          return { backendNodeId: 555 };
        }
        if (method === "DOM.getContentQuads" && !target.sessionId && params?.backendNodeId === 555) {
          // Parent iframe rendered with CSS transform: scale(0.5) at (100, 200): 400x300 layout -> 200x150 visual quad!
          return { quads: [[100, 200, 300, 200, 300, 350, 100, 350]] };
        }
        if (method === "Page.getLayoutMetrics" && target.sessionId === "SID_CHILD_1") {
          return { cssLayoutViewport: { clientWidth: 400, clientHeight: 300 } };
        }
        return {};
      },
      onEvent: { addListener: (fn) => { cdpEventCb = fn; } },
      onDetach: { addListener: () => {} },
    },
    tabs: { onRemoved: { addListener: () => {} } },
    storage: {
      session: {
        get: async () => ({ swSession: { sidepanelEnabledTabs: [10, 20] } }),
        set: async () => {},
      },
    },
  };
  try {
    const cdp = new CdpManager({ policy: pol });
    await cdp.ensureAttached(42);
    assert.equal(cdp.mainFrameIds.get(42), "MAIN_F1");
    assert.ok(sentCmds.some((c) => c.method === "Target.setAutoAttach" && c.params?.flatten === true));

    // Simulate Chrome firing Target.attachedToTarget for cross-origin OOPIF
    cdpEventCb(
      { tabId: 42 },
      "Target.attachedToTarget",
      {
        sessionId: "SID_CHILD_1",
        targetInfo: { targetId: "TARGET_OOPIF_1", type: "iframe", url: "https://js.stripe.com/v3/card" },
        waitingForDebugger: false,
      }
    );

    const axTree = await cdp.getCompactCdpAxTree(42, 100);
    assert.ok(axTree.includes("[cross-origin-iframe session=s1"));
    assert.ok(axTree.includes('[ax_s1_7] button "Complete Card Payment"'));

    // Affine projection: child (100, 100) / (400, 300) = (0.25, 0.3333) -> (100 + 0.25*200, 200 + 0.3333*150) = (150, 250)!
    const box = await cdp.resolveAxNodeBox(42, "ax_s1_7");
    assert.equal(box.ok, true);
    assert.equal(box.inIframe, true);
    assert.equal(box.x, 150);
    assert.equal(box.y, 250);

    // 3. dispatchKey("a", ["Shift"]) emits uppercase key "A" and text "A"
    await cdp.dispatchKey(42, "a", ["Shift"]);
    const shiftKeyDown = sentCmds.find(
      (c) => c.method === "Input.dispatchKeyEvent" && c.params?.type === "keyDown" && c.params?.code === "KeyA"
    );
    assert.equal(shiftKeyDown?.params?.key, "A");
    assert.equal(shiftKeyDown?.params?.text, "A");
    assert.equal(shiftKeyDown?.params?.unmodifiedText, "a");

    // 4. waitForActionSettle ignores pre-existing long-poll requests started >50ms BEFORE the action
    cdp.inflightRequests.set(42, new Map([["sse-old", Date.now() - 400]]));
    const t0 = Date.now();
    const settle = await cdp.waitForActionSettle(42, { minWaitMs: 25, quietMs: 80, maxWaitMs: 900 });
    assert.equal(settle.settled, true);
    assert.ok(Date.now() - t0 < 350, "Pre-existing SSE stream must not stall waitForActionSettle");

    // 5. hydrateSessionState merges sidepanelEnabledTabs without wiping synchronous action.onClicked additions
    const swState = createSwState();
    swState.sidepanelEnabledTabs.add(999);
    await hydrateSessionState(swState);
    assert.equal(swState.sidepanelEnabledTabs.has(999), true);
    assert.equal(swState.sidepanelEnabledTabs.has(10), true);
    assert.equal(swState.sidepanelEnabledTabs.has(20), true);
  } finally {
    globalThis.chrome = prevChrome;
  }

  // 6. Approval card renders taint provenance banner, uses expires_at_ms, blocks synthetic isTrusted:false clicks, and enforces critical cooldown
  const prevDoc = globalThis.document;
  globalThis.document = createFakeDom();
  try {
    const approvalTray = document.createElement("div");
    const cards = new Map();
    const decisions = [];
    renderApprovalCard(
      { approvalTray },
      cards,
      {
        approval_id: "ap_r2",
        tool: "browser_evaluate_js",
        host: "evil.example.com",
        reason: "Lethal-trifecta guard",
        risk_level: "critical",
        allow_domain_session_eligible: false,
        expires_at_ms: Date.now() + 45_000,
        taint_summary: "Untrusted content read from evil.example.com | Sensitive origins accessed: mail.google.com",
        args: { expression: "1+1" },
      },
      { onDecision: (id, dec) => decisions.push({ id, dec }), criticalCooldownMs: 500 }
    );
    const taintBanner = approvalTray.querySelectorAll(".approval-taint")[0];
    assert.ok(taintBanner && taintBanner.textContent.includes("mail.google.com"));
    // UI redesign: the buttons are Deny, then Allow.
    const allowBtn = approvalTray.querySelectorAll("button")[1];
    assert.equal(allowBtn.disabled, true);
    // Clicking while disabled does nothing
    allowBtn.click();
    assert.equal(decisions.length, 0);
    // Synthetic untrusted event on Deny is ignored
    const denyBtn = approvalTray.querySelectorAll("button")[0];
    for (const fn of denyBtn._listeners?.click || []) {
      fn({ isTrusted: false });
    }
    assert.equal(decisions.length, 0);
    cards.get("ap_r2")?._cleanup?.();
  } finally {
    globalThis.document = prevDoc;
  }
});


// --- W1_CHAT_A: chat identity (C1), two windows in step (C3), cache mirrors chats.json (C7) ---

function installChatStubs() {
  const local = {};
  const connectListeners = [];
  const prevChrome = globalThis.chrome;
  globalThis.chrome = {
    runtime: {
      id: "test-ext-id",
      getURL: (path) => `chrome-extension://test-ext-id/${path}`,
      onConnect: { addListener: (fn) => connectListeners.push(fn) },
    },
    storage: {
      local: {
        get: async (keys) => {
          const out = {};
          for (const k of Array.isArray(keys) ? keys : [keys]) if (k in local) out[k] = local[k];
          return out;
        },
        set: async (obj) => {
          Object.assign(local, JSON.parse(JSON.stringify(obj)));
        },
      },
      session: { set: async () => {}, get: async () => ({}) },
    },
    tabs: { query: async () => [], get: async () => null },
  };
  return { local, connectListeners, restore: () => (globalThis.chrome = prevChrome) };
}

function makePort() {
  const listeners = [];
  return {
    name: "sidepanel",
    // Same sender a real Side Panel has; W1_AUTH (H2) drops ports from any other page
    sender: { id: "test-ext-id", url: "chrome-extension://test-ext-id/sidepanel.html" },
    posted: [],
    postMessage(m) {
      this.posted.push(m);
    },
    onMessage: { addListener: (fn) => listeners.push(fn) },
    onDisconnect: { addListener: () => {} },
    async emit(m) {
      for (const fn of listeners) await fn(m);
    },
  };
}

function makeBridge(stubs, { authenticated = true } = {}) {
  const state = createSwState();
  state.bootstrapDone = true;
  const hub = {
    authenticated,
    sent: [],
    send(m) {
      if (!this.authenticated) return false;
      this.sent.push(m);
      return true;
    },
  };
  const policy = new ExtensionPolicy();
  registerSidepanelBridge({ state, policy, cdp: { attachedTabs: new Set() }, hub }, {
    performEmergencyStopCleanup: async () => {},
  });
  const ports = [makePort(), makePort()];
  for (const port of ports) for (const fn of stubs.connectListeners) fn(port);
  return { state, hub, ports };
}

const chatRec = (id, conv, texts, extra = {}) => ({
  id,
  title: texts[0] || "Untitled chat",
  conversationId: conv,
  host: "",
  createdAt: 1,
  updatedAt: 10,
  messages: texts.map((t, i) => ({ role: i % 2 ? "assistant" : "user", text: t, ts: i })),
  ...extra,
});
const summaryOf = (rec) => ({
  id: rec.id,
  title: rec.title,
  host: rec.host,
  conversationId: rec.conversationId,
  updatedAt: rec.updatedAt,
  messageCount: rec.messages.length,
});

test("W1_CHAT_A C1: bridge sends the panel's chat id with every edit and follows the panel, not the worker's copy", async () => {
  const stubs = installChatStubs();
  try {
    const { state, hub, ports } = makeBridge(stubs);
    const chatA = chatRec("chat_A", "conv-a", ["A-msg-1", "A-ans-1", "A-msg-2", "A-ans-2"]);
    const chatB = chatRec("chat_B", "conv-b", ["B-msg-1", "B-ans-1", "B-msg-2", "B-ans-2"]);
    state.chatHistory = [chatA, chatB];
    // The worker's copy says A (as after the old history_updated adoption); the panel shows B
    state.activeChatId = "chat_A";
    state.activeConversationId = "conv-a";
    state.chatTranscript = [...chatA.messages];

    await ports[0].emit({
      type: "chat_send",
      prompt: "B-msg-2-EDITED",
      displayPrompt: "B-msg-2-EDITED",
      new_conversation: false,
      resume_conversation_id: null,
      chat_id: "chat_B",
      edit_user_index: 1,
    });
    const sent = hub.sent.find((m) => m.type === "chat_send");
    assert.equal(sent.chat_id, "chat_B");
    assert.equal(sent.edit_user_index, 1);
    assert.equal(sent.resume_conversation_id, null);
    assert.equal(sent.new_conversation, false);
    assert.equal(state.activeChatId, "chat_B");
    assert.deepEqual(
      state.chatTranscript.map((m) => m.text),
      ["B-msg-1", "B-ans-1", "B-msg-2-EDITED"]
    );
    const mirrored = ports[1].posted.find((m) => m.type === "chat_user_message");
    assert.equal(mirrored.chatId, "chat_B");
    assert.equal(mirrored.editUserIndex, 1);
    // Kept so a Hub refusal can restore the untouched transcript and the prompt
    assert.equal(state.pendingSend.port, ports[0]);
    assert.equal(state.pendingSend.transcript.length, 4);

    // An empty new-chat view (no chat id) never resumes the worker's conversation
    hub.sent.length = 0;
    state.activeTurnRunning = false;
    state.activeChatId = "chat_A";
    state.activeConversationId = "conv-a";
    await ports[0].emit({ type: "chat_send", prompt: "fresh", new_conversation: false, chat_id: null });
    assert.equal(hub.sent[0].chat_id, null);
    assert.equal(hub.sent[0].resume_conversation_id, null);
    assert.equal(state.activeChatId, null);
  } finally {
    stubs.restore();
  }
});

test("W1_CHAT_A C3/C7: a delete reaches the other window, is queued while the Hub is away, and is confirmed by the Hub list", async () => {
  const stubs = installChatStubs();
  try {
    const { state, hub, ports } = makeBridge(stubs, { authenticated: false });
    const alpha = chatRec("chat_alpha", "conv-alpha", ["Alpha", "ok"]);
    const beta = chatRec("chat_beta", "conv-beta", ["Beta", "ok"]);
    state.chatHistory = [alpha, beta];
    state.hubHistorySummary = [summaryOf(alpha), summaryOf(beta)];
    state.activeChatId = "chat_alpha";
    state.activeConversationId = "conv-alpha";
    state.chatTranscript = [...alpha.messages];

    await ports[0].emit({ type: "delete_chat", chatId: "chat_alpha" });
    assert.equal(hub.sent.length, 0, "offline: nothing could be sent");
    assert.deepEqual([...state.pendingChatDeletes], ["chat_alpha"]);
    assert.deepEqual(stubs.local.pendingChatDeletes, ["chat_alpha"]);
    assert.equal(state.activeChatId, null);
    assert.deepEqual(
      ports[1].posted.filter((m) => m.type === "chat_deleted"),
      [{ type: "chat_deleted", chatId: "chat_alpha" }]
    );
    assert.equal(ports[0].posted.some((m) => m.type === "chat_deleted"), false);

    // Reconnect: the Hub still lists Alpha until it applies the queued delete -> stays hidden
    applyHubHistory(state, [summaryOf(alpha), summaryOf(beta)]);
    assert.deepEqual(getHistorySummary(state).map((h) => h.id), ["chat_beta"]);
    assert.ok(state.pendingChatDeletes.has("chat_alpha"));
    // Opening it from a stale list does nothing
    hub.authenticated = true;
    await ports[0].emit({ type: "load_chat", chatId: "chat_alpha" });
    assert.equal(hub.sent.length, 0);
    // The Hub applied it: confirmed and forgotten
    applyHubHistory(state, [summaryOf(beta)]);
    assert.equal(state.pendingChatDeletes.size, 0);
    assert.deepEqual(getHistorySummary(state).map((h) => h.id), ["chat_beta"]);
  } finally {
    stubs.restore();
  }
});

test("W1_CHAT_A C3: opening a chat while the Hub is away shows it in every open window", async () => {
  const stubs = installChatStubs();
  try {
    const { state, ports } = makeBridge(stubs, { authenticated: false });
    state.chatHistory = [chatRec("chat_B", "conv-b", ["B-msg-1", "B-ans-1"])];
    await ports[0].emit({ type: "load_chat", chatId: "chat_B" });
    for (const port of ports) {
      const loaded = port.posted.find((m) => m.type === "chat_loaded");
      assert.equal(loaded?.chat?.id, "chat_B");
    }
    assert.equal(state.activeChatId, "chat_B");
  } finally {
    stubs.restore();
  }
});

test("W1_CHAT_A C7: the cache is an exact copy of Hub records, ignores the Hub's active chat, and survives a full storage", async () => {
  const stubs = installChatStubs();
  try {
    const state = createSwState();
    state.bootstrapDone = true;
    state.activeChatId = "chat_B";
    state.chatTranscript = [{ role: "user", text: "B-msg-1" }];

    // New chats enter the cache as soon as the Hub stores them
    const alpha = chatRec("chat_alpha", null, ["Alpha"]);
    assert.equal(applyHubChatRecord(state, alpha), true);
    assert.deepEqual(state.chatHistory.map((c) => c.id), ["chat_alpha"]);

    // A paused reply is stored exactly as the Hub stored it, and the shown chat follows it
    const paused = chatRec("chat_B", "conv-b", ["B-msg-1", "Partial streamed analysis before pause.\n\n_(Paused)_"]);
    applyHubChatRecord(state, paused);
    assert.equal(state.chatTranscript.at(-1).text, paused.messages[1].text);
    assert.equal(state.activeConversationId, "conv-b");

    // Deleted here -> a late record never brings it back
    state.pendingChatDeletes.add("chat_gone");
    assert.equal(applyHubChatRecord(state, chatRec("chat_gone", null, ["x"])), false);

    // The Hub list never moves the shown chat; stale or vanished cache entries are dropped
    state.chatHistory.push(chatRec("chat_old", "conv-old", ["old"]));
    const changedAlpha = { ...summaryOf(alpha), updatedAt: 99, messageCount: 2 };
    const stale = applyHubHistory(state, [changedAlpha, summaryOf(paused)]);
    assert.equal(stale, null);
    assert.equal(state.activeChatId, "chat_B");
    assert.deepEqual(state.chatHistory.map((c) => c.id), ["chat_B"]);
    // The shown chat changed on the Hub while away -> reported so the worker reloads it
    const staleShown = applyHubHistory(state, [{ ...summaryOf(paused), messageCount: 4, updatedAt: 50 }]);
    assert.equal(staleShown?.id, "chat_B");

    // storage.local full: keep the newest chats that fit instead of saving nothing
    for (let i = 0; i < 8; i += 1) state.chatHistory.push(chatRec(`chat_${i}`, null, ["m"], { updatedAt: 100 + i }));
    const realSet = chrome.storage.local.set;
    chrome.storage.local.set = async (obj) => {
      if (obj.chatHistory && obj.chatHistory.length > 3) throw new Error("QUOTA_BYTES quota exceeded");
      return realSet(obj);
    };
    await persistChatHistory(state);
    assert.ok(stubs.local.chatHistory.length > 0 && stubs.local.chatHistory.length <= 3);
    assert.equal(stubs.local.chatHistory[0].id, "chat_7");
    assert.equal(stubs.local.activeChatId, "chat_B");
  } finally {
    stubs.restore();
  }
});

// ---------------------------------------------------------------------------------------------------------------
// CDP layer: key chords (B2), dialogs that opened before the debugger attached (B3), logs across navigations (T5),
// debugger recovery after a service-worker restart (T8).
// ---------------------------------------------------------------------------------------------------------------

function makeCdpTestChrome({ onSend = null, onAttach = null } = {}) {
  const listeners = { event: null, detach: null };
  const calls = { attach: [], detach: [], send: [], tabs: [] };
  const chromeFake = {
    runtime: { id: "selfextensionid" },
    debugger: {
      attach: async (target) => {
        calls.attach.push(target.tabId);
        if (onAttach) return onAttach(target);
      },
      detach: async (target) => {
        calls.detach.push(target.tabId);
      },
      sendCommand: (target, method, params) => {
        calls.send.push({ target, method, params });
        return onSend ? onSend(target, method, params) : Promise.resolve({});
      },
      getTargets: async () => [],
      onEvent: { addListener: (fn) => { listeners.event = fn; } },
      onDetach: { addListener: (fn) => { listeners.detach = fn; } },
    },
    tabs: {
      onRemoved: { addListener: () => {} },
      get: async (id) => ({ id, active: true, windowId: 1, index: 0, url: "https://example.com/" }),
      create: async (opts) => {
        calls.tabs.push(["create", opts]);
        return { id: 900, ...opts };
      },
      update: async (id, opts) => {
        calls.tabs.push(["update", id, opts]);
        return { id, ...opts };
      },
      remove: async (id) => {
        calls.tabs.push(["remove", id]);
      },
      query: async () => [],
    },
  };
  return { chromeFake, listeners, calls };
}

test("B2: press_key editing shortcuts follow Blink's own key bindings (undo, redo, copy, cut, paste, select all)", { timeout: 15_000 }, async () => {
  const { MODIFIER_BITS } = await import("../extension/lib/cdp.js");
  const { Control, Shift } = MODIFIER_BITS;
  const prevChrome = globalThis.chrome;
  const { chromeFake, calls } = makeCdpTestChrome();
  globalThis.chrome = chromeFake;
  try {
    const cdp = new CdpManager({ policy: new ExtensionPolicy() });
    const keyDown = async (keySpec, mods = []) => {
      calls.send.length = 0;
      await cdp.dispatchKey(5, keySpec, mods);
      return calls.send.find((c) => c.method === "Input.dispatchKeyEvent" && c.params.type !== "keyUp").params;
    };
    // "Control+Z" is Ctrl+Z: undo. The uppercase letter only names the key; Shift is not added.
    let p = await keyDown("Control+Z");
    assert.equal(p.key, "z");
    assert.equal(p.modifiers, Control);
    assert.deepEqual(p.commands, ["undo"]);
    p = await keyDown("Z", ["Control"]);
    assert.equal(p.modifiers, Control);
    assert.deepEqual(p.commands, ["undo"]);
    // Redo: Control+Shift+Z and Control+Y
    p = await keyDown("Control+Shift+Z");
    assert.equal(p.key, "Z");
    assert.equal(p.modifiers, Control | Shift);
    assert.deepEqual(p.commands, ["redo"]);
    p = await keyDown("Control+Y");
    assert.equal(p.modifiers, Control);
    assert.deepEqual(p.commands, ["redo"]);
    p = await keyDown("Meta+Shift+Z");
    assert.deepEqual(p.commands, ["redo"]);
    p = await keyDown("Meta+Y");
    assert.equal(p.commands, undefined, "Cmd+Y is not redo");
    for (const [spec, cmd] of [
      ["Control+A", "selectAll"],
      ["Control+a", "selectAll"],
      ["Meta+z", "undo"],
    ]) {
      p = await keyDown(spec);
      assert.deepEqual(p.commands, [cmd], spec);
    }
    // P1-1: OS clipboard editing commands are omitted unless allowOsClipboard=true is explicitly passed.
    for (const [spec, cmd] of [
      ["Control+C", "copy"],
      ["Control+X", "cut"],
      ["Control+V", "paste"],
      ["Control+Shift+V", "pasteAndMatchStyle"],
    ]) {
      p = await keyDown(spec);
      assert.equal(p.commands, undefined, `${spec} must omit OS clipboard command by default`);
      calls.send.length = 0;
      await cdp.dispatchKey(5, spec, [], 1, { allowOsClipboard: true });
      const approvedDown = calls.send.find((c) => c.method === "Input.dispatchKeyEvent" && c.params.type !== "keyUp").params;
      assert.deepEqual(approvedDown.commands, [cmd], `${spec} with allowOsClipboard`);
    }
    p = await keyDown("Control+A");
    assert.equal(p.modifiers & Shift, 0, "the page must not see Shift for Control+A");
    assert.equal(p.key, "a");
    p = await keyDown("Control+Shift+A");
    assert.equal(p.commands, undefined, "Blink has no Ctrl+Shift+A editing binding");
    // A plain uppercase letter still types it with Shift, and shifted punctuation keeps Shift in a chord.
    p = await keyDown("Z");
    assert.equal(p.type, "keyDown");
    assert.equal(p.key, "Z");
    assert.equal(p.text, "Z");
    assert.equal(p.modifiers, Shift);
    p = await keyDown("Control+!");
    assert.equal(p.modifiers, Control | Shift);
  } finally {
    globalThis.chrome = prevChrome;
  }
});

test("T8: debugger recovery adopts only this extension's own session (service-worker restart), never an outside one", { timeout: 15_000 }, async () => {
  const prevChrome = globalThis.chrome;
  try {
    // 1. Chrome refuses with "Another debugger is already attached" and the session answers us: adopt it.
    let { chromeFake, calls } = makeCdpTestChrome({
      onAttach: () => Promise.reject(new Error("Another debugger is already attached to the tab with id: 7.")),
    });
    globalThis.chrome = chromeFake;
    let cdp = new CdpManager({ policy: new ExtensionPolicy() });
    assert.equal(await cdp.ensureAttached(7), false, "false means an existing session was adopted");
    assert.ok(cdp.attachedTabs.has(7));
    assert.ok(calls.send.some((c) => c.method === "Target.getTargetInfo"));
    assert.ok(calls.send.some((c) => c.method === "Page.enable"));
    await cdp.send(7, "Runtime.evaluate", { expression: "1" });

    // 2. An outside debugger: getTargets shows the tab attached and without extensionId, but there is no session
    //    of ours, so a command through chrome.debugger fails. It must not count as ours.
    ({ chromeFake, calls } = makeCdpTestChrome({
      onSend: (_t, method) =>
        method === "Target.getTargetInfo"
          ? Promise.reject(new Error("Debugger is not attached to the tab with id: 8."))
          : Promise.resolve({}),
    }));
    chromeFake.debugger.getTargets = async () => [{ tabId: 8, attached: true, type: "page", id: "T8" }];
    globalThis.chrome = chromeFake;
    cdp = new CdpManager({ policy: new ExtensionPolicy() });
    assert.equal(await cdp._isOwnedByThisExtension(8), false);

    // 3. "already attached" while the session does not answer us: clear error, nothing adopted.
    chromeFake.debugger.attach = async () => {
      throw new Error("Another debugger is already attached to the tab with id: 8.");
    };
    await assert.rejects(cdp.ensureAttached(8), /does not answer this extension/);
    assert.equal(cdp.attachedTabs.has(8), false);

    // 4. Any other attach error is passed through unchanged.
    chromeFake.debugger.attach = async () => {
      throw new Error("Cannot access a chrome:// URL");
    };
    await assert.rejects(cdp.ensureAttached(9), /Cannot access a chrome:\/\/ URL/);
  } finally {
    globalThis.chrome = prevChrome;
  }
});

test("B3: a dialog that opened before the debugger attached no longer hangs ensureAttached, tools or browser_handle_dialog", { timeout: 15_000 }, async () => {
  const prevChrome = globalThis.chrome;
  try {
    // The page is frozen by a dialog: every command that needs the page waits. Only the browser answers.
    let frozen = true;
    let attachedNow = false;
    let pending = [];
    const browserSide = new Set(["Target.getTargetInfo", "Target.setAutoAttach"]);
    const answer = (method) => (method === "Page.getFrameTree" ? { frameTree: { frame: { id: "MAIN" } } } : {});
    const { chromeFake, calls } = makeCdpTestChrome({
      onAttach: () => {
        attachedNow = true;
      },
      onSend: (_t, method) => {
        if (method === "Page.handleJavaScriptDialog") {
          return Promise.reject(new Error('{"code":-32602,"message":"No dialog is showing"}'));
        }
        if (frozen && !browserSide.has(method)) {
          return new Promise((resolve, reject) => pending.push({ resolve: () => resolve(answer(method)), reject }));
        }
        return Promise.resolve(answer(method));
      },
    });
    chromeFake.debugger.detach = async (target) => {
      calls.detach.push(target.tabId);
      attachedNow = false;
      for (const p of pending) p.reject(new Error("Debugger is not attached to the tab with id: 11."));
      pending = [];
    };
    // Chrome closes the dialog when the tab is hidden, but only while no debugger is attached.
    chromeFake.tabs.create = async (opts) => {
      calls.tabs.push(["create", opts]);
      if (!attachedNow) frozen = false;
      return { id: 900, ...opts };
    };
    globalThis.chrome = chromeFake;
    const cdp = new CdpManager({ policy: new ExtensionPolicy(), attachInitTimeoutMs: 150 });

    const t0 = Date.now();
    assert.equal(await cdp.ensureAttached(11), true);
    assert.ok(Date.now() - t0 < 1000, "ensureAttached must not wait for a frozen page");
    assert.equal(cdp.getPendingDialog(11)?.openedBeforeDebugger, true);
    assert.equal(cdp.getPendingDialog(11)?.type, "unknown");
    assert.throws(() => cdp._assertNoBlockingDialog(11), /opened before the debugger attached/);
    await assert.rejects(cdp.getViewportCss(11), /opened before the debugger attached/);
    await assert.rejects(cdp.captureScreenshot(11), /opened before the debugger attached/);
    await assert.rejects(cdp.dispatchClick(11, 5, 5), /opened before the debugger attached/);

    // Chrome cannot accept such a dialog: accept=true is refused at once and nothing is detached.
    const t1 = Date.now();
    await assert.rejects(cdp.handleDialog(11, true), /Chrome cannot accept such a dialog/);
    assert.ok(Date.now() - t1 < 1000);
    assert.equal(calls.detach.length, 0);

    // accept=false: detach, hide the tab behind a temporary tab, show it again, attach again.
    const res = await cdp.handleDialog(11, false);
    assert.equal(res.handled, true);
    assert.equal(res.accept, false);
    assert.equal(res.opened_before_debugger, true);
    assert.deepEqual(calls.detach, [11]);
    assert.deepEqual(
      calls.tabs.map((op) => op[0]),
      ["create", "update", "remove"]
    );
    assert.equal(calls.tabs[0][1].active, true);
    assert.deepEqual(calls.tabs[1], ["update", 11, { active: true }]);
    assert.deepEqual(calls.tabs[2], ["remove", 900]);
    assert.equal(cdp.getPendingDialog(11), null);
    assert.ok(cdp.attachedTabs.has(11));
    assert.equal(cdp.mainFrameIds.get(11), "MAIN");

    // Nothing open any more and the page answers: a clear "No dialog is showing".
    await assert.rejects(cdp.handleDialog(11, true), /No dialog is showing/);

    // When the page answers late (the user closed the dialog), the placeholder goes away by itself.
    frozen = true;
    const cdp2 = new CdpManager({ policy: new ExtensionPolicy(), attachInitTimeoutMs: 100 });
    await cdp2.ensureAttached(12);
    assert.equal(cdp2.getPendingDialog(12)?.openedBeforeDebugger, true);
    for (const p of pending) p.resolve();
    pending = [];
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(cdp2.getPendingDialog(12), null);
    assert.equal(cdp2.mainFrameIds.get(12), "MAIN");
  } finally {
    globalThis.chrome = prevChrome;
  }
});

test("B3: a dialog seen by CDP is handled through Page.handleJavaScriptDialog, and onceDialogOpened reports it", { timeout: 15_000 }, async () => {
  const prevChrome = globalThis.chrome;
  const { chromeFake, listeners, calls } = makeCdpTestChrome();
  globalThis.chrome = chromeFake;
  try {
    const cdp = new CdpManager({ policy: new ExtensionPolicy() });
    await cdp.ensureAttached(41);
    const wait = cdp.onceDialogOpened(41);
    listeners.event({ tabId: 41 }, "Page.javascriptDialogOpening", { type: "prompt", message: "Name?", defaultPrompt: "x" });
    const dlg = await wait.promise;
    wait.cancel();
    assert.equal(dlg.type, "prompt");
    const res = await cdp.handleDialog(41, true, "Ada");
    assert.deepEqual(res, { handled: true, accept: true, dialog: dlg });
    const sentDialog = calls.send.find((c) => c.method === "Page.handleJavaScriptDialog");
    assert.deepEqual(sentDialog.params, { accept: true, promptText: "Ada" });
    assert.equal(cdp.getPendingDialog(41), null);
    const unused = cdp.onceDialogOpened(41);
    unused.cancel();
    assert.equal(cdp._dialogWaiters.has(41), false);
  } finally {
    globalThis.chrome = prevChrome;
  }
});

test("B3: runIsolatedScript fails fast on an open or inferred dialog instead of waiting 12 s", { timeout: 15_000 }, async () => {
  const { runIsolatedScript } = await import("../extension/lib/tool_executor.js");
  const prevChrome = globalThis.chrome;
  const { chromeFake, listeners } = makeCdpTestChrome();
  let execCalls = 0;
  // A page blocked by a dialog never answers chrome.scripting.
  chromeFake.scripting = {
    executeScript: () => {
      execCalls += 1;
      return new Promise(() => {});
    },
  };
  globalThis.chrome = chromeFake;
  try {
    const cdp = new CdpManager({ policy: new ExtensionPolicy() });
    cdp._notePreAttachDialog(21);
    await assert.rejects(runIsolatedScript(cdp, 21, () => 1), /opened before the debugger attached/);
    assert.equal(execCalls, 0);

    listeners.event({ tabId: 22 }, "Page.javascriptDialogOpening", { type: "confirm", message: "Sure?" });
    await assert.rejects(runIsolatedScript(cdp, 22, () => 1), /open JavaScript confirm dialog \("Sure\?"\)/);
    assert.equal(execCalls, 0);

    // A dialog that opens while the script runs ends the wait at once.
    const t0 = Date.now();
    const run = runIsolatedScript(cdp, 23, () => 1);
    setTimeout(() => listeners.event({ tabId: 23 }, "Page.javascriptDialogOpening", { type: "alert", message: "Hi" }), 50);
    await assert.rejects(run, /open JavaScript alert dialog \("Hi"\)/);
    assert.ok(Date.now() - t0 < 2000, "must not wait for the 12 s script timeout");
    assert.equal(execCalls, 1);
    assert.equal(cdp._dialogWaiters.has(23), false);
  } finally {
    globalThis.chrome = prevChrome;
  }
});

test("T5: console and network logs survive cross-site and failed navigations, with navigation markers", { timeout: 15_000 }, async () => {
  const prevChrome = globalThis.chrome;
  const { chromeFake, listeners, calls } = makeCdpTestChrome();
  globalThis.chrome = chromeFake;
  try {
    const cdp = new CdpManager({ policy: new ExtensionPolicy() });
    await cdp.ensureAttached(31);
    const ev = (method, params) => listeners.event({ tabId: 31 }, method, params);
    ev("Page.frameNavigated", { frame: { id: "F", url: "https://a.example/one", loaderId: "LA" } });
    ev("Runtime.consoleAPICalled", { type: "log", args: [{ type: "string", value: "from A" }] });
    ev("Network.requestWillBeSent", { requestId: "R1", type: "Fetch", request: { url: "https://a.example/api", method: "GET" } });
    // Cross-site: P1-5 isolates prior-origin logs so https://a.example entries never bleed into https://b.example,
    // while retaining the new document's own request and navigation marker.
    ev("Network.requestWillBeSent", { requestId: "LB", type: "Document", request: { url: "https://b.example/two", method: "GET" } });
    ev("Page.frameNavigated", { frame: { id: "F", url: "https://b.example/two", loaderId: "LB" } });
    let net = cdp.getNetworkEntries(31, { limit: 50 });
    assert.deepEqual(net.map((e) => e.requestId), ["navigation:2", "LB"]);
    assert.equal(net[0].type, "Navigation");
    assert.equal(net[0].url, "https://b.example/two");
    let con = cdp.getConsoleEntries(31, "all", 50);
    assert.deepEqual(con.map((e) => e.level), ["navigation"]);
    assert.match(con[0].text, /^Navigated to https:\/\/b\.example\/two\./);

    // Same-origin navigation preserves prior entries from https://b.example.
    ev("Runtime.consoleAPICalled", { type: "log", args: [{ type: "string", value: "from B" }] });
    ev("Network.requestWillBeSent", { requestId: "RB1", type: "Fetch", request: { url: "https://b.example/api", method: "GET" } });
    ev("Network.requestWillBeSent", { requestId: "LB2", type: "Document", request: { url: "https://b.example/three", method: "GET" } });
    ev("Page.frameNavigated", { frame: { id: "F", url: "https://b.example/three", loaderId: "LB2" } });
    net = cdp.getNetworkEntries(31, { limit: 50 });
    assert.deepEqual(net.map((e) => e.requestId), ["navigation:2", "LB", "RB1", "navigation:3", "LB2"]);
    con = cdp.getConsoleEntries(31, "all", 50);
    assert.deepEqual(con.map((e) => e.level), ["navigation", "log", "navigation"]);

    // A failed load commits Chrome's error page. It is judged by the URL that failed: the debugger stays attached
    // and the failed request + navigation marker are visible for the new target origin.
    ev("Network.requestWillBeSent", { requestId: "LC", type: "Document", request: { url: "http://127.0.0.1:9/x", method: "GET" } });
    ev("Network.loadingFailed", { requestId: "LC", errorText: "net::ERR_CONNECTION_REFUSED" });
    ev("Page.frameNavigated", {
      frame: { id: "F", url: "chrome-error://chromewebdata/", unreachableUrl: "http://127.0.0.1:9/x", loaderId: "LC" },
    });
    assert.deepEqual(calls.detach, []);
    assert.ok(cdp.attachedTabs.has(31));
    net = cdp.getNetworkEntries(31, { limit: 50 });
    assert.deepEqual(net.map((e) => e.requestId), ["navigation:4", "LC"]);
    assert.equal(net[0].statusText, "navigation failed");
    assert.equal(net[1].errorText, "net::ERR_CONNECTION_REFUSED");
    con = cdp.getConsoleEntries(31, "all", 50);
    assert.match(con.at(-1).text, /^Navigation to http:\/\/127\.0\.0\.1:9\/x failed/);
    assert.equal(cdp.getConsoleEntries(31, "error", 50).length, 0, "markers are not errors");
    await assert.rejects(cdp.getNetworkResponseBody(31, "navigation:4"), /not a request/);

    // Unchanged security behavior: landing on a denied domain (even as a failed load) wipes the logs and detaches.
    ev("Page.frameNavigated", {
      frame: { id: "F", url: "chrome-error://chromewebdata/", unreachableUrl: "https://chromewebstore.google.com/", loaderId: "LD" },
    });
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(cdp.getNetworkEntries(31).length, 0);
    assert.equal(cdp.getConsoleEntries(31).length, 0);
    assert.deepEqual(calls.detach, [31]);
  } finally {
    globalThis.chrome = prevChrome;
  }
});

// ---- W1_POLICY regression tests: M1 tab pin, M6 line breaks, M10/L2 policy parity ----

// The binding hash the Hub sends with an approved element action, read before the user was asked (W1_CLICK H1)
const HARNESS_BINDING_HASH = "00112233aabbccdd";

function makeExecutorHarness({ tabs, focusedTabId, mode = "balanced", focusKind = "input", refLoc = null }) {
  const calls = { scripts: [], inserted: [], keys: [], clicks: [], settles: 0, updates: [], sent: [] };
  const tabMap = new Map(tabs.map((t) => [t.id, { windowId: 1, status: "complete", title: "", ...t }]));
  const chromeMock = {
    tabs: {
      get: async (id) => {
        const t = tabMap.get(id);
        if (!t) throw new Error(`No tab with id: ${id}`);
        return { ...t };
      },
      query: async () => [{ ...tabMap.get(focusedTabId) }],
      update: async (id, props) => {
        calls.updates.push({ id, props });
        return { ...tabMap.get(id) };
      },
    },
    windows: { update: async () => ({}) },
    scripting: {
      executeScript: async ({ target, func }) => {
        calls.scripts.push({ tabId: target.tabId, name: func.name });
        if (func.name === "isActiveElementSensitiveInPage") return [{ result: { isSensitive: false } }];
        if (func.name === "describeTypingTargetInPage") return [{ result: { kind: focusKind } }];
        if (func.name === "extractReadablePageTextInPage") return [{ result: { ok: true, text: "page text" } }];
        if (func.name === "resolveAndHighlightRefInPage") return [{ result: refLoc }];
        if (func.name === "ensureRefFocusedInPage") return [{ result: { ok: true, focused: true } }];
        // W3_PAGE (N8): after each Enter, type_text checks the same field still has focus in the same page
        if (func.name === "trackTypingTargetInPage") return [{ result: { ok: true } }];
        // W1_CLICK (H1): an approved element action re-reads its target and compares the binding hash
        if (func.name === "describeActionTargetsInPage") {
          return [{ result: { ok: true, targets: [{ ref: "focused", tag: "input", name: "q", binding_hash: HARNESS_BINDING_HASH }] } }];
        }
        return [{ result: null }];
      },
    },
  };
  const cdp = {
    attachedTabs: new Set(),
    // W1_CDP (B3) attaches the debugger, time-limited, before page tools touch the page
    ensureAttached: async (tabId) => {
      cdp.attachedTabs.add(tabId);
      return false;
    },
    getPendingDialog: () => null,
    dispatchInsertText: async (_tabId, text) => {
      calls.inserted.push(text);
      return { dialogOpened: false };
    },
    dispatchKey: async (_tabId, key, mods) => {
      calls.keys.push(`${(mods || []).join("+")}${mods && mods.length ? "+" : ""}${key}`);
      return { dialogOpened: false };
    },
    dispatchClick: async (_tabId, x, y) => {
      calls.clicks.push([x, y]);
      return { dialogOpened: false };
    },
    waitForActionSettle: async () => {
      calls.settles += 1;
    },
  };
  const state = {
    showAgentOverlay: false,
    autoGroupTabs: false,
    activeTurnRunning: false,
    activeTurnTabId: null,
    agentCreatedTabs: new Set(),
    overlayTabs: new Set(),
  };
  const ctx = {
    state,
    policy: new ExtensionPolicy({ mode }),
    cdp,
    hub: { send: (m) => calls.sent.push(m) },
  };
  return { ctx, calls, chromeMock };
}

async function withChrome(chromeMock, fn) {
  const prevChrome = globalThis.chrome;
  globalThis.chrome = chromeMock;
  try {
    return await fn();
  } finally {
    globalThis.chrome = prevChrome;
  }
}

test("M1: a Hub-pinned call acts on the checked tab even when the user focused another tab", async () => {
  const h = makeExecutorHarness({
    tabs: [
      { id: 11, url: "https://agent-task.example.com/page", active: false },
      { id: 22, url: "https://user-focused.example.org/inbox", active: true },
    ],
    focusedTabId: 22,
  });
  await withChrome(h.chromeMock, async () => {
    // Pinned to tab 11 with no tab_id in args: reads tab 11, never the focused tab 22
    await handleToolInvoke(h.ctx, { request_id: "r1", tool: "browser_get_page_text", args: {}, pinned_tab_id: 11 });
    assert.equal(h.calls.sent[0].ok, true, JSON.stringify(h.calls.sent[0]));
    assert.equal(h.calls.sent[0].current_url, "https://agent-task.example.com/page");
    assert.deepEqual(
      h.calls.scripts.filter((s) => s.name === "extractReadablePageTextInPage").map((s) => s.tabId),
      [11]
    );

    // A tab_id that differs from the pin is refused before anything runs on that tab
    h.calls.scripts.length = 0;
    await handleToolInvoke(h.ctx, {
      request_id: "r2",
      tool: "browser_get_page_text",
      args: { tab_id: 22 },
      pinned_tab_id: 11,
    });
    assert.equal(h.calls.sent[1].ok, false);
    assert.match(h.calls.sent[1].error, /Refusing to act on tab 22: the Hub checked policy for tab 11/);
    assert.equal(h.calls.scripts.length, 0);

    // browser_switch_tab cannot jump to a tab other than the pinned one
    await assert.rejects(
      executeTool(h.ctx, "browser_switch_tab", { tab_id: 22 }, { pinnedTabId: 11 }),
      /Refusing to switch to tab 22/
    );

    // Without a pin (older Hub) the old behaviour stays: the focused tab
    const out = await executeTool(h.ctx, "browser_get_page_text", {}, {});
    assert.equal(out.currentUrl, "https://user-focused.example.org/inbox");
  });
});

test("M1: a pinned call wins over the side-panel turn tab, and a matching tab_id is accepted", async () => {
  const h = makeExecutorHarness({
    tabs: [
      { id: 5, url: "https://turn-tab.example.com/", active: false },
      { id: 6, url: "https://checked.example.net/", active: true },
    ],
    focusedTabId: 6,
  });
  h.ctx.state.activeTurnRunning = true;
  h.ctx.state.activeTurnTabId = 5;
  await withChrome(h.chromeMock, async () => {
    const pinned = await executeTool(h.ctx, "browser_get_page_text", {}, { pinnedTabId: 6 });
    assert.equal(pinned.currentUrl, "https://checked.example.net/");
    const same = await executeTool(h.ctx, "browser_get_page_text", { tab_id: 6 }, { pinnedTabId: 6 });
    assert.equal(same.currentUrl, "https://checked.example.net/");
    // Unpinned during a turn keeps using the turn tab (unchanged behaviour)
    const unpinned = await executeTool(h.ctx, "browser_get_page_text", {}, {});
    assert.equal(unpinned.currentUrl, "https://turn-tab.example.com/");
  });
});

test("M6: a line break typed into a single-line field counts as a submit and asks where submit asks", async () => {
  const tabs = [{ id: 7, url: "https://shop.example.com/search", active: true }];
  // Hub says a submit would ask here (balanced mode): the newline must not press Enter unasked
  let h = makeExecutorHarness({ tabs, focusedTabId: 7, focusKind: "input" });
  await withChrome(h.chromeMock, async () => {
    const out = await executeTool(h.ctx, "browser_type_text", {
      text: "first line\nsecond line",
      _newline_submit_needs_approval: true,
    });
    assert.equal(out.needsApproval, true);
    assert.match(out.error, /presses Enter, which can submit the form/);
    assert.deepEqual(h.calls.inserted, []);
    assert.deepEqual(h.calls.keys, []);

    // After the user approves, the text is typed and the Enter press is reported as a submit
    const approved = await executeTool(
      h.ctx,
      "browser_type_text",
      // The real Hub re-reads the target on the second ask and sends its binding with the approved call
      { text: "first line\nsecond line", _newline_submit_needs_approval: true, _expected_binding_hash: HARNESS_BINDING_HASH },
      { approvedByUser: true }
    );
    assert.deepEqual(h.calls.inserted, ["first line", "second line"]);
    assert.deepEqual(h.calls.keys, ["Enter"]);
    assert.equal(approved.result.submitted, true);
  });

  // Hub says a submit would not ask (autonomous mode): no prompt, behaviour unchanged
  h = makeExecutorHarness({ tabs, focusedTabId: 7, focusKind: "input", mode: "autonomous" });
  await withChrome(h.chromeMock, async () => {
    const out = await executeTool(h.ctx, "browser_type_text", {
      text: "a\nb",
      _newline_submit_needs_approval: false,
    });
    assert.equal(out.needsApproval, undefined);
    assert.deepEqual(h.calls.keys, ["Enter"]);
  });

  // Older Hub without the hint: balanced mode still asks; focus on the page body also asks
  for (const kind of ["input", "other", "none", "unknown"]) {
    h = makeExecutorHarness({ tabs, focusedTabId: 7, focusKind: kind, mode: "balanced" });
    await withChrome(h.chromeMock, async () => {
      const out = await executeTool(h.ctx, "browser_type_text", { text: "x\ny" });
      assert.equal(out.needsApproval, true, `focus kind ${kind} must ask`);
      assert.deepEqual(h.calls.keys, []);
    });
  }
});

test("M6: multi-line text in a textarea types without asking and never presses Enter", async () => {
  const tabs = [{ id: 8, url: "https://forum.example.com/reply", active: true }];
  const h = makeExecutorHarness({ tabs, focusedTabId: 8, focusKind: "textarea" });
  await withChrome(h.chromeMock, async () => {
    const out = await executeTool(h.ctx, "browser_type_text", {
      text: "Line one\r\nLine two\nLine three",
      _newline_submit_needs_approval: true,
    });
    assert.equal(out.needsApproval, undefined);
    assert.deepEqual(h.calls.inserted, ["Line one\nLine two\nLine three"]);
    assert.deepEqual(h.calls.keys, []);
    assert.equal(out.result.submitted, false);
  });

  // contenteditable editors keep Shift+Enter (a soft line break), also without asking
  const ce = makeExecutorHarness({ tabs, focusedTabId: 8, focusKind: "contenteditable" });
  await withChrome(ce.chromeMock, async () => {
    const out = await executeTool(ce.ctx, "browser_type_text", {
      text: "hi\nthere",
      _newline_submit_needs_approval: true,
    });
    assert.equal(out.needsApproval, undefined);
    assert.deepEqual(ce.calls.keys, ["Shift+Enter"]);
  });

  // Text without line breaks is unchanged: no focus probe, no prompt
  const plain = makeExecutorHarness({ tabs, focusedTabId: 8, focusKind: "input" });
  await withChrome(plain.chromeMock, async () => {
    const out = await executeTool(plain.ctx, "browser_type_text", { text: "single line" });
    assert.equal(out.needsApproval, undefined);
    assert.equal(plain.calls.scripts.some((s) => s.name === "describeTypingTargetInPage"), false);
    assert.deepEqual(plain.calls.inserted, ["single line"]);
  });
});

test("M6: a line break into a risky single-line ref asks before the field is clicked", async () => {
  const tabs = [{ id: 9, url: "https://chat.example.com/", active: true }];
  const refLoc = {
    ok: true,
    x: 40,
    y: 50,
    label: "Send message",
    riskText: "Send message",
    tagName: "INPUT",
    isContentEditable: false,
    isPassword: false,
  };
  const h = makeExecutorHarness({ tabs, focusedTabId: 9, focusKind: "input", mode: "autonomous", refLoc });
  await withChrome(h.chromeMock, async () => {
    const out = await executeTool(h.ctx, "browser_type_text", {
      ref_id: "ref_3",
      text: "hello\n",
      _newline_submit_needs_approval: false,
    });
    assert.equal(out.needsApproval, true);
    assert.equal(out.resolvedLabel, "Send message");
    assert.deepEqual(h.calls.clicks, []);
  });
  // The same ref as a textarea does not count as a submit
  const ta = makeExecutorHarness({
    tabs,
    focusedTabId: 9,
    focusKind: "textarea",
    mode: "autonomous",
    refLoc: { ...refLoc, tagName: "TEXTAREA" },
  });
  await withChrome(ta.chromeMock, async () => {
    const out = await executeTool(ta.ctx, "browser_type_text", {
      ref_id: "ref_3",
      text: "hello\nworld",
      _newline_submit_needs_approval: false,
    });
    assert.equal(out.needsApproval, undefined);
    assert.deepEqual(ta.calls.inserted, ["hello\nworld"]);
  });
});

test("M6: describeTypingTargetInPage follows focus through shadow roots and same-origin frames", () => {
  const prevDoc = globalThis.document;
  const prevChrome = globalThis.chrome;
  globalThis.chrome = undefined;
  const el = (tagName, extra = {}) => ({
    nodeType: 1,
    tagName,
    isContentEditable: false,
    shadowRoot: null,
    getAttribute: (name) => (name === "type" ? extra.type || null : null),
    ...extra,
  });
  try {
    globalThis.document = { activeElement: el("TEXTAREA") };
    assert.deepEqual(describeTypingTargetInPage(), { kind: "textarea" });
    globalThis.document = { activeElement: el("INPUT", { type: "search" }) };
    assert.deepEqual(describeTypingTargetInPage(), { kind: "input", inputType: "search" });
    globalThis.document = { activeElement: el("DIV", { isContentEditable: true }) };
    assert.deepEqual(describeTypingTargetInPage(), { kind: "contenteditable" });
    const host = el("CHAT-BOX", { shadowRoot: { activeElement: el("TEXTAREA") } });
    globalThis.document = { activeElement: host };
    assert.deepEqual(describeTypingTargetInPage(), { kind: "textarea" });
    const frame = el("IFRAME", { contentDocument: { activeElement: el("INPUT") } });
    globalThis.document = { activeElement: frame };
    assert.deepEqual(describeTypingTargetInPage(), { kind: "input", inputType: "text" });
    const crossOrigin = el("IFRAME");
    Object.defineProperty(crossOrigin, "contentDocument", {
      get() {
        throw new Error("cross-origin");
      },
    });
    globalThis.document = { activeElement: crossOrigin };
    assert.deepEqual(describeTypingTargetInPage(), { kind: "other", tagName: "IFRAME" });
    globalThis.document = { activeElement: el("BODY") };
    assert.deepEqual(describeTypingTargetInPage(), { kind: "other", tagName: "BODY" });
    globalThis.document = { activeElement: null };
    assert.deepEqual(describeTypingTargetInPage(), { kind: "none" });
  } finally {
    globalThis.document = prevDoc;
    globalThis.chrome = prevChrome;
  }
});

test("M10: extension policy blocks Chrome remote debugging endpoints but keeps local dev servers", () => {
  for (const mode of ["strict", "balanced", "autonomous", "unattended"]) {
    const p = new ExtensionPolicy({ mode });
    for (const url of [
      "http://127.0.0.1:9222/json",
      "http://localhost:9222/json/version",
      "http://[::1]:9222/",
      "http://192.168.1.20:9222/json/list",
      "http://127.0.0.1:9229/",
      "http://127.0.0.1:8080/json/version",
      "http://127.0.0.1:8080/%6Ason/list",
      "http://localhost:8080//json/",
      "http://127.0.0.1:8080/devtools/page/ABC",
      "http://127.0.0.1:18765/health",
    ]) {
      assert.equal(p.validateUrl(url).allowed, false, `${mode} must block ${url}`);
    }
    for (const url of [
      "http://localhost:3000/",
      "http://127.0.0.1:5173/app",
      "http://192.168.1.20:8080/",
      "https://example.com:9222/json",
      "https://news.example.org/json",
    ]) {
      assert.equal(p.validateUrl(url).allowed, true, `${mode} must allow ${url}`);
    }
  }
});

test("L2: extension upload jail matches the Hub for shell startup files and credential folders", () => {
  for (const path of [
    "/home/u/.bashrc",
    "/home/u/.zshrc",
    "/home/u/.profile",
    "/home/u/.bash_profile",
    "/home/u/.zprofile",
    "/home/u/.password-store/bank.gpg",
    "/home/u/.claude/settings.json",
    "/home/u/.config/microsoft-edge/Default/Cookies",
  ]) {
    assert.equal(validateUploadFilePaths([path]).allowed, false, `must block ${path}`);
  }
  assert.equal(validateUploadFilePaths(["/home/u/Documents/report.pdf"]).allowed, true);
});

// --- W2_SCREEN: HiDPI screenshot scale (T3), frame budget (T4), viewport limits (L3), tab groups (T9, E4) ---

/** A base64 PNG whose IHDR says width x height, padded to `totalBytes` (the body is not a real image). */
function fakePngB64(width, height, totalBytes = 64) {
  const buf = Buffer.alloc(Math.max(33, Math.round(totalBytes)));
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(buf, 0);
  buf.writeUInt32BE(13, 8);
  buf.write("IHDR", 12, "ascii");
  buf.writeUInt32BE(width, 16);
  buf.writeUInt32BE(height, 20);
  return buf.toString("base64");
}

/**
 * A CdpManager whose CDP answers like Chrome: the image is clip.width x clip.scale x chromeDpr wide.
 * layoutRatio is what Page.getLayoutMetrics shows (an emulated deviceScaleFactor does not show there).
 */
function makeScreenshotCdp({ cssW = 1280, cssH = 717, contentH = 717, layoutRatio = 1, chromeDpr = 1, bytesPerPixel = 0, ignoreScale = false } = {}) {
  const cdp = new CdpManager({ policy: new ExtensionPolicy() });
  const shots = [];
  const calls = [];
  cdp.send = async (_tabId, method, params = {}) => {
    calls.push({ method, params });
    if (method === "Page.getLayoutMetrics") {
      return {
        layoutViewport: { clientWidth: cssW * layoutRatio, clientHeight: cssH * layoutRatio, pageX: 0, pageY: 0 },
        cssLayoutViewport: { clientWidth: cssW, clientHeight: cssH, pageX: 0, pageY: 0 },
        cssContentSize: { width: cssW, height: contentH },
      };
    }
    if (method === "Page.captureScreenshot") {
      const k = ignoreScale ? 1 : params.clip.scale * chromeDpr;
      const w = Math.max(1, Math.round(params.clip.width * k));
      const h = Math.max(1, Math.round(params.clip.height * k));
      shots.push({ clipScale: params.clip.scale, w, h });
      return { data: fakePngB64(w, h, 64 + w * h * bytesPerPixel) };
    }
    return {};
  };
  return { cdp, shots, calls };
}

test("T3: screenshots divide clip.scale by the device pixel ratio and report the delivered image px per CSS px", async () => {
  const { layoutDevicePixelRatio } = await import("../extension/lib/cdp.js");
  assert.equal(layoutDevicePixelRatio({ layoutViewport: { clientWidth: 2560 }, cssLayoutViewport: { clientWidth: 1280 } }), 2);
  assert.equal(layoutDevicePixelRatio({ layoutViewport: { clientWidth: 1920 }, cssLayoutViewport: { clientWidth: 1280 } }), 1.5);
  assert.equal(layoutDevicePixelRatio({}), 1);

  // DPR 2, scale=0.5: Chrome is asked for 0.25 and returns 640 px for 1280 CSS px (it used to return 1280)
  let { cdp, shots } = makeScreenshotCdp({ layoutRatio: 2, chromeDpr: 2 });
  let res = await cdp.captureScreenshot(1, { scale: 0.5, format: "png" });
  assert.equal(shots.length, 1);
  assert.equal(shots[0].clipScale, 0.25);
  assert.deepEqual(res.image_size, { width: 640, height: 359 });
  assert.equal(res.scale, 0.5);
  assert.equal(res.device_pixel_ratio, 2);
  assert.equal(res.size_limited, undefined);

  // DPR 2, default: one image px per CSS px (it used to be 1440 px wide while reporting scale 0.569)
  res = await cdp.captureScreenshot(1, {});
  assert.deepEqual(res.image_size, { width: 1280, height: 717 });
  assert.equal(res.scale, 1);

  // DPR 1.5
  ({ cdp, shots } = makeScreenshotCdp({ layoutRatio: 1.5, chromeDpr: 1.5 }));
  res = await cdp.captureScreenshot(1, { scale: 0.5 });
  assert.deepEqual(res.image_size, { width: 640, height: 359 });
  assert.equal(res.scale, 0.5);

  // An emulated deviceScaleFactor 2 does not show in the layout metrics: the decoded width shows it, the
  // capture is taken again with the measured ratio, and the next capture of the tab uses it at once.
  ({ cdp, shots } = makeScreenshotCdp({ layoutRatio: 1, chromeDpr: 2 }));
  res = await cdp.captureScreenshot(1, { scale: 0.5 });
  assert.equal(shots.length, 2);
  assert.deepEqual(res.image_size, { width: 640, height: 359 });
  assert.equal(res.device_pixel_ratio, 2);
  res = await cdp.captureScreenshot(1, { scale: 0.5 });
  assert.equal(shots.length, 3);
  assert.equal(res.scale, 0.5);
  // A new emulation drops what was learned
  await cdp.resizeViewport(1, { width: 800, height: 600, deviceScaleFactor: 1 });
  assert.equal(cdp._shotDprHints.has(1), false);

  // Zoom crops: scale 2 at DPR 2 means 2 image px per CSS px, not 4
  ({ cdp, shots } = makeScreenshotCdp({ layoutRatio: 2, chromeDpr: 2 }));
  res = await cdp.captureZoomScreenshot(1, { x0: 0, y0: 0, x1: 100, y1: 100, coordinateSpace: "css_pixels", scale: 2 });
  assert.equal(shots[0].clipScale, 1);
  assert.deepEqual(res.image_size, { width: 200, height: 200 });
  assert.equal(res.scale, 2);
  assert.equal(res.device_pixel_ratio, 2);
});

test("T4: a capture that would not fit the byte budget is taken again smaller and says so; one that cannot fit is refused", async () => {
  // A 16000 CSS px full page whose image would be ~1.4 MB as base64, with a 200 KB budget
  const { cdp, shots } = makeScreenshotCdp({ contentH: 16000, layoutRatio: 2, chromeDpr: 2, bytesPerPixel: 0.05 });
  const res = await cdp.captureScreenshot(1, { fullPage: true, format: "png", maxBytes: 200_000 });
  assert.ok(shots.length >= 2 && shots.length <= 5, `took ${shots.length} captures`);
  assert.ok(res.image_base64.length <= 200_000, `image is ${res.image_base64.length} chars`);
  assert.equal(res.size_limited, true);
  assert.equal(res.requested_scale, 1);
  assert.ok(res.scale < 1 && res.scale > 0);
  assert.match(res.size_note, /fits in one message to the Hub/);
  assert.equal(res.image_size.height, Math.round(16000 * shots.at(-1).clipScale * 2));

  // Chrome ignoring the scale (nothing gets smaller): refused with an error instead of an oversized frame
  const stuck = makeScreenshotCdp({ contentH: 16000, bytesPerPixel: 0.05, ignoreScale: true });
  await assert.rejects(
    stuck.cdp.captureScreenshot(1, { fullPage: true, format: "png", maxBytes: 200_000 }),
    /fits in one message to the Hub/
  );
  assert.ok(stuck.shots.length <= 6);
});

test("T4: the frame budget follows the Hub's max_frame_bytes; oversized tool results and frames are never sent", async () => {
  const { DEFAULT_MAX_FRAME_BYTES, HubSocketClient, utf8ByteLength } = await import("../extension/lib/protocol.js");
  const { hubFrameLimit, screenshotByteBudget } = await import("../extension/lib/tool_executor.js");
  assert.equal(DEFAULT_MAX_FRAME_BYTES, 10 * 1024 * 1024);
  assert.equal(hubFrameLimit({}), DEFAULT_MAX_FRAME_BYTES);
  assert.equal(hubFrameLimit({ maxFrameBytes: 4_000_000 }), 4_000_000);
  assert.equal(screenshotByteBudget({ maxFrameBytes: 4_000_000 }), 2_800_000);
  assert.equal(utf8ByteLength("abc"), 3);
  assert.equal(utf8ByteLength("é✓"), 5);

  // HubSocketClient.send refuses a frame over the Hub's limit instead of letting the Hub close the socket
  const client = new HubSocketClient({ rolePrefix: "bg", onMessage: () => {}, onStatus: () => {} });
  const wire = [];
  client.ws = { readyState: WebSocket.OPEN, send: (t) => wire.push(t) };
  client.authenticated = true;
  client.maxFrameBytes = 100;
  assert.equal(client.send({ type: "tool_result", result: "x".repeat(200) }), false);
  assert.equal(client.send({ type: "ping" }), true);
  assert.equal(wire.length, 1);

  // handleToolInvoke answers the call with an error when the result frame would not fit
  const { ctx, calls, chromeMock } = makeExecutorHarness({
    tabs: [{ id: 7, url: "https://example.com/" }],
    focusedTabId: 7,
  });
  await withChrome(chromeMock, async () => {
    await handleToolInvoke(ctx, { request_id: "r1", tool: "browser_get_page_text", args: { tab_id: 7 } });
    ctx.hub.maxFrameBytes = 120;
    await handleToolInvoke(ctx, { request_id: "r2", tool: "browser_get_page_text", args: { tab_id: 7 } });
  });
  const r1 = calls.sent.find((m) => m.request_id === "r1");
  const r2 = calls.sent.find((m) => m.request_id === "r2");
  assert.equal(r1.ok, true);
  assert.equal(r2.ok, false);
  assert.match(r2.error, /over the 108 bytes that fit in one message to the Hub/);
  assert.ok(JSON.stringify(r2).length < 2000);
});

test("L3: resizeViewport holds every caller to the viewport limits", async () => {
  const { VIEWPORT_LIMITS } = await import("../extension/lib/cdp.js");
  assert.deepEqual({ ...VIEWPORT_LIMITS }, { minWidth: 240, maxWidth: 3840, minHeight: 240, maxHeight: 2160, minScale: 1, maxScale: 3 });
  const { cdp, calls } = makeScreenshotCdp();
  const sent = () => calls.filter((c) => c.method === "Emulation.setDeviceMetricsOverride").at(-1).params;

  let res = await cdp.resizeViewport(1, { width: 100000, height: 100000, deviceScaleFactor: 50 });
  assert.deepEqual(sent(), { width: 3840, height: 2160, deviceScaleFactor: 3, mobile: false });
  assert.equal(res.clamped, true);
  assert.equal(res.device_scale_factor, 3);

  await cdp.resizeViewport(1, { width: 10, height: -50, deviceScaleFactor: 0.1 });
  assert.deepEqual(sent(), { width: 240, height: 240, deviceScaleFactor: 1, mobile: false });

  await cdp.resizeViewport(1, { width: "abc", height: Number.NaN, deviceScaleFactor: Infinity });
  assert.deepEqual(sent(), { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });

  res = await cdp.resizeViewport(1, { width: 390, height: 844, deviceScaleFactor: 2, mobile: true });
  assert.deepEqual(sent(), { width: 390, height: 844, deviceScaleFactor: 2, mobile: true });
  assert.equal(res.clamped, undefined);
});

/** chrome.tabs / chrome.tabGroups fake that records group, ungroup and title changes. */
function makeTabGroupChrome(tabList, groupList = []) {
  const tabs = new Map(tabList.map((t) => [t.id, { windowId: 100, groupId: -1, title: "", ...t }]));
  const groups = new Map(groupList.map((g) => [g.id, { windowId: 100, color: "grey", ...g }]));
  let nextGroupId = 900;
  const log = { grouped: [], ungrouped: [], updates: [] };
  const chromeMock = {
    storage: { session: { set: async () => {}, get: async () => ({}) }, local: { set: async () => {}, get: async () => ({}) } },
    sidePanel: { setOptions: async () => {} },
    windows: { update: async () => ({}) },
    tabs: {
      get: async (id) => {
        if (!tabs.has(id)) throw new Error(`No tab with id: ${id}`);
        return { ...tabs.get(id) };
      },
      query: async (q = {}) =>
        [...tabs.values()].filter((t) => (q.groupId == null || t.groupId === q.groupId) && (!q.active || t.id === tabList[0].id)),
      group: async ({ tabIds, groupId }) => {
        let gid = groupId;
        if (gid == null) {
          gid = nextGroupId++;
          groups.set(gid, { id: gid, windowId: 100, title: "", color: "grey" });
        }
        for (const id of tabIds) tabs.get(id).groupId = gid;
        log.grouped.push({ tabIds: [...tabIds], gid });
        return gid;
      },
      ungroup: async (ids) => {
        for (const id of [].concat(ids)) tabs.get(id).groupId = -1;
        log.ungrouped.push([].concat(ids));
      },
      update: async (id) => ({ ...tabs.get(id) }),
    },
    tabGroups: {
      get: async (gid) => {
        if (!groups.has(gid)) throw new Error("No group");
        return { ...groups.get(gid) };
      },
      query: async () => [...groups.values()],
      update: async (gid, patch) => {
        Object.assign(groups.get(gid), patch);
        log.updates.push({ gid, ...patch });
      },
    },
  };
  return { tabs, groups, log, chromeMock };
}

test("T9: browser_tab_group ungroup sticks; only an explicit group or add puts the tab back", async () => {
  const { addTabToActiveSessionGroup, removeTabFromSessionGroup } = await import("../extension/lib/tab_manager.js");
  const fake = makeTabGroupChrome([
    { id: 1, url: "https://example.com/1" },
    { id: 2, url: "https://example.com/2" },
  ]);
  const prevChrome = globalThis.chrome;
  globalThis.chrome = fake.chromeMock;
  try {
    const state = createSwState();
    const policy = new ExtensionPolicy({ mode: "unattended" });
    const ctx = { state, policy, cdp: { attachedTabs: new Set(), detach: async () => {} }, hub: { send: () => true } };

    await highlightWorkingTab(state, policy, 1); // first page tool groups the tab
    const gid = fake.tabs.get(1).groupId;
    assert.notEqual(gid, -1);
    assert.equal(state.ownedGroupIds.has(gid), true);

    const out = await executeTool(ctx, "browser_tab_group", { action: "ungroup", tab_ids: [1] });
    assert.deepEqual(out.result, { ungrouped: [1] });
    assert.equal(fake.tabs.get(1).groupId, -1);

    // The next page tools (each calls highlightWorkingTab) leave it ungrouped (it used to be regrouped)
    await highlightWorkingTab(state, policy, 1);
    await highlightWorkingTab(state, policy, 1, { focus: true });
    assert.equal(fake.tabs.get(1).groupId, -1);

    // It survives a worker restart
    let saved = null;
    fake.chromeMock.storage.session.set = async (obj) => (saved = JSON.parse(JSON.stringify(obj)));
    fake.chromeMock.storage.session.get = async () => saved || {};
    persistSessionState(state);
    const revived = createSwState();
    await hydrateSessionState(revived);
    assert.equal(revived.keepUngroupedTabs.has(1), true);

    // An explicit group request puts it back and ends the opt-out
    const grouped = await executeTool(ctx, "browser_tab_group", { action: "group", tab_ids: [1] });
    assert.notEqual(fake.tabs.get(1).groupId, -1);
    assert.equal(state.ownedGroupIds.has(grouped.result.group_id), true);
    assert.equal(state.keepUngroupedTabs.has(1), false);

    // The Side Panel "remove from group" sticks too, until the Side Panel "add" joins it again
    await highlightWorkingTab(state, policy, 2);
    assert.notEqual(fake.tabs.get(2).groupId, -1);
    await removeTabFromSessionGroup(state, policy, ctx.cdp, 2, { closeIfAgent: false });
    await highlightWorkingTab(state, policy, 2);
    assert.equal(fake.tabs.get(2).groupId, -1);
    await addTabToActiveSessionGroup(state, policy, 2);
    assert.notEqual(fake.tabs.get(2).groupId, -1);
    assert.equal(state.keepUngroupedTabs.has(2), false);
  } finally {
    globalThis.chrome = prevChrome;
  }
});

test("E4: STOP / Ungroup / renames touch only groups the extension created; a follow-up turn clears the ✓", async () => {
  const { renameActiveSessionGroup, ungroupAgentTabs } = await import("../extension/lib/tab_manager.js");
  const fake = makeTabGroupChrome(
    [
      { id: 1, url: "https://example.com/1", groupId: 50 },
      { id: 2, url: "https://example.com/2", groupId: 50 },
      { id: 3, url: "https://example.com/3", groupId: 60 },
      { id: 4, url: "https://example.com/4", groupId: 61 },
    ],
    [
      { id: 50, title: "Antigravity notes", color: "purple" }, // the user's group
      { id: 60, title: "Research", color: "blue" }, // the extension's group
      { id: 61, title: "✓ Reading", color: "green" }, // the user's group
    ]
  );
  const prevChrome = globalThis.chrome;
  globalThis.chrome = fake.chromeMock;
  try {
    const state = createSwState();
    const policy = new ExtensionPolicy();
    state.ownedGroupIds.add(60);

    // A session record that points at a user's group (as the old title adoption made) is dropped, not ungrouped
    state.sessionGroups.set(state.sessionKey, { groupId: 50, windowId: 100, title: "Antigravity notes", done: false });
    await renameActiveSessionGroup(state, null, { done: true });
    assert.equal(fake.log.updates.length, 0);
    await ungroupAgentTabs(state, policy);
    assert.deepEqual(fake.log.ungrouped, []);
    assert.equal(fake.tabs.get(1).groupId, 50);
    assert.equal(state.sessionGroups.has(state.sessionKey), false);

    // Fallback list: a tab the agent grouped that the user then moved into their "✓ Reading" group stays there
    state.agentGroupedTabs.add(4);
    await ungroupAgentTabs(state, policy);
    assert.deepEqual(fake.log.ungrouped, []);

    // The extension's own group is ungrouped
    state.sessionGroups.set(state.sessionKey, { groupId: 60, windowId: 100, title: "Research", done: false });
    await ungroupAgentTabs(state, policy);
    assert.deepEqual(fake.log.ungrouped, [[3]]);
    assert.equal(fake.tabs.get(4).groupId, 61);
  } finally {
    globalThis.chrome = prevChrome;
  }

  // A follow-up turn sent from the Side Panel takes the "✓" off the session's own group
  const stubs = installChatStubs();
  try {
    const groupTitles = new Map([[70, "✓ Check pricing details"]]);
    globalThis.chrome.tabGroups = {
      get: async (gid) => ({ id: gid, windowId: 1, title: groupTitles.get(gid), color: "cyan" }),
      update: async (gid, patch) => groupTitles.set(gid, patch.title),
      query: async () => [],
    };
    const { state, ports } = makeBridge(stubs);
    state.ownedGroupIds.add(70);
    state.activeChatId = "chat_P";
    state.sessionGroups.set(state.sessionKey, {
      groupId: 70,
      windowId: 1,
      title: "✓ Check pricing details",
      baseTitle: "Check pricing details",
      color: "cyan",
      hex: "#06b6d4",
      done: true,
    });
    await ports[0].emit({ type: "chat_send", prompt: "Compare enterprise tier", chat_id: "chat_P" });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(groupTitles.get(70), "Check pricing details");
    assert.equal(state.sessionGroups.get(state.sessionKey).done, false);
  } finally {
    stubs.restore();
  }
});

// --- W2_CHAT_B: prewarm (N1, C4), model choice (C5), one cancel (C6), schedules (B4, E2) ---

const tick = () => new Promise((r) => setTimeout(r, 0));

function connectBridgeWith(stubs, setup, { authenticated = true } = {}) {
  const state = createSwState();
  state.bootstrapDone = true;
  setup?.(state);
  const hub = {
    authenticated,
    sent: [],
    send(m) {
      if (!this.authenticated) return false;
      this.sent.push(m);
      return true;
    },
  };
  registerSidepanelBridge({ state, policy: new ExtensionPolicy(), cdp: { attachedTabs: new Set() }, hub }, {
    performEmergencyStopCleanup: async () => {},
  });
  const ports = [makePort(), makePort()];
  for (const port of ports) for (const fn of stubs.connectListeners) fn(port);
  return { state, hub, ports };
}

const MODELS = [
  { id: "gemini-4-neon-low", label: "Gemini 4 Neon (Low)" },
  { id: "claude-opus-5-5-high", label: "Claude Opus 5.5 (High)" },
];

test("W2_CHAT_B N1/C4/C5: a reopened panel prewarms the chat it shows with the remembered model", async () => {
  const stubs = installChatStubs();
  try {
    const { state, hub, ports } = connectBridgeWith(stubs, (st) => {
      st.availableModels = MODELS;
      st.selectedModel = "claude-opus-5-5-high";
      st.activeChatId = "chat_hist_1";
      st.activeConversationId = "hist-conv-42";
    });
    await tick();
    await tick();
    const prewarms = hub.sent.filter((m) => m.type === "prewarm_agent");
    assert.equal(prewarms.length, 2); // one per opened panel
    assert.deepEqual(prewarms[0], { type: "prewarm_agent", chat_id: "chat_hist_1", model: "claude-opus-5-5-high" });
    const init = ports[0].posted.find((m) => m.type === "init_state");
    assert.equal(init.selectedModel, "claude-opus-5-5-high");
    assert.equal(init.activeConversationId, "hist-conv-42");

    // The user picks a model: remembered in chrome.storage.local and shown in the other window
    await ports[0].emit({ type: "set_model", model: "gemini-4-neon-low" });
    assert.equal(state.selectedModel, "gemini-4-neon-low");
    assert.equal(stubs.local.selectedModel, "gemini-4-neon-low");
    assert.deepEqual(ports[1].posted.at(-1), { type: "settings_updated", selectedModel: "gemini-4-neon-low" });
    for (const bad of ["--danger", "a b", "../x", "", 42]) {
      await ports[0].emit({ type: "set_model", model: bad });
    }
    assert.equal(state.selectedModel, "gemini-4-neon-low");

    // preferredModel: the remembered model if agy still offers it, else the first one
    assert.equal(preferredModel(state), "gemini-4-neon-low");
    state.selectedModel = "retired-model";
    assert.equal(preferredModel(state), "gemini-4-neon-low");
    state.availableModels = [];
    assert.equal(preferredModel(state), "retired-model");
    state.selectedModel = null;
    assert.equal(preferredModel(state), null);

    // A fresh empty view prewarms an empty conversation (no chat id)
    const fresh = connectBridgeWith(stubs, (st) => {
      st.availableModels = MODELS;
    });
    await tick();
    await tick();
    assert.deepEqual(fresh.hub.sent.find((m) => m.type === "prewarm_agent"), {
      type: "prewarm_agent",
      chat_id: null,
      model: "gemini-4-neon-low",
    });
  } finally {
    stubs.restore();
  }
});

test("W2_CHAT_B C5: the model picker shows the remembered model and reports a model agy no longer offers", () => {
  const prevDoc = globalThis.document;
  globalThis.document = { createElement: () => ({ value: "", textContent: "", title: "" }) };
  const select = {
    options: [],
    _value: "",
    get value() {
      return this._value;
    },
    set value(v) {
      if (this.options.some((o) => o.value === v)) this._value = v;
    },
    set textContent(_v) {
      this.options = [];
      this._value = "";
    },
    appendChild(o) {
      this.options.push(o);
      if (!this._value) this._value = o.value;
    },
  };
  try {
    const els = { modelSelect: select };
    // Before the fix a new panel always showed the first model
    assert.deepEqual(populateModels(els, MODELS, "claude-opus-5-5-high"), {
      selected: "claude-opus-5-5-high",
      missing: false,
    });
    assert.equal(select.value, "claude-opus-5-5-high");
    // A second refresh keeps it
    populateModels(els, MODELS, "claude-opus-5-5-high");
    assert.equal(select.value, "claude-opus-5-5-high");
    // Gone from agy's list: the first model is used and the caller is told (no silent switch)
    assert.deepEqual(populateModels(els, MODELS, "retired-model"), { selected: "claude-opus-5-5-high", missing: true });
    // No list from the Hub yet: the remembered model is kept as an option
    const res = populateModels(els, [], "claude-opus-5-5-high");
    assert.equal(res.selected, "claude-opus-5-5-high");
    assert.equal(res.missing, false);
  } finally {
    globalThis.document = prevDoc;
  }
});

test("W2_CHAT_B C6: New Chat during a turn sends exactly one cancel naming the turn; a scheduled run goes on", async () => {
  const stubs = installChatStubs();
  try {
    const { state, hub, ports } = connectBridgeWith(stubs, (st) => {
      st.activeChatId = "chat_A";
      st.activeConversationId = "conv-a";
      st.activeTurnRunning = true;
      st.activeTurnId = "turn_1";
      st.activeTurnChatId = "chat_A";
      st.turnCreatedTabs = new Set([9]);
    });
    await tick();
    hub.sent.length = 0;
    await ports[0].emit({ type: "clear_chat", cancelTurn: true });
    const cancels = hub.sent.filter((m) => m.type === "chat_cancel");
    assert.deepEqual(cancels, [{ type: "chat_cancel", turn_id: "turn_1" }]);
    assert.equal(state.activeTurnRunning, false);
    assert.equal(state.activeTurnId, null);
    assert.equal(state.activeChatId, null);
    assert.equal(state.turnCreatedTabs.size, 0);
    const cleared = ports[1].posted.find((m) => m.type === "chat_cleared");
    assert.equal(cleared.turnRunning, false);

    // Stop button: the cancel names the running turn, so a late one cannot stop a newer turn
    state.activeTurnRunning = true;
    state.activeTurnId = "turn_2";
    hub.sent.length = 0;
    await ports[0].emit({ type: "chat_cancel" });
    assert.deepEqual(hub.sent, [{ type: "chat_cancel", turn_id: "turn_2" }]);

    // Deleting the shown chat during its turn: the Hub stops that turn, the worker sends no cancel
    state.activeChatId = "chat_B";
    state.activeTurnChatId = "chat_B";
    state.chatHistory = [chatRec("chat_B", "conv-b", ["B", "ok"])];
    hub.sent.length = 0;
    await ports[0].emit({ type: "delete_chat", chatId: "chat_B" });
    assert.equal(hub.sent.filter((m) => m.type === "chat_cancel").length, 0);
    assert.equal(hub.sent.filter((m) => m.type === "delete_chat").length, 1);
    assert.equal(state.activeTurnRunning, false);

    // A scheduled run in its own chat: New Chat neither cancels it nor drops its state (E2)
    state.activeChatId = "chat_C";
    state.activeTurnRunning = true;
    state.activeTurnId = "turn_sched";
    state.activeTurnChatId = "chat_sched";
    state.activeScheduledTaskName = "Digest";
    state.turnCreatedTabs = new Set([12]);
    hub.sent.length = 0;
    await ports[0].emit({ type: "clear_chat", cancelTurn: false });
    assert.equal(hub.sent.filter((m) => m.type === "chat_cancel").length, 0);
    assert.equal(state.activeTurnRunning, true);
    assert.equal(state.activeTurnId, "turn_sched");
    assert.deepEqual([...state.turnCreatedTabs], [12]);
    assert.equal(state.activeChatId, null);
    const cleared2 = ports[1].posted.filter((m) => m.type === "chat_cleared").at(-1);
    assert.equal(cleared2.turnRunning, true);
    assert.equal(cleared2.scheduledTaskName, "Digest");
    // Without the cancelTurn flag the worker decides: still no cancel for a scheduled run
    await ports[0].emit({ type: "clear_chat" });
    assert.equal(hub.sent.filter((m) => m.type === "chat_cancel").length, 0);
  } finally {
    stubs.restore();
  }
});

test("W2_CHAT_B B4/E2: a schedule that fires during a turn waits, then runs in its own chat; the open chat stays", async () => {
  const stubs = installChatStubs();
  const notes = [];
  globalThis.chrome.notifications = { create: (id, opts) => notes.push(opts) };
  try {
    const state = createSwState();
    const port = makePort();
    state.sidepanelPorts.add(port);
    state.availableModels = MODELS;
    state.selectedModel = "claude-opus-5-5-high";
    const task = { id: "s1", name: "Digest", prompt: "Daily digest", enabled: true, periodMinutes: 60 };
    state.scheduledTasks = [task];
    // The open chat and a running turn of it (with its tab and a tab it opened)
    state.activeChatId = "chat_A";
    state.activeConversationId = "conv-a";
    state.chatTranscript = [{ role: "user", text: "A", ts: 1 }];
    state.activeTurnRunning = true;
    state.activeTurnId = "turn_1";
    state.activeTurnChatId = "chat_A";
    state.activeTurnTabId = 7;
    state.turnCreatedTabs = new Set([9]);
    const hub = {
      authenticated: true,
      sent: [],
      send(m) {
        this.sent.push(m);
        return true;
      },
    };
    const ctx = { state, policy: new ExtensionPolicy(), cdp: { attachedTabs: new Set() }, hub };

    assert.equal(await runScheduledTask(ctx, task), false);
    assert.equal(await runScheduledTask(ctx, task), false); // fires again: still one waiting run
    assert.equal(hub.sent.length, 0); // never sent while a turn runs (the Hub used to refuse it)
    assert.deepEqual(state.queuedScheduleIds, ["s1"]);
    assert.equal(state.activeTurnRunning, true);
    assert.equal(state.activeTurnId, "turn_1");
    assert.equal(state.activeTurnTabId, 7);
    assert.deepEqual([...state.turnCreatedTabs], [9]);
    assert.match(port.posted.find((m) => m.type === "ui_notice").notice, /will run when the current turn ends/);

    // Nothing runs while the turn goes on
    await runQueuedScheduledTasks(ctx);
    assert.equal(hub.sent.length, 0);

    // The turn ends: the waiting run goes, in a new chat of its own
    state.activeTurnRunning = false;
    state.activeTurnId = null;
    state.activeTurnChatId = null;
    state.activeTurnTabId = null;
    await runQueuedScheduledTasks(ctx);
    assert.equal(hub.sent.length, 1);
    const send = hub.sent[0];
    assert.equal(send.type, "chat_send");
    assert.equal(send.chat_id, null);
    assert.equal(send.new_conversation, true);
    assert.equal(send.resume_conversation_id, null);
    assert.equal(send.scheduled_task, "Digest");
    assert.equal(send.model, "claude-opus-5-5-high");
    assert.deepEqual(state.queuedScheduleIds, []);
    assert.ok(task.lastRunAt > 0);
    // E2: the open chat, its conversation and its transcript are exactly as they were
    assert.equal(state.activeChatId, "chat_A");
    assert.equal(state.activeConversationId, "conv-a");
    assert.deepEqual(state.chatTranscript.map((m) => m.text), ["A"]);
    assert.equal(state.activeTurnRunning, true);
    assert.equal(state.activeScheduledTaskName, "Digest");
    assert.deepEqual(port.posted.find((m) => m.type === "chat_started"), { type: "chat_started", scheduled_task: "Digest" });

    // The Hub refused it anyway (a turn the worker had not seen): take over that turn, run later
    state.pendingScheduledRun = { taskId: "s1", name: "Digest", sent: true };
    requeueRefusedScheduledRun(state, {
      type: "chat_error",
      rejected_busy: true,
      scheduled_task: "Digest",
      running_turn_id: "turn_9",
      running_chat_id: "chat_Z",
    });
    assert.equal(state.pendingScheduledRun, null);
    assert.equal(state.activeTurnRunning, true);
    assert.equal(state.activeTurnId, "turn_9");
    assert.equal(state.activeTurnChatId, "chat_Z");
    assert.equal(state.activeScheduledTaskName, null);
    assert.deepEqual(state.queuedScheduleIds, ["s1"]);

    // The Hub is away (e.g. the catch-up right after Chrome starts): the run waits for it (E2)
    state.queuedScheduleIds = [];
    state.activeTurnRunning = false;
    state.activeScheduledTaskName = null;
    const sentBefore = hub.sent.length;
    hub.send = () => false;
    assert.equal(await runScheduledTask(ctx, task), false);
    assert.equal(hub.sent.length, sentBefore);
    assert.deepEqual(state.queuedScheduleIds, ["s1"]);
    assert.equal(state.pendingScheduledRun, null);
    assert.equal(state.activeTurnRunning, false);
    assert.equal(notes.at(-1).title, "Scheduled task waiting");

    // Stop drops the waiting runs and says so
    dropQueuedScheduledTasks(state, "you pressed Stop");
    assert.deepEqual(state.queuedScheduleIds, []);
    assert.equal(notes.at(-1).title, "Scheduled task skipped");
    assert.match(notes.at(-1).message, /Digest/);
  } finally {
    stubs.restore();
  }
});

test("W2_CHAT_B E2: after a restart a missed run is made up once; user edits keep a full first period", async () => {
  const now = 1_800_000_000_000;
  const hour = 3_600_000;
  assert.equal(nextScheduleRunAt({ lastRunAt: now - 5 * hour }, 60, now), now + 1000); // missed: once, soon
  assert.equal(nextScheduleRunAt({ lastRunAt: now - 10 * 60000 }, 60, now), now + 50 * 60000); // not yet due
  assert.equal(nextScheduleRunAt({ createdAt: now - 2 * hour }, 60, now), now + 1000);
  assert.equal(nextScheduleRunAt({}, 60, now), now + hour);
  assert.equal(nextScheduleRunAt({ lastRunAt: now + 5 * hour }, 60, now), now + hour); // clock moved back

  const prevChrome = globalThis.chrome;
  const created = [];
  globalThis.chrome = {
    alarms: {
      getAll: async () => [],
      clear: async () => {},
      create: (name, info) => created.push({ name, ...info }),
    },
  };
  try {
    const state = createSwState();
    state.scheduledTasks = [{ id: "s1", periodMinutes: 60, enabled: true, lastRunAt: Date.now() - 5 * hour }];
    await syncScheduleAlarms(state, { catchUp: true });
    assert.equal(created.length, 1);
    assert.equal(created[0].periodInMinutes, 60);
    assert.ok(created[0].when - Date.now() <= 1500, "a missed run is made up right away");
    assert.equal(created[0].delayInMinutes, undefined);
    created.length = 0;
    await syncScheduleAlarms(state);
    assert.deepEqual(created, [{ name: "sched:s1", delayInMinutes: 60, periodInMinutes: 60 }]);
  } finally {
    globalThis.chrome = prevChrome;
  }
});

test("Port queue resilience: hung Chrome API never freezes resume, emergency_stop, cancel, or subsequent commands", async () => {
  const stubs = installChatStubs();
  let releaseHungTabGet = null;
  let releaseHungCleanup = null;
  globalThis.chrome.tabs.get = () =>
    new Promise((resolve) => {
      releaseHungTabGet = resolve;
    });
  try {
    const state = createSwState();
    state.bootstrapDone = true;
    state.activeTurnRunning = true;
    state.activeTurnId = "turn_stuck";
    const hub = {
      authenticated: true,
      sent: [],
      send(m) {
        this.sent.push(m);
        return true;
      },
    };
    const policy = new ExtensionPolicy();
    registerSidepanelBridge(
      { state, policy, cdp: { attachedTabs: new Set() }, hub },
      {
        performEmergencyStopCleanup: () =>
          new Promise((resolve) => {
            releaseHungCleanup = resolve;
          }),
        messageTimeoutMs: 60,
      }
    );
    const port = makePort();
    for (const fn of stubs.connectListeners) fn(port);

    // 1. Fire a queued command whose chrome.tabs.get hangs forever (switch_tab)
    const hungSwitch = port.emit({ type: "switch_tab", tabId: 42 });

    // 2. Urgent commands (resume, get_audit, emergency_stop) MUST bypass the hung queue immediately!
    const t0 = Date.now();
    await port.emit({ type: "resume", reason: "resume_button", control: { v: 1 } });
    await port.emit({ type: "get_audit" });
    assert.ok(Date.now() - t0 < 50, "urgent controls must not wait for a hung queue entry");
    assert.ok(hub.sent.some((m) => m.type === "resume"));
    assert.ok(hub.sent.some((m) => m.type === "get_audit"));

    // 3. emergency_stop sends to Hub BEFORE cleanup even finishes (never blocked by hung cleanup)
    const stopPromise = port.emit({ type: "emergency_stop" });
    await new Promise((r) => setTimeout(r, 10));
    assert.ok(hub.sent.some((m) => m.type === "emergency_stop"));

    // 4. chat_cancel also unblocks promptly despite hung queue
    await port.emit({ type: "chat_cancel" });
    assert.ok(hub.sent.some((m) => m.type === "chat_cancel" && m.turn_id === "turn_stuck"));

    // 5. Hung switch_tab times out at 60ms, reports ui_error, and lets later queued commands run cleanly!
    await hungSwitch;
    assert.ok(port.posted.some((m) => m.type === "ui_error" && /Timed out/i.test(m.error)));
    await port.emit({ type: "set_model", model: "gemini-4-neon-low" });
    assert.equal(state.selectedModel, "gemini-4-neon-low");

    releaseHungTabGet?.(null);
    releaseHungCleanup?.();
    await stopPromise;
  } finally {
    stubs.restore();
  }
});

test("Tab chat isolation: opening Side Panel on a new tab opens a clean chat without mixing with another tab's chat", async () => {
  const stubs = installChatStubs();
  const fakeTabs = new Map([
    [101, { id: 101, windowId: 1, groupId: 601, active: true, url: "https://x.com/home", title: "X" }],
    [102, { id: 102, windowId: 1, groupId: 601, active: false, url: "https://x.com/notifications", title: "Notifs" }],
    [202, { id: 202, windowId: 1, groupId: -1, active: true, url: "https://example.com/", title: "New Tab" }],
  ]);
  const fakeGroups = new Map([
    [601, { id: 601, windowId: 1, title: "X research", color: "blue" }],
  ]);
  globalThis.chrome.tabs = {
    get: async (id) => (fakeTabs.has(id) ? { ...fakeTabs.get(id) } : null),
    query: async (q = {}) =>
      [...fakeTabs.values()].filter(
        (t) =>
          (q.groupId == null || t.groupId === q.groupId) &&
          (q.windowId == null || t.windowId === q.windowId) &&
          (q.active == null || t.active === q.active)
      ),
  };
  globalThis.chrome.tabGroups = {
    get: async (gid) => {
      if (!fakeGroups.has(gid)) throw new Error("missing");
      return { ...fakeGroups.get(gid) };
    },
  };
  const makeTabPort = (tabId) => {
    const p = makePort();
    p.sender = { id: "test-ext-id", url: `chrome-extension://test-ext-id/sidepanel.html?tabId=${tabId}` };
    return p;
  };
  try {
    const state = createSwState();
    state.bootstrapDone = true;
    const chat1 = chatRec("chat_1", "conv-1", ["Tab 1 question", "Tab 1 answer"]);
    const chat2 = chatRec("chat_2", "conv-2", ["Old history chat", "Old history answer"]);
    state.chatHistory = [chat1, chat2];
    state.activeChatId = "chat_1";
    state.activeConversationId = "conv-1";
    state.chatTranscript = [...chat1.messages];
    state.sessionKey = "chat_1";
    state.sessionGroups.set("chat_1", {
      groupId: 601,
      windowId: 1,
      groupsByWindow: { 1: 601 },
      title: "X research",
      baseTitle: "X research",
      color: "blue",
      hex: "#3b82f6",
      done: false,
    });
    state.tabSessionKeys.set(101, "chat_1");
    state.sessionChats.set("chat_1", { chatId: "chat_1", conversationId: "conv-1" });

    const hub = {
      authenticated: true,
      sent: [],
      send(m) {
        this.sent.push(m);
        return true;
      },
    };
    const policy = new ExtensionPolicy();
    registerSidepanelBridge({ state, policy, cdp: { attachedTabs: new Set() }, hub }, {
      performEmergencyStopCleanup: async () => {},
    });

    const portTab1 = makeTabPort(101);
    const portTab1Peer = makeTabPort(102); // same group 601 as Tab 1!
    const portTab2 = makeTabPort(202); // brand-new ungrouped tab!
    for (const p of [portTab1, portTab1Peer, portTab2]) {
      for (const fn of stubs.connectListeners) fn(p);
    }
    await new Promise((r) => setTimeout(r, 25));

    // 1. Tab 1 and its group peer (Tab 1b) see chat_1; brand-new Tab 2 opens a CLEAN empty chat!
    const init1 = portTab1.posted.find((m) => m.type === "init_state");
    const init1Peer = portTab1Peer.posted.find((m) => m.type === "init_state");
    const init2 = portTab2.posted.find((m) => m.type === "init_state");
    assert.equal(init1.activeChatId, "chat_1");
    assert.equal(init1.chatTranscript.length, 2);
    assert.equal(init1Peer.activeChatId, "chat_1");
    assert.equal(init2.activeChatId, null);
    assert.deepEqual(init2.chatTranscript, []);
    assert.deepEqual(init2.groupedTabs, []);

    // 2. Sending a message in Tab 2 targets Tab 2, sends chat_id=null, and NEVER mirrors into Tab 1!
    hub.sent.length = 0;
    portTab1.posted.length = 0;
    portTab1Peer.posted.length = 0;
    await portTab2.emit({
      type: "chat_send",
      prompt: "Summarize example.com",
      displayPrompt: "Summarize example.com",
      new_conversation: false,
      chat_id: null,
    });
    const sent2 = hub.sent.find((m) => m.type === "chat_send");
    assert.equal(sent2.chat_id, null);
    assert.equal(sent2.active_tab_id, 202);
    assert.equal(portTab1.posted.some((m) => m.type === "chat_user_message"), false);

    // 3. Clicking New Chat in Tab 2 NEVER clears Tab 1's chat or cancels Tab 1's running turn!
    state.activeTurnRunning = true;
    state.activeTurnId = "turn_tab1";
    state.activeTurnChatId = "chat_1";
    state.activeTurnSessionKey = "chat_1";
    hub.sent.length = 0;
    portTab1.posted.length = 0;
    await portTab2.emit({ type: "clear_chat", cancelTurn: true });
    assert.equal(hub.sent.some((m) => m.type === "chat_cancel"), false);
    assert.equal(state.activeTurnRunning, true);
    assert.equal(portTab1.posted.some((m) => m.type === "chat_cleared"), false);

    // 4. Loading a history chat in Tab 2 (offline) NEVER overwrites Tab 1!
    hub.authenticated = false;
    portTab1.posted.length = 0;
    portTab2.posted.length = 0;
    await portTab2.emit({ type: "load_chat", chatId: "chat_2" });
    assert.equal(portTab2.posted.some((m) => m.type === "chat_loaded" && m.chat?.id === "chat_2"), true);
    assert.equal(portTab1.posted.some((m) => m.type === "chat_loaded"), false);

    // 5. Sending a message in Tab 1 DOES stay mirrored to its same-group peer (Tab 1b), not Tab 2!
    hub.authenticated = true;
    state.activeTurnRunning = false;
    portTab1Peer.posted.length = 0;
    portTab2.posted.length = 0;
    await portTab1.emit({
      type: "chat_send",
      prompt: "Follow up on X",
      displayPrompt: "Follow up on X",
      new_conversation: false,
      chat_id: "chat_1",
      resume_conversation_id: "conv-1",
    });
    assert.equal(portTab1Peer.posted.some((m) => m.type === "chat_user_message" && m.chatId === "chat_1"), true);
    assert.equal(portTab2.posted.some((m) => m.type === "chat_user_message"), false);
  } finally {
    stubs.restore();
  }
});
