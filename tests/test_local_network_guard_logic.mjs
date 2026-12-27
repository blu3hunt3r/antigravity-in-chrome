// N6: the extension's local-network guard (redirects, meta refresh, script navigation, DNS rebinding).
import assert from "node:assert/strict";
import test from "node:test";

import {
  ExtensionPolicy,
  isLocalAddressSpace,
  isLocalNetworkIp,
  localNetworkVerdict,
  urlHostPort,
} from "../extension/lib/policy.js";
import { GUARD_FETCH_PATTERNS, LocalNetworkGuard } from "../extension/lib/local_network_guard.js";
import { CdpManager } from "../extension/lib/cdp.js";
import { localNetworkStopError } from "../extension/lib/tool_executor.js";

const TAB = 7;

function makeGuard({ allow = [], blockedPorts = null } = {}) {
  const policy = new ExtensionPolicy();
  policy.setLocalNetworkAllowlist(allow);
  if (blockedPorts) policy.setBlockedLoopbackPorts(blockedPorts);
  return new LocalNetworkGuard({ policy });
}

function paused(url, { requestId = "f1", networkId = "n1", status, errorReason, redirectedRequestId } = {}) {
  const p = { requestId, networkId, resourceType: "Document", request: { url } };
  if (status !== undefined) p.responseStatusCode = status;
  if (errorReason !== undefined) p.responseErrorReason = errorReason;
  if (redirectedRequestId) p.redirectedRequestId = redirectedRequestId;
  return p;
}

test("urlHostPort / isLocalNetworkIp / isLocalAddressSpace", () => {
  assert.equal(urlHostPort("http://Example.COM/x"), "example.com:80");
  assert.equal(urlHostPort("https://a.test:8443/p?q=1"), "a.test:8443");
  assert.equal(urlHostPort("https://a.test/"), "a.test:443");
  assert.equal(urlHostPort("http://[::1]:3000/"), "[::1]:3000");
  assert.equal(urlHostPort("ftp://a.test/"), "");
  assert.equal(urlHostPort("about:blank"), "");
  assert.equal(urlHostPort(""), "");

  for (const ip of ["127.0.0.1", "10.1.2.3", "192.168.0.10", "172.16.5.5", "::1", "[::1]"]) {
    assert.equal(isLocalNetworkIp(ip), true, ip);
  }
  for (const ip of ["93.184.216.34", "8.8.8.8", "", "localhost", "example.com"]) {
    assert.equal(isLocalNetworkIp(ip), false, ip);
  }
  for (const s of ["Loopback", "Local", "Private"]) assert.equal(isLocalAddressSpace(s), true, s);
  for (const s of ["Public", "Unknown", "", undefined]) assert.equal(isLocalAddressSpace(s), false, String(s));
});

test("localNetworkVerdict: the address Chrome connected to decides for a public-looking name", () => {
  assert.deepEqual(localNetworkVerdict("https://example.com/"), { local: false, hostPort: "example.com:443" });
  assert.equal(localNetworkVerdict("https://example.com/", { addressSpace: "Public", ip: "93.184.216.34" }).local, false);

  const lit = localNetworkVerdict("http://127.0.0.1:3000/secret", { isPermitted: () => false });
  assert.equal(lit.local, true);
  assert.equal(lit.source, "url");
  assert.equal(lit.loopback, true);
  assert.equal(lit.permitted, false);
  assert.match(lit.why, /local network address 127\.0\.0\.1/);
  assert.equal(localNetworkVerdict("http://127.0.0.1:3000/", { isPermitted: (hp) => hp === "127.0.0.1:3000" }).permitted, true);
  assert.equal(localNetworkVerdict("http://localhost:3000/").why, "loopback hostname");

  const byIp = localNetworkVerdict("http://rebind.test:4000/", { ip: "127.0.0.1" });
  assert.equal(byIp.source, "ip");
  assert.equal(byIp.ip, "127.0.0.1");
  assert.match(byIp.why, /rebind\.test resolved to local network address 127\.0\.0\.1 when Chrome connected/);

  const lan = localNetworkVerdict("http://rebind.test:4000/", { ip: "192.168.1.20" });
  assert.equal(lan.local, true);
  assert.equal(lan.loopback, false);

  const bySpace = localNetworkVerdict("http://rebind.test:4000/", { addressSpace: "Loopback" });
  assert.equal(bySpace.source, "address_space");
  assert.equal(bySpace.addressSpace, "Loopback");
  assert.equal(bySpace.loopback, true);
  assert.equal(localNetworkVerdict("http://rebind.test:4000/", { addressSpace: "Local" }).loopback, true);
  assert.equal(localNetworkVerdict("http://rebind.test:4000/", { addressSpace: "Private" }).loopback, false);

  const known = localNetworkVerdict("http://rebind.test:4000/", {
    knownLocal: (hp) => (hp === "rebind.test:4000" ? { ip: "127.0.0.1", space: "", loopback: true } : null),
  });
  assert.equal(known.source, "known");
  assert.equal(known.ip, "127.0.0.1");
  assert.match(known.why, /earlier in this browser session/);
  assert.equal(localNetworkVerdict("http://rebind.test:4001/", { knownLocal: () => null }).local, false);
});

test("localNetworkVerdict: Hub port, DevTools endpoints and blocked addresses are never permitted", () => {
  const always = () => true;
  const hub = localNetworkVerdict("http://rebind.test:18765/", { addressSpace: "Loopback", isPermitted: always });
  assert.match(hub.hardBlocked, /Hub port 18765/);
  assert.equal(hub.permitted, false);
  const custom = localNetworkVerdict("http://127.0.0.1:4567/", { isPermitted: always, blockedPorts: new Set(["4567"]) });
  assert.match(custom.hardBlocked, /Hub port 4567/);
  // The Hub listens on loopback only: a private (LAN) address on that port is an ordinary local address
  assert.equal(localNetworkVerdict("http://rebind.test:18765/", { addressSpace: "Private" }).hardBlocked, "");

  assert.match(localNetworkVerdict("http://127.0.0.1:9222/", { isPermitted: always }).hardBlocked, /Remote debugging port 9222/);
  const devPath = localNetworkVerdict("http://rebind.test:5555/json/version", { addressSpace: "Loopback", isPermitted: always });
  assert.match(devPath.hardBlocked, /remote debugging endpoint/);
  assert.equal(devPath.permitted, false);

  assert.ok(localNetworkVerdict("http://169.254.169.254/latest/").hardBlocked);
  const meta = localNetworkVerdict("http://metadata.test/", { ip: "169.254.169.254", isPermitted: always });
  assert.ok(meta.hardBlocked);
  assert.equal(meta.permitted, false);
  assert.ok(localNetworkVerdict("http://0.0.0.0:3000/").hardBlocked);
});

test("ExtensionPolicy keeps exact host:port allowlist entries and the Hub port", () => {
  const p = new ExtensionPolicy();
  p.setLocalNetworkAllowlist(["127.0.0.1:3000", "LOCALHOST:8080", "[::1]:5173", "http://x:1", "nohost", "a b:1", "", null]);
  assert.deepEqual([...p.localNetworkAllowlist].sort(), ["127.0.0.1:3000", "[::1]:5173", "localhost:8080"]);
  p.setBlockedLoopbackPorts(["4567", "x", 70000, 0]);
  assert.deepEqual([...p.blockedLoopbackPorts].sort(), ["18765", "4567"]);
  p.setBlockedLoopbackPorts(null);
  assert.deepEqual([...p.blockedLoopbackPorts], ["18765"]);
});

test("guard, request stage: a redirect hop to a local literal is failed before it leaves Chrome", () => {
  const g = makeGuard();
  assert.equal(g.decidePaused(TAB, paused("http://public.test:8000/r302")).method, "Fetch.continueRequest");
  assert.equal(g.decidePaused(TAB, paused("data:text/html,hi", { requestId: "f0" })).method, "Fetch.continueRequest");

  // During an agent navigation tool: Aborted (the tab stays where it was, the tool reports the stop)
  g.beginAgentNavigation(TAB);
  const hop = g.decidePaused(TAB, paused("http://127.0.0.1:9000/secret", { requestId: "f2", redirectedRequestId: "n1" }));
  assert.equal(hop.method, "Fetch.failRequest");
  assert.equal(hop.params.requestId, "f2");
  assert.equal(hop.params.errorReason, "Aborted");
  assert.equal(hop.block.from_url, "http://public.test:8000/r302");
  assert.equal(hop.block.stage, "request");
  assert.equal(hop.block.frame, "main");
  assert.equal(hop.block.error_page, false);
  assert.equal(hop.block.host_port, "127.0.0.1:9000");
  g.endAgentNavigation(TAB);
  assert.equal(g.gateCheck(TAB, "http://127.0.0.1:9000/secret")?.kind, "local_document");

  // A page navigating on its own: Chrome shows its blocked page, page tools are refused there
  const own = g.decidePaused(TAB, paused("http://127.0.0.1:9000/secret", { requestId: "f3", networkId: "n2" }));
  assert.equal(own.params.errorReason, "BlockedByClient");
  assert.equal(own.block.error_page, true);
  const gate = g.gateCheck(TAB, "http://127.0.0.1:9000/secret");
  assert.equal(gate.kind, "blocked_page");
  assert.equal(gate.block.error_page, true);
  // Chrome's error page commits with the stopped URL as unreachableUrl: still the blocked page
  g.observe(TAB, "Page.frameNavigated", { frame: { id: "M", url: "chrome-error://chromewebdata/", unreachableUrl: "http://127.0.0.1:9000/secret" } });
  assert.equal(g.gateCheck(TAB, "http://127.0.0.1:9000/secret").kind, "blocked_page");
  g.observe(TAB, "Page.frameNavigated", { frame: { id: "M", url: "http://public.test:8000/start", loaderId: "L9" } });
  assert.equal(g.errorPages.has(TAB), false);
  assert.equal(g.gateCheck(TAB, "http://public.test:8000/start"), null);
});

test("guard: allowlist, Hub permits for the tab, and the iframe rule", () => {
  const g = makeGuard({ allow: ["127.0.0.1:3000"] });
  assert.equal(g.decidePaused(TAB, paused("http://127.0.0.1:3000/")).method, "Fetch.continueRequest");
  assert.equal(g.decidePaused(TAB, paused("http://127.0.0.1:3001/", { requestId: "f2" })).method, "Fetch.failRequest");

  g.setTabPermits(TAB, ["127.0.0.1:3001", "not a permit"]);
  assert.equal(g.decidePaused(TAB, paused("http://127.0.0.1:3001/", { requestId: "f3" })).method, "Fetch.continueRequest");
  assert.equal(g.decidePaused(8, paused("http://127.0.0.1:3001/", { requestId: "f4" })).method, "Fetch.failRequest", "permits are per tab");
  g.addTabPermits(TAB, ["127.0.0.1:3002"]);
  assert.equal(g.isPermitted(TAB, "127.0.0.1:3001"), true);
  assert.equal(g.isPermitted(TAB, "127.0.0.1:3002"), true);
  g.setTabPermits(TAB, []); // the next agent navigation replaces earlier approvals
  assert.equal(g.isPermitted(TAB, "127.0.0.1:3001"), false);
  assert.equal(g.isPermitted(TAB, "127.0.0.1:3000"), true, "the allowlist stays");

  // A permit never opens the Hub port
  g.setTabPermits(TAB, ["127.0.0.1:18765"]);
  const hub = g.decidePaused(TAB, paused("http://127.0.0.1:18765/", { requestId: "f5" }));
  assert.equal(hub.method, "Fetch.failRequest");
  assert.equal(hub.block.hard_blocked, true);

  // An iframe document: always the blocked page inside the frame, never Aborted, no blocked-page state for the tab
  const T2 = 9;
  g.beginAgentNavigation(T2);
  const sub = g.decidePaused(T2, paused("http://127.0.0.1:4000/frame", { requestId: "f6", networkId: "n6" }), { isMainFrame: false });
  g.endAgentNavigation(T2);
  assert.equal(sub.params.errorReason, "BlockedByClient");
  assert.equal(sub.block.frame, "sub");
  assert.equal(sub.block.error_page, false);
  assert.equal(g.errorPages.has(T2), false);
});

test("guard, response stage: DNS rebinding is stopped by Chrome's address space, then remembered", () => {
  const g = makeGuard();
  const url = "http://rebind.test:4000/secret";
  assert.equal(g.decidePaused(TAB, paused(url, { requestId: "f1", networkId: "n1" })).method, "Fetch.continueRequest");
  g.observe(TAB, "Network.responseReceivedExtraInfo", { requestId: "n1", resourceIPAddressSpace: "Loopback", statusCode: 200 });
  g.beginAgentNavigation(TAB);
  const resp = g.decidePaused(TAB, paused(url, { requestId: "f1b", networkId: "n1", status: 200 }));
  g.endAgentNavigation(TAB);
  assert.equal(resp.method, "Fetch.failRequest");
  assert.equal(resp.block.stage, "response");
  assert.equal(resp.block.address_space, "Loopback");
  assert.match(resp.block.why, /rebind\.test resolved to a loopback network address/);

  // Next time the same host:port is stopped before Chrome sends the request
  const again = g.decidePaused(TAB, paused(url, { requestId: "f2", networkId: "n2" }));
  assert.equal(again.method, "Fetch.failRequest");
  assert.equal(again.block.stage, "request");
  assert.match(again.block.why, /earlier in this browser session/);
  assert.equal(again.block.address_space, "Loopback");

  // A public answer and a failed response go ahead
  assert.equal(g.decidePaused(TAB, paused("http://pub.test/", { requestId: "f3", networkId: "n3" })).method, "Fetch.continueRequest");
  g.observe(TAB, "Network.responseReceivedExtraInfo", { requestId: "n3", resourceIPAddressSpace: "Public" });
  assert.equal(g.decidePaused(TAB, paused("http://pub.test/", { requestId: "f3b", networkId: "n3", status: 200 })).method, "Fetch.continueRequest");
  assert.equal(
    g.decidePaused(TAB, paused("http://other.test/", { requestId: "f4", networkId: "n4", errorReason: "ConnectionRefused" })).method,
    "Fetch.continueRequest"
  );
});

test("guard: a new redirect hop never reuses the previous hop's address space", () => {
  const g = makeGuard();
  g.decidePaused(TAB, paused("http://lan-redirector.test/", { requestId: "f1", networkId: "n1" }));
  g.observe(TAB, "Network.responseReceivedExtraInfo", { requestId: "n1", resourceIPAddressSpace: "Public", statusCode: 302 });
  g.decidePaused(TAB, paused("http://lan-redirector.test/", { requestId: "f1b", networkId: "n1", status: 302 }));
  // hop 2 to a name whose address space has not been reported yet
  g.decidePaused(TAB, paused("http://next.test/", { requestId: "f2", networkId: "n1", redirectedRequestId: "n1" }));
  g.observe(TAB, "Network.responseReceivedExtraInfo", { requestId: "n1", resourceIPAddressSpace: "Local", statusCode: 200 });
  const r = g.decidePaused(TAB, paused("http://next.test/", { requestId: "f2b", networkId: "n1", status: 200 }));
  assert.equal(r.method, "Fetch.failRequest");
  assert.equal(r.block.from_url, "");
  // without a report for hop 3, hop 2's "Local" is not used
  g.addTabPermits(TAB, ["next.test:80"]);
  g.decidePaused(TAB, paused("http://third.test/", { requestId: "f3", networkId: "n1", redirectedRequestId: "n1" }));
  assert.equal(g.decidePaused(TAB, paused("http://third.test/", { requestId: "f3b", networkId: "n1", status: 200 })).method, "Fetch.continueRequest");
});

test("guard, after the response: a literal local remoteIPAddress stops loading and gates page tools", () => {
  const g = makeGuard();
  g.noteContact(TAB, "http://public.test/start", { agentCreated: true });
  const out = g.observe(
    TAB,
    "Network.responseReceived",
    { type: "Document", frameId: "M", loaderId: "L1", response: { url: "http://sneaky.test:5000/", remoteIPAddress: "127.0.0.1", remotePort: 5000 } },
    { mainFrameId: "M" }
  );
  assert.deepEqual(out, { stopLoading: true });
  const blocks = g.blocksSince(TAB, 0);
  assert.equal(blocks.at(-1).stage, "committed");
  assert.equal(blocks.at(-1).ip, "127.0.0.1");
  g.observe(TAB, "Page.frameNavigated", { frame: { id: "M", url: "http://sneaky.test:5000/", loaderId: "L1" } });
  const gate = g.gateCheck(TAB, "http://sneaky.test:5000/");
  assert.equal(gate.kind, "local_document");
  assert.equal(gate.block.ip, "127.0.0.1");
  assert.equal(g.hidesTitle(TAB, "http://sneaky.test:5000/"), true);
  // remembered for the next request to that host:port
  assert.equal(g.decidePaused(TAB, paused("http://sneaky.test:5000/x", { requestId: "f9" })).method, "Fetch.failRequest");
  // The Hub approved it for this tab: page tools may run
  g.addTabPermits(TAB, ["sneaky.test:5000"]);
  assert.equal(g.gateCheck(TAB, "http://sneaky.test:5000/"), null);

  // A redirect response from a local address is remembered too
  g.observe(TAB, "Network.requestWillBeSent", {
    requestId: "n7",
    type: "Document",
    request: { url: "http://public.test/after" },
    redirectResponse: { url: "http://hop.test:81/", remoteIPAddress: "10.0.0.8" },
  });
  assert.equal(g.knownLocal.get("hop.test:81")?.ip, "10.0.0.8");
  // a sub-resource response is not a document: ignored
  assert.equal(g.observe(TAB, "Network.responseReceived", { type: "Fetch", response: { url: "http://x.test/", remoteIPAddress: "127.0.0.1" } }), null);
});

test("guard: a local page the user already had open counts as approved for that tab only", () => {
  const g = makeGuard();
  g.noteContact(1, "http://127.0.0.1:5173/app"); // the user's own tab
  assert.equal(g.gateCheck(1, "http://127.0.0.1:5173/app"), null);
  assert.equal(g.isPermitted(1, "127.0.0.1:5173"), true);
  g.noteContact(1, "http://127.0.0.1:9999/"); // only the first contact counts
  assert.equal(g.isPermitted(1, "127.0.0.1:9999"), false);

  g.noteContact(2, "http://127.0.0.1:5173/app", { agentCreated: true }); // a tab the agent opened
  assert.equal(g.gateCheck(2, "http://127.0.0.1:5173/app")?.kind, "local_document");

  g.decidePaused(3, paused("http://127.0.0.1:7000/", { requestId: "f3" })); // the guard already stopped it
  g.noteContact(3, "http://127.0.0.1:7000/");
  assert.equal(g.gateCheck(3, "http://127.0.0.1:7000/")?.kind, "blocked_page");

  // A popup a page in an agent tab opened (window.open, target=_blank) is not the user's choice
  g.noteContact(6, "http://public.test/start", { agentCreated: true });
  g.noteContact(10, "http://127.0.0.1:5173/app", { openerTabId: 6 });
  assert.equal(g.gateCheck(10, "http://127.0.0.1:5173/app")?.kind, "local_document");
  g.noteContact(11, "http://127.0.0.1:5173/app", { openerTabId: 99 }); // opened from a tab the agent never used
  assert.equal(g.gateCheck(11, "http://127.0.0.1:5173/app"), null);

  g.noteContact(4, "http://127.0.0.1:18765/"); // never the Hub port
  assert.equal(g.isPermitted(4, "127.0.0.1:18765"), false);
  assert.equal(g.hidesTitle(5, "http://127.0.0.1:1/"), false, "a tab the agent never touched keeps its title");
});

test("guard: stops are reported once, waiters see main-frame stops, clearTab forgets the tab", async () => {
  const g = makeGuard();
  const { promise, cancel } = g.onceMainFrameBlock(TAB);
  g.decidePaused(TAB, paused("http://127.0.0.1:4000/frame", { requestId: "s1" }), { isMainFrame: false });
  g.decidePaused(TAB, paused("http://127.0.0.1:4000/", { requestId: "m1" }));
  const first = await promise;
  assert.equal(first.frame, "main");
  cancel();
  const unreported = g.takeUnreported(TAB);
  assert.equal(unreported.length, 2);
  assert.deepEqual(g.takeUnreported(TAB), []);
  const w = g.onceMainFrameBlock(TAB);
  w.cancel();
  assert.equal(g._waiters.has(TAB), false);
  g.setTabPermits(TAB, ["127.0.0.1:1"]);
  g.clearTab(TAB);
  assert.equal(g.isPermitted(TAB, "127.0.0.1:1"), false);
  assert.equal(g.blocksSince(TAB, 0).length, 0);
  assert.equal(g.errorPages.has(TAB), false);
});

test("CdpManager answers every paused document request once, and fails closed", async () => {
  const prevChrome = globalThis.chrome;
  const sent = [];
  let rejectFail = false;
  globalThis.chrome = {
    debugger: {
      attach: async () => {},
      sendCommand: async (target, method, params) => {
        sent.push({ target, method, params });
        if (method === "Page.getFrameTree") return { frameTree: { frame: { id: "MAIN" } } };
        if (method === "Fetch.failRequest" && rejectFail && params.errorReason !== "Failed") throw new Error("Invalid InterceptionId");
        return {};
      },
      onEvent: { addListener: () => {} },
      onDetach: { addListener: () => {} },
    },
    tabs: { onRemoved: { addListener: () => {} } },
    storage: { session: { get: async () => ({}), set: async () => {} } },
  };
  try {
    const cdp = new CdpManager({ policy: new ExtensionPolicy() });
    await cdp.ensureAttached(42);
    const init = sent.filter((c) => !c.target.sessionId).map((c) => c.method);
    const fetchEnable = sent.find((c) => c.method === "Fetch.enable");
    assert.ok(fetchEnable, "Fetch.enable is part of attaching");
    assert.deepEqual(fetchEnable.params.patterns, GUARD_FETCH_PATTERNS);
    assert.ok(init.indexOf("Fetch.enable") > init.indexOf("Target.setAutoAttach"));
    assert.equal(cdp.mainFrameIds.get(42), "MAIN", "the frame tree result is still read from its slot");

    const answers = () => sent.filter((c) => c.method.startsWith("Fetch.") && c.method !== "Fetch.enable");
    sent.length = 0;
    cdp._handleCdpEvent(42, "Fetch.requestPaused", { ...paused("http://public.test/"), frameId: "MAIN" });
    cdp._handleCdpEvent(42, "Fetch.requestPaused", { ...paused("http://127.0.0.1:9/", { requestId: "f2" }), frameId: "MAIN" });
    cdp._handleCdpEvent(42, "Fetch.requestPaused", { requestId: "f3", resourceType: "Image", request: { url: "http://127.0.0.1:9/i.png" } });
    await new Promise((r) => setTimeout(r, 0));
    assert.deepEqual(
      answers().map((c) => [c.method, c.params.requestId, c.params.errorReason || ""]),
      [
        ["Fetch.continueRequest", "f1", ""],
        ["Fetch.failRequest", "f2", "BlockedByClient"],
        ["Fetch.continueRequest", "f3", ""],
      ]
    );

    // An iframe target's own session: answered on that session, as a sub-frame
    sent.length = 0;
    cdp._handleCdpEvent(42, "Fetch.requestPaused", paused("http://127.0.0.1:9/f", { requestId: "c1" }), "CHILD");
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(answers()[0].target.sessionId, "CHILD");
    assert.equal(answers()[0].params.errorReason, "BlockedByClient");

    // Chrome refused the stop: it is retried as a plain failure, never continued
    sent.length = 0;
    rejectFail = true;
    cdp._handleCdpEvent(42, "Fetch.requestPaused", { ...paused("http://127.0.0.1:9/", { requestId: "f4" }), frameId: "MAIN" });
    await new Promise((r) => setTimeout(r, 5));
    assert.deepEqual(
      answers().map((c) => [c.method, c.params.errorReason]),
      [
        ["Fetch.failRequest", "BlockedByClient"],
        ["Fetch.failRequest", "Failed"],
      ]
    );

    // The guard follows the policy object the manager is given
    const pol = new ExtensionPolicy();
    pol.setLocalNetworkAllowlist(["127.0.0.1:9"]);
    cdp.setPolicy(pol);
    sent.length = 0;
    rejectFail = false;
    cdp._handleCdpEvent(42, "Fetch.requestPaused", { ...paused("http://127.0.0.1:9/", { requestId: "f5" }), frameId: "MAIN" });
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(answers()[0].method, "Fetch.continueRequest");
  } finally {
    globalThis.chrome = prevChrome;
  }
});

test("localNetworkStopError tells the agent what happened and carries the facts for the Hub", () => {
  const block = {
    tab_id: 5,
    url: "http://127.0.0.1:9000/secret",
    host_port: "127.0.0.1:9000",
    ip: "",
    address_space: "",
    why: "local network address 127.0.0.1",
    hard_blocked: false,
    frame: "main",
    stage: "request",
    from_url: "http://public.test:8000/r302",
  };
  const nav = localNetworkStopError(block, { phase: "navigation" });
  assert.match(nav.message, /^Navigation stopped: http:\/\/public\.test:8000\/r302 tried to open http:\/\/127\.0\.0\.1:9000\/secret/);
  assert.match(nav.message, /not approved \(local network address 127\.0\.0\.1\)/);
  assert.equal(nav.localNetworkBlock.phase, "navigation");
  assert.equal(nav.localNetworkBlock.tab_id, 5);
  assert.equal(nav.localNetworkBlock.host_port, "127.0.0.1:9000");

  const before = localNetworkStopError({ ...block, error_page: true }, { phase: "before", tool: "browser_get_page_text" });
  assert.match(before.message, /^browser_get_page_text was not run: the tab shows Chrome's blocked page/);
  assert.equal(before.localNetworkBlock.error_page, true);
  assert.equal(before.localNetworkBlock.phase, "before");
});
