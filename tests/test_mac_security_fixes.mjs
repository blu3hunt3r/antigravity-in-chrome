// Regression tests for Track 1 macOS security, SSRF, Bonjour, call_mode clamping, and OOPIF/noopener guard fixes.
import assert from "node:assert/strict";
import test from "node:test";

import {
  ExtensionPolicy,
  foldConfusables,
  isBlockedIpHost,
  isLocalNetworkHost,
  isLocalNetworkIp,
  localNetworkVerdict,
  matchesRiskyAction,
  parseUrlParts,
  validateUploadFilePaths,
} from "../extension/lib/policy.js";
import { LocalNetworkGuard } from "../extension/lib/local_network_guard.js";

test("validateUploadFilePaths blocks macOS system roots, firmlinks, Library paths, and credential extensions", () => {
  const blocked = [
    "/private/etc/passwd",
    "/PRIVATE/ETC/hosts",
    "/private/var/log/system.log",
    "/private/var/run/syslog",
    "/private/var/lib/foo",
    "/private/var/db/dslocal/nodes/Default/users/root.plist",
    "/private/var/root/.zsh_history",
    "/Library/Keychains/System.keychain",
    "/Library/Preferences/com.apple.security.plist",
    "/Library/Application Support/com.apple.TCC/TCC.db",
    "/System/Library/CoreServices/SystemVersion.plist",
    "/System/Volumes/Data/private/etc/passwd",
    "/System/Volumes/Data/private/var/log/system.log",
    "/users/alice/Library/Keychains/login.keychain-db",
    "/Users/Alice/Library/Messages/chat.db",
    "/users/bob/library/httpstorages/com.app/httpstorages.sqlite",
    "/Users/alice/Library/Mail/V10/Envelope Index",
    "/Users/alice/Library/Group Containers/group.notes/db",
    "/Users/alice/Library/Containers/com.apple.Safari/Data/foo",
    "/Users/alice/Library/WebKit/WebsiteData/foo",
    "/Users/alice/Library/Accounts/Accounts4.sqlite",
    "/Users/alice/Library/Preferences/com.apple.finder.plist",
    "/Users/alice/Library/Calendars/Calendar.sqlitedb",
    "/Users/alice/Library/Contacts/AddressBook.abcddb",
    "~/Library/Application Support/1Password/data.sqlite",
    "/Users/alice/Library/Application Support/Arc/User Data/Default/History",
    "/Users/alice/Library/Application Support/Google/Chrome Beta/Default/Preferences",
    "/Users/alice/Library/Application Support/Cursor/User/globalStorage/state.vscdb",
    "/Users/alice/Library/Application Support/Slack/Cookies",
    "/Users/alice/Documents/backup.keychain",
    "/Users/alice/Documents/login.KEYCHAIN-DB",
    "/Users/alice/Documents/Cookies.binarycookies",
    "/Users/alice/Documents/app.mobileprovision",
    "/Users/alice/Documents/server.ppk",
    "/Users/alice/Documents/passwords.kdb",
    "/tmp/../etc/passwd",
    "../secret.txt",
  ];
  for (const p of blocked) {
    assert.equal(validateUploadFilePaths([p]).allowed, false, `Expected block for ${p}`);
  }

  // Filenames with double dots inside a segment (not parent traversal) stay allowed
  assert.equal(validateUploadFilePaths(["/tmp/report..v2.pdf"]).allowed, true);
  assert.equal(validateUploadFilePaths(["/Users/alice/Documents/quarterly-report.pdf"]).allowed, true);
});

test("foldConfusables strips SMP Unicode Tags and Variation Selectors Supplement", () => {
  const smuggledPay = "P\u{E0041}\u{E007F}ay\u{E0100}\u{E01EF} Now";
  assert.equal(foldConfusables(smuggledPay), "Pay Now");
  assert.equal(matchesRiskyAction(smuggledPay), true);

  const smuggledDelete = "D\u{E0020}e\u{E0101}lete Account";
  assert.equal(foldConfusables(smuggledDelete), "Delete Account");
  assert.equal(matchesRiskyAction(smuggledDelete), true);
});

test("0.0.0.0/8 and ::/128 local network detection, scoped IPv6, bare @ URLs, and Apple sensitive domains", () => {
  assert.equal(isLocalNetworkHost("0.0.0.0"), true);
  assert.equal(isLocalNetworkHost("0.1.2.3"), true);
  assert.equal(isLocalNetworkHost("::"), true);
  assert.equal(isLocalNetworkIp("0.0.0.0"), true);
  assert.equal(isLocalNetworkIp("::"), true);
  assert.ok(isBlockedIpHost("fd00:ec2::254%en0"));

  // Bare @ in authority is blocked while @ in path stays allowed
  assert.equal(parseUrlParts("http://@127.0.0.1/").valid, false);
  assert.equal(parseUrlParts("http://:@example.com/").valid, false);
  assert.equal(parseUrlParts("https://medium.com/@someone/article").valid, true);

  const pol = new ExtensionPolicy();
  for (const url of [
    "https://icloud.com/",
    "https://www.icloud.com/mail/",
    "https://appleid.apple.com/",
    "https://account.apple.com/",
  ]) {
    assert.equal(pol.isSensitiveUrl(url), true, url);
  }
});

test("Bonjour .local loopback-port hard block and permitted IPv6 link-local fe80:: allowance", () => {
  const always = () => true;

  // .local or single-label resolving to loopback MUST trigger blocked_loopback_ports (18765)
  const hubLocal = localNetworkVerdict("http://printer.local:18765/", { ip: "127.0.0.1", isPermitted: always });
  assert.equal(hubLocal.loopback, true);
  assert.match(hubLocal.hardBlocked, /Hub port 18765/);
  assert.equal(hubLocal.permitted, false);

  const hubSingle = localNetworkVerdict("http://nas:18765/", { ip: "::1", isPermitted: always });
  assert.equal(hubSingle.loopback, true);
  assert.match(hubSingle.hardBlocked, /Hub port 18765/);
  assert.equal(hubSingle.permitted, false);

  // Permitted .local resolving to IPv6 link-local fe80::/10 is allowed
  const bonjourOk = localNetworkVerdict("http://my-mac.local:8080/", {
    ip: "fe80::1%en0",
    isPermitted: (hp) => hp === "my-mac.local:8080",
  });
  assert.equal(bonjourOk.local, true);
  assert.equal(bonjourOk.hardBlocked, "");
  assert.equal(bonjourOk.permitted, true);

  // Non-permitted .local -> fe80:: stays hard-blocked
  const bonjourDenied = localNetworkVerdict("http://my-mac.local:8080/", {
    ip: "fe80::1%en0",
    isPermitted: () => false,
  });
  assert.ok(bonjourDenied.hardBlocked);
  assert.equal(bonjourDenied.permitted, false);

  // Non-.local host -> fe80:: stays hard-blocked even if permitted
  const nonLocalFe80 = localNetworkVerdict("http://router.lan:8080/", { ip: "fe80::1", isPermitted: always });
  assert.ok(nonLocalFe80.hardBlocked);
  assert.equal(nonLocalFe80.permitted, false);

  // Literal [fe80::1] stays hard-blocked even if permitted
  const literalFe80 = localNetworkVerdict("http://[fe80::1]:8080/", { isPermitted: always });
  assert.ok(literalFe80.hardBlocked);
  assert.equal(literalFe80.permitted, false);

  // IPv4 link-local 169.254/16 and IMDS stay hard-blocked even for permitted .local
  for (const badIp of ["169.254.169.254", "169.254.10.20", "fd00:ec2::254%en0"]) {
    const v = localNetworkVerdict("http://my-mac.local:8080/", { ip: badIp, isPermitted: always });
    assert.ok(v.hardBlocked, badIp);
    assert.equal(v.permitted, false, badIp);
  }
});

test("ExtensionPolicy terminalMode, updateFromHub, and clampCallMode prevent escalation", () => {
  const pol = new ExtensionPolicy();
  assert.equal(pol.mode, "strict");
  assert.equal(pol.terminalMode, "strict");
  assert.equal(pol.clampCallMode("unattended"), "strict");
  assert.equal(pol.clampCallMode("autonomous"), "strict");
  assert.equal(pol.clampCallMode("strict"), "strict");

  pol.updateFromHub({ mode: "balanced", terminal_mode: "unattended" });
  assert.equal(pol.mode, "balanced");
  assert.equal(pol.terminalMode, "unattended");
  assert.equal(pol.clampCallMode("balanced"), "balanced");
  assert.equal(pol.clampCallMode("unattended"), "unattended");
  assert.equal(pol.clampCallMode("autonomous"), "strict");
  assert.equal(pol.clampCallMode("yolo"), "strict");
  assert.equal(pol.clampCallMode(null), "strict");

  // Switching terminal_mode back to inherit (null) revokes unattended escalation
  pol.updateFromHub({ mode: "balanced", terminal_mode: null });
  assert.equal(pol.terminalMode, "strict");
  assert.equal(pol.clampCallMode("unattended"), "strict");
  assert.equal(pol.clampCallMode("balanced"), "balanced");
});

test("LocalNetworkGuard blocks rel=noopener auto-permit during active turns and scopes OOPIF sessionId", () => {
  const guard = new LocalNetworkGuard({ policy: new ExtensionPolicy() });

  // Active turn with seeded pre-existing tab 1:
  guard.seedExistingTabs([1]);
  guard.setTurnActive(true);

  // Pre-existing user tab 1 still gets user-opened auto-permit
  guard.noteContact(1, "http://127.0.0.1:5173/app");
  assert.equal(guard.isPermitted(1, "127.0.0.1:5173"), true);

  // New tab 99 opened during the active turn with openerTabId=null (rel="noopener") is NOT auto-permitted!
  guard.noteContact(99, "http://127.0.0.1:5173/admin", { agentCreated: false, openerTabId: null });
  assert.equal(guard.isPermitted(99, "127.0.0.1:5173"), false);
  assert.equal(guard.gateCheck(99, "http://127.0.0.1:5173/admin")?.kind, "local_document");

  // Turn ends: inactive guard preserves legacy behavior for user-opened tabs
  guard.setTurnActive(false);
  guard.noteContact(100, "http://127.0.0.1:5173/user");
  assert.equal(guard.isPermitted(100, "127.0.0.1:5173"), true);

  // OOPIF sessionId scoping: same networkId "n1" in main session vs child OOPIF session do not collide
  const TAB = 42;
  guard.observe(TAB, "Network.responseReceivedExtraInfo", { requestId: "n1", resourceIPAddressSpace: "Public" });
  guard.observe(
    TAB,
    "Network.responseReceivedExtraInfo",
    { requestId: "n1", resourceIPAddressSpace: "Loopback" },
    "CHILD_SESSION_1"
  );

  // Main session response continues (Public)
  const mainResp = guard.decidePaused(
    TAB,
    { requestId: "f_main", networkId: "n1", responseStatusCode: 200, request: { url: "http://pub.example/" } },
    { isMainFrame: true }
  );
  assert.equal(mainResp.method, "Fetch.continueRequest");

  // OOPIF child session response with same networkId "n1" is blocked (Loopback)
  const childResp = guard.decidePaused(
    TAB,
    { requestId: "f_child", networkId: "n1", responseStatusCode: 200, request: { url: "http://rebind-frame.example/" } },
    { isMainFrame: false, sessionId: "CHILD_SESSION_1" }
  );
  assert.equal(childResp.method, "Fetch.failRequest");
  assert.equal(childResp.block.frame, "sub");
  assert.equal(childResp.block.address_space, "Loopback");

  // Object-form 4th arg with { sessionId } works identically
  guard.observe(
    TAB,
    "Network.responseReceivedExtraInfo",
    { requestId: "n2", resourceIPAddressSpace: "Private" },
    { mainFrameId: "M", sessionId: "CHILD_SESSION_2" }
  );
  const childResp2 = guard.decidePaused(
    TAB,
    { requestId: "f_child2", networkId: "n2", responseStatusCode: 200, request: { url: "http://lan-frame.example/" } },
    { isMainFrame: false, sessionId: "CHILD_SESSION_2" }
  );
  assert.equal(childResp2.method, "Fetch.failRequest");
  assert.equal(childResp2.block.address_space, "Private");
});
