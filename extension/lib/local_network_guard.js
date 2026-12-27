/**
 * N6: keeps document loads in agent tabs off the local network unless the Hub approved them.
 *
 * M10 checks the URL the agent asks for. A public page can still send the tab to a local address by a 30x,
 * a meta refresh or a script navigation, and a public name can resolve to a local address only when Chrome
 * connects (DNS rebinding). This guard runs on every tab the extension's debugger is attached to (agent tabs;
 * the debugger attaches before the agent's first navigation or page tool) and sees every main-frame and
 * iframe document request through CDP Fetch interception:
 *
 * - Request stage: the URL's host is a local literal / LAN-only name, or a host:port already seen resolving
 *   to a local address. Not permitted -> the request is failed before it leaves Chrome.
 * - Response stage: Chrome reports the address space of the address it really connected to
 *   (Network.responseReceivedExtraInfo resourceIPAddressSpace) before the response is handed to the page.
 *   Loopback / Local (private) and not permitted -> the response is failed, the page never commits.
 * - After the response: Network.responseReceived carries the literal remoteIPAddress. A local address that
 *   slipped through (no address-space report) is recorded, loading is stopped, and page tools are refused
 *   on that document (gateCheck) until the Hub approves it.
 *
 * Permitted = the exact host:port is on the Hub's local_network_allowlist, or the Hub approved it for this
 * tab (_local_network_permit), or it is the local page the user already had open when the agent first
 * touched the tab. The Hub port and remote-debugging endpoints are never permitted.
 * The Hub decides what a stop means for the agent (ask, or refuse when unattended).
 */

import { isLocalNetworkIp, localNetworkVerdict, urlHostPort } from "./policy.js";

export const GUARD_FETCH_PATTERNS = [
  { urlPattern: "*", resourceType: "Document", requestStage: "Request" },
  { urlPattern: "*", resourceType: "Document", requestStage: "Response" },
];

const MAX_KNOWN_LOCAL = 256;
const MAX_BLOCKS_PER_TAB = 20;
const MAX_TRACKED_REQUESTS = 500;
const PERMIT_RE = /^(\[[0-9a-f:.]+\]|[^\s/:[\]]+):\d{1,5}$/;

function boundedSet(map, key, value, max) {
  map.delete(key);
  map.set(key, value);
  while (map.size > max) map.delete(map.keys().next().value);
}

function cleanPermits(entries) {
  const out = [];
  for (const raw of Array.isArray(entries) ? entries : []) {
    const e = String(raw || "").trim().toLowerCase();
    if (PERMIT_RE.test(e)) out.push(e);
  }
  return out;
}

export class LocalNetworkGuard {
  constructor({ policy = null, onChange = null } = {}) {
    this.policy = policy;
    this._onChange = typeof onChange === "function" ? onChange : null;
    this.tabPermits = new Map(); // tabId -> Set("host:port") approved by the Hub / the user's own page
    this.knownLocal = new Map(); // "host:port" -> { ip, space, loopback } seen resolving to a local address
    this.addressSpaces = new Map(); // Network requestId -> address space of the latest response hop
    this.requestUrls = new Map(); // Network requestId -> URL of the latest hop (for "redirected from")
    this.pendingDocs = new Map(); // loaderId -> { url, hostPort, ip } from Network.responseReceived
    this.docs = new Map(); // tabId -> { url, hostPort, ip } of the committed main-frame document
    this.errorPages = new Map(); // tabId -> URL whose load the guard failed (Chrome shows its blocked page)
    this.blocks = new Map(); // tabId -> [block]
    this.seenTabs = new Set();
    this.agentNavigations = new Map(); // tabId -> count of agent navigation tools in progress
    this._deferredNavTimers = new Map(); // tabId -> Set<{ timer, done }> for wait_until_loaded=false navigations
    this.seq = 0;
    this.reported = new Map(); // tabId -> last block seq already reported to the agent
    this._waiters = new Map(); // tabId -> Set(fn)
    this._turnActive = false;
    this._activeTurnCount = 0;
    this._externalToolActiveCount = 0; // Active external MCP/SDK tool invocations outside sidepanel turns
    this._preTurnTabs = new Set(); // tabIds already open before the first active turn / external tool started
  }

  setOnChange(fn) {
    this._onChange = typeof fn === "function" ? fn : null;
  }

  _notifyChange() {
    if (this._onChange) {
      try {
        this._onChange();
      } catch {}
    }
  }

  exportSnapshot() {
    const tabPermits = [];
    for (const [tabId, set] of [...this.tabPermits.entries()].slice(-100)) {
      if (!Number.isInteger(tabId) || !set || set.size === 0) continue;
      const list = cleanPermits([...set]).slice(0, 50);
      if (list.length > 0) tabPermits.push([tabId, list]);
    }
    const knownLocal = [];
    for (const [hp, info] of [...this.knownLocal.entries()].slice(-MAX_KNOWN_LOCAL)) {
      if (typeof hp !== "string" || !PERMIT_RE.test(hp) || !info || typeof info !== "object") continue;
      knownLocal.push([
        hp,
        {
          ip: typeof info.ip === "string" ? info.ip.slice(0, 64) : "",
          space: typeof info.space === "string" ? info.space.slice(0, 32) : "",
          loopback: Boolean(info.loopback),
        },
      ]);
    }
    const seenTabs = [...this.seenTabs].filter((id) => Number.isInteger(id)).slice(-200);
    const preTurnTabs = [...this._preTurnTabs].filter((id) => Number.isInteger(id)).slice(-200);
    const docs = [];
    for (const [tabId, info] of [...this.docs.entries()].slice(-100)) {
      if (!Number.isInteger(tabId) || !info || typeof info !== "object") continue;
      docs.push([
        tabId,
        {
          url: typeof info.url === "string" ? info.url.slice(0, 2000) : "",
          hostPort: typeof info.hostPort === "string" ? info.hostPort.slice(0, 256) : "",
          ip: typeof info.ip === "string" ? info.ip.slice(0, 64) : "",
        },
      ]);
    }
    const errorPages = [];
    for (const [tabId, url] of [...this.errorPages.entries()].slice(-50)) {
      if (!Number.isInteger(tabId) || typeof url !== "string" || !url) continue;
      errorPages.push([tabId, url.slice(0, 2000)]);
    }
    return {
      tabPermits,
      knownLocal,
      seenTabs,
      preTurnTabs,
      turnActive: Boolean(this._turnActive),
      activeTurnCount: Math.max(0, Number(this._activeTurnCount || 0)),
      docs,
      errorPages,
    };
  }

  importSnapshot(snap) {
    if (!snap || typeof snap !== "object") return;
    if (Array.isArray(snap.tabPermits)) {
      this.tabPermits.clear();
      for (const entry of snap.tabPermits.slice(-100)) {
        if (!Array.isArray(entry) || entry.length < 2) continue;
        const [tabId, perms] = entry;
        if (!Number.isInteger(tabId)) continue;
        const list = cleanPermits(perms).slice(0, 50);
        if (list.length > 0) this.tabPermits.set(tabId, new Set(list));
      }
    }
    if (Array.isArray(snap.knownLocal)) {
      this.knownLocal.clear();
      for (const entry of snap.knownLocal.slice(-MAX_KNOWN_LOCAL)) {
        if (!Array.isArray(entry) || entry.length < 2) continue;
        const [hp, info] = entry;
        if (typeof hp !== "string" || !PERMIT_RE.test(hp) || !info || typeof info !== "object") continue;
        boundedSet(
          this.knownLocal,
          hp,
          {
            ip: typeof info.ip === "string" ? info.ip.slice(0, 64) : "",
            space: typeof info.space === "string" ? info.space.slice(0, 32) : "",
            loopback: Boolean(info.loopback),
          },
          MAX_KNOWN_LOCAL
        );
      }
    }
    if (Array.isArray(snap.seenTabs)) {
      this.seenTabs.clear();
      for (const id of snap.seenTabs.slice(-200)) {
        if (Number.isInteger(id)) this.seenTabs.add(id);
      }
    }
    if (Array.isArray(snap.preTurnTabs)) {
      this._preTurnTabs.clear();
      for (const id of snap.preTurnTabs.slice(-200)) {
        if (Number.isInteger(id)) this._preTurnTabs.add(id);
      }
    }
    if (Array.isArray(snap.docs)) {
      this.docs.clear();
      for (const entry of snap.docs.slice(-100)) {
        if (!Array.isArray(entry) || entry.length < 2) continue;
        const [tabId, info] = entry;
        if (!Number.isInteger(tabId) || !info || typeof info !== "object") continue;
        this.docs.set(tabId, {
          url: typeof info.url === "string" ? info.url.slice(0, 2000) : "",
          hostPort: typeof info.hostPort === "string" ? info.hostPort.slice(0, 256) : "",
          ip: typeof info.ip === "string" ? info.ip.slice(0, 64) : "",
        });
      }
    }
    if (Array.isArray(snap.errorPages)) {
      this.errorPages.clear();
      for (const entry of snap.errorPages.slice(-50)) {
        if (!Array.isArray(entry) || entry.length < 2) continue;
        const [tabId, url] = entry;
        if (!Number.isInteger(tabId) || typeof url !== "string" || !url) continue;
        this.errorPages.set(tabId, url.slice(0, 2000));
      }
    }
    if (Number.isInteger(snap.activeTurnCount) && snap.activeTurnCount >= 0) {
      this._activeTurnCount = snap.activeTurnCount;
      this._turnActive = this._activeTurnCount > 0 || Boolean(snap.turnActive);
      if (this._turnActive && this._activeTurnCount === 0) {
        this._activeTurnCount = 1;
      }
    } else if (typeof snap.turnActive === "boolean") {
      this._turnActive = snap.turnActive;
      this._activeTurnCount = snap.turnActive ? 1 : 0;
    }
  }

  /**
   * Reference-counted turn entry: snapshots `_preTurnTabs` ONLY on the 0 -> 1 transition so
   * concurrent Turn 2 starting never clobbers `_preTurnTabs` or retroactively blesses Turn 1's popups.
   */
  enterTurn(allTabs = null) {
    const prevCount = this._activeTurnCount;
    this._activeTurnCount += 1;
    this._turnActive = true;
    if (prevCount === 0 && Array.isArray(allTabs)) {
      this._preTurnTabs.clear();
      for (const raw of allTabs) {
        const id = typeof raw === "number" ? raw : raw?.id;
        if (Number.isInteger(id)) this._preTurnTabs.add(id);
      }
    }
    this._notifyChange();
    return this._activeTurnCount;
  }

  exitTurn({ forceReset = false } = {}) {
    const hadState = this._turnActive || this._activeTurnCount > 0 || this._preTurnTabs.size > 0;
    this._activeTurnCount = forceReset ? 0 : Math.max(0, this._activeTurnCount - 1);
    this._turnActive = this._activeTurnCount > 0;
    if (!this._turnActive && this._externalToolActiveCount === 0) {
      this._preTurnTabs.clear();
    }
    if (hadState) this._notifyChange();
    return this._activeTurnCount;
  }

  /**
   * Track active external MCP/SDK tool calls so tabs spawned during external calls (e.g. rel="noopener")
   * are never auto-permitted as user-opened local pages even when no sidepanel turn is running.
   */
  beginExternalTool(allTabs = null) {
    const prev = this._externalToolActiveCount;
    this._externalToolActiveCount += 1;
    if (prev === 0 && !this._turnActive && Array.isArray(allTabs)) {
      this._preTurnTabs.clear();
      for (const raw of allTabs) {
        const id = typeof raw === "number" ? raw : raw?.id;
        if (Number.isInteger(id)) this._preTurnTabs.add(id);
      }
    }
    return this._externalToolActiveCount;
  }

  endExternalTool() {
    this._externalToolActiveCount = Math.max(0, this._externalToolActiveCount - 1);
    if (this._externalToolActiveCount === 0 && !this._turnActive) {
      this._preTurnTabs.clear();
    }
    return this._externalToolActiveCount;
  }

  /** Synchronize active turn ref-count directly (idempotent across chat_send + chat_started + auth_ok). */
  syncTurnCount(count, allTabs = null) {
    const next = Math.max(0, Math.floor(Number(count) || 0));
    if (next === 0) {
      return this.exitTurn({ forceReset: true });
    }
    const prevCount = this._activeTurnCount;
    if (prevCount === 0 && Array.isArray(allTabs)) {
      this._preTurnTabs.clear();
      for (const raw of allTabs) {
        const id = typeof raw === "number" ? raw : raw?.id;
        if (Number.isInteger(id)) this._preTurnTabs.add(id);
      }
    }
    this._activeTurnCount = next;
    this._turnActive = true;
    if (prevCount !== next) this._notifyChange();
    return this._activeTurnCount;
  }

  setTurnActive(active) {
    if (active) {
      return this.enterTurn(null);
    }
    return this.exitTurn();
  }

  /** Record tab IDs present before the first active turn begins (never clobbers during active turns). */
  seedExistingTabs(tabIds) {
    if (this._activeTurnCount > 0 || this._turnActive) return;
    this._preTurnTabs.clear();
    for (const raw of tabIds || []) {
      const id = typeof raw === "number" ? raw : raw?.id;
      if (Number.isInteger(id)) this._preTurnTabs.add(id);
    }
    this._notifyChange();
  }

  setPolicy(policy) {
    this.policy = policy;
  }

  isPermitted(tabId, hostPort) {
    if (!hostPort) return false;
    if (this.policy?.localNetworkAllowlist?.has?.(hostPort)) return true;
    return Boolean(this.tabPermits.get(tabId)?.has(hostPort));
  }

  /** browser_navigate: the Hub's permit list for this navigation replaces earlier approvals of the tab. */
  setTabPermits(tabId, entries) {
    const list = cleanPermits(entries);
    if (list.length) this.tabPermits.set(tabId, new Set(list));
    else this.tabPermits.delete(tabId);
    this._notifyChange();
  }

  /** The user approved a stopped load on this tab. */
  addTabPermits(tabId, entries) {
    const list = cleanPermits(entries);
    if (!list.length) return;
    const set = this.tabPermits.get(tabId) || new Set();
    for (const e of list) set.add(e);
    this.tabPermits.set(tabId, set);
    this._notifyChange();
  }

  /**
   * First time the agent touches a tab: a local page the user already had open there counts as approved for
   * that tab (the user opened it). Tabs the agent created never get this, nor do tabs opened from a tab the
   * agent already works in (window.open, target=_blank: the page chose that address, not the user).
   */
  noteContact(tabId, url, { agentCreated = false, openerTabId = null } = {}) {
    if (!Number.isInteger(tabId) || this.seenTabs.has(tabId)) return;
    this.seenTabs.add(tabId);
    const fromAgentTab = Number.isInteger(openerTabId) && this.seenTabs.has(openerTabId);
    // Tabs opened during an active turn or external MCP tool call without an openerTabId
    // (e.g. rel="noopener") or absent before execution began must never be auto-permitted as user-opened local pages.
    const agentActive = this._turnActive || this._externalToolActiveCount > 0;
    const openedDuringTurn = agentActive && !this._preTurnTabs.has(tabId);
    if (agentCreated || fromAgentTab || openedDuringTurn || this.errorPages.has(tabId)) {
      this._notifyChange();
      return;
    }
    const v = this.verdictFor(tabId, url);
    if (v.local && !v.hardBlocked && !v.permitted) this.addTabPermits(tabId, [v.hostPort]);
    else this._notifyChange();
  }

  beginAgentNavigation(tabId) {
    this.agentNavigations.set(tabId, (this.agentNavigations.get(tabId) || 0) + 1);
  }

  endAgentNavigation(tabId) {
    const n = (this.agentNavigations.get(tabId) || 0) - 1;
    if (n > 0) this.agentNavigations.set(tabId, n);
    else this.agentNavigations.delete(tabId);
  }

  /**
   * Keep `agentNavigations` armed for a bounded window (default 8s) or until the tab finishes
   * loading so `wait_until_loaded=false` navigations still fail redirects cleanly.
   */
  endAgentNavigationDeferred(tabId, maxMs = 8000) {
    if (!Number.isInteger(tabId)) return;
    const boundedMs = Math.max(500, Math.min(Number(maxMs) || 8000, 15000));
    let set = this._deferredNavTimers.get(tabId);
    if (!set) {
      set = new Set();
      this._deferredNavTimers.set(tabId, set);
    }
    const token = {
      timer: null,
      settled: false,
      finish: () => {
        if (token.settled) return;
        token.settled = true;
        if (token.timer != null) clearTimeout(token.timer);
        const cur = this._deferredNavTimers.get(tabId);
        if (cur) {
          cur.delete(token);
          if (cur.size === 0) this._deferredNavTimers.delete(tabId);
        }
        this.endAgentNavigation(tabId);
      },
    };
    set.add(token);
    token.timer = setTimeout(token.finish, boundedMs);
    token.timer?.unref?.();
  }

  cancelDeferredAgentNavigation(tabId) {
    const set = this._deferredNavTimers.get(tabId);
    if (!set) return;
    for (const token of [...set]) {
      token.finish();
    }
  }

  verdictFor(tabId, url, { ip = "", addressSpace = "" } = {}) {
    return localNetworkVerdict(url, {
      ip,
      addressSpace,
      knownLocal: (hp) => this.knownLocal.get(hp) || null,
      isPermitted: (hp) => this.isPermitted(tabId, hp),
      blockedPorts: this.policy?.blockedLoopbackPorts,
    });
  }

  _rememberLocal(hostPort, info) {
    if (hostPort) {
      boundedSet(this.knownLocal, hostPort, info, MAX_KNOWN_LOCAL);
      this._notifyChange();
    }
  }

  _record(tabId, block) {
    this.seq += 1;
    const entry = { seq: this.seq, at: Date.now(), tab_id: tabId, ...block };
    const list = this.blocks.get(tabId) || [];
    list.push(entry);
    if (list.length > MAX_BLOCKS_PER_TAB) list.splice(0, list.length - MAX_BLOCKS_PER_TAB);
    this.blocks.set(tabId, list);
    if (entry.frame === "main") {
      const waiters = this._waiters.get(tabId);
      if (waiters) {
        this._waiters.delete(tabId);
        for (const fn of waiters) {
          try {
            fn(entry);
          } catch {}
        }
      }
    }
    return entry;
  }

  blocksSince(tabId, seq) {
    return (this.blocks.get(tabId) || []).filter((b) => b.seq > seq);
  }

  /** Stops on this tab the agent has not been told about yet (each is reported once). */
  takeUnreported(tabId) {
    const list = this.blocksSince(tabId, this.reported.get(tabId) || 0);
    if (list.length) this.reported.set(tabId, list[list.length - 1].seq);
    return list;
  }

  /** browser_list_tabs / switch_tab / get_active_tab show no title for a tab the gate would refuse. */
  hidesTitle(tabId, url) {
    if (!this.seenTabs.has(tabId) && !this.errorPages.has(tabId)) return false;
    return Boolean(this.gateCheck(tabId, url));
  }

  /** Resolves with the next main-frame stop on the tab. Call cancel() when done. */
  onceMainFrameBlock(tabId) {
    let fn = null;
    const promise = new Promise((resolve) => {
      fn = resolve;
      const set = this._waiters.get(tabId) || new Set();
      set.add(fn);
      this._waiters.set(tabId, set);
    });
    const cancel = () => {
      const set = this._waiters.get(tabId);
      if (set && fn) {
        set.delete(fn);
        if (!set.size) this._waiters.delete(tabId);
      }
    };
    return { promise, cancel };
  }

  _blockFromVerdict(v, extra) {
    return {
      url: String(extra.url || "").slice(0, 2000),
      host_port: v.hostPort,
      ip: extra.ip || v.ip || "",
      address_space: extra.addressSpace || v.addressSpace || "",
      why: v.hardBlocked || v.why,
      hard_blocked: Boolean(v.hardBlocked),
      frame: extra.frame,
      stage: extra.stage,
      from_url: String(extra.fromUrl || "").slice(0, 2000),
    };
  }

  /**
   * Fetch.requestPaused (resourceType Document). Returns the CDP command that answers it.
   * `isMainFrame` comes from the CDP layer (frameId vs the tab's main frame id).
   */
  decidePaused(tabId, params, { isMainFrame = true, sessionId = "" } = {}) {
    const requestId = params.requestId;
    const url = String(params.request?.url || "");
    const networkId = params.networkId || "";
    const sid = sessionId ? String(sessionId) : "";
    const reqKey = networkId ? (sid ? `${sid}:${networkId}` : networkId) : "";
    const atResponse = params.responseStatusCode !== undefined || params.responseErrorReason !== undefined;
    const proceed = { method: "Fetch.continueRequest", params: { requestId } };
    if (!/^https?:/i.test(url)) return proceed;
    const frame = isMainFrame ? "main" : "sub";
    let fromUrl = "";
    if (!atResponse) {
      // A new hop of this request: forget the previous hop's address space
      if (reqKey) {
        fromUrl = params.redirectedRequestId ? this.requestUrls.get(reqKey) || "" : "";
        this.addressSpaces.delete(reqKey);
        boundedSet(this.requestUrls, reqKey, url, MAX_TRACKED_REQUESTS);
      }
      if (!fromUrl) fromUrl = this.docs.get(tabId)?.url || "";
      const v = this.verdictFor(tabId, url);
      if (!v.local || v.permitted) return proceed;
      return this._fail(tabId, v, { requestId, url, frame, stage: "request", fromUrl });
    }
    // Response stage: the connection is made, the page has not committed.
    if (params.responseErrorReason !== undefined) return proceed;
    const space = reqKey ? this.addressSpaces.get(reqKey) || "" : "";
    const v = this.verdictFor(tabId, url, { addressSpace: space });
    if (space && v.local && v.source === "address_space") {
      this._rememberLocal(v.hostPort, { ip: "", space, loopback: v.loopback });
    }
    if (!v.local || v.permitted) return proceed;
    fromUrl = (reqKey && this.requestUrls.get(`${reqKey}:from`)) || this.docs.get(tabId)?.url || "";
    return this._fail(tabId, v, { requestId, url, frame, stage: "response", fromUrl, addressSpace: space });
  }

  _fail(tabId, v, extra) {
    // During an agent navigation tool the tab simply stays where it was and the tool reports the stop.
    // Otherwise Chrome shows its "blocked by an extension" page, so the user can see what happened.
    const quiet = extra.frame === "main" && (this.agentNavigations.get(tabId) || 0) > 0;
    const block = this._record(tabId, { ...this._blockFromVerdict(v, extra), error_page: !quiet && extra.frame === "main" });
    if (block.error_page) {
      boundedSet(this.errorPages, tabId, block.url, 50);
      this._notifyChange();
    }
    return {
      method: "Fetch.failRequest",
      params: { requestId: extra.requestId, errorReason: quiet ? "Aborted" : "BlockedByClient" },
      block,
    };
  }

  /**
   * Network / Page events from the tab's own session or an OOPIF child session.
   * Accepts either `sessionId` string or `{ mainFrameId, sessionId }` as the 4th argument for
   * backwards compatibility with existing callers while scoping requestId per OOPIF session.
   * Returns { stopLoading: true } when a main-frame document turned out to be on an unpermitted
   * local address after its response arrived.
   */
  observe(tabId, method, params, optsOrSession = "") {
    const isStr = typeof optsOrSession === "string";
    const mainFrameId =
      !isStr && optsOrSession && typeof optsOrSession === "object" ? optsOrSession.mainFrameId ?? null : null;
    const sid = isStr
      ? optsOrSession
      : optsOrSession && typeof optsOrSession === "object"
        ? String(optsOrSession.sessionId || "")
        : "";
    const reqKey = (id) => (sid ? `${sid}:${id}` : id);

    if (method === "Network.responseReceivedExtraInfo") {
      if (params.requestId && params.resourceIPAddressSpace) {
        boundedSet(
          this.addressSpaces,
          reqKey(params.requestId),
          String(params.resourceIPAddressSpace),
          MAX_TRACKED_REQUESTS
        );
      }
      return null;
    }
    if (method === "Network.requestWillBeSent") {
      const red = params.redirectResponse;
      if (red && params.type === "Document" && params.requestId) {
        boundedSet(
          this.requestUrls,
          `${reqKey(params.requestId)}:from`,
          String(red.url || ""),
          MAX_TRACKED_REQUESTS
        );
        const ip = String(red.remoteIPAddress || "");
        const hp = urlHostPort(String(red.url || ""));
        if (hp && isLocalNetworkIp(ip)) {
          const v = this.verdictFor(tabId, String(red.url || ""), { ip });
          if (v.source === "ip") this._rememberLocal(hp, { ip, space: "", loopback: v.loopback });
        }
      }
      return null;
    }
    if (method === "Network.responseReceived") {
      if (params.type !== "Document") return null;
      const res = params.response || {};
      const url = String(res.url || "");
      const ip = String(res.remoteIPAddress || "");
      const space = params.requestId ? this.addressSpaces.get(reqKey(params.requestId)) || "" : "";
      const v = this.verdictFor(tabId, url, { ip, addressSpace: space });
      if (v.local && v.source === "ip") {
        this._rememberLocal(v.hostPort, { ip, space, loopback: v.loopback });
      } else if (v.local && v.source === "address_space" && space) {
        this._rememberLocal(v.hostPort, { ip: "", space, loopback: v.loopback });
      }
      const isMain = !sid && (!params.frameId || !mainFrameId || params.frameId === mainFrameId);
      if (isMain && params.loaderId) {
        boundedSet(this.pendingDocs, params.loaderId, { url, hostPort: urlHostPort(url), ip }, 50);
      }
      if (v.local && !v.permitted) {
        const fromUrl = !isMain
          ? this.docs.get(tabId)?.url || ""
          : (params.requestId && this.requestUrls.get(`${reqKey(params.requestId)}:from`)) || "";
        this._record(tabId, {
          ...this._blockFromVerdict(v, {
            url,
            ip,
            addressSpace: space,
            frame: isMain ? "main" : "sub",
            stage: "committed",
            fromUrl,
          }),
          error_page: false,
        });
        return { stopLoading: isMain || Boolean(sid) };
      }
      return null;
    }
    if (method === "Page.frameStoppedLoading") {
      if (!sid && (!params.frameId || !mainFrameId || params.frameId === mainFrameId)) {
        this.cancelDeferredAgentNavigation(tabId);
      }
      return null;
    }
    if (method === "Page.frameNavigated") {
      if (sid) return null;
      const frame = params.frame || {};
      if (frame.parentId) return null;
      const committed = String(frame.url || "");
      if (/^chrome-error:/i.test(committed)) {
        const unreachable = String(frame.unreachableUrl || "");
        const hadDocOrErr = this.docs.has(tabId) || (unreachable && this.errorPages.get(tabId) !== unreachable && this.errorPages.has(tabId));
        if (unreachable && this.errorPages.get(tabId) !== unreachable) this.errorPages.delete(tabId);
        this.docs.delete(tabId);
        if (hadDocOrErr) this._notifyChange();
        return null;
      }
      this.errorPages.delete(tabId);
      const pending = frame.loaderId ? this.pendingDocs.get(frame.loaderId) : null;
      if (frame.loaderId) this.pendingDocs.delete(frame.loaderId);
      boundedSet(
        this.docs,
        tabId,
        pending && pending.hostPort === urlHostPort(committed)
          ? pending
          : { url: committed, hostPort: urlHostPort(committed), ip: "" },
        100
      );
      this._notifyChange();
      return null;
    }
    return null;
  }

  /**
   * Before a tool reads or acts on a tab: is the tab showing an unpermitted local destination?
   * Returns null, or { kind: "blocked_page" | "local_document", block }.
   */
  gateCheck(tabId, tabUrl) {
    const hp = urlHostPort(tabUrl);
    if (!hp) return null;
    const errorUrl = this.errorPages.get(tabId);
    if (errorUrl && urlHostPort(errorUrl) === hp) {
      const v = this.verdictFor(tabId, errorUrl);
      if (!v.permitted) {
        return {
          kind: "blocked_page",
          block: { ...this._blockFromVerdict(v.local ? v : { ...v, why: "local network address" }, { url: errorUrl, frame: "main", stage: "request" }), error_page: true },
        };
      }
    }
    const doc = this.docs.get(tabId);
    const ip = doc && doc.hostPort === hp ? doc.ip : "";
    const v = this.verdictFor(tabId, tabUrl, { ip });
    if (!v.local || v.permitted) return null;
    return {
      kind: "local_document",
      block: { ...this._blockFromVerdict(v, { url: tabUrl, ip, frame: "main", stage: "gate" }), error_page: false },
    };
  }

  onTabReplaced(addedTabId, removedTabId) {
    if (removedTabId == null || addedTabId === removedTabId) return;
    if (addedTabId != null) {
      if (this.seenTabs.has(removedTabId)) {
        this.seenTabs.add(addedTabId);
      }
      if (this._preTurnTabs.has(removedTabId)) {
        this._preTurnTabs.add(addedTabId);
      }
      const prevPermits = this.tabPermits.get(removedTabId);
      if (prevPermits && prevPermits.size > 0) {
        let nextPermits = this.tabPermits.get(addedTabId);
        if (!nextPermits) {
          nextPermits = new Set();
          this.tabPermits.set(addedTabId, nextPermits);
        }
        for (const hp of prevPermits) nextPermits.add(hp);
      }
      if (this.docs.has(removedTabId) && !this.docs.has(addedTabId)) {
        this.docs.set(addedTabId, this.docs.get(removedTabId));
      }
      if (this.errorPages.has(removedTabId) && !this.errorPages.has(addedTabId)) {
        this.errorPages.set(addedTabId, this.errorPages.get(removedTabId));
      }
    }
    this.clearTab(removedTabId);
  }

  clearTab(tabId) {
    const hadPersisted =
      this.tabPermits.has(tabId) ||
      this.seenTabs.has(tabId) ||
      this._preTurnTabs.has(tabId) ||
      this.docs.has(tabId) ||
      this.errorPages.has(tabId);
    this.tabPermits.delete(tabId);
    this.docs.delete(tabId);
    this.errorPages.delete(tabId);
    this.blocks.delete(tabId);
    this.seenTabs.delete(tabId);
    const deferred = this._deferredNavTimers.get(tabId);
    if (deferred) {
      for (const token of deferred) {
        token.settled = true;
        if (token.timer != null) clearTimeout(token.timer);
      }
      this._deferredNavTimers.delete(tabId);
    }
    this.agentNavigations.delete(tabId);
    this.reported.delete(tabId);
    this._waiters.delete(tabId);
    this._preTurnTabs.delete(tabId);
    if (hadPersisted) this._notifyChange();
  }
}
