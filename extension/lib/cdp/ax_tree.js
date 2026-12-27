/**
 * CDP Accessibility tree extraction, OOPIF affine quad projection,
 * and settle/position checks for `ax_*` refs.
 */

export function isSensitiveAxNode(_mgr, node, role) {
  const roleLow = String(role || "").toLowerCase();
  if (roleLow === "password") return true;
  const props = Array.isArray(node?.properties) ? node.properties : [];
  for (const p of props) {
    const pname = String(p?.name || "").toLowerCase();
    const pval = String(p?.value?.value ?? "").toLowerCase();
    if (pname === "inputtype" && pval === "password") return true;
    if (pname === "autocomplete") {
      const toks = pval.split(/\s+/);
      if (
        toks.some((t) =>
          [
            "current-password",
            "new-password",
            "password",
            "cc-csc",
            "cc-number",
            "cc-exp",
            "cc-exp-month",
            "cc-exp-year",
            "one-time-code",
          ].includes(t)
        )
      ) {
        return true;
      }
    }
  }
  return false;
}

export async function getCompactCdpAxTree(mgr, tabId, maxNodes = 300) {
  return (await mgr.readCompactAxTree(tabId, maxNodes)).text;
}

/**
 * The compact AX tree text plus `ownHosts`: how many of the extension's own on-page hosts were found and left
 * out (N5). Nodes inside those hosts never get a line or an ax_ ref. The hosts are looked up before and after
 * the tree is read, so one that appears or goes away meanwhile is still left out.
 */
export async function readCompactAxTree(mgr, tabId, maxNodes = 300) {
  mgr._assertNoBlockingDialog(tabId); // the page cannot answer while a dialog is open
  await mgr._ensureDomain(tabId, "Accessibility");
  const noOwn = { ids: new Set(), hosts: 0 };
  const ownBefore = await mgr._ownHostNodeIds(tabId).catch(() => noOwn);
  const res = await mgr.send(tabId, "Accessibility.getFullAXTree", {});
  const ownAfter = await mgr._ownHostNodeIds(tabId).catch(() => noOwn);
  const ownIds = new Set([...ownBefore.ids, ...ownAfter.ids]);
  // A node is the extension's own when its DOM node is inside an own host, or any AX ancestor is
  const topById = new Map((res.nodes || []).map((n) => [n.nodeId, n]));
  const ownMemo = new Map();
  const isOwnNodeIn = (node, byIdMap, memoMap) => {
    const chain = [];
    let cur = node;
    let verdict = false;
    for (let d = 0; cur && d < 1000; d += 1) {
      if (memoMap.has(cur.nodeId)) {
        verdict = memoMap.get(cur.nodeId);
        break;
      }
      chain.push(cur.nodeId);
      if (typeof cur.backendDOMNodeId === "number" && ownIds.has(cur.backendDOMNodeId)) {
        verdict = true;
        break;
      }
      cur = cur.parentId != null ? byIdMap.get(cur.parentId) : null;
    }
    for (const id of chain) memoMap.set(id, verdict);
    return verdict;
  };
  const axMap = new Map();
  const lines = [];

  const appendNodes = (
    nodes,
    {
      prefix = "ax_",
      sessionId = null,
      targetId = null,
      cap = maxNodes,
      skipOwn = false,
      byId = topById,
      memo = ownMemo,
    } = {}
  ) => {
    for (const node of nodes || []) {
      if (lines.length >= cap) break;
      if (node.ignored) continue;
      if (skipOwn && ownIds.size && isOwnNodeIn(node, byId, memo)) continue;
      const role = node.role?.value || "";
      const name = node.name?.value || "";
      if (!role || role === "none" || role === "generic" || role === "InlineTextBox") continue;
      if (!name && !["button", "link", "textbox", "checkbox", "combobox", "heading"].includes(role)) {
        continue;
      }
      const isPassword = mgr._isSensitiveAxNode(node, role);
      const refKey = `${prefix}${node.nodeId}`;
      if (typeof node.backendDOMNodeId === "number" && node.backendDOMNodeId > 0) {
        // A6: whether a line break typed here is text (textarea, rich editor) or an Enter press
        const axProp = (pname) =>
          (Array.isArray(node.properties) ? node.properties : []).find((p) => p?.name === pname)?.value?.value;
        axMap.set(refKey, {
          backendNodeId: node.backendDOMNodeId,
          sessionId,
          targetId,
          role,
          name: String(name || ""),
          isPassword,
          multiline: axProp("multiline") === true,
          editable: String(axProp("editable") || ""),
        });
      }
      const rawVal = node.value?.value;
      const valPart = isPassword
        ? ` value="[REDACTED_PASSWORD]"`
        : rawVal
          ? ` value=${JSON.stringify(String(rawVal).slice(0, 80))}`
          : "";
      lines.push(`[${refKey}] ${role} ${JSON.stringify(String(name).slice(0, 140))}${valPart}`);
    }
  };

  // M6: reserve a fair budget for OOPIF child sessions so large main frames never starve cross-origin iframes
  const children = mgr.childSessions.get(tabId);
  const allowedChildren = children
    ? [...children.values()]
        .filter((c) => !mgr.policy || !c.url || mgr._isUrlAllowedByPolicy(c.url))
        .slice(0, 6)
    : [];
  const mainCap =
    allowedChildren.length > 0 && maxNodes >= 10
      ? Math.max(1, Math.floor(maxNodes * 0.7))
      : maxNodes;
  appendNodes(res.nodes || [], { prefix: "ax_", sessionId: null, targetId: null, cap: mainCap, skipOwn: true });

  // Pull allowed OOPIF child sessions (Chrome 125+ flattened Target.setAutoAttach)
  if (allowedChildren.length > 0 && lines.length < maxNodes) {
    for (let idx = 0; idx < allowedChildren.length; idx += 1) {
      if (lines.length >= maxNodes) break;
      const child = allowedChildren[idx];
      const remainingFrames = allowedChildren.length - idx;
      const remainingSlots = maxNodes - lines.length;
      const childCap = Math.min(maxNodes, lines.length + Math.max(2, Math.ceil(remainingSlots / remainingFrames)));
      try {
        await mgr._ensureDomain(tabId, "Accessibility", child.sessionId);
        const childRes = await mgr.send(
          tabId,
          "Accessibility.getFullAXTree",
          {},
          { sessionId: child.sessionId, timeoutMs: 2500 }
        );
        const childNodes = childRes?.nodes || [];
        if (childNodes.length === 0) continue;
        let originLabel = child.url || "cross-origin";
        try {
          if (child.url) originLabel = new URL(child.url).origin;
        } catch {}
        lines.push(`# [cross-origin-iframe session=s${child.index} origin=${JSON.stringify(originLabel.slice(0, 100))}]`);
        appendNodes(childNodes, {
          prefix: `ax_s${child.index}_`,
          sessionId: child.sessionId,
          targetId: child.targetId,
          cap: childCap,
        });
      } catch {
        // Child session may have detached or restricted Accessibility; keep top-level tree intact
      }
    }
  }

  // P2-3: Pull same-session child frames (<frameset>/<frame> and same-origin <iframe>) not covered by OOPIFs
  if (lines.length < maxNodes) {
    const oopifFrameIds = new Set(
      children ? [...children.values()].map((c) => c.targetId).filter(Boolean) : []
    );
    const sameSessionFrames = [];
    try {
      const ft = await mgr.send(tabId, "Page.getFrameTree", {}, { timeoutMs: 1500 });
      const collectChildFrames = (treeNode) => {
        if (!treeNode || sameSessionFrames.length >= 8) return;
        const kids = Array.isArray(treeNode.childFrames) ? treeNode.childFrames : [];
        for (const kid of kids) {
          if (sameSessionFrames.length >= 8) break;
          const frame = kid?.frame;
          if (!frame?.id || oopifFrameIds.has(frame.id)) continue;
          const furl = String(frame.url || "");
          if (mgr.policy && furl && !mgr._isUrlAllowedByPolicy(furl)) continue;
          sameSessionFrames.push(frame);
          collectChildFrames(kid);
        }
      };
      collectChildFrames(ft?.frameTree);
    } catch {
      // Frame tree unavailable or unsupported; keep top-frame tree intact
    }
    for (let i = 0; i < sameSessionFrames.length; i += 1) {
      if (lines.length >= maxNodes) break;
      const frame = sameSessionFrames[i];
      try {
        const frameRes = await mgr.send(
          tabId,
          "Accessibility.getFullAXTree",
          { frameId: frame.id },
          { timeoutMs: 1500 }
        );
        const frameNodes = frameRes?.nodes || [];
        if (frameNodes.length === 0) continue;
        const frameById = new Map(frameNodes.map((n) => [n.nodeId, n]));
        const frameMemo = new Map();
        const prevLen = lines.length;
        const frameIdx = i + 1;
        let originLabel = frame.url || "frame";
        try {
          if (frame.url) originLabel = new URL(frame.url).origin;
        } catch {}
        lines.push(`# [frame id=${JSON.stringify(String(frame.id).slice(0, 40))} origin=${JSON.stringify(originLabel.slice(0, 100))}]`);
        appendNodes(frameNodes, {
          prefix: `ax_f${frameIdx}_`,
          sessionId: null,
          targetId: frame.id,
          cap: maxNodes,
          skipOwn: true,
          byId: frameById,
          memo: frameMemo,
        });
        if (lines.length === prevLen + 1) {
          lines.pop();
        }
      } catch {
        // Child frame detached or restricted; keep other frames intact
      }
    }
  }

  mgr.axNodeMap.set(tabId, axMap);
  return { text: lines.join("\n"), ownHosts: ownAfter.hosts };
}

export async function resolveAxNodeBox(mgr, tabId, axRefId) {
  mgr._assertNoBlockingDialog(tabId); // the page cannot answer while a dialog is open
  const map = mgr.axNodeMap.get(tabId);
  const meta = map?.get(axRefId);
  if (!meta || !meta.backendNodeId) {
    throw new Error(
      `Accessibility ref ${axRefId} not found or stale. Call browser_read_page(use_cdp_ax_tree=true) again.`
    );
  }
  const startSession = meta.sessionId || null;
  await mgr._ensureDomain(tabId, "DOM", startSession);
  await mgr.send(
    tabId,
    "DOM.scrollIntoViewIfNeeded",
    { backendNodeId: meta.backendNodeId },
    { sessionId: startSession }
  ).catch(() => {});
  const q = await mgr.send(
    tabId,
    "DOM.getContentQuads",
    { backendNodeId: meta.backendNodeId },
    { sessionId: startSession }
  );
  const quad = Array.isArray(q?.quads) && q.quads.length > 0 ? q.quads[0] : null;
  if (!quad || quad.length < 8) {
    throw new Error(`Accessibility ref ${axRefId} has no visible bounding box.`);
  }

  // Extract 4 corners in current session's CSS viewport coordinates
  let pts = [
    [quad[0], quad[1]],
    [quad[2], quad[3]],
    [quad[4], quad[5]],
    [quad[6], quad[7]],
  ];

  // If inside an OOPIF child session, project recursively up through each parent frame owner
  // using general affine quad projection (handles borders, padding, CSS scale, and transforms!).
  if (startSession) {
    const childMap = mgr.childSessions.get(tabId);
    let curSid = startSession;
    for (let hop = 0; hop < 6 && curSid; hop += 1) {
      const childMeta = childMap?.get(curSid);
      if (!childMeta || !childMeta.targetId) {
        throw new Error(`OOPIF session for ${axRefId} detached. Call browser_read_page(use_cdp_ax_tree=true) again.`);
      }
      const parentSid = childMeta.parentSessionId || null;
      await mgr._ensureDomain(tabId, "DOM", parentSid);
      const owner = await mgr.send(
        tabId,
        "DOM.getFrameOwner",
        { frameId: childMeta.targetId },
        { sessionId: parentSid }
      );
      if (!owner?.backendNodeId) {
        throw new Error(`Could not locate parent <iframe> owner for ${axRefId}.`);
      }
      await mgr.send(
        tabId,
        "DOM.scrollIntoViewIfNeeded",
        { backendNodeId: owner.backendNodeId },
        { sessionId: parentSid }
      ).catch(() => {});
      const fq = await mgr.send(
        tabId,
        "DOM.getContentQuads",
        { backendNodeId: owner.backendNodeId },
        { sessionId: parentSid }
      );
      const pQuad = Array.isArray(fq?.quads) && fq.quads.length > 0 ? fq.quads[0] : null;
      if (!pQuad || pQuad.length < 8) {
        throw new Error(`Parent <iframe> for ${axRefId} is hidden or zero-sized.`);
      }
      let childW = Math.hypot(pQuad[2] - pQuad[0], pQuad[3] - pQuad[1]);
      let childH = Math.hypot(pQuad[6] - pQuad[0], pQuad[7] - pQuad[1]);
      try {
        const metrics = await mgr.send(tabId, "Page.getLayoutMetrics", {}, { sessionId: curSid, timeoutMs: 1500 });
        const lv = metrics?.cssLayoutViewport || metrics?.layoutViewport || {};
        if (lv.clientWidth > 0 && lv.clientHeight > 0) {
          childW = lv.clientWidth;
          childH = lv.clientHeight;
        }
      } catch {}
      if (childW <= 0 || childH <= 0) {
        throw new Error(`Parent <iframe> for ${axRefId} has invalid layout dimensions.`);
      }
      pts = pts.map(([cx, cy]) => {
        const u = cx / childW;
        const v = cy / childH;
        return [
          pQuad[0] + u * (pQuad[2] - pQuad[0]) + v * (pQuad[6] - pQuad[0]),
          pQuad[1] + u * (pQuad[3] - pQuad[1]) + v * (pQuad[7] - pQuad[1]),
        ];
      });
      curSid = parentSid;
    }
  }

  const xs = pts.map((p) => p[0]);
  const ys = pts.map((p) => p[1]);
  const left = Math.min(...xs);
  const right = Math.max(...xs);
  const top = Math.min(...ys);
  const bottom = Math.max(...ys);
  const width = Math.max(0, right - left);
  const height = Math.max(0, bottom - top);
  if (width <= 0 || height <= 0) {
    throw new Error(`Accessibility ref ${axRefId} is hidden or zero-sized.`);
  }
  return {
    ok: true,
    x: Math.round((left + right) / 2),
    y: Math.round((top + bottom) / 2),
    box: { left, top, width, height },
    label: (meta.name || meta.role || axRefId).slice(0, 80),
    riskText: `${meta.name || ""} ${meta.role || ""}`.trim().slice(0, 200),
    inIframe: Boolean(startSession),
    isPassword: Boolean(meta.isPassword),
    isContentEditable: meta.editable === "richtext",
    multiline: Boolean(meta.multiline),
    editable: String(meta.editable || ""),
  };
}

/**
 * N4: wait (bounded) until an accessibility ref's box stops moving, e.g. while the page smooth-scrolls.
 */
export async function waitForAxNodeSettled(mgr, tabId, axRefId, { maxMs = 1000 } = {}) {
  const started = Date.now();
  let last = null;
  let still = 0;
  while (Date.now() - started < maxMs) {
    const b = await mgr.resolveAxNodeBox(tabId, axRefId);
    if (last && Math.hypot(b.x - last.x, b.y - last.y) <= 0.5) {
      still += 1;
      if (still >= 2) return { ok: true, settled: true, waitedMs: Date.now() - started };
    } else {
      still = 0;
    }
    last = b;
    await new Promise((r) => setTimeout(r, 16));
  }
  return { ok: true, settled: false, waitedMs: Date.now() - started };
}

/**
 * N4: is the accessibility ref still under (x, y) and standing still (its centre moved at most 1.5px in a frame)?
 */
export async function axNodeStillAt(mgr, tabId, axRefId, x, y) {
  const a = await mgr.resolveAxNodeBox(tabId, axRefId);
  await new Promise((r) => setTimeout(r, 16));
  const b = await mgr.resolveAxNodeBox(tabId, axRefId);
  const box = b.box || {};
  const inside =
    x >= box.left + 0.5 && x <= box.left + box.width - 0.5 && y >= box.top + 0.5 && y <= box.top + box.height - 0.5;
  const speed = Math.hypot(b.x - a.x, b.y - a.y);
  return { ok: inside && speed <= 1.5, inside, speed };
}
