/**
 * Side Panel approval cards lifecycle controller.
 *
 * Manages per-chat and global approval card rendering, resolution, re-enabling on
 * disconnect/error, and Hub synchronization without touching unrelated MCP/terminal approvals.
 */

import { renderApprovalCard, syncApprovalTrayBar } from "../views_renderer.js";

export function createApprovalsController({
  els,
  st,
  sendToBg,
  renderApprovalCardFn = renderApprovalCard,
  syncApprovalTrayBarFn = syncApprovalTrayBar,
}) {
  const approvalCallbacks = {
    awaitResolution: true,
    onDecision: (approvalId, decision, host, tool) => {
      sendToBg({
        type: "approval_decision",
        approval_id: approvalId,
        decision,
        host,
        ...(tool ? { tool } : {}),
      });
      return { pending: true };
    },
    onLocate: (req) =>
      sendToBg({
        type: "locate_approval_target",
        tab_id: req.tab_id ?? null,
        ref_id: req.args?.ref_id || null,
        target: req.targets?.[0] || null,
      }),
  };

  function clearAllApprovalCards() {
    for (const card of st.approvalCards.values()) {
      card._cleanup?.();
      card.remove();
    }
    st.approvalCards.clear();
    syncApprovalTrayBarFn(els, st.approvalCards);
    els.approvalTray?.classList.add("hidden");
  }

  function attachApprovalCard(req) {
    renderApprovalCardFn(els, st.approvalCards, req, approvalCallbacks);
    const card = req?.approval_id ? st.approvalCards.get(req.approval_id) : null;
    if (card) {
      if (!card.dataset) card.dataset = {};
      const chatId = req.chat_id ?? req.chatId ?? "";
      const source = req.source ?? "";
      if (!card.dataset.chatId && chatId) card.dataset.chatId = String(chatId);
      else if (card.dataset.chatId === undefined) card.dataset.chatId = "";
      if (!card.dataset.source && source) card.dataset.source = String(source);
      else if (card.dataset.source === undefined) card.dataset.source = "";
    }
    return card;
  }

  function clearApprovalCardsForChat(chatId) {
    const targetChatId = chatId ? String(chatId) : "";
    let removedAny = false;
    for (const [aid, card] of [...st.approvalCards.entries()]) {
      const cardSource = String(card.dataset?.source || card._req?.source || "").toLowerCase();
      const cardChatId = String(card.dataset?.chatId || card._req?.chat_id || card._req?.chatId || "");
      if (cardSource === "mcp" || cardSource === "terminal" || cardSource === "external_mcp") {
        continue;
      }
      const shouldRemove = targetChatId
        ? cardChatId === targetChatId
        : !cardChatId && cardSource === "sidepanel";
      if (shouldRemove) {
        card._cleanup?.();
        card.remove();
        st.approvalCards.delete(aid);
        removedAny = true;
      }
    }
    if (removedAny) {
      syncApprovalTrayBarFn(els, st.approvalCards);
      if (st.approvalCards.size === 0) els.approvalTray?.classList.add("hidden");
    }
  }

  function reEnablePendingApprovalCards(approvalId = null) {
    if (approvalId && st.approvalCards.has(approvalId)) {
      st.approvalCards.get(approvalId)?._reEnable?.();
      return;
    }
    for (const card of st.approvalCards.values()) {
      if (card._isSending?.()) {
        card._reEnable?.();
      }
    }
  }

  // Make the cards match the Hub's list exactly (worker reconnect / restart re-sync)
  function syncApprovalCards(approvals) {
    const list = Array.isArray(approvals) ? approvals.filter((r) => r && r.approval_id) : [];
    const liveIds = new Set(list.map((r) => r.approval_id));
    for (const [aid, card] of st.approvalCards.entries()) {
      if (!liveIds.has(aid)) {
        card._cleanup?.();
        card.remove();
        st.approvalCards.delete(aid);
      }
    }
    syncApprovalTrayBarFn(els, st.approvalCards);
    if (st.approvalCards.size === 0) els.approvalTray?.classList.add("hidden");
    for (const req of list) {
      attachApprovalCard(req);
    }
  }

  function resolveApprovalCard(approvalId) {
    if (approvalId && st.approvalCards.has(approvalId)) {
      const card = st.approvalCards.get(approvalId);
      card._cleanup?.();
      card.remove();
      st.approvalCards.delete(approvalId);
      syncApprovalTrayBarFn(els, st.approvalCards);
      if (st.approvalCards.size === 0) els.approvalTray?.classList.add("hidden");
    }
  }

  function clearApprovalCardsByIds(approvalIds) {
    if (Array.isArray(approvalIds)) {
      for (const aid of approvalIds) {
        if (aid && st.approvalCards.has(aid)) {
          const card = st.approvalCards.get(aid);
          card._cleanup?.();
          card.remove();
          st.approvalCards.delete(aid);
        }
      }
      syncApprovalTrayBarFn(els, st.approvalCards);
      if (st.approvalCards.size === 0) els.approvalTray?.classList.add("hidden");
    } else {
      clearAllApprovalCards();
    }
  }

  function bindEvents() {
    els.denyAllApprovalsBtn?.addEventListener("click", (ev) => {
      if (ev && ev.isTrusted === false) return;
      for (const card of [...st.approvalCards.values()]) {
        card._deny?.();
      }
    });
  }

  return {
    approvalCallbacks,
    clearAllApprovalCards,
    attachApprovalCard,
    clearApprovalCardsForChat,
    reEnablePendingApprovalCards,
    syncApprovalCards,
    resolveApprovalCard,
    clearApprovalCardsByIds,
    bindEvents,
  };
}
