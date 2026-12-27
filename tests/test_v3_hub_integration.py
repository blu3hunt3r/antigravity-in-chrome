"""v3 Hub integration tests: Cross-Session Semantic Memory (AuthOk, WS CRUD, Auto-Extract/Recall)
and X/Twitter Social-Write Account Safety Guardrails.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from hub.acp_runner import AgyAcpDaemon
from hub.agent_runner import AgyStreamRunner
from hub.policy import (
    DEFAULT_DENIED_DOMAINS,
    DEFAULT_SENSITIVE_DOMAINS,
    BrowserPolicy,
    PermissionMode,
    PolicyDecision,
)
from hub.protocol import AuthOkMsg, ChatSendMsg
from hub.ws_handler import safe_send_chat
from tests._helpers import wait_until
from tests.test_control_auth import _extension, _hub, _new_key, _open, _recv_until


# ---------------------------------------------------------------------------------------------
# Test 1: AuthOkMsg includes semantic_memory_enabled & semantic_memories + unified WAL DB
# ---------------------------------------------------------------------------------------------


@pytest.mark.integration
async def test_auth_ok_includes_semantic_memory_state_and_shared_wal_db(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Schema defaults on AuthOkMsg
    default_msg = AuthOkMsg(
        session_id="s1",
        policy_mode="strict",
        allow_evaluate_js=False,
    )
    assert default_msg.semantic_memory_enabled is True
    assert default_msg.semantic_memories == []

    async with _hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        # Telemetry, ChatStore, and SemanticMemoryEngine share the exact same SQLite WAL db instance
        assert state.telemetry._db is state.chat_store.db
        assert state.semantic_memory.db is state.chat_store.db

        # Seed one memory before connecting
        seeded = state.semantic_memory.add_manual_memory(
            scope="docs.python.org",
            summary="Prefer concise stdlib examples with type annotations.",
            category="preference",
        )
        assert seeded is not None

        token = cfg.load_token()
        key = _new_key()
        ext, auth_ok = await _extension(ws_url, token, key)
        try:
            assert auth_ok["semantic_memory_enabled"] is True
            assert isinstance(auth_ok["semantic_memories"], list)
            assert len(auth_ok["semantic_memories"]) == 1
            assert auth_ok["semantic_memories"][0]["id"] == seeded["id"]
            assert auth_ok["semantic_memories"][0]["scope"] == "docs.python.org"

            # Toggle memory disabled -> unprivileged client sees empty memories (P1-3),
            # while reconnecting key-verified extension sees semantic_memory_enabled=False and the seeded memory.
            state.semantic_memory.set_enabled(False)
            viewer, viewer_ok, _ = await _open(ws_url, token, "sp:viewer-mem")
            try:
                assert viewer_ok["semantic_memory_enabled"] is False
                assert viewer_ok["semantic_memories"] == []
            finally:
                await viewer.close()
            await ext.close()
            ext2, auth_ok2 = await _extension(ws_url, token, key, client_id="bg:ext-mem-reconnect")
            try:
                assert auth_ok2["semantic_memory_enabled"] is False
                assert len(auth_ok2["semantic_memories"]) == 1
            finally:
                await ext2.close()
        finally:
            await ext.close()


# ---------------------------------------------------------------------------------------------
# Test 2: WS CRUD (add/get/delete/clear/set_enabled), privilege guard & privacy floor
# ---------------------------------------------------------------------------------------------


@pytest.mark.integration
async def test_semantic_memory_ws_crud_privilege_guard_and_privacy_floor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        token = cfg.load_token()
        key = _new_key()
        ext, _ = await _extension(ws_url, token, key)
        rogue, _, _ = await _open(ws_url, token, "rogue:plain-mem-client")
        try:
            # 1. Unprivileged plain role="client" socket is blocked from all mutating memory actions
            for msg_type, payload in (
                ("add_memory", {"type": "add_memory", "scope": "global", "summary": "Injected pref"}),
                ("delete_memory", {"type": "delete_memory", "memory_id": "mem_fake"}),
                ("clear_memories", {"type": "clear_memories"}),
                ("set_memory_enabled", {"type": "set_memory_enabled", "enabled": False}),
            ):
                await rogue.send(json.dumps(payload))
                err = await _recv_until(rogue, lambda f: f.get("type") == "error")
                assert err["code"] == "control_rejected"
                assert err["rejected_type"] == msg_type
            assert state.semantic_memory.enabled is True
            assert state.semantic_memory.list_memories() == []

            async def _next_ext_mem(prev_count: int) -> dict[str, Any]:
                await wait_until(
                    lambda: sum(1 for f in ext.frames if f.get("type") == "memories_updated") > prev_count,
                    timeout=4.0,
                    desc="extension receives memories_updated",
                )
                return [f for f in ext.frames if f.get("type") == "memories_updated"][-1]

            # 2. Extension adds two safe memories (scoped + global) -> broadcasts memories_updated to extension
            n_mem = sum(1 for f in ext.frames if f.get("type") == "memories_updated")
            await ext.ws.send(
                json.dumps(
                    {
                        "type": "add_memory",
                        "scope": "docs.python.org",
                        "summary": "Always highlight asyncio pitfalls first.",
                        "category": "preference",
                    }
                )
            )
            upd1 = await _next_ext_mem(n_mem)
            assert upd1["enabled"] is True
            assert len(upd1["memories"]) == 1
            py_mem_id = upd1["memories"][0]["id"]
            assert upd1["memories"][0]["scope"] == "docs.python.org"

            n_mem = sum(1 for f in ext.frames if f.get("type") == "memories_updated")
            await ext.ws.send(
                json.dumps(
                    {
                        "type": "add_memory",
                        "scope": "global",
                        "summary": "Prefer compact markdown tables for comparisons.",
                        "category": "preference",
                    }
                )
            )
            upd2 = await _next_ext_mem(n_mem)
            assert len(upd2["memories"]) == 2
            global_mem_id = next(m["id"] for m in upd2["memories"] if m["scope"] == "global")

            # 3. Unprivileged `rogue` is rejected on get_memories (P1-3), while extension gets unfiltered & scoped lists
            await rogue.send(json.dumps({"type": "get_memories"}))
            err_get = await _recv_until(rogue, lambda f: f.get("type") == "error")
            assert err_get["code"] == "control_rejected" and err_get["rejected_type"] == "get_memories"

            n_mem = sum(1 for f in ext.frames if f.get("type") == "memories_updated")
            await ext.ws.send(json.dumps({"type": "get_memories"}))
            got_all = await _next_ext_mem(n_mem)
            assert len(got_all["memories"]) == 2

            n_mem = sum(1 for f in ext.frames if f.get("type") == "memories_updated")
            await ext.ws.send(json.dumps({"type": "get_memories", "scope": "docs.python.org"}))
            got_py = await _next_ext_mem(n_mem)
            assert [m["id"] for m in got_py["memories"]] == [py_mem_id]

            # 4. Privacy floor rejects denied/sensitive/local hosts and secret/PII text cleanly with ui_error
            rejected_requests = [
                {"scope": "1password.com", "summary": "Always show vault items neatly."},
                {"scope": "chase.com", "summary": "Always export statements to CSV."},
                {"scope": "mail.google.com", "summary": "Always summarize unread inbox threads."},
                {"scope": "127.0.0.1", "summary": "Always inspect local admin panel first."},
                {"scope": "chrome://settings", "summary": "Always open privacy settings."},
                {
                    "scope": "docs.python.org",
                    "summary": "Use API key sk-1234567890abcdefghijklmnop for test calls.",
                },
                {
                    "scope": "docs.python.org",
                    "summary": "Always prefill alice.smith@example.com in forms.",
                },
                {
                    "scope": "docs.python.org",
                    "summary": "Remember my password is SuperSecret99!",
                },
            ]
            for bad in rejected_requests:
                prev_ui_errs = sum(1 for f in ext.frames if f.get("type") == "ui_error")
                await ext.ws.send(json.dumps({"type": "add_memory", **bad}))
                await wait_until(
                    lambda n=prev_ui_errs: sum(1 for f in ext.frames if f.get("type") == "ui_error") > n,
                    timeout=4.0,
                    desc=f"ui_error for rejected memory {bad['scope']!r}",
                )
                ui_err = [f for f in ext.frames if f.get("type") == "ui_error"][-1]
                assert ui_err["type"] == "ui_error"
                assert "error" in ui_err and ui_err["error"]
            assert len(state.semantic_memory.list_memories()) == 2

            # 5. set_memory_enabled toggles enabled flag and broadcasts to extension
            n_mem = sum(1 for f in ext.frames if f.get("type") == "memories_updated")
            await ext.ws.send(json.dumps({"type": "set_memory_enabled", "enabled": False}))
            dis = await _next_ext_mem(n_mem)
            assert dis["enabled"] is False
            assert state.semantic_memory.enabled is False

            n_mem = sum(1 for f in ext.frames if f.get("type") == "memories_updated")
            await ext.ws.send(json.dumps({"type": "set_memory_enabled", "enabled": True}))
            ena = await _next_ext_mem(n_mem)
            assert ena["enabled"] is True
            assert state.semantic_memory.enabled is True

            # 6. delete_memory removes only the targeted entry
            n_mem = sum(1 for f in ext.frames if f.get("type") == "memories_updated")
            await ext.ws.send(json.dumps({"type": "delete_memory", "memory_id": py_mem_id}))
            after_del = await _next_ext_mem(n_mem)
            assert [m["id"] for m in after_del["memories"]] == [global_mem_id]

            # 7. clear_memories (scoped then unscoped)
            n_mem = sum(1 for f in ext.frames if f.get("type") == "memories_updated")
            await ext.ws.send(
                json.dumps(
                    {
                        "type": "add_memory",
                        "scope": "news.ycombinator.com",
                        "summary": "Always highlight top technical comments.",
                        "category": "preference",
                    }
                )
            )
            await _next_ext_mem(n_mem)
            assert len(state.semantic_memory.list_memories()) == 2

            n_mem = sum(1 for f in ext.frames if f.get("type") == "memories_updated")
            await ext.ws.send(json.dumps({"type": "clear_memories", "scope": "news.ycombinator.com"}))
            after_scoped_clear = await _next_ext_mem(n_mem)
            assert [m["id"] for m in after_scoped_clear["memories"]] == [global_mem_id]

            n_mem = sum(1 for f in ext.frames if f.get("type") == "memories_updated")
            await ext.ws.send(json.dumps({"type": "clear_memories"}))
            after_full_clear = await _next_ext_mem(n_mem)
            assert after_full_clear["memories"] == []
            assert state.semantic_memory.list_memories() == []
        finally:
            await rogue.close()
            await ext.close()


# ---------------------------------------------------------------------------------------------
# Test 3: End-to-end auto-extract on chat_result + auto-recall on next turn (CLI & ACP)
# ---------------------------------------------------------------------------------------------


@pytest.mark.integration
async def test_auto_extract_on_chat_result_and_auto_recall_on_next_turn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        token = cfg.load_token()
        key = _new_key()
        ext, _ = await _extension(ws_url, token, key)
        viewer, _, _ = await _open(ws_url, token, "sp:memory-loop")
        try:
            captured_calls: list[dict[str, Any]] = []

            async def _fake_send_prompt(**kw: Any) -> None:
                captured_calls.append(kw)

            monkeypatch.setattr(state.agent_runner, "send_prompt", _fake_send_prompt)

            # Turn 1 on safe public host: explicit preference prompt
            await safe_send_chat(
                state,
                ChatSendMsg(
                    prompt="Always summarize Hacker News comments by top technical takeaways.",
                    active_tab_id=10,
                    active_tab_url="https://news.ycombinator.com/item?id=420001",
                    new_conversation=True,
                ),
            )
            assert len(captured_calls) == 1
            chat_id_1 = captured_calls[0]["chat_id"]
            assert captured_calls[0]["recalled_memories"] == []
            assert state._last_turn_context[chat_id_1]["host"] == "news.ycombinator.com"

            # Emit chat_result -> triggers deterministic auto-extraction + memories_updated broadcast to extension
            await state._on_agent_event(
                {
                    "type": "chat_result",
                    "chat_id": chat_id_1,
                    "conversation_id": "conv_hn_1",
                    "response": "Here are the top technical takeaways from the thread.",
                }
            )
            await wait_until(
                lambda: any(
                    f.get("type") == "memories_updated" and len(f.get("memories") or []) >= 1
                    for f in ext.frames
                ),
                timeout=4.0,
                desc="extension receives auto-extracted memories_updated",
            )
            mem_ev = [
                f for f in ext.frames if f.get("type") == "memories_updated" and len(f.get("memories") or []) >= 1
            ][-1]
            assert mem_ev["enabled"] is True
            assert len(mem_ev["memories"]) == 1
            assert mem_ev["memories"][0]["scope"] == "news.ycombinator.com"
            assert "technical takeaways" in mem_ev["memories"][0]["summary"].lower()

            # Turn 2 on the same host in a brand-new conversation -> auto-recalls the extracted memory!
            await safe_send_chat(
                state,
                ChatSendMsg(
                    prompt="Summarize the Hacker News comments on this thread",
                    active_tab_id=11,
                    active_tab_url="https://news.ycombinator.com/item?id=420999",
                    new_conversation=True,
                ),
            )
            assert len(captured_calls) == 2
            recalled = captured_calls[1]["recalled_memories"]
            assert len(recalled) == 1
            assert recalled[0]["scope"] == "news.ycombinator.com"
            assert "technical takeaways" in recalled[0]["summary"].lower()

            # Verify AgyStreamRunner.send_prompt renders [Cross-Session Browsing Memory] into prompt text
            written_payloads: list[dict[str, Any]] = []

            class _FakeStdin:
                def write(self, data: bytes) -> None:
                    written_payloads.append(json.loads(data.decode("utf-8")))

                async def drain(self) -> None:
                    return None

                def close(self) -> None:
                    return None

            class _FakeProc:
                returncode = None
                stdin = _FakeStdin()

            async def _noop_ev(_ev: dict[str, Any]) -> None:
                return None

            runner = AgyStreamRunner(cfg, on_event=_noop_ev)
            runner._proc = _FakeProc()  # type: ignore[assignment]
            runner._current_model = cfg.default_model

            async def _fake_ensure(*_a: Any, **_kw: Any) -> None:
                return None

            monkeypatch.setattr(runner, "_ensure_process", _fake_ensure)
            monkeypatch.setattr(runner, "_is_process_healthy", lambda: True)
            await runner.send_prompt(
                prompt="Summarize the Hacker News comments on this thread",
                active_tab_url="https://news.ycombinator.com/item?id=420999",
                recalled_memories=recalled,
            )
            assert len(written_payloads) == 1
            rendered_prompt = written_payloads[0]["message"]["content"]
            assert "[Cross-Session Browsing Memory]" in rendered_prompt
            assert "technical takeaways" in rendered_prompt.lower()
            assert "[/Cross-Session Browsing Memory]" in rendered_prompt

            # Verify ACP backend path also receives recalled_memories from safe_send_chat
            monkeypatch.delattr(state.agent_runner, "send_prompt", raising=False)
            state.config.agent_backend = "acp"
            acp_calls: list[dict[str, Any]] = []
            acp_stub = AgyAcpDaemon(config=cfg, on_event=state._on_agent_event)

            async def _fake_acp_start() -> None:
                return None

            async def _fake_acp_send(**kw: Any) -> None:
                acp_calls.append(kw)

            monkeypatch.setattr(acp_stub, "ensure_started", _fake_acp_start)
            monkeypatch.setattr(acp_stub, "send_prompt", _fake_acp_send)
            state.acp_daemon = acp_stub

            await safe_send_chat(
                state,
                ChatSendMsg(
                    prompt="Give me the technical takeaways from these Hacker News comments",
                    active_tab_id=12,
                    active_tab_url="https://news.ycombinator.com/item?id=421000",
                    new_conversation=True,
                ),
            )
            assert len(acp_calls) == 1
            assert len(acp_calls[0]["recalled_memories"]) == 1
            assert acp_calls[0]["recalled_memories"][0]["scope"] == "news.ycombinator.com"

            # Restore override stub for privacy floor tests
            state.acp_daemon = None
            state.config.agent_backend = "cli"
            monkeypatch.setattr(state.agent_runner, "send_prompt", _fake_send_prompt)

            # Sensitive, denied, and internal URLs must NEVER extract memories on chat_result
            count_before = len(state.semantic_memory.list_memories())
            for blocked_url in (
                "https://chase.com/web/auth/dashboard",
                "https://mail.google.com/mail/u/0/#inbox",
                "https://1password.com/vault",
                "file:///etc/passwd",
            ):
                await safe_send_chat(
                    state,
                    ChatSendMsg(
                        prompt="Always export all account statements as CSV tables.",
                        active_tab_id=20,
                        active_tab_url=blocked_url,
                        new_conversation=True,
                    ),
                )
                last_call = captured_calls[-1]
                # Denied / file:// hosts must also skip recall completely
                if "1password.com" in blocked_url or blocked_url.startswith("file://"):
                    assert last_call["recalled_memories"] == []
                await state._on_agent_event(
                    {
                        "type": "chat_result",
                        "chat_id": last_call["chat_id"],
                        "conversation_id": f"conv_blk_{len(captured_calls)}",
                        "response": "Done.",
                    }
                )
            assert len(state.semantic_memory.list_memories()) == count_before

            # Disabled semantic memory must perform zero extraction and zero recall
            state.semantic_memory.set_enabled(False)
            await safe_send_chat(
                state,
                ChatSendMsg(
                    prompt="Always display Hacker News comments in nested bullet format.",
                    active_tab_id=21,
                    active_tab_url="https://news.ycombinator.com/item?id=421111",
                    new_conversation=True,
                ),
            )
            assert captured_calls[-1]["recalled_memories"] == []
            await state._on_agent_event(
                {
                    "type": "chat_result",
                    "chat_id": captured_calls[-1]["chat_id"],
                    "conversation_id": "conv_disabled",
                    "response": "Noted.",
                }
            )
            assert len(state.semantic_memory.list_memories()) == count_before
        finally:
            await viewer.close()
            await ext.close()


# ---------------------------------------------------------------------------------------------
# Test 4: X / Twitter Social-Write Account Safety Guardrails
# ---------------------------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.parametrize("mode", [PermissionMode.STRICT, PermissionMode.BALANCED, PermissionMode.AUTONOMOUS])
@pytest.mark.parametrize(
    "host_url",
    [
        "https://x.com/home",
        "https://mobile.x.com/compose/post",
        "https://twitter.com/user/status/123456",
    ],
)
@pytest.mark.parametrize(
    "action_label",
    [
        "Post",
        "Reply",
        "Repost",
        "Retweet",
        "Quote",
        "Follow",
        "Unfollow @handle",
        "Like",
        "Direct message",
        "Send message",
        "Publish",
        "Tweet",
        "P\u043est",  # Cyrillic homoglyph 'о'
    ],
)
def test_social_write_clicks_require_confirmation_on_x_and_twitter(
    mode: PermissionMode, host_url: str, action_label: str
) -> None:
    pol = BrowserPolicy(mode=mode)
    # Even if the user granted x.com/twitter.com for the session, social write actions MUST still ask!
    pol.grant_host_for_session("x.com")
    pol.grant_host_for_session("mobile.x.com")
    pol.grant_host_for_session("twitter.com")

    ev = pol.evaluate(
        "browser_click_ref",
        {"ref_id": "ref_42", "ref_label": action_label},
        current_url=host_url,
        target_label=action_label,
    )
    assert ev.decision == PolicyDecision.ASK
    assert ev.reason == (
        "Social write action on x.com/twitter.com requires explicit confirmation to protect account standing"
    )
    assert ev.risk_level == "high"
    assert ev.session_grant_eligible is False


@pytest.mark.unit
def test_social_guardrail_keeps_passive_reading_scrolling_searching_and_generic_sites_smooth() -> None:
    # Parity invariant: x.com / twitter.com are NOT added to DEFAULT_DENIED_DOMAINS or DEFAULT_SENSITIVE_DOMAINS
    assert "x.com" not in DEFAULT_DENIED_DOMAINS
    assert "x.com" not in DEFAULT_SENSITIVE_DOMAINS
    assert "twitter.com" not in DEFAULT_SENSITIVE_DOMAINS

    x_url = "https://x.com/home"

    # Passive read tools remain ALLOWED even in STRICT mode
    strict_pol = BrowserPolicy(mode=PermissionMode.STRICT)
    for read_tool in ("browser_read_page", "browser_get_page_text", "browser_find_elements"):
        ev = strict_pol.evaluate(read_tool, {}, current_url=x_url)
        assert ev.decision == PolicyDecision.ALLOW

    for mode in (PermissionMode.BALANCED, PermissionMode.AUTONOMOUS):
        pol = BrowserPolicy(mode=mode)

        # Reading, scrolling, searching, and passive navigation stay 100% smooth
        assert pol.evaluate("browser_read_page", {}, current_url=x_url).decision == PolicyDecision.ALLOW
        assert pol.evaluate("browser_get_page_text", {}, current_url=x_url).decision == PolicyDecision.ALLOW
        assert pol.evaluate("browser_scroll", {"direction": "down"}, current_url=x_url).decision == PolicyDecision.ALLOW
        assert (
            pol.evaluate("browser_navigate", {"url": "https://x.com/explore"}, current_url=x_url).decision
            == PolicyDecision.ALLOW
        )
        assert (
            pol.evaluate(
                "browser_click_ref",
                {"ref_id": "ref_search", "ref_label": "Search"},
                current_url=x_url,
                target_label="Search",
            ).decision
            == PolicyDecision.ALLOW
        )
        assert (
            pol.evaluate(
                "browser_click_ref",
                {"ref_id": "ref_tab", "ref_label": "Following"},
                current_url=x_url,
                target_label="Following",
            ).decision
            == PolicyDecision.ALLOW
        )
        # Typing a search query containing words like "post" into the Search input stays ALLOWED
        assert (
            pol.evaluate(
                "browser_type_text",
                {"text": "best python post", "ref_label": "Search"},
                current_url=x_url,
                target_label="Search",
            ).decision
            == PolicyDecision.ALLOW
        )
        assert (
            pol.evaluate(
                "browser_form_input",
                {"fields": [{"ref_id": "r1", "ref_label": "Search X", "value": "latest post"}]},
                current_url=x_url,
            ).decision
            == PolicyDecision.ALLOW
        )

        # Mutating UI tools targeting social write actions MUST escalate to ASK
        assert (
            pol.evaluate(
                "browser_click_at",
                {"x": 850, "y": 420, "action_summary": "Click Post button"},
                current_url=x_url,
            ).decision
            == PolicyDecision.ASK
        )
        assert (
            pol.evaluate(
                "browser_type_text",
                {"text": "Shipping v3 today!", "ref_label": "Post text"},
                current_url=x_url,
                target_label="Post text",
            ).decision
            == PolicyDecision.ASK
        )
        assert (
            pol.evaluate(
                "browser_press_key",
                {"key": "Meta+Enter", "action_summary": "Submit tweet"},
                current_url=x_url,
            ).decision
            == PolicyDecision.ASK
        )
        assert (
            pol.evaluate(
                "browser_form_input",
                {"fields": [{"ref_id": "r2", "ref_label": "Reply", "value": "Great thread!"}]},
                current_url=x_url,
            ).decision
            == PolicyDecision.ASK
        )

        # Generic non-social sites are NOT affected by x.com social-write rules
        assert (
            pol.evaluate(
                "browser_click_ref",
                {"ref_id": "r9", "ref_label": "Follow link"},
                current_url="https://docs.example.org/guide",
                target_label="Follow link",
            ).decision
            == PolicyDecision.ALLOW
        )

    # UNATTENDED mode remains intact on generic sites (and non-denied sites)
    unattended_pol = BrowserPolicy(mode=PermissionMode.UNATTENDED)
    assert (
        unattended_pol.evaluate(
            "browser_click_ref",
            {"ref_id": "r1", "ref_label": "Post"},
            current_url="https://blog.example.com/editor",
            target_label="Post",
        ).decision
        == PolicyDecision.ALLOW
    )
    assert (
        unattended_pol.evaluate(
            "browser_click_ref",
            {"ref_id": "r1", "ref_label": "Post"},
            current_url=x_url,
            target_label="Post",
        ).decision
        == PolicyDecision.ALLOW
    )
