"""Hub WebSocket regressions for chat identity (C1, C3) and the chat_record push (C7).

A real Hub runs on a free loopback port with a private config/runtime dir. Only the agy process is
replaced: `send_prompt` records what the Hub asked for and replays chat_started / chat_init /
chat_result through the Hub's own event recorder, exactly like the stream reader does.
"""

from __future__ import annotations

import asyncio
import itertools
import json
import secrets
from pathlib import Path
from typing import Any

import pytest
import uvicorn
import websockets

from hub.config import HubConfig
from hub.security import compute_hmac_proof
from hub.server import create_app
from tests._helpers import free_port

VALID_EXT_ID = "abcdefghijklmnopabcdefghijklmnop"
VALID_ORIGIN = f"chrome-extension://{VALID_EXT_ID}"
pytestmark = pytest.mark.integration


@pytest.fixture
async def hub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    cfg = HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        allowed_extension_ids=(VALID_EXT_ID,),
        allow_unpacked_extension_origin=False,
        agy_binary="nonexistent-test-agy-binary",
    )
    monkeypatch.setenv("AGY_CHROME_CONFIG_DIR", str(cfg.config_dir))
    monkeypatch.setenv("AGY_CHROME_RUNTIME_DIR", str(cfg.runtime_dir))
    monkeypatch.setenv("AGY_CHROME_SOCKET", str(cfg.socket_path))
    app, state = create_app(cfg)

    sent: list[dict[str, Any]] = []
    conv_numbers = itertools.count(1)

    async def fake_send_prompt(**kw: Any) -> None:
        sent.append(kw)
        conv = kw.get("resume_conversation_id") or f"conv-{next(conv_numbers)}"
        meta = {"turn_id": kw["turn_id"], "chat_id": kw["chat_id"]}
        await state._on_agent_event({"type": "chat_started", **meta})
        await state._on_agent_event({"type": "chat_init", "conversation_id": conv, **meta})
        await state._on_agent_event(
            {"type": "chat_result", "response": f"answer {len(sent)}", "conversation_id": conv, **meta}
        )

    monkeypatch.setattr(state.agent_runner, "send_prompt", fake_send_prompt)
    server = uvicorn.Server(uvicorn.Config(app, host=cfg.host, port=cfg.port, log_level="warning"))
    task = asyncio.create_task(server.serve())
    for _ in range(100):
        if server.started:
            break
        await asyncio.sleep(0.05)
    assert server.started
    yield cfg, state, sent
    server.should_exit = True
    await task


async def _connect(cfg: HubConfig):
    ws = await websockets.connect(f"ws://{cfg.host}:{cfg.port}/ws/extension", origin=VALID_ORIGIN)
    challenge = json.loads(await ws.recv())
    client_id = "bg:test-chat-identity"
    await ws.send(
        json.dumps(
            {
                "type": "auth_response",
                "nonce": challenge["nonce"],
                "client_nonce": secrets.token_hex(24),
                "client_id": client_id,
                "proof": compute_hmac_proof(cfg.load_token(), challenge["nonce"], client_id),
                "control_claim": secrets.token_hex(32),
            }
        )
    )
    while json.loads(await asyncio.wait_for(ws.recv(), 5))["type"] != "history_updated":
        pass
    return ws


async def _send(ws, payload: dict[str, Any], until: tuple[str, ...] = ("chat_result", "chat_error")) -> list[dict]:
    await ws.send(json.dumps(payload))
    got: list[dict] = []
    while True:
        msg = json.loads(await asyncio.wait_for(ws.recv(), 5))
        got.append(msg)
        if msg.get("type") in until:
            return got


def _chat_send(prompt: str, **extra: Any) -> dict[str, Any]:
    return {"type": "chat_send", "prompt": prompt, "display_prompt": prompt, **extra}


def _users(state, chat_id: str) -> list[str]:
    rec = state.chat_store.get_chat(chat_id)
    assert rec is not None, chat_id
    return [m["text"] for m in rec["messages"] if m["role"] == "user"]


async def test_edit_changes_only_the_chat_the_panel_shows_and_bad_targets_are_refused(hub) -> None:
    cfg, state, sent = hub
    ws = await _connect(cfg)

    got = await _send(ws, _chat_send("A-msg-1", new_conversation=True))
    chat_a = next(m["chat_id"] for m in got if m["type"] == "chat_started")
    records = [m["chat"] for m in got if m["type"] == "chat_record"]
    # C7: the new chat is pushed in full, then again with its agy conversation and the stored answer
    assert records[0]["id"] == chat_a and [m["text"] for m in records[0]["messages"]] == ["A-msg-1"]
    assert records[-1]["conversationId"] == "conv-1"
    assert [m["text"] for m in records[-1]["messages"]] == ["A-msg-1", "answer 1"]

    await _send(ws, _chat_send("A-msg-2", chat_id=chat_a, resume_conversation_id="conv-1"))
    got = await _send(ws, _chat_send("B-msg-1", new_conversation=True))
    chat_b = next(m["chat_id"] for m in got if m["type"] == "chat_started")
    await _send(ws, _chat_send("B-msg-2", chat_id=chat_b, resume_conversation_id="conv-2"))
    assert sent[-1]["resume_conversation_id"] == "conv-2" and sent[-1]["new_conversation"] is False

    # The Hub's global active chat becomes A (as after a Hub restart / reconnect) ...
    await _send(ws, {"type": "load_chat", "chatId": chat_a}, until=("chat_loaded",))
    assert state.chat_store.active_chat_id == chat_a
    calls_before = len(sent)

    # ... an edit that does not say which chat it is for is refused, nothing is cut
    got = await _send(ws, _chat_send("EDIT-WITHOUT-CHAT", edit_user_index=1))
    assert got[-1]["type"] == "chat_error" and got[-1]["rejected"] == "chat_id_required"
    got = await _send(ws, _chat_send("EDIT-BAD-INDEX", chat_id=chat_a, edit_user_index=9))
    assert got[-1]["rejected"] == "edit_index_invalid"
    got = await _send(ws, _chat_send("EDIT-MISSING-CHAT", chat_id="chat_does_not_exist", edit_user_index=0))
    assert got[-1]["rejected"] == "chat_not_found"
    assert len(sent) == calls_before, "a refused send must not reach agy"
    assert _users(state, chat_a) == ["A-msg-1", "A-msg-2"]
    assert _users(state, chat_b) == ["B-msg-1", "B-msg-2"]

    # The panel shows B and edits B's 2nd message: only B changes, in a fresh agy conversation
    got = await _send(ws, _chat_send("B-msg-2-EDITED", chat_id=chat_b, edit_user_index=1))
    assert got[-1]["type"] == "chat_result"
    assert _users(state, chat_b) == ["B-msg-1", "B-msg-2-EDITED"]
    assert _users(state, chat_a) == ["A-msg-1", "A-msg-2"]
    assert sent[-1]["new_conversation"] is True and sent[-1]["resume_conversation_id"] is None
    assert "B-msg-1" in sent[-1]["prompt"] and "A-msg-1" not in sent[-1]["prompt"]
    edited = state.chat_store.get_chat(chat_b)
    assert edited["pastConversationIds"] == ["conv-2"] and edited["conversationId"] == "conv-3"

    await state.chat_store.aflush()
    on_disk = json.loads((cfg.runtime_dir / "chats.json").read_text(encoding="utf-8"))
    disk_a = next(c for c in on_disk["chats"] if c["id"] == chat_a)
    assert [m["text"] for m in disk_a["messages"] if m["role"] == "user"] == ["A-msg-1", "A-msg-2"]
    await ws.close()


async def test_typing_into_a_chat_deleted_elsewhere_is_refused_and_does_not_resurrect_it(hub) -> None:
    cfg, state, sent = hub
    ws = await _connect(cfg)
    got = await _send(ws, _chat_send("doomed chat", new_conversation=True))
    chat_x = next(m["chat_id"] for m in got if m["type"] == "chat_started")
    conv_x = state.chat_store.get_chat(chat_x)["conversationId"]
    await _send(ws, {"type": "delete_chat", "chatId": chat_x}, until=("history_updated",))
    calls_before = len(sent)

    # The other window still shows the deleted chat (by id) or only knows its conversation
    got = await _send(ws, _chat_send("typed in window 2", chat_id=chat_x, resume_conversation_id=conv_x))
    assert got[-1]["type"] == "chat_error" and got[-1]["rejected"] == "chat_not_found"
    got = await _send(ws, _chat_send("typed in window 2", resume_conversation_id=conv_x))
    assert got[-1]["rejected"] == "conversation_deleted"
    assert len(sent) == calls_before
    assert state.chat_store.list_summaries() == []
    assert conv_x in state.chat_store.deleted_conversation_ids

    # A panel on an empty new-chat view (no chat id, no conversation) starts a brand-new chat
    got = await _send(ws, _chat_send("a new start"))
    assert got[-1]["type"] == "chat_result"
    summaries = state.chat_store.list_summaries()
    assert len(summaries) == 1 and summaries[0]["conversationId"] != conv_x
    await ws.close()


async def test_follow_up_in_a_chat_without_agy_conversation_continues_it_with_a_recap(hub) -> None:
    cfg, state, sent = hub
    ws = await _connect(cfg)
    got = await _send(ws, _chat_send("first question", new_conversation=True))
    chat_id = next(m["chat_id"] for m in got if m["type"] == "chat_started")
    # e.g. a chat whose agy conversation was lost (edit whose turn failed before agy answered)
    state.chat_store._set_conversation_id(state.chat_store.get_chat(chat_id), None)

    got = await _send(ws, _chat_send("follow-up", chat_id=chat_id))
    assert got[-1]["type"] == "chat_result"
    assert len(state.chat_store.list_summaries()) == 1, "the follow-up must not fork a new chat"
    assert _users(state, chat_id) == ["first question", "follow-up"]
    assert sent[-1]["new_conversation"] is True
    assert "[Earlier conversation in this chat:]" in sent[-1]["prompt"] and "first question" in sent[-1]["prompt"]
    await ws.close()


async def test_agy_start_failure_reports_the_created_chat_so_the_retry_continues_it(hub) -> None:
    cfg, state, sent = hub
    real_fake = state.agent_runner.send_prompt
    calls = {"n": 0}

    async def failing_once(**kw: Any) -> None:
        calls["n"] += 1
        if calls["n"] == 1:
            sent.append(kw)
            raise RuntimeError("agy could not start")
        await real_fake(**kw)

    state.agent_runner.send_prompt = failing_once
    ws = await _connect(cfg)
    got = await _send(ws, _chat_send("first try", new_conversation=True))
    err = got[-1]
    # The extension adopts this chat id (no chat_started came), so the retry lands in the same chat
    assert err["type"] == "chat_error" and err.get("chat_id") and not err.get("rejected")
    assert any(m["type"] == "chat_record" and m["chat"]["id"] == err["chat_id"] for m in got)

    got = await _send(ws, _chat_send("second try", chat_id=err["chat_id"]))
    assert got[-1]["type"] == "chat_result"
    assert len(state.chat_store.list_summaries()) == 1
    assert _users(state, err["chat_id"]) == ["first try", "second try"]
    await ws.close()
