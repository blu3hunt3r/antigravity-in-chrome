"""Tests for durable Hub ChatStore (0600 JSON + agy brain backfill + deletion persistence)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from hub.chat_store import ChatStore

pytestmark = pytest.mark.unit


def test_chat_store_records_persists_reloads_and_deletes(tmp_path: Path) -> None:
    store = ChatStore(runtime_dir=tmp_path)
    rec = store.record_user_message(
        prompt="Expanded prompt",
        display_prompt="Check SENSEX chart on TradingView",
        active_tab_url="https://www.tradingview.com/chart/",
        new_conversation=True,
    )
    assert rec["host"] == "tradingview.com"
    assert rec["title"].startswith("Check SENSEX chart")

    store.bind_conversation_id("conv-abc-123")
    store.record_tool_step(
        {"tool_name": "browser_take_screenshot", "state": "DONE", "step_index": 1, "duration_seconds": 0.4}
    )
    assert store.record_assistant_result("## Support Levels\nKey support at 80,000.", conversation_id="conv-abc-123")

    # File exists on disk with 0600 permissions
    assert store.store_path.exists()
    assert (store.store_path.stat().st_mode & 0o777) == 0o600

    # Reload from disk into a brand new ChatStore instance (simulates Hub / Chrome restart)
    reloaded = ChatStore(runtime_dir=tmp_path)
    summaries = reloaded.list_summaries()
    assert len(summaries) == 1
    assert summaries[0]["id"] == rec["id"]
    assert summaries[0]["conversationId"] == "conv-abc-123"
    assert summaries[0]["messageCount"] == 2

    loaded = reloaded.load_chat(rec["id"])
    assert loaded is not None
    assert loaded["messages"][0]["text"] == "Check SENSEX chart on TradingView"
    assert "Support Levels" in loaded["messages"][1]["text"]
    assert len(loaded["messages"][1]["steps"]) == 1

    # Delete removes chat and records deleted conversationId
    assert reloaded.delete_chat(rec["id"]) is True
    assert reloaded.list_summaries() == []
    assert "conv-abc-123" in reloaded.deleted_conversation_ids


def test_chat_store_imports_side_panel_brain_transcripts_and_ignores_workspace_chats(tmp_path: Path) -> None:
    brain_dir = tmp_path / "brain"

    # 1. A Side Panel conversation (should be imported with clean prompt & reply)
    sp_logs = brain_dir / "11111111-2222-3333-4444-555555555555" / ".system_generated" / "logs"
    sp_logs.mkdir(parents=True)
    sp_lines = [
        {
            "step_index": 0,
            "type": "USER_INPUT",
            "created_at": "2026-11-23T08:00:00Z",
            "content": (
                "<USER_REQUEST>\n[Chrome Side Panel Session Context]\n"
                "Active Tab URL: https://x.com/home\n"
                "Use the antigravity-chrome MCP tools...\n\n"
                "User request:\n"
                "Summarize GLM-5.4 benchmarks\n</USER_REQUEST>\n"
                "<ADDITIONAL_METADATA>The current local time is: 2026-11-23</ADDITIONAL_METADATA>"
            ),
        },
        {
            "step_index": 1,
            "type": "PLANNER_RESPONSE",
            "created_at": "2026-11-23T08:00:05Z",
            "tool_calls": [{"name": "browser_get_page_text", "arguments": {"tab_id": 1}}],
        },
        {
            "step_index": 2,
            "type": "PLANNER_RESPONSE",
            "created_at": "2026-11-23T08:00:12Z",
            "content": "GLM-5.4 scores 78.2% on SWE-bench Verified.",
        },
    ]
    (sp_logs / "transcript.jsonl").write_text("\n".join(json.dumps(x) for x in sp_lines), encoding="utf-8")

    # 2. A regular CLI workspace chat (must NOT be imported into Chrome Side Panel history)
    cli_logs = brain_dir / "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" / ".system_generated" / "logs"
    cli_logs.mkdir(parents=True)
    (cli_logs / "transcript.jsonl").write_text(
        json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "<USER_REQUEST>refactor tests</USER_REQUEST>"})
        + "\n",
        encoding="utf-8",
    )

    store = ChatStore(runtime_dir=tmp_path / "run", auto_import_brain=True, brain_dir=brain_dir)
    summaries = store.list_summaries()
    assert len(summaries) == 1
    assert summaries[0]["title"] == "Summarize GLM-5.4 benchmarks"
    assert summaries[0]["host"] == "x.com"
    assert summaries[0]["conversationId"] == "11111111-2222-3333-4444-555555555555"

    loaded = store.load_chat(summaries[0]["id"])
    assert loaded is not None
    assert loaded["messages"][0]["text"] == "Summarize GLM-5.4 benchmarks"
    assert "78.2%" in loaded["messages"][1]["text"]

    # Deleting prevents re-import on subsequent restarts!
    assert store.delete_chat(summaries[0]["id"]) is True
    store2 = ChatStore(runtime_dir=tmp_path / "run", auto_import_brain=True, brain_dir=brain_dir)
    assert store2.list_summaries() == []


def test_chat_store_rewind_before_user_index_edits_in_place(tmp_path: Path) -> None:
    # Updated for C1: follow-ups and edits now name their chat (chat_id). The old version of this
    # test relied on the Hub appending to / rewinding its global active chat, which is exactly how
    # an Edit cut down a different chat than the one on screen.
    store = ChatStore(runtime_dir=tmp_path / "run")
    rec = store.record_user_message(prompt="First question", active_tab_url="https://x.com")
    chat_id = rec["id"]
    store.record_assistant_result("First answer", conversation_id="conv-1")
    store.record_user_message(prompt="Second question", active_tab_url="https://x.com", chat_id=chat_id)
    store.record_assistant_result("Second answer", conversation_id="conv-1")

    # Edit user message #1 ("Second question") -> keeps turn 0, erases turn 1, returns prior context
    prior = store.rewind_before_user_index(1, chat_id=chat_id)
    assert "First question" in prior and "First answer" in prior
    assert "Second answer" not in prior
    rec2 = store.record_user_message(
        prompt="Second question edited",
        active_tab_url="https://x.com",
        update_title_if_empty_msgs=True,
        chat_id=chat_id,
    )
    assert rec2["id"] == chat_id
    assert len(rec2["messages"]) == 3
    assert rec2["messages"][-1]["text"] == "Second question edited"
    assert rec2["conversationId"] is None
    # C2: the edited-away agy conversation stays linked to the chat
    assert rec2["pastConversationIds"] == ["conv-1"]

    # Edit user message #0 -> rewinds whole chat in place and updates chat title
    prior0 = store.rewind_before_user_index(0, chat_id=chat_id)
    assert prior0 == ""
    rec0 = store.record_user_message(
        prompt="Brand new first question",
        active_tab_url="https://x.com",
        update_title_if_empty_msgs=True,
        chat_id=chat_id,
    )
    assert rec0["id"] == chat_id
    assert rec0["title"] == "Brand new first question"
    assert len(rec0["messages"]) == 1


# --- W1_CHAT_A regressions: C1 (edit targets), C2 (edit lineage vs brain import), C3 (no resurrection),
# --- C7 (change outbox pushed to the extension), L7 (chats.json writes off the event loop) ---


def _two_turn_chat(store: ChatStore, label: str, conv: str) -> str:
    rec = store.record_user_message(prompt=f"{label}-msg-1", new_conversation=True)
    store.record_assistant_result(f"{label}-answer-1", conversation_id=conv)
    store.record_user_message(prompt=f"{label}-msg-2", chat_id=rec["id"])
    store.record_assistant_result(f"{label}-answer-2", conversation_id=conv)
    return str(rec["id"])


def _user_texts(store: ChatStore, chat_id: str) -> list[str]:
    rec = store.get_chat(chat_id)
    assert rec is not None
    return [m["text"] for m in rec["messages"] if m["role"] == "user"]


def test_c1_edit_needs_the_shown_chat_and_never_cuts_the_hub_active_chat(tmp_path: Path) -> None:
    store = ChatStore(runtime_dir=tmp_path / "run")
    chat_a = _two_turn_chat(store, "A", "conv-a")
    chat_b = _two_turn_chat(store, "B", "conv-b")
    store.load_chat(chat_a)  # Hub-global active chat = A, while the Side Panel shows B

    # An edit without a chat id, or for a chat / message that does not exist, is refused
    assert store.resolve_send_target(chat_id=None, edit_user_index=1) == (None, "chat_id_required")
    assert store.resolve_send_target(chat_id="chat_missing", edit_user_index=1) == (None, "chat_not_found")
    assert store.resolve_send_target(chat_id=chat_b, edit_user_index=7) == (None, "edit_index_invalid")
    assert store.rewind_before_user_index(1, chat_id=None) is None
    assert store.rewind_before_user_index(7, chat_id=chat_b) is None
    assert _user_texts(store, chat_a) == ["A-msg-1", "A-msg-2"]
    assert _user_texts(store, chat_b) == ["B-msg-1", "B-msg-2"]

    target, rejected = store.resolve_send_target(chat_id=chat_b, edit_user_index=1)
    assert rejected is None and target is not None and target["id"] == chat_b
    recap = store.rewind_before_user_index(1, chat_id=chat_b)
    assert recap is not None and "B-msg-1" in recap and "B-answer-2" not in recap
    store.record_user_message(prompt="B-msg-2-EDITED", chat_id=chat_b, update_title_if_empty_msgs=True)

    assert _user_texts(store, chat_b) == ["B-msg-1", "B-msg-2-EDITED"]
    assert _user_texts(store, chat_a) == ["A-msg-1", "A-msg-2"], "edit of B must never touch chat A"
    reloaded = ChatStore(runtime_dir=tmp_path / "run")
    assert _user_texts(reloaded, chat_a) == ["A-msg-1", "A-msg-2"]


def test_c1_c3_sends_follow_the_named_chat_not_the_hub_active_chat(tmp_path: Path) -> None:
    store = ChatStore(runtime_dir=tmp_path / "run")
    chat_a = _two_turn_chat(store, "A", "conv-a")
    chat_b = _two_turn_chat(store, "B", "conv-b")
    store.load_chat(chat_a)

    # A panel showing an empty new-chat view (no chat id, no conversation) starts a new chat
    fresh = store.record_user_message(prompt="fresh question")
    assert fresh["id"] not in (chat_a, chat_b)
    assert _user_texts(store, chat_a) == ["A-msg-1", "A-msg-2"]

    # The chat id wins over a stale resume hint that belongs to another chat
    rec = store.record_user_message(prompt="B-msg-3", chat_id=chat_b, resume_conversation_id="conv-a")
    assert rec["id"] == chat_b
    # Without a chat id, the resume hint finds the owning chat (older panels)
    rec2 = store.record_user_message(prompt="A-msg-3", resume_conversation_id="conv-a")
    assert rec2["id"] == chat_a


def test_c3_sends_to_a_deleted_chat_or_conversation_are_refused_and_never_resurrect(tmp_path: Path) -> None:
    store = ChatStore(runtime_dir=tmp_path / "run")
    chat_x = _two_turn_chat(store, "X", "conv-fake-002")
    assert store.delete_chat(chat_x) is True

    assert store.resolve_send_target(chat_id=chat_x) == (None, "chat_not_found")
    assert store.resolve_send_target(chat_id=None, resume_conversation_id="conv-fake-002") == (
        None,
        "conversation_deleted",
    )
    # Even a direct record call can no longer bind a new chat to the deleted agy conversation
    rec = store.record_user_message(prompt="typed in the other window", resume_conversation_id="conv-fake-002")
    assert rec["conversationId"] is None
    assert all(s["conversationId"] != "conv-fake-002" for s in store.list_summaries())
    assert "conv-fake-002" in store.deleted_conversation_ids


def _write_brain_conversation(brain_dir: Path, conv_id: str, turns: list[tuple[str, str]]) -> None:
    logs = brain_dir / conv_id / ".system_generated" / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    lines = []
    for idx, (user_text, answer) in enumerate(turns):
        lines.append(
            {
                "step_index": idx * 2,
                "type": "USER_INPUT",
                "created_at": f"2026-11-23T08:0{idx}:00Z",
                "content": (
                    "<USER_REQUEST>\n[Chrome Side Panel Session Context]\n"
                    "Active Tab URL: https://example.com/\n[/Chrome Side Panel Session Context]\n\n"
                    f"User request:\n{user_text}\n</USER_REQUEST>"
                ),
            }
        )
        lines.append(
            {
                "step_index": idx * 2 + 1,
                "type": "PLANNER_RESPONSE",
                "created_at": f"2026-11-23T08:0{idx}:05Z",
                "content": answer,
            }
        )
    (logs / "transcript.jsonl").write_text("\n".join(json.dumps(x) for x in lines), encoding="utf-8")


def test_c2_edit_leaves_no_duplicate_after_restart_and_delete_tombstones_edited_away_conversations(
    tmp_path: Path,
) -> None:
    brain_dir = tmp_path / "fake_home" / ".gemini" / "antigravity-cli" / "brain"
    run_dir = tmp_path / "run"
    store = ChatStore(runtime_dir=run_dir, auto_import_brain=True, brain_dir=brain_dir)

    chat = store.record_user_message(prompt="Turn one", new_conversation=True)
    store.bind_conversation_id("fake-conv-1")
    store.record_assistant_result("Answer one", conversation_id="fake-conv-1")
    store.record_user_message(prompt="EDITED-AWAY-SECRET-PROMPT", chat_id=chat["id"])
    store.record_assistant_result("Answer to the edited-away prompt", conversation_id="fake-conv-1")
    # What agy wrote into its brain for the first conversation (includes the edited-away turn)
    _write_brain_conversation(
        brain_dir,
        "fake-conv-1",
        [("Turn one", "Answer one"), ("EDITED-AWAY-SECRET-PROMPT", "Answer to the edited-away prompt")],
    )

    # Edit turn 2: the chat moves to a new agy conversation (fake-conv-2)
    assert store.rewind_before_user_index(1, chat_id=chat["id"]) is not None
    store.record_user_message(prompt="Edited turn two", chat_id=chat["id"], update_title_if_empty_msgs=True)
    store.bind_conversation_id("fake-conv-2")
    store.record_assistant_result("Answer two", conversation_id="fake-conv-2")
    _write_brain_conversation(brain_dir, "fake-conv-2", [("Edited turn two", "Answer two")])

    # Hub restart with the brain import: still exactly one chat, edited-away text never comes back
    restarted = ChatStore(runtime_dir=run_dir, auto_import_brain=True, brain_dir=brain_dir)
    summaries = restarted.list_summaries()
    assert len(summaries) == 1, summaries
    assert summaries[0]["conversationId"] == "fake-conv-2"
    assert "EDITED-AWAY-SECRET-PROMPT" not in restarted.store_path.read_text(encoding="utf-8")
    assert restarted.get_chat(chat["id"])["pastConversationIds"] == ["fake-conv-1"]

    # Deleting the chat tombstones the current AND the edited-away conversation
    assert restarted.delete_chat(chat["id"]) is True
    assert {"fake-conv-1", "fake-conv-2"} <= restarted.deleted_conversation_ids
    again = ChatStore(runtime_dir=run_dir, auto_import_brain=True, brain_dir=brain_dir)
    assert again.list_summaries() == []
    assert "EDITED-AWAY-SECRET-PROMPT" not in again.store_path.read_text(encoding="utf-8")


def test_c2_lineage_is_capped_and_aged_out_chats_keep_edited_away_conversations_buried(tmp_path: Path) -> None:
    from hub import chat_store as chat_store_mod

    store = ChatStore(runtime_dir=tmp_path / "run")
    rec = store.record_user_message(prompt="q", new_conversation=True)
    for i in range(chat_store_mod.MAX_PAST_CONVERSATION_IDS + 3):
        assert store._set_conversation_id(rec, f"conv-{i}") is True
    past = rec["pastConversationIds"]
    assert len(past) == chat_store_mod.MAX_PAST_CONVERSATION_IDS
    assert "conv-0" not in past and "conv-0" in store.deleted_conversation_ids

    # The oldest chat ages out of MAX_CHATS: its edited-away conversations are tombstoned
    rec["updatedAt"] = 1
    store._save()
    for i in range(chat_store_mod.MAX_CHATS):
        store.record_user_message(prompt=f"filler {i}", new_conversation=True)
    assert store.get_chat(rec["id"]) is None
    assert set(past) <= store.deleted_conversation_ids


def test_c7_changed_chats_are_reported_once_with_the_stored_paused_and_streamed_text(tmp_path: Path) -> None:
    store = ChatStore(runtime_dir=tmp_path / "run")
    rec = store.record_user_message(prompt="Hello", new_conversation=True)
    pushed = store.pop_changed_records()
    assert [c["id"] for c in pushed] == [rec["id"]]
    assert store.pop_changed_records() == []

    store.bind_conversation_id("conv-7")
    assert store.pop_changed_records()[0]["conversationId"] == "conv-7"

    # Streamed text with an empty final response is stored, and pushed exactly as stored
    store.record_delta("Streamed only")
    assert store.record_assistant_result("", conversation_id="conv-7") is True
    pushed = store.pop_changed_records()
    assert pushed[0]["messages"][-1]["text"] == "Streamed only"

    # A paused (canceled) partial reply is pushed with the same "(Paused)" text chats.json keeps
    store.record_user_message(prompt="Second", chat_id=rec["id"])
    store.pop_changed_records()
    store.record_delta("Partial streamed analysis before pause.")
    assert store.record_canceled_partial() is True
    pushed = store.pop_changed_records()
    on_disk = json.loads(store.store_path.read_text(encoding="utf-8"))["chats"][0]["messages"]
    assert pushed[0]["messages"] == on_disk
    assert on_disk[-1]["text"].endswith("_(Paused)_")

    # Pushed records are copies; a deleted chat is no longer reported
    pushed[0]["messages"].clear()
    assert store.get_chat(rec["id"])["messages"]
    store.record_user_message(prompt="Third", chat_id=rec["id"])
    store.delete_chat(rec["id"])
    assert store.pop_changed_records() == []


async def test_l7_saves_run_in_a_worker_thread_and_coalesce_bursts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio
    import threading
    import time as _time

    from hub import chat_store as chat_store_mod

    store = ChatStore(runtime_dir=tmp_path / "run")
    # Disable the 5s mirror debounce here so this test exercises immediate worker-thread
    # coalescing without blocking the event loop (debounced flush is covered in test_audit_vnext_hub.py).
    store._json_mirror_debounce_s = 0.0
    real_write = chat_store_mod.write_private_text
    write_threads: list[int] = []

    def slow_write(path: Path, content: str) -> None:
        write_threads.append(threading.get_ident())
        _time.sleep(0.15)  # a slow disk: fsync + replace
        real_write(path, content)

    monkeypatch.setattr(chat_store_mod, "write_private_text", slow_write)
    loop_thread = threading.get_ident()

    started = _time.perf_counter()
    rec = store.record_user_message(prompt="Turn 1", new_conversation=True)
    store.bind_conversation_id("conv-l7")
    store.record_assistant_result("Answer 1", conversation_id="conv-l7")
    for i in range(10):
        store.record_user_message(prompt=f"Burst {i}", chat_id=rec["id"])
    elapsed = _time.perf_counter() - started
    assert elapsed < 0.1, f"saves blocked the event loop for {elapsed:.3f}s"

    # The writer starts; while its slow write runs, the loop still answers within a few ms
    await asyncio.sleep(0.02)
    assert write_threads, "the background writer did not start"
    t0 = _time.perf_counter()
    await asyncio.sleep(0.01)
    assert _time.perf_counter() - t0 < 0.1, "the chats.json write blocked the event loop"

    await store.aflush()
    assert write_threads, "nothing was written"
    assert loop_thread not in write_threads, "chats.json was written on the event-loop thread"
    assert len(write_threads) <= 3, f"13 saves should coalesce, got {len(write_threads)} writes"

    on_disk = json.loads(store.store_path.read_text(encoding="utf-8"))
    assert [m["text"] for m in on_disk["chats"][0]["messages"]][-1] == "Burst 9"
    assert (store.store_path.stat().st_mode & 0o777) == 0o600
    assert not [p for p in store.store_path.parent.iterdir() if p.name.endswith(".tmp")]


def test_l7_an_older_snapshot_never_replaces_a_newer_file(tmp_path: Path) -> None:
    store = ChatStore(runtime_dir=tmp_path / "run")
    store.record_user_message(prompt="first", new_conversation=True)
    old_snapshot = store._snapshot_payload()
    store.record_user_message(prompt="second", new_conversation=True)  # written inline (no loop)
    store._write_snapshot(old_snapshot)  # a late, older write must be skipped
    titles = [c["title"] for c in json.loads(store.store_path.read_text(encoding="utf-8"))["chats"]]
    assert "second" in titles
