"""v2-Wave 3 Part A tests: Hub SQLite 3.50 WAL + FTS5 unified persistence & zero event-loop blocking."""

from __future__ import annotations

import asyncio
import json
import os
import stat
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from hub import chat_store as chat_store_mod
from hub.chat_store import ChatStore
from hub.db import HubDatabase
from hub.telemetry import SessionTelemetryLogger

pytestmark = pytest.mark.unit


def test_hub_database_wal_permissions_and_full_table_roundtrip(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    db = HubDatabase(run_dir)
    try:
        assert db.db_path.exists()
        assert stat.S_IMODE(os.stat(run_dir).st_mode) == 0o700
        assert stat.S_IMODE(os.stat(db.db_path).st_mode) == 0o600
        assert db.journal_mode().lower() == "wal"

        # 1. Chats + messages + kv_meta + deleted_conversations
        rec = {
            "id": "chat_1",
            "title": "Architecture Review",
            "conversationId": "conv-101",
            "host": "github.com",
            "pinned": True,
            "pastConversationIds": ["conv-099", "conv-100"],
            "createdAt": 1_700_000_000_000,
            "updatedAt": 1_700_000_005_000,
            "messages": [
                {"role": "user", "text": "Review the database layer", "ts": 1_700_000_001_000},
                {
                    "role": "assistant",
                    "text": "WAL mode and FTS5 look clean.",
                    "steps": [{"tool_name": "browser_read_page", "state": "DONE", "step_index": 1}],
                    "ts": 1_700_000_005_000,
                },
            ],
        }
        db.upsert_chat(rec)
        db.set_meta("active_chat_id", "chat_1")
        db.add_deleted_conversations(["conv-dead-1", "conv-dead-2"])

        loaded_chats = db.load_all_chats()
        assert len(loaded_chats) == 1
        assert loaded_chats[0] == rec
        assert db.get_meta("active_chat_id") == "chat_1"
        assert db.load_deleted_conversations() == ["conv-dead-1", "conv-dead-2"]

        # 2. Site instructions
        rules = [
            {
                "id": "rule_a",
                "pattern": "*.github.com",
                "instructions": "Inspect PR diff first",
                "enabled": True,
                "updatedAt": 1_700_000_100_000,
            },
            {
                "id": "rule_b",
                "pattern": "docs.python.org",
                "instructions": "Cite stdlib signatures",
                "enabled": False,
                "updatedAt": 1_700_000_200_000,
            },
        ]
        db.save_site_instructions(rules)
        assert db.load_site_instructions() == rules

        # 3. Agent clipboard (scoped slots + single-slot & whole-scope clear)
        db.set_clipboard("sidepanel:chat_1", "prices", "BTC=95000")
        db.set_clipboard("sidepanel:chat_1", "notes", "Check spread")
        db.set_clipboard("sidepanel:chat_2", "prices", "ETH=3500")
        assert db.get_clipboard("sidepanel:chat_1", "prices") == "BTC=95000"
        assert db.get_clipboard("sidepanel:chat_2", "prices") == "ETH=3500"
        assert db.get_clipboard("sidepanel:chat_1", "missing") is None

        db.set_clipboard("sidepanel:chat_1", "prices", "BTC=96000")
        assert db.get_clipboard("sidepanel:chat_1", "prices") == "BTC=96000"
        assert db.clear_clipboard("sidepanel:chat_1", "notes") == 1
        assert db.get_clipboard("sidepanel:chat_1", "notes") is None
        assert db.get_clipboard("sidepanel:chat_1", "prices") == "BTC=96000"
        assert db.clear_clipboard("sidepanel:chat_1") == 1
        assert db.get_clipboard("sidepanel:chat_1", "prices") is None
        assert db.get_clipboard("sidepanel:chat_2", "prices") == "ETH=3500"

        # 4. Audit events
        db.append_audit(
            {
                "ts": 1_700_000_300_000,
                "source_key": "sidepanel:chat_1",
                "tool": "browser_click_ref",
                "origin": "github.com",
                "decision": "allow",
                "ok": True,
                "duration_ms": 34,
                "detail": {"ref_id": "ref_4"},
            }
        )
        db.append_audit(
            {
                "ts": 1_700_000_301_000,
                "source_key": "mcp:cli",
                "tool": "browser_evaluate_js",
                "origin": "example.com",
                "decision": "denied_policy",
                "ok": False,
                "duration_ms": 2,
                "detail": "Disabled in settings",
            }
        )
        audits = db.list_audit(limit=10)
        assert len(audits) == 2
        assert audits[0]["tool"] == "browser_evaluate_js" and audits[0]["ok"] is False
        assert audits[1]["tool"] == "browser_click_ref" and audits[1]["ok"] is True

        # 5. Telemetry turns & events
        turn_summary = {
            "turn_id": "t_abc123",
            "chat_id": "chat_1",
            "conversation_id": "conv-101",
            "model": "gemini-4-neon-low",
            "policy_mode": "balanced",
            "host": "github.com",
            "status": "SUCCESS",
            "wall_ms": 1420,
            "model_ms": 1100,
            "init_ms": 220,
            "tool_calls": 3,
            "error_count": 0,
            "ts": 1_700_000_400_000,
            "anomalies": [],
        }
        db.record_telemetry_turn(turn_summary)
        db.append_telemetry_event(
            {"ts": 1_700_000_400_100, "turn_id": "t_abc123", "event": "issue", "category": "TIMEOUT"}
        )
        recent_turns = db.recent_telemetry_turns(limit=10)
        assert len(recent_turns) == 1
        assert recent_turns[0]["turn_id"] == "t_abc123"
        assert recent_turns[0]["wall_ms"] == 1420
        assert len(db.recent_telemetry_issues(limit=10)) == 1

        # 6. Delete chat cascades messages and clears FTS5
        assert db.delete_chat("chat_1", tombstones=["conv-101"]) is True
        assert db.load_all_chats() == []
        assert db.search_chats("WAL") == []
        assert "conv-101" in db.load_deleted_conversations()

        # Check WAL sidecar permissions if created
        for suffix in ("-wal", "-shm"):
            sidecar = Path(f"{db.db_path}{suffix}")
            if sidecar.exists():
                assert stat.S_IMODE(os.stat(sidecar).st_mode) == 0o600
    finally:
        db.close()

    # Reopen from disk to confirm durable WAL persistence
    db2 = HubDatabase(run_dir)
    try:
        assert db2.load_site_instructions() == rules
        assert db2.get_clipboard("sidepanel:chat_2", "prices") == "ETH=3500"
        assert len(db2.list_audit(limit=10)) == 2
        assert len(db2.recent_telemetry_turns(limit=10)) == 1
    finally:
        db2.close()


async def test_hub_database_async_writer_never_blocks_event_loop(tmp_path: Path) -> None:
    db = HubDatabase(tmp_path / "run")
    try:
        loop_tid = threading.get_ident()
        writer_tids: list[int] = []

        def slow_tx(conn) -> None:
            writer_tids.append(threading.get_ident())
            time.sleep(0.12)
            conn.execute(
                "INSERT INTO kv_meta(key, value) VALUES ('slow_marker', 'ok') "
                "ON CONFLICT(key) DO UPDATE SET value='ok'"
            )

        t0 = time.perf_counter()
        # Queue a slow transaction + 40 concurrent writes from the running asyncio loop
        db.enqueue(slow_tx)
        for i in range(40):
            db.set_clipboard("scope:loop", f"slot_{i}", f"value_{i}")
            db.append_audit(
                {
                    "source_key": "scope:loop",
                    "tool": "browser_read_page",
                    "origin": "example.com",
                    "decision": "allow",
                    "ok": True,
                    "duration_ms": i,
                }
            )
        enqueue_elapsed = time.perf_counter() - t0
        assert enqueue_elapsed < 0.05, f"SQLite enqueue blocked the event loop for {enqueue_elapsed:.3f}s"

        # While slow_tx sleeps inside the writer thread, the asyncio loop ticks smoothly
        tick_start = time.perf_counter()
        await asyncio.sleep(0.01)
        tick_elapsed = time.perf_counter() - tick_start
        assert tick_elapsed < 0.08, f"Event loop stalled during background SQLite write: {tick_elapsed:.3f}s"

        flushed = await db.aflush(timeout=5.0)
        assert flushed is True
        assert writer_tids and loop_tid not in writer_tids
        assert db.get_meta("slow_marker") == "ok"
        assert db.get_clipboard("scope:loop", "slot_39") == "value_39"
        assert len(db.list_audit(limit=100)) == 40
    finally:
        db.close()


def test_chat_store_fts5_search_deep_body_and_pinned_ranking(tmp_path: Path) -> None:
    store = ChatStore(runtime_dir=tmp_path / "run")
    try:
        # Chat 1: Unrelated title, many filler turns, deep assistant reply mentioning "quantum"
        c_deep = store.record_user_message(
            prompt="Weekly grocery checklist",
            active_tab_url="https://notes.example.com/",
            new_conversation=True,
        )
        store.record_assistant_result("Apples, oats, and coffee.", conversation_id="conv-deep")
        for i in range(12):
            store.record_user_message(prompt=f"Routine follow-up item {i}", chat_id=c_deep["id"])
            store.record_assistant_result(f"Completed routine note {i}.", conversation_id="conv-deep", chat_id=c_deep["id"])
        store.record_user_message(prompt="One last physics tangent", chat_id=c_deep["id"])
        store.record_assistant_result(
            "In fault-tolerant quantum error correction, surface codes suppress logical decoherence.",
            conversation_id="conv-deep",
            chat_id=c_deep["id"],
        )

        # Chat 2: Title mentions "quantum" directly (stronger BM25 relevance than body-only hit)
        c_title = store.record_user_message(
            prompt="Quantum annealing benchmark summary",
            active_tab_url="https://arxiv.org/",
            new_conversation=True,
        )
        store.record_assistant_result(
            "Comparing superconducting qubits with neutral atom arrays.",
            conversation_id="conv-title",
            chat_id=c_title["id"],
        )

        # Chat 3: Older pinned chat mentioning "quantum" in a user message
        c_pinned = store.record_user_message(
            prompt="Archived research memo",
            active_tab_url="https://docs.example.com/",
            new_conversation=True,
        )
        store.record_assistant_result("Initial abstract.", conversation_id="conv-pin", chat_id=c_pinned["id"])
        store.record_user_message(
            prompt="Remember to verify the quantum teleportation fidelity paper",
            chat_id=c_pinned["id"],
        )
        store.pin_chat(c_pinned["id"], True)

        # Chat 4: Completely unrelated chat (must NOT match)
        c_other = store.record_user_message(prompt="Sourdough bread recipe", new_conversation=True)
        store.record_assistant_result("Hydration 75%, bake at 240C.", conversation_id="conv-bread", chat_id=c_other["id"])

        hits = store.search_chats("quantum")
        hit_ids = [h["id"] for h in hits]
        assert c_other["id"] not in hit_ids
        assert set(hit_ids) == {c_pinned["id"], c_title["id"], c_deep["id"]}
        # Pinned matching chat ranks first, followed by title match, then deep body match
        assert hit_ids[0] == c_pinned["id"]
        assert hit_ids[1] == c_title["id"]
        assert hit_ids[2] == c_deep["id"]
        assert hits[0]["pinned"] is True

        deep_hit = next(h for h in hits if h["id"] == c_deep["id"])
        assert "quantum" in deep_hit["matchSnippet"].lower()
        assert "surface codes" in deep_hit["matchSnippet"].lower()
        assert deep_hit["messageCount"] == len(c_deep["messages"])

        # Prefix search & punctuation/operator edge cases never raise sqlite errors
        assert len(store.search_chats("quant")) == 3
        assert store.search_chats("AND OR NOT") == []
        assert store.search_chats('"""!!!***') == []
        assert store.search_chats("   ") == []
        assert len(store.search_chats("fault-tolerant")) == 1

        # Deleting a chat immediately removes it from FTS5 search results
        assert store.delete_chat(c_deep["id"]) is True
        assert [h["id"] for h in store.search_chats("decoherence")] == []
    finally:
        store.close()


def test_lossless_migration_from_legacy_json_and_corrupt_quarantine(tmp_path: Path) -> None:
    # 1. Lossless migration from legacy chats.json + site_instructions.json into hub.db
    mig_dir = tmp_path / "migrate"
    mig_dir.mkdir(parents=True)
    legacy_chats = {
        "version": 1,
        "active_chat_id": "legacy_chat_1",
        "deleted_conversation_ids": ["conv-deleted-old"],
        "chats": [
            {
                "id": "legacy_chat_1",
                "title": "Legacy Research",
                "conversationId": "conv-legacy-1",
                "pastConversationIds": ["conv-legacy-0"],
                "host": "example.org",
                "pinned": True,
                "createdAt": 1_700_000_000_000,
                "updatedAt": 1_700_000_010_000,
                "messages": [
                    {"role": "user", "text": "Explain Byzantine fault tolerance", "ts": 1_700_000_000_000},
                    {
                        "role": "assistant",
                        "text": "PBFT achieves consensus despite malicious replicas.",
                        "steps": [{"tool_name": "browser_get_page_text", "state": "DONE", "step_index": 0}],
                        "ts": 1_700_000_010_000,
                    },
                ],
            }
        ],
    }
    legacy_site = {
        "version": 1,
        "instructions": [
            {
                "id": "rule_legacy",
                "pattern": "*.example.org",
                "instructions": "Summarize in three bullets.",
                "enabled": True,
                "updatedAt": 1_700_000_005_000,
            }
        ],
    }
    (mig_dir / "chats.json").write_text(json.dumps(legacy_chats), encoding="utf-8")
    (mig_dir / "site_instructions.json").write_text(json.dumps(legacy_site), encoding="utf-8")

    store = ChatStore(runtime_dir=mig_dir)
    try:
        assert len(store.chats) == 1
        assert store.active_chat_id == "legacy_chat_1"
        assert "conv-deleted-old" in store.deleted_conversation_ids
        assert store.chats[0]["pastConversationIds"] == ["conv-legacy-0"]
        assert store.chats[0]["pinned"] is True
        assert len(store.list_site_instructions()) == 1
        # Migrated messages are immediately FTS5-searchable!
        fts_hits = store.search_chats("Byzantine")
        assert [h["id"] for h in fts_hits] == ["legacy_chat_1"]
    finally:
        store.close()

    # Remove legacy JSON files completely -> hub.db alone restores 100% of state
    (mig_dir / "chats.json").unlink()
    (mig_dir / "site_instructions.json").unlink()
    reloaded = ChatStore(runtime_dir=mig_dir)
    try:
        assert len(reloaded.chats) == 1
        assert reloaded.active_chat_id == "legacy_chat_1"
        assert reloaded.chats[0]["messages"][1]["steps"][0]["tool_name"] == "browser_get_page_text"
        assert "conv-deleted-old" in reloaded.deleted_conversation_ids
        assert reloaded.list_site_instructions()[0]["id"] == "rule_legacy"
        assert [h["id"] for h in reloaded.search_chats("PBFT")] == ["legacy_chat_1"]
    finally:
        reloaded.close()

    # 2. Corrupt chats.json & site_instructions.json quarantine on startup
    corrupt_dir = tmp_path / "corrupt"
    corrupt_dir.mkdir(parents=True)
    (corrupt_dir / "chats.json").write_text("{corrupt-chats", encoding="utf-8")
    (corrupt_dir / "site_instructions.json").write_text("{corrupt-site", encoding="utf-8")
    c_store = ChatStore(runtime_dir=corrupt_dir)
    try:
        assert c_store.list_summaries() == []
        assert c_store.list_site_instructions() == []
        quarantined_chats = [p for p in corrupt_dir.iterdir() if p.name.startswith("chats.json.corrupt.")]
        quarantined_site = [p for p in corrupt_dir.iterdir() if p.name.startswith("site_instructions.json.corrupt.")]
        assert len(quarantined_chats) == 1
        assert len(quarantined_site) == 1
        assert stat.S_IMODE(os.stat(quarantined_chats[0]).st_mode) == 0o600
        assert stat.S_IMODE(os.stat(quarantined_site[0]).st_mode) == 0o600
    finally:
        c_store.close()


def test_load_chat_updates_sqlite_kv_meta_without_rewriting_chats_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = tmp_path / "run"
    store = ChatStore(runtime_dir=run_dir)
    try:
        c1 = store.record_user_message(prompt="First chat", new_conversation=True)
        c2 = store.record_user_message(prompt="Second chat", new_conversation=True)
        assert store.store_path.exists()

        json_writes: list[Path] = []
        real_write = chat_store_mod.write_private_text

        def spy_write(path: Path, content: str) -> None:
            json_writes.append(path)
            real_write(path, content)

        monkeypatch.setattr(chat_store_mod, "write_private_text", spy_write)

        # Switching active chat via load_chat must NOT rewrite chats.json
        assert store.load_chat(c1["id"]) is not None
        assert store.active_chat_id == c1["id"]
        assert store.db.get_meta("active_chat_id") == c1["id"]
        assert json_writes == [], f"load_chat unexpectedly rewrote JSON: {json_writes}"

        assert store.load_chat(c2["id"]) is not None
        assert store.db.get_meta("active_chat_id") == c2["id"]
        assert json_writes == []

        # Switch back to c1 and verify active_chat_id survives restart via SQLite kv_meta
        assert store.load_chat(c1["id"]) is not None
        assert json_writes == []
    finally:
        store.close()

    reloaded = ChatStore(runtime_dir=run_dir)
    try:
        assert reloaded.active_chat_id == c1["id"]
    finally:
        reloaded.close()


async def test_telemetry_tail_read_fast_startup_and_nonblocking_queue_flush(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    logs_dir = run_dir / "logs"
    logs_dir.mkdir(parents=True)

    # 1. Simulate multi-MB NDJSON logs (~5 MB sessions + ~7 MB events) with real tail records
    padding = "x" * 900
    old_turn = json.dumps({"turn_id": "t_old", "wall_ms": 100, "error_count": 0, "pad": padding}) + "\n"
    tail_turns = [
        json.dumps({"turn_id": f"t_tail_{i}", "wall_ms": 250 + i, "error_count": 0, "status": "SUCCESS"}) + "\n"
        for i in range(10)
    ]
    with open(logs_dir / "sessions.ndjson", "w", encoding="utf-8") as fh:
        fh.write(old_turn * 5500)  # ~5.2 MB
        fh.writelines(tail_turns)

    today = datetime.now(tz=timezone.utc).strftime("%Y-%m-%d")
    old_ev = json.dumps({"ts": 1000, "event": "hub_tool", "turn_id": "t_old", "detail": padding}) + "\n"
    tail_issues = [
        json.dumps({"ts": 2000 + i, "event": "issue", "category": "TIMEOUT", "tool": "browser_click_ref"}) + "\n"
        for i in range(5)
    ]
    with open(logs_dir / f"events-{today}.ndjson", "w", encoding="utf-8") as fh:
        fh.write(old_ev * 7500)  # ~7.2 MB
        fh.writelines(tail_issues)

    # Startup hydration must read only the ~256 KiB tail in < 50 ms
    t0 = time.perf_counter()
    tel = SessionTelemetryLogger(logs_dir=logs_dir)
    hydrate_ms = (time.perf_counter() - t0) * 1000.0
    try:
        assert hydrate_ms < 50.0, f"Telemetry tail hydration took {hydrate_ms:.1f}ms (expected <50ms)"
        snap = tel.get_diagnostics_snapshot(turns_limit=20, issues_limit=20)
        assert [t["turn_id"] for t in snap["recent_turns"][:10]] == [f"t_tail_{i}" for i in reversed(range(10))]
        assert snap["summary"]["total_issues"] == 5
    finally:
        tel.close()

    # 2. Under a running asyncio event loop, writes run on the background queue thread + SQLite WAL
    db = HubDatabase(run_dir)
    tel2 = SessionTelemetryLogger(logs_dir=tmp_path / "async_run" / "logs", db=db)
    try:
        t_start = time.perf_counter()
        for i in range(15):
            tid = tel2.start_turn(
                prompt=f"Check item {i}",
                model="gemini-4-neon-low",
                policy_mode="balanced",
                active_tab_host="example.com",
            )
            tel2.record_hub_tool(
                source="mcp",
                tool="browser_read_page",
                origin="example.com",
                decision="allow",
                ok=(i % 5 != 0),
                duration_ms=10 + i,
                error="Timed out" if (i % 5 == 0) else "",
                turn_id=tid,
            )
            tel2.record_agent_event(
                {
                    "type": "chat_result",
                    "turn_id": tid,
                    "conversation_id": f"conv-{i}",
                    "status": "SUCCESS",
                    "duration_seconds": 0.2,
                }
            )
        loop_elapsed = time.perf_counter() - t_start
        assert loop_elapsed < 0.2, f"Queued telemetry writes stalled event loop for {loop_elapsed:.3f}s"

        assert await tel2.aflush(timeout=5.0) is True
        disk_sessions = [
            json.loads(line)
            for line in tel2.sessions_index_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        assert len(disk_sessions) == 15
        assert stat.S_IMODE(os.stat(tel2.sessions_index_path).st_mode) == 0o600
        assert stat.S_IMODE(os.stat(tel2.current_events_path()).st_mode) == 0o600

        # SQLite WAL telemetry_turns & telemetry_events received all 15 turns and 3 issues
        sql_turns = db.recent_telemetry_turns(limit=50)
        sql_issues = db.recent_telemetry_issues(limit=50)
        assert len(sql_turns) == 15
        assert len(sql_issues) == 3
    finally:
        tel2.close()
        db.close()
