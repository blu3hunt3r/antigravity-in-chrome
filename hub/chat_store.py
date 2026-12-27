"""Durable local chat history store for the Antigravity in Chrome Side Panel.

Primary persistence uses unified SQLite 3.50 WAL + FTS5 (`~/.local/share/antigravity-chrome/hub.db`,
0600 permissions, dedicated background writer thread so writes never block the asyncio event loop).
Legacy `chats.json` and `site_instructions.json` files are losslessly migrated on startup (with
corrupt-file quarantine) and mirrored asynchronously for backwards compatibility.

Also supports one-time / incremental backfill of existing Side Panel chats from
`~/.gemini/antigravity-cli/brain/*/.system_generated/logs/transcript.jsonl`
(strictly filtered to conversations containing `[Chrome Side Panel Session Context]`).
"""

from __future__ import annotations

import asyncio
import copy
import itertools
import json
import os
import re
import secrets
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from hub.agy_environment import DEFAULT_AGY_APP_DATA_DIR, agy_data_dir
from hub.config import write_private_text
from hub.db import HubDatabase
from hub.policy import _matches_any_pattern
from hub.sanitizer import redact_secrets, redact_tool_args

SIDE_PANEL_MARKER = "[Chrome Side Panel Session Context]"
SIDE_PANEL_END_MARKER = "[/Chrome Side Panel Session Context]"
USER_REQUEST_SPLIT_RE = re.compile(r"\n\s*User request:\s*\n", re.IGNORECASE)
ACTIVE_URL_RE = re.compile(r"^Active Tab URL:\s*(\S+)", re.MULTILINE)
MAX_CHATS = 80
MAX_MESSAGES_PER_CHAT = 120
MAX_MESSAGE_CHARS = 64_000
# Deleted / abandoned agy conversation ids that the brain import must never bring back
MAX_TOMBSTONES = 1000
# Earlier agy conversation ids of one chat (each Edit/Retry starts a new agy conversation)
MAX_PAST_CONVERSATION_IDS = 50
MAX_SITE_INSTRUCTIONS = 60
MAX_SITE_INSTRUCTION_CHARS = 2000
MAX_CHAT_TITLE_CHARS = 120
_SITE_PATTERN_RE = re.compile(r"^(?:\*\.)?[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")
_SAFE_RULE_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")


def _normalize_site_pattern(raw: Any) -> str:
    """Validate and normalize a host/wildcard pattern ('example.com' or '*.example.com')."""
    if not isinstance(raw, str):
        return ""
    pat = raw.strip().lower().strip("[]").rstrip(".")
    if not pat or len(pat) > 253 or ".." in pat or ".-" in pat or "-." in pat:
        return ""
    if not _SITE_PATTERN_RE.fullmatch(pat):
        return ""
    if pat.startswith("*.") and not pat[2:]:
        return ""
    return pat

# Why the Hub refused a chat_send before touching chats.json (sent as chat_error.rejected)
SEND_REJECTION_MESSAGES: dict[str, str] = {
    "chat_id_required": "Edit was not sent: the Side Panel did not say which chat it shows. Reopen the chat and try again.",
    "chat_not_found": "This chat no longer exists (it was deleted). Your message was not sent; send it again to start a new chat.",
    "edit_index_invalid": "Edit was not sent: that message is no longer in this chat. The chat was reloaded; please try again.",
    "conversation_deleted": "This conversation was deleted. Your message was not sent; send it again to start a new chat.",
}


def _iso_to_ms(raw: str | None, fallback_ms: int) -> int:
    if not raw:
        return fallback_ms
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return int(dt.timestamp() * 1000)
    except Exception:
        return fallback_ms


def _clean_host(url: str | None) -> str:
    if not url:
        return ""
    try:
        host = (urlparse(url.strip()).hostname or "").lower()
        return host.removeprefix("www.")
    except Exception:
        return ""


def _extract_user_prompt_from_brain(raw_content: str) -> tuple[str, str]:
    """Strip the Side Panel context header and XML wrappers from a brain USER_INPUT step."""
    text = raw_content.strip()
    host = ""
    url_match = ACTIVE_URL_RE.search(text)
    if url_match:
        host = _clean_host(url_match.group(1))
    if USER_REQUEST_SPLIT_RE.search(text):
        text = USER_REQUEST_SPLIT_RE.split(text, maxsplit=1)[1].strip()
    elif SIDE_PANEL_END_MARKER in text:
        text = text.split(SIDE_PANEL_END_MARKER, 1)[1].strip()
    elif SIDE_PANEL_MARKER in text and "\n\n" in text:
        text = text.split("\n\n", 1)[1].strip()
    if text.startswith("<USER_REQUEST>"):
        text = text[len("<USER_REQUEST>") :].strip()
    if "</USER_REQUEST>" in text:
        text = text.split("</USER_REQUEST>", 1)[0].strip()
    return redact_secrets(text).strip(), host


def _parse_brain_transcript(conv_id: str, transcript_path: Path) -> dict[str, Any] | None:
    """Convert an `agy` Side Panel transcript.jsonl into a ChatStore record."""
    try:
        raw_text = transcript_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    if SIDE_PANEL_MARKER not in raw_text[:6000]:
        return None

    mtime_ms = int(transcript_path.stat().st_mtime * 1000)
    messages: list[dict[str, Any]] = []
    pending_steps: list[dict[str, Any]] = []
    first_host = ""
    created_ms: int | None = None
    updated_ms = mtime_ms

    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        step_type = obj.get("type")
        step_ts = _iso_to_ms(obj.get("created_at"), mtime_ms)
        if created_ms is None:
            created_ms = step_ts
        updated_ms = max(updated_ms, step_ts)

        if step_type == "USER_INPUT":
            content = str(obj.get("content") or "")
            if SIDE_PANEL_MARKER not in content and not messages:
                return None
            clean_prompt, host = _extract_user_prompt_from_brain(content)
            if host and not first_host:
                first_host = host
            if clean_prompt:
                pending_steps = []
                messages.append({"role": "user", "text": clean_prompt, "ts": step_ts})
        elif step_type == "PLANNER_RESPONSE":
            tcalls = obj.get("tool_calls")
            if isinstance(tcalls, list):
                for tc in tcalls:
                    if not isinstance(tc, dict):
                        continue
                    tname = str(tc.get("name") or tc.get("tool_name") or "tool")
                    targs = tc.get("arguments") or tc.get("parameters") or {}
                    safe_args = redact_tool_args(tname, targs) if isinstance(targs, dict) else {}
                    pending_steps.append(
                        {
                            "tool_name": tname,
                            "state": "DONE",
                            "step_index": obj.get("step_index"),
                            "parameters": safe_args,
                        }
                    )
            reply = str(obj.get("content") or "").strip()
            if reply:
                messages.append(
                    {
                        "role": "assistant",
                        "text": redact_secrets(reply),
                        "steps": pending_steps[-30:],
                        "ts": step_ts,
                    }
                )
                pending_steps = []

    if not any(m["role"] == "user" for m in messages):
        return None

    first_user = next(m["text"] for m in messages if m["role"] == "user")
    title = re.sub(r"\s+", " ", first_user).strip()[:64] or "Untitled chat"
    return {
        "id": f"conv_{conv_id}",
        "title": title,
        "conversationId": conv_id,
        "host": first_host,
        "createdAt": created_ms or mtime_ms,
        "updatedAt": updated_ms,
        "messages": messages[-MAX_MESSAGES_PER_CHAT:],
    }


class ChatStore:
    """Thread/async-safe local chat store backed by SQLite WAL + FTS5 and 0600 JSON mirrors."""

    def __init__(
        self,
        runtime_dir: Path,
        *,
        auto_import_brain: bool = False,
        brain_dir: Path | None = None,
    ) -> None:
        self.runtime_dir = runtime_dir
        self.store_path = runtime_dir / "chats.json"
        self.site_instructions_path = runtime_dir / "site_instructions.json"
        self.db = HubDatabase(runtime_dir)
        self.chats: list[dict[str, Any]] = []
        self.site_instructions: list[dict[str, Any]] = []
        self.active_chat_id: str | None = None
        self.deleted_conversation_ids: set[str] = set()
        self._deleted_order: list[str] = []
        self._site_lock = threading.Lock()

        # Delta tracking so SQLite WAL writes stay O(changed) without rewriting untouched chats
        self._db_chat_sigs: dict[str, tuple[Any, ...]] = {}
        self._db_tombstones: set[str] = set()
        self._db_active_chat_id: str | None = None
        self._db_chats_migrated = False
        self._db_site_migrated = False

        # Per-chat in-flight turn accumulators keyed by originating chat ID (survives mid-turn
        # history views and supports multiple concurrently streaming chats with zero cross-talk)
        self._in_flight_by_chat: dict[str, dict[str, Any]] = {}
        self._latest_streaming_chat_id: str | None = None
        self._fallback_in_flight: dict[str, Any] = {"steps": {}, "deltas": []}

        # Chats whose stored content changed since the last pop_changed_records() (pushed to the extension)
        self._changed_ids: list[str] = []

        # One debounced coalescing background writer per event loop keeps JSON mirror deep-copy
        # and fsync+replace off the hot path when SQLite WAL is active.
        self._write_dirty = False
        self._writer_task: asyncio.Task[None] | None = None
        self._writer_loop: asyncio.AbstractEventLoop | None = None
        self._flush_now_event: asyncio.Event | None = None
        self._json_mirror_debounce_s: float = 5.0
        self._snapshot_seq = itertools.count(1)
        self._written_seq = 0
        self._write_lock = threading.Lock()

        self._site_write_dirty = False
        self._site_writer_task: asyncio.Task[None] | None = None
        self._site_writer_loop: asyncio.AbstractEventLoop | None = None
        self._site_snapshot_seq = itertools.count(1)
        self._site_written_seq = 0
        self._site_write_lock = threading.Lock()

        self._load()
        self._load_site_instructions()
        if auto_import_brain:
            target_brain = brain_dir or (agy_data_dir(app_data_dir=DEFAULT_AGY_APP_DATA_DIR) / "brain")
            self.import_from_agy_brain(target_brain)

    @property
    def _streaming_chat_id(self) -> str | None:
        return self._latest_streaming_chat_id

    @_streaming_chat_id.setter
    def _streaming_chat_id(self, value: str | None) -> None:
        self._latest_streaming_chat_id = value
        if value:
            self._in_flight_by_chat.setdefault(value, {"steps": {}, "deltas": []})

    @property
    def _in_flight_steps(self) -> dict[str, dict[str, Any]]:
        cid = self._latest_streaming_chat_id
        if cid and cid in self._in_flight_by_chat:
            return self._in_flight_by_chat[cid]["steps"]
        return self._fallback_in_flight["steps"]

    @property
    def _in_flight_deltas(self) -> list[str]:
        cid = self._latest_streaming_chat_id
        if cid and cid in self._in_flight_by_chat:
            return self._in_flight_by_chat[cid]["deltas"]
        return self._fallback_in_flight["deltas"]

    def is_chat_streaming(self, chat_id: str | None) -> bool:
        return bool(chat_id and chat_id in self._in_flight_by_chat)

    @staticmethod
    def _chat_signature(rec: dict[str, Any]) -> tuple[Any, ...]:
        msgs = rec.get("messages") or []
        last_m = msgs[-1] if msgs else {}
        past = rec.get("pastConversationIds")
        past_tuple = tuple(str(p) for p in past if p) if isinstance(past, list) else ()
        steps = last_m.get("steps")
        return (
            rec.get("title"),
            rec.get("conversationId"),
            rec.get("host"),
            bool(rec.get("pinned", False)),
            past_tuple,
            rec.get("createdAt"),
            rec.get("updatedAt"),
            len(msgs),
            last_m.get("role"),
            last_m.get("text"),
            last_m.get("ts"),
            len(steps) if isinstance(steps, list) else -1,
        )

    def _sync_db_delta(self, *, sync: bool | None = None) -> None:
        """Persist only changed/new/deleted chats, tombstones, and active_chat_id to SQLite WAL."""
        current_by_id: dict[str, dict[str, Any]] = {}
        upserts: list[dict[str, Any]] = []
        for c in self.chats:
            cid = str(c.get("id") or "")
            if not cid:
                continue
            current_by_id[cid] = c
            sig = self._chat_signature(c)
            if self._db_chat_sigs.get(cid) != sig:
                upserts.append(c)
                self._db_chat_sigs[cid] = sig

        deletes = [cid for cid in list(self._db_chat_sigs) if cid not in current_by_id]
        for cid in deletes:
            self._db_chat_sigs.pop(cid, None)

        new_tombstones = [t for t in self._deleted_order if t not in self._db_tombstones]
        if new_tombstones:
            self._db_tombstones.update(new_tombstones)

        update_active = self.active_chat_id != self._db_active_chat_id
        if update_active:
            self._db_active_chat_id = self.active_chat_id

        mark_migrated = not self._db_chats_migrated and bool(upserts or deletes or new_tombstones)
        if mark_migrated:
            self._db_chats_migrated = True

        self.db.sync_chat_delta(
            upserts=upserts,
            deletes=deletes,
            tombstones=new_tombstones,
            active_chat_id=self.active_chat_id,
            update_active=update_active,
            mark_migrated=mark_migrated,
            sync=sync,
        )

    def _load(self) -> None:
        db_chats = self.db.load_all_chats()
        db_deleted = self.db.load_deleted_conversations(MAX_TOMBSTONES)
        migrated = self.db.get_meta("chats_migrated") == "1"

        if db_chats or db_deleted or migrated:
            self.chats = db_chats
            self._deleted_order = db_deleted[-MAX_TOMBSTONES:]
            self.deleted_conversation_ids = set(self._deleted_order)
            act = self.db.get_meta("active_chat_id")
            if isinstance(act, str) and any(c["id"] == act for c in self.chats):
                self.active_chat_id = act
            self._db_chat_sigs = {c["id"]: self._chat_signature(c) for c in self.chats}
            self._db_tombstones = set(self._deleted_order)
            self._db_active_chat_id = self.active_chat_id
            self._db_chats_migrated = True
            return

        if not self.store_path.exists():
            return
        try:
            data = json.loads(self.store_path.read_text(encoding="utf-8"))
        except Exception:
            # Quarantine corrupt chats.json so user history is never silently destroyed
            try:
                quarantine = self.store_path.with_name(
                    f"chats.json.corrupt.{int(time.time())}.{secrets.token_hex(2)}"
                )
                os.replace(self.store_path, quarantine)
                os.chmod(quarantine, 0o600)
            except OSError:
                pass
            return
        if isinstance(data, dict):
            raw_chats = data.get("chats")
            if isinstance(raw_chats, list):
                self.chats = [c for c in raw_chats if isinstance(c, dict) and c.get("id")]
            act = data.get("active_chat_id")
            if isinstance(act, str) and any(c["id"] == act for c in self.chats):
                self.active_chat_id = act
            deleted = data.get("deleted_conversation_ids")
            if isinstance(deleted, list):
                self._deleted_order = [str(x) for x in deleted if x][-MAX_TOMBSTONES:]
                self.deleted_conversation_ids = set(self._deleted_order)
            self.db.sync_chat_delta(
                upserts=self.chats,
                deletes=[],
                tombstones=self._deleted_order,
                active_chat_id=self.active_chat_id,
                update_active=True,
                mark_migrated=True,
                sync=True,
            )
            self._db_chat_sigs = {c["id"]: self._chat_signature(c) for c in self.chats}
            self._db_tombstones = set(self._deleted_order)
            self._db_active_chat_id = self.active_chat_id
            self._db_chats_migrated = True

    def _save(self) -> None:
        """Persist chat changes to SQLite WAL (primary) and mirror chats.json off the event loop.

        Inside a running event loop both SQLite WAL writes and the coalesced chats.json mirror
        run on background threads, so bursts never block the loop (L7). Without a running loop
        (CLI, sync tests) writes complete synchronously before returning.
        """
        self.chats.sort(
            key=lambda c: (not bool(c.get("pinned", False)), -int(c.get("updatedAt") or c.get("createdAt") or 0))
        )
        if len(self.chats) > MAX_CHATS:
            # Chats that age out must not let their edited-away agy conversations come back via import
            for evicted in self.chats[MAX_CHATS:]:
                for past in self._past_ids(evicted):
                    self._tombstone(past)
            self.chats = self.chats[:MAX_CHATS]
        # Keep recency order for tombstones so older deletions never resurrect
        deduped_deleted: list[str] = []
        seen_del: set[str] = set()
        for cid in self._deleted_order:
            if cid in self.deleted_conversation_ids and cid not in seen_del:
                deduped_deleted.append(cid)
                seen_del.add(cid)
        for cid in self.deleted_conversation_ids:
            if cid not in seen_del:
                deduped_deleted.append(cid)
                seen_del.add(cid)
        self._deleted_order = deduped_deleted[-MAX_TOMBSTONES:]
        self.deleted_conversation_ids = set(self._deleted_order)

        # Primary O(changed) persistence into SQLite WAL + FTS5
        self._sync_db_delta()

        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        if loop is None:
            self._write_dirty = False
            self._write_snapshot(self._snapshot_payload())
            return
        self._write_dirty = True
        if self._writer_task is None or self._writer_task.done() or self._writer_loop is not loop:
            self._writer_loop = loop
            self._flush_now_event = asyncio.Event()
            self._writer_task = loop.create_task(self._writer())

    async def _writer(self) -> None:
        loop = asyncio.get_running_loop()
        while self._write_dirty:
            ev = self._flush_now_event
            if ev is not None and not ev.is_set() and self._json_mirror_debounce_s > 0:
                try:
                    await asyncio.wait_for(ev.wait(), timeout=self._json_mirror_debounce_s)
                except asyncio.TimeoutError:
                    pass
            if ev is not None:
                ev.clear()
            if not self._write_dirty:
                break
            self._write_dirty = False
            # Snapshot on the loop thread; serialize + write + fsync + replace in a worker thread
            payload = self._snapshot_payload()
            try:
                await loop.run_in_executor(None, self._write_snapshot, payload)
            except Exception as exc:  # keep the writer alive; the next save retries with fresh state
                try:
                    sys.stderr.write(f"[antigravity-chrome] chats.json write failed: {exc!r}\n")
                except Exception:
                    pass

    async def _site_writer(self) -> None:
        loop = asyncio.get_running_loop()
        while self._site_write_dirty:
            self._site_write_dirty = False
            payload = self._site_snapshot_payload()
            try:
                await loop.run_in_executor(None, self._write_site_snapshot, payload)
            except Exception as exc:
                try:
                    sys.stderr.write(f"[antigravity-chrome] site_instructions.json write failed: {exc!r}\n")
                except Exception:
                    pass

    def _site_snapshot_payload(self) -> tuple[int, dict[str, Any]]:
        with self._site_lock:
            rules = [dict(r) for r in self.site_instructions]
        return next(self._site_snapshot_seq), {"version": 1, "instructions": rules}

    def _write_site_snapshot(self, snapshot: tuple[int, dict[str, Any]]) -> None:
        seq, payload = snapshot
        with self._site_write_lock:
            if seq <= self._site_written_seq:
                return
            try:
                write_private_text(
                    self.site_instructions_path,
                    json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
                )
            except OSError:
                return
            self._site_written_seq = seq

    def _schedule_site_instructions_json_write(self) -> None:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        if loop is None:
            self._site_write_dirty = False
            self._write_site_snapshot(self._site_snapshot_payload())
            return
        self._site_write_dirty = True
        if self._site_writer_task is None or self._site_writer_task.done() or self._site_writer_loop is not loop:
            self._site_writer_loop = loop
            self._site_writer_task = loop.create_task(self._site_writer())

    async def aflush(self) -> None:
        """Wait until every scheduled SQLite WAL and JSON mirror write has reached disk."""
        loop = asyncio.get_running_loop()
        if self._flush_now_event is not None and self._writer_loop is loop:
            self._flush_now_event.set()
        while True:
            task = self._writer_task
            if task is None or task.done() or self._writer_loop is not loop:
                break
            await asyncio.shield(task)
        if self._write_dirty:
            self._write_dirty = False
            await loop.run_in_executor(None, self._write_snapshot, self._snapshot_payload())

        while True:
            stask = self._site_writer_task
            if stask is None or stask.done() or self._site_writer_loop is not loop:
                break
            await asyncio.shield(stask)
        if self._site_write_dirty:
            self._site_write_dirty = False
            await loop.run_in_executor(None, self._write_site_snapshot, self._site_snapshot_payload())

        await self.db.aflush()

    def flush(self, timeout: float = 5.0) -> None:
        """Synchronously flush all pending SQLite WAL writes."""
        self.db.flush(timeout=timeout)

    def close(self) -> None:
        """Flush pending SQLite WAL writes and cleanly close the underlying database."""
        if self._writer_task is not None and not self._writer_task.done():
            self._writer_task.cancel()
        if self._write_dirty:
            self._write_dirty = False
            self._write_snapshot(self._snapshot_payload())
        self.db.close()

    def _snapshot_payload(self) -> tuple[int, dict[str, Any]]:
        return next(self._snapshot_seq), {
            "version": 1,
            "active_chat_id": self.active_chat_id,
            "deleted_conversation_ids": list(self._deleted_order),
            "chats": [self._copy_record(c) for c in self.chats],
        }

    @staticmethod
    def _copy_record(rec: dict[str, Any]) -> dict[str, Any]:
        """Copy a chat record deep enough that later in-place edits on the loop cannot race a reader.

        Message dicts are copied; their nested `steps` lists are created once per message and never
        mutated afterwards, so they can be shared.
        """
        out = dict(rec)
        out["messages"] = [dict(m) for m in (rec.get("messages") or []) if isinstance(m, dict)]
        if isinstance(rec.get("pastConversationIds"), list):
            out["pastConversationIds"] = list(rec["pastConversationIds"])
        return out

    def _write_snapshot(self, snapshot: tuple[int, dict[str, Any]]) -> None:
        seq, payload = snapshot
        with self._write_lock:
            if seq <= self._written_seq:
                return
            try:
                write_private_text(self.store_path, json.dumps(payload, ensure_ascii=False))
            except OSError:
                return
            self._written_seq = seq

    # --- Conversation lineage (C2) & change outbox (C7) ---

    @staticmethod
    def _past_ids(rec: dict[str, Any]) -> list[str]:
        past = rec.get("pastConversationIds")
        return [str(p) for p in past if p] if isinstance(past, list) else []

    def _tombstone(self, conv_id: Any) -> None:
        if conv_id:
            cid = str(conv_id)
            self.deleted_conversation_ids.add(cid)
            self._deleted_order.append(cid)

    def _set_conversation_id(self, rec: dict[str, Any], new_id: str | None) -> bool:
        """Replace a chat's agy conversation id, remembering the replaced one as part of the chat.

        Each Edit/Retry (and any failed resume) moves a chat to a new agy conversation. The old
        conversation still exists in the agy brain, so it stays linked to the chat: the brain import
        then treats it as already known and never re-imports the edited-away messages as a duplicate.
        """
        old = rec.get("conversationId")
        if old == new_id:
            return False
        past = [p for p in self._past_ids(rec) if p != old and p != new_id]
        if old:
            past.append(str(old))
        for dropped in past[:-MAX_PAST_CONVERSATION_IDS]:
            self._tombstone(dropped)
        if past:
            rec["pastConversationIds"] = past[-MAX_PAST_CONVERSATION_IDS:]
        else:
            rec.pop("pastConversationIds", None)
        rec["conversationId"] = new_id
        return True

    def _known_conversation_ids(self) -> set[str]:
        known: set[str] = set()
        for c in self.chats:
            if c.get("conversationId"):
                known.add(str(c["conversationId"]))
            known.update(self._past_ids(c))
        return known

    def _mark_changed(self, rec: dict[str, Any] | None) -> None:
        cid = rec.get("id") if rec else None
        if cid and cid not in self._changed_ids:
            self._changed_ids.append(cid)
            del self._changed_ids[:-64]

    def pop_changed_records(self) -> list[dict[str, Any]]:
        """Return copies of chats whose stored content changed since the last call (Hub -> extension sync)."""
        ids, self._changed_ids = self._changed_ids, []
        out: list[dict[str, Any]] = []
        for cid in ids:
            rec = self._find_by_id(cid)
            if rec is not None:
                out.append(self._copy_record(rec))
        return out

    def import_from_agy_brain(self, brain_dir: Path) -> int:
        """Import any existing Side Panel conversations from agy brain transcripts."""
        if not brain_dir.is_dir():
            return 0
        # Current AND earlier (edited-away) conversation ids of every chat are already known
        existing_conv_ids = self._known_conversation_ids()
        imported = 0
        try:
            candidates = sorted(
                (p for p in brain_dir.iterdir() if p.is_dir()),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
        except OSError:
            return 0

        for conv_dir in candidates[:120]:
            conv_id = conv_dir.name
            if conv_id in existing_conv_ids or conv_id in self.deleted_conversation_ids:
                continue
            tr_path = conv_dir / ".system_generated" / "logs" / "transcript.jsonl"
            if not tr_path.is_file():
                continue
            rec = _parse_brain_transcript(conv_id, tr_path)
            if rec is None:
                continue
            self.chats.append(rec)
            existing_conv_ids.add(conv_id)
            imported += 1
        if imported > 0:
            self._save()
        return imported

    def _find_by_id(self, chat_id: str | None) -> dict[str, Any] | None:
        if not chat_id:
            return None
        for c in self.chats:
            if c.get("id") == chat_id:
                return c
        return None

    def _find_by_conversation_id(self, conv_id: str | None) -> dict[str, Any] | None:
        if not conv_id:
            return None
        for c in self.chats:
            if c.get("conversationId") == conv_id:
                return c
        return None

    def _find_chat_for_conversation(self, conv_id: str | None) -> dict[str, Any] | None:
        """The chat that owns an agy conversation id, as its current or an earlier conversation."""
        rec = self._find_by_conversation_id(conv_id)
        if rec is not None or not conv_id:
            return rec
        for c in self.chats:
            if conv_id in self._past_ids(c):
                return c
        return None

    def get_chat(self, chat_id: str | None) -> dict[str, Any] | None:
        """Look up a chat by id without changing the active chat."""
        return self._find_by_id(chat_id)

    @staticmethod
    def _user_message_position(rec: dict[str, Any], user_index: int) -> int | None:
        if user_index < 0:
            return None
        user_seen = 0
        for i, m in enumerate(rec.get("messages") or []):
            if m.get("role") == "user":
                if user_seen == user_index:
                    return i
                user_seen += 1
        return None

    @staticmethod
    def _recap(messages: list[dict[str, Any]], header: str) -> str:
        lines = [header]
        for m in messages[-8:]:
            role = "User" if m.get("role") == "user" else "Assistant"
            snippet = re.sub(r"\s+", " ", str(m.get("text") or "")).strip()[:600]
            if snippet:
                lines.append(f"{role}: {snippet}")
        return "\n".join(lines) if len(lines) > 1 else ""

    def recap_for_chat(self, chat_id: str | None) -> str:
        """Recap of a chat's stored turns, for a follow-up that cannot resume an agy conversation."""
        rec = self._find_by_id(chat_id)
        if rec is None:
            return ""
        return self._recap(list(rec.get("messages") or []), "[Earlier conversation in this chat:]")

    def _resolve_target(
        self,
        *,
        chat_id: str | None,
        new_conversation: bool,
        resume_conversation_id: str | None,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Pick the chat a normal send belongs to: (record, None), (None, None) = create, or (None, reason)."""
        if new_conversation:
            return None, None
        if chat_id:
            rec = self._find_by_id(chat_id)
            return (rec, None) if rec is not None else (None, "chat_not_found")
        if resume_conversation_id:
            rec = self._find_chat_for_conversation(resume_conversation_id)
            if rec is not None:
                return rec, None
            if resume_conversation_id in self.deleted_conversation_ids:
                return None, "conversation_deleted"
        # Never fall back to the Hub-global active chat: it may not be the chat the user is looking at
        return None, None

    @staticmethod
    def rejection_message(reason: str) -> str:
        return SEND_REJECTION_MESSAGES.get(reason, "Message was not sent.")

    def resolve_send_target(
        self,
        *,
        chat_id: str | None,
        new_conversation: bool = False,
        resume_conversation_id: str | None = None,
        edit_user_index: int | None = None,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Validate a chat_send before anything is written (C1, C3).

        Returns (record, None) to append to an existing chat, (None, None) to create a new chat,
        or (None, reason) when the send must be refused (see SEND_REJECTION_MESSAGES).
        Edit/Retry (edit_user_index set) must name an existing chat that has that user message.
        """
        if edit_user_index is not None:
            if not chat_id:
                return None, "chat_id_required"
            rec = self._find_by_id(chat_id)
            if rec is None:
                return None, "chat_not_found"
            if self._user_message_position(rec, int(edit_user_index)) is None:
                return None, "edit_index_invalid"
            return rec, None
        return self._resolve_target(
            chat_id=chat_id,
            new_conversation=new_conversation,
            resume_conversation_id=resume_conversation_id,
        )

    def rewind_before_user_index_with_snapshot(
        self, user_index: int, *, chat_id: str | None
    ) -> tuple[str, dict[str, Any]] | None:
        """Truncate one chat before its Nth user message and return `(recap, rollback_snapshot)`.

        The snapshot preserves removed tail messages, prior `conversationId`,
        `pastConversationIds`, `title`, and `updatedAt` so a pre-start rollback can restore the
        chat cleanly to its exact pre-edit state (F-3).
        """
        rec = self._find_by_id(chat_id)
        if rec is None:
            return None
        cut_pos = self._user_message_position(rec, user_index)
        if cut_pos is None:
            return None

        all_msgs = list(rec.get("messages") or [])
        kept = all_msgs[:cut_pos]
        snapshot: dict[str, Any] = {
            "removed_messages": copy.deepcopy(all_msgs[cut_pos:]),
            "previous_conversation_id": rec.get("conversationId"),
            "previous_past_conversation_ids": list(rec.get("pastConversationIds") or []),
            "previous_title": rec.get("title"),
            "previous_updated_at": rec.get("updatedAt"),
        }
        rec["messages"] = kept
        self._set_conversation_id(rec, None)
        self.active_chat_id = rec["id"]
        self._mark_changed(rec)
        self._save()

        recap = (
            ""
            if not kept
            else self._recap(kept, "[Earlier conversation before the edited user message:]")
        )
        return recap, snapshot

    def rewind_before_user_index(self, user_index: int, *, chat_id: str | None) -> str | None:
        """Truncate one chat right before its Nth user message for in-place Edit/Retry.

        The chat is named explicitly; the Hub-global active chat is never used, so an edit can only
        cut the chat the user is looking at (C1). Returns None (nothing changed) when the chat or the
        user message does not exist, otherwise a compact recap of earlier kept turns ("" if none)
        so a fresh `agy` process still has prior context without remembering the erased reply.
        The replaced agy conversation stays linked to the chat (C2).
        """
        res = self.rewind_before_user_index_with_snapshot(user_index, chat_id=chat_id)
        return res[0] if res is not None else None

    def record_user_message(
        self,
        *,
        prompt: str,
        display_prompt: str | None = None,
        active_tab_url: str | None = None,
        new_conversation: bool = False,
        resume_conversation_id: str | None = None,
        update_title_if_empty_msgs: bool = False,
        chat_id: str | None = None,
    ) -> dict[str, Any]:
        """Append the user's message to the chat named by chat_id (or the chat owning
        resume_conversation_id), or start a new chat. Never targets the Hub-global active chat."""
        now = int(time.time() * 1000)

        if new_conversation:
            self.active_chat_id = None
        rec, _ = self._resolve_target(
            chat_id=chat_id,
            new_conversation=new_conversation,
            resume_conversation_id=resume_conversation_id,
        )

        shown_text = redact_secrets((display_prompt or prompt or "").strip())
        host = _clean_host(active_tab_url)
        if rec is None:
            title = re.sub(r"\s+", " ", shown_text).strip()[:64] or "New chat"
            bind_conv = None
            if not new_conversation and not chat_id and resume_conversation_id:
                # Never bind a new chat to a deleted or abandoned agy conversation (C3)
                if resume_conversation_id not in self.deleted_conversation_ids:
                    bind_conv = resume_conversation_id
            rec = {
                "id": f"chat_{now}_{secrets.token_hex(3)}",
                "title": title,
                "conversationId": bind_conv,
                "host": host,
                "createdAt": now,
                "updatedAt": now,
                "messages": [],
            }
            self.chats.insert(0, rec)
            self.active_chat_id = rec["id"]
        else:
            self.active_chat_id = rec["id"]
            if host and not rec.get("host"):
                rec["host"] = host
            if update_title_if_empty_msgs and not rec.get("messages"):
                rec["title"] = re.sub(r"\s+", " ", shown_text).strip()[:64] or rec.get("title") or "New chat"

        rec.setdefault("messages", []).append(
            {"role": "user", "text": shown_text[:MAX_MESSAGE_CHARS], "ts": now}
        )
        rec["messages"] = rec["messages"][-MAX_MESSAGES_PER_CHAT:]
        rec["updatedAt"] = now
        # Initialize only this chat's streaming buffer so concurrent chats stay isolated
        self._in_flight_by_chat[rec["id"]] = {"steps": {}, "deltas": []}
        self._latest_streaming_chat_id = rec["id"]
        self._mark_changed(rec)
        self._save()
        return rec

    def bind_conversation_id(
        self, conversation_id: str | None, *, chat_id: str | None = None
    ) -> None:
        # Only bind to an actively streaming chat (never overwrite a loaded historical chat on prewarm!)
        if not conversation_id:
            return
        target_id = chat_id if isinstance(chat_id, str) and chat_id else self._latest_streaming_chat_id
        if not target_id:
            return
        if chat_id is None and target_id not in self._in_flight_by_chat:
            return
        rec = self._find_by_id(target_id)
        if rec is not None and self._set_conversation_id(rec, conversation_id):
            self._mark_changed(rec)
            self._save()

    def streaming_chat_count(self) -> int:
        """Return the number of chats currently holding in-flight streaming buffers."""
        return len(self._in_flight_by_chat)

    def clear_in_flight(
        self, *, chat_id: str | None = None, allow_fallback: bool = True
    ) -> None:
        norm_cid = chat_id if isinstance(chat_id, str) and chat_id else None
        if norm_cid is not None:
            self._in_flight_by_chat.pop(norm_cid, None)
            if self._latest_streaming_chat_id == norm_cid:
                self._latest_streaming_chat_id = next(reversed(self._in_flight_by_chat), None)
            return
        # Defense-in-depth (F-1 / HUB-P1-2): never drop a sibling chat's in-flight buffer
        # when fallback is disabled or multiple chats are streaming concurrently.
        if not allow_fallback or len(self._in_flight_by_chat) > 1:
            return
        if self._latest_streaming_chat_id is not None:
            self._in_flight_by_chat.pop(self._latest_streaming_chat_id, None)
        self._latest_streaming_chat_id = next(reversed(self._in_flight_by_chat), None)
        self._fallback_in_flight["steps"].clear()
        self._fallback_in_flight["deltas"].clear()

    def rollback_unstarted_user_message(
        self,
        chat_id: str,
        *,
        delete_if_empty: bool = False,
        rewind_snapshot: dict[str, Any] | None = None,
        pop_user_msg: bool = True,
    ) -> bool:
        """Undo a trailing user message (and optional edit-rewind) for a turn rejected pre-start (V-05 / F-3)."""
        if not chat_id:
            return False
        self.clear_in_flight(chat_id=chat_id)
        rec = self._find_by_id(chat_id)
        if rec is None:
            return False
        msgs = rec.get("messages")
        changed = False
        if pop_user_msg and isinstance(msgs, list) and msgs and msgs[-1].get("role") == "user":
            msgs.pop()
            changed = True
        if isinstance(rewind_snapshot, dict):
            removed = rewind_snapshot.get("removed_messages")
            if isinstance(removed, list) and removed:
                rec.setdefault("messages", []).extend(copy.deepcopy(removed))
                rec["messages"] = rec["messages"][-MAX_MESSAGES_PER_CHAT:]
                changed = True
            prev_conv = rewind_snapshot.get("previous_conversation_id")
            if rec.get("conversationId") != prev_conv:
                rec["conversationId"] = prev_conv
                changed = True
            prev_past = rewind_snapshot.get("previous_past_conversation_ids")
            if isinstance(prev_past, list):
                if prev_past:
                    rec["pastConversationIds"] = list(prev_past)
                else:
                    rec.pop("pastConversationIds", None)
                changed = True
            prev_title = rewind_snapshot.get("previous_title")
            if isinstance(prev_title, str) and prev_title and rec.get("title") != prev_title:
                rec["title"] = prev_title
                changed = True
            prev_updated = rewind_snapshot.get("previous_updated_at")
            if prev_updated is not None and rec.get("updatedAt") != prev_updated:
                rec["updatedAt"] = prev_updated
        if not changed:
            return False
        if delete_if_empty and not rec.get("messages"):
            self.chats = [c for c in self.chats if c.get("id") != chat_id]
            if self.active_chat_id == chat_id:
                self.active_chat_id = self.chats[0]["id"] if self.chats else None
            self._save()
            return True
        self._mark_changed(rec)
        self._save()
        return True

    def record_tool_step(
        self, payload: dict[str, Any], *, chat_id: str | None = None
    ) -> None:
        raw_cid = chat_id or (payload.get("chat_id") if isinstance(payload, dict) else None)
        target_id = raw_cid if isinstance(raw_cid, str) and raw_cid else self._latest_streaming_chat_id
        buf = (
            self._in_flight_by_chat.setdefault(target_id, {"steps": {}, "deltas": []})
            if target_id
            else self._fallback_in_flight
        )
        steps = buf["steps"]
        step_idx = payload.get("step_index")
        key = f"step:{step_idx}" if step_idx is not None else f"s:{len(steps) + 1}"
        tname = str(payload.get("tool_name") or "")
        steps[key] = {
            "tool_name": payload.get("tool_name"),
            "state": payload.get("state"),
            "step_index": step_idx,
            "duration_seconds": payload.get("duration_seconds"),
            "parameters": redact_tool_args(tname, payload.get("parameters")),
            "error": redact_secrets(str(payload["error"])) if payload.get("error") else None,
        }

    def record_delta(self, delta: str, *, chat_id: str | None = None) -> None:
        if not delta:
            return
        target_id = chat_id if isinstance(chat_id, str) and chat_id else self._latest_streaming_chat_id
        buf = (
            self._in_flight_by_chat.setdefault(target_id, {"steps": {}, "deltas": []})
            if target_id
            else self._fallback_in_flight
        )
        buf["deltas"].append(delta)

    def record_assistant_result(
        self,
        response: str,
        conversation_id: str | None = None,
        *,
        chat_id: str | None = None,
    ) -> bool:
        target_id = chat_id if isinstance(chat_id, str) and chat_id else self._latest_streaming_chat_id
        if target_id and target_id in self._in_flight_by_chat:
            buf = self._in_flight_by_chat.pop(target_id)
            if self._latest_streaming_chat_id == target_id:
                self._latest_streaming_chat_id = next(reversed(self._in_flight_by_chat), None)
        else:
            buf = {
                "steps": dict(self._fallback_in_flight["steps"]),
                "deltas": list(self._fallback_in_flight["deltas"]),
            }
            self._fallback_in_flight["steps"].clear()
            self._fallback_in_flight["deltas"].clear()
            if self._latest_streaming_chat_id == target_id:
                self._latest_streaming_chat_id = next(reversed(self._in_flight_by_chat), None)

        final_text = (response or "").strip() or "".join(buf["deltas"]).strip()
        steps = list(buf["steps"].values())[-30:]
        resolved_chat_id = target_id or self.active_chat_id

        rec = self._find_by_id(resolved_chat_id)
        if rec is None and conversation_id:
            rec = self._find_by_conversation_id(conversation_id)
        if rec is None:
            return False
        if conversation_id and self._set_conversation_id(rec, conversation_id):
            self._mark_changed(rec)
        if not final_text:
            self._save()
            return False

        now = int(time.time() * 1000)
        rec.setdefault("messages", []).append(
            {
                "role": "assistant",
                "text": redact_secrets(final_text)[:MAX_MESSAGE_CHARS],
                "steps": steps,
                "ts": now,
            }
        )
        rec["messages"] = rec["messages"][-MAX_MESSAGES_PER_CHAT:]
        rec["updatedAt"] = now
        self._mark_changed(rec)
        self._save()
        return True

    def record_canceled_partial(
        self, *, chat_id: str | None = None, allow_fallback: bool = True
    ) -> bool:
        norm_cid = chat_id if isinstance(chat_id, str) and chat_id else None
        # Defense-in-depth (F-1 / HUB-P1-2): never commit/drop a sibling chat's partial deltas
        # when chat_id is missing and fallback is disabled or multiple chats are streaming.
        if norm_cid is None and (not allow_fallback or len(self._in_flight_by_chat) > 1):
            return False
        target_id = norm_cid if norm_cid is not None else self._latest_streaming_chat_id
        if target_id is None and not allow_fallback:
            return False
        buf = self._in_flight_by_chat.get(target_id) if target_id else self._fallback_in_flight
        partial = "".join((buf or {}).get("deltas") or []).strip()
        if not partial:
            self.clear_in_flight(chat_id=target_id, allow_fallback=allow_fallback)
            return False
        return self.record_assistant_result(partial + "\n\n_(Paused)_", chat_id=target_id)

    def clear_active(self) -> None:
        self.active_chat_id = None
        self._sync_db_delta()

    # --- Per-site persistent instructions ---

    def _quarantine_site_instructions(self) -> None:
        try:
            quarantine = self.site_instructions_path.with_name(
                f"site_instructions.json.corrupt.{int(time.time())}.{secrets.token_hex(2)}"
            )
            os.replace(self.site_instructions_path, quarantine)
            os.chmod(quarantine, 0o600)
        except OSError:
            pass

    def _normalize_site_rules(
        self,
        raw_rules: list[Any],
        *,
        existing_by_id: dict[str, dict[str, Any]] | None = None,
        preserve_ts: bool = False,
    ) -> list[dict[str, Any]]:
        now = int(time.time() * 1000)
        out: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for item in raw_rules:
            if len(out) >= MAX_SITE_INSTRUCTIONS:
                break
            if not isinstance(item, dict):
                continue
            pattern = _normalize_site_pattern(item.get("pattern"))
            if not pattern:
                continue
            raw_instr = item.get("instructions") if "instructions" in item else item.get("instruction")
            instructions = redact_secrets(str(raw_instr or "")).strip()[:MAX_SITE_INSTRUCTION_CHARS]
            if not instructions:
                continue
            enabled = bool(item.get("enabled", True))
            raw_id = str(item.get("id") or "").strip()
            if _SAFE_RULE_ID_RE.fullmatch(raw_id) and raw_id not in seen_ids:
                rule_id = raw_id
            else:
                rule_id = f"site_{secrets.token_hex(6)}"
            seen_ids.add(rule_id)
            raw_ts = item.get("updatedAt")
            if preserve_ts and isinstance(raw_ts, int) and not isinstance(raw_ts, bool):
                updated_at = raw_ts
            elif existing_by_id and rule_id in existing_by_id:
                prev = existing_by_id[rule_id]
                prev_ts = prev.get("updatedAt")
                if (
                    prev.get("pattern") == pattern
                    and prev.get("instructions") == instructions
                    and bool(prev.get("enabled", True)) == enabled
                    and isinstance(prev_ts, int)
                    and not isinstance(prev_ts, bool)
                ):
                    updated_at = prev_ts
                else:
                    updated_at = now
            else:
                updated_at = now
            out.append(
                {
                    "id": rule_id,
                    "pattern": pattern,
                    "instructions": instructions,
                    "enabled": enabled,
                    "updatedAt": updated_at,
                }
            )
        return out

    def _load_site_instructions(self) -> None:
        db_rules = self.db.load_site_instructions()
        migrated = self.db.get_meta("site_instructions_migrated") == "1"
        if db_rules or migrated:
            with self._site_lock:
                self.site_instructions = self._normalize_site_rules(db_rules, preserve_ts=True)
                self._db_site_migrated = True
            return

        if not self.site_instructions_path.exists():
            return
        try:
            data = json.loads(self.site_instructions_path.read_text(encoding="utf-8"))
        except Exception:
            self._quarantine_site_instructions()
            return
        if isinstance(data, dict) and isinstance(data.get("instructions"), list):
            raw_list = data["instructions"]
        elif isinstance(data, list):
            raw_list = data
        else:
            self._quarantine_site_instructions()
            return
        with self._site_lock:
            self.site_instructions = self._normalize_site_rules(raw_list, preserve_ts=True)
            self.db.save_site_instructions(self.site_instructions, mark_migrated=True, sync=True)
            self._db_site_migrated = True

    def list_site_instructions(self) -> list[dict[str, Any]]:
        with self._site_lock:
            return [dict(r) for r in self.site_instructions]

    def save_site_instructions(self, raw_rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not isinstance(raw_rules, list):
            raise ValueError("site instructions must be a list")
        with self._site_lock:
            existing_by_id = {
                str(r["id"]): r for r in self.site_instructions if isinstance(r, dict) and r.get("id")
            }
            normalized = self._normalize_site_rules(raw_rules, existing_by_id=existing_by_id)
            self.site_instructions = normalized
            self._db_site_migrated = True
            self.db.save_site_instructions(normalized, mark_migrated=True)
            out = [dict(r) for r in normalized]
        self._schedule_site_instructions_json_write()
        return out

    def quarantine_site_instructions(self) -> int:
        """Disable all enabled site instructions on control-key rotation (P1-3).

        Prevents hidden prompt-injection rules written during a transient extension disconnect
        from surviving silently under a new browser control key. Returns count disabled.
        """
        with self._site_lock:
            changed = 0
            now = int(time.time() * 1000)
            for rule in self.site_instructions:
                if rule.get("enabled", True):
                    rule["enabled"] = False
                    rule["quarantined"] = True
                    rule["updatedAt"] = now
                    changed += 1
            if not changed:
                return 0
            self._db_site_migrated = True
            self.db.save_site_instructions(self.site_instructions, mark_migrated=True)
        self._schedule_site_instructions_json_write()
        return changed

    def match_site_instructions(self, hosts: list[str]) -> list[dict[str, Any]]:
        norm_hosts = [
            h.lower().strip().strip("[]").rstrip(".")
            for h in (hosts or [])
            if isinstance(h, str) and h.strip()
        ]
        if not norm_hosts:
            return []
        with self._site_lock:
            rules = list(self.site_instructions)
        matched: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for rule in rules:
            if not rule.get("enabled", True):
                continue
            rid = str(rule.get("id") or "")
            if rid and rid in seen_ids:
                continue
            pat = str(rule.get("pattern") or "")
            if pat and any(_matches_any_pattern(h, [pat]) for h in norm_hosts):
                if rid:
                    seen_ids.add(rid)
                matched.append(dict(rule))
        return matched

    # --- Chat pin, rename, listing & CRUD ---

    def rename_chat(self, chat_id: str, title: str) -> dict[str, Any] | None:
        rec = self._find_by_id(chat_id)
        if rec is None:
            return None
        cleaned = redact_secrets(re.sub(r"\s+", " ", str(title or "")).strip()).strip()[
            :MAX_CHAT_TITLE_CHARS
        ]
        if not cleaned:
            return None
        rec["title"] = cleaned
        self._mark_changed(rec)
        self._save()
        return self._copy_record(rec)

    def pin_chat(self, chat_id: str, pinned: bool) -> dict[str, Any] | None:
        rec = self._find_by_id(chat_id)
        if rec is None:
            return None
        rec["pinned"] = bool(pinned)
        self._mark_changed(rec)
        self._save()
        return self._copy_record(rec)

    def list_summaries(self) -> list[dict[str, Any]]:
        self.chats.sort(
            key=lambda c: (not bool(c.get("pinned", False)), -int(c.get("updatedAt") or c.get("createdAt") or 0))
        )
        return [
            {
                "id": c["id"],
                "title": c.get("title") or "Untitled chat",
                "host": c.get("host") or "",
                "conversationId": c.get("conversationId"),
                "updatedAt": int(c.get("updatedAt") or c.get("createdAt") or 0),
                "messageCount": len(c.get("messages") or []),
                "pinned": bool(c.get("pinned", False)),
            }
            for c in self.chats
        ]

    def search_chats(self, query: str, limit: int = 30) -> list[dict[str, Any]]:
        """Full-text SQLite FTS5 search across chat titles and message bodies."""
        if not isinstance(query, str) or not query.strip():
            return []
        self._sync_db_delta()
        hits = self.db.search_chats(query, limit=limit)
        out: list[dict[str, Any]] = []
        for h in hits:
            cid = str(h["id"])
            rec = self._find_by_id(cid)
            if rec is not None:
                out.append(
                    {
                        "id": cid,
                        "title": rec.get("title") or "Untitled chat",
                        "host": rec.get("host") or "",
                        "conversationId": rec.get("conversationId"),
                        "updatedAt": int(rec.get("updatedAt") or rec.get("createdAt") or 0),
                        "messageCount": len(rec.get("messages") or []),
                        "pinned": bool(rec.get("pinned", False)),
                        "matchSnippet": str(h.get("matchSnippet") or ""),
                    }
                )
            else:
                out.append(
                    {
                        "id": cid,
                        "title": str(h.get("title") or "Untitled chat"),
                        "host": str(h.get("host") or ""),
                        "conversationId": h.get("conversationId"),
                        "updatedAt": int(h.get("updatedAt") or 0),
                        "messageCount": int(h.get("messageCount") or 0),
                        "pinned": bool(h.get("pinned", False)),
                        "matchSnippet": str(h.get("matchSnippet") or ""),
                    }
                )
        return out

    def load_chat(self, chat_id: str) -> dict[str, Any] | None:
        found = self._find_by_id(chat_id)
        if found is None:
            return None
        self.active_chat_id = found["id"]
        # Only update kv_meta in SQLite WAL (and sync any externally appended record); never rewrite chats.json
        self._sync_db_delta()
        return found

    def delete_chat(self, chat_id: str) -> bool:
        found = self._find_by_id(chat_id)
        if found is None:
            return False
        # Tombstone every agy conversation this chat ever used, including edited-away ones (C2)
        self._tombstone(found.get("conversationId"))
        for past in self._past_ids(found):
            self._tombstone(past)
        self.clear_in_flight(chat_id=chat_id)
        if chat_id in self._changed_ids:
            self._changed_ids.remove(chat_id)
        self.chats = [c for c in self.chats if c.get("id") != chat_id]
        if self.active_chat_id == chat_id:
            self.active_chat_id = None
        self._save()
        return True
