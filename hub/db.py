"""Unified SQLite 3.50 WAL + FTS5 persistence layer for Antigravity in Chrome Hub.

Design guarantees:
- Strictly private permissions: runtime directory `0700`, `hub.db` (and `-wal`/`-shm`) `0600`.
- WAL mode (`PRAGMA journal_mode=WAL; synchronous=NORMAL; busy_timeout=5000; foreign_keys=ON;`).
- Dedicated single-writer background daemon thread (`_WriterThread`) owning the SQLite
  connection so writes from the FastAPI asyncio event loop NEVER block on disk I/O,
  `fsync`, or `flock`.
- Synchronous inline/blocking completion when `sync=True` or when no asyncio event loop
  is running (CLI scripts and pure sync unit tests), plus `flush()` / `aflush()` barriers.
- Full-text search across chat titles and all message bodies via FTS5 (`messages_fts`
  with `unicode61` tokenizer, BM25 ranking, pinned priority, and highlighted snippets).
"""

from __future__ import annotations

import asyncio
import atexit
import fnmatch
import json
import math
import os
import queue
import re
import sqlite3
import sys
import threading
import time
import weakref
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from hub.storage import ensure_private_dir

SCHEMA_VERSION = 1

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS chats (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL DEFAULT '',
    conversation_id TEXT,
    host TEXT NOT NULL DEFAULT '',
    pinned INTEGER NOT NULL DEFAULT 0,
    past_conv_ids_json TEXT NOT NULL DEFAULT '[]',
    created_at INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_id TEXT NOT NULL REFERENCES chats(id) ON DELETE CASCADE,
    idx INTEGER NOT NULL,
    role TEXT NOT NULL,
    text TEXT NOT NULL,
    steps_json TEXT,
    ts INTEGER
);

CREATE INDEX IF NOT EXISTS idx_messages_chat_idx ON messages(chat_id, idx);

CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
    chat_id UNINDEXED,
    title,
    text,
    tokenize='unicode61'
);

CREATE TABLE IF NOT EXISTS deleted_conversations (
    conv_id TEXT PRIMARY KEY,
    deleted_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS kv_meta (
    key TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS site_instructions (
    id TEXT PRIMARY KEY,
    pattern TEXT NOT NULL,
    instructions TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    updated_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS agent_clipboard (
    scope TEXT NOT NULL,
    slot TEXT NOT NULL,
    text TEXT NOT NULL,
    updated_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (scope, slot)
);

CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL DEFAULT 0,
    source_key TEXT,
    tool TEXT,
    origin TEXT,
    decision TEXT,
    ok INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    detail TEXT
);

CREATE INDEX IF NOT EXISTS idx_audit_events_ts ON audit_events(ts DESC);

CREATE TABLE IF NOT EXISTS telemetry_turns (
    turn_id TEXT PRIMARY KEY,
    chat_id TEXT,
    conversation_id TEXT,
    model TEXT,
    policy_mode TEXT,
    host TEXT,
    status TEXT,
    wall_ms INTEGER,
    model_ms INTEGER,
    init_ms INTEGER,
    tool_calls INTEGER NOT NULL DEFAULT 0,
    error_count INTEGER NOT NULL DEFAULT 0,
    ts INTEGER NOT NULL DEFAULT 0,
    summary_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_telemetry_turns_ts ON telemetry_turns(ts DESC);

CREATE TABLE IF NOT EXISTS telemetry_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL DEFAULT 0,
    turn_id TEXT,
    event_type TEXT,
    payload_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_telemetry_events_turn ON telemetry_events(turn_id);
CREATE INDEX IF NOT EXISTS idx_telemetry_events_ts ON telemetry_events(ts DESC);

CREATE TABLE IF NOT EXISTS semantic_memory (
    id TEXT PRIMARY KEY,
    scope TEXT NOT NULL,
    category TEXT NOT NULL,
    summary TEXT NOT NULL,
    tags TEXT NOT NULL DEFAULT '',
    source_chat_id TEXT,
    confidence REAL NOT NULL DEFAULT 0.8,
    use_count INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    last_recalled_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_semantic_memory_scope ON semantic_memory(scope, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_semantic_memory_updated ON semantic_memory(updated_at DESC);

CREATE VIRTUAL TABLE IF NOT EXISTS semantic_memory_fts USING fts5(
    id UNINDEXED,
    scope,
    category,
    summary,
    tags,
    tokenize='unicode61'
);
"""


def _has_running_event_loop() -> bool:
    try:
        asyncio.get_running_loop()
        return True
    except RuntimeError:
        return False


def _enforce_db_permissions(db_path: Path) -> None:
    """Restrict hub.db and its WAL/SHM sidecars to owner read/write (0600)."""
    for candidate in (
        db_path,
        Path(f"{db_path}-wal"),
        Path(f"{db_path}-shm"),
    ):
        try:
            if candidate.exists():
                os.chmod(candidate, 0o600)
        except OSError:
            pass


def _copy_chat_record(rec: dict[str, Any]) -> dict[str, Any]:
    """Snapshot a chat record so caller mutations cannot race background SQLite writes."""
    out = dict(rec)
    out["messages"] = [dict(m) for m in (rec.get("messages") or []) if isinstance(m, dict)]
    if isinstance(rec.get("pastConversationIds"), list):
        out["pastConversationIds"] = [str(p) for p in rec["pastConversationIds"] if p]
    return out


_MEMORY_TOKEN_RE = re.compile(r"[^\W_]+", re.UNICODE)
_MEMORY_STOP_WORDS = frozenset(
    {
        "a", "an", "the", "is", "are", "was", "were", "be", "been", "being",
        "to", "of", "in", "on", "for", "with", "at", "by", "from", "as",
        "this", "that", "these", "those", "it", "its", "can", "could",
        "would", "should", "may", "might", "will", "shall", "please",
        "me", "my", "you", "your", "i", "we", "our", "they", "their",
        "do", "does", "did", "have", "has", "had", "and", "or", "but",
        "not", "if", "about", "into", "what", "which", "who", "how",
        "when", "where", "why", "here", "there", "just", "now", "page",
    }
)


def _extract_memory_query_tokens(raw_query: str, *, max_tokens: int = 16) -> list[str]:
    """Extract clean non-stopword alphanumeric query tokens for FTS5 OR matching and overlap scoring."""
    if not isinstance(raw_query, str):
        return []
    raw_tokens = [
        tok.lower()
        for tok in _MEMORY_TOKEN_RE.findall(raw_query.replace("\x00", " "))
        if len(tok) >= 2
    ]
    if not raw_tokens:
        return []
    deduped_content: list[str] = []
    seen: set[str] = set()
    for tok in raw_tokens:
        if tok not in _MEMORY_STOP_WORDS and tok not in seen:
            seen.add(tok)
            deduped_content.append(tok)
            if len(deduped_content) >= max_tokens:
                break
    return deduped_content


def _build_memory_fts5_query(tokens: list[str]) -> str:
    if not tokens:
        return ""
    return " OR ".join(f'"{tok}"*' for tok in tokens)


def _match_memory_scope(mem_scope: str, requested_scopes: list[str]) -> str:
    """Return match tier: 'exact', 'wildcard', 'global', or '' (no match)."""
    ms = (mem_scope or "").strip().lower().rstrip(".")
    if not ms:
        return ""
    if ms == "global":
        return "global" if "global" in requested_scopes else ""
    best = ""
    for req in requested_scopes:
        if not req or req == "global":
            continue
        if ms == req:
            return "exact"
        if "*" in ms or "?" in ms:
            if fnmatch.fnmatchcase(req, ms) or (ms.startswith("*.") and req == ms[2:]):
                best = "wildcard"
        if "*" in req or "?" in req:
            if fnmatch.fnmatchcase(ms, req) or (req.startswith("*.") and ms == req[2:]):
                best = "wildcard"
    return best


def _row_to_memory_dict(r: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": str(r["id"]),
        "scope": str(r["scope"]),
        "category": str(r["category"]),
        "summary": str(r["summary"]),
        "tags": str(r["tags"] or ""),
        "source_chat_id": str(r["source_chat_id"]) if r["source_chat_id"] is not None else None,
        "confidence": float(r["confidence"]) if r["confidence"] is not None else 0.8,
        "use_count": int(r["use_count"] or 0),
        "created_at": int(r["created_at"] or 0),
        "updated_at": int(r["updated_at"] or 0),
        "last_recalled_at": int(r["last_recalled_at"]) if r["last_recalled_at"] is not None else None,
    }


def _copy_memory_record(rec: dict[str, Any]) -> dict[str, Any]:
    """Snapshot and normalize a semantic_memory record before queueing to SQLite WAL."""
    now_ms = int(time.time() * 1000)
    raw_tags = rec.get("tags")
    if isinstance(raw_tags, (list, tuple, set)):
        tags_str = " ".join(str(t).strip() for t in raw_tags if str(t).strip())
    else:
        tags_str = str(raw_tags or "").strip()
    raw_conf = rec.get("confidence", 0.8)
    try:
        conf = max(0.0, min(1.0, float(raw_conf)))
    except (TypeError, ValueError):
        conf = 0.8
    raw_use = rec.get("use_count", 0)
    try:
        use_count = max(0, int(raw_use))
    except (TypeError, ValueError):
        use_count = 0
    created_at = int(rec.get("created_at") or rec.get("updated_at") or now_ms)
    updated_at = int(rec.get("updated_at") or created_at)
    raw_recalled = rec.get("last_recalled_at")
    last_recalled_at = (
        int(raw_recalled)
        if isinstance(raw_recalled, (int, float)) and not isinstance(raw_recalled, bool)
        else None
    )
    src_chat = rec.get("source_chat_id")
    return {
        "id": str(rec.get("id") or "").strip(),
        "scope": str(rec.get("scope") or "global").strip().lower(),
        "category": str(rec.get("category") or "context").strip().lower(),
        "summary": str(rec.get("summary") or "").strip()[:320],
        "tags": tags_str[:512],
        "source_chat_id": str(src_chat) if src_chat else None,
        "confidence": conf,
        "use_count": use_count,
        "created_at": created_at,
        "updated_at": updated_at,
        "last_recalled_at": last_recalled_at,
    }


def _upsert_memory_tx(conn: sqlite3.Connection, snap: dict[str, Any]) -> None:
    mid = snap["id"]
    if not mid or not snap["summary"]:
        return
    conn.execute(
        """
        INSERT INTO semantic_memory (
            id, scope, category, summary, tags, source_chat_id,
            confidence, use_count, created_at, updated_at, last_recalled_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            scope = excluded.scope,
            category = excluded.category,
            summary = excluded.summary,
            tags = excluded.tags,
            source_chat_id = COALESCE(excluded.source_chat_id, semantic_memory.source_chat_id),
            confidence = excluded.confidence,
            use_count = MAX(semantic_memory.use_count, excluded.use_count),
            updated_at = excluded.updated_at,
            last_recalled_at = COALESCE(excluded.last_recalled_at, semantic_memory.last_recalled_at)
        """,
        (
            mid,
            snap["scope"],
            snap["category"],
            snap["summary"],
            snap["tags"],
            snap["source_chat_id"],
            snap["confidence"],
            snap["use_count"],
            snap["created_at"],
            snap["updated_at"],
            snap["last_recalled_at"],
        ),
    )
    conn.execute("DELETE FROM semantic_memory_fts WHERE id = ?", (mid,))
    conn.execute(
        """
        INSERT INTO semantic_memory_fts (id, scope, category, summary, tags)
        VALUES (?, ?, ?, ?, ?)
        """,
        (mid, snap["scope"], snap["category"], snap["summary"], snap["tags"]),
    )


def _build_fts5_query(raw_query: str) -> str:
    """Sanitize arbitrary user text into a safe FTS5 prefix-match query string."""
    if not isinstance(raw_query, str):
        return ""
    tokens: list[str] = []
    for part in raw_query.replace("\x00", " ").strip().split():
        cleaned = part.replace('"', "").replace("*", "").strip()
        if cleaned and any(ch.isalnum() for ch in cleaned):
            tokens.append(f'"{cleaned}"*')
    return " ".join(tokens)


@dataclass
class _WorkItem:
    fn: Callable[[sqlite3.Connection], Any] | None
    is_write: bool
    done: threading.Event | None
    result_box: list[Any] | None
    error_box: list[BaseException] | None


class _WriterThread(threading.Thread):
    """Single daemon thread owning the Hub SQLite WAL connection and FIFO write queue."""

    def __init__(self, db_path: Path) -> None:
        super().__init__(name="hub-db-writer", daemon=True)
        self.db_path = db_path
        self._queue: queue.SimpleQueue[_WorkItem | None] = queue.SimpleQueue()
        self._ready = threading.Event()
        self._init_error: BaseException | None = None
        self.conn: sqlite3.Connection | None = None
        self._stopped = threading.Event()
        self._wal_perms_checked = False

    def start_and_wait(self) -> None:
        self.start()
        self._ready.wait()
        if self._init_error is not None:
            raise self._init_error

    def _open_connection(self) -> sqlite3.Connection:
        ensure_private_dir(self.db_path.parent)
        if not self.db_path.exists():
            fd = os.open(str(self.db_path), os.O_CREAT | os.O_RDWR, 0o600)
            os.close(fd)
        else:
            try:
                os.chmod(self.db_path, 0o600)
            except OSError:
                pass

        conn = sqlite3.connect(str(self.db_path), timeout=5.0, check_same_thread=True)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.executescript(_SCHEMA_SQL)
        conn.execute(
            "INSERT OR IGNORE INTO kv_meta(key, value) VALUES ('schema_version', ?)",
            (str(SCHEMA_VERSION),),
        )
        conn.commit()
        _enforce_db_permissions(self.db_path)
        return conn

    def submit(
        self,
        fn: Callable[[sqlite3.Connection], Any] | None,
        *,
        is_write: bool,
        sync: bool,
        timeout: float | None = None,
    ) -> Any:
        if self._stopped.is_set():
            raise RuntimeError("HubDatabase is closed")

        # Re-entrant call from inside the writer thread executes directly to avoid deadlock
        if threading.current_thread() is self:
            if fn is None or self.conn is None:
                return None
            if is_write:
                with self.conn:
                    return fn(self.conn)
            return fn(self.conn)

        if not sync:
            self._queue.put(_WorkItem(fn=fn, is_write=is_write, done=None, result_box=None, error_box=None))
            return None

        done = threading.Event()
        result_box: list[Any] = []
        error_box: list[BaseException] = []
        self._queue.put(
            _WorkItem(fn=fn, is_write=is_write, done=done, result_box=result_box, error_box=error_box)
        )
        completed = done.wait(timeout=timeout)
        if not completed:
            return False if fn is None else None
        if error_box:
            raise error_box[0]
        if fn is None:
            return True
        return result_box[0] if result_box else None

    def stop(self, timeout: float = 5.0) -> None:
        if self._stopped.is_set():
            return
        try:
            self.submit(None, is_write=False, sync=True, timeout=timeout)
        except Exception:
            pass
        self._stopped.set()
        self._queue.put(None)
        if self.is_alive() and threading.current_thread() is not self:
            self.join(timeout=timeout)

    def run(self) -> None:
        try:
            self.conn = self._open_connection()
        except BaseException as exc:  # pragma: no cover - surfaced to caller
            self._init_error = exc
            self._stopped.set()
            self._ready.set()
            return
        self._ready.set()

        try:
            while True:
                item = self._queue.get()
                if item is None:
                    break
                try:
                    if item.fn is not None:
                        if item.is_write:
                            with self.conn:
                                res = item.fn(self.conn)
                            if not self._wal_perms_checked:
                                _enforce_db_permissions(self.db_path)
                                self._wal_perms_checked = True
                        else:
                            res = item.fn(self.conn)
                        if item.result_box is not None:
                            item.result_box.append(res)
                except BaseException as exc:
                    if item.error_box is not None:
                        item.error_box.append(exc)
                    else:
                        try:
                            sys.stderr.write(f"[antigravity-chrome] hub.db write failed: {exc!r}\n")
                        except Exception:
                            pass
                finally:
                    if item.done is not None:
                        item.done.set()
        finally:
            self._stopped.set()
            if self.conn is not None:
                try:
                    self.conn.close()
                except Exception:
                    pass
                self.conn = None
            _enforce_db_permissions(self.db_path)


def _close_writer_weak(writer_ref: weakref.ReferenceType[_WriterThread]) -> None:
    writer = writer_ref()
    if writer is not None:
        try:
            writer.stop(timeout=2.0)
        except Exception:
            pass


def _upsert_chat_tx(conn: sqlite3.Connection, rec: dict[str, Any]) -> None:
    chat_id = str(rec["id"])
    title = str(rec.get("title") or "")
    conv_id = rec.get("conversationId")
    conv_id_str = str(conv_id) if conv_id else None
    host = str(rec.get("host") or "")
    pinned = 1 if rec.get("pinned") else 0
    past_ids = rec.get("pastConversationIds")
    past_json = json.dumps(
        [str(p) for p in past_ids if p] if isinstance(past_ids, list) else [],
        ensure_ascii=False,
    )
    created_at = int(rec.get("createdAt") or rec.get("updatedAt") or 0)
    updated_at = int(rec.get("updatedAt") or created_at)

    conn.execute(
        """
        INSERT INTO chats (
            id, title, conversation_id, host, pinned, past_conv_ids_json, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            title = excluded.title,
            conversation_id = excluded.conversation_id,
            host = excluded.host,
            pinned = excluded.pinned,
            past_conv_ids_json = excluded.past_conv_ids_json,
            created_at = excluded.created_at,
            updated_at = excluded.updated_at
        """,
        (chat_id, title, conv_id_str, host, pinned, past_json, created_at, updated_at),
    )

    conn.execute("DELETE FROM messages WHERE chat_id = ?", (chat_id,))
    conn.execute("DELETE FROM messages_fts WHERE chat_id = ?", (chat_id,))

    messages = [m for m in (rec.get("messages") or []) if isinstance(m, dict)]
    if messages:
        msg_rows = []
        fts_rows = []
        for idx, msg in enumerate(messages):
            role = str(msg.get("role") or "")
            text = str(msg.get("text") or "")
            steps_json = (
                json.dumps(msg["steps"], ensure_ascii=False)
                if "steps" in msg and msg["steps"] is not None
                else None
            )
            raw_ts = msg.get("ts")
            ts_val = int(raw_ts) if isinstance(raw_ts, (int, float)) and not isinstance(raw_ts, bool) else None
            msg_rows.append((chat_id, idx, role, text, steps_json, ts_val))
            fts_rows.append((chat_id, title, text))
        conn.executemany(
            "INSERT INTO messages (chat_id, idx, role, text, steps_json, ts) VALUES (?, ?, ?, ?, ?, ?)",
            msg_rows,
        )
        conn.executemany(
            "INSERT INTO messages_fts (chat_id, title, text) VALUES (?, ?, ?)",
            fts_rows,
        )
    else:
        conn.execute(
            "INSERT INTO messages_fts (chat_id, title, text) VALUES (?, ?, ?)",
            (chat_id, title, ""),
        )


def _delete_chat_tx(conn: sqlite3.Connection, chat_id: str, tombstones: list[str] | None = None) -> bool:
    conn.execute("DELETE FROM messages_fts WHERE chat_id = ?", (chat_id,))
    cur = conn.execute("DELETE FROM chats WHERE id = ?", (chat_id,))
    if tombstones:
        now_ms = int(time.time() * 1000)
        conn.executemany(
            "INSERT OR IGNORE INTO deleted_conversations (conv_id, deleted_at) VALUES (?, ?)",
            [(str(cid), now_ms) for cid in tombstones if cid],
        )
    return cur.rowcount > 0


class HubDatabase:
    """Thread/async-safe unified SQLite 3.50 WAL + FTS5 database for Hub persistence."""

    def __init__(self, runtime_dir: Path, *, db_name: str = "hub.db") -> None:
        self.runtime_dir = Path(runtime_dir)
        self.db_path = self.runtime_dir / db_name
        self._close_lock = threading.Lock()
        self._closed = False
        self._read_local = threading.local()
        self._read_conns_lock = threading.Lock()
        self._read_conns: list[sqlite3.Connection] = []
        self._meta_lock = threading.Lock()
        self._meta_cache: dict[str, str | None] = {}
        self._writer = _WriterThread(self.db_path)
        self._writer.start_and_wait()
        self._atexit_ref = weakref.ref(self._writer)
        atexit.register(_close_writer_weak, self._atexit_ref)

    @property
    def is_closed(self) -> bool:
        return self._closed

    def _should_sync(self, sync: bool | None) -> bool:
        if sync is not None:
            return sync
        return not _has_running_event_loop()

    def enqueue(
        self,
        fn: Callable[[sqlite3.Connection], Any],
        *,
        sync: bool | None = None,
    ) -> Any:
        """Queue a SQLite write transaction onto the dedicated writer thread.

        Runs asynchronously (zero event-loop blocking) when called from a running asyncio
        loop with `sync=None` / `sync=False`, and synchronously when `sync=True` or no
        event loop is running.
        """
        if self._closed:
            return None
        return self._writer.submit(fn, is_write=True, sync=self._should_sync(sync))

    def _get_read_conn(self) -> sqlite3.Connection:
        """Return a per-thread read-only WAL SQLite connection (never blocks behind writer FIFO)."""
        conn: sqlite3.Connection | None = getattr(self._read_local, "conn", None)
        if conn is not None:
            return conn
        uri = f"{self.db_path.resolve().as_uri()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=5.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only=ON;")
        conn.execute("PRAGMA busy_timeout=5000;")
        with self._read_conns_lock:
            if self._closed:
                conn.close()
                raise RuntimeError("HubDatabase is closed")
            self._read_conns.append(conn)
        self._read_local.conn = conn
        return conn

    def _query(self, fn: Callable[[sqlite3.Connection], Any]) -> Any:
        if self._closed:
            return None
        if threading.current_thread() is self._writer:
            if self._writer.conn is None:
                return None
            return fn(self._writer.conn)
        conn = self._get_read_conn()
        return fn(conn)

    async def aquery(self, fn: Callable[[sqlite3.Connection], Any]) -> Any:
        """Execute a read-only WAL query off the asyncio event loop."""
        if self._closed:
            return None
        return await asyncio.to_thread(self._query, fn)

    def flush(self, timeout: float = 5.0) -> bool:
        """Block until all previously enqueued SQLite writes have committed."""
        if self._closed:
            return True
        return bool(self._writer.submit(None, is_write=False, sync=True, timeout=timeout))

    async def aflush(self, timeout: float = 5.0) -> bool:
        """Await completion of all queued SQLite writes without blocking the event loop."""
        if self._closed:
            return True
        return await asyncio.to_thread(self.flush, timeout)

    def close(self) -> None:
        """Flush pending writes, stop the background writer thread, and close SQLite."""
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
        self._writer.stop(timeout=5.0)
        with self._read_conns_lock:
            conns = list(self._read_conns)
            self._read_conns.clear()
        self._read_local = threading.local()
        for conn in conns:
            try:
                conn.close()
            except Exception:
                pass
        with self._meta_lock:
            self._meta_cache.clear()

    def journal_mode(self) -> str:
        res = self._query(lambda conn: str(conn.execute("PRAGMA journal_mode;").fetchone()[0]))
        return str(res or "")

    # --- Key-value metadata ---

    def set_meta(self, key: str, value: str | None, *, sync: bool | None = None) -> None:
        k = str(key)
        v = None if value is None else str(value)
        with self._meta_lock:
            self._meta_cache[k] = v

        def _tx(conn: sqlite3.Connection) -> None:
            if v is None:
                conn.execute("DELETE FROM kv_meta WHERE key = ?", (k,))
            else:
                conn.execute(
                    "INSERT INTO kv_meta (key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (k, v),
                )

        self.enqueue(_tx, sync=sync)

    def get_meta(self, key: str, default: str | None = None) -> str | None:
        k = str(key)
        with self._meta_lock:
            if k in self._meta_cache:
                cached = self._meta_cache[k]
                return default if cached is None else cached

        def _q(conn: sqlite3.Connection) -> str | None:
            row = conn.execute("SELECT value FROM kv_meta WHERE key = ?", (k,)).fetchone()
            return str(row[0]) if row is not None and row[0] is not None else None

        res = self._query(_q)
        val = None if res is None else str(res)
        with self._meta_lock:
            self._meta_cache[k] = val
        return default if val is None else val

    # --- Chats, Messages & FTS5 Search ---

    def upsert_chat(self, rec: dict[str, Any], *, sync: bool | None = None) -> None:
        snap = _copy_chat_record(rec)
        self.enqueue(lambda conn: _upsert_chat_tx(conn, snap), sync=sync)

    def delete_chat(
        self,
        chat_id: str,
        *,
        tombstones: list[str] | None = None,
        sync: bool | None = None,
    ) -> bool:
        cid = str(chat_id)
        tombs = [str(t) for t in tombstones if t] if tombstones else None
        res = self.enqueue(lambda conn: _delete_chat_tx(conn, cid, tombs), sync=sync)
        return bool(res) if res is not None else True

    def add_deleted_conversations(
        self,
        conv_ids: list[str],
        *,
        sync: bool | None = None,
    ) -> None:
        ids = [str(c) for c in conv_ids if c]
        if not ids:
            return
        now_ms = int(time.time() * 1000)

        def _tx(conn: sqlite3.Connection) -> None:
            conn.executemany(
                "INSERT OR IGNORE INTO deleted_conversations (conv_id, deleted_at) VALUES (?, ?)",
                [(cid, now_ms + i) for i, cid in enumerate(ids)],
            )

        self.enqueue(_tx, sync=sync)

    def load_deleted_conversations(self, limit: int = 1000) -> list[str]:
        lim = max(1, int(limit))

        def _q(conn: sqlite3.Connection) -> list[str]:
            rows = conn.execute(
                "SELECT conv_id FROM deleted_conversations ORDER BY deleted_at ASC, rowid ASC"
            ).fetchall()
            out = [str(r[0]) for r in rows if r[0]]
            return out[-lim:]

        return list(self._query(_q) or [])

    def sync_chat_delta(
        self,
        *,
        upserts: list[dict[str, Any]],
        deletes: list[str],
        tombstones: list[str],
        active_chat_id: str | None = None,
        update_active: bool = False,
        mark_migrated: bool = False,
        sync: bool | None = None,
    ) -> None:
        """Apply a batched delta of chat upserts, deletions, tombstones, and meta in one WAL tx."""
        snaps = [_copy_chat_record(r) for r in upserts]
        del_ids = [str(d) for d in deletes if d]
        tombs = [str(t) for t in tombstones if t]
        if not snaps and not del_ids and not tombs and not update_active and not mark_migrated:
            return
        now_ms = int(time.time() * 1000)

        def _tx(conn: sqlite3.Connection) -> None:
            for snap in snaps:
                _upsert_chat_tx(conn, snap)
            for cid in del_ids:
                _delete_chat_tx(conn, cid)
            if tombs:
                conn.executemany(
                    "INSERT OR IGNORE INTO deleted_conversations (conv_id, deleted_at) VALUES (?, ?)",
                    [(tid, now_ms + i) for i, tid in enumerate(tombs)],
                )
            if update_active:
                if active_chat_id is None:
                    conn.execute("DELETE FROM kv_meta WHERE key = 'active_chat_id'")
                else:
                    conn.execute(
                        "INSERT INTO kv_meta (key, value) VALUES ('active_chat_id', ?) "
                        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        (str(active_chat_id),),
                    )
            if mark_migrated:
                conn.execute(
                    "INSERT INTO kv_meta (key, value) VALUES ('chats_migrated', '1') "
                    "ON CONFLICT(key) DO UPDATE SET value = '1'"
                )

        if update_active or mark_migrated:
            with self._meta_lock:
                if update_active:
                    self._meta_cache["active_chat_id"] = (
                        None if active_chat_id is None else str(active_chat_id)
                    )
                if mark_migrated:
                    self._meta_cache["chats_migrated"] = "1"
        self.enqueue(_tx, sync=sync)

    def load_all_chats(self) -> list[dict[str, Any]]:
        def _q(conn: sqlite3.Connection) -> list[dict[str, Any]]:
            chat_rows = conn.execute(
                """
                SELECT id, title, conversation_id, host, pinned, past_conv_ids_json, created_at, updated_at
                FROM chats
                ORDER BY pinned DESC, updated_at DESC, created_at DESC
                """
            ).fetchall()
            if not chat_rows:
                return []

            msg_rows = conn.execute(
                "SELECT chat_id, role, text, steps_json, ts FROM messages ORDER BY chat_id, idx ASC"
            ).fetchall()
            msgs_by_chat: dict[str, list[dict[str, Any]]] = {}
            for m in msg_rows:
                entry: dict[str, Any] = {
                    "role": str(m["role"]),
                    "text": str(m["text"]),
                }
                if m["steps_json"] is not None:
                    try:
                        entry["steps"] = json.loads(m["steps_json"])
                    except Exception:
                        entry["steps"] = []
                if m["ts"] is not None:
                    entry["ts"] = int(m["ts"])
                msgs_by_chat.setdefault(str(m["chat_id"]), []).append(entry)

            out: list[dict[str, Any]] = []
            for row in chat_rows:
                cid = str(row["id"])
                rec: dict[str, Any] = {
                    "id": cid,
                    "title": str(row["title"] or ""),
                    "conversationId": row["conversation_id"],
                    "host": str(row["host"] or ""),
                    "createdAt": int(row["created_at"] or 0),
                    "updatedAt": int(row["updated_at"] or row["created_at"] or 0),
                    "messages": msgs_by_chat.get(cid, []),
                }
                if row["pinned"]:
                    rec["pinned"] = True
                raw_past = row["past_conv_ids_json"]
                if raw_past:
                    try:
                        past_list = json.loads(raw_past)
                        if isinstance(past_list, list) and past_list:
                            rec["pastConversationIds"] = [str(p) for p in past_list if p]
                    except Exception:
                        pass
                out.append(rec)
            return out

        return list(self._query(_q) or [])

    def search_chats(self, query: str, limit: int = 30) -> list[dict[str, Any]]:
        """Full-text FTS5 search across chat titles and message bodies, ranked by pinned + BM25."""
        fts_query = _build_fts5_query(query)
        if not fts_query:
            return []
        lim = max(1, min(int(limit), 200))

        def _q(conn: sqlite3.Connection) -> list[dict[str, Any]]:
            try:
                rows = conn.execute(
                    """
                    WITH raw_hits AS (
                        SELECT
                            chat_id,
                            snippet(messages_fts, -1, '[', ']', '...', 24) AS match_snippet,
                            bm25(messages_fts, 0.0, 2.0, 1.0) AS rank
                        FROM messages_fts
                        WHERE messages_fts MATCH ?
                    ),
                    dedup AS (
                        SELECT
                            chat_id,
                            match_snippet,
                            rank,
                            ROW_NUMBER() OVER (PARTITION BY chat_id ORDER BY rank ASC) AS rn
                        FROM raw_hits
                    )
                    SELECT
                        c.id,
                        c.title,
                        c.host,
                        c.conversation_id,
                        c.pinned,
                        c.created_at,
                        c.updated_at,
                        d.match_snippet,
                        d.rank,
                        (SELECT COUNT(*) FROM messages m WHERE m.chat_id = c.id) AS msg_count
                    FROM dedup AS d
                    JOIN chats AS c ON c.id = d.chat_id
                    WHERE d.rn = 1
                    ORDER BY c.pinned DESC, d.rank ASC, c.updated_at DESC
                    LIMIT ?
                    """,
                    (fts_query, lim),
                ).fetchall()
            except sqlite3.OperationalError:
                return []

            results: list[dict[str, Any]] = []
            for r in rows:
                cid = str(r["id"])
                snippet = str(r["match_snippet"] or "")
                results.append(
                    {
                        "id": cid,
                        "chat_id": cid,
                        "title": str(r["title"] or "Untitled chat"),
                        "host": str(r["host"] or ""),
                        "conversationId": r["conversation_id"],
                        "updatedAt": int(r["updated_at"] or r["created_at"] or 0),
                        "messageCount": int(r["msg_count"] or 0),
                        "pinned": bool(r["pinned"]),
                        "matchSnippet": snippet,
                        "snippet": snippet,
                        "rank": float(r["rank"]),
                    }
                )
            return results

        return list(self._query(_q) or [])

    # --- Per-site instructions ---

    def save_site_instructions(
        self,
        rules: list[dict[str, Any]],
        *,
        mark_migrated: bool = True,
        sync: bool | None = None,
    ) -> None:
        copied = [dict(r) for r in rules if isinstance(r, dict)]

        def _tx(conn: sqlite3.Connection) -> None:
            conn.execute("DELETE FROM site_instructions")
            rows = [
                (
                    str(r["id"]),
                    str(r["pattern"]),
                    str(r["instructions"]),
                    1 if r.get("enabled", True) else 0,
                    int(r.get("updatedAt") or r.get("updated_at") or 0),
                )
                for r in copied
                if r.get("id") and r.get("pattern") and r.get("instructions")
            ]
            if rows:
                conn.executemany(
                    """
                    INSERT INTO site_instructions (id, pattern, instructions, enabled, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    rows,
                )
            if mark_migrated:
                conn.execute(
                    "INSERT INTO kv_meta (key, value) VALUES ('site_instructions_migrated', '1') "
                    "ON CONFLICT(key) DO UPDATE SET value = '1'"
                )

        if mark_migrated:
            with self._meta_lock:
                self._meta_cache["site_instructions_migrated"] = "1"
        self.enqueue(_tx, sync=sync)

    def load_site_instructions(self) -> list[dict[str, Any]]:
        def _q(conn: sqlite3.Connection) -> list[dict[str, Any]]:
            rows = conn.execute(
                "SELECT id, pattern, instructions, enabled, updated_at FROM site_instructions ORDER BY rowid ASC"
            ).fetchall()
            return [
                {
                    "id": str(r["id"]),
                    "pattern": str(r["pattern"]),
                    "instructions": str(r["instructions"]),
                    "enabled": bool(r["enabled"]),
                    "updatedAt": int(r["updated_at"] or 0),
                }
                for r in rows
            ]

        return list(self._query(_q) or [])

    # --- Agent Clipboard ---

    def set_clipboard(
        self,
        scope: str,
        slot: str,
        text: str,
        *,
        sync: bool | None = None,
    ) -> None:
        sc = str(scope)
        sl = str(slot)
        txt = str(text)
        now_ms = int(time.time() * 1000)

        def _tx(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO agent_clipboard (scope, slot, text, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(scope, slot) DO UPDATE SET
                    text = excluded.text,
                    updated_at = excluded.updated_at
                """,
                (sc, sl, txt, now_ms),
            )

        self.enqueue(_tx, sync=sync)

    def get_clipboard(self, scope: str, slot: str) -> str | None:
        sc = str(scope)
        sl = str(slot)

        def _q(conn: sqlite3.Connection) -> str | None:
            row = conn.execute(
                "SELECT text FROM agent_clipboard WHERE scope = ? AND slot = ?",
                (sc, sl),
            ).fetchone()
            return str(row[0]) if row is not None else None

        res = self._query(_q)
        return None if res is None else str(res)

    def list_clipboard(self, scope: str) -> dict[str, dict[str, Any]]:
        sc = str(scope)

        def _q(conn: sqlite3.Connection) -> dict[str, dict[str, Any]]:
            rows = conn.execute(
                "SELECT slot, text, updated_at FROM agent_clipboard WHERE scope = ? ORDER BY updated_at DESC",
                (sc,),
            ).fetchall()
            return {
                str(r["slot"]): {"text": str(r["text"]), "updated_at": int(r["updated_at"] or 0)}
                for r in rows
            }

        return dict(self._query(_q) or {})

    def clear_clipboard(
        self,
        scope: str,
        slot: str | None = None,
        *,
        sync: bool | None = None,
    ) -> int:
        sc = str(scope)
        sl = None if slot is None else str(slot)

        def _tx(conn: sqlite3.Connection) -> int:
            if sl is None:
                cur = conn.execute("DELETE FROM agent_clipboard WHERE scope = ?", (sc,))
            else:
                cur = conn.execute(
                    "DELETE FROM agent_clipboard WHERE scope = ? AND slot = ?",
                    (sc, sl),
                )
            return int(cur.rowcount)

        res = self.enqueue(_tx, sync=sync)
        return int(res) if isinstance(res, int) else 0

    # --- Audit Events ---

    def append_audit(self, entry: dict[str, Any], *, sync: bool | None = None) -> None:
        raw = dict(entry)
        ts = int(raw.get("ts") or int(time.time() * 1000))
        source_key = str(raw.get("source_key") or raw.get("source") or "")
        tool = str(raw.get("tool") or "")
        origin = str(raw.get("origin") or "")
        decision = str(raw.get("decision") or "")
        ok = 1 if raw.get("ok", False) else 0
        duration_ms = int(raw.get("duration_ms") or 0)
        detail_val = raw.get("detail")
        if detail_val is None:
            detail_str = None
        elif isinstance(detail_val, str):
            detail_str = detail_val
        else:
            detail_str = json.dumps(detail_val, ensure_ascii=False, default=str)

        def _tx(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO audit_events (ts, source_key, tool, origin, decision, ok, duration_ms, detail)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, source_key, tool, origin, decision, ok, duration_ms, detail_str),
            )

        self.enqueue(_tx, sync=sync)

    def list_audit(self, limit: int = 200) -> list[dict[str, Any]]:
        lim = max(1, min(int(limit), 5000))

        def _q(conn: sqlite3.Connection) -> list[dict[str, Any]]:
            rows = conn.execute(
                """
                SELECT id, ts, source_key, tool, origin, decision, ok, duration_ms, detail
                FROM audit_events
                ORDER BY id DESC
                LIMIT ?
                """,
                (lim,),
            ).fetchall()
            return [
                {
                    "id": int(r["id"]),
                    "ts": int(r["ts"] or 0),
                    "source_key": str(r["source_key"] or ""),
                    "tool": str(r["tool"] or ""),
                    "origin": str(r["origin"] or ""),
                    "decision": str(r["decision"] or ""),
                    "ok": bool(r["ok"]),
                    "duration_ms": int(r["duration_ms"] or 0),
                    "detail": r["detail"],
                }
                for r in rows
            ]

        return list(self._query(_q) or [])

    # --- Telemetry Turns & Events ---

    def record_telemetry_turn(self, summary: dict[str, Any], *, sync: bool | None = None) -> None:
        snap = dict(summary)
        turn_id = str(snap.get("turn_id") or "")
        if not turn_id:
            return
        chat_id = snap.get("chat_id")
        conv_id = snap.get("conversation_id")
        model = snap.get("model")
        policy_mode = snap.get("policy_mode")
        host = snap.get("host")
        status = snap.get("status")
        wall_ms = snap.get("wall_ms")
        model_ms = snap.get("model_ms")
        init_ms = snap.get("init_ms")
        tool_calls = int(snap.get("tool_calls") or 0)
        error_count = int(snap.get("error_count") or 0)
        ts = int(snap.get("ts") or int(time.time() * 1000))
        summary_json = json.dumps(snap, ensure_ascii=False, default=str)

        def _tx(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO telemetry_turns (
                    turn_id, chat_id, conversation_id, model, policy_mode, host,
                    status, wall_ms, model_ms, init_ms, tool_calls, error_count, ts, summary_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(turn_id) DO UPDATE SET
                    chat_id = excluded.chat_id,
                    conversation_id = excluded.conversation_id,
                    model = excluded.model,
                    policy_mode = excluded.policy_mode,
                    host = excluded.host,
                    status = excluded.status,
                    wall_ms = excluded.wall_ms,
                    model_ms = excluded.model_ms,
                    init_ms = excluded.init_ms,
                    tool_calls = excluded.tool_calls,
                    error_count = excluded.error_count,
                    ts = excluded.ts,
                    summary_json = excluded.summary_json
                """,
                (
                    turn_id,
                    str(chat_id) if chat_id is not None else None,
                    str(conv_id) if conv_id is not None else None,
                    str(model) if model is not None else None,
                    str(policy_mode) if policy_mode is not None else None,
                    str(host) if host is not None else None,
                    str(status) if status is not None else None,
                    int(wall_ms) if isinstance(wall_ms, (int, float)) else None,
                    int(model_ms) if isinstance(model_ms, (int, float)) else None,
                    int(init_ms) if isinstance(init_ms, (int, float)) else None,
                    tool_calls,
                    error_count,
                    ts,
                    summary_json,
                ),
            )

        self.enqueue(_tx, sync=sync)

    def append_telemetry_event(self, ev: dict[str, Any], *, sync: bool | None = None) -> None:
        snap = dict(ev)
        ts = int(snap.get("ts") or int(time.time() * 1000))
        turn_id = snap.get("turn_id")
        turn_id_str = str(turn_id) if turn_id is not None else None
        event_type = str(snap.get("event") or snap.get("event_type") or "")
        payload_json = json.dumps(snap, ensure_ascii=False, default=str)

        def _tx(conn: sqlite3.Connection) -> None:
            conn.execute(
                "INSERT INTO telemetry_events (ts, turn_id, event_type, payload_json) VALUES (?, ?, ?, ?)",
                (ts, turn_id_str, event_type, payload_json),
            )

        self.enqueue(_tx, sync=sync)

    def recent_telemetry_turns(self, limit: int = 50) -> list[dict[str, Any]]:
        lim = max(1, min(int(limit), 2000))

        def _q(conn: sqlite3.Connection) -> list[dict[str, Any]]:
            rows = conn.execute(
                """
                SELECT turn_id, chat_id, conversation_id, model, policy_mode, host,
                       status, wall_ms, model_ms, init_ms, tool_calls, error_count, ts, summary_json
                FROM telemetry_turns
                ORDER BY ts DESC, rowid DESC
                LIMIT ?
                """,
                (lim,),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                parsed: dict[str, Any] | None = None
                if r["summary_json"]:
                    try:
                        obj = json.loads(r["summary_json"])
                        if isinstance(obj, dict):
                            parsed = obj
                    except Exception:
                        parsed = None
                if parsed is None:
                    parsed = {
                        "turn_id": r["turn_id"],
                        "chat_id": r["chat_id"],
                        "conversation_id": r["conversation_id"],
                        "model": r["model"],
                        "policy_mode": r["policy_mode"],
                        "host": r["host"],
                        "status": r["status"],
                        "wall_ms": r["wall_ms"],
                        "model_ms": r["model_ms"],
                        "init_ms": r["init_ms"],
                        "tool_calls": int(r["tool_calls"] or 0),
                        "error_count": int(r["error_count"] or 0),
                        "ts": int(r["ts"] or 0),
                    }
                out.append(parsed)
            return out

        return list(self._query(_q) or [])

    def recent_telemetry_issues(self, limit: int = 120) -> list[dict[str, Any]]:
        lim = max(1, min(int(limit), 2000))

        def _q(conn: sqlite3.Connection) -> list[dict[str, Any]]:
            rows = conn.execute(
                """
                SELECT payload_json
                FROM telemetry_events
                WHERE event_type = 'issue'
                ORDER BY id DESC
                LIMIT ?
                """,
                (lim,),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                if not r["payload_json"]:
                    continue
                try:
                    obj = json.loads(r["payload_json"])
                    if isinstance(obj, dict):
                        out.append(obj)
                except Exception:
                    continue
            return out

        return list(self._query(_q) or [])

    def prune_telemetry(
        self,
        retention_days: int = 14,
        *,
        now_ms: int | None = None,
        sync: bool | None = None,
    ) -> int:
        """Delete `telemetry_turns` and `telemetry_events` rows older than `retention_days`."""
        days = max(1, int(retention_days))
        ref_ms = int(now_ms) if now_ms is not None else int(time.time() * 1000)
        cutoff_ms = ref_ms - days * 86_400_000

        def _tx(conn: sqlite3.Connection) -> int:
            c1 = conn.execute("DELETE FROM telemetry_turns WHERE ts > 0 AND ts < ?", (cutoff_ms,))
            c2 = conn.execute("DELETE FROM telemetry_events WHERE ts > 0 AND ts < ?", (cutoff_ms,))
            return int(c1.rowcount or 0) + int(c2.rowcount or 0)

        res = self.enqueue(_tx, sync=sync)
        return int(res) if isinstance(res, int) else 0

    # --- Semantic Browsing Memory (SQLite WAL + FTS5) ---

    def upsert_memory(self, rec: dict[str, Any], *, sync: bool | None = None) -> None:
        """Upsert one semantic memory row and keep `semantic_memory_fts` transactionally in sync."""
        snap = _copy_memory_record(rec)
        if not snap["id"] or not snap["summary"]:
            return
        self.enqueue(lambda conn: _upsert_memory_tx(conn, snap), sync=sync)

    def list_memories(self, scope: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        """List stored semantic memories, optionally filtered by exact scope."""
        lim = max(1, min(int(limit), 2000))
        norm_scope = scope.strip().lower().rstrip(".") if isinstance(scope, str) and scope.strip() else None

        def _q(conn: sqlite3.Connection) -> list[dict[str, Any]]:
            if norm_scope is not None:
                rows = conn.execute(
                    """
                    SELECT id, scope, category, summary, tags, source_chat_id,
                           confidence, use_count, created_at, updated_at, last_recalled_at
                    FROM semantic_memory
                    WHERE scope = ?
                    ORDER BY updated_at DESC, created_at DESC, rowid DESC
                    LIMIT ?
                    """,
                    (norm_scope, lim),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT id, scope, category, summary, tags, source_chat_id,
                           confidence, use_count, created_at, updated_at, last_recalled_at
                    FROM semantic_memory
                    ORDER BY updated_at DESC, created_at DESC, rowid DESC
                    LIMIT ?
                    """,
                    (lim,),
                ).fetchall()
            return [_row_to_memory_dict(r) for r in rows]

        return list(self._query(_q) or [])

    def search_memories(
        self,
        query: str,
        *,
        scopes: list[str] | None = None,
        limit: int = 8,
    ) -> list[dict[str, Any]]:
        """Search semantic memories combining scope matching, FTS5 BM25 relevance, recency & confidence."""
        lim = max(1, min(int(limit), 100))
        tokens = _extract_memory_query_tokens(query)
        fts_query = _build_memory_fts5_query(tokens)
        norm_scopes: list[str] | None = None
        if scopes is not None:
            norm_scopes = list(
                dict.fromkeys(
                    str(s).strip().lower().rstrip(".")
                    for s in scopes
                    if isinstance(s, str) and str(s).strip()
                )
            )
            if not norm_scopes:
                return []
        if not fts_query and norm_scopes is None:
            return []

        now_ms = int(time.time() * 1000)
        cand_cap = max(lim * 10, 80)

        def _q(conn: sqlite3.Connection) -> list[dict[str, Any]]:
            # Map memory_id -> (row_dict, scope_tier, fts_rank_idx_or_none, bm25_val_or_none)
            candidates: dict[str, tuple[dict[str, Any], str, int | None, float | None]] = {}

            # 1. FTS5 BM25 search pass
            if fts_query:
                try:
                    fts_rows = conn.execute(
                        """
                        SELECT
                            m.id, m.scope, m.category, m.summary, m.tags, m.source_chat_id,
                            m.confidence, m.use_count, m.created_at, m.updated_at, m.last_recalled_at,
                            bm25(semantic_memory_fts, 0.0, 1.5, 0.5, 2.0, 1.5) AS bm25_rank
                        FROM semantic_memory_fts
                        JOIN semantic_memory AS m ON m.id = semantic_memory_fts.id
                        WHERE semantic_memory_fts MATCH ?
                        ORDER BY bm25_rank ASC, m.updated_at DESC
                        LIMIT ?
                        """,
                        (fts_query, cand_cap),
                    ).fetchall()
                except sqlite3.OperationalError:
                    fts_rows = []

                fts_idx = 0
                for r in fts_rows:
                    mem = _row_to_memory_dict(r)
                    tier = "any"
                    if norm_scopes is not None:
                        tier = _match_memory_scope(mem["scope"], norm_scopes)
                        if not tier:
                            continue
                    candidates[mem["id"]] = (mem, tier, fts_idx, float(r["bm25_rank"]))
                    fts_idx += 1

            # 2. Scope-only fallback when query has no searchable tokens (e.g. empty prompt)
            if norm_scopes is not None and not fts_query:
                has_req_wildcard = any(("*" in s or "?" in s) for s in norm_scopes)
                if has_req_wildcard:
                    scope_rows = conn.execute(
                        """
                        SELECT id, scope, category, summary, tags, source_chat_id,
                               confidence, use_count, created_at, updated_at, last_recalled_at
                        FROM semantic_memory
                        ORDER BY updated_at DESC, created_at DESC
                        LIMIT ?
                        """,
                        (max(cand_cap, 200),),
                    ).fetchall()
                else:
                    placeholders = ",".join("?" for _ in norm_scopes)
                    scope_rows = conn.execute(
                        f"""
                        SELECT id, scope, category, summary, tags, source_chat_id,
                               confidence, use_count, created_at, updated_at, last_recalled_at
                        FROM semantic_memory
                        WHERE scope IN ({placeholders})
                           OR scope LIKE '%*%'
                           OR scope LIKE '%?%'
                        ORDER BY updated_at DESC, created_at DESC
                        LIMIT ?
                        """,
                        (*norm_scopes, cand_cap),
                    ).fetchall()

                for r in scope_rows:
                    mem = _row_to_memory_dict(r)
                    if mem["id"] in candidates:
                        continue
                    tier = _match_memory_scope(mem["scope"], norm_scopes)
                    if not tier:
                        continue
                    candidates[mem["id"]] = (mem, tier, None, None)

            if not candidates:
                return []

            token_set = set(tokens)
            scored: list[tuple[float, int, str, dict[str, Any]]] = []
            for mid, (mem, tier, fts_idx, bm25_val) in candidates.items():
                has_fts = fts_idx is not None and bm25_val is not None
                if tier == "exact":
                    scope_boost = 4.0
                elif tier == "wildcard":
                    scope_boost = 3.0
                elif tier == "global":
                    scope_boost = 1.0
                else:
                    scope_boost = 0.0

                fts_boost = 0.0
                if has_fts and fts_idx is not None and bm25_val is not None:
                    haystack_tokens = set(
                        _MEMORY_TOKEN_RE.findall(
                            f"{mem['scope']} {mem['summary']} {mem['tags']}".lower()
                        )
                    )
                    if token_set:
                        matched_cnt = sum(
                            1
                            for qt in token_set
                            if any(ht.startswith(qt) for ht in haystack_tokens)
                        )
                        overlap_ratio = matched_cnt / len(token_set)
                    else:
                        overlap_ratio = 0.0
                    bm25_order_bonus = 0.8 / (1.0 + 0.25 * fts_idx)
                    bm25_mag = min(1.5, 0.5 * math.log1p(max(0.0, -bm25_val)))
                    fts_boost = 3.5 + bm25_order_bonus + bm25_mag + (4.5 * overlap_ratio)

                conf_boost = max(0.0, min(1.0, float(mem["confidence"])))
                cat_boost = 0.25 if mem["category"] == "preference" else 0.0
                ref_ts = max(int(mem["updated_at"] or 0), int(mem["last_recalled_at"] or 0))
                age_days = max(0.0, (now_ms - ref_ts) / 86_400_000.0) if ref_ts > 0 else 365.0
                recency_boost = 0.5 * math.exp(-age_days / 30.0)
                use_boost = min(0.5, 0.12 * math.log1p(max(0, int(mem["use_count"] or 0))))

                total_score = scope_boost + fts_boost + conf_boost + cat_boost + recency_boost + use_boost
                item = dict(mem)
                item["score"] = round(total_score, 4)
                scored.append((total_score, int(mem["updated_at"] or 0), mid, item))

            scored.sort(key=lambda x: (-x[0], -x[1], x[2]))
            return [entry[3] for entry in scored[:lim]]

        return list(self._query(_q) or [])

    def touch_memory_recalled(
        self,
        memory_ids: list[str],
        ts: int,
        *,
        sync: bool | None = None,
    ) -> None:
        """Increment `use_count` and update `last_recalled_at` via the WAL writer."""
        clean_ids = list(dict.fromkeys(str(m).strip() for m in (memory_ids or []) if str(m).strip()))
        if not clean_ids:
            return
        ts_val = int(ts)

        def _tx(conn: sqlite3.Connection) -> None:
            conn.executemany(
                """
                UPDATE semantic_memory
                SET use_count = use_count + 1,
                    last_recalled_at = MAX(COALESCE(last_recalled_at, 0), ?)
                WHERE id = ?
                """,
                [(ts_val, mid) for mid in clean_ids],
            )

        self.enqueue(_tx, sync=sync)

    def delete_memory(self, memory_id: str, *, sync: bool | None = True) -> bool:
        """Delete one semantic memory row and its FTS5 index entry."""
        mid = str(memory_id or "").strip()
        if not mid:
            return False

        def _tx(conn: sqlite3.Connection) -> bool:
            conn.execute("DELETE FROM semantic_memory_fts WHERE id = ?", (mid,))
            cur = conn.execute("DELETE FROM semantic_memory WHERE id = ?", (mid,))
            return cur.rowcount > 0

        res = self.enqueue(_tx, sync=sync)
        return bool(res) if res is not None else True

    def clear_memories(self, scope: str | None = None, *, sync: bool | None = True) -> int:
        """Delete all semantic memories (or only those matching `scope`) and sync FTS5."""
        norm_scope = scope.strip().lower().rstrip(".") if isinstance(scope, str) and scope.strip() else None

        def _tx(conn: sqlite3.Connection) -> int:
            if norm_scope is None:
                conn.execute("DELETE FROM semantic_memory_fts")
                cur = conn.execute("DELETE FROM semantic_memory")
            else:
                conn.execute(
                    "DELETE FROM semantic_memory_fts WHERE id IN (SELECT id FROM semantic_memory WHERE scope = ?)",
                    (norm_scope,),
                )
                cur = conn.execute("DELETE FROM semantic_memory WHERE scope = ?", (norm_scope,))
            return int(cur.rowcount)

        res = self.enqueue(_tx, sync=sync)
        return int(res) if isinstance(res, int) else 0

    def prune_memories(self, max_entries: int = 500, *, sync: bool | None = True) -> int:
        """Evict the lowest-value / oldest memories when total count exceeds `max_entries`."""
        cap = max(0, int(max_entries))

        def _tx(conn: sqlite3.Connection) -> int:
            row = conn.execute("SELECT COUNT(*) FROM semantic_memory").fetchone()
            total = int(row[0]) if row is not None else 0
            if total <= cap:
                return 0
            excess = total - cap
            victims = conn.execute(
                """
                SELECT id FROM semantic_memory
                ORDER BY
                    (confidence * 2.0 + MIN(use_count, 50) * 0.25) ASC,
                    COALESCE(last_recalled_at, updated_at, created_at) ASC,
                    updated_at ASC,
                    created_at ASC,
                    rowid ASC
                LIMIT ?
                """,
                (excess,),
            ).fetchall()
            victim_ids = [str(r["id"]) for r in victims if r["id"]]
            if not victim_ids:
                return 0
            conn.executemany("DELETE FROM semantic_memory_fts WHERE id = ?", [(vid,) for vid in victim_ids])
            conn.executemany("DELETE FROM semantic_memory WHERE id = ?", [(vid,) for vid in victim_ids])
            return len(victim_ids)

        res = self.enqueue(_tx, sync=sync)
        return int(res) if isinstance(res, int) else 0
