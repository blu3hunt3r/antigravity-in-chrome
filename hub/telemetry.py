"""Structured, zero-leak session telemetry, error classification, and anomaly detection.

Writes daily rotated NDJSON event logs and a rolling session summary index under
`~/.local/share/antigravity-chrome/logs/` (directory 0700, files 0600). Every
string and parameter preview is passed through `redact_secrets()` and strips
credential keys and base64 blobs before touching disk.

A turn's agy start time (`init_ms`) is measured once, in that turn's `agy_init` event. The turn's
summary (the `turn_end` event and its copy in sessions.ndjson) repeats it for readers that only
read summaries, marked `init_ms_source: "agy_init"` with the source event's `init_event_ts` and the
same `turn_id`. Count init times from one of the three, never across them (N2). A turn that reused
an agy that had already reported its init (a follow-up, or a prewarmed agy) has `init_ms: null`; if
a prewarmed agy was still starting, `init_ms` is the part of its start that the turn waited for.
"""

from __future__ import annotations

import asyncio
import atexit
import json
import os
import queue
import secrets
import sqlite3
import sys
import threading
import time
import weakref
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from hub.sanitizer import normalize_mcp_tool_name, redact_secrets, redact_tool_args

if TYPE_CHECKING:
    from hub.db import HubDatabase

MAX_HYDRATE_TAIL_BYTES = 256 * 1024  # 256 KiB startup tail read cap per NDJSON log file

SENSITIVE_KEY_FRAGMENTS = (
    "pass",
    "secret",
    "token",
    "auth",
    "cookie",
    "api_key",
    "apikey",
    "credential",
    "bearer",
    "jwt",
    "private_key",
)

IGNORED_BLOB_KEYS = ("image_base64", "data_url", "raw_screenshot")


def _utc_iso(ts_ms: int | None = None) -> str:
    dt = (
        datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc)
        if ts_ms is not None
        else datetime.now(tz=timezone.utc)
    )
    return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def sanitize_telemetry_value(
    value: Any, *, max_str: int = 360, depth: int = 0, max_keys: int = 40
) -> Any:
    """Recursively redact secrets, drop raw image blobs, and bound payload size."""
    if depth > 4:
        return "[truncated]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        clean = redact_secrets(value)
        if len(clean) > max_str:
            return clean[:max_str] + f"... [+{len(clean) - max_str} chars]"
        return clean
    if isinstance(value, list):
        items = [
            sanitize_telemetry_value(v, max_str=max_str, depth=depth + 1, max_keys=max_keys)
            for v in value[:12]
        ]
        if len(value) > 12:
            items.append(f"... [+{len(value) - 12} items]")
        return items
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for idx, (k, v) in enumerate(value.items()):
            if idx >= max_keys:
                out["_truncated_keys"] = len(value) - max_keys
                break
            key_s = str(k)
            low = key_s.lower()
            if any(frag in low for frag in SENSITIVE_KEY_FRAGMENTS):
                out[key_s] = "[REDACTED]"
            elif low in IGNORED_BLOB_KEYS:
                out[key_s] = f"[OMITTED_BLOB:{len(str(v))} chars]"
            else:
                out[key_s] = sanitize_telemetry_value(
                    v, max_str=max_str, depth=depth + 1, max_keys=max_keys
                )
        return out
    return sanitize_telemetry_value(str(value), max_str=max_str, depth=depth + 1, max_keys=max_keys)


def classify_issue(
    *,
    tool: str,
    error_text: str,
    decision: str = "",
    params: Any = None,
) -> tuple[str, str, str]:
    """Classify an error or policy block into (category, severity, actionable_hint)."""
    tool = normalize_mcp_tool_name(tool)
    err_low = (error_text or "").lower()
    dec_low = (decision or "").lower()
    params_low = json.dumps(params, default=str).lower() if params is not None else ""

    if "permission check failed" in err_low or "user-configured deny rule" in err_low or "permission denied for" in err_low:
        if "output.txt" in err_low or ".system_generated" in err_low or "output.txt" in params_low:
            return (
                "TOOL_OUTPUT_SPOOLED_BLOCKED",
                "error",
                "Spooled tool output in brain/.../output.txt was blocked by agy permissions. Ensure brain/ read_file allowlist is active or reduce max_nodes/max_chars.",
            )
        if "/mcp/" in err_low or "skill.md" in err_low or ".json" in err_low:
            return (
                "PERMISSION_DENIED_METADATA",
                "error",
                "agy could not read MCP schema or SKILL.md. Check allow/deny rules in hub/agent_runner.py.",
            )
        return (
            "PERMISSION_DENIED",
            "warn",
            f"Sandbox denied {tool}. Expected for shell/write/secret paths; review hub/agent_runner.py if this tool is required.",
        )

    if "validation error" in err_low or "field required" in err_low or "pydantic" in err_low:
        return (
            "SCHEMA_VALIDATION_ERROR",
            "error",
            f"Model passed invalid arguments to {tool}. Confirm agy can read its MCP schema (<agy_data_dir>/mcp/antigravity-chrome/{tool}.json).",
        )

    if (
        dec_low in ("denied_policy", "denied_extension")
        or "blocked by security policy" in err_low
        or "extension security policy denied" in err_low
        or "extension policy blocked" in err_low
        or "not allowed inside browser_batch" in err_low
    ):
        if tool == "browser_evaluate_js":
            return (
                "POLICY_BLOCKED",
                "warn",
                "browser_evaluate_js is disabled in Settings. Keep it off for safety and prefer browser_get_page_text / browser_read_page.",
            )
        return (
            "POLICY_BLOCKED",
            "warn",
            f"Security policy blocked {tool}. Review Domain Guardrails or Permission Mode in Side Panel Settings.",
        )

    if dec_low == "approval_timeout":
        return (
            "APPROVAL_TIMEOUT",
            "info",
            "Nobody answered an approval prompt in time, so the action did not run. Open the side panel to "
            "answer prompts, or set the mode for terminal sessions in Side Panel Settings.",
        )

    if dec_low in ("deny", "denied_user", "denied_by_user") or "denied by user" in err_low:
        return (
            "USER_DENIED",
            "info",
            "Action was denied by user. Switch mode in Side Panel if you want automatic execution.",
        )

    if dec_low == "rate_limited" or "rate limit exceeded" in err_low:
        return (
            "RATE_LIMITED",
            "warn",
            "Hit actions/minute circuit breaker. Inspect for repeated retry loops in this turn.",
        )

    if "not connected" in err_low or "disconnected mid-request" in err_low or dec_low == "ws_disconnect":
        svc_hint = (
            "launchd agent com.antigravity.chrome-hub"
            if sys.platform == "darwin"
            else "antigravity-chrome-hub.service"
        )
        return (
            "EXTENSION_DISCONNECTED",
            "error",
            f"Chrome extension bridge is disconnected. Reload extension at chrome://extensions or verify {svc_hint}.",
        )

    if dec_low == "timeout" or "timed out" in err_low:
        return (
            "TIMEOUT",
            "error",
            f"{tool} timed out waiting for Chrome. Check for blocking JS dialogs or unresponsive tabs.",
        )

    if "unable to resolve" in err_low or "stale" in err_low or "debugger" in err_low:
        return (
            "DOM_OR_CDP_ERROR",
            "warn",
            "Target ref_id went stale or CDP detached. Call browser_read_page to refresh element handles.",
        )

    return (
        "TOOL_ERROR",
        "error",
        "Inspect the full redacted event in ~/.local/share/antigravity-chrome/logs/ via scripts/inspect_logs.py.",
    )


@dataclass
class ActiveTurnState:
    turn_id: str
    started_monotonic: float
    started_ts_ms: int
    model: str
    policy_mode: str
    active_tab_host: str
    prompt_preview: str
    conversation_id: str | None = None
    init_ms: int | None = None
    # ts of the agy_init event that measured init_ms (the summary copies point back to it)
    init_event_ts: int | None = None
    tools_count: int | None = None
    tool_calls: int = 0
    search_web_calls: int = 0
    hub_cache_hits: int = 0
    hub_cache_misses: int = 0
    errors_by_tool: Counter[str] = field(default_factory=Counter)
    error_categories: Counter[str] = field(default_factory=Counter)
    seen_done_steps: set[int] = field(default_factory=set)
    slowest_tool_name: str = ""
    slowest_tool_ms: int = 0


ActiveTurn = ActiveTurnState


def _has_running_event_loop() -> bool:
    try:
        asyncio.get_running_loop()
        return True
    except RuntimeError:
        return False


def _read_tail_lines(path: Path, max_bytes: int = MAX_HYDRATE_TAIL_BYTES) -> list[str]:
    """Read at most the trailing `max_bytes` of an NDJSON file for fast Hub startup."""
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            if size <= 0:
                return []
            if size <= max_bytes:
                fh.seek(0)
                return fh.read().decode("utf-8", errors="replace").splitlines()
            fh.seek(size - max_bytes)
            chunk = fh.read(max_bytes)
            nl = chunk.find(b"\n")
            if nl == -1:
                return []
            return chunk[nl + 1 :].decode("utf-8", errors="replace").splitlines()
    except OSError:
        return []


def _insert_sqlite_telemetry_batch(
    conn: sqlite3.Connection,
    items: list[tuple[str, dict[str, Any]]],
) -> None:
    """Persist telemetry turns and events into hub.db if the telemetry tables exist."""
    if not items:
        return
    with conn:
        for kind, rec in items:
            if kind == "turn":
                turn_id = str(rec.get("turn_id") or "")
                if not turn_id:
                    continue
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
                        str(rec["chat_id"]) if rec.get("chat_id") is not None else None,
                        str(rec["conversation_id"]) if rec.get("conversation_id") is not None else None,
                        str(rec["model"]) if rec.get("model") is not None else None,
                        str(rec["policy_mode"]) if rec.get("policy_mode") is not None else None,
                        str(rec["host"]) if rec.get("host") is not None else None,
                        str(rec["status"]) if rec.get("status") is not None else None,
                        int(rec["wall_ms"]) if isinstance(rec.get("wall_ms"), (int, float)) else None,
                        int(rec["model_ms"]) if isinstance(rec.get("model_ms"), (int, float)) else None,
                        int(rec["init_ms"]) if isinstance(rec.get("init_ms"), (int, float)) else None,
                        int(rec.get("tool_calls") or 0),
                        int(rec.get("error_count") or 0),
                        int(rec.get("ts") or int(time.time() * 1000)),
                        json.dumps(rec, ensure_ascii=False, default=str),
                    ),
                )
            elif kind == "event":
                turn_id_raw = rec.get("turn_id")
                conn.execute(
                    "INSERT INTO telemetry_events (ts, turn_id, event_type, payload_json) VALUES (?, ?, ?, ?)",
                    (
                        int(rec.get("ts") or int(time.time() * 1000)),
                        str(turn_id_raw) if turn_id_raw is not None else None,
                        str(rec.get("event") or rec.get("event_type") or ""),
                        json.dumps(rec, ensure_ascii=False, default=str),
                    ),
                )


class _TelemetryWriterThread(threading.Thread):
    """Coalescing background writer thread keeping telemetry disk I/O off the event loop."""

    def __init__(self, logger_ref: weakref.ReferenceType[SessionTelemetryLogger]) -> None:
        super().__init__(name="hub-telemetry-writer", daemon=True)
        self._logger_ref = logger_ref
        self._queue: queue.SimpleQueue[tuple[str, Any]] = queue.SimpleQueue()
        self._stopped = threading.Event()
        self._fallback_conn: sqlite3.Connection | None = None
        self._fallback_db_path: Path | None = None

    def enqueue_write(
        self,
        path: Path,
        line_bytes: bytes,
        sql_kind: str | None,
        sql_record: dict[str, Any] | None,
    ) -> None:
        if not self._stopped.is_set():
            self._queue.put(("WRITE", (path, line_bytes, sql_kind, sql_record)))

    def enqueue_prune(self) -> None:
        if not self._stopped.is_set():
            self._queue.put(("PRUNE", None))

    def flush(self, timeout: float = 5.0) -> bool:
        if self._stopped.is_set() or not self.is_alive():
            return True
        if threading.current_thread() is self:
            return True
        ev = threading.Event()
        self._queue.put(("FLUSH", ev))
        return ev.wait(timeout=timeout)

    def stop(self, timeout: float = 5.0) -> None:
        if self._stopped.is_set():
            return
        self._stopped.set()
        ev = threading.Event()
        self._queue.put(("STOP", ev))
        if self.is_alive() and threading.current_thread() is not self:
            ev.wait(timeout=timeout)
            self.join(timeout=timeout)

    def _get_fallback_conn(self, db_path: Path) -> sqlite3.Connection | None:
        if not db_path.exists():
            return None
        if self._fallback_conn is not None and self._fallback_db_path == db_path:
            return self._fallback_conn
        self._close_fallback_conn()
        try:
            conn = sqlite3.connect(str(db_path), timeout=5.0, check_same_thread=True)
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA busy_timeout=5000;")
            self._fallback_conn = conn
            self._fallback_db_path = db_path
            return conn
        except sqlite3.Error:
            return None

    def _close_fallback_conn(self) -> None:
        if self._fallback_conn is not None:
            try:
                self._fallback_conn.close()
            except Exception:
                pass
            self._fallback_conn = None
            self._fallback_db_path = None

    def run(self) -> None:
        try:
            while True:
                first = self._queue.get()
                batch: list[tuple[str, Any]] = [first]
                # Drain any immediately available items to coalesce syscalls without adding delay
                while len(batch) < 512:
                    try:
                        batch.append(self._queue.get_nowait())
                    except queue.Empty:
                        break

                grouped: dict[Path, list[bytes]] = {}
                sql_items: list[tuple[str, dict[str, Any]]] = []
                do_prune = False
                flush_events: list[threading.Event] = []
                stop_events: list[threading.Event] = []

                for cmd, payload in batch:
                    if cmd == "WRITE":
                        path, line_bytes, sql_kind, sql_record = payload
                        grouped.setdefault(path, []).append(line_bytes)
                        if sql_kind and sql_record is not None:
                            sql_items.append((sql_kind, sql_record))
                    elif cmd == "PRUNE":
                        do_prune = True
                    elif cmd == "FLUSH":
                        flush_events.append(payload)
                    elif cmd == "STOP":
                        stop_events.append(payload)

                logger = self._logger_ref()
                if logger is not None:
                    if grouped:
                        logger._write_ndjson_grouped(grouped)
                    if sql_items and logger._db is None:
                        db_path = logger.logs_dir.parent / "hub.db"
                        conn = self._get_fallback_conn(db_path)
                        if conn is not None:
                            try:
                                _insert_sqlite_telemetry_batch(conn, sql_items)
                            except sqlite3.Error:
                                self._close_fallback_conn()
                    if do_prune:
                        logger._prune_old_logs()

                for ev in flush_events:
                    ev.set()
                if stop_events:
                    for ev in stop_events:
                        ev.set()
                    break
        finally:
            self._stopped.set()
            self._close_fallback_conn()


def _close_telemetry_writer_weak(writer_ref: weakref.ReferenceType[_TelemetryWriterThread]) -> None:
    writer = writer_ref()
    if writer is not None:
        try:
            writer.stop(timeout=2.0)
        except Exception:
            pass


class SessionTelemetryLogger:
    """Thread-safe, zero-leak structured session telemetry & diagnostic ring."""

    def __init__(
        self,
        logs_dir: Path,
        *,
        retention_days: int = 14,
        max_ring_turns: int = 40,
        max_ring_issues: int = 120,
        db: HubDatabase | None = None,
    ) -> None:
        self.logs_dir = logs_dir
        self.retention_days = retention_days
        self.max_ring_turns = max_ring_turns
        self.max_ring_issues = max_ring_issues
        self._db: HubDatabase | None = db
        self._lock = threading.RLock()
        self._io_lock = threading.Lock()
        self._writer_lock = threading.Lock()
        self._writer: _TelemetryWriterThread | None = None
        self._closed = False

        self._ensure_dir()
        self._last_pruned_day: str = datetime.now(tz=timezone.utc).strftime("%Y-%m-%d")
        self._prune_old_logs()

        self._active_turns: dict[str, ActiveTurnState] = {}
        self._recent_turns: list[dict[str, Any]] = []
        self._recent_issues: list[dict[str, Any]] = []
        self._hydrate_from_disk()

    def attach_db(self, db: HubDatabase | None) -> None:
        """Attach (or detach) a HubDatabase for unified SQLite WAL telemetry persistence."""
        self._db = db
        if db is not None and not self._recent_turns:
            self._hydrate_from_disk()

    def _get_or_start_writer(self) -> _TelemetryWriterThread | None:
        if self._closed:
            return None
        w = self._writer
        if w is not None and w.is_alive():
            return w
        with self._writer_lock:
            if self._closed:
                return None
            if self._writer is None or not self._writer.is_alive():
                w = _TelemetryWriterThread(weakref.ref(self))
                w.start()
                self._writer = w
                atexit.register(_close_telemetry_writer_weak, weakref.ref(w))
            return self._writer

    def flush(self, timeout: float = 5.0) -> bool:
        """Block until every queued telemetry NDJSON and SQLite write has reached disk."""
        ok = True
        w = self._writer
        if w is not None and w.is_alive():
            ok = w.flush(timeout=timeout) and ok
        if self._db is not None:
            ok = self._db.flush(timeout=timeout) and ok
        return ok

    async def aflush(self, timeout: float = 5.0) -> bool:
        """Await completion of queued telemetry writes without blocking the event loop."""
        return await asyncio.to_thread(self.flush, timeout)

    def close(self) -> None:
        """Flush queued writes and cleanly stop the telemetry background writer thread."""
        with self._writer_lock:
            self._closed = True
            w = self._writer
            self._writer = None
        if w is not None:
            w.stop(timeout=5.0)

    @property
    def _active_turn(self) -> ActiveTurnState | None:
        if not self._active_turns:
            return None
        return next(reversed(self._active_turns.values()))

    @_active_turn.setter
    def _active_turn(self, value: ActiveTurnState | None) -> None:
        if value is None:
            self._active_turns.clear()
        else:
            self._active_turns[value.turn_id] = value

    def _resolve_turn(self, turn_id: str | None = None) -> ActiveTurnState | None:
        if turn_id is not None:
            return self._active_turns.get(turn_id)
        return self._active_turn

    @property
    def sessions_index_path(self) -> Path:
        return self.logs_dir / "sessions.ndjson"

    def current_events_path(self) -> Path:
        day = datetime.now(tz=timezone.utc).strftime("%Y-%m-%d")
        if day != self._last_pruned_day:
            self._last_pruned_day = day
            if _has_running_event_loop():
                w = self._get_or_start_writer()
                if w is not None:
                    w.enqueue_prune()
            else:
                self._prune_old_logs()
        return self.logs_dir / f"events-{day}.ndjson"

    def _ensure_dir(self) -> None:
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.logs_dir, 0o700)
        except OSError:
            pass

    def _prune_old_logs(self) -> None:
        cutoff = datetime.now(tz=timezone.utc) - timedelta(days=self.retention_days)
        for path in self.logs_dir.glob("events-*.ndjson*"):
            try:
                day_str = path.name.split("events-", 1)[1].split(".", 1)[0]
                dt = datetime.strptime(day_str, "%Y-%m-%d").replace(tzinfo=timezone.utc)
                if dt < cutoff:
                    path.unlink(missing_ok=True)
            except Exception:
                pass
        if self._db is not None and not self._db.is_closed:
            try:
                self._db.prune_telemetry(retention_days=self.retention_days, sync=False)
            except Exception:
                pass

    def _write_ndjson_grouped(self, grouped: dict[Path, list[bytes]]) -> None:
        with self._io_lock:
            try:
                self._ensure_dir()
            except OSError:
                return
            for path, chunks in grouped.items():
                if not chunks:
                    continue
                try:
                    max_bytes = 5 * 1024 * 1024 if path == self.sessions_index_path else 20 * 1024 * 1024
                    if path.exists() and path.stat().st_size > max_bytes:
                        rotated = path.with_suffix(".ndjson.1")
                        path.replace(rotated)
                    payload = b"".join(chunks)
                    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                    try:
                        os.write(fd, payload)
                    finally:
                        os.close(fd)
                    try:
                        os.chmod(path, 0o600)
                    except OSError:
                        pass
                except OSError:
                    pass

    def _append_ndjson(
        self,
        path: Path,
        record: dict[str, Any],
        *,
        sql_kind: str | None = None,
        sql_record: dict[str, Any] | None = None,
    ) -> None:
        line_bytes = (json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8")
        sql_snap = dict(sql_record) if sql_record is not None else None

        # Forward to attached HubDatabase (non-blocking when event loop is running, sync otherwise)
        if self._db is not None and sql_kind and sql_snap is not None:
            if sql_kind == "turn":
                self._db.record_telemetry_turn(sql_snap)
            elif sql_kind == "event":
                self._db.append_telemetry_event(sql_snap)

        if _has_running_event_loop() and not self._closed:
            w = self._get_or_start_writer()
            if w is not None:
                w.enqueue_write(path, line_bytes, sql_kind, sql_snap)
                return

        # Sync path (CLI / pure sync unit tests): preserve ordering if writer was previously used
        w = self._writer
        if w is not None and w.is_alive():
            w.flush(timeout=5.0)
        self._write_ndjson_grouped({path: [line_bytes]})
        if self._db is None and sql_kind and sql_snap is not None:
            db_path = self.logs_dir.parent / "hub.db"
            if db_path.exists():
                try:
                    conn = sqlite3.connect(str(db_path), timeout=5.0)
                    try:
                        conn.execute("PRAGMA journal_mode=WAL;")
                        conn.execute("PRAGMA synchronous=NORMAL;")
                        conn.execute("PRAGMA busy_timeout=5000;")
                        _insert_sqlite_telemetry_batch(conn, [(sql_kind, sql_snap)])
                    finally:
                        conn.close()
                except sqlite3.Error:
                    pass

    def _hydrate_from_disk(self) -> None:
        """Load recent turns and issues from the bounded tail (256 KiB) of NDJSON logs."""
        if self.sessions_index_path.exists():
            lines = _read_tail_lines(self.sessions_index_path, MAX_HYDRATE_TAIL_BYTES)
            for raw in lines[-self.max_ring_turns :]:
                if not raw.strip():
                    continue
                try:
                    parsed = json.loads(raw)
                    if isinstance(parsed, dict):
                        self._recent_turns.append(parsed)
                except json.JSONDecodeError:
                    continue

        # Load recent issues from bounded tails of today's and yesterday's event files
        event_files = sorted(self.logs_dir.glob("events-*.ndjson"))[-2:]
        for ef in event_files:
            for raw in _read_tail_lines(ef, MAX_HYDRATE_TAIL_BYTES):
                if not raw.strip():
                    continue
                try:
                    ev = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if isinstance(ev, dict) and ev.get("event") == "issue":
                    self._recent_issues.append(ev)
        if len(self._recent_issues) > self.max_ring_issues:
            self._recent_issues = self._recent_issues[-self.max_ring_issues :]

        # Optional SQLite fallback when NDJSON files are absent and HubDatabase is attached
        if self._db is not None:
            if not self._recent_turns:
                db_turns = self._db.recent_telemetry_turns(self.max_ring_turns)
                if db_turns:
                    self._recent_turns = list(reversed(db_turns))
            if not self._recent_issues:
                db_issues = self._db.recent_telemetry_issues(self.max_ring_issues)
                if db_issues:
                    self._recent_issues = list(reversed(db_issues))

    def _emit_event(
        self,
        event_type: str,
        payload: dict[str, Any],
        *,
        turn_id: str | None = None,
        explicit_turn_id: bool = False,
    ) -> dict[str, Any]:
        ts_ms = int(time.time() * 1000)
        if explicit_turn_id:
            tid = turn_id
        elif turn_id is not None:
            tid = turn_id
        else:
            tid = self._active_turn.turn_id if self._active_turn else None
        record = {
            "ts": ts_ms,
            "iso": _utc_iso(ts_ms),
            "event": event_type,
            "turn_id": tid,
            **sanitize_telemetry_value(payload),
        }
        self._append_ndjson(
            self.current_events_path(),
            record,
            sql_kind="event",
            sql_record=record,
        )
        return record

    def _record_issue(
        self,
        *,
        source: str,
        tool: str,
        error_text: str,
        decision: str = "",
        origin: str = "",
        params: Any = None,
        duration_ms: int = 0,
        turn_id: str | None = None,
        turn: ActiveTurnState | None = None,
    ) -> dict[str, Any]:
        category, severity, hint = classify_issue(
            tool=tool,
            error_text=error_text,
            decision=decision,
            params=params,
        )
        target_turn = turn if turn is not None else self._resolve_turn(turn_id)
        if target_turn is not None:
            target_turn.errors_by_tool[tool] += 1
            target_turn.error_categories[category] += 1

        safe_params = redact_tool_args(tool, params)
        issue = self._emit_event(
            "issue",
            {
                "source": source,
                "severity": severity,
                "category": category,
                "tool": tool,
                "origin": origin,
                "decision": decision,
                "duration_ms": duration_ms,
                "message": error_text,
                "params": safe_params,
                "hint": hint,
            },
            turn_id=target_turn.turn_id if target_turn is not None else turn_id,
            explicit_turn_id=(turn_id is not None or turn is not None),
        )
        self._recent_issues.append(issue)
        if len(self._recent_issues) > self.max_ring_issues:
            self._recent_issues = self._recent_issues[-self.max_ring_issues :]
        return issue

    # --- Public Lifecycle Hooks ---

    def start_turn(
        self,
        *,
        prompt: str,
        model: str,
        policy_mode: str,
        active_tab_host: str = "",
        new_conversation: bool = False,
        turn_id: str | None = None,
    ) -> str:
        tid = turn_id or f"t_{secrets.token_hex(6)}"
        now_ms = int(time.time() * 1000)
        with self._lock:
            turn = ActiveTurnState(
                turn_id=tid,
                started_monotonic=time.monotonic(),
                started_ts_ms=now_ms,
                model=model,
                policy_mode=policy_mode,
                active_tab_host=active_tab_host,
                prompt_preview=redact_secrets(prompt)[:160],
            )
            self._active_turns[tid] = turn
            self._emit_event(
                "turn_start",
                {
                    "model": model,
                    "policy_mode": policy_mode,
                    "active_tab_host": active_tab_host,
                    "new_conversation": new_conversation,
                    "prompt_preview": turn.prompt_preview,
                },
                turn_id=tid,
                explicit_turn_id=True,
            )
        return tid

    def record_agent_event(self, ev: dict[str, Any]) -> None:
        """Observe every event streamed out of AgyStreamRunner."""
        with self._lock:
            self._record_agent_event_locked(ev)

    def _record_agent_event_locked(self, ev: dict[str, Any]) -> None:
        etype = ev.get("type")
        raw_tid = ev.get("turn_id")
        ev_tid = str(raw_tid) if isinstance(raw_tid, str) and raw_tid else None

        if etype == "chat_init":
            # Only an agy that started during this turn has a start time to measure. A prewarm init
            # (no turn yet) and the re-announced init of a reused prewarmed agy are not one, and a
            # turn's first init is its only one (N2). Never attribute a prewarm init to another
            # concurrently running turn.
            prewarm = bool(ev.get("prewarm"))
            reused_prewarm = bool(ev.get("reused_prewarm"))
            turn = None if prewarm else self._resolve_turn(ev_tid)
            init_ms: int | None = None
            if turn is not None and not prewarm and not reused_prewarm and turn.init_ms is None:
                init_ms = int((time.monotonic() - turn.started_monotonic) * 1000)
            if turn is not None:
                turn.conversation_id = ev.get("conversation_id")
                turn.tools_count = ev.get("tools_count")
            payload: dict[str, Any] = {
                "conversation_id": ev.get("conversation_id"),
                "model": ev.get("model"),
                "tools_count": ev.get("tools_count"),
                "init_ms": init_ms,
            }
            if prewarm:
                payload["prewarm"] = True
            if reused_prewarm:
                payload["reused_prewarm"] = True
            emit_tid = None if prewarm else (turn.turn_id if turn is not None else ev_tid)
            record = self._emit_event("agy_init", payload, turn_id=emit_tid, explicit_turn_id=True)
            if turn is not None and init_ms is not None:
                turn.init_ms = init_ms
                turn.init_event_ts = record["ts"]
            return

        turn = self._resolve_turn(ev_tid)
        emit_tid = turn.turn_id if turn is not None else ev_tid

        if etype == "chat_tool":
            state = str(ev.get("state") or "").upper()
            step_idx = ev.get("step_index")
            # Record completed tool steps once (avoid double-counting ACTIVE + DONE)
            if state not in ("DONE", "ERROR", "FAILED", "CANCELED"):
                return
            if turn is not None and isinstance(step_idx, int):
                if step_idx in turn.seen_done_steps:
                    return
                turn.seen_done_steps.add(step_idx)

            raw_tool = str(ev.get("tool_name") or "unknown")
            params = ev.get("parameters")
            effective_tool = normalize_mcp_tool_name(raw_tool)
            effective_params = params
            if effective_tool == "call_mcp_tool" and isinstance(params, dict) and params.get("ToolName"):
                effective_tool = normalize_mcp_tool_name(str(params["ToolName"]))
                effective_params = params.get("Arguments")

            dur_s = ev.get("duration_seconds")
            dur_ms = int(dur_s * 1000) if isinstance(dur_s, (int, float)) else 0
            err_raw = ev.get("error")
            err_text = (
                err_raw
                if isinstance(err_raw, str)
                else (json.dumps(err_raw, default=str) if err_raw else "")
            )
            ok = not bool(err_text) and state == "DONE"

            if turn is not None:
                turn.tool_calls += 1
                if effective_tool == "search_web":
                    turn.search_web_calls += 1
                if dur_ms > turn.slowest_tool_ms:
                    turn.slowest_tool_ms = dur_ms
                    turn.slowest_tool_name = effective_tool

            safe_effective_params = redact_tool_args(effective_tool, effective_params)
            self._emit_event(
                "agy_tool",
                {
                    "step_index": step_idx,
                    "tool": effective_tool,
                    "raw_tool": raw_tool,
                    "state": state,
                    "duration_ms": dur_ms,
                    "ok": ok,
                    "params": safe_effective_params,
                    "error": err_text or None,
                },
                turn_id=emit_tid,
                explicit_turn_id=(ev_tid is not None or turn is not None),
            )
            if not ok:
                self._record_issue(
                    source="agy",
                    tool=effective_tool,
                    error_text=err_text or f"Tool ended in state {state}",
                    decision=state.lower(),
                    origin=turn.active_tab_host if turn is not None else "",
                    params=effective_params,
                    duration_ms=dur_ms,
                    turn_id=emit_tid,
                    turn=turn,
                )
            return

        if etype == "chat_stderr":
            msg = str(ev.get("message") or "")
            if msg:
                self._emit_event(
                    "agy_stderr",
                    {"message": msg},
                    turn_id=emit_tid,
                    explicit_turn_id=(ev_tid is not None or turn is not None),
                )
            return

        if etype == "chat_error":
            # Defense-in-depth (F-1 / HUB-P1-2): an id-less chat_error with neither turn_id nor
            # chat_id (or carrying client_send_id without turn_id, or while >=2 turns are active)
            # must never pop a sibling active turn in telemetry.
            raw_cid = ev.get("chat_id")
            ev_cid = raw_cid if isinstance(raw_cid, str) and raw_cid else None
            raw_csid = ev.get("client_send_id")
            has_csid = isinstance(raw_csid, str) and bool(raw_csid)
            if ev_tid is None and (ev_cid is None or has_csid or len(self._active_turns) > 1):
                return
            err = str(ev.get("error") or "Unknown chat error")
            self._record_issue(
                source="agy",
                tool="agent_runner",
                error_text=err,
                decision="error",
                turn_id=emit_tid,
                turn=turn,
            )
            self._finalize_turn(status="ERROR", error=err, turn_id=ev_tid)
            return

        if etype == "chat_canceled":
            raw_cid = ev.get("chat_id")
            ev_cid = raw_cid if isinstance(raw_cid, str) and raw_cid else None
            raw_csid = ev.get("client_send_id")
            has_csid = isinstance(raw_csid, str) and bool(raw_csid)
            if ev_tid is None and (ev_cid is None or has_csid or len(self._active_turns) > 1):
                return
            self._finalize_turn(
                status="CANCELED",
                error=str(ev.get("message") or "Canceled"),
                turn_id=ev_tid,
            )
            return

        if etype == "chat_result":
            err = ev.get("error")
            if err:
                self._record_issue(
                    source="agy",
                    tool="agent_runner",
                    error_text=str(err),
                    decision="error",
                    turn_id=emit_tid,
                    turn=turn,
                )
            usage = ev.get("usage") if isinstance(ev.get("usage"), dict) else {}
            dur_s = ev.get("duration_seconds")
            model_ms = int(dur_s * 1000) if isinstance(dur_s, (int, float)) else None
            self._finalize_turn(
                status=str(ev.get("status") or ("ERROR" if err else "SUCCESS")),
                conversation_id=ev.get("conversation_id"),
                model_ms=model_ms,
                usage=usage,
                error=str(err) if err else None,
                turn_id=ev_tid,
            )

    def record_hub_tool(
        self,
        *,
        source: str,
        tool: str,
        origin: str,
        decision: str,
        ok: bool,
        duration_ms: int,
        url_cache_hit: bool | None = None,
        error: str = "",
        args: dict[str, Any] | None = None,
        turn_id: str | None = None,
        result_bytes: int | None = None,
        image_bytes: int | None = None,
        step_count: int | None = None,
        completed_steps: int | None = None,
        record_issue: bool = True,
    ) -> None:
        """Record every browser tool dispatch inside HubState.invoke_browser_tool."""
        with self._lock:
            turn = self._resolve_turn(turn_id)
            if turn is not None and url_cache_hit is not None:
                if url_cache_hit:
                    turn.hub_cache_hits += 1
                else:
                    turn.hub_cache_misses += 1

            emit_tid = turn.turn_id if turn is not None else turn_id
            event_payload: dict[str, Any] = {
                "source": source,
                "tool": tool,
                "origin": origin,
                "decision": decision,
                "ok": ok,
                "duration_ms": duration_ms,
                "url_cache_hit": url_cache_hit,
                "error": error or None,
            }
            if result_bytes is not None:
                event_payload["result_bytes"] = int(result_bytes)
            if image_bytes is not None:
                event_payload["image_bytes"] = int(image_bytes)
            if step_count is not None:
                event_payload["step_count"] = int(step_count)
            if completed_steps is not None:
                event_payload["completed_steps"] = int(completed_steps)
            self._emit_event(
                "hub_tool",
                event_payload,
                turn_id=emit_tid,
                explicit_turn_id=(turn_id is not None or turn is not None),
            )
            if not ok and record_issue:
                self._record_issue(
                    source="hub",
                    tool=tool,
                    error_text=error or f"Hub tool failed ({decision})",
                    decision=decision,
                    origin=origin,
                    params=args,
                    duration_ms=duration_ms,
                    turn_id=emit_tid,
                    turn=turn,
                )

    def record_tool_event(
        self,
        *,
        source: str,
        tool: str,
        origin: str,
        decision: str,
        ok: bool,
        duration_ms: int,
        url_cache_hit: bool | None = None,
        error: str = "",
        args: dict[str, Any] | None = None,
        turn_id: str | None = None,
        result_bytes: int | None = None,
        image_bytes: int | None = None,
        step_count: int | None = None,
        completed_steps: int | None = None,
        record_issue: bool = True,
    ) -> None:
        """Alias for record_hub_tool accepting optional `turn_id` and payload metrics."""
        self.record_hub_tool(
            source=source,
            tool=tool,
            origin=origin,
            decision=decision,
            ok=ok,
            duration_ms=duration_ms,
            url_cache_hit=url_cache_hit,
            error=error,
            args=args,
            turn_id=turn_id,
            result_bytes=result_bytes,
            image_bytes=image_bytes,
            step_count=step_count,
            completed_steps=completed_steps,
            record_issue=record_issue,
        )

    def record_transport_event(
        self,
        *,
        event_kind: str,
        detail: str,
        ok: bool = True,
        origin: str = "",
    ) -> None:
        with self._lock:
            self._emit_event(
                "transport",
                {"kind": event_kind, "ok": ok, "origin": origin, "detail": detail},
            )
            if not ok:
                self._record_issue(
                    source="transport",
                    tool=event_kind,
                    error_text=detail,
                    decision=event_kind,
                    origin=origin,
                )

    def _finalize_turn(
        self,
        *,
        status: str,
        conversation_id: str | None = None,
        model_ms: int | None = None,
        usage: dict[str, Any] | None = None,
        error: str | None = None,
        turn_id: str | None = None,
    ) -> None:
        if turn_id is not None:
            t = self._active_turns.pop(turn_id, None)
        elif len(self._active_turns) == 1:
            last_tid = next(iter(self._active_turns))
            t = self._active_turns.pop(last_tid, None)
        else:
            # Never guess and pop an arbitrary sibling turn when >= 2 turns are active (F-1).
            t = None
        if t is None:
            return
        wall_ms = int((time.monotonic() - t.started_monotonic) * 1000)
        usage = usage or {}
        thinking_tokens = int(usage.get("thinking_tokens") or 0)

        # Automatic Staff-Engineer anomaly detection
        anomalies: list[str] = []
        if wall_ms >= 20_000:
            anomalies.append(f"SLOW_TURN({wall_ms / 1000:.1f}s)")
        if t.search_web_calls >= 6:
            anomalies.append(f"EXCESSIVE_SEARCH_WEB({t.search_web_calls})")
        if thinking_tokens >= 1000:
            anomalies.append(f"HIGH_THINKING({thinking_tokens}_tok)")
        for tool_name, cnt in t.errors_by_tool.items():
            if cnt >= 2:
                anomalies.append(f"REPEATED_TOOL_ERROR({tool_name}x{cnt})")
        if "TOOL_OUTPUT_SPOOLED_BLOCKED" in t.error_categories:
            anomalies.append("SPOOLED_OUTPUT_BLOCKED")
        if "PERMISSION_DENIED_METADATA" in t.error_categories:
            anomalies.append("METADATA_READ_BLOCKED")

        total_errors = sum(t.errors_by_tool.values())
        summary = {
            "ts": int(time.time() * 1000),
            "iso": _utc_iso(),
            "turn_id": t.turn_id,
            "conversation_id": conversation_id or t.conversation_id,
            "model": t.model,
            "policy_mode": t.policy_mode,
            "host": t.active_tab_host,
            "prompt_preview": t.prompt_preview,
            "status": status,
            "wall_ms": wall_ms,
            "model_ms": model_ms,
            # A copy of this turn's agy_init event (same turn_id, ts == init_event_ts): count it once
            "init_ms": t.init_ms,
            "init_ms_source": "agy_init" if t.init_ms is not None else None,
            "init_event_ts": t.init_event_ts if t.init_ms is not None else None,
            "tool_calls": t.tool_calls,
            "search_web_calls": t.search_web_calls,
            "slowest_tool": t.slowest_tool_name or None,
            "slowest_tool_ms": t.slowest_tool_ms,
            "url_cache_hits": t.hub_cache_hits,
            "url_cache_misses": t.hub_cache_misses,
            "error_count": total_errors,
            "error_categories": dict(t.error_categories),
            "anomalies": anomalies,
            "usage": {
                "input_tokens": int(usage.get("input_tokens") or 0),
                "output_tokens": int(usage.get("output_tokens") or 0),
                "thinking_tokens": thinking_tokens,
                "cache_read_tokens": int(usage.get("cache_read_tokens") or 0),
            },
            "error": redact_secrets(error)[:240] if error else None,
        }
        self._emit_event("turn_end", summary, turn_id=t.turn_id, explicit_turn_id=True)
        self._append_ndjson(
            self.sessions_index_path,
            summary,
            sql_kind="turn",
            sql_record=summary,
        )
        self._recent_turns.append(summary)
        if len(self._recent_turns) > self.max_ring_turns:
            self._recent_turns = self._recent_turns[-self.max_ring_turns :]

    def get_diagnostics_snapshot(self, *, turns_limit: int = 20, issues_limit: int = 50) -> dict[str, Any]:
        """Return compact diagnostics payload for the Chrome Side Panel and CLI."""
        with self._lock:
            turns = list(self._recent_turns[-turns_limit:])
            issues = list(self._recent_issues[-issues_limit:])
            current_log = str(self.current_events_path())

        wall_times = sorted(t["wall_ms"] for t in turns if isinstance(t.get("wall_ms"), int))
        avg_ms = int(sum(wall_times) / len(wall_times)) if wall_times else 0
        p95_ms = wall_times[int(0.95 * (len(wall_times) - 1))] if wall_times else 0
        by_cat = Counter(i.get("category", "UNKNOWN") for i in issues)
        turns_with_errors = sum(1 for t in turns if (t.get("error_count") or 0) > 0)

        return {
            "summary": {
                "total_turns": len(turns),
                "turns_with_errors": turns_with_errors,
                "total_issues": len(issues),
                "avg_turn_ms": avg_ms,
                "p95_turn_ms": p95_ms,
                "by_category": dict(by_cat),
                "log_dir": str(self.logs_dir),
                "current_log_file": current_log,
            },
            "recent_turns": list(reversed(turns)),
            "recent_issues": list(reversed(issues)),
        }
