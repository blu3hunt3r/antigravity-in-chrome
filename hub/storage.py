"""Shared atomic, private-permission storage helpers for the Antigravity Chrome Hub.

Centralizes:
- 0700 private directory creation
- Atomic 0600 temp-file + fsync + os.replace writes (text and JSON)
- Advisory file locking (fcntl.flock on Unix) for cross-process config updates
- Corrupt JSON quarantine instead of silent data wipeout
"""

from __future__ import annotations

import json
import os
import secrets
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - non-Unix fallback
    _fcntl = None


def ensure_private_dir(path: Path) -> Path:
    """Create a directory restricted to the current user (0700)."""
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def atomic_write_private_text(path: Path, content: str) -> None:
    """Atomically write a UTF-8 file with strict 0600 permissions and fsync."""
    ensure_private_dir(path.parent)
    tmp_path = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(str(tmp_path), flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        os.replace(tmp_path, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def atomic_write_private_json(path: Path, data: Any, *, indent: int = 2) -> None:
    """Atomically serialize JSON to a 0600 UTF-8 file with fsync."""
    atomic_write_private_text(path, json.dumps(data, indent=indent, ensure_ascii=False) + "\n")


@contextmanager
def advisory_file_lock(lock_path: Path) -> Iterator[None]:
    """Cross-process exclusive advisory lock (fcntl.flock on Unix)."""
    ensure_private_dir(lock_path.parent)
    fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if _fcntl is not None:
            _fcntl.flock(fd, _fcntl.LOCK_EX)
        yield
    finally:
        try:
            if _fcntl is not None:
                _fcntl.flock(fd, _fcntl.LOCK_UN)
        finally:
            os.close(fd)


def quarantine_corrupt_file(path: Path) -> Path | None:
    """Rename a corrupt file aside (`<name>.corrupt.<ts>.<hex>`) instead of destroying it."""
    if not path.exists():
        return None
    target = path.with_name(f"{path.name}.corrupt.{int(time.time())}.{secrets.token_hex(2)}")
    try:
        os.replace(path, target)
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
        return target
    except OSError:
        return None


def read_json_with_quarantine(path: Path) -> tuple[Any | None, bool]:
    """Read and parse a JSON file, quarantining it if corrupt.

    Returns `(parsed_data, was_corrupt)`. Missing file returns `(None, False)`.
    """
    if not path.exists():
        return None, False
    try:
        raw = path.read_text(encoding="utf-8")
        return json.loads(raw), False
    except (OSError, json.JSONDecodeError, ValueError):
        quarantine_corrupt_file(path)
        return None, True
