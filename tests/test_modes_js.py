"""Pytest bridge for the W5_MODES Node tests (per-call mode, saved modes, Terminal sessions hint)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.unit


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_modes_node_suite_passes() -> None:
    proc = subprocess.run(
        ["node", "--test", str(ROOT / "tests" / "test_modes_logic.mjs")],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert proc.returncode == 0, f"W5_MODES Node tests failed:\n{proc.stdout}\n{proc.stderr}"
