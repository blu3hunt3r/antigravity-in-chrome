"""Pytest bridge for the W2_HUBTEXT Node tests (M13 approval card rows, T6 page fingerprint)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.unit


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_hubtext_node_suite_passes() -> None:
    proc = subprocess.run(
        ["node", "--test", str(ROOT / "tests" / "test_hubtext_logic.mjs")],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert proc.returncode == 0, f"W2_HUBTEXT Node tests failed:\n{proc.stdout}\n{proc.stderr}"
