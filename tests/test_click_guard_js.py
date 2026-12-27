"""Pytest bridge for the click-guard Node tests (H1, B1, H3, M4, M12, L8 pure extension logic)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.unit


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_click_guard_node_suite_passes() -> None:
    proc = subprocess.run(
        ["node", "--test", str(ROOT / "tests" / "test_click_guard_logic.mjs")],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert proc.returncode == 0, f"Click-guard Node tests failed:\n{proc.stdout}\n{proc.stderr}"
