"""Pytest bridge for the content-guard Node tests (M2, M3, M5, T7, E3 pure extension logic)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.unit


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_content_guards_node_suite_passes() -> None:
    proc = subprocess.run(
        ["node", "--test", str(ROOT / "tests" / "test_content_guards_logic.mjs")],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert proc.returncode == 0, f"Content-guard Node tests failed:\n{proc.stdout}\n{proc.stderr}"
