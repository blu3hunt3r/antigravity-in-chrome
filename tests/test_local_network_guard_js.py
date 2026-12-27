"""Pytest bridge for the N6 Node tests (the extension's local-network guard)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.unit


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_local_network_guard_node_suite_passes() -> None:
    proc = subprocess.run(
        ["node", "--test", str(ROOT / "tests" / "test_local_network_guard_logic.mjs")],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert proc.returncode == 0, f"N6 Node tests failed:\n{proc.stdout}\n{proc.stderr}"
