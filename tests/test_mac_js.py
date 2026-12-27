"""Pytest bridge for the macOS end-to-end Node regression test suites."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.unit

MAC_NODE_SUITES = (
    "test_mac_security_fixes.mjs",
    "test_mac_browser_engine.mjs",
    "test_mac_extension_ui_fixes.mjs",
)


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
@pytest.mark.parametrize("suite_name", MAC_NODE_SUITES)
def test_mac_node_regression_suite_passes(suite_name: str) -> None:
    proc = subprocess.run(
        ["node", "--test", str(ROOT / "tests" / suite_name)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert proc.returncode == 0, f"{suite_name} failed:\n{proc.stdout}\n{proc.stderr}"
