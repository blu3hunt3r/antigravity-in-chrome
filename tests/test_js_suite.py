"""Pytest bridge executing the Node.js extension test suite, syntax checks, and static gates."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.unit


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_extension_js_syntax_check_all_modules() -> None:
    """Every JS file in extension/ (root, lib/**, ui/**) must pass `node --check`."""
    ext_dir = ROOT / "extension"
    js_files = sorted(
        p
        for p in (
            list(ext_dir.glob("*.js"))
            + list((ext_dir / "lib").rglob("*.js"))
            + list((ext_dir / "ui").rglob("*.js"))
        )
        if p.is_file()
    )
    assert len(js_files) >= 15, f"Expected >= 15 extension JS modules, found {len(js_files)}"
    for path in js_files:
        proc = subprocess.run(
            ["node", "--check", str(path)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"Syntax error in {path}:\n{proc.stderr}"


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_extension_node_unit_suite_passes() -> None:
    """Execute ALL Node.js extension logic & DOM unit suites inside pytest so none rot silently."""
    mjs_files = sorted(str(p) for p in (ROOT / "tests").glob("*.mjs"))
    assert len(mjs_files) >= 30, f"Expected >= 30 .mjs test files, found {len(mjs_files)}"
    proc = subprocess.run(
        ["node", "--test", *mjs_files],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    assert proc.returncode == 0, f"Node unit tests failed:\n{proc.stdout}\n{proc.stderr}"


def test_zero_dangerous_code_sinks_across_repo() -> None:
    """Guarantee zero innerHTML/outerHTML/insertAdjacentHTML/eval/new Function/shell=True sinks (including .ts)."""
    pattern = re.compile(r"(innerHTML|outerHTML|insertAdjacentHTML|\beval\(|new Function\(|shell=True)")
    violations: list[str] = []
    for folder in ("extension", "hub", "scripts"):
        for path in sorted((ROOT / folder).rglob("*")):
            if path.suffix not in {".js", ".ts", ".py", ".html"} or not path.is_file():
                continue
            for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
                stripped = line.strip()
                if stripped.startswith(("*", "//", "#")):
                    continue
                if pattern.search(line):
                    violations.append(f"{path.relative_to(ROOT)}:{idx}: {stripped}")
    assert violations == [], "Dangerous code sinks detected:\n" + "\n".join(violations)


@pytest.mark.skipif(not shutil.which("agy"), reason="agy CLI not installed")
def test_antigravity_plugin_manifest_validates_strict() -> None:
    """Validate .agents/plugins/antigravity-chrome with `agy plugin validate --strict`."""
    proc = subprocess.run(
        ["agy", "plugin", "validate", "--strict", str(ROOT / ".agents/plugins/antigravity-chrome")],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert proc.returncode == 0, f"Plugin strict validation failed:\n{proc.stdout}\n{proc.stderr}"
