#!/usr/bin/env bash
# Unified QA Pyramid CI Gate for Antigravity in Chrome.
# Runs static checks -> unit & contract pyramid -> integration -> live Chrome E2E.
set -euo pipefail

ROOT="$(CDPATH= cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PYTHON="${ROOT}/.venv/bin/python"
PYTEST="${ROOT}/.venv/bin/pytest"
if [[ ! -x "$PYTHON" || ! -x "$PYTEST" ]]; then
  PYTHON="$(command -v python3 || true)"
  PYTEST="$(command -v pytest || true)"
fi
if [[ -z "$PYTHON" || ! -x "$PYTHON" ]]; then
  echo "Error: python3 not found (expected ${ROOT}/.venv/bin/python)." >&2
  exit 1
fi
if [[ -z "$PYTEST" || ! -x "$PYTEST" ]]; then
  echo "Error: pytest not found (expected ${ROOT}/.venv/bin/pytest). Run ./start_hub.sh or install [dev]." >&2
  exit 1
fi

echo "==> [1/4] Python bytecode compilation"
"$PYTHON" -m py_compile hub/*.py hub/pipeline/*.py scripts/*.py tests/*.py

echo "==> [2/4] Fast Unit & Contract Layer (Python + Node.js + static sinks + plugin)"
"$PYTEST" -v -m "unit or contract"

echo "==> [3/4] Integration & Chaos Layer (Hub WS, IPC, Policy, Subprocess, Voice)"
"$PYTEST" -v -m "integration"

if [[ "${SKIP_LIVE_CHROME:-0}" == "1" ]]; then
  echo "==> [4/4] Skipping live_chrome layer (SKIP_LIVE_CHROME=1)"
else
  echo "==> [4/4] Live Chrome & Real Unpacked MV3 Extension Layer"
  "$PYTEST" -v -m "live_chrome"
fi

echo "ALL QA PYRAMID GATES PASSED."
