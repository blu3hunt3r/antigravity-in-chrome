#!/usr/bin/env bash
set -euo pipefail

ROOT="$(CDPATH= cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHONPATH="${ROOT}"

if [[ ! -x "${ROOT}/.venv/bin/python" ]]; then
  UV_BIN="$(command -v uv || true)"
  if [[ -z "${UV_BIN}" ]]; then
    for cand in "${HOME:-}/.local/bin/uv" /opt/homebrew/bin/uv /usr/local/bin/uv; do
      if [[ -x "${cand}" ]]; then
        UV_BIN="${cand}"
        break
      fi
    done
  fi
  if [[ -z "${UV_BIN}" ]]; then
    echo "Error: 'uv' not found in PATH, ~/.local/bin, /opt/homebrew/bin, or /usr/local/bin." >&2
    exit 1
  fi
  echo "Virtual environment not found at ${ROOT}/.venv. Creating with uv..."
  "${UV_BIN}" venv --python 3.12 "${ROOT}/.venv"
  # Voice dictation runs on the optional "voice" extra (faster-whisper). Install [dev,voice] in a
  # single pass; if it fails, fall back to [dev] so the Hub still starts and explains it cleanly.
  if ! "${UV_BIN}" pip install --python "${ROOT}/.venv/bin/python" -e "${ROOT}[dev,voice]"; then
    echo "Warning: could not install the voice extra (faster-whisper). Voice dictation stays off until you run:" >&2
    echo "  uv pip install --python \"${ROOT}/.venv/bin/python\" -e \"${ROOT}[voice]\"" >&2
    "${UV_BIN}" pip install --python "${ROOT}/.venv/bin/python" -e "${ROOT}[dev]"
  fi
fi

exec "${ROOT}/.venv/bin/python" -m hub.server "$@"
