#!/usr/bin/env bash
# Set up the Antigravity in Chrome Hub on macOS (Apple Silicon) from a code-only copy.
#
# The code ships without dependencies. This script fetches them:
#   1. uv and ffmpeg with Homebrew (only the ones that are missing)
#   2. .venv with the Hub's Python packages, including the voice extra (faster-whisper)
#   3. the Whisper speech model into ~/.cache/huggingface (default: medium, about 1.5 GB)
# Optional steps, only when asked for:
#   --extension-id ID   register the native host and pin the Hub to this extension ID
#   --register-mcp      add the antigravity-chrome entry to ~/.gemini/config/mcp_config.json (backs it up)
#   --service           run the Hub in the background as a launchd agent
#
# Usage: scripts/setup_mac.sh [--model medium|small.en|base.en|none] [--extension-id ID]
#                             [--register-mcp] [--service] [--dry-run]
# --dry-run prints every command without running it. Safe to run again: done steps are skipped.

set -euo pipefail

ROOT="$(CDPATH= cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODEL="medium"
EXT_ID=""
REGISTER_MCP=0
SERVICE=0
DRY_RUN=0

usage() {
  sed -n '2,16p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

need_value() {
  if [ $# -lt 2 ] || [ -z "$2" ]; then echo "$1 needs a value." >&2; exit 2; fi
}

while [ $# -gt 0 ]; do
  case "$1" in
    --model) need_value "$@"; MODEL="$2"; shift 2 ;;
    --extension-id) need_value "$@"; EXT_ID="$2"; shift 2 ;;
    --register-mcp) REGISTER_MCP=1; shift ;;
    --service) SERVICE=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "$MODEL" in
  # Only the models the Hub finds in the cache by itself (PREFERRED_LOCAL_MODELS in hub/voice.py)
  tiny|tiny.en|base|base.en|small|small.en|medium|medium.en|large-v3-turbo|none) ;;
  *) echo "Unknown --model '$MODEL'. Use medium, small.en, base.en, large-v3-turbo or none." >&2; exit 2 ;;
esac
if [ -n "$EXT_ID" ]; then
  EXT_ID="$(printf '%s' "$EXT_ID" | tr '[:upper:]' '[:lower:]')"
  if ! printf '%s' "$EXT_ID" | grep -Eq '^[a-p]{32}$'; then
    echo "--extension-id must be the 32-letter ID from chrome://extensions (letters a to p)." >&2
    exit 2
  fi
fi

step() { printf '\n==> %s\n' "$*"; }
run() {
  printf '+ %s\n' "$*"
  if [ "$DRY_RUN" -eq 0 ]; then "$@"; fi
}

step "Checking the machine"
OS="$(uname -s)"
ARCH="$(uname -m)"
if [ "$OS" != "Darwin" ]; then
  echo "This script is for macOS (found $OS). On Linux use ./start_hub.sh and the README." >&2
  exit 1
fi
if [ "$ARCH" != "arm64" ]; then
  echo "Note: this Mac is $ARCH, not Apple Silicon (arm64). The steps are the same; carrying on."
fi
echo "macOS $ARCH, project at $ROOT"
case "$ROOT" in
  "$HOME/Downloads"|"$HOME/Downloads/"*|"$HOME/Desktop"|"$HOME/Desktop/"*|"$HOME/Documents"|"$HOME/Documents/"*)
    echo "Warning: $ROOT is inside a macOS privacy-protected folder (Downloads/Desktop/Documents)." >&2
    echo "Background launchd services may fail with 'Operation not permitted'. Consider moving the repo (e.g. ~/src/antigravity-in-chrome)." >&2
    ;;
esac

if [ -d "$HOME/.local/bin" ]; then
  case ":$PATH:" in
    *":$HOME/.local/bin:"*) ;;
    *) PATH="$HOME/.local/bin:$PATH"; export PATH ;;
  esac
fi

step "1. uv and ffmpeg (Homebrew)"
MISSING=""
command -v uv >/dev/null 2>&1 || MISSING="$MISSING uv"
command -v ffmpeg >/dev/null 2>&1 || MISSING="$MISSING ffmpeg"
if [ -n "$MISSING" ]; then
  if ! command -v brew >/dev/null 2>&1 && [ "${AGY_SETUP_SKIP_DEFAULT_BREW_DIRS:-0}" != "1" ]; then
    for b in /opt/homebrew/bin/brew /usr/local/bin/brew; do
      if [ -x "$b" ]; then eval "$("$b" shellenv)"; break; fi
    done
  fi
  if ! command -v brew >/dev/null 2>&1; then
    echo "Homebrew is not installed (needed to install:$MISSING). Install it from https://brew.sh (it asks for your password)," >&2
    echo "then run this script again." >&2
    exit 1
  fi
  # Re-check in case brew shellenv put uv or ffmpeg on PATH
  MISSING=""
  command -v uv >/dev/null 2>&1 || MISSING="$MISSING uv"
  command -v ffmpeg >/dev/null 2>&1 || MISSING="$MISSING ffmpeg"
fi
if [ -n "$MISSING" ]; then
  # shellcheck disable=SC2086
  run brew install $MISSING
else
  echo "uv and ffmpeg are already installed."
fi

step "2. Python environment (.venv) and packages"
PY="$ROOT/.venv/bin/python"
if [ ! -x "$PY" ]; then
  run uv venv --python 3.12 "$ROOT/.venv"
else
  echo ".venv already exists."
fi
VOICE_OK=1
if ! run uv pip install --python "$PY" -e "$ROOT[dev,voice]"; then
  VOICE_OK=0
  echo "The voice extra did not install; installing the Hub without voice dictation." >&2
  run uv pip install --python "$PY" -e "$ROOT[dev]"
fi

step "3. Whisper speech model ($MODEL)"
if [ "$MODEL" = "none" ]; then
  echo "Skipped. The side panel will ask before downloading a model on the first mic press."
elif [ "$VOICE_OK" -eq 0 ]; then
  echo "Skipped: voice extra (faster-whisper) was not installed."
else
  run "$PY" -c "from faster_whisper import download_model; print('model ready at', download_model('$MODEL'))"
fi

if [ -n "$EXT_ID" ]; then
  step "4. Native host and extension ID pin"
  run "$PY" "$ROOT/scripts/install_native_host.py" --extension-id "$EXT_ID" --install
fi

if [ "$REGISTER_MCP" -eq 1 ]; then
  step "5. Browser tools for agy (mcp_config.json)"
  run "$PY" "$ROOT/scripts/register_mcp.py" --apply
fi

if [ "$SERVICE" -eq 1 ]; then
  step "6. Background service (launchd)"
  run "$PY" "$ROOT/scripts/install_service.py" --install
fi

step "Done"
if [ "$DRY_RUN" -eq 1 ]; then
  echo "Dry run: nothing was changed."
fi
[ -n "$EXT_ID" ] || echo "Next: load $ROOT/extension unpacked at chrome://extensions, then run this script again with --extension-id <ID>."
[ "$REGISTER_MCP" -eq 1 ] || echo "Next: run it with --register-mcp so the side panel agent gets the browser tools."
[ "$SERVICE" -eq 1 ] || echo "Start the Hub with ./start_hub.sh, or run this script with --service to keep it running in the background."
if ! command -v agy >/dev/null 2>&1 \
   && [ ! -x "$HOME/.local/bin/agy" ] \
   && [ ! -x "$HOME/.gemini/antigravity-cli/bin/agy" ] \
   && [ ! -x "$HOME/.antigravity/antigravity/bin/agy" ] \
   && [ ! -x "/Applications/Antigravity.app/Contents/Resources/app/bin/agy" ]; then
  echo "Note: 'agy' CLI was not found on PATH or in standard macOS locations. Install Antigravity CLI to use the Side Panel chat agent."
fi
