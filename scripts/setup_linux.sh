#!/usr/bin/env bash
# Set up the Antigravity in Chrome Hub on Linux (x86_64 or arm64).
#
# This script prepares the local Python Hub without requiring sudo:
#   1. Checks for uv (required) and ffmpeg (optional, needed for voice dictation & MP4/WebM recording)
#   2. Creates .venv with Python 3.12 and installs the Hub packages (including optional faster-whisper)
#   3. Downloads the Whisper speech model into ~/.cache/huggingface (default: medium; use --model none to skip)
# Optional steps, only when asked for:
#   --extension-id ID   register the Native Messaging Host and pin the Hub to this extension ID
#   --browser NAME      target browser for native host (chrome|chromium|chrome-beta|chrome-canary|brave|vivaldi|edge)
#   --register-mcp      add the antigravity-chrome entry to ~/.gemini/config/mcp_config.json (backs it up)
#   --transport MODE    MCP transport for --register-mcp: http (default) or stdio
#   --profile NAME      HTTP MCP catalog profile: compact (default, 27 tools) or full (44 tools)
#   --service           run the Hub in the background as a hardened systemd --user service
#
# Usage: scripts/setup_linux.sh [--model medium|small.en|base.en|none] [--extension-id ID]
#                               [--browser chrome] [--register-mcp] [--transport http|stdio]
#                               [--profile compact|full] [--service] [--dry-run]
# --dry-run prints every command without running it. Safe to run again: done steps are skipped.

set -euo pipefail

ROOT="$(CDPATH= cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODEL="medium"
EXT_ID=""
BROWSER="chrome"
REGISTER_MCP=0
TRANSPORT="http"
PROFILE="compact"
SERVICE=0
DRY_RUN=0

usage() {
  sed -n '2,19p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

need_value() {
  if [ $# -lt 2 ] || [ -z "$2" ]; then echo "$1 needs a value." >&2; exit 2; fi
}

while [ $# -gt 0 ]; do
  case "$1" in
    --model) need_value "$@"; MODEL="$2"; shift 2 ;;
    --extension-id) need_value "$@"; EXT_ID="$2"; shift 2 ;;
    --browser) need_value "$@"; BROWSER="$2"; shift 2 ;;
    --register-mcp) REGISTER_MCP=1; shift ;;
    --transport) need_value "$@"; TRANSPORT="$2"; shift 2 ;;
    --profile) need_value "$@"; PROFILE="$2"; shift 2 ;;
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
case "$BROWSER" in
  chrome|chromium|chrome-beta|chrome-canary|brave|vivaldi|edge) ;;
  *) echo "Unknown --browser '$BROWSER'. Use chrome, chromium, chrome-beta, chrome-canary, brave, vivaldi or edge." >&2; exit 2 ;;
esac
case "$TRANSPORT" in
  http|stdio) ;;
  *) echo "Unknown --transport '$TRANSPORT'. Use http or stdio." >&2; exit 2 ;;
esac
case "$PROFILE" in
  compact|full) ;;
  *) echo "Unknown --profile '$PROFILE'. Use compact or full." >&2; exit 2 ;;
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

ffmpeg_install_hint() {
  if command -v apt-get >/dev/null 2>&1; then
    echo "sudo apt-get update && sudo apt-get install -y ffmpeg"
  elif command -v dnf >/dev/null 2>&1; then
    echo "sudo dnf install -y ffmpeg"
  elif command -v pacman >/dev/null 2>&1; then
    echo "sudo pacman -S ffmpeg"
  elif command -v zypper >/dev/null 2>&1; then
    echo "sudo zypper install ffmpeg"
  else
    echo "install ffmpeg using your Linux distribution's package manager"
  fi
}

step "Checking the machine"
OS="$(uname -s)"
ARCH="$(uname -m)"
if [ "$OS" != "Linux" ]; then
  echo "This script is for Linux (found $OS). On macOS use scripts/setup_mac.sh." >&2
  exit 1
fi
echo "Linux $ARCH, project at $ROOT"

if [ -d "$HOME/.local/bin" ]; then
  case ":$PATH:" in
    *":$HOME/.local/bin:"*) ;;
    *) PATH="$HOME/.local/bin:$PATH"; export PATH ;;
  esac
fi

step "1. uv and ffmpeg"
if ! command -v uv >/dev/null 2>&1; then
  echo "'uv' is not installed (needed to create .venv and install Hub packages)." >&2
  echo "Install uv from https://docs.astral.sh/uv/ (for example: curl -LsSf https://astral.sh/uv/install.sh | sh)," >&2
  echo "ensure ~/.local/bin is on PATH, then run this script again." >&2
  exit 1
fi
if command -v ffmpeg >/dev/null 2>&1; then
  echo "uv and ffmpeg are already installed."
else
  echo "uv is installed."
  echo "Note: ffmpeg was not found on PATH. Voice dictation and MP4/WebM recording need ffmpeg:"
  echo "  $(ffmpeg_install_hint)"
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
  step "4. Native host and extension ID pin ($BROWSER)"
  run "$PY" "$ROOT/scripts/install_native_host.py" --browser "$BROWSER" --extension-id "$EXT_ID" --install
fi

if [ "$REGISTER_MCP" -eq 1 ]; then
  step "5. Browser tools for agy (mcp_config.json)"
  if [ "$TRANSPORT" = "http" ]; then
    run "$PY" "$ROOT/scripts/register_mcp.py" --transport http --profile "$PROFILE" --apply
  else
    run "$PY" "$ROOT/scripts/register_mcp.py" --transport stdio --apply
  fi
fi

if [ "$SERVICE" -eq 1 ]; then
  step "6. Background service (systemd --user)"
  run "$PY" "$ROOT/scripts/install_service.py" --install
fi

step "Done"
if [ "$DRY_RUN" -eq 1 ]; then
  echo "Dry run: nothing was changed."
fi
[ -n "$EXT_ID" ] || echo "Next: load $ROOT/extension unpacked at chrome://extensions, then run this script again with --extension-id <ID>."
[ "$REGISTER_MCP" -eq 1 ] || echo "Next: run it with --register-mcp so agy and the side panel agent get the browser tools."
[ "$SERVICE" -eq 1 ] || echo "Start the Hub with ./start_hub.sh, or run this script with --service to run it under systemd --user."
if ! command -v agy >/dev/null 2>&1 \
   && [ ! -x "$HOME/.local/bin/agy" ] \
   && [ ! -x "$HOME/.gemini/antigravity-cli/bin/agy" ] \
   && [ ! -x "$HOME/.antigravity/antigravity/bin/agy" ]; then
  echo "Note: 'agy' CLI was not found on PATH or in standard Linux locations. Install Antigravity CLI to use the Side Panel chat agent."
fi
if [ -r /proc/sys/kernel/apparmor_restrict_unprivileged_userns ]; then
  USERNS_RESTRICT="$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || true)"
  if [ "$USERNS_RESTRICT" = "1" ]; then
    echo "Note: kernel.apparmor_restrict_unprivileged_userns=1 is active on this system; agy's terminal sandbox may be unavailable, while the Hub's deny rules still block shell commands and file writes."
  fi
fi
