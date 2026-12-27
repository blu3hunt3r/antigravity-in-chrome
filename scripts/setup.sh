#!/usr/bin/env bash
# Cross-platform setup entrypoint for Antigravity in Chrome (Linux & macOS).
# Dispatches to scripts/setup_linux.sh on Linux or scripts/setup_mac.sh on macOS.
set -euo pipefail

ROOT="$(CDPATH= cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OS="$(uname -s)"

case "$OS" in
  Linux)
    exec "$ROOT/scripts/setup_linux.sh" "$@"
    ;;
  Darwin)
    exec "$ROOT/scripts/setup_mac.sh" "$@"
    ;;
  *)
    echo "Unsupported OS: $OS. Antigravity in Chrome supports Linux and macOS." >&2
    exit 1
    ;;
esac
