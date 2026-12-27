#!/bin/sh
# Starts the Antigravity in Chrome Local Hub for the agy plugin sidecar (sidecar.json).
#
# agy runs a plugin sidecar from the sidecar's own folder and does not put the project's .venv on
# PATH, so the Hub's console script (.venv/bin/antigravity-chrome-hub) cannot be found by name.
# This script walks up from its own location to find the project root (hub/server.py), working
# both from the workspace plugin (.agents/plugins/antigravity-chrome/sidecars/antigravity-chrome-hub)
# and the repo-root plugin layout (sidecars/antigravity-chrome-hub). It never installs anything:
# run ./start_hub.sh or ./scripts/setup.sh once to create the .venv.
set -eu

PATH="${HOME:+$HOME/.local/bin:}/opt/homebrew/bin:/usr/local/bin:${PATH:-/usr/bin:/bin}"
export PATH

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=""
if [ -n "${AGY_CHROME_REPO:-}" ] && [ -f "$AGY_CHROME_REPO/hub/server.py" ]; then
  ROOT=$(CDPATH= cd -- "$AGY_CHROME_REPO" && pwd)
else
  CAND="$HERE"
  while [ "$CAND" != "/" ] && [ -n "$CAND" ]; do
    if [ -f "$CAND/hub/server.py" ]; then
      ROOT="$CAND"
      break
    fi
    NEXT=$(dirname -- "$CAND")
    [ "$NEXT" = "$CAND" ] && break
    CAND="$NEXT"
  done
fi

if [ -z "$ROOT" ]; then
  case "$HERE" in
    */.agents/plugins/*/sidecars/*)
      ROOT=$(CDPATH= cd -- "$HERE/../../../../.." 2>/dev/null && pwd || printf '%s' "$HERE")
      ;;
    *)
      ROOT=$(CDPATH= cd -- "$HERE/../.." 2>/dev/null && pwd || printf '%s' "$HERE")
      ;;
  esac
fi

PY="$ROOT/.venv/bin/python"

if [ -x "$PY" ] && [ -f "$ROOT/hub/server.py" ]; then
  PYTHONPATH="$ROOT"
  export PYTHONPATH
  exec "$PY" -m hub.server "$@"
fi

# The plugin was installed away from the project: use an installed Hub if there is one on PATH.
if command -v antigravity-chrome-hub >/dev/null 2>&1; then
  exec antigravity-chrome-hub "$@"
fi

echo "antigravity-chrome sidecar: cannot start the Local Hub: $PY not found." >&2
echo "Run $ROOT/start_hub.sh once to create the project's .venv (or put antigravity-chrome-hub on PATH), then start the sidecar again." >&2
exit 127
