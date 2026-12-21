#!/usr/bin/env bash
# Optional Linux / macOS deploy wrapper for ActiveTrackingLantern (GPL-3.0).
# Requires Arcane Lantern's zve1-open-gate-test kit (set KIT_DIR).
# Replug the USB cable between separate sessions (e.g. send -> poll).
#
# Usage:
#   export KIT_DIR="$HOME/re/zve1-open-gate-test/macos"
#   ./tools/deploy.sh dry                       # check payload size & SHA-256 (no USB)
#   ./tools/deploy.sh send                      # upload & load payload/takeover_probe.so
#   LIB=./payload/af_inspect.so ./tools/deploy.sh send
#   ./tools/deploy.sh poll                      # read result file (fresh session)
#   ./tools/deploy.sh clear                     # delete result file on camera RAM disk
#   ./tools/deploy.sh remove                    # remove leftover matching libJit.so
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
HARNESS="$SCRIPT_DIR/deploy_with_kit.py"

if [ -z "${KIT_DIR:-}" ]; then
  OS_PLAT="linux"
  if [ "$(uname -s)" = "Darwin" ]; then
    OS_PLAT="macos"
  fi
  for root in "$HOME/re" "$HOME/Downloads" "$HOME/Documents" "$HOME/Desktop" "$(dirname "$REPO_ROOT")"; do
    [ -d "$root" ] || continue
    for dir in "$root"/zve1-open-gate-test*; do
      [ -d "$dir" ] || continue
      for plat in "$OS_PLAT" macos linux; do
        cand="$dir/$plat"
        if [ -x "$cand/.venv/bin/python" ]; then
          KIT_DIR="$cand"
          echo "Auto-detected KIT_DIR: $KIT_DIR"
          break 3
        fi
      done
    done
  done
fi

if [ -z "${KIT_DIR:-}" ]; then
  echo "ERROR: KIT_DIR is not set and could not be auto-detected." >&2
  echo "Set KIT_DIR to your local zve1-open-gate-test platform folder (e.g. .../macos or .../linux)." >&2
  exit 1
fi

PY="$KIT_DIR/.venv/bin/python"
LIB="${LIB:-$REPO_ROOT/payload/takeover_probe.so}"
RES="${RESULT:-../../tmp_wbshd/zve1_takeover_result.txt}"
FW="${FIRMWARE_SHOWN:-2.02}"
SUDO="${SUDO:-sudo}"

if [ ! -x "$PY" ]; then
  echo "ERROR: Kit Python venv not found: $PY" >&2
  exit 1
fi

MODE="${1:-dry}"
case "$MODE" in
  dry)
    "$PY" -I -B "$HARNESS" --kit-dir "$KIT_DIR" --lib "$LIB" --result "$RES" --send
    ;;
  send)
    cd "$KIT_DIR" && $SUDO "$PY" -I -B "$HARNESS" --kit-dir "$KIT_DIR" --lib "$LIB" --result "$RES" --send --go --firmware-shown "$FW"
    ;;
  poll)
    cd "$KIT_DIR" && $SUDO "$PY" -I -B "$HARNESS" --kit-dir "$KIT_DIR" --lib "$LIB" --result "$RES" --poll --go --firmware-shown "$FW"
    ;;
  clear)
    cd "$KIT_DIR" && $SUDO "$PY" -I -B "$HARNESS" --kit-dir "$KIT_DIR" --lib "$LIB" --result "$RES" --clear --go --firmware-shown "$FW"
    ;;
  remove)
    cd "$KIT_DIR" && $SUDO "$PY" -I -B "$HARNESS" --kit-dir "$KIT_DIR" --lib "$LIB" --result "$RES" --remove-lib --go --firmware-shown "$FW"
    ;;
  *)
    echo "Usage: $0 dry|send|poll|clear|remove" >&2
    exit 2
    ;;
esac
