#!/usr/bin/env bash
# Launch the ActiveTrackingLantern desktop installer window (Linux / macOS).
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PY="${PYTHON:-python3}"
exec "$PY" -B "$SCRIPT_DIR/installer_window.py"
