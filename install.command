#!/usr/bin/env bash
# Synapse-Core v2.1.2 — macOS Local Environment Installer (Phase 5 / Task 5.1)
# Safe by construction: installs Python .venv strictly inside the code directory
# and NEVER writes to, creates, or modifies any Memory-Vault directory.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
VENV_DIR="$SCRIPT_DIR/.venv"

find_python() {
  for cand in python3.14 python3.13 python3.12 python3; do
    if command -v "$cand" >/dev/null 2>&1; then
      if "$cand" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)"; then
        echo "$cand"
        return 0
      fi
    fi
  done
  return 1
}

echo "=== Synapse-Core Local Installer ==="
echo "Code Root: $SCRIPT_DIR"

if [ ! -f "$SCRIPT_DIR/pyproject.toml" ]; then
  echo "ERROR: pyproject.toml not found in '$SCRIPT_DIR'." >&2
  exit 1
fi

PYTHON_BIN="$(find_python)" || {
  echo "ERROR: Python >= 3.12 is required. Please install Python 3.12+ and retry." >&2
  exit 1
}
echo "Using Python: $($PYTHON_BIN --version)"

if [ ! -x "$VENV_DIR/bin/python" ]; then
  echo "Creating virtual environment at '$VENV_DIR'..."
  "$PYTHON_BIN" -m venv "$VENV_DIR"
else
  echo "Reusing existing virtual environment at '$VENV_DIR'."
fi

VENV_PY="$VENV_DIR/bin/python"
echo "Installing Synapse-Core package dependencies into .venv..."
"$VENV_PY" -m pip install --upgrade pip >/dev/null
"$VENV_PY" -m pip install -e "$SCRIPT_DIR"

"$VENV_PY" -c "import synapse_core.interfaces.explorer_api; print('Verified: synapse_core.interfaces.explorer_api import OK.')"

echo ""
echo "Installation complete. No Memory-Vault directory was created or modified."
echo "Next step: export SYNAPSE_VAULT_PATH=\"/path/to/your/vault\" && ./start_explorer.command"
