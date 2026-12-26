#!/usr/bin/env bash
# Synapse-Core v2.1.2 — Local-Only Web Explorer Launcher (Phase 5 / Task 5.1)
# Security invariants:
#   - Strictly binds ONLY to loopback 127.0.0.1 (refuses 0.0.0.0, ::, or LAN hosts).
#   - Requires explicit SYNAPSE_VAULT_PATH or --vault pointing to an initialized non-symlink Vault.
#   - Never hardcodes, initializes, or pollutes any external Memory-Vault directory.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
VENV_PY="${SYNAPSE_PYTHON:-$SCRIPT_DIR/.venv/bin/python}"

HOST="${SYNAPSE_EXPLORER_HOST:-127.0.0.1}"
PORT="${SYNAPSE_EXPLORER_PORT:-8765}"
VAULT_PATH="${SYNAPSE_VAULT_PATH:-}"
CHECK_ONLY=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --vault)
      if [ "$#" -lt 2 ]; then
        echo "ERROR: --vault requires a directory path argument." >&2
        exit 2
      fi
      VAULT_PATH="$2"
      shift 2
      ;;
    --port)
      if [ "$#" -lt 2 ]; then
        echo "ERROR: --port requires an integer argument." >&2
        exit 2
      fi
      PORT="$2"
      shift 2
      ;;
    --host)
      if [ "$#" -lt 2 ]; then
        echo "ERROR: --host requires an address argument." >&2
        exit 2
      fi
      HOST="$2"
      shift 2
      ;;
    --check)
      CHECK_ONLY=1
      shift 1
      ;;
    -h|--help)
      echo "Usage: start_explorer.command --vault /path/to/vault [--port 8765] [--check]"
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option '$1'." >&2
      exit 2
      ;;
  esac
done

# 1. Hard loopback-only host guard (127.0.0.1 ONLY)
if [ "$HOST" != "127.0.0.1" ]; then
  echo "ERROR: Refusing non-loopback bind host '$HOST'. Synapse-Core Explorer binds ONLY to 127.0.0.1." >&2
  exit 2
fi

# 2. Strict TCP port check (1..65535)
case "$PORT" in
  ''|*[!0-9]*)
    echo "ERROR: Invalid port '$PORT'. Expected integer in 1..65535." >&2
    exit 2
    ;;
esac
if [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
  echo "ERROR: Port '$PORT' out of range (1..65535)." >&2
  exit 2
fi

# 3. Explicit non-symlink initialized Vault check
if [ -z "$VAULT_PATH" ]; then
  echo "ERROR: Vault path is required. Set SYNAPSE_VAULT_PATH or pass --vault \"/path/to/vault\"." >&2
  exit 2
fi
if [ -L "$VAULT_PATH" ]; then
  echo "ERROR: Refusing symlink vault path '$VAULT_PATH'." >&2
  exit 2
fi
if [ ! -d "$VAULT_PATH" ]; then
  echo "ERROR: Vault directory does not exist: '$VAULT_PATH'." >&2
  exit 2
fi
if [ ! -f "$VAULT_PATH/vault.yaml" ]; then
  echo "ERROR: Missing '$VAULT_PATH/vault.yaml'. Initialize caller profiles before launching Explorer." >&2
  exit 2
fi

if [ ! -x "$VENV_PY" ]; then
  echo "ERROR: Local .venv not found at '$VENV_PY'. Run ./install.command first." >&2
  exit 1
fi

if [ "$CHECK_ONLY" -eq 1 ]; then
  echo "OK: Loopback guard (127.0.0.1:$PORT) and vault validation passed for '$VAULT_PATH'."
  exit 0
fi

echo "Starting Synapse-Core Web Explorer API on http://127.0.0.1:$PORT ..."
exec "$VENV_PY" -m synapse_core.interfaces.explorer_api \
  --vault "$VAULT_PATH" \
  --code-root "$SCRIPT_DIR" \
  --host "127.0.0.1" \
  --port "$PORT"
