#!/usr/bin/env bash
# Launch HELIX from the repository root.
# Override the app with: HELIX_APP=HELIX_V10.6.py ./scripts/run.sh
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ -f .env ]]; then
  set -a
  # shellcheck disable=SC1091
  source .env
  set +a
fi

APP="${HELIX_APP:-HELIX_V11_12_honest.py}"
PYTHON_BIN="${PYTHON:-python3}"

exec "$PYTHON_BIN" "$APP" "$@"
