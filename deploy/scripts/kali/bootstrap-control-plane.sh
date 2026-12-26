#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="${1:-$(pwd)}"
HOST="${NETSEC_HOST:-127.0.0.1}"
PORT="${NETSEC_PORT:-8000}"
PROFILE="${NETSEC_INSTALL_PROFILE:-full}"

cd "$REPO_DIR"

if [[ ! -f "pyproject.toml" || ! -d "services/control_plane/netsec_control_plane" ]]; then
  echo "Run this script from the NetSec Agent Runtime V3 repository root, or pass the repo path as the first argument." >&2
  exit 2
fi

if [[ -f "NETSEC_PACKAGE_MANIFEST.json" ]]; then
  bash deploy/scripts/kali/verify-package.sh
else
  echo "Package manifest not found; continuing as a source checkout/bootstrap run."
fi

python3 - <<'PY'
import sys
if sys.version_info < (3, 13):
    raise SystemExit(f"Python 3.13+ is required, found {sys.version.split()[0]}")
PY

for command in node npm; do
  if ! command -v "$command" >/dev/null 2>&1; then
    echo "Node.js/npm is required to build the Web product. Install the current Node.js LTS package, then rerun." >&2
    exit 2
  fi
done

mkdir -p runtime/config runtime/secrets runtime/state artifacts knowledge/objects .tmp
chmod 700 runtime/secrets

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
case "$PROFILE" in
  core)
    INSTALL_TARGET="."
    ;;
  control-plane)
    INSTALL_TARGET=".[control-plane]"
    ;;
  production)
    INSTALL_TARGET=".[control-plane,model-litellm,browser,knowledge,capabilities]"
    ;;
  full)
    INSTALL_TARGET=".[control-plane,model-litellm,browser,knowledge,capabilities,dev]"
    ;;
  *)
    echo "Unsupported NETSEC_INSTALL_PROFILE=$PROFILE (expected core, control-plane, production or full)." >&2
    exit 2
    ;;
esac
python -m pip install -e "$INSTALL_TARGET"
if [[ "$PROFILE" == "production" || "$PROFILE" == "full" ]]; then
  python -m playwright install chromium \
    || echo "WARN: playwright chromium browser install failed; run 'python -m playwright install chromium' after bootstrap for browser_verify."
fi

if [[ -f "NETSEC_PACKAGE_MANIFEST.json" && -f "apps/web/dist/index.html" ]]; then
  echo "Using verified prebuilt Web artifacts from the package."
else
  npm --prefix apps/web ci
  npm --prefix apps/web run typecheck
  npm --prefix apps/web run build
fi

if [[ -d tests/unit ]]; then
  if python -c "import pytest" >/dev/null 2>&1; then
    python -m pytest --basetemp .tmp/pytest-kali-bootstrap \
      tests/unit/test_runtime_v3_legacy_removal.py \
      tests/unit/test_runtime_v3_frontend_contract.py \
      tests/unit/test_runtime_v3_api.py \
      tests/unit/test_deploy_assets.py
  else
    echo "pytest is not installed for profile $PROFILE; skipping source smoke tests."
  fi
else
  echo "Release package excludes tests by design; startup relies on the clean release gate bound in NETSEC_PACKAGE_MANIFEST.json."
fi

echo
echo "Kali native Tool Runtime availability quick check:"
if ! bash deploy/scripts/kali/check-tooling.sh; then
  echo
  echo "[!] Tooling check reported missing required tools. Control plane bootstrap can still finish,"
  echo "    but real Agent execution should stay in dry-run/replay until tooling readiness is fixed."
fi

cat <<EOF

NetSec Agent Runtime V3 control plane is ready.

Start it with:
  export PATH="$HOME/.local/bin:$HOME/go/bin:$HOME/.cargo/bin:/usr/local/bin:$PATH"
  source .venv/bin/activate
  bash deploy/scripts/kali/start-control-plane.sh

For restart-recovery validation:
  The default Runtime V3 SQLite store is runtime/state/netsec-runtime-v3.sqlite3.
  Stop and restart the same command, then resume the task from /app/.

For the production-shaped Knowledge stack:
  bash deploy/scripts/kali/bootstrap-knowledge-stack.sh bootstrap
  bash deploy/scripts/kali/bootstrap-mcp-connectors.sh bootstrap
  Then use Web Settings to test PostgreSQL/pgvector, OpenSearch, Neo4j and Ollama,
  restart the control plane when prompted, and rebuild the Knowledge index.

After the control plane is running:
  bash deploy/scripts/kali/bootstrap-mcp-connectors.sh probe
  bash deploy/scripts/kali/import-cyberstrike-knowledge.sh

Open on the Kali VM:
  http://${HOST}:${PORT}/app/

After startup, inspect the Runtime V3 service status with:
  curl http://${HOST}:${PORT}/health
  curl http://${HOST}:${PORT}/system/status

For machine-readable Kali Tool Runtime readiness:
  bash deploy/scripts/kali/check-tooling.sh --json

Keep HOST at 127.0.0.1 unless authentication is enabled.
EOF
