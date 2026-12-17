#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="${1:-$(pwd)}"
HOST="${NETSEC_V2_HOST:-127.0.0.1}"
PORT="${NETSEC_V2_PORT:-8000}"

cd "$REPO_DIR"

if [[ ! -f "pyproject.toml" || ! -d "services/api/netsec_control_plane" ]]; then
  echo "Run this script from the NetSec Agent V2 repository root, or pass the repo path as the first argument." >&2
  exit 2
fi

if [[ -f "NETSEC_PACKAGE_MANIFEST.json" ]]; then
  bash deploy/scripts/kali/verify-v2-package.sh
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
python -m pip install -r requirements.txt
python -m pip install -e .
python -m playwright install chromium \
  || echo "WARN: playwright chromium browser install failed; run 'python -m playwright install chromium' after bootstrap for browser_verify."

if [[ -f "NETSEC_PACKAGE_MANIFEST.json" && -f "apps/web/dist/index.html" ]]; then
  echo "Using verified prebuilt Web artifacts from the package."
else
  npm --prefix apps/web ci
  npm --prefix apps/web run typecheck
  npm --prefix apps/web run build
fi

python -m pytest --basetemp .tmp/pytest-kali-bootstrap \
  tests/unit/test_v2_contracts.py \
  tests/unit/test_agent_framework.py \
  tests/unit/test_agent_knowledge_runtime.py \
  tests/unit/test_agent_worker_daemon.py \
  tests/unit/test_web_intel_normalization.py \
  tests/unit/test_web_intel_boundary.py \
  tests/unit/test_web_intel_passive_discovery.py \
  tests/unit/test_web_intel_passive_runner.py \
  tests/unit/test_web_intel_web_surface.py \
  tests/unit/test_knowledge_service_registry.py \
  tests/unit/test_skill_service_registry.py \
  tests/unit/test_mcp_and_skills.py \
  tests/unit/test_mcp_probe.py \
  tests/unit/test_model_config.py \
  tests/unit/test_host_run_scheduler.py \
  tests/unit/test_control_plane_engagements.py \
  tests/unit/test_control_plane_store.py \
  tests/unit/test_control_plane_api.py \
  tests/unit/test_control_plane_cli.py \
  tests/unit/test_control_plane_sql_store.py \
  tests/unit/test_stage_handoff_builder.py \
  tests/unit/test_deploy_assets.py

echo
echo "Kali native Tool Runtime availability quick check:"
if ! bash deploy/scripts/kali/check-tooling.sh; then
  echo
  echo "[!] Tooling check reported missing required tools. Control plane bootstrap can still finish,"
  echo "    but real Agent execution should stay in dry-run/replay until tooling readiness is fixed."
fi

cat <<EOF

NetSec Agent V2 control plane is ready.

Start it with:
  export PATH="$HOME/.local/bin:$HOME/go/bin:$HOME/.cargo/bin:/usr/local/bin:$PATH"
  source .venv/bin/activate
  bash deploy/scripts/kali/start-control-plane.sh

For restart-recovery validation:
  The default Web-managed SQLite store is runtime/state/netsec-control-plane.sqlite3.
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

After creating an engagement, inspect read-only deployment readiness with:
  curl http://${HOST}:${PORT}/engagements/<engagement_id>/readiness

For machine-readable Kali Tool Runtime readiness:
  bash deploy/scripts/kali/check-tooling.sh --json

Keep HOST at 127.0.0.1 unless authentication is enabled.
EOF
