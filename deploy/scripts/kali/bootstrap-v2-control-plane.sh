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

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m pip install -e .

python -m pytest --basetemp artifacts/pytest-tmp \
  tests/unit/test_v2_contracts.py \
  tests/unit/test_host_agent_adapter.py \
  tests/unit/test_web_intel_normalization.py \
  tests/unit/test_web_intel_boundary.py \
  tests/unit/test_web_intel_passive_discovery.py \
  tests/unit/test_web_intel_passive_runner.py \
  tests/unit/test_web_intel_web_surface.py \
  tests/unit/test_skill_service_registry.py \
  tests/unit/test_model_config.py \
  tests/unit/test_host_run_scheduler.py \
  tests/unit/test_control_plane_engagements.py \
  tests/unit/test_control_plane_store.py \
  tests/unit/test_control_plane_api.py \
  tests/unit/test_control_plane_cli.py \
  tests/unit/test_control_plane_sql_store.py \
  tests/unit/test_stage_handoff_builder.py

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
  source .venv/bin/activate
  cp configs/runtime.defaults.yaml configs/runtime.local.yaml
  python -m netsec_control_plane --host ${HOST} --port ${PORT} --runtime-config configs/runtime.local.yaml

For restart-recovery validation:
  mkdir -p artifacts/dev
  python -m netsec_control_plane --host ${HOST} --port ${PORT} \
    --runtime-config configs/runtime.local.yaml \
    --database-url sqlite+pysqlite:///artifacts/dev/control-plane.sqlite3

For local Knowledge embedding indexing with Ollama/bge-m3:
  ollama pull bge-m3
  python -m netsec_control_plane --host ${HOST} --port ${PORT} \
    --runtime-config configs/runtime.local.yaml \
    --database-url sqlite+pysqlite:///artifacts/dev/control-plane.sqlite3 \
    --knowledge-embedding-provider ollama \
    --knowledge-embedding-model bge-m3 \
    --knowledge-embedding-base-url http://127.0.0.1:11434

Open on the Kali VM:
  http://${HOST}:${PORT}/console/operator-console.html

After creating an engagement, inspect read-only deployment readiness with:
  curl http://${HOST}:${PORT}/engagements/<engagement_id>/readiness

For machine-readable Kali Tool Runtime readiness:
  bash deploy/scripts/kali/check-tooling.sh --json

Keep HOST at 127.0.0.1 unless authentication is enabled.
EOF
