#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="${1:-$(pwd)}"

cd "$REPO_DIR"
REPO_DIR="$(pwd)"

bash deploy/scripts/kali/bootstrap-v2-control-plane.sh "$REPO_DIR"
bash deploy/scripts/kali/bootstrap-knowledge-stack.sh bootstrap "$REPO_DIR"
bash deploy/scripts/kali/bootstrap-mcp-connectors.sh bootstrap "$REPO_DIR"

cat <<'EOF'

Kali product dependencies and local runtime configuration are prepared.

Start the control plane:
  source .venv/bin/activate
  python -m netsec_control_plane --host 127.0.0.1 --port 8000

Then, in another terminal:
  bash deploy/scripts/kali/bootstrap-mcp-connectors.sh probe
  bash deploy/scripts/kali/import-cyberstrike-knowledge.sh

Use Web Settings to test all Knowledge connections, review imported MCP tool
schemas, and review Knowledge graph candidates. The initial pgvector migration
has already been applied; rerun the migrate action after later vector changes.
EOF
