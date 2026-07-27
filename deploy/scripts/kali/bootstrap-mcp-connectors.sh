#!/usr/bin/env bash
set -euo pipefail

ACTION="${1:-bootstrap}"
REPO_DIR="${2:-$(pwd)}"
CONTROL_PLANE_URL="${NETSEC_CONTROL_PLANE_URL:-http://127.0.0.1:8000}"

cd "$REPO_DIR"
REPO_DIR="$(pwd)"

PACKAGES=(
  "github-security-mcp@0.1.0"
  "cve-mcp@0.2.0"
  "osint-mcp-server@0.2.0"
)
CONNECTORS=(github-security cve osint)
MCP_RUNTIME_DIR="$REPO_DIR/runtime/mcp"
MCP_SECRET_FILE="$REPO_DIR/runtime/secrets/mcp-connectors.env"

require_runtime() {
  if [[ ! -x "$REPO_DIR/.venv/bin/python" ]]; then
    echo "Run bootstrap-v2-control-plane.sh before configuring MCP connectors." >&2
    exit 2
  fi
}

prepare_packages() {
  for command in node npm; do
    if ! command -v "$command" >/dev/null 2>&1; then
      echo "$command is required for the default stdio MCP connectors." >&2
      exit 2
    fi
  done
  mkdir -p "$MCP_RUNTIME_DIR" "$(dirname "$MCP_SECRET_FILE")"
  if [[ ! -f "$MCP_RUNTIME_DIR/package.json" ]]; then
    cat > "$MCP_RUNTIME_DIR/package.json" <<'JSON'
{"name":"netsec-managed-mcp-connectors","private":true,"version":"1.0.0"}
JSON
  fi
  npm install --prefix "$MCP_RUNTIME_DIR" --save-exact --omit=dev --no-audit --no-fund "${PACKAGES[@]}"
  if [[ ! -f "$MCP_SECRET_FILE" ]]; then
    umask 077
    cat > "$MCP_SECRET_FILE" <<'EOF'
# Optional connector credentials. Keep this file local; it is ignored by Git.
GITHUB_TOKEN=
NVD_API_KEY=
SHODAN_API_KEY=
VT_API_KEY=
ST_API_KEY=
CENSYS_API_ID=
CENSYS_API_SECRET=
EOF
    chmod 600 "$MCP_SECRET_FILE"
  fi
  echo "Installed pinned MCP packages under $MCP_RUNTIME_DIR"
  echo "Optional connector secrets: $MCP_SECRET_FILE"
}

configure_connectors() {
  require_runtime
  local entry
  for entry in \
    "$MCP_RUNTIME_DIR/node_modules/github-security-mcp/dist/index.js" \
    "$MCP_RUNTIME_DIR/node_modules/cve-mcp/dist/index.js" \
    "$MCP_RUNTIME_DIR/node_modules/osint-mcp-server/dist/index.js"; do
    if [[ ! -f "$entry" ]]; then
      echo "Managed MCP package entrypoint is missing: $entry" >&2
      echo "Run: $0 prepare $REPO_DIR" >&2
      exit 2
    fi
  done
  export NETSEC_MCP_RUNTIME_DIR="$MCP_RUNTIME_DIR"
  "$REPO_DIR/.venv/bin/python" - <<'PY'
import os
from pathlib import Path

from netsec_control_plane.mcp_config import LocalMCPConnectorConfigStore, MCPConnectorUpdate

store = LocalMCPConnectorConfigStore(
    config_path=Path("runtime/config/mcp-connectors.yaml"),
    defaults_path=Path("configs/runtime.defaults.yaml"),
)
runtime_dir = Path(os.environ["NETSEC_MCP_RUNTIME_DIR"]).resolve()
repo_dir = Path.cwd().resolve()
commands = {
    "github-security": (
        "bash",
        str(repo_dir / "deploy/scripts/kali/run-mcp-connector.sh"),
        "github-security",
        "node",
        str(runtime_dir / "node_modules/github-security-mcp/dist/index.js"),
    ),
    "cve": (
        "bash",
        str(repo_dir / "deploy/scripts/kali/run-mcp-connector.sh"),
        "cve",
        "node",
        str(runtime_dir / "node_modules/cve-mcp/dist/index.js"),
    ),
    "osint": (
        "bash",
        str(repo_dir / "deploy/scripts/kali/run-mcp-connector.sh"),
        "osint",
        "node",
        str(runtime_dir / "node_modules/osint-mcp-server/dist/index.js"),
    ),
}
defaults, _source, _warnings = store.get_document_with_source()
for connector in defaults.connectors:
    if connector.server_id not in {"github-security", "cve", "osint"}:
        continue
    store.upsert(
        connector.server_id,
        MCPConnectorUpdate(
            enabled=True,
            transport=connector.transport,
            command=commands[connector.server_id],
            url=connector.url,
            allowed_agent_roles=connector.allowed_agent_roles,
            phases=connector.phases,
            risk_level=connector.risk_level,
            prompt_hint=connector.prompt_hint,
            notes=connector.notes,
            expose_to_llm=False,
            require_schema_review=True,
            schema_review_status="not_started",
            approved_tool_names=(),
            actor_id="kali-mcp-bootstrap",
            reason="enable locally installed pinned MCP connector for Kali schema discovery",
        ),
    )

response = store.response()
for connector in response.connectors:
    if connector.server_id in {"github-security", "cve", "osint"}:
        print(
            f"{connector.server_id}: enabled={connector.enabled}, "
            f"availability={connector.availability}, schema_review={connector.schema_review_status}, "
            f"llm_exposed={connector.expose_to_llm}"
        )
print(f"Saved MCP runtime configuration: {store.config_path}")
PY
}

probe_connectors() {
  if ! command -v curl >/dev/null 2>&1; then
    echo "curl is required to call the running control plane." >&2
    exit 2
  fi
  if ! curl -fsS "$CONTROL_PLANE_URL/health" >/dev/null; then
    echo "Control plane is not reachable at $CONTROL_PLANE_URL." >&2
    echo "Start it, then rerun: $0 probe $REPO_DIR" >&2
    exit 2
  fi
  for connector in "${CONNECTORS[@]}"; do
    echo "Probing and importing pending schemas for $connector"
    curl -fsS -X POST \
      -H "Content-Type: application/json" \
      -d '{"timeout_seconds":45,"discover_tools":true,"import_discovered_schemas":true,"actor_id":"kali-mcp-bootstrap","reason":"initial Kali MCP schema discovery"}' \
      "$CONTROL_PLANE_URL/mcp-connectors/$connector:probe"
    echo
  done
  echo "Schemas are imported as pending review. Review them in Web Settings, then approve LLM exposure."
}

case "$ACTION" in
  bootstrap)
    prepare_packages
    configure_connectors
    ;;
  prepare)
    prepare_packages
    ;;
  configure)
    configure_connectors
    ;;
  probe)
    probe_connectors
    ;;
  *)
    echo "Usage: $0 {bootstrap|prepare|configure|probe} [repo-dir]" >&2
    exit 2
    ;;
esac
