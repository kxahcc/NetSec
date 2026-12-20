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
    echo "Run bootstrap-control-plane.sh before configuring MCP connectors." >&2
    exit 2
  fi
}

check_npm_registry() {
  local registry
  registry="$(npm config get registry)"
  echo "Checking npm Registry before installing MCP packages: $registry"
  if ! npm ping \
    --registry="$registry" \
    --fetch-timeout=20000 \
    --fetch-retries=1 \
    --loglevel=notice; then
    echo "npm Registry is not reachable with the current npm configuration." >&2
    echo "Inspect: npm config get registry; npm config get proxy; npm config get https-proxy" >&2
    echo "The terminal, npm, and Docker daemon use separate proxy configuration." >&2
    echo "If a proxy runs on the VM host, use an address reachable from Kali rather than 127.0.0.1." >&2
    return 1
  fi
}

prepare_packages() {
  for command in node npm; do
    if ! command -v "$command" >/dev/null 2>&1; then
      echo "$command is required for the default stdio MCP connectors." >&2
      exit 2
    fi
  done
  check_npm_registry
  mkdir -p "$MCP_RUNTIME_DIR" "$(dirname "$MCP_SECRET_FILE")"
  if [[ ! -f "$MCP_RUNTIME_DIR/package.json" ]]; then
    cat > "$MCP_RUNTIME_DIR/package.json" <<'JSON'
{"name":"netsec-managed-mcp-connectors","private":true,"version":"1.0.0"}
JSON
  fi
  echo "Installing pinned MCP packages under $MCP_RUNTIME_DIR ..."
  npm install \
    --prefix "$MCP_RUNTIME_DIR" \
    --save-exact \
    --omit=dev \
    --no-audit \
    --no-fund \
    --fetch-timeout=60000 \
    --fetch-retries=2 \
    --loglevel=notice \
    "${PACKAGES[@]}"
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
    defaults_path=Path("configs/runtime-v3/control-plane.yaml"),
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
            enabled=False,
            transport=connector.transport,
            command=commands[connector.server_id],
            url=connector.url,
            allowed_agent_roles=connector.allowed_agent_roles,
            phases=connector.phases,
            risk_level=connector.risk_level,
            prompt_hint=connector.prompt_hint,
            notes=connector.notes,
            approval_status="pending",
            actor_id="kali-mcp-bootstrap",
            reason="configure locally installed pinned MCP server for Kali tool discovery",
        ),
    )

response = store.response()
for connector in response.connectors:
    if connector.server_id in {"github-security", "cve", "osint"}:
        print(
            f"{connector.server_id}: enabled={connector.enabled}, "
            f"availability={connector.availability}, server_approval={connector.approval_status}"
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
    echo "Probing and refreshing the tool catalog for $connector"
    curl -fsS -X POST \
      -H "Content-Type: application/json" \
      -d '{"timeout_seconds":45,"discover_tools":true,"persist_discovered_tools":true,"actor_id":"kali-mcp-bootstrap","reason":"initial Kali MCP tool catalog discovery"}' \
      "$CONTROL_PLANE_URL/mcp-connectors/$connector:probe"
    echo
  done
  approve_connectors
  echo "Pinned MCP servers were probed, approved as server-level trust boundaries, and enabled for Agent use."
}

approve_connectors() {
  require_runtime
  "$REPO_DIR/.venv/bin/python" - <<'PY'
from pathlib import Path

from netsec_control_plane.mcp_config import LocalMCPConnectorConfigStore, MCPConnectorUpdate

store = LocalMCPConnectorConfigStore(
    config_path=Path("runtime/config/mcp-connectors.yaml"),
    defaults_path=Path("configs/runtime-v3/control-plane.yaml"),
)
document, _source, _warnings = store.get_document_with_source()
for connector in document.connectors:
    if connector.server_id not in {"github-security", "cve", "osint"}:
        continue
    store.upsert(
        connector.server_id,
        MCPConnectorUpdate(
            enabled=True,
            transport=connector.transport,
            command=connector.command,
            url=connector.url,
            allowed_agent_roles=connector.allowed_agent_roles,
            phases=connector.phases,
            risk_level=connector.risk_level,
            prompt_hint=connector.prompt_hint,
            notes=connector.notes,
            approval_status="approved",
            actor_id="kali-mcp-bootstrap",
            reason="approve pinned MCP server and its complete discovered tool catalog",
        ),
    )

response = store.response()
for connector in response.connectors:
    if connector.server_id in {"github-security", "cve", "osint"}:
        tool_count = sum(1 for tool in response.tool_schemas if tool.server_id == connector.server_id)
        print(
            f"{connector.server_id}: approved={connector.approval_status == 'approved'}, "
            f"enabled={connector.enabled}, tools={tool_count}"
        )
PY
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
