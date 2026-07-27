#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'USAGE'
Usage:
  deploy/scripts/kali/install-agent-worker-user-service.sh <ENGAGEMENT_ID> [--repo /path/to/netsec] [--url http://127.0.0.1:8000] [--real-llm] [--execute-tools] [--enable-now]

Installs a user-level systemd service:
  netsec-v2-agent-worker@<ENGAGEMENT_ID>.service

Defaults are intentionally safe for first migration:
  - deterministic dry-run LLM unless --real-llm is passed
  - native Tool Runtime execution disabled unless --execute-tools is passed

On Kali alpha, enable real execution only after the Web UI model config, scope,
tool readiness and Metasploit RPC config have been checked.
USAGE
}

if [[ $# -lt 1 ]]; then
  usage >&2
  exit 2
fi

ENGAGEMENT_ID="$1"
shift
REPO="$HOME/netsec"
CONTROL_PLANE_URL="http://127.0.0.1:8000"
INTERVAL="2"
MAX_TASKS="0"
MAX_TURNS="6"
REAL_LLM="0"
EXECUTE_TOOLS="0"
ENABLE_NOW="0"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo)
      REPO="${2:?--repo requires a path}"
      shift 2
      ;;
    --url)
      CONTROL_PLANE_URL="${2:?--url requires a URL}"
      shift 2
      ;;
    --interval)
      INTERVAL="${2:?--interval requires seconds}"
      shift 2
      ;;
    --max-tasks)
      MAX_TASKS="${2:?--max-tasks requires a count}"
      shift 2
      ;;
    --max-turns)
      MAX_TURNS="${2:?--max-turns requires a count}"
      shift 2
      ;;
    --real-llm)
      REAL_LLM="1"
      shift
      ;;
    --execute-tools)
      EXECUTE_TOOLS="1"
      shift
      ;;
    --enable-now)
      ENABLE_NOW="1"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ ! -d "$REPO" ]]; then
  echo "Repository directory does not exist: $REPO" >&2
  exit 1
fi

SERVICE_DIR="$HOME/.config/systemd/user"
ENV_DIR="$HOME/.config/netsec-agent/v2-agent-worker"
SERVICE_SRC="$REPO/deploy/systemd/netsec-v2-agent-worker@.service"
SERVICE_DST="$SERVICE_DIR/netsec-v2-agent-worker@.service"
ENV_FILE="$ENV_DIR/$ENGAGEMENT_ID.env"

if [[ ! -f "$SERVICE_SRC" ]]; then
  echo "Missing service template: $SERVICE_SRC" >&2
  exit 1
fi

mkdir -p "$SERVICE_DIR" "$ENV_DIR"
cp "$SERVICE_SRC" "$SERVICE_DST"

cat > "$ENV_FILE" <<EOF
NETSEC_V2_REPO=$REPO
NETSEC_V2_CONTROL_PLANE_URL=$CONTROL_PLANE_URL
NETSEC_V2_AGENT_WORKER_RUNNER_ID=agent-worker-$(hostname)-$ENGAGEMENT_ID
NETSEC_V2_AGENT_WORKER_INTERVAL=$INTERVAL
NETSEC_V2_AGENT_WORKER_MAX_TASKS=$MAX_TASKS
NETSEC_V2_AGENT_WORKER_MAX_TURNS=$MAX_TURNS
NETSEC_V2_AGENT_WORKER_REAL_LLM=$REAL_LLM
NETSEC_V2_AGENT_WORKER_EXECUTE_TOOLS=$EXECUTE_TOOLS
NETSEC_V2_AGENT_WORKER_REASON=systemd agent worker tool-loop
NETSEC_V2_RUNTIME_CONFIG=configs/runtime.defaults.yaml
NETSEC_V2_TOOLS_PATH=configs/tool-registry.yaml
NETSEC_V2_MODEL_SECRET_PATH=runtime/secrets/model-provider.env
EOF

systemctl --user daemon-reload

if [[ "$ENABLE_NOW" == "1" ]]; then
  systemctl --user enable --now "netsec-v2-agent-worker@$ENGAGEMENT_ID.service"
fi

cat <<EOF
Installed user service:
  $SERVICE_DST

Environment file:
  $ENV_FILE

Useful commands:
  systemctl --user start netsec-v2-agent-worker@$ENGAGEMENT_ID.service
  systemctl --user status netsec-v2-agent-worker@$ENGAGEMENT_ID.service
  journalctl --user -u netsec-v2-agent-worker@$ENGAGEMENT_ID.service -f
  systemctl --user stop netsec-v2-agent-worker@$ENGAGEMENT_ID.service

First Kali alpha run:
  Keep NETSEC_V2_AGENT_WORKER_REAL_LLM=0 and NETSEC_V2_AGENT_WORKER_EXECUTE_TOOLS=0 until readiness is clean.
  Then set both to 1 after confirming model keys, scope and tool readiness in Web.
EOF
