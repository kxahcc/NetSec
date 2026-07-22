#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'USAGE'
Usage:
  deploy/scripts/kali/install-worker-pool-user-service.sh <ENGAGEMENT_ID> [--repo /path/to/netsec] [--url http://127.0.0.1:8765] [--interval 10] [--enable-now]

Installs a user-level systemd service:
  netsec-v2-worker-pool@<ENGAGEMENT_ID>.service

The service runs only the safe Worker Pool runner. It does not start Host Pentest,
RCE, L4 or L5 actions. Stop uses SIGINT so the runner can emit stopping/stopped
heartbeat events before exiting.
USAGE
}

if [[ $# -lt 1 ]]; then
  usage >&2
  exit 2
fi

ENGAGEMENT_ID="$1"
shift
REPO="$HOME/netsec"
CONTROL_PLANE_URL="http://127.0.0.1:8765"
INTERVAL="10"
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
ENV_DIR="$HOME/.config/netsec-agent/v2-worker-pool"
SERVICE_SRC="$REPO/deploy/systemd/netsec-v2-worker-pool@.service"
SERVICE_DST="$SERVICE_DIR/netsec-v2-worker-pool@.service"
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
NETSEC_V2_WORKER_POOL_RUNNER_ID=worker-pool-$(hostname)-$ENGAGEMENT_ID
NETSEC_V2_WORKER_POOL_INTERVAL=$INTERVAL
NETSEC_V2_WORKER_POOL_REASON=systemd worker-pool runner tick
EOF

systemctl --user daemon-reload

if [[ "$ENABLE_NOW" == "1" ]]; then
  systemctl --user enable --now "netsec-v2-worker-pool@$ENGAGEMENT_ID.service"
fi

cat <<EOF
Installed user service:
  $SERVICE_DST

Environment file:
  $ENV_FILE

Useful commands:
  systemctl --user start netsec-v2-worker-pool@$ENGAGEMENT_ID.service
  systemctl --user status netsec-v2-worker-pool@$ENGAGEMENT_ID.service
  journalctl --user -u netsec-v2-worker-pool@$ENGAGEMENT_ID.service -f
  systemctl --user stop netsec-v2-worker-pool@$ENGAGEMENT_ID.service

Check Web:
  Agent Runtime Board -> Worker Pool Control -> External runners
EOF
