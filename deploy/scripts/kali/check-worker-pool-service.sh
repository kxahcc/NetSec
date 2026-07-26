#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'USAGE'
Usage:
  deploy/scripts/kali/check-worker-pool-service.sh <ENGAGEMENT_ID> [--repo /path/to/netsec] [--url http://127.0.0.1:8000] [--require-online-runner]

Runs a read-only Worker Pool service preflight and prints JSON. It does not
start services, execute workers, scan targets, or mutate engagement state.
USAGE
}

if [[ $# -lt 1 ]]; then
  usage >&2
  exit 2
fi

ENGAGEMENT_ID="$1"
shift
REPO="${NETSEC_V2_REPO:-$(pwd)}"
CONTROL_PLANE_URL="${NETSEC_V2_CONTROL_PLANE_URL:-http://127.0.0.1:8000}"
REQUIRE_ONLINE="0"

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
    --require-online-runner)
      REQUIRE_ONLINE="1"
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

PYTHON_BIN="${NETSEC_V2_PYTHON:-$REPO/.venv/bin/python}"
ARGS=(
  -m netsec_control_plane
  --worker-pool-preflight "$ENGAGEMENT_ID"
  --control-plane-url "$CONTROL_PLANE_URL"
  --worker-pool-preflight-repo "$REPO"
  --worker-pool-preflight-python "$PYTHON_BIN"
)

if [[ "$REQUIRE_ONLINE" == "1" ]]; then
  ARGS+=(--worker-pool-require-online-runner)
fi

exec "$PYTHON_BIN" "${ARGS[@]}"
