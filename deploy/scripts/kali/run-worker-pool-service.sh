#!/usr/bin/env bash
set -euo pipefail

ENGAGEMENT_ID="${1:?engagement id is required}"
REPO="${NETSEC_V2_REPO:-$HOME/netsec}"
PYTHON_BIN="${NETSEC_V2_PYTHON:-$REPO/.venv/bin/python}"
CONTROL_PLANE_URL="${NETSEC_V2_CONTROL_PLANE_URL:-http://127.0.0.1:8000}"
RUNNER_ID="${NETSEC_V2_WORKER_POOL_RUNNER_ID:-worker-pool-$(hostname)-$ENGAGEMENT_ID}"
INTERVAL="${NETSEC_V2_WORKER_POOL_INTERVAL:-10}"
REASON="${NETSEC_V2_WORKER_POOL_REASON:-systemd worker-pool runner tick}"

cd "$REPO"

# Keep allocator fragmentation bounded in the long-lived worker-pool process.
export MALLOC_ARENA_MAX="${MALLOC_ARENA_MAX:-2}"
export MALLOC_TRIM_THRESHOLD_="${MALLOC_TRIM_THRESHOLD_:-131072}"

# User-level Kali tools (amass v3.23.0, ProjectDiscovery binaries, etc.) live
# in ~/.local/bin and must shadow the /usr/bin wrapper scripts.  Interactive
# shells get this from ~/.bashrc; systemd/manual services set it explicitly.
export PATH="$HOME/.local/bin:$HOME/go/bin:$HOME/.cargo/bin:/usr/local/bin:$PATH"

ARGS=(
  -m netsec_control_plane
  --worker-pool-run "$ENGAGEMENT_ID"
  --control-plane-url "$CONTROL_PLANE_URL"
  --worker-pool-runner-id "$RUNNER_ID"
  --worker-pool-max-ticks 0
  --worker-pool-interval "$INTERVAL"
  --worker-pool-continue-on-skip
  --worker-pool-reason "$REASON"
)

if [[ "${NETSEC_V2_WORKER_POOL_FORCE_TICK:-0}" == "1" ]]; then
  ARGS+=(--worker-pool-force-tick)
fi

if [[ "${NETSEC_V2_WORKER_POOL_DISABLE_HEARTBEAT:-0}" == "1" ]]; then
  ARGS+=(--worker-pool-disable-heartbeat)
fi

exec "$PYTHON_BIN" "${ARGS[@]}"
