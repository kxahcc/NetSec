#!/usr/bin/env bash
set -euo pipefail

ENGAGEMENT_ID="${1:?engagement id is required}"
REPO="${NETSEC_V2_REPO:-$HOME/netsec}"
PYTHON_BIN="${NETSEC_V2_PYTHON:-$REPO/.venv/bin/python}"
CONTROL_PLANE_URL="${NETSEC_V2_CONTROL_PLANE_URL:-http://127.0.0.1:8000}"
RUNNER_ID="${NETSEC_V2_AGENT_WORKER_RUNNER_ID:-agent-worker-$(hostname)-$ENGAGEMENT_ID}"
INTERVAL="${NETSEC_V2_AGENT_WORKER_INTERVAL:-2}"
MAX_TASKS="${NETSEC_V2_AGENT_WORKER_MAX_TASKS:-0}"
MAX_TURNS="${NETSEC_V2_AGENT_WORKER_MAX_TURNS:-6}"
RUNTIME_CONFIG="${NETSEC_V2_RUNTIME_CONFIG:-configs/runtime.defaults.yaml}"
TOOLS_PATH="${NETSEC_V2_TOOLS_PATH:-configs/tool-registry.yaml}"
SECRET_PATH="${NETSEC_V2_MODEL_SECRET_PATH:-runtime/secrets/model-provider.env}"
REASON="${NETSEC_V2_AGENT_WORKER_REASON:-systemd agent worker tool-loop}"

cd "$REPO"

# Long Agent sessions allocate large tool/report buffers from multiple threads.
# Bound glibc arenas so freed pages can be returned instead of inflating RSS.
export MALLOC_ARENA_MAX="${MALLOC_ARENA_MAX:-2}"
export MALLOC_TRIM_THRESHOLD_="${MALLOC_TRIM_THRESHOLD_:-131072}"

# User-level Kali tools (amass v3.23.0, ProjectDiscovery binaries, etc.) live
# in ~/.local/bin and must shadow the /usr/bin wrapper scripts.  Interactive
# shells get this from ~/.bashrc; systemd/manual services set it explicitly.
export PATH="$HOME/.local/bin:$HOME/go/bin:$HOME/.cargo/bin:/usr/local/bin:$PATH"

ARGS=(
  -m netsec_control_plane
  --agent-worker-run "$ENGAGEMENT_ID"
  --control-plane-url "$CONTROL_PLANE_URL"
  --agent-worker-runner-id "$RUNNER_ID"
  --agent-worker-actor-id agent_worker_runner
  --runtime-config "$RUNTIME_CONFIG"
  --tools-path "$TOOLS_PATH"
  --agent-worker-secret-path "$SECRET_PATH"
  --agent-worker-max-tasks "$MAX_TASKS"
  --agent-worker-max-turns "$MAX_TURNS"
  --agent-worker-interval "$INTERVAL"
  --agent-worker-reason "$REASON"
)

if [[ -n "${NETSEC_V2_AGENT_WORKER_ROLE:-}" ]]; then
  IFS=',' read -ra roles <<< "$NETSEC_V2_AGENT_WORKER_ROLE"
  for role in "${roles[@]}"; do
    [[ -n "$role" ]] && ARGS+=(--agent-worker-role "$role")
  done
fi

if [[ -n "${NETSEC_V2_AGENT_WORKER_KIND:-}" ]]; then
  IFS=',' read -ra kinds <<< "$NETSEC_V2_AGENT_WORKER_KIND"
  for kind in "${kinds[@]}"; do
    [[ -n "$kind" ]] && ARGS+=(--agent-worker-kind "$kind")
  done
fi

if [[ -n "${NETSEC_V2_AGENT_WORKER_HOST_RUN_ID:-}" ]]; then
  ARGS+=(--agent-worker-host-run-id "$NETSEC_V2_AGENT_WORKER_HOST_RUN_ID")
fi

if [[ "${NETSEC_V2_AGENT_WORKER_REAL_LLM:-0}" == "1" ]]; then
  ARGS+=(--agent-worker-real-llm)
fi

if [[ "${NETSEC_V2_AGENT_WORKER_EXECUTE_TOOLS:-0}" == "1" ]]; then
  ARGS+=(--agent-worker-execute-tools)
fi

if [[ "${NETSEC_V2_AGENT_WORKER_NO_DRY_RUN_FALLBACK:-0}" == "1" ]]; then
  ARGS+=(--agent-worker-no-model-dry-run-fallback)
fi

if [[ "${NETSEC_V2_WORKER_POOL_DISABLE_HEARTBEAT:-0}" == "1" ]]; then
  ARGS+=(--worker-pool-disable-heartbeat)
fi

exec "$PYTHON_BIN" "${ARGS[@]}"
