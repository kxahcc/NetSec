#!/bin/bash
# Lightweight watchdog for the Kali control plane.
# Restarts the control plane after consecutive authenticated health failures,
# preserving optional env overrides from runtime/config/host-loop.env.
# Usage: nohup bash deploy/scripts/kali/watch-control-plane.sh > /tmp/netsec-watchdog.log 2>&1 &
set -u
INTERVAL="${NETSEC_WATCH_INTERVAL:-15}"
FAILURE_THRESHOLD="${NETSEC_WATCH_FAILURE_THRESHOLD:-2}"
HEALTH_URL="${NETSEC_HEALTH_URL:-http://127.0.0.1:8000/health}"
LOG="${NETSEC_WATCH_LOG:-/tmp/netsec-watchdog.log}"
ROOT="${NETSEC_ROOT:-/home/kali/netsec}"
ENV_FILE="$ROOT/runtime/config/host-loop.env"
failures=0

while true; do
  if curl -fsS -m 5 "$HEALTH_URL" 2>/dev/null | grep -q '"status":"ok"'; then
    failures=0
  else
    failures=$((failures + 1))
    if [ "$failures" -ge "$FAILURE_THRESHOLD" ]; then
      echo "$(date -Is) control-plane health failed $failures consecutive checks; restarting" >> "$LOG"
      cd "$ROOT" || exit 1
      if [ -f "$ENV_FILE" ]; then
        set -a
        # shellcheck disable=SC1090
        . "$ENV_FILE"
        set +a
      fi
      if ! bash deploy/scripts/kali/start-control-plane.sh >> "$LOG" 2>&1; then
        echo "$(date -Is) control-plane restart failed; will retry" >> "$LOG"
      fi
      failures=0
    fi
  fi
  sleep "$INTERVAL"
done
