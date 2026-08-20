#!/bin/bash
# Lightweight watchdog for the Kali control plane and msfrpcd.
# Restarts the control plane when the health endpoint stops responding,
# preserving optional env overrides from runtime/config/host-loop.env
# (e.g. NETSEC_HOST_LOOP=autonomous).
# Usage: nohup bash deploy/scripts/kali/watch-control-plane.sh > /tmp/netsec-watchdog.log 2>&1 &
set -u
INTERVAL="${NETSEC_WATCH_INTERVAL:-15}"
LOG="/tmp/netsec-watchdog.log"
ENV_FILE="/home/kali/netsec/runtime/config/host-loop.env"
while true; do
  # msfrpcd persistence (password is the lab default netsec-pass).
  if ! pgrep -f '^msfrpcd ' >/dev/null 2>&1; then
    echo "$(date -Is) msfrpcd down; restarting" >> "$LOG"
    nohup msfrpcd -n -a 127.0.0.1 -p 55552 -P netsec-pass -S -U msf -t 300 > /tmp/msfrpcd.log 2>&1 &
  fi
  if ! curl -fsS -m 5 http://127.0.0.1:8000/ >/dev/null 2>&1; then
    echo "$(date -Is) control-plane down; restarting" >> "$LOG"
    cd /home/kali/netsec || exit 1
    if [ -f "$ENV_FILE" ]; then
      set -a
      # shellcheck disable=SC1090
      . "$ENV_FILE"
      set +a
    fi
    bash deploy/scripts/kali/start-control-plane.sh >> "$LOG" 2>&1
  fi
  sleep "$INTERVAL"
done