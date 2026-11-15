#!/usr/bin/env bash
set -euo pipefail

ROOT="${NETSEC_ROOT:-/home/kali/netsec}"
URL="http://127.0.0.1:8000/system/status"
LOG="${NETSEC_CONTROL_PLANE_LOG:-/tmp/netsec-control-plane.log}"
PYTHON="$ROOT/.venv/bin/python"

if curl -fsS --max-time 3 "$URL" >/dev/null 2>&1; then
    exit 0
fi

if pgrep -f '[.]venv/bin/python -m netsec_control_plane' >/dev/null 2>&1; then
    exit 0
fi

cd "$ROOT"
nohup "$PYTHON" -m netsec_control_plane \
    --host 127.0.0.1 \
    --port 8000 \
    --interaction-callback-host 0.0.0.0 \
    --interaction-callback-public-url http://10.134.86.80:19090 \
    --interaction-callback-ldap-port 1389 \
    >>"$LOG" 2>&1 </dev/null &

for _attempt in $(seq 1 30); do
    if curl -fsS --max-time 2 "$URL" >/dev/null 2>&1; then
        exit 0
    fi
    sleep 1
done

exit 1
