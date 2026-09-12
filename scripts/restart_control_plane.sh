#!/usr/bin/env bash
# Restart the Kali-hosted NetSec control plane with the documented flags.
#
# Usage from the Windows workstation:
#   scp scripts/restart_control_plane.sh kali@<host>:~/netsec/scripts/
#   ssh kali@<host> "tr -d '\r' < ~/netsec/scripts/restart_control_plane.sh > /tmp/rcp.sh; bash /tmp/rcp.sh"
#
# No PATH tweaking is needed: the tool executor resolves ~/.local/bin and
# ~/go/bin itself, so an operator must not have to export PATH by hand.
set -u

PROJECT_DIR="${NETSEC_PROJECT_DIR:-$HOME/netsec}"
cd "$PROJECT_DIR" || exit 1

pkill -f 'netsec_control_plane --host' 2>/dev/null || true
sleep 5

setsid nohup .venv/bin/python -m netsec_control_plane \
  --host 127.0.0.1 --port 8000 \
  --interaction-callback-host 0.0.0.0 \
  --interaction-callback-public-url http://192.168.78.129:19090 \
  --interaction-callback-ldap-port 1389 \
  > /tmp/netsec_cp.log 2>&1 < /dev/null &

# The control plane finishes its cold-cache warm-up inside the Uvicorn startup
# hook, so /health only answers once the projections are ready.  A first start
# after a cold-cache change rebuilds the on-disk catalogs and needs longer than
# the old 25s window; every later restart is fast.
for _ in $(seq 1 180); do
  sleep 1
  if curl -sf -m 3 http://127.0.0.1:8000/health > /tmp/netsec_cp_health.json 2>/dev/null; then
    echo "control plane healthy: $(head -c 160 /tmp/netsec_cp_health.json)"
    exit 0
  fi
done

echo "control plane did NOT become healthy within 180s; last log lines:"
tail -n 25 /tmp/netsec_cp.log
exit 1
