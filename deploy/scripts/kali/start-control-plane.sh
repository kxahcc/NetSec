#!/bin/bash
# Standard Kali control-plane launch (product template).
# OOB callback service is a generic capability, not vulnerability-specific:
#   HTTP :19090  (SSRF/XXE/blind XSS callbacks)
#   LDAP:1389    (JNDI/Log4Shell/Fastjson/WebLogic JNDI callbacks)
#   DNS :53      (optional DNS OOB, needs a domain + NS delegation)
# Override with env vars when the host/topology changes (e.g. another NAT).
set -e
cd /home/kali/netsec
# Canonical tool location, shared by the registry and every subprocess.
# `agent/core/tool_discovery._augmented_path_env()` appends ``~/.local/bin`` and
# ``~/go/bin`` for *lookups* only ("used for resolution, not written into the
# environment"), so the tool catalogue can report a tool as available while the
# model's ``kali_bash_exec`` shell cannot find it -- the same name resolving to
# two different files.  Exporting the dirs makes resolution identical
# everywhere.  Canonical home for tools is ``~/.local/bin`` (what the pd-httpx
# install hint in app_helpers already targets); ``~/go/bin`` stays on PATH
# because ``go install`` writes there.
add_tool_dir() {
  case ":$PATH:" in
    *":$1:"*) ;;
    *) PATH="$1:$PATH" ;;
  esac
}
add_tool_dir "$HOME/.local/bin"
add_tool_dir "$HOME/go/bin"
export PATH
PIDS=$(pgrep -f 'netsec_control_plan[e]' || true)
if [ -n "$PIDS" ]; then kill $PIDS; fi
sleep 2
source .venv/bin/activate
BIND_HOST="${NETSEC_CALLBACK_BIND_HOST:-0.0.0.0}"
PUBLIC_URL="${NETSEC_CALLBACK_PUBLIC_URL:-http://192.168.78.129:19090}"
LDAP_PORT="${NETSEC_CALLBACK_LDAP_PORT:-1389}"
nohup python -m netsec_control_plane --host 127.0.0.1 --port 8000 \
  --interaction-callback-host "$BIND_HOST" \
  --interaction-callback-public-url "$PUBLIC_URL" \
  --interaction-callback-ldap-port "$LDAP_PORT" \
  > /tmp/netsec-control.log 2>&1 &
echo $! > /tmp/netsec-control.pid
sleep 22
curl -fsS -m 5 http://127.0.0.1:8000/health | head -c 100
echo
echo "pid: $(cat /tmp/netsec-control.pid)"
