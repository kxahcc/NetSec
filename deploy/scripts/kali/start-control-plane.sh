#!/bin/bash
# Standard Kali control-plane launch (product template).
# OOB callback service is a generic capability, not vulnerability-specific:
#   HTTP :19090  (SSRF/XXE/blind XSS callbacks)
#   LDAP:1389    (JNDI/Log4Shell/Fastjson/WebLogic JNDI callbacks)
#   DNS :53      (optional DNS OOB, needs a domain + NS delegation)
# Override with env vars when the host/topology changes (e.g. another NAT).
set -e
ROOT="${NETSEC_ROOT:-/home/kali/netsec}"
cd "$ROOT"
if [[ -z "${NETSEC_PACKAGE_SHA256:-}" && -f "$ROOT/NETSEC_PACKAGE_MANIFEST.json" ]]; then
  PACKAGE_NAME="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8")).get("package_name", ""))' "$ROOT/NETSEC_PACKAGE_MANIFEST.json")"
  PACKAGE_SHA_FILE="$(dirname "$ROOT")/${PACKAGE_NAME}.sha256"
  if [[ -n "$PACKAGE_NAME" && -f "$PACKAGE_SHA_FILE" ]]; then
    export NETSEC_PACKAGE_SHA256="$(awk '{print tolower($1)}' "$PACKAGE_SHA_FILE")"
  fi
fi
# The shared Kali virtualenv may contain an editable install pointing at an
# older source checkout. A release directory must import its own modules even
# when it is started outside a Git checkout; otherwise /health can truthfully
# report the manifest embedded in the new zip while the process is executing
# old Python code from site-packages.
export PYTHONPATH="$ROOT/services/api:$ROOT/services/agent-framework:$ROOT/services/web-intel-agent:$ROOT/services/skill-service:$ROOT/services/knowledge-service:$ROOT/packages/contracts:$ROOT${PYTHONPATH:+:$PYTHONPATH}"
# The server's safe fallback is projection-only, which observes tasks but never
# claims them. This product launch script owns task execution, so make that
# authority explicit while still allowing an operator to force projection mode.
export NETSEC_V2_AGENT_WORKER_EXECUTION_MODE="${NETSEC_V2_AGENT_WORKER_EXECUTION_MODE:-execution}"
export NETSEC_LLM_REQUEST_TIMEOUT_SECONDS="${NETSEC_LLM_REQUEST_TIMEOUT_SECONDS:-120}"
export NETSEC_LLM_REQUEST_RETRIES="${NETSEC_LLM_REQUEST_RETRIES:-1}"
# glibc creates one malloc arena per CPU by default. Long Agent runs allocate large
# tool/report buffers from many worker threads; dozens of arenas then retain freed
# pages as process RSS. Keep the arena count small and return trim pages eagerly.
export MALLOC_ARENA_MAX="${MALLOC_ARENA_MAX:-2}"
export MALLOC_TRIM_THRESHOLD_="${MALLOC_TRIM_THRESHOLD_:-131072}"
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
# Which code this process will run, surfaced by /health.  Merging a fix into the
# checkout does not load it into a running process; without this an acceptance
# run can silently measure stale code (that happened: a run was recorded against
# a process that predated every fix by hours).  Refuse to start a checkout that
# is behind its upstream, so "ran it without updating" cannot happen.
export NETSEC_BUILD_TIME="$(date -Is)"
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  BRANCH="$(git rev-parse --abbrev-ref HEAD)"
  if timeout 10s git fetch --quiet origin "$BRANCH" 2>/dev/null; then
    FETCH_OK=1
  else
    FETCH_OK=0
    echo "warning: origin fetch timed out or failed; continuing with the explicitly deployed clean checkout" >&2
  fi
  if [ "$FETCH_OK" = "1" ] && git rev-parse --verify --quiet '@{u}' >/dev/null 2>&1; then
    LOCAL_SHA="$(git rev-parse @)"
    UPSTREAM_SHA="$(git rev-parse '@{u}')"
    if [ "$LOCAL_SHA" != "$UPSTREAM_SHA" ]; then
      if [ "${NETSEC_ALLOW_UNPUBLISHED_CHECKOUT:-0}" = "1" ]; then
        echo "warning: starting unpublished checkout $(git rev-parse --short HEAD); upstream is $(git rev-parse --short '@{u}')" >&2
      else
        echo "refusing to start: checkout $(git rev-parse --short HEAD) is not at its upstream $(git rev-parse --short '@{u}')" >&2
        echo "run 'git pull --ff-only' (or set NETSEC_ALLOW_UNPUBLISHED_CHECKOUT=1 for an intentional scp/bundle deployment)" >&2
        exit 3
      fi
    fi
  fi
  # A dirty checkout is the other way the running code can silently differ from
  # HEAD (uncommitted edits are loaded but never reviewed or pushed).  Runtime
  # state lives under gitignored runtime/ paths, so tracked modifications here
  # are always surprises.
  if [ -n "$(git status --porcelain --untracked-files=normal)" ]; then
    echo "refusing to start: the checkout is dirty in $(pwd):" >&2
    git status --short --untracked-files=normal >&2
    echo "commit, remove, or relocate untracked work before starting an acceptance-capable service" >&2
    exit 4
  fi
  export NETSEC_BUILD_COMMIT="$(git rev-parse HEAD)"
  export NETSEC_CHECKOUT_HEAD="$(git rev-parse HEAD)"
  export NETSEC_BUILD_REVISION="$(git rev-parse --short HEAD)"
  export NETSEC_BUILD_DIRTY="false"
  export NETSEC_BUILD_DIRTY_FILE_COUNT="0"
fi

# The API serves apps/web/dist.  Deploying backend/runtime fixes without
# rebuilding the SPA leaves the operator looking at stale pages and stale
# vocabulary even though /health reports the new commit.  Rebuild only when the
# source is newer than the last successful bundle; callers can explicitly skip
# this for recovery-only restarts.
WEB_DIST_INDEX="apps/web/dist/index.html"
WEB_BUILD_REQUIRED=0
if [ ! -f "$WEB_DIST_INDEX" ]; then
  WEB_BUILD_REQUIRED=1
elif find apps/web/src apps/web/index.html apps/web/package.json apps/web/vite.config.* \
  -type f -newer "$WEB_DIST_INDEX" -print -quit 2>/dev/null | grep -q .; then
  WEB_BUILD_REQUIRED=1
fi
if [ "${NETSEC_SKIP_WEB_BUILD:-0}" != "1" ] && [ "$WEB_BUILD_REQUIRED" = "1" ]; then
  if command -v npm >/dev/null 2>&1; then
    if [ ! -d apps/web/node_modules ]; then
      echo "frontend dependencies are missing in this package; run bootstrap-v2-control-plane.sh or link a trusted apps/web/node_modules before starting" >&2
      exit 7
    fi
    echo "frontend source is newer than apps/web/dist; rebuilding operator console" >&2
    (
      cd apps/web
      npm run build
    )
  else
    echo "refusing to serve a stale operator console: npm is unavailable and apps/web/dist is outdated" >&2
    exit 6
  fi
fi

PIDS=$(pgrep -f 'netsec_control_plan[e]' || true)
if [ -n "$PIDS" ]; then
  kill $PIDS 2>/dev/null || true
  # Wait for the port, not just for the signal.  Uvicorn shuts down gracefully and can take
  # longer than a fixed sleep ("Cancel 1 running task(s), timeout graceful shutdown exceeded");
  # starting the new process while the old one still holds 19090/1389 makes its out-of-band
  # listeners fail to bind, and then it silently runs the whole session without them.
  for _ in $(seq 1 30); do
    pgrep -f 'netsec_control_plan[e]' >/dev/null 2>&1 || break
    sleep 1
  done
  if pgrep -f 'netsec_control_plan[e]' >/dev/null 2>&1; then
    echo "old control plane still running after 30s; forcing it down" >&2
    kill -9 $(pgrep -f 'netsec_control_plan[e]') 2>/dev/null || true
    sleep 2
  fi
fi
for _ in $(seq 1 10); do
  ss -ltn 2>/dev/null | grep -qE ':(19090|1389)\b' || break
  sleep 1
done
source .venv/bin/activate
BIND_HOST="${NETSEC_CALLBACK_BIND_HOST:-0.0.0.0}"
# The callback URL is what the *target* dials back, so a hard-coded address is wrong the
# first time this host moves (it did: the checkout was moved to a server and every OOB
# callback would have pointed at the old laptop).  Default to this host's own primary
# address, print what was chosen, and keep the override for NAT setups.
if [ -n "${NETSEC_CALLBACK_PUBLIC_URL:-}" ]; then
  PUBLIC_URL="$NETSEC_CALLBACK_PUBLIC_URL"
else
  HOST_ADDR="$(hostname -I 2>/dev/null | awk '{print $1}')"
  PUBLIC_URL="http://${HOST_ADDR:-127.0.0.1}:19090"
  echo "callback public URL defaulted to ${PUBLIC_URL} (override with NETSEC_CALLBACK_PUBLIC_URL)" >&2
fi
LDAP_PORT="${NETSEC_CALLBACK_LDAP_PORT:-1389}"
nohup python -m netsec_control_plane --host 127.0.0.1 --port 8000 \
  --interaction-callback-host "$BIND_HOST" \
  --interaction-callback-public-url "$PUBLIC_URL" \
  --interaction-callback-ldap-port "$LDAP_PORT" \
  > /tmp/netsec-control.log 2>&1 &
echo $! > /tmp/netsec-control.pid
sleep 22
for _ in $(seq 1 60); do
  curl -fsS -m 2 http://127.0.0.1:8000/health >/dev/null 2>&1 && break
  sleep 1
done
if ! curl -fsS -m 5 http://127.0.0.1:8000/health; then
  echo
  echo "control plane did not become healthy within the startup window" >&2
  exit 5
fi
echo
# A capability that failed to bind is a fact the deploy has to state, not something the
# operator discovers when a blind-XSS confirmation never arrives.
curl -fsS -m 5 http://127.0.0.1:8000/interactions:status || true
echo
# The repository's knowledge sources have to reach the library a run can search.  A file
# under knowledge/ is version-controlled but nothing ingests it, so a run's own
# consult(kind=knowledge) cannot see it (measured 2026-09-19: reindex left source_count at
# 57 while the repository held three sources; only a hand upload made it 58).  Idempotent by
# content, so this is cheap on every restart, and a failure here is reported without
# stopping the deploy -- a stale library is a fact to state, not a reason to have no server.
if ! python deploy/scripts/kali/sync_repo_knowledge.py; then
  echo "knowledge sync failed; the run's library may be missing repository knowledge (see above)" >&2
fi
echo "pid: $(cat /tmp/netsec-control.pid)"
