#!/usr/bin/env bash
set -euo pipefail

ROOT="${NETSEC_ROOT:-/home/kali/netsec}"
URL="http://127.0.0.1:8000/system/status"
LOG="${NETSEC_CONTROL_PLANE_LOG:-/tmp/netsec-control-plane.log}"

if curl -fsS --max-time 3 "$URL" >/dev/null 2>&1; then
    EXPECTED_COMMIT="$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || true)"
    EXPECTED_DIRTY="$(test -n "$(git -C "$ROOT" status --porcelain --untracked-files=normal 2>/dev/null)" && echo true || echo false)"
    if [ -z "$EXPECTED_COMMIT" ] && [ -f "$ROOT/NETSEC_PACKAGE_MANIFEST.json" ]; then
        EXPECTED_COMMIT="$(
            "$ROOT/.venv/bin/python" -c 'import json,sys; p=sys.argv[1]; print((json.load(open(p, encoding="utf-8")).get("source") or {}).get("commit") or "")' \
                "$ROOT/NETSEC_PACKAGE_MANIFEST.json"
        )"
        EXPECTED_DIRTY="false"
    fi
    BUILD="$(
        curl -fsS --max-time 3 http://127.0.0.1:8000/health \
            | "$ROOT/.venv/bin/python" -c 'import json,sys; d=json.load(sys.stdin); print(json.dumps(d.get("build") or {}))'
    )"
    ACTUAL_COMMIT="$(printf '%s' "$BUILD" | "$ROOT/.venv/bin/python" -c 'import json,sys; print(json.load(sys.stdin).get("commit", ""))')"
    ACTUAL_DIRTY="$(printf '%s' "$BUILD" | "$ROOT/.venv/bin/python" -c 'import json,sys; print(str(bool(json.load(sys.stdin).get("dirty"))).lower())')"
    if [ -n "$EXPECTED_COMMIT" ] && { [ "$ACTUAL_COMMIT" != "$EXPECTED_COMMIT" ] || [ "$EXPECTED_DIRTY" = "true" ] || [ "$ACTUAL_DIRTY" = "true" ]; }; then
        echo "refusing stale/dirty control plane: expected=${EXPECTED_COMMIT:-unknown} dirty=$EXPECTED_DIRTY actual=${ACTUAL_COMMIT:-unknown} dirty=$ACTUAL_DIRTY" >&2
        exit 3
    fi
    exit 0
fi

if pgrep -f '[.]venv/bin/python -m netsec_control_plane' >/dev/null 2>&1; then
    exit 0
fi

cd "$ROOT"
nohup bash deploy/scripts/kali/start-control-plane.sh \
    >>"$LOG" 2>&1 </dev/null &

for _attempt in $(seq 1 30); do
    if curl -fsS --max-time 2 "$URL" >/dev/null 2>&1; then
        exit 0
    fi
    sleep 1
done

exit 1
