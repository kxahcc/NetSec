#!/usr/bin/env bash
set -euo pipefail

if (( $# < 2 )); then
  echo "Usage: $0 <connector-id> <command> [args...]" >&2
  exit 2
fi

CONNECTOR_ID="$1"
shift
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SECRET_FILE="${NETSEC_MCP_SECRET_FILE:-$REPO_DIR/runtime/secrets/mcp-connectors.env}"
# The control plane resolves the same path from its own package location, so
# export it: the only reader becomes the only source of truth for the path.
export NETSEC_MCP_SECRET_FILE="$SECRET_FILE"

if [[ -n "${NETSEC_MCP_ALLOWED_SECRETS:-}" ]]; then
  read -r -a ALLOWED_SECRET_NAMES <<< "$NETSEC_MCP_ALLOWED_SECRETS"
else
  case "$CONNECTOR_ID" in
    github-security)
      ALLOWED_SECRET_NAMES=(GITHUB_TOKEN)
      ;;
    cve)
      ALLOWED_SECRET_NAMES=(NVD_API_KEY GITHUB_TOKEN)
      ;;
    osint)
      ALLOWED_SECRET_NAMES=(SHODAN_API_KEY VT_API_KEY ST_API_KEY CENSYS_API_ID CENSYS_API_SECRET)
      ;;
    *)
      echo "Unknown managed MCP connector: $CONNECTOR_ID" >&2
      exit 2
      ;;
  esac
fi

for name in "${ALLOWED_SECRET_NAMES[@]}"; do
  [[ "$name" =~ ^[A-Z][A-Z0-9_]{2,80}$ ]] || {
    echo "Invalid MCP credential environment name: $name" >&2
    exit 2
  }
done

is_allowed_secret() {
  local candidate="$1"
  local allowed
  for allowed in "${ALLOWED_SECRET_NAMES[@]}"; do
    [[ "$candidate" == "$allowed" ]] && return 0
  done
  return 1
}

if [[ -f "$SECRET_FILE" ]]; then
  while IFS='=' read -r key value; do
    key="${key%$'\r'}"
    value="${value%$'\r'}"
    [[ -z "$key" || "$key" == \#* ]] && continue
    [[ "$key" =~ ^[A-Z][A-Z0-9_]*$ ]] || continue
    is_allowed_secret "$key" || continue
    if [[ "$value" == \"*\" && "$value" == *\" ]]; then
      value="${value:1:${#value}-2}"
    elif [[ "$value" == \'*\' && "$value" == *\' ]]; then
      value="${value:1:${#value}-2}"
    fi
    [[ -n "$value" ]] && export "$key=$value"
  done < "$SECRET_FILE"
fi

ENVIRONMENT=(
  "PATH=${PATH:-/usr/local/bin:/usr/bin:/bin}"
  "HOME=${HOME:-$REPO_DIR/runtime/mcp/home}"
  "LANG=${LANG:-C.UTF-8}"
)
for name in USER LOGNAME SHELL LC_ALL LC_CTYPE TMPDIR TMP TEMP HTTP_PROXY HTTPS_PROXY NO_PROXY; do
  [[ -n "${!name:-}" ]] && ENVIRONMENT+=("$name=${!name}")
done
for name in "${ALLOWED_SECRET_NAMES[@]}"; do
  [[ -n "${!name:-}" ]] && ENVIRONMENT+=("$name=${!name}")
done

# Keep the control plane's log readable: a connector's diagnostics go to its own
# file.  stdout stays untouched on purpose - for a stdio MCP server it *is* the
# JSON-RPC channel, so redirecting it would break the protocol.
LOG_DIR="$REPO_DIR/runtime/logs"
mkdir -p "$LOG_DIR"
exec env -i "${ENVIRONMENT[@]}" "$@" 2>>"$LOG_DIR/mcp-${CONNECTOR_ID}.err.log"
