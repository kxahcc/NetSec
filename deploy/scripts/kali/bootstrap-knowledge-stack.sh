#!/usr/bin/env bash
set -Eeuo pipefail

ACTION="${1:-up}"
REPO_DIR="${2:-$(pwd)}"

cd "$REPO_DIR"
REPO_DIR="$(pwd)"
COMPOSE_FILE="$REPO_DIR/deploy/compose/knowledge-stack.yaml"
ENV_FILE="$REPO_DIR/runtime/secrets/knowledge-stack.env"
CURRENT_STAGE="initialization"
RERANKER_IMAGE="${NETSEC_RERANKER_IMAGE:-ghcr.io/huggingface/text-embeddings-inference:cpu-1.8}"
RERANKER_MODEL="${NETSEC_RERANKER_MODEL:-BAAI/bge-reranker-v2-m3}"

if [[ ! -f "$COMPOSE_FILE" ]]; then
  echo "Knowledge compose file not found: $COMPOSE_FILE" >&2
  exit 2
fi

ensure_secrets() {
  if [[ -f "$ENV_FILE" ]]; then
    return
  fi
  if ! command -v openssl >/dev/null 2>&1; then
    echo "openssl is required to generate local service passwords." >&2
    return 1
  fi
  mkdir -p "$(dirname "$ENV_FILE")"
  umask 077
  cat >"$ENV_FILE" <<EOF
NETSEC_DATABASE_PASSWORD=$(openssl rand -hex 24)
NETSEC_NEO4J_PASSWORD=$(openssl rand -hex 24)
NETSEC_RERANKER_IMAGE=$RERANKER_IMAGE
NETSEC_RERANKER_MODEL=$RERANKER_MODEL
EOF
  chmod 600 "$ENV_FILE"
  echo "Generated local Knowledge service secrets: $ENV_FILE"
}

compose() {
  docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" "$@"
}

print_registry_diagnostics() {
  echo "Docker Registry diagnostics:" >&2
  echo "  curl -4 -I --connect-timeout 20 https://registry-1.docker.io/v2/" >&2
  echo "  curl -4 -I --connect-timeout 20 https://ghcr.io/v2/" >&2
  echo "  docker info | grep -iE 'proxy|mirror|registry'" >&2
  echo "  docker pull pgvector/pgvector:pg17" >&2
  echo "  docker pull $RERANKER_IMAGE" >&2
  echo "HTTP 401 from /v2/ is expected and means the Registry is reachable." >&2
  echo "A terminal proxy is not inherited by the Docker daemon. Configure the daemon separately." >&2
  echo "When the proxy runs on the VM host, use an address reachable from Kali, not 127.0.0.1." >&2
  echo "Do not use an untrusted public image mirror as a default workaround." >&2
  docker info 2>/dev/null | grep -iE 'proxy|mirror|registry' >&2 || true
}

print_recovery() {
  local stage="$1"
  local exit_code="$2"
  local line="$3"
  trap - ERR
  set +e
  echo >&2
  echo "Knowledge bootstrap stopped during stage '$stage' (exit=$exit_code, line=$line)." >&2
  if [[ -f "$ENV_FILE" ]]; then
    echo "Secrets already written to $ENV_FILE are preserved." >&2
  else
    echo "No Knowledge secrets file has been written yet." >&2
  fi
  if [[ -f "$REPO_DIR/runtime/config/system.json" ]]; then
    echo "The existing Web-managed system configuration is preserved." >&2
  fi
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 && [[ -f "$ENV_FILE" ]]; then
    echo "Current Compose service state:" >&2
    compose ps >&2 || true
  fi
  echo "Downloaded image layers and named data volumes are retained; a retry reuses them." >&2
  echo "Do not run 'docker compose down -v' unless you explicitly intend to delete Knowledge data." >&2
  case "$stage" in
    docker|registry_http|registry_pull)
      print_registry_diagnostics
      echo "After fixing connectivity, run:" >&2
      echo "  bash deploy/scripts/kali/bootstrap-knowledge-stack.sh preflight \"$REPO_DIR\"" >&2
      echo "  bash deploy/scripts/kali/bootstrap-knowledge-stack.sh bootstrap \"$REPO_DIR\"" >&2
      ;;
    ports)
      echo "Release or reconfigure only the reported conflicting service, then rerun preflight and bootstrap." >&2
      ;;
    compose)
      echo "Inspect the failing service before retrying:" >&2
      echo "  docker compose --env-file runtime/secrets/knowledge-stack.env -f deploy/compose/knowledge-stack.yaml ps" >&2
      echo "  docker compose --env-file runtime/secrets/knowledge-stack.env -f deploy/compose/knowledge-stack.yaml logs --tail=200" >&2
      echo "After fixing the cause, rerun the full bootstrap; healthy services and downloaded images are reused." >&2
      ;;
    reranker)
      echo "The TEI container and downloaded model cache are retained. Inspect and retry with:" >&2
      echo "  docker compose --env-file runtime/secrets/knowledge-stack.env -f deploy/compose/knowledge-stack.yaml logs --tail=200 reranker" >&2
      echo "  docker compose --env-file runtime/secrets/knowledge-stack.env -f deploy/compose/knowledge-stack.yaml up -d reranker" >&2
      echo "  bash deploy/scripts/kali/bootstrap-knowledge-stack.sh configure \"$REPO_DIR\"" >&2
      ;;
    ollama)
      echo "Start Ollama, run 'ollama pull bge-m3', then rerun bootstrap." >&2
      ;;
    configure)
      echo "After repairing the Python environment, resume with:" >&2
      echo "  bash deploy/scripts/kali/bootstrap-knowledge-stack.sh configure \"$REPO_DIR\"" >&2
      echo "  bash deploy/scripts/kali/bootstrap-knowledge-stack.sh migrate \"$REPO_DIR\"" >&2
      ;;
    migrate)
      echo "The services and configuration are retained. Retry only the idempotent migration with:" >&2
      echo "  bash deploy/scripts/kali/bootstrap-knowledge-stack.sh migrate \"$REPO_DIR\"" >&2
      ;;
    *)
      echo "Correct the reported error and rerun the same action; all bootstrap actions are idempotent." >&2
      ;;
  esac
  exit "$exit_code"
}

on_error() {
  local line="$1"
  local exit_code="$2"
  print_recovery "$CURRENT_STAGE" "$exit_code" "$line"
}

trap 'on_error "$LINENO" "$?"' ERR

check_docker_daemon() {
  CURRENT_STAGE="docker"
  if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
    echo "Docker Engine with Docker Compose is required." >&2
    return 1
  fi
  if ! docker info >/dev/null 2>&1; then
    echo "Docker is installed but the daemon is not reachable by the current user." >&2
    echo "Start Docker and verify group/sudo access with: docker info" >&2
    return 1
  fi
}

check_registry() {
  CURRENT_STAGE="registry_http"
  if ! command -v curl >/dev/null 2>&1; then
    echo "curl is required for the Docker Registry connectivity preflight." >&2
    return 1
  fi
  local status
  if ! status="$(curl -4 -sS -I --connect-timeout 20 --max-time 30 -o /dev/null -w '%{http_code}' https://registry-1.docker.io/v2/)"; then
    echo "Docker Hub connectivity timed out or failed before image download." >&2
    print_registry_diagnostics
    return 1
  fi
  if [[ "$status" != "200" && "$status" != "401" ]]; then
    echo "Docker Registry returned unexpected HTTP status $status (expected 200 or 401)." >&2
    print_registry_diagnostics
    return 1
  fi
  echo "Docker Registry reachable (HTTP $status; 401 is expected for an anonymous /v2/ request)."

  CURRENT_STAGE="registry_http"
  if ! status="$(curl -4 -sS -I --connect-timeout 20 --max-time 30 -o /dev/null -w '%{http_code}' https://ghcr.io/v2/)"; then
    echo "GitHub Container Registry connectivity timed out or failed before the TEI image download." >&2
    print_registry_diagnostics
    return 1
  fi
  if [[ "$status" != "200" && "$status" != "401" ]]; then
    echo "GitHub Container Registry returned unexpected HTTP status $status (expected 200 or 401)." >&2
    print_registry_diagnostics
    return 1
  fi
  echo "GitHub Container Registry reachable (HTTP $status; 401 is expected for an anonymous /v2/ request)."

  CURRENT_STAGE="registry_pull"
  echo "Verifying Docker daemon image access with pgvector/pgvector:pg17 ..."
  if ! docker pull pgvector/pgvector:pg17; then
    echo "The terminal can reach Docker Hub, but Docker daemon image access failed." >&2
    print_registry_diagnostics
    return 1
  fi
  echo "Verifying Docker daemon image access with $RERANKER_IMAGE ..."
  if ! docker pull "$RERANKER_IMAGE"; then
    echo "Docker daemon could not download the TEI reranker image from GHCR." >&2
    print_registry_diagnostics
    return 1
  fi
}

check_opensearch_host() {
  if [[ "$(uname -s)" != "Linux" ]] || ! command -v sysctl >/dev/null 2>&1; then
    return
  fi
  local current
  current="$(sysctl -n vm.max_map_count 2>/dev/null || echo 0)"
  if (( current < 262144 )); then
    echo "OpenSearch requires vm.max_map_count >= 262144; current value is $current." >&2
    echo "Run: sudo sysctl -w vm.max_map_count=262144" >&2
    echo "Persist it with: echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-netsec-opensearch.conf" >&2
    return 1
  fi
}

port_listener() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -ltnp 2>/dev/null | awk -v endpoint=":$port" '$4 ~ endpoint "$" {print}'
  elif command -v lsof >/dev/null 2>&1; then
    lsof -nP -iTCP:"$port" -sTCP:LISTEN 2>/dev/null || true
  fi
}

port_owned_by_stack() {
  local port="$1"
  docker ps \
    --filter "publish=$port" \
    --filter "label=com.docker.compose.project=netsec-knowledge" \
    --format '{{.ID}}' 2>/dev/null | grep -q .
}

check_service_ports() {
  CURRENT_STAGE="ports"
  local conflicts=0
  local entry port service listener
  local entries=(
    "5432:PostgreSQL"
    "9200:OpenSearch"
    "7474:Neo4j_HTTP"
    "7687:Neo4j_Bolt"
    "8081:TEI_Reranker"
    "11434:Ollama"
  )
  echo "Checking Knowledge service ports ..."
  for entry in "${entries[@]}"; do
    port="${entry%%:*}"
    service="${entry#*:}"
    listener="$(port_listener "$port")"
    if [[ -z "$listener" ]]; then
      printf '  [free] %s %s\n' "$port" "$service"
      continue
    fi
    if port_owned_by_stack "$port"; then
      printf '  [owned] %s %s (existing netsec-knowledge container)\n' "$port" "$service"
      continue
    fi
    if [[ "$port" == "11434" ]] && curl -fsS --max-time 3 http://127.0.0.1:11434/api/version >/dev/null 2>&1; then
      printf '  [ready] %s %s (local Ollama service)\n' "$port" "$service"
      continue
    fi
    conflicts=$((conflicts + 1))
    echo "  [conflict] $port $service" >&2
    echo "$listener" >&2
    docker ps --filter "publish=$port" --format '    container={{.Names}} image={{.Image}} ports={{.Ports}}' >&2 || true
    if [[ "$port" == "5432" ]]; then
      echo "    Kali PostgreSQL commonly owns this port. Inspect: sudo systemctl status postgresql" >&2
      echo "    If it has no other use, you may run: sudo systemctl disable --now postgresql" >&2
    else
      echo "    Inspect the listener and either stop it deliberately or change the conflicting service port." >&2
    fi
  done
  if (( conflicts > 0 )); then
    echo "$conflicts required port(s) are occupied by services not managed by this stack." >&2
    echo "The preflight will not stop or reconfigure unknown services automatically." >&2
    return 1
  fi
}

check_ollama() {
  CURRENT_STAGE="ollama"
  if ! command -v ollama >/dev/null 2>&1; then
    echo "Ollama is required for the default bge-m3 embedding route." >&2
    echo "Install Ollama and start its local service before retrying." >&2
    return 1
  fi
  if ! curl -fsS --max-time 5 http://127.0.0.1:11434/api/version >/dev/null 2>&1; then
    echo "Ollama is installed but its service is not reachable at http://127.0.0.1:11434." >&2
    return 1
  fi
}

wait_for_reranker() {
  CURRENT_STAGE="reranker"
  local attempt
  echo "Waiting for TEI reranker $RERANKER_MODEL (the first start downloads the model) ..."
  for attempt in $(seq 1 120); do
    if curl -fsS --max-time 5 http://127.0.0.1:8081/health >/dev/null 2>&1; then
      echo "TEI reranker is healthy at http://127.0.0.1:8081."
      return 0
    fi
    if ! compose ps --status running --services | grep -qx reranker; then
      echo "TEI reranker container stopped before becoming healthy." >&2
      compose logs --tail=200 reranker >&2 || true
      return 1
    fi
    if (( attempt % 12 == 0 )); then
      echo "  still loading model (${attempt}/120); recent container logs:"
      compose logs --tail=12 reranker || true
    fi
    sleep 5
  done
  echo "TEI reranker did not become healthy within 10 minutes." >&2
  compose logs --tail=200 reranker >&2 || true
  return 1
}

run_preflight() {
  check_docker_daemon
  ensure_secrets
  check_registry
  check_opensearch_host
  check_service_ports
  check_ollama
  CURRENT_STAGE="preflight_complete"
  echo "Knowledge Stack preflight passed. No unknown service was stopped or changed."
}

configure_system() {
  CURRENT_STAGE="configure"
  ensure_secrets
  if [[ ! -x "$REPO_DIR/.venv/bin/python" ]]; then
    echo "Run bootstrap-control-plane.sh before configure." >&2
    return 1
  fi
  set -a
  source "$ENV_FILE"
  set +a
  "$REPO_DIR/.venv/bin/python" - <<'PY'
import os
from pathlib import Path

from netsec_control_plane.system_config import (
    DatabaseConfigDocument,
    EmbeddingConfigDocument,
    KnowledgeGraphConfigDocument,
    KnowledgeRerankerConfig,
    LocalSystemConfigStore,
    SearchIndexConfigDocument,
    SystemConfigUpdate,
)

store = LocalSystemConfigStore(
    config_path=Path("runtime/config/system.json"),
    secret_path=Path("runtime/secrets/system.env"),
    defaults_path=Path("configs/runtime-v3/control-plane.yaml"),
)
current = store.get_document()
updated = store.update(
    SystemConfigUpdate(
        database=DatabaseConfigDocument(
            backend="postgresql",
            host="127.0.0.1",
            port=5432,
            database="netsec",
            username="netsec",
            password_env="NETSEC_DATABASE_PASSWORD",
            sslmode="disable",
        ),
        embedding=EmbeddingConfigDocument(
            provider="ollama",
            model="bge-m3",
            base_url="http://127.0.0.1:11434",
            dimension=1024,
            batch_size=8,
            timeout_seconds=180,
            max_retries=2,
            normalize=True,
        ),
        vector_index=current.vector_index,
        reranker=KnowledgeRerankerConfig(
            provider="tei",
            model="BAAI/bge-reranker-v2-m3",
            base_url="http://127.0.0.1:8081",
            api_path="/rerank",
            auth_env=None,
            top_n=24,
            timeout_seconds=30,
        ),
        search_index=SearchIndexConfigDocument(
            provider="opensearch",
            base_url="http://127.0.0.1:9200",
            index_name="netsec-knowledge-v1",
            username=None,
            verify_tls=False,
        ),
        knowledge_graph=KnowledgeGraphConfigDocument(
            provider="neo4j",
            uri="bolt://127.0.0.1:7687",
            database="neo4j",
            username="neo4j",
            password_env="NETSEC_NEO4J_PASSWORD",
            encrypted=False,
        ),
        object_storage=current.object_storage,
        database_password=os.environ["NETSEC_DATABASE_PASSWORD"],
        knowledge_graph_password=os.environ["NETSEC_NEO4J_PASSWORD"],
        actor_id="kali-knowledge-bootstrap",
    )
)
print(f"Saved Web-managed system configuration: {store.config_path}")
print(f"Database backend: {updated.database.backend}")
print(f"Embedding route: {updated.embedding.provider}/{updated.embedding.model}")
print(f"Reranker route: {updated.reranker.provider}/{updated.reranker.model}")
print(f"Search index: {updated.search_index.provider}")
print(f"Knowledge graph: {updated.knowledge_graph.provider}")
print("Restart the control plane after later Web changes; this bootstrap will now apply the initial pgvector migration.")
PY
}

migrate_schema() {
  CURRENT_STAGE="migrate"
  ensure_secrets
  if [[ ! -x "$REPO_DIR/.venv/bin/python" ]]; then
    echo "Run bootstrap-control-plane.sh before migrate." >&2
    return 1
  fi
  "$REPO_DIR/.venv/bin/python" - <<'PY'
from sqlalchemy import create_engine

from netsec_control_plane.system_config import LocalSystemConfigStore
from netsec_knowledge_service import migrate_pgvector_schema

store = LocalSystemConfigStore()
document = store.get_document()
database_url = store.effective_database_url(document)
if document.database.backend != "postgresql" or not database_url:
    raise SystemExit("Saved system configuration is not PostgreSQL.")

engine = create_engine(database_url, future=True, pool_pre_ping=True)
try:
    vector = document.vector_index
    result = migrate_pgvector_schema(
        engine,
        dimension=document.embedding.dimension,
        create_extension=True,
        create_ann_index=vector.algorithm != "exact",
        algorithm=vector.algorithm,
        hnsw_m=vector.hnsw_m,
        hnsw_ef_construction=vector.hnsw_ef_construction,
        hnsw_ef_search=vector.hnsw_ef_search,
        ivfflat_lists=vector.ivfflat_lists,
        ivfflat_probes=vector.ivfflat_probes,
    )
finally:
    engine.dispose()

print(f"pgvector migration complete: {result}")
PY
}

show_status() {
  CURRENT_STAGE="status"
  ensure_secrets
  compose ps
  if curl -fsS --max-time 5 http://127.0.0.1:8081/health >/dev/null 2>&1; then
    echo "TEI reranker: healthy (http://127.0.0.1:8081, $RERANKER_MODEL)"
  else
    echo "TEI reranker: unavailable; inspect: docker compose --env-file runtime/secrets/knowledge-stack.env -f deploy/compose/knowledge-stack.yaml logs --tail=200 reranker" >&2
  fi
}

case "$ACTION" in
  preflight)
    run_preflight
    ;;
  bootstrap)
    run_preflight
    CURRENT_STAGE="compose"
    compose up -d --wait
    wait_for_reranker
    CURRENT_STAGE="ollama"
    ollama pull bge-m3
    configure_system
    migrate_schema
    show_status
    ;;
  up)
    check_docker_daemon
    ensure_secrets
    check_opensearch_host
    check_service_ports
    CURRENT_STAGE="compose"
    compose up -d
    wait_for_reranker
    show_status
    ;;
  status)
    check_docker_daemon
    show_status
    ;;
  down)
    check_docker_daemon
    ensure_secrets
    CURRENT_STAGE="compose"
    compose down
    ;;
  configure)
    configure_system
    ;;
  migrate)
    migrate_schema
    ;;
  *)
    echo "Usage: $0 {preflight|bootstrap|up|status|down|configure|migrate} [repo-dir]" >&2
    exit 2
    ;;
esac
