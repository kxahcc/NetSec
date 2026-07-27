#!/usr/bin/env bash
set -euo pipefail

ACTION="${1:-up}"
REPO_DIR="${2:-$(pwd)}"

cd "$REPO_DIR"
REPO_DIR="$(pwd)"
COMPOSE_FILE="$REPO_DIR/deploy/compose/knowledge-stack.yaml"
ENV_FILE="$REPO_DIR/runtime/secrets/knowledge-stack.env"

if [[ ! -f "$COMPOSE_FILE" ]]; then
  echo "Knowledge compose file not found: $COMPOSE_FILE" >&2
  exit 2
fi
if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  echo "Docker Engine with the Compose plugin is required." >&2
  exit 2
fi

ensure_secrets() {
  if [[ -f "$ENV_FILE" ]]; then
    return
  fi
  if ! command -v openssl >/dev/null 2>&1; then
    echo "openssl is required to generate local service passwords." >&2
    exit 2
  fi
  mkdir -p "$(dirname "$ENV_FILE")"
  umask 077
  cat >"$ENV_FILE" <<EOF
NETSEC_DATABASE_PASSWORD=$(openssl rand -hex 24)
NETSEC_NEO4J_PASSWORD=$(openssl rand -hex 24)
EOF
  chmod 600 "$ENV_FILE"
  echo "Generated local Knowledge service secrets: $ENV_FILE"
}

compose() {
  docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" "$@"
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
    exit 2
  fi
}

case "$ACTION" in
  bootstrap)
    ensure_secrets
    check_opensearch_host
    compose up -d --wait
    if ! command -v ollama >/dev/null 2>&1; then
      echo "Ollama is required for the default bge-m3 embedding route." >&2
      echo "Install Ollama, start its local service, then rerun this command." >&2
      exit 2
    fi
    ollama pull bge-m3
    "$0" configure "$REPO_DIR"
    "$0" migrate "$REPO_DIR"
    "$0" status "$REPO_DIR"
    ;;
  up)
    ensure_secrets
    compose up -d
    compose ps
    ;;
  status)
    ensure_secrets
    compose ps
    ;;
  down)
    ensure_secrets
    compose down
    ;;
  configure)
    ensure_secrets
    if [[ ! -x "$REPO_DIR/.venv/bin/python" ]]; then
      echo "Run bootstrap-v2-control-plane.sh before configure." >&2
      exit 2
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
    LocalSystemConfigStore,
    SearchIndexConfigDocument,
    SystemConfigUpdate,
)

store = LocalSystemConfigStore(
    config_path=Path("runtime/config/system.json"),
    secret_path=Path("runtime/secrets/system.env"),
    defaults_path=Path("configs/runtime.defaults.yaml"),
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
            batch_size=32,
            timeout_seconds=60,
            max_retries=2,
            normalize=True,
        ),
        vector_index=current.vector_index,
        reranker=current.reranker,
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
print(f"Search index: {updated.search_index.provider}")
print(f"Knowledge graph: {updated.knowledge_graph.provider}")
print("Restart the control plane after later Web changes; this bootstrap will now apply the initial pgvector migration.")
PY
    ;;
  migrate)
    ensure_secrets
    if [[ ! -x "$REPO_DIR/.venv/bin/python" ]]; then
      echo "Run bootstrap-v2-control-plane.sh before migrate." >&2
      exit 2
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
    ;;
  *)
    echo "Usage: $0 {bootstrap|up|status|down|configure|migrate} [repo-dir]" >&2
    exit 2
    ;;
esac
