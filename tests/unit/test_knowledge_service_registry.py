from __future__ import annotations

import importlib
import json
import shutil
import sys
from pathlib import Path
from datetime import datetime, timedelta, timezone
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any
from uuid import uuid4

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge"))

from netsec_knowledge_service import (  # noqa: E402
    HashEmbeddingProvider,
    EmbeddingKnowledgeRetrievalBackend,
    HybridKnowledgeRetrievalBackend,
    KNOWLEDGE_SQL_SCHEMA_VERSION,
    KnowledgeEmbeddingConfig,
    KnowledgeRerankerConfig,
    KnowledgeDocumentIngestionService,
    KnowledgeDocumentPurgeRequest,
    KnowledgeObjectGarbageCollectionRequest,
    KnowledgeDocumentReprocessRequest,
    KnowledgeDocumentStatusUpdateRequest,
    KnowledgeDocumentSqlStore,
    KnowledgeDocumentUpload,
    KnowledgeCatalogAdoptRequest,
    KnowledgeCitationVerificationRequest,
    KnowledgeGraphExpandRequest,
    KnowledgeGraphCandidateStatus,
    GraphCandidateRecord,
    KnowledgeQuery,
    KnowledgeQueryRewriteProposal,
    KnowledgeRetrievalEvaluationRequest,
    KnowledgeRegistry,
    KnowledgeSearchDocument,
    KnowledgeSourceDiffRequest,
    KnowledgeSourceRollbackRequest,
    KnowledgeStatus,
    KnowledgeSourceType,
    KnowledgeConditionalFetchResult,
    KnowledgeRefreshService,
    LocalContentAddressedObjectStore,
    LexicalKnowledgeRetrievalBackend,
    TeiReranker,
    batched_embeddings,
    cosine_similarity,
    embedding_provider_from_config,
    evaluate_knowledge_retrieval,
    initialize_knowledge_schema,
    knowledge_schema_status,
    pgvector_embedding_column_sql,
    graph_candidate_records_for_chunks,
    rewrite_knowledge_query,
    reranker_from_config,
)
from netsec_knowledge_service.chunking import (  # noqa: E402
    KnowledgeChunkingConfig,
    _tree_sitter_sections,
    chunk_knowledge_markdown,
)
from netsec_knowledge_service.external_backends import Neo4jKnowledgeGraph  # noqa: E402
from netsec_knowledge_service.graph import (  # noqa: E402
    GraphEntityRecord,
    GraphIndexRecords,
    GraphMentionRecord,
    GraphRelationRecord,
    graph_records_from_confirmed_candidates,
)
from netsec_knowledge_service import KnowledgeCatalogStore, KnowledgeSourceStatusUpdateRequest, KnowledgeSourceUpsertRequest, KnowledgeTrustLevel  # noqa: E402
from netsec_knowledge_service import KnowledgeSqlCatalogStore  # noqa: E402
from netsec_knowledge_service import sql_schema as knowledge_sql_schema  # noqa: E402
from sqlalchemy import create_engine, inspect  # noqa: E402


def write_knowledge_file(path: Path, *, source_id: str, source_type: str, trust_level: str, title: str, summary: str, body: str) -> Path:
    path.write_text(
        f"""---
schema_version: netsec.runtime_v3_knowledge/1
source_id: {source_id}
title: {title}
source_type: {source_type}
status: active
trust_level: {trust_level}
summary: {summary}
tags:
  - web
  - stage1
applies_to:
  technologies:
    - generic-web
  services:
    - http
    - https
  vulnerability_families:
    - exposure
  asset_types:
    - subdomain
  stages:
    - web_asset
metadata:
  owner: test
---
{body}
""",
        encoding="utf-8",
    )
    return path


@contextmanager
def disposable_knowledge_root() -> Iterator[Path]:
    root = Path(__file__).resolve().parents[2] / "artifacts" / "test-knowledge" / uuid4().hex
    root.mkdir(parents=True, exist_ok=True)
    try:
        yield root
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_knowledge_registry_loads_sources_and_searches_context(tmp_path: Path) -> None:
    write_knowledge_file(
        tmp_path / "web-intel.md",
        source_id="web-intel-test",
        source_type="builtin",
        trust_level="builtin_reviewed",
        title="Web Intel Test",
        summary="Reviewed guidance for stage 1.",
        body="# Web Intel Test\n\nUse approved Web surface evidence and keep findings target-bound.\n",
    )
    registry = KnowledgeRegistry(tmp_path)

    sources = registry.list_sources()
    response = registry.search(KnowledgeQuery(query="approved web surface evidence"))

    assert [source.source_id for source in sources] == ["web-intel-test"]
    assert response.hits
    assert response.hits[0].source.source_id == "web-intel-test"
    assert response.hits[0].citation.usage_policy.startswith("reviewed knowledge")
    assert response.hits[0].citation.ttl_state == "not_applicable"


def test_knowledge_registry_list_sources_does_not_chunk_documents(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    write_knowledge_file(
        tmp_path / "metadata-only.md",
        source_id="metadata-only-test",
        source_type="builtin",
        trust_level="builtin_reviewed",
        title="Metadata Only",
        summary="Source listing must not chunk the body.",
        body="# Metadata Only\n\n" + ("detail\n" * 20_000),
    )
    registry_module = importlib.import_module("netsec_knowledge_service.registry")

    def chunking_must_not_run(*args: object, **kwargs: object) -> None:
        raise AssertionError("list_sources must load metadata without chunking")

    monkeypatch.setattr(registry_module, "_chunks_for_source", chunking_must_not_run)
    sources = KnowledgeRegistry(tmp_path).list_sources()

    assert [source.source_id for source in sources] == ["metadata-only-test"]


def test_knowledge_tree_sitter_code_chunking_supports_installed_language_pack() -> None:
    pytest.importorskip("tree_sitter_language_pack")

    sections = _tree_sitter_sections(
        "export function main() { return 1; }\n"
        "export class Box { open() { return 2; } }\n",
        filename="sample.ts",
        config=KnowledgeChunkingConfig(),
    )

    assert sections
    assert any(section.chunker.startswith("tree_sitter") for section in sections)
    assert {"main", "Box"} <= {section.heading_path for section in sections}


def test_knowledge_registry_keeps_untrusted_web_sources_visible_but_separate(tmp_path: Path) -> None:
    write_knowledge_file(
        tmp_path / "web-note.md",
        source_id="web-note-test",
        source_type="web",
        trust_level="network_untrusted",
        title="Web Note",
        summary="Untrusted network reference.",
        body="# Web Note\n\nThis reference came from the network and must stay untrusted.\n",
    )
    registry = KnowledgeRegistry(tmp_path)

    trusted_only = registry.search(
        KnowledgeQuery(query="network reference", include_untrusted=False, source_types=(KnowledgeSourceType.WEB,))
    )
    untrusted_visible = registry.search(
        KnowledgeQuery(query="network reference", include_untrusted=True, source_types=(KnowledgeSourceType.WEB,))
    )

    assert trusted_only.hits == ()
    assert untrusted_visible.hits
    assert untrusted_visible.hits[0].citation.trust_level.value == "network_untrusted"
    assert "do not turn it directly into executable commands" in untrusted_visible.hits[0].citation.usage_policy
    assert all(source.status is KnowledgeStatus.ACTIVE for source in registry.list_sources(include_expired=True))


def test_knowledge_registry_uses_tags_as_ranking_signals_not_hard_filters(tmp_path: Path) -> None:
    write_knowledge_file(
        tmp_path / "web-intel.md",
        source_id="web-intel-test",
        source_type="builtin",
        trust_level="builtin_reviewed",
        title="Web Intel Test",
        summary="Reviewed guidance for stage 1.",
        body="# Web Intel Test\n\nUse approved Web surface evidence and keep findings target-bound.\n",
    )
    registry = KnowledgeRegistry(tmp_path, retrieval_backend=LexicalKnowledgeRetrievalBackend())

    response = registry.search(
        KnowledgeQuery(
            query="approved web surface evidence unrelated-runtime-token",
            tags=("unrelated-runtime-token",),
            max_results=3,
        )
    )

    assert response.hits
    assert response.hits[0].source.source_id == "web-intel-test"
    assert any(reason.startswith("query:") for reason in response.hits[0].reasons)


def test_knowledge_registry_accepts_hybrid_retrieval_backend(tmp_path: Path) -> None:
    write_knowledge_file(
        tmp_path / "web-intel.md",
        source_id="web-intel-test",
        source_type="builtin",
        trust_level="builtin_reviewed",
        title="Web Intel Test",
        summary="Reviewed guidance for external asset ownership checks.",
        body="# Web Intel Test\n\nPrioritize ownership confidence, CDN/WAF recognition, and non-destructive validation.\n",
    )
    registry = KnowledgeRegistry(tmp_path, retrieval_backend=HybridKnowledgeRetrievalBackend())

    response = registry.search(KnowledgeQuery(query="asset ownership confidence safe validation", max_results=3))

    assert response.hits
    assert response.hits[0].source.source_id == "web-intel-test"
    assert response.hits[0].score > 0


def test_catalog_search_with_rag_keeps_hit_contract_and_adds_note(tmp_path: Path) -> None:
    write_knowledge_file(
        tmp_path / "web-intel.md",
        source_id="web-intel-test",
        source_type="builtin",
        trust_level="builtin_reviewed",
        title="Web Intel Test",
        summary="Reviewed guidance for external asset ownership checks.",
        body="# Web Intel Test\n\nPrioritize ownership confidence and non-destructive validation.\n",
    )
    catalog = KnowledgeCatalogStore(runtime_root=tmp_path, registry=KnowledgeRegistry(tmp_path))

    response = catalog.search_with_rag(KnowledgeQuery(query="ownership confidence validation", max_results=3))

    assert response.hits
    assert response.hits[0].source.source_id == "web-intel-test"
    assert "rag_pipeline_final_ranking" in response.retrieval.notes


def test_hybrid_retrieval_recalls_chinese_knowledge_without_vector_backend(tmp_path: Path) -> None:
    write_knowledge_file(
        tmp_path / "chinese-playbook.md",
        source_id="chinese-playbook",
        source_type="builtin",
        trust_level="builtin_reviewed",
        title="索引代次状态验收",
        summary="知识库更新后必须清除旧检索结果。",
        body="# 索引代次状态验收\n\n文档停用、回滚或删除后重新执行混合检索。\n",
    )
    registry = KnowledgeRegistry(tmp_path, retrieval_backend=HybridKnowledgeRetrievalBackend())

    response = registry.search(KnowledgeQuery(query="索引状态验收", max_results=3))

    assert response.hits
    assert response.hits[0].source.source_id == "chinese-playbook"
    assert "bm25" in response.retrieval.channels


def test_runtime_knowledge_source_overrides_builtin_duplicate(monkeypatch: pytest.MonkeyPatch) -> None:
    registry_module = importlib.import_module("netsec_knowledge_service.registry")
    with disposable_knowledge_root() as builtin_root, disposable_knowledge_root() as runtime_root:
        write_knowledge_file(
            builtin_root / "web-note.md",
            source_id="web-note-test",
            source_type="builtin",
            trust_level="builtin_reviewed",
            title="Builtin Note",
            summary="Builtin summary.",
            body="# Builtin Note\n\nBuiltin guidance.\n",
        )
        write_knowledge_file(
            runtime_root / "web-note.md",
            source_id="web-note-test",
            source_type="tool_doc",
            trust_level="operator_reviewed",
            title="Runtime Note",
            summary="Runtime summary.",
            body="# Runtime Note\n\nRuntime guidance.\n",
        )
        monkeypatch.setattr(registry_module, "default_knowledge_root", lambda: builtin_root)
        monkeypatch.setattr(registry_module, "default_runtime_knowledge_root", lambda: runtime_root)

        registry = KnowledgeRegistry()
        sources = registry.list_sources(include_expired=True)

        assert len(sources) == 1
        assert sources[0].title == "Runtime Note"
        assert sources[0].path is not None
        assert str(runtime_root) in sources[0].path


def test_knowledge_catalog_store_upserts_statuses_and_reindexes(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    registry = KnowledgeRegistry(root=tmp_path / "builtin", extra_roots=(runtime_root,))
    store = KnowledgeCatalogStore(runtime_root=runtime_root, registry=registry)

    created = store.upsert_source(
        KnowledgeSourceUpsertRequest(
            actor_id="operator",
            source_id="operator-web-note",
            title="Operator Web Note",
            body="# Operator Web Note\n\nUse approved Web surface evidence and keep sources target-bound.\n",
            source_type="imported_file",
            status="draft",
            trust_level="operator_reviewed",
            summary="Operator-reviewed Web note.",
            tags=("web", "stage1"),
        )
    )
    updated = store.update_source_status(
        "operator-web-note",
        KnowledgeSourceStatusUpdateRequest(actor_id="operator", status="active", reason="publish"),
    )
    catalog = store.list_catalog(statuses=(KnowledgeStatus.ACTIVE,), include_expired=True)
    reindexed = store.reindex()

    assert created.managed is True
    assert created.source.status is KnowledgeStatus.DRAFT
    assert updated.source.status is KnowledgeStatus.ACTIVE
    assert catalog[0].source.source_id == "operator-web-note"
    assert reindexed.source_count >= 1
    assert reindexed.chunk_count >= 1
    assert store.index_snapshot_path.exists()
    assert store.index_snapshot_path.read_text(encoding="utf-8")


def test_knowledge_catalog_versions_diff_and_rollback(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    registry = KnowledgeRegistry(root=tmp_path / "builtin", extra_roots=(runtime_root,))
    store = KnowledgeCatalogStore(runtime_root=runtime_root, registry=registry)

    store.upsert_source(
        KnowledgeSourceUpsertRequest(
            actor_id="operator",
            source_id="operator-web-note",
            title="Operator Web Note",
            body="# Operator Web Note\n\nFirst reviewed Web evidence rule.\n",
            source_type="imported_file",
            status="active",
            trust_level="operator_reviewed",
            summary="Operator-reviewed Web note.",
            tags=("web", "stage1"),
        )
    )
    store.upsert_source(
        KnowledgeSourceUpsertRequest(
            actor_id="operator",
            source_id="operator-web-note",
            title="Operator Web Note",
            body="# Operator Web Note\n\nSecond reviewed Web evidence rule with WAF context.\n",
            source_type="imported_file",
            status="active",
            trust_level="operator_reviewed",
            summary="Operator-reviewed Web note.",
            tags=("web", "stage1", "waf"),
        )
    )

    versions = store.list_source_versions("operator-web-note")
    archived = next(item for item in versions.versions if not item.is_current)
    diff = store.diff_source_versions(
        "operator-web-note",
        KnowledgeSourceDiffRequest(left_version_id=archived.version_id, right_version_id="current"),
    )

    assert versions.versions[0].is_current is True
    assert archived.managed is True
    assert diff.changed is True
    assert "Second reviewed Web evidence rule" in diff.unified_diff

    restored = store.rollback_source(
        "operator-web-note",
        KnowledgeSourceRollbackRequest(actor_id="operator", version_id=archived.version_id, reason="test rollback"),
    )
    response = registry.search(KnowledgeQuery(query="first reviewed evidence", max_results=3))

    assert restored.source.source_id == "operator-web-note"
    assert "rollback_from_version_id" in restored.source.metadata
    assert response.hits
    assert "First reviewed Web evidence rule" in response.hits[0].chunk.text


def test_knowledge_sql_schema_initializes_vector_ready_tables() -> None:
    engine = create_engine("sqlite+pysqlite:///:memory:", future=True)
    initialize_knowledge_schema(engine)

    status = knowledge_schema_status(engine)
    tables = set(inspect(engine).get_table_names())

    assert status["schema_version"] == KNOWLEDGE_SQL_SCHEMA_VERSION
    assert "netsec_knowledge_sources" in tables
    assert "netsec_knowledge_chunks" in tables
    assert "netsec_knowledge_embeddings" in tables
    assert "netsec_knowledge_index_runs" in tables
    assert pgvector_embedding_column_sql(dimension=1024).endswith("vector(1024);")


def test_postgresql_schema_status_uses_catalog_queries_instead_of_vector_type_reflection() -> None:
    class _MappingResult:
        def __init__(self, rows: list[dict[str, str]]) -> None:
            self._rows = rows

        def mappings(self) -> list[dict[str, str]]:
            return self._rows

    class _Connection:
        statements: list[str]

        def __init__(self) -> None:
            self.statements = []

        def __enter__(self) -> "_Connection":
            return self

        def __exit__(self, *_: Any) -> None:
            return None

        def execute(self, statement: Any, parameters: dict[str, str]) -> _MappingResult:
            rendered = str(statement)
            self.statements.append(rendered)
            assert parameters == {"table_name": "netsec_knowledge_embeddings"}
            if "information_schema.columns" in rendered:
                return _MappingResult(
                    [
                        {"column_name": "chunk_id", "column_type": "character varying"},
                        {"column_name": "embedding_vector", "column_type": "vector"},
                    ]
                )
            assert "pg_indexes" in rendered
            return _MappingResult([{"indexname": "ix_netsec_knowledge_embeddings_vector_hnsw"}])

    class _Engine:
        def __init__(self) -> None:
            self.connection = _Connection()

        def connect(self) -> _Connection:
            return self.connection

    engine = _Engine()
    columns, indexes = knowledge_sql_schema._postgresql_embedding_schema_state(engine)  # type: ignore[arg-type]

    assert columns["embedding_vector"] == "vector"
    assert "ix_netsec_knowledge_embeddings_vector_hnsw" in indexes
    assert any("information_schema.columns" in statement for statement in engine.connection.statements)
    assert all("get_columns" not in statement for statement in engine.connection.statements)


def test_knowledge_sql_schema_upgrades_v4_to_v5_and_adds_evaluation_storage() -> None:
    engine = create_engine("sqlite+pysqlite:///:memory:", future=True)
    with engine.begin() as conn:
        conn.exec_driver_sql(
            "CREATE TABLE netsec_knowledge_metadata ("
            "key VARCHAR(160) NOT NULL PRIMARY KEY, value VARCHAR(500) NOT NULL)"
        )
        conn.exec_driver_sql(
            "INSERT INTO netsec_knowledge_metadata (key, value) VALUES ('schema_version', 'netsec-knowledge/4')"
        )

    initialize_knowledge_schema(engine)
    status = knowledge_schema_status(engine)
    tables = set(inspect(engine).get_table_names())

    assert status["schema_version"] == KNOWLEDGE_SQL_SCHEMA_VERSION
    assert "netsec_knowledge_retrieval_evaluations" in tables


def test_knowledge_sql_schema_upgrades_existing_v5_embedding_table_in_place() -> None:
    engine = create_engine("sqlite+pysqlite:///:memory:", future=True)
    with engine.begin() as conn:
        conn.exec_driver_sql(
            "CREATE TABLE netsec_knowledge_metadata ("
            "key VARCHAR(128) NOT NULL PRIMARY KEY, value VARCHAR(512) NOT NULL)"
        )
        conn.exec_driver_sql(
            "INSERT INTO netsec_knowledge_metadata (key, value) VALUES ('schema_version', 'netsec-knowledge/5')"
        )
        conn.exec_driver_sql(
            "CREATE TABLE netsec_knowledge_embeddings ("
            "source_id VARCHAR(160) NOT NULL, version VARCHAR(96) NOT NULL, chunk_id VARCHAR(220) NOT NULL, "
            "provider VARCHAR(96) NOT NULL, model VARCHAR(160) NOT NULL, dimension INTEGER NOT NULL, "
            "content_sha256 VARCHAR(64) NOT NULL, text_sha256 VARCHAR(64) NOT NULL, embedding_json JSON, "
            "created_at DATETIME NOT NULL, "
            "PRIMARY KEY (source_id, version, chunk_id, provider, model))"
        )
        conn.exec_driver_sql(
            "INSERT INTO netsec_knowledge_embeddings "
            "(source_id,version,chunk_id,provider,model,dimension,content_sha256,text_sha256,embedding_json,created_at) "
            "VALUES ('source','v1','chunk','hash','hash-v1',2,'content','text','[1.0,0.0]','2026-01-01')"
        )

    initialize_knowledge_schema(engine)

    columns = {str(column["name"]) for column in inspect(engine).get_columns("netsec_knowledge_embeddings")}
    with engine.connect() as conn:
        preserved = conn.exec_driver_sql("SELECT COUNT(*) FROM netsec_knowledge_embeddings").scalar_one()
    assert "embedding_input_sha256" in columns
    assert preserved == 1
    assert knowledge_schema_status(engine)["schema_version"] == KNOWLEDGE_SQL_SCHEMA_VERSION


def test_knowledge_sql_catalog_store_syncs_registry_and_index_runs(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    registry = KnowledgeRegistry(root=tmp_path / "builtin", extra_roots=(runtime_root,))
    sql_store = KnowledgeSqlCatalogStore(create_engine("sqlite+pysqlite:///:memory:", future=True))
    store = KnowledgeCatalogStore(runtime_root=runtime_root, registry=registry, sql_store=sql_store)

    created = store.upsert_source(
        KnowledgeSourceUpsertRequest(
            actor_id="operator",
            source_id="operator-web-note",
            title="Operator Web Note",
            body="# Operator Web Note\n\nUse approved Web surface evidence and keep sources target-bound.\n",
            source_type="imported_file",
            status="draft",
            trust_level="operator_reviewed",
            summary="Operator-reviewed Web note.",
            tags=("web", "stage1"),
        )
    )
    updated = store.update_source_status(
        "operator-web-note",
        KnowledgeSourceStatusUpdateRequest(actor_id="operator", status="active", reason="publish"),
    )

    runs = sql_store.list_index_runs()
    documents = sql_store.iter_documents()
    schema = sql_store.schema_status()

    assert created.managed is True
    assert updated.source.status is KnowledgeStatus.ACTIVE
    assert runs
    assert runs[0].source_count >= 1
    assert runs[0].chunk_count >= 1
    assert runs[0].metadata["backend"] == "file_registry"
    assert runs[0].metadata["snapshot_source_count"] >= 1
    assert schema["schema_version"] == KNOWLEDGE_SQL_SCHEMA_VERSION
    assert documents
    assert documents[0][0].source_id == "operator-web-note"
    assert documents[0][0].status is KnowledgeStatus.ACTIVE


def test_sql_catalog_bounded_fallback_does_not_hydrate_the_full_corpus(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from netsec_knowledge_service import sql_store as knowledge_sql_store_module

    runtime_root = tmp_path / "runtime-knowledge"
    registry = KnowledgeRegistry(root=runtime_root)
    sql_store = KnowledgeSqlCatalogStore(create_engine("sqlite+pysqlite:///:memory:", future=True))
    catalog = KnowledgeCatalogStore(runtime_root=runtime_root, registry=registry, sql_store=sql_store)
    for ordinal in range(3):
        catalog.upsert_source(
            KnowledgeSourceUpsertRequest(
                actor_id="operator",
                source_id=f"bounded-fallback-{ordinal}",
                title=f"Bounded fallback {ordinal}",
                body=f"# Bounded fallback {ordinal}\n\nKnowledge bootstrap must stay bounded.\n",
                source_type="builtin",
                status="active",
            )
        )

    monkeypatch.setattr(knowledge_sql_store_module, "_SQL_FALLBACK_CHUNK_LIMIT", 2)
    query = KnowledgeQuery(query="bounded knowledge bootstrap", max_results=10)
    response = sql_store.search(query, lexical_candidates={})
    documents = sql_store._search_documents(
        query,
        embedding_provider=None,
        vector_ranks=None,
        lexical_candidates={},
    )

    assert "sql_fallback_candidates_bounded:2" in response.retrieval.notes
    assert len(documents) == 2


def test_sql_catalog_can_disable_full_registry_fallback(tmp_path: Path) -> None:
    root = tmp_path / "knowledge"
    root.mkdir(parents=True)
    write_knowledge_file(
        root / "stage-one-guidance.md",
        source_id="stage-one-guidance",
        source_type="builtin",
        trust_level="operator_reviewed",
        title="Stage one guidance",
        summary="Stage one context guidance.",
        body="# Stage one guidance\n\nUse approved scope and target-bound evidence.\n",
    )
    registry = KnowledgeRegistry(root=root)
    catalog = KnowledgeCatalogStore(
        runtime_root=tmp_path / "runtime-knowledge",
        registry=registry,
        sql_store=KnowledgeSqlCatalogStore(
            create_engine("sqlite+pysqlite:///:memory:", future=True)
        ),
    )
    query = KnowledgeQuery(query="stage one context guidance", max_results=3)

    registry_response = catalog.search(query)
    bounded_response = catalog.search(query, allow_registry_fallback=False)

    assert registry_response.hits
    assert bounded_response.hits == ()
    assert "registry_fallback_disabled" in bounded_response.retrieval.notes


def test_hash_embedding_provider_is_deterministic_and_batched() -> None:
    provider = HashEmbeddingProvider(dimension=32)
    vectors = batched_embeddings(
        provider,
        ("web asset ownership confidence", "web asset ownership confidence", "kerberos ticket abuse"),
        batch_size=2,
    )

    assert len(vectors) == 3
    assert len(vectors[0]) == 32
    assert vectors[0] == vectors[1]
    assert cosine_similarity(vectors[0], vectors[1]) > 0.99
    assert cosine_similarity(vectors[0], vectors[2]) < 0.8
    assert embedding_provider_from_config(KnowledgeEmbeddingConfig(provider="disabled")) is None


def test_embedding_batches_adaptively_split_after_provider_failure() -> None:
    class _BatchLimitedProvider:
        provider_name = "batch-limited"
        model = "batch-limited-v1"
        dimension = 2

        def __init__(self) -> None:
            self.attempt_sizes: list[int] = []

        def embed_texts(self, texts: Any) -> tuple[tuple[float, ...], ...]:
            rows = tuple(str(item) for item in texts)
            self.attempt_sizes.append(len(rows))
            if len(rows) > 2:
                raise TimeoutError("batch is too large")
            return tuple((float(len(item)), 1.0) for item in rows)

    provider = _BatchLimitedProvider()
    vectors = batched_embeddings(provider, ("one", "two", "three", "four", "five"), batch_size=5)

    assert len(vectors) == 5
    assert provider.attempt_sizes[0] == 5
    assert any(size <= 2 for size in provider.attempt_sizes[1:])


def test_embedding_reindex_persists_partial_batches_and_resumes(tmp_path: Path) -> None:
    class _SelectiveFailureProvider(_CountingEmbeddingProvider):
        def embed_texts(self, texts: Any) -> tuple[tuple[float, ...], ...]:
            rows = tuple(str(item) for item in texts)
            if any("PERMANENT-EMBEDDING-FAILURE" in item for item in rows):
                raise TimeoutError("selected input cannot be embedded")
            return super().embed_texts(rows)

    root = tmp_path / "knowledge"
    root.mkdir()
    for ordinal, marker in enumerate(("first reusable input", "PERMANENT-EMBEDDING-FAILURE", "last input"), 1):
        write_knowledge_file(
            root / f"source-{ordinal}.md",
            source_id=f"resume-source-{ordinal}",
            source_type="builtin",
            trust_level="builtin_reviewed",
            title=f"Resume source {ordinal}",
            summary="Embedding resume test.",
            body=f"# Resume source {ordinal}\n\n{marker}",
        )
    sql_store = KnowledgeSqlCatalogStore(create_engine("sqlite+pysqlite:///:memory:", future=True))
    failing = _SelectiveFailureProvider()
    catalog = KnowledgeCatalogStore(
        runtime_root=tmp_path / "runtime",
        registry=KnowledgeRegistry(root=root),
        sql_store=sql_store,
        embedding_provider=failing,  # type: ignore[arg-type]
        embedding_batch_size=3,
    )

    failed = catalog.reindex()
    failed_state = failed.replication["vector_index"]
    assert failed_state["status"] == "failed"
    assert failed_state["resumable"] is True
    assert 0 < failed_state["chunk_count"] < failed_state["expected_chunk_count"]

    succeeding = _CountingEmbeddingProvider()
    catalog.embedding_provider = succeeding  # type: ignore[assignment]
    resumed = catalog.reindex()
    resumed_state = resumed.replication["vector_index"]
    latest = sql_store.list_index_runs()[0]

    assert resumed_state["status"] == "synced"
    assert resumed_state["reused_chunk_count"] == failed_state["chunk_count"]
    assert succeeding.text_count == resumed_state["embedded_chunk_count"]
    assert latest.embedding_count == latest.chunk_count


def test_tei_reranker_uses_strict_tei_request_contract(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    class FakeResponse:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> list[dict[str, float | int]]:
            return [
                {"index": 1, "score": 0.2},
                {"index": 0, "score": 0.9},
            ]

    class FakeClient:
        def __init__(self, *, timeout: float) -> None:
            captured["timeout"] = timeout

        def __enter__(self) -> "FakeClient":
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def post(self, url: str, *, json: dict[str, Any], headers: dict[str, str]) -> FakeResponse:
            captured["url"] = url
            captured["json"] = json
            captured["headers"] = headers
            return FakeResponse()

    monkeypatch.setattr("netsec_knowledge_service.reranking.httpx.Client", FakeClient)
    reranker = reranker_from_config(
        KnowledgeRerankerConfig(
            provider="tei",
            model="BAAI/bge-reranker-v2-m3",
            base_url="http://127.0.0.1:8081",
            api_path="/rerank",
            timeout_seconds=30,
        )
    )

    assert isinstance(reranker, TeiReranker)
    assert reranker.rerank("security query", ("first", "second")) == (0.9, 0.2)
    assert captured == {
        "timeout": 30.0,
        "url": "http://127.0.0.1:8081/rerank",
        "json": {
            "query": "security query",
            "texts": ["first", "second"],
            "truncate": True,
        },
        "headers": {"Content-Type": "application/json"},
    }


def test_knowledge_sql_catalog_store_can_write_chunk_embeddings(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    registry = KnowledgeRegistry(root=tmp_path / "builtin", extra_roots=(runtime_root,))
    sql_store = KnowledgeSqlCatalogStore(create_engine("sqlite+pysqlite:///:memory:", future=True))
    store = KnowledgeCatalogStore(
        runtime_root=runtime_root,
        registry=registry,
        sql_store=sql_store,
        embedding_provider=HashEmbeddingProvider(dimension=24),
        embedding_batch_size=2,
    )

    store.upsert_source(
        KnowledgeSourceUpsertRequest(
            actor_id="operator",
            source_id="operator-web-note",
            title="Operator Web Note",
            body="# Operator Web Note\n\nUse approved Web surface evidence and keep sources target-bound.\n",
            source_type="imported_file",
            status="active",
            trust_level="operator_reviewed",
            summary="Operator-reviewed Web note.",
            tags=("web", "stage1"),
        )
    )

    runs = sql_store.list_index_runs()
    schema = sql_store.schema_status()

    assert runs
    assert runs[0].embedding_provider == "hash"
    assert runs[0].embedding_model == "hash-feature-v1"
    assert runs[0].embedding_count == runs[0].chunk_count
    assert runs[0].metadata["embedding_status"] == "built"
    assert runs[0].metadata["embedding_dimension"] == 24
    assert schema["latest_index_run"]["embedding_count"] == runs[0].embedding_count


def test_knowledge_sql_catalog_store_search_uses_stored_embeddings(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    provider = HashEmbeddingProvider(dimension=64)
    registry = KnowledgeRegistry(root=tmp_path / "builtin", extra_roots=(runtime_root,))
    sql_store = KnowledgeSqlCatalogStore(create_engine("sqlite+pysqlite:///:memory:", future=True))
    store = KnowledgeCatalogStore(
        runtime_root=runtime_root,
        registry=registry,
        sql_store=sql_store,
        embedding_provider=provider,
        embedding_batch_size=2,
    )

    store.upsert_source(
        KnowledgeSourceUpsertRequest(
            actor_id="operator",
            source_id="web-ownership-playbook",
            title="Web Ownership Playbook",
            body=(
                "# Web Ownership Playbook\n\n"
                "Correlate approved Web surface evidence, DNS ownership, WAF signals, screenshots, "
                "API routes, management paths, and target-bound citations before handoff.\n"
            ),
            source_type="imported_file",
            status="active",
            trust_level="operator_reviewed",
            summary="Web asset ownership and safe validation guidance.",
            tags=("web", "stage1", "ownership"),
        )
    )
    store.upsert_source(
        KnowledgeSourceUpsertRequest(
            actor_id="operator",
            source_id="host-kerberos-note",
            title="Host Kerberos Note",
            body="# Host Kerberos Note\n\nReview Kerberos ticket behavior, SMB exposure, and domain host evidence.\n",
            source_type="imported_file",
            status="active",
            trust_level="operator_reviewed",
            summary="Host service note.",
            tags=("host", "stage2"),
        )
    )

    response = sql_store.search(
        KnowledgeQuery(query="approved web surface ownership waf api management path", max_results=5),
        embedding_provider=provider,
    )

    assert response.hits
    assert response.hits[0].source.source_id == "web-ownership-playbook"
    assert any(reason.startswith("semantic_embedding:") for reason in response.hits[0].reasons)


def test_hybrid_rrf_keeps_lexical_hits_when_ann_recall_only_contains_other_chunks(tmp_path: Path) -> None:
    write_knowledge_file(
        tmp_path / "exact.md",
        source_id="exact-identifier",
        source_type="builtin",
        trust_level="builtin_reviewed",
        title="Exact Identifier",
        summary="Exact protocol marker guidance.",
        body="# Exact\n\nThe sentinel-9f2a protocol marker requires a target-bound validation plan.\n",
    )
    write_knowledge_file(
        tmp_path / "dense.md",
        source_id="dense-ann-candidate",
        source_type="builtin",
        trust_level="builtin_reviewed",
        title="Dense Candidate",
        summary="A generic dense-only candidate.",
        body="# Dense\n\nGeneric service guidance without the exact marker.\n",
    )
    registry = KnowledgeRegistry(tmp_path)
    indexed_documents = []
    for source, chunks in registry.iter_documents():
        for chunk in chunks:
            indexed_documents.append(
                KnowledgeSearchDocument(
                    source=source,
                    chunk=chunk,
                    ttl_state="not_applicable",
                    embedding=(1.0, 0.0) if source.source_id == "dense-ann-candidate" else (0.0, 1.0),
                    vector_rank=1 if source.source_id == "dense-ann-candidate" else None,
                )
            )
    backend = EmbeddingKnowledgeRetrievalBackend(
        query_embedding=(1.0, 0.0),
        vector_backend="pgvector_ann",
    )
    response = backend.retrieve(KnowledgeQuery(query="sentinel-9f2a", max_results=5), tuple(indexed_documents))

    assert {hit.source.source_id for hit in response.hits} == {"exact-identifier", "dense-ann-candidate"}
    exact = next(hit for hit in response.hits if hit.source.source_id == "exact-identifier")
    assert "bm25" in (exact.ranking.channel_ranks if exact.ranking else {})
    assert response.trace.vector_backend == "pgvector_ann"


def test_hybrid_rrf_ranking_is_stable_and_exposes_channel_trace(tmp_path: Path) -> None:
    write_knowledge_file(
        tmp_path / "first.md",
        source_id="first-playbook",
        source_type="builtin",
        trust_level="builtin_reviewed",
        title="First Web Playbook",
        summary="Web ownership and evidence guidance.",
        body="# First\n\nValidate web ownership evidence before host handoff.\n",
    )
    write_knowledge_file(
        tmp_path / "second.md",
        source_id="second-playbook",
        source_type="builtin",
        trust_level="builtin_reviewed",
        title="Second Web Playbook",
        summary="Web evidence and ownership notes.",
        body="# Second\n\nCollect web ownership evidence and retain citations.\n",
    )
    registry = KnowledgeRegistry(tmp_path, retrieval_backend=HybridKnowledgeRetrievalBackend())
    first = registry.search(KnowledgeQuery(query="web ownership evidence", max_results=5))
    second = registry.search(KnowledgeQuery(query="web ownership evidence", max_results=5))

    assert [hit.citation.chunk_id for hit in first.hits] == [hit.citation.chunk_id for hit in second.hits]
    assert first.retrieval.fusion == "reciprocal_rank_fusion"
    assert "bm25" in first.retrieval.channels
    assert all(hit.ranking and hit.ranking.rrf_score > 0 for hit in first.hits)


def test_sql_knowledge_graph_expands_source_provenanced_candidates(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    registry = KnowledgeRegistry(root=tmp_path / "builtin", extra_roots=(runtime_root,))
    sql_store = KnowledgeSqlCatalogStore(create_engine("sqlite+pysqlite:///:memory:", future=True))
    store = KnowledgeCatalogStore(runtime_root=runtime_root, registry=registry, sql_store=sql_store)
    store.upsert_source(
        KnowledgeSourceUpsertRequest(
            actor_id="operator",
            source_id="nginx-reverse-proxy-evidence",
            title="Nginx Reverse Proxy Evidence",
            body="# Nginx\n\nInspect reverse proxy routes and preserve endpoint evidence before validation.\n",
            source_type="imported_file",
            status="active",
            trust_level="operator_reviewed",
            summary="Reviewed reverse-proxy guidance.",
            applies_to={"technologies": ["nginx"], "services": ["http"]},
            knowledge_graph={
                "entities": [
                    {"entity_type": "technology", "name": "nginx"},
                    {"entity_type": "architecture", "name": "reverse_proxy"},
                ],
                "relations": [
                    {"subject": "nginx", "predicate": "commonly_deployed_as", "object": "reverse_proxy"},
                ],
            },
        )
    )

    response = sql_store.search(KnowledgeQuery(query="reverse_proxy", max_results=5))
    schema = sql_store.schema_status()

    assert response.hits
    assert response.hits[0].source.source_id == "nginx-reverse-proxy-evidence"
    assert response.retrieval.graph_enabled is True
    assert any(reason.startswith("graph:") for reason in response.hits[0].reasons)
    assert schema["knowledge_graph"]["entity_count"] >= 3
    assert schema["knowledge_graph"]["relation_count"] >= 1


class _RecordingSearchReplica:
    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.calls: list[dict[str, Any]] = []

    def replace_documents(self, *, documents: Any, generation_id: str) -> dict[str, Any]:
        rows = tuple(documents)
        self.calls.append({"documents": rows, "generation_id": generation_id})
        if self.fail:
            raise RuntimeError("search replica unavailable")
        return {
            "chunk_count": len(rows),
            "generation_id": generation_id,
            "concrete_index": f"netsec-knowledge-{generation_id}",
            "alias": "netsec-knowledge",
        }

    def search_bm25(self, *, query: str, limit: int, filters: dict[str, Any]) -> list[dict[str, Any]]:
        assert query
        assert limit >= 1
        if not self.calls:
            return []
        generation_id = self.calls[-1]["generation_id"]
        return [
            {
                "score": 12.0 - index,
                "source_id": source.source_id,
                "version": source.version,
                "chunk_id": chunk.chunk_id,
                "index_generation": generation_id,
            }
            for index, (source, chunk) in enumerate(self.calls[-1]["documents"])
        ]


class _RecordingGraphReplica:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def replace_graph(self, records: Any, *, generation_id: str) -> dict[str, Any]:
        self.calls.append({"records": records, "generation_id": generation_id})
        return {
            "entity_count": len(records.entities),
            "relation_count": len(records.relations),
            "mention_count": len(records.mentions),
            "generation_id": generation_id,
        }


def test_neo4j_projection_serializes_nested_properties(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []

    class _Transaction:
        def run(self, statement: str, **parameters: Any) -> None:
            calls.append((statement, parameters))

    class _Result:
        def single(self) -> dict[str, Any]:
            return {"deleted": 0}

    class _Session:
        def __enter__(self) -> "_Session":
            return self

        def __exit__(self, *_: Any) -> None:
            return None

        def run(self, statement: str, **parameters: Any) -> None:
            calls.append((statement, parameters))
            return _Result()

        def execute_write(self, callback: Any) -> None:
            callback(_Transaction())

    class _Driver:
        def session(self, **_: Any) -> _Session:
            return _Session()

        def close(self) -> None:
            return None

    graph = Neo4jKnowledgeGraph(
        uri="bolt://127.0.0.1:7687",
        database="neo4j",
        username="neo4j",
        password="test",
    )
    monkeypatch.setattr(graph, "_driver", lambda: _Driver())
    records = GraphIndexRecords(
        entities=(
            GraphEntityRecord(
                entity_id="entity-1",
                entity_type="technology",
                name="example",
                aliases=("example alias",),
                metadata={"nested": {"provenance": "source"}},
            ),
        ),
        mentions=(
            GraphMentionRecord(
                source_id="source-1",
                version="v1",
                chunk_id="chunk-1",
                entity_id="entity-1",
                provenance="source",
            ),
        ),
        relations=(
            GraphRelationRecord(
                relation_id="relation-1",
                source_id="source-1",
                version="v1",
                chunk_id="chunk-1",
                subject_entity_id="entity-1",
                predicate="related_to",
                object_entity_id="entity-1",
                confidence=0.9,
                provenance={"nested": {"provenance": "source"}},
            ),
        ),
    )

    graph.replace_graph(records, generation_id="generation-1")

    entity_rows = next(parameters["rows"] for statement, parameters in calls if "row.metadata_json" in statement)
    relation_rows = next(parameters["rows"] for statement, parameters in calls if "row.provenance_json" in statement)
    assert json.loads(entity_rows[0]["metadata_json"])["nested"]["provenance"] == "source"
    assert json.loads(relation_rows[0]["provenance_json"])["nested"]["provenance"] == "source"
    assert all(
        not isinstance(value, dict)
        for rows in (entity_rows, relation_rows)
        for row in rows
        for value in row.values()
    )


def test_catalog_replicates_only_active_chunks_with_text_and_graph_provenance(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    registry = KnowledgeRegistry(root=tmp_path / "builtin", extra_roots=(runtime_root,))
    sql_store = KnowledgeSqlCatalogStore(create_engine("sqlite+pysqlite:///:memory:", future=True))
    search = _RecordingSearchReplica()
    graph = _RecordingGraphReplica()
    store = KnowledgeCatalogStore(
        runtime_root=runtime_root,
        registry=registry,
        sql_store=sql_store,
        search_index=search,  # type: ignore[arg-type]
        graph_replica=graph,  # type: ignore[arg-type]
    )
    store.upsert_source(
        KnowledgeSourceUpsertRequest(
            source_id="active-source",
            title="Active source",
            body="# Active\n\nRetain this exact chunk text for BM25 retrieval.",
            status="active",
            applies_to={"technologies": ["nginx"]},
        )
    )
    store.upsert_source(
        KnowledgeSourceUpsertRequest(
            source_id="disabled-source",
            title="Disabled source",
            body="# Disabled\n\nThis content must not remain in derived replicas.",
            status="disabled",
        )
    )

    response = store.reindex()
    replicated = search.calls[-1]["documents"]
    graph_records = graph.calls[-1]["records"]

    assert replicated
    assert {source.source_id for source, _chunk in replicated} == {"active-source"}
    assert any("exact chunk text" in chunk.text for _source, chunk in replicated)
    assert graph_records.mentions
    assert {mention.source_id for mention in graph_records.mentions} == {"active-source"}
    assert response.replication["search_index"]["generation_id"] == response.index_id
    assert response.replication["knowledge_graph"]["generation_id"] == response.index_id


def test_catalog_records_replica_failure_without_losing_authoritative_sql_index(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    registry = KnowledgeRegistry(root=tmp_path / "builtin", extra_roots=(runtime_root,))
    sql_store = KnowledgeSqlCatalogStore(create_engine("sqlite+pysqlite:///:memory:", future=True))
    store = KnowledgeCatalogStore(
        runtime_root=runtime_root,
        registry=registry,
        sql_store=sql_store,
        search_index=_RecordingSearchReplica(fail=True),  # type: ignore[arg-type]
    )
    store.upsert_source(
        KnowledgeSourceUpsertRequest(
            source_id="sql-survives-replica-failure",
            title="SQL survives replica failure",
            body="# Durable\n\nThe SQL chunk remains available after a replica outage.",
            status="active",
        )
    )

    response = store.reindex()
    latest = sql_store.list_index_runs()[0]
    search_response = sql_store.search(KnowledgeQuery(query="replica outage"))

    assert response.index_id
    assert response.replication["search_index"]["status"] == "failed"
    assert latest.metadata["replication"]["search_index"]["status"] == "failed"
    assert search_response.hits
    assert search_response.hits[0].source.source_id == "sql-survives-replica-failure"


def test_catalog_uses_only_generation_matched_opensearch_bm25_candidates(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    registry = KnowledgeRegistry(root=tmp_path / "builtin", extra_roots=(runtime_root,))
    sql_store = KnowledgeSqlCatalogStore(create_engine("sqlite+pysqlite:///:memory:", future=True))
    search = _RecordingSearchReplica()
    store = KnowledgeCatalogStore(
        runtime_root=runtime_root,
        registry=registry,
        sql_store=sql_store,
        search_index=search,  # type: ignore[arg-type]
    )
    store.upsert_source(
        KnowledgeSourceUpsertRequest(
            source_id="opensearch-bm25-source",
            title="OpenSearch BM25 source",
            body="# Search\n\nExact security terminology remains in the lexical index.",
            status="active",
        )
    )

    response = store.search(KnowledgeQuery(query="security terminology", max_results=5))

    assert response.hits
    assert "bm25_opensearch" in response.retrieval.channels
    assert "opensearch_bm25_generation_verified" in response.retrieval.notes
    assert response.hits[0].information_source == "knowledge"


def test_catalog_hydrates_only_bounded_opensearch_candidates(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    registry = KnowledgeRegistry(root=tmp_path / "builtin", extra_roots=(runtime_root,))
    sql_store = KnowledgeSqlCatalogStore(create_engine("sqlite+pysqlite:///:memory:", future=True))
    search = _RecordingSearchReplica()
    store = KnowledgeCatalogStore(
        runtime_root=runtime_root,
        registry=registry,
        sql_store=sql_store,
        search_index=search,  # type: ignore[arg-type]
    )
    for source_id, body in (
        ("selected-bm25-candidate", "# Selected\n\nBounded production recall candidate."),
        ("sql-full-scan-decoy", "# Decoy\n\nneedle needle needle should not bypass OpenSearch recall."),
    ):
        store.upsert_source(
            KnowledgeSourceUpsertRequest(
                source_id=source_id,
                title=source_id,
                body=body,
                status="active",
            )
        )
    selected = next(
        (source, chunk)
        for source, chunk in search.calls[-1]["documents"]
        if source.source_id == "selected-bm25-candidate"
    )

    def selected_only(**_kwargs: object) -> list[dict[str, Any]]:
        source, chunk = selected
        return [{
            "score": 12.0,
            "source_id": source.source_id,
            "version": source.version,
            "chunk_id": chunk.chunk_id,
            "index_generation": search.calls[-1]["generation_id"],
        }]

    search.search_bm25 = selected_only  # type: ignore[method-assign]
    response = store.search(KnowledgeQuery(query="needle", max_results=5))

    assert response.hits
    assert {hit.source.source_id for hit in response.hits} == {"selected-bm25-candidate"}


def test_document_ingestion_versions_raw_objects_and_publishes_searchable_chunks(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    registry = KnowledgeRegistry(root=runtime_root)
    engine = create_engine(f"sqlite+pysqlite:///{(tmp_path / 'knowledge.sqlite3').as_posix()}", future=True)
    sql_store = KnowledgeSqlCatalogStore(engine)
    catalog = KnowledgeCatalogStore(runtime_root=runtime_root, registry=registry, sql_store=sql_store)
    service = KnowledgeDocumentIngestionService(
        object_store=LocalContentAddressedObjectStore(tmp_path / "objects"),
        document_store=KnowledgeDocumentSqlStore(engine),
        catalog_store=catalog,
    )

    first = service.ingest(
        KnowledgeDocumentUpload(
            data=b"# Nginx validation\n\nUse an exact server header only as a hypothesis, then confirm with observation.",
            filename="nginx-validation.md",
            content_type="text/markdown",
            source_id="nginx-validation",
            title="Nginx validation",
            tags=("nginx", "validation"),
        )
    )
    second = service.ingest(
        KnowledgeDocumentUpload(
            data=b"# Nginx validation\n\nConfirm the target with an independent observation before Evidence Judge.",
            filename="nginx-validation.md",
            content_type="text/markdown",
            document_id="nginx-validation",
            source_id="nginx-validation",
            title="Nginx validation",
            tags=("nginx", "validation"),
        )
    )

    detail = service.detail("nginx-validation")
    search = catalog.search(KnowledgeQuery(query="independent observation", max_results=5))

    assert first.document.active_version == 1
    assert second.document.active_version == 2
    assert detail.document.latest_version == 2
    assert [item.version for item in detail.versions] == [2, 1]
    assert detail.versions[1].status.value == "superseded"
    assert detail.versions[0].object_sha256 != detail.versions[1].object_sha256
    assert search.hits
    assert search.hits[0].source.version == "2"
    assert search.hits[0].information_source == "knowledge"


def test_projection_reconciliation_promotes_degraded_document_after_repair(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    engine = create_engine(f"sqlite+pysqlite:///{(tmp_path / 'knowledge.sqlite3').as_posix()}", future=True)
    sql_store = KnowledgeSqlCatalogStore(engine)
    search = _RecordingSearchReplica(fail=True)
    catalog = KnowledgeCatalogStore(
        runtime_root=runtime_root,
        registry=KnowledgeRegistry(root=runtime_root),
        sql_store=sql_store,
        embedding_provider=HashEmbeddingProvider(dimension=16),
        search_index=search,  # type: ignore[arg-type]
        graph_replica=_RecordingGraphReplica(),  # type: ignore[arg-type]
    )
    service = KnowledgeDocumentIngestionService(
        object_store=LocalContentAddressedObjectStore(tmp_path / "objects"),
        document_store=KnowledgeDocumentSqlStore(engine),
        catalog_store=catalog,
    )

    degraded = service.ingest(
        KnowledgeDocumentUpload(
            data=b"# Projection repair\n\nKeep the durable chunk while a replica is unavailable.",
            filename="projection-repair.md",
            content_type="text/markdown",
            document_id="projection-repair",
            source_id="projection-repair",
        )
    )
    assert degraded.document.status.value == "degraded"
    assert degraded.version.status.value == "degraded"
    assert degraded.job.status.value == "degraded"

    search.fail = False
    catalog.reindex()
    latest_run = sql_store.list_index_runs()[0]
    reconciled = service.reconcile_projection_status(
        latest_run,
        actor_id="operator",
        reason="replicas recovered",
    )
    detail = service.detail("projection-repair")

    assert reconciled.reconciled_document_count == 1
    assert detail.document.status.value == "active"
    assert detail.versions[0].status.value == "active"
    assert detail.versions[0].index_status == "ready"
    assert all(
        detail.versions[0].replication[name]["status"] == "synced"
        for name in ("vector_index", "search_index", "knowledge_graph")
    )
    assert detail.jobs[0].status.value == "degraded"
    assert service.reconcile_projection_status(latest_run, actor_id="operator").reconciled_document_count == 0


def test_document_ingestion_failure_preserves_previous_active_version(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    registry = KnowledgeRegistry(root=runtime_root)
    engine = create_engine(f"sqlite+pysqlite:///{(tmp_path / 'knowledge.sqlite3').as_posix()}", future=True)
    sql_store = KnowledgeSqlCatalogStore(engine)
    catalog = KnowledgeCatalogStore(runtime_root=runtime_root, registry=registry, sql_store=sql_store)
    service = KnowledgeDocumentIngestionService(
        object_store=LocalContentAddressedObjectStore(tmp_path / "objects"),
        document_store=KnowledgeDocumentSqlStore(engine),
        catalog_store=catalog,
    )
    service.ingest(
        KnowledgeDocumentUpload(
            data=b"# Stable\n\nThe active version remains searchable.",
            filename="stable.md",
            content_type="text/markdown",
            source_id="stable-document",
        )
    )

    failed = service.ingest(
        KnowledgeDocumentUpload(
            data=b"\x00\x01\x02",
            filename="broken.bin",
            content_type="application/octet-stream",
            document_id="stable-document",
            source_id="stable-document",
        )
    )
    detail = service.detail("stable-document")
    search = catalog.search(KnowledgeQuery(query="remains searchable", max_results=5))

    assert failed.version.status.value == "failed"
    assert detail.document.active_version == 1
    assert detail.document.latest_version == 2
    assert search.hits
    assert search.hits[0].source.version == "1"


def test_document_reprocess_cleanup_and_purge_rebuild_authoritative_generation(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    engine = create_engine(f"sqlite+pysqlite:///{(tmp_path / 'knowledge.sqlite3').as_posix()}", future=True)
    catalog = KnowledgeCatalogStore(
        runtime_root=runtime_root,
        registry=KnowledgeRegistry(root=runtime_root),
        sql_store=KnowledgeSqlCatalogStore(engine),
    )
    object_store = LocalContentAddressedObjectStore(tmp_path / "objects")
    service = KnowledgeDocumentIngestionService(
        object_store=object_store,
        document_store=KnowledgeDocumentSqlStore(engine),
        catalog_store=catalog,
    )
    service.ingest(
        KnowledgeDocumentUpload(
            data=b"# Stable source\n\nRetained raw content can rebuild every derived index.",
            filename="stable.md",
            content_type="text/markdown",
            source_id="managed-lifecycle",
        )
    )
    failed = service.ingest(
        KnowledgeDocumentUpload(
            data=b"\x00\x01\x02",
            filename="broken.bin",
            content_type="application/octet-stream",
            document_id="managed-lifecycle",
            source_id="managed-lifecycle",
        )
    )

    cleaned = service.cleanup_failed_version("managed-lifecycle", failed.version.version)
    rebuilt = service.reprocess(
        "managed-lifecycle",
        KnowledgeDocumentReprocessRequest(reason="embedding and graph configuration changed"),
    )
    recovered = service.recover_pending_jobs()
    rebuilt = recovered[-1] if recovered else rebuilt
    purged = service.purge(
        "managed-lifecycle",
        KnowledgeDocumentPurgeRequest(
            confirmation="managed-lifecycle",
            reason="remove acceptance source",
        ),
    )

    assert cleaned.removed_version == 2
    assert cleaned.retained_object_uris
    assert rebuilt.document.active_version == 2
    assert rebuilt.version.metadata["reprocessed_from_version"] == 1
    assert purged.reindex is not None
    assert purged.reindex.source_count == 0
    assert purged.retained_object_uris
    assert not service.list_documents().documents
    assert not catalog.search(KnowledgeQuery(query="retained raw content", max_results=5)).hits

    gc_preview = service.preview_object_garbage_collection(minimum_age_seconds=0)
    collected = service.collect_object_garbage(
        KnowledgeObjectGarbageCollectionRequest(
            confirmation="DELETE UNUSED OBJECTS",
            reason="Remove immutable objects after lifecycle purge acceptance test.",
            minimum_age_seconds=0,
            object_uris=tuple(item.uri for item in gc_preview.candidates),
        )
    )

    assert gc_preview.candidate_count >= 2
    assert set(purged.retained_object_uris).issubset({item.uri for item in gc_preview.candidates})
    assert collected.deleted_object_uris
    assert not object_store.list_objects()


def test_reprocess_preserves_operator_disabled_document_availability(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    engine = create_engine(f"sqlite+pysqlite:///{(tmp_path / 'knowledge.sqlite3').as_posix()}", future=True)
    catalog = KnowledgeCatalogStore(
        runtime_root=runtime_root,
        registry=KnowledgeRegistry(root=runtime_root),
        sql_store=KnowledgeSqlCatalogStore(engine),
    )
    service = KnowledgeDocumentIngestionService(
        object_store=LocalContentAddressedObjectStore(tmp_path / "objects"),
        document_store=KnowledgeDocumentSqlStore(engine),
        catalog_store=catalog,
    )
    service.ingest(
        KnowledgeDocumentUpload(
            data=b"# Disabled rebuild\n\nThis content must stay unavailable until the operator enables it.",
            filename="disabled.md",
            content_type="text/markdown",
            source_id="disabled-rebuild",
        )
    )
    service.set_status(
        "disabled-rebuild",
        KnowledgeDocumentStatusUpdateRequest(status="disabled", reason="operator paused this source"),
    )

    rebuilt = service.reprocess(
        "disabled-rebuild",
        KnowledgeDocumentReprocessRequest(reason="rebuild derived replicas after backend change"),
    )
    recovered = service.recover_pending_jobs()
    rebuilt = recovered[-1] if recovered else rebuilt

    assert rebuilt.document.status.value == "disabled"
    assert rebuilt.document.active_version == 2
    assert rebuilt.version.status.value == "active"
    assert not catalog.search(KnowledgeQuery(query="stay unavailable", max_results=5)).hits

    enabled = service.set_status(
        "disabled-rebuild",
        KnowledgeDocumentStatusUpdateRequest(status="active", reason="operator reviewed rebuilt version"),
    )
    assert enabled.status.value == "active"
    assert catalog.search(KnowledgeQuery(query="stay unavailable", max_results=5)).hits


def test_catalog_reconciliation_adopts_runtime_source_into_document_lifecycle(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    engine = create_engine(f"sqlite+pysqlite:///{(tmp_path / 'knowledge.sqlite3').as_posix()}", future=True)
    catalog = KnowledgeCatalogStore(
        runtime_root=runtime_root,
        registry=KnowledgeRegistry(root=runtime_root),
        sql_store=KnowledgeSqlCatalogStore(engine),
    )
    catalog.upsert_source(
        KnowledgeSourceUpsertRequest(
            source_id="orphan-runtime-source",
            title="Runtime source",
            body="# Runtime snapshot\n\nThis source predates the current lifecycle database.",
            status="active",
        )
    )
    service = KnowledgeDocumentIngestionService(
        object_store=LocalContentAddressedObjectStore(tmp_path / "objects"),
        document_store=KnowledgeDocumentSqlStore(engine),
        catalog_store=catalog,
    )

    before = service.reconcile_catalog()
    adopted = service.adopt_catalog_source(
        "orphan-runtime-source",
        KnowledgeCatalogAdoptRequest(reason="adopt after database migration"),
    )
    after = service.reconcile_catalog()

    assert len(before.orphan_sources) == 1
    assert before.orphan_sources[0].conversion_mode == "markdown_snapshot"
    assert adopted.document.source_id == "orphan-runtime-source"
    assert adopted.version.metadata["catalog_adoption_mode"] == "markdown_snapshot"
    assert not after.orphan_sources
    assert after.document_source_ids == ("orphan-runtime-source",)


class _GraphExtractionRunnable:
    def invoke(self, input: dict[str, Any]) -> dict[str, Any]:
        text = str(input["chunk_text"])
        nginx_start = text.index("nginx")
        http_start = text.index("http")
        relation_span = "nginx validates http"
        relation_start = text.index(relation_span)
        return {
            "entities": [
                {
                    "key": "nginx",
                    "entity_type": "product",
                    "name": "nginx",
                    "aliases": [],
                    "span_text": "nginx",
                    "span_start": nginx_start,
                    "span_end": nginx_start + len("nginx"),
                    "confidence": 0.97,
                },
                {
                    "key": "http",
                    "entity_type": "service",
                    "name": "http",
                    "aliases": [],
                    "span_text": "http",
                    "span_start": http_start,
                    "span_end": http_start + len("http"),
                    "confidence": 0.96,
                },
                {
                    "key": "uncertain",
                    "entity_type": "concept",
                    "name": "uncertain path",
                    "aliases": [],
                    "span_text": "uncertain",
                    "confidence": 0.55,
                },
            ],
            "relations": [
                {
                    "subject_key": "nginx",
                    "predicate": "validated_by",
                    "object_key": "http",
                    "span_text": relation_span,
                    "span_start": relation_start,
                    "span_end": relation_start + len(relation_span),
                    "confidence": 0.95,
                }
            ],
        }


def test_graph_llm_candidates_require_schema_span_ontology_and_confidence(tmp_path: Path) -> None:
    write_knowledge_file(
        tmp_path / "graph.md",
        source_id="graph-candidate-source",
        source_type="builtin",
        trust_level="builtin_reviewed",
        title="Graph candidate source",
        summary="Structured graph candidate test.",
        body="# Graph\n\nnginx validates http while an uncertain path remains under review.\n",
    )
    source, chunks = KnowledgeRegistry(tmp_path).find_source("graph-candidate-source")
    candidates = graph_candidate_records_for_chunks(
        source,
        chunks,
        runnable=_GraphExtractionRunnable(),
        model_name="recorded-graph-model",
    )
    published = graph_records_from_confirmed_candidates(candidates)

    assert sum(item.status is KnowledgeGraphCandidateStatus.CONFIRMED for item in candidates) == 3
    assert sum(item.status is KnowledgeGraphCandidateStatus.CANDIDATE for item in candidates) == 1
    assert len(published.entities) == 2
    assert len(published.relations) == 1
    assert published.relations[0].chunk_id == chunks[0].chunk_id
    assert published.relations[0].provenance["model"] == "recorded-graph-model"


def test_graph_extraction_batches_chunks_into_one_llm_call() -> None:
    from netsec_knowledge_service import KnowledgeChunk, KnowledgeSource
    from netsec_knowledge_service.graph import graph_candidate_records_for_chunks

    class _BatchGraphExtractionRunnable:
        def __init__(self) -> None:
            self.calls = 0

        def invoke(self, input: dict[str, Any]) -> dict[str, Any]:
            self.calls += 1
            blocks = str(input.get("chunk_blocks") or "")
            chunk_ids = [
                line.split(":", 1)[1].strip()
                for line in blocks.splitlines()
                if line.startswith("### chunk_id:")
            ]
            items = []
            for chunk_id in chunk_ids:
                items.append(
                    {
                        "chunk_id": chunk_id,
                        "proposal": {
                            "entities": [
                                {
                                    "key": "nginx",
                                    "entity_type": "product",
                                    "name": "nginx",
                                    "aliases": [],
                                    "span_text": "nginx",
                                    "span_start": 0,
                                    "span_end": 5,
                                    "confidence": 0.97,
                                },
                                {
                                    "key": "http",
                                    "entity_type": "service",
                                    "name": "http",
                                    "aliases": [],
                                    "span_text": "http",
                                    "span_start": 18,
                                    "span_end": 22,
                                    "confidence": 0.96,
                                },
                            ],
                            "relations": [
                                {
                                    "subject_key": "nginx",
                                    "predicate": "validates",
                                    "object_key": "http",
                                    "span_text": "nginx validates http",
                                    "span_start": 0,
                                    "span_end": 21,
                                    "confidence": 0.9,
                                }
                            ],
                        },
                    }
                )
            return {"items": items}

    source = KnowledgeSource(
        source_id="batch-source",
        title="Batch source",
        version="1",
        content_sha256="0" * 64,
        summary="Batch extraction test",
    )
    chunks = (
        KnowledgeChunk(
            chunk_id="chunk-1",
            source_id="batch-source",
            ordinal=0,
            title="C1",
            text="nginx validates http.",
            text_sha256="0" * 64,
        ),
        KnowledgeChunk(
            chunk_id="chunk-2",
            source_id="batch-source",
            ordinal=1,
            title="C2",
            text="nginx validates http.",
            text_sha256="0" * 64,
        ),
    )
    runnable = _BatchGraphExtractionRunnable()

    candidates = graph_candidate_records_for_chunks(
        source,
        chunks,
        runnable=runnable,
        model_name="batch-model",
        batch_size=2,
    )

    assert runnable.calls == 1
    assert {candidate.chunk_id for candidate in candidates} == {"chunk-1", "chunk-2"}
    assert len(candidates) == 6


def test_graph_extraction_single_chunk_uses_single_chunk_inputs() -> None:
    from netsec_knowledge_service import KnowledgeChunk, KnowledgeSource
    from netsec_knowledge_service.graph import graph_candidate_records_for_chunks

    class _RecordingRunnable:
        def __init__(self) -> None:
            self.inputs: list[dict[str, Any]] = []

        def invoke(self, input: dict[str, Any]) -> dict[str, Any]:
            self.inputs.append(input)
            return {"entities": [], "relations": []}

    source = KnowledgeSource(
        source_id="single-source",
        title="Single source",
        version="1",
        content_sha256="0" * 64,
        summary="Single extraction test",
    )
    chunks = (
        KnowledgeChunk(
            chunk_id="chunk-1",
            source_id="single-source",
            ordinal=0,
            title="C1",
            text="nginx validates http.",
            text_sha256="0" * 64,
        ),
    )
    runnable = _RecordingRunnable()
    graph_candidate_records_for_chunks(
        source,
        chunks,
        runnable=runnable,
        model_name="single-model",
        batch_size=1,
    )
    assert len(runnable.inputs) == 1
    assert "chunk_blocks" not in runnable.inputs[0]
    assert runnable.inputs[0]["chunk_id"] == "chunk-1"
    assert runnable.inputs[0]["title"] == "C1"
    assert runnable.inputs[0]["chunk_text"] == "nginx validates http."


def test_graph_extraction_isolates_chunk_failures() -> None:
    from netsec_knowledge_service import KnowledgeChunk, KnowledgeSource
    from netsec_knowledge_service.graph import graph_candidate_records_for_chunks

    class _FlakyRunnable:
        def invoke(self, input: dict[str, Any]) -> dict[str, Any]:
            if input["chunk_id"] == "chunk-bad":
                raise ValueError("malformed model output")
            return {
                "entities": [
                    {
                        "key": "nginx",
                        "entity_type": "product",
                        "name": "nginx",
                        "aliases": [],
                        "span_text": "nginx",
                        "span_start": 0,
                        "span_end": 5,
                        "confidence": 0.95,
                    }
                ],
                "relations": [],
            }

    source = KnowledgeSource(
        source_id="flaky-source",
        title="Flaky source",
        version="1",
        content_sha256="0" * 64,
        summary="Flaky extraction test",
    )
    chunks = (
        KnowledgeChunk(
            chunk_id="chunk-good",
            source_id="flaky-source",
            ordinal=0,
            title="Good",
            text="nginx is a web server.",
            text_sha256="0" * 64,
        ),
        KnowledgeChunk(
            chunk_id="chunk-bad",
            source_id="flaky-source",
            ordinal=1,
            title="Bad",
            text="apache is a web server.",
            text_sha256="0" * 64,
        ),
    )
    failures: dict[str, str] = {}
    candidates = graph_candidate_records_for_chunks(
        source,
        chunks,
        runnable=_FlakyRunnable(),
        model_name="flaky-model",
        batch_size=1,
        failures=failures,
        extraction_retries=0,
    )
    assert len(candidates) == 1
    assert candidates[0].chunk_id == "chunk-good"
    assert "chunk-bad" in failures
    assert failures["chunk-bad"].startswith("ValueError")


def test_graph_normalizer_maps_common_model_field_variants() -> None:
    from netsec_knowledge_service.graph import (
        KnowledgeGraphExtractionBatchProposal,
        _normalize_graph_batch_proposal,
        _normalize_graph_proposal,
    )

    single = _normalize_graph_proposal(
        {
            "entities": [
                {
                    "id": "Cross-site scripting (XSS)",
                    "type": "vulnerability",
                    "evidence": "Cross-site scripting (XSS)",
                    "score": 0.95,
                }
            ],
            "relations": [
                {
                    "from": "Cross-site scripting (XSS)",
                    "to": "web apps",
                    "predicate": "affects",
                    "source_span": "affects web apps",
                    "score": 0.9,
                }
            ],
        }
    )
    assert single["entities"][0]["key"] == "Cross-site scripting (XSS)"
    assert single["entities"][0]["entity_type"] == "vulnerability"
    assert single["entities"][0]["span_text"] == "Cross-site scripting (XSS)"
    assert single["entities"][0]["name"] == "Cross-site scripting (XSS)"
    assert single["relations"][0]["subject_key"] == "Cross-site scripting (XSS)"
    assert single["relations"][0]["object_key"] == "web apps"

    batch = _normalize_graph_batch_proposal(
        {
            "results": [
                {
                    "id": "chunk-1",
                    "graph": {
                        "nodes": [{"id": "nginx", "type": "product", "span": "nginx", "score": 0.9}],
                        "edges": [{"from": "nginx", "to": "http", "type": "uses", "span": "nginx uses http"}],
                    },
                }
            ]
        }
    )
    assert batch["items"][0]["chunk_id"] == "chunk-1"
    assert batch["items"][0]["proposal"]["entities"][0]["key"] == "nginx"
    assert batch["items"][0]["proposal"]["relations"][0]["predicate"] == "uses"
    KnowledgeGraphExtractionBatchProposal.model_validate(batch)


def test_graph_normalizer_keeps_exact_field_names_untouched() -> None:
    from netsec_knowledge_service.graph import (
        KnowledgeGraphExtractionProposal,
        _normalize_graph_proposal,
    )

    normalized = _normalize_graph_proposal(
        {
            "entities": [
                {
                    "key": "xss",
                    "entity_type": "vulnerability",
                    "name": "Cross-site scripting",
                    "aliases": [],
                    "span_text": "Cross-site scripting",
                    "span_start": 0,
                    "span_end": 20,
                    "confidence": 0.97,
                }
            ],
            "relations": [],
        }
    )
    proposal = KnowledgeGraphExtractionProposal.model_validate(normalized)
    assert proposal.entities[0].key == "xss"
    assert proposal.entities[0].span_end == 20


def test_graph_candidate_empty_span_is_rejected_not_blocking() -> None:
    from netsec_knowledge_service.graph import (
        KnowledgeGraphExtractionProposal,
        _candidate_validation_errors,
    )

    proposal = KnowledgeGraphExtractionProposal.model_validate(
        {
            "entities": [
                {
                    "key": "x",
                    "entity_type": "vulnerability",
                    "name": "X",
                    "aliases": [],
                    "span_text": "",
                    "span_start": None,
                    "span_end": None,
                    "confidence": 0.9,
                }
            ],
            "relations": [],
        }
    )
    assert proposal.entities[0].span_text == ""
    assert _candidate_validation_errors(
        "some chunk text",
        span_text="",
        span_start=None,
        span_end=None,
    ) == ["span_not_found_in_chunk"]


def test_replace_graph_candidates_can_purge_older_extraction_versions(tmp_path: Path) -> None:
    from sqlalchemy import create_engine

    from netsec_knowledge_service.sql_store import KnowledgeSqlCatalogStore

    sql_store = KnowledgeSqlCatalogStore(
        create_engine(f"sqlite+pysqlite:///{(tmp_path / 'candidates.sqlite3').as_posix()}", future=True)
    )

    def record(candidate_id: str, version: str, status: Any) -> GraphCandidateRecord:
        return GraphCandidateRecord(
            candidate_id=candidate_id,
            source_id="replace-source",
            version=version,
            chunk_id="chunk-1",
            candidate_kind="entity",
            status=status,
            confidence=0.9,
            model="recorded-model",
            prompt_version="prompt/1",
            ontology_version="ontology/1",
            payload={"entity_id": f"entity:{candidate_id}", "entity_type": "concept", "name": candidate_id},
        )

    sql_store.replace_graph_candidates(
        "replace-source",
        "13",
        (record("old-rejected", "13", KnowledgeGraphCandidateStatus.REJECTED),),
    )
    sql_store.replace_graph_candidates(
        "replace-source",
        "17",
        (record("new-confirmed", "17", KnowledgeGraphCandidateStatus.CONFIRMED),),
        replace_all_versions=True,
    )
    remaining = sql_store.graph_candidate_records(source_id="replace-source")
    assert {item.candidate_id for item in remaining} == {"new-confirmed"}

    # Default behavior still preserves other versions for callers that manage
    # versions independently.
    sql_store.replace_graph_candidates(
        "replace-source",
        "18",
        (record("newer", "18", KnowledgeGraphCandidateStatus.CANDIDATE),),
    )
    remaining = sql_store.graph_candidate_records(source_id="replace-source")
    assert {item.candidate_id for item in remaining} == {"new-confirmed", "newer"}


def test_graph_candidate_review_is_audited_and_requires_confirmed_relation_endpoints(tmp_path: Path) -> None:
    sql_store = KnowledgeSqlCatalogStore(
        create_engine(f"sqlite+pysqlite:///{(tmp_path / 'knowledge.sqlite3').as_posix()}", future=True)
    )
    source_id = "review-source"
    version = "1"
    entity_left = GraphCandidateRecord(
        candidate_id="candidate-left",
        source_id=source_id,
        version=version,
        chunk_id="chunk-1",
        candidate_kind="entity",
        status=KnowledgeGraphCandidateStatus.CANDIDATE,
        confidence=0.65,
        model="recorded-model",
        prompt_version="prompt/1",
        ontology_version="ontology/1",
        payload={"entity_id": "entity:left", "entity_type": "product", "name": "left"},
    )
    entity_right = GraphCandidateRecord(
        candidate_id="candidate-right",
        source_id=source_id,
        version=version,
        chunk_id="chunk-1",
        candidate_kind="entity",
        status=KnowledgeGraphCandidateStatus.CONFIRMED,
        confidence=0.97,
        model="recorded-model",
        prompt_version="prompt/1",
        ontology_version="ontology/1",
        payload={"entity_id": "entity:right", "entity_type": "service", "name": "right"},
    )
    relation = GraphCandidateRecord(
        candidate_id="candidate-relation",
        source_id=source_id,
        version=version,
        chunk_id="chunk-1",
        candidate_kind="relation",
        status=KnowledgeGraphCandidateStatus.CANDIDATE,
        confidence=0.94,
        model="recorded-model",
        prompt_version="prompt/1",
        ontology_version="ontology/1",
        payload={
            "relation_id": "relation:left-right",
            "subject_entity_id": "entity:left",
            "predicate": "uses",
            "object_entity_id": "entity:right",
        },
        validation_errors=("subject_not_confirmed:left",),
    )
    sql_store.replace_graph_candidates(source_id, version, (entity_left, entity_right, relation))

    with pytest.raises(ValueError, match="relation endpoints must be confirmed"):
        sql_store.review_graph_candidate(
            relation.candidate_id,
            status=KnowledgeGraphCandidateStatus.CONFIRMED,
            actor_id="operator",
            reason="premature relation review",
        )

    reviewed_entity = sql_store.review_graph_candidate(
        entity_left.candidate_id,
        status=KnowledgeGraphCandidateStatus.CONFIRMED,
        actor_id="operator",
        reason="span and canonical identity verified",
    )
    reviewed_relation = sql_store.review_graph_candidate(
        relation.candidate_id,
        status=KnowledgeGraphCandidateStatus.CONFIRMED,
        actor_id="operator",
        reason="both endpoints are now confirmed",
    )

    assert reviewed_entity.status is KnowledgeGraphCandidateStatus.CONFIRMED
    assert reviewed_entity.review["actor_id"] == "operator"
    assert reviewed_relation.status is KnowledgeGraphCandidateStatus.CONFIRMED
    published = graph_records_from_confirmed_candidates(sql_store.list_graph_candidates())
    assert len(published.entities) == 2
    assert len(published.relations) == 1


def test_neo4j_replica_rebuild_includes_confirmed_llm_candidates(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    registry = KnowledgeRegistry(root=runtime_root)
    sql_store = KnowledgeSqlCatalogStore(create_engine("sqlite+pysqlite:///:memory:", future=True))
    graph_replica = _RecordingGraphReplica()
    catalog = KnowledgeCatalogStore(
        runtime_root=runtime_root,
        registry=registry,
        sql_store=sql_store,
        graph_replica=graph_replica,  # type: ignore[arg-type]
    )
    catalog.upsert_source(
        KnowledgeSourceUpsertRequest(
            source_id="llm-candidate-replica",
            title="LLM candidate replica",
            body="# Candidate\n\nnginx validates http while an uncertain path remains under review.",
            status="active",
        )
    )
    source, chunks = registry.find_source("llm-candidate-replica")
    candidates = graph_candidate_records_for_chunks(
        source,
        chunks,
        runnable=_GraphExtractionRunnable(),
        model_name="recorded-graph-model",
    )
    sql_store.replace_graph_candidates(source.source_id, source.version, candidates)

    catalog.reindex()

    projected = graph_replica.calls[-1]["records"]
    expanded = sql_store.graph_expand(
        KnowledgeGraphExpandRequest(entity_names=("nginx",), max_hops=1, max_results=20)
    )
    assert any(relation.provenance.get("kind") == "llm_candidate_confirmed" for relation in projected.relations)
    assert expanded.edges
    assert expanded.citations
    assert expanded.citations[0].chunk_id == chunks[0].chunk_id


def test_graph_expand_returns_entity_mention_citation_without_relation_edges(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    registry = KnowledgeRegistry(root=runtime_root)
    sql_store = KnowledgeSqlCatalogStore(create_engine("sqlite+pysqlite:///:memory:", future=True))
    catalog = KnowledgeCatalogStore(runtime_root=runtime_root, registry=registry, sql_store=sql_store)
    catalog.upsert_source(
        KnowledgeSourceUpsertRequest(
            source_id="entity-only-citation",
            title="Entity-only citation",
            body="# Product\n\nA reviewed product mention needs a canonical chunk citation.",
            status="active",
        )
    )
    source, chunks = registry.find_source("entity-only-citation")
    candidate = GraphCandidateRecord(
        candidate_id="entity-only-product",
        source_id=source.source_id,
        version=source.version,
        chunk_id=chunks[0].chunk_id,
        candidate_kind="entity",
        status=KnowledgeGraphCandidateStatus.CONFIRMED,
        confidence=0.9,
        model="recorded-graph-model",
        prompt_version="graph-extraction/1",
        ontology_version="knowledge-ontology/1",
        payload={
            "entity_id": "product:entity-only",
            "entity_type": "product",
            "name": "Entity Only Product",
            "span_text": "reviewed product",
        },
    )
    sql_store.replace_graph_candidates(source.source_id, source.version, (candidate,))
    catalog.reindex()

    expanded = sql_store.graph_expand(
        KnowledgeGraphExpandRequest(entity_ids=("product:entity-only",), max_hops=1, max_results=20)
    )

    assert expanded.nodes
    assert expanded.edges == ()
    assert expanded.citations
    assert expanded.citations[0].source_id == source.source_id
    assert expanded.citations[0].chunk_id == chunks[0].chunk_id


def test_document_ingestion_same_content_is_a_version_noop(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    engine = create_engine(f"sqlite+pysqlite:///{(tmp_path / 'knowledge.sqlite3').as_posix()}", future=True)
    sql_store = KnowledgeSqlCatalogStore(engine)
    catalog = KnowledgeCatalogStore(
        runtime_root=runtime_root,
        registry=KnowledgeRegistry(root=runtime_root),
        sql_store=sql_store,
    )
    service = KnowledgeDocumentIngestionService(
        object_store=LocalContentAddressedObjectStore(tmp_path / "objects"),
        document_store=KnowledgeDocumentSqlStore(engine),
        catalog_store=catalog,
    )
    upload = KnowledgeDocumentUpload(
        data=b"# Stable\n\nIdentical content must not create another version.",
        filename="stable.md",
        content_type="text/markdown",
        document_id="stable-noop",
        source_id="stable-noop",
    )

    first = service.ingest(upload)
    second = service.ingest(upload)

    assert first.document.latest_version == 1
    assert second.document.latest_version == 1
    assert service.detail("stable-noop").versions[0].metadata["content_noop"] is True


def test_sql_exact_knowledge_tools_verify_citation_and_section(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    engine = create_engine(f"sqlite+pysqlite:///{(tmp_path / 'knowledge.sqlite3').as_posix()}", future=True)
    sql_store = KnowledgeSqlCatalogStore(engine)
    catalog = KnowledgeCatalogStore(
        runtime_root=runtime_root,
        registry=KnowledgeRegistry(root=runtime_root),
        sql_store=sql_store,
    )
    service = KnowledgeDocumentIngestionService(
        object_store=LocalContentAddressedObjectStore(tmp_path / "objects"),
        document_store=KnowledgeDocumentSqlStore(engine),
        catalog_store=catalog,
    )
    service.ingest(
        KnowledgeDocumentUpload(
            data=b"# Validation\n\nUse citations.\n\nKeep knowledge separate from observation evidence.",
            filename="validation.md",
            content_type="text/markdown",
            document_id="exact-tools",
            source_id="exact-tools",
        )
    )
    source, chunks = sql_store.iter_documents()[0]
    chunk = chunks[0]
    exact = sql_store.get_chunk(source.source_id, source.version, chunk.chunk_id)
    section = sql_store.get_section(
        source.source_id,
        source.version,
        str(chunk.metadata["parent_section_id"]),
    )
    verified = sql_store.verify_citation(
        KnowledgeCitationVerificationRequest(
            source_id=source.source_id,
            version=source.version,
            chunk_id=chunk.chunk_id,
            content_sha256=source.content_sha256,
            text_sha256=chunk.text_sha256,
        )
    )
    metadata = sql_store.get_document_metadata(source.source_id, source.version)

    assert exact.evidence_eligible is False
    assert section.text
    assert section.citations
    assert verified.valid is True
    assert metadata.document["document_id"] == "exact-tools"
    assert metadata.active_generation


class _NotModifiedFetcher:
    def fetch(self, url: str, **_: Any) -> KnowledgeConditionalFetchResult:
        return KnowledgeConditionalFetchResult(
            status="not_modified",
            data=b"",
            content_type="",
            final_url=url,
            etag='"etag-v1"',
            last_modified="Mon, 27 Jul 2026 00:00:00 GMT",
        )


def test_url_refresh_304_updates_freshness_without_new_version(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    engine = create_engine(f"sqlite+pysqlite:///{(tmp_path / 'knowledge.sqlite3').as_posix()}", future=True)
    sql_store = KnowledgeSqlCatalogStore(engine)
    catalog = KnowledgeCatalogStore(
        runtime_root=runtime_root,
        registry=KnowledgeRegistry(root=runtime_root),
        sql_store=sql_store,
    )
    service = KnowledgeDocumentIngestionService(
        object_store=LocalContentAddressedObjectStore(tmp_path / "objects"),
        document_store=KnowledgeDocumentSqlStore(engine),
        catalog_store=catalog,
    )
    service.ingest(
        KnowledgeDocumentUpload(
            data=b"<html><body>Reviewed network context.</body></html>",
            filename="context.html",
            content_type="text/html",
            document_id="url-refresh",
            source_id="url-refresh",
            source_type=KnowledgeSourceType.WEB,
            trust_level=KnowledgeTrustLevel.NETWORK_UNTRUSTED,
            uri="https://example.test/context",
            retrieved_at=datetime(2026, 7, 1, tzinfo=timezone.utc),
            ttl_seconds=300,
            metadata={"etag": '"etag-v1"'},
        )
    )
    refresh = KnowledgeRefreshService(service, fetcher=_NotModifiedFetcher())  # type: ignore[arg-type]

    outcome = refresh.refresh_url_document(
        "url-refresh",
        now=datetime(2026, 7, 27, tzinfo=timezone.utc),
    )
    detail = service.detail("url-refresh")

    assert outcome == "not_modified"
    assert detail.document.latest_version == 1
    assert detail.document.metadata["refresh_failure_count"] == 0
    assert detail.document.metadata["etag"] == '"etag-v1"'


class _ModifiedFetcher:
    def fetch(self, url: str, **_: Any) -> KnowledgeConditionalFetchResult:
        return KnowledgeConditionalFetchResult(
            status="modified",
            data=b"# Refreshed\n\nThe refreshed version contains updated mitigation guidance.",
            content_type="text/markdown",
            final_url=url,
            etag='"etag-v2"',
            last_modified="Mon, 27 Jul 2026 01:00:00 GMT",
        )


class _FailingFetcher:
    def fetch(self, url: str, **_: Any) -> KnowledgeConditionalFetchResult:
        raise RuntimeError(f"upstream unavailable for {url}")


class _CountingEmbeddingProvider:
    provider_name = "counting"
    model = "counting-embedding-v1"
    dimension = 16

    def __init__(self) -> None:
        self.text_count = 0

    def embed_texts(self, texts: Any) -> tuple[tuple[float, ...], ...]:
        rows = tuple(str(item) for item in texts)
        self.text_count += len(rows)
        return tuple(
            tuple(float((index + len(text)) % 7) / 7.0 for index in range(self.dimension))
            for text in rows
        )


def test_url_refresh_changed_content_creates_and_publishes_a_new_version(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    engine = create_engine(f"sqlite+pysqlite:///{(tmp_path / 'knowledge.sqlite3').as_posix()}", future=True)
    catalog = KnowledgeCatalogStore(
        runtime_root=runtime_root,
        registry=KnowledgeRegistry(root=runtime_root),
        sql_store=KnowledgeSqlCatalogStore(engine),
    )
    service = KnowledgeDocumentIngestionService(
        object_store=LocalContentAddressedObjectStore(tmp_path / "objects"),
        document_store=KnowledgeDocumentSqlStore(engine),
        catalog_store=catalog,
    )
    service.ingest(
        KnowledgeDocumentUpload(
            data=b"# Original\n\nThe original active version remains available during refresh.",
            filename="source.md",
            content_type="text/markdown",
            document_id="url-refresh-changed",
            source_id="url-refresh-changed",
            source_type=KnowledgeSourceType.WEB,
            trust_level=KnowledgeTrustLevel.NETWORK_UNTRUSTED,
            uri="https://example.test/source",
            retrieved_at=datetime(2026, 7, 1, tzinfo=timezone.utc),
            ttl_seconds=300,
        )
    )
    refresh = KnowledgeRefreshService(service, fetcher=_ModifiedFetcher())  # type: ignore[arg-type]

    outcome = refresh.refresh_url_document("url-refresh-changed", now=datetime.now(timezone.utc))
    detail = service.detail("url-refresh-changed")
    search = catalog.search(KnowledgeQuery(query="updated mitigation guidance", max_results=3))

    assert outcome == "updated"
    assert detail.document.latest_version == 2
    assert detail.document.active_version == 2
    assert detail.versions[0].object_sha256 != detail.versions[1].object_sha256
    assert detail.document.metadata["etag"] == '"etag-v2"'
    assert detail.document.metadata["refresh_circuit_open"] is False
    assert search.hits[0].source.version == "2"


def test_url_refresh_failure_uses_backoff_and_preserves_the_active_version(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    engine = create_engine(f"sqlite+pysqlite:///{(tmp_path / 'knowledge.sqlite3').as_posix()}", future=True)
    catalog = KnowledgeCatalogStore(
        runtime_root=runtime_root,
        registry=KnowledgeRegistry(root=runtime_root),
        sql_store=KnowledgeSqlCatalogStore(engine),
    )
    service = KnowledgeDocumentIngestionService(
        object_store=LocalContentAddressedObjectStore(tmp_path / "objects"),
        document_store=KnowledgeDocumentSqlStore(engine),
        catalog_store=catalog,
    )
    service.ingest(
        KnowledgeDocumentUpload(
            data=b"# Stable\n\nThe stable active version must survive refresh failures.",
            filename="stable.md",
            content_type="text/markdown",
            document_id="url-refresh-failure",
            source_id="url-refresh-failure",
            source_type=KnowledgeSourceType.WEB,
            trust_level=KnowledgeTrustLevel.NETWORK_UNTRUSTED,
            uri="https://example.test/failure",
            retrieved_at=datetime(2026, 7, 1, tzinfo=timezone.utc),
            ttl_seconds=300,
        )
    )
    now = datetime(2026, 7, 27, tzinfo=timezone.utc)
    refresh = KnowledgeRefreshService(service, fetcher=_FailingFetcher())  # type: ignore[arg-type]

    summary = refresh.refresh_due_urls(now=now)
    detail = service.detail("url-refresh-failure")

    assert summary.failed_count == 1
    assert detail.document.active_version == 1
    assert detail.document.latest_version == 1
    assert detail.document.metadata["refresh_failure_count"] == 1
    assert detail.document.metadata["refresh_state"] == "stale"
    assert datetime.fromisoformat(str(detail.document.metadata["next_refresh_at"])) > now
    assert catalog.search(KnowledgeQuery(query="survive refresh failures", max_results=3, include_expired=True)).hits


def test_local_directory_manifest_ingests_changes_and_tombstones_deleted_sources(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    inbox = tmp_path / "knowledge-inbox"
    manifest = tmp_path / "runtime" / "knowledge-inbox-manifest.json"
    inbox.mkdir()
    engine = create_engine(f"sqlite+pysqlite:///{(tmp_path / 'knowledge.sqlite3').as_posix()}", future=True)
    catalog = KnowledgeCatalogStore(
        runtime_root=runtime_root,
        registry=KnowledgeRegistry(root=runtime_root),
        sql_store=KnowledgeSqlCatalogStore(engine),
    )
    service = KnowledgeDocumentIngestionService(
        object_store=LocalContentAddressedObjectStore(tmp_path / "objects"),
        document_store=KnowledgeDocumentSqlStore(engine),
        catalog_store=catalog,
    )
    refresh = KnowledgeRefreshService(
        service,
        local_root=inbox,
        manifest_path=manifest,
        stable_file_age_seconds=0,
    )
    source_path = inbox / "operator-guide.md"
    source_path.write_text("# Operator guide\n\nUse citations and preserve target observations separately.\n", encoding="utf-8")

    scan_time = datetime.now(timezone.utc) + timedelta(seconds=1)
    added = refresh.scan_local_directory(now=scan_time)
    document = service.list_documents().documents[0]
    source_path.unlink()
    removed = refresh.scan_local_directory(now=scan_time + timedelta(seconds=1))
    tombstone = service.detail(document.document_id).document

    assert added.directory_ingested_count == 1
    assert manifest.exists()
    assert removed.directory_disabled_count == 1
    assert tombstone.status.value == "disabled"
    assert service.raw_content(document.document_id)[1].startswith(b"# Operator guide")


def test_reindex_reuses_unchanged_chunk_embeddings_across_document_versions(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    sql_store = KnowledgeSqlCatalogStore(create_engine("sqlite+pysqlite:///:memory:", future=True))
    provider = _CountingEmbeddingProvider()
    catalog = KnowledgeCatalogStore(
        runtime_root=runtime_root,
        registry=KnowledgeRegistry(root=runtime_root),
        sql_store=sql_store,
        embedding_provider=provider,  # type: ignore[arg-type]
        embedding_batch_size=4,
    )
    stable_section = " ".join(["Stable citation guidance remains unchanged."] * 180)
    changed_v1 = " ".join(["Original validation detail."] * 180)
    changed_v2 = " ".join(["Updated validation and remediation detail."] * 180)
    catalog.upsert_source(
        KnowledgeSourceUpsertRequest(
            source_id="embedding-reuse",
            title="Embedding reuse",
            body=f"# Guide\n\n## Stable section\n\n{stable_section}\n\n## Variable section\n\n{changed_v1}",
            status="active",
        )
    )
    first_count = provider.text_count
    catalog.upsert_source(
        KnowledgeSourceUpsertRequest(
            source_id="embedding-reuse",
            title="Embedding reuse",
            body=f"# Guide\n\n## Stable section\n\n{stable_section}\n\n## Variable section\n\n{changed_v2}",
            status="active",
        )
    )
    second_embedded_count = provider.text_count - first_count
    latest = sql_store.list_index_runs()[0]
    vector_state = latest.metadata["vector_index"]

    assert vector_state["reused_chunk_count"] > 0
    assert vector_state["embedded_chunk_count"] > 0
    assert second_embedded_count == vector_state["embedded_chunk_count"]
    assert second_embedded_count < latest.chunk_count


def test_structure_aware_chunking_preserves_headings_tables_offsets_and_deterministic_ids(tmp_path: Path) -> None:
    body = """# Security guide

## Validation matrix

| Signal | Meaning |
| --- | --- |
| banner | hypothesis only |
| callback | target observation |

## Evidence policy

Knowledge is context. Observation evidence must come from the current target.
"""
    source = KnowledgeSourceUpsertRequest(
        source_id="chunk-structure",
        title="Chunk structure",
        body=body,
        status="active",
    )
    runtime_root = tmp_path / "runtime-knowledge"
    catalog_source = KnowledgeCatalogStore(
        runtime_root=runtime_root,
        registry=KnowledgeRegistry(root=runtime_root),
    )
    # Build the same normalized source object without relying on filesystem ordering.
    entry = catalog_source.upsert_source(source)
    parsed_source = entry.source
    first = chunk_knowledge_markdown(parsed_source, body, filename="guide.md", content_type="text/markdown")
    second = chunk_knowledge_markdown(parsed_source, body, filename="guide.md", content_type="text/markdown")

    assert [item.chunk_id for item in first] == [item.chunk_id for item in second]
    assert any("Validation matrix" in item.title for item in first)
    table_chunk = next(item for item in first if "banner | hypothesis only" in item.text)
    assert "callback | target observation" in table_chunk.text
    assert body[int(table_chunk.metadata["char_start"]):int(table_chunk.metadata["char_end"])] == table_chunk.text
    assert len({item.metadata["parent_section_id"] for item in first}) >= 2


def test_code_chunking_keeps_short_function_bodies_intact(tmp_path: Path) -> None:
    body = """import socket

def validate_banner(host: str) -> str:
    value = socket.gethostbyname(host)
    return value

def require_observation(result: str) -> bool:
    return bool(result and result != "attempted")
"""
    runtime_root = tmp_path / "runtime-code-knowledge"
    catalog = KnowledgeCatalogStore(runtime_root=runtime_root, registry=KnowledgeRegistry(root=runtime_root))
    source = catalog.upsert_source(
        KnowledgeSourceUpsertRequest(
            source_id="code-chunking",
            title="Code chunking",
            body=body,
            status="active",
        )
    ).source

    chunks = chunk_knowledge_markdown(
        source,
        body,
        filename="validator.py",
        content_type="text/x-python",
        config=KnowledgeChunkingConfig(child_chunk_size=200, child_chunk_overlap=20),
    )

    assert any("def validate_banner" in item.text and "return value" in item.text for item in chunks)
    assert any("def require_observation" in item.text and 'result != "attempted"' in item.text for item in chunks)
    assert all(int(item.metadata["char_end"]) >= int(item.metadata["char_start"]) for item in chunks)


def test_golden_query_evaluation_records_ir_citation_token_and_latency_metrics(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    sql_store = KnowledgeSqlCatalogStore(create_engine("sqlite+pysqlite:///:memory:", future=True))
    catalog = KnowledgeCatalogStore(
        runtime_root=runtime_root,
        registry=KnowledgeRegistry(root=runtime_root),
        sql_store=sql_store,
    )
    catalog.upsert_source(
        KnowledgeSourceUpsertRequest(
            source_id="golden-query-source",
            title="Golden query source",
            body="# Evidence policy\n\nKnowledge context must remain separate from current target observation evidence.",
            status="active",
        )
    )
    source, chunks = catalog.registry.find_source("golden-query-source")
    request = KnowledgeRetrievalEvaluationRequest.model_validate(
        {
            "dataset_id": "rag-golden-smoke-v1",
            "k_values": [1, 3],
            "cases": [
                {
                    "query_id": "knowledge-vs-observation",
                    "query": {"query": "separate knowledge from observation evidence", "max_results": 3},
                    "relevant_chunks": [
                        {
                            "source_id": source.source_id,
                            "version": source.version,
                            "chunk_id": chunks[0].chunk_id,
                        }
                    ],
                }
            ],
        }
    )

    record = evaluate_knowledge_retrieval(request, search=catalog.search)
    sql_store.save_retrieval_evaluation(record)
    persisted = sql_store.list_retrieval_evaluations()

    assert record.recall_at_k["1"] == pytest.approx(1.0)
    assert record.ndcg_at_k["1"] == pytest.approx(1.0)
    assert record.mrr == pytest.approx(1.0)
    assert record.citation_correctness == pytest.approx(1.0)
    assert record.average_context_tokens > 0
    assert record.latency_ms["p95"] >= record.latency_ms["p50"]
    assert persisted[0].evaluation_id == record.evaluation_id


def test_durable_ingestion_recovery_resumes_a_queued_job_after_restart(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    engine = create_engine(f"sqlite+pysqlite:///{(tmp_path / 'knowledge.sqlite3').as_posix()}", future=True)
    sql_store = KnowledgeSqlCatalogStore(engine)
    catalog = KnowledgeCatalogStore(
        runtime_root=runtime_root,
        registry=KnowledgeRegistry(root=runtime_root),
        sql_store=sql_store,
    )
    object_store = LocalContentAddressedObjectStore(tmp_path / "objects")
    document_store = KnowledgeDocumentSqlStore(engine)
    raw = b"# Recovered ingestion\n\nA queued job resumes from durable SQL state after restart."
    object_ref = object_store.put_bytes(raw, content_type="text/markdown", namespace="raw")
    version, job = document_store.create_version(
        document_id="durable-recovery",
        source_id="durable-recovery",
        title="Durable recovery",
        original_filename="recovery.md",
        content_type="text/markdown",
        object_ref=object_ref,
        source_type=KnowledgeSourceType.IMPORTED_FILE,
        trust_level=KnowledgeTrustLevel.OPERATOR_REVIEWED,
        tags=("recovery",),
        actor_id="operator",
        metadata={"summary": "Durable ingestion recovery test."},
    )
    assert job.status.value == "queued"
    assert version.status.value == "uploaded"

    restarted_service = KnowledgeDocumentIngestionService(
        object_store=object_store,
        document_store=KnowledgeDocumentSqlStore(engine),
        catalog_store=catalog,
    )
    recovered = restarted_service.recover_pending_jobs()
    detail = restarted_service.detail("durable-recovery")
    search = catalog.search(KnowledgeQuery(query="durable SQL state restart", max_results=3))

    assert len(recovered) == 1
    assert detail.document.active_version == 1
    assert detail.versions[0].status.value == "active"
    assert recovered[0].job.metadata["retry"] is True
    assert search.hits


class _RewriteRunnable:
    def invoke(self, input: dict[str, Any]) -> KnowledgeQueryRewriteProposal:
        assert "10.20.30.40" in str(input["authorized_target_terms"])
        return KnowledgeQueryRewriteProposal(
            variants=(
                "nginx request smuggling validation 10.20.30.40",
                "nginx request smuggling validation drift.example",
                "HTTP request desynchronization prerequisites and remediation",
            ),
            reason="Cover the common alias and validation/remediation terminology.",
            confidence=0.91,
        )


def test_query_rewrite_preserves_original_and_filters_new_target_identifiers() -> None:
    original = KnowledgeQuery(
        query="nginx request smuggling guidance",
        authorized_target_terms=("10.20.30.40",),
        rewrite_mode="always",
    )

    rewritten = rewrite_knowledge_query(
        original,
        runnable=_RewriteRunnable(),
        model_name="recorded-knowledge-role",
        authorized_target_terms=original.authorized_target_terms,
    )

    assert rewritten.query == original.query
    assert rewritten.query_variants == (
        "nginx request smuggling validation 10.20.30.40",
        "HTTP request desynchronization prerequisites and remediation",
    )
    assert rewritten.rewrite_model == "recorded-knowledge-role"
    assert rewritten.rewrite_prompt_version
    assert rewritten.rewrite_confidence == pytest.approx(0.91)


def test_knowledge_maintenance_daemon_recovers_jobs_on_fast_cadence() -> None:
    from netsec_knowledge_service.refresh import (
        KnowledgeMaintenanceDaemon,
        KnowledgeRefreshSummary,
    )

    class _Ingestion:
        def __init__(self, calls: list[str]) -> None:
            self.calls = calls
            self.recovery_count = 0

        def recover_pending_jobs(self) -> tuple[Any, ...]:
            self.calls.append("recover")
            self.recovery_count += 1
            return ()

    class _Service:
        def __init__(self) -> None:
            self.calls: list[str] = []
            self.ingestion = _Ingestion(self.calls)

        def refresh_due_urls(self) -> KnowledgeRefreshSummary:
            self.calls.append("refresh")
            return KnowledgeRefreshSummary()

        def scan_local_directory(self) -> KnowledgeRefreshSummary:
            self.calls.append("scan")
            return KnowledgeRefreshSummary()

    class _Wake:
        def __init__(self) -> None:
            self.waits = 0

        def wait(self, timeout: float) -> bool:
            assert timeout == 5.0
            self.waits += 1
            return False

        def clear(self) -> None:
            return None

    class _Stop:
        def is_set(self) -> bool:
            return wake.waits >= 2

    service = _Service()
    wake = _Wake()
    daemon = KnowledgeMaintenanceDaemon(
        service,  # type: ignore[arg-type]
        interval_seconds=5.0,
        clock=lambda: 10.0,
    )
    daemon._wake = wake  # type: ignore[assignment]
    daemon._stop = _Stop()  # type: ignore[assignment]
    daemon._run()
    assert service.ingestion.recovery_count >= 2
    assert service.calls.index("recover") < service.calls.index("refresh")


def test_query_embedding_cache_reuses_identical_queries() -> None:
    from netsec_knowledge_service.sql_store import (
        _QUERY_EMBEDDING_CACHE,
        _query_embedding_or_none,
    )

    class _CountingProvider:
        def __init__(self) -> None:
            self.calls = 0

        def embed_texts(self, texts: Any) -> tuple[tuple[float, ...], ...]:
            self.calls += 1
            return tuple((1.0, 2.0, 3.0) for _ in texts)

    provider = _CountingProvider()
    query = KnowledgeQuery(query="nginx request smuggling", max_results=3)
    first = _query_embedding_or_none(query, provider, timeout_seconds=5)
    second = _query_embedding_or_none(query, provider, timeout_seconds=5)
    assert first == (1.0, 2.0, 3.0)
    assert second == first
    assert provider.calls == 1
    other = _query_embedding_or_none(
        KnowledgeQuery(query="apache httpd", max_results=3),
        provider,
        timeout_seconds=5,
    )
    assert other == (1.0, 2.0, 3.0)
    assert provider.calls == 2
    _QUERY_EMBEDDING_CACHE.clear()


def test_query_embedding_circuit_breaker_skips_slow_backend() -> None:
    import time

    from netsec_knowledge_service.sql_store import (
        _EMBEDDING_DEGRADED_LOCK,
        _EMBEDDING_DEGRADED_UNTIL,
        _QUERY_EMBEDDING_CACHE,
        _query_embedding_or_none,
    )

    class _SlowProvider:
        def __init__(self) -> None:
            self.calls = 0

        def embed_texts(self, texts: Any) -> tuple[tuple[float, ...], ...]:
            self.calls += 1
            time.sleep(1.0)
            return tuple((1.0, 2.0, 3.0) for _ in texts)

    with _EMBEDDING_DEGRADED_LOCK:
        _EMBEDDING_DEGRADED_UNTIL.clear()
    provider = _SlowProvider()
    query = KnowledgeQuery(query="slow embedding backend", max_results=3)
    first = _query_embedding_or_none(query, provider, timeout_seconds=0.1)
    assert first is None
    assert provider.calls == 1
    second = _query_embedding_or_none(query, provider, timeout_seconds=0.1)
    assert second is None
    assert provider.calls == 1
    with _EMBEDDING_DEGRADED_LOCK:
        _EMBEDDING_DEGRADED_UNTIL.clear()
    _QUERY_EMBEDDING_CACHE.clear()


def test_catalog_query_rewrite_trace_is_visible_in_hybrid_retrieval(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    registry = KnowledgeRegistry(root=runtime_root)
    catalog = KnowledgeCatalogStore(
        runtime_root=runtime_root,
        registry=registry,
        sql_store=KnowledgeSqlCatalogStore(create_engine("sqlite+pysqlite:///:memory:", future=True)),
        query_rewriter=_RewriteRunnable(),  # type: ignore[arg-type]
        query_rewrite_model="recorded-knowledge-role",
    )
    catalog.upsert_source(
        KnowledgeSourceUpsertRequest(
            source_id="rewrite-trace",
            title="Rewrite trace",
            body="# HTTP request desynchronization\n\nReview prerequisites and remediation before validation.",
            status="active",
        )
    )

    response = catalog.search(
        KnowledgeQuery(
            query="nginx request smuggling guidance",
            authorized_target_terms=("10.20.30.40",),
            rewrite_mode="always",
            max_results=3,
        )
    )

    assert response.hits
    assert response.query.query_variants
    assert response.retrieval.query_rewrite["variant_count"] == 2
    assert response.retrieval.query_rewrite["model"] == "recorded-knowledge-role"
    assert "query_rewrite_applied" in response.retrieval.notes


def test_recoverable_jobs_skips_recent_running_and_exhausted_attempts(tmp_path: Path) -> None:
    from datetime import datetime, timedelta, timezone

    from sqlalchemy import create_engine, update

    from netsec_knowledge_service.document_store import (
        MAX_RECOVERABLE_JOB_ATTEMPTS,
        RECOVERABLE_RUNNING_STALE_SECONDS,
        KnowledgeDocumentSqlStore,
    )
    from netsec_knowledge_service.object_store import KnowledgeObjectRef
    from netsec_knowledge_service.sql_schema import knowledge_ingestion_jobs

    engine = create_engine(f"sqlite+pysqlite:///{(tmp_path / 'jobs.sqlite3').as_posix()}", future=True)
    store = KnowledgeDocumentSqlStore(engine)

    def add_job(document_id: str) -> str:
        _version, job = store.create_version(
            document_id=document_id,
            source_id=document_id,
            title=document_id,
            original_filename=f"{document_id}.md",
            content_type="text/markdown",
            object_ref=KnowledgeObjectRef(
                uri=f"raw://{document_id}",
                sha256="0" * 64,
                byte_size=10,
                content_type="text/markdown",
            ),
            source_type=KnowledgeSourceType.IMPORTED_FILE,
            trust_level=KnowledgeTrustLevel.OPERATOR_REVIEWED,
            tags=(),
            actor_id="test",
        )
        return job.job_id

    queued_id = add_job("queued-doc")
    recent_id = add_job("recent-doc")
    stale_id = add_job("stale-doc")
    exhausted_id = add_job("exhausted-doc")
    now = datetime.now(timezone.utc)

    with engine.begin() as conn:
        conn.execute(
            update(knowledge_ingestion_jobs)
            .where(knowledge_ingestion_jobs.c.job_id.in_([recent_id, stale_id, exhausted_id]))
            .values(status="running")
        )
        conn.execute(
            update(knowledge_ingestion_jobs)
            .where(knowledge_ingestion_jobs.c.job_id == recent_id)
            .values(updated_at=now)
        )
        conn.execute(
            update(knowledge_ingestion_jobs)
            .where(knowledge_ingestion_jobs.c.job_id == stale_id)
            .values(updated_at=now - timedelta(seconds=RECOVERABLE_RUNNING_STALE_SECONDS + 60))
        )
        conn.execute(
            update(knowledge_ingestion_jobs)
            .where(knowledge_ingestion_jobs.c.job_id == exhausted_id)
            .values(
                updated_at=now - timedelta(seconds=RECOVERABLE_RUNNING_STALE_SECONDS + 60),
                attempts=MAX_RECOVERABLE_JOB_ATTEMPTS,
            )
        )

    recovered_ids = {job.job_id for job in store.recoverable_jobs(limit=10)}

    assert queued_id in recovered_ids
    assert stale_id in recovered_ids
    assert recent_id not in recovered_ids
    assert exhausted_id not in recovered_ids
