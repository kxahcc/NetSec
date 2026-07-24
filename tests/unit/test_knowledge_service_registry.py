from __future__ import annotations

import importlib
import shutil
import sys
from pathlib import Path
from collections.abc import Iterator
from contextlib import contextmanager
from uuid import uuid4

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))

from netsec_knowledge_service import (  # noqa: E402
    HashEmbeddingProvider,
    HybridKnowledgeRetrievalBackend,
    KNOWLEDGE_SQL_SCHEMA_VERSION,
    KnowledgeEmbeddingConfig,
    KnowledgeQuery,
    KnowledgeRegistry,
    KnowledgeSourceDiffRequest,
    KnowledgeSourceRollbackRequest,
    KnowledgeStatus,
    KnowledgeSourceType,
    LexicalKnowledgeRetrievalBackend,
    batched_embeddings,
    cosine_similarity,
    embedding_provider_from_config,
    initialize_knowledge_schema,
    knowledge_schema_status,
    pgvector_embedding_column_sql,
)
from netsec_knowledge_service import KnowledgeCatalogStore, KnowledgeSourceStatusUpdateRequest, KnowledgeSourceUpsertRequest, KnowledgeTrustLevel  # noqa: E402
from netsec_knowledge_service import KnowledgeSqlCatalogStore  # noqa: E402
from sqlalchemy import create_engine, inspect  # noqa: E402


def write_knowledge_file(path: Path, *, source_id: str, source_type: str, trust_level: str, title: str, summary: str, body: str) -> Path:
    path.write_text(
        f"""---
schema_version: v2.knowledge/1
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
