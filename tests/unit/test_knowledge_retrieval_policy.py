from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import yaml
from sqlalchemy import create_engine


ROOT = Path(__file__).resolve().parents[2]
for relative in ("packages/contracts", "services/control_plane", "services/knowledge"):
    sys.path.insert(0, str(ROOT / relative))

from netsec_control_plane.knowledge_bootstrap import build_knowledge_services  # noqa: E402
from netsec_control_plane.system_config import (  # noqa: E402
    EmbeddingConfigDocument,
    KnowledgeRerankerConfig,
    KnowledgeRetrievalConfigDocument,
    LocalSystemConfigStore,
    SearchIndexConfigDocument,
    SystemConfigDocument,
    SystemConfigUpdate,
)
from netsec_knowledge_service import (  # noqa: E402
    HybridKnowledgeRetrievalBackend,
    KnowledgeQuery,
    KnowledgeRegistry,
    KnowledgeSqlCatalogStore,
    LexicalKnowledgeRetrievalBackend,
)
from tests.unit.runtime_v3_control_plane_support import (  # noqa: E402
    runtime_v3_client,
    runtime_v3_settings,
)


def _fake_system_store() -> SimpleNamespace:
    return SimpleNamespace(
        effective_environment=lambda: {},
        config_path=Path("runtime/config/system.json"),
        secret_path=Path("runtime/secrets/system.env"),
    )


def _write_knowledge(path: Path) -> Path:
    path.write_text(
        """---
schema_version: netsec.runtime_v3_knowledge/1
source_id: retrieval-policy-doc
title: Retrieval Policy Doc
source_type: builtin
status: active
trust_level: builtin_reviewed
summary: BM25 retrieval policy fixture.
tags:
  - security
applies_to:
  technologies:
    - generic-web
metadata:
  owner: test
---
# Retrieval Policy

Exact protocol marker sentinel-bm25-77 must remain reachable through local lexical retrieval.
""",
        encoding="utf-8",
    )
    return path


def test_bm25_backend_uses_lexical_channel_without_semantic_tfidf(tmp_path: Path) -> None:
    _write_knowledge(tmp_path / "retrieval.md")
    registry = KnowledgeRegistry(
        tmp_path,
        retrieval_backend=LexicalKnowledgeRetrievalBackend(
            graph_expansion=False,
        ),
    )
    response = registry.search(KnowledgeQuery(query="sentinel-bm25-77", max_results=5))

    assert response.hits
    assert response.retrieval.strategy == "bm25_rrf"
    assert "bm25" in response.retrieval.channels
    assert "semantic_tfidf" not in response.retrieval.channels
    assert response.retrieval.vector_backend == "unavailable"
    assert response.retrieval.reranker == "deterministic_metadata"


def test_hybrid_backend_exposes_semantic_channel(tmp_path: Path) -> None:
    _write_knowledge(tmp_path / "retrieval.md")
    registry = KnowledgeRegistry(
        tmp_path,
        retrieval_backend=HybridKnowledgeRetrievalBackend(
            graph_expansion=False,
        ),
    )
    response = registry.search(KnowledgeQuery(query="sentinel-bm25-77", max_results=5))

    assert response.hits
    assert response.retrieval.strategy == "hybrid_rrf"
    assert "bm25" in response.retrieval.channels
    assert "semantic_tfidf" in response.retrieval.channels


def test_sql_catalog_bm25_strategy_skips_semantic_and_graph_channels(
    tmp_path: Path,
) -> None:
    _write_knowledge(tmp_path / "retrieval.md")
    registry = KnowledgeRegistry(tmp_path)
    sql_store = KnowledgeSqlCatalogStore(
        create_engine("sqlite+pysqlite:///:memory:", future=True)
    )
    sql_store.sync_registry(registry)

    response = sql_store.search(
        KnowledgeQuery(query="sentinel-bm25-77", max_results=5),
        retrieval_strategy="bm25",
        graph_expansion_enabled=False,
    )

    assert response.hits
    assert response.retrieval.strategy == "bm25_rrf"
    assert "bm25" in response.retrieval.channels
    assert "semantic_tfidf" not in response.retrieval.channels
    assert response.retrieval.vector_backend == "unavailable"
    assert response.retrieval.graph_enabled is False


def test_control_plane_defaults_use_local_bm25_without_models() -> None:
    payload = yaml.safe_load(
        (ROOT / "configs" / "runtime-v3" / "control-plane.yaml").read_text(
            encoding="utf-8"
        )
    )
    defaults = payload["system_defaults"]
    assert defaults["retrieval"] == {
        "strategy": "bm25",
        "graph_expansion_enabled": True,
    }
    assert defaults["embedding"]["provider"] == "disabled"
    assert defaults["reranker"]["provider"] == "disabled"
    assert defaults["search_index"]["provider"] == "disabled"
    assert defaults["knowledge_graph"]["provider"] == "sql"
    document = SystemConfigDocument()
    assert document.retrieval.strategy == "bm25"
    assert document.retrieval.graph_expansion_enabled is True


def test_retrieval_policy_update_persists_and_requires_restart(tmp_path: Path) -> None:
    store = LocalSystemConfigStore(
        config_path=tmp_path / "config" / "system.json",
        secret_path=tmp_path / "secrets" / "system.env",
        defaults_path=ROOT / "configs" / "runtime-v3" / "control-plane.yaml",
        environ={},
    )
    current = store.get_document()
    updated = store.update(
        SystemConfigUpdate(
            database=current.database,
            embedding=current.embedding,
            retrieval=KnowledgeRetrievalConfigDocument(
                strategy="hybrid",
                graph_expansion_enabled=False,
            ),
            actor_id="operator",
        )
    )

    assert updated.retrieval.strategy == "hybrid"
    assert updated.retrieval.graph_expansion_enabled is False
    reloaded = store.get_document()
    assert reloaded.retrieval.strategy == "hybrid"
    assert store.safe_status()["retrieval"] == {
        "strategy": "hybrid",
        "graph_expansion_enabled": False,
    }


def test_bm25_bootstrap_skips_embedding_reranker_index_and_model_planners() -> None:
    settings = runtime_v3_settings(
        Path("unused"),
        knowledge_retrieval=KnowledgeRetrievalConfigDocument(
            strategy="bm25",
            graph_expansion_enabled=True,
        ),
        knowledge_embedding=EmbeddingConfigDocument(provider="ollama").to_runtime_config(),
        knowledge_reranker=KnowledgeRerankerConfig(provider="tei"),
        knowledge_search_index=SearchIndexConfigDocument(provider="opensearch"),
    )
    knowledge = build_knowledge_services(
        active_settings=settings,
        active_system_config_store=_fake_system_store(),  # type: ignore[arg-type]
        active_model_config_store=SimpleNamespace(  # type: ignore[arg-type]
            effective_environment=lambda: {},
            get_status=lambda: (_ for _ in ()).throw(
                AssertionError("BM25 must not read model configuration")
            ),
        ),
    )

    assert knowledge.embedding_provider is None
    assert knowledge.reranker is None
    assert knowledge.search_index is None
    assert knowledge.query_rewriter is None
    assert knowledge.graph_extractor is None
    assert knowledge.catalog_store.retrieval_strategy == "bm25"
    assert knowledge.catalog_store.graph_expansion_enabled is True


def test_hybrid_bootstrap_uses_hybrid_retrieval_strategy() -> None:
    settings = runtime_v3_settings(
        Path("unused"),
        knowledge_retrieval=KnowledgeRetrievalConfigDocument(
            strategy="hybrid",
            graph_expansion_enabled=False,
        ),
        knowledge_embedding=EmbeddingConfigDocument(provider="disabled").to_runtime_config(),
        knowledge_reranker=KnowledgeRerankerConfig(provider="disabled"),
        knowledge_search_index=SearchIndexConfigDocument(provider="disabled"),
    )
    knowledge = build_knowledge_services(
        active_settings=settings,
        active_system_config_store=_fake_system_store(),  # type: ignore[arg-type]
        active_model_config_store=SimpleNamespace(  # type: ignore[arg-type]
            effective_environment=lambda: {},
            get_status=lambda: SimpleNamespace(
                configured=False,
                resolved_backend="recorded_replay",
            ),
        ),
    )

    assert knowledge.catalog_store.retrieval_strategy == "hybrid"
    assert knowledge.catalog_store.graph_expansion_enabled is False


def test_runtime_config_exposes_bm25_policy_and_inactive_optional_lanes(
    tmp_path: Path,
) -> None:
    client = runtime_v3_client(tmp_path)
    try:
        payload = client.get("/runtime-config").json()
    finally:
        client.close()

    assert payload["saved"]["retrieval"] == {
        "strategy": "bm25",
        "graph_expansion_enabled": True,
    }
    assert payload["active"]["retrieval"] == {
        "strategy": "bm25",
        "graph_expansion_enabled": True,
        "semantic_enabled": False,
        "reranker_enabled": False,
        "external_search_enabled": False,
    }
    assert payload["active"]["embedding"]["enabled"] is False
    assert payload["active"]["reranker"]["enabled"] is False
    assert payload["active"]["search_index"]["enabled"] is False
