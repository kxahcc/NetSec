from __future__ import annotations

import sys
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))

from netsec_knowledge_service import (  # noqa: E402
    EnsembleKnowledgeRetriever,
    KnowledgeBaseRetriever,
    KnowledgeRerankCompressor,
    KnowledgeChunk,
    KnowledgeCitation,
    KnowledgeCatalogStore,
    KnowledgeQuery,
    KnowledgeRetrievalTrace,
    KnowledgeSearchHit,
    KnowledgeSearchResponse,
    KnowledgeSource,
    KnowledgeStatus,
    KnowledgeTrustLevel,
    build_knowledge_rag_graph,
    build_knowledge_rag_retriever,
    knowledge_document_from_hit,
)


def _sha(value: str) -> str:
    return value.ljust(64, "0")[:64]


def _source(source_id: str) -> KnowledgeSource:
    return KnowledgeSource(
        source_id=source_id,
        title=source_id.replace("-", " ").title(),
        source_type="builtin",
        status=KnowledgeStatus.ACTIVE,
        trust_level=KnowledgeTrustLevel.BUILTIN_REVIEWED,
        version="0.1.0",
        content_sha256=_sha(source_id),
    )


def _hit(source_id: str, chunk_id: str, text: str, score: int = 1) -> KnowledgeSearchHit:
    source = _source(source_id)
    chunk = KnowledgeChunk(
        chunk_id=chunk_id,
        source_id=source_id,
        ordinal=0,
        title=text[:20],
        text=text,
        text_sha256=_sha(text),
    )
    citation = KnowledgeCitation(
        source_id=source_id,
        chunk_id=chunk_id,
        title=chunk.title,
        version=source.version,
        content_sha256=source.content_sha256,
        text_sha256=chunk.text_sha256,
        trust_level=source.trust_level,
        ttl_state="not_applicable",
        usage_policy="reviewed knowledge may guide reasoning",
    )
    return KnowledgeSearchHit(source=source, chunk=chunk, score=score, citation=citation)


def _response(query: KnowledgeQuery, hits: tuple[KnowledgeSearchHit, ...]) -> KnowledgeSearchResponse:
    return KnowledgeSearchResponse(query=query, hits=hits, retrieval=KnowledgeRetrievalTrace())


def test_knowledge_base_retriever_preserves_citation_metadata() -> None:
    def search(query: KnowledgeQuery) -> KnowledgeSearchResponse:
        return _response(query, (_hit("web-intel", "chunk-1", "approved evidence and target-bound findings"),))

    documents = KnowledgeBaseRetriever(search=search, k=4).invoke("approved evidence")

    assert len(documents) == 1
    assert documents[0].page_content == "approved evidence and target-bound findings"
    assert documents[0].metadata["source_id"] == "web-intel"
    assert documents[0].metadata["chunk_id"] == "chunk-1"
    assert documents[0].metadata["citation"]["trust_level"] == "builtin_reviewed"
    assert documents[0].metadata["evidence_eligible"] is False


def test_knowledge_document_from_hit_is_stable() -> None:
    document = knowledge_document_from_hit(_hit("owasp", "chunk-7", "sql injection"))
    assert document.metadata["citation"]["source_id"] == "owasp"
    assert document.metadata["citation"]["chunk_id"] == "chunk-7"


def test_rerank_compressor_orders_and_bounds_documents() -> None:
    class FakeReranker:
        name = "fake"

        def rerank(self, query: str, documents: list[str]) -> tuple[float | None, ...]:
            return (0.9, 0.2, None)

    hits = (
        _hit("aa", "a-1", "first", score=1),
        _hit("bb", "b-1", "second", score=1),
        _hit("cc", "c-1", "third", score=1),
    )
    documents = [knowledge_document_from_hit(hit) for hit in hits]
    compressed = KnowledgeRerankCompressor(reranker=FakeReranker(), top_n=2).compress_documents(documents, "query")

    assert [document.metadata["source_id"] for document in compressed] == ["aa", "bb"]


def test_ensemble_retriever_uses_rrf_without_duplicate_documents() -> None:
    def search_a(query: KnowledgeQuery) -> KnowledgeSearchResponse:
        return _response(query, (_hit("aa", "a-1", "shared chunk", score=1), _hit("bb", "b-1", "only b", score=1)))

    def search_b(query: KnowledgeQuery) -> KnowledgeSearchResponse:
        return _response(query, (_hit("aa", "a-1", "shared chunk", score=1), _hit("cc", "c-1", "only c", score=1)))

    retriever = EnsembleKnowledgeRetriever(
        retrievers=(
            KnowledgeBaseRetriever(search=search_a, k=4),
            KnowledgeBaseRetriever(search=search_b, k=4),
        ),
        top_n=3,
    )
    documents = retriever.invoke("query")
    ids = [(doc.metadata["source_id"], doc.metadata["chunk_id"]) for doc in documents]

    assert ("aa", "a-1") in ids
    assert ids == sorted(set(ids), key=lambda key: -1) or len(ids) == len(set(ids))
    assert len(documents) <= 3


def test_build_knowledge_rag_retriever_returns_base_when_no_reranker() -> None:
    def search(query: KnowledgeQuery) -> KnowledgeSearchResponse:
        return _response(query, (_hit("xx", "x-1", "body"),))

    retriever = build_knowledge_rag_retriever(search=search)
    assert isinstance(retriever, KnowledgeBaseRetriever)
    assert retriever.invoke("query")


def test_knowledge_rag_graph_retrieves_documents() -> None:
    def search(query: KnowledgeQuery) -> KnowledgeSearchResponse:
        return _response(query, (_hit("web-intel", "chunk-1", "approved evidence"),))

    graph = build_knowledge_rag_graph(retriever=KnowledgeBaseRetriever(search=search, k=4))
    state = graph.invoke({"query": "approved evidence"})

    assert state["documents"]
    assert state["documents"][0].metadata["source_id"] == "web-intel"


def test_golden_query_sql_injection_retrieves_cwe_top25() -> None:
    catalog = KnowledgeCatalogStore()
    response = catalog.search_with_rag(KnowledgeQuery(query="SQL Injection", max_results=5))

    assert any(hit.source.source_id == "cwe.top25.2023" for hit in response.hits)
