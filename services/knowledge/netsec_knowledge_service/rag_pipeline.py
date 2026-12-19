from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

from langchain_core.documents import BaseDocumentCompressor, Document
from langchain_core.retrievers import BaseRetriever

from .models import KnowledgeQuery, KnowledgeSearchHit, KnowledgeSearchResponse
from .reranking import KnowledgeReranker


KnowledgeSearchCallable = Callable[[KnowledgeQuery], KnowledgeSearchResponse]


def knowledge_document_from_hit(hit: KnowledgeSearchHit) -> Document:
    """Convert a NetSec knowledge hit to a LangChain Document without losing citations.

    The original ``KnowledgeCitation`` is kept in metadata so any later answer
    generator can still emit source_id/chunk_id/version/trust/TTL exactly as
    the NetSec Web console expects.
    """

    citation = hit.citation.model_dump(mode="json")
    return Document(
        page_content=hit.chunk.text,
        metadata={
            "source_id": hit.source.source_id,
            "version": hit.source.version,
            "chunk_id": hit.chunk.chunk_id,
            "title": hit.chunk.title,
            "source_title": hit.source.title,
            "source_summary": hit.source.summary,
            "source_tags": list(hit.source.tags),
            "source_type": hit.source.source_type.value,
            "applies_to": hit.source.applies_to.model_dump(mode="json"),
            "trust_level": hit.source.trust_level.value,
            "ttl_state": hit.citation.ttl_state,
            "usage_policy": hit.citation.usage_policy,
            "score": hit.score,
            "reasons": list(hit.reasons),
            "citation": citation,
            "information_source": "knowledge",
            "evidence_eligible": False,
        },
    )


def _document_key(document: Document) -> tuple[str, str, str]:
    metadata = document.metadata or {}
    return (
        str(metadata.get("source_id") or ""),
        str(metadata.get("version") or ""),
        str(metadata.get("chunk_id") or ""),
    )


class KnowledgeBaseRetriever(BaseRetriever):
    """LangChain retriever over the authoritative NetSec knowledge search.

    This intentionally does not replace the NetSec SQL/pgvector/OpenSearch/Neo4j
    backends. It only adapts ``KnowledgeCatalogStore.search`` into the standard
    LangChain retrieval contract so RAG composition can stay mature.
    """

    search: Any
    k: int = 8

    def _get_relevant_documents(
        self,
        query: str,
        *,
        run_manager: Any = None,
    ) -> list[Document]:
        del run_manager
        response = self.search(KnowledgeQuery(query=query, max_results=max(1, self.k)))
        return [knowledge_document_from_hit(hit) for hit in response.hits[: max(1, self.k)]]


class KnowledgeRerankCompressor(BaseDocumentCompressor):
    """LangChain document compressor backed by the existing NetSec reranker."""

    reranker: Any
    top_n: int = 8

    def compress_documents(
        self,
        documents: Sequence[Document],
        query: str,
        callbacks: Any = None,
    ) -> Sequence[Document]:
        del callbacks
        if not documents:
            return []
        scores = self.reranker.rerank(query, [document.page_content for document in documents])
        ranked = [
            (document, score)
            for document, score in zip(documents, scores)
            if score is not None
        ]
        ranked.sort(key=lambda item: item[1], reverse=True)
        return tuple(document for document, _ in ranked[: max(1, self.top_n)])


class EnsembleKnowledgeRetriever(BaseRetriever):
    """Deterministic reciprocal-rank fusion across LangChain retrievers.

    LangChain 1.x no longer ships ``EnsembleRetriever`` in ``langchain-core``;
    this small standard implementation keeps the same RRF semantics while
    preserving NetSec citation metadata.
    """

    retrievers: tuple[Any, ...]
    k: int = 60
    top_n: int = 8

    def _get_relevant_documents(
        self,
        query: str,
        *,
        run_manager: Any = None,
    ) -> list[Document]:
        del run_manager
        ranked: dict[tuple[str, str, str], list[Document]] = {}
        scores: dict[tuple[str, str, str], float] = {}
        for retriever in self.retrievers:
            documents = list(retriever.invoke(query))
            for rank, document in enumerate(documents, start=1):
                key = _document_key(document)
                ranked.setdefault(key, []).append(document)
                scores[key] = scores.get(key, 0.0) + 1.0 / (self.k + rank)
        ordered = sorted(scores.items(), key=lambda item: item[1], reverse=True)
        result: list[Document] = []
        for key, _ in ordered[: max(1, self.top_n)]:
            documents = ranked[key]
            if not documents:
                continue
            document = documents[0]
            document.metadata = {**(document.metadata or {}), "rrf_score": scores[key]}
            result.append(document)
        return result


def build_knowledge_rag_retriever(
    *,
    search: KnowledgeSearchCallable,
    reranker: KnowledgeReranker | None = None,
    top_n: int = 8,
) -> BaseRetriever:
    """Build the default single-lane LangChain knowledge retriever.

    When a reranker is configured, the base retriever over-fetches and the
    reranker compresses the candidate set to ``top_n``.
    """

    base = KnowledgeBaseRetriever(search=search, k=max(16, top_n * 2))
    if reranker is None:
        return base
    return KnowledgeRerankRetriever(
        retriever=base,
        compressor=KnowledgeRerankCompressor(reranker=reranker, top_n=top_n),
        top_n=top_n,
    )


class KnowledgeRerankRetriever(BaseRetriever):
    """Compose a LangChain retriever with the NetSec rerank compressor."""

    retriever: BaseRetriever
    compressor: BaseDocumentCompressor
    top_n: int = 8

    def _get_relevant_documents(
        self,
        query: str,
        *,
        run_manager: Any = None,
    ) -> list[Document]:
        del run_manager
        candidates = list(self.retriever.invoke(query))
        compressed = self.compressor.compress_documents(candidates, query)
        return list(compressed[: max(1, self.top_n)])
