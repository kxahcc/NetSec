from __future__ import annotations

from typing import Any, TypedDict
from uuid import uuid4

from langchain_core.documents import BaseDocumentCompressor, Document
from langchain_core.retrievers import BaseRetriever
from langgraph.graph import END, START, StateGraph


class KnowledgeRagState(TypedDict, total=False):
    run_id: str
    query: str
    documents: list[Document]
    notes: list[str]


def build_knowledge_rag_graph(
    *,
    retriever: BaseRetriever,
    compressor: BaseDocumentCompressor | None = None,
    query_rewriter: Any = None,
):
    """Build a small LangGraph RAG subgraph.

    The graph is intentionally narrow: rewrite (optional) -> retrieve ->
    rerank/compress -> cited documents. Storage, citation, trust, TTL and
    answer generation remain outside this subgraph; the graph only owns
    retrieval orchestration.
    """

    builder = StateGraph(KnowledgeRagState)

    def rewrite_query(state: KnowledgeRagState) -> dict[str, Any]:
        run_id = str(state.get("run_id") or uuid4().hex)
        query = str(state.get("query") or "")
        notes = list(state.get("notes") or ())
        if query_rewriter is not None and query:
            try:
                query = str(query_rewriter(query))
                notes.append("rag_query_rewritten")
            except Exception as exc:  # noqa: BLE001 - optional rewrite must degrade.
                notes.append(f"rag_query_rewrite_failed:{type(exc).__name__}")
        return {"run_id": run_id, "query": query, "notes": notes}

    def retrieve(state: KnowledgeRagState) -> dict[str, Any]:
        documents = list(retriever.invoke(str(state.get("query") or "")))
        return {"documents": documents}

    def rerank(state: KnowledgeRagState) -> dict[str, Any]:
        documents = list(state.get("documents") or ())
        if compressor is not None and documents:
            documents = list(compressor.compress_documents(documents, str(state.get("query") or "")))
        return {"documents": documents}

    builder.add_node("rewrite_query", rewrite_query)
    builder.add_node("retrieve", retrieve)
    builder.add_node("rerank", rerank)
    builder.add_edge(START, "rewrite_query")
    builder.add_edge("rewrite_query", "retrieve")
    builder.add_edge("retrieve", "rerank")
    builder.add_edge("rerank", END)
    return builder.compile()
