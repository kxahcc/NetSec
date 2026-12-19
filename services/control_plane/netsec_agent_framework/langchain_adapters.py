from __future__ import annotations

from collections.abc import Callable
from typing import Any


class AgentFrameworkDependencyError(RuntimeError):
    """Raised when LangChain adapters are requested before dependencies are installed."""


KnowledgeSearchCaller = Callable[[str, dict[str, Any]], list[dict[str, Any]]]


def build_prompt_template(template: str, *, input_variables: list[str] | None = None) -> Any:
    try:
        from langchain_core.prompts import PromptTemplate
    except ImportError as exc:  # pragma: no cover - exercised when optional deps absent
        raise AgentFrameworkDependencyError(
            "LangChain Core is not installed. Install requirements.txt before enabling PromptTemplate adapters."
        ) from exc
    return PromptTemplate.from_template(template) if input_variables is None else PromptTemplate(
        template=template,
        input_variables=input_variables,
    )


def build_knowledge_search_runnable(search: KnowledgeSearchCaller) -> Any:
    """Wrap Knowledge Gateway search as a LangChain Runnable returning cited Documents."""

    try:
        from langchain_core.documents import Document
        from langchain_core.runnables import RunnableLambda
    except ImportError as exc:  # pragma: no cover - exercised when optional deps absent
        raise AgentFrameworkDependencyError(
            "LangChain Core is not installed. Install requirements.txt before enabling Knowledge Runnable adapters."
        ) from exc

    def run(payload: str | dict[str, Any]) -> list[Any]:
        if isinstance(payload, str):
            query = payload
            filters: dict[str, Any] = {}
        else:
            query = str(payload.get("query") or "")
            filters = dict(payload.get("filters") or {})
        hits = search(query, filters)
        documents = []
        for hit in hits:
            citation = hit.get("citation") if isinstance(hit.get("citation"), dict) else {}
            chunk = hit.get("chunk") if isinstance(hit.get("chunk"), dict) else {}
            source = hit.get("source") if isinstance(hit.get("source"), dict) else {}
            documents.append(
                Document(
                    page_content=str(chunk.get("text") or hit.get("text") or ""),
                    metadata={
                        "source_id": str(source.get("source_id") or hit.get("source_id") or ""),
                        "chunk_id": str(chunk.get("chunk_id") or hit.get("chunk_id") or ""),
                        "citation": citation,
                        "trust_level": str(citation.get("trust_level") or source.get("trust_level") or ""),
                        "ttl_state": str(citation.get("ttl_state") or ""),
                        "usage_policy": str(citation.get("usage_policy") or ""),
                        "information_source": "knowledge",
                        "evidence_eligible": False,
                    },
                )
            )
        return documents

    return RunnableLambda(run)
