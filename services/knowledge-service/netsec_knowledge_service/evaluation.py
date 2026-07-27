from __future__ import annotations

import math
from statistics import mean
from time import perf_counter
from typing import Callable
from uuid import uuid4

from .models import (
    KnowledgeGoldenQueryCase,
    KnowledgeRelevantChunkRef,
    KnowledgeRetrievalCaseResult,
    KnowledgeRetrievalEvaluationRecord,
    KnowledgeRetrievalEvaluationRequest,
    KnowledgeSearchResponse,
    utc_now,
)


KnowledgeSearchCallable = Callable[[object], KnowledgeSearchResponse]


def evaluate_knowledge_retrieval(
    request: KnowledgeRetrievalEvaluationRequest,
    *,
    search: KnowledgeSearchCallable,
) -> KnowledgeRetrievalEvaluationRecord:
    """Run deterministic IR metrics over the same production retrieval entrypoint used by Agents."""

    max_k = max(request.k_values)
    case_rows: list[KnowledgeRetrievalCaseResult] = []
    recalls = {k: [] for k in request.k_values}
    ndcgs = {k: [] for k in request.k_values}
    reciprocal_ranks: list[float] = []
    citation_scores: list[float] = []
    context_tokens: list[int] = []
    latencies: list[float] = []
    for case in request.cases:
        started = perf_counter()
        response = search(case.query.model_copy(update={"max_results": max_k}))
        latency_ms = (perf_counter() - started) * 1000.0
        ranked = tuple(response.hits[:max_k])
        relevant = {_ref_key(item) for item in case.relevant_chunks}
        ranked_keys = tuple(
            (hit.source.source_id, hit.source.version, hit.chunk.chunk_id)
            for hit in ranked
        )
        binary_relevance = tuple(1 if _matches_relevant(key, relevant) else 0 for key in ranked_keys)
        for k in request.k_values:
            recalls[k].append(sum(binary_relevance[:k]) / max(1, len(relevant)))
            ndcgs[k].append(_ndcg(binary_relevance[:k], relevant_count=len(relevant), k=k))
        first_relevant = next((index for index, value in enumerate(binary_relevance, start=1) if value), None)
        reciprocal_rank = 1.0 / first_relevant if first_relevant else 0.0
        citation_correctness = mean([_citation_correct(hit) for hit in ranked]) if ranked else 1.0
        estimated_context_tokens = sum(
            _estimated_tokens(hit.chunk.text)
            + sum(_estimated_tokens(context.chunk.text) for context in hit.context_chunks)
            for hit in ranked
        )
        retrieved_refs = tuple(
            KnowledgeRelevantChunkRef(
                source_id=hit.source.source_id,
                version=hit.source.version,
                chunk_id=hit.chunk.chunk_id,
            )
            for hit in ranked
        )
        relevant_retrieved = sum(binary_relevance)
        case_rows.append(
            KnowledgeRetrievalCaseResult(
                query_id=case.query_id,
                retrieved_chunks=retrieved_refs,
                relevant_retrieved=relevant_retrieved,
                reciprocal_rank=reciprocal_rank,
                citation_correctness=citation_correctness,
                context_tokens=estimated_context_tokens,
                latency_ms=latency_ms,
            )
        )
        reciprocal_ranks.append(reciprocal_rank)
        citation_scores.append(citation_correctness)
        context_tokens.append(estimated_context_tokens)
        latencies.append(latency_ms)
    return KnowledgeRetrievalEvaluationRecord(
        evaluation_id=f"knowledge-eval-{uuid4().hex}",
        dataset_id=request.dataset_id,
        query_count=len(request.cases),
        k_values=request.k_values,
        recall_at_k={str(k): mean(values) for k, values in recalls.items()},
        ndcg_at_k={str(k): mean(values) for k, values in ndcgs.items()},
        mrr=mean(reciprocal_ranks),
        citation_correctness=mean(citation_scores),
        average_context_tokens=mean(context_tokens),
        latency_ms={"p50": _percentile(latencies, 0.50), "p95": _percentile(latencies, 0.95)},
        cases=tuple(case_rows),
        metadata={"metric_version": "netsec-knowledge-evaluation/1", "max_k": max_k},
        created_at=utc_now(),
    )


def _ref_key(item: KnowledgeRelevantChunkRef) -> tuple[str, str | None, str]:
    return item.source_id, item.version, item.chunk_id


def _matches_relevant(key: tuple[str, str, str], relevant: set[tuple[str, str | None, str]]) -> bool:
    source_id, version, chunk_id = key
    return (source_id, version, chunk_id) in relevant or (source_id, None, chunk_id) in relevant


def _citation_correct(hit: object) -> float:
    source = getattr(hit, "source")
    chunk = getattr(hit, "chunk")
    citation = getattr(hit, "citation")
    return float(
        citation.source_id == source.source_id
        and citation.version == source.version
        and citation.chunk_id == chunk.chunk_id
        and citation.content_sha256 == source.content_sha256
        and citation.text_sha256 == chunk.text_sha256
    )


def _ndcg(binary_relevance: tuple[int, ...], *, relevant_count: int, k: int) -> float:
    dcg = sum(value / math.log2(index + 1) for index, value in enumerate(binary_relevance, start=1))
    ideal_count = min(max(0, relevant_count), k)
    ideal = sum(1.0 / math.log2(index + 1) for index in range(1, ideal_count + 1))
    return dcg / ideal if ideal else 0.0


def _estimated_tokens(value: str) -> int:
    if not value:
        return 0
    ascii_chars = sum(ord(char) < 128 for char in value)
    return max(1, (ascii_chars + 3) // 4 + len(value) - ascii_chars)


def _percentile(values: list[float], percentile: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    position = (len(ordered) - 1) * percentile
    lower = int(math.floor(position))
    upper = int(math.ceil(position))
    if lower == upper:
        return ordered[lower]
    weight = position - lower
    return ordered[lower] * (1.0 - weight) + ordered[upper] * weight
