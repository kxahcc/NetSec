from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from agent.core.run_state import RunState

_KNOWLEDGE_SERVICE_ROOT = Path(__file__).resolve().parents[2] / "services" / "knowledge-service"
if str(_KNOWLEDGE_SERVICE_ROOT) not in sys.path:
    sys.path.insert(0, str(_KNOWLEDGE_SERVICE_ROOT))

from netsec_knowledge_service import (  # noqa: E402
    KnowledgeApplicability,
    KnowledgeChunk,
    KnowledgeQuery,
    KnowledgeRegistry,
    KnowledgeSearchHit,
    KnowledgeSource,
    KnowledgeSourceType,
    KnowledgeStatus,
    KnowledgeTrustLevel,
    default_knowledge_root,
    default_runtime_knowledge_root,
)

DEFAULT_KNOWLEDGE_ROOT = "knowledge"
DEFAULT_RUNTIME_KNOWLEDGE_ROOT = "runtime/knowledge-sources"


def search_knowledge(
    *,
    query: str = "",
    state: RunState | None = None,
    max_results: int = 5,
    include_untrusted: bool = False,
    include_expired: bool = False,
    registry: KnowledgeRegistry | None = None,
) -> list[dict[str, Any]]:
    active_registry = registry or KnowledgeRegistry()
    request = _build_query(
        query=query,
        state=state,
        max_results=max_results,
        include_untrusted=include_untrusted,
        include_expired=include_expired,
    )
    response = active_registry.search(request)
    return [_summarize_hit(hit) for hit in response.hits[:max_results]]


def load_knowledge_source(
    *,
    source_id: str,
    max_chars: int = 6000,
    registry: KnowledgeRegistry | None = None,
) -> dict[str, Any]:
    active_registry = registry or KnowledgeRegistry()
    source, chunks = active_registry.find_source(source_id, statuses=tuple(KnowledgeStatus))
    return {
        "kind": "agent_loaded_knowledge_v1",
        "source": _summarize_source(source),
        "chunks": [_summarize_chunk(chunk, source) for chunk in chunks[:12]],
        "guidance": _concat_chunk_text(chunks, max_chars=max_chars),
    }


def recommend_knowledge_for_state(
    state: RunState,
    *,
    max_results: int = 3,
    include_untrusted: bool = False,
    registry: KnowledgeRegistry | None = None,
) -> list[dict[str, Any]]:
    query = _state_query(state)
    return search_knowledge(
        query=query,
        state=state,
        max_results=max_results,
        include_untrusted=include_untrusted,
        registry=registry,
    )


def knowledge_registry_for_roots(
    *,
    runtime_root: str | Path | None = None,
    builtin_root: str | Path | None = None,
) -> KnowledgeRegistry:
    roots = []
    if runtime_root is not None:
        roots.append(Path(runtime_root))
    else:
        roots.append(default_runtime_knowledge_root())
    if builtin_root is not None:
        roots.append(Path(builtin_root))
    else:
        roots.append(default_knowledge_root())
    runtime = roots[0]
    extras = tuple(root for root in roots[1:] if root)
    return KnowledgeRegistry(root=runtime, extra_roots=extras)


def _build_query(
    *,
    query: str,
    state: RunState | None,
    max_results: int,
    include_untrusted: bool,
    include_expired: bool,
) -> KnowledgeQuery:
    technologies: set[str] = set()
    services: set[str] = set()
    vulnerability_families: set[str] = set()
    asset_types: set[str] = set()
    stages: set[str] = set()
    tags: set[str] = set()
    if state is not None:
        stages.add(str(state.phase).strip().lower())
        stages.add(str(state.intent.mode).strip().lower())
        for service in state.services:
            if service.state != "open":
                continue
            if service.service:
                services.add(str(service.service).strip().lower())
            if service.product:
                technologies.add(str(service.product).strip().lower())
            if service.version:
                technologies.add(str(service.version).strip().lower())
        for hypothesis in state.hypotheses[-6:]:
            if hypothesis.service:
                services.add(str(hypothesis.service).strip().lower())
            if hypothesis.cve:
                vulnerability_families.add(str(hypothesis.cve).strip().lower())
                tags.add(str(hypothesis.cve).strip().lower())
            if hypothesis.title:
                tags.add(str(hypothesis.title).strip().lower())
        if state.selected_target:
            tags.add(str(state.selected_target).strip().lower())
        for observation in state.observations[-4:]:
            tags.add(str(observation.tool_id).strip().lower())
    return KnowledgeQuery(
        query=query[:2000],
        technologies=tuple(sorted(technologies)),
        services=tuple(sorted(services)),
        vulnerability_families=tuple(sorted(vulnerability_families)),
        asset_types=tuple(sorted(asset_types)),
        stages=tuple(sorted(stages)),
        tags=tuple(sorted(tags)),
        source_types=tuple(KnowledgeSourceType),
        include_untrusted=include_untrusted,
        include_expired=include_expired,
        max_results=max_results,
    )


def _state_query(state: RunState) -> str:
    pieces: list[str] = [state.phase, state.intent.mode, state.selected_target or ""]
    for service in state.services:
        if service.state != "open":
            continue
        pieces.extend(
            [
                str(service.port),
                service.service,
                service.product,
                service.version,
                service.banner,
            ]
        )
    for hypothesis in state.hypotheses[-6:]:
        pieces.extend([hypothesis.id, hypothesis.service, hypothesis.title, hypothesis.cve or ""])
    for observation in state.observations[-4:]:
        pieces.extend([observation.tool_id, observation.summary[:240]])
    return " ".join(str(part).strip() for part in pieces if str(part).strip())[:1200]


def _summarize_hit(hit: KnowledgeSearchHit) -> dict[str, Any]:
    return {
        "kind": "agent_knowledge_memory_v1",
        "source_kind": hit.source.source_type.value,
        "source_id": hit.source.source_id,
        "title": hit.source.title,
        "chunk_id": hit.chunk.chunk_id,
        "chunk_title": hit.chunk.title,
        "chunk_preview": _chunk_preview(hit.chunk),
        "score": hit.score,
        "reasons": list(hit.reasons),
        "summary": hit.source.summary or _chunk_preview(hit.chunk, max_chars=220),
        "citation": hit.citation.model_dump(mode="json"),
        "applies_to": hit.source.applies_to.model_dump(mode="json"),
        "status": hit.source.status.value,
        "trust_level": hit.source.trust_level.value,
        "ttl_state": hit.citation.ttl_state,
        "usage_policy": hit.citation.usage_policy,
        "uri": hit.source.uri or "",
        "version": hit.source.version,
        "retrieved_at": hit.source.retrieved_at.isoformat() if hit.source.retrieved_at else "",
        "tags": list(hit.source.tags),
    }


def _summarize_source(source: KnowledgeSource) -> dict[str, Any]:
    return {
        "source_id": source.source_id,
        "title": source.title,
        "source_type": source.source_type.value,
        "status": source.status.value,
        "trust_level": source.trust_level.value,
        "uri": source.uri or "",
        "version": source.version,
        "retrieved_at": source.retrieved_at.isoformat() if source.retrieved_at else "",
        "ttl_seconds": source.ttl_seconds,
        "content_sha256": source.content_sha256,
        "summary": source.summary,
        "tags": list(source.tags),
        "applies_to": source.applies_to.model_dump(mode="json"),
        "metadata": dict(source.metadata),
        "path": source.path or "",
    }


def _summarize_chunk(chunk: KnowledgeChunk, source: KnowledgeSource) -> dict[str, Any]:
    return {
        "chunk_id": chunk.chunk_id,
        "source_id": chunk.source_id,
        "ordinal": chunk.ordinal,
        "title": chunk.title,
        "text_preview": _chunk_preview(chunk),
        "text_sha256": chunk.text_sha256,
        "tags": list(chunk.tags),
        "metadata": dict(chunk.metadata),
        "citation": {
            "source_id": source.source_id,
            "chunk_id": chunk.chunk_id,
            "title": chunk.title,
            "uri": source.uri or "",
            "version": source.version,
            "trust_level": source.trust_level.value,
        },
    }


def _concat_chunk_text(chunks: tuple[KnowledgeChunk, ...], *, max_chars: int) -> str:
    pieces: list[str] = []
    remaining = max_chars
    for chunk in chunks:
        text = " ".join(chunk.text.split()).strip()
        if not text:
            continue
        snippet = text[: min(len(text), max(240, remaining))]
        pieces.append(snippet)
        remaining -= len(snippet)
        if remaining <= 0:
            break
    return "\n\n".join(pieces)[:max_chars]


def _chunk_preview(chunk: KnowledgeChunk, *, max_chars: int = 420) -> str:
    text = " ".join(chunk.text.split()).strip()
    return text[:max_chars]
