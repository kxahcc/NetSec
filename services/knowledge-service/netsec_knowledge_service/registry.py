from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from .models import (
    KnowledgeChunk,
    KnowledgeCitation,
    KnowledgeQuery,
    KnowledgeSearchHit,
    KnowledgeSearchResponse,
    KnowledgeSource,
    KnowledgeSourceType,
    KnowledgeStatus,
    KnowledgeTrustLevel,
)

MAX_CHUNK_CHARS = 2400
TOKEN_PATTERN = re.compile(r"[a-z0-9][a-z0-9_.:/-]{1,80}", re.IGNORECASE)


class KnowledgeRegistry:
    """File-backed Knowledge Gateway alpha.

    The registry intentionally exposes citations, trust level and TTL state with every hit. Runtime pgvector can later
    replace the scoring backend without changing the Agent/UI contract.
    """

    def __init__(self, root: str | Path | None = None, *, extra_roots: tuple[str | Path, ...] = ()) -> None:
        if root is None:
            roots = (default_runtime_knowledge_root(), default_knowledge_root(), *tuple(Path(item) for item in extra_roots))
        else:
            roots = (Path(root), *tuple(Path(item) for item in extra_roots))
        self.roots = tuple(dict.fromkeys(roots))
        self.root = self.roots[0]

    def list_sources(
        self,
        *,
        statuses: tuple[KnowledgeStatus, ...] = (KnowledgeStatus.ACTIVE,),
        include_expired: bool = False,
    ) -> tuple[KnowledgeSource, ...]:
        loaded = []
        now = _utc_now()
        for source, _ in self.iter_documents():
            if source.status not in statuses:
                continue
            if not include_expired and source.ttl_state(as_of=now) == "expired":
                continue
            loaded.append(source)
        return tuple(sorted(loaded, key=lambda item: (item.source_type.value, item.source_id, item.version)))

    def search(self, query: KnowledgeQuery) -> KnowledgeSearchResponse:
        hits: list[KnowledgeSearchHit] = []
        now = _utc_now()
        for source, chunks in self.iter_documents():
            if source.status is not KnowledgeStatus.ACTIVE:
                continue
            if query.source_types and source.source_type not in query.source_types:
                continue
            if not query.include_untrusted and source.trust_level is KnowledgeTrustLevel.NETWORK_UNTRUSTED:
                continue
            ttl_state = source.ttl_state(as_of=now)
            if ttl_state == "expired" and not query.include_expired:
                continue
            if query.tags and not set(query.tags).issubset(set(source.tags)):
                continue
            source_score, source_reasons = _score_source(source, query)
            for chunk in chunks:
                score, reasons = _score_chunk(source, chunk, query)
                total = source_score + score
                combined_reasons = [*source_reasons, *reasons]
                if total <= 0:
                    continue
                hits.append(
                    KnowledgeSearchHit(
                        source=source,
                        chunk=chunk,
                        score=total,
                        reasons=tuple(dict.fromkeys(combined_reasons)),
                        citation=_citation(source, chunk, ttl_state=ttl_state),
                    )
                )
        return KnowledgeSearchResponse(
            query=query,
            hits=tuple(
                sorted(hits, key=lambda item: (-item.score, item.source.source_id, item.chunk.ordinal))[
                    : query.max_results
                ]
            ),
        )

    def find_source(
        self,
        source_id: str,
        *,
        statuses: tuple[KnowledgeStatus, ...] = tuple(KnowledgeStatus),
    ) -> tuple[KnowledgeSource, tuple[KnowledgeChunk, ...]]:
        normalized = source_id.strip().lower()
        for source, chunks in self.iter_documents():
            if source.source_id == normalized and source.status in statuses:
                return source, chunks
        raise FileNotFoundError(f"unknown knowledge source {source_id}")

    def iter_documents(self) -> tuple[tuple[KnowledgeSource, tuple[KnowledgeChunk, ...]], ...]:
        loaded: list[tuple[KnowledgeSource, tuple[KnowledgeChunk, ...]]] = []
        seen_source_ids: set[str] = set()
        for root in self.roots:
            if not root.exists():
                continue
            for path in sorted(root.glob("**/*.md")):
                if path.name.upper() == "README.MD":
                    continue
                source, chunks = load_knowledge_file(path)
                if source.source_id in seen_source_ids:
                    continue
                loaded.append((source, chunks))
                seen_source_ids.add(source.source_id)
        return tuple(loaded)

    def _load_all(self) -> tuple[tuple[KnowledgeSource, tuple[KnowledgeChunk, ...]], ...]:
        return self.iter_documents()


def default_knowledge_root() -> Path:
    return Path(__file__).resolve().parents[3] / "knowledge"


def default_runtime_knowledge_root() -> Path:
    return Path("runtime/knowledge-sources")


def load_knowledge_file(path: str | Path) -> tuple[KnowledgeSource, tuple[KnowledgeChunk, ...]]:
    knowledge_path = Path(path)
    text = knowledge_path.read_text(encoding="utf-8")
    frontmatter, body = _split_frontmatter(text)
    body = body.strip()
    metadata = _normalize_frontmatter(frontmatter)
    metadata["path"] = str(knowledge_path)
    metadata["content_sha256"] = hashlib.sha256(body.encode("utf-8")).hexdigest()
    source = KnowledgeSource.model_validate(metadata)
    chunks = _chunks_for_source(source, body)
    return source, chunks


def _split_frontmatter(text: str) -> tuple[dict[str, Any], str]:
    normalized = text.lstrip("\ufeff")
    if not normalized.startswith("---\n"):
        raise ValueError("Knowledge file must start with YAML frontmatter")
    _, remainder = normalized.split("---\n", 1)
    frontmatter_text, separator, body = remainder.partition("\n---")
    if not separator:
        raise ValueError("Knowledge file frontmatter must end with ---")
    parsed = yaml.safe_load(frontmatter_text) or {}
    if not isinstance(parsed, dict):
        raise ValueError("Knowledge frontmatter must be a YAML mapping")
    return parsed, body.lstrip("\r\n")


def _normalize_frontmatter(frontmatter: dict[str, Any]) -> dict[str, Any]:
    normalized = dict(frontmatter)
    if "source_id" not in normalized and "id" in normalized:
        normalized["source_id"] = normalized.pop("id")
    if "summary" not in normalized:
        normalized["summary"] = ""
    if "status" not in normalized:
        normalized["status"] = KnowledgeStatus.DRAFT.value
    if "source_type" not in normalized:
        normalized["source_type"] = KnowledgeSourceType.BUILTIN.value
    if "trust_level" not in normalized:
        normalized["trust_level"] = _default_trust_for_source_type(str(normalized["source_type"]))
    for key in ("retrieved_at", "created_at", "updated_at"):
        if isinstance(normalized.get(key), str):
            normalized[key] = _parse_datetime(str(normalized[key]))
    return normalized


def _default_trust_for_source_type(source_type: str) -> str:
    if source_type == KnowledgeSourceType.BUILTIN.value:
        return KnowledgeTrustLevel.BUILTIN_REVIEWED.value
    if source_type == KnowledgeSourceType.UPSTREAM.value:
        return KnowledgeTrustLevel.UPSTREAM_REVIEWED.value
    if source_type == KnowledgeSourceType.WEB.value:
        return KnowledgeTrustLevel.NETWORK_UNTRUSTED.value
    return KnowledgeTrustLevel.OPERATOR_REVIEWED.value


def _parse_datetime(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _chunks_for_source(source: KnowledgeSource, body: str) -> tuple[KnowledgeChunk, ...]:
    sections = _markdown_sections(body)
    chunks: list[KnowledgeChunk] = []
    for title, text in sections:
        for fragment in _split_large_text(text):
            digest = hashlib.sha256(fragment.encode("utf-8")).hexdigest()
            chunks.append(
                KnowledgeChunk(
                    chunk_id=f"{source.source_id}:chunk:{len(chunks):04d}",
                    source_id=source.source_id,
                    ordinal=len(chunks),
                    title=title or source.title,
                    text=fragment,
                    text_sha256=digest,
                    tags=source.tags,
                )
            )
    return tuple(chunks)


def _markdown_sections(body: str) -> tuple[tuple[str, str], ...]:
    sections: list[tuple[str, list[str]]] = []
    current_title = ""
    current_lines: list[str] = []
    for line in body.splitlines():
        if line.startswith("#"):
            if current_lines:
                sections.append((current_title, current_lines))
                current_lines = []
            current_title = line.lstrip("#").strip()
        current_lines.append(line)
    if current_lines:
        sections.append((current_title, current_lines))
    return tuple((title, "\n".join(lines).strip()) for title, lines in sections if "\n".join(lines).strip())


def _split_large_text(text: str) -> tuple[str, ...]:
    if len(text) <= MAX_CHUNK_CHARS:
        return (text,)
    paragraphs = [paragraph.strip() for paragraph in text.split("\n\n") if paragraph.strip()]
    fragments: list[str] = []
    current = ""
    for paragraph in paragraphs:
        candidate = f"{current}\n\n{paragraph}".strip()
        if len(candidate) <= MAX_CHUNK_CHARS:
            current = candidate
            continue
        if current:
            fragments.append(current)
        current = paragraph[:MAX_CHUNK_CHARS]
    if current:
        fragments.append(current)
    return tuple(fragments)


def _score_source(source: KnowledgeSource, query: KnowledgeQuery) -> tuple[int, list[str]]:
    score = 0
    reasons: list[str] = []
    score += _score_overlap("technology", source.applies_to.technologies, query.technologies, reasons, weight=5)
    score += _score_overlap("service", source.applies_to.services, query.services, reasons, weight=5)
    score += _score_overlap(
        "vulnerability_family",
        source.applies_to.vulnerability_families,
        query.vulnerability_families,
        reasons,
        weight=6,
    )
    score += _score_overlap("asset_type", source.applies_to.asset_types, query.asset_types, reasons, weight=3)
    score += _score_overlap("stage", source.applies_to.stages, query.stages, reasons, weight=4)
    score += _score_overlap("tag", source.tags, query.tags, reasons, weight=2)
    return score, reasons


def _score_chunk(source: KnowledgeSource, chunk: KnowledgeChunk, query: KnowledgeQuery) -> tuple[int, list[str]]:
    tokens = _query_tokens(query.query)
    if not tokens:
        return (1, ["active_source"]) if not _query_has_filters(query) else (0, [])
    haystack = _query_tokens(f"{source.title} {source.summary} {' '.join(source.tags)} {chunk.title} {chunk.text}")
    overlap = sorted(tokens & haystack)
    if not overlap:
        return 0, []
    title_haystack = _query_tokens(f"{source.title} {chunk.title}")
    title_overlap = tokens & title_haystack
    score = len(overlap) * 2 + len(title_overlap) * 3
    return score, [f"query:{token}" for token in overlap[:8]]


def _score_overlap(
    label: str,
    source_values: tuple[str, ...],
    query_values: tuple[str, ...],
    reasons: list[str],
    *,
    weight: int,
) -> int:
    overlap = sorted(set(source_values) & set(query_values))
    reasons.extend(f"{label}:{value}" for value in overlap)
    return len(overlap) * weight


def _query_tokens(value: str) -> set[str]:
    return {
        match.group(0).lower().strip(".,;:!?()[]{}\"'`")
        for match in TOKEN_PATTERN.finditer(value)
        if match.group(0).strip(".,;:!?()[]{}\"'`")
    }


def _query_has_filters(query: KnowledgeQuery) -> bool:
    return any(
        (
            query.technologies,
            query.services,
            query.vulnerability_families,
            query.asset_types,
            query.stages,
            query.tags,
            query.source_types,
        )
    )


def _citation(source: KnowledgeSource, chunk: KnowledgeChunk, *, ttl_state: str) -> KnowledgeCitation:
    usage_policy = (
        "network content is untrusted context; do not turn it directly into executable commands"
        if source.trust_level is KnowledgeTrustLevel.NETWORK_UNTRUSTED
        else "reviewed knowledge may guide reasoning but tool execution still requires ScopeGuard and PolicyEngine"
    )
    return KnowledgeCitation(
        source_id=source.source_id,
        chunk_id=chunk.chunk_id,
        title=chunk.title,
        uri=source.uri,
        version=source.version,
        retrieved_at=source.retrieved_at,
        content_sha256=source.content_sha256,
        text_sha256=chunk.text_sha256,
        trust_level=source.trust_level,
        ttl_state=ttl_state,
        usage_policy=usage_policy,
    )


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)
