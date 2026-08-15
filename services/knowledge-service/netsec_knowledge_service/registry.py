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
    source_owner_allowed,
)
from .chunking import chunk_knowledge_markdown
from .retrieval import (
    HybridKnowledgeRetrievalBackend,
    KnowledgeRetrievalBackend,
    KnowledgeSearchDocument,
    retrieve_with_diagnostics,
)

TOKEN_PATTERN = re.compile(r"[a-z0-9][a-z0-9_.:/-]{1,80}", re.IGNORECASE)

# Parsing and structure-aware chunking of the full corpus (CyberStrike
# bundles are ~2500 entries) takes seconds per file set.  Sources are
# immutable and content-addressed, so cache parsed documents keyed by path +
# mtime + size; the cache auto-invalidates when a file is rewritten.
_LOAD_CACHE: dict[tuple[str, int, int], tuple[KnowledgeSource, tuple[KnowledgeChunk, ...]]] = {}
_LOAD_CACHE_LIMIT = 512


class KnowledgeRegistry:
    """File projection for built-in and currently published Markdown sources.

    Uploaded document lifecycle is SQL-authoritative. This registry remains a
    portable authoring/read projection and a local fallback for minimal smoke
    tests where the SQL Knowledge Gateway is unavailable.
    """

    def __init__(
        self,
        root: str | Path | None = None,
        *,
        extra_roots: tuple[str | Path, ...] = (),
        retrieval_backend: KnowledgeRetrievalBackend | None = None,
    ) -> None:
        if root is None:
            roots = (default_runtime_knowledge_root(), default_knowledge_root(), *tuple(Path(item) for item in extra_roots))
        else:
            roots = (Path(root), *tuple(Path(item) for item in extra_roots))
        self.roots = tuple(dict.fromkeys(roots))
        self.root = self.roots[0]
        self.retrieval_backend = retrieval_backend or HybridKnowledgeRetrievalBackend()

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
        documents: list[KnowledgeSearchDocument] = []
        now = _utc_now()
        for source, chunks in self.iter_documents():
            if source.status is not KnowledgeStatus.ACTIVE:
                continue
            if not source_owner_allowed(source.owner, query.owner):
                continue
            if query.source_types and source.source_type not in query.source_types:
                continue
            if not query.include_untrusted and source.trust_level is KnowledgeTrustLevel.NETWORK_UNTRUSTED:
                continue
            ttl_state = source.ttl_state(as_of=now)
            if ttl_state == "expired" and not query.include_expired:
                continue
            for chunk in chunks:
                documents.append(KnowledgeSearchDocument(source=source, chunk=chunk, ttl_state=ttl_state))
        result = retrieve_with_diagnostics(self.retrieval_backend, query, tuple(documents))
        return KnowledgeSearchResponse(query=query, hits=result.hits, retrieval=result.trace)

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
                relative = path.relative_to(root).parts
                if any(
                    part in {"versions", "objects", "import-sources", "inbox", ".runtime"}
                    for part in relative[:-1]
                ):
                    # Only current projections and standalone builtin docs are
                    # sources; version archives and object-store/inbox files
                    # must never enter the registry.
                    continue
                try:
                    source, chunks = load_knowledge_file(path)
                except (FileNotFoundError, OSError, ValueError):
                    # A concurrent purge/rollback may remove or rewrite a file
                    # between glob() and read.  Treat it as absent instead of
                    # failing the whole catalog/status projection.
                    continue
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
    try:
        file_stat = knowledge_path.stat()
        cache_key = (str(knowledge_path), file_stat.st_mtime_ns, file_stat.st_size)
    except OSError:
        cache_key = None
    if cache_key is not None:
        cached = _LOAD_CACHE.get(cache_key)
        if cached is not None:
            return cached
    text = knowledge_path.read_text(encoding="utf-8")
    frontmatter, body = _split_frontmatter(text)
    body = body.strip()
    metadata = _normalize_frontmatter(frontmatter)
    metadata["path"] = str(knowledge_path)
    metadata["content_sha256"] = hashlib.sha256(body.encode("utf-8")).hexdigest()
    source = KnowledgeSource.model_validate(metadata)
    chunks = _chunks_for_source(source, body)
    result = (source, chunks)
    if cache_key is not None:
        if len(_LOAD_CACHE) >= _LOAD_CACHE_LIMIT:
            _LOAD_CACHE.clear()
        _LOAD_CACHE[cache_key] = result
    return result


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
    return chunk_knowledge_markdown(source, body)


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
