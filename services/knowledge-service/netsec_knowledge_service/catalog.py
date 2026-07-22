from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from .models import (
    KnowledgeCatalogEntry,
    KnowledgeReindexResponse,
    KnowledgeSource,
    KnowledgeSourceStatusUpdateRequest,
    KnowledgeSourceType,
    KnowledgeSourceUpsertRequest,
    KnowledgeStatus,
    KnowledgeTrustLevel,
)
from .embeddings import KnowledgeEmbeddingProvider
from .registry import KnowledgeRegistry, _split_frontmatter, default_runtime_knowledge_root, load_knowledge_file
from .sql_store import KnowledgeSqlCatalogStore


class KnowledgeCatalogStore:
    """Runtime-editable knowledge catalog built around Markdown sources.

    Built-in knowledge remains version-controlled under `knowledge/`. Operator imports and status overrides are written
    under `runtime/knowledge-sources/`, so development artifacts and production runtime updates stay separate.
    """

    def __init__(
        self,
        *,
        runtime_root: str | Path | None = None,
        index_snapshot_path: str | Path | None = None,
        registry: KnowledgeRegistry | None = None,
        sql_store: KnowledgeSqlCatalogStore | None = None,
        embedding_provider: KnowledgeEmbeddingProvider | None = None,
        embedding_batch_size: int = 32,
    ) -> None:
        self.runtime_root = Path(runtime_root) if runtime_root is not None else default_runtime_knowledge_root()
        self.index_snapshot_path = (
            Path(index_snapshot_path) if index_snapshot_path is not None else self.runtime_root / "INDEX.json"
        )
        self.registry = registry or KnowledgeRegistry()
        self.sql_store = sql_store
        self.embedding_provider = embedding_provider
        self.embedding_batch_size = max(1, int(embedding_batch_size))

    def list_catalog(
        self,
        *,
        statuses: tuple[KnowledgeStatus, ...] = (KnowledgeStatus.ACTIVE,),
        include_expired: bool = False,
    ) -> tuple[KnowledgeCatalogEntry, ...]:
        reindexed_at = self._last_reindexed_at()
        entries: list[KnowledgeCatalogEntry] = []
        now = _utc_now()
        for source, chunks in self.registry.iter_documents():
            if source.status not in statuses:
                continue
            if not include_expired and source.ttl_state(as_of=now) == "expired":
                continue
            entries.append(
                KnowledgeCatalogEntry(
                    source=source,
                    chunk_count=len(chunks),
                    markdown_path=source.path or "",
                    managed=_is_relative_to(Path(source.path or ""), self.runtime_root),
                    index_snapshot_path=str(self.index_snapshot_path) if self.index_snapshot_path.exists() else None,
                    reindexed_at=reindexed_at,
                )
            )
        return tuple(sorted(entries, key=lambda item: (item.source.status.value, item.source.source_id)))

    def upsert_source(self, request: KnowledgeSourceUpsertRequest) -> KnowledgeCatalogEntry:
        source_path = self._runtime_markdown_path(request.source_id)
        if source_path.exists() and not request.replace_existing:
            raise ValueError(f"knowledge source {request.source_id} already exists")
        existing_source: KnowledgeSource | None = None
        try:
            existing_source, _ = self.registry.find_source(request.source_id)
        except FileNotFoundError:
            existing_source = None
        now = _utc_now()
        body = request.body.strip()
        source = KnowledgeSource(
            source_id=request.source_id,
            title=request.title,
            source_type=request.source_type,
            status=request.status,
            trust_level=request.trust_level or _default_trust_level(request.source_type),
            uri=request.uri,
            version=request.version,
            retrieved_at=request.retrieved_at,
            ttl_seconds=request.ttl_seconds,
            content_sha256=hashlib.sha256(body.encode("utf-8")).hexdigest(),
            summary=request.summary,
            tags=request.tags,
            applies_to=request.applies_to,
            metadata={
                **request.metadata,
                "last_updated_by": request.actor_id,
                "runtime_managed": True,
            },
            path=str(source_path),
            created_at=existing_source.created_at if existing_source else now,
            updated_at=now,
        )
        self._write_source(source_path, source, body)
        self.reindex()
        return self._entry_for_path(source_path)

    def update_source_status(
        self,
        source_id: str,
        request: KnowledgeSourceStatusUpdateRequest,
    ) -> KnowledgeCatalogEntry:
        source, _ = self.registry.find_source(source_id)
        if not source.path:
            raise ValueError(f"knowledge source {source_id} has no editable path")
        body = _read_body(Path(source.path))
        runtime_path = self._runtime_markdown_path(source.source_id)
        metadata = dict(source.metadata)
        metadata.update(
            {
                "last_status_updated_by": request.actor_id,
                "runtime_managed": True,
            }
        )
        if request.reason:
            metadata["last_status_reason"] = request.reason[:500]
        updated = KnowledgeSource.model_validate(
            {
                **source.model_dump(mode="python", exclude={"path"}),
                "status": request.status,
                "metadata": metadata,
                "path": str(runtime_path),
                "updated_at": _utc_now(),
            }
        )
        self._write_source(runtime_path, updated, body)
        self.reindex()
        return self._entry_for_path(runtime_path)

    def reindex(self) -> KnowledgeReindexResponse:
        generated_at = _utc_now()
        documents = self.registry.iter_documents()
        source_count = len(documents)
        chunk_count = sum(len(chunks) for _, chunks in documents)
        payload: dict[str, Any] = {
            "schema_version": "v2.knowledge_index/1",
            "generated_at": generated_at.isoformat(),
            "source_count": source_count,
            "chunk_count": chunk_count,
            "roots": [str(root) for root in self.registry.roots],
            "sources": [
                {
                    "source": source.model_dump(mode="json"),
                    "chunk_count": len(chunks),
                    "chunks": [chunk.model_dump(mode="json") for chunk in chunks],
                }
                for source, chunks in documents
            ],
        }
        self.index_snapshot_path.parent.mkdir(parents=True, exist_ok=True)
        self.index_snapshot_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        if self.sql_store is not None:
            self.sql_store.sync_registry(
                self.registry,
                generated_at=generated_at,
                backend="file_registry",
                embedding_backend=self.embedding_provider,
                embedding_batch_size=self.embedding_batch_size,
                index_snapshot_path=self.index_snapshot_path,
                extra_metadata={
                    "snapshot_source_count": source_count,
                    "snapshot_chunk_count": chunk_count,
                },
            )
        return KnowledgeReindexResponse(
            reindexed_at=generated_at,
            index_snapshot_path=str(self.index_snapshot_path),
            source_count=source_count,
            chunk_count=chunk_count,
        )

    def _entry_for_path(self, path: Path) -> KnowledgeCatalogEntry:
        source, chunks = load_knowledge_file(path)
        return KnowledgeCatalogEntry(
            source=source,
            chunk_count=len(chunks),
            markdown_path=str(path),
            managed=True,
            index_snapshot_path=str(self.index_snapshot_path) if self.index_snapshot_path.exists() else None,
            reindexed_at=self._last_reindexed_at(),
        )

    def _runtime_markdown_path(self, source_id: str) -> Path:
        return self.runtime_root / _safe_path_part(source_id) / "KNOWLEDGE.md"

    def _write_source(self, path: Path, source: KnowledgeSource, body: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(knowledge_to_markdown(source, body), encoding="utf-8")

    def _last_reindexed_at(self) -> datetime | None:
        if not self.index_snapshot_path.exists():
            return None
        try:
            payload = json.loads(self.index_snapshot_path.read_text(encoding="utf-8"))
            value = payload.get("generated_at")
            if isinstance(value, str):
                return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except (ValueError, OSError, json.JSONDecodeError):
            return None
        return None


def knowledge_to_markdown(source: KnowledgeSource, body: str) -> str:
    payload = source.model_dump(mode="json", exclude={"path"})
    frontmatter = yaml.safe_dump(payload, sort_keys=False, allow_unicode=True).strip()
    return f"---\n{frontmatter}\n---\n{body.strip()}\n"


def _read_body(path: Path) -> str:
    _, body = _split_frontmatter(path.read_text(encoding="utf-8"))
    return body.strip()


def _default_trust_level(source_type: KnowledgeSourceType) -> KnowledgeTrustLevel:
    if source_type is KnowledgeSourceType.BUILTIN:
        return KnowledgeTrustLevel.BUILTIN_REVIEWED
    if source_type is KnowledgeSourceType.UPSTREAM:
        return KnowledgeTrustLevel.UPSTREAM_REVIEWED
    if source_type is KnowledgeSourceType.WEB:
        return KnowledgeTrustLevel.NETWORK_UNTRUSTED
    return KnowledgeTrustLevel.OPERATOR_REVIEWED


def _safe_path_part(value: str) -> str:
    cleaned = "".join(char if char.isalnum() or char in {"-", "_", "."} else "-" for char in value.lower())
    return cleaned.strip(".-_")[:160] or "knowledge-source"


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
    except (ValueError, OSError):
        return False
    return True


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)
