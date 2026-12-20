from __future__ import annotations

from dataclasses import dataclass
import json
import re
import time
from typing import Any, Literal, Sequence

import httpx

from .graph import GraphIndexRecords
from .models import KnowledgeChunk, KnowledgeSource


GRAPH_WRITE_BATCH_SIZE = 250
GRAPH_DELETE_BATCH_SIZE = 5000


def _batch_iter(items: Sequence[Any], size: int) -> Any:
    for index in range(0, len(items), size):
        yield items[index : index + size]


def _delete_graph_nodes_in_batches(session: Any, *, batch_size: int = GRAPH_DELETE_BATCH_SIZE) -> None:
    """Drop the previous graph generation in bounded transactions.

    DETACH DELETE over a large corpus in a single transaction can exceed the
    Neo4j transaction memory cap (e.g. 136k mention edges), so chunk the
    deletion by label.  Labels are fixed code constants, never user input.
    """

    for label in ("KnowledgeChunk", "KnowledgeEntity"):
        while True:
            result = session.run(
                f"MATCH (node:{label}) WITH node LIMIT {batch_size} "
                "DETACH DELETE node RETURN count(*) AS deleted"
            )
            deleted = int((result.single() or {"deleted": 0})["deleted"])
            if deleted < batch_size:
                break


@dataclass(frozen=True)
class ExternalBackendProbe:
    status: Literal["ok", "warning", "failed"]
    message: str
    details: dict[str, Any]


class OpenSearchKnowledgeIndex:
    """OpenSearch/Elasticsearch-compatible production lexical and dense index adapter.

    PostgreSQL remains the authoritative source/version/audit store.  This adapter only owns a derived retrieval index,
    so it can be rebuilt safely after model or mapping changes.  The wire API is intentionally isolated here rather
    than distributed through the control-plane handlers.
    """

    def __init__(
        self,
        *,
        provider: Literal["opensearch", "elasticsearch"],
        base_url: str,
        index_name: str,
        username: str | None = None,
        password: str | None = None,
        verify_tls: bool = True,
        timeout_seconds: float = 10.0,
    ) -> None:
        self.provider = provider
        self.base_url = base_url.rstrip("/")
        self.index_name = index_name
        self.username = username
        self.password = password
        self.verify_tls = verify_tls
        self.timeout_seconds = timeout_seconds
        self._last_health_check = 0.0
        self._last_available = False
        self._health_cache_seconds = 30.0

    def available(self) -> bool:
        """Cheap, cached reachability probe so search can skip BM25 fast."""

        now = time.monotonic()
        if now - self._last_health_check < self._health_cache_seconds:
            return self._last_available
        ok = False
        try:
            with httpx.Client(timeout=1.5) as client:
                client.get(f"{self.base_url}/_cluster/health")
            ok = True
        except Exception:  # noqa: BLE001 - availability is best-effort.
            ok = False
        self._last_health_check = now
        self._last_available = ok
        return ok

    def probe(self) -> ExternalBackendProbe:
        try:
            client = self._client()
            info = client.info()
            version = dict(info.get("version") or {}) if isinstance(info, dict) else {}
            return ExternalBackendProbe(
                status="ok",
                message="Search index endpoint is reachable.",
                details={
                    "provider": self.provider,
                    "cluster_name": str(info.get("cluster_name") or "") if isinstance(info, dict) else "",
                    "version": str(version.get("number") or ""),
                    "index_name": self.index_name,
                },
            )
        except Exception as exc:
            return ExternalBackendProbe(
                status="failed",
                message="Search index probe failed.",
                details={"provider": self.provider, "error_type": type(exc).__name__, "error": str(exc)},
            )

    def ensure_index(self, *, index_name: str) -> None:
        client = self._client()
        if client.indices.exists(index=index_name):
            return
        properties: dict[str, Any] = {
            "source_id": {"type": "keyword"},
            "version": {"type": "keyword"},
            "chunk_id": {"type": "keyword"},
            "source_type": {"type": "keyword"},
            "trust_level": {"type": "keyword"},
            "status": {"type": "keyword"},
            "ttl_state": {"type": "keyword"},
            "tags": {"type": "keyword"},
            "technologies": {"type": "keyword"},
            "services": {"type": "keyword"},
            "vulnerability_families": {"type": "keyword"},
            "asset_types": {"type": "keyword"},
            "stages": {"type": "keyword"},
            "title": {"type": "text", "analyzer": "cjk", "search_analyzer": "cjk"},
            "summary": {"type": "text", "analyzer": "cjk", "search_analyzer": "cjk"},
            "chunk_title": {"type": "text", "analyzer": "cjk", "search_analyzer": "cjk"},
            "chunk_text": {"type": "text", "analyzer": "cjk", "search_analyzer": "cjk"},
            "all_text": {"type": "text", "analyzer": "cjk", "search_analyzer": "cjk"},
            "content_sha256": {"type": "keyword"},
            "text_sha256": {"type": "keyword"},
            "index_generation": {"type": "keyword"},
        }
        mapping = {
            "settings": {},
            "mappings": {
                "dynamic": "strict",
                "properties": properties,
            },
        }
        client.indices.create(index=index_name, body=mapping)

    def replace_documents(
        self,
        *,
        documents: Sequence[tuple[KnowledgeSource, KnowledgeChunk]],
        generation_id: str,
    ) -> dict[str, Any]:
        """Rebuild the derived index from authoritative knowledge records.

        Every SQL index run gets a new concrete BM25 index.  Only after a successful bulk write does an atomic alias
        update publish it.  Failed rebuilds therefore leave the last complete generation reachable and are marked stale
        by the control plane instead of exposing a partially updated index.
        """

        client = self._client()
        concrete_index = self._generation_index_name(generation_id)
        if client.indices.exists(index=concrete_index):
            client.indices.delete(index=concrete_index)
        self.ensure_index(index_name=concrete_index)
        actions: list[dict[str, Any]] = []
        for source, chunk in documents:
            document_id = f"{source.source_id}:{source.version}:{chunk.chunk_id}"
            actions.append({"index": {"_index": concrete_index, "_id": document_id}})
            payload = {
                    "source_id": source.source_id,
                    "version": source.version,
                    "chunk_id": chunk.chunk_id,
                    "source_type": source.source_type.value,
                    "trust_level": source.trust_level.value,
                    "status": source.status.value,
                    "ttl_state": source.ttl_state(),
                    "tags": list(source.tags),
                    "technologies": list(source.applies_to.technologies),
                    "services": list(source.applies_to.services),
                    "vulnerability_families": list(source.applies_to.vulnerability_families),
                    "asset_types": list(source.applies_to.asset_types),
                    "stages": list(source.applies_to.stages),
                    "title": source.title,
                    "summary": source.summary,
                    "chunk_title": chunk.title,
                    "chunk_text": chunk.text,
                    "all_text": "\n".join((source.title, source.summary, chunk.title, chunk.text)),
                    "content_sha256": source.content_sha256,
                    "text_sha256": chunk.text_sha256,
                    "index_generation": generation_id,
            }
            actions.append(payload)
        try:
            if actions:
                response = client.bulk(body=actions, refresh=True)
                if response.get("errors"):
                    failures = [item for item in response.get("items", []) if "error" in next(iter(item.values()), {})]
                    raise RuntimeError(f"search index bulk sync returned {len(failures)} failed item(s)")
            current_indices = self._alias_indices(client)
            alias_actions = [
                {"remove": {"index": index, "alias": self.index_name}}
                for index in current_indices
                if index != concrete_index
            ]
            alias_actions.append({"add": {"index": concrete_index, "alias": self.index_name, "is_write_index": True}})
            client.indices.update_aliases(body={"actions": alias_actions})
        except Exception:
            if client.indices.exists(index=concrete_index):
                client.indices.delete(index=concrete_index)
            raise
        self._cleanup_old_generations(client, keep={concrete_index, *current_indices[-1:]})
        return {
            "chunk_count": len(documents),
            "generation_id": generation_id,
            "concrete_index": concrete_index,
            "alias": self.index_name,
        }

    def search_bm25(self, *, query: str, limit: int, filters: dict[str, Sequence[str]] | None = None) -> list[dict[str, Any]]:
        client = self._client()
        filter_clauses = []
        for field, values in (filters or {}).items():
            normalized = [str(value) for value in values if str(value).strip()]
            if normalized:
                filter_clauses.append({"terms": {field: normalized}})
        body = {
            "size": max(1, int(limit)),
            "query": {
                "bool": {
                    "must": [{"multi_match": {"query": query, "fields": ["title^3", "chunk_title^2", "chunk_text", "summary", "all_text"]}}],
                    "filter": filter_clauses,
                }
            },
        }
        response = client.search(index=self.index_name, body=body)
        return [
            {"score": float(hit.get("_score") or 0.0), **dict(hit.get("_source") or {})}
            for hit in response.get("hits", {}).get("hits", [])
        ]

    def _generation_index_name(self, generation_id: str) -> str:
        suffix = re.sub(r"[^a-z0-9-]+", "-", generation_id.lower()).strip("-")[-80:] or "generation"
        return f"{self.index_name}-{suffix}"[:250].rstrip("-")

    def _alias_indices(self, client: Any) -> list[str]:
        try:
            aliases = client.indices.get_alias(name=self.index_name)
        except Exception as exc:
            if type(exc).__name__ in {"NotFoundError", "NotFoundException"}:
                return []
            raise
        return sorted(str(index) for index in aliases)

    def _cleanup_old_generations(self, client: Any, *, keep: set[str]) -> None:
        try:
            indices = client.indices.get(index=f"{self.index_name}-*")
        except Exception:  # noqa: BLE001 - cleanup of old generations is best-effort.
            return
        for index in sorted(str(item) for item in indices):
            if index not in keep:
                client.indices.delete(index=index)

    def _client(self):
        from opensearchpy import OpenSearch

        auth = (self.username, self.password) if self.username and self.password else None
        return OpenSearch(
            hosts=[self.base_url],
            http_auth=auth,
            use_ssl=self.base_url.startswith("https://"),
            verify_certs=self.verify_tls,
            timeout=self.timeout_seconds,
        )


class Neo4jKnowledgeGraph:
    """Derived Neo4j graph replica used for typed relation expansion and path explanation."""

    def __init__(
        self,
        *,
        uri: str,
        database: str,
        username: str,
        password: str | None,
        encrypted: bool = False,
        timeout_seconds: float = 10.0,
    ) -> None:
        self.uri = uri
        self.database = database
        self.username = username
        self.password = password
        self.encrypted = encrypted
        self.timeout_seconds = timeout_seconds

    def probe(self) -> ExternalBackendProbe:
        try:
            driver = self._driver()
            try:
                driver.verify_connectivity()
                with driver.session(database=self.database) as session:
                    value = session.run("RETURN 1 AS ready").single()["ready"]
            finally:
                driver.close()
            return ExternalBackendProbe(
                status="ok" if value == 1 else "warning",
                message="Knowledge graph endpoint is reachable.",
                details={"database": self.database, "uri": self.uri},
            )
        except Exception as exc:
            return ExternalBackendProbe(
                status="failed",
                message="Knowledge graph probe failed.",
                details={"error_type": type(exc).__name__, "error": str(exc), "uri": self.uri},
            )

    def replace_graph(self, records: GraphIndexRecords, *, generation_id: str) -> dict[str, Any]:
        """Synchronize graph entities/relations from authoritative SQL-index records.

        A production replication worker invokes this after a successful SQL index run.  The Cypher writes use stable
        IDs and source/version provenance, so an index rebuild never makes a graph result uncitable.
        """

        driver = self._driver()
        try:
            with driver.session(database=self.database) as session:
                session.run("CREATE CONSTRAINT knowledge_entity_id IF NOT EXISTS FOR (entity:KnowledgeEntity) REQUIRE entity.entity_id IS UNIQUE")
                session.run("CREATE CONSTRAINT knowledge_chunk_key IF NOT EXISTS FOR (chunk:KnowledgeChunk) REQUIRE chunk.chunk_key IS UNIQUE")
                _delete_graph_nodes_in_batches(session)
                for batch in _batch_iter(records.entities, GRAPH_WRITE_BATCH_SIZE):
                    session.run(
                        "UNWIND $rows AS row "
                        "MERGE (entity:KnowledgeEntity {entity_id: row.entity_id}) "
                        "SET entity.entity_type=row.entity_type, entity.name=row.name, entity.aliases=row.aliases, "
                        "entity.metadata_json=row.metadata_json, entity.index_generation=$generation_id",
                        rows=[
                            {
                                "entity_id": entity.entity_id,
                                "entity_type": entity.entity_type,
                                "name": entity.name,
                                "aliases": list(entity.aliases),
                                "metadata_json": json.dumps(
                                    entity.metadata,
                                    ensure_ascii=False,
                                    sort_keys=True,
                                    separators=(",", ":"),
                                ),
                            }
                            for entity in batch
                        ],
                        generation_id=generation_id,
                    )
                for batch in _batch_iter(records.mentions, GRAPH_WRITE_BATCH_SIZE):
                    session.run(
                        "UNWIND $rows AS row "
                        "MERGE (chunk:KnowledgeChunk {chunk_key: row.chunk_key}) "
                        "SET chunk.source_id=row.source_id, chunk.version=row.version, chunk.chunk_id=row.chunk_id, "
                        "chunk.index_generation=$generation_id "
                        "WITH chunk, row "
                        "MATCH (entity:KnowledgeEntity {entity_id: row.entity_id}) "
                        "MERGE (chunk)-[mention:MENTIONS {mention_key: row.mention_key}]->(entity) "
                        "SET mention.provenance=row.provenance",
                        rows=[
                            {
                                "chunk_key": f"{mention.source_id}:{mention.version}:{mention.chunk_id}",
                                "mention_key": (
                                    f"{mention.source_id}:{mention.version}:{mention.chunk_id}:{mention.entity_id}"
                                ),
                                "source_id": mention.source_id,
                                "version": mention.version,
                                "chunk_id": mention.chunk_id,
                                "entity_id": mention.entity_id,
                                "provenance": mention.provenance,
                            }
                            for mention in batch
                        ],
                        generation_id=generation_id,
                    )
                for batch in _batch_iter(records.relations, GRAPH_WRITE_BATCH_SIZE):
                    session.run(
                        "UNWIND $rows AS row "
                        "MATCH (subject:KnowledgeEntity {entity_id: row.subject_entity_id}) "
                        "MATCH (object:KnowledgeEntity {entity_id: row.object_entity_id}) "
                        "MERGE (subject)-[relation:KNOWLEDGE_RELATION {relation_id: row.relation_id}]->(object) "
                        "SET relation.predicate=row.predicate, relation.confidence=row.confidence, "
                        "relation.source_id=row.source_id, relation.version=row.version, relation.chunk_id=row.chunk_id, "
                        "relation.provenance_json=row.provenance_json, relation.index_generation=$generation_id",
                        rows=[
                            {
                                "relation_id": relation.relation_id,
                                "subject_entity_id": relation.subject_entity_id,
                                "object_entity_id": relation.object_entity_id,
                                "predicate": relation.predicate,
                                "confidence": relation.confidence,
                                "source_id": relation.source_id,
                                "version": relation.version,
                                "chunk_id": relation.chunk_id,
                                "provenance_json": json.dumps(
                                    relation.provenance,
                                    ensure_ascii=False,
                                    sort_keys=True,
                                    separators=(",", ":"),
                                ),
                            }
                            for relation in batch
                        ],
                        generation_id=generation_id,
                    )
        finally:
            driver.close()
        return {
            "entity_count": len(records.entities),
            "relation_count": len(records.relations),
            "mention_count": len(records.mentions),
            "generation_id": generation_id,
        }

    def _driver(self):
        from neo4j import GraphDatabase

        return GraphDatabase.driver(
            self.uri,
            auth=(self.username, self.password or ""),
            encrypted=self.encrypted,
            connection_timeout=self.timeout_seconds,
        )
