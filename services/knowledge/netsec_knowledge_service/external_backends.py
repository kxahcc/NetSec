from __future__ import annotations

from dataclasses import dataclass
import json
import re
import time
from typing import Any, Literal, Sequence
from urllib.parse import urlsplit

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

    def replace_asset_graph(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Upsert the control-plane asset/attack-surface graph into Neo4j.

        Nodes are namespaced by ``engagement_id`` so multiple engagements stay
        isolated.  Assets are linked to KnowledgeEntity nodes by matching
        technology/finding terms, which turns the knowledge graph into a
        cross-domain attack-surface graph usable by Stage 2 reasoning.
        """

        engagement_id = str(payload.get("engagement_id") or "")
        if not engagement_id:
            raise ValueError("asset graph sync requires engagement_id")
        assets = payload.get("assets") or []
        relations = payload.get("relations") or []
        services = payload.get("services") or []
        findings = payload.get("findings") or []
        attack_paths = payload.get("attack_paths") or []

        driver = self._driver()
        try:
            with driver.session(database=self.database) as session:
                session.run(
                    "CREATE CONSTRAINT netsec_asset_key IF NOT EXISTS "
                    "FOR (a:NetsecAsset) REQUIRE a.asset_key IS UNIQUE"
                )
                session.run(
                    "CREATE CONSTRAINT netsec_service_key IF NOT EXISTS "
                    "FOR (s:NetsecService) REQUIRE s.service_key IS UNIQUE"
                )
                session.run(
                    "CREATE CONSTRAINT netsec_finding_key IF NOT EXISTS "
                    "FOR (f:NetsecFinding) REQUIRE f.finding_key IS UNIQUE"
                )
                session.run(
                    "CREATE CONSTRAINT netsec_path_key IF NOT EXISTS "
                    "FOR (p:NetsecAttackPath) REQUIRE p.path_key IS UNIQUE"
                )

                def write_graph(tx: Any) -> None:
                    tx.run(
                        "MATCH (n) WHERE (n:NetsecAsset OR n:NetsecService OR n:NetsecFinding "
                        "OR n:NetsecAttackPath) AND n.engagement_id=$engagement_id DETACH DELETE n",
                        engagement_id=engagement_id,
                    )
                    if assets:
                        tx.run(
                            "UNWIND $rows AS row "
                            "MERGE (a:NetsecAsset {asset_key: row.asset_key}) "
                            "SET a.engagement_id=row.engagement_id, a.asset_id=row.asset_id, "
                            "a.asset_type=row.asset_type, a.value=row.value, a.status=row.status, "
                            "a.ownership_confidence=row.ownership_confidence, "
                            "a.risk_flags=row.risk_flags, a.web_coverage=row.web_coverage, "
                            "a.attention_score=row.attention_score",
                            rows=[
                                {
                                    "asset_key": f"{engagement_id}:{asset['asset_id']}",
                                    "engagement_id": engagement_id,
                                    "asset_id": asset.get("asset_id"),
                                    "asset_type": asset.get("asset_type"),
                                    "value": asset.get("value"),
                                    "status": asset.get("status"),
                                    "ownership_confidence": asset.get("ownership_confidence"),
                                    "risk_flags": list(asset.get("risk_flags") or ()),
                                    "web_coverage": asset.get("web_coverage"),
                                    "attention_score": int(asset.get("attention_score") or 0),
                                }
                                for asset in assets
                            ],
                        )
                    if services:
                        tx.run(
                            "UNWIND $rows AS row "
                            "MERGE (s:NetsecService {service_key: row.service_key}) "
                            "SET s.engagement_id=row.engagement_id, s.service_id=row.service_id, "
                            "s.host=row.host, s.port=row.port, s.service=row.service, s.scheme=row.scheme, "
                            "s.url=row.url, s.status_code=row.status_code, s.title=row.title, "
                            "s.technologies=row.technologies",
                            rows=[
                                {
                                    "service_key": f"{engagement_id}:{service['service_id']}",
                                    "engagement_id": engagement_id,
                                    "service_id": service.get("service_id"),
                                    "host": service.get("host"),
                                    "port": service.get("port"),
                                    "service": service.get("service"),
                                    "scheme": service.get("scheme"),
                                    "url": service.get("url"),
                                    "status_code": service.get("status_code"),
                                    "title": service.get("title"),
                                    "technologies": list(service.get("technologies") or ()),
                                }
                                for service in services
                            ],
                        )
                    if findings:
                        tx.run(
                            "UNWIND $rows AS row "
                            "MERGE (f:NetsecFinding {finding_key: row.finding_key}) "
                            "SET f.engagement_id=row.engagement_id, f.finding_id=row.finding_id, "
                            "f.title=row.title, f.category=row.category, f.channel_type=row.channel_type, "
                            "f.url=row.url, f.param=row.param, f.method=row.method, "
                            "f.severity_signal=row.severity_signal, f.validation_tool=row.validation_tool",
                            rows=[
                                {
                                    "finding_key": f"{engagement_id}:{finding['finding_id']}",
                                    "engagement_id": engagement_id,
                                    "finding_id": finding.get("finding_id"),
                                    "title": finding.get("title"),
                                    "category": finding.get("category"),
                                    "channel_type": finding.get("channel_type"),
                                    "url": finding.get("url"),
                                    "param": finding.get("param"),
                                    "method": finding.get("method"),
                                    "severity_signal": finding.get("severity_signal"),
                                    "validation_tool": finding.get("validation_tool"),
                                }
                                for finding in findings
                            ],
                        )
                    if attack_paths:
                        tx.run(
                            "UNWIND $rows AS row "
                            "MERGE (p:NetsecAttackPath {path_key: row.path_key}) "
                            "SET p.engagement_id=row.engagement_id, p.path_id=row.path_id, "
                            "p.title=row.title, p.priority=row.priority, p.confidence=row.confidence, "
                            "p.rationale=row.rationale, p.chain=row.chain, "
                            "p.validation_sequence=row.validation_sequence",
                            rows=[
                                {
                                    "path_key": f"{engagement_id}:{path['path_id']}",
                                    "engagement_id": engagement_id,
                                    "path_id": path.get("path_id"),
                                    "title": path.get("title"),
                                    "priority": path.get("priority"),
                                    "confidence": float(path.get("confidence") or 0.0),
                                    "rationale": path.get("rationale"),
                                    "chain": [
                                        {
                                            "order": step.get("order"),
                                            "kind": step.get("kind"),
                                            "value": step.get("value"),
                                            "asset_id": step.get("asset_id"),
                                        }
                                        for step in (path.get("chain") or ())
                                    ],
                                    "validation_sequence": [
                                        {
                                            "tool": step.get("tool"),
                                            "gate": step.get("gate"),
                                            "command": step.get("command"),
                                        }
                                        for step in (path.get("validation_sequence") or ())
                                    ],
                                }
                                for path in attack_paths
                            ],
                        )
                    if relations:
                        # Endpoints come from four namespaces (assets, services, findings, paths).
                        # Merging every endpoint as NetsecAsset invented a skeleton node -- with
                        # no readable property at all -- for each service/finding target, which is
                        # what the relationship expansion then showed as bare nodes.  Dispatch on
                        # the namespace, link the node that exists, and skip ids we hold no row
                        # for rather than inventing one.
                        endpoint_kinds: dict[str, tuple[str, str]] = {}
                        for item in assets:
                            endpoint_kinds[f"{engagement_id}:{item['asset_id']}"] = ("NetsecAsset", "asset_key")
                        for item in services:
                            endpoint_kinds[f"{engagement_id}:{item['service_id']}"] = ("NetsecService", "service_key")
                        for item in findings:
                            endpoint_kinds[f"{engagement_id}:{item['finding_id']}"] = ("NetsecFinding", "finding_key")
                        for item in attack_paths:
                            endpoint_kinds[f"{engagement_id}:{item['path_id']}"] = ("NetsecAttackPath", "path_key")
                        grouped_relations: dict[tuple[tuple[str, str], tuple[str, str]], list[dict[str, Any]]] = {}
                        for relation in relations:
                            from_key = f"{engagement_id}:{relation['from_asset_id']}"
                            to_key = f"{engagement_id}:{relation['to_asset_id']}"
                            left = endpoint_kinds.get(from_key)
                            right = endpoint_kinds.get(to_key)
                            if left is None or right is None:
                                continue
                            grouped_relations.setdefault((left, right), []).append(
                                {
                                    "from_key": from_key,
                                    "to_key": to_key,
                                    "relation_key": f"{engagement_id}:{relation['relation_id']}",
                                    "engagement_id": engagement_id,
                                    "relation_type": relation.get("relation_type"),
                                    "confidence": float(relation.get("confidence") or 0.0),
                                }
                            )
                        for ((left_label, left_key), (right_label, right_key)), rows in grouped_relations.items():
                            tx.run(
                                "UNWIND $rows AS row "
                                f"MATCH (n1:{left_label} {{{left_key}: row.from_key}}) "
                                f"MATCH (n2:{right_label} {{{right_key}: row.to_key}}) "
                                "MERGE (n1)-[r:ASSET_RELATION {relation_key: row.relation_key}]->(n2) "
                                "SET r.engagement_id=row.engagement_id, r.relation_type=row.relation_type, "
                                "r.confidence=row.confidence",
                                rows=rows,
                            )
                    if services:
                        tx.run(
                            "UNWIND $rows AS row "
                            "MATCH (a:NetsecAsset {engagement_id: row.engagement_id, value: row.host}) "
                            "MATCH (s:NetsecService {service_key: row.service_key}) "
                            "MERGE (a)-[r:ASSET_HOSTS_SERVICE {service_key: row.service_key}]->(s) "
                            "SET r.engagement_id=row.engagement_id",
                            rows=[
                                {
                                    "engagement_id": engagement_id,
                                    "host": service.get("host"),
                                    "service_key": f"{engagement_id}:{service['service_id']}",
                                }
                                for service in services
                            ],
                        )
                    if findings:
                        tx.run(
                            "UNWIND $rows AS row "
                            "MATCH (a:NetsecAsset {engagement_id: row.engagement_id}) "
                            "WHERE row.host IS NOT NULL AND a.value = row.host "
                            "MATCH (f:NetsecFinding {finding_key: row.finding_key}) "
                            "MERGE (a)-[r:ASSET_HAS_FINDING {finding_key: row.finding_key}]->(f) "
                            "SET r.engagement_id=row.engagement_id",
                            rows=[
                                {
                                    "engagement_id": engagement_id,
                                    "host": _host_from_url(finding.get("url")),
                                    "finding_key": f"{engagement_id}:{finding['finding_id']}",
                                }
                                for finding in findings
                            ],
                        )
                    if attack_paths:
                        tx.run(
                            "UNWIND $rows AS row "
                            "MATCH (a:NetsecAsset {asset_key: row.asset_key}) "
                            "MATCH (p:NetsecAttackPath {path_key: row.path_key}) "
                            "MERGE (a)-[r:ASSET_IN_PATH {path_key: row.path_key}]->(p) "
                            "SET r.engagement_id=row.engagement_id, r.path_order=row.path_order",
                            rows=[
                                {
                                    "engagement_id": engagement_id,
                                    "asset_key": f"{engagement_id}:{asset_id}",
                                    "path_key": f"{engagement_id}:{path['path_id']}",
                                    "path_order": index + 1,
                                }
                                for path in attack_paths
                                for index, asset_id in enumerate(path.get("asset_ids") or ())
                            ],
                        )
                    # Cross-domain link: assets -> KnowledgeEntity by terms.
                    term_links: list[dict[str, Any]] = []
                    for asset in assets:
                        terms = _knowledge_link_terms(asset)
                        for term in terms:
                            term_links.append(
                                {
                                    "engagement_id": engagement_id,
                                    "asset_key": f"{engagement_id}:{asset['asset_id']}",
                                    "term": term,
                                }
                            )
                    if term_links:
                        tx.run(
                            "UNWIND $rows AS row "
                            "MATCH (a:NetsecAsset {asset_key: row.asset_key}) "
                            "MATCH (e:KnowledgeEntity) "
                            "WHERE e.name = row.term OR row.term IN e.aliases "
                            "MERGE (a)-[r:RELATES_TO {term: row.term, engagement_id: row.engagement_id}]->(e) "
                            "SET r.engagement_id=row.engagement_id",
                            rows=term_links,
                        )

                session.execute_write(write_graph)
        finally:
            driver.close()
        return {
            "asset_count": len(assets),
            "relation_count": len(relations),
            "service_count": len(services),
            "finding_count": len(findings),
            "attack_path_count": len(attack_paths),
        }

    def expand_asset_graph(
        self,
        *,
        engagement_id: str,
        asset_ids: tuple[str, ...],
        max_hops: int = 2,
    ) -> dict[str, Any]:
        """Expand from approved assets across asset/knowledge nodes and edges."""

        driver = self._driver()
        hop_limit = max(1, int(max_hops))
        try:
            with driver.session(database=self.database) as session:
                node_result = session.run(
                    "MATCH (start:NetsecAsset) "
                    "WHERE start.engagement_id=$engagement_id AND start.asset_id IN $asset_ids "
                    "MATCH path = (start)-[:ASSET_RELATION|ASSET_HOSTS_SERVICE|ASSET_HAS_FINDING"
                    f"|ASSET_IN_PATH|RELATES_TO*1..{hop_limit}]-(other) "
                    "UNWIND nodes(path) AS node "
                    "RETURN DISTINCT node",
                    engagement_id=engagement_id,
                    asset_ids=list(asset_ids),
                )
                nodes: list[dict[str, Any]] = []
                for record in node_result:
                    node = record["node"]
                    nodes.append(
                        {
                            "labels": list(node.labels) if hasattr(node, "labels") else [],
                            "properties": dict(node),
                        }
                    )
                edge_result = session.run(
                    "MATCH (start:NetsecAsset) "
                    "WHERE start.engagement_id=$engagement_id AND start.asset_id IN $asset_ids "
                    "MATCH path = (start)-[rel:ASSET_RELATION|ASSET_HOSTS_SERVICE|ASSET_HAS_FINDING"
                    f"|ASSET_IN_PATH|RELATES_TO*1..{hop_limit}]-(other) "
                    "UNWIND relationships(path) AS relationship "
                    # The endpoint nodes have to be returned explicitly: a node reached through
                    # `relationship.start_node` is a stub with no properties, so every endpoint
                    # label came back empty (and, before the display fallback was hardened, as a
                    # raw Neo4j element id).
                    "RETURN DISTINCT relationship, "
                    "startNode(relationship) AS from_node, endNode(relationship) AS to_node",
                    engagement_id=engagement_id,
                    asset_ids=list(asset_ids),
                )
                edges: list[dict[str, Any]] = []
                seen_edges: set[tuple[str, str, str]] = set()
                for record in edge_result:
                    relationship = record["relationship"]
                    edge_type = str(relationship.type)
                    from_node = record["from_node"]
                    to_node = record["to_node"]
                    start = _node_id_value(from_node)
                    end = _node_id_value(to_node)
                    key = (edge_type, start, end)
                    if key in seen_edges:
                        continue
                    seen_edges.add(key)
                    edges.append(
                        {
                            "type": edge_type,
                            "start": start,
                            "start_label": str(list(from_node.labels)[0] if from_node.labels else ""),
                            "start_value": _node_display_value(from_node),
                            "end": end,
                            "end_label": str(list(to_node.labels)[0] if to_node.labels else ""),
                            "end_value": _node_display_value(to_node),
                        }
                    )
        finally:
            driver.close()
        return {"engagement_id": engagement_id, "nodes": nodes, "edges": edges}

    def _driver(self):
        from neo4j import GraphDatabase

        return GraphDatabase.driver(
            self.uri,
            auth=(self.username, self.password or ""),
            encrypted=self.encrypted,
            connection_timeout=self.timeout_seconds,
        )


def _host_from_url(value: str | None) -> str | None:
    if not value:
        return None
    host = urlsplit(value if "://" in value else f"https://{value}").hostname
    return host.lower() if host else None


def _knowledge_link_terms(asset: dict[str, Any]) -> tuple[str, ...]:
    terms: list[str] = []
    for tech in (asset.get("technologies") or ()):
        if isinstance(tech, str) and tech.strip():
            terms.append(tech.strip().lower())
    for flag in (asset.get("risk_flags") or ()):
        if isinstance(flag, str) and flag.strip():
            terms.append(flag.strip().lower())
    return tuple(dict.fromkeys(terms))[:12]


def _node_id_value(node: Any) -> str:
    if node is None:
        return ""
    try:
        props = dict(node)
    except Exception:  # noqa: BLE001 - defensive for driver-version differences.
        return str(getattr(node, "element_id", node))
    for key in ("asset_id", "service_id", "finding_id", "path_id", "entity_id", "name", "value", "chunk_key"):
        value = props.get(key)
        if value:
            return str(value)
    element_id = getattr(node, "element_id", "")
    return str(element_id or node)


def _node_display_value(node: Any) -> str:
    """Return a human-readable value for graph nodes and edge endpoints.

    Asset/service/finding nodes carry readable properties (value/url/title/
    name/host:port); only fall back to internal ids (asset_id/element_id)
    when no readable property exists so the Cockpit never shows raw Neo4j
    element ids to the operator.
    """

    if node is None:
        return ""
    try:
        props = dict(node)
    except Exception:  # noqa: BLE001 - defensive for driver-version differences.
        return _node_id_value(node)
    for key in ("value", "url", "title", "name"):
        value = props.get(key)
        if value:
            return str(value)
    host = props.get("host")
    port = props.get("port")
    if host and port:
        return f"{host}:{port}"
    if host:
        return str(host)
    # A node that carries only its key is still readable ("<engagement>:url:…#<id>"); a raw
    # Neo4j element id ("4:uuid:123") is not, so it is never returned here -- the console shows
    # its own placeholder for an empty value instead of an internal id.
    for key in ("asset_key", "service_key", "finding_key", "path_key", "chunk_key"):
        value = props.get(key)
        if value:
            return str(value)
    return ""
