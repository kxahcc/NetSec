from __future__ import annotations

import hashlib
import logging
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Iterable, Protocol

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .llm_json import StructuredTextRunnable
from .models import (
    KnowledgeChunk,
    KnowledgeGraphCandidateStatus,
    KnowledgeGraphEntity,
    KnowledgeGraphRelation,
    KnowledgeQuery,
    KnowledgeSource,
)

_GRAPH_TOKEN = re.compile(r"[a-z0-9][a-z0-9_.:/-]{1,80}", re.IGNORECASE)
logger = logging.getLogger(__name__)
GRAPH_ONTOLOGY_VERSION = "netsec-knowledge-ontology/1"
GRAPH_EXTRACTION_PROMPT_VERSION = "netsec-knowledge-graph-extraction/1"
GRAPH_ENTITY_TYPES = frozenset(
    {
        "technology",
        "service",
        "product",
        "version",
        "vulnerability",
        "cve",
        "attack_technique",
        "prerequisite",
        "tool",
        "validation_method",
        "observation_type",
        "evidence_requirement",
        "remediation",
        "concept",
    }
)
GRAPH_RELATION_TYPES = frozenset(
    {
        "affected_by",
        "detected_by",
        "enables",
        "has_version",
        "mitigated_by",
        "produces_evidence",
        "related_to",
        "requires",
        "runs_on",
        "uses",
        "validated_by",
    }
)


class KnowledgeGraphEntityProposal(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    key: str = Field(min_length=1, max_length=96)
    entity_type: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=256)
    aliases: tuple[str, ...] = Field(default_factory=tuple, max_length=20)
    # Empty spans are tolerated at the schema layer so one uncitable entity
    # does not fail a whole extraction batch; _candidate_validation_errors
    # rejects them explicitly and keeps the suggestion visible for review.
    span_text: str = Field(default="", max_length=1000)
    span_start: int | None = Field(default=None, ge=0)
    span_end: int | None = Field(default=None, ge=1)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)

    @field_validator("key", "entity_type", "name", mode="before")
    @classmethod
    def normalize_required_text(cls, value: object) -> str:
        normalized = " ".join(str(value or "").strip().split()).lower()
        if not normalized:
            raise ValueError("graph proposal values must not be empty")
        return normalized

    @field_validator("aliases", mode="before")
    @classmethod
    def normalize_aliases(cls, value: object) -> tuple[str, ...]:
        if value is None:
            return ()
        if isinstance(value, str):
            value = (value,)
        return tuple(sorted({" ".join(str(item).split()).lower() for item in value if str(item).strip()}))[:20]


class KnowledgeGraphRelationProposal(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    subject_key: str = Field(min_length=1, max_length=96)
    predicate: str = Field(min_length=1, max_length=96)
    object_key: str = Field(min_length=1, max_length=96)
    span_text: str = Field(default="", max_length=1000)
    span_start: int | None = Field(default=None, ge=0)
    span_end: int | None = Field(default=None, ge=1)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)

    @field_validator("subject_key", "predicate", "object_key", mode="before")
    @classmethod
    def normalize_relation_text(cls, value: object) -> str:
        normalized = " ".join(str(value or "").strip().split()).lower()
        if not normalized:
            raise ValueError("graph relation proposal values must not be empty")
        return normalized


class KnowledgeGraphExtractionProposal(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    entities: tuple[KnowledgeGraphEntityProposal, ...] = Field(default_factory=tuple, max_length=80)
    relations: tuple[KnowledgeGraphRelationProposal, ...] = Field(default_factory=tuple, max_length=120)


class KnowledgeGraphExtractionBatchItem(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    chunk_id: str = Field(min_length=1, max_length=220)
    proposal: KnowledgeGraphExtractionProposal


class KnowledgeGraphExtractionBatchProposal(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    items: tuple[KnowledgeGraphExtractionBatchItem, ...] = Field(default_factory=tuple, max_length=32)


class GraphExtractionRunnable(Protocol):
    def invoke(self, input: dict[str, Any]) -> Any: ...


@dataclass(frozen=True)
class GraphCandidateRecord:
    candidate_id: str
    source_id: str
    version: str
    chunk_id: str
    candidate_kind: str
    status: KnowledgeGraphCandidateStatus
    confidence: float
    model: str
    prompt_version: str
    ontology_version: str
    payload: dict[str, Any]
    validation_errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class GraphEntityRecord:
    entity_id: str
    entity_type: str
    name: str
    aliases: tuple[str, ...]
    metadata: dict[str, Any]


@dataclass(frozen=True)
class GraphMentionRecord:
    source_id: str
    version: str
    chunk_id: str
    entity_id: str
    provenance: str


@dataclass(frozen=True)
class GraphRelationRecord:
    relation_id: str
    source_id: str
    version: str
    chunk_id: str | None
    subject_entity_id: str
    predicate: str
    object_entity_id: str
    confidence: float
    provenance: dict[str, Any]


@dataclass(frozen=True)
class GraphIndexRecords:
    entities: tuple[GraphEntityRecord, ...]
    mentions: tuple[GraphMentionRecord, ...]
    relations: tuple[GraphRelationRecord, ...]


@dataclass(frozen=True)
class GraphExpansion:
    reasons_by_chunk: dict[tuple[str, str, str], tuple[str, ...]]
    direct_entity_count: int = 0
    expanded_entity_count: int = 0
    relation_hop_count: int = 0


def _normalize_graph_proposal(payload: dict[str, Any]) -> dict[str, Any]:
    """Map common model field-name variants onto the extraction schema.

    Reasoning models frequently rename schema keys (id/type/span instead of
    key/entity_type/span_text, or from/to instead of subject_key/object_key).
    The prompt requests exact names; this normalizer makes the lane resilient
    to harmless renames instead of failing the whole extraction.
    """

    entities = payload.get("entities") or payload.get("nodes") or ()
    relations = payload.get("relations") or payload.get("edges") or ()
    normalized_entities: list[dict[str, Any]] = []
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        key = (
            entity.get("key")
            or entity.get("id")
            or entity.get("name")
            or entity.get("label")
            or entity.get("entity")
            or entity.get("title")
            or ""
        )
        entity_type = entity.get("entity_type") or entity.get("entityType") or entity.get("type") or ""
        name = entity.get("name") or entity.get("label") or entity.get("entity") or entity.get("title") or key
        aliases = entity.get("aliases") or entity.get("alias") or entity.get("synonyms") or ()
        if isinstance(aliases, str):
            aliases = (aliases,) if aliases else ()
        span_text = (
            entity.get("span_text")
            or entity.get("span")
            or entity.get("quote")
            or entity.get("evidence")
            or entity.get("source_span")
            or ""
        )
        span_start = entity.get("span_start")
        if span_start is None:
            span_start = entity.get("start") or entity.get("start_offset")
        span_end = entity.get("span_end")
        if span_end is None:
            span_end = entity.get("end") or entity.get("end_offset")
        confidence = entity.get("confidence")
        if confidence is None:
            confidence = entity.get("score")
        normalized_entity = {
            "key": key,
            "entity_type": entity_type,
            "name": name,
            "aliases": list(aliases),
            "span_text": span_text,
            "span_start": span_start,
            "span_end": span_end,
        }
        if confidence is not None:
            normalized_entity["confidence"] = confidence
        normalized_entities.append(normalized_entity)
    normalized_relations: list[dict[str, Any]] = []
    for relation in relations:
        if not isinstance(relation, dict):
            continue
        subject_key = (
            relation.get("subject_key")
            or relation.get("from")
            or relation.get("subject")
            or relation.get("source")
            or ""
        )
        object_key = (
            relation.get("object_key")
            or relation.get("to")
            or relation.get("object")
            or relation.get("target")
            or ""
        )
        predicate = (
            relation.get("predicate")
            or relation.get("relation")
            or relation.get("relationship")
            or relation.get("type")
            or ""
        )
        span_text = (
            relation.get("span_text")
            or relation.get("span")
            or relation.get("quote")
            or relation.get("evidence")
            or relation.get("source_span")
            or ""
        )
        span_start = relation.get("span_start")
        if span_start is None:
            span_start = relation.get("start") or relation.get("start_offset")
        span_end = relation.get("span_end")
        if span_end is None:
            span_end = relation.get("end") or relation.get("end_offset")
        confidence = relation.get("confidence")
        if confidence is None:
            confidence = relation.get("score")
        normalized_relation = {
            "subject_key": subject_key,
            "predicate": predicate,
            "object_key": object_key,
            "span_text": span_text,
            "span_start": span_start,
            "span_end": span_end,
        }
        if confidence is not None:
            normalized_relation["confidence"] = confidence
        normalized_relations.append(normalized_relation)
    return {"entities": normalized_entities, "relations": normalized_relations}


def _normalize_graph_batch_proposal(payload: dict[str, Any]) -> dict[str, Any]:
    items = payload.get("items") or payload.get("results") or payload.get("chunks") or ()
    normalized_items: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        chunk_id = item.get("chunk_id") or item.get("id") or ""
        proposal = item.get("proposal") or item.get("graph") or {}
        if not isinstance(proposal, dict):
            proposal = {}
        normalized_items.append(
            {
                "chunk_id": chunk_id,
                "proposal": _normalize_graph_proposal(proposal),
            }
        )
    return {"items": normalized_items}


def build_langchain_graph_extractor(chat_model: Any, *, batch_mode: bool = False) -> GraphExtractionRunnable:
    """Build a structured graph-candidate extractor using LangChain tool/schema output."""

    from langchain_core.prompts import ChatPromptTemplate

    if batch_mode:
        prompt = ChatPromptTemplate.from_messages(
            [
                (
                    "system",
                    "Extract cybersecurity knowledge graph candidates from the supplied chunks. "
                    "Every entity and relation must quote an exact source span from its own chunk. Use only the "
                    "supplied entity types and relation predicates. A relation must refer to entity keys from the "
                    "same chunk's response. Do not infer a target observation, successful exploit, credential, or "
                    "fact that is absent from the chunk. Return exactly one item per input chunk, echoing its "
                    "chunk_id verbatim. Return a single JSON object with one key named items; each item has two "
                    "keys named chunk_id and proposal; each proposal has two keys named entities and relations. "
                    "Use exactly the field names in this example and do not rename them: "
                    '{{"items": [{{"chunk_id": "<verbatim chunk id from the ### chunk_id line>", "proposal": '
                    '{{"entities": [{{"key": "xss", "entity_type": "vulnerability", "name": "cross-site scripting", '
                    '"aliases": [], "span_text": "Cross-site scripting (XSS)", "span_start": null, "span_end": null, '
                    '"confidence": 0.95}}], "relations": [{{"subject_key": "xss", "predicate": "detected_by", '
                    '"object_key": "browser_verify", "span_text": "verify with browser_verify", "span_start": null, '
                    '"span_end": null, "confidence": 0.9}}]}}]}}. '
                    "span_start and span_end may be null; set them to real character offsets only when you are sure. "
                    "If a chunk has no candidates, return it with empty entities and relations. Do not explain; "
                    "return the JSON object only, with no markdown fences and no prose outside it.",
                ),
                (
                    "human",
                    "Source: {source_id}@{version}\n"
                    "Allowed entity types: {entity_types}\nAllowed predicates: {relation_types}\n\n"
                    "Chunks:\n{chunk_blocks}",
                ),
            ]
        )
        return StructuredTextRunnable(
            prompt | chat_model,
            KnowledgeGraphExtractionBatchProposal,
            normalize=_normalize_graph_batch_proposal,
        )

    prompt = ChatPromptTemplate.from_messages(
        [
            (
                "system",
                "Extract cybersecurity knowledge graph candidates from exactly one cited chunk. "
                "Every entity and relation must quote an exact source span. Use only the supplied entity types and "
                "relation predicates. A relation must refer to entity keys from the same response. Do not infer a "
                "target observation, successful exploit, credential, or fact that is absent from the chunk. Return "
                "a single JSON object with two keys named entities and relations. Each entity has keys named key, "
                "entity_type, name, aliases, span_text, span_start, span_end and confidence. Each relation has keys "
                "named subject_key, predicate, object_key, span_text, span_start, span_end and confidence. Use "
                "exactly the field names in this example and do not rename them: "
                '{{"entities": [{{"key": "xss", "entity_type": "vulnerability", "name": "cross-site scripting", '
                '"aliases": [], "span_text": "Cross-site scripting (XSS)", "span_start": null, "span_end": null, '
                '"confidence": 0.95}}], "relations": [{{"subject_key": "xss", "predicate": "detected_by", '
                '"object_key": "browser_verify", "span_text": "verify with browser_verify", "span_start": null, '
                '"span_end": null, "confidence": 0.9}}]}}. '
                "span_start and span_end may be null; set them to real character offsets only when you are sure. "
                "If there are no candidates, return empty arrays. Do not explain; return the JSON object only, with "
                "no markdown fences and no prose outside it.",
            ),
            (
                "human",
                "Source: {source_id}@{version}\nChunk: {chunk_id}\nTitle: {title}\n"
                "Allowed entity types: {entity_types}\nAllowed predicates: {relation_types}\n\n{chunk_text}",
            ),
        ]
    )
    return StructuredTextRunnable(
        prompt | chat_model,
        KnowledgeGraphExtractionProposal,
        normalize=_normalize_graph_proposal,
    )


def graph_candidate_records_for_chunks(
    source: KnowledgeSource,
    chunks: Iterable[KnowledgeChunk],
    *,
    runnable: GraphExtractionRunnable,
    model_name: str,
    prompt_version: str = GRAPH_EXTRACTION_PROMPT_VERSION,
    ontology_version: str = GRAPH_ONTOLOGY_VERSION,
    entity_confirm_threshold: float = 0.85,
    relation_confirm_threshold: float = 0.90,
    max_workers: int = 1,
    batch_size: int = 1,
    failures: dict[str, str] | None = None,
    extraction_retries: int = 1,
) -> tuple[GraphCandidateRecord, ...]:
    """Extract, validate and normalize LLM graph proposals without promoting unsupported facts."""

    chunks = tuple(chunks)

    def _run_extraction(
        extractor: Any,
        chunk: KnowledgeChunk | tuple[KnowledgeChunk, ...],
    ) -> tuple[GraphCandidateRecord, ...]:
        """Run one extraction with a bounded retry and never fail the lane.

        A single chunk whose model output is malformed should not discard the
        candidates produced for the rest of the document.  Failures are
        reported through the optional ``failures`` map so ingestion can surface
        partial coverage instead of a silent success.
        """

        attempts = 0
        while True:
            try:
                return extractor(chunk)
            except Exception as exc:  # noqa: BLE001 - derived lane must be resilient.
                attempts += 1
                if attempts > extraction_retries:
                    if isinstance(chunk, tuple):
                        label = ",".join(item.chunk_id for item in chunk)
                    else:
                        label = chunk.chunk_id
                    message = f"{type(exc).__name__}: {str(exc)[:300]}"
                    if failures is not None:
                        failures[label] = message
                    logger.warning("graph candidate extraction failed for %s: %s", label, message)
                    return ()

    def _records_for_chunk(
        chunk: KnowledgeChunk,
        proposal: KnowledgeGraphExtractionProposal,
    ) -> tuple[GraphCandidateRecord, ...]:
        records: list[GraphCandidateRecord] = []
        entity_records: dict[str, GraphCandidateRecord] = {}
        entity_ids_by_key: dict[str, str] = {}
        for entity in proposal.entities:
            errors = _candidate_validation_errors(
                chunk.text,
                span_text=entity.span_text,
                span_start=entity.span_start,
                span_end=entity.span_end,
            )
            if entity.entity_type not in GRAPH_ENTITY_TYPES:
                errors.append(f"entity_type_not_in_ontology:{entity.entity_type}")
            entity_id = graph_entity_id(entity.entity_type, entity.name)
            status = _candidate_status(
                confidence=entity.confidence,
                threshold=entity_confirm_threshold,
                validation_errors=errors,
            )
            record = GraphCandidateRecord(
                candidate_id=_graph_candidate_id(source, chunk, "entity", entity.key),
                source_id=source.source_id,
                version=source.version,
                chunk_id=chunk.chunk_id,
                candidate_kind="entity",
                status=status,
                confidence=entity.confidence,
                model=model_name[:200],
                prompt_version=prompt_version,
                ontology_version=ontology_version,
                payload={
                    "key": entity.key,
                    "entity_id": entity_id,
                    "entity_type": entity.entity_type,
                    "name": entity.name,
                    "aliases": list(entity.aliases),
                    "span_text": entity.span_text,
                    "span_start": entity.span_start,
                    "span_end": entity.span_end,
                },
                validation_errors=tuple(errors),
            )
            entity_records[entity.key] = record
            entity_ids_by_key[entity.key] = entity_id
            records.append(record)
        for index, relation in enumerate(proposal.relations):
            errors = _candidate_validation_errors(
                chunk.text,
                span_text=relation.span_text,
                span_start=relation.span_start,
                span_end=relation.span_end,
            )
            if relation.predicate not in GRAPH_RELATION_TYPES:
                errors.append(f"predicate_not_in_ontology:{relation.predicate}")
            subject_record = entity_records.get(relation.subject_key)
            object_record = entity_records.get(relation.object_key)
            if subject_record is None:
                errors.append(f"subject_key_missing:{relation.subject_key}")
            if object_record is None:
                errors.append(f"object_key_missing:{relation.object_key}")
            if subject_record is not None and subject_record.status is not KnowledgeGraphCandidateStatus.CONFIRMED:
                errors.append(f"subject_not_confirmed:{relation.subject_key}")
            if object_record is not None and object_record.status is not KnowledgeGraphCandidateStatus.CONFIRMED:
                errors.append(f"object_not_confirmed:{relation.object_key}")
            subject_entity_id = entity_ids_by_key.get(relation.subject_key, "")
            object_entity_id = entity_ids_by_key.get(relation.object_key, "")
            status = _candidate_status(
                confidence=relation.confidence,
                threshold=relation_confirm_threshold,
                validation_errors=errors,
            )
            relation_seed = "|".join(
                (
                    source.source_id,
                    source.version,
                    chunk.chunk_id,
                    subject_entity_id,
                    relation.predicate,
                    object_entity_id,
                )
            )
            records.append(
                GraphCandidateRecord(
                    candidate_id=_graph_candidate_id(source, chunk, "relation", f"{index}:{relation_seed}"),
                    source_id=source.source_id,
                    version=source.version,
                    chunk_id=chunk.chunk_id,
                    candidate_kind="relation",
                    status=status,
                    confidence=relation.confidence,
                    model=model_name[:200],
                    prompt_version=prompt_version,
                    ontology_version=ontology_version,
                    payload={
                        "relation_id": f"rel:{hashlib.sha256(relation_seed.encode('utf-8')).hexdigest()[:48]}",
                        "subject_key": relation.subject_key,
                        "subject_entity_id": subject_entity_id,
                        "predicate": relation.predicate,
                        "object_key": relation.object_key,
                        "object_entity_id": object_entity_id,
                        "span_text": relation.span_text,
                        "span_start": relation.span_start,
                        "span_end": relation.span_end,
                    },
                    validation_errors=tuple(errors),
                )
            )
        return tuple(records)

    def _extract_chunk(chunk: KnowledgeChunk) -> tuple[GraphCandidateRecord, ...]:
        raw = runnable.invoke(
            {
                "source_id": source.source_id,
                "version": source.version,
                "chunk_id": chunk.chunk_id,
                "title": chunk.title,
                "entity_types": ", ".join(sorted(GRAPH_ENTITY_TYPES)),
                "relation_types": ", ".join(sorted(GRAPH_RELATION_TYPES)),
                "chunk_text": chunk.text[:2500],
            }
        )
        proposal = (
            raw
            if isinstance(raw, KnowledgeGraphExtractionProposal)
            else KnowledgeGraphExtractionProposal.model_validate(raw)
        )
        return _records_for_chunk(chunk, proposal)

    def _extract_batch(batch: tuple[KnowledgeChunk, ...]) -> tuple[GraphCandidateRecord, ...]:
        chunk_blocks = "\n\n".join(
            f"### chunk_id: {chunk.chunk_id}\nTitle: {chunk.title}\n{chunk.text[:2500]}"
            for chunk in batch
        )
        raw = runnable.invoke(
            {
                "source_id": source.source_id,
                "version": source.version,
                "entity_types": ", ".join(sorted(GRAPH_ENTITY_TYPES)),
                "relation_types": ", ".join(sorted(GRAPH_RELATION_TYPES)),
                "chunk_blocks": chunk_blocks,
            }
        )
        parsed = (
            raw
            if isinstance(raw, KnowledgeGraphExtractionBatchProposal)
            else KnowledgeGraphExtractionBatchProposal.model_validate(raw)
        )
        by_chunk_id = {item.chunk_id: item.proposal for item in parsed.items}
        records: list[GraphCandidateRecord] = []
        for chunk in batch:
            proposal = by_chunk_id.get(chunk.chunk_id)
            if proposal is not None:
                records.extend(_records_for_chunk(chunk, proposal))
        return tuple(records)

    if batch_size <= 1:
        if max_workers <= 1:
            extracted = tuple(_run_extraction(_extract_chunk, chunk) for chunk in chunks)
        else:
            with ThreadPoolExecutor(max_workers=max_workers) as pool:
                extracted = tuple(pool.map(lambda chunk: _run_extraction(_extract_chunk, chunk), chunks))
        return tuple(record for records in extracted for record in records)

    batches = tuple(
        tuple(chunks[index : index + batch_size])
        for index in range(0, len(chunks), batch_size)
    )
    if max_workers <= 1:
        extracted = tuple(_run_extraction(_extract_batch, batch) for batch in batches)
    else:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            extracted = tuple(pool.map(lambda batch: _run_extraction(_extract_batch, batch), batches))
    return tuple(record for records in extracted for record in records)


def graph_records_from_confirmed_candidates(
    candidates: Iterable[GraphCandidateRecord],
) -> GraphIndexRecords:
    """Convert only validated confirmed candidates into the published graph projection."""

    candidate_rows = tuple(candidates)
    confirmed_entity_ids = {
        str(candidate.payload.get("entity_id") or "")
        for candidate in candidate_rows
        if candidate.status is KnowledgeGraphCandidateStatus.CONFIRMED
        and candidate.candidate_kind == "entity"
        and candidate.payload.get("entity_id")
    }
    entities: dict[str, GraphEntityRecord] = {}
    mentions: dict[tuple[str, str, str, str], GraphMentionRecord] = {}
    relations: dict[str, GraphRelationRecord] = {}
    for candidate in candidate_rows:
        if candidate.status is not KnowledgeGraphCandidateStatus.CONFIRMED:
            continue
        payload = candidate.payload
        provenance = {
            "kind": "llm_candidate_confirmed",
            "candidate_id": candidate.candidate_id,
            "model": candidate.model,
            "prompt_version": candidate.prompt_version,
            "ontology_version": candidate.ontology_version,
            "span_text": payload.get("span_text") or "",
            "span_start": payload.get("span_start"),
            "span_end": payload.get("span_end"),
        }
        if candidate.candidate_kind == "entity":
            entity_id = str(payload.get("entity_id") or "")
            if not entity_id:
                continue
            entities[entity_id] = GraphEntityRecord(
                entity_id=entity_id,
                entity_type=str(payload.get("entity_type") or "concept"),
                name=str(payload.get("name") or ""),
                aliases=tuple(str(item) for item in (payload.get("aliases") or ())),
                metadata=provenance,
            )
            mention = GraphMentionRecord(
                source_id=candidate.source_id,
                version=candidate.version,
                chunk_id=candidate.chunk_id,
                entity_id=entity_id,
                provenance="llm_candidate_confirmed",
            )
            mentions[(mention.source_id, mention.version, mention.chunk_id, mention.entity_id)] = mention
        elif candidate.candidate_kind == "relation":
            relation_id = str(payload.get("relation_id") or "")
            subject = str(payload.get("subject_entity_id") or "")
            target = str(payload.get("object_entity_id") or "")
            if (
                not relation_id
                or not subject
                or not target
                or subject not in confirmed_entity_ids
                or target not in confirmed_entity_ids
            ):
                continue
            relations[relation_id] = GraphRelationRecord(
                relation_id=relation_id,
                source_id=candidate.source_id,
                version=candidate.version,
                chunk_id=candidate.chunk_id,
                subject_entity_id=subject,
                predicate=str(payload.get("predicate") or "related_to"),
                object_entity_id=target,
                confidence=candidate.confidence,
                provenance=provenance,
            )
    return GraphIndexRecords(
        entities=tuple(sorted(entities.values(), key=lambda item: item.entity_id)),
        mentions=tuple(sorted(mentions.values(), key=lambda item: (item.source_id, item.version, item.chunk_id, item.entity_id))),
        relations=tuple(sorted(relations.values(), key=lambda item: item.relation_id)),
    )


def graph_records_for_source(
    source: KnowledgeSource,
    *,
    chunk_ids: Iterable[str],
    created_at: datetime,
) -> GraphIndexRecords:
    """Build graph records only from reviewed source structure and explicit graph frontmatter.

    The index never promotes unstructured prose or an LLM extraction into a durable relationship.  Sources can add
    explicit entities/relations in their Markdown frontmatter; applicability/tags are translated into transparent,
    source-provenanced nodes so existing knowledge participates immediately.
    """

    entities: dict[str, GraphEntityRecord] = {}
    entity_ids_by_name: dict[str, str] = {}

    def add_entity(entity_type: str, name: str, aliases: Iterable[str] = (), *, provenance: str) -> str:
        normalized_type = _normalize(entity_type) or "concept"
        normalized_name = _normalize(name)
        if not normalized_name:
            raise ValueError("knowledge graph entity name cannot be empty")
        entity_id = graph_entity_id(normalized_type, normalized_name)
        normalized_aliases = tuple(sorted({_normalize(alias) for alias in aliases if _normalize(alias)}))
        existing = entities.get(entity_id)
        if existing is None:
            entities[entity_id] = GraphEntityRecord(
                entity_id=entity_id,
                entity_type=normalized_type,
                name=normalized_name,
                aliases=normalized_aliases,
                metadata={"provenance": provenance},
            )
        else:
            entities[entity_id] = GraphEntityRecord(
                entity_id=existing.entity_id,
                entity_type=existing.entity_type,
                name=existing.name,
                aliases=tuple(sorted(set(existing.aliases) | set(normalized_aliases))),
                metadata=existing.metadata,
            )
        entity_ids_by_name.setdefault(normalized_name, entity_id)
        for alias in normalized_aliases:
            entity_ids_by_name.setdefault(alias, entity_id)
        return entity_id

    source_entity_id = add_entity("knowledge_source", source.source_id, aliases=(source.title,), provenance="source")
    applicability_entities: list[str] = []
    for entity_type, values in (
        ("technology", source.applies_to.technologies),
        ("service", source.applies_to.services),
        ("vulnerability_family", source.applies_to.vulnerability_families),
        ("asset_type", source.applies_to.asset_types),
        ("stage", source.applies_to.stages),
        ("tag", source.tags),
    ):
        applicability_entities.extend(
            add_entity(entity_type, value, provenance="frontmatter_applicability") for value in values
        )
    for entity in source.knowledge_graph.entities:
        applicability_entities.append(
            add_entity(entity.entity_type, entity.name, entity.aliases, provenance="frontmatter_graph")
        )

    relations: list[GraphRelationRecord] = []

    def add_relation(
        subject_entity_id: str,
        predicate: str,
        object_entity_id: str,
        *,
        confidence: float,
        provenance: dict[str, Any],
    ) -> None:
        normalized_predicate = _normalize(predicate)
        if not normalized_predicate:
            return
        relation_seed = "|".join(
            (source.source_id, source.version, subject_entity_id, normalized_predicate, object_entity_id)
        )
        relations.append(
            GraphRelationRecord(
                relation_id=f"rel:{hashlib.sha256(relation_seed.encode('utf-8')).hexdigest()[:48]}",
                source_id=source.source_id,
                version=source.version,
                chunk_id=None,
                subject_entity_id=subject_entity_id,
                predicate=normalized_predicate,
                object_entity_id=object_entity_id,
                confidence=float(confidence),
                provenance=provenance,
            )
        )

    for entity_id in sorted(set(applicability_entities)):
        add_relation(
            source_entity_id,
            "describes",
            entity_id,
            confidence=1.0,
            provenance={"kind": "source_applicability", "source_id": source.source_id},
        )
    for relation in source.knowledge_graph.relations:
        subject_entity_id = entity_ids_by_name.get(_normalize(relation.subject)) or add_entity(
            "concept", relation.subject, provenance="explicit_relation"
        )
        object_entity_id = entity_ids_by_name.get(_normalize(relation.object)) or add_entity(
            "concept", relation.object, provenance="explicit_relation"
        )
        applicability_entities.extend((subject_entity_id, object_entity_id))
        add_relation(
            subject_entity_id,
            relation.predicate,
            object_entity_id,
            confidence=relation.confidence,
            provenance={"kind": "explicit_relation", "source_id": source.source_id},
        )
    # Explicit relation endpoints are also source-provenanced applicability nodes.  Re-adding existing links is
    # harmless because relation_id is deterministic and deduplicated at return time.
    for entity_id in sorted(set(applicability_entities)):
        add_relation(
            source_entity_id,
            "describes",
            entity_id,
            confidence=1.0,
            provenance={"kind": "source_applicability", "source_id": source.source_id},
        )

    mention_entity_ids = tuple(sorted({source_entity_id, *applicability_entities}))
    mentions = tuple(
        GraphMentionRecord(
            source_id=source.source_id,
            version=source.version,
            chunk_id=chunk_id,
            entity_id=entity_id,
            provenance="source_frontmatter",
        )
        for chunk_id in chunk_ids
        for entity_id in mention_entity_ids
    )
    return GraphIndexRecords(
        entities=tuple(sorted(entities.values(), key=lambda item: item.entity_id)),
        mentions=mentions,
        relations=tuple(sorted({relation.relation_id: relation for relation in relations}.values(), key=lambda item: item.relation_id)),
    )


def expand_graph_records(
    query: KnowledgeQuery,
    *,
    entities: Iterable[GraphEntityRecord],
    mentions: Iterable[GraphMentionRecord],
    relations: Iterable[GraphRelationRecord],
    allowed_chunk_keys: set[tuple[str, str, str]] | None = None,
) -> GraphExpansion:
    """Resolve query entities and one typed relation hop into source-provenanced chunk candidates."""

    entity_by_id = {entity.entity_id: entity for entity in entities}
    query_terms = _query_terms(query)
    if not query_terms or not entity_by_id:
        return GraphExpansion(reasons_by_chunk={})
    direct: set[str] = set()
    for entity in entity_by_id.values():
        aliases = {entity.name, *entity.aliases}
        if aliases & query_terms:
            direct.add(entity.entity_id)
    if not direct:
        return GraphExpansion(reasons_by_chunk={})

    selected_reasons: dict[str, list[str]] = {
        entity_id: [f"graph:entity:{entity_by_id[entity_id].entity_type}:{entity_by_id[entity_id].name}"]
        for entity_id in direct
    }
    relation_hops = 0
    for relation in relations:
        if relation.subject_entity_id in direct and relation.object_entity_id in entity_by_id:
            neighbor = relation.object_entity_id
            selected_reasons.setdefault(neighbor, []).append(f"graph:relation:{relation.predicate}")
            relation_hops += 1
        if relation.object_entity_id in direct and relation.subject_entity_id in entity_by_id:
            neighbor = relation.subject_entity_id
            selected_reasons.setdefault(neighbor, []).append(f"graph:relation:{relation.predicate}")
            relation_hops += 1

    reasons_by_chunk: dict[tuple[str, str, str], list[str]] = {}
    for mention in mentions:
        chunk_key = (mention.source_id, mention.version, mention.chunk_id)
        if allowed_chunk_keys is not None and chunk_key not in allowed_chunk_keys:
            continue
        entity_reasons = selected_reasons.get(mention.entity_id)
        if not entity_reasons:
            continue
        reasons_by_chunk.setdefault(chunk_key, []).extend(entity_reasons)
    return GraphExpansion(
        reasons_by_chunk={key: tuple(dict.fromkeys(value)) for key, value in reasons_by_chunk.items()},
        direct_entity_count=len(direct),
        expanded_entity_count=len(selected_reasons),
        relation_hop_count=relation_hops,
    )


def graph_entity_id(entity_type: str, name: str) -> str:
    normalized = f"{_normalize(entity_type) or 'concept'}|{_normalize(name)}"
    return f"ent:{hashlib.sha256(normalized.encode('utf-8')).hexdigest()[:48]}"


def _query_terms(query: KnowledgeQuery) -> set[str]:
    values = [
        *query.technologies,
        *query.services,
        *query.vulnerability_families,
        *query.asset_types,
        *query.stages,
        *query.tags,
    ]
    terms = {_normalize(value) for value in values if _normalize(value)}
    terms.update(_normalize(match.group(0)) for match in _GRAPH_TOKEN.finditer(query.query))
    return {term for term in terms if term}


def _normalize(value: str) -> str:
    return str(value or "").strip().lower()


def _candidate_validation_errors(
    chunk_text: str,
    *,
    span_text: str,
    span_start: int | None,
    span_end: int | None,
) -> list[str]:
    errors: list[str] = []
    if not span_text:
        errors.append("span_not_found_in_chunk")
        return errors
    located_at = chunk_text.find(span_text)
    if located_at < 0:
        errors.append("span_not_found_in_chunk")
        return errors
    if span_start is not None and span_start != located_at:
        errors.append("span_start_mismatch")
    expected_end = located_at + len(span_text)
    if span_end is not None and span_end != expected_end:
        errors.append("span_end_mismatch")
    if span_start is not None and span_end is not None and span_end <= span_start:
        errors.append("span_range_invalid")
    return errors


def _candidate_status(
    *,
    confidence: float,
    threshold: float,
    validation_errors: list[str],
) -> KnowledgeGraphCandidateStatus:
    if validation_errors:
        invalid_schema = any(
            item.startswith(("span_", "entity_type_not_in_ontology", "predicate_not_in_ontology", "subject_key_missing", "object_key_missing"))
            for item in validation_errors
        )
        return KnowledgeGraphCandidateStatus.REJECTED if invalid_schema else KnowledgeGraphCandidateStatus.CANDIDATE
    return (
        KnowledgeGraphCandidateStatus.CONFIRMED
        if confidence >= threshold
        else KnowledgeGraphCandidateStatus.CANDIDATE
    )


def _graph_candidate_id(source: KnowledgeSource, chunk: KnowledgeChunk, kind: str, key: str) -> str:
    seed = "|".join((source.source_id, source.version, chunk.chunk_id, kind, key))
    return f"graphcand:{hashlib.sha256(seed.encode('utf-8')).hexdigest()[:48]}"
