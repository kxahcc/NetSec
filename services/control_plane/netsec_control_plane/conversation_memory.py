from __future__ import annotations

import hashlib
import json
import math
import threading
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from netsec_v2_contracts import AgentEvent


_EMBEDDING_CACHE: dict[str, tuple[float, ...]] = {}
_EMBEDDING_CACHE_LOCK = threading.Lock()


MemoryPriority = Literal["pinned", "hot", "warm", "deferred", "archived"]
MemoryRole = Literal["operator", "agent", "system", "tool"]


class ConversationMemoryQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_role: Literal["auto", "supervisor", "web_asset_intelligence", "host_pentest"] = "auto"
    mission_id: str = Field(default="", max_length=180)
    conversation_id: str = Field(default="", max_length=180)
    graph_run_id: str = Field(default="", max_length=180)
    query: str = Field(default="", max_length=500)
    asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    host_run_id: str | None = Field(default=None, max_length=180)
    tags: tuple[str, ...] = Field(default_factory=tuple)
    retrieval_mode: Literal["auto", "keyword", "hybrid"] = "auto"
    max_items: int = Field(default=32, ge=1, le=200)
    max_memory_tokens: int = Field(default=6000, ge=512, le=64000)
    include_deferred: bool = True
    include_annotations: bool = True


class ConversationMemoryAnnotation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    annotation_id: str
    source_memory_id: str
    source_event_id: str | None = None
    mission_id: str = Field(default="", max_length=180)
    conversation_id: str = Field(default="", max_length=180)
    graph_run_id: str = Field(default="", max_length=180)
    actor_id: str
    label: str
    note: str = ""
    priority_override: MemoryPriority | None = None
    tags: tuple[str, ...] = Field(default_factory=tuple)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ConversationMemoryAnnotateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_memory_id: str | None = Field(default=None, max_length=180)
    source_event_id: str | None = Field(default=None, max_length=180)
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    label: str = Field(default="operator_note", min_length=1, max_length=80)
    note: str = Field(default="", max_length=1000)
    priority_override: MemoryPriority | None = None
    pin: bool = False
    tags: tuple[str, ...] = Field(default_factory=tuple)


class ConversationMemoryItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    memory_id: str
    engagement_id: str
    mission_id: str = ""
    conversation_id: str = ""
    graph_run_id: str = ""
    source_event_id: str
    role: MemoryRole
    actor: str
    event_type: str
    channel: str
    summary: str
    detail: str = ""
    priority: MemoryPriority
    retained: bool = True
    retention_reason: str = ""
    token_estimate: int = Field(default=0, ge=0)
    tags: tuple[str, ...] = Field(default_factory=tuple)
    refs: tuple[str, ...] = Field(default_factory=tuple)
    target_asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    host_run_id: str | None = None
    plan_id: str | None = None
    annotations: tuple[ConversationMemoryAnnotation, ...] = Field(default_factory=tuple)
    created_at: datetime
    updated_at: datetime


class ConversationMemorySegment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    segment_id: str
    title: str
    priority: MemoryPriority
    summary: str
    item_ids: tuple[str, ...] = Field(default_factory=tuple)
    token_estimate: int = Field(default=0, ge=0)
    refs: tuple[str, ...] = Field(default_factory=tuple)
    reason: str = ""


class ConversationMemoryCacheSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cache_key: str
    enabled: bool = True
    source_event_ids: tuple[str, ...] = Field(default_factory=tuple)
    source_annotation_ids: tuple[str, ...] = Field(default_factory=tuple)
    token_policy: dict[str, Any] = Field(default_factory=dict)
    reusable_summaries: tuple[str, ...] = Field(default_factory=tuple)
    invalidation_signals: tuple[str, ...] = Field(default_factory=tuple)


class ConversationMemorySnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.conversation_memory/1"] = "netsec.conversation_memory/1"
    engagement_id: str
    mission_id: str = ""
    conversation_id: str = ""
    graph_run_id: str = ""
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    strategy: str = "event_sourced_priority_memory"
    query: ConversationMemoryQuery
    items: tuple[ConversationMemoryItem, ...] = Field(default_factory=tuple)
    retained_items: tuple[ConversationMemoryItem, ...] = Field(default_factory=tuple)
    deferred_items: tuple[ConversationMemoryItem, ...] = Field(default_factory=tuple)
    segments: tuple[ConversationMemorySegment, ...] = Field(default_factory=tuple)
    cache: ConversationMemoryCacheSnapshot
    metrics: dict[str, int | str | bool] = Field(default_factory=dict)
    warnings: tuple[str, ...] = Field(default_factory=tuple)
    recommended_actions: tuple[str, ...] = Field(default_factory=tuple)


class ConversationMemoryMutationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    annotation: ConversationMemoryAnnotation
    event: AgentEvent
    snapshot: ConversationMemorySnapshot


def build_conversation_memory_snapshot(
    *,
    engagement_id: str,
    events: tuple[AgentEvent, ...],
    query: ConversationMemoryQuery | None = None,
    embedding_provider: Any | None = None,
) -> ConversationMemorySnapshot:
    request = query or ConversationMemoryQuery()
    annotations = _annotations_from_events(events)
    raw_items = tuple(
        item
        for item in (_memory_item_for_event(engagement_id, event, annotations) for event in events)
        if item is not None
    )
    memory_ops = _memory_ops_from_events(events)
    if memory_ops.deleted_ids or memory_ops.merged_source_ids or memory_ops.corrected or memory_ops.merged_targets:
        by_id = {item.memory_id: item for item in raw_items}
        raw_items = tuple(
            item
            for item in raw_items
            if item.memory_id not in memory_ops.deleted_ids
            and item.memory_id not in memory_ops.merged_source_ids
        )
        raw_items = tuple(
            _apply_memory_ops(item, memory_ops, by_id=by_id)
            for item in raw_items
        )
    semantic_enabled = _semantic_mode_active(request, embedding_provider)
    filtered_items = _filter_items(raw_items, request, semantic_enabled=semantic_enabled)
    filtered_items, semantic_metrics = _semantic_rank_items(
        filtered_items,
        request,
        embedding_provider=embedding_provider if semantic_enabled else None,
    )
    retained_items, deferred_items = _fit_items_to_budget(filtered_items, request)
    if not request.include_annotations:
        filtered_items = _strip_annotations(filtered_items)
        retained_items = _strip_annotations(retained_items)
        deferred_items = _strip_annotations(deferred_items)
    segments = _segments_for_items(retained_items)
    cache = _cache_snapshot(
        engagement_id=engagement_id,
        query=request,
        retained_items=retained_items,
        deferred_items=deferred_items,
        annotations=annotations,
    )
    warnings = _warnings(request=request, items=filtered_items, retained=retained_items, deferred=deferred_items)
    semantic_warning = semantic_metrics.get("semantic_warning")
    if isinstance(semantic_warning, str) and semantic_warning:
        warnings = (*warnings, semantic_warning)
    return ConversationMemorySnapshot(
        engagement_id=engagement_id,
        mission_id=request.mission_id,
        conversation_id=request.conversation_id,
        graph_run_id=request.graph_run_id,
        query=request,
        items=filtered_items,
        retained_items=retained_items,
        deferred_items=deferred_items,
        segments=segments,
        cache=cache,
        metrics={
            "event_count": len(events),
            "memory_item_count": len(raw_items),
            "filtered_item_count": len(filtered_items),
            "retained_item_count": len(retained_items),
            "deferred_item_count": len(deferred_items),
            "segment_count": len(segments),
            "estimated_tokens": sum(item.token_estimate for item in filtered_items),
            "retained_tokens": sum(item.token_estimate for item in retained_items),
            "annotation_count": sum(len(item.annotations) for item in filtered_items),
            "overflow_state": "compress" if deferred_items else "ok",
            **semantic_metrics,
        },
        warnings=warnings,
        recommended_actions=_recommended_actions(request=request, retained=retained_items, deferred=deferred_items),
    )


def annotation_from_request(
    *,
    engagement_id: str,
    request: ConversationMemoryAnnotateRequest,
    mission_id: str = "",
    conversation_id: str = "",
    graph_run_id: str = "",
) -> ConversationMemoryAnnotation:
    source_event_id = request.source_event_id or ""
    source_memory_id = request.source_memory_id or _memory_id(source_event_id)
    if not source_memory_id:
        raise ValueError("source_memory_id or source_event_id is required")
    priority_override = "pinned" if request.pin else request.priority_override
    annotation_id = _stable_id(
        "memory.annotation",
        engagement_id,
        source_memory_id,
        request.actor_id,
        request.label,
        request.note,
        ",".join(request.tags),
        datetime.now(timezone.utc).isoformat(),
    )
    return ConversationMemoryAnnotation(
        annotation_id=annotation_id,
        source_memory_id=source_memory_id,
        source_event_id=source_event_id or None,
        mission_id=mission_id,
        conversation_id=conversation_id,
        graph_run_id=graph_run_id,
        actor_id=request.actor_id,
        label=request.label,
        note=request.note,
        priority_override=priority_override,
        tags=tuple(_dedupe([*request.tags, request.label])),
    )


def _memory_item_for_event(
    engagement_id: str,
    event: AgentEvent,
    annotations_by_memory_id: dict[str, tuple[ConversationMemoryAnnotation, ...]],
) -> ConversationMemoryItem | None:
    if event.event_type in {
        "conversation_memory.annotated",
        "conversation_memory.deleted",
        "conversation_memory.merged",
        "conversation_memory.corrected",
    }:
        return None
    payload = event.payload if isinstance(event.payload, dict) else {}
    summary = _event_summary(event, payload)
    if not summary:
        return None
    memory_id = _memory_id(event.event_id)
    annotations = annotations_by_memory_id.get(memory_id, ())
    priority = _priority_for_event(event, payload)
    override = _latest_priority_override(annotations)
    if override is not None:
        priority = override
    tags = _dedupe([*_event_tags(event, payload), *(tag for annotation in annotations for tag in annotation.tags)])
    refs = _dedupe([f"event:{event.event_id}", *_event_refs(event, payload)])
    target_asset_ids = tuple(_dedupe(_event_asset_ids(payload)))
    host_run_id = event.run_id or _payload_str(payload, "run_id")
    token_estimate = _estimate_tokens({"summary": summary, "payload": _payload_excerpt(payload), "annotations": annotations})
    return ConversationMemoryItem(
        memory_id=memory_id,
        engagement_id=engagement_id,
        mission_id=event.mission_id or "",
        conversation_id=event.conversation_id or "",
        graph_run_id=event.graph_run_id or "",
        source_event_id=event.event_id,
        role=_role_for_event(event),
        actor=event.actor,
        event_type=event.event_type,
        channel=_channel_for_event(event.event_type),
        summary=summary,
        detail=_detail_for_event(event, payload),
        priority=priority,
        retained=True,
        retention_reason=_retention_reason(priority, event.event_type),
        token_estimate=token_estimate,
        tags=tuple(tags),
        refs=tuple(refs),
        target_asset_ids=target_asset_ids,
        host_run_id=host_run_id,
        plan_id=_payload_str(payload, "plan_id"),
        annotations=annotations,
        created_at=event.created_at,
        updated_at=annotations[-1].created_at if annotations else event.created_at,
    )


def _annotations_from_events(events: tuple[AgentEvent, ...]) -> dict[str, tuple[ConversationMemoryAnnotation, ...]]:
    grouped: dict[str, list[ConversationMemoryAnnotation]] = {}
    for event in events:
        if event.event_type != "conversation_memory.annotated":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        raw = payload.get("annotation")
        if not isinstance(raw, dict):
            raw = payload
        try:
            annotation = ConversationMemoryAnnotation.model_validate(raw)
        except Exception:
            continue
        grouped.setdefault(annotation.source_memory_id, []).append(annotation)
    return {
        memory_id: tuple(sorted(items, key=lambda item: (item.created_at, item.annotation_id)))
        for memory_id, items in grouped.items()
    }


class _MemoryOps:
    def __init__(
        self,
        *,
        deleted_ids: set[str],
        merged_source_ids: set[str],
        merged_targets: dict[str, tuple[str, ...]],
        corrected: dict[str, str],
    ) -> None:
        self.deleted_ids = deleted_ids
        self.merged_source_ids = merged_source_ids
        self.merged_targets = merged_targets
        self.corrected = corrected


def _memory_ops_from_events(events: tuple[AgentEvent, ...]) -> _MemoryOps:
    deleted_ids: set[str] = set()
    corrected: dict[str, str] = {}
    merged_targets: dict[str, tuple[str, ...]] = {}
    merged_source_ids: set[str] = set()
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        event_type = event.event_type
        if event_type == "conversation_memory.deleted":
            memory_id = _payload_str(payload, "memory_id")
            if memory_id:
                deleted_ids.add(memory_id)
        elif event_type == "conversation_memory.corrected":
            memory_id = _payload_str(payload, "memory_id")
            corrected_summary = _payload_str(payload, "corrected_summary")
            if memory_id and corrected_summary:
                corrected[memory_id] = corrected_summary
        elif event_type == "conversation_memory.merged":
            target_memory_id = _payload_str(payload, "target_memory_id")
            source_memory_ids = tuple(_payload_list(payload, "source_memory_ids"))
            if target_memory_id and source_memory_ids:
                merged_targets[target_memory_id] = source_memory_ids
                merged_source_ids.update(source_memory_ids)
    return _MemoryOps(
        deleted_ids=deleted_ids,
        merged_source_ids=merged_source_ids,
        merged_targets=merged_targets,
        corrected=corrected,
    )


def _apply_memory_ops(
    item: ConversationMemoryItem,
    ops: _MemoryOps,
    *,
    by_id: dict[str, ConversationMemoryItem],
) -> ConversationMemoryItem:
    if item.memory_id in ops.corrected:
        item = item.model_copy(
            update={
                "summary": ops.corrected[item.memory_id],
                "tags": (*item.tags, "corrected"),
            }
        )
    source_ids = ops.merged_targets.get(item.memory_id)
    if source_ids:
        merged_summaries: list[str] = []
        for source_id in source_ids[:3]:
            source = by_id.get(source_id)
            if source is not None and source.summary:
                merged_summaries.append(_clip(source.summary, 200))
        if merged_summaries:
            item = item.model_copy(
                update={
                    "summary": item.summary + " [merged: " + " | ".join(merged_summaries) + "]",
                    "detail": (
                        item.detail + "\nMerged from: " + ", ".join(source_ids[:8])
                        if item.detail
                        else "Merged from: " + ", ".join(source_ids[:8])
                    ),
                    "tags": (*item.tags, "merged"),
                }
            )
    return item


def _filter_items(
    items: tuple[ConversationMemoryItem, ...],
    query: ConversationMemoryQuery,
    *,
    semantic_enabled: bool,
) -> tuple[ConversationMemoryItem, ...]:
    filtered: list[ConversationMemoryItem] = []
    query_text = query.query.strip().lower()
    tag_filter = {tag.lower() for tag in query.tags}
    asset_filter = set(query.asset_ids)
    use_keyword_only = bool(query_text) and not semantic_enabled
    for item in items:
        if query.mission_id and item.mission_id != query.mission_id:
            continue
        if query.conversation_id and item.conversation_id != query.conversation_id:
            continue
        if query.graph_run_id and item.graph_run_id != query.graph_run_id:
            continue
        if not query.include_deferred and item.priority == "deferred":
            continue
        if query.host_run_id and item.host_run_id != query.host_run_id:
            continue
        # Mission/conversation facts such as the operator intake and risk mode
        # are intentionally target-neutral.  Keep those shared facts when an
        # asset-scoped context is assembled; only exclude memory that is
        # explicitly bound to a different target.
        if asset_filter and item.target_asset_ids and not asset_filter.intersection(item.target_asset_ids):
            continue
        if tag_filter and not tag_filter.intersection(tag.lower() for tag in item.tags):
            continue
        if use_keyword_only:
            haystack = " ".join(
                [
                    item.summary,
                    item.detail,
                    item.event_type,
                    item.channel,
                    " ".join(item.tags),
                    " ".join(item.refs),
                    " ".join(annotation.note for annotation in item.annotations),
                ]
            ).lower()
            if query_text not in haystack:
                continue
        filtered.append(item)
    return tuple(sorted(filtered, key=lambda item: _item_sort_key(item, query.agent_role)))


def _semantic_mode_active(
    query: ConversationMemoryQuery,
    embedding_provider: Any | None,
) -> bool:
    if not query.query.strip():
        return False
    if query.retrieval_mode == "keyword":
        return False
    if query.retrieval_mode == "hybrid":
        return embedding_provider is not None
    return embedding_provider is not None and str(getattr(embedding_provider, "provider_name", "")) != "hash"


def _semantic_rank_items(
    items: tuple[ConversationMemoryItem, ...],
    query: ConversationMemoryQuery,
    *,
    embedding_provider: Any | None,
) -> tuple[tuple[ConversationMemoryItem, ...], dict[str, Any]]:
    query_text = query.query.strip()
    if not query_text:
        ranked = tuple(sorted(items, key=lambda item: _item_sort_key(item, query.agent_role))[: query.max_items])
        return ranked, {
            "retrieval_mode_used": "recent",
            "semantic_recall_used": False,
            "semantic_scored_count": 0,
            "semantic_keyword_hits": 0,
            "semantic_expansion_hits": 0,
        }
    if embedding_provider is None:
        ranked = tuple(sorted(items, key=lambda item: _item_sort_key(item, query.agent_role))[: query.max_items])
        return ranked, {
            "retrieval_mode_used": "keyword",
            "semantic_recall_used": False,
            "semantic_scored_count": 0,
            "semantic_keyword_hits": len(ranked),
            "semantic_expansion_hits": 0,
            "semantic_warning": (
                "Semantic memory recall is unavailable because no embedding provider is configured; "
                "fell back to keyword retrieval."
            ),
        }
    if str(getattr(embedding_provider, "provider_name", "")) == "hash":
        ranked = tuple(sorted(items, key=lambda item: _item_sort_key(item, query.agent_role))[: query.max_items])
        return ranked, {
            "retrieval_mode_used": "keyword",
            "semantic_recall_used": False,
            "semantic_scored_count": 0,
            "semantic_keyword_hits": len(ranked),
            "semantic_expansion_hits": 0,
            "semantic_warning": (
                "Semantic memory recall is unavailable because the configured embedding provider is the "
                "non-semantic hash fallback; fell back to keyword retrieval."
            ),
        }
    if not items:
        return (), {
            "retrieval_mode_used": "hybrid",
            "semantic_recall_used": True,
            "semantic_scored_count": 0,
            "semantic_keyword_hits": 0,
            "semantic_expansion_hits": 0,
        }
    haystacks: list[str] = []
    needed: list[tuple[ConversationMemoryItem, str, str]] = []
    for item in items:
        haystack = _semantic_haystack(item)
        cache_key = f"{item.memory_id}:{hashlib.sha256(haystack.encode('utf-8')).hexdigest()}"
        with _EMBEDDING_CACHE_LOCK:
            cached = _EMBEDDING_CACHE.get(cache_key)
        if cached is not None:
            continue
        needed.append((item, cache_key, haystack))
        haystacks.append(haystack)
    try:
        vectors = embedding_provider.embed_texts((query_text, *haystacks))
    except Exception as exc:  # noqa: BLE001 - embedding failure must not break memory assembly.
        ranked = tuple(sorted(items, key=lambda item: _item_sort_key(item, query.agent_role))[: query.max_items])
        return ranked, {
            "retrieval_mode_used": "keyword",
            "semantic_recall_used": False,
            "semantic_scored_count": 0,
            "semantic_keyword_hits": len(ranked),
            "semantic_expansion_hits": 0,
            "semantic_warning": f"Semantic memory recall failed ({type(exc).__name__}); fell back to keyword retrieval.",
        }
    if len(vectors) != len(haystacks) + 1:
        ranked = tuple(sorted(items, key=lambda item: _item_sort_key(item, query.agent_role))[: query.max_items])
        return ranked, {
            "retrieval_mode_used": "keyword",
            "semantic_recall_used": False,
            "semantic_scored_count": 0,
            "semantic_keyword_hits": len(ranked),
            "semantic_expansion_hits": 0,
            "semantic_warning": "Semantic memory recall returned an invalid vector count; fell back to keyword retrieval.",
        }
    query_vector = tuple(vectors[0])
    item_vectors: dict[str, tuple[float, ...]] = {}
    for index, (item, cache_key, _haystack) in enumerate(needed):
        vector = tuple(vectors[index + 1])
        item_vectors[item.memory_id] = vector
        with _EMBEDDING_CACHE_LOCK:
            _EMBEDDING_CACHE[cache_key] = vector
    scored: list[tuple[ConversationMemoryItem, float]] = []
    for item in items:
        vector = item_vectors.get(item.memory_id)
        if vector is None:
            haystack = _semantic_haystack(item)
            cache_key = f"{item.memory_id}:{hashlib.sha256(haystack.encode('utf-8')).hexdigest()}"
            with _EMBEDDING_CACHE_LOCK:
                vector = _EMBEDDING_CACHE.get(cache_key)
        if vector is None:
            continue
        score = _cosine_similarity(query_vector, tuple(vector))
        scored.append((item, score))
    lowered = query_text.lower()
    keyword_hits: list[tuple[ConversationMemoryItem, float]] = []
    semantic_hits: list[tuple[ConversationMemoryItem, float]] = []
    for item, score in scored:
        haystack = " ".join(
            [
                item.summary,
                item.detail,
                item.event_type,
                item.channel,
                " ".join(item.tags),
                " ".join(annotation.note for annotation in item.annotations),
            ]
        ).lower()
        target = keyword_hits if lowered in haystack else semantic_hits
        target.append((item, score))
    keyword_hits.sort(key=lambda pair: pair[1], reverse=True)
    semantic_hits.sort(key=lambda pair: pair[1], reverse=True)
    ranked = tuple(item for item, _score in [*keyword_hits, *semantic_hits][: query.max_items])
    return ranked, {
        "retrieval_mode_used": "hybrid",
        "semantic_recall_used": True,
        "semantic_scored_count": len(scored),
        "semantic_cached_items": len(items) - len(needed),
        "semantic_keyword_hits": len(keyword_hits),
        "semantic_expansion_hits": min(len(semantic_hits), max(0, query.max_items - len(keyword_hits))),
        "embedding_provider": str(getattr(embedding_provider, "provider_name", "")),
        "embedding_model": str(getattr(embedding_provider, "model", "") or ""),
    }


def _semantic_haystack(item: ConversationMemoryItem) -> str:
    return " ".join(
        [
            item.summary,
            item.detail,
            item.event_type,
            item.channel,
            " ".join(item.tags),
            " ".join(annotation.note for annotation in item.annotations),
        ]
    )


def _cosine_similarity(left: tuple[float, ...], right: tuple[float, ...]) -> float:
    if not left or len(left) != len(right):
        return 0.0
    dot = sum(a * b for a, b in zip(left, right))
    norm_left = math.sqrt(sum(a * a for a in left)) or 1.0
    norm_right = math.sqrt(sum(b * b for b in right)) or 1.0
    return dot / (norm_left * norm_right)


def _fit_items_to_budget(
    items: tuple[ConversationMemoryItem, ...],
    query: ConversationMemoryQuery,
) -> tuple[tuple[ConversationMemoryItem, ...], tuple[ConversationMemoryItem, ...]]:
    retained: list[ConversationMemoryItem] = []
    deferred: list[ConversationMemoryItem] = []
    token_total = 0
    for item in items:
        if token_total + item.token_estimate <= query.max_memory_tokens or item.priority == "pinned":
            retained.append(item.model_copy(update={"retained": True}))
            token_total += item.token_estimate
        else:
            deferred.append(
                item.model_copy(
                    update={
                        "retained": False,
                        "retention_reason": "Deferred by memory token budget; load by memory_id or source event if needed.",
                    }
                )
            )
    return tuple(retained), tuple(deferred)


def _strip_annotations(items: tuple[ConversationMemoryItem, ...]) -> tuple[ConversationMemoryItem, ...]:
    return tuple(item.model_copy(update={"annotations": ()}) for item in items)


def _segments_for_items(items: tuple[ConversationMemoryItem, ...]) -> tuple[ConversationMemorySegment, ...]:
    buckets: dict[str, list[ConversationMemoryItem]] = {}
    for item in items:
        buckets.setdefault(item.channel, []).append(item)
    segments: list[ConversationMemorySegment] = []
    for channel, rows in sorted(buckets.items(), key=lambda pair: (_channel_rank(pair[0]), pair[0])):
        priority = _highest_priority(rows)
        summary = " | ".join(_clip(row.summary, 140) for row in rows[:4])
        segments.append(
            ConversationMemorySegment(
                segment_id=_stable_id("memory.segment", channel, ",".join(row.memory_id for row in rows[:12])),
                title=_channel_title(channel),
                priority=priority,
                summary=summary,
                item_ids=tuple(row.memory_id for row in rows),
                token_estimate=sum(row.token_estimate for row in rows),
                refs=tuple(_dedupe(ref for row in rows for ref in row.refs)[:12]),
                reason=_segment_reason(channel),
            )
        )
    return tuple(segments)


def _cache_snapshot(
    *,
    engagement_id: str,
    query: ConversationMemoryQuery,
    retained_items: tuple[ConversationMemoryItem, ...],
    deferred_items: tuple[ConversationMemoryItem, ...],
    annotations: dict[str, tuple[ConversationMemoryAnnotation, ...]],
) -> ConversationMemoryCacheSnapshot:
    source_event_ids = tuple(item.source_event_id for item in retained_items)
    annotation_ids = tuple(
        annotation.annotation_id
        for annotation_items in annotations.values()
        for annotation in annotation_items
    )
    cache_key = _stable_id(
        "memory.cache",
        engagement_id,
        query.mission_id,
        query.conversation_id,
        query.graph_run_id,
        query.agent_role,
        query.query,
        ",".join(source_event_ids),
        ",".join(annotation_ids),
        str(query.max_memory_tokens),
    )
    reusable_summaries = tuple(_clip(item.summary, 180) for item in retained_items[:10])
    invalidation = []
    if retained_items:
        invalidation.append(f"Invalidate if events after {retained_items[0].source_event_id} change scope, target, Web surface, Host run, evidence, Skill or runtime task state.")
    if deferred_items:
        invalidation.append(f"{len(deferred_items)} memory item(s) were deferred; use query/tags/refs to reload before making claims.")
    if not invalidation:
        invalidation.append("No retained memory yet; current flow state and runtime context remain authoritative.")
    return ConversationMemoryCacheSnapshot(
        cache_key=cache_key,
        enabled=True,
        source_event_ids=source_event_ids,
        source_annotation_ids=annotation_ids,
        token_policy={
            "agent_role": query.agent_role,
            "max_memory_tokens": query.max_memory_tokens,
            "max_items": query.max_items,
            "strategy": "pinned_hot_warm_deferred",
        },
        reusable_summaries=reusable_summaries,
        invalidation_signals=tuple(invalidation),
    )


def _warnings(
    *,
    request: ConversationMemoryQuery,
    items: tuple[ConversationMemoryItem, ...],
    retained: tuple[ConversationMemoryItem, ...],
    deferred: tuple[ConversationMemoryItem, ...],
) -> tuple[str, ...]:
    warnings: list[str] = []
    if not items:
        warnings.append("No conversation memory items matched the current query.")
    if deferred:
        warnings.append(f"{len(deferred)} memory item(s) were deferred by max_memory_tokens={request.max_memory_tokens}.")
    if retained and not any(item.priority == "pinned" for item in retained):
        warnings.append("No pinned memory item is present; verify scope and operator decision context before acting.")
    return tuple(warnings)


def _recommended_actions(
    *,
    request: ConversationMemoryQuery,
    retained: tuple[ConversationMemoryItem, ...],
    deferred: tuple[ConversationMemoryItem, ...],
) -> tuple[str, ...]:
    actions: list[str] = []
    if deferred:
        actions.append("Narrow memory by query, tags, asset_ids or host_run_id before injecting long state into an LLM turn.")
    if not any(item.event_type == "operator_intake.committed" for item in retained):
        actions.append("Load or create Operator Intake memory before relying on cached task intent.")
    if not any(item.event_type in {"assets.approved", "targets.selected"} for item in retained):
        actions.append("Confirm approved assets and selected targets before Host handoff or target-facing execution.")
    if request.agent_role == "host_pentest" and not any(item.channel == "host_run" for item in retained):
        actions.append("Bind memory to a concrete Host run before deep Host Agent execution.")
    return tuple(_dedupe(actions)[:8])


def _event_summary(event: AgentEvent, payload: dict[str, Any]) -> str:
    event_type = event.event_type
    if event_type == "agent_runtime.memory_snapshot_recorded":
        worker = _payload_str(payload, "worker_kind") or "worker"
        status = _payload_str(payload, "status") or "segment"
        summary = _clip(_payload_str(payload, "summary"), 420)
        next_action = _clip(_payload_str(payload, "next_action"), 220)
        repair_raw = payload.get("repair_actions")
        repair = (
            ", ".join(str(item) for item in repair_raw)
            if isinstance(repair_raw, (list, tuple))
            else _clip(_payload_str(payload, "repair_actions"), 200)
        )
        return (
            f"Worker {worker} concluded {status}: {summary}"
            f" next={next_action or 'none'}"
            f"{'; repair=' + repair if repair else ''}."
        )
    if event_type == "operator.message":
        return f"Operator steering message: {_clip(payload.get('message'), 500)}"
    if event_type == "operator_intake.committed":
        goal = _clip(payload.get("operator_message") or payload.get("normalized_goal"), 240)
        return f"Operator committed goal: {goal}; start={_payload_str(payload, 'start_phase') or 'unknown'}; intent={_payload_str(payload, 'inferred_intent') or 'unknown'}."
    if event_type == "engagement.created":
        roots = _scope_roots(payload)
        return f"Engagement scope created: {', '.join(roots[:6]) or 'no roots'}."
    if event_type == "assets.ingested":
        return f"Candidate assets ingested: {len(_payload_list(payload, 'asset_ids'))}; boundary records={len(_payload_list(payload, 'boundary_assessments'))}."
    if event_type == "assets.approved":
        return f"Operator approved assets: {', '.join(_payload_list(payload, 'asset_ids')[:6]) or 'none'}."
    if event_type == "assets.rejected":
        return f"Operator rejected assets: {', '.join(_payload_list(payload, 'asset_ids')[:6]) or 'none'}."
    if event_type == "targets.selected":
        return f"Operator selected Stage 2 targets: {', '.join(_payload_list(payload, 'asset_ids')[:6]) or 'none'}."
    if event_type == "quotas.adjusted":
        quotas = payload.get("quotas") if isinstance(payload.get("quotas"), dict) else {}
        return (
            "Operator adjusted runtime quotas: "
            f"http={quotas.get('http_probe', '-')}, port={quotas.get('port_scan', '-')}, "
            f"deep={quotas.get('deep_test_targets', '-')}."
        )
    if event_type == "passive_discovery.completed":
        return f"Passive discovery completed: {payload.get('discovery_count', 0)} discoveries; dry_run={payload.get('dry_run')}."
    if event_type == "web_surface.assessed":
        return f"Web surface assessed: urls={payload.get('url_count', 0)}, services={payload.get('service_count', 0)}, technologies={payload.get('technology_count', 0)}, findings={payload.get('finding_count', 0)}."
    if event_type == "handoffs.previewed":
        return f"Host handoff previewed: assets={len(_payload_list(payload, 'asset_ids'))}; handoffs={len(_payload_list(payload, 'handoff_ids'))}."
    if event_type in {"host_run.prepared", "host_run.resume_prepared"}:
        target = payload.get("target") if isinstance(payload.get("target"), dict) else {}
        value = _clip(target.get("url") or target.get("host") or target.get("ip") or target.get("asset_id"), 160)
        return f"{event_type}: run={payload.get('run_id') or event.run_id}; target={value}; execution_requested={payload.get('execution_requested')}."
    if event_type == "host_run.started":
        return f"Host Mission activated: run={payload.get('run_id') or event.run_id}; backend={payload.get('execution_backend') or 'langgraph_agent_worker'}."
    if event_type == "host_run.completed":
        return f"Host run completed: run={payload.get('run_id') or event.run_id}; status={payload.get('status')}; exit_code={payload.get('exit_code')}."
    if event_type.startswith("host_run.evidence_sync"):
        return f"Host evidence sync: type={event_type}; run={payload.get('run_id') or event.run_id}; evidence={payload.get('evidence_ref_count', 0)}."
    if event_type == "agent_runtime.task_created":
        task = payload.get("task") if isinstance(payload.get("task"), dict) else {}
        return f"Runtime task created: {task.get('title') or task.get('task_id')}; role={task.get('agent_role')}; worker={task.get('worker_kind')}."
    if event_type == "agent_runtime.task_updated":
        update = payload.get("update") if isinstance(payload.get("update"), dict) else {}
        return f"Runtime task updated: {payload.get('task_id')}; status={update.get('status')}; next={_clip(update.get('next_action'), 120)}."
    if event_type == "agent_runtime.task_leased":
        lease = payload.get("lease") if isinstance(payload.get("lease"), dict) else {}
        return f"Runtime task leased: {payload.get('task_id')}; holder={lease.get('holder_id') or payload.get('holder_id')}; claim_next={payload.get('claim_next', False)}."
    if event_type == "agent_runtime.worker_reported":
        return (
            f"Runtime worker reported: task={payload.get('task_id')}; status={payload.get('status')}; "
            f"summary={_clip(payload.get('summary'), 140)}."
        )
    if event_type == "agent_runtime.plan_materialized":
        return (
            f"Runtime worker plan materialized: plan={payload.get('plan_id')}; "
            f"created={len(_payload_list(payload, 'created_task_ids'))}; skipped={len(_payload_list(payload, 'skipped_task_ids'))}."
        )
    if event_type == "agent_runtime.scheduler_tick":
        return (
            f"Runtime scheduler tick: tick={payload.get('tick_id')}; "
            f"assigned={payload.get('assignment_count', len(_payload_list(payload, 'claimed_task_ids')))}; "
            f"materialized={len(_payload_list(payload, 'materialized_task_ids'))}."
        )
    if event_type == "agent_action.candidates_created":
        return f"Agent action candidates created: {payload.get('candidate_count', len(_payload_list(payload, 'candidates')))}."
    if event_type.startswith("agent_action."):
        return f"Agent action updated: {event_type}; action={_payload_str(payload, 'action_id') or _payload_str(payload, 'candidate_id') or 'unknown'}."
    if event_type.startswith("skill."):
        return f"Skill lifecycle: {event_type}; skill={payload.get('skill_name') or payload.get('name') or 'unknown'}."
    if event_type == "knowledge.network_context_fetch_completed":
        return (
            f"Online Knowledge search completed: provider={payload.get('provider')}; "
            f"results={payload.get('result_count', 0)}; imported={len(_payload_list(payload, 'imported_source_ids'))}; "
            f"query={_clip(payload.get('query'), 180)}."
        )
    return f"{event_type}: {_clip(json.dumps(_payload_excerpt(payload), ensure_ascii=False, default=str), 220)}."


def _detail_for_event(event: AgentEvent, payload: dict[str, Any]) -> str:
    detail = {
        "event_type": event.event_type,
        "actor": event.actor,
        "run_id": event.run_id or payload.get("run_id"),
        "payload": _payload_excerpt(payload),
    }
    return _clip(json.dumps(detail, ensure_ascii=False, sort_keys=True, default=str), 900)


def _role_for_event(event: AgentEvent) -> MemoryRole:
    actor = event.actor.lower()
    event_type = event.event_type
    if actor.startswith("operator") or event_type in {
        "operator_intake.committed",
        "assets.approved",
        "assets.rejected",
        "targets.selected",
        "quotas.adjusted",
        "agent_action.approved",
        "agent_action.rejected",
        "agent_action.completed",
    }:
        return "operator"
    if event_type.startswith("passive_discovery") or event_type.startswith("web_surface") or event_type == "assets.ingested":
        return "tool"
    if event_type.startswith("host_run.") or event_type.startswith("agent_action.") or event_type.startswith("agent_runtime.") or event_type == "handoffs.previewed":
        return "agent"
    return "system"


def _priority_for_event(event: AgentEvent, payload: dict[str, Any]) -> MemoryPriority:
    _ = payload
    event_type = event.event_type
    if event_type in {"engagement.created", "operator_intake.committed", "operator.message", "assets.approved", "assets.rejected", "targets.selected", "quotas.adjusted"}:
        return "pinned"
    if event_type in {"web_surface.assessed", "handoffs.previewed", "host_run.prepared", "host_run.resume_prepared", "host_run.started", "host_run.completed"}:
        return "hot"
    if event_type.startswith("host_run.evidence_sync") or event_type.startswith("agent_runtime.") or event_type.startswith("agent_action."):
        return "hot"
    if event_type.startswith("skill.") or event_type.startswith("knowledge.") or event_type.startswith("passive_discovery") or event_type == "assets.ingested":
        return "warm"
    return "deferred"


def _retention_reason(priority: MemoryPriority, event_type: str) -> str:
    if priority == "pinned":
        return "Pinned because it affects authorization, scope, target choice, or original operator intent."
    if priority == "hot":
        return "Retained as current working state for Agent routing, evidence, recovery, or runtime decisions."
    if priority == "warm":
        return "Retained as useful supporting context while token budget allows."
    if priority == "archived":
        return "Archived by annotation; retrieve explicitly if needed."
    return f"Deferred event type {event_type}; load on demand if needed."


def _channel_for_event(event_type: str) -> str:
    """Map an event type to the conversation channel that surfaces it.

    Ordered rules preserve the original exact-match-before-prefix behaviour so
    ``web_surface`` (prefix) cannot shadow ``handoffs.previewed`` (exact).
    """
    value = str(event_type or "")
    rules: tuple[tuple[str, tuple[str, ...], str], ...] = (
        ("exact", ("operator.message",), "operator_steering"),
        ("exact", ("engagement.created", "assets.approved", "assets.rejected", "targets.selected", "quotas.adjusted"), "scope_decision"),
        ("exact", ("operator_intake.committed",), "operator_intake"),
        ("prefix", ("passive_discovery",), "asset_discovery"),
        ("exact", ("assets.ingested",), "asset_discovery"),
        ("prefix", ("web_surface",), "web_surface"),
        ("exact", ("handoffs.previewed",), "web_surface"),
        ("prefix", ("host_run.",), "host_run"),
        ("prefix", ("agent_runtime.",), "runtime_task"),
        ("prefix", ("agent_action.",), "agent_action"),
        ("prefix", ("skill.",), "skill"),
        ("prefix", ("knowledge.",), "knowledge"),
    )
    for kind, tokens, channel in rules:
        if kind == "exact" and value in tokens:
            return channel
        if kind == "prefix" and value.startswith(tokens[0]):
            return channel
    return "audit"


def _event_tags(event: AgentEvent, payload: dict[str, Any]) -> tuple[str, ...]:
    tags = [event.event_type, _channel_for_event(event.event_type), _role_for_event(event)]
    if event.run_id or payload.get("run_id"):
        tags.append("host_run")
    if _event_asset_ids(payload):
        tags.append("asset_bound")
    if payload.get("dry_run") is True:
        tags.append("dry_run")
    if event.event_type.startswith("host_run.evidence_sync"):
        tags.append("evidence")
    if event.event_type.startswith("agent_runtime."):
        tags.append("runtime")
    if event.event_type.startswith("knowledge."):
        tags.append("knowledge")
    return tuple(str(tag) for tag in _dedupe(tags))


def _event_refs(event: AgentEvent, payload: dict[str, Any]) -> tuple[str, ...]:
    refs: list[str] = []
    for key in (
        "handoff_ids",
        "evidence_ids",
        "evidence_refs",
        "evidence_ref_ids",
        "asset_ids",
        "candidate_ids",
        "imported_source_ids",
    ):
        for ref in _payload_list(payload, key)[:12]:
            if isinstance(ref, dict):
                # EvidenceReference objects serialize to huge dicts; the model
                # only needs the stable id to resolve the artifact later.
                refs.append(
                    str(
                        ref.get("evidence_id")
                        or ref.get("id")
                        or ref.get("artifact_uri")
                        or ""
                    )
                )
            else:
                refs.append(str(ref))
    run_id = event.run_id or _payload_str(payload, "run_id")
    if run_id:
        refs.append(f"run:{run_id}")
    plan_id = _payload_str(payload, "plan_id")
    if plan_id:
        refs.append(f"plan:{plan_id}")
    task_id = _payload_str(payload, "task_id")
    if task_id:
        refs.append(f"task:{task_id}")
    return tuple(str(ref) for ref in refs if str(ref).strip())


def _event_asset_ids(payload: dict[str, Any]) -> list[str]:
    ids = _payload_list(payload, "asset_ids")
    target = payload.get("target") if isinstance(payload.get("target"), dict) else {}
    asset_id = target.get("asset_id")
    if asset_id:
        ids.append(str(asset_id))
    task = payload.get("task") if isinstance(payload.get("task"), dict) else {}
    if isinstance(task.get("target_asset_ids"), list):
        ids.extend(str(item) for item in task["target_asset_ids"])
    return ids


def _latest_priority_override(
    annotations: tuple[ConversationMemoryAnnotation, ...],
) -> MemoryPriority | None:
    for annotation in reversed(annotations):
        if annotation.priority_override is not None:
            return annotation.priority_override
    return None


def _highest_priority(rows: list[ConversationMemoryItem]) -> MemoryPriority:
    order = {"pinned": 0, "hot": 1, "warm": 2, "deferred": 3, "archived": 4}
    return sorted((row.priority for row in rows), key=lambda item: order.get(item, 99))[0]


def _item_sort_key(item: ConversationMemoryItem, agent_role: str) -> tuple[int, int, datetime, str]:
    order = {"pinned": 0, "hot": 1, "warm": 2, "deferred": 3, "archived": 4}
    channel_order = _channel_rank_for_agent_role(agent_role)
    return (
        order.get(item.priority, 99),
        channel_order.get(item.channel, 99),
        item.created_at.replace(tzinfo=timezone.utc),
        item.memory_id,
    )


def _channel_rank_for_agent_role(agent_role: str) -> dict[str, int]:
    if agent_role == "host_pentest":
        return {
            "operator_intake": 0,
            "scope_decision": 1,
            "host_run": 2,
            "runtime_task": 3,
            "agent_action": 4,
            "web_surface": 5,
            "asset_discovery": 6,
            "knowledge": 7,
            "skill": 8,
            "audit": 9,
        }
    if agent_role == "web_asset_intelligence":
        return {
            "operator_intake": 0,
            "scope_decision": 1,
            "asset_discovery": 2,
            "web_surface": 3,
            "runtime_task": 4,
            "agent_action": 5,
            "knowledge": 6,
            "host_run": 7,
            "skill": 8,
            "audit": 9,
        }
    if agent_role == "supervisor":
        return {
            "operator_intake": 0,
            "scope_decision": 1,
            "runtime_task": 2,
            "host_run": 3,
            "web_surface": 4,
            "asset_discovery": 5,
            "knowledge": 6,
            "skill": 7,
            "agent_action": 8,
            "audit": 9,
        }
    return {
        "operator_intake": 0,
        "scope_decision": 1,
        "asset_discovery": 2,
        "web_surface": 3,
        "host_run": 4,
        "runtime_task": 5,
        "agent_action": 6,
        "knowledge": 7,
        "skill": 8,
        "audit": 9,
    }


def _channel_rank(channel: str) -> int:
    order = {
        "operator_intake": 0,
        "scope_decision": 1,
        "asset_discovery": 2,
        "web_surface": 3,
        "host_run": 4,
        "runtime_task": 5,
        "agent_action": 6,
        "knowledge": 7,
        "skill": 8,
        "audit": 9,
    }
    return order.get(channel, 99)


def _channel_title(channel: str) -> str:
    return {
        "operator_intake": "Operator intent and start hints",
        "scope_decision": "Scope and target decisions",
        "asset_discovery": "Asset discovery memory",
        "web_surface": "Web surface and handoff memory",
        "host_run": "Host run and recovery memory",
        "runtime_task": "Runtime task memory",
        "agent_action": "Agent action queue memory",
        "knowledge": "Knowledge and network context memory",
        "skill": "Skill lifecycle memory",
        "audit": "Audit memory",
    }.get(channel, channel.replace("_", " ").title())


def _segment_reason(channel: str) -> str:
    return {
        "operator_intake": "Preserves the user's original requested outcome and start-phase hint.",
        "scope_decision": "Controls what the Agent can treat as authorized and selected.",
        "asset_discovery": "Supports ASM/Web entry reasoning without replaying raw connector outputs.",
        "web_surface": "Feeds Web/API/admin/exposure candidate reasoning and Host handoff choices.",
        "host_run": "Keeps Stage 2 run, checkpoint, evidence sync and recovery anchors visible.",
        "runtime_task": "Tracks multi-agent task state without injecting unbounded worker context.",
        "agent_action": "Keeps user-facing retry, resume, sync and decision queue state visible.",
        "knowledge": "Keeps cited Knowledge refresh and untrusted network context visible without injecting raw pages.",
        "skill": "Tracks reusable experience lifecycle that may affect future retrieval.",
    }.get(channel, "Retained for audit and replay traceability.")


def _payload_excerpt(payload: dict[str, Any]) -> dict[str, Any]:
    excerpt: dict[str, Any] = {}
    for key in (
        "plan_id",
        "start_phase",
        "inferred_intent",
        "asset_ids",
        "handoff_ids",
        "run_id",
        "status",
        "evidence_ref_count",
        "candidate_count",
        "url_count",
        "service_count",
        "technology_count",
        "finding_count",
        "dry_run",
        "task_id",
        "update",
        "skill_name",
        "name",
    ):
        if key in payload:
            excerpt[key] = payload[key]
    return excerpt


def _scope_roots(payload: dict[str, Any]) -> list[str]:
    scope = payload.get("scope_snapshot")
    if isinstance(scope, dict):
        roots = scope.get("allowed_roots")
        if isinstance(roots, list):
            return [str(root) for root in roots]
    roots = payload.get("allowed_roots")
    if isinstance(roots, list):
        return [str(root) for root in roots]
    return []


def _payload_list(payload: dict[str, Any], key: str) -> list[str]:
    value = payload.get(key)
    if isinstance(value, list):
        return [str(item) for item in value if str(item).strip()]
    if isinstance(value, tuple):
        return [str(item) for item in value if str(item).strip()]
    return []


def _payload_str(payload: dict[str, Any], key: str) -> str | None:
    value = payload.get(key)
    if isinstance(value, str) and value.strip():
        return value
    return None


def _estimate_tokens(value: Any) -> int:
    text = json.dumps(_safe_json(value), ensure_ascii=False, sort_keys=True, default=str)
    return max(1, len(text) // 4)


def _safe_json(value: Any) -> Any:
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if isinstance(value, dict):
        return {str(key): _safe_json(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_safe_json(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def _memory_id(event_id: str) -> str:
    return f"mem.{event_id}" if event_id else ""


def _stable_id(*parts: str) -> str:
    encoded = "\n".join(str(part) for part in parts).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()[:24]


def _dedupe(values: Any) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        text = str(value).strip()
        if not text or text in seen:
            continue
        seen.add(text)
        result.append(text)
    return result


def _clip(value: Any, limit: int) -> str:
    text = " ".join(str(value or "").split())
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 15)].rstrip() + " ...[truncated]"
