from __future__ import annotations

from typing import Any

from netsec_v2_contracts import AgentEvent

from .costing import estimate_llm_cost
from .store import ModelUsageRecord, _model_usage_from_payload


_ANALYTICS_STAGE_KINDS: dict[str, set[str]] = {
    "stage1_asm": {"passive_recon", "dns_ownership", "web_surface", "technology_waf", "safe_validation", "attack_correlator"},
    "stage2_host": {"host_pentest", "supervisor", "subagent"},
}


def _analytics_task_rows(events: tuple[AgentEvent, ...]) -> dict[str, dict[str, Any]]:
    tasks: dict[str, dict[str, Any]] = {}
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        if event.event_type == "agent_runtime.task_created":
            raw = payload.get("task") if isinstance(payload.get("task"), dict) else payload
            task_id = str(raw.get("task_id") or "")
            if not task_id:
                continue
            tasks.setdefault(
                task_id,
                {
                    "task_id": task_id,
                    "worker_kind": str(raw.get("worker_kind") or "unknown"),
                    "agent_role": str(raw.get("agent_role") or ""),
                    "status": str(raw.get("status") or ""),
                    "tool_call_count": 0,
                    "total_tokens": 0,
                    "latency_ms": 0,
                    "envelope_count": 0,
                    "blocker_count": 0,
                },
            )
        elif event.event_type in {"agent_runtime.task_updated", "agent_runtime.task_released"}:
            task_id = str(payload.get("task_id") or "")
            row = tasks.get(task_id)
            if row is None:
                continue
            update = payload.get("update") if isinstance(payload.get("update"), dict) else payload
            if update.get("status") is not None:
                row["status"] = str(update.get("status") or row.get("status") or "")
            if isinstance(update.get("blockers"), list):
                row["blocker_count"] = len(update.get("blockers") or ())
        elif event.event_type == "agent_runtime.worker_reported":
            task_id = str(payload.get("task_id") or "")
            if not task_id:
                continue
            row = tasks.setdefault(
                task_id,
                {
                    "task_id": task_id,
                    "worker_kind": "unknown",
                    "agent_role": "",
                    "status": "",
                    "tool_call_count": 0,
                    "total_tokens": 0,
                    "latency_ms": 0,
                    "envelope_count": 0,
                    "blocker_count": 0,
                },
            )
            row["status"] = str(payload.get("status") or row.get("status") or "")
            metrics = payload.get("metrics") if isinstance(payload.get("metrics"), dict) else {}
            for key in ("tool_call_count", "total_tokens", "latency_ms", "envelope_count"):
                row[key] = int(row.get(key) or 0) + int(metrics.get(key) or 0)
            row["blocker_count"] = int(row.get("blocker_count") or 0) + len(
                tuple(payload.get("blockers") or ())
            )

    return tasks


def _analytics_cache_counts(prompt: int, cached: int, uncached: int) -> tuple[int, int]:
    """Normalize provider cache counters without inventing unknown cache data.

    OpenAI-compatible providers may return only ``cached_prompt_tokens``.  When
    the prompt total is present, the uncached remainder is deterministic; older
    ledger rows and legacy events must not therefore report a false 100% cache
    hit rate.
    """

    prompt = max(0, int(prompt or 0))
    cached = max(0, int(cached or 0))
    uncached = max(0, int(uncached or 0))
    if prompt <= 0:
        return cached, uncached
    if cached > 0 and uncached == 0:
        uncached = max(0, prompt - cached)
    elif uncached > 0 and cached == 0:
        cached = max(0, prompt - uncached)
    cached = min(cached, prompt)
    uncached = min(uncached, max(0, prompt - cached))
    return cached, uncached


def _analytics_by_worker_kind(
    events: tuple[AgentEvent, ...],
    tasks: dict[str, dict[str, Any]],
    usage_ledger: tuple[ModelUsageRecord, ...] = (),
) -> dict[str, dict[str, Any]]:
    by_kind: dict[str, dict[str, Any]] = {}
    for row in tasks.values():
        kind = str(row.get("worker_kind") or "unknown")
        bucket = by_kind.setdefault(
            kind,
            {
                "worker_kind": kind,
                "task_count": 0,
                "completed": 0,
                "failed": 0,
                "blocked": 0,
                "other": 0,
                "tool_call_count": 0,
                "total_tokens": 0,
                "cached_prompt_tokens": 0,
                "uncached_prompt_tokens": 0,
                "cache_hit_rate": 0.0,
                "latency_ms": 0,
                "envelope_count": 0,
                "blocker_count": 0,
            },
        )
        bucket["task_count"] += 1
        status = str(row.get("status") or "")
        if status == "completed":
            bucket["completed"] += 1
        elif status == "failed":
            bucket["failed"] += 1
        elif status == "blocked":
            bucket["blocked"] += 1
        else:
            bucket["other"] += 1
        for key in ("tool_call_count", "total_tokens", "latency_ms", "envelope_count"):
            bucket[key] += int(row.get(key) or 0)
        bucket["blocker_count"] += int(row.get("blocker_count") or 0)

    # Enrich per-kind cost/progress from durable model-call and tool-call
    # events. worker_reported metrics are optional and were frequently absent,
    # leaving the task table with zero tokens/tools while the LLM summary had
    # real numbers.
    tool_call_counts: dict[str, int] = {}
    host_tool_call_ids: set[str] = set()
    completed_by_event = {row.event_id: row for row in usage_ledger}

    def _bucket_for(kind: str) -> dict[str, Any]:
        return by_kind.setdefault(
            kind,
            {
                "worker_kind": kind,
                "task_count": 0,
                "completed": 0,
                "failed": 0,
                "blocked": 0,
                "other": 0,
                "tool_call_count": 0,
                "total_tokens": 0,
                "cached_prompt_tokens": 0,
                "uncached_prompt_tokens": 0,
                "cache_hit_rate": 0.0,
                "latency_ms": 0,
                "envelope_count": 0,
                "blocker_count": 0,
            },
        )

    def _add_completed(
        kind: str,
        prompt: int,
        completion: int,
        cached: int,
        uncached: int,
        duration: int,
    ) -> None:
        bucket = _bucket_for(kind)
        cached, uncached = _analytics_cache_counts(prompt, cached, uncached)
        bucket["total_tokens"] += prompt + completion
        bucket["cached_prompt_tokens"] += cached
        bucket["uncached_prompt_tokens"] += uncached
        bucket["latency_ms"] += duration

    # The durable ledger is authoritative for completed model calls; events
    # are only a fallback for legacy runs plus the tool-call counter source.
    for row in usage_ledger:
        _add_completed(
            row.worker_kind,
            row.prompt_tokens,
            row.completion_tokens,
            row.cached_prompt_tokens,
            row.uncached_prompt_tokens,
            row.duration_ms,
        )
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        if event.event_type == "agent_runtime.model_call_completed":
            if event.event_id in completed_by_event:
                continue
            record = _model_usage_from_payload(
                event.event_id,
                event.engagement_id,
                payload,
                event.created_at,
            )
            if record is None:
                continue
            _add_completed(
                record.worker_kind,
                record.prompt_tokens,
                record.completion_tokens,
                record.cached_prompt_tokens,
                record.uncached_prompt_tokens,
                record.duration_ms,
            )
        elif event.event_type == "agent_runtime.tool_call_started":
            task_id = str(payload.get("task_id") or "")
            kind = str((tasks.get(task_id) or {}).get("worker_kind") or payload.get("worker_kind") or "unknown")
            tool_call_counts[kind] = tool_call_counts.get(kind, 0) + 1
        elif event.event_type == "host.tool_batch.completed":
            # Host target sessions report cumulative result snapshots.  Count
            # each call identity once, and attribute it to the Host worker so
            # the task board's Host row does not read "0 tools" after a run
            # that actually executed dozens.
            for index, row in enumerate(payload.get("recent_results") or ()):
                if not isinstance(row, dict):
                    continue
                identity = (
                    str(row.get("call_id") or "").strip()
                    or str(row.get("envelope_id") or "").strip()
                    or f"{event.event_id}:{index}"
                )
                if identity in host_tool_call_ids:
                    continue
                host_tool_call_ids.add(identity)
                tool_call_counts["host_pentest"] = (
                    tool_call_counts.get("host_pentest", 0) + 1
                )
    for kind, count in tool_call_counts.items():
        bucket = by_kind.setdefault(
            kind,
            {
                "worker_kind": kind,
                "task_count": 0,
                "completed": 0,
                "failed": 0,
                "blocked": 0,
                "other": 0,
                "tool_call_count": 0,
                "total_tokens": 0,
                "cached_prompt_tokens": 0,
                "uncached_prompt_tokens": 0,
                "cache_hit_rate": 0.0,
                "latency_ms": 0,
                "envelope_count": 0,
                "blocker_count": 0,
            },
        )
        bucket["tool_call_count"] += count
    for bucket in by_kind.values():
        cached_total = int(bucket.get("cached_prompt_tokens") or 0)
        uncached_total = int(bucket.get("uncached_prompt_tokens") or 0)
        if cached_total + uncached_total > 0:
            bucket["cache_hit_rate"] = round(cached_total / (cached_total + uncached_total), 4)

    return by_kind


def _analytics_by_stage(by_kind: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    stage_groups = {
        "stage1_asm": {
            "passive_recon",
            "dns_ownership",
            "web_surface",
            "technology_waf",
            "safe_validation",
            "attack_correlator",
        },
        "stage2_host": {"host_pentest", "supervisor", "subagent"},
        "knowledge_skill_evidence": {
            "knowledge_retriever",
            "skill_loader",
            "skill_distiller",
            "skill_reviewer",
            "evidence_judge",
        },
    }
    by_stage: list[dict[str, Any]] = []
    for stage_name, kinds in stage_groups.items():
        bucket: dict[str, Any] = {
            "stage": stage_name,
            "worker_kinds": sorted(kinds),
            "task_count": 0,
            "completed": 0,
            "failed": 0,
            "blocked": 0,
            "tool_call_count": 0,
            "total_tokens": 0,
            "latency_ms": 0,
            "envelope_count": 0,
            "blocker_count": 0,
        }
        for kind in kinds:
            row = by_kind.get(kind)
            if row is None:
                continue
            for key in ("task_count", "completed", "failed", "blocked", "tool_call_count", "total_tokens", "latency_ms", "envelope_count", "blocker_count"):
                bucket[key] += int(row.get(key) or 0)
        if bucket["task_count"]:
            by_stage.append(bucket)

    return by_stage


def _analytics_totals(tasks: dict[str, dict[str, Any]], by_kind: dict[str, dict[str, Any]]) -> dict[str, Any]:
    totals: dict[str, Any] = {
        "task_count": len(tasks),
        "completed": 0,
        "failed": 0,
        "blocked": 0,
        "tool_call_count": 0,
        "total_tokens": 0,
        "latency_ms": 0,
        "envelope_count": 0,
        "blocker_count": 0,
    }
    for bucket in by_kind.values():
        for key in ("completed", "failed", "blocked", "tool_call_count", "total_tokens", "latency_ms", "envelope_count", "blocker_count"):
            totals[key] += int(bucket.get(key) or 0)

    return totals


def _analytics_llm_usage(
    events: tuple[AgentEvent, ...],
    stage: str,
    usage_ledger: tuple[ModelUsageRecord, ...] = (),
) -> dict[str, Any]:
    model_totals: dict[str, Any] = {
        "model_call_count": 0,
        "completed_calls": 0,
        "failed_calls": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "total_tokens": 0,
        "cached_prompt_tokens": 0,
        "uncached_prompt_tokens": 0,
        "cache_hit_rate": 0.0,
        "duration_ms": 0,
        "estimated_cost_usd": 0.0,
    }
    by_provider: dict[str, dict[str, Any]] = {}
    by_llm_worker_kind: dict[str, dict[str, Any]] = {}
    by_model: dict[str, dict[str, Any]] = {}
    by_day: dict[str, dict[str, Any]] = {}
    by_hour: dict[str, dict[str, Any]] = {}

    # Completed model calls come from the durable usage ledger, which survives
    # ``list_recent_events`` windows and engagement deletion.  Events are only a
    # fallback for legacy runs recorded before the ledger existed, plus the
    # authoritative source for failed calls (which never carry token usage).
    calls: list[dict[str, Any]] = []
    ledger_by_event = {row.event_id: row for row in usage_ledger}
    for row in usage_ledger:
        calls.append(
            {
                "status": "completed",
                "provider": row.provider,
                "model": row.model,
                "worker_kind": row.worker_kind,
                "prompt": row.prompt_tokens,
                "completion": row.completion_tokens,
                "total": row.prompt_tokens + row.completion_tokens,
                "cached": row.cached_prompt_tokens,
                "uncached": row.uncached_prompt_tokens,
                "duration": row.duration_ms,
                "created_at": row.created_at,
            }
        )
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        if event.event_type == "agent_runtime.model_call_completed":
            if event.event_id in ledger_by_event:
                continue
            record = _model_usage_from_payload(event.event_id, event.engagement_id, payload, event.created_at)
            if record is None:
                continue
            calls.append(
                {
                    "status": "completed",
                    "provider": record.provider,
                    "model": record.model,
                    "worker_kind": record.worker_kind,
                    "prompt": record.prompt_tokens,
                    "completion": record.completion_tokens,
                    "total": record.prompt_tokens + record.completion_tokens,
                    "cached": record.cached_prompt_tokens,
                    "uncached": record.uncached_prompt_tokens,
                    "duration": record.duration_ms,
                    "created_at": record.created_at,
                }
            )
        elif event.event_type == "agent_runtime.model_call_failed":
            calls.append(
                {
                    "status": "failed",
                    "provider": str(payload.get("provider") or "unknown"),
                    "model": str(payload.get("model") or "unknown"),
                    "worker_kind": str(payload.get("worker_kind") or "unknown"),
                    "prompt": 0,
                    "completion": 0,
                    "total": 0,
                    "cached": 0,
                    "uncached": 0,
                    "duration": max(0, int(payload.get("duration_ms") or 0)),
                    "created_at": getattr(event, "created_at", None),
                }
            )

    for call in calls:
        status = call["status"]
        provider = str(call.get("provider") or "unknown")
        model = str(call.get("model") or "unknown")
        worker_kind = str(call.get("worker_kind") or "unknown")
        if stage != "all" and worker_kind not in _ANALYTICS_STAGE_KINDS.get(stage, set()):
            continue
        prompt = max(0, int(call.get("prompt") or 0))
        completion = max(0, int(call.get("completion") or 0))
        total = max(0, int(call.get("total") or 0))
        cached = max(0, int(call.get("cached") or 0))
        uncached = max(0, int(call.get("uncached") or 0))
        cached, uncached = _analytics_cache_counts(prompt, cached, uncached)
        duration = max(0, int(call.get("duration") or 0))
        for bucket in (model_totals,):
            bucket["model_call_count"] += 1
            bucket[f"{status}_calls"] += 1
            bucket["prompt_tokens"] += prompt
            bucket["completion_tokens"] += completion
            bucket["total_tokens"] += total
            bucket["cached_prompt_tokens"] += cached
            bucket["uncached_prompt_tokens"] += uncached
            bucket["duration_ms"] += duration
        route = f"{provider}/{model}"
        provider_bucket = by_provider.setdefault(
            route,
            {
                "route": route,
                "provider": provider,
                "model": model,
                "model_call_count": 0,
                "completed_calls": 0,
                "failed_calls": 0,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0,
                "cached_prompt_tokens": 0,
                "uncached_prompt_tokens": 0,
                "cache_hit_rate": 0.0,
                "duration_ms": 0,
                "estimated_cost_usd": 0.0,
                "worker_kinds": [],
            },
        )
        kind_bucket = by_llm_worker_kind.setdefault(
            worker_kind,
            {
                "worker_kind": worker_kind,
                "model_call_count": 0,
                "completed_calls": 0,
                "failed_calls": 0,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0,
                "cached_prompt_tokens": 0,
                "uncached_prompt_tokens": 0,
                "cache_hit_rate": 0.0,
                "duration_ms": 0,
                "estimated_cost_usd": 0.0,
            },
        )
        model_bucket = by_model.setdefault(
            model,
            {
                "model": model,
                "provider": provider,
                "model_call_count": 0,
                "completed_calls": 0,
                "failed_calls": 0,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0,
                "cached_prompt_tokens": 0,
                "uncached_prompt_tokens": 0,
                "cache_hit_rate": 0.0,
                "duration_ms": 0,
                "estimated_cost_usd": 0.0,
                "worker_kinds": [],
            },
        )
        cost_usd = (
            estimate_llm_cost(
                provider,
                model,
                prompt,
                completion,
                cached_tokens=cached,
                timestamp=call.get("created_at"),
            )
            if status == "completed"
            else 0.0
        )
        for bucket in (provider_bucket, kind_bucket):
            bucket["model_call_count"] += 1
            bucket[f"{status}_calls"] += 1
            bucket["prompt_tokens"] += prompt
            bucket["completion_tokens"] += completion
            bucket["total_tokens"] += total
            bucket["cached_prompt_tokens"] += cached
            bucket["uncached_prompt_tokens"] += uncached
            bucket["duration_ms"] += duration
            bucket["estimated_cost_usd"] = round(float(bucket["estimated_cost_usd"]) + cost_usd, 6)
        for bucket in (model_bucket,):
            bucket["model_call_count"] += 1
            bucket[f"{status}_calls"] += 1
            bucket["prompt_tokens"] += prompt
            bucket["completion_tokens"] += completion
            bucket["total_tokens"] += total
            bucket["cached_prompt_tokens"] += cached
            bucket["uncached_prompt_tokens"] += uncached
            bucket["duration_ms"] += duration
            bucket["estimated_cost_usd"] = round(float(bucket["estimated_cost_usd"]) + cost_usd, 6)
        for bucket in (provider_bucket, model_bucket):
            if worker_kind not in bucket["worker_kinds"]:
                bucket["worker_kinds"].append(worker_kind)
        model_totals["estimated_cost_usd"] = round(
            float(model_totals["estimated_cost_usd"]) + cost_usd,
            6,
        )
        created = call.get("created_at")
        if created is not None:
            day_key = created.strftime("%Y-%m-%d")
            hour_key = created.strftime("%Y-%m-%d %H:00")
            for key, buckets in ((day_key, by_day), (hour_key, by_hour)):
                bucket = buckets.setdefault(
                    key,
                    {
                        "period": key,
                        "model_call_count": 0,
                        "completed_calls": 0,
                        "failed_calls": 0,
                        "prompt_tokens": 0,
                        "completion_tokens": 0,
                        "total_tokens": 0,
                        "cached_prompt_tokens": 0,
                        "uncached_prompt_tokens": 0,
                        "duration_ms": 0,
                        "estimated_cost_usd": 0.0,
                        "worker_kinds": [],
                    },
                )
                bucket["model_call_count"] += 1
                bucket[f"{status}_calls"] += 1
                bucket["prompt_tokens"] += prompt
                bucket["completion_tokens"] += completion
                bucket["total_tokens"] += total
                bucket["cached_prompt_tokens"] += cached
                bucket["uncached_prompt_tokens"] += uncached
                bucket["duration_ms"] += duration
                bucket["estimated_cost_usd"] = round(
                    float(bucket["estimated_cost_usd"]) + cost_usd,
                    6,
                )
                if worker_kind not in bucket["worker_kinds"]:
                    bucket["worker_kinds"].append(worker_kind)
    for bucket in (model_totals, *by_provider.values(), *by_llm_worker_kind.values(), *by_model.values(), *by_day.values(), *by_hour.values()):
        cached_total = int(bucket.get("cached_prompt_tokens") or 0)
        uncached_total = int(bucket.get("uncached_prompt_tokens") or 0)
        if cached_total + uncached_total > 0:
            bucket["cache_hit_rate"] = round(cached_total / (cached_total + uncached_total), 4)
    return {
        **model_totals,
        "by_provider": sorted(by_provider.values(), key=lambda row: -int(row.get("total_tokens") or 0)),
        "by_worker_kind": sorted(by_llm_worker_kind.values(), key=lambda row: -int(row.get("total_tokens") or 0)),
        "by_model": sorted(by_model.values(), key=lambda row: -int(row.get("total_tokens") or 0)),
        "by_day": sorted(by_day.values(), key=lambda row: str(row.get("period") or "")),
        "by_hour": sorted(by_hour.values(), key=lambda row: str(row.get("period") or "")),
    }


_NON_EXECUTABLE_ANALYTICS_TOOL_IDS = frozenset(
    {
        "applicability_records",
        "claim_dummy",
        "deferred_coverage_records",
        "finish",
        "hypothesis_updates",
        "input_unit_updates",
        "record_state",
        "request_gate",
        "submit_claims",
        "surface_endpoint_updates",
        "surface_review_records",
    }
)


def _analytics_tool_costs(events: tuple[AgentEvent, ...], tasks: dict[str, dict[str, Any]], stage: str) -> list[dict[str, Any]]:
    tool_costs: dict[str, dict[str, Any]] = {}
    host_task_by_run: dict[str, str] = {}
    for task_id, task in tasks.items():
        host_run_id = str(task.get("host_run_id") or "")
        if host_run_id:
            host_task_by_run[host_run_id] = task_id
    seen_calls: set[str] = set()
    for event in events:
        event_type = str(event.event_type or "")
        payload = event.payload if isinstance(event.payload, dict) else {}
        if event_type == "host.tool_batch.completed":
            host_run_id = str(payload.get("host_run_id") or "")
            task_id = host_task_by_run.get(host_run_id, "")
            worker_kind = str(
                (tasks.get(task_id) or {}).get("worker_kind")
                if task_id
                else "host_pentest"
            ) or "host_pentest"
            if stage != "all" and worker_kind not in _ANALYTICS_STAGE_KINDS.get(stage, set()):
                continue
            for result in payload.get("recent_results") or ():
                if not isinstance(result, dict):
                    continue
                call_id = str(result.get("call_id") or result.get("envelope_id") or "")
                if call_id and call_id in seen_calls:
                    continue
                if call_id:
                    seen_calls.add(call_id)
                tool_id = str(result.get("tool_id") or result.get("tool") or "unknown")
                if tool_id in _NON_EXECUTABLE_ANALYTICS_TOOL_IDS:
                    continue
                raw_status = str(result.get("status") or "completed").lower()
                status = (
                    "completed"
                    if raw_status in {
                        "success",
                        "succeeded",
                        "completed",
                        "ok",
                        "reused_prior_result",
                    }
                    else "failed"
                )
                row = tool_costs.setdefault(
                    tool_id,
                    {
                        "tool_id": tool_id,
                        "call_count": 0,
                        "completed": 0,
                        "failed": 0,
                        "waiting_user": 0,
                        "total_duration_ms": 0,
                        "avg_duration_ms": 0.0,
                        "success_rate": 0.0,
                        "worker_kinds": [],
                    },
                )
                if worker_kind not in row["worker_kinds"]:
                    row["worker_kinds"].append(worker_kind)
                row["call_count"] += 1
                row[status] += 1
                row["total_duration_ms"] += max(
                    0,
                    int(result.get("duration_ms") or 0),
                )
            continue
        if not event_type.startswith(
            ("agent_worker.tool_call_", "agent_runtime.tool_call_")
        ):
            continue
        tool_id = str(payload.get("tool_id") or payload.get("tool") or "unknown")
        if tool_id in _NON_EXECUTABLE_ANALYTICS_TOOL_IDS:
            continue
        status = str(payload.get("status") or "completed")
        if status not in {"completed", "failed", "waiting_user"}:
            # ``started`` is a lifecycle half-event, not another call. Counting
            # both made the tool table report exactly twice the real volume.
            continue
        call_id = str(payload.get("tool_call_id") or payload.get("call_id") or "")
        if call_id and call_id in seen_calls:
            continue
        if call_id:
            seen_calls.add(call_id)
        duration_ms = max(0, int(payload.get("duration_ms") or 0))
        task_id = str(payload.get("task_id") or "")
        worker_kind = str(
            payload.get("worker_kind")
            or ((tasks.get(task_id) or {}).get("worker_kind") if task_id else "")
            or "unknown"
        )
        if stage != "all" and worker_kind not in _ANALYTICS_STAGE_KINDS.get(stage, set()):
            continue
        row = tool_costs.setdefault(
            tool_id,
            {
                "tool_id": tool_id,
                "call_count": 0,
                "completed": 0,
                "failed": 0,
                "waiting_user": 0,
                "total_duration_ms": 0,
                "avg_duration_ms": 0.0,
                "success_rate": 0.0,
                "worker_kinds": [],
            },
        )
        if worker_kind not in row["worker_kinds"]:
            row["worker_kinds"].append(worker_kind)
        row["call_count"] += 1
        row["total_duration_ms"] += duration_ms
        if status == "completed":
            row["completed"] += 1
        elif status == "failed":
            row["failed"] += 1
        elif status == "waiting_user":
            row["waiting_user"] += 1
    for row in tool_costs.values():
        row["avg_duration_ms"] = round(row["total_duration_ms"] / max(1, row["call_count"]), 1)
        row["success_rate"] = round(row["completed"] / max(1, row["call_count"]), 3)
    return sorted(tool_costs.values(), key=lambda row: -int(row.get("total_duration_ms") or 0))


def _analytics_by_host_node(events: tuple[AgentEvent, ...]) -> list[dict[str, Any]]:
    """Aggregate execution cost and latency by Host graph node.

    The persistent Host run-agent owns every node, so worker-kind analytics
    cannot answer "which node was expensive".  Model/tool events carry the same
    ``execution_id`` as the terminal tool-loop turn; that id provides the
    node binding without asking the frontend to infer it from timestamps.
    """

    executions: dict[str, dict[str, Any]] = {}
    host_tools_by_run: dict[str, dict[str, int]] = {}
    host_tool_duration_by_run: dict[str, int] = {}
    host_turn_indexes_by_run: dict[str, set[int]] = {}
    seen_host_tool_calls: set[str] = set()

    def _execution(execution_id: str) -> dict[str, Any]:
        return executions.setdefault(
            execution_id,
            {
                "node": "",
                "phase_id": "",
                "host_run_id": "",
                "first_at": None,
                "last_at": None,
                "model_calls": 0,
                "model_duration_ms": 0,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "cached_prompt_tokens": 0,
                "uncached_prompt_tokens": 0,
                "tool_calls": 0,
                "tool_duration_ms": 0,
                "tool_wall_by_turn": {},
                "turn_statuses": [],
                "observed_turn_indexes": set(),
                "tool_counts": {},
                "providers": {},
            },
        )

    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        if event.event_type == "host.tool_batch.completed":
            host_run_id = str(payload.get("host_run_id") or "")
            for index, result in enumerate(payload.get("recent_results") or ()):
                if not isinstance(result, dict):
                    continue
                call_id = (
                    str(result.get("call_id") or "")
                    or str(result.get("envelope_id") or "")
                    or f"{event.event_id}:{index}"
                )
                if call_id in seen_host_tool_calls:
                    continue
                seen_host_tool_calls.add(call_id)
                tool_id = str(result.get("tool_id") or "unknown")
                if tool_id in _NON_EXECUTABLE_ANALYTICS_TOOL_IDS:
                    continue
                tools = host_tools_by_run.setdefault(host_run_id, {})
                tools[tool_id] = int(tools.get(tool_id) or 0) + 1
                host_tool_duration_by_run[host_run_id] = (
                    int(host_tool_duration_by_run.get(host_run_id) or 0)
                    + max(0, int(result.get("duration_ms") or 0))
                )
            continue
        if event.event_type == "host.agent_turn.completed":
            host_run_id = str(payload.get("host_run_id") or "")
            try:
                turn_index = int(payload.get("turn_index") or 0)
            except (TypeError, ValueError):
                turn_index = 0
            if host_run_id and turn_index > 0:
                host_turn_indexes_by_run.setdefault(host_run_id, set()).add(
                    turn_index
                )
            continue
        execution_id = str(payload.get("execution_id") or "").strip()
        if not execution_id or execution_id.casefold() in {
            "none",
            "null",
            "nil",
            "undefined",
        }:
            continue
        entry = _execution(execution_id)
        event_run_id = str(getattr(event, "run_id", "") or "")
        if event_run_id:
            entry["host_run_id"] = event_run_id
        created_at = getattr(event, "created_at", None)
        if created_at is not None:
            if entry["first_at"] is None or created_at < entry["first_at"]:
                entry["first_at"] = created_at
            if entry["last_at"] is None or created_at > entry["last_at"]:
                entry["last_at"] = created_at

        if event.event_type == "agent_runtime.tool_loop_turn_recorded":
            metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
            node_id = str(
                metadata.get("target_phase")
                or payload.get("target_phase")
                or metadata.get("node_id")
                or payload.get("node_id")
                or ""
            ).strip()
            if node_id:
                entry["phase_id"] = node_id
                entry["node"] = (
                    "host_target_session"
                    if str(entry.get("host_run_id") or "").strip()
                    else node_id
                )
            entry["turn_statuses"].append(
                {
                    "turn_index": int(payload.get("turn_index") or 0),
                    "status": str(payload.get("status") or ""),
                    "created_at": created_at,
                }
            )
            continue

        if event.event_type == "agent_runtime.model_call_completed":
            usage = payload.get("usage") if isinstance(payload.get("usage"), dict) else {}

            def _usage_number(key: str, *aliases: str) -> int:
                for name in (key, *aliases):
                    try:
                        return max(0, int(usage.get(name) or 0))
                    except (TypeError, ValueError):
                        continue
                return 0

            prompt = _usage_number("prompt_tokens", "prompt")
            completion = _usage_number("completion_tokens", "completion")
            cached = _usage_number("cached_prompt_tokens", "prompt_cache_hit_tokens")
            uncached = _usage_number("uncached_prompt_tokens", "prompt_cache_miss_tokens")
            cached, uncached = _analytics_cache_counts(prompt, cached, uncached)
            entry["model_calls"] += 1
            entry["prompt_tokens"] += prompt
            entry["completion_tokens"] += completion
            entry["cached_prompt_tokens"] += cached
            entry["uncached_prompt_tokens"] += uncached
            entry["model_duration_ms"] += max(0, int(payload.get("duration_ms") or 0))
            provider = str(payload.get("provider") or "unknown")
            model = str(payload.get("model") or "unknown")
            route = f"{provider}/{model}"
            entry["providers"][route] = entry["providers"].get(route, 0) + 1
            continue

        if str(event.event_type or "").startswith(
            ("agent_worker.tool_call_", "agent_runtime.tool_call_")
        ):
            status = str(payload.get("status") or "")
            if status not in {"completed", "failed", "waiting_user"}:
                continue
            tool_id = str(payload.get("tool_id") or payload.get("tool") or "unknown")
            duration = max(0, int(payload.get("duration_ms") or 0))
            turn_index = int(payload.get("turn_index") or 0)
            entry["tool_calls"] += 1
            entry["tool_duration_ms"] += duration
            entry["tool_wall_by_turn"][turn_index] = max(
                int(entry["tool_wall_by_turn"].get(turn_index) or 0), duration
            )
            entry["tool_counts"][tool_id] = int(entry["tool_counts"].get(tool_id) or 0) + 1

    for entry in executions.values():
        host_run_id = str(entry.get("host_run_id") or "")
        if host_run_id and not entry.get("tool_counts"):
            entry["tool_counts"] = dict(host_tools_by_run.get(host_run_id, {}))
        if not entry.get("tool_calls"):
            entry["tool_calls"] = sum(
                int(count or 0)
                for count in entry.get("tool_counts", {}).values()
            )
            entry["tool_duration_ms"] = max(
                int(entry.get("tool_duration_ms") or 0),
                int(host_tool_duration_by_run.get(host_run_id) or 0),
            )
        entry["observed_turn_indexes"] = set(
            host_turn_indexes_by_run.get(host_run_id, ())
        )

    by_node: dict[str, dict[str, Any]] = {}
    for execution_id, entry in executions.items():
        host_run_id = str(entry.get("host_run_id") or "")
        node_id = entry["node"] or "unknown"
        if node_id == "unknown" and host_run_id:
            node_id = "host_target_session"
        if node_id == "unknown":
            # Non-Host workers (for example the standalone Evidence Judge
            # preflight) also use execution ids.  They belong in worker-kind
            # analytics, not in the Host graph node cost table.
            continue
        row = by_node.setdefault(
            node_id,
            {
                "node_id": node_id,
                "phase_ids": [],
                "execution_count": 0,
                "turn_count": 0,
                "completed_turn_count": 0,
                "retry_turn_count": 0,
                "model_call_count": 0,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0,
                "cached_prompt_tokens": 0,
                "uncached_prompt_tokens": 0,
                "cache_hit_rate": 0.0,
                "model_duration_ms": 0,
                "tool_call_count": 0,
                "tool_duration_ms": 0,
                "tool_wall_ms": 0,
                "framework_or_wait_ms": 0,
                "end_to_end_ms": 0,
                "first_event_at": None,
                "last_event_at": None,
                "providers": {},
                "tools": {},
                "executions": [],
                "terminal_status": "",
            },
        )
        first_at = entry["first_at"]
        last_at = entry["last_at"]
        span_ms = 0
        if first_at is not None and last_at is not None:
            span_ms = max(0, int((last_at - first_at).total_seconds() * 1000))
        tool_wall_ms = sum(int(value or 0) for value in entry["tool_wall_by_turn"].values())
        framework_ms = max(0, span_ms - int(entry["model_duration_ms"] or 0) - tool_wall_ms)
        entry_terminal_status = ""
        for turn in entry["turn_statuses"]:
            if turn.get("created_at") is not None:
                entry_terminal_status = str(turn.get("status") or "")
        execution_cached = int(entry["cached_prompt_tokens"] or 0)
        execution_uncached = int(entry["uncached_prompt_tokens"] or 0)
        execution_turn_count = max(
            len(entry["turn_statuses"]),
            len(entry["observed_turn_indexes"]),
        )
        row["executions"].append(
            {
                "execution_id": execution_id,
                "turn_count": execution_turn_count,
                "terminal_status": entry_terminal_status,
                "model_call_count": int(entry["model_calls"] or 0),
                "prompt_tokens": int(entry["prompt_tokens"] or 0),
                "completion_tokens": int(entry["completion_tokens"] or 0),
                "total_tokens": int(entry["prompt_tokens"] or 0) + int(entry["completion_tokens"] or 0),
                "cached_prompt_tokens": execution_cached,
                "uncached_prompt_tokens": execution_uncached,
                "cache_hit_rate": (
                    round(execution_cached / (execution_cached + execution_uncached), 4)
                    if execution_cached + execution_uncached
                    else 0.0
                ),
                "model_duration_ms": int(entry["model_duration_ms"] or 0),
                "tool_call_count": int(entry["tool_calls"] or 0),
                "tool_duration_ms": int(entry["tool_duration_ms"] or 0),
                "tool_wall_ms": tool_wall_ms,
                "framework_or_wait_ms": framework_ms,
                "end_to_end_ms": span_ms,
                "first_event_at": first_at,
                "last_event_at": last_at,
                "providers": [
                    {"route": route, "model_call_count": count}
                    for route, count in sorted(entry["providers"].items(), key=lambda item: (-int(item[1]), str(item[0])))
                ],
                "tools": [
                    {"tool_id": tool_id, "call_count": count}
                    for tool_id, count in sorted(entry["tool_counts"].items(), key=lambda item: (-int(item[1]), str(item[0])))
                ],
            }
        )

        row["execution_count"] += 1
        phase_id = str(entry.get("phase_id") or "")
        if phase_id and phase_id not in row["phase_ids"]:
            row["phase_ids"].append(phase_id)
        row["turn_count"] += execution_turn_count
        for turn in entry["turn_statuses"]:
            status = str(turn.get("status") or "")
            if status == "completed":
                row["completed_turn_count"] += 1
            if status in {"ready", "deferred", "failed"}:
                row["retry_turn_count"] += 1
            if turn.get("created_at") is not None:
                row["terminal_status"] = status
        row["model_call_count"] += int(entry["model_calls"] or 0)
        row["prompt_tokens"] += int(entry["prompt_tokens"] or 0)
        row["completion_tokens"] += int(entry["completion_tokens"] or 0)
        row["total_tokens"] += int(entry["prompt_tokens"] or 0) + int(entry["completion_tokens"] or 0)
        row["cached_prompt_tokens"] += int(entry["cached_prompt_tokens"] or 0)
        row["uncached_prompt_tokens"] += int(entry["uncached_prompt_tokens"] or 0)
        row["model_duration_ms"] += int(entry["model_duration_ms"] or 0)
        row["tool_call_count"] += int(entry["tool_calls"] or 0)
        row["tool_duration_ms"] += int(entry["tool_duration_ms"] or 0)
        row["tool_wall_ms"] += tool_wall_ms
        row["framework_or_wait_ms"] += framework_ms
        row["end_to_end_ms"] += span_ms
        if first_at is not None and (row["first_event_at"] is None or first_at < row["first_event_at"]):
            row["first_event_at"] = first_at
        if last_at is not None and (row["last_event_at"] is None or last_at > row["last_event_at"]):
            row["last_event_at"] = last_at
        for provider, count in entry["providers"].items():
            row["providers"][provider] = int(row["providers"].get(provider) or 0) + int(count)
        for tool_id, count in entry["tool_counts"].items():
            row["tools"][tool_id] = int(row["tools"].get(tool_id) or 0) + int(count)

    for row in by_node.values():
        cached = int(row.get("cached_prompt_tokens") or 0)
        uncached = int(row.get("uncached_prompt_tokens") or 0)
        if cached + uncached > 0:
            row["cache_hit_rate"] = round(cached / (cached + uncached), 4)
        row["tools"] = [
            {"tool_id": tool_id, "call_count": count}
            for tool_id, count in sorted(row["tools"].items(), key=lambda item: (-int(item[1]), str(item[0])))
        ]
        row["providers"] = [
            {"route": route, "model_call_count": count}
            for route, count in sorted(row["providers"].items(), key=lambda item: (-int(item[1]), str(item[0])))
        ]
    return sorted(by_node.values(), key=lambda row: str(row.get("first_event_at") or ""))


def _engagement_run_analytics_payload(
    events: tuple[AgentEvent, ...],
    *,
    stage: str = "all",
    usage_ledger: tuple[ModelUsageRecord, ...] = (),
) -> dict[str, Any]:
    """Aggregate per-worker-kind runtime cost/progress from durable events."""
    tasks = _analytics_task_rows(events)
    by_kind = _analytics_by_worker_kind(events, tasks, usage_ledger)
    stage_kinds = _ANALYTICS_STAGE_KINDS.get(stage)
    if stage_kinds is not None:
        # Keep the task table under the same stage filter as llm_usage and
        # tool_costs. Publishing all worker kinds in the table while the totals
        # and header used one stage made the same panel show 154K and 1.53M
        # tokens side by side.
        tasks = {
            task_id: row
            for task_id, row in tasks.items()
            if str(row.get("worker_kind") or "") in stage_kinds
        }
        by_kind = {
            kind: row
            for kind, row in by_kind.items()
            if kind in stage_kinds
        }
    return {
        "schema_version": "netsec.run_analytics/1",
        "task_count": len(tasks),
        "by_worker_kind": sorted(by_kind.values(), key=lambda row: -int(row.get("task_count") or 0)),
        "by_stage": _analytics_by_stage(by_kind),
        "totals": _analytics_totals(tasks, by_kind),
        "llm_usage": _analytics_llm_usage(events, stage, usage_ledger),
        "tool_costs": _analytics_tool_costs(events, tasks, stage),
        "by_host_node": _analytics_by_host_node(events),
    }


__all__ = [
    "_analytics_by_host_node",
    "_analytics_by_stage",
    "_analytics_by_worker_kind",
    "_analytics_cache_counts",
    "_analytics_llm_usage",
    "_analytics_task_rows",
    "_analytics_tool_costs",
    "_analytics_totals",
    "_engagement_run_analytics_payload",
]
