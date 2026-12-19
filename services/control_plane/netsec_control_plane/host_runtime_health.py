"""Host Agent runtime-health readings derived from durable events."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
import json
from statistics import median
from typing import Any


def _payload(event: Any) -> Mapping[str, Any]:
    payload = getattr(event, "payload", None)
    if not isinstance(payload, Mapping):
        return {}
    nested = payload.get("payload")
    return nested if isinstance(nested, Mapping) else payload


def _median(values: list[int]) -> float:
    return round(float(median(values)), 2) if values else 0.0


def summarize_host_runtime_health(events: Iterable[Any]) -> dict[str, Any]:
    """Summarize model decisions, contract failures and prompt/tool-schema pressure."""

    decision_counts: Counter[str] = Counter()
    decision_authors: Counter[str] = Counter()
    contract_failures: Counter[str] = Counter()
    repair_keys: set[tuple[Any, ...]] = set()
    prompt_chars: list[int] = []
    tool_schema_chars: list[int] = []
    provider_tool_counts: list[int] = []
    tool_choices: Counter[str] = Counter()
    loaded_skills: set[str] = set()
    source_tools_used: set[str] = set()
    source_usage_rows: dict[str, Mapping[str, Any]] = {}
    model_usage_by_role: dict[str, dict[str, int]] = {}

    for event in events:
        event_type = str(getattr(event, "event_type", "") or "")
        payload = _payload(event)
        if event_type == "host.agent_turn.completed":
            metadata = payload.get("metadata")
            metadata = metadata if isinstance(metadata, Mapping) else {}
            loaded_skills.update(
                str(name)
                for name in (
                    payload.get("loaded_skill_names")
                    or metadata.get("loaded_skill_names")
                    or metadata.get("seeded_skill_names")
                    or ()
                )
                if str(name)
            )
            source_tools_used.update(
                str(name)
                for name in (
                    payload.get("source_tools_used")
                    or metadata.get("source_tools_used")
                    or ()
                )
                if str(name)
            )
            for row in (
                payload.get("source_usage")
                or metadata.get("source_usage")
                or ()
            ):
                if not isinstance(row, Mapping):
                    continue
                key = json.dumps(dict(row), ensure_ascii=False, sort_keys=True, default=str)
                source_usage_rows[key] = dict(row)
            decision = payload.get("last_decision")
            if isinstance(decision, Mapping) and decision:
                decision_counts[str(decision.get("decision") or "unknown")] += 1
                decision_authors[str(decision.get("decided_by") or "unattributed")] += 1
            context_metrics = payload.get("context_metrics")
            if isinstance(context_metrics, (list, tuple)):
                for metric in context_metrics:
                    if not isinstance(metric, Mapping):
                        continue
                    if str(metric.get("kind") or "") != "model_contract_repair":
                        continue
                    signature = str(metric.get("failure_signature") or "unknown")
                    key = (
                        metric.get("turn_index"),
                        metric.get("attempt"),
                        metric.get("total_failures"),
                        signature,
                        metric.get("error"),
                    )
                    if key in repair_keys:
                        continue
                    repair_keys.add(key)
                    contract_failures[signature] += 1
        elif event_type == "agent_runtime.model_call_completed":
            metadata = payload.get("metadata")
            task_id = str(payload.get("task_id") or "")
            if task_id and not task_id.startswith("host_target."):
                continue
            usage = payload.get("usage")
            if isinstance(usage, Mapping):
                role = str(
                    (
                        metadata.get("role")
                        if isinstance(metadata, Mapping)
                        else ""
                    )
                    or payload.get("agent_role")
                    or "unknown"
                )
                row = model_usage_by_role.setdefault(
                    role,
                    {
                        "calls": 0,
                        "prompt_tokens": 0,
                        "cached_prompt_tokens": 0,
                        "uncached_prompt_tokens": 0,
                        "completion_tokens": 0,
                        "duration_ms": 0,
                    },
                )
                prompt_tokens = int(usage.get("prompt_tokens") or 0)
                cached_tokens = int(
                    usage.get("cached_prompt_tokens")
                    or usage.get("prompt_cache_hit_tokens")
                    or 0
                )
                row["calls"] += 1
                row["prompt_tokens"] += prompt_tokens
                row["cached_prompt_tokens"] += cached_tokens
                row["uncached_prompt_tokens"] += max(
                    0,
                    int(
                        usage.get("uncached_prompt_tokens")
                        or prompt_tokens - cached_tokens
                    ),
                )
                row["completion_tokens"] += int(
                    usage.get("completion_tokens") or 0
                )
                row["duration_ms"] += int(payload.get("duration_ms") or 0)
            prefix = metadata.get("prompt_prefix") if isinstance(metadata, Mapping) else None
            if not isinstance(prefix, Mapping):
                continue
            full_chars = int(prefix.get("full_prompt_chars") or 0)
            if full_chars > 0:
                prompt_chars.append(full_chars)
            schema_chars = int(prefix.get("actual_provider_tool_schema_chars") or 0)
            if schema_chars > 0:
                tool_schema_chars.append(schema_chars)
            tool_count = int(prefix.get("actual_provider_tool_count") or 0)
            if tool_count > 0:
                provider_tool_counts.append(tool_count)
            choice = str(prefix.get("provider_tool_choice") or "")
            if choice:
                tool_choices[choice] += 1

    source_rows = tuple(source_usage_rows.values())
    for row in source_rows:
        source_tools_used.update(
            str(source).strip()
            for source in row.get("sources") or ()
            if str(source).strip()
        )
    source_citations = [
        row
        for row in source_rows
        if str(row.get("scope") or "claim").strip().lower() in {"claim", "session"}
        and str(row.get("decided_by") or "").strip().lower() == "model"
        and bool([item for item in row.get("sources") or () if str(item).strip()])
        and bool([item for item in row.get("source_refs") or () if str(item).strip()])
    ]
    skill_citations = [
        row for row in source_citations if "skill" in set(row.get("sources") or ())
    ]
    for usage in model_usage_by_role.values():
        prompt_tokens = usage["prompt_tokens"]
        usage["cache_hit_ratio"] = round(
            usage["cached_prompt_tokens"] / prompt_tokens,
            4,
        ) if prompt_tokens else 0.0
    agent_usage = {
        key: sum(
            values[key]
            for role, values in model_usage_by_role.items()
            if role != "evidence_judge"
        )
        for key in (
            "calls",
            "prompt_tokens",
            "cached_prompt_tokens",
            "uncached_prompt_tokens",
            "completion_tokens",
            "duration_ms",
        )
    }
    agent_usage["cache_hit_ratio"] = round(
        agent_usage["cached_prompt_tokens"] / agent_usage["prompt_tokens"],
        4,
    ) if agent_usage["prompt_tokens"] else 0.0
    judge_usage = model_usage_by_role.get("evidence_judge")
    return {
        "host_decision_mix": dict(sorted(decision_counts.items())),
        "host_decision_author_mix": dict(sorted(decision_authors.items())),
        "host_contract_failure_by_signature": dict(
            sorted(contract_failures.items(), key=lambda item: (-item[1], item[0]))
        ),
        "host_contract_repair_attempt_count": sum(contract_failures.values()),
        "host_prompt_observation_count": len(prompt_chars),
        "host_prompt_chars_median": _median(prompt_chars),
        "host_prompt_chars_max": max(prompt_chars, default=0),
        "host_tool_schema_chars_median": _median(tool_schema_chars),
        "host_tool_schema_chars_max": max(tool_schema_chars, default=0),
        "host_provider_tool_count_median": _median(provider_tool_counts),
        "host_provider_tool_count_max": max(provider_tool_counts, default=0),
        "host_tool_choice_counts": dict(sorted(tool_choices.items())),
        "host_loaded_skills": sorted(loaded_skills),
        "host_loaded_skill_count": len(loaded_skills),
        "host_source_tools_used": sorted(source_tools_used),
        "host_source_usage_row_count": len(source_rows),
        "host_source_citation_count": len(source_citations),
        "host_skill_citation_count": len(skill_citations),
        "host_capability_attribution_gap": (
            "loaded_but_never_cited"
            if loaded_skills and not source_citations
            else ""
        ),
        "host_model_usage_by_role": dict(sorted(model_usage_by_role.items())),
        "host_agent_model_usage": agent_usage,
        "evidence_judge_model_usage": dict(judge_usage or {}),
    }


__all__ = ["summarize_host_runtime_health"]
