"""Host Agent runtime-health readings derived from durable events."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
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

    for event in events:
        event_type = str(getattr(event, "event_type", "") or "")
        payload = _payload(event)
        if event_type == "host.agent_turn.completed":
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
    }


__all__ = ["summarize_host_runtime_health"]
