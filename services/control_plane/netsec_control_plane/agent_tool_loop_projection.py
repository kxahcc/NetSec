from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from netsec_v2_contracts import AgentEvent

from .app_helpers import (
    _compact_event_text,
    _dedupe_evidence_judgements,
    _dedupe_preserve_order,
    _dicts_from_any,
    _normalize_evidence_judgements,
    _strings_from_any,
)
from .app_models import AgentToolLoopTurnRecord


def _compact_mapping_for_event(value: dict[str, Any], *, limit: int, chars: int) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for index, (key, item) in enumerate((value or {}).items()):
        if index >= limit:
            result["..."] = f"{len(value) - limit} more key(s)"
            break
        if isinstance(item, dict):
            result[str(key)] = _compact_mapping_for_event(item, limit=max(4, limit // 2), chars=chars)
        elif isinstance(item, list):
            result[str(key)] = [_compact_event_text(child, chars) for child in item[:8]]
        else:
            result[str(key)] = _compact_event_text(item, chars) if isinstance(item, str) else item
    return result


def _compact_tool_loop_call(value: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": _compact_event_text(value.get("id") or value.get("call_id") or "", 160),
        "type": _compact_event_text(value.get("type") or "function", 80),
        "function": _compact_mapping_for_event(value.get("function") if isinstance(value.get("function"), dict) else {}, limit=8, chars=500),
        "name": _compact_event_text(value.get("name") or "", 160),
        "arguments": _compact_event_text(value.get("arguments") or "", 1200),
    }


def _compact_tool_loop_message(message: dict[str, Any]) -> dict[str, Any]:
    compacted: dict[str, Any] = {}
    for key, value in (message or {}).items():
        if key in {"content", "reasoning", "analysis"}:
            compacted[key] = _compact_event_text(value, 1800)
        elif key == "tool_calls" and isinstance(value, list):
            compacted[key] = [
                _compact_tool_loop_call(item if isinstance(item, dict) else {"value": item})
                for item in value[:16]
            ]
        elif isinstance(value, (str, int, float, bool)) or value is None:
            compacted[str(key)] = value
        elif isinstance(value, dict):
            compacted[str(key)] = _compact_mapping_for_event(value, limit=12, chars=500)
        elif isinstance(value, list):
            compacted[str(key)] = [_compact_event_text(item, 320) for item in value[:16]]
        else:
            compacted[str(key)] = _compact_event_text(value, 500)
    return compacted


def _host_target_tool_loop_turn_records(
    events: tuple[AgentEvent, ...],
    *,
    task_id: str,
    host_run_id: str,
    limit: int,
) -> tuple[AgentToolLoopTurnRecord, ...]:
    """Project the persistent Host target loop into the shared turn read model.

    The Host loop owns a durable checkpoint and model/tool lifecycle, but its
    event vocabulary (``host.agent_turn.completed`` and
    ``host.tool_batch.completed``) previously stayed invisible to the common
    task tool-loop and session cockpit readers.  That made a live run with
    model calls and tools read as ``0 turns`` in the UI.  This adapter is a
    read-time projection over those authoritative events; it neither duplicates
    facts in the ledger nor invents assistant text.
    """

    groups: dict[int, dict[str, AgentEvent]] = {}
    for event in events:
        if event.event_type not in {
            "host.agent_turn.completed",
            "host.tool_batch.completed",
        }:
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        if str(payload.get("host_run_id") or event.run_id or "") != host_run_id:
            continue
        try:
            turn_index = int(payload.get("turn_index") or 0)
        except (TypeError, ValueError):
            continue
        if turn_index <= 0:
            continue
        group = groups.setdefault(turn_index, {})
        if event.event_type == "host.agent_turn.completed":
            group["agent"] = event
        else:
            group["tools"] = event

    def _evidence_ids(payload: Mapping[str, Any]) -> tuple[tuple[str, ...], tuple[str, ...]]:
        evidence_refs = payload.get("evidence_refs") if isinstance(payload.get("evidence_refs"), list) else []
        evidence_ids = tuple(
            dict.fromkeys(
                item
                for item in (
                    str(ref.get("evidence_id") or ref.get("id") or "").strip()
                    if isinstance(ref, dict)
                    else str(ref or "").strip()
                    for ref in evidence_refs
                )
                if item
            )
        )
        observation_ids = tuple(
            dict.fromkeys(
                str(ref.get("evidence_id") or ref.get("id") or "").strip()
                for ref in evidence_refs
                if isinstance(ref, dict)
                and str(ref.get("information_source") or "") == "observation"
                and str(ref.get("evidence_id") or ref.get("id") or "").strip()
            )
        )
        return evidence_ids, observation_ids

    # Host events are snapshots: the same cumulative evidence list appears in
    # each turn.  A turn record must expose what that turn added, otherwise a
    # 37-turn run repeats thousands of old refs in the tool-loop/cockpit read.
    evidence_delta_by_turn: dict[int, tuple[str, ...]] = {}
    observation_delta_by_turn: dict[int, tuple[str, ...]] = {}
    seen_evidence: set[str] = set()
    seen_observations: set[str] = set()
    for turn_index in sorted(groups):
        group = groups[turn_index]
        source_event = group.get("agent") or group.get("tools")
        payload = source_event.payload if source_event is not None and isinstance(source_event.payload, dict) else {}
        current_evidence, current_observations = _evidence_ids(payload)
        evidence_delta_by_turn[turn_index] = tuple(
            item for item in current_evidence if item not in seen_evidence
        )[-8:]
        observation_delta_by_turn[turn_index] = tuple(
            item for item in current_observations if item not in seen_observations
        )[-8:]
        seen_evidence.update(current_evidence)
        seen_observations.update(current_observations)

    records: list[AgentToolLoopTurnRecord] = []
    for turn_index, group in groups.items():
        agent_event = group.get("agent")
        tools_event = group.get("tools")
        source_event = tools_event or agent_event
        if source_event is None:
            continue
        payload = source_event.payload if isinstance(source_event.payload, dict) else {}
        decision = payload.get("last_decision") if isinstance(payload.get("last_decision"), dict) else {}
        evidence_ids = evidence_delta_by_turn.get(turn_index, ())
        observation_ids = observation_delta_by_turn.get(turn_index, ())
        result_rows = (
            tools_event.payload.get("recent_results", [])
            if tools_event is not None and isinstance(tools_event.payload, dict)
            else []
        )
        tool_calls: list[dict[str, Any]] = []
        result_envelopes: list[dict[str, Any]] = []
        for item in result_rows if isinstance(result_rows, list) else []:
            if not isinstance(item, dict):
                continue
            raw_status = str(item.get("status") or "").strip().lower()
            status = (
                "failed"
                if raw_status in {"error", "failed", "failure"}
                else "completed"
            )
            call = {
                "call_id": str(item.get("call_id") or item.get("envelope_id") or ""),
                "tool_id": str(item.get("tool_id") or "unknown"),
                "status": status,
                "duration_ms": max(0, int(item.get("duration_ms") or 0)),
            }
            tool_calls.append(call)
            envelope = dict(call)
            for key in ("summary", "result_preview", "error"):
                value = item.get(key)
                if value not in (None, "", [], {}):
                    envelope[key] = value
            result_envelopes.append(envelope)
        metadata = {
            "source": "host_target_session_event",
            "phase_label": str(payload.get("phase_label") or ""),
            "terminal_status": str(payload.get("terminal_status") or ""),
            "hypothesis_count": len(payload.get("hypotheses") or ())
            if isinstance(payload.get("hypotheses"), list)
            else 0,
            "obligation_count": len(payload.get("obligations") or ())
            if isinstance(payload.get("obligations"), list)
            else 0,
            "last_decision": _compact_mapping_for_event(decision, limit=12, chars=600),
            "context_metrics": _compact_mapping_for_event(
                payload.get("context_metrics")
                if isinstance(payload.get("context_metrics"), dict)
                else {},
                limit=16,
                chars=500,
            ),
            "model_usage": payload.get("model_usage")
            if isinstance(payload.get("model_usage"), dict)
            else {},
            "budget": payload.get("budget") if isinstance(payload.get("budget"), dict) else {},
        }
        records.append(
            AgentToolLoopTurnRecord(
                turn_id=f"{host_run_id}:turn:{turn_index}",
                task_id=task_id,
                event_id=source_event.event_id,
                host_run_id=host_run_id,
                turn_index=turn_index,
                status="completed",
                summary=_compact_event_text(decision.get("reason") or "", 1200),
                chosen_action=_compact_event_text(decision.get("decision") or "", 240),
                tool_calls=tuple(tool_calls),
                tool_result_envelopes=tuple(result_envelopes),
                tool_result_envelope_refs=tuple(
                    item["call_id"] for item in tool_calls if item.get("call_id")
                ),
                evidence_ref_ids=evidence_ids,
                observation_evidence_ref_ids=observation_ids,
                actor=source_event.actor,
                created_at=source_event.created_at,
                metadata=metadata,
            )
        )
    return tuple(sorted(records, key=lambda item: (item.created_at, item.turn_index))[-limit:])


def _agent_tool_loop_turn_records(
    events: tuple[AgentEvent, ...],
    *,
    task_id: str,
    limit: int,
    host_run_id: str = "",
) -> tuple[AgentToolLoopTurnRecord, ...]:
    records: list[AgentToolLoopTurnRecord] = []
    # Build the platform-owned observation set before projecting
    # historical turns. Older replay records may contain accepted
    # judgements for fictional/stale ids; the read model must not
    # resurrect those claims after the write-side normalizer was added.
    observation_ids: set[str] = set()
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        if str(payload.get("task_id") or "") != task_id:
            continue
        metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
        observation_ids.update(_strings_from_any(payload.get("observation_evidence_ref_ids")))
        observation_ids.update(_strings_from_any(metadata.get("observation_evidence_ref_ids")))
    valid_observation_ids = frozenset(item for item in observation_ids if item.strip())
    for event in events:
        if event.event_type != "agent_runtime.tool_loop_turn_recorded":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        if str(payload.get("task_id") or "") != task_id:
            continue
        raw_metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
        compact_metadata = _compact_mapping_for_event(raw_metadata, limit=12, chars=500)
        for key in (
            "handler_mode",
            "failure_category",
            "reflection_required",
            "judge_required",
            "tool_result_envelope_refs",
            "tool_result_resource_refs",
            "stale_or_superseded_refs",
            "repair_actions",
            "evidence_judgements",
            "observation_evidence_ref_ids",
            "service_finding_refs",
            "hypothesis_refs",
            "work_order_refs",
            "web_existence_refs",
            "web_access_refs",
            "l3_candidate_refs",
            "poc_strategy_refs",
            "command_primitive_refs",
            "l4_control_refs",
            "l5_impact_refs",
            "checkpoint_refs",
            "resume_plan_refs",
            "failure_attribution_refs",
            "evidence_ref_ids",
            "unresolved_evidence_ref_ids",
            "token_budget",
            "used_tokens",
            "estimated_request_tokens",
            "request_skipped",
            "actual_usage_over_budget",
            "max_tool_calls",
            "used_tool_calls",
            "requested_tool_calls",
            "remaining_tool_calls",
            "tool_batch_executed",
            "worker_lease_id",
            "execute_tools",
            "dry_run_llm",
            "provider",
            "route",
            "usage",
            "auto_continue_reason",
            "contract_repair_only",
            "tool_budget_exhausted_force_final",
            "contract_failure_count",
            "contract_retry_summary",
            "contract_context_refresh_requested",
        ):
            if key in raw_metadata:
                compact_metadata[key] = raw_metadata[key]
        tool_result_envelope_refs = _dedupe_preserve_order(
            (
                *_strings_from_any(payload.get("tool_result_envelope_refs")),
                *_strings_from_any(raw_metadata.get("tool_result_envelope_refs")),
            )
        )
        evidence_judgements = _dedupe_evidence_judgements(
            _normalize_evidence_judgements(
                tuple(
                    (
                        *_dicts_from_any(payload.get("evidence_judgements")),
                        *_dicts_from_any(raw_metadata.get("evidence_judgements")),
                    )
                ),
                candidate_ids=valid_observation_ids,
            )
        )
        repair_actions = _dedupe_preserve_order(
            (
                *_strings_from_any(payload.get("repair_actions")),
                *_strings_from_any(raw_metadata.get("repair_actions")),
            )
        )
        records.append(
            AgentToolLoopTurnRecord(
                turn_id=str(payload.get("turn_id") or event.event_id),
                task_id=task_id,
                event_id=event.event_id,
                host_run_id=str(payload.get("host_run_id") or event.run_id or ""),
                execution_id=str(payload.get("execution_id") or ""),
                turn_index=int(payload.get("turn_index") or 0),
                status=str(payload.get("status") or ""),
                summary=_compact_event_text(payload.get("summary") or "", 2000),
                thought_summary=_compact_event_text(payload.get("thought_summary") or "", 2000),
                chosen_action=_compact_event_text(payload.get("chosen_action") or "", 1200),
                llm_message=_compact_tool_loop_message(
                    payload.get("llm_message") if isinstance(payload.get("llm_message"), dict) else {}
                ),
                tool_calls=tuple(
                    _compact_mapping_for_event(item, limit=10, chars=600)
                    for item in (payload.get("tool_calls") if isinstance(payload.get("tool_calls"), list) else [])
                    if isinstance(item, dict)
                ),
                tool_result_envelopes=tuple(
                    {
                        key: item.get(key)
                        for key in (
                            "envelope_id",
                            "tool_id",
                            "command",
                            "request_arguments",
                            "status",
                            "returncode",
                            "summary",
                            "result_preview",
                            "key_facts",
                            "parsed_findings_preview",
                            "failure_category",
                            "failure_class",
                            "artifact_refs",
                            "evidence_refs",
                        )
                        if item.get(key) not in (None, "", [], {})
                    }
                    for item in (payload.get("tool_result_envelopes") if isinstance(payload.get("tool_result_envelopes"), list) else [])
                    if isinstance(item, dict)
                ),
                tool_result_envelope_refs=tuple(tool_result_envelope_refs),
                evidence_ref_ids=tuple(_strings_from_any(payload.get("evidence_ref_ids"))),
                observation_evidence_ref_ids=tuple(
                    _dedupe_preserve_order(
                        (
                            *_strings_from_any(payload.get("observation_evidence_ref_ids")),
                            *_strings_from_any(raw_metadata.get("observation_evidence_ref_ids")),
                        )
                    )
                ),
                unresolved_evidence_ref_ids=tuple(
                    _dedupe_preserve_order(
                        (
                            *_strings_from_any(payload.get("unresolved_evidence_ref_ids")),
                            *_strings_from_any(raw_metadata.get("unresolved_evidence_ref_ids")),
                        )
                    )
                ),
                evidence_judgements=tuple(evidence_judgements),
                failure_attribution=_compact_mapping_for_event(
                    payload.get("failure_attribution") if isinstance(payload.get("failure_attribution"), dict) else {},
                    limit=12,
                    chars=800,
                ),
                repair_actions=tuple(repair_actions),
                reflection_required=bool(payload.get("reflection_required") or raw_metadata.get("reflection_required")),
                judge_required=bool(payload.get("judge_required") or raw_metadata.get("judge_required") or evidence_judgements or tool_result_envelope_refs),
                next_action=_compact_event_text(payload.get("next_action") or "", 1200),
                actor=event.actor,
                created_at=event.created_at,
                metadata=compact_metadata,
            )
        )
    # The persistent Host run-agent resets turn_index for each graph node.
    # Ordering by turn_index made an older node with index 2 look newer than a
    # just-completed node with index 1; event time is the actual chronology.
    if host_run_id:
        existing_turns = {
            turn.turn_index
            for turn in records
            if turn.host_run_id == host_run_id
        }
        records.extend(
            turn
            for turn in _host_target_tool_loop_turn_records(
                events,
                task_id=task_id,
                host_run_id=host_run_id,
                limit=limit,
            )
            if turn.turn_index not in existing_turns
        )
    return tuple(sorted(records, key=lambda item: (item.created_at, item.event_id, item.turn_id))[-limit:])


__all__ = [
    "_agent_tool_loop_turn_records",
    "_compact_mapping_for_event",
    "_compact_tool_loop_call",
    "_compact_tool_loop_message",
    "_host_target_tool_loop_turn_records",
]
