#!/usr/bin/env python3
"""Offline invariant replay for a recorded Host target session.

This script makes no model calls and mutates nothing. It reads the persisted
Host turn events, replays state-invariant checks and prints capability,
coverage and efficiency readings. Use it before a live acceptance run whenever
the Host loop or context projection changes.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
from statistics import median
import urllib.parse
import urllib.request
from collections.abc import Iterable, Mapping
from typing import Any


_TERMINAL_HYPOTHESIS_STATUSES = frozenset(
    {"accepted", "refuted", "inconclusive", "not_attempted", "closed"}
)
_TERMINAL_OBLIGATION_STATUSES = frozenset(
    {"accepted", "refuted", "inconclusive", "not_attempted", "closed"}
)


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _rows(value: Any) -> list[Mapping[str, Any]]:
    return [row for row in value or () if isinstance(row, Mapping)]


def _values(value: Any) -> list[Any]:
    if value in (None, "", (), [], {}):
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, Iterable) and not isinstance(value, Mapping):
        return list(value)
    return []


def _event_rows(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [dict(row) for row in payload if isinstance(row, Mapping)]
    value = _mapping(payload)
    return [
        dict(row)
        for row in _rows(value.get("events"))
    ]


def _hypothesis_rows(value: Any) -> list[Mapping[str, Any]]:
    if isinstance(value, Mapping):
        return _rows(value.values())
    return _rows(value)


def _obligation_rows(value: Any) -> list[Mapping[str, Any]]:
    if isinstance(value, Mapping):
        return _rows(value.values())
    return _rows(value)


def _compact_budget(value: Any) -> dict[str, Any]:
    budget = _mapping(value)
    return {
        key: budget.get(key)
        for key in (
            "max_turns",
            "effective_turn_limit",
            "max_tool_calls",
            "tool_calls_used",
            "resource_reads_used",
            "resource_reads_remaining",
            "artifact_repeat_read_count",
            "model_contract_failures",
            "workflow_correction_count",
            "decision_loop_breaker_count",
            "coverage_lane_starvation_count",
            "proof_tail_used",
            "proof_tail_segments",
            "proof_tail_turns",
            "proof_tail_end_turn",
            "proof_tail_reason",
            "settlement_reentry_reason",
            "proof_tail_reentry_authorized",
            "judge_evidence_tail_segments",
            "judge_evidence_tail_end_turn",
            "claim_lane_cooldown_until_turn",
            "settlement_mode",
            "coverage_disposition",
            "exhausted_reason",
            "terminal_reason",
        )
        if key in budget and budget.get(key) not in (None, "", [], {})
    } | {
        "read_receipt_count": len(_mapping(budget.get("read_receipts")).get("items") or {}),
    }


def _compact_contract_state(
    state: Mapping[str, Any],
    *,
    include_details: bool = False,
) -> dict[str, Any]:
    """Keep state transitions needed by replay without raw evidence bodies."""

    ledger = _mapping(state.get("domain_ledger"))
    if include_details:
        hypotheses = [
            {
                "id": str(row.get("hypothesis_id") or row.get("id") or ""),
                "claim_class": str(row.get("claim_class") or row.get("class") or ""),
                "effect_kind": str(row.get("effect_kind") or ""),
                "target": str(row.get("target") or ""),
                "method": str(row.get("method") or ""),
                "parameter": str(row.get("parameter") or ""),
                "status": str(row.get("status") or ""),
                "evidence_refs": _values(row.get("evidence_refs")),
            }
            for row in _hypothesis_rows(state.get("hypotheses"))
        ]
        obligations = [
            {
                "id": str(row.get("obligation_id") or row.get("id") or ""),
                "claim_class": str(row.get("claim_class") or row.get("class") or ""),
                "target": str(row.get("target") or ""),
                "method": str(row.get("method") or ""),
                "parameter": str(row.get("parameter") or ""),
                "status": str(row.get("status") or ""),
                "evidence_refs": _values(row.get("evidence_refs")),
            }
            for row in _obligation_rows(state.get("obligations"))
        ]
    else:
        hypotheses = [
            {
                "id": str(row.get("hypothesis_id") or row.get("id") or ""),
                "claim_class": str(row.get("claim_class") or row.get("class") or ""),
                "status": str(row.get("status") or ""),
            }
            for row in _hypothesis_rows(state.get("hypotheses"))
        ]
        obligations = [
            {
                "id": str(row.get("obligation_id") or row.get("id") or ""),
                "claim_class": str(row.get("claim_class") or row.get("class") or ""),
                "status": str(row.get("status") or ""),
            }
            for row in _obligation_rows(state.get("obligations"))
        ]
    compact = {
        "turn_index": int(state.get("turn_index") or 0),
        "phase_label": str(state.get("phase_label") or ""),
        "terminal_status": str(state.get("terminal_status") or ""),
        "last_decision": dict(_mapping(state.get("last_decision"))),
        "hypotheses": hypotheses,
        "obligations": obligations,
        "evidence_ref_count": len(_values(state.get("evidence_refs"))),
        "evidence_fact_count": len(_rows(state.get("evidence_facts"))),
        "recent_result_count": len(_rows(state.get("recent_results"))),
        "domain_ledger": {
            "revision": int(ledger.get("revision") or 0),
            "finding_count": len(_rows(ledger.get("findings"))),
            "verdict_count": len(_rows(ledger.get("verdicts"))),
            "proof_attempt_count": len(_rows(ledger.get("proof_attempts"))),
            "coverage_debt_count": len(_rows(ledger.get("coverage_debt"))),
        },
        "model_usage": dict(_mapping(state.get("model_usage"))),
        "tool_usage": [
            {
                "tool_id": str(row.get("tool_id") or identity or ""),
                "calls": int(row.get("calls") or 0),
                "successful_calls": int(row.get("successful_calls") or 0),
                "failed_calls": int(row.get("failed_calls") or 0),
            }
            for identity, row in _mapping(state.get("tool_usage")).items()
            if isinstance(row, Mapping)
        ],
        "budget": _compact_budget(state.get("budget")),
        "context_metrics": _rows(state.get("context_metrics"))[-1:],
    }
    if include_details:
        compact["evidence_refs"] = list(
            dict.fromkeys(
                str(item) for item in _values(state.get("evidence_refs"))
            )
        )
        compact["evidence_facts"] = [
            {
                "kind": str(row.get("kind") or ""),
                "target": str(row.get("target") or ""),
                "summary": str(row.get("summary") or "")[:260],
                "evidence_refs": _values(row.get("evidence_refs")),
            }
            for row in _rows(state.get("evidence_facts"))
        ]
        compact["recent_results"] = [
            {
                "turn_index": int(row.get("turn_index") or 0),
                "tool_id": str(row.get("tool_id") or ""),
                "status": str(row.get("status") or ""),
                "summary": str(row.get("summary") or "")[:320],
                "evidence_refs": _values(row.get("evidence_refs")),
                "argument_fingerprint": str(
                    row.get("argument_fingerprint") or ""
                ),
            }
            for row in _rows(state.get("recent_results"))
        ]
        compact["domain_ledger"] = {
            "revision": int(ledger.get("revision") or 0),
            "findings": _rows(ledger.get("findings")),
            "verdicts": _rows(ledger.get("verdicts")),
            "proof_attempts": _rows(ledger.get("proof_attempts")),
            "coverage_debt": _rows(ledger.get("coverage_debt")),
        }
    return compact


def compact_trace_payload(payload: Any) -> dict[str, Any]:
    """Build a deterministic trace fixture from live events plus Host state."""

    envelope = _mapping(payload)
    events = _event_rows(payload)
    host_state = _mapping(envelope.get("host_state"))
    if isinstance(host_state.get("state"), Mapping):
        host_state = _mapping(host_state.get("state"))
    compact_events: list[dict[str, Any]] = []
    for event in events:
        event_type = str(event.get("event_type") or "")
        state = _mapping(event.get("payload"))
        if event_type == "host.agent_turn.completed":
            compact_events.append(
                {
                    "event_type": event_type,
                    "payload": _compact_contract_state(state),
                }
            )
        elif event_type in {
            "agent_runtime.model_call_completed",
            "agent_runtime.tool_loop_turn_recorded",
            "host_run.completed",
            "host.session.finished",
        }:
            compact_events.append(
                {
                    "event_type": event_type,
                    "payload": {
                        key: state.get(key)
                        for key in (
                            "task_id",
                            "turn_index",
                            "status",
                            "worker_kind",
                            "route",
                            "summary",
                            "reason",
                            "metadata",
                            "usage",
                            "duration_ms",
                            "error_message",
                            "error_type",
                            "failure_stage",
                            "failure_category",
                            "failure_attribution",
                        )
                        if state.get(key) not in (None, "", [], {})
                    },
                }
            )
    return {
        "schema_version": "netsec.host_contract_trace/1",
        "engagement_id": str(host_state.get("engagement_id") or ""),
        "events": compact_events,
        "host_state": _compact_contract_state(
            host_state,
            include_details=True,
        ),
    }


def _bounded_text(value: Any, limit: int) -> str:
    text = str(value or "")
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


def _compact_tool_result(row: Mapping[str, Any]) -> dict[str, Any]:
    """Keep the behavior identity and bounded receipt, never a full body."""

    return {
        "call_id": str(row.get("call_id") or ""),
        "tool_id": str(row.get("tool_id") or ""),
        "status": str(row.get("status") or ""),
        "summary": _bounded_text(row.get("summary"), 700),
        "request_arguments_preview": _bounded_text(
            row.get("request_arguments_preview"),
            1_200,
        ),
        "argument_fingerprint": str(row.get("argument_fingerprint") or ""),
        "observation_control": dict(_mapping(row.get("observation_control"))),
        "evidence_refs": [
            str(item) for item in _values(row.get("evidence_refs"))[:8]
        ],
        "turn_index": int(row.get("turn_index") or 0),
        "error": _bounded_text(row.get("error"), 300),
    }


def _compact_behavior_state(state: Mapping[str, Any]) -> dict[str, Any]:
    """Compact a Host transition into inputs needed by behavior replay."""

    ledger = _mapping(state.get("domain_ledger"))
    settlement = _mapping(state.get("settlement"))
    return {
        "turn_index": int(state.get("turn_index") or 0),
        "phase_label": str(state.get("phase_label") or ""),
        "terminal_status": str(state.get("terminal_status") or ""),
        "last_decision": dict(_mapping(state.get("last_decision"))),
        "hypotheses": [
            {
                "id": str(row.get("id") or row.get("hypothesis_id") or ""),
                "claim_class": str(row.get("claim_class") or row.get("class") or ""),
                "target": str(row.get("target") or ""),
                "method": str(row.get("method") or ""),
                "parameter": str(row.get("parameter") or ""),
                "status": str(row.get("status") or ""),
                "evidence_refs": _values(row.get("evidence_refs")),
            }
            for row in _hypothesis_rows(state.get("hypotheses"))
        ],
        "obligations": [
            {
                "id": str(row.get("id") or row.get("obligation_id") or ""),
                "claim_class": str(row.get("claim_class") or row.get("class") or ""),
                "target": str(row.get("target") or ""),
                "method": str(row.get("method") or ""),
                "parameter": str(row.get("parameter") or ""),
                "status": str(row.get("status") or ""),
                "evidence_refs": _values(row.get("evidence_refs")),
            }
            for row in _obligation_rows(state.get("obligations"))
        ],
        "recent_results": [
            _compact_tool_result(row)
            for row in _rows(state.get("recent_results"))
        ],
        "decision_journal": [
            dict(row)
            for row in _rows(state.get("decision_journal"))[-128:]
        ],
        "verdicts": [
            {
                "verdict_id": str(row.get("verdict_id") or ""),
                "obligation_id": str(row.get("obligation_id") or ""),
                "claim_class": str(row.get("claim_class") or row.get("class") or ""),
                "claim_kind": str(row.get("claim_kind") or ""),
                "status": str(row.get("status") or ""),
                "target": str(row.get("target") or ""),
                "method": str(row.get("method") or ""),
                "parameter": str(row.get("parameter") or ""),
                "evidence_refs": _values(row.get("evidence_refs")),
            }
            for row in (*_rows(ledger.get("verdicts")), *_rows(state.get("domain_verdicts")))
        ],
        "settlement": {
            "complete": bool(settlement.get("complete")),
            "safe_to_finish": bool(settlement.get("safe_to_finish")),
            "debt_count": int(settlement.get("debt_count") or 0),
            "blocking_debt_count": int(settlement.get("blocking_debt_count") or 0),
            "counts": dict(_mapping(settlement.get("counts"))),
        },
        "domain_ledger": {
            "revision": int(ledger.get("revision") or 0),
            "finding_count": int(ledger.get("finding_count") or 0),
            "verdict_count": int(ledger.get("verdict_count") or 0),
            "coverage_debt_count": int(ledger.get("coverage_debt_count") or 0),
        },
        "budget": _compact_budget(state.get("budget")),
    }


def compact_behavior_trace(payload: Any) -> dict[str, Any]:
    """Build a deterministic behavior fixture for one recorded Host session."""

    envelope = _mapping(payload)
    events = _event_rows(payload)
    compact_events: list[dict[str, Any]] = []
    for event in events:
        event_type = str(event.get("event_type") or "")
        state = _mapping(event.get("payload"))
        compact_payload: dict[str, Any]
        if event_type in {
            "host.agent_turn.completed",
            "host.tool_batch.completed",
            "host.evidence.judged",
            "host_run.completed",
            "host.session.finished",
        }:
            compact_payload = _compact_behavior_state(state)
        elif event_type == "agent_runtime.model_call_completed":
            if str(state.get("worker_kind") or "") not in {"host_pentest", "evidence_judge"}:
                continue
            metadata = _mapping(state.get("metadata"))
            provider_response = _mapping(metadata.get("provider_response"))
            compact_payload = {
                "task_id": str(state.get("task_id") or ""),
                "turn_index": int(state.get("turn_index") or 0),
                "status": str(state.get("status") or ""),
                "worker_kind": str(state.get("worker_kind") or ""),
                "summary": str(state.get("summary") or ""),
                "usage": dict(_mapping(state.get("usage"))),
                "duration_ms": int(state.get("duration_ms") or 0),
                "provider_response": {
                    key: provider_response.get(key)
                    for key in (
                        "finish_reason",
                        "content_chars",
                        "reasoning_chars",
                        "tool_call_count",
                        "decision_name",
                        "claim_submission_count",
                    )
                    if provider_response.get(key) not in (None, "", [], {})
                },
            }
        elif event_type.startswith(("agent_framework.", "report.", "agent_runtime.report_writer_")):
            compact_payload = {
                "turn_index": int(state.get("turn_index") or state.get("host_target_turn_index") or 0),
                "status": str(state.get("status") or ""),
                "content_watermark": str(state.get("content_watermark") or ""),
                "report_id": str(
                    state.get("results_report_id")
                    or state.get("audit_report_id")
                    or _mapping(state.get("report")).get("report_id")
                    or _mapping(state.get("lifecycle")).get("report_id")
                    or ""
                ),
            }
        else:
            continue
        compact_events.append(
            {
                "event_id": str(event.get("event_id") or ""),
                "event_type": event_type,
                "payload": compact_payload,
            }
        )
    return {
        "schema_version": "netsec.host_behavior_trace/1",
        "engagement_id": str(envelope.get("engagement_id") or ""),
        "events": compact_events,
    }


def audit_behavior_trace(payload: Any) -> dict[str, Any]:
    """Detect deterministic failure signatures in a recorded behavior trace."""

    events = _event_rows(payload)
    failures: list[dict[str, Any]] = []
    tool_batches = 0
    seen_successful_actions: dict[tuple[str, str], int] = {}
    settlement_starts: list[int] = []
    unbounded_settlement_reopens: list[int] = []
    bounded_settlement_reopens: list[int] = []
    proof_tail_between_settlements = False
    previous_settlement = False
    report_completions: list[int] = []
    plumbing_between_reports: list[str] = []

    for index, event in enumerate(events):
        event_type = str(event.get("event_type") or "")
        state = _mapping(event.get("payload"))
        turn = int(state.get("turn_index") or 0)
        raw_settlement_mode = _mapping(state.get("budget")).get("settlement_mode")
        if raw_settlement_mode is not None:
            settlement_mode = bool(raw_settlement_mode)
            budget = _mapping(state.get("budget"))
            if (
                not settlement_mode
                and bool(budget.get("proof_tail_reentry_authorized"))
                and str(budget.get("settlement_reentry_reason") or "").strip()
            ):
                proof_tail_between_settlements = True
            if settlement_mode and not previous_settlement:
                if settlement_starts:
                    if proof_tail_between_settlements:
                        bounded_settlement_reopens.append(turn)
                    else:
                        unbounded_settlement_reopens.append(turn)
                settlement_starts.append(turn)
                proof_tail_between_settlements = False
            previous_settlement = settlement_mode

        if event_type == "host.tool_batch.completed":
            tool_batches += 1
            for result in _rows(state.get("recent_results")):
                summary = str(result.get("summary") or "")
                status = str(result.get("status") or "").strip().lower()
                all_match = re.search(
                    r"(?:Intruder completed:\s*)?(\d+)\s+payload\(s\),\s*(\d+)\s+matched",
                    summary,
                    re.IGNORECASE,
                )
                if (
                    all_match
                    and status in {"success", "completed"}
                    and int(all_match.group(1)) >= 5
                    and int(all_match.group(2)) == int(all_match.group(1))
                ):
                    failures.append(
                        {
                            "kind": "all_payloads_matched",
                            "turn": turn,
                            "tool_id": str(result.get("tool_id") or ""),
                            "payload_count": int(all_match.group(1)),
                        }
                    )
                tool_id = str(result.get("tool_id") or "")
                fingerprint = str(result.get("argument_fingerprint") or "")
                observation_control = _mapping(result.get("observation_control"))
                intentional_refresh = bool(
                    observation_control.get("fresh_observation")
                    or str(observation_control.get("reuse_policy") or "").lower()
                    == "refresh"
                    or result.get("intentional_refresh")
                )
                if (
                    tool_id
                    and fingerprint
                    and status in {"success", "completed"}
                    and not intentional_refresh
                ):
                    identity = (tool_id, fingerprint)
                    if identity in seen_successful_actions:
                        failures.append(
                            {
                                "kind": "duplicate_successful_tool_action",
                                "turn": turn,
                                "first_turn": seen_successful_actions[identity],
                                "tool_id": tool_id,
                                "argument_fingerprint": fingerprint,
                            }
                        )
                    else:
                        seen_successful_actions[identity] = turn

        if event_type == "agent_runtime.report_writer_completed":
            report_completions.append(index)
        elif report_completions and event_type.startswith("agent_framework."):
            plumbing_between_reports.append(event_type)

    if unbounded_settlement_reopens:
        failures.append(
            {
                "kind": "settlement_reopened",
                "turns": settlement_starts,
            }
        )
    if len(report_completions) > 1 and plumbing_between_reports:
        failures.append(
            {
                "kind": "report_writer_reopened_by_plumbing",
                "event_types": sorted(set(plumbing_between_reports)),
            }
        )
    return {
        "schema_version": "netsec.host_behavior_replay/1",
        "events": len(events),
        "tool_batches": tool_batches,
        "settlement_window_count": len(settlement_starts),
        "bounded_settlement_reopen_turns": bounded_settlement_reopens,
        "unbounded_settlement_reopen_turns": unbounded_settlement_reopens,
        "report_writer_completion_count": len(report_completions),
        "failures": failures,
        "passed": not failures,
    }


def audit_events(payload: Any) -> dict[str, Any]:
    """Replay one event list and return invariant violations plus metrics."""

    envelope = _mapping(payload)
    events = _event_rows(payload)
    host_state = _mapping(envelope.get("host_state"))
    if isinstance(host_state.get("state"), Mapping):
        host_state = _mapping(host_state.get("state"))
    turns = [
        event
        for event in events
        if str(event.get("event_type") or "") == "host.agent_turn.completed"
    ]
    unique_turns: list[dict[str, Any]] = []
    seen_snapshots: set[str] = set()
    for event in turns:
        payload = _mapping(event.get("payload"))
        fingerprint = hashlib.sha256(
            json.dumps(
                payload,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
                default=str,
            ).encode("utf-8")
        ).hexdigest()
        if fingerprint in seen_snapshots:
            continue
        seen_snapshots.add(fingerprint)
        unique_turns.append(event)
    turns = unique_turns
    violations: list[dict[str, Any]] = []
    previous_turn = 0
    hypothesis_terminal: dict[str, str] = {}
    obligation_terminal: dict[str, str] = {}
    empty_claim_submit_turns: set[int] = set()
    contract_repair_fingerprints: set[str] = set()

    for event in turns:
        state = _mapping(event.get("payload"))
        turn = int(state.get("turn_index") or 0)
        if turn < previous_turn:
            violations.append(
                {
                    "kind": "turn_order_regression",
                    "turn": turn,
                    "previous_turn": previous_turn,
                }
            )
        previous_turn = max(previous_turn, turn)
        decision = _mapping(state.get("last_decision"))
        if (
            str(decision.get("decision") or "") == "submit_claims"
            and not _values(decision.get("claim_obligation_ids"))
        ):
            empty_claim_submit_turns.add(turn)
        if decision and str(decision.get("decided_by") or "") != "model":
            violations.append(
                {
                    "kind": "non_model_decision",
                    "turn": turn,
                    "decision": str(decision.get("decision") or ""),
                    "decided_by": str(decision.get("decided_by") or ""),
                }
            )
        for row in _hypothesis_rows(state.get("hypotheses")):
            identity = str(row.get("id") or row.get("hypothesis_id") or "")
            status = str(row.get("status") or "").strip().lower()
            if not identity or not status:
                continue
            prior = hypothesis_terminal.get(identity)
            if prior and status not in _TERMINAL_HYPOTHESIS_STATUSES:
                violations.append(
                    {
                        "kind": "terminal_hypothesis_resurrected",
                        "turn": turn,
                        "id": identity,
                        "prior_status": prior,
                        "status": status,
                    }
                )
            if status in _TERMINAL_HYPOTHESIS_STATUSES:
                hypothesis_terminal[identity] = status
        for row in _obligation_rows(state.get("obligations")):
            identity = str(row.get("id") or row.get("obligation_id") or "")
            status = str(row.get("status") or "").strip().lower()
            if not identity or not status:
                continue
            prior = obligation_terminal.get(identity)
            if prior and status not in _TERMINAL_OBLIGATION_STATUSES:
                violations.append(
                    {
                        "kind": "terminal_obligation_resurrected",
                        "turn": turn,
                        "id": identity,
                        "prior_status": prior,
                        "status": status,
                    }
                )
            if status in _TERMINAL_OBLIGATION_STATUSES:
                obligation_terminal[identity] = status
        for metric in _rows(state.get("context_metrics")):
            if str(metric.get("kind") or "") != "model_contract_repair":
                continue
            contract_repair_fingerprints.add(
                json.dumps(
                    metric,
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(",", ":"),
                    default=str,
                )
            )

    judge_failure_turns: set[int] = set()
    for event in events:
        payload = _mapping(event.get("payload"))
        failure = _mapping(payload.get("failure_attribution"))
        category = str(
            failure.get("category")
            or payload.get("failure_category")
            or ""
        ).strip().lower()
        message = " ".join(
            (
                str(payload.get("summary") or ""),
                str(payload.get("reason") or ""),
                str(payload.get("error_message") or ""),
            )
        ).lower()
        if (
            category == "claim_judge_returned_no_verdict"
            or "claim_judge_returned_no_verdict" in message
        ):
            metadata = _mapping(payload.get("metadata"))
            event_turn = int(
                payload.get("turn_index")
                or metadata.get("host_target_turn_index")
                or 0
            )
            judge_failure_turns.add(event_turn)
    for turn in sorted(judge_failure_turns - {0}) or sorted(judge_failure_turns):
        violations.append(
            {
                "kind": "claim_judge_no_verdict_failure",
                "turn": turn,
            }
        )
    for turn in sorted(judge_failure_turns.intersection(empty_claim_submit_turns)):
        violations.append(
            {
                "kind": "empty_claim_submit_reached_verify",
                "turn": turn,
            }
        )

    final_state = dict(
        host_state
        or (_mapping(turns[-1].get("payload")) if turns else {})
    )
    raw_tool_usage = final_state.get("tool_usage")
    tool_usage = (
        [
            {
                "tool_id": str(row.get("tool_id") or identity),
                "calls": int(row.get("calls") or 0),
                "successful_calls": int(row.get("successful_calls") or 0),
                "failed_calls": int(row.get("failed_calls") or 0),
            }
            for identity, row in raw_tool_usage.items()
            if isinstance(row, Mapping)
        ]
        if isinstance(raw_tool_usage, Mapping)
        else [
            {
                "tool_id": str(row.get("tool_id") or ""),
                "calls": int(row.get("calls") or 0),
                "successful_calls": int(row.get("successful_calls") or 0),
                "failed_calls": int(row.get("failed_calls") or 0),
            }
            for row in _rows(raw_tool_usage)
        ]
    )
    ledger = _mapping(final_state.get("domain_ledger"))
    findings = _rows(ledger.get("findings")) or _rows(
        final_state.get("domain_findings")
    )
    verdicts = _rows(ledger.get("verdicts")) or _rows(
        final_state.get("domain_verdicts")
    )
    coverage_debt = _rows(ledger.get("coverage_debt")) or _rows(
        final_state.get("coverage_debt")
    )
    finding_ids: dict[tuple[str, str, str], str] = {}
    for row in findings:
        identity = (
            str(row.get("claim_class") or ""),
            str(row.get("target") or "").casefold(),
            str(row.get("parameter") or "").casefold(),
        )
        prior = finding_ids.get(identity)
        finding_id = str(row.get("finding_id") or "")
        if prior:
            violations.append(
                {
                    "kind": "duplicate_finding",
                    "finding_ids": [prior, finding_id],
                    "identity": list(identity),
                }
            )
        else:
            finding_ids[identity] = finding_id
        if not _values(row.get("evidence_refs")):
            violations.append(
                {
                    "kind": "finding_without_evidence",
                    "finding_id": finding_id,
                }
            )
    for row in verdicts:
        if str(row.get("status") or "").strip().lower() != "accepted":
            continue
        if not _values(row.get("evidence_refs")):
            violations.append(
                {
                    "kind": "accepted_verdict_without_evidence",
                    "verdict_id": str(row.get("verdict_id") or ""),
                }
            )
    accepted_finding_rows = [
        row
        for row in verdicts
        if str(row.get("status") or "").strip().lower() == "accepted"
        and (
            str(row.get("claim_kind") or "").strip().lower() == "finding"
            or (
                not str(row.get("claim_kind") or "").strip()
                and bool(_mapping(row.get("report_fields")))
            )
        )
        and str(row.get("claim_class") or "").strip()
        and str(row.get("target") or "").strip()
    ]
    domain_finding_surfaces = {
        (
            str(row.get("claim_class") or "").strip().lower(),
            str(row.get("target") or "").rstrip("/").casefold(),
        )
        for row in findings
        if str(row.get("claim_class") or "").strip()
        and str(row.get("target") or "").strip()
    }
    finding_verdict_ids = {
        str(verdict_id or "").strip()
        for row in findings
        for verdict_id in (
            row.get("verdict_id"),
            *_values(row.get("merged_verdict_ids")),
        )
        if str(verdict_id or "").strip()
    }
    for row in accepted_finding_rows:
        claim_class = str(row.get("claim_class") or "").strip().lower()
        target = str(row.get("target") or "").rstrip("/").casefold()
        verdict_id = str(row.get("verdict_id") or "").strip()
        if (
            verdict_id and verdict_id in finding_verdict_ids
        ) or (claim_class, target) in domain_finding_surfaces:
            continue
        violations.append(
            {
                "kind": "accepted_verdict_without_finding",
                "claim_class": claim_class,
                "target": target,
            }
        )

    model_usage = _mapping(final_state.get("model_usage"))
    budget = _mapping(final_state.get("budget"))
    model_calls = [
        _mapping(event.get("payload"))
        for event in events
        if str(event.get("event_type") or "")
        == "agent_runtime.model_call_completed"
        and str(_mapping(event.get("payload")).get("route") or "")
        != "control_plane_hook"
        and str(_mapping(event.get("payload")).get("worker_kind") or "")
        != "report_writer"
    ]
    host_agent_calls = [
        row
        for row in model_calls
        if "host target agent turn" in str(row.get("summary") or "").lower()
    ]
    component_usage: dict[str, dict[str, Any]] = {}
    judge_prefixes: list[str] = []
    judge_batch_sizes: list[int] = []
    judge_prefix_reuse: list[bool] = []
    for row in model_calls:
        worker = str(row.get("worker_kind") or "unknown")
        summary = str(row.get("summary") or "").lower()
        if "independent claim judge" in summary:
            worker = "evidence_judge"
            metadata = _mapping(row.get("metadata"))
            prefix = str(metadata.get("judge_stable_prefix_sha") or "").strip()
            if prefix:
                judge_prefixes.append(prefix)
            batch_size = int(metadata.get("claim_batch_size") or 0)
            if batch_size > 0:
                judge_batch_sizes.append(batch_size)
            if bool(metadata.get("judge_prefix_has_previous")):
                judge_prefix_reuse.append(
                    bool(metadata.get("judge_request_append_only"))
                )
        usage = _mapping(row.get("usage"))
        component = component_usage.setdefault(
            worker,
            {
                "calls": 0,
                "prompt_tokens": 0,
                "cached_tokens": 0,
                "completion_tokens": 0,
                "duration_ms": 0,
            },
        )
        component["calls"] += 1
        component["prompt_tokens"] += int(usage.get("prompt_tokens") or 0)
        component["cached_tokens"] += int(
            usage.get("cached_prompt_tokens")
            or usage.get("cache_read_input_tokens")
            or 0
        )
        component["completion_tokens"] += int(
            usage.get("completion_tokens") or 0
        )
        component["duration_ms"] += int(row.get("duration_ms") or 0)
    for component in component_usage.values():
        component["cache_hit_rate"] = round(
            component["cached_tokens"] / max(1, component["prompt_tokens"]),
            4,
        )
    run_prompt_tokens = sum(
        int(_mapping(row.get("usage")).get("prompt_tokens") or 0)
        for row in model_calls
    )
    run_cached_tokens = sum(
        int(
            _mapping(row.get("usage")).get("cached_prompt_tokens")
            or _mapping(row.get("usage")).get("cache_read_input_tokens")
            or 0
        )
        for row in model_calls
    )
    run_model_usage = {
        "calls": len(model_calls),
        "prompt_tokens": run_prompt_tokens,
        "cached_prompt_tokens": run_cached_tokens,
        "cache_hit_rate": round(
            run_cached_tokens / max(1, run_prompt_tokens),
            4,
        ),
    }
    prompt_tokens = [
        int(_mapping(row.get("usage")).get("prompt_tokens") or 0)
        for row in model_calls
        if int(_mapping(row.get("usage")).get("prompt_tokens") or 0) > 0
    ]
    host_prompt_tokens = [
        int(_mapping(row.get("usage")).get("prompt_tokens") or 0)
        for row in host_agent_calls
        if int(_mapping(row.get("usage")).get("prompt_tokens") or 0) > 0
    ]
    prompt_tokens.sort()
    terminal_status = str(final_state.get("terminal_status") or "")
    terminal_event = next(
        (
            event
            for event in reversed(events)
            if str(event.get("event_type") or "")
            in {"host_run.completed", "host.session.finished"}
        ),
        {},
    )
    if not terminal_status and terminal_event:
        event_status = str(
            _mapping(terminal_event.get("payload")).get("status") or ""
        ).strip().lower()
        terminal_status = (
            "finished"
            if event_status in {"succeeded", "completed", "finished"}
            else event_status
        )
    if turns and terminal_status not in {
        "finished",
        "budget_exhausted",
        "contract_repair_exhausted",
        "failed",
        "cancelled",
    } and not terminal_event:
        violations.append(
            {
                "kind": "host_turn_without_terminal_status",
                "terminal_status": terminal_status,
            }
        )
    return {
        "schema_version": "netsec.host_contract_replay/1",
        "turns": len(
            {
                int(_mapping(event.get("payload")).get("turn_index") or 0)
                for event in turns
            }
        ),
        "state_snapshots": len(turns),
        "terminal_status": terminal_status,
        "findings": len(findings),
        "verdicts": len(verdicts),
        "coverage_debt": len(coverage_debt),
        "model_calls": int(model_usage.get("calls") or 0),
        "cache_hit_rate": model_usage.get("cache_hit_rate"),
        "run_model_usage": run_model_usage,
        "component_usage": component_usage,
        "judge_prefix_change_count": (
            sum(1 for reused in judge_prefix_reuse if not reused)
            if judge_prefix_reuse
            else sum(
                1
                for previous, current in zip(
                    judge_prefixes,
                    judge_prefixes[1:],
                )
                if previous != current
            )
            if judge_prefixes
            else None
        ),
        "judge_batch_sizes": judge_batch_sizes,
        "judge_prefix_reuse": judge_prefix_reuse,
        "tool_usage": tool_usage,
        "prompt_token_median": int(median(prompt_tokens))
        if prompt_tokens
        else None,
        "host_prompt_token_median": (
            int(median(host_prompt_tokens))
            if host_prompt_tokens
            else None
        ),
        "contract_failures": max(
            int(budget.get("model_contract_failures") or 0),
            len(contract_repair_fingerprints),
        ),
        "decision_loop_breaker_count": int(
            budget.get("decision_loop_breaker_count") or 0
        ),
        "violations": violations,
        "invariants_pass": not violations,
    }


def compare_baseline(replay: Mapping[str, Any], baseline: Mapping[str, Any]) -> list[str]:
    failures: list[str] = []
    checks = (
        ("findings", "min_findings", ">="),
        ("turns", "max_turns", "<="),
        ("model_calls", "max_model_calls", "<="),
        ("cache_hit_rate", "min_cache_hit", ">="),
        ("prompt_token_median", "max_prompt_token_median", "<="),
        ("coverage_debt", "max_coverage_debt", "<="),
        ("contract_failures", "max_contract_failures", "<="),
    )
    for actual_key, baseline_key, operator in checks:
        if baseline_key not in baseline:
            continue
        actual = replay.get(actual_key)
        expected = baseline.get(baseline_key)
        if actual is None:
            failures.append(f"{actual_key}_missing")
            continue
        if operator == ">=" and float(actual) < float(expected):
            failures.append(
                f"{actual_key}_regressed:{actual}<{expected}"
            )
        if operator == "<=" and float(actual) > float(expected):
            failures.append(
                f"{actual_key}_regressed:{actual}>{expected}"
            )
    return failures


def _fetch_events(base_url: str, engagement_id: str) -> list[dict[str, Any]]:
    engagement = urllib.parse.quote(engagement_id, safe="")
    with urllib.request.urlopen(
        f"{base_url.rstrip('/')}/engagements/{engagement}/events?limit=5000",
        timeout=60,
    ) as response:
        payload = json.load(response)
    return _event_rows(payload)


def _fetch_host_state(base_url: str, engagement_id: str) -> dict[str, Any]:
    engagement = urllib.parse.quote(engagement_id, safe="")
    with urllib.request.urlopen(
        f"{base_url.rstrip('/')}/engagements/{engagement}/host-runs",
        timeout=60,
    ) as response:
        payload = json.load(response)
    host_runs = _rows(_mapping(payload).get("host_runs"))
    if not host_runs:
        return {}
    run_id = str(host_runs[-1].get("run_id") or "")
    if not run_id:
        return {}
    quoted_run = urllib.parse.quote(run_id, safe="")
    with urllib.request.urlopen(
        f"{base_url.rstrip('/')}/engagements/{engagement}/host-runs/"
        f"{quoted_run}/target-loop/state",
        timeout=60,
    ) as response:
        return dict(_mapping(json.load(response)))


def _write_trace_file(path_text: str, trace: Mapping[str, Any]) -> None:
    from pathlib import Path

    output = Path(path_text)
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.suffix == ".gz":
        rendered = (
            json.dumps(
                trace,
                ensure_ascii=False,
                separators=(",", ":"),
                sort_keys=True,
            )
            + "\n"
        ).encode("utf-8")
        with output.open("wb") as raw:
            with gzip.GzipFile(
                filename="",
                fileobj=raw,
                mode="wb",
                mtime=0,
            ) as handle:
                handle.write(rendered)
        return
    output.write_text(
        json.dumps(
            trace,
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engagement_id", nargs="?")
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--events-json", default="")
    parser.add_argument(
        "--host-state-json",
        default="",
        help="optional Host target-loop state payload paired with --events-json",
    )
    parser.add_argument("--baseline-json", default="")
    parser.add_argument(
        "--write-compact-trace",
        default="",
        help="write a sanitized deterministic trace fixture",
    )
    parser.add_argument(
        "--write-behavior-trace",
        default="",
        help="write a deterministic model/tool/Judge/report behavior fixture",
    )
    parser.add_argument("--strict", action="store_true")
    parser.add_argument(
        "--behavior-strict",
        action="store_true",
        help="fail on deterministic behavior failure signatures",
    )
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if args.events_json:
        from pathlib import Path

        source = Path(args.events_json)
        if source.suffix == ".gz":
            with gzip.open(source, "rt", encoding="utf-8") as handle:
                payload = json.load(handle)
        else:
            payload = json.loads(source.read_text(encoding="utf-8"))
        if args.host_state_json:
            state_source = Path(args.host_state_json)
            payload = {
                **_mapping(payload),
                "host_state": json.loads(
                    state_source.read_text(encoding="utf-8")
                ),
            }
    elif args.engagement_id:
        payload = {
            "events": _fetch_events(args.base_url, args.engagement_id),
            "host_state": _fetch_host_state(args.base_url, args.engagement_id),
        }
    else:
        parser.error("engagement_id or --events-json is required")
    if args.write_compact_trace:
        _write_trace_file(args.write_compact_trace, compact_trace_payload(payload))
    if args.write_behavior_trace:
        _write_trace_file(args.write_behavior_trace, compact_behavior_trace(payload))
    replay = audit_events(payload)
    replay["behavior"] = audit_behavior_trace(payload)
    failures: list[str] = []
    if args.baseline_json:
        from pathlib import Path

        baseline = json.loads(
            Path(args.baseline_json).read_text(encoding="utf-8")
        )
        failures = compare_baseline(replay, _mapping(baseline))
    replay["baseline_failures"] = failures
    if args.json:
        print(json.dumps(replay, ensure_ascii=False, indent=2))
    else:
        for key, value in replay.items():
            print(f"{key}: {value}")
    if not replay["invariants_pass"]:
        return 1
    if failures and args.strict:
        return 1
    if args.behavior_strict and not replay["behavior"]["passed"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
