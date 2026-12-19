"""Report capability, hypothesis and coverage analysis projections."""

from __future__ import annotations

from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import parse_qs, urlparse
from netsec_v2_contracts import (
    AgentEvent,
)
from netsec_v2_contracts.input_semantics import is_valid_input_name
from agent.core.common import dedupe_strings
from .host_evidence import (
    collect_evidence_refs,
)
from .class_coverage import normalize_class_name
from .judgement_ledger import (
    CLAIM_KIND_FINDING as LEDGER_KIND_FINDING,
    STATUS_ACCEPTED as LEDGER_STATUS_ACCEPTED,
)
from .report_sections import (
    _TARGET_IMPACT_CLASSES,
    _latest_host_obligation_rows,
)
from .report_findings import (
    _clean_evidence_ids,
)


def _capability_usage_summary(events: Sequence[AgentEvent]) -> dict[str, int]:
    """Return capability-usage counters for the H capability audit gate.

    ``resource_read`` and the skill tools are *tool calls*, not dedicated event
    types: counting only the event names left ``resource_read_count`` and
    ``skills_selected_count`` permanently 0 for a run that made 36 resource
    reads and 9 skill calls.  Both sources are counted now.
    """

    counts = {key: 0 for key in _CAPABILITY_USAGE_EVENT_KEYS.values()}
    resource_read_audit_count = 0
    resource_read_tool_count = 0
    knowledge_sources: set[str] = set()
    seen_host_tool_calls: set[str] = set()

    def _collect_knowledge_sources(
        payload: Mapping[str, Any],
        *,
        depth: int = 0,
    ) -> None:
        if depth >= 6:
            return
        for key in ("knowledge_refs", "knowledge_source_ids", "source_ids"):
            raw = payload.get(key)
            if isinstance(raw, (list, tuple)):
                knowledge_sources.update(
                    str(item).strip() for item in raw if str(item).strip()
                )
        hits = payload.get("knowledge_hits")
        if isinstance(hits, (list, tuple)):
            for hit in hits:
                if not isinstance(hit, Mapping):
                    continue
                source = hit.get("source")
                source_id = (
                    str(source.get("source_id") or "").strip()
                    if isinstance(source, Mapping)
                    else ""
                ) or str(hit.get("source_id") or "").strip()
                if source_id:
                    knowledge_sources.add(source_id)
        for key, value in payload.items():
            if key in {
                "content",
                "stdout",
                "stderr",
                "summary",
                "result_preview",
            }:
                continue
            if isinstance(value, Mapping):
                _collect_knowledge_sources(value, depth=depth + 1)
            elif isinstance(value, (list, tuple)):
                for item in value[:64]:
                    if isinstance(item, Mapping):
                        _collect_knowledge_sources(item, depth=depth + 1)

    for event in events:
        event_type = str(event.event_type or "")
        raw_payload = getattr(event, "payload", None)
        if isinstance(raw_payload, Mapping):
            _collect_knowledge_sources(raw_payload)
            nested = raw_payload.get("payload")
            if isinstance(nested, Mapping):
                _collect_knowledge_sources(nested)
        metric = _CAPABILITY_USAGE_EVENT_KEYS.get(event_type)
        if metric == "resource_read_count":
            resource_read_audit_count += 1
        elif metric:
            counts[metric] += 1
        if event_type == "host.tool_batch.completed":
            payload = getattr(event, "payload", None)
            payload = payload if isinstance(payload, dict) else {}
            for result_index, row in enumerate(payload.get("recent_results") or ()):
                if not isinstance(row, dict):
                    continue
                call_identity = (
                    str(row.get("call_id") or "").strip()
                    or str(row.get("envelope_id") or "").strip()
                    or (f"{getattr(event, 'event_id', '')}:{result_index}")
                )
                if call_identity in seen_host_tool_calls:
                    continue
                seen_host_tool_calls.add(call_identity)
                status = str(row.get("status") or "").strip().lower()
                if status in {
                    "failed",
                    "blocked",
                    "cancelled",
                    "timeout",
                    "invalid_arguments",
                    "invalid_call",
                    "error",
                }:
                    counts["tool_call_failed_count"] += 1
                    continue
                counts["tool_call_completed_count"] += 1
                tool_id = str(row.get("tool_id") or "").strip().lower()
                if tool_id == "resource_read":
                    counts["resource_read_count"] += 1
                if tool_id in {"skill_load", "skill_chain"}:
                    counts["skills_selected_count"] += 1
                if tool_id.startswith("knowledge_"):
                    counts["knowledge_retrieved_count"] += 1
                if tool_id == "resource_read":
                    resource_read_tool_count += 1
            continue
        if event_type != "agent_runtime.tool_call_completed":
            continue
        payload = getattr(event, "payload", None)
        payload = payload if isinstance(payload, dict) else {}
        metadata = (
            payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
        )
        tool_id = str(payload.get("tool_id") or "").strip().lower()
        if tool_id == "resource_read":
            resource_read_tool_count += 1
        elif tool_id in {"skill_load", "skill_chain"}:
            counts["skills_selected_count"] += 1
        if tool_id.startswith("knowledge_") or metadata.get("knowledge_tool_id"):
            counts["knowledge_retrieved_count"] += 1
    counts["knowledge_retrieved_count"] = max(
        counts["knowledge_retrieved_count"],
        len(knowledge_sources),
    )
    counts["resource_read_count"] = max(
        resource_read_audit_count,
        resource_read_tool_count,
    )
    return counts


def _canonical_hypothesis_metrics(
    hypotheses: Sequence[Mapping[str, Any]],
) -> dict[str, int | float]:
    """Compute hypothesis lifecycle readings from the canonical ledger rows."""

    statuses = [
        str(row.get("status") or "proposed").strip().lower()
        for row in hypotheses
        if isinstance(row, Mapping)
    ]
    accepted = sum(status == "accepted" for status in statuses)
    refuted = sum(status == "refuted" for status in statuses)
    open_count = sum(
        status not in {"accepted", "refuted", "inconclusive", "not_attempted"}
        for status in statuses
    )
    never_tested = sum(
        status in {"proposed", "hypothesis", "not_attempted"} for status in statuses
    )
    return {
        "hypothesis_count": len(statuses),
        "open_hypothesis_count": open_count,
        "accepted_hypothesis_count": accepted,
        "refuted_hypothesis_count": refuted,
        "hypotheses_never_tested_count": never_tested,
        "hypotheses_closed_ratio": (
            round((accepted + refuted) / len(statuses), 4) if statuses else 0.0
        ),
    }


def _dedupe_strings(values: Any) -> list[str]:
    return dedupe_strings(values, none_as_string=True)


def _canonical_domain_finding_rows(
    rows: Iterable[Mapping[str, Any]],
) -> tuple[dict[str, Any], ...]:
    """Project canonical ledger findings into the report row contract."""

    projected: list[dict[str, Any]] = []
    for finding in rows:
        finding_id = str(finding.get("finding_id") or "").strip()
        title = str(finding.get("title") or "").strip()
        target = str(finding.get("target") or "").strip()
        if not finding_id or not title or not target:
            continue
        evidence_refs = _clean_evidence_ids(finding.get("evidence_refs"))
        effect_kind = normalize_class_name(finding.get("effect_kind"))
        claim_class = normalize_class_name(finding.get("claim_class"))
        proof_channel = (
            "l5_impact"
            if effect_kind in _TARGET_IMPACT_CLASSES
            or claim_class in _TARGET_IMPACT_CLASSES
            else "accepted_claim"
        )
        projected.append(
            {
                "finding_id": finding_id,
                "candidate_ref": finding_id,
                "ledger_claim_id": str(finding.get("hypothesis_id") or ""),
                "ledger_status": LEDGER_STATUS_ACCEPTED,
                "ledger_claim_kind": LEDGER_KIND_FINDING,
                "status": "confirmed",
                "channel": proof_channel,
                "proof_refs": [f"{proof_channel}:{finding_id}"],
                "category": str(finding.get("claim_class") or ""),
                "target": target,
                "method": str(finding.get("method") or "GET"),
                "param": str(finding.get("parameter") or ""),
                "title": title,
                "description": str(finding.get("description") or ""),
                "risk_level": str(finding.get("risk_level") or ""),
                "cwe": str(finding.get("cwe") or ""),
                # CVSS is a model-authored structured value: the canonical row
                # may carry either a string vector or {"score", "vector"}. Keep
                # the value intact so the report projection can apply one
                # deterministic decoder instead of losing the score here.
                "cvss": finding.get("cvss") or "",
                "impact": str(finding.get("impact") or ""),
                "poc": str(finding.get("poc") or ""),
                "repro": str(finding.get("repro") or ""),
                "remediation": str(finding.get("remediation") or ""),
                "evidence_refs": list(evidence_refs),
                "evidence_ids": list(evidence_refs),
            }
        )
    return tuple(projected)


def _latest_host_report_projection(
    events: Sequence[Any],
    *,
    host_run_id: str = "",
) -> dict[str, Any]:
    """Return the newest complete security projection for the active Host run.

    Workboard snapshots and report projections are emitted by different Host
    events.  Final completion/failure events carry the latest obligation and
    scalar ledger readings, while the last full finding/verdict/evidence
    projection can be one or more events earlier.  Reading only the final
    event's payload therefore turned a populated ledger into an empty report
    collection -- R161 reported 18 canonical findings beside four web
    candidates and an external oracle count of zero.
    """

    expected_run = str(host_run_id or "").strip()
    for event in reversed(events):
        payload = (
            event.get("payload")
            if isinstance(event, Mapping)
            else getattr(event, "payload", None)
        )
        if not isinstance(payload, Mapping):
            continue
        candidate: Mapping[str, Any] | None = None
        for key in ("report_snapshot", "report_projection"):
            value = payload.get(key)
            if isinstance(value, Mapping) and value:
                candidate = value
                break
        if candidate is None:
            continue
        candidate_run = str(candidate.get("host_run_id") or "").strip()
        if expected_run and candidate_run and candidate_run != expected_run:
            continue
        return dict(candidate)
    return {}


def _writer_coverage_readings(
    *,
    ledger: Any,
    events: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """The coverage facts the writer must be able to state.

    Two families, both cheap: the obligation ledger's terminal distribution, and the newest
    Host run's own completion reading (what it executed and what it skipped).  A writer that
    cannot see them writes a clean bill of health for a run that never validated anything.
    """

    readings: dict[str, Any] = {}
    try:
        summary = (
            ledger.summarize() if callable(getattr(ledger, "summarize", None)) else {}
        )
    except Exception:  # noqa: BLE001 - an unreadable ledger contributes nothing.
        summary = {}
    if isinstance(summary, Mapping):
        readings["obligation_total"] = summary.get("obligation_total")
        readings["obligation_open_count"] = summary.get("open_obligation_count")
        readings["obligation_terminal_rate"] = summary.get("obligation_terminal_rate")
        readings["obligation_terminal_by_status"] = summary.get("terminal_by_status")
    host_payload, host_obligations = _latest_host_obligation_rows(events)
    if host_obligations:
        statuses = [
            str(row.get("status") or "pending").strip().lower()
            for row in host_obligations
        ]
        terminal_statuses = {
            "accepted",
            "refuted",
            "inconclusive",
            "not_attempted",
        }
        terminal = sum(1 for status in statuses if status in terminal_statuses)
        readings["obligation_total"] = len(statuses)
        readings["obligation_open_count"] = len(statuses) - terminal
        readings["obligation_terminal_rate"] = (
            round(terminal / len(statuses), 4) if statuses else 1.0
        )
        readings["obligation_terminal_by_status"] = {
            status: statuses.count(status) for status in sorted(set(statuses))
        }
        settlement = (
            host_payload.get("settlement")
            if isinstance(host_payload.get("settlement"), Mapping)
            else {}
        )
        readings["host_settlement_complete"] = bool(settlement.get("complete"))
        readings["host_settlement_debt_count"] = int(settlement.get("debt_count") or 0)
        readings["host_target_terminal_status"] = str(
            host_payload.get("terminal_status") or ""
        )
        readings["host_target_turn_count"] = int(host_payload.get("turn_index") or 0)
        body_usage = (
            host_payload.get("model_usage")
            if isinstance(host_payload.get("model_usage"), Mapping)
            else {}
        )
        readings["host_target_model_call_count"] = int(body_usage.get("calls") or 0)
        body_budget = (
            host_payload.get("budget")
            if isinstance(host_payload.get("budget"), Mapping)
            else {}
        )
        readings["host_target_tool_call_count"] = int(
            body_budget.get("tool_calls_used")
            or sum(
                1
                for item in host_payload.get("recent_results") or ()
                if isinstance(item, Mapping)
            )
        )
        domain_ledger = (
            host_payload.get("domain_ledger")
            if isinstance(host_payload.get("domain_ledger"), Mapping)
            else {}
        )
        inline_report_snapshot = (
            host_payload.get("report_snapshot")
            if isinstance(host_payload.get("report_snapshot"), Mapping)
            else host_payload.get("report_projection")
            if isinstance(host_payload.get("report_projection"), Mapping)
            else {}
        )
        report_snapshot = inline_report_snapshot or _latest_host_report_projection(
            events,
            host_run_id=str(host_payload.get("host_run_id") or ""),
        )
        if report_snapshot:
            # The Host checkpoint froze the canonical ledger once.  Reports may
            # not re-count workspace, Judgement, or legacy producer rows next
            # to this snapshot; every security reading below comes from the
            # same finding collection.
            snapshot_counts = (
                report_snapshot.get("counts")
                if isinstance(report_snapshot.get("counts"), Mapping)
                else {}
            )
            readings["host_report_snapshot"] = dict(report_snapshot)
            readings["host_settlement_debt_count"] = int(
                snapshot_counts.get("coverage_debt_count") or 0
            )
            readings["host_settlement_complete"] = bool(
                snapshot_counts.get("coverage_complete")
            )
            for key in (
                "completion_blocking_debt_count",
                "completion_deferred_debt_count",
                "completion_safe_to_finish",
            ):
                if key in snapshot_counts:
                    readings[f"host_{key}"] = snapshot_counts[key]
            for key in (
                "surface_fact_count",
                "mechanism_hypothesis_count",
                "proof_attempt_count",
                "evidence_count",
                "verdict_count",
                "finding_count",
                "input_point_count",
                "endpoint_discovered_count",
                "endpoint_visited_count",
                "endpoint_unvisited_count",
                "mechanism_debt_count",
                "surface_review_debt_count",
                "input_review_debt_count",
                "visited_endpoint_review_debt_count",
                "endpoint_visit_debt_count",
                "proof_debt_count",
                "mutation_debt_count",
                "finding_contract_debt_count",
                "accepted_verdict_count",
                "accepted_verdict_without_finding_count",
                "finding_without_accepted_verdict_count",
            ):
                if key in snapshot_counts:
                    readings[f"domain_{key}"] = int(snapshot_counts.get(key) or 0)
            readings["domain_coverage_debt_count"] = int(
                snapshot_counts.get("coverage_debt_count") or 0
            )
            readings["domain_coverage_debt_by_kind"] = dict(
                snapshot_counts.get("coverage_debt_by_kind") or {}
            )
            readings["domain_coverage_debt"] = tuple(
                dict(row)
                for row in report_snapshot.get("coverage_debt") or ()
                if isinstance(row, Mapping)
            )
            readings["domain_findings"] = tuple(
                dict(row)
                for row in report_snapshot.get("findings") or ()
                if isinstance(row, Mapping)
            )
            readings["domain_verdicts"] = tuple(
                dict(row)
                for row in report_snapshot.get("verdicts") or ()
                if isinstance(row, Mapping)
            )
        if domain_ledger and not report_snapshot:
            # Without a frozen snapshot, the workboard is the only available
            # source. Never splice newer scalar readings onto an older frozen
            # finding/verdict collection: that recreates the dual-truth bug this
            # snapshot exists to prevent.
            canonical_debt_count = int(domain_ledger.get("coverage_debt_count") or 0)
            readings["host_settlement_debt_count"] = canonical_debt_count
            readings["host_settlement_complete"] = bool(
                domain_ledger.get("coverage_complete")
            )
            readings["domain_surface_fact_count"] = int(
                domain_ledger.get("surface_fact_count") or 0
            )
            readings["domain_mechanism_hypothesis_count"] = int(
                domain_ledger.get("mechanism_hypothesis_count") or 0
            )
            readings["domain_proof_attempt_count"] = int(
                domain_ledger.get("proof_attempt_count") or 0
            )
            readings["domain_evidence_count"] = int(
                domain_ledger.get("evidence_count") or 0
            )
            readings["domain_verdict_count"] = int(
                domain_ledger.get("verdict_count") or 0
            )
            readings["domain_finding_count"] = int(
                domain_ledger.get("finding_count") or 0
            )
            readings["domain_coverage_debt_count"] = int(
                domain_ledger.get("coverage_debt_count") or 0
            )
            for key in (
                "input_point_count",
                "endpoint_discovered_count",
                "endpoint_visited_count",
                "endpoint_unvisited_count",
                "mechanism_debt_count",
                "surface_review_debt_count",
                "input_review_debt_count",
                "visited_endpoint_review_debt_count",
                "endpoint_visit_debt_count",
                "proof_debt_count",
                "mutation_debt_count",
                "finding_contract_debt_count",
                "accepted_verdict_count",
                "accepted_verdict_without_finding_count",
                "finding_without_accepted_verdict_count",
            ):
                if key in domain_ledger:
                    readings[f"domain_{key}"] = int(domain_ledger.get(key) or 0)
            readings["domain_coverage_debt_by_kind"] = dict(
                domain_ledger.get("coverage_debt_by_kind") or {}
            )
            # High-frequency and terminal bookkeeping events intentionally
            # omit these arrays.  Only replace the complete projection when the
            # current event actually carries a collection; otherwise keep the
            # last canonical rows selected above.
            for key, reading_key in (
                ("coverage_debt", "domain_coverage_debt"),
                ("domain_verdicts", "domain_verdicts"),
                ("domain_findings", "domain_findings"),
            ):
                if host_payload.get(key):
                    readings[reading_key] = tuple(
                        dict(row)
                        for row in host_payload.get(key) or ()
                        if isinstance(row, Mapping)
                    )
    if not readings.get("host_target_terminal_status"):
        # A failed persistent target loop does not emit host.session.finished:
        # the failure is terminalised on the runtime task and host-run record.
        # The newest tool-loop turn still carries the authoritative terminal
        # status, so publish that reading instead of leaving the field empty.
        for event in reversed(events):
            event_type = str(
                event.get("event_type")
                if isinstance(event, Mapping)
                else getattr(event, "event_type", "")
            )
            if event_type != "agent_runtime.tool_loop_turn_recorded":
                continue
            payload = (
                event.get("payload")
                if isinstance(event, Mapping)
                else getattr(event, "payload", None)
            )
            if not isinstance(payload, Mapping) or not payload.get("host_run_id"):
                continue
            status = str(payload.get("status") or "").strip().lower()
            if status not in {
                "completed",
                "succeeded",
                "failed",
                "cancelled",
                "budget_exhausted",
            }:
                continue
            readings["host_target_terminal_status"] = (
                "finished" if status in {"completed", "succeeded"} else status
            )
            break
    return readings


def evidence_number_map_for(
    *,
    assessment_refs: Iterable[Any] = (),
    host_events: Iterable[Any] = (),
) -> dict[str, int]:
    """The one evidence number space: engagement-wide, in ``collect_evidence_refs`` order.

    The web evidence browser numbers exactly this list (``GET /engagements/{id}/evidence``),
    so every document that cites evidence has to reuse it.  A mission-scoped report that
    numbered its own subset instead produced numbers that pointed somewhere else in the
    browser -- measured 2026-09-19: the r22 recon report's "Evidence 1..8" were browser
    entries 17..24, while the r22 host report (whose event window happened to cover the
    engagement) already agreed 25/25.
    """

    return {
        str(ref.evidence_id): index + 1
        for index, ref in enumerate(
            collect_evidence_refs(
                assessment_refs=assessment_refs, host_events=host_events
            )
        )
    }


def _canonical_report_coverage(
    snapshot: Mapping[str, Any] | None,
    readings: Mapping[str, Any],
) -> tuple[
    dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]
]:
    """Project canonical Host facts into report section shapes, once."""

    snapshot = snapshot if isinstance(snapshot, Mapping) else {}
    counts = (
        snapshot.get("counts") if isinstance(snapshot.get("counts"), Mapping) else {}
    )
    surface_facts = tuple(
        dict(row)
        for row in snapshot.get("surface_facts") or ()
        if isinstance(row, Mapping)
    )
    hypotheses = tuple(
        dict(row)
        for row in snapshot.get("mechanism_hypotheses") or ()
        if isinstance(row, Mapping)
    )
    verdicts = tuple(
        dict(row)
        for row in (snapshot.get("verdicts") or readings.get("domain_verdicts") or ())
        if isinstance(row, Mapping)
    )
    inputs = tuple(
        row for row in surface_facts if str(row.get("kind") or "") == "input"
    )
    input_keys = {
        (
            str(row.get("target") or "").casefold(),
            str(row.get("method") or "GET").upper(),
            str(row.get("location") or "").casefold(),
            str(row.get("name") or "").casefold(),
        )
        for row in inputs
    }
    tested_inputs = {
        key
        for row in inputs
        if str(row.get("review_status") or "").lower()
        in {"tested", "not_applicable", "blocked", "out_of_scope", "duplicate"}
        for key in (
            (
                str(row.get("target") or "").casefold(),
                str(row.get("method") or "GET").upper(),
                str(row.get("location") or "").casefold(),
                str(row.get("name") or "").casefold(),
            ),
        )
    }
    # A canonical hypothesis/verdict with a target-bound attempt is stronger
    # evidence that the input was exercised than the surface row's optional
    # ``review_status`` label. R92 had four proven parameterized findings while
    # this metric read ``tested=0`` because only the surface label was consulted.
    for row in (*hypotheses, *verdicts):
        target = str(row.get("target") or "").casefold().rstrip("/")
        method = str(row.get("method") or "GET").upper()
        parameter = str(row.get("parameter") or "").strip().casefold()
        if not target or not parameter:
            continue
        exercised = bool(
            row.get("evidence_refs")
            or row.get("proof_attempt_ids")
            or row.get("status") in {"accepted", "refuted", "inconclusive"}
        )
        if not exercised:
            continue
        for key in input_keys:
            if (
                key[0].rstrip("/") == target
                and key[1] == method
                and key[3] == parameter
            ):
                tested_inputs.add(key)
    discovered = int(
        counts.get("input_point_count")
        or readings.get("domain_input_point_count")
        or len(input_keys)
    )
    tested = len(tested_inputs)
    input_coverage = {
        "discovered_count": discovered,
        "tested_count": tested,
        "untested_count": max(0, discovered - tested),
        "context_only_input_count": 0,
    }

    by_class: dict[str, dict[str, Any]] = {}
    for hypothesis in hypotheses:
        claim_class = str(hypothesis.get("claim_class") or "").strip().lower()
        if not claim_class:
            continue
        row = by_class.setdefault(
            claim_class,
            {"units": 0, "claims": 0, "accepted_claims": 0, "_units": set()},
        )
        unit = "|".join(
            (
                str(hypothesis.get("target") or "").casefold(),
                str(hypothesis.get("method") or "GET").upper(),
                str(hypothesis.get("parameter") or "").casefold(),
            )
        )
        row["_units"].add(unit)
        row["claims"] += 1
    for verdict in verdicts:
        claim_class = str(verdict.get("claim_class") or "").strip().lower()
        if claim_class and str(verdict.get("status") or "").lower() == "accepted":
            by_class.setdefault(
                claim_class,
                {"units": 0, "claims": 0, "accepted_claims": 0, "_units": set()},
            )["accepted_claims"] += 1
    for row in by_class.values():
        row["units"] = len(row.pop("_units"))
    class_coverage = {
        "class_count": len(by_class),
        "unit_count": sum(int(row["units"]) for row in by_class.values()),
        "context_only_input_count": 0,
        "classes_without_any_claim": sum(
            1 for row in by_class.values() if not int(row["claims"])
        ),
        "classes_with_accepted_claim": sum(
            1 for row in by_class.values() if int(row["accepted_claims"])
        ),
        "classes": by_class,
    }
    unresolved_by_class: dict[str, dict[str, int]] = {}
    for verdict in verdicts:
        if str(verdict.get("status") or "").lower() == "accepted":
            continue
        claim_class = normalize_class_name(verdict.get("claim_class"))
        reason = str(verdict.get("reason") or "verdict_not_accepted")
        reasons = unresolved_by_class.setdefault(claim_class, {})
        reasons[reason] = reasons.get(reason, 0) + 1
    ledger_summary = {
        "missing_reasons_by_class": unresolved_by_class,
        "skill_contract_turn_count": 0,
        "recommended_with_basis_ratio": 1.0,
        "rejected_with_reason_ratio": 1.0,
        "zero_skill_contract_turns": True,
        "claim_source_entry_count": 0,
        "claims_with_source_count": 0,
        "claims_without_source_reason": 0,
        "source_kind_counts": {},
    }
    model_units = {
        "|".join(
            (
                str(row.get("target") or "").casefold(),
                str(row.get("method") or "GET").upper(),
                str(row.get("parameter") or "").casefold(),
            )
        )
        for row in hypotheses
    }
    unreviewed = max(0, discovered - tested)
    applicability = {
        "model_authored_unit_count": len(model_units),
        "model_authored_unit_ratio": (len(model_units) / discovered)
        if discovered
        else 0.0,
        "narrowed_with_reason_ratio": 1.0,
        "zero_model_units_run": not model_units,
        "unreviewed_unit_count": unreviewed,
    }
    endpoint_discovered = int(
        counts.get("endpoint_discovered_count")
        or readings.get("domain_endpoint_discovered_count")
        or 0
    )
    endpoint_visited = int(
        counts.get("endpoint_visited_count")
        or readings.get("domain_endpoint_visited_count")
        or 0
    )
    endpoint_reviewed = int(
        counts.get("endpoint_surface_reviewed_count")
        or readings.get("domain_endpoint_surface_reviewed_count")
        or endpoint_visited
    )
    endpoint_coverage = {
        "discovered_count": endpoint_discovered,
        "probed_count": endpoint_visited,
        "surface_reviewed_count": endpoint_reviewed,
        "resolved_count": endpoint_reviewed,
        "unprobed_count": max(0, endpoint_discovered - endpoint_visited),
        "unresolved_count": max(0, endpoint_discovered - endpoint_reviewed),
    }
    return (
        input_coverage,
        class_coverage,
        ledger_summary,
        applicability,
        endpoint_coverage,
    )


def _obligation_report_coverage(
    events: Sequence[Any],
) -> tuple[
    dict[str, Any],
    dict[str, Any],
    dict[str, Any],
    dict[str, Any],
    dict[str, Any],
    tuple[dict[str, Any], ...],
    int,
]:
    """Project the five-role obligation ledger for non-Host report scopes."""

    from .endpoint_coverage import probed_endpoints
    from .obligation_runtime import close_state, obligation_ledger_from_events

    ledger = obligation_ledger_from_events(tuple(events))
    records = tuple(ledger.records.values())
    closing = close_state(ledger)
    input_units = {
        record.key.unit_id
        for record in records
        if record.key.unit_kind in {"input", "endpoint"} and record.key.unit_id
    }
    observed_input_units = {
        "|".join(
            (
                str(row.get("endpoint") or "").casefold(),
                str(row.get("method") or "GET").upper(),
                str(row.get("location") or "").casefold(),
                str(row.get("name") or "").casefold(),
            )
        )
        for row in _recorded_input_points(events)
        if str(row.get("endpoint") or "").strip() and str(row.get("name") or "").strip()
    }
    input_units.update(observed_input_units)
    tested_units = {
        record.key.unit_id
        for record in records
        if record.key.unit_kind in {"input", "endpoint"}
        and record.key.unit_id
        and record.terminal
    }
    tested_units.update(observed_input_units)
    class_rows: dict[str, dict[str, Any]] = {}
    missing: dict[str, dict[str, int]] = {}
    for record in records:
        claim_class = normalize_class_name(record.key.claim_class)
        row = class_rows.setdefault(
            claim_class,
            {"units": set(), "claims": 0, "accepted_claims": 0},
        )
        row["units"].add(record.key.unit_id)
        row["claims"] += 1
        if record.status == "accepted":
            row["accepted_claims"] += 1
        elif record.reason:
            reasons = missing.setdefault(claim_class, {})
            reasons[record.reason] = reasons.get(record.reason, 0) + 1
    for row in class_rows.values():
        row["units"] = len(row.pop("units"))
    input_coverage = {
        "discovered_count": len(input_units),
        "tested_count": len(tested_units),
        "untested_count": max(0, len(input_units) - len(tested_units)),
        "context_only_input_count": 0,
    }
    class_coverage = {
        "class_count": len(class_rows),
        "unit_count": sum(int(row["units"]) for row in class_rows.values()),
        "context_only_input_count": 0,
        "classes_without_any_claim": 0,
        "classes_with_accepted_claim": sum(
            1 for row in class_rows.values() if int(row["accepted_claims"])
        ),
        "classes": class_rows,
    }
    ledger_summary = {
        "missing_reasons_by_class": missing,
        "skill_contract_turn_count": 0,
        "recommended_with_basis_ratio": 1.0,
        "rejected_with_reason_ratio": 1.0,
        "zero_skill_contract_turns": True,
        "claim_source_entry_count": 0,
        "claims_with_source_count": 0,
        "claims_without_source_reason": 0,
        "source_kind_counts": {},
    }
    model_units = {record.key.unit_id for record in records if record.key.unit_id}
    applicability = {
        "model_authored_unit_count": len(model_units),
        "model_authored_unit_ratio": (len(model_units) / len(input_units))
        if input_units
        else 0.0,
        "narrowed_with_reason_ratio": 1.0,
        "zero_model_units_run": not model_units,
        "unreviewed_unit_count": max(0, len(input_units) - len(tested_units)),
    }
    probed_observed = set(probed_endpoints(tuple(events)))
    endpoint_units = probed_observed | {
        record.key.unit_id
        for record in records
        if record.key.unit_kind == "endpoint" and record.key.unit_id
    }
    endpoint_tested = probed_observed | {
        record.key.unit_id
        for record in records
        if record.key.unit_kind == "endpoint" and record.key.unit_id and record.terminal
    }
    endpoint_coverage = {
        "discovered_count": len(endpoint_units),
        "probed_count": len(endpoint_tested),
        "surface_reviewed_count": len(endpoint_tested),
        "resolved_count": len(endpoint_tested),
        "unprobed_count": max(0, len(endpoint_units) - len(endpoint_tested)),
        "unresolved_count": max(0, len(endpoint_units) - len(endpoint_tested)),
    }
    verdicts = tuple(
        {
            "claim_id": record.obligation_id,
            "status": record.status,
            "claim_class": record.key.claim_class,
            "target": record.key.unit_id,
            "evidence_refs": list(record.evidence_refs),
            "reason": record.reason,
        }
        for record in records
        if record.terminal
    )
    return (
        input_coverage,
        class_coverage,
        ledger_summary,
        applicability,
        endpoint_coverage,
        verdicts,
        int(closing.get("gap_count") or 0),
    )


_CAPABILITY_USAGE_EVENT_KEYS = {
    "agent_runtime.tool_call_completed": "tool_call_completed_count",
    "agent_runtime.tool_call_failed": "tool_call_failed_count",
    "agent_runtime.resource_read": "resource_read_count",
    "external_mcp.tool_call_completed": "external_mcp_tool_call_completed_count",
    "external_mcp.tool_call_failed": "external_mcp_tool_call_failed_count",
    "agent_runtime.knowledge_retrieved": "knowledge_retrieved_count",
    "agent_context.skills_selected": "skills_selected_count",
    "cve_intel.looked_up": "cve_lookup_count",
}


def _recorded_input_points(events: Sequence[Any]) -> list[dict[str, Any]]:
    """Input points recorded by Stage 1 and discovered later by the Host Agent."""

    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()

    def add(item: Any) -> None:
        if not isinstance(item, Mapping):
            return
        endpoint = str(item.get("endpoint") or "")
        name = str(item.get("name") or item.get("param") or "").strip()
        if not is_valid_input_name(name):
            return
        if not endpoint or not name:
            return
        key = (
            endpoint,
            str(item.get("method") or "GET").upper(),
            str(item.get("location") or "").lower(),
            name,
        )
        if key in seen:
            return
        seen.add(key)
        rows.append(
            {
                **dict(item),
                "endpoint": key[0],
                "method": key[1],
                "location": key[2],
                "name": key[3],
            }
        )

    for event in events:
        event_type = str(getattr(event, "event_type", "") or "")
        payload = getattr(event, "payload", None)
        if not isinstance(payload, Mapping):
            continue
        body = (
            payload.get("payload")
            if isinstance(payload.get("payload"), Mapping)
            else payload
        )
        if event_type == "web_surface.assessed":
            for item in body.get("input_points") or ():
                add(item)
            continue
        for container in (
            body,
            body.get("state") if isinstance(body.get("state"), Mapping) else None,
            body.get("metadata") if isinstance(body.get("metadata"), Mapping) else None,
        ):
            if isinstance(container, Mapping):
                for item in container.get("input_points") or ():
                    add(item)
        for result in body.get("recent_results") or ():
            if not isinstance(result, Mapping):
                continue
            arguments = (
                result.get("request_arguments")
                if isinstance(result.get("request_arguments"), Mapping)
                else {}
            )
            raw_url = str(arguments.get("url") or arguments.get("target") or "")
            parsed_url = urlparse(raw_url)
            endpoint = (
                f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}"
                if parsed_url.scheme and parsed_url.netloc
                else raw_url
            )
            for name in parse_qs(parsed_url.query):
                add(
                    {
                        "endpoint": endpoint,
                        "method": str(arguments.get("method") or "GET").upper(),
                        "location": "query",
                        "name": name,
                    }
                )
            body_value = arguments.get("body")
            if isinstance(body_value, Mapping):
                body_fields = body_value
            elif isinstance(body_value, str):
                body_fields = parse_qs(body_value, keep_blank_values=True)
            else:
                body_fields = {}
            for name in body_fields:
                add(
                    {
                        "endpoint": endpoint,
                        "method": str(arguments.get("method") or "POST").upper(),
                        "location": "body_form",
                        "name": name,
                    }
                )
    return rows
