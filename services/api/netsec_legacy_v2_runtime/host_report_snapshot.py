"""One frozen, report-facing projection of the canonical Host ledger."""

from __future__ import annotations

from typing import Any, Mapping

from pydantic import BaseModel, ConfigDict, Field

from netsec_agent_framework.domain_ledger import CanonicalDomainLedger
from netsec_legacy_v2_runtime.host_target_loop import (
    HostTargetLoopState,
    _completion_debt_partition,
    _valid_explicit_deferral_for_debt,
)


HOST_REPORT_SNAPSHOT_SCHEMA_VERSION = "netsec.host_report_snapshot/1"
HOST_REPORT_PROJECTION_SCHEMA_VERSION = "netsec.host_report_projection/1"


class HostReportSnapshot(BaseModel):
    """Security facts that reports, metrics and UI may publish.

    The snapshot is written with the Host checkpoint that produced it.  It is
    deliberately narrower than runtime state and contains no second reducer:
    every domain collection below is copied from ``CanonicalDomainLedger``.
    """

    model_config = ConfigDict(extra="forbid")

    schema_version: str = HOST_REPORT_SNAPSHOT_SCHEMA_VERSION
    engagement_id: str
    mission_id: str = ""
    host_run_id: str = ""
    revision: int = 0
    terminal_status: str = ""
    counts: dict[str, int | float | bool] = Field(default_factory=dict)
    surface_facts: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    mechanism_hypotheses: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    proof_attempts: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    evidence: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    verdicts: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    findings: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    coverage_debt: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    coverage_dispositions: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    usage: dict[str, Any] = Field(default_factory=dict)


def build_host_report_snapshot(
    state: HostTargetLoopState,
    ledger: CanonicalDomainLedger,
) -> HostReportSnapshot:
    """Freeze the canonical security projection for downstream readers."""

    summary = ledger.summary()
    budget = state.budget if isinstance(state.budget, Mapping) else {}
    model_usage = state.model_usage if isinstance(state.model_usage, Mapping) else {}
    counts = {
        key: value
        for key, value in summary.items()
        if isinstance(value, (int, float, bool))
    }
    blocking_debts, deferrable_debts = _completion_debt_partition(
        state,
        ledger.coverage_debt,
    )
    # Name the published finding count exactly once.  Other layers may keep
    # compatibility aliases, but they all resolve to this same collection.
    counts["confirmed_finding_count"] = len(ledger.findings)
    counts["completion_blocking_debt_count"] = len(blocking_debts)
    counts["completion_deferred_debt_count"] = len(deferrable_debts)
    counts["completion_explicit_deferral_debt_count"] = sum(
        1
        for debt in deferrable_debts
        if _valid_explicit_deferral_for_debt(state, debt) is not None
    )
    counts["completion_safe_to_finish"] = bool(
        not blocking_debts
        and (
            budget.get("terminal_guard_completion_safe")
            or budget.get("finish_decision_completion_safe")
            or str(state.terminal_status or "") == "finished"
        )
    )
    return HostReportSnapshot(
        engagement_id=ledger.engagement_id,
        mission_id=ledger.mission_id,
        host_run_id=ledger.host_run_id,
        revision=ledger.revision,
        terminal_status=str(state.terminal_status or ""),
        counts=counts,
        surface_facts=tuple(
            row.model_dump(mode="json") for row in ledger.surface_facts
        ),
        mechanism_hypotheses=tuple(
            row.model_dump(mode="json") for row in ledger.mechanism_hypotheses
        ),
        proof_attempts=tuple(
            row.model_dump(mode="json") for row in ledger.proof_attempts
        ),
        evidence=tuple(row.model_dump(mode="json") for row in ledger.evidence),
        verdicts=tuple(row.model_dump(mode="json") for row in ledger.verdicts),
        findings=tuple(row.model_dump(mode="json") for row in ledger.findings),
        coverage_debt=tuple(
            row.model_dump(mode="json") for row in ledger.coverage_debt
        ),
        coverage_dispositions=tuple(
            row.model_dump(mode="json") for row in ledger.coverage_dispositions
        ),
        usage={
            "turn_index": int(state.turn_index or 0),
            "model": dict(model_usage),
            "budget": {
                key: budget.get(key)
                for key in (
                    "tool_calls_used",
                    "model_calls_used",
                    "prompt_tokens_used",
                    "completion_tokens_used",
                    "total_tokens_used",
                    "target_unreachable",
                    "exhausted_reason",
                    "coverage_disposition",
                    "completion_mode",
                    "completion_explicit_deferral_debt_count",
                )
                if key in budget
            },
        },
    )


def compact_host_report_projection(
    snapshot: HostReportSnapshot,
) -> dict[str, Any]:
    """Return the canonical facts report readers need without the raw physics.

    Surface facts, mechanism rows, proof attempts and evidence bodies remain in
    the terminal snapshot/checkpoint.  A non-terminal Host still needs one
    authoritative finding/verdict/debt projection so a live or failed-run
    report cannot show ledger counts beside an empty finding collection.
    """

    return {
        "schema_version": HOST_REPORT_PROJECTION_SCHEMA_VERSION,
        "engagement_id": snapshot.engagement_id,
        "mission_id": snapshot.mission_id,
        "host_run_id": snapshot.host_run_id,
        "revision": snapshot.revision,
        "terminal_status": snapshot.terminal_status,
        "counts": dict(snapshot.counts),
        "verdicts": [dict(row) for row in snapshot.verdicts],
        "findings": [dict(row) for row in snapshot.findings],
        "coverage_debt": [dict(row) for row in snapshot.coverage_debt],
        "coverage_dispositions": [
            dict(row) for row in snapshot.coverage_dispositions
        ],
        "usage": dict(snapshot.usage),
    }


__all__ = [
    "HOST_REPORT_SNAPSHOT_SCHEMA_VERSION",
    "HOST_REPORT_PROJECTION_SCHEMA_VERSION",
    "HostReportSnapshot",
    "build_host_report_snapshot",
    "compact_host_report_projection",
]
