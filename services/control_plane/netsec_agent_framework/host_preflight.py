"""Pre-run and pre-finish invariants for one Host target state."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Literal

from netsec_v2_contracts import OBLIGATION_TERMINAL_STATUSES
from pydantic import BaseModel, ConfigDict, Field

from .host_domain_contract import effect_kind_for_claim


class HostPreflightError(RuntimeError):
    """Raised when malformed state would be mistaken for a valid finish."""


class HostPreflightIssue(BaseModel):
    model_config = ConfigDict(extra="forbid")

    severity: Literal["error", "warning"]
    code: str
    message: str
    subject_id: str = ""


class HostPreflightReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.host_preflight/1"] = "netsec.host_preflight/1"
    passed: bool = True
    error_count: int = 0
    warning_count: int = 0
    issues: tuple[HostPreflightIssue, ...] = Field(default_factory=tuple)
    metrics: dict[str, int] = Field(default_factory=dict)


def build_host_preflight_report(
    state: Any,
    *,
    strict: bool = False,
) -> HostPreflightReport:
    """Audit structural invariants without changing domain truth."""

    issues: list[HostPreflightIssue] = []

    def error(code: str, message: str, subject_id: str = "") -> None:
        issues.append(
            HostPreflightIssue(
                severity="error",
                code=code,
                message=message,
                subject_id=subject_id,
            )
        )

    def warning(code: str, message: str, subject_id: str = "") -> None:
        issues.append(
            HostPreflightIssue(
                severity="warning",
                code=code,
                message=message,
                subject_id=subject_id,
            )
        )

    target = str(getattr(state, "target", "") or "").strip()
    if not target:
        error("missing_target", "Host target state has no target.")

    policy = getattr(state, "completion_policy", None)
    if policy is None:
        error("missing_completion_policy", "Host target state has no completion policy.")

    graph = getattr(state, "target_graph", None)
    if graph is None:
        error("missing_target_graph", "Host target state has no typed target graph.")
        graph = None
    if graph is not None:
        actor_ids = {row.actor_id for row in graph.actors}
        resource_ids = {row.resource_id for row in graph.resources}
        node_ids = actor_ids | resource_ids
        for boundary in graph.boundaries:
            if boundary.actor_id not in actor_ids:
                error(
                    "dangling_boundary_actor",
                    f"Trust boundary references unknown actor {boundary.actor_id!r}.",
                    boundary.boundary_id,
                )
            if boundary.resource_id not in resource_ids:
                error(
                    "dangling_boundary_resource",
                    f"Trust boundary references unknown resource {boundary.resource_id!r}.",
                    boundary.boundary_id,
                )
        for relation in graph.relations:
            if relation.source_id not in node_ids:
                error(
                    "dangling_relation_source",
                    f"Relation references unknown source {relation.source_id!r}.",
                    relation.relation_id,
                )
            if relation.target_id not in node_ids:
                error(
                    "dangling_relation_target",
                    f"Relation references unknown target {relation.target_id!r}.",
                    relation.relation_id,
                )
        for flow in graph.flows:
            if flow.source_resource_id not in resource_ids:
                error(
                    "dangling_flow_source",
                    f"Flow references unknown source {flow.source_resource_id!r}.",
                    flow.flow_id,
                )
            if flow.sink_resource_id not in resource_ids:
                error(
                    "dangling_flow_sink",
                    f"Flow references unknown sink {flow.sink_resource_id!r}.",
                    flow.flow_id,
                )

    evidence_refs = set(getattr(state, "evidence_refs", ()) or ())
    evidence_index = getattr(state, "evidence_index", {}) or {}
    evidence_refs.update(str(key) for key in evidence_index)
    terminal_statuses = OBLIGATION_TERMINAL_STATUSES
    obligations = getattr(state, "obligations", {}) or {}
    for obligation_id, raw in obligations.items():
        if not isinstance(raw, Mapping):
            error(
                "invalid_obligation_record",
                "Obligation record is not an object.",
                str(obligation_id),
            )
            continue
        claim_class = str(raw.get("claim_class") or raw.get("class") or "").strip()
        effect_kind = effect_kind_for_claim({**dict(raw), "claim_class": claim_class})
        if not claim_class and effect_kind == "custom":
            (error if strict else warning)(
                "mechanism_without_identity",
                "Obligation has neither a claim class nor a typed effect; a live session must repair it before claiming completion.",
                str(obligation_id),
            )
        status = str(raw.get("status") or "").strip().lower()
        if status in terminal_statuses:
            refs = {
                str(item)
                for item in raw.get("evidence_refs") or ()
                if str(item).strip()
            }
            if refs - evidence_refs:
                (error if strict or evidence_refs else warning)(
                    "unknown_terminal_evidence",
                    "Terminal obligation cites evidence that is absent from the ledger."
                    if evidence_refs
                    else "Terminal obligation predates or lacks a hydrated evidence ledger; pre-run audit must verify its refs.",
                    str(obligation_id),
                )

    try:
        from .domain_ledger import build_canonical_domain_ledger

        ledger = build_canonical_domain_ledger(state)
    except Exception as exc:  # noqa: BLE001 - audit reports reducer failures.
        error("domain_ledger_failure", f"Canonical domain reducer failed: {exc}")
        ledger = None
    if ledger is not None:
        accepted_verdict_ids = {
            verdict.verdict_id
            for verdict in ledger.verdicts
            if verdict.status == "accepted"
        }
        finding_verdict_ids = {
            verdict_id
            for finding in ledger.findings
            for verdict_id in (
                finding.verdict_id,
                *finding.merged_verdict_ids,
            )
            if verdict_id
        }
        for finding in ledger.findings:
            if not finding.evidence_refs:
                error(
                    "finding_without_evidence",
                    "Finding has no immutable evidence references.",
                    finding.finding_id,
                )
            if finding.verdict_id and finding.verdict_id not in accepted_verdict_ids:
                error(
                    "finding_without_accepted_verdict",
                    "Finding is not backed by an accepted canonical verdict.",
                    finding.finding_id,
                )
        for verdict in ledger.verdicts:
            if (
                verdict.status == "accepted"
                and bool(verdict.claim_class)
                and bool(verdict.report_fields)
                and (
                    verdict.claim_kind == "finding"
                    or not verdict.claim_kind
                )
                and verdict.verdict_id not in finding_verdict_ids
            ):
                error(
                    "accepted_finding_without_finding",
                    "Accepted finding verdict did not produce a canonical report finding.",
                    verdict.verdict_id,
                )

    active_hypotheses = [
        row
        for row in getattr(state, "hypotheses", ()) or ()
        if isinstance(row, Mapping)
        and str(row.get("status") or "").lower() not in terminal_statuses
    ]
    for row in active_hypotheses:
        claim_class = str(row.get("claim_class") or row.get("class") or "").strip()
        effect_kind = effect_kind_for_claim({**dict(row), "claim_class": claim_class})
        if not str(row.get("target") or "").strip():
            warning(
                "hypothesis_without_target",
                "Hypothesis is not bound to a concrete target yet.",
                str(row.get("id") or ""),
            )
        if not claim_class and effect_kind == "custom":
            warning(
                "hypothesis_without_identity",
                "Hypothesis has neither a class hint nor a typed effect.",
                str(row.get("id") or ""),
            )

    errors = sum(1 for issue in issues if issue.severity == "error")
    warnings = sum(1 for issue in issues if issue.severity == "warning")
    return HostPreflightReport(
        passed=errors == 0,
        error_count=errors,
        warning_count=warnings,
        issues=tuple(issues),
        metrics={
            "actor_count": len(getattr(graph, "actors", ()) or ()),
            "resource_count": len(getattr(graph, "resources", ()) or ()),
            "relation_count": len(getattr(graph, "relations", ()) or ()),
            "flow_count": len(getattr(graph, "flows", ()) or ()),
            "obligation_count": len(obligations),
            "hypothesis_count": len(active_hypotheses),
            "evidence_ref_count": len(evidence_refs),
            "finding_count": len(getattr(ledger, "findings", ()) or ())
            if ledger is not None
            else 0,
        },
    )


__all__ = [
    "HostPreflightError",
    "HostPreflightIssue",
    "HostPreflightReport",
    "build_host_preflight_report",
]
