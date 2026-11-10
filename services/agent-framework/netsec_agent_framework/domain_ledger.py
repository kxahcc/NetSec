"""Canonical security-domain ledger for one Host target session.

This module is the single semantic projection used by the Host prompt, control
plane read model and report metrics. Runtime task/session state remains a
governance concern; vulnerability state is represented here as seven objects:

    SurfaceFact -> MechanismHypothesis -> ProofAttempt -> Evidence
                -> EvidenceVerdict -> Finding
    CoverageDebt is the explicit residue when the chain is not closed.

The reducer is pure. It never decides that a vulnerability exists and never
chooses a mechanism; it only normalizes facts recorded by the Agent, tools and
the independent Judge into stable identities.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from typing import Any

from netsec_v2_contracts.class_names import canonical_class_name
from pydantic import BaseModel, ConfigDict, Field


DOMAIN_LEDGER_SCHEMA_VERSION = "netsec.domain_ledger/1"


class DomainLedgerModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SurfaceFact(DomainLedgerModel):
    surface_fact_id: str
    kind: str
    target: str = ""
    method: str = ""
    location: str = ""
    name: str = ""
    review_status: str = ""
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    metadata: dict[str, Any] = Field(default_factory=dict)


class MechanismHypothesis(DomainLedgerModel):
    hypothesis_id: str
    surface_fact_ids: tuple[str, ...] = Field(default_factory=tuple)
    claim: str
    claim_class: str = ""
    target: str = ""
    method: str = ""
    parameter: str = ""
    origin: str = "model"
    status: str = "proposed"
    evidence_criteria: tuple[str, ...] = Field(default_factory=tuple)
    falsification_criteria: tuple[str, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)


class ProofAttempt(DomainLedgerModel):
    proof_attempt_id: str
    hypothesis_id: str = ""
    target: str = ""
    tool_ids: tuple[str, ...] = Field(default_factory=tuple)
    status: str = "pending"
    outcome: str = ""
    missing: tuple[str, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    turn_index: int = 0


class DomainEvidence(DomainLedgerModel):
    evidence_id: str
    target: str = ""
    tool_id: str = ""
    kind: str = ""
    summary: str = ""
    artifact_uri: str = ""
    artifact_hash: str = ""
    read: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


class EvidenceVerdict(DomainLedgerModel):
    verdict_id: str
    hypothesis_id: str = ""
    proof_attempt_ids: tuple[str, ...] = Field(default_factory=tuple)
    claim_class: str = ""
    target: str = ""
    parameter: str = ""
    status: str = "pending"
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    reason: str = ""
    missing: tuple[str, ...] = Field(default_factory=tuple)
    decided_by: str = ""


class Finding(DomainLedgerModel):
    finding_id: str
    hypothesis_id: str = ""
    verdict_id: str = ""
    claim_class: str = ""
    target: str = ""
    title: str = ""
    description: str = ""
    risk_level: str = ""
    impact: str = ""
    poc: str = ""
    remediation: str = ""
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)


class CoverageDebt(DomainLedgerModel):
    debt_id: str
    kind: str
    target: str = ""
    surface_fact_id: str = ""
    hypothesis_id: str = ""
    mechanism_class: str = ""
    reason: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)


class CanonicalDomainLedger(DomainLedgerModel):
    schema_version: str = DOMAIN_LEDGER_SCHEMA_VERSION
    engagement_id: str
    mission_id: str = ""
    host_run_id: str = ""
    scope_snapshot_id: str = ""
    revision: int = 0
    surface_facts: tuple[SurfaceFact, ...] = Field(default_factory=tuple)
    mechanism_hypotheses: tuple[MechanismHypothesis, ...] = Field(default_factory=tuple)
    proof_attempts: tuple[ProofAttempt, ...] = Field(default_factory=tuple)
    evidence: tuple[DomainEvidence, ...] = Field(default_factory=tuple)
    verdicts: tuple[EvidenceVerdict, ...] = Field(default_factory=tuple)
    findings: tuple[Finding, ...] = Field(default_factory=tuple)
    coverage_debt: tuple[CoverageDebt, ...] = Field(default_factory=tuple)

    def summary(self) -> dict[str, Any]:
        verdict_counts: dict[str, int] = {}
        for verdict in self.verdicts:
            verdict_counts[verdict.status] = verdict_counts.get(verdict.status, 0) + 1
        return {
            "schema_version": self.schema_version,
            "revision": self.revision,
            "surface_fact_count": len(self.surface_facts),
            "mechanism_hypothesis_count": len(self.mechanism_hypotheses),
            "proof_attempt_count": len(self.proof_attempts),
            "evidence_count": len(self.evidence),
            "verdict_count": len(self.verdicts),
            "finding_count": len(self.findings),
            "coverage_debt_count": len(self.coverage_debt),
            "verdict_status_counts": dict(sorted(verdict_counts.items())),
            "coverage_complete": not self.coverage_debt,
        }


def _stable_id(kind: str, *parts: Any) -> str:
    material = "\x1f".join(str(part or "").strip() for part in parts)
    return f"{kind}_{hashlib.sha256(material.encode('utf-8')).hexdigest()[:20]}"


def _strings(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        value = [value]
    return tuple(
        dict.fromkeys(
            str(item).strip() for item in (value or ()) if str(item).strip()
        )
    )


def _canonical_target(value: Any) -> str:
    return str(value or "").strip().rstrip("/")


def _surface_key(target: Any, method: Any, location: Any, name: Any) -> tuple[str, str, str, str]:
    return (
        _canonical_target(target).lower(),
        str(method or "GET").strip().upper(),
        str(location or "").strip().lower(),
        str(name or "").strip().lower(),
    )


def build_canonical_domain_ledger(state: Any) -> CanonicalDomainLedger:
    """Reduce one typed Host target state into the canonical domain ledger."""

    surfaces: dict[str, SurfaceFact] = {}
    surface_ids_by_key: dict[tuple[str, str, str, str], list[str]] = {}

    def add_surface(
        *,
        kind: str,
        target: Any,
        method: Any = "GET",
        location: Any = "",
        name: Any = "",
        review_status: str = "",
        evidence_refs: Any = (),
        metadata: Mapping[str, Any] | None = None,
    ) -> str:
        key = _surface_key(target, method, location, name)
        surface_id = _stable_id("surface", kind, *key)
        prior = surfaces.get(surface_id)
        row = SurfaceFact(
            surface_fact_id=surface_id,
            kind=kind,
            target=_canonical_target(target),
            method=key[1],
            location=key[2],
            name=key[3],
            review_status=review_status,
            evidence_refs=_strings(evidence_refs),
            metadata=dict(metadata or {}),
        )
        if prior is not None:
            row = row.model_copy(
                update={
                    "review_status": row.review_status or prior.review_status,
                    "evidence_refs": tuple(
                        dict.fromkeys((*prior.evidence_refs, *row.evidence_refs))
                    ),
                    "metadata": {**prior.metadata, **row.metadata},
                }
            )
        surfaces[surface_id] = row
        surface_ids_by_key.setdefault(key, []).append(surface_id)
        return surface_id

    for raw in getattr(state, "input_points", ()) or ():
        if not isinstance(raw, Mapping):
            continue
        add_surface(
            kind="input",
            target=raw.get("endpoint"),
            method=raw.get("method") or "GET",
            location=raw.get("location"),
            name=raw.get("name"),
            evidence_refs=raw.get("source_ref") or raw.get("evidence_refs"),
            metadata={
                key: raw.get(key)
                for key in (
                    "declared_type",
                    "required",
                    "is_token",
                    "sample",
                    "tool_id",
                )
                if raw.get(key) not in (None, "", [], {})
            },
        )
    for raw in getattr(state, "discovered_endpoints", ()) or ():
        if not isinstance(raw, Mapping):
            continue
        add_surface(
            kind="endpoint",
            target=raw.get("endpoint"),
            method=raw.get("method") or "GET",
            review_status="discovered",
            evidence_refs=raw.get("source_ref") or raw.get("evidence_refs"),
            metadata={"tool_id": raw.get("tool_id")} if raw.get("tool_id") else {},
        )
    target_state = getattr(state, "target_state", {}) or {}
    if isinstance(target_state, Mapping):
        for raw in target_state.get("candidate_surfaces") or ():
            if not isinstance(raw, Mapping):
                continue
            add_surface(
                kind="candidate_surface",
                target=raw.get("url") or raw.get("endpoint"),
                method=raw.get("method") or "GET",
                location=raw.get("location") or raw.get("channel_type") or "",
                name=raw.get("param") or raw.get("name") or "",
                review_status="candidate",
                evidence_refs=raw.get("evidence_refs") or raw.get("evidence_ref"),
                metadata={
                    "class": raw.get("category") or raw.get("claim_class"),
                    "channel_type": raw.get("channel_type"),
                },
            )
    for endpoint in getattr(state, "visited_endpoints", ()) or ():
        add_surface(
            kind="endpoint",
            target=endpoint,
            method="GET",
            review_status="visited",
        )

    hypotheses: list[MechanismHypothesis] = []
    for raw in getattr(state, "hypotheses", ()) or ():
        if not isinstance(raw, Mapping):
            continue
        hypothesis_id = str(raw.get("id") or raw.get("hypothesis_id") or "").strip()
        claim = str(raw.get("claim") or "").strip()
        if not hypothesis_id or not claim:
            continue
        key = _surface_key(
            raw.get("target"),
            raw.get("method"),
            raw.get("location"),
            raw.get("parameter") or raw.get("param"),
        )
        hypotheses.append(
            MechanismHypothesis(
                hypothesis_id=hypothesis_id,
                surface_fact_ids=tuple(dict.fromkeys(surface_ids_by_key.get(key, ()))),
                claim=claim,
                claim_class=canonical_class_name(
                    raw.get("claim_class") or raw.get("class") or raw.get("category")
                ),
                target=_canonical_target(raw.get("target")),
                method=str(raw.get("method") or "GET").upper(),
                parameter=str(raw.get("parameter") or raw.get("param") or ""),
                origin=str(raw.get("source_kind") or raw.get("origin") or "model"),
                status=str(raw.get("status") or "proposed").lower(),
                evidence_criteria=_strings(raw.get("evidence_criteria")),
                falsification_criteria=_strings(raw.get("falsification_criteria")),
                evidence_refs=_strings(raw.get("evidence_refs") or raw.get("evidence_ref")),
            )
        )

    evidence: list[DomainEvidence] = []
    for evidence_id, raw in (getattr(state, "evidence_index", {}) or {}).items():
        if not isinstance(raw, Mapping):
            continue
        target_binding = raw.get("target_binding")
        target = ""
        if isinstance(target_binding, Mapping):
            target = str(
                target_binding.get("url")
                or target_binding.get("host")
                or target_binding.get("ip")
                or ""
            )
        evidence.append(
            DomainEvidence(
                evidence_id=str(evidence_id),
                target=_canonical_target(target),
                tool_id=str(raw.get("tool_id") or ""),
                kind=str(raw.get("kind") or raw.get("evidence_type") or ""),
                summary=str(raw.get("summary") or raw.get("description") or "")[:600],
                artifact_uri=str(raw.get("artifact_uri") or ""),
                artifact_hash=str(raw.get("artifact_hash") or ""),
                read=bool(raw.get("agent_read")),
            )
        )

    attempts: list[ProofAttempt] = []
    verdicts_by_obligation: dict[str, EvidenceVerdict] = {}
    findings: list[Finding] = []
    obligations = getattr(state, "obligations", {}) or {}
    for obligation_id, raw in obligations.items():
        if not isinstance(raw, Mapping):
            continue
        hypothesis_id = str(
            raw.get("source_hypothesis_id")
            or raw.get("hypothesis_id")
            or str(obligation_id).removeprefix("obligation:hypothesis:")
        ).strip()
        evidence_refs = _strings(raw.get("evidence_refs") or raw.get("evidence_ref"))
        attempt_tool_ids = tuple(
            dict.fromkeys(
                str(
                    (getattr(state, "evidence_index", {}) or {})
                    .get(ref, {})
                    .get("tool_id")
                    or ""
                )
                for ref in evidence_refs
                if str(
                    (getattr(state, "evidence_index", {}) or {})
                    .get(ref, {})
                    .get("tool_id")
                    or ""
                )
            )
        )
        attempts.append(
            ProofAttempt(
                proof_attempt_id=_stable_id("proof", obligation_id),
                hypothesis_id=hypothesis_id,
                target=_canonical_target(raw.get("target")),
                tool_ids=attempt_tool_ids,
                status=str(raw.get("status") or "pending").lower(),
                outcome=str(raw.get("reason") or ""),
                missing=_strings(raw.get("missing")),
                evidence_refs=evidence_refs,
                turn_index=int(raw.get("last_evidence_turn") or 0),
            )
        )
        status = str(raw.get("status") or "").strip().lower()
        if status in {"accepted", "refuted", "inconclusive", "not_attempted", "closed"}:
            verdicts_by_obligation[obligation_id] = EvidenceVerdict(
                verdict_id=_stable_id("verdict", obligation_id),
                hypothesis_id=hypothesis_id,
                proof_attempt_ids=(_stable_id("proof", obligation_id),),
                claim_class=canonical_class_name(
                    raw.get("claim_class") or raw.get("class")
                ),
                target=_canonical_target(raw.get("target")),
                parameter=str(
                    raw.get("parameter") or raw.get("param") or ""
                ).strip(),
                status=status,
                evidence_refs=evidence_refs,
                reason=str(raw.get("reason") or ""),
                missing=_strings(raw.get("missing")),
                decided_by=str(raw.get("decided_by") or ""),
            )
        report_fields = raw.get("report_fields")
        if status == "accepted" and isinstance(report_fields, Mapping):
            findings.append(
                Finding(
                    finding_id=_stable_id("finding", obligation_id),
                    hypothesis_id=hypothesis_id,
                    verdict_id=_stable_id("verdict", obligation_id),
                    claim_class=canonical_class_name(
                        raw.get("claim_class") or raw.get("class")
                    ),
                    target=_canonical_target(raw.get("target")),
                    title=str(report_fields.get("title") or raw.get("claim") or ""),
                    description=str(report_fields.get("description") or ""),
                    risk_level=str(report_fields.get("risk_level") or ""),
                    impact=str(report_fields.get("impact") or ""),
                    poc=str(report_fields.get("poc") or ""),
                    remediation=str(report_fields.get("remediation") or ""),
                    evidence_refs=evidence_refs,
                )
            )

    for raw in getattr(state, "judge_feedback", ()) or ():
        if not isinstance(raw, Mapping):
            continue
        obligation_id = str(raw.get("obligation_id") or raw.get("claim_id") or "").strip()
        if not obligation_id or obligation_id in verdicts_by_obligation:
            continue
        status = str(raw.get("status") or raw.get("verdict") or "").strip().lower()
        if not status:
            continue
        verdicts_by_obligation[obligation_id] = EvidenceVerdict(
            verdict_id=_stable_id("verdict", obligation_id),
            hypothesis_id=str(raw.get("hypothesis_id") or ""),
            claim_class=canonical_class_name(raw.get("class") or raw.get("claim_class")),
            target=_canonical_target(raw.get("target")),
            parameter=str(
                raw.get("parameter") or raw.get("param") or ""
            ).strip(),
            status=status,
            evidence_refs=_strings(raw.get("evidence_refs") or raw.get("evidence_ref")),
            reason=str(raw.get("reason") or ""),
            missing=_strings(raw.get("missing")),
            decided_by="evidence_judge",
        )

    canonical_verdicts: dict[str, EvidenceVerdict] = {}
    hypotheses_by_id = {row.hypothesis_id: row for row in hypotheses}
    for verdict in verdicts_by_obligation.values():
        # A claim may pass through retries, task identities and multiple Judge
        # submissions. Those are proof attempts, not independent security
        # truths. Keep one canonical verdict per hypothesis and let the latest
        # recorded terminal decision win (the obligation map is insertion
        # ordered and Judge feedback is appended after it).
        identity = verdict.hypothesis_id or verdict.verdict_id
        hypothesis = hypotheses_by_id.get(verdict.hypothesis_id)
        if hypothesis is not None:
            verdict = verdict.model_copy(
                update={
                    "claim_class": verdict.claim_class or hypothesis.claim_class,
                    "target": verdict.target or hypothesis.target,
                    "parameter": verdict.parameter or hypothesis.parameter,
                }
            )
        prior = canonical_verdicts.get(identity)
        if prior is not None:
            verdict = verdict.model_copy(
                update={
                    "claim_class": verdict.claim_class or prior.claim_class,
                    "target": verdict.target or prior.target,
                    "parameter": verdict.parameter or prior.parameter,
                    "proof_attempt_ids": tuple(
                        dict.fromkeys(
                            (*prior.proof_attempt_ids, *verdict.proof_attempt_ids)
                        )
                    ),
                }
            )
        canonical_verdicts[identity] = verdict
    terminal_mechanisms = {
        (
            _canonical_target(verdict.target).casefold(),
            verdict.claim_class,
            verdict.parameter.casefold(),
        )
        for verdict in canonical_verdicts.values()
        if verdict.claim_class
        and verdict.status
        in {"accepted", "refuted", "inconclusive", "not_attempted", "closed"}
    }
    terminal_statuses = {
        "accepted",
        "refuted",
        "inconclusive",
        "not_attempted",
        "closed",
    }
    terminal_rows = [
        row
        for row in getattr(state, "hypotheses", ()) or ()
        if isinstance(row, Mapping)
        and str(row.get("status") or "").strip().lower() in terminal_statuses
    ]
    terminal_rows.extend(
        row
        for row in obligations.values()
        if isinstance(row, Mapping)
        and str(row.get("status") or "").strip().lower() in terminal_statuses
    )
    terminal_input_keys: set[tuple[str, str, str, str]] = set()
    terminal_endpoints: set[tuple[str, str]] = set()
    input_keys = {
        _surface_key(
            row.get("endpoint"),
            row.get("method"),
            row.get("location"),
            row.get("name"),
        )
        for row in getattr(state, "input_points", ()) or ()
        if isinstance(row, Mapping)
    }
    for row in terminal_rows:
        target = _canonical_target(row.get("target")).casefold()
        method = str(row.get("method") or "GET").strip().upper()
        name = str(row.get("parameter") or row.get("param") or "").strip().casefold()
        if target:
            terminal_endpoints.add((target, method))
        if not target or not name:
            continue
        for key in input_keys:
            if key[0].casefold() == target and key[3] == name:
                terminal_input_keys.add(key)

    coverage_debt: list[CoverageDebt] = []
    guidance = getattr(state, "coverage_gaps", {}) or {}
    if isinstance(guidance, Mapping):
        for raw in guidance.get("unresolved_coverage_requirements") or ():
            if not isinstance(raw, Mapping):
                continue
            unit = raw.get("unit") if isinstance(raw.get("unit"), Mapping) else raw
            target = _canonical_target(unit.get("endpoint"))
            key = _surface_key(
                target,
                unit.get("method"),
                unit.get("location"),
                unit.get("name"),
            )
            mechanism_class = canonical_class_name(raw.get("class"))
            if (
                _canonical_target(target).casefold(),
                mechanism_class,
                key[3],
            ) in terminal_mechanisms:
                continue
            surface_id = (surface_ids_by_key.get(key) or [""])[0]
            coverage_debt.append(
                CoverageDebt(
                    debt_id=_stable_id(
                        "debt",
                        "mechanism",
                        target,
                        key[1],
                        key[2],
                        key[3],
                        raw.get("class"),
                    ),
                    kind="mechanism",
                    target=target,
                    surface_fact_id=surface_id,
                    mechanism_class=mechanism_class,
                    reason=str(raw.get("why") or raw.get("basis") or ""),
                    metadata={
                        "evidence_shape": raw.get("evidence_shape"),
                        "basis": raw.get("basis"),
                    },
                )
            )
        for raw in guidance.get("unreviewed_units") or ():
            if not isinstance(raw, Mapping):
                continue
            key = _surface_key(
                raw.get("endpoint"),
                raw.get("method"),
                raw.get("location"),
                raw.get("name"),
            )
            if (
                key in terminal_input_keys
                or (key[0].casefold(), key[1]) in terminal_endpoints
            ):
                continue
            surface_id = (surface_ids_by_key.get(key) or [""])[0]
            coverage_debt.append(
                CoverageDebt(
                    debt_id=_stable_id("debt", "surface_review", *key),
                    kind="surface_review",
                    target=key[0],
                    surface_fact_id=surface_id,
                    reason="input semantics have not been reviewed",
                )
            )
        for raw in guidance.get("unvisited_endpoints") or ():
            if not isinstance(raw, Mapping):
                continue
            key = _surface_key(raw.get("endpoint"), raw.get("method"), "", "")
            if (key[0].casefold(), key[1]) in terminal_endpoints:
                continue
            surface_id = (surface_ids_by_key.get(key) or [""])[0]
            coverage_debt.append(
                CoverageDebt(
                    debt_id=_stable_id("debt", "endpoint_visit", *key),
                    kind="endpoint_visit",
                    target=key[0],
                    surface_fact_id=surface_id,
                    reason="discovered endpoint has not been visited or dispositioned",
                )
            )
    for obligation_id, raw in obligations.items():
        if not isinstance(raw, Mapping):
            continue
        if str(raw.get("status") or "").lower() in {
            "accepted",
            "refuted",
            "inconclusive",
            "not_attempted",
            "closed",
        }:
            continue
        coverage_debt.append(
            CoverageDebt(
                debt_id=_stable_id("debt", "proof", obligation_id),
                kind="proof",
                target=_canonical_target(raw.get("target")),
                hypothesis_id=str(raw.get("source_hypothesis_id") or ""),
                mechanism_class=canonical_class_name(
                    raw.get("claim_class") or raw.get("class")
                ),
                reason=str(raw.get("reason") or "obligation has no terminal verdict"),
            )
        )

    for raw in getattr(state, "claim_submissions", ()) or ():
        if not isinstance(raw, Mapping):
            continue
        obligation_id = str(
            raw.get("obligation_id") or raw.get("obligation_ref") or ""
        ).strip()
        if not obligation_id or obligation_id in obligations:
            continue
        evidence_refs = _strings(raw.get("evidence_refs") or raw.get("evidence_ref"))
        attempts.append(
            ProofAttempt(
                proof_attempt_id=_stable_id("proof", obligation_id),
                hypothesis_id=str(raw.get("hypothesis_id") or ""),
                target=_canonical_target(raw.get("target")),
                status="submitted_for_judgement",
                outcome=str(raw.get("claim") or ""),
                evidence_refs=evidence_refs,
                turn_index=int(getattr(state, "turn_index", 0) or 0),
            )
        )

    return CanonicalDomainLedger(
        engagement_id=str(getattr(state, "engagement_id", "") or ""),
        mission_id=str(getattr(state, "mission_id", "") or ""),
        host_run_id=str(getattr(state, "host_run_id", "") or ""),
        scope_snapshot_id=str(getattr(state, "scope_snapshot_id", "") or ""),
        revision=int(getattr(state, "turn_index", 0) or 0),
        surface_facts=tuple(sorted(surfaces.values(), key=lambda row: row.surface_fact_id)),
        mechanism_hypotheses=tuple(
            sorted(hypotheses, key=lambda row: row.hypothesis_id)
        ),
        proof_attempts=tuple(
            sorted(attempts, key=lambda row: row.proof_attempt_id)
        ),
        evidence=tuple(sorted(evidence, key=lambda row: row.evidence_id)),
        verdicts=tuple(sorted(canonical_verdicts.values(), key=lambda row: row.verdict_id)),
        findings=tuple(sorted(findings, key=lambda row: row.finding_id)),
        coverage_debt=tuple(
            {row.debt_id: row for row in coverage_debt}.values()
        ),
    )

__all__ = [
    "CanonicalDomainLedger",
    "CoverageDebt",
    "DomainEvidence",
    "EvidenceVerdict",
    "Finding",
    "MechanismHypothesis",
    "ProofAttempt",
    "SurfaceFact",
    "build_canonical_domain_ledger",
]
