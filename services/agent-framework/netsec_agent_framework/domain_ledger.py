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
import json
import re
from collections.abc import Iterable, Mapping
from functools import lru_cache
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse, urlunsplit

from netsec_v2_contracts import OBLIGATION_TERMINAL_STATUSES
from netsec_v2_contracts.class_names import (
    canonical_class_name,
    claim_classes_are_related,
)
from netsec_v2_contracts.input_semantics import context_only_input_reason
from netsec_v2_contracts.surface_identity import (
    is_placeholder_surface_endpoint,
    non_surface_endpoint_reason,
)
from pydantic import BaseModel, ConfigDict, Field

from .host_coverage_contract import infer_mechanism_requirements
from .host_domain_contract import effect_kind_for_claim
from .subject_identity import subject_key



DOMAIN_LEDGER_SCHEMA_VERSION = "netsec.domain_ledger/1"
_EVIDENCE_REFERENCE_PATTERN = re.compile(
    r"(?:netsec://evidence/)?(?:ev|evidence)_[A-Za-z0-9_./:-]+",
    re.IGNORECASE,
)
_EVIDENCE_SUFFIX_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_]):([A-Fa-f0-9]{8,}|[A-Za-z0-9_-]{16,})\b"
)
_NON_ACTIONABLE_SURFACE_SUFFIXES = (
    ".pdf",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".mp4",
    ".webm",
    ".mp3",
    ".wav",
)


def _non_actionable_static_endpoint(endpoint: str) -> bool:
    """Static media/document bytes are evidence, not routes that need a visit."""

    try:
        path = urlparse(endpoint).path.casefold()
    except ValueError:
        return False
    return path.endswith(_NON_ACTIONABLE_SURFACE_SUFFIXES)


def _placeholder_surface_endpoint(endpoint: str) -> bool:
    """Reject payload markers that were reflected into a URL-like attribute."""

    return bool(
        non_surface_endpoint_reason(endpoint)
        or is_placeholder_surface_endpoint(endpoint)
    )


def _discovered_endpoint_is_request_echo(
    state: Any,
    raw: Mapping[str, Any],
) -> bool:
    """Recognize a URL child synthesized from the page's own request value."""

    endpoint = _canonical_target(raw.get("endpoint"))
    if not endpoint:
        return False
    parsed_endpoint = urlparse(endpoint)
    endpoint_path = unquote(parsed_endpoint.path or "/").rstrip("/")
    child = endpoint_path.rsplit("/", 1)[-1]
    parent_path = endpoint_path[: -(len(child) + 1)] or "/"
    if not child:
        return False
    wanted_refs = _evidence_aliases(
        raw.get("source_ref") or raw.get("evidence_refs")
    )
    if not wanted_refs:
        return False
    token_pattern = re.compile(
        rf"(?<![A-Za-z0-9]){re.escape(child)}(?![A-Za-z0-9])",
        re.IGNORECASE,
    )
    evidence_index = getattr(state, "evidence_index", {}) or {}
    if not isinstance(evidence_index, Mapping):
        return False
    for record in evidence_index.values():
        if not isinstance(record, Mapping):
            continue
        record_id = record.get("evidence_id")
        if not _evidence_aliases(record_id).intersection(wanted_refs):
            continue
        binding = record.get("target_binding")
        binding = binding if isinstance(binding, Mapping) else {}
        source_url = str(binding.get("url") or "").strip()
        if not source_url:
            continue
        parsed_source = urlparse(source_url)
        if unquote(parsed_source.path or "/").rstrip("/") != parent_path:
            continue
        values = [
            value
            for group in parse_qs(
                parsed_source.query,
                keep_blank_values=True,
            ).values()
            for value in group
        ]
        if any(token_pattern.search(unquote(value)) for value in values):
            return True
    return False


def _discovered_endpoint_duplicates_source_base(
    state: Any,
    raw: Mapping[str, Any],
) -> bool:
    """Reject a legacy relative-link join that repeats the source page root."""

    endpoint = _canonical_target(raw.get("endpoint"))
    if not endpoint:
        return False
    endpoint_path = unquote(urlparse(endpoint).path or "/").casefold().rstrip("/")
    wanted_refs = _evidence_aliases(
        raw.get("source_ref") or raw.get("evidence_refs")
    )
    if not wanted_refs:
        return False
    evidence_index = getattr(state, "evidence_index", {}) or {}
    if not isinstance(evidence_index, Mapping):
        return False
    for record in evidence_index.values():
        if not isinstance(record, Mapping):
            continue
        if not _evidence_aliases(record.get("evidence_id")).intersection(wanted_refs):
            continue
        binding = record.get("target_binding")
        binding = binding if isinstance(binding, Mapping) else {}
        source_url = str(binding.get("url") or "").strip()
        if not source_url:
            continue
        source_path = unquote(urlparse(source_url).path or "/").casefold().rstrip("/")
        source_parts = [part for part in source_path.split("/") if part]
        endpoint_parts = [part for part in endpoint_path.split("/") if part]
        if (
            len(endpoint_parts) >= 2
            and source_parts
            and endpoint_parts[0] == endpoint_parts[1] == source_parts[0]
        ):
            return True
        if not source_parts or not endpoint_path.startswith(f"{source_path}/"):
            continue
        suffix_parts = [
            part
            for part in endpoint_path[len(source_path) + 1 :].split("/")
            if part
        ]
        if suffix_parts and suffix_parts[0] == source_parts[0]:
            return True
    return False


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
    effect_kind: str = "custom"
    target: str = ""
    method: str = ""
    parameter: str = ""
    origin: str = "model"
    status: str = "proposed"
    evidence_shape: str = ""
    required_evidence_kinds: tuple[str, ...] = Field(default_factory=tuple)
    one_of_evidence_kinds: tuple[str, ...] = Field(default_factory=tuple)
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
    alias_verdict_ids: tuple[str, ...] = Field(default_factory=tuple)
    hypothesis_id: str = ""
    claim_id: str = ""
    claim_kind: str = ""
    proof_attempt_ids: tuple[str, ...] = Field(default_factory=tuple)
    claim_class: str = ""
    effect_kind: str = "custom"
    target: str = ""
    method: str = ""
    parameter: str = ""
    status: str = "pending"
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    reason: str = ""
    missing: tuple[str, ...] = Field(default_factory=tuple)
    decided_by: str = ""
    report_fields: dict[str, Any] = Field(default_factory=dict)


class Finding(DomainLedgerModel):
    finding_id: str
    hypothesis_id: str = ""
    verdict_id: str = ""
    # A canonical finding may intentionally collapse several accepted
    # verdicts that were retargeted to the same proved resource surface.
    # Preserve every accepted verdict id here so provenance is never lost
    # during resource normalization or presentation-level dedupe.
    merged_verdict_ids: tuple[str, ...] = Field(default_factory=tuple)
    claim_class: str = ""
    effect_kind: str = "custom"
    target: str = ""
    method: str = ""
    parameter: str = ""
    title: str = ""
    description: str = ""
    risk_level: str = ""
    cwe: str = ""
    cvss: str = ""
    impact: str = ""
    poc: str = ""
    repro: str = ""
    remediation: str = ""
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)


class CoverageDebt(DomainLedgerModel):
    debt_id: str
    kind: str
    target: str = ""
    surface_fact_id: str = ""
    hypothesis_id: str = ""
    mechanism_class: str = ""
    effect_kind: str = "custom"
    reason: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)


class CoverageDisposition(DomainLedgerModel):
    """A terminal, evidence-bound disposition of one coverage obligation."""

    disposition_id: str
    kind: str
    target: str = ""
    method: str = ""
    parameter: str = ""
    mechanism_class: str = ""
    effect_kind: str = "custom"
    status: str = ""
    basis: tuple[str, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    reason: str = ""
    turn_index: int = 0


class CanonicalDomainLedger(DomainLedgerModel):
    schema_version: str = DOMAIN_LEDGER_SCHEMA_VERSION
    engagement_id: str
    mission_id: str = ""
    host_run_id: str = ""
    scope_snapshot_id: str = ""
    revision: int = 0
    surface_facts: tuple[SurfaceFact, ...] = Field(default_factory=tuple)
    mechanism_hypotheses: tuple[MechanismHypothesis, ...] = Field(default_factory=tuple)
    mechanism_candidate_count: int = 0
    resolved_mechanism_candidate_count: int = 0
    proof_attempts: tuple[ProofAttempt, ...] = Field(default_factory=tuple)
    evidence: tuple[DomainEvidence, ...] = Field(default_factory=tuple)
    verdicts: tuple[EvidenceVerdict, ...] = Field(default_factory=tuple)
    findings: tuple[Finding, ...] = Field(default_factory=tuple)
    coverage_debt: tuple[CoverageDebt, ...] = Field(default_factory=tuple)
    coverage_dispositions: tuple[CoverageDisposition, ...] = Field(default_factory=tuple)

    def coverage_summary(self) -> dict[str, Any]:
        """One set of coverage readings shared by Host, API, report and UI."""

        debt_by_kind: dict[str, int] = {}
        for debt in self.coverage_debt:
            debt_by_kind[debt.kind] = debt_by_kind.get(debt.kind, 0) + 1
        disposition_by_kind: dict[str, int] = {}
        for disposition in self.coverage_dispositions:
            disposition_by_kind[disposition.kind] = (
                disposition_by_kind.get(disposition.kind, 0) + 1
            )
        input_keys = {
            (row.target.casefold(), row.method, row.location.casefold(), row.name.casefold())
            for row in self.surface_facts
            if row.kind == "input"
        }
        endpoint_keys = {
            (row.target.casefold(), row.method)
            for row in self.surface_facts
            if row.kind in {"endpoint", "candidate_surface"} and row.target
        }
        reviewed_endpoint_keys = {
            (row.target.casefold(), row.method)
            for row in self.surface_facts
            if row.kind in {"endpoint", "candidate_surface"}
            and row.target
            and row.review_status
            in {"tested", "not_applicable", "blocked", "out_of_scope", "duplicate"}
        }
        visited_endpoint_keys = {
            (row.target.casefold(), row.method)
            for row in self.surface_facts
            if row.kind in {"endpoint", "candidate_surface"}
            and row.target
            and row.review_status in {"visited", "tested"}
        }
        return {
            "surface_fact_count": len(self.surface_facts),
            "input_point_count": len(input_keys),
            "endpoint_discovered_count": len(endpoint_keys),
            "endpoint_visited_count": len(visited_endpoint_keys),
            "endpoint_surface_reviewed_count": len(reviewed_endpoint_keys),
            "endpoint_unvisited_count": max(0, len(endpoint_keys) - len(visited_endpoint_keys)),
            "mechanism_debt_count": debt_by_kind.get("mechanism", 0),
            "surface_review_debt_count": debt_by_kind.get("surface_review", 0),
            "input_review_debt_count": sum(
                1
                for row in self.coverage_debt
                if row.kind == "surface_review"
                and row.metadata.get("basis") == "unreviewed_input"
            ),
            "visited_endpoint_review_debt_count": sum(
                1
                for row in self.coverage_debt
                if row.kind == "surface_review"
                and row.metadata.get("basis") == "visited_without_terminal_review"
            ),
            "endpoint_visit_debt_count": debt_by_kind.get("endpoint_visit", 0),
            "proof_debt_count": debt_by_kind.get("proof", 0),
            "evidence_triage_debt_count": debt_by_kind.get(
                "evidence_triage", 0
            ),
            "mutation_debt_count": debt_by_kind.get("mutation", 0),
            "finding_contract_debt_count": debt_by_kind.get("finding_contract", 0),
            "target_unreachable_debt_count": debt_by_kind.get("target_unreachable", 0),
            "coverage_debt_by_kind": dict(sorted(debt_by_kind.items())),
            "coverage_disposition_count": len(self.coverage_dispositions),
            "coverage_disposition_by_kind": dict(
                sorted(disposition_by_kind.items())
            ),
        }

    def summary(self) -> dict[str, Any]:
        verdict_counts: dict[str, int] = {}
        hypothesis_effect_kind_counts: dict[str, int] = {}
        finding_effect_kind_counts: dict[str, int] = {}
        for verdict in self.verdicts:
            verdict_counts[verdict.status] = verdict_counts.get(verdict.status, 0) + 1
        for hypothesis in self.mechanism_hypotheses:
            kind = hypothesis.effect_kind or "custom"
            hypothesis_effect_kind_counts[kind] = (
                hypothesis_effect_kind_counts.get(kind, 0) + 1
            )
        for finding in self.findings:
            kind = finding.effect_kind or "custom"
            finding_effect_kind_counts[kind] = (
                finding_effect_kind_counts.get(kind, 0) + 1
            )
        coverage = self.coverage_summary()
        accepted_finding_verdicts = [
            verdict
            for verdict in self.verdicts
            if verdict.status == "accepted"
            and (
                verdict.claim_kind == "finding"
                or (not verdict.claim_kind and bool(verdict.report_fields))
            )
        ]
        accepted_finding_verdict_ids = {
            verdict_id
            for verdict in accepted_finding_verdicts
            for verdict_id in (
                verdict.alias_verdict_ids or (verdict.verdict_id,)
            )
        }
        finding_verdict_ids = {
            verdict_id
            for finding in self.findings
            for verdict_id in (finding.verdict_id, *finding.merged_verdict_ids)
            if verdict_id
        }
        return {
            "schema_version": self.schema_version,
            "revision": self.revision,
            "surface_fact_count": coverage["surface_fact_count"],
            "mechanism_hypothesis_count": len(self.mechanism_hypotheses),
            "mechanism_candidate_count": self.mechanism_candidate_count,
            "resolved_mechanism_candidate_count": (
                self.resolved_mechanism_candidate_count
            ),
            "proof_attempt_count": len(self.proof_attempts),
            "evidence_count": len(self.evidence),
            "verdict_count": len(self.verdicts),
            "finding_count": len(self.findings),
            "accepted_verdict_count": sum(
                1 for verdict in self.verdicts if verdict.status == "accepted"
            ),
            "accepted_finding_verdict_count": len(accepted_finding_verdicts),
            "accepted_verdict_without_finding_count": len(
                accepted_finding_verdict_ids - finding_verdict_ids
            ),
            "finding_without_accepted_verdict_count": sum(
                1
                for finding in self.findings
                if not (
                    {finding.verdict_id, *finding.merged_verdict_ids}
                    & accepted_finding_verdict_ids
                )
            ),
            "coverage_debt_count": len(self.coverage_debt),
            "coverage_disposition_count": len(self.coverage_dispositions),
            "verdict_status_counts": dict(sorted(verdict_counts.items())),
            "hypothesis_effect_kind_counts": dict(
                sorted(hypothesis_effect_kind_counts.items())
            ),
            "finding_effect_kind_counts": dict(
                sorted(finding_effect_kind_counts.items())
            ),
            "coverage_complete": not self.coverage_debt,
            **coverage,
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


def _merge_coverage_debts(rows: Iterable[CoverageDebt]) -> tuple[CoverageDebt, ...]:
    """Collapse equivalent observations without hiding distinct proof work.

    Evidence can arrive more than once for the same effect (for example, the
    same cookie issue extracted from adjacent tool envelopes). Those rows are
    one triage obligation, not several. The grouping key still includes the
    fact shape and suggested class: an XSS observation and a CSRF observation
    on one endpoint require different model judgements. Mechanism debt is
    already grouped by endpoint, method and class in its producer; preserving
    method here prevents a GET query and a POST body on the same route from
    being mistaken for one piece of work.
    """

    def mechanism_family(class_name: str) -> str:
        normalized = canonical_class_name(class_name)
        if normalized in {
            "xss",
            "xss_stored",
            "client_execution",
            "client_script_execution",
        }:
            return "client_script_execution"
        return normalized

    merged: dict[tuple[str, ...] | str, CoverageDebt] = {}
    for row in rows:
        target = _coverage_target(row.target).casefold()
        mechanism_class = canonical_class_name(row.mechanism_class)
        metadata = row.metadata if isinstance(row.metadata, Mapping) else {}
        if target and row.kind == "evidence_triage":
            fact_kinds = tuple(
                sorted(
                    {
                        str(item).strip().casefold()
                        for item in _strings(metadata.get("fact_kinds"))
                        if str(item).strip()
                    }
                )
            )
            suggested_classes = tuple(
                sorted(
                    {
                        canonical_class_name(item)
                        for item in _strings(
                            metadata.get("suggested_claim_classes")
                        )
                        if canonical_class_name(item)
                    }
                )
            )
            method = str(metadata.get("method") or "").strip().upper()
            parameter = str(metadata.get("parameter") or "").strip().casefold()
            resource_level = bool(suggested_classes) and all(
                is_resource_level_claim_class(item)
                for item in suggested_classes
            )
            surface_identity = (
                ("resource",)
                if resource_level
                else (method, parameter)
            )
            fact_identity = () if resource_level else fact_kinds
            key: tuple[str, ...] | str = (
                row.kind,
                target,
                *surface_identity,
                *suggested_classes,
                "facts=" + ",".join(fact_identity),
            )
        elif target and row.kind == "mechanism":
            methods = tuple(
                sorted(
                    {
                        str(unit.get("method") or "GET").strip().upper()
                        for unit in metadata.get("units") or ()
                        if isinstance(unit, Mapping)
                    }
                )
            )
            key = (
                row.kind,
                target,
                ",".join(methods),
                mechanism_family(mechanism_class),
            )
        elif target and row.kind == "proof" and mechanism_class:
            # The obligation ledger keeps every exact proposition and Judge
            # history. Coverage debt is the actionable target/class frontier, so
            # repeated revisions of the same unresolved mechanism collapse into
            # one debt instead of inflating the settlement count.
            key = (
                row.kind,
                target,
                mechanism_class,
                str(row.effect_kind or "").strip().lower(),
            )
        elif target and row.kind == "surface_review":
            unit = metadata.get("unit") if isinstance(metadata.get("unit"), Mapping) else {}
            method = str(
                metadata.get("method")
                or unit.get("method")
                or "GET"
            ).strip().upper()
            basis = str(metadata.get("basis") or "").strip().lower()
            # A surface review is a page/form judgement, not one model turn per
            # field. Keep the exact units in metadata while collapsing the live
            # debt by endpoint, method and review basis.
            if basis == "visited_without_surface_review":
                parsed = urlparse(row.target)
                origin = (
                    f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
                    if parsed.scheme and parsed.netloc
                    else target
                )
                # Successful discovery visits are reviewed as one origin-level
                # cohort. Every endpoint remains in metadata.units, so the debt
                # count is one actionable batch rather than one fake per URL.
                key = (row.kind, origin, basis, method)
            else:
                key = (row.kind, target, basis, method)
        else:
            key = row.debt_id
        existing = merged.get(key)
        if existing is None:
            copy = row.model_copy(deep=True)
            if row.kind == "mechanism" and mechanism_class:
                copy.metadata["mechanism_classes"] = [mechanism_class]
            if row.kind == "surface_review":
                units: list[dict[str, Any]] = []
                for candidate in (
                    copy.metadata.get("units"),
                    copy.metadata.get("unit"),
                ):
                    if isinstance(candidate, Mapping):
                        units.append(dict(candidate))
                    elif isinstance(candidate, (list, tuple)):
                        units.extend(
                            dict(item) for item in candidate if isinstance(item, Mapping)
                        )
                if units:
                    copy.metadata["units"] = list(
                        {
                            json.dumps(item, ensure_ascii=False, sort_keys=True, default=str): item
                            for item in units
                        }.values()
                    )
            merged[key] = copy
            continue
        row_opportunity_id = str(
            (row.metadata if isinstance(row.metadata, Mapping) else {}).get(
                "opportunity_id"
            )
            or ""
        ).strip()
        def unique_values(values: Iterable[Any]) -> list[Any]:
            result: list[Any] = []
            seen: set[str] = set()
            for item in values:
                identity = json.dumps(
                    item,
                    ensure_ascii=False,
                    sort_keys=True,
                    default=str,
                )
                if identity in seen:
                    continue
                seen.add(identity)
                result.append(item)
            return result

        metadata = dict(existing.metadata)
        if row.kind == "mechanism" and mechanism_class:
            metadata["mechanism_classes"] = list(
                dict.fromkeys(
                    [
                        *(
                            metadata.get("mechanism_classes")
                            if isinstance(metadata.get("mechanism_classes"), list)
                            else ()
                        ),
                        *(
                            existing.metadata.get("mechanism_classes")
                            if isinstance(existing.metadata.get("mechanism_classes"), list)
                            else ()
                        ),
                        mechanism_class,
                    ]
                )
            )
        for name, value in row.metadata.items():
            if isinstance(value, (list, tuple)):
                metadata[name] = unique_values(
                    [
                        *(metadata.get(name) or ()),
                        *value,
                    ]
                )
            elif isinstance(value, Mapping):
                metadata[name] = {
                    **dict(metadata.get(name) or {}),
                    **dict(value),
                }
            elif name not in metadata or metadata[name] in ("", None, [], {}):
                metadata[name] = value
        if row.kind == "surface_review":
            units: list[dict[str, Any]] = []
            for candidate in (
                metadata.get("units"),
                metadata.get("unit"),
                row.metadata.get("units"),
                row.metadata.get("unit"),
            ):
                if isinstance(candidate, Mapping):
                    units.append(dict(candidate))
                elif isinstance(candidate, (list, tuple)):
                    units.extend(
                        dict(item) for item in candidate if isinstance(item, Mapping)
                    )
            if units:
                metadata["units"] = list(
                    {
                        json.dumps(item, ensure_ascii=False, sort_keys=True, default=str): item
                        for item in units
                    }.values()
                )
            if str(metadata.get("basis") or "").strip().lower() == (
                "visited_without_surface_review"
            ):
                parsed = urlparse(row.target)
                if parsed.scheme and parsed.netloc:
                    existing.target = (
                        f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
                    )
        existing_opportunity_id = str(
            metadata.get("opportunity_id") or ""
        ).strip()
        if existing_opportunity_id or row_opportunity_id:
            metadata["opportunity_ids"] = list(
                dict.fromkeys(
                    [
                        *(
                            metadata.get("opportunity_ids")
                            if isinstance(metadata.get("opportunity_ids"), list)
                            else ()
                        ),
                        *(metadata.get("opportunity_ids") or ()),
                        existing_opportunity_id,
                        row_opportunity_id,
                    ]
                )
            )
        merged_ids = list(
            dict.fromkeys(
                [
                    *(
                        metadata.get("merged_debt_ids")
                        if isinstance(metadata.get("merged_debt_ids"), list)
                        else (existing.debt_id,)
                    ),
                    *(metadata.get("merged_debt_ids") or ()),
                    row.debt_id,
                ]
            )
        )
        metadata["merged_debt_ids"] = merged_ids
        merged[key] = existing.model_copy(
            update={
                "debt_id": _stable_id("debt", *key)
                if isinstance(key, tuple)
                else existing.debt_id,
                "surface_fact_id": existing.surface_fact_id or row.surface_fact_id,
                "hypothesis_id": existing.hypothesis_id or row.hypothesis_id,
                "effect_kind": existing.effect_kind
                if existing.effect_kind != "custom"
                else row.effect_kind,
                "metadata": metadata,
            },
            deep=True,
        )
    return tuple(sorted(merged.values(), key=lambda row: row.debt_id))


def _coverage_dispositions_for_state(
    state: Any,
    verdicts: Iterable[EvidenceVerdict],
) -> tuple[CoverageDisposition, ...]:
    """Project terminal coverage decisions without deleting debt history."""

    dispositions: dict[str, CoverageDisposition] = {}

    def add(
        kind: str,
        *parts: Any,
        target: Any = "",
        method: Any = "",
        parameter: Any = "",
        mechanism_class: Any = "",
        effect_kind: Any = "custom",
        status: str,
        basis: Any = (),
        evidence_refs: Any = (),
        reason: Any = "",
        turn_index: Any = 0,
    ) -> None:
        disposition_id = _stable_id("coverage-disposition", kind, *parts)
        dispositions[disposition_id] = CoverageDisposition(
            disposition_id=disposition_id,
            kind=kind,
            target=_canonical_target(target),
            method=str(method or "GET").strip().upper(),
            parameter=str(parameter or "").strip(),
            mechanism_class=canonical_class_name(mechanism_class),
            effect_kind=str(effect_kind or "custom").strip().lower(),
            status=str(status or "").strip().lower(),
            basis=_strings(basis),
            evidence_refs=_strings(evidence_refs),
            reason=str(reason or "").strip()[:600],
            turn_index=max(0, int(turn_index or 0)),
        )

    verdict_rows = tuple(verdicts)
    for verdict in verdict_rows:
        status = str(verdict.status or "").strip().lower()
        if status not in {"accepted", "refuted"}:
            continue
        add(
            "mechanism",
            verdict.claim_class,
            verdict.target,
            verdict.method,
            verdict.parameter,
            status=status,
            target=verdict.target,
            method=verdict.method,
            parameter=verdict.parameter,
            mechanism_class=verdict.claim_class,
            effect_kind=verdict.effect_kind,
            evidence_refs=verdict.evidence_refs,
            reason=verdict.reason,
            turn_index=getattr(state, "turn_index", 0),
        )

    for raw in getattr(state, "surface_review_records", ()) or ():
        if not isinstance(raw, Mapping):
            continue
        disposition = str(raw.get("disposition") or "").strip().lower()
        basis = _strings(raw.get("basis"))
        evidence_refs = _strings(raw.get("evidence_refs"))
        reason = str(raw.get("reason") or "").strip()
        if disposition not in {"tested", "not_applicable", "out_of_scope", "duplicate"}:
            continue
        if not reason or (disposition == "tested" and not evidence_refs):
            continue
        add(
            "surface_review",
            raw.get("endpoint"),
            raw.get("method") or "GET",
            raw.get("parameter") or raw.get("name"),
            disposition,
            target=raw.get("endpoint"),
            method=raw.get("method"),
            parameter=raw.get("parameter") or raw.get("name"),
            mechanism_class=raw.get("claim_class") or raw.get("class"),
            status=disposition,
            basis=(*basis, "model_surface_review"),
            evidence_refs=(*evidence_refs, *basis),
            reason=reason,
            turn_index=raw.get("turn_index") or 0,
        )

    for raw in getattr(state, "deferred_coverage_records", ()) or ():
        if not isinstance(raw, Mapping):
            continue
        debt_id = str(raw.get("debt_id") or "").strip()
        reason = str(raw.get("reason") or "").strip()
        basis = _strings(raw.get("basis"))
        evidence_refs = _strings(raw.get("evidence_refs"))
        if not debt_id or not reason or not basis or not evidence_refs:
            continue
        add(
            "explicit_deferral",
            debt_id,
            status="deferred",
            target=raw.get("target"),
            method=raw.get("method") or "GET",
            mechanism_class=raw.get("mechanism_class"),
            basis=(*basis, "platform_validated_explicit_deferral"),
            evidence_refs=evidence_refs,
            reason=(
                f"{reason} Unresolved effect: "
                f"{str(raw.get('unresolved_effect') or '').strip()} "
                f"Risk rationale: {str(raw.get('risk_rationale') or '').strip()}"
            ),
            turn_index=raw.get("turn_index") or 0,
        )

    for raw in getattr(state, "applicability_records", ()) or ():
        if not isinstance(raw, Mapping):
            continue
        reason = str(raw.get("reason") or "").strip()
        basis = _strings(raw.get("basis"))
        narrowed = {
            canonical_class_name(item)
            for item in _strings(raw.get("narrowed") or raw.get("narrowed_classes"))
            if canonical_class_name(item)
        }
        if not reason or not basis or not narrowed:
            continue
        endpoint = raw.get("endpoint") or raw.get("target")
        method = raw.get("method") or "GET"
        name = raw.get("name") or raw.get("parameter") or raw.get("param")
        for mechanism_class in sorted(narrowed):
            add(
                "input_review",
                endpoint,
                method,
                name,
                mechanism_class,
                target=endpoint,
                method=method,
                parameter=name,
                mechanism_class=mechanism_class,
                status="not_applicable",
                basis=(*basis, "model_applicability_narrowing"),
                evidence_refs=basis,
                reason=reason,
                turn_index=raw.get("turn_index") or 0,
            )

    for endpoint in getattr(state, "visited_endpoints", ()) or ():
        target = _coverage_target(endpoint)
        if not target:
            continue
        add(
            "endpoint_visit",
            target,
            "GET",
            target=target,
            method="GET",
            status="observed",
            basis=("successful_target_request",),
            reason="target request completed",
            turn_index=getattr(state, "turn_index", 0),
        )

    for raw in getattr(state, "durable_mutations", ()) or ():
        if not isinstance(raw, Mapping):
            continue
        if str(raw.get("cleanup_status") or "").strip().lower() != "verified":
            continue
        for endpoint in raw.get("endpoints") or ():
            add(
                "mutation",
                raw.get("mutation_id"),
                endpoint,
                target=endpoint,
                status="restored",
                basis=(str(raw.get("cleanup_basis") or "verified_cleanup"),),
                evidence_refs=raw.get("evidence_refs") or (),
                reason="durable mutation cleanup verified",
                turn_index=raw.get("turn_index") or 0,
            )

    terminal_refs = {
        ref
        for verdict in verdict_rows
        if str(verdict.status or "").strip().lower() in {"accepted", "refuted"}
        for ref in _evidence_aliases(verdict.evidence_refs)
    }
    for raw in getattr(state, "evidence_opportunities", ()) or ():
        if not isinstance(raw, Mapping):
            continue
        if not evidence_opportunity_is_model_linked(
            state,
            raw,
            used_evidence_refs=terminal_refs,
        ):
            continue
        add(
            "evidence_triage",
            raw.get("opportunity_id"),
            raw.get("target"),
            raw.get("method"),
            raw.get("parameter") or raw.get("param"),
            target=raw.get("target"),
            method=raw.get("method"),
            parameter=raw.get("parameter") or raw.get("param"),
            status="resolved",
            basis=("model_linked_terminal_decision",),
            evidence_refs=raw.get("evidence_refs") or (),
            reason="strong target evidence was consumed by a terminal model decision",
            turn_index=raw.get("turn_index") or 0,
        )

    return tuple(sorted(dispositions.values(), key=lambda row: row.disposition_id))


@lru_cache(maxsize=8192)
def _evidence_text_aliases(text: str) -> frozenset[str]:
    aliases: set[str] = set()
    for raw in _EVIDENCE_REFERENCE_PATTERN.findall(text):
        ref = str(raw).strip().strip(".,;()[]{}<>`'\"")
        if not ref:
            continue
        aliases.add(ref)
        if ":" in ref:
            suffix = ref.rsplit(":", 1)[-1].strip()
            if len(suffix) >= 8:
                aliases.add(suffix)
    aliases.update(str(item) for item in _EVIDENCE_SUFFIX_PATTERN.findall(text))
    return frozenset(aliases)


def _evidence_aliases(value: Any) -> set[str]:
    aliases: set[str] = set()
    for text in _strings(value):
        aliases.add(text)
        aliases.update(_evidence_text_aliases(text))
    return aliases


def _mapping_copy(value: Mapping[str, Any]) -> dict[str, Any]:
    return {
        str(key): item
        for key, item in value.items()
        if str(key).strip()
    }


def _has_report_value(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (list, tuple, set, Mapping)):
        return bool(value)
    return True


def _merge_report_fields(*values: Any) -> dict[str, Any]:
    """Merge model-authored retries without letting a blank erase a fact."""

    merged: dict[str, Any] = {}
    for value in values:
        if not isinstance(value, Mapping):
            continue
        for key, item in value.items():
            key_text = str(key)
            if _has_report_value(item) or key_text not in merged:
                merged[key_text] = (
                    _mapping_copy(item) if isinstance(item, Mapping) else item
                )
    return merged


def _canonical_target(value: Any) -> str:
    """Return the one endpoint identity used by every ledger projection.

    Query strings are request inputs, not endpoint identity.  Keeping
    ``/sqli/?id=1`` on a Judge verdict while the corresponding finding stored
    ``/sqli`` made one accepted result look simultaneously matched and
    unmatched depending on which reducer was reading it.
    """

    text = str(value or "").strip()
    if " -> " in text:
        text = text.split(" -> ", 1)[0].strip()
    parsed = urlparse(text)
    if parsed.scheme in {"http", "https"} and parsed.netloc:
        return (
            f"{parsed.scheme.casefold()}://{parsed.netloc.casefold()}"
            f"{parsed.path or '/'}"
        ).rstrip("/") or f"{parsed.scheme.casefold()}://{parsed.netloc.casefold()}/"
    return text.rstrip("/")


def _coverage_target(value: Any) -> str:
    """Stable endpoint identity used by coverage, not report display text."""

    return _canonical_target(value)


def _surface_key(target: Any, method: Any, location: Any, name: Any) -> tuple[str, str, str, str]:
    return (
        _coverage_target(target).lower(),
        str(method or "GET").strip().upper(),
        str(location or "").strip().lower(),
        str(name or "").strip().lower(),
    )


def _input_location(method: Any, location: Any) -> str:
    normalized_method = str(method or "GET").strip().upper()
    normalized_location = str(location or "").strip().lower().replace("-", "_")
    if ":" in normalized_location:
        normalized_location = normalized_location.split(":", 1)[0].strip()
    normalized_location = {
        "body": "body_form",
        "form": "body_form",
        "json": "body_json",
        "header": "headers",
        "url": "query",
        "path_param": "path",
    }.get(normalized_location, normalized_location)
    if normalized_method == "GET" and normalized_location == "body_form":
        return "query"
    return normalized_location


def _input_surface_key(row: Mapping[str, Any]) -> tuple[str, str, str, str]:
    method = str(row.get("method") or "GET").strip().upper()
    return _surface_key(
        row.get("endpoint"),
        method,
        _input_location(method, row.get("location")),
        row.get("name"),
    )


def _narrowing_is_settlement_blocked(record: Mapping[str, Any]) -> bool:
    """Whether a narrowing only means tools were frozen, not that proof ran."""

    text = " ".join(
        (
            *(_strings(record.get("basis"))),
            str(record.get("reason") or ""),
        )
    ).casefold()
    return any(
        marker in text
        for marker in (
            "settlement_tool_policy",
            "proof_budget_handoff_turn:",
            "frozen in settlement",
            "settlement forbids",
            "settlement probe freeze",
            "tools frozen",
            "browser proof tools are closed",
        )
    )


def _same_origin(left: Any, right: Any) -> bool:
    left_url = urlparse(str(left or ""))
    right_url = urlparse(str(right or ""))
    return bool(
        left_url.scheme
        and left_url.netloc
        and (left_url.scheme.casefold(), left_url.netloc.casefold())
        == (right_url.scheme.casefold(), right_url.netloc.casefold())
    )


_RESOURCE_LEVEL_FINDING_CLASSES = frozenset(
    {
        "info_disclosure",
        "security_misconfiguration",
        "default_credentials",
        "weak_session",
        "file_upload",
    }
)
_PROOF_RELATION_CLASSES = frozenset(
    {
        "auth",
        "brute_force",
        "default_credentials",
        "weak_session",
        "file_upload",
        "state_change",
        "info_disclosure",
        "content_discovery",
    }
)
_STATE_CHANGING_ACCEPTED_CLASSES = frozenset(
    {"csrf", "file_upload", "state_change"}
)
_RESOURCE_LEVEL_PARAMETER_ALIASES = frozenset(
    {"path", "file", "url", "endpoint", "route", "resource"}
)
_NON_CLAIM_COVERAGE_CLASSES = frozenset(
    {
        "authentication",
        "authentication_surface",
        "coverage",
        "endpoint",
        "info",
        "information_disclosure",
        "known_cve_candidates",
        "login_interface",
        "other",
        "surface_observation",
        "target_review",
        "technology",
        "technology_context",
        "unknown",
        "unclassified",
        "waf",
    }
)


def _accepted_class_resolves_mechanism(
    mechanism_class: str,
    accepted_class: str,
) -> bool:
    """Return whether an accepted verdict covers a sibling mechanism unit."""

    if (
        mechanism_class == "state_change"
        and accepted_class == "file_upload"
    ):
        return True
    if accepted_class in _STATE_CHANGING_ACCEPTED_CLASSES:
        return claim_classes_are_related(mechanism_class, accepted_class)
    return (
        mechanism_class in _PROOF_RELATION_CLASSES
        and claim_classes_are_related(mechanism_class, accepted_class)
    )


def _finding_parameter(claim_class: Any, parameter: Any) -> str:
    """Normalize synthetic path labels out of resource-level finding identity."""

    normalized_parameter = str(parameter or "").strip()
    if canonical_class_name(claim_class) in _RESOURCE_LEVEL_FINDING_CLASSES:
        # Resource-level classes identify the affected resource/finding, not the
        # arbitrary form field that happened to carry the observation. Otherwise
        # one weak cookie appears as default/include/phpsessid findings.
        return ""
    return subject_key(normalized_parameter)


def _resource_finding_subject(
    verdict: EvidenceVerdict,
    report_fields: Mapping[str, Any],
) -> tuple[str, str]:
    """Prefer the proved resource URL over the form that initiated the effect."""

    original_target = _coverage_target(verdict.target)
    original_method = str(verdict.method or "GET").strip().upper()
    if (
        _finding_parameter(verdict.claim_class, verdict.parameter)
        or not original_target
    ):
        return original_target, original_method
    text = "\n".join(
        str(report_fields.get(key) or "")
        for key in ("title", "description", "impact", "poc", "repro")
    )
    strong_text = "\n".join(
        str(report_fields.get(key) or "")
        for key in ("title", "poc", "repro")
    )
    title_text = str(report_fields.get("title") or "").casefold()
    description_text = str(report_fields.get("description") or "").casefold()
    lowered = text.casefold()
    strong_lowered = strong_text.casefold()
    original_path = unquote(urlparse(original_target).path).rstrip("/").casefold()
    if original_path and re.search(
        rf"(?<![A-Za-z0-9_.-]){re.escape(original_path)}(?:/)?(?![A-Za-z0-9_.-])",
        title_text,
    ):
        # The report title names the proved resource itself. Control requests
        # and comparative examples in the PoC/description must not replace it.
        return original_target, original_method
    original_filename = original_path.rsplit("/", 1)[-1]
    original_stem = original_filename.split(".", 1)[0]
    if (
        "." in original_filename
        and len(original_stem) >= 3
        and re.search(
            rf"(?<![A-Za-z0-9_./-]){re.escape(original_stem)}"
            r"(?![A-Za-z0-9_.-])",
            title_text,
        )
    ):
        # A title such as "Setup / Reset DB page..." identifies the proved
        # server-side resource even when it omits the ``.php`` suffix and the
        # PoC repeatedly names a different control endpoint.
        return original_target, original_method
    claim_class = canonical_class_name(verdict.claim_class)
    # A weak-session verdict is owned by the origin/session authority, not by
    # whichever page happened to demonstrate object access. Report prose often
    # names that demonstration page (for example, a reflected-XSS endpoint),
    # and using it as the finding subject silently retargets the cookie finding.
    # Keep the already-proved subject for authentication/session classes and
    # only use report-mentioned resources for concrete disclosed content.
    resource_level = claim_class in {
        "info_disclosure",
        "security_misconfiguration",
        "default_credentials",
    }
    if claim_class == "weak_session":
        return original_target, original_method
    if not resource_level and not any(
        marker in lowered
        for marker in (
            "directory listing",
            "autoindex",
            "index of /",
            "exposed config",
            "source disclosure",
        )
    ):
        return original_target, original_method
    original = urlparse(original_target)
    # Keep the proved subject in the comparison. The retarget is needed when
    # the verdict target is the form that initiated an effect, but it must not
    # replace an already-correct directory URL merely because report prose also
    # mentions its parent index.
    candidates: list[str] = [original_target]
    for raw in re.findall(r"https?://[^\s<>'\"`)\\\\}]+", text, re.IGNORECASE):
        candidate = _coverage_target(raw.rstrip(".,;:"))
        parsed = urlparse(candidate)
        if not parsed.scheme or not parsed.netloc:
            continue
        if (original.scheme.casefold(), original.netloc.casefold()) != (
            parsed.scheme.casefold(),
            parsed.netloc.casefold(),
        ):
            continue
        if candidate.casefold() != original_target.casefold():
            candidates.append(candidate)
    # A model-authored PoC often names the exact request path while the
    # submitted verdict target names the entry point that led to it.  Promote
    # explicit paths from title/PoC/repro into the subject comparison so the
    # canonical finding is bound to the resource that actually produced the
    # evidence, rather than whichever URL happened to be submitted first.
    for raw_path in re.findall(
        r"(?<![A-Za-z0-9._:/\\-])/[A-Za-z0-9._~!$&'()*+,;=:@%/\-]+",
        strong_text,
    ):
        path_text = raw_path.rstrip(".,;:")
        if not path_text:
            continue
        candidates.append(
            urlunsplit(
                (
                    original.scheme,
                    original.netloc,
                    path_text,
                    "",
                    "",
                )
            )
        )
    index_paths = {
        match.rstrip("/").casefold()
        for match in re.findall(
            r"Index of\s+(/[^\s<>'\".,;:]+)",
            text,
            re.IGNORECASE,
        )
    }
    if index_paths:
        original_path = unquote(original.path).rstrip("/").casefold()
        if original_path in index_paths:
            # A response can name sibling and child directories while proving
            # the exact directory the verdict already targets. Preserve that
            # proved subject; otherwise parent and child findings collapse into
            # the longest URL mentioned in the narrative.
            return original_target, original_method
        selected_path = sorted(index_paths, key=lambda path: (-len(path), path))[0]
        return (
            urlunsplit(
                (
                    original.scheme,
                    original.netloc,
                    selected_path,
                    "",
                    "",
                )
            ),
            "GET",
        )
    poc_text = str(report_fields.get("poc") or "")
    primary_poc_paths: list[str] = []
    poc_references = [
        *re.findall(r"https?://[^\s<>'\"`)\\\}]+", poc_text, re.IGNORECASE),
        *[
            match.group(1)
            for match in re.finditer(
                r"\b(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\s+(/[^\s<>'\"]+)",
                poc_text,
                re.IGNORECASE,
            )
        ],
    ]
    for raw_reference in poc_references:
        parsed_reference = urlparse(str(raw_reference).rstrip(".,;:"))
        reference_path = unquote(parsed_reference.path).rstrip("/").casefold()
        if reference_path:
            primary_poc_paths.append(reference_path)
    primary_poc_path = primary_poc_paths[0] if primary_poc_paths else ""
    scored: list[tuple[int, str]] = []
    def path_occurs_in(path: str, haystack: str) -> bool:
        if not path or not haystack:
            return False
        for match in re.finditer(
            rf"{re.escape(path)}(?![A-Za-z0-9_.-])",
            haystack,
        ):
            start = match.start()
            preceding = haystack[start - 1] if start else ""
            if not preceding or not re.match(r"[A-Za-z0-9._-]", preceding):
                return True
            prefix = haystack[max(0, start - 96) : start]
            if re.search(r"https?://[^/\s]+$", prefix):
                return True
        return False

    for candidate in dict.fromkeys(candidates):
        path = unquote(urlparse(candidate).path).rstrip("/").casefold()
        score = 0
        if path and path in index_paths:
            score += 10
        if path_occurs_in(path, lowered):
            score += 3
        if path_occurs_in(path, strong_lowered):
            score += 12
        if path_occurs_in(path, description_text):
            score += 10
        if path_occurs_in(path, title_text):
            score += 20
        if path and path == primary_poc_path:
            # POCs often begin with an authentication/bootstrap request before
            # the vulnerable resource. A first-request bonus must not outrank
            # the verdict target or the resource named in title/description.
            score += 8
        if candidate.casefold() == original_target.casefold():
            score += 2
        scored.append((score, candidate))
    if scored:
        score, selected = max(scored, key=lambda row: (row[0], len(row[1])))
        if score > 0:
            selected_path = unquote(urlparse(selected).path).rstrip("/")
            method_match = re.search(
                rf"\b(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\s+{re.escape(selected_path)}(?:\b|[/?#])",
                strong_text,
                re.IGNORECASE,
            )
            method = (
                method_match.group(1).upper()
                if method_match
                else "GET"
                if "directory listing" in lowered or "autoindex" in lowered
                else original_method
            )
            return selected, method
    return original_target, original_method


def is_resource_level_claim_class(value: Any) -> bool:
    """Whether a claim class is about the target resource, not one input."""

    return canonical_class_name(value) in _RESOURCE_LEVEL_FINDING_CLASSES


def _claim_class_report_cwe_mismatch(
    claim_class: Any,
    report_fields: Mapping[str, Any],
) -> str:
    """Return a fail-closed class mismatch when the report names another CWE."""

    normalized = canonical_class_name(claim_class)
    match = re.search(
        r"\bCWE[-_ ]?(\d+)\b",
        str(report_fields.get("cwe") or ""),
        flags=re.IGNORECASE,
    )
    if not normalized or not match:
        return ""
    cwe_class = canonical_class_name(f"cwe_{match.group(1)}")
    if not cwe_class or cwe_class == f"cwe_{match.group(1)}":
        return ""
    if claim_classes_are_related(normalized, cwe_class):
        return ""
    return f"claim_class_report_cwe_mismatch:{normalized}:{cwe_class}"


def _verdict_semantic_identity(
    verdict: EvidenceVerdict,
) -> tuple[str, str, str, str, str, str]:
    """Return the one subject identity represented by a Judge verdict.

    Hypothesis and claim ids are workflow identities.  They may legitimately
    change during retries, obligation repair and handoff.  They are not a
    second vulnerability identity.  Keeping a separate authoritative verdict
    for each hypothesis made one accepted effect appear as several verdicts and
    then disappear during finding aggregation.
    """

    claim_class = canonical_class_name(verdict.claim_class)
    target = _coverage_target(verdict.target).casefold()
    method = str(verdict.method or "GET").strip().upper()
    parameter = _finding_parameter(claim_class, verdict.parameter).casefold()
    claim_kind = str(verdict.claim_kind or "").strip().lower()
    if claim_kind == "finding" or (not claim_kind and bool(verdict.report_fields)):
        claim_shape = "finding"
    elif claim_kind:
        claim_shape = claim_kind
    else:
        claim_shape = "unclassified"
    # Unknown mechanisms remain open to extension.  Their effect distinguishes
    # genuinely different mechanisms that happen to share a model class name.
    effect_kind = (
        str(verdict.effect_kind or "custom").strip().lower()
        if claim_class in {"", "custom"}
        else ""
    )
    return (claim_class, target, method, parameter, claim_shape, effect_kind)


def evidence_opportunity_is_model_linked(
    state: Any,
    opportunity: Mapping[str, Any],
    *,
    used_evidence_refs: Iterable[Any] = (),
) -> bool:
    """Whether model-owned work has consumed a typed evidence opportunity."""

    refs = set(_strings(opportunity.get("evidence_refs")))
    used = {str(item) for item in used_evidence_refs if str(item)}
    if refs.intersection(used):
        return True

    target = _coverage_target(opportunity.get("target")).casefold()
    if not target:
        return False
    suggested = {
        canonical_class_name(item)
        for item in _strings(opportunity.get("suggested_claim_classes"))
        if canonical_class_name(item)
    }
    opportunity_ids = {
        str(item)
        for item in (
            _strings(opportunity.get("opportunity_ids"))
            or _strings(opportunity.get("opportunity_id"))
        )
        if str(item).strip()
    }
    obligation_rows = getattr(state, "obligations", {})
    rows = (
        *getattr(state, "hypotheses", ()),
        *(obligation_rows.values() if isinstance(obligation_rows, Mapping) else ()),
    )
    for raw in rows:
        if not isinstance(raw, Mapping):
            continue
        status = str(raw.get("status") or "").strip().lower()
        source_opportunity_id = str(
            raw.get("source_opportunity_id")
            or raw.get("opportunity_id")
            or ""
        ).strip()
        if (
            source_opportunity_id
            and source_opportunity_id in opportunity_ids
            and status in {"accepted", "closed"}
        ):
            # A claim authored directly from an opportunity carries an explicit
            # object-level link. This also resolves unknown mechanisms whose
            # model-authored class intentionally differs from the suggestion.
            # A refuted/inconclusive overclaim does not consume evidence whose
            # supported core can still produce a narrower revision.
            return True
        if status not in {"accepted", "closed"}:
            continue
        claim_class = canonical_class_name(
            raw.get("claim_class") or raw.get("class")
        )
        terminal_refs = _evidence_aliases(
            raw.get("evidence_refs") or raw.get("evidence_ref")
        )
        if (
            refs
            and terminal_refs.intersection(_evidence_aliases(refs))
            and (not suggested or claim_class in suggested)
            and (
                not is_resource_level_claim_class(claim_class)
                or _coverage_target(
                    _resource_finding_subject(
                        SimpleNamespace(
                            claim_class=claim_class,
                            target=raw.get("target"),
                            method=raw.get("method"),
                            parameter=raw.get("parameter") or raw.get("param"),
                        ),
                        raw.get("report_fields")
                        if isinstance(raw.get("report_fields"), Mapping)
                        else {},
                    )[0]
                ).casefold()
                == target
            )
        ):
            # One Judge-reviewed artifact may be observed under a broader route
            # than the exact request URL (for example, a state-workflow action
            # endpoint versus its readback subject). Exact evidence identity plus
            # candidate class is stronger than route-string equality.
            return True
        if _coverage_target(raw.get("target")).casefold() != target:
            continue
        row_parameter = str(
            raw.get("parameter") or raw.get("param") or ""
        ).strip().casefold()
        opportunity_parameter = str(
            opportunity.get("parameter") or opportunity.get("param") or ""
        ).strip().casefold()
        if (
            opportunity_parameter
            and row_parameter
            and opportunity_parameter != row_parameter
        ):
            continue
        if not suggested or (claim_class and claim_class in suggested):
            return True
    for review in getattr(state, "surface_review_records", ()):
        if not isinstance(review, Mapping):
            continue
        if str(review.get("disposition") or "").strip().lower() not in {
            "not_applicable",
            "out_of_scope",
            "duplicate",
        }:
            continue
        if not str(review.get("reason") or "").strip():
            continue
        if _coverage_target(review.get("endpoint")).casefold() != target:
            continue
        review_refs = set(
            _strings(review.get("evidence_refs") or review.get("basis"))
        )
        if not refs or review_refs.intersection(refs):
            return True
    opportunity_method = str(opportunity.get("method") or "GET").strip().upper()
    opportunity_parameter = str(
        opportunity.get("parameter") or opportunity.get("param") or ""
    ).strip().casefold()
    opportunity_aliases = {
        *refs,
        *(
            str(item).strip().casefold()
            for item in _strings(opportunity.get("fact_kinds"))
            if str(item).strip()
        ),
    }
    for record in getattr(state, "applicability_records", ()):
        if not isinstance(record, Mapping):
            continue
        # Applicability records are model judgements. Tool receipts and
        # platform-derived records must not consume an evidence opportunity on
        # behalf of the model.
        decided_by = str(record.get("decided_by") or "model").strip().lower()
        if decided_by not in {"model", "stage1_model"}:
            continue
        if _coverage_target(record.get("endpoint")).casefold() != target:
            continue
        record_method = str(record.get("method") or "GET").strip().upper()
        if record_method != opportunity_method:
            continue
        record_parameter = str(
            record.get("name")
            or record.get("parameter")
            or record.get("param")
            or ""
        ).strip().casefold()
        if record_parameter != opportunity_parameter:
            continue
        classes = {
            canonical_class_name(item)
            for item in _strings(record.get("classes") or record.get("class"))
            if canonical_class_name(item)
        }
        narrowed = {
            canonical_class_name(item)
            for item in _strings(
                record.get("narrowed") or record.get("narrowed_classes")
            )
            if canonical_class_name(item)
        }
        if not str(record.get("reason") or "").strip():
            continue
        if not classes and not narrowed:
            continue
        if suggested and not (classes | narrowed).intersection(suggested):
            continue
        record_refs = set(
            _strings(
                (
                    *(_strings(record.get("evidence_refs"))),
                    *(_strings(record.get("basis"))),
                )
            )
        )
        if record_refs.intersection(opportunity_aliases):
            return True
    return False


def canonical_evidence_opportunities(state: Any) -> list[dict[str, Any]]:
    """Return open evidence opportunities with one semantic triage identity.

    Tool-result IDs are provenance, not coverage units. Multiple observations
    of the same target, method, parameter and suggested mechanism must collapse
    into one work item with all evidence refs preserved.
    """

    active_evidence_refs: set[str] = set()
    obligations = getattr(state, "obligations", {})
    obligation_rows = obligations.values() if isinstance(obligations, Mapping) else ()
    for raw in (*getattr(state, "hypotheses", ()), *obligation_rows):
        if not isinstance(raw, Mapping):
            continue
        status = str(raw.get("status") or "").strip().lower()
        if status in {
            "rejected",
            "discarded",
            "invalid",
            "accepted",
            "refuted",
            "inconclusive",
            "not_attempted",
            "closed",
        }:
            continue
        # A live hypothesis may deliberately reinterpret one shared artifact as
        # a new mechanism. A terminal claim may not consume a different
        # mechanism merely because both observations point at the same bytes;
        # that check is performed by mechanism below.
        active_evidence_refs.update(
            item
            for item in _strings(raw.get("evidence_refs") or raw.get("basis"))
            if item
            not in {
                "model",
                "successful_target_observation",
                "successful_bounded_state_transaction",
                "successful_session_aware_form_login",
            }
        )

    merged: dict[tuple[str, ...] | str, dict[str, Any]] = {}
    for raw in getattr(state, "evidence_opportunities", ()) or ():
        if not isinstance(raw, Mapping):
            continue
        if evidence_opportunity_is_model_linked(
            state,
            raw,
            used_evidence_refs=active_evidence_refs,
        ):
            continue
        row = dict(raw)
        target = _coverage_target(row.get("target"))
        suggested = {
            canonical_class_name(item)
            for item in _strings(row.get("suggested_claim_classes"))
            if canonical_class_name(item)
        }
        if target and suggested and all(
            is_resource_level_claim_class(item) for item in suggested
        ):
            key: tuple[str, ...] | str = (
                "resource",
                target,
                *sorted(suggested),
            )
        elif target:
            key = (
                "surface",
                target,
                str(row.get("method") or "GET").strip().upper(),
                str(row.get("parameter") or row.get("param") or "").strip(),
            )
        else:
            key = str(row.get("opportunity_id") or id(row))

        existing = merged.get(key)
        if existing is None:
            merged[key] = row
            continue
        existing_refs = list(
            dict.fromkeys(
                (
                    *_strings(existing.get("evidence_refs")),
                    *_strings(row.get("evidence_refs")),
                )
            )
        )[:8]
        existing["evidence_refs"] = existing_refs
        existing["fact_kinds"] = sorted(
            {
                *_strings(existing.get("fact_kinds")),
                *_strings(row.get("fact_kinds")),
            }
        )
        existing_ref_kinds = (
            existing.get("evidence_ref_fact_kinds")
            if isinstance(existing.get("evidence_ref_fact_kinds"), Mapping)
            else {}
        )
        row_ref_kinds = (
            row.get("evidence_ref_fact_kinds")
            if isinstance(row.get("evidence_ref_fact_kinds"), Mapping)
            else {}
        )
        merged_ref_kinds: dict[str, list[str]] = {}
        for source in (existing_ref_kinds, row_ref_kinds):
            for reference, kinds in source.items():
                ref = str(reference or "").strip()
                if not ref:
                    continue
                merged_ref_kinds[ref] = sorted(
                    {
                        *merged_ref_kinds.get(ref, ()),
                        *(
                            str(kind).strip()
                            for kind in (kinds if isinstance(kinds, (list, tuple)) else ())
                            if str(kind).strip()
                        ),
                    }
                )
        if merged_ref_kinds:
            existing["evidence_ref_fact_kinds"] = merged_ref_kinds
        existing_atom_groups = (
            list(existing.get("evidence_atom_groups"))
            if isinstance(existing.get("evidence_atom_groups"), (list, tuple))
            else []
        )
        row_atom_groups = (
            list(row.get("evidence_atom_groups"))
            if isinstance(row.get("evidence_atom_groups"), (list, tuple))
            else []
        )
        merged_atom_groups = list(
            {
                json.dumps(group, ensure_ascii=False, sort_keys=True, default=str): group
                for group in [*existing_atom_groups, *row_atom_groups]
                if isinstance(group, Mapping)
                and _strings(group.get("evidence_refs"))
            }.values()
        )
        if merged_atom_groups:
            existing["evidence_atom_groups"] = merged_atom_groups
        existing["observations"] = list(
            dict.fromkeys(
                (
                    *_strings(existing.get("observations")),
                    *_strings(row.get("observations")),
                )
            )
        )[:4]
        existing["suggested_claim_classes"] = sorted(
            {
                canonical_class_name(item)
                for item in (
                    *_strings(existing.get("suggested_claim_classes")),
                    *_strings(row.get("suggested_claim_classes")),
                )
                if canonical_class_name(item)
            }
        )
        existing["opportunity_ids"] = sorted(
            {
                *(
                    existing.get("opportunity_ids")
                    if isinstance(existing.get("opportunity_ids"), list)
                    else (str(existing.get("opportunity_id") or ""),)
                ),
                *(row.get("opportunity_ids") or ()),
                str(row.get("opportunity_id") or ""),
            }
            - {""}
        )
        existing["turn_index"] = max(
            int(existing.get("turn_index") or 0),
            int(row.get("turn_index") or 0),
        )
        if suggested and all(
            is_resource_level_claim_class(item) for item in suggested
        ):
            existing["parameter"] = ""
    return list(merged.values())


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
            target=_coverage_target(target),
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

    target_endpoint = _canonical_target(getattr(state, "target", ""))
    visited_methods: dict[str, set[str]] = {}
    raw_visited_methods = getattr(state, "visited_endpoint_methods", {}) or {}
    if isinstance(raw_visited_methods, Mapping):
        for endpoint, methods in raw_visited_methods.items():
            canonical = _canonical_target(endpoint)
            if not canonical:
                continue
            values = methods if isinstance(methods, (list, tuple, set)) else (methods,)
            visited_methods.setdefault(canonical, set()).update(
                str(method or "GET").strip().upper() or "GET"
                for method in values
                if str(method or "").strip()
            )
    for endpoint in getattr(state, "visited_endpoints", ()) or ():
        canonical = _canonical_target(endpoint)
        if canonical and canonical not in visited_methods:
            # Compatibility for persisted state written before method-aware
            # request identities existed. New state records the exact method;
            # its URL-only compatibility projection must not fabricate a GET.
            visited_methods.setdefault(canonical, set()).add("GET")

    def visited(endpoint: Any, method: Any) -> bool:
        return (
            str(method or "GET").strip().upper() or "GET"
        ) in visited_methods.get(_canonical_target(endpoint), set())

    if target_endpoint:
        add_surface(
            kind="endpoint",
            target=target_endpoint,
            method="GET",
            review_status="visited" if visited(target_endpoint, "GET") else "discovered",
        )

    for raw in getattr(state, "input_points", ()) or ():
        if not isinstance(raw, Mapping):
            continue
        method = raw.get("method") or "GET"
        add_surface(
            kind="input",
            target=raw.get("endpoint"),
            method=method,
            location=_input_location(method, raw.get("location")),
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
        if _discovered_endpoint_is_request_echo(
            state, raw
        ) or _discovered_endpoint_duplicates_source_base(state, raw):
            continue
        add_surface(
            kind="endpoint",
            target=raw.get("endpoint"),
            method=raw.get("method") or "GET",
            review_status=(
                "visited"
                if visited(raw.get("endpoint"), raw.get("method") or "GET")
                else "discovered"
            ),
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
                target=raw.get("url") or raw.get("endpoint") or raw.get("target"),
                method=raw.get("method") or "GET",
                location=raw.get("location") or raw.get("channel_type") or "",
                name=raw.get("parameter") or raw.get("param") or raw.get("name") or "",
                review_status=(
                    "visited"
                    if visited(
                        raw.get("url") or raw.get("endpoint") or raw.get("target"),
                        raw.get("method") or "GET",
                    )
                    else "candidate"
                ),
                evidence_refs=raw.get("evidence_refs") or raw.get("evidence_ref"),
                metadata={
                    "class": raw.get("category") or raw.get("claim_class"),
                    "channel_type": raw.get("channel_type"),
                },
            )
    for endpoint, methods in visited_methods.items():
        for method in sorted(methods):
            add_surface(
                kind="endpoint",
                target=endpoint,
                method=method,
                review_status="visited",
            )
    review_known_evidence = _evidence_aliases(
        tuple(getattr(state, "evidence_refs", ()) or ())
    )
    terminal_surface_review_keys: set[tuple[str, str]] = set()
    for raw in getattr(state, "surface_review_records", ()) or ():
        if not isinstance(raw, Mapping):
            continue
        disposition = str(raw.get("disposition") or "").strip().lower()
        if disposition not in {
            "tested",
            "not_applicable",
            "blocked",
            "out_of_scope",
            "duplicate",
        }:
            continue
        add_surface(
            kind="endpoint",
            target=raw.get("endpoint"),
            method=raw.get("method") or "GET",
            review_status=disposition,
            evidence_refs=raw.get("evidence_refs") or raw.get("basis"),
            metadata={
                "review_reason": raw.get("reason"),
                "review_decider": raw.get("decided_by"),
            },
        )

    hypotheses: list[MechanismHypothesis] = []
    for raw in getattr(state, "hypotheses", ()) or ():
        if not isinstance(raw, Mapping):
            continue
        hypothesis_id = str(raw.get("id") or raw.get("hypothesis_id") or "").strip()
        claim = str(raw.get("claim") or "").strip()
        if not hypothesis_id or not claim:
            continue
        method = raw.get("method") or "GET"
        key = _surface_key(
            raw.get("target"),
            method,
            _input_location(method, raw.get("location")),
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
                effect_kind=effect_kind_for_claim(raw),
                target=_canonical_target(raw.get("target")),
                method=str(raw.get("method") or "GET").upper(),
                parameter=str(raw.get("parameter") or raw.get("param") or ""),
                origin=str(raw.get("source_kind") or raw.get("origin") or "model"),
                status=str(raw.get("status") or "proposed").lower(),
                evidence_shape=str(raw.get("evidence_shape") or ""),
                required_evidence_kinds=_strings(
                    raw.get("required_evidence_kinds")
                ),
                one_of_evidence_kinds=_strings(
                    raw.get("one_of_evidence_kinds")
                ),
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
        if status in OBLIGATION_TERMINAL_STATUSES:
            report_fields = raw.get("report_fields")
            verdicts_by_obligation[obligation_id] = EvidenceVerdict(
                verdict_id=_stable_id("verdict", obligation_id),
                hypothesis_id=hypothesis_id,
                claim_id=str(raw.get("claim_id") or "").strip(),
                claim_kind=str(raw.get("claim_kind") or raw.get("kind") or "").strip().lower(),
                proof_attempt_ids=(_stable_id("proof", obligation_id),),
                claim_class=canonical_class_name(
                    raw.get("claim_class") or raw.get("class")
                ),
                effect_kind=effect_kind_for_claim(raw),
                target=_canonical_target(raw.get("target")),
                method=str(raw.get("method") or "GET").upper(),
                parameter=str(
                    raw.get("parameter") or raw.get("param") or ""
                ).strip(),
                status=status,
                evidence_refs=evidence_refs,
                reason=str(raw.get("reason") or ""),
                missing=_strings(raw.get("missing")),
                decided_by=str(raw.get("decided_by") or ""),
                report_fields=(
                    _mapping_copy(report_fields)
                    if isinstance(report_fields, Mapping)
                    else {}
                ),
            )

    for raw in getattr(state, "judge_feedback", ()) or ():
        if not isinstance(raw, Mapping):
            continue
        obligation_id = str(raw.get("obligation_id") or raw.get("claim_id") or "").strip()
        if not obligation_id:
            continue
        status = str(raw.get("status") or raw.get("verdict") or "").strip().lower()
        if not status:
            continue
        report_fields = raw.get("report_fields")
        existing = verdicts_by_obligation.get(obligation_id)
        if existing is not None:
            verdicts_by_obligation[obligation_id] = existing.model_copy(
                update={
                    "claim_id": existing.claim_id or str(raw.get("claim_id") or "").strip(),
                    "claim_kind": existing.claim_kind
                    or str(raw.get("claim_kind") or raw.get("kind") or "").strip().lower(),
                    "effect_kind": (
                        existing.effect_kind
                        if existing.effect_kind != "custom"
                        else effect_kind_for_claim(raw)
                    ),
                    "evidence_refs": tuple(
                        dict.fromkeys(
                            (*existing.evidence_refs, *_strings(raw.get("evidence_refs") or raw.get("evidence_ref")))
                        )
                    ),
                    "report_fields": {
                        **_merge_report_fields(
                            existing.report_fields,
                            report_fields,
                        )
                    },
                }
            )
            continue
        verdicts_by_obligation[obligation_id] = EvidenceVerdict(
            verdict_id=_stable_id("verdict", obligation_id),
            hypothesis_id=str(raw.get("hypothesis_id") or ""),
            claim_id=str(raw.get("claim_id") or "").strip(),
            claim_kind=str(raw.get("claim_kind") or raw.get("kind") or "").strip().lower(),
            claim_class=canonical_class_name(raw.get("class") or raw.get("claim_class")),
            effect_kind=effect_kind_for_claim(raw),
            target=_canonical_target(raw.get("target")),
            method=str(raw.get("method") or "GET").upper(),
            parameter=str(
                raw.get("parameter") or raw.get("param") or ""
            ).strip(),
            status=status,
            evidence_refs=_strings(raw.get("evidence_refs") or raw.get("evidence_ref")),
            reason=str(raw.get("reason") or ""),
            missing=_strings(raw.get("missing")),
            decided_by="evidence_judge",
            report_fields=(
                _mapping_copy(report_fields)
                if isinstance(report_fields, Mapping)
                else {}
            ),
        )

    canonical_verdicts: dict[str, EvidenceVerdict] = {}
    hypotheses_by_id = {row.hypothesis_id: row for row in hypotheses}
    status_priority = {
        "accepted": 5,
        "refuted": 4,
        "inconclusive": 3,
        "not_attempted": 2,
        "closed": 1,
    }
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
                    "method": verdict.method or hypothesis.method,
                    "parameter": verdict.parameter or hypothesis.parameter,
                }
            )
        prior = canonical_verdicts.get(identity)
        if prior is not None:
            winner, loser = (
                (prior, verdict)
                if status_priority.get(prior.status, 0)
                >= status_priority.get(verdict.status, 0)
                else (verdict, prior)
            )
            verdict = winner.model_copy(
                update={
                    "claim_class": winner.claim_class or loser.claim_class,
                    "target": winner.target or loser.target,
                    "method": winner.method or loser.method,
                    "parameter": winner.parameter or loser.parameter,
                    "claim_id": winner.claim_id or loser.claim_id,
                    "claim_kind": winner.claim_kind or loser.claim_kind,
                    "proof_attempt_ids": tuple(
                        dict.fromkeys(
                            (*winner.proof_attempt_ids, *loser.proof_attempt_ids)
                        )
                    ),
                    "evidence_refs": tuple(
                        dict.fromkeys(
                            (*winner.evidence_refs, *loser.evidence_refs)
                        )
                    ),
                    "report_fields": {
                        **_merge_report_fields(
                            loser.report_fields,
                            winner.report_fields,
                        )
                    },
                }
            )
        canonical_verdicts[identity] = verdict

    # A terminal Judge verdict owns the security truth, while the executed
    # input fact owns the request subject.  Models frequently omit method or
    # parameter when the evidence itself contains an unambiguous upload/query
    # form.  Recover that subject from the canonical semantic surface instead of
    # leaving a confirmed finding beside an open sibling input obligation.
    semantic_subjects: dict[
        tuple[str, str],
        list[dict[str, Any]],
    ] = {}
    for hint in infer_mechanism_requirements(
        getattr(state, "input_points", ()) or ()
    ):
        unit = hint.get("unit") if isinstance(hint.get("unit"), Mapping) else {}
        class_name = canonical_class_name(hint.get("class"))
        target = _coverage_target(unit.get("endpoint")).casefold()
        method = str(unit.get("method") or "GET").strip().upper()
        parameter = str(unit.get("name") or "").strip()
        if class_name and target and parameter:
            semantic_subjects.setdefault((class_name, target), []).append(
                {
                    "method": method,
                    "parameter": parameter,
                }
            )

    bound_verdicts: dict[str, EvidenceVerdict] = {}
    for identity, verdict in canonical_verdicts.items():
        candidates = semantic_subjects.get(
            (
                verdict.claim_class,
                _coverage_target(verdict.target).casefold(),
            ),
            [],
        )
        subjects = {
            (row["method"], row["parameter"])
            for row in candidates
            if row.get("method") and row.get("parameter")
        }
        inferred = next(iter(subjects)) if len(subjects) == 1 else ("", "")
        inferred_method, inferred_parameter = inferred
        update: dict[str, Any] = {}
        if inferred_parameter and (
            not verdict.parameter
            or verdict.parameter.casefold() == inferred_parameter.casefold()
        ):
            update["parameter"] = inferred_parameter
        if inferred_method and (
            not verdict.parameter
            or verdict.parameter.casefold() == inferred_parameter.casefold()
        ):
            update["method"] = inferred_method
        bound_verdicts[identity] = (
            verdict.model_copy(update=update) if update else verdict
        )
    # Workflow identity is not vulnerability identity.  A repaired or retried
    # hypothesis can produce another accepted verdict for exactly the same
    # class and request subject.  Collapse that at the canonical ledger, before
    # findings and report metrics are projected, so one effect cannot appear as
    # two authoritative verdicts and then be silently removed during reporting.
    semantic_verdicts: dict[
        tuple[str, str, str, str, str, str],
        EvidenceVerdict,
    ] = {}
    semantic_verdict_aliases: dict[tuple[str, str, str, str, str, str], list[str]] = {}
    for verdict in bound_verdicts.values():
        semantic_identity = _verdict_semantic_identity(verdict)
        if not semantic_identity[0] and semantic_identity[5] == "custom":
            # An entirely unclassified custom judgment has no safe semantic
            # key.  Preserve it under workflow identity rather than merging two
            # genuinely different unknown mechanisms.
            semantic_identity = (
                "",
                "",
                "",
                "",
                f"workflow:{verdict.verdict_id}",
                "",
            )
        semantic_verdict_aliases.setdefault(semantic_identity, []).append(
            verdict.verdict_id
        )
        prior = semantic_verdicts.get(semantic_identity)
        if prior is None:
            semantic_verdicts[semantic_identity] = verdict
            continue
        winner, loser = (
            (prior, verdict)
            if status_priority.get(prior.status, 0)
            >= status_priority.get(verdict.status, 0)
            else (verdict, prior)
        )
        semantic_verdicts[semantic_identity] = winner.model_copy(
            update={
                "claim_class": winner.claim_class or loser.claim_class,
                "effect_kind": (
                    winner.effect_kind
                    if winner.effect_kind != "custom"
                    else loser.effect_kind
                ),
                "target": winner.target or loser.target,
                "method": winner.method or loser.method,
                "parameter": winner.parameter or loser.parameter,
                "claim_kind": winner.claim_kind or loser.claim_kind,
                "proof_attempt_ids": tuple(
                    dict.fromkeys(
                        (*winner.proof_attempt_ids, *loser.proof_attempt_ids)
                    )
                ),
                "evidence_refs": tuple(
                    dict.fromkeys((*winner.evidence_refs, *loser.evidence_refs))
                ),
                # ``missing`` explains the terminal decision attached to a
                # particular claim revision. It is not additive evidence
                # provenance. Merging a lost broad revision's missing scope
                # into a later accepted narrow revision produced the impossible
                # state ``status=accepted, missing=[...]`` and promoted an
                # incomplete verdict into a finding (R143 path traversal).
                "missing": tuple(winner.missing),
                "report_fields": {
                    **_merge_report_fields(
                        loser.report_fields,
                        winner.report_fields,
                    )
                },
            }
        )
    verdict_alias_ids = {
        _stable_id("verdict", "semantic", *identity): tuple(
            dict.fromkeys(semantic_verdict_aliases.get(identity, ()))
        )
        for identity in semantic_verdicts
    }
    canonical_verdicts = {
        _stable_id("verdict", "semantic", *identity): verdict.model_copy(
            update={
                "verdict_id": _stable_id("verdict", "semantic", *identity),
                "alias_verdict_ids": verdict_alias_ids.get(
                    _stable_id("verdict", "semantic", *identity), ()
                ),
            }
        )
        for identity, verdict in semantic_verdicts.items()
    }
    # Judge status is the terminal security decision. Historical and current
    # Judge responses use ``missing`` for two different things: blocking gaps
    # and limitations/not-proven extensions that must be removed from report
    # scope. Once the winning revision is accepted, the projection layer may
    # not silently convert it back to needs_evidence: doing so discarded seven
    # valid R124 capabilities because their accepted reports explicitly
    # narrowed impact while retaining an itemized limitation list. Blocking
    # gaps are enforced before acceptance by the Judge-update path; the ledger
    # preserves the accepted decision and its evidence provenance here.

    report_fields_by_hypothesis: dict[str, dict[str, Any]] = {}
    for raw in obligations.values():
        if not isinstance(raw, Mapping):
            continue
        hypothesis_id = str(
            raw.get("source_hypothesis_id")
            or raw.get("hypothesis_id")
            or ""
        ).strip()
        report_fields = raw.get("report_fields")
        if hypothesis_id and isinstance(report_fields, Mapping):
            report_fields_by_hypothesis[hypothesis_id] = _merge_report_fields(
                report_fields_by_hypothesis.get(hypothesis_id, {}),
                report_fields,
            )

    finding_contract_debts: list[CoverageDebt] = []
    for verdict in canonical_verdicts.values():
        if (
            verdict.status == "accepted"
            and verdict.claim_class
            and not verdict.evidence_refs
            and (
                verdict.claim_kind == "finding"
                or (not verdict.claim_kind and bool(verdict.report_fields))
            )
        ):
            finding_contract_debts.append(
                CoverageDebt(
                    debt_id=_stable_id("debt", "finding_contract", verdict.verdict_id),
                    kind="finding_contract",
                    target=verdict.target,
                    hypothesis_id=verdict.hypothesis_id,
                    mechanism_class=verdict.claim_class,
                    reason="accepted verdict has no target-bound evidence reference",
                )
            )
    finding_candidates: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for identity, verdict in canonical_verdicts.items():
        if (
            verdict.status != "accepted"
            or not verdict.claim_class
            or not verdict.evidence_refs
            or not (
                verdict.claim_kind == "finding"
                or (not verdict.claim_kind and bool(verdict.report_fields))
            )
        ):
            continue
        report_fields = {
            **report_fields_by_hypothesis.get(verdict.hypothesis_id, {}),
            **verdict.report_fields,
        }
        class_mismatch = _claim_class_report_cwe_mismatch(
            verdict.claim_class,
            report_fields,
        )
        if class_mismatch:
            finding_contract_debts.append(
                CoverageDebt(
                    debt_id=_stable_id("debt", class_mismatch, verdict.verdict_id),
                    kind="finding_contract",
                    target=verdict.target,
                    hypothesis_id=verdict.hypothesis_id,
                    mechanism_class=verdict.claim_class,
                    reason=class_mismatch,
                    metadata={"evidence_refs": list(verdict.evidence_refs)},
                )
            )
            continue
        finding_target, finding_method = _resource_finding_subject(
            verdict,
            report_fields,
        )
        finding_parameter = _finding_parameter(
            verdict.claim_class,
            verdict.parameter,
        )
        target_key = _coverage_target(finding_target).casefold()
        finding_identity = (
            verdict.claim_class,
            target_key,
            finding_parameter.casefold(),
        )
        if not report_fields:
            finding_contract_debts.append(
                CoverageDebt(
                    debt_id=_stable_id("debt", "finding_contract", *finding_identity),
                    kind="finding_contract",
                    target=finding_target,
                    hypothesis_id=verdict.hypothesis_id,
                    mechanism_class=verdict.claim_class,
                    reason="accepted verdict has no model-authored report_fields",
                )
            )
            continue
        finding_candidates.setdefault(
            (verdict.claim_class, target_key),
            [],
        ).append(
            {
                "finding_identity": finding_identity,
                "verdict": verdict,
                "merged_verdict_ids": verdict_alias_ids.get(verdict.verdict_id, ()),
                "target": finding_target,
                "method": finding_method,
                "parameter": (
                    str(verdict.parameter or "")
                    if verdict.claim_class == "file_upload"
                    else finding_parameter
                ),
                "report_fields": report_fields,
            }
        )

    findings: list[Finding] = []
    for candidates in finding_candidates.values():
        # A persisted hypothesis can omit its parameter while an equivalent
        # claim names it. Treat the empty parameter as an implicit identity for
        # the same class+target: prefer explicit parameterised findings, but
        # keep genuinely distinct explicit parameters as separate findings.
        explicit: dict[str, list[dict[str, Any]]] = {}
        implicit: list[dict[str, Any]] = []
        for candidate in candidates:
            parameter = str(candidate["parameter"] or "")
            if parameter:
                explicit.setdefault(parameter.casefold(), []).append(candidate)
            else:
                implicit.append(candidate)
        selected_groups: list[list[dict[str, Any]]] = []
        if explicit:
            selected_groups = [explicit[key] for key in sorted(explicit)]
            if implicit:
                # A resource-level verdict without a parameter is the same
                # proved surface as the explicit parameterised verdict. Keep
                # it as alias provenance on the deterministic first group
                # instead of silently dropping it during finding projection.
                selected_groups[0].extend(implicit)
        elif implicit:
            selected_groups = [implicit]
        for group in selected_groups:
            candidate = group[0]
            verdict = candidate["verdict"]
            report_fields = candidate["report_fields"]
            merged_verdict_ids: list[str] = []
            for item in group:
                aliases = item.get("merged_verdict_ids") or ()
                # The canonical verdict is the Judge authority and must remain
                # bound even when historical aliases exist. Emitting only the
                # aliases made finish preflight report an accepted verdict as
                # having no finding, while the aliases themselves were linked.
                item_verdict_id = str(item["verdict"].verdict_id)
                if item_verdict_id != str(verdict.verdict_id):
                    merged_verdict_ids.append(item_verdict_id)
                merged_verdict_ids.extend(
                    str(value) for value in aliases if str(value)
                )
            merged_verdict_ids = list(dict.fromkeys(merged_verdict_ids))
            findings.append(
                Finding(
                    finding_id=_stable_id("finding", *candidate["finding_identity"]),
                    hypothesis_id=verdict.hypothesis_id,
                    verdict_id=verdict.verdict_id,
                    merged_verdict_ids=merged_verdict_ids,
                    claim_class=verdict.claim_class,
                    effect_kind=verdict.effect_kind,
                    target=candidate["target"],
                    method=candidate["method"],
                    parameter=candidate["parameter"],
                    title=str(report_fields.get("title") or ""),
                    description=str(report_fields.get("description") or ""),
                    risk_level=str(report_fields.get("risk_level") or ""),
                    cwe=str(report_fields.get("cwe") or ""),
                    cvss=str(report_fields.get("cvss") or ""),
                    impact=str(report_fields.get("impact") or ""),
                    poc=str(report_fields.get("poc") or ""),
                    repro=str(report_fields.get("repro") or ""),
                    remediation=str(report_fields.get("remediation") or ""),
                    evidence_refs=verdict.evidence_refs,
                )
            )
    terminal_mechanisms = {
        (
            _coverage_target(verdict.target).casefold(),
            verdict.claim_class,
            verdict.parameter.casefold(),
        )
        for verdict in canonical_verdicts.values()
        if verdict.claim_class
        and verdict.status
        in {"accepted", "refuted", "closed"}
    }
    terminal_statuses = {
        "accepted",
        "refuted",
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
    for row in terminal_rows:
        claim_class = canonical_class_name(
            row.get("claim_class") or row.get("class") or row.get("category")
        )
        if claim_class:
            terminal_mechanisms.add(
                (
                    _coverage_target(row.get("target")).casefold(),
                    claim_class,
                    str(row.get("parameter") or row.get("param") or "").casefold(),
                )
            )
    terminal_input_keys: set[tuple[str, str, str, str]] = set()
    terminal_endpoints: set[tuple[str, str]] = set()
    input_keys = {
        _input_surface_key(row)
        for row in getattr(state, "input_points", ()) or ()
        if isinstance(row, Mapping)
    }
    # Canonical verdicts may have had an omitted/wrong request subject filled
    # from the one unambiguous semantic input.  The raw obligation retains the
    # pre-Judge text, so it cannot be the only source used to close surface
    # review debt: doing that left the finding corrected to POST /upload while
    # the POST input still appeared unreviewed.
    for verdict in canonical_verdicts.values():
        if str(verdict.status or "").strip().lower() not in terminal_statuses:
            continue
        target = _coverage_target(verdict.target).casefold()
        claim_class = canonical_class_name(verdict.claim_class)
        parameter = str(verdict.parameter or "").strip().casefold()
        method = str(verdict.method or "GET").strip().upper()
        if claim_class:
            terminal_mechanisms.add((target, claim_class, parameter))
        if not target:
            continue
        terminal_endpoints.add((target, method))
        if not parameter:
            # Resource-level findings (for example exposure of a config or
            # diagnostic page) have no input parameter. The terminal verdict
            # still reviewed the endpoint surface; it simply cannot close an
            # input-unit review, which remains keyed by parameter below.
            continue
        matching_inputs = {
            key
            for key in input_keys
            if key[0].casefold() == target
            and key[1] == method
            and key[3] == parameter
        }
        # A verdict without a location can identify one observed subject.  If
        # two transports use the same method/name, leave both unreviewed rather
        # than silently closing the one the finding did not identify.
        if len(matching_inputs) == 1:
            terminal_input_keys.update(matching_inputs)
    canonical_terminal_hypothesis_ids = {
        verdict.hypothesis_id
        for verdict in canonical_verdicts.values()
        if str(verdict.status or "").strip().lower() in terminal_statuses
        and verdict.hypothesis_id
    }
    for row in terminal_rows:
        row_hypothesis_id = str(
            row.get("source_hypothesis_id")
            or row.get("hypothesis_id")
            or row.get("id")
            or ""
        ).strip()
        # A canonical verdict owns both the corrected subject and the terminal
        # decision. Replaying the pre-correction obligation here previously
        # marked both GET and POST inputs reviewed when only POST was proven.
        if row_hypothesis_id and row_hypothesis_id in canonical_terminal_hypothesis_ids:
            continue
        target = _coverage_target(row.get("target")).casefold()
        raw_method = str(row.get("method") or "").strip().upper()
        method = raw_method or "GET"
        location = _input_location(method, row.get("location"))
        name = str(row.get("parameter") or row.get("param") or "").strip().casefold()
        if target:
            terminal_endpoints.add((target, method))
        if not target or not name:
            continue
        for key in input_keys:
            if (
                key[0].casefold() == target
                and key[1] == method
                and key[3] == name
                and (not location or key[2] == location)
            ):
                terminal_input_keys.add(key)

    coverage_debt: list[CoverageDebt] = []
    applicability_by_key: dict[tuple[str, str, str, str], Mapping[str, Any]] = {}
    reviewed_input_keys = set(terminal_input_keys)
    reviewed_endpoint_keys = set(terminal_endpoints)
    cleaned_mutation_endpoints = {
        _coverage_target(endpoint).casefold()
        for raw in getattr(state, "durable_mutations", ()) or ()
        if isinstance(raw, Mapping)
        and str(raw.get("cleanup_status") or "").lower() == "verified"
        for endpoint in (raw.get("endpoints") or ())
        if _coverage_target(endpoint)
    }
    root_endpoint = _coverage_target(state.target)
    not_found_targets = {
        _coverage_target(row.get("target")).casefold()
        for row in getattr(state, "evidence_facts", ()) or ()
        if isinstance(row, Mapping)
        and str(row.get("kind") or "").strip().lower() == "http_response"
        and str(row.get("summary") or "").strip().upper().startswith("HTTP 404")
        and _coverage_target(row.get("target"))
    }
    for raw in getattr(state, "surface_review_records", ()) or ():
        if not isinstance(raw, Mapping):
            continue
        disposition = str(raw.get("disposition") or "").strip().lower()
        if disposition not in {
            "tested",
            "not_applicable",
            "out_of_scope",
            "duplicate",
        }:
            continue
        endpoint = _coverage_target(raw.get("endpoint")).casefold()
        method = str(raw.get("method") or "GET").strip().upper()
        review_basis = (
            *_strings(raw.get("basis")),
            *_strings(raw.get("evidence_refs")),
        )
        if endpoint and (str(raw.get("basis") or "").strip() or raw.get("evidence_refs")):
            reviewed_endpoint_keys.add((endpoint, method))
            if _evidence_aliases(review_basis).intersection(review_known_evidence):
                terminal_surface_review_keys.add((endpoint, method))
    terminal_endpoint_targets = {
        _coverage_target(raw.get("target")).casefold()
        for raw in (getattr(state, "obligations", {}) or {}).values()
        if isinstance(raw, Mapping)
        and str(raw.get("status") or "").strip().lower()
        in {"accepted", "refuted"}
        and canonical_class_name(raw.get("claim_class") or raw.get("class"))
        != "target_review"
        and _coverage_target(raw.get("target"))
    }
    model_applicability_by_identity: dict[
        tuple[str, str, str], Mapping[str, Any]
    ] = {}
    resource_applicability_by_surface: dict[
        tuple[str, str, str], Mapping[str, Any]
    ] = {}
    known_evidence_aliases = _evidence_aliases(
        tuple(getattr(state, "evidence_refs", ()) or ())
    )
    observed_methods_by_endpoint: dict[str, set[str]] = {}
    for raw in getattr(state, "input_points", ()) or ():
        if not isinstance(raw, Mapping):
            continue
        endpoint = _coverage_target(raw.get("endpoint")).casefold()
        method = str(raw.get("method") or "GET").strip().upper()
        if endpoint and method:
            observed_methods_by_endpoint.setdefault(endpoint, set()).add(method)

    for raw in getattr(state, "applicability_records", ()) or ():
        if not isinstance(raw, Mapping):
            continue
        key = _input_surface_key(raw)
        if not all(key):
            continue
        observed_methods = observed_methods_by_endpoint.get(key[0].casefold())
        if (
            observed_methods
            and key[1] in {"POST", "PUT", "PATCH", "DELETE"}
            and key[1] not in observed_methods
        ):
            # A model-applicability row for a state-changing transport that was
            # never observed on this endpoint is a stale hypothesis, not a
            # proof obligation. GET/resource-level observations remain intact.
            continue
        applicability_by_key[key] = raw
        classes = _strings(raw.get("classes") or raw.get("class"))
        narrowed = _strings(raw.get("narrowed") or raw.get("narrowed_classes"))
        reason = str(raw.get("reason") or "").strip()
        if _strings(raw.get("basis")) and (classes or narrowed or reason):
            reviewed_input_keys.add(key)
        if (
            str(raw.get("decided_by") or "model").strip().lower() == "model"
            and reason
        ):
            identity = (key[0].casefold(), key[1], key[3].casefold())
            if all(identity):
                model_applicability_by_identity[identity] = raw
            if key[2] == "resource":
                for mechanism_class in {
                    canonical_class_name(item)
                    for item in (
                        *classes,
                        *narrowed,
                    )
                    if canonical_class_name(item)
                }:
                    resource_applicability_by_surface[
                        (key[0].casefold(), key[1], mechanism_class)
                    ] = raw

    seen_surface_review_keys: set[tuple[str, str, str, str]] = set()
    for surface_id, surface in surfaces.items():
        if surface.kind != "input":
            if surface.kind == "candidate_surface":
                if (
                    _coverage_target(surface.target).casefold()
                    in terminal_endpoint_targets
                ):
                    # A terminal finding/refutation proves the endpoint received
                    # substantive review. Older Stage-1 candidate rows for that
                    # same endpoint are discovery hints, not fresh surface debt.
                    continue
                normalized = {
                    **surface.metadata,
                    "endpoint": surface.target,
                    "method": surface.method,
                    "location": surface.location
                    or (
                        "query"
                        if str(surface.method or "GET").upper() == "GET"
                        else "body_form"
                        if str(surface.method or "").upper() == "POST"
                        else "request"
                    ),
                    "name": surface.name,
                }
                key = _input_surface_key(normalized)
                if (
                    all(key)
                    and not context_only_input_reason(normalized)
                    and key not in reviewed_input_keys
                    and key not in seen_surface_review_keys
                    and (key[0].casefold(), key[1]) not in terminal_surface_review_keys
                ):
                    seen_surface_review_keys.add(key)
                    coverage_debt.append(
                        CoverageDebt(
                            debt_id=_stable_id("debt", "surface_review", *key),
                            kind="surface_review",
                            target=key[0],
                            surface_fact_id=surface_id,
                            reason="discovered candidate surface has not been dispositioned",
                            metadata={
                                "basis": "candidate_surface_unreviewed",
                                "unit": {
                                    "endpoint": key[0],
                                    "method": key[1],
                                    "location": key[2],
                                    "name": key[3],
                                },
                                "claim_class": canonical_class_name(
                                    surface.metadata.get("class")
                                ),
                            },
                        )
                    )
            # A successful endpoint visit is a discovery observation, not an
            # outstanding review obligation. Inputs on the page produce their
            # own numbered review debt; inferred sinks produce mechanism debt;
            # and explicit blocked model reviews remain debt below. Turning
            # every visited URL into another model-authored "reviewed" row made
            # a truthful proof frontier permanently partial.
            continue
        key = _surface_key(
            surface.target,
            surface.method,
            surface.location,
            surface.name,
        )
        if context_only_input_reason(
            {
                **surface.metadata,
                "endpoint": surface.target,
                "method": surface.method,
                "location": surface.location,
                "name": surface.name,
            }
        ):
            review_status = "context_only"
        elif key in reviewed_input_keys or (
            key[0].casefold(),
            key[1],
        ) in terminal_surface_review_keys:
            review_status = "reviewed"
        else:
            review_status = "unreviewed"
        surfaces[surface_id] = surface.model_copy(
            update={"review_status": review_status}
        )

    accepted_proof_classes_by_method: dict[tuple[str, str], set[str]] = {}
    for verdict in canonical_verdicts.values():
        if verdict.status != "accepted":
            continue
        claim_class = canonical_class_name(verdict.claim_class)
        target = _coverage_target(verdict.target).casefold()
        method = str(verdict.method or "GET").strip().upper()
        if claim_class and target and method:
            accepted_proof_classes_by_method.setdefault((target, method), set()).add(
                claim_class
            )

    for raw in getattr(state, "input_points", ()) or ():
        if not isinstance(raw, Mapping):
            continue
        normalized = {
            "endpoint": raw.get("endpoint"),
            "method": raw.get("method") or "GET",
            "location": _input_location(raw.get("method"), raw.get("location")),
            "name": raw.get("name"),
            "declared_type": raw.get("declared_type"),
            "is_token": raw.get("is_token"),
            "sample": raw.get("sample"),
        }
        if context_only_input_reason(normalized):
            continue
        key = _input_surface_key(normalized)
        if not all(key) or key in reviewed_input_keys:
            continue
        accepted_classes = accepted_proof_classes_by_method.get(
            (key[0].casefold(), key[1]),
            set(),
        )
        hinted_classes = {
            canonical_class_name(row.get("class"))
            for row in infer_mechanism_requirements((normalized,))
            if canonical_class_name(row.get("class"))
        }
        if accepted_classes and (
            not hinted_classes
            or any(
                accepted_class in {"csrf", "file_upload", "state_change"}
                for accepted_class in accepted_classes
            )
            or any(
                hint in _PROOF_RELATION_CLASSES
                and claim_classes_are_related(hint, accepted_class)
                for hint in hinted_classes
                for accepted_class in accepted_classes
            )
        ):
            reviewed_input_keys.add(key)
            continue
        if (key[0].casefold(), key[1]) in terminal_surface_review_keys:
            reviewed_input_keys.add(key)
            continue
        if key in seen_surface_review_keys:
            continue
        seen_surface_review_keys.add(key)
        surface_id = (surface_ids_by_key.get(key) or [""])[0]
        coverage_debt.append(
            CoverageDebt(
                debt_id=_stable_id("debt", "surface_review", *key),
                kind="surface_review",
                target=key[0],
                surface_fact_id=surface_id,
                reason="input semantics have not been reviewed",
                metadata={
                    "basis": "unreviewed_input",
                    "unit": {
                        "endpoint": key[0],
                        "method": key[1],
                        "location": key[2],
                        "name": key[3],
                    },
                },
            )
        )

    for raw in getattr(state, "surface_review_records", ()) or ():
        if not isinstance(raw, Mapping):
            continue
        endpoint = _coverage_target(raw.get("endpoint"))
        method = str(raw.get("method") or "GET").strip().upper()
        if not endpoint:
            continue
        disposition = str(raw.get("disposition") or "").strip().lower()
        basis = _strings(raw.get("basis"))
        evidence_refs = _strings(raw.get("evidence_refs"))
        if (
            endpoint.casefold() in cleaned_mutation_endpoints
            and any("durable_mutation" in item for item in basis)
        ):
            # A later governed cleanup can supersede an earlier blocked review
            # of the same artifact. The review records the state before cleanup;
            # keeping it as debt after a verified restoration is a stale state,
            # not an untested surface. R145 proved probe_up9f21.php absent with a
            # same-path 404, yet still carried its old blocked review into report
            # settlement.
            reviewed_endpoint_keys.add((endpoint.casefold(), method))
            continue
        terminal = disposition in {
            "tested",
            "not_applicable",
            "out_of_scope",
            "duplicate",
        } and bool(basis) and (disposition != "tested" or bool(evidence_refs))
        if terminal:
            reviewed_endpoint_keys.add((endpoint.casefold(), method))
            continue
        if basis and str(raw.get("reason") or "").strip():
            coverage_debt.append(
                CoverageDebt(
                    debt_id=_stable_id(
                        "debt", "surface_review", endpoint, method, disposition
                    ),
                    kind="surface_review",
                    target=endpoint,
                    reason=str(raw.get("reason") or "surface review is not terminal"),
                    metadata={
                        "basis": "nonterminal_surface_review",
                        "disposition": disposition,
                        "method": method,
                    },
                )
            )

    visited_endpoints = {
        _coverage_target(endpoint)
        for endpoint in getattr(state, "visited_endpoints", ()) or ()
        if _coverage_target(endpoint)
    }
    seen_endpoint_debt: set[tuple[str, str]] = set()
    for raw in getattr(state, "discovered_endpoints", ()) or ():
        if not isinstance(raw, Mapping):
            continue
        if _discovered_endpoint_is_request_echo(
            state, raw
        ) or _discovered_endpoint_duplicates_source_base(state, raw):
            continue
        endpoint = _coverage_target(raw.get("endpoint"))
        method = str(raw.get("method") or "GET").strip().upper()
        key = (endpoint.casefold(), method)
        if (
            not endpoint
            or not _same_origin(endpoint, root_endpoint)
            or endpoint == root_endpoint
            or endpoint in visited_endpoints
            or _non_actionable_static_endpoint(endpoint)
            or _placeholder_surface_endpoint(endpoint)
            or (
                not str(raw.get("source_ref") or "").strip()
                and endpoint.casefold() in not_found_targets
            )
            or endpoint in cleaned_mutation_endpoints
            or key in reviewed_endpoint_keys
            or key in seen_endpoint_debt
        ):
            continue
        seen_endpoint_debt.add(key)
        surface_id = (surface_ids_by_key.get(_surface_key(endpoint, method, "", "")) or [""])[0]
        coverage_debt.append(
            CoverageDebt(
                debt_id=_stable_id("debt", "endpoint_visit", key[0], method),
                kind="endpoint_visit",
                target=endpoint,
                surface_fact_id=surface_id,
                reason="discovered endpoint has not been visited or dispositioned",
                metadata={
                    "method": method,
                    "source_ref": str(raw.get("source_ref") or ""),
                    "source_kind": str(raw.get("source_kind") or ""),
                    "priority": str(raw.get("priority") or ""),
                },
            )
        )

    accepted_surface_evidence: dict[tuple[str, str, str], set[str]] = {}
    accepted_method_evidence: dict[tuple[str, str], list[tuple[str, set[str]]]] = {}
    # An explicit parameter finding proves the mechanism for that unit.  A
    # generic module finding (for example stored XSS on /xss_s) can also close
    # sibling units of the same target/class when the evidence aliases overlap;
    # it must not leave two POST form fields open merely because the Judge did
    # not repeat their names in the verdict parameter field.
    broad_surface_evidence: dict[tuple[str, str], set[str]] = {}
    hypothesis_effect_by_class = {
        hypothesis.claim_class: hypothesis.effect_kind
        for hypothesis in hypotheses
        if hypothesis.claim_class
    }
    hypothesis_effect_by_id = {
        hypothesis.hypothesis_id: hypothesis.effect_kind for hypothesis in hypotheses
    }
    for verdict in canonical_verdicts.values():
        if verdict.status != "accepted" or not verdict.claim_class:
            continue
        target = _coverage_target(verdict.target).casefold()
        accepted_surface_evidence.setdefault(
            (
                target,
                str(verdict.method or "GET").strip().upper(),
                verdict.claim_class,
            ),
            set(),
        ).update(verdict.evidence_refs)
        accepted_method_evidence.setdefault(
            (target, str(verdict.method or "GET").strip().upper()),
            [],
        ).append((verdict.claim_class, set(verdict.evidence_refs)))
        if not str(verdict.parameter or "").strip():
            broad_surface_evidence.setdefault(
                (target, verdict.claim_class),
                set(),
            ).update(verdict.evidence_refs)

    mechanism_groups: dict[tuple[str, str, str], dict[str, Any]] = {}
    mechanism_candidate_count = 0
    resolved_mechanism_candidate_count = 0
    client_execution_narrowed: set[tuple[str, str]] = set()
    for key, record in applicability_by_key.items():
        narrowed = {
            canonical_class_name(item)
            for item in _strings(record.get("narrowed") or record.get("narrowed_classes"))
            if canonical_class_name(item)
        }
        if not narrowed or not str(record.get("reason") or "").strip():
            continue
        if not _strings(record.get("basis")):
            continue
        for mechanism_class in narrowed:
            if _narrowing_is_settlement_blocked(record):
                continue
            if (
                effect_kind_for_claim({"claim_class": mechanism_class})
                == "client_execution"
            ):
                client_execution_narrowed.add(
                    (key[0].casefold(), key[3].casefold())
                )
    for key, record in applicability_by_key.items():
        # Tool effects exercise an input; they do not author vulnerability
        # mechanisms. Older successful-login and state-transaction receipts
        # attached ``auth``/``csrf`` classes here, which turned a proven session
        # or typed evidence opportunity into a phantom proof obligation.
        tool_effect = (
            str(record.get("decided_by") or "").strip().lower() == "tool_effect"
        )
        classes = (
            set()
            if tool_effect
            else {
                canonical_class_name(item)
                for item in _strings(record.get("classes") or record.get("class"))
                if canonical_class_name(item)
            }
        )
        narrowed = {
            canonical_class_name(item)
            for item in _strings(record.get("narrowed") or record.get("narrowed_classes"))
            if canonical_class_name(item)
        }
        basis = set(_strings(record.get("basis")))
        reason = str(record.get("reason") or "").strip()
        surface_id = (surface_ids_by_key.get(key) or [""])[0]
        for mechanism_class in sorted(classes):
            if mechanism_class in _NON_CLAIM_COVERAGE_CLASSES:
                continue
            mechanism_candidate_count += 1
            if (
                key[0].casefold(),
                mechanism_class,
                key[3].casefold(),
            ) in terminal_mechanisms:
                resolved_mechanism_candidate_count += 1
                continue
            accepted_refs = accepted_surface_evidence.get(
                (key[0].casefold(), key[1], mechanism_class),
                set(),
            )
            if _evidence_aliases(basis).intersection(
                _evidence_aliases(accepted_refs)
            ):
                resolved_mechanism_candidate_count += 1
                continue
            if _evidence_aliases(basis).intersection(
                _evidence_aliases(
                    broad_surface_evidence.get(
                        (key[0].casefold(), mechanism_class),
                        set(),
                    )
                )
            ):
                resolved_mechanism_candidate_count += 1
                continue
            related_accepted_refs = set().union(
                *(
                    refs
                    for accepted_class, refs in accepted_method_evidence.get(
                        (key[0].casefold(), key[1]),
                        (),
                    )
                    if refs
                    and _accepted_class_resolves_mechanism(
                        mechanism_class,
                        accepted_class,
                    )
                )
            )
            if related_accepted_refs:
                resolved_mechanism_candidate_count += 1
                continue
            if (
                mechanism_class in narrowed
                and reason
                and basis
                and not _narrowing_is_settlement_blocked(record)
            ):
                resolved_mechanism_candidate_count += 1
                continue
            group_key = (key[0].casefold(), key[1], mechanism_class)
            group = mechanism_groups.setdefault(
                group_key,
                {
                    "target": key[0],
                    "method": key[1],
                    "mechanism_class": mechanism_class,
                    "effect_kind": "",
                    "surface_fact_ids": [],
                    "units": [],
                    "basis": [],
                    "evidence_shape": [],
                    "origins": {"model_applicability"},
                },
            )
            record_effect_kind = str(record.get("effect_kind") or "").strip().lower()
            if record_effect_kind and group.get("effect_kind") in {"", "custom"}:
                group["effect_kind"] = record_effect_kind
            group["surface_fact_ids"].append(surface_id)
            group["units"].append(
                {
                    "endpoint": key[0],
                    "method": key[1],
                    "location": key[2],
                    "name": key[3],
                }
            )
            group["basis"].extend(sorted(basis))
            group["evidence_shape"].append(
                str(record.get("evidence_shape") or "")
            )

    # Turn transport/sink semantics into review debt for the model to prove,
    # refute or explicitly narrow. These are generic surface facts, not a fixed
    # target matrix: one narrow disposition removes the item without a payload.
    for hint in infer_mechanism_requirements(
        getattr(state, "input_points", ()) or ()
    ):
        unit = hint.get("unit") if isinstance(hint.get("unit"), Mapping) else {}
        key = _input_surface_key(unit)
        mechanism_class = canonical_class_name(hint.get("class"))
        if not all(key) or not mechanism_class:
            continue
        mechanism_candidate_count += 1
        if (
            effect_kind_for_claim({"claim_class": mechanism_class})
            == "client_execution"
            and (key[0].casefold(), key[3].casefold())
            in client_execution_narrowed
        ):
            # A client-execution sink lives in the rendered endpoint, not in the
            # transport that seeded it. Once the model explicitly narrows that
            # exact target/parameter after target-bound testing, sibling GET/POST
            # receipts for the same sink are one disposition rather than phantom
            # unresolved mechanisms. General request effects still preserve
            # method boundaries below.
            resolved_mechanism_candidate_count += 1
            continue
        if (
            key[0].casefold(),
            mechanism_class,
            key[3].casefold(),
        ) in terminal_mechanisms:
            resolved_mechanism_candidate_count += 1
            continue
        accepted_refs = accepted_surface_evidence.get(
            (key[0].casefold(), key[1], mechanism_class),
            set(),
        )
        record = applicability_by_key.get(key, {})
        basis = set(_strings(record.get("basis")))
        if _evidence_aliases(basis).intersection(
            _evidence_aliases(accepted_refs)
        ):
            resolved_mechanism_candidate_count += 1
            continue
        if _evidence_aliases(basis).intersection(
            _evidence_aliases(
                broad_surface_evidence.get(
                    (key[0].casefold(), mechanism_class),
                    set(),
                )
            )
        ):
            resolved_mechanism_candidate_count += 1
            continue
        related_accepted_refs = set().union(
            *(
                refs
                for accepted_class, refs in accepted_method_evidence.get(
                    (key[0].casefold(), key[1]),
                    (),
                )
                if refs
                and _accepted_class_resolves_mechanism(
                    mechanism_class,
                    accepted_class,
                )
            )
        )
        if related_accepted_refs:
            resolved_mechanism_candidate_count += 1
            continue
        resource_review = resource_applicability_by_surface.get(
            (key[0].casefold(), key[1], mechanism_class)
        )
        if (
            resource_review
            and str(resource_review.get("reason") or "").strip()
            and _evidence_aliases(resource_review.get("basis")).intersection(
                known_evidence_aliases
            )
        ):
            # A resource-level review is a bounded batch disposition for every
            # observed input transport on that endpoint/method. It remains
            # evidence-bound: a prose-only or hallucinated evidence reference
            # cannot remove sibling mechanism debt.
            resolved_mechanism_candidate_count += 1
            continue
        narrowed = {
            canonical_class_name(item)
            for item in _strings(
                record.get("narrowed") or record.get("narrowed_classes")
            )
            if canonical_class_name(item)
        }
        if (
            mechanism_class in narrowed
            and str(record.get("reason") or "").strip()
            and basis
            and not _narrowing_is_settlement_blocked(record)
        ):
            resolved_mechanism_candidate_count += 1
            continue
        if mechanism_class == "auth" and any(
            str(candidate.get("endpoint") or "").casefold() == key[0].casefold()
            and str(candidate.get("method") or "GET").strip().upper() == key[1]
            and "successful_session_aware_form_login"
            in set(_strings(candidate.get("basis")))
            for candidate in applicability_by_key.values()
        ):
            resolved_mechanism_candidate_count += 1
            continue
        group_key = (key[0].casefold(), key[1], mechanism_class)
        group = mechanism_groups.setdefault(
            group_key,
            {
                "target": key[0],
                "method": key[1],
                "mechanism_class": mechanism_class,
                "effect_kind": "",
                "surface_fact_ids": [],
                "units": [],
                "basis": [],
                "evidence_shape": [],
                "origins": set(),
            },
        )
        hint_effect_kind = str(hint.get("effect_kind") or "").strip().lower()
        if hint_effect_kind and group.get("effect_kind") in {"", "custom"}:
            group["effect_kind"] = hint_effect_kind
        group.setdefault("origins", set()).add("surface_semantics")
        group["surface_fact_ids"].append(
            (surface_ids_by_key.get(key) or [""])[0]
        )
        group["units"].append(
            {
                "endpoint": key[0],
                "method": key[1],
                "location": key[2],
                "name": key[3],
            }
        )
        group["basis"].extend(
            dict.fromkeys(
                (
                    "surface_semantics",
                    str(hint.get("why") or ""),
                    *sorted(basis),
                )
            )
        )
        group["evidence_shape"].append(str(hint.get("evidence_shape") or ""))

    for group in mechanism_groups.values():
        units = list(
            {
                (row["method"], row["location"], row["name"]): row
                for row in group["units"]
            }.values()
        )
        coverage_debt.append(
            CoverageDebt(
                debt_id=_stable_id(
                    "debt",
                    "mechanism",
                    group["target"],
                    group["method"],
                    group["mechanism_class"],
                ),
                kind="mechanism",
                target=group["target"],
                surface_fact_id=next(
                    (item for item in group["surface_fact_ids"] if item),
                    "",
                ),
                mechanism_class=group["mechanism_class"],
                effect_kind=(
                    str(group.get("effect_kind") or "").strip().lower()
                    or hypothesis_effect_by_class.get(group["mechanism_class"], "")
                    or effect_kind_for_claim(
                        {"claim_class": group["mechanism_class"]}
                    )
                ),
                reason=(
                    "surface_semantics_requires_review_or_justified_narrowing"
                    if group.get("origins") == {"surface_semantics"}
                    else "model_applicability_requires_verdict_or_narrowing"
                ),
                metadata={
                    "units": units,
                    "effect_kind": str(group.get("effect_kind") or ""),
                    "unit_count": len(units),
                    "observed_basis": list(
                        dict.fromkeys(item for item in group["basis"] if item)
                    ),
                    "evidence_shapes": list(
                        dict.fromkeys(
                            item for item in group["evidence_shape"] if item
                        )
                    ),
                    "origins": sorted(group.get("origins") or ()),
                },
            )
        )
    durable_mutations = [
        raw
        for raw in (getattr(state, "durable_mutations", ()) or ())
        if isinstance(raw, Mapping)
    ]

    def _mutation_turn(row: Mapping[str, Any]) -> int:
        try:
            return int(row.get("turn_index") or 0)
        except (TypeError, ValueError):
            return 0

    verified_mutations = [
        raw
        for raw in durable_mutations
        if str(raw.get("cleanup_status") or "").lower() == "verified"
        and bool(raw.get("restored_to_baseline"))
    ]
    for raw in durable_mutations:
        if not isinstance(raw, Mapping):
            continue
        if str(raw.get("cleanup_status") or "").lower() == "verified":
            continue
        mutation_id = str(raw.get("mutation_id") or "").strip()
        mutation_endpoints = {
            _coverage_target(endpoint).casefold()
            for endpoint in (raw.get("endpoints") or ())
            if _coverage_target(endpoint)
        }
        mutation_turn = _mutation_turn(raw)
        superseding = next(
            (
                later
                for later in verified_mutations
                if _mutation_turn(later) > mutation_turn
                and mutation_endpoints
                and (
                    later_endpoints := {
                        _coverage_target(endpoint).casefold()
                        for endpoint in (later.get("endpoints") or ())
                        if _coverage_target(endpoint)
                    }
                )
                and later_endpoints.intersection(mutation_endpoints)
                and later_endpoints != mutation_endpoints
            ),
            None,
        )
        if superseding is not None:
            # A later verified transaction that touches the same concrete
            # resource *and* has a different request subject proves that the
            # historical failure was subsequently cleaned. Requiring the
            # endpoint sets to differ prevents an unrelated readback on the
            # same page from erasing a still-unresolved write.
            continue
        coverage_debt.append(
            CoverageDebt(
                debt_id=_stable_id("debt", "mutation", mutation_id or raw),
                kind="mutation",
                target=_canonical_target(
                    next(iter(raw.get("endpoints") or ()), "")
                ),
                reason="durable mutation has not been verified as restored",
                metadata={"mutation_id": mutation_id},
            )
        )
    for inventory_kind, overflow_count in (
        getattr(state, "inventory_overflow", {}) or {}
    ).items():
        count = int(overflow_count or 0)
        if count <= 0:
            continue
        coverage_debt.append(
            CoverageDebt(
                debt_id=_stable_id(
                    "debt", "inventory_overflow", inventory_kind
                ),
                kind="inventory_overflow",
                target=_coverage_target(state.target),
                reason=(
                    "typed inventory exceeded its bounded window; coverage is "
                    "truthfully partial"
                ),
                metadata={
                    "inventory_kind": str(inventory_kind),
                    "overflow_count": count,
                },
            )
        )
    if bool((getattr(state, "budget", {}) or {}).get("target_unreachable")):
        coverage_debt.append(
            CoverageDebt(
                debt_id=_stable_id("debt", "target_unreachable", state.target),
                kind="target_unreachable",
                target=_coverage_target(state.target),
                reason="target was unreachable at the terminal boundary",
            )
        )
    terminal_source_hypotheses = {
        str(row.get("id") or "").strip()
        for row in getattr(state, "hypotheses", ()) or ()
        if isinstance(row, Mapping)
        and str(row.get("id") or "").strip()
        and str(row.get("status") or "").strip().lower()
        in {"accepted", "refuted", "closed"}
    }
    accepted_claim_surfaces = {
        (
            canonical_class_name(raw.get("claim_class") or raw.get("class")),
            _coverage_target(raw.get("target")).casefold(),
        )
        for raw in obligations.values()
        if isinstance(raw, Mapping)
        and str(raw.get("status") or "").strip().lower() == "accepted"
        and canonical_class_name(raw.get("claim_class") or raw.get("class"))
        and _coverage_target(raw.get("target"))
    }

    def _proof_obligation_model_narrowed(raw: Mapping[str, Any]) -> bool:
        """Whether a cited model judgement resolves this exact proof frontier."""

        claim_class = canonical_class_name(
            raw.get("claim_class") or raw.get("class")
        )
        target = _coverage_target(raw.get("target")).casefold()
        method = str(raw.get("method") or "GET").strip().upper()
        parameter = subject_key(raw.get("parameter") or raw.get("param"))
        if not claim_class or not target:
            return False
        for candidate in getattr(state, "applicability_records", ()) or ():
            if not isinstance(candidate, Mapping):
                continue
            if (
                str(candidate.get("decided_by") or "model").strip().lower()
                != "model"
            ):
                continue
            narrowed = {
                canonical_class_name(item)
                for item in _strings(
                    candidate.get("narrowed")
                    or candidate.get("narrowed_classes")
                )
                if canonical_class_name(item)
            }
            if claim_class not in narrowed:
                continue
            if _coverage_target(candidate.get("endpoint")).casefold() != target:
                continue
            candidate_method = str(candidate.get("method") or "").strip().upper()
            if candidate_method and candidate_method != method:
                continue
            location = _input_location(
                candidate_method or method,
                candidate.get("location"),
            )
            candidate_parameter = (
                ""
                if location == "resource"
                else subject_key(candidate.get("name"))
            )
            if parameter and candidate_parameter and candidate_parameter != parameter:
                continue
            if not str(candidate.get("reason") or "").strip():
                continue
            if not _evidence_aliases(candidate.get("basis")).intersection(
                known_evidence_aliases
            ):
                continue
            return True
        return False

    for obligation_id, raw in obligations.items():
        if not isinstance(raw, Mapping):
            continue
        claim_kind = str(raw.get("claim_kind") or raw.get("kind") or "").strip().lower()
        claim_class = canonical_class_name(raw.get("claim_class") or raw.get("class"))
        if claim_kind == "coverage" or claim_class == "target_review":
            # Target review is a derived completion gate, not proof work. Counting
            # its temporary testing state as proof debt made the gate depend on
            # itself and prevented a clean frontier from closing.
            continue
        duplicate_of = str(raw.get("duplicate_of") or "").strip()
        if duplicate_of and duplicate_of != obligation_id:
            canonical = obligations.get(duplicate_of)
            if (
                isinstance(canonical, Mapping)
                and str(canonical.get("status") or "").lower()
                in {"accepted", "refuted", "closed"}
            ):
                # Dedup aliases are bookkeeping receipts, not independent proof
                # obligations. Counting a resolved alias as debt made an
                # accepted finding block its own settlement.
                continue
        superseded_by = str(raw.get("superseded_by") or "").strip()
        if superseded_by and superseded_by != obligation_id:
            superseding = obligations.get(superseded_by)
            if (
                isinstance(superseding, Mapping)
                and str(superseding.get("status") or "").lower()
                in {"accepted", "refuted", "closed"}
            ):
                # An overbroad source claim replaced by a terminal revision is
                # history plus a separate limitation record, not live proof work.
                # Without this, accepting the narrow claim still left the source
                # proof debt open and forced a false partial report.
                continue
        if str(raw.get("status") or "").lower() in {
            "accepted",
            "refuted",
            "closed",
        }:
            continue
        if (
            claim_class,
            _coverage_target(raw.get("target")).casefold(),
        ) in accepted_claim_surfaces:
            # A stale broad obligation with no terminal alias metadata must not
            # re-open proof debt after another obligation already proved the
            # same class on the same surface.
            continue
        if _proof_obligation_model_narrowed(raw):
            # A proof obligation is an actionable evidence contract, not an
            # immutable claim draft. A model-authored, evidence-backed narrowing
            # for the same target/method/class closes that frontier while the
            # original obligation and Judge history remain in the ledger.
            continue
        if (
            str(raw.get("source_hypothesis_id") or "").strip()
            in terminal_source_hypotheses
        ):
            # The Judge owns the substantive hypothesis verdict.  The mirrored
            # obligation can retain a historical not_attempted label when a
            # source hypothesis is refuted and a separate narrow revision is
            # opened.  Re-counting that label as live proof work made a resolved
            # broad claim permanently block settlement.  Source obligations do
            # not inherit a terminal status to their independent revisions,
            # because revisions identify their source through
            # source_obligation_id instead.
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
                effect_kind=(
                    str(raw.get("effect_kind") or "").strip().lower()
                    or hypothesis_effect_by_id.get(
                        str(raw.get("source_hypothesis_id") or ""), ""
                    )
                    or hypothesis_effect_by_class.get(
                        canonical_class_name(
                            raw.get("claim_class") or raw.get("class")
                        ),
                        "",
                    )
                    or effect_kind_for_claim(raw)
                ),
                reason=str(raw.get("reason") or "obligation has no terminal verdict"),
            )
        )

    model_surface_reviews = {
        (
            _coverage_target(raw.get("endpoint")).casefold(),
            str(raw.get("method") or "GET").strip().upper(),
        ): raw
        for raw in (getattr(state, "surface_review_records", ()) or ())
        if isinstance(raw, Mapping)
        and str(raw.get("decided_by") or "model").strip().lower() == "model"
        and str(raw.get("disposition") or "").strip().lower()
        in {"not_applicable", "duplicate", "out_of_scope"}
        and _coverage_target(raw.get("endpoint"))
        and str(raw.get("reason") or "").strip()
    }
    model_tested_404_reviews = {
        (
            _coverage_target(raw.get("endpoint")).casefold(),
            str(raw.get("method") or "GET").strip().upper(),
        ): raw
        for raw in (getattr(state, "surface_review_records", ()) or ())
        if isinstance(raw, Mapping)
        and str(raw.get("decided_by") or "model").strip().lower() == "model"
        and str(raw.get("disposition") or "").strip().lower() == "tested"
        and _coverage_target(raw.get("endpoint")).casefold() in not_found_targets
        and str(raw.get("reason") or "").strip()
    }
    for raw in canonical_evidence_opportunities(state):
        refs = _strings(raw.get("evidence_refs"))
        opportunity_id = str(raw.get("opportunity_id") or "")
        opportunity_ids = list(
            dict.fromkeys(
                _strings(raw.get("opportunity_ids")) or (opportunity_id,)
            )
        )
        opportunity_method = str(raw.get("method") or "GET").strip().upper()
        opportunity_parameter = str(
            raw.get("parameter") or raw.get("param") or ""
        ).strip()
        opportunity_location = str(raw.get("location") or "").strip()
        if not opportunity_location and opportunity_parameter:
            opportunity_location = (
                "query" if opportunity_method == "GET" else "body_form"
            )
        opportunity_key = _input_surface_key(
            {
                "endpoint": raw.get("target"),
                "method": opportunity_method,
                "location": opportunity_location,
                "name": opportunity_parameter,
            }
        )
        reviewed = applicability_by_key.get(opportunity_key)
        if (
            (
                not reviewed
                or str(reviewed.get("decided_by") or "model").strip().lower()
                != "model"
                or not str(reviewed.get("reason") or "").strip()
            )
            and all(opportunity_key)
        ):
            reviewed = model_applicability_by_identity.get(
                (
                    opportunity_key[0].casefold(),
                    opportunity_key[1],
                    opportunity_key[3].casefold(),
                ),
                reviewed,
            )
        if reviewed and all(opportunity_key):
            suggested_classes = {
                canonical_class_name(item)
                for item in _strings(raw.get("suggested_claim_classes"))
                if canonical_class_name(item)
            }
            reviewed_classes = {
                canonical_class_name(item)
                for item in (
                    *_strings(reviewed.get("classes") or reviewed.get("class")),
                    *_strings(
                        reviewed.get("narrowed")
                        or reviewed.get("narrowed_classes")
                    ),
                )
                if canonical_class_name(item)
            }
            review_basis = _strings(reviewed.get("basis"))
            basis_mentions_evidence_ref = any(
                re.search(
                    r"(?:^|[/:])(?:ev[_-]|evidence[_-]|netsec:)|artifacts/",
                    text,
                )
                for text in review_basis
            )
            basis_matches_opportunity = bool(
                _evidence_aliases(review_basis).intersection(
                    _evidence_aliases(refs)
                )
            )
            reviewed_by_model = (
                str(reviewed.get("decided_by") or "model").strip().lower()
                == "model"
            )
            has_review_reason = bool(str(reviewed.get("reason") or "").strip())
            if (
                reviewed_by_model
                and has_review_reason
                and (not basis_mentions_evidence_ref or basis_matches_opportunity)
                and (
                    not suggested_classes
                    or suggested_classes.issubset(reviewed_classes)
                )
            ):
                # A model-authored applicability disposition is a terminal
                # review of the observed input. Historical opportunity rows must
                # not recreate evidence-triage debt after that review.
                continue
        surface_review_key = (
            _coverage_target(raw.get("target")).casefold(),
            opportunity_method,
        )
        surface_review = model_surface_reviews.get(
            surface_review_key
        ) or model_tested_404_reviews.get(surface_review_key)
        if surface_review:
            review_refs = _evidence_aliases(
                (
                    *_strings(surface_review.get("basis")),
                    *_strings(surface_review.get("evidence_refs")),
                )
            )
            if review_refs.intersection(_evidence_aliases(refs)):
                # A model-authored endpoint/method disposition can triage
                # several opportunities only when it cites their exact target
                # evidence. This is the tool-free alternative to repeatedly
                # submitting low-quality claims during settlement.
                continue
        coverage_debt.append(
            CoverageDebt(
                debt_id=_stable_id("debt", "evidence_triage", opportunity_id),
                kind="evidence_triage",
                target=_canonical_target(raw.get("target")),
                reason=(
                    "strong target evidence has not been attributed to a "
                    "model-owned hypothesis or explicitly disposed of"
                ),
                metadata={
                    "opportunity_id": opportunity_id,
                    "opportunity_ids": opportunity_ids,
                    "merged_debt_ids": [
                        _stable_id("debt", "evidence_triage", item)
                        for item in opportunity_ids
                        if item
                    ],
                    "method": str(raw.get("method") or "").strip().upper(),
                    "parameter": str(
                        raw.get("parameter") or raw.get("param") or ""
                    ).strip(),
                    "fact_kinds": list(_strings(raw.get("fact_kinds"))),
                    "evidence_refs": list(refs),
                    "suggested_claim_classes": list(
                        _strings(raw.get("suggested_claim_classes"))
                    ),
                },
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

    coverage_dispositions = _coverage_dispositions_for_state(
        state,
        canonical_verdicts.values(),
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
        mechanism_candidate_count=mechanism_candidate_count,
        resolved_mechanism_candidate_count=resolved_mechanism_candidate_count,
        proof_attempts=tuple(
            sorted(attempts, key=lambda row: row.proof_attempt_id)
        ),
        evidence=tuple(sorted(evidence, key=lambda row: row.evidence_id)),
        verdicts=tuple(sorted(canonical_verdicts.values(), key=lambda row: row.verdict_id)),
        findings=tuple(sorted(findings, key=lambda row: row.finding_id)),
        coverage_debt=_merge_coverage_debts(
            (*coverage_debt, *finding_contract_debts)
        ),
        coverage_dispositions=coverage_dispositions,
    )

__all__ = [
    "CanonicalDomainLedger",
    "CoverageDebt",
    "CoverageDisposition",
    "DomainEvidence",
    "EvidenceVerdict",
    "Finding",
    "MechanismHypothesis",
    "ProofAttempt",
    "SurfaceFact",
    "build_canonical_domain_ledger",
]
