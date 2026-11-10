from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.domain_ledger import (  # noqa: E402
    build_canonical_domain_ledger,
)
from netsec_agent_framework.host_target_loop import HostTargetLoopState  # noqa: E402


def _state() -> HostTargetLoopState:
    target = "http://target.test/item"
    evidence_id = "ev-proof"
    return HostTargetLoopState(
        engagement_id="eng-domain-ledger",
        mission_id="mission-host",
        host_run_id="run-host",
        target=target,
        scope_snapshot_id="scope-1",
        turn_index=7,
        input_points=[
            {
                "endpoint": target,
                "method": "GET",
                "location": "query",
                "name": "id",
                "source_ref": evidence_id,
            }
        ],
        discovered_endpoints=[
            {"endpoint": f"{target}/next", "method": "GET"},
        ],
        visited_endpoints=[target],
        hypotheses=[
            {
                "id": "hyp-sqli",
                "claim": "The id parameter reaches a SQL expression.",
                "claim_class": "sqli",
                "target": target,
                "method": "GET",
                "location": "query",
                "parameter": "id",
                "evidence_criteria": ["control and payload differ"],
                "falsification_criteria": ["the value is never used in a query"],
                "status": "accepted",
                "evidence_refs": [evidence_id],
            },
            {
                "id": "hyp-open",
                "claim": "A newly observed mutation mechanism may apply.",
                "claim_class": "novel-state-corruption",
                "target": target,
                "method": "GET",
                "location": "query",
                "parameter": "id",
                "evidence_criteria": ["a target-bound effect is read back"],
                "status": "testing",
            },
        ],
        obligations={
            "obligation:hypothesis:hyp-sqli": {
                "id": "obligation:hypothesis:hyp-sqli",
                "source_hypothesis_id": "hyp-sqli",
                "claim_class": "sqli",
                "claim": "The id parameter reaches a SQL expression.",
                "target": target,
                "status": "accepted",
                "evidence_refs": [evidence_id],
                "decided_by": "evidence_judge",
                "reason": "The bound response contains a database readback.",
                "report_fields": {
                    "title": "SQL injection",
                    "description": "The id parameter reaches SQL.",
                    "risk_level": "high",
                    "impact": "The backend database is readable.",
                    "poc": "GET /item?id=payload",
                    "remediation": "Use a parameterized query.",
                },
            },
            "obligation:hypothesis:hyp-open": {
                "id": "obligation:hypothesis:hyp-open",
                "source_hypothesis_id": "hyp-open",
                "claim_class": "novel-state-corruption",
                "target": target,
                "status": "testing",
                "reason": "proof attempt is in progress",
            },
        },
        claim_submissions=[
            {
                "obligation_id": "obligation:hypothesis:hyp-sqli",
                "evidence_refs": [evidence_id],
            }
        ],
        evidence_refs=[evidence_id],
        evidence_index={
            evidence_id: {
                "evidence_id": evidence_id,
                "target_binding": {"url": target},
                "tool_id": "curl_http_probe",
                "kind": "http_response",
                "summary": "HTTP 200 with database-backed readback",
                "artifact_uri": "artifacts/runs/host/ev-proof.txt",
                "artifact_hash": "sha256:proof",
                "agent_read": True,
            }
        },
        judge_feedback=[
            {
                "obligation_id": "obligation:hypothesis:hyp-sqli",
                "status": "accepted",
                "class": "sqli",
                "target": target,
                "evidence_refs": [evidence_id],
                "reason": "The bound response contains a database readback.",
            }
        ],
        coverage_gaps={
            "unresolved_coverage_requirements": [
                {
                    "unit": {
                        "endpoint": target,
                        "method": "GET",
                        "location": "query",
                        "name": "id",
                    },
                    "class": "novel-state-corruption",
                    "basis": "model_applicability_requires_verdict_or_narrowing",
                }
            ],
            "unreviewed_units": [],
            "unvisited_endpoints": [
                {"endpoint": f"{target}/next", "method": "GET"}
            ],
        },
    )


def test_domain_ledger_reduces_all_security_objects_to_stable_identity() -> None:
    first = build_canonical_domain_ledger(_state())
    second = build_canonical_domain_ledger(_state())

    assert first == second
    assert len(first.surface_facts) == 3
    assert len(first.mechanism_hypotheses) == 2
    assert len(first.proof_attempts) == 2
    assert len(first.evidence) == 1
    assert len(first.verdicts) >= 1
    assert len(first.findings) == 1
    assert len(first.coverage_debt) >= 2
    assert first.findings[0].claim_class == "sqli"
    assert first.summary()["finding_count"] == 1
    assert first.summary()["coverage_complete"] is False


def test_unknown_mechanisms_are_preserved_without_a_fixed_class_matrix() -> None:
    ledger = build_canonical_domain_ledger(_state())

    assert any(
        row.claim_class == "novel_state_corruption"
        for row in ledger.mechanism_hypotheses
    )
    assert any(
        row.mechanism_class == "novel_state_corruption"
        for row in ledger.coverage_debt
    )
    assert not any(
        row.mechanism_class in {"ssti", "open_redirect"}
        for row in ledger.coverage_debt
    )


def test_retry_identities_cannot_create_a_second_truth_or_resurrect_coverage() -> None:
    state = _state()
    target = state.target
    state.obligations["obligation:retry:hyp-sqli"] = {
        "id": "obligation:retry:hyp-sqli",
        "source_hypothesis_id": "hyp-sqli",
        "claim_class": "sqli",
        "target": target,
        "status": "refuted",
        "evidence_refs": ["ev-proof"],
        "reason": "A later retry was falsified by the same evidence.",
        "decided_by": "evidence_judge",
    }
    state.coverage_gaps["unresolved_coverage_requirements"].append(
        {
            "unit": {
                "endpoint": target,
                "method": "GET",
                "location": "query",
                "name": "id",
            },
            "class": "sqli",
            "basis": "surface_semantics_requires_proof_or_justified_narrowing",
        }
    )

    ledger = build_canonical_domain_ledger(state)

    sqli_verdicts = [row for row in ledger.verdicts if row.hypothesis_id == "hyp-sqli"]
    assert len(sqli_verdicts) == 1
    assert sqli_verdicts[0].status == "refuted"
    assert not any(
        row.mechanism_class == "sqli" and row.kind == "mechanism"
        for row in ledger.coverage_debt
    )


def test_terminal_hypothesis_cannot_leave_surface_or_endpoint_debt_behind() -> None:
    state = _state()
    target = state.target
    state.coverage_gaps["unreviewed_units"] = [
        {
            "endpoint": target,
            "method": "GET",
            "location": "query",
            "name": "id",
        }
    ]
    state.coverage_gaps["unvisited_endpoints"] = [
        {"endpoint": target, "method": "GET"}
    ]

    ledger = build_canonical_domain_ledger(state)

    assert not any(
        row.kind == "surface_review" and row.target == target
        for row in ledger.coverage_debt
    )
    assert not any(
        row.kind == "endpoint_visit" and row.target == target
        for row in ledger.coverage_debt
    )
