from __future__ import annotations

import gzip
import json
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.domain_ledger import (  # noqa: E402
    CoverageDebt,
    build_canonical_domain_ledger,
    canonical_evidence_opportunities,
    _merge_coverage_debts,
    _resource_finding_subject,
    _stable_id,
)
from netsec_legacy_v2_runtime.host_target_loop import (  # noqa: E402
    HostTargetLoopState,
    open_evidence_opportunities,
)


def test_directory_finding_ignores_escaped_line_suffix_in_url_candidate() -> None:
    verdict = SimpleNamespace(
        claim_class="info_disclosure",
        target="http://target.test/hackable/users",
        method="GET",
        parameter="",
    )
    target, method = _resource_finding_subject(
        verdict,
        {
            "title": "Apache directory listing",
            "description": (
                "GET http://target.test/hackable/users/\\n2 returned "
                "an 'Index of /hackable/users' listing."
            ),
            "poc": "GET /hackable/users/",
        },
    )

    assert target == "http://target.test/hackable/users"
    assert method == "GET"


def test_directory_finding_keeps_the_exact_proved_child_directory() -> None:
    verdict = SimpleNamespace(
        claim_class="info_disclosure",
        target="http://target.test/hackable/uploads",
        method="GET",
        parameter="",
    )

    target, method = _resource_finding_subject(
        verdict,
        {
            "title": "Apache autoindex enabled on upload storage",
            "description": (
                "GET http://target.test/hackable/uploads/ returned "
                "Index of /hackable/uploads; its parent "
                "http://target.test/hackable/ also exposes child directories."
            ),
            "poc": "GET /hackable/uploads/ and /hackable/",
        },
    )

    assert target == "http://target.test/hackable/uploads"
    assert method == "GET"


def test_setup_finding_is_not_retargeted_to_the_poc_login_bootstrap() -> None:
    verdict = SimpleNamespace(
        claim_class="info_disclosure",
        target="http://target.test/setup.php",
        method="GET",
        parameter="",
    )

    target, method = _resource_finding_subject(
        verdict,
        {
            "title": "DVWA Setup / Reset DB page reachable after installation",
            "description": (
                "GET /setup.php returns the installation page and environment "
                "details to the supplied authenticated session."
            ),
            "poc": (
                "1) GET /index.php and confirm the session identity. "
                "2) GET /setup.php and read the installation page."
            ),
            "repro": "GET /setup.php after authenticating.",
        },
    )

    assert target == "http://target.test/setup.php"
    assert method == "GET"


def test_setup_finding_ignores_phpinfo_control_url_in_poc() -> None:
    verdict = SimpleNamespace(
        claim_class="info_disclosure",
        target="http://target.test/setup.php",
        method="GET",
        parameter="",
    )

    target, method = _resource_finding_subject(
        verdict,
        {
            "title": "Setup / Reset DB page reachable without authentication",
            "description": (
                "GET /setup.php returns the setup form anonymously. The authenticated "
                "view also returns it."
            ),
            "poc": (
                "1) GET /phpinfo.php as an anonymous control -> 302 login. "
                "2) GET /setup.php anonymously -> 200 setup page. "
                "3) GET /phpinfo.php again to confirm the control remains anonymous."
            ),
            "repro": "Repeat /phpinfo.php and /setup.php, observing 302 then 200.",
        },
    )

    assert target == "http://target.test/setup.php"
    assert method == "GET"


def test_weak_session_finding_is_not_retargeted_to_report_demo_page() -> None:
    verdict = SimpleNamespace(
        claim_class="weak_session",
        target="http://target.test/",
        method="GET",
        parameter="",
    )

    target, method = _resource_finding_subject(
        verdict,
        {
            "title": "Session cookie lacks HttpOnly",
            "description": (
                "The cookie was read while demonstrating execution on "
                "http://target.test/vulnerabilities/xss_r/."
            ),
            "poc": "Browse http://target.test/vulnerabilities/xss_r/ and read document.cookie.",
        },
    )

    assert target == "http://target.test"
    assert method == "GET"


def test_input_surface_review_debts_collapse_to_one_page_batch() -> None:
    rows = _merge_coverage_debts(
        (
            CoverageDebt(
                debt_id="debt-id",
                kind="surface_review",
                target="http://target.test/search",
                reason="input semantics have not been reviewed",
                metadata={
                    "basis": "unreviewed_input",
                    "unit": {
                        "endpoint": "http://target.test/search",
                        "method": "GET",
                        "location": "query",
                        "name": "id",
                    },
                },
            ),
            CoverageDebt(
                debt_id="debt-query",
                kind="surface_review",
                target="http://target.test/search",
                reason="input semantics have not been reviewed",
                metadata={
                    "basis": "unreviewed_input",
                    "unit": {
                        "endpoint": "http://target.test/search",
                        "method": "GET",
                        "location": "query",
                        "name": "query",
                    },
                },
            ),
        )
    )

    assert len(rows) == 1
    assert {
        unit["name"] for unit in rows[0].metadata["units"]
    } == {"id", "query"}


def test_related_client_execution_mechanisms_share_one_debt_family() -> None:
    target = "http://target.test/vulnerabilities/xss_s"
    rows = _merge_coverage_debts(
        CoverageDebt(
            debt_id=f"debt-{class_name}",
            kind="mechanism",
            target=target,
            mechanism_class=class_name,
            reason="surface_semantics_requires_review_or_justified_narrowing",
            metadata={
                "unit_count": 2,
                "units": [
                    {
                        "endpoint": target,
                        "method": "POST",
                        "location": "body_form",
                        "name": name,
                    }
                    for name in ("txtname", "mtxmessage")
                ],
            },
        )
        for class_name in ("xss", "xss_stored", "client_execution")
    )

    assert len(rows) == 1
    assert set(rows[0].metadata["mechanism_classes"]) == {
        "xss",
        "xss_stored",
        "client_execution",
    }
    assert rows[0].metadata["unit_count"] == 2


def test_visited_endpoint_review_debts_collapse_to_one_origin_cohort() -> None:
    endpoints = [
        "http://target.test/docs",
        "http://target.test/about",
        "http://target.test/files",
    ]
    rows = _merge_coverage_debts(
        CoverageDebt(
            debt_id=f"debt-{index}",
            kind="surface_review",
            target=endpoint,
            reason="successful endpoint visit has not received a terminal surface review",
            metadata={
                "basis": "visited_without_surface_review",
                "method": "GET",
                "unit": {"endpoint": endpoint, "method": "GET"},
            },
        )
        for index, endpoint in enumerate(endpoints)
    )

    assert len(rows) == 1
    assert {
        unit["endpoint"] for unit in rows[0].metadata["units"]
    } == set(endpoints)


def test_evidence_opportunity_merge_preserves_per_reference_fact_kinds() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-ref-kinds",
        host_run_id="run-ref-kinds",
        target="http://target.test/xss",
        evidence_opportunities=[
            {
                "opportunity_id": "browser",
                "target": "http://target.test/xss",
                "method": "GET",
                "parameter": "q",
                "fact_kinds": ["browser_execution"],
                "evidence_refs": ["ev-browser"],
                "evidence_ref_fact_kinds": {
                    "ev-browser": ["browser_execution"],
                },
                "evidence_atom_groups": [
                    {
                        "kind": "browser_execution",
                        "evidence_refs": ["ev-browser"],
                    }
                ],
                "suggested_claim_classes": ["xss"],
            },
            {
                "opportunity_id": "reflect",
                "target": "http://target.test/xss",
                "method": "GET",
                "parameter": "q",
                "fact_kinds": ["http_differential"],
                "evidence_refs": ["ev-reflect"],
                "evidence_ref_fact_kinds": {
                    "ev-reflect": ["http_differential"],
                },
                "evidence_atom_groups": [
                    {
                        "kind": "http_differential",
                        "evidence_refs": ["ev-reflect"],
                    }
                ],
                "suggested_claim_classes": ["xss"],
            },
        ],
    )

    rows = canonical_evidence_opportunities(state)

    assert len(rows) == 1
    assert rows[0]["evidence_ref_fact_kinds"] == {
        "ev-browser": ["browser_execution"],
        "ev-reflect": ["http_differential"],
    }
    assert len(rows[0]["evidence_atom_groups"]) == 2


def test_accepted_session_cookie_alias_consumes_exact_evidence_opportunity() -> None:
    target = "http://target.test/vulnerabilities/brute"
    evidence_ref = "ev-session-cookie"
    state = HostTargetLoopState(
        engagement_id="eng-session-alias",
        host_run_id="run-session-alias",
        target=target,
        evidence_opportunities=[
            {
                "opportunity_id": "session-cookie-opportunity",
                "target": target,
                "method": "GET",
                "parameter": "username",
                "fact_kinds": ["insecure_session_cookie"],
                "evidence_refs": [evidence_ref],
                "suggested_claim_classes": ["weak_session"],
            }
        ],
        hypotheses=[
            {
                "id": "claim-session-cookie",
                "claim": "The target issues a script-readable session cookie.",
                "claim_class": "session_cookie",
                "target": target,
                "method": "GET",
                "parameter": "username",
                "status": "accepted",
                "evidence_refs": [evidence_ref],
            }
        ],
    )

    assert canonical_evidence_opportunities(state) == []


def test_completed_post_marks_the_method_surface_visited() -> None:
    target = "http://target.test/guestbook"
    state = HostTargetLoopState(
        engagement_id="eng-method-coverage",
        host_run_id="run-method-coverage",
        target=target,
        discovered_endpoints=[{"endpoint": target, "method": "POST"}],
        visited_endpoints=[target],
        visited_endpoint_methods={target: ["POST"]},
    )

    ledger = build_canonical_domain_ledger(state)
    coverage = ledger.coverage_summary()

    assert coverage["endpoint_discovered_count"] == 2
    assert coverage["endpoint_visited_count"] == 1
    assert coverage["endpoint_unvisited_count"] == 1
    post_surface = next(
        row
        for row in ledger.surface_facts
        if row.kind == "endpoint" and row.target == target and row.method == "POST"
    )
    get_surface = next(
        row
        for row in ledger.surface_facts
        if row.kind == "endpoint" and row.target == target and row.method == "GET"
    )
    assert post_surface.review_status == "visited"
    assert get_surface.review_status == "discovered"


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
                "effect_kind": "state_corruption",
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
            "unvisited_endpoints": [{"endpoint": f"{target}/next", "method": "GET"}],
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
    assert first.findings[0].effect_kind == "data_access"
    assert first.summary()["finding_effect_kind_counts"] == {"data_access": 1}
    assert first.summary()["finding_count"] == 1
    assert first.summary()["coverage_complete"] is False


def test_unknown_mechanisms_are_preserved_without_a_fixed_class_matrix() -> None:
    ledger = build_canonical_domain_ledger(_state())

    assert any(
        row.claim_class == "novel_state_corruption"
        for row in ledger.mechanism_hypotheses
    )
    assert any(
        row.mechanism_class == "novel_state_corruption" for row in ledger.coverage_debt
    )
    novel_hypothesis = next(
        row
        for row in ledger.mechanism_hypotheses
        if row.claim_class == "novel_state_corruption"
    )
    novel_debt = next(
        row
        for row in ledger.coverage_debt
        if row.mechanism_class == "novel_state_corruption"
    )
    assert novel_hypothesis.effect_kind == "state_corruption"
    assert novel_debt.effect_kind == "state_corruption"
    assert not any(
        row.mechanism_class in {"ssti", "open_redirect"} for row in ledger.coverage_debt
    )


def test_shared_mechanism_debt_is_one_group_and_retains_every_unit() -> None:
    state = _state()
    target = state.target
    units = [
        {
            "endpoint": target,
            "method": "GET",
            "location": location,
            "name": name,
        }
        for location, name in (
            ("query", "id"),
            ("query", "sort"),
            ("body_form", "mode"),
        )
    ]
    state.input_points = units
    state.applicability_records = [
        {
            **unit,
            "classes": ["novel-state-corruption"],
            "basis": ["same observed state-transition mechanism"],
            "reason": "The shared handler may process each control through the same mutation path.",
            "decided_by": "model",
        }
        for unit in units
    ]

    ledger = build_canonical_domain_ledger(state)
    debts = [
        row
        for row in ledger.coverage_debt
        if row.kind == "mechanism" and row.mechanism_class == "novel_state_corruption"
    ]

    assert len(debts) == 1
    assert debts[0].metadata["unit_count"] == 3
    assert {
        (unit["location"], unit["name"]) for unit in debts[0].metadata["units"]
    } == {
        ("query", "id"),
        ("query", "sort"),
        ("query", "mode"),
    }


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
    # A retry alias is not a second truth.  A later refuted duplicate cannot
    # overwrite the accepted finding already established for the same domain
    # hypothesis; challenging it requires an explicit evidence-backed review.
    assert sqli_verdicts[0].status == "accepted"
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
    state.coverage_gaps["unvisited_endpoints"] = [{"endpoint": target, "method": "GET"}]

    ledger = build_canonical_domain_ledger(state)

    assert not any(
        row.kind == "surface_review" and row.target == target
        for row in ledger.coverage_debt
    )
    assert not any(
        row.kind == "endpoint_visit" and row.target == target
        for row in ledger.coverage_debt
    )


def test_accepted_finding_claim_without_report_fields_remains_an_observation() -> None:
    state = _state()
    obligation = state.obligations["obligation:hypothesis:hyp-sqli"]
    obligation["claim_kind"] = "finding"
    obligation.pop("report_fields", None)

    ledger = build_canonical_domain_ledger(state)

    assert ledger.findings == ()
    assert not any(debt.kind == "finding_contract" for debt in ledger.coverage_debt)
    summary = ledger.summary()
    assert summary["accepted_verdict_count"] == 1
    assert summary["accepted_finding_verdict_count"] == 0
    assert summary["accepted_verdict_without_finding_count"] == 0


def test_r201_accepted_controls_do_not_leave_report_findings_unbound() -> None:
    state = _state()
    for index in range(3):
        target = f"{state.target}/control-{index}"
        obligation_id = f"obligation:control:{index}"
        state.obligations[obligation_id] = {
            "id": obligation_id,
            "claim_kind": "finding",
            "claim_class": "info_disclosure",
            "target": target,
            "method": "GET",
            "status": "accepted",
            "evidence_refs": ["ev-proof"],
            "decided_by": "platform",
            "report_fields": {},
        }

    ledger = build_canonical_domain_ledger(state)
    summary = ledger.summary()

    assert len(ledger.findings) == 1
    assert summary["accepted_verdict_count"] == 4
    assert summary["accepted_finding_verdict_count"] == 1
    assert summary["accepted_verdict_without_finding_count"] == 0
    assert summary["finding_contract_debt_count"] == 0


def test_reviewed_input_disposes_its_strong_evidence_opportunity() -> None:
    state = _state()
    target = "http://target.test/help"
    state.evidence_opportunities = [
        {
            "opportunity_id": "evidence-opportunity-reviewed",
            "target": target,
            "method": "GET",
            "parameter": "id",
            "fact_kinds": ["http_differential"],
            "evidence_refs": ["ev-reviewed"],
            "suggested_claim_classes": [],
        }
    ]
    state.applicability_records = [
        {
            "endpoint": target,
            "method": "GET",
            "location": "query",
            "name": "id",
            "classes": [],
            "narrowed": ["path_traversal"],
            "basis": ["ev-reviewed"],
            "reason": "The differential was not attributable to file traversal.",
        }
    ]

    ledger = build_canonical_domain_ledger(state)

    assert not any(
        debt.kind == "evidence_triage"
        and debt.target == target
        and debt.metadata.get("opportunity_id")
        == "evidence-opportunity-reviewed"
        for debt in ledger.coverage_debt
    )


def test_accepted_surface_suppresses_stale_proof_debt_from_an_alias() -> None:
    state = _state()
    state.obligations["obligation:stale-sqli"] = {
        "id": "obligation:stale-sqli",
        "claim_class": "sqli",
        "claim_kind": "finding",
        "target": state.target,
        "method": "GET",
        "parameter": "id",
        "status": "pending",
        "reason": "An obsolete broad claim was superseded.",
    }

    ledger = build_canonical_domain_ledger(state)

    assert not any(
        debt.kind == "proof"
        and debt.target == state.target
        and debt.mechanism_class == "sqli"
        for debt in ledger.coverage_debt
    )


def test_terminal_endpoint_review_disposes_a_stale_candidate_surface() -> None:
    state = _state()
    target = "http://target.test/files"
    state.target_state = {
        "candidate_surfaces": [
            {
                "url": target,
                "method": "POST",
                "parameter": "uploaded file",
                "category": "file_upload",
                "evidence_refs": ["ev-candidate"],
            }
        ]
    }
    state.obligations["obligation:files-reviewed"] = {
        "id": "obligation:files-reviewed",
        "claim_class": "info_disclosure",
        "claim_kind": "finding",
        "target": target,
        "method": "GET",
        "status": "accepted",
        "evidence_refs": ["ev-files"],
        "report_fields": {
            "title": "Directory listing",
            "description": "The target serves a directory index.",
            "risk_level": "low",
            "impact": "File names are disclosed.",
            "poc": "GET /files/",
            "remediation": "Disable directory indexes.",
        },
    }

    ledger = build_canonical_domain_ledger(state)

    assert not any(
        debt.kind == "surface_review"
        and debt.target == target
        and debt.metadata.get("basis") == "candidate_surface_unreviewed"
        for debt in ledger.coverage_debt
    )


def test_duplicate_not_attempted_obligation_cannot_override_accepted_verdict() -> None:
    state = _state()
    state.obligations["obligation:hypothesis:hyp-sqli:duplicate"] = {
        "id": "obligation:hypothesis:hyp-sqli:duplicate",
        "source_hypothesis_id": "hyp-sqli",
        "claim_class": "sqli",
        "target": "http://target.test/item",
        "status": "not_attempted",
        "duplicate_of": "obligation:hypothesis:hyp-sqli",
        "reason": "semantic duplicate",
    }

    ledger = build_canonical_domain_ledger(state)
    verdict = next(row for row in ledger.verdicts if row.hypothesis_id == "hyp-sqli")

    assert verdict.status == "accepted"
    assert len(ledger.findings) == 1
    assert not any(
        debt.kind == "proof"
        and debt.hypothesis_id == "hyp-sqli"
        for debt in ledger.coverage_debt
    )


def test_verified_cleanup_supersedes_a_blocked_artifact_review() -> None:
    artifact = "http://target.test/uploads/probe.php"
    mutation_id = "mutation-upload-probe"
    state = HostTargetLoopState(
        engagement_id="eng-cleanup-review",
        host_run_id="run-cleanup-review",
        target="http://target.test/",
        durable_mutations=[
            {
                "mutation_id": mutation_id,
                "turn_index": 10,
                "execution_status": "success",
                "cleanup_status": "verified",
                "cleanup_basis": "change_readback_rollback_verified",
                "baseline_verified": True,
                "change_verified": True,
                "rollback_verified": True,
                "restored_to_baseline": True,
                "endpoints": [artifact],
            }
        ],
        surface_review_records=[
            {
                "endpoint": artifact,
                "method": "POST",
                "disposition": "blocked",
                "basis": [f"durable_mutation {mutation_id}"],
                "reason": "cleanup had not yet been independently verified",
                "decided_by": "model",
            }
        ],
    )

    ledger = build_canonical_domain_ledger(state)

    assert not any(
        debt.kind == "surface_review" and debt.target == artifact
        for debt in ledger.coverage_debt
    )


def test_accepted_revision_does_not_inherit_missing_scope_from_a_lost_revision() -> None:
    state = _state()
    state.obligations["obligation:hypothesis:hyp-sqli:broad"] = {
        "id": "obligation:hypothesis:hyp-sqli:broad",
        "source_hypothesis_id": "hyp-sqli",
        "claim_class": "sqli",
        "claim_kind": "finding",
        "target": "http://target.test/item",
        "method": "GET",
        "parameter": "id",
        "status": "not_attempted",
        "missing": ["unsupported privilege-escalation impact"],
        "reason": "The original broad claim was not accepted.",
    }
    state.obligations["obligation:revision:hyp-sqli:accepted"] = {
        "id": "obligation:revision:hyp-sqli:accepted",
        "source_hypothesis_id": "hyp-sqli",
        "claim_class": "sqli",
        "claim_kind": "finding",
        "target": "http://target.test/item",
        "method": "GET",
        "parameter": "id",
        "status": "accepted",
        "evidence_refs": ["ev-proof"],
        "missing": [],
        "decided_by": "evidence_judge",
        "report_fields": {
            "title": "SQL injection",
            "description": "The id parameter reaches SQL.",
            "risk_level": "high",
            "impact": "The backend query result is readable.",
            "poc": "GET /item?id=payload",
            "remediation": "Use a parameterized query.",
        },
    }

    ledger = build_canonical_domain_ledger(state)
    verdict = next(row for row in ledger.verdicts if row.hypothesis_id == "hyp-sqli")

    assert verdict.status == "accepted"
    assert verdict.missing == ()
    assert len(ledger.findings) == 1


def test_accepted_verdict_keeps_judge_authority_when_limitations_remain() -> None:
    state = _state()
    state.obligations["obligation:hypothesis:hyp-limited"] = {
        "id": "obligation:hypothesis:hyp-limited",
        "source_hypothesis_id": "hyp-limited",
        "claim_class": "sqli",
        "claim_kind": "finding",
        "target": "http://target.test/limited",
        "method": "GET",
        "parameter": "id",
        "status": "accepted",
        "evidence_refs": ["ev-proof"],
        "missing": ["control and payload readback"],
        "decided_by": "evidence_judge",
        "report_fields": {
            "title": "SQL injection",
            "description": "The id parameter reaches SQL.",
            "risk_level": "high",
            "impact": "The backend query result is readable.",
            "poc": "GET /limited?id=payload",
            "remediation": "Use a parameterized query.",
        },
    }

    ledger = build_canonical_domain_ledger(state)
    verdict = next(row for row in ledger.verdicts if row.hypothesis_id == "hyp-limited")

    assert verdict.status == "accepted"
    assert verdict.missing == ("control and payload readback",)
    assert any(
        finding.target == "http://target.test/limited"
        and finding.title == "SQL injection"
        for finding in ledger.findings
    )


def test_accepted_verdict_without_evidence_cannot_become_a_finding() -> None:
    state = _state()
    state.obligations["obligation:hypothesis:hyp-unbound"] = {
        "id": "obligation:hypothesis:hyp-unbound",
        "source_hypothesis_id": "hyp-unbound",
        "claim_class": "sqli",
        "claim_kind": "finding",
        "target": "http://target.test/unbound",
        "method": "GET",
        "parameter": "id",
        "status": "accepted",
        "evidence_refs": [],
        "missing": [],
        "decided_by": "evidence_judge",
        "report_fields": {
            "title": "Unbound SQL injection",
            "description": "No target-bound evidence is cited.",
            "risk_level": "high",
            "impact": "The claim is not admissible.",
            "poc": "GET /unbound?id=payload",
            "remediation": "Use parameterized queries.",
        },
    }

    ledger = build_canonical_domain_ledger(state)

    assert not any(
        finding.target == "http://target.test/unbound"
        for finding in ledger.findings
    )
    assert any(
        debt.kind == "finding_contract" and "no target-bound evidence" in debt.reason
        for debt in ledger.coverage_debt
    )


def test_accepted_duplicate_hypotheses_collapse_to_one_canonical_truth() -> None:
    state = _state()
    duplicate_evidence = "ev-proof-duplicate"
    state.evidence_refs.append(duplicate_evidence)
    state.evidence_index[duplicate_evidence] = {
        "evidence_id": duplicate_evidence,
        "target_binding": {"url": state.target},
        "tool_id": "http_workflow",
        "kind": "http_differential",
        "summary": "An independent proof attempt reproduced the same SQL effect.",
        "agent_read": True,
    }
    duplicate_report_fields = {
        "title": "SQL injection duplicate",
        "description": "The id parameter reaches SQL.",
        "risk_level": "high",
        "impact": "The backend database is readable.",
        "poc": "GET /item?id=payload",
        "remediation": "Use a parameterized query.",
        "cvss": "7.5 (CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N)",
    }
    for suffix in ("a", "b"):
        hypothesis_id = f"hyp-sqli-{suffix}"
        obligation_id = f"obligation:hypothesis:{hypothesis_id}"
        state.hypotheses.append(
            {
                "id": hypothesis_id,
                "claim": "The id parameter reaches a SQL expression.",
                "claim_class": "sqli",
                "target": state.target,
                "method": "GET",
                "location": "query",
                "parameter": "id",
                "status": "accepted",
                "evidence_refs": [duplicate_evidence],
            }
        )
        row_report_fields = dict(duplicate_report_fields)
        if suffix == "b":
            row_report_fields["cvss"] = ""
        state.obligations[obligation_id] = {
            "id": obligation_id,
            "source_hypothesis_id": hypothesis_id,
            "claim_class": "sqli",
            "claim_kind": "finding",
            "target": state.target,
            "method": "GET",
            "parameter": "id",
            "status": "accepted",
            "evidence_refs": [duplicate_evidence],
            "decided_by": "evidence_judge",
            "reason": "The independent proof reproduced the SQL effect.",
            "report_fields": row_report_fields,
        }

    ledger = build_canonical_domain_ledger(state)
    summary = ledger.summary()
    sqli_verdicts = [row for row in ledger.verdicts if row.claim_class == "sqli"]

    assert len(sqli_verdicts) == 1
    assert len(ledger.findings) == 1
    assert summary["accepted_verdict_count"] == 1
    assert summary["accepted_finding_verdict_count"] == 1
    assert summary["accepted_verdict_without_finding_count"] == 0
    assert set(sqli_verdicts[0].evidence_refs) == {
        "ev-proof",
        duplicate_evidence,
    }
    assert len(sqli_verdicts[0].proof_attempt_ids) == 3
    assert ledger.findings[0].cvss.startswith("7.5")


def test_distinct_parameters_on_one_surface_remain_distinct_truths() -> None:
    state = _state()
    state.input_points.append(
        {
            "endpoint": state.target,
            "method": "GET",
            "location": "query",
            "name": "sort",
            "source_ref": "ev-proof",
        }
    )
    state.hypotheses.append(
        {
            "id": "hyp-sqli-sort",
            "claim": "The sort parameter reaches a SQL expression.",
            "claim_class": "sqli",
            "target": state.target,
            "method": "GET",
            "location": "query",
            "parameter": "sort",
            "status": "accepted",
            "evidence_refs": ["ev-proof"],
        }
    )
    state.obligations["obligation:hypothesis:hyp-sqli-sort"] = {
        "id": "obligation:hypothesis:hyp-sqli-sort",
        "source_hypothesis_id": "hyp-sqli-sort",
        "claim_class": "sqli",
        "claim_kind": "finding",
        "target": state.target,
        "method": "GET",
        "parameter": "sort",
        "status": "accepted",
        "evidence_refs": ["ev-proof"],
        "decided_by": "evidence_judge",
        "report_fields": {
            "title": "SQL injection in sort",
            "description": "The sort parameter reaches SQL.",
            "risk_level": "high",
            "impact": "The backend database is readable.",
            "poc": "GET /item?sort=payload",
            "remediation": "Use a parameterized query.",
        },
    }

    ledger = build_canonical_domain_ledger(state)
    sqli_verdicts = [row for row in ledger.verdicts if row.claim_class == "sqli"]
    sqli_findings = [row for row in ledger.findings if row.claim_class == "sqli"]

    assert {row.parameter for row in sqli_verdicts} == {"id", "sort"}
    assert {row.parameter for row in sqli_findings} == {"id", "sort"}


def test_accepted_claim_with_a_different_cwe_cannot_create_a_finding() -> None:
    state = _state()
    state.hypotheses = []
    state.input_points = []
    state.obligations = {}
    target = "http://" + "target.test/README.md"
    state.obligations["obligation:static-doc"] = {
        "claim_class": "sqli",
        "claim_kind": "finding",
        "target": target,
        "status": "accepted",
        "evidence_refs": ["ev-proof"],
        "report_fields": {"title": "Static documentation", "cwe": "CWE-200"},
    }
    ledger = build_canonical_domain_ledger(state)
    assert not [row for row in ledger.findings if row.claim_class == "sqli"]
    reason = next(row.reason for row in ledger.coverage_debt if row.kind == "finding_contract")
    assert "claim_class_report_cwe_mismatch:sqli:info_disclosure" in reason


def test_upload_fields_on_one_resource_are_one_finding_identity() -> None:
    target = "http://" + "target.test/upload"
    state = HostTargetLoopState(
        engagement_id="eng-upload-dedup",
        host_run_id="run-upload-dedup",
        target=target,
        obligations={},
    )
    fields = {"title": "Unrestricted upload", "cwe": "CWE-434"}
    for parameter in ("uploaded", "Upload"):
        obligation_id = "obligation:upload:" + parameter
        state.obligations[obligation_id] = {
            "claim_class": "file_upload",
            "claim_kind": "finding",
            "target": target,
            "method": "POST",
            "parameter": parameter,
            "status": "accepted",
            "evidence_refs": ["ev-" + parameter],
            "report_fields": fields,
        }
    ledger = build_canonical_domain_ledger(state)
    rows = [row for row in ledger.findings if row.claim_class == "file_upload"]
    assert len(rows) == 1
    assert rows[0].parameter == "uploaded"
    assert len(rows[0].merged_verdict_ids) == 2
    accepted_verdict_ids = {
        row.verdict_id
        for row in ledger.verdicts
        if row.status == "accepted" and row.claim_class == "file_upload"
    }
    assert accepted_verdict_ids.issubset(
        {rows[0].verdict_id, *rows[0].merged_verdict_ids}
    )


def test_implicit_and_parameterised_findings_coalesce_to_one_truth() -> None:
    state = _state()
    state.obligations["obligation:hypothesis:sqli-implicit"] = {
        "id": "obligation:hypothesis:sqli-implicit",
        "source_hypothesis_id": "hyp-sqli-implicit",
        "claim_class": "sqli",
        "claim_kind": "finding",
        "target": state.target,
        "method": "GET",
        "parameter": "",
        "status": "accepted",
        "evidence_refs": ["ev-proof"],
        "decided_by": "evidence_judge",
        "reason": "The same SQL injection was reported without repeating the parameter.",
        "report_fields": {
            "title": "SQL injection without parameter metadata",
            "description": "The id parameter reaches SQL.",
            "risk_level": "high",
            "impact": "The backend database is readable.",
            "poc": "GET /item?id=payload",
            "remediation": "Use a parameterized query.",
        },
    }

    ledger = build_canonical_domain_ledger(state)
    summary = ledger.summary()

    assert len(ledger.findings) == 1
    assert ledger.findings[0].parameter == "id"
    assert summary["accepted_verdict_without_finding_count"] == 0
    assert summary["finding_without_accepted_verdict_count"] == 0


def test_accepted_observation_is_not_a_finding_even_with_report_fields() -> None:
    state = HostTargetLoopState(
        engagement_id="eng",
        host_run_id="run",
        target="https://target.test",
        obligations={
            "ob-observe": {
                "status": "accepted",
                "claim_id": "claim-observe",
                "claim_kind": "observation",
                "target": "https://target.test/login",
                "method": "GET",
                "claim_class": "technology",
                "report_fields": {
                    "title": "Apache exposed",
                    "description": "Server banner names Apache",
                },
            }
        },
        evidence_index={
            "ev-1": {
                "tool_id": "curl_http_probe",
                "target_binding": {"url": "https://target.test/login"},
            }
        },
    )

    ledger = build_canonical_domain_ledger(state)
    summary = ledger.summary()

    assert ledger.findings == ()
    assert summary["accepted_verdict_count"] == 1
    assert summary["accepted_finding_verdict_count"] == 0
    assert summary["accepted_verdict_without_finding_count"] == 0
    assert summary["finding_contract_debt_count"] == 0


def test_resource_level_finding_deduplicates_synthetic_path_parameters() -> None:
    target = "http://target.test/config/config.inc.php.bak"
    state = HostTargetLoopState(
        engagement_id="eng",
        host_run_id="run",
        target="http://target.test/",
        evidence_refs=["ev-config"],
        evidence_index={
            "ev-config": {
                "tool_id": "curl_http_probe",
                "target_binding": {"url": target},
            }
        },
        obligations={
            "obligation:config-empty": {
                "status": "accepted",
                "claim_kind": "finding",
                "claim_class": "sensitive_information_disclosure",
                "target": target,
                "method": "GET",
                "parameter": "",
                "evidence_refs": ["ev-config"],
                "report_fields": {
                    "title": "Config disclosure",
                    "risk_level": "high",
                    "impact": "Credentials are readable.",
                    "poc": "GET /config/config.inc.php.bak",
                    "remediation": "Remove backup files.",
                },
            },
            "obligation:config-path": {
                "status": "accepted",
                "claim_kind": "finding",
                "claim_class": "sensitive_information_disclosure",
                "target": target,
                "method": "GET",
                "parameter": "path",
                "evidence_refs": ["ev-config"],
                "report_fields": {
                    "title": "Config disclosure duplicate",
                    "risk_level": "high",
                    "impact": "Credentials are readable.",
                    "poc": "GET /config/config.inc.php.bak",
                    "remediation": "Remove backup files.",
                },
            },
        },
    )

    ledger = build_canonical_domain_ledger(state)

    assert len(ledger.findings) == 1
    assert ledger.findings[0].claim_class == "info_disclosure"
    assert ledger.findings[0].parameter == ""
    assert ledger.summary()["accepted_verdict_without_finding_count"] == 0


def test_resource_level_finding_uses_explicit_backup_poc_as_canonical_subject() -> None:
    backup_target = "http://target.test/config/config.inc.php.bak"
    submitted_target = "http://target.test/config/config.inc.php"
    state = HostTargetLoopState(
        engagement_id="eng",
        host_run_id="run",
        target="http://target.test/",
        evidence_refs=["ev-backup", "ev-control"],
        evidence_index={
            "ev-backup": {
                "tool_id": "curl_http_probe",
                "target_binding": {"url": backup_target},
            },
            "ev-control": {
                "tool_id": "curl_http_probe",
                "target_binding": {"url": submitted_target},
            },
        },
        obligations={
            "obligation:backup": {
                "status": "accepted",
                "claim_kind": "finding",
                "claim_class": "info_disclosure",
                "target": backup_target,
                "method": "GET",
                "parameter": "",
                "evidence_refs": ["ev-backup", "ev-control"],
                "report_fields": {
                    "title": "Configuration backup disclosed",
                    "description": "The active PHP file executes, but its backup is served as source.",
                    "impact": "Database credentials are disclosed.",
                    "poc": "GET /config/config.inc.php.bak",
                    "remediation": "Remove backup files from the web root.",
                },
            },
            "obligation:misbound": {
                "status": "accepted",
                "claim_kind": "finding",
                "claim_class": "info_disclosure",
                "target": submitted_target,
                "method": "GET",
                "parameter": "file",
                "evidence_refs": ["ev-backup", "ev-control"],
                "report_fields": {
                    "title": "Configuration source disclosed via /config/config.inc.php.bak",
                    "description": "The active config.inc.php executes and returns no source bytes.",
                    "impact": "The backup exposes database credentials.",
                    "poc": "GET /config/config.inc.php.bak",
                    "remediation": "Remove backup files from the web root.",
                },
            },
        },
    )

    ledger = build_canonical_domain_ledger(state)

    assert [
        (finding.target, finding.parameter, len(finding.merged_verdict_ids))
        for finding in ledger.findings
    ] == [(backup_target, "", 3)]
    accepted_ids = {
        row.verdict_id
        for row in ledger.verdicts
        if row.status == "accepted" and row.claim_kind == "finding"
    }
    assert accepted_ids.issubset(
        {ledger.findings[0].verdict_id, *ledger.findings[0].merged_verdict_ids}
    )
    assert ledger.summary()["accepted_verdict_without_finding_count"] == 0


def test_r180_config_backup_aliases_collapse_under_the_live_trace() -> None:
    fixture = ROOT / "docs" / "history" / "runs" / "r180-final-state.json.gz"
    with gzip.open(fixture, "rt", encoding="utf-8-sig") as handle:
        payload = json.load(handle)
    state = HostTargetLoopState.model_validate(payload["state"])

    ledger = build_canonical_domain_ledger(state)

    assert len(ledger.findings) == 12
    assert not any(
        finding.target == "http://127.0.0.1:9100/config/config.inc.php"
        for finding in ledger.findings
    )
    backup = next(
        finding
        for finding in ledger.findings
        if finding.target == "http://127.0.0.1:9100/config/config.inc.php.bak"
    )
    assert len(backup.merged_verdict_ids) == 4
    accepted_ids = {
        row.verdict_id
        for row in ledger.verdicts
        if row.status == "accepted" and row.claim_kind == "finding"
    }
    bound_ids = {
        verdict_id
        for finding in ledger.findings
        for verdict_id in (finding.verdict_id, *finding.merged_verdict_ids)
    }
    assert accepted_ids.issubset(bound_ids)
    assert ledger.summary()["accepted_verdict_without_finding_count"] == 0


def test_r185_trace_keeps_setup_identity_through_claim_and_finding_projection() -> None:
    fixture = ROOT / "docs" / "history" / "runs" / "r185-final-state.json.gz"
    with gzip.open(fixture, "rt", encoding="utf-8") as handle:
        payload = json.load(handle)
    state = HostTargetLoopState.model_validate(payload["state"])

    ledger = build_canonical_domain_ledger(state)
    setup = [finding for finding in ledger.findings if "setup" in finding.target]

    assert len(setup) == 1
    assert setup[0].target == "http://127.0.0.1:9100/setup.php"
    assert setup[0].claim_class == "info_disclosure"
    users = [
        row
        for row in open_evidence_opportunities(state, limit=None)
        if row.get("target") == "http://127.0.0.1:9100/hackable/users"
    ]
    assert len(users) == 1
    assert users[0]["claim_ready"] is True
    assert users[0]["suggested_claim_classes"] == ["info_disclosure"]


def test_visited_static_endpoint_is_an_observation_not_bookkeeping_debt() -> None:
    state = _state()
    state.coverage_gaps = {
        **state.coverage_gaps,
        "unreviewed_visited_endpoints": [
            {"endpoint": "http://target.test/item", "method": "GET"}
        ],
    }

    ledger = build_canonical_domain_ledger(state)

    assert not any(
        debt.kind == "surface_review"
        and debt.target == "http://target.test/item"
        and debt.metadata.get("basis") == "visited_without_terminal_review"
        for debt in ledger.coverage_debt
    )


def test_terminal_surface_review_updates_the_canonical_visited_reading() -> None:
    state = _state()
    state.coverage_gaps = {
        **state.coverage_gaps,
        "unreviewed_visited_endpoints": [],
    }
    state.surface_review_records = [
        {
            "endpoint": "http://target.test/item",
            "method": "GET",
            "disposition": "tested",
            "basis": ["ev-proof"],
            "evidence_refs": ["ev-proof"],
            "reason": "The observed endpoint semantics were reviewed.",
        }
    ]

    ledger = build_canonical_domain_ledger(state)

    assert ledger.coverage_summary()["endpoint_surface_reviewed_count"] == 1
    surface = next(
        row
        for row in ledger.surface_facts
        if row.kind == "endpoint" and row.target == "http://target.test/item"
    )
    assert surface.review_status == "tested"
    assert surface.metadata["review_decider"] in {"", None}


def test_accepted_resource_level_finding_reviews_its_endpoint_without_an_input() -> None:
    state = _state()
    target = "http://target.test/config/config.inc.php.bak"
    state.hypotheses = [
        {
            "id": "hyp-info",
            "claim": "The response exposes application configuration bytes.",
            "claim_class": "info_disclosure",
            "target": target,
            "method": "GET",
            "parameter": "",
            "status": "accepted",
            "evidence_refs": ["ev-proof"],
        }
    ]
    state.obligations = {
        "obligation:info": {
            "id": "obligation:info",
            "source_hypothesis_id": "hyp-info",
            "claim_kind": "finding",
            "claim_class": "info_disclosure",
            "target": target,
            "method": "GET",
            "parameter": "",
            "status": "accepted",
            "evidence_refs": ["ev-proof"],
            "decided_by": "evidence_judge",
            "report_fields": {
                "title": "Configuration backup exposed",
                "description": "A backup configuration file is directly readable.",
                "risk_level": "high",
                "impact": "Application configuration can disclose secrets.",
                "poc": "GET /config/config.inc.php.bak HTTP/1.1",
                "remediation": "Remove backup files from the web root.",
            },
        }
    }
    state.discovered_endpoints = [{"endpoint": target, "method": "GET"}]
    state.visited_endpoints = [target]
    state.input_points = []
    state.coverage_gaps = {
        **state.coverage_gaps,
        "unreviewed_units": [],
        "unvisited_endpoints": [],
    }

    ledger = build_canonical_domain_ledger(state)

    assert not any(
        debt.kind == "surface_review" and debt.target == target
        for debt in ledger.coverage_debt
    )


def test_untriaged_strong_evidence_is_coverage_debt_until_model_uses_it() -> None:
    state = HostTargetLoopState(
        engagement_id="eng",
        host_run_id="run",
        target="http://target.test/",
        evidence_opportunities=[
            {
                "opportunity_id": "opp-1",
                "target": "http://target.test/item",
                "method": "GET",
                "parameter": "id",
                "fact_kinds": ["http_differential"],
                "evidence_refs": ["ev-diff"],
                "suggested_claim_classes": ["sqli"],
            }
        ],
    )

    ledger = build_canonical_domain_ledger(state)

    assert any(debt.kind == "evidence_triage" for debt in ledger.coverage_debt)
    state.hypotheses = [
        {
            "id": "hyp-novel",
            "claim": "A target-specific database reaction is the relevant mechanism.",
            "claim_class": "novel_database_reaction",
            "target": "http://target.test/item",
            "method": "GET",
            "parameter": "id",
            "status": "testing",
            "evidence_refs": ["ev-diff"],
        }
    ]

    linked = build_canonical_domain_ledger(state)

    assert not any(debt.kind == "evidence_triage" for debt in linked.coverage_debt)


def test_shared_artifact_does_not_consume_a_different_terminal_mechanism() -> None:
    target = "http://target.test/"
    state = HostTargetLoopState(
        engagement_id="eng",
        host_run_id="run",
        target=target,
        evidence_opportunities=[
            {
                "opportunity_id": "opp-weak-session",
                "target": target,
                "method": "GET",
                "parameter": "",
                "fact_kinds": [
                    "insecure_session_cookie",
                    "session_cookie_reading",
                ],
                "evidence_refs": ["ev-shared-browser-artifact"],
                "suggested_claim_classes": ["weak_session"],
            }
        ],
        obligations={
            "obligation:xss": {
                "id": "obligation:xss",
                "claim_class": "xss",
                "target": target,
                "status": "accepted",
                "evidence_refs": ["ev-shared-browser-artifact"],
            }
        },
    )

    ledger = build_canonical_domain_ledger(state)

    assert any(debt.kind == "evidence_triage" for debt in ledger.coverage_debt)

    state.hypotheses = [
        {
            "id": "hyp-weak-session",
            "claim_class": "weak_session",
            "target": target,
            "status": "testing",
            "evidence_refs": ["ev-shared-browser-artifact"],
        }
    ]
    linked = build_canonical_domain_ledger(state)

    assert not any(debt.kind == "evidence_triage" for debt in linked.coverage_debt)


def test_explicit_opportunity_claim_consumes_an_unknown_mechanism() -> None:
    state = HostTargetLoopState(
        engagement_id="eng",
        host_run_id="run",
        target="http://target.test/",
        evidence_opportunities=[
            {
                "opportunity_id": "opp-unknown",
                "target": "http://target.test/item",
                "method": "POST",
                "parameter": "state",
                "fact_kinds": ["http_differential"],
                "evidence_refs": ["ev-shared"],
                "suggested_claim_classes": ["sqli"],
            }
        ],
        obligations={
            "obligation:novel": {
                "id": "obligation:novel",
                "claim_class": "novel_state_machine_confusion",
                "target": "http://target.test/item",
                "parameter": "state",
                "status": "accepted",
                "source_opportunity_id": "opp-unknown",
                "evidence_refs": ["ev-shared"],
            }
        },
    )

    ledger = build_canonical_domain_ledger(state)

    assert not any(debt.kind == "evidence_triage" for debt in ledger.coverage_debt)


def test_refuted_overclaim_does_not_consume_a_narrower_evidence_opportunity() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-r169-upload-refuted",
        host_run_id="run-r169-upload-refuted",
        target="http://target.test/",
        evidence_opportunities=[
            {
                "opportunity_id": "opp-upload",
                "target": "http://target.test/upload",
                "method": "POST",
                "parameter": "uploaded",
                "fact_kinds": [
                    "upload_acceptance",
                    "upload_readback",
                    "upload_cleanup_verified",
                ],
                "evidence_refs": ["ev-upload"],
                "suggested_claim_classes": ["file_upload"],
            }
        ],
        obligations={
            "obligation:overclaim": {
                "id": "obligation:overclaim",
                "claim_class": "file_upload",
                "target": "http://target.test/upload",
                "parameter": "uploaded",
                "status": "refuted",
                "source_opportunity_id": "opp-upload",
                "evidence_refs": ["ev-upload"],
            }
        },
    )

    ledger = build_canonical_domain_ledger(state)

    assert any(debt.kind == "evidence_triage" for debt in ledger.coverage_debt)

    state.obligations["obligation:narrow"] = {
        "id": "obligation:narrow",
        "claim_class": "file_upload",
        "target": "http://target.test/upload",
        "parameter": "uploaded",
        "status": "accepted",
        "source_opportunity_id": "opp-upload",
        "evidence_refs": ["ev-upload"],
    }
    consumed = build_canonical_domain_ledger(state)

    assert not any(debt.kind == "evidence_triage" for debt in consumed.coverage_debt)


def test_model_applicability_disposition_consumes_matching_triage_evidence() -> None:
    target = "http://target.test/help.php"
    state = HostTargetLoopState(
        engagement_id="eng",
        host_run_id="run",
        target="http://target.test/",
        evidence_opportunities=[
            {
                "opportunity_id": "opp-help",
                "target": target,
                "method": "GET",
                "parameter": "id",
                "fact_kinds": ["http_differential"],
                "evidence_refs": ["ev-control", "ev-payload"],
                "suggested_claim_classes": ["path_traversal"],
            }
        ],
        applicability_records=[
            {
                "endpoint": target,
                "method": "GET",
                "location": "query",
                "name": "id",
                "classes": [],
                "narrowed": ["path_traversal"],
                "basis": ["http_differential"],
                "reason": "The traversal selector produced no file readback.",
                "decided_by": "model",
            }
        ],
    )

    ledger = build_canonical_domain_ledger(state)

    assert not any(debt.kind == "evidence_triage" for debt in ledger.coverage_debt)


def test_applicability_disposition_cannot_consume_unrelated_or_tool_evidence() -> None:
    target = "http://target.test/help.php"

    def state_with(record: dict[str, object]) -> HostTargetLoopState:
        return HostTargetLoopState(
            engagement_id="eng",
            host_run_id="run",
            target="http://target.test/",
            evidence_opportunities=[
                {
                    "opportunity_id": "opp-help",
                    "target": target,
                    "method": "GET",
                    "parameter": "id",
                    "fact_kinds": ["http_differential"],
                    "evidence_refs": ["ev-control", "ev-payload"],
                    "suggested_claim_classes": ["path_traversal"],
                }
            ],
            applicability_records=[record],
        )

    base: dict[str, object] = {
        "endpoint": target,
        "method": "GET",
        "location": "query",
        "name": "id",
        "classes": [],
        "narrowed": ["path_traversal"],
        "basis": ["ev-control", "ev-payload"],
        "reason": "The traversal selector produced no file readback.",
        "decided_by": "model",
    }
    variants = [
        {**base, "name": "page"},
        {**base, "method": "POST"},
        {**base, "narrowed": ["open_redirect"]},
        {**base, "basis": ["ev-unrelated"]},
        {**base, "reason": ""},
        {**base, "decided_by": "tool_effect"},
    ]

    for record in variants:
        ledger = build_canonical_domain_ledger(state_with(record))
        assert any(
            debt.kind == "evidence_triage" for debt in ledger.coverage_debt
        ), record


def test_duplicate_triage_evidence_collapses_only_for_the_same_input() -> None:
    target = "http://target.test/xss-s"
    state = HostTargetLoopState(
        engagement_id="eng",
        host_run_id="run",
        target="http://target.test/",
        evidence_opportunities=[
            {
                "opportunity_id": f"opp-{index}",
                "target": target,
                "method": "POST",
                "parameter": "txtName",
                "fact_kinds": ["browser_execution"],
                "evidence_refs": [f"ev-{index}"],
                "suggested_claim_classes": ["xss"],
            }
            for index in range(1, 4)
        ],
    )

    ledger = build_canonical_domain_ledger(state)
    triage = [
        debt for debt in ledger.coverage_debt if debt.kind == "evidence_triage"
    ]

    assert len(triage) == 1
    assert set(triage[0].metadata["evidence_refs"]) == {"ev-1", "ev-2", "ev-3"}
    assert len(triage[0].metadata["merged_debt_ids"]) == 3
    assert triage[0].metadata["opportunity_ids"] == ["opp-1", "opp-2", "opp-3"]


def test_distinct_parameters_remain_distinct_triage_work() -> None:
    target = "http://target.test/xss-s"
    state = HostTargetLoopState(
        engagement_id="eng",
        host_run_id="run",
        target="http://target.test/",
        evidence_opportunities=[
            {
                "opportunity_id": f"opp-{name}",
                "target": target,
                "method": "POST",
                "parameter": name,
                "fact_kinds": ["browser_execution"],
                "evidence_refs": [f"ev-{name}"],
                "suggested_claim_classes": ["xss"],
            }
            for name in ("txtName", "mtxMessage")
        ],
    )

    ledger = build_canonical_domain_ledger(state)
    triage = [
        debt for debt in ledger.coverage_debt if debt.kind == "evidence_triage"
    ]

    assert len(triage) == 2
    assert {row.metadata["parameter"] for row in triage} == {
        "txtName",
        "mtxMessage",
    }


def test_resource_level_evidence_collapses_request_parameter_noise() -> None:
    target = "http://target.test/"
    state = HostTargetLoopState(
        engagement_id="eng",
        host_run_id="run",
        target=target,
        evidence_opportunities=[
            {
                "opportunity_id": f"opp-{parameter or 'root'}",
                "target": target,
                "method": "GET",
                "parameter": parameter,
                "fact_kinds": [
                    "browser_execution",
                    "insecure_session_cookie",
                    "session_cookie_reading",
                    *(["html_execution_sink"] if index == 1 else []),
                ],
                "evidence_refs": [f"ev-{parameter or 'root'}"],
                "suggested_claim_classes": ["weak_session"],
            }
            for index, parameter in enumerate(("", "name", "default", "phrase"))
        ],
    )

    ledger = build_canonical_domain_ledger(state)
    triage = [
        debt for debt in ledger.coverage_debt if debt.kind == "evidence_triage"
    ]

    assert len(triage) == 1
    assert len(triage[0].metadata["merged_debt_ids"]) == 4


def test_duplicate_mechanisms_collapse_only_with_the_same_method() -> None:
    rows = [
        CoverageDebt(
            debt_id=f"mechanism-{index}",
            kind="mechanism",
            target="http://target.test/xss",
            mechanism_class="xss",
            metadata={
                "units": [{"method": "GET", "name": name}],
                "observed_basis": [name],
            },
        )
        for index, name in enumerate(("name", "message"), 1)
    ]

    merged = _merge_coverage_debts(rows)

    assert len(merged) == 1
    assert [row["name"] for row in merged[0].metadata["units"]] == [
        "name",
        "message",
    ]
    assert merged[0].metadata["observed_basis"] == ["name", "message"]


def test_mechanism_debt_preserves_method_boundaries() -> None:
    rows = [
        CoverageDebt(
            debt_id=f"mechanism-{method}",
            kind="mechanism",
            target="http://target.test/javascript",
            mechanism_class="xss",
            metadata={
                "units": [
                    {"method": method, "location": location, "name": "phrase"}
                ]
            },
        )
        for method, location in (("GET", "query"), ("POST", "body_form"))
    ]

    merged = _merge_coverage_debts(rows)

    assert len(merged) == 2
    assert {
        row.metadata["units"][0]["method"] for row in merged
    } == {"GET", "POST"}


def test_client_execution_disposition_covers_same_sink_across_transport_methods() -> None:
    target = "http://target.test/csp"
    state = HostTargetLoopState(
        engagement_id="eng-client-sink-disposition",
        host_run_id="run-client-sink-disposition",
        target=target,
        input_points=[
            {
                "endpoint": target,
                "method": "GET",
                "location": "query",
                "name": "include",
            },
            {
                "endpoint": target,
                "method": "POST",
                "location": "body_form",
                "name": "include",
            },
        ],
        applicability_records=[
            {
                "endpoint": target,
                "method": "GET",
                "location": "query",
                "name": "include",
                "classes": [],
                "narrowed": ["xss"],
                "basis": ["tested_negative", "ev-browser"],
                "reason": "Browser execution was absent from the rendered sink.",
            }
        ],
    )

    ledger = build_canonical_domain_ledger(state)
    unresolved_xss = [
        debt
        for debt in ledger.coverage_debt
        if debt.kind == "mechanism"
        and debt.mechanism_class == "xss"
        and debt.target == target
    ]

    assert unresolved_xss == []
    assert ledger.resolved_mechanism_candidate_count >= 2


def test_static_document_link_is_not_an_unvisited_executable_surface() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-static-surface",
        host_run_id="run-static-surface",
        target="http://target.test/",
        discovered_endpoints=[
            {
                "endpoint": "http://target.test/docs/guide.pdf",
                "method": "GET",
                "source_ref": "ev-doc-link",
            },
            {
                "endpoint": "http://target.test/csp/MYCSPMARK8",
                "method": "GET",
                "source_ref": "ev-reflected-marker",
            },
            {
                "endpoint": "http://target.test/csp/r117cspmarker",
                "method": "GET",
                "source_ref": "ev-reflected-lowercase-marker",
            },
            {
                "endpoint": "http://target.test/account/settings",
                "method": "GET",
                "source_ref": "ev-app-link",
            },
        ],
        visited_endpoints=["http://target.test/docs/guide.pdf"],
    )

    ledger = build_canonical_domain_ledger(state)
    endpoint_debt = [
        debt for debt in ledger.coverage_debt if debt.kind == "endpoint_visit"
    ]

    assert {debt.target for debt in endpoint_debt} == {
        "http://target.test/account/settings"
    }
    assert not any(
        debt.kind == "surface_review" and debt.target.endswith("guide.pdf")
        for debt in ledger.coverage_debt
    )


def test_terminal_narrow_revision_supersedes_broad_source_proof_debt() -> None:
    target = "http://target.test/vulnerabilities/fi"
    state = HostTargetLoopState(
        engagement_id="eng-revision-supersede",
        host_run_id="run-revision-supersede",
        target="http://target.test/",
        obligations={
            "obligation:broad": {
                "id": "obligation:broad",
                "claim_kind": "finding",
                "claim_class": "path_traversal",
                "target": target,
                "method": "GET",
                "parameter": "page",
                "status": "not_attempted",
                "superseded_by": "obligation:narrow",
                "evidence_refs": ["ev-fi"],
            },
            "obligation:narrow": {
                "id": "obligation:narrow",
                "claim_kind": "finding",
                "claim_class": "path_traversal",
                "target": target,
                "method": "GET",
                "parameter": "page",
                "status": "accepted",
                "evidence_refs": ["ev-fi"],
            },
        },
    )

    ledger = build_canonical_domain_ledger(state)
    proof_debt = [debt for debt in ledger.coverage_debt if debt.kind == "proof"]

    assert proof_debt == []


def test_refuted_source_hypothesis_closes_only_its_mirrored_broad_debt() -> None:
    target = "http://target.test/vulnerabilities/fi"
    state = HostTargetLoopState(
        engagement_id="eng-refuted-source",
        host_run_id="run-refuted-source",
        target="http://target.test/",
        hypotheses=[
            {
                "id": "claim-broad",
                "claim_class": "path_traversal",
                "target": target,
                "method": "GET",
                "parameter": "page",
                "status": "refuted",
                "evidence_refs": ["ev-control", "ev-payload"],
            }
        ],
        obligations={
            "obligation:broad": {
                "id": "obligation:broad",
                "source_hypothesis_id": "claim-broad",
                "claim_kind": "finding",
                "claim_class": "path_traversal",
                "target": target,
                "method": "GET",
                "parameter": "page",
                "status": "not_attempted",
            },
            "obligation:revision": {
                "id": "obligation:revision",
                "source_obligation_id": "obligation:broad",
                "revision_required": True,
                "claim_kind": "finding",
                "claim_class": "path_traversal",
                "target": target,
                "method": "GET",
                "parameter": "page",
                "status": "not_attempted",
            },
        },
    )

    ledger = build_canonical_domain_ledger(state)
    proof_debt_ids = {
        debt.debt_id for debt in ledger.coverage_debt if debt.kind == "proof"
    }

    assert _stable_id("debt", "proof", "obligation:broad") not in proof_debt_ids
    assert _stable_id("debt", "proof", "obligation:revision") in proof_debt_ids


def test_equivalent_evidence_on_the_same_mechanism_does_not_leave_triage_debt() -> None:
    target = "http://target.test/item"
    state = HostTargetLoopState(
        engagement_id="eng",
        mission_id="mission",
        host_run_id="run",
        target="http://target.test/",
        hypotheses=[
            {
                "id": "hyp-command",
                "claim_class": "command_injection",
                "target": target,
                "method": "POST",
                "parameter": "ip",
                "status": "accepted",
                "evidence_refs": ["ev-command-primary"],
            }
        ],
        evidence_opportunities=[
            {
                "opportunity_id": "opp-command-duplicate",
                "target": target,
                "method": "POST",
                "parameter": "ip",
                "fact_kinds": ["command_output"],
                "evidence_refs": ["ev-command-duplicate"],
                "suggested_claim_classes": ["command_injection"],
            }
        ],
    )

    ledger = build_canonical_domain_ledger(state)

    assert not any(debt.kind == "evidence_triage" for debt in ledger.coverage_debt)


def test_model_attribution_of_one_parameter_does_not_hide_another_parameter() -> None:
    target = "http://target.test/item"
    state = HostTargetLoopState(
        engagement_id="eng",
        host_run_id="run",
        target="http://target.test/",
        hypotheses=[
            {
                "id": "hyp-command-primary",
                "claim_class": "command_injection",
                "target": target,
                "method": "POST",
                "parameter": "ip",
                "status": "accepted",
                "evidence_refs": ["ev-command-primary"],
            }
        ],
        evidence_opportunities=[
            {
                "opportunity_id": "opp-second-parameter",
                "target": target,
                "method": "POST",
                "parameter": "host",
                "fact_kinds": ["command_output"],
                "evidence_refs": ["ev-command-second"],
                "suggested_claim_classes": ["command_injection"],
            }
        ],
    )

    ledger = build_canonical_domain_ledger(state)

    assert any(debt.kind == "evidence_triage" for debt in ledger.coverage_debt)


def test_tested_surface_review_does_not_consume_vulnerability_evidence() -> None:
    target = "http://target.test/setup.php"
    state = HostTargetLoopState(
        engagement_id="eng",
        host_run_id="run",
        target="http://target.test/",
        evidence_opportunities=[
            {
                "opportunity_id": "opp-setup",
                "target": target,
                "method": "GET",
                "fact_kinds": ["setup-surface-exposure"],
                "evidence_refs": ["ev-setup"],
                "suggested_claim_classes": ["info_disclosure"],
            }
        ],
        surface_review_records=[
            {
                "endpoint": target,
                "method": "GET",
                "disposition": "tested",
                "basis": ["ev-setup"],
                "reason": "The page was visited.",
            }
        ],
    )

    tested = build_canonical_domain_ledger(state)

    assert any(debt.kind == "evidence_triage" for debt in tested.coverage_debt)

    state.surface_review_records[0].update(
        {
            "disposition": "not_applicable",
            "reason": "The setup UI is disabled and exposes no deployment state.",
        }
    )
    dispositioned = build_canonical_domain_ledger(state)

    assert not any(
        debt.kind == "evidence_triage" for debt in dispositioned.coverage_debt
    )


def test_not_attempted_and_inconclusive_do_not_close_security_coverage() -> None:
    target = "http://target.test/item"
    unit = {
        "endpoint": target,
        "method": "GET",
        "location": "query",
        "name": "next",
    }
    state = HostTargetLoopState(
        engagement_id="eng",
        host_run_id="run",
        target="http://target.test/",
        input_points=[unit],
        applicability_records=[
            {
                **unit,
                "classes": ["open_redirect"],
                "basis": ["observed redirect parameter"],
                "reason": "The redirect sink has not been proven or refuted.",
                "decided_by": "model",
            }
        ],
        obligations={
            "obligation:not-attempted": {
                "id": "obligation:not-attempted",
                "claim_class": "open_redirect",
                "target": target,
                "method": "GET",
                "parameter": "next",
                "status": "not_attempted",
                "reason": "budget exhausted",
            },
            "obligation:inconclusive": {
                "id": "obligation:inconclusive",
                "claim_class": "open_redirect",
                "target": target,
                "method": "GET",
                "parameter": "next",
                "status": "inconclusive",
                "reason": "the control was ambiguous",
            },
        },
    )

    ledger = build_canonical_domain_ledger(state)

    assert any(
        debt.kind == "mechanism"
        and debt.mechanism_class == "open_redirect"
        for debt in ledger.coverage_debt
    )
    assert len(
        [debt for debt in ledger.coverage_debt if debt.kind == "proof"]
    ) >= 1


def test_input_surface_review_status_is_derived_from_typed_receipts() -> None:
    unit = {
        "endpoint": "http://target.test/search",
        "method": "POST",
        "location": "body_form",
        "name": "q",
    }
    state = HostTargetLoopState(
        engagement_id="eng",
        host_run_id="run",
        target="http://target.test/",
        input_points=[unit],
        applicability_records=[
            {
                **unit,
                "classes": ["auth"],
                "basis": ["successful_target_observation", "ev-search"],
                "reason": "A target-bound request exercised this field.",
                "decided_by": "tool_effect",
            }
        ],
    )

    ledger = build_canonical_domain_ledger(state)
    surface = next(row for row in ledger.surface_facts if row.kind == "input")

    assert surface.review_status == "reviewed"
    assert not any(
        debt.kind == "surface_review"
        and debt.metadata.get("basis") == "unreviewed_input"
        for debt in ledger.coverage_debt
    )
    assert not any(
        debt.kind == "mechanism" and debt.mechanism_class == "auth"
        for debt in ledger.coverage_debt
    )


def test_surface_semantics_are_debt_until_the_model_narrows_them() -> None:
    unit = {
        "endpoint": "http://target.test/fetch",
        "method": "POST",
        "location": "body_form",
        "name": "url",
        "declared_type": "text",
    }
    state = HostTargetLoopState(
        engagement_id="eng",
        host_run_id="run",
        target="http://target.test/",
        input_points=[unit],
    )

    ledger = build_canonical_domain_ledger(state)
    mechanisms = {
        debt.mechanism_class
        for debt in ledger.coverage_debt
        if debt.kind == "mechanism"
    }

    assert {"open_redirect", "ssrf"}.issubset(mechanisms)
    assert all(
        "surface_semantics" in debt.metadata.get("origins", ())
        for debt in ledger.coverage_debt
        if debt.kind == "mechanism"
    )

    state.applicability_records = [
        {
            **unit,
            "classes": [],
            "narrowed": ["open_redirect", "ssrf"],
            "basis": ["observed URL field", "ev-fetch-control"],
            "reason": "The field rejects non-relative URLs in the observed control.",
            "decided_by": "model",
        }
    ]
    narrowed = build_canonical_domain_ledger(state)

    assert not any(
        debt.kind == "mechanism" and debt.mechanism_class in {"open_redirect", "ssrf"}
        for debt in narrowed.coverage_debt
    )

    state.applicability_records[0]["basis"] = ["settlement_tool_policy"]
    state.applicability_records[0]["reason"] = (
        "The proof tools are frozen in settlement."
    )
    blocked = build_canonical_domain_ledger(state)

    assert {
        debt.mechanism_class
        for debt in blocked.coverage_debt
        if debt.kind == "mechanism"
    } >= {"open_redirect", "ssrf"}


def test_terminal_finding_for_one_method_does_not_review_the_same_name_on_another_method() -> None:
    endpoint = "http://target.test/profile"
    get_unit = {
        "endpoint": endpoint,
        "method": "GET",
        "location": "query",
        "name": "role",
    }
    post_unit = {
        "endpoint": endpoint,
        "method": "POST",
        "location": "body_form",
        "name": "role",
    }
    state = HostTargetLoopState(
        engagement_id="eng-method-identity",
        host_run_id="run-method-identity",
        target="http://target.test/",
        input_points=[get_unit, post_unit],
        hypotheses=[
            {
                "id": "hyp-get-role",
                "claim": "The GET role value is trusted.",
                "claim_class": "access_control",
                "target": endpoint,
                "method": "GET",
                "location": "query",
                "parameter": "role",
                "status": "accepted",
                "evidence_refs": ["ev-get"],
            }
        ],
    )

    ledger = build_canonical_domain_ledger(state)

    surfaces = {
        (row.method, row.name): row
        for row in ledger.surface_facts
        if row.kind == "input"
    }
    assert surfaces[("GET", "role")].review_status == "reviewed"
    assert surfaces[("POST", "role")].review_status != "reviewed"
    assert any(
        debt.kind == "surface_review"
        and debt.metadata.get("basis") == "unreviewed_input"
        and debt.metadata.get("unit", {}).get("method") == "POST"
        for debt in ledger.coverage_debt
    )


def test_upload_finding_inherits_the_only_semantic_request_subject() -> None:
    endpoint = "http://target.test/upload"
    state = HostTargetLoopState(
        engagement_id="eng-subject-inference",
        host_run_id="run-subject-inference",
        target="http://target.test/",
        input_points=[
            {
                "endpoint": endpoint,
                "method": "POST",
                "location": "upload",
                "name": "uploaded",
                "declared_type": "file",
            }
        ],
        obligations={
            "obligation:upload": {
                "id": "obligation:upload",
                "claim_kind": "finding",
                "claim_class": "file_upload",
                "target": endpoint,
                "method": "GET",
                "parameter": "",
                "status": "accepted",
                "evidence_refs": ["ev-upload"],
                "report_fields": {
                    "title": "Arbitrary file upload",
                    "risk_level": "high",
                    "impact": "Uploaded PHP executes.",
                    "poc": "POST /upload",
                    "remediation": "Validate uploads.",
                },
            }
        },
        evidence_refs=["ev-upload"],
        evidence_index={
            "ev-upload": {
                "tool_id": "http_state_change_workflow",
                "target_binding": {"url": endpoint},
                "agent_read": True,
            }
        },
    )

    ledger = build_canonical_domain_ledger(state)

    assert ledger.findings[0].method == "POST"
    assert ledger.findings[0].parameter == "uploaded"
    assert any(
        row.kind == "input"
        and row.method == "POST"
        and row.name == "uploaded"
        and row.review_status == "reviewed"
        for row in ledger.surface_facts
    )
    assert not any(
        debt.kind == "surface_review"
        and debt.metadata.get("unit", {}).get("name") == "uploaded"
        for debt in ledger.coverage_debt
    )
    assert not any(
        debt.kind == "mechanism" and debt.mechanism_class == "file_upload"
        for debt in ledger.coverage_debt
    )


def test_corrected_verdict_subject_does_not_review_the_raw_wrong_method() -> None:
    endpoint = "http://target.test/upload"
    state = HostTargetLoopState(
        engagement_id="eng-subject-authority",
        host_run_id="run-subject-authority",
        target="http://target.test/",
        input_points=[
            {
                "endpoint": endpoint,
                "method": "GET",
                "location": "query",
                "name": "q",
                "declared_type": "text",
            },
            {
                "endpoint": endpoint,
                "method": "POST",
                "location": "upload",
                "name": "q",
                "declared_type": "file",
            },
        ],
        obligations={
            "obligation:upload": {
                "id": "obligation:upload",
                "claim_kind": "finding",
                "claim_class": "file_upload",
                "target": endpoint,
                "method": "GET",
                "parameter": "q",
                "status": "accepted",
                "evidence_refs": ["ev-upload"],
                "report_fields": {
                    "title": "Arbitrary file upload",
                    "impact": "Uploaded content executes.",
                    "poc": "POST /upload",
                    "remediation": "Validate uploads.",
                },
            }
        },
        evidence_refs=["ev-upload"],
        evidence_index={
            "ev-upload": {
                "tool_id": "http_state_change_workflow",
                "target_binding": {"url": endpoint},
                "agent_read": True,
            }
        },
    )

    ledger = build_canonical_domain_ledger(state)
    surfaces = {
        (row.method, row.name): row.review_status
        for row in ledger.surface_facts
        if row.kind == "input"
    }

    assert ledger.findings[0].method == "POST"
    assert surfaces[("POST", "q")] == "reviewed"
    assert surfaces[("GET", "q")] == "unreviewed"
    assert any(
        debt.kind == "surface_review"
        and debt.metadata.get("unit", {}).get("method") == "GET"
        for debt in ledger.coverage_debt
    )


def test_free_text_channel_descriptors_do_not_create_duplicate_findings() -> None:
    endpoint = "http://target.test/item"
    state = HostTargetLoopState(
        engagement_id="eng-subject-dedup",
        host_run_id="run-subject-dedup",
        target="http://target.test/",
        obligations={
            "obligation:security-plain": {
                "id": "obligation:security-plain",
                "claim_kind": "finding",
                "claim_class": "client_side_security_control",
                "target": endpoint,
                "method": "GET",
                "parameter": "security",
                "status": "accepted",
                "evidence_refs": ["ev-security"],
                "report_fields": {"title": "Client security control", "impact": "downgrade", "poc": "cookie", "remediation": "server-side state"},
            },
            "obligation:security-described": {
                "id": "obligation:security-described",
                "claim_kind": "finding",
                "claim_class": "client_side_security_control",
                "target": endpoint,
                "method": "GET",
                "parameter": "security (cookie) with id (query)",
                "status": "accepted",
                "evidence_refs": ["ev-security"],
                "report_fields": {"title": "Client security control", "impact": "downgrade", "poc": "cookie", "remediation": "server-side state"},
            },
        },
        evidence_refs=["ev-security"],
        evidence_index={"ev-security": {"tool_id": "browser_verify", "target_binding": {"url": endpoint}, "agent_read": True}},
    )

    ledger = build_canonical_domain_ledger(state)

    assert len(ledger.findings) == 1
    assert ledger.findings[0].parameter == "security"


def test_weak_session_findings_ignore_incidental_form_parameters() -> None:
    target = "http://target.test/"
    obligations = {
        f"obligation:weak-{parameter}": {
            "id": f"obligation:weak-{parameter}",
            "source_hypothesis_id": f"weak-{parameter}",
            "claim_kind": "finding",
            "claim_class": "weak_session",
            "target": target,
            "method": "GET",
            "parameter": parameter,
            "status": "accepted",
            "evidence_refs": [f"ev-{parameter}"],
            "decided_by": "evidence_judge",
            "reason": "The cookie lacks secure transport/isolation attributes.",
            "report_fields": {
                "title": "Weak session cookie",
                "description": "PHPSESSID lacks Secure and HttpOnly.",
                "risk_level": "low",
                "impact": "Origin script can read the cookie.",
                "poc": "document.cookie",
                "remediation": "Set Secure and HttpOnly.",
            },
        }
        for parameter in ("default", "include", "phpsessid")
    }
    state = HostTargetLoopState(
        engagement_id="eng-weak-dedupe",
        host_run_id="run-weak-dedupe",
        target=target,
        obligations=obligations,
    )

    ledger = build_canonical_domain_ledger(state)

    assert len(ledger.findings) == 1
    assert ledger.findings[0].claim_class == "weak_session"
    assert ledger.findings[0].parameter == ""


def test_resource_applicability_disposition_batches_mechanism_review() -> None:
    endpoint = "http://target.test/fetch"
    state = HostTargetLoopState(
        engagement_id="eng-resource-review",
        host_run_id="run-resource-review",
        target="http://target.test/",
        evidence_refs=["ev-resource-review"],
        input_points=[
            {
                "endpoint": endpoint,
                "method": "POST",
                "location": "body_form",
                "name": "url",
                "declared_type": "text",
            },
            {
                "endpoint": endpoint,
                "method": "POST",
                "location": "body_form",
                "name": "target",
                "declared_type": "text",
            },
        ],
        applicability_records=[
            {
                "endpoint": endpoint,
                "method": "POST",
                "location": "resource",
                "name": "open_redirect",
                "classes": ["open_redirect", "ssrf"],
                "narrowed": ["open_redirect", "ssrf"],
                "basis": ["ev-resource-review"],
                "reason": "Control requests showed local navigation without redirect or fetch effects.",
                "decided_by": "model",
            }
        ],
    )

    ledger = build_canonical_domain_ledger(state)

    assert not any(
        debt.kind == "mechanism"
        and debt.target == endpoint
        and debt.mechanism_class in {"open_redirect", "ssrf"}
        for debt in ledger.coverage_debt
    )


def test_verified_cleanup_supersedes_prior_mutation_on_same_resource() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-mutation-supersession",
        host_run_id="run-mutation-supersession",
        target="http://target.test/",
        durable_mutations=[
            {
                "mutation_id": "unresolved-upload",
                "turn_index": 4,
                "cleanup_status": "unresolved",
                "endpoints": [
                    "http://target.test/upload",
                    "http://target.test/files/probe.php",
                    "http://target.test/exec",
                ],
            },
            {
                "mutation_id": "verified-cleanup",
                "turn_index": 7,
                "cleanup_status": "verified",
                "restored_to_baseline": True,
                "endpoints": [
                    "http://target.test/exec",
                    "http://target.test/files/probe.php",
                ],
            },
        ],
    )

    ledger = build_canonical_domain_ledger(state)

    assert not any(debt.kind == "mutation" for debt in ledger.coverage_debt)


def test_model_surface_review_triages_opportunity_with_exact_evidence() -> None:
    target = "http://target.test/help.php"
    state = HostTargetLoopState(
        engagement_id="eng-opportunity-review",
        host_run_id="run-opportunity-review",
        target="http://target.test/",
        evidence_refs=["ev-help"],
        evidence_opportunities=[
            {
                "opportunity_id": "opp-help",
                "target": target,
                "method": "GET",
                "fact_kinds": ["http_response"],
                "evidence_refs": ["ev-help"],
                "suggested_claim_classes": ["info_disclosure"],
            }
        ],
        surface_review_records=[
            {
                "endpoint": target,
                "method": "GET",
                "disposition": "not_applicable",
                "basis": ["ev-help"],
                "evidence_refs": ["ev-help"],
                "reason": "The response is an empty non-sensitive page.",
                "decided_by": "model",
            }
        ],
    )

    ledger = build_canonical_domain_ledger(state)

    assert not any(debt.kind == "evidence_triage" for debt in ledger.coverage_debt)


def test_tested_surface_review_triages_only_the_opportunity_it_cited() -> None:
    target = "http://target.test/missing.txt"
    state = HostTargetLoopState(
        engagement_id="eng-tested-opportunity-review",
        host_run_id="run-tested-opportunity-review",
        target="http://target.test/",
        evidence_refs=["ev-404"],
        evidence_facts=[
            {
                "kind": "http_response",
                "target": target,
                "summary": "HTTP 404 Not Found",
                "evidence_refs": ["ev-404"],
            }
        ],
        evidence_opportunities=[
            {
                "opportunity_id": "opp-404",
                "target": target,
                "method": "GET",
                "fact_kinds": ["content_readback", "http_response"],
                "evidence_refs": ["ev-404"],
                "suggested_claim_classes": ["info_disclosure"],
            },
            {
                "opportunity_id": "opp-other",
                "target": "http://target.test/actual-secret",
                "method": "GET",
                "fact_kinds": ["content_readback", "http_response"],
                "evidence_refs": ["ev-secret"],
                "suggested_claim_classes": ["info_disclosure"],
            },
        ],
        surface_review_records=[
            {
                "endpoint": target,
                "method": "GET",
                "disposition": "tested",
                "basis": ["ev-404"],
                "evidence_refs": ["ev-404"],
                "reason": "The response was a 404 Apache error page and disclosed no file.",
                "decided_by": "model",
            }
        ],
    )

    ledger = build_canonical_domain_ledger(state)

    triage_targets = {
        debt.target
        for debt in ledger.coverage_debt
        if debt.kind == "evidence_triage"
    }
    assert target not in triage_targets
    assert "http://target.test/actual-secret" in triage_targets


def test_terminal_surface_review_batches_inputs_on_the_same_transport() -> None:
    endpoint = "http://target.test/vulnerabilities/captcha"
    state = HostTargetLoopState(
        engagement_id="eng-input-batch-review",
        host_run_id="run-input-batch-review",
        target="http://target.test/",
        evidence_refs=["ev-captcha-page"],
        input_points=[
            {
                "endpoint": endpoint,
                "method": "POST",
                "location": "body_form",
                "name": "password_new",
                "declared_type": "password",
            },
            {
                "endpoint": endpoint,
                "method": "POST",
                "location": "body_form",
                "name": "password_conf",
                "declared_type": "password",
            },
        ],
        surface_review_records=[
            {
                "endpoint": endpoint,
                "method": "POST",
                "disposition": "tested",
                "basis": ["ev-captcha-page"],
                "evidence_refs": ["ev-captcha-page"],
                "reason": "Both credential fields were reviewed through the bounded CAPTCHA transaction.",
                "decided_by": "model",
            }
        ],
    )

    ledger = build_canonical_domain_ledger(state)

    assert not any(
        debt.kind == "surface_review" and debt.target == endpoint
        for debt in ledger.coverage_debt
    )


def test_request_reflection_child_endpoint_does_not_become_surface_debt() -> None:
    source = "http://target.test/vulnerabilities/xss_d"
    reflected = f"{source}/x"
    state = HostTargetLoopState(
        engagement_id="eng-request-echo-child",
        host_run_id="run-request-echo-child",
        target="http://target.test/",
        discovered_endpoints=[
            {
                "endpoint": reflected,
                "method": "GET",
                "source_ref": "ev-browser-xss-d",
                "tool_id": "browser_verify",
            }
        ],
        evidence_index={
            "ev-browser-xss-d": {
                "evidence_id": "ev-browser-xss-d",
                "target_binding": {
                    "url": f'{source}/?default=<img src=x onerror=alert("marker")>'
                },
            }
        },
    )

    ledger = build_canonical_domain_ledger(state)

    assert not any(
        debt.kind == "endpoint_visit" and debt.target == reflected
        for debt in ledger.coverage_debt
    )


def test_short_route_remains_a_real_surface_without_request_echo_provenance() -> None:
    route = "http://target.test/x"
    state = HostTargetLoopState(
        engagement_id="eng-short-real-route",
        host_run_id="run-short-real-route",
        target="http://target.test/",
        discovered_endpoints=[
            {
                "endpoint": route,
                "method": "GET",
                "source_ref": "ev-home-link",
                "tool_id": "browser_verify",
            }
        ],
        evidence_index={
            "ev-home-link": {
                "evidence_id": "ev-home-link",
                "target_binding": {
                    "url": "http://target.test/home?sort=ascending"
                },
            }
        },
    )

    ledger = build_canonical_domain_ledger(state)

    assert any(
        debt.kind == "endpoint_visit" and debt.target == route
        for debt in ledger.coverage_debt
    )


def test_relative_base_duplicate_is_not_debt_but_real_repeated_route_is_kept() -> None:
    source = "http://target.test/vulnerabilities/brute"
    malformed = f"{source}/vulnerabilities/captcha"
    duplicate_root = "http://target.test/vulnerabilities/vulnerabilities/captcha"
    legitimate = "http://target.test/api/v1/api"
    state = HostTargetLoopState(
        engagement_id="eng-relative-base-echo",
        host_run_id="run-relative-base-echo",
        target="http://target.test/",
        discovered_endpoints=[
            {
                "endpoint": malformed,
                "method": "GET",
                "source_ref": "ev-brute-page",
                "tool_id": "web_login_form",
            },
            {
                "endpoint": legitimate,
                "method": "GET",
                "source_ref": "ev-docs-page",
                "tool_id": "browser_verify",
            },
            {
                "endpoint": duplicate_root,
                "method": "GET",
                "source_ref": "ev-brute-menu",
                "tool_id": "web_login_form",
            },
        ],
        evidence_index={
            "ev-brute-page": {
                "evidence_id": "ev-brute-page",
                "target_binding": {"url": f"{source}/"},
            },
            "ev-docs-page": {
                "evidence_id": "ev-docs-page",
                "target_binding": {"url": "http://target.test/docs"},
            },
            "ev-brute-menu": {
                "evidence_id": "ev-brute-menu",
                "target_binding": {"url": source},
            },
        },
    )

    ledger = build_canonical_domain_ledger(state)
    endpoint_debts = {
        debt.target for debt in ledger.coverage_debt if debt.kind == "endpoint_visit"
    }

    assert malformed not in endpoint_debts
    assert duplicate_root not in endpoint_debts
    assert legitimate in endpoint_debts


def test_unresolved_proof_revisions_collapse_into_one_coverage_frontier() -> None:
    target = "http://target.test/export"
    state = HostTargetLoopState(
        engagement_id="eng-proof-dedupe",
        host_run_id="run-proof-dedupe",
        target="http://target.test/",
        obligations={
            "obligation:broad": {
                "id": "obligation:broad",
                "claim_class": "info_disclosure",
                "target": target,
                "method": "GET",
                "parameter": "file",
                "status": "needs_evidence",
                "reason": "Broad proposition remains unsupported.",
            },
            "obligation:narrow": {
                "id": "obligation:narrow",
                "claim_class": "info_disclosure",
                "target": target,
                "method": "GET",
                "parameter": "file",
                "status": "needs_evidence",
                "reason": "Narrow revision also remains unsupported.",
            },
        },
    )

    ledger = build_canonical_domain_ledger(state)

    proof_debts = [debt for debt in ledger.coverage_debt if debt.kind == "proof"]
    assert len(proof_debts) == 1
    assert proof_debts[0].target == target
    assert proof_debts[0].mechanism_class == "info_disclosure"


def test_evidence_backed_model_narrowing_closes_matching_proof_debt() -> None:
    target = "http://target.test/vulnerabilities/exec"
    state = HostTargetLoopState(
        engagement_id="eng-proof-narrowing",
        host_run_id="run-proof-narrowing",
        target="http://target.test/",
        evidence_refs=["ev-exec-output"],
        obligations={
            "obligation:stale-sqli": {
                "id": "obligation:stale-sqli",
                "claim_kind": "finding",
                "claim_class": "sqli",
                "target": target,
                "method": "GET",
                "parameter": "ip",
                "status": "not_attempted",
                "reason": "The prior revision still needs a narrower claim.",
            }
        },
        applicability_records=[
            {
                "endpoint": target,
                "method": "GET",
                "location": "query",
                "name": "ip",
                "classes": [],
                "narrowed": ["sqli"],
                "basis": ["ev-exec-output"],
                "reason": "The cited response contains shell output, not a database error.",
                "decided_by": "model",
            }
        ],
    )

    ledger = build_canonical_domain_ledger(state)

    assert not any(
        debt.kind == "proof" and debt.target == target
        for debt in ledger.coverage_debt
    )


def test_resource_finding_binds_proved_directory_url_not_upload_form() -> None:
    target = "http://target.test/vulnerabilities/upload"
    state = HostTargetLoopState(
        engagement_id="eng-resource-subject",
        host_run_id="run-resource-subject",
        target="http://target.test/",
        obligations={
            "obligation:autoindex": {
                "id": "obligation:autoindex",
                "claim_kind": "finding",
                "claim_class": "info_disclosure",
                "target": target,
                "method": "POST",
                "parameter": "uploaded",
                "status": "accepted",
                "evidence_refs": ["ev-listing"],
                "report_fields": {
                    "title": "Apache autoindex enabled on the upload directory",
                    "description": "The directory listing proves Index of /hackable/uploads.",
                    "risk_level": "low",
                    "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                    "impact": "Directory inventory is disclosed.",
                    "poc": "Request http://target.test/hackable/uploads/ and observe Index of /hackable/uploads.",
                    "remediation": "Disable directory indexes.",
                },
            }
        },
    )

    ledger = build_canonical_domain_ledger(state)

    finding = next(row for row in ledger.findings if "autoindex" in row.title.casefold())
    assert finding.target == "http://target.test/hackable/uploads"
    assert finding.method == "GET"


def test_authentication_pair_infers_auth_and_bounded_bruteforce() -> None:
    from netsec_agent_framework.host_coverage_contract import (
        infer_mechanism_requirements,
    )

    candidates = infer_mechanism_requirements(
        [
            {
                "endpoint": "http://target.test/login.php",
                "method": "POST",
                "location": "body_form",
                "name": "username",
            },
            {
                "endpoint": "http://target.test/login.php",
                "method": "POST",
                "location": "body_form",
                "name": "password",
                "declared_type": "password",
            },
        ]
    )

    assert {"auth", "brute_force"} <= {row["class"] for row in candidates}


def test_coverage_dispositions_record_terminal_history_separately_from_debt() -> None:
    target = "http://target.test/item"
    state = HostTargetLoopState(
        engagement_id="eng-coverage-disposition",
        host_run_id="run-coverage-disposition",
        target="http://target.test/",
        turn_index=7,
        visited_endpoints=[target],
        surface_review_records=[
            {
                "endpoint": "http://target.test/static",
                "method": "GET",
                "disposition": "not_applicable",
                "reason": "static content only",
                "basis": ["ev-static"],
                "turn_index": 3,
            }
        ],
        applicability_records=[
            {
                "endpoint": target,
                "method": "GET",
                "location": "query",
                "name": "id",
                "classes": [],
                "narrowed": ["sqli"],
                "basis": ["ev-item"],
                "reason": "parameter is a fixed enum",
                "decided_by": "model",
                "turn_index": 4,
            }
        ],
        durable_mutations=[
            {
                "mutation_id": "mutation-1",
                "cleanup_status": "verified",
                "cleanup_basis": "change_readback_rollback_verified",
                "endpoints": [target],
                "turn_index": 5,
            }
        ],
        obligations={
            "obligation:accepted": {
                "id": "obligation:accepted",
                "claim_kind": "finding",
                "claim_class": "info_disclosure",
                "target": "http://target.test/config",
                "method": "GET",
                "status": "accepted",
                "evidence_refs": ["ev-config"],
                "report_fields": {
                    "title": "Configuration exposure",
                    "description": "Configuration content is exposed.",
                    "risk_level": "low",
                    "impact": "Configuration is disclosed.",
                    "poc": "GET /config",
                    "remediation": "Restrict configuration access.",
                },
            }
        },
    )

    ledger = build_canonical_domain_ledger(state)
    by_kind: dict[str, list] = {}
    for row in ledger.coverage_dispositions:
        by_kind.setdefault(row.kind, []).append(row)

    assert {"mechanism", "surface_review", "input_review", "endpoint_visit", "mutation"} <= set(by_kind)
    assert by_kind["mechanism"][0].status == "accepted"
    assert by_kind["surface_review"][0].status == "not_applicable"
    assert by_kind["input_review"][0].status == "not_applicable"
    assert by_kind["mutation"][0].status == "restored"
    assert ledger.summary()["coverage_disposition_count"] == len(ledger.coverage_dispositions)
