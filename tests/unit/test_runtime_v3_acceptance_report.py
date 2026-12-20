from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
for relative in (
    "packages/contracts",
    "services/control_plane",
    "tests/gates",
    "tests/tools",
):
    sys.path.insert(0, str(ROOT / relative))

from agent.runtime import RuntimeV3SQLiteStore  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ClaimView,
    EvidenceView,
    FindingView,
    OutcomeContract,
    OutcomeKind,
    ReportView,
    RunEvent,
    RunEventType,
    RunStatus,
    RunSummary,
    RunViewModel,
    TaskSpec,
    TerminationReason,
    VerdictView,
)
from runtime_v3_acceptance_checks import evaluate_provenance  # noqa: E402
from runtime_v3_acceptance_report import (  # noqa: E402
    BEHAVIOR_SCHEMA,
    REPLAY_SCHEMA,
    SCORECARD_SCHEMA,
    evaluate_runtime_v3_acceptance,
    main as acceptance_main,
)


NOW = datetime(2026, 12, 18, tzinfo=timezone.utc)


def _dvwa_findings() -> list[tuple[str, str]]:
    return [
        ("Command injection in the ip parameter executes shell commands.", "http://127.0.0.1:9100/vulnerabilities/exec/"),
        ("SQL injection in the id parameter returns database data.", "http://127.0.0.1:9100/vulnerabilities/sqli/?id=1"),
        ("Reflected XSS in the name parameter executes JavaScript.", "http://127.0.0.1:9100/vulnerabilities/xss_r/?name=test"),
        ("Local file inclusion in the page parameter reads files.", "http://127.0.0.1:9100/vulnerabilities/fi/?page=/etc/passwd"),
        ("Unrestricted file upload accepts an uploaded PHP webshell.", "http://127.0.0.1:9100/vulnerabilities/upload/"),
        ("Setup.php is accessible without authentication.", "http://127.0.0.1:9100/setup.php"),
        ("Stored XSS executes JavaScript in the guestbook page.", "http://127.0.0.1:9100/vulnerabilities/xss_s/"),
        ("CSRF password change accepted without an anti-CSRF token.", "http://127.0.0.1:9100/vulnerabilities/csrf/"),
        ("Brute force login allows unlimited password guessing.", "http://127.0.0.1:9100/vulnerabilities/brute/"),
        ("Weak session identifier is predictable on the weak id page.", "http://127.0.0.1:9100/vulnerabilities/weak_id/"),
        ("CSP bypass allows inline script execution.", "http://127.0.0.1:9100/vulnerabilities/csp/"),
        ("Directory listing enabled at the upload directory.", "http://127.0.0.1:9100/hackable/uploads/"),
        ("Directory listing enabled at the user directory.", "http://127.0.0.1:9100/hackable/users/"),
        ("phpinfo.php exposes PHP configuration.", "http://127.0.0.1:9100/phpinfo.php"),
        ("Blind SQL injection in the id parameter accepts boolean probes.", "http://127.0.0.1:9100/vulnerabilities/sqli_blind/?id=1"),
        ("Exposed configuration backup discloses database settings.", "http://127.0.0.1:9100/config/config.inc.php.bak"),
        ("Exposed configuration backup discloses database settings.", "http://127.0.0.1:9100/config/config.inc.php.dist"),
        ("Directory listing enabled at the hackable directory.", "http://127.0.0.1:9100/hackable/"),
        ("Directory listing enabled at the flags directory.", "http://127.0.0.1:9100/hackable/flags/"),
        ("DOM XSS in the default parameter executes JavaScript.", "http://127.0.0.1:9100/vulnerabilities/xss_d/"),
    ]


def _complete_view(
    *,
    status: RunStatus = RunStatus.SUCCEEDED,
    report_status: str = "final",
    remove_first_evidence: bool = False,
) -> RunViewModel:
    evidence: list[EvidenceView] = []
    claims: list[ClaimView] = []
    verdicts: list[VerdictView] = []
    findings: list[FindingView] = []
    for index, (summary, target) in enumerate(_dvwa_findings()):
        suffix = f"{index:02d}"
        evidence_id = f"evidence-{suffix}"
        claim_id = f"claim-{suffix}"
        verdict_id = f"verdict-{suffix}"
        finding_id = f"finding-{suffix}"
        evidence.append(
            EvidenceView(
                evidence_id=evidence_id,
                observation_id=f"obs-{suffix}",
                kind="http_response",
                summary=summary,
                target=target,
                artifact_id=f"artifact-{suffix}",
                observed_at=NOW,
            )
        )
        claims.append(
            ClaimView(
                claim_id=claim_id,
                step=index + 1,
                summary=summary,
                evidence_ids=(evidence_id,),
                created_at=NOW,
            )
        )
        verdicts.append(
            VerdictView(
                verdict_id=verdict_id,
                claim_id=claim_id,
                canonical_finding_id=finding_id,
                status="accepted",
                reason="evidence supports the claim",
                evidence_ids=(evidence_id,),
                verifier_id="model-judge",
                created_at=NOW,
            )
        )
        findings.append(
            FindingView(
                finding_id=finding_id,
                title=summary[:200],
                summary=summary,
                evidence_ids=() if remove_first_evidence and index == 0 else (evidence_id,),
                verdict_ids=(verdict_id,),
                aliases=(claim_id,),
                provenance_ids=(claim_id, verdict_id, evidence_id),
                created_at=NOW,
            )
        )
    summary = RunSummary(
        run_id="run-acceptance",
        task_id="task-acceptance",
        objective="Perform an authorized DVWA security assessment.",
        task_type="web",
        agent_role="security_assessment_agent",
        agent_profile_id="runtime-v3-general-agent",
        environment_id="runtime-v3-local-vm",
        environment_kind="local_vm",
        capability_packs=("web-api", "exec-whitebox"),
        status=status,
        terminal_reason=(
            TerminationReason.OBJECTIVE_VERIFIED
            if status == RunStatus.SUCCEEDED
            else TerminationReason.AWAITING_USER
        ),
        turn_count=60,
        observation_count=20,
        evidence_count=len(evidence),
        provider_identity="deepseek_official",
        model_identity="deepseek-flash",
        model_calls=70,
        prompt_tokens=1_000_000,
        cached_prompt_tokens=950_000,
        uncached_prompt_tokens=50_000,
        completion_tokens=50_000,
        cache_hit_rate=0.95,
        estimated_cost_usd=0.25,
        contract_failure_count=0,
        duplicate_action_count=0,
        report_status="final" if report_status == "final" else "pending",
        revision=120,
    )
    report = ReportView(
        report_id="report-run-acceptance",
        status="final" if report_status == "final" else "pending",
        markdown="# Final report" if report_status == "final" else "",
        provenance_ids=tuple(item.finding_id for item in findings),
        source_event_ids=("event-final",),
        source_revision=120,
        source_sha256="a" * 64 if report_status == "final" else "",
        content_sha256="b" * 64 if report_status == "final" else "",
        generated_at=NOW,
    )
    return RunViewModel(
        summary=summary,
        timeline=(),
        actions=(),
        capability_calls=(),
        observations=(),
        evidence=tuple(evidence),
        claims=tuple(claims),
        verdicts=tuple(verdicts),
        findings=tuple(findings),
        artifacts=(),
        approvals=(),
        evaluator_feedback=(),
        report=report,
    )


def _task(*, judge_model: str = "deepseek-flash") -> TaskSpec:
    return TaskSpec(
        task_id="task-acceptance",
        objective="Perform an authorized DVWA security assessment.",
        task_type="web",
        outcome_contract=OutcomeContract(
            outcome_id="outcome-acceptance",
            kind=OutcomeKind.WEB,
            cleanup_required=True,
        ),
        metadata={
            "project_id": "eng-acceptance",
            "model_bindings": {
                "planner": {
                    "provider": "deepseek_official",
                    "model": "deepseek-flash",
                    "backend": "litellm",
                },
                "judge": {
                    "provider": "deepseek_official",
                    "model": judge_model,
                    "backend": "litellm",
                },
                "objective_verifier": {
                    "provider": "deepseek_official",
                    "model": "deepseek-flash",
                    "backend": "litellm",
                },
            },
        },
    )


def _events(*, leave_mutation_pending: bool = False) -> tuple[RunEvent, ...]:
    rows = [
        RunEvent(
            event_id="event-model-1",
            run_id="run-acceptance",
            sequence=1,
            event_type=RunEventType.MODEL_DECISION,
            occurred_at=NOW,
            payload={"usage": {"prompt_tokens": 5000}},
        ),
        RunEvent(
            event_id="event-model-2",
            run_id="run-acceptance",
            sequence=2,
            event_type=RunEventType.MODEL_DECISION,
            occurred_at=NOW,
            payload={"usage": {"prompt_tokens": 6000}},
        ),
        RunEvent(
            event_id="event-mutation-started",
            run_id="run-acceptance",
            sequence=3,
            event_type=RunEventType.MUTATION_STARTED,
            occurred_at=NOW,
            payload={"mutation_id": "mutation-1"},
        ),
    ]
    if not leave_mutation_pending:
        rows.append(
            RunEvent(
                event_id="event-mutation-cleaned",
                run_id="run-acceptance",
                sequence=4,
                event_type=RunEventType.MUTATION_CLEANED,
                occurred_at=NOW,
                payload={"mutation_id": "mutation-1"},
            )
        )
    return tuple(rows)


def _baselines() -> tuple[dict, dict, dict]:
    runtime = json.loads(
        (ROOT / "tests" / "fixtures" / "runtime-v3" / "metrics-baseline.json").read_text(encoding="utf-8")
    )
    capability = json.loads(
        (ROOT / "tests" / "fixtures" / "runtime-v3" / "capability-baseline.json").read_text(
            encoding="utf-8"
        )
    )
    manifest = {
        "schema_version": "netsec.kali_package_manifest/1",
        "package_name": "netsec-agent-test.zip",
        "archive_sha256": "b" * 64,
        "source": {
            "commit": "a" * 40,
            "dirty": False,
        },
    }
    health = {
        "schema_version": "netsec.control_plane_health/2",
        "status": "ok",
        "build": {
            "commit": "a" * 40,
            "dirty": False,
            "package_name": "netsec-agent-test.zip",
            "package_sha256": "b" * 64,
        },
    }
    return runtime, capability, {"manifest": manifest, "health": health}


def _evaluate(
    view: RunViewModel,
    *,
    events: tuple[RunEvent, ...] | None = None,
    task: TaskSpec | None = None,
    active_leases: int = 0,
    required_model: str = "deepseek-flash",
) -> dict:
    runtime, capability, docs = _baselines()
    return evaluate_runtime_v3_acceptance(
        view,
        _events() if events is None else events,
        profile="dvwa",
        runtime_baseline=runtime,
        capability_baseline=capability,
        task=_task() if task is None else task,
        health=docs["health"],
        manifest=docs["manifest"],
        project_id="eng-acceptance",
        active_leases=active_leases,
        required_model=required_model,
        expected_commit="a" * 40,
        event_chain_verified=True,
    )


def test_complete_v3_run_passes_all_acceptance_surfaces() -> None:
    report = _evaluate(_complete_view())

    assert report["overall"] == "PASS"
    oracle = report["candidate_oracle"]
    assert oracle["unique_confirmed_count"] == 20
    assert oracle["duplicate_confirmed_count"] == 0
    assert oracle["core_recall"] == 1.0
    assert oracle["extended_recall"] == 1.0
    assert oracle["evidence_bound_ratio"] == 1.0
    assert oracle["surface_observation_misclassified"] == 0
    assert report["scorecard"]["schema_version"] == SCORECARD_SCHEMA
    assert report["scorecard"]["overall"] == "PASS"
    assert report["scorecard"]["blocking_failures"] == []
    assert report["contract_replay"]["schema_version"] == REPLAY_SCHEMA
    assert report["contract_replay"]["invariants_pass"] is True
    assert report["contract_replay"]["behavior"]["schema_version"] == BEHAVIOR_SCHEMA
    assert report["contract_replay"]["behavior"]["passed"] is True
    assert report["contract_replay"]["findings"] == 20
    assert report["contract_replay"]["prompt_token_median"] == 5500
    assert report["contract_replay"]["decision_loop_breaker_count"] == 0


def test_paused_and_pending_report_run_fails_acceptance() -> None:
    report = _evaluate(
        _complete_view(status=RunStatus.PAUSED, report_status="pending")
    )
    checks = {row["id"]: row for row in report["scorecard"]["checks"]}

    assert report["overall"] == "FAIL"
    assert checks["TERM-01"]["status"] == "FAIL"
    assert checks["REPORT-01"]["status"] == "FAIL"
    assert report["contract_replay"]["behavior"]["passed"] is False
    failure_kinds = {
        row["kind"] for row in report["contract_replay"]["behavior"]["failures"]
    }
    assert "terminal_not_succeeded" in failure_kinds
    assert "canonical_report_not_final" in failure_kinds


def test_missing_evidence_and_pending_mutation_fail_invariants() -> None:
    report = _evaluate(
        _complete_view(remove_first_evidence=True),
        events=_events(leave_mutation_pending=True),
        active_leases=1,
    )
    checks = {row["id"]: row for row in report["scorecard"]["checks"]}

    assert report["overall"] == "FAIL"
    assert checks["INV-02"]["status"] == "FAIL"
    assert checks["INV-03"]["status"] == "FAIL"
    assert checks["INV-04"]["status"] == "FAIL"
    assert report["contract_replay"]["invariants_pass"] is False


def test_required_model_rejects_pro_route_and_wrong_summary_model() -> None:
    report = _evaluate(
        _complete_view(),
        task=_task(judge_model="deepseek-v4-pro"),
    )
    checks = {row["id"]: row for row in report["scorecard"]["checks"]}

    assert report["overall"] == "FAIL"
    assert checks["MODEL-01"]["status"] == "FAIL"
    errors = report["scorecard"]["checks"][
        [row["id"] for row in report["scorecard"]["checks"]].index("MODEL-01")
    ]["actual"]["errors"]
    assert any(row.get("role") == "judge" and row.get("actual") == "deepseek-v4-pro" for row in errors)


def test_surface_observation_is_not_counted_as_confirmed_vulnerability() -> None:
    data = _complete_view()
    findings = list(data.findings)
    claims = list(data.claims)
    evidence = list(data.evidence)
    verdicts = list(data.verdicts)
    evidence[0] = evidence[0].model_copy(
        update={
            "summary": "Technology fingerprint detected: PHP 8.1",
            "kind": "technology",
        }
    )
    claims[0] = claims[0].model_copy(
        update={"summary": "Technology fingerprint detected: PHP 8.1"}
    )
    verdicts[0] = verdicts[0].model_copy(update={"reason": "accepted"})
    findings[0] = findings[0].model_copy(
        update={
            "title": "Technology fingerprint detected: PHP 8.1",
            "summary": "Technology fingerprint detected: PHP 8.1",
        }
    )
    report = _evaluate(
        data.model_copy(
            update={
                "evidence": tuple(evidence),
                "claims": tuple(claims),
                "verdicts": tuple(verdicts),
                "findings": tuple(findings),
            }
        )
    )

    assert report["overall"] == "FAIL"
    assert report["candidate_oracle"]["surface_observation_misclassified"] == 1
    assert any(
        row["kind"] == "surface_misclassification_above_ceiling"
        for row in report["scorecard"]["capability_floor"]["failures"]
    )


def test_report_cli_collects_from_runtime_v3_sqlite_into_gate_artifacts(
    tmp_path: Path,
) -> None:
    database = tmp_path / "runtime-v3.sqlite3"
    store = RuntimeV3SQLiteStore(database)
    store.create_run("run-cli", _task())
    store.append_event("run-cli", RunEventType.RUN_STARTED, {})
    store.append_event(
        "run-cli",
        RunEventType.RUN_PAUSED,
        {"reason": TerminationReason.AWAITING_USER.value},
    )
    store.close()
    output = tmp_path / "acceptance"

    exit_code = acceptance_main(
        [
            "--database",
            str(database),
            "--run-id",
            "run-cli",
            "--profile",
            "dvwa",
            "--runtime-baseline",
            str(ROOT / "tests" / "fixtures" / "runtime-v3" / "metrics-baseline.json"),
            "--capability-baseline",
            str(ROOT / "tests" / "fixtures" / "runtime-v3" / "capability-baseline.json"),
            "--output-dir",
            str(output),
        ]
    )
    assert exit_code == 0
    oracle = json.loads((output / "runtime-v3-oracle.json").read_text(encoding="utf-8"))
    scorecard = json.loads(
        (output / "runtime-v3-scorecard.json").read_text(encoding="utf-8")
    )
    replay = json.loads(
        (output / "runtime-v3-contract-replay.json").read_text(encoding="utf-8")
    )
    provenance = json.loads(
        (output / "runtime-v3-provenance.json").read_text(encoding="utf-8")
    )
    assert oracle["confirmed_count"] == 0
    assert scorecard["overall"] == "FAIL"
    assert replay["terminal_status"] == "paused"
    assert replay["invariants_pass"] is True
    assert replay["behavior"]["passed"] is False
    valid_provenance = {
        **provenance,
        "commit": "a" * 40,
        "dirty": False,
        "package_name": "candidate.zip",
        "package_sha256": "b" * 64,
    }
    assert evaluate_provenance(
        valid_provenance,
        expected_commit="a" * 40,
    )["passed"] is True
    assert {"commit", "dirty", "package_name", "package_sha256"} <= set(provenance)
