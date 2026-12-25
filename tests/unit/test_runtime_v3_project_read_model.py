from __future__ import annotations

import sys
import time
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import RuntimeV3SQLiteStore  # noqa: E402
from netsec_control_plane.runtime_v3_product_models import (  # noqa: E402
    ProjectRiskMode,
    ProjectScopeSnapshot,
    WorkSessionCreateRequest,
    WorkSessionDeliveryContract,
    WorkSessionKind,
)
from netsec_control_plane.runtime_v3_product_store import (  # noqa: E402
    RuntimeV3ProductStore,
)
from netsec_control_plane.runtime_v3_project_read_model import (  # noqa: E402
    build_project_capability_results,
    build_project_read_model,
    build_run_agent_tree,
)
from netsec_control_plane.runtime_v3_resource_inventory import (  # noqa: E402
    ResourceInventory,
    default_project_resource_policy,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ArtifactRef,
    Claim,
    EvaluatorFeedback,
    EvidenceRef,
    JudgeDecision,
    Observation,
    ReportView,
    RunEventType,
    RunStatus,
    TaskSpec,
    Verdict,
)


def _inventory() -> ResourceInventory:
    return ResourceInventory(
        capability_packs=("web-api", "recon"),
        environment_profiles=("kali-full",),
        default_capability_packs=("web-api", "recon"),
        default_environment_profile="kali-full",
    )


def _project(tmp_path: Path):
    db_path = tmp_path / "runtime.sqlite3"
    product_store = RuntimeV3ProductStore(db_path)
    runtime_store = RuntimeV3SQLiteStore(db_path)
    scope = ProjectScopeSnapshot(
        snapshot_id="scope-read",
        project_id="eng-read",
        title="Read model",
        allowed_roots=("example.test",),
        risk_mode=ProjectRiskMode.MANUAL_REVIEW,
    )
    _project_record, config = product_store.create_project(
        "eng-read",
        scope,
        owner_user_id=None,
        resource_policy=default_project_resource_policy(_inventory()),
    )
    return product_store, runtime_store, config


def _observation(kind: str, payload: dict, **kwargs) -> Observation:
    run_id = kwargs.pop("run_id", "run-1")
    target = kwargs.pop("target", "")
    evidence_ids = tuple(kwargs.pop("evidence_ids", ()))
    return Observation(
        observation_id=f"obs-{kind}",
        run_id=run_id,
        step=0,
        kind=kind,
        source_capability=kwargs.pop("capability_id", "fixture"),
        trust_level="capability",
        summary=kwargs.pop("summary", kind),
        target=target,
        evidence_refs=tuple(
            EvidenceRef(
                evidence_id=evidence_id,
                observation_id=f"obs-{kind}",
                target=target,
                kind=kind,
                summary=kind,
            )
            for evidence_id in evidence_ids
        ),
        artifact_refs=(
            ArtifactRef(
                artifact_id=f"art-{kind}",
                uri=f"artifact://{kind}",
                sha256="a" * 64,
            ),
        ),
        payload=payload,
    )


def _append_observation(store, run_id: str, observation: Observation, seq: int) -> None:
    store.append_event(
        run_id,
        RunEventType.OBSERVATION_RECORDED,
        {"observation": observation.model_dump(mode="json")},
        idempotency_key=f"obs-{run_id}-{seq}",
    )


def _append_evidence(store, run_id: str, observation: Observation, evidence_id: str) -> None:
    store.append_event(
        run_id,
        RunEventType.EVIDENCE_BOUND,
        {
            "evidence": EvidenceRef(
                evidence_id=evidence_id,
                observation_id=observation.observation_id,
                target=observation.target,
                kind=observation.kind,
                summary=observation.summary,
                artifact=observation.artifact_refs[0],
            ).model_dump(mode="json")
        },
        idempotency_key=f"ev-{evidence_id}",
    )


def _append_report(store, run_id: str) -> None:
    report = ReportView(
        report_id=f"report-{run_id}",
        status="final",
        markdown="final report",
        source_revision=1,
        source_sha256="b" * 64,
        content_sha256="c" * 64,
        generated_at=datetime(2026, 12, 19, tzinfo=timezone.utc),
    )
    store.append_event(
        run_id,
        RunEventType.REPORT_COMPLETED,
        {
            "report": report.model_dump(mode="json"),
            "source_sha256": "b" * 64,
            "report_sha256": "c" * 64,
        },
        idempotency_key=f"report-{run_id}",
    )


def test_project_read_model_rebuilds_assets_coverage_findings_and_dossier(tmp_path: Path) -> None:
    product_store, runtime_store, config = _project(tmp_path)
    session = product_store.create_work_session(
        WorkSessionCreateRequest(
            project_id="eng-read",
            kind=WorkSessionKind.AGENT_CHAT,
            title="Assessment",
            objective="Assess the scope.",
        )
    )
    task1 = TaskSpec(
        task_id="task-1",
        objective="Resolve and assess DNS.",
        metadata={
            "project_id": "eng-read",
            "work_session_id": session.work_session_id,
            "work_session_version": 1,
            "source_kind": "agent_chat",
            "config_snapshot_id": config.config_snapshot_id,
            "scope_snapshot_id": config.scope_snapshot.snapshot_id,
        },
    )
    runtime_store.create_run("run-1", task1)
    dns = _observation(
        "dns_records",
        {"host": "app.example.test", "addresses": ["203.0.113.7"]},
        capability_id="recon.dns.resolve",
        target="app.example.test",
        evidence_ids=("ev-dns",),
    )
    _append_observation(runtime_store, "run-1", dns, 1)
    _append_evidence(runtime_store, "run-1", dns, "ev-dns")
    unknown = _observation(
        "mystery",
        {"note": "do not treat target text as asset"},
        capability_id="fixture.unknown",
        target="secret-freeform.example.test",
    )
    _append_observation(runtime_store, "run-1", unknown, 2)

    claim = Claim(
        claim_id="claim-1",
        run_id="run-1",
        step=1,
        summary="The marker was confirmed.",
        evidence_refs=("ev-dns",),
    )
    decision = JudgeDecision(
        status="accepted",
        evidence_refs=("ev-dns",),
        judge_id="judge-1",
        finding_signature="marker-confirmed",
    )
    verdict = Verdict(
        verdict_id="verdict-1",
        claim_id="claim-1",
        canonical_finding_id="finding-1",
        status="accepted",
        evidence_refs=("ev-dns",),
        reason="verified",
    )
    runtime_store.append_event(
        "run-1",
        RunEventType.CLAIM_SUBMITTED,
        {"claim": claim.model_dump(mode="json")},
        idempotency_key="claim-1",
    )
    runtime_store.append_event(
        "run-1",
        RunEventType.VERDICT_RECORDED,
        {
            "claim": claim.model_dump(mode="json"),
            "decision": decision.model_dump(mode="json"),
            "verdict": verdict.model_dump(mode="json"),
        },
        idempotency_key="verdict-1",
    )
    _append_report(runtime_store, "run-1")
    runtime_store.append_event(
        "run-1",
        RunEventType.RUN_FINISHED,
        {"status": "succeeded", "reason": "objective_verified", "answer": ""},
        idempotency_key="finish-run-1",
    )

    task2 = task1.model_copy(update={"task_id": "task-2"})
    runtime_store.create_run("run-2", task2)
    http = _observation(
        "http_response",
        {
            "status": 200,
            "url": "https://app.example.test/login",
            "cookie_names": ["session"],
        },
        run_id="run-2",
        capability_id="web.http.request",
    )
    _append_observation(runtime_store, "run-2", http, 1)
    _append_report(runtime_store, "run-2")
    runtime_store.append_event(
        "run-2",
        RunEventType.RUN_FINISHED,
        {"status": "succeeded", "reason": "objective_verified", "answer": ""},
        idempotency_key="finish-run-2",
    )

    fixed = datetime(2026, 12, 19, 8, 0, tzinfo=timezone.utc)
    first = build_project_read_model(
        "eng-read",
        config,
        runtime_store=runtime_store,
        product_store=product_store,
        generated_at=fixed,
    )
    second = build_project_read_model(
        "eng-read",
        config,
        runtime_store=runtime_store,
        product_store=product_store,
        generated_at=fixed,
    )
    assert first.projection_sha256 == second.projection_sha256
    assert first.run_count == 2
    assert first.observation_count == 3
    assert first.unclassified_observation_count == 1
    assert {(item.asset_type, item.value) for item in first.assets} == {
        ("domain", "app.example.test"),
        ("ip", "203.0.113.7"),
        ("url", "https://app.example.test/login"),
    }
    assert all("secret-freeform" not in item.value for item in first.assets)
    dns_asset = next(item for item in first.assets if item.asset_type == "domain")
    assert "ev-dns" in dns_asset.evidence_ids
    assert dns_asset.artifact_ids == ("art-dns_records",)
    assert first.coverage
    assert {item.surface for item in first.coverage} >= {"dns", "http"}
    dns_coverage = next(item for item in first.coverage if item.surface == "dns")
    assert "art-dns_records" in dns_coverage.artifact_ids
    assert len(first.findings) == 1
    assert first.findings[0].finding_id == "finding-1"
    assert first.findings[0].run_id == "run-1"
    assert first.findings[0].evidence_ids == ("ev-dns",)
    assert first.findings[0].artifact_ids == ("art-dns_records",)
    assert first.dossier.status == "complete"
    assert first.dossier.observed_surface_count >= 2

    results = build_project_capability_results(
        "eng-read",
        runtime_store=runtime_store,
        product_store=product_store,
    )
    assert len(results) == 3
    assert any(item.unclassified for item in results)


def test_external_cli_projection_reaches_project_assets_coverage_and_relations(
    tmp_path: Path,
) -> None:
    product_store, runtime_store, config = _project(tmp_path)
    session = product_store.create_work_session(
        WorkSessionCreateRequest(
            project_id="eng-read",
            kind=WorkSessionKind.AGENT_CHAT,
            title="External CLI projection",
            objective="Project an operator CLI result into project records.",
        )
    )
    task = TaskSpec(
        task_id="task-external-projection",
        objective="Run the external CLI and project structured output.",
        metadata={
            "project_id": "eng-read",
            "work_session_id": session.work_session_id,
            "work_session_version": 1,
            "source_kind": "agent_chat",
            "config_snapshot_id": config.config_snapshot_id,
            "scope_snapshot_id": config.scope_snapshot.snapshot_id,
        },
    )
    runtime_store.create_run("run-external-projection", task)
    observation = _observation(
        "external_cli_result",
        {
            "exit_code": 0,
            "output_mode": "json",
            "projected_result": {
                "assets": [
                    {
                        "asset_type": "host",
                        "value": "target.example",
                        "attributes": {"role": "web"},
                        "confidence": 0.93,
                    },
                    {
                        "asset_type": "service",
                        "value": "target.example:443",
                        "attributes": {"port": 443, "protocol": "https"},
                    },
                ],
                "coverage": [
                    {
                        "surface": "web",
                        "subject": "target.example",
                        "state": "observed",
                        "summary": "HTTPS service observed",
                        "details": {"port": 443},
                    }
                ],
                "signals": [
                    {
                        "signal_type": "external_finding_candidate",
                        "summary": "Candidate finding from operator CLI",
                        "details": {"rule": "fixture"},
                        "confidence": 0.8,
                    }
                ],
                "relations": [
                    {
                        "relation_type": "exposes",
                        "source_type": "host",
                        "source_value": "target.example",
                        "target_type": "service",
                        "target_value": "target.example:443",
                        "attributes": {"port": 443},
                    }
                ],
                "errors": [],
                "truncated": False,
            },
        },
        capability_id="external.fixture.inspect",
        target="https://target.example",
        evidence_ids=("ev-external",),
    )
    _append_observation(runtime_store, "run-external-projection", observation, 1)
    _append_evidence(runtime_store, "run-external-projection", observation, "ev-external")

    model = build_project_read_model(
        "eng-read",
        config,
        runtime_store=runtime_store,
        product_store=product_store,
    )
    assets = {(item.asset_type, item.value): item for item in model.assets}
    assert ("host", "target.example") in assets
    assert assets[("host", "target.example")].capabilities == (
        "external.fixture.inspect",
    )
    assert assets[("host", "target.example")].result_kinds == (
        "external_cli_result",
    )
    assert any(
        item.surface == "web"
        and item.subject == "target.example"
        and item.state == "observed"
        for item in model.coverage
    )
    capability_results = build_project_capability_results(
        "eng-read",
        runtime_store=runtime_store,
        product_store=product_store,
    )
    assert any(
        signal.signal_type == "external_finding_candidate"
        for result in capability_results
        for signal in result.signals
    )

    from netsec_control_plane.runtime_v3_project_relations import (
        build_project_relation_projection,
    )

    relations = build_project_relation_projection("eng-read", capability_results)
    assert relations.total == 1
    assert relations.relations[0].relation_type == "exposes"
    assert relations.relations[0].source_value == "target.example"
    assert relations.relations[0].target_value == "target.example:443"


def test_project_delivery_outcome_consumes_official_evaluator_feedback(tmp_path: Path) -> None:
    product_store, runtime_store, config = _project(tmp_path)
    session = product_store.create_work_session(
        WorkSessionCreateRequest(
            project_id="eng-read",
            kind=WorkSessionKind.PROFESSIONAL_TASK,
            title="Flag challenge",
            objective="Recover the flag and submit it.",
            delivery_contract=WorkSessionDeliveryContract(
                verification_mode="evaluator",
                evaluator_required=True,
                adapter_id="fixture-adapter",
                preset_id="ctf",
                target_context="competition",
            ),
        )
    )
    task = TaskSpec(
        task_id="task-ctf",
        objective="Recover the flag.",
        task_type="ctf",
        adapter_id="fixture-adapter",
        metadata={
            "project_id": "eng-read",
            "work_session_id": session.work_session_id,
            "work_session_version": 1,
            "source_kind": "professional_task",
            "config_snapshot_id": config.config_snapshot_id,
            "delivery_contract": session.delivery_contract.model_dump(mode="json"),
        },
    )
    runtime_store.create_run("run-ctf", task)
    runtime_store.append_event(
        "run-ctf",
        RunEventType.EVALUATOR_FEEDBACK,
        {
            "feedback": EvaluatorFeedback(
                status="rejected",
                message="wrong flag",
                submission_id="sub-1",
                score=0,
            ).model_dump(mode="json")
        },
        idempotency_key="eval-1",
    )
    runtime_store.append_event(
        "run-ctf",
        RunEventType.RUN_FINISHED,
        {
            "status": RunStatus.PARTIAL.value,
            "reason": "evaluator_rejected",
            "answer": "flag{candidate-not-accepted}",
        },
        idempotency_key="finish-ctf",
    )
    model = build_project_read_model(
        "eng-read",
        config,
        runtime_store=runtime_store,
        product_store=product_store,
    )
    assert len(model.delivery_outcomes) == 1
    outcome = model.delivery_outcomes[0]
    assert outcome.status == "rejected"
    assert outcome.answer == ""
    assert outcome.answer_present is True
    assert outcome.submission_id == "sub-1"
    assert outcome.adapter_id == "fixture-adapter"
    assert model.dossier.pending_delivery_run_ids == ()
    assert model.dossier.status == "partial"

    runtime_store.create_run("run-ctf-accepted", task.model_copy(update={"task_id": "task-ctf-accepted"}))
    runtime_store.append_event(
        "run-ctf-accepted",
        RunEventType.EVALUATOR_FEEDBACK,
        {
            "feedback": EvaluatorFeedback(
                status="accepted",
                message="accepted",
                submission_id="sub-2",
                score=1,
            ).model_dump(mode="json")
        },
        idempotency_key="eval-2",
    )
    runtime_store.append_event(
        "run-ctf-accepted",
        RunEventType.RUN_FINISHED,
        {
            "status": RunStatus.SUCCEEDED.value,
            "reason": "evaluator_accepted",
            "answer": "flag{accepted}",
        },
        idempotency_key="finish-ctf-accepted",
    )
    accepted = next(
        item
        for item in build_project_read_model(
            "eng-read",
            config,
            runtime_store=runtime_store,
            product_store=product_store,
        ).delivery_outcomes
        if item.run_id == "run-ctf-accepted"
    )
    assert accepted.status == "accepted"
    assert accepted.answer == "flag{accepted}"
    assert accepted.submission_id == "sub-2"


def test_agent_tree_projects_parent_and_delegated_instances(tmp_path: Path) -> None:
    _product_store, runtime_store, _config = _project(tmp_path)
    task = TaskSpec(
        task_id="task-tree",
        objective="Coordinate specialists.",
        agent_instance_id="run-tree-root",
        metadata={"project_id": "eng-read"},
    )
    runtime_store.create_run("run-tree", task)
    runtime_store.append_event(
        "run-tree",
        RunEventType.AGENT_INSTANCE_STARTED,
        {
            "agent_instance_id": "child-1",
            "parent_agent_instance_id": "run-tree-root",
            "role": "web_security_analyst",
            "preset_id": "assessment",
            "objective": "Inspect the assigned endpoint.",
            "task_type": "web",
            "target_context": "lab",
            "continuity_mode": "single_run",
            "max_steps": 8,
            "reasoning_effort": "high",
        },
        correlation_id="child-1",
        idempotency_key="child-start",
    )
    runtime_store.append_event(
        "run-tree",
        RunEventType.AGENT_INSTANCE_COMPLETED,
        {
            "agent_instance_id": "child-1",
            "status": "succeeded",
            "reason": "objective_verified",
            "summary": "run closed: succeeded/objective_verified",
        },
        correlation_id="child-1",
        idempotency_key="child-complete",
    )
    runtime_store.append_event(
        "run-tree",
        RunEventType.EVIDENCE_BOUND,
        {
            "agent_instance_id": "child-1",
            "evidence_id": "ev-child-1",
            "observation_id": "obs-child-1",
            "evidence": {
                "evidence_id": "ev-child-1",
                "observation_id": "obs-child-1",
                "kind": "http_response",
                "target": "https://target.test/",
            },
        },
        idempotency_key="child-evidence",
    )
    tree = build_run_agent_tree("run-tree", runtime_store=runtime_store)
    assert tree.root_agent_instance_id == "run-tree-root"
    assert {node.agent_instance_id for node in tree.nodes} == {
        "run-tree-root",
        "child-1",
    }
    child = next(node for node in tree.nodes if node.agent_instance_id == "child-1")
    assert child.parent_agent_instance_id == "run-tree-root"
    assert child.role == "web_security_analyst"
    assert child.status == "completed"
    assert child.objective == "Inspect the assigned endpoint."
    assert child.task_type == "web"
    assert child.max_steps == 8
    assert child.reasoning_effort == "high"
    assert child.evidence_count == 1
    assert child.result_summary == "run closed: succeeded/objective_verified"


def test_capability_results_project_tool_and_environment_provenance(
    tmp_path: Path,
) -> None:
    product_store, runtime_store, config = _project(tmp_path)
    task = TaskSpec(
        task_id="task-provenance",
        objective="Project capability provenance.",
        metadata={
            "project_id": "eng-read",
            "work_session_id": "ws-provenance",
            "environment": {
                "environment_id": "kali-full",
                "kind": "local_vm",
            },
        },
    )
    runtime_store.create_run("run-provenance", task)
    runtime_store.append_event(
        "run-provenance",
        RunEventType.TOOL_STARTED,
        {"action_id": "action-provenance", "capability_id": "recon.dns.resolve"},
        action_id="action-provenance",
        idempotency_key="provenance-start",
    )
    time.sleep(0.02)
    observation = _observation(
        "dns_records",
        {
            "host": "app.example.test",
            "addresses": ["203.0.113.7"],
            "capability_provider": "python_runtime",
            "capability_version": "2.0",
        },
        run_id="run-provenance",
        target="app.example.test",
        capability_id="recon.dns.resolve",
    )
    runtime_store.append_event(
        "run-provenance",
        RunEventType.TOOL_COMPLETED,
        {
            "action_id": "action-provenance",
            "capability_id": "recon.dns.resolve",
            "observation_id": observation.observation_id,
            "summary": observation.summary,
        },
        action_id="action-provenance",
        observation_id=observation.observation_id,
        idempotency_key="provenance-complete",
    )
    _append_observation(runtime_store, "run-provenance", observation, 3)

    results = build_project_capability_results(
        "eng-read",
        runtime_store=runtime_store,
        product_store=product_store,
        run_id="run-provenance",
    )
    assert len(results) == 1
    result = results[0]
    assert result.provider == "python_runtime"
    assert result.capability_version == "2.0"
    assert result.action_id == "action-provenance"
    assert result.duration_ms is not None and result.duration_ms >= 5
    assert result.environment_id == "kali-full"
    assert result.environment_kind == "local_vm"
    assert result.redaction_state == "structured_bounded"

    model = build_project_read_model(
        "eng-read",
        config,
        runtime_store=runtime_store,
        product_store=product_store,
    )
    assert any(
        item.asset_type == "domain" and item.value == "app.example.test"
        for item in model.assets
    )


def test_empty_project_ignores_unscoped_legacy_metadata(tmp_path: Path) -> None:
    product_store, runtime_store, config = _project(tmp_path)
    empty = build_project_read_model(
        "eng-read",
        config,
        runtime_store=runtime_store,
        product_store=product_store,
    )
    assert empty.run_count == 0
    assert empty.assets == ()
    assert empty.coverage == ()
    assert empty.findings == ()
    assert empty.dossier.status == "empty"

    unscoped_task = TaskSpec(
        task_id="unscoped-task",
        objective="Unscoped run must not attach through a retired alias.",
        target="legacy.example.test",
        metadata={"engagement_id": "eng-read"},
    )
    runtime_store.create_run("unscoped-run", unscoped_task)
    legacy = build_project_read_model(
        "eng-read",
        config,
        runtime_store=runtime_store,
        product_store=product_store,
    )
    assert legacy.run_count == 0
    assert legacy.runs == ()
    assert legacy.assets == ()
    assert legacy.coverage == ()
    assert legacy.dossier.status == "empty"
