from __future__ import annotations

import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import RuntimeV3SQLiteStore  # noqa: E402
from netsec_control_plane.runtime_v3_product_models import (  # noqa: E402
    ProjectRiskMode,
    ProjectScopeSnapshot,
)
from netsec_control_plane.runtime_v3_product_store import (  # noqa: E402
    RuntimeV3ProductStore,
)
from netsec_control_plane.runtime_v3_report_projection import (  # noqa: E402
    build_project_dossier_view,
    build_run_report_detail,
    render_report_export,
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
    TaskSpec,
    Verdict,
)


PROJECT_ID = "proj-v43-reports"


def _assert_user_report_surface(text: str) -> None:
    assert "workspace://" not in text
    assert "runtime-v3-workspaces" not in text
    assert "[REDACTED]" not in text
    assert "b'" not in text
    assert 'b"' not in text
    assert not re.search(r"\b[a-f0-9]{40,64}\b", text, re.IGNORECASE)
    assert not re.search(
        r"(?i)\b(?:evidence|observation|obs|artifact|claim|verdict|finding|approval|report|"
        r"run|task|session|workspace|operation|projcfg|mat|ws|v3)-"
        r"(?:(?=[a-z0-9_.:-]*\d)[a-z0-9][a-z0-9_.:-]{5,}|[a-z0-9][a-z0-9_.:-]{19,})\b",
        text,
    )


def _project(tmp_path: Path):
    path = tmp_path / "runtime.sqlite3"
    product_store = RuntimeV3ProductStore(path)
    runtime_store = RuntimeV3SQLiteStore(path)
    inventory = ResourceInventory(
        capability_packs=("web-api", "recon"),
        environment_profiles=("kali-full",),
        default_capability_packs=("web-api", "recon"),
        default_environment_profile="kali-full",
    )
    _record, config = product_store.create_project(
        PROJECT_ID,
        ProjectScopeSnapshot(
            snapshot_id="scope-v43",
            project_id=PROJECT_ID,
            title="V4.3 Reports",
            allowed_roots=("example.test",),
            risk_mode=ProjectRiskMode.MANUAL_REVIEW,
            roe_notes="authorized report fixture",
        ),
        owner_user_id=None,
        resource_policy=default_project_resource_policy(inventory),
    )
    return product_store, runtime_store, config


def _append_report(runtime_store, run_id: str) -> None:
    report = ReportView(
        report_id=f"report-{run_id}",
        status="final",
        markdown="legacy markdown should remain secondary",
        source_revision=1,
        source_sha256="b" * 64,
        content_sha256="c" * 64,
        generated_at=datetime(2026, 12, 20, 8, 0, tzinfo=timezone.utc),
    )
    runtime_store.append_event(
        run_id,
        RunEventType.REPORT_COMPLETED,
        {
            "report": report.model_dump(mode="json"),
            "source_sha256": "b" * 64,
            "report_sha256": "c" * 64,
        },
        idempotency_key=f"report-{run_id}",
    )


def _append_accepted_finding(runtime_store, run_id: str) -> None:
    artifact = ArtifactRef(
        artifact_id="art-proof",
        uri="artifact://proof.txt",
        media_type="text/plain",
        size=12,
        sha256="d" * 64,
        summary="proof artifact",
    )
    observation = Observation(
        observation_id="obs-proof",
        run_id=run_id,
        step=0,
        kind="http_response",
        source_capability="web.http.request",
        trust_level="capability",
        summary="HTTP 200 body contains proof marker",
        target="https://example.test/proof",
        evidence_refs=(EvidenceRef(
            evidence_id="ev-proof",
            observation_id="obs-proof",
            target="https://example.test/proof",
            kind="http_response",
            summary="proof evidence",
            artifact=artifact,
        ),),
        artifact_refs=(artifact,),
        payload={"status": 200},
    )
    runtime_store.append_event(
        run_id,
        RunEventType.OBSERVATION_RECORDED,
        {"observation": observation.model_dump(mode="json")},
        idempotency_key="obs-proof",
    )
    runtime_store.append_event(
        run_id,
        RunEventType.EVIDENCE_BOUND,
        {
            "evidence": EvidenceRef(
                evidence_id="ev-proof",
                observation_id="obs-proof",
                target="https://example.test/proof",
                kind="http_response",
                summary="proof evidence",
                artifact=artifact,
            ).model_dump(mode="json"),
        },
        idempotency_key="ev-proof",
    )
    claim = Claim(
        claim_id="claim-proof",
        run_id=run_id,
        step=0,
        summary="The proof marker is present.",
        evidence_refs=("ev-proof",),
    )
    verdict = Verdict(
        verdict_id="verdict-proof",
        claim_id="claim-proof",
        canonical_finding_id="finding-proof",
        status="accepted",
        evidence_refs=("ev-proof",),
        reason="evidence verified",
    )
    runtime_store.append_event(
        run_id,
        RunEventType.CLAIM_SUBMITTED,
        {"claim": claim.model_dump(mode="json")},
        idempotency_key="claim-proof",
    )
    runtime_store.append_event(
        run_id,
        RunEventType.VERDICT_RECORDED,
        {
            "claim": claim.model_dump(mode="json"),
            "decision": JudgeDecision(
                status="accepted",
                evidence_refs=("ev-proof",),
                judge_id="judge-v43",
                finding_signature="proof-marker",
            ).model_dump(mode="json"),
            "verdict": verdict.model_dump(mode="json"),
        },
        idempotency_key="verdict-proof",
    )


def test_run_report_detail_builds_canonical_blocks_and_export(tmp_path: Path) -> None:
    product_store, runtime_store, _config = _project(tmp_path)
    task = TaskSpec(
        task_id="task-v43",
        objective="Produce an evidence-backed report.",
        task_type="web",
        target="example.test",
        metadata={"project_id": PROJECT_ID, "title": "V4.3 report fixture"},
    )
    runtime_store.create_run("run-v43", task)
    _append_accepted_finding(runtime_store, "run-v43")
    _append_report(runtime_store, "run-v43")
    runtime_store.append_event(
        "run-v43",
        RunEventType.RUN_FINISHED,
        {"status": "succeeded", "reason": "objective_verified"},
        idempotency_key="finish-v43",
    )
    fixed = datetime(2026, 12, 20, 9, 0, tzinfo=timezone.utc)
    detail = build_run_report_detail(
        PROJECT_ID,
        "run-v43",
        runtime_store=runtime_store,
        product_store=product_store,
        generated_at=fixed,
    )
    assert [block.block_kind for block in detail.blocks] == [
        "run_summary",
        "proof",
        "delivery",
        "limitations",
    ]
    assert all(block.title_key.startswith("v43.reports.block.") for block in detail.blocks)
    assert detail.report_id == "report-run-v43"
    assert len(detail.proof_chains) == 1
    chain = detail.proof_chains[0]
    assert chain.complete is True
    assert chain.accepted_verdict_count == 1
    assert chain.missing_nodes == ()
    assert {item.claim_id for item in chain.claims} == {"claim-proof"}
    assert {item.evidence_id for item in chain.evidence} == {"ev-proof"}
    assert {item.observation_id for item in chain.observations} == {"obs-proof"}
    assert {item.artifact_id for item in chain.artifacts} == {"art-proof"}
    assert {item.verdict_id for item in chain.verdicts} == {"verdict-proof"}

    repeated = build_run_report_detail(
        PROJECT_ID,
        "run-v43",
        runtime_store=runtime_store,
        product_store=product_store,
        generated_at=fixed.replace(hour=10),
    )
    assert repeated.projection_sha256 == detail.projection_sha256

    markdown = render_report_export(detail, format="markdown")
    structured = render_report_export(detail, format="json")
    assert markdown.artifact_kind == "run_report"
    assert markdown.format == "markdown"
    assert "## Executive Summary" in markdown.content
    assert "## Confirmed Findings Overview" in markdown.content
    assert "## Validation" in markdown.content
    assert "## Limitations and Follow-up" in markdown.content
    assert "run-v43" not in markdown.content
    _assert_user_report_surface(markdown.content)
    assert markdown.source_projection_sha256 == detail.projection_sha256
    assert markdown.content_sha256 == hashlib.sha256(
        markdown.content.encode("utf-8")
    ).hexdigest()
    exported = json.loads(structured.content)
    assert exported["blocks"] == detail.model_dump(mode="json")["blocks"]
    assert structured.source_projection_sha256 == detail.projection_sha256


def test_professional_bilingual_reports_expose_verified_result_and_hide_raw_dump(
    tmp_path: Path,
) -> None:
    product_store, runtime_store, config = _project(tmp_path)
    task = TaskSpec(
        task_id="task-verified-flag",
        objective="Recover and submit the challenge flag.",
        task_type="ctf",
        target="example.test",
        metadata={"project_id": PROJECT_ID, "title": "Verified flag fixture"},
    )
    runtime_store.create_run("run-verified-flag", task)
    _append_accepted_finding(runtime_store, "run-verified-flag")
    _append_report(runtime_store, "run-verified-flag")
    raw_summary = "b'" + ("A" * 700) + "\\nfrom Crypto.Cipher import AES\\nprint(flag)\\n'"
    raw_observation = Observation(
        observation_id="obs-raw-report",
        run_id="run-verified-flag",
        step=1,
        kind="shell_result",
        summary=raw_summary,
        target="workspace://",
    )
    runtime_store.append_event(
        "run-verified-flag",
        RunEventType.OBSERVATION_RECORDED,
        {"observation": raw_observation.model_dump(mode="json")},
        idempotency_key="obs-raw-report",
    )
    runtime_store.append_event(
        "run-verified-flag",
        RunEventType.EVIDENCE_BOUND,
        {
            "evidence": EvidenceRef(
                evidence_id="ev-raw-report",
                observation_id="obs-raw-report",
                kind="shell_result",
                summary=raw_summary,
                target="workspace://",
            ).model_dump(mode="json")
        },
        idempotency_key="ev-raw-report",
    )
    for index in range(5):
        runtime_store.append_event(
            "run-verified-flag",
            RunEventType.EVIDENCE_BOUND,
            {
                "evidence": EvidenceRef(
                    evidence_id=f"ev-extra-{index}",
                    observation_id="obs-raw-report",
                    kind="shell_result",
                    summary=f"normalized evidence item {index}",
                    target="workspace://",
                ).model_dump(mode="json")
            },
            idempotency_key=f"ev-extra-{index}",
        )
    runtime_store.append_event(
        "run-verified-flag",
        RunEventType.EVALUATOR_FEEDBACK,
        {
            "feedback": EvaluatorFeedback(
                status="accepted",
                message="Official evaluator accepted the flag.",
                submission_id="submission-flag-1",
                score=1.0,
            ).model_dump(mode="json")
        },
        idempotency_key="feedback-verified-flag",
    )
    runtime_store.append_event(
        "run-verified-flag",
        RunEventType.RUN_FINISHED,
        {
            "status": "succeeded",
            "reason": "evaluator_accepted",
            "answer": "HTB{verified_flag_contract}",
        },
        idempotency_key="finish-verified-flag",
    )

    detail = build_run_report_detail(
        PROJECT_ID,
        "run-verified-flag",
        runtime_store=runtime_store,
        product_store=product_store,
    )
    documents = {document.language: document for document in detail.documents}
    assert tuple(documents) == ("zh-CN", "en-US")
    chinese = documents["zh-CN"]
    english = documents["en-US"]
    assert chinese.archive_path == "reports/ctf-writeup.zh-CN.md"
    assert english.archive_path == "reports/ctf-writeup.en-US.md"
    assert chinese.filename == "ctf-writeup.zh-CN.md"
    assert english.filename == "ctf-writeup.en-US.md"
    assert chinese.content_sha256 == hashlib.sha256(
        chinese.markdown.encode("utf-8")
    ).hexdigest()
    assert "## 执行摘要" in chinese.markdown
    assert "## 已验证结果" in chinese.markdown
    assert "## 题目概述" in chinese.markdown
    assert "## 解题分析" in chinese.markdown
    assert "## 验证情况" in chinese.markdown
    assert "## 限制与后续事项" in chinese.markdown
    assert "HTB{verified_flag_contract}" in chinese.markdown
    assert "submission-flag-1" not in chinese.markdown
    assert "## Executive Summary" in english.markdown
    assert "## Verified Result" in english.markdown
    assert "## Challenge Overview" in english.markdown
    assert "## Solution Analysis" in english.markdown
    assert "## Validation" in english.markdown
    assert "## Limitations and Follow-up" in english.markdown
    assert "HTB{verified_flag_contract}" in english.markdown
    assert "legacy markdown should remain secondary" not in chinese.markdown
    assert "legacy markdown should remain secondary" not in english.markdown
    assert "b'" not in chinese.markdown
    assert "A" * 200 not in chinese.markdown
    assert f"{len(detail.evidence)} 条规范化证据" in chinese.markdown
    assert f"{len(detail.evidence)} normalized evidence item(s)" in english.markdown
    assert "run-verified-flag" not in chinese.markdown
    assert "run-verified-flag" not in english.markdown
    assert PROJECT_ID not in chinese.markdown
    assert PROJECT_ID not in english.markdown
    _assert_user_report_surface(chinese.markdown)
    _assert_user_report_surface(english.markdown)

    exported = render_report_export(detail, format="markdown", language="zh-CN")
    assert exported.content == chinese.markdown
    assert exported.filename == "ctf-writeup.zh-CN.md"

    dossier = build_project_dossier_view(
        PROJECT_ID,
        config,
        runtime_store=runtime_store,
        product_store=product_store,
    )
    dossier_documents = {document.language: document for document in dossier.documents}
    assert set(dossier_documents) == {"zh-CN", "en-US"}
    assert dossier_documents["zh-CN"].archive_path == (
        f"reports/{dossier_documents['zh-CN'].filename}"
    )
    assert dossier_documents["zh-CN"].filename.endswith(".zh-CN.md")
    assert PROJECT_ID not in dossier_documents["zh-CN"].archive_path
    assert "HTB{verified_flag_contract}" in dossier_documents["zh-CN"].markdown
    _assert_user_report_surface(dossier_documents["zh-CN"].markdown)
    _assert_user_report_surface(dossier_documents["en-US"].markdown)
    confirmed = next(
        block for block in dossier.blocks if block.block_kind == "confirmed_findings"
    )
    assert len(confirmed.delivery_outcomes) == 1
    assert confirmed.delivery_outcomes[0].answer == "HTB{verified_flag_contract}"


def test_project_dossier_only_projects_confirmed_findings_and_limitations(
    tmp_path: Path,
) -> None:
    product_store, runtime_store, config = _project(tmp_path)
    task = TaskSpec(
        task_id="task-dossier",
        objective="Project dossier fixture.",
        target="example.test",
        metadata={"project_id": PROJECT_ID},
    )
    runtime_store.create_run("run-dossier", task)
    _append_accepted_finding(runtime_store, "run-dossier")
    _append_report(runtime_store, "run-dossier")
    runtime_store.append_event(
        "run-dossier",
        RunEventType.RUN_FINISHED,
        {"status": "succeeded", "reason": "objective_verified"},
        idempotency_key="finish-dossier",
    )
    pending_task = task.model_copy(update={"task_id": "task-pending"})
    runtime_store.create_run("run-pending", pending_task)
    runtime_store.append_event(
        "run-pending",
        RunEventType.RUN_FINISHED,
        {"status": "partial", "reason": "budget_exhausted"},
        idempotency_key="finish-pending",
    )
    fixed = datetime(2026, 12, 20, 9, 30, tzinfo=timezone.utc)
    dossier = build_project_dossier_view(
        PROJECT_ID,
        config,
        runtime_store=runtime_store,
        product_store=product_store,
        generated_at=fixed,
    )
    assert [block.block_kind for block in dossier.blocks] == [
        "project_scope",
        "coverage",
        "confirmed_findings",
        "limitations",
    ]
    assert len(dossier.confirmed_findings) == 1
    assert dossier.confirmed_findings[0].finding_id == "finding-proof"
    assert [chain.finding_id for chain in dossier.proof_chains] == ["finding-proof"]
    assert "run-pending" in dossier.missing_report_run_ids
    limitation_codes = {
        item.code
        for block in dossier.blocks
        if block.block_kind == "limitations"
        for item in block.items
    }
    assert "missing_report" in limitation_codes
    coverage_block = next(
        block for block in dossier.blocks if block.block_kind == "coverage"
    )
    assert coverage_block.availability == "available"
    repeated = build_project_dossier_view(
        PROJECT_ID,
        config,
        runtime_store=runtime_store,
        product_store=product_store,
        generated_at=fixed.replace(hour=10),
    )
    assert repeated.projection_sha256 == dossier.projection_sha256

    exported = render_report_export(dossier, format="markdown")
    assert "## Executive Summary" in exported.content
    assert "## Confirmed Findings" in exported.content
    assert "## Limitations and Gaps" in exported.content
    assert "finding-proof" not in exported.content
    assert "run-pending" not in exported.content
    assert PROJECT_ID not in exported.content
    _assert_user_report_surface(exported.content)
    assert exported.source_projection_sha256 == dossier.projection_sha256


def test_proof_chain_exposes_missing_external_nodes_without_promoting_them(
    tmp_path: Path,
) -> None:
    product_store, runtime_store, _config = _project(tmp_path)
    task = TaskSpec(
        task_id="task-broken",
        objective="Broken proof chain fixture.",
        target="example.test",
        metadata={"project_id": PROJECT_ID},
    )
    runtime_store.create_run("run-broken", task)
    claim = Claim(
        claim_id="claim-missing",
        run_id="run-broken",
        step=0,
        summary="Claim is referenced but was not persisted.",
        evidence_refs=("ev-missing",),
    )
    verdict = Verdict(
        verdict_id="verdict-broken",
        claim_id="claim-missing",
        canonical_finding_id="finding-broken",
        status="accepted",
        evidence_refs=("ev-missing",),
        reason="accepted with missing upstream nodes",
    )
    runtime_store.append_event(
        "run-broken",
        RunEventType.VERDICT_RECORDED,
        {
            "claim": claim.model_dump(mode="json"),
            "decision": JudgeDecision(
                status="accepted",
                evidence_refs=("ev-missing",),
                judge_id="judge-broken",
            ).model_dump(mode="json"),
            "verdict": verdict.model_dump(mode="json"),
        },
        idempotency_key="verdict-broken",
    )
    _append_report(runtime_store, "run-broken")
    runtime_store.append_event(
        "run-broken",
        RunEventType.RUN_FINISHED,
        {"status": "succeeded", "reason": "objective_verified"},
        idempotency_key="finish-broken",
    )
    detail = build_run_report_detail(
        PROJECT_ID,
        "run-broken",
        runtime_store=runtime_store,
        product_store=product_store,
    )
    assert len(detail.proof_chains) == 1
    chain = detail.proof_chains[0]
    assert chain.complete is False
    assert "claim:claim-missing" in chain.missing_nodes
    assert "evidence:ev-missing" in chain.missing_nodes
    proof_block = next(block for block in detail.blocks if block.block_kind == "proof")
    assert proof_block.availability == "available"
    limitation_block = next(
        block for block in detail.blocks if block.block_kind == "limitations"
    )
    assert any(item.code == "proof_chain_incomplete" for item in limitation_block.items)


def test_delivery_block_preserves_pending_evaluator_authority(tmp_path: Path) -> None:
    product_store, runtime_store, _config = _project(tmp_path)
    task = TaskSpec(
        task_id="task-evaluator",
        objective="Wait for the official Evaluator.",
        task_type="ctf",
        target="example.test",
        metadata={
            "project_id": PROJECT_ID,
            "delivery_contract": {
                "task_type": "ctf",
                "verification_mode": "evaluator",
                "evaluator_required": True,
                "adapter_id": "fixture-ctf-adapter",
                "preset_id": "ctf",
                "target_context": "competition",
                "continuity_mode": "single_run",
                "environment_profile": "kali-full",
                "capability_packs": ["ctf"],
                "task_package": "",
                "metadata": {},
            },
        },
    )
    runtime_store.create_run("run-evaluator", task)
    feedback = EvaluatorFeedback(
        status="pending",
        message="official evaluator is still pending",
        submission_id="submission-1",
    )
    runtime_store.append_event(
        "run-evaluator",
        RunEventType.EVALUATOR_FEEDBACK,
        {"feedback": feedback.model_dump(mode="json")},
        idempotency_key="feedback-evaluator",
    )
    _append_report(runtime_store, "run-evaluator")
    runtime_store.append_event(
        "run-evaluator",
        RunEventType.RUN_FINISHED,
        {"status": "succeeded", "reason": "evaluator_pending"},
        idempotency_key="finish-evaluator",
    )
    detail = build_run_report_detail(
        PROJECT_ID,
        "run-evaluator",
        runtime_store=runtime_store,
        product_store=product_store,
    )
    delivery = next(block for block in detail.blocks if block.block_kind == "delivery")
    assert delivery.availability == "available"
    assert delivery.authority == "official_evaluator"
    assert delivery.outcome is not None
    assert delivery.outcome.status == "pending"
    assert delivery.outcome.submission_id == "submission-1"
    assert len(delivery.evaluator_feedback) == 1
    limitations = next(
        block for block in detail.blocks if block.block_kind == "limitations"
    )
    assert any(item.code == "delivery_pending" for item in limitations.items)
