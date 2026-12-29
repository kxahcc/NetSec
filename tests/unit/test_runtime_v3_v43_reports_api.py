from __future__ import annotations

import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane import create_app  # noqa: E402
from netsec_control_plane.model_config import (  # noqa: E402
    LocalModelConfigStore,
    ModelProviderDefaults,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ArtifactRef,
    Claim,
    EvidenceRef,
    JudgeDecision,
    Observation,
    ReportView,
    RunEventType,
    TaskSpec,
    Verdict,
)
from tests.unit.runtime_v3_control_plane_support import runtime_v3_settings  # noqa: E402


PROJECT_ID = "proj-v43-api"
OTHER_PROJECT_ID = "proj-v43-other"


def _client(tmp_path: Path, monkeypatch) -> TestClient:
    monkeypatch.setenv("NETSEC_TEST_DISABLE_BOOTSTRAP", "1")
    monkeypatch.setenv("NETSEC_ADMIN_PASSWORD", "AdminPass123!")
    model_store = LocalModelConfigStore(
        ModelProviderDefaults(),
        config_path=tmp_path / "config" / "model-provider.json",
        secret_path=tmp_path / "secrets" / "model-provider.env",
        environ={},
    )
    settings = runtime_v3_settings(tmp_path, auth_enabled=False)
    return TestClient(create_app(model_config_store=model_store, settings=settings))


def _seed_report(client: TestClient) -> None:
    for project_id, title in (
        (PROJECT_ID, "V4.3 API report"),
        (OTHER_PROJECT_ID, "V4.3 other project"),
    ):
        response = client.post(
            "/runtime-v3/projects",
            json={
                "project_id": project_id,
                "title": title,
                "targets": ["example.test"],
                "risk_mode": "manual_review",
            },
        )
        assert response.status_code == 201, response.text
    runtime_store = (
        client.app.state.runtime_v3_product_surface
        .product_service
        .runtime_store
    )
    runtime_store.create_run(
        "run-v43-api",
        TaskSpec(
            task_id="task-v43-api",
            objective="Report API fixture.",
            task_type="web",
            target="example.test",
            metadata={"project_id": PROJECT_ID},
        ),
    )
    artifact = ArtifactRef(
        artifact_id="art-api",
        uri="artifact://api.txt",
        media_type="text/plain",
        size=4,
        sha256="a" * 64,
    )
    observation = Observation(
        observation_id="obs-api",
        run_id="run-v43-api",
        step=0,
        kind="http_response",
        source_capability="web.http.request",
        trust_level="capability",
        summary="Proof marker observed.",
        target="https://example.test/",
        evidence_refs=(EvidenceRef(
            evidence_id="ev-api",
            observation_id="obs-api",
            target="https://example.test/",
            kind="http_response",
            summary="proof",
            artifact=artifact,
        ),),
        artifact_refs=(artifact,),
        payload={"status": 200},
    )
    runtime_store.append_event(
        "run-v43-api",
        RunEventType.OBSERVATION_RECORDED,
        {"observation": observation.model_dump(mode="json")},
        idempotency_key="obs-api",
    )
    runtime_store.append_event(
        "run-v43-api",
        RunEventType.EVIDENCE_BOUND,
        {
            "evidence": EvidenceRef(
                evidence_id="ev-api",
                observation_id="obs-api",
                target="https://example.test/",
                kind="http_response",
                summary="proof",
                artifact=artifact,
            ).model_dump(mode="json")
        },
        idempotency_key="ev-api",
    )
    claim = Claim(
        claim_id="claim-api",
        run_id="run-v43-api",
        step=0,
        summary="Proof marker is present.",
        evidence_refs=("ev-api",),
    )
    verdict = Verdict(
        verdict_id="verdict-api",
        claim_id="claim-api",
        canonical_finding_id="finding-api",
        status="accepted",
        evidence_refs=("ev-api",),
    )
    runtime_store.append_event(
        "run-v43-api",
        RunEventType.CLAIM_SUBMITTED,
        {"claim": claim.model_dump(mode="json")},
        idempotency_key="claim-api",
    )
    runtime_store.append_event(
        "run-v43-api",
        RunEventType.VERDICT_RECORDED,
        {
            "claim": claim.model_dump(mode="json"),
            "decision": JudgeDecision(
                status="accepted",
                evidence_refs=("ev-api",),
                judge_id="judge-api",
            ).model_dump(mode="json"),
            "verdict": verdict.model_dump(mode="json"),
        },
        idempotency_key="verdict-api",
    )
    runtime_store.append_event(
        "run-v43-api",
        RunEventType.REPORT_COMPLETED,
        {
            "report": ReportView(
                report_id="report-run-v43-api",
                status="final",
                markdown="legacy markdown",
                source_revision=1,
                source_sha256="b" * 64,
                content_sha256="c" * 64,
            ).model_dump(mode="json"),
            "source_sha256": "b" * 64,
            "report_sha256": "c" * 64,
        },
        idempotency_key="report-api",
    )
    runtime_store.append_event(
        "run-v43-api",
        RunEventType.RUN_FINISHED,
        {"status": "succeeded", "reason": "objective_verified"},
        idempotency_key="finish-api",
    )


def test_v43_report_dossier_export_routes_and_project_isolation(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    _seed_report(client)

    dossier = client.get(f"/runtime-v3/projects/{PROJECT_ID}/dossier")
    assert dossier.status_code == 200, dossier.text
    body = dossier.json()
    assert body["schema_version"] == "netsec.runtime_v3_project_dossier_view/1"
    assert [block["block_kind"] for block in body["blocks"]] == [
        "project_scope",
        "coverage",
        "confirmed_findings",
        "limitations",
    ]
    assert [item["finding_id"] for item in body["confirmed_findings"]] == ["finding-api"]

    report = client.get(f"/runtime-v3/projects/{PROJECT_ID}/reports/run-v43-api")
    assert report.status_code == 200, report.text
    detail = report.json()
    assert detail["report_id"] == "report-run-v43-api"
    assert detail["proof_chains"][0]["complete"] is True
    assert [item["language"] for item in detail["documents"]] == ["zh-CN", "en-US"]
    localized = client.get(
        f"/runtime-v3/projects/{PROJECT_ID}/reports/run-v43-api",
        params={"language": "zh-CN"},
    )
    assert localized.status_code == 200, localized.text
    assert localized.json()["artifacts"][0]["summary"] == "任务产物 · 可下载查看原始内容"

    exported = client.get(
        f"/runtime-v3/projects/{PROJECT_ID}/reports/run-v43-api/export",
        params={"format": "markdown"},
    )
    assert exported.status_code == 200, exported.text
    export_body = exported.json()
    assert export_body["artifact_kind"] == "run_report"
    assert export_body["filename"].endswith(".md")
    assert "## Executive Summary" in export_body["content"]
    assert "## Confirmed Findings Overview" in export_body["content"]
    assert "## Validation" in export_body["content"]
    assert "run-v43-api" not in export_body["content"]
    assert export_body["source_projection_sha256"] == detail["projection_sha256"]

    zh_export = client.get(
        f"/runtime-v3/projects/{PROJECT_ID}/reports/run-v43-api/export",
        params={"format": "markdown", "language": "zh-CN"},
    )
    assert zh_export.status_code == 200, zh_export.text
    zh_body = zh_export.json()
    assert zh_body["filename"].endswith("report.zh-CN.md")
    assert zh_body["content"] == detail["documents"][0]["markdown"]
    assert "## 执行摘要" in zh_body["content"]
    assert "## 确认发现概览" in zh_body["content"]
    assert "## 验证情况" in zh_body["content"]

    dossier_json = client.get(
        f"/runtime-v3/projects/{PROJECT_ID}/dossier/export",
        params={"format": "json"},
    )
    assert dossier_json.status_code == 200, dossier_json.text
    parsed = json.loads(dossier_json.json()["content"])
    assert parsed["schema_version"] == "netsec.runtime_v3_project_dossier_view/1"
    assert parsed["blocks"] == body["blocks"]

    wrong_project = client.get(
        f"/runtime-v3/projects/{OTHER_PROJECT_ID}/reports/run-v43-api"
    )
    assert wrong_project.status_code == 404
    missing_run = client.get(
        f"/runtime-v3/projects/{PROJECT_ID}/reports/run-missing"
    )
    assert missing_run.status_code == 404
    invalid_format = client.get(
        f"/runtime-v3/projects/{PROJECT_ID}/dossier/export",
        params={"format": "html"},
    )
    assert invalid_format.status_code == 422
