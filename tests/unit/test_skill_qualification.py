"""Experience Skill qualification: the stage-candidate boundary.

An Experience Skill is reusable whole-target knowledge.  A single Web/Stage1
observation may be auditable, but it must never be publishable, and a stale
draft manifest must never unlock the publication gate.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane import create_app  # noqa: E402
from netsec_control_plane.app import _engagement_skill_qualification  # noqa: E402
from netsec_control_plane.store import WebAssessmentRecord  # noqa: E402
from netsec_v2_contracts import (  # noqa: E402
    AgentEvent,
    Asset,
    AssetStatus,
    AssetType,
    CandidateFinding,
    EvidenceReference,
    EvidenceStage,
    EvidenceType,
    HostRunRecord,
    HostRunStatus,
    TargetBinding,
    WebSurface,
)

ENGAGEMENT_ID = "eng-skill-qualification"


def _asset(asset_id: str = "asset-1", status: AssetStatus = AssetStatus.APPROVED) -> Asset:
    return Asset(
        asset_id=asset_id,
        asset_type=AssetType.URL,
        value="http://app.example.test/login.php",
        status=status,
        scope_snapshot_id="scope-1",
    )


def _evidence(evidence_id: str = "ev-1", asset_id: str | None = "asset-1") -> EvidenceReference:
    return EvidenceReference(
        evidence_id=evidence_id,
        stage=EvidenceStage.WEB_ASSET,
        target_binding=(
            TargetBinding(asset_id=asset_id)
            if asset_id
            else TargetBinding(run_id="run-unknown")
        ),
        artifact_uri="runtime/evidence/web/httpx.json",
        evidence_type=EvidenceType.RAW_OUTPUT,
    )


def _assessment(
    *,
    asset_ids=("asset-1",),
    evidence_asset_ids=("asset-1",),
) -> WebAssessmentRecord:
    return WebAssessmentRecord(
        engagement_id=ENGAGEMENT_ID,
        asset_ids=tuple(asset_ids),
        web_surface=WebSurface(urls=("http://app.example.test/login.php",)),
        candidate_findings=(
            CandidateFinding(
                finding_id="finding-1",
                title="Exposed entry point",
                category="exposure",
                severity_signal="medium",
                evidence_refs=tuple(
                    _evidence(f"ev-{index + 1}", asset_id)
                    for index, asset_id in enumerate(evidence_asset_ids)
                ),
            ),
        ),
    )


def _host_run(run_id: str, status: HostRunStatus) -> HostRunRecord:
    return HostRunRecord.model_construct(
        run_id=run_id,
        engagement_id=ENGAGEMENT_ID,
        status=status,
        handoff=None,
    )


def _final_report_event(
    report_id: str = "rpt-1",
    evidence_ids: tuple[str, ...] = ("ev-1",),
) -> AgentEvent:
    return AgentEvent(
        event_id=f"event-{report_id}",
        engagement_id=ENGAGEMENT_ID,
        graph_run_id="graph-run-1",
        event_type="report.finalized",
        actor="report_writer",
        payload={
            "lifecycle": {
                "engagement_id": ENGAGEMENT_ID,
                "report_id": report_id,
                "status": "final",
            },
            "report": {
                "report_id": report_id,
                "findings": [
                    {"finding_id": "f-1", "evidence_refs": list(evidence_ids)},
                ],
            },
        },
    )


class _StubStore:
    def __init__(
        self,
        *,
        assets=(),
        assessment=None,
        host_runs=(),
        events=(),
    ) -> None:
        self._assets = tuple(assets)
        self._assessment = assessment
        self._host_runs = tuple(host_runs)
        self._events = tuple(events)

    def list_assets(self, engagement_id: str):
        return self._assets

    def get_web_assessment(self, engagement_id: str):
        return self._assessment

    def list_host_runs(self, engagement_id: str):
        return self._host_runs

    def list_events(self, engagement_id: str):
        return self._events


def _qualification(**kwargs):
    runtime = SimpleNamespace(active_store=_StubStore(**kwargs))
    return _engagement_skill_qualification(ENGAGEMENT_ID, runtime=runtime)


def test_asm_only_complete_target_is_eligible() -> None:
    """ASM-only runs may qualify; Host runs are bounded when present, not required."""
    qualification = _qualification(
        assets=(_asset(),),
        assessment=_assessment(),
        host_runs=(),
        events=(_final_report_event(),),
    )

    assert qualification.status == "eligible"
    assert qualification.kind == "complete_target_experience"
    assert qualification.target_asset_ids == ("asset-1",)
    assert qualification.covered_asset_ids == ("asset-1",)
    assert qualification.evidence_lineage == ("ev-1",)
    assert qualification.report_lineage == ("rpt-1",)


def test_stage1_only_without_report_is_blocked() -> None:
    qualification = _qualification(
        assets=(_asset(),),
        assessment=_assessment(),
        host_runs=(),
        events=(),
    )

    assert qualification.status == "blocked"
    assert qualification.kind == "stage_candidate"
    assert any("final report" in reason for reason in qualification.reasons)


def test_active_host_run_blocks_qualification() -> None:
    qualification = _qualification(
        assets=(_asset(),),
        assessment=_assessment(),
        host_runs=(_host_run("run-running", HostRunStatus.RUNNING),),
        events=(_final_report_event(),),
    )

    assert qualification.status == "blocked"
    assert any("still active" in reason for reason in qualification.reasons)
    assert qualification.terminal_run_ids == ()


def test_recovery_lineage_without_accepted_evidence_is_blocked() -> None:
    """只靠 report-recovery lineage 不足以发布：证据必须已被接受。"""
    recovery = AgentEvent(
        event_id="event-recovery-1",
        engagement_id=ENGAGEMENT_ID,
        graph_run_id="graph-run-1",
        event_type="host_stage.node_executed",
        actor="embedded_agent_worker",
        run_id="run-recovery-1",
        payload={"host_stage_node": "host_report_recovery"},
    )

    qualification = _qualification(
        assets=(_asset(),),
        assessment=_assessment(),
        host_runs=(_host_run("run-recovery-1", HostRunStatus.SUCCEEDED),),
        events=(recovery,),
    )

    assert qualification.status == "blocked"
    assert any("evidence-judge-accepted" in reason for reason in qualification.reasons)


def test_incomplete_coverage_and_unbound_evidence_block_qualification() -> None:
    qualification = _qualification(
        assets=(_asset("asset-1"), _asset("asset-2")),
        assessment=_assessment(asset_ids=("asset-1",), evidence_asset_ids=(None,)),
        host_runs=(_host_run("run-1", HostRunStatus.SUCCEEDED),),
        events=(_final_report_event(),),
    )

    assert qualification.status == "blocked"
    reasons = " ".join(qualification.reasons)
    assert "does not cover" in reasons
    assert "target-bound evidence" in reasons


def _seed_stage1_engagement(client: TestClient, engagement_id: str) -> str:
    client.post(
        "/engagements",
        json={"engagement_id": engagement_id, "root_domains": ["example.test"]},
    )
    ingested = client.post(
        f"/engagements/{engagement_id}/assets:ingest",
        json={
            "discoveries": [
                {
                    "asset_type": "subdomain",
                    "value": "www.example.test",
                    "source_id": "manual-1",
                    "source_type": "operator_manual",
                }
            ]
        },
    )
    asset_id = ingested.json()["assets"][0]["asset_id"]
    client.post(
        f"/engagements/{engagement_id}/assets:approve",
        json={"asset_ids": [asset_id], "actor_id": "operator"},
    )
    client.post(
        f"/engagements/{engagement_id}/web-surface:probe",
        json={
            "asset_ids": [asset_id],
            "actor_id": "operator",
            "profile": {"dry_run": True},
        },
    )
    return asset_id


def test_stage1_distillation_persists_stage_candidate_without_publication_gate() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-skill-stage-candidate-1"
    _seed_stage1_engagement(client, engagement_id)

    distilled = client.post(
        f"/engagements/{engagement_id}/skills:draft",
        json={"actor_id": "operator", "name": "stage1-web-experience"},
    )
    assert distilled.status_code == 200, distilled.text
    payload = distilled.json()
    assert payload["draft_path"], "stage candidates must be persisted for audit"
    assert payload["result"]["ready_for_review"] is False
    assert payload["event"]["event_type"] == "skill.draft_stage_candidate"
    qualification = payload["event"]["payload"]["qualification"]
    assert qualification["status"] == "blocked"
    assert qualification["kind"] == "stage_candidate"

    gate = client.post(
        f"/engagements/{engagement_id}/skills/drafts/stage1-web-experience:request-publication",
    )
    assert gate.status_code >= 400, "a stage candidate must not open a publication gate"

    drafts = client.get("/skills/drafts").json()["drafts"]
    published = [item for item in drafts if item["name"] == "stage1-web-experience"]
    assert published, "the stage candidate must stay visible on the Skills page"
    assert published[0]["ready_for_review"] is False
    assert published[0]["qualification_status"] == "blocked"
