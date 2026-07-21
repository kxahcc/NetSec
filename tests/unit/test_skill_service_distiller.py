from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))

from netsec_skill_service import (  # noqa: E402
    SkillDistillationInput,
    SkillDistillationRequest,
    SkillDistiller,
    SkillDraftStore,
    SkillRegistry,
    SkillStatus,
)
from netsec_v2_contracts import (  # noqa: E402
    Asset,
    AssetStatus,
    AssetType,
    CandidateFinding,
    EvidenceReference,
    EvidenceStage,
    EvidenceType,
    RiskMode,
    TargetBinding,
    WebSurface,
)


def approved_asset() -> Asset:
    return Asset(
        asset_id="asset-1",
        asset_type=AssetType.SUBDOMAIN,
        value="app.example.test",
        status=AssetStatus.APPROVED,
        scope_snapshot_id="scope-1",
    )


def evidence_ref() -> EvidenceReference:
    return EvidenceReference(
        evidence_id="evidence-web-1",
        stage=EvidenceStage.WEB_ASSET,
        target_binding=TargetBinding(domain="app.example.test"),
        artifact_uri="runtime/evidence/web-surface/run/httpx.json",
        artifact_hash="sha256:abc123",
        evidence_type=EvidenceType.RAW_OUTPUT,
    )


def test_skill_distiller_creates_sanitized_ready_draft() -> None:
    evidence = evidence_ref()
    result = SkillDistiller().distill(
        SkillDistillationInput(
            engagement_id="eng-skill-1",
            risk_mode=RiskMode.STANDARD_VERIFY,
            assets=(approved_asset(),),
            web_surface=WebSurface(
                urls=("https://app.example.test",),
                technologies=("nginx", "React"),
                services=("https",),
                admin_interfaces=("https://app.example.test/admin",),
            ),
            candidate_findings=(
                CandidateFinding(
                    finding_id="finding-1",
                    title="Exposed admin panel",
                    category="exposed-panel",
                    severity_signal="medium",
                    evidence_refs=(evidence,),
                ),
            ),
            evidence_refs=(evidence,),
        ),
        SkillDistillationRequest(source_run_id="web-surface-1"),
    )

    assert result.ready_for_review is True
    assert result.skill.status is SkillStatus.DRAFT
    assert "app.example.test" not in result.skill.body
    assert "<target_host>" in result.redacted_targets
    assert "evidence-web-1" in result.skill.upstream_refs
    assert {check.check_id: check.passed for check in result.checks}["secret_scan"] is True


def test_skill_distiller_blocks_draft_without_evidence_refs() -> None:
    result = SkillDistiller().distill(
        SkillDistillationInput(
            engagement_id="eng-skill-2",
            risk_mode=RiskMode.SAFE_RECON,
            assets=(approved_asset(),),
            web_surface=WebSurface(urls=("https://app.example.test",), services=("https",)),
            candidate_findings=(),
            evidence_refs=(),
        ),
        SkillDistillationRequest(),
    )

    assert result.ready_for_review is False
    evidence_check = next(check for check in result.checks if check.check_id == "evidence_refs")
    assert evidence_check.severity == "blocker"


def test_skill_draft_store_saves_and_approves_runtime_skill(tmp_path: Path) -> None:
    evidence = evidence_ref()
    result = SkillDistiller().distill(
        SkillDistillationInput(
            engagement_id="eng-skill-3",
            risk_mode=RiskMode.STANDARD_VERIFY,
            assets=(approved_asset(),),
            web_surface=WebSurface(technologies=("nginx",), services=("https",)),
            candidate_findings=(),
            evidence_refs=(evidence,),
        ),
        SkillDistillationRequest(name="distilled-web-nginx"),
    )
    store = SkillDraftStore(draft_root=tmp_path / "drafts", approved_root=tmp_path / "approved")

    draft_path = store.save_draft(result)
    record = store.get_draft_record("distilled-web-nginx")
    approved, approved_path = store.approve_draft("distilled-web-nginx", actor_id="operator")
    registry = SkillRegistry(root=tmp_path / "builtins", extra_roots=(tmp_path / "approved",))

    assert draft_path.exists()
    assert record.manifest_path is not None
    assert Path(record.manifest_path).exists()
    assert record.ready_for_review is True
    assert [check.check_id for check in record.checks] == [
        "secret_scan",
        "target_redaction",
        "evidence_refs",
        "duplicate_detection",
    ]
    assert approved.status is SkillStatus.APPROVED
    assert approved.review.sanitized is True
    assert approved_path.exists()
    assert [skill.name for skill in registry.list_skills()] == ["distilled-web-nginx"]
