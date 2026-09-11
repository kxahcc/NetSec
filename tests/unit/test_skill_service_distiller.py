from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))

from netsec_skill_service import (  # noqa: E402
    NetSecSkill,
    SkillApplicability,
    SkillDistillationInput,
    SkillDistillationRequest,
    SkillDistiller,
    SkillDraftStore,
    SkillKind,
    SkillQualification,
    SkillRegistry,
    SkillReview,
    SkillStatus,
    load_skill_markdown,
    skill_to_markdown,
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


def eligible_qualification() -> SkillQualification:
    """A complete-target experience snapshot, as the control plane computes it."""
    return SkillQualification(
        kind="complete_target_experience",
        status="eligible",
        source_engagement_id="eng-skill-1",
        covered_asset_ids=("asset-1",),
        target_asset_ids=("asset-1",),
        evidence_lineage=("evidence-web-1",),
        report_lineage=("rpt-1",),
        terminal_run_ids=("run-1",),
    )


def test_skill_to_markdown_uses_standard_frontmatter_schema() -> None:
    skill = NetSecSkill(
        name="distilled-web-admin-panel",
        version="0.1.0",
        kind=SkillKind.EXPERIENCE,
        status=SkillStatus.APPROVED,
        title="Distilled Admin Panel Pattern",
        summary="Reusable evidence-backed admin panel discovery pattern.",
        applies_to=SkillApplicability(
            technologies=("nginx",),
            services=("https",),
            vulnerability_families=("exposed-panel",),
            asset_types=(AssetType.SUBDOMAIN,),
            risk_modes=(RiskMode.MANUAL_REVIEW,),
        ),
        risk=RiskMode.MANUAL_REVIEW,
        evidence_requirements=("Use target-bound evidence refs before applying this pattern.",),
        tags=("distilled", "exposed-panel", "web"),
        metadata={
            "category": "web-application",
            "tech_stack": ["nginx"],
            "cwe_ids": ["CWE-200"],
            "chains_with": ["attack-xxe"],
            "prerequisites": ["approved subdomain scope"],
            "severity_boost": {"attack-xxe": "admin panel + XXE = file read"},
        },
        source_run_id="run-abc-123",
        review=SkillReview(sanitized=True, reviewed_by="operator", notes="pytest"),
    )

    markdown = skill_to_markdown(skill)
    assert "description: Reusable evidence-backed admin panel discovery pattern." in markdown
    assert "\nsummary:" not in markdown
    assert "name: distilled-web-admin-panel" in markdown
    assert "kind: experience" in markdown
    assert "status: approved" in markdown
    assert "source_run_id: run-abc-123" in markdown
    assert "tech_stack:" in markdown and "cwe_ids:" in markdown
    assert "chains_with:" in markdown and "prerequisites:" in markdown
    assert "severity_boost:" in markdown
    assert "applies_to:" in markdown
    assert "evidence_requirements:" in markdown
    assert "review:" in markdown

    reloaded = load_skill_markdown(markdown)
    assert reloaded.name == "distilled-web-admin-panel"
    assert reloaded.summary == "Reusable evidence-backed admin panel discovery pattern."
    assert reloaded.kind is SkillKind.EXPERIENCE
    assert reloaded.status is SkillStatus.APPROVED
    assert reloaded.source_run_id == "run-abc-123"
    assert reloaded.metadata.get("tech_stack") == ["nginx"]
    assert reloaded.metadata.get("cwe_ids") == ["CWE-200"]
    assert reloaded.metadata.get("chains_with") == ["attack-xxe"]
    assert reloaded.metadata.get("category") == "web-application"


def test_skill_distiller_creates_sanitized_ready_draft() -> None:
    evidence = evidence_ref()
    result = SkillDistiller().distill(
        SkillDistillationInput(
            engagement_id="eng-skill-1",
            risk_mode=RiskMode.MANUAL_REVIEW,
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
            qualification=eligible_qualification(),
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
            risk_mode=RiskMode.SAFE_MODE,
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


def test_skill_distiller_allows_stage1_workflow_draft_without_evidence_refs() -> None:
    result = SkillDistiller().distill(
        SkillDistillationInput(
            engagement_id="eng-skill-2b",
            risk_mode=RiskMode.SAFE_MODE,
            assets=(approved_asset(),),
            web_surface=WebSurface(urls=("https://app.example.test",), services=("https",)),
            candidate_findings=(),
            evidence_refs=(),
            qualification=eligible_qualification(),
        ),
        SkillDistillationRequest(success_level="stage1_candidate"),
    )

    assert result.ready_for_review is True
    evidence_check = next(check for check in result.checks if check.check_id == "evidence_refs")
    assert evidence_check.passed is False
    assert evidence_check.severity == "warning"


def test_skill_draft_store_saves_and_approves_runtime_skill(tmp_path: Path) -> None:
    evidence = evidence_ref()
    result = SkillDistiller().distill(
        SkillDistillationInput(
            engagement_id="eng-skill-3",
            risk_mode=RiskMode.MANUAL_REVIEW,
            assets=(approved_asset(),),
            web_surface=WebSurface(technologies=("nginx",), services=("https",)),
            candidate_findings=(),
            evidence_refs=(evidence,),
            qualification=eligible_qualification(),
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
        "complete_target_qualification",
    ]
    assert approved.status is SkillStatus.APPROVED
    assert approved.review.sanitized is True
    assert approved_path.exists()
    assert [skill.name for skill in registry.list_skills()] == ["distilled-web-nginx"]


def test_skill_distiller_keeps_stage_candidate_unpublishable() -> None:
    """One stage observation may be auditable, never publishable."""
    result = SkillDistiller().distill(
        SkillDistillationInput(
            engagement_id="eng-skill-stage",
            risk_mode=RiskMode.MANUAL_REVIEW,
            assets=(approved_asset(),),
            web_surface=WebSurface(urls=("https://app.example.test",), services=("https",)),
            candidate_findings=(),
            evidence_refs=(evidence_ref(),),
        ),
        SkillDistillationRequest(success_level="stage1_candidate"),
    )

    assert result.ready_for_review is False
    assert result.skill.qualification.status == "blocked"
    assert result.skill.qualification.kind == "stage_candidate"
    blocker = next(
        check for check in result.checks if check.check_id == "complete_target_qualification"
    )
    assert blocker.passed is False
    assert blocker.severity == "blocker"


def test_skill_draft_store_keeps_stage_candidate_and_blocks_approval(tmp_path: Path) -> None:
    result = SkillDistiller().distill(
        SkillDistillationInput(
            engagement_id="eng-skill-stage",
            risk_mode=RiskMode.MANUAL_REVIEW,
            assets=(approved_asset(),),
            web_surface=WebSurface(technologies=("nginx",), services=("https",)),
            candidate_findings=(),
            evidence_refs=(evidence_ref(),),
        ),
        SkillDistillationRequest(name="stage-candidate-nginx"),
    )
    store = SkillDraftStore(draft_root=tmp_path / "drafts", approved_root=tmp_path / "approved")

    draft_path = store.save_draft(result)
    record = store.get_draft_record("stage-candidate-nginx")

    assert draft_path.exists(), "stage candidates must stay auditable"
    assert record.ready_for_review is False
    assert record.skill.qualification.status == "blocked"
    with pytest.raises(ValueError):
        store.approve_draft("stage-candidate-nginx", actor_id="operator")


def test_skill_draft_store_refresh_qualification_gates_publication(tmp_path: Path) -> None:
    """A stale manifest must not keep a draft publishable after re-check."""
    result = SkillDistiller().distill(
        SkillDistillationInput(
            engagement_id="eng-skill-refresh",
            risk_mode=RiskMode.MANUAL_REVIEW,
            assets=(approved_asset(),),
            web_surface=WebSurface(technologies=("nginx",), services=("https",)),
            candidate_findings=(),
            evidence_refs=(evidence_ref(),),
            qualification=eligible_qualification(),
        ),
        SkillDistillationRequest(name="refresh-qualification-nginx"),
    )
    store = SkillDraftStore(draft_root=tmp_path / "drafts", approved_root=tmp_path / "approved")
    store.save_draft(result)
    assert store.get_draft_record("refresh-qualification-nginx").ready_for_review is True

    refreshed = store.refresh_qualification(
        "refresh-qualification-nginx",
        SkillQualification(
            kind="stage_candidate",
            status="blocked",
            reasons=("host run(s) still active: run-2",),
            source_engagement_id="eng-skill-refresh",
        ),
    )

    assert refreshed.ready_for_review is False
    assert refreshed.skill.qualification.reasons == ("host run(s) still active: run-2",)
    with pytest.raises(ValueError):
        store.approve_draft("refresh-qualification-nginx", actor_id="operator")
