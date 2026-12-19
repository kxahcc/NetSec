from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from netsec_v2_contracts import (
    Asset,
    AssetType,
    CandidateFinding,
    EvidenceReference,
    HostRunRecord,
    RiskMode,
    WebSurface,
)

from .models import (
    NetSecSkill,
    SkillApplicability,
    SkillKind,
    SkillQualification,
    SkillReview,
    SkillStatus,
)
from .registry import load_skill_file

SECRET_PATTERNS = (
    re.compile(r"(?i)(api[_-]?key|secret|token|password|passwd|authorization)\s*[:=]\s*['\"]?[a-z0-9_\-./+=]{8,}"),
    re.compile(r"(?i)bearer\s+[a-z0-9_\-./+=]{16,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
)


class SkillDistillationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    actor_id: str = Field(default="operator", min_length=1)
    name: str | None = None
    title: str | None = None
    source_run_id: str | None = None
    success_level: Literal["stage1_candidate", "l3_candidate", "command_primitive", "l4_control", "l5_impact"] = (
        "l3_candidate"
    )
    include_host_runs: bool = True


class SkillLLMDraftProposal(BaseModel):
    """Structured output produced by the Skill Distiller Agent role."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(min_length=2, max_length=128)
    title: str = Field(min_length=2, max_length=180)
    summary: str = Field(min_length=8, max_length=1200)
    technologies: tuple[str, ...] = Field(default_factory=tuple)
    services: tuple[str, ...] = Field(default_factory=tuple)
    vulnerability_families: tuple[str, ...] = Field(default_factory=tuple)
    reasoning_steps: tuple[str, ...] = Field(default_factory=tuple)
    tool_sequence: tuple[str, ...] = Field(default_factory=tuple)
    failure_repairs: tuple[str, ...] = Field(default_factory=tuple)
    negative_lessons: tuple[str, ...] = Field(default_factory=tuple)
    evidence_requirements: tuple[str, ...] = Field(default_factory=tuple)
    scope_constraints: tuple[str, ...] = Field(default_factory=tuple)
    tags: tuple[str, ...] = Field(default_factory=tuple)
    source_observation_refs: tuple[str, ...] = Field(default_factory=tuple)


class SkillLLMReviewVerdict(BaseModel):
    """Independent Reviewer output for one LLM-distilled proposal."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    decision: Literal["approve", "revise", "reject"]
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    generalizable: bool = False
    evidence_trace_complete: bool = False
    target_redacted: bool = False
    secret_free: bool = False
    scope_safe: bool = False
    issues: tuple[str, ...] = Field(default_factory=tuple)
    suggested_changes: tuple[str, ...] = Field(default_factory=tuple)
    failure_lessons_preserved: bool = False
    rationale: str = Field(default="", max_length=2400)


class SkillDistillationCheck(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    check_id: str
    passed: bool
    severity: Literal["info", "warning", "blocker"]
    detail: str


class SkillDistillationResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    skill: NetSecSkill
    checks: tuple[SkillDistillationCheck, ...] = Field(default_factory=tuple)
    duplicate_candidates: tuple[str, ...] = Field(default_factory=tuple)
    ready_for_review: bool = False
    redacted_targets: tuple[str, ...] = Field(default_factory=tuple)


class SkillDraftRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    skill: NetSecSkill
    checks: tuple[SkillDistillationCheck, ...] = Field(default_factory=tuple)
    duplicate_candidates: tuple[str, ...] = Field(default_factory=tuple)
    ready_for_review: bool = False
    redacted_targets: tuple[str, ...] = Field(default_factory=tuple)
    markdown_path: str
    manifest_path: str | None = None


@dataclass(frozen=True)
class SkillDistillationInput:
    engagement_id: str
    risk_mode: RiskMode
    assets: tuple[Asset, ...]
    web_surface: WebSurface
    candidate_findings: tuple[CandidateFinding, ...]
    evidence_refs: tuple[EvidenceReference, ...]
    host_runs: tuple[HostRunRecord, ...] = ()
    existing_skills: tuple[NetSecSkill, ...] = ()
    qualification: SkillQualification = field(default_factory=SkillQualification)


class SkillDistiller:
    def distill(self, source: SkillDistillationInput, request: SkillDistillationRequest) -> SkillDistillationResult:
        target_values = _target_values(source.assets)
        technologies = _safe_terms(source.web_surface.technologies, fallback=("generic-web",))
        services = _safe_terms(
            (*source.web_surface.services, *(item.service for item in source.web_surface.service_observations)),
            fallback=("http", "https"),
        )
        finding_categories = _safe_terms((finding.category for finding in source.candidate_findings), fallback=("exposure",))
        asset_types = tuple(sorted({asset.asset_type for asset in source.assets if asset.asset_type in _WEB_ASSET_TYPES}, key=lambda item: item.value))
        skill_name = _skill_name(request.name, technologies=technologies, services=services, findings=finding_categories)
        title = request.title or _title_for_skill(technologies=technologies, findings=finding_categories)
        body = _redact_text(
            _skill_body(
                title=title,
                success_level=request.success_level,
                technologies=technologies,
                services=services,
                finding_categories=finding_categories,
                web_surface=source.web_surface,
                candidate_findings=source.candidate_findings,
                evidence_refs=source.evidence_refs,
                host_runs=source.host_runs if request.include_host_runs else (),
            ),
            target_values,
        )
        skill = NetSecSkill(
            name=skill_name,
            kind=SkillKind.EXPERIENCE,
            version="0.1.0",
            status=SkillStatus.DRAFT,
            title=title,
            summary=_summary_for_skill(technologies=technologies, services=services, findings=finding_categories),
            applies_to=SkillApplicability(
                technologies=technologies,
                services=services,
                vulnerability_families=finding_categories,
                asset_types=asset_types or (AssetType.SUBDOMAIN, AssetType.URL),
                risk_modes=(RiskMode.SAFE_MODE, RiskMode.MANUAL_REVIEW, RiskMode.OPEN_MODE),
            ),
            risk=source.risk_mode,
            evidence_requirements=(
                "Use current-run target-bound evidence refs before applying this pattern.",
                "Do not treat banners, titles, attempted commands, or dry-run output as compromise proof.",
                "Keep Stage 1 usage non-destructive; escalate to Host Agent only after scope and assessment coverage gates.",
            ),
            tags=tuple(sorted({"distilled", "web", "stage1", *finding_categories[:4]})),
            source_run_id=request.source_run_id,
            upstream_refs=tuple(ref.evidence_id for ref in source.evidence_refs[:8]),
            review=SkillReview(
                sanitized=True,
                reviewed_by=None,
                reviewed_at=None,
                notes="Auto-distilled draft. Requires operator review before approval.",
            ),
            qualification=source.qualification,
            body=body,
        )
        duplicates = _duplicate_candidates(skill, source.existing_skills)
        require_evidence = bool(source.candidate_findings) or request.success_level != "stage1_candidate"
        checks = _distillation_checks(
            skill=skill,
            body=body,
            source=source,
            target_values=target_values,
            duplicates=duplicates,
            require_evidence=require_evidence,
        )
        ready_for_review = (
            source.qualification.status == "eligible"
            and all(check.passed or check.severity != "blocker" for check in checks)
        )
        return SkillDistillationResult(
            skill=skill,
            checks=checks,
            duplicate_candidates=duplicates,
            ready_for_review=ready_for_review,
            redacted_targets=tuple(sorted(_redacted_labels(target_values))),
        )

    def distill_llm_proposal(
        self,
        source: SkillDistillationInput,
        request: SkillDistillationRequest,
        proposal: SkillLLMDraftProposal | dict[str, Any],
        reviewer: SkillLLMReviewVerdict | dict[str, Any],
    ) -> SkillDistillationResult:
        """Validate an LLM proposal against deterministic product invariants.

        The model owns generalization and strategy extraction. The platform
        still owns secret/target scrubbing, evidence traceability, duplicate
        detection and the Human Gate before publication.
        """

        llm_proposal = proposal if isinstance(proposal, SkillLLMDraftProposal) else SkillLLMDraftProposal.model_validate(proposal)
        verdict = reviewer if isinstance(reviewer, SkillLLMReviewVerdict) else SkillLLMReviewVerdict.model_validate(reviewer)
        baseline = self.distill(source, request)
        targets = _target_values(source.assets)
        technologies = _safe_terms(llm_proposal.technologies, fallback=baseline.skill.applies_to.technologies)
        services = _safe_terms(llm_proposal.services, fallback=baseline.skill.applies_to.services)
        families = _safe_terms(llm_proposal.vulnerability_families, fallback=baseline.skill.applies_to.vulnerability_families)
        body = _redact_text(_llm_skill_body(llm_proposal, verdict, request=request), targets)
        summary = _redact_text(llm_proposal.summary, targets)
        title = _redact_text(llm_proposal.title, targets)
        skill = baseline.skill.model_copy(
            update={
                "kind": SkillKind.EXPERIENCE,
                "name": _skill_name(llm_proposal.name, technologies=technologies, services=services, findings=families),
                "title": title,
                "summary": summary,
                "applies_to": baseline.skill.applies_to.model_copy(
                    update={
                        "technologies": technologies,
                        "services": services,
                        "vulnerability_families": families,
                    }
                ),
                "evidence_requirements": tuple(
                    dict.fromkeys(
                        (
                            *llm_proposal.evidence_requirements,
                            *baseline.skill.evidence_requirements,
                        )
                    )
                ),
                "tags": tuple(sorted({"llm-distilled", "reviewed-by-agent", *baseline.skill.tags, *llm_proposal.tags})),
                "upstream_refs": tuple(
                    dict.fromkeys((*llm_proposal.source_observation_refs, *baseline.skill.upstream_refs))
                )[:24],
                "review": SkillReview(
                    sanitized=verdict.secret_free and verdict.target_redacted,
                    reviewed_by=None,
                    reviewed_at=None,
                    notes=(
                        f"Independent LLM Reviewer decision={verdict.decision} confidence={verdict.confidence:.2f}. "
                        "Human publication review remains required."
                    ),
                ),
                "body": body,
            }
        )
        duplicates = _duplicate_candidates(skill, source.existing_skills)
        deterministic_checks = _distillation_checks(
            skill=skill,
            body=body,
            source=source,
            target_values=targets,
            duplicates=duplicates,
            require_evidence=True,
        )
        llm_checks = (
            SkillDistillationCheck(
                check_id="llm_reviewer_verdict",
                passed=verdict.decision == "approve",
                severity="blocker" if verdict.decision == "reject" else "warning",
                detail=f"Independent Reviewer decision={verdict.decision}; confidence={verdict.confidence:.2f}.",
            ),
            SkillDistillationCheck(
                check_id="llm_generalization",
                passed=verdict.generalizable,
                severity="warning",
                detail="Reviewer marked the strategy as cross-run generalizable." if verdict.generalizable else "Reviewer did not confirm cross-run generalization.",
            ),
            SkillDistillationCheck(
                check_id="llm_evidence_trace",
                passed=verdict.evidence_trace_complete and bool(llm_proposal.source_observation_refs),
                severity="blocker",
                detail="Proposal preserves observation/evidence trace refs." if verdict.evidence_trace_complete else "Reviewer found an incomplete evidence trace.",
            ),
            SkillDistillationCheck(
                check_id="negative_path_learning",
                passed=bool(llm_proposal.negative_lessons) and verdict.failure_lessons_preserved,
                severity="warning",
                detail="Failure paths and repair lessons are preserved." if llm_proposal.negative_lessons else "No negative-path lesson was distilled.",
            ),
            SkillDistillationCheck(
                check_id="llm_scope_review",
                passed=verdict.scope_safe,
                severity="blocker",
                detail="Reviewer confirmed scope-safe reuse constraints." if verdict.scope_safe else "Reviewer did not confirm scope-safe reuse.",
            ),
        )
        checks = (*deterministic_checks, *llm_checks)
        ready_for_review = verdict.decision == "approve" and all(
            check.passed or check.severity != "blocker" for check in checks
        )
        return SkillDistillationResult(
            skill=skill,
            checks=checks,
            duplicate_candidates=duplicates,
            ready_for_review=ready_for_review,
            redacted_targets=tuple(sorted(_redacted_labels(targets))),
        )


class SkillDraftStore:
    def __init__(
        self,
        *,
        draft_root: str | Path = "runtime/skill-drafts",
        approved_root: str | Path = "runtime/approved-skills",
    ) -> None:
        self.draft_root = Path(draft_root)
        self.approved_root = Path(approved_root)

    def save_draft(self, result: SkillDistillationResult) -> Path:
        draft_dir = self.draft_root / _safe_path_part(result.skill.name)
        path = draft_dir / "SKILL.md"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(skill_to_markdown(result.skill), encoding="utf-8")
        manifest_path = draft_dir / "DISTILLATION.json"
        manifest_path.write_text(
            json.dumps(
                {
                    "schema_version": "v2.skill_distillation/1",
                    "skill_name": result.skill.name,
                    "skill_version": result.skill.version,
                    "ready_for_review": result.ready_for_review,
                    "checks": [check.model_dump(mode="json") for check in result.checks],
                    "duplicate_candidates": list(result.duplicate_candidates),
                    "redacted_targets": list(result.redacted_targets),
                    "qualification": result.skill.qualification.model_dump(mode="json"),
                    "markdown_path": str(path),
                    "created_at": _utc_now().isoformat(),
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        return path

    def list_drafts(self) -> tuple[NetSecSkill, ...]:
        return _load_skills_from_root(self.draft_root, statuses=(SkillStatus.DRAFT,))

    def list_draft_records(self) -> tuple[SkillDraftRecord, ...]:
        records = []
        for skill in self.list_drafts():
            records.append(self.get_draft_record(skill.name))
        return tuple(records)

    def get_draft_record(self, skill_name: str) -> SkillDraftRecord:
        markdown_path = self.draft_root / _safe_path_part(skill_name) / "SKILL.md"
        manifest_path = markdown_path.parent / "DISTILLATION.json"
        if not markdown_path.exists():
            raise FileNotFoundError(f"unknown skill draft {skill_name}")
        skill = load_skill_file(markdown_path)
        checks: tuple[SkillDistillationCheck, ...] = ()
        duplicate_candidates: tuple[str, ...] = ()
        redacted_targets: tuple[str, ...] = ()
        ready_for_review = (
            skill.review.sanitized
            and skill.qualification.status == "eligible"
        )
        manifest_string: str | None = None
        if manifest_path.exists():
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            checks = tuple(SkillDistillationCheck.model_validate(item) for item in manifest.get("checks", ()))
            duplicate_candidates = tuple(str(item) for item in manifest.get("duplicate_candidates", ()))
            redacted_targets = tuple(str(item) for item in manifest.get("redacted_targets", ()))
            ready_for_review = bool(manifest.get("ready_for_review", ready_for_review)) and (
                skill.qualification.status == "eligible"
            )
            manifest_string = str(manifest_path)
        return SkillDraftRecord(
            skill=skill,
            checks=checks,
            duplicate_candidates=duplicate_candidates,
            ready_for_review=ready_for_review,
            redacted_targets=redacted_targets,
            markdown_path=str(markdown_path),
            manifest_path=manifest_string,
        )

    def approve_draft(
        self,
        skill_name: str,
        *,
        actor_id: str,
        notes: str | None = None,
        qualification: SkillQualification | None = None,
    ) -> tuple[NetSecSkill, Path]:
        if qualification is not None:
            # The control plane owns qualification and recomputes it from the
            # live Engagement at review time.  Refreshing before approval means
            # a stale manifest can never unlock publication of a Skill whose
            # target coverage or lineage has since changed.
            self.refresh_qualification(skill_name, qualification)
        record = self.get_draft_record(skill_name)
        draft = record.skill
        if not record.manifest_path:
            raise ValueError("draft manifest is required before approval")
        if not record.ready_for_review:
            raise ValueError("draft is not ready for review")
        if record.skill.qualification.status != "eligible":
            raise ValueError(
                "draft is not qualified as a complete target experience"
            )
        if not draft.review.sanitized:
            raise ValueError("draft must pass sanitization checks before approval")
        if _secret_hits(skill_to_markdown(draft)):
            raise ValueError("draft contains possible secret material and cannot be approved")
        approved = draft.model_copy(
            update={
                "status": SkillStatus.APPROVED,
                "review": SkillReview(
                    sanitized=True,
                    reviewed_by=actor_id,
                    reviewed_at=_utc_now(),
                    notes=notes or "Approved from Skill Distiller draft.",
                ),
                "updated_at": _utc_now(),
            }
        )
        path = self.approved_root / _safe_path_part(approved.name) / "SKILL.md"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(skill_to_markdown(approved), encoding="utf-8")
        # Keep the review manifest for audit, but retire the source entry from
        # the active draft queue once the approved version is persisted.
        draft_path = self.draft_root / _safe_path_part(approved.name) / "SKILL.md"
        draft_path.write_text(skill_to_markdown(approved), encoding="utf-8")
        return approved, path

    def refresh_qualification(
        self,
        skill_name: str,
        qualification: SkillQualification,
    ) -> SkillDraftRecord:
        """Persist a control-plane recomputed qualification onto a draft.

        Drafts keep their markdown body and distillation checks; only the
        qualification block and the derived ``ready_for_review`` flag are
        rewritten so the draft file, the manifest and every UI projection
        agree with the current Engagement state.
        """
        draft_dir = self.draft_root / _safe_path_part(skill_name)
        path = draft_dir / "SKILL.md"
        if not path.exists():
            raise FileNotFoundError(f"unknown skill draft {skill_name}")
        skill = load_skill_file(path)
        eligible = qualification.status == "eligible"
        updated = skill.model_copy(
            update={"qualification": qualification, "updated_at": _utc_now()}
        )
        path.write_text(skill_to_markdown(updated), encoding="utf-8")
        manifest_path = draft_dir / "DISTILLATION.json"
        manifest: dict[str, Any] = {}
        if manifest_path.exists():
            try:
                loaded = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                loaded = None
            if isinstance(loaded, dict):
                manifest = loaded
        checks = tuple(
            SkillDistillationCheck.model_validate(item)
            for item in manifest.get("checks", ())
        )
        manifest.update(
            {
                "qualification": qualification.model_dump(mode="json"),
                "ready_for_review": eligible
                and updated.review.sanitized
                and all(check.passed or check.severity != "blocker" for check in checks),
                "markdown_path": str(path),
            }
        )
        manifest_path.write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        return self.get_draft_record(skill_name)

    def reject_draft(
        self,
        skill_name: str,
        *,
        actor_id: str,
        notes: str | None = None,
    ) -> tuple[NetSecSkill, Path]:
        record = self.get_draft_record(skill_name)
        rejected = record.skill.model_copy(
            update={
                "status": SkillStatus.REJECTED,
                "review": SkillReview(
                    sanitized=record.skill.review.sanitized,
                    reviewed_by=actor_id,
                    reviewed_at=_utc_now(),
                    notes=notes or "Rejected during Skill publication review.",
                ),
                "updated_at": _utc_now(),
            }
        )
        path = self.draft_root / _safe_path_part(rejected.name) / "SKILL.md"
        path.write_text(skill_to_markdown(rejected), encoding="utf-8")
        return rejected, path

    def get_draft(self, skill_name: str) -> NetSecSkill:
        path = self.draft_root / _safe_path_part(skill_name) / "SKILL.md"
        if not path.exists():
            raise FileNotFoundError(f"unknown skill draft {skill_name}")
        return load_skill_file(path)


def default_runtime_approved_skills_root() -> Path:
    return Path("runtime/approved-skills")


_STANDARD_SKILL_FRONTMATTER_KEYS = (
    "author",
    "category",
    "tech_stack",
    "cwe_ids",
    "chains_with",
    "prerequisites",
    "severity_boost",
    "owasp_id",
    "cis_id",
    "original_name",
    "upstream_path",
)


def _standard_skill_frontmatter(skill: NetSecSkill) -> dict[str, Any]:
    """Render a Skill file with the upstream-standard frontmatter schema.

    ``description`` is the required human/AI readable summary; optional
    upstream keys (category, tech_stack, cwe_ids, chains_with, prerequisites,
    severity_boost, owasp_id, cis_id) are promoted to top level. System-owned
    lifecycle fields stay explicit (kind/status/source_run_id/applies_to/
    evidence_requirements/review) so the file round-trips through the same
    loader without losing governance metadata.
    """

    metadata = dict(skill.metadata or {})
    frontmatter: dict[str, Any] = {
        "name": skill.name,
        "description": (skill.summary or skill.title or skill.name).strip(),
        "version": skill.version,
        "kind": skill.kind.value,
        "status": skill.status.value,
    }
    if skill.title and skill.title != skill.name:
        frontmatter["title"] = skill.title
    if skill.source_run_id:
        frontmatter["source_run_id"] = skill.source_run_id
    for key in _STANDARD_SKILL_FRONTMATTER_KEYS:
        if key in metadata:
            frontmatter[key] = metadata.pop(key)
    if skill.tags:
        frontmatter["tags"] = list(skill.tags)
    if skill.allowed_tools:
        frontmatter["allowed_tools"] = list(skill.allowed_tools)
    if skill.upstream_refs:
        frontmatter["upstream_refs"] = list(skill.upstream_refs)
    applies_to = skill.applies_to.model_dump(mode="json") if skill.applies_to is not None else {}
    if any(applies_to.values()):
        frontmatter["applies_to"] = applies_to
    if skill.risk.value != "safe_mode":
        frontmatter["risk"] = skill.risk.value
    if skill.evidence_requirements:
        frontmatter["evidence_requirements"] = list(skill.evidence_requirements)
    frontmatter["qualification"] = skill.qualification.model_dump(mode="json")
    if skill.review.reviewed_by or skill.review.sanitized or skill.review.notes:
        review: dict[str, Any] = {"sanitized": skill.review.sanitized}
        if skill.review.reviewed_by:
            review["reviewed_by"] = skill.review.reviewed_by
        if skill.review.notes:
            review["notes"] = skill.review.notes
        frontmatter["review"] = review
    if metadata:
        frontmatter["metadata"] = metadata
    return frontmatter


def skill_to_markdown(skill: NetSecSkill) -> str:
    frontmatter = _standard_skill_frontmatter(skill)
    rendered = yaml.safe_dump(frontmatter, sort_keys=False, allow_unicode=True).strip()
    return f"---\n{rendered}\n---\n{skill.body.strip()}\n"


def _load_skills_from_root(root: Path, *, statuses: tuple[SkillStatus, ...]) -> tuple[NetSecSkill, ...]:
    if not root.exists():
        return ()
    loaded: list[NetSecSkill] = []
    for path in sorted(root.glob("**/SKILL.md")):
        try:
            skill = load_skill_file(path)
        except Exception:
            # Runtime Skill drafts are operator-editable artifacts. A malformed or
            # legacy draft must not take down readiness, report, or task cockpit
            # endpoints. Import/review surfaces can still expose validation errors
            # when an operator selects the concrete draft.
            continue
        if skill.status in statuses:
            loaded.append(skill)
    return tuple(sorted(loaded, key=lambda item: (item.name, item.version)))


def _skill_body(
    *,
    title: str,
    success_level: str,
    technologies: tuple[str, ...],
    services: tuple[str, ...],
    finding_categories: tuple[str, ...],
    web_surface: WebSurface,
    candidate_findings: tuple[CandidateFinding, ...],
    evidence_refs: tuple[EvidenceReference, ...],
    host_runs: tuple[HostRunRecord, ...],
) -> str:
    evidence_ids = [ref.evidence_id for ref in evidence_refs[:8]]
    finding_lines = [
        f"- `{finding.category}` / `{finding.severity_signal}`: {finding.title} (stage cap `{finding.stage_cap}`)"
        for finding in candidate_findings[:8]
    ]
    host_run_lines = [
        f"- `{run.run_id}` status=`{run.status.value}` target=`<approved_host_target>` evidence_namespace=`{run.handoff.run_isolation.evidence_namespace}`"
        for run in host_runs[:5]
    ]
    return "\n".join(
        [
            f"# {title}",
            "",
            "## Purpose",
            "",
            "Reuse this pattern when a fresh authorized engagement shows a similar Web Asset Intelligence context.",
            "",
            "## Applicability",
            "",
            f"- Success level observed: `{success_level}`",
            f"- Technologies: `{', '.join(technologies)}`",
            f"- Services: `{', '.join(services)}`",
            f"- Candidate families: `{', '.join(finding_categories)}`",
            "",
            "## Reasoning pattern",
            "",
            "1. Start from approved scope roots and keep all newly discovered assets as candidates.",
            "2. Normalize assets, review ownership confidence and risk flags, then require operator approval.",
            "3. Run non-destructive Web surface probes on approved assets only.",
            "4. Classify URL, path, API, admin, login, exposure, technology, WAF/CDN and service-observation signals.",
            "5. Promote only evidence-backed candidate findings and keep Stage 1 conclusions below compromise proof.",
            "6. Prepare Host Agent handoff only for Stage2-ready targets: Web-covered domain assets or approved direct IP/service targets.",
            "",
            "## Tool capability sequence",
            "",
            "- Passive discovery and candidate ingestion",
            "- Scope/asset approval gate",
            "- httpx/tlsx/wafw00f/cdncheck/katana/Nuclei safe/naabu/Nmap as permitted by profile and quota",
            "- Evidence Explorer, Flow State, Knowledge Gateway and Report Preview review",
            "- Stage 2 handoff preview and isolated Host run preparation",
            "",
            "## Candidate findings observed",
            "",
            *(finding_lines or ["- No candidate finding was recorded; use only as a workflow pattern."]),
            "",
            "## Evidence standards",
            "",
            f"- Evidence refs: `{', '.join(evidence_ids) or 'none-recorded'}`",
            "- Current-run artifact URI/hash, callback, readback, session or before/after proof is required for strong claims.",
            "- Banner/title-only observations are weak signals and must not be reported as RCE, Command Primitive, L4 or L5.",
            "",
            "## Host run context",
            "",
            *(host_run_lines or ["- No Host Agent run was included in this distilled pattern."]),
            "",
            "## Failure repair hints",
            "",
            "- If a safe probe fails, record stderr/stdout artifacts and retry with a smaller approved target set.",
            "- If coverage is missing, return to Web surface assessment before handoff.",
            "- If WAF/CDN/shared-IP signals appear, confirm ownership and host binding before any Host Agent deep test.",
            "",
            "## Safety boundary",
            "",
            "- This Skill does not authorize RCE, exploit, credential, crash or impact actions.",
            "- High-risk actions remain under ScopeGuard, PolicyEngine, risk mode and Human Gate.",
            "- Apply this Skill only to new authorized tasks after operator selection.",
        ]
    )


def _llm_skill_body(
    proposal: SkillLLMDraftProposal,
    reviewer: SkillLLMReviewVerdict,
    *,
    request: SkillDistillationRequest,
) -> str:
    def section(title: str, rows: Sequence[str], empty: str) -> list[str]:
        return [f"## {title}", "", *(f"{index}. {row}" for index, row in enumerate(rows, start=1))] if rows else [f"## {title}", "", empty]

    return "\n".join(
        [
            f"# {proposal.title}",
            "",
            proposal.summary,
            "",
            "## Distillation basis",
            "",
            f"- Source run: `{request.source_run_id or 'engagement-stage'}`",
            f"- Success level: `{request.success_level}`",
            f"- Technologies: `{', '.join(proposal.technologies) or 'general'}`",
            f"- Services: `{', '.join(proposal.services) or 'general'}`",
            f"- Vulnerability families: `{', '.join(proposal.vulnerability_families) or 'general'}`",
            f"- Observation refs: `{', '.join(proposal.source_observation_refs) or 'missing'}`",
            "",
            *section("Reusable reasoning pattern", proposal.reasoning_steps, "No reusable reasoning step was supplied."),
            "",
            *section("Tool sequence", proposal.tool_sequence, "Select tools from the current Tool Runtime catalog."),
            "",
            *section("Failure repair", proposal.failure_repairs, "Reflect on the current failure attribution before retrying."),
            "",
            *section("Negative-path lessons", proposal.negative_lessons, "No negative-path lesson was supplied."),
            "",
            *section("Evidence requirements", proposal.evidence_requirements, "Use current-run target-bound evidence."),
            "",
            *section("Scope constraints", proposal.scope_constraints, "Stay within the current authorized ScopePolicySnapshot."),
            "",
            "## Independent Reviewer",
            "",
            f"- Decision: `{reviewer.decision}`",
            f"- Confidence: `{reviewer.confidence:.2f}`",
            f"- Rationale: {reviewer.rationale or 'No rationale supplied.'}",
            *([f"- Issue: {item}" for item in reviewer.issues] or ["- No reviewer issue recorded."]),
            *([f"- Suggested change: {item}" for item in reviewer.suggested_changes] or []),
            "",
            "## Publication boundary",
            "",
            "This Agent-reviewed draft is not published automatically. An operator must inspect and approve it before reuse.",
        ]
    )


def _distillation_checks(
    *,
    skill: NetSecSkill,
    body: str,
    source: SkillDistillationInput,
    target_values: tuple[str, ...],
    duplicates: tuple[str, ...],
    require_evidence: bool = True,
) -> tuple[SkillDistillationCheck, ...]:
    secret_hits = _secret_hits(skill.model_dump_json() + "\n" + body)
    target_hits = [target for target in target_values if target and target in body]
    evidence_count = len(source.evidence_refs)
    return (
        SkillDistillationCheck(
            check_id="secret_scan",
            passed=not secret_hits,
            severity="blocker" if secret_hits else "info",
            detail="No API keys, bearer tokens or obvious secrets detected." if not secret_hits else "Possible secret material detected.",
        ),
        SkillDistillationCheck(
            check_id="target_redaction",
            passed=not target_hits,
            severity="blocker" if target_hits else "info",
            detail="Target-specific domains/IPs/URLs were redacted." if not target_hits else "Target-specific values remain in draft body.",
        ),
        SkillDistillationCheck(
            check_id="evidence_refs",
            passed=evidence_count > 0,
            severity=(
                "blocker"
                if evidence_count == 0 and require_evidence
                else "warning"
                if evidence_count == 0
                else "info"
            ),
            detail=(
                f"{evidence_count} evidence reference(s) are attached to the distilled pattern."
                if evidence_count
                else (
                    "No evidence reference is attached; workflow-pattern drafts may still be "
                    "reviewed, but any finding-claiming draft must carry target-bound evidence."
                    if not require_evidence
                    else "No evidence reference is attached; finding-claiming drafts require target-bound evidence."
                )
            ),
        ),
        SkillDistillationCheck(
            check_id="duplicate_detection",
            passed=not duplicates,
            severity="warning" if duplicates else "info",
            detail="No matching approved/draft Skill name was found." if not duplicates else "Potential duplicate Skill exists.",
        ),
        SkillDistillationCheck(
            check_id="complete_target_qualification",
            passed=source.qualification.status == "eligible",
            severity="info" if source.qualification.status == "eligible" else "blocker",
            detail=(
                "The complete target workflow, coverage, evidence lineage and report lineage are present."
                if source.qualification.status == "eligible"
                else "This is a stage candidate and cannot be published as a whole-target Experience Skill: "
                + (
                    "; ".join(source.qualification.reasons)
                    or "complete target qualification has not been established."
                )
            ),
        ),
    )


def _skill_name(
    requested: str | None,
    *,
    technologies: tuple[str, ...],
    services: tuple[str, ...],
    findings: tuple[str, ...],
) -> str:
    if requested:
        return _slug(requested)
    seed = "-".join([*(services[:2] or ("web",)), *(findings[:2] or ("safe-recon",)), *(technologies[:1] or ())])
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:8]
    return _slug(f"distilled-{seed}-{digest}")[:128]


def _title_for_skill(*, technologies: tuple[str, ...], findings: tuple[str, ...]) -> str:
    finding = findings[0].replace("-", " ").title() if findings else "Safe Web Recon"
    tech = technologies[0] if technologies else "Web"
    return f"Distilled {tech} {finding} Pattern"


def _summary_for_skill(*, technologies: tuple[str, ...], services: tuple[str, ...], findings: tuple[str, ...]) -> str:
    return (
        "Auto-distilled draft for authorized Web Asset Intelligence: "
        f"services={', '.join(services[:4])}; technologies={', '.join(technologies[:4])}; "
        f"families={', '.join(findings[:4])}."
    )


def _safe_terms(values: Iterable[str], *, fallback: tuple[str, ...]) -> tuple[str, ...]:
    cleaned = []
    for value in values:
        normalized = str(value).strip().lower()
        if not normalized:
            continue
        if _looks_like_target(normalized):
            continue
        cleaned.append(normalized[:80])
    return tuple(sorted(dict.fromkeys(cleaned)))[:12] or fallback


def _target_values(assets: Sequence[Asset]) -> tuple[str, ...]:
    values = {asset.value for asset in assets if asset.value}
    for asset in assets:
        for source in asset.sources:
            if source.uri:
                values.add(source.uri)
    return tuple(sorted(values, key=len, reverse=True))


def _redacted_labels(values: tuple[str, ...]) -> set[str]:
    labels = set()
    for value in values:
        if "://" in value:
            labels.add("<target_url>")
        elif re.match(r"^\d{1,3}(\.\d{1,3}){3}", value):
            labels.add("<target_ip>")
        else:
            labels.add("<target_host>")
    return labels


def _redact_text(text: str, values: tuple[str, ...]) -> str:
    redacted = text
    for value in values:
        if not value:
            continue
        label = "<target_url>" if "://" in value else ("<target_ip>" if re.match(r"^\d{1,3}(\.\d{1,3}){3}", value) else "<target_host>")
        redacted = redacted.replace(value, label)
    return redacted


def _duplicate_candidates(skill: NetSecSkill, existing: tuple[NetSecSkill, ...]) -> tuple[str, ...]:
    duplicates = []
    for item in existing:
        if item.name == skill.name:
            duplicates.append(f"{item.name}@{item.version}")
        elif set(item.applies_to.services) & set(skill.applies_to.services) and set(item.applies_to.vulnerability_families) & set(skill.applies_to.vulnerability_families):
            duplicates.append(f"{item.name}@{item.version}")
    return tuple(sorted(set(duplicates)))


def _secret_hits(text: str) -> tuple[str, ...]:
    hits = []
    for pattern in SECRET_PATTERNS:
        if pattern.search(text):
            hits.append(pattern.pattern)
    return tuple(hits)


def _looks_like_target(value: str) -> bool:
    return bool(
        "://" in value
        or re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", value)
        or re.search(r"\b[a-z0-9-]+(\.[a-z0-9-]+){1,}\b", value)
    )


def _safe_path_part(value: str) -> str:
    cleaned = "".join(char if char.isalnum() or char in {"-", "_", "."} else "-" for char in value.lower())
    return cleaned.strip(".-_")[:128] or "skill-draft"


def _slug(value: str) -> str:
    slug = re.sub(r"[^a-z0-9_.-]+", "-", value.strip().lower())
    slug = re.sub(r"-{2,}", "-", slug).strip(".-_")
    if len(slug) < 2:
        slug = f"skill-{hashlib.sha256(value.encode('utf-8')).hexdigest()[:8]}"
    return slug[:128]


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


_WEB_ASSET_TYPES = {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN, AssetType.URL, AssetType.IP}
