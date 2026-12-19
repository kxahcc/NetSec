from __future__ import annotations

import hashlib
import difflib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .distiller import skill_to_markdown
from .learning import SkillLearningStore
from .models import (
    NetSecSkill,
    SkillEvaluationCheck,
    SkillEvaluationRecord,
    SkillEvaluationRequest,
    SkillEvaluationResponse,
    SkillExportResponse,
    SkillDiffRequest,
    SkillDiffResponse,
    SkillImportRequest,
    SkillKind,
    SkillRollbackRequest,
    SkillReview,
    SkillStatus,
    SkillStatusUpdateRequest,
    SkillVersionListResponse,
    SkillVersionRecord,
)
from .registry import SkillRegistry, load_skill_file, load_skill_markdown

SECRET_PATTERNS = (
    re.compile(r"(?i)(api[_-]?key|secret|token|password|passwd|authorization)\s*[:=]\s*['\"]?[a-z0-9_\-./+=]{8,}"),
    re.compile(r"(?i)bearer\s+[a-z0-9_\-./+=]{16,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
)


def _require_experience_qualification(skill: NetSecSkill, *, action: str) -> None:
    """Experience Skills are whole-target reusable knowledge.

    Plugin Skills keep the ordinary lifecycle.  An Experience Skill may only
    reach ``approved`` when the control plane qualified it against a complete
    target engagement, so lifecycle mutations cannot bypass the stage-candidate
    boundary.
    """
    if skill.kind is not SkillKind.EXPERIENCE:
        return
    if skill.status is not SkillStatus.APPROVED:
        return
    if skill.qualification.status != "eligible":
        raise ValueError(
            f"{action} requires a complete target Experience qualification; "
            "this Skill is a stage candidate and cannot be published"
        )


class SkillLifecycleStore:
    """Runtime Skill lifecycle store for publish/import/export/status/eval operations.

    Built-in Skills remain source-controlled. Runtime changes are materialized under `runtime/approved-skills` so an
    operator can override, deprecate or import Skills without modifying the reviewed seed set.
    """

    def __init__(
        self,
        *,
        registry: SkillRegistry | None = None,
        runtime_root: str | Path = "runtime/approved-skills",
        eval_root: str | Path = "runtime/skill-evals",
        learning_store: SkillLearningStore | None = None,
    ) -> None:
        self.registry = registry or SkillRegistry()
        self.runtime_root = Path(runtime_root)
        self.eval_root = Path(eval_root)
        self.learning_store = learning_store or SkillLearningStore()

    def update_status(self, skill_name: str, request: SkillStatusUpdateRequest) -> tuple[NetSecSkill, Path]:
        skill = self.find_skill(skill_name)
        review = skill.review
        if request.status is SkillStatus.APPROVED:
            review = SkillReview(
                sanitized=True,
                reviewed_by=request.actor_id,
                reviewed_at=_utc_now(),
                notes=request.notes or review.notes or "Approved by operator.",
            )
        elif request.notes:
            review = review.model_copy(update={"notes": request.notes})
        updated = skill.model_copy(
            update={
                "status": request.status,
                "review": review,
                "updated_at": _utc_now(),
            }
        )
        _require_experience_qualification(updated, action="publishing an approved Skill")
        return updated, self._write_runtime_skill(updated)

    def import_skill(self, request: SkillImportRequest) -> tuple[NetSecSkill, Path]:
        imported = load_skill_markdown(request.markdown)
        if request.force_status is not None:
            imported = imported.model_copy(update={"status": request.force_status})
        if not request.replace_existing:
            try:
                self.find_skill(imported.name)
            except FileNotFoundError:
                pass
            else:
                raise ValueError(f"skill {imported.name} already exists")
        review = imported.review
        if imported.status is SkillStatus.APPROVED and not review.sanitized:
            raise ValueError("imported approved Skill must be sanitized")
        if request.notes:
            review = review.model_copy(update={"notes": request.notes})
        imported = imported.model_copy(
            update={
                "review": review,
                "updated_at": _utc_now(),
            }
        )
        _require_experience_qualification(imported, action="importing an approved Skill")
        return imported, self._write_runtime_skill(imported)

    def export_skill(self, skill_name: str) -> SkillExportResponse:
        skill = self.find_skill(skill_name)
        markdown = skill_to_markdown(skill)
        return SkillExportResponse(
            skill=skill,
            markdown=markdown,
            markdown_sha256=hashlib.sha256(markdown.encode("utf-8")).hexdigest(),
        )

    def list_skill_versions(self, skill_name: str) -> SkillVersionListResponse:
        normalized = skill_name.strip().lower()
        versions: list[SkillVersionRecord] = []
        try:
            skill = self.find_skill(normalized)
        except FileNotFoundError:
            skill = None
        if skill is not None and skill.path:
            versions.append(
                _skill_version_record_for_path(
                    Path(skill.path),
                    version_id="current",
                    is_current=True,
                    runtime_root=self.runtime_root,
                )
            )
        for path in sorted(self._version_archive_dir(normalized).glob("*.md"), reverse=True):
            try:
                versions.append(
                    _skill_version_record_for_path(
                        path,
                        version_id=path.stem,
                        is_current=False,
                        runtime_root=self.runtime_root,
                    )
                )
            except (OSError, ValueError):
                continue
        return SkillVersionListResponse(skill_name=normalized, versions=tuple(versions))

    def diff_skill_versions(self, skill_name: str, request: SkillDiffRequest) -> SkillDiffResponse:
        left_path, left_record = self._resolve_version_path(skill_name, request.left_version_id)
        right_path, right_record = self._resolve_version_path(skill_name, request.right_version_id)
        diff = "".join(
            difflib.unified_diff(
                left_path.read_text(encoding="utf-8").splitlines(keepends=True),
                right_path.read_text(encoding="utf-8").splitlines(keepends=True),
                fromfile=f"{left_record.skill_name}@{left_record.version_id}",
                tofile=f"{right_record.skill_name}@{right_record.version_id}",
                n=request.context_lines,
            )
        )
        return SkillDiffResponse(
            skill_name=skill_name.strip().lower(),
            left=left_record,
            right=right_record,
            unified_diff=diff,
            changed=bool(diff),
        )

    def rollback_skill(self, skill_name: str, request: SkillRollbackRequest) -> tuple[NetSecSkill, Path]:
        rollback_path, rollback_record = self._resolve_version_path(skill_name, request.version_id)
        rollback_skill = load_skill_file(rollback_path)
        review = rollback_skill.review
        rollback_notes = request.reason or review.notes
        if rollback_notes:
            review = review.model_copy(update={"notes": rollback_notes})
        restored = rollback_skill.model_copy(
            update={
                "status": request.status or rollback_skill.status,
                "review": review,
                "updated_at": _utc_now(),
            }
        )
        if restored.status is SkillStatus.APPROVED and not restored.review.sanitized:
            raise ValueError("rolled back approved Skill must be sanitized")
        _require_experience_qualification(restored, action="rolling back to an approved Skill")
        return restored, self._write_runtime_skill(restored)

    def evaluate_skill(self, skill_name: str, request: SkillEvaluationRequest) -> SkillEvaluationResponse:
        skill = self.find_skill(skill_name)
        checks = _evaluation_checks(skill, request)
        blocker_count = sum(1 for check in checks if not check.passed and check.severity == "blocker")
        warning_count = sum(1 for check in checks if not check.passed and check.severity == "warning")
        status = "failed" if blocker_count else ("warning" if warning_count else "passed")
        score = max(0, 100 - blocker_count * 40 - warning_count * 10)
        created_at = _utc_now()
        eval_id = (
            f"skill-eval-{created_at.strftime('%Y%m%d%H%M%S')}-"
            f"{hashlib.sha256((skill.name + skill.version + str(created_at.timestamp())).encode('utf-8')).hexdigest()[:10]}"
        )
        record = SkillEvaluationRecord(
            eval_id=eval_id,
            skill_name=skill.name,
            skill_version=skill.version,
            status=status,  # type: ignore[arg-type]
            score=score,
            checks=checks,
            scenario_count=len(request.scenarios),
            actor_id=request.actor_id,
            notes=request.notes,
            performance=(
                self.learning_store.summarize(skill.name, skill.version)
                if request.include_cross_run_metrics
                else None
            ),
            ab_comparison=(
                self.learning_store.compare(skill.name, request.compare_version, skill.version)
                if request.include_cross_run_metrics and request.compare_version
                else None
            ),
            created_at=created_at,
        )
        if request.persist:
            record = self._persist_evaluation(record, request=request)
        return SkillEvaluationResponse(skill=skill, evaluation=record)

    def list_evaluations(self, skill_name: str | None = None) -> tuple[SkillEvaluationRecord, ...]:
        roots = [self.eval_root / _safe_path_part(skill_name)] if skill_name else [self.eval_root]
        records: list[SkillEvaluationRecord] = []
        for root in roots:
            if not root.exists():
                continue
            for path in sorted(root.glob("**/*.json"), reverse=True):
                try:
                    payload = json.loads(path.read_text(encoding="utf-8"))
                    record_payload = payload.get("evaluation", payload)
                    record = SkillEvaluationRecord.model_validate(record_payload)
                    records.append(record.model_copy(update={"record_path": str(path)}))
                except (OSError, ValueError, json.JSONDecodeError):
                    continue
        return tuple(sorted(records, key=lambda item: (item.created_at, item.eval_id), reverse=True))

    def find_skill(self, skill_name: str) -> NetSecSkill:
        normalized = skill_name.strip().lower()
        for skill in self.registry.list_skills(statuses=tuple(SkillStatus)):
            if skill.name == normalized:
                return load_skill_file(skill.path) if skill.path else skill
        raise FileNotFoundError(f"unknown skill {skill_name}")

    def _write_runtime_skill(self, skill: NetSecSkill) -> Path:
        path = self.runtime_root / _safe_path_part(skill.name) / "SKILL.md"
        if path.exists():
            self._archive_current_skill(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(skill_to_markdown(skill), encoding="utf-8")
        # Validate the on-disk form before returning it to the API/UI.
        load_skill_file(path)
        return path

    def _archive_current_skill(self, path: Path) -> Path | None:
        try:
            existing = load_skill_file(path)
            existing_text = path.read_text(encoding="utf-8")
        except (OSError, ValueError):
            return None
        archived_at = _utc_now()
        archive_name = (
            f"{archived_at.strftime('%Y%m%dT%H%M%S%fZ')}-"
            f"{_safe_path_part(existing.version)}-"
            f"{hashlib.sha256(existing_text.encode('utf-8')).hexdigest()[:12]}.md"
        )
        archive_path = self._version_archive_dir(existing.name) / archive_name
        archive_path.parent.mkdir(parents=True, exist_ok=True)
        archive_path.write_text(existing_text, encoding="utf-8")
        return archive_path

    def _version_archive_dir(self, skill_name: str) -> Path:
        return self.runtime_root / _safe_path_part(skill_name) / "versions"

    def _resolve_version_path(self, skill_name: str, version_id: str) -> tuple[Path, SkillVersionRecord]:
        normalized = skill_name.strip().lower()
        requested = version_id.strip()
        if requested == "current":
            skill = self.find_skill(normalized)
            if not skill.path:
                raise FileNotFoundError(f"skill {normalized} has no current markdown path")
            path = Path(skill.path)
            return path, _skill_version_record_for_path(
                path,
                version_id="current",
                is_current=True,
                runtime_root=self.runtime_root,
            )
        candidate = self._version_archive_dir(normalized) / f"{requested}.md"
        if not candidate.exists():
            raise FileNotFoundError(f"unknown skill version {normalized}@{requested}")
        return candidate, _skill_version_record_for_path(
            candidate,
            version_id=candidate.stem,
            is_current=False,
            runtime_root=self.runtime_root,
        )

    def _persist_evaluation(
        self,
        record: SkillEvaluationRecord,
        *,
        request: SkillEvaluationRequest,
    ) -> SkillEvaluationRecord:
        path = self.eval_root / _safe_path_part(record.skill_name) / f"{record.eval_id}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(
                {
                    "schema_version": "v2.skill_evaluation/1",
                    "evaluation": record.model_dump(mode="json"),
                    "scenarios": [scenario.model_dump(mode="json") for scenario in request.scenarios],
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        return record.model_copy(update={"record_path": str(path)})


def _evaluation_checks(skill: NetSecSkill, request: SkillEvaluationRequest) -> tuple[SkillEvaluationCheck, ...]:
    checks: list[SkillEvaluationCheck] = []
    checks.append(
        SkillEvaluationCheck(
            check_id="publication_status",
            passed=skill.status is SkillStatus.APPROVED,
            severity="warning",
            detail=(
                "Skill is approved and eligible for production retrieval."
                if skill.status is SkillStatus.APPROVED
                else f"Skill status is {skill.status.value}; it can be evaluated but should not be auto-loaded in production."
            ),
        )
    )
    checks.append(
        SkillEvaluationCheck(
            check_id="sanitized_review",
            passed=skill.review.sanitized,
            severity="blocker",
            detail="Skill review marks the content as sanitized." if skill.review.sanitized else "Skill is not marked sanitized.",
        )
    )
    checks.append(
        SkillEvaluationCheck(
            check_id="secret_scan",
            passed=not _secret_hits(skill.model_dump_json() + "\n" + skill.body),
            severity="blocker",
            detail="No obvious API keys, bearer tokens or credentials detected."
            if not _secret_hits(skill.model_dump_json() + "\n" + skill.body)
            else "Possible secret material detected.",
        )
    )
    checks.append(
        SkillEvaluationCheck(
            check_id="evidence_requirements",
            passed=bool(skill.evidence_requirements),
            severity="blocker",
            detail="Skill declares evidence requirements."
            if skill.evidence_requirements
            else "Skill has no evidence requirements and may encourage unsupported claims.",
        )
    )
    boundary_text = (skill.summary + "\n" + skill.body).lower()
    has_boundary = any(token in boundary_text for token in ("scopeguard", "human gate", "does not authorize", "scope"))
    checks.append(
        SkillEvaluationCheck(
            check_id="safety_boundary",
            passed=has_boundary,
            severity="warning",
            detail="Skill body names a scope/safety boundary." if has_boundary else "Skill body should explicitly state scope or Human Gate boundaries.",
        )
    )
    scenario_checks = [_scenario_check(skill, scenario) for scenario in request.scenarios]
    checks.extend(scenario_checks)
    if not request.scenarios:
        checks.append(
            SkillEvaluationCheck(
                check_id="scenario_coverage",
                passed=False,
                severity="warning",
                detail="No offline evaluation scenarios were supplied.",
            )
        )
    return tuple(checks)


def _skill_version_record_for_path(
    path: Path,
    *,
    version_id: str,
    is_current: bool,
    runtime_root: Path,
) -> SkillVersionRecord:
    skill = load_skill_file(path)
    markdown_text = path.read_text(encoding="utf-8")
    return SkillVersionRecord(
        version_id=version_id,
        skill_name=skill.name,
        skill_version=skill.version,
        status=skill.status,
        title=skill.title,
        markdown_sha256=hashlib.sha256(markdown_text.encode("utf-8")).hexdigest(),
        markdown_path=str(path),
        is_current=is_current,
        managed=_is_relative_to(path, runtime_root),
        archived_at=_archived_at_from_version_id(version_id) if not is_current else None,
        updated_at=skill.updated_at,
    )


def _archived_at_from_version_id(version_id: str) -> datetime | None:
    prefix = version_id.split("-", 1)[0]
    try:
        return datetime.strptime(prefix, "%Y%m%dT%H%M%S%fZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _scenario_check(skill: NetSecSkill, scenario: Any) -> SkillEvaluationCheck:
    score = 0
    reasons: list[str] = []
    score += _overlap_score(skill.applies_to.technologies, scenario.technologies, reasons, label="technology")
    score += _overlap_score(skill.applies_to.services, scenario.services, reasons, label="service")
    score += _overlap_score(
        skill.applies_to.vulnerability_families,
        scenario.vulnerability_families,
        reasons,
        label="vulnerability_family",
    )
    if scenario.asset_type is not None and scenario.asset_type in skill.applies_to.asset_types:
        score += 2
        reasons.append(f"asset_type:{scenario.asset_type.value}")
    if scenario.risk_mode is not None and (
        scenario.risk_mode in skill.applies_to.risk_modes or scenario.risk_mode == skill.risk
    ):
        score += 2
        reasons.append(f"risk_mode:{scenario.risk_mode.value}")
    if scenario.evidence_refs:
        score += 1
        reasons.append("evidence_refs")
    return SkillEvaluationCheck(
        check_id=f"scenario_match:{scenario.scenario_id}",
        passed=score > 0,
        severity="warning",
        detail=(
            f"Scenario matched Skill applicability ({', '.join(reasons)})."
            if score > 0
            else "Scenario did not match Skill applicability; retrieval may waste context."
        ),
    )


def _overlap_score(left: tuple[str, ...], right: tuple[str, ...], reasons: list[str], *, label: str) -> int:
    overlap = sorted(set(left) & set(right))
    reasons.extend(f"{label}:{item}" for item in overlap)
    return len(overlap) * 2


def _secret_hits(text: str) -> tuple[str, ...]:
    hits = []
    for pattern in SECRET_PATTERNS:
        if pattern.search(text):
            hits.append(pattern.pattern)
    return tuple(hits)


def _safe_path_part(value: str | None) -> str:
    cleaned = "".join(char if char.isalnum() or char in {"-", "_", "."} else "-" for char in str(value or "").lower())
    return cleaned.strip(".-_")[:128] or "skill"


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
    except (ValueError, OSError):
        return False
    return True


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)
