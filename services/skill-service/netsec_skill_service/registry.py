from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from .models import NetSecSkill, SkillRecommendation, SkillRecommendationContext, SkillStatus


class SkillRegistry:
    def __init__(self, root: str | Path | None = None, *, extra_roots: tuple[str | Path, ...] = ()) -> None:
        if root is None:
            roots = (default_runtime_approved_skills_root(), default_skills_root(), *tuple(Path(item) for item in extra_roots))
        else:
            roots = (Path(root), *tuple(Path(item) for item in extra_roots))
        self.roots = tuple(dict.fromkeys(roots))
        self.root = self.roots[0]

    def list_skills(
        self,
        *,
        statuses: tuple[SkillStatus, ...] = (SkillStatus.APPROVED,),
    ) -> tuple[NetSecSkill, ...]:
        loaded: list[NetSecSkill] = []
        seen: set[tuple[str, str, str]] = set()
        for root in self.roots:
            if not root.exists():
                continue
            for skill_path in sorted(root.glob("**/SKILL.md")):
                skill = load_skill_file(skill_path)
                key = (skill.name, skill.version, skill.status.value)
                if skill.status in statuses and key not in seen:
                    loaded.append(skill)
                    seen.add(key)
        return tuple(sorted(loaded, key=lambda item: (item.name, item.version)))

    def recommend(self, context: SkillRecommendationContext) -> tuple[SkillRecommendation, ...]:
        recommendations: list[SkillRecommendation] = []
        for skill in self.list_skills(statuses=(SkillStatus.APPROVED,)):
            score, reasons = _score_skill(skill, context)
            if score > 0:
                recommendations.append(SkillRecommendation(skill=skill, score=score, reasons=tuple(reasons)))
        return tuple(
            sorted(recommendations, key=_recommendation_sort_key)[
                : context.max_results
            ]
        )


def default_skills_root() -> Path:
    return Path(__file__).resolve().parents[3] / "skills"


def default_runtime_approved_skills_root() -> Path:
    return Path("runtime/approved-skills")


def load_skill_file(path: str | Path) -> NetSecSkill:
    skill_path = Path(path)
    text = skill_path.read_text(encoding="utf-8")
    return load_skill_markdown(text, path=str(skill_path))


def load_skill_markdown(text: str, *, path: str | None = None) -> NetSecSkill:
    frontmatter, body = _split_frontmatter(text)
    metadata = _normalize_frontmatter(frontmatter)
    metadata["body"] = body.strip()
    if path is not None:
        metadata["path"] = path
    return NetSecSkill.model_validate(metadata)


def _split_frontmatter(text: str) -> tuple[dict[str, Any], str]:
    normalized = text.lstrip("\ufeff")
    if not normalized.startswith("---\n"):
        raise ValueError("Skill file must start with YAML frontmatter")
    _, remainder = normalized.split("---\n", 1)
    frontmatter_text, separator, body = remainder.partition("\n---")
    if not separator:
        raise ValueError("Skill file frontmatter must end with ---")
    parsed = yaml.safe_load(frontmatter_text) or {}
    if not isinstance(parsed, dict):
        raise ValueError("Skill frontmatter must be a YAML mapping")
    return parsed, body.lstrip("\r\n")


def _normalize_frontmatter(frontmatter: dict[str, Any]) -> dict[str, Any]:
    normalized = dict(frontmatter)
    if "review" not in normalized:
        normalized["review"] = {"sanitized": bool(normalized.pop("sanitized", False))}
    if "source_run" in normalized and "source_run_id" not in normalized:
        normalized["source_run_id"] = normalized.pop("source_run")
    return normalized


def _score_skill(skill: NetSecSkill, context: SkillRecommendationContext) -> tuple[int, list[str]]:
    score = 0
    reasons: list[str] = []
    score += _score_overlap("technology", skill.applies_to.technologies, context.technologies, reasons, weight=4)
    score += _score_overlap("service", skill.applies_to.services, context.services, reasons, weight=5)
    score += _score_overlap(
        "vulnerability_family",
        skill.applies_to.vulnerability_families,
        context.vulnerability_families,
        reasons,
        weight=5,
    )
    if context.asset_type is not None and context.asset_type in skill.applies_to.asset_types:
        score += 3
        reasons.append(f"asset_type:{context.asset_type.value}")
    if context.risk_mode is not None:
        if context.risk_mode in skill.applies_to.risk_modes:
            score += 2
            reasons.append(f"risk_mode:{context.risk_mode.value}")
        elif skill.risk == context.risk_mode:
            score += 1
            reasons.append(f"risk:{context.risk_mode.value}")
    return score, reasons


def _recommendation_sort_key(item: SkillRecommendation) -> tuple[int, int, int, str, str]:
    """Order equally relevant Skills by review quality before slug order.

    A published distilled Skill is eligible for reuse, but a curated built-in
    Skill should win an equal-score tie.  This keeps first-run recommendations
    stable while still allowing distilled Skills to rank normally when they
    provide a better context match.
    """

    skill = item.skill
    is_distilled = "distilled" in skill.tags or skill.name.startswith("distilled-")
    is_curated = bool(skill.review.reviewed_by)
    return (-item.score, 1 if is_distilled else 0, 0 if is_curated else 1, skill.name, skill.version)


def _score_overlap(
    label: str,
    skill_values: tuple[str, ...],
    context_values: tuple[str, ...],
    reasons: list[str],
    *,
    weight: int,
) -> int:
    overlap = sorted(set(skill_values) & set(context_values))
    reasons.extend(f"{label}:{value}" for value in overlap)
    return len(overlap) * weight
