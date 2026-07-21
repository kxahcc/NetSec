from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4
import shutil
import sys
import importlib

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))

from netsec_skill_service import (  # noqa: E402
    NetSecSkill,
    SkillRecommendationContext,
    SkillRegistry,
    SkillStatus,
    load_skill_file,
)
from netsec_v2_contracts import AssetType, RiskMode  # noqa: E402


@contextmanager
def disposable_skills_root() -> Iterator[Path]:
    root = Path(__file__).resolve().parents[2] / "artifacts" / "test-skills" / uuid4().hex
    root.mkdir(parents=True, exist_ok=True)
    try:
        yield root
    finally:
        shutil.rmtree(root, ignore_errors=True)


def write_skill(root: Path, name: str, frontmatter: str, body: str = "Use safe analysis only.\n") -> Path:
    skill_dir = root / name
    skill_dir.mkdir(parents=True)
    path = skill_dir / "SKILL.md"
    path.write_text(f"---\n{frontmatter.strip()}\n---\n# {name}\n\n{body}", encoding="utf-8")
    return path


def approved_skill_frontmatter(name: str, *, status: str = "approved") -> str:
    return f"""
schema_version: v2.skill/1
name: {name}
version: 1.0.0
status: {status}
summary: Safe reusable Web discovery pattern.
applies_to:
  technologies:
    - generic-web
  services:
    - https
  vulnerability_families:
    - exposure
  asset_types:
    - subdomain
  risk_modes:
    - safe_recon
risk: safe_recon
evidence_requirements:
  - Keep source evidence.
review:
  sanitized: true
  reviewed_by: pytest
"""


def approved_skill_frontmatter_with_summary(name: str, summary: str) -> str:
    return f"""
schema_version: v2.skill/1
name: {name}
version: 1.0.0
status: approved
summary: {summary}
applies_to:
  technologies:
    - generic-web
  services:
    - https
  vulnerability_families:
    - exposure
  asset_types:
    - subdomain
  risk_modes:
    - safe_recon
risk: safe_recon
evidence_requirements:
  - Keep source evidence.
review:
  sanitized: true
  reviewed_by: pytest
"""


def test_skill_file_loads_markdown_frontmatter_and_body() -> None:
    skill = load_skill_file(Path(__file__).resolve().parents[2] / "skills" / "web-safe-recon" / "SKILL.md")

    assert skill.name == "web-safe-recon"
    assert skill.status is SkillStatus.APPROVED
    assert skill.review.sanitized is True
    assert "Stage 1 Web Asset" in skill.body


def test_approved_skill_requires_sanitized_review() -> None:
    with pytest.raises(ValueError, match="approved skills must be sanitized"):
        NetSecSkill(
            name="unsafe-approved",
            status=SkillStatus.APPROVED,
            summary="Unsafe publication attempt.",
        )


def test_skill_registry_lists_only_approved_by_default() -> None:
    with disposable_skills_root() as root:
        write_skill(root, "approved-skill", approved_skill_frontmatter("approved-skill"))
        write_skill(root, "draft-skill", approved_skill_frontmatter("draft-skill", status="draft"))

        registry = SkillRegistry(root)

        assert [skill.name for skill in registry.list_skills()] == ["approved-skill"]
        assert [skill.name for skill in registry.list_skills(statuses=tuple(SkillStatus))] == [
            "approved-skill",
            "draft-skill",
        ]


def test_skill_registry_recommends_approved_skills_by_context() -> None:
    with disposable_skills_root() as root:
        write_skill(root, "web-recon", approved_skill_frontmatter("web-recon"))
        write_skill(root, "draft-web-recon", approved_skill_frontmatter("draft-web-recon", status="draft"))
        registry = SkillRegistry(root)

        recommendations = registry.recommend(
            SkillRecommendationContext(
                technologies=("Generic-Web",),
                services=("HTTPS",),
                vulnerability_families=("exposure",),
                asset_type=AssetType.SUBDOMAIN,
                risk_mode=RiskMode.SAFE_RECON,
            )
        )

        assert len(recommendations) == 1
        assert recommendations[0].skill.name == "web-recon"
        assert recommendations[0].score >= 15
        assert set(recommendations[0].reasons) >= {
            "technology:generic-web",
            "service:https",
            "vulnerability_family:exposure",
            "asset_type:subdomain",
            "risk_mode:safe_recon",
        }


def test_runtime_approved_skills_override_builtin_duplicates(monkeypatch: pytest.MonkeyPatch) -> None:
    registry_module = importlib.import_module("netsec_skill_service.registry")
    with disposable_skills_root() as builtin_root, disposable_skills_root() as runtime_root:
        write_skill(builtin_root, "web-safe-recon", approved_skill_frontmatter_with_summary("web-safe-recon", "Builtin copy"))
        write_skill(runtime_root, "web-safe-recon", approved_skill_frontmatter_with_summary("web-safe-recon", "Runtime copy"))
        monkeypatch.setattr(registry_module, "default_skills_root", lambda: builtin_root)
        monkeypatch.setattr(registry_module, "default_runtime_approved_skills_root", lambda: runtime_root)

        registry = SkillRegistry()
        skills = registry.list_skills()

        assert len(skills) == 1
        assert skills[0].path is not None
        assert str(runtime_root) in skills[0].path
        assert skills[0].summary == "Runtime copy"
