from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))

from netsec_skill_service import SkillRegistry, SkillStatus  # noqa: E402


def test_cyberstrike_skills_load_from_recursive_scan_and_upstream_index() -> None:
    registry = SkillRegistry()
    skills = {skill.name: skill for skill in registry.list_skills(statuses=(SkillStatus.APPROVED,))}

    assert "ad-security" in skills
    assert "wstg-apit-00" in skills
    assert "wstg-inpv-05" in skills

    ad = skills["ad-security"]
    assert ad.metadata.get("verified") == "official"
    assert ad.metadata.get("upstream") == "cyberstrike"
    assert ad.review.reviewed_by == "cyberstrike-upstream"

    nested = skills["wstg-apit-00"]
    assert nested.metadata.get("category") == "api-testing"


def test_generated_skill_index_is_no_longer_required() -> None:
    generated = Path(__file__).resolve().parents[2] / "skills" / "cyberstrike" / ".netsec-skill-index.json"
    assert not generated.exists()
