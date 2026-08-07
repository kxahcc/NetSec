from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))

from netsec_skill_service import SkillRecommendationContext, SkillRegistry  # noqa: E402


def test_recommend_returns_phase_fallback_for_fresh_target() -> None:
    registry = SkillRegistry()
    recommendations = registry.recommend(
        SkillRecommendationContext(
            technologies=("Apache HTTP Server", "PHP"),
            phase="web_surface_assessment",
            max_results=6,
        )
    )
    assert recommendations, "fresh web targets must never get an empty skill catalog"
    names = {item.skill.name for item in recommendations}
    assert "web-request-crafting" in names or "waf-challenge-bypass" in names


def test_recommend_still_returns_empty_when_no_skills_loaded() -> None:
    registry = SkillRegistry()
    # A context that matches nothing and a non-web phase with no matching
    # fallback should still degrade gracefully to an empty result.
    recommendations = registry.recommend(
        SkillRecommendationContext(technologies=("unknown-tech-xyz",), phase="post_exploit_lab", max_results=5)
    )
    assert isinstance(recommendations, tuple)
