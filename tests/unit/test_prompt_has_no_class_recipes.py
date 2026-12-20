"""Live prompt sources carry generic proof contracts, not per-class recipes."""

from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def test_live_guidance_sources_carry_no_class_recipe_payloads() -> None:
    sources = "\n".join(
        path.read_text(encoding="utf-8", errors="ignore")
        for path in (
            ROOT / "configs" / "runtime-v3" / "presets.yaml",
            ROOT / "configs" / "runtime-v3" / "domain-agents.yaml",
            ROOT / "agent" / "harness" / "prompt_composer.py",
        )
    )
    for recipe in (
        "{{1337*7}}",
        "9359",
        "/etc/passwd",
        "root:x:",
        "alg 为 none",
        "Index of /",
        "JSONP",
    ):
        assert recipe not in sources, f"live prompt still hard-codes the {recipe} recipe"


def test_the_skill_plane_really_carries_the_class_methodology() -> None:
    """Knowledge remains reachable through Skills rather than platform recipes."""

    wstg = ROOT / "skills" / "cyberstrike" / "WEB" / "OWASP_WSTG_4.2"
    skills = [path for path in wstg.iterdir() if path.is_dir()] if wstg.exists() else []
    assert len(skills) >= 50, f"expected the WSTG skill family, found {len(skills)}"
    with_body = 0
    for skill in skills:
        body = skill / "SKILL.md"
        if body.exists() and len(body.read_text(encoding="utf-8", errors="ignore")) > 400:
            with_body += 1
    assert with_body >= 50, f"only {with_body} skills carry content"
