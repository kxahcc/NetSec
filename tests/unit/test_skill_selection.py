"""Node-level Skill selection: contract / recommended tiers from declared metadata."""

from __future__ import annotations

from types import SimpleNamespace

from netsec_control_plane.skill_selection import (
    node_skill_context_terms,
    render_skill_recommendations,
    select_node_skills,
)


def _skill(name: str, *, families=(), technologies=(), services=(), assets=(), tags=()) -> SimpleNamespace:
    applies = SimpleNamespace(
        vulnerability_families=tuple(families),
        technologies=tuple(technologies),
        services=tuple(services),
        asset_types=tuple(SimpleNamespace(value=item) for item in assets),
    )
    return SimpleNamespace(name=name, applies_to=applies, tags=tuple(tags))


def test_samples_are_not_special_cased_but_declared_metadata_is() -> None:
    terms = {
        "phase": ("host_run_review",),
        "agent_role": ("host_pentest",),
        "worker_kind": ("host_pentest",),
        "vulnerability_families": ("file-upload", "sqli"),
        "technologies": ("php",),
        "services": ("http",),
        "asset_types": ("url",),
    }
    skills = (
        _skill("file-upload-validation", families=("file-upload",), assets=("url",), tags=("file-upload",)),
        _skill("captcha-challenge-handling", families=("auth",), tags=("captcha",)),
        _skill("ad-security", tags=("kerberos",)),
    )
    selection = select_node_skills(skills=skills, terms=terms)
    assert selection.contract_names == ("file-upload-validation",)
    assert "file upload" in selection.contract[0][1]
    # A skill whose declared applicability does not touch this node stays out of
    # both tiers: it remains reachable through skill_search only.
    assert "ad-security" not in selection.recommended_names


def test_context_terms_come_from_state_not_from_a_target_name() -> None:
    assessment = SimpleNamespace(
        web_surface=SimpleNamespace(
            technologies=("PHP",),
            services=("HTTP",),
            service_observations=(SimpleNamespace(technologies=("Apache",), service="HTTP"),),
        ),
        candidate_findings=(SimpleNamespace(category="sqli"),),
    )
    host_run = SimpleNamespace(
        handoff=SimpleNamespace(
            target=SimpleNamespace(service="http", framework="php"),
            hypotheses=(SimpleNamespace(category="file-upload"),),
            asm_hypotheses=(),
        )
    )
    asset = SimpleNamespace(asset_type=SimpleNamespace(value="URL"))
    terms = node_skill_context_terms(
        phase="host_run_review",
        agent_role="host_pentest",
        assessment=assessment,
        host_run=host_run,
        target_assets=(asset,),
    )
    assert set(terms["vulnerability_families"]) == {"sqli", "file upload"}
    assert "php" in terms["technologies"]
    assert "apache" in terms["technologies"]
    assert terms["asset_types"] == ("url",)


def test_rendered_lines_name_the_tier_and_the_reason() -> None:
    skills = (_skill("xss-validation", families=("xss",), assets=("url",), tags=("xss",)),)
    terms = {
        "phase": ("web_surface_assessment",),
        "agent_role": ("web_asset_intelligence",),
        "worker_kind": ("web_surface",),
        "vulnerability_families": ("xss",),
        "technologies": (),
        "services": (),
        "asset_types": ("url",),
    }
    selection = select_node_skills(skills=skills, terms=terms)
    lines, policy = render_skill_recommendations(selection)
    assert any(line.startswith("Contract Skills for this node") and "xss-validation" in line for line in lines)
    assert "on demand" in policy


def test_skill_lane_carries_the_contract_tier_and_its_reasons() -> None:
    """The node contract must show what this node was offered, with reasons."""

    from netsec_control_plane.context_planner import _skill_lane

    skills = (
        _skill("file-upload-validation", families=("file-upload",), assets=("url",), tags=("file-upload",)),
        _skill("waf-challenge-bypass", tags=("waf",)),
    )
    terms = {
        "phase": ("host_run_review",),
        "agent_role": ("host_pentest",),
        "worker_kind": ("host_pentest",),
        "vulnerability_families": ("file upload",),
        "technologies": (),
        "services": (),
        "asset_types": ("url",),
    }
    selection = select_node_skills(skills=skills, terms=terms)
    lane = _skill_lane(("host_run_review", "host_pentest"), selection=selection)
    assert lane.selected_refs == ("file-upload-validation",)
    assert any("contract tier" in note and "file-upload-validation" in note for note in lane.trust_notes)
    assert lane.mode == "node_contract_plus_catalog_on_demand"


def test_skill_lane_without_matches_points_at_on_demand_search() -> None:
    from netsec_control_plane.context_planner import _skill_lane

    lane = _skill_lane(("asset_discovery",), selection=None)
    assert lane.selected_refs == ()
    assert any("skill_search" in note for note in lane.trust_notes)
