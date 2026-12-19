"""Skills: obligation-level selection, deterministic metadata-first search, loud misses.

C12/C13/C14 in one place, because they are one behaviour: the model gets an *index* of
methodology that is selected for the work at hand, and when the library has nothing it
hears what it asked for, that nothing matched, and what came closest.

Measured reason for the ordering rule (C13): scoring used to treat every field the same,
so a Skill that mentioned a word somewhere in its summary could rank above the one whose
declared applicability *is* that word.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for _path in (
    ROOT / "packages" / "contracts",
    ROOT / "services" / "control_plane",
    ROOT / "services" / "skills",
    ROOT,
):
    sys.path.insert(0, str(_path))

from netsec_control_plane.skill_selection import (  # noqa: E402
    node_skill_context_terms,
    select_node_skills,
)
from netsec_control_plane.skill_usage import build_skill_usage  # noqa: E402
from netsec_skill_service import SkillRegistry  # noqa: E402


class _Skill:
    """A minimal Skill: enough for the selection scorer, no registry involved."""

    def __init__(
        self,
        name: str,
        *,
        families: tuple[str, ...] = (),
        technologies: tuple[str, ...] = (),
        services: tuple[str, ...] = (),
        tags: tuple[str, ...] = (),
    ) -> None:
        self.name = name
        self.tags = tags
        self.applies_to = type(
            "Applies",
            (),
            {
                "vulnerability_families": families,
                "technologies": technologies,
                "services": services,
                "asset_types": (),
            },
        )()


def test_an_open_obligation_class_selects_the_skill_for_it() -> None:
    skills = (
        _Skill("sqli-proof", families=("sqli",)),
        _Skill("generic-web-lane", families=("security_misconfiguration",)),
    )
    terms = node_skill_context_terms(
        phase="host_pentest_running",
        agent_role="host_pentest",
        obligation_classes=("sqli",),
    )
    selection = select_node_skills(skills=skills, terms=terms)
    assert "sqli-proof" in selection.contract_names
    assert "obligation" in dict(selection.contract)["sqli-proof"]


def test_the_selection_without_an_obligation_does_not_invent_one() -> None:
    skills = (_Skill("sqli-proof", families=("sqli",)),)
    selection = select_node_skills(
        skills=skills,
        terms=node_skill_context_terms(phase="web_surface_assessment", agent_role="web_asset_intelligence"),
    )
    assert selection.contract_names == ()
    assert selection.recommended_names == ()


def test_skill_search_prefers_declared_applicability_over_prose() -> None:
    """C13: category/CWE/tech outranks the same word appearing in a summary."""

    registry = SkillRegistry()
    ranked = registry.search("cwe-89", max_results=5)
    assert ranked, "the shipped library declares CWE-89 somewhere"
    # The reason names the field the term hit, and it is a declared one -- not prose.
    assert any(reason.startswith("metadata:cwe") for reason in ranked[0][2]), ranked[0][2]
    # And the declaration is what the score came from: a prose-only mention would have
    # scored 2 per term, a metadata hit 8.
    assert ranked[0][1] >= 8


def test_skill_search_order_is_stable_across_calls() -> None:
    registry = SkillRegistry()
    first = [(skill.name, score) for skill, score, _reasons in registry.search("file upload bypass")]
    second = [(skill.name, score) for skill, score, _reasons in registry.search("file upload bypass")]
    assert first == second


def _turn(*envelopes: dict) -> dict:
    return {"event_type": "agent_runtime.tool_loop_turn_recorded", "payload": {"tool_result_envelopes": list(envelopes)}}


def test_a_skill_search_that_matched_nothing_is_recorded_with_its_closest() -> None:
    """C14: the miss is a reading, and it carries what the model was told."""

    miss = _turn(
        {
            "tool_id": "skill_search",
            "request_arguments": {"query": "quantum tunnelling exploit"},
            "result_preview": json.dumps(
                {
                    "type": "skill_search_result",
                    "query": "quantum tunnelling exploit",
                    "results": [],
                    "matched": 0,
                    "closest": ["web-surface-recon", "http-parameter-discovery"],
                }
            ),
        }
    )
    hit = _turn(
        {
            "tool_id": "skill_search",
            "request_arguments": {"query": "file upload"},
            "result_preview": json.dumps({"results": [{"name": "file-upload-bypass"}]}),
        }
    )
    loaded = _turn(
        {
            "tool_id": "skill_load",
            "request_arguments": {"name": "file-upload-bypass"},
            "result_preview": json.dumps({"skill": {"name": "file-upload-bypass", "body": "x" * 400}}),
        }
    )
    readout = build_skill_usage((miss, hit, loaded))
    assert readout["skill_miss_count"] == 1
    assert readout["skill_miss_queries"] == ("quantum tunnelling exploit",)
    assert readout["skill_miss_closest"]["quantum tunnelling exploit"] == [
        "web-surface-recon",
        "http-parameter-discovery",
    ]
    # The body only ever arrives through skill_load, so its volume is a reading of
    # on-demand use -- not of what sat in the prompt.
    assert readout["skill_body_tokens_loaded"] == 100
    assert readout["skill_result_unreadable_count"] == 0


def test_an_unreadable_skill_result_is_named_not_silently_zero() -> None:
    readout = build_skill_usage(
        (_turn({"tool_id": "skill_search", "result_preview": "…[preview truncated]"}),)
    )
    assert readout["skill_result_unreadable_count"] == 1
    assert readout["skill_miss_count"] == 0
