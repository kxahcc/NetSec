"""Subagent objectives must remain valid after profile expansion."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.agent_runtime import AgentRuntimeTaskCreateRequest  # noqa: E402
from netsec_control_plane.route_engagements_agent_graph import (  # noqa: E402
    _bounded_subagent_objective,
)
from netsec_control_plane.subagent_profiles import (  # noqa: E402
    SubagentProfile,
    apply_profile_to_spawn,
)


def test_task_create_accepts_a_long_concrete_subagent_objective() -> None:
    request = AgentRuntimeTaskCreateRequest(
        agent_role="subagent",
        title="Validate a specialist channel",
        objective="Concrete task instruction. " * 100,
        worker_kind="subagent",
    )

    assert len(request.objective) > 1200


def test_profile_expansion_is_bounded_to_the_task_contract() -> None:
    profile = SubagentProfile(
        profile_id="sqli-validator",
        name="SQLi Validator",
        objective_template=(
            "Validate the assigned candidate SQLi channel with low-impact probes only. "
            "Confirm or refute with exact URL/param/method and evidence refs."
        ),
    )
    overrides = apply_profile_to_spawn(
        profile,
        requested_name="",
        requested_task="x" * 5000,
        requested_skills=(),
        requested_agent_role="",
        requested_worker_kind="",
    )
    request = AgentRuntimeTaskCreateRequest(
        agent_role="subagent",
        title="Validate a specialist channel",
        objective=overrides["task"],
        worker_kind="subagent",
    )

    assert len(overrides["task"]) == 4000
    assert overrides["task"].endswith("...")
    assert request.objective == overrides["task"]


def test_spawn_route_compacts_an_oversized_objective_without_losing_its_edges() -> None:
    opening = "Validate the assigned SQL injection obligation. "
    ending = "Stop after the exact obligation reaches a judged terminal state."
    compacted, changed, original_chars = _bounded_subagent_objective(
        opening + ("middle detail. " * 200) + ending
    )

    assert changed is True
    assert original_chars > 1200
    assert len(compacted) <= 1200
    assert compacted.startswith(opening)
    assert compacted.endswith(ending)
