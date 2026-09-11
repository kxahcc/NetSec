"""Guard for the "loaded skills" projection.

The projection used to present the union of handoff refs, *recommended* skills
and several payload keys as "loaded skills", and it never looked at the recorded
``skill_load`` tool calls. A run that loaded two skills through the tool
therefore reported "loaded skills: 0" while the tool telemetry showed both.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.app_helpers import _host_stage_loaded_skill_names  # noqa: E402


def _recovery(loaded=(), recommended=()) -> SimpleNamespace:
    return SimpleNamespace(
        session_index=SimpleNamespace(
            loaded_skills=loaded,
            recommended_skills=recommended,
        )
    )


def _tool_call(tool_name: str, arguments: str) -> SimpleNamespace:
    return SimpleNamespace(
        run_id="run-1",
        event_type="agent_runtime.tool_loop_turn_recorded",
        payload={"tool_calls": [{"function": {"name": tool_name, "arguments": arguments}}]},
    )


def test_skills_loaded_through_the_tool_are_projected() -> None:
    host_run = SimpleNamespace(run_id="run-1", handoff=SimpleNamespace(skill_refs=()))
    events = (
        _tool_call("skill_load", '{"name": "file-upload-validation"}'),
        _tool_call("skill_load", '{"name": "wstg-inpv-05"}'),
        _tool_call("skill_search", '{"query": "xss"}'),
    )

    names = _host_stage_loaded_skill_names(host_run, events, _recovery())

    assert "file-upload-validation" in names
    assert "wstg-inpv-05" in names


def test_a_recommended_skill_is_not_reported_as_loaded() -> None:
    """Suggesting a skill is not loading it; conflating the two is what made the
    number meaningless in both directions."""

    host_run = SimpleNamespace(run_id="run-1", handoff=SimpleNamespace(skill_refs=()))
    recovery = _recovery(
        loaded=({"name": "wstg-inpv-05"},),
        recommended=({"name": "suggested-only"},),
    )

    names = _host_stage_loaded_skill_names(host_run, (), recovery)

    assert names == ("wstg-inpv-05",)
