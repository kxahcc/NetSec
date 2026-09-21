"""A resumed run must not be handed an invented "zero obligations" reading.

``_with_obligation_progress`` publishes ``obligation_total: 0`` when the state it is given has
no reading, so a bare fixture routes to ``enumerate`` and re-derives its own work.  That is
right for a fixture and wrong for a real run: the compiled path resumes from a checkpoint
whose metadata does not carry the reading the platform publishes per advance, and a run with
77 obligations was sent back to ``enumerate`` on every pass -- 43 enumerations and the
``prove`` role never ran (measured 2026-09-21).

Pins:

1. the caller's real reading wins over the invented zero;
2. the invented zero still exists for a caller that has no reading at all;
3. a state that already carries a reading is left untouched.
"""

from __future__ import annotations

from netsec_agent_framework.models import AgentGraphSpec
from netsec_agent_framework.obligation_graph_spec import build_obligation_graph_spec
from netsec_agent_framework.runtime import _with_obligation_progress
from netsec_agent_framework.state import NetSecAgentGlobalState


def _spec() -> AgentGraphSpec:
    return build_obligation_graph_spec()


def test_the_callers_real_reading_wins() -> None:
    prepared = NetSecAgentGlobalState(engagement_id="eng-x")
    caller = NetSecAgentGlobalState(
        engagement_id="eng-x",
        metadata={
            "obligation_summary": {"obligation_total": 77, "open_obligation_count": 11},
            "obligation_summary_source": {"publisher": "framework_state_builder", "events": 900},
        },
    )

    state = _with_obligation_progress(prepared, _spec(), fallback=caller)

    assert state.metadata["obligation_summary"]["obligation_total"] == 77
    assert state.metadata["obligation_summary"]["open_obligation_count"] == 11
    assert state.metadata["obligation_summary_source"]["publisher"] == "framework_state_builder"


def test_a_caller_without_a_reading_still_gets_the_zero() -> None:
    state = _with_obligation_progress(
        NetSecAgentGlobalState(engagement_id="eng-x"), _spec(), fallback=None
    )

    assert state.metadata["obligation_summary"]["obligation_total"] == 0
    assert state.metadata["obligation_summary_source"]["publisher"] == "run_without_a_ledger"


def test_a_state_that_already_has_a_reading_is_left_alone() -> None:
    prepared = NetSecAgentGlobalState(
        engagement_id="eng-x",
        metadata={"obligation_summary": {"obligation_total": 5, "open_obligation_count": 5}},
    )
    caller = NetSecAgentGlobalState(
        engagement_id="eng-x",
        metadata={"obligation_summary": {"obligation_total": 77, "open_obligation_count": 11}},
    )

    state = _with_obligation_progress(prepared, _spec(), fallback=caller)

    assert state.metadata["obligation_summary"]["obligation_total"] == 5
