"""A dispatch decision's and a worker default's next step are codes the console phrases.

Both used to be English sentences, and three of the dispatch branches interpolated tool or gate
ids into the sentence.  The step is a decision the platform already classifies (severity,
blocker category, status), so the classification picks the step and the console says the words;
the ids stay in their own fields on the same record.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.app_helpers import _runtime_dispatch_next_action  # noqa: E402
from netsec_legacy_v2_runtime.runner_helpers import _default_next_action  # noqa: E402

CODE = re.compile(r"^[a-z][a-z0-9_]*$")
PROSE = re.compile(r"[A-Za-z][A-Za-z'-]*(?:\s+[A-Za-z][A-Za-z'-]*){3,}")


def dispatch(**overrides) -> str:
    values = {
        "severity": "ok",
        "blocker_categories": (),
        "missing_required_tool_ids": (),
        "gated_tool_ids": (),
        "deferred_lanes": (),
    }
    values.update(overrides)
    return _runtime_dispatch_next_action(**values)


def test_every_dispatch_branch_names_the_step_it_asks_for() -> None:
    assert dispatch(severity="idle") == "materialize_plan_and_tick"
    assert dispatch(blocker_categories=("local_environment",)) == "repair_then_retry_task"
    assert dispatch(missing_required_tool_ids=("nuclei",)) == "repair_then_retry_task"
    assert dispatch(blocker_categories=("knowledge_skill",)) == ("import_knowledge_or_enable_online_search")
    assert dispatch(deferred_lanes=("skill:distiller",)) == "import_knowledge_or_enable_online_search"
    assert dispatch(blocker_categories=("evidence_gap",)) == "collect_target_bound_evidence"
    assert dispatch(blocker_categories=("scope_policy",)) == "review_ownership_before_active_probes"
    assert dispatch(blocker_categories=("operator_gate",)) == "resolve_operator_gate"
    assert dispatch(gated_tool_ids=("metasploit",)) == "resolve_operator_gate"
    assert dispatch(severity="review") == "review_deferred_lanes_and_retry"
    assert dispatch(severity="blocked") == "repair_then_retry_task"
    assert dispatch() == "tick_worker_or_inspect_reports"


def test_no_dispatch_branch_carries_a_sentence_or_a_tool_id() -> None:
    values = {
        dispatch(severity="idle"),
        dispatch(missing_required_tool_ids=("nuclei", "ffuf")),
        dispatch(gated_tool_ids=("metasploit",)),
        dispatch(severity="review"),
        dispatch(),
    }
    for value in values:
        assert CODE.match(value), f"{value!r} is not a code the console can phrase"
        assert not PROSE.search(value)
        assert "nuclei" not in value and "metasploit" not in value


def test_a_worker_default_is_the_platforms_classification() -> None:
    assert _default_next_action("completed") == "continue_routing_or_judge_evidence"
    assert _default_next_action("waiting_user") == "await_operator_decision"
    for status in ("blocked", "failed", "deferred"):
        assert _default_next_action(status) == "repair_then_retry_task"
    assert _default_next_action("running") == "continue_current_phase"
