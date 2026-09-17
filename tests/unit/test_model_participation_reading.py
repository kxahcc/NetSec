"""The participation reading finds the decisions where they are recorded (F77).

r22 recorded sixteen routing decisions -- one per conditional node visit,
inside ``final_state.metadata.service_handler_results[*].audit_payload`` -- and
the reading reported ``decisions=0``, telling the operator the model had never
been consulted.  It had been consulted sixteen times and answered
``not_a_decision_point`` every time (a different defect, fixed separately).
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.model_participation import (  # noqa: E402
    collect_model_route_decisions,
    summarize_model_participation,
)


def _graph_run_event(*nodes: tuple[str, str], event_id: str = "evt-graph-1") -> SimpleNamespace:
    return SimpleNamespace(
        event_type="agent_framework.graph_run",
        event_id=event_id,
        payload={
            "final_state": {
                "metadata": {
                    "service_handler_results": [
                        {
                            "audit_payload": {
                                "model_route_decision": {
                                    "node_id": node,
                                    "outcome": outcome,
                                    "proposed": "",
                                    "legal": ["a", "b"],
                                    "reason": "",
                                }
                            }
                        }
                        for node, outcome in nodes
                    ]
                }
            }
        },
    )


def test_decisions_inside_a_service_handler_result_are_found() -> None:
    event = _graph_run_event(("target_selection", "absent"), ("stage1_summary", "present"))

    decisions = collect_model_route_decisions((event,))

    assert [row["node_id"] for row in decisions] == ["target_selection", "stage1_summary"]
    summary = summarize_model_participation((event,))
    assert summary["model_route_decision_count"] == 2
    assert summary["model_route_outcomes"]["present"] == 1
    assert summary["model_route_outcomes"]["absent"] == 1


def test_a_report_snapshot_does_not_double_count_the_same_run() -> None:
    graph = _graph_run_event(("target_selection", "absent"), event_id="evt-graph-9")
    snapshot = SimpleNamespace(
        event_type="report.draft_created",
        event_id="evt-report-9",
        payload=graph.payload,
    )

    decisions = collect_model_route_decisions((graph, snapshot))

    assert len(decisions) == 1


def test_the_same_node_in_two_runs_is_counted_once_per_run() -> None:
    first = _graph_run_event(("target_selection", "absent"), event_id="evt-run-a")
    second = _graph_run_event(("target_selection", "illegal"), event_id="evt-run-b")

    summary = summarize_model_participation((first, second))

    assert summary["model_route_decision_count"] == 2
    assert summary["model_route_outcomes"]["illegal"] == 1
