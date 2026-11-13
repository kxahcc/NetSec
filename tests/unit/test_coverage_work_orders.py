"""F4: a coverage reading becomes a work order, not a class count.

``coverage_gap_guidance`` reported "sqli: 13 units" and one sample endpoint.  An
agent cannot act on a count: what it needs is *which unit*, *what shape of proof*
would settle it, *where that proof may come from*, and *why it is still open*.

The line this must not cross is the one the design drew: the work order lists what
to prove and where to look, never a path or a payload.  Those belong to the target
(observed facts) and to the model (its own hypotheses), and a platform-written
payload is exactly the target-specific rule the whole design removes.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.coverage_guidance import (  # noqa: E402
    EVIDENCE_SHAPE_QUESTIONS,
    EVIDENCE_SHAPE_VOCABULARY,
    MAX_WORK_ORDERS,
    coverage_gap_guidance,
)


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


def _surface_event(*units: dict) -> _Event:
    return _Event("web_surface.assessed", {"payload": {"input_points": list(units)}})


INPUT_POINTS = (
    {"endpoint": "http://h/a", "method": "GET", "location": "query", "name": "id"},
    {"endpoint": "http://h/b", "method": "POST", "location": "body_form", "name": "q"},
    {
        "endpoint": "http://h/c",
        "method": "POST",
        "location": "upload",
        "name": "avatar",
        "declared_type": "file",
    },
)


def test_a_gap_becomes_a_unit_by_class_work_order() -> None:
    guidance = coverage_gap_guidance([_surface_event(*INPUT_POINTS)])
    orders = guidance["work_orders"]
    assert orders, guidance
    row = orders[0]
    # The unit is echoed verbatim from what the surface recorded.
    assert row["unit"]["endpoint"] in {item["endpoint"] for item in INPUT_POINTS}
    assert row["unit"]["name"] in {item["name"] for item in INPUT_POINTS}
    assert row["class"]
    assert row["class_basis"] in {"surface_semantics", "model"}
    assert row["evidence_shape"], "the row must say what shape of proof is expected"
    assert row["sources"], "the row must say where the proof may come from"
    assert row["why_untested"]
    # Semantic candidates are exploration guidance, not a hard Cartesian gate.
    assert guidance["coverage_requirements"] == []
    assert guidance["coverage_requirement_count"] == len(guidance["coverage_requirements"])
    assert "sqli" in {row["class"] for row in guidance["work_orders"]}


def test_the_shape_vocabulary_is_the_generic_protocol_one() -> None:
    guidance = coverage_gap_guidance([_surface_event(*INPUT_POINTS)])
    block = guidance["evidence_shape"]
    assert tuple(block["vocabulary"]) == EVIDENCE_SHAPE_VOCABULARY
    assert tuple(block["questions"]) == EVIDENCE_SHAPE_QUESTIONS
    # Four questions, none of them target-specific.
    assert len(block["questions"]) == 4
    assert not any("http" in str(item) for item in block["questions"])


def test_the_work_order_names_no_path_and_no_payload() -> None:
    """The red line: only "what to prove", never "where and with what"."""

    guidance = coverage_gap_guidance([_surface_event(*INPUT_POINTS)])
    rendered = json.dumps(guidance["work_orders"], ensure_ascii=False)
    for invented in ("'", "--", "<script", "{{", "..%2f", "etc/passwd", "sleep(", "UNION"):
        assert invented not in rendered, invented
    recorded_endpoints = {item["endpoint"] for item in INPUT_POINTS}
    for row in guidance["work_orders"]:
        assert row["unit"]["endpoint"] in recorded_endpoints


def test_the_work_order_is_bounded() -> None:
    units = [
        {"endpoint": f"http://h/p{index}", "method": "GET", "location": "query", "name": "id"}
        for index in range(40)
    ]
    guidance = coverage_gap_guidance([_surface_event(*units)])
    assert 0 < len(guidance["work_orders"]) <= MAX_WORK_ORDERS
    assert len(guidance["coverage_requirements"]) == 0


def test_completion_gate_uses_only_classes_the_model_declared() -> None:
    applicability = _Event(
        "agent_runtime.tool_loop_turn_recorded",
        {
            "metadata": {
                "applicability_records": [
                    {
                        "endpoint": "http://h/a",
                        "method": "GET",
                        "location": "query",
                        "name": "id",
                        "classes": ["sqli", "xss"],
                        "basis": ["ev-observed-query"],
                        "reason": "the observed value is reflected and reaches a query-like response",
                    }
                ]
            }
        },
    )

    guidance = coverage_gap_guidance([_surface_event(*INPUT_POINTS), applicability])

    assert {
        row["class"] for row in guidance["coverage_requirements"]
    } == {"sqli", "xss"}
    assert all(
        row["class_basis"] == "model"
        for row in guidance["coverage_requirements"]
    )


def test_context_classes_never_become_proof_requirements() -> None:
    applicability = _Event(
        "agent_runtime.tool_loop_turn_recorded",
        {
            "metadata": {
                "applicability_records": [
                    {
                        "endpoint": "http://h/login.php",
                        "method": "POST",
                        "location": "body_form",
                        "name": "username",
                        "classes": ["authentication_surface", "sqli"],
                        "basis": ["the login form submitted a credential pair"],
                        "narrowed": ["sqli"],
                        "reason": "no SQL error or authentication differential was observed",
                    }
                ]
            }
        },
    )

    guidance = coverage_gap_guidance(
        [_surface_event({"endpoint": "http://h/login.php", "method": "POST", "location": "body_form", "name": "username"}), applicability]
    )

    assert guidance["coverage_requirements"] == []


def test_structural_controls_are_not_counted_as_unreviewed_input_work() -> None:
    guidance = coverage_gap_guidance(
        [
            _surface_event(
                {
                    "endpoint": "http://h/login.php",
                    "method": "POST",
                    "location": "body_form",
                    "name": "user_token",
                    "declared_type": "hidden",
                },
                {
                    "endpoint": "http://h/login.php",
                    "method": "POST",
                    "location": "body_form",
                    "name": "username",
                    "declared_type": "text",
                },
            )
        ]
    )

    assert guidance["input_point_count"] == 1
    assert guidance["unreviewed_unit_count"] == 1
    assert guidance["unreviewed_units"][0]["name"] == "username"
    assert guidance["context_only_input_count"] == 1
    assert guidance["context_only_input_units"][0]["name"] == "user_token"


def test_the_sources_say_which_ones_this_run_actually_used() -> None:
    events = [
        _surface_event(*INPUT_POINTS),
        _Event("agent_runtime.tool_call_completed", {"tool_id": "knowledge_search", "status": "completed"}),
    ]
    guidance = coverage_gap_guidance(events)
    assert guidance["sources_used_in_this_run"] == ["knowledge"]
    assert set(guidance["sources_available"]) >= {"skill", "knowledge", "online_search"}


def test_a_model_narrowing_is_respected() -> None:
    """A8's applicability record can narrow a unit; the work order must not undo it."""

    knowledge_less = coverage_gap_guidance([_surface_event(*INPUT_POINTS)])
    assert knowledge_less["work_orders"], "surface semantics produces orders"

    # Applicability records travel in a turn's metadata (judgement_ledger reads
    # ``metadata.applicability_records``), which is where the model's own unit
    # judgement lands.
    narrowing = _Event(
        "agent_runtime.tool_loop_turn_recorded",
        {
            "metadata": {
                "applicability_records": [
                    {
                        "endpoint": "http://h/a",
                        "method": "GET",
                        "location": "query",
                        "name": "id",
                        "classes": ["xss"],
                        "narrowed": ["sqli"],
                        "basis": ["ev-static-query-response"],
                        "reason": "no SQL-looking sink observed",
                    }
                ]
            }
        },
    )
    guidance = coverage_gap_guidance([_surface_event(*INPUT_POINTS), narrowing])
    rows = [
        row
        for row in guidance["work_orders"]
        if row["unit"]["endpoint"] == "http://h/a" and row["unit"]["name"] == "id"
    ]
    assert rows, "the model-declared class still has an open work order"
    assert any(row["class"] == "xss" for row in rows)
    assert all(row["class"] != "sqli" for row in rows), "a narrowed-away class must not come back"


def test_unjustified_or_boolean_narrowing_cannot_hide_a_semantic_class() -> None:
    events = [_surface_event(*INPUT_POINTS)]
    for narrowed, basis in ((["sqli"], []), (["True"], ["ev-baseline"])):
        events.append(
            _Event(
                "agent_runtime.tool_loop_turn_recorded",
                {
                    "metadata": {
                        "applicability_records": [
                            {
                                "endpoint": "http://h/a",
                                "method": "GET",
                                "location": "query",
                                "name": "id",
                                "classes": ["xss"],
                                "narrowed": narrowed,
                                "basis": basis,
                                "reason": "a reason without a recorded basis",
                            }
                        ]
                    }
                },
            )
        )
        guidance = coverage_gap_guidance(events)
        requirements = guidance["work_orders"]
        assert any(
            row["class"] == "sqli"
            and row["unit"]["endpoint"] == "http://h/a"
            and row["unit"]["name"] == "id"
            for row in requirements
        )


def test_a_claimed_task_carries_the_units_nobody_judged() -> None:
    """The ask has to be recomputed when the work is picked up, not when it is created.

    Measured on the first full acceptance run: the Stage-1 task was created at 12:08:14,
    before the surface assessment had recorded a single input point, so the guidance it
    carried was empty -- and no later turn was told either (``unreviewed_units`` appears in
    no recorded payload of that run, and the model wrote 0 of 46 applicability records).
    The claim path refreshes it now.
    """

    from fastapi.testclient import TestClient

    from netsec_control_plane import InMemoryControlPlaneStore, create_app

    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    engagement_id = "eng-coverage-claim"
    assert (
        client.post(
            "/engagements",
            json={"engagement_id": engagement_id, "root_domains": ["example.test"]},
        ).status_code
        == 200
    )
    store.append_event(
        engagement_id,
        event_type="web_surface.assessed",
        actor="test",
        payload={"payload": {"input_points": list(INPUT_POINTS)}},
    )
    store.append_event(
        engagement_id,
        event_type="agent_runtime.task_created",
        actor="test",
        payload={
            "schema_version": "netsec.agent_runtime_task_created/1",
            "task": {
                "task_id": "operator.web_surface.eng-coverage-claim.stage1",
                "engagement_id": engagement_id,
                "agent_role": "web_asset_intelligence",
                "title": "stage 1 web surface",
                "objective": "assess the approved target",
                "status": "ready",
                "phase": "web_surface_assessment",
                "worker_kind": "web_surface",
                "priority": 80,
                "target_asset_ids": [],
                "host_run_id": None,
                "blockers": [],
                "evidence_refs": [],
                "metadata": {"execution_owner": "agent_worker"},
            },
            "source": "test",
        },
    )

    claimed = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks:claim-next",
        json={
            "execution_owner": "agent_worker",
            "worker_kind": "web_surface",
            "worker_id": "worker-1",
            "actor_id": "agent_worker",
        },
    ).json()

    assert claimed["claimed"] is True, claimed
    gaps = claimed["task"]["metadata"]["stage_guidance"]["workbench"]["coverage_gaps"]
    assert gaps["unreviewed_unit_count"] == 3
    assert {item["name"] for item in gaps["unreviewed_units"]} == {"id", "q", "avatar"}
