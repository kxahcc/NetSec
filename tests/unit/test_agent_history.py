"""The Agent can read its own run back (ledger C.65 / domain 4).

The prompt a worker sends is bounded by cost: once it approaches the model's window the
oldest turns are dropped, so a long run quietly loses what it already tried, what it proved
and the evidence ids it cited -- and then repeats itself or guesses.  The platform records
every turn as an event anyway, so looking back is a read, not a second transcript.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from fastapi.testclient import TestClient  # noqa: E402
from netsec_control_plane import create_app  # noqa: E402
from netsec_control_plane.app_helpers import _agent_history_rows  # noqa: E402
from netsec_control_plane.store import InMemoryControlPlaneStore  # noqa: E402


def _turn(*, turn_id: str, node: str, summary: str, evidence: list[str], tool: str) -> dict:
    return {
        "event_type": "agent_runtime.tool_loop_turn_recorded",
        "created_at": "2026-09-19T00:00:00Z",
        "payload": {
            "turn_id": turn_id,
            "target_phase": node,
            "status": "completed",
            "chosen_action": f"call {tool}",
            "summary": summary,
            "tool_calls": [{"tool_id": tool}],
            "evidence_ref_ids": evidence,
            "tool_result_envelopes": [
                {"artifact_refs": [{"artifact_uri": f"artifacts/runs/{turn_id}.stdout.txt"}]}
            ],
        },
    }


EVENTS = [
    _turn(
        turn_id="t1",
        node="web_access_validation",
        summary="probed the login page",
        evidence=["ev_tool_a"],
        tool="curl_http_probe",
    ),
    _turn(
        turn_id="t2",
        node="host_evidence_judge",
        summary="judged the modules as auth-walled",
        evidence=["ev_tool_b"],
        tool="resource_read",
    ),
    _turn(
        turn_id="t3",
        node="host_evidence_judge",
        summary="re-judged with the session cookie",
        evidence=["ev_tool_c"],
        tool="sqlmap_safe_probe",
    ),
]


def test_history_rows_are_newest_first_and_carry_the_ids() -> None:
    rows = _agent_history_rows(EVENTS)

    assert [row["turn_id"] for row in rows] == ["t3", "t2", "t1"]
    assert rows[0]["evidence_ref_ids"] == ["ev_tool_c"]
    assert rows[0]["tool_ids"] == ["sqlmap_safe_probe"]
    assert rows[0]["artifact_uris"] == ["artifacts/runs/t3.stdout.txt"]


def test_history_rows_filter_by_query_and_node() -> None:
    assert [row["turn_id"] for row in _agent_history_rows(EVENTS, query="login")] == ["t1"]
    assert [row["turn_id"] for row in _agent_history_rows(EVENTS, node="host_evidence_judge")] == [
        "t3",
        "t2",
    ]
    assert [row["turn_id"] for row in _agent_history_rows(EVENTS, query="sqlmap")] == ["t3"]
    assert _agent_history_rows(EVENTS, query="nothing here") == []
    assert len(_agent_history_rows(EVENTS, limit=1)) == 1


def test_a_query_finds_the_turn_whose_reasoning_said_it() -> None:
    """The model looks for what it *thought*, not only for what the summary happens to say."""

    events = [
        {
            "event_type": "agent_runtime.tool_loop_turn_recorded",
            "payload": {
                "turn_id": "t9",
                "target_phase": "host_evidence_judge",
                "status": "completed",
                "summary": "Host Evidence Judge found evidence gaps",
                "thought_summary": "every /vulnerabilities/* module is auth-walled behind /login.php",
                "tool_calls": [],
                "evidence_ref_ids": [],
            },
        }
    ]

    rows = _agent_history_rows(events, query="auth-walled")

    assert [row["turn_id"] for row in rows] == ["t9"]
    # Indexed, not returned: the row stays compact.
    assert "thought_summary" not in rows[0]


def test_the_route_serves_the_runs_own_turns() -> None:
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    client.post(
        "/engagements",
        json={"engagement_id": "eng-history-1", "root_domains": ["example.test"]},
    )
    for event in EVENTS:
        store.append_event(
            "eng-history-1",
            event_type=event["event_type"],
            actor="test",
            payload=event["payload"],
        )

    payload = client.get("/engagements/eng-history-1/agent-history", params={"query": "login"}).json()

    assert payload["count"] == 1
    assert payload["rows"][0]["turn_id"] == "t1"
    assert client.get("/engagements/eng-history-1/agent-history").json()["count"] == 3


def test_the_tool_is_visible_to_the_agent() -> None:
    """A capability the model cannot see is not a capability."""

    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    client.post(
        "/engagements",
        json={"engagement_id": "eng-history-2", "root_domains": ["example.test"]},
    )

    catalog = client.post(
        "/engagements/eng-history-2/agent-tools:inspect",
        json={"agent_role": "host_pentest", "include_unregistered": True},
    ).json()
    listed = {
        str(item.get("tool_id"))
        for bucket in ("bootstrap_tools", "callable_tools", "gated_tools")
        for item in (catalog.get(bucket) or ())
    }

    assert "run_history_search" in listed, sorted(listed)
