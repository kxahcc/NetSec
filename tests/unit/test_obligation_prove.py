"""Proving one obligation: the model plans the experiment, the platform runs it.

The disposition lane used to be the only road to a verdict, and it takes the whole host
stage to walk it. This is the direct road: the model says which request would decide
this unit and class, the platform runs it inside the unit's own origin, and the raw
answer becomes the evidence the judge reads.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_control_plane.obligation_prove import (  # noqa: E402
    EXPERIMENT_EVENT_TYPE,
    MAX_EXPERIMENTS,
    plan_experiment,
    record_experiment,
    run_experiment,
    validate_plan,
)


def _obligation() -> dict:
    # The production spelling: the ledger's payload calls the unit ``unit_id`` and the
    # class ``class``.  The first version of this fixture used spellings the product never
    # emits, so the tests passed while the live loop planned nothing.
    return {
        "obligation_id": "obligation:web:endpoint:http://h/vulnerabilities/sqli::::sqli",
        "unit_id": "http://h/vulnerabilities/sqli",
        "class": "sqli",
    }


def test_both_spellings_of_a_payload_are_read() -> None:
    """One reader for one fact: the ledger and the hypothesis rows name it differently."""

    from netsec_control_plane.obligation_prove import obligation_class, obligation_unit

    ledger_payload = {"unit_id": "http://h/item", "class": "sqli"}
    hypothesis_payload = {"endpoint": "http://h/item", "claim_class": "sqli"}

    assert obligation_unit(ledger_payload) == obligation_unit(hypothesis_payload) == "http://h/item"
    assert obligation_class(ledger_payload) == obligation_class(hypothesis_payload) == "sqli"


def test_a_plan_outside_the_units_origin_is_refused() -> None:
    """The scope guard is the platform's (I2): another host is not this unit's proof."""

    refused = validate_plan(
        {"url": "http://elsewhere.example/x", "method": "GET"},
        obligation=_obligation(),
    )
    assert refused["ok"] is False
    assert refused["reason"].startswith("target_outside_the_obligation_origin")

    # A write verb is not a reading, and the loop only runs bounded readings.
    assert validate_plan(
        {"path": "/vulnerabilities/sqli", "method": "DELETE"},
        obligation=_obligation(),
    )["reason"] == "method_not_allowed:DELETE"


def test_a_plan_on_the_unit_is_accepted_and_keeps_its_reasoning() -> None:
    plan = validate_plan(
        {
            "path": "/vulnerabilities/sqli/?id=1'",
            "method": "get",
            "expectation": "a database error appears",
            "rationale": "the parameter is reflected into a query",
            "evidence_shape": "error_signature",
        },
        obligation=_obligation(),
    )

    assert plan["ok"] is True
    assert plan["method"] == "GET"
    assert plan["url"] == "http://h/vulnerabilities/sqli/?id=1'"
    assert plan["evidence_shape"] == "error_signature"
    assert "query" in plan["rationale"]


def test_the_model_plans_and_the_platform_runs_and_records() -> None:
    class _Store:
        def __init__(self) -> None:
            self.events: list[dict] = []

        def append_event(self, engagement_id, *, event_type, actor, payload, **kwargs):  # noqa: ANN001, ANN202, ARG002
            self.events.append({"event_type": event_type, "payload": payload, "actor": actor})

    seen_urls: list[str] = []

    def fake_http(url, **kwargs):  # noqa: ANN001, ANN202
        seen_urls.append(url)
        return 200, [], [], "You have an error in your SQL syntax near '1'''"

    plan = plan_experiment(
        model_hook=lambda obligation: {
            "path": "/vulnerabilities/sqli/?id=1'",
            "method": "GET",
            "expectation": "SQL error",
            "evidence_shape": "error_signature",
        },
        obligation=_obligation(),
    )
    assert plan["ok"] is True and plan["planned_by"] == "model"

    observation = run_experiment(plan, http_fn=fake_http)
    assert observation["ok"] is True and observation["status"] == 200
    assert seen_urls == ["http://h/vulnerabilities/sqli/?id=1'"]

    store = _Store()
    recorded = record_experiment(
        store=store,
        engagement_id="eng-prove-1",
        obligation=_obligation(),
        plan=plan,
        observation=observation,
    )
    assert recorded["evidence_ref"].startswith("netsec://obligation-experiment/")
    event = store.events[0]
    assert event["event_type"] == EXPERIMENT_EVENT_TYPE
    payload = event["payload"]
    assert payload["obligation_id"] == _obligation()["obligation_id"]
    assert payload["claim_class"] == "sqli"
    assert payload["plan"]["method"] == "GET"
    assert "SQL syntax" in payload["observation"]["excerpt"]
    assert payload["evidence_refs"] == [recorded["evidence_ref"]]


def test_every_failure_mode_leaves_a_named_reason() -> None:
    no_model = plan_experiment(model_hook=None, obligation=_obligation())
    assert no_model == {"ok": False, "reason": "no_model_hook"}

    def broken(_obligation):  # noqa: ANN001, ANN202
        raise RuntimeError("provider down")

    failed = plan_experiment(model_hook=broken, obligation=_obligation())
    assert failed["reason"] == "model_hook_failed:RuntimeError"

    refused = plan_experiment(
        model_hook=lambda obligation: {"url": "http://elsewhere.example/", "method": "GET"},  # noqa: ARG005
        obligation=_obligation(),
    )
    assert refused["ok"] is False
    assert run_experiment(refused)["reason"].startswith("target_outside")

    network = run_experiment(
        {"ok": True, "url": "http://h/x", "method": "GET"},
        http_fn=lambda url, **kwargs: (_ for _ in ()).throw(TimeoutError("slow")),  # noqa: ARG005
    )
    assert network["ok"] is False
    assert network["reason"] == "request_failed:TimeoutError"

    # Bounded: the loop has a hard ceiling on how many experiments one obligation gets.
    assert MAX_EXPERIMENTS >= 1


def test_a_bad_plan_is_handed_back_once_and_the_raw_answer_is_kept() -> None:
    """The repair is the model's to make; the reading keeps what it actually said."""

    seen: list[dict] = []

    def confused(obligation):  # noqa: ANN001, ANN202
        seen.append(dict(obligation))
        if "validation_error" in obligation:
            return {"path": "/vulnerabilities/sqli/?id=1", "method": "GET"}
        return {"method": "GET", "note": "no target in this answer"}

    recovered = plan_experiment(model_hook=confused, obligation=_obligation())
    assert recovered["ok"] is True
    assert recovered["attempts"] == 2
    assert seen[-1]["validation_error"] == "plan_has_no_target"

    def never_improves(obligation):  # noqa: ANN001, ANN202, ARG001
        return {"method": "GET"}

    stuck = plan_experiment(model_hook=never_improves, obligation=_obligation())
    assert stuck["ok"] is False
    assert stuck["reason"] == "plan_has_no_target"
    assert stuck["raw_answer"] == {"method": "GET"}


def test_an_experiment_says_which_session_produced_its_answer() -> None:
    """C57: a login page read back through the gate is the gate's behaviour.

    Measured 2026-09-18: an experiment on ``/vulnerabilities/exec/`` recorded the
    1523-byte DVWA login page with ``ok: true`` and no indication that nobody was
    logged in, so "the class is not there" and "we never reached the unit" looked
    identical.  The observation now carries the session that produced it.
    """

    plan = plan_experiment(
        model_hook=lambda obligation: {
            "path": "/vulnerabilities/exec/",
            "method": "POST",
            "expectation": "the marker is echoed back",
        },
        obligation={
            "obligation_id": "obligation:web:endpoint:http://h/vulnerabilities/exec::::command_execution",
            "unit_id": "http://h/vulnerabilities/exec",
            "class": "command_execution",
        },
    )
    assert plan["ok"] is True

    jars: list[object] = []

    def fake_http(url, **kwargs):  # noqa: ANN001, ANN202, ARG001
        jars.append(kwargs.get("cookie_jar"))
        return 200, {}, [], "<title>Login :: DVWA</title>"

    anonymous = run_experiment(
        plan,
        http_fn=fake_http,
        session={
            "cookies": (),
            "session_id": "",
            "origin": "http://h",
            "reason": "no recorded browser session with cookies matches this target",
        },
    )
    assert anonymous["session_state"] == "unauthenticated"
    assert "no recorded browser session" in anonymous["session_reason"]
    assert jars[-1] is None, "without a session the request must not invent one"

    authenticated = run_experiment(
        plan,
        http_fn=fake_http,
        session={
            "cookies": (("PHPSESSID", "abc123"), ("security", "low")),
            "session_id": "bs-1",
            "origin": "http://h",
            "reason": "",
        },
    )
    assert authenticated["session_state"] == "authenticated"
    assert authenticated["session_id"] == "bs-1"
    sent = jars[-1]
    assert sent is not None, "the recorded session must reach the request"
    assert {cookie.name: cookie.value for cookie in sent} == {
        "PHPSESSID": "abc123",
        "security": "low",
    }


def test_the_recorded_experiment_carries_the_session_it_ran_with() -> None:
    class _RecordingStore:
        def __init__(self) -> None:
            self.events: list[dict] = []

        def append_event(self, engagement_id, *, event_type, actor, payload, **kwargs):  # noqa: ANN001, ANN202, ARG002
            self.events.append({"event_type": event_type, "payload": payload, "actor": actor})

    plan = plan_experiment(
        model_hook=lambda obligation: {"path": "/login.php", "method": "GET"},
        obligation=_obligation(),
    )
    observation = run_experiment(
        plan,
        http_fn=lambda url, **kwargs: (200, {}, [], "ok"),  # noqa: ARG005
        session={"cookies": (), "session_id": "", "reason": "no session"},
    )
    store = _RecordingStore()
    record_experiment(
        store=store,
        engagement_id="eng-session-1",
        obligation=_obligation(),
        plan=plan,
        observation=observation,
    )
    recorded = store.events[0]["payload"]["observation"]
    assert recorded["session_state"] == "unauthenticated"
    assert recorded["session_reason"] == "no session"
