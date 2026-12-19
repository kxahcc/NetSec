"""A ledger of mapping facts alone finishes without examining a vulnerability.

Measured live on a fresh engagement: four graph generations of three nodes each,
``obligation_total=51, open=0``, no host run, and no vulnerability work at all --
because mapping obligations close the moment the unit is observed, and nothing produced
the second legal source of obligations: the model's hypotheses.

These tests pin the producer: what the model is offered, what survives (a unit the run
observed, a real class), how it is recorded, and that the run can no longer close while
those hypotheses are open.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.obligation_hypotheses import (  # noqa: E402
    MAX_HYPOTHESES,
    HYPOTHESES_EVENT_TYPE,
    normalize_hypotheses,
    observed_units,
    propose_hypotheses,
)
from netsec_control_plane.obligation_runtime import obligation_ledger_from_events  # noqa: E402


def _fetched(url: str) -> dict:
    return {
        "event_type": "agent_runtime.tool_call_completed",
        "payload": {
            "tool_id": "curl_http_probe",
            "status": "completed",
            "metadata": {
                "arguments_preview": {"url": url, "method": "GET"},
                "artifact_refs": [f"artifacts/runs/x/evidence/{abs(hash(url)) % 9999}.txt"],
            },
        },
    }


def _observed_page(url: str, param: str, method: str = "GET", location: str = "query") -> dict:
    """A page the lane fetched, with an input point extracted from it."""

    return {
        "event_type": "agent_runtime.tool_loop_turn_recorded",
        "payload": {
            "task_id": "task-1",
            "tool_id": "curl_http_probe",
            "inputs": [
                {
                    "endpoint": url,
                    "param": param,
                    "method": method,
                    "location": location,
                    "observed_url": f"{url}?{param}=1",
                }
            ],
            "summary": f"fetched {url}",
        },
    }


def test_the_surface_offered_to_the_model_is_what_the_run_observed() -> None:
    events = [
        _fetched("http://h/vulnerabilities/sqli/"),
        _observed_page("http://h/vulnerabilities/exec/", "ip", method="POST", location="body"),
    ]

    units = observed_units(events)

    assert "http://h/vulnerabilities/sqli" in units["endpoints"]
    assert units["inputs"][0]["name"] in {"id", "ip"}
    assert all(item["endpoint"] for item in units["inputs"])


def test_only_leads_about_observed_units_and_real_classes_survive() -> None:
    units = {"endpoints": ["http://h/login.php"], "inputs": []}
    payload = {
        "hypotheses": [
            {"target": "http://h/login.php", "class": "brute_force", "claim": "weak login"},
            {"target": "http://h/never-seen", "class": "sqli", "claim": "guess"},
            {"target": "http://h/login.php", "class": "this is prose, not a class", "claim": "noise"},
            # A class the platform's own list does not carry is still allowed: the model
            # may know one we do not, and the meta-rule path is meant for exactly that.
            {"target": "http://h/login.php", "class": "template_injection", "claim": "possible"},
        ]
    }

    kept = normalize_hypotheses(payload, units=units)

    assert [item["class"] for item in kept] == ["brute_force", "template_injection"]
    assert all(item["target"] == "http://h/login.php" for item in kept)
    assert all(item["origin"] == "model_hypothesis" for item in kept)


def test_static_url_path_does_not_become_an_input_dependent_obligation() -> None:
    units = {
        "endpoints": [
            "http://h/vulnerabilities/sqli/dvwa/css/login.css",
            "http://h/vulnerabilities/sqli",
        ],
        "inputs": [
            {
                "endpoint": "http://h/vulnerabilities/sqli",
                "method": "GET",
                "location": "query",
                "name": "id",
            }
        ],
    }
    kept = normalize_hypotheses(
        {
            "hypotheses": [
                {
                    "target": "http://h/vulnerabilities/sqli/dvwa/css/login.css",
                    "class": "path_traversal",
                    "claim": "a stylesheet path is not a file inclusion input",
                },
                {
                    "target": "http://h/vulnerabilities/sqli",
                    "class": "sqli",
                    "claim": "id is user-controlled",
                },
            ]
        },
        units=units,
    )

    assert [row["class"] for row in kept] == ["sqli"]


def test_the_proposal_is_bounded_and_recorded_as_the_platform_rows() -> None:
    class _Store:
        def __init__(self) -> None:
            self.events: list[dict] = []

        def list_events(self, engagement_id: str):  # noqa: ANN202, ARG002
            return [
                _fetched("http://h/vulnerabilities/sqli/"),
                _observed_page("http://h/vulnerabilities/sqli/", "id"),
            ]

        def append_event(self, engagement_id, *, event_type, actor, payload, **kwargs):  # noqa: ANN001, ANN202, ARG002
            self.events.append({"event_type": event_type, "payload": payload, "actor": actor})

    store = _Store()
    many = {"hypotheses": [{"target": "http://h/vulnerabilities/sqli", "class": f"class_{i}", "claim": "x"} for i in range(40)]}

    reading = propose_hypotheses(
        store=store,
        engagement_id="eng-hyp-1",
        model_hook=lambda units: many,  # noqa: ARG005
        actor="agent_worker",
    )

    assert reading["recorded"] == MAX_HYPOTHESES
    assert reading["offered_units"] >= 2
    recorded = store.events[0]
    assert recorded["event_type"] == HYPOTHESES_EVENT_TYPE
    assert len(recorded["payload"]["agent_hypotheses"]) == MAX_HYPOTHESES


def test_a_failed_or_missing_model_is_a_named_reason_not_an_empty_ledger() -> None:
    class _Store:
        def list_events(self, engagement_id: str):  # noqa: ANN202, ARG002
            return [_fetched("http://h/")]

        def append_event(self, *args, **kwargs):  # noqa: ANN002, ANN003, ANN202
            raise AssertionError("nothing should be recorded")

    no_model = propose_hypotheses(
        store=_Store(),
        engagement_id="eng-hyp-2",
        model_hook=None,
    )
    assert no_model["reason"] == "no_model_hook"

    def broken(units):  # noqa: ANN001, ANN202, ARG001
        raise RuntimeError("provider down")

    failed = propose_hypotheses(
        store=_Store(),
        engagement_id="eng-hyp-2",
        model_hook=broken,
    )
    assert failed["reason"] == "model_hook_failed:RuntimeError"


def test_hypotheses_become_obligations_so_the_run_cannot_close_on_mapping_alone() -> None:
    events = [
        _fetched("http://h/vulnerabilities/sqli/"),
        _observed_page("http://h/vulnerabilities/sqli/", "id"),
        {
            "event_type": HYPOTHESES_EVENT_TYPE,
            "payload": {
                "agent_hypotheses": [
                    {
                        "target": "http://h/vulnerabilities/sqli",
                        "class": "sqli",
                        "claim": "the id parameter may be injectable",
                        "why": "the page reflects a query result",
                    }
                ]
            },
        },
    ]

    summary = obligation_ledger_from_events(events).summarize()

    assert summary["by_origin"].get("hypothesis", 0) == 1
    assert "sqli" in summary["by_class"]
    assert summary["open_obligation_count"] > 0
    assert summary["obligation_terminal_rate"] < 1.0


def test_a_verdict_closes_the_hypothesis_obligation_it_names() -> None:
    """The two legal sources have to produce *one* identity, or the loop never closes.

    A hypothesis raises "sqli on this endpoint"; the judge later accepts a finding for
    the same endpoint and class.  If those two produced different obligation ids, the
    run would keep an open obligation forever while the verdict sat right next to it --
    "the work was done and the ledger never noticed".
    """

    from netsec_control_plane.obligations import ObligationKey, obligation_id  # noqa: PLC0415

    endpoint = "http://h/vulnerabilities/sqli"
    hypothesis_key = ObligationKey.build(
        domain="web",
        unit_kind="endpoint",
        claim_class="sqli",
        endpoint=endpoint,
    )
    verdict_key = ObligationKey.build(
        domain="web",
        unit_kind="endpoint",
        claim_class="sqli",
        endpoint=f"{endpoint}?id=1",
    )
    assert obligation_id(hypothesis_key) == obligation_id(verdict_key), (
        "the hypothesis and the verdict must name the same obligation"
    )

    class _Record:
        def __init__(self, **kw):  # noqa: ANN003
            self.__dict__.update(kw)

    class _Ledger:
        def __init__(self, records) -> None:  # noqa: ANN001
            self.records = records

    events = [
        _fetched(f"{endpoint}/"),
        {
            "event_type": HYPOTHESES_EVENT_TYPE,
            "payload": {
                "agent_hypotheses": [
                    {"target": endpoint, "class": "sqli", "claim": "id may be injectable"}
                ]
            },
        },
    ]
    ledger = obligation_ledger_from_events(events)
    open_ids = {record.obligation_id for record in ledger.open_records()}
    assert len(open_ids) == 1

    # Now the judge accepts that same claim: one obligation, closed, with its evidence.
    from netsec_control_plane.obligation_runtime import merge_ledgers  # noqa: PLC0415
    from netsec_control_plane.obligations import obligations_from_judgements  # noqa: PLC0415

    judged = obligations_from_judgements(
        _Ledger(
            {
                "candidate:sqli-1": _Record(
                    claim_id="candidate:sqli-1",
                    claim_kind="finding",
                    claim_class="sqli",
                    target=f"{endpoint}/?id=1",
                    status="accepted",
                    evidence_refs=("artifacts/runs/x/evidence/000200.sqlmap.stdout.txt",),
                    missing=(),
                    reason="boolean differential reproduced",
                    node_id="host_evidence_judge",
                )
            }
        )
    )
    merged = merge_ledgers(ledger, judged)
    record = merged.records[open_ids.pop()]
    assert record.status == "accepted"
    assert record.evidence_refs
    assert merged.open_records() == (), "the verdict closed the obligation"
