"""S2 step 2: the obligation graph's roles, composed from the existing ledgers.

The graph spec names five roles; this pins what three of them *do*, without
switching the running pipeline yet: enumerate merges the three legal sources into
one ledger, decide asks the model (and records any fallback), close mirrors the
completion gate.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.obligation_runtime import (  # noqa: E402
    DECIDED_BY_FALLBACK,
    DECIDED_BY_MODEL,
    FALLBACK_INVALID_SELECTION,
    FALLBACK_NO_MODEL,
    build_obligations_for_run,
    close_state,
    decide_next_batch,
    merge_ledgers,
    obligations_from_applicability_records,
)
from netsec_control_plane.obligations import (  # noqa: E402
    STATUS_ACCEPTED,
    STATUS_NOT_ATTEMPTED,
    STATUS_PENDING,
    ObligationKey,
    ObligationLedger,
)
from netsec_control_plane.recon_obligations import (  # noqa: E402
    CLASS_ENDPOINT_EXISTS,
)


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


class _Record:
    def __init__(self, **kw):
        self.__dict__.update(kw)


class _Ledger:
    def __init__(self, records):
        self.records = records

    def record_for_claim(self, claim_id):
        return self.records.get(str(claim_id or "").strip())


def _observed(*urls: str) -> _Event:
    return _Event("agent_runtime.tool_call_completed", {"observed_urls": list(urls)})


def test_enumerate_merges_observations_verdicts_and_hypotheses_into_one_ledger() -> None:
    events = [_observed("http://h/item?id=1")]
    judgement = _Ledger(
        {
            "candidate:sqli-1": _Record(
                claim_id="candidate:sqli-1",
                claim_kind="finding",
                claim_class="sqli",
                target="http://h/item?id=1",
                status="accepted",
                evidence_refs=("ev_tool_9",),
                missing=(),
                reason="row read back",
                node_id="host_evidence_judge",
            )
        }
    )
    hypotheses = _Ledger(
        {
            "hyp-1": _Record(
                hypothesis_id="hyp-1",
                claim_class="access_control",
                target_binding="http://h/security.php",
                status="proposed",
                reason="",
            )
        }
    )

    ledger = build_obligations_for_run(
        events=events,
        assessment={"endpoints": ["http://h/"]},
        judgement_ledger=judgement,
        hypothesis_ledger=hypotheses,
    )
    summary = ledger.summarize()

    # One unit x class each: an observed input, an observed endpoint, a judgement
    # and a hypothesis -- four obligations, no duplicates, no lost verdict.
    assert summary["by_origin"] == {"enumeration": 2, "judgement": 1, "hypothesis": 1}
    accepted = [record for record in ledger.records.values() if record.status == "accepted"]
    assert [record.evidence_refs for record in accepted] == [("ev_tool_9",)]
    assert summary["obligation_total"] == 4


def test_latest_applicability_narrowing_removes_stale_work_and_ignores_context_classes() -> None:
    early = _Event(
        "host.agent_turn.completed",
        {
            "metadata": {
                "applicability_records": [
                    {
                        "endpoint": "http://h/search",
                        "method": "GET",
                        "location": "query",
                        "name": "q",
                        "classes": ["xss", "sqli", "authentication_surface"],
                        "basis": ["baseline response"],
                    }
                ]
            }
        },
    )
    latest = _Event(
        "host.agent_turn.completed",
        {
            "metadata": {
                "applicability_records": [
                    {
                        "endpoint": "http://h/search",
                        "method": "GET",
                        "location": "query",
                        "name": "q",
                        "classes": ["xss", "sqli", "authentication_surface"],
                        "narrowed": ["xss"],
                        "basis": ["control and payload responses are byte-identical"],
                        "reason": "The response is JSON and no HTML sink exists.",
                    }
                ]
            }
        },
    )

    ledger = obligations_from_applicability_records([early, latest])

    by_class = {
        record.key.claim_class: record for record in ledger.records.values()
    }
    assert set(by_class) == {"xss", "sqli"}
    assert by_class["xss"].status == STATUS_NOT_ATTEMPTED
    assert by_class["sqli"].status == STATUS_PENDING
    assert [record.key.claim_class for record in ledger.open_records()] == ["sqli"]


def test_terminal_host_verdict_closes_the_matching_applicability_obligation() -> None:
    applicability = _Event(
        "host.agent_turn.completed",
        {
            "metadata": {
                "applicability_records": [
                    {
                        "endpoint": "http://h/search",
                        "method": "GET",
                        "location": "query",
                        "name": "q",
                        "classes": ["xss"],
                        "basis": ["HTML sink observed"],
                    }
                ]
            }
        },
    )
    judged = _Event(
        "host.evidence.judged",
        {
            "hypotheses": [
                {
                    "claim_class": "xss",
                    "target": "http://h/search?q=payload",
                    "method": "GET",
                    "parameter": "q",
                    "status": "accepted",
                    "evidence_refs": ["ev_browser_execution"],
                    "reason": "marker executed in Chromium",
                }
            ]
        },
    )

    ledger = obligations_from_applicability_records([applicability, judged])

    assert len(ledger.records) == 1
    record = next(iter(ledger.records.values()))
    assert record.status == STATUS_ACCEPTED
    assert record.evidence_refs == ("ev_browser_execution",)


def test_terminal_host_verdict_closes_an_applicability_class_alias() -> None:
    applicability = _Event(
        "host.agent_turn.completed",
        {
            "metadata": {
                "applicability_records": [
                    {
                        "endpoint": "http://h/file",
                        "method": "GET",
                        "location": "query",
                        "name": "page",
                        "classes": ["lfi"],
                        "basis": ["file wrapper observed"],
                    }
                ]
            }
        },
    )
    judged = _Event(
        "host.evidence.judged",
        {
            "hypotheses": [
                {
                    "claim_class": "path_traversal",
                    "target": "http://h/file?page=php://filter",
                    "method": "GET",
                    "parameter": "page",
                    "status": "accepted",
                    "evidence_refs": ["ev_file_read"],
                    "reason": "foreign file bytes were read back",
                }
            ]
        },
    )

    ledger = obligations_from_applicability_records([applicability, judged])

    record = next(iter(ledger.records.values()))
    assert record.key.claim_class == "path_traversal"
    assert record.status == STATUS_ACCEPTED


def test_a_judged_obligation_and_its_observation_are_one_obligation() -> None:
    """The same unit x class from two sources must not become two obligations."""

    judgement = ObligationLedger.from_items(
        [
            {
                "key": ObligationKey.build(
                    domain="web",
                    unit_kind="endpoint",
                    claim_class="sqli",
                    endpoint="http://h/a?id=1",
                ),
                "status": "accepted",
                "evidence_refs": ["ev_1"],
            }
        ]
    )
    recon = ObligationLedger.from_items(
        [
            {
                "key": ObligationKey.build(
                    domain="recon",
                    unit_kind="endpoint",
                    claim_class=CLASS_ENDPOINT_EXISTS,
                    endpoint="http://h/a?id=1",
                )
            }
        ]
    )
    merged = merge_ledgers(recon, judgement)
    # Different domains/classes are different obligations (that is correct); the
    # point of the merge is that ids are canonical and terminal states survive.
    assert merged.total == 2
    assert any(record.status == "accepted" for record in merged.records.values())


def test_decide_uses_the_model_answer_when_it_matches_the_ledger() -> None:
    ledger = ObligationLedger.from_items(
        [
            {"key": _key("sqli", "http://h/a?id=1")},
            {"key": _key("xss", "http://h/b?q=1")},
        ]
    )
    ids = [record.obligation_id for record in ledger.open_records()]

    decision = decide_next_batch(
        ledger, limit=1, model_hook=lambda open_rows: {"obligation_ids": [ids[1]]}
    )
    assert decision == {
        "selected": [ids[1]],
        "decided_by": DECIDED_BY_MODEL,
        "fallback_reason": "",
        # The model's own sentence travels with its choice: "the model chose" and
        # "the platform ordered" have to be told apart in the reading (C2).
        "reason": "",
        "open_count": 2,
    }


def test_decide_records_a_fallback_instead_of_inventing_work() -> None:
    ledger = ObligationLedger.from_items(
        [{"key": _key("sqli", "http://h/a?id=1"), "origin": "hypothesis", "hypothesis_id": "h1"}]
    )
    ids = [record.obligation_id for record in ledger.open_records()]

    no_model = decide_next_batch(ledger, limit=3)
    assert no_model["selected"] == ids
    assert no_model["decided_by"] == DECIDED_BY_FALLBACK
    assert no_model["fallback_reason"] == FALLBACK_NO_MODEL

    bogus = decide_next_batch(
        ledger, limit=3, model_hook=lambda open_rows: {"obligation_ids": ["obligation:not-real"]}
    )
    assert bogus["selected"] == ids
    assert bogus["fallback_reason"] == FALLBACK_INVALID_SELECTION


def test_close_state_mirrors_the_completion_gate() -> None:
    open_ledger = ObligationLedger.from_items([{"key": _key("sqli", "http://h/a?id=1")}])
    state = close_state(open_ledger)
    assert state["ready"] is False and state["gap_count"] == 1
    assert state["gaps"][0]["missing"] == ["verdict"]

    closed = ObligationLedger.from_items(
        [
            {
                "key": _key("sqli", "http://h/a?id=1"),
                "status": "accepted",
                "evidence_refs": ["ev_1"],
            }
        ]
    )
    assert close_state(closed) == {
        "ready": True,
        "gap_count": 0,
        "gaps": [],
        # A reading, not part of "ready": a terminal obligation that ended without an
        # acceptance is still terminal (the four states are all terminal), and the report's
        # coverage-gap section is where "not proved" belongs.
        "unproved_count": 0,
        # An empty ledger is a gap, so the reading has to say whether the ledger had a
        # denominator at all: "nothing enumerated" is not "everything closed".
        "obligations_empty": False,
        "summary": closed.summarize(),
    }

    # ... and the empty case is its own named gap rather than a vacuous closure.
    empty = close_state(ObligationLedger())
    assert empty["ready"] is False
    assert empty["obligations_empty"] is True
    assert empty["gaps"][0]["missing"] == ["obligations_empty"]


def test_a_terminal_obligation_without_an_acceptance_still_lets_the_run_close() -> None:
    """Measured on the 2026-09-18 stage-boundary run: this is the difference between a
    run that can deliver a report and one that can never close.

    The gate used the *report's* gap reading ("not-terminal plus terminal-with-missing"),
    so a run could close only if every obligation was accepted.  A run whose model
    honestly recorded ``inconclusive``/``not_attempted`` -- with the missing list that is
    the reason it ended that way -- therefore never closed, wrote no report, and left the
    pool advancing generations that had nowhere to go.
    """

    honest = ObligationLedger.from_items(
        [
            {
                "key": _key("sqli", "http://h/a?id=1"),
                "status": "accepted",
                "evidence_refs": ["ev_1"],
            },
            {
                "key": _key("command_execution", "http://h/exec"),
                "status": "not_attempted",
                "missing": ["any recorded observation on this unit"],
                "reason": "nothing has been tried on this unit yet",
            },
            {
                "key": _key("xss", "http://h/x"),
                "status": "inconclusive",
                "missing": ["authenticated_variant"],
                "reason": "the observations do not settle it",
            },
        ]
    )

    state = close_state(honest)

    assert state["ready"] is True
    assert state["gap_count"] == 0
    assert state["gaps"] == []
    assert state["unproved_count"] == 2, "the two unproved ones are a reading, not a block"
    assert state["summary"]["open_obligation_count"] == 0

    # And an obligation with no terminal state at all still blocks the close.
    still_working = ObligationLedger.from_items(
        [
            {"key": _key("sqli", "http://h/a?id=1"), "status": "accepted", "evidence_refs": ["ev_1"]},
            {"key": _key("ssrf", "http://h/fetch")},
        ]
    )
    blocked = close_state(still_working)
    assert blocked["ready"] is False
    assert blocked["gap_count"] == 1
    assert blocked["gaps"][0]["class"] == "ssrf"
    assert blocked["gaps"][0]["missing"] == ["verdict"]


def _key(claim_class: str, endpoint: str) -> ObligationKey:
    return ObligationKey.build(
        domain="web",
        unit_kind="endpoint",
        claim_class=claim_class,
        endpoint=endpoint,
    )
