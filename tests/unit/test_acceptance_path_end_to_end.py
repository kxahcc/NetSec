"""The acceptance path, end to end, with payloads shaped like a real run.

Why this file exists: every link of "model writes something -> platform reads
it -> ledger records a *finding* -> report publishes it" was tested on its own,
and no test walked the whole chain.  Each acceptance run therefore discovered
the *next* broken link instead of the test doing it: r18 the graph never walked,
r19 the judge never ran, r20 the judge had no contract, r21 the accepted channel
verdict carried no class (so it was an observation) and the refs were composite
strings whose inline evidence was swallowed by the id.

The payloads below are the shapes the model actually produced in r20/r21.
"""

from __future__ import annotations

import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane import reporting  # noqa: E402
from netsec_control_plane.judgement_ledger import ledger_from_events, summarize  # noqa: E402
from netsec_control_plane.workspace_state_engine import (  # noqa: E402
    build_workspace_state_from_events,
    channel_terminal_states,
    load_definitions,
)


class _Event:
    def __init__(self, event_type: str, payload: dict, created_at: str = "2026-09-16T14:00:00Z") -> None:
        self.event_type = event_type
        self.payload = payload
        self.created_at = created_at
        # Unique per event: the ledger's cache is keyed by the last event id, and
        # two tests that produced the same synthetic id made the second one read
        # the first one's ledger (a fixture bug that looked like a product bug).
        self.event_id = f"evt_{uuid.uuid4().hex}"
        self.engagement_id = ENG


ENG = "eng_acceptance_path"
CHANNEL = "l3c_sensitive_data_exposure"
CLASS = "info_disclosure"
EVIDENCE = "ev_tool_22caa5af0e41c326776d9fa3"


def _channel_opened(*, with_class: bool = True) -> _Event:
    """r21's registration had **no** class (13/13 unclassified); the class was
    only in the judge's verdict.  Both shapes are modelled."""

    work_order = {
        "id": CHANNEL,
        "url": "http://h/config/config.inc.php.bak",
        "family": "exposed_config",
    }
    if with_class:
        work_order["category"] = CLASS
    return _Event(
        "agent_runtime.host_stage_tool_loop_progress",
        {
            "task_id": "task-channel-review",
            # The channel as the *projection* sees it (attack_channels) and as the
            # *claim registry* sees it (the work-order object).  A real run has
            # both; r19/r20/r21 all did.
            "attack_channels": [
                {
                    "finding_id": CHANNEL,
                    "url": "http://h/config/config.inc.php.bak",
                    **({"category": CLASS} if with_class else {}),
                }
            ],
            "metadata": {
                "host_stage_node": "web_attack_channel_review",
                "agent_work_orders": [work_order],
            },
        },
    )


def _judge_turn(*, with_class: bool, with_evidence_suffix: bool = False) -> _Event:
    """A judge turn shaped exactly like r21's: channel_verdicts + evidence_judgements."""

    verdict = {
        "channel": CHANNEL,
        "verdict": "confirmed",
        "evidence_ref": EVIDENCE,
        "note": "target-facing 200 response with the config source body",
        # F91: an exposure claim is carried by E7 (unauthenticated reachability)
        # *plus* the model's reason why the content is not meant to be public
        # (review 02 §3 / decision 2).  The fixture states both, so "accepted"
        # here means what it says.
        "evidence_shape": "unauthenticated_reachable",
        "sensitivity_basis": ["the body is the application's configuration source"],
    }
    if with_class:
        verdict["class"] = CLASS
    judgement = {
        "evidence_id": EVIDENCE,
        "level": "l3_candidate",
        "status": "accepted",
        "reason": "target-bound 200 with the file body; 404 baseline differs",
    }
    return _Event(
        "agent_runtime.tool_loop_turn_recorded",
        {
            "task_id": "task-judge",
            "status": "completed",
            "summary": "Host Evidence Judge reviewed the proof refs",
            "metadata": {"host_stage_node": "host_evidence_judge"},
            "channel_verdicts": [verdict],
            "evidence_judgements": [judgement],
            "evidence_ref_ids": [EVIDENCE] if with_evidence_suffix else [],
        },
    )


def _ledger(events):
    return ledger_from_events(tuple(events))


def _confirmed_report_rows(events):
    rows = reporting._host_validation_findings(tuple(events), ())
    rows = (*rows, *reporting._rows_for_ledger_only_claims(rows, tuple(events)))
    return tuple(row for row in rows if reporting._host_finding_verification(row)[0])


def test_a_judge_accepting_a_classed_channel_becomes_an_accepted_finding() -> None:
    """The whole chain: registration -> judge verdict -> ledger finding -> report row."""

    events = (_channel_opened(), _judge_turn(with_class=True))
    ledger = _ledger(events)
    summary = summarize(ledger)

    assert summary["accepted_finding_claim_count"] == 1, (
        "a judge-confirmed channel with a declared class and target-bound evidence "
        "must be an accepted *finding*, not an observation: "
        + str({k: v for k, v in summary.items() if "accepted" in k})
    )
    record = ledger.record_for_claim(CHANNEL)
    assert record is not None and record.claim_class == CLASS

    state = build_workspace_state_from_events(
        ENG,
        tuple(
            {
                "event_type": event.event_type,
                "payload": event.payload,
                "run_id": event.payload.get("metadata", {}).get("host_run_id", ""),
            }
            for event in events
        ),
    )
    terminal = channel_terminal_states(state, load_definitions(), ledger=ledger)
    assert terminal["confirmed"] == 1, terminal["channels"]

    confirmed_rows = _confirmed_report_rows(events)
    assert len(confirmed_rows) == 1, confirmed_rows
    consistency = reporting.report_ledger_consistency(
        confirmed_rows=confirmed_rows,
        accepted_finding_claim_ids=ledger.accepted_finding_claim_ids(),
    )
    assert consistency["report_ledger_consistent"] is True, consistency


def test_a_verdict_without_a_class_is_not_a_confirmed_finding() -> None:
    """Non-vacuity: the class is what makes it a finding (r21's actual payload)."""

    # r21's shape: neither the registration nor the verdict declared a class.
    events = (_channel_opened(with_class=False), _judge_turn(with_class=False))
    ledger = _ledger(events)
    summary = summarize(ledger)
    assert summary["accepted_finding_claim_count"] == 0
    # ...and the gap is named, so the contract retry can ask for the class
    # instead of the platform quietly filing it as an observation (r21).
    verdict = ledger.record_for_claim(CHANNEL)
    assert verdict is not None and "class" in verdict.missing, (
        verdict.missing if verdict is not None else None
    )
    assert _confirmed_report_rows(events) == ()


def test_a_composite_ref_string_keeps_its_id_clean_and_its_inline_evidence() -> None:
    """r21 wrote ``"l3:<class>:<target> [ev_tool_...]"``; the id must not swallow the evidence.

    Splitting the bracketed evidence out is structure, not name-guessing: the
    class still has to be *declared* (``class``/``category``), never inferred
    from the ``<class>`` segment (design L17).
    """

    from netsec_control_plane.runner_helpers import _ref_strings
    from netsec_control_plane.claim_registry import declared_claim_facts

    raw = "l3c_sensitive_data_exposure:http://h/config/config.inc.php.bak [ev_tool_1, ev_tool_2]"
    assert _ref_strings([raw]) == ("l3c_sensitive_data_exposure:http://h/config/config.inc.php.bak",)

    facts = declared_claim_facts({"l3_candidate_refs": [raw]})
    claim_id = "l3c_sensitive_data_exposure:http://h/config/config.inc.php.bak"
    assert claim_id in facts, facts
    assert facts[claim_id]["evidence_refs"] == "ev_tool_1,ev_tool_2"


def test_a_platform_ref_citation_resolves_to_the_evidence_it_wraps() -> None:
    """r21's judge cited ``web_access:<evidence_id>:<tool>:<code>`` and nothing could resolve it.

    The platform derived its own refs from the *event id* while the real evidence
    ids live in the envelope (``ev_tool_*``, with artifact + hash + target).  The
    citation is now resolved to the id it wraps, so the ledger can reach the
    artifact; the raw string stays for auditability.
    """

    from netsec_control_plane.claim_registry import (
        platform_ref_evidence_id,
        verdict_evidence_refs,
    )
    from netsec_control_plane.judgement_ledger import ledger_from_events, summarize

    assert (
        platform_ref_evidence_id("web_access:ev_tool_22caa5af0e41c326776d9fa3:curl_http_probe:200")
        == "ev_tool_22caa5af0e41c326776d9fa3"
    )
    assert (
        platform_ref_evidence_id("ev:ev_tool_22caa5af0e41c326776d9fa3")
        == "ev_tool_22caa5af0e41c326776d9fa3"
    )
    assert (
        platform_ref_evidence_id("ev:evidence_web_surface_demo")
        == "evidence_web_surface_demo"
    )
    assert platform_ref_evidence_id("web_access:chan-1") == ""
    assert platform_ref_evidence_id("ev_tool_plain") == ""

    refs = verdict_evidence_refs(
        {"evidence": "web_access:ev_tool_abc:curl_http_probe:200"}
    )
    assert "ev_tool_abc" in refs, refs

    # A verdict written this way still becomes an accepted finding once the class
    # is declared (the ref is resolvable, so acceptance can cite an artifact).
    ledger = ledger_from_events(
        (
            _channel_opened(with_class=True),
            _Event(
                "agent_runtime.tool_loop_turn_recorded",
                {
                    "task_id": "task-judge",
                    "status": "completed",
                    "metadata": {"host_stage_node": "host_evidence_judge"},
                    "channel_verdicts": [
                        {
                            "channel": CHANNEL,
                            "verdict": "confirmed",
                            "class": CLASS,
                            "evidence_ref": "web_access:ev_tool_abc:curl_http_probe:200",
                            "evidence_shape": "unauthenticated_reachable",
                            "sensitivity_basis": ["the body is the application's configuration source"],
                        }
                    ],
                },
            ),
        )
    )
    record = ledger.record_for_claim(CHANNEL)
    assert record is not None and "ev_tool_abc" in record.evidence_refs
    assert summarize(ledger)["accepted_finding_claim_count"] == 1
