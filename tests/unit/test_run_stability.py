"""F7: two runs of the same target must be comparable, and the difference named.

The reading exists to answer one question the platform could not answer before:
if I run the same target twice, do I get the same findings?  A comparison that
happily compares two different targets would answer it with noise, so the scope
check is the first thing these tests pin.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.run_stability import (  # noqa: E402
    compare_runs,
    run_signature,
)


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


def _created(roots: list[str], *, budget: dict | None = None) -> _Event:
    payload: dict = {"scope_snapshot": {"allowed_roots": roots}}
    if budget:
        payload["budget"] = budget
    return _Event("engagement.created", payload)


def _judgement(claim: str, klass: str, target: str, status: str, missing: list[str] | None = None) -> _Event:
    return _Event(
        "agent_runtime.tool_loop_turn_recorded",
        {
            "metadata": {
                "evidence_judgements": [
                    {
                        "channel_id": claim,
                        "class": klass,
                        "status": status,
                        "evidence": [f"ev_{claim}"],
                        # F91: an accepted verdict now has to name the shape it
                        # rests on (the class standard is applied to it), so the
                        # synthetic row carries what a real producer records.
                        "evidence_shape": "readback",
                        "target": target,
                        "missing": missing or [],
                        # F62: give the synthetic rows a reason, so this helper
                        # exercises verdict comparison and not the new
                        # ``reason_unstated`` marker (which has its own test).
                        "reason": f"recorded for {claim}: {status}",
                    }
                ]
            }
        },
    )


def test_a_run_signature_maps_unit_times_class_to_its_verdict() -> None:
    events = [
        _created(["http://h"]),
        _judgement("ch-1", "sqli", "http://h/a?id=1", "accepted"),
        _judgement("ch-2", "xss", "http://h/b", "needs_evidence", ["no reflection"]),
    ]
    signature = run_signature(events)
    assert signature["scope_roots"] == ["http://h"]
    assert set(signature["verdicts"]) == {"sqli @ http://h/a?id=1", "xss @ http://h/b"}
    assert signature["accepted_classes"] == ["sqli"]
    assert signature["accepted_total"] == 1


def test_two_runs_of_one_target_are_compared_and_identical_ones_are_stable() -> None:
    a = [
        _created(["http://h"]),
        _judgement("ch-1", "sqli", "http://h/a?id=1", "accepted"),
        _judgement("ch-2", "xss", "http://h/b", "needs_evidence", ["no reflection"]),
    ]
    b = [
        _created(["http://h"]),
        _judgement("ch-1", "sqli", "http://h/a?id=1", "accepted"),
        _judgement("ch-2", "xss", "http://h/b", "needs_evidence", ["no reflection"]),
    ]
    report = compare_runs(a, b)
    assert report["comparable"] is True
    assert report["stable_unit_count"] == 2
    assert report["changed_verdicts"] == []
    assert report["accepted_classes_shared"] == ["sqli"]
    assert report["accepted_total_a"] == report["accepted_total_b"] == 1


def test_a_changed_verdict_is_named_with_both_sides() -> None:
    a = [
        _created(["http://h"]),
        _judgement("ch-1", "sqli", "http://h/a?id=1", "accepted"),
    ]
    b = [
        _created(["http://h"]),
        _judgement("ch-1", "sqli", "http://h/a?id=1", "needs_evidence", ["readback missing"]),
    ]
    report = compare_runs(a, b)
    assert report["stable_unit_count"] == 0
    assert report["changed_verdicts"] == [
        {
            "unit": "sqli @ http://h/a?id=1",
            "a": {"status": "accepted", "missing": []},
            "b": {"status": "needs_evidence", "missing": ["readback missing"]},
        }
    ]


def test_the_same_verdict_with_a_different_reason_is_not_stable() -> None:
    """'needs_evidence' twice is not the same fact when the gap differs."""

    a = [
        _created(["http://h"]),
        _judgement("ch-1", "xss", "http://h/b", "needs_evidence", ["no reflection"]),
    ]
    b = [
        _created(["http://h"]),
        _judgement("ch-1", "xss", "http://h/b", "needs_evidence", ["no browser check"]),
    ]
    report = compare_runs(a, b)
    assert report["stable_unit_count"] == 0
    assert report["changed_verdicts"][0]["a"]["missing"] == ["no reflection"]


def test_two_different_targets_are_refused_instead_of_compared() -> None:
    a = [_created(["http://h"]), _judgement("ch-1", "sqli", "http://h/a", "accepted")]
    b = [_created(["http://other"]), _judgement("ch-1", "sqli", "http://other/a", "needs_evidence")]
    report = compare_runs(a, b)
    assert report["comparable"] is False
    assert any("scope roots" in reason for reason in report["not_comparable_reasons"])


def test_a_run_without_recorded_scope_is_not_compared() -> None:
    a = [_judgement("ch-1", "sqli", "http://h/a", "accepted")]
    b = [_created(["http://h"]), _judgement("ch-1", "sqli", "http://h/a", "accepted")]
    report = compare_runs(a, b)
    assert report["comparable"] is False
    assert any("no scope roots" in reason for reason in report["not_comparable_reasons"])


def test_a_budget_difference_is_reported_as_attribution_material() -> None:
    a = [_created(["http://h"], budget={"uncached_tokens": 1_000_000}), _judgement("ch-1", "sqli", "http://h/a", "accepted")]
    b = [_created(["http://h"], budget={"uncached_tokens": 50_000}), _judgement("ch-1", "sqli", "http://h/a", "needs_evidence")]
    report = compare_runs(a, b)
    assert report["comparable"] is True
    assert report["budget_differs"] is True
    assert report["budget_b"] == {"uncached_tokens": 50_000}


def test_units_only_one_run_has_are_listed_not_silently_dropped() -> None:
    a = [_created(["http://h"]), _judgement("ch-1", "sqli", "http://h/a", "accepted")]
    b = [
        _created(["http://h"]),
        _judgement("ch-1", "sqli", "http://h/a", "accepted"),
        _judgement("ch-9", "ssrf", "http://h/c", "accepted"),
    ]
    report = compare_runs(a, b)
    assert report["only_in_b"] == ["ssrf @ http://h/c"]
    assert report["accepted_classes_only_in_b"] == ["ssrf"]


# --- F35/F36: the identity the comparison rests on --------------------------


def _observation(claim: str, klass: str, *, channel: str = "") -> _Event:
    return _Event(
        "agent_runtime.tool_loop_turn_recorded",
        {
            "metadata": {
                "evidence_judgements": [
                    {
                        "evidence_id": claim,
                        # Without a channel/finding id two observations collapse
                        # into one record (the claim id falls back to a hash of the
                        # claim text); r21's rows named one ("technology-disclosure").
                        **({"channel": channel} if channel else {}),
                        "class": klass,
                        "status": "accepted",
                        "information_source": "observation",
                        # r21's rows said so explicitly ("technology-disclosure",
                        # "skill-catalog"), and the classifier honours the declared
                        # kind before it looks at the class string.
                        "claim_kind": "observation",
                    }
                ]
            }
        },
    )


def test_non_finding_claims_are_excluded_and_counted() -> None:
    """r21 recorded "technology" / "skill_selection" on observation rows."""

    events = [
        _created(["http://h"]),
        _observation("ev-1", "technology", channel="technology-disclosure"),
        _observation("ev-2", "skill_selection", channel="skill-catalog"),
        _judgement("ch-1", "sqli", "http://h/a", "accepted"),
    ]
    signature = run_signature(events)
    assert set(signature["verdicts"]) == {"sqli @ http://h/a"}
    assert signature["excluded_non_finding_claims"] == {"observation": 2}
    assert signature["accepted_classes"] == ["sqli"]


def test_a_finding_without_a_target_is_counted_as_an_identity_gap() -> None:
    """r7 recorded 5/5 finding targets, r21 0/3 -- the comparison needs the number."""

    events = [
        _created(["http://h"]),
        _Event(
            "agent_runtime.tool_loop_turn_recorded",
            {
                "metadata": {
                    "evidence_judgements": [
                        {"channel_id": "ch-1", "class": "auth", "status": "needs_evidence", "evidence": ["ev_1"]}
                    ]
                }
            },
        ),
    ]
    signature = run_signature(events)
    assert signature["findings_without_target"] == 1
    assert signature["unit_identity_complete"] is False
    report = compare_runs(events, events)
    assert report["unit_identity_complete"] is False
    assert report["findings_without_target_a"] == 1


# --- F26: a substitution is an explicit state, not a blank -------------------


def test_a_row_without_a_class_says_class_unstated() -> None:
    """The platform files the row anyway; the blank used to be the only trace."""

    from netsec_control_plane.judgement_ledger import ledger_from_events

    events = (
        _Event(
            "agent_runtime.tool_loop_turn_recorded",
            {
                "metadata": {
                    "evidence_judgements": [
                        {
                            "channel_id": "ch-1",
                            "status": "needs_evidence",
                            "evidence": ["ev_tool_1"],
                            "reason": "cannot tell what this is yet",
                        }
                    ]
                }
            },
        ),
    )
    record = next(iter(ledger_from_events(events).records.values()))
    assert record.claim_class == ""
    assert "class_unstated" in record.missing, record.missing


def test_unclassified_observations_do_not_count_as_unclassified_findings() -> None:
    from netsec_control_plane.judgement_ledger import ledger_from_events, summarize

    events = (
        _Event(
            "agent_runtime.tool_loop_turn_recorded",
            {
                "metadata": {
                    "evidence_judgements": [
                        {
                            "claim_kind": "observation",
                            "channel_id": "surface-1",
                            "status": "accepted",
                            "evidence": ["ev_tool_1"],
                            "reason": "the endpoint answered",
                        },
                        {
                            "claim_kind": "finding",
                            "claim_id": "finding-without-class",
                            "status": "needs_evidence",
                            "evidence": ["ev_tool_1"],
                            "reason": "the class still needs to be stated",
                        },
                    ]
                }
            },
        ),
    )
    summary = summarize(ledger_from_events(events))

    assert summary["missing_reasons"]["class_unstated"] == 2
    assert summary["finding_class_unstated_count"] == 1, (
        "a valid surface observation is not a malformed vulnerability finding; "
        "only the finding row should fail the finding-class quality gate"
    )


def test_a_verdict_without_a_reason_says_reason_unstated() -> None:
    """F62 (AS-2): the judge's verdict is on the record but nobody wrote why.

    r21: 88 of 175 judgement rows carried a status and no reason -- the ledger
    could show *what* the judge decided and not *why*, which is the half an
    operator actually reads.
    """

    from netsec_control_plane.judgement_ledger import ledger_from_events

    silent = _Event(
        "agent_runtime.tool_loop_turn_recorded",
        {
            "metadata": {
                "evidence_judgements": [
                    {"channel_id": "ch-1", "class": "sqli", "status": "needs_evidence", "evidence": ["ev_tool_1"]}
                ]
            }
        },
    )
    record = next(iter(ledger_from_events((silent,)).records.values()))
    assert record.status == "needs_evidence"
    assert "reason_unstated" in record.missing, record.missing

    explained = _Event(
        "agent_runtime.tool_loop_turn_recorded",
        {
            "metadata": {
                "evidence_judgements": [
                    {
                        "channel_id": "ch-1",
                        "class": "sqli",
                        "status": "needs_evidence",
                        "evidence": ["ev_tool_1"],
                        "reason": "the response differs from the baseline but carries no payload echo",
                    }
                ]
            }
        },
    )
    explained_record = next(iter(ledger_from_events((explained,)).records.values()))
    assert "reason_unstated" not in explained_record.missing


def test_a_row_with_a_class_does_not_gain_the_marker() -> None:
    from netsec_control_plane.judgement_ledger import ledger_from_events

    events = (
        _Event(
            "agent_runtime.tool_loop_turn_recorded",
            {
                "metadata": {
                    "evidence_judgements": [
                        {
                            "channel_id": "ch-1",
                            "class": "sqli",
                            "status": "needs_evidence",
                            "evidence": ["ev_tool_1"],
                        }
                    ]
                }
            },
        ),
    )
    record = next(iter(ledger_from_events(events).records.values()))
    assert "class_unstated" not in record.missing


# --- F40 (AS-11): the layer that spoke ---------------------------------------


def test_a_judgement_record_carries_the_host_node_that_produced_it() -> None:
    """The node id was in the turn metadata and was dropped by the ledger.

    Without it, "which Host node decided this" is unanswerable from the ledger --
    the layer boundary lost the identity of the layer that spoke.
    """

    from netsec_control_plane.judgement_ledger import ledger_from_events, summarize

    host_turn = _Event(
        "agent_runtime.tool_loop_turn_recorded",
        {
            "metadata": {
                "target_phase": "l4_control_validation",
                "evidence_judgements": [
                    {
                        "channel_id": "ch-1",
                        "class": "sqli",
                        "status": "needs_evidence",
                        "evidence": ["ev_tool_1"],
                    }
                ],
            }
        },
    )
    stage1_turn = _Event(
        "agent_runtime.tool_loop_turn_recorded",
        {
            "metadata": {
                "evidence_judgements": [
                    {
                        "channel_id": "ch-2",
                        "class": "xss",
                        "status": "needs_evidence",
                        "evidence": ["ev_tool_2"],
                    }
                ]
            }
        },
    )
    ledger = ledger_from_events((host_turn, stage1_turn))
    by_class = {record.claim_class: record for record in ledger.records.values()}
    assert by_class["sqli"].node_id == "l4_control_validation"
    # A Stage-1 turn legitimately has no Host node; it is counted, not invented.
    assert by_class["xss"].node_id == ""
    summary = summarize(ledger)
    assert summary["claims_by_node"] == {"l4_control_validation": 1}
    assert summary["judgement_claims_without_node_count"] == 1


def test_the_ledger_counts_only_finding_claims_per_class() -> None:
    """F35: an observation must not mark a class as claimed (coverage would lie)."""

    from netsec_control_plane.judgement_ledger import ledger_from_events, summarize

    events = (
        _Event(
            "agent_runtime.tool_loop_turn_recorded",
            {
                "metadata": {
                    "evidence_judgements": [
                        # A surface token in the class field: classified as an
                        # observation (r21 recorded "technology" / "skill_selection"
                        # exactly like this).
                        {
                            "evidence_id": "ev-1",
                            "class": "technology",
                            "status": "accepted",
                            "claim_kind": "observation",
                        },
                        {
                            "channel_id": "ch-1",
                            "class": "sqli",
                            "status": "needs_evidence",
                            "evidence": ["ev_2"],
                            "information_source": "observation",
                        },
                    ]
                }
            },
        ),
    )
    summary = summarize(ledger_from_events(events))
    assert summary["claims_by_class"] == {"sqli": 1}, "only the finding claim counts"
    assert summary["observation_claims_with_class_count"] == {"technology": 1}


# --- F36②: a missing target is derived from the cited evidence ---------------


def _evidence_ref(evidence_id: str, url: str) -> _Event:
    return _Event(
        "agent_runtime.tool_loop_turn_recorded",
        {"evidence_refs": [{"evidence_id": evidence_id, "target_binding": {"url": url}}]},
    )


def test_a_finding_without_a_declared_target_takes_it_from_its_evidence() -> None:
    events = [
        _created(["http://h"]),
        _evidence_ref("ev_tool_1", "http://h/a?id=1"),
        _Event(
            "agent_runtime.tool_loop_turn_recorded",
            {
                "metadata": {
                    "evidence_judgements": [
                        {
                            "channel_id": "ch-1",
                            "class": "sqli",
                            "status": "needs_evidence",
                            "evidence": ["ev_tool_1"],
                        }
                    ]
                }
            },
        ),
    ]
    signature = run_signature(events)
    assert set(signature["verdicts"]) == {"sqli @ http://h/a?id=1"}
    assert signature["findings_without_target"] == 0
    assert signature["unit_identity_complete"] is True


def test_evidence_without_a_binding_leaves_the_gap_visible() -> None:
    events = [
        _created(["http://h"]),
        _Event(
            "agent_runtime.tool_loop_turn_recorded",
            {"evidence_refs": [{"evidence_id": "ev_tool_1"}]},
        ),
        _Event(
            "agent_runtime.tool_loop_turn_recorded",
            {
                "metadata": {
                    "evidence_judgements": [
                        {
                            "channel_id": "ch-1",
                            "class": "sqli",
                            "status": "needs_evidence",
                            "evidence": ["ev_tool_1"],
                        }
                    ]
                }
            },
        ),
    ]
    signature = run_signature(events)
    assert signature["findings_without_target"] == 1
    assert signature["unit_identity_complete"] is False


def test_the_target_is_never_read_off_a_name() -> None:
    """Structure only: a telling channel id must not become the target."""

    events = [
        _created(["http://h"]),
        _Event(
            "agent_runtime.tool_loop_turn_recorded",
            {
                "metadata": {
                    "evidence_judgements": [
                        {
                            "channel_id": "http://h/a?id=1-sqli",
                            "class": "sqli",
                            "status": "needs_evidence",
                            "evidence": ["ev_tool_missing"],
                        }
                    ]
                }
            },
        ),
    ]
    signature = run_signature(events)
    assert list(signature["verdicts"]) == ["sqli"], "the id is an id, not a target"
    assert signature["findings_without_target"] == 1


def test_an_abbreviated_evidence_id_resolves_when_it_is_unambiguous() -> None:
    """r21's judge wrote a 20-hex-char prefix of the recorded 24-char id."""

    events = [
        _created(["http://h"]),
        _evidence_ref("ev_tool_9f05c61a784746f24a770725", "http://h/login.php"),
        _Event(
            "agent_runtime.tool_loop_turn_recorded",
            {
                "metadata": {
                    "evidence_judgements": [
                        {
                            "channel_id": "ch-1",
                            "class": "auth",
                            "status": "needs_evidence",
                            "evidence": ["ev_tool_9f05c61a784746f24a77"],
                        }
                    ]
                }
            },
        ),
    ]
    signature = run_signature(events)
    assert set(signature["verdicts"]) == {"auth @ http://h/login.php"}
    assert signature["findings_without_target"] == 0


def test_an_ambiguous_abbreviation_is_not_guessed() -> None:
    events = [
        _created(["http://h"]),
        _evidence_ref("ev_tool_aaaabbbbccccddddeeee0001", "http://h/one"),
        _evidence_ref("ev_tool_aaaabbbbccccddddeeee0002", "http://h/two"),
        _Event(
            "agent_runtime.tool_loop_turn_recorded",
            {
                "metadata": {
                    "evidence_judgements": [
                        {
                            "channel_id": "ch-1",
                            "class": "auth",
                            "status": "needs_evidence",
                            "evidence": ["ev_tool_aaaabbbbccccdddd"],
                        }
                    ]
                }
            },
        ),
    ]
    signature = run_signature(events)
    assert signature["findings_without_target"] == 1


def test_a_binding_inside_the_tool_result_envelope_is_read() -> None:
    """F38: the reference lives in ``tool_result_envelopes``, not at the top level.

    Measured 2026-09-17: r17s's last target-less finding cited a full evidence id
    whose binding was recorded -- inside the turn's ``tool_result_envelopes``.  The
    index only looked at the top-level keys, so the binding was there and unused.
    """

    events = [
        _created(["http://h"]),
        _Event(
            "agent_runtime.tool_loop_turn_recorded",
            {
                "tool_result_envelopes": [
                    {
                        "evidence_refs": [
                            {
                                "evidence_id": "ev_tool_630893e35f74bd42fca464e4",
                                "target_binding": {"url": "http://h/", "ip": "10.0.0.1"},
                            }
                        ]
                    }
                ]
            },
        ),
        _Event(
            "agent_runtime.tool_loop_turn_recorded",
            {
                "metadata": {
                    "evidence_judgements": [
                        {
                            "channel_id": "ch-1",
                            "class": "security_misconfiguration",
                            "status": "needs_evidence",
                            "evidence": ["ev_tool_630893e35f74bd42fca464e4"],
                        }
                    ]
                }
            },
        ),
    ]
    signature = run_signature(events)
    assert set(signature["verdicts"]) == {"security_misconfiguration @ http://h/"}
    assert signature["findings_without_target"] == 0


def test_ids_quoted_inside_free_text_are_not_evidence() -> None:
    """The containers are listed explicitly; a deep walk would invent references."""

    events = [
        _created(["http://h"]),
        _Event(
            "agent_runtime.tool_loop_turn_recorded",
            {"note": "earlier we used ev_tool_630893e35f74bd42fca464e4 on http://h/"},
        ),
        _Event(
            "agent_runtime.tool_loop_turn_recorded",
            {
                "metadata": {
                    "evidence_judgements": [
                        {
                            "channel_id": "ch-1",
                            "class": "auth",
                            "status": "needs_evidence",
                            "evidence": ["ev_tool_630893e35f74bd42fca464e4"],
                        }
                    ]
                }
            },
        ),
    ]
    signature = run_signature(events)
    assert signature["findings_without_target"] == 1
