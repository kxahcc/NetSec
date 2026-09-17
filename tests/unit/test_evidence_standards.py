"""F91: the per-class burden of proof is applied by the judge, structurally.

Review 02 §3 lists, per class (and per sub-class), what can carry an *accepted*
verdict -- and what explicitly cannot.  Until now the only thing the platform
enforced was "the model said accepted and cited a reference": the class's own
standard was designed but never applied, and the class → depth table that *was*
used lived in the completion path with a blanket ``default: l4_control``.

These tests pin the applied contract:

* a class with a shape floor (sqli → readback | differential) rejects a claim
  whose only shape is the platform default, with a named gap -- not a refutation;
* information disclosure needs the model's sensitivity reason (decision 2);
* a class the table does not list follows the meta-rule: the model must declare
  the shape it relies on (the default does not count);
* a version/fingerprint association can never be accepted for any class.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.evidence_standards import (  # noqa: E402
    all_shape_names,
    standard_for,
)
from netsec_control_plane.judgement_ledger import (  # noqa: E402
    EVIDENCE_SHAPES,
    MISSING_BASELINE_PAIR,
    MISSING_EVIDENCE_SHAPE_UNSTATED,
    MISSING_EVIDENCE_SHAPE_UNRECOGNIZED,
    MISSING_INSUFFICIENT_SHAPE,
    MISSING_SENSITIVITY_RATIONALE,
    STATUS_ACCEPTED,
    STATUS_NEEDS_EVIDENCE,
    ledger_from_events,
)


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload
        self.created_at = "2026-09-17T00:00:00Z"


def _judged(judgement: dict, *, channel_class: str = "", ref: str = "ev_tool_1"):
    """One registration (which names the class and the target) + one verdict."""

    return ledger_from_events(
        (
            _Event(
                "agent_runtime.tool_loop_turn_recorded",
                {
                    "task_id": "task-1",
                    "metadata": {
                        "agent_work_orders": [
                            {
                                "id": "wo-1",
                                "category": channel_class,
                                "url": "http://h/vuln",
                            }
                        ]
                    },
                },
            ),
            _Event(
                "agent_runtime.host_stage_tool_loop_progress",
                {
                    "task_id": "task-1",
                    "evidence_judgements": [{"channel_id": "wo-1", "evidence_ref": ref, **judgement}],
                },
            ),
        )
    )


def test_every_shape_named_by_the_table_is_a_known_shape() -> None:
    """One vocabulary: the table may not invent shape names of its own."""

    unknown = sorted(set(all_shape_names()) - set(EVIDENCE_SHAPES))
    assert unknown == [], f"the standard names shapes the vocabulary does not have: {unknown}"


def test_the_table_is_not_empty_and_carries_its_source() -> None:
    """P3: every entry states where it comes from (no "we saw it on a target")."""

    for claim_class in ("sqli", "xss", "access_control", "info_disclosure", "open_redirect"):
        standard = standard_for(claim_class)
        assert standard is not None, claim_class
        assert standard.source.strip(), claim_class


def test_a_class_floor_rejects_the_platform_default_shape() -> None:
    ledger = _judged(
        {"status": "accepted", "evidence_shape": "response_bound", "reason": "the page looked wrong"},
        channel_class="sqli",
    )
    record = ledger.record_for_claim("wo-1")
    assert record is not None
    assert record.status == STATUS_NEEDS_EVIDENCE
    assert MISSING_INSUFFICIENT_SHAPE in record.missing
    assert "readback" in record.reason or "differential" in record.reason


def test_a_class_floor_accepts_the_shape_it_names() -> None:
    ledger = _judged(
        {
            "status": "accepted",
            "evidence_shape": "readback",
            "reason": "row read back from the parameter",
        },
        channel_class="sqli",
    )
    record = ledger.record_for_claim("wo-1")
    assert record is not None
    assert record.status == STATUS_ACCEPTED
    assert MISSING_INSUFFICIENT_SHAPE not in record.missing


def test_information_disclosure_needs_the_sensitivity_reason() -> None:
    """Decision 2 (2026-09-17): unreachable-but-public is not a finding."""

    without = _judged(
        {
            "status": "accepted",
            "evidence_shape": "unauthenticated_reachable",
            "reason": "the file answers 200 without a session",
        },
        channel_class="info_disclosure",
    )
    record = without.record_for_claim("wo-1")
    assert record is not None
    assert record.status == STATUS_NEEDS_EVIDENCE
    assert MISSING_SENSITIVITY_RATIONALE in record.missing

    with_basis = _judged(
        {
            "status": "accepted",
            "evidence_shape": "unauthenticated_reachable",
            "reason": "the file answers 200 without a session",
            "sensitivity_basis": ["config keys and a database credential appear in the body"],
        },
        channel_class="info_disclosure",
    )
    record = with_basis.record_for_claim("wo-1")
    assert record is not None
    assert record.status == STATUS_ACCEPTED
    assert MISSING_SENSITIVITY_RATIONALE not in record.missing


def test_an_unknown_class_follows_the_declared_shape_meta_rule() -> None:
    """Review 02 §1.1 decision 1: the model proposes the threshold."""

    declared = _judged(
        {
            "status": "accepted",
            "evidence_shape": "readback",
            "reason": "the backend desync read back our injected prefix",
        },
        channel_class="http_request_smuggling",
    )
    record = declared.record_for_claim("wo-1")
    assert record is not None
    assert record.status == STATUS_ACCEPTED, "a declared shape carries an unknown class"

    default_only = _judged(
        {
            "status": "accepted",
            "reason": "it looked like a smuggling issue",
        },
        channel_class="http_request_smuggling",
    )
    record = default_only.record_for_claim("wo-1")
    assert record is not None
    assert record.status == STATUS_NEEDS_EVIDENCE
    assert MISSING_EVIDENCE_SHAPE_UNSTATED in record.missing


def test_an_unknown_class_cannot_be_carried_by_a_shape_nobody_knows() -> None:
    """The meta-rule must not be a false-positive door (F110's second half).

    A new class is allowed -- the model may know one the table does not -- but the shape
    it relies on has to be one the protocol vocabulary recognises.  Measured before this
    test: ``evaluate(claim_class="made_up_class", shapes=["i_think_so"],
    declared_shape=True)`` returned ``satisfied=True``.
    """

    from netsec_control_plane.evidence_standards import evaluate  # noqa: PLC0415
    from netsec_control_plane.judgement_ledger import EVIDENCE_SHAPES  # noqa: PLC0415

    invented = evaluate(
        claim_class="made_up_class",
        shapes=["i_think_so"],
        declared_shape=True,
        has_sensitivity_basis=False,
        recognized_shapes=tuple(EVIDENCE_SHAPES),
    )
    assert invented.satisfied is False
    assert invented.needs_shape_vocabulary is True

    # ... while a genuinely new class with a shape we do know still passes.
    new_class = evaluate(
        claim_class="made_up_class",
        shapes=["differential"],
        declared_shape=True,
        has_sensitivity_basis=False,
        recognized_shapes=tuple(EVIDENCE_SHAPES),
    )
    assert new_class.satisfied is True
    assert new_class.needs_shape_vocabulary is False

    # And the ledger records the gap by name rather than accepting quietly.
    invented_row = _judged(
        {
            "status": "accepted",
            "evidence_shape": "i_think_so",
            "reason": "it felt like a vulnerability",
        },
        channel_class="made_up_class",
    )
    record = invented_row.record_for_claim("wo-1")
    assert record is not None
    assert record.status == STATUS_NEEDS_EVIDENCE
    assert MISSING_EVIDENCE_SHAPE_UNRECOGNIZED in record.missing


def test_a_version_association_is_candidate_only_for_every_class() -> None:
    for channel_class in ("sqli", "known_cve", "security_misconfiguration"):
        ledger = _judged(
            {
                "status": "accepted",
                "evidence_shape": "version_association",
                "reason": "the banner says an old version",
            },
            channel_class=channel_class,
        )
        record = ledger.record_for_claim("wo-1")
        assert record is not None, channel_class
        assert record.status == STATUS_NEEDS_EVIDENCE, channel_class
        assert MISSING_BASELINE_PAIR in record.missing, channel_class
