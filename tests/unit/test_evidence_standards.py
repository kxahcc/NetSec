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
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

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
    infer_evidence_shapes,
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
                "agent_runtime.worker_reported",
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


def test_controlled_timing_is_valid_blind_sqli_evidence() -> None:
    ledger = _judged(
        {
            "status": "accepted",
            "evidence_shape": "timing",
            "reason": (
                "Same-session controls and SLEEP(0) returned in about 16ms; "
                "the injected SLEEP(3) returned in 3.333s and repeated at 3.015s."
            ),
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


def test_authenticated_information_disclosure_can_be_proved_by_readback() -> None:
    ledger = _judged(
        {
            "status": "accepted",
            "evidence_shape": "readback",
            "reason": "the authenticated page returned configuration markers",
            "sensitivity_basis": [
                "the body exposes php.ini and document-root paths"
            ],
        },
        channel_class="info_disclosure",
    )
    record = ledger.record_for_claim("wo-1")
    assert record is not None
    assert record.status == STATUS_ACCEPTED
    assert record.accepted_finding is True


def test_information_disclosure_can_be_proved_by_a_content_differential() -> None:
    ledger = _judged(
        {
            "status": "accepted",
            "evidence_shape": "differential",
            "reason": "sessionless request redirects while the authenticated request returns phpinfo data",
            "sensitivity_basis": [
                "the page exposes exact runtime paths and PHP configuration"
            ],
        },
        channel_class="info_disclosure",
    )
    record = ledger.record_for_claim("wo-1")

    assert record is not None
    assert record.status == STATUS_ACCEPTED
    assert record.accepted_finding is True


def test_stored_xss_readback_counts_as_persistence_evidence() -> None:
    ledger = _judged(
        {
            "status": "accepted",
            "evidence_shape": "state_change_readback",
            "reason": "the stored script is read back on a fresh GET",
        },
        channel_class="xss",
    )
    record = ledger.record_for_claim("wo-1")

    assert record is not None
    assert record.status == STATUS_ACCEPTED


def test_live_host_judge_uses_the_same_canonical_class_gate() -> None:
    from netsec_control_plane.judgement_ledger import canonicalize_judgement_item

    weak = canonicalize_judgement_item(
        {
            "claim_id": "obligation:hypothesis:xss",
            "status": "accepted",
            "category": "xss",
            "target": "http://target.test/search?q=1",
            "evidence_refs": ["ev-1"],
            "evidence_shape": "response_bound",
            "reason": "the payload was reflected",
        }
    )
    strong = canonicalize_judgement_item(
        {
            "claim_id": "obligation:hypothesis:stored-xss",
            "status": "accepted",
            "category": "xss",
            "target": "http://target.test/guestbook",
            "evidence_refs": ["ev-2"],
            "evidence_shape": "state_change_readback",
            "reason": "a fresh GET reads the stored script back",
        }
    )

    assert weak["status"] == STATUS_NEEDS_EVIDENCE
    assert "insufficient_evidence_shape" in weak["missing"]
    assert strong["status"] == STATUS_ACCEPTED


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


def test_weak_session_accepts_the_live_cookie_script_access_shape() -> None:
    from netsec_control_plane.evidence_standards import evaluate  # noqa: PLC0415
    from netsec_control_plane.judgement_ledger import EVIDENCE_SHAPES  # noqa: PLC0415

    verdict = evaluate(
        claim_class="weak_session",
        shapes=["session_cookie_script_access"],
        declared_shape=True,
        has_sensitivity_basis=False,
        recognized_shapes=tuple(EVIDENCE_SHAPES),
    )

    assert verdict.satisfied is True
    assert verdict.needs_declared_shape is False
    assert "session_cookie_script_access" in verdict.accepted_shapes


def test_the_prompt_vocabulary_and_the_judge_list_are_one_list() -> None:
    """F114: two lists of the same fact is how a platform punishes the model for
    following its instructions.

    The prompt told the model it could say ``timing``, ``impact_readback`` or
    ``other:<name it>``; the judge-side map knew neither of the first two, so those
    verdicts were downgraded as "shape nobody can check" and the escape hatch could never
    pass.  One list now: the same names minus the placeholder.
    """

    from netsec_control_plane.evidence_standard import EVIDENCE_SHAPE_VOCABULARY  # noqa: PLC0415
    from netsec_control_plane.judgement_ledger import EVIDENCE_SHAPES  # noqa: PLC0415
    from netsec_control_plane.shape_vocabulary import (  # noqa: PLC0415
        CUSTOM_SHAPE_PLACEHOLDER,
        EVIDENCE_SHAPE_NAMES,
    )

    assert EVIDENCE_SHAPE_VOCABULARY, "an empty vocabulary would make this guard vacuous"
    assert set(EVIDENCE_SHAPE_VOCABULARY) - {CUSTOM_SHAPE_PLACEHOLDER} == set(EVIDENCE_SHAPES)
    assert set(EVIDENCE_SHAPES) == set(EVIDENCE_SHAPE_NAMES)


def test_shapes_the_model_was_told_about_are_not_rejected() -> None:
    """``timing`` and ``other:<name>`` are legal, structural answers (F114)."""

    from netsec_control_plane.judgement_ledger import summarize  # noqa: PLC0415

    timed = _judged(
        {
            "status": "accepted",
            "evidence_shape": "timing",
            "reason": "the injected condition measurably changed response time",
        },
        channel_class="timing_side_channel",
    )
    record = timed.record_for_claim("wo-1")
    assert record is not None
    assert MISSING_EVIDENCE_SHAPE_UNRECOGNIZED not in record.missing
    assert record.status == STATUS_ACCEPTED, "a listed shape must not be downgraded"

    custom = _judged(
        {
            "status": "accepted",
            "evidence_shape": "other:snmp_community_readback",
            "reason": "the community string was read back from the device itself",
        },
        channel_class="snmp_weak_community",
    )
    custom_record = custom.record_for_claim("wo-1")
    assert custom_record is not None
    assert custom_record.status == STATUS_ACCEPTED
    assert custom_record.custom_shape_used is True
    assert custom_record.custom_shape == "snmp_community_readback"
    assert summarize(custom)["custom_shape_used_count"] == 1

    # The escape hatch is structural: a mechanism with no reason is a named gap.
    unexplained = _judged(
        {"status": "accepted", "evidence_shape": "other:vibes", "reason": ""},
        channel_class="snmp_weak_community",
    )
    unexplained_record = unexplained.record_for_claim("wo-1")
    assert unexplained_record is not None
    assert unexplained_record.status == STATUS_NEEDS_EVIDENCE
    assert MISSING_EVIDENCE_SHAPE_UNRECOGNIZED in unexplained_record.missing


def test_impact_readback_satisfies_a_readback_requirement() -> None:
    from netsec_control_plane.evidence_standards import evaluate

    verdict = evaluate(
        claim_class="command_injection",
        shapes=("impact_readback",),
        declared_shape=True,
        has_sensitivity_basis=True,
    )

    assert verdict.satisfied is True
    assert verdict.standard is not None
    assert verdict.standard.claim_class == "command_injection"


def test_command_output_is_inferred_as_readback_from_a_differential() -> None:
    shapes = infer_evidence_shapes(
        {
            "claim_class": "command_injection",
            "evidence_shape": "differential",
            "reason": (
                "The baseline returns ping output; the injected request adds "
                "uid=33(www-data) from the command it executed."
            ),
        }
    )

    assert "readback" in shapes


def test_the_verdict_contract_offers_the_vocabulary_the_judge_checks() -> None:
    """r25 (2026-09-20): the verdict prompt carried its *own* shape list, including
    ``error_signature``, which the judge's table does not know and which the vocabulary
    has no name for.

    The model then accepted SQL injection from exactly the evidence that class asks for
    -- the response echoed the database's own parse error for its injected quote, the
    class's effect read back from the unit -- named it with the word the prompt had given
    it, and the judge downgraded the acceptance to ``needs_evidence``
    (``missing=[evidence_shape_unrecognized, insufficient_evidence_shape]``).  The run
    ended with zero accepted class conclusions and a real finding behind it.  A contract
    the platform enforces has to be the contract it sends.
    """

    from netsec_control_plane.app_helpers import (  # noqa: PLC0415
        EVIDENCE_SHAPE_CHOICES,
        obligation_verdict_prompt,
    )
    from netsec_control_plane.evidence_standard import (  # noqa: PLC0415
        EVIDENCE_SHAPE_VOCABULARY,
    )

    assert EVIDENCE_SHAPE_CHOICES == " | ".join(EVIDENCE_SHAPE_VOCABULARY)
    assert "error_signature" not in EVIDENCE_SHAPE_CHOICES, (
        "a name the judge cannot check must not be offered"
    )

    prompt = obligation_verdict_prompt(
        unit="http://h/vulnerabilities/sqli",
        claim_class="sqli",
        experiments=[
            {
                "plan": {"url": "http://h/vulnerabilities/sqli/?id=1%27", "method": "GET"},
                "observation": {
                    "ok": True,
                    "status": 200,
                    "excerpt": "You have an error in your SQL syntax ... near ''1''' at line 1",
                },
            }
        ],
    )

    for shape in EVIDENCE_SHAPE_VOCABULARY:
        assert shape in prompt, shape
    assert "other:<your name for the mechanism>" in prompt, (
        "the escape hatch has to be reachable from the prompt that is graded by it"
    )
    assert "error_signature" not in prompt
