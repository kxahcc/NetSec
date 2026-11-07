"""Regression tests for the single judgement ledger (reviews 01/02).

These pin the three properties the ledger exists for:

* depth/status come from the **shape** of the evidence, not from a reference
  name (rename invariance);
* ``refuted`` needs a reproducible counterexample -- "tried, not reproduced" is
  ``inconclusive``, "never tried" is ``not_attempted``;
* the report reads the ledger instead of inventing its own confirmation rule,
  and rows the ledger never judged are counted as legacy inferences.
"""

from __future__ import annotations

import json

from netsec_control_plane import reporting
from netsec_agent_framework.host_target_loop import HostTargetLoopState
from netsec_control_plane.host_target_session import host_target_event_payload
from netsec_control_plane.judgement_ledger import (
    DEPTH_L3,
    DEPTH_L5,
    MISSING_BASELINE_PAIR,
    MISSING_CLASS_UNSTATED,
    MISSING_COUNTEREXAMPLE,
    MISSING_PLATFORM_JUDGEMENT,
    MISSING_TARGET_BOUND_REF,
    STATUS_ACCEPTED,
    STATUS_INCONCLUSIVE,
    STATUS_NEEDS_EVIDENCE,
    STATUS_NOT_ATTEMPTED,
    STATUS_REFUTED,
    infer_claim_kind,
    ledger_from_events,
    summarize,
)


class _Event:
    """Minimal stand-in for an AgentEvent (only what the readers touch)."""

    def __init__(self, event_type: str, payload: dict, created_at: str = "2026-09-15T00:00:00Z") -> None:
        self.event_type = event_type
        self.payload = payload
        self.created_at = created_at


def test_target_review_identity_remains_coverage_even_if_verdict_says_finding() -> None:
    assert infer_claim_kind(
        {
            "claim_id": "obligation:objective:target_review",
            "claim_kind": "finding",
            "class": "info_disclosure",
        }
    ) == "coverage"


def test_persistent_host_target_judgements_enter_the_single_ledger() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-host-ledger",
        host_run_id="host-run-ledger",
        target="http://target.test/item?id=1",
        obligations={
            "obligation:sqli": {
                "id": "obligation:sqli",
                "claim": "The id parameter is SQL injectable",
                "claim_class": "sqli",
                "claim_kind": "finding",
                "target": "http://target.test/item?id=1",
                "method": "GET",
                "parameter": "id",
                "status": "accepted",
            }
        },
        judge_feedback=[
            {
                "obligation_id": "obligation:sqli",
                "status": "accepted",
                "evidence_refs": ["ev-sqli-proof"],
                "evidence_shape": "differential",
                "reason": "differential response and database readback",
            }
        ],
    )
    payload = host_target_event_payload(
        state,
        node_id="verify_claims",
        include_state=False,
    )
    ledger = ledger_from_events(
        (
            _Event(
                "host.evidence.judged",
                payload,
            ),
        )
    )
    record = ledger.record_for_claim("obligation:sqli")

    assert record is not None
    assert record.status == STATUS_ACCEPTED, (record.missing, record.reason)
    assert record.claim_class == "sqli"
    assert record.target == "http://target.test/item?id=1"
    assert record.evidence_refs == ("ev-sqli-proof",)
    assert record.claim_kind == "finding"


def test_host_target_applicability_enters_the_single_ledger() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-host-applicability",
        host_run_id="host-run-applicability",
        target="http://target.test/",
        applicability_records=[
            {
                "endpoint": "http://target.test/search",
                "method": "GET",
                "location": "query",
                "name": "q",
                "classes": ["sqli"],
                "narrowed": ["ssti"],
                "basis": ["ev-static-response"],
                "reason": "the response never evaluates template syntax",
                "decided_by": "model",
            }
        ],
    )
    payload = host_target_event_payload(
        state,
        node_id="agent_turn",
        include_state=False,
    )

    ledger = ledger_from_events((_Event("host.agent_turn.completed", payload),))
    records = [
        record
        for record in ledger.records.values()
        if record.record_type == "applicability"
    ]

    assert len(records) == 1
    assert records[0].applicability["classes"] == ["sqli"]
    assert records[0].applicability["narrowed"] == ["ssti"]
    assert records[0].decided_by == "model"


def test_host_session_hypotheses_register_as_channels_before_a_verdict() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-host-registration",
        host_run_id="host-run-registration",
        target="http://target.test/",
        turn_index=3,
        hypotheses=[
            {
                "id": "hyp-sqli",
                "claim": "The id parameter is injectable",
                "claim_class": "sqli",
                "target": "http://target.test/item?id=1",
                "status": "testing",
                "evidence_refs": ["ev-pair"],
            }
        ],
        obligations={
            "obligation:hypothesis:hyp-sqli": {
                "id": "obligation:hypothesis:hyp-sqli",
                "claim": "The id parameter is injectable",
                "claim_class": "sqli",
                "claim_kind": "finding",
                "target": "http://target.test/item?id=1",
                "status": "testing",
                "evidence_refs": ["ev-pair"],
            }
        },
    )
    payload = host_target_event_payload(
        state,
        node_id="agent_turn",
        include_state=False,
    )

    ledger = ledger_from_events(
        (_Event("host.agent_turn.completed", payload),)
    )
    record = ledger.record_for_claim("obligation:hypothesis:hyp-sqli")

    assert record is not None
    assert ledger.record_for_claim("hyp-sqli") is None
    assert record.claim_class == "sqli"
    assert record.target == "http://target.test/item?id=1"
    assert record.status == STATUS_NOT_ATTEMPTED
    assert record.source.endswith(":channel_registration")


def test_hypotheses_and_descriptive_legacy_shapes_remain_findings() -> None:
    """The r30 shape encoded structure in prose instead of one enum token."""

    claim_id = "obligation:hypothesis:sqli:rev-1"
    ledger = ledger_from_events(
        (
            _Event(
                "host.evidence.judged",
                {
                    "evidence_judgements": [
                        {
                            "claim_id": claim_id,
                            "channel_id": claim_id,
                            "status": "accepted",
                            "claim_kind": "hypothesis",
                            "class": "sqli",
                            "target": "http://target.test/item?id=1",
                            "evidence_refs": ["ev-readback"],
                            "evidence_shape": (
                                "Baseline and payload responses differ; a UNION "
                                "result returned backend rows that were read back."
                            ),
                            "reason": "boolean differential plus backend row readback",
                        }
                    ]
                },
            ),
        )
    )

    record = ledger.record_for_claim(claim_id)
    assert record is not None
    assert record.claim_kind == "finding"
    assert record.evidence_shapes[0] in {"readback", "differential"}
    assert record.status == STATUS_ACCEPTED
    assert record.accepted_finding is True


def test_host_event_transport_keeps_the_judges_acceptance_metadata() -> None:
    claim_id = "obligation:info-disclosure"
    state = HostTargetLoopState(
        engagement_id="eng-host-ledger",
        host_run_id="host-run-ledger",
        target="http://target.test/phpinfo.php",
        obligations={
            claim_id: {
                "id": claim_id,
                "claim": "authenticated phpinfo discloses configuration",
                "claim_class": "info_disclosure",
                "claim_kind": "hypothesis",
                "target": "http://target.test/phpinfo.php",
                "status": "accepted",
            }
        },
        judge_feedback=[
            {
                "obligation_id": claim_id,
                "status": "accepted",
                "claim_kind": "finding",
                "evidence_refs": ["ev-info"],
                "evidence_shape": "readback",
                "sensitivity_basis": [
                    "the body exposes php.ini and document-root paths"
                ],
                "reason": "the authenticated page returned configuration markers",
                "self_review": {
                    "counter_hypothesis": "a generic page explains the bytes",
                    "ruled_out": True,
                },
            }
        ],
    )
    payload = host_target_event_payload(
        state,
        node_id="verify_claims",
        include_state=False,
    )
    row = payload["evidence_judgements"][0]

    assert row["claim_kind"] == "finding"
    assert row["evidence_shapes"] == ["readback"]
    assert row["sensitivity_basis"] == [
        "the body exposes php.ini and document-root paths"
    ]
    assert row["self_review"]["ruled_out"] is True
    ledger = ledger_from_events((_Event("host.evidence.judged", payload),))
    record = ledger.record_for_claim(claim_id)
    assert record is not None
    assert record.accepted_finding is True


def _turn(
    *,
    ref_id: str = "command_primitive:proof-1",
    proof_type: str = "readback",
    evidence_ref: str = "ev_alpha",
    judgements: list[dict] | None = None,
    with_ref: bool = True,
) -> _Event:
    metadata: dict = {}
    if with_ref:
        metadata["command_primitive_refs"] = [
            {
                "id": ref_id,
                "proof_type": proof_type,
                "note": "note",
                "evidence_ref": evidence_ref,
            }
        ]
    return _Event(
        "agent_runtime.tool_loop_turn_recorded",
        {
            "task_id": "task-1",
            "status": "completed",
            "summary": "Read back the marker from the response.",
            "metadata": metadata,
            "evidence_judgements": judgements or [],
        },
    )


def test_depth_comes_from_evidence_shape_not_reference_name() -> None:
    """A read-back is impact-grade whatever the reference is called, and a
    reference *named* like a deep proof is still only observational."""

    high = ledger_from_events(
        (
            _turn(
                ref_id="plain/ref-1",
                evidence_ref="ev_readback",
                judgements=[
                    {
                        "claim": "marker read back from the response",
                        "evidence_ref": "ev_readback",
                        "status": "confirmed",
                        "evidence_shape": "readback",
                    }
                ],
            ),
        )
    )
    assert high.status_for_evidence("ev_readback") == STATUS_ACCEPTED
    assert high.record_for_evidence("ev_readback").depth == DEPTH_L5

    low = ledger_from_events(
        (
            _turn(
                ref_id="l5/impact/definitely-deep",
                evidence_ref="ev_bound",
                judgements=[
                    {
                        "claim": "page responded",
                        "evidence_ref": "ev_bound",
                        "status": "confirmed",
                        "evidence_shape": "response_bound",
                    }
                ],
            ),
        )
    )
    record = low.record_for_evidence("ev_bound")
    assert record is not None
    assert record.depth == DEPTH_L3, "a bound response cannot become L5 by being named so"


def test_subagent_completion_finding_enters_the_ledger_as_model_authored() -> None:
    finding = {
        "channel": "path_traversal",
        "url": "http://target.test/fi?page=/etc/hostname",
        "method": "GET",
        "param": "page",
        "verdict": "confirmed",
        "evidence_ref_ids": ["subagent:subagent_1:ev_readback"],
        "evidence_shape": "readback",
        "reason": "The hostname was read back from the response body.",
    }
    event = _Event(
        "agent_graph.completed",
        {
            "agent_id": "subagent_1",
            "task_id": "task.subagent_1",
            "findings": ["evidence:" + json.dumps(finding, sort_keys=True)],
        },
    )

    ledger = ledger_from_events((event,))
    record = ledger.records["subagent:subagent_1:path_traversal"]

    assert record.status == STATUS_ACCEPTED
    assert record.claim_kind == "finding"
    assert record.claim_class == "path_traversal"
    assert record.evidence_shapes == ("readback",)
    assert record.evidence_refs == ("subagent:subagent_1:ev_readback",)
    assert record.decided_by == "subagent"

    report_rows = reporting._rows_for_ledger_only_claims((), (event,))
    assert report_rows[0]["finding_id"] == "subagent:subagent_1:path_traversal"
    assert report_rows[0]["status"] == "confirmed"
    assert report_rows[0]["ledger_claim_kind"] == "finding"


def test_subagent_completion_inherits_shape_from_its_evidence_judgement() -> None:
    finding = {
        "channel": "file_upload",
        "url": "http://target.test/upload/",
        "method": "POST",
        "param": "uploaded",
        "verdict": "confirmed",
        "evidence_ref_ids": ["subagent:subagent_2:ev_upload"],
        "reason": "The uploaded marker was read back from the uploads directory.",
    }
    shape_event = _Event(
        "agent_runtime.tool_loop_turn_recorded",
        {
            "task_id": "task.subagent_2",
            "evidence_judgements": [
                {
                    "evidence_ref": "subagent:subagent_2:ev_upload",
                    "shape": "readback",
                    "status": "accepted",
                }
            ],
        },
    )
    completion = _Event(
        "agent_graph.completed",
        {
            "agent_id": "subagent_2",
            "task_id": "task.subagent_2",
            "findings": ["evidence:" + json.dumps(finding, sort_keys=True)],
        },
    )

    ledger = ledger_from_events((shape_event, completion))
    record = ledger.records["subagent:subagent_2:file_upload"]

    assert record.status == STATUS_ACCEPTED
    assert record.evidence_shapes == ("readback",)


def test_refuted_requires_a_counterexample() -> None:
    without = ledger_from_events(
        (
            _turn(
                evidence_ref="ev_neg",
                judgements=[
                    {
                        "claim": "blind injection",
                        "evidence_ref": "ev_neg",
                        "status": "rejected",
                        "reason": "no stable difference in the time budget",
                    }
                ],
            ),
        )
    )
    record = without.record_for_evidence("ev_neg")
    assert record is not None
    assert record.status == STATUS_INCONCLUSIVE
    assert MISSING_COUNTEREXAMPLE in record.missing

    with_counterexample = ledger_from_events(
        (
            _turn(
                evidence_ref="ev_neg2",
                judgements=[
                    {
                        "claim": "blind injection",
                        "evidence_ref": "ev_neg2",
                        "status": "rejected",
                        "counterexample": "baseline response is identical without the payload",
                    }
                ],
            ),
        )
    )
    counter_record = with_counterexample.record_for_evidence("ev_neg2")
    assert counter_record is not None
    assert counter_record.status == STATUS_REFUTED


def test_absence_of_evidence_is_not_a_reproducible_counterexample() -> None:
    ledger = ledger_from_events(
        (
            _turn(
                evidence_ref="ev_absence",
                judgements=[
                    {
                        "claim": "login SQL injection",
                        "evidence_ref": "ev_absence",
                        "status": "refuted",
                        "counterexample": (
                            "no differential was captured and no timing baseline "
                            "was recorded; absence of evidence is not a refutation"
                        ),
                        "reason": "the bounded probes did not reproduce the effect",
                    }
                ],
            ),
        )
    )
    record = ledger.record_for_evidence("ev_absence")

    assert record is not None
    assert record.status == STATUS_INCONCLUSIVE
    assert MISSING_COUNTEREXAMPLE in record.missing


def test_conditional_or_unobserved_chinese_text_is_not_a_counterexample() -> None:
    ledger = ledger_from_events(
        (
            _turn(
                evidence_ref="ev_conditional_zh",
                judgements=[
                    {
                        "claim": "认证绕过",
                        "class": "auth_bypass",
                        "evidence_ref": "ev_conditional_zh",
                        "status": "refuted",
                        "counterexample": (
                            "若绕过载荷返回 index.php 则可确认；"
                            "本轮尚未取得登录后页面回读，因此不能否定。"
                        ),
                        "reason": "未完成对照实验",
                    }
                ],
            ),
        )
    )
    record = ledger.record_for_evidence("ev_conditional_zh")

    assert record is not None
    assert record.status == STATUS_INCONCLUSIVE


def test_a_claim_text_with_one_class_becomes_a_typed_finding() -> None:
    ledger = ledger_from_events(
        (
            _turn(
                evidence_ref="ev_sqli_text",
                judgements=[
                    {
                        "claim": "SQL injection in the id parameter",
                        "evidence_ref": "ev_sqli_text",
                        "status": "accepted",
                        "evidence_shape": "differential",
                        "target": "http://target.test/item?id=1",
                    }
                ],
            ),
        )
    )
    record = ledger.record_for_evidence("ev_sqli_text")

    assert record is not None
    assert record.claim_class == "sqli"
    assert record.claim_kind == "finding"


def test_claim_text_naming_multiple_classes_stays_ambiguous() -> None:
    ledger = ledger_from_events(
        (
            _turn(
                evidence_ref="ev_multi_class",
                judgements=[
                    {
                        "claim": "SQL injection, XSS and CSRF may affect this form",
                        "evidence_ref": "ev_multi_class",
                        "status": "needs_evidence",
                    }
                ],
            ),
        )
    )
    record = ledger.record_for_evidence("ev_multi_class")

    assert record is not None
    assert record.claim_class == ""
    assert MISSING_CLASS_UNSTATED in record.missing


def test_same_class_and_target_coalesce_across_retry_turns() -> None:
    events = (
        _turn(
            ref_id="command_primitive:sqli-a",
            evidence_ref="ev_sqli_a",
            judgements=[
                {
                    "claim": "SQL injection on id",
                    "class": "sqli",
                    "target": "http://target.test/item",
                    "evidence_ref": "ev_sqli_a",
                    "status": "needs_evidence",
                }
            ],
        ),
        _turn(
            ref_id="command_primitive:sqli-b",
            evidence_ref="ev_sqli_b",
            judgements=[
                {
                    "claim": "the id parameter can inject SQL",
                    "category": "sql_injection",
                    "target": "http://target.test/item",
                    "evidence_ref": "ev_sqli_b",
                    "status": "inconclusive",
                }
            ],
        ),
    )

    ledger = ledger_from_events(events)
    sqli_records = [
        record
        for record in ledger.records.values()
        if record.claim_class in {"sqli", "sql_injection"}
        and record.target == "http://target.test/item"
    ]

    assert len(sqli_records) == 1
    assert sqli_records[0].claim_id_source == "semantic"


def test_chinese_class_name_is_typed_without_target_specific_words() -> None:
    ledger = ledger_from_events(
        (
            _turn(
                evidence_ref="ev_sqli_zh",
                judgements=[
                    {
                        "claim": "id 参数存在 SQL注入（数据库错误回显）",
                        "target": "http://target.test/item",
                        "evidence_ref": "ev_sqli_zh",
                        "status": "needs_evidence",
                        "evidence_shape": "differential",
                    }
                ],
            ),
        )
    )
    record = ledger.record_for_evidence("ev_sqli_zh")

    assert record is not None
    assert record.claim_class == "sqli"
    assert record.claim_kind == "finding"


def test_explicit_observation_cannot_hide_a_typed_differential_finding() -> None:
    ledger = ledger_from_events(
        (
            _turn(
                evidence_ref="ev_explicit_mismatch",
                judgements=[
                    {
                        "claim": "SQL injection in the id parameter",
                        "claim_kind": "observation",
                        "class": "sqli",
                        "target": "http://target.test/item?id=1",
                        "evidence_ref": "ev_explicit_mismatch",
                        "status": "confirmed",
                        "evidence_shape": "differential",
                    }
                ],
            ),
        )
    )
    record = ledger.record_for_evidence("ev_explicit_mismatch")

    assert record is not None
    assert record.claim_kind == "finding"


def test_envelope_level_target_binding_binds_a_finding_without_restating_url() -> None:
    turn = _turn(
        evidence_ref="ev_envelope_bound",
        judgements=[
            {
                "claim": "SQL injection in the id parameter",
                "class": "sqli",
                "evidence_ref": "ev_envelope_bound",
                "status": "confirmed",
                "evidence_shape": "differential",
            }
        ],
    )
    turn.payload["tool_result_envelopes"] = [
        {
            "target_binding": {"url": "http://target.test/item"},
            "evidence_refs": [{"evidence_id": "ev_envelope_bound"}],
        }
    ]

    ledger = ledger_from_events((turn,))
    record = ledger.record_for_evidence("ev_envelope_bound")

    assert record is not None
    assert record.target == "http://target.test/item"


def test_envelope_request_arguments_bind_evidence_without_target_binding() -> None:
    turn = _turn(
        evidence_ref="ev_call_bound",
        judgements=[
            {
                "claim": "SQL injection in the id parameter",
                "class": "sqli",
                "evidence_ref": "ev_call_bound",
                "status": "confirmed",
                "evidence_shape": "differential",
            }
        ],
    )
    turn.payload["tool_calls"] = [
        {
            "result_envelope_id": "toolenv_call_bound",
            "arguments": {"url": "http://target.test/item?id=1"},
        }
    ]
    turn.payload["tool_result_envelopes"] = [
        {
            "envelope_id": "toolenv_call_bound",
            "request_arguments": {"url": "http://target.test/item?id=1"},
            "evidence_refs": [{"evidence_id": "ev_call_bound"}],
        }
    ]

    ledger = ledger_from_events((turn,))
    record = ledger.record_for_evidence("ev_call_bound")

    assert record is not None
    assert record.target == "http://target.test/item?id=1"


def test_mapping_events_use_the_same_target_and_shape_indexes() -> None:
    event = {
        "event_type": "agent_runtime.tool_loop_turn_recorded",
        "created_at": "2026-09-15T00:00:00Z",
        "payload": {
            "task_id": "task-map",
            "evidence_judgements": [
                {
                    "claim": "SQL injection in id",
                    "class": "sqli",
                    "evidence_ref": "ev_mapping",
                    "status": "confirmed",
                    "evidence_shape": "differential",
                }
            ],
            "tool_result_envelopes": [
                {
                    "target_binding": {"url": "http://target.test/map"},
                    "evidence_refs": [
                        {
                            "evidence_id": "ev_mapping",
                            "target_binding": {"url": "http://target.test/map"},
                        }
                    ],
                }
            ],
        },
    }

    record = ledger_from_events((event,)).record_for_evidence("ev_mapping")

    assert record is not None
    assert record.target == "http://target.test/map"
    assert record.evidence_shapes == ("differential",)


def test_version_only_evidence_cannot_confirm() -> None:
    ledger = ledger_from_events(
        (
            _turn(
                evidence_ref="ev_version",
                judgements=[
                    {
                        "claim": "component version looks affected",
                        "evidence_ref": "ev_version",
                        "status": "confirmed",
                        "evidence_shape": "version_association",
                    }
                ],
            ),
        )
    )
    record = ledger.record_for_evidence("ev_version")
    assert record is not None
    assert record.status == STATUS_NEEDS_EVIDENCE
    assert MISSING_BASELINE_PAIR in record.missing


def test_accepted_without_evidence_reference_needs_evidence() -> None:
    ledger = ledger_from_events(
        (
            _turn(
                with_ref=False,
                judgements=[{"claim": "looks vulnerable", "status": "confirmed"}],
            ),
        )
    )
    record = next(iter(ledger.records.values()))
    assert record.status == STATUS_NEEDS_EVIDENCE
    assert MISSING_TARGET_BOUND_REF in record.missing


def test_not_attempted_is_kept_separate() -> None:
    ledger = ledger_from_events(
        (
            _turn(
                evidence_ref="ev_untried",
                judgements=[
                    {
                        "claim": "write-based validation",
                        "evidence_ref": "ev_untried",
                        "status": "not_attempted",
                        "missing": ["authorization"],
                    }
                ],
            ),
        )
    )
    record = ledger.record_for_evidence("ev_untried")
    assert record is not None
    assert record.status == STATUS_NOT_ATTEMPTED


def test_descriptive_entries_are_not_claims() -> None:
    """An entry with no status is an observation, not an inconclusive claim."""

    ledger = ledger_from_events(
        (
            _turn(
                evidence_ref="ev_desc",
                judgements=[
                    {
                        "ref": "ev_desc",
                        "judgement": "root returned 302 Found with Server: Apache - liveness observation",
                        "information_source": "observation",
                    }
                ],
            ),
        )
    )
    assert ledger.records == {}
    assert ledger.skipped_entry_count == 1
    assert summarize(ledger)["inconclusive_claim_count"] == 0


def test_applicability_records_land_in_the_same_ledger() -> None:
    """Review 03 §4.10: "who decided this unit can carry this class" has one
    answer, and it is auditable."""

    payload = {
        "task_id": "task-1",
        "metadata": {
            "applicability_records": [
                {
                    "endpoint": "http://h/item",
                    "method": "GET",
                    "location": "query",
                    "name": "id",
                    "classes": ["sqli"],
                    "basis": ["ev_1"],
                    "decided_by": "model",
                }
            ]
        },
        "evidence_judgements": [],
    }
    ledger = ledger_from_events((_Event("agent_runtime.tool_loop_turn_recorded", payload),))
    summary = summarize(ledger)
    assert summary["applicability_record_count"] == 1
    assert summary["model_authored_unit_count"] == 1
    assert summary["zero_model_units_run"] is False
    assert summary["hash_fallback_claim_count"] == 0
    record = next(
        item for item in ledger.records.values() if item.record_type == "applicability"
    )
    assert record.decided_by == "model"
    assert record.applicability["classes"] == ["sqli"]


def test_report_rows_read_the_ledger_and_expose_legacy_rows() -> None:
    judged = _turn(
        evidence_ref="ev_judged",
        judgements=[
            {
                "claim": "marker read back",
                "evidence_ref": "ev_judged",
                # F70: a published finding names the target it was judged
                # against; without it the claim is accepted but unbound.
                "target": "http://host/vuln.php?id=1",
                "status": "confirmed",
                "evidence_shape": "readback",
                "category": "command_injection",
                "cwe": "CWE-78",
            }
        ],
    )
    rows = reporting._host_validation_findings((judged,), ())
    assert rows, "the turn should produce one Host validation row"
    assert rows[0]["ledger_status"] == STATUS_ACCEPTED
    assert rows[0]["ledger_claim_kind"] == "finding"
    assert reporting._host_finding_verification(rows[0]) == (True, "")


def test_confirmed_observation_is_not_a_finding() -> None:
    """Findings and observations never share a count (review 07)."""

    observed = _turn(
        evidence_ref="ev_obs",
        judgements=[
            {
                "claim": "the target is reachable and serves a web application",
                "evidence_ref": "ev_obs",
                "status": "confirmed",
                "evidence_shape": "response_bound",
                "information_source": "observation",
            }
        ],
    )
    rows = reporting._host_validation_findings((observed,), ())
    assert rows
    assert rows[0]["ledger_claim_kind"] == "observation"
    verified, reason = reporting._host_finding_verification(rows[0])
    assert verified is False
    assert reason == "observation_not_finding"


def test_an_accepted_observation_cannot_be_promoted_by_the_rows_own_class() -> None:
    """r20 (2026-09-16): the report published five confirmed rows the ledger never accepted.

    The ledger held zero accepted *finding* claims while the report showed five
    confirmed findings, because a row whose accepted record was an *observation*
    was promoted by the class text on the row itself.  That is one fact with two
    criteria -- and it put unbacked confirmations into the deliverable.  Only the
    ledger's claim kind decides; the counters
    (``ledger_kind_upgraded_by_row_class_count``) stay in the metrics at 0 so a
    regression is visible.
    """

    row = {
        "title": "read back from the parameter",
        "evidence_refs": ["ev_x"],
        "proof_refs": ["l5/impact/x"],
        "category": "sqli",
        "risk_level": "high",
        "ledger_status": "accepted",
        "ledger_claim_kind": "observation",
    }
    assert reporting._host_finding_verification(row) == (False, "observation_not_finding")

    # A judgement that really is a finding still confirms.
    row["ledger_claim_kind"] = "finding"
    assert reporting._host_finding_verification(row) == (True, "")


def test_unjudged_legacy_rows_need_a_stable_identity() -> None:

    unjudged = _turn(ref_id="l4/control/proof-2", evidence_ref="ev_unjudged")
    legacy_rows = reporting._host_validation_findings((unjudged,), ())
    assert legacy_rows
    assert legacy_rows[0]["ledger_status"] == "", "no judgement means the ledger has no verdict"
    # A proof name alone is no longer a publishable finding identity.  The
    # producer must bind class, endpoint, method, parameter, and evidence.
    assert reporting._host_finding_verification(legacy_rows[0]) == (
        False,
        "finding_identity_unbound",
    )


def test_ledger_summary_reports_counts_and_missing_reasons() -> None:
    ledger = ledger_from_events(
        (
            _turn(
                evidence_ref="ev_a",
                judgements=[
                    {
                        "claim": "accepted one",
                        "evidence_ref": "ev_a",
                        "status": "confirmed",
                        "evidence_shape": "readback",
                    }
                ],
            ),
            _turn(
                evidence_ref="ev_b",
                judgements=[
                    {
                        "claim": "needs one",
                        "evidence_ref": "ev_b",
                        "status": "needs_evidence",
                        "missing": ["baseline_pair"],
                    }
                ],
            ),
        )
    )
    summary = summarize(ledger)
    assert summary["claim_count"] == 2
    assert summary["accepted_claim_count"] == 1
    assert summary["needs_evidence_claim_count"] == 1
    assert summary["missing_reasons"]["baseline_pair"] == 1


def test_channel_terminal_state_follows_the_ledger() -> None:
    """The channel projection must read the ledger, not its own bookkeeping."""

    from netsec_control_plane.workspace_state import VALIDATION_NONE, Channel, WorkspaceState
    from netsec_control_plane.workspace_state_engine import (
        CONFIRMED_TERMINAL,
        UNRESOLVED_TERMINAL,
        channel_terminal_states,
        check_completion,
        load_definitions,
    )

    state = WorkspaceState(
        engagement_id="eng-test",
        channels={
            "chan-1": Channel(
                channel_id="chan-1",
                category="sqli",
                status="candidate",
                evidence_refs=["ev_chan"],
                validation_depth=VALIDATION_NONE,
            )
        },
    )
    definitions = load_definitions()

    accepted = ledger_from_events(
        (
            _turn(
                evidence_ref="ev_chan",
                judgements=[
                    {
                        "claim": "row read back from the parameter",
                        "evidence_ref": "ev_chan",
                        # F70: bound findings carry the target they were judged
                        # against; an unbound accepted claim may not confirm.
                        "target": "http://host/vuln.php?id=1",
                        "status": "confirmed",
                        "evidence_shape": "readback",
                        "category": "sqli",
                    }
                ],
            ),
        )
    )
    view = channel_terminal_states(state, definitions, ledger=accepted)
    row = view["channels"][0]
    assert row["terminal_state"] == CONFIRMED_TERMINAL
    assert row["verdict_source"] == "ledger"
    assert view["legacy_channel_verdict_count"] == 0
    assert check_completion(state, definitions, ledger=accepted) == (True, ())

    pending = ledger_from_events(
        (
            _turn(
                evidence_ref="ev_chan",
                judgements=[
                    {
                        "claim": "row read back from the parameter",
                        "evidence_ref": "ev_chan",
                        "status": "needs_evidence",
                        "category": "sqli",
                        "missing": ["baseline_pair"],
                        # F62: the row states why it is not accepted; without this
                        # the ledger (correctly) also marks it ``reason_unstated``,
                        # which this test is not about.
                        "reason": "the readback was captured but the 404 baseline pair is missing",
                    }
                ],
            ),
        )
    )
    pending_view = channel_terminal_states(state, definitions, ledger=pending)
    pending_row = pending_view["channels"][0]
    assert pending_row["terminal_state"] == UNRESOLVED_TERMINAL
    assert pending_row["terminal_reason"].startswith("ledger_needs_evidence")
    ready, blockers = check_completion(state, definitions, ledger=pending)
    assert ready is False
    assert blockers[0]["reason"] == "ledger_needs_evidence"
    assert blockers[0]["missing"] == ["baseline_pair"]


# ---- openings enter the ledger too (review 01 decision 5) ------------------


def _registration_turn(
    *,
    refs: dict | None = None,
    work_orders: list[dict] | None = None,
    judgements: list[dict] | None = None,
) -> _Event:
    metadata: dict = {}
    if work_orders:
        metadata["agent_work_orders"] = work_orders
    return _Event(
        "agent_runtime.host_stage_tool_loop_progress",
        {
            "task_id": "task-1",
            "status": "completed",
            "metadata": metadata,
            **(refs or {}),
            "evidence_judgements": judgements or [],
        },
    )


def test_an_opened_channel_gets_a_ledger_record() -> None:
    """Every channel is lookup-able in the ledger from the moment it is opened.

    The recorded acceptance runs left 52 of 64 and 41 of 41 channels with no
    ledger record at all, so "what happened to this channel" had no answer and
    the blind spot was only visible in the projection.  An opening now writes a
    ``not_attempted`` record keyed by the channel id.
    """

    ledger = ledger_from_events(
        (
            _registration_turn(
                refs={"work_order_refs": ["work_order:wo-1", "work_order:wo-2"]},
                work_orders=[
                    {
                        "id": "work_order:wo-1",
                        "channel_type": "sql_injection",
                        "channel_url": "http://host/login",
                    }
                ],
            ),
        )
    )
    record = ledger.record_for_claim("work_order:wo-1")
    assert record is not None
    assert record.status == STATUS_NOT_ATTEMPTED
    assert record.claim_id_source == "declared"
    assert record.claim_kind == "finding"
    assert record.claim_class == "sql_injection"
    assert record.target == "http://host/login"
    assert MISSING_PLATFORM_JUDGEMENT in record.missing
    assert record.accepted is False and record.accepted_finding is False

    # A ref with no declared facts (no target, no category) is not a channel:
    # it is an id somebody put in the wrong list (measured on r30, 12 of 20
    # "channels" were proof refs, obligation ids, or bare type words).
    unnamed = ledger.record_for_claim("work_order:wo-2")
    assert unnamed is None

    summary = summarize(ledger)
    assert summary["registration_claim_count"] == 1
    assert summary["registered_unjudged_claim_count"] == 1
    assert summary["registered_unclassified_claim_count"] == 0
    assert summary["accepted_finding_claim_count"] == 0


def test_a_verdict_wins_over_a_later_opening() -> None:
    """An opening may create or refine a record; it can never undo a verdict."""

    ledger = ledger_from_events(
        (
            _registration_turn(
                refs={"work_order_refs": ["work_order:wo-1"]},
                # F70: a finding is only published when it is bound.  The
                # registration declares the target, and the verdict inherits it
                # (identity is one space) -- so this fixture carries the shape a
                # real producer records instead of an unbound one.
                work_orders=[{"id": "work_order:wo-1", "channel_url": "http://host/login"}],
                judgements=[
                    {
                        "channel_id": "work_order:wo-1",
                        "claim": "row read back from the parameter",
                        "evidence_ref": "ev_1",
                        "status": "confirmed",
                        "evidence_shape": "readback",
                        "category": "sqli",
                    }
                ],
            ),
            _registration_turn(refs={"work_order_refs": ["work_order:wo-1"]}),
        )
    )
    record = ledger.record_for_claim("work_order:wo-1")
    assert record is not None
    assert record.status == STATUS_ACCEPTED
    assert record.accepted_finding is True
    assert summarize(ledger)["registration_claim_count"] == 0


def test_opened_but_unjudged_channels_are_not_negative_experience() -> None:
    """Nothing was tried, so there is no lesson; coverage readings own this."""

    from netsec_control_plane.negative_experience import collect_negative_records

    ledger = ledger_from_events(
        (_registration_turn(refs={"work_order_refs": ["work_order:wo-1"]}),)
    )
    assert collect_negative_records(ledger.records.values()) == ()


def test_proof_refs_and_verdicts_are_recorded_without_granting_acceptance() -> None:
    """A proof ref or a model "confirmed" verdict is not an accepted finding."""

    ledger = ledger_from_events(
        (
            _registration_turn(
                refs={"l4_control_refs": ["l4_control:sqli"]},
                judgements=[],
            ),
            _Event(
                "agent_runtime.host_stage_tool_loop_progress",
                {
                    "task_id": "task-2",
                    "metadata": {
                        "channel_verdicts": [
                            {
                                "channel_finding_id": "candidate.xss.1",
                                "verdict": "refuted",
                                "reason": "no reflection across two shapes",
                                "evidence_ref": "ev:xss-negative",
                                "attempted_alternatives": ["probe A", "probe B"],
                            },
                            {
                                "channel_finding_id": "candidate.sqli.1",
                                "verdict": "confirmed",
                                "reason": "the model says so",
                                "evidence_ref": "ev:sqli",
                            },
                        ]
                    },
                },
            ),
        )
    )
    proof = ledger.record_for_claim("l4_control:sqli")
    assert proof is not None
    assert proof.status == STATUS_NEEDS_EVIDENCE
    assert MISSING_PLATFORM_JUDGEMENT in proof.missing

    refuted = ledger.record_for_claim("candidate.xss.1")
    assert refuted is not None
    assert refuted.status == STATUS_REFUTED
    assert refuted.evidence_refs == ("ev:xss-negative",)

    model_confirmed = ledger.record_for_claim("candidate.sqli.1")
    assert model_confirmed is not None
    assert model_confirmed.status == STATUS_NEEDS_EVIDENCE
    assert model_confirmed.accepted_finding is False
    assert summarize(ledger)["accepted_finding_claim_count"] == 0


def test_a_later_opening_cannot_walk_a_claim_back() -> None:
    ledger = ledger_from_events(
        (
            _Event(
                "agent_runtime.host_stage_tool_loop_progress",
                {
                    "task_id": "task-1",
                    "metadata": {
                        "channel_verdicts": [
                            {
                                "channel_finding_id": "candidate.xss.1",
                                "verdict": "refuted",
                                "reason": "no reflection",
                                "evidence_ref": "ev:xss-negative",
                                "attempted_alternatives": ["probe A"],
                            }
                        ]
                    },
                },
            ),
            _registration_turn(refs={"l3_candidate_refs": ["candidate.xss.1"]}),
        )
    )
    record = ledger.record_for_claim("candidate.xss.1")
    assert record is not None
    assert record.status == STATUS_REFUTED


def test_a_thinner_opening_cannot_erase_a_declared_class() -> None:
    """Claims are opened by one event and described by another, in either order."""

    described = _Event(
        "agent_runtime.worker_reported",
        {
            "task_id": "task-1",
            "metadata": {
                "agent_work_orders": [
                    {"id": "work_order:wo-1", "channel_type": "sql_injection"}
                ]
            },
        },
    )
    ref_only = _registration_turn(refs={"work_order_refs": ["work_order:wo-1"]})

    for events in ((described, ref_only), (ref_only, described)):
        record = ledger_from_events(events).record_for_claim("work_order:wo-1")
        assert record is not None
        assert record.claim_class == "sql_injection"


def test_the_judge_accepting_a_channel_by_id_inherits_the_channels_class() -> None:
    """A verdict that names the channel does not have to restate its class.

    A judge writes "the channel ``wo-1`` is accepted, here is the evidence ref".
    The class is a fact the *registration* already declared, so reading it back
    out of the judgement text is both unnecessary and lossy: with no class on
    the judgement the record was classified as an *observation*, so the
    acceptance could never become a confirmed finding -- no matter how good the
    evidence was.  Identity is one space (the channel id); class travels with it.
    """

    ledger = ledger_from_events(
        (
            _registration_turn(
                work_orders=[{"id": "wo-1", "category": "sqli", "url": "http://h/a"}]
            ),
            _Event(
                "agent_runtime.host_stage_tool_loop_progress",
                {
                    "task_id": "task-1",
                    "evidence_judgements": [
                        {
                            "channel_id": "wo-1",
                            "status": "accepted",
                            "evidence_shape": "readback",
                            "evidence_ref": "ev_readback_1",
                            "reason": "row read back from the parameter",
                        }
                    ],
                },
            ),
        )
    )

    record = ledger.record_for_claim("wo-1")
    assert record is not None
    assert record.status == STATUS_ACCEPTED
    assert record.claim_class == "sqli", "the class travels with the channel identity"
    assert record.accepted_finding is True
    assert summarize(ledger)["accepted_finding_claim_count"] == 1


def test_a_class_our_vocabulary_does_not_know_is_still_a_finding() -> None:
    """The word list is a floor for surface descriptors, never a gate on a class.

    ``is_vulnerability_class`` decides *kind* in ``infer_claim_kind`` today, so an
    accepted judgement whose class our list happens not to contain (a real class
    the model knows and we do not) was demoted to an observation and could never
    be confirmed -- the same defect the claim registry already fixed for
    *declarations* (r15 ``information_disclosure``).  One word list must not be
    the difference between "confirmed" and "never confirmable".
    """

    ledger = ledger_from_events(
        (
            _registration_turn(
                work_orders=[
                    {"id": "wo-2", "category": "http_request_smuggling", "url": "http://h/b"}
                ]
            ),
            _Event(
                "agent_runtime.host_stage_tool_loop_progress",
                {
                    "task_id": "task-1",
                    "evidence_judgements": [
                        {
                            "channel_id": "wo-2",
                            "status": "accepted",
                            "evidence_shape": "readback",
                            "evidence_ref": "ev_readback_2",
                            "reason": "desync read back from the backend",
                        }
                    ],
                },
            ),
        )
    )

    record = ledger.record_for_claim("wo-2")
    assert record is not None
    assert record.claim_class == "http_request_smuggling"
    assert record.accepted_finding is True, (
        "a declared class outside the vocabulary must not demote a finding to an "
        "observation"
    )


def test_a_surface_descriptor_is_still_an_observation() -> None:
    """Non-vacuity for the rule above: the vocabulary still means something."""

    from netsec_control_plane.judgement_ledger import infer_claim_kind

    assert infer_claim_kind({"category": "technology"}) == "observation"
    assert infer_claim_kind({"category": "endpoint"}) == "observation"
    assert infer_claim_kind({"category": "unclassified"}) == "observation"
    assert infer_claim_kind({"category": "http_request_smuggling"}) == "finding"


def test_channel_terminal_states_separates_openings_from_verdicts() -> None:
    from netsec_control_plane.workspace_state import (
        Channel,
        VALIDATION_NONE,
        WorkspaceState,
    )
    from netsec_control_plane.workspace_state_engine import (
        UNRESOLVED_TERMINAL,
        channel_terminal_states,
        load_definitions,
    )

    state = WorkspaceState(
        engagement_id="eng-test",
        channels={
            "work_order:wo-1": Channel(
                channel_id="work_order:wo-1",
                category="unclassified",
                status="candidate",
                validation_depth=VALIDATION_NONE,
            )
        },
    )
    ledger = ledger_from_events(
        (
            _registration_turn(
                refs={"work_order_refs": ["work_order:wo-1"]},
                work_orders=[
                    {
                        "id": "work_order:wo-1",
                        "channel_url": "http://host/target",
                        "channel_type": "unclassified",
                    }
                ],
            ),
        )
    )
    view = channel_terminal_states(state, load_definitions(), ledger=ledger)
    row = view["channels"][0]
    assert row["terminal_state"] == UNRESOLVED_TERMINAL
    assert row["verdict_source"] == "registration"
    assert row["ledger_record_missing"] is False
    assert row["terminal_reason"].startswith("registered_unjudged")
    assert view["channels_without_ledger_record"] == 0
    assert view["channels_registered_unjudged"] == 1
    assert view["ledger_judged_channel_count"] == 0


def test_a_family_only_counts_as_a_class_when_it_names_one() -> None:
    """r12/r13 (2026-09-16): work orders carried ``family`` ("login-interface /
    auth") and no ``category``, so every registered channel stayed
    ``unclassified`` and inherited the strictest required depth.  A surface
    description must still not become a class; a real class word must not be
    lost just because it arrived under another key.
    """

    from netsec_control_plane.claim_registry import declared_claim_facts

    facts = declared_claim_facts(
        {
            "work_orders": [
                {"work_order_id": "wo_class", "family": "sqli", "target": "http://h/item?id=1"},
                {
                    "work_order_id": "wo_surface",
                    "family": "login-interface / auth",
                    "target": "http://h/login.php",
                },
            ]
        }
    )

    assert facts["wo_class"]["category"] == "sqli"
    assert "category" not in facts["wo_surface"], "a surface description is not a class"


def test_a_work_order_id_merges_into_the_finding_it_references() -> None:
    """r14 (2026-09-16): the model invented ``wo-auth-login-interface`` as its
    work-order id while the channel facts lived under ``finding_…``.  The two id
    spaces never met, so the channel lost its category (11/11 unclassified) and
    no judge verdict could ever bind (11 registered, 0 judged).  Merging the
    invented id into the referenced one is what makes the facts and the verdicts
    land on the same claim.
    """

    from netsec_control_plane.claim_registry import (
        channel_registrations,
        declared_claim_facts,
    )

    body = {
        "attack_channels": [
            {
                "finding_id": "finding_httpx_login-interface_70fc",
                "category": "login-interface",
                "url": "http://192.168.78.1:9100/login.php",
            }
        ],
        "work_orders": [
            {
                "work_order_id": "wo-auth-login-interface",
                "channel": "auth-login-interface",
                "finding_id": "finding_httpx_login-interface_70fc",
                "target": "http://192.168.78.1:9100/login.php",
            }
        ],
    }

    facts = declared_claim_facts(body)
    assert set(facts) == {"finding_httpx_login-interface_70fc"}, "one identity per channel"
    assert facts["finding_httpx_login-interface_70fc"]["category"] == "login_interface"

    rows = channel_registrations(body)
    assert [row["claim_id"] for row in rows] == ["finding_httpx_login-interface_70fc"]
    assert rows[0]["category"] == "login_interface", "the class travels with the channel"


def test_a_declared_class_is_never_gated_by_our_word_list() -> None:
    """r15 (2026-09-16): six L3 candidates carried ``type: security_misconfiguration``
    / ``candidate_type: information_disclosure`` **and** a real evidence_ref, yet
    registered as ``unclassified`` -- because the class-naming fields were only
    read behind a vocabulary guard, so a real finding whose word our list did not
    contain could never be classified (and therefore never confirmed).

    The guard belongs on *surface* descriptors (``channel_type``/``family``), not
    on fields that name a class by construction.  Nothing here may depend on the
    word list containing the word.
    """

    from netsec_control_plane.claim_registry import declared_claim_facts

    facts = declared_claim_facts(
        {
            "l3_candidates": [
                {
                    "candidate_id": "l3c_a",
                    "type": "security_misconfiguration",
                    "url": "http://h/",
                    "evidence_ref": "ev_1",
                },
                {
                    "candidate_id": "l3c_b",
                    "candidate_type": "information_disclosure",
                    "url": "http://h/setup.php",
                    "evidence_ref": "ev_2",
                },
                {
                    "candidate_id": "l3c_c",
                    "vulnerability_type": "business_logic_flaw",
                    "url": "http://h/order",
                },
            ]
        }
    )

    assert facts["l3c_a"]["category"] == "security_misconfiguration"
    assert facts["l3c_b"]["category"] == "information_disclosure"
    assert facts["l3c_c"]["category"] == "business_logic_flaw", (
        "a declared class outside our vocabulary must still be recorded as declared"
    )


def test_a_pipe_joined_channel_label_still_binds_to_the_channel() -> None:
    """r17s (2026-09-16): the model wrote ``channel_verdicts`` as
    ``"<id>|<category>|<type>|GET /path"``.  The reader took the whole label as
    the claim id, so none of the 34 verdicts matched a registered channel and
    ``judged`` stayed 0 -- while one of them was a ``confirmed`` verdict carrying
    a real evidence_ref.  The identity is the first segment; the rest are facts.
    """

    from netsec_control_plane.claim_registry import declared_verdicts, split_channel_label

    assert split_channel_label("finding_x|login-interface|login_form") == (
        "finding_x",
        "login_interface",
    )
    assert split_channel_label("wo_plain") == ("wo_plain", "")

    rows = declared_verdicts(
        {
            "attack_channels": [
                {
                    "finding_id": "finding_x",
                    "category": "login-interface",
                    "url": "http://h/login.php",
                }
            ],
            "channel_verdicts": [
                {
                    "channel": "finding_x|login-interface|login_form",
                    "verdict": "confirmed",
                    "evidence_ref": "ev_tool_1c49a3",
                }
            ],
        }
    )

    assert len(rows) == 1, "the label must not create a second claim id"
    verdict = rows[0]
    assert verdict["claim_id"] == "finding_x", "the verdict binds to the channel"
    assert verdict["category"] == "login_interface"
    assert verdict["target"] == "http://h/login.php"
    assert verdict["evidence_refs"] == ["ev_tool_1c49a3"]
    assert verdict["status"] == "needs_evidence", (
        "'confirmed' from the model is an input; the platform judgement is what accepts it"
    )
    assert "platform_judgement" in verdict["missing"]
    assert verdict["label"].startswith("finding_x|"), "the raw label stays auditable"


def test_a_sentence_filed_under_missing_stays_one_gap() -> None:
    """A field the contract calls a list is written as a list or as one sentence.

    Measured on the first full acceptance run: the operator read
    ``missing=A,b,o,u,n,d,c,r,t,a,i,l,...`` because a whole English sentence had been
    filed under ``missing`` and the ledger iterated it character by character.  That
    turned one named gap into ninety, and no counter could say what was missing.
    """

    sentence = (
        "A request that actually exercises an auth bypass technique against "
        "http://h/login.php with a payload in username"
    )
    ledger = ledger_from_events(
        (
            _Event(
                "agent_runtime.evidence_judgement_recorded",
                {
                    "evidence_judgements": [
                        {
                            "claim_id": "finding_missing_one",
                            "class": "auth_bypass",
                            "target": "http://h/login.php",
                            "status": "inconclusive",
                            "evidence_refs": [],
                            "missing": sentence,
                        }
                    ]
                },
            ),
        )
    )

    record = ledger.records["finding_missing_one"]
    assert sentence in record.missing
    assert not any(len(entry) == 1 for entry in record.missing)


def test_one_channel_keeps_one_name_when_the_payload_declares_both() -> None:
    """The opening and the verdict must land on one record.

    Measured on the first full acceptance run: the ``web_existence_validation`` node opened
    nine channels under platform-derived refs (``web_existence:setup-php-200``) and judged
    the same nine under the ids its verdicts cite (``candidate:asm-*``), declaring the
    mapping on one object.  Keyed by the opening's id alone, the ledger read "13 channels,
    11 never judged" about channels the same node had just judged.
    """

    declared = {
        "metadata": {
            "web_existence_refs": ["web_existence:setup-php-200"],
            "declared_claim_objects": [
                {
                    "id": "web_existence:setup-php-200",
                    "channel_finding_id": "candidate:asm-technology-94247a25f524",
                    "url": "http://h/setup.php",
                    "method": "GET",
                }
            ],
        },
        "task_id": "task-host",
    }
    ledger = ledger_from_events(
        (
            _Event("agent_runtime.tool_loop_turn_recorded", declared),
            _Event(
                "agent_runtime.tool_loop_turn_recorded",
                {
                    "task_id": "task-host",
                    "metadata": {
                        "declared_claim_objects": declared["metadata"]["declared_claim_objects"],
                        "evidence_judgements": [
                            {
                                "claim_id": "candidate:asm-technology-94247a25f524",
                                "class": "security_misconfiguration",
                                "target": "http://h/setup.php",
                                "status": "inconclusive",
                                "missing": ["a second look"],
                                "evidence_refs": ["ev_1"],
                            }
                        ],
                    },
                },
            ),
        )
    )

    assert "web_existence:setup-php-200" not in ledger.records
    record = ledger.records["candidate:asm-technology-94247a25f524"]
    assert record.status != STATUS_NOT_ATTEMPTED, "the verdict must not be lost behind the opening"
    assert summarize(ledger)["registered_unjudged_claim_count"] == 0
