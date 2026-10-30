"""r20: the Host judge had no output contract, so it could complete without a verdict.

The ``evidence_judgements`` requirement lived on the Stage-1 ``evidence_judge``
worker variant.  The Host judge runs on the persistent Run Agent
(``worker_kind=host_pentest``), so that contract never applied: in r20 the judge
reported "reviewed 13 Host proof ref(s)", the payload carried neither
``evidence_judgements`` nor ``channel_verdicts``, the turn counted as completed,
and the run closed with ``judged=0/35`` / ``accepted=0``.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.runner_helpers import (  # noqa: E402
    _l3_coverage_problems,
    _normalize_evidence_judgement_schema,
    _node_output_contract,
)


def _contract(node_id: str, worker_kind: str = "host_pentest") -> dict:
    return _node_output_contract(
        envelope={"agent_role": "host_pentest", "node_id": node_id},
        task={"task_id": "t1", "worker_kind": worker_kind, "metadata": {"host_stage_node": node_id}},
    )


def test_the_host_judge_node_requires_judgements() -> None:
    contract = _contract("host_evidence_judge")
    assert "evidence_judgements" in tuple(contract.get("node_required_refs") or ())
    shapes = contract["accepted_shapes"]
    assert "evidence_judgements" in shapes
    # The vocabulary the ledger reads must be the vocabulary the contract shows.
    row = shapes["evidence_judgements"][0]
    assert {"channel_id", "class", "status", "evidence"} <= set(row)
    # ``channel_verdicts`` stays an accepted alternative spelling.
    assert "channel_verdicts" in shapes


def test_judgement_aliases_close_l3_channels_without_inventing_verdicts() -> None:
    rows = _normalize_evidence_judgement_schema(
        (
            {
                "channel": "sqli",
                "verdict": "not_confirmed",
                "evidence_ref_ids": [],
                "note": "no injection oracle was recorded",
            },
            {
                "channel": "auth",
                "verdict": "confirmed",
                "evidence_ref_ids": ["ev_1"],
                "note": "session was established",
            },
        )
    )
    assert rows[0]["channel_id"] == "sqli"
    assert rows[0]["status"] == "not_confirmed"
    assert rows[0]["reason"] == "no injection oracle was recorded"
    assert rows[1]["channel_id"] == "auth"
    assert rows[1]["status"] == "confirmed"
    assert rows[1]["evidence_ref"] == "ev_1"

    envelope = {
        "node_id": "l3_safe_validation",
        "context_refs": {
            "attack_channels": [
                {
                    "channel_id": "sqli",
                    "category": "sqli",
                    "url": "http://target.test/search",
                    "method": "GET",
                    "param": "id",
                }
            ]
        },
    }
    assert _l3_coverage_problems(envelope, {"evidence_judgements": list(rows)}, {}, []) == []


def test_other_host_nodes_do_not_gain_the_judge_requirement() -> None:
    """Non-vacuity: the requirement is scoped to the judge node."""

    for node_id in ("web_existence_validation", "l4_control_validation"):
        contract = _contract(node_id)
        assert "evidence_judgements" not in tuple(contract.get("node_required_refs") or ())


def test_the_judge_is_told_to_open_what_it_cites() -> None:
    """F10: the read gate must be visible before the judge writes a verdict.

    The platform downgrades a judgement that cites evidence the task never opened,
    so the contract has to say so -- otherwise the rule is a trap rather than a
    requirement.
    """

    def _flatten(value: object) -> str:
        if isinstance(value, dict):
            return " ".join(_flatten(item) for item in value.values())
        if isinstance(value, (list, tuple)):
            return " ".join(_flatten(item) for item in value)
        return str(value)

    text = _flatten(_contract("host_evidence_judge"))
    assert "resource_read" in text
    assert "never opened" in text and "needs_evidence" in text
    assert "opened in this task" in text


def test_the_judge_receives_one_row_per_pending_channel() -> None:
    queue = [
        {
            "channel_id": "obligation:web:input:http://target.test/search:id:get:query:sqli",
            "category": "sqli",
            "proof_lane_id": "web.sqli",
            "endpoint": "http://target.test/search",
            "parameter": "id",
            "method": "GET",
            "evidence_refs": ["ev_1"],
            "proof_ref": "l4_control:sqli",
        },
        {
            "channel_id": "obligation:web:endpoint:http://target.test/upload::post::upload",
            "category": "upload",
            "proof_lane_id": "web.file_upload",
            "endpoint": "http://target.test/upload",
            "parameter": "",
            "method": "POST",
            "evidence_refs": [],
            "proof_ref": "",
        },
    ]
    contract = _node_output_contract(
        envelope={
            "agent_role": "host_pentest",
            "node_id": "host_evidence_judge",
            "context_refs": {"extra_context": {"judgement_queue": queue}},
        },
        task={
            "task_id": "t-judge",
            "worker_kind": "host_pentest",
            "metadata": {"host_stage_node": "host_evidence_judge"},
        },
    )

    assert contract["judgement_queue"] == queue
    assert "judgement_queue" in contract["accepted_shapes"]
    boundary = str(contract.get("judgement_queue_boundary") or "")
    assert "For every judgement_queue row" in boundary
    assert "judgement_queue_channel_ids" in contract
    assert "judgement_id and claim are not channel identities" in boundary
    assert "Copy channel_id and proof_lane_id verbatim" in boundary
    assert "never accepted" in boundary
    assert "proof_lane_id" in str(contract.get("proof_lane_boundary") or "")
    assert contract["judgement_queue"][0]["proof_lane_id"] == "web.sqli"


def test_missing_judgement_queue_rows_are_a_contract_retry() -> None:
    from netsec_control_plane.runner_helpers import _normalize_final_agent_response

    queue = [
        {"channel_id": "channel-1", "category": "sqli"},
        {"channel_id": "channel-2", "category": "xss"},
    ]
    normalized = _normalize_final_agent_response(
        {
            "status": "completed",
            "summary": "judged one row",
            "next_action": "continue",
            "evidence_judgements": [
                {
                    "channel_id": "channel-1",
                    "class": "sqli",
                    "status": "needs_evidence",
                    "evidence": [],
                    "reason": "No target-bound evidence was opened.",
                }
            ],
            "judgement_counts": {
                "accepted": 0,
                "needs_evidence": 1,
                "rejected": 0,
                "downgraded": 0,
                "refuted": 0,
                "inconclusive": 0,
                "other": 0,
                "total": 1,
            },
        },
        message={"role": "assistant", "content": "judged"},
        envelope={
            "agent_role": "host_pentest",
            "node_id": "host_evidence_judge",
            "response_language": "en-US",
            "context_refs": {"extra_context": {"judgement_queue": queue}},
        },
        task={
            "task_id": "t-judge",
            "worker_kind": "host_pentest",
            "metadata": {"host_stage_node": "host_evidence_judge"},
        },
    )

    assert normalized["status"] == "deferred"
    assert normalized["blocker"] == "judge_judgement_queue_coverage_incomplete"
    assert normalized["failure_attribution"]["missing_judgement_channel_ids"] == ["channel-2"]
    assert "emit_one_judgement_for_every_queue_row" in normalized["repair_actions"]


def test_both_judge_variants_receive_the_acceptance_policy() -> None:
    for contract in (
        _contract("host_evidence_judge"),
        _contract("evidence_judge", worker_kind="evidence_judge"),
    ):
        policy = str(contract.get("acceptance_policy") or "")
        assert "Tool Runtime EvidenceReference" in policy
        assert "observation-level acceptance" in policy
        assert "Do not write needs_evidence merely" in policy


def test_both_judge_variants_require_structured_judgement_counts() -> None:
    for contract in (
        _contract("host_evidence_judge"),
        _contract("evidence_judge", worker_kind="evidence_judge"),
    ):
        required = tuple(contract.get("node_required_refs") or ())
        assert "evidence_judgements" in required
        assert "judgement_counts" in required
        counts = contract["accepted_shapes"]["judgement_counts"]
        assert {
            "accepted",
            "needs_evidence",
            "rejected",
            "downgraded",
            "refuted",
            "inconclusive",
            "other",
            "total",
        } <= set(counts)
        assert "same response" in str(contract.get("count_boundary") or "")


def test_l3_contract_requires_exact_input_evidence_ids() -> None:
    contract = _node_output_contract(
        envelope={
            "agent_role": "host_pentest",
            "node_id": "l3_safe_validation",
            "context_refs": {
                "extra_context": {
                    "input_evidence_records": [
                        {
                            "evidence_id": "ev_tool_084c27a4e1c42a4b4ff6d275",
                            "artifact_uri": "runtime/evidence/l3.json",
                            "artifact_hash": "sha256:abc",
                            "target_binding": {"url": "http://target.test/config/"},
                        }
                    ]
                }
            },
        },
        task={
            "task_id": "t-l3",
            "worker_kind": "host_pentest",
            "metadata": {
                "input_evidence_refs": ["ev_tool_084c27a4e1c42a4b4ff6d275"]
            },
        },
    )

    assert "l3_candidate_refs" in tuple(contract.get("node_required_refs") or ())
    assert "evidence_ref_ids" in tuple(contract.get("node_required_refs") or ())
    assert contract["input_evidence_refs"] == ["ev_tool_084c27a4e1c42a4b4ff6d275"]
    assert contract["input_evidence_records"][0]["evidence_id"] == "ev_tool_084c27a4e1c42a4b4ff6d275"
    assert contract["input_evidence_read_plan"] == [
        {
            "evidence_id": "ev_tool_084c27a4e1c42a4b4ff6d275",
            "artifact_uri": "runtime/evidence/l3.json",
            "artifact_hash": "",
        }
    ]
    assert "copy one exact channel_id from input_channel_ids" in json.dumps(
        contract["accepted_shapes"], ensure_ascii=False
    )
    policy = str(contract.get("evidence_binding_policy") or "")
    assert "Copy evidence ids verbatim" in policy
    assert "Do not abbreviate" in policy
    assert "ev:" in policy
    assert "Existing web_access observations may support" in policy
    assert "Evidence produced by a tool call in this task is already opened" in policy
    assert "resource_read only for prior/input evidence" in policy
    assert "Never read a login artifact to extract a cookie" in policy
    assert "Do not place an id in top-level evidence_ref_ids" in policy
    assert "self_review" in policy


def test_stage1_judge_count_mismatch_is_a_contract_retry_not_a_prose_guess() -> None:
    from netsec_control_plane.runner_helpers import _normalize_final_agent_response

    parsed = {
        "status": "completed",
        "summary": "Five observations were accepted.",
        "next_action": "continue",
        "evidence_judgements": [
            {
                "evidence_id": "ev_1",
                "level": "observation",
                "status": "accepted",
                "information_source": "observation",
                "reason": "The opened artifact supports the observation.",
                "self_review": {"counter_hypothesis": "wrong target", "ruled_out": True},
            }
        ],
    }
    normalized = _normalize_final_agent_response(
        parsed,
        message={"role": "assistant", "content": "judged"},
        envelope={"agent_role": "evidence_judge", "node_id": "evidence_judge", "response_language": "en-US"},
        task={"task_id": "t-judge", "worker_kind": "evidence_judge", "metadata": {"input_evidence_refs": ["ev_1"]}},
    )
    blockers = [str(item) for item in ((normalized.get("failure_attribution") or {}).get("blockers") or [])]
    assert "judgement_counts_missing" in blockers
    assert (normalized.get("failure_attribution") or {}).get("category") == "structured_output_invalid"
    assert normalized["metadata"]["judgement_counts_actual"]["accepted"] == 1
    assert "emit_judgement_counts_matching_rows" in (normalized.get("metadata") or {}).get("repair_actions", [])


def test_host_judge_count_mismatch_covers_both_judgement_dialects() -> None:
    from netsec_control_plane.runner_helpers import _normalize_final_agent_response

    parsed = {
        "status": "completed",
        "summary": "judged",
        "next_action": "continue",
        "channel_verdicts": [
            {
                "channel": "c-1",
                "verdict": "confirmed",
                "class": "sqli",
                "evidence": ["ev_1"],
                "evidence_shape": "differential",
                "note": "The response changed with the payload.",
            },
            {
                "channel": "c-2",
                "verdict": "unresolved",
                "class": "xss",
                "evidence": ["ev_2"],
                "note": "No execution evidence yet.",
            },
        ],
        "judgement_counts": {
            "accepted": 2,
            "needs_evidence": 0,
            "rejected": 0,
            "downgraded": 0,
            "refuted": 0,
            "inconclusive": 0,
            "other": 0,
            "total": 2,
        },
    }
    normalized = _normalize_final_agent_response(
        parsed,
        message={"role": "assistant", "content": "judged"},
        envelope={
            "agent_role": "host_pentest",
            "node_id": "host_evidence_judge",
            "response_language": "en-US",
        },
        task={
            "task_id": "t-host-judge",
            "worker_kind": "host_pentest",
            "metadata": {"host_stage_node": "host_evidence_judge"},
        },
    )
    blockers = [str(item) for item in ((normalized.get("failure_attribution") or {}).get("blockers") or [])]
    assert "judge_count_mismatch:accepted:2!=1" in blockers
    assert "judge_count_mismatch:inconclusive:0!=1" in blockers
    assert normalized["metadata"]["judgement_counts_actual"]["total"] == 2


def test_judge_count_retry_names_the_structured_field() -> None:
    from netsec_control_plane.agent_worker_runner import _contract_retry_plan

    class _Config:
        max_total_turns_per_task = 48

    normalized = {
        "status": "completed",
        "summary": "judged",
        "failure_attribution": {
            "category": "structured_output_invalid",
            "blockers": ["judge_count_mismatch:accepted:5!=3"],
        },
    }
    plan = _contract_retry_plan(
        normalized,
        {},
        envelope={"response_language": "en-US"},
        turn_index=1,
        config=_Config(),
    )
    assert plan is not None
    assert "judgement_counts" in plan["correction"]
    assert "accepted" in plan["correction"]
    assert "Do not change a verdict merely to make a prose summary agree" in plan["correction"]


def test_the_read_rule_is_not_shown_to_nodes_that_do_not_judge() -> None:
    import json

    assert "never opened" not in json.dumps(_contract("web_existence_validation"), default=str)


# --- F2: the judge is handed metadata, not twelve bare strings ----------------


def _judge_contract_with_records(node_id: str = "host_evidence_judge") -> dict:
    envelope = {
        "agent_role": "host_pentest",
        "node_id": node_id,
        "context_refs": {
            "extra_context": {
                "input_evidence_records": [
                    {
                        "evidence_id": "ev_tool_1",
                        "evidence_type": "http_response",
                        "artifact_uri": "artifacts/ev_tool_1.txt",
                        "content_hash": "sha256:aaa",
                        "target_binding": {"url": "http://h/a?id=1", "method": "GET"},
                        "observed_at": "2026-09-17T02:00:00Z",
                    },
                    {"evidence_id": "ev_tool_1", "evidence_type": "duplicate-row"},
                    {"evidence_id": "ev_tool_2", "status": "unresolved"},
                ]
            }
        },
    }
    return _node_output_contract(
        envelope=envelope,
        task={
            "task_id": "t1",
            "worker_kind": "host_pentest",
            "metadata": {"host_stage_node": node_id, "input_evidence_refs": ["ev_tool_1", "ev_tool_2"]},
        },
    )


def test_the_judge_sees_the_evidence_metadata_not_just_ids() -> None:
    contract = _judge_contract_with_records()
    records = contract.get("input_evidence_records")
    assert isinstance(records, list) and len(records) == 2
    first = records[0]
    assert first["evidence_id"] == "ev_tool_1"
    assert first["artifact_uri"] == "artifacts/ev_tool_1.txt"
    assert first["target_binding"] == {"url": "http://h/a?id=1", "method": "GET"}
    assert first["evidence_type"] == "http_response"
    assert first["observed_at"] == "2026-09-17T02:00:00Z"
    # The recorded hash is the platform's business (F3 replays it); showing it to
    # the judge only invites the model to echo a value it cannot check.
    assert "content_hash" not in first
    # A record the platform could not resolve stays visible as unresolved.
    assert records[1]["evidence_id"] == "ev_tool_2"
    assert records[1]["status"] == "unresolved"


def test_the_judge_is_told_to_echo_ids_verbatim() -> None:
    contract = _judge_contract_with_records()
    rule = str(contract.get("evidence_echo_rule") or "")
    assert "verbatim" in rule
    assert "evidence_id" in rule


def test_the_stage1_judge_variant_gets_the_same_inputs() -> None:
    envelope = {
        "agent_role": "evidence_judge",
        "node_id": "evidence_judge",
        "context_refs": {
            "extra_context": {
                "input_evidence_records": [{"evidence_id": "ev_tool_9", "artifact_uri": "a.txt"}]
            }
        },
    }
    contract = _node_output_contract(
        envelope=envelope,
        task={
            "task_id": "t2",
            "worker_kind": "evidence_judge",
            "metadata": {"input_evidence_refs": ["ev_tool_9"]},
        },
    )
    assert [row["evidence_id"] for row in contract["input_evidence_records"]] == ["ev_tool_9"]


def test_a_judge_without_records_still_gets_a_usable_contract() -> None:
    contract = _contract("host_evidence_judge")
    assert contract.get("input_evidence_records") == []
    assert "verbatim" in str(contract.get("evidence_echo_rule") or "")


def test_non_judge_nodes_do_not_carry_the_judge_inputs() -> None:
    contract = _contract("web_existence_validation")
    assert "input_evidence_records" not in contract
    assert "evidence_echo_rule" not in contract


def test_the_judge_inputs_reach_the_prompt_the_model_sees() -> None:
    """Wiring is not delivery: the contract has to land in the assembled prompt."""

    import json

    from netsec_control_plane.runner_helpers import _initial_messages_parts

    envelope = {
        "schema_version": "netsec.agent_node_execution_envelope/1",
        "objective": "Judge the handed-off channels.",
        "system_prompt": "You are the host pentest worker.",
        "risk_mode": "manual_review",
        "response_language": "en-US",
        "target": {"value": "http://192.168.78.1:9100/login.php"},
        "task_prompt": "host evidence judge task prompt",
        "node_id": "host_evidence_judge",
        "context_refs": {
            "extra_context": {
                "input_evidence_records": [
                    {
                        "evidence_id": "ev_tool_1",
                        "artifact_uri": "artifacts/ev_tool_1.txt",
                        "target_binding": {"url": "http://h/a?id=1"},
                    }
                ]
            }
        },
    }
    task = {
        "task_id": "task-judge",
        "agent_role": "host_pentest",
        "worker_kind": "host_pentest",
        "phase": "host_evidence_judge",
        "metadata": {"host_stage_node": "host_evidence_judge", "input_evidence_refs": ["ev_tool_1"]},
    }
    messages, dynamic = _initial_messages_parts(envelope=envelope, task=task)
    rendered = json.dumps([*messages, *dynamic], ensure_ascii=False)
    assert "artifacts/ev_tool_1.txt" in rendered
    assert "verbatim" in rendered


def test_the_judge_is_asked_for_the_shape_and_the_sensitivity_basis() -> None:
    """F91: the platform applies a class standard to the shape it is told.

    The ledger downgrades an accepted verdict that names no shape (and an
    exposure/access verdict that gives no sensitivity basis), so the ask has to
    reach the model -- otherwise the rule is a trap, and "the first run loses
    confirmations because the model did not know" becomes "the platform never
    asked".  Wiring is not delivery: this asserts the assembled prompt.
    """

    import json

    from netsec_control_plane.runner_helpers import _initial_messages_parts

    envelope = {
        "schema_version": "netsec.agent_node_execution_envelope/1",
        "objective": "Judge the handed-off channels.",
        "system_prompt": "You are the host pentest worker.",
        "risk_mode": "manual_review",
        "response_language": "zh-CN",
        "target": {"value": "http://192.168.78.1:9100/login.php"},
        "task_prompt": "host evidence judge task prompt",
        "node_id": "host_evidence_judge",
        "context_refs": {"extra_context": {}},
    }
    task = {
        "task_id": "task-judge",
        "agent_role": "host_pentest",
        "worker_kind": "host_pentest",
        "phase": "host_evidence_judge",
        "metadata": {"host_stage_node": "host_evidence_judge"},
    }
    messages, dynamic = _initial_messages_parts(envelope=envelope, task=task)
    rendered = json.dumps([*messages, *dynamic], ensure_ascii=False)

    assert "evidence_shape" in rendered, "the judge must be asked which shape carries its verdict"
    assert "readback" in rendered and "differential" in rendered, (
        "the shape vocabulary must be shown, so the answer uses the platform's words"
    )
    assert "sensitivity_basis" in rendered, (
        "an exposure/access verdict needs the model's reason and must be asked for it"
    )


def test_the_applicability_ask_never_defers_a_turn() -> None:
    """r20: the ask hit every host node and failed 60 contract retries without producing a record.
    r25 (2026-09-20): narrowing it to the category deciders was not enough -- the
    decider itself answered its own contract and was deferred nine times for the
    missing field, each retry a model call that could not gather anything.

    The ask stays in the prompt (it is a real reading of what nobody judged) and never
    appears in the blockers: "no applicability records" is counted, not enforced.
    """

    from netsec_control_plane.runner_helpers import _normalize_final_agent_response

    guidance = {
        "request": "judge every unit",
        "unreviewed_units": [{"endpoint": "http://h/a", "method": "GET", "location": "query", "name": "id"}],
    }

    def _run(worker_kind: str, node_id: str) -> dict:
        envelope = {
            "agent_role": worker_kind,
            "node_id": node_id,
            "response_language": "en-US",
            "system_prompt": "worker",
            "context_refs": {},
        }
        task = {
            "task_id": "t-app",
            "worker_kind": worker_kind,
            "metadata": {"stage_guidance": {"workbench": {"coverage_gaps": guidance}}},
        }
        return _normalize_final_agent_response(
            {
                "status": "completed",
                "summary": "no applicability records this turn",
                "next_action": "continue",
            },
            message={"role": "assistant", "content": "done"},
            envelope=envelope,
            task=task,
        )

    decider = _run("web_surface", "web_surface_assessment")
    blockers = (decider.get("failure_attribution") or {}).get("blockers") or []
    assert decider["status"] == "completed"
    assert "applicability_records_missing" not in blockers
    # The gap is counted by the coverage reading, not by a per-turn copy of it.
    assert "applicability_gap" not in decider["metadata"]

    proof_loop = _run("host_pentest", "l4_control_validation")
    blockers = (proof_loop.get("failure_attribution") or {}).get("blockers") or []
    assert "applicability_records_missing" not in blockers
    # It still defers for its *own* contract (the L4 proof refs it owes), which
    # is the point: the applicability ask must not be what blocks it.
    assert "l4_control_refs_missing" in blockers


def test_a_judge_turn_without_any_judgement_is_deferred() -> None:
    """r20's judge turn completed with no verdict at all -- that is a contract failure."""

    from netsec_control_plane.runner_helpers import _normalize_final_agent_response

    envelope = {
        "agent_role": "host_pentest",
        "node_id": "host_evidence_judge",
        "node_phase": "host_evidence_judge",
        "response_language": "en-US",
        "system_prompt": "worker",
        "context_refs": {},
    }
    task = {"task_id": "t-judge", "worker_kind": "host_pentest", "metadata": {"host_stage_node": "host_evidence_judge"}}
    parsed = {
        "status": "completed",
        "summary": "Host Evidence Judge reviewed 13 Host proof ref(s), session_available=True.",
        "next_action": "continue",
    }
    normalized = _normalize_final_agent_response(
        parsed,
        message={"role": "assistant", "content": "reviewed"},
        envelope=envelope,
        task=task,
    )
    assert normalized["status"] == "deferred"
    assert "host_judge_emitted_no_judgement" in (normalized["failure_attribution"] or {}).get("blockers", [])
    assert "emit_judgement_per_channel" in (normalized.get("metadata") or {}).get("repair_actions", [])

    # ...and a turn that *does* judge stays completed.
    parsed["evidence_judgements"] = [
        {
            "channel_id": "candidate:x",
            "class": "sqli",
            "status": "needs_evidence",
            "evidence": ["ev_1"],
            "reason": "reflection not reproduced yet",
        }
    ]
    normalized = _normalize_final_agent_response(
        parsed,
        message={"role": "assistant", "content": "judged"},
        envelope=envelope,
        task=task,
    )
    assert normalized["status"] in {"completed", "deferred"}
    assert "host_judge_emitted_no_judgement" not in (
        (normalized.get("failure_attribution") or {}).get("blockers") or []
    )


def test_a_judgement_row_without_a_class_is_re_asked_once() -> None:
    """F2: a row that names its evidence but not its class is recoverable.

    r21's judge accepted channels while leaving the class empty, and the row was
    only *not promoted* -- silently.  The class is a required field of the shape,
    so the honest handling is one bounded re-ask (the existing contract-retry
    lane) that names the offending rows, while the status stays ``completed``:
    a deferred judge node is what leaves a run parked with nobody driving it.
    """

    from netsec_control_plane.runner_helpers import _normalize_final_agent_response

    envelope = {
        "agent_role": "host_pentest",
        "node_id": "host_evidence_judge",
        "node_phase": "host_evidence_judge",
        "response_language": "en-US",
        "system_prompt": "worker",
        "context_refs": {},
    }
    task = {
        "task_id": "t-judge",
        "worker_kind": "host_pentest",
        "metadata": {"host_stage_node": "host_evidence_judge", "input_evidence_refs": ["ev_1"]},
    }
    parsed = {
        "status": "completed",
        "summary": "judged",
        "next_action": "continue",
        "evidence_judgements": [
            {"channel_id": "c-1", "status": "accepted", "evidence": ["ev_1"], "reason": "read back"}
        ],
    }
    normalized = _normalize_final_agent_response(
        parsed,
        message={"role": "assistant", "content": "judged"},
        envelope=envelope,
        task=task,
    )
    blockers = (normalized.get("failure_attribution") or {}).get("blockers") or []
    assert "judge_row_without_class:c-1" in blockers, blockers
    assert (normalized.get("failure_attribution") or {}).get("category") == "structured_output_invalid"
    assert normalized["status"] == "completed", "a recoverable shape gap must not park the node"

    # A row that does declare its class is left alone.
    parsed["evidence_judgements"][0]["class"] = "sqli"
    clean = _normalize_final_agent_response(
        parsed,
        message={"role": "assistant", "content": "judged"},
        envelope=envelope,
        task=task,
    )
    assert not any(
        str(item).startswith("judge_row_without_class:")
        for item in ((clean.get("failure_attribution") or {}).get("blockers") or [])
    )


def test_a_confirmed_row_without_a_shape_is_re_asked_inside_the_same_run() -> None:
    """F91 + the user's principle: one run on one target has to produce a result.

    The class standard is applied to the *shape* a verdict declares, and the
    ledger records a confirmation without one as ``needs_evidence``.  The first
    version of that fix only spoke on the ledger side, so the gap would have
    surfaced *after* the run (report/next run).  That is the shape the user
    rejected: a mature agent closes this inside the run it is already in.  The
    judge node's contract lane therefore names the offending rows and re-asks
    through the existing bounded retry lane -- status stays ``completed`` (a
    deferred judge node is what parks a run with nobody driving it).
    """

    from netsec_control_plane.runner_helpers import _normalize_final_agent_response

    envelope = {
        "agent_role": "host_pentest",
        "node_id": "host_evidence_judge",
        "node_phase": "host_evidence_judge",
        "response_language": "en-US",
        "system_prompt": "worker",
        "context_refs": {},
    }
    task = {
        "task_id": "t-judge",
        "worker_kind": "host_pentest",
        "metadata": {"host_stage_node": "host_evidence_judge", "input_evidence_refs": ["ev_1"]},
    }
    parsed = {
        "status": "completed",
        "summary": "judged",
        "next_action": "continue",
        "evidence_judgements": [
            {"channel_id": "c-1", "class": "sqli", "status": "accepted", "evidence": ["ev_1"], "reason": "read back"}
        ],
    }
    normalized = _normalize_final_agent_response(
        parsed,
        message={"role": "assistant", "content": "judged"},
        envelope=envelope,
        task=task,
    )
    blockers = (normalized.get("failure_attribution") or {}).get("blockers") or []
    assert "judge_row_without_shape:c-1" in blockers, blockers
    assert "name_the_evidence_shape_of_every_accepted_row" in (
        (normalized.get("metadata") or {}).get("repair_actions") or []
    )
    assert normalized["status"] == "completed", "a recoverable shape gap must not park the node"

    # A verdict that declares its shape is left alone...
    parsed["evidence_judgements"][0]["evidence_shape"] = "readback"
    clean = _normalize_final_agent_response(
        parsed,
        message={"role": "assistant", "content": "judged"},
        envelope=envelope,
        task=task,
    )
    assert not any(
        str(item).startswith("judge_row_without_shape:")
        for item in ((clean.get("failure_attribution") or {}).get("blockers") or [])
    )

    # ...and neither is a row that does *not* claim acceptance (needs_evidence
    # rows are supposed to be honest about what is missing, not shape-complete).
    parsed["evidence_judgements"][0].pop("evidence_shape")
    parsed["evidence_judgements"][0]["status"] = "needs_evidence"
    parsed["evidence_judgements"][0]["missing"] = ["readback not obtained"]
    unclaimed = _normalize_final_agent_response(
        parsed,
        message={"role": "assistant", "content": "judged"},
        envelope=envelope,
        task=task,
    )
    assert not any(
        str(item).startswith("judge_row_without_shape:")
        for item in ((unclaimed.get("failure_attribution") or {}).get("blockers") or [])
    )


def test_the_shape_gap_retry_names_the_rows_and_allows_tools() -> None:
    """The re-ask has to be answerable: it names the shapes and can open artifacts."""

    from netsec_control_plane.agent_worker_runner import _contract_retry_plan

    class _Config:
        max_total_turns_per_task = 48

    normalized = {
        "status": "completed",
        "summary": "judged",
        "failure_attribution": {
            "category": "structured_output_invalid",
            "blockers": ["judge_row_without_shape:c-1"],
        },
    }
    plan = _contract_retry_plan(
        normalized,
        {},
        envelope={"response_language": "en-US"},
        turn_index=1,
        config=_Config(),
    )
    assert plan is not None
    assert "c-1" in plan["correction"]
    assert "evidence_shape" in plan["correction"]
    assert "readback" in plan["correction"]
    assert plan["repair_only"] is False, (
        "choosing the shape can require re-opening the artifact, so tools stay available"
    )


def test_the_class_gap_retry_names_the_rows() -> None:
    from netsec_control_plane.agent_worker_runner import _contract_retry_plan

    class _Config:
        max_total_turns_per_task = 48

    normalized = {
        "status": "completed",
        "summary": "judged",
        "failure_attribution": {
            "category": "structured_output_invalid",
            "blockers": ["judge_row_without_class:c-1"],
        },
    }
    plan = _contract_retry_plan(
        normalized,
        {},
        envelope={"response_language": "en-US"},
        turn_index=1,
        config=_Config(),
    )
    assert plan is not None
    assert "c-1" in plan["correction"]
    assert "without a class" in plan["correction"]
    assert "vulnerability_class" in plan["correction"]


def _judged_row(**row: object) -> dict:
    base = {
        "channel_id": "c-1",
        "class": "sqli",
        "status": "accepted",
        "evidence": ["ev_1"],
        "evidence_shape": "differential",
        "reason": "the parameter changed the query result",
        "cwe": "CWE-89",
        "severity": "high",
        "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "description": "The id parameter returns rows the caller should not see.",
    }
    base.update(row)
    return base


def _normalize_row(row: dict) -> dict:
    from netsec_control_plane.runner_helpers import _normalize_final_agent_response

    return _normalize_final_agent_response(
        {
            "status": "completed",
            "summary": "judged",
            "next_action": "continue",
            "evidence_judgements": [row],
            "judgement_counts": {
                "accepted": 1,
                "needs_evidence": 0,
                "rejected": 0,
                "downgraded": 0,
                "refuted": 0,
                "inconclusive": 0,
                "other": 0,
                "total": 1,
            },
        },
        message={"role": "assistant", "content": "judged"},
        envelope={
            "agent_role": "host_pentest",
            "node_id": "host_evidence_judge",
            "node_phase": "host_evidence_judge",
            "response_language": "en-US",
            "system_prompt": "worker",
            "context_refs": {},
        },
        task={
            "task_id": "t-judge",
            "worker_kind": "host_pentest",
            "metadata": {"host_stage_node": "host_evidence_judge", "input_evidence_refs": ["ev_1"]},
        },
    )


def _blockers_of(normalized: dict) -> list[str]:
    return [str(item) for item in ((normalized.get("failure_attribution") or {}).get("blockers") or [])]


def test_an_accepted_row_must_carry_the_fields_only_the_model_can_write() -> None:
    """I6.1 (user, 2026-09-18): the report's CWE / severity / description are written by
    the model in the run that found the finding -- not patched by the report side later.

    Measured before this change: those three had no contract lane at all, so a row could
    reach the report with no CWE (printed as "unknown"), no severity basis and no
    description, and the platform filled the hole itself.
    """

    assert _blockers_of(_normalize_row(_judged_row())) == []

    no_cwe = _normalize_row(_judged_row(cwe=""))
    assert "judge_row_without_cwe:c-1" in _blockers_of(no_cwe)
    assert "name_the_cwe_of_every_accepted_row" in (
        (no_cwe.get("metadata") or {}).get("repair_actions") or []
    )

    labelled_only = _normalize_row(_judged_row(severity="high", cvss="", impact=""))
    assert "judge_row_without_severity:c-1" in _blockers_of(labelled_only), (
        "a severity without a basis is a label, not a judgement"
    )

    complete = _normalize_row(
        _judged_row(
            cwe="CWE-89",
            severity="high",
            cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            description="The id parameter returns rows the caller should not see.",
        )
    )
    assert _blockers_of(complete) == []
    assert "describe_every_accepted_row" not in (
        (complete.get("metadata") or {}).get("repair_actions") or []
    )


def test_the_content_field_retry_is_a_worked_example_not_a_platform_answer() -> None:
    """The retry hands the model the shape of an answer (few-shot), never the content."""

    from netsec_control_plane.agent_worker_runner import (  # noqa: PLC0415
        _judge_content_field_hints,
    )

    hints = _judge_content_field_hints(
        [
            "judge_row_without_cwe:c-1",
            "judge_row_without_severity:c-1",
            "judge_row_without_description:c-1",
        ]
    )

    assert "CWE-89" in hints and "CWE-78" in hints
    assert "severity_basis" in hints and "what an attacker gains" in hints
    assert "what was observed on this target" in hints
    # It names the rows and asks the model to write; it never supplies the finding text.
    assert "c-1" in hints
    assert _judge_content_field_hints([]) == ""


def test_accepted_observations_do_not_need_finding_report_fields() -> None:
    """Surface facts and vulnerability findings use different report contracts.

    A login page or technology banner is an observation. It still needs an evidence
    shape and a reason, but it has no CWE, severity, or finding description until a
    vulnerability is actually claimed. Requiring those fields made the judge retry
    inventory rows until it emitted no useful verdict at all.
    """

    observation = _normalize_row(
        _judged_row(
            channel_id="login-page",
            **{
                "class": "login_form",
                "claim_kind": "observation",
                "cwe": "",
                "severity": "",
                "cvss": "",
                "description": "",
                "reason": "The approved target returned the login form at /login.php.",
            },
        )
    )
    observation_blockers = _blockers_of(observation)
    assert not any(
        blocker.startswith(
            (
                "judge_row_without_cwe:",
                "judge_row_without_severity:",
                "judge_row_without_description:",
                "judge_row_unknown_class:",
            )
        )
        for blocker in observation_blockers
    )

    finding = _normalize_row(
        _judged_row(
            channel_id="sqli",
            cwe="",
            severity="",
            cvss="",
            description="",
        )
    )
    finding_blockers = _blockers_of(finding)
    assert "judge_row_without_cwe:sqli" in finding_blockers
    assert "judge_row_without_severity:sqli" in finding_blockers
    assert "judge_row_without_description:sqli" in finding_blockers


def test_a_class_the_table_cannot_place_is_asked_back_with_our_names() -> None:
    """F110's second half: a misspelling must not buy the looser unknown-class path.

    ``sqli_blind`` / ``cross_site_scripting`` kept their token (good: the model's word is
    not rewritten) but were *not* placed in the table, so they took the unknown-class
    meta-rule and skipped that class's evidence floor.  The row is now asked back once,
    with the platform's class names offered as few-shot; a genuinely new class comes back
    unchanged and stays legal as long as it states a recognised evidence shape.
    """

    misspelled = _normalize_row(_judged_row(**{"class": "cross_site_scripting"}))
    assert "judge_row_unknown_class:c-1" in _blockers_of(misspelled)
    assert "restate_the_class_of_every_accepted_row_or_say_it_is_new" in (
        (misspelled.get("metadata") or {}).get("repair_actions") or []
    )

    known = _normalize_row(_judged_row())
    assert not any(
        str(item).startswith("judge_row_unknown_class:") for item in _blockers_of(known)
    )

    # A genuinely new class is asked to confirm itself, and the hint shows the vocabulary
    # plus the rule that keeps it allowed.
    brand_new = _normalize_row(_judged_row(**{"class": "snmp_weak_community"}))
    assert "judge_row_unknown_class:c-1" in _blockers_of(brand_new)
    from netsec_control_plane.agent_worker_runner import _judge_content_field_hints  # noqa: PLC0415

    hints = _judge_content_field_hints(["judge_row_unknown_class:c-1"])
    assert "cross_site_scripting" not in hints and "command_injection" in hints
    assert "genuinely new" in hints and "other:<your mechanism>" in hints
