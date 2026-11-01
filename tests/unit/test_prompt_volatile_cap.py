"""Volatile per-claim block cap (design review 04 §4.2).

The block is rebuilt on every claim, so its volume is a permanent cache tax;
the cap must bound it **without** touching the keys the node contract needs.
"""

from __future__ import annotations

from netsec_control_plane.runner_helpers import (
    _DYNAMIC_KEY_MAX_CHARS,
    _VOLATILE_NON_CONTRACT_BUDGET_CHARS,
    _dynamic_block_size,
    _initial_messages,
    _initial_messages_parts_with_trim,
    _node_output_contract,
    _split_contract_inputs,
    trim_oversized_dynamic_block,
)


def _guidance_text(messages: list[dict[str, object]]) -> str:
    return "\n".join(str(message.get("content") or "") for message in messages)


def test_the_cache_prefix_is_byte_invariant_across_nodes_and_guidance() -> None:
    """The prefix (system + stable policy + scope) must not change when the run
    advances a node or the guidance changes.

    r17s named the failure that made every downstream cache reading look "almost
    there": the system message differed only in ``phase=host_pentest_running``
    while its length stayed identical, so the provider re-billed the whole prompt
    on each node advance.  One leaking field is enough -- this test compares the
    bytes instead of trusting a list of "supposedly stable" keys, so the next
    leaking field fails here rather than in a run's cache reading.
    """

    def parts(node: str, phase: str, guidance: dict | None, extra: dict | None = None):
        envelope = {
            "system_prompt": "You are NetSec Agent role=web_asset_intelligence.",
            "task_prompt": "",
            "response_contract": {},
            "node_id": node,
            "node_phase": phase,
            "objective": "assess the approved target",
            "context_refs": {"skill_refs": ["wstg-info-01"], **(extra or {})},
        }
        task = {
            "worker_kind": "web_surface",
            "task_id": "task.web.surface.eng-invariance",
            "agent_role": "web_asset_intelligence",
            "metadata": {"host_stage_guidance": guidance} if guidance else {},
        }
        return _initial_messages(envelope=envelope, task=task)

    first = parts("web_existence_validation", "web_surface_assessment", None)
    second = parts(
        "l3_safe_validation",
        "host_pentest_running",
        {"feedback": "different guidance text", "workbench": {"channels": [{"channel_id": "wo-x"}]}},
        # The per-claim inputs most likely to leak into a "stable" segment.
        {
            "tool_intents": [{"tool_id": "curl_http_probe", "reason": "probe"}],
            "resource_read_plan": [{"uri": "netsec://current-context", "mode": "head"}],
            "channel_journal": [{"channel_id": "wo-x", "attempts": [{"status": "completed"}]}],
            "evidence_refs": ["ev_1"],
            "test_identities": [{"label": "admin"}],
        },
    )

    assert len(first) >= 3 and len(second) >= 3
    for index in range(3):
        assert first[index] == second[index], (
            f"prefix message {index} changed between nodes: "
            f"{str(first[index])[:200]} != {str(second[index])[:200]}"
        )


def test_stage1_stage_guidance_reaches_the_prompt() -> None:
    """r12s (2026-09-16): applicability judging was only ever asked in the Host
    stage, so a Stage-1 run reported "nobody judged any unit" (0/46) forever.
    Stage 1 now carries the same guidance as ``stage_guidance``; the reader must
    render it, otherwise the ask exists but the model never sees it.
    """

    gaps = {
        "untried_classes": [{"class": "sqli", "units": 3}],
        "unreviewed_unit_count": 3,
        "unreviewed_units": [{"endpoint": "http://h/item", "location": "query", "name": "id"}],
        "request": "请为每个输入单元给出 applicability_records。",
        # F4: the work order that turns the count into something actionable.
        "work_orders": [
            {
                "unit": {"endpoint": "http://h/item", "method": "GET", "location": "query", "name": "id"},
                "class": "sqli",
                "class_basis": "floor",
                "evidence_shape": "unspecified（由你给出并写明）",
                "sources": ["skill", "knowledge"],
                "why_untested": "该类有可承载的输入单元但没有任何 claim（未测）",
            }
        ],
        "evidence_shape": {
            "vocabulary": ["readback", "differential"],
            "questions": ["载荷是否真的进入了这次请求", "是否绑定到授权范围内的目标"],
        },
        "sources_available": ["skill", "knowledge", "online_search", "external_mcp"],
        "sources_used_in_this_run": ["knowledge"],
    }
    messages = _initial_messages(
        envelope={"system_prompt": "You are a worker.", "task_prompt": "", "response_contract": {}},
        task={
            "worker_kind": "web_surface",
            "task_id": "task.web.surface.eng-x",
            "metadata": {"stage_guidance": {"feedback": "", "workbench": {"coverage_gaps": gaps}}},
        },
    )

    text = _guidance_text(messages)
    assert "applicability_records" in text
    assert "覆盖缺口" in text
    # ...and the reading reaches the model as a work order, not as a class count.
    assert "覆盖作业单" in text
    assert "http://h/item" in text and "why_untested" in text
    assert "readback" in text and "可用来源" in text

    # The Host-stage key keeps working: same reader, same rendering.
    host_messages = _initial_messages(
        envelope={"system_prompt": "You are a worker.", "task_prompt": "", "response_contract": {}},
        task={
            "worker_kind": "host_pentest",
            "task_id": "host_stage.run.run_agent",
            "metadata": {"host_stage_guidance": {"feedback": "", "workbench": {"coverage_gaps": gaps}}},
        },
    )
    assert "applicability_records" in _guidance_text(host_messages)


def test_contract_keys_are_never_trimmed() -> None:
    dynamic = {
        "node": "n" * 20_000,
        "expected_outputs": ["x" * 20_000],
        "task_prompt": "t" * 20_000,
        # The name the assembler really emits (see the drift guard below).
        "node_output_contract": {"accepted_shapes": {"a": ["x" * 20_000]}},
    }
    trimmed, omitted = trim_oversized_dynamic_block(dynamic)
    assert trimmed == dynamic
    assert omitted == {}


def test_the_assembled_node_contract_is_never_stubbed() -> None:
    """2026-09-17: the protection list held two names nothing emits
    (``node_contract`` / ``output_contract``) while the emitted key
    (``node_output_contract``) was trimmable.  The Host judge contract is 10,883
    chars, so the model received ``{"_truncated_mapping": true, "keys": [...]}``
    -- the names of the contract keys and none of the shapes -- and the retry
    instruction pointed at ``accepted_shapes`` in a prompt that did not contain it.
    """

    import json

    from netsec_control_plane.runner_helpers import (
        _CONTRACT_CRITICAL_DYNAMIC_KEYS,
        _initial_messages_parts,
    )

    envelope = {
        "objective": "Judge the handed-off channels.",
        "system_prompt": "You are the host pentest worker.",
        "node_id": "host_evidence_judge",
        "target": {"value": "http://h/a"},
        "task_prompt": "judge task prompt",
    }
    task = {
        "task_id": "task-judge",
        "agent_role": "host_pentest",
        "worker_kind": "host_pentest",
        "phase": "host_evidence_judge",
        "metadata": {"host_stage_node": "host_evidence_judge", "input_evidence_refs": ["ev_tool_1"]},
    }
    _messages, dynamic = _initial_messages_parts(envelope=envelope, task=task)
    payloads = [json.loads(message["content"]) for message in dynamic]
    contract_keys = [
        key
        for payload in payloads
        for key, value in payload.items()
        if isinstance(value, dict) and "accepted_shapes" in value
    ]
    assert contract_keys, "the node contract must be in the prompt"
    for key in contract_keys:
        # Whatever the assembler names it, it must be immune to the trimmer.
        assert key in _CONTRACT_CRITICAL_DYNAMIC_KEYS, (
            f"{key} carries the node contract but is not protected from the volatile trim"
        )
    for payload in payloads:
        for key in contract_keys:
            assert "_truncated_mapping" not in payload[key]
            assert isinstance(payload[key]["accepted_shapes"], dict)


def test_oversized_list_is_summarised_with_a_marker() -> None:
    dynamic = {"channel_journal": [{"id": index, "note": "x" * 500} for index in range(40)]}
    trimmed, omitted = trim_oversized_dynamic_block(dynamic)
    rows = trimmed["channel_journal"]
    assert len(rows) == 7, "kept 6 rows plus the marker"
    assert rows[-1]["_omitted_items"] == 34
    assert "_how_to_read" in rows[-1]
    assert omitted["channel_journal"] > 0


def test_oversized_string_is_truncated_with_a_note() -> None:
    dynamic = {"task_hint": "y" * (_DYNAMIC_KEY_MAX_CHARS + 5_000)}
    trimmed, omitted = trim_oversized_dynamic_block(dynamic)
    assert "[truncated" in trimmed["task_hint"]
    assert omitted["task_hint"] > 4_000


def test_small_values_are_untouched() -> None:
    dynamic = {"node": "n", "channel_journal": [{"id": 1}]}
    trimmed, omitted = trim_oversized_dynamic_block(dynamic)
    assert trimmed == dynamic
    assert omitted == {}


def test_many_medium_keys_cannot_outgrow_the_total_budget() -> None:
    """The per-key cap is not a budget (30 keys x 3.5k = ~105k of uncacheable prompt)."""

    dynamic = {
        f"lane_{index}": [{"id": f"{index}-{row}", "note": "x" * 700} for row in range(5)]
        for index in range(30)
    }
    assert _dynamic_block_size(dynamic) > _VOLATILE_NON_CONTRACT_BUDGET_CHARS

    trimmed, omitted = trim_oversized_dynamic_block(dynamic)

    assert _dynamic_block_size(trimmed) <= _VOLATILE_NON_CONTRACT_BUDGET_CHARS
    assert omitted, "the trim must be reported so it is auditable"
    # Shape preserved: a stubbed list still ends with the pointer marker.
    stubbed = [value for value in trimmed.values() if isinstance(value, list)]
    assert any(
        isinstance(row, dict) and "_how_to_read" in row for value in stubbed for row in value
    )


def test_contract_keys_do_not_pay_for_the_budget_and_are_flagged(capsys) -> None:
    """Truncating the contract to win a cache hit trades a miss for a failed claim."""

    dynamic = {
        "output_contract": {"keys": ["x" * 12_000]},
        "task_prompt": "p" * 12_000,
        "lane_a": ["y" * 2_000 for _ in range(20)],
        "lane_b": ["z" * 2_000 for _ in range(20)],
    }
    trimmed, omitted = trim_oversized_dynamic_block(dynamic, task_label="task-1")

    # Contract keys survive untouched even though they alone blow the budget.
    assert trimmed["output_contract"] == dynamic["output_contract"]
    assert trimmed["task_prompt"] == dynamic["task_prompt"]
    # The non-contract part is bounded to what is left of the budget.
    assert "lane_a" in omitted and "lane_b" in omitted
    non_contract = {"lane_a": trimmed["lane_a"], "lane_b": trimmed["lane_b"]}
    assert _dynamic_block_size(non_contract) <= _VOLATILE_NON_CONTRACT_BUDGET_CHARS
    assert "contract keys alone exceed the volatile budget" in capsys.readouterr().out


def _judge_task_with_records() -> tuple[dict, dict]:
    """A judge task whose evidence records are as heavy as a real surface batch."""

    records = [
        {
            "evidence_id": (
                "evidence_web_surface_aa8afa004319496784021dce4ebb9721_"
                f"asset_url_14a7685ad64a9cf7091f_{tool}_a6b8b0d008b9"
            ),
            "tool_id": tool,
            "summary": "s" * 180,
            "target_binding": "http://10.0.0.1:8080/",
            "artifact_uri": (
                "artifacts/runs/aw-web_surface-596978b3e445cdc1/evidence/"
                f"000336.20260918T000223660117Z.{tool}.stdout.txt"
            ),
            "shape": "response_bound",
            "level": "observation",
        }
        for tool in (
            "httpx",
            "wafw00f",
            "cdncheck",
            "naabu",
            "nmap",
            "katana",
            "nuclei_safe",
            "nuclei",
            "httpx2",
            "curl",
            "dig",
            "whatweb",
        )
    ]
    envelope = {
        "response_language": "en-US",
        "node_id": "evidence_judge",
        "node_phase": "disposal",
        "input_evidence_records": records,
    }
    task = {
        "worker_kind": "evidence_judge",
        "task_id": "t1",
        "metadata": {"input_evidence_refs": [row["evidence_id"] for row in records]},
        "evidence_refs": [row["evidence_id"] for row in records],
    }
    return envelope, task


def test_a_tasks_inputs_are_not_part_of_its_output_contract() -> None:
    """F117 (2026-09-18): the exempt block, not the volatile one, was over budget.

    The controlled run logged ``contract keys alone exceed the volatile budget ...
    chars=21191 budget=20000 top: node_output_contract=16613``.  The contract was not
    bloated: the task's own evidence records were inside it.  An output contract
    describes the output, so the inputs are published beside it and the budget applies
    to them like any other volatile key.
    """

    envelope, task = _judge_task_with_records()
    contract = _node_output_contract(envelope=envelope, task=task)
    split, inputs = _split_contract_inputs(contract)

    # The split must move the task's evidence out of the exempt contract. The
    # judge contract has since been reduced further by removing work guidance.
    assert _dynamic_block_size(contract) > _dynamic_block_size(inputs)
    assert sorted(inputs) == ["input_evidence_records", "input_evidence_refs"]
    assert _dynamic_block_size(split) < _VOLATILE_NON_CONTRACT_BUDGET_CHARS
    assert _dynamic_block_size(inputs) > 4_000
    # The split is a move, not a rewrite: every other key is untouched.
    assert {key: value for key, value in contract.items() if key not in inputs} == split


def test_l3_input_plan_and_channel_ids_are_not_output_contract() -> None:
    contract = {
        "common_keys": ["status"],
        "input_evidence_read_plan": [{"evidence_id": "ev-1"}],
        "input_channel_ids": ["obligation:web:login"],
    }
    split, inputs = _split_contract_inputs(contract)

    assert sorted(inputs) == ["input_channel_ids", "input_evidence_read_plan"]
    assert split == {"common_keys": ["status"]}


def test_exact_l3_input_ids_survive_volatile_trimming() -> None:
    from netsec_control_plane.runner_helpers import trim_oversized_dynamic_block

    trimmed, omitted = trim_oversized_dynamic_block(
        {
            "input_channel_ids": ["obligation:web:login"],
            "input_evidence_read_plan": [{"evidence_id": "ev-1", "artifact_uri": "a"}],
            "large_guidance": "x" * 30_000,
        },
        budget_chars=2_000,
    )

    assert trimmed["input_channel_ids"] == ["obligation:web:login"]
    assert trimmed["input_evidence_read_plan"] == [
        {"evidence_id": "ev-1", "artifact_uri": "a"}
    ]
    assert "large_guidance" in omitted


def test_the_assembled_payload_publishes_inputs_beside_the_contract() -> None:
    """The model still sees the inputs -- under their own name, not the contract's."""

    from netsec_control_plane.runner_helpers import _initial_messages_user_payload

    envelope, task = _judge_task_with_records()
    payload = _initial_messages_user_payload(
        envelope,
        task,
        (),
        (),
        None,
        ("status", "summary"),
        "evidence_judge",
        False,
        False,
    )

    contract = payload["node_output_contract"]
    assert "input_evidence_records" not in contract
    assert "input_evidence_refs" not in contract
    # Same values the contract carried -- the split moves them, it does not rewrite
    # them, and the norm the platform applies to records is its own (unchanged).
    whole = _node_output_contract(envelope=envelope, task=task)
    assert payload["input_evidence_refs"] == whole["input_evidence_refs"]
    assert payload["input_evidence_records"] == whole["input_evidence_records"]
    assert task["metadata"]["input_evidence_refs"][0] in payload["input_evidence_refs"]


def test_guidance_is_not_part_of_the_output_contract() -> None:
    """C61 (2026-09-18): the contract described how to work as well as what to emit.

    ``tool_selection_hints`` was 5,376 characters of advice sitting inside the one block
    the trimmer may not touch, so the contract read as if forty per cent of it were the
    output and none of that advice could ever be summarised.  On a judge task with a real
    surface batch the contract is now 6,727 characters instead of 16,454.
    """

    from netsec_control_plane.runner_helpers import (
        TOOL_SELECTION_HINTS,
        _node_output_contract,
    )

    envelope, task = _judge_task_with_records()
    contract = _node_output_contract(envelope=envelope, task=task)

    assert "tool_selection_hints" not in contract
    for guidance_key in (
        "mode_change_request",
        "proposed_probe_specs",
        "retrieval_decision",
        "risk_mode_escalation_rule",
    ):
        assert guidance_key not in contract
    assert _dynamic_block_size(_split_contract_inputs(contract)[0]) < 8_000, (
        "the contract still carries guidance: 16,454 characters was the measured size "
        "before C61"
    )
    # The guidance itself is unchanged -- it moved, it was not deleted.
    assert TOOL_SELECTION_HINTS["batch_independent_probes"]
    assert len(TOOL_SELECTION_HINTS) == 9


def test_the_model_still_receives_the_guidance() -> None:
    from netsec_control_plane.runner_helpers import (
        TOOL_SELECTION_HINTS,
        _initial_messages_user_payload,
    )

    envelope, task = _judge_task_with_records()
    payload = _initial_messages_user_payload(
        envelope,
        task,
        (),
        (),
        None,
        ("status", "summary"),
        "evidence_judge",
        False,
        False,
    )

    assert payload["tool_selection_hints"] == TOOL_SELECTION_HINTS


def test_the_guidance_is_summarised_before_the_tasks_own_inputs() -> None:
    """Order matters: the advice about the work is not worth more than the work.

    The trimmer reduces the largest value first, and a task's inputs are usually larger
    than the advice about them -- so without a rank it would summarise *the inputs* to
    keep the advice, which is exactly backwards.
    """

    from netsec_control_plane.runner_helpers import (
        _DYNAMIC_KEY_MAX_CHARS,
        _TRIMMABLE_FIRST_KEYS,
    )

    assert "tool_selection_hints" in _TRIMMABLE_FIRST_KEYS

    dynamic = {
            # Both stay under the per-key cap, so what decides is the rank and
        # not the per-value pass -- which is the claim under test.
            "tool_selection_hints": {f"hint_{index}": "h" * 380 for index in range(5)},
            "input_evidence_records": [{"evidence_id": f"ev_{i}", "summary": "s" * 250} for i in range(8)],
    }
    inputs_chars = _dynamic_block_size(dynamic["input_evidence_records"])
    hints_chars = _dynamic_block_size(dynamic["tool_selection_hints"])
    assert hints_chars < _DYNAMIC_KEY_MAX_CHARS and inputs_chars < _DYNAMIC_KEY_MAX_CHARS
    assert hints_chars < inputs_chars, "size alone would summarise the inputs, not the hints"
    trimmed, omitted = trim_oversized_dynamic_block(
        dynamic, budget_chars=inputs_chars + 200, task_label="rank-test"
    )

    assert "tool_selection_hints" in omitted, "the guidance must be the first thing to go"
    assert trimmed["input_evidence_records"] == dynamic["input_evidence_records"], (
        "the task's own inputs must survive while the advice is summarised"
    )

def test_the_trim_reading_travels_with_the_claim() -> None:
    """The context budget has to be readable from the run, not only from a log line.

    Measured need: the acceptance reading could see a 148,659-character volatile block
    and nothing said which key it was or whether the trimmer had removed anything --
    the only record was ``[runner] trimmed per-claim block ...`` on the daemon's
    stdout.  The reading now comes back with the assembled prompt so the claim's own
    model-call event can carry it.
    """

    envelope = {
        "system_prompt": "You are NetSec Agent role=web_asset_intelligence.",
        "task_prompt": "",
        "response_contract": {},
        "node_id": "web_existence_validation",
        "objective": "assess the approved target",
        # The biggest *trimmable* key, whatever its name: the reading names what was
        # summarised and by how much, and which key that is depends on the sizes.
        "context_refs": {f"hint_{index}": "h" * 900 for index in range(9)},
    }
    task = {"worker_kind": "web_surface", "task_id": "task.web.surface.trim-reading"}

    stable, dynamic, trim = _initial_messages_parts_with_trim(envelope=envelope, task=task)

    assert stable and dynamic
    assert trim["budget_chars"] == _VOLATILE_NON_CONTRACT_BUDGET_CHARS
    assert trim["omitted_chars"], trim
    assert all(chars > 0 for chars in trim["omitted_chars"].values()), trim
    assert trim["dynamic_chars"] > 0


def test_the_per_unit_ask_reaches_the_prompt() -> None:
    """The guidance payload carried the units; the renderer dropped them.

    Two different gaps live in one block: "this class has no claim" (``untried_classes``) and
    "nobody has judged this unit" (``unreviewed_units``).  Only the second one is answered by
    an applicability record, and the renderer used to skip it entirely -- so a task that did
    carry the guidance still never showed the model a single unit.
    """

    from netsec_control_plane.coverage_guidance import coverage_gap_guidance

    class _Event:
        def __init__(self, payload: dict) -> None:
            self.event_type = "web_surface.assessed"
            self.payload = {"payload": payload}

    gaps = coverage_gap_guidance(
        [
            _Event(
                {
                    "input_points": [
                        {"endpoint": "http://h/a", "method": "GET", "location": "query", "name": "id"},
                        {"endpoint": "http://h/b", "method": "POST", "location": "body_form", "name": "q"},
                    ]
                }
            )
        ]
    )
    envelope = {
        "system_prompt": "You are NetSec Agent role=web_asset_intelligence.",
        "task_prompt": "",
        "response_contract": {},
        "node_id": "web_surface_assessment",
        "objective": "assess the approved target",
    }
    task = {
        "worker_kind": "web_surface",
        "task_id": "task.web.surface.per-unit-ask",
        "metadata": {"stage_guidance": {"feedback": "", "workbench": {"coverage_gaps": gaps}}},
    }

    messages = _initial_messages(envelope=envelope, task=task)
    text = "\n".join(str(message.get("content") or "") for message in messages)

    assert "逐单元判读" in text
    assert '"name": "id"' in text
    assert "applicability_records" in text


def test_the_tool_routing_advice_survives_the_volatile_budget() -> None:
    """Advice the trimmer summarises first is advice the model never reads.

    The volatile trimmer ranks `tool_selection_hints` first (guidance before the task's own
    inputs), so an oversized block is replaced by a stub on every call -- measured on the
    second acceptance run: 187k characters summarised across 37 calls, i.e. the routing advice
    reached the model as a list of key names.  The block has to stay well inside the budget,
    and this pins its size so it cannot grow back into being stubbed.
    """

    import json

    from netsec_control_plane.runner_helpers import TOOL_SELECTION_HINTS

    size = len(json.dumps(TOOL_SELECTION_HINTS, ensure_ascii=False))

    assert size <= 3600, f"the routing advice is {size} characters; it will be summarised away"
    assert "live tool catalog" in TOOL_SELECTION_HINTS["specialized_tools"]
    assert "sqlmap_safe_probe" not in TOOL_SELECTION_HINTS["specialized_tools"]
    assert "every module" in TOOL_SELECTION_HINTS["indexed_surface_coverage"]
