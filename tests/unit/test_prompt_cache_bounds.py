from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.runner_helpers import (
    MODEL_FACT_KEYS,
    _bounded_model_tool_call,
    MODEL_FINDING_KEYS,
    MODEL_HINT_KEYS,
    _bounded_summary_text,
    _bounded_assistant_message,
    _bound_turn_messages,
    _bound_user_message,
    _compact_model_facing_list,
    _compact_model_facing_mapping,
    _message_content,
    _prompt_prefix_diagnostics,
)


def _messages(*contents: str) -> list[dict[str, object]]:
    return [{"role": "user", "content": content} for content in contents]


def test_context_refs_skill_catalog_is_summarised() -> None:
    """R2e: the skill catalogue alone was 29.6k chars of the first model call.
    The prompt keeps counts and recommended names; bodies load on demand."""

    from netsec_control_plane.runner_helpers import (
        _compact_context_refs_for_prompt,
        _compact_tool_intents_for_prompt,
    )

    context_refs = {
        "scope": {"engagement_id": "eng-1"},
        "skill_context": {
            "available_catalog": [
                {"name": f"skill-{index}", "description": "d" * 500, "kind": "plugin"} for index in range(139)
            ],
            "recommended": [{"name": f"skill-{index}"} for index in range(20)],
        },
    }
    compact = _compact_context_refs_for_prompt(context_refs)
    assert compact["scope"] == {"engagement_id": "eng-1"}
    skill_context = compact["skill_context"]
    assert skill_context["available_count"] == 139
    assert skill_context["recommended"] == [f"skill-{index}" for index in range(12)]
    assert len(json.dumps(skill_context, ensure_ascii=False)) < 400

    intents = [
        {
            "tool_id": f"tool-{index}",
            "intent": "i" * 400,
            "phase": "web_surface",
            "required": True,
            "argument_hints": {"a": "b" * 400},
        }
        for index in range(30)
    ]
    compact_intents = _compact_tool_intents_for_prompt(intents)
    assert len(compact_intents) == 12
    assert "argument_hints" not in compact_intents[0]
    assert len(compact_intents[0]["intent"]) == 160
    assert compact_intents[0]["required"] is True


def test_initial_messages_share_a_cross_role_prefix() -> None:
    """Role switches inside one engagement must reuse the cached prefix: the
    role-independent policy leads the prompt, so two roles differ only later."""

    from netsec_control_plane.runner_helpers import _initial_messages_parts

    def build(agent_role: str, worker_kind: str) -> list[dict[str, object]]:
        envelope = {
            "schema_version": "netsec.agent_node_execution_envelope/1",
            "objective": "Probe the approved web surface.",
            "system_prompt": f"You are the {agent_role} worker.",
            "risk_mode": "manual_review",
            "response_language": "zh-CN",
            "target": {"value": "http://192.168.78.1:9100/login.php"},
            "task_prompt": f"{worker_kind} task prompt",
        }
        task = {"task_id": "task-1", "agent_role": agent_role, "worker_kind": worker_kind, "phase": "web_surface"}
        messages, _ = _initial_messages_parts(envelope=envelope, task=task)
        return messages

    web = build("web_asset_intelligence", "web_surface")
    knowledge = build("knowledge", "knowledge_retriever")

    first = json.dumps(web, ensure_ascii=False, separators=(",", ":"))
    second = json.dumps(knowledge, ensure_ascii=False, separators=(",", ":"))
    shared = 0
    for left, right in zip(first, second):
        if left != right:
            break
        shared += 1
    # The role-independent policy prefix is what both roles reuse; it must be a
    # meaningful slice, not just the serialization boilerplate.
    assert shared >= 2000, shared
    assert str(web[0]["content"]).startswith("{")
    assert "instruction_hierarchy" in str(web[0]["content"])


def test_bounded_summary_keeps_head_and_tail() -> None:
    """The R2b delta was dominated by 1.5k-char tool summaries; keeping the head
    and the tail preserves the status line and trailing errors."""

    short = "HTTP/1.1 302 Found\nSet-Cookie: x"
    assert _bounded_summary_text(short) == short

    long = "HTTP/1.1 302 Found\n" + ("H" * 2000) + "\nerror: connection reset"
    bounded = _bounded_summary_text(long)
    assert len(bounded) <= 360 + 160 + 3
    assert bounded.startswith("HTTP/1.1 302 Found")
    assert bounded.endswith("error: connection reset")


def test_model_facing_projection_drops_unknown_keys_and_bounds_text() -> None:
    """R2 showed the per-turn delta drives the cache-miss bill, so facts and
    findings are projected onto a whitelist with bounded text."""

    fact = {
        "type": "parsed_finding_preview",
        "finding_id": "finding:1",
        "title": "T" * 400,
        "severity": "high",
        "raw_stdout": "S" * 5000,
        "artifact_refs": [{"artifact_uri": "a" * 900}],
    }
    compact = _compact_model_facing_mapping(fact, keys=MODEL_FACT_KEYS)
    assert compact["finding_id"] == "finding:1"
    assert compact["severity"] == "high"
    assert len(compact["title"]) == 160
    assert "raw_stdout" not in compact
    assert "artifact_refs" not in compact
    assert sum(len(str(value)) for value in compact.values()) < 400


def test_model_facing_projection_limits_list_length() -> None:
    findings = [
        {"finding_id": f"finding:{index}", "title": "x" * 300, "severity": "medium"}
        for index in range(6)
    ]
    compact = _compact_model_facing_list(findings, keys=MODEL_FINDING_KEYS, limit=2)
    assert len(compact) == 2
    assert [row["finding_id"] for row in compact] == ["finding:0", "finding:1"]

    hints = [{"uri": "netsec://a", "mode": "head", "blob": "y" * 2000}]
    compact_hints = _compact_model_facing_list(hints, keys=MODEL_HINT_KEYS, limit=2, text_chars=64)
    assert compact_hints == [{"uri": "netsec://a", "mode": "head"}]

    assert _compact_model_facing_list(None, keys=MODEL_FACT_KEYS, limit=2) == []


def _web_surface_envelope(task_id: str = "task-1") -> dict[str, object]:
    """A production-shaped envelope: big skill catalogue + tool intents."""

    return {
        "schema_version": "netsec.agent_node_execution_envelope/1",
        "objective": "Probe the approved web surface and record candidate findings.",
        "system_prompt": "You are the Web Asset Intelligence worker.",
        "risk_mode": "manual_review",
        "response_language": "zh-CN",
        "target": {"value": "http://192.168.78.1:9100/login.php"},
        "task_prompt": "Stage1 adaptive Web surface agent",
        "context_refs": {
            "task": {"task_id": task_id},
            "scope": {"engagement_id": "eng-1", "target_asset_ids": ["asset-url"]},
            "skill_context": {
                "available_catalog": [
                    {"name": f"skill-{index}", "description": "d" * 400, "kind": "plugin"} for index in range(139)
                ],
                "recommended": [{"name": "wstg-inpv-05"}, {"name": "file-upload-validation"}],
            },
            "context_plan": {"fingerprint": "f" * 64, "query_focus": ["read the deterministic web surface"]},
        },
        "tool_intents": [
            {
                "tool_id": f"tool-{index}",
                "intent": "i" * 300,
                "phase": "web_surface",
                "required": index < 3,
                "argument_hints": {"url": "http://192.168.78.1:9100/login.php"},
            }
            for index in range(30)
        ],
        "node_output_contract": {"principle": "Return one compact JSON object only.", "keys": ["status", "summary"]},
    }


def test_initial_prompt_stays_within_the_cold_start_budget() -> None:
    """Guard the R2e/R2f cold-start trim: a standard web_surface first call must
    stay inside its budget so a future change cannot silently re-inflate it."""

    from netsec_control_plane.runner_helpers import _initial_messages_parts

    task = {
        "task_id": "task-1",
        "agent_role": "web_asset_intelligence",
        "worker_kind": "web_surface",
        "phase": "web_surface",
    }
    messages, dynamic = _initial_messages_parts(envelope=_web_surface_envelope(), task=task)
    total = sum(len(str(message["content"])) for message in (*messages, *dynamic))
    assert total <= 45_000, total


def test_reclaimed_task_rebuilds_the_same_prefix() -> None:
    """Claim amortization invariant: a second claim of the same task must
    reproduce the previous claim's initial messages byte for byte, so the
    provider prefix cache survives the claim boundary."""

    from netsec_control_plane.runner_helpers import (
        _initial_messages_parts,
    )
    from netsec_control_plane.agent_worker_runner import (
        _PERSISTED_TRANSCRIPT_KEY,
        _load_persisted_tool_loop_turns,
    )

    task = {
        "task_id": "task-1",
        "agent_role": "web_asset_intelligence",
        "worker_kind": "web_surface",
        "phase": "web_surface",
    }
    envelope = _web_surface_envelope()
    first_messages, first_dynamic = _initial_messages_parts(envelope=envelope, task=task)
    first = [
        json.dumps(message, ensure_ascii=False, separators=(",", ":"))
        for message in (*first_messages, *first_dynamic)
    ]

    # The worker appends one assistant turn and one tool observation, and the
    # runner persists them for the next claim.
    turns = [
        {"role": "assistant", "content": "probe", "tool_calls": []},
        {"role": "tool", "tool_call_id": "call-1", "content": "HTTP/1.1 200 OK"},
    ]
    task = {**task, "metadata": {_PERSISTED_TRANSCRIPT_KEY: turns}}
    persisted = _load_persisted_tool_loop_turns(task)
    assert persisted == turns

    second_messages, second_dynamic = _initial_messages_parts(envelope=envelope, task=task)
    second = [
        json.dumps(message, ensure_ascii=False, separators=(",", ":"))
        for message in (*second_messages, *second_dynamic)
    ]
    assert second == first

    # The runner composes a claim as [stable head, persisted transcript, volatile
    # block]; see test_volatile_block_does_not_invalidate_transcript.
    from netsec_control_plane.agent_worker_runner import _claim_tail_messages

    def _serialize(messages: list[dict]) -> list[str]:
        return [
            json.dumps(message, ensure_ascii=False, separators=(",", ":"))
            for message in messages
        ]

    head = _serialize(second_messages)
    tail = _serialize(_claim_tail_messages(task, second_dynamic))
    rebuilt = [*head, *tail]

    # The head is byte-stable across claims, so it is the shared prefix...
    assert rebuilt[: len(head)] == head
    assert head == _serialize(first_messages)
    # ...and the persisted transcript leads the volatile block, so the provider
    # can serve it from cache on the next claim.
    assert tail[: len(persisted)] == _serialize(persisted)


def test_task_prompt_is_volatile_not_part_of_the_cache_prefix() -> None:
    """``task_prompt`` carries the current phase, the phase's recommended tool
    list and the relevant-knowledge refs, so it changes as the node or claim
    advances. Left in the stable prefix it invalidated the whole append-only
    transcript on every node change -- the very loss the volatile-block
    reordering removes."""

    from netsec_control_plane.runner_helpers import _initial_messages_parts

    envelope = {
        "system_prompt": "worker",
        "node_phase": "web_surface_assessment",
        "task_prompt": (
            "Current phase: web_surface_assessment. "
            "This phase's recommended tools: curl_http_probe."
        ),
    }
    task = {"task_id": "t1", "worker_kind": "web_surface", "metadata": {}}
    stable, dynamic = _initial_messages_parts(envelope=envelope, task=task)

    stable_blob = "".join(str(message.get("content") or "") for message in stable)
    dynamic_blob = "".join(str(message.get("content") or "") for message in dynamic)
    assert "This phase's recommended tools" not in stable_blob
    assert "This phase's recommended tools" in dynamic_blob


def test_volatile_block_does_not_invalidate_transcript() -> None:
    """Claim-boundary invariant: the persisted transcript leads the tail.

    The transcript is append-only, so it belongs directly before the new turn:
    then a new claim's prompt is a byte-for-byte extension of the previous
    claim's prompt and the provider can serve it from cache.  The volatile
    per-claim block (node contract, host guidance, inbox, correction prompt)
    changes whenever the node advances or the channel workbench refreshes; it
    can never be cached, but it must not be able to invalidate the bytes that
    follow it.  Measured on eng_v2d_accept_20260911_dvwa_full, leading with the
    volatile block re-billed 520,417 characters of already-seen transcript
    across 20 claim boundaries.
    """

    from netsec_control_plane.agent_worker_runner import (
        _PERSISTED_TRANSCRIPT_KEY,
        _claim_tail_messages,
    )

    turns = [
        {"role": "assistant", "content": "probe", "tool_calls": []},
        {"role": "tool", "tool_call_id": "call-1", "content": "HTTP/1.1 200 OK"},
    ]
    task = {"task_id": "task-1", "metadata": {_PERSISTED_TRANSCRIPT_KEY: turns}}

    def _serialize(messages: list[dict]) -> str:
        return "".join(
            json.dumps(message, ensure_ascii=False, separators=(",", ":"))
            for message in messages
        )

    def _shared_prefix(left: str, right: str) -> int:
        limit = min(len(left), len(right))
        shared = 0
        while shared < limit and left[shared] == right[shared]:
            shared += 1
        return shared

    before = _claim_tail_messages(task, [{"role": "user", "content": '{"node":"a"}'}])
    after = _claim_tail_messages(task, [{"role": "user", "content": '{"node":"b"}'}])

    assert before[: len(turns)] == turns
    assert after[: len(turns)] == turns
    transcript_chars = len(_serialize(turns))
    assert _shared_prefix(_serialize(before), _serialize(after)) >= transcript_chars

    # Counterfactual: with the volatile block first, changing it would wipe the
    # transcript out of the shared prefix -- the defect this guards against.
    volatile_first = [
        _serialize([{"role": "user", "content": '{"node":"a"}'}, *turns]),
        _serialize([{"role": "user", "content": '{"node":"b"}'}, *turns]),
    ]
    assert _shared_prefix(*volatile_first) < transcript_chars


def test_prompt_prefix_diagnostics_classifies_appended_turn() -> None:
    """A turn appended at the end keeps the whole previous prompt as prefix."""

    base = _messages("system", "task")
    diagnostics, serialized = _prompt_prefix_diagnostics(base, None)
    assert diagnostics["divergence"] == "first_call"
    assert diagnostics["prefix_chars"] == 0

    extended = _messages("system", "task", "observation")
    diagnostics, _ = _prompt_prefix_diagnostics(extended, serialized)
    assert diagnostics["divergence"] == "appended"
    assert diagnostics["prefix_ratio"] > 0.5
    assert diagnostics["head"]["stable"] is True


def test_prompt_prefix_diagnostics_flags_head_and_middle_changes() -> None:
    """Cache loss is attributed to the head when the stable preamble changes
    and to the middle when only an inserted block diverges."""

    base = _messages("stable system prompt " * 60, "task")
    _, serialized = _prompt_prefix_diagnostics(base, None)

    head_changed = _messages("CHANGED system prompt " * 60, "task")
    diagnostics, _ = _prompt_prefix_diagnostics(head_changed, serialized)
    assert diagnostics["divergence"] == "head_changed"
    assert diagnostics["head"]["stable"] is False
    assert diagnostics["excerpt"]["next"]

    middle_changed = _messages("stable system prompt " * 60, "different task")
    diagnostics, _ = _prompt_prefix_diagnostics(middle_changed, serialized)
    assert diagnostics["divergence"] in {"middle_changed", "head_changed"}
    assert diagnostics["prev_prompt_chars"] == len(serialized)
    assert diagnostics["prompt_chars"] > 0


def test_prompt_segment_diagnostics_survive_event_compaction() -> None:
    """The per-segment sha/chars/stable report must survive event compaction.

    The control plane compacts model-call metadata with a key limit that halves
    at every nesting level, so ``prompt_prefix.head.segments`` needs the limit
    the model-call route sets.  Regression: at limit=16 the segment map was
    dropped entirely, so every stored call recorded no per-segment evidence and
    the cross-claim cache loss could not be attributed.
    """

    from netsec_control_plane.app import _compact_mapping_for_event

    messages = [
        {"role": "system", "content": "shared policy"},
        {"role": "user", "content": '{"task_id":"t","worker_kind":"host_pentest"}'},
        {"role": "assistant", "content": "turn"},
        {"role": "tool", "content": "result"},
    ]
    segments = (
        "stable_prefix",
        "scope_block",
        "durable_transcript",
        "volatile_tail",
    )
    diagnostics, _ = _prompt_prefix_diagnostics(messages, None, segments=segments)
    compacted = _compact_mapping_for_event(
        {"prompt_prefix": diagnostics}, limit=32, chars=800
    )
    prefix = compacted["prompt_prefix"]
    report = prefix["head"]["segments"]
    assert set(report) == set(segments)
    assert report["stable_prefix"]["stable"] is True
    assert report["scope_block"]["stable"] is True
    assert report["volatile_tail"]["stable"] is False
    # The keys the replay script reads must also survive.
    for key in ("divergence", "prefix_ratio", "prefix_chars", "prompt_chars"):
        assert key in prefix


def test_prompt_prefix_diagnostics_is_stable_for_identical_prompts() -> None:
    """Identical requests report a full prefix match (maximum cache reuse)."""

    prompt = _messages("system", "task", "turn")
    _, serialized = _prompt_prefix_diagnostics(prompt, None)
    diagnostics, second = _prompt_prefix_diagnostics(prompt, serialized)
    assert second == serialized
    assert diagnostics["prefix_ratio"] == 1.0
    assert diagnostics["divergence"] == "appended"


def test_shared_head_hash_proves_cross_role_reuse() -> None:
    """Two different roles share the policy prefix, so their shared_head_sha
    must match while their full prompt hashes differ."""

    from netsec_control_plane.runner_helpers import _initial_messages_parts

    def build(agent_role: str, worker_kind: str) -> list[dict[str, object]]:
        envelope = {
            "schema_version": "netsec.agent_node_execution_envelope/1",
            "objective": "Probe the approved web surface.",
            "system_prompt": f"You are the {agent_role} worker with its own instructions.",
            "risk_mode": "manual_review",
            "response_language": "zh-CN",
            "target": {"value": "http://192.168.78.1:9100/login.php"},
            "task_prompt": f"{worker_kind} task prompt",
        }
        task = {"task_id": "task-1", "agent_role": agent_role, "worker_kind": worker_kind, "phase": "web_surface"}
        messages, _ = _initial_messages_parts(envelope=envelope, task=task)
        return messages

    web, _ = _prompt_prefix_diagnostics(build("web_asset_intelligence", "web_surface"), None)
    knowledge, _ = _prompt_prefix_diagnostics(build("knowledge", "knowledge_retriever"), None)
    assert web["head"]["shared_sha"] == knowledge["head"]["shared_sha"]
    assert web["prompt_sha"] != knowledge["prompt_sha"]


def test_bounded_assistant_message_truncates_reasoning_keeps_tool_calls() -> None:
    message = {
        "role": "assistant",
        "content": "reasoning " * 1000,
        "tool_calls": [
            {
                "id": "call_1",
                "type": "function",
                "function": {"name": "curl_http_probe", "arguments": "{\"url\": \"https://x.test\"}"},
            }
        ],
    }
    bounded = _bounded_assistant_message(message)
    assert len(_message_content(bounded)) <= 520
    assert bounded["tool_calls"] == message["tool_calls"]
    assert bounded["role"] == "assistant"


def test_bounded_assistant_message_keeps_long_tool_arguments_valid_json() -> None:
    from netsec_agent_framework.sdk_message_window import message_token_count

    arguments = json.dumps(
        {"items": [{"reason": "r" * 5000, "unit": "http://target.test/item"}]},
        ensure_ascii=False,
    )
    message = {
        "role": "assistant",
        "content": "calling a tool",
        "tool_calls": [
            {
                "id": "call_long",
                "type": "function",
                "function": {"name": "stage1_prioritisation", "arguments": arguments},
            }
        ],
    }

    bounded = _bounded_assistant_message(message)
    encoded = bounded["tool_calls"][0]["function"]["arguments"]
    parsed = json.loads(encoded)

    assert parsed["items"][0]["unit"] == "http://target.test/item"
    assert len(parsed["items"][0]["reason"]) <= 2000
    assert message_token_count([bounded]) > 0


def test_bounded_call_record_keeps_arguments_as_a_mapping() -> None:
    record = {
        "call_id": "call_1",
        "tool_id": "curl_http_probe",
        "arguments": {"url": "http://target.test/", "reason": "baseline"},
        "status": "completed",
    }

    bounded = _bounded_model_tool_call(record)

    assert bounded["arguments"] == {
        "url": "http://target.test/",
        "reason": "baseline",
    }


def test_bounded_assistant_message_is_deterministic_and_idempotent() -> None:
    message = {"role": "assistant", "content": "x" * 4000, "tool_calls": []}
    once = _bounded_assistant_message(message)
    twice = _bounded_assistant_message(once)
    assert once == twice


def test_bound_user_message_truncates_steering() -> None:
    message = {"role": "user", "content": "operator says " * 2000}
    bounded = _bound_user_message(message)
    assert len(_message_content(bounded)) <= 2020


def test_bound_turn_messages_mixed_roles() -> None:
    messages = [
        {"role": "assistant", "content": "a" * 3000, "tool_calls": [{"id": "c", "function": {"name": "n", "arguments": "{}"}}]},
        {"role": "user", "content": "u" * 3000},
        {"role": "system", "content": "s" * 3000},
    ]
    bounded = _bound_turn_messages(messages)
    assert len(_message_content(bounded[0])) <= 520
    assert len(_message_content(bounded[1])) <= 2020
    assert len(_message_content(bounded[2])) <= 2020
    assert bounded[0]["tool_calls"]


def test_short_final_contract_is_preserved_by_user_bound() -> None:
    # Contract messages are emitted by callers; helpers must not mangle short
    # structured content below the bound.
    message = {"role": "assistant", "content": '{"status":"completed","evidence_refs":[]}'}
    assert _bound_user_message(message)["content"] == message["content"]


def test_bounded_assistant_preserves_final_contract_without_tool_calls() -> None:
    contract = '{"status":"completed","evidence_refs":["ev_1","ev_2"],"summary":"' + "z" * 2000 + '"}'
    message = {"role": "assistant", "content": contract}
    assert _bounded_assistant_message(message)["content"] == contract


def test_initial_messages_include_efficiency_contract() -> None:
    from netsec_control_plane.runner_helpers import _initial_messages
    messages = _initial_messages(
        envelope={"system_prompt": "test", "node_phase": "l3_safe_validation"},
        task={"task_id": "task.web", "worker_kind": "safe_validation", "metadata": {}},
    )
    # The stable operating contract now lives in the system message (the
    # cacheable prefix), not the per-task user JSON payload.
    system = messages[0]["content"]
    assert "Operating contract" in system
    assert "3-8 INDEPENDENT tool calls" in system
    assert "never re-read an artifact" in system.lower()
    # The contract must point at the registry rather than name one tool: the
    # function list is a phase recommendation, not the full capability set.
    assert "tool_search" in system
    assert "tool_call" in system


def test_initial_messages_parts_split_stable_and_dynamic() -> None:
    import json as _json

    from netsec_control_plane.runner_helpers import _initial_messages_parts

    stable, dynamic = _initial_messages_parts(
        envelope={"system_prompt": "test", "node_phase": "host_pentest", "objective": "probe"},
        task={
            "task_id": "task.host",
            "worker_kind": "host_pentest",
            "objective": "probe",
            "metadata": {"host_stage_run_agent": True},
        },
    )
    assert len(stable) == 3
    assert stable[0]["role"] == "system"
    stable_user = _json.loads(stable[2]["content"])
    dynamic_user = _json.loads(dynamic[0]["content"])
    # The node / node_output_contract change per claim and belong in the
    # dynamic suffix; the task objective is stable and stays in the prefix.
    assert "objective" in stable_user
    assert "objective" not in dynamic_user
    assert "node" in dynamic_user
    assert "node_output_contract" in dynamic_user
    assert "node" not in stable_user
    assert "node_output_contract" not in stable_user


def test_run_agent_keeps_node_state_pointers_and_drops_duplicate_ephemeral_context() -> None:
    import json as _json

    from netsec_control_plane.runner_helpers import _initial_messages_parts

    stable, dynamic = _initial_messages_parts(
        envelope={
            "system_prompt": "test",
            "node_phase": "host_pentest",
            "objective": "probe",
            "context_refs": {"runtime_context": {"evidence": ["ev_1"]}},
            "resource_read_plan": {"plan": ["netsec://x"]},
            "tool_intents": {"intents": ["curl"]},
            "channel_journal": {"channels": {"sql": {"status": "open"}}},
        },
        task={
            "task_id": "task.host",
            "worker_kind": "host_pentest",
            "objective": "probe",
            "metadata": {"host_stage_run_agent": True},
        },
    )
    dynamic_user = _json.loads(dynamic[0]["content"])
    # Node state pointers and deferred resource URIs are the compact handoff
    # into the next node. Duplicated execution metadata must stay out of the
    # prompt: tool intents duplicate the provider schemas and the channel
    # journal duplicates the current-node transcript.
    assert "context_refs" in dynamic_user
    assert "resource_read_plan" in dynamic_user
    assert "tool_intents" not in dynamic_user
    assert "channel_journal" not in dynamic_user
    assert "node" in dynamic_user


def _node_claim_envelope(node_id: str, contract_key: str) -> dict:
    return {
        "system_prompt": "You are the host_pentest worker.",
        "node_id": node_id,
        "node_title": node_id,
        "node_phase": node_id,
        "objective": "Advance the Host proof-loop.",
        "expected_outputs": [{"key": contract_key, "description": f"{contract_key} contract"}],
        "success_criteria": [f"{contract_key} is bound"],
        "evidence_requirements": [f"{contract_key} carries evidence"],
        "task_prompt": f"Work the {node_id} node.",
    }


def _claim_prompt(envelope: dict, task: dict, transcript: list[dict]) -> tuple[str, str]:
    from netsec_control_plane.runner_helpers import _initial_messages_parts

    prefix, dynamic = _initial_messages_parts(envelope=envelope, task=task)
    messages = [*prefix, *transcript, *dynamic]
    prompt = "".join(
        json.dumps(message, ensure_ascii=False, separators=(",", ":")) for message in messages
    )
    stable_span = "".join(
        json.dumps(message, ensure_ascii=False, separators=(",", ":")) for message in [*prefix, *transcript]
    )
    return prompt, stable_span


def test_claim_prefix_is_byte_stable_across_nodes() -> None:
    """P0 contract: two claims that differ only in node and work order must share
    an identical prefix, and the divergence must fall inside the volatile tail.

    Measured on eng_v2d_accept_20260913_dvwa_full_r1: the node contract sat in
    the prefix, so every node change cost the whole ~108k-character transcript
    (cross-claim cache credit 19%-28%) while same-node claims reused 91%-99.7%.
    """

    from netsec_control_plane.runner_helpers import (
        _PROMPT_SEGMENT_TRANSCRIPT,
        _PROMPT_SEGMENT_VOLATILE,
        _prompt_prefix_diagnostics,
        prompt_segment_names,
    )

    task = {
        "task_id": "task.host",
        "worker_kind": "host_pentest",
        "objective": "Execute the current Host proof-loop node with the Agent Worker.",
        "metadata": {"host_stage_run_agent": True},
    }
    transcript = [
        {"role": "assistant", "content": "probe", "tool_calls": []},
        *[
            {
                "role": "tool",
                "tool_call_id": f"call-{index}",
                "content": f"HTTP/1.1 200 OK observation {index} " + "x" * 4000,
            }
            for index in range(3)
        ],
    ]
    first, stable_span = _claim_prompt(
        _node_claim_envelope("web_existence_validation", "web_existence_refs"), task, transcript
    )
    second, _ = _claim_prompt(
        _node_claim_envelope("web_access_validation", "web_access_refs"), task, transcript
    )

    shared = 0
    limit = min(len(first), len(second))
    while shared < limit and first[shared] == second[shared]:
        shared += 1

    # The prefix AND the durable transcript are byte-identical; only the
    # volatile tail (node contract / task prompt) differs.
    assert len(stable_span) <= shared < len(stable_span) + 200, (shared, len(stable_span))
    assert shared < len(first)
    assert json.dumps(transcript[-1], ensure_ascii=False, separators=(",", ":")) in first
    assert "web_existence_refs" in first and "web_access_refs" not in first
    assert "web_access_refs" in second and "web_existence_refs" not in second

    # The segmentation names the divergence location, and the leading segments
    # are all marked stable.
    names = prompt_segment_names(
        [
            {"role": "system", "content": "policy"},
            {"role": "user", "content": "{}"},
            {"role": "user", "content": '{"task_id":"t","worker_kind":"host_pentest"}'},
            *transcript,
            {"role": "user", "content": '{"node":{"node_id":"x"}}'},
        ]
    )
    assert names[:3] == ("stable_prefix", "stable_prefix", "scope_block")
    assert names[3] == _PROMPT_SEGMENT_TRANSCRIPT
    assert names[-1] == _PROMPT_SEGMENT_VOLATILE

    diagnostics, serialized = _prompt_prefix_diagnostics(
        [
            {"role": "system", "content": "policy"},
            {"role": "user", "content": '{"task_id":"t"}'},
            *transcript,
            {"role": "user", "content": '{"node":{"node_id":"a"}}'},
        ],
        None,
        segments=names[:4] + (names[-1],),
    )
    segments = diagnostics["head"]["segments"]
    assert segments["stable_prefix"]["stable"] is True
    assert segments["scope_block"]["stable"] is True
    assert segments["durable_transcript"]["stable"] is True
    assert segments[_PROMPT_SEGMENT_VOLATILE]["stable"] is False
    assert segments["stable_prefix"]["chars"] > 0

    # Claim-boundary ratio against the previous claim's prompt: because the
    # volatile block is persisted with the transcript, claim N+1 is a byte
    # extension of claim N -- the whole previous prompt is credited.
    previous_claim = [
        {"role": "system", "content": "policy"},
        {"role": "user", "content": '{"task_id":"t"}'},
        *transcript,
        {"role": "user", "content": '{"node":{"node_id":"a"},"task_prompt":"first node"}'},
    ]
    next_claim = [
        *previous_claim,
        {"role": "user", "content": '{"node":{"node_id":"b"},"task_prompt":"second node"}'},
    ]
    boundary, _ = _prompt_prefix_diagnostics(
        next_claim,
        json.dumps(previous_claim, ensure_ascii=False, separators=(",", ":")),
        segments=prompt_segment_names(next_claim),
        baseline_kind="previous_claim",
    )
    ratio = boundary["prefix_ratio"]
    assert ratio >= 0.99, ratio
    assert boundary["divergence"] == "appended"


def test_volatile_payload_can_not_be_assembled_into_the_prefix(monkeypatch) -> None:
    """判定即契约: a classification mistake must fail the assembly, not silently
    re-bill the transcript on every node change."""

    import pytest

    from netsec_control_plane import runner_helpers

    with pytest.raises(runner_helpers.PromptSegmentContractError) as error:
        runner_helpers.assert_prompt_segment_contract(
            [{"role": "user", "content": json.dumps({"expected_outputs": [{"key": "x"}]})}]
        )
    assert "expected_outputs" in str(error.value)

    # A key that is both claim-invariant and volatile is a table mistake: it is
    # classified volatile, so assembling it into the prefix must raise.
    monkeypatch.setattr(
        runner_helpers,
        "_SCOPE_USER_KEYS",
        frozenset({*runner_helpers._SCOPE_USER_KEYS, "node"}),
    )
    with pytest.raises(runner_helpers.PromptSegmentContractError):
        runner_helpers._initial_messages_parts(
            envelope={"system_prompt": "worker", "node_id": "n1", "node_phase": "n1"},
            task={
                "task_id": "task.host",
                "worker_kind": "host_pentest",
                "objective": "probe",
                "metadata": {"host_stage_run_agent": True},
            },
        )


def test_claim_boundary_prompt_is_an_append_of_the_previous_claim() -> None:
    """The durable transcript carries the claim's volatile block, so claim N+1
    extends claim N byte for byte (the property the provider cache needs)."""

    from netsec_control_plane.agent_worker_runner import (
        _claim_tail_messages,
        _load_persisted_tool_loop_turns,
    )
    from netsec_control_plane.runner_helpers import _initial_messages_parts

    task = {
        "task_id": "task.host",
        "worker_kind": "host_pentest",
        "objective": "probe",
        "metadata": {"host_stage_run_agent": True},
    }
    envelope = _node_claim_envelope("web_access_validation", "web_access_refs")
    prefix, dynamic = _initial_messages_parts(envelope=envelope, task=task)

    def _serialize(messages: list[dict]) -> str:
        return "".join(
            json.dumps(message, ensure_ascii=False, separators=(",", ":")) for message in messages
        )

    import netsec_control_plane.agent_worker_runner as runner

    persisted: list[dict] = []
    previous_request = ""
    for index in range(1, 6):
        dynamic = [
            {"role": "user", "content": json.dumps({"node": f"volatile-block-node-{index}"})}
        ]
        turns = [
            {"role": "assistant", "content": "probe", "tool_calls": []},
            {"role": "tool", "tool_call_id": f"c{index}", "content": "200"},
        ]
        claim_task = {
            **task,
            "metadata": {
                "host_stage_run_agent": True,
                runner._PERSISTED_TRANSCRIPT_KEY: list(persisted),
            },
        }
        assert _load_persisted_tool_loop_turns(claim_task) == persisted
        claim = _serialize([*prefix, *_claim_tail_messages(claim_task, dynamic)])
        if previous_request:
            assert claim.startswith(previous_request)
            appended = claim[len(previous_request) :]
            assert appended.startswith(
                json.dumps(dynamic[0], ensure_ascii=False, separators=(",", ":"))
            )
        persisted.extend([*dynamic, *turns])
        previous_request = _serialize([*prefix, *persisted])

    assert len(persisted) == 15


def test_run_transcript_is_scoped_to_the_current_node() -> None:
    from netsec_control_plane.agent_worker_runner import (
        _load_node_scoped_persisted_tool_loop_turns,
    )

    transcript = [{"role": "assistant", "content": "previous node"}]
    task = {
        "metadata": {
            "host_stage_run_agent": True,
            "host_stage_node": "l4_control_validation",
            "persisted_tool_loop_transcript": transcript,
        }
    }
    # A legacy transcript without a node stamp cannot be trusted in a new node;
    # its typed outputs still travel through task context and durable memory.
    assert _load_node_scoped_persisted_tool_loop_turns(task) == []
    task["metadata"]["persisted_tool_loop_host_stage_node"] = "l4_control_validation"
    assert _load_node_scoped_persisted_tool_loop_turns(task) == transcript
    task["metadata"]["persisted_tool_loop_host_stage_node"] = "command_primitive_verification"
    assert _load_node_scoped_persisted_tool_loop_turns(task) == []


def test_claimed_task_assembly_is_pointer_append_at_the_claim_boundary() -> None:
    """The runner-level half of the append-only contract.

    ``test_claim_boundary_prompt_is_an_append_of_the_previous_claim`` builds the
    message list by hand.  This drives the real assembly instead and pins the
    two numbers the claim boundary depends on:

    * ``persist_from`` must point at this claim's volatile block, so the stable
      prefix is never copied into the durable transcript (if it were, the next
      claim would prepend a *second* copy of the prefix and every byte of the
      transcript would miss); and
    * ``baseline_prompt`` must be exactly ``[stable prefix][persisted turns]``,
      i.e. the previous claim's whole request, which is what the provider's
      prefix cache holds.
    """

    import netsec_control_plane.agent_worker_runner as runner
    from netsec_control_plane.agent_worker_runner import (
        AgentWorkerRunnerConfig,
        _assemble_claimed_task_messages_and_tools,
    )

    class _Client:
        def __init__(self) -> None:
            self.posts: list[tuple[str, dict]] = []

        def get_json(self, path: str, *args: object, **kwargs: object) -> dict:
            return {}

        def post_json(self, path: str, payload: dict) -> dict:
            self.posts.append((path, payload))
            return {}

    class _Runtime:
        registry = None

        def fetch_test_identity_summaries(self) -> tuple:
            return ()

    def _serialize(messages: list[dict]) -> str:
        return json.dumps(messages, ensure_ascii=False, separators=(",", ":"))

    persisted_1 = [
        {"role": "user", "content": json.dumps({"node": {"node_id": "web_access_validation"}})},
        {"role": "assistant", "content": "probe", "tool_calls": []},
        {"role": "tool", "tool_call_id": "call_1", "content": "HTTP/1.1 200 OK"},
    ]
    config = AgentWorkerRunnerConfig(
        control_plane_url="http://127.0.0.1:8000",
        engagement_id="eng-cache-contract",
        actor_id="test",
    )
    envelope = _node_claim_envelope("web_access_validation", "web_access_refs")
    task_1 = {
        "task_id": "task.host.run_agent",
        "agent_role": "host_pentest",
        "worker_kind": "host_pentest",
        "objective": "probe",
        "metadata": {
            "host_stage_run_agent": True,
            "host_stage_node": "web_access_validation",
                runner._PERSISTED_TRANSCRIPT_NODE_KEY: "web_access_validation",
            runner._PERSISTED_TRANSCRIPT_KEY: persisted_1,
        },
    }

    messages, _tools, _first_turn, _schema_hash, _task, assembly = (
        _assemble_claimed_task_messages_and_tools(
            envelope,
            task_1,
            config,
            _Runtime(),
            _Client(),
            "/engagements/eng-cache-contract/agent-runtime/tasks/task.host.run_agent",
            "lease_1",
            "worker_1",
            "holder_1",
            "exec_1",
        )
    )

    persist_from = int(assembly["persist_from"])
    # Layout: [stable prefix][durable transcript][this claim's volatile block].
    # Persistence starts at the volatile block, so the durable transcript ends
    # exactly where the volatile block begins and the prefix is never persisted.
    transcript_start = persist_from - len(persisted_1)
    assert transcript_start > 0
    assert messages[transcript_start:persist_from] == persisted_1
    stable_prefix = messages[:transcript_start]
    assert all(message not in stable_prefix for message in persisted_1)
    volatile_block = messages[persist_from:]
    assert volatile_block
    # The provider cached the previous claim's whole request, which is exactly
    # [stable prefix][durable transcript]:
    assert assembly["baseline_prompt"] == _serialize(messages[:persist_from])
    # ...and the runner's own instrument must classify this claim's first
    # request as an append of it, not as a changed head/middle.  (Serialising a
    # JSON array turns the previous request's trailing "]" into ",", which is
    # why the comparison runs through the same tolerance the diagnostics use.)
    from netsec_control_plane.runner_helpers import (
        _prompt_prefix_diagnostics,
        prompt_segment_names,
    )

    boundary, _ = _prompt_prefix_diagnostics(
        messages,
        assembly["baseline_prompt"],
        segments=prompt_segment_names(messages),
        baseline_kind="previous_claim",
    )
    assert boundary["divergence"] == "appended", boundary["divergence"]
    assert boundary["prefix_ratio"] >= 0.99, boundary["prefix_ratio"]
    assert boundary["head"]["stable"] is True
    assert volatile_block  # the claim still carries its own volatile tail
    assert _task["metadata"]["tool_schema_hash"] == _schema_hash


def test_tool_loop_turn_carries_tool_schema_hash_for_cache_guard() -> None:
    from netsec_control_plane.agent_worker_runner import (
        AgentWorkerRunnerConfig,
        _post_tool_loop_turn,
    )

    posts: list[tuple[str, dict]] = []

    class _Client:
        def post_json(self, path: str, payload: dict) -> dict:
            posts.append((path, payload))
            return {}

    task = {
        "task_id": "task.host.run_agent",
        "metadata": {
            "host_stage_run_agent": True,
            "host_stage_node": "l4_control_validation",
            "tool_schema_hash": "schema-hash-1",
        },
    }
    _post_tool_loop_turn(
        _Client(),
        AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-cache-contract",
            actor_id="test",
        ),
        task_path="/engagements/eng-cache-contract/agent-runtime/tasks/task.host.run_agent",
        task=task,
        lease_id="lease_1",
        worker_id="worker_1",
        holder_id="holder_1",
        execution_id="exec_1",
        turn_index=1,
        llm_message={"role": "assistant", "content": "probe"},
        status="running",
        summary="probe",
        next_action="continue",
        update_task=False,
        release_lease=False,
        metadata={"usage": {}},
    )
    assert posts
    assert posts[0][1]["metadata"]["tool_schema_hash"] == "schema-hash-1"
    assert task["metadata"]["tool_schema_hash"] == "schema-hash-1"


def test_tool_loop_turn_preserves_explicit_schema_hash_for_stability_events() -> None:
    from netsec_control_plane.agent_worker_runner import (
        AgentWorkerRunnerConfig,
        _post_tool_loop_turn,
    )

    posts: list[dict] = []

    class _Client:
        def post_json(self, path: str, payload: dict) -> dict:
            posts.append(payload)
            return {}

    task = {
        "task_id": "task.host.run_agent",
        "metadata": {
            "host_stage_run_agent": True,
            "tool_schema_hash": "recorded-hash",
        },
    }
    _post_tool_loop_turn(
        _Client(),
        AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-cache-contract",
            actor_id="test",
        ),
        task_path="/engagements/eng-cache-contract/agent-runtime/tasks/task.host.run_agent",
        task=task,
        lease_id="lease_1",
        worker_id="worker_1",
        holder_id="holder_1",
        execution_id="exec_1",
        turn_index=1,
        llm_message={"role": "assistant", "content": "probe"},
        status="running",
        summary="probe",
        next_action="continue",
        update_task=False,
        release_lease=False,
        metadata={
            "tool_schema_hash": "current-hash",
            "recorded_tool_schema_hash": "recorded-hash",
        },
    )
    assert posts
    assert posts[0]["metadata"]["tool_schema_hash"] == "current-hash"
    assert posts[0]["metadata"]["recorded_tool_schema_hash"] == "recorded-hash"
