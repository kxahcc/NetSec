from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.runner_helpers import (
    MODEL_FACT_KEYS,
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


def test_run_agent_drops_per_claim_ephemeral_context() -> None:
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
    # Per-claim ephemeral state must be absent so the prompt prefix stays
    # byte-stable across claims; only node / node_output_contract remain.
    assert "context_refs" not in dynamic_user
    assert "resource_read_plan" not in dynamic_user
    assert "tool_intents" not in dynamic_user
    assert "channel_journal" not in dynamic_user
    assert "node" in dynamic_user
