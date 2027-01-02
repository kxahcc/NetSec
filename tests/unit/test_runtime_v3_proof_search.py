from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import ValidationError


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.harness.context import RuntimeV3ContextBuilder  # noqa: E402
from agent.kernel.errors import ModelProtocolError  # noqa: E402
from agent.providers.model_tools import (  # noqa: E402
    ProviderToolInvocation,
    native_action_tools,
)
from netsec_control_plane.runtime_v3_model_runtime import (  # noqa: E402
    OpenAICompatibleModelCall,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    EvidenceRef,
    Observation,
    OutcomeContract,
    OutcomeKind,
    ProofPlan,
    TaskSpec,
)


def _policy() -> dict[str, Any]:
    return {
        "mode": "proof_graph",
        "max_evidence": 4,
        "max_observations": 6,
        "recent_tail": 2,
        "max_facts": 4,
        "max_checks": 4,
    }


def _task() -> TaskSpec:
    return TaskSpec(
        task_id="task-proof-search",
        agent_instance_id="agent-root",
        objective="Search the proposed proof obligations using verified facts.",
        task_type="web",
        target="http://target.test",
        outcome_contract=OutcomeContract(
            outcome_id="web-proof-search",
            kind=OutcomeKind.WEB,
            required_evidence_kinds=("http_response",),
        ),
        metadata={"context_selection_policy": _policy()},
    )


def _evidence(evidence_id: str, observation_id: str, kind: str, summary: str) -> EvidenceRef:
    return EvidenceRef(
        evidence_id=evidence_id,
        observation_id=observation_id,
        kind=kind,
        summary=summary,
        target="http://target.test",
    )


def _observation(
    index: int,
    *,
    kind: str = "tool_result",
    status: str = "ok",
    summary: str = "observed",
    evidence: tuple[EvidenceRef, ...] = (),
) -> Observation:
    return Observation(
        observation_id=f"obs-proof-search-{index}",
        run_id="run-proof-search",
        step=index,
        kind=kind,
        status=status,
        source_capability="fixture.read",
        trust_level="platform" if kind == "verdict" else "capability",
        summary=summary,
        target="http://target.test",
        evidence_refs=evidence,
    )


def _plan_payload() -> dict[str, Any]:
    return {
        "revision": 1,
        "nodes": [
            {
                "label": "Prove the web objective",
                "parent": "",
                "operator": "and",
            },
            {
                "label": "Collect HTTP response",
                "parent": "Prove the web objective",
                "verification_signal": "evidence:http_response",
                "priority": 70,
            },
            {
                "label": "Confirm impact through an accepted path",
                "parent": "Prove the web objective",
                "operator": "or",
            },
            {
                "label": "Accepted finding",
                "parent": "Confirm impact through an accepted path",
                "verification_signal": "accepted_finding",
                "priority": 80,
                "focus": True,
            },
            {
                "label": "Impact evidence",
                "parent": "Confirm impact through an accepted path",
                "verification_signal": "evidence:impact_proof",
                "priority": 40,
            },
        ],
    }


def _plan_transcript(payload: dict[str, Any]) -> tuple[dict[str, Any], ...]:
    return (
        {
            "entry_type": "action",
            "turn": 1,
            "action": {
                "kind": "reflect",
                "reflection": "Propose an AND/OR proof obligation tree.",
                "arguments": {"proof_plan": payload},
            },
        },
        {
            "entry_type": "action",
            "turn": 2,
            "action": {
                "kind": "tool",
                "tool_id": "fixture.read",
                "arguments": {"index": 0},
            },
        },
    )


@pytest.mark.parametrize(
    ("nodes", "message"),
    [
        (
            [
                {"label": "root"},
                {"label": "ROOT", "parent": "root"},
            ],
            "labels must be unique",
        ),
        (
            [{"label": "one"}, {"label": "two"}],
            "exactly one root",
        ),
        (
            [{"label": "root"}, {"label": "child", "parent": "missing"}],
            "parent label does not exist",
        ),
        (
            [
                {"label": "root"},
                {"label": "a", "parent": "b"},
                {"label": "b", "parent": "a"},
            ],
            "must not contain a cycle",
        ),
        (
            [
                {"label": "root"},
                {"label": "n1", "parent": "root"},
                {"label": "n2", "parent": "n1"},
                {"label": "n3", "parent": "n2"},
                {"label": "n4", "parent": "n3"},
                {"label": "n5", "parent": "n4"},
                {"label": "n6", "parent": "n5"},
            ],
            "depth must not exceed six",
        ),
        (
            [
                {"label": "root", "verification_signal": "accepted_finding"},
                {"label": "child", "parent": "root"},
            ],
            "internal nodes cannot declare verification_signal",
        ),
        (
            [
                {"label": "root", "focus": True},
                {"label": "a", "parent": "root", "focus": True},
                {"label": "b", "parent": "root", "focus": True},
                {"label": "c", "parent": "root", "focus": True},
            ],
            "at most three focus",
        ),
        (
            [{"label": "root", "verification_signal": "model_says_done"}],
            "unsupported proof verification_signal",
        ),
        (
            [{"label": "root", "status": "satisfied"}],
            "Extra inputs are not permitted",
        ),
    ],
)
def test_proof_plan_contract_rejects_invalid_or_model_satisfied_trees(
    nodes: list[dict[str, Any]],
    message: str,
) -> None:
    with pytest.raises(ValidationError, match=message):
        ProofPlan.model_validate({"revision": 1, "nodes": nodes})


def test_proof_plan_tool_schema_names_only_platform_verification_signals() -> None:
    catalog = native_action_tools(
        (ActionKind.REFLECT,),
        (),
        proof_plan_enabled=True,
    )
    reflect = next(
        item for item in catalog.tools if item["function"]["name"] == "reflect"
    )
    signal_schema = reflect["function"]["parameters"]["properties"]["proof_plan"][
        "properties"
    ]["nodes"]["items"]["properties"]["verification_signal"]

    assert "accepted_finding" in signal_schema["description"]
    assert "official_complete" in signal_schema["description"]
    assert "cleanup_verified" in signal_schema["description"]
    assert "evidence:<signal_name>" in signal_schema["description"]
    assert "Free-form prose is rejected" in signal_schema["description"]
    assert "evidence:[A-Za-z0-9]" in signal_schema["pattern"]


def test_proof_plan_depth_limit_is_independent_of_node_order() -> None:
    depth = 14
    names = [f"n{index}" for index in range(depth)]
    nodes = [
        {
            "label": names[index],
            "parent": names[index - 1] if index else "",
        }
        for index in range(depth - 1, -1, -1)
    ]
    with pytest.raises(ValidationError, match="depth must not exceed six"):
        ProofPlan.model_validate({"revision": 1, "nodes": nodes})


def test_proof_plan_evaluates_and_or_frontier_only_from_platform_facts() -> None:
    builder = RuntimeV3ContextBuilder(
        recent_observation_limit=6,
        evidence_pointer_limit=4,
    )
    http_evidence = _evidence(
        "evidence-http-search",
        "obs-proof-search-0",
        "http_response",
        "HTTP response captured",
    )
    observations = (_observation(0, evidence=(http_evidence,)),)
    transcript = _plan_transcript(_plan_payload())

    before = builder.build(
        run_id="run-proof-search",
        step=3,
        task=_task(),
        observations=observations,
        capabilities=(),
        transcript=transcript,
    )

    assert before.workboard.proof_branch_count == 5
    assert before.workboard.proof_branch_satisfied_count == 1
    assert [item.label for item in before.workboard.proof_frontier] == [
        "Accepted finding",
        "Impact evidence",
    ]
    assert before.workboard.proof_frontier[0].next_check.startswith(
        "Obtain an accepted evidence-bound finding"
    )
    assert "evidence-http-search" not in str(before.workboard.model_dump(mode="json"))
    plan_history = next(
        item for item in before.history if item.get("kind") == "reflect"
    )
    plan_content = json.loads(plan_history["content"])
    assert plan_content["proof_plan"]["nodes"][0]["label"] == (
        "Prove the web objective"
    )

    accepted = _observation(
        1,
        kind="verdict",
        summary="Accepted finding proves the objective path.",
        evidence=(http_evidence,),
    )
    after = builder.build(
        run_id="run-proof-search",
        step=4,
        task=_task(),
        observations=observations + (accepted,),
        capabilities=(),
        transcript=transcript,
    )

    assert after.workboard.proof_frontier == ()
    assert after.workboard.proof_branch_satisfied_count == 4
    assert any(
        "declared signals are currently satisfied" in item
        for item in after.guidance
    )
    assert not any(
        item.label == "Impact evidence" for item in after.workboard.proof_frontier
    )


def test_latest_valid_proof_plan_survives_noise_and_invalid_revision() -> None:
    http_evidence = _evidence(
        "evidence-http-plan",
        "obs-proof-search-0",
        "http_response",
        "HTTP response captured",
    )
    transcript = _plan_transcript(_plan_payload()) + (
        {
            "entry_type": "action",
            "turn": 4,
            "action": {
                "kind": "reflect",
                "reflection": "Malformed follow-up should be ignored.",
                "arguments": {
                    "proof_plan": {
                        "revision": 2,
                        "nodes": [
                            {"label": "root"},
                            {"label": "orphan", "parent": "missing"},
                        ],
                    }
                },
            },
        },
    )
    context = RuntimeV3ContextBuilder().build(
        run_id="run-proof-search",
        step=5,
        task=_task(),
        observations=(_observation(0, evidence=(http_evidence,)),),
        capabilities=(),
        transcript=transcript,
    )

    assert [item.label for item in context.workboard.proof_frontier] == [
        "Accepted finding",
        "Impact evidence",
    ]
    assert any(
        "Ignored an invalid proof plan proposal" in item for item in context.guidance
    )


def test_native_reflect_tool_gates_and_validates_proof_plan_arguments() -> None:
    plan_payload = _plan_payload()
    disabled = native_action_tools((ActionKind.REFLECT,), ())
    enabled = native_action_tools(
        (ActionKind.REFLECT,),
        (),
        proof_plan_enabled=True,
    )
    disabled_reflect = next(
        item for item in disabled.tools if item["function"]["name"] == "reflect"
    )
    enabled_reflect = next(
        item for item in enabled.tools if item["function"]["name"] == "reflect"
    )
    assert "proof_plan" not in disabled_reflect["function"]["parameters"]["properties"]
    assert "proof_plan" in enabled_reflect["function"]["parameters"]["properties"]

    invocation = ProviderToolInvocation(
        name="reflect",
        arguments={
            "reflection": "Propose proof tree.",
            "proof_plan": plan_payload,
        },
    )
    with pytest.raises(ModelProtocolError, match="only enabled"):
        disabled.action_from_call(invocation)

    action = enabled.action_from_call(invocation)
    assert action["kind"] == "reflect"
    assert action["arguments"]["proof_plan"]["nodes"][0]["label"] == (
        "Prove the web objective"
    )
    name, history_arguments = enabled.history_invocation(action)
    assert name == "reflect"
    assert history_arguments["proof_plan"]["nodes"][0]["label"] == (
        "Prove the web objective"
    )

    invalid = ProviderToolInvocation(
        name="reflect",
        arguments={
            "reflection": "Invalid plan.",
            "proof_plan": {"nodes": [{"label": "only", "parent": "missing"}]},
        },
    )
    with pytest.raises(ModelProtocolError, match="invalid proof_plan"):
        enabled.action_from_call(invalid)


def test_model_current_state_includes_bounded_proof_frontier_without_internal_ids() -> None:
    calls: list[dict[str, Any]] = []

    class Provider:
        def chat(self, messages, **kwargs):
            calls.append({"messages": messages, **kwargs})
            call = {
                "id": "call_finish",
                "type": "function",
                "function": {
                    "name": "finish",
                    "arguments": json.dumps({"message": "done"}),
                },
            }
            return SimpleNamespace(
                message={"content": "", "tool_calls": [call]},
                tool_calls=(call,),
                usage={},
            )

    context = RuntimeV3ContextBuilder().build(
        run_id="run-proof-search",
        step=3,
        task=_task(),
        observations=(
            _observation(
                0,
                evidence=(
                    _evidence(
                        "evidence-http-current",
                        "obs-proof-search-0",
                        "http_response",
                        "HTTP response captured",
                    ),
                ),
            ),
        ),
        capabilities=(),
        transcript=_plan_transcript(_plan_payload()),
    )
    OpenAICompatibleModelCall(
        Provider(),
        provider_identity="fixture-provider",
        model_identity="fixture-model",
    )(context, ())

    current = json.loads(
        calls[0]["messages"][-1]["content"].removeprefix("Current state: ")
    )
    assert current["proof_frontier"] == [
        {
            "label": "Accepted finding",
            "relation": "leaf",
            "status": "open",
            "next_check": "Obtain an accepted evidence-bound finding for this proof branch.",
        },
        {
            "label": "Impact evidence",
            "relation": "leaf",
            "status": "open",
            "next_check": "Collect verified impact_proof evidence for this proof branch.",
        },
    ]
    rendered = json.dumps(current, ensure_ascii=False)
    assert "evidence-http-current" not in rendered
    assert "obs-proof-search-0" not in rendered
    reflect_tool = next(
        item
        for item in calls[0]["tools"]
        if item["function"]["name"] == "reflect"
    )
    assert "proof_plan" in reflect_tool["function"]["parameters"]["properties"]


def test_proof_plan_evidence_signal_is_bound_to_node_target() -> None:
    builder = RuntimeV3ContextBuilder(
        recent_observation_limit=6,
        evidence_pointer_limit=4,
    )
    plan = {
        "revision": 1,
        "nodes": [
            {"label": "Root", "parent": ""},
            {
                "label": "Collect branch A evidence",
                "parent": "Root",
                "target": "http://a.test",
                "verification_signal": "evidence:http_response",
            },
        ],
    }
    wrong_evidence = EvidenceRef(
        evidence_id="evidence-b",
        observation_id="obs-b",
        kind="http_response",
        summary="HTTP response from branch B",
        target="http://b.test",
    )
    wrong_observation = Observation(
        observation_id="obs-b",
        run_id="run-proof-search",
        step=0,
        kind="tool_result",
        status="ok",
        source_capability="fixture.read",
        trust_level="capability",
        summary="response from B",
        target="http://b.test",
        evidence_refs=(wrong_evidence,),
    )
    transcript = _plan_transcript(plan)

    before = builder.build(
        run_id="run-proof-search",
        step=2,
        task=_task(),
        observations=(wrong_observation,),
        capabilities=(),
        transcript=transcript,
    )
    assert any(
        item.label == "Collect branch A evidence"
        for item in before.workboard.proof_frontier
    )

    correct_evidence = wrong_evidence.model_copy(
        update={"evidence_id": "evidence-a", "observation_id": "obs-a", "target": "http://a.test"}
    )
    correct_observation = wrong_observation.model_copy(
        update={
            "observation_id": "obs-a",
            "step": 1,
            "target": "http://a.test",
            "evidence_refs": (correct_evidence,),
        }
    )
    after = builder.build(
        run_id="run-proof-search",
        step=3,
        task=_task(),
        observations=(wrong_observation, correct_observation),
        capabilities=(),
        transcript=transcript,
    )
    assert not any(
        item.label == "Collect branch A evidence"
        for item in after.workboard.proof_frontier
    )


def test_platform_derives_obligation_frontier_without_model_plan() -> None:
    context = RuntimeV3ContextBuilder().build(
        run_id="run-proof-search",
        step=1,
        task=_task(),
        observations=(_observation(0, summary="no evidence yet"),),
        capabilities=(),
    )

    assert context.workboard.proof_frontier
    assert any(
        "Required evidence" in item.label or "evidence" in item.label.casefold()
        for item in context.workboard.proof_frontier
    )
    assert any(
        "submit a bounded AND/OR proof_plan" in item
        for item in context.guidance
    )


def test_proof_graph_selection_keeps_supporting_observation_for_evidence() -> None:
    policy = {
        "mode": "proof_graph",
        "max_evidence": 1,
        "max_observations": 2,
        "recent_tail": 1,
        "max_facts": 2,
        "max_checks": 2,
    }
    task = _task().model_copy(
        update={"metadata": {"context_selection_policy": policy}}
    )
    evidence = EvidenceRef(
        evidence_id="evidence-early",
        observation_id="obs-proof-search-0",
        kind="official_evaluator_result",
        summary="official confirmed evidence",
        target="http://target.test",
    )
    observations = (
        _observation(
            0,
            kind="evaluator",
            summary="official result",
            evidence=(evidence,),
        ),
        *[
            _observation(index, summary=f"noise {index}")
            for index in range(1, 6)
        ],
    )
    context = RuntimeV3ContextBuilder().build(
        run_id="run-proof-search",
        step=7,
        task=task,
        observations=observations,
        capabilities=(),
    )

    summaries = [item["summary"] for item in context.latest_observations]
    assert "official result" in summaries
    assert any(
        item.get("summary") == "official confirmed evidence"
        for item in context.evidence_pointers
    )
