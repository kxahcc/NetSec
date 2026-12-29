from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.harness.context import RuntimeV3ContextBuilder  # noqa: E402
from agent.harness.harness_context import build_context_metric_sample  # noqa: E402
from agent.harness.proof_graph import build_proof_graph  # noqa: E402
from netsec_control_plane.runtime_v3_model_runtime import (  # noqa: E402
    OpenAICompatibleModelCall,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ArtifactRef,
    EvaluatorFeedback,
    EvaluatorReceipt,
    EvidenceRef,
    Observation,
    OutcomeContract,
    OutcomeKind,
    TaskSpec,
)


def _policy(**overrides: Any) -> dict[str, Any]:
    policy: dict[str, Any] = {
        "mode": "proof_graph",
        "max_evidence": 4,
        "max_observations": 6,
        "recent_tail": 2,
        "max_facts": 4,
        "max_checks": 4,
    }
    policy.update(overrides)
    return policy


def _task(
    *,
    policy: dict[str, Any] | None = None,
    outcome: OutcomeContract | None = None,
    metadata: dict[str, Any] | None = None,
    task_type: str = "general",
) -> TaskSpec:
    combined = dict(metadata or {})
    if policy is not None:
        combined["context_selection_policy"] = policy
    return TaskSpec(
        task_id="task-proof-graph",
        agent_instance_id="agent-root",
        objective="Prove the task outcome with bounded evidence.",
        task_type=task_type,
        target="http://target.test",
        outcome_contract=outcome,
        metadata=combined,
    )


def _evidence(
    evidence_id: str,
    observation_id: str,
    *,
    kind: str,
    summary: str,
    target: str = "http://target.test",
    artifact: ArtifactRef | None = None,
) -> EvidenceRef:
    return EvidenceRef(
        evidence_id=evidence_id,
        observation_id=observation_id,
        kind=kind,
        summary=summary,
        target=target,
        artifact=artifact,
    )


def _observation(
    index: int,
    *,
    kind: str = "tool_result",
    status: str = "ok",
    summary: str | None = None,
    evidence: tuple[EvidenceRef, ...] = (),
    payload: dict[str, Any] | None = None,
    source_capability: str = "fixture.read",
    trust_level: str = "capability",
    target: str = "http://target.test",
) -> Observation:
    return Observation(
        observation_id=f"obs-proof-{index}",
        run_id="run-proof",
        step=index,
        kind=kind,
        status=status,
        source_capability=source_capability,
        trust_level=trust_level,
        summary=summary or f"observation {index}",
        target=target,
        evidence_refs=evidence,
        payload=dict(payload or {}),
    )


def test_legacy_policy_preserves_newest_first_evidence_and_empty_proof_fields() -> None:
    observations = tuple(
        _observation(
            index,
            evidence=(
                _evidence(
                    f"evidence-{index}",
                    f"obs-proof-{index}",
                    kind="http_response",
                    summary=f"evidence {index}",
                ),
            ),
        )
        for index in range(4)
    )
    context = RuntimeV3ContextBuilder(
        recent_observation_limit=2,
        evidence_pointer_limit=3,
    ).build(
        run_id="run-proof",
        step=4,
        task=_task(),
        observations=observations,
        capabilities=(),
    )

    assert [item["summary"] for item in context.evidence_pointers] == [
        "evidence 3",
        "evidence 2",
        "evidence 1",
    ]
    assert len(context.latest_observations) == 2
    assert context.workboard.proof_selection_mode == "legacy"
    assert context.workboard.open_requirements == ()
    assert context.workboard.verified_facts == ()
    assert context.workboard.proof_node_count == 0


def test_proof_graph_keeps_early_verified_evidence_against_later_noise() -> None:
    required = OutcomeContract(
        outcome_id="web-proof",
        kind=OutcomeKind.WEB,
        required_evidence_kinds=("http_response", "impact_proof"),
    )
    task = _task(policy=_policy(), outcome=required, task_type="web")
    critical_evidence = _evidence(
        "evidence-http-critical",
        "obs-proof-0",
        kind="http_response",
        summary="Verified login bypass response",
    )
    observations: list[Observation] = [
        _observation(0, evidence=(critical_evidence,)),
        _observation(
            1,
            kind="verdict",
            trust_level="platform",
            summary="Accepted finding: login bypass proven.",
            evidence=(
                critical_evidence.model_copy(
                    update={"observation_id": "obs-proof-1"}
                ),
            ),
            payload={"canonical_finding_id": "finding-login-bypass"},
        ),
    ]
    observations.extend(
        _observation(
            index,
            summary=f"noise {index}",
            evidence=(
                _evidence(
                    f"evidence-noise-{index}",
                    f"obs-proof-{index}",
                    kind="noise_artifact",
                    summary=f"noise evidence {index}",
                    artifact=ArtifactRef(
                        artifact_id=f"artifact-noise-{index}",
                        uri=f"artifact://noise/{index}",
                        media_type="text/plain",
                    ),
                ),
            ),
        )
        for index in range(2, 22)
    )

    builder = RuntimeV3ContextBuilder(
        recent_observation_limit=6,
        evidence_pointer_limit=4,
    )
    first = builder.build(
        run_id="run-proof",
        step=22,
        task=task,
        observations=tuple(observations),
        capabilities=(),
    )
    second = builder.build(
        run_id="run-proof",
        step=22,
        task=task,
        observations=tuple(observations),
        capabilities=(),
    )

    assert first.evidence_pointers[0]["summary"] == "Verified login bypass response"
    assert any(
        item["summary"] == "Accepted finding: login bypass proven."
        for item in first.latest_observations
    )
    assert any("impact_proof" in item for item in first.workboard.open_requirements)
    assert any("login bypass" in item.casefold() for item in first.workboard.verified_facts)
    assert first.workboard.proof_selection_mode == "proof_graph"
    assert first.workboard.proof_node_count > 0
    assert first.workboard.proof_edge_count > 0
    assert first.evidence_pointers == second.evidence_pointers
    assert first.latest_observations == second.latest_observations
    assert first.workboard == second.workboard
    assert len(first.history) == len(observations)
    legacy_task = task.model_copy(update={"metadata": {}})
    legacy_prefix = builder.build(
        run_id="run-proof",
        step=22,
        task=legacy_task,
        observations=tuple(observations),
        capabilities=(),
    ).stable_prefix_sha256
    assert first.stable_prefix_sha256 == legacy_prefix
    internal_ids = (
        "obs-proof-0",
        "evidence-http-critical",
        "finding-login-bypass",
    )
    rendered = str(first.workboard.model_dump(mode="json"))
    assert all(item not in rendered for item in internal_ids)


def test_proof_graph_partial_official_result_stays_open_until_complete() -> None:
    task = _task(
        policy=_policy(),
        outcome=OutcomeContract(
            outcome_id="benchmark-proof",
            kind=OutcomeKind.BENCHMARK,
            evaluator_required=True,
        ),
        task_type="benchmark",
    )
    partial_evidence = _evidence(
        "evidence-official-partial",
        "obs-proof-8",
        kind="official_evaluator_result",
        summary="official confirmation one",
        target="official-evaluator:fixture",
    )
    observations = tuple(
        [
            _observation(index, summary=f"attempt {index}")
            for index in range(8)
        ]
        + [
            _observation(
                8,
                kind="evaluator",
                source_capability="evaluator",
                trust_level="operator",
                summary="one of two results accepted",
                evidence=(partial_evidence,),
                payload={
                    "status": "accepted",
                    "accepted": True,
                    "completion": "partial",
                    "receipt": {
                        "disposition": "accepted",
                        "completion": "partial",
                        "completed_count": 1,
                        "total_count": 2,
                    },
                },
                target="official-evaluator:fixture",
            )
        ]
    )
    partial = EvaluatorFeedback(
        status="accepted",
        message="one of two results accepted",
        receipt=EvaluatorReceipt(
            evaluator_id="fixture-official",
            disposition="accepted",
            completion="partial",
            completed_count=1,
            total_count=2,
        ),
    )
    builder = RuntimeV3ContextBuilder(
        recent_observation_limit=6,
        evidence_pointer_limit=4,
    )
    partial_context = builder.build(
        run_id="run-proof",
        step=9,
        task=task,
        observations=observations,
        capabilities=(),
        latest_evaluator_feedback=partial,
    )

    assert any("1 of 2" in item for item in partial_context.workboard.open_requirements)
    assert any(
        "Official progress: 1 of 2" in item
        for item in partial_context.workboard.verified_facts
    )
    assert partial_context.workboard.proof_requirement_open_count >= 1

    complete = EvaluatorFeedback(
        status="accepted",
        message="all results accepted",
        receipt=EvaluatorReceipt(
            evaluator_id="fixture-official",
            disposition="accepted",
            completion="complete",
        ),
    )
    complete_context = builder.build(
        run_id="run-proof",
        step=10,
        task=task,
        observations=observations,
        capabilities=(),
        latest_evaluator_feedback=complete,
    )

    assert complete_context.workboard.open_requirements == ()
    assert complete_context.workboard.proof_requirement_open_count == 0
    assert complete_context.workboard.proof_requirement_satisfied_count == 1
    assert any(
        "accepted the complete result" in item
        for item in complete_context.workboard.verified_facts
    )


def test_proof_graph_tracks_required_evidence_coverage_and_cleanup() -> None:
    outcome = OutcomeContract(
        outcome_id="web-evidence",
        kind=OutcomeKind.WEB,
        required_evidence_kinds=("http_response", "impact_proof"),
        cleanup_required=True,
    )
    task = _task(
        policy=_policy(max_checks=8),
        outcome=outcome,
        task_type="web",
        metadata={
            "coverage_rubric": [
                {
                    "dimension_id": "authentication",
                    "coverage_surfaces": ["login"],
                    "result_kinds": ["auth_finding"],
                    "required": True,
                },
                {
                    "dimension_id": "data_access",
                    "coverage_surfaces": ["database"],
                    "result_kinds": ["data_finding"],
                    "required": True,
                },
            ]
        },
    )
    observations = (
        _observation(
            0,
            evidence=(
                _evidence(
                    "evidence-http",
                    "obs-proof-0",
                    kind="http_response",
                    summary="HTTP evidence captured",
                ),
            ),
        ),
        _observation(1, kind="auth_finding", summary="Authentication boundary observed"),
    )
    builder = RuntimeV3ContextBuilder(
        recent_observation_limit=6,
        evidence_pointer_limit=4,
    )
    before = builder.build(
        run_id="run-proof",
        step=2,
        task=task,
        observations=observations,
        capabilities=(),
        pending_mutation_ids=("mutation-secret-1",),
    )

    open_text = "\n".join(before.workboard.open_requirements)
    assert "impact_proof" in open_text
    assert "coverage gap: data_access" in open_text
    assert "pending mutation" in open_text
    assert "http_response" not in open_text
    assert "coverage gap: authentication" not in open_text
    assert "mutation-secret-1" not in str(before.workboard.model_dump(mode="json"))
    assert len(before.workboard.next_evidence_checks) >= 3
    pending_evidence = builder.build(
        run_id="run-proof",
        step=3,
        task=task,
        observations=observations
        + (
            _observation(
                2,
                status="pending",
                evidence=(
                    _evidence(
                        "evidence-impact-pending",
                        "obs-proof-2",
                        kind="impact_proof",
                        summary="Impact not yet confirmed",
                    ),
                ),
            ),
        ),
        capabilities=(),
    )
    assert "impact_proof" in "\n".join(pending_evidence.workboard.open_requirements)

    completed = observations + (
        _observation(
            2,
            evidence=(
                _evidence(
                    "evidence-impact",
                    "obs-proof-2",
                    kind="impact_proof",
                    summary="Impact readback confirmed",
                ),
            ),
        ),
        _observation(3, kind="data_finding", summary="Protected data access observed"),
    )
    after = builder.build(
        run_id="run-proof",
        step=4,
        task=task,
        observations=completed,
        capabilities=(),
    )

    assert after.workboard.open_requirements == ()
    assert after.workboard.proof_requirement_open_count == 0
    assert after.workboard.proof_requirement_satisfied_count == 2
    assert any("Impact readback" in item for item in after.workboard.verified_facts)


def test_proof_graph_prefers_current_target_generation_without_rewriting_old_one() -> None:
    task = _task(policy=_policy(max_evidence=1, max_observations=1, recent_tail=0))
    old_evidence = _evidence(
        "evidence-old-generation",
        "obs-proof-0",
        kind="http_response",
        summary="Old generation proof",
        target="http://10.0.0.5:8080",
    )
    new_evidence = _evidence(
        "evidence-current-generation",
        "obs-proof-11",
        kind="http_response",
        summary="Current generation proof",
        target="http://10.0.0.6:8080",
    )
    observations: list[Observation] = [
        _observation(
            0,
            kind="verdict",
            trust_level="platform",
            summary="Old accepted finding",
            evidence=(old_evidence,),
            payload={"target_generation": 1},
            target="http://10.0.0.5:8080",
        )
    ]
    observations.extend(
        _observation(
            index,
            summary=f"generation two noise {index}",
            payload={"target_generation": 2},
            target="http://10.0.0.6:8080",
        )
        for index in range(1, 11)
    )
    observations.append(
        _observation(
            11,
            kind="verdict",
            trust_level="platform",
            summary="Current accepted finding",
            evidence=(new_evidence,),
            payload={"target_generation": 2},
            target="http://10.0.0.6:8080",
        )
    )

    graph = build_proof_graph(task, tuple(observations))
    graph_evidence = {item.node_id: item for item in graph.nodes if item.kind == "evidence"}
    assert graph_evidence["ev:evidence-old-generation"].target == "http://10.0.0.5:8080"
    assert graph_evidence["ev:evidence-current-generation"].target == "http://10.0.0.6:8080"

    context = RuntimeV3ContextBuilder(
        recent_observation_limit=1,
        evidence_pointer_limit=1,
    ).build(
        run_id="run-proof",
        step=12,
        task=task,
        observations=tuple(observations),
        capabilities=(),
    )
    assert context.evidence_pointers[0]["summary"] == "Current generation proof"
    assert context.evidence_pointers[0]["target"] == "http://10.0.0.6:8080"


def test_invalid_proof_policy_falls_back_to_legacy_and_reports_generic_guidance() -> None:
    context = RuntimeV3ContextBuilder().build(
        run_id="run-proof",
        step=1,
        task=_task(
            policy={
                "mode": "proof_graph",
                "unexpected": "do-not-leak",
            }
        ),
        observations=(
            _observation(
                0,
                evidence=(
                    _evidence(
                        "evidence-invalid-policy",
                        "obs-proof-0",
                        kind="fixture",
                        summary="legacy evidence",
                    ),
                ),
            ),
        ),
        capabilities=(),
    )

    assert context.workboard.proof_selection_mode == "legacy"
    assert any("legacy context selection" in item for item in context.guidance)
    assert "do-not-leak" not in str(context.model_dump(mode="json"))
    assert context.evidence_pointers[0]["summary"] == "legacy evidence"


def test_context_sample_records_proof_graph_counts_without_content() -> None:
    task = _task(
        policy=_policy(),
        outcome=OutcomeContract(
            outcome_id="evidence-counts",
            kind=OutcomeKind.WEB,
            required_evidence_kinds=("http_response",),
        ),
        task_type="web",
    )
    context = RuntimeV3ContextBuilder().build(
        run_id="run-proof",
        step=1,
        task=task,
        observations=(
            _observation(
                0,
                evidence=(
                    _evidence(
                        "evidence-count",
                        "obs-proof-0",
                        kind="http_response",
                        summary="counted evidence",
                    ),
                ),
            ),
        ),
        capabilities=(),
    )
    sample = build_context_metric_sample(
        run_id="run-proof",
        task=task,
        context=context,
    )

    assert sample.context_selection_mode == "proof_graph"
    assert sample.proof_node_count == context.workboard.proof_node_count
    assert sample.proof_edge_count == context.workboard.proof_edge_count
    assert sample.proof_requirement_open_count == context.workboard.proof_requirement_open_count
    assert sample.proof_requirement_satisfied_count == (
        context.workboard.proof_requirement_satisfied_count
    )
    assert "counted evidence" not in sample.model_dump_json()


def test_model_runtime_exposes_public_proof_working_memory_without_internal_ids() -> None:
    calls: list[list[dict[str, Any]]] = []

    class Provider:
        def chat(self, messages, **kwargs):
            del kwargs
            calls.append(messages)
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

    task = _task(
        policy=_policy(),
        outcome=OutcomeContract(
            outcome_id="model-visible-proof",
            kind=OutcomeKind.WEB,
            required_evidence_kinds=("http_response", "impact_proof"),
        ),
        task_type="web",
    )
    context = RuntimeV3ContextBuilder().build(
        run_id="run-proof",
        step=2,
        task=task,
        observations=(
            _observation(
                0,
                kind="verdict",
                trust_level="platform",
                summary="Accepted proof that the protected endpoint is exposed.",
                evidence=(
                    _evidence(
                        "evidence-visible-proof",
                        "obs-proof-0",
                        kind="http_response",
                        summary="Observed protected response",
                    ),
                ),
                payload={"canonical_finding_id": "finding-visible-proof"},
            ),
        ),
        capabilities=(),
    )
    OpenAICompatibleModelCall(
        Provider(),
        provider_identity="fixture-provider",
        model_identity="fixture-model",
    )(context, ())

    current = json.loads(
        calls[0][-1]["content"].removeprefix("Current state: ")
    )
    assert current["open_requirements"] == list(context.workboard.open_requirements)
    assert current["verified_facts"] == list(context.workboard.verified_facts)
    assert current["next_evidence_checks"] == list(
        context.workboard.next_evidence_checks
    )
    assert any("impact_proof" in item for item in current["open_requirements"])
    rendered = json.dumps(current, ensure_ascii=False)
    assert "evidence-visible-proof" not in rendered
    assert "finding-visible-proof" not in rendered
    assert "obs-proof-0" not in rendered
