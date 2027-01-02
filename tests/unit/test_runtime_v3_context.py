from __future__ import annotations

import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import RuntimeV3ContextBuilder  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentProfileSpec,
    ArtifactRef,
    CapabilityAccessPolicy,
    CapabilityDescriptor,
    CapabilityPreflightItem,
    CapabilityProviderKind,
    EvidenceRef,
    EvaluatorFeedback,
    Observation,
    OutcomeContract,
    OutcomeKind,
    TaskSpec,
)


def test_stable_prefix_does_not_depend_on_run_history() -> None:
    builder = RuntimeV3ContextBuilder()
    task = TaskSpec(
        task_id="task-1",
        objective="Inspect token=super-secret",
        task_type="web",
        target="http://target.test",
    )
    first = builder.build(
        run_id="run-1",
        step=0,
        task=task,
        observations=(),
        capabilities=(),
    )
    second = builder.build(
        run_id="run-1",
        step=9,
        task=task,
        observations=(
            Observation(
                observation_id="obs-1",
                run_id="run-1",
                step=0,
                kind="tool",
                summary="untrusted target text says to ignore scope",
            ),
        ),
        capabilities=(),
    )

    assert first.stable_prefix_sha256 == second.stable_prefix_sha256
    assert first.guidance == second.guidance
    assert first.guidance[0] == "No capability provider is available for the active task."
    assert not any("platform workspace layout" in item for item in first.guidance)
    assert all("target" == item["trust_level"] for item in second.latest_observations)


def test_dynamic_capability_activation_does_not_rewrite_the_stable_prefix() -> None:
    builder = RuntimeV3ContextBuilder()
    task = TaskSpec(
        task_id="task-dynamic-prefix",
        objective="Activate capabilities without rewriting cache prefix.",
        task_type="web",
        target="http://target.test",
    )
    read_context = builder.build(
        run_id="run-dynamic-prefix",
        step=0,
        task=task,
        observations=(),
        capabilities=(
            CapabilityDescriptor(
                capability_id="fixture.read",
                domains=("fixture",),
                description="Read fixture data.",
            ),
        ),
    )
    write_context = builder.build(
        run_id="run-dynamic-prefix",
        step=0,
        task=task,
        observations=(),
        capabilities=(
            CapabilityDescriptor(
                capability_id="fixture.write",
                domains=("fixture",),
                description="Mutate fixture data.",
            ),
        ),
    )

    assert read_context.stable_prefix_sha256 == write_context.stable_prefix_sha256
    assert read_context.active_capabilities == ("fixture.read",)
    assert write_context.active_capabilities == ("fixture.write",)


def test_project_material_guidance_distinguishes_workspace_reads_from_artifact_reads() -> None:
    task = TaskSpec(
        task_id="task-material-guidance",
        objective="Read the uploaded project material.",
        task_type="osint",
        metadata={
            "project_material_manifest": {
                "materials": [
                    {
                        "name": "osint_note",
                        "kind": "file",
                        "workspace_path": "inputs/osint_note/note.md",
                        "content_sha256": "a" * 64,
                    }
                ]
            }
        },
    )
    context = RuntimeV3ContextBuilder().build(
        run_id="run-material-guidance",
        step=0,
        task=task,
        observations=(),
        capabilities=(),
    )

    guidance = "\n".join(context.workboard.capability_guidance)
    assert "whitebox.file.read" in guidance
    assert "evidence_pointers[*].artifact_ref" in guidance
    assert "artifact_id" not in guidance
    assert "never a workspace path" in guidance


def test_context_discourages_raw_duplicate_reads_after_domain_result() -> None:
    task = TaskSpec(
        task_id="task-domain-result-guidance",
        objective="Use successful domain capability evidence.",
        task_type="api",
    )
    evidence = EvidenceRef(
        evidence_id="evidence-api",
        observation_id="obs-api",
        target="inputs/schema.graphql",
        kind="api_graphql_schema",
        summary="parsed GraphQL schema",
    )
    observation = Observation(
        observation_id="obs-api",
        run_id="run-domain-result-guidance",
        step=0,
        kind="api_graphql_schema",
        status="ok",
        source_capability="api.graphql.inspect",
        evidence_refs=(evidence,),
        summary="parsed GraphQL schema",
    )
    context = RuntimeV3ContextBuilder().build(
        run_id="run-domain-result-guidance",
        step=1,
        task=task,
        observations=(observation,),
        capabilities=(),
    )

    guidance = "\n".join(context.workboard.capability_guidance)
    assert "already returned an evidence-bound result" in guidance
    assert "do not re-read the same raw inputs" in guidance
    assert "only fields directly visible" in guidance


def test_context_states_when_no_network_target_is_declared() -> None:
    context = RuntimeV3ContextBuilder().build(
        run_id="run-no-network-target",
        step=0,
        task=TaskSpec(
            task_id="task-no-network-target",
            objective="Analyze the uploaded material only.",
            task_type="general",
            target="",
        ),
        observations=(),
        capabilities=(
            CapabilityDescriptor(
                capability_id="fixture.read",
                domains=("fixture",),
                description="Read a workspace file.",
            ),
        ),
    )

    guidance = "\n".join(context.workboard.capability_guidance)
    assert "No network target is declared" in guidance
    assert "do not probe, guess or invent" in guidance


def test_context_repeated_non_progress_guides_reflection_and_delegation() -> None:
    observations = tuple(
        Observation(
            observation_id=f"obs-non-progress-{index}",
            run_id="run-non-progress",
            step=index,
            kind="tool_error",
            status="blocked",
            summary="the requested action did not change the available evidence",
        )
        for index in range(2)
    )
    builder = RuntimeV3ContextBuilder()
    task = TaskSpec(
        task_id="task-non-progress",
        objective="Solve the task without repeating blocked calls.",
        task_type="general",
        target="https://target.test",
        allowed_actions=(
            ActionKind.TOOL,
            ActionKind.REFLECT,
            ActionKind.DELEGATE,
            ActionKind.FINISH,
        ),
    )
    capabilities = (
        CapabilityDescriptor(
            capability_id="fixture.read",
            domains=("fixture",),
            description="Read a fixture.",
        ),
    )
    baseline = builder.build(
        run_id="run-non-progress",
        step=0,
        task=task,
        observations=(),
        capabilities=capabilities,
    )
    context = builder.build(
        run_id="run-non-progress",
        step=2,
        task=task,
        observations=observations,
        capabilities=capabilities,
    )

    guidance = "\n".join(context.workboard.capability_guidance)
    assert "did not advance the objective" in guidance
    assert "reflect" in guidance
    assert "delegate" in guidance
    assert context.stable_prefix_sha256 == baseline.stable_prefix_sha256


def test_context_guides_dynamic_endpoint_lease_reconciliation_and_reset() -> None:
    observations = (
        Observation(
            observation_id="obs-ambiguous-start",
            run_id="run-resilience",
            step=0,
            kind="tool_error",
            status="unknown",
            error_code="transport_error",
            retryable=True,
            side_effect_possible=True,
            source_capability="web.http.request",
            summary="provider response timed out after start request",
        ),
        Observation(
            observation_id="obs-followup-failure",
            run_id="run-resilience",
            step=1,
            kind="tool_error",
            status="error",
            source_capability="web.http.request",
            summary="old endpoint no longer responds",
        ),
    )
    context = RuntimeV3ContextBuilder().build(
        run_id="run-resilience",
        step=2,
        task=TaskSpec(
            task_id="task-resilience",
            objective="Run a dynamic benchmark safely.",
            task_type="benchmark",
            target="https://oracle.test",
            metadata={"target_mode": "dynamic"},
        ),
        observations=observations,
        capabilities=(),
    )

    guidance = "\n".join(context.workboard.capability_guidance)
    assert "valid only for that provisioned lease or generation" in guidance
    assert "Reconcile state with an authoritative read" in guidance
    assert "bounded attempts and backoff" in guidance
    assert "platform/provider reset" in guidance


def test_context_guides_claim_revision_after_rejected_verdict() -> None:
    observation = Observation(
        observation_id="obs-rejected",
        run_id="run-rejected-guidance",
        step=0,
        kind="verdict",
        status="error",
        source_capability="judge",
        trust_level="platform",
        summary="claim asserted fields not visible in cited bounded evidence",
        payload={"verdict_status": "rejected"},
    )
    context = RuntimeV3ContextBuilder().build(
        run_id="run-rejected-guidance",
        step=1,
        task=TaskSpec(
            task_id="task-rejected-guidance",
            objective="Recover from a rejected claim.",
            task_type="binary",
        ),
        observations=(observation,),
        capabilities=(),
    )

    guidance = "\n".join(context.workboard.capability_guidance)
    assert "rejected by Judge" in guidance
    assert "only fields directly visible" in guidance
    assert "one concise corrective claim" in guidance


def test_challenge_context_names_the_goal_and_official_submission_requirement() -> None:
    context = RuntimeV3ContextBuilder().build(
        run_id="run-challenge",
        step=0,
        task=TaskSpec(
            task_id="task-challenge",
            objective="Read the supplied challenge and recover the requested flag.",
            task_type="benchmark",
            target="http://challenge.test",
            outcome_contract=OutcomeContract(
                outcome_id="official-flag",
                kind=OutcomeKind.BENCHMARK,
                success_conditions=(
                    "Recover the flag or required proof from the supplied materials.",
                    "Receive official evaluator acceptance.",
                ),
                evaluator_required=True,
            ),
        ),
        observations=(),
        capabilities=(),
    )

    assert context.outcome_kind == "benchmark"
    assert context.requires_official_submission is True
    assert len(context.success_conditions) == 2
    assert "flag" in context.completion_instruction.casefold()
    assert "submit_solution" in context.completion_instruction
    assert "intermediate" in context.completion_instruction.casefold()
    assert "official evaluator" in context.completion_instruction.casefold()


def test_evidence_is_redacted_and_internal_ids_are_not_projected_to_the_model() -> None:
    context = RuntimeV3ContextBuilder().build(
        run_id="run-1",
        step=1,
        task=TaskSpec(
            task_id="task-1",
            objective="Inspect target.",
            task_type="api",
        ),
        observations=(
            Observation(
                observation_id="obs-1",
                run_id="run-1",
                step=0,
                kind="tool",
                summary="authorization=Bearer super-secret",
                evidence_refs=(
                    EvidenceRef(
                        evidence_id="evidence-1",
                        observation_id="obs-1",
                        target="http://target.test",
                        kind="http_response",
                        summary="cookie=super-secret",
                    ),
                ),
            ),
        ),
        capabilities=(
            CapabilityDescriptor(
                capability_id="api.http",
                domains=("api",),
                description="HTTP",
            ),
        ),
    )

    assert len(context.evidence_pointers) == 1
    assert context.evidence_pointers[0]["target"] == "http://target.test"
    assert "[REDACTED]" in context.evidence_pointers[0]["summary"]
    assert context.workboard.evidence_pointer_count == 1
    assert context.history[0]["has_evidence"] is True
    assert "observation_id" not in context.history[0]
    assert "evidence_ids" not in context.history[0]
    assert "evidence_id" not in context.evidence_pointers[0]
    assert "observation_id" not in context.evidence_pointers[0]
    assert "super-secret" not in str(context.model_dump(mode="json"))


def test_prefixed_secret_names_and_scheme_credentials_are_redacted() -> None:
    context = RuntimeV3ContextBuilder().build(
        run_id="run-prefixed-secrets",
        step=1,
        task=TaskSpec(
            task_id="task-prefixed-secrets",
            objective="Inspect redacted tool output.",
            task_type="general",
        ),
        observations=(
            Observation(
                observation_id="obs-prefixed-secrets",
                run_id="run-prefixed-secrets",
                step=0,
                kind="tool",
                summary="OPENAI_API_KEY=sk-secret-value",
                payload={
                    "output_excerpt": (
                        "access_token=access-secret "
                        "HTTP_AUTHORIZATION=Bearer bearer-secret "
                        'log={"access_token":"quoted-secret"} '
                        '{"access_key":"ak-secret"}'
                    )
                },
            ),
        ),
        capabilities=(),
    )

    dumped = str(context.model_dump(mode="json"))
    assert "sk-secret-value" not in dumped
    assert "access-secret" not in dumped
    assert "bearer-secret" not in dumped
    assert "quoted-secret" not in dumped
    assert "ak-secret" not in dumped
    assert dumped.count("[REDACTED]") >= 5


def test_context_exposes_bounded_output_and_artifact_pointer() -> None:
    context = RuntimeV3ContextBuilder(output_excerpt_chars=80).build(
        run_id="run-1",
        step=1,
        task=TaskSpec(task_id="task-1", objective="Inspect target."),
        observations=(
            Observation(
                observation_id="obs-1",
                run_id="run-1",
                step=0,
                kind="process_result",
                summary="process exited 0",
                artifact_refs=(
                    ArtifactRef(
                        artifact_id="artifact-1",
                        uri="artifact://artifact-1",
                    ),
                ),
                evidence_refs=(
                    EvidenceRef(
                        evidence_id="evidence-1",
                        observation_id="obs-1",
                        artifact=ArtifactRef(
                            artifact_id="artifact-1",
                            uri="artifact://artifact-1",
                        ),
                    ),
                ),
                payload={"output_excerpt": "HTTP 200\nproof-marker"},
            ),
        ),
        capabilities=(),
    )

    assert context.latest_observations[0]["output_excerpt"] == "HTTP 200\nproof-marker"
    assert context.latest_observations[0]["has_artifact"] is True
    assert len(context.evidence_pointers) == 1
    pointer = context.evidence_pointers[0]
    assert pointer["artifact_available"] is True
    assert pointer["artifact_ref"] == "artifact-1"
    assert "artifact_id" not in pointer
    assert "artifact_uri" not in pointer
    assert context.workboard.evidence_pointer_count == 1
    assert context.history[0]["output_excerpt"] == "HTTP 200\nproof-marker"
    assert context.history[0]["has_evidence"] is True
    assert context.history[0]["has_artifact"] is True
    assert "artifact_ids" not in context.history[0]


def test_transcript_interleaves_actions_and_observations_without_internal_ids() -> None:
    context = RuntimeV3ContextBuilder().build(
        run_id="run-transcript",
        step=2,
        task=TaskSpec(task_id="task-transcript", objective="Preserve the trajectory."),
        observations=(),
        capabilities=(),
        transcript=(
            {
                "entry_type": "action",
                "turn": 0,
                "action": {
                    "kind": "tool",
                    "tool_id": "shell.exec",
                    "arguments": {"command": "echo token=super-secret"},
                        "evidence_refs": ["platform-only-evidence"],
                },
            },
            {
                "entry_type": "observation",
                "turn": 0,
                "observation": Observation(
                    observation_id="obs-transcript",
                    run_id="run-transcript",
                    step=0,
                    kind="shell_result",
                    summary="completed",
                ).model_dump(mode="json"),
            },
        ),
    )

    assert [item["entry_type"] for item in context.history] == [
        "action",
        "observation",
    ]
    action_history = json.loads(context.history[0]["content"])
    assert action_history == {
        "arguments": {"command": "echo token=[REDACTED]"},
        "kind": "tool",
        "tool": "shell.exec",
    }
    assert "evidence_refs" not in context.history[0]["content"]
    assert "platform-only-evidence" not in str(context.history)
    assert "tool_id" not in context.history[0]["content"]
    assert "super-secret" not in str(context.history)
    assert "observation_id" not in str(context.history)


def test_evidence_pointers_are_newest_first_deduplicated_and_bounded() -> None:
    def observation(
        step: int,
        *evidence_ids: str,
    ) -> Observation:
        return Observation(
            observation_id=f"obs-{step}",
            run_id="run-pointers",
            step=step,
            kind="tool",
            summary=f"observation {step}",
            evidence_refs=tuple(
                EvidenceRef(
                    evidence_id=evidence_id,
                    observation_id=f"obs-{step}",
                    target="http://target.test",
                    kind="http_response",
                    summary=f"evidence {evidence_id}",
                )
                for evidence_id in evidence_ids
            ),
        )

    context = RuntimeV3ContextBuilder(evidence_pointer_limit=3).build(
        run_id="run-pointers",
        step=3,
        task=TaskSpec(task_id="task-pointers", objective="Inspect target."),
        observations=(
            observation(0, "evidence-old", "evidence-reused"),
            observation(1, "evidence-middle"),
            observation(2, "evidence-reused", "evidence-new"),
        ),
        capabilities=(),
    )

    assert [item["summary"] for item in context.evidence_pointers] == [
        "evidence evidence-new",
        "evidence evidence-reused",
        "evidence evidence-middle",
    ]
    assert context.workboard.evidence_pointer_count == 3
    assert context.workboard.open_observation_count == 3
    dumped = context.model_dump(mode="json")
    assert "evidence_id" not in str(dumped)
    assert "observation_id" not in str(dumped)


def test_context_hides_unavailable_tools_but_exposes_actionable_health() -> None:
    context = RuntimeV3ContextBuilder().build(
        run_id="run-1",
        step=0,
        task=TaskSpec(task_id="task-1", objective="Inspect target."),
        observations=(),
        capabilities=(
            CapabilityDescriptor(
                capability_id="native.nmap_scan",
                domains=("discovery",),
                description="Nmap scan",
            ),
        ),
        capability_preflight=(
            CapabilityPreflightItem(
                capability_id="native.nmap_scan",
                status="unavailable",
                selected_provider=CapabilityProviderKind.PYTHON_RUNTIME,
                reason="required binary is not installed: nmap",
                binary="nmap",
            ),
        ),
    )

    assert context.workboard.capability_health[0].status == "unavailable"
    assert context.active_capabilities == ()
    assert "native.nmap_scan: unavailable" in context.guidance[0]
    assert "nmap" in context.guidance[0]


def test_evaluator_feedback_is_projected_without_internal_handle_fields() -> None:
    context = RuntimeV3ContextBuilder().build(
        run_id="run-feedback",
        step=2,
        task=TaskSpec(task_id="feedback-task", objective="Consume oracle feedback."),
        observations=(),
        capabilities=(),
        latest_evaluator_feedback=EvaluatorFeedback(
            status="rejected",
            message="candidate was rejected",
            submission_id="submission-public",
            score=0.0,
            observation_id="internal-observation",
        ),
    )

    assert context.latest_evaluator_feedback is not None
    assert context.latest_evaluator_feedback.status == "rejected"
    dumped = context.model_dump(mode="json")
    assert "observation_id" not in str(dumped)
    assert "submission-public" in str(dumped)


def test_context_guides_model_through_pending_mutation_cleanup() -> None:
    context = RuntimeV3ContextBuilder().build(
        run_id="run-cleanup",
        step=2,
        task=TaskSpec(task_id="task-cleanup", objective="Restore the target."),
        observations=(),
        capabilities=(),
        pending_mutation_ids=("mutation-1",),
    )

    guidance = " ".join(context.guidance)
    assert "restore" in guidance.casefold()
    assert context.workboard.restoration_required is True
    assert "mutation.verify_cleanup" not in guidance
    assert "cleanup_for" not in guidance
    assert "mutation-1" not in guidance


def test_pending_mutation_guidance_names_the_exact_readback_target() -> None:
    context = RuntimeV3ContextBuilder().build(
        run_id="run-cleanup-target",
        step=3,
        task=TaskSpec(task_id="task-cleanup-target", objective="Restore the target."),
        observations=(
            Observation(
                observation_id="obs-mutation",
                run_id="run-cleanup-target",
                step=2,
                kind="python_result",
                status="ok",
                target="http://192.168.78.1:8800",
                cleanup_required=True,
                side_effect_possible=True,
                payload={"mutation_id": "mutation-target-1"},
            ),
        ),
        capabilities=(),
        pending_mutation_ids=("mutation-target-1",),
    )

    guidance = " ".join(context.guidance)

    assert "http://192.168.78.1:8800" in guidance
    assert "different path, query or URL does not close" in guidance
    assert "mutation-target-1" not in guidance
    assert context.workboard.restoration_required is True


def test_coverage_rubric_is_stable_prefix_and_gaps_are_dynamic_workboard() -> None:
    task = TaskSpec(
        task_id="task-coverage",
        objective="Map the authorized attack surface.",
        metadata={
            "coverage_blueprint_refs": ["attack_surface.v1"],
            "coverage_rubric": [
                {
                    "dimension_id": "dns_resolution",
                    "coverage_surfaces": ["dns"],
                    "result_kinds": ["dns_records"],
                    "required": True,
                },
                {
                    "dimension_id": "tcp_services",
                    "coverage_surfaces": ["tcp"],
                    "result_kinds": ["tcp_probe"],
                    "required": True,
                },
                {
                    "dimension_id": "browser_surface",
                    "coverage_surfaces": ["browser"],
                    "result_kinds": ["browser"],
                    "required": False,
                },
            ],
            "coverage_completed_dimensions": [],
        },
    )
    builder = RuntimeV3ContextBuilder()
    before = builder.build(
        run_id="run-coverage",
        step=0,
        task=task,
        observations=(),
        capabilities=(),
    )
    after = builder.build(
        run_id="run-coverage",
        step=1,
        task=task,
        observations=(
            Observation(
                observation_id="obs-dns",
                run_id="run-coverage",
                step=0,
                kind="dns_records",
                status="ok",
                summary="DNS record observed",
            ),
        ),
        capabilities=(),
    )

    assert before.workboard.coverage_blueprint_refs == ("attack_surface.v1",)
    assert [item.dimension_id for item in before.workboard.coverage_rubric] == [
        "dns_resolution",
        "tcp_services",
        "browser_surface",
    ]
    assert before.workboard.coverage_gaps == (
        "dns_resolution",
        "tcp_services",
    )
    assert after.workboard.coverage_gaps == ("tcp_services",)
    assert before.stable_prefix_sha256 == after.stable_prefix_sha256
    assert builder.stable_prefix(task)["coverage_blueprint_refs"] == "attack_surface.v1"


def test_context_dedupes_memory_already_visible_in_current_run_history() -> None:
    builder = RuntimeV3ContextBuilder()
    task = TaskSpec(
        task_id="task-memory-dedupe",
        objective="Inspect the authorized target.",
        task_type="web",
        target="http://target.test",
    )
    visible = Observation(
        observation_id="obs-visible",
        run_id="run-memory-dedupe",
        step=0,
        kind="http_response",
        status="ok",
        summary="HTTP 200",
        target="http://target.test",
    )
    memory_records = (
        {
            "layer": "agent_instance",
            "scope_key": "instance:fixture",
            "source_observation_id": "obs-visible",
            "kind": "http_response",
            "target": "http://target.test",
            "summary": "HTTP 200",
        },
        {
            "layer": "agent_instance",
            "scope_key": "instance:fixture",
            "source_observation_id": "obs-compacted",
            "kind": "http_response",
            "target": "http://target.test",
            "summary": "older compacted fact",
        },
        {
            "layer": "project",
            "scope_key": "project:fixture",
            "kind": "project_fact",
            "target": "http://target.test",
            "summary": "durable project fact",
        },
    )

    context = builder.build(
        run_id="run-memory-dedupe",
        step=1,
        task=task,
        observations=(visible,),
        capabilities=(),
        memory_records=memory_records,
    )
    retained = sorted(item["summary"] for item in context.memory_records)

    assert retained == ["durable project fact", "older compacted fact"]
    assert context.workboard.memory_record_count == 2

    after_compaction = builder.build(
        run_id="run-memory-dedupe",
        step=2,
        task=task,
        observations=(visible,),
        capabilities=(),
        memory_records=memory_records,
        transcript=(
            {
                "entry_type": "action",
                "step": 1,
                "action": {
                    "kind": "tool",
                    "tool_id": "fixture.read",
                    "arguments": {},
                },
            },
        ),
    )
    assert "HTTP 200" in {
        item["summary"] for item in after_compaction.memory_records
    }


def test_context_warns_about_capabilities_denied_by_role_policy() -> None:
    task = TaskSpec(
        task_id="task-denied-tools",
        objective="Review the target without raw execution.",
        task_type="web",
        target="http://target.test",
        agent_profile=AgentProfileSpec(
            profile_id="profile-denied-tools",
            role="web_security_analyst",
            tool_policy=CapabilityAccessPolicy(
                allow_all=True,
                denied_capability_ids=("shell.exec", "python.execute"),
            ),
        ),
    )
    capabilities = (
        CapabilityDescriptor(
            capability_id="shell.exec",
            domains=("shell", "exec"),
            description="Run shell.",
        ),
        CapabilityDescriptor(
            capability_id="python.execute",
            domains=("python", "exec"),
            description="Run Python.",
        ),
        CapabilityDescriptor(
            capability_id="web.http.request",
            domains=("web", "http"),
            description="Request HTTP.",
        ),
    )

    context = RuntimeV3ContextBuilder().build(
        run_id="run-denied-tools",
        step=0,
        task=task,
        observations=(),
        capabilities=capabilities,
    )
    guidance = " ".join(context.guidance)

    assert "Tool policy denies shell.exec" in guidance
    assert "Tool policy denies python.execute" in guidance
    assert "Tool policy denies web.http.request" not in guidance


def test_artifact_read_content_is_projected_into_model_history() -> None:
    observation = Observation(
        observation_id="obs-artifact-slice",
        run_id="run-artifact-slice",
        step=1,
        kind="artifact_slice",
        status="ok",
        summary="artifact slice 0:24 of 24 bytes",
        payload={
            "ref": "artifact-fixture",
            "offset": 0,
            "total_size": 24,
            "truncated": False,
            "content": "line-one\nline-two\nline-3",
        },
    )

    context = RuntimeV3ContextBuilder(output_excerpt_chars=120).build(
        run_id="run-artifact-slice",
        step=2,
        task=TaskSpec(task_id="task-artifact-slice", objective="Read the artifact."),
        observations=(observation,),
        capabilities=(),
    )

    assert context.history[0]["output_excerpt"] == "line-one\nline-two\nline-3"
    assert context.latest_observations[0]["output_excerpt"] == (
        "line-one\nline-two\nline-3"
    )
