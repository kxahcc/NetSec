from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import RuntimeV3ContextBuilder  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ArtifactRef,
    CapabilityDescriptor,
    CapabilityPreflightItem,
    CapabilityProviderKind,
    EvidenceRef,
    Observation,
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
    assert first.guidance == ("No capability provider is available for the active task.",)
    assert all("target" == item["trust_level"] for item in second.latest_observations)


def test_evidence_pointer_is_redacted_and_keeps_provenance() -> None:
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

    assert context.evidence_pointers[0]["observation_id"] == "obs-1"
    assert context.evidence_pointers[0]["trust_level"] == "target"
    assert "super-secret" not in str(context.model_dump(mode="json"))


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
    assert context.latest_observations[0]["artifact_ids"] == ("artifact-1",)
    assert context.evidence_pointers[0]["artifact_id"] == "artifact-1"
    assert context.history[0]["output_excerpt"] == "HTTP 200\nproof-marker"
    assert context.history[0]["evidence_ids"] == ("evidence-1",)
    assert context.history[0]["artifact_ids"] == ("artifact-1",)


def test_context_exposes_capability_health_without_hiding_unavailable_work() -> None:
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
    assert "native.nmap_scan: unavailable" in context.guidance[0]
    assert "nmap" in context.guidance[0]


def test_context_guides_model_through_pending_mutation_cleanup() -> None:
    context = RuntimeV3ContextBuilder().build(
        run_id="run-cleanup",
        step=2,
        task=TaskSpec(task_id="task-cleanup", objective="Restore the target."),
        observations=(),
        capabilities=(),
        pending_mutation_ids=("mutation-1",),
    )

    assert any(
        "mutation.verify_cleanup" in item and "cleanup_for" in item
        for item in context.guidance
    )
