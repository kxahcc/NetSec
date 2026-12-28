from __future__ import annotations

import sys
from pathlib import Path

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    CapabilityProviderKind,
    EffectClass,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    ModelVisibleContext,
    Claim,
    TaskSpec,
    CapabilityDescriptor,
    Verdict,
    default_allowed_actions,
)
from agent.runtime import validate_action_registry  # noqa: E402


def test_runtime_v3_defaults_are_sqlite_and_knowledge_light() -> None:
    config = yaml.safe_load(
        (ROOT / "configs" / "runtime-v3" / "defaults.yaml").read_text(encoding="utf-8")
    )

    assert config["runtime"]["database"]["backend"] == "sqlite"
    assert config["runtime"]["environment"]["kind"] == "local_vm"
    assert config["runtime"]["environment"]["allow_provider_fallback"] is True
    assert config["runtime"]["memory"]["enabled"] is True
    assert config["runtime"]["memory"]["backend"] == "sqlite"
    assert config["runtime"]["packages"]["directory"] == "runtime/runtime-v3-packages"
    assert config["runtime"]["context"] == {
        "recent_observation_limit": 12,
        "evidence_pointer_limit": 24,
        "summary_chars": 800,
        "output_excerpt_chars": 600,
        "memory_record_limit": 8,
    }
    assert config["runtime"]["trigger_quotas"] == {
        "max_dispatches_per_day_global": 0,
        "max_active_dispatches_global": 0,
        "max_tokens_per_day_global": 0,
    }
    assert config["runtime"]["notifications"] == {
        "enabled": True,
        "retention_limit": 200,
    }
    assert config["runtime"]["capabilities"]["default_packs"] == [
        "web-api",
        "exec-whitebox",
        "crypto",
        "binary-re",
        "forensics",
        "host-ad",
        "ctf",
        "recon",
        "osint",
        "cloud",
        "repair",
        "vulnerability-discovery",
        "binary-pwn",
        "api-schema",
        "adversarial",
        "forensics-timeline",
        "osint-corroboration",
        "pwn-interactive",
        "adversarial-telemetry",
        "host-ad-deep",
        "api-graphql",
        "whitebox-sourcegraph",
        "binary-formats",
        "forensics-sqlite",
        "crypto-rsa",
        "cloud-iac",
        "repair-projectgraph",
        "host-ad-ldif",
        "supply-chain",
        "container-config",
        "mobile-apk",
        "forensics-disk",
        "api-contract",
        "forensics-browser",
        "host-baseline",
        "pwn-core",
        "recon-results",
        "vuln-reports",
        "forensics-artifacts",
        "repair-evidence",
        "recon-intel",
        "recon-active",
        "osint-registry",
        "api-transports",
        "crypto-analysis",
        "crypto-solvers",
        "host-ad-protocols",
        "reverse-depth",
        "vulnerability-active",
        "adversarial-live",
        "network-pivot",
    ]
    assert set(config["runtime"]) == {
        "environment",
        "database",
        "workspace",
        "packages",
        "project_materials",
        "memory",
        "artifacts",
        "context",
        "admission",
        "trigger_quotas",
        "notifications",
        "capabilities",
    }
    admission = config["runtime"]["admission"]
    assert admission["max_active_runs_global"] == 0
    assert admission["max_active_runs_per_project"] == 0
    assert admission["max_active_runs_per_session"] == 1
    assert config["runtime"]["project_materials"]["directory"] == "runtime/runtime-v3-project-materials"


def test_task_and_capability_contract_are_declarative() -> None:
    task = TaskSpec(
        task_id="task-1",
        objective="Recover the flag and submit it.",
        task_type="ctf",
        capability_packs=("shell", "files", "web"),
    )
    capability = CapabilityDescriptor(
        capability_id="web.http_probe",
        domains=("web", "api"),
        description="Issue an authorized HTTP request.",
        input_schema={"url": {"type": "string"}},
        effect_class=EffectClass.READ_ONLY,
        provider_chain=(
            CapabilityProviderKind.NATIVE_PROCESS,
            CapabilityProviderKind.PLATFORM_API,
            CapabilityProviderKind.PYTHON_RUNTIME,
        ),
    )
    environment = ExecutionEnvironmentSpec(
        environment_id="platform-sandbox-1",
        kind=ExecutionEnvironmentKind.PLATFORM_SANDBOX,
        supports_shell=True,
        supports_persistent_workspace=True,
    )

    assert task.task_type == "ctf"
    assert capability.provider_chain[0] == CapabilityProviderKind.NATIVE_PROCESS
    assert environment.kind == ExecutionEnvironmentKind.PLATFORM_SANDBOX
    assert capability.effect_class == EffectClass.READ_ONLY


def test_action_shapes_fail_closed() -> None:
    with pytest.raises(ValueError, match="tool action requires tool_id"):
        AgentAction(kind=ActionKind.TOOL)
    with pytest.raises(ValueError, match="submit_solution action requires solution"):
        AgentAction(kind=ActionKind.SUBMIT_SOLUTION)
    with pytest.raises(ValueError, match="at most 4000 characters"):
        AgentAction(
            kind=ActionKind.OBSERVATION,
            observation="x" * 4_001,
        )


def test_model_context_rejects_internal_control_keys_but_not_prose() -> None:
    ModelVisibleContext(
        run_id="run-1",
        step=1,
        objective="Find the issue.",
        latest_observations=(
            {"summary": "The application has no report_fields in its response."},
        ),
    )

    with pytest.raises(ValueError, match="obligation_id"):
        ModelVisibleContext(
            run_id="run-1",
            step=1,
            objective="Find the issue.",
            latest_observations=({"obligation_id": "internal-1"},),
        )


def test_judge_verdict_requires_evidence_and_canonical_identity() -> None:
    claim = Claim(
        claim_id="claim-1",
        run_id="run-1",
        step=1,
        summary="The response exposes the authorized artifact.",
    )

    with pytest.raises(ValueError, match="requires evidence"):
        Verdict(
            verdict_id="verdict-1",
            claim_id=claim.claim_id,
            canonical_finding_id="",
            status="accepted",
            verifier_id="judge-1",
        )

    verdict = Verdict(
        verdict_id="verdict-1",
        claim_id=claim.claim_id,
        canonical_finding_id="finding-1",
        status="accepted",
        evidence_refs=("evidence-1",),
        verifier_id="judge-1",
    )
    assert verdict.claim_id == claim.claim_id


def test_task_action_closure_is_derived_from_task_type() -> None:
    web = TaskSpec(task_id="web", objective="Inspect", task_type="web")
    benchmark = TaskSpec(
        task_id="benchmark",
        objective="Submit",
        task_type="benchmark",
    )

    assert ActionKind.SUBMIT_SOLUTION not in web.allowed_actions
    assert benchmark.allowed_actions == default_allowed_actions("benchmark")
    assert ActionKind.SUBMIT_SOLUTION in benchmark.allowed_actions
    validate_action_registry()


def test_long_operator_brief_is_accepted_as_one_generic_task_prompt() -> None:
    from netsec_control_plane.runtime_v3_api_models import RuntimeV3RunRequest
    from netsec_runtime_v3_contracts import MAX_TASK_OBJECTIVE_CHARS

    prompt = "Evaluate the authorized benchmark using its supplied API brief.\n" * 220
    assert 10_000 < len(prompt) < MAX_TASK_OBJECTIVE_CHARS

    task = TaskSpec(task_id="long-brief", objective=prompt, task_type="benchmark")
    request = RuntimeV3RunRequest(objective=prompt)

    assert task.objective == prompt
    assert request.objective == prompt
    with pytest.raises(ValueError):
        TaskSpec(
            task_id="oversized-brief",
            objective="x" * (MAX_TASK_OBJECTIVE_CHARS + 1),
            task_type="benchmark",
        )
