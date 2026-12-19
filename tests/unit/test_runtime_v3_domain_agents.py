from __future__ import annotations

import sys
from pathlib import Path

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    EvidenceLedger,
    InMemoryApprovalGate,
    RuntimeV3ContextBuilder,
    RuntimeV3SQLiteStore,
    build_domain_pack_registry,
)
from netsec_control_plane.runtime_v3_domain_agents import (  # noqa: E402
    DEFAULT_DOMAIN_AGENT_CONFIG,
    load_runtime_v3_domain_agents,
)
from netsec_control_plane.runtime_v3_execution import (  # noqa: E402
    RuntimeV3ExecutionBundle,
    RuntimeV3RunManager,
    RuntimeV3RunRequest,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    RunStatus,
    TaskSpec,
    VerificationResult,
)


EXPECTED_SURFACES = {
    "web": ("web-api", "web-evidence-reasoning", "web.http.request"),
    "api": ("web-api", "api-contract-reasoning", "api.http.request"),
    "whitebox": (
        "exec-whitebox",
        "whitebox-trace-reasoning",
        "whitebox.file.read",
    ),
    "cryptography": (
        "crypto",
        "crypto-hypothesis-reasoning",
        "crypto.transform",
    ),
    "reverse": (
        "binary-re",
        "reverse-engineering-reasoning",
        "binary.inspect",
    ),
    "forensics": (
        "forensics",
        "forensic-evidence-reasoning",
        "forensics.inspect",
    ),
    "ctf": ("ctf", "ctf-solution-reasoning", "ctf.flag.scan"),
    "benchmark": ("ctf", "ctf-solution-reasoning", "ctf.flag.scan"),
    "host": (
        "host-ad",
        "host-directory-reasoning",
        "host.process.run",
    ),
    "recon": (
        "recon",
        "recon-source-reasoning",
        "recon.dns.resolve",
    ),
    "osint": (
        "osint",
        "recon-source-reasoning",
        "osint.http.read",
    ),
    "binary": (
        "binary-pwn",
        "binary-exploit-reasoning",
        "binary.inspect",
    ),
    "pwn": (
        "binary-pwn",
        "binary-exploit-reasoning",
        "binary.inspect",
    ),
    "vulnerability_discovery": (
        "vulnerability-discovery",
        "discovery-repair-reasoning",
        "discovery.source.index",
    ),
    "repair": (
        "repair",
        "discovery-repair-reasoning",
        "repair.file.write",
    ),
    "exploitation": (
        "web-api",
        "reproducible-exploitation-reasoning",
        "web.http.request",
    ),
    "pentesting": (
        "host-ad",
        "attack-chain-reasoning",
        "host.process.run",
    ),
    "end_to_end_pentesting": (
        "host-ad",
        "attack-chain-reasoning",
        "host.process.run",
    ),
    "cloud": (
        "cloud",
        "cloud-adversarial-reasoning",
        "cloud.cli.run",
    ),
    "adversarial": (
        "adversarial",
        "cloud-adversarial-reasoning",
        "adversarial.command.run",
    ),
    "misc": (
        "ctf",
        "misc-solution-reasoning",
        "ctf.flag.scan",
    ),
}


class AcceptedVerifier:
    def verify(self, task, action, observations):
        del task, action, observations
        return VerificationResult(status="accepted")


def test_domain_agent_config_covers_every_vertical_slice_without_workflow() -> None:
    registry = load_runtime_v3_domain_agents(DEFAULT_DOMAIN_AGENT_CONFIG)

    assert len(registry.surfaces) == 19
    assert len(registry.role_names) == 19
    assert {task_type for surface in registry.surfaces for task_type in surface.task_types} == set(
        EXPECTED_SURFACES
    )
    for task_type, (pack_id, skill_id, _capability_id) in EXPECTED_SURFACES.items():
        surface = registry.resolve(task_type)
        assert surface is not None
        assert surface.pack_id == pack_id
        assert surface.profile.profile_hash
        assert surface.profile.skill_refs[0].skill_id == skill_id
        assert surface.skills[0].skill_id == skill_id
        assert surface.skills[0].manifest_hash
        assert surface.profile.tool_policy.allow_all is True
        assert surface.profile.memory_policy.mode == "read_write"
        assert surface.profile.memory_policy.max_records == 8
        assert surface.profile.delegation_policy.enabled is True
        assert surface.profile.context_policy.reflection_limit >= 6
        applied = registry.apply(
            TaskSpec(
                task_id=f"task-{task_type}",
                objective="Apply the domain Agent surface.",
                task_type=task_type,
            )
        )
        assert applied.capability_packs == ()
        assert applied.agent_profile == surface.profile
        assert ActionKind.DELEGATE in applied.allowed_actions

    payload = yaml.safe_load(DEFAULT_DOMAIN_AGENT_CONFIG.read_text(encoding="utf-8"))

    def keys(value):
        if isinstance(value, dict):
            for key, child in value.items():
                yield str(key).casefold()
                yield from keys(child)
        elif isinstance(value, list):
            for child in value:
                yield from keys(child)

    forbidden = {
        "workflow",
        "steps",
        "tool_sequence",
        "tool_order",
        "next_tools",
        "required_tools",
        "fixed_tools",
        "solve_steps",
    }
    assert not (set(keys(payload)) & forbidden)


def test_domain_agent_role_aliases_support_rename_and_task_type_split() -> None:
    registry = load_runtime_v3_domain_agents(DEFAULT_DOMAIN_AGENT_CONFIG)

    renamed = registry.resolve_role(
        role="binary_and_exploitation_analyst",
        task_type="pwn",
    )
    assert renamed is not None
    assert renamed.profile.role == "binary_and_pwn_analyst"

    recon = registry.resolve_role(
        role="reconnaissance_and_osint_analyst",
        task_type="recon",
    )
    osint = registry.resolve_role(
        profile_id="runtime-v3-recon-osint-agent",
        task_type="osint",
    )
    assert recon is not None and recon.profile.role == "reconnaissance_analyst"
    assert osint is not None and osint.profile.role == "osint_analyst"

    with pytest.raises(ValueError, match="ambiguous"):
        registry.resolve_role(role="reconnaissance_and_osint_analyst")
    with pytest.raises(ValueError, match="does not match"):
        registry.resolve_role(
            role="osint_analyst",
            profile_id="runtime-v3-recon-osint-agent",
            task_type="recon",
        )

    repair = registry.apply(
        TaskSpec(
            task_id="legacy-repair",
            objective="Resolve a legacy combined role.",
            task_type="repair",
        ),
        agent_role="vulnerability_discovery_and_repair_analyst",
    )
    assert repair.agent_profile is not None
    assert repair.agent_profile.role == "repair_engineer"


def test_domain_agent_profiles_project_role_skills_and_expected_capabilities(
    tmp_path: Path,
) -> None:
    surfaces = load_runtime_v3_domain_agents(DEFAULT_DOMAIN_AGENT_CONFIG)
    registry = build_domain_pack_registry(workspace=tmp_path / "workspace")
    environment = ExecutionEnvironmentSpec(
        environment_id="domain-agent-local",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
            supports_shell=True,
            supports_persistent_workspace=True,
    )
    builder = RuntimeV3ContextBuilder().with_role_catalog(
        surfaces.role_catalog()
    )

    for task_type, (pack_id, skill_id, capability_id) in EXPECTED_SURFACES.items():
        surface_for_task = surfaces.resolve(task_type)
        assert surface_for_task is not None
        task_packs = (
            surface_for_task.pack_id,
            *surface_for_task.supporting_pack_ids,
        )
        task = surfaces.apply(
            TaskSpec(
                task_id=f"task-domain-{task_type}",
                objective=f"Reason about the authorized {task_type} fixture.",
                task_type=task_type,
                target="directory://fixture" if task_type == "host" else "",
                capability_packs=task_packs,
            )
        )
        capabilities = registry.capabilities_for_task(task)
        context = builder.build(
            run_id=f"run-domain-{task_type}",
            step=0,
            task=task,
            observations=(),
            capabilities=capabilities,
            capability_preflight=registry.preflight(task, environment),
        )

        assert context.agent_profile == surfaces.resolve(task_type).profile
        assert [item.skill_id for item in context.skills] == [skill_id]
        assert {item.role for item in context.available_roles} == {
            surface.profile.role for surface in surfaces.surfaces
        }
        assert capability_id in context.active_capabilities
        assert context.stable_prefix_sha256


def test_role_catalog_is_stable_prefix_not_volatile_history() -> None:
    surfaces = load_runtime_v3_domain_agents(DEFAULT_DOMAIN_AGENT_CONFIG)
    task = surfaces.apply(
        TaskSpec(
            task_id="task-role-catalog",
            objective="Select a specialist role when useful.",
            task_type="pentesting",
        )
    )
    catalog = surfaces.role_catalog()
    builder = RuntimeV3ContextBuilder().with_role_catalog(catalog)

    step_zero = builder.build(
        run_id="run-role-catalog",
        step=0,
        task=task,
        observations=(),
        capabilities=(),
    )
    step_one = builder.build(
        run_id="run-role-catalog",
        step=1,
        task=task,
        observations=(),
        capabilities=(),
    )
    changed_catalog = (
        catalog[0].model_copy(update={"summary": "changed role summary"}),
        *catalog[1:],
    )
    changed = RuntimeV3ContextBuilder().with_role_catalog(changed_catalog).build(
        run_id="run-role-catalog",
        step=0,
        task=task,
        observations=(),
        capabilities=(),
    )

    assert len(step_zero.available_roles) == len(catalog)
    assert step_zero.available_roles == step_one.available_roles
    assert step_zero.stable_prefix_sha256 == step_one.stable_prefix_sha256
    assert changed.stable_prefix_sha256 != step_zero.stable_prefix_sha256


def test_domain_agent_registry_preserves_explicit_adapter_profile(tmp_path: Path) -> None:
    registry = load_runtime_v3_domain_agents(DEFAULT_DOMAIN_AGENT_CONFIG)
    custom = registry.resolve("web").profile.model_copy(
        update={"profile_id": "adapter-owned-profile", "role": "adapter_role"}
    )
    web_skill = registry.resolve("web").skills[0]
    task = TaskSpec(
        task_id="custom-profile",
        objective="Keep the adapter-owned profile.",
        task_type="web",
        agent_profile=custom,
        skills=(web_skill,),
    )

    assert registry.apply(task) is task


def test_domain_agent_registry_validates_explicit_role_selection() -> None:
    registry = load_runtime_v3_domain_agents(DEFAULT_DOMAIN_AGENT_CONFIG)
    web_task = TaskSpec(
        task_id="explicit-role-selection",
        objective="Select a catalog role explicitly.",
        task_type="web",
    )

    selected = registry.apply(
        web_task,
        agent_role="web_security_analyst",
        agent_profile_id="runtime-v3-web-agent",
    )
    assert selected.agent_profile is not None
    assert selected.agent_profile.role == "web_security_analyst"
    assert selected.agent_profile.profile_id == "runtime-v3-web-agent"

    with pytest.raises(ValueError, match="does not support task type"):
        registry.apply(
            web_task,
            agent_role="cryptography_analyst",
            agent_profile_id="runtime-v3-crypto-agent",
        )
    with pytest.raises(ValueError, match="does not match"):
        registry.apply(
            web_task,
            agent_role="web_security_analyst",
            agent_profile_id="runtime-v3-crypto-agent",
        )
    with pytest.raises(ValueError, match="unknown Runtime V3 agent role"):
        registry.apply(web_task, agent_role="not_a_registered_role")

    adapter_profile = registry.resolve("web").profile.model_copy(
        update={"profile_id": "adapter-owned-profile", "role": "adapter_role"}
    )
    adapter_task = TaskSpec(
        task_id="adapter-profile-conflict",
        objective="Reject an explicit role that conflicts with the adapter.",
        task_type="web",
        agent_profile=adapter_profile,
        skills=registry.resolve("web").skills,
    )
    with pytest.raises(ValueError, match="explicit agent role does not match"):
        registry.apply(
            adapter_task,
            agent_role="web_security_analyst",
            agent_profile_id="runtime-v3-web-agent",
        )


def test_run_manager_applies_domain_profile_without_kernel_changes(tmp_path: Path) -> None:
    captured = []

    class Model:
        def decide(self, context, capabilities):
            del capabilities
            captured.append(context)
            return AgentAction(kind=ActionKind.FINISH, finish_reason="domain surface")

    class Judge:
        def judge(self, claim, evidence):
            raise AssertionError("no claim should be needed for this surface test")

    store = RuntimeV3SQLiteStore(tmp_path / "domain-agents.sqlite3")
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )

    outcome = manager.run_sync(
        RuntimeV3RunRequest(
            objective="Inspect the authorized web fixture.",
            task_type="web",
            capability_packs=("web-api",),
        ),
        run_id="run-domain-agent-manager",
        bundle_factory=lambda task, request: RuntimeV3ExecutionBundle(
            model=Model(),
            tools=None,
            capabilities=(
                CapabilityDescriptor(
                    capability_id="web.http.request",
                    domains=("web", "http"),
                    description="HTTP request",
                ),
            ),
            verifier=AcceptedVerifier(),
            judge=Judge(),
            evidence_ledger=EvidenceLedger(),
            approval_gate=InMemoryApprovalGate(),
        ),
    )

    task = store.task("run-domain-agent-manager")
    assert outcome.status == RunStatus.SUCCEEDED
    assert task.agent_profile.profile_id == "runtime-v3-web-agent"
    assert [item.skill_id for item in task.skills] == ["web-evidence-reasoning"]
    assert captured[0].agent_profile.profile_id == "runtime-v3-web-agent"
    assert [item.skill_id for item in captured[0].skills] == ["web-evidence-reasoning"]
    store.close()


def test_domain_agent_registry_is_optional_for_portable_runtime(tmp_path: Path) -> None:
    registry = load_runtime_v3_domain_agents(
        tmp_path / "missing-domain-agents.yaml",
        optional=True,
    )

    assert registry.surfaces == ()
    task = TaskSpec(
        task_id="portable-no-domain-config",
        objective="Run without domain profile data.",
        task_type="web",
    )
    assert registry.apply(task) is task
