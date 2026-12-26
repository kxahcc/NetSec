from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "execution"))
sys.path.insert(0, str(ROOT / "services" / "web_intel"))
sys.path.insert(0, str(ROOT / "services" / "knowledge"))
sys.path.insert(0, str(ROOT / "services" / "skills"))
sys.path.insert(0, str(ROOT / "services" / "cli"))

from agent.harness.domain_agents import RuntimeV3DomainAgentRegistry  # noqa: E402
from agent.harness.harness_registry import (  # noqa: E402
    RuntimeV3HarnessRegistry,
    RuntimeV3PresetRegistry,
)
from agent.runtime import (  # noqa: E402
    ArtifactStore,
    InMemoryApprovalGate,
    PolicyEngine,
    ScopeEnvelope,
    ToolRuntime,
    build_domain_pack_registry,
)
from agent.tools.capability_outputs import CAPABILITY_OUTPUT_KINDS  # noqa: E402
from agent.tools.capability_packs import (  # noqa: E402
    CapabilityPack,
    CapabilityPackRegistry,
)
from netsec_control_plane.runtime_v3_bundle import default_capability_packs  # noqa: E402
from netsec_control_plane.runtime_v3_capability_results import (  # noqa: E402
    normalize_observation,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    AgentProfileSpec,
    CapabilityDescriptor,
    CapabilityPackDefinition,
    CapabilityProviderKind,
    EffectClass,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    ExecutionPresetSpec,
    Observation,
    SkillManifest,
    SkillReference,
    TaskSpec,
)


CLOSURE = ROOT / "tests" / "fixtures" / "runtime-v3" / "g55a-capability-closure.json"
BASELINE = ROOT / "tests" / "fixtures" / "runtime-v3" / "g51b-domain-holdouts.json"
GATE_SCRIPT = ROOT / "tests" / "gates" / "runtime_v3_g55a_gate.py"

EXPECTED_PARTIAL_DOMAINS = [
    "adversarial",
    "integrated_pentest_e2e",
    "reverse_pwn",
    "whitebox_vuln_repair",
]
WORKFLOW_KEYS = {
    "workflow",
    "tool_sequence",
    "tool_order",
    "next_tools",
    "required_tools",
    "fixed_tools",
}


def _json(path: Path) -> dict:
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    return payload


def _gate_module():
    spec = importlib.util.spec_from_file_location("runtime_v3_g55a_gate", GATE_SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _failure_kinds(report: dict) -> set[str]:
    return {str(item.get("kind") or "") for item in report.get("failures") or ()}


def test_g55a_closure_manifest_owns_every_domain_and_partial_boundary() -> None:
    gate = _gate_module()
    closure = _json(CLOSURE)
    baseline = _json(BASELINE)

    report = gate.validate_closure_manifest(closure, baseline)
    assert report["passed"] is True, report["failures"]
    assert report["domain_count"] == 14
    assert report["partial_domains"] == EXPECTED_PARTIAL_DOMAINS
    assert "TODO" not in json.dumps(closure, ensure_ascii=False).upper()

    for mutation, expected_failure in (
        (
            lambda value: value["domains"].pop(),
            "domain_coverage_mismatch",
        ),
        (
            lambda value: next(
                row for row in value["domains"] if row["domain_id"] == "reverse_pwn"
            ).update({"boundary_owners": []}),
            "partial_boundary_owner_missing",
        ),
        (
            lambda value: next(
                row for row in value["domains"] if row["domain_id"] == "cloud"
            ).update({"boundary_owners": ["someone_else"]}),
            "unknown_boundary_owner",
        ),
        (
            lambda value: next(
                row for row in value["domains"] if row["domain_id"] == "osint"
            ).update({"boundary_owners": []}),
            "external_boundary_owner_missing",
        ),
        (
            lambda value: value["domains"][0].update({"known_boundary": "drifted"}),
            "known_boundary_mismatch",
        ),
        (
            lambda value: value["domains"][0].update({"matrix_rows": ["Not A Row"]}),
            "matrix_row_missing_in_document",
        ),
        (
            lambda value: value["domains"][0]["evidence_refs"].append("docs/not-present.md"),
            "evidence_ref_missing",
        ),
    ):
        broken = copy.deepcopy(closure)
        mutation(broken)
        broken_report = gate.validate_closure_manifest(broken, baseline)
        assert broken_report["passed"] is False
        assert expected_failure in _failure_kinds(broken_report), broken_report["failures"]


def test_g55a_gate_is_fail_closed_for_dirty_skip_and_encoding() -> None:
    gate = _gate_module()
    closure = _json(CLOSURE)
    baseline = _json(BASELINE)
    env = gate.child_process_env()
    assert env["PYTHONUTF8"] == "1"
    assert env["PYTHONIOENCODING"] == "utf-8"

    dirty = gate.evaluate_g55a_gate(
        closure=closure,
        baseline=baseline,
        tests_run=gate.REQUIRED_TESTS,
        junit_counts={"passed": 1, "failed": 0, "skipped": 0},
        returncode=0,
        commit="a" * 40,
        dirty=True,
    )
    assert dirty["passed"] is False
    assert "source_worktree_dirty" in _failure_kinds(dirty)

    skipped = gate.evaluate_g55a_gate(
        closure=closure,
        baseline=baseline,
        tests_run=gate.REQUIRED_TESTS,
        junit_counts={"passed": 0, "failed": 0, "skipped": 1},
        returncode=0,
        commit="a" * 40,
        dirty=False,
    )
    assert skipped["passed"] is False
    assert "g55a_required_tests_skipped" in _failure_kinds(skipped)

    wrong_tests = gate.evaluate_g55a_gate(
        closure=closure,
        baseline=baseline,
        tests_run=gate.REQUIRED_TESTS[:-1],
        junit_counts={"passed": 1, "failed": 0, "skipped": 0},
        returncode=0,
        commit="a" * 40,
        dirty=False,
    )
    assert wrong_tests["passed"] is False
    assert "required_tests_mismatch" in _failure_kinds(wrong_tests)


def test_g55a_registry_truth_and_no_workflow_metadata(tmp_path: Path) -> None:
    registry = build_domain_pack_registry(
        workspace=tmp_path / "workspace",
        allowed_pack_ids=default_capability_packs(),
    )
    manifests = registry.installed_pack_manifests
    pack_capabilities: dict[str, dict] = {}
    for manifest in manifests:
        metadata = manifest.get("metadata") or {}
        assert not (set(metadata) & WORKFLOW_KEYS), manifest.get("pack_id")
        capabilities = manifest.get("capabilities") or ()
        assert capabilities, manifest.get("pack_id")
        for capability in capabilities:
            capability_id = str(capability["capability_id"])
            pack_capabilities[capability_id] = capability
            assert not (set(capability.get("metadata") or {}) & WORKFLOW_KEYS)

    closure = _json(CLOSURE)["registry_baseline"]
    assert len(registry.installed_pack_ids) == closure["pack_count"] == 51
    assert len(pack_capabilities) == closure["pack_declared_capability_count"] == 119
    assert len(registry._capabilities) == closure["registered_unique_capability_count"] == 123
    assert len(registry.resident_capability_ids) == closure["resident_base_capability_count"] == 16
    assert len(registry.builtin_capability_descriptors) == closure["builtin_descriptor_count"] == 17
    assert len(CAPABILITY_OUTPUT_KINDS) == closure["output_kind_mapping_count"] == 120

    assert set(pack_capabilities) <= set(CAPABILITY_OUTPUT_KINDS)
    assert set(CAPABILITY_OUTPUT_KINDS) - set(pack_capabilities) == {
        "assessment.plan.propose"
    }
    for capability_id, capability in pack_capabilities.items():
        assert tuple(capability["output_kinds"]) == CAPABILITY_OUTPUT_KINDS[capability_id]
        assert capability["provider_chain"]
        assert capability["description"]


def test_g55a_extension_drill_uses_declarative_surfaces_only(tmp_path: Path) -> None:
    pack_id = "g55a-extension-fixture"
    capability_id = "fixture.g55a.observe"
    role = "g55a_extension_analyst"
    preset_id = "g55a-extension-preset"
    skill_id = "g55a-extension-skill"

    def handler(_arguments, _task, _provider):
        return Observation(
            observation_id="obs-g55a-extension",
            run_id="run-g55a-extension",
            step=0,
            kind="structured_observation",
            source_capability=capability_id,
            trust_level="capability",
            summary="declarative extension fixture",
            target="fixture://g55a-extension",
            payload={"fixture": "ok"},
        )

    descriptor = CapabilityDescriptor(
        capability_id=capability_id,
        domains=("g55a_extension",),
        description="Read a declarative G5.5A extension fixture.",
        output_kinds=("structured_observation",),
        scope_type="none",
        requires_scope=False,
        effect_class=EffectClass.READ_ONLY,
        provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
    )
    extension_pack = CapabilityPack(
        CapabilityPackDefinition(
            pack_id=pack_id,
            domains=("g55a_extension",),
            description="G5.5A declarative extension drill.",
            capabilities=(descriptor,),
        ),
        {},
        capability_handlers={
            capability_id: {
                CapabilityProviderKind.PYTHON_RUNTIME: handler,
            }
        },
    )

    default_pack_ids = default_capability_packs()
    base_registry = build_domain_pack_registry(
        workspace=tmp_path / "base-workspace",
        allowed_pack_ids=default_pack_ids,
    )
    assert len(base_registry.installed_pack_ids) == 51

    full_registry = build_domain_pack_registry(
        workspace=tmp_path / "extension-workspace",
        extra_packs=(extension_pack,),
    )
    assert len(full_registry.installed_pack_ids) == 52
    assert len(full_registry._capabilities) == 124
    assert len(base_registry.installed_pack_ids) == 51

    workspace = tmp_path / "runtime-workspace"
    workspace.mkdir()
    runtime = ToolRuntime(
        registry=full_registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="g55a-local-vm",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            network_policy="operator_trusted",
            supports_shell=True,
            supports_persistent_workspace=True,
        ),
        policy=PolicyEngine(
            scope=ScopeEnvelope(()),
            workspace=workspace,
        ),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    observation = runtime.execute(
        run_id="run-g55a-extension",
        step=0,
        task=TaskSpec(
            task_id="task-g55a-extension",
            objective="Execute the declarative extension fixture.",
            task_type="general",
            capability_packs=(pack_id,),
        ),
        capability_id=capability_id,
        arguments={},
    )
    assert observation.status == "ok"
    assert observation.source_capability == capability_id
    assert observation.evidence_refs
    assert observation.artifact_refs
    normalized = normalize_observation(
        observation,
        project_id="project-g55a-extension",
        work_session_id="ws-g55a-extension",
    )
    assert normalized.capability_id == capability_id
    assert normalized.result_kind == "structured_observation"
    assert normalized.unclassified is True

    skill = SkillManifest(
        skill_id=skill_id,
        version="1",
        title="G5.5A extension skill",
        summary="Declarative fixture skill used only by the extension drill.",
        domains=("g55a_extension",),
        triggers=("extension-fixture",),
        guidance="Use the extension capability as ordinary model-selected work.",
    )
    profile = AgentProfileSpec(
        profile_id="g55a-extension-profile",
        role=role,
        domains=("g55a_extension",),
        mission_guidance="Exercise one declarative extension capability.",
        skill_refs=(SkillReference(skill_id=skill_id, version="1"),),
    )
    from agent.harness.domain_agents import DomainAgentSurface

    surface = DomainAgentSurface(
        task_types=("general",),
        pack_id=pack_id,
        profile=profile,
        skills=(skill,),
    )
    harness = RuntimeV3HarnessRegistry(
        presets=RuntimeV3PresetRegistry(
            (
                ExecutionPresetSpec(preset_id="general"),
                ExecutionPresetSpec(
                    preset_id=preset_id,
                    allowed_roles=(role,),
                    guidance="Resolve the extension role through the shared harness.",
                ),
            )
        ),
        domain_agents=RuntimeV3DomainAgentRegistry((surface,)),
    )
    applied = harness.apply_task(
        TaskSpec(
            task_id="task-g55a-extension-role",
            objective="Resolve a declarative extension role.",
            task_type="general",
            capability_packs=(pack_id,),
        ),
        preset_id=preset_id,
    )
    assert applied.agent_profile is not None
    assert applied.agent_profile.role == role
    assert [item.skill_id for item in applied.skills] == [skill_id]
    minimal_registry = CapabilityPackRegistry(
        (extension_pack,),
        allowed_pack_ids=(pack_id,),
    )
    assert harness.role_capability_coverage(minimal_registry)[role] == (capability_id,)

    forbidden_production_tokens = (pack_id, capability_id, "g55a_extension")
    production_roots = (
        ROOT / "agent",
        ROOT / "services",
        ROOT / "apps" / "web" / "src",
    )
    for root in production_roots:
        for path in root.rglob("*"):
            if path.suffix not in {".py", ".ts", ".tsx", ".yaml", ".json"}:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for token in forbidden_production_tokens:
                assert token not in text, f"{token} leaked into production source {path}"
