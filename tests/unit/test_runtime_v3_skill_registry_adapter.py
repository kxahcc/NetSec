from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "services" / "skill-service"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    AdapterRegistry,
    RuntimeV3ContextBuilder,
    RuntimeV3SQLiteStore,
)
from netsec_control_plane.runtime_v3_skill_registry import (  # noqa: E402
    RuntimeV3SkillLoadError,
    RuntimeV3SkillRegistryAdapter,
)
from netsec_control_plane.runtime_v3_api_models import RuntimeV3RunRequest  # noqa: E402
from netsec_control_plane.runtime_v3_execution import RuntimeV3RunManager  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    AgentProfileSpec,
    OutcomeContract,
    OutcomeKind,
    SkillReference,
    TaskAdapterSpec,
    TaskSpec,
)
from netsec_skill_service import NetSecSkill, SkillReview, SkillStatus  # noqa: E402


class _OnDemandRegistry:
    def __init__(self, skills: tuple[NetSecSkill, ...]) -> None:
        self.skills = {(item.name, item.version): item for item in skills}
        self.loaded: list[tuple[str, bool]] = []

    def get_skill(self, name: str, **kwargs):
        self.loaded.append((name, bool(kwargs.get("include_disabled", False))))
        matches = [item for (skill_name, _), item in self.skills.items() if skill_name == name]
        if not matches:
            raise FileNotFoundError(name)
        return matches[-1]

    def list_skills(self, **_kwargs):
        raise AssertionError("V3 adapter must load only referenced Skills")


class _SearchRegistry(_OnDemandRegistry):
    def __init__(self, skills: tuple[NetSecSkill, ...]) -> None:
        super().__init__(skills)
        self.search_calls: list[tuple[str, int]] = []
        self.closest_calls: list[tuple[str, int]] = []

    def search(self, query: str, *, max_results: int = 10, **_kwargs):
        self.search_calls.append((query, max_results))
        if query == "no-match":
            return ()
        return ((self.skills[("evidence-review", "2.1.0")], 27, ("name:evidence",)),)

    def closest(self, query: str, *, limit: int = 3):
        self.closest_calls.append((query, limit))
        return ("evidence-review",)


def _record(
    *,
    name: str = "evidence-review",
    version: str = "2.1.0",
    status: SkillStatus = SkillStatus.APPROVED,
    body: str = "# Evidence review\n\nBind every claim to the observed response.\n",
) -> NetSecSkill:
    return NetSecSkill(
        name=name,
        version=version,
        status=status,
        title="Evidence review",
        summary="Review evidence without losing provenance.",
        body=body,
        path=f"/approved-skills/{name}/SKILL.md",
        tags=("web", "evidence"),
        allowed_tools=("web.http",),
        source_run_id="run-source",
        upstream_refs=("skill://upstream/evidence-review",),
        review=SkillReview(
            sanitized=True,
            reviewed_by="operator",
            notes="approved fixture",
        ),
    )


def test_registry_adapter_loads_only_profile_skills_with_provenance() -> None:
    selected = _record()
    unrelated = _record(name="unrelated-skill", version="1.0.0")
    registry = _OnDemandRegistry((selected, unrelated))
    profile = AgentProfileSpec(
        profile_id="web-profile",
        role="web_security_analyst",
        skill_refs=(SkillReference(skill_id="evidence-review", version="2.1.0"),),
    )

    manifests = RuntimeV3SkillRegistryAdapter(registry).load_profile(profile)

    assert registry.loaded == [("evidence-review", False)]
    assert len(manifests) == 1
    manifest = manifests[0]
    assert manifest.skill_id == "evidence-review"
    assert manifest.version == "2.1.0"
    assert manifest.title == "Evidence review"
    assert manifest.summary == "Review evidence without losing provenance."
    assert manifest.guidance == selected.body
    assert manifest.allowed_capability_ids == ("web.http",)
    registry_meta = manifest.metadata["registry"]
    assert registry_meta["status"] == "approved"
    assert registry_meta["path"] == selected.path
    assert registry_meta["body_sha256"]
    assert registry_meta["source_run_id"] == "run-source"
    assert registry_meta["upstream_refs"] == ["skill://upstream/evidence-review"]
    assert registry_meta["sanitized"] is True

    context = RuntimeV3ContextBuilder().build(
        run_id="run-skill-registry",
        step=0,
        task=TaskSpec(
            task_id="task-skill-registry",
            objective="Use the selected evidence methodology.",
            agent_profile=profile,
            skills=manifests,
        ),
        observations=(),
        capabilities=(),
    )
    assert context.skills == manifests


def test_registry_adapter_rejects_unapproved_or_mismatched_versions() -> None:
    draft = _record(status=SkillStatus.DRAFT)
    profile = AgentProfileSpec(
        profile_id="draft-profile",
        role="web_security_analyst",
        skill_refs=(SkillReference(skill_id="evidence-review", version="2.1.0"),),
    )
    with pytest.raises(RuntimeV3SkillLoadError, match="not approved"):
        RuntimeV3SkillRegistryAdapter(_OnDemandRegistry((draft,))).load_profile(profile)

    approved = _record(version="2.0.0")
    with pytest.raises(RuntimeV3SkillLoadError, match="version mismatch"):
        RuntimeV3SkillRegistryAdapter(_OnDemandRegistry((approved,))).load_profile(
            profile
        )


def test_registry_adapter_fails_closed_instead_of_truncating_methodology() -> None:
    oversized = _record(body="x" * 16001)
    profile = AgentProfileSpec(
        profile_id="oversized-profile",
        role="web_security_analyst",
        skill_refs=(SkillReference(skill_id="evidence-review", version="2.1.0"),),
    )

    with pytest.raises(RuntimeV3SkillLoadError, match="guidance limit"):
        RuntimeV3SkillRegistryAdapter(_OnDemandRegistry((oversized,))).load_profile(
            profile
        )


def test_registry_adapter_wraps_unsupported_manifest_shapes() -> None:
    record = _record()
    malformed = record.model_copy(update={"summary": "x" * 2001})
    profile = AgentProfileSpec(
        profile_id="malformed-profile",
        role="web_security_analyst",
        skill_refs=(SkillReference(skill_id="evidence-review", version="2.1.0"),),
    )

    with pytest.raises(RuntimeV3SkillLoadError, match="cannot be represented"):
        RuntimeV3SkillRegistryAdapter(_OnDemandRegistry((malformed,))).load_profile(
            profile
        )


def test_run_manager_hydrates_requested_external_skills_from_registry(
    tmp_path: Path,
) -> None:
    record = _record(body="Registry methodology loaded on demand.")
    profile = AgentProfileSpec(
        profile_id="registry-managed-profile",
        role="web_security_analyst",
        skill_refs=(SkillReference(skill_id="evidence-review", version="2.1.0"),),
    )
    adapter = TaskAdapterSpec(
        adapter_id="registry-managed-adapter",
        task_type="web",
        objective="Use externally managed Skill methodology.",
        agent_profile=profile,
        skills=(),
        outcome_contract=OutcomeContract(
            outcome_id="registry-managed-outcome",
            kind=OutcomeKind.WEB,
        ),
        metadata={"hydrate_skills_from_registry": True},
    )
    adapters = AdapterRegistry()
    adapters.register(adapter)
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "registry-managed.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
        adapter_registry=adapters,
        skill_registry=_OnDemandRegistry((record,)),
    )

    task = manager._task_for(
        "registry-managed-run",
        RuntimeV3RunRequest(
            objective="Use the managed adapter.",
            task_type="web",
            adapter_id="registry-managed-adapter",
        ),
    )

    assert [item.skill_id for item in task.skills] == ["evidence-review"]
    assert task.skills[0].guidance == record.body
    manager.store.close()


def test_skill_catalog_search_activate_and_gap_are_progressive() -> None:
    record = _record(body="# Evidence review\n\nUse the bound response.")
    registry = _SearchRegistry((record,))
    adapter = RuntimeV3SkillRegistryAdapter(registry)
    handler = adapter.agent_handler()
    task = TaskSpec(task_id="skill-gap", objective="Review evidence.")

    searched = handler(
        {"operation": "search", "query": "evidence", "limit": 4},
        task,
        object(),
    )
    assert searched["status"] == "ok"
    assert searched["payload"]["results"][0]["skill_id"] == "evidence-review"
    assert searched["payload"]["results"][0]["version"] == "2.1.0"
    assert searched["payload"]["results"][0]["score"] == 27
    assert "guidance" not in searched["payload"]["results"][0]
    assert "body" not in searched["payload"]["results"][0]
    assert registry.search_calls == [("evidence", 4)]

    unknown = handler(
        {"operation": "search", "query": "no-match"},
        task,
        object(),
    )
    assert unknown["payload"]["results"] == []
    assert unknown["payload"]["gap"]["kind"] == "unknown_skill_gap"
    assert unknown["payload"]["gap"]["closest"] == ["evidence-review"]
    assert registry.closest_calls == [("no-match", 3)]

    activated = handler(
        {"operation": "activate", "skill_id": "evidence-review"},
        task,
        object(),
    )
    assert activated["status"] == "ok"
    assert activated["payload"]["activated_skills"] == ["evidence-review"]
    manifest = activated["payload"]["activated_skill_manifests"][0]
    assert manifest["skill_id"] == "evidence-review"
    assert manifest["guidance"] == record.body

    mismatch = handler(
        {
            "operation": "activate",
            "skill_id": "evidence-review",
            "version": "9.9.9",
        },
        task,
        object(),
    )
    assert mismatch["status"] == "error"
    assert "version mismatch" in mismatch["summary"]

    deactivated = handler(
        {"operation": "deactivate", "skill_id": "evidence-review"},
        task,
        object(),
    )
    assert deactivated["payload"]["deactivated_skills"] == ["evidence-review"]


def test_run_manager_production_bundle_registers_skill_catalog_handler(
    tmp_path: Path,
) -> None:
    record = _record()
    registry = _SearchRegistry((record,))
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "skill-manager.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
        provider_factory=lambda _status: SimpleNamespace(),
        skill_registry=registry,
    )
    request = RuntimeV3RunRequest(
        objective="Search an approved Skill on demand.",
        target="https://target.test",
        task_type="general",
        environment={
            "environment_id": "skill-local",
            "kind": "local_vm",
            "network_policy": "operator_trusted",
            "supports_shell": True,
            "supports_persistent_workspace": True,
        },
    )
    task = manager._task_for("run-skill-manager", request)
    manager.store.create_run("run-skill-manager", task)

    bundle = manager._production_bundle(task, request)
    runtime = bundle.tools.runtime
    assert "skill.search" in {
        item.capability_id
        for item in runtime.registry.capabilities_for_task(task)
    }
    health = next(
        item
        for item in runtime.preflight(task)
        if item.capability_id == "skill.search"
    )
    assert health.status == "available"
    observation = runtime.execute(
        run_id="run-skill-manager",
        step=0,
        task=task,
        capability_id="skill.search",
        arguments={"operation": "search", "query": "evidence"},
    )
    assert observation.status == "ok"
    assert observation.payload["results"][0]["skill_id"] == "evidence-review"
    manager.store.close()


def test_skill_adapter_honors_project_allowed_skill_ids() -> None:
    record = _record(name="evidence-review", version="2.1.0")
    registry = _SearchRegistry((record,))
    restricted = RuntimeV3SkillRegistryAdapter(
        registry,
        allowed_skill_ids=("other-skill",),
    )
    found = restricted.search("evidence")
    assert found["results"] == []
    assert found["closest"] == []
    with pytest.raises(RuntimeV3SkillLoadError, match="not enabled"):
        restricted.activate("evidence-review", version="2.1.0")
    with pytest.raises(RuntimeV3SkillLoadError, match="not enabled"):
        restricted.load(SkillReference(skill_id="evidence-review", version="2.1.0"))

    allowed = RuntimeV3SkillRegistryAdapter(
        registry,
        allowed_skill_ids=("evidence-review",),
    )
    assert allowed.search("evidence")["results"][0]["skill_id"] == "evidence-review"
    assert allowed.activate("evidence-review", version="2.1.0").skill_id == "evidence-review"


def test_skill_search_reports_policy_disabled_when_project_enables_none() -> None:
    record = _record(name="evidence-review", version="2.1.0")
    registry = _SearchRegistry((record,))
    adapter = RuntimeV3SkillRegistryAdapter(registry, allowed_skill_ids=())
    task = TaskSpec(task_id="task-skill-policy", objective="Find a Skill.")
    result = adapter.agent_handler()({}, task, None)
    assert result["status"] == "ok"
    assert result["payload"]["policy_filtered"] is True
    assert result["payload"]["results"] == []
    assert result["payload"]["gap"]["kind"] == "skill_policy_disabled"
    assert "project resource policy" in result["summary"]
