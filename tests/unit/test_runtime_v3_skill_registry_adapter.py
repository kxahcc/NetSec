from __future__ import annotations

import sys
from pathlib import Path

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
