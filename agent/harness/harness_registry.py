"""Declarative Runtime V3 presets and deterministic EffectiveAgentProfile resolution."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Mapping, Sequence

import yaml

from netsec_runtime_v3_contracts import (
    ActionKind,
    AgentProfileSpec,
    CapabilityAccessPolicy,
    ContextProfilePolicy,
    ContinuityMode,
    DelegationPolicy,
    ExecutionPresetSpec,
    MemoryProfilePolicy,
    SkillManifest,
    TaskSpec,
    TargetContext,
)

from agent.harness.domain_agents import (
    DomainAgentSurface,
    RuntimeV3DomainAgentRegistry,
    default_runtime_v3_domain_agents,
)


PRESET_SCHEMA_VERSION = "netsec.runtime_v3_presets/1"
PRESET_CONFIG_RELATIVE_PATH = Path("configs") / "runtime-v3" / "presets.yaml"
CORE_MAIN_AGENT_ROLE = "main_agent"
CORE_MAIN_AGENT_PROFILE_ID = "runtime-v3-main-agent"


def _default_config_path(env_name: str, relative: Path) -> Path:
    configured = os.environ.get(env_name)
    if configured:
        return Path(configured).expanduser().resolve()
    for parent in Path(__file__).resolve().parents:
        candidate = parent / relative
        if candidate.is_file():
            return candidate
    return Path(__file__).resolve().parents[4] / relative


class RuntimeV3PresetRegistry:
    def __init__(self, presets: Sequence[ExecutionPresetSpec]) -> None:
        by_id: dict[str, ExecutionPresetSpec] = {}
        for preset in presets:
            if preset.preset_id in by_id:
                raise ValueError("duplicate Runtime V3 preset: " + preset.preset_id)
            by_id[preset.preset_id] = preset
        if "general" not in by_id:
            raise ValueError("Runtime V3 preset catalog requires a general preset")
        self._presets = tuple(presets)
        self._by_id = by_id

    @property
    def presets(self) -> tuple[ExecutionPresetSpec, ...]:
        return self._presets

    @property
    def preset_ids(self) -> tuple[str, ...]:
        return tuple(preset.preset_id for preset in self._presets)

    def get(self, preset_id: str) -> ExecutionPresetSpec:
        value = str(preset_id or "").strip()
        preset = self._by_id.get(value)
        if preset is None:
            raise ValueError(f"unknown Runtime V3 execution preset: {value or '<empty>'}")
        return preset


@dataclass(frozen=True)
class EffectiveAgentProfileResolution:
    profile: AgentProfileSpec
    skills: tuple[SkillManifest, ...]
    preset: ExecutionPresetSpec
    role_surface: DomainAgentSurface | None
    registry_hash: str
    task_type: str


def _min_optional_int(left: int | None, right: int | None) -> int | None:
    values = [value for value in (left, right) if value is not None]
    return min(values) if values else None


def _intersect_tuple(
    left: tuple[str, ...],
    right: tuple[str, ...],
) -> tuple[str, ...]:
    if left and right:
        return tuple(sorted(set(left) & set(right)))
    return tuple(sorted(set(left or right)))


def _compose_capability_policy(
    policies: Sequence[CapabilityAccessPolicy],
) -> CapabilityAccessPolicy:
    denied = tuple(sorted({item for policy in policies for item in policy.denied_capability_ids}))
    discovery = all(policy.discovery_enabled for policy in policies)
    authorization_mode = (
        "open"
        if all(policy.authorization_mode == "open" for policy in policies)
        else "standard"
    )
    if all(policy.allow_all for policy in policies):
        return CapabilityAccessPolicy(
            allow_all=True,
            authorization_mode=authorization_mode,
            discovery_enabled=discovery,
            denied_capability_ids=denied,
        )
    restricted = tuple(policy for policy in policies if not policy.allow_all)
    if len(restricted) == 1:
        policy = restricted[0]
        return CapabilityAccessPolicy(
            allow_all=False,
            authorization_mode=authorization_mode,
            discovery_enabled=discovery,
            allowed_domains=tuple(sorted(set(policy.allowed_domains))),
            allowed_capability_ids=tuple(sorted(set(policy.allowed_capability_ids))),
            denied_capability_ids=denied,
        )
    if any(policy.allowed_domains for policy in restricted):
        raise ValueError(
            "capability policy intersection with multiple domain allowlists cannot be "
            "represented safely; narrow it in one policy or use explicit capability ids"
        )
    allowed_capabilities: set[str] | None = None
    for policy in restricted:
        current = set(policy.allowed_capability_ids)
        allowed_capabilities = current if allowed_capabilities is None else allowed_capabilities & current
    return CapabilityAccessPolicy(
        allow_all=False,
        authorization_mode=authorization_mode,
        discovery_enabled=discovery,
        allowed_capability_ids=tuple(sorted(allowed_capabilities or ())),
        denied_capability_ids=denied,
    )


def _compose_context_policy(
    preset: ContextProfilePolicy,
    role: ContextProfilePolicy,
) -> ContextProfilePolicy:
    return ContextProfilePolicy(
        recent_observation_limit=_min_optional_int(
            preset.recent_observation_limit,
            role.recent_observation_limit,
        ),
        evidence_pointer_limit=_min_optional_int(
            preset.evidence_pointer_limit,
            role.evidence_pointer_limit,
        ),
        reflection_limit=min(preset.reflection_limit, role.reflection_limit),
        max_skill_guidance_chars=min(
            preset.max_skill_guidance_chars,
            role.max_skill_guidance_chars,
        ),
    )


def _compose_memory_policy(
    preset: MemoryProfilePolicy,
    role: MemoryProfilePolicy,
) -> MemoryProfilePolicy:
    return preset.narrowed(role)


def _compose_delegation_policy(
    preset: DelegationPolicy,
    role: DelegationPolicy,
) -> DelegationPolicy:
    enabled = preset.enabled and role.enabled
    allowed_roles = _intersect_tuple(preset.allowed_roles, role.allowed_roles)
    allowed_presets = _intersect_tuple(
        preset.allowed_presets,
        role.allowed_presets,
    )
    default_child_preset = role.default_child_preset or preset.default_child_preset
    if allowed_presets and default_child_preset not in allowed_presets:
        default_child_preset = ""
    return DelegationPolicy(
        enabled=enabled,
        allowed_roles=allowed_roles,
        allowed_presets=allowed_presets,
        default_child_preset=default_child_preset,
        max_depth=min(preset.max_depth, role.max_depth),
        max_delegations=min(preset.max_delegations, role.max_delegations),
        max_steps_per_delegation=min(
            preset.max_steps_per_delegation,
            role.max_steps_per_delegation,
        ),
    )


class RuntimeV3HarnessRegistry:
    """Resolve Preset × Role × TargetContext × ContinuityMode into a frozen profile."""

    def __init__(
        self,
        *,
        presets: RuntimeV3PresetRegistry,
        domain_agents: RuntimeV3DomainAgentRegistry,
    ) -> None:
        self.presets = presets
        self.domain_agents = domain_agents
        self._core_main_profile = self._build_core_main_profile()
        self._registry_hash = self._compute_registry_hash()

    def _build_core_main_profile(self) -> AgentProfileSpec:
        allowed_presets = tuple(
            item
            for item in self.presets.preset_ids
            if item
        )
        return AgentProfileSpec(
            profile_id=CORE_MAIN_AGENT_PROFILE_ID,
            version="1",
            role=CORE_MAIN_AGENT_ROLE,
            domains=("general", "orchestration"),
            mission_guidance=(
                "Organize the authorized objective, inspect evidence and project state, "
                "choose direct work or bounded specialist delegation, and synthesize "
                "truthful deliverables without assuming a fixed workflow."
            ),
            tool_policy=CapabilityAccessPolicy(allow_all=True, discovery_enabled=True),
            context_policy=ContextProfilePolicy(
                recent_observation_limit=24,
                evidence_pointer_limit=48,
                reflection_limit=10,
                max_skill_guidance_chars=8000,
            ),
            memory_policy=MemoryProfilePolicy(mode="read_write", max_records=8),
            delegation_policy=DelegationPolicy(
                enabled=True,
                allowed_roles=tuple(self.domain_agents.role_names),
                allowed_presets=allowed_presets,
                max_depth=2,
                max_delegations=8,
                max_steps_per_delegation=16,
            ),
        )

    def _compute_registry_hash(self) -> str:
        payload = {
            "presets": [
                preset.model_dump(mode="json")
                for preset in sorted(self.presets.presets, key=lambda item: item.preset_id)
            ],
            "roles": [
                surface.model_dump(mode="json")
                for surface in sorted(
                    self.domain_agents.surfaces,
                    key=lambda item: item.profile.role,
                )
            ],
            "core_main_profile": self._core_main_profile.model_dump(mode="json"),
        }
        canonical = json.dumps(
            payload,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @property
    def registry_hash(self) -> str:
        return self._registry_hash

    @property
    def main_agent_profile(self) -> AgentProfileSpec:
        return self._core_main_profile

    def _resolve_role_surface(
        self,
        *,
        role: str,
        profile_id: str,
        preset_id: str,
        task_type: str,
    ) -> tuple[DomainAgentSurface | None, AgentProfileSpec, tuple[SkillManifest, ...]]:
        role_value = str(role or "").strip()
        profile_value = str(profile_id or "").strip()
        requested_task = str(task_type or "").strip()
        task_value = requested_task or "general"

        if role_value == CORE_MAIN_AGENT_ROLE or profile_value == CORE_MAIN_AGENT_PROFILE_ID:
            if (
                role_value
                and role_value != CORE_MAIN_AGENT_ROLE
                or profile_value
                and profile_value != CORE_MAIN_AGENT_PROFILE_ID
            ):
                raise ValueError(
                    "main_agent role does not match core main_agent profile"
                )
            return None, self._core_main_profile, ()

        surface: DomainAgentSurface | None = None
        if role_value or profile_value:
            surface = self.domain_agents.resolve_role(
                role=role_value,
                profile_id=profile_value,
            )
        elif preset_id == "main" and task_value == "general":
            return None, self._core_main_profile, ()
        else:
            surface = self.domain_agents.resolve(task_value)

        if surface is None:
            if task_value == "general":
                return None, self._core_main_profile, ()
            raise ValueError(
                f"no Runtime V3 Role is registered for task_type {task_value!r}"
            )
        if requested_task and requested_task not in surface.task_types:
            raise ValueError(
                f"agent role {surface.profile.role} does not support task type "
                f"{requested_task}"
            )
        if not requested_task:
            task_value = surface.task_types[0]
        return surface, surface.profile, surface.skills

    def resolve_effective_profile(
        self,
        *,
        role: str = "",
        profile_id: str = "",
        task_type: str = "general",
        preset_id: str = "",
        target_context: TargetContext | str = TargetContext.LAB,
        continuity_mode: ContinuityMode | str = ContinuityMode.SINGLE_RUN,
        adapter_id: str = "",
        extra_skills: Sequence[SkillManifest] = (),
    ) -> EffectiveAgentProfileResolution:
        preset_value = str(preset_id or "").strip() or "general"
        context_value = TargetContext(str(target_context or TargetContext.LAB))
        continuity_value = ContinuityMode(
            str(continuity_mode or ContinuityMode.SINGLE_RUN)
        )
        preset = self.presets.get(preset_value)
        if context_value not in preset.allowed_target_contexts:
            raise ValueError(
                f"preset {preset.preset_id!r} does not allow target_context "
                f"{context_value.value!r}"
            )
        if continuity_value not in preset.allowed_continuity_modes:
            raise ValueError(
                f"preset {preset.preset_id!r} does not allow continuity_mode "
                f"{continuity_value.value!r}"
            )
        if context_value is TargetContext.COMPETITION and not str(adapter_id or "").strip():
            raise ValueError(
                "target_context='competition' requires a registered Competition/Evaluator adapter"
            )

        role_surface, role_profile, role_skills = self._resolve_role_surface(
            role=role,
            profile_id=profile_id,
            preset_id=preset.preset_id,
            task_type=task_type,
        )
        resolved_task_type = str(task_type or "").strip() or (
            role_surface.task_types[0]
            if role_surface is not None
            else "general"
        )
        if preset.allowed_roles and role_profile.role not in preset.allowed_roles:
            raise ValueError(
                f"role {role_profile.role!r} is not allowed by preset {preset.preset_id!r}"
            )

        skill_refs = []
        seen_refs: set[tuple[str, str]] = set()
        for reference in (*preset.default_skill_refs, *role_profile.skill_refs):
            key = (reference.skill_id, reference.version)
            if key not in seen_refs:
                seen_refs.add(key)
                skill_refs.append(reference)
        manifest_by_ref = {
            (item.skill_id, item.version): item
            for item in (*role_skills, *extra_skills)
        }
        missing_skill_refs = [
            f"{reference.skill_id}@{reference.version}"
            for reference in skill_refs
            if (reference.skill_id, reference.version) not in manifest_by_ref
        ]
        if missing_skill_refs:
            raise ValueError(
                "resolved profile references skills without manifests: "
                + ",".join(missing_skill_refs)
            )
        skills = tuple(
            manifest_by_ref[(reference.skill_id, reference.version)]
            for reference in skill_refs
        )

        profile = AgentProfileSpec(
            profile_id=role_profile.profile_id,
            version=role_profile.version,
            role=role_profile.role,
            preset_id=preset.preset_id,
            preset_version=preset.version,
            target_context=context_value,
            continuity_mode=continuity_value,
            registry_version=self.registry_hash,
            domains=role_profile.domains,
            preset_guidance=preset.guidance,
            mission_guidance=role_profile.mission_guidance,
            skill_refs=tuple(skill_refs),
            tool_policy=_compose_capability_policy(
                (preset.tool_policy, role_profile.tool_policy)
            ),
            context_policy=_compose_context_policy(
                preset.context_policy,
                role_profile.context_policy,
            ),
            memory_policy=_compose_memory_policy(
                preset.memory_policy,
                role_profile.memory_policy,
            ),
            delegation_policy=_compose_delegation_policy(
                preset.delegation_policy,
                role_profile.delegation_policy,
            ),
            metadata={
                "task_type": resolved_task_type,
                "role_source": "domain" if role_surface is not None else "core",
                "harness_registry_hash": self.registry_hash,
            },
        )
        return EffectiveAgentProfileResolution(
            profile=profile,
            skills=skills,
            preset=preset,
            role_surface=role_surface,
            registry_hash=self.registry_hash,
            task_type=resolved_task_type,
        )

    def apply_task(
        self,
        task: TaskSpec,
        *,
        agent_role: str = "",
        agent_profile_id: str = "",
        preset_id: str = "",
        target_context: TargetContext | str | None = None,
        continuity_mode: ContinuityMode | str | None = None,
        adapter_id: str = "",
        memory_limit: MemoryProfilePolicy | None = None,
    ) -> TaskSpec:
        has_override = bool(
            agent_role
            or agent_profile_id
            or preset_id
            or target_context is not None
            or continuity_mode is not None
        )
        if task.agent_profile is not None or task.skills:
            if not has_override:
                if memory_limit is not None and task.agent_profile is not None:
                    return task.model_copy(
                        update={
                            "agent_profile": task.agent_profile.model_copy(
                                update={
                                    "memory_policy": task.agent_profile.memory_policy.narrowed(
                                        memory_limit
                                    )
                                }
                            )
                        }
                    )
                return task
            if (
                agent_role or agent_profile_id
            ) and task.agent_profile is not None:
                explicit = self.resolve_effective_profile(
                    role=agent_role,
                    profile_id=agent_profile_id,
                    task_type=task.task_type,
                    preset_id=preset_id or (task.agent_profile.preset_id or "general"),
                    target_context=(
                        target_context
                        if target_context is not None
                        else task.agent_profile.target_context or TargetContext.LAB
                    ),
                    continuity_mode=(
                        continuity_mode
                        if continuity_mode is not None
                        else task.agent_profile.continuity_mode or ContinuityMode.SINGLE_RUN
                    ),
                    adapter_id=adapter_id or task.adapter_id,
                )
                if explicit.profile.profile_id != task.agent_profile.profile_id:
                    raise ValueError(
                        "explicit agent role does not match the adapter task profile"
                    )
            if memory_limit is not None and task.agent_profile is not None:
                return task.model_copy(
                    update={
                        "agent_profile": task.agent_profile.model_copy(
                            update={
                                "memory_policy": task.agent_profile.memory_policy.narrowed(
                                    memory_limit
                                )
                            }
                        )
                    }
                )
            return task

        resolution = self.resolve_effective_profile(
            role=agent_role,
            profile_id=agent_profile_id,
            task_type=task.task_type,
            preset_id=preset_id,
            target_context=target_context or TargetContext.LAB,
            continuity_mode=continuity_mode or ContinuityMode.SINGLE_RUN,
            adapter_id=adapter_id or task.adapter_id,
        )
        allowed_actions = list(task.allowed_actions)
        if (
            resolution.profile.delegation_policy.enabled
            and ActionKind.DELEGATE not in allowed_actions
        ):
            finish_index = (
                allowed_actions.index(ActionKind.FINISH)
                if ActionKind.FINISH in allowed_actions
                else len(allowed_actions)
            )
            allowed_actions.insert(finish_index, ActionKind.DELEGATE)
        effective_profile = resolution.profile
        if memory_limit is not None:
            effective_profile = effective_profile.model_copy(
                update={
                    "memory_policy": effective_profile.memory_policy.narrowed(
                        memory_limit
                    )
                }
            )
        return task.model_copy(
            update={
                "agent_profile": effective_profile,
                "skills": resolution.skills,
                "allowed_actions": tuple(allowed_actions),
            }
        )

    def role_pack_references(self) -> dict[str, tuple[str, ...]]:
        return {
            surface.profile.role: tuple(
                dict.fromkeys((surface.pack_id, *surface.supporting_pack_ids))
            )
            for surface in self.domain_agents.surfaces
        }

    def role_capability_coverage(
        self,
        pack_registry: Any,
    ) -> dict[str, tuple[str, ...]]:
        installed_ids = set(pack_registry.installed_pack_ids)
        manifest_by_pack = {
            str(item.get("pack_id") or ""): item
            for item in pack_registry.installed_pack_manifests
            if isinstance(item, Mapping)
        }
        references = self.role_pack_references()
        unknown = sorted(
            {
                pack_id
                for pack_ids in references.values()
                for pack_id in pack_ids
                if pack_id not in installed_ids
            }
        )
        if unknown:
            raise ValueError(
                "role catalog references uninstalled capability packs: "
                + ",".join(unknown)
            )
        orphan = sorted(installed_ids - {pack for packs in references.values() for pack in packs})
        if orphan:
            raise ValueError(
                "installed capability packs have no owning Role: " + ",".join(orphan)
            )
        coverage: dict[str, tuple[str, ...]] = {}
        for role, pack_ids in references.items():
            capabilities: set[str] = set()
            for pack_id in pack_ids:
                manifest = manifest_by_pack[pack_id]
                for raw_capability in manifest.get("capabilities") or ():
                    if isinstance(raw_capability, Mapping):
                        capability_id = str(raw_capability.get("capability_id") or "")
                        if capability_id:
                            capabilities.add(capability_id)
            coverage[role] = tuple(sorted(capabilities))
        return coverage


@lru_cache(maxsize=8)
def _load_harness_registry_cached(
    preset_path: str,
    domain_agent_path: str,
) -> RuntimeV3HarnessRegistry:
    config_path = Path(preset_path)
    if not config_path.is_file():
        raise FileNotFoundError(config_path)
    payload = yaml.safe_load(config_path.read_text(encoding="utf-8-sig")) or {}
    if not isinstance(payload, dict):
        raise ValueError("runtime v3 preset config must be an object")
    if payload.get("schema_version") != PRESET_SCHEMA_VERSION:
        raise ValueError("unsupported runtime v3 preset config schema")
    raw_presets = payload.get("presets")
    if not isinstance(raw_presets, (list, tuple)) or not raw_presets:
        raise ValueError("runtime v3 preset config requires a presets list")
    presets = RuntimeV3PresetRegistry(
        tuple(ExecutionPresetSpec.model_validate(item) for item in raw_presets)
    )
    domain_agents = (
        default_runtime_v3_domain_agents()
        if domain_agent_path == "__default__"
        else _load_domain_agents_from_path(domain_agent_path)
    )
    return RuntimeV3HarnessRegistry(presets=presets, domain_agents=domain_agents)


def _load_domain_agents_from_path(path_text: str) -> RuntimeV3DomainAgentRegistry:
    from agent.harness.domain_agents import load_runtime_v3_domain_agents

    return load_runtime_v3_domain_agents(path_text)


def load_runtime_v3_harness_registry(
    preset_path: str | Path | None = None,
    domain_agent_path: str | Path | None = None,
) -> RuntimeV3HarnessRegistry:
    preset_file = (
        Path(preset_path).expanduser().resolve()
        if preset_path is not None
        else _default_config_path(
            "NETSEC_RUNTIME_V3_HARNESS_CONFIG",
            PRESET_CONFIG_RELATIVE_PATH,
        )
    )
    domain_text = (
        str(Path(domain_agent_path).expanduser().resolve())
        if domain_agent_path is not None
        else "__default__"
    )
    return _load_harness_registry_cached(str(preset_file), domain_text)


def default_runtime_v3_harness_registry() -> RuntimeV3HarnessRegistry:
    return load_runtime_v3_harness_registry()
