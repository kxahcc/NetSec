"""On-demand adapter from the control-plane Skill registry to Runtime V3.

The adapter deliberately loads only Skills referenced by one agent profile.
The portable Runtime V3 core has no dependency on this module or on the Skill
registry service.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from typing import Any

from netsec_runtime_v3_contracts import (
    AgentProfileSpec,
    SkillManifest,
    SkillReference,
)
from netsec_skill_service import NetSecSkill, SkillStatus


class RuntimeV3SkillLoadError(ValueError):
    """A referenced Skill cannot be represented safely in Runtime V3."""


def _unique(values: Iterable[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(value.strip() for value in values if value.strip()))


class RuntimeV3SkillRegistryAdapter:
    def __init__(self, registry: Any, *, max_guidance_chars: int = 16000) -> None:
        self.registry = registry
        self.max_guidance_chars = max(1, int(max_guidance_chars))

    def load_profile(self, profile: AgentProfileSpec) -> tuple[SkillManifest, ...]:
        return tuple(self.load(reference) for reference in profile.skill_refs)

    def load(self, reference: SkillReference) -> SkillManifest:
        try:
            record = self.registry.get_skill(reference.skill_id)
        except FileNotFoundError as exc:
            raise RuntimeV3SkillLoadError(
                f"Skill {reference.skill_id}@{reference.version} is unavailable"
            ) from exc
        except Exception as exc:  # noqa: BLE001 - registry failures are data errors here
            raise RuntimeV3SkillLoadError(
                f"Skill {reference.skill_id}@{reference.version} could not be loaded: "
                f"{type(exc).__name__}: {exc}"
            ) from exc
        if not isinstance(record, NetSecSkill):
            try:
                record = NetSecSkill.model_validate(record)
            except Exception as exc:  # noqa: BLE001 - malformed registry data fails closed
                raise RuntimeV3SkillLoadError(
                    f"Skill {reference.skill_id}@{reference.version} has invalid "
                    f"registry metadata: {type(exc).__name__}: {exc}"
                ) from exc
        return self._to_manifest(record, reference=reference)

    def _to_manifest(
        self,
        record: NetSecSkill,
        *,
        reference: SkillReference,
    ) -> SkillManifest:
        identity = f"{record.name}@{record.version}"
        if record.status is not SkillStatus.APPROVED:
            raise RuntimeV3SkillLoadError(
                f"Skill {identity} is not approved for Agent use"
            )
        if record.version != reference.version:
            raise RuntimeV3SkillLoadError(
                f"Skill version mismatch for {reference.skill_id}: "
                f"requested {reference.version}, registry returned {record.version}"
            )
        if len(record.body) > self.max_guidance_chars:
            raise RuntimeV3SkillLoadError(
                f"Skill {identity} exceeds the V3 guidance limit "
                f"({len(record.body)} > {self.max_guidance_chars} characters)"
            )
        applicability = record.applies_to
        triggers = _unique(
            (
                *applicability.technologies,
                *applicability.services,
                *applicability.vulnerability_families,
                *record.tags,
            )
        )
        domains = _unique(
            (
                *applicability.vulnerability_families,
                *record.tags,
            )
        )
        provenance = {
            "schema_version": record.schema_version,
            "name": record.name,
            "version": record.version,
            "kind": record.kind.value,
            "status": record.status.value,
            "path": record.path or "",
            "body_sha256": hashlib.sha256(record.body.encode("utf-8")).hexdigest(),
            "source_run_id": record.source_run_id or "",
            "upstream_refs": list(record.upstream_refs),
            "sanitized": record.review.sanitized,
            "reviewed_by": record.review.reviewed_by or "",
            "review_notes": record.review.notes or "",
            "updated_at": record.updated_at.isoformat(),
        }
        try:
            return SkillManifest(
                skill_id=record.name,
                version=record.version,
                title=record.title or record.name,
                summary=record.summary,
                domains=domains,
                triggers=triggers,
                guidance=record.body,
                allowed_capability_ids=tuple(record.allowed_tools),
                metadata={"registry": provenance},
            )
        except Exception as exc:  # noqa: BLE001 - never emit a partial methodology
            raise RuntimeV3SkillLoadError(
                f"Skill {identity} cannot be represented as a V3 manifest: "
                f"{type(exc).__name__}: {exc}"
            ) from exc
