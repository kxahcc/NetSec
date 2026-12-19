"""On-demand adapter from the control-plane Skill registry to Runtime V3.

The adapter deliberately loads only Skills referenced by one agent profile.
The portable Runtime V3 core has no dependency on this module or on the Skill
registry service.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping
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
    def __init__(
        self,
        registry: Any,
        *,
        max_guidance_chars: int = 16000,
        allowed_skill_ids: Iterable[str] | None = None,
    ) -> None:
        self.registry = registry
        self.max_guidance_chars = max(1, int(max_guidance_chars))
        self.allowed_skill_ids = (
            None
            if allowed_skill_ids is None
            else frozenset(
                str(item).strip().casefold()
                for item in allowed_skill_ids
                if str(item).strip()
            )
        )

    def _skill_allowed(self, skill_id: str) -> bool:
        return self.allowed_skill_ids is None or (
            str(skill_id).strip().casefold() in self.allowed_skill_ids
        )

    def load_profile(self, profile: AgentProfileSpec) -> tuple[SkillManifest, ...]:
        return tuple(self.load(reference) for reference in profile.skill_refs)

    def load(self, reference: SkillReference) -> SkillManifest:
        if not self._skill_allowed(reference.skill_id):
            raise RuntimeV3SkillLoadError(
                f"Skill {reference.skill_id}@{reference.version} is not enabled "
                "by the project resource policy"
            )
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

    def search(self, query: str, *, limit: int = 5) -> dict[str, Any]:
        """Search lightweight Skill metadata without loading methodology bodies."""

        normalized = str(query or "").strip()
        raw_results: tuple[tuple[Any, int, tuple[str, ...]], ...] = ()
        if normalized and callable(getattr(self.registry, "search", None)):
            raw_results = tuple(
                self.registry.search(
                    normalized,
                    max_results=max(1, min(int(limit), 20)),
                )
            )
        results: list[dict[str, Any]] = []
        for raw, score, reasons in raw_results:
            record = self._record(raw)
            if record.status is not SkillStatus.APPROVED:
                continue
            if not self._skill_allowed(record.name):
                continue
            results.append(
                {
                    "skill_id": record.name,
                    "version": record.version,
                    "title": str(record.title or record.name)[:240],
                    "summary": str(record.summary or "")[:800],
                    "kind": record.kind.value,
                    "domains": list(
                        _unique(
                            (
                                *record.applies_to.vulnerability_families,
                                *record.tags,
                            )
                        )
                    )[:16],
                    "triggers": list(
                        _unique(
                            (
                                *record.applies_to.technologies,
                                *record.applies_to.services,
                                *record.applies_to.vulnerability_families,
                                *record.tags,
                            )
                        )
                    )[:24],
                    "score": int(score),
                    "match_reasons": list(reasons or ())[:16],
                }
            )
        closest: list[str] = []
        if not results and normalized and callable(
            getattr(self.registry, "closest", None)
        ):
            closest = [
                str(item)
                for item in self.registry.closest(normalized, limit=3)
                if str(item).strip() and self._skill_allowed(str(item))
            ]
        return {
            "query": normalized,
            "results": results,
            "closest": closest,
        }

    def activate(self, skill_id: str, *, version: str = "") -> SkillManifest:
        normalized = str(skill_id or "").strip()
        if not normalized:
            raise RuntimeV3SkillLoadError("skill_id is required")
        if not self._skill_allowed(normalized):
            raise RuntimeV3SkillLoadError(
                f"Skill {normalized} is not enabled by the project resource policy"
            )
        record = self._record(self.registry.get_skill(normalized))
        requested_version = str(version or record.version).strip()
        return self._to_manifest(
            record,
            reference=SkillReference(
                skill_id=record.name,
                version=requested_version,
            ),
        )

    def agent_handler(self):
        """Return the Runtime V3 skill.search capability handler."""

        def handler(
            arguments: Mapping[str, Any],
            task: Any,
            provider: Any,
        ) -> Mapping[str, Any]:
            del provider
            return self._agent_catalog_call(arguments, task)

        return handler

    def _agent_catalog_call(
        self,
        arguments: Mapping[str, Any],
        task: Any,
    ) -> Mapping[str, Any]:
        operation = str(arguments.get("operation") or "search").strip().casefold()
        skill_id = str(arguments.get("skill_id") or "").strip()
        version = str(arguments.get("version") or "").strip()
        if operation not in {"search", "activate", "deactivate"}:
            return {
                "kind": "skill_catalog_error",
                "status": "error",
                "summary": "unsupported skill catalog operation",
                "payload": {"operation": operation},
            }
        if operation in {"activate", "deactivate"} and not skill_id:
            return {
                "kind": "skill_catalog_error",
                "status": "error",
                "summary": f"{operation} requires skill_id",
                "payload": {"operation": operation},
            }
        if operation == "search":
            query = str(arguments.get("query") or getattr(task, "objective", ""))
            found = self.search(
                query,
                limit=int(arguments.get("limit") or 5),
            )
            gap: dict[str, Any] = {}
            policy_disabled = (
                self.allowed_skill_ids is not None
                and not self.allowed_skill_ids
            )
            if not found["results"]:
                if policy_disabled:
                    gap = {
                        "kind": "skill_policy_disabled",
                        "query": found["query"],
                        "message": (
                            "external Skills are disabled by the active project "
                            "resource policy"
                        ),
                    }
                else:
                    gap = {
                        "kind": "unknown_skill_gap",
                        "query": found["query"],
                        "closest": found["closest"],
                    }
            return {
                "kind": "skill_catalog",
                "status": "ok",
                "summary": (
                    "external Skills are disabled by the active project resource policy"
                    if policy_disabled and not found["results"]
                    else "approved skills matched the observed gap"
                    if found["results"]
                    else "no project-enabled Skill matched the observed gap"
                ),
                "payload": {
                    "operation": "search",
                    "query": found["query"],
                    "results": found["results"],
                    "closest": found["closest"],
                    "gap": gap,
                    "policy_filtered": self.allowed_skill_ids is not None,
                    "activated_skills": [],
                    "deactivated_skills": [],
                },
            }
        if operation == "deactivate":
            return {
                "kind": "skill_catalog",
                "status": "ok",
                "summary": f"deactivated skill: {skill_id}",
                "payload": {
                    "operation": "deactivate",
                    "skill_id": skill_id,
                    "activated_skills": [],
                    "deactivated_skills": [skill_id],
                },
            }
        try:
            manifest = self.activate(skill_id, version=version)
        except Exception as exc:  # noqa: BLE001 - unavailable Skill is data
            return {
                "kind": "skill_catalog_error",
                "status": "error",
                "summary": f"skill is unavailable: {type(exc).__name__}: {exc}",
                "payload": {
                    "operation": "activate",
                    "skill_id": skill_id,
                    "version": version,
                },
            }
        return {
            "kind": "skill_catalog",
            "status": "ok",
            "summary": f"activated skill: {manifest.skill_id}@{manifest.version}",
            "payload": {
                "operation": "activate",
                "skill_id": manifest.skill_id,
                "version": manifest.version,
                "activated_skills": [manifest.skill_id],
                "activated_skill_manifests": [manifest.model_dump(mode="json")],
                "deactivated_skills": [],
            },
        }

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

    @staticmethod
    def _record(value: Any) -> NetSecSkill:
        if isinstance(value, NetSecSkill):
            return value
        return NetSecSkill.model_validate(value)
