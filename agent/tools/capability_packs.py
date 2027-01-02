from __future__ import annotations

import re
from dataclasses import dataclass, field
from threading import RLock
from typing import Any, Callable, Mapping, Sequence

from netsec_runtime_v3_contracts import (
    CapabilityDescriptor,
    CapabilityPackDefinition,
    CapabilityProviderKind,
    CapabilitySearchResult,
    Observation,
    TaskSpec,
    is_resident_base_capability,
)

from agent.runtime.capabilities import CapabilityHandler, CapabilityRegistry


@dataclass(frozen=True)
class CapabilityPack:
    definition: CapabilityPackDefinition
    handlers: Mapping[CapabilityProviderKind, CapabilityHandler]
    capability_handlers: Mapping[
        str, Mapping[CapabilityProviderKind, CapabilityHandler | None]
    ] = field(default_factory=dict)
    cleanup: Callable[[], None] | None = None


class CapabilityPackRegistry(CapabilityRegistry):
    """Registry that activates declarative packs after semantic search."""

    def __init__(
        self,
        packs: Sequence[CapabilityPack],
        *,
        core_capabilities: Sequence[CapabilityDescriptor] = (),
        core_handlers: Mapping[CapabilityProviderKind, CapabilityHandler] | None = None,
        resident_capability_ids: Sequence[str] = (),
        skill_search_enabled: bool = False,
        skill_search_handler: CapabilityHandler | None = None,
        initial_pack_ids: Sequence[str] = (),
        allowed_pack_ids: Sequence[str] | None = None,
    ) -> None:
        pack_ids = [pack.definition.pack_id for pack in packs]
        if len(pack_ids) != len(set(pack_ids)):
            duplicates = sorted(
                {pack_id for pack_id in pack_ids if pack_ids.count(pack_id) > 1}
            )
            raise ValueError(f"duplicate capability pack ids: {','.join(duplicates)}")
        capability_owners: dict[str, str] = {}
        reserved_core = [
            capability.capability_id
            for pack in packs
            for capability in pack.definition.capabilities
            if "core" in capability.domains
        ]
        if reserved_core:
            raise ValueError(
                "capability packs cannot claim reserved core domain: "
                + ",".join(sorted(reserved_core))
            )
        for pack in packs:
            for capability in pack.definition.capabilities:
                owner = capability_owners.setdefault(
                    capability.capability_id,
                    pack.definition.pack_id,
                )
                if owner != pack.definition.pack_id:
                    raise ValueError(
                        "capability id is defined by multiple packs: "
                        f"{capability.capability_id} ({owner}, "
                        f"{pack.definition.pack_id})"
                    )
        self._packs = {pack.definition.pack_id: pack for pack in packs}
        installed_pack_ids = set(self._packs)
        missing_dependencies = sorted(
            {
                dependency
                for pack in packs
                for dependency in pack.definition.dependencies
                if dependency not in installed_pack_ids
            }
        )
        if missing_dependencies:
            raise ValueError(
                "capability pack dependencies are not installed: "
                + ",".join(missing_dependencies)
            )
        self._validate_dependency_graph()
        requested_allowed = (
            frozenset(str(item) for item in allowed_pack_ids)
            if allowed_pack_ids is not None
            else frozenset(installed_pack_ids)
        )
        unknown_allowed = sorted(requested_allowed - installed_pack_ids)
        if unknown_allowed:
            raise ValueError(
                "capability environment allow-list packs are not installed: "
                + ",".join(unknown_allowed)
            )
        self._allowed_pack_ids = requested_allowed
        self._core_capabilities = tuple(core_capabilities)
        self._core_handlers = dict(core_handlers or {})
        self._skill_search_handler = skill_search_handler
        self._active_pack_roots: set[str] = set()
        self._active_pack_ids: set[str] = set()
        self._deactivated_pack_ids: set[str] = set()
        self._lock = RLock()
        for pack_id in initial_pack_ids:
            self._activate_pack_closure_locked(str(pack_id))
        search = CapabilityDescriptor(
            capability_id="capability.search",
            domains=("core",),
            description=(
                "Search installed capability packs for an observed gap, or "
                "explicitly activate/deactivate a pack by pack_id. Search results "
                "can be inspected with activate=false; the first match may be "
                "activated when activate=true, and activation is sticky in this Run."
            ),
            input_schema={
                "operation": {
                    "type": "string",
                    "required": False,
                    "enum": ["search", "activate", "deactivate"],
                },
                "query": {"type": "string", "required": False},
                "pack_id": {"type": "string", "required": False},
                "activate": {"type": "boolean", "required": False},
                "limit": {"type": "integer", "required": False},
            },
            requires_scope=False,
            scope_type="none",
            provider_chain=(CapabilityProviderKind.INTERNAL_SERVICE,),
        )
        mutation_verify = CapabilityDescriptor(
            capability_id="mutation.verify_cleanup",
            domains=("core", "mutation"),
            description=(
                "Verify a mutation was restored using baseline, compensating "
                "action and same-target post-cleanup readback observations."
            ),
            input_schema={
                "mutation_id": {"type": "string", "required": True},
                "baseline_observation_id": {"type": "string", "required": True},
                "rollback_observation_id": {"type": "string", "required": True},
                "readback_observation_id": {"type": "string", "required": True},
            },
            requires_scope=False,
            scope_type="none",
            provider_chain=(CapabilityProviderKind.INTERNAL_SERVICE,),
            metadata={"model_hidden": True},
        )
        artifact_read = CapabilityDescriptor(
            capability_id="artifact.read",
            domains=("core", "artifact"),
            description=(
                "Read a bounded slice by the exact persisted `ref` copied from "
                "an evidence pointer's `artifact_ref`; never a workspace path."
            ),
            input_schema={
                "ref": {
                    "type": "string",
                    "required": True,
                    "description": (
                        "artifact_id from evidence_pointers/artifact_refs, never a "
                        "workspace path; workspace files use whitebox.file.read."
                    ),
                },
                "offset": {"type": "integer", "required": False},
                "limit": {"type": "integer", "required": False},
            },
            requires_scope=False,
            scope_type="none",
            provider_chain=(CapabilityProviderKind.INTERNAL_SERVICE,),
        )
        builtin = [search, mutation_verify, artifact_read]
        if skill_search_enabled:
            builtin.append(
                CapabilityDescriptor(
                    capability_id="skill.search",
                    domains=("core", "skill"),
                    description=(
                        "Search approved Skill methodology for an observed gap, "
                        "then explicitly activate or deactivate a skill_id for this "
                        "Run. Activation is sticky and adds only methodology guidance."
                    ),
                    input_schema={
                        "operation": {"type": "string", "required": False},
                        "query": {"type": "string", "required": False},
                        "skill_id": {"type": "string", "required": False},
                        "version": {"type": "string", "required": False},
                        "limit": {"type": "integer", "required": False},
                    },
                    requires_scope=False,
                    scope_type="none",
                    provider_chain=(CapabilityProviderKind.INTERNAL_SERVICE,),
                )
            )
        capabilities = (*builtin, *core_capabilities) + tuple(
            capability for pack in packs for capability in pack.definition.capabilities
        )
        super().__init__(capabilities, self._core_handlers)
        self._capability_versions.update(
            {
                capability.capability_id: str(pack.definition.version or "1")
                for pack in packs
                for capability in pack.definition.capabilities
            }
        )
        resident_ids = frozenset(str(item) for item in resident_capability_ids)
        unknown_resident = sorted(resident_ids - set(self._capabilities))
        if unknown_resident:
            raise ValueError(
                "resident base capabilities are not registered: "
                + ",".join(unknown_resident)
            )
        self._resident_capability_ids = resident_ids
        for pack in packs:
            if pack.cleanup is not None:
                self.register_cleanup(pack.cleanup)
            for capability in pack.definition.capabilities:
                handlers = dict(pack.handlers)
                for provider, handler in pack.capability_handlers.get(
                    capability.capability_id,
                    {},
                ).items():
                    if handler is None:
                        handlers.pop(provider, None)
                    else:
                        handlers[provider] = handler
                for provider, handler in handlers.items():
                    self.register_handler(
                        capability.capability_id,
                        provider,
                        handler,
                    )
        self.register_handler(
            "capability.search",
            CapabilityProviderKind.INTERNAL_SERVICE,
            self._search_handler,
        )
        self.register_handler(
            "mutation.verify_cleanup",
            CapabilityProviderKind.INTERNAL_SERVICE,
            self._mutation_cleanup_handler,
        )
        self.register_handler(
            "artifact.read",
            CapabilityProviderKind.INTERNAL_SERVICE,
            self._artifact_read_handler,
        )
        if skill_search_enabled and skill_search_handler is not None:
            self.register_handler(
                "skill.search",
                CapabilityProviderKind.INTERNAL_SERVICE,
                skill_search_handler,
            )

    @property
    def active_pack_ids(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(sorted(self._active_pack_ids))

    @property
    def resident_capability_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._resident_capability_ids))

    @property
    def builtin_capability_descriptors(self) -> tuple[CapabilityDescriptor, ...]:
        """Return Runtime V3 resident base and core capability descriptors."""

        with self._lock:
            return tuple(
                sorted(
                    (
                        item
                        for item in self._capabilities.values()
                        if "core" in item.domains
                        or is_resident_base_capability(item)
                    ),
                    key=lambda item: item.capability_id,
                )
            )

    @property
    def installed_pack_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._packs))

    @property
    def installed_pack_manifests(self) -> tuple[dict[str, Any], ...]:
        return tuple(
            self._packs[pack_id].definition.model_dump(mode="json")
            for pack_id in sorted(self._packs)
        )

    @property
    def allowed_pack_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._allowed_pack_ids))

    def _pack_eligible_for_task(self, pack_id: str, task: TaskSpec) -> bool:
        """Apply generic, pack-declared activation context to one Run task."""

        pack = self._packs.get(pack_id)
        if pack is None:
            return False
        requirement = str(
            pack.definition.metadata.get("activation_requirement") or ""
        ).strip()
        if not requirement:
            return True
        if requirement == "project_context":
            return bool(str(task.metadata.get("project_id") or "").strip())
        return False

    def activate_pack(self, pack_id: str) -> CapabilityPack:
        pack = self._packs.get(pack_id)
        if pack is None:
            raise KeyError(pack_id)
        with self._lock:
            self._activate_pack_closure_locked(pack_id)
        return pack

    def deactivate_pack(self, pack_id: str) -> tuple[str, ...]:
        """Deactivate one root pack and prune its exclusive dependency closure."""

        with self._lock:
            if pack_id not in self._packs:
                raise ValueError(f"capability pack is not installed: {pack_id}")
            if pack_id not in self._allowed_pack_ids:
                raise ValueError(f"capability pack is not allowed: {pack_id}")
            before = set(self._active_pack_ids)
            candidate_roots = set(self._active_pack_roots)
            candidate_roots.discard(pack_id)
            candidate_active = self._dependency_closure_locked(candidate_roots)
            if pack_id in candidate_active:
                raise ValueError(
                    f"capability pack is still required by an active pack: {pack_id}"
                )
            self._active_pack_roots = candidate_roots
            self._active_pack_ids = candidate_active
            self._deactivated_pack_ids.add(pack_id)
            return tuple(sorted(before - candidate_active))

    @property
    def active_pack_manifests(self) -> tuple[dict[str, Any], ...]:
        with self._lock:
            active = tuple(sorted(self._active_pack_ids))
        return tuple(
            self._packs[pack_id].definition.model_dump(mode="json")
            for pack_id in active
        )

    def restore_from_observations(self, observations: Sequence[Observation]) -> None:
        with self._lock:
            for observation in observations:
                raw = observation.payload.get("activated_packs")
                if not isinstance(raw, (list, tuple)):
                    raw = ()
                for pack_id in raw:
                    if _readable_pack_id(pack_id) and pack_id in self._packs:
                        try:
                            self._activate_pack_closure_locked(str(pack_id))
                        except ValueError:
                            continue
                deactivated = observation.payload.get("deactivated_packs")
                if not isinstance(deactivated, (list, tuple)):
                    continue
                for pack_id in deactivated:
                    if _readable_pack_id(pack_id) and pack_id in self._packs:
                        try:
                            self.deactivate_pack(str(pack_id))
                        except ValueError:
                            continue

    def search(
        self, query: str, *, limit: int = 5
    ) -> tuple[CapabilitySearchResult, ...]:
        return self._search_packs(
            query,
            pack_ids=self._allowed_pack_ids,
            limit=limit,
        )

    def _search_packs(
        self,
        query: str,
        *,
        pack_ids: frozenset[str],
        limit: int,
    ) -> tuple[CapabilitySearchResult, ...]:
        terms = {
            item
            for item in re.findall(r"[a-z0-9_]+", query.casefold())
            if len(item) >= 2
        }
        results: list[CapabilitySearchResult] = []
        for pack_id in sorted(pack_ids):
            pack = self._packs[pack_id]
            definition = pack.definition
            haystack_text = " ".join(
                (
                    definition.pack_id,
                    definition.description,
                    *definition.domains,
                    *(item.capability_id for item in definition.capabilities),
                    *(item.description for item in definition.capabilities),
                )
            ).casefold()
            haystack_tokens = re.findall(r"[a-z0-9_]+", haystack_text)
            score = sum(haystack_tokens.count(term) for term in terms)
            if score:
                results.append(
                    CapabilitySearchResult(
                        pack_id=definition.pack_id,
                        version=definition.version,
                        owner=definition.owner,
                        source=definition.source,
                        domains=definition.domains,
                        description=definition.description,
                        capability_ids=tuple(
                            item.capability_id for item in definition.capabilities
                        ),
                        dependencies=definition.dependencies,
                        manifest_hash=definition.manifest_hash,
                        score=score,
                    )
                )
        results.sort(key=lambda item: (-item.score, item.pack_id))
        return tuple(results[:limit])

    def capabilities_for_task(
        self,
        task: TaskSpec,
        *,
        include_hidden: bool = False,
    ) -> tuple[CapabilityDescriptor, ...]:
        with self._lock:
            for pack_id in task.capability_packs:
                normalized = str(pack_id)
                if (
                    normalized in self._allowed_pack_ids
                    and normalized not in self._deactivated_pack_ids
                    and self._pack_eligible_for_task(normalized, task)
                ):
                    self._activate_pack_closure_locked(normalized)
            active = set(self._active_pack_ids)
        selected: list[CapabilityDescriptor] = [
            item for item in self._capabilities.values() if "core" in item.domains
        ]
        selected.extend(
            self._capabilities[capability_id]
            for capability_id in sorted(self._resident_capability_ids)
            if capability_id not in {
                item.capability_id for item in selected
            }
        )
        selected.extend(self._core_capabilities)
        for pack_id in sorted(active):
            pack = self._packs.get(pack_id)
            if pack is not None and self._pack_eligible_for_task(pack_id, task):
                selected.extend(pack.definition.capabilities)
        if task.capability_ids:
            wanted = set(task.capability_ids)
            selected = [
                item
                for item in selected
                if item.capability_id in wanted
                or item.capability_id in self._resident_capability_ids
            ]
        visible = tuple({item.capability_id: item for item in selected}.values())
        if include_hidden:
            return visible
        return tuple(
            item for item in visible if item.metadata.get("model_hidden") is not True
        )

    def _search_handler(
        self,
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ) -> Observation | Mapping[str, Any]:
        del provider
        operation = str(arguments.get("operation") or "search").strip().casefold()
        pack_id = str(arguments.get("pack_id") or "").strip()
        limit = max(1, min(int(arguments.get("limit") or 5), 20))
        if operation not in {"search", "activate", "deactivate"}:
            return _catalog_error(
                "unsupported capability catalog operation; use search, activate or deactivate",
                operation=operation,
                supported_operations=["search", "activate", "deactivate"],
            )
        if operation in {"activate", "deactivate"} and not pack_id:
            return _catalog_error(
                f"{operation} requires pack_id",
                operation=operation,
            )

        query = str(arguments.get("query") or task.objective)
        eligible_pack_ids = frozenset(
            pack_id
            for pack_id in self._allowed_pack_ids
            if self._pack_eligible_for_task(pack_id, task)
        )
        eligible_installed_ids = frozenset(
            pack_id
            for pack_id in self._packs
            if self._pack_eligible_for_task(pack_id, task)
        )
        results: tuple[CapabilitySearchResult, ...] = ()
        activated: list[str] = []
        deactivated: tuple[str, ...] = ()
        try:
            if operation == "search":
                results = self._search_packs(
                    query,
                    pack_ids=eligible_pack_ids,
                    limit=limit,
                )
                if results and bool(arguments.get("activate", True)):
                    with self._lock:
                        before = set(self._active_pack_ids)
                        self._activate_pack_closure_locked(results[0].pack_id)
                        activated = sorted(self._active_pack_ids - before)
            elif operation == "activate":
                if pack_id not in eligible_pack_ids:
                    raise ValueError(
                        "capability pack is unavailable in the current task context"
                    )
                with self._lock:
                    before = set(self._active_pack_ids)
                    self._activate_pack_closure_locked(pack_id)
                    activated = sorted(self._active_pack_ids - before)
                results = (self._pack_result(pack_id),)
            else:
                deactivated = self.deactivate_pack(pack_id)
        except (KeyError, ValueError) as exc:
            return _catalog_error(
                str(exc) or "capability catalog operation failed",
                operation=operation,
                pack_id=pack_id,
            )

        gap: dict[str, Any] = {}
        if operation == "search" and not results:
            blocked = self._search_packs(
                query,
                pack_ids=eligible_installed_ids - eligible_pack_ids,
                limit=min(limit, 5),
            )
            if not self._allowed_pack_ids:
                gap = {
                    "kind": "capability_policy_disabled",
                    "query": query,
                    "message": (
                        "capability packs are disabled by the active project "
                        "resource policy"
                    ),
                    "catalog_pack_count": 0,
                }
                summary = gap["message"]
            elif blocked:
                gap = {
                    "kind": "capability_policy_blocked",
                    "query": query,
                    "message": (
                        "matching capability packs are installed but not enabled "
                        "by the active project resource policy"
                    ),
                    "blocked_pack_ids": [item.pack_id for item in blocked],
                    "catalog_pack_count": len(self._allowed_pack_ids),
                }
                summary = gap["message"]
            else:
                gap = {
                    "kind": "unknown_capability_gap",
                    "query": query,
                    "catalog_pack_count": len(self._allowed_pack_ids),
                }
                summary = "no enabled capability pack matched the observed gap"
        elif operation == "search":
            summary = "capability packs matched the observed gap"
        elif operation == "activate":
            summary = f"activated capability pack: {pack_id}"
        else:
            summary = f"deactivated capability pack: {pack_id}"
        return {
            "kind": "capability_catalog",
            "status": "ok",
            "summary": summary,
            "payload": {
                "operation": operation,
                "query": query,
                "results": [item.model_dump(mode="json") for item in results],
                "activated_packs": list(dict.fromkeys(activated)),
                "deactivated_packs": list(deactivated),
                "active_pack_manifests": list(self.active_pack_manifests),
                "gap": gap,
            },
        }

    def _pack_result(self, pack_id: str) -> CapabilitySearchResult:
        definition = self._packs[pack_id].definition
        return CapabilitySearchResult(
            pack_id=definition.pack_id,
            version=definition.version,
            owner=definition.owner,
            source=definition.source,
            domains=definition.domains,
            description=definition.description,
            capability_ids=tuple(
                item.capability_id for item in definition.capabilities
            ),
            dependencies=definition.dependencies,
            manifest_hash=definition.manifest_hash,
            score=0,
        )

    def _activate_pack_closure_locked(self, pack_id: str) -> tuple[str, ...]:
        if pack_id not in self._packs:
            raise ValueError(f"capability pack is not installed: {pack_id}")
        if pack_id not in self._allowed_pack_ids:
            raise ValueError(f"capability pack is not allowed: {pack_id}")
        before = set(self._active_pack_ids)
        candidate_roots = {*self._active_pack_roots, pack_id}
        candidate_active = self._dependency_closure_locked(candidate_roots)
        self._active_pack_roots = candidate_roots
        self._active_pack_ids = candidate_active
        self._deactivated_pack_ids.discard(pack_id)
        return tuple(sorted(candidate_active - before))

    def _dependency_closure_locked(self, roots: set[str]) -> set[str]:
        active: set[str] = set()

        def visit(current: str, trail: tuple[str, ...]) -> None:
            if current in trail:
                raise ValueError(
                    "capability pack dependency cycle: "
                    + " -> ".join((*trail, current))
                )
            pack = self._packs.get(current)
            if pack is None:
                raise ValueError(f"capability pack is not installed: {current}")
            if current not in self._allowed_pack_ids:
                raise ValueError(
                    f"capability pack dependency is not allowed: {current}"
                )
            for dependency in pack.definition.dependencies:
                visit(dependency, (*trail, current))
            active.add(current)

        for root in sorted(roots):
            visit(root, ())
        return active

    def _validate_dependency_graph(self) -> None:
        visiting: set[str] = set()
        visited: set[str] = set()

        def visit(pack_id: str) -> None:
            if pack_id in visited:
                return
            if pack_id in visiting:
                raise ValueError(
                    f"capability pack dependency cycle includes: {pack_id}"
                )
            visiting.add(pack_id)
            for dependency in self._packs[pack_id].definition.dependencies:
                if dependency in self._packs:
                    visit(dependency)
            visiting.remove(pack_id)
            visited.add(pack_id)

        for pack_id in self._packs:
            visit(pack_id)

    @staticmethod
    def _mutation_cleanup_handler(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ) -> Observation | Mapping[str, Any]:
        del arguments, task, provider
        return {
            "kind": "mutation_cleanup_error",
            "status": "blocked",
            "summary": "mutation cleanup verification requires ToolRuntime",
        }

    @staticmethod
    def _artifact_read_handler(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ) -> Observation | Mapping[str, Any]:
        del arguments, task, provider
        return {
            "kind": "artifact_read_error",
            "status": "blocked",
            "summary": "artifact reads require ToolRuntime",
        }


def _readable_pack_id(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _catalog_error(
    summary: str,
    **payload: Any,
) -> dict[str, Any]:
    return {
        "kind": "capability_catalog_error",
        "status": "error",
        "summary": summary,
        "payload": payload,
    }
