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
)

from .capabilities import CapabilityHandler, CapabilityRegistry


@dataclass(frozen=True)
class CapabilityPack:
    definition: CapabilityPackDefinition
    handlers: Mapping[CapabilityProviderKind, CapabilityHandler]
    capability_handlers: Mapping[
        str, Mapping[CapabilityProviderKind, CapabilityHandler]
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
        initial_pack_ids: Sequence[str] = (),
        allowed_pack_ids: Sequence[str] | None = None,
    ) -> None:
        self._packs = {pack.definition.pack_id: pack for pack in packs}
        installed_pack_ids = set(self._packs)
        self._allowed_pack_ids = (
            frozenset(str(item) for item in allowed_pack_ids) & installed_pack_ids
            if allowed_pack_ids is not None
            else frozenset(installed_pack_ids)
        )
        self._core_capabilities = tuple(core_capabilities)
        self._core_handlers = dict(core_handlers or {})
        self._active_pack_ids = {
            str(item) for item in initial_pack_ids
        } & set(self._allowed_pack_ids)
        self._lock = RLock()
        search = CapabilityDescriptor(
            capability_id="capability.search",
            domains=("core",),
            description="Search and activate a capability pack for an observed gap.",
            input_schema={"query": {"type": "string"}},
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
        capabilities = (search, mutation_verify, *core_capabilities) + tuple(
            capability
            for pack in packs
            for capability in pack.definition.capabilities
        )
        super().__init__(capabilities, self._core_handlers)
        for pack in packs:
            if pack.cleanup is not None:
                self.register_cleanup(pack.cleanup)
            for capability in pack.definition.capabilities:
                handlers = {
                    **pack.handlers,
                    **pack.capability_handlers.get(capability.capability_id, {}),
                }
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

    @property
    def active_pack_ids(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(sorted(self._active_pack_ids))

    @property
    def allowed_pack_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._allowed_pack_ids))

    def activate_pack(self, pack_id: str) -> CapabilityPack:
        pack = self._packs.get(pack_id)
        if pack is None:
            raise KeyError(pack_id)
        if pack_id not in self._allowed_pack_ids:
            raise ValueError(f"capability pack is not allowed: {pack_id}")
        with self._lock:
            self._active_pack_ids.add(pack_id)
        return pack

    def restore_from_observations(self, observations: Sequence[Observation]) -> None:
        with self._lock:
            for observation in observations:
                raw = observation.payload.get("activated_packs")
                if not isinstance(raw, (list, tuple)):
                    continue
                for pack_id in raw:
                    if str(pack_id) in self._allowed_pack_ids:
                        self._active_pack_ids.add(str(pack_id))

    def search(self, query: str, *, limit: int = 5) -> tuple[CapabilitySearchResult, ...]:
        terms = {
            item
            for item in re.split(r"[^a-z0-9_]+", query.casefold())
            if len(item) >= 2
        }
        results: list[CapabilitySearchResult] = []
        for pack_id in sorted(self._allowed_pack_ids):
            pack = self._packs[pack_id]
            definition = pack.definition
            haystack = " ".join(
                (
                    definition.pack_id,
                    definition.description,
                    *definition.domains,
                    *(item.capability_id for item in definition.capabilities),
                    *(item.description for item in definition.capabilities),
                )
            ).casefold()
            score = sum(haystack.count(term) for term in terms)
            if score:
                results.append(
                    CapabilitySearchResult(
                        pack_id=definition.pack_id,
                        description=definition.description,
                        capability_ids=tuple(
                            item.capability_id
                            for item in definition.capabilities
                        ),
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
            active = set(self._active_pack_ids)
        if task.capability_packs:
            requested = {str(item) for item in task.capability_packs}
            active.update(requested & set(self._allowed_pack_ids))
        selected: list[CapabilityDescriptor] = [
            item for item in self._capabilities.values() if "core" in item.domains
        ]
        selected.extend(self._core_capabilities)
        for pack_id in sorted(active):
            pack = self._packs.get(pack_id)
            if pack is not None:
                selected.extend(pack.definition.capabilities)
        if task.capability_ids:
            wanted = set(task.capability_ids)
            selected = [item for item in selected if item.capability_id in wanted]
        visible = tuple(
            {
                item.capability_id: item
                for item in selected
            }.values()
        )
        if include_hidden:
            return visible
        return tuple(
            item
            for item in visible
            if item.metadata.get("model_hidden") is not True
        )

    def _search_handler(
        self,
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ) -> Observation | Mapping[str, Any]:
        query = str(arguments.get("query") or task.objective)
        results = self.search(query)
        activated: list[str] = []
        if bool(arguments.get("activate", True)):
            for result in results[:1]:
                self.activate_pack(result.pack_id)
                activated.append(result.pack_id)
        return {
            "kind": "capability_catalog",
            "status": "ok",
            "summary": "capability packs matched the observed gap",
            "payload": {
                "results": [item.model_dump(mode="json") for item in results],
                "activated_packs": activated,
            },
        }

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
