"""Typed domain contracts shared by Host runtime, context and completion."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any, Literal
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field

from netsec_v2_contracts.class_names import canonical_class_name


class DomainContractModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CompletionPolicy(DomainContractModel):
    """How much residual, low-value coverage may be deferred at finish."""

    schema_version: Literal["netsec.host_completion_policy/1"] = (
        "netsec.host_completion_policy/1"
    )
    mode: Literal["risk_saturation", "coverage_complete", "operator_gated"] = (
        "risk_saturation"
    )
    requested_depth: Literal["discovery", "validation", "impact"] = "validation"
    deferred_endpoint_priority_floor: int = Field(default=30, ge=0, le=100)
    defer_visited_static_surfaces: bool = True
    allow_partial_completion: bool = True
    blocking_debt_kinds: tuple[str, ...] = (
        "proof",
        "mechanism",
        "surface_review",
        "endpoint_visit",
        "mutation",
        "finding_contract",
        "evidence_triage",
        "inventory_overflow",
        "target_unreachable",
    )

    @classmethod
    def default_for(
        cls,
        *,
        risk_mode: str = "",
        requested_depth: str = "validation",
    ) -> "CompletionPolicy":
        depth = canonical_completion_depth(requested_depth)
        floor = {"discovery": 55, "validation": 30, "impact": 10}[depth]
        normalized_risk = str(risk_mode or "").strip().lower()
        return cls(
            mode=(
                "operator_gated"
                if normalized_risk in {"manual_review", "operator_gated"}
                else "risk_saturation"
            ),
            requested_depth=depth,
            deferred_endpoint_priority_floor=floor,
            allow_partial_completion=True,
        )


class TargetActor(DomainContractModel):
    actor_id: str
    kind: Literal["anonymous", "identity", "service", "agent", "unknown"] = "unknown"
    authenticated: bool = False
    roles: tuple[str, ...] = Field(default_factory=tuple)
    session_refs: tuple[str, ...] = Field(default_factory=tuple)


class TargetResource(DomainContractModel):
    resource_id: str
    locator: str
    kind: Literal[
        "endpoint", "input", "file", "service", "session", "state_object", "unknown"
    ] = "unknown"
    method: str = ""
    dynamic: bool = True
    sensitive: bool = False


class TrustBoundary(DomainContractModel):
    boundary_id: str
    actor_id: str
    resource_id: str
    kind: Literal[
        "authentication", "authorization", "tenancy", "state_change", "network", "unknown"
    ] = "unknown"
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)


class TargetRelation(DomainContractModel):
    relation_id: str
    source_id: str
    target_id: str
    kind: Literal[
        "contains",
        "invokes",
        "reads",
        "writes",
        "depends_on",
        "shares_state",
        "authenticates",
        "authorizes",
        "unknown",
    ] = "unknown"
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)


class TargetGraph(DomainContractModel):
    """Durable target model independent of any vulnerability-class vocabulary."""

    schema_version: Literal["netsec.target_graph/1"] = "netsec.target_graph/1"
    actors: tuple[TargetActor, ...] = Field(default_factory=tuple)
    resources: tuple[TargetResource, ...] = Field(default_factory=tuple)
    boundaries: tuple[TrustBoundary, ...] = Field(default_factory=tuple)
    relations: tuple[TargetRelation, ...] = Field(default_factory=tuple)

    def summary(self, *, limit: int = 12) -> dict[str, Any]:
        """Return a compact projection, never the full graph dump."""

        bounded = max(0, limit)
        relation_kind_counts: dict[str, int] = {}
        for row in self.relations:
            relation_kind_counts[row.kind] = relation_kind_counts.get(row.kind, 0) + 1
        return {
            "schema_version": self.schema_version,
            "actor_count": len(self.actors),
            "resource_count": len(self.resources),
            "boundary_count": len(self.boundaries),
            "relation_count": len(self.relations),
            "actor_ids": [row.actor_id for row in self.actors[:bounded]],
            "resource_ids": [row.resource_id for row in self.resources[:bounded]],
            "boundary_ids": [row.boundary_id for row in self.boundaries[:bounded]],
            "relation_kind_counts": dict(sorted(relation_kind_counts.items())),
        }

    def context_summary(self, *, limit: int = 2) -> dict[str, Any]:
        """Prompt-only digest; full typed state remains in the checkpoint."""

        projected = self.summary(limit=limit)
        projected.pop("schema_version", None)
        if not projected["actor_count"]:
            projected.pop("actor_ids", None)
        if not projected["resource_count"]:
            projected.pop("resource_ids", None)
        if not projected["boundary_count"]:
            projected.pop("boundary_count", None)
            projected.pop("boundary_ids", None)
        if projected["relation_count"]:
            projected.pop("relation_count", None)
        else:
            projected.pop("relation_kind_counts", None)
        return projected


def canonical_completion_depth(
    value: Any,
) -> Literal["discovery", "validation", "impact"]:
    """Normalize intake and Host vocabularies to one typed depth value."""

    normalized = str(value or "").strip().lower()
    if normalized in {"direct", "discovery"}:
        return "discovery"
    if normalized in {"deep", "impact"}:
        return "impact"
    return "validation"


def _endpoint_id(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        parsed = urlparse(text)
    except ValueError:
        return ""
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return ""
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{parsed.path or '/'}".rstrip("/")


def derive_target_graph(
    *,
    target: str,
    discovered_endpoints: Iterable[Mapping[str, Any]] = (),
    visited_endpoints: Iterable[Any] = (),
    input_points: Iterable[Mapping[str, Any]] = (),
    target_state: Mapping[str, Any] | None = None,
) -> TargetGraph:
    """Derive the durable actor/resource/boundary graph from typed observations."""

    target_state = target_state if isinstance(target_state, Mapping) else {}
    auth_context = (
        target_state.get("auth_context")
        if isinstance(target_state.get("auth_context"), Mapping)
        else {}
    )
    actors: dict[str, TargetActor] = {
        "actor:anonymous": TargetActor(actor_id="actor:anonymous", kind="anonymous")
    }
    identities = auth_context.get("identities")
    for index, raw in enumerate(identities if isinstance(identities, list) else ()):
        if not isinstance(raw, Mapping):
            continue
        actor_id = str(raw.get("identity_id") or raw.get("id") or f"identity:{index}")
        actors[actor_id] = TargetActor(
            actor_id=actor_id,
            kind="identity",
            authenticated=True,
            roles=tuple(str(item) for item in raw.get("roles") or () if str(item)),
        )
    sessions = auth_context.get("sessions")
    for index, raw in enumerate(sessions if isinstance(sessions, list) else ()):
        if not isinstance(raw, Mapping):
            continue
        actor_id = str(raw.get("identity_id") or raw.get("actor_id") or f"session:{index}")
        prior = actors.get(actor_id)
        actors[actor_id] = TargetActor(
            actor_id=actor_id,
            kind="identity",
            authenticated=bool(raw.get("authenticated")),
            roles=prior.roles if prior else (),
            session_refs=tuple(
                item for item in (str(raw.get("session_id") or ""),) if item
            ),
        )

    resources: dict[str, TargetResource] = {}
    root = _endpoint_id(target)
    if root:
        resources[root] = TargetResource(
            resource_id=root,
            locator=root,
            kind="endpoint",
            dynamic=False,
        )
    for raw in discovered_endpoints:
        if not isinstance(raw, Mapping):
            continue
        locator = _endpoint_id(raw.get("endpoint") or raw.get("url") or raw.get("target"))
        if not locator:
            continue
        resources[locator] = TargetResource(
            resource_id=locator,
            locator=locator,
            kind="endpoint",
            method=str(raw.get("method") or "GET").strip().upper(),
            dynamic=True,
        )
    for raw in visited_endpoints:
        locator = _endpoint_id(raw)
        if not locator:
            continue
        resources.setdefault(
            locator,
            TargetResource(
                resource_id=locator,
                locator=locator,
                kind="endpoint",
                dynamic=True,
            ),
        )
    for raw in input_points:
        if not isinstance(raw, Mapping):
            continue
        endpoint = _endpoint_id(raw.get("endpoint") or raw.get("target"))
        name = str(raw.get("name") or "").strip()
        if not endpoint:
            continue
        resource_id = f"{endpoint}#{str(raw.get('method') or 'GET').upper()}:{name or '*'}"
        resources[resource_id] = TargetResource(
            resource_id=resource_id,
            locator=endpoint,
            kind="input",
            method=str(raw.get("method") or "GET").strip().upper(),
            dynamic=True,
        )

    relations: list[TargetRelation] = []
    if root:
        for resource in resources.values():
            if resource.kind == "endpoint" and resource.resource_id != root:
                relations.append(
                    TargetRelation(
                        relation_id=f"relation:contains:{root}->{resource.resource_id}",
                        source_id=root,
                        target_id=resource.resource_id,
                        kind="contains",
                    )
                )
            elif resource.kind == "input":
                endpoint = _endpoint_id(resource.locator)
                if endpoint:
                    relations.append(
                        TargetRelation(
                            relation_id=(
                                f"relation:contains:{endpoint}->{resource.resource_id}"
                            ),
                            source_id=endpoint,
                            target_id=resource.resource_id,
                            kind="contains",
                        )
                    )

    boundaries: list[TrustBoundary] = []
    authenticated = [row for row in actors.values() if row.authenticated]
    for resource in resources.values():
        if resource.kind != "input":
            continue
        for actor in authenticated:
            boundaries.append(
                TrustBoundary(
                    boundary_id=f"boundary:auth:{actor.actor_id}:{resource.resource_id}",
                    actor_id=actor.actor_id,
                    resource_id=resource.resource_id,
                    kind="authentication",
                )
            )
            relations.append(
                TargetRelation(
                    relation_id=(
                        f"relation:authenticates:{actor.actor_id}->{resource.resource_id}"
                    ),
                    source_id=actor.actor_id,
                    target_id=resource.resource_id,
                    kind="authenticates",
                )
            )
    return TargetGraph(
        actors=tuple(actors.values()),
        resources=tuple(resources.values()),
        boundaries=tuple(boundaries),
        relations=tuple(relations),
    )


_EFFECT_KINDS: dict[str, str] = {
    "sqli": "data_access",
    "path_traversal": "data_access",
    "file_upload": "state_change",
    "command_injection": "execution",
    "xss": "client_execution",
    "csrf": "state_change",
    "access_control": "authorization",
    "weak_session": "authentication",
    "session_fixation": "authentication",
    "auth": "authentication",
    "brute_force": "authentication",
    "default_credentials": "authentication",
    "info_disclosure": "disclosure",
    "open_redirect": "redirection",
    "ssrf": "server_side_request",
    "ssti": "execution",
    "xxe": "data_access",
}


def effect_kind_for_claim(claim: Mapping[str, Any]) -> str:
    explicit = str(claim.get("effect_kind") or "").strip().lower()
    if explicit:
        return explicit
    return _EFFECT_KINDS.get(canonical_class_name(claim.get("claim_class")), "custom")


__all__ = [
    "CompletionPolicy",
    "TargetActor",
    "TargetGraph",
    "TargetRelation",
    "TargetResource",
    "TrustBoundary",
    "canonical_completion_depth",
    "derive_target_graph",
    "effect_kind_for_claim",
]
