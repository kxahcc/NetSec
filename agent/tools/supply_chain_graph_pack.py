from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from agent.kernel.arguments import CapabilityArgumentError
from agent.tools.capability_pack_support import (
    bounded_int,
    bounded_text,
    load_text_input,
    safe_url,
)


SUPPLY_CHAIN_TEXT_LIMIT = 2 * 1024 * 1024
SUPPLY_CHAIN_ENTITY_LIMIT = 2000
SUPPLY_CHAIN_RELATION_LIMIT = 2000
PROVENANCE_SUBJECT_LIMIT = 512
PROVENANCE_MATERIAL_LIMIT = 512


def _json_mapping(
    arguments: Mapping[str, Any],
    workspace: Path,
    *,
    label: str,
) -> tuple[Mapping[str, Any], str]:
    text, source = load_text_input(
        arguments,
        workspace,
        max_bytes=SUPPLY_CHAIN_TEXT_LIMIT,
        label=label,
    )
    try:
        payload = json.loads(text)
    except ValueError as exc:
        raise CapabilityArgumentError(f"{label} must be valid JSON") from exc
    if not isinstance(payload, Mapping):
        raise CapabilityArgumentError(f"{label} root must be an object")
    return payload, source


def _input_kind(
    arguments: Mapping[str, Any],
    workspace: Path,
) -> tuple[str, dict[str, Any], str]:
    requested = bounded_text(arguments.get("kind"), 16).casefold()
    text, source = load_text_input(
        arguments,
        workspace,
        max_bytes=SUPPLY_CHAIN_TEXT_LIMIT,
        label="supply-chain input",
    )
    document: Mapping[str, Any] | None = None
    try:
        parsed = json.loads(text)
        if isinstance(parsed, Mapping):
            document = parsed
    except ValueError:
        document = None
    if requested == "sbom" or (
        requested in {"", "auto"}
        and document is not None
        and ("bomFormat" in document or "spdxVersion" in document)
    ):
        from agent.tools.dependency_lock_pack import inspect_sbom

        result = dict(inspect_sbom(arguments, workspace))
        return "sbom", result, source
    if requested in {"", "auto", "lock"}:
        from agent.tools.dependency_lock_pack import inspect_dependency_lock

        result = dict(inspect_dependency_lock(arguments, workspace))
        return "lock", result, source
    raise CapabilityArgumentError("kind must be auto, lock or sbom")


def _package_key(component: Mapping[str, Any]) -> str:
    ecosystem = bounded_text(component.get("ecosystem"), 64) or "unknown"
    name = bounded_text(component.get("name"), 512)
    version = bounded_text(component.get("version"), 128)
    if not name:
        return ""
    return f"{ecosystem}:{name}@{version}" if version else f"{ecosystem}:{name}"


def _entity_from_component(
    component: Mapping[str, Any],
    *,
    input_kind: str,
) -> dict[str, Any] | None:
    key = _package_key(component)
    if not key:
        return None
    metadata = component.get("metadata")
    metadata = metadata if isinstance(metadata, Mapping) else {}
    attributes: dict[str, Any] = {
        "ecosystem": bounded_text(component.get("ecosystem"), 64),
        "name": bounded_text(component.get("name"), 512),
        "version": bounded_text(component.get("version"), 128),
        "scope": bounded_text(component.get("scope"), 32),
        "direct": component.get("direct"),
    }
    purl = bounded_text(metadata.get("purl"), 1024)
    if purl.startswith("pkg:"):
        attributes["purl"] = purl
    licenses = metadata.get("licenses")
    if isinstance(licenses, (list, tuple)):
        attributes["licenses"] = [
            bounded_text(item, 128)
            for item in licenses[:16]
            if bounded_text(item, 128)
        ]
    spdx_id = bounded_text(metadata.get("spdx_id"), 256)
    if spdx_id:
        attributes["spdx_id"] = spdx_id
    return {
        "entity_type": "package",
        "key": key,
        "input_kind": input_kind,
        "attributes": attributes,
    }


def _component_entities(
    payload: Mapping[str, Any],
    *,
    input_kind: str,
    limit: int,
) -> tuple[list[dict[str, Any]], int, bool]:
    raw_components = payload.get("components")
    components = raw_components if isinstance(raw_components, list) else []
    entities: list[dict[str, Any]] = []
    seen: set[str] = set()
    total = 0
    truncated = bool(payload.get("truncated"))
    for component in components:
        if not isinstance(component, Mapping):
            continue
        entity = _entity_from_component(component, input_kind=input_kind)
        if entity is None or entity["key"] in seen:
            continue
        seen.add(entity["key"])
        total += 1
        if len(entities) < limit:
            entities.append(entity)
        else:
            truncated = True
    return entities, total, truncated


def project_supply_chain_entities(
    arguments: Mapping[str, Any],
    workspace: Path,
) -> Mapping[str, Any]:
    input_kind, result, source = _input_kind(arguments, workspace)
    if result.get("status") != "ok":
        raise CapabilityArgumentError(
            str(result.get("summary") or "supply-chain parsing failed")
        )
    payload = result.get("payload")
    if not isinstance(payload, Mapping):
        raise CapabilityArgumentError("supply-chain result has no structured payload")
    limit = bounded_int(
        arguments,
        "limit",
        default=SUPPLY_CHAIN_ENTITY_LIMIT,
        minimum=1,
        maximum=SUPPLY_CHAIN_ENTITY_LIMIT,
    )
    entities: list[dict[str, Any]] = [
        {
            "entity_type": "supply_manifest" if input_kind == "lock" else "sbom_document",
            "key": ("supply_manifest:" if input_kind == "lock" else "sbom_document:") + source,
            "input_kind": input_kind,
            "attributes": {
                "source": source,
                "format": bounded_text(payload.get("format"), 64),
            },
        }
    ]
    package_entities, package_total, truncated = _component_entities(
        payload,
        input_kind=input_kind,
        limit=max(0, limit - 1),
    )
    entities.extend(package_entities)
    return {
        "kind": "supply_chain_entities",
        "status": "ok",
        "summary": f"projected {len(package_entities)} canonical package entity(s) from {input_kind}",
        "payload": {
            "source": source,
            "input_kind": input_kind,
            "format": bounded_text(payload.get("format"), 64),
            "entity_count": package_total + 1,
            "returned_count": len(entities),
            "entities": entities,
            "truncated": truncated or len(entities) < package_total + 1,
            "limits": {"entities": limit, "text_bytes": SUPPLY_CHAIN_TEXT_LIMIT},
        },
    }


def _component_lookup(
    payload: Mapping[str, Any],
    *,
    input_kind: str,
    limit: int,
) -> tuple[dict[str, str], list[dict[str, Any]], int, bool]:
    raw_components = payload.get("components")
    components = raw_components if isinstance(raw_components, list) else []
    lookup: dict[str, str] = {}
    entities: list[dict[str, Any]] = []
    seen: set[str] = set()
    total = 0
    truncated = bool(payload.get("truncated"))
    for component in components:
        if not isinstance(component, Mapping):
            continue
        entity = _entity_from_component(component, input_kind=input_kind)
        if entity is None or entity["key"] in seen:
            continue
        key = str(entity["key"])
        seen.add(key)
        total += 1
        if len(entities) < limit:
            entities.append(entity)
        else:
            truncated = True
        lookup[key] = key
        name = bounded_text(component.get("name"), 512)
        version = bounded_text(component.get("version"), 128)
        if name and version:
            lookup[f"{name}@{version}"] = key
        if name:
            lookup.setdefault(name, key)
        purl = bounded_text(entity["attributes"].get("purl"), 1024)
        if purl:
            lookup[purl] = key
        spdx_id = bounded_text(entity["attributes"].get("spdx_id"), 256)
        if spdx_id:
            lookup[spdx_id] = key
    return lookup, entities, total, truncated


def project_supply_chain_relations(
    arguments: Mapping[str, Any],
    workspace: Path,
) -> Mapping[str, Any]:
    input_kind, result, source = _input_kind(arguments, workspace)
    if result.get("status") != "ok":
        raise CapabilityArgumentError(
            str(result.get("summary") or "supply-chain parsing failed")
        )
    payload = result.get("payload")
    if not isinstance(payload, Mapping):
        raise CapabilityArgumentError("supply-chain result has no structured payload")
    limit = bounded_int(
        arguments,
        "limit",
        default=SUPPLY_CHAIN_RELATION_LIMIT,
        minimum=1,
        maximum=SUPPLY_CHAIN_RELATION_LIMIT,
    )
    document_type = "supply_manifest" if input_kind == "lock" else "sbom_document"
    document_key = ("supply_manifest:" if input_kind == "lock" else "sbom_document:") + source
    lookup, entities, component_total, truncated = _component_lookup(
        payload,
        input_kind=input_kind,
        limit=max(0, min(SUPPLY_CHAIN_ENTITY_LIMIT, limit)),
    )
    relations: list[dict[str, Any]] = []
    unresolved = 0
    unsupported = 0

    def add_relation(
        relation_type: str,
        source_type: str,
        source_value: str,
        target_type: str,
        target_value: str,
        attributes: Mapping[str, Any] | None = None,
    ) -> None:
        nonlocal truncated
        if not source_value or not target_value or source_value == target_value:
            return
        if len(relations) >= limit:
            truncated = True
            return
        relations.append(
            {
                "relation_type": relation_type,
                "source_type": source_type,
                "source_value": source_value,
                "target_type": target_type,
                "target_value": target_value,
                "attributes": dict(attributes or {}),
            }
        )

    for entity in entities:
        add_relation(
            "contains",
            document_type,
            document_key,
            "package",
            str(entity["key"]),
            {"direct": entity["attributes"].get("direct"), "scope": entity["attributes"].get("scope")},
        )

    if input_kind == "sbom":
        dependency_edges = payload.get("dependency_edges")
        if isinstance(dependency_edges, list):
            for edge in dependency_edges:
                if not isinstance(edge, Mapping):
                    continue
                source_key = lookup.get(bounded_text(edge.get("from"), 1024))
                target_key = lookup.get(bounded_text(edge.get("to"), 1024))
                if source_key and target_key:
                    add_relation("depends_on", "package", source_key, "package", target_key)
                else:
                    unresolved += 1
        relationships = payload.get("relationships")
        if isinstance(relationships, list):
            for row in relationships:
                if not isinstance(row, Mapping):
                    continue
                relation_type = bounded_text(row.get("type"), 128).casefold()
                source_key = lookup.get(bounded_text(row.get("from"), 1024))
                target_key = lookup.get(bounded_text(row.get("to"), 1024))
                if relation_type == "depends_on":
                    mapped = ("depends_on", source_key, target_key)
                elif relation_type == "dependency_of":
                    mapped = ("depends_on", target_key, source_key)
                elif relation_type == "contains":
                    mapped = ("contains", source_key, target_key)
                elif relation_type == "built_from":
                    mapped = ("built_from", source_key, target_key)
                else:
                    unsupported += 1
                    continue
                if mapped[1] and mapped[2]:
                    add_relation(mapped[0], "package", mapped[1], "package", mapped[2])
                else:
                    unresolved += 1

    return {
        "kind": "supply_chain_relations",
        "status": "ok",
        "summary": f"projected {len(relations)} supply-chain relation(s) from {input_kind}",
        "payload": {
            "source": source,
            "input_kind": input_kind,
            "format": bounded_text(payload.get("format"), 64),
            "document": {"entity_type": document_type, "key": document_key},
            "entities": entities,
            "relations": relations,
            "relation_count": len(relations),
            "component_count": component_total,
            "unresolved_edge_count": unresolved,
            "unsupported_relation_count": unsupported,
            "truncated": truncated,
            "limits": {"relations": limit, "entities": SUPPLY_CHAIN_ENTITY_LIMIT},
        },
    }


def _digest_map(value: Any) -> dict[str, str]:
    if not isinstance(value, Mapping):
        return {}
    return {
        bounded_text(key, 32): bounded_text(digest, 256)
        for key, digest in list(value.items())[:16]
        if bounded_text(key, 32) and bounded_text(digest, 256)
    }


def inspect_build_provenance(
    arguments: Mapping[str, Any],
    workspace: Path,
) -> Mapping[str, Any]:
    document, source = _json_mapping(
        arguments,
        workspace,
        label="build provenance",
    )
    predicate = document.get("predicate")
    predicate_type = bounded_text(document.get("predicateType"), 512)
    statement_type = bounded_text(document.get("_type"), 512)
    subject_rows = document.get("subject")
    supported = (
        "in-toto.io/Statement" in statement_type
        and isinstance(subject_rows, list)
        and isinstance(predicate, Mapping)
        and "slsa.dev/provenance" in predicate_type
    )
    if not supported:
        return {
            "kind": "supply_chain_build_provenance",
            "status": "unknown",
            "summary": "unsupported build provenance format; expected in-toto SLSA JSON",
            "payload": {
                "supported": False,
                "source": source,
                "statement_type": statement_type,
                "predicate_type": predicate_type,
                "issues": ["expected in-toto Statement with SLSA provenance predicate"],
            },
        }
    assert isinstance(predicate, Mapping)
    artifacts: list[dict[str, Any]] = []
    for raw in subject_rows[:PROVENANCE_SUBJECT_LIMIT]:
        if not isinstance(raw, Mapping):
            continue
        name = bounded_text(raw.get("name"), 1024)
        if not name:
            continue
        digests = _digest_map(raw.get("digest"))
        key = f"artifact:{name}"
        artifacts.append({"key": key, "name": name, "digests": digests})
    builder = predicate.get("builder")
    run_details = predicate.get("runDetails")
    if isinstance(run_details, Mapping) and isinstance(run_details.get("builder"), Mapping):
        builder = run_details.get("builder")
    builder_id = bounded_text(
        builder.get("id") if isinstance(builder, Mapping) else builder,
        1024,
    )
    build_definition = predicate.get("buildDefinition")
    build_type = bounded_text(
        build_definition.get("buildType")
        if isinstance(build_definition, Mapping)
        else predicate.get("buildType"),
        512,
    )
    raw_materials: Any = ()
    if isinstance(build_definition, Mapping):
        raw_materials = build_definition.get("resolvedDependencies") or ()
    if not raw_materials:
        raw_materials = predicate.get("materials") or ()
    materials: list[dict[str, Any]] = []
    if isinstance(raw_materials, (list, tuple)):
        for raw in raw_materials[:PROVENANCE_MATERIAL_LIMIT]:
            if not isinstance(raw, Mapping):
                continue
            uri = safe_url(raw.get("uri") or raw.get("name"))
            if not uri:
                continue
            materials.append(
                {
                    "key": f"material:{uri}",
                    "uri": uri,
                    "digests": _digest_map(raw.get("digest")),
                }
            )
    relations: list[dict[str, Any]] = []
    for artifact in artifacts:
        for material in materials:
            if len(relations) >= SUPPLY_CHAIN_RELATION_LIMIT:
                break
            relations.append(
                {
                    "relation_type": "built_from",
                    "source_type": "build_artifact",
                    "source_value": artifact["key"],
                    "target_type": "build_material",
                    "target_value": material["key"],
                    "attributes": {"build_type": build_type},
                }
            )
        if builder_id and len(relations) < SUPPLY_CHAIN_RELATION_LIMIT:
            relations.append(
                {
                    "relation_type": "built_by",
                    "source_type": "build_artifact",
                    "source_value": artifact["key"],
                    "target_type": "builder",
                    "target_value": bounded_text(builder_id, 1024),
                    "attributes": {"build_type": build_type},
                }
            )
    slsa_version = (
        "v1"
        if "/provenance/v1" in predicate_type
        else "v0.2"
        if "/provenance/v0.2" in predicate_type
        else "SLSA"
    )
    return {
        "kind": "supply_chain_build_provenance",
        "status": "ok",
        "summary": f"projected {len(artifacts)} artifact(s) and {len(materials)} material link(s) from {slsa_version} provenance",
        "payload": {
            "supported": True,
            "source": source,
            "format": "in-toto-slsa",
            "slsa_version": slsa_version,
            "builder_id": builder_id,
            "build_type": build_type,
            "artifacts": artifacts,
            "materials": materials,
            "relations": relations,
            "truncated": len(artifacts) >= PROVENANCE_SUBJECT_LIMIT
            or len(materials) >= PROVENANCE_MATERIAL_LIMIT
            or len(relations) >= SUPPLY_CHAIN_RELATION_LIMIT,
            "issues": [],
        },
    }


__all__ = [
    "project_supply_chain_entities",
    "project_supply_chain_relations",
    "inspect_build_provenance",
]
