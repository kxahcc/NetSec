from __future__ import annotations

import json
import re
import tomllib
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import yaml

from netsec_runtime_v3_contracts import (
    CapabilityPackDefinition,
    CapabilityProviderKind,
)

from agent.kernel.arguments import CapabilityArgumentError
from agent.tools.capability_pack_support import (
    bounded_int,
    bounded_text as _bounded,
    descriptor,
    load_text_input,
    safe_url as _safe_url,
)
from agent.tools.capability_packs import CapabilityPack
from agent.tools.supply_chain_graph_pack import (
    inspect_build_provenance,
    project_supply_chain_entities,
    project_supply_chain_relations,
)
from agent.kernel.execution_limits import raise_if_deadline_expired


LOCK_TEXT_LIMIT = 8 * 1024 * 1024
COMPONENT_LIMIT = 2000
EDGE_LIMIT = 1000
_LOCK_FORMATS = (
    "package-lock-json",
    "yarn-lock",
    "pnpm-lock-yaml",
    "poetry-lock",
    "uv-lock",
    "cargo-lock",
    "go-sum",
    "pipfile-lock",
)
_SBOM_FORMATS = ("cyclonedx-json", "spdx-json")
_SCOPE_RANK = {"unknown": 0, "dev": 1, "optional": 2, "runtime": 3}


def _safe_mapping(
    payload: Mapping[str, Any],
    name: str,
    *,
    required: bool = False,
) -> Mapping[str, Any]:
    value = payload.get(name)
    if value is None:
        if required:
            raise CapabilityArgumentError(f"{name} must be an object")
        return {}
    if not isinstance(value, Mapping):
        raise CapabilityArgumentError(f"{name} must be an object")
    return value


def _mapping_list(
    payload: Mapping[str, Any],
    name: str,
    *,
    required: bool = False,
) -> list[Mapping[str, Any]]:
    value = payload.get(name)
    if value is None:
        if required:
            raise CapabilityArgumentError(f"{name} must be an array")
        return []
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        raise CapabilityArgumentError(f"{name} must be an array")
    rows: list[Mapping[str, Any]] = []
    for index, item in enumerate(value):
        if index % 256 == 0:
            raise_if_deadline_expired()
        if not isinstance(item, Mapping):
            raise CapabilityArgumentError(f"{name}[{index}] must be an object")
        rows.append(item)
    return rows


def _json_object(text: str, label: str) -> Mapping[str, Any]:
    try:
        payload = json.loads(text)
    except ValueError as exc:
        raise CapabilityArgumentError(f"{label} must be valid JSON") from exc
    if not isinstance(payload, Mapping):
        raise CapabilityArgumentError(f"{label} root must be an object")
    return payload


def _toml_object(text: str, label: str) -> Mapping[str, Any]:
    try:
        payload = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError) as exc:
        raise CapabilityArgumentError(f"{label} must be valid TOML") from exc
    if not isinstance(payload, Mapping):
        raise CapabilityArgumentError(f"{label} root must be an object")
    return payload


def _yaml_object(text: str, label: str) -> Mapping[str, Any]:
    try:
        payload = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise CapabilityArgumentError(f"{label} must be valid YAML") from exc
    if not isinstance(payload, Mapping):
        raise CapabilityArgumentError(f"{label} root must be an object")
    return payload


class _ComponentCollector:
    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.rows: list[dict[str, Any]] = []
        self.index: dict[tuple[str, str, str], dict[str, Any]] = {}
        self.total = 0
        self.truncated = False

    def add(
        self,
        ecosystem: str,
        name: Any,
        version: Any,
        *,
        direct: bool | None = None,
        scope: str = "unknown",
        resolved: Any = "",
        integrity: Any = "",
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        clean_name = _bounded(name, 512)
        clean_version = _bounded(version, 128)
        if not clean_name:
            return
        clean_ecosystem = _bounded(ecosystem, 64).casefold() or "unknown"
        clean_scope = scope if scope in _SCOPE_RANK else "unknown"
        key = (clean_ecosystem, clean_name, clean_version)
        existing = self.index.get(key)
        if existing is not None:
            if direct is True:
                existing["direct"] = True
            if _SCOPE_RANK[clean_scope] > _SCOPE_RANK[str(existing["scope"])]:
                existing["scope"] = clean_scope
            if resolved and not existing.get("resolved"):
                existing["resolved"] = _safe_url(resolved)
            if integrity and not existing.get("integrity"):
                existing["integrity"] = _bounded(integrity, 256)
            return
        self.total += 1
        if len(self.rows) >= self.limit:
            self.truncated = True
            return
        row: dict[str, Any] = {
            "ecosystem": clean_ecosystem,
            "name": clean_name,
            "version": clean_version,
            "direct": direct,
            "scope": clean_scope,
        }
        safe_resolved = _safe_url(resolved)
        if safe_resolved:
            row["resolved"] = safe_resolved
        if integrity:
            row["integrity"] = _bounded(integrity, 256)
        if metadata:
            row["metadata"] = dict(metadata)
        self.rows.append(row)
        self.index[key] = row


def _descriptor_name(value: str) -> tuple[str, str]:
    descriptor = value.strip().strip('"').strip("'")
    descriptor = descriptor.split(",", 1)[0].strip().strip('"').strip("'")
    position = descriptor.find("@", 1) if descriptor.startswith("@") else descriptor.find("@")
    if position <= 0:
        return descriptor, ""
    return descriptor[:position], descriptor[position + 1 :]


def _collection_length(value: Any, label: str) -> int:
    if value is None:
        return 0
    if isinstance(value, Mapping):
        return len(value)
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return len(value)
    raise CapabilityArgumentError(f"{label} must be an array or table")


def _parse_package_lock(text: str, collector: _ComponentCollector) -> dict[str, Any]:
    payload = _json_object(text, "npm package lock")
    packages = payload.get("packages")
    lock_version = payload.get("lockfileVersion")
    if packages is not None:
        if not isinstance(packages, Mapping):
            raise CapabilityArgumentError("npm packages must be an object")
        for index, (raw_key, raw_meta) in enumerate(packages.items()):
            if index % 256 == 0:
                raise_if_deadline_expired()
            if not isinstance(raw_meta, Mapping):
                raise CapabilityArgumentError("npm package entry must be an object")
            key = str(raw_key)
            if not key or (raw_meta.get("link") is True and not raw_meta.get("version")):
                continue
            if "node_modules/" in key:
                name = key.rsplit("node_modules/", 1)[-1]
            elif raw_meta.get("resolved") or raw_meta.get("integrity"):
                name = str(raw_meta.get("name") or key)
            else:
                continue
            scope = "dev" if raw_meta.get("dev") else "optional" if raw_meta.get("optional") else "runtime"
            collector.add(
                "npm",
                name,
                raw_meta.get("version"),
                direct=key.count("node_modules/") == 1,
                scope=scope,
                resolved=raw_meta.get("resolved"),
                integrity=raw_meta.get("integrity"),
                metadata={"lockfile_version": lock_version},
            )
        return {"lockfile_version": lock_version}
    dependencies = _safe_mapping(payload, "dependencies", required=True)

    def walk(rows: Mapping[str, Any], depth: int) -> None:
        if depth > 16:
            collector.truncated = True
            return
        for index, (name, raw_meta) in enumerate(rows.items()):
            if index % 256 == 0:
                raise_if_deadline_expired()
            if not isinstance(raw_meta, Mapping):
                raise CapabilityArgumentError("npm dependency entry must be an object")
            scope = "dev" if raw_meta.get("dev") else "optional" if raw_meta.get("optional") else "runtime"
            collector.add(
                "npm",
                name,
                raw_meta.get("version"),
                direct=depth == 0,
                scope=scope,
                resolved=raw_meta.get("resolved"),
                integrity=raw_meta.get("integrity"),
                metadata={"lockfile_version": lock_version},
            )
            nested = raw_meta.get("dependencies")
            if isinstance(nested, Mapping):
                walk(nested, depth + 1)

    walk(dependencies, 0)
    return {"lockfile_version": lock_version}


def _parse_yarn(text: str, collector: _ComponentCollector) -> dict[str, Any]:
    if "__metadata:" in text:
        payload = _yaml_object(text, "Yarn lockfile")
        for index, (descriptor, raw_meta) in enumerate(payload.items()):
            if index % 256 == 0:
                raise_if_deadline_expired()
            if descriptor == "__metadata":
                continue
            if not isinstance(raw_meta, Mapping):
                raise CapabilityArgumentError("Yarn package entry must be an object")
            name, _range = _descriptor_name(str(descriptor))
            version = raw_meta.get("version")
            if not version:
                _name, version = _descriptor_name(str(raw_meta.get("resolution") or ""))
            collector.add(
                "npm",
                name,
                version,
                scope="unknown",
                resolved=raw_meta.get("resolution"),
                integrity=raw_meta.get("checksum"),
                metadata={"layout": "berry"},
            )
        return {"layout": "berry"}
    blocks: list[list[str]] = []
    current: list[str] = []
    for line in text.splitlines():
        raise_if_deadline_expired()
        if not line.strip():
            if current:
                blocks.append(current)
                current = []
        else:
            current.append(line)
    if current:
        blocks.append(current)
    if not blocks:
        raise CapabilityArgumentError("Yarn lockfile contains no package entries")
    for block in blocks:
        header = next((line for line in block if line and not line[0].isspace()), "")
        if not header.endswith(":"):
            continue
        name, _range = _descriptor_name(header[:-1])
        version = resolved = integrity = ""
        for line in block[1:]:
            stripped = line.strip()
            if stripped.startswith("version "):
                version = stripped.split(None, 1)[1].strip('"')
            elif stripped.startswith("resolved "):
                resolved = stripped.split(None, 1)[1].strip('"')
            elif stripped.startswith("integrity "):
                integrity = stripped.split(None, 1)[1].strip('"')
        collector.add(
            "npm",
            name,
            version,
            scope="unknown",
            resolved=resolved,
            integrity=integrity,
            metadata={"layout": "classic"},
        )
    return {"layout": "classic"}


def _pnpm_key(key: str, meta: Mapping[str, Any]) -> tuple[str, str]:
    name = _bounded(meta.get("name"), 512)
    version = _bounded(meta.get("version"), 128)
    if name and version:
        return name, version
    raw = key.lstrip("/").split("(", 1)[0]
    position = raw.find("@", 1) if raw.startswith("@") else raw.find("@")
    if position > 0:
        return raw[:position], raw[position + 1 :]
    if "/" in raw:
        candidate_name, candidate_version = raw.rsplit("/", 1)
        return candidate_name, candidate_version
    return raw, ""


def _parse_pnpm(text: str, collector: _ComponentCollector) -> dict[str, Any]:
    payload = _yaml_object(text, "pnpm lockfile")
    packages = _safe_mapping(payload, "packages", required=True)
    direct_runtime: set[str] = set()
    direct_dev: set[str] = set()
    direct_optional: set[str] = set()
    importers = payload.get("importers")
    importer_rows = (
        [value for value in importers.values() if isinstance(value, Mapping)]
        if isinstance(importers, Mapping)
        else [payload]
    )
    for importer in importer_rows:
        for field, bucket in (
            ("dependencies", direct_runtime),
            ("devDependencies", direct_dev),
            ("optionalDependencies", direct_optional),
        ):
            group = importer.get(field)
            if isinstance(group, Mapping):
                bucket.update(str(name) for name in group)
    for index, (key, raw_meta) in enumerate(packages.items()):
        if index % 256 == 0:
            raise_if_deadline_expired()
        if not isinstance(raw_meta, Mapping):
            raise CapabilityArgumentError("pnpm package entry must be an object")
        name, version = _pnpm_key(str(key), raw_meta)
        scope = "runtime" if name in direct_runtime else "dev" if name in direct_dev else "optional" if name in direct_optional else "unknown"
        resolution = raw_meta.get("resolution")
        integrity = resolution.get("integrity") if isinstance(resolution, Mapping) else ""
        collector.add(
            "npm",
            name,
            version,
            direct=name in (direct_runtime | direct_dev | direct_optional),
            scope=scope,
            integrity=integrity,
            metadata={"lockfile_version": payload.get("lockfileVersion")},
        )
    return {"lockfile_version": payload.get("lockfileVersion")}


def _parse_toml_packages(
    text: str,
    collector: _ComponentCollector,
    *,
    format_name: str,
) -> dict[str, Any]:
    payload = _toml_object(text, format_name)
    packages = _mapping_list(payload, "package", required=True)
    for index, raw in enumerate(packages):
        if index % 256 == 0:
            raise_if_deadline_expired()
        name = raw.get("name")
        version = raw.get("version") or raw.get("versionInfo")
        if not name:
            continue
        source = raw.get("source")
        resolved = ""
        metadata: dict[str, Any] = {}
        if format_name == "poetry-lock":
            metadata["file_count"] = _collection_length(
                raw.get("files"), "Poetry package files"
            )
            metadata["optional"] = bool(raw.get("optional"))
            if isinstance(source, Mapping):
                resolved = _safe_url(source.get("url"))
                metadata["source_type"] = _bounded(source.get("type"), 64)
            collector.add(
                "pypi",
                name,
                version,
                scope="optional" if raw.get("optional") else "runtime",
                resolved=resolved,
                metadata=metadata,
            )
        elif format_name == "uv-lock":
            if isinstance(source, Mapping):
                resolved = _safe_url(
                    source.get("registry")
                    or source.get("git")
                    or source.get("url")
                    or ""
                )
                metadata["source_keys"] = sorted(str(key) for key in source)[:8]
                metadata["local"] = any(
                    key in source for key in ("editable", "directory", "virtual")
                )
            else:
                resolved = _safe_url(source)
            metadata["dependency_count"] = _collection_length(
                raw.get("dependencies"), "uv package dependencies"
            )
            metadata["wheel_count"] = _collection_length(
                raw.get("wheels"), "uv package wheels"
            )
            collector.add(
                "pypi",
                name,
                version,
                scope="runtime",
                resolved=resolved,
                metadata=metadata,
            )
        else:
            raw_source = _bounded(source, 1024)
            if "+" in raw_source:
                scheme, _, url = raw_source.partition("+")
                metadata["source_kind"] = scheme
                resolved = _safe_url(url)
            else:
                resolved = _safe_url(raw_source)
            metadata["dependency_count"] = _collection_length(
                raw.get("dependencies"), "Cargo package dependencies"
            )
            collector.add(
                "cargo",
                name,
                version,
                scope="runtime",
                resolved=resolved,
                integrity=raw.get("checksum"),
                metadata=metadata,
            )
    return {"package_count": len(packages)}


def _parse_go_sum(
    text: str,
    collector: _ComponentCollector,
    *,
    limit: int,
) -> dict[str, Any]:
    grouped: dict[tuple[str, str], list[str]] = {}
    errors = 0
    truncated = False
    for index, raw in enumerate(text.splitlines()):
        if index % 512 == 0:
            raise_if_deadline_expired()
        line = raw.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 3:
            errors += 1
            continue
        module, version, digest = parts
        kind = "module"
        if version.endswith("/go.mod"):
            version = version[: -len("/go.mod")]
            kind = "go.mod"
        key = (module, version)
        if key not in grouped:
            if len(grouped) >= limit:
                truncated = True
                continue
            grouped[key] = []
        grouped[key].append(f"{kind}:{_bounded(digest, 128)}")
    for (module, version), hashes in grouped.items():
        collector.add(
            "go",
            module,
            version,
            scope="runtime",
            metadata={"hash_count": len(hashes), "hashes": hashes[:8]},
        )
    return {"parse_errors": errors, "truncated": truncated}


def _parse_pipfile(text: str, collector: _ComponentCollector) -> dict[str, Any]:
    payload = _json_object(text, "Pipfile.lock")
    for field, scope in (("default", "runtime"), ("develop", "dev")):
        group = _safe_mapping(payload, field)
        for index, (name, raw_meta) in enumerate(group.items()):
            if index % 256 == 0:
                raise_if_deadline_expired()
            if not isinstance(raw_meta, Mapping):
                raise CapabilityArgumentError("Pipfile dependency must be an object")
            version = _bounded(raw_meta.get("version"), 128).lstrip("=")
            hashes = raw_meta.get("hashes")
            collector.add(
                "pypi",
                name,
                version,
                scope=scope,
                metadata={
                    "hash_count": _collection_length(
                        hashes, "Pipfile package hashes"
                    ),
                },
            )
    return {"meta": bool(payload.get("_meta"))}


def _detect_lock_format(text: str, source: str) -> str:
    local_source = source[len("workspace:") :] if source.startswith("workspace:") else source
    name = local_source.replace("\\", "/").rsplit("/", 1)[-1].casefold()
    explicit_names = {
        "package-lock.json": "package-lock-json",
        "npm-shrinkwrap.json": "package-lock-json",
        "yarn.lock": "yarn-lock",
        "pnpm-lock.yaml": "pnpm-lock-yaml",
        "pnpm-lock.yml": "pnpm-lock-yaml",
        "poetry.lock": "poetry-lock",
        "uv.lock": "uv-lock",
        "cargo.lock": "cargo-lock",
        "go.sum": "go-sum",
        "pipfile.lock": "pipfile-lock",
    }
    if name in explicit_names:
        return explicit_names[name]
    stripped = text.lstrip()
    if stripped.startswith("{"):
        payload = _json_object(text, "lockfile")
        if "lockfileVersion" in payload and (
            isinstance(payload.get("packages"), Mapping)
            or isinstance(payload.get("dependencies"), Mapping)
        ):
            return "package-lock-json"
        if isinstance(payload.get("default"), Mapping) or isinstance(
            payload.get("develop"), Mapping
        ):
            return "pipfile-lock"
    if "[[package]]" in text:
        if "[metadata]" in text and "lock-version" in text:
            return "poetry-lock"
        if "requires-python" in text or "resolution-markers" in text:
            return "uv-lock"
        if re.search(r"^version\s*=\s*3\s*$", text, re.MULTILINE):
            return "cargo-lock"
    raise CapabilityArgumentError(
        "dependency lock format is ambiguous; provide the format argument"
    )


def inspect_dependency_lock(
    arguments: Mapping[str, Any],
    workspace: Path,
) -> Mapping[str, Any]:
    text, source = load_text_input(
        arguments,
        workspace,
        max_bytes=LOCK_TEXT_LIMIT,
        label="dependency lockfile",
    )
    limit = bounded_int(
        arguments,
        "limit",
        default=COMPONENT_LIMIT,
        minimum=1,
        maximum=5000,
    )
    requested = _bounded(arguments.get("format"), 64).casefold()
    format_name = requested or _detect_lock_format(text, source)
    if format_name not in _LOCK_FORMATS:
        raise CapabilityArgumentError(
            f"unsupported dependency lock format: {format_name}"
        )
    collector = _ComponentCollector(limit)
    if format_name == "package-lock-json":
        details = _parse_package_lock(text, collector)
    elif format_name == "yarn-lock":
        details = _parse_yarn(text, collector)
    elif format_name == "pnpm-lock-yaml":
        details = _parse_pnpm(text, collector)
    elif format_name in {"poetry-lock", "uv-lock", "cargo-lock"}:
        details = _parse_toml_packages(text, collector, format_name=format_name)
    elif format_name == "go-sum":
        details = _parse_go_sum(text, collector, limit=limit)
    else:
        details = _parse_pipfile(text, collector)
    counts = Counter(row["ecosystem"] for row in collector.rows)
    return {
        "kind": "dependency_lock_inventory",
        "status": "ok",
        "summary": (
            f"{format_name} resolved {collector.total} unique component(s) "
            f"and returned {len(collector.rows)}"
        ),
        "payload": {
            "source": source,
            "format": format_name,
            "component_count": collector.total,
            "returned_count": len(collector.rows),
            "ecosystem_counts": dict(sorted(counts.items())),
            "components": collector.rows,
            "details": details,
            "limits": {"components": limit, "text_bytes": LOCK_TEXT_LIMIT},
            "truncated": bool(collector.truncated or details.get("truncated")),
        },
    }


def _purl_ecosystem(raw: Any) -> str:
    value = _bounded(raw, 512)
    if value.startswith("pkg:"):
        remainder = value[4:]
        return remainder.split("/", 1)[0].split("@", 1)[0].casefold()
    return "unknown"


def _parse_cyclonedx(
    payload: Mapping[str, Any],
    collector: _ComponentCollector,
    *,
    edge_limit: int,
) -> tuple[list[dict[str, str]], int, bool]:
    components = _mapping_list(payload, "components")
    for index, raw in enumerate(components):
        if index % 256 == 0:
            raise_if_deadline_expired()
        purl = _bounded(raw.get("purl"), 1024)
        hashes = raw.get("hashes")
        licenses = raw.get("licenses")
        license_projection_truncated = False
        license_ids: list[str] = []
        if isinstance(licenses, Sequence) and not isinstance(licenses, (str, bytes)):
            license_projection_truncated = len(licenses) > 16
            for item in licenses[:16]:
                if not isinstance(item, Mapping):
                    continue
                inner = item.get("license")
                if isinstance(inner, Mapping):
                    license_ids.append(
                        _bounded(inner.get("id") or inner.get("name"), 128)
                    )
                elif item.get("expression"):
                    license_ids.append(_bounded(item.get("expression"), 128))
        if license_projection_truncated:
            collector.truncated = True
        collector.add(
            _purl_ecosystem(purl),
            raw.get("name") or purl,
            raw.get("version") or "",
            scope=_bounded(raw.get("scope") or "unknown", 64).casefold(),
            metadata={
                "type": _bounded(raw.get("type"), 64),
                "purl": purl,
                "hash_count": _collection_length(hashes, "CycloneDX hashes"),
                "licenses": [item for item in license_ids if item][:16],
                "licenses_truncated": license_projection_truncated,
            },
        )
    dependencies = _mapping_list(payload, "dependencies")
    edges: list[dict[str, str]] = []
    total_edges = 0
    for raw in dependencies:
        source = _bounded(raw.get("ref"), 1024)
        targets = raw.get("dependsOn")
        if not isinstance(targets, Sequence) or isinstance(targets, (str, bytes)):
            continue
        for target in targets:
            total_edges += 1
            if len(edges) < edge_limit:
                edges.append({"from": source, "to": _bounded(target, 1024)})
    return edges, total_edges, total_edges > len(edges)


def _parse_spdx(
    payload: Mapping[str, Any],
    collector: _ComponentCollector,
    *,
    edge_limit: int,
) -> tuple[list[dict[str, str]], int, bool]:
    packages = _mapping_list(payload, "packages")
    for index, raw in enumerate(packages):
        if index % 256 == 0:
            raise_if_deadline_expired()
        purl = ""
        external = raw.get("externalRefs")
        if isinstance(external, Sequence) and not isinstance(external, (str, bytes)):
            for reference_index, reference in enumerate(external):
                if reference_index % 256 == 0:
                    raise_if_deadline_expired()
                if not isinstance(reference, Mapping):
                    continue
                locator = _bounded(reference.get("referenceLocator"), 1024)
                if locator.startswith("pkg:"):
                    purl = locator
                    break
        collector.add(
            _purl_ecosystem(purl),
            raw.get("name") or raw.get("SPDXID") or purl,
            raw.get("versionInfo") or "",
            scope="runtime",
            resolved=raw.get("downloadLocation"),
            metadata={
                "spdx_id": _bounded(raw.get("SPDXID"), 256),
                "license_concluded": _bounded(raw.get("licenseConcluded"), 256),
                "license_declared": _bounded(raw.get("licenseDeclared"), 256),
                "purl": purl,
            },
        )
    relationships = _mapping_list(payload, "relationships")
    rows: list[dict[str, str]] = []
    total = len(relationships)
    for raw in relationships[:edge_limit]:
        rows.append(
            {
                "from": _bounded(raw.get("spdxElementId"), 512),
                "type": _bounded(raw.get("relationshipType"), 128),
                "to": _bounded(raw.get("relatedSpdxElement"), 512),
            }
        )
    return rows, total, total > len(rows)


def inspect_sbom(
    arguments: Mapping[str, Any],
    workspace: Path,
) -> Mapping[str, Any]:
    text, source = load_text_input(
        arguments,
        workspace,
        max_bytes=LOCK_TEXT_LIMIT,
        label="SBOM",
    )
    limit = bounded_int(
        arguments,
        "limit",
        default=COMPONENT_LIMIT,
        minimum=1,
        maximum=5000,
    )
    payload = _json_object(text, "SBOM")
    requested = _bounded(arguments.get("format"), 64).casefold()
    if requested:
        format_name = requested
    elif str(payload.get("bomFormat") or "").casefold() == "cyclonedx":
        format_name = "cyclonedx-json"
    elif payload.get("spdxVersion"):
        format_name = "spdx-json"
    else:
        raise CapabilityArgumentError("SBOM format must be CycloneDX or SPDX")
    if format_name not in _SBOM_FORMATS:
        raise CapabilityArgumentError(f"unsupported SBOM format: {format_name}")
    collector = _ComponentCollector(limit)
    edge_limit = min(limit, EDGE_LIMIT)
    if format_name == "cyclonedx-json":
        edges, total_edges, edge_truncated = _parse_cyclonedx(
            payload,
            collector,
            edge_limit=edge_limit,
        )
        relationships: list[dict[str, str]] = []
    else:
        relationships, total_edges, edge_truncated = _parse_spdx(
            payload,
            collector,
            edge_limit=edge_limit,
        )
        edges = []
    counts = Counter(row["ecosystem"] for row in collector.rows)
    return {
        "kind": "supply_chain_sbom",
        "status": "ok",
        "summary": (
            f"{format_name} returned {len(collector.rows)} of "
            f"{collector.total} component(s)"
        ),
        "payload": {
            "source": source,
            "format": format_name,
            "component_count": collector.total,
            "returned_count": len(collector.rows),
            "ecosystem_counts": dict(sorted(counts.items())),
            "components": collector.rows,
            "dependency_edges": edges,
            "edge_count": total_edges,
            "relationships": relationships,
            "limits": {"components": limit, "edges": edge_limit},
            "truncated": bool(collector.truncated or edge_truncated),
        },
    }


def build_dependency_lock_pack(workspace: Path) -> CapabilityPack:
    def lock_handler(arguments, task, provider):
        del task, provider
        return inspect_dependency_lock(arguments, workspace)

    def sbom_handler(arguments, task, provider):
        del task, provider
        return inspect_sbom(arguments, workspace)

    shared_schema = {
        "path": {"type": "string", "required": False},
        "data": {"type": "string", "required": False},
        "format": {"type": "string", "required": False},
        "limit": {
            "type": "integer",
            "required": False,
            "minimum": 1,
            "maximum": 5000,
        },
    }
    graph_schema = {
        **shared_schema,
        "kind": {
            "type": "string",
            "required": False,
            "enum": ["auto", "lock", "sbom"],
        },
    }
    return CapabilityPack(
        CapabilityPackDefinition(
            pack_id="supply-chain",
            domains=(
                "vulnerability-discovery",
                "supply-chain",
                "dependency",
                "sbom",
            ),
            description=(
                "Resolved dependency lockfile and SBOM inventory without "
                "vulnerability verdicts."
            ),
            capabilities=(
                descriptor(
                    "supply_chain.lock.inspect",
                    ("vulnerability-discovery", "supply-chain", "dependency"),
                    "Normalize bounded npm, yarn, pnpm, Poetry, uv, Cargo, Go and Pipfile lockfiles into resolved components.",
                    input_schema=shared_schema,
                ),
                descriptor(
                    "supply_chain.sbom.inspect",
                    ("vulnerability-discovery", "supply-chain", "sbom"),
                    "Project CycloneDX or SPDX JSON components and dependency relationships without inventing vulnerability verdicts.",
                    input_schema=shared_schema,
                ),
                descriptor(
                    "supply_chain.entity.project",
                    ("supply-chain", "graph", "entity", "sbom", "dependency"),
                    "Project parsed lockfile or SBOM components into canonical package and document entities with bounded metadata.",
                    input_schema=graph_schema,
                ),
                descriptor(
                    "supply_chain.relation.dependsOn",
                    ("supply-chain", "graph", "relation", "sbom", "dependency"),
                    "Project explicit lockfile containment and SBOM dependency relationships without inventing transitive edges.",
                    input_schema=graph_schema,
                ),
                descriptor(
                    "supply_chain.build.provenance",
                    ("supply-chain", "build", "provenance", "slsa", "artifact"),
                    "Parse bounded in-toto SLSA provenance JSON into artifact, builder and material relations.",
                    input_schema={
                        "path": {"type": "string", "required": False},
                        "data": {"type": "string", "required": False},
                    },
                ),
            ),
        ),
        {},
        capability_handlers={
            "supply_chain.lock.inspect": {
                CapabilityProviderKind.PYTHON_RUNTIME: lock_handler,
            },
            "supply_chain.sbom.inspect": {
                CapabilityProviderKind.PYTHON_RUNTIME: sbom_handler,
            },
            "supply_chain.entity.project": {
                CapabilityProviderKind.PYTHON_RUNTIME: lambda arguments, task, provider: project_supply_chain_entities(
                    arguments, workspace
                ),
            },
            "supply_chain.relation.dependsOn": {
                CapabilityProviderKind.PYTHON_RUNTIME: lambda arguments, task, provider: project_supply_chain_relations(
                    arguments, workspace
                ),
            },
            "supply_chain.build.provenance": {
                CapabilityProviderKind.PYTHON_RUNTIME: lambda arguments, task, provider: inspect_build_provenance(
                    arguments, workspace
                ),
            },
        },
    )
