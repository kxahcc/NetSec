from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from netsec_runtime_v3_contracts import (
    CapabilityAsset,
    CapabilityCoverage,
    CapabilityRelation,
    CapabilitySignal,
    Observation,
    bounded_strings as _strings,
    bounded_text as _text,
    capability_asset as _asset,
    capability_coverage as _coverage,
    capability_relation as _relation,
    capability_signal as _signal,
    mapping_rows as _mapping_list,
)


_SOURCE_FILE_SUFFIXES = (
    ".py",
    ".pyi",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".java",
    ".go",
    ".rs",
    ".c",
    ".cc",
    ".cpp",
    ".h",
    ".hpp",
    ".cs",
    ".php",
    ".rb",
)


def _add_asset(
    assets: list[CapabilityAsset],
    seen: set[tuple[str, str]],
    asset_type: str,
    value: Any,
    *,
    attributes: Mapping[str, Any] | None = None,
) -> str:
    clean_type = _text(asset_type, 80)
    clean_value = _text(value, 2000)
    if not clean_type or not clean_value:
        return ""
    key = (clean_type, clean_value)
    if key not in seen:
        seen.add(key)
        assets.append(
            _asset(clean_type, clean_value, attributes=dict(attributes or {}))
        )
    return clean_value


def _add_relation(
    relations: list[CapabilityRelation],
    seen: set[tuple[str, str, str, str, str]],
    relation_type: str,
    source_type: str,
    source_value: Any,
    target_type: str,
    target_value: Any,
    *,
    attributes: Mapping[str, Any] | None = None,
) -> None:
    source = _text(source_value, 2000)
    target = _text(target_value, 2000)
    if not source or not target or source == target:
        return
    key = (relation_type, source_type, source, target_type, target)
    if key in seen:
        return
    seen.add(key)
    relations.append(
        _relation(
            relation_type,
            source_type,
            source,
            target_type,
            target,
            attributes=dict(attributes or {}),
        )
    )


def _normalize_source_index(
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
]:
    assets: list[CapabilityAsset] = []
    coverage: list[CapabilityCoverage] = []
    signals: list[CapabilitySignal] = []
    relations: list[CapabilityRelation] = []
    asset_seen: set[tuple[str, str]] = set()
    relation_seen: set[tuple[str, str, str, str, str]] = set()
    root = _text(payload.get("root") or observation.target or "source_workspace", 1024)
    _add_asset(assets, asset_seen, "source_repository", root)
    files = _mapping_list(payload.get("files"), limit=5000)
    for item in files[:2000]:
        path = _text(item.get("path"), 1024)
        if not path:
            continue
        _add_asset(
            assets,
            asset_seen,
            "source_file",
            path,
            attributes={
                "suffix": _text(item.get("suffix"), 32),
                "size": item.get("size"),
            },
        )
        _add_relation(
            relations,
            relation_seen,
            "contains",
            "source_repository",
            root,
            "source_file",
            path,
        )
    if len(files) > 2000:
        signals.append(
            _signal(
                "source_index_truncated",
                summary=observation.summary,
                details={"file_count": len(files), "projected_count": 2000},
            )
        )
    coverage.append(
        _coverage(
            "source_inventory",
            root,
            "observed" if files else "observed_negative",
            summary=observation.summary,
            details={"file_count": len(files), "projected_count": min(len(files), 2000)},
        )
    )
    return assets, coverage, signals, relations


def _normalize_source_search(
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
]:
    stdout = payload.get("stdout") or payload.get("output") or ""
    matches = [line for line in str(stdout).splitlines() if line.strip()]
    coverage = [
        _coverage(
            "source_search",
            observation.target or observation.source_capability or "source_workspace",
            "observed" if matches else "observed_negative",
            summary=observation.summary,
            details={"match_count": len(matches), "truncated": bool(payload.get("truncated"))},
        )
    ]
    signals = [
        _signal(
            "source_search_matches",
            summary=observation.summary,
            details={"match_count": len(matches)},
        )
    ]
    return [], coverage, signals, []


def _node_type(value: str, *, files: set[str], symbols: set[str], modules: set[str]) -> str:
    if value in symbols or (":" in value and not value.startswith("http")):
        return "source_symbol"
    if value in files or value.casefold().endswith(_SOURCE_FILE_SUFFIXES):
        return "source_file"
    if value in modules:
        return "source_module"
    return "source_module"


def _normalize_source_graph(
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
]:
    assets: list[CapabilityAsset] = []
    coverage: list[CapabilityCoverage] = []
    signals: list[CapabilitySignal] = []
    relations: list[CapabilityRelation] = []
    asset_seen: set[tuple[str, str]] = set()
    relation_seen: set[tuple[str, str, str, str, str]] = set()
    root = _text(payload.get("root") or observation.target or "source_workspace", 1024)
    files = _mapping_list(payload.get("files"), limit=2000)
    symbols = _mapping_list(payload.get("symbols"), limit=5000)
    imports = _mapping_list(payload.get("imports"), limit=5000)
    calls = _mapping_list(payload.get("calls"), limit=5000)
    edges = _mapping_list(payload.get("edges"), limit=5000)
    file_paths = {_text(item.get("path"), 1024) for item in files if _text(item.get("path"), 1024)}
    symbol_ids = {_text(item.get("id"), 1024) for item in symbols if _text(item.get("id"), 1024)}
    module_names = {_text(item.get("module"), 1024) for item in files if _text(item.get("module"), 1024)}
    _add_asset(assets, asset_seen, "source_repository", root)
    for item in files:
        path = _text(item.get("path"), 1024)
        if not path:
            continue
        _add_asset(
            assets,
            asset_seen,
            "source_file",
            path,
            attributes={
                "language": _text(item.get("language"), 64),
                "module": _text(item.get("module"), 512),
                "symbol_count": item.get("symbol_count"),
                "import_count": item.get("import_count"),
                "parse_error": bool(item.get("parse_error")),
                "analysis_complete": bool(item.get("analysis_complete")),
            },
        )
        _add_relation(
            relations,
            relation_seen,
            "contains",
            "source_repository",
            root,
            "source_file",
            path,
        )
        module = _text(item.get("module"), 1024)
        if module:
            _add_asset(
                assets,
                asset_seen,
                "source_module",
                module,
                attributes={"language": _text(item.get("language"), 64)},
            )
            _add_relation(
                relations,
                relation_seen,
                "contains",
                "source_file",
                path,
                "source_module",
                module,
            )
        parse_error = _text(item.get("parse_error"), 512)
        if parse_error and len(signals) < 64:
            signals.append(
                _signal(
                    "source_parse_error",
                    summary=parse_error,
                    details={"path": path},
                )
            )
    for symbol in symbols:
        symbol_id = _text(symbol.get("id"), 1024)
        if not symbol_id:
            continue
        path = _text(symbol.get("path"), 1024)
        _add_asset(
            assets,
            asset_seen,
            "source_symbol",
            symbol_id,
            attributes={
                "name": _text(symbol.get("name"), 512),
                "kind": _text(symbol.get("kind"), 64),
                "path": path,
                "line": symbol.get("line"),
                "end_line": symbol.get("end_line"),
            },
        )
        if path:
            _add_relation(
                relations,
                relation_seen,
                "contains",
                "source_file",
                path,
                "source_symbol",
                symbol_id,
            )
    for row in imports:
        source = _text(row.get("from"), 1024)
        target = _text(row.get("resolved_target") or row.get("target"), 1024)
        if not source or not target:
            continue
        source_type = _node_type(source, files=file_paths, symbols=symbol_ids, modules=module_names)
        target_type = _node_type(target, files=file_paths, symbols=symbol_ids, modules=module_names)
        _add_asset(assets, asset_seen, source_type, source)
        _add_asset(
            assets,
            asset_seen,
            target_type,
            target,
            attributes={"external": not bool(row.get("resolved"))},
        )
        _add_relation(
            relations,
            relation_seen,
            "imports",
            source_type,
            source,
            target_type,
            target,
            attributes={
                "resolved": bool(row.get("resolved")),
                "kind": _text(row.get("kind"), 64),
                "path": _text(row.get("path"), 1024),
                "line": row.get("line"),
            },
        )
    for edge in edges:
        source = _text(edge.get("from"), 1024)
        target = _text(edge.get("to"), 1024)
        kind = _text(edge.get("kind"), 64).casefold()
        if not source or not target:
            continue
        source_type = _node_type(source, files=file_paths, symbols=symbol_ids, modules=module_names)
        target_type = _node_type(target, files=file_paths, symbols=symbol_ids, modules=module_names)
        _add_asset(assets, asset_seen, source_type, source)
        _add_asset(assets, asset_seen, target_type, target)
        _add_relation(
            relations,
            relation_seen,
            "imports" if kind.startswith("import") else "calls",
            source_type,
            source,
            target_type,
            target,
        )
    external = _strings(payload.get("external_or_unresolved_imports"), limit=128)
    for module in external:
        _add_asset(
            assets,
            asset_seen,
            "source_module",
            module,
            attributes={"external": True},
        )
    limitations = _strings(payload.get("analysis_limitations"), limit=32)
    for limitation in limitations[:16]:
        signals.append(
            _signal(
                "source_analysis_limitation",
                summary=limitation,
                details={"root": root},
            )
        )
    if payload.get("truncated") is True:
        signals.append(
            _signal(
                "source_graph_truncated",
                summary=observation.summary,
                details={"counts": payload.get("counts") or {}},
            )
        )
    coverage.extend(
        [
            _coverage(
                "source_inventory",
                root,
                "observed" if files else "observed_negative",
                summary=observation.summary,
                details={"file_count": len(files)},
            ),
            _coverage(
                "source_graph",
                root,
                "observed" if files else "unknown",
                summary=observation.summary,
                details={
                    "file_count": len(files),
                    "symbol_count": len(symbols),
                    "import_count": len(imports),
                    "call_count": len(calls),
                    "edge_count": len(edges),
                    "truncated": bool(payload.get("truncated")),
                },
            ),
            _coverage(
                "source_imports",
                root,
                "observed" if imports else "observed_negative",
                summary=observation.summary,
                details={"import_count": len(imports), "unresolved_count": len(external)},
            ),
            _coverage(
                "source_call_graph",
                root,
                "observed" if calls else "observed_negative",
                summary=observation.summary,
                details={"call_count": len(calls)},
            ),
        ]
    )
    return assets, coverage, signals, relations


def _normalize_project_graph(
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
]:
    assets: list[CapabilityAsset] = []
    coverage: list[CapabilityCoverage] = []
    signals: list[CapabilitySignal] = []
    relations: list[CapabilityRelation] = []
    asset_seen: set[tuple[str, str]] = set()
    relation_seen: set[tuple[str, str, str, str, str]] = set()
    root = _text(payload.get("root") or observation.target or "project", 1024)
    _add_asset(assets, asset_seen, "source_repository", root)
    manifest_rows = _mapping_list(payload.get("manifests"), limit=256)
    manifest_paths: set[str] = set()
    parse_errors = 0
    for row in manifest_rows:
        path = _text(row.get("path"), 1024)
        if not path:
            continue
        manifest_paths.add(path)
        parse_error = _text(row.get("parse_error"), 1000)
        if parse_error:
            parse_errors += 1
        attributes: dict[str, Any] = {
            "kind": _text(row.get("kind"), 80),
            "name": _text(row.get("name"), 256),
            "version": _text(row.get("version"), 256),
            "parse_error": parse_error,
            "dependency_count": len(row.get("dependencies") or ()),
            "command_count": len(row.get("commands") or ()),
        }
        for key in (
            "workspace_members",
            "project_references",
            "path_aliases",
            "build_plugins",
        ):
            value = row.get(key)
            if isinstance(value, (list, tuple)):
                attributes[f"{key}_count"] = len(value)
        _add_asset(assets, asset_seen, "build_manifest", path, attributes=attributes)
        _add_relation(
            relations,
            relation_seen,
            "contains_manifest",
            "source_repository",
            root,
            "build_manifest",
            path,
        )
    project_rows = _mapping_list(payload.get("projects"), limit=256)
    project_directories: set[str] = set()
    for row in project_rows:
        directory = _text(row.get("directory"), 1024) or "."
        project_directories.add(directory)
        _add_asset(
            assets,
            asset_seen,
            "build_project",
            directory,
            attributes={
                "manifest_count": len(row.get("manifests") or ()),
                "command_count": len(row.get("declared_commands") or ()),
                "test_surface_count": len(row.get("test_surfaces") or ()),
                "build_edge_count": len(row.get("build_edges") or ()),
            },
        )
        for manifest in _strings(row.get("manifests"), limit=256):
            if manifest in manifest_paths:
                _add_relation(
                    relations,
                    relation_seen,
                    "defines_project",
                    "build_manifest",
                    manifest,
                    "build_project",
                    directory,
                )
    for row in _mapping_list(payload.get("declared_commands"), limit=1000):
        manifest = _text(row.get("manifest"), 1024)
        name = _text(row.get("name"), 256)
        if not manifest or not name:
            continue
        value = f"{manifest}:{name}"
        _add_asset(
            assets,
            asset_seen,
            "build_command",
            value,
            attributes={
                "name": name,
                "command": _text(row.get("command"), 1000),
                "kind": _text(row.get("kind"), 80),
            },
        )
        _add_relation(
            relations,
            relation_seen,
            "declares_command",
            "build_manifest",
            manifest,
            "build_command",
            value,
        )
    for path in _strings(payload.get("test_surfaces"), limit=2000):
        _add_asset(assets, asset_seen, "test_surface", path)
        owner = next(
            (
                directory
                for directory in sorted(project_directories, key=len, reverse=True)
                if directory == "."
                or Path(path) == Path(directory)
                or Path(directory) in Path(path).parents
            ),
            "",
        )
        if owner:
            _add_relation(
                relations,
                relation_seen,
                "tests_project",
                "build_project",
                owner,
                "test_surface",
                path,
            )
    edges = _mapping_list(payload.get("build_edges"), limit=1024)
    for edge in edges:
        source = _text(edge.get("from"), 1024) or "."
        target = _text(edge.get("to"), 1024) or "."
        _add_asset(assets, asset_seen, "build_project", source)
        _add_asset(assets, asset_seen, "build_project", target)
        _add_relation(
            relations,
            relation_seen,
            _text(edge.get("kind"), 80) or "workspace_member",
            "build_project",
            source,
            "build_project",
            target,
            attributes={"manifest": _text(edge.get("manifest"), 1024)},
        )
    signals.append(
        _signal(
            "project_build_test_graph",
            summary=observation.summary,
            details={
                "manifest_count": len(manifest_rows),
                "project_count": len(project_rows),
                "command_count": len(payload.get("declared_commands") or ()),
                "test_surface_count": len(payload.get("test_surfaces") or ()),
                "build_edge_count": len(edges),
                "parse_error_count": parse_errors,
                "truncated": bool(payload.get("truncated")),
            },
        )
    )
    coverage.extend(
        [
            _coverage(
                "project_build_graph",
                root,
                "observed" if manifest_rows else "observed_negative",
                summary=observation.summary,
                details={
                    "manifest_count": len(manifest_rows),
                    "command_count": len(payload.get("declared_commands") or ()),
                    "parse_error_count": parse_errors,
                },
            ),
            _coverage(
                "project_test_graph",
                root,
                "observed"
                if payload.get("test_surfaces") or payload.get("test_configs")
                else "observed_negative",
                summary=observation.summary,
                details={"test_surface_count": len(payload.get("test_surfaces") or ())},
            ),
            _coverage(
                "project_workspace_graph",
                root,
                "observed" if edges else "observed_negative",
                summary=observation.summary,
                details={"build_edge_count": len(edges)},
            ),
        ]
    )
    return assets, coverage, signals, relations


def _normalize_source(
    kind: str,
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
]:
    if kind == "source_index":
        return _normalize_source_index(payload, observation)
    if kind == "source_search":
        return _normalize_source_search(payload, observation)
    if kind == "source_graph":
        return _normalize_source_graph(payload, observation)
    if kind == "project_build_graph":
        return _normalize_project_graph(payload, observation)
    return [], [], [], []


__all__ = ["_normalize_source"]
