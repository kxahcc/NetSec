from __future__ import annotations

import json
import os
import re
import tomllib
import xml.etree.ElementTree as ElementTree
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

from netsec_runtime_v3_contracts import (
    CapabilityPackDefinition,
    CapabilityProviderKind,
)

from agent.kernel.arguments import CapabilityArgumentError
from agent.tools.capability_pack_support import bounded_int, descriptor, workspace_path
from agent.tools.capability_packs import CapabilityPack
from agent.kernel.execution_limits import raise_if_deadline_expired


PROJECT_FILE_LIMIT = 2 * 1024 * 1024
PROJECT_MANIFEST_LIMIT = 128
PROJECT_DEPENDENCY_LIMIT = 256
PROJECT_TEST_SURFACE_LIMIT = 500
_IGNORED_DIRECTORIES = {
    ".git",
    ".hg",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".venv",
    "__pycache__",
    "build",
    "dist",
    "node_modules",
    "venv",
}
_MANIFEST_NAMES = {
    "pyproject.toml",
    "package.json",
    "cargo.toml",
    "go.mod",
    "makefile",
    "gnumakefile",
    "pytest.ini",
    "tox.ini",
    "tsconfig.json",
    "jsconfig.json",
    "pnpm-workspace.yaml",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
}
_TEST_FILE = re.compile(
    r"(?:^test_.*\.py$|^.*_test\.(?:py|go|rs|js|jsx|ts|tsx)$|"
    r"^.*\.(?:test|spec)\.(?:js|jsx|ts|tsx)$)"
)
_MAKE_TARGET = re.compile(r"^([A-Za-z0-9_.%/-][^:=#\s]*)\s*:(?!=)")


def _read_text(path: Path) -> tuple[str | None, str]:
    try:
        if path.stat().st_size > PROJECT_FILE_LIMIT:
            return None, f"file exceeds {PROJECT_FILE_LIMIT} bytes"
        return path.read_text(encoding="utf-8"), ""
    except UnicodeDecodeError as exc:
        return None, f"UnicodeDecodeError: {exc}"
    except OSError as exc:
        return None, f"OSError: {exc}"


def _manifest_kind(name: str) -> str:
    lowered = name.casefold()
    if lowered == "pyproject.toml":
        return "python_pyproject"
    if lowered == "package.json":
        return "node_package"
    if lowered == "cargo.toml":
        return "rust_cargo"
    if lowered == "go.mod":
        return "go_module"
    if lowered in {"makefile", "gnumakefile"}:
        return "makefile"
    if lowered in {"pytest.ini", "tox.ini"}:
        return "test_config"
    if lowered in {"tsconfig.json", "jsconfig.json"}:
        return "typescript_project"
    if lowered == "pnpm-workspace.yaml":
        return "pnpm_workspace"
    if lowered == "pom.xml":
        return "maven_pom"
    if lowered in {
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "settings.gradle.kts",
    }:
        return "gradle_project"
    if lowered.startswith("requirements") and lowered.endswith(".txt"):
        return "python_requirements"
    return "unknown"


def _bounded_strings(
    values: Any,
    *,
    limit: int = PROJECT_DEPENDENCY_LIMIT,
    max_length: int = 512,
) -> list[str]:
    if not isinstance(values, (list, tuple)):
        return []
    return [str(item)[:max_length] for item in values[:limit]]


def _parse_pyproject(text: str) -> dict[str, Any]:
    payload = tomllib.loads(text)
    project = payload.get("project") if isinstance(payload.get("project"), Mapping) else {}
    build = payload.get("build-system") if isinstance(payload.get("build-system"), Mapping) else {}
    tool = payload.get("tool") if isinstance(payload.get("tool"), Mapping) else {}
    poetry = tool.get("poetry") if isinstance(tool.get("poetry"), Mapping) else {}
    commands: list[dict[str, Any]] = []
    script_sources = (
        project.get("scripts") if isinstance(project.get("scripts"), Mapping) else {},
        poetry.get("scripts") if isinstance(poetry.get("scripts"), Mapping) else {},
    )
    for scripts in script_sources:
        for name in sorted(scripts, key=str)[:PROJECT_MANIFEST_LIMIT]:
            commands.append(
                {
                    "name": str(name),
                    "command": str(scripts[name])[:512],
                    "kind": "script",
                }
            )
    dependencies = _bounded_strings(project.get("dependencies"))
    optional = project.get("optional-dependencies")
    optional_counts: dict[str, int] = {}
    if isinstance(optional, Mapping):
        for name, values in sorted(optional.items(), key=lambda item: str(item[0])):
            row = _bounded_strings(values, limit=PROJECT_DEPENDENCY_LIMIT)
            optional_counts[str(name)] = len(row)
            dependencies.extend(row[: max(0, PROJECT_DEPENDENCY_LIMIT - len(dependencies))])
    uv = tool.get("uv") if isinstance(tool.get("uv"), Mapping) else {}
    uv_workspace = (
        uv.get("workspace") if isinstance(uv.get("workspace"), Mapping) else {}
    )
    return {
        "name": str(project.get("name") or poetry.get("name") or ""),
        "version": str(project.get("version") or poetry.get("version") or ""),
        "requires_python": str(project.get("requires-python") or ""),
        "build_backend": str(build.get("build-backend") or ""),
        "dependencies": dependencies[:PROJECT_DEPENDENCY_LIMIT],
        "optional_dependency_group_sizes": optional_counts,
        "commands": commands,
        "workspace_members": _bounded_strings(
            uv_workspace.get("members"),
            limit=PROJECT_MANIFEST_LIMIT,
        ),
        "tool_sections": sorted(str(key) for key in tool.keys())[:64],
    }


def _parse_package_json(text: str) -> dict[str, Any]:
    payload = json.loads(text)
    if not isinstance(payload, dict):
        raise ValueError("package.json root must be an object")
    scripts = payload.get("scripts") if isinstance(payload.get("scripts"), Mapping) else {}
    commands = [
        {
            "name": str(name),
            "command": str(scripts[name])[:512],
            "kind": "script",
        }
        for name in sorted(scripts, key=str)[:PROJECT_MANIFEST_LIMIT]
    ]
    dependencies: list[str] = []
    dependency_groups: dict[str, int] = {}
    for field in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        group = payload.get(field)
        if not isinstance(group, Mapping):
            continue
        dependency_groups[field] = len(group)
        for name, constraint in sorted(group.items(), key=lambda item: str(item[0])):
            if len(dependencies) >= PROJECT_DEPENDENCY_LIMIT:
                break
            dependencies.append(f"{name}@{str(constraint)[:256]}")
    workspaces = payload.get("workspaces")
    workspace_rows: list[Any] = []
    if isinstance(workspaces, list):
        workspace_rows = workspaces[:PROJECT_MANIFEST_LIMIT]
    elif isinstance(workspaces, Mapping) and isinstance(
        workspaces.get("packages"), list
    ):
        workspace_rows = workspaces["packages"][:PROJECT_MANIFEST_LIMIT]
    return {
        "name": str(payload.get("name") or ""),
        "version": str(payload.get("version") or ""),
        "dependencies": dependencies,
        "dependency_group_sizes": dependency_groups,
        "commands": commands,
        "workspaces": workspace_rows,
    }


def _parse_cargo(text: str) -> dict[str, Any]:
    payload = tomllib.loads(text)
    package = payload.get("package") if isinstance(payload.get("package"), Mapping) else {}
    workspace = payload.get("workspace") if isinstance(payload.get("workspace"), Mapping) else {}
    dependencies: list[str] = []
    for field in ("dependencies", "dev-dependencies", "build-dependencies"):
        group = payload.get(field)
        if not isinstance(group, Mapping):
            continue
        for name, value in sorted(group.items(), key=lambda item: str(item[0])):
            if len(dependencies) >= PROJECT_DEPENDENCY_LIMIT:
                break
            dependencies.append(f"{name}:{value}")
    bins = [
        str(item.get("name") or "")
        for item in payload.get("bin") or ()
        if isinstance(item, Mapping)
    ]
    return {
        "name": str(package.get("name") or ""),
        "version": str(package.get("version") or ""),
        "edition": str(package.get("edition") or ""),
        "dependencies": dependencies,
        "workspace_members": _bounded_strings(workspace.get("members"), limit=PROJECT_MANIFEST_LIMIT),
        "binaries": sorted(name for name in bins if name),
        "commands": [
            {"name": name, "command": f"cargo run --bin {name}", "kind": "cargo_bin"}
            for name in sorted(set(bins) - {""})
        ][:PROJECT_MANIFEST_LIMIT],
    }


def _parse_go_mod(text: str) -> dict[str, Any]:
    module = ""
    go_version = ""
    dependencies: list[str] = []
    in_require = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("//"):
            continue
        if line.startswith("module "):
            module = line.split(None, 1)[1].strip()
            continue
        if line.startswith("go "):
            go_version = line.split(None, 1)[1].strip()
            continue
        if line.startswith("require ("):
            in_require = True
            continue
        if in_require and line == ")":
            in_require = False
            continue
        if in_require and len(dependencies) < PROJECT_DEPENDENCY_LIMIT:
            dependencies.append(line[:512])
        elif line.startswith("require ") and len(dependencies) < PROJECT_DEPENDENCY_LIMIT:
            dependencies.append(line[len("require ") :].strip()[:512])
    return {
        "module": module,
        "go_version": go_version,
        "dependencies": dependencies,
        "name": module.rsplit("/", 1)[-1] if module else "",
        "commands": [],
    }


def _parse_requirements(text: str) -> dict[str, Any]:
    dependencies: list[str] = []
    skipped_options = 0
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("-"):
            skipped_options += 1
            continue
        if len(dependencies) < PROJECT_DEPENDENCY_LIMIT:
            dependencies.append(line[:512])
    return {
        "name": "",
        "version": "",
        "dependencies": dependencies,
        "skipped_options": skipped_options,
        "commands": [],
    }


def _parse_makefile(text: str) -> dict[str, Any]:
    targets: list[str] = []
    for line in text.splitlines():
        if line.startswith(("\t", "#")):
            continue
        match = _MAKE_TARGET.match(line)
        if not match:
            continue
        target = match.group(1)
        if target in {".PHONY", ".DEFAULT", ".PRECIOUS"} or target.startswith("."):
            continue
        if target not in targets and len(targets) < PROJECT_MANIFEST_LIMIT:
            targets.append(target)
    return {
        "name": "",
        "version": "",
        "dependencies": [],
        "commands": [
            {"name": target, "command": "", "kind": "make_target"}
            for target in targets
        ],
    }


def _parse_test_config(text: str) -> dict[str, Any]:
    sections = [
        line.strip()[1:-1]
        for line in text.splitlines()
        if line.strip().startswith("[") and line.strip().endswith("]")
    ]
    return {
        "name": "",
        "version": "",
        "dependencies": [],
        "commands": [],
        "sections": sections[:PROJECT_MANIFEST_LIMIT],
    }


def _strip_jsonc(text: str) -> str:
    output: list[str] = []
    index = 0
    length = len(text)
    state = "normal"
    while index < length:
        if index % 4096 == 0:
            raise_if_deadline_expired()
        current = text[index]
        following = text[index + 1] if index + 1 < length else ""
        if state == "normal":
            if current == '"':
                state = "string"
                output.append(current)
            elif current == "/" and following == "/":
                state = "line_comment"
                index += 1
            elif current == "/" and following == "*":
                state = "block_comment"
                index += 1
            else:
                output.append(current)
        elif state == "string":
            output.append(current)
            if current == "\\":
                if index + 1 < length:
                    output.append(text[index + 1])
                    index += 1
            elif current == '"':
                state = "normal"
        elif state == "line_comment":
            if current in "\r\n":
                output.append(current)
                state = "normal"
        elif state == "block_comment":
            if current == "*" and following == "/":
                index += 1
                state = "normal"
            elif current in "\r\n":
                output.append(current)
        index += 1
    cleaned = "".join(output)
    result: list[str] = []
    in_string = False
    escaped = False
    for index, current in enumerate(cleaned):
        if in_string:
            result.append(current)
            if escaped:
                escaped = False
            elif current == "\\":
                escaped = True
            elif current == '"':
                in_string = False
            continue
        if current == '"':
            in_string = True
            result.append(current)
            continue
        if current == ",":
            following = index + 1
            while following < len(cleaned) and cleaned[following] in " \t\r\n":
                following += 1
            if following < len(cleaned) and cleaned[following] in "}]":
                continue
        result.append(current)
    return "".join(result)


def _parse_typescript_project(text: str) -> dict[str, Any]:
    payload = json.loads(_strip_jsonc(text))
    if not isinstance(payload, Mapping):
        raise ValueError("tsconfig root must be an object")
    references = payload.get("references")
    reference_paths = (
        [
            str(item.get("path") or "")[:512]
            for item in references[:PROJECT_MANIFEST_LIMIT]
            if isinstance(item, Mapping) and str(item.get("path") or "").strip()
        ]
        if isinstance(references, list)
        else []
    )
    options = payload.get("compilerOptions")
    options = options if isinstance(options, Mapping) else {}
    path_aliases = options.get("paths")
    alias_rows = (
        sorted(str(key)[:256] for key in path_aliases)[:PROJECT_DEPENDENCY_LIMIT]
        if isinstance(path_aliases, Mapping)
        else []
    )
    return {
        "name": "",
        "version": "",
        "dependencies": alias_rows,
        "commands": [],
        "project_references": reference_paths,
        "path_aliases": alias_rows,
        "include": _bounded_strings(payload.get("include")),
        "exclude": _bounded_strings(payload.get("exclude")),
        "module_resolution": str(options.get("moduleResolution") or "")[:80],
    }


def _parse_pnpm_workspace(text: str) -> dict[str, Any]:
    payload = yaml.safe_load(text) or {}
    if not isinstance(payload, Mapping):
        raise ValueError("pnpm-workspace.yaml root must be an object")
    return {
        "name": "",
        "version": "",
        "dependencies": [],
        "commands": [],
        "workspaces": _bounded_strings(payload.get("packages")),
    }


def _local_xml_name(tag: str) -> str:
    return str(tag).rsplit("}", 1)[-1]


def _first_child_text(node: Any, name: str) -> str:
    for child in list(node):
        if _local_xml_name(child.tag) == name:
            return str(child.text or "").strip()[:512]
    return ""


def _parse_maven_pom(text: str) -> dict[str, Any]:
    root = ElementTree.fromstring(text)
    modules: list[str] = []
    dependencies: list[str] = []
    plugins: list[str] = []
    for node in root.iter():
        name = _local_xml_name(node.tag)
        if name == "modules":
            modules.extend(
                str(child.text or "").strip()[:512]
                for child in list(node)
                if _local_xml_name(child.tag) == "module" and str(child.text or "").strip()
            )
        elif name == "dependencies" and _local_xml_name(node.tag) == "dependencies":
            for dependency in list(node):
                if _local_xml_name(dependency.tag) != "dependency":
                    continue
                artifact = _first_child_text(dependency, "artifactId")
                group = _first_child_text(dependency, "groupId")
                version = _first_child_text(dependency, "version")
                if artifact:
                    dependencies.append(
                        ":".join(item for item in (group, artifact, version) if item)[:512]
                    )
        elif name == "plugin":
            artifact = _first_child_text(node, "artifactId")
            if artifact:
                plugins.append(artifact)
    return {
        "name": _first_child_text(root, "artifactId"),
        "version": _first_child_text(root, "version"),
        "dependencies": list(dict.fromkeys(dependencies))[:PROJECT_DEPENDENCY_LIMIT],
        "commands": [],
        "workspace_members": list(dict.fromkeys(modules))[:PROJECT_MANIFEST_LIMIT],
        "build_plugins": list(dict.fromkeys(plugins))[:PROJECT_MANIFEST_LIMIT],
    }


_GRADLE_INCLUDE = re.compile(
    r"(?:include|includeBuild)\s*\(?\s*['\"]:?([^'\"]+)['\"]",
    re.MULTILINE,
)
_GRADLE_TASK = re.compile(
    r"(?:tasks\.register|tasks\.create|task)\s*\(?\s*['\"]([A-Za-z0-9_.:-]+)['\"]",
    re.MULTILINE,
)
_GRADLE_PLUGIN = re.compile(r"id\s*\(?\s*['\"]([A-Za-z0-9_.-]+)['\"]")


def _parse_gradle_project(text: str) -> dict[str, Any]:
    includes = sorted(dict.fromkeys(match[:256] for match in _GRADLE_INCLUDE.findall(text)))[:PROJECT_MANIFEST_LIMIT]
    tasks = sorted(dict.fromkeys(match[:256] for match in _GRADLE_TASK.findall(text)))[:PROJECT_MANIFEST_LIMIT]
    plugins = sorted(dict.fromkeys(match[:256] for match in _GRADLE_PLUGIN.findall(text)))[:PROJECT_DEPENDENCY_LIMIT]
    return {
        "name": "",
        "version": "",
        "dependencies": plugins,
        "commands": [
            {"name": task, "command": task, "kind": "gradle_task"}
            for task in tasks
        ],
        "workspace_members": includes,
        "build_plugins": plugins,
    }


def _parse_manifest(path: Path, relative: str) -> dict[str, Any]:
    kind = _manifest_kind(path.name)
    text, error = _read_text(path)
    record: dict[str, Any] = {
        "path": relative,
        "kind": kind,
        "name": "",
        "version": "",
        "dependencies": [],
        "commands": [],
        "parse_error": error,
    }
    if text is None:
        return record
    try:
        if kind == "python_pyproject":
            record.update(_parse_pyproject(text))
        elif kind == "node_package":
            record.update(_parse_package_json(text))
        elif kind == "rust_cargo":
            record.update(_parse_cargo(text))
        elif kind == "go_module":
            record.update(_parse_go_mod(text))
        elif kind == "python_requirements":
            record.update(_parse_requirements(text))
        elif kind == "makefile":
            record.update(_parse_makefile(text))
        elif kind == "test_config":
            record.update(_parse_test_config(text))
        elif kind == "typescript_project":
            record.update(_parse_typescript_project(text))
        elif kind == "pnpm_workspace":
            record.update(_parse_pnpm_workspace(text))
        elif kind == "maven_pom":
            record.update(_parse_maven_pom(text))
        elif kind == "gradle_project":
            record.update(_parse_gradle_project(text))
    except (
        json.JSONDecodeError,
        tomllib.TOMLDecodeError,
        yaml.YAMLError,
        ElementTree.ParseError,
        ValueError,
    ) as exc:
        record["parse_error"] = f"{type(exc).__name__}: {exc}"
        record["dependencies"] = []
        record["commands"] = []
    return record


def _scan_project(
    root: Path,
    workspace: Path,
    *,
    max_files: int,
) -> tuple[list[tuple[Path, str]], list[str], bool]:
    manifests: list[tuple[Path, str]] = []
    test_surfaces: list[str] = []
    seen = 0
    truncated = False
    if root.is_file():
        relative = root.relative_to(workspace).as_posix()
        return [(root, relative)], [], False
    for current, directories, names in os.walk(root):
        raise_if_deadline_expired()
        directories[:] = sorted(
            directory
            for directory in directories
            if directory not in _IGNORED_DIRECTORIES
        )
        for name in sorted(names):
            raise_if_deadline_expired()
            path = Path(current) / name
            try:
                path.resolve().relative_to(workspace.resolve())
            except (NotImplementedError, OSError, ValueError):
                continue
            seen += 1
            if seen > max_files:
                truncated = True
                break
            relative = path.relative_to(workspace).as_posix()
            lowered = name.casefold()
            is_manifest = lowered in _MANIFEST_NAMES or (
                lowered.startswith("requirements") and lowered.endswith(".txt")
            )
            parts = {part.casefold() for part in path.relative_to(root).parts[:-1]}
            is_test = bool(_TEST_FILE.match(name)) or bool(
                parts & {"test", "tests", "__tests__"}
            )
            if not is_manifest and not is_test:
                continue
            if is_manifest:
                if len(manifests) < PROJECT_MANIFEST_LIMIT:
                    manifests.append((path, relative))
                else:
                    truncated = True
            if is_test:
                if len(test_surfaces) < PROJECT_TEST_SURFACE_LIMIT:
                    test_surfaces.append(relative)
                else:
                    truncated = True
        if truncated:
            break
    return manifests, test_surfaces, truncated


def _nearest_project_directory(
    test_path: str,
    project_directories: list[str],
) -> str | None:
    surface = Path(test_path)
    owners: list[tuple[int, str]] = []
    for directory in project_directories:
        if directory == ".":
            owners.append((0, directory))
            continue
        root = Path(directory)
        if root in surface.parents:
            owners.append((len(root.parts), directory))
    if not owners:
        return None
    return max(owners, key=lambda item: item[0])[1]


def _build_graph_edges(
    workspace: Path,
    records: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    workspace_root = workspace.resolve()
    edges: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()
    for record in records:
        kind = str(record.get("kind") or "")
        patterns: list[str] = []
        edge_kind = ""
        if kind in {"node_package", "pnpm_workspace"}:
            patterns = [str(item) for item in record.get("workspaces") or ()]
            edge_kind = "workspace_member"
        elif kind == "rust_cargo":
            patterns = [str(item) for item in record.get("workspace_members") or ()]
            edge_kind = "cargo_workspace"
        elif kind == "python_pyproject":
            patterns = [str(item) for item in record.get("workspace_members") or ()]
            edge_kind = "python_workspace"
        elif kind == "typescript_project":
            patterns = [str(item) for item in record.get("project_references") or ()]
            edge_kind = "typescript_reference"
        elif kind == "maven_pom":
            patterns = [str(item) for item in record.get("workspace_members") or ()]
            edge_kind = "maven_module"
        elif kind == "gradle_project":
            patterns = [str(item) for item in record.get("workspace_members") or ()]
            edge_kind = "gradle_subproject"
        if not patterns or not edge_kind:
            continue
        manifest_path = str(record.get("path") or "")
        base = (workspace_root / Path(*Path(manifest_path).parts)).parent
        source = base.relative_to(workspace_root).as_posix() if base != workspace_root else "."
        for raw_pattern in patterns:
            pattern = raw_pattern.strip().replace("\\", "/")
            if not pattern or pattern.startswith("!"):
                continue
            pattern = pattern.removeprefix("./").rstrip("/")
            colon_rooted = pattern.startswith(":")
            pattern = pattern.lstrip(":")
            if not pattern:
                continue
            glob_base = base if not colon_rooted else (workspace_root / manifest_path).parent
            try:
                matches = sorted(glob_base.glob(pattern))
            except (NotImplementedError, OSError, ValueError):
                continue
            for match in matches[:PROJECT_MANIFEST_LIMIT]:
                raise_if_deadline_expired()
                if not match.is_dir():
                    continue
                try:
                    target = match.resolve().relative_to(workspace_root).as_posix()
                except (OSError, ValueError):
                    continue
                key = (source, target, edge_kind, manifest_path)
                if source == target or key in seen:
                    continue
                seen.add(key)
                edges.append(
                    {
                        "from": source,
                        "to": target,
                        "kind": edge_kind,
                        "manifest": manifest_path,
                    }
                )
    return edges[:PROJECT_MANIFEST_LIMIT * 4]


def inspect_project(
    arguments: Mapping[str, Any],
    workspace: Path,
) -> Mapping[str, Any]:
    root = workspace_path(workspace, arguments.get("path") or ".", required=True)
    assert root is not None
    if not root.exists():
        raise CapabilityArgumentError("project path does not exist")
    max_files = bounded_int(
        arguments, "max_files", default=500, minimum=1, maximum=2000
    )
    limit = bounded_int(
        arguments, "limit", default=PROJECT_MANIFEST_LIMIT, minimum=1, maximum=256
    )
    manifests, test_surfaces, scan_truncated = _scan_project(
        root,
        workspace,
        max_files=max_files,
    )
    records = [
        _parse_manifest(path, relative)
        for path, relative in manifests[:limit]
    ]
    projects: dict[str, list[str]] = {}
    commands: list[dict[str, Any]] = []
    configs: list[dict[str, Any]] = []
    for record in records:
        directory = (
            Path(str(record["path"])).parent.as_posix()
            or "."
        )
        projects.setdefault(directory, []).append(str(record["path"]))
        if record["kind"] == "test_config":
            configs.append(
                {
                    "path": record["path"],
                    "sections": record.get("sections") or [],
                    "parse_error": record["parse_error"],
                }
            )
        for command in record.get("commands") or ():
            commands.append(
                {
                    "manifest": record["path"],
                    "name": str(command.get("name") or ""),
                    "command": str(command.get("command") or ""),
                    "kind": str(command.get("kind") or "command"),
                }
            )
    project_rows = [
        {
            "directory": directory,
            "manifests": sorted(paths),
            "declared_commands": [
                item for item in commands if item["manifest"] in paths
            ],
        }
        for directory, paths in sorted(projects.items())
    ]
    tests_by_project = {row["directory"]: [] for row in project_rows}
    for surface in test_surfaces[:PROJECT_TEST_SURFACE_LIMIT]:
        owner = _nearest_project_directory(surface, list(tests_by_project))
        if owner is not None:
            tests_by_project[owner].append(surface)
    for row in project_rows:
        row["test_surfaces"] = tests_by_project[str(row["directory"])]
    build_edges = _build_graph_edges(workspace, records)
    edges_by_project: dict[str, list[dict[str, Any]]] = {}
    for edge in build_edges:
        edges_by_project.setdefault(str(edge["from"]), []).append(edge)
    for row in project_rows:
        row["build_edges"] = edges_by_project.get(str(row["directory"]), [])
    payload = {
        "root": root.relative_to(workspace).as_posix() if root != workspace else ".",
        "manifests": records,
        "projects": project_rows,
        "declared_commands": commands,
        "test_configs": configs,
        "test_surfaces": test_surfaces,
        "build_edges": build_edges,
        "counts": {
            "manifests": len(records),
            "commands": len(commands),
            "test_surfaces": len(test_surfaces),
            "build_edges": len(build_edges),
        },
        "limits": {"max_files": max_files, "limit": limit},
        "truncated": scan_truncated
        or len(records) < len(manifests)
        or len(manifests) > limit,
    }
    return {
        "kind": "project_build_graph",
        "status": "ok",
        "summary": (
            f"project graph found {len(records)} manifest(s), "
            f"{len(commands)} declared command(s) and {len(test_surfaces)} test surface(s)"
        ),
        "payload": payload,
    }


def build_repair_project_pack(workspace: Path) -> CapabilityPack:
    def handler(arguments, task, provider):
        del task, provider
        return inspect_project(arguments, workspace)

    return CapabilityPack(
        CapabilityPackDefinition(
            pack_id="repair-projectgraph",
            domains=("repair", "build", "project", "dependencies"),
            description="Declarative project manifest, dependency, command and test-surface graph inspection.",
            capabilities=(
                descriptor(
                    "repair.project.inspect",
                    ("repair", "build", "project", "dependencies"),
                    "Inspect bounded project manifests and declared build, test and script surfaces without executing them.",
                    input_schema={
                        "path": {"type": "string", "required": False},
                        "max_files": {"type": "integer", "required": False, "minimum": 1, "maximum": 2000},
                        "limit": {"type": "integer", "required": False, "minimum": 1, "maximum": 256},
                    },
                ),
            ),
        ),
        {},
        capability_handlers={
            "repair.project.inspect": {
                CapabilityProviderKind.PYTHON_RUNTIME: handler,
            }
        },
    )
