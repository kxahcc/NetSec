from __future__ import annotations

import argparse
import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote


REQUIREMENT_RE = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9_.-]+)(?P<extras>\[[^\]]+\])?\s*(?P<specifier>(?:==|~=|!=|<=|>=|<|>).+)?$"
)


def build_sbom(*, repo_root: Path, branch: str = "", commit: str = "") -> dict[str, Any]:
    components: list[dict[str, Any]] = []
    components.extend(_python_components(repo_root / "requirements.txt"))
    components.extend(_npm_components(repo_root / "apps" / "web" / "package-lock.json"))
    components = _dedupe_components(components)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [
                {
                    "vendor": "NetSec",
                    "name": "generate_sbom.py",
                    "version": "netsec.sbom_generator/1",
                }
            ],
            "component": {
                "type": "application",
                "name": "netsec-agent-runtime-v3",
                "version": commit[:12] if commit else "workspace",
                "bom-ref": "pkg:netsec/netsec-agent-runtime-v3",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "properties": [
                    {"name": "netsec:branch", "value": branch},
                    {"name": "netsec:commit", "value": commit},
                    {"name": "netsec:source", "value": "tracked source package"},
                    {
                        "name": "netsec:upstream_reuse_status",
                        "value": "Selected CyberStrike and Trail of Bits Skill packages are vendored with source and license files under skills/.",
                    },
                ],
            },
        },
        "components": components,
        "externalReferences": [
            {"type": "website", "url": "https://github.com/vxcontrol/pentagi", "comment": "Reference only; no copied files in current package."},
            {"type": "website", "url": "https://github.com/usestrix/strix", "comment": "Reference only; no copied files in current package."},
            {"type": "website", "url": "https://github.com/GH05TCREW/pentestagent", "comment": "Reference only; no copied files in current package."},
            {"type": "website", "url": "https://github.com/CyberStrikeus/CyberStrike", "comment": "Selected Skill packages are vendored under skills/cyberstrike."},
            {"type": "website", "url": "https://github.com/trailofbits/skills", "comment": "Three Skill packages are vendored under skills/."},
        ],
        "properties": [
            {"name": "netsec:schema_version", "value": "netsec.sbom/1"},
        ],
    }


def _python_components(requirements_path: Path) -> list[dict[str, Any]]:
    if not requirements_path.exists():
        return []
    components: list[dict[str, Any]] = []
    for raw in requirements_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        match = REQUIREMENT_RE.match(line)
        if not match:
            components.append(
                {
                    "type": "library",
                    "name": line,
                    "bom-ref": f"pkg:pypi/{quote(line.lower(), safe='')}",
                    "properties": [{"name": "netsec:requirement", "value": line}],
                }
            )
            continue
        name = _normalize_pypi_name(match.group("name"))
        specifier = (match.group("specifier") or "").strip()
        component: dict[str, Any] = {
            "type": "library",
            "name": name,
            "purl": f"pkg:pypi/{name}",
            "bom-ref": f"pkg:pypi/{name}",
            "properties": [{"name": "netsec:requirement", "value": line}],
        }
        exact = specifier[2:].strip() if specifier.startswith("==") else ""
        if exact:
            component["version"] = exact
            component["purl"] = f"pkg:pypi/{name}@{quote(exact, safe='.')}"
        elif specifier:
            component["properties"].append({"name": "netsec:version_constraint", "value": specifier})
        components.append(component)
    return components


def _npm_components(lock_path: Path) -> list[dict[str, Any]]:
    if not lock_path.exists():
        return []
    payload = json.loads(lock_path.read_text(encoding="utf-8"))
    packages = payload.get("packages") or {}
    components: list[dict[str, Any]] = []
    for path, package in packages.items():
        if not path or not isinstance(package, dict):
            continue
        name = str(package.get("name") or _name_from_node_module_path(path)).strip()
        version = str(package.get("version") or "").strip()
        if not name:
            continue
        purl_name = quote(name, safe="@/")
        component: dict[str, Any] = {
            "type": "library",
            "name": name,
            "bom-ref": f"pkg:npm/{purl_name}@{quote(version, safe='.')}" if version else f"pkg:npm/{purl_name}",
            "purl": f"pkg:npm/{purl_name}@{quote(version, safe='.')}" if version else f"pkg:npm/{purl_name}",
            "scope": "excluded" if package.get("dev") else "required",
            "properties": [
                {"name": "netsec:ecosystem", "value": "npm"},
                {"name": "netsec:lockfile_path", "value": path},
            ],
        }
        if version:
            component["version"] = version
        components.append(component)
    return components


def _name_from_node_module_path(path: str) -> str:
    prefix = "node_modules/"
    if not path.startswith(prefix):
        return path
    name = path[len(prefix) :]
    parts = name.split("/")
    if name.startswith("@") and len(parts) >= 2:
        return "/".join(parts[:2])
    return parts[0]


def _normalize_pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _dedupe_components(components: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    deduped: list[dict[str, Any]] = []
    for component in components:
        key = str(component.get("bom-ref") or component.get("purl") or component.get("name"))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(component)
    return sorted(deduped, key=lambda item: (str(item.get("type", "")), str(item.get("name", "")).lower()))


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate a NetSec Runtime V3 CycloneDX-style SBOM from tracked manifests.")
    parser.add_argument("--repo-root", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--branch", default="")
    parser.add_argument("--commit", default="")
    args = parser.parse_args()

    repo_root = args.repo_root.resolve()
    payload = build_sbom(repo_root=repo_root, branch=args.branch, commit=args.commit)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
