from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
SKILL_SERVICE_ROOT = REPO_ROOT / "services" / "skill-service"
CONTRACTS_ROOT = REPO_ROOT / "packages" / "contracts"
for import_root in (SKILL_SERVICE_ROOT, CONTRACTS_ROOT):
    if str(import_root) not in sys.path:
        sys.path.insert(0, str(import_root))

from netsec_skill_service.models import SkillKind  # noqa: E402
from netsec_skill_service.registry import (  # noqa: E402
    SKILL_INDEX_FILENAME,
    SKILL_INDEX_SCHEMA_VERSION,
    SKILL_RESOURCE_IGNORED_PARTS,
    load_skill_metadata,
)


def main() -> int:
    parser = argparse.ArgumentParser(description="Build a lightweight NetSec Agent Skill metadata index.")
    parser.add_argument("root", type=Path, help="Skill package root containing nested SKILL.md files")
    parser.add_argument("--output", type=Path, help=f"Output path (default: <root>/{SKILL_INDEX_FILENAME})")
    parser.add_argument("--source-name", default="local")
    parser.add_argument("--source-version", default="")
    parser.add_argument("--source-url", default="")
    parser.add_argument("--license", dest="license_id", default="")
    parser.add_argument("--force-plugin", action="store_true", help="Index every package as a plugin Skill")
    args = parser.parse_args()

    root = args.root.resolve()
    if not root.is_dir():
        parser.error(f"Skill root does not exist: {root}")
    output = (args.output or (root / SKILL_INDEX_FILENAME)).resolve()
    if not output.is_relative_to(root):
        parser.error("Skill index output must stay inside the Skill root")

    indexed: list[dict[str, object]] = []
    seen: set[tuple[str, str]] = set()
    failures: list[str] = []
    for skill_path in _skill_paths(root):
        try:
            skill = load_skill_metadata(skill_path)
        except (OSError, TypeError, ValueError) as exc:
            failures.append(f"{skill_path.relative_to(root).as_posix()}: {exc}")
            continue
        if args.force_plugin and skill.kind is not SkillKind.PLUGIN:
            skill = skill.model_copy(update={"kind": SkillKind.PLUGIN})
        key = (skill.name, skill.version)
        if key in seen:
            failures.append(f"{skill_path.relative_to(root).as_posix()}: duplicate {skill.name}@{skill.version}")
            continue
        seen.add(key)
        metadata = skill.model_dump(
            mode="json",
            exclude={"body", "path", "created_at", "updated_at"},
        )
        extension_metadata = dict(metadata.get("metadata") or {})
        extension_metadata.update(
            {
                "catalog_source": args.source_name,
                "catalog_source_version": args.source_version,
                "catalog_source_url": args.source_url,
                "catalog_license": args.license_id,
                "upstream_path": skill_path.relative_to(root).as_posix(),
            }
        )
        metadata["metadata"] = {
            key: value for key, value in extension_metadata.items() if value is not None and value != ""
        }
        indexed.append(
            {
                "path": skill_path.relative_to(root).as_posix(),
                "metadata": metadata,
            }
        )

    if failures:
        sys.stderr.write("Skill index build failed:\n" + "\n".join(f"- {item}" for item in failures) + "\n")
        return 1
    payload = {
        "schema_version": SKILL_INDEX_SCHEMA_VERSION,
        "source": {
            "name": args.source_name,
            "version": args.source_version,
            "url": args.source_url,
            "license": args.license_id,
        },
        "skill_count": len(indexed),
        "skills": sorted(indexed, key=lambda item: str(item["metadata"]["name"])),
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_suffix(f"{output.suffix}.tmp")
    temporary.write_text(json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
    os.replace(temporary, output)
    print(f"Indexed {len(indexed)} Skills -> {output}")
    return 0


def _skill_paths(root: Path) -> tuple[Path, ...]:
    paths: list[Path] = []
    for current_dir, dir_names, file_names in os.walk(root):
        dir_names[:] = sorted(
            name
            for name in dir_names
            if not name.startswith(".") and name not in SKILL_RESOURCE_IGNORED_PARTS
        )
        if "SKILL.md" in file_names:
            paths.append(Path(current_dir) / "SKILL.md")
    return tuple(paths)


if __name__ == "__main__":
    raise SystemExit(main())
