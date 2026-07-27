from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
from pathlib import Path
from typing import Any

import yaml


DATASETS = {
    "mitre-enterprise": "mitre_attack",
    "mitre-ics": "mitre_attack_ics",
    "mitre-mobile": "mitre_attack_mobile",
    "nist-csf-2.0": "NIST/CSF_v2.0",
    "nist-sp800-171-r3": "NIST/SP800-171_rev3",
    "nist-sp800-218-ssdf": "NIST/SP800-218_SSDF",
    "nist-sp800-53-r5": "NIST/SP800-53_rev5",
}


def main() -> int:
    parser = argparse.ArgumentParser(description="Prepare CyberStrike standards/ATT&CK content for Web Knowledge import.")
    parser.add_argument("source_root", type=Path, help="CyberStrike skill root")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("knowledge/import-sources/cyberstrike"),
        help="Output directory containing .txt upload bundles and manifest.json",
    )
    parser.add_argument("--source-version", default="1.1.15")
    parser.add_argument("--entries-per-bundle", type=int, default=100)
    parser.add_argument("--dataset", action="append", choices=tuple(DATASETS), default=[])
    args = parser.parse_args()

    source_root = args.source_root.resolve()
    if not source_root.is_dir():
        parser.error(f"CyberStrike Skill root not found: {source_root}")
    output_root = args.output.resolve()
    if output_root.exists():
        shutil.rmtree(output_root)
    output_root.mkdir(parents=True)

    selected = tuple(args.dataset or DATASETS)
    manifest_datasets: list[dict[str, Any]] = []
    total_entries = 0
    for dataset_name in selected:
        relative_root = DATASETS[dataset_name]
        records = _records(source_root, relative_root)
        bundle_rows: list[dict[str, Any]] = []
        for shard_index, start in enumerate(range(0, len(records), max(1, args.entries_per_bundle)), start=1):
            shard = records[start : start + max(1, args.entries_per_bundle)]
            output_path = output_root / f"{dataset_name}-{shard_index:03d}.txt"
            output_text = _bundle_text(dataset_name, args.source_version, shard)
            output_bytes = output_text.encode("utf-8")
            output_path.write_bytes(output_bytes)
            bundle_rows.append(
                {
                    "path": output_path.relative_to(output_root).as_posix(),
                    "entry_count": len(shard),
                    "byte_count": output_path.stat().st_size,
                    "sha256": hashlib.sha256(output_bytes).hexdigest(),
                    "recommended_source_id": f"cyberstrike.{dataset_name}.{shard_index:03d}",
                    "recommended_title": f"CyberStrike {dataset_name} {shard_index:03d}",
                }
            )
        manifest_datasets.append(
            {
                "dataset": dataset_name,
                "upstream_path": relative_root,
                "entry_count": len(records),
                "bundles": bundle_rows,
            }
        )
        total_entries += len(records)

    manifest = {
        "schema_version": "netsec.knowledge_import_bundle/1",
        "source": {
            "name": "CyberStrike",
            "package": "@cyberstrike-io/cyberstrike",
            "version": args.source_version,
            "url": "https://github.com/CyberStrikeus/CyberStrike",
            "license": "AGPL-3.0-only",
        },
        "entry_count": total_entries,
        "datasets": manifest_datasets,
        "web_import_defaults": {
            "source_type": "upstream",
            "trust_level": "upstream_reviewed",
            "status": "active",
            "tags": ["cyberstrike", "security-standard", "threat-knowledge"],
            "graph_extraction": "llm_candidates_require_review",
        },
        "graph_mapping_hints": {
            "entity_fields": [
                "technique_id",
                "tactic",
                "all_tactics",
                "platforms",
                "cwe_ids",
                "nist_function",
                "nist_category",
                "control_id",
            ],
            "relation_fields": ["chains_with", "prerequisites"],
            "provenance_fields": ["upstream_path", "upstream_sha256", "mitre_url"],
        },
        "deferred_sources": [
            {
                "path": "CIS_benchmarks",
                "reason": "5000 version-specific benchmark checks include obsolete operating-system releases; select current target platforms before import.",
            },
            {"path": "mitre_attack_test", "reason": "Upstream test fixtures are not production Knowledge."},
        ],
    }
    (output_root / "manifest.json").write_bytes(
        (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    )
    print(f"Prepared {total_entries} entries in {sum(len(item['bundles']) for item in manifest_datasets)} bundles -> {output_root}")
    return 0


def _records(source_root: Path, relative_root: str) -> list[dict[str, Any]]:
    dataset_root = source_root / Path(relative_root)
    records: list[dict[str, Any]] = []
    for skill_path in _walk_skill_files(dataset_root):
        raw = _read_text(skill_path)
        metadata, body = _split_frontmatter(raw)
        relative_path = skill_path.relative_to(source_root).as_posix()
        records.append(
            {
                "title": str(metadata.get("name") or _first_heading(body) or skill_path.parent.name),
                "description": str(metadata.get("description") or ""),
                "metadata": metadata,
                "body": _fix_text(body.strip()),
                "upstream_path": relative_path,
                "upstream_sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
            }
        )
    return sorted(records, key=lambda item: (str(item["title"]).lower(), str(item["upstream_path"])))


def _walk_skill_files(root: Path) -> tuple[Path, ...]:
    walk_root = _windows_long_path(root)
    paths: list[Path] = []
    for current_dir, dir_names, file_names in os.walk(walk_root):
        dir_names.sort()
        if "SKILL.md" in file_names:
            raw_path = Path(current_dir) / "SKILL.md"
            paths.append(_without_windows_long_prefix(raw_path))
    return tuple(paths)


def _read_text(path: Path) -> str:
    return _fix_text(Path(_windows_long_path(path)).read_text(encoding="utf-8", errors="replace"))


def _split_frontmatter(text: str) -> tuple[dict[str, Any], str]:
    if not text.startswith("---\n"):
        return {}, text
    frontmatter_text, separator, body = text[4:].partition("\n---")
    if not separator:
        return {}, text
    try:
        parsed = yaml.safe_load(frontmatter_text) or {}
    except yaml.YAMLError:
        parsed = _loose_frontmatter(frontmatter_text)
    return (dict(parsed) if isinstance(parsed, dict) else {}), body.lstrip("\r\n")


def _loose_frontmatter(value: str) -> dict[str, Any]:
    """Recover search/graph metadata from imperfect upstream YAML without changing its body."""

    parsed: dict[str, Any] = {}
    active_list: str | None = None
    for raw_line in value.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("-") and active_list:
            parsed.setdefault(active_list, []).append(stripped[1:].strip().strip('"\''))
            continue
        if raw_line[:1].isspace() or ":" not in raw_line:
            continue
        key, raw_value = raw_line.split(":", 1)
        key = key.strip()
        raw_value = raw_value.strip()
        if not key:
            continue
        if not raw_value:
            parsed[key] = []
            active_list = key
            continue
        active_list = None
        if raw_value.startswith("[") and raw_value.endswith("]"):
            parsed[key] = [item.strip().strip('"\'') for item in raw_value[1:-1].split(",") if item.strip()]
        else:
            parsed[key] = raw_value.strip('"\'')
    return parsed


def _bundle_text(dataset: str, version: str, records: list[dict[str, Any]]) -> str:
    parts = [
        f"# CyberStrike {dataset} Knowledge bundle",
        "",
        f"Upstream package: @cyberstrike-io/cyberstrike@{version}",
        "License: AGPL-3.0-only",
        "Source: https://github.com/CyberStrikeus/CyberStrike",
        "",
        "Each entry retains its upstream path, content hash and structured metadata. Treat this material as cited Knowledge, not target observation evidence.",
    ]
    for record in records:
        metadata = dict(record["metadata"])
        compact_metadata = {
            key: value
            for key, value in metadata.items()
            if key
            in {
                "technique_id",
                "tactic",
                "all_tactics",
                "platforms",
                "mitre_url",
                "cwe_ids",
                "chains_with",
                "prerequisites",
                "category",
                "tags",
                "version",
                "control_id",
                "nist_function",
                "nist_category",
            }
        }
        parts.extend(
            [
                "",
                f"## {record['title']}",
                "",
                f"Upstream path: `{record['upstream_path']}`",
                f"Upstream SHA256: `{record['upstream_sha256']}`",
                f"Metadata: `{json.dumps(compact_metadata, ensure_ascii=False, separators=(',', ':'))}`",
                "",
                str(record["description"]),
                "",
                str(record["body"]),
            ]
        )
    return "\n".join(parts).strip() + "\n"


def _first_heading(body: str) -> str:
    match = re.search(r"^#{1,6}\s+(.+)$", body, re.MULTILINE)
    return match.group(1).strip() if match else ""


def _fix_text(value: str) -> str:
    try:
        from ftfy import fix_text
    except ImportError:
        return value
    return fix_text(value)


def _windows_long_path(path: Path) -> str:
    resolved = str(path.resolve())
    if os.name == "nt" and not resolved.startswith("\\\\?\\"):
        return "\\\\?\\" + resolved
    return resolved


def _without_windows_long_prefix(path: Path) -> Path:
    value = str(path)
    return Path(value[4:] if value.startswith("\\\\?\\") else value)


if __name__ == "__main__":
    raise SystemExit(main())
