"""Cold-start snapshot for the curated Skill catalog.

The first ``list_skills`` after a control-plane restart used to resolve an
index-backed vendor collection by probing one path per indexed entry (8047
``is_file()`` calls measured on the real library), which cost 13s on a cold
page cache.  These tests cover both directions of the fix: a matching
signature must not rescan, and any Skill the signature can see must still
appear immediately.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skills"))

from netsec_skill_service import SkillRegistry  # noqa: E402


def _frontmatter(name: str, *, summary: str = "Snapshot regression Skill.") -> str:
    return (
        "schema_version: netsec.runtime_v3_skill/1\n"
        f"name: {name}\n"
        "version: 1.0.0\n"
        "status: approved\n"
        f"summary: {summary}\n"
        "applies_to:\n"
        "  technologies:\n"
        "    - generic-web\n"
        "  services:\n"
        "    - https\n"
        "  vulnerability_families:\n"
        "    - exposure\n"
        "  asset_types:\n"
        "    - subdomain\n"
        "  risk_modes:\n"
        "    - safe_mode\n"
        "risk: safe_mode\n"
        "evidence_requirements:\n"
        "  - Keep source evidence.\n"
        "review:\n"
        "  sanitized: true\n"
        "  reviewed_by: pytest\n"
    )


def _write_skill(root: Path, name: str, *, summary: str = "Snapshot regression Skill.") -> Path:
    directory = root / name
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "SKILL.md"
    path.write_text(f"---\n{_frontmatter(name, summary=summary)}---\n# {name}\n", encoding="utf-8")
    return path


def _counting_registry(root: Path, cache_path: Path) -> tuple[SkillRegistry, list[int]]:
    registry = SkillRegistry(root, catalog_cache_path=cache_path)
    scans: list[int] = []
    original = registry._scan_catalog_skills

    def counted(scan_root: Path):  # noqa: ANN202 - test double
        scans.append(1)
        return original(scan_root)

    registry._scan_catalog_skills = counted  # type: ignore[method-assign]
    return registry, scans


def test_skill_catalog_snapshot_skips_rescan_when_signature_matches(tmp_path: Path) -> None:
    skills_root = tmp_path / "skills"
    _write_skill(skills_root, "alpha")
    cache_path = tmp_path / "state" / "skill-catalog-cache.json"

    first, first_scans = _counting_registry(skills_root, cache_path)
    assert [skill.name for skill in first.list_skills()] == ["alpha"]
    assert len(first_scans) == 1
    assert cache_path.exists()

    # A new registry instance is what a process restart looks like.
    second, second_scans = _counting_registry(skills_root, cache_path)
    assert [skill.name for skill in second.list_skills()] == ["alpha"]
    assert second_scans == [], "a matching signature must be served from the snapshot"


def test_skill_catalog_snapshot_sees_new_and_edited_skills(tmp_path: Path) -> None:
    skills_root = tmp_path / "skills"
    _write_skill(skills_root, "alpha")
    cache_path = tmp_path / "state" / "skill-catalog-cache.json"

    registry, scans = _counting_registry(skills_root, cache_path)
    assert [skill.name for skill in registry.list_skills()] == ["alpha"]
    assert len(scans) == 1

    _write_skill(skills_root, "beta")
    refreshed, refreshed_scans = _counting_registry(skills_root, cache_path)
    assert [skill.name for skill in refreshed.list_skills()] == ["alpha", "beta"]
    assert len(refreshed_scans) == 1, "a newly added Skill must invalidate the snapshot"

    _write_skill(skills_root, "beta", summary="Rewritten summary.")
    edited, edited_scans = _counting_registry(skills_root, cache_path)
    skills = {skill.name: skill for skill in edited.list_skills()}
    assert skills["beta"].summary == "Rewritten summary."
    assert len(edited_scans) == 1, "an edited SKILL.md must invalidate the snapshot"


def test_skill_catalog_snapshot_uses_index_signature_for_vendor_collection(tmp_path: Path) -> None:
    """An index-backed collection is snapshot-able without stat-ing its files."""

    skills_root = tmp_path / "skills"
    vendor = skills_root / "vendor"
    (vendor / "vendor-one").mkdir(parents=True)
    (vendor / "vendor-one" / "SKILL.md").write_text(
        f"---\n{_frontmatter('vendor-one')}---\n# vendor-one\n",
        encoding="utf-8",
    )
    (vendor / "index.json").write_text(
        '{"schema_version": "netsec.skill_index/1", "skills": [{"name": "vendor-one", "description": "Vendor."}]}',
        encoding="utf-8",
    )
    cache_path = tmp_path / "state" / "skill-catalog-cache.json"

    first, first_scans = _counting_registry(skills_root, cache_path)
    assert [skill.name for skill in first.list_skills()] == ["vendor-one"]
    assert len(first_scans) == 1

    second, second_scans = _counting_registry(skills_root, cache_path)
    assert [skill.name for skill in second.list_skills()] == ["vendor-one"]
    assert second_scans == []

    payload = (vendor / "index.json").read_text(encoding="utf-8").replace("Vendor.", "Vendor updated.")
    (vendor / "index.json").write_text(payload, encoding="utf-8")
    third, third_scans = _counting_registry(skills_root, cache_path)
    assert third.list_skills()[0].summary == "Vendor updated."
    assert len(third_scans) == 1, "a rewritten index must invalidate the snapshot"


def test_explicit_root_registry_keeps_its_catalog_in_memory(tmp_path: Path) -> None:
    """A disposable root must not leave an entry in the deployed sidecar."""

    _write_skill(tmp_path / "skills", "alpha")
    registry = SkillRegistry(tmp_path / "skills")

    assert registry._catalog_cache_path is None
    assert [skill.name for skill in registry.list_skills()] == ["alpha"]
    assert not (tmp_path / "runtime" / "state" / "skill-catalog-cache.json").exists()
