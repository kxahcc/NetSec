from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4
import json
import shutil
import sys
import importlib

import contextvars
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))

from netsec_skill_service import (  # noqa: E402
    NetSecSkill,
    SkillDiffRequest,
    SkillEvaluationRequest,
    SkillEvaluationScenario,
    SkillImportRequest,
    SkillAvailabilityStore,
    SkillKind,
    SkillLifecycleStore,
    SkillRollbackRequest,
    SkillRegistry,
    SkillStatus,
    SkillStatusUpdateRequest,
    load_skill_file,
)
from netsec_v2_contracts import AssetType, RiskMode  # noqa: E402


@contextmanager
def disposable_skills_root() -> Iterator[Path]:
    root = Path(__file__).resolve().parents[2] / "artifacts" / "test-skills" / uuid4().hex
    root.mkdir(parents=True, exist_ok=True)
    try:
        yield root
    finally:
        shutil.rmtree(root, ignore_errors=True)


def write_skill(root: Path, name: str, frontmatter: str, body: str = "Use safe analysis only.\n") -> Path:
    skill_dir = root / name
    skill_dir.mkdir(parents=True)
    path = skill_dir / "SKILL.md"
    path.write_text(f"---\n{frontmatter.strip()}\n---\n# {name}\n\n{body}", encoding="utf-8")
    return path


def approved_skill_frontmatter(name: str, *, status: str = "approved") -> str:
    return f"""
schema_version: v2.skill/1
name: {name}
version: 1.0.0
status: {status}
summary: Safe reusable Web discovery pattern.
applies_to:
  technologies:
    - generic-web
  services:
    - https
  vulnerability_families:
    - exposure
  asset_types:
    - subdomain
  risk_modes:
    - safe_mode
risk: safe_mode
evidence_requirements:
  - Keep source evidence.
review:
  sanitized: true
  reviewed_by: pytest
"""


def approved_skill_frontmatter_with_summary(name: str, summary: str) -> str:
    return f"""
schema_version: v2.skill/1
name: {name}
version: 1.0.0
status: approved
summary: {summary}
applies_to:
  technologies:
    - generic-web
  services:
    - https
  vulnerability_families:
    - exposure
  asset_types:
    - subdomain
  risk_modes:
    - safe_mode
risk: safe_mode
evidence_requirements:
  - Keep source evidence.
review:
  sanitized: true
  reviewed_by: pytest
"""


def test_skill_file_loads_markdown_frontmatter_and_body() -> None:
    skill = load_skill_file(
        Path(__file__).resolve().parents[2] / "skills" / "cyberstrike" / "recon-methodology" / "SKILL.md"
    )

    assert skill.name == "recon-methodology"
    assert skill.status is SkillStatus.APPROVED
    assert skill.review.sanitized is True
    assert "Passive Reconnaissance" in skill.body


def test_skill_registry_catalog_is_lazy_and_body_load_is_explicit() -> None:
    with disposable_skills_root() as root:
        write_skill(root, "web-recon", approved_skill_frontmatter("web-recon"), body="Unique detailed workflow.\n")
        registry = SkillRegistry(root)

        catalog_skill = registry.list_skills()[0]
        loaded_skill = registry.get_skill("web-recon")

        assert catalog_skill.body == ""
        assert "Unique detailed workflow" in loaded_skill.body


def test_skill_registry_metadata_cache_invalidates_on_file_change(monkeypatch: pytest.MonkeyPatch) -> None:
    registry_module = importlib.import_module("netsec_skill_service.registry")
    with disposable_skills_root() as root:
        path = write_skill(root, "web-recon", approved_skill_frontmatter("web-recon"))
        calls = 0
        original = registry_module.load_skill_metadata

        def counted(skill_path: Path):
            nonlocal calls
            calls += 1
            return original(skill_path)

        monkeypatch.setattr(registry_module, "load_skill_metadata", counted)
        registry = SkillRegistry(root)
        assert registry.list_skills()[0].summary == "Safe reusable Web discovery pattern."
        assert registry.list_skills()[0].summary == "Safe reusable Web discovery pattern."
        assert calls == 1

        path.write_text(
            path.read_text(encoding="utf-8").replace(
                "Safe reusable Web discovery pattern.",
                "Updated reusable Web discovery pattern.",
            ),
            encoding="utf-8",
        )
        assert registry.list_skills()[0].summary == "Updated reusable Web discovery pattern."
        assert calls == 2


def test_root_plugins_and_indexed_vendor_plugins_share_one_lazy_catalog() -> None:
    with disposable_skills_root() as root:
        direct_path = write_skill(root, "direct-plugin", approved_skill_frontmatter("direct-plugin"))
        vendor_root = root / "vendor"
        vendor_path = write_skill(vendor_root, "vendor-plugin", approved_skill_frontmatter("vendor-plugin"))
        vendor_metadata = load_skill_file(vendor_path).model_dump(
            mode="json",
            exclude={"body", "path", "created_at", "updated_at"},
        )
        (vendor_root / "index.json").write_text(
            json.dumps(
                {
                    "schema_version": "netsec.skill_index/1",
                    "skill_count": 1,
                    "skills": [{"path": "vendor-plugin/SKILL.md", "metadata": vendor_metadata}],
                }
            ),
            encoding="utf-8",
        )
        registry = SkillRegistry(root)

        assert {skill.name for skill in registry.list_skills()} == {"direct-plugin", "vendor-plugin"}
        assert all(skill.body == "" for skill in registry.list_skills())

        direct_path.unlink()
        assert {skill.name for skill in registry.list_skills()} == {"vendor-plugin"}


def test_approved_skill_requires_sanitized_review() -> None:
    with pytest.raises(ValueError, match="approved skills must be sanitized"):
        NetSecSkill(
            name="unsafe-approved",
            status=SkillStatus.APPROVED,
            summary="Unsafe publication attempt.",
        )


def test_skill_registry_lists_only_approved_by_default() -> None:
    with disposable_skills_root() as root:
        write_skill(root, "approved-skill", approved_skill_frontmatter("approved-skill"))
        write_skill(root, "draft-skill", approved_skill_frontmatter("draft-skill", status="draft"))

        registry = SkillRegistry(root)

        assert [skill.name for skill in registry.list_skills()] == ["approved-skill"]
        assert [skill.name for skill in registry.list_skills(statuses=tuple(SkillStatus))] == [
            "approved-skill",
            "draft-skill",
        ]


def test_skill_registry_discovers_standard_skill_packages_and_resources() -> None:
    with disposable_skills_root() as root:
        package = root / "http-evidence-review"
        (package / "references").mkdir(parents=True)
        (package / "scripts").mkdir()
        (package / "SKILL.md").write_text(
            """---
name: http-evidence-review
description: Review HTTP evidence and retain exact source references.
---
# HTTP evidence review

Read `references/checklist.md` only when validating an HTTP claim.
""",
            encoding="utf-8",
        )
        (package / "references" / "checklist.md").write_text(
            "# Checklist\n\n- Bind the response to the authorized target.\n",
            encoding="utf-8",
        )
        (package / "scripts" / "summarize.py").write_text("print('summary')\n", encoding="utf-8")
        availability = SkillAvailabilityStore(root / ".runtime" / "availability.json")
        registry = SkillRegistry(root, availability_store=availability)

        listed = registry.list_skills()
        resources = registry.list_resources("http-evidence-review")
        metadata, content = registry.read_resource("http-evidence-review", "references/checklist.md")

        assert [skill.name for skill in listed] == ["http-evidence-review"]
        assert listed[0].kind.value == "plugin"
        assert listed[0].status is SkillStatus.APPROVED
        assert {item["path"] for item in resources} == {
            "references/checklist.md",
            "scripts/summarize.py",
        }
        assert metadata["kind"] == "reference"
        assert "authorized target" in content

        registry.set_enabled("http-evidence-review", False)
        assert registry.list_skills() == ()
        assert registry.get_skill("http-evidence-review", include_disabled=True).name == "http-evidence-review"
        with pytest.raises(ValueError, match="package-relative"):
            registry.read_resource("http-evidence-review", "../outside.md", allow_disabled=True)


def test_repo_waf_challenge_skill_registers_as_approved_plugin() -> None:
    repo_skills_root = Path(__file__).resolve().parents[2] / "skills"
    registry = SkillRegistry(
        repo_skills_root,
        availability_store=SkillAvailabilityStore(repo_skills_root / ".runtime" / "availability.json"),
    )

    skill = registry.get_skill("waf-challenge-bypass", include_disabled=True)

    assert skill.kind.value == "plugin"
    assert skill.status is SkillStatus.APPROVED
    assert "browser_challenge_solve" in skill.body
    assert "River Security" in skill.body


def test_default_plugin_directory_keeps_external_packages_as_plugins(monkeypatch: pytest.MonkeyPatch) -> None:
    registry_module = importlib.import_module("netsec_skill_service.registry")
    with disposable_skills_root() as builtin_root, disposable_skills_root() as runtime_root:
        external_markdown = """---
schema_version: v2.skill/1
name: imported-external-skill
version: 1.0.0
kind: experience
status: approved
summary: An externally downloaded package.
applies_to: {}
risk: safe_mode
review:
  sanitized: true
  reviewed_by: upstream
---
# External package
"""
        runtime_markdown = external_markdown.replace("imported-external-skill", "distilled-runtime-skill")
        (builtin_root / "imported-external-skill").mkdir(parents=True)
        (runtime_root / "distilled-runtime-skill").mkdir(parents=True)
        (builtin_root / "imported-external-skill" / "SKILL.md").write_text(external_markdown, encoding="utf-8")
        (runtime_root / "distilled-runtime-skill" / "SKILL.md").write_text(runtime_markdown, encoding="utf-8")
        monkeypatch.setattr(registry_module, "default_skills_root", lambda: builtin_root)
        monkeypatch.setattr(registry_module, "default_runtime_approved_skills_root", lambda: runtime_root)

        skills = {skill.name: skill for skill in SkillRegistry().list_skills()}

        assert skills["imported-external-skill"].kind is SkillKind.PLUGIN
        assert skills["distilled-runtime-skill"].kind is SkillKind.EXPERIENCE


def test_experience_skills_require_explicit_task_selection() -> None:
    with disposable_skills_root() as root:
        write_skill(root, "plugin-web-recon", approved_skill_frontmatter("plugin-web-recon"))
        experience_frontmatter = approved_skill_frontmatter("experience-web-recon") + "\nkind: experience\nsource_run_id: run-1\n"
        write_skill(root, "experience-web-recon", experience_frontmatter)
        registry = SkillRegistry(root)

        visible_names = {skill.name for skill in registry.list_skills()}
        automatic_names = {item[0].name for item in registry.search("web recon", max_results=10)}
        explicit_names = {item[0].name for item in registry.search("web recon", max_results=10, include_experience=True)}

        assert visible_names == {"plugin-web-recon", "experience-web-recon"}
        assert automatic_names == {"plugin-web-recon"}
        assert explicit_names == visible_names
        assert registry.get_skill("experience-web-recon").source_run_id == "run-1"


def test_runtime_approved_skills_override_builtin_duplicates(monkeypatch: pytest.MonkeyPatch) -> None:
    registry_module = importlib.import_module("netsec_skill_service.registry")
    with disposable_skills_root() as builtin_root, disposable_skills_root() as runtime_root:
        write_skill(builtin_root, "web-safe-recon", approved_skill_frontmatter_with_summary("web-safe-recon", "Builtin copy"))
        write_skill(runtime_root, "web-safe-recon", approved_skill_frontmatter_with_summary("web-safe-recon", "Runtime copy"))
        monkeypatch.setattr(registry_module, "default_skills_root", lambda: builtin_root)
        monkeypatch.setattr(registry_module, "default_runtime_approved_skills_root", lambda: runtime_root)

        registry = SkillRegistry()
        skills = registry.list_skills()

        assert len(skills) == 1
        assert skills[0].path is not None
        assert str(runtime_root) in skills[0].path
        assert skills[0].summary == "Runtime copy"


def test_skill_lifecycle_import_export_evaluate_and_status_update() -> None:
    with disposable_skills_root() as builtin_root, disposable_skills_root() as runtime_root:
        registry = SkillRegistry(runtime_root, extra_roots=(builtin_root,))
        lifecycle = SkillLifecycleStore(
            registry=registry,
            runtime_root=runtime_root,
            eval_root=runtime_root / ".evals",
        )
        markdown = f"""---
{approved_skill_frontmatter("imported-web-review", status="draft").strip()}
---
# Imported Web Review

Use approved scope, ScopeGuard, target-bound evidence, and Human Gate review before any risky step.
"""

        imported, import_path = lifecycle.import_skill(
            SkillImportRequest(
                actor_id="pytest",
                markdown=markdown,
                force_status=SkillStatus.APPROVED,
                notes="pytest import",
            )
        )
        exported = lifecycle.export_skill(imported.name)
        evaluated = lifecycle.evaluate_skill(
            imported.name,
            SkillEvaluationRequest(
                actor_id="pytest",
                scenarios=(
                    SkillEvaluationScenario(
                        scenario_id="web-exposure",
                        technologies=("generic-web",),
                        services=("https",),
                        vulnerability_families=("exposure",),
                        asset_type=AssetType.SUBDOMAIN,
                        risk_mode=RiskMode.SAFE_MODE,
                        evidence_refs=("evidence-1",),
                    ),
                ),
            ),
        )
        updated, updated_path = lifecycle.update_status(
            imported.name,
            SkillStatusUpdateRequest(actor_id="pytest", status=SkillStatus.DEPRECATED, notes="superseded"),
        )
        versions = lifecycle.list_skill_versions(imported.name)
        archived = next(item for item in versions.versions if not item.is_current)
        diff = lifecycle.diff_skill_versions(
            imported.name,
            SkillDiffRequest(left_version_id=archived.version_id, right_version_id="current"),
        )
        restored, restored_path = lifecycle.rollback_skill(
            imported.name,
            SkillRollbackRequest(actor_id="pytest", version_id=archived.version_id, reason="restore previous approval"),
        )
        evals = lifecycle.list_evaluations(imported.name)

        assert imported.status is SkillStatus.APPROVED
        assert import_path.exists()
        assert exported.skill.name == imported.name
        assert exported.markdown_sha256
        assert evaluated.evaluation.status == "passed"
        assert evaluated.evaluation.record_path
        assert evals and evals[0].eval_id == evaluated.evaluation.eval_id
        assert updated.status is SkillStatus.DEPRECATED
        assert updated_path.exists()
        assert versions.versions[0].is_current is True
        assert archived.managed is True
        assert diff.changed is True
        assert "deprecated" in diff.unified_diff
        assert restored.status is SkillStatus.APPROVED
        assert restored_path.exists()


def test_skill_search_and_load_cover_full_library_beyond_curated_catalog() -> None:
    with disposable_skills_root() as root:
        vendor_root = root / "vendor"
        vendor_root.mkdir(parents=True)
        (vendor_root / "index.json").write_text(
            json.dumps({"version": "1.0", "skills": []}),
            encoding="utf-8",
        )
        nested = vendor_root / "deep" / "nested-skill"
        nested.mkdir(parents=True)
        (nested / "SKILL.md").write_text(
            "---\n"
            "schema_version: v2.skill/1\n"
            "name: nested-skill\n"
            "version: 1.0.0\n"
            "status: approved\n"
            "summary: Deep nested cache poisoning playbook.\n"
            "---\n# Nested Skill\n\nBody.\n",
            encoding="utf-8",
        )
        registry = SkillRegistry(root)

        assert registry.library_total() == 1
        assert {skill.name for skill in registry.list_skills()} == set()
        hits = registry.search("cache poisoning", max_results=10)
        assert any(skill.name == "nested-skill" for skill, _score, _reasons in hits)
        loaded = registry.get_skill("nested-skill")
        assert str(loaded.path).replace("\\", "/").endswith("nested-skill/SKILL.md")
        assert "Body." in loaded.body


def test_user_overlay_precedes_global_library_and_stays_private(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import netsec_skill_service.registry as registry_module

    global_root = tmp_path / "global-skills"
    (global_root / "shared-skill" / "SKILL.md").parent.mkdir(parents=True)
    (global_root / "shared-skill" / "SKILL.md").write_text(
        "---\nname: shared-skill\ndescription: global version\n---\n# Global\n", encoding="utf-8"
    )
    registry = registry_module.SkillRegistry(
        global_root,
        plugin_root=global_root,
        user_root=tmp_path / "runtime" / "users",
    )

    # without overlay: only global skill
    assert {skill.name for skill in registry.list_skills()} == {"shared-skill"}

    user_root = tmp_path / "runtime" / "users" / "user_1" / "skills"
    (user_root / "shared-skill" / "SKILL.md").parent.mkdir(parents=True)
    (user_root / "shared-skill" / "SKILL.md").write_text(
        "---\nname: shared-skill\ndescription: user version\n---\n# User private\n", encoding="utf-8"
    )
    (user_root / "private-skill" / "SKILL.md").parent.mkdir(parents=True)
    (user_root / "private-skill" / "SKILL.md").write_text(
        "---\nname: private-skill\ndescription: user-only\n---\n# Private\n", encoding="utf-8"
    )

    monkeypatch.setattr(registry_module, "_ACTIVE_USER_OVERLAY", contextvars.ContextVar("overlay-test", default=None))
    token = registry_module.set_skill_user_overlay("user_1")
    try:
        names = {skill.name for skill in registry.list_skills()}
        assert names == {"shared-skill", "private-skill"}
        # user version wins for the same name
        shared = registry.get_skill("shared-skill")
        assert "User private" in shared.body
        # writing goes to the user namespace, not the global directory
        created, path = registry.create_plugin(name="new-user-skill", description="d", body="# Body")
        assert path.is_relative_to(user_root)
        assert created.name == "new-user-skill"
        assert not (global_root / "new-user-skill").exists()
        # disabling is scoped to the user availability file
        registry.set_enabled("private-skill", False)
        assert registry.is_enabled("private-skill") is False
        assert registry_module.SkillAvailabilityStore(tmp_path / "config" / "skill-availability.json").is_enabled(
            "private-skill"
        ) is True
    finally:
        registry_module.reset_skill_user_overlay(token)

    # overlay removed: user skills are gone again, global untouched
    assert {skill.name for skill in registry.list_skills()} == {"shared-skill"}
    assert registry.is_enabled("private-skill") is True
