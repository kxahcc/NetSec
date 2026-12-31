from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from urllib.parse import unquote

import pytest


pytestmark = pytest.mark.documentation_only


ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"
MAINTAINED_DIRS = {
    "assets",
    "audit",
    "decisions",
    "design",
    "explanation",
    "how-to",
    "product",
    "reference",
    "runtime-v3-contracts",
    "tutorials",
}
DIATAXIS_QUADRANTS = ("tutorials", "how-to", "reference", "explanation")
ENGINEERING_INDEX_DIRS = ("design", "runtime-v3-contracts", "audit")
COMPONENT_READMES = tuple(
    ROOT / relative
    for relative in (
        "agent/README.md",
        "apps/web/README.md",
        "configs/README.md",
        "deploy/lab/README.md",
        "deploy/runtime-v3/portable/README.md",
        "packages/contracts/README.md",
        "services/README.md",
        "services/cli/README.md",
        "services/control_plane/README.md",
        "services/execution/README.md",
        "services/knowledge/README.md",
        "services/skills/README.md",
        "services/web_intel/README.md",
    )
)
ACTIVE_LINK_ROOTS = (
    ROOT / "README.md",
    ROOT / "README.en.md",
    ROOT / "CONTRIBUTING.md",
    ROOT / "SECURITY.md",
    ROOT / "CHANGELOG.md",
    ROOT / "deploy" / "README.md",
    ROOT / "packages" / "README.md",
    ROOT / "docs" / "design" / "runtime-v3-authoritative-design.md",
    DOCS / "README.md",
    DOCS / "tutorials",
    DOCS / "how-to",
    DOCS / "product",
    DOCS / "decisions",
    DOCS / "reference",
    DOCS / "explanation",
    DOCS / "design",
    DOCS / "audit",
    DOCS / "runtime-v3-contracts",
    *COMPONENT_READMES,
)
MARKDOWN_LINK = re.compile(r"(?<!!!)\[[^\]]*\]\(([^)]+)\)")
ROOT_PLAN = ROOT / "docs" / "design" / "runtime-v3-authoritative-design.md"
DESIGN_DIR = DOCS / "design"
ROADMAP = DESIGN_DIR / "r0-implementation-roadmap.md"
CHRONOLOGY_LINE = re.compile(
    r"^(?:20\d{2}-\d{2}-\d{2}|(?:Product contract )?amendment\b)",
    re.IGNORECASE | re.MULTILINE,
)
COMMIT_EVIDENCE = re.compile(
    r"(?:提交|commit|clean gate)[^\n]{0,32}`[0-9a-f]{7,40}`",
    re.IGNORECASE,
)
IMPLEMENTATION_STATUS = re.compile(
    r"^(?:(?:状态|文档状态)\s*[:：]\s*(?:\*\*)?"
    r"(?:VERIFIED|已实现|已通过|已收口|已完成)|"
    r"Status\s*[:：]\s*(?:\*\*)?(?:VERIFIED|Implemented|Closed))",
    re.MULTILINE,
)
CURRENT_STATUS = re.compile(
    r"^(?:状态\s*[:：]\s*\*\*当前有效设计\*\*|"
    r"Status\s*[:：]\s*\*\*Current design\*\*)",
    re.IGNORECASE | re.MULTILINE,
)


def test_docs_root_contains_only_the_index_and_controlled_directories() -> None:
    assert {path.name for path in DOCS.iterdir() if path.is_dir()} == MAINTAINED_DIRS
    assert {path.name for path in DOCS.iterdir() if path.is_file()} == {"README.md"}
    assert not (DOCS / "gates").exists()
    for retired in ("v1", "v2", "v3", "interview"):
        assert not (DOCS / retired).exists()
    for retired in ("guides", "deployment"):
        assert not (DOCS / retired).exists()


def test_diataxis_quadrants_have_indexes_and_real_pages() -> None:
    docs_index = (DOCS / "README.md").read_text(encoding="utf-8-sig")
    for quadrant in DIATAXIS_QUADRANTS:
        directory = DOCS / quadrant
        index = directory / "README.md"
        assert index.is_file(), quadrant
        pages = sorted(path for path in directory.glob("*.md") if path != index)
        assert pages, f"{quadrant} must contain at least one user-facing page"
        index_text = index.read_text(encoding="utf-8-sig")
        assert f"{quadrant}/README.md" in docs_index
        assert ".md" in index_text
        for page in pages:
            text = page.read_text(encoding="utf-8-sig").strip()
            assert text.startswith("# "), page
            assert "TODO" not in text, page
            assert page.name in index_text, f"{page.relative_to(ROOT)} is not linked from {index}"


def test_root_product_governance_files_exist() -> None:
    for filename in (
        "README.md",
        "README.en.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "CHANGELOG.md",
        "VERSION",
    ):
        path = ROOT / filename
        assert path.is_file(), filename
        assert path.read_text(encoding="utf-8-sig").strip(), filename


def test_root_readmes_cross_link_languages_and_use_current_screenshots() -> None:
    chinese = (ROOT / "README.md").read_text(encoding="utf-8")
    english = (ROOT / "README.en.md").read_text(encoding="utf-8")

    assert "[English](README.en.md)" in chinese
    assert "[简体中文](README.md)" in english
    assert "docs/assets/v3-agent-chat.png" in chinese
    assert "docs/assets/v3-agent-chat.png" in english
    assert "screenshot-agent.png" not in chinese
    assert "screenshot-agent.png" not in english
    assert (DOCS / "assets" / "v3-agent-chat.png").is_file()
    assert (DOCS / "assets" / "v3-settings.png").is_file()


def test_product_and_decision_layers_are_discoverable() -> None:
    docs_index = (DOCS / "README.md").read_text(encoding="utf-8-sig")
    assert "(product/overview.md)" in docs_index
    assert "(product/capabilities.md)" in docs_index
    assert "(product/limitations.md)" in docs_index
    assert "(decisions/README.md)" in docs_index
    for relative in (
        "product/README.md",
        "product/overview.md",
        "product/capabilities.md",
        "product/limitations.md",
        "decisions/README.md",
    ):
        text = (DOCS / relative).read_text(encoding="utf-8-sig").strip()
        assert text.startswith("# "), relative
        assert "TODO" not in text, relative


def test_active_markdown_local_links_resolve() -> None:
    files: list[Path] = []
    for root in ACTIVE_LINK_ROOTS:
        if root.is_file():
            files.append(root)
        elif root.is_dir():
            files.extend(root.rglob("*.md"))

    broken: list[str] = []
    for path in files:
        text = path.read_text(encoding="utf-8-sig", errors="ignore")
        for raw_target in MARKDOWN_LINK.findall(text):
            target = raw_target.strip().split()[0].strip("<>")
            if not target or target.startswith(("#", "http://", "https://", "mailto:")):
                continue
            local_target = unquote(target.split("#", 1)[0])
            resolved = (path.parent / local_target).resolve()
            if not resolved.exists():
                broken.append(f"{path.relative_to(ROOT)} -> {raw_target}")
    assert broken == [], "broken active documentation links: " + ", ".join(broken)


def test_active_markdown_local_images_resolve() -> None:
    files: list[Path] = []
    for root in ACTIVE_LINK_ROOTS:
        if root.is_file():
            files.append(root)
        elif root.is_dir():
            files.extend(root.rglob("*.md"))

    broken: list[str] = []
    for path in files:
        text = path.read_text(encoding="utf-8-sig", errors="ignore")
        for raw_target in re.findall(r"!\[[^\]]*\]\(([^)]+)\)", text):
            target = raw_target.strip().split()[0].strip("<>")
            if not target or target.startswith(("http://", "https://", "data:")):
                continue
            resolved = (path.parent / unquote(target.split("#", 1)[0])).resolve()
            if not resolved.exists():
                broken.append(f"{path.relative_to(ROOT)} -> {raw_target}")
    assert broken == [], "broken active documentation images: " + ", ".join(broken)


def test_root_design_contains_current_truth_not_change_log() -> None:
    text = ROOT_PLAN.read_text(encoding="utf-8-sig")

    assert CHRONOLOGY_LINE.search(text) is None
    assert COMMIT_EVIDENCE.search(text) is None
    assert IMPLEMENTATION_STATUS.search(text) is None
    assert "明白。" not in text
    assert "host_target_loop.py" not in text
    assert "app.py：约" not in text
    assert "当前不足，需要新增" not in text


def test_engineering_indexes_link_every_maintained_document() -> None:
    docs_index = (DOCS / "README.md").read_text(encoding="utf-8-sig")
    missing_by_directory: dict[str, list[str]] = {}
    for directory_name in ENGINEERING_INDEX_DIRS:
        directory = DOCS / directory_name
        index = directory / "README.md"
        assert f"{directory_name}/README.md" in docs_index
        index_text = index.read_text(encoding="utf-8-sig")
        linked = {
            unquote(target).split("#", 1)[0]
            for target in MARKDOWN_LINK.findall(index_text)
            if unquote(target).split("#", 1)[0].endswith(".md")
        }
        pages = {
            path.name
            for path in directory.glob("*.md")
            if path.name != "README.md"
        }
        missing = sorted(pages - linked)
        if missing:
            missing_by_directory[directory_name] = missing

    assert missing_by_directory == {}


def test_contract_documents_do_not_embed_historical_gate_evidence() -> None:
    offenders: list[str] = []
    for path in sorted((DOCS / "runtime-v3-contracts").glob("*.md")):
        if path.name == "README.md":
            continue
        text = path.read_text(encoding="utf-8-sig")
        relative = path.relative_to(ROOT).as_posix()
        if COMMIT_EVIDENCE.search(text):
            offenders.append(f"{relative}: commit hash in current contract")
        if re.search(r"\b\d+\s+passed\b", text, re.IGNORECASE):
            offenders.append(f"{relative}: test count in current contract")

    assert offenders == [], "contract evidence leakage: " + "; ".join(offenders)


def test_design_documents_separate_current_design_from_evidence() -> None:
    offenders: list[str] = []
    for path in sorted(DESIGN_DIR.glob("*.md")):
        if path.name in {"README.md", ROADMAP.name}:
            continue
        text = path.read_text(encoding="utf-8-sig")
        relative = path.relative_to(ROOT).as_posix()
        if not CURRENT_STATUS.search(text):
            offenders.append(f"{relative}: missing canonical current-design status")
        if CHRONOLOGY_LINE.search(text):
            offenders.append(f"{relative}: dated change-log line in design body")
        if COMMIT_EVIDENCE.search(text):
            offenders.append(f"{relative}: commit/evidence hash in design body")
        if IMPLEMENTATION_STATUS.search(text):
            offenders.append(f"{relative}: implementation status in design body")

    assert offenders == [], "design documentation governance violations: " + "; ".join(
        offenders
    )


def test_roadmap_tracks_current_status_not_appended_execution_history() -> None:
    text = ROADMAP.read_text(encoding="utf-8-sig")

    assert CHRONOLOGY_LINE.search(text) is None
    assert COMMIT_EVIDENCE.search(text) is None
    assert re.search(r"^#{1,6} .*补记", text, re.MULTILINE) is None
    assert "| V3.1 产品化 | VERIFIED（v3.1.0 基线） |" in text
    assert "| V3.1.1 | VERIFIED（上一不可变基线） |" in text
    assert "| V3.1.5 | VERIFIED（当前稳定版本） |" in text
    assert "| P3 V3.1.0 发布候选收口 | VERIFIED |" in text
    assert "| P4 创建 `v3.1.0` 发布标签 | VERIFIED |" in text


def test_license_notice_and_distribution_metadata_are_aligned() -> None:
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
    assert "Apache License" in license_text
    assert "Version 2.0" in license_text
    for required in (
        "skills/cyberstrike",
        "AGPL-3.0-only",
        "CC BY-SA 4.0",
        "TRAILOFBITS_LICENSE",
    ):
        assert required in notice

    projects = [ROOT / "pyproject.toml", *sorted((ROOT / "packages").glob("*/pyproject.toml"))]
    for path in projects:
        project = tomllib.loads(path.read_text(encoding="utf-8"))["project"]
        assert project["license"] == {"text": "Apache-2.0"}
        assert "License :: OSI Approved :: Apache Software License" in project["classifiers"]

    package = json.loads((ROOT / "apps" / "web" / "package.json").read_text(encoding="utf-8"))
    lock = json.loads((ROOT / "apps" / "web" / "package-lock.json").read_text(encoding="utf-8"))
    assert package["license"] == "Apache-2.0"
    assert lock["packages"][""]["license"] == "Apache-2.0"

    for readme_name in ("README.md", "README.en.md"):
        readme = (ROOT / readme_name).read_text(encoding="utf-8")
        assert "(LICENSE)" in readme
        assert "(NOTICE)" in readme
        assert "skills/cyberstrike/LICENSE" in readme
