from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import unquote


ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"
MAINTAINED_DIRS = {
    "assets",
    "audit",
    "design",
    "explanation",
    "how-to",
    "reference",
    "runtime-v3-contracts",
    "tutorials",
}
DIATAXIS_QUADRANTS = ("tutorials", "how-to", "reference", "explanation")
ACTIVE_LINK_ROOTS = (
    ROOT / "README.md",
    ROOT / "CONTRIBUTING.md",
    ROOT / "SECURITY.md",
    ROOT / "CHANGELOG.md",
    ROOT / "deploy" / "README.md",
    ROOT / "packages" / "README.md",
    ROOT / "最终改进方案.md",
    DOCS / "README.md",
    DOCS / "tutorials",
    DOCS / "how-to",
    DOCS / "reference",
    DOCS / "explanation",
    DOCS / "design",
    DOCS / "audit",
    DOCS / "runtime-v3-contracts",
)
MARKDOWN_LINK = re.compile(r"(?<!!!)\[[^\]]*\]\(([^)]+)\)")
ROOT_PLAN = ROOT / "最终改进方案.md"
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
    for filename in ("README.md", "CONTRIBUTING.md", "SECURITY.md", "CHANGELOG.md", "VERSION"):
        path = ROOT / filename
        assert path.is_file(), filename
        assert path.read_text(encoding="utf-8-sig").strip(), filename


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


def test_root_design_contains_current_truth_not_change_log() -> None:
    text = ROOT_PLAN.read_text(encoding="utf-8-sig")

    assert CHRONOLOGY_LINE.search(text) is None
    assert COMMIT_EVIDENCE.search(text) is None
    assert IMPLEMENTATION_STATUS.search(text) is None
    assert "明白。" not in text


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
