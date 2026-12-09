from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import unquote


ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"
MAINTAINED_DIRS = {
    "assets",
    "audit",
    "deployment",
    "design",
    "gates",
    "guides",
    "history",
    "runtime-v3-contracts",
}
ACTIVE_LINK_ROOTS = (
    ROOT / "README.md",
    ROOT / "最终改进方案.md",
    DOCS / "README.md",
    DOCS / "design",
    DOCS / "audit",
    DOCS / "gates",
    DOCS / "guides",
    DOCS / "deployment",
    DOCS / "runtime-v3-contracts",
)
MARKDOWN_LINK = re.compile(r"(?<!!!)\[[^\]]*\]\(([^)]+)\)")


def test_docs_root_contains_only_the_index_and_controlled_directories() -> None:
    assert {path.name for path in DOCS.iterdir() if path.is_dir()} == MAINTAINED_DIRS
    assert {path.name for path in DOCS.iterdir() if path.is_file()} == {"README.md"}
    for retired in ("v1", "v2", "v3", "interview"):
        assert not (DOCS / retired).exists()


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

