"""The product must not know the name of the lab it was tested on.

A regression-guard for the class of defect the operator called out: product code
that special-cases one particular target (``dvwa`` / ``vulnpy`` aliases, asset
classification by those names, examples in prompts, or a hard-coded engagement
id).  Data files (lab profiles, regression manifests, learned knowledge) are
allowed to name real labs -- they are data -- but code and prompts are not.

The scan covers comments and docstrings too: an example like
"observed: DVWA stored XSS" is how the next special case gets written.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

# Product code and prompt resources.  Excluded on purpose:
#   configs/, runtime/, docs/, tests/, artifacts/  -> reviewed data & fixtures
#   apps/web/src/locales/                          -> label tables keyed by
#       regression-case ids (moving those labels into the regression manifest is
#       tracked separately in docs/history/legacy/v2/阶段D-残留收口-清单-20260913.md)
SCAN_ROOTS = (
    "services",
    "agent",
    "packages",
    "apps/web/src/app",
    "apps/web/src/features",
    "apps/web/src/components",
    "apps/web/src/product",
)

#   artifacts/, runtime/, evidence/ -> output of real runs (findings, evidence
#       blobs, screenshots) which legitimately contain real target names
EXCLUDED_PARTS = (
    "/locale",
    "/locales/",
    "/node_modules/",
    "/dist/",
    "/__pycache__/",
    "/artifacts/",
    "/runtime/",
    "/evidence/",
)

FORBIDDEN = (
    re.compile(r"\bdvwa\b", re.IGNORECASE),
    re.compile(r"\bvulnpy\b", re.IGNORECASE),
    re.compile(r"cve-bench|cvebench", re.IGNORECASE),
    # A concrete lab address is the same class of leak as a concrete lab name.
    re.compile(r"192\.168\.78\.\d+"),
)

SOURCE_SUFFIXES = (".py", ".ts", ".tsx", ".js", ".mjs", ".yaml", ".yml", ".json")


def _iter_sources() -> list[Path]:
    files: list[Path] = []
    for root in SCAN_ROOTS:
        base = REPO_ROOT / root
        if not base.exists():
            continue
        for path in base.rglob("*"):
            if not path.is_file() or path.suffix not in SOURCE_SUFFIXES:
                continue
            normalized = "/" + path.relative_to(REPO_ROOT).as_posix()
            if any(part in normalized for part in EXCLUDED_PARTS):
                continue
            files.append(path)
    return files


def test_product_code_and_prompts_never_name_a_specific_lab() -> None:
    violations: list[str] = []
    for path in _iter_sources():
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        for number, line in enumerate(text.splitlines(), start=1):
            for pattern in FORBIDDEN:
                if pattern.search(line):
                    rel = path.relative_to(REPO_ROOT).as_posix()
                    violations.append(f"{rel}:{number}: {line.strip()[:120]}")
                    break
    assert not violations, (
        "product code must not name a specific lab target or lab address; "
        "move it to data (configs/ or runtime/) or make the logic generic:\n"
        + "\n".join(violations)
    )
