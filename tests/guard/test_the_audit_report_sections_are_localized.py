"""Every audit-report section must be able to speak the report's language.

The audit report is requested in the console's language, and its sections are localized two ways:
the builder takes ``response_language`` (and picks its own wording per variant), or the section id
is in ``_ZH_SECTION_TEXT``.  `process_stats` used to do neither, so a Chinese audit report carried
"Process statistics" and its English summary next to eight Chinese sections (measured 2026-09-21).
"""

from __future__ import annotations

import ast
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
REPORTING = REPO_ROOT / "services" / "control_plane" / "netsec_control_plane" / "reporting.py"
REPORTING_MODULES = (
    REPORTING,
    REPORTING.with_name("report_findings.py"),
    REPORTING.with_name("report_markdown.py"),
    REPORTING.with_name("report_sections.py"),
    REPORTING.with_name("report_builder.py"),
)
TABLE_NAME = "_ZH_SECTION_TEXT"
AUDIT_MARKER = "audit"


def _tree() -> ast.Module:
    return ast.parse(REPORTING.read_text(encoding="utf-8"))


def _trees() -> tuple[ast.Module, ...]:
    return tuple(ast.parse(path.read_text(encoding="utf-8")) for path in REPORTING_MODULES)


def _table_section_ids() -> set[str]:
    for tree in _trees():
        for node in ast.walk(tree):
            target = None
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target = node.targets[0]
            elif isinstance(node, ast.AnnAssign):
                target = node.target
            else:
                continue
            if not isinstance(target, ast.Name) or target.id != TABLE_NAME:
                continue
            if not isinstance(node.value, ast.Dict):
                continue
            return {
                key.value
                for key in node.value.keys
                if isinstance(key, ast.Constant) and isinstance(key.value, str)
            }
    raise AssertionError(f"{TABLE_NAME} moved; update this guard with it")


def _audit_builders() -> list[tuple[str, bool]]:
    """(builder, does the call pass `response_language=`?) for the audit branch's section tuple."""

    for tree in _trees():
        for node in ast.walk(tree):
            if not isinstance(node, ast.If):
                continue
            test = ast.unparse(node.test)
            if "report_kind" not in test or AUDIT_MARKER not in test:
                continue
            # Only the audit branch's own statements -- walking the whole `if` would pick up the
            # main report's builders from the `else` side.
            names: list[tuple[str, bool]] = []
            for statement in node.body:
                for child in ast.walk(statement):
                    if isinstance(child, ast.Call) and isinstance(child.func, ast.Name):
                        passes = any(keyword.arg == "response_language" for keyword in child.keywords)
                        names.append((child.func.id, passes))
            if names:
                return names
    raise AssertionError("the audit section tuple moved; update this guard with it")


def _audit_builder_names() -> list[str]:
    return [name for name, _ in _audit_builders()]


def _builder_takes_language(name: str) -> bool:
    for tree in _trees():
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == name:
                return any(argument.arg == "response_language" for argument in node.args.args + node.args.kwonlyargs)
    raise AssertionError(f"{name} is not defined in the reporting module family")


def _builder_section_ids(name: str) -> set[str]:
    ids: set[str] = set()
    for tree in _trees():
        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef) or node.name != name:
                continue
            for child in ast.walk(node):
                if isinstance(child, ast.keyword) and child.arg == "section_id":
                    if isinstance(child.value, ast.Constant) and isinstance(child.value.value, str):
                        ids.add(child.value.value)
    return ids


def test_every_audit_section_can_be_localized() -> None:
    table = _table_section_ids()
    builders = _audit_builders()
    assert len(builders) >= 6, f"read only {len(builders)} builder(s); the guard is vacuous"
    unlocalized: list[str] = []
    for name, passes_language in builders:
        if _builder_takes_language(name) and passes_language:
            continue
        section_ids = _builder_section_ids(name)
        if not _builder_takes_language(name) and section_ids and section_ids <= table:
            continue
        detail = "does not take the language" if not _builder_takes_language(name) else "does not pass it"
        unlocalized.append(f"{name} ({detail}) -> {sorted(section_ids) or 'no section_id'}")
    assert unlocalized == [], (
        "these audit sections are localized neither by their builder nor by "
        f"{TABLE_NAME}: " + "; ".join(unlocalized)
    )


def test_the_guard_is_not_vacuous() -> None:
    table = _table_section_ids()
    assert "host_runs" in table
    assert any(_builder_takes_language(name) for name in _audit_builder_names())
    assert not _builder_takes_language("_host_run_section") or "host_runs" in table
