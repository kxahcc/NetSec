"""Every `summary`/`remediation` the deployment checks publish is a code they declare.

The check summary is `_check`'s **fourth positional argument**, so a text-level reader cannot
find it -- that gap is why one half of this contract was invisible (measurement in ledger C.176).
This guard parses the calls, reads both the positional summary and the keyword remediation, and
holds them against the module's own declarations; the console end lives in
`apps/web/scripts/check-settings-actions.mjs` (declared codes -> table -> both locales).
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
READINESS = REPO_ROOT / "services" / "control_plane" / "netsec_control_plane" / "readiness.py"
CODE = re.compile(r"^[a-z][a-z0-9_]*$")
TUPLE_NAMES = (
    "READINESS_REMEDIATION_CODES",
    "READINESS_SUMMARY_CODES",
    "READINESS_TITLE_CODES",
)
CHECK_FUNCTION = "_check"
SUMMARY_INDEX = 3
TITLE_INDEX = 1
CATEGORY_FUNCTION = "_category"


def _value_codes(node: ast.AST) -> list[str]:
    """The codes a value can be: branches count, a conditional's condition does not."""

    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value] if node.value else []
    if isinstance(node, ast.JoinedStr):
        head = next(
            (
                part.value
                for part in node.values
                if isinstance(part, ast.Constant) and isinstance(part.value, str) and part.value
            ),
            "",
        )
        return [head.split(":")[0].strip()] if head else ["<f-string with no leading code>"]
    if isinstance(node, ast.IfExp):
        return _value_codes(node.body) + _value_codes(node.orelse)
    if isinstance(node, ast.BoolOp):
        found: list[str] = []
        for item in node.values:
            found.extend(_value_codes(item))
        return found
    return []


def _declarations() -> dict[str, list[str]]:
    tree = ast.parse(READINESS.read_text(encoding="utf-8"))
    declared: dict[str, list[str]] = {}
    for node in tree.body:
        if not isinstance(node, ast.AnnAssign) or not isinstance(node.target, ast.Name):
            continue
        if node.target.id not in TUPLE_NAMES or not isinstance(node.value, ast.Tuple):
            continue
        declared[node.target.id] = [
            element.value
            for element in node.value.elts
            if isinstance(element, ast.Constant) and isinstance(element.value, str)
        ]
    return declared


def _published() -> list[tuple[str, int, str]]:
    tree = ast.parse(READINESS.read_text(encoding="utf-8"))
    rows: list[tuple[str, int, str]] = []
    for node in ast.walk(tree):
        # A readiness payload also carries `*_summary` values (`bootstrap_summary`, ...): the
        # same reader, one more shape.
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values, strict=False):
                if not isinstance(key, ast.Constant) or not isinstance(key.value, str):
                    continue
                if key.value == "summary" or key.value.endswith("_summary"):
                    for code in _value_codes(value):
                        rows.append((key.value, int(getattr(value, "lineno", node.lineno)), code))
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if not isinstance(func, ast.Name):
            continue
        if func.id in {CHECK_FUNCTION, CATEGORY_FUNCTION} and len(node.args) > TITLE_INDEX:
            for code in _value_codes(node.args[TITLE_INDEX]):
                rows.append(("title", int(node.args[TITLE_INDEX].lineno), code))
        if func.id != CHECK_FUNCTION:
            continue
        if len(node.args) > SUMMARY_INDEX:
            for code in _value_codes(node.args[SUMMARY_INDEX]):
                rows.append(("summary", int(node.args[SUMMARY_INDEX].lineno), code))
        for keyword in node.keywords:
            if keyword.arg in {"summary", "remediation"}:
                for code in _value_codes(keyword.value):
                    rows.append((str(keyword.arg), int(keyword.value.lineno), code))
    return rows


def test_every_published_value_is_a_code() -> None:
    rows = _published()
    assert len(rows) >= 30, f"read only {len(rows)} value(s); the guard is vacuous"
    offenders = [f"line {line} [{field}]: {code[:60]}" for field, line, code in rows if not CODE.match(code)]
    assert offenders == [], "these readiness values are sentences, not codes:\n  " + "\n  ".join(
        offenders
    )


def test_every_published_code_is_declared() -> None:
    declared = _declarations()
    assert set(declared) == set(TUPLE_NAMES), f"declared tuples: {sorted(declared)}"
    known = set().union(*(set(values) for values in declared.values()))
    published = {code for _, _, code in _published()}
    missing = sorted(published - known)
    assert missing == [], "readiness publishes codes it does not declare: " + ", ".join(missing)


def test_the_declarations_have_no_duplicates() -> None:
    """A code listed twice hides behind the set the console builds from the same file."""

    for name, values in _declarations().items():
        duplicates = sorted({value for value in values if values.count(value) > 1})
        assert duplicates == [], f"{name} lists {duplicates} more than once"


def test_both_halves_are_really_covered() -> None:
    rows = _published()
    assert any(field == "summary" for field, _, _ in rows), "no summary value was read"
    assert any(field == "remediation" for field, _, _ in rows), "no remediation value was read"
    assert any(field == "title" for field, _, _ in rows), "no title value was read"
    assert not CODE.match("Persistent SQL store is configured.")
