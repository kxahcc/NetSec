"""Session control is recorded as a code, and the console has words for it.

The pause / continue / fork buttons sent English sentences as their default reason ("operator
paused runtime session from Web console"), the platform recorded that sentence as the task's next
step and as the pause card's reason, and two console surfaces then guessed it back with substring
rules -- the console writing prose to itself and translating it (ledger C.150, domain D1).

The console sends codes now, and both producers (the cockpit's request templates in the control
plane, the console's own defaults) are checked against the one vocabulary in
`apps/web/src/product/run-vocabulary.ts`.  An operator's own typed reason is theirs; this guard
only covers the defaults the platform chooses.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
APP = REPO_ROOT / "services" / "control_plane" / "netsec_control_plane" / "control_plane_runtime_services.py"
COCKPIT_FUNCTION = "_runtime_session_cockpit_operations"
REQUEST_BUILDER = REPO_ROOT / "apps" / "web" / "src" / "app" / "requestBuilders.ts"
VOCABULARY = REPO_ROOT / "apps" / "web" / "src" / "product" / "run-vocabulary.ts"
CODE = re.compile(r"^[a-z][a-z0-9_]*$")
TABLE_ENTRY = re.compile(r"^\s{2}([a-z0-9_]+): \"", re.M)
CONSOLE_CODE = re.compile(r'"(operator_[a-z0-9_]+)"')


def _template_reasons() -> list[str]:
    """The reason literals the cockpit's request templates carry."""

    tree = ast.parse(APP.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef) or node.name != COCKPIT_FUNCTION:
            continue
        reasons: list[str] = []
        for child in ast.walk(node):
            if not isinstance(child, ast.keyword) or child.arg != "request_template":
                continue
            if not isinstance(child.value, ast.Dict):
                continue
            for key, value in zip(child.value.keys, child.value.values, strict=False):
                if isinstance(key, ast.Constant) and key.value == "reason":
                    if isinstance(value, ast.Constant) and isinstance(value.value, str):
                        reasons.append(value.value)
        return reasons
    raise AssertionError(f"{APP.name}::{COCKPIT_FUNCTION} moved; update this guard with it")


def _console_reasons() -> list[str]:
    return CONSOLE_CODE.findall(_console_reason_source())


def _console_reason_source() -> str:
    """The console's default-reason expression, not the whole file (it also names actors)."""

    source = REQUEST_BUILDER.read_text(encoding="utf-8")
    start = source.index("    reason:")
    end = source.index("worker_pool_control:", start)
    return source[start:end]


def _named_codes() -> set[str]:
    source = VOCABULARY.read_text(encoding="utf-8")
    start = source.index("export const SESSION_CONTROL_REASON_LABELS")
    end = source.index("\n};", start)
    return set(TABLE_ENTRY.findall(source[start:end]))


def test_the_producers_publish_codes_not_sentences() -> None:
    reasons = _template_reasons() + _console_reasons()
    assert len(reasons) >= 7, f"read only {len(reasons)} reason(s); the guard is vacuous"
    offenders = sorted(reason for reason in reasons if not CODE.match(reason))
    assert offenders == [], (
        "these session-control reasons are sentences, not codes: " + "; ".join(offenders)
    )


def test_every_published_reason_is_named() -> None:
    published = set(_template_reasons()) | set(_console_reasons())
    missing = sorted(published - _named_codes())
    assert missing == [], (
        "these session-control codes have no words in the console vocabulary: " + ", ".join(missing)
    )


def test_the_vocabulary_has_no_orphan_codes() -> None:
    published = set(_template_reasons()) | set(_console_reasons())
    orphans = sorted(_named_codes() - published)
    assert orphans == [], (
        "product/run-vocabulary.ts names session-control codes no producer sends: "
        + ", ".join(orphans)
    )


def test_the_console_sends_no_sentence_of_its_own() -> None:
    """The shape this replaced: an English sentence as the default reason."""

    source = _console_reason_source()
    prose = re.compile(r'"[Oo]perator [a-z]+ [a-z]+ [a-z]+ ')
    assert not prose.search(source), "the console is writing a reason sentence again"
    assert re.search(r'"[a-z][a-z0-9_]+"', source), "no code-shaped default reason found"
