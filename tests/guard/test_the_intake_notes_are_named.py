"""Every intake note the platform writes has words in the console.

The planner and the intake router write the reason each target was recognised onto the target,
and the console shows that reason to the operator.  The sentence stays on the wire (the same
value travels with the plan into the run), so the console keeps the words -- whole values only,
and anything the table does not know is the model's own reason and stands as it is.

The table and the producers are compared in both directions: a sentence with no phrase would
reach the operator as English, and a phrase nothing writes is a second source for a note that no
longer exists.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PRODUCERS = (
    REPO_ROOT / "services" / "control_plane" / "netsec_agent_framework" / "intake_router.py",
    REPO_ROOT / "services" / "control_plane" / "netsec_control_plane" / "operator_intake.py",
)
FIELDS = ("reason", "evidence")
TABLE = REPO_ROOT / "apps" / "web" / "src" / "product" / "intake-note-messages.ts"
LOCALES = (
    REPO_ROOT / "apps" / "web" / "src" / "locales" / "generated.ts",
    REPO_ROOT / "apps" / "web" / "src" / "i18n.tsx",
)
PROSE = re.compile(r"[A-Za-z][A-Za-z'-]*(?:\s+[A-Za-z0-9'/()_,.-]+){3,}")
CODE = re.compile(r"^[a-z][a-z0-9_]*(?::[\w.-]+)?$")


def _sentences(path: Path) -> set[str]:
    """Every prose value the file can put in a target's reason or evidence."""

    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.keyword) and node.arg in FIELDS:
            candidates = list(ast.walk(node.value))
        elif isinstance(node, ast.Dict):
            candidates = [
                child
                for key, value in zip(node.keys, node.values)
                if isinstance(key, ast.Constant) and key.value in FIELDS
                for child in ast.walk(value)
            ]
        else:
            continue
        for child in candidates:
            if isinstance(child, ast.Constant) and isinstance(child.value, str):
                text = child.value
            elif isinstance(child, ast.JoinedStr):
                text = "".join(
                    part.value
                    if isinstance(part, ast.Constant) and isinstance(part.value, str)
                    else "{}"
                    for part in child.values
                )
            else:
                continue
            text = " ".join(text.split())
            if text and not CODE.match(text) and PROSE.search(text):
                found.add(text)
    return found


def _table_sentences() -> set[str]:
    source = TABLE.read_text(encoding="utf-8")
    return {
        " ".join(match.group(1).lower().split())
        for match in re.finditer(r'^\s*"((?:\\.|[^"\\])+)"\s*:', source, re.M)
    }


def _table_phrases() -> set[str]:
    source = TABLE.read_text(encoding="utf-8")
    return {match.group(1) for match in re.finditer(r':\s*"([^"]+)",', source)}


def test_every_intake_note_has_words() -> None:
    written = {" ".join(sentence.lower().split()) for path in PRODUCERS for sentence in _sentences(path)}
    table = _table_sentences()
    assert len(written) >= 10, f"read only {len(written)} note(s); the guard is vacuous"
    missing = sorted(written - table)
    assert missing == [], (
        "these intake notes reach the operator with no phrase in the console's table: "
        + " | ".join(missing)
    )
    stale = sorted(table - written)
    assert stale == [], (
        "the console's table names notes no producer writes any more: " + " | ".join(stale)
    )


def test_every_phrase_is_in_both_catalogues() -> None:
    phrases = _table_phrases()
    assert phrases, "the table is empty; the guard is vacuous"
    catalogue = "".join(path.read_text(encoding="utf-8") for path in LOCALES)
    missing = sorted(phrase for phrase in phrases if f'"{phrase}"' not in catalogue)
    assert missing == [], (
        "these phrases are not in the locale catalogues, so the console would print the key: "
        + ", ".join(missing)
    )
