"""Every code the flow's `next_action` can publish has a name in the console.

`flow_state.next_action` used to be an English sentence the backend wrote from a
node → sentence table, and the console kept a substring table to translate the sentences back
-- one fact, two implementations, and a reworded sentence fell through to English (ledger
C.150).  It publishes a code now, like `flow_state.recommended_actions` already did (C.53c).

The console's vocabulary is `product/flow-messages.ts`.  This reads the codes the backend can
return (the return statements of `_next_action_code`) and fails when one of them is not in that
table -- a code with no phrase would reach the operator as the code itself.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BRIDGE = REPO_ROOT / "services" / "api" / "netsec_control_plane" / "agent_framework_bridge.py"
CONSOLE_TABLE = REPO_ROOT / "apps" / "web" / "src" / "product" / "flow-messages.ts"


def _published_codes() -> set[str]:
    tree = ast.parse(BRIDGE.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "_next_action_code":
            # The codes are what the function *returns*: a literal, one of a conditional's two
            # branches, or a value of the node -> code table it returns from.  The node ids on
            # the left of that table, and the docstring, are not codes.
            codes: set[str] = set()
            for child in ast.walk(node):
                if isinstance(child, ast.Return) and child.value is not None:
                    for branch in ast.walk(child.value):
                        if isinstance(branch, ast.Constant) and isinstance(branch.value, str):
                            codes.add(branch.value)
                if isinstance(child, ast.Dict):
                    for value in child.values:
                        if isinstance(value, ast.Constant) and isinstance(value.value, str):
                            codes.add(value.value)
            return codes
    raise AssertionError("_next_action_code moved; update this guard with it")


def _named_codes() -> set[str]:
    source = CONSOLE_TABLE.read_text(encoding="utf-8")
    start = source.index("const RECOMMENDATION_KEYS")
    end = source.index("\n};", start)
    return set(re.findall(r"^\s*([a-z0-9_]+)\s*:", source[start:end], re.M))


def test_every_published_code_is_named() -> None:
    published = _published_codes()
    named = _named_codes()
    if len(published) < 8:
        raise AssertionError(f"read only {len(published)} published code(s); the guard is vacuous")
    missing = sorted(published - named)
    assert missing == [], (
        "the flow's next_action can publish these codes and the console has no phrase for them: "
        + ", ".join(missing)
    )


def test_the_guard_is_not_vacuous() -> None:
    published = _published_codes()
    assert "confirm_root_scope" in published
    assert "confirm_root_scope" in _named_codes()
