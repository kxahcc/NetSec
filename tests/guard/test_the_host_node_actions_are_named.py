"""A Host node's next step is the node's own code, and the console has words for it.

`_host_stage_node_next_action` used to pick an English sentence from a node -> sentence table
while the console kept a *second* node -> words table for the same fact -- and that console copy
was never wired to anything, so the sentence reached a Chinese screen as raw English (ledger
C.150, domain D1).  The node id is the code now; the one table is
`apps/web/src/product/host-node-actions.ts`, and this guard holds the two ends together:

* the producer returns codes, never sentences, and
* every node the Host graph declares has words, and no words are left for a node that is gone.
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "services" / "agent-framework"))

from netsec_agent_framework.legacy_host_stage_graph import build_host_pentest_graph_spec  # noqa: E402

PRODUCER = REPO_ROOT / "services" / "api" / "netsec_control_plane" / "app_helpers.py"
FUNCTION = "_host_stage_node_next_action"
CONSOLE_TABLE = REPO_ROOT / "apps" / "web" / "src" / "product" / "host-node-actions.ts"
CODE = re.compile(r"^[a-z][a-z0-9_]*$")
ENTRY = re.compile(r"^  ([a-z0-9_]+): \"", re.M)


def _producer_codes() -> list[str]:
    """Every literal the function can return (its f-string parts and dict values included)."""

    tree = ast.parse(PRODUCER.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef) or node.name != FUNCTION:
            continue
        codes: list[str] = []
        for child in ast.walk(node):
            if isinstance(child, ast.Return) and child.value is not None:
                for literal in ast.walk(child.value):
                    if isinstance(literal, ast.Constant) and isinstance(literal.value, str):
                        codes.append(literal.value)
                    elif isinstance(literal, ast.JoinedStr):
                        for part in literal.values:
                            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                                codes.append(part.value)
            if isinstance(child, ast.Dict):
                for value in child.values:
                    if isinstance(value, ast.Constant) and isinstance(value.value, str):
                        codes.append(value.value)
        return [code for code in codes if code]
    raise AssertionError(f"{PRODUCER.name}::{FUNCTION} moved; update this guard with it")


def _graph_node_ids() -> set[str]:
    return {node.node_id for node in build_host_pentest_graph_spec().nodes}


def _tables() -> tuple[str, str]:
    """The node table and the state table, in the order the module declares them."""

    source = CONSOLE_TABLE.read_text(encoding="utf-8")
    split = source.index("const HOST_STATE_ACTION_KEYS")
    return source[:split], source[split:]


def _named_node_codes() -> set[str]:
    return set(ENTRY.findall(_tables()[0]))


def _named_codes() -> set[str]:
    node_table, state_table = _tables()
    return set(ENTRY.findall(node_table)) | set(ENTRY.findall(state_table))


def test_the_host_producer_publishes_codes_not_sentences() -> None:
    offenders = sorted(code for code in _producer_codes() if not CODE.match(code))
    assert offenders == [], "these Host next-action values are sentences, not codes: " + "; ".join(
        offenders
    )


def test_every_host_node_has_words() -> None:
    nodes = _graph_node_ids()
    assert len(nodes) >= 12, f"read only {len(nodes)} node(s); the guard is vacuous"
    missing = sorted(nodes - _named_node_codes())
    assert missing == [], (
        "these Host nodes are published as next-action codes and the console has no words for "
        "them: " + ", ".join(missing)
    )


def test_the_console_has_no_words_for_a_node_that_is_gone() -> None:
    orphans = sorted(_named_node_codes() - _graph_node_ids())
    assert orphans == [], (
        "product/host-node-actions.ts names nodes the Host graph does not declare: "
        + ", ".join(orphans)
    )


def test_the_two_non_node_states_are_named() -> None:
    published = set(_producer_codes())
    for code in ("await_host_runtime_start", "keep_node_planned_for_prerequisites"):
        assert code in published, f"{code} is no longer published; update this guard with it"
        assert code in _named_codes(), f"{code} has no words in the console table"


def test_the_guard_is_not_vacuous() -> None:
    # The node path returns the node id itself, so the ids are what the console table must cover;
    # the two states above are the only literals the producer still writes.
    assert set(_producer_codes()) == {"await_host_runtime_start", "keep_node_planned_for_prerequisites"}
    assert "host_high_risk_gate" in _graph_node_ids()
    assert "host_high_risk_gate" in _named_node_codes()
    # ...and the shape this replaced is what the code check rejects.
    assert not CODE.match("Keep this node planned until prerequisite Host stage facts are available.")
