"""Every contract failure the harness can raise carries the instruction that fixes it.

The loop's own rule (Decision 5, 2026-09-17) is that reflexion is not one fixed retry: it keeps
going while the next attempt fails *differently* and stops when the same failure returns.  That
only works if the retry says precisely what was missing -- a generic "re-read the contract" wastes
the round.  The audit found one gap: a lookup tool used without attributing anything to it had no
targeted instruction.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))


def _source() -> str:
    return (ROOT / "tests" / "fixtures" / "netsec_legacy_v2_runtime" / "agent_worker_runner.py").read_text(
        encoding="utf-8"
    )


def test_source_attribution_failure_gets_a_targeted_instruction() -> None:
    source = _source()
    marker = "attributed no conclusion to"
    assert marker in source, "the source-attribution branch is gone"
    block = source[source.index(marker) : source.index(marker) + 900]
    # It must name what to add, not just restate that something is missing.
    assert "source_tools" in block and "evidence_refs" in block
    # And it must be reachable: the branch keys off the parsed tool list.
    assert "if source_tools_used" in block


def test_the_repair_ladder_is_ordered_before_the_generic_fallback() -> None:
    """The targeted branches are tried first; the generic one is the last resort."""

    source = _source()
    generic = source.index("Your previous response was rejected: {missing_hint}")
    for specific in (
        "Add `evidence_shape` to each of them",
        "name what else could explain exactly the same",
        "Add the vulnerability class you judged to each row",
        "attributed no conclusion to",
    ):
        assert source.index(specific) < generic, f"branch not tried before the generic one: {specific}"
