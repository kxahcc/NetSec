"""Compacting the persisted transcript must not be mistaken for a cache-safe trim.

The provider caches the byte prefix of a request.  Dropping the oldest turns
invalidates everything after the first dropped byte, so a per-claim trim makes
*every* claim a cold start -- measured on a real run as the cross-claim hit rate
falling back to the stable prefix (~13.7k tokens).  The transcript therefore
compacts with hysteresis: append-only until the ceiling, then one compaction to
a low watermark, so a cold start is paid once per large chunk of growth.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_legacy_v2_runtime.agent_worker_runner import (  # noqa: E402
    _bound_persisted_turns,
    _estimate_llm_request_tokens,
)


def _turns(count: int, chars: int = 400) -> list[dict[str, object]]:
    turns: list[dict[str, object]] = []
    for index in range(count):
        turns.append({"role": "assistant", "content": f"step {index} " + "x" * chars})
        turns.append({"role": "tool", "content": f"result {index} " + "y" * chars})
    return turns


def test_under_the_ceiling_the_transcript_is_untouched() -> None:
    """Append-only while it fits: that is what keeps the prefix cacheable."""

    turns = _turns(6)
    tokens = _estimate_llm_request_tokens(turns, [], max_output_tokens=0)
    bounded = _bound_persisted_turns(turns, tokens + 1_000)
    assert bounded == turns


def test_over_the_ceiling_compaction_leaves_headroom_not_a_bare_fit() -> None:
    """A compaction must free a chunk, not just enough for the next claim."""

    turns = _turns(60)
    ceiling = _estimate_llm_request_tokens(turns[:20], [], max_output_tokens=0)
    bounded = _bound_persisted_turns(turns, ceiling)
    bounded_tokens = _estimate_llm_request_tokens(bounded, [], max_output_tokens=0)
    assert bounded_tokens <= ceiling
    # Hysteresis: after compacting we are well clear of the ceiling, so the next
    # several claims are pure appends instead of trims.
    assert bounded_tokens <= int(ceiling * 0.75)
    assert len(bounded) < len(turns)


def test_compaction_ratio_is_clamped() -> None:
    turns = _turns(40)
    ceiling = _estimate_llm_request_tokens(turns[:10], [], max_output_tokens=0)
    for ratio in (-1.0, 0.0, 5.0):
        bounded = _bound_persisted_turns(turns, ceiling, compact_to_ratio=ratio)
        assert bounded, ratio
        assert _estimate_llm_request_tokens(bounded, [], max_output_tokens=0) <= ceiling
