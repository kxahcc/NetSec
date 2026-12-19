"""A transcript trimmed across claims tells the model it was trimmed.

Measured 2026-09-20: ``_bound_persisted_turns`` drops the oldest turns in pairs to keep the
prompt bounded, and said nothing.  The in-claim compaction has always inserted a "compressed
earlier turns" block; this path -- the transcript that survives claim boundaries, i.e. what a
long host run wakes up with -- did not.  The model therefore believed the run only did what it
could see, while ``run_history_search`` existed precisely to read the rest back.  The same
function also returned an empty list when even the compacted target did not fit, which restarts
the run's context: worse than the cold start it was avoiding.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_legacy_v2_runtime.agent_worker_runner import (  # noqa: E402
    _bound_persisted_turns,
    _transcript_compaction_notice,
)


def _turns(count: int, *, chars: int = 4000) -> list[dict[str, str]]:
    return [{"role": "assistant", "content": f"{index}:" + "x" * chars} for index in range(count)]


def test_a_trimmed_transcript_says_so_and_names_the_way_back() -> None:
    turns = _turns(80)
    bounded = _bound_persisted_turns(turns, 20_000)

    assert len(bounded) < len(turns)
    notice = str(bounded[0].get("content") or "")
    assert "Earlier history trimmed" in notice
    assert "run_history_search" in notice
    assert "netsec://tool-result-envelope/" in notice
    assert "message(s) dropped" in notice
    # The most recent turn is the one that must never be dropped.
    assert bounded[-1] == turns[-1]


def test_a_transcript_that_fits_is_returned_untouched() -> None:
    turns = _turns(2, chars=200)
    assert _bound_persisted_turns(turns, 20_000) == turns


def test_a_tight_ceiling_still_keeps_the_last_turns_and_says_so() -> None:
    """The old shape returned an empty transcript here, which restarts the run."""

    turns = _turns(40)
    bounded = _bound_persisted_turns(turns, 200)

    assert bounded, "a trimmed transcript must never come back empty"
    assert "Earlier history trimmed" in str(bounded[0].get("content") or "")
    assert bounded[-1] == turns[-1]


def test_the_notice_appears_only_when_something_was_dropped() -> None:
    """Non-vacuity: the notice is the disclosure, so it must not be unconditional."""

    assert "trimmed" in str(_transcript_compaction_notice(4, 8)["content"])
    assert _bound_persisted_turns(_turns(1, chars=10), 20_000) == _turns(1, chars=10)
