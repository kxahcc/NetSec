"""The supervisor is asked to order work, not to re-confirm an unchanged question.

Measured on ``eng_8de26749375f4715b088``: after the mission handed its target to the
disposal lane, the graph kept advancing for 55 more minutes and asked
``obligation_selector`` **95** more times while the same nine obligations sat open in
the running Host lane.  Asking the same question again is not a second opinion, and it
is not the model deciding anything -- it is the platform spending a model call to
re-hear the answer it already recorded.

The batch now carries the open set it was chosen over.  When the next decision sees the
same open set, the recorded batch stands and the hook is not called; the result says
``reused`` with a named reason, so "the model just chose" and "the earlier choice still
holds" stay different readings.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))
sys.path.insert(0, str(REPO_ROOT / "packages" / "contracts"))

from netsec_control_plane.obligation_runtime import (  # noqa: E402
    REUSE_NO_NEW_OBLIGATION,
    decide_patch,
)
from netsec_control_plane.obligations import (  # noqa: E402
    ObligationKey,
    ObligationLedger,
    STATUS_REFUTED,
)


def _key(name: str) -> ObligationKey:
    return ObligationKey.build(
        domain="web",
        unit_kind="input",
        endpoint="http://dvwa.local/vulnerabilities/sqli/",
        name=name,
        claim_class="sqli",
    )


def _ledger(names: tuple[str, ...]) -> ObligationLedger:
    return ObligationLedger.from_items(
        [{"key": _key(name), "origin": "enumeration"} for name in names]
    )


class _Chooser:
    def __init__(self) -> None:
        self.calls: list[tuple[str, ...]] = []

    def __call__(self, offered):  # noqa: ANN001, ANN204
        ids = [str(record["obligation_id"]) for record in offered]
        self.calls.append(tuple(ids))
        return {"obligation_ids": ids[:1], "reason": "the first one is the shortest path"}


def test_an_unchanged_open_set_reuses_the_recorded_batch_without_asking() -> None:
    chooser = _Chooser()
    ledger = _ledger(("id", "submit"))

    first = decide_patch(ledger, model_hook=chooser)
    batch = first["metadata"]["obligation_batch"]
    assert len(chooser.calls) == 1
    assert batch["decided_by"] == "model"
    assert batch["reused"] is False
    assert batch["open_ids"] == [record for record in batch["open_ids"] if record]

    second = decide_patch(ledger, model_hook=chooser, previous_batch=batch)
    again = second["metadata"]["obligation_batch"]
    assert len(chooser.calls) == 1, "the supervisor was asked the same question again"
    assert again["selected"] == batch["selected"]
    assert again["reused"] is True
    assert again["reuse_reason"] == REUSE_NO_NEW_OBLIGATION
    # The model's own reason is what stands; the reuse does not invent a new one.
    assert again["selection_reason"] == batch["selection_reason"]


def test_a_new_obligation_asks_again() -> None:
    chooser = _Chooser()
    first = decide_patch(_ledger(("id",)), model_hook=chooser)
    batch = first["metadata"]["obligation_batch"]

    decide_patch(_ledger(("id", "submit")), model_hook=chooser, previous_batch=batch)
    assert len(chooser.calls) == 2, "a new obligation did not reach the supervisor"


def test_a_settled_selection_asks_again() -> None:
    chooser = _Chooser()
    first = decide_patch(_ledger(("id", "submit")), model_hook=chooser)
    batch = first["metadata"]["obligation_batch"]
    settled = batch["selected"][0]

    ledger = _ledger(("id", "submit"))
    record = ledger.records[settled]
    ledger.records[settled] = record.__class__(
        **{**record.__dict__, "status": STATUS_REFUTED, "reason": "counterexample recorded"}
    )
    decide_patch(ledger, model_hook=chooser, previous_batch=batch)
    assert len(chooser.calls) == 2, (
        "the recorded batch was reused even though the work it named is gone"
    )
