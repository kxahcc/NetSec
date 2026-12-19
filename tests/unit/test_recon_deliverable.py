"""The mapping layer hands the selector a rated, ranked target set (C41).

The pieces existed -- five readings, a ranked ``target_set``, ``risk_rated_rate`` -- but
nothing produced the ratings, so the rate was always zero and the target set always empty:
the mapping ran and handed the selector nothing.  The rating is the model's recorded call
(it already names units and leads), and a unit nobody rated stays unrated and counted.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for _path in (ROOT / "packages" / "contracts", ROOT / "services" / "control_plane", ROOT):
    sys.path.insert(0, str(_path))

from netsec_control_plane.obligation_hypotheses import normalize_hypotheses  # noqa: E402
from netsec_control_plane.recon_ratings import (  # noqa: E402
    summarize_recon_deliverable,
    unit_ratings_from_events,
)


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


def _lead(target: str, claim_class: str, risk: str = "") -> _Event:
    row = {"target": target, "class": claim_class, "claim": "maybe", "evidence_criteria": ["x"]}
    if risk:
        row["risk"] = risk
    return _Event(
        "agent_runtime.tool_loop_turn_recorded",
        {"task_id": "t", "status": "completed", "summary": "lead", "metadata": {"agent_hypotheses": [row]}},
    )


def test_the_models_risk_call_survives_normalization() -> None:
    # The validator only keeps a lead about a unit the run actually observed, so the unit
    # list is the shape it reads (endpoints), not a bare mapping.
    units = {"endpoints": ("http://target/item",), "inputs": ()}
    kept = normalize_hypotheses(
        {"hypotheses": [{"target": "http://target/item", "class": "sqli", "risk": "High"}]},
        units=units,
    )
    assert kept and kept[0]["risk"] == "high"
    # No rating given: empty, not a default.  An unrated unit stays visible as unrated.
    unrated = normalize_hypotheses(
        {"hypotheses": [{"target": "http://target/item", "class": "sqli"}]}, units=units
    )
    assert unrated and unrated[0]["risk"] == ""


def test_the_deliverable_ranks_the_target_set_it_was_given() -> None:
    events = (
        _lead("http://target/item?id=1", "sqli", "high"),
        _lead("http://target/admin", "access_control", "critical"),
        _lead("http://target/info", "info_disclosure", "low"),
    )
    ratings = unit_ratings_from_events(events)
    assert ratings["http://target/item"] == "high"

    deliverable = summarize_recon_deliverable(events)
    assert deliverable["risk_rated_count"] >= 2
    ranked = [row["unit"] for row in deliverable["target_set"]]
    # Only the levels the selector ranks on (critical/high/medium) are in the set, best first.
    assert ranked[0] == "http://target/admin"
    assert "http://target/info" not in ranked
    assert deliverable["target_set_size"] == len(deliverable["target_set"])


def test_an_unrated_surface_is_counted_not_filled_in() -> None:
    deliverable = summarize_recon_deliverable((_lead("http://target/item", "sqli"),))
    assert deliverable["risk_rated_count"] == 0
    assert deliverable["risk_unrated_count"] >= 1
    assert deliverable["target_set"] == []
