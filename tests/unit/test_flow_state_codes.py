"""The flow projection publishes codes, not sentences (ledger C.53c).

`web_surface_assessment_pending` used to be an English sentence inside `flow_state.blockers`,
which the console printed verbatim on a Chinese screen.  The console owns the words; the
projection owns the fact.
"""

from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane import InMemoryControlPlaneStore, create_app  # noqa: E402


def _code_like(value: str) -> bool:
    return bool(value) and " " not in value and value == value.strip()


def test_blockers_and_recommendations_are_codes() -> None:
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    engagement_id = "eng-flow-codes"
    assert (
        client.post(
            "/engagements",
            json={"engagement_id": engagement_id, "root_urls": ["http://192.168.78.1:9100/"]},
        ).status_code
        == 200
    )
    flow = client.get(f"/engagements/{engagement_id}/flow-state").json()
    assert flow["blockers"], "an approved but unmeasured asset should report a blocker"
    for blocker in flow["blockers"]:
        assert _code_like(blocker), f"blocker is a sentence, not a code: {blocker!r}"
    assert "web_surface_assessment_pending" in flow["blockers"]
    for action in flow["recommended_actions"]:
        assert _code_like(action), f"recommended action is a sentence, not a code: {action!r}"
    # The count the console needs for the sentence is in the same projection.
    assert "approved_unassessed_asset_count" in flow["metrics"]
