from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.proof_lanes import proof_contract_for_channel  # noqa: E402


def test_declared_auth_class_reaches_the_auth_proof_lane() -> None:
    lane = proof_contract_for_channel(
        {
            "channel_id": "candidate:auth",
            "category": "weak_session",
            "requires_l4": True,
        }
    )

    assert lane.lane_id
    assert lane.requires_l4 is True
