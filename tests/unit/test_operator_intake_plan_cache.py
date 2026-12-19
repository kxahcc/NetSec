from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
for sub in (
    "packages/contracts",
    "services/control_plane",
    "services/web_intel",
    "services/control_plane",
):
    sys.path.insert(0, str(ROOT / sub))

from netsec_control_plane.app import operator_intake_cache_input  # noqa: E402
from netsec_control_plane.operator_intake import (  # noqa: E402
    OperatorIntakeCommitRequest,
    OperatorIntakeRequest,
)


def test_live_stream_id_is_not_part_of_the_plan_cache_identity() -> None:
    planned = OperatorIntakeRequest(
        message="assess http://127.0.0.1:9100/",
        stream_id="stream-plan-1",
    )
    committed = OperatorIntakeCommitRequest(
        message="assess http://127.0.0.1:9100/",
        plan_id="intake_plan_test",
        stream_id="stream-plan-2",
    )

    assert operator_intake_cache_input(
        planned
    ) == operator_intake_cache_input(committed, confirmation=True)
