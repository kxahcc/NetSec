from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_legacy_v2_runtime.host_target_loop import HostTargetLoopState  # noqa: E402
from netsec_control_plane import app_helpers  # noqa: E402


def test_next_action_is_the_target_loop_decision_not_a_stage_sentence() -> None:
    assert not hasattr(app_helpers, "_host_stage_next_action")
    assert HostTargetLoopState.model_fields["loop_condition"]
