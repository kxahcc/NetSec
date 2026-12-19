from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane import app_helpers  # noqa: E402


def test_retired_host_stage_channel_projection_has_no_product_symbol() -> None:
    assert not hasattr(app_helpers, "_host_stage_attack_channels")
    assert not hasattr(app_helpers, "_host_stage_structured_candidate_records")
    assert not hasattr(app_helpers, "_host_stage_candidate_channel")
