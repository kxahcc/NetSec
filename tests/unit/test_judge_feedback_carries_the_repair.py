from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from netsec_control_plane import app_helpers  # noqa: E402


def test_retired_stage_judge_feedback_is_not_a_second_control_path() -> None:
    assert not hasattr(app_helpers, "_host_stage_evidence_judge_feedback")
    assert app_helpers._judge_missing_reasons(
        "an authenticated session is needed here"
    ) == ()
