"""Stage-1 validation hints describe the gap, not a class-to-tool recipe."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from netsec_control_plane.app_helpers import _validation_plan_for_finding  # noqa: E402


def _finding(class_token: str) -> SimpleNamespace:
    return SimpleNamespace(
        channel_type=class_token,
        category=class_token,
        url="http://example.test/item?id=1",
        param="id",
        method="GET",
    )


def test_stage_one_never_selects_a_tool_from_the_class() -> None:
    for class_token in (
        "sqli",
        "xss",
        "command_injection",
        "prototype_pollution",
        "target_specific_logic_flaw",
    ):
        plan = _validation_plan_for_finding(_finding(class_token)) or {}
        assert plan == {
            "channel_type": class_token,
            "phase": "capability_directed_validation",
            "selection_policy": (
                "derive_mechanism_and_effect_from_observation_then_choose_from_live_tool_catalog"
            ),
        }
        assert "tool" not in plan
        assert "command" not in plan
        assert "gate" not in plan


def test_a_named_novel_class_gets_the_same_contract_as_a_known_class() -> None:
    known = _validation_plan_for_finding(_finding("sqli"))
    novel = _validation_plan_for_finding(_finding("target_specific_logic_flaw"))

    assert known is not None and novel is not None
    assert known.keys() == novel.keys()
    assert known["selection_policy"] == novel["selection_policy"]
