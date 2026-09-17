"""A retry that repeats the same question gets the same answer.

The experiment loop's first live attempt came back with no target at all
(``plan_has_no_target``). Handing that back is the cheapest repair there is -- but only
if the model is actually told what was wrong, so the prompt has to carry the previous
answer and the reason the platform could not use it.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.app_helpers import obligation_experiment_prompt  # noqa: E402


def test_the_first_prompt_asks_for_an_experiment() -> None:
    prompt = obligation_experiment_prompt(unit="http://h/item", claim_class="sqli")

    assert "http://h/item" in prompt and "sqli" in prompt
    assert "previous_answer" not in prompt


def test_the_repair_prompt_carries_the_mistake_and_the_reason() -> None:
    prompt = obligation_experiment_prompt(
        unit="http://h/item",
        claim_class="sqli",
        previous_answer={"method": "GET", "note": "no target"},
        validation_error="plan_has_no_target",
    )

    assert "plan_has_no_target" in prompt
    assert "no target" in prompt
    assert "previous_answer" in prompt
    assert "same origin" in prompt or "own origin" in prompt
