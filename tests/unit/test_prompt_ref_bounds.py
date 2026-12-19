"""The per-claim volatile block is the cache ceiling; ref lists are bounded.

Measured on eng_accept_20260915_dvwa_full_r10: the volatile tail ran
17k-57k characters against a 9.4k stable prefix, so the run parked at ~86%
prefix-cache credit no matter how well the transcript appended.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_legacy_v2_runtime.runner_helpers import (  # noqa: E402
    _PROMPT_REF_LIST_LIMIT,
    _bound_prompt_lists,
    _bound_prompt_list_value,
    _compact_context_refs_for_prompt,
)


def test_long_reference_lists_are_capped_with_a_count() -> None:
    payload = {
        "checkpoint_refs": [f"checkpoint-{index:04d}" for index in range(150)],
        "evidence_refs": ["ev-1", "ev-2"],
    }
    bounded = _bound_prompt_lists(payload)
    assert len(bounded["checkpoint_refs"]) == _PROMPT_REF_LIST_LIMIT
    assert bounded["checkpoint_refs_count"] == 150
    assert bounded["evidence_refs"] == ["ev-1", "ev-2"]
    assert "evidence_refs_count" not in bounded
    assert "resource_read" in bounded["_ref_list_policy"]


def test_long_strings_and_plain_lists_are_bounded() -> None:
    big = "x" * 5000
    bounded = _bound_prompt_lists({"note": big})
    assert len(bounded["note"]) < len(big)
    assert bounded["note"].endswith("...[truncated]")

    plan = _bound_prompt_list_value([f"hint-{index}" for index in range(70)])
    assert isinstance(plan, dict)
    assert plan["count"] == 70
    assert len(plan["items"]) == _PROMPT_REF_LIST_LIMIT

    assert _bound_prompt_list_value(["a", "b"]) == ["a", "b"]


def test_skill_context_keeps_names_but_not_the_catalog() -> None:
    compact = _compact_context_refs_for_prompt(
        {
            "skill_context": {
                "available_catalog": [{"name": f"skill-{index}"} for index in range(200)],
                "recommended": [{"name": "wstg-injection"}],
            },
            "channel_refs": [f"channel-{index}" for index in range(40)],
        }
    )
    assert compact["skill_context"]["available_count"] == 200
    assert compact["skill_context"]["recommended"] == ["wstg-injection"]
    assert len(compact["channel_refs"]) == _PROMPT_REF_LIST_LIMIT
    assert compact["channel_refs_count"] == 40
