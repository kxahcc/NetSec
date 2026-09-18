"""Which instrument could decide a class is the Agent's *input*, and it must be runnable.

Two properties, both measured against what the platform ships:

* every candidate id the channel work order hands the model is a registered tool (a candidate
  the deployment cannot run is a promise the payload cannot keep);
* the tool the published suggestion names for a class is inside that class's candidate set --
  one vocabulary, so the model's input and the published suggestion cannot drift apart.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from agent.core.tool_registry import ToolRegistry  # noqa: E402
from netsec_control_plane.app_helpers import (  # noqa: E402
    _CLASS_VALIDATION_CANDIDATES,
    _validation_candidates_for_class,
    _validation_plan_for_finding,
)

_REGISTERED = {
    tool.id for tool in ToolRegistry.from_file(str(ROOT / "configs" / "tool-registry.yaml")).list(include_hidden=True)
}


def test_every_candidate_is_a_registered_tool() -> None:
    unknown = sorted(
        {
            tool_id
            for candidates in _CLASS_VALIDATION_CANDIDATES.values()
            for tool_id in candidates
            if tool_id not in _REGISTERED
        }
    )

    assert unknown == [], f"candidates the deployment cannot run: {unknown}"


def test_the_candidates_carry_a_reason_in_words() -> None:
    for class_token in ("sqli", "xss", "open_redirect", "info_disclosure"):
        candidates = _validation_candidates_for_class(class_token)
        assert candidates, class_token
        for candidate in candidates:
            assert candidate["tool_id"]
            assert len(candidate["why"].split()) >= 4, candidate


def test_the_published_suggestion_names_one_of_its_own_candidates() -> None:
    for class_token, candidates in _CLASS_VALIDATION_CANDIDATES.items():
        finding = SimpleNamespace(
            channel_type=class_token,
            category=class_token,
            url="http://example.test/item?id=1",
            param="id",
            method="GET",
        )
        plan = _validation_plan_for_finding(finding)
        if not plan:
            continue
        named = str(plan.get("tool") or "").split("/")[0].strip()
        if not named or named == "manual":
            continue
        assert named in candidates, (
            f"{class_token}: the published suggestion names {named!r}, "
            f"which is not among its candidates {candidates}"
        )
