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


def _finding(class_token: str) -> SimpleNamespace:
    """A candidate finding of one class, shaped the way the plan reads it."""

    return SimpleNamespace(
        channel_type=class_token,
        category=class_token,
        url="http://example.test/item?id=1",
        param="id",
        method="GET",
    )


def test_the_published_suggestion_names_one_of_its_own_candidates() -> None:
    for class_token, candidates in _CLASS_VALIDATION_CANDIDATES.items():
        plan = _validation_plan_for_finding(_finding(class_token))
        if not plan:
            continue
        named = str(plan.get("tool") or "").split("/")[0].strip()
        if not named or named == "manual":
            continue
        assert named in candidates, (
            f"{class_token}: the published suggestion names {named!r}, "
            f"which is not among its candidates {candidates}"
        )


def test_the_published_suggestion_carries_no_platform_prose() -> None:
    """The plan publishes facts (tool, command template, gate); the words belong to the console.

    The backend used to ship a Chinese sentence per class as the plan's `notes`, and the
    console printed it whenever a code had no copy yet -- so an English screen could carry the
    platform's own note (C.62d).  The sentences are gone; this keeps them gone.
    """

    for class_token in _CLASS_VALIDATION_CANDIDATES:
        plan = _validation_plan_for_finding(_finding(class_token)) or {}
        assert "notes" not in plan, class_token
        for value in plan.values():
            text = str(value)
            assert not any("\u4e00" <= char <= "\u9fff" for char in text), (class_token, text)


def test_a_suggested_plan_never_invents_a_gate() -> None:
    """A candidate path must not claim a gate the run is not under.

    The template used to carry ``"gate": "manual_review"`` for every class, so an operator
    reading a project in 完全放开模式 saw 「人工审核模式」 on every candidate path -- a platform
    constant standing where the run's own mode (and the model's plan, when it made one) belongs.
    The gate column is now empty unless the mapping agent recorded one for that unit.
    """

    for class_token in _CLASS_VALIDATION_CANDIDATES:
        plan = _validation_plan_for_finding(_finding(class_token)) or {}
        assert not str(plan.get("gate") or "").strip(), (
            f"{class_token}: the platform invented a gate {plan.get('gate')!r}"
        )
