"""The mode decides who approves; the RoE decides what is out of scope.

Each role's safety policy carries an *envelope*: the tool groups a proposal may name before
the platform answers "outside the current allowed tool groups" (a ``repair_plan`` drift, so
the model is told its own advertised tool is out of bounds).  Two things were wrong with it
on 2026-09-21, both measured, both the same class of defect -- the platform inventing a
restriction the operator never asked for:

* ``open_mode`` (the widest mode by definition) allowed **12** groups while ``manual_review``
  allowed **11** -- and the stricter mode additionally held ``credential_attack`` and
  ``impact_test``.  So ``hydra_wordlist_brute`` (group ``credential_attack``) was reported as
  outside the envelope in the *open* mode, while it was inside it in manual review.
* ``manual_review`` did not allow ``credential_planning``/``test_identity``, which
  ``safe_mode`` -- the stricter mode -- did, so ``manual >= safe`` was false in that
  direction too.

The envelope is now the registry's own group set minus the groups the operator's
``ScopePolicySnapshot`` calls out of bounds, and an empty allow list means exactly that (the
one reader, ``tool_capabilities._allowed_by_groups``, treats it as "no allow filter").  The
guards below keep it that way: no hand-written group list may narrow a mode, the modes stay
ordered, and the ordering rule has to notice an inversion when one is planted.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from netsec_control_plane import tool_capabilities as capabilities  # noqa: E402
from netsec_control_plane.app_helpers import _build_agent_safety_policy  # noqa: E402
from netsec_v2_contracts import RiskMode, ScopePolicySnapshot  # noqa: E402

TOOLS_PATH = ROOT / "configs" / "shared" / "tool-registry.yaml"

#: The only group a mode may block without the operator saying so: targeting outside the
#: engagement's allowed roots is the scope statement itself, i.e. the operator's own RoE.
SCOPE_GROUP = "off_scope_targeting"


def _scope(risk_mode: RiskMode) -> ScopePolicySnapshot:
    return ScopePolicySnapshot(
        snapshot_id="scope-guard-mode-envelope",
        engagement_id="eng-guard-mode-envelope",
        allowed_roots=("http://lab.test",),
        risk_mode=risk_mode,
    )


def _policy(risk_mode: RiskMode):
    return _build_agent_safety_policy(
        agent_role="host_pentest",
        flow_state=None,
        host_run=None,
        scope_snapshot=_scope(risk_mode),
    )


def _envelope(*, allowed: tuple[str, ...], blocked: tuple[str, ...], universe: set[str]) -> set[str]:
    """The groups a proposal may name, without calling the policy builder."""

    inside = set(universe) if not allowed else set(allowed) & set(universe)
    return inside - set(blocked)


def _catalogue_groups() -> set[str]:
    """Every group the model-facing registry can reach, read from the product."""

    registry = capabilities._load_registry(str(TOOLS_PATH), [])
    return {
        capabilities._tool_group_for_registry_tool(tool.id, str(tool.category or ""))
        for tool in registry.list(include_hidden=True)
        if getattr(tool, "visible_to_llm", False)
    }


def _envelope_of(risk_mode: RiskMode, universe: set[str]) -> set[str]:
    policy = _policy(risk_mode)
    return _envelope(
        allowed=tuple(policy.allowed_tool_groups),
        blocked=tuple(policy.blocked_tool_groups),
        universe=universe,
    )


def test_open_mode_names_no_group_restriction_of_its_own() -> None:
    policy = _policy(RiskMode.OPEN_MODE)
    assert policy.allowed_tool_groups == (), (
        "open mode wrote its own group list again; "
        f"it holds {sorted(policy.allowed_tool_groups)}. A hand-written list cannot stay a "
        "superset of the registry, which is how open mode ended up narrower than manual review."
    )
    assert set(policy.blocked_tool_groups) <= {SCOPE_GROUP}, (
        f"open mode blocks groups the RoE never named: {sorted(set(policy.blocked_tool_groups) - {SCOPE_GROUP})}"
    )


def test_manual_review_gates_approval_and_not_capability() -> None:
    policy = _policy(RiskMode.MANUAL_REVIEW)
    assert set(policy.blocked_tool_groups) <= {SCOPE_GROUP}, (
        f"manual review blocks groups outright instead of escalating them: "
        f"{sorted(set(policy.blocked_tool_groups) - {SCOPE_GROUP})}"
    )


def test_every_catalogue_group_is_inside_the_open_envelope() -> None:
    universe = _catalogue_groups()
    reachable = _envelope_of(RiskMode.OPEN_MODE, universe)
    assert universe - reachable == set(), (
        f"groups the catalogue advertises but open mode refuses: {sorted(universe - reachable)}"
    )


def test_mode_envelopes_are_ordered() -> None:
    universe = _catalogue_groups()
    open_envelope = _envelope_of(RiskMode.OPEN_MODE, universe)
    manual_envelope = _envelope_of(RiskMode.MANUAL_REVIEW, universe)
    safe_envelope = _envelope_of(RiskMode.SAFE_MODE, universe)
    assert manual_envelope <= open_envelope, (
        f"manual review reaches groups open mode cannot: {sorted(manual_envelope - open_envelope)}"
    )
    assert safe_envelope <= manual_envelope, (
        f"safe mode reaches groups manual review cannot: {sorted(safe_envelope - manual_envelope)}"
    )


def test_the_ordering_rule_notices_an_inverted_envelope() -> None:
    """Non-vacuity: the rule has to fail on the shape that was measured on 2026-09-21."""

    universe = {"credential_attack", "impact_test", "safe_validation"}
    narrowed = _envelope(allowed=("safe_validation",), blocked=(), universe=universe)
    widened = _envelope(
        allowed=("safe_validation", "impact_test", "credential_attack"), blocked=(), universe=universe
    )
    assert not (widened <= narrowed), "a narrower allow list must never cover a wider one"
    assert widened - narrowed == {"credential_attack", "impact_test"}

    unrestricted = _envelope(allowed=(), blocked=(SCOPE_GROUP,), universe=universe | {SCOPE_GROUP})
    assert unrestricted == universe
    assert _envelope(allowed=(), blocked=(SCOPE_GROUP,), universe=universe | {SCOPE_GROUP}) - {SCOPE_GROUP} == universe
