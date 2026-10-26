from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.runner_helpers import (  # noqa: E402
    _FinalResponseState,
    _node_output_contract_node_variant,
    _normalize_node_contract,
)


def test_l2_requires_authenticated_category_coverage() -> None:
    contract = _node_output_contract_node_variant(
        {},
        "l2_hypothesis_generation",
        {"context_refs": {}},
        {},
    )

    assert "authenticated_surface_requirement" in contract
    assert "category_coverage_requirement" in contract
    assert "command injection" in str(contract["category_coverage_requirement"]).lower()


def test_command_primitive_contract_requires_bounded_execution() -> None:
    contract = _node_output_contract_node_variant(
        {},
        "command_primitive_verification",
        {"context_refs": {}},
        {},
    )

    assert "node_scope" in contract
    scope = str(contract["node_scope"]).lower()
    assert "execute the bounded proof" in scope
    assert "authenticated" in scope
    assert "command readback" in scope


def test_l2_hypothesis_requires_matching_work_order() -> None:
    state = _FinalResponseState(
        status="completed",
        summary="",
        next_action="",
        blocker="",
        failure_attribution={},
        repair_actions=[],
        metadata={},
        evidence_judgements=(),
    )
    parsed = {
        "hypotheses": [
            {"id": "hypothesis:xss", "title": "Reflected XSS", "rationale": "input is echoed"},
            {"id": "hypothesis:sqli", "title": "SQL injection", "rationale": "query parameter"},
        ],
        "work_orders": [
            {"id": "wo:sqli", "objective": "Run a bounded SQLi differential"}
        ],
    }

    _normalize_node_contract(
        state,
        node_id="l2_hypothesis_generation",
        parsed=parsed,
        envelope={"context_refs": {}},
        task={},
        structured_refs={
            "hypothesis_refs": ("hypothesis:xss", "hypothesis:sqli"),
            "work_order_refs": ("wo:sqli",),
        },
        evidence_ref_ids=("ev-1",),
    )

    assert state.status == "deferred"
    assert state.blocker == "l2_category_work_order_missing:xss"
    assert "emit_work_order_for_every_hypothesis_class" in state.repair_actions
