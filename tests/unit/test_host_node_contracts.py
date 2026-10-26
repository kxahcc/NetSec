from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.runner_helpers import (  # noqa: E402
    _node_output_contract_node_variant,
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
