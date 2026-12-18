from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "runtime_v3_fast_gate.py"


def _module():
    spec = importlib.util.spec_from_file_location("runtime_v3_fast_gate", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_v3_contract_change_selects_fast_contract_suite() -> None:
    tests = _module().select_tests(
        ["packages/contracts/netsec_runtime_v3_contracts/models.py"]
    )

    assert "tests/unit/test_runtime_v3_contracts.py" in tests
    assert "tests/unit/test_runtime_v3_kernel.py" in tests
    assert "tests/unit/test_runtime_v3_plan_contract.py" in tests
    assert "tests/unit/test_host_target_agent_loop.py" not in tests


def test_framework_package_boundary_selects_v3_portability_suite() -> None:
    tests = _module().select_tests(
        ["services/agent-framework/netsec_agent_framework/__init__.py"]
    )

    assert "tests/unit/test_runtime_v3_portability.py" in tests
    assert "tests/unit/test_runtime_v3_requirement_ledger.py" in tests


def test_runtime_v3_execution_selects_api_and_default_entry_checks() -> None:
    tests = _module().select_tests(
        ["services/api/netsec_control_plane/runtime_v3_execution.py"]
    )

    assert "tests/unit/test_runtime_v3_execution.py" in tests
    assert "tests/unit/test_runtime_v3_portability.py" in tests


def test_analytics_and_assets_workspaces_select_frontend_contract() -> None:
    tests = _module().select_tests([
        "apps/web/src/features/analytics/RuntimeV3AnalyticsPage.tsx",
        "apps/web/src/features/assets/AssetsPage.tsx",
    ])

    assert "tests/unit/test_runtime_v3_frontend_contract.py" in tests


def test_shared_test_harness_change_selects_legacy_removal_contract() -> None:
    tests = _module().select_tests(["tests/conftest.py"])

    assert "tests/unit/test_runtime_v3_legacy_removal.py" in tests
    assert "tests/conftest.py" not in tests


def test_docs_change_does_not_trigger_runtime_suite() -> None:
    tests = _module().select_tests(["docs/runtime-v3-contracts/02-action-observation-errors.md"])

    assert "tests/unit/test_docs_layout.py" in tests
    assert "tests/unit/test_host_target_agent_loop.py" not in tests


def test_acceptance_entrypoint_change_selects_gate_and_entrypoint_tests() -> None:
    tests = _module().select_tests(
        ["scripts/runtime_v3_acceptance_report.py"]
    )

    assert "tests/unit/test_runtime_v3_acceptance_report.py" in tests
    assert "tests/guard/test_runtime_v3_acceptance_entrypoints.py" in tests


def test_unknown_core_change_fails_closed() -> None:
    with pytest.raises(ValueError, match="unmapped Python changes"):
        _module().select_tests(["services/api/netsec_control_plane/new_runtime.py"])

