from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tests" / "gates" / "runtime_v3_fast_gate.py"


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


def test_runtime_package_boundary_selects_v3_portability_suite() -> None:
    tests = _module().select_tests(
        ["agent/kernel/__init__.py"]
    )

    assert "tests/unit/test_runtime_v3_portability.py" in tests
    assert "tests/unit/test_runtime_v3_requirement_ledger.py" in tests


def test_runtime_v3_execution_selects_api_and_default_entry_checks() -> None:
    tests = _module().select_tests(
        ["services/control_plane/netsec_control_plane/runtime_v3_execution.py"]
    )

    assert "tests/unit/test_runtime_v3_execution.py" in tests
    assert "tests/unit/test_runtime_v3_portability.py" in tests


def test_core_change_selects_complete_r1_golden_and_fault_suite() -> None:
    tests = set(
        _module().select_tests(
            ["agent/kernel/kernel.py"]
        )
    )
    assert {
        "tests/unit/test_runtime_v3_agent_concurrency.py",
        "tests/unit/test_runtime_v3_context_compaction.py",
        "tests/unit/test_runtime_v3_memory_isolation.py",
        "tests/unit/test_runtime_v3_competition_h51.py",
        "tests/unit/test_runtime_v3_live_sustained_h52.py",
        "tests/unit/test_runtime_v3_harness_metrics_h61.py",
        "tests/unit/test_runtime_v3_harness_recovery_h61.py",
        "tests/unit/test_runtime_v3_r1_gate.py",
        "tests/unit/test_runtime_v3_sustained_operation.py",
    }.issubset(tests)


def test_r1_gate_change_selects_its_manifest_and_fast_gate_contracts() -> None:
    tests = set(
        _module().select_tests(
            ["tests/gates/runtime_v3_r1_gate.py", "tests/fixtures/runtime-v3/r1-gate.json"]
        )
    )
    assert "tests/unit/test_runtime_v3_r1_gate.py" in tests
    assert "tests/unit/test_runtime_v3_fast_gate.py" in tests


def test_analytics_and_assets_workspaces_select_frontend_contract() -> None:
    tests = _module().select_tests([
        "apps/web/src/features/analytics/RuntimeV3AnalyticsPage.tsx",
        "apps/web/src/features/assets/AssetsPage.tsx",
    ])

    assert "tests/unit/test_runtime_v3_frontend_contract.py" in tests


def test_capability_change_selects_v46_wave_a_regressions() -> None:
    tests = set(_module().select_tests(["agent/tools/domain_packs.py"]))

    assert {
        "tests/unit/test_runtime_v3_v46_recon_osint.py",
        "tests/unit/test_runtime_v3_v46_api_crypto.py",
        "tests/unit/test_runtime_v3_v46_host_ad_adapters.py",
    }.issubset(tests)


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
        ["tests/tools/runtime_v3_acceptance_report.py"]
    )

    assert "tests/unit/test_runtime_v3_acceptance_report.py" in tests
    assert "tests/guard/test_runtime_v3_acceptance_entrypoints.py" in tests


def test_unknown_core_change_fails_closed() -> None:
    with pytest.raises(ValueError, match="unmapped Python changes"):
        _module().select_tests(["services/control_plane/netsec_control_plane/new_runtime.py"])


def test_fast_gate_uses_an_isolated_existing_basetemp(tmp_path: Path) -> None:
    command = _module()._pytest_command(
        ["tests/unit/test_runtime_v3_fast_gate.py"], tmp_path
    )
    assert command[-1] == f"--basetemp={tmp_path}"
    assert tmp_path.is_dir()


def test_g53b_pressure_assets_select_g53b_pressure_and_gate_tests() -> None:
    tests = set(
        _module().select_tests(
            [
                "tests/unit/g53b_pressure_support.py",
                "tests/fixtures/runtime-v3/g53b-pressure-baseline.json",
            ]
        )
    )
    assert {
        "tests/unit/test_runtime_v3_g53b_sustained_pressure.py",
        "tests/unit/test_runtime_v3_g53b_pressure.py",
        "tests/unit/test_runtime_v3_g53b_gate.py",
    }.issubset(tests)
