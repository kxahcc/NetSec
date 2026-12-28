from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "gates"))

import holdout_gate  # noqa: E402


def test_holdout_gate_covers_generic_effect_and_anti_overfit_guards() -> None:
    tests = set(holdout_gate.TESTS)

    assert all((ROOT / path).is_file() for path in tests)
    assert "tests/unit/test_runtime_v3_evidence_ledger.py" in tests
    assert "tests/unit/test_runtime_v3_vertical_slice.py" in tests
    assert "tests/unit/test_runtime_v3_metrics_gate.py" in tests
    assert "tests/unit/test_release_regression_gate.py" in tests
    assert "tests/unit/test_runtime_v3_architecture_contract.py" in tests
    assert "tests/unit/test_runtime_v3_capability_packs.py" in tests
    assert "tests/unit/test_runtime_v3_domain_packs.py" in tests
    assert "tests/unit/test_runtime_v3_kernel.py" in tests
    assert "tests/unit/test_runtime_v3_real_domain_holdout.py" in tests
    assert "tests/guard/test_runtime_v3_has_no_legacy_model_dsl.py" in tests
    assert not any("host_target_agent_loop" in path for path in tests)
    assert "tests/guard/test_expected_findings_are_evaluation_only.py" in tests
    assert "tests/guard/test_the_platform_does_not_write_report_content.py" in tests
    assert "tests/guard/test_agent_surface_is_not_a_workflow.py" in tests
    assert "tests/guard/test_execution_authority.py" in tests


def test_holdout_gate_rejects_dirty_source_even_when_tests_pass(monkeypatch) -> None:
    monkeypatch.setattr(holdout_gate, "_source_identity", lambda: ("a" * 40, True))
    monkeypatch.setattr(
        holdout_gate.subprocess,
        "run",
        lambda *_args, **_kwargs: SimpleNamespace(
            returncode=0,
            stdout=f"{holdout_gate.minimum_passed()} passed",
            stderr="",
        ),
    )

    report = holdout_gate.evaluate_holdout_gate()

    assert report["returncode"] == 0
    assert report["dirty"] is True
    assert report["passed"] is False


def test_holdout_gate_rejects_passed_count_below_ratchet(monkeypatch) -> None:
    monkeypatch.setattr(holdout_gate, "_source_identity", lambda: ("a" * 40, False))
    monkeypatch.setattr(
        holdout_gate.subprocess,
        "run",
        lambda *_args, **_kwargs: SimpleNamespace(
            returncode=0,
            stdout=f"{holdout_gate.minimum_passed() - 1} passed",
            stderr="",
        ),
    )

    report = holdout_gate.evaluate_holdout_gate()

    assert report["returncode"] == 0
    assert report["passed"] is False
    assert report["passed_count"] == holdout_gate.minimum_passed() - 1
