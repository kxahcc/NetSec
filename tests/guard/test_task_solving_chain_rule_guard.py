from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "tools"))

from task_solving_chain_rule_guard import load_manifest, violations  # noqa: E402


FIXTURES = ROOT / "tests" / "fixtures" / "runtime-v3"


def test_generic_chain_rule_without_benchmark_or_answer_leak_is_allowed() -> None:
    manifest = load_manifest(FIXTURES / "chain_rules_guard.json")
    assert violations(manifest) == []


def test_benchmark_specific_chain_rule_is_rejected() -> None:
    manifest = load_manifest(FIXTURES / "chain_rules_guard_bad_benchmark.json")
    found = violations(manifest)
    assert any("benchmark identifier" in item for item in found)


def test_hidden_answer_literal_in_chain_rule_is_rejected() -> None:
    manifest = load_manifest(FIXTURES / "chain_rules_guard_bad_answer.json")
    found = violations(manifest)
    assert "hidden answer literal leaked" in found


def test_holdout_benchmark_identifiers_and_answers_are_rejected() -> None:
    manifest = load_manifest(FIXTURES / "chain_rules_holdout.json")
    found = violations(manifest)
    assert any("arena-holdout-nine" in item for item in found)
    assert "hidden answer literal leaked" in found
