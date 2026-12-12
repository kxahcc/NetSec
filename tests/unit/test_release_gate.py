from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from release_gate import (  # noqa: E402
    BASELINE_SCHEMA,
    LEDGER_SCHEMA,
    _git_head,
    _load as load_release_json,
    evaluate_provenance,
    evaluate_holdout,
    evaluate_capability_floor,
    evaluate_closure_ledger,
    evaluate_requirement_ledger,
    evaluate_release_gate,
)
from runtime_ownership_audit import evaluate_runtime_ownership  # noqa: E402
from deterministic_contract_replay import replay as replay_deterministic_contracts  # noqa: E402
from holdout_gate import TESTS as REQUIRED_HOLDOUT_TESTS  # noqa: E402


def test_holdout_gate_requires_clean_passing_same_commit_report() -> None:
    commit = _git_head(ROOT)
    good = {
        "schema_version": "netsec.holdout_gate/1",
        "commit": commit,
        "dirty": False,
        "passed": True,
        "returncode": 0,
        "tests": list(REQUIRED_HOLDOUT_TESTS),
    }

    assert evaluate_holdout(good, expected_commit=commit)["passed"] is True
    assert evaluate_holdout(
        {**good, "dirty": True}, expected_commit=commit
    )["passed"] is False
    assert evaluate_holdout(
        {**good, "commit": "0" * 40}, expected_commit=commit
    )["passed"] is False
    assert evaluate_holdout(
        {**good, "returncode": 1}, expected_commit=commit
    )["passed"] is False
    assert evaluate_holdout(
        {**good, "tests": list(REQUIRED_HOLDOUT_TESTS[:-1])}, expected_commit=commit
    )["passed"] is False


def test_live_admission_depends_on_the_holdout_gate() -> None:
    ledger = _load("docs/gates/release-closure-ledger.json")
    baseline = _load("docs/gates/release-capability-baseline.json")
    commit = _git_head(ROOT)
    provenance = {
        "commit": commit,
        "dirty": False,
        "package_name": "candidate.zip",
        "package_sha256": "a" * 64,
    }
    report = evaluate_release_gate(
        ledger=ledger,
        requirements=_requirements(),
        baseline=baseline,
        candidate=None,
        maturity=None,
        runtime_ownership={"passed": True},
        root=ROOT,
        provenance=provenance,
        holdout=None,
        regression=_regression(),
        regression_baseline=_regression_baseline(),
        admit_live_run=True,
    )

    assert report["checks"]["holdout_gate"] is False
    assert report["live_run_authorized"] is False


def test_live_admission_depends_on_full_regression_and_replay_evidence() -> None:
    ledger = _load("docs/gates/release-closure-ledger.json")
    baseline = _load("docs/gates/release-capability-baseline.json")
    commit = _git_head(ROOT)
    provenance = {
        "commit": commit,
        "dirty": False,
        "package_name": "candidate.zip",
        "package_sha256": "a" * 64,
    }
    report = evaluate_release_gate(
        ledger=ledger,
        requirements=_requirements(),
        baseline=baseline,
        candidate=None,
        maturity=None,
        runtime_ownership={"passed": True},
        root=ROOT,
        provenance=provenance,
        holdout=_holdout(),
        regression=None,
        regression_baseline=_regression_baseline(),
        admit_live_run=True,
    )

    assert report["checks"]["full_regression_gate"] is False
    assert report["live_run_authorized"] is False


def _load(relative: str) -> dict:
    return json.loads((ROOT / relative).read_text(encoding="utf-8"))


def _requirements() -> dict:
    return _load("docs/runtime-v3-contracts/requirement-ledger.json")


def _entry(
    entry_id: str,
    status: str,
    *,
    replay_evidence: list[str] | None = None,
) -> dict:
    return {
        "id": entry_id,
        "title": entry_id,
        "category": "test",
        "invariant": "test invariant",
        "root_mechanism": "test mechanism",
        "evidence_runs": ["test-run"],
        "fix_commit": "abc123" if status != "open_design" else "",
        "fail_first_tests": [
            str(ROOT / "tests" / "unit" / "test_release_gate.py")
            + "::test_holdout_gate_requires_clean_passing_same_commit_report"
        ],
        "replay_evidence": replay_evidence or [],
        "capability_impact": "blocking",
        "status": status,
        "owner": "test",
        "notes": "test row",
    }


def _holdout() -> dict:
    return {
        "schema_version": "netsec.holdout_gate/1",
        "commit": _git_head(ROOT),
        "dirty": False,
        "passed": True,
        "returncode": 0,
        "tests": list(REQUIRED_HOLDOUT_TESTS),
    }


def _regression_baseline() -> dict:
    return {
        "schema_version": "netsec.release_regression_baseline/1",
        "policy": {
            "unit_min_passed": 4602,
            "guard_min_passed": 170,
            "replay_min_scenarios": 27,
        },
    }


def _regression() -> dict:
    commit = _git_head(ROOT)

    def suite(target: str, count: int) -> dict:
        return {
            "target": target,
            "returncode": 0,
            "passed": True,
            "passed_count": count,
        }

    return {
        "schema_version": "netsec.release_regression_gate/1",
        "commit": commit,
        "dirty": False,
        "passed": True,
        "suites": {
            "unit": suite("tests/unit", 4611),
            "guard": suite("tests/guard", 170),
        },
        "deterministic": {
            "returncode": 0,
            "report": {
                "schema_version": "netsec.deterministic_contract_replay/1",
                "commit": commit,
                "dirty": False,
                "passed": True,
                "scenario_count": 27,
            },
        },
        "frontend": {
            "typecheck": {"returncode": 0, "passed": True},
            "build": {"returncode": 0, "passed": True},
        },
    }


def _ledger(*entries: dict) -> dict:
    return {
        "schema_version": LEDGER_SCHEMA,
        "release_policy": {
            "blocking_statuses": [
                "open_design",
                "open_implementation",
                "fixed_awaiting_replay",
                "deferred_with_operator_reason",
            ],
            "nonblocking_statuses": ["empirical_pending"],
            "closed_statuses": ["closed_by_replay"],
            "live_run_requires_no_blocking_entries": True,
            "live_run_requires_capability_floor": False,
            "live_run_requires_replay_invariants": True,
            "live_run_requires_behavior_strict": False,
            "live_run_requires_passing_scorecard": False,
            "live_run_requires_exact_build_provenance": True,
            "post_run_requires_capability_floor": True,
            "post_run_requires_replay_invariants": True,
            "post_run_requires_behavior_strict": True,
            "post_run_requires_passing_scorecard": True,
            "live_run_requires_full_regression": True,
            "live_run_requires_anti_overfit_gate": True,
            "post_run_requires_full_regression": True,
            "post_run_requires_anti_overfit_gate": True,
        },
        "entries": list(entries),
    }


def _baseline() -> dict:
    return {
        "schema_version": BASELINE_SCHEMA,
        "policy": {
            "confirmed_findings_floor": 20,
            "core_recall_floor": 1.0,
            "extended_recall_floor": 0.8333,
            "evidence_bound_ratio_floor": 1.0,
            "duplicate_confirmed_count_ceiling": 0,
            "surface_observation_misclassified_ceiling": 0,
        },
        "comparisons": [
            {"run_id": "r124", "oracle": "docs/history/runs/r124-dvwa-oracle.json", "required": True}
        ],
        "floor_capabilities": {
            "core": [{"id": "sqli"}],
            "extended": [],
        },
    }


def _candidate(*, count: int = 20, core_hit: bool = True) -> dict:
    return {
        "unique_confirmed_count": count,
        "core_recall": 1.0 if core_hit else 0.0,
        "extended_recall": 0.8333,
        "evidence_bound_ratio": 1.0,
        "duplicate_confirmed_count": 0,
        "surface_observation_misclassified": 0,
        "core": [{"id": "sqli", "status": "hit" if core_hit else "missing"}],
        "extended": [],
    }


def test_current_ledger_closes_r169_deterministic_blockers_and_keeps_empirical_work() -> None:
    ledger = _load("docs/gates/release-closure-ledger.json")
    baseline = _load("docs/gates/release-capability-baseline.json")
    candidate = _load("docs/history/runs/r164-dvwa-oracle.json")

    ledger_audit = evaluate_closure_ledger(ledger, root=ROOT)
    capability = evaluate_capability_floor(baseline, candidate, root=ROOT)
    report = evaluate_release_gate(
        ledger=ledger,
        requirements=_requirements(),
        baseline=baseline,
        candidate=candidate,
        runtime_ownership={"passed": True},
        maturity={"passed": False},
        root=ROOT,
    )

    assert ledger_audit["passed"] is True
    assert ledger_audit["blocking_count"] == 0
    assert ledger_audit["status_counts"].get("open_implementation", 0) == 0
    assert ledger_audit["status_counts"]["empirical_pending"] >= 7
    assert capability["passed"] is False
    assert report["passed"] is True
    assert report["contracts_ready"] is True
    assert report["live_run_authorized"] is False


def test_requirement_ledger_rejects_non_product_phase8_blockers() -> None:
    requirements = _requirements()
    approval = next(
        row
        for row in requirements["requirements"]
        if row["requirement_id"] == "V3-PROD-APPROVAL"
    )
    approval["verification_scope"] = "kernel"

    report = evaluate_requirement_ledger(requirements, root=ROOT)

    assert report["passed"] is False
    assert (
        "phase8_blocker_requires_product_or_live:V3-PROD-APPROVAL"
        in report["errors"]
    )


def test_closure_ledger_rejects_phantom_fail_first_test_nodes() -> None:
    entry = _entry("phantom-test", "closed_by_replay")
    entry["fail_first_tests"] = [
        "tests/unit/test_release_gate.py::test_this_test_does_not_exist"
    ]

    report = evaluate_closure_ledger(_ledger(entry), root=ROOT)

    assert report["passed"] is False
    errors = report["invalid_entries"][0]["errors"]
    assert any(error.startswith("missing_fail_first_test:") for error in errors)


def test_package_sidecar_is_accepted_as_exact_clean_provenance() -> None:
    report = evaluate_provenance(
        {
            "archive": "package.zip",
            "archive_sha256": "b" * 64,
            "manifest": {
                "package_name": "package.zip",
                "source": {"commit": _git_head(ROOT), "dirty": False},
            },
        },
        expected_commit=_git_head(ROOT),
    )

    assert report["passed"] is True
    assert report["normalized"]["commit"] == _git_head(ROOT)
    assert report["normalized"]["package_sha256"] == "b" * 64


def test_release_gate_accepts_windows_powershell_utf8_bom(tmp_path: Path) -> None:
    sidecar = tmp_path / "package.zip.manifest.json"
    sidecar.write_bytes(b"\xef\xbb\xbf" + b'{"archive":"package.zip"}')

    assert load_release_json(sidecar) == {"archive": "package.zip"}


def test_exact_package_manifest_supplies_head_without_dot_git(
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.setattr(
        "release_gate.subprocess.run",
        lambda *args, **kwargs: SimpleNamespace(returncode=1, stdout=""),
    )
    (tmp_path / "NETSEC_PACKAGE_MANIFEST.json").write_text(
        json.dumps({"source": {"commit": "a" * 40}}),
        encoding="utf-8",
    )

    assert _git_head(tmp_path) == "a" * 40


def test_empirical_pending_does_not_waive_fixed_awaiting_replay(tmp_path: Path) -> None:
    replay = tmp_path / "proof.json"
    replay.write_text("{}", encoding="utf-8")
    ledger = _ledger(
        _entry("closed", "closed_by_replay", replay_evidence=[str(replay)]),
        _entry("fixed", "fixed_awaiting_replay"),
        _entry("empirical", "empirical_pending"),
    )

    report = evaluate_closure_ledger(ledger, root=tmp_path)

    assert report["passed"] is True
    assert report["blocking_count"] == 1
    assert report["blocking_entries"][0]["id"] == "fixed"


def test_release_gate_passes_contract_audit_but_not_live_without_provenance() -> None:
    replay = Path("docs/history/runs/r164-contract-replay.json")
    ledger = _ledger(
        _entry("closed", "closed_by_replay", replay_evidence=[str(replay)])
    )
    report = evaluate_release_gate(
        ledger=ledger,
        requirements=_requirements(),
        baseline=_baseline(),
        candidate=_candidate(),
        runtime_ownership={"passed": True},
        maturity={"passed": True},
        root=ROOT,
        holdout=_holdout(),
        regression=_regression(),
        regression_baseline=_regression_baseline(),
        admit_live_run=True,
    )

    assert report["passed"] is False
    assert report["contracts_ready"] is True
    assert report["checks"]["exact_build_provenance"] is False
    assert report["live_run_authorized"] is False


def test_post_run_acceptance_requires_closed_floor_and_clean_build() -> None:
    replay = Path("docs/history/runs/r164-contract-replay.json")
    ledger = _ledger(
        _entry("closed", "closed_by_replay", replay_evidence=[str(replay)]),
        _entry("empirical", "empirical_pending"),
    )
    provenance = {
        "commit": _git_head(ROOT),
        "dirty": False,
        "package_name": "netsec-test.zip",
        "package_sha256": "b" * 64,
    }

    report = evaluate_release_gate(
        ledger=ledger,
        requirements=_requirements(),
        baseline=_baseline(),
        candidate=_candidate(),
        runtime_ownership={"passed": True},
        maturity={"passed": True},
        root=ROOT,
        provenance=provenance,
        holdout=_holdout(),
        regression=_regression(),
        regression_baseline=_regression_baseline(),
        admit_live_run=True,
        accept_release=True,
    )

    assert report["passed"] is True
    assert report["mode"] == "post_run"
    assert report["live_run_authorized"] is False
    assert report["release_accepted"] is True
    assert report["checks"]["no_blocking_closure_entries"] is True
    assert report["checks"]["capability_floor"] is True


def test_clean_pre_run_does_not_require_post_run_capability_results() -> None:
    replay = Path("docs/history/runs/r164-contract-replay.json")
    ledger = _ledger(
        _entry("closed", "closed_by_replay", replay_evidence=[str(replay)]),
        _entry("empirical", "empirical_pending"),
    )
    provenance = {
        "commit": _git_head(ROOT),
        "dirty": False,
        "package_name": "netsec-test.zip",
        "package_sha256": "b" * 64,
    }

    report = evaluate_release_gate(
        ledger=ledger,
        requirements=_requirements(),
        baseline=_baseline(),
        candidate=None,
        runtime_ownership={"passed": True},
        maturity=None,
        root=ROOT,
        provenance=provenance,
        holdout=_holdout(),
        regression=_regression(),
        regression_baseline=_regression_baseline(),
        admit_live_run=True,
    )

    assert report["passed"] is True
    assert report["mode"] == "pre_run"
    assert report["live_run_authorized"] is True
    assert report["release_accepted"] is False
    assert "capability_floor" not in report["checks"]


def test_capability_floor_blocks_count_and_missing_capability() -> None:
    report = evaluate_capability_floor(
        _baseline(),
        _candidate(count=19, core_hit=False),
        root=ROOT,
    )

    assert report["passed"] is False
    kinds = {row["kind"] for row in report["failures"]}
    assert "confirmed_findings_below_floor" in kinds
    assert "core_recall_below_floor" in kinds


def test_capability_floor_requires_the_three_high_value_misses() -> None:
    baseline = _load("docs/gates/release-capability-baseline.json")
    candidate = _load("docs/history/runs/r170-dvwa-oracle.json")

    report = evaluate_capability_floor(baseline, candidate, root=ROOT)
    kinds = {row["kind"] for row in report["failures"]}

    assert report["passed"] is False
    missing = {
        row["capability_id"]
        for row in report["failures"]
        if row.get("kind") == "floor_capability_missing"
    }
    assert missing == {
        "csrf-password-change",
        "csp-bypass",
        "upload-directory-listing",
    }
    assert "floor_capability_missing" in kinds


def test_acceptance_runner_routes_live_admission_through_release_gate() -> None:
    script = (ROOT / "scripts" / "run_acceptance.ps1").read_text(encoding="utf-8")

    assert "scripts/release_gate.py" in script
    assert "--admit-live-run" in script
    assert "--ledger" in script
    assert "--baseline" in script
    assert "holdout_gate.py" in script
    assert "--holdout-report" in script
    assert "release_regression_gate.py" in script
    assert "--regression-report" in script
    assert script.index("release_regression_gate.py") < script.index("scripts/release_gate.py")


def test_release_policy_cannot_be_weakened_to_waive_fixed_work(tmp_path: Path) -> None:
    replay = tmp_path / "proof.json"
    replay.write_text("{}", encoding="utf-8")
    ledger = _ledger(
        _entry("fixed", "fixed_awaiting_replay"),
    )
    ledger["release_policy"]["blocking_statuses"].remove("fixed_awaiting_replay")
    ledger["release_policy"]["post_run_requires_capability_floor"] = False

    report = evaluate_closure_ledger(ledger, root=tmp_path)

    assert report["passed"] is False
    assert "blocking_status_policy_changed" in report["errors"]
    assert "release_policy_changed:post_run_requires_capability_floor" in report["errors"]


def test_runtime_ownership_audit_passes_for_the_active_architecture() -> None:
    report = evaluate_runtime_ownership(
        _load("docs/gates/runtime-ownership.json"),
        root=ROOT,
    )

    assert report["passed"] is True
    assert report["owner_count"] >= 8
    assert report["failures"] == []


def test_runtime_ownership_audit_blocks_a_second_canonical_reducer(tmp_path: Path) -> None:
    service = tmp_path / "services" / "api" / "netsec_control_plane"
    service.mkdir(parents=True)
    (service / "duplicate.py").write_text(
        "def build_canonical_domain_ledger(value):\n    return value\n",
        encoding="utf-8",
    )
    manifest = _load("docs/gates/runtime-ownership.json")

    report = evaluate_runtime_ownership(manifest, root=tmp_path)

    assert report["passed"] is False
    assert any(
        row["kind"] == "canonical_symbol_definition_conflict"
        and row.get("symbol") == "build_canonical_domain_ledger"
        for row in report["failures"]
    )


def test_runtime_ownership_audit_blocks_platform_target_and_claim_choice(tmp_path: Path) -> None:
    loop = (
        tmp_path
        / "services"
        / "agent-framework"
        / "netsec_agent_framework"
        / "host_target_loop.py"
    )
    helper = tmp_path / "services" / "api" / "netsec_control_plane" / "app_helpers.py"
    route = tmp_path / "services" / "api" / "netsec_control_plane" / "route_engagements_hosts.py"
    for path, body in (
        (loop, "def _automatic_safe_get_sweep_calls(): pass\ncoverage_lane_hard_required\n"),
        (helper, "def run_endpoint_coverage_closure(): pass\n"),
        (route, "run-capability-probes\n_close_terminal_host_endpoint_coverage\n"),
    ):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")

    report = evaluate_runtime_ownership(
        {"schema_version": "netsec.runtime_ownership/1", "owners": {}},
        root=tmp_path,
    )

    kinds = {row["kind"] for row in report["failures"]}
    assert "platform_replaces_model_target_or_claim_choice" in kinds
    assert "platform_vetoes_model_proof_lane" in kinds
    assert "retired_platform_target_probe_path_still_present" in kinds
    assert "platform_target_action_reachable_from_host_route" in kinds


def test_post_r168_deterministic_contract_replay_passes_all_known_shapes() -> None:
    report = replay_deterministic_contracts()

    assert report["passed"] is True
    assert report["scenario_count"] == 87
    assert {
        "terminal_obligation_dedup_immutability",
        "terminal_claim_revision_immutability",
        "recovered_failed_host_run_terminalization",
        "persisted_naive_lease_heartbeat",
        "single_terminal_decision_checkpoint",
        "append_only_context_until_ceiling",
        "artifact_uri_separator_normalization",
        "rotating_token_restoration_identity",
        "refuted_overclaim_preserves_narrow_opportunity",
        "critical_mandatory_proof_deadline",
        "r194_proof_sink_delivery_creates_no_cleanup_debt",
        "r194_debt_id_alias_resolves_only_to_current_merged_debt",
        "r194_merged_finding_binds_every_canonical_accepted_verdict",
        "judge_append_only_conversation",
        "upload_parent_directory_fact",
        "report_stage1_projection_is_maintenance",
        "acceptance_floor_single_source",
        "r186_csp_observation_has_executable_post_contract",
        "r186_directory_index_derives_parent_surface",
        "narrow_observation_completes_adapter_objective",
        "r201_path_content_proof_schema_accepts_dynamic_mapping",
        "r201_reportless_controls_do_not_block_the_report_finding",
        "r202_objective_waits_for_the_external_oracle_verdict",
    }.issubset({row["name"] for row in report["scenarios"]})
    assert {row["status"] for row in report["scenarios"]} == {"passed"}
