#!/usr/bin/env python3
"""Run impact-scoped Runtime V3 checks without making full regression the edit loop."""

from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
PYTHON_ROOTS = ("agent/", "services/", "packages/", "scripts/")

RULES: tuple[tuple[tuple[str, ...], tuple[str, ...]], ...] = (
    (
        (
            "packages/contracts/netsec_runtime_v3_contracts/",
            "agent/kernel/",
            "agent/harness/",
            "agent/runtime/",
            "agent/providers/",
            "agent/tools/",
            "agent/verification/",
            "services/control_plane/netsec_control_plane/runtime_v3_execution.py",
            "services/control_plane/netsec_control_plane/runtime_v3_target_lifecycle.py",
            "services/control_plane/netsec_control_plane/runtime_v3_app_integration.py",
            "services/control_plane/netsec_control_plane/runtime_v3_packages.py",
            "services/control_plane/netsec_control_plane/runtime_v3_task_admission.py",
            "services/control_plane/netsec_control_plane/runtime_v3_task_manifests.py",
            "services/control_plane/netsec_control_plane/runtime_v3_external_tools.py",
            "services/control_plane/netsec_control_plane/route_runtime_v3_operator_config.py",
            "services/control_plane/netsec_control_plane/runtime_v3_tool_inventory.py",
            "services/control_plane/netsec_control_plane/runtime_v3_admission.py",
            "services/control_plane/netsec_control_plane/runtime_v3_budget_policy.py",
            "services/control_plane/netsec_control_plane/runtime_v3_runtime_policy",
            "services/control_plane/netsec_control_plane/runtime_v3_notification",
            "services/control_plane/netsec_control_plane/route_runtime_v3_runtime_policy.py",
            "services/control_plane/netsec_control_plane/model_config.py",
            "services/control_plane/netsec_control_plane/model_provider_store.py",
            "services/control_plane/netsec_control_plane/runtime_v3_model_roles.py",
            "services/control_plane/netsec_control_plane/runtime_v3_skill_registry.py",
            "services/control_plane/netsec_control_plane/runtime_v3_analytics",
            "services/control_plane/netsec_control_plane/runtime_v3_assessment",
            "services/control_plane/netsec_control_plane/runtime_v3_product",
            "services/control_plane/netsec_control_plane/runtime_v3_delivery_models.py",
            "services/control_plane/netsec_control_plane/runtime_v3_project",
            "services/control_plane/netsec_control_plane/runtime_v3_archive.py",
            "services/control_plane/netsec_control_plane/runtime_v3_report",
            "services/control_plane/netsec_control_plane/runtime_v3_trigger",
            "services/control_plane/netsec_control_plane/runtime_v3_work_session",
            "services/control_plane/netsec_control_plane/runtime_v3_capability_result",
            "services/control_plane/netsec_control_plane/runtime_v3_resource",
            "services/control_plane/netsec_control_plane/runtime_v3_run_resource_resolution.py",
            "services/control_plane/netsec_control_plane/route_runtime_v3_product",
            "services/control_plane/netsec_control_plane/route_runtime_v3_assessment",
            "services/control_plane/netsec_control_plane/route_runtime_v3_triggers.py",
            "services/control_plane/netsec_control_plane/runtime_v3_bundle.py",
            "services/control_plane/netsec_control_plane/runtime_v3_model_runtime.py",
            "services/control_plane/netsec_control_plane/runtime_v3_verification.py",
            "services/control_plane/netsec_control_plane/runtime_v3_adapters.py",
            "services/control_plane/netsec_control_plane/runtime_v3_defaults.py",
            "services/execution/netsec_execution_service/",
            "services/control_plane/netsec_control_plane/server.py",
            "configs/runtime-v3/defaults.yaml",
            "configs/runtime-v3/control-plane.yaml",
            "configs/runtime-v3/environment-profiles.yaml",
            "configs/runtime-v3/adapters.yaml",
            "configs/runtime-v3/presets.yaml",
            "configs/runtime-v3/domain-agents.yaml",
            "configs/runtime-v3/external-tools.yaml",
            "tests/fixtures/runtime-v3/metrics-baseline.json",
            "tests/fixtures/runtime-v3/capability-baseline.json",
            "tests/fixtures/runtime-v3/regression-baseline.json",
        ),
        (
            "tests/unit/test_runtime_v3_capabilities.py",
            "tests/unit/test_runtime_v3_capability_packs.py",
            "tests/unit/test_runtime_v3_artifact_store.py",
            "tests/unit/test_runtime_v3_approval_lifecycle.py",
            "tests/unit/test_runtime_v3_context.py",
            "tests/unit/test_runtime_v3_domain_packs.py",
            "tests/unit/test_runtime_v3_architecture_contract.py",
            "tests/unit/test_runtime_v3_contracts.py",
            "tests/unit/test_runtime_v3_event_store.py",
            "tests/unit/test_runtime_v3_evidence_ledger.py",
            "tests/unit/test_runtime_v3_fault_recovery.py",
            "tests/unit/test_runtime_v3_kernel.py",
            "tests/unit/test_runtime_v3_judge_integration.py",
            "tests/unit/test_runtime_v3_migration.py",
            "tests/unit/test_runtime_v3_lifecycle.py",
            "tests/unit/test_runtime_v3_plan_contract.py",
            "tests/unit/test_runtime_v3_phase1_contracts.py",
            "tests/unit/test_runtime_v3_phase1_termination.py",
            "tests/unit/test_runtime_v3_portability.py",
            "tests/unit/test_runtime_v3_providers.py",
            "tests/unit/test_runtime_v3_provider_lifecycle_fields.py",
            "tests/unit/test_runtime_v3_restore_mutation_proof.py",
            "tests/unit/test_runtime_v3_g52b_concurrency_boundaries.py",
            "tests/unit/test_runtime_v3_g52b_staging_boundaries.py",
            "tests/unit/test_runtime_v3_react.py",
            "tests/unit/test_runtime_v3_real_domain_holdout.py",
            "tests/unit/test_runtime_v3_recovery.py",
            "tests/unit/test_runtime_v3_requirement_ledger.py",
            "tests/unit/test_runtime_v3_vertical_slice.py",
            "tests/unit/test_runtime_v3_viewmodel.py",
            "tests/unit/test_runtime_v3_scope_policy.py",
            "tests/unit/test_runtime_v3_task_adapters.py",
            "tests/unit/test_runtime_v3_tool_runtime.py",
            "tests/unit/test_runtime_v3_execution.py",
            "tests/unit/test_runtime_v3_adapter_config.py",
            "tests/unit/test_runtime_v3_task_manifests.py",
            "tests/unit/test_runtime_v3_operator_tool_sources.py",
            "tests/unit/test_runtime_v3_scope_api.py",
            "tests/unit/test_runtime_v3_environment_config.py",
            "tests/unit/test_runtime_v3_metrics_gate.py",
            "tests/unit/test_runtime_v3_domain_packs.py",
            "tests/unit/test_runtime_v3_agent_concurrency.py",
            "tests/unit/test_runtime_v3_agent_instances.py",
            "tests/unit/test_runtime_v3_agent_surface.py",
            "tests/unit/test_runtime_v3_base_tools.py",
            "tests/unit/test_runtime_v3_challenge_session.py",
            "tests/unit/test_runtime_v3_competition_h51.py",
            "tests/unit/test_runtime_v3_competition_harness.py",
            "tests/unit/test_runtime_v3_context_compaction.py",
            "tests/unit/test_runtime_v3_domain_agents.py",
            "tests/unit/test_runtime_v3_harness_metrics_h61.py",
            "tests/unit/test_runtime_v3_harness_recovery_h61.py",
            "tests/unit/test_runtime_v3_harness_registry.py",
            "tests/unit/test_runtime_v3_live_context_h52.py",
            "tests/unit/test_runtime_v3_live_sustained_h52.py",
            "tests/unit/test_runtime_v3_memory.py",
            "tests/unit/test_runtime_v3_memory_isolation.py",
            "tests/unit/test_runtime_v3_progressive_disclosure.py",
            "tests/unit/test_runtime_v3_r1_gate.py",
            "tests/unit/test_runtime_v3_sustained_operation.py",
            "tests/unit/test_runtime_v3_phase2_lifecycle.py",
            "tests/unit/test_runtime_v3_skill_registry_adapter.py",
            "tests/unit/test_runtime_v3_model_roles.py",
            "tests/unit/test_model_config.py",
            "tests/unit/test_runtime_v3_agent_collaboration.py",
            "tests/unit/test_runtime_v3_product_store.py",
            "tests/unit/test_runtime_v3_resource_policy.py",
            "tests/unit/test_runtime_v3_v44_resources.py",
            "tests/unit/test_runtime_v3_v44_resources_api.py",
            "tests/unit/test_runtime_v3_policy_enforcement.py",
            "tests/unit/test_runtime_v3_capability_results.py",
            "tests/unit/test_runtime_v3_project_read_model.py",
            "tests/unit/test_runtime_v3_assessment_foundation.py",
            "tests/unit/test_runtime_v3_assessment_api.py",
            "tests/unit/test_runtime_v3_run_analytics.py",
            "tests/unit/test_runtime_v3_v42_analytics_api.py",
            "tests/unit/test_runtime_v3_v42_triggers_api.py",
            "tests/unit/test_runtime_v3_v43_reports.py",
            "tests/unit/test_runtime_v3_v43_reports_api.py",
            "tests/unit/test_runtime_v3_product_api.py",
            "tests/unit/test_runtime_v3_execution_budget.py",
            "tests/unit/test_runtime_v3_v45_runtime_policy.py",
            "tests/unit/test_runtime_v3_v45_model_settings.py",
            "tests/unit/test_runtime_v3_settings_readback.py",
            "tests/unit/test_runtime_v3_v46_recon_osint.py",
            "tests/unit/test_runtime_v3_v46_api_crypto.py",
            "tests/unit/test_runtime_v3_v46_host_ad_adapters.py",
            "tests/unit/test_runtime_v3_v47_cloud_supply_chain.py",
            "tests/unit/test_runtime_v3_v47_wave_b_graph.py",
            "tests/unit/test_runtime_v3_capability_results_workspace.py",
            "tests/unit/test_runtime_v3_workspace_scope_targets.py",
            "tests/unit/test_runtime_v3_r5_g51b_domain_holdouts.py",
            "tests/unit/test_runtime_v3_g51b_gate.py",
            "tests/unit/test_runtime_v3_project_scope_normalization.py",
            "tests/unit/test_runtime_v3_material_artifact_security.py",
            "tests/unit/test_runtime_v3_project_materials.py",
            "tests/unit/test_runtime_v3_persisted_redaction.py",
            "tests/unit/test_runtime_v3_r5_g52a_security_boundaries.py",
            "tests/unit/test_runtime_v3_g52a_gate.py",
            "tests/unit/test_runtime_v3_g53a_metrics.py",
            "tests/unit/test_runtime_v3_g53a_gate.py",
            "tests/unit/test_runtime_v3_g53b_sustained_pressure.py",
            "tests/unit/test_runtime_v3_g53b_pressure.py",
            "tests/unit/test_runtime_v3_g53b_gate.py",
            "tests/unit/test_runtime_v3_g55a_capability_closure.py",
        ),
    ),
    (
        (
            "services/control_plane/netsec_control_plane/cli.py",
            "tests/conftest.py",
        ),
        (
            "tests/unit/test_runtime_v3_legacy_removal.py",
            "tests/unit/test_runtime_v3_api.py",
            "tests/unit/test_runtime_v3_frontend_contract.py",
        ),
    ),
    (
        (
            "services/control_plane/netsec_control_plane/route_platform_status.py",
            "services/control_plane/netsec_control_plane/app_auth_composition.py",
            "services/control_plane/netsec_control_plane/app_cache.py",
        ),
        (
            "tests/unit/test_runtime_v3_api.py",
            "tests/unit/test_runtime_v3_frontend_contract.py",
        ),
    ),
    (
        (
            "services/control_plane/netsec_control_plane/mcp_config.py",
            "services/control_plane/netsec_control_plane/mcp_probe.py",
        ),
        (
            "tests/unit/test_mcp_probe.py",
            "tests/unit/test_mcp_secret_chain.py",
            "tests/unit/test_runtime_v3_settings_readback.py",
            "tests/unit/test_runtime_v3_product_api.py",
        ),
    ),
    (
        (
            "services/control_plane/netsec_control_plane/auth_router.py",
            "services/control_plane/netsec_control_plane/single_admin_auth.py",
            "services/control_plane/netsec_control_plane/single_admin_auth_guard.py",
        ),
        (
            "tests/unit/test_single_admin_auth.py",
            "tests/unit/test_runtime_v3_api.py",
            "tests/unit/test_runtime_v3_product_api.py",
            "tests/unit/test_runtime_v3_frontend_contract.py",
        ),
    ),
    (
        (
            "services/web_intel/",
            "services/control_plane/netsec_control_plane/runtime_v3_project_scope.py",
        ),
        (
            "tests/unit/test_web_intel_service.py",
            "tests/unit/test_runtime_v3_capability_results.py",
            "tests/unit/test_runtime_v3_scope_api.py",
            "tests/unit/test_runtime_v3_architecture_contract.py",
        ),
    ),
    (
        (
            "services/control_plane/netsec_control_plane/knowledge_bootstrap.py",
            "services/control_plane/netsec_control_plane/system_config.py",
            "services/control_plane/netsec_control_plane/runtime_config_view.py",
            "services/control_plane/netsec_control_plane/route_runtime_config.py",
        ),
        (
            "tests/unit/test_knowledge_retrieval_policy.py",
            "tests/unit/test_runtime_v3_product_api.py",
            "tests/unit/test_runtime_v3_api.py",
            "tests/unit/test_runtime_v3_frontend_contract.py",
        ),
    ),
    (
        ("services/knowledge/netsec_knowledge_service/",),
        (
            "tests/unit/test_knowledge_retrieval_policy.py",
            "tests/unit/test_knowledge_service_registry.py",
            "tests/unit/test_knowledge_catalog_snapshot.py",
            "tests/unit/test_knowledge_rag_pipeline.py",
            "tests/unit/test_knowledge_chunked_in.py",
            "tests/unit/test_online_search_fallback.py",
        ),
    ),
    (
        ("docs/runtime-v3-contracts/", "docs/design/runtime-v3-authoritative-design.md"),
        (
            "tests/unit/test_runtime_v3_plan_contract.py",
            "tests/unit/test_runtime_v3_requirement_ledger.py",
            "tests/unit/test_docs_layout.py",
        ),
    ),
    (
        ("docs/", "README.md", "AGENTS.md"),
        ("tests/unit/test_docs_layout.py",),
    ),
    (
        (
            "tests/gates/release_regression_gate.py",
            "tests/tools/runtime_v3_acceptance_report.py",
            "tests/tools/runtime_v3_acceptance_checks.py",
            "tests/tools/runtime_v3_acceptance_classes.py",
            "tests/tools/dvwa_acceptance_oracle.py",
            "tests/tools/synthetic_eval_oracles.py",
        ),
        (
            "tests/unit/test_release_regression_gate.py",
            "tests/unit/test_runtime_v3_acceptance_report.py",
            "tests/guard/test_runtime_v3_acceptance_entrypoints.py",
        ),
    ),
    (
        (
            "tests/gates/holdout_gate.py",
        ),
        ("tests/unit/test_holdout_gate.py",),
    ),
    (
        (
            "scripts/cvebench_eval.py",
            "scripts/check_dvwa_preflight.ps1",
            "scripts/watch_dvwa_run.ps1",
        ),
        (
            "tests/guard/test_runtime_v3_acceptance_entrypoints.py",
        ),
    ),
    (
        ("tests/gates/runtime_v3_fast_gate.py",),
        (
            "tests/unit/test_runtime_v3_fast_gate.py",
            "tests/unit/test_runtime_v3_r1_gate.py",
        ),
    ),
    (
        ("tests/gates/runtime_v3_r1_gate.py", "tests/fixtures/runtime-v3/r1-gate.json"),
        (
            "tests/unit/test_runtime_v3_r1_gate.py",
            "tests/unit/test_runtime_v3_fast_gate.py",
        ),
    ),
    (
        ("tests/gates/runtime_v3_metrics_gate.py",),
        ("tests/unit/test_runtime_v3_metrics_gate.py",),
    ),
    (
        ("scripts/runtime_v3_retention.py",),
        ("tests/unit/test_runtime_v3_retention.py",),
    ),
    (
        ("scripts/cleanup_dev_tmp.py",),
        ("tests/unit/test_cleanup_dev_tmp.py",),
    ),
    (
        (
            "tests/fixtures/netsec_legacy_v2_runtime/host_target_loop.py",
            "tests/fixtures/netsec_legacy_v2_runtime/host_target_context.py",
            "services/control_plane/netsec_agent_framework/domain_ledger.py",
            "services/control_plane/netsec_agent_framework/host_preflight.py",
            "tests/fixtures/netsec_legacy_v2_runtime/host_target_session.py",
        ),
        (
            "tests/guard/test_execution_authority.py",
            "tests/unit/test_runtime_v3_architecture_contract.py",
        ),
    ),
    (
        (
            "services/control_plane/netsec_control_plane/route_runtime_v3.py",
            "services/control_plane/netsec_control_plane/runtime_v3_api_models.py",
            "services/control_plane/netsec_control_plane/server.py",
            "services/control_plane/netsec_control_plane/app.py",
            "services/control_plane/netsec_control_plane/console_static.py",
            "apps/web/src/api.ts",
            "apps/web/src/app/",
            "apps/web/src/components/runtime-v3-run-panel.tsx",
            "apps/web/src/features/analytics/RuntimeV3AnalyticsPage.tsx",
            "apps/web/src/features/assets/AssetsPage.tsx",
            "apps/web/src/types/runtime-v3.ts",
        ),
        (
            "tests/unit/test_runtime_v3_api.py",
            "tests/unit/test_runtime_v3_frontend_contract.py",
            "tests/unit/test_docs_layout.py",
        ),
    ),
    (
        ("apps/web/src/",),
        ("tests/unit/test_runtime_v3_frontend_contract.py",),
    ),
    (
        (
            "services/cli/",
            "deploy/runtime-v3/",
        ),
        (
            "tests/unit/test_runtime_v3_headless.py",
            "tests/unit/test_runtime_v3_cli_packaging.py",
            "tests/unit/test_runtime_v3_benchmark_suite.py",
            "tests/unit/test_runtime_v3_benchmark_role_planner.py",
            "tests/unit/test_runtime_v3_competition_campaign.py",
            "tests/unit/test_runtime_v3_headless_benchmark_examples.py",
        ),
    ),
    (
        ("tests/gates/runtime_v3_container_smoke.py",),
        ("tests/unit/test_runtime_v3_portable_bundle.py",),
    ),
    (
        (
            "tests/gates/runtime_v3_g51b_gate.py",
            "tests/fixtures/runtime-v3/g51b-domain-holdouts.json",
        ),
        ("tests/unit/test_runtime_v3_g51b_gate.py",),
    ),
    (
        (
            "tests/gates/runtime_v3_g55a_gate.py",
            "tests/fixtures/runtime-v3/g55a-capability-closure.json",
        ),
        ("tests/unit/test_runtime_v3_g55a_capability_closure.py",),
    ),
    (
        (
            "tests/gates/runtime_v3_g52a_gate.py",
            "tests/fixtures/runtime-v3/g52a-security-boundaries.json",
        ),
        ("tests/unit/test_runtime_v3_g52a_gate.py",),
    ),
    (
        (
            "tests/gates/runtime_v3_g52b_gate.py",
            "tests/fixtures/runtime-v3/g52b-concurrency-staging-boundaries.json",
        ),
        ("tests/unit/test_runtime_v3_g52b_gate.py",),
    ),
    (
        (
            "tests/unit/g53a_metrics_support.py",
            "tests/gates/runtime_v3_g53a_gate.py",
            "tests/fixtures/runtime-v3/g53a-metrics-baseline.json",
        ),
        (
            "tests/unit/test_runtime_v3_g53a_metrics.py",
            "tests/unit/test_runtime_v3_g53a_gate.py",
        ),
    ),
    (
        (
            "tests/unit/g53b_pressure_support.py",
            "tests/gates/runtime_v3_g53b_gate.py",
            "tests/fixtures/runtime-v3/g53b-pressure-baseline.json",
        ),
        (
            "tests/unit/test_runtime_v3_g53b_sustained_pressure.py",
            "tests/unit/test_runtime_v3_g53b_pressure.py",
            "tests/unit/test_runtime_v3_g53b_gate.py",
        ),
    ),
    (
        (
            "services/control_plane/netsec_control_plane/secret_store.py",
            "services/control_plane/netsec_control_plane/mcp_secrets.py",
            "services/control_plane/netsec_control_plane/route_secrets.py",
            "services/control_plane/netsec_control_plane/credential_providers.py",
        ),
        (
            "tests/unit/test_secret_owner_scope.py",
            "tests/unit/test_mcp_secret_chain.py",
            "tests/unit/test_credential_providers.py",
            "tests/unit/test_runtime_v3_persisted_redaction.py",
        ),
    ),
    (
        ("services/control_plane/netsec_agent_framework/",),
        (
            "tests/guard/test_execution_authority.py",
            "tests/unit/test_runtime_v3_architecture_contract.py",
        ),
    ),
    (("deploy/", "deploy/scripts/"), ("tests/unit/test_deploy_assets.py",)),
)


def select_tests(changed: list[str]) -> list[str]:
    selected: set[str] = set()
    unknown_code: list[str] = []
    for raw in changed:
        path = raw.replace("\\", "/")
        matched = False
        for prefixes, tests in RULES:
            if path.startswith(prefixes):
                selected.update(tests)
                matched = True
        if (
            path.startswith(("tests/unit/", "tests/guard/"))
            and Path(path).name.startswith("test_")
            and path.endswith(".py")
        ):
            selected.add(path)
            matched = True
        if path.startswith(PYTHON_ROOTS) and path.endswith(".py") and not matched:
            unknown_code.append(path)
    if unknown_code:
        raise ValueError(
            "unmapped Python changes require --tests or --full: "
            + ", ".join(sorted(unknown_code))
        )
    return sorted(selected)


def _changed_files() -> list[str]:
    diff = subprocess.check_output(
        ["git", "diff", "--name-only", "HEAD"], cwd=ROOT, text=True
    )
    untracked = subprocess.check_output(
        ["git", "ls-files", "--others", "--exclude-standard"], cwd=ROOT, text=True
    )
    return sorted(
        p
        for p in {
            line.strip()
            for line in (*diff.splitlines(), *untracked.splitlines())
            if line.strip()
        }
        if (ROOT / p).is_file()
    )


def _run(command: list[str]) -> int:
    print("+ " + " ".join(command), flush=True)
    return subprocess.run(command, cwd=ROOT, check=False).returncode


def _pytest_command(tests: list[str], basetemp: Path) -> list[str]:
    return [
        sys.executable,
        "-m",
        "pytest",
        *tests,
        "-q",
        f"--basetemp={basetemp}",
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tests", nargs="*", default=[])
    parser.add_argument("--full", action="store_true")
    args = parser.parse_args(argv)

    if args.full:
        return _run(
            [sys.executable, "tests/gates/release_regression_gate.py"]
        )

    changed = _changed_files()
    try:
        tests = select_tests(changed)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.tests:
        tests = sorted(set(tests + list(args.tests)))
    if not tests:
        tests = [
            "tests/unit/test_runtime_v3_plan_contract.py",
            "tests/unit/test_docs_layout.py",
        ]

    python_files = sorted(
        path
        for path in changed
        if path.endswith(".py") and (ROOT / path).is_file()
    )
    if python_files:
        returncode = _run([sys.executable, "-m", "ruff", "check", *python_files])
        if returncode:
            return returncode
    with tempfile.TemporaryDirectory(prefix="runtime-v3-fast-gate-") as basetemp:
        return _run(_pytest_command(tests, Path(basetemp)))


if __name__ == "__main__":
    raise SystemExit(main())
