from __future__ import annotations

from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
WEB = ROOT / "apps" / "web" / "src"
sys.path.insert(0, str(ROOT / "services" / "api"))


def test_task_center_and_cockpit_use_the_stable_v3_panel() -> None:
    panel = (WEB / "components" / "runtime-v3-run-panel.tsx").read_text(encoding="utf-8")
    runs_panel = (WEB / "components" / "runtime-v3-runs-panel.tsx").read_text(encoding="utf-8")
    task_center = (WEB / "features" / "tasks" / "TaskCenterPage.tsx").read_text(
        encoding="utf-8"
    )
    cockpit = (WEB / "features" / "cockpit" / "AgentCockpitPage.tsx").read_text(
        encoding="utf-8"
    )

    assert "RuntimeV3RunsPanel" in task_center
    assert "RuntimeV3RunsPanel" in cockpit
    assert "RuntimeV3RunPanel" in runs_panel
    assert "className=\"span-12 runtime-v3-runs-panel\"" in runs_panel
    assert "runtime-v3-page-stack" in cockpit
    foundations = (WEB / "styles" / "foundation.css").read_text(encoding="utf-8")
    assert ".runtime-v3-runs-panel" in foundations
    assert "runtimeV3Runs" in runs_panel
    assert "runtimeV3Runs(100, engagementId)" in runs_panel
    assert "task?.runtime_v3_run_id" in panel
    assert "runtime_v3_run_id" in panel
    assert "pauseRuntimeV3Run" in panel
    assert "resumeRuntimeV3Run" in panel
    assert "cancelRuntimeV3Run" in panel
    assert "decideRuntimeV3Approval" in panel
    assert "view.approvals" in panel
    assert "view.evaluator_feedback" in panel
    assert "view.findings" in panel
    assert "view.verdicts" in panel
    assert '["planned", "running", "paused"]' in panel
    types = (WEB / "types" / "runtime-v3.ts").read_text(encoding="utf-8")
    assert "approvals: RuntimeV3Approval[]" in types
    assert "evaluator_feedback: RuntimeV3EvaluatorFeedback[]" in types
    for forbidden in ("obligation_id", "coverage_debt", "settlement", "hypothesis_id"):
        assert forbidden not in panel.casefold()


def test_host_workspace_starts_and_renders_runtime_v3_without_legacy_debt_ui() -> None:
    host_page = (WEB / "features" / "host" / "HostPage.tsx").read_text(encoding="utf-8")
    host_actions = (WEB / "app" / "useAssetHostActions.ts").read_text(encoding="utf-8")
    workspace_elements = (WEB / "app" / "consoleWorkspaceElements.tsx").read_text(
        encoding="utf-8"
    )

    assert "RuntimeV3RunPanel" in host_page
    assert "runtimeV3RunId" in host_page
    assert "No Runtime V3 host run is selected" in host_page
    assert "<ObligationBoard" not in host_page
    assert "<HostRunEvidencePanel" not in host_page
    assert "<HostRunRecoveryPanel" not in host_page
    assert "startRuntimeV3EngagementRun" in host_actions
    assert "createAgentRuntimeTask" not in host_actions
    assert "prepare_host_runs" not in host_actions
    assert "launched.task_id" in host_actions
    for forbidden in (
        "hostRunCount",
        "evidenceCount",
        "evidenceSyncCount",
        "coverageGaps",
        "domainLedger",
        "coverageDebt",
        "coverageStateAvailable",
        "hostEvidenceProps",
        "runRecoveryProps",
        "coverage_debt",
        "domain_ledger",
    ):
        assert forbidden not in host_page
    for forbidden in ("hostEvidenceProps", "runRecoveryProps", "selectedHostLoopState"):
        assert forbidden not in workspace_elements


def test_v2_compatibility_facade_is_deleted() -> None:
    route = (
        ROOT / "services" / "api" / "netsec_control_plane" / "route_runtime_v3.py"
    ).read_text(encoding="utf-8")

    assert "RuntimeV3ViewModelProjector" in route
    assert '@router.post("/runs"' not in route
    assert '@router.post("/engagements/{engagement_id}/runs"' in route
    assert '@router.get("/engagements/{engagement_id}/host-runs/{run_id}")' not in route
    assert '@router.post("/runs/{run_id}/approvals/{approval_id}"' in route
    assert "/compat/" not in route
    assert "runtime_v3_compat" not in route
    assert "@router.put" not in route
    assert "@router.delete" not in route


def test_runtime_catalog_drives_generic_ui_without_domain_workflows() -> None:
    composer = (
        WEB / "components" / "runtime-v3-run-composer.tsx"
    ).read_text(encoding="utf-8")
    api = (WEB / "api.ts").read_text(encoding="utf-8")
    route = (
        ROOT / "services" / "api" / "netsec_control_plane" / "route_runtime_v3.py"
    ).read_text(encoding="utf-8")

    assert "runtimeV3Catalog" in api
    assert "uploadRuntimeV3TaskPackage" in api
    assert 'prefix="/runtime-v3"' in route
    assert "/engagements/{engagement_id}/catalog" in route
    assert "/engagements/{engagement_id}/packages:upload" in route
    assert "RuntimeV3CatalogResponse" in route
    assert "RuntimeV3PackageInstallResponse" in route
    assert "catalog.task_types" in composer
    assert "catalog.capability_packs" in composer
    assert "catalog.environments" in composer
    assert "catalog?.adapters" in composer
    assert "environment_profile" in composer
    assert "resource_scope_targets" in composer
    assert "task_package" in composer
    assert "task_package_enabled" in composer
    assert "FormData" in composer
    assert "packageUpload" in composer
    assert "Upload task package" in composer
    for forbidden in (
        'task_type === "cloud"',
        'task_type === "osint"',
        'task_type === "pwn"',
        "tool_sequence",
        "workflow_steps",
    ):
        assert forbidden not in composer


def test_react_spa_static_files_is_a_callable_static_files_subclass() -> None:
    from fastapi.staticfiles import StaticFiles

    from netsec_control_plane.console_asset_routes import _ReactSpaStaticFiles

    assert issubclass(_ReactSpaStaticFiles, StaticFiles)


def test_run_panel_projects_provenance_and_downloads_artifacts() -> None:
    panel = (WEB / "components" / "runtime-v3-run-panel.tsx").read_text(
        encoding="utf-8"
    )
    types = (WEB / "types" / "runtime-v3.ts").read_text(encoding="utf-8")

    assert "downloadRuntimeV3Artifact" in panel
    assert "downloadRunReportMarkdown" in panel
    assert "view.report.status === \"final\"" in panel
    assert "item.artifact_id" in panel
    assert "agent_role" in panel
    assert "environment_id" in panel
    assert "capability_packs" in panel
    assert "resource_scope_targets" in panel
    assert "task_package" in types
    assert "RuntimeV3CatalogResponse" in types
    assert "RuntimeV3PackageInstallResponse" in types


def test_frontend_reports_and_runs_use_scoped_canonical_v3_surface() -> None:
    reports = (WEB / "features" / "reports" / "ReportsPage.tsx").read_text(
        encoding="utf-8"
    )
    panel = (WEB / "components" / "runtime-v3-run-panel.tsx").read_text(
        encoding="utf-8"
    )
    api = (WEB / "api.ts").read_text(encoding="utf-8")

    assert "RuntimeV3RunsPanel" in reports
    assert "showComposer={false}" in reports
    query_state = (WEB / "app" / "useConsoleQueryState.ts").read_text(encoding="utf-8")
    assert 'hasEngagement && (isCockpit || isAssets || isHost || isSkills)' not in query_state
    assert 'hasMission && (isCockpit ||' not in query_state
    assert 'const taskWorkspaces = isDeepTest || isAssets || isHost;' in query_state
    assert "engagement_id" in api
    assert "view.actions" in panel
    assert "view.observations" in panel
    assert "view.claims" in panel
