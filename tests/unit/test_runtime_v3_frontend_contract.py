from __future__ import annotations

from pathlib import Path
import re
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


def test_host_workspace_is_unified_into_runtime_v3_task_center() -> None:
    router = (WEB / "product" / "workspace-router.tsx").read_text(encoding="utf-8")
    workspaces = (WEB / "product" / "workspaces.ts").read_text(encoding="utf-8")
    workspace_elements = (WEB / "app" / "consoleWorkspaceElements.tsx").read_text(
        encoding="utf-8"
    )

    # V3 has one run model for Web, Host, Crypto, RE and every other domain.
    # A separate Stage 2 Host workspace is therefore retired instead of kept
    # as a second product surface or compatibility façade.
    assert not (WEB / "features" / "host" / "HostPage.tsx").exists()
    assert 'path="/host" element={<Navigate to="/tasks" replace />}' in router
    assert 'path="/analytics" element={elements.analytics}' in router
    assert 'path="/deeptest" element={<Navigate to="/analytics" replace />}' in router
    assert 'id: "analytics"' in workspaces
    assert 'id: "host"' not in workspaces
    assert "RuntimeV3AnalyticsPage" in workspace_elements
    assert "HostPage" not in workspace_elements
    assert "DeepTestPage" not in workspace_elements
    for forbidden in ("hostEvidenceProps", "runRecoveryProps", "selectedHostLoopState"):
        assert forbidden not in workspace_elements


def test_assets_and_analytics_consume_runtime_v3_not_legacy_apis() -> None:
    assets = (WEB / "features" / "assets" / "AssetsPage.tsx").read_text(encoding="utf-8")
    analytics = (
        WEB / "features" / "analytics" / "RuntimeV3AnalyticsPage.tsx"
    ).read_text(encoding="utf-8")

    assert "api.runtimeV3Runs(100, engagementId)" in assets
    assert "api.runtimeV3Run(selectedRunId)" in assets
    assert "api.listAssets" not in assets
    assert "api.webAssessment" not in assets
    assert "api.channelJournal" not in assets
    assert "api.runtimeV3Runs(100, engagementId)" in analytics
    assert "api.runtimeV3Run(selectedRunId)" in analytics
    assert "api.channelJournal" not in analytics
    assert "api.webTraffic" not in analytics


def test_product_navigation_and_settings_remove_retired_v2_surfaces() -> None:
    workspace_model = (WEB / "product" / "workspaces.ts").read_text(encoding="utf-8")
    router = (WEB / "product" / "workspace-router.tsx").read_text(encoding="utf-8")
    settings = (WEB / "features" / "settings" / "SettingsPage.tsx").read_text(
        encoding="utf-8"
    )
    settings_sections = (
        WEB / "features" / "settings" / "settings-sections.tsx"
    ).read_text(encoding="utf-8")
    settings_support = (
        WEB / "features" / "settings" / "settings-support.ts"
    ).read_text(encoding="utf-8")
    i18n = (WEB / "i18n.tsx").read_text(encoding="utf-8")

    assert 'id: "analytics"' in workspace_model
    assert 'id: "host"' not in workspace_model
    assert 'path="/analytics" element={elements.analytics}' in router
    assert 'path="/host" element={<Navigate to="/tasks" replace />}' in router
    assert (WEB / "components" / "project-scope-switcher.tsx").exists()
    assert not (WEB / "components" / "task-scope-switcher.tsx").exists()
    assert 'nav.analytics' in i18n
    assert '"nav.host":' not in i18n
    for retired in (
        "SubagentSettings",
        "GovernancePanel",
        "IntelligenceGovernancePanel",
        "ArchivedConversationsCard",
        "ProjectMemoryCard",
        "api.subagentProfiles",
        "api.learnedCves",
    ):
        assert retired not in settings
    assert 'export { SubagentSettings }' not in settings_sections
    assert "ReadinessCard" not in settings_sections
    assert not (WEB / "features" / "settings" / "ReadinessCard.tsx").exists()
    assert 'defaultModel: "deepseek-flash"' in settings_support
    assert 'defaultModel: "deepseek-v4-pro"' not in settings_support
    for retired_file in (
        WEB / "features" / "deeptest" / "DeepTestPage.tsx",
        WEB / "features" / "host" / "HostPage.tsx",
        WEB / "features" / "settings" / "subagent-settings.tsx",
        WEB / "features" / "settings" / "GovernancePanel.tsx",
        WEB / "features" / "settings" / "IntelligenceGovernancePanel.tsx",
        WEB / "features" / "settings" / "ArchivedConversationsCard.tsx",
        WEB / "features" / "settings" / "ProjectMemoryCard.tsx",
    ):
        assert not retired_file.exists(), str(retired_file)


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
    assert "catalog?.roles" in composer
    assert "showRoleSelection" in composer
    assert "agent_profile_id" in composer
    assert "agent_role" in composer
    assert "environment_profile" in composer
    assert "resource_scope_targets" in composer
    assert "task_package" in composer
    assert "task_package_enabled" in composer
    assert "FormData" in composer
    assert "packageUpload" in composer
    assert 'L("runtimeV3.composer.uploadPackage")' in composer
    for forbidden in (
        'task_type === "cloud"',
        'task_type === "osint"',
        'task_type === "pwn"',
        "tool_sequence",
        "workflow_steps",
    ):
        assert forbidden not in composer


def test_professional_mode_directs_catalog_roles_without_implicit_project_run() -> None:
    scope = (WEB / "features" / "scope" / "ScopePage.tsx").read_text(encoding="utf-8")
    panel = (
        WEB / "features" / "scope" / "ProfessionalTaskPanel.tsx"
    ).read_text(encoding="utf-8")
    composer = (WEB / "components" / "runtime-v3-run-composer.tsx").read_text(
        encoding="utf-8"
    )
    i18n = (WEB / "i18n.tsx").read_text(encoding="utf-8")
    styles = (WEB / "styles" / "foundation.css").read_text(encoding="utf-8")

    assert "ProfessionalTaskPanel" in scope
    assert "api.createEngagement" not in scope
    assert "createEngagement({" in scope
    assert "selectExistingEngagement" in scope
    assert "api.startRuntimeV3EngagementRun" not in scope
    assert 'task_type: benchmarkMode ? "benchmark" : "web"' not in scope
    assert "RuntimeV3RunComposer" in panel
    assert 'variant="bare"' in panel
    assert "showRoleSelection" in panel
    assert "submitLabel" in panel
    assert "initialObjective" in panel
    assert "catalog?.roles" in composer
    assert "roleOptions" in composer
    assert "selectedRole" in composer
    assert "runtimeV3RoleDescription" in composer
    assert "agent_profile_id" in composer
    assert "agent_role" in composer
    for hardcoded_role in (
        "web_security_analyst",
        "cryptography_analyst",
        "runtime-v3-web-agent",
    ):
        assert hardcoded_role not in panel
        assert hardcoded_role not in scope
    assert '"nav.scope": "专业模式"' in i18n
    assert '"nav.scope": "Professional Mode"' in i18n
    assert '"nav.scope": "目标与授权"' not in i18n
    assert '"nav.scope": "Targets & Authorization"' not in i18n
    assert '"scope.createAndStart": "创建授权项目"' in i18n
    assert '"scope.createAndStart": "Create authorized project"' in i18n
    assert ".professional-task-panel" in styles
    assert ".runtime-v3-composer-bare" in styles
    assert ".scope-project-list {\n  grid-template-columns: minmax(0, 1fr);" in styles
    assert ".professional-task-panel > * {\n  min-width: 0;\n  max-width: 100%;" in styles
    assert "flex-direction: column;" in styles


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
    # Retired Host/DeepTest workspaces are no longer first-class console
    # workspaces.  Only Analytics needs the mission catalog for scope names;
    # Assets resolves its own engagement-scoped Runtime V3 run data.
    assert 'const taskWorkspaces = isAnalytics;' in query_state
    assert 'isDeepTest' not in query_state
    assert 'isHost' not in query_state
    assert "engagement_id" in api
    assert "view.actions" in panel
    assert "view.observations" in panel
    assert "view.claims" in panel


def test_runtime_v3_workspaces_restore_structured_ui_and_complete_i18n() -> None:
    component_paths = (
        WEB / "components" / "runtime-v3-runs-panel.tsx",
        WEB / "components" / "runtime-v3-run-composer.tsx",
        WEB / "components" / "runtime-v3-run-panel.tsx",
        WEB / "components" / "runtime-v3-cockpit-workspace.tsx",
        WEB / "features" / "cockpit" / "AgentCockpitPage.tsx",
        WEB / "features" / "tasks" / "TaskCenterPage.tsx",
        WEB / "features" / "reports" / "ReportsPage.tsx",
        WEB / "features" / "analytics" / "RuntimeV3AnalyticsPage.tsx",
        WEB / "features" / "assets" / "AssetsPage.tsx",
    )
    texts = {path: path.read_text(encoding="utf-8") for path in component_paths}
    i18n = (WEB / "i18n.tsx").read_text(encoding="utf-8")
    zh, en = i18n.split('  "en-US": {', 1)

    cockpit = texts[WEB / "features" / "cockpit" / "AgentCockpitPage.tsx"]
    tasks = texts[WEB / "features" / "tasks" / "TaskCenterPage.tsx"]
    reports = texts[WEB / "features" / "reports" / "ReportsPage.tsx"]
    run_panel = texts[WEB / "components" / "runtime-v3-run-panel.tsx"]
    composer = texts[WEB / "components" / "runtime-v3-run-composer.tsx"]

    assert "WorkspaceOverview" in cockpit
    assert "WorkspaceOverview" in tasks
    assert "WorkspaceOverview" in reports
    assert "ProjectScopeSwitcher" in tasks
    assert "ProjectScopeSwitcher" in reports
    assert "TaskScopeSwitcher" not in tasks
    assert "TaskScopeSwitcher" not in reports
    assert "ReactMarkdown" in run_panel
    assert "runtime-v3-run-hero" in run_panel
    assert "runtime-v3-form-section" in composer
    assert "runtime-v3-project-list" in tasks
    assert "runtime-v3-mission-list" not in tasks
    assert "missionTargetLabel" not in tasks
    assert "missionsTitle" not in tasks
    scope = (WEB / "features" / "scope" / "ScopePage.tsx").read_text(encoding="utf-8")
    assert "api.runtimeV3Runs(200)" in scope
    assert "latestRunByEngagement" in scope
    assert "projectStatus(" not in scope
    assert "phaseLabel(engagement.current_phase" not in scope
    assert "runtime-v3-markdown" in run_panel

    for path, text in texts.items():
        assert "useI18n" in text

    pattern = re.compile(r'\b[Lt]\("((?:runtimeV3|analytics|assets\.workspace)\.[^"]+)"')
    used_keys: set[str] = set()
    for text in texts.values():
        used_keys.update(pattern.findall(text))
    assert used_keys
    missing_zh = sorted(key for key in used_keys if f'"{key}"' not in zh)
    missing_en = sorted(key for key in used_keys if f'"{key}"' not in en)
    assert not missing_zh, f"missing zh-CN Runtime V3 labels: {missing_zh}"
    assert not missing_en, f"missing en-US Runtime V3 labels: {missing_en}"

    dynamic_keys = (
        "runtimeV3.status.succeeded",
        "runtimeV3.reportStatus.final",
        "runtimeV3.taskType.vulnerability_discovery",
        "runtimeV3.taskType.end_to_end_pentesting",
        "runtimeV3.environmentKind.platform_sandbox",
        "runtimeV3.approvalStatus.pending",
        "runtimeV3.evaluatorStatus.accepted",
        "runtimeV3.event.run_finished",
        "runtimeV3.event.context_compacted",
    )
    for key in dynamic_keys:
        assert f'"{key}"' in zh
        assert f'"{key}"' in en

    styles = (WEB / "styles" / "foundation.css").read_text(encoding="utf-8")
    for selector in (
        ".runtime-v3-runs-layout",
        ".runtime-v3-run-card.selected",
        ".runtime-v3-run-hero",
        ".runtime-v3-kpi-grid",
        ".runtime-v3-form-section",
        ".runtime-v3-record-card",
        ".runtime-v3-project-list",
        ".runtime-v3-markdown",
    ):
        assert selector in styles

    index = (WEB.parent / "index.html").read_text(encoding="utf-8")
    assert "NetSec Agent V3 Console" in index
    assert "NetSec Agent V2 Console" not in index


def test_task_center_default_project_filter_is_not_a_search_term() -> None:
    local_state = (WEB / "app" / "useConsoleLocalState.ts").read_text(encoding="utf-8")
    task_center = (WEB / "features" / "tasks" / "TaskCenterPage.tsx").read_text(
        encoding="utf-8"
    )
    workspace_elements = (WEB / "app" / "consoleWorkspaceElements.tsx").read_text(
        encoding="utf-8"
    )

    assert 'useState("all")' not in local_state
    assert 'useState("")' in local_state
    assert 'rawProjectFilter.toLowerCase() === "all"' in task_center
    assert 'runtimeV3.tasks.projectsNoMatch' in task_center
    assert 'ctx.setTaskCenterProjectFilter(engagementId)' not in workspace_elements


def test_settings_role_models_use_runtime_v3_catalog_not_legacy_roles() -> None:
    settings_page = (WEB / "features" / "settings" / "SettingsPage.tsx").read_text(
        encoding="utf-8"
    )
    model_sections = (
        WEB / "features" / "settings" / "model-settings-sections.tsx"
    ).read_text(encoding="utf-8")
    query_state = (WEB / "app" / "useConsoleQueryState.ts").read_text(
        encoding="utf-8"
    )
    api = (WEB / "api.ts").read_text(encoding="utf-8")
    settings_support = (
        WEB / "features" / "settings" / "settings-support.ts"
    ).read_text(encoding="utf-8")

    assert "runtimeV3ModelRoles" in settings_page
    assert "runtimeV3ModelRoles" in model_sections
    assert "runtimeV3.roles.group.core" in model_sections
    assert "runtimeV3.roles.group.domain" in model_sections
    assert "runtimeV3TaskTypeLabel" in model_sections
    assert "MODEL_AGENT_ROLES" not in settings_page
    assert "MODEL_AGENT_ROLES" not in model_sections
    assert "api.runtimeV3ModelRoles()" in query_state
    assert 'runtimeV3ModelRoles: () => requestJson("/model-provider/v3-roles")' in api
    assert "runtimeV3.role.${role}.label" in settings_support
    assert "settings-risk" not in settings_page
    assert "RiskModeSettings" not in settings_page


def test_runtime_v3_cockpit_restores_conversation_hierarchy_and_compact_composer() -> None:
    cockpit = (WEB / "features" / "cockpit" / "AgentCockpitPage.tsx").read_text(
        encoding="utf-8"
    )
    workspace = (WEB / "components" / "runtime-v3-cockpit-workspace.tsx").read_text(
        encoding="utf-8"
    )
    run_panel = (WEB / "components" / "runtime-v3-run-panel.tsx").read_text(
        encoding="utf-8"
    )
    composer = (WEB / "components" / "runtime-v3-run-composer.tsx").read_text(
        encoding="utf-8"
    )
    styles = (WEB / "styles" / "foundation.css").read_text(encoding="utf-8")

    assert "RuntimeV3CockpitWorkspace" in cockpit
    assert "AdvancedSection" in cockpit
    assert "RuntimeV3RunsPanel" in cockpit
    assert "RuntimeV3RunComposer" in workspace
    assert 'variant="embedded"' in workspace
    assert "runtime-v3-conversation-feed" in workspace
    assert "runtimeV3.cockpit.latestProgress" in workspace
    assert "runtimeV3ObservationKindLabel" in workspace
    assert "runtimeV3ObservationStatusLabel" in workspace
    assert "runtimeV3ObservationSummary" in workspace
    assert "runtimeV3ObservationSummary" in run_panel
    assert "runtimeV3ObservationTrustLabel" in run_panel
    assert "Collapse" in composer
    assert "runtime-v3-composer-advanced" in composer
    assert "runtimeV3.composer.defaultPackSummary" in composer
    assert "RuntimeV3RunComposer" in composer
    for selector in (
        ".runtime-v3-cockpit-layout",
        ".runtime-v3-conversation-feed",
        ".runtime-v3-cockpit-side",
        ".runtime-v3-composer-embedded",
        ".runtime-v3-markdown h1",
    ):
        assert selector in styles
    assert "grid-template-columns: minmax(0, 1fr)" in styles
    assert "min-width: min(270px, 100%)" in styles


def test_reports_metrics_and_run_details_derive_from_runtime_v3_projection() -> None:
    reports = (WEB / "features" / "reports" / "ReportsPage.tsx").read_text(
        encoding="utf-8"
    )
    run_panel = (WEB / "components" / "runtime-v3-run-panel.tsx").read_text(
        encoding="utf-8"
    )
    runs_panel = (WEB / "components" / "runtime-v3-runs-panel.tsx").read_text(
        encoding="utf-8"
    )

    assert "runtimeV3Runs(100, engagementId)" in reports
    assert "evidenceTotal" in reports
    assert "finalReports" in reports
    assert "RuntimeV3RunsPanel" in reports
    assert "showComposer={false}" in reports
    assert "runtime-v3-provenance-collapse" in run_panel
    assert "runtimeV3PackLabel" in run_panel
    assert "runtime-v3-runs-layout" in runs_panel
    assert 'variant="embedded"' in runs_panel
    assert "composerOpen" in runs_panel
