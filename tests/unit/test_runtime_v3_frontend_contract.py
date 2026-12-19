from __future__ import annotations

from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[2]
WEB = ROOT / "apps" / "web" / "src"


def _text(relative: str) -> str:
    return (WEB / relative).read_text(encoding="utf-8")


def test_r3_workbench_reuses_canonical_runtime_v3_surface() -> None:
    project_tasks = _text("features/project-tasks/ProjectTasksPage.tsx")
    agent_chat = _text("features/agent-chat/AgentChatPage.tsx")
    agent_chat_thread = _text("features/agent-chat/AgentChatThread.tsx")
    run_panel = _text("components/runtime-v3-run-panel.tsx")
    run_card = _text("components/product-run-card.tsx")
    types = _text("types/runtime-v3.ts")

    assert "RuntimeV3RunPanel" in project_tasks
    assert "ProductRunCard" in project_tasks
    assert "ProductAgentTree" in project_tasks
    assert "ProductRunCard" in agent_chat_thread
    assert "ProductContextInspector" in agent_chat
    assert "ProductDecisionPanel" in agent_chat
    assert "ProductAgentTree" in agent_chat
    assert "runtime_v3_run_id" not in project_tasks
    assert "view.actions" in run_panel
    assert "view.observations" in run_panel
    assert "view.approvals" in run_panel
    assert "view.evaluator_feedback" in run_panel
    assert "{run.evidence_count}" in run_card
    assert "approvals: RuntimeV3Approval[]" in types
    assert "evaluator_feedback: RuntimeV3EvaluatorFeedback[]" in types
    for forbidden in ("obligation_id", "coverage_debt", "settlement", "hypothesis_id"):
        assert forbidden not in project_tasks.casefold()


def test_legacy_workbench_pages_are_removed_and_routes_redirect() -> None:
    router = _text("product/workspace-router.tsx")
    workspaces = _text("product/workspaces.ts")
    elements = _text("app/consoleWorkspaceElements.tsx")

    for retired in (
        "features/cockpit/AgentCockpitPage.tsx",
        "features/scope/ScopePage.tsx",
        "features/scope/ProfessionalTaskPanel.tsx",
        "features/tasks/TaskCenterPage.tsx",
        "features/tasks/task-center-support.tsx",
        "components/runtime-v3-cockpit-workspace.tsx",
        "features/host/HostPage.tsx",
        "features/deeptest/DeepTestPage.tsx",
    ):
        assert not (WEB / retired).exists(), retired
    assert 'path="/agent" element={elements.agent_chat}' in router
    assert 'path="/professional" element={elements.professional}' in router
    assert 'path="/project-tasks" element={elements.project_tasks}' in router
    assert 'path="/scope" element={<Navigate to="/professional" replace />}' in router
    assert 'path="/tasks" element={<Navigate to="/project-tasks" replace />}' in router
    assert 'path="/runtime" element={<Navigate to="/project-tasks" replace />}' in router
    assert 'path="/task-center" element={<Navigate to="/project-tasks" replace />}' in router
    assert 'path="/host" element={<Navigate to="/project-tasks" replace />}' in router
    assert 'path="/deeptest" element={<Navigate to="/analytics" replace />}' in router
    for workspace_id in ("agent_chat", "professional", "project_tasks"):
        assert f'id: "{workspace_id}"' in workspaces
    for retired_id in ('id: "cockpit"', 'id: "scope"', 'id: "runtime"', 'id: "host"'):
        assert retired_id not in workspaces
    assert "AgentChatPage" in elements
    assert "ProfessionalModePage" in elements
    assert "ProjectTasksPage" in elements
    assert "ScopePage" not in elements
    assert "TaskCenterPage" not in elements
    assert "AgentCockpitPage" not in elements


def test_assets_and_analytics_consume_runtime_v3_not_legacy_apis() -> None:
    assets = _text("features/assets/AssetsPage.tsx")
    analytics = _text("features/analytics/RuntimeV3AnalyticsPage.tsx")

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
    workspaces = _text("product/workspaces.ts")
    router = _text("product/workspace-router.tsx")
    settings = _text("features/settings/SettingsPage.tsx")
    settings_sections = _text("features/settings/settings-sections.tsx")
    settings_support = _text("features/settings/settings-support.ts")
    i18n = _text("i18n.tsx")
    r3_locale = _text("locales/r3Product.ts")

    assert 'path: "/agent"' in workspaces
    assert 'path: "/professional"' in workspaces
    assert 'path: "/projects"' in workspaces
    assert 'path: "/project-tasks"' in workspaces
    assert 'path="/analytics" element={elements.analytics}' in router
    assert (WEB / "components" / "project-scope-switcher.tsx").exists()
    assert not (WEB / "components" / "task-scope-switcher.tsx").exists()
    assert '"nav.agentChat": "Agent 对话"' in i18n
    assert '"nav.professional": "专业模式"' in i18n
    assert '"nav.projectTasks": "项目任务"' in i18n
    assert '"nav.cockpit":' not in i18n
    assert '"nav.scope":' not in i18n
    assert '"nav.runtime":' not in i18n
    assert "任务中心" not in i18n
    assert "任务中心" not in _text("locales/generated.ts")
    assert "Task Center" not in i18n
    assert '"r3.projects.title": "项目管理"' in r3_locale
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
        WEB / "features" / "settings" / "subagent-settings.tsx",
        WEB / "features" / "settings" / "GovernancePanel.tsx",
        WEB / "features" / "settings" / "IntelligenceGovernancePanel.tsx",
        WEB / "features" / "settings" / "ArchivedConversationsCard.tsx",
        WEB / "features" / "settings" / "ProjectMemoryCard.tsx",
    ):
        assert not retired_file.exists(), str(retired_file)


def test_v2_compatibility_facade_is_deleted() -> None:
    route = (
        ROOT
        / "services"
        / "control_plane"
        / "netsec_control_plane"
        / "route_runtime_v3.py"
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
    form = _text("features/professional/ProfessionalTaskForm.tsx")
    uploader = _text("features/professional/ProfessionalPackageUpload.tsx")
    support = _text("features/professional/professional-support.ts")
    api = _text("api.ts")
    route = (
        ROOT
        / "services"
        / "control_plane"
        / "netsec_control_plane"
        / "route_runtime_v3.py"
    ).read_text(encoding="utf-8")

    assert "runtimeV3Catalog" in api
    assert 'prefix="/runtime-v3"' in route
    assert "/engagements/{engagement_id}/catalog" in route
    assert "/engagements/{engagement_id}/packages:upload" in route
    assert "RuntimeV3CatalogResponse" in route
    assert "RuntimeV3PackageInstallResponse" in route
    for field in (
        "catalog.task_types",
        "catalog.presets",
        "catalog.target_contexts",
        "catalog.continuity_modes",
        "catalog.delivery_modes",
        "catalog.adapters",
        "catalog.environments",
        "catalog.roles",
        "catalog.capability_packs",
    ):
        assert field in form
    assert "allowedPackIds" in form
    assert "form.getFieldsValue(true)" in form
    assert "forceRender: true" in form
    assert "resourceOptions.policy" in support
    assert "uploadRuntimeV3TaskPackage" in uploader
    assert "catalog.task_package_enabled" in form
    assert "DEFAULT_PRESETS" not in form
    assert "DEFAULT_DELIVERY_MODES" not in form
    for forbidden in (
        'task_type === "cloud"',
        'task_type === "osint"',
        'task_type === "pwn"',
        "tool_sequence",
        "workflow_steps",
        "web_security_analyst",
        "cryptography_analyst",
        "runtime-v3-web-agent",
    ):
        assert forbidden not in form
    assert "RuntimeV3RunComposer" not in _text("components/runtime-v3-runs-panel.tsx")


def test_professional_mode_requires_project_and_versions_configuration() -> None:
    page = _text("features/professional/ProfessionalModePage.tsx")
    form = _text("features/professional/ProfessionalTaskForm.tsx")
    tracking = _text("features/professional/ProfessionalTaskTracking.tsx")
    i18n = _text("i18n.tsx")
    styles = _text("styles/r3-product.css")

    assert "if (!currentProjectId)" in page
    assert "ProductProjectContextBar" in page
    assert "productApi.createProject(" not in page
    assert "productApi.createProjectWorkSession" in page
    assert "productApi.updateWorkSession" in page
    assert "productApi.startWorkSessionRun" in page
    assert "initialSession" in page
    assert "ProductEvaluatorTrace" in tracking
    assert "RuntimeV3RunPanel" in tracking
    assert "evaluator_required" in page
    assert "allowedPackIds" in form
    assert "environmentOptions" in form
    assert "evaluatorBlocked" in form
    assert "DEFAULT_PRESETS" not in form
    assert "DEFAULT_DELIVERY_MODES" not in form
    assert '"nav.professional": "专业模式"' in i18n
    assert '"nav.professional": "Professional Mode"' in i18n
    assert ".r3-professional-layout" in styles
    assert ".r3-auth-confirm-card" in styles


def test_react_spa_static_files_is_a_callable_static_files_subclass() -> None:
    from fastapi.staticfiles import StaticFiles

    from netsec_control_plane.console_asset_routes import _ReactSpaStaticFiles

    assert issubclass(_ReactSpaStaticFiles, StaticFiles)


def test_run_panel_projects_provenance_and_downloads_artifacts() -> None:
    panel = _text("components/runtime-v3-run-panel.tsx")
    evaluator_trace = _text("components/product-evaluator-trace.tsx")
    types = _text("types/runtime-v3.ts")

    assert "downloadRuntimeV3Artifact" in panel
    assert "downloadRuntimeV3Artifact" in evaluator_trace
    assert "downloadRunReportMarkdown" in panel
    assert 'view.report.status === "final"' in panel
    assert "item.artifact_id" in panel
    assert "view.actions" in panel
    assert "view.observations" in panel
    assert "view.claims" in panel
    assert "artifact_id: string" in types
    assert "download_uri: string" in types
    assert "harness_metrics?: RuntimeV3HarnessMetrics | null" in types


def test_runtime_v3_workspaces_restore_structured_ui_and_complete_i18n() -> None:
    component_paths = (
        WEB / "components" / "product-project-context-bar.tsx",
        WEB / "components" / "product-run-card.tsx",
        WEB / "components" / "product-agent-tree.tsx",
        WEB / "components" / "product-context-inspector.tsx",
        WEB / "components" / "product-decision-panel.tsx",
        WEB / "components" / "product-evaluator-trace.tsx",
        WEB / "components" / "runtime-v3-run-panel.tsx",
        WEB / "components" / "runtime-v3-runs-panel.tsx",
        WEB / "features" / "agent-chat" / "AgentChatPage.tsx",
        WEB / "features" / "agent-chat" / "AgentAuthorizationCard.tsx",
        WEB / "features" / "agent-chat" / "AgentChatSessionList.tsx",
        WEB / "features" / "agent-chat" / "AgentChatThread.tsx",
        WEB / "features" / "professional" / "ProfessionalModePage.tsx",
        WEB / "features" / "professional" / "ProfessionalTaskForm.tsx",
        WEB / "features" / "professional" / "ProfessionalPackageUpload.tsx",
        WEB / "features" / "professional" / "ProfessionalSessionList.tsx",
        WEB / "features" / "professional" / "ProfessionalTaskTracking.tsx",
        WEB / "features" / "projects" / "ProjectManagementPage.tsx",
        WEB / "features" / "projects" / "ProjectFormDrawer.tsx",
        WEB / "features" / "projects" / "ProjectResourcePolicyDrawer.tsx",
        WEB / "features" / "project-tasks" / "ProjectTasksPage.tsx",
        WEB / "features" / "reports" / "ReportsPage.tsx",
        WEB / "features" / "analytics" / "RuntimeV3AnalyticsPage.tsx",
        WEB / "features" / "assets" / "AssetsPage.tsx",
    )
    texts = {path: path.read_text(encoding="utf-8") for path in component_paths}
    i18n = _text("i18n.tsx")
    r3_locale = _text("locales/r3Product.ts")
    zh, en = i18n.split('  "en-US": {', 1)
    r3_zh, r3_en = r3_locale.split("export const R3_PRODUCT_EN", 1)

    for path, text in texts.items():
        assert "useI18n" in text, str(path)

    pattern = re.compile(
        r'\b[Lt]\("((?:r3|runtimeV3|analytics|assets\.workspace)\.[^"]+)"'
    )
    used_keys: set[str] = set()
    for text in texts.values():
        used_keys.update(pattern.findall(text))
    assert used_keys
    missing_zh = sorted(
        key for key in used_keys
        if (f'"{key}"' not in r3_zh if key.startswith("r3.") else f'"{key}"' not in zh)
    )
    missing_en = sorted(
        key for key in used_keys
        if (f'"{key}"' not in r3_en if key.startswith("r3.") else f'"{key}"' not in en)
    )
    assert not missing_zh, f"missing zh-CN labels: {missing_zh}"
    assert not missing_en, f"missing en-US labels: {missing_en}"

    static_r3_keys = (
        "r3.professional.preset.assessment",
        "r3.professional.delivery.evaluator",
        "r3.professional.continuity.sustained",
        "r3.professional.targetContext.lab",
        "r3.risk.open_mode",
    )
    for key in static_r3_keys:
        assert f'"{key}"' in r3_zh
        assert f'"{key}"' in r3_en
    for key in (
        "runtimeV3.status.succeeded",
        "runtimeV3.reportStatus.final",
        "runtimeV3.taskType.vulnerability_discovery",
        "runtimeV3.environmentKind.platform_sandbox",
        "runtimeV3.approvalStatus.pending",
        "runtimeV3.evaluatorStatus.accepted",
        "runtimeV3.event.run_finished",
    ):
        assert f'"{key}"' in zh
        assert f'"{key}"' in en

    styles = _text("styles/foundation.css")
    r3_styles = _text("styles/r3-product.css")
    for selector in (
        ".runtime-v3-runs-layout",
        ".runtime-v3-run-card.selected",
        ".runtime-v3-run-hero",
        ".runtime-v3-kpi-grid",
        ".runtime-v3-record-card",
        ".runtime-v3-markdown",
    ):
        assert selector in styles
    for selector in (".r3-professional-layout", ".r3-project-list-panel"):
        assert selector in r3_styles
    r3_styles = _text("styles/r3-product.css")
    for selector in (
        ".r3-project-context-bar",
        ".r3-agent-layout",
        ".r3-auth-confirm-card",
        ".r3-professional-layout",
        ".r3-task-filters",
        ".r3-agent-tree",
        ".r3-evaluator-trace",
    ):
        assert selector in r3_styles

    index = (WEB.parent / "index.html").read_text(encoding="utf-8")
    assert "NetSec Agent V3 Console" in index
    assert "NetSec Agent V2 Console" not in index


def test_project_tasks_are_project_scoped_backend_paginated_and_not_global_search() -> None:
    local_state = _text("app/useConsoleLocalState.ts")
    tasks = _text("features/project-tasks/ProjectTasksPage.tsx")
    workspace_elements = _text("app/consoleWorkspaceElements.tsx")

    assert "taskCenterProjectFilter" not in local_state
    assert "taskCenterProjectFilter" not in workspace_elements
    assert "productApi.getProjectTasks(currentProjectId, filters)" in tasks
    assert "offset: page * PAGE_SIZE" in tasks
    assert "Pagination" in tasks
    assert "setPage" in tasks
    assert "runtimeV3Runs(" not in tasks
    assert "ProductProjectContextBar" in tasks


def test_settings_role_models_use_runtime_v3_catalog_not_legacy_roles() -> None:
    settings_page = _text("features/settings/SettingsPage.tsx")
    model_sections = _text("features/settings/model-settings-sections.tsx")
    query_state = _text("app/useConsoleQueryState.ts")
    api = _text("api.ts")
    settings_support = _text("features/settings/settings-support.ts")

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


def test_agent_chat_confirms_authorization_before_first_run() -> None:
    page = _text("features/agent-chat/AgentChatPage.tsx")
    auth_card = _text("features/agent-chat/AgentAuthorizationCard.tsx")
    styles = _text("styles/r3-product.css")

    assert "productApi.createWorkSession" in page
    assert "productApi.getWorkSession" in page
    assert "productApi.startWorkSessionRun" in page
    assert "pendingObjective" in page
    assert "disabled={!currentProjectId}" in auth_card
    assert "directRunAvailable" in page
    assert "sessionProjectId === currentProjectId" in page
    assert 'preset_id: "main"' in page
    assert "ProductProjectContextBar" in page
    assert "ProductContextInspector" in page
    assert "ProductDecisionPanel" in page
    assert "ProductAgentTree" in page
    assert "writeProfessionalDraft" in page
    assert "productApi.createProject" not in page
    assert "api.createEngagement" not in page
    for forbidden in ("tool_sequence", "workflow_steps", "command_parser", "argv"):
        assert forbidden not in page.casefold()
    for selector in (".r3-agent-layout", ".r3-auth-confirm-card", ".r3-agent-tree"):
        assert selector in styles


def test_r3_frontend_modules_stay_under_mechanical_limits() -> None:
    limits = {
        "features/agent-chat/AgentChatPage.tsx": 420,
        "features/agent-chat/AgentAuthorizationCard.tsx": 120,
        "features/agent-chat/AgentChatSessionList.tsx": 100,
        "features/agent-chat/AgentChatThread.tsx": 140,
        "features/professional/ProfessionalModePage.tsx": 420,
        "features/professional/ProfessionalTaskForm.tsx": 400,
        "features/professional/ProfessionalPackageUpload.tsx": 110,
        "features/professional/ProfessionalSessionList.tsx": 120,
        "features/professional/ProfessionalTaskTracking.tsx": 150,
        "features/projects/ProjectManagementPage.tsx": 480,
        "features/projects/ProjectFormDrawer.tsx": 250,
        "features/projects/ProjectResourcePolicyDrawer.tsx": 190,
        "features/project-tasks/ProjectTasksPage.tsx": 360,
        "components/product-project-context-bar.tsx": 120,
        "components/product-run-card.tsx": 100,
        "components/product-agent-tree.tsx": 130,
        "components/product-context-inspector.tsx": 150,
        "components/product-decision-panel.tsx": 120,
        "components/product-evaluator-trace.tsx": 100,
    }
    for relative, limit in limits.items():
        lines = _text(relative).splitlines()
        assert len(lines) <= limit, (
            f"{relative} grew to {len(lines)} lines; extract a focused component"
        )


def test_project_management_edits_authorization_without_starting_runs() -> None:
    page = _text("features/projects/ProjectManagementPage.tsx")
    form = _text("features/projects/ProjectFormDrawer.tsx")
    resource_drawer = _text("features/projects/ProjectResourcePolicyDrawer.tsx")

    assert "productApi.createProject" in page
    assert "productApi.updateProject" in page
    assert "new_roots: values.newTargets" in page
    assert "productApi.expandProjectScope" not in page
    assert "startWorkSessionRun" not in page
    assert "productApi.resourceOptions" in page
    assert "productApi.updateResourcePolicy" in page
    assert "ProductProjectContextBar" in page
    assert "readModelQuery" in page
    assert "snapshotsQuery" in page
    assert "selection.mode === \"allowlist\" ? selection.ids || [] : []" in resource_drawer
    assert "new_targets" in form
    assert "form.getFieldsValue(true)" in form
    assert "forceRender: true" in form
    assert "auto_approve_candidates" in form
    assert "measured_samples" in _text("components/runtime-v3-run-panel.tsx")
    assert "measured_samples" in _text("components/product-context-inspector.tsx")


def test_r3_product_workspaces_do_not_fetch_legacy_engagement_catalog() -> None:
    query_state = _text("app/useConsoleQueryState.ts")
    refresh = _text("app/useConsoleDataRefresh.ts")

    assert "isRuntimeV3ProductWorkspace(activeWorkspace)" in query_state
    assert "needsLegacyEngagements" in query_state
    assert "isRuntimeV3ProductWorkspace(activeWorkspace)" in refresh
    assert "legacyEngagements" in refresh


def test_reports_metrics_and_run_details_derive_from_runtime_v3_projection() -> None:
    reports = _text("features/reports/ReportsPage.tsx")
    run_panel = _text("components/runtime-v3-run-panel.tsx")
    runs_panel = _text("components/runtime-v3-runs-panel.tsx")

    assert "runtimeV3Runs(100, engagementId)" in reports
    assert "evidenceTotal" in reports
    assert "finalReports" in reports
    assert "RuntimeV3RunsPanel" in reports
    assert "runtime-v3-provenance-collapse" in run_panel
    assert "runtimeV3PackLabel" in run_panel
    assert "runtime-v3-runs-layout" in runs_panel
    assert "RuntimeV3RunComposer" not in runs_panel
