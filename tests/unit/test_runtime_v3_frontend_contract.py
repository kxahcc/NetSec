from __future__ import annotations

import re
import sys
from pathlib import Path

from fastapi.staticfiles import StaticFiles


ROOT = Path(__file__).resolve().parents[2]
WEB = ROOT / "apps" / "web" / "src"
CONTROL = ROOT / "services" / "control_plane" / "netsec_control_plane"
sys.path.insert(0, str(ROOT / "services" / "control_plane"))


def _read(relative: str) -> str:
    return (WEB / relative).read_text(encoding="utf-8")


def test_product_navigation_is_project_and_v3_workspace_scoped() -> None:
    workspaces = _read("product/workspaces.ts")
    ids = set(re.findall(r'\bid:\s*"([a-z_]+)"', workspaces))
    assert ids == {
        "agent_chat",
        "professional",
        "projects",
        "project_tasks",
        "assets",
        "analytics",
        "reports",
        "mcp",
        "knowledge",
        "skills",
        "settings",
    }
    assert "host" not in ids and "deeptest" not in ids
    assert "task-center" not in ids

    router = _read("product/workspace-router.tsx")
    assert '<Route path="/host" element={<Navigate to="/project-tasks" replace />} />' in router
    assert '<Route path="/deeptest" element={<Navigate to="/analytics" replace />} />' in router
    assert '<Route path="/tasks" element={<Navigate to="/project-tasks" replace />} />' in router
    assert '<Route path="/scope" element={<Navigate to="/professional" replace />} />' in router


def test_frontend_contract_barrel_exports_only_v3_types() -> None:
    barrel = _read("types.ts")
    exports = set(re.findall(r'export \* from "\./([^"]+)";', barrel))
    assert exports == {
        "types/system",
        "types/tools",
        "types/knowledge-skills",
        "types/product-v3",
        "types/runtime-v3",
    }
    for retired in (
        "types/framework.ts",
        "types/host-reports.ts",
        "types/missions.ts",
        "types/runtime.ts",
        "product/model-agent-roles.ts",
        "product/stage-labels.ts",
    ):
        assert not (WEB / retired).exists(), retired


def test_api_clients_expose_no_retired_execution_or_v2_resource_routes() -> None:
    api = _read("api.ts")
    product_api = _read("product/product-api.ts")
    for source in (api, product_api):
        for forbidden in (
            '"/engagements',
            '"/missions',
            "agent-runtime",
            "channelJournal",
            "webTraffic",
            "engagementAnalytics",
            "createEngagement",
        ):
            assert forbidden not in source, forbidden

    assert "/runtime-v3/projects" in product_api
    assert "/runtime-v3/work-sessions" in product_api
    assert "/runtime-v3/runs" in api
    assert "/model-provider/v3-roles" in api
    assert "/model-provider/models" in api
    assert "materials:upload" in api
    assert "materials:git" in api


def test_structured_workspaces_use_project_work_session_and_run_contracts() -> None:
    projects = _read("features/projects/ProjectManagementPage.tsx")
    assert "productApi.createProject(" in projects
    assert "productApi.updateProject(" in projects
    assert "startProjectWorkSessionRun" not in projects
    assert "createProjectWorkSession" not in projects

    professional = _read("features/professional/ProfessionalModePage.tsx")
    assert "productApi.createProjectWorkSession(" in professional
    assert "productApi.startWorkSessionRun(" in professional
    assert "beginCreateProject" not in professional

    agent_chat = _read("features/agent-chat/AgentChatPage.tsx")
    assert "productApi.createWorkSession(" in agent_chat
    assert "AgentAuthorizationCard" in agent_chat
    assert "onConfirm={() => void confirmRun()}" in agent_chat
    assert "directRunAvailable" in agent_chat

    tasks = _read("features/project-tasks/ProjectTasksPage.tsx")
    assert "productApi.getProjectTasks(currentProjectId, filters)" in tasks
    assert "RuntimeV3RunPanel" in tasks
    assert "shortStatusLabel" not in tasks


def test_assets_analytics_and_reports_use_runtime_v3_projections() -> None:
    assets = _read("features/assets/AssetsPage.tsx")
    analytics = _read("features/analytics/RuntimeV3AnalyticsPage.tsx")
    reports = _read("features/reports/ReportsPage.tsx")

    assert "productApi.getProjectReadModel(" in assets
    assert "readModel.coverage" in assets
    assert "api.runtimeV3Runs(100, projectId)" in analytics
    assert "api.runtimeV3Run(selectedRunId)" in analytics
    assert "harness_metrics" in analytics
    assert "productApi.getRunAgentTree(" in analytics
    assert "productApi.getProjectReadModel(" in reports
    assert "dossier" in reports

    for relative, source in (
        ("features/assets/AssetsPage.tsx", assets),
        ("features/analytics/RuntimeV3AnalyticsPage.tsx", analytics),
        ("features/reports/ReportsPage.tsx", reports),
    ):
        for retired in (
            "api.engagementAnalytics",
            "api.channelJournal",
            "api.webTraffic",
            "api.createEngagement",
            "engagementId",
        ):
            assert retired not in source, (relative, retired)


def test_settings_use_v3_roles_and_real_tool_layers() -> None:
    controller = _read("features/settings/use-settings-controller.ts")
    assert "api.runtimeV3ModelRoles()" in controller
    assert "useMcpConnectorController" in controller
    mcp_controller = _read("features/mcp/use-mcp-controller.ts")
    assert "api.mcpConnectors()" in mcp_controller
    assert "api.toolInventory(" in controller or "api.toolInventory()" in _read("features/settings/tool-runtime-settings.tsx")

    tools = _read("features/settings/tool-runtime-settings.tsx")
    assert '"agent_builtin"' in tools
    assert '"native_adapter"' in tools
    assert '"external_mcp"' in tools
    for retired in ('"kali_binary"', '"local_integration"', '"platform_service"'):
        assert retired not in tools

    sections = _read("features/settings/settings-sections.tsx")
    assert "maintenance_dispatcher" not in sections
    assert "settings.runtimeV3KernelDetail" in sections

    knowledge = _read("features/settings/runtime-knowledge-backends-settings.tsx")
    vector = _read("features/settings/runtime-vector-reranker-settings.tsx")
    assert ".sql_graph" not in knowledge
    assert ".vector_index.schema" not in vector


def test_global_resource_pages_share_project_binding_surface() -> None:
    workspaces = _read("product/workspaces.ts")
    assert 'id: "mcp"' in workspaces
    router = _read("product/workspace-router.tsx")
    assert 'path="/mcp"' in router
    mcp_page = _read("features/mcp/McpCatalogPage.tsx")
    assert "useMcpConnectorController" in mcp_page
    assert "McpConnectorSettings" in mcp_page
    assert "ProjectResourceBindingPanel" in mcp_page
    assert "useProjectResourceBindings" in _read("product/use-project-resource-bindings.ts")
    assert "productApi.resourceOptions(" in _read("product/use-project-resource-bindings.ts")
    assert "ProjectResourceBindingPanel" in _read("features/skills/SkillsPage.tsx")
    assert "ProjectResourceBindingPanel" in _read("features/knowledge/KnowledgePage.tsx")


def test_knowledge_retrieval_settings_expose_bm25_default_and_hybrid_opt_in() -> None:
    runtime_data = _read("features/settings/runtime-data-settings.tsx")
    settings_page = _read("features/settings/SettingsPage.tsx")
    locale = _read("locales/runtimeKnowledge.ts")

    assert "retrievalTab" in runtime_data
    assert 'saveMutation.mutate("retrieval")' in runtime_data
    assert "settings.knowledgeRetrieval.strategy" in runtime_data
    assert 'value: "bm25"' in runtime_data
    assert 'value: "hybrid"' in runtime_data
    assert "activeRetrieval?.semantic_enabled" in runtime_data
    assert "activeRetrieval?.reranker_enabled" in runtime_data
    assert "activeRetrieval?.external_search_enabled" in runtime_data
    assert "retrievalStrategy" in settings_page
    assert "settings.knowledgeRetrieval.bm25Summary" in settings_page
    assert "settings.knowledgeRetrieval.bm25" in locale
    assert "settings.knowledgeRetrieval.hybrid" in locale


def test_react_spa_static_files_class_is_callable_and_owns_client_routes() -> None:
    sys.path.insert(0, str(CONTROL))
    from netsec_control_plane.console_static import (  # noqa: PLC0415
        CONSOLE_ENTRY_PATHS,
        _ReactSpaStaticFiles,
    )

    assert issubclass(_ReactSpaStaticFiles, StaticFiles)
    assert {"agent", "professional", "projects", "project-tasks", "assets", "analytics", "reports", "settings"} <= set(
        CONSOLE_ENTRY_PATHS
    )
    assert {"host", "deeptest", "tasks", "task-center"} <= set(CONSOLE_ENTRY_PATHS)


def test_r3_frontend_pages_stay_under_mechanical_limits() -> None:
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
        "features/projects/ProjectMaterialsPanel.tsx": 320,
        "features/project-tasks/ProjectTasksPage.tsx": 360,
        "components/product-project-context-bar.tsx": 120,
        "components/product-run-card.tsx": 100,
        "components/product-agent-tree.tsx": 130,
        "components/product-context-inspector.tsx": 150,
        "components/product-decision-panel.tsx": 120,
        "components/product-evaluator-trace.tsx": 100,
    }
    for relative, limit in limits.items():
        lines = _read(relative).splitlines()
        assert len(lines) <= limit, (
            f"{relative} grew to {len(lines)} lines; extract a focused component"
        )


def test_run_panel_projects_provenance_and_downloads_artifacts() -> None:
    panel = _read("components/runtime-v3-run-panel.tsx")
    evaluator_trace = _read("components/product-evaluator-trace.tsx")
    types = _read("types/runtime-v3.ts")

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


def test_runtime_v3_workspaces_have_complete_i18n_and_structure() -> None:
    component_paths = (
        "components/product-project-context-bar.tsx",
        "components/product-run-card.tsx",
        "components/product-agent-tree.tsx",
        "components/product-context-inspector.tsx",
        "components/product-decision-panel.tsx",
        "components/product-evaluator-trace.tsx",
        "components/runtime-v3-run-panel.tsx",
        "components/runtime-v3-runs-panel.tsx",
        "features/agent-chat/AgentChatPage.tsx",
        "features/agent-chat/AgentAuthorizationCard.tsx",
        "features/agent-chat/AgentChatSessionList.tsx",
        "features/agent-chat/AgentChatThread.tsx",
        "features/professional/ProfessionalModePage.tsx",
        "features/professional/ProfessionalTaskForm.tsx",
        "features/professional/ProfessionalPackageUpload.tsx",
        "features/professional/ProfessionalSessionList.tsx",
        "features/professional/ProfessionalTaskTracking.tsx",
        "features/projects/ProjectManagementPage.tsx",
        "features/projects/ProjectFormDrawer.tsx",
        "features/projects/ProjectResourcePolicyDrawer.tsx",
        "features/project-tasks/ProjectTasksPage.tsx",
        "features/reports/ReportsPage.tsx",
        "features/analytics/RuntimeV3AnalyticsPage.tsx",
        "features/assets/AssetsPage.tsx",
    )
    texts = {relative: _read(relative) for relative in component_paths}
    i18n = _read("i18n.tsx")
    r3_locale = _read("locales/r3Product.ts")
    zh, en = i18n.split('  "en-US": {', 1)
    r3_zh, r3_en = r3_locale.split("export const R3_PRODUCT_EN", 1)

    for relative, text in texts.items():
        assert "useI18n" in text, relative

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

    for key in (
        "r3.professional.preset.assessment",
        "r3.professional.delivery.evaluator",
        "r3.professional.continuity.sustained",
        "r3.professional.targetContext.lab",
        "r3.risk.open_mode",
    ):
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

    styles = _read("styles/foundation.css")
    for selector in (
        ".runtime-v3-runs-layout",
        ".runtime-v3-run-card.selected",
        ".runtime-v3-run-hero",
        ".runtime-v3-kpi-grid",
        ".runtime-v3-record-card",
        ".runtime-v3-markdown",
    ):
        assert selector in styles
    r3_styles = _read("styles/r3-product.css")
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


def test_model_catalog_and_project_materials_are_product_driven() -> None:
    route_fields = _read("features/settings/model-route-fields.tsx")
    settings = _read("features/settings/model-settings-sections.tsx")
    controller = _read("features/settings/use-settings-controller.ts")
    projects = _read("features/projects/ProjectManagementPage.tsx")
    materials = _read("features/projects/ProjectMaterialsPanel.tsx")
    run_panel = _read("components/runtime-v3-run-panel.tsx")

    assert "api.modelProviderModels(" in route_fields
    assert "selectedCatalog.context_window_tokens" in route_fields
    assert "input_cost_per_million" in route_fields
    assert "catalogUnlisted" in route_fields
    assert "settings.roles.reasoningEffort" in settings
    assert "settings.roles.search" in settings
    assert "reasoning_effort: blankToNull(roleModelForm.reasoningEffort)" in controller
    assert "ProjectMaterialsPanel" in projects
    assert "api.projectMaterials(" in materials
    assert "api.uploadProjectMaterial(" in materials
    assert "api.importProjectGitMaterial(" in materials
    assert "formatRuntimeV3Bytes" in materials
    assert "summary.project_materials" in run_panel


def test_project_tasks_are_project_scoped_backend_paginated_and_not_global_search() -> None:
    tasks = _read("features/project-tasks/ProjectTasksPage.tsx")
    assert "productApi.getProjectTasks(currentProjectId, filters)" in tasks
    assert "offset: page * PAGE_SIZE" in tasks
    assert "Pagination" in tasks
    assert "setPage" in tasks
    assert "runtimeV3Runs(" not in tasks
    assert "ProductProjectContextBar" in tasks


def test_professional_form_is_catalog_driven_and_has_no_domain_workflows() -> None:
    page = _read("features/professional/ProfessionalModePage.tsx")
    form = _read("features/professional/ProfessionalTaskForm.tsx")
    agent_chat = _read("features/agent-chat/AgentChatPage.tsx")
    auth_card = _read("features/agent-chat/AgentAuthorizationCard.tsx")
    projects = _read("features/projects/ProjectManagementPage.tsx")

    assert "productApi.createProject(" in projects
    assert "productApi.updateProject(" in projects
    assert "startWorkSessionRun" not in projects
    assert "productApi.createProject(" not in page
    assert "if (!currentProjectId)" in page
    assert "productApi.createProjectWorkSession" in page
    assert "productApi.startWorkSessionRun" in page
    assert "productApi.createProjectWorkSession" not in agent_chat
    assert "productApi.startWorkSessionRun" in agent_chat
    assert "pendingObjective" in agent_chat
    assert "AgentAuthorizationCard" in agent_chat
    assert "disabled={!currentProjectId}" in auth_card
    for catalog_field in (
        "catalog.presets",
        "catalog.target_contexts",
        "catalog.continuity_modes",
        "catalog.delivery_modes",
        "catalog.adapters",
        "catalog.environments",
        "catalog.roles",
    ):
        assert catalog_field in form
    assert "DEFAULT_PRESETS" not in form
    assert "DEFAULT_DELIVERY_MODES" not in form
    for forbidden in ("tool_sequence", "workflow_steps", "command_parser", "argv"):
        assert forbidden not in form.casefold()
