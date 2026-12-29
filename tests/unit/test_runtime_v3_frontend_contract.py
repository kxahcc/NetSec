from __future__ import annotations

import json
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
        "resources",
        "knowledge",
        "skills",
        "onboarding",
        "settings",
    }
    assert "host" not in ids and "deeptest" not in ids
    assert "task-center" not in ids

    router = _read("product/workspace-router.tsx")
    navigation = _read("product/workspace-navigation.ts")
    assert "LEGACY_WORKSPACE_IDS" not in navigation
    assert "pathAliases" not in navigation
    for retired in (
        "/host",
        "/deeptest",
        "/tasks",
        "/task-center",
        "/scope",
        "/runtime",
        "/asset",
        "/report",
        "/validation",
        "/settings/model",
        "/settings/validation",
    ):
        assert f'<Route path="{retired}"' not in router, retired


def test_frontend_contract_barrel_exports_only_v3_types() -> None:
    barrel = _read("types.ts")
    exports = set(re.findall(r'export \* from "\./([^"]+)";', barrel))
    assert exports == {
        "types/system",
        "types/tools",
        "types/knowledge-skills",
        "types/product-v3",
        "types/runtime-v3",
        "types/operator-tools",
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
    assert "productApi.getProjectOverview(" in assets
    assert "productApi.getProjectReadModel(" in assets
    assert "productApi.getProjectRelations(" in assets
    assert "api.runtimeV3Runs(" not in assets
    assert "r4.assets.filterCapability" in assets
    assert "r4.assets.filterEvidence" in assets
    assert "r4.assets.filterCoverageState" in assets
    assert "r4.assets.filterPerspective" in assets
    assert "activePerspective" in assets
    assert "allPerspectiveResultKinds" in assets
    assert "allPerspectiveSurfaces" in assets
    assert "!allPerspectiveResultKinds.has(kind)" in assets
    assert "!allPerspectiveSurfaces.has(item.surface)" in assets
    assert "result_kinds" in assets
    assert 'perspective_id === "attack_surface"' not in assets
    assert "coveragePaging.pagination" in assets
    assert "findingsPaging.pagination" in assets
    assert "coverage.slice(0, 100)" not in assets
    assert "findings.slice(0, 100)" not in assets
    assert "selectedAsset.artifact_ids" in assets
    assert "rememberSelectedRun(record.run_id)" in assets
    assert 'onOpenWorkspace?.("reports")' in assets
    assert "userFacingErrorMessage(overviewQuery.error || readModelQuery.error, L)" in assets
    analytics = _read("features/analytics/RuntimeV3AnalyticsPage.tsx")
    assert "api.runtimeV3Runs(" in analytics
    assert "api.runtimeV3Runs(100, projectId)" in analytics
    assert "runsListTruncated" in analytics
    assert "userFacingErrorMessage(runsQuery.error, L)" in analytics
    assert "rememberSelectedRun(selectedSummary.run_id)" in analytics
    assert 'onOpenWorkspace?.("reports")' in analytics
    reports = _read("features/reports/ReportsPage.tsx")
    assert "productApi.getProjectDossier(" in reports
    assert "productApi.getRunReportDetail(" in reports
    assert "ReportBlockReader" in reports
    assert "api.runtimeV3Runs(" not in reports
    assert "consumeSelectedRun()" in reports
    assert "handedRunId" in reports
    product_types = _read("types/product-v3.ts")
    assert product_types.count("artifact_ids: string[];") >= 3
    report_blocks = _read("components/report-block-reader.tsx")
    result_panel = _read("components/product-result-panel.tsx")
    assert "runtimeV3ObservationKindLabel" in result_panel
    assert "ProofChainViewer" in report_blocks
    assert "DeliveryOutcomeCard" in report_blocks
    for relative in (
        "features/assets/AssetsPage.tsx",
        "features/analytics/RuntimeV3AnalyticsPage.tsx",
        "features/reports/ReportsPage.tsx",
    ):
        source = _read(relative)
        for retired in (
            "api.engagementAnalytics",
            "api.channelJournal",
            "api.webTraffic",
            "api.createEngagement",
            "engagementId",
        ):
            assert retired not in source, (relative, retired)


def test_v4_1_drafts_are_scoped_by_project_and_session() -> None:
    handoff = _read("product/handoff.ts")
    assert "netsec.v3.draft.v2." in handoff
    assert "sessionId" in handoff
    assert "professionalDraft.lastScope" in handoff
    assert "agentDraft.lastScope" in handoff
    agent_draft = _read("features/agent-chat/use-agent-chat-draft.ts")
    assert "readAgentDraft({ projectId: currentProjectId })" in agent_draft
    assert "readAgentDraft()" not in agent_draft
    agent_page = _read("features/agent-chat/AgentChatPage.tsx")
    assert "if (draft.projectId && draft.projectId !== currentProjectId)" not in agent_page


def test_settings_use_v3_roles_and_real_tool_layers() -> None:
    controller = _read("features/settings/use-settings-controller.ts")
    settings_page = _read("features/settings/SettingsPage.tsx")
    i18n_source = _read("i18n.tsx")
    assert "api.runtimeV3ModelRoles()" in controller
    assert "api.mcpConnectors()" in controller
    assert "api.toolInventory(" in controller or "api.toolInventory(" in _read("features/settings/tool-runtime-settings.tsx")

    tools = _read("features/settings/tool-runtime-settings.tsx")
    assert '"agent_builtin"' in tools
    assert '"native_adapter"' in tools
    assert '"external_mcp"' in tools
    assert '"external_cli"' in tools
    assert "OperatorToolSourcesPanel" in tools
    operator_env = _read("features/settings/OperatorEnvironmentProfilesPanel.tsx")
    operator_cli = _read("features/settings/OperatorExternalCliToolsPanel.tsx")
    operator_drawer = _read("features/settings/OperatorExternalCliToolDrawer.tsx")
    operator_toolbar = _read("features/settings/OperatorExternalCliToolbar.tsx")
    operator_discovery = _read("features/settings/OperatorEnvironmentExecutableDiscoveryModal.tsx")
    operator_form = _read("features/settings/external-cli-form.ts")
    assert "api.operatorEnvironmentProfiles()" in operator_env
    assert "api.upsertOperatorEnvironmentProfile(" in operator_env
    assert "remote_shell" in operator_env
    assert "api.operatorExternalCliTools()" in operator_cli
    assert "api.upsertOperatorExternalCliTool(" in operator_cli
    assert "api.probeOperatorExternalCliTool(" in operator_drawer
    assert "operatorTools.cli.discover.action" in operator_toolbar
    assert "api.operatorEnvironmentExecutables(" in operator_discovery
    assert "draftToolFromExecutable" in operator_discovery
    assert "invocation_mode" in operator_drawer
    assert "read_only_confirmed" in operator_drawer
    assert "read_only_reviewed" in operator_form
    assert "read_only_reviewed: argvMode" in operator_form
    assert "annotations: Record<string, unknown>" in _read("types/tools.ts")
    for forbidden in ("benchmark_name", "cybench", "dvwa", "workflow_steps", "tool_sequence"):
        assert forbidden not in operator_env.casefold()
        assert forbidden not in operator_cli.casefold()
        assert forbidden not in operator_drawer.casefold()
    operator_import = _read("features/settings/OperatorExternalCliImportModal.tsx")
    operator_activation = _read("features/settings/OperatorExternalCliActivationModal.tsx")
    operator_projection = _read("features/settings/OperatorExternalCliProjectionFields.tsx")
    assert "OperatorExternalCliImportModal" in operator_cli
    assert "OperatorExternalCliActivationModal" in operator_cli
    assert "api.importOperatorExternalCliTools(" in operator_import
    assert "beforeUpload=" in operator_import
    assert "importSuccessDetail" in operator_import
    assert "productApi.updateResourcePolicy(" in operator_activation
    assert "withAllowedPack(" in operator_activation
    assert "options.policy" in operator_activation
    assert "rollback project resource policy" in operator_activation
    assert "result_projection" in operator_projection
    assert "working_directory" in operator_drawer
    for retired in ('"kali_binary"', '"local_integration"', '"platform_service"'):
        assert retired not in tools

    sections = _read("features/settings/settings-sections.tsx")
    assert "maintenance_dispatcher" not in sections
    assert "settings.runtimeV3KernelDetail" in sections
    assert 'L("settings.model.notConfigured")' in settings_page
    assert 'L("generated.notSaved")' not in settings_page
    assert '"settings.model.notConfigured": "待配置"' in i18n_source
    assert '"settings.model.notConfigured": "Not configured"' in i18n_source

    knowledge = _read("features/settings/runtime-knowledge-backends-settings.tsx")
    vector = _read("features/settings/runtime-vector-reranker-settings.tsx")
    assert ".sql_graph" not in knowledge
    assert ".vector_index.schema" not in vector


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
    assert set(CONSOLE_ENTRY_PATHS) == {
        "agent",
        "professional",
        "projects",
        "project-tasks",
        "assets",
        "analytics",
        "reports",
        "resources",
        "knowledge",
        "skills",
        "settings",
    }
    for retired in ("host", "deeptest", "tasks", "task-center", "scope", "runtime"):
        assert retired not in CONSOLE_ENTRY_PATHS, retired


def test_r3_frontend_pages_stay_under_mechanical_limits() -> None:
    limits = {
        "features/agent-chat/AgentChatPage.tsx": 420,
        "features/agent-chat/AgentAuthorizationCard.tsx": 120,
        "features/agent-chat/AgentChatSessionList.tsx": 100,
        "features/agent-chat/AgentChatThread.tsx": 140,
        "features/professional/ProfessionalModePage.tsx": 420,
        "features/professional/ProfessionalTaskForm.tsx": 400,
        "features/professional/ProfessionalAdvancedTaskFields.tsx": 160,
        "features/settings/OperatorEnvironmentProfilesPanel.tsx": 400,
        "features/settings/OperatorEnvironmentRemoteSshFields.tsx": 80,
        "features/settings/OperatorExternalCliActivationModal.tsx": 180,
        "features/settings/OperatorExternalCliImportModal.tsx": 130,
        "features/settings/OperatorExternalCliProjectionFields.tsx": 180,
        "features/settings/OperatorExternalCliToolDrawer.tsx": 380,
        "features/settings/OperatorExternalCliToolsPanel.tsx": 230,
        "features/settings/OperatorExternalCliToolbar.tsx": 60,
        "features/settings/OperatorEnvironmentExecutableDiscoveryModal.tsx": 200,
        "features/settings/operator-external-cli-columns.tsx": 150,
        "features/settings/operator-environment-executable-columns.tsx": 80,
        "features/settings/OperatorToolSourcesPanel.tsx": 60,
        "features/settings/external-cli-form.ts": 280,
        "features/professional/ProfessionalPackageUpload.tsx": 110,
        "features/professional/ProfessionalSessionList.tsx": 120,
        "features/professional/ProfessionalTaskTracking.tsx": 150,
        "features/projects/ProjectManagementPage.tsx": 480,
        "features/projects/ProjectFormDrawer.tsx": 250,
        "features/projects/ProjectResourcePolicyDrawer.tsx": 190,
        "features/projects/ProjectResourceMatrixPanel.tsx": 230,
        "features/projects/ProjectMaterialsPanel.tsx": 320,
        "features/projects/ProjectMaterialIntake.tsx": 230,
        "features/projects/ProjectMaterialPreviewDrawer.tsx": 150,
        "features/projects/ProjectMaterialGitImportModal.tsx": 190,
        "features/projects/ProjectModelPolicyFields.tsx": 210,
        "features/task-config/TaskRunConfigurationFields.tsx": 120,
        "features/task-config/TaskRunBudgetFields.tsx": 100,
        "features/settings/ConfiguredModelCatalogPanel.tsx": 100,
        "features/resources/ResourceCatalogPage.tsx": 330,
        "features/resources/ResourceCatalogCard.tsx": 180,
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
    assert "ProfessionalReportReader" in panel
    assert "onLanguageChange={setReportLanguage}" in panel
    assert 'view.report.status === "final"' in panel
    assert "canonical-audit" not in panel
    assert "ReactMarkdown" not in panel
    assert "artifactSha" not in panel
    assert "{summary.run_id}" not in panel
    assert "item.artifact_id" in panel
    assert "view.actions" in panel
    assert "view.observations" in panel
    assert "view.claims" in panel
    assert "artifact_id: string" in types
    assert "download_uri: string" in types
    assert "harness_metrics?: RuntimeV3HarnessMetrics | null" in types
    assert "window_tokens: number | null;" in types
    assert "compaction_target_overrun_count: number;" in types
    assert "tool_latency: {" in types
    assert "slowest_capability_id: string;" in types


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
        "features/projects/ProjectResourceMatrixPanel.tsx",
        "features/resources/ResourceCatalogPage.tsx",
        "features/resources/ResourceCatalogCard.tsx",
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
    inspector_table_selector = (
        ".r3-context-inspector "
        ".ant-descriptions.ant-descriptions-bordered > "
        ".ant-descriptions-view > table"
    )
    assert inspector_table_selector in r3_styles
    inspector_table_rule = r3_styles.split(
        inspector_table_selector,
        1,
    )[1].split("}", 1)[0]
    assert "table-layout: fixed;" in inspector_table_rule
    assert "width: 100%;" in inspector_table_rule

    index = (WEB.parent / "index.html").read_text(encoding="utf-8")
    assert "NetSec Agent V3 Console" in index
    assert "NetSec Agent V2 Console" not in index


def test_model_catalog_and_project_materials_are_product_driven() -> None:
    route_fields = _read("features/settings/model-route-fields.tsx")
    settings = _read("features/settings/model-settings-sections.tsx")
    controller = _read("features/settings/use-settings-controller.ts")
    projects = _read("features/projects/ProjectManagementPage.tsx")
    materials = _read("features/projects/ProjectMaterialsPanel.tsx")
    intake = _read("features/projects/ProjectMaterialIntake.tsx")
    run_panel = _read("components/runtime-v3-run-panel.tsx")
    provenance = _read("components/product-run-provenance.tsx")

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
    assert "filesRef.current" in intake
    assert "commitFiles([...filesRef.current, { id, file }])" in intake
    assert "onFilesChange([...files," not in intake
    assert "ProductRunProvenance" in run_panel
    assert "summary.project_materials" in provenance


def test_project_and_session_model_policy_share_bounded_task_configuration() -> None:
    project_policy = _read("features/projects/ProjectModelPolicyFields.tsx")
    task_config = _read("features/task-config/TaskRunConfigurationFields.tsx")
    task_budget = _read("features/task-config/TaskRunBudgetFields.tsx")
    agent_context = _read("features/agent-chat/use-agent-run-context.ts")
    professional_config = _read("features/professional/ProfessionalTaskRunConfiguration.tsx")
    catalog_panel = _read("features/settings/ConfiguredModelCatalogPanel.tsx")
    api = _read("api.ts")

    assert "allowed_model_choice_ids" in project_policy
    assert "default_model_choice_id" in project_policy
    assert "max_uncached_tokens" in project_policy
    assert "TaskRunBudgetFields" in task_config
    assert "maxCostUsd" in task_budget
    assert "filterTaskModelCatalog" in agent_context
    assert "executionDefaults" in agent_context
    assert "overrideOnly" in agent_context
    assert "allowed_model_routes" in agent_context
    assert "TaskRunConfigurationFields" in professional_config
    assert "modelCatalog" in professional_config
    assert "max_cost_usd" in professional_config
    assert "ConfiguredModelCatalogPanel" in _read("features/settings/model-settings-sections.tsx")
    assert "model-configured-catalog" in catalog_panel
    assert "projectMaterialPreview" in api
    assert "deleteSecret" in api


def test_runtime_v3_machine_values_use_shared_bilingual_labels() -> None:
    locale = _read("locales/runtimeV3Kinds.ts")
    zh, en = locale.split("export const RUNTIME_V3_KINDS_EN", 1)
    for key in (
        "runtimeV3.observationKind.dns_records",
        "runtimeV3.observationKind.evaluator",
        "runtimeV3.observationKind.iam_policy",
        "runtimeV3.observationKind.api_openapi_diff",
        "runtimeV3.observationStatus.unknown",
        "runtimeV3.mediaType.json",
        "runtimeV3.mediaType.binary",
    ):
        assert f'"{key}"' in zh
        assert f'"{key}"' in en

    formatter = _read("components/runtime-v3-format.ts")
    assert "runtimeV3.observationKind.unknown" in formatter
    assert "runtimeV3.observationStatus.unknown" in formatter
    assert "export function runtimeV3MediaTypeLabel(" in formatter
    assert "runtimeV3MediaTypeLabel(L" in _read("components/runtime-v3-run-panel.tsx")
    assert "runtimeV3MediaTypeLabel(L" in _read("features/analytics/RuntimeV3AnalyticsPage.tsx")


def test_v4_6_pack_and_asset_labels_are_bilingual() -> None:
    i18n = _read("i18n.tsx")
    for pack_id in (
        "recon-intel",
        "recon-active",
        "osint-registry",
        "api-transports",
        "crypto-analysis",
        "crypto-solvers",
        "host-ad-protocols",
    ):
        assert i18n.count(f'"runtimeV3.pack.{pack_id}"') == 2, pack_id

    assessment = _read("locales/r4Assessment.ts")
    for asset_type in (
        "asn",
        "organization",
        "registry_entity",
        "identity",
        "cloud_policy",
        "k8s_resource",
        "cloud_resource",
    ):
        assert assessment.count(f'"r4.asset.type.{asset_type}"') == 2, asset_type
    for relation_type in (
        "announces",
        "contains",
        "operated_by",
        "name_server_for",
        "attributed_to_org",
        "attributed_to_entity",
    ):
        assert assessment.count(f'"r4.relation.{relation_type}"') == 2, relation_type


def test_project_tasks_are_project_scoped_backend_paginated_and_not_global_search() -> None:
    tasks = _read("features/project-tasks/ProjectTasksPage.tsx")
    assert "productApi.getProjectTasks(currentProjectId, filters)" in tasks
    assert "offset: page * PAGE_SIZE" in tasks
    assert "Pagination" in tasks
    assert "setPage" in tasks
    assert "runtimeV3Runs(" not in tasks
    assert "ProductProjectContextBar" in tasks


def test_project_context_bar_shows_syncing_instead_of_false_empty_state() -> None:
    context_bar = _read("components/product-project-context-bar.tsx")
    assert "const resolvingProject = loading && !selected;" in context_bar
    assert "aria-busy={resolvingProject || undefined}" in context_bar
    assert 'L("r3.state.loadingTitle")' in context_bar
    assert 'L("r3.common.loading")' in context_bar


def test_professional_form_is_catalog_driven_and_has_no_domain_workflows() -> None:
    page = _read("features/professional/ProfessionalModePage.tsx")
    form = _read("features/professional/ProfessionalTaskForm.tsx")
    submission = _read("features/professional/professional-submission.ts")
    advanced_fields = _read("features/professional/ProfessionalAdvancedTaskFields.tsx")
    agent_chat = _read("features/agent-chat/AgentChatPage.tsx")
    agent_launch = _read("features/agent-chat/agent-chat-launch.ts")
    auth_card = _read("features/agent-chat/AgentAuthorizationCard.tsx")
    projects = _read("features/projects/ProjectManagementPage.tsx")
    target_fields = _read("features/professional/ProfessionalExecutionTargetFields.tsx")
    environment_sync = _read("features/professional/ProfessionalAdapterEnvironmentSync.tsx")

    assert "productApi.createProject(" in projects
    assert "productApi.updateProject(" in projects
    assert "startWorkSessionRun" not in projects
    assert "productApi.createProject(" not in page
    assert "if (!currentProjectId)" in page
    assert "productApi.createProjectWorkSession" in page
    assert "productApi.startWorkSessionRun" in page
    assert "productApi.createProjectWorkSession" not in agent_chat
    assert "startAgentRun" in agent_chat
    assert "productApi.startWorkSessionRun" in agent_launch
    assert "pendingObjective" in agent_chat
    assert "AgentAuthorizationCard" in agent_chat
    assert "disabled={!currentProjectId || runContextBlocked}" in auth_card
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
    assert "targetMode" in form
    assert "targetLifecycle" in form
    assert "ProfessionalAdvancedTaskFields" in form
    assert "ephemeralMessage" in advanced_fields
    assert 'adapter?.target_lifecycle === "ephemeral"' in submission
    assert "workspaceOnlyAdapter" in advanced_fields
    assert 'adapter?.target_mode === "none"' in submission
    assert 'adapter?.target_mode === "fixed"' in submission
    assert 'adapter?.targetLifecycle === "ephemeral"' in target_fields
    assert "ephemeralMessage" in target_fields
    assert "environment_id === environmentId" in environment_sync
    for forbidden in ("tool_sequence", "workflow_steps", "command_parser", "argv"):
        assert forbidden not in form.casefold()
        assert forbidden not in advanced_fields.casefold()


def test_v4_1_quick_start_and_capacity_are_shared_across_product_entries() -> None:
    overview = _read("features/projects/ProjectOverviewPanel.tsx")
    agent_chat = _read("features/agent-chat/AgentChatPage.tsx")
    professional = _read("features/professional/ProfessionalModePage.tsx")
    assets = _read("features/assets/AssetsPage.tsx")
    drawer = _read("features/projects/AssessmentQuickStartDrawer.tsx")
    launcher = _read("features/projects/AgentQuickStartLauncher.tsx")
    picker = _read("features/professional/ProfessionalTemplatePicker.tsx")
    draft = _read("features/professional/professional-draft.ts")
    assessment_locales = _read("locales/r4Assessment.ts")

    assert "AssessmentQuickStartDrawer" in overview
    assert "AssessmentQuickStartDrawer" in launcher
    assert "productApi.createAssessmentPlan(" in drawer
    assert "productApi.createWorkItem(" in drawer
    assert "productApi.launchWorkItem(" in drawer
    assert "productApi.getProjectAdmission(" in drawer
    assert "capacityBlocked" in drawer
    assert "AgentQuickStartLauncher" in agent_chat
    assert "ProfessionalTemplatePicker" in professional
    assert "draftFromAssessmentTemplate" in picker
    assert "resource_scope_targets: roots" not in draft
    assert "resource_scope_targets: []" in draft
    assert "resource_scope_targets: resourceScopes" in drawer
    assert "r4.quickStart.resourceScopeRequired" in drawer
    for key in (
        "r4.quickStart.resourceScope",
        "r4.quickStart.resourceScopeHint",
        "r4.quickStart.resourceScopePlaceholder",
        "r4.quickStart.resourceScopeRequired",
    ):
        assert assessment_locales.count(f'"{key}"') == 2, key
    assert "AssessmentAdmissionBanner" in overview
    assert "AssessmentAdmissionBanner" in agent_chat
    assert "AssessmentAdmissionBanner" in professional
    assert "AssessmentAdmissionBanner" in assets
    assert "r4.assets.runCount" in assets
    assert "} Runs" not in assets
    assert "runtimeV3TerminalReasonLabel" in _read("features/project-tasks/ProjectTasksPage.tsx")


def test_runtime_machine_enums_have_bilingual_labels() -> None:
    combined = "\n".join(
        (
            _read("i18n.tsx"),
            _read("locales/runtimeV3Kinds.ts"),
            _read("locales/r4Assessment.ts"),
            _read("locales/r3Product.ts"),
        )
    )
    for key in (
        "runtimeV3.terminal.objective_verified",
        "runtimeV3.terminal.provider_failed",
        "runtimeV3.terminal.evaluator_rejected",
        "runtimeV3.terminal.cleanup_unverified",
        "runtimeV3.terminal.unknown",
        "runtimeV3.environmentProfile.kali-full",
        "runtimeV3.environmentProfile.competition-isolated",
        "runtimeV3.reasoningEffort.low",
        "runtimeV3.reasoningEffort.unknown",
    ):
        assert combined.count(f'"{key}"') == 2, key
    settings = _read("features/settings/model-settings-sections.tsx")
    assert "runtimeV3ReasoningEffortLabel(t, effort)" in settings


def test_authenticated_app_queries_mount_only_behind_auth_gate() -> None:
    source = _read("app/App.tsx")
    outer = source.split("export default function App()", 1)[1].split(
        "function AuthenticatedApp()",
        1,
    )[0]
    authenticated = source.split("function AuthenticatedApp()", 1)[1]

    assert "<AuthGate>" in outer
    assert "<AuthenticatedApp />" in outer
    assert "useProductProjects" not in outer
    assert "useQuery(" not in outer
    assert "useProductProjects" in authenticated
    assert "useQuery(" in authenticated


def test_w3_domain_depth_results_have_bilingual_labels_and_graph_styles() -> None:
    kinds = _read("locales/runtimeV3Kinds.ts")
    assessment = _read("locales/r4Assessment.ts")
    reports = _read("locales/v43Reports.ts")
    relation_panel = _read("components/product-relation-panel.tsx")
    result_registry = _read("components/domain-result-registry.ts")

    for key in (
        "adversarial.callback.listener",
        "adversarial.telemetry.socket",
        "adversarial.telemetry.tail",
        "mobile.apk.decompile",
        "network.tunnel.forward",
        "pwn.libc.inspect",
        "reverse.ghidra.decompile",
        "vuln.afl.fuzz",
        "vuln.semgrep.scan",
    ):
        assert kinds.count(f'"runtimeV3.capability.{key}"') == 2, key
    for kind in (
        "adversarial_callback",
        "binary_decompilation",
        "mobile_decompilation",
        "network_tunnel",
        "pwn_heap_surface",
        "vuln_fuzz_run",
    ):
        assert kinds.count(f'"runtimeV3.observationKind.{kind}"') == 2, kind
    asset_types = (
        "build_manifest",
        "build_project",
        "build_command",
        "test_surface",
        "telemetry_connector",
        "network_endpoint",
        "network_tunnel",
        "binary_function",
        "binary_symbol",
        "mobile_source_file",
        "mobile_class",
        "mobile_method",
        "fuzz_campaign",
        "fuzz_crash",
        "callback_listener",
        "callback_payload",
    )
    for asset_type in asset_types:
        assert assessment.count(f'"r4.asset.type.{asset_type}"') == 2, asset_type
        assert f'type: "{asset_type}"' in relation_panel, asset_type
    for relation in (
        "contains_manifest",
        "defines_project",
        "declares_command",
        "tests_project",
        "workspace_member",
        "cargo_workspace",
        "python_workspace",
        "typescript_reference",
        "maven_module",
        "gradle_subproject",
        "decompiled_from",
        "contains_class",
        "declares_method",
        "contains_symbol",
        "received_callback",
        "forwards_to",
    ):
        assert assessment.count(f'"r4.relation.{relation}"') == 2, relation
    for surface in (
        "project_build_graph",
        "project_test_graph",
        "project_workspace_graph",
        "binary_decompilation",
        "mobile_decompilation",
        "pwn_heap_surface",
        "vulnerability_fuzz",
        "vulnerability_fuzzer_findings",
        "adversarial_callback",
        "network_pivot",
        "network_tunnel",
    ):
        assert reports.count(f'"v43.reports.surface.{surface}"') == 2, surface
    for field in (
        "backend",
        "entry_point",
        "output_path",
        "listener_verified",
        "verification_method",
        "glibc_version",
        "build_id",
        "source_mode",
        "report_path",
    ):
        assert kinds.count(f'"runtimeV3.field.{field}"') == 2, field
    assert '["network.", "exploitation_e2e"]' in result_registry
    assert 'project_build_graph: "whitebox_repair"' in result_registry


def test_r4_visible_configuration_copy_uses_shared_bilingual_labels() -> None:
    formats = _read("components/runtime-v3-format.ts")
    evidence = _read("components/evidence-drawer.tsx")
    run_panel = _read("components/runtime-v3-run-panel.tsx")
    proof_chain = _read("components/proof-chain-viewer.tsx")
    report_reader = _read("components/report-block-reader.tsx")
    coverage_matrix = _read("components/product-coverage-matrix.tsx")
    assets_page = _read("features/assets/AssetsPage.tsx")
    provenance = _read("components/product-run-provenance.tsx")
    professional = _read("features/professional/ProfessionalTaskForm.tsx")
    advanced_fields = _read("features/professional/ProfessionalAdvancedTaskFields.tsx")
    professional_tracking = _read("features/professional/ProfessionalTaskTracking.tsx")
    settings_support = _read("features/settings/settings-support.ts")
    model_route_fields = _read("features/settings/model-route-fields.tsx")
    knowledge_helpers = _read("features/knowledge/knowledge-labels.ts")
    runtime_labels = _read("locales/runtimeV3Kinds.ts")
    knowledge_labels = _read("locales/runtimeKnowledge.ts")
    report_labels = _read("locales/v43Reports.ts")
    generated = _read("locales/generated.ts")
    i18n = _read("i18n.tsx")
    guard = (ROOT / "apps" / "web" / "scripts" / "check-runtime-v3-labels.mjs").read_text(
        encoding="utf-8"
    )

    assert "runtimeV3ActionKindLabel" in formats
    assert "runtimeV3CoverageSurfaceLabel" in formats
    assert "runtimeV3ActionKindLabel(L, item.kind)" in run_panel
    assert "runtimeV3ActionStatusLabel(L, item.status)" in run_panel
    assert "runtimeV3ObservationStatusLabel(L, item.status)" in run_panel
    assert "runtimeV3VerdictStatusLabel(L, verdict.status)" in run_panel
    assert "runtimeV3ObservationKindLabel(L" in evidence
    assert "runtimeV3ObservationStatusLabel(L" in evidence
    assert "runtimeV3MediaTypeLabel(L" in evidence
    assert ">Observation<" not in evidence
    assert "runtimeV3ObservationKindLabel(L" in proof_chain
    assert "runtimeV3VerdictStatusLabel(L" in proof_chain
    assert "runtimeV3MediaTypeLabel(L" in proof_chain
    assert "runtimeV3CoverageSurfaceLabel(L" in report_reader
    assert "runtimeV3CoverageSurfaceLabel(L" in coverage_matrix
    assert "runtimeV3CoverageSurfaceLabel(L" in assets_page
    assert "ProfessionalAdvancedTaskFields" in professional
    assert "runtimeV3EnvironmentKindLabel(L, item.kind)" in advanced_fields
    assert "runtimeV3EnvironmentProfileLabel(L, item.profile_id)" in advanced_fields
    assert "runtimeV3PackLabel(L, pack)" in professional_tracking
    assert "runtimeV3TerminalReasonLabel(L" in professional_tracking
    assert "summary.preset_id" in provenance
    assert "runtimeV3PresetLabel(L" in provenance
    assert 'L("runtimeV3.run.context")' in provenance
    assert "PRODUCT_PROVIDER_PRESETS" not in settings_support
    assert "modelOptionsForProvider" not in model_route_fields
    assert "capabilities?.presets" in model_route_fields
    for helper in (
        "knowledgeValueLabel",
        "knowledgeNodeTypeLabel",
        "knowledgeRelationLabel",
        "knowledgeReplicationLaneLabel",
        "knowledgeReplicationStatusLabel",
        "knowledgeNoteLabel",
        "knowledgeValidationLabel",
    ):
        assert f"export function {helper}(" in knowledge_helpers
    for key in (
        "runtimeV3.action.tool",
        "runtimeV3.action.observation",
        "runtimeV3.action.reflect",
        "runtimeV3.action.delegate",
        "runtimeV3.action.submit_solution",
        "runtimeV3.action.finish",
        "runtimeV3.action.ask",
        "runtimeV3.actionStatus.accepted",
        "runtimeV3.verdictStatus.accepted",
        "runtimeV3.observationStatus.ok",
        "runtimeV3.preset.unknown",
    ):
        assert runtime_labels.count(f'"{key}"') == 2, key
    for key in ("runtimeV3.trust.model", "runtimeV3.trust.capability"):
        assert i18n.count(f'"{key}"') == 2, key
    for key in (
        "knowledge.evaluation.mrr",
        "knowledge.evaluation.p95Latency",
        "knowledge.evaluation.recallAtK",
        "knowledge.evaluation.ndcgAtK",
        "knowledge.documents.markdownLabel",
        "knowledge.documents.tagsPlaceholder",
        "knowledge.graph.nodeId",
        "knowledge.graph.nodeType.unknown",
        "knowledge.graph.nodeType.technology",
        "knowledge.graph.nodeType.vulnerability_family",
        "knowledge.graph.relation.related_to",
        "knowledge.graph.relation.describes",
        "knowledge.documents.replicationLane.vector_index",
        "knowledge.documents.replicationStatus.synced",
        "knowledge.note.rank_bm25_unavailable_using_tfidf_lexical_fallback",
        "knowledge.note.unknown",
        "knowledge.graphCandidates.validation.span_not_found_in_chunk",
        "knowledge.graphCandidates.validation.unknown",
    ):
        assert knowledge_labels.count(f'"{key}"') == 2, key
    for key in (
        "generated.apiKey",
        "generated.temperature",
        "generated.sslMode",
        "generated.openaiCompatible",
    ):
        assert generated.count(f'"{key}"') == 2, key
    for key in (
        "v43.reports.surface.cloud_inventory",
        "v43.reports.surface.source_graph",
        "v43.reports.surface.supply_chain_entities",
    ):
        assert report_labels.count(f'"{key}"') == 2, key
    assert "untranslated user-facing literal" in guard


def test_runtime_role_catalog_has_bilingual_labels_and_descriptions() -> None:
    config = (
        ROOT / "configs" / "runtime-v3" / "domain-agents.yaml"
    ).read_text(encoding="utf-8")
    domain_roles = set(re.findall(r"^\s+role:\s+([a-z0-9_]+)\s*$", config, re.MULTILINE))
    assert len(domain_roles) == 19
    i18n = _read("i18n.tsx")
    roles = domain_roles | {"main_agent", "evidence_judge", "objective_verifier"}
    for role in sorted(roles):
        for suffix in (".label", ".description"):
            key = f"runtimeV3.role.{role}{suffix}"
            assert i18n.count(f'"{key}"') == 2, key


def test_v4_1_machine_identifiers_use_shared_bilingual_formatters() -> None:
    labels = _read("locales/runtimeV3Kinds.ts")
    assert labels.count('"runtimeV3.capability.recon.dns.resolve"') == 2
    assert labels.count('"runtimeV3.provider.aws_readonly"') == 2
    formatter = _read("components/runtime-v3-format.ts")
    assert "export function runtimeV3CapabilityLabel(" in formatter
    assert "export function runtimeV3ProviderLabel(" in formatter
    assert formatter.count("`runtimeV3.observationKind.${normalized}`") >= 2
    assert 'lowered === "official_evaluator"' in formatter
    assert "runtimeV3CapabilityLabel(L" in _read("features/assets/AssetsPage.tsx")
    assert "runtimeV3ProviderLabel(L" in _read("features/projects/ProjectOverviewPanel.tsx")
    quick_start = _read("features/projects/AssessmentQuickStartDrawer.tsx")
    assert "runtimeV3RoleLabel(L" in quick_start
    assert "runtimeV3DeliveryModeLabel(L" in quick_start


def test_selected_project_survives_initial_load_and_offline_state() -> None:
    app = _read("app/App.tsx")
    assert "if (projectsQuery.isPending || projectsQuery.isError) return;" in app
    assert "window.localStorage.setItem(CURRENT_PROJECT_KEY, projectId)" in app


def test_agent_session_list_surfaces_run_status_without_cancelling_on_switch() -> None:
    session_list = _read("features/agent-chat/AgentChatSessionList.tsx")
    assert "session.last_run_status" in session_list
    assert "runtimeV3StatusLabel(L, session.last_run_status)" in session_list
    assert "cancel" not in session_list.casefold()


def test_product_errors_translate_network_failures_without_dropping_context() -> None:
    error_message = _read("product/error-message.ts")
    assert "failed to fetch" in error_message.lower()
    assert "r3.state.networkError" in error_message
    assert "userFacingErrorMessage" in _read("features/projects/ProjectManagementPage.tsx")
    assert "userFacingErrorMessage" in _read("features/projects/ProjectOverviewPanel.tsx")
    assert "userFacingErrorMessage" in _read("features/assets/AssetsPage.tsx")


def test_v4_4_resource_catalog_and_project_matrix_use_typed_readbacks() -> None:
    resources = _read("features/resources/ResourceCatalogPage.tsx")
    card = _read("features/resources/ResourceCatalogCard.tsx")
    matrix = _read("features/projects/ProjectResourceMatrixPanel.tsx")
    project_page = _read("features/projects/ProjectManagementPage.tsx")
    product_api = _read("product/product-api.ts")
    console_static = (CONTROL / "console_static.py").read_text(encoding="utf-8")
    locales = _read("locales/v44Resources.ts")
    styles = _read("styles/v44-resources.css")

    assert "productApi.getResourceCatalog(" in resources
    assert "api.probeMcpConnector(" in resources
    assert "persist_discovered_tools: true" in resources
    assert "approveMcpConnector" not in resources
    assert "productApi.updateResourcePolicy(" not in resources
    assert "onOpenWorkspace?.(\"settings\")" in resources
    assert "onOpenWorkspace?.(\"skills\")" in resources
    assert "onOpenWorkspace?.(\"knowledge\")" in resources
    assert "ResourceCatalogCard" in resources
    assert "data-resource-kind" in card and "data-health" in card
    assert "item.issue_codes" in card
    assert "productApi.getProjectResourceMatrix(" in matrix
    assert "productApi.updateResourcePolicy(" not in matrix
    assert "v44.matrix.readOnly" in matrix
    assert "ProjectResourceMatrixPanel" in project_page
    assert "ProjectResourcePolicyDrawer" in project_page
    assert "/runtime-v3/resources/catalog" in product_api
    assert "/resource-matrix" in product_api
    assert '"resources"' in console_static
    assert "V44_RESOURCES_ZH" in _read("i18n.tsx")
    assert "V44_RESOURCES_EN" in _read("i18n.tsx")
    for key in (
        "nav.resources",
        "v44.resources.health.available",
        "v44.resources.health.degraded",
        "v44.resources.health.pending_approval",
        "v44.resources.health.disabled",
        "v44.resources.health.blocked",
        "v44.resources.card.probe",
        "v44.matrix.readOnly",
        "v44.matrix.mode.allowlist",
        "assessment.template.reason.missingResource",
    ):
        assert locales.count(f'"{key}"') == 2, key
    assert ".v44-resource-grid" in styles
    assert ".v44-matrix-grid" in styles
    assert "@media (max-width: 760px)" in styles
    assert "min-width: 0" in styles


def test_v4_5_runtime_policy_settings_use_real_readback_and_model_budgets() -> None:
    page = _read("features/settings/SettingsPage.tsx")
    policy = _read("features/settings/runtime-policy-settings.tsx")
    notifications = _read("features/settings/runtime-policy-notifications.tsx")
    controller = _read("features/settings/use-settings-controller.ts")
    model_sections = _read("features/settings/model-settings-sections.tsx")
    data_settings = _read("features/settings/runtime-data-settings.tsx")
    api = _read("api.ts")
    locales = _read("locales/r4RuntimePolicy.ts")
    styles = _read("styles/v45-runtime-policy.css")

    assert "settings-runtime-policy" in page
    assert "RuntimePolicySettings" in page
    assert "api.runtimePolicy(" in policy
    assert "api.updateRuntimePolicy(" in policy
    assert "expected_revision: view?.revision" in policy
    assert "live?.admission" in policy or "view.live?.admission" in policy
    assert "view.sources[" in policy
    assert "view.consumers[" in policy
    assert "RuntimePolicyNotifications" in policy
    assert "usePaging(" in notifications
    assert "visibleItems.map" in notifications
    assert "<Pagination" in notifications
    assert "r4.policy.notifications.total" in notifications
    assert "RuntimePolicyAudit" in policy
    assert "api.runtimeNotifications(" in policy
    assert "api.markRuntimeNotificationRead(" in policy
    assert "api.markAllRuntimeNotificationsRead(" in policy
    assert "formatTimestamp(" in policy and "formatCount(" in policy
    assert "formatTimestamp(" in notifications
    assert "actorLabel(" in notifications
    assert '"/runtime-v3/runtime-policy"' in api
    assert "/runtime-v3/notifications" in api
    assert "globalToolCallBudget" in controller
    assert "global_tool_call_budget" in controller
    assert "globalToolCallBudget" in model_sections
    assert "settings-contract-strip" in model_sections
    assert "settings-contract-strip" in data_settings
    assert "configSourceLabel(" in model_sections
    assert '"settings.model.toolCallBudget"' in locales
    assert '"settings.contract.source"' in locales
    assert '"settings.configSource.control_plane_default"' in locales
    assert '"r4.policy.navTitle"' in locales
    assert '"r4.policy.admission.maxGlobalHint"' in locales
    assert '"r4.policy.triggers.dailyHint"' in locales
    assert '"r4.policy.notifications.empty"' in locales
    assert ".runtime-policy-card" in styles
    assert "@media (max-width: 760px)" in styles


def test_settings_connection_never_renders_raw_undefined_for_embedding_status() -> None:
    sections = _read("features/settings/settings-sections.tsx")
    status_types = _read("types/system.ts")

    assert "embeddingProvider && embeddingModel" in sections
    assert 'L("generated.embeddingWorksButConfigurationNeedsAdjustment")' in sections
    assert 'knowledge?.retrieval_strategy === "hybrid"' in sections
    assert 'knowledge?.retrieval_strategy === "bm25"' in sections
    assert "embedding_provider}/${systemStatus.knowledge.embedding_model" not in sections
    assert "retrieval_strategy?: \"bm25\" | \"hybrid\" | string" in status_types


def test_tool_inventory_localizes_all_capabilities_categories_and_repair_hints() -> None:
    from agent.runtime import build_domain_pack_registry

    tool_settings = _read("features/settings/tool-runtime-settings.tsx")
    settings_styles = _read("styles/settings.css")
    i18n = _read("i18n.tsx")
    kinds = _read("locales/runtimeV3Kinds.ts")
    registry = build_domain_pack_registry(workspace=ROOT / "runtime" / "tmp")

    assert "runtimeV3CapabilityLabel(L, item.item_id)" in tool_settings
    assert "runtimeV3.capabilityDescription." in tool_settings
    assert "toolCategoryLabel(item.category, locale, L)" in tool_settings
    assert "toolRuntimeLabel(item, L)" in tool_settings
    assert "runtimeV3ProviderLabel(L, item.runtime_provider)" in tool_settings
    assert "toolRepairHint(item, locale, L)" in tool_settings
    assert "dependencyHint(item, L)" in tool_settings
    assert "environment_profile" in tool_settings
    assert "settings.tools.environmentSelect" in tool_settings
    assert "credential_mode" in tool_settings
    assert "missing_credentials" in tool_settings
    assert "settings.tools.health.mcpDetail" in tool_settings
    assert "settings.tools.guide.openMcp" in tool_settings
    assert "mcpServerStats" in tool_settings
    assert ".tool-inventory-table .ant-table-cell .ant-tag" in settings_styles
    assert "white-space: normal" in settings_styles
    assert ".tool-inventory-table .ant-table-cell .ant-space-item" in settings_styles
    assert "min-width: 0" in settings_styles

    capability_ids: set[str] = set()
    categories: set[str] = set()
    for manifest in registry.installed_pack_manifests:
        for capability in manifest.get("capabilities", ()):
            capability_ids.add(str(capability["capability_id"]))
            domains = capability.get("domains") or ()
            if domains:
                category = str(domains[0]).strip().lower().replace("-", "_").replace(" ", "_")
                categories.add(category)
    for capability_id in sorted(capability_ids):
        key = f"runtimeV3.capability.{capability_id}"
        assert kinds.count(f'"{key}"') == 2, key
    from netsec_runtime_v3_contracts import RESIDENT_BASE_CAPABILITY_IDS

    for capability_id in sorted(
        set(RESIDENT_BASE_CAPABILITY_IDS) | {"mutation.verify_cleanup"}
    ):
        key = f"runtimeV3.capabilityDescription.{capability_id}"
        assert kinds.count(f'"{key}"') == 2, key
    for category in sorted(categories):
        key = f"settings.tools.category.{category}"
        assert i18n.count(f'"{key}"') == 2, key
    for key in (
        "settings.tools.hint.pythonModuleMissing",
        "settings.tools.hint.binaryMissing",
        "settings.tools.hint.providerMissing",
        "settings.tools.hint.providerUnavailable",
        "settings.tools.hint.capabilityMissing",
        "settings.tools.hint.environmentUnsupported",
        "settings.tools.hint.unavailable",
        "settings.tools.hint.optionalBinaryMissing",
        "settings.tools.hint.dependencyUnverified",
        "settings.tools.runtime.reviewedAdapter",
    ):
        assert i18n.count(f'"{key}"') == 2, key
    for provider in (
        "native_process",
        "container_process",
        "platform_api",
        "remote_mcp",
        "quickjs_runtime",
        "internal_service",
    ):
        key = f"runtimeV3.provider.{provider}"
        assert kinds.count(f'"{key}"') == 2, key


def test_r4_browser_polish_keeps_english_locales_and_runtime_labels_human_readable() -> None:
    i18n = _read("i18n.tsx")
    _, english = i18n.split('  "en-US": {', 1)
    assert not re.search(r"[\u4e00-\u9fff]", english)
    for path in sorted((ROOT / "apps" / "web" / "src" / "locales").glob("*.ts")):
        source = path.read_text(encoding="utf-8")
        for block in re.split(r"(?=export const )", source):
            if not re.match(r"export const [A-Z0-9_]+_EN", block):
                continue
            assert not re.search(r"[\u4e00-\u9fff]", block), path.name

    shell = _read("product/app-shell.tsx")
    inspector = _read("components/product-context-inspector.tsx")
    provenance = _read("components/product-run-provenance.tsx")
    report_reader = _read("components/report-block-reader.tsx")
    credentials = _read("features/settings/CredentialProvidersPanel.tsx")
    credential_details = _read("features/settings/settings-detail-panels.tsx")
    resource_card = _read("features/resources/ResourceCatalogCard.tsx")
    resource_display = _read("features/resources/resource-catalog-display.ts")
    runtime_knowledge = _read("locales/runtimeKnowledge.ts")
    r3_locale = _read("locales/r3Product.ts")
    r44_locale = _read("locales/v44Resources.ts")

    assert "useProductProjects" in shell
    assert "currentProject?.title" in shell
    assert "compact(currentProject.title" in shell
    assert "providerLabel(summary.provider_identity)" in inspector
    assert 'L("r3.agent.contextActiveToolsValue"' in inspector
    assert "runtimeV3EnvironmentProfileLabel(L, summary.environment_profile)" in inspector
    assert "providerLabel(summary.provider_identity)" in provenance
    assert "providerLabel(block.provider_identity)" in report_reader
    assert "credentialKeyLabel(L, key.name)" in credentials
    assert "credentialKeyLabel(L, name)" in credential_details
    assert "resourceTagLabel(L, tag)" in resource_card
    assert 'L("v44.resources.tag.builtin")' in resource_display
    assert r3_locale.count('"r3.agent.contextActiveToolsValue"') == 2
    assert r44_locale.count('"v44.resources.tag.builtin"') == 2
    assert r44_locale.count('"v44.resources.tag.repository"') == 2
    assert i18n.count('"runtimeV3.status.completed"') == 2
    assert 'status === "completed"' in _read("components/runtime-v3-format.ts")
    assert i18n.count('"analytics.metricCacheCumulative"') == 2
    assert i18n.count('"analytics.metricCacheSteady"') == 2
    assert 'cacheMode === "steady" ? "analytics.metricCacheSteady"' in _read(
        "features/analytics/RuntimeV3AnalyticsPage.tsx"
    )
    assert runtime_knowledge.count('"knowledge.note.sql_fallback_candidates_bounded"') == 2
    for key in (
        "settings.mcp.credentialName.nvdApiKey",
        "settings.mcp.credentialName.githubToken",
        "settings.mcp.credentialName.censysApiSecret",
    ):
        assert i18n.count(f'"{key}"') == 2, key


def test_g54p_experience_foundation_and_real_data_browser_fixes() -> None:
    root_styles = _read("styles.css")
    experience_css = _read("styles/g54p-experience.css")
    assessment_css = _read("styles/r4-assessment.css")
    agent = _read("features/agent-chat/AgentChatPage.tsx")
    agent_overview = _read("features/agent-chat/AgentChatOverview.tsx")
    mission_deck = _read("features/agent-chat/AgentMissionDeck.tsx")
    agent_thread = _read("features/agent-chat/AgentChatThread.tsx")
    composer = _read("features/agent-chat/AgentObjectiveComposer.tsx")
    assets = _read("features/assets/AssetsPage.tsx")
    professional = _read("features/professional/ProfessionalModePage.tsx")
    professional_empty = _read("features/professional/ProfessionalNoProject.tsx")
    projects_page = _read("features/projects/ProjectManagementPage.tsx")
    knowledge_graph = _read("features/knowledge/KnowledgeGraphWorkspace.tsx")
    relation_panel = _read("components/product-relation-panel.tsx")
    app_shell = _read("product/app-shell.tsx")
    locales = _read("locales/g54pExperience.ts")
    i18n = _read("i18n.tsx")

    assert '@import "./styles/g54p-experience.css";' in root_styles
    assert "G54P_EXPERIENCE_ZH" in i18n and "G54P_EXPERIENCE_EN" in i18n
    for token in (
        ".g54p-agent-command-deck",
        ".g54p-state-panel",
        ".g54p-objective-composer.is-hero",
        "var(--accent)",
        "linear-gradient(135deg, var(--accent), var(--accent-2))",
    ):
        assert token in experience_css, token
    for forbidden in (
        "--g54p-navy",
        "#0a1322",
        ".workspace-sidebar",
        ".framework-header.app-header",
        ".r3-project-context-bar",
        "body {",
    ):
        assert forbidden not in experience_css, forbidden
    assert "g54p-sidebar-runtime" not in app_shell
    assert "g54p-brand-kicker" not in app_shell
    assert '<span className="product-header-context">{workspaceLabel}</span>' in app_shell
    assert ".r4-coverage-chip-row .ant-tag" in assessment_css
    assert "white-space: normal;" in assessment_css

    assert "AgentMissionDeck" in agent
    assert "AgentChatOverview" in agent
    assert "g54p.agent.sessionLatestRun" in agent_overview
    assert 'className="span-12 panel g54p-agent-command-deck"' in mission_deck
    assert "<AgentChatWelcome" in mission_deck
    assert "<AgentObjectiveComposer" in agent
    assert "<AssessmentAdmissionBanner projectId={currentProjectId} compact />" in agent
    assert "showWelcome={!pendingObjective && !startError}" in agent
    assert "showWelcome = true" in agent_thread
    assert "runs.length || showWelcome" in agent_thread
    assert "g54p-objective-composer" in composer
    assert "onKeyDown" in composer and "ctrlKey" in composer

    assert "<AssessmentAdmissionBanner projectId={projectId} compact />" in assets
    assert 'value: L("r3.common.noProject")' in assets
    assert "<AssessmentAdmissionBanner projectId={currentProjectId} compact />" in professional
    assert "g54p.common.selectProject" in professional_empty
    assert "g54p.projects.none" in projects_page

    assert 'key="empty"' in knowledge_graph
    assert 'key="graph"' in knowledge_graph
    assert "knowledge-graph-empty" in knowledge_graph
    assert "graphInteractionHint" in relation_panel

    zh_block, en_block = locales.split("export const G54P_EXPERIENCE_EN", 1)
    zh_keys = set(re.findall(r'"(g54p\.[^"]+)":', zh_block))
    en_keys = set(re.findall(r'"(g54p\.[^"]+)":', en_block))
    assert zh_keys == en_keys
    assert zh_keys
    assert not any(key.startswith("g54p.shell.") for key in zh_keys)
    assert not re.search(r"[\u4e00-\u9fff]", en_block)


def test_response_language_report_reading_and_display_closure_contracts() -> None:
    agent = _read("features/agent-chat/AgentChatPage.tsx")
    agent_launch = _read("features/agent-chat/agent-chat-launch.ts")
    agent_rail = _read("features/agent-chat/AgentContextRail.tsx")
    run_controls = _read("components/runtime-v3-run-controls.tsx")
    professional = _read("features/professional/ProfessionalModePage.tsx")
    quickstart = _read("features/projects/AssessmentQuickStartDrawer.tsx")
    product_api = _read("product/product-api.ts")
    reports = _read("features/reports/ReportsPage.tsx")
    markdown_view = _read("components/markdown-view.tsx")
    relations = _read("components/product-relation-panel.tsx")
    assets = _read("features/assets/AssetsPage.tsx")
    skill_board = _read("components/skill-board.tsx")
    project_tasks = _read("features/project-tasks/ProjectTasksPage.tsx")
    insights = _read("components/runtime-v3-analytics-insights.tsx")
    inspector = _read("components/product-context-inspector.tsx")
    harness_diagnostics = _read("components/product-context-harness-diagnostics.tsx")
    experience_css = _read("styles/g54p-experience.css")
    i18n = _read("i18n.tsx")

    assert "runContext.requestContext" in agent
    assert "response_language: locale" in agent_launch
    assert "RuntimeV3RunControls" in agent_rail
    assert 'className="runtime-v3-run-actions"' in run_controls
    assert "response_language: locale" in professional
    assert "launchWorkItem(workItemId, \"\", locale)" in quickstart
    assert "response_language: responseLanguage" in product_api

    assert 'import ReactMarkdown from "react-markdown"' in markdown_view
    assert "remarkGfm" in markdown_view
    assert "remarkMath" in markdown_view
    assert "rehypeKatex" in markdown_view
    assert 'import "katex/dist/katex.min.css"' in markdown_view
    assert 'import ReactMarkdown from "react-markdown"' not in reports
    assert 'className="panel v43-final-report"' in reports
    assert 'v43-final-report-body' in reports
    assert "v43-canonical-markdown" not in reports
    assert "canonical_markdown" not in reports

    assert 'onClick={() => onInspect(record)}' in relations
    assert "summary && summary !== title" in assets
    assert "detail.resource_uri" in skill_board
    assert "detail.skill.path" not in skill_board
    assert "scrollIntoView({ behavior: \"smooth\", block: \"start\" })" in project_tasks

    assert "harnessContextWatermark" in insights
    assert "harnessToolLatency" in insights
    assert "harnessCompactionRetained" in insights
    assert "ProductContextHarnessDiagnostics" in inspector
    assert "harnessContextWatermark" in harness_diagnostics
    assert "harnessToolLatency" in harness_diagnostics

    assert ".r3-agent-page > .workspace-overview .workspace-overview-metrics" in experience_css
    assert ".g54p-agent-pillars" in experience_css
    assert "max-width: 760px" in experience_css

    for key in (
        "analytics.harnessContextWatermark",
        "analytics.harnessToolLatency",
        "analytics.harnessCompactionRetained",
    ):
        assert i18n.count(f'"{key}"') == 2, key

    locales_root = WEB / "locales"
    for filename, keys in (
        ("r4Assessment.ts", ("r4.assets.columnActions", "r4.assets.inspectRelation")),
        ("v43Reports.ts", ("v43.reports.runs.finalReport", "v43.reports.runs.finalReportHint")),
    ):
        source = (locales_root / filename).read_text(encoding="utf-8")
        for key in keys:
            assert source.count(f'"{key}"') == 2, key


def test_v43_report_single_column_grids_are_bounded_on_narrow_viewports() -> None:
    css = _read("styles/v43-reports.css")
    rules = re.findall(r"([^{}]+)\{([^{}]*)\}", css)
    for selector in (
        ".v43-dossier-workspace",
        ".v43-report-blocks",
        ".v43-finding-list",
        ".v43-finding-card",
        ".v43-run-report-layout",
    ):
        assert any(
            selector in selectors
            and re.search(
                r"grid-template-columns:\s*minmax\(0,\s*1fr\)",
                body,
            )
            for selectors, body in rules
        ), selector
    tag_rule = next(
        body
        for selectors, body in rules
        if ".v43-tag-row .ant-tag" in selectors
    )
    assert "max-width: 100%;" in tag_rule
    assert "white-space: normal;" in tag_rule
    assert "overflow-wrap: anywhere;" in tag_rule
    assert "grid-template-columns: 1fr;" not in css


def test_project_run_context_and_sustained_operation_controls_are_wired() -> None:
    agent = _read("features/agent-chat/AgentChatPage.tsx")
    agent_launch = _read("features/agent-chat/agent-chat-launch.ts")
    agent_context = _read("features/agent-chat/use-agent-run-context.ts")
    authorization = _read("features/agent-chat/AgentAuthorizationCard.tsx")
    mission_deck = _read("features/agent-chat/AgentMissionDeck.tsx")
    run_context = _read("features/agent-chat/AgentRunContextControls.tsx")
    project_form = _read("features/projects/ProjectFormDrawer.tsx")
    project_context_defaults = _read("features/projects/ProjectRunContextDefaults.tsx")
    project_page = _read("features/projects/ProjectManagementPage.tsx")
    professional_tracking = _read("features/professional/ProfessionalTaskTracking.tsx")
    project_tasks = _read("features/project-tasks/ProjectTasksPage.tsx")
    operation_panel = _read("components/sustained-operation-panel.tsx")
    product_api = _read("product/product-api.ts")
    r3_locale = _read("locales/r3Product.ts")

    assert "runContext.requestContext" in agent
    assert "requestContext: runContext.requestContext" in agent
    assert "target_context: targetContext" in agent_context
    assert "continuity_mode: continuityMode" in agent_context
    assert "adapter_id: selectedAdapter.adapter_id" in agent_context
    assert "task_type: selectedAdapter.task_type" in agent_context
    assert "productApi.startWorkSessionRun" in agent_launch
    assert "AgentRunContextControls" in authorization
    assert "const runContextBlocked = runContext.targetContext === \"competition\" && !runContext.adapterId;" in authorization
    assert "AgentRunContextControls" in mission_deck
    assert "competitionAdapterRequired" in run_context
    assert "ProjectRunContextDefaults" in project_form
    assert "default_target_context" in project_context_defaults
    assert "default_continuity_mode" in project_context_defaults
    assert "default_target_context: values.defaultTargetContext" in project_page
    assert "SustainedOperationPanel" in professional_tracking
    assert "SustainedOperationPanel" in project_tasks
    assert "pauseRuntimeV3Operation" in operation_panel
    assert "resumeRuntimeV3Operation" in operation_panel
    assert "signalRuntimeV3Operation" in operation_panel
    assert "operationWaitReasonLabel" in operation_panel
    assert "getRuntimeV3Operation" in product_api
    assert "listProjectOperations" in product_api
    for key in (
        "r3.agent.runContextLabel",
        "r3.agent.liveContextHint",
        "r3.agent.competitionContextHint",
        "r3.projects.fieldDefaultTargetContext",
        "r3.operation.title",
        "r3.operation.cleanupUnverified",
        "r3.operation.runsTruncated",
        "r3.operation.waitReason.run_resume_failed",
    ):
        assert r3_locale.count(f'"{key}"') == 2, key


def test_g54c_normalized_result_presentation_contract() -> None:
    registry = _read("components/domain-result-registry.ts")
    panel = _read("components/domain-result-panel.tsx")
    workspace = _read("components/capability-results-workspace.tsx")
    product_result_panel = _read("components/product-result-panel.tsx")
    assets = _read("features/assets/AssetsPage.tsx")
    run_panel = _read("components/runtime-v3-run-panel.tsx")
    product_api = _read("product/product-api.ts")
    product_types = _read("types/product-v3.ts")
    locales = _read("locales/g54cResults.ts")
    i18n = _read("i18n.tsx")
    css = _read("styles/g54c-results.css")
    assessment_css = _read("styles/r4-assessment.css")
    root_styles = _read("styles.css")
    api_service = (ROOT / CONTROL / "runtime_v3_product_service.py").read_text(
        encoding="utf-8"
    )
    api_routes = (
        ROOT / CONTROL / "route_runtime_v3_product_reads.py"
    ).read_text(encoding="utf-8")

    assert "G54C_RESULTS_ZH" in i18n and "G54C_RESULTS_EN" in i18n
    assert '@import "./styles/g54c-results.css";' in root_styles
    assert "g54c-result-grid" in css
    assert "g54c-result-glance" in css
    assert "grid-template-columns: minmax(0, 1fr)" in css
    assert "overflow-wrap: anywhere" in css
    assert "@media (max-width: 1120px)" in css
    assert "@media (max-width: 760px)" in css
    assert "@media (max-width: 560px)" in css
    assert ".r4-asset-provenance-drawer" in assessment_css
    assert ".r4-provenance-id-tag.ant-tag" in assessment_css
    assert ".r4-provenance-run-link.ant-btn" in assessment_css

    for field in (
        "interface NormalizedCapabilityResult",
        "interface CapabilityResultAsset",
        "interface CapabilityResultCoverage",
        "interface CapabilityResultSignal",
        "interface CapabilityResultRelation",
        "interface CapabilityResultDelivery",
        "evidence_ids: string[]",
        "artifact_ids: string[]",
        "truncated: boolean",
        "unclassified: boolean",
    ):
        assert field in product_types, field

    assert "getProjectCapabilityResults" in product_api
    for query_name in (
        "run_id",
        "result_kind",
        "capability_id",
        "asset_type",
        "asset_value",
    ):
        assert query_name in product_api, query_name
        assert query_name in api_routes, query_name
        assert query_name in api_service, query_name
    assert "item.result_kind == kind" in api_service
    assert "item.capability_id == capability" in api_service
    assert "entry.asset_type.casefold() != normalized_asset_type" in api_service
    assert "canonical_asset_key(" in api_service

    assert "DOMAIN_RESULT_FILTER_GROUPS" in registry
    assert "domainResultGroup(" in registry
    assert "orderedResultFields" in registry
    assert "unknown" in registry

    for token in (
        "CapabilityResultPanel",
        "AssetCard",
        "CoverageRow",
        "SignalRow",
        "RelationRow",
        "DeliveryCard",
        "evidence_ids",
        "artifact_ids",
        "unclassified",
        "truncated",
        "trust_level",
        "runtimeV3UserTarget",
        "runtimeV3ObservationTrustLabel",
        "Children.toArray(children)",
        "showCapabilityLabel",
        "capabilityLabel !== rawCapabilityId",
        "normalizeReadableText(compactSignal.summary, 180)",
    ):
        assert token in panel, token
    assert "redaction_state" not in panel
    assert "NON_DISPLAY_RESULT_FIELDS" in registry
    assert '"submission_id"' in registry
    assert '"pattern_sha256"' in registry
    assert '"value_sha256"' in registry
    for forbidden in ("JSON.parse(", "verdict", "finding_id", "official_claim"):
        assert forbidden not in panel, forbidden

    assert "useProjectCapabilityResults" in workspace
    assert "useProjectAssetCapabilityResults" in workspace
    assert "CapabilityResultsWorkspace" in workspace
    assert "RunCapabilityResultsPanel" in workspace
    assert "destroyOnHidden" in workspace
    assert "usePaging(" in workspace
    assert "<Pagination {...paging.pagination} total={filtered.length} />" in workspace
    assert "setKind(" in workspace and "setCapability(" in workspace
    assert "setRunFilter(" in workspace
    assert "result={result}" in product_result_panel
    assert "CapabilityResultPanel" in product_result_panel

    assert "useProjectAssetCapabilityResults(" in assets
    assert "useProjectCapabilityResults(projectId)" in assets
    assert "g54c.result.tabResults" in assets
    assert "capabilityResultsQuery.isLoading" in assets
    assert 'capabilityResultsQuery.data ? formatCount(capabilityResultsQuery.data.total) : "…"' in assets
    assert "function ProvenanceIdList(" not in assets
    assert "function compactProvenanceId(" not in assets
    assert "r4-asset-provenance-drawer" in assets
    assert "selectedAsset.observation_ids.length" in assets
    assert "selectedAsset.evidence_ids.length" in assets
    assert "selectedAsset.artifact_ids.length" in assets
    assert "answer_sha256" not in panel
    assert "submission_id" not in panel
    assert "JSON.stringify(result" not in panel
    assert "g54c.result.delivery.unverifiedCandidate" in panel
    assert "RunCapabilityResultsPanel" in run_panel
    assert "projectId={view.summary.project_id || \"\"}" in run_panel

    zh_block, en_block = locales.split("export const G54C_RESULTS_EN", 1)
    zh_keys = set(re.findall(r'"(g54c\.[^"]+)":', zh_block))
    en_keys = set(re.findall(r'"(g54c\.[^"]+)":', en_block))
    assert zh_keys == en_keys
    assert len(zh_keys) >= 70
    assert not re.search(r"[\u4e00-\u9fff]", en_block)

    manifest = json.loads(
        (ROOT / "tests/fixtures/runtime-v3/g51b-domain-holdouts.json").read_text(
            encoding="utf-8"
        )
    )
    domain_ids = {item["domain_id"] for item in manifest["domains"]}
    assert domain_ids == {
        "reconnaissance",
        "web_api",
        "whitebox_vuln_repair",
        "cryptography",
        "reverse_pwn",
        "forensics",
        "host_ad",
        "cloud",
        "supply_chain",
        "osint",
        "adversarial",
        "misc",
        "integrated_pentest_e2e",
        "competition_benchmark",
    }

    exact_block = registry.split("const EXACT_GROUPS", 1)[1].split(
        "const PREFIX_GROUPS", 1
    )[0]
    prefix_block = registry.split("const PREFIX_GROUPS", 1)[1].split(
        "const CAPABILITY_PREFIX_GROUPS", 1
    )[0]
    capability_prefix_block = registry.split(
        "const CAPABILITY_PREFIX_GROUPS", 1
    )[1].split("export function domainResultGroup", 1)[0]
    exact_groups = dict(
        re.findall(
            r'^\s*([A-Za-z0-9_]+):\s*"([a-z0-9_]+)"',
            exact_block,
            re.MULTILINE,
        )
    )
    prefix_groups = re.findall(
        r'\["([^"]+)",\s*"([a-z0-9_]+)"\]', prefix_block
    )
    capability_prefix_groups = re.findall(
        r'\["([^"]+)",\s*"([a-z0-9_]+)"\]', capability_prefix_block
    )

    def mapped_group(result_kind: str, capability_id: str) -> str:
        kind = result_kind.lower()
        capability = capability_id.lower()
        if kind in exact_groups:
            return exact_groups[kind]
        for prefix, group in prefix_groups:
            if kind.startswith(prefix):
                return group
        for prefix, group in capability_prefix_groups:
            if capability.startswith(prefix):
                return group
        return "unknown"

    output_source = (ROOT / "agent/tools/capability_outputs.py").read_text(
        encoding="utf-8"
    )
    capability_outputs = {
        capability: tuple(re.findall(r'"([^"]+)"', kinds))
        for capability, kinds in re.findall(
            r'"([^"]+)": \(([^)]*)\)', output_source
        )
    }
    assert len(capability_outputs) >= 110
    covered_groups: set[str] = set()
    unmapped: list[tuple[str, str]] = []
    for capability_id, result_kinds in capability_outputs.items():
        for result_kind in result_kinds:
            group = mapped_group(result_kind, capability_id)
            if group == "unknown":
                unmapped.append((capability_id, result_kind))
            else:
                covered_groups.add(group)
    assert unmapped == [
        ("assessment.plan.propose", "assessment_plan_proposal")
    ]
    assert covered_groups == {
        "recon_osint",
        "web_api",
        "whitebox_repair",
        "crypto_re_pwn",
        "forensics_adversarial",
        "host_ad",
        "cloud",
        "supply_chain",
        "exploitation_e2e",
        "competition",
    }

    for domain in manifest["domains"]:
        for capability_id in domain["holdout_capability_ids"]:
            assert capability_id in capability_outputs
            for result_kind in capability_outputs[capability_id]:
                assert mapped_group(result_kind, capability_id) != "unknown"

    for key in (
        "g54c.result.group.reconOsint",
        "g54c.result.group.webApi",
        "g54c.result.group.whiteboxRepair",
        "g54c.result.group.cryptoRePwn",
        "g54c.result.group.forensicsAdversarial",
        "g54c.result.group.hostAd",
        "g54c.result.group.cloud",
        "g54c.result.group.supplyChain",
        "g54c.result.group.exploitationE2e",
        "g54c.result.group.competition",
        "g54c.result.group.unknown",
    ):
        assert key in zh_keys and key in en_keys, key


def test_budget_extension_ui_contract_covers_all_run_ceilings() -> None:
    modal = _read("components/runtime-v3-budget-extension-modal.tsx")
    controls = _read("components/runtime-v3-run-controls.tsx")
    budget_fields = _read("features/task-config/TaskRunBudgetFields.tsx")
    types = _read("types/runtime-v3.ts")

    assert "RuntimeV3BudgetExtensionModal" in controls
    assert 'summary?.status === "partial"' in controls
    assert 'summary.terminal_reason === "budget_exhausted"' in controls
    assert "api.resumeRuntimeV3Run(runId, payload)" in controls
    for field in (
        "max_cost_usd",
        "max_uncached_tokens",
        "max_tool_calls",
        "max_total_tokens",
        "max_steps",
    ):
        assert field in modal
        assert field in types
    assert '"operator_budget_extension"' in modal
    assert "budgetUsed" in modal
    assert "budgetUnlimited" in modal
    assert "unitTokens" in modal
    assert "budgetTitle" in budget_fields
    assert "restoreBudgetInheritance" in budget_fields
    assert "r3.taskConfig.maxCost" in budget_fields
    assert "r3.taskConfig.maxUncachedTokens" in budget_fields
    assert "r3.taskConfig.maxToolCalls" in budget_fields


def test_onboarding_page_owns_its_single_column_r3_layout() -> None:
    onboarding_css = _read("styles/onboarding.css")
    page_rule = re.search(r"\.onboarding-page\s*\{([^}]*)\}", onboarding_css)

    assert page_rule is not None
    declarations = page_rule.group(1)
    assert re.search(r"display\s*:\s*grid", declarations)
    assert re.search(
        r"grid-template-columns\s*:\s*minmax\(\s*0\s*,\s*1fr\s*\)",
        declarations,
    )


def test_environment_capability_issues_are_structured_and_paginated() -> None:
    component = _read("components/operator-environment-capability-issues.tsx")
    onboarding = _read("features/onboarding/OnboardingPage.tsx")
    readiness_modal = _read(
        "features/settings/OperatorEnvironmentReadinessModal.tsx",
    )

    assert "Pagination" in component
    assert "showSizeChanger={false}" in component
    assert "operator-capability-issue-row" in component
    assert "onboarding.environment.capabilityIssues" in onboarding
    assert "OperatorEnvironmentCapabilityIssues" in onboarding
    assert "pageSize={3}" in onboarding
    assert 'readiness.capability_issues.slice(0, 6)' not in onboarding
    assert ".join(\" · \")" not in onboarding[onboarding.index("capability_issues.length"):]
    assert "OperatorEnvironmentCapabilityIssues" in readiness_modal
    assert "pageSize={5}" in readiness_modal
    for reason in (
        "reason.missingBinary",
        "reason.missingPythonModule",
        "reason.missingProviderBinaries",
    ):
        assert reason in component


def test_high_cardinality_cards_use_explicit_pagination_not_inner_scroll() -> None:
    projects = _read("features/projects/ProjectManagementPage.tsx")
    reports = _read("features/reports/ReportsPage.tsx")
    coverage = _read("components/product-coverage-matrix.tsx")
    project_css = _read("styles/r3-product.css")
    report_css = _read("styles/v43-reports.css")

    assert "usePaging(" in projects
    assert "<Pagination" in projects
    assert "visibleProjects.map" in projects
    assert "max-height: 330px" not in project_css

    assert "usePaging(" in reports
    assert "<Pagination" in reports
    assert "visibleRuns.map" in reports
    assert "max-height: 720px" not in report_css

    assert "usePaging(" in coverage
    assert "pagination={paging.pagination}" in coverage
    assert "visibleDimensions.map" in coverage
    assert "<Pagination" in coverage


def test_professional_report_and_verified_result_reading_contract() -> None:
    reports = _read("features/reports/ReportsPage.tsx")
    report_reader = _read("components/report-block-reader.tsx")
    verified = _read("components/verified-finding-card.tsx")
    evidence_drawer = _read("components/evidence-drawer.tsx")
    run_panel = _read("components/runtime-v3-run-panel.tsx")
    proof_reader = _read("components/proof-chain-viewer.tsx")
    professional = _read("components/professional-report-reader.tsx")
    markdown_view = _read("components/markdown-view.tsx")
    readable = _read("components/readable-excerpt.tsx")
    report_css = _read("styles/v43-reports.css")
    runtime_css = _read("styles/runtime-v3-presentation.css")
    i18n = _read("i18n.tsx")
    report_i18n = _read("locales/v43Reports.ts")

    assert "ProfessionalReportReader" in reports
    assert "report.documents" in reports
    assert "dossier.documents" in reports
    assert "reportLanguage" in reports
    assert "onExport(\"markdown\")" not in reports
    assert "v43-final-report-body" in reports
    assert "archive_path" not in professional
    assert "content_sha256" not in professional
    assert "canonicalSnapshotNote" not in professional
    assert "ReactMarkdown" not in professional
    assert "MarkdownView" in professional
    assert "onLanguageChange" in professional
    assert "hideLeadingHeading" in professional
    assert 'import ReactMarkdown from "react-markdown"' in markdown_view
    assert "remarkGfm" in markdown_view
    assert "remarkMath" in markdown_view
    assert "rehypeKatex" in markdown_view
    assert 'import "katex/dist/katex.min.css"' in markdown_view
    assert "normalizeMarkdown" in markdown_view
    assert "transformOutsideMarkdownLiterals(line, legacyFormulaToMath)" in markdown_view
    assert 'output.push("$$", displayMath[1], "$$")' in markdown_view
    assert report_reader.count("acceptedResult ? <VerifiedResultPanel") == 1
    assert "normalizeReadableText" in readable
    assert "ReadableExcerpt" in verified
    assert "VerifiedResultPanel" in verified
    assert "verifiedResult" in verified
    assert "titleRepeatsSummary" in verified
    assert "compactReference" not in verified
    assert "<code title={id}>" not in verified
    assert "finding.aliases.map" not in verified
    assert "ReadableExcerpt" in evidence_drawer
    assert "TechnicalRawText" not in evidence_drawer
    assert "<Text code>{evidence.evidence_id}</Text>" not in evidence_drawer
    assert "reports.evidence.sha256" not in evidence_drawer
    assert "runtimeV3UserTarget" in evidence_drawer
    assert "ReadableExcerpt" in run_panel
    assert "ReadableExcerpt" in proof_reader
    assert "canonical-audit" not in run_panel
    assert "ReactMarkdown" not in run_panel
    assert "artifactSha" not in run_panel
    assert "action_sha256" not in run_panel
    assert "scope_hash" not in run_panel
    assert "{item.approval_id}</Text>" not in run_panel
    assert "item.sha256" not in proof_reader
    assert "MissingNodeRow" not in proof_reader
    assert "runtimeV3UserTarget" in proof_reader
    assert "accepted tool action" not in run_panel.lower()
    assert ".professional-report-reader" in report_css
    assert ".professional-report-actions" in report_css
    assert ".katex-display" in report_css
    assert ".verified-result-panel" in runtime_css
    assert ".readable-excerpt" in runtime_css
    assert i18n.count('"runtimeV3.finding.verifiedResult"') == 2
    assert i18n.count('"runtimeV3.finding.verifiedFindingTitle"') == 2
    assert report_i18n.count('"v43.reports.language.zh-CN"') == 2
    assert report_i18n.count('"v43.reports.language.en-US"') == 2


def test_primary_runtime_surfaces_render_user_labels_not_internal_record_ids() -> None:
    files = (
        "components/runtime-v3-run-panel.tsx",
        "components/verified-finding-card.tsx",
        "components/verified-result-panel.tsx",
        "components/evidence-drawer.tsx",
        "components/proof-chain-viewer.tsx",
        "components/report-block-reader.tsx",
        "components/delivery-outcome-card.tsx",
        "components/product-run-provenance.tsx",
        "components/domain-result-panel.tsx",
        "features/reports/ReportsPage.tsx",
        "features/project-tasks/ProjectTasksPage.tsx",
    )
    raw_internal_render = re.compile(
        r"<(?:Text code|code)[^>]*>\{[^}]*(?:"
        r"evidence_id|observation_id|artifact_id|claim_id|verdict_id|finding_id|"
        r"approval_id|run_id|project_id|submission_id|sha256|archive_path|"
        r"content_sha256|source_sha256|projection_sha256)[^}]*\}",
        re.IGNORECASE,
    )
    for relative in files:
        source = _read(relative)
        assert not raw_internal_render.search(source), relative
        for forbidden in ("workspace://", "runtime-v3-workspaces", "[REDACTED]"):
            assert forbidden not in source, (relative, forbidden)

    report_reader = _read("components/professional-report-reader.tsx")
    assert "archive_path" not in report_reader
    assert "content_sha256" not in report_reader
    assert "canonicalSnapshotNote" not in report_reader
    assert "v43.reports.language.zh-CN" in report_reader
    assert "v43.reports.language.en-US" in report_reader
    assert "MarkdownView" in report_reader

    reports = _read("features/reports/ReportsPage.tsx")
    assert "canonical_markdown" not in reports
    assert "projection_sha256" not in reports
    assert "{report.run_id}" not in reports
    assert "{run.run_id}</Text>" not in reports

    run_panel = _read("components/runtime-v3-run-panel.tsx")
    assert "canonical-audit" not in run_panel
    assert "view.report.markdown" not in run_panel
    assert "<Text code>{summary.run_id}</Text>" not in run_panel

    evidence_drawer = _read("components/evidence-drawer.tsx")
    assert "TechnicalRawText" not in evidence_drawer
    assert "reports.evidence.sha256" not in evidence_drawer
    assert "runtimeV3UserTarget" in evidence_drawer

    proof_reader = _read("components/proof-chain-viewer.tsx")
    assert "item.sha256" not in proof_reader
    assert "MissingNodeRow" not in proof_reader
    assert "runtimeV3UserTarget" in proof_reader


def test_analysis_summaries_render_markdown_and_artifacts_preview_before_download() -> None:
    proof_reader = _read("components/proof-chain-viewer.tsx")
    verified_finding = _read("components/verified-finding-card.tsx")
    run_panel = _read("components/runtime-v3-run-panel.tsx")
    run_card = _read("components/product-run-card.tsx")
    agent_tree = _read("components/product-agent-tree.tsx")
    project_tasks = _read("features/project-tasks/ProjectTasksPage.tsx")
    evidence_drawer = _read("components/evidence-drawer.tsx")
    preview_drawer = _read("components/artifact-preview-drawer.tsx")
    markdown_view = _read("components/markdown-view.tsx")

    assert "MarkdownExcerpt" in proof_reader
    assert "ReadableExcerpt text={selected.finding_summary}" not in proof_reader
    assert "MarkdownExcerpt" in verified_finding
    assert "MarkdownExcerpt" in run_panel
    assert "MarkdownExcerpt" in run_card
    assert "run.objective" in run_card
    assert "r3-run-card-select" in run_card
    assert "MarkdownExcerpt" in agent_tree
    assert "node.objective" in agent_tree
    assert "MarkdownExcerpt" in project_tasks
    assert "selectedTask.objective" in project_tasks
    assert "function MarkdownExcerpt" in markdown_view
    assert "normalizeExcerptMarkdown" in markdown_view

    assert "ArtifactPreviewDrawer" in evidence_drawer
    assert "ArtifactPreviewDrawer" in run_panel
    assert "fetchRuntimeV3Artifact" in preview_drawer
    assert "MarkdownView" in preview_drawer
    for required in (
        "text/markdown",
        "application/json",
        "application/pdf",
        "image/",
        "previewOversize",
        "previewBinary",
    ):
        assert required in preview_drawer, required
    assert "dangerouslySetInnerHTML" not in preview_drawer
