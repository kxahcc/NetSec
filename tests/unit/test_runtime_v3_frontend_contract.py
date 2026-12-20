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
    for relative in (
        "features/assets/AssetsPage.tsx",
        "features/analytics/RuntimeV3AnalyticsPage.tsx",
        "features/reports/ReportsPage.tsx",
    ):
        source = _read(relative)
        assert "api.runtimeV3Runs(" in source, relative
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
    assert "api.mcpConnectors()" in controller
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
