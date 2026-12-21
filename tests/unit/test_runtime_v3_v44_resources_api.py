from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[2]
for relative in (
    "packages/contracts",
    "services/control_plane",
    "services/knowledge",
    "services/skills",
):
    path = str(ROOT / relative)
    if path not in sys.path:
        sys.path.insert(0, path)

from netsec_control_plane import create_app  # noqa: E402
from netsec_control_plane.model_config import (  # noqa: E402
    LocalModelConfigStore,
    ModelProviderDefaults,
)
from netsec_control_plane.runtime_v3_assessment_registry import (  # noqa: E402
    ASSESSMENT_TEMPLATES,
    AssessmentTemplateDefinition,
)
from netsec_control_plane.system_config import (  # noqa: E402
    KnowledgeObjectStorageConfigDocument,
)
from netsec_knowledge_service import (  # noqa: E402
    KnowledgeCatalogStore,
    KnowledgeRegistry,
    LexicalKnowledgeRetrievalBackend,
)
from netsec_skill_service import (  # noqa: E402
    SkillAvailabilityStore,
    SkillRegistry,
)
from tests.unit.runtime_v3_control_plane_support import (  # noqa: E402
    runtime_v3_settings,
)


class _FakeMCPStore:
    def __init__(self) -> None:
        self.connectors = (
            SimpleNamespace(
                server_id="lookup",
                enabled=True,
                approval_status="approved",
                availability="configured",
                transport="http",
                risk_level="low",
                prompt_hint="Read-only asset lookup",
                notes="Approved fixture connector",
                command=("server", "--secret=MCP_API_SECRET"),
                url="https://private.example.test/mcp",
                checks=(
                    SimpleNamespace(status="ok", check_id="http_url"),
                    SimpleNamespace(
                        status="ok",
                        check_id="server_approval",
                    ),
                ),
                credentials=(
                    SimpleNamespace(required=True, configured=True),
                ),
                updated_at="2026-12-20T08:00:00Z",
            ),
            SimpleNamespace(
                server_id="pending-mcp",
                enabled=True,
                approval_status="pending",
                availability="pending_approval",
                transport="stdio",
                risk_level="medium",
                prompt_hint="Pending connector",
                notes="Awaiting approval",
                command=("server",),
                url=None,
                checks=(),
                credentials=(),
                updated_at="2026-12-20T08:00:00Z",
            ),
            SimpleNamespace(
                server_id="disabled-mcp",
                enabled=False,
                approval_status="approved",
                availability="disabled",
                transport="http",
                risk_level="low",
                prompt_hint="Disabled connector",
                notes="",
                command=(),
                url="https://disabled.example.test/mcp",
                checks=(),
                credentials=(),
                updated_at="2026-12-20T08:00:00Z",
            ),
        )
        self.tool_schemas = (
            SimpleNamespace(server_id="lookup", tool_name="lookup_asset"),
            SimpleNamespace(server_id="lookup", tool_name="lookup_host"),
            SimpleNamespace(server_id="pending-mcp", tool_name="pending_tool"),
        )

    def response(self) -> SimpleNamespace:
        return SimpleNamespace(
            connectors=self.connectors,
            tool_schemas=self.tool_schemas,
            source="runtime_config",
        )


def _write_skill(root: Path, name: str, status: str) -> None:
    directory = root / name
    directory.mkdir(parents=True, exist_ok=True)
    frontmatter = (
        "schema_version: netsec.runtime_v3_skill/1\n"
        f"name: {name}\n"
        "version: 1.0.0\n"
        f"status: {status}\n"
        f"summary: {name} summary\n"
        "risk: safe_mode\n"
    )
    if status == "approved":
        frontmatter += (
            "review:\n"
            "  sanitized: true\n"
            "  reviewed_by: pytest\n"
        )
    (directory / "SKILL.md").write_text(
        f"---\n{frontmatter}---\n# {name}\n",
        encoding="utf-8",
    )


def _client(
    tmp_path: Path,
    monkeypatch,
    *,
    auth_enabled: bool = False,
    allow_self_registration: bool = False,
) -> TestClient:
    monkeypatch.setenv("NETSEC_TEST_DISABLE_BOOTSTRAP", "1")
    monkeypatch.setenv("NETSEC_ADMIN_PASSWORD", "AdminPass123!")
    model_store = LocalModelConfigStore(
        ModelProviderDefaults(),
        config_path=tmp_path / "config" / "model-provider.json",
        secret_path=tmp_path / "secrets" / "model-provider.env",
        environ={},
    )
    skills_root = tmp_path / "skills"
    _write_skill(skills_root, "alpha-skill", "approved")
    _write_skill(skills_root, "beta-skill", "approved")
    _write_skill(skills_root, "draft-skill", "draft")
    registry = SkillRegistry(
        skills_root,
        plugin_root=skills_root,
        availability_store=SkillAvailabilityStore(
            tmp_path / "skill-availability.json"
        ),
        catalog_cache_path=tmp_path / "skill-catalog-cache.json",
    )
    registry.set_enabled("beta-skill", False)

    empty_knowledge = tmp_path / "empty-knowledge"
    empty_knowledge.mkdir()
    knowledge_registry = KnowledgeRegistry(
        root=empty_knowledge,
        retrieval_backend=LexicalKnowledgeRetrievalBackend(
            graph_expansion=True
        ),
    )
    knowledge_catalog = KnowledgeCatalogStore(
        runtime_root=tmp_path / "knowledge-runtime",
        registry=knowledge_registry,
        retrieval_strategy="bm25",
        graph_expansion_enabled=True,
    )
    settings = runtime_v3_settings(
        tmp_path,
        auth_enabled=auth_enabled,
        allow_self_registration=allow_self_registration,
        database_url=f"sqlite:///{tmp_path / 'knowledge.sqlite3'}",
        knowledge_object_storage=KnowledgeObjectStorageConfigDocument(
            local_path=str(tmp_path / "knowledge-objects"),
        ),
    )
    return TestClient(
        create_app(
            model_config_store=model_store,
            mcp_connector_store=_FakeMCPStore(),
            skill_registry=registry,
            knowledge_registry=knowledge_registry,
            knowledge_catalog_store=knowledge_catalog,
            settings=settings,
        )
    )


def _create_project(client: TestClient, project_id: str, headers=None) -> None:
    response = client.post(
        "/runtime-v3/projects",
        headers=headers or {},
        json={
            "project_id": project_id,
            "title": f"Project {project_id}",
            "targets": ["example.test"],
            "risk_mode": "manual_review",
        },
    )
    assert response.status_code == 201, response.text


def test_v44_catalog_and_project_matrix_api_use_live_sources(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    _create_project(client, "proj-v44")

    catalog_response = client.get("/runtime-v3/resources/catalog")
    assert catalog_response.status_code == 200, catalog_response.text
    catalog = catalog_response.json()
    assert len(catalog["projection_sha256"]) == 64
    assert catalog["metrics"] == {
        "mcp_connectors": 3,
        "skills": 3,
        "knowledge_collections": 0,
        "healthy_items": 2,
        "attention_items": 4,
        "project_count": 1,
    }
    assert catalog["knowledge_retrieval"]["strategy"] == "bm25"
    assert catalog["knowledge_retrieval"]["graph_expansion_enabled"] is True
    assert catalog["knowledge_retrieval"]["default_requires_embeddings"] is False

    mcp = {item["resource_id"]: item for item in catalog["mcp_connectors"]}
    assert mcp["lookup"]["health"] == "available"
    assert mcp["lookup"]["tools"] == ["lookup_asset", "lookup_host"]
    assert mcp["lookup"]["project_usage_count"] == 0
    assert mcp["pending-mcp"]["health"] == "pending_approval"
    assert mcp["disabled-mcp"]["health"] == "disabled"
    serialized = json.dumps(catalog, ensure_ascii=False)
    assert "MCP_API_SECRET" not in serialized
    assert "private.example.test" not in serialized

    skills = {item["resource_id"]: item for item in catalog["skills"]}
    assert skills["alpha-skill"]["health"] == "available"
    assert skills["beta-skill"]["health"] == "disabled"
    assert skills["draft-skill"]["health"] == "pending_approval"

    project = client.get("/runtime-v3/projects/proj-v44").json()
    policy = project["config_snapshot"]["resource_policy"]
    policy["skills"] = {"mode": "allowlist", "ids": ["alpha-skill"]}
    policy["mcp_connectors"] = {"mode": "allowlist", "ids": ["lookup"]}
    updated = client.put(
        "/runtime-v3/projects/proj-v44/resource-policy",
        json={"policy": policy, "reason": "V4.4 matrix test"},
    )
    assert updated.status_code == 200, updated.text

    refreshed = client.get("/runtime-v3/resources/catalog").json()
    refreshed_mcp = {
        item["resource_id"]: item for item in refreshed["mcp_connectors"]
    }
    refreshed_skills = {
        item["resource_id"]: item for item in refreshed["skills"]
    }
    assert refreshed_mcp["lookup"]["project_usage_count"] == 1
    assert refreshed_mcp["lookup"]["project_ids"] == ["proj-v44"]
    assert refreshed_skills["alpha-skill"]["project_usage_count"] == 1
    assert refreshed_skills["beta-skill"]["project_usage_count"] == 0

    matrix_response = client.get(
        "/runtime-v3/projects/proj-v44/resource-matrix"
    )
    assert matrix_response.status_code == 200, matrix_response.text
    matrix = matrix_response.json()
    assert matrix["project_id"] == "proj-v44"
    assert matrix["read_only"] is True
    assert matrix["edit_workspace"] == "projects"
    assert len(matrix["projection_sha256"]) == 64
    categories = {item["category"]: item for item in matrix["categories"]}
    assert set(categories) == {
        "capability_packs",
        "environment_profiles",
        "skills",
        "mcp_connectors",
        "knowledge_collections",
    }
    assert categories["skills"]["mode"] == "allowlist"
    assert categories["skills"]["effective_ids"] == ["alpha-skill"]
    assert categories["skills"]["disabled_ids"] == []
    assert categories["mcp_connectors"]["effective_ids"] == ["lookup"]
    assert categories["knowledge_collections"]["mode"] == "none"


def test_v44_project_matrix_and_catalog_usage_are_owner_scoped(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(
        tmp_path,
        monkeypatch,
        auth_enabled=True,
        allow_self_registration=True,
    )
    alice = client.post(
        "/auth/register",
        json={"username": "alice", "password": "AlicePass123!"},
    )
    bob = client.post(
        "/auth/register",
        json={"username": "bob", "password": "BobPass123!"},
    )
    assert alice.status_code == 200, alice.text
    assert bob.status_code == 200, bob.text
    alice_headers = {
        "Authorization": f"Bearer {alice.json()['tokens']['access_token']}"
    }
    bob_headers = {
        "Authorization": f"Bearer {bob.json()['tokens']['access_token']}"
    }
    _create_project(client, "alice-project", alice_headers)
    _create_project(client, "bob-project", bob_headers)

    bob_view = client.get(
        "/runtime-v3/projects/bob-project",
        headers=bob_headers,
    ).json()
    bob_policy = bob_view["config_snapshot"]["resource_policy"]
    bob_policy["mcp_connectors"] = {
        "mode": "allowlist",
        "ids": ["lookup"],
    }
    assert client.put(
        "/runtime-v3/projects/bob-project/resource-policy",
        headers=bob_headers,
        json={"policy": bob_policy, "reason": "Bob enables lookup"},
    ).status_code == 200

    alice_catalog = client.get(
        "/runtime-v3/resources/catalog",
        headers=alice_headers,
    ).json()
    alice_lookup = next(
        item
        for item in alice_catalog["mcp_connectors"]
        if item["resource_id"] == "lookup"
    )
    assert alice_lookup["project_usage_count"] == 0
    assert alice_catalog["metrics"]["project_count"] == 1

    bob_catalog = client.get(
        "/runtime-v3/resources/catalog",
        headers=bob_headers,
    ).json()
    bob_lookup = next(
        item
        for item in bob_catalog["mcp_connectors"]
        if item["resource_id"] == "lookup"
    )
    assert bob_lookup["project_usage_count"] == 1
    assert bob_lookup["project_ids"] == ["bob-project"]

    assert client.get(
        "/runtime-v3/projects/alice-project/resource-matrix",
        headers=bob_headers,
    ).status_code == 404
    assert client.get(
        "/runtime-v3/projects/alice-project/resource-matrix",
        headers=alice_headers,
    ).status_code == 200


def test_v44_resource_health_and_project_policy_block_template_and_launch(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    _create_project(client, "proj-v44-prereq")
    monkeypatch.setitem(
        ASSESSMENT_TEMPLATES,
        "v44_resource_required",
        AssessmentTemplateDefinition(
            template_id="v44_resource_required",
            title_key="assessment.template.attackSurfaceBaseline.title",
            description_key="assessment.template.attackSurfaceBaseline.description",
            perspective_ids=("attack_surface",),
            default_assessment_focus=("attack_surface",),
            coverage_blueprint_refs=(),
            required_skill_ids=("alpha-skill",),
        ),
    )

    blocked = {
        item["template_id"]: item
        for item in client.get(
            "/runtime-v3/assessment-templates",
            params={"project_id": "proj-v44-prereq"},
        ).json()
    }["v44_resource_required"]
    assert blocked["availability"] == "blocked"
    assert blocked["blocked_reason_key"] == "assessment.template.reason.missingResource"
    assert "skills:alpha-skill" in blocked["requirements"]

    project = client.get("/runtime-v3/projects/proj-v44-prereq").json()
    policy = project["config_snapshot"]["resource_policy"]
    policy["skills"] = {"mode": "allowlist", "ids": ["alpha-skill"]}
    assert client.put(
        "/runtime-v3/projects/proj-v44-prereq/resource-policy",
        json={"policy": policy, "reason": "enable V4.4 required skill"},
    ).status_code == 200

    ready = {
        item["template_id"]: item
        for item in client.get(
            "/runtime-v3/assessment-templates",
            params={"project_id": "proj-v44-prereq"},
        ).json()
    }["v44_resource_required"]
    assert ready["availability"] == "ready"
    assert ready["blocked_reason_key"] == ""
    assert ready["requirements"] == []

    created = client.post(
        "/runtime-v3/projects/proj-v44-prereq/work-items",
        json={
            "title": "V4.4 prerequisite task",
            "metadata": {"template_id": "v44_resource_required"},
        },
    )
    assert created.status_code == 201, created.text
    work_item_id = created.json()["item"]["work_item_id"]

    policy["skills"] = {"mode": "none", "ids": []}
    assert client.put(
        "/runtime-v3/projects/proj-v44-prereq/resource-policy",
        json={"policy": policy, "reason": "disable required skill"},
    ).status_code == 200

    launch = client.post(
        f"/runtime-v3/work-items/{work_item_id}:launch",
        json={},
    )
    assert launch.status_code == 409, launch.text
    assert launch.json()["detail"]["code"] == "resource_unavailable"
    assert "skills:alpha-skill" in launch.json()["detail"]["details"]["requirements"]
