from __future__ import annotations

from pathlib import Path
import sys
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "skill-service"))
sys.path.insert(0, str(ROOT / "services" / "knowledge-service"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.app_helpers import _agent_context_skills  # noqa: E402
from netsec_control_plane import app as app_module
from netsec_control_plane.agent_runtime import AgentRuntimeTask
from netsec_skill_service import SkillRegistry  # noqa: E402


def test_task_forced_skills_enter_the_agent_context() -> None:
    available, _total, forced, _warnings = _agent_context_skills(
        SkillRegistry(),
        events=(),
        mission_id="",
        conversation_id="",
        target_assets=(),
        assessment=None,
        forced_skill_names=("file-upload-validation",),
    )

    assert any(item.name == "file-upload-validation" for item in available)
    assert [item.name for item in forced] == ["file-upload-validation"]
    assert forced[0].body


def test_runtime_context_uses_agent_runtime_retrieval_limits(monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_context_builder(_engagement_id, request, **_kwargs):
        captured["request"] = request
        return SimpleNamespace(context_fingerprint="fingerprint")

    monkeypatch.setattr(app_module, "_build_agent_context_response", fake_context_builder)
    task = AgentRuntimeTask(
        task_id="task",
        engagement_id="eng",
        agent_role="host_pentest",
        title="Host",
        objective="Validate",
        status="ready",
        phase="l3_safe_validation",
        worker_kind="host_pentest",
        metadata={
            "knowledge_enabled": True,
            "skills": ["wstg-inpv-05", "wstg-injection", "fp-check", "extra"],
        },
    )
    config = SimpleNamespace(
        enable_knowledge_default=True,
        max_knowledge_hits=4,
        max_forced_skills=2,
    )
    runtime = SimpleNamespace(
        active_agent_runtime_config_store=SimpleNamespace(get_document=lambda: config),
        active_model_config_store=None,
        active_skill_registry=None,
        active_knowledge_registry=None,
        active_knowledge_sql_store=None,
        active_knowledge_embedding_provider=None,
        active_knowledge_catalog_store=None,
        active_settings=SimpleNamespace(tools_path="tools.yaml"),
        active_mcp_connector_store=SimpleNamespace(catalog_path=lambda: "mcp.yaml"),
        active_store=SimpleNamespace(),
    )
    monkeypatch.setattr(
        app_module,
        "_runtime_task_context_role",
        lambda *args, **kwargs: "host_pentest",
    )

    app_module._build_runtime_task_agent_context("eng", task, runtime=runtime)

    request = captured["request"]
    assert request.max_knowledge_hits == 4
    assert request.forced_skill_names == ("wstg-inpv-05", "wstg-injection")
