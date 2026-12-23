from __future__ import annotations

import sys
from pathlib import Path

import pytest
from pydantic import ValidationError


ROOT = Path(__file__).resolve().parents[2]
for relative in (
    "packages/contracts",
    "services/control_plane",
    "services/skills",
    "services/knowledge",
):
    path = str(ROOT / relative)
    if path not in sys.path:
        sys.path.insert(0, path)

from agent.providers.model_runtime import response_language_instruction  # noqa: E402
from agent.runtime import RuntimeV3ContextBuilder, RuntimeV3SQLiteStore  # noqa: E402
from agent.verification.reporting import RuntimeReportBuilder  # noqa: E402
from netsec_control_plane.runtime_v3_execution import (  # noqa: E402
    RuntimeV3RunManager,
    RuntimeV3RunRequest,
)
from netsec_control_plane.runtime_v3_product_models import (  # noqa: E402
    WorkSessionRunCreateRequest,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    RunStatus,
    TaskSpec,
    TerminationReason,
)
from netsec_skill_service import (  # noqa: E402
    SkillAvailabilityStore,
    SkillRegistry,
)


def test_response_language_is_typed_and_flows_into_frozen_task_context(tmp_path: Path) -> None:
    request = RuntimeV3RunRequest(
        objective="审计授权目标",
        target="https://example.test",
        task_type="web",
        scope_targets=("https://example.test",),
        response_language="zh-CN",
    )
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    task = manager._task_for("run-language", request)
    manager.store.create_run("run-language", task)
    builder = RuntimeV3ContextBuilder()
    context = builder.build(
        run_id="run-language",
        step=0,
        task=task,
        observations=(),
        capabilities=(),
    )
    english = builder.build(
        run_id="run-language",
        step=0,
        task=task.model_copy(update={"response_language": "en-US"}),
        observations=(),
        capabilities=(),
    )

    assert task.response_language == "zh-CN"
    assert context.response_language == "zh-CN"
    assert context.stable_prefix_sha256 != english.stable_prefix_sha256
    assert manager._request_from_stored_task("run-language").response_language == "zh-CN"
    manager.store.close()


def test_work_session_request_rejects_unknown_response_language() -> None:
    assert WorkSessionRunCreateRequest(response_language="zh-CN").response_language == "zh-CN"
    with pytest.raises(ValidationError):
        WorkSessionRunCreateRequest(response_language="xx-YY")


def test_model_output_language_contract_preserves_technical_values() -> None:
    chinese = response_language_instruction("zh-CN")
    english = response_language_instruction("en-US")
    automatic = response_language_instruction("auto")

    assert "Simplified Chinese" in chinese
    assert "English" in english
    assert "same language as the operator objective" in automatic
    for text in (chinese, english, automatic):
        assert "verbatim target/tool output unchanged" in text
        assert "do not translate evidence when quoting it" in text


def test_deterministic_report_fallback_uses_run_response_language() -> None:
    task = TaskSpec(
        task_id="task-report-language",
        objective="验证授权目标",
        response_language="zh-CN",
    )
    report = RuntimeReportBuilder().build(
        run_id="run-report-language",
        task=task,
        status=RunStatus.FAILED,
        reason=TerminationReason.PROVIDER_FAILED,
        observations=(),
    )

    assert report.markdown.startswith("# 运行 run-report-language")
    assert "## 确认发现" in report.markdown
    assert "## 证据" in report.markdown
    assert "## 观察记录" in report.markdown
    assert "失败（failed）" in report.markdown
    assert "模型供应商失败（provider_failed）" in report.markdown
    assert "No accepted findings" not in report.markdown


def test_created_skills_do_not_mutate_the_reviewed_skill_corpus(tmp_path: Path) -> None:
    reviewed = tmp_path / "reviewed-skills"
    created = tmp_path / "created-skills"
    reviewed.mkdir()
    registry = SkillRegistry(
        reviewed,
        plugin_root=reviewed,
        created_skills_root=created,
        user_root=tmp_path / "users",
        availability_store=SkillAvailabilityStore(tmp_path / "availability.json"),
        catalog_cache_path=tmp_path / "catalog-cache.json",
    )

    skill, path = registry.create_plugin(
        name="operator-created",
        description="Operator-created fixture skill.",
        body="# Steps\n\nInspect the evidence.",
    )

    assert skill.name == "operator-created"
    assert path == created / "operator-created" / "SKILL.md"
    assert not (reviewed / "operator-created").exists()
