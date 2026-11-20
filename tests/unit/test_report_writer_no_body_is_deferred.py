from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane import app as app_module  # noqa: E402
from netsec_control_plane.agent_runtime import (  # noqa: E402
    AgentRuntimeTask,
    _apply_task_runtime_events,
)


def test_report_component_json_uses_first_complete_object() -> None:
    payload = app_module._report_writer_json_object(
        '```json\n{"body":"usable section"}\n```\n{"ignored":"extra"}\n'
    )

    assert payload == {"body": "usable section"}


class _Store:
    def __init__(self) -> None:
        self.events: list[dict] = []

    def list_host_runs(self, _engagement_id: str):
        return ()

    def list_events(self, _engagement_id: str):
        return ()


def test_successful_report_writer_closes_all_stale_visibility_tasks(monkeypatch) -> None:
    tasks = (
        SimpleNamespace(task_id="report-main", worker_kind="report_writer", status="ready"),
        SimpleNamespace(task_id="report-retry", worker_kind="report_writer", status="ready"),
        SimpleNamespace(task_id="report-done", worker_kind="report_writer", status="completed"),
        SimpleNamespace(task_id="judge", worker_kind="evidence_judge", status="ready"),
    )
    emitted: list[dict] = []
    monkeypatch.setattr(
        app_module,
        "current_engagement_agent_runtime",
        lambda *_args, **_kwargs: SimpleNamespace(tasks=tasks),
    )
    monkeypatch.setattr(
        app_module,
        "emit_control_plane_event",
        lambda _store, _engagement_id, **payload: emitted.append(payload),
    )
    runtime = SimpleNamespace(
        active_model_config_store=object(),
        active_store=_Store(),
    )

    closed = app_module._complete_report_writer_visibility_tasks(
        "eng-report",
        actor_id="system",
        runtime=runtime,
    )

    assert closed == 2
    assert [event["payload"]["task_id"] for event in emitted] == [
        "report-main",
        "report-retry",
    ]
    assert all(event["payload"]["update"]["status"] == "completed" for event in emitted)


def test_direct_completed_writer_closes_its_visibility_task(monkeypatch) -> None:
    closed: list[str] = []
    monkeypatch.setattr(
        app_module,
        "emit_control_plane_event",
        lambda _store, _engagement_id, **payload: (
            closed.append(payload["payload"]["task_id"])
            if payload.get("event_type") == "agent_runtime.task_updated"
            else None
        ),
    )
    monkeypatch.setattr(
        app_module,
        "current_engagement_agent_runtime",
        lambda *_args, **_kwargs: SimpleNamespace(
            tasks=(
                SimpleNamespace(
                    task_id="task.report.writer.direct",
                    worker_kind="report_writer",
                    status="deferred",
                ),
            )
        ),
    )
    runtime = SimpleNamespace(
        active_model_config_store=object(),
        active_store=_Store(),
    )

    count = app_module._complete_report_writer_visibility_tasks(
        "eng-direct-report",
        actor_id="system",
        runtime=runtime,
    )

    assert count == 1
    assert closed == ["task.report.writer.direct"]


def test_newer_completed_report_writer_closes_older_retry_projection() -> None:
    from datetime import datetime, timedelta, timezone

    completed_at = datetime.now(timezone.utc)
    base = {
        "engagement_id": "eng-report",
        "mission_id": "",
        "conversation_id": "conv-report",
        "graph_run_id": "",
        "agent_role": "report_writer",
        "title": "Report writer",
        "objective": "write report",
        "phase": "report_writer",
        "worker_kind": "report_writer",
        "session_id": "conv-report",
    }
    retry_task = AgentRuntimeTask(
        **base,
        task_id="retry-report",
        status="ready",
        updated_at=completed_at - timedelta(minutes=1),
    )
    completed_task = AgentRuntimeTask(
        **base,
        task_id="completed-report",
        status="completed",
        updated_at=completed_at,
        metadata={"report_writer_completed": True},
    )

    projected = _apply_task_runtime_events(
        (retry_task, completed_task),
        events=(),
    )

    retry = next(task for task in projected if task.task_id == "retry-report")
    assert retry.status == "completed"
    assert retry.metadata["projection_closure"] == "newer_report_writer_succeeded"


def test_first_in_place_writer_revision_appends_without_snapshot_lookup(monkeypatch) -> None:
    report = SimpleNamespace(
        engagement_id="eng-report-first",
        mission_id="",
        conversation_id="",
        document_id="reportdoc-first",
        sections=[],
    )
    lifecycle = SimpleNamespace(revisions=())
    draft = SimpleNamespace(
        report_id="reportdoc-first:r1",
        document_id="reportdoc-first",
        revision=1,
        markdown="model-authored body",
        markdown_sha256="same-hash",
    )
    appended: list[object] = []
    written: list[object] = []

    monkeypatch.setattr(
        app_module,
        "_report_lifecycle_projection",
        lambda **_kwargs: lifecycle,
    )
    monkeypatch.setattr(
        app_module,
        "create_report_draft",
        lambda *_args, **_kwargs: (draft, lifecycle),
    )
    monkeypatch.setattr(
        app_module,
        "_report_snapshot_by_id",
        lambda *_args, **_kwargs: pytest.fail(
            "a first revision has no persisted snapshot to compare yet"
        ),
    )
    monkeypatch.setattr(
        app_module,
        "_append_report_lifecycle_event",
        lambda item, **_kwargs: appended.append(item),
    )
    monkeypatch.setattr(
        app_module,
        "_write_report_markdown",
        lambda item, **_kwargs: written.append(item),
    )

    result = app_module._create_persisted_report_draft(
        report,
        actor_id="system",
        in_place=True,
        attach_narrative=False,
        active_model_config_store=None,
        active_settings=None,
        active_store=object(),
    )

    assert result is draft
    assert appended == [draft]
    assert written == [draft]


def test_empty_model_output_is_deferred_not_completed(monkeypatch) -> None:
    emitted: list[str] = []

    monkeypatch.setattr(
        app_module,
        "_load_report_language",
        lambda: "zh-CN",
    )
    monkeypatch.setattr(
        app_module,
        "_benchmark_proof_submission",
        lambda *args, **kwargs: None,
    )
    monkeypatch.setattr(
        app_module,
        "_report_writer_dossier",
        lambda *args, **kwargs: {},
    )
    monkeypatch.setattr(
        app_module,
        "current_engagement_report",
        lambda *args, **kwargs: SimpleNamespace(),
    )
    monkeypatch.setattr(
        app_module,
        "_report_writer_full_markdown",
        lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("model unavailable")),
    )
    monkeypatch.setattr(
        app_module,
        "current_mission_projection",
        lambda *args, **kwargs: SimpleNamespace(missions=()),
    )
    monkeypatch.setattr(
        app_module,
        "emit_control_plane_event",
        lambda *args, event_type, **kwargs: emitted.append(str(event_type)),
    )

    runtime = SimpleNamespace(
        active_store=_Store(),
        active_model_config_store=SimpleNamespace(
            get_role_status=lambda _role: SimpleNamespace(
                configured=True,
                provider="test",
                base_url="",
                api_path="/chat/completions",
                model="test-model",
                auth_env="",
                backend="litellm",
                max_output_tokens=8192,
            ),
            secret_environment=lambda: {},
        ),
        active_channel_journal_store=SimpleNamespace(),
        active_settings=SimpleNamespace(),
        report_writer_single_flight_guard=SimpleNamespace(),
    )

    original_build_provider = app_module.build_provider
    monkeypatch.setattr(app_module, "build_provider", lambda _config: SimpleNamespace())
    try:
        result = app_module._run_report_writer(
            "eng-report-empty",
            runtime=runtime,
            include_missions=False,
        )
    finally:
        monkeypatch.setattr(app_module, "build_provider", original_build_provider)

    assert result["status"] == "deferred"
    assert result["blockers"] == ["report_writer_model_body_missing"]
    assert emitted[-1] == "agent_runtime.report_writer_deferred"
    assert "agent_runtime.report_writer_completed" not in emitted


def test_model_failure_uses_complete_deterministic_report_fallback(
    monkeypatch,
) -> None:
    emitted: list[dict] = []
    report = SimpleNamespace(
        engagement_id="eng-report-fallback",
        mission_id="",
        conversation_id="",
        document_id="reportdoc-fallback",
        source_sha256="fallback-source",
        report_id="reportdoc-fallback:r1",
        markdown="",
    )
    monkeypatch.setattr(app_module, "_load_report_language", lambda: "zh-CN")
    monkeypatch.setattr(
        app_module,
        "_benchmark_proof_submission",
        lambda *_args, **_kwargs: None,
    )
    monkeypatch.setattr(
        app_module,
        "_report_writer_dossier",
        lambda *_args, **_kwargs: {},
    )
    monkeypatch.setattr(
        app_module,
        "current_engagement_report",
        lambda *_args, **_kwargs: report,
    )
    monkeypatch.setattr(
        app_module,
        "_report_writer_full_markdown",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("balance")),
    )
    monkeypatch.setattr(
        app_module,
        "_deterministic_report_markdown",
        lambda _report: "# Fact report\n\n## 执行摘要\n\n完整确定性正文",
    )
    monkeypatch.setattr(
        app_module,
        "_report_with_full_markdown",
        lambda item, markdown: SimpleNamespace(
            **{**vars(item), "markdown": markdown}
        ),
    )
    monkeypatch.setattr(
        app_module,
        "_create_persisted_report_draft",
        lambda item, **_kwargs: SimpleNamespace(
            report_id=f"{item.document_id}:r1",
            document_id=item.document_id,
        ),
    )
    monkeypatch.setattr(
        app_module,
        "_supersede_legacy_template_revisions",
        lambda **_kwargs: None,
    )
    monkeypatch.setattr(
        app_module,
        "_complete_report_writer_visibility_tasks",
        lambda *_args, **_kwargs: 0,
    )
    monkeypatch.setattr(
        app_module,
        "current_mission_projection",
        lambda *_args, **_kwargs: SimpleNamespace(missions=()),
    )
    monkeypatch.setattr(
        app_module,
        "emit_control_plane_event",
        lambda *_args, event_type, **kwargs: emitted.append(
            {"event_type": str(event_type), **kwargs}
        ),
    )
    monkeypatch.setattr(app_module, "build_provider", lambda _config: SimpleNamespace())

    runtime = SimpleNamespace(
        active_store=_Store(),
        active_model_config_store=SimpleNamespace(
            get_role_status=lambda _role: SimpleNamespace(
                configured=True,
                provider="test",
                base_url="",
                api_path="/chat/completions",
                model="test-model",
                auth_env="",
                backend="litellm",
            ),
            secret_environment=lambda: {},
        ),
        active_channel_journal_store=SimpleNamespace(),
        active_settings=SimpleNamespace(),
        report_writer_single_flight_guard=SimpleNamespace(),
    )

    result = app_module._run_report_writer(
        "eng-report-fallback",
        runtime=runtime,
        include_missions=False,
    )

    assert result["status"] == "completed"
    completed = next(
        row
        for row in emitted
        if row["event_type"] == "agent_runtime.report_writer_completed"
    )
    assert completed["payload"]["results_narrative_source"] == (
        "deterministic_fallback"
    )
    assert completed["payload"]["audit_narrative_source"] == (
        "deterministic_fallback"
    )


def test_results_cannot_be_called_complete_when_audit_is_missing(
    monkeypatch,
) -> None:
    emitted: list[str] = []
    generated_kinds: list[str] = []

    monkeypatch.setattr(app_module, "_load_report_language", lambda: "zh-CN")
    monkeypatch.setattr(
        app_module,
        "_benchmark_proof_submission",
        lambda *args, **kwargs: None,
    )
    monkeypatch.setattr(
        app_module,
        "_report_writer_dossier",
        lambda *args, **kwargs: {},
    )
    report = SimpleNamespace(
        engagement_id="eng-report-partial",
        mission_id="",
        conversation_id="",
        document_id="reportdoc-test",
        source_sha256="same-source",
        report_id="reportdoc-test:r1",
        markdown="",
    )
    monkeypatch.setattr(
        app_module,
        "current_engagement_report",
        lambda *args, **kwargs: report,
    )

    def _generate(_provider, _dossier, kind, **_kwargs):
        generated_kinds.append(kind)
        if kind == "results":
            return "# Results\n\nmodel-authored body"
        raise RuntimeError("audit contract failed")

    monkeypatch.setattr(app_module, "_report_writer_full_markdown", _generate)
    monkeypatch.setattr(
        app_module,
        "_report_with_full_markdown",
        lambda result, _markdown: result,
    )
    draft_calls: list[dict] = []

    def _create_draft(_report, **kwargs):
        draft_calls.append(kwargs)
        return SimpleNamespace(
            report_id="reportdoc-results:r1",
            document_id="reportdoc-results",
        )

    monkeypatch.setattr(
        app_module,
        "_create_persisted_report_draft",
        _create_draft,
    )
    monkeypatch.setattr(
        app_module,
        "_supersede_legacy_template_revisions",
        lambda **kwargs: None,
    )
    monkeypatch.setattr(
        app_module,
        "current_mission_projection",
        lambda *args, **kwargs: SimpleNamespace(missions=()),
    )
    monkeypatch.setattr(
        app_module,
        "emit_control_plane_event",
        lambda *args, event_type, **kwargs: emitted.append(str(event_type)),
    )

    runtime = SimpleNamespace(
        active_store=_Store(),
        active_model_config_store=SimpleNamespace(
            get_role_status=lambda _role: SimpleNamespace(
                configured=True,
                provider="test",
                base_url="",
                api_path="/chat/completions",
                model="test-model",
                auth_env="",
                backend="litellm",
                max_output_tokens=8192,
            ),
            secret_environment=lambda: {},
        ),
        active_channel_journal_store=SimpleNamespace(),
        active_settings=SimpleNamespace(),
        report_writer_single_flight_guard=SimpleNamespace(),
    )
    monkeypatch.setattr(
        app_module,
        "build_provider",
        lambda _config: SimpleNamespace(),
    )

    result = app_module._run_report_writer(
        "eng-report-partial",
        runtime=runtime,
        include_missions=False,
    )

    assert generated_kinds == ["results", "audit"]
    assert result["status"] == "deferred"
    assert result["blockers"] == ["report_writer_audit_body_missing"]
    assert emitted[-1] == "agent_runtime.report_writer_deferred"
    assert "agent_runtime.report_writer_completed" not in emitted
    assert draft_calls and draft_calls[0]["in_place"] is True, (
        "an automatic model-authored refresh must reuse the open document "
        "revision; minting a new revision on every writer pass caused r45's "
        "single project report to accumulate six revisions"
    )


def test_explicit_regeneration_does_not_reuse_the_bad_open_body(monkeypatch) -> None:
    generated_kinds: list[str] = []
    report = SimpleNamespace(
        engagement_id="eng-report-regenerate",
        mission_id="",
        conversation_id="",
        document_id="reportdoc-regenerate",
        source_sha256="same-source",
        report_id="reportdoc-regenerate:r1",
        markdown="stale body",
    )

    monkeypatch.setattr(app_module, "_load_report_language", lambda: "zh-CN")
    monkeypatch.setattr(app_module, "_benchmark_proof_submission", lambda *_a, **_k: None)
    monkeypatch.setattr(app_module, "_report_writer_dossier", lambda *_a, **_k: {})
    monkeypatch.setattr(
        app_module,
        "current_engagement_report",
        lambda *_a, **_k: report,
    )
    monkeypatch.setattr(
        app_module,
        "_current_open_report_at_source",
        lambda *_a, **_k: pytest.fail(
            "explicit regeneration must not carry forward the known-bad body"
        ),
    )

    def _generate(_provider, _dossier, kind, **_kwargs):
        generated_kinds.append(kind)
        return f"# {kind}\n\nfresh model-authored body"

    monkeypatch.setattr(app_module, "_report_writer_full_markdown", _generate)
    monkeypatch.setattr(
        app_module,
        "_report_with_full_markdown",
        lambda result, markdown: SimpleNamespace(**{**vars(result), "markdown": markdown}),
    )
    monkeypatch.setattr(
        app_module,
        "_create_persisted_report_draft",
        lambda item, **_kwargs: SimpleNamespace(
            report_id=f"{item.document_id}:r1",
            document_id=item.document_id,
        ),
    )
    monkeypatch.setattr(
        app_module,
        "_supersede_legacy_template_revisions",
        lambda **_kwargs: None,
    )
    monkeypatch.setattr(
        app_module,
        "current_mission_projection",
        lambda *_a, **_k: SimpleNamespace(missions=()),
    )
    monkeypatch.setattr(app_module, "emit_control_plane_event", lambda *_a, **_k: None)
    monkeypatch.setattr(app_module, "build_provider", lambda _config: SimpleNamespace())

    runtime = SimpleNamespace(
        active_store=_Store(),
        active_model_config_store=SimpleNamespace(
            get_role_status=lambda _role: SimpleNamespace(
                configured=True,
                provider="test",
                base_url="",
                api_path="/chat/completions",
                model="test-model",
                auth_env="",
                backend="litellm",
            ),
            secret_environment=lambda: {},
        ),
        active_channel_journal_store=SimpleNamespace(),
        active_settings=SimpleNamespace(),
        report_writer_single_flight_guard=SimpleNamespace(),
    )

    result = app_module._run_report_writer(
        "eng-report-regenerate",
        runtime=runtime,
        regenerate=True,
        include_missions=False,
    )

    assert generated_kinds == ["results", "audit"]
    assert result["status"] == "completed"
