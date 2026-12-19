"""The report body belongs to the model, so a writer that fails leaves **no** body.

Measured 2026-09-19/20: ``_with_report_narrative`` attached platform prose
(``build_deterministic_narrative``: "The assessment of … completed with N confirmed …") and
``apply_report_narrative`` re-rendered the markdown from it.  A draft whose writer call
failed therefore shipped a document the *platform* wrote, and the download served that
document as the deliverable.

The operator's decision for the report is the opposite -- the body is the model's
("肯定得是模型生成的要有意义，就不该有平台自己静态拼接渲染报告") -- and the full report
writer already follows it (a kind whose model call produced nothing persists nothing).
These tests pin the same rule on the draft path: ask the writer again (bounded), and when
it still gives back nothing, persist no body and let the console and the export say so.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane import create_app  # noqa: E402
from netsec_control_plane import app as app_module  # noqa: E402
from netsec_control_plane import report_writer_service as writer_module  # noqa: E402
from netsec_control_plane.model_config import (  # noqa: E402
    LocalModelConfigStore,
    ModelProviderDefaults,
    ModelProviderUpdate,
)
from netsec_control_plane.store import InMemoryControlPlaneStore  # noqa: E402

MODEL_SENTENCE = "本次评估覆盖一个主机运行，确认发现四项，全部证据可复核。"
PLATFORM_SENTENCE = "的本次评估已完成"


class _ScriptedWriter:
    """A writer that answers what the test scripted, and counts how often it was asked."""

    def __init__(self, answers: list[object]) -> None:
        self.answers = list(answers)
        self.prompts: list[str] = []

    def chat(self, messages, temperature: float = 0.0):  # noqa: ANN001
        self.prompts.append(str(messages[-1].get("content") or ""))
        index = min(len(self.prompts), len(self.answers)) - 1
        answer = self.answers[index]
        if isinstance(answer, Exception):
            raise answer
        return SimpleNamespace(message={"content": answer})


def _model_answer(text: str) -> str:
    return (
        '{"paragraphs": [{"text": "'
        + text
        + '", "fact_ids": ["F1"]}], "finding_texts": []}'
    )


def _client_with_writer(
    tmp_path: Path, answers: list[object], monkeypatch
) -> tuple[TestClient, _ScriptedWriter]:
    model_store = LocalModelConfigStore(
        ModelProviderDefaults(),
        config_path=tmp_path / "config" / "model-provider.json",
        secret_path=tmp_path / "secrets" / "model-provider.env",
        environ={},
    )
    # A local route is configured without a secret, so the narrative path is reached; the
    # provider itself is the scripted one, so nothing leaves the process.
    model_store.update(
        ModelProviderUpdate(provider="ollama", model="scripted-report-writer", actor_id="test")
    )
    client = TestClient(
        create_app(store=InMemoryControlPlaneStore(), model_config_store=model_store)
    )
    writer = _ScriptedWriter(answers)
    monkeypatch.setattr(writer_module, "build_provider", lambda _config: writer)
    return client, writer


def _seed_engagement(client: TestClient, engagement_id: str) -> None:
    created = client.post(
        "/engagements",
        json={"engagement_id": engagement_id, "root_domains": ["example.test"], "risk_mode": "manual_review"},
    )
    assert created.status_code == 200, created.text
    ingested = client.post(
        f"/engagements/{engagement_id}/assets:ingest",
        json={
            "discoveries": [
                {
                    "asset_type": "subdomain",
                    "value": "www.example.test",
                    "source_id": "manual-1",
                    "source_type": "operator_manual",
                }
            ]
        },
    )
    assert ingested.status_code == 200, ingested.text
    asset_id = ingested.json()["assets"][0]["asset_id"]
    approved = client.post(
        f"/engagements/{engagement_id}/assets:approve",
        json={"asset_ids": [asset_id], "actor_id": "operator"},
    )
    assert approved.status_code == 200, approved.text


def _draft(client: TestClient, engagement_id: str) -> dict:
    response = client.post(
        f"/engagements/{engagement_id}/reports:draft",
        json={"actor_id": "operator", "response_language": "zh-CN", "note": "narrative policy"},
    )
    assert response.status_code == 200, response.text
    return response.json()


def test_direct_report_writer_task_closes_through_the_visibility_helper() -> None:
    """Deferred work remains visible and success closes the same task row."""

    source = (ROOT / "services" / "control_plane" / "netsec_control_plane" / "report_writer_service.py").read_text(
        encoding="utf-8"
    )
    assert '"deferred"' in source
    assert "_complete_report_writer_visibility_tasks(" in source
    assert '"report_writer_completed": True' in source
    assert '"next_action": "report_writer_completed"' in source


def test_report_writer_finalizes_only_non_partial_reports(monkeypatch) -> None:
    current = SimpleNamespace(
        report_id="report.complete",
        lifecycle_status="draft",
        markdown="# complete",
        is_partial=False,
        partial_reason="",
    )
    transitions: list[str] = []

    monkeypatch.setattr(writer_module,
        "_report_snapshot_by_id",
        lambda _report_id, *, active_store: current,
    )

    def _transition(_report_id, *, status, actor_id, note, active_settings, active_store):
        nonlocal current
        transitions.append(status)
        current = SimpleNamespace(
            report_id="report.complete",
            lifecycle_status=status,
            markdown="# complete",
            is_partial=False,
            partial_reason="",
        )
        return current

    monkeypatch.setattr(writer_module, "_transition_persisted_report", _transition)

    finalized = app_module._finalize_report_writer_draft_if_complete(
        current,
        actor_id="system",
        allow_finalize=True,
        active_settings=object(),
        active_store=object(),
    )

    assert transitions == ["in_review", "final"]
    assert finalized.lifecycle_status == "final"

    partial = SimpleNamespace(
        report_id="report.partial",
        lifecycle_status="draft",
        markdown="# partial",
        is_partial=True,
        partial_reason="Host settlement remains incomplete",
    )
    monkeypatch.setattr(writer_module,
        "_report_snapshot_by_id",
        lambda *_args, **_kwargs: pytest.fail("partial drafts must not be transitioned"),
    )
    unchanged = app_module._finalize_report_writer_draft_if_complete(
        partial,
        actor_id="system",
        allow_finalize=True,
        active_settings=object(),
        active_store=object(),
    )

    assert unchanged is partial
    assert partial.lifecycle_status == "draft"

    terminal_failure = SimpleNamespace(
        report_id="report.failed-run",
        lifecycle_status="draft",
        markdown="# failure narrative",
        is_partial=False,
        partial_reason="",
    )
    untouched = app_module._finalize_report_writer_draft_if_complete(
        terminal_failure,
        actor_id="system",
        allow_finalize=False,
        active_settings=object(),
        active_store=object(),
    )

    assert untouched is terminal_failure
    assert terminal_failure.lifecycle_status == "draft"


@pytest.mark.allow_model_provider
def test_the_writer_is_asked_again_before_the_platform_gives_up(tmp_path, monkeypatch) -> None:
    """A failed writer call must be retried -- with the same facts -- not replaced by prose."""

    monkeypatch.setenv("NETSEC_REPORT_NARRATIVE", "1")
    client, writer = _client_with_writer(
        tmp_path,
        [RuntimeError("writer crashed"), _model_answer(MODEL_SENTENCE)],
        monkeypatch,
    )
    engagement_id = "eng-report-narrative-retry"
    _seed_engagement(client, engagement_id)

    draft = _draft(client, engagement_id)

    assert len(writer.prompts) == 2, "the writer has to be asked a second time"
    assert MODEL_SENTENCE in draft["narrative"]
    assert MODEL_SENTENCE in draft["markdown"]


@pytest.mark.allow_model_provider
def test_a_writer_that_never_answers_leaves_the_draft_with_no_body(tmp_path, monkeypatch) -> None:
    """The counterexample: platform prose must never become the report.

    The draft keeps no body, the download is the notice that says so, and the platform's own
    sentence ("…的本次评估已完成") appears nowhere -- that string is what the deleted
    ``build_deterministic_narrative`` used to publish as the report.
    """

    monkeypatch.setenv("NETSEC_REPORT_NARRATIVE", "1")
    client, writer = _client_with_writer(tmp_path, [RuntimeError("writer crashed")], monkeypatch)
    engagement_id = "eng-report-narrative-no-body"
    _seed_engagement(client, engagement_id)

    draft = _draft(client, engagement_id)

    assert len(writer.prompts) == app_module._REPORT_NARRATIVE_ATTEMPTS
    assert draft["narrative"] == ""
    assert draft["markdown"] == ""
    assert PLATFORM_SENTENCE not in str(draft)

    download = client.get(f"/engagements/{engagement_id}/report.md?language=zh-CN")
    assert download.status_code == 200, download.text
    assert "报告尚未生成" in download.text
    assert PLATFORM_SENTENCE not in download.text


def test_the_narrative_switch_means_do_not_ask_the_model(tmp_path, monkeypatch) -> None:
    """``NETSEC_REPORT_NARRATIVE=0`` skips the writer; it does not license platform prose."""

    monkeypatch.setenv("NETSEC_REPORT_NARRATIVE", "0")
    client, writer = _client_with_writer(tmp_path, [_model_answer(MODEL_SENTENCE)], monkeypatch)
    engagement_id = "eng-report-narrative-switch-off"
    _seed_engagement(client, engagement_id)

    draft = _draft(client, engagement_id)

    assert writer.prompts == []
    assert draft["narrative"] == ""
    assert draft["markdown"] == ""
    assert PLATFORM_SENTENCE not in str(draft)
