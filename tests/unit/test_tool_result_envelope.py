from datetime import datetime, timezone

from agent.core.models import ToolOutput
from agent.core.run_state import ToolObservation
from agent.core.tool_result_envelope import (
    MAX_RESULT_PREVIEW_CHARS,
    build_tool_result_envelope,
    compact_tool_result_envelope,
)


def _output(*, stdout: str, stderr: str = "", summary: str = "") -> ToolOutput:
    now = datetime.now(timezone.utc)
    return ToolOutput(
        tool_id="resource_read",
        status="success",
        returncode=0,
        stdout=stdout,
        stderr=stderr,
        command=("tool-runtime", "resource_read"),
        request_arguments={"uri": "netsec://x", "reason": "inspect"},
        started_at=now,
        ended_at=now,
    )


def _observation() -> ToolObservation:
    return ToolObservation(
        tool_id="resource_read",
        status="success",
        command=(),
        returncode=0,
        summary="ok",
        parsed_findings=(),
    )


def test_result_preview_carries_compact_json_stdout() -> None:
    envelope = build_tool_result_envelope(
        _output(stdout='{"resource": {"content": "hello world"}}'),
        _observation(),
        engagement_id="eng-preview",
        run_id="run-preview",
    )

    assert "hello world" in envelope.result_preview
    assert "hello world" in compact_tool_result_envelope(envelope)["result_preview"]
    assert len(compact_tool_result_envelope(envelope)["result_preview"]) <= 600


def test_result_preview_truncates_long_plain_text() -> None:
    envelope = build_tool_result_envelope(
        _output(stdout="line\n" * 4000),
        _observation(),
        engagement_id="eng-preview",
        run_id="run-preview",
    )

    assert len(envelope.result_preview) <= MAX_RESULT_PREVIEW_CHARS + 40
    assert "preview truncated" in envelope.result_preview


def test_result_preview_redacts_secret_looking_keys() -> None:
    envelope = build_tool_result_envelope(
        _output(stdout='{"api_key": "sk-live-secret", "content": "ok"}'),
        _observation(),
        engagement_id="eng-preview",
        run_id="run-preview",
    )

    assert "sk-live-secret" not in envelope.result_preview
    assert "REDACTED" in envelope.result_preview or "[REDACTED]" in envelope.result_preview
