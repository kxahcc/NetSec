from datetime import datetime, timezone

from agent.core.models import ToolOutput
from agent.core.run_state import ToolObservation
from agent.core.tool_result_envelope import (
    MAX_RESULT_PREVIEW_CHARS,
    _url_from_command_text,
    build_tool_result_envelope,
    compact_tool_result_envelope,
)


def _output(
    *,
    stdout: str,
    stderr: str = "",
    summary: str = "",
    status: str = "success",
    returncode: int | None = 0,
) -> ToolOutput:
    now = datetime.now(timezone.utc)
    return ToolOutput(
        tool_id="resource_read",
        status=status,
        returncode=returncode,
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


def test_http_response_capture_is_separate_from_execution_status() -> None:
    output = _output(
        stdout="HTTP/1.1 206 Partial Content\n\nsecret-value",
        summary="HTTP/1.1 206 Partial Content\n\nsecret-value",
        status="failed",
        returncode=1,
    )
    observation = _observation()
    observation.status = "failed"
    observation.returncode = 1

    envelope = build_tool_result_envelope(output, observation)
    compact = compact_tool_result_envelope(envelope)

    assert envelope.status == "failed"
    assert envelope.execution_status == "failed"
    assert envelope.observation_status == "captured"
    assert envelope.http_status_code == 206
    assert compact["observation_status"] == "captured"
    assert compact["http_status_code"] == 206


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


def test_a_shell_tool_binds_its_target_from_the_command_text() -> None:
    """T4: a real readback must be bindable, or it can never become evidence.

    Shell/native tools name their target inside the command, not in a structured
    ``url``/``target`` key, so their envelopes used to carry no target binding
    and the Tool Runtime minted no observation evidence for them -- a genuine
    ``uid=33(www-data)`` readback could not be attached to any finding.
    """

    now = datetime.now(timezone.utc)
    artifact = "artifacts/runs/aw-run-bind/kali-bash-stdout.txt"
    output = ToolOutput(
        tool_id="kali_bash_exec",
        status="success",
        returncode=0,
        stdout="uid=33(www-data) gid=33(www-data) groups=33(www-data)\n",
        stderr="",
        command=(
            "bash",
            "-lc",
            "curl -s 'http://target.test:8080/ping?host=127.0.0.1;id' -o -",
        ),
        request_arguments={"command": "curl -s 'http://target.test:8080/ping?host=127.0.0.1;id'"},
        artifact_paths=(artifact,),
        started_at=now,
        ended_at=now,
    )
    observation = ToolObservation(
        tool_id="kali_bash_exec",
        status="success",
        command=output.command,
        returncode=0,
        summary="command executed",
        parsed_findings=(),
        request_arguments=output.request_arguments,
        artifact_paths=(artifact,),
    )

    envelope = build_tool_result_envelope(
        output,
        observation,
        engagement_id="eng-bind",
        run_id="run-bind",
    )

    assert envelope.target_binding is not None
    assert envelope.target_binding.url.startswith("http://target.test:8080/")
    assert envelope.target_binding.run_id == "run-bind"
    # The readback is what makes it evidence; without a binding it would be dropped.
    assert envelope.evidence_refs, "a bound command readback must mint observation evidence"


def test_unfinished_ipv6_url_does_not_break_command_target_parsing() -> None:
    """A malformed candidate is ignored; the next valid target still binds."""

    assert (
        _url_from_command_text(
            ("curl", "http://[::1", "http://target.test:8080/path"),
            [],
        )
        == "http://target.test:8080/path"
    )
