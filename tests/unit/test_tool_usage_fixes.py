from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

from agent.core.executor import ToolExecutionError
from agent.core.executor import _build_local_file_read
from agent.core.executor import _build_curl_http_probe
from agent.core.executor import _build_nuclei_safe_templates
from agent.core.executor import _run_created_tmp_file_allowed
from agent.core.executor import _rewrite_current_run_artifact_paths
from agent.core.executor import _safe_template_value
from agent.core.models import ToolSpec
from agent.core.tool_registry import ToolRegistry
from agent.integrations.metasploit import MetasploitRPCConfig, MetasploitRPCUnavailable
from agent.storage.evidence import EvidenceStore


def _tool_spec(tool_id: str) -> ToolSpec:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    tool = registry.get(tool_id)
    assert tool is not None
    return tool


def test_current_run_artifact_rewrite_does_not_prefix_an_absolute_path(
    tmp_path: Path,
) -> None:
    run_dir = tmp_path / "artifacts" / "runs" / "run-a"
    run_dir.mkdir(parents=True)
    relative = "cat artifacts/runs/run-a/evidence/ev.txt"
    absolute = f"cat {run_dir.resolve()}/evidence/ev.txt"

    rewritten = _rewrite_current_run_artifact_paths(relative, run_dir=run_dir)

    assert rewritten == absolute
    assert (
        _rewrite_current_run_artifact_paths(absolute, run_dir=run_dir)
        == absolute
    )


def test_curl_http_probe_honors_the_shared_timeout_field() -> None:
    plan = _build_curl_http_probe(
        _tool_spec("curl_http_probe"),
        {
            "url": "http://example.test/",
            "timeout_seconds": 30,
        },
    )

    assert plan.argv[plan.argv.index("--max-time") + 1] == "30"


def test_curl_http_probe_uses_curl_native_head_semantics() -> None:
    plan = _build_curl_http_probe(
        _tool_spec("curl_http_probe"),
        {
            "url": "http://example.test/large.pdf",
            "method": "HEAD",
        },
    )

    assert "-I" in plan.argv
    assert "-X" not in plan.argv


def test_safe_template_value_allows_query_string_urls() -> None:
    url = "http://192.168.78.1:9100/vulnerabilities/sqli/?id=1&Submit=Submit"
    assert _safe_template_value("url", url) == url
    assert (
        _safe_template_value("target", "https://example.test/?a=1&b=2")
        == "https://example.test/?a=1&b=2"
    )
    # Non-URL fields still reject shell metacharacters.
    with pytest.raises(ToolExecutionError):
        _safe_template_value("data", "a=1&b=2")
    # URLs still reject shell metacharacters beyond query separators.
    with pytest.raises(ToolExecutionError):
        _safe_template_value("url", "http://example.test/;ls")
    with pytest.raises(ToolExecutionError):
        _safe_template_value("url", "http://example.test/`id`")


def test_nuclei_builder_uses_noninteractive_flags_and_safe_default_severity() -> None:
    tool = _tool_spec("nuclei_safe_templates")
    argv = _build_nuclei_safe_templates(tool, {"target": "http://192.168.78.1:9100"})
    assert "-duc" in argv
    assert "-ni" in argv
    assert "-no-stdin" in argv
    assert "-retries" in argv and argv[argv.index("-retries") + 1] == "0"
    assert "-timeout" in argv
    assert "-max-host-error" in argv
    assert argv[argv.index("-severity") + 1] == "info,low"

    argv_high = _build_nuclei_safe_templates(
        tool,
        {"target": "http://192.168.78.1:9100", "severity_allowlist": ["high"]},
    )
    assert argv_high[argv_high.index("-severity") + 1] == "high"


@pytest.mark.skipif(os.name == "nt", reason="Kali-side /tmp guard is posix-only")
def test_run_created_tmp_file_allowed_guard(tmp_path: Path) -> None:
    run_dir = tmp_path / "runs" / "run_x"
    run_dir.mkdir(parents=True)
    now = time.time()
    os.utime(run_dir, (now, now))

    tmp_file = Path("/tmp") / f"netsec-tool-fix-{os.getpid()}-{int(now)}.txt"
    tmp_file.write_text("proof", encoding="utf-8")
    os.utime(tmp_file, (now, now))
    try:
        assert _run_created_tmp_file_allowed(run_dir, tmp_file)
        old = Path("/tmp") / f"netsec-tool-fix-old-{os.getpid()}.txt"
        old.write_text("old", encoding="utf-8")
        os.utime(old, (now - 3600, now - 3600))
        try:
            assert not _run_created_tmp_file_allowed(run_dir, old)
        finally:
            old.unlink(missing_ok=True)
    finally:
        tmp_file.unlink(missing_ok=True)


@pytest.mark.skipif(os.name == "nt", reason="Kali-side /tmp guard is posix-only")
def test_local_file_read_builder_accepts_run_created_tmp(tmp_path: Path) -> None:
    run_dir = tmp_path / "runs" / "run_y"
    run_dir.mkdir(parents=True)
    now = time.time()
    os.utime(run_dir, (now, now))
    tmp_file = Path("/tmp") / f"netsec-tool-fix-read-{os.getpid()}.txt"
    tmp_file.write_text("proof", encoding="utf-8")
    os.utime(tmp_file, (now, now))
    try:
        plan = _build_local_file_read(
            _tool_spec("local_file_read"),
            {"path": str(tmp_file), "_run_dir": str(run_dir)},
        )
        assert plan.argv[0] == "internal-local-file-read"
        assert plan.argv[1] == str(tmp_file)
    finally:
        tmp_file.unlink(missing_ok=True)


def test_metasploit_rpc_unavailable_falls_back_to_console(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agent.core.executor import ToolExecutor

    class UnavailableClient:
        def __init__(self, config, *, cancellation=None):
            raise MetasploitRPCUnavailable("Cannot reach Metasploit RPC at test")

    monkeypatch.setattr("agent.core.executor.MetasploitRPCClient", UnavailableClient)
    monkeypatch.setattr(
        "agent.core.executor.MetasploitRPCConfig.from_env",
        classmethod(lambda cls, timeout_seconds=120: MetasploitRPCConfig()),
    )

    store = EvidenceStore(tmp_path / "runs", run_id="msf-fallback")
    executor = ToolExecutor(store, dry_run=False)
    tool = _tool_spec("metasploit_module_search")
    output = executor._execute_metasploit_rpc(
        tool,
        fallback_command=[sys.executable, "-c", "print('console-fallback-result')"],
        arguments={"query": "dvwa", "reason": "test fallback"},
        started_at="2026-08-20T00:00:00Z",
    )

    assert output.status == "success"
    assert "console-fallback-result" in output.stdout
    assert "console-fallback-result" in output.summary
