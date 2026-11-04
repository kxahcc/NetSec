from __future__ import annotations

import ast
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def _source(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def test_provider_history_and_token_windows_use_langchain() -> None:
    host_loop = _source(
        "services/agent-framework/netsec_agent_framework/host_target_loop.py"
    )
    runner_helpers = _source("services/api/netsec_control_plane/runner_helpers.py")

    assert "trim_message_window" in host_loop
    assert "message_token_count" in host_loop
    assert "transcript_max_chars" not in host_loop
    assert "trim_message_window" in runner_helpers
    assert "message_token_count" in runner_helpers
    assert "_COMPACTION_TAIL_SIZES" not in runner_helpers


def test_engagement_claim_exclusion_uses_a_cross_process_lock() -> None:
    source = _source("services/api/netsec_control_plane/app_helpers.py")

    assert "from filelock import FileLock" in source
    assert "engagement-claim-" in source


def test_provider_retry_remains_in_the_provider_sdk() -> None:
    source = _source("agent/llm/litellm_provider.py")

    assert '"num_retries"' in source
    assert "NETSEC_LLM_REQUEST_RETRIES" in source


def test_product_services_do_not_import_the_legacy_orchestrator() -> None:
    offenders: list[str] = []
    for path in (ROOT / "services").rglob("*.py"):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and str(node.module or "").startswith(
                "agent.core.orchestrator"
            ):
                offenders.append(str(path.relative_to(ROOT)))
                break
            if isinstance(node, ast.Import) and any(
                alias.name.startswith("agent.core.orchestrator")
                for alias in node.names
            ):
                offenders.append(str(path.relative_to(ROOT)))
                break

    assert offenders == []
