from __future__ import annotations

import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from agent.storage.evidence import EvidenceStore  # noqa: E402
from agent.storage.session import SessionStore  # noqa: E402
from netsec_control_plane.agent_worker_runner import _parallel_tool_batch_eligible  # noqa: E402


def _call(tool_id: str) -> dict[str, object]:
    return {"id": f"call-{tool_id}", "type": "function", "function": {"name": tool_id, "arguments": "{}"}}


def test_parallel_batch_eligible_for_read_only_batch() -> None:
    calls = (_call("resource_read"), _call("tool_search"), _call("kali_bash_status"))
    assert _parallel_tool_batch_eligible(calls) is True


def test_parallel_batch_ineligible_for_single_call() -> None:
    assert _parallel_tool_batch_eligible((_call("resource_read"),)) is False


def test_parallel_batch_ineligible_when_any_call_mutates() -> None:
    calls = (_call("resource_read"), _call("curl_http_probe"))
    assert _parallel_tool_batch_eligible(calls) is False


def test_parallel_batch_ineligible_for_gated_or_agent_tools() -> None:
    calls = (_call("resource_read"), _call("agent_spawn"))
    assert _parallel_tool_batch_eligible(calls) is False


def test_evidence_store_concurrent_writes_are_consistent(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "runs")

    def write(index: int) -> None:
        store.write_tool_artifact("probe", "stdout", f"content {index}", suffix="txt")

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(write, range(20)))
    lines = store.artifact_index_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 20
    assert store._artifact_counter == 20


def test_session_store_concurrent_record_event_is_consistent(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "run", "run-1")

    def record(index: int) -> None:
        store.record_event("test_event", {"index": index})

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(record, range(20)))
    lines = store.transcript_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 20
    assert store.session_dir.is_dir()
